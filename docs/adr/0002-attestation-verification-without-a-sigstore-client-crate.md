# 0002. Verify Sigstore bundles offline with RustCrypto parts, not a Sigstore client crate

- **Status**: Proposed (an agent wrote it; the maintainer's review of the pull request that carries it accepts it)
- **Date**: 2026-12-10
- Issue: brokspace/brok#94 (epic brokspace/brok#101). Builds on brok ADR 0010 (trust model and attestations).

## Context

`brok-shard-check verify-attestation` (and, later, `brok shard install`) must verify a GitHub Artifact Attestation or a
`cosign attest` bundle **offline**, against **pinned** trust roots, and must never fetch policy from the network. The
inputs are Sigstore bundles with a DSSE envelope holding an in-toto statement, a Fulcio certificate (P-256 leaf signed
through a P-384 chain) and a Rekor entry (P-256 log key).

The candidates were:

- `sigstore` 0.15 (the older `sigstore-rs`): its `verify` feature brings the Fulcio, OAuth and Rekor clients, `reqwest`,
  a web browser launcher and, by default, OpenSSL. Most of that is for signing and for online use.
- `sigstore-verify` 0.18 (`sigstore/sigstore-rust`, the project's current library): focused on verification, but its
  only crypto backend is `aws-lc-rs`, which compiles a C library (a C toolchain, minutes of build time, a larger
  binary) and is not pure Rust. The trusted root loader pulls TUF (network and an async runtime) unless disabled.
- Verifying by hand with RustCrypto: `p256`, `p384` (ECDSA), `x509-cert` (DER), `sha2`, `base64`, `serde_json`.

## Decision

Verify by hand, in `src/attest/` (about 1,000 lines with tests), with the RustCrypto parts. The reasons:

- **The surface is small and fixed**: DSSE pre-authentication encoding, an ECDSA signature, an X.509 chain of three
  certificates, the RFC 6962 inclusion proof and the checkpoint note, the log's signed entry timestamp. Each step is one
  function and has a negative test.
- **No C toolchain, no network client, no async runtime** in a tool that CI jobs and the `brok` CLI both carry, and
  that must stay auditable. Pure Rust also means the same build on every target.
- **Offline by construction**: there is no code path that fetches. The trust root is a file (the Sigstore
  `trusted_root.json` format, so any root the official tools produce works), plus a copy of the public-good root
  compiled in and dated (`PUBLIC_GOOD_DATE`). Refreshing it is an explicit action by the user (`gh attestation
  trusted-root`, `cosign initialize`), never a side effect of verifying.
- **Tested on a real attestation** (the signed release of brokspace/brok v0.26.0) and on mutations of it: a changed
  payload, signature, certificate, log time, log body, inclusion proof, repository, workflow, commit, ref, issuer,
  predicate type and artifact, a root with another log key or authority, oversized or malformed input.

What the code deliberately does not do, and says so in every result (`limitations`): certificate revocation (Fulcio
certificates live for minutes and are judged at the time the log recorded), embedded certificate transparency
timestamps, RFC 3161 timestamp authorities (GitHub's own Fulcio instance for private repositories signs with one;
those bundles are `unsupported`, not accepted), Ed25519 log keys (Rekor v2; `unsupported`), bundles signed with a plain
key, and plain message signatures (only in-toto statements in DSSE envelopes are read). An unsupported input is a
refusal with its own code, never a pass.

Only the leaf certificate of a bundle is read; the intermediates and the root come from the pinned trust root, so a
bundle cannot bring its own chain. The signing time is the log's integrated time and only after the log's signature over
it verified; the clock of the machine is never read, so a result is reproducible.

## Alternatives considered

- **Shelling out to `gh attestation verify` or `cosign`**: they are the reference implementations and fetch the root over
  TUF by default; both need to be installed, which `brok` cannot assume. They stay a good independent cross-check:
  `docs/attestation.md` shows the equivalent command.
- **`sigstore-verify` with `aws-lc-rs`**: reasonable for a CI-only tool, rejected for the CLI because of the C build. If it
  gains a pure-Rust backend, switching is a change inside `src/attest/` that the same tests would check.

## Consequences

- Maintenance: a change to the bundle format, the Fulcio extensions or the Rekor entry kinds is ours to follow. The
  trust root rotates: a verifier older than a rotation says "not in the trusted root", which is the safe failure.
- `brok` carries a copy of `src/attest/` until this crate is published (as it does for the tree hash, brok ADR 0033); the
  module depends on nothing else of the crate and both copies run the same fixture.
- New bundle kinds are added by adding a test with a real bundle first.
