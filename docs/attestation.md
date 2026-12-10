# Verifying an attestation

```sh
brok-shard-check verify-attestation \
  --bundle release.sigstore.json \
  --artifact ./my-shard-linux-x86_64 \
  --repository owner/repo \
  [--workflow .github/workflows/release.yml] [--commit <sha>] [--ref refs/tags/v1.2.3] \
  [--predicate-type https://slsa.dev/provenance/v1] \
  [--trusted-root trusted_root.json] [--format text|json]
```

Exit status: 0 verified, 1 not verified (the message and the `error.code` of `--format json` say which step), 3 an error
that is not about the bundle (a file that cannot be read), 2 a usage error.

It works **offline and with a pinned trust root**: nothing is downloaded, the clock is not read. The root is the public-good
Sigstore root compiled into the program (dated `2026-12-10`; `--trusted-root` pins another file in the Sigstore
`trusted_root.json` format). A root that is older than a Sigstore key rotation refuses a newer bundle: refresh it yourself
with `gh attestation trusted-root > trusted_root.json` (or `cosign initialize`) and pass it with `--trusted-root`.

You must say **who** may sign: `--repository` is required (`--any-repository` makes the choice explicit and the result
then tells you which repository signed). Without that, a signature by anybody would pass.

## What passing means

All of these, and nothing else:

1. The signing certificate chains to a certificate authority of the pinned root and was valid when a pinned transparency
   log recorded the signature (the log's signed entry timestamp; the inclusion proof and signed checkpoint as well when the
   bundle has them). Certificates from the bundle other than the leaf are ignored.
2. The certificate is for code signing and names an OIDC issuer (GitHub Actions by default), a repository, a commit, a ref
   and a workflow, which must be what you asked for.
3. The DSSE signature over the in-toto statement verifies with the certificate's key.
4. The statement names the SHA-256 of your artifact.
5. For SLSA provenance v1, the repository, workflow, ref and commit in the statement agree with the certificate. Only then is
   `provenance` set in the result ("provenance verified"). Any other predicate (an SBOM, a checker report) gives a signature only.

## What it does not mean

- Not checked: certificate revocation (Fulcio certificates live for minutes, and are judged at the time the log recorded),
  embedded certificate transparency timestamps, RFC 3161 timestamp authorities, Ed25519 log keys, bundles signed with a plain
  key. Such bundles are refused as `unsupported`, never accepted.
- A signature says **who** signed an artifact and provenance says **where** it was built. Neither says the code is safe, and
  a verified publisher can publish a vulnerable package. See [`hub-policy.md`](hub-policy.md) for how these signals are used.

## Error codes

`malformed`, `unsupported`, `untrusted_certificate`, `certificate_not_valid`, `certificate_use`, `tlog_not_verified`,
`bad_signature`, `subject_mismatch`, `identity_mismatch`, `inconsistent_provenance`, `predicate_type`. Codes are stable;
messages are not.

## Cross-check with the reference tool

```sh
gh attestation verify ./my-shard-linux-x86_64 --repo owner/repo --bundle release.sigstore.json
```

## As a library

`brok_shard_check::attest::{verify, Expected, TrustedRoot}`; the module `src/attest/` depends on nothing else of the crate.
Decision record: [ADR 0002](adr/0002-attestation-verification-without-a-sigstore-client-crate.md).

## Test data

`tests/fixtures/attest/brok-v0.26.0-linux-x86_64.sigstore.json` is the real GitHub attestation of the public release of
brokspace/brok v0.26.0 (`brok-linux-x86_64`, `sha256:5090...3719`), fetched from the public attestations API.
