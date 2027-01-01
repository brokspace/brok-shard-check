# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] - 2027-01-01

### Changed

- Bump dtolnay/rust-toolchain from df2a88e9fe4098bad09cb42c3dec7187f15861fc to d915a31d3cb64096b97269d1c7dd6373c82e7d31 (#43)
- Bump github/codeql-action/upload-sarif from 4.39.6 to 4.39.7 (#44)

## [0.2.1] - 2026-12-24

### Changed

- `templates/release.yml`, `templates/shard-check.yml`, `docs/action.md` and the checker `hub-evidence.yml` builds now pin
  the v0.2.0 release commit (`bd8575d`, `# v0.2.0`) instead of a placeholder or a staging commit (issue #16).

### Added

- End-to-end demo of the trusted release side (brokspace/brok#93): `.github/workflows/release-demo.yml` signs provenance
  and the checker predicate for a fixture shard on pushes to staging and main, verifies both offline and checks that
  every field the issue lists is bound. The untrusted `action-test.yml` asserts at run time that it gets no OIDC
  token, and `tests/workflows.rs` covers the demo (`docs/action.md`).

## [0.2.0] - 2026-12-18

The first release (issue #16): shards pin its tag's commit instead of a staging commit.

### Changed

- Baseline ruleset 1.1.0 (minor: the new rules apply only to shards that declare `contexts`, which failed the manifest
  rules before) and checker 0.2.0. brok-sdk 0.8, so a manifest with `contexts` parses.

### Fixed

- `templates/shard-check.yml` checked the source tree (`path: .`), which fails `entrypoint.in-package` for a native shard. It now builds the package first and checks that.

### Added

- `.github/workflows/release.yml`: on a `v*` tag, builds the checker for Linux (x86_64, aarch64), macOS (aarch64) and
  Windows (x86_64) from the tagged commit, attests each binary with SLSA build provenance and publishes them with the
  version's changelog section as notes. Promote now runs with `release: true`, so the version in `Cargo.toml` is tagged
  once it reaches `main`.
- Pocket Contexts (issue #26): rules `pocket.structure`, `pocket.limit`, `pocket.link`, `pocket.secret` and
  `pocket.digest` for shards that declare `contexts`, in JSON, SARIF (file and line) and the text report; the SBOM lists
  pockets as `data` components. The format is re-implemented in `src/pockets.rs` and pinned by brok's shared vectors,
  copied in `vectors/pockets` (`docs/checks.md`). Shards without `contexts` get the new rules as `not_applicable`.

- `.github/workflows/hub-evidence.yml`, a reusable workflow that records checker evidence for a published version on the
  Shard Hub (issue #27): run from the shard repository at the release tag, it reads the Hub's install answer, checks
  every source digest, runs the pinned checker (`public-registry`) on the tagged tree (with a verified release asset at
  the entrypoint for native shards) and posts the report with a GitHub OIDC token whose audience is the Hub URL. The
  Hub must list `brokspace/brok-shard-check/.github/workflows/hub-evidence.yml` in `TRUSTED_WORKFLOWS`.
- The GitHub Action (`action.yml` at the repository root, `uses: brokspace/brok-shard-check@<sha>`): builds the checker from its
  own pinned source, runs the check (and optionally the adapters), writes the JSON report, SARIF, SBOM and the predicate, and
  fails the step on anything but a pass. Workflow templates for the two sides of certification: `templates/shard-check.yml`
  (untrusted pull requests: read-only token, no secrets, no signing) and `templates/release.yml` (a tag only: artifact, SLSA
  provenance, the checker predicate and the SBOM, signed keyless). `brok-shard-check lint-workflows` checks workflows against
  that split (pinned actions, minimal permissions, no secrets or signing for pull requests, no `pull_request_target` checkout,
  no script injection, timeouts); `brok-shard-check predicate` writes the signed predicate
  `https://brokspace.org/shard-check/v1`; `verify-attestation` returns a non-SLSA predicate after verifying it. A test workflow
  runs the action on a fixture and uploads its SARIF through GitHub's code scanning path
  (`docs/action.md`, `docs/predicate.md`, [brok#93](https://github.com/brokspace/brok/issues/93)).
- `brok-shard-check verify-attestation`: offline verification of a Sigstore bundle (a GitHub Artifact Attestation or a
  `cosign attest` bundle) against a pinned trust root. It checks the certificate chain, that the certificate was valid when
  the transparency log recorded the signature (signed entry timestamp, inclusion proof and checkpoint), the DSSE signature,
  the subject digest, the expected repository, workflow, commit and ref, and that SLSA provenance agrees with the
  certificate. It never touches the network or the clock; the public-good root is compiled in and dated, and
  `--trusted-root` pins another. Unsupported bundle kinds are refused, never accepted. Pure Rust, no C toolchain
  ([ADR 0002](docs/adr/0002-attestation-verification-without-a-sigstore-client-crate.md), `docs/attestation.md`), tested on
  a real attestation and on mutations of it ([brok#94](https://github.com/brokspace/brok/issues/94)).
- `brok-shard-check policy`: the Hub's public `hub-policy` ruleset 1.0.0 reproduced locally (`rulesets/hub-policy.json`,
  `brok_shard_check::policy`), with 34 public vectors (`vectors/hub-policy-v1.json`), `Hub Policy Passed` as a function,
  an exit status that says when the Hub's own verdict is not reproduced, and `--attestation-result` to replace the Hub's
  claim about signature and provenance with a local verification (`docs/hub-policy.md`,
  [brok#94](https://github.com/brokspace/brok/issues/94)).
- `brok-shard-check adapters`: language adapters for Rust (cargo check, Clippy, cargo-audit, tests), TypeScript (tsc, ESLint,
  npm audit, tests) and Python (Ruff, Bandit, pip-audit, pytest), plus Gitleaks and, for `--public-registry`, lockfile and
  install-time script rules (ruleset `brokspace-adapters` 1.0.0). Tools come from a pinned table (`rulesets/tools.json`: exact
  version, optional per-platform digest), start without a shell in a scrubbed environment with time and output limits, and
  their findings get stable ids (`<control>.<tool rule>`). A missing, unpinned or not-allowed tool makes its control
  `not_run`, never `passed`; tools that run package code need `--allow-execute` and belong in isolated CI
  (`docs/adapters.md`, [brok#91](https://github.com/brokspace/brok/issues/91)).
- The repository: the shared Brokspace branch flow, PR policy and CI. Work is tracked in the Shard Hub epic
  ([brok#101](https://github.com/brokspace/brok/issues/101)).
- The canonical tree hash, format `tree-v1` (`brok_shard_check::treehash`): a digest of the files of a directory
  that does not depend on the platform or the listing order, with length-prefixed framing, one documented exclusion
  (the root `.git`), no line ending or mode handling, and an error for any link. Specified in `docs/tree-hash.md`, with 44
  cross-implementation test vectors (`vectors/tree-hash-v1.json`) that pass in Rust and in an independent Node
  implementation (`vectors/verify.mjs`) ([brok#89](https://github.com/brokspace/brok/issues/89)).
- `brok-shard-check check <dir> [--profile default|public-registry]`, `digest` and `rules`: the Rust core of the checker
  and its result model (`passed`, `failed`, `not_run`, `not_applicable`, `error`; a mandatory control that did not
  pass can never give an overall pass). 33 rules in the public baseline ruleset `brokspace-baseline` 1.0.0
  (`rulesets/baseline.json`) cover the package (links, special files, names, limits), the manifest through the parser
  and validation of `brok-sdk` (schema, unknown fields, SemVer, paths, permissions, topics, build, releases,
  secrets), its consistency with the files (entrypoint, skills, platforms, build through a shell) and, in the
  `public-registry` profile, least privilege with a rationale and catalog metadata. Reports name the checker and
  ruleset versions and hold no local path, so the same input gives the same result. The package is only read:
  `build.command` and the entrypoint are never run ([brok#88](https://github.com/brokspace/brok/issues/88)).
- Report outputs: `check --format json` (schema 1.0, published as `schema/report.v1.schema.json`, field names and values as the Hub
  accepts evidence, with the checker and ruleset versions, tree and artifact digests, repository, commit and tag, and
  `limitations` in every report), `check --format sarif` (SARIF 2.1.0 for Code Scanning) and `sbom` (CycloneDX 1.6
  JSON, deterministic, with the dependency list declared `incomplete` until the language adapters exist), plus
  `--output`. Evolution rules for the schema are in `docs/report-schema.md`; the SBOM format is proposed in
  `docs/adr/0001-sbom-format.md` ([brok#92](https://github.com/brokspace/brok/issues/92)).
- The skill validator, `brok-shard-check skill <dir>` and the ruleset `brokspace-skills` 1.0.0: SKILL.md structure and
  frontmatter, name, description (at most 400 characters, the longest built-in is 314) and `agents/openai.yaml` short
  description (at most 80), broken or escaping links, binaries, hidden characters and comments, scripts and license in the
  public registry profile, and five heuristic rules (secrets, risky execution, downloads and installs, bypassing the user,
  tools missing from `allowed-tools`). Heuristic findings carry `heuristic: true`, and every report states that
  `passed` means no configured pattern matched, not that the skill is safe. Benign and malicious fixtures with expected
  findings. Report findings gained an optional `line` and `subject.kind` ([brok#90](https://github.com/brokspace/brok/issues/90)).

### Changed

- License: now MIT only (a single `LICENSE` file, `license = "MIT"` in the manifests); no release was published under MIT OR Apache-2.0 ([#17](https://github.com/brokspace/brok-shard-check/issues/17)).
- CI: the `Issue first` check (`issue / check`, not required) and its report. A pull request from a fork without a linked, approved issue fails the check, gets the `needs-issue` label and one comment; bots, release automation and maintainers are not checked ([brokspace/.github#41](https://github.com/brokspace/.github/issues/41)).
- Code owners: `.github/CODEOWNERS` now lists the `@brokspace/maintainers` team next to `@paulowdev`, with explicit rules for the sensitive paths. Advisory only: no ruleset requires code owner review ([brokspace/brok-shard-check#21](https://github.com/brokspace/brok-shard-check/issues/21)).
