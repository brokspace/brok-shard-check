# AGENTS.md

Operating guide for coding agents and contributors working in `brokspace/brok-shard-check`: the public checker that
shard and skill authors, the CLI and the Shard Hub run to get the same answer from the same rules
([ADR 0011](https://github.com/brokspace/brok/blob/staging/docs/adr/0011-brok-shard-check-as-a-separate-rust-project.md),
epic brokspace/brok#101).

Rules that must hold:

- **No code of the checked package is ever executed.** `build.command`, install scripts and entrypoints are read, never
  run. A new check that needs a tool runs a pinned program without a shell, and reports `not_run` when it is missing.
- **Deterministic.** The same input, checker version and ruleset version give the same result. No clock, network or
  environment in a deterministic control.
- **`passed` is never stronger than what ran.** A mandatory control that is `failed`, `not_run` or `error` can never
  produce an overall pass.
- **Untrusted input has limits** (entries, depth, file and total size, time) from the first version.
- **No second rule set.** Manifest rules live in `brok-sdk`; do not copy them here.
- A rule id, a report field or the tree hash format never changes meaning silently: bump the ruleset, schema or
  format version and say so in `CHANGELOG.md`.

## Layout

```text
src/treehash.rs        the canonical tree hash (docs/tree-hash.md)
src/attest/            offline verification of Sigstore bundles (docs/attestation.md); self-contained, copied into brok
src/policy.rs          the Hub installation policy reproduced locally (docs/hub-policy.md)
src/checks.rs          the rules for shards; src/skills.rs the skill validator and its heuristics
rulesets/              the public rulesets (data): baseline.json for shards, skills.json for skills, hub-policy.json (the Hub's)
schema/                the JSON report schema
tests/skill-fixtures/    benign and malicious skills with expected findings
vectors/               cross-implementation test vectors and the independent Node check (vectors/verify.mjs)
tests/                 integration tests, including the vectors against the Rust implementation
docs/                  specifications
```

The vectors file is append-only for a format version. To add a vector, add it to the file without `expect`, run
`BROK_TREE_VECTORS_DIGESTS=digests.json cargo test --test tree_hash_vectors` (it writes the digests the Rust code
computes), copy the new `expect` in, and confirm `node vectors/verify.mjs` agrees: the Node script is the independent
check, so never take an expectation from one implementation only.

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
node vectors/verify.mjs
```

## Conventions

- Commit messages and PR titles follow Conventional Commits. End commits made with an agent with a `Co-Authored-By:`
  trailer.
- No em-dashes in prose. Public items have doc comments.
- Every user-visible change goes under `Unreleased` in `CHANGELOG.md`.

## Git workflow

Every change reaches `main` through `staging`, the default branch:

```text
your branch --PR, squash--> staging --release PR, merge commit--> main --> tag
```

Branch from `origin/staging`, open the PR against `staging`, turn on auto-merge (`gh pr merge --auto --squash`). Never
push to `staging` or `main`, and never merge with `--admin`.
