# AGENTS.md

Operating guide for coding agents and contributors working in `brokspace/brok-shard-check`: the public checker that
shard and skill authors, the CLI and the Shard Hub run to get the same answer from the same rules
([ADR 0011](https://github.com/brokspace/brok/blob/staging/docs/adr/0011-brok-shard-check-as-a-separate-rust-project.md),
epic brokspace/brok#101).

Rules that must hold:

- **No code of the checked package is ever executed** by `check`, `skill` and `sbom`. `build.command`, install scripts and
  entrypoints are read, never run. The one exception is `adapters --allow-execute` (build scripts, tests, lint
  configuration), off by default and meant for an isolated CI job; never add execution anywhere else. A new check that needs a tool runs a pinned program without a shell, and reports `not_run` when it is missing.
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
src/predicate.rs       the predicate the release workflow signs (docs/predicate.md)
src/workflows.rs       lint of GitHub workflows: untrusted PRs vs trusted releases (docs/action.md)
action.yml, templates/ the GitHub Action and the workflow templates (docs/action.md)
src/policy.rs          the Hub installation policy reproduced locally (docs/hub-policy.md)
src/adapters/          language adapters: pinned external tools, parsers, normalized findings (docs/adapters.md)
src/checks.rs          the rules for shards; src/skills.rs the skill validator and its heuristics
src/pockets.rs         Pocket Contexts, re-implemented against brok's vectors (vectors/pockets: copy, never edit)
rulesets/              the public rulesets (data): baseline.json for shards, skills.json for skills, hub-policy.json (the Hub's), adapters.json (controls of the language adapters) and tools.json (their tool pins)
