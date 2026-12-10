## What and why

<!-- What does this change and which problem does it solve? Link the issue: "Closes #123" or "Refs brokspace/brok#88". -->

## Evidence it works

<!-- Commands run (fmt, clippy, tests) and their results, new tests, before/after output. -->

## Risk

<!--
- Door: two-way (easy to revert) or one-way (report schema, tree hash format, rule ids, public API)?
- Blast radius: who or what breaks if this is wrong? A changed rule changes verdicts: bump the ruleset version.
-->

## Checklist

- [ ] Targets `staging`; PR title follows Conventional Commits (`feat(check): ...`, `fix(treehash): ...`)
- [ ] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` pass
- [ ] User-visible changes are in `CHANGELOG.md` (Unreleased) and the docs
- [ ] Schema, rule id and tree hash changes follow the evolution rules in `docs/`
- [ ] Written with a coding agent? Its commits carry a `Co-Authored-By:` trailer, and a human read the diff
