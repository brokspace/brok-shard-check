# Language adapters

`brok-shard-check adapters <dir>` runs mature external tools for Rust, TypeScript and Python packages and normalizes what
they say into the same result model as `check`. The checker decides nothing the tools do not say.

```sh
brok-shard-check adapters ./my-shard                         # language detected from the project files
brok-shard-check adapters ./my-shard --language python --public-registry --format sarif -o adapters.sarif
brok-shard-check adapters ./my-shard --allow-execute         # isolated CI only: see below
brok-shard-check rules --adapters --profile rust             # the controls of a profile
```

Exit status as `check`: 0 passed, 1 failed, 3 error, 4 not run, 2 usage.

## The controls (ruleset `brokspace-adapters` 1.0.0, `rulesets/adapters.json`)

| Language | Control | Tool | Runs package code |
|---|---|---|---|
| Rust | `rust.check`, `rust.clippy` | `cargo check`, `cargo clippy` | yes (build scripts, proc macros) |
| | `rust.audit` | `cargo audit` (RustSec) | no (reads `Cargo.lock`, needs the advisory database) |
| | `rust.test` | `cargo test` | yes |
| TypeScript | `ts.tsc` | `tsc --noEmit` | no |
| | `ts.eslint` | `eslint` | yes (loads the package's configuration) |
| | `ts.audit` | `npm audit` | no (asks the npm registry) |
| | `ts.test` | `npm test --ignore-scripts` | yes |
| Python | `py.ruff`, `py.bandit` | Ruff, Bandit | no |
| | `py.audit` | `pip-audit` on a fully pinned `requirements.txt` | no (asks a vulnerability service) |
| | `py.test` | `pytest` | yes |
| all | `cross.secrets` | Gitleaks, redacted | no |
| `--public-registry` | `cross.lockfile`, `cross.install-scripts` | native | no |

Java (SpotBugs) and Go (`govulncheck`) are follow-ups. License/SPDX is a rule of the baseline (`meta.license`); unexpected
executables are not covered by the adapters yet.

## Rules that hold

- **A missing tool is `not_run`, never `passed`.** So is a tool at another version than its pin, a tool whose executable
  does not match a pinned digest, and a tool that runs package code when execution was not allowed. The overall result is
  then never `passed`. Each of those has a test per adapter.
- **Pinned tools.** `rulesets/tools.json` lists each tool with an `exact` version (or `min` for toolchains that come with the
  platform) and optionally the SHA-256 of the executable per platform. The tool is found by file name in the absolute
  directories of `PATH` (the package directory is never searched) or given with `--tool id=/absolute/path`; its version is
  asked and compared before anything is run. `--pins FILE` replaces the table with a file you control, never one from the
  package. Registry installs (pip, npm, cargo) are pinned by version and verified by the registry's integrity; a digest can be
  pinned for tools installed from a release archive.
- **No shell, scrubbed environment, limits.** Tools start directly (`argv`, never `sh -c`), with an empty environment plus
  `PATH`, `HOME`, `LANG`, the Rust, Node and Python toolchain locations and whatever you name with `--pass-env`. Tokens, keys
  and `GITHUB_*` are not passed on. Each tool has a time limit (`--timeout`, 600 s) and an output limit (32 MiB; more makes
  the control an `error`: findings may be missing).
- **Package code runs only with `--allow-execute`.** `cargo check` runs build scripts, tests run the tests, ESLint loads the
  package's configuration. The checker cannot sandbox that: run it in an isolated CI job, without production secrets, and never
  in a Hub backend. Without the flag those controls are `not_run` and say why.
- **Findings are normalized**: `ruleId` is `<control>.<the tool's rule>` (`rust.clippy.needless_return`,
  `py.ruff.E501`, `rust.audit.RUSTSEC-2024-0001`, `ts.audit.GHSA-xxxx`), severity is mapped from the tool's own, locations are
  relative to the package (a diagnostic about a dependency is not reported), and no matched secret is ever copied: a
  Gitleaks finding carries only the description of the rule.
- Output a parser cannot read, or a tool that fails without saying why, is an `error`, not an empty list.

A passing control means the tool found nothing. It is not a claim that the package is safe.
