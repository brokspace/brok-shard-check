# What `brok-shard-check` checks

`brok-shard-check check <directory>` reads a shard package and reports, rule by rule, what it found. It **never runs
anything from the package**: `build.command`, the entrypoint, install scripts and test commands are read as text. It
follows no link, uses no network, and reads at most the limits of [`tree-hash.md`](tree-hash.md) (20 000 files, 256 MiB
per file, 1 GiB, 32 levels). Two runs on the same files with the same checker and ruleset versions give the same report:
a report holds no clock, no environment and no local path.

```sh
brok-shard-check check ./my-shard                         # default profile: is this a valid package?
brok-shard-check check ./my-shard --profile public-registry
brok-shard-check digest ./my-shard                        # tree-v1:sha256:...
brok-shard-check rules --profile public-registry          # the rules of a profile
```

Exit status of `check`: `0` passed, `1` failed, `3` error, `4` not run (`2` is a usage error).

## Result states

Every rule of the profile reports one status per outcome:

| Status | Meaning |
|---|---|
| `passed` | the rule ran and found nothing wrong |
| `failed` | the rule ran and found a problem (one finding per problem, with the location) |
| `not_run` | the rule could not run, for a stated reason: a missing tool, or something it depends on failed (for example, the manifest could not be parsed) |
| `not_applicable` | the rule does not apply to this package (for example entrypoint rules for a skills-only shard) |
| `error` | the rule tried to run and could not finish (for example a directory that cannot be read) |

**Every rule of a profile is mandatory.** The overall `verdict` is `passed` only when no rule is `failed`, `error` or
`not_run`; the worst status wins (`failed`, then `error`, then `not_run`). A tool that is not installed is `not_run`,
never a quiet pass. `passed` means "no configured rule matched", and the report says so in its `limitations`: it is not a
claim that the shard is safe.

## Rules and profiles

The ruleset is data, in [`rulesets/baseline.json`](../rulesets/baseline.json): id, title, severity, rationale and
remediation of each rule, and the profiles that include it. A report names the ruleset id and version it ran with.

- **`default`**: a valid package that is safe to read: no links or special files, sizes and names within limits, a
  manifest that matches the schema of `brok-sdk` (unknown fields, SemVer, name, paths, permissions, topics, build and
  releases), entrypoint, skills and platform keys consistent with the files, no build through a shell, no permissions on
  a skills-only shard.
- **`public-registry`**: `default` plus what the public registry asks: the executable inside the package (the registry
  installs packages as they are and never builds), least privilege (no write access to the whole workspace, no shell, no
  subscription to every topic), a `purpose` that explains network, programs, environment variables, secrets or writes, and
  a description, license, repository and `brok` range.

Manifest rules are the ones of `brok-sdk`, not copies of them: the checker calls its parser and `validate()`, and maps
each message to a rule id (anything it does not recognise is `manifest.other`). `permissions.secrets`, which the SDK does
not know yet, is read beside the manifest as `brok` does.

## Changing the ruleset

A result must be reproducible by ruleset version. So:

- A rule added, removed, or changed in what it accepts or rejects bumps the ruleset `version` (minor for a new rule or a
  stricter one that a profile opts into, major when a package that passed under the previous major could now fail in an
  existing profile). The `since` field of a rule records where it started.
- A rule id never changes meaning. A rule that is replaced gets a new id.
- A new rule in `default` is a major bump, because it can fail packages that passed before.
- Editing a message does not bump the version; ids, severities, statuses and profiles are the contract.

## Not here yet

Reports as JSON, SARIF and SBOM, the skill validator, language adapters and attestation verification are tracked in
[brok#92](https://github.com/brokspace/brok/issues/92), [#90](https://github.com/brokspace/brok/issues/90),
[#91](https://github.com/brokspace/brok/issues/91) and [#94](https://github.com/brokspace/brok/issues/94). External
tools, when adapters bring them, are pinned and run without a shell, and a missing one is `not_run`.
