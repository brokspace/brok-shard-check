# Report outputs

One result, four views. All are produced from the same `Report`, so they cannot disagree.

| Command | Output | For |
|---|---|---|
| `check <dir>` | text | a person at a terminal |
| `check <dir> --format json` | JSON, [`schema/report.v1.schema.json`](../schema/report.v1.schema.json) | the Hub, the CI action, any tool |
| `check <dir> --format sarif` | SARIF 2.1.0 | GitHub Code Scanning |
| `sbom <dir>` | CycloneDX 1.6 JSON ([ADR 0001](adr/0001-sbom-format.md)) | supply chain evidence |

`--output FILE` writes to a file instead of the standard output. The exit status does not depend on the format.

## What every report states

- `checker` and `ruleset` (id, version, profile): the same input with the same two versions gives the same result.
- `subject.treeDigest`: the canonical [tree hash](tree-hash.md) of the package, and `provenance.artifactDigest`: the
  digest of the published artifact, when the caller gives it (`--artifact-digest`). They are two different things and
  have different prefixes. `provenance` also carries `repository`, `commit` and `tag` (`--repository`, `--commit`,
  `--tag`). The checker checks the **shape** of these values and repeats them; it does not verify that they are true: an
  attestation does that.
- `verdict` and, per rule, `findings` with `ruleId`, `severity`, `status`, `message` and `location`. The field names
  and values match what the Hub accepts as evidence (`ruleId`, `severity` info to critical, `status` of the five states,
  at most 500 findings, messages up to 1000 characters). `passed` never comes with a `failed`, `error` or `not_run`
  finding.
- `limitations`: what the result does not say. It is part of the schema (required, not empty), and a consumer should
  show it next to the verdict. `passed` means no configured rule matched; it is never a claim that the package is safe.

## JSON schema evolution

`schemaVersion` is `MAJOR.MINOR`.

- **Minor** (1.0 to 1.1): only additions that a reader of 1.0 can ignore: a new optional field, a new rule id, a new
  value of `profile`. The published schema for each minor is replaced in place; it lists the fields of that minor
  with `additionalProperties: false`, so a producer is checked strictly.
- **Major**: anything else: removing or renaming a field, changing its meaning or type, a new value of `status`,
  `severity` or `verdict` (a reader may switch on them), or making an optional field required. A new major gets a new
  schema file (`report.v2.schema.json`); the old one stays, and the checker can still write the old major with a flag for
  one release cycle.
- **Consumers must ignore fields they do not know** and must read `schemaVersion` first. Findings are keyed by
  `ruleId`; ids never change meaning (see [`checks.md`](checks.md)).
- A change of what a rule accepts is a **ruleset** version change, not a schema change.

## SARIF

Only `failed` findings are results (Code Scanning shows them as alerts); `error` and `not_run` rules are tool
execution notifications and make `executionSuccessful` false for an `error`, so they are not lost. Each result has a
location (the manifest, line 1, when the finding has no file), a `ruleIndex` into the driver rules, and a level from the
severity: critical and high are `error`, medium `warning`, low and info `note`. Rules carry `help` (the remediation) and
`security-severity`. Upload with `github/codeql-action/upload-sarif`.

The SARIF log is validated against the OASIS 2.1.0 schema in CI. GitHub's own upload validation (sizes, limits on
results and rules) is a property of the live service: run the first upload of a real package before relying on it.

## SBOM

CycloneDX 1.6: the shard as `metadata.component` (tree digest in `properties`, artifact SHA-256 in `hashes` when known,
license, repository), the prebuilt binaries of `releases` as `file` components with their SHA-256, and a composition
that marks the dependency list `incomplete` until the language adapters exist. No timestamp and no serial number: the
same input gives the same bytes.
