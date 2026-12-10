# The checker predicate `https://brokspace.org/shard-check/v1`

The trusted release workflow signs this predicate about the released artifact (`actions/attest` with
`predicate-type: https://brokspace.org/shard-check/v1`). `brok-shard-check predicate --report report.json [--sbom bom.json]`
writes it. The statement's **subject** is the artifact, so the artifact digest is bound by the signature.

```json
{
  "checker":  { "name": "brok-shard-check", "version": "0.1.0" },
  "ruleset":  { "id": "brokspace-baseline", "version": "1.0.0", "profile": "public-registry" },
  "verdict":  "passed",
  "subject":  { "kind": "shard", "name": "acme/tool", "version": "1.2.3", "treeDigest": "tree-v1:sha256:..." },
  "report":   { "schemaVersion": "1.0", "digest": "sha256:..." },
  "sbom":     { "format": "CycloneDX", "specVersion": "1.6", "digest": "sha256:..." },
  "source":   { "artifactDigest": "sha256:...", "repository": "owner/repo", "commit": "...", "tag": "v1.2.3" },
  "limitations": ["..."]
}
```

## What binds what

| Bound | By |
|---|---|
| artifact digest | the in-toto statement's `subject` (signed) |
| source digest | `subject.treeDigest`, the `tree-v1` digest of the package folder (see `tree-hash.md`) |
| repository, commit, workflow identity, issuer | the Fulcio certificate of the signature (verified by `verify-attestation`), and `source` as the workflow stated it |
| checker and ruleset version, verdict | the predicate |
| report and SBOM | `report.digest` and `sbom.digest`: SHA-256 of the exact bytes of the files published next to the artifact |
| timestamp | the transparency log's integrated time (`signedAt` in `verify-attestation`) |

`verify-attestation --predicate-type https://brokspace.org/shard-check/v1` verifies the signature and returns the predicate
in `result.predicate`; a consumer then compares `report.digest` with the report file it downloaded.

## What it does not say

The predicate is as trustworthy as the workflow that signed it: it says **a trusted workflow ran this checker on this tree and
got this verdict**. It does not say the shard is safe (see `limitations`), that the tree is what the artifact contains (the
checker reads a folder, the artifact is its tarball: the release template builds the tarball from that folder), or that the
tool pins of the adapters were honoured unless the adapters report is also bound.

Compatibility: fields are added, never changed in meaning; a change of meaning is a new predicate type version.
