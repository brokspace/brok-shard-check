# 0001. CycloneDX 1.6 JSON as the canonical SBOM format

- **Status**: Proposed (decision requested from the maintainer in [brok#92](https://github.com/brokspace/brok/issues/92); implemented so a change is one module)
- **Date**: 2026-12-10

## Context

The checker emits one software bill of materials per package, which the Hub stores as evidence and an attestation can
bind to. The choices are SPDX (2.3 JSON) and CycloneDX (1.6 JSON). One canonical format keeps verification simple;
converting to the other is a tool's job, not the checker's.

## Decision

CycloneDX 1.6, JSON, as `brok-shard-check sbom`.

- It describes a **component and its parts** directly: the shard as `metadata.component` with `hashes`, `licenses`
  (as an SPDX expression), `externalReferences` and free `properties` (the tree digest of
  [`tree-hash.md`](../tree-hash.md) has no standard field, and `properties` is the place for it).
- It has a first-class way to say a list is not complete (`compositions` with aggregate `incomplete`), which this
  checker needs: until the language adapters (brokspace/brok#91) read lockfiles, the BOM lists the shard and its
  prebuilt binaries only.
- It is deterministic without a timestamp or a random serial number, both optional in CycloneDX. SPDX requires a creation
  time and a document namespace, which makes byte-for-byte reproducible output need workarounds.
- Attestations can carry either (`https://cyclonedx.org/bom` is a registered predicate type), and GitHub's
  `attest-sbom` accepts both.

## Alternatives considered

- **SPDX 2.3 JSON**: the format GitHub's dependency graph exports, and strong in license compliance. Its mandatory
  creation info and namespace fight reproducibility, and it describes files and packages in a graph that is heavier than
  what a shard needs. A converter to SPDX can be added without changing the checker's result model.
- **Both**: twice the surface to test and to keep identical, for no consumer yet.

## Consequences

- The BOM is validated against the official CycloneDX 1.6 schema in CI.
- Changing the format later is an output change, not a result-model change: the report, the tree digest and the rules do
  not depend on it.
