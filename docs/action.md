# The GitHub Action and the two kinds of workflow

Public certification needs a trusted CI run: a report a publisher supplies is not evidence. So the work is split in two.

| | Untrusted analysis | Trusted release |
|---|---|---|
| Template | [`templates/shard-check.yml`](../templates/shard-check.yml) | [`templates/release.yml`](../templates/release.yml) |
| Trigger | `pull_request` (also from forks), push to the default branch | a version tag only |
| Secrets | none | none needed; the token and the OIDC identity are enough |
| Token | `contents: read` | `contents: write`, `id-token: write`, `attestations: write`, on the one job |
| Never | `pull_request_target`, signing, adapters with `allow-execute` for forks | running on a pull request |
| Produces | reports for reviewers (artifact), nothing certified | the artifact, an SBOM, SLSA provenance, the checker predicate: signed, keyless |

`brok-shard-check lint-workflows .github/workflows` checks a repository's workflows against that split (pinned actions,
minimal permissions, no secrets or signing for pull requests, no `pull_request_target` or `workflow_run` with a checkout, no
script injection from titles or branch names, a timeout on every job, `persist-credentials: false`). The shipped templates
pass it, and the tests show each way a malicious pull request could reach a secret is refused.

## The action

```yaml
- uses: brokspace/brok-shard-check@bd8575d325e5fdf9860e1925580bd99219a73318 # v0.2.0
  with:
    path: dist/pkg               # the package that would be published (shard.json and the program it runs), or, with kind: skill, a skill folder
    profile: public-registry
    adapters: none               # rust | typescript | python | none
    allow-execute: "false"       # only in an isolated job without secrets
    artifact-digest: sha256:...  # repeated in the report, not verified
    fail-on: not-passed          # failed | never
```

Point `path` at the **built package**, not at the source tree: a native shard has no program in its repository, and the checker reports that as `entrypoint.in-package`. (`brok-shard-template` found this the first time the template ran on a real repository.)

It builds the checker from its own source (`cargo build --locked` in `github.action_path`), so the commit you pin is the
code that runs and no binary is downloaded. It needs a Rust toolchain on the runner (GitHub-hosted Ubuntu has one). It uses
no third-party action. Inputs reach its script only as environment variables. Outputs: `verdict`, `report`, `sarif`, `sbom`,
`predicate`, `tree-digest`; files in `output-dir` (`report.json`, `report.sarif`, `sbom.cdx.json`, `predicate.json`, and the
`adapters-report.*` when adapters ran). The step fails unless the verdict is `passed` (`fail-on`), after writing the files.

## Pinning and updates

Pin the action and every other action by commit SHA with the version in a comment, and let Dependabot propose updates
(`package-ecosystem: github-actions`): a pin moves only through a reviewed pull request.

## Limits, and what the action cannot do

- **Time**: set `timeout-minutes` on every job (the linter requires it); each adapter tool also has `--timeout`.
- **Output and files**: the checker has its own limits (files, bytes, depth) and each tool's output is capped.
- **CPU, memory, disk, network**: a composite action cannot enforce them. The runner is the boundary: a GitHub-hosted runner is
  a fresh VM with its own limits. For network egress control use a runner-level policy; the analysis workflow needs only the
  crates.io index for the build and, for the adapters' audits, the advisory databases.
- The adapters' tools that run package code (`allow-execute`) are not sandboxed by the checker: that is the isolated job's
  job, which is why the template leaves them off.

## The attestations of the release workflow

Three statements about the artifact digest, all signed with the workflow's Sigstore identity (verify them offline with
[`verify-attestation`](attestation.md)):

1. SLSA provenance (`actions/attest-build-provenance`): repository, commit, workflow, ref, runner.
2. The checker predicate ([`predicate.md`](predicate.md)): checker and ruleset version, verdict, tree digest, report and SBOM digests.
3. The SBOM (`actions/attest-sbom`).

## End-to-end demo and the untrusted-PR test (brokspace/brok#93)

- `.github/workflows/release-demo.yml` runs the trusted side on every push to `staging` and `main` (never on a pull
  request): it packages `tests/fixtures/valid-process`, runs the action, signs SLSA provenance and the checker predicate
  with GitHub Artifact Attestations, then verifies both bundles offline with `verify-attestation` (pinned repository,
  workflow, commit and ref) and fails unless each field below matches what the run itself knows.
- `.github/workflows/action-test.yml` is the untrusted side: it runs for pull requests, has no `id-token` permission
  and references no secret, and a step asserts at run time that no OIDC token was issued to it, so pull request code
  can neither sign nor post evidence to the Hub (which accepts only OIDC tokens of `TRUSTED_WORKFLOWS`).
- `tests/workflows.rs` lints every shipped workflow, checks the demo never triggers on a pull request, and proves that
  each way a malicious pull request could reach a secret (`pull_request_target` or `workflow_run` with a checkout, a
  `secrets.*` read, `secrets: inherit`, signing permissions, mutable action tags, script injection, persisted
  credentials) is a finding of `lint-workflows`.

| Field of brok#93 | Bound by | Checked in the demo |
|---|---|---|
| artifact digest | the statement's signed subject | `subjectDigest` and `source.artifactDigest` equal the tarball's SHA-256 |
| source digest | `subject.treeDigest` | equals `brok-shard-check digest` of the package |
| repository, commit | Fulcio certificate and `source` | both equal `GITHUB_REPOSITORY` and `GITHUB_SHA` |
| workflow identity, issuer | Fulcio certificate | `.github/workflows/release-demo.yml`, `https://token.actions.githubusercontent.com` |
| checker and ruleset version | predicate | `checker.version` equals `Cargo.toml` |
| SBOM and report refs | `report.digest`, `sbom.digest` | equal the SHA-256 of the files written |
| verdict | predicate | `passed` |
| timestamp | transparency log integration time | `signedAt` is set |

## Where the action lives

The issue asks for a repository `brokspace/brok-shard-action`. The action is the root `action.yml` of this repository for
now, so it is versioned with the checker it builds and needs no second pipeline. Moving it later is a copy of `action.yml`
plus a `cargo install --locked --git ... --rev` step; the maintainer decides whether a separate repository is worth it.

## What is not here

Reporting the evidence to the Shard Hub from the release workflow (`POST .../versions/{version}/evidence`, authenticated with
the workflow's OIDC token whose audience is the Hub URL) is not implemented: the Hub is not live, so there is nothing to
test it against. The contract is the Hub's public OpenAPI document.
