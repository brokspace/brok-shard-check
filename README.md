<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/brokspace-on-dark.svg">
    <img src=".github/assets/brokspace.svg" alt="Brokspace" height="44">
  </picture>
</p>

# brok-shard-check

Reproducible checks for [Brokspace](https://github.com/brokspace/brok) shards and skills. Work in progress: see the
Shard Hub epic, [brok#101](https://github.com/brokspace/brok/issues/101).

## What exists

| | |
|---|---|
| [`docs/checks.md`](docs/checks.md) | `brok-shard-check check`: the rules, profiles and result states; nothing in the package is ever run |
| [`docs/skill-validator.md`](docs/skill-validator.md) | `brok-shard-check skill`: the SKILL.md rules, with the limits of its heuristics spelled out |
| [`docs/report-schema.md`](docs/report-schema.md) | JSON (with a [published schema](schema/report.v1.schema.json)), SARIF and CycloneDX SBOM outputs, and how the schema may change |
| [`rulesets/baseline.json`](rulesets/baseline.json) | The public, versioned baseline ruleset |
| [`docs/action.md`](docs/action.md) | The GitHub Action (`action.yml`), the untrusted-PR and trusted-release workflow templates, and `lint-workflows` |
| [`docs/predicate.md`](docs/predicate.md) | The signed checker predicate `https://brokspace.org/shard-check/v1` and what binds what |
| [`docs/attestation.md`](docs/attestation.md) | `brok-shard-check verify-attestation`: offline verification of a Sigstore / GitHub attestation against a pinned root, and what passing does not mean |
| [`docs/hub-policy.md`](docs/hub-policy.md) | `brok-shard-check policy`: the Hub's public installation ruleset reproduced locally, with public vectors |
| [`docs/adapters.md`](docs/adapters.md) | `brok-shard-check adapters`: Rust, TypeScript and Python tools, pinned, normalized; a missing tool is `not_run` |
| [`docs/tree-hash.md`](docs/tree-hash.md) | The canonical tree hash `tree-v1`: specification, and [test vectors](vectors/tree-hash-v1.json) that Rust and an independent Node implementation both pass |

```sh
brok-shard-check check ./my-shard --profile public-registry
brok-shard-check check ./my-shard --format sarif -o shard.sarif   # or json
brok-shard-check sbom ./my-shard -o bom.json
brok-shard-check skill ./skills/my-skill
brok-shard-check digest ./my-shard
brok-shard-check verify-attestation --bundle b.sigstore.json --artifact ./bin --repository owner/repo
brok-shard-check policy --input install.json
brok-shard-check adapters ./my-shard --public-registry
```

`brok_shard_check::treehash::hash_dir(path, &Limits::default())` returns the digest of a directory
(`tree-v1:sha256:...`); it follows no link and never runs anything it reads.

## License

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
