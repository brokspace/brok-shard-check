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
| [`docs/tree-hash.md`](docs/tree-hash.md) | The canonical tree hash `tree-v1`: specification, and [test vectors](vectors/tree-hash-v1.json) that Rust and an independent Node implementation both pass |

`brok_shard_check::treehash::hash_dir(path, &Limits::default())` returns the digest of a directory
(`tree-v1:sha256:...`); it follows no link and never runs anything it reads.

## License

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
