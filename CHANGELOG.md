# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The repository: the shared Brokspace branch flow, PR policy and CI. Work is tracked in the Shard Hub epic
  ([brok#101](https://github.com/brokspace/brok/issues/101)).
- The canonical tree hash, format `tree-v1` (`brok_shard_check::treehash`): a digest of the files of a directory
  that does not depend on the platform or the listing order, with length-prefixed framing, one documented exclusion
  (the root `.git`), no line ending or mode handling, and an error for any link. Specified in `docs/tree-hash.md`, with 44
  cross-implementation test vectors (`vectors/tree-hash-v1.json`) that pass in Rust and in an independent Node
  implementation (`vectors/verify.mjs`) ([brok#89](https://github.com/brokspace/brok/issues/89)).
