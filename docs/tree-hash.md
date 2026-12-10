# Canonical tree hash, format `tree-v1`

A shard or a skill is a directory. Before anyone can verify it, two parties must compute the **same digest of the same
files**, whatever the operating system, the order a file system lists names in, or the tool that made the archive. This
page specifies that digest. The Rust implementation is `brok_shard_check::treehash`; the test vectors in
[`vectors/tree-hash-v1.json`](../vectors/tree-hash-v1.json) are the contract, and
[`vectors/verify.mjs`](../vectors/verify.mjs) is a second, independent implementation (Node, standard library only)
that passes them.

## Two digests, never mixed

| | Artifact digest | Tree digest (this page) |
|---|---|---|
| Covers | the bytes of one downloaded file (an archive, a binary) | the files of a directory, by path and content |
| Written | `sha256:<64 hex>` | `tree-v1:sha256:<64 hex>` |
| Answers | "is this the file the registry published?" | "are these the files the checker analysed?" |

The prefixes differ on purpose: a value of one kind can never be mistaken for the other. A report that names both
carries them in separate fields.

## Definition

Let the tree be the set of **regular files** below a root directory. Directories are not hashed: a directory without
files is not part of the tree.

1. **Paths.** The path of a file is its location relative to the root, with `/` between components. It is hashed as
   UTF-8 bytes and is **not normalized**: `é` as one code point and `e` plus a combining accent are two different
   paths, and `A` and `a` are two different paths. A path is refused (`invalid_path`) when it is empty, absolute,
   has an empty, `.` or `..` component (so a trailing slash is refused), contains a backslash or a control character
   (Unicode category Cc), or is not valid UTF-8.
2. **Exclusions.** Exactly one: an entry called `.git` at the root, whatever it is (a directory, a worktree file, a
   link), and everything below it. Nothing else is excluded: `.gitignore`, `node_modules/` and `target/` are files of
   the tree if they are there. Hash the tree that ships, not a working copy.
3. **Order.** Files are sorted by the bytes of their whole path, ascending. (So `a.txt` sorts before `a/b`, because `.`
   is 0x2e and `/` is 0x2f.)
4. **Framing.** The hashed stream is

   ```text
   stream = "brok-tree-v1" 0x00  ||  u64be(N)  ||  record(1) || ... || record(N)
   record = u64be(len(path))  ||  path  ||  u64be(len(content))  ||  sha256(content)
   ```

   `u64be` is an unsigned 64-bit integer, big endian. `sha256(content)` is the 32 raw bytes. Every variable part is
   preceded by its length, so no path and content pair can be shifted into another (`ab` holding `c` and `a` holding
   `bc` differ), and the count and the per-file digests make the records fixed in size after the path.
5. **Digest.** `tree-v1:sha256:` followed by the lowercase hex of `sha256(stream)`. The empty tree is valid.

## What is deliberately not in the digest

- **Line endings.** Content is hashed as it is: `one\n` and `one\r\n` have different digests. No normalization is
  applied, because a normalization that differs between two implementations is a verification failure. A checkout that
  rewrites line endings (`core.autocrlf`) does not have the digest of the published files: hash the extracted release
  or archive, not a working copy.
- **File mode and ownership.** The executable bit, owner, group and times are not hashed: a file system without them
  (Windows) must produce the same digest as one with them. The artifact digest covers an archive byte for byte, and
  the installer sets the mode of the entrypoint itself.
- **Empty directories.** Not part of the tree (git has the same rule).

## Symbolic links and special files

A symbolic link, a Windows junction or reparse point, a device, a socket or a FIFO **has no digest**: hashing a tree
that contains one is an error (`unsupported_entry`). A link is never followed, because the file it points to is outside
the tree and can change after it was hashed. The one exception is the excluded root `.git`, which is skipped before its
kind is looked at.

A path that is a file and also holds other files (`a` and `a/b`) is an error (`path_conflict`), and so is the same
path twice (`duplicate_path`).

## Limits

Hashing reads untrusted input, so an implementation takes limits. They are not part of the format: a tree inside the
limits has the same digest whatever they are. The defaults of this crate, and what exceeding them reports
(`limit_exceeded`):

| Limit | Default |
|---|---|
| files | 20 000 |
| size of one file | 256 MiB |
| total size | 1 GiB |
| path depth | 32 components |
| path length | 1024 bytes |

## Errors

Codes are stable, and the vectors name them: `unsupported_entry`, `invalid_path`, `duplicate_path`, `path_conflict`,
`limit_exceeded` (and `io` for an unreadable directory, which is not a property of the tree). A tree with several
faults may report any of them; each error vector has one fault.

## Versioning

The format name is in every digest. A change to anything above (exclusions, framing, order, path rules) is a new format,
`tree-v2`, written next to this one; `tree-v1` digests keep their meaning forever, and a verifier chooses the
algorithm from the prefix. The vectors file is append-only for `tree-v1`.

## Using the vectors in another implementation

Each vector lists `entries` in no particular order (`path` or `path_hex`; `kind` `file`, `dir`, `symlink` or `other`;
`content`, `content_hex` or `content_repeat`), optional `limits` (`max_files`, `max_file_bytes`, `max_total_bytes`,
`max_depth`, `max_path_bytes`) and `expect`: either `{ "digest": ... }` or `{ "error": <code> }`. Build the entries,
compute, compare. The Rust test also writes the vectors marked `on_disk` to a temporary directory and hashes that.

To check the TypeScript or any other implementation, port `treeHash` from `vectors/verify.mjs` (about sixty lines) or
call it, and run the same file.
