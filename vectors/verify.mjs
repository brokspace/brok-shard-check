// An independent implementation of the `tree-v1` tree hash (docs/tree-hash.md), written only from the specification,
// that checks vectors/tree-hash-v1.json. It uses nothing but Node's standard library, so the Hub (TypeScript) can copy
// `treeHash` as it is. Run: node vectors/verify.mjs [path to the vectors file]
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DEFAULT_LIMITS = {
  max_files: 20000,
  max_file_bytes: 256 * 1024 * 1024,
  max_total_bytes: 1024 * 1024 * 1024,
  max_depth: 32,
  max_path_bytes: 1024,
};

class TreeError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const u64be = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};

/** @param {Buffer} raw */
function checkPath(raw, limits) {
  let path;
  try {
    path = new TextDecoder('utf-8', { fatal: true }).decode(raw);
  } catch {
    throw new TreeError('invalid_path', 'not valid UTF-8');
  }
  if (path === '') throw new TreeError('invalid_path', 'empty');
  if (raw.length > limits.max_path_bytes) throw new TreeError('limit_exceeded', 'path too long');
  if (path.startsWith('/')) throw new TreeError('invalid_path', 'absolute');
  if (path.includes('\\')) throw new TreeError('invalid_path', 'backslash');
  // Control characters: Unicode category Cc (C0, DEL and C1).
  if (/\p{Cc}/u.test(path)) throw new TreeError('invalid_path', 'control character');
  const parts = path.split('/');
  for (const part of parts) {
    if (part === '') throw new TreeError('invalid_path', 'empty component');
    if (part === '.' || part === '..') throw new TreeError('invalid_path', 'dot component');
  }
  if (parts.length > limits.max_depth) throw new TreeError('limit_exceeded', 'path too deep');
  return path;
}

/**
 * @param {{path: Buffer, kind: 'file'|'dir'|'symlink'|'other', content: Buffer}[]} entries
 * @returns {string} `tree-v1:sha256:<hex>`
 */
export function treeHash(entries, limitOverrides = {}) {
  const limits = { ...DEFAULT_LIMITS, ...limitOverrides };
  const files = [];
  const dirs = new Set();
  let total = 0;
  for (const entry of entries) {
    const path = checkPath(entry.path, limits);
    if (path === '.git' || path.startsWith('.git/')) continue;
    if (entry.kind === 'symlink' || entry.kind === 'other') throw new TreeError('unsupported_entry', path);
    if (entry.kind === 'dir') {
      dirs.add(path);
      continue;
    }
    if (files.length >= limits.max_files) throw new TreeError('limit_exceeded', 'too many files');
    if (entry.content.length > limits.max_file_bytes) throw new TreeError('limit_exceeded', 'file too large');
    total += entry.content.length;
    if (total > limits.max_total_bytes) throw new TreeError('limit_exceeded', 'total too large');
    files.push({ path: Buffer.from(path, 'utf8'), content: entry.content });
  }
  files.sort((a, b) => Buffer.compare(a.path, b.path));
  const seen = new Set();
  for (const file of files) {
    const key = file.path.toString('utf8');
    if (seen.has(key)) throw new TreeError('duplicate_path', key);
    seen.add(key);
  }
  for (const key of seen) {
    if (dirs.has(key)) throw new TreeError('path_conflict', key);
    for (const other of seen) if (other.startsWith(key + '/')) throw new TreeError('path_conflict', key);
  }
  const hash = createHash('sha256');
  hash.update(Buffer.from('brok-tree-v1\0', 'latin1'));
  hash.update(u64be(files.length));
  for (const file of files) {
    hash.update(u64be(file.path.length));
    hash.update(file.path);
    hash.update(u64be(file.content.length));
    hash.update(createHash('sha256').update(file.content).digest());
  }
  return `tree-v1:sha256:${hash.digest('hex')}`;
}

function contentOf(raw) {
  if (raw.content !== undefined) return Buffer.from(raw.content, 'utf8');
  if (raw.content_hex !== undefined) return Buffer.from(raw.content_hex, 'hex');
  if (raw.content_repeat !== undefined) {
    return Buffer.alloc(raw.content_repeat.count, Buffer.from(raw.content_repeat.byte_hex, 'hex'));
  }
  return Buffer.alloc(0);
}

function main() {
  const here = dirname(fileURLToPath(import.meta.url));
  const file = process.argv[2] ?? join(here, 'tree-hash-v1.json');
  const doc = JSON.parse(readFileSync(file, 'utf8'));
  if (doc.format !== 'tree-v1') throw new Error(`unexpected format ${doc.format}`);
  let failed = 0;
  for (const vector of doc.vectors) {
    const entries = vector.entries.map((raw) => ({
      path: raw.path_hex !== undefined ? Buffer.from(raw.path_hex, 'hex') : Buffer.from(raw.path, 'utf8'),
      kind: raw.kind ?? 'file',
      content: contentOf(raw),
    }));
    let got;
    try {
      got = { digest: treeHash(entries, vector.limits ?? {}) };
    } catch (e) {
      if (!(e instanceof TreeError)) throw e;
      got = { error: e.code };
    }
    const ok = JSON.stringify(got) === JSON.stringify(vector.expect);
    if (!ok) {
      failed += 1;
      console.error(`FAIL ${vector.name}: expected ${JSON.stringify(vector.expect)}, got ${JSON.stringify(got)}`);
    }
  }
  console.log(`${doc.vectors.length - failed} of ${doc.vectors.length} vectors pass`);
  if (failed > 0) process.exit(1);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
