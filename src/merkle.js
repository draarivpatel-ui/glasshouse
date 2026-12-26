// SHA-256 Merkle snapshots of a directory tree, and exact diffs between them.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const CHUNK = 1 << 20;

export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hashFile(file) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buffer = Buffer.allocUnsafe(CHUNK);
    for (;;) {
      const read = fs.readSync(fd, buffer, 0, CHUNK, null);
      if (read === 0) break;
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

// Node kinds are domain separated so a file can never hash like a directory.
// Permission bits are part of the hash, so a chmod alone changes the root.
export function snapshot(root) {
  const entries = {};
  let bytes = 0;
  let files = 0;
  // Hostile code can chmod its own droppings to 000. That must show up in the
  // diff as evidence, not crash the snapshot.
  const readable = (action, fallback) => {
    try {
      return action();
    } catch (error) {
      if (error.code === 'EACCES' || error.code === 'EPERM') return fallback;
      throw error;
    }
  };
  const walk = (absolute, relative) => {
    const stat = fs.lstatSync(absolute);
    const mode = stat.mode & 0o777;
    let node;
    if (stat.isSymbolicLink()) {
      const target = fs.readlinkSync(absolute);
      node = { type: 'link', target, size: target.length, mode: 0, hash: sha256(`link\0${target}`) };
    } else if (stat.isDirectory()) {
      const names = readable(() => fs.readdirSync(absolute), []).sort();
      const children = names.map((name) => `${name}\0${walk(path.join(absolute, name), relative ? `${relative}/${name}` : name)}`);
      node = { type: 'dir', size: 0, mode, hash: sha256(`dir\0${relative ? mode : 0}\0${children.join('\n')}`) };
    } else if (stat.isFile()) {
      const content = readable(() => hashFile(absolute), 'unreadable');
      node = { type: 'file', size: stat.size, mode, content, hash: sha256(`file\0${mode}\0${content}`) };
      bytes += stat.size;
      files += 1;
    } else {
      node = { type: 'other', size: 0, mode, hash: sha256(`other\0${stat.mode}`) };
    }
    if (relative) entries[relative] = node;
    return node.hash;
  };
  return { root: walk(root, ''), entries, files, bytes };
}

export function diffSnapshots(before, after) {
  const added = [];
  const modified = [];
  const deleted = [];
  const paths = [...new Set([...Object.keys(before.entries), ...Object.keys(after.entries)])].sort();
  for (const name of paths) {
    const a = before.entries[name];
    const b = after.entries[name];
    // A directory's hash changes with its children, which are listed themselves.
    if (a?.type === 'dir' && b?.type === 'dir' && a.mode === b.mode) continue;
    if (!a) added.push({ path: name, type: b.type, bytes: b.size, hash: b.hash });
    else if (!b) deleted.push({ path: name, type: a.type, bytes: a.size, hash: a.hash });
    else if (a.hash !== b.hash) {
      modified.push({ path: name, type: b.type, beforeBytes: a.size, bytes: b.size, delta: b.size - a.size, beforeHash: a.hash, hash: b.hash, modeChanged: a.mode !== b.mode });
    }
  }
  const isFile = (entry) => entry.type !== 'dir';
  return {
    beforeRoot: before.root,
    afterRoot: after.root,
    added,
    modified,
    deleted,
    counts: { added: added.filter(isFile).length, modified: modified.filter(isFile).length, deleted: deleted.filter(isFile).length },
    clean: before.root === after.root,
  };
}

const splitLines = (text) => (text === '' ? [] : text.replace(/\n$/, '').split('\n'));

// Longest-common-subsequence line diff. Returns [{ op: ' ' | '+' | '-', text }].
export function lineDiff(beforeText, afterText, maxLines = 600) {
  const a = splitLines(beforeText);
  const b = splitLines(afterText);
  if (a.length > maxLines || b.length > maxLines) {
    return [...a.slice(0, maxLines).map((text) => ({ op: '-', text })), ...b.slice(0, maxLines).map((text) => ({ op: '+', text }))];
  }
  const table = Array.from({ length: a.length + 1 }, () => new Uint32Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) {
      table[i][j] = a[i] === b[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const out = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push({ op: ' ', text: a[i] });
      i += 1;
      j += 1;
    } else if (i < a.length && (j >= b.length || table[i + 1][j] >= table[i][j + 1])) {
      out.push({ op: '-', text: a[i] });
      i += 1;
    } else {
      out.push({ op: '+', text: b[j] });
      j += 1;
    }
  }
  return out;
}
