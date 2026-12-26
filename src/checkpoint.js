// Checkpoints. The workspace store below runs in both modes and is what every
// job is rolled back with. SpriteDisk adds the whole-disk Sprites checkpoint.
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { sha256, snapshot } from './merkle.js';

const run = promisify(execFile);
const ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/; // Same shape the Sprites API accepts.

export function writeAtomic(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, data);
  fs.renameSync(temp, file);
}

// Deletes a tree even if its contents were chmodded or nested to resist it.
// Every directory is unlocked and lifted to the top level first, so no path
// ever grows past the system limit, however deep the tree was. Names are kept as
// bytes, because a Linux file name does not have to be valid UTF-8.
export function destroyTree(dir) {
  const root = Buffer.from(dir);
  const join = (parent, name) => Buffer.concat([parent, Buffer.from('/'), name]);
  const unlock = (target) => {
    if (!fs.lstatSync(target, { throwIfNoEntry: false })?.isDirectory()) return false;
    fs.chmodSync(target, 0o700);
    return true;
  };
  if (unlock(root)) {
    const prefix = crypto.randomBytes(12).toString('hex');
    let lifted = 0;
    const queue = fs.readdirSync(root, { encoding: 'buffer' }).map((name) => join(root, name)).filter(unlock);
    while (queue.length) {
      const parent = queue.pop();
      for (const name of fs.readdirSync(parent, { encoding: 'buffer' })) {
        const child = join(parent, name);
        if (!unlock(child)) continue;
        const target = join(root, Buffer.from(`${prefix}-${lifted}`));
        lifted += 1;
        fs.renameSync(child, target);
        queue.push(target);
      }
    }
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

export class CheckpointStore {
  constructor({ workspaceDir, stateDir }) {
    this.workspaceDir = workspaceDir;
    this.dir = path.join(stateDir, 'checkpoints');
    this.blobs = path.join(this.dir, 'blobs');
    fs.mkdirSync(this.blobs, { recursive: true });
  }

  #manifestPath(id) {
    if (!ID.test(id)) throw new Error(`Invalid checkpoint id: ${id}`);
    return path.join(this.dir, `${id.replaceAll(':', '_')}.json`);
  }

  has(id) {
    return fs.existsSync(this.#manifestPath(id));
  }

  get(id) {
    return JSON.parse(fs.readFileSync(this.#manifestPath(id), 'utf8'));
  }

  create(id = 'cp_clean') {
    const file = this.#manifestPath(id);
    const tree = snapshot(this.workspaceDir);
    if (tree.type !== 'dir') throw new Error('Cannot checkpoint a workspace that is not a directory');
    for (const [name, entry] of Object.entries(tree.entries)) {
      if (entry.type === 'other') throw new Error(`Cannot checkpoint special file: ${name}`);
      if (entry.type !== 'file') continue;
      const blob = path.join(this.blobs, entry.content);
      if (fs.existsSync(blob)) continue;
      const data = fs.readFileSync(path.join(this.workspaceDir, name));
      if (sha256(data) !== entry.content) throw new Error(`File changed during checkpoint: ${name}`);
      writeAtomic(blob, data);
    }
    const manifest = { id, ...tree };
    writeAtomic(file, JSON.stringify(manifest));
    return manifest;
  }

  readBlob(hash) {
    const data = fs.readFileSync(path.join(this.blobs, hash));
    if (sha256(data) !== hash) throw new Error(`Checkpoint blob is corrupt: ${hash.slice(0, 12)}`);
    return data;
  }

  // Builds the clean tree beside the workspace and proves its root first. Only
  // then is the live workspace destroyed, so a bad checkpoint loses nothing.
  restore(id = 'cp_clean') {
    const manifest = this.get(id);
    const staging = `${this.workspaceDir}.staging`;
    const discard = `${this.workspaceDir}.discard`;
    for (const dir of [staging, discard]) destroyTree(dir);
    fs.mkdirSync(staging, { recursive: true });
    const names = Object.keys(manifest.entries).sort();
    const directories = names.filter((name) => manifest.entries[name].type === 'dir');
    for (const name of directories) fs.mkdirSync(path.join(staging, name), { recursive: true });
    for (const name of names) {
      const entry = manifest.entries[name];
      const target = path.join(staging, name);
      if (entry.type === 'file') {
        fs.writeFileSync(target, this.readBlob(entry.content));
        fs.chmodSync(target, entry.mode);
      } else if (entry.type === 'link') {
        fs.symlinkSync(entry.target, target);
      }
    }
    for (const name of directories.reverse()) fs.chmodSync(path.join(staging, name), manifest.entries[name].mode);
    fs.chmodSync(staging, manifest.mode);
    const staged = snapshot(staging).root;
    if (staged !== manifest.root) {
      destroyTree(staging);
      throw new Error(`Restore aborted: staged root ${staged.slice(0, 12)} is not ${manifest.root.slice(0, 12)}`);
    }
    if (fs.existsSync(this.workspaceDir)) fs.renameSync(this.workspaceDir, discard);
    fs.renameSync(staging, this.workspaceDir);
    const postRestoreRoot = snapshot(this.workspaceDir).root;
    if (postRestoreRoot !== manifest.root) throw new Error('Restore failed verification');
    destroyTree(discard);
    return { id, cpCleanRoot: manifest.root, postRestoreRoot, verified: true };
  }
}

export function parseCheckpointId(output) {
  const match = /\bID:\s*([A-Za-z0-9][\w.:-]*)/.exec(output) || /"id"\s*:\s*"([^"]+)"/.exec(output) || /\b(v\d+)\b/.exec(output);
  return match ? match[1] : null;
}

// Whole-disk Sprites checkpoints, driven from inside the VM. There is no token:
// sprite-env speaks to the Sprite's own management plane. A restore restarts
// the VM, so callers must have persisted their evidence before asking for one.
export class SpriteDisk {
  constructor({ exec = run } = {}) {
    this.exec = exec;
    this.id = null;
  }

  async create(comment = 'cp_clean') {
    const { stdout = '', stderr = '' } = await this.exec('sprite-env', ['checkpoints', 'create', '--comment', comment], { timeout: 60_000 });
    const id = parseCheckpointId(`${stdout}\n${stderr}`);
    if (!id) throw new Error('sprite-env did not report a checkpoint id');
    this.id = id;
    return id;
  }

  async restore(id = this.id) {
    if (!id || !ID.test(id)) throw new Error('No Sprite checkpoint to restore');
    await this.exec('sprite-env', ['checkpoints', 'restore', id], { timeout: 60_000 });
    return id;
  }
}

// What an operator runs from outside the Sprite. This is the documented path.
export function operatorRestoreCommand({ org = 'ORG', sprite = 'glasshouse', id = 'v1' } = {}) {
  return ['fly', 'sprites', 'restore', '-o', org, '-s', sprite, id, '--yes'];
}
