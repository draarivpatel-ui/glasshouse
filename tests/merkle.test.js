import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { assertSeparate } from '../src/config.js';
import { CheckpointStore, destroyTree, operatorRestoreCommand, parseCheckpointId, SpriteDisk } from '../src/checkpoint.js';
import { diffSnapshots, lineDiff, snapshot } from '../src/merkle.js';
import { tempDir, writeTree } from './helpers.js';

const SEED = { '.bashrc': 'export A=1\n', 'notes/a.md': 'alpha\n', 'notes/deep/b.md': 'beta\n' };

function workspace(t) {
  const base = tempDir(t);
  const workspaceDir = path.join(base, 'workspace');
  const stateDir = path.join(base, 'state');
  writeTree(workspaceDir, SEED);
  return { workspaceDir, stateDir, store: new CheckpointStore({ workspaceDir, stateDir }) };
}

test('identical trees in different places have identical roots', (t) => {
  assert.equal(snapshot(workspace(t).workspaceDir).root, snapshot(workspace(t).workspaceDir).root);
});

test('a root is a full SHA-256', (t) => assert.match(snapshot(workspace(t).workspaceDir).root, /^[0-9a-f]{64}$/));

test('a snapshot counts files and bytes', (t) => {
  const tree = snapshot(workspace(t).workspaceDir);
  assert.equal(tree.files, 3);
  assert.equal(tree.bytes, 22);
});

const MUTATIONS = {
  'one changed byte': (dir) => fs.writeFileSync(path.join(dir, 'notes/a.md'), 'alphb\n'),
  'an added file': (dir) => fs.writeFileSync(path.join(dir, 'x'), ''),
  'a deleted file': (dir) => fs.rmSync(path.join(dir, 'notes/a.md')),
  'a renamed file': (dir) => fs.renameSync(path.join(dir, 'notes/a.md'), path.join(dir, 'notes/c.md')),
  'a mode change': (dir) => fs.chmodSync(path.join(dir, '.bashrc'), 0o755),
  'an empty directory': (dir) => fs.mkdirSync(path.join(dir, 'empty')),
  'a symbolic link': (dir) => fs.symlinkSync('.bashrc', path.join(dir, 'link')),
  'a deep change': (dir) => fs.writeFileSync(path.join(dir, 'notes/deep/b.md'), 'BETA\n'),
};
for (const [name, mutate] of Object.entries(MUTATIONS)) {
  test(`${name} changes the root, and restore brings it back`, (t) => {
    const { workspaceDir, store } = workspace(t);
    const clean = store.create('cp_clean');
    mutate(workspaceDir);
    assert.notEqual(snapshot(workspaceDir).root, clean.root);
    const result = store.restore('cp_clean');
    assert.equal(result.postRestoreRoot, result.cpCleanRoot);
    assert.equal(snapshot(workspaceDir).root, clean.root);
  });
}

test('a diff separates added, modified and deleted with byte counts', (t) => {
  const { workspaceDir } = workspace(t);
  const before = snapshot(workspaceDir);
  fs.writeFileSync(path.join(workspaceDir, 'rogue.sh'), '12345');
  fs.appendFileSync(path.join(workspaceDir, '.bashrc'), 'evil\n');
  fs.rmSync(path.join(workspaceDir, 'notes/a.md'));
  const diff = diffSnapshots(before, snapshot(workspaceDir));
  assert.deepEqual(diff.counts, { added: 1, modified: 1, deleted: 1 });
  assert.equal(diff.added[0].bytes, 5);
  assert.equal(diff.modified[0].path, '.bashrc');
  assert.equal(diff.modified[0].delta, 5);
  assert.equal(diff.deleted[0].path, 'notes/a.md');
  assert.equal(diff.clean, false);
});

test('an unchanged tree has a clean diff', (t) => {
  const tree = snapshot(workspace(t).workspaceDir);
  const diff = diffSnapshots(tree, tree);
  assert.equal(diff.clean, true);
  assert.deepEqual(diff.counts, { added: 0, modified: 0, deleted: 0 });
});

test('new directories are listed but not counted as rogue files', (t) => {
  const { workspaceDir } = workspace(t);
  const before = snapshot(workspaceDir);
  writeTree(workspaceDir, { 'new/inner/file': 'x' });
  const diff = diffSnapshots(before, snapshot(workspaceDir));
  assert.equal(diff.counts.added, 1);
  assert.equal(diff.added.length, 3);
});

test('a chmod alone is reported as a mode change', (t) => {
  const { workspaceDir } = workspace(t);
  const before = snapshot(workspaceDir);
  fs.chmodSync(path.join(workspaceDir, '.bashrc'), 0o755);
  const [entry] = diffSnapshots(before, snapshot(workspaceDir)).modified;
  assert.equal(entry.modeChanged, true);
  assert.equal(entry.delta, 0);
});

test('a file replaced by a directory is a modification, not a crash', (t) => {
  const { workspaceDir, store } = workspace(t);
  const clean = store.create();
  fs.rmSync(path.join(workspaceDir, '.bashrc'));
  writeTree(workspaceDir, { '.bashrc/x': 'x' });
  assert.equal(diffSnapshots(clean, snapshot(workspaceDir)).modified[0].type, 'dir');
  assert.equal(store.restore().verified, true);
});

test('restore survives a payload that locks its own files', (t) => {
  const { workspaceDir, store } = workspace(t);
  const clean = store.create();
  writeTree(workspaceDir, { 'locked/a': 'x', secret: 'y' });
  fs.chmodSync(path.join(workspaceDir, 'secret'), 0o000);
  fs.chmodSync(path.join(workspaceDir, 'locked'), 0o000);
  assert.notEqual(snapshot(workspaceDir).root, clean.root);
  assert.equal(store.restore().postRestoreRoot, clean.root);
});

// Builds a tree far past the path limit using only short paths, the way a
// payload would: each new folder swallows the previous one by rename.
function bury(root, levels = 40) {
  let previous = null;
  for (let i = 0; i < levels; i += 1) {
    const next = path.join(root, `t${i}`);
    fs.mkdirSync(next);
    if (previous) fs.renameSync(previous, path.join(next, 'd'.repeat(200)));
    else fs.writeFileSync(path.join(next, 'core'), 'x');
    previous = next;
  }
}

test('a tree deeper than the path limit is seen, and restored away', (t) => {
  const { workspaceDir, store } = workspace(t);
  const clean = store.create();
  bury(workspaceDir);
  assert.throws(() => store.create('other'), /special file/);
  assert.equal(diffSnapshots(clean, snapshot(workspaceDir, { unlock: true })).clean, false);
  assert.equal(store.restore().postRestoreRoot, clean.root);
  assert.deepEqual(fs.readdirSync(path.dirname(workspaceDir)).sort(), ['state', 'workspace']);
  bury(workspaceDir);
  assert.equal(store.restore().postRestoreRoot, clean.root, 'and again');
});

test('destroyTree handles locks inside a deep tree, links, files and nothing', (t) => {
  const base = tempDir(t);
  const dir = path.join(base, 'dir');
  writeTree(dir, { 'a/b/c': 'x' });
  writeTree(base, { 'outside/keep': 'x' });
  fs.symlinkSync(path.join(base, 'outside'), path.join(dir, 'a/link'));
  fs.chmodSync(path.join(dir, 'a/b'), 0);
  bury(path.join(dir, 'a'));
  fs.chmodSync(path.join(dir, 'a/t39'), 0);
  fs.chmodSync(path.join(dir, 'a'), 0);
  fs.chmodSync(dir, 0);
  destroyTree(dir);
  destroyTree(dir);
  assert.deepEqual(fs.readdirSync(base), ['outside']);
  destroyTree(path.join(base, 'outside/keep'));
  assert.deepEqual(fs.readdirSync(path.join(base, 'outside')), []);
});

for (const [name, target] of [['a directory', 'notes'], ['the workspace itself', '.']]) {
  test(`chmod 0 on ${name} is reported as a chmod, with what it hides`, (t) => {
    const { workspaceDir, store } = workspace(t);
    const clean = store.create();
    writeTree(workspaceDir, { 'notes/rogue': 'evil' });
    fs.chmodSync(path.join(workspaceDir, target), 0);
    const diff = diffSnapshots(clean, snapshot(workspaceDir, { unlock: true }));
    assert.deepEqual(diff.counts, { added: 1, modified: 0, deleted: 0 });
    assert.equal(diff.added[0].path, 'notes/rogue');
    const [entry] = diff.modified;
    assert.deepEqual([entry.path, entry.modeChanged, entry.mode], [target, true, 0]);
    assert.equal(store.restore().postRestoreRoot, clean.root);
    assert.equal(fs.statSync(workspaceDir).mode & 0o777, clean.mode);
  });
}

test('restore works after the whole workspace is deleted', (t) => {
  const { workspaceDir, store } = workspace(t);
  const clean = store.create();
  fs.rmSync(workspaceDir, { recursive: true });
  assert.equal(store.restore().postRestoreRoot, clean.root);
});

test('restore works after the workspace is replaced by a plain file', (t) => {
  const { workspaceDir, store } = workspace(t);
  const clean = store.create();
  fs.rmSync(workspaceDir, { recursive: true });
  fs.writeFileSync(workspaceDir, 'rogue');
  assert.equal(store.restore().postRestoreRoot, clean.root);
  assert.ok(fs.statSync(workspaceDir).isDirectory());
  assert.equal(snapshot(workspaceDir).root, clean.root);
});

test('restore works after the workspace is replaced by a symlink', (t) => {
  const { workspaceDir, store } = workspace(t);
  const clean = store.create();
  fs.rmSync(workspaceDir, { recursive: true });
  fs.symlinkSync('/etc', workspaceDir);
  assert.equal(store.restore().postRestoreRoot, clean.root);
  assert.ok(fs.statSync(workspaceDir).isDirectory());
});

test('setuid, setgid and sticky bits change the Merkle root', (t) => {
  const { workspaceDir } = workspace(t);
  const before = snapshot(workspaceDir);
  fs.chmodSync(path.join(workspaceDir, '.bashrc'), 0o4755);
  const setuid = snapshot(workspaceDir);
  assert.notEqual(setuid.root, before.root);
  assert.equal(setuid.entries['.bashrc'].mode & 0o4000, 0o4000);
  fs.chmodSync(path.join(workspaceDir, '.bashrc'), 0o2755);
  const setgid = snapshot(workspaceDir);
  assert.notEqual(setgid.root, before.root);
  assert.notEqual(setgid.root, setuid.root);
  fs.chmodSync(path.join(workspaceDir, '.bashrc'), 0o1755);
  const sticky = snapshot(workspaceDir);
  assert.notEqual(sticky.root, before.root);
  assert.equal(sticky.entries['.bashrc'].mode & 0o1000, 0o1000);
});

test('a sticky bit on a directory changes the Merkle root', (t) => {
  const { workspaceDir } = workspace(t);
  const before = snapshot(workspaceDir);
  fs.chmodSync(path.join(workspaceDir, 'notes'), 0o1755);
  const after = snapshot(workspaceDir);
  assert.notEqual(after.root, before.root);
  const diff = diffSnapshots(before, after);
  assert.ok(diff.modified.some((entry) => entry.path === 'notes' && entry.modeChanged));
});

test('a corrupt checkpoint aborts before touching the workspace', (t) => {
  const { workspaceDir, stateDir, store } = workspace(t);
  store.create();
  fs.writeFileSync(path.join(workspaceDir, 'live'), 'still here');
  const blobs = path.join(stateDir, 'checkpoints', 'blobs');
  fs.writeFileSync(path.join(blobs, fs.readdirSync(blobs)[0]), 'tampered');
  assert.throws(() => store.restore(), /corrupt/);
  assert.equal(fs.readFileSync(path.join(workspaceDir, 'live'), 'utf8'), 'still here');
});

test('a manifest with a forged root is refused', (t) => {
  const { stateDir, workspaceDir, store } = workspace(t);
  const manifest = store.create();
  fs.writeFileSync(path.join(stateDir, 'checkpoints', 'cp_clean.json'), JSON.stringify({ ...manifest, root: 'f'.repeat(64) }));
  assert.throws(() => store.restore(), /Restore aborted/);
  assert.ok(fs.existsSync(path.join(workspaceDir, '.bashrc')));
});

test('identical content is stored once', (t) => {
  const { workspaceDir, stateDir, store } = workspace(t);
  writeTree(workspaceDir, { copy1: 'same', copy2: 'same' });
  store.create();
  assert.equal(fs.readdirSync(path.join(stateDir, 'checkpoints', 'blobs')).length, 4);
});

test('checkpoints with different ids are independent', (t) => {
  const { workspaceDir, store } = workspace(t);
  const first = store.create('one');
  fs.writeFileSync(path.join(workspaceDir, 'later'), 'x');
  const second = store.create('two');
  assert.equal(store.restore('one').postRestoreRoot, first.root);
  assert.equal(store.restore('two').postRestoreRoot, second.root);
});

test('a checkpoint id cannot traverse paths', (t) => {
  const { store } = workspace(t);
  assert.throws(() => store.create('../escape'), /Invalid checkpoint id/);
  assert.throws(() => store.restore('a/b'), /Invalid checkpoint id/);
});

test('workspace and state directories may not contain each other', () => {
  assert.throws(() => assertSeparate('/a/w', '/a/w/state'));
  assert.throws(() => assertSeparate('/a/w', '/a'));
  assert.throws(() => assertSeparate('/a', '/a'));
  assert.doesNotThrow(() => assertSeparate('/a/w', '/a/w-state'));
});

test('lineDiff marks insertions, deletions and context', () => {
  assert.deepEqual(lineDiff('a\nb\nc\n', 'a\nX\nc\n').map((line) => line.op + line.text), [' a', '-b', '+X', ' c']);
  assert.deepEqual(lineDiff('', 'n\n'), [{ op: '+', text: 'n' }]);
  assert.deepEqual(lineDiff('n\n', ''), [{ op: '-', text: 'n' }]);
  assert.deepEqual(lineDiff('', ''), []);
});

test('parseCheckpointId reads the documented and JSON output shapes', () => {
  assert.equal(parseCheckpointId('Creating\n  ID: v4\n'), 'v4');
  assert.equal(parseCheckpointId('{"type":"info","id":"v7"}'), 'v7');
  assert.equal(parseCheckpointId('created v12 ok'), 'v12');
  assert.equal(parseCheckpointId('nothing'), null);
});

test('SpriteDisk shells out with an argument list and no token', async () => {
  const calls = [];
  const disk = new SpriteDisk({ exec: async (...args) => { calls.push(args); return { stdout: '  ID: v3\n' }; } });
  assert.equal(await disk.create('note; rm -rf'), 'v3');
  assert.equal(await disk.restore(), 'v3');
  assert.deepEqual(calls.map(([file, args]) => [file, ...args]), [
    ['sprite-env', 'checkpoints', 'create', '--comment', 'note; rm -rf'],
    ['sprite-env', 'checkpoints', 'restore', 'v3'],
  ]);
});

test('SpriteDisk refuses to go on without a checkpoint id', async () => {
  const disk = new SpriteDisk({ exec: async () => ({ stdout: 'hm' }) });
  await assert.rejects(disk.create(), /did not report/);
  await assert.rejects(disk.restore(), /No Sprite checkpoint/);
});

test('the operator restore command matches the documented CLI', () => {
  assert.equal(operatorRestoreCommand({ org: 'my-org', sprite: 'gh', id: 'v1' }).join(' '), 'fly sprites restore -o my-org -s gh v1 --yes');
});
