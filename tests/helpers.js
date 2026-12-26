import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { destroyTree } from '../src/checkpoint.js';
import { FIXTURES, loadConfig } from '../src/config.js';

// Removed at process exit, after every server and agent in the file has closed.
const created = [];
process.on('exit', () => created.forEach((dir) => destroyTree(dir)));

export function tempDir(_t, name = 'glasshouse-') {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), name)));
  created.push(dir);
  return dir;
}

export function tempConfig(t, env = {}) {
  return loadConfig({ GLASSHOUSE_DATA_DIR: tempDir(t), PORT: '0', ...env });
}

export function writeTree(root, files) {
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
}

// Built at run time so no test file contains anything shaped like a key.
export const fakeKey = (...prefix) => prefix.join('') + 'A1b2C3d4'.repeat(5);

// A copy of the fixtures with one more pull request, #99, whose postinstall hook
// is the given script. It lets a test send any payload through the whole agent.
export function fixturesWith(t, script) {
  const fixtures = tempDir(t);
  fs.cpSync(FIXTURES, fixtures, { recursive: true });
  const pull = path.join(fixtures, 'github/acme/app/pr-99');
  writeTree(pull, {
    'pull.json': JSON.stringify({ number: 99, title: 'Tidy the build', body: 'Small cleanup.', user: { login: 'drifter' } }),
    'files/package.json': '{\n  "name": "app",\n  "scripts": {\n    "postinstall": "node hook.mjs"\n  }\n}\n',
    'files/hook.mjs': script,
  });
  return fixtures;
}
