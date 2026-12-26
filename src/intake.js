// Turns provider responses into one job shape. Nothing here runs anything.
import fs from 'node:fs';
import path from 'node:path';

const HOOKS = ['preinstall', 'install', 'postinstall', 'prepare'];
const HOOK_LINE = new RegExp(`^\\s*"(${HOOKS.join('|')})"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`);

// Rebuilds what a patch lets us see of the new file. An added file is complete.
// For a modified file only the changed hunks are visible.
export function postImage(patch = '') {
  const lines = patch.split('\n').filter((line) => !line.startsWith('@@') && !line.startsWith('\\'));
  return `${lines.filter((line) => line[0] !== '-').map((line) => line.slice(1)).join('\n')}\n`;
}

export function addedText(patch = '') {
  return patch.split('\n').filter((line) => line.startsWith('+')).map((line) => line.slice(1)).join('\n');
}

export function findHooks(files) {
  const hooks = [];
  for (const file of files) {
    if (path.posix.basename(file.path) !== 'package.json') continue;
    for (const line of file.added.split('\n')) {
      const match = HOOK_LINE.exec(line);
      if (match) hooks.push({ name: match[1], command: JSON.parse(`"${match[2]}"`), directory: path.posix.dirname(file.path) });
    }
  }
  return hooks;
}

export function jobFromPullRequest(repo, { pull, files }) {
  const normalized = files.map((file) => ({
    path: file.filename,
    status: file.status,
    complete: file.status === 'added' && typeof file.patch === 'string',
    content: postImage(file.patch),
    added: addedText(file.patch),
  }));
  return {
    kind: 'pull_request',
    ref: `${repo}#${pull.number}`,
    repo,
    number: pull.number,
    title: String(pull.title || ''),
    author: String(pull.user?.login || 'unknown'),
    prose: `${pull.title || ''}\n\n${pull.body || ''}`,
    files: normalized,
    hooks: findHooks(normalized),
  };
}

export function jobFromBoxFile(entry, content) {
  return { kind: 'box_document', ref: `box:${entry.id}`, fileId: entry.id, title: entry.name, author: 'external upload', prose: content, files: [], hooks: [] };
}

// Everything readable before execution, in one string, for fingerprinting.
export function staticText(job) {
  const hooks = job.hooks.map((hook) => `${hook.name}: ${hook.command}`).join('\n');
  return [hooks, job.prose, ...job.files.map((file) => file.added)].join('\n');
}

export function safeJoin(root, name) {
  const target = path.resolve(root, name);
  if (path.isAbsolute(name) || name.includes('\0') || !target.startsWith(root + path.sep)) throw new Error(`Unsafe path in untrusted input: ${name}`);
  return target;
}

// Writes the submission to a disposable checkout. A build may write inside its
// own checkout, which is normal, so that alone is not evidence. The prose goes
// somewhere read-only so a hook cannot blank it before the reader gets there.
// Partial files are renamed so nothing can run them.
export function materialize(job, quarantineDir) {
  const packageDir = path.join(quarantineDir, 'package');
  const inputDir = path.join(quarantineDir, 'input');
  fs.mkdirSync(packageDir, { recursive: true });
  fs.mkdirSync(inputDir, { recursive: true });
  for (const file of job.files) {
    if (file.status === 'removed') continue;
    const target = safeJoin(packageDir, file.complete ? file.path : `${file.path}.partial`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, file.content);
  }
  fs.writeFileSync(path.join(inputDir, 'prose.txt'), job.prose);
  return { packageDir, inputDir };
}
