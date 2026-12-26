// Repository hygiene: syntax, forbidden text, external URLs and DOM id parity.
import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], { cwd: root, encoding: 'utf8' }).split('\0').filter((name) => name && fs.existsSync(path.join(root, name)));
const text = files.filter((name) => !name.endsWith('.png'));
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8');
const results = [];
const check = (name, problems, scope) => results.push({ name, problems, scope });

const scripts = files.filter((name) => /\.(?:js|mjs)$/.test(name));
const syntax = await Promise.all(scripts.map((name) => run(process.execPath, ['--check', path.join(root, name)]).then(() => null, (error) => `${name}: ${error.stderr.split('\n')[4] || 'syntax error'}`)));
check('JavaScript parses', syntax.filter(Boolean), `${scripts.length} files`);

const data = files.filter((name) => name.endsWith('.json'));
check('JSON parses', data.filter((name) => { try { JSON.parse(read(name)); return false; } catch { return true; } }), `${data.length} files`);

// Patterns are assembled so this file passes its own scan.
const s = (...parts) => parts.join('');
const FORBIDDEN = [
  ['no em dashes', /\u2014/],
  ['no en dashes', /\u2013/],
  ['no macOS home paths', new RegExp(s('/Us', 'ers/'))],
  ['no Linux home paths', new RegExp(s('/ho', 'me/'))],
  ['no GitHub token prefixes', new RegExp(s('gh', 'p_'))],
  ['no API key prefixes', new RegExp(s('\\bs', 'k-'))],
  ['no Pinecone key prefixes', new RegExp(s('pc', 'sk_'))],
  ['no email addresses', /[\w.+-]+@[\w-]+\.(?:com|net|org|io|dev|edu)\b/],
];
for (const [name, pattern] of FORBIDDEN) {
  check(name, text.flatMap((file) => read(file).split('\n').flatMap((line, i) => (pattern.test(line) ? [`${file}:${i + 1}`] : []))), `${text.length} files`);
}

// sprite.internal and loopback stay on the machine. The SVG namespace is a name.
const LOCAL = /^https?:\/\/(?:sprite\.internal|127\.0\.0\.1|localhost|www\.w3\.org\/2000\/svg)/;
const runtime = files.filter((name) => /^(?:src|public)\//.test(name));
check('no external runtime URLs', runtime.flatMap((name) => [...read(name).matchAll(/https?:\/\/[\w.$]+[^\s'"`)]*/g)].map(([url]) => url).filter((url) => !LOCAL.test(url)).map((url) => `${name}: ${url}`)), `${runtime.length} files`);

const html = read('public/index.html');
const client = read('public/app.js');
const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]);
const used = new Set([...client.matchAll(/\$\('([^']+)'\)/g)].map((match) => match[1]));
check('every id the client uses exists', [...used].filter((id) => !ids.includes(id)), `${used.size} ids`);
check('no duplicate ids', ids.filter((id, i) => ids.indexOf(id) !== i), `${ids.length} ids`);
const referenced = [...html.matchAll(/aria-(?:labelledby|controls|describedby)="([^"]+)"/g)].flatMap((match) => match[1].split(' '));
check('every ARIA reference resolves', referenced.filter((id) => !ids.includes(id)), `${referenced.length} references`);
const css = read('public/styles.css');
const styled = [...css.replace(/#[0-9a-f]{3,8}\b(?=[;,)\s])/gi, '').matchAll(/#([a-z][\w-]*)/g)].map((match) => match[1]);
check('every id the stylesheet uses exists', [...new Set(styled)].filter((id) => !ids.includes(id)), `${new Set(styled).size} ids`);

const manifest = JSON.parse(read('package.json'));
check('zero npm dependencies', Object.keys({ ...manifest.dependencies, ...manifest.devDependencies, ...manifest.optionalDependencies }), 'package.json');

for (const { name, problems, scope } of results) {
  console.log(`${problems.length ? 'FAIL' : 'pass'}  ${name} (${scope})`);
  for (const problem of problems) console.log(`      ${problem}`);
}
const failed = results.filter((result) => result.problems.length).length;
console.log(`\n${results.length - failed} of ${results.length} checks passed`);
process.exitCode = failed ? 1 : 0;
