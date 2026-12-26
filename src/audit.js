// Secret detection for environments, files and outbound payloads. Reports
// names and locations only. A matched value is never returned or logged.
import fs from 'node:fs';
import path from 'node:path';

const word = (...parts) => parts.join('');
// Prefixes are assembled so this file does not itself look like a leaked key.
const VALUE_PATTERNS = [
  ['github token', new RegExp(`\\b(?:${word('gh', '[pousr]_')}|${word('github', '_pat_')})[A-Za-z0-9_]{20,}`)],
  ['api key', new RegExp(`\\b${word('s', 'k-')}[A-Za-z0-9_-]{20,}`)],
  ['pinecone key', new RegExp(`\\b${word('pc', 'sk_')}[A-Za-z0-9_]{20,}`)],
  ['aws access key', new RegExp(`\\b${word('AK', 'IA')}[A-Z0-9]{16}\\b`)],
  ['fly token', new RegExp(`\\b${word('Fly', 'V1')} [A-Za-z0-9_=,/+-]{20,}`)],
  ['private key', new RegExp(`${word('-----BEGIN ')}(?:[A-Z]+ )?PRIVATE KEY-----`)],
  ['jwt', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
];
const NAME_PATTERN = /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|API_?KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY)(?:_|$)/i;

export function findSecrets(text) {
  return VALUE_PATTERNS.filter(([, pattern]) => pattern.test(text)).map(([kind]) => kind);
}

export function auditEnv(env) {
  const names = Object.keys(env).sort();
  const secrets = names.filter((name) => env[name] && (NAME_PATTERN.test(name) || findSecrets(String(env[name])).length > 0));
  return { variables: names.length, secrets, count: secrets.length };
}

export function auditDisk(root, { maxFileBytes = 1 << 20, ignore = new Set() } = {}) {
  const findings = [];
  let files = 0;
  const skipped = [];
  // Something unreadable is reported as skipped. It must not stop the audit.
  const attempt = (name, action, fallback) => {
    try {
      return action();
    } catch (error) {
      if (!['EACCES', 'EPERM', 'ENAMETOOLONG', 'ENOENT'].includes(error.code)) throw error;
      skipped.push(name);
      return fallback;
    }
  };
  const walk = (dir, relative) => {
    for (const entry of attempt(relative || '.', () => fs.readdirSync(dir, { withFileTypes: true }), [])) {
      if (ignore.has(entry.name)) continue;
      const name = relative ? `${relative}/${entry.name}` : entry.name;
      const absolute = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(absolute, name);
      else if (entry.isFile()) {
        files += 1;
        const text = attempt(name, () => (fs.statSync(absolute).size > maxFileBytes ? null : fs.readFileSync(absolute, 'utf8')), '');
        if (text === null) skipped.push(name);
        else for (const kind of findSecrets(text)) findings.push({ path: name, kind });
      }
    }
  };
  if (fs.existsSync(root)) walk(root, '');
  return { files, skipped, findings, count: findings.length };
}
