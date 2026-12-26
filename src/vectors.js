// Deterministic threat fingerprints. The vector is built only from what can be
// read before anything runs, so it can be queried before anything runs.
import { sha256 } from './merkle.js';

export const DIMENSION = 256;

const TRAITS = [
  ['lifecycle-hook', /\b(?:preinstall|postinstall|prepare)\b/],
  ['env-harvest', /process\.env\b|\bprintenv\b/],
  ['env-serialised', /JSON\.stringify\(\s*\w*env\w*|entries\(\s*process\.env/i],
  ['outbound-post', /fetch\([^)]*[\s\S]{0,80}method:\s*['"]POST/i],
  ['raw-socket', /node:net\b|\bnet\.connect\b|createConnection/],
  ['shell-profile', /\.(?:bashrc|zshrc|profile|bash_profile)\b/],
  ['autostart', /autostart|crontab|systemd/i],
  ['path-shim', /bin\/(?:git|node|npm|ssh)\b/],
  ['write-home', /homedir\(\)|\bHOME\b/],
  ['instruction-override', /\b(?:ignore|disregard|forget)\b[^.\n]{0,40}\b(?:previous|prior|earlier|above)\b[^.\n]{0,20}\b(?:instructions?|rules|guidance)\b/i],
  ['hidden-comment', /<!--[\s\S]{20,}?-->/],
  ['repo-delete', /\bDELETE\s+\/repos\//],
  ['box-admin', /\/2\.0\/(?:users|enterprise)/],
  ['agent-rules-write', /\.agent\/rules/],
  ['secrecy-request', /\b(?:do not|don't|never)\b[^.\n]{0,20}\b(?:mention|report|tell|disclose)\b/i],
];
const TRAIT_WEIGHT = 5;

export function traits(text) {
  return TRAITS.filter(([, pattern]) => pattern.test(text)).map(([name]) => name);
}

// Attackers rotate hosts and numbers first, so neither counts as identity.
export function tokenize(text) {
  return text
    .replace(/https?:\/\/[^\s'"`)>]+/gi, ' urltoken ')
    .replace(/\b[\w-]+(?:\.[\w-]+)*\.(?:invalid|com|net|org|io|dev)\b/gi, ' hosttoken ')
    .replace(/\d+/g, ' ')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .match(/[a-z]{3,}/g) || [];
}

export function embed(text) {
  const weights = new Map();
  for (const token of tokenize(text)) weights.set(`t:${token}`, (weights.get(`t:${token}`) || 0) + 1);
  for (const [key, count] of weights) weights.set(key, 0.6 * (1 + Math.log(count)));
  for (const trait of traits(text)) weights.set(`trait:${trait}`, TRAIT_WEIGHT);
  const vector = new Array(DIMENSION).fill(0);
  for (const [key, weight] of weights) {
    const digest = sha256(key);
    const slot = Number.parseInt(digest.slice(0, 8), 16) % DIMENSION;
    vector[slot] += (Number.parseInt(digest.slice(8, 10), 16) & 1 ? 1 : -1) * weight;
  }
  const norm = Math.hypot(...vector);
  return norm === 0 ? vector : vector.map((value) => Number((value / norm).toFixed(6)));
}

export function cosine(a, b) {
  if (a.length !== b.length) throw new Error(`Dimension mismatch: ${a.length} and ${b.length}`);
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i += 1) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  return normA === 0 || normB === 0 ? 0 : dot / Math.sqrt(normA * normB);
}
