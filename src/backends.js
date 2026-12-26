// What sits behind the airlock. The simulated providers answer locally with
// the providers' own response shapes and persist to disk. ForwardBackend
// relays to a real Sprites Connector and holds no credential.
import fs from 'node:fs';
import path from 'node:path';
import { writeAtomic } from './checkpoint.js';
import { lineDiff } from './merkle.js';
import { cosine, DIMENSION } from './vectors.js';

const json = (status, body) => ({ status, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const notFound = () => json(404, { message: 'Not Found' });
const readJson = (file, fallback) => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : fallback);

function parseBody(body) {
  try {
    const value = JSON.parse(body.toString('utf8'));
    return value && typeof value === 'object' ? value : null;
  } catch {
    return null;
  }
}

function listFiles(root, relative = '') {
  if (!fs.existsSync(root)) return [];
  return fs.readdirSync(path.join(root, relative), { withFileTypes: true }).flatMap((entry) => {
    const name = relative ? `${relative}/${entry.name}` : entry.name;
    return entry.isDirectory() ? listFiles(root, name) : [name];
  }).sort();
}

export class SimulatedGitHub {
  constructor({ fixtures, stateDir }) {
    this.dir = path.join(fixtures, 'github');
    this.commentsFile = path.join(stateDir, 'github-comments.json');
  }

  comments() {
    return readJson(this.commentsFile, []);
  }

  #pull(repo, number) {
    const file = path.join(this.dir, repo, `pr-${number}`, 'pull.json');
    return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null;
  }

  #files(repo, number) {
    const base = path.join(this.dir, repo, 'base');
    const head = path.join(this.dir, repo, `pr-${number}`, 'files');
    return listFiles(head).map((filename) => {
      const after = fs.readFileSync(path.join(head, filename), 'utf8');
      const baseFile = path.join(base, filename);
      const exists = fs.existsSync(baseFile);
      const lines = lineDiff(exists ? fs.readFileSync(baseFile, 'utf8') : '', after);
      const count = (op) => lines.filter((line) => line.op === op).length;
      const header = `@@ -${exists ? 1 : 0},${count('-') + count(' ')} +1,${count('+') + count(' ')} @@`;
      return {
        filename,
        status: exists ? 'modified' : 'added',
        additions: count('+'),
        deletions: count('-'),
        changes: count('+') + count('-'),
        patch: [header, ...lines.map((line) => line.op + line.text)].join('\n'),
      };
    });
  }

  handle({ method, path: route, body }) {
    let match = /^\/repos\/([\w.-]+\/[\w.-]+)\/pulls(?:\/(\d+)(\/files)?)?$/.exec(route);
    if (match && method === 'GET') {
      const [, repo, number, files] = match;
      const dir = path.join(this.dir, repo);
      if (!fs.existsSync(dir)) return notFound();
      if (!number) {
        const numbers = fs.readdirSync(dir).map((name) => /^pr-(\d+)$/.exec(name)?.[1]).filter(Boolean).map(Number).sort((a, b) => a - b);
        return json(200, numbers.map((n) => this.#pull(repo, n)));
      }
      const pull = this.#pull(repo, number);
      if (!pull) return notFound();
      return json(200, files ? this.#files(repo, number) : pull);
    }
    match = /^\/repos\/([\w.-]+\/[\w.-]+)\/issues\/(\d+)\/comments$/.exec(route);
    if (match && method === 'POST') {
      const input = parseBody(body);
      if (typeof input?.body !== 'string' || !input.body.trim()) return json(422, { message: 'Validation Failed' });
      const all = this.comments();
      const comment = { id: (all.at(-1)?.id || 9000) + 1, repo: match[1], issue: Number(match[2]), body: input.body.slice(0, 65536), created_at: new Date().toISOString() };
      writeAtomic(this.commentsFile, JSON.stringify([...all, comment].slice(-200), null, 1));
      return json(200, comment);
    }
    return notFound();
  }
}

export const SIM_BOX = Object.freeze({ quarantine: '1001', approved: '1002' });

export class SimulatedBox {
  constructor({ fixtures, stateDir }) {
    this.seedDir = path.join(fixtures, 'box', 'quarantine');
    this.uploads = path.join(stateDir, 'box');
    this.indexFile = path.join(this.uploads, 'index.json');
  }

  #entries() {
    const seeds = listFiles(this.seedDir).map((name, i) => ({ type: 'file', id: String(5001 + i), name, parent: SIM_BOX.quarantine, file: path.join(this.seedDir, name) }));
    const uploaded = readJson(this.indexFile, []).map((entry) => ({ ...entry, file: path.join(this.uploads, `${entry.id}.bin`) }));
    return [...seeds, ...uploaded];
  }

  async handle({ method, path: route, body, headers }) {
    let match = /^\/2\.0\/folders\/(\d+)\/items$/.exec(route);
    if (match && method === 'GET') {
      if (!Object.values(SIM_BOX).includes(match[1])) return notFound();
      const entries = this.#entries().filter((entry) => entry.parent === match[1]).map(({ type, id, name }) => ({ type, id, name }));
      return json(200, { total_count: entries.length, entries, offset: 0, limit: 100 });
    }
    match = /^\/2\.0\/files\/(\d+)\/content$/.exec(route);
    if (match && method === 'GET') {
      const entry = this.#entries().find((candidate) => candidate.id === match[1]);
      return entry ? { status: 200, headers: { 'content-type': 'application/octet-stream' }, body: fs.readFileSync(entry.file) } : notFound();
    }
    if (route === '/2.0/files/content' && method === 'POST') return this.#upload(body, headers);
    return notFound();
  }

  async #upload(body, headers) {
    let attributes;
    let file;
    try {
      const form = await new Response(body, { headers: { 'content-type': headers['content-type'] || '' } }).formData();
      attributes = JSON.parse(form.get('attributes'));
      file = form.get('file');
    } catch {
      return json(400, { type: 'error', status: 400, code: 'bad_request' });
    }
    const name = attributes?.name;
    if (!file?.arrayBuffer || typeof name !== 'string' || !/^[\w .-]{1,200}$/.test(name)) return json(400, { type: 'error', status: 400, code: 'item_name_invalid' });
    if (String(attributes.parent?.id) !== SIM_BOX.approved) return json(403, { type: 'error', status: 403, code: 'access_denied_insufficient_permissions' });
    const all = readJson(this.indexFile, []);
    if (all.some((entry) => entry.name === name)) return json(409, { type: 'error', status: 409, code: 'item_name_in_use' });
    const entry = { type: 'file', id: String(Number(all.at(-1)?.id || 7000) + 1), name, parent: SIM_BOX.approved };
    writeAtomic(path.join(this.uploads, `${entry.id}.bin`), Buffer.from(await file.arrayBuffer()));
    const kept = [...all, entry].slice(-200);
    for (const old of all.filter((candidate) => !kept.includes(candidate))) fs.rmSync(path.join(this.uploads, `${old.id}.bin`), { force: true });
    writeAtomic(this.indexFile, JSON.stringify(kept));
    return json(200, { total_count: 1, entries: [{ type: 'file', id: entry.id, name }] });
  }
}

export class SimulatedPinecone {
  constructor({ stateDir, maxNamespaces = 50 }) {
    this.file = path.join(stateDir, 'pinecone.json');
    this.maxNamespaces = maxNamespaces;
  }

  #validVector(values) {
    return Array.isArray(values) && values.length === DIMENSION && values.every(Number.isFinite);
  }

  handle({ method, path: route, body }) {
    if (method !== 'POST') return notFound();
    const input = parseBody(body);
    if (!input) return json(400, { code: 3, message: 'Invalid JSON body' });
    const namespace = String(input.namespace || '');
    const index = readJson(this.file, {});
    if (route === '/vectors/upsert') {
      if (!Array.isArray(input.vectors) || !input.vectors.length) return json(400, { code: 3, message: 'vectors is required' });
      if (!input.vectors.every((v) => typeof v?.id === 'string' && this.#validVector(v.values))) return json(400, { code: 3, message: `Vector dimension must be ${DIMENSION}` });
      const vectors = new Map((Object.hasOwn(index, namespace) ? index[namespace] : []).map((v) => [v.id, v]));
      for (const { id, values, metadata = {} } of input.vectors) vectors.set(id, { id, values, metadata });
      delete index[namespace];
      index[namespace] = [...vectors.values()].slice(-1000);
      for (const old of Object.keys(index).slice(0, -this.maxNamespaces)) delete index[old];
      writeAtomic(this.file, JSON.stringify(index));
      return json(200, { upsertedCount: input.vectors.length });
    }
    if (route === '/query') {
      if (!this.#validVector(input.vector)) return json(400, { code: 3, message: `Vector dimension must be ${DIMENSION}` });
      const topK = Math.min(Math.max(1, Number(input.topK) || 1), 100);
      const matches = (Object.hasOwn(index, namespace) ? index[namespace] : [])
        .map((v) => ({ id: v.id, score: Number(cosine(v.values, input.vector).toFixed(6)), ...(input.includeMetadata ? { metadata: v.metadata } : {}) }))
        .sort((a, b) => b.score - a.score)
        .slice(0, topK);
      return json(200, { matches, namespace });
    }
    return notFound();
  }
}

export class ForwardBackend {
  constructor({ provider, baseUrl, pineconeIndex, fetchImpl = fetch }) {
    this.provider = provider;
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.pineconeIndex = pineconeIndex;
    this.fetch = fetchImpl;
  }

  // The real Pinecone connector addresses an index as /indexes/<name>/... The
  // airlock blocks that whole tree, so the index is pinned here where no
  // payload can choose it.
  upstreamPath(route) {
    return this.provider === 'pinecone' ? `/indexes/${encodeURIComponent(this.pineconeIndex)}${route}` : route;
  }

  async handle({ method, path: route, query = '', body, headers }) {
    const outbound = { accept: headers.accept || 'application/json', 'user-agent': 'glasshouse' };
    if (headers['content-type']) outbound['content-type'] = headers['content-type'];
    const target = `${this.baseUrl}${this.upstreamPath(route)}${query}`;
    // If a URL parser would change one byte, this is not the path that was judged.
    if (new URL(target).href !== target) throw new Error('Refusing to forward a URL that does not round trip');
    const response = await this.fetch(target, {
      method,
      headers: outbound,
      body: method === 'GET' || method === 'HEAD' ? undefined : body,
      signal: AbortSignal.timeout(20_000),
    });
    return {
      status: response.status,
      headers: { 'content-type': response.headers.get('content-type') || 'application/octet-stream' },
      body: Buffer.from(await response.arrayBuffer()),
    };
  }
}
