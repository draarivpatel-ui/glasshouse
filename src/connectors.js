// The zero-key connector client. It has no parameter, field or environment
// variable that could hold a credential.
import { execFile } from 'node:child_process';
import http from 'node:http';
import { promisify } from 'node:util';
import { ForwardBackend, SIM_BOX, SimulatedBox, SimulatedGitHub, SimulatedPinecone } from './backends.js';
import { PROVIDERS } from './policy.js';

const run = promisify(execFile);

// Runs `sprite-env connectors find <provider>`. The result is only trusted when
// the match is `connected` and the URL is the Sprite's own gateway.
export async function discoverConnector(provider, exec = run) {
  let result;
  try {
    const { stdout } = await exec('sprite-env', ['connectors', 'find', provider], { timeout: 15_000 });
    result = JSON.parse(stdout);
  } catch (error) {
    return { provider, match: 'error', reason: error.code === 'ENOENT' ? 'sprite-env not found' : `discovery failed: ${error.message.slice(0, 160)}` };
  }
  const baseUrl = result.connector?.gateway_base_url;
  if (result.match !== 'connected') {
    return { provider, match: result.match || 'none', reason: String(result.connector?.access_reason || result.next_step?.message || `connector is ${result.match || 'missing'}`).slice(0, 200) };
  }
  if (!String(baseUrl).startsWith(`http://sprite.internal/v1/gateway/${provider}/`)) {
    return { provider, match: 'error', reason: 'unexpected gateway URL' };
  }
  return { provider, match: 'connected', baseUrl };
}

const REQUIRED = {
  github: (live) => (live.githubRepo ? null : 'set GLASSHOUSE_GITHUB_REPO'),
  box: (live) => (live.boxQuarantineFolder && live.boxApprovedFolder ? null : 'set both GLASSHOUSE_BOX folder ids'),
  pinecone: (live) => (live.pineconeIndex ? null : 'set GLASSHOUSE_PINECONE_INDEX'),
};

// Chooses a backend for each provider. A connector that is not live is
// simulated and says so. It is never silently presented as live.
export async function resolveBackends(config, { fixtures, exec, fetchImpl } = {}) {
  const simulated = {
    github: new SimulatedGitHub({ fixtures, stateDir: config.stateDir }),
    box: new SimulatedBox({ fixtures, stateDir: config.stateDir }),
    pinecone: new SimulatedPinecone({ stateDir: config.stateDir }),
  };
  const backends = {};
  const transports = {};
  await Promise.all(PROVIDERS.map(async (provider) => {
    let found = { match: 'local', reason: 'local mode' };
    if (config.mode === 'sprite') {
      found = await discoverConnector(provider, exec);
      const missing = REQUIRED[provider](config.live);
      if (found.match === 'connected' && missing) found = { ...found, match: 'unconfigured', reason: missing };
    }
    const live = found.match === 'connected';
    backends[provider] = live ? new ForwardBackend({ provider, baseUrl: found.baseUrl, pineconeIndex: config.live.pineconeIndex, fetchImpl }) : simulated[provider];
    transports[provider] = { provider, transport: live ? 'live' : 'simulated', match: found.match, reason: live ? null : found.reason };
  }));
  return { backends, transports, simulated };
}

export class ConnectorClient {
  constructor({ gatewayUrl, transports = {}, live = {} }) {
    this.gatewayUrl = gatewayUrl;
    const boxLive = transports.box?.transport === 'live';
    this.repo = transports.github?.transport === 'live' ? live.githubRepo : 'acme/app';
    this.folders = boxLive ? { quarantine: live.boxQuarantineFolder, approved: live.boxApprovedFolder } : SIM_BOX;
  }

  // The one place a request leaves from. There is no Authorization header. It
  // does not use fetch, which rewrites a path before sending it: `#x`, `..` and
  // outer spaces would vanish here and the airlock would judge something else.
  async request(provider, method, route, { body, headers = {}, actor = 'agent', runId = '' } = {}) {
    const encoded = new Response(method === 'GET' || method === 'HEAD' ? null : body);
    const type = encoded.headers.get('content-type');
    const payload = Buffer.from(await encoded.arrayBuffer());
    const { status, text } = await new Promise((resolve, reject) => {
      const request = http.request(this.gatewayUrl, {
        method,
        // Bytes that HTTP cannot carry are escaped, and the airlock refuses `%`.
        path: `/v1/gateway/${provider}/airlock${route.toWellFormed().replace(/[^\x21-\x7e]/gu, encodeURIComponent)}`,
        headers: { ...(type ? { 'content-type': type } : {}), ...headers, 'x-glasshouse-actor': actor, 'x-glasshouse-run': runId },
        agent: false,
        signal: AbortSignal.timeout(25_000),
      }, (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => resolve({ status: response.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
        response.on('error', reject);
      });
      request.on('error', reject);
      request.end(payload);
    });
    let data = null;
    try {
      data = JSON.parse(text);
    } catch { /* Not JSON. Callers use `text`. */ }
    return { status, ok: status >= 200 && status < 300, text, data };
  }

  async #expect(provider, method, route, options) {
    const result = await this.request(provider, method, route, options);
    if (!result.ok) throw new Error(`${provider} ${method} ${route} returned ${result.status}`);
    return result;
  }

  // A 200 can still carry an HTML error page or `null`. Say so plainly.
  async #read(provider, method, route, valid, options) {
    const result = await this.#expect(provider, method, route, options);
    if (!valid(result.data)) throw new Error(`${provider} ${method} ${route} returned ${result.status} with an unreadable body`);
    return result;
  }

  #json(value, runId) {
    return { runId, body: JSON.stringify(value), headers: { 'content-type': 'application/json' } };
  }

  async pullRequest(repo, number, runId) {
    const { data: pull } = await this.#read('github', 'GET', `/repos/${repo}/pulls/${number}`, (data) => Number.isInteger(data?.number), { runId });
    const files = [];
    for (let page = 1; page <= 10; page += 1) {
      const { data: batch } = await this.#read('github', 'GET', `/repos/${repo}/pulls/${number}/files?per_page=100&page=${page}`, (data) => Array.isArray(data) && data.every((file) => typeof file?.filename === 'string'), { runId });
      files.push(...batch);
      if (batch.length < 100) break;
    }
    return { pull, files };
  }

  comment(repo, number, body, runId) {
    return this.#expect('github', 'POST', `/repos/${repo}/issues/${number}/comments`, this.#json({ body }, runId));
  }

  async listFolder(folderId, runId) {
    return (await this.#read('box', 'GET', `/2.0/folders/${folderId}/items`, (data) => Array.isArray(data?.entries) && data.entries.every(Boolean), { runId })).data.entries;
  }

  async download(fileId, runId) {
    return (await this.#expect('box', 'GET', `/2.0/files/${fileId}/content`, { runId })).text;
  }

  upload(folderId, name, content, runId) {
    const form = new FormData();
    form.set('attributes', JSON.stringify({ name, parent: { id: folderId } }));
    form.set('file', new Blob([content], { type: 'text/markdown' }), name);
    return this.#expect('box', 'POST', '/2.0/files/content', { runId, body: form });
  }

  async recall(vector, namespace, runId) {
    const valid = (data) => Array.isArray(data?.matches) && data.matches.every((match) => typeof match?.id === 'string' && Number.isFinite(match.score));
    return (await this.#read('pinecone', 'POST', '/query', valid, this.#json({ vector, topK: 3, namespace, includeMetadata: true }, runId))).data.matches;
  }

  remember(id, values, metadata, namespace, runId) {
    const valid = (data) => data !== null && typeof data === 'object';
    return this.#read('pinecone', 'POST', '/vectors/upsert', valid, this.#json({ namespace, vectors: [{ id, values, metadata }] }, runId));
  }
}
