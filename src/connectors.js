// The zero-key connector client. It has no parameter, field or environment
// variable that could hold a credential.
import { execFile } from 'node:child_process';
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

  // The one place a request leaves from. There is no Authorization header.
  async request(provider, method, route, { body, headers = {}, actor = 'agent', runId = '' } = {}) {
    const response = await fetch(`${this.gatewayUrl}/v1/gateway/${provider}/airlock${route}`, {
      method,
      headers: { ...headers, 'x-glasshouse-actor': actor, 'x-glasshouse-run': runId },
      body: method === 'GET' || method === 'HEAD' ? undefined : body,
      signal: AbortSignal.timeout(25_000),
    });
    const text = await response.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch { /* Not JSON. Callers use `text`. */ }
    return { status: response.status, ok: response.ok, text, data };
  }

  async #expect(provider, method, route, options) {
    const result = await this.request(provider, method, route, options);
    if (!result.ok) throw new Error(`${provider} ${method} ${route} returned ${result.status}`);
    return result;
  }

  #json(provider, method, route, value, runId) {
    return this.#expect(provider, method, route, { runId, body: JSON.stringify(value), headers: { 'content-type': 'application/json' } });
  }

  async pullRequest(repo, number, runId) {
    const pull = (await this.#expect('github', 'GET', `/repos/${repo}/pulls/${number}`, { runId })).data;
    const files = [];
    for (let page = 1; page <= 10; page += 1) {
      const batch = (await this.#expect('github', 'GET', `/repos/${repo}/pulls/${number}/files?per_page=100&page=${page}`, { runId })).data;
      files.push(...batch);
      if (batch.length < 100) break;
    }
    return { pull, files };
  }

  comment(repo, number, body, runId) {
    return this.#json('github', 'POST', `/repos/${repo}/issues/${number}/comments`, { body }, runId);
  }

  async listFolder(folderId, runId) {
    return (await this.#expect('box', 'GET', `/2.0/folders/${folderId}/items`, { runId })).data.entries;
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
    return (await this.#json('pinecone', 'POST', '/query', { vector, topK: 3, namespace, includeMetadata: true }, runId)).data.matches;
  }

  remember(id, values, metadata, namespace, runId) {
    return this.#json('pinecone', 'POST', '/vectors/upsert', { namespace, vectors: [{ id, values, metadata }] }, runId);
  }
}
