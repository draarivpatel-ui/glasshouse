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
  return { provider, match: 'connected', baseUrl, kind: provider };
}

// The gateway URL path names the connector type: /v1/gateway/github/ for the
// OAuth connector, /v1/gateway/custom_api/ for a Custom API connector.
function gatewayKind(baseUrl) {
  const url = String(baseUrl || '');
  if (url.includes('/v1/gateway/custom_api/')) return 'custom_api';
  if (url.includes('/v1/gateway/github/')) return 'github';
  return null;
}

// Extracts the connector id from a gateway URL `/v1/gateway/<type>/<id>`.
function gatewayConnectorId(baseUrl) {
  const m = String(baseUrl || '').match(/^http:\/\/sprite\.internal\/v1\/gateway\/(?:github|custom_api)\/([^/?#]+)/);
  return m ? m[1] : '';
}

function hasExplicitUpstream(connector) {
  return Boolean(
    (typeof connector?.upstream_host === 'string' && connector.upstream_host.trim()) ||
    (typeof connector?.upstream_url === 'string' && connector.upstream_url.trim())
  );
}

// Exact upstream host matching. Only the allowlisted hostname qualifies a
// Custom API connector for GitHub. A display name, a substring or a lookalike
// host never does, and when both fields are present both must match.
const GITHUB_UPSTREAM_HOST = 'api.github.com';

function normalizeHost(host) {
  return String(host).trim().toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
}

function upstreamHosts(connector) {
  const hosts = [];
  if (typeof connector?.upstream_host === 'string' && connector.upstream_host.trim()) hosts.push(normalizeHost(connector.upstream_host));
  if (typeof connector?.upstream_url === 'string' && connector.upstream_url.trim()) {
    try {
      hosts.push(normalizeHost(new URL(connector.upstream_url).hostname));
    } catch {
      hosts.push('');
    }
  }
  return hosts;
}

function matchesGitHubUpstream(connector) {
  const hosts = upstreamHosts(connector);
  return hosts.length > 0 && hosts.every((host) => host === GITHUB_UPSTREAM_HOST);
}

function matchesPinnedId(connector, connectorId) {
  if (!connectorId) return true;
  const want = String(connectorId);
  const id = String(connector?.id || connector?.connection_id || gatewayConnectorId(connector?.gateway_base_url) || '');
  return id === want;
}

// A Custom API connector is accepted for GitHub only when it is explicitly
// connected (never defaulting unknown state to connected), respects any
// pinned GLASSHOUSE_GITHUB_CONNECTOR_ID, and fronts api.github.com (never an
// unrelated upstream host).
function isGitHubCustomApi(connector, connectorId, { requireConnectedState = true } = {}) {
  if (!connector || typeof connector !== 'object') return false;
  const type = String(connector.provider || connector.type || connector.connector_type || gatewayKind(connector.gateway_base_url) || '');
  if (type !== 'custom_api') return false;
  if (requireConnectedState) {
    const state = String(connector.match || connector.status || connector.state || '');
    if (state !== 'connected') return false;
  }
  if (connectorId) {
    if (!matchesPinnedId(connector, connectorId)) return false;
    if (hasExplicitUpstream(connector) && !matchesGitHubUpstream(connector)) return false;
    return true;
  }
  return matchesGitHubUpstream(connector);
}

// Parses `sprite-env connectors list` output. Accepts a bare array or an object
// with a `connections` (already-connected bucket in sprite-env), `connectors`
// or `items` array.
function parseConnectorList(stdout) {
  const data = JSON.parse(stdout);
  if (Array.isArray(data)) return { items: data, fromConnectionsBucket: false };
  if (Array.isArray(data?.connections)) return { items: data.connections, fromConnectionsBucket: true };
  for (const key of ['connectors', 'items']) {
    if (Array.isArray(data?.[key])) return { items: data[key], fromConnectionsBucket: false };
  }
  return { items: [], fromConnectionsBucket: false };
}

// GitHub discovery pins GLASSHOUSE_GITHUB_CONNECTOR_ID first when set so a
// broader OAuth connector can never override an explicit pin. Without a pin,
// it checks `sprite-env connectors find <query>` and then falls back to
// scanning `sprite-env connectors list` for a connected custom_api connector
// fronting api.github.com. Both paths return the same zero-key gateway URL.
export async function discoverGitHubConnector(exec = run, { query = 'github', connectorId = null } = {}) {
  // When GLASSHOUSE_GITHUB_CONNECTOR_ID is pinned, resolve that exact id from
  // `connectors list` only, so an unpinned OAuth connector can never override it.
  if (connectorId) {
    try {
      const { stdout } = await exec('sprite-env', ['connectors', 'list'], { timeout: 15_000 });
      const { items, fromConnectionsBucket } = parseConnectorList(stdout);
      const match = items.find((connector) => isGitHubCustomApi(connector, connectorId, { requireConnectedState: !fromConnectionsBucket }));
      if (!match) {
        return { provider: 'github', match: 'none', reason: `pinned custom_api connector ${connectorId} not connected` };
      }
      const baseUrl = match.gateway_base_url;
      if (gatewayKind(baseUrl) === 'custom_api' && String(baseUrl).startsWith('http://sprite.internal/v1/gateway/')) {
        return { provider: 'github', match: 'connected', baseUrl, kind: 'custom_api' };
      }
      return { provider: 'github', match: 'error', reason: 'pinned custom_api connector has an unexpected gateway URL' };
    } catch (error) {
      return { provider: 'github', match: 'error', reason: error.code === 'ENOENT' ? 'sprite-env not found' : `list failed: ${error.message.slice(0, 160)}` };
    }
  }

  // Step 1: try the direct find, using the configured query (default `github`).
  let direct;
  try {
    const { stdout } = await exec('sprite-env', ['connectors', 'find', query], { timeout: 15_000 });
    const result = JSON.parse(stdout);
    const baseUrl = result.connector?.gateway_base_url;
    if (result.match === 'connected') {
      const kind = gatewayKind(baseUrl);
      if (kind === 'github' && String(baseUrl).startsWith('http://sprite.internal/v1/gateway/github/')) {
        return { provider: 'github', match: 'connected', baseUrl, kind };
      }
      if (kind === 'custom_api' && String(baseUrl).startsWith('http://sprite.internal/v1/gateway/custom_api/')) {
        if (isGitHubCustomApi(result.connector, null, { requireConnectedState: false })) {
          return { provider: 'github', match: 'connected', baseUrl, kind: 'custom_api' };
        }
        direct = { provider: 'github', match: 'error', reason: 'custom_api connector does not match api.github.com' };
      } else {
        direct = { provider: 'github', match: 'error', reason: 'unexpected gateway URL' };
      }
    } else {
      direct = { provider: 'github', match: result.match || 'none', reason: String(result.connector?.access_reason || result.next_step?.message || `connector is ${result.match || 'missing'}`).slice(0, 200) };
    }
  } catch (error) {
    direct = { provider: 'github', match: 'error', reason: error.code === 'ENOENT' ? 'sprite-env not found' : `discovery failed: ${error.message.slice(0, 160)}` };
  }

  // Step 2: fall back to scanning the connector list for a custom_api GitHub.
  let listed;
  try {
    const { stdout } = await exec('sprite-env', ['connectors', 'list'], { timeout: 15_000 });
    const { items, fromConnectionsBucket } = parseConnectorList(stdout);
    const match = items.find((connector) => isGitHubCustomApi(connector, null, { requireConnectedState: !fromConnectionsBucket }));
    if (match) {
      const baseUrl = match.gateway_base_url;
      if (gatewayKind(baseUrl) === 'custom_api' && String(baseUrl).startsWith('http://sprite.internal/v1/gateway/custom_api/')) {
        return { provider: 'github', match: 'connected', baseUrl, kind: 'custom_api' };
      }
      listed = { provider: 'github', match: 'error', reason: 'custom_api connector has an unexpected gateway URL' };
    } else {
      listed = { provider: 'github', match: 'none', reason: 'no connected custom_api connector for api.github.com' };
    }
  } catch (error) {
    listed = { provider: 'github', match: 'error', reason: error.code === 'ENOENT' ? 'sprite-env not found' : `list failed: ${error.message.slice(0, 160)}` };
  }

  if (direct.match === 'error' && listed.match !== 'error') return listed;
  return direct;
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
    let found = { match: 'local', reason: 'local mode', kind: null };
    if (config.mode === 'sprite') {
      found = provider === 'github'
        ? await discoverGitHubConnector(exec, { query: config.live.githubConnectorQuery, connectorId: config.live.githubConnectorId })
        : await discoverConnector(provider, exec);
      const missing = REQUIRED[provider](config.live);
      if (found.match === 'connected' && missing) found = { ...found, match: 'unconfigured', reason: missing };
    }
    const live = found.match === 'connected';
    const kind = live ? (found.kind || provider) : null;
    backends[provider] = live ? new ForwardBackend({ provider, baseUrl: found.baseUrl, pineconeIndex: config.live.pineconeIndex, fetchImpl }) : simulated[provider];
    transports[provider] = {
      provider,
      transport: live ? 'live' : 'simulated',
      kind,
      label: live ? `live (${kind})` : 'simulated',
      match: found.match,
      reason: live ? null : found.reason,
    };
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
