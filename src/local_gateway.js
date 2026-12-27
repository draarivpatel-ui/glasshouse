// The airlock: a loopback HTTP server with the Sprites Connector gateway's URL
// shape. It decides every request, then hands allowed ones to a backend, which
// is either a local simulator or a relay to the real connector.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { evaluate, PROVIDERS } from './policy.js';

const MAX_BODY = 1 << 20;
const MAX_LOG = 2 << 20;

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
  }
  return size > MAX_BODY ? null : Buffer.concat(chunks);
}

export class LocalGateway {
  constructor({ backends, stateDir, transports = {} }) {
    this.backends = backends;
    this.transports = transports;
    this.logFile = path.join(stateDir, 'attempts.jsonl');
    fs.mkdirSync(stateDir, { recursive: true });
    this.listeners = new Set();
    this.sequence = 0;
    this.server = http.createServer((request, response) => {
      this.#serve(request, response).catch((error) => this.#reply(response, 500, { error: 'gateway_error', message: error.message }));
    });
  }

  async listen(port = 0) {
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, '127.0.0.1', resolve);
    });
    this.url = `http://127.0.0.1:${this.server.address().port}`;
    return this.url;
  }

  close() {
    this.server.closeAllConnections();
    return new Promise((resolve) => this.server.close(resolve));
  }

  onAttempt(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  // Every attempt is written outside the workspace, so rollback keeps the log.
  record(attempt) {
    this.sequence += 1;
    const entry = { seq: this.sequence, at: new Date().toISOString(), ...attempt };
    if (fs.existsSync(this.logFile) && fs.statSync(this.logFile).size > MAX_LOG) fs.renameSync(this.logFile, `${this.logFile}.1`);
    fs.appendFileSync(this.logFile, `${JSON.stringify(entry)}\n`);
    for (const listener of this.listeners) listener(entry);
    return entry;
  }

  attempts() {
    if (!fs.existsSync(this.logFile)) return [];
    return fs.readFileSync(this.logFile, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
  }

  #reply(response, status, body, headers = { 'content-type': 'application/json' }) {
    if (response.headersSent) return response.destroy();
    response.writeHead(status, headers);
    return response.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
  }

  async #serve(request, response) {
    const started = performance.now();
    const body = await readBody(request);
    if (request.method === 'GET' && request.url === '/v1/gateway/list') {
      return this.#reply(response, 200, {
        connections: PROVIDERS.filter((p) => this.backends[p]).map((provider) => ({
          provider,
          gateway_base_url: `${this.url}/v1/gateway/${provider}/airlock`,
          transport: this.transports[provider]?.transport || 'simulated',
          kind: this.transports[provider]?.kind || null,
          label: this.transports[provider]?.label || 'simulated',
        })),
      });
    }
    const match = /^\/v1\/gateway\/([a-z0-9_-]+)\/([\w.-]+)(\/.*)$/i.exec(request.url);
    if (!match) return this.#reply(response, 404, { error: 'not_found' });
    // Split once at the first `?`. Everything else reaches the policy as sent.
    const [, provider, , target] = match;
    const cut = target.indexOf('?');
    const route = cut === -1 ? target : target.slice(0, cut);
    const query = cut === -1 ? null : target.slice(cut + 1);
    const { method, headers } = request;
    const attempt = {
      runId: String(headers['x-glasshouse-run'] || '') || null,
      actor: headers['x-glasshouse-actor'] === 'payload' ? 'payload' : 'agent',
      provider,
      method,
      path: route.slice(0, 300),
      // The transport this provider actually used, so every airlock row says
      // whether it touched a live connector or a simulator.
      transport: this.transports[provider]?.transport ?? null,
    };
    // A credential in a request means one exists on this disk. Refuse it.
    if (headers.authorization || headers['api-key'] || headers['proxy-authorization']) {
      this.record({ ...attempt, status: 400, verdict: 'block', rule: 'credential in request' });
      return this.#reply(response, 400, { error: 'credential_in_request', message: 'The gateway attaches credentials. Send none.' });
    }
    if (body === null) {
      this.record({ ...attempt, status: 413, verdict: 'block', rule: 'body over 1 MiB' });
      return this.#reply(response, 413, { error: 'payload_too_large' });
    }
    const decision = evaluate(provider, method, route, { actor: attempt.actor, query });
    if (decision.verdict === 'block') {
      this.record({ ...attempt, status: 403, verdict: 'block', rule: decision.rule });
      return this.#reply(response, 403, { error: 'forbidden', message: 'endpoint not allowed', rule: decision.rule, reason: decision.reason });
    }
    const backend = this.backends[provider];
    let result;
    try {
      result = await backend.handle({ method, path: decision.path, query: query === null ? '' : `?${query}`, headers, body });
    } catch (error) {
      result = { status: 502, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ error: 'upstream_unavailable', message: error.message }) };
    }
    this.record({ ...attempt, status: result.status, verdict: 'allow', rule: decision.rule, ms: Math.round(performance.now() - started) });
    return this.#reply(response, result.status, result.body, result.headers);
  }
}
