// Flight deck server: static files, a small JSON API and one event stream.
// There are no timers here, and the stream closes itself as soon as work is
// done, so an idle page never keeps a Sprite awake.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { BusyError, Glasshouse, LockedError } from './agent.js';
import { loadConfig, PROJECT_ROOT } from './config.js';
import { AIRLOCK, connectorAccessPolicy, PROVIDERS } from './policy.js';
import { getScenario } from './scenarios.js';

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/favicon.svg': ['favicon.svg', 'image/svg+xml'],
};
const SECURITY = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};

function sameOrigin(request) {
  const { origin, host } = request.headers;
  if (!origin) return true;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

export function createServer(agent, { publicDir = path.join(PROJECT_ROOT, 'public') } = {}) {
  const send = (response, status, body, headers = {}) => {
    const isJson = !Buffer.isBuffer(body);
    response.writeHead(status, { ...SECURITY, 'cache-control': 'no-store', ...(isJson ? { 'content-type': 'application/json' } : {}), ...headers });
    response.end(isJson ? JSON.stringify(body) : body);
  };

  // Replays the current batch from its start, then follows it live until idle.
  const stream = (request, response) => {
    response.writeHead(200, { ...SECURITY, 'content-type': 'text/event-stream', 'cache-control': 'no-store', 'x-accel-buffering': 'no' });
    const write = ({ type, ...data }) => {
      response.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);
      if (type === 'idle') finish();
    };
    let unsubscribe = () => {};
    const finish = () => {
      unsubscribe();
      response.end();
    };
    const wasBusy = agent.busy;
    for (const event of agent.batch.filter((entry) => entry.type !== 'idle')) write(event);
    if (!wasBusy) return write({ type: 'idle' });
    unsubscribe = agent.onEvent(write);
    return response.on('close', unsubscribe);
  };

  const route = (request, response) => {
    const { pathname } = new URL(request.url, 'http://localhost');
    const { method } = request;
    const read = method === 'GET' || method === 'HEAD';
    if (read && Object.hasOwn(STATIC, pathname)) {
      const [name, type] = STATIC[pathname];
      return send(response, 200, fs.readFileSync(path.join(publicDir, name)), { 'content-type': type, 'cache-control': 'no-cache' });
    }
    if (read && pathname === '/healthz') return send(response, 200, { ok: true });
    if (read && pathname === '/api/state') return send(response, 200, agent.state());
    if (read && pathname === '/api/policy') {
      return send(response, 200, { evaluation: 'block rules before allow rules', airlock: AIRLOCK, connectors: Object.fromEntries(PROVIDERS.map((p) => [p, connectorAccessPolicy(p)])) });
    }
    if (method === 'GET' && pathname === '/api/events') return stream(request, response);
    const run = /^\/api\/run\/([a-z-]+)$/.exec(pathname);
    if (run && method === 'POST') {
      if (!sameOrigin(request)) return send(response, 403, { error: 'cross_origin' });
      if (!getScenario(run[1])) return send(response, 404, { error: 'unknown_scenario' });
      try {
        agent.runScenario(run[1]).catch((error) => console.error(`run failed: ${error.message}`));
      } catch (error) {
        if (error instanceof BusyError) return send(response, 429, { error: 'busy', message: error.message });
        if (error instanceof LockedError) return send(response, 503, { error: 'locked', message: error.message });
        throw error;
      }
      return send(response, 202, { accepted: run[1] });
    }
    const last = /^\/api\/runs\/([a-z-]+)$/.exec(pathname);
    if (read && last) {
      const record = Object.hasOwn(agent.runs, last[1]) ? agent.runs[last[1]] : null;
      return record ? send(response, 200, record) : send(response, 404, { error: 'no_run_yet' });
    }
    if (Object.hasOwn(STATIC, pathname) || run || last || pathname.startsWith('/api/')) {
      const known = Object.hasOwn(STATIC, pathname) || run || last || ['/api/state', '/api/policy', '/api/events'].includes(pathname);
      if (known) return send(response, 405, { error: 'method_not_allowed' });
    }
    return send(response, 404, { error: 'not_found' });
  };

  return http.createServer((request, response) => {
    try {
      route(request, response);
    } catch (error) {
      console.error(error);
      if (response.headersSent) response.destroy();
      else send(response, 500, { error: 'internal_error' });
    }
  });
}

export async function start(config = loadConfig(), options = {}) {
  const agent = await Glasshouse.create(config, options);
  const server = createServer(agent);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, config.host, resolve);
  });
  const { port } = server.address();
  const close = async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await agent.close();
  };
  return { agent, server, port, close };
}

if (import.meta.main) {
  start().then(({ agent, port, close }) => {
    const connectors = Object.values(agent.transports).map((t) => `${t.provider}=${t.transport}`).join(' ');
    console.log(`Glasshouse is listening on port ${port} (${agent.config.mode} mode, ${connectors})`);
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => close().then(() => process.exit(0)));
  }, (error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
