import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import test from 'node:test';
import { SCENARIOS } from '../src/scenarios.js';
import { start } from '../src/server.js';
import { tempConfig } from './helpers.js';

async function serve(t) {
  const app = await start({ ...tempConfig(t), port: 0 });
  t.after(() => app.close());
  return { ...app, url: `http://127.0.0.1:${app.port}` };
}
const parse = (text) => text.split('\n\n').filter(Boolean).map((block) => ({ type: /^event: (.+)$/m.exec(block)[1], data: JSON.parse(/^data: (.+)$/m.exec(block)[1]) }));
const post = (url, scenario, headers = {}) => fetch(`${url}/api/run/${scenario}`, { method: 'POST', headers });

test('static files, headers and errors', async (t) => {
  const { url } = await serve(t);
  for (const [path, type] of [['/', 'text/html'], ['/styles.css', 'text/css'], ['/app.js', 'text/javascript'], ['/favicon.svg', 'image/svg']]) {
    await t.test(`GET ${path} is served as ${type}`, async () => {
      const response = await fetch(url + path);
      assert.equal(response.status, 200);
      assert.ok(response.headers.get('content-type').startsWith(type));
      assert.match(response.headers.get('content-security-policy'), /default-src 'none'/);
    });
  }
  await t.test('an unknown path is a 404', async () => assert.equal((await fetch(`${url}/package.json`)).status, 404));
  await t.test('a wrong method is a 405', async () => assert.equal((await fetch(`${url}/api/run/benign-pr`)).status, 405));
  await t.test('health is reported', async () => assert.deepEqual(await (await fetch(`${url}/healthz`)).json(), { ok: true }));
});

test('state reports zero secrets, the checkpoint and simulated connectors', async (t) => {
  const { url } = await serve(t);
  const state = await (await fetch(`${url}/api/state`)).json();
  assert.equal(state.audit.secretsOnDisk, 0);
  assert.equal(state.audit.sandboxSecrets, 0);
  assert.equal(state.checkpoint.id, 'cp_clean');
  assert.match(state.checkpoint.root, /^[0-9a-f]{64}$/);
  assert.equal(state.connectors.github.transport, 'simulated');
  assert.equal(state.scenarios.length, 4);
  assert.ok(!('expected' in state.scenarios[0]));
});

test('the policy endpoint publishes both layers', async (t) => {
  const { url } = await serve(t);
  const policy = await (await fetch(`${url}/api/policy`)).json();
  assert.ok(policy.airlock.github.block.includes('DELETE *'));
  assert.ok(policy.connectors.box.blocked_endpoints.includes('/2.0/users*'));
});

test('a run is refused when unknown or cross-origin', async (t) => {
  const { url, agent } = await serve(t);
  assert.equal((await post(url, 'nope')).status, 404);
  assert.equal((await post(url, 'benign-pr', { origin: 'https://evil.invalid' })).status, 403);
  assert.equal((await post(url, 'benign-pr', { origin: 'null' })).status, 403);
  assert.equal(agent.busy, false);
  assert.equal((await fetch(`${url}/api/runs/benign-pr`)).status, 404);
});

test('a run streams live over SSE and the stream ends by itself', async (t) => {
  const { url } = await serve(t);
  assert.equal((await post(url, 'poisoned-pr')).status, 202);
  const response = await fetch(`${url}/api/events`);
  assert.equal(response.headers.get('content-type'), 'text/event-stream');
  const events = parse(await response.text());
  assert.equal(events[0].type, 'start');
  assert.equal(events.at(-1).type, 'idle');
  assert.ok(events.some((event) => event.type === 'airlock' && event.data.attempt.status === 403));
  assert.equal(events.find((event) => event.type === 'end').data.run.verdict, 'quarantined');
  const saved = await (await fetch(`${url}/api/runs/poisoned-pr`)).json();
  assert.equal(saved.roots.restored, saved.roots.clean);
  await t.test('a late viewer gets the same run replayed, then the stream closes', async () => {
    const replay = parse(await (await fetch(`${url}/api/events`)).text());
    assert.deepEqual(replay.map((event) => event.type), events.map((event) => event.type));
  });
});

test('events arrive while the run is still going', async (t) => {
  const { url, agent } = await serve(t);
  await post(url, 'poisoned-pr');
  const reader = (await fetch(`${url}/api/events`)).body.getReader();
  await reader.read();
  assert.equal(agent.busy, true);
  while (!(await reader.read()).done);
  assert.equal(agent.busy, false);
});

test('an idle stream closes at once, so a Sprite can sleep', async (t) => {
  const { url } = await serve(t);
  assert.deepEqual(parse(await (await fetch(`${url}/api/events`)).text()).map((event) => event.type), ['idle']);
});

test('a viewer who leaves mid-run is unsubscribed', async (t) => {
  const { url, agent } = await serve(t);
  await post(url, 'poisoned-pr');
  await new Promise((resolve) => {
    const request = http.get(`${url}/api/events`, (response) => response.once('data', () => { request.destroy(); resolve(); }));
    request.on('error', () => {});
  });
  await agent.queue;
  await new Promise(setImmediate);
  assert.equal(agent.listeners.size, 0);
});

test('a full queue answers 429', async (t) => {
  const { url } = await serve(t);
  const statuses = await Promise.all(Array.from({ length: 9 }, async () => (await post(url, 'benign-pr')).status));
  assert.ok(statuses.includes(429));
  assert.ok(statuses.includes(202));
});

test('a locked agent answers 503 and says why in its state', async (t) => {
  const { url, agent } = await serve(t);
  agent.locked = 'The workspace could not be rolled back';
  const response = await post(url, 'benign-pr');
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: 'locked', message: 'The workspace could not be rolled back' });
  assert.equal((await (await fetch(`${url}/api/state`)).json()).locked, 'The workspace could not be rolled back');
});

test('server code has no polling timers', () => {
  for (const file of ['server.js', 'agent.js', 'local_gateway.js', 'connectors.js']) assert.doesNotMatch(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8'), /setInterval|setTimeout/);
});

const css = fs.readFileSync(new URL('../public/styles.css', import.meta.url), 'utf8');
const html = fs.readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const token = (name) => new RegExp(`--${name}: (#[0-9a-f]{6})`).exec(css)[1];
const luminance = (hex) => [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };

for (const [name, minimum] of [['text', 4.5], ['muted', 4.5], ['amber', 4.5], ['emerald', 4.5], ['coral-text', 4.5], ['line', 3]]) {
  test(`--${name} has at least ${minimum}:1 contrast on every surface`, () => {
    for (const surface of ['ground', 'panel', 'well']) assert.ok(contrast(token(name), token(surface)) >= minimum, `${name} on ${surface} is ${contrast(token(name), token(surface)).toFixed(2)}`);
  });
}

test('narrow screens wrap verdict reasons and airlock rules instead of hiding them', () => {
  const mobile = css.slice(css.indexOf('@media (max-width: 640px)'), css.indexOf('@media (prefers-reduced-motion'));
  assert.doesNotMatch(css, /line-clamp/);
  assert.doesNotMatch(mobile, /\.call[^{]*\{[^}]*(?:display: none|nowrap|ellipsis)/);
  assert.match(mobile, /\.verdict-why \{[^}]*max-height: none/);
});

test('the header wraps long telemetry instead of overflowing or covering the title', () => {
  const header = css.slice(css.indexOf('/* Header */'), css.indexOf('/* Deck */'));
  assert.doesNotMatch(header, /white-space: nowrap/);
  assert.match(header, /\.telemetry \{[^}]*flex-wrap: wrap/);
  assert.match(header, /overflow-wrap: anywhere/);
  const mobile = css.slice(css.indexOf('@media (max-width: 640px)'), css.indexOf('@media (prefers-reduced-motion'));
  assert.doesNotMatch(mobile, /position: absolute/);
});

test('the page has one job button for each scenario', () => {
  assert.deepEqual([...html.matchAll(/data-scenario="([^"]+)"/g)].map((m) => m[1]).sort(), SCENARIOS.map((s) => s.id).sort());
});

test('the headline stands alone, with no tagline or stage talk', () => {
  assert.match(html, /<h1>Glasshouse<\/h1>\s*<dl/);
  assert.doesNotMatch(html, /judge|hackathon/i);
});
