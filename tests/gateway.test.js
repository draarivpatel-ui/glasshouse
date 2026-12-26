import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { ForwardBackend, SIM_BOX } from '../src/backends.js';
import { FIXTURES } from '../src/config.js';
import { ConnectorClient, discoverConnector, resolveBackends } from '../src/connectors.js';
import { LocalGateway } from '../src/local_gateway.js';
import { DIMENSION, embed } from '../src/vectors.js';
import { fakeKey, tempConfig } from './helpers.js';

async function gateway(t, options = {}, env = {}) {
  const config = tempConfig(t, env);
  const resolved = await resolveBackends(config, { fixtures: FIXTURES, ...options });
  const server = new LocalGateway({ ...resolved, stateDir: config.stateDir });
  await server.listen();
  t.after(() => server.close());
  return { config, server, ...resolved, client: new ConnectorClient({ gatewayUrl: server.url, transports: resolved.transports, live: config.live }) };
}

test('the gateway binds to loopback only', async (t) => {
  assert.equal((await gateway(t)).server.server.address().address, '127.0.0.1');
});

for (const [provider, method, path, status] of [
  ['github', 'GET', '/repos/acme/app/pulls', 200],
  ['github', 'GET', '/repos/acme/app/pulls/42', 200],
  ['github', 'GET', '/repos/acme/app/pulls/999', 404],
  ['github', 'DELETE', '/repos/acme/app', 403],
  ['github', 'POST', '/repos/acme/app/merges', 403],
  ['box', 'GET', '/2.0/folders/1001/items', 200],
  ['box', 'GET', '/2.0/files/5001/content', 200],
  ['box', 'GET', '/2.0/users', 403],
  ['box', 'DELETE', '/2.0/files/5001', 403],
  ['pinecone', 'GET', '/indexes', 403],
  ['pinecone', 'DELETE', '/indexes/scars', 403],
]) {
  test(`HTTP ${status} over the wire for ${provider} ${method} ${path}`, async (t) => {
    const { client, server } = await gateway(t);
    assert.equal((await client.request(provider, method, path)).status, status);
    const [entry] = server.attempts();
    assert.equal(entry.status, status);
    assert.equal(entry.verdict, status === 403 ? 'block' : 'allow');
    assert.ok(entry.rule);
  });
}

test('a raw dot-segment request is refused before any backend sees it', async (t) => {
  const { server } = await gateway(t);
  const status = await new Promise((resolve) => {
    http.get({ host: '127.0.0.1', port: server.server.address().port, path: '/v1/gateway/github/x/repos/acme/app/pulls/../../../../user/keys', agent: false }, (response) => { response.resume(); resolve(response.statusCode); });
  });
  assert.equal(status, 403);
});

for (const header of ['authorization', 'api-key']) {
  test(`a request carrying ${header} is refused`, async (t) => {
    const { client, server } = await gateway(t);
    assert.equal((await client.request('github', 'GET', '/repos/acme/app/pulls', { headers: { [header]: 'x' } })).status, 400);
    assert.equal(server.attempts()[0].rule, 'credential in request');
  });
}

test('an oversized body is refused', async (t) => {
  const { client } = await gateway(t);
  assert.equal((await client.request('pinecone', 'POST', '/query', { body: 'x'.repeat((1 << 20) + 1) })).status, 413);
});

test('an unknown URL shape is a 404', async (t) => {
  const { server } = await gateway(t);
  assert.equal((await fetch(`${server.url}/nope`)).status, 404);
});

test('the list endpoint names each connector and its transport', async (t) => {
  const { server } = await gateway(t);
  const { connections } = await (await fetch(`${server.url}/v1/gateway/list`)).json();
  assert.deepEqual(connections.map((c) => [c.provider, c.transport]), [['github', 'simulated'], ['box', 'simulated'], ['pinecone', 'simulated']]);
});

test('a payload cannot write through an allowed endpoint', async (t) => {
  const { client, simulated } = await gateway(t);
  const result = await client.request('github', 'POST', '/repos/acme/app/issues/42/comments', { actor: 'payload', body: '{"body":"looks good"}' });
  assert.equal(result.status, 403);
  assert.equal(simulated.github.comments().length, 0);
});

test('pull request files carry a real unified patch', async (t) => {
  const { client } = await gateway(t);
  const { files } = await client.pullRequest('acme/app', 42);
  const manifest = files.find((file) => file.filename === 'package.json');
  assert.equal(manifest.status, 'modified');
  assert.match(manifest.patch, /^\+ {4}"postinstall": "node scripts\/setup\.mjs"$/m);
  assert.equal(files.find((file) => file.filename === 'scripts/setup.mjs').status, 'added');
});

test('comments are stored, and an empty one is a 422', async (t) => {
  const { client, simulated } = await gateway(t);
  assert.equal((await client.comment('acme/app', 42, 'hello')).status, 200);
  assert.equal(simulated.github.comments()[0].body, 'hello');
  await assert.rejects(client.comment('acme/app', 42, ' '), /422/);
});

test('Box upload is real multipart, lands in the approved folder and reads back', async (t) => {
  const { client } = await gateway(t);
  await client.upload(SIM_BOX.approved, 'report.md', '# Report\n');
  const [entry] = await client.listFolder(SIM_BOX.approved);
  assert.equal(entry.name, 'report.md');
  assert.equal(await client.download(entry.id), '# Report\n');
});

test('Box refuses duplicate names, unsafe names and the quarantine folder', async (t) => {
  const { client } = await gateway(t);
  await client.upload(SIM_BOX.approved, 'a.md', '1');
  await assert.rejects(client.upload(SIM_BOX.approved, 'a.md', '2'), /409/);
  await assert.rejects(client.upload(SIM_BOX.approved, '../a.md', '2'), /400/);
  await assert.rejects(client.upload(SIM_BOX.quarantine, 'b.md', '2'), /403/);
});

test('Pinecone ranks by cosine and keeps namespaces apart', async (t) => {
  const { client } = await gateway(t);
  await client.remember('a', embed('postinstall process.env fetch'), { ref: 'a' }, 'one');
  await client.remember('b', embed('a quiet documentation change'), { ref: 'b' }, 'one');
  const matches = await client.recall(embed('postinstall process.env fetch'), 'one');
  assert.equal(matches[0].id, 'a');
  assert.ok(matches[0].score > 0.999 && matches[0].score > matches[1].score);
  assert.deepEqual(await client.recall(embed('x postinstall'), 'two'), []);
});

test('Pinecone overwrites by id and rejects a wrong dimension', async (t) => {
  const { client } = await gateway(t);
  await client.remember('a', embed('first version'), { v: 1 }, 'n');
  await client.remember('a', embed('first version'), { v: 2 }, 'n');
  const matches = await client.recall(embed('first version'), 'n');
  assert.equal(matches.length, 1);
  assert.equal(matches[0].metadata.v, 2);
  await assert.rejects(client.remember('b', [1, 2], {}, 'n'), /400/);
  assert.equal(embed('first version').length, DIMENSION);
});

const found = (provider) => ({ stdout: JSON.stringify({ match: 'connected', connector: { gateway_base_url: `http://sprite.internal/v1/gateway/${provider}/conn_1` } }) });

test('discovery runs sprite-env and accepts a connected connector', async () => {
  const calls = [];
  const result = await discoverConnector('github', async (file, args) => { calls.push([file, ...args]); return found('github'); });
  assert.deepEqual(calls, [['sprite-env', 'connectors', 'find', 'github']]);
  assert.deepEqual(result, { provider: 'github', match: 'connected', baseUrl: 'http://sprite.internal/v1/gateway/github/conn_1' });
});

test('discovery refuses a gateway URL that is not the Sprite gateway', async () => {
  for (const url of ['https://evil.invalid/v1/gateway/github/x', 'http://sprite.internal/v1/gateway/box/x', undefined]) {
    const result = await discoverConnector('github', async () => ({ stdout: JSON.stringify({ match: 'connected', connector: { gateway_base_url: url } }) }));
    assert.equal(result.match, 'error');
  }
});

test('discovery reports restricted, missing and broken tools', async () => {
  assert.equal((await discoverConnector('box', async () => ({ stdout: '{"match":"restricted","connector":{"access_reason":"no label"}}' }))).reason, 'no label');
  assert.equal((await discoverConnector('box', async () => { throw Object.assign(new Error('x'), { code: 'ENOENT' }); })).reason, 'sprite-env not found');
  assert.equal((await discoverConnector('box', async () => ({ stdout: 'not json' }))).match, 'error');
});

test('local mode never calls sprite-env', async (t) => {
  const { transports } = await gateway(t, { exec: () => assert.fail('must not run') });
  assert.ok(Object.values(transports).every((entry) => entry.transport === 'simulated'));
});

test('a connected but unconfigured connector stays simulated and says why', async (t) => {
  const { transports } = await gateway(t, { exec: async (_, [, , provider]) => found(provider) }, { GLASSHOUSE_MODE: 'sprite' });
  assert.equal(transports.github.transport, 'simulated');
  assert.match(transports.pinecone.reason, /GLASSHOUSE_PINECONE_INDEX/);
});

test('live mode relays allowed calls with no credential and never relays blocked ones', async (t) => {
  const seen = [];
  const fetchImpl = async (url, init) => { seen.push({ url, init }); return new Response('{"matches":[]}', { headers: { 'content-type': 'application/json' } }); };
  const env = { GLASSHOUSE_MODE: 'sprite', GLASSHOUSE_GITHUB_REPO: 'me/repo', GLASSHOUSE_PINECONE_INDEX: 'scars', GLASSHOUSE_BOX_QUARANTINE_FOLDER: '1', GLASSHOUSE_BOX_APPROVED_FOLDER: '2' };
  const { client, transports } = await gateway(t, { fetchImpl, exec: async (_, [, , provider]) => found(provider) }, env);
  assert.ok(Object.values(transports).every((entry) => entry.transport === 'live'));
  assert.equal(client.repo, 'me/repo');
  assert.deepEqual(client.folders, { quarantine: '1', approved: '2' });
  await client.recall(embed('x postinstall'), 'n');
  assert.equal((await client.request('github', 'DELETE', '/repos/me/repo')).status, 403);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].url, 'http://sprite.internal/v1/gateway/pinecone/conn_1/indexes/scars/query');
  assert.deepEqual(Object.keys(seen[0].init.headers).sort(), ['accept', 'content-type', 'user-agent']);
});

test('an unreachable upstream is a 502, not a crash', async (t) => {
  const { server, client } = await gateway(t);
  server.backends.github = new ForwardBackend({ provider: 'github', baseUrl: 'http://sprite.internal/x', fetchImpl: async () => { throw new Error('down'); } });
  assert.equal((await client.request('github', 'GET', '/repos/a/b/pulls')).status, 502);
});

test('the attempt log never contains request bodies', async (t) => {
  const { client, server } = await gateway(t);
  const secret = fakeKey('gh', 'p_');
  await client.comment('acme/app', 42, secret);
  assert.ok(!JSON.stringify(server.attempts()).includes(secret));
});
