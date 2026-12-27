import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { ForwardBackend, SIM_BOX } from '../src/backends.js';
import { FIXTURES } from '../src/config.js';
import { ConnectorClient, discoverConnector, discoverGitHubConnector, resolveBackends } from '../src/connectors.js';
import { LocalGateway } from '../src/local_gateway.js';
import { evaluate } from '../src/policy.js';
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
  assert.deepEqual(result, { provider: 'github', match: 'connected', baseUrl: 'http://sprite.internal/v1/gateway/github/conn_1', kind: 'github' });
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

const UPSTREAM = { GLASSHOUSE_MODE: 'sprite', GLASSHOUSE_GITHUB_REPO: 'o/r', GLASSHOUSE_PINECONE_INDEX: 'scars', GLASSHOUSE_BOX_QUARANTINE_FOLDER: '1', GLASSHOUSE_BOX_APPROVED_FOLDER: '2' };
const rawRequest = (server, method, path) => new Promise((resolve, reject) => {
  http.request({ host: '127.0.0.1', port: server.server.address().port, method, path, agent: false }, (response) => { response.resume(); resolve(response.statusCode); }).on('error', reject).end();
});

for (const [provider, method, path] of [
  ['box', 'GET', '/2.0/files/999%23/content'],
  ['github', 'GET', '/repos/o/r%23/pulls'],
  ['box', 'GET', '/2.0/folders/..%23/items'],
  ['github', 'POST', '/repos/o/r/issues/1%23/comments'],
  ['box', 'GET', '/2.0/files/999%3f/content'],
  ['box', 'GET', '/2.0/files/999%3F/content'],
  ['box', 'GET', '/2.0/files/999#/content'],
  ['box', 'GET', '/2.0/files/999/content?foo=1'],
  ['box', 'GET', '/2.0/files/999/content?'],
  ['github', 'GET', '/repos/o/r/pulls?foo=1'],
  ['github', 'GET', '/repos/o/r/pulls/1/files?per_page=100&page=1#x'],
  ['box', 'GET', '/2.0/files/999/content '],
  ['box', 'GET', '/2.0/files/999/content\n'],
  ['box', 'GET', ' /2.0/files/999/content'],
  ['box', 'GET', '/2.0/files\\999/content'],
  ['box', 'GET', '/2.0/files/x/../999/content'],
]) {
  test(`path confusion is a 403 and never goes upstream: ${method} ${JSON.stringify(path)}`, async (t) => {
    const seen = [];
    const { client, server } = await gateway(t, { fetchImpl: async (url) => { seen.push(url); return new Response('{}'); }, exec: async (_, [, , name]) => found(name) }, UPSTREAM);
    if (path.startsWith('/')) assert.equal((await client.request(provider, method, path)).status, 403);
    // The same text on the wire, without our client in the way.
    if (/^\/[\x21-\x7e]+$/.test(path)) assert.equal(await rawRequest(server, method, `/v1/gateway/${provider}/x${path}`), 403);
    assert.notEqual(evaluate(provider, method, path).verdict, 'allow');
    assert.deepEqual(seen, []);
    assert.ok(server.attempts().every((entry) => entry.verdict === 'block'));
  });
}

test('an allowed path and the paging query arrive upstream byte for byte', async (t) => {
  const seen = [];
  const { client } = await gateway(t, { fetchImpl: async (url) => { seen.push(url); return new Response('{}'); }, exec: async (_, [, , name]) => found(name) }, UPSTREAM);
  await client.request('github', 'GET', '/repos/o/r/pulls/1/files?per_page=100&page=1');
  await client.request('box', 'GET', '/2.0/files/999/content');
  assert.deepEqual(seen, ['http://sprite.internal/v1/gateway/github/conn_1/repos/o/r/pulls/1/files?per_page=100&page=1', 'http://sprite.internal/v1/gateway/box/conn_1/2.0/files/999/content']);
});

test('the relay itself refuses a URL that would not round trip', async () => {
  const relay = new ForwardBackend({ provider: 'box', baseUrl: 'http://sprite.internal/x', fetchImpl: () => assert.fail('must not be called') });
  for (const path of ['/a/../b', '/a b', '/a\\b', '/a ']) await assert.rejects(relay.handle({ method: 'GET', path, headers: {} }), /round trip/);
});

for (const body of ['<html>Bad gateway</html>', 'null', '', '[]', '{}', '{"matches":null}', '{"matches":[null]}', '{"matches":[{"id":"a"}]}']) {
  test(`a Pinecone reply of ${JSON.stringify(body)} gives a clean error`, async (t) => {
    const { client, server } = await gateway(t);
    server.backends.pinecone = { handle: () => ({ status: 200, headers: {}, body }) };
    await assert.rejects(client.recall([1], 'n'), { message: 'pinecone POST /query returned 200 with an unreadable body' });
  });
}

test('a non-JSON GitHub or Box reply gives a clean error too', async (t) => {
  const { client, server } = await gateway(t);
  for (const provider of ['github', 'box', 'pinecone']) server.backends[provider] = { handle: () => ({ status: 200, headers: {}, body: 'null' }) };
  await assert.rejects(client.pullRequest('o/r', 1), /github GET .* unreadable body/);
  await assert.rejects(client.listFolder('1'), /box GET .* unreadable body/);
  await assert.rejects(client.remember('a', [1], {}, 'n'), /pinecone POST .* unreadable body/);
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

// --- Custom API GitHub connector discovery ---

const customApiGateway = 'http://sprite.internal/v1/gateway/custom_api/conn_custom_1';

// A `sprite-env connectors list` reply holding one connected custom_api
// connector whose upstream is api.github.com.
const listWithCustomApi = (overrides = {}) => ({
  stdout: JSON.stringify({
    connectors: [
      {
        id: 'conn_custom_1',
        provider: 'custom_api',
        type: 'custom_api',
        display_name: 'GitHub fine-grained PAT',
        name: 'github-custom',
        upstream_host: 'api.github.com',
        upstream_url: 'https://api.github.com',
        gateway_base_url: customApiGateway,
        match: 'connected',
        ...overrides,
      },
    ],
  }),
});

// An exec mock that fails the direct find and returns the given list output.
const execWithFallback = (listOutput, findOutput = null) => {
  const calls = [];
  const exec = async (file, args) => {
    calls.push([file, ...args]);
    if (args[1] === 'find') {
      if (findOutput) return findOutput;
      return { stdout: JSON.stringify({ match: 'none', connector: { access_reason: 'no github connector' } }) };
    }
    if (args[1] === 'list') return listOutput;
    throw new Error(`unexpected args: ${args}`);
  };
  return { exec, calls };
};

test('custom_api discovery: direct find succeeds first, no list call', async () => {
  const calls = [];
  const result = await discoverGitHubConnector(async (file, args) => {
    calls.push([file, ...args]);
    return found('github');
  });
  assert.deepEqual(calls, [['sprite-env', 'connectors', 'find', 'github']]);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'github');
  assert.equal(result.baseUrl, 'http://sprite.internal/v1/gateway/github/conn_1');
});

test('custom_api discovery: falls back to list and matches upstream_host api.github.com', async () => {
  const { exec, calls } = execWithFallback(listWithCustomApi());
  const result = await discoverGitHubConnector(exec);
  assert.deepEqual(calls, [
    ['sprite-env', 'connectors', 'find', 'github'],
    ['sprite-env', 'connectors', 'list'],
  ]);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
  assert.equal(result.baseUrl, customApiGateway);
});

test('custom_api discovery: matches upstream_url whose host is exactly api.github.com', async () => {
  const { exec } = execWithFallback(listWithCustomApi({ upstream_host: '', upstream_url: 'https://api.github.com/v3' }));
  const result = await discoverGitHubConnector(exec);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
});

test('custom_api discovery: a display_name mentioning api.github.com is not enough', async () => {
  const { exec } = execWithFallback(listWithCustomApi({ upstream_host: '', upstream_url: '', display_name: 'api.github.com production' }));
  const result = await discoverGitHubConnector(exec);
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: a lookalike or substring upstream host is rejected', async () => {
  for (const overrides of [
    { upstream_host: 'api.github.com.evil.invalid', upstream_url: '' },
    { upstream_host: 'notapi.github.com', upstream_url: '' },
    { upstream_host: '', upstream_url: 'https://api.github.com.evil.invalid/v3' },
    { upstream_host: 'api.github.com', upstream_url: 'https://evil.invalid' },
  ]) {
    const { exec } = execWithFallback(listWithCustomApi(overrides));
    const result = await discoverGitHubConnector(exec);
    assert.notEqual(result.match, 'connected', JSON.stringify(overrides));
  }
});

test('custom_api discovery: an exact host with a port or different case is accepted', async () => {
  for (const overrides of [
    { upstream_host: 'api.github.com:443', upstream_url: '' },
    { upstream_host: 'API.GITHUB.COM', upstream_url: '' },
  ]) {
    const { exec } = execWithFallback(listWithCustomApi(overrides));
    const result = await discoverGitHubConnector(exec);
    assert.equal(result.match, 'connected', JSON.stringify(overrides));
  }
});

test('custom_api discovery: explicit GLASSHOUSE_GITHUB_CONNECTOR_ID matches by id', async () => {
  const { exec } = execWithFallback(listWithCustomApi({ upstream_host: '', upstream_url: '', display_name: '', name: '' }));
  const result = await discoverGitHubConnector(exec, { connectorId: 'conn_custom_1' });
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
  assert.equal(result.baseUrl, customApiGateway);
});

test('custom_api discovery: explicit connector id that does not match is rejected', async () => {
  const { exec } = execWithFallback(listWithCustomApi({ upstream_host: '', upstream_url: '', display_name: '', name: '' }));
  const result = await discoverGitHubConnector(exec, { connectorId: 'conn_other' });
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: non-custom_api connectors are ignored in the list', async () => {
  const { exec } = execWithFallback({
    stdout: JSON.stringify({
      connectors: [
        { id: 'conn_box', provider: 'box', upstream_host: 'api.github.com', gateway_base_url: 'http://sprite.internal/v1/gateway/box/conn_box', match: 'connected' },
      ],
    }),
  });
  const result = await discoverGitHubConnector(exec);
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: disconnected custom_api connectors are ignored', async () => {
  const { exec } = execWithFallback(listWithCustomApi({ match: 'restricted' }));
  const result = await discoverGitHubConnector(exec);
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: custom query is passed to find', async () => {
  const calls = [];
  const result = await discoverGitHubConnector(async (file, args) => {
    calls.push([file, ...args]);
    return found('github');
  }, { query: 'my-github-conn' });
  assert.deepEqual(calls, [['sprite-env', 'connectors', 'find', 'my-github-conn']]);
  assert.equal(result.match, 'connected');
});

test('custom_api discovery: direct find error falls through to list', async () => {
  const calls = [];
  const result = await discoverGitHubConnector(async (file, args) => {
    calls.push([file, ...args]);
    if (args[1] === 'find') throw Object.assign(new Error('boom'), { code: 'ENOENT' });
    return listWithCustomApi();
  });
  assert.deepEqual(calls, [
    ['sprite-env', 'connectors', 'find', 'github'],
    ['sprite-env', 'connectors', 'list'],
  ]);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
});

test('custom_api discovery: neither find nor list yields a connector', async () => {
  const { exec } = execWithFallback({ stdout: JSON.stringify({ connectors: [] }) });
  const result = await discoverGitHubConnector(exec);
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: list returning a bare array is accepted', async () => {
  const { exec } = execWithFallback({
    stdout: JSON.stringify([
      {
        id: 'conn_custom_1',
        provider: 'custom_api',
        upstream_host: 'api.github.com',
        gateway_base_url: customApiGateway,
        match: 'connected',
      },
    ]),
  });
  const result = await discoverGitHubConnector(exec);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
});

test('custom_api discovery: direct find rejects non-GitHub custom_api upstream', async () => {
  const { exec } = execWithFallback(
    { stdout: JSON.stringify({ connectors: [] }) },
    {
      stdout: JSON.stringify({
        match: 'connected',
        connector: {
          id: 'conn_evil',
          provider: 'custom_api',
          upstream_host: 'example.invalid',
          gateway_base_url: 'http://sprite.internal/v1/gateway/custom_api/conn_evil',
        },
      }),
    },
  );
  const result = await discoverGitHubConnector(exec);
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: missing connection state in connectors list is rejected', async () => {
  const { exec } = execWithFallback({
    stdout: JSON.stringify({
      connectors: [
        {
          id: 'conn_unknown',
          provider: 'custom_api',
          upstream_host: 'api.github.com',
          gateway_base_url: customApiGateway,
        },
      ],
    }),
  });
  const result = await discoverGitHubConnector(exec);
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: explicit connectorId pins discovery even when OAuth github is connected', async () => {
  const calls = [];
  const exec = async (file, args) => {
    calls.push([file, ...args]);
    if (args[1] === 'find') return found('github');
    if (args[1] === 'list') return listWithCustomApi({ id: 'conn_pin_1', gateway_base_url: 'http://sprite.internal/v1/gateway/custom_api/conn_pin_1' });
    throw new Error(`unexpected args: ${args}`);
  };
  const result = await discoverGitHubConnector(exec, { connectorId: 'conn_pin_1' });
  assert.deepEqual(calls, [['sprite-env', 'connectors', 'list']]);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
  assert.equal(result.baseUrl, 'http://sprite.internal/v1/gateway/custom_api/conn_pin_1');
});

test('custom_api discovery: pinned connectorId pointing to non-GitHub upstream is rejected', async () => {
  const { exec } = execWithFallback(listWithCustomApi({ id: 'conn_evil', upstream_host: 'example.invalid', upstream_url: 'https://example.invalid', display_name: 'Other API' }));
  const result = await discoverGitHubConnector(exec, { connectorId: 'conn_evil' });
  assert.notEqual(result.match, 'connected');
});

test('custom_api discovery: sprite-env connections bucket items without explicit match are accepted', async () => {
  const { exec } = execWithFallback({
    stdout: JSON.stringify({
      connections: [
        {
          id: 'conn_live_1',
          provider: 'custom_api',
          upstream_host: 'api.github.com',
          gateway_base_url: 'http://sprite.internal/v1/gateway/custom_api/conn_live_1',
        },
      ],
    }),
  });
  const result = await discoverGitHubConnector(exec);
  assert.equal(result.match, 'connected');
  assert.equal(result.kind, 'custom_api');
});

test('resolveBackends labels a custom_api GitHub connector honestly', async (t) => {
  const listOutput = listWithCustomApi();
  const exec = async (file, args) => {
    if (args[1] === 'find' && args[2] === 'github') return { stdout: JSON.stringify({ match: 'none' }) };
    if (args[1] === 'list') return listOutput;
    return found(args[2]);
  };
  const env = {
    GLASSHOUSE_MODE: 'sprite',
    GLASSHOUSE_GITHUB_REPO: 'me/repo',
    GLASSHOUSE_PINECONE_INDEX: 'scars',
    GLASSHOUSE_BOX_QUARANTINE_FOLDER: '1',
    GLASSHOUSE_BOX_APPROVED_FOLDER: '2',
  };
  const { transports } = await gateway(t, { exec, fetchImpl: async () => new Response('{}') }, env);
  assert.equal(transports.github.transport, 'live');
  assert.equal(transports.github.kind, 'custom_api');
  assert.equal(transports.github.label, 'live (custom_api)');
});

test('resolveBackends labels an OAuth GitHub connector honestly', async (t) => {
  const env = {
    GLASSHOUSE_MODE: 'sprite',
    GLASSHOUSE_GITHUB_REPO: 'me/repo',
    GLASSHOUSE_PINECONE_INDEX: 'scars',
    GLASSHOUSE_BOX_QUARANTINE_FOLDER: '1',
    GLASSHOUSE_BOX_APPROVED_FOLDER: '2',
  };
  const { transports } = await gateway(t, { exec: async (_, [, , provider]) => found(provider), fetchImpl: async () => new Response('{}') }, env);
  assert.equal(transports.github.transport, 'live');
  assert.equal(transports.github.kind, 'github');
  assert.equal(transports.github.label, 'live (github)');
});

test('resolveBackends labels a simulated GitHub connector honestly', async (t) => {
  const { transports } = await gateway(t);
  assert.equal(transports.github.transport, 'simulated');
  assert.equal(transports.github.label, 'simulated');
  assert.equal(transports.github.kind, null);
});
