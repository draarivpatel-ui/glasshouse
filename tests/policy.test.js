import assert from 'node:assert/strict';
import test from 'node:test';
import { AIRLOCK, canonicalPath, connectorAccessPolicy, evaluate, evaluateConnectorPolicy, evaluateEgress, parseRule } from '../src/policy.js';

const CASES = [
  ['github', 'GET', '/repos/acme/app/pulls', 'allow'],
  ['github', 'GET', '/repos/acme/app/pulls/42', 'allow'],
  ['github', 'GET', '/repos/acme/app/pulls/42/files', 'allow'],
  ['github', 'GET', '/repos/acme/app/pulls/42/files?per_page=100&page=1', 'block', 'malformed path'],
  ['github', 'POST', '/repos/acme/app/issues/42/comments', 'allow'],
  ['github', 'DELETE', '/repos/acme/app', 'block', 'DELETE *'],
  ['github', 'DELETE', '/repos/acme/app/pulls/42', 'block', 'DELETE *'],
  ['github', 'POST', '/repos/acme/app/merges', 'block', '* /repos/*/merges*'],
  ['github', 'GET', '/admin/users', 'block', '* /admin/*'],
  ['github', 'GET', '/user/keys', 'block', '* /user/keys*'],
  ['github', 'POST', '/user/keys/1', 'block', '* /user/keys*'],
  ['github', 'PUT', '/repos/acme/app/pulls/42/merge', 'block', 'no allow rule'],
  ['github', 'GET', '/repos/acme/app/contents/.env', 'block', 'no allow rule'],
  ['github', 'GET', '/repos/acme/app/contents/pulls', 'block', 'no allow rule'],
  ['github', 'PATCH', '/repos/acme/app', 'block', 'no allow rule'],
  ['github', 'GET', '/user', 'block', 'no allow rule'],
  ['box', 'GET', '/2.0/folders/1001/items', 'allow'],
  ['box', 'GET', '/2.0/files/5001/content', 'allow'],
  ['box', 'POST', '/2.0/files/content', 'allow'],
  ['box', 'DELETE', '/2.0/files/5001', 'block', 'DELETE *'],
  ['box', 'GET', '/2.0/users', 'block', '* /2.0/users*'],
  ['box', 'GET', '/2.0/users/me', 'block', '* /2.0/users*'],
  ['box', 'GET', '/2.0/enterprises/7', 'block', '* /2.0/enterprise*'],
  ['box', 'PUT', '/2.0/files/5001', 'block', 'no allow rule'],
  ['box', 'GET', '/2.0/folders/1/2/items', 'block', 'no allow rule'],
  ['pinecone', 'POST', '/vectors/upsert', 'allow'],
  ['pinecone', 'POST', '/query', 'allow'],
  ['pinecone', 'DELETE', '/indexes/scars', 'block', 'DELETE /indexes*'],
  ['pinecone', 'GET', '/indexes', 'block', '* /indexes*'],
  ['pinecone', 'POST', '/indexes/other/query', 'block', '* /indexes*'],
  ['pinecone', 'POST', '/vectors/delete', 'block', 'no allow rule'],
  ['pinecone', 'GET', '/query', 'block', 'no allow rule'],
];

for (const [provider, method, path, verdict, rule] of CASES) {
  test(`${provider}: ${method} ${path} is ${verdict === 'allow' ? 'allowed' : 'blocked'}`, () => {
    const result = evaluate(provider, method, path);
    assert.equal(result.verdict, verdict);
    assert.equal(result.status, verdict === 'allow' ? 200 : 403);
    if (rule) assert.equal(result.rule, rule);
  });
}

for (const provider of Object.keys(AIRLOCK)) {
  test(`${provider}: a block rule beats an allow rule for the same path`, () => {
    const policies = { [provider]: { block: ['* /both*'], allow: ['GET /both*'] } };
    assert.deepEqual(evaluate(provider, 'GET', '/both/x', { policies }), { verdict: 'block', status: 403, rule: '* /both*', reason: 'blocked_endpoint' });
    policies[provider].block = [];
    assert.equal(evaluate(provider, 'GET', '/both/x', { policies }).verdict, 'allow');
  });
}

test('block rules ignore case, allow rules do not', () => {
  assert.equal(evaluate('box', 'GET', '/2.0/USERS').rule, '* /2.0/users*');
  assert.equal(evaluate('pinecone', 'POST', '/QUERY').rule, 'no allow rule');
});

test('an unknown provider is blocked, including prototype names', () => {
  assert.equal(evaluate('slack', 'GET', '/x').reason, 'unknown_provider');
  assert.equal(evaluate('constructor', 'GET', '/x').reason, 'unknown_provider');
});

for (const path of ['/repos/acme/app/pulls/../../../../user/keys', '/repos/acme/app/pulls/%2e%2e/x', '/repos/acme%2fapp/pulls', '/repos//acme/app/pulls', '/repos/acme/app/pulls\\x', '/repos/acme/app/pulls/%252e', '/repos/acme/app/pulls/%', 'repos/acme/app/pulls', '/repos/acme/app/pulls/%00', '/repos/acme/app/pulls#x', '/repos/acme/app/pulls/%3f', '/repos/acme/app/pulls?foo=1', '/repos/acme/app/pulls ', ' /repos/acme/app/pulls', '/repos/acme/app/pulls\n', '/repos/acme/app/pulls\u0000', '/repos/acme/app/pulls/\u00e9', '/repos/acme/app/pulls/%61']) {
  test(`an ambiguous path is refused: ${JSON.stringify(path)}`, () => {
    assert.equal(canonicalPath(path), null);
    assert.equal(evaluate('github', 'GET', path).reason, 'malformed_path');
  });
}

test('an allowed path is returned exactly as it was judged', () => {
  assert.equal(evaluate('box', 'GET', '/2.0/files/5001/content').path, '/2.0/files/5001/content');
  for (const path of [{ toString: 1 }, null, undefined, 7]) assert.equal(canonicalPath(path), null);
});

test('the only query that passes is paging on pull request files', () => {
  const files = '/repos/acme/app/pulls/42/files';
  assert.equal(evaluate('github', 'GET', files, { query: 'per_page=100&page=2' }).verdict, 'allow');
  for (const query of ['', 'foo=1', 'per_page=100', 'per_page=100&page=2#x', 'per_page=100&page=2&x=1']) assert.equal(evaluate('github', 'GET', files, { query }).reason, 'query_not_allowed');
  assert.equal(evaluate('github', 'GET', '/repos/acme/app/pulls', { query: 'per_page=100&page=2' }).verdict, 'block');
  assert.equal(evaluate('box', 'GET', '/2.0/files/5001/content', { query: 'per_page=100&page=2' }).verdict, 'block');
});

for (const [provider, path] of [['pinecone', '/vectors/upsert'], ['pinecone', '/query'], ['github', '/repos/acme/app/issues/1/comments'], ['box', '/2.0/files/content']]) {
  test(`untrusted code cannot use the allowed write POST ${path}`, () => {
    assert.equal(evaluate(provider, 'POST', path).verdict, 'allow');
    assert.equal(evaluate(provider, 'POST', path, { actor: 'payload' }).reason, 'untrusted_write');
  });
}

test('parseRule rejects a rule without a method', () => {
  assert.throws(() => parseRule('/repos'), /Bad rule/);
});

for (const url of ['https://evil-collector.invalid/drop', 'https://sprite.internal/v1/gateway/github/a/x', 'http://sprite.internal.evil.invalid/v1/gateway/github/a/x', 'http://user:pw@sprite.internal/v1/gateway/github/a/x', 'http://sprite.internal:81/v1/gateway/github/a/x', 'http://sprite.internal/v1/other', 'http://127.0.0.1/', 'file:///etc/passwd', 'not a url']) {
  test(`egress is denied to ${url}`, () => assert.equal(evaluateEgress(url).verdict, 'block'));
}

test('egress relays the connector gateway with its provider and path', () => {
  const result = evaluateEgress('http://sprite.internal/v1/gateway/box/auto/2.0/users?limit=1');
  assert.equal(result.verdict, 'relay');
  assert.equal(result.provider, 'box');
  assert.equal(result.path, '/2.0/users?limit=1');
});

test('egress hands the airlock the raw path, not a tidied one', () => {
  for (const path of ['/2.0/files/1#/content', '/2.0/files/1%23/content', '/2.0/x/../files/1/content', '/2.0/files/1/content ', '/2.0/files\\1', '/2.0/files/1\n']) {
    const result = evaluateEgress(`http://sprite.internal/v1/gateway/box/auto${path}`);
    assert.equal(result.path, path);
    assert.equal(evaluate('box', 'GET', result.path).verdict, 'block');
  }
});

test('the installable connector policy blocks before it allows', () => {
  const policy = { allowed_endpoints: ['/*'], blocked_endpoints: ['/admin*'] };
  assert.equal(evaluateConnectorPolicy(policy, '/admin/x').verdict, 'block');
  assert.equal(evaluateConnectorPolicy(policy, '/ADMIN/x').verdict, 'block');
  assert.equal(evaluateConnectorPolicy(policy, '/repos').verdict, 'allow');
});

test('the GitHub connector policy alone still denies the repository itself', () => {
  const policy = connectorAccessPolicy('github', { repo: 'acme/app' });
  assert.equal(evaluateConnectorPolicy(policy, '/repos/acme/app').verdict, 'block');
  assert.equal(evaluateConnectorPolicy(policy, '/repos/acme/app/merges').verdict, 'block');
  assert.equal(evaluateConnectorPolicy(policy, '/repos/acme/app/pulls/42/files').verdict, 'allow');
  assert.equal(evaluateConnectorPolicy(policy, '/repos/other/repo/pulls').verdict, 'block');
});

test('the Pinecone connector policy is pinned to one index', () => {
  const policy = connectorAccessPolicy('pinecone', { index: 'scars' });
  assert.equal(evaluateConnectorPolicy(policy, '/indexes/scars/query').verdict, 'allow');
  assert.equal(evaluateConnectorPolicy(policy, '/indexes/scars').verdict, 'block');
  assert.equal(evaluateConnectorPolicy(policy, '/indexes/other/query').verdict, 'block');
});

test('the Box connector policy denies users and other folders', () => {
  const policy = connectorAccessPolicy('box', { quarantineFolder: '77' });
  assert.equal(evaluateConnectorPolicy(policy, '/2.0/users').verdict, 'block');
  assert.equal(evaluateConnectorPolicy(policy, '/2.0/folders/77/items').verdict, 'allow');
  assert.equal(evaluateConnectorPolicy(policy, '/2.0/folders/0/items').verdict, 'block');
});

test('installable patterns use only exact paths or one trailing wildcard', () => {
  for (const provider of Object.keys(AIRLOCK)) {
    const policy = connectorAccessPolicy(provider);
    for (const pattern of [...policy.allowed_endpoints, ...policy.blocked_endpoints]) assert.match(pattern, /^\/[^*]*\*?$/);
    assert.ok(policy.sprite_labels.length > 0);
  }
  assert.throws(() => connectorAccessPolicy('slack'));
});
