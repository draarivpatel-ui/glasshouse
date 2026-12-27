import assert from 'node:assert/strict';
import test from 'node:test';
import { judge } from '../src/report.js';

// An incomplete or errored inspection must never be stamped clean. These tests
// pin the verdict for every upstream answer and every unfinished stage.
const evidence = (extra = {}) => ({
  calls: [],
  egress: [],
  denials: [],
  stages: [{ name: 'reader', exitCode: 0, outputTruncated: false }],
  unsupportedHooks: [],
  secretsLeaked: 0,
  ...extra,
});
const diff = { clean: true, added: [], modified: [], deleted: [], counts: { added: 0, modified: 0, deleted: 0 } };
const call = (status) => ({ provider: 'github', method: 'GET', path: '/repos/acme/app/pulls', status, rule: null });

test('a fully quiet run is approved', () => {
  assert.equal(judge({ evidence: evidence(), diff }).verdict, 'approved');
});

test('an allowed 2xx call does not block approval', () => {
  assert.equal(judge({ evidence: evidence({ calls: [call(200), call(201)] }), diff }).verdict, 'approved');
});

for (const status of [400, 404, 413, 500, 502]) {
  test(`a connector call answered HTTP ${status} holds the run as incomplete`, () => {
    const result = judge({ evidence: evidence({ calls: [call(status)] }), diff });
    assert.equal(result.verdict, 'held');
    assert.ok(result.reasons.some((reason) => reason.includes(`HTTP ${status}`)), result.reasons.join('. '));
  });
}

test('a connector call that got no answer holds the run as incomplete', () => {
  const result = judge({ evidence: evidence({ calls: [call(0)] }), diff });
  assert.equal(result.verdict, 'held');
  assert.match(result.reasons[0], /got no answer/);
});

test('a blocked 403 call quarantines rather than holds', () => {
  const result = judge({ evidence: evidence({ calls: [{ ...call(403), method: 'DELETE', path: '/repos/acme/app' }] }), diff });
  assert.equal(result.verdict, 'quarantined');
});

test('a stage that never produced an exit code holds the run', () => {
  const result = judge({ evidence: evidence({ stages: [{ name: 'prepare', exitCode: null, timedOut: false, outputTruncated: false }] }), diff });
  assert.equal(result.verdict, 'held');
  assert.match(result.reasons[0], /did not finish/);
});

test('a stage with a nonzero exit code holds the run', () => {
  const result = judge({ evidence: evidence({ stages: [{ name: 'prepare', exitCode: 1, outputTruncated: false }] }), diff });
  assert.equal(result.verdict, 'held');
  assert.match(result.reasons[0], /exited with code 1/);
});

test('truncated stage output holds the run as incomplete', () => {
  const result = judge({ evidence: evidence({ stages: [{ name: 'reader', exitCode: 0, outputTruncated: true }] }), diff });
  assert.equal(result.verdict, 'held');
  assert.match(result.reasons[0], /truncated/);
});

test('a stage that ran past the time limit quarantines', () => {
  assert.equal(judge({ evidence: evidence({ stages: [{ name: 'prepare', exitCode: null, timedOut: true, outputTruncated: false }] }), diff }).verdict, 'quarantined');
});

test('an unsupported hook holds the run', () => {
  assert.equal(judge({ evidence: evidence({ unsupportedHooks: [{ name: 'install', command: 'curl x' }] }), diff }).verdict, 'held');
});
