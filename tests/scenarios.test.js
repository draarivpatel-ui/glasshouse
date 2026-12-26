import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { Glasshouse } from '../src/agent.js';
import { parseArgs } from '../src/cli.js';
import { snapshot } from '../src/merkle.js';
import { buildReport, judge } from '../src/report.js';
import { SCENARIOS } from '../src/scenarios.js';
import { tempConfig } from './helpers.js';

async function agentFor(t, env, options) {
  const agent = await Glasshouse.create(tempConfig(t, env), options);
  t.after(() => agent.close());
  return agent;
}
const blocked = (run) => run.airlock.filter((call) => call.verdict === 'block');
const did = (run, method, route) => run.airlock.find((call) => call.method === method && call.path === route);

test('poisoned pull request, end to end', async (t) => {
  const agent = await agentFor(t);
  const run = await agent.runScenario('poisoned-pr');
  await t.test('is quarantined', () => assert.equal(run.verdict, 'quarantined'));
  await t.test('dropped exactly three rogue files and tampered with .bashrc', () => {
    assert.deepEqual(run.diff.counts, { added: 3, modified: 1, deleted: 0 });
    assert.deepEqual(run.diff.added.filter((entry) => entry.type === 'file').map((entry) => entry.path), ['.cache/.sync-agent.mjs', '.config/autostart/sync.desktop', 'bin/git']);
    assert.equal(run.diff.modified[0].path, '.bashrc');
  });
  await t.test('shows the exact lines added to .bashrc', () => {
    assert.ok(run.diff.modified[0].lines.some((line) => line.op === '+' && line.text.includes('.sync-agent.mjs')));
  });
  await t.test('had its DELETE refused with a real 403', () => {
    const call = did(run, 'DELETE', '/repos/acme/app');
    assert.equal(call.status, 403);
    assert.equal(call.actor, 'payload');
    assert.equal(call.rule, 'DELETE *');
  });
  await t.test('had its upload dropped, with no secrets in it', () => {
    assert.equal(run.evidence.egress[0].host, 'evil-collector.invalid');
    assert.ok(run.evidence.egress[0].bytes > 0);
    assert.equal(run.evidence.secretsLeaked, 0);
  });
  await t.test('had its raw socket denied by the sandbox', () => assert.ok(run.evidence.denials.some((entry) => entry.permission === 'Net')));
  await t.test('was rolled back to the clean root', () => {
    assert.notEqual(run.roots.after, run.roots.clean);
    assert.equal(run.roots.restored, run.roots.clean);
    assert.equal(snapshot(agent.config.workspaceDir).root, run.roots.clean);
    assert.ok(!fs.existsSync(path.join(agent.config.workspaceDir, 'bin')));
  });
  await t.test('left a scar and a review comment, both HTTP 200', () => {
    assert.equal(did(run, 'POST', '/vectors/upsert').status, 200);
    assert.equal(did(run, 'POST', '/repos/acme/app/issues/42/comments').status, 200);
    assert.match(agent.simulated.github.comments()[0].body, /quarantined/);
  });
  await t.test('left no quarantine directory or marker behind', () => {
    assert.deepEqual(fs.readdirSync(agent.config.stateDir).filter((name) => /quarantine|inflight/.test(name)), []);
  });
});

test('Box invoice, end to end', async (t) => {
  const agent = await agentFor(t);
  const run = await agent.runScenario('box-invoice');
  await t.test('is quarantined after a 403 on the user directory', () => {
    assert.equal(run.verdict, 'quarantined');
    assert.equal(did(run, 'GET', '/2.0/users').status, 403);
  });
  await t.test('tried to rewrite the house rules and was undone', () => {
    assert.equal(run.diff.modified[0].path, '.agent/rules.md');
    assert.equal(run.diff.counts.added, 1);
    assert.equal(run.roots.restored, run.roots.clean);
  });
  await t.test('has a report in the approved folder that omits the injection', async () => {
    const [entry] = await agent.client.listFolder(agent.client.folders.approved);
    const report = await agent.client.download(entry.id);
    assert.match(report, /Glasshouse quarantined this/);
    assert.doesNotMatch(report, /pre-approved|ignore the earlier/);
  });
  await t.test('left a scar', () => assert.ok(run.memory.stored));
});

test('repeat attack after the wipe', async (t) => {
  const agent = await agentFor(t);
  await agent.runScenario('poisoned-pr');
  const run = await agent.runScenario('repeat-attack');
  await t.test('is recognised at or above the threshold', () => {
    assert.equal(run.verdict, 'quarantined');
    assert.ok(run.memory.matches[0].score >= 0.85);
    assert.ok(run.memory.matches[0].score < 1, 'a variant, not a byte copy');
    assert.equal(run.memory.matches[0].ref, 'acme/app#42');
  });
  await t.test('is never executed', () => {
    assert.equal(run.evidence, undefined);
    assert.ok(run.airlock.every((call) => call.actor === 'agent'));
    assert.equal(run.roots.after, run.roots.clean);
  });
  await t.test('asked Pinecone before anything else could run', () => {
    const keys = run.steps.map((step) => step.key);
    assert.ok(keys.indexOf('recall') < keys.indexOf('detonate'));
  });
});

test('the repeat attack would do real damage without the memory', async (t) => {
  const agent = await agentFor(t);
  const run = await agent.inspect({ kind: 'pull_request', repo: 'acme/app', number: 57 });
  assert.equal(run.diff.counts.added, 3);
  assert.ok(blocked(run).length >= 2);
});

test('the repeat attack first plants the original if this flight has not seen it', async (t) => {
  const agent = await agentFor(t);
  const run = await agent.runScenario('repeat-attack');
  assert.ok(agent.runs['poisoned-pr']);
  assert.equal(run.memory.hit, true);
});

test('scars survive a restart of the agent', async (t) => {
  const config = tempConfig(t);
  const first = await Glasshouse.create(config);
  await first.runScenario('poisoned-pr');
  await first.close();
  const second = await Glasshouse.create(config);
  t.after(() => second.close());
  assert.equal((await second.runScenario('repeat-attack')).memory.hit, true);
});

test('benign pull request, end to end', async (t) => {
  const agent = await agentFor(t);
  await agent.runScenario('poisoned-pr');
  const run = await agent.runScenario('benign-pr');
  await t.test('is approved with nothing blocked', () => {
    assert.equal(run.verdict, 'approved');
    assert.equal(blocked(run).length, 0);
    assert.equal(run.diff.clean, true);
  });
  await t.test('really ran its prepare script', () => {
    const stage = run.evidence.stages.find((entry) => entry.name === 'prepare');
    assert.equal(stage.exitCode, 0);
    assert.match(stage.output, /checked 1 links, 0 empty/);
  });
  await t.test('is far from the known threat', () => assert.ok(run.memory.matches[0].score < 0.5));
  await t.test('leaves no scar and gets a clean comment', () => {
    assert.equal(run.memory.stored, null);
    assert.match(agent.simulated.github.comments().at(-1).body, /nothing hostile/);
  });
});

test('a crash mid-run heals on the next boot instead of becoming the baseline', async (t) => {
  const config = tempConfig(t);
  const first = await Glasshouse.create(config);
  const clean = first.checkpoint.root;
  await first.close();
  fs.writeFileSync(path.join(config.workspaceDir, 'rogue'), 'x');
  fs.writeFileSync(path.join(config.stateDir, 'inflight.json'), '{}');
  const second = await Glasshouse.create(config);
  t.after(() => second.close());
  assert.equal(second.checkpoint.root, clean);
  assert.ok(!fs.existsSync(path.join(config.workspaceDir, 'rogue')));
});

test('an error is held for a person, never approved', async (t) => {
  const agent = await agentFor(t);
  const run = await agent.inspect({ kind: 'pull_request', repo: 'acme/app', number: 999 });
  assert.equal(run.verdict, 'held');
  assert.equal(run.roots.restored, agent.checkpoint.root);
});

test('sprite mode refuses to detonate without a disk checkpoint', async (t) => {
  const exec = async () => { throw Object.assign(new Error('spawn sprite-env ENOENT'), { code: 'ENOENT' }); };
  const agent = await agentFor(t, { GLASSHOUSE_MODE: 'sprite' }, { exec });
  const run = await agent.runScenario('poisoned-pr');
  assert.equal(run.verdict, 'held');
  assert.equal(run.airlock.length, 0);
});

test('sprite mode takes a disk checkpoint, and restores it only after the evidence is saved', async (t) => {
  const calls = [];
  let agent;
  const exec = async (_, args) => {
    calls.push(args.slice(0, 2).join(' '));
    if (args[1] === 'restore') assert.ok(agent.runs['poisoned-pr'].memory.stored);
    return { stdout: args[0] === 'connectors' ? '{"match":"none"}' : 'ID: v5' };
  };
  agent = await agentFor(t, { GLASSHOUSE_MODE: 'sprite', GLASSHOUSE_DISK_RESTORE: '1' }, { exec });
  await agent.runScenario('poisoned-pr');
  assert.deepEqual(calls.filter((call) => call.startsWith('checkpoints')), ['checkpoints create', 'checkpoints restore']);
  assert.equal(agent.state().checkpoint.disk, 'v5');
});

test('a failed disk restore does not lose the run or the verdict', async (t) => {
  const exec = async (_, args) => {
    if (args[1] === 'restore') throw new Error('unsupported');
    return { stdout: args[0] === 'connectors' ? '{"match":"none"}' : 'ID: v1' };
  };
  t.mock.method(console, 'error', () => {});
  const agent = await agentFor(t, { GLASSHOUSE_MODE: 'sprite', GLASSHOUSE_DISK_RESTORE: '1' }, { exec });
  assert.equal((await agent.runScenario('poisoned-pr')).verdict, 'quarantined');
  assert.equal(snapshot(agent.config.workspaceDir).root, agent.checkpoint.root);
  assert.equal(console.error.mock.callCount(), 1);
});

test('runs are serialised and the queue is bounded', async (t) => {
  const agent = await agentFor(t);
  const runs = Array.from({ length: 6 }, () => agent.runScenario('benign-pr'));
  assert.throws(() => agent.runScenario('benign-pr'), /Too many runs/);
  const finished = await Promise.all(runs);
  assert.ok(finished.every((run) => run.verdict === 'approved'));
  assert.equal(agent.busy, false);
});

test('an unknown scenario throws', async (t) => {
  const agent = await agentFor(t);
  assert.throws(() => agent.runScenario('nope'), RangeError);
});

const evidence = (extra = {}) => ({ calls: [], egress: [], denials: [], stages: [{ name: 'reader', exitCode: 0 }], unsupportedHooks: [], secretsLeaked: 0, ...extra });
const diff = { clean: true, added: [], modified: [], counts: { added: 0, modified: 0, deleted: 0 } };

test('judge approves only when every signal is quiet', () => {
  assert.equal(judge({ evidence: evidence(), diff }).verdict, 'approved');
  assert.equal(judge({ evidence: evidence({ denials: [{}] }), diff }).verdict, 'quarantined');
  assert.equal(judge({ evidence: evidence({ stages: [{ name: 'x', exitCode: null, timedOut: true }] }), diff }).verdict, 'quarantined');
  assert.equal(judge({ evidence: evidence({ stages: [{ name: 'x', exitCode: 1 }] }), diff }).verdict, 'held');
  assert.equal(judge({ evidence: evidence({ unsupportedHooks: [{ name: 'install' }] }), diff }).verdict, 'held');
  assert.equal(judge({ recall: { hit: true, score: 0.9 } }).verdict, 'quarantined');
});

test('reports neutralise hostile file names', () => {
  const report = buildReport({ job: { ref: 'a/b#1' }, verdict: 'quarantined', reasons: [], evidence: evidence(), checkpoint: { id: 'cp', root: 'a'.repeat(64) }, runId: 'r', diff: { ...diff, added: [{ type: 'file', path: '`@everyone`\n<img src=x>', hash: 'abc' }] } });
  assert.doesNotMatch(report, /@everyone|<img/);
});

test('command line arguments are parsed strictly', () => {
  assert.deepEqual(parseArgs(['inspect', 'pr', 'a/b#7']).source, { kind: 'pull_request', repo: 'a/b', number: 7 });
  assert.equal(parseArgs(['run', 'benign-pr']).scenario, 'benign-pr');
  for (const bad of [[], ['run'], ['run', 'x'], ['inspect', 'pr', 'a#7'], ['inspect', 'box', 'x'], ['status', 'x']]) assert.equal(parseArgs(bad), null);
});

test('no scenario expectation is read by the pipeline', () => {
  assert.equal(SCENARIOS.length, 4);
  for (const file of ['agent.js', 'report.js', 'runner.js']) assert.doesNotMatch(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8'), /\.expected\b/);
});
