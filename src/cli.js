#!/usr/bin/env node
// Command line entry. Run it inside the Sprite. It uses its own data directory
// so it never shares a workspace with the web service.
import path from 'node:path';
import { Glasshouse } from './agent.js';
import { loadConfig, PROJECT_ROOT } from './config.js';
import { SCENARIOS } from './scenarios.js';

const USAGE = `Usage:
  glasshouse run <${SCENARIOS.map((s) => s.id).join('|')}>
  glasshouse inspect pr <owner/repo#number>
  glasshouse inspect box <file id>
  glasshouse status

Exit codes: 0 approved, 1 error, 2 quarantined, 3 held for a person.`;
const MARK = { ok: ' ok ', alert: 'ALRT', skip: 'skip' };

export function parseArgs(argv) {
  const [command, ...rest] = argv;
  if (command === 'status' && rest.length === 0) return { command };
  if (command === 'run' && rest.length === 1 && SCENARIOS.some((s) => s.id === rest[0])) return { command, scenario: rest[0] };
  if (command === 'inspect' && rest.length === 2) {
    const pr = rest[0] === 'pr' && /^([\w.-]+\/[\w.-]+)#(\d+)$/.exec(rest[1]);
    if (pr) return { command, source: { kind: 'pull_request', repo: pr[1], number: Number(pr[2]) } };
    if (rest[0] === 'box' && /^\d+$/.test(rest[1])) return { command, source: { kind: 'box_document', fileId: rest[1] } };
  }
  return null;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args) {
    console.error(USAGE);
    return 1;
  }
  const dataDir = process.env.GLASSHOUSE_DATA_DIR || path.join(PROJECT_ROOT, '.glasshouse', 'cli');
  const agent = await Glasshouse.create(loadConfig({ ...process.env, GLASSHOUSE_DATA_DIR: dataDir }));
  try {
    if (args.command === 'status') {
      console.log(JSON.stringify(agent.state(), null, 2));
      return 0;
    }
    agent.onEvent((event) => {
      if (event.type === 'start') console.log(`\n${event.run.label} (${event.run.id})`);
      if (event.type === 'step' && event.step.status !== 'running') console.log(`  [${MARK[event.step.status]}] ${event.step.title}. ${event.step.detail}`);
      if (event.type === 'airlock') console.log(`         ${event.attempt.status || 'DROP'} ${event.attempt.actor} ${event.attempt.method} ${event.attempt.path}`);
    });
    const record = await (args.command === 'run' ? agent.runScenario(args.scenario) : agent.inspect(args.source));
    console.log(`\nVerdict: ${record.verdict}`);
    for (const reason of record.reasons) console.log(`  - ${reason}`);
    for (const { step, message } of record.deliveryErrors) console.log(`  ! ${step} not delivered: ${message}`);
    return { approved: 0, quarantined: 2, held: 3 }[record.verdict];
  } finally {
    await agent.close();
  }
}

if (import.meta.main) {
  main().then((code) => { process.exitCode = code; }, (error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
