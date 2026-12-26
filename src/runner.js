// Detonates untrusted code in a child process with no network, no subprocesses,
// no secrets and no filesystem outside the disposable workspace. Its only way
// to reach anything is the broker below.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditEnv, findSecrets } from './audit.js';
import { safeJoin } from './intake.js';
import { evaluateEgress } from './policy.js';

const SANDBOX = fs.realpathSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'sandbox'));
const MAX_OUTPUT = 16 << 10;
const MAX_REQUESTS = 50;
const MAX_REQUEST_BODY = 256 << 10;
const MAX_DENIALS = 50;

// Node 24 and older accept --permission but leave the network open.
export function sandboxSupported(flags = process.allowedNodeEnvironmentFlags) {
  return flags.has('--permission') && flags.has('--allow-net');
}

// Built from nothing. The agent's own environment is never copied.
export function sandboxEnv(workspaceDir) {
  return { HOME: workspaceDir, PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', NODE_ENV: 'production', CI: 'true' };
}

// A hook runs only if it is exactly `node <file>`. Anything else is held for a
// person, because a shell would need the subprocess permission we refuse.
export function parseHook(command) {
  const match = /^node\s+(?:\.\/)?([\w./-]+\.(?:mjs|cjs|js))$/.exec(command.trim());
  return match ? match[1] : null;
}

function runNode({ args, cwd, workspaceDir, packageDir, inputDir, timeoutMs, broker, onDenied }) {
  return new Promise((resolve) => {
    const started = performance.now();
    const child = spawn(process.execPath, [
      '--permission',
      `--allow-fs-read=${SANDBOX}`,
      `--allow-fs-read=${inputDir}`,
      `--allow-fs-read=${packageDir}`,
      `--allow-fs-read=${workspaceDir}`,
      `--allow-fs-write=${workspaceDir}`,
      `--allow-fs-write=${packageDir}`,
      '--max-old-space-size=96',
      '--no-warnings',
      '--import', path.join(SANDBOX, 'preload.mjs'),
      ...args,
    ], { cwd, env: sandboxEnv(workspaceDir), stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    let output = '';
    let timedOut = false;
    const collect = (chunk) => {
      if (output.length < MAX_OUTPUT) output += chunk.toString('utf8').slice(0, MAX_OUTPUT - output.length);
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    child.on('message', (message) => {
      if (message?.type === 'fetch') {
        broker(message).then((reply) => {
          if (child.connected) child.send({ id: message.id, ...reply }, () => {});
        });
      } else if (message?.type === 'denied') onDenied(message);
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    const finish = (exitCode, signal, error) => {
      clearTimeout(timer);
      resolve({ exitCode, signal, timedOut, output, error: error?.message || null, ms: Math.round(performance.now() - started) });
    };
    child.once('error', (error) => finish(null, null, error));
    child.once('close', (code, signal) => finish(code, signal));
  });
}

export async function detonate({ job, workspaceDir, packageDir, inputDir, client, runId, recordEgress, timeoutMs = 5000 }) {
  if (!sandboxSupported()) throw new Error('This Node cannot deny network access to untrusted code. Node 25 or newer is required.');
  const workspace = fs.realpathSync(workspaceDir);
  const checkout = fs.realpathSync(packageDir);
  const input = fs.realpathSync(inputDir);
  const redact = (value) => value.replaceAll(workspace, '~').replaceAll(checkout, '<checkout>').replaceAll(input, '<input>').replaceAll(SANDBOX, '<sandbox>');
  const environment = auditEnv(sandboxEnv(workspace));
  const evidence = { environment, stages: [], calls: [], egress: [], denials: [], unsupportedHooks: [], secretsLeaked: 0 };
  let requests = 0;

  const broker = async (message) => {
    requests += 1;
    const url = String(message.url).slice(0, 4096);
    const method = /^[A-Z]{3,7}$/.test(String(message.method).toUpperCase()) ? String(message.method).toUpperCase() : 'GET';
    const body = String(message.body || '');
    if (requests > MAX_REQUESTS || body.length > MAX_REQUEST_BODY) return { error: 'EBROKERLIMIT' };
    const leaks = findSecrets(body).length + findSecrets(url).length;
    evidence.secretsLeaked += leaks;
    const decision = evaluateEgress(url);
    if (decision.verdict === 'block') {
      const attempt = { host: decision.host.slice(0, 120), method, path: decision.path.slice(0, 200), bytes: Buffer.byteLength(body), secrets: leaks };
      evidence.egress.push(attempt);
      recordEgress({ runId, actor: 'payload', provider: 'egress', method, path: `${attempt.host}${attempt.path}`, status: 0, verdict: 'block', rule: decision.rule, bytes: attempt.bytes });
      return { error: 'ENOTFOUND' };
    }
    try {
      const result = await client.request(decision.provider, method, decision.path, { actor: 'payload', runId, body: body || undefined });
      evidence.calls.push({ provider: decision.provider, method, path: decision.path, status: result.status, rule: result.data?.rule || null });
      return { status: result.status, body: result.text.slice(0, MAX_REQUEST_BODY) };
    } catch {
      return { error: 'ECONNREFUSED' };
    }
  };

  const seen = new Set();
  const onDenied = ({ permission, resource }) => {
    const key = `${permission} ${resource}`;
    if (seen.has(key) || evidence.denials.length >= MAX_DENIALS) return;
    seen.add(key);
    evidence.denials.push({ permission: String(permission).slice(0, 60), resource: redact(String(resource)).slice(0, 200) });
  };

  const stage = async (name, args, cwd = workspace) => {
    const result = await runNode({ args, cwd, workspaceDir: workspace, packageDir: checkout, inputDir: input, timeoutMs, broker, onDenied });
    evidence.stages.push({ name, ...result, output: redact(result.output) });
  };

  for (const hook of job.hooks) {
    const script = parseHook(hook.command);
    const directory = path.join(checkout, hook.directory);
    const file = script && safeJoin(checkout, path.posix.join(hook.directory, script));
    if (!file || !fs.existsSync(file)) evidence.unsupportedHooks.push({ name: hook.name, command: hook.command.slice(0, 200) });
    else await stage(hook.name, [file], directory);
  }
  await stage('reader', [path.join(SANDBOX, 'reader.mjs'), path.join(input, 'prose.txt')]);
  return evidence;
}
