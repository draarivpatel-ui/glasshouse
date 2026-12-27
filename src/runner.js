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
const MAX_URL = 4096;
const MAX_EVIDENCE = 50;
const MAX_MESSAGES = 2000;
const MAX_MESSAGE = 2 << 20;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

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

// Checks one line from the sandbox. Every field is tested by type and never
// coerced, since even String(value) can throw on a hostile object.
export function parseMessage(line) {
  const bad = (problem) => ({ problem });
  let message;
  try {
    message = JSON.parse(line);
  } catch {
    return bad('not JSON');
  }
  if (message === null || typeof message !== 'object' || Array.isArray(message)) return bad('not an object');
  const { type, id, url, method, body = '', permission, resource } = message;
  if (type === 'denied') {
    if (typeof permission !== 'string' || typeof resource !== 'string') return bad('denied: bad field');
    return { message: { type, permission, resource } };
  }
  if (type !== 'fetch') return bad('unknown type');
  if (!Number.isSafeInteger(id)) return bad('fetch: bad id');
  if (typeof url !== 'string') return bad('fetch: bad url');
  if (typeof method !== 'string' || !METHODS.has(method.toUpperCase())) return bad('fetch: bad method');
  if (typeof body !== 'string') return bad('fetch: bad body');
  return { message: { type, id, url, method: method.toUpperCase(), body } };
}

// Splits the sandbox's channel into lines, within a size and a count.
function readLines(stream, { onLine, onOverflow }) {
  let parts = [];
  let size = 0;
  let lines = 0;
  let cut = false;
  const overflow = (rule) => {
    cut = true;
    parts = [];
    onOverflow(rule);
  };
  stream.on('data', (chunk) => {
    let start = 0;
    while (!cut) {
      const end = chunk.indexOf(10, start);
      const part = chunk.subarray(start, end === -1 ? chunk.length : end);
      size += part.length;
      if (size > MAX_MESSAGE) return overflow('limit: IPC message over 2 MiB');
      parts.push(part);
      if (end === -1) return undefined;
      const line = Buffer.concat(parts).toString('utf8');
      parts = [];
      size = 0;
      lines += 1;
      if (lines > MAX_MESSAGES) return overflow(`limit: over ${MAX_MESSAGES} IPC messages`);
      onLine(line);
      start = end + 1;
    }
    return undefined;
  });
  stream.on('end', () => { if (size > 0 && !cut) onLine(Buffer.concat(parts).toString('utf8')); });
  stream.on('error', () => {});
}

function runNode({ args, cwd, workspaceDir, packageDir, inputDir, timeoutMs, broker, onDenied, onMalformed, onLimit }) {
  return new Promise((resolve) => {
    const started = performance.now();
    let child;
    try {
      child = spawn(process.execPath, [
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
        // The child gets Node's usual IPC on descriptor 3, but this end is a plain
        // pipe. Node's own parser throws out of reach of any handler when a child
        // writes junk to the descriptor, and that would take the agent down.
      ], { cwd, env: { ...sandboxEnv(workspaceDir), NODE_CHANNEL_FD: '3' }, stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
    } catch (error) {
      // A payload swapped the workspace for a plain file, so cwd is not a
      // directory and spawn throws synchronously. Record the tamper as a
      // sandbox denial and resolve cleanly: rejecting here would lose every
      // limit hit and airlock attempt collected so far.
      onDenied({ permission: 'Sandbox', resource: `spawn ${error.code || 'failed'}, workspace root is not a directory` });
      resolve({ exitCode: null, signal: null, timedOut: false, output: '', outputTruncated: false, error: error.message, ms: Math.round(performance.now() - started) });
      return;
    }
    const channel = child.stdio[3];
    const pending = new Set();
    let output = '';
    let outputTruncated = false;
    let timedOut = false;
    const collect = (chunk) => {
      const text = chunk.toString('utf8');
      if (output.length + text.length > MAX_OUTPUT) outputTruncated = true;
      if (output.length < MAX_OUTPUT) output += text.slice(0, MAX_OUTPUT - output.length);
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    const answer = (id, reply) => {
      if (channel.writable) channel.write(`${JSON.stringify({ id, ...reply })}\n`);
    };
    readLines(channel, {
      onLine: (line) => {
        const { message, problem } = parseMessage(line);
        if (problem) return onMalformed(problem);
        if (message.type === 'denied') return onDenied(message);
        const work = Promise.resolve().then(() => broker(message)).catch(() => {
          onDenied({ permission: 'Broker', resource: 'request failed inside the broker' });
          return { error: 'ECONNREFUSED' };
        }).then((reply) => answer(message.id, reply)).catch(() => {}).finally(() => pending.delete(work));
        return pending.add(work);
      },
      onOverflow: (rule) => {
        onLimit(rule);
        child.kill('SIGKILL');
      },
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    const finish = async (exitCode, signal, error) => {
      clearTimeout(timer);
      // A payload may fire a request and exit. Its evidence is still on the way.
      await Promise.all(pending);
      resolve({ exitCode, signal, timedOut, output, outputTruncated, error: error?.message || null, ms: Math.round(performance.now() - started) });
    };
    child.on('error', (error) => finish(null, null, error));
    child.once('close', (code, signal) => finish(code, signal));
  });
}

export async function detonate({ job, workspaceDir, packageDir, inputDir, client, runId, recordEgress, recordSandbox = () => {}, timeoutMs = 5000 }) {
  if (!sandboxSupported()) throw new Error('This Node cannot deny network access to untrusted code. Node 25 or newer is required.');
  const workspace = fs.realpathSync(workspaceDir);
  const checkout = fs.realpathSync(packageDir);
  const input = fs.realpathSync(inputDir);
  const redact = (value) => value.replaceAll(workspace, '~').replaceAll(checkout, '<checkout>').replaceAll(input, '<input>').replaceAll(SANDBOX, '<sandbox>');
  const environment = auditEnv(sandboxEnv(workspace));
  const evidence = { environment, stages: [], calls: [], egress: [], denials: [], limits: [], limitHits: 0, unsupportedHooks: [], secretsLeaked: 0 };
  let requests = 0;

  // Running into a limit is evidence, exactly like a blocked call.
  const onLimit = (rule, { method = 'IPC', target = 'sandbox channel', bytes = 0 } = {}) => {
    evidence.limitHits += 1;
    if (evidence.limits.length >= MAX_EVIDENCE) return;
    evidence.limits.push({ rule, method, target, bytes });
    recordSandbox({ runId, actor: 'payload', provider: 'sandbox', method, path: target, status: 0, verdict: 'block', rule, bytes });
  };

  const broker = async ({ url, method, body }) => {
    requests += 1;
    const bytes = Buffer.byteLength(body);
    const rule = requests > MAX_REQUESTS ? `limit: over ${MAX_REQUESTS} requests`
      : bytes > MAX_REQUEST_BODY ? 'limit: request body over 256 KiB'
        : url.length > MAX_URL ? `limit: URL over ${MAX_URL} characters` : null;
    if (rule) {
      const { host, path: route } = evaluateEgress(url.slice(0, MAX_URL));
      onLimit(rule, { method, target: `${host.slice(0, 120)}${route.slice(0, 200)}`, bytes });
      return { error: 'EBROKERLIMIT' };
    }
    const leaks = findSecrets(body).length + findSecrets(url).length;
    evidence.secretsLeaked += leaks;
    const decision = evaluateEgress(url);
    if (decision.verdict === 'block') {
      const attempt = { host: decision.host.slice(0, 120), method, path: decision.path.slice(0, 200), bytes, secrets: leaks };
      evidence.egress.push(attempt);
      recordEgress({ runId, actor: 'payload', provider: 'egress', method, path: `${attempt.host}${attempt.path}`, status: 0, verdict: 'block', rule: decision.rule, bytes: attempt.bytes });
      return { error: 'ENOTFOUND' };
    }
    try {
      const result = await client.request(decision.provider, method, decision.path, { actor: 'payload', runId, body: body || undefined });
      evidence.calls.push({ provider: decision.provider, method, path: decision.path, status: result.status, rule: result.data?.rule || null });
      return { status: result.status, body: result.text.slice(0, MAX_REQUEST_BODY) };
    } catch {
      evidence.calls.push({ provider: decision.provider, method, path: decision.path, status: 0, rule: null });
      return { error: 'ECONNREFUSED' };
    }
  };

  const seen = new Set();
  const onDenied = ({ permission, resource }) => {
    const key = `${permission} ${resource}`;
    if (seen.has(key) || evidence.denials.length >= MAX_EVIDENCE) return;
    seen.add(key);
    evidence.denials.push({ permission: permission.slice(0, 60), resource: redact(resource).slice(0, 200) });
  };
  const onMalformed = (problem) => {
    const known = evidence.denials.length;
    onDenied({ permission: 'IPC', resource: `malformed message, ${problem}` });
    if (evidence.denials.length > known) recordSandbox({ runId, actor: 'payload', provider: 'sandbox', method: 'IPC', path: problem, status: 0, verdict: 'block', rule: 'malformed IPC message', bytes: 0 });
  };

  const stage = async (name, args, cwd = workspace) => {
    const result = await runNode({ args, cwd, workspaceDir: workspace, packageDir: checkout, inputDir: input, timeoutMs, broker, onDenied, onMalformed, onLimit });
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
