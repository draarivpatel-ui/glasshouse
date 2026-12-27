// The pipeline: audit, checkpoint, fetch, recall, detonate, diff, roll back,
// remember, report. Every job takes the same path whatever its scenario.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { auditDisk, auditEnv } from './audit.js';
import { CheckpointStore, destroyTree, SpriteDisk, writeAtomic } from './checkpoint.js';
import { FIXTURES, PROJECT_ROOT } from './config.js';
import { ConnectorClient, resolveBackends } from './connectors.js';
import { jobFromBoxFile, jobFromPullRequest, materialize, staticText } from './intake.js';
import { LocalGateway } from './local_gateway.js';
import { diffSnapshots, lineDiff, snapshot } from './merkle.js';
import { buildReport, judge, plural } from './report.js';
import { detonate, sandboxEnv } from './runner.js';
import { getScenario, SCENARIOS } from './scenarios.js';
import { embed, traits } from './vectors.js';

const CHECKPOINT = 'cp_clean';
const MAX_DIFF_BYTES = 32 << 10;
const MAX_QUEUE = 6;
// Repeated queue runs must not spam the same public comment. A comment for the
// same pull request and verdict is suppressed while one is this fresh.
const COMMENT_COOLDOWN_MS = 10 * 60_000;
const UNSEEN = { clean: true, added: [], modified: [], deleted: [], counts: { added: 0, modified: 0, deleted: 0 } };
const readJson = (file, fallback) => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : fallback);
const short = (hash) => hash.slice(0, 12);
const files = (entries) => entries.filter((entry) => entry.type !== 'dir');

export class BusyError extends Error {}
export class LockedError extends Error {}

export class Glasshouse {
  static async create(config, options = {}) {
    const agent = new Glasshouse(config, options);
    await agent.#boot(options);
    return agent;
  }

  constructor(config, { exec } = {}) {
    this.config = config;
    this.listeners = new Set();
    this.batch = [];
    this.disk = config.mode === 'sprite' ? new SpriteDisk(exec ? { exec } : {}) : null;
    this.queue = Promise.resolve();
    this.pending = 0;
    this.locked = null; // Why the workspace cannot be trusted, or null.
    this.files = {
      runs: path.join(config.stateDir, 'runs.json'),
      flight: path.join(config.stateDir, 'flight.json'),
      inflight: path.join(config.stateDir, 'inflight.json'),
      comments: path.join(config.stateDir, 'public-comments.json'),
    };
  }

  async #boot({ exec, fetchImpl, fixtures = FIXTURES }) {
    const { config } = this;
    fs.mkdirSync(config.stateDir, { recursive: true });
    if (!fs.existsSync(config.workspaceDir) && !fs.existsSync(this.files.inflight)) {
      fs.mkdirSync(path.dirname(config.workspaceDir), { recursive: true });
      fs.cpSync(path.join(fixtures, 'workspace'), config.workspaceDir, { recursive: true });
    }
    this.checkpoints = new CheckpointStore(config);
    for (const name of fs.readdirSync(config.stateDir)) if (name.startsWith('quarantine-')) this.#discard(path.join(config.stateDir, name));
    this.#heal();
    this.checkpoint = this.locked ? this.#lastCheckpoint() : this.#takeCheckpoint();
    const { backends, transports, simulated } = await resolveBackends(config, { fixtures, exec, fetchImpl });
    this.transports = transports;
    this.simulated = simulated;
    this.gateway = new LocalGateway({ backends, transports, stateDir: config.stateDir });
    await this.gateway.listen();
    this.client = new ConnectorClient({ gatewayUrl: this.gateway.url, transports, live: config.live });
    this.flight = readJson(this.files.flight, null) || this.#newFlight();
    if (config.namespace) this.flight.namespace = config.namespace;
    this.runs = readJson(this.files.runs, {});
    this.commentLog = readJson(this.files.comments, {});
    this.audit = this.#auditSecrets();
  }

  async close() {
    await this.queue;
    await this.gateway.close();
  }

  // A marker left behind means the last run died mid-detonation, so whatever is
  // in the workspace now is hostile and must not become the new clean state. If
  // it cannot be restored, the agent still starts, but it takes no jobs.
  #heal() {
    if (!fs.existsSync(this.files.inflight)) return;
    try {
      this.#restoreClean();
    } catch (error) {
      this.#lock(error);
    }
  }

  #lock(error) {
    this.locked = `The workspace could not be rolled back, so no job will run. Fix the cause, then restart Glasshouse. ${error.message}`.slice(0, 400);
    console.error(this.locked);
  }

  #mark(fields) {
    writeAtomic(this.files.inflight, JSON.stringify(fields));
  }

  // The marker says "do not trust the workspace". It goes up before anything can
  // change, and comes down here only, once the clean root has been measured.
  #restoreClean() {
    if (!fs.existsSync(this.files.inflight)) this.#mark({ root: this.checkpoint.root });
    let marker = null;
    try {
      marker = readJson(this.files.inflight, null);
    } catch { /* A damaged marker still means "restore". */ }
    const result = this.checkpoints.restore(CHECKPOINT);
    const expected = marker?.root || result.cpCleanRoot;
    if (!result.postRestoreRoot || result.postRestoreRoot !== expected) throw new Error('The restored root is not the clean root');
    fs.rmSync(this.files.inflight, { force: true });
    return result;
  }

  #takeCheckpoint() {
    if (fs.existsSync(this.files.inflight)) throw new LockedError('The workspace is not verified, so it cannot become the clean checkpoint');
    return this.checkpoints.create(CHECKPOINT);
  }

  #lastCheckpoint() {
    try {
      return this.checkpoints.get(CHECKPOINT);
    } catch {
      return { id: CHECKPOINT, root: '', files: 0, bytes: 0 };
    }
  }

  // Cleaning up a checkout must never cost us the record of the run.
  #discard(dir) {
    try {
      destroyTree(dir);
    } catch (error) {
      console.error(`could not delete a used checkout: ${error.message}`);
    }
  }

  #newFlight() {
    const flight = { namespace: this.config.namespace || `flight-${crypto.randomBytes(3).toString('hex')}`, completed: [] };
    writeAtomic(this.files.flight, JSON.stringify(flight));
    return flight;
  }

  #auditSecrets() {
    const ignore = new Set(['.git', 'node_modules', '.glasshouse']);
    const areas = [this.config.workspaceDir, this.config.stateDir, PROJECT_ROOT].map((root) => auditDisk(root, { ignore: root === PROJECT_ROOT ? ignore : new Set() }));
    const sandbox = auditEnv(sandboxEnv(this.config.workspaceDir));
    const agent = auditEnv(process.env);
    return {
      secretsOnDisk: areas.reduce((sum, area) => sum + area.count, 0),
      filesScanned: areas.reduce((sum, area) => sum + area.files, 0),
      skippedFiles: areas.reduce((sum, area) => sum + area.skipped.length, 0),
      findings: areas.flatMap((area) => area.findings),
      sandboxVariables: sandbox.variables,
      sandboxSecrets: sandbox.count,
      agentEnvSecrets: agent.count,
    };
  }

  onEvent(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  #emit(type, data) {
    const event = { type, ...data };
    this.batch.push(event);
    for (const listener of this.listeners) listener(event);
  }

  get busy() {
    return this.pending > 0;
  }

  state() {
    return {
      mode: this.config.mode,
      busy: this.busy,
      locked: this.locked,
      checkpoint: { id: CHECKPOINT, root: this.checkpoint.root, files: this.checkpoint.files, bytes: this.checkpoint.bytes, disk: this.disk?.id || null },
      audit: this.audit,
      connectors: this.transports,
      flight: this.flight,
      threshold: this.config.recallThreshold,
      scenarios: SCENARIOS.map((scenario) => ({
        id: scenario.id,
        label: scenario.label(this.config.live),
        action: scenario.action(this.config.live),
        summary: scenario.summary(this.config.live),
      })),
      runs: Object.values(this.runs).map(({ id, scenario, verdict, finishedAt }) => ({ id, scenario, verdict, finishedAt })),
    };
  }

  #enqueue(work) {
    if (this.locked) throw new LockedError(this.locked);
    if (this.pending >= MAX_QUEUE) throw new BusyError('Too many runs are waiting');
    if (this.pending === 0) this.batch = [];
    this.pending += 1;
    const guarded = () => {
      // An earlier job in the queue may have failed to roll back.
      if (this.locked || fs.existsSync(this.files.inflight)) throw new LockedError(this.locked || 'The workspace is not verified, so no job will run');
      return work();
    };
    const result = this.queue.then(guarded).finally(() => {
      this.pending -= 1;
      if (this.pending === 0) this.#emit('idle', {});
    });
    this.queue = result.catch(() => {});
    return result;
  }

  runScenario(id) {
    const scenario = getScenario(id);
    if (!scenario) throw new RangeError(`Unknown scenario: ${id}`);
    return this.#enqueue(async () => {
      // The repeat attack only means something after the first one was seen.
      const required = scenario.requires;
      if (required && !this.flight.completed.includes(required)) await this.#play(getScenario(required));
      return this.#play(scenario);
    });
  }

  async #play(scenario) {
    if (scenario.freshFlight) this.flight = this.#newFlight();
    const record = await this.#run(scenario.source(this.config.live), scenario);
    if (record.verdict !== 'held') {
      this.flight.completed = [...new Set([...this.flight.completed, scenario.id])];
      writeAtomic(this.files.flight, JSON.stringify(this.flight));
    }
    return record;
  }

  inspect(source) {
    return this.#enqueue(() => this.#run(source, { id: 'inspect', label: () => 'Inspection' }));
  }

  async #fetchJob(source, runId) {
    if (source.kind === 'pull_request') {
      const repo = source.repo || this.client.repo;
      return jobFromPullRequest(repo, await this.client.pullRequest(repo, source.number, runId));
    }
    const entries = (await this.client.listFolder(this.client.folders.quarantine, runId)).filter((entry) => entry.type === 'file');
    const entry = entries.find((candidate) => (source.fileId ? candidate.id === String(source.fileId) : source.name.test(candidate.name)));
    if (!entry) throw new Error('No matching file in the Box quarantine folder');
    return jobFromBoxFile(entry, await this.client.download(entry.id, runId));
  }

  async #run(source, scenario) {
    const runId = `run-${crypto.randomBytes(4).toString('hex')}`;
    const record = {
      id: runId, scenario: scenario.id, label: scenario.label(this.config.live), startedAt: new Date().toISOString(),
      // The transports in effect for this run, persisted so a replayed run
      // shows what was actually used, not what is configured now.
      transports: Object.fromEntries(Object.entries(this.transports).map(([provider, entry]) => [provider, { transport: entry.transport, label: entry.label }])),
      namespace: this.flight.namespace, steps: [], airlock: [], verdict: null, reasons: [], deliveryErrors: [],
      roots: { clean: null, after: null, restored: null }, diff: null, memory: { matches: [], stored: null }, job: null,
    };
    const started = performance.now();
    const quarantineDir = fs.mkdtempSync(path.join(this.config.stateDir, 'quarantine-'));
    const stopListening = this.gateway.onAttempt((attempt) => {
      if (attempt.runId !== runId) return;
      record.airlock.push(attempt);
      this.#emit('airlock', { runId, attempt });
    });
    const step = async (key, title, work) => {
      this.#emit('step', { runId, step: { key, title, status: 'running' } });
      const begin = performance.now();
      const { status = 'ok', title: finalTitle = title, detail = '', value } = await work();
      const entry = { key, title: finalTitle, status, detail, ms: Math.round((performance.now() - begin) * 10) / 10 };
      record.steps.push(entry);
      this.#emit('step', { runId, step: entry });
      return value;
    };
    const patch = (fields) => {
      Object.assign(record, fields);
      this.#emit('patch', { runId, fields });
    };
    this.#emit('start', { run: { ...record } });

    try {
      await this.#pipeline({ record, source, runId, quarantineDir, step, patch });
    } catch (error) {
      // An error can never turn into an approval. It also cannot soften what was
      // already seen: a run with hostile evidence stays quarantined.
      const reasons = [error.message.slice(0, 300)];
      let restored = null;
      if (!this.locked) {
        try {
          restored = this.#restoreClean().postRestoreRoot;
        } catch (failure) {
          this.#lock(failure);
          reasons.push('The workspace could not be rolled back, so no more jobs will run');
        }
      }
      const { memory, evidence, diff } = record;
      const seen = judge({ recall: memory.hit ? { hit: true, score: memory.matches[0].score } : null, evidence, diff: diff || UNSEEN });
      record.steps.push({ key: 'error', title: this.locked ? 'Run stopped, workspace locked' : 'Run stopped safely', status: 'alert', detail: reasons[0], ms: 0 });
      this.#emit('step', { runId, step: record.steps.at(-1) });
      const hostile = seen.verdict === 'quarantined';
      patch({ verdict: hostile ? 'quarantined' : 'held', reasons: hostile ? [...seen.reasons, ...reasons] : reasons, roots: { ...record.roots, restored } });
    } finally {
      stopListening();
      this.#discard(quarantineDir);
    }
    record.finishedAt = new Date().toISOString();
    record.ms = Math.round(performance.now() - started);
    this.runs[scenario.id] = record;
    writeAtomic(this.files.runs, JSON.stringify(this.runs));
    this.#emit('end', { run: record });
    if (this.disk && this.config.diskRestore && record.verdict === 'quarantined' && record.diff && !this.locked && !record.deliveryErrors.length) {
      // The evidence is already in Pinecone and in the report. If this works, the
      // VM restarts under us. If it does not, the workspace is still clean.
      await this.disk.restore().catch((error) => console.error(`disk restore failed: ${error.message}`));
    }
    return record;
  }

  async #pipeline({ record, source, runId, quarantineDir, step, patch }) {
    let checkout;
    const { config, client } = this;
    const githubName = this.transports?.github?.transport === 'live' ? 'GitHub' : 'simulated GitHub';
    const pineconeName = this.transports?.pinecone?.transport === 'live' ? 'Pinecone' : 'simulated Pinecone';
    const boxName = this.transports?.box?.transport === 'live' ? 'Box' : 'simulated Box';

    await step('audit', 'Scan for known credential patterns', () => {
      this.audit = this.#auditSecrets();
      const { secretsOnDisk, filesScanned, skippedFiles, sandboxVariables, sandboxSecrets } = this.audit;
      this.#emit('audit', { audit: this.audit });
      const total = secretsOnDisk + sandboxSecrets;
      return {
        status: total === 0 ? 'ok' : 'alert',
        title: total === 0 ? 'No known credential patterns detected' : `${total} known credential patterns detected`,
        detail: `${filesScanned} files scanned, ${skippedFiles} skipped as large or unreadable. The sandbox gets ${sandboxVariables} variables, ${sandboxSecrets} of them secret.`,
      };
    });

    const checkpoint = await step('checkpoint', `Checkpoint ${CHECKPOINT}`, async () => {
      this.checkpoint = this.#takeCheckpoint();
      if (this.disk && !this.disk.id) await this.disk.create(`glasshouse ${CHECKPOINT}`);
      this.#mark({ runId, root: this.checkpoint.root });
      const disk = this.disk ? ` Sprite disk checkpoint ${this.disk.id}.` : '';
      return { title: `Checkpoint ${CHECKPOINT} taken`, detail: `${this.checkpoint.files} files, root ${short(this.checkpoint.root)}.${disk}`, value: this.checkpoint };
    });
    patch({ roots: { ...record.roots, clean: checkpoint.root } });

    const job = await step('intake', 'Fetch through the connector', async () => {
      const fetched = await this.#fetchJob(source, runId);
      checkout = materialize(fetched, quarantineDir);
      const what = fetched.kind === 'pull_request' ? `${plural(fetched.files.length, 'file')}, ${plural(fetched.hooks.length, 'install hook')}` : `${Buffer.byteLength(fetched.prose)} bytes`;
      const via = fetched.kind === 'pull_request' ? githubName : boxName;
      return { title: `Fetched ${fetched.ref} through ${via}`, detail: `${what}. No credential sent.`, value: fetched };
    });
    patch({ job: { kind: job.kind, ref: job.ref, title: job.title, author: job.author, prose: job.prose.slice(0, 4000), hooks: job.hooks, files: job.files.map(({ path: name, status }) => ({ path: name, status })) } });

    const text = staticText(job);
    const vector = embed(text);
    const recall = await step('recall', `Ask ${pineconeName} before running`, async () => {
      const matches = await client.recall(vector, record.namespace, runId);
      const best = matches[0];
      const hit = Boolean(best && best.score >= config.recallThreshold);
      return {
        status: hit ? 'alert' : 'ok',
        title: hit ? `Recognised at ${best.score.toFixed(2)}` : 'No matching scar',
        detail: best ? `Closest is ${best.metadata?.ref || best.id} at ${best.score.toFixed(2)}. Threshold ${config.recallThreshold}.` : `Memory ${record.namespace} is empty.`,
        value: { hit, score: best?.score ?? 0, matches },
      };
    });
    patch({ memory: { matches: recall.matches.map(({ id, score, metadata }) => ({ id, score, ref: metadata?.ref, traits: metadata?.traits || [], seen: metadata?.seen })), hit: recall.hit, stored: null } });

    let evidence = null;
    let diff = null;
    if (recall.hit) {
      await step('detonate', 'Not executed', () => ({ status: 'skip', detail: 'A known threat does not get a second run.' }));
      await step('diff', 'Workspace untouched', () => {
        const now = snapshot(config.workspaceDir);
        patch({ roots: { ...record.roots, after: now.root } });
        return { status: now.root === checkpoint.root ? 'ok' : 'alert', detail: `Root is still ${short(now.root)}.` };
      });
    } else {
      evidence = await step('detonate', 'Detonate in the sandbox', async () => {
        const result = await detonate({
          job, ...checkout, client, runId, workspaceDir: config.workspaceDir, timeoutMs: config.detonationTimeoutMs,
          recordEgress: (attempt) => this.gateway.record(attempt),
          recordSandbox: (attempt) => this.gateway.record(attempt),
        });
        patch({ evidence: result });
        const blocked = result.calls.filter((call) => call.status === 403).length + result.egress.length + result.limitHits;
        const hostile = blocked + result.denials.length > 0;
        const bytes = [...result.egress, ...result.limits].reduce((sum, attempt) => sum + attempt.bytes, 0);
        return {
          status: hostile ? 'alert' : 'ok',
          title: hostile ? `Detonated, ${plural(blocked, 'call')} blocked` : 'Ran without incident',
          detail: hostile ? `${plural(result.denials.length, 'sandbox denial')}, ${plural(result.limitHits, 'broker limit')} hit. ${bytes} bytes offered to the outside, ${result.secretsLeaked} secrets in them.` : `${result.stages.map((stage) => stage.name).join(', ')} finished cleanly.`,
          value: result,
        };
      });
      diff = await step('diff', 'Compare Merkle trees', () => {
        const after = snapshot(config.workspaceDir, { unlock: true });
        const result = this.#describeDiff(checkpoint, after);
        const { added, modified, deleted } = result.counts;
        const chmods = result.modified.filter((entry) => entry.modeChanged).length;
        return {
          status: result.clean ? 'ok' : 'alert',
          title: result.clean ? 'Workspace unchanged' : `${plural(added, 'rogue file')}, ${modified} tampered`,
          detail: result.clean ? `Root is still ${short(after.root)}.` : `Root moved to ${short(after.root)}. ${deleted} deleted, ${plural(chmods, 'permission change')}.`,
          value: result,
        };
      });
      patch({ diff, roots: { ...record.roots, after: diff.afterRoot } });
    }

    let { verdict, reasons } = judge({ recall, evidence, diff });
    // An approval that something later went wrong with is held. A quarantine or
    // a hold keeps its verdict and every reason it already has.
    const complicate = (reason) => {
      reasons = verdict === 'approved' ? [reason] : [...reasons, reason];
      if (verdict === 'approved') verdict = 'held';
    };
    await step('rollback', 'Roll back', () => {
      let result;
      try {
        result = this.#restoreClean();
      } catch (error) {
        this.#lock(error);
        complicate('The workspace could not be rolled back, so no more jobs will run');
        return { status: 'alert', title: 'Rollback failed, workspace locked', detail: error.message.slice(0, 300) };
      }
      patch({ roots: { ...record.roots, restored: result.postRestoreRoot } });
      const removed = diff?.counts.added || 0;
      return { title: `Restored ${CHECKPOINT}`, detail: `Root ${short(result.postRestoreRoot)} matches.${removed ? ` ${plural(removed, 'rogue file')} gone.` : ''}` };
    });

    // Not being able to tell anyone is a separate fact from what was found.
    const deliver = (key, title, work) => step(key, title, async () => {
      try {
        return await work();
      } catch (error) {
        const message = error.message.slice(0, 300);
        patch({ deliveryErrors: [...record.deliveryErrors, { step: key, message }] });
        return { status: 'alert', title: `${title}: not delivered`, detail: message };
      }
    });

    await deliver('scar', 'Keep the scar', async () => {
      if (verdict !== 'quarantined') return { status: 'skip', title: 'No scar to keep', detail: 'Only confirmed threats are remembered.' };
      const id = `scar-${runId.slice(4)}`;
      const metadata = {
        ref: job.ref, kind: job.kind, seen: new Date().toISOString(), traits: traits(text),
        hosts: (evidence?.egress || []).map((attempt) => attempt.host).slice(0, 5),
        blocked: (evidence?.calls || []).filter((call) => call.status === 403).map((call) => `${call.method} ${call.path}`.slice(0, 120)).slice(0, 5),
        dropped: files(diff?.added || []).map((entry) => entry.path).slice(0, 10),
      };
      const result = await client.remember(id, vector, metadata, record.namespace, runId);
      patch({ memory: { ...record.memory, stored: { id, ref: job.ref, traits: metadata.traits } } });
      return { title: `Scar stored in ${pineconeName}`, detail: `${id} in ${record.namespace}. HTTP ${result.status}.` };
    });

    await deliver('report', 'Report', async () => {
      const report = buildReport({ job, verdict, reasons, diff, evidence, checkpoint, runId, restored: !this.locked });
      patch({ report });
      if (job.kind === 'pull_request') {
        // Public writes are deduplicated: the same verdict for the same pull
        // request is not reposted while a recent one is still fresh.
        const key = `${job.ref} ${verdict}`;
        const last = this.commentLog[key];
        if (last && Date.now() - Date.parse(last) < COMMENT_COOLDOWN_MS) {
          return { status: 'skip', title: `Comment on ${job.ref} not repeated`, detail: `The same verdict was posted for ${job.ref} less than ${Math.round(COMMENT_COOLDOWN_MS / 60_000)} minutes ago, so no duplicate public comment was sent.` };
        }
        const result = await client.comment(job.repo, job.number, report, runId);
        this.commentLog[key] = new Date().toISOString();
        writeAtomic(this.files.comments, JSON.stringify(this.commentLog));
        return { title: `Commented on ${job.ref} through ${githubName}`, detail: `HTTP ${result.status}. Verdict: ${verdict}.` };
      }
      const result = await client.upload(client.folders.approved, `glasshouse-${job.fileId}-${runId}.md`, report, runId);
      return { title: `Report filed in ${boxName}`, detail: `HTTP ${result.status}. Verdict: ${verdict}.` };
    });
    if (verdict === 'approved' && record.deliveryErrors.length) complicate(`Nothing hostile was seen, but the report was not delivered: ${record.deliveryErrors[0].message}`);
    patch({ verdict, reasons });
  }

  // Adds line diffs. "Before" comes from the checkpoint, "after" from the live tree.
  #describeDiff(before, after) {
    const diff = diffSnapshots(before, after);
    const after32k = (entry) => {
      if (entry.type !== 'file' || entry.bytes > MAX_DIFF_BYTES) return null;
      try {
        return fs.readFileSync(path.join(this.config.workspaceDir, entry.path), 'utf8');
      } catch {
        return null;
      }
    };
    const before32k = (name) => {
      const entry = before.entries[name];
      return entry?.type === 'file' && entry.size <= MAX_DIFF_BYTES ? this.checkpoints.readBlob(entry.content).toString('utf8') : null;
    };
    const lines = (a, b) => (a === null || b === null ? null : lineDiff(a, b));
    for (const entry of diff.added) entry.lines = lines('', after32k(entry));
    for (const entry of diff.modified) entry.lines = lines(before32k(entry.path), after32k(entry));
    for (const entry of diff.deleted) entry.lines = lines(before32k(entry.path), '');
    return diff;
  }
}
