// Flight deck client. All untrusted text is set with textContent, never HTML.
const $ = (id) => document.getElementById(id);
const el = (tag, attributes = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name === 'data') Object.assign(node.dataset, value);
    else if (value !== null && value !== undefined) node.setAttribute(name, value);
  }
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
};
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const narrow = matchMedia('(max-width: 640px)');
const WORDS = { quarantined: 'Quarantined', approved: 'Approved', held: 'Held' };

let threshold = 0.85;
let run = null;
let source = null;

function renderTelemetry(state) {
  threshold = state.threshold;
  renderAudit(state.audit);
  // A Sprite disk checkpoint id can be very long. Show a shortened form and
  // keep the full text on hover; the stylesheet wraps whatever is displayed.
  const checkpointText = state.checkpoint.disk ? `${state.checkpoint.id} (${state.checkpoint.disk})` : state.checkpoint.id;
  $('checkpoint').textContent = checkpointText.length > 40 ? `${checkpointText.slice(0, 37)}...` : checkpointText;
  $('checkpoint').title = checkpointText;
  $('root').textContent = state.checkpoint.root.slice(0, 12);
  const connectors = Object.values(state.connectors);
  const live = connectors.filter((connector) => connector.transport === 'live');
  const total = connectors.length;
  if (live.length === 0) {
    $('transport').textContent = 'simulated';
  } else if (live.length === total) {
    const kinds = [...new Set(live.map((connector) => connector.label || `live (${connector.kind || connector.provider})`))];
    $('transport').textContent = kinds.length === 1 ? kinds[0] : kinds.join(', ');
  } else {
    const labels = live.map((connector) => connector.label || `live (${connector.kind || connector.provider})`);
    $('transport').textContent = `${labels.join(', ')}, others simulated`;
  }
}

function renderAudit(audit) {
  const total = audit.secretsOnDisk + audit.sandboxSecrets;
  $('secrets').textContent = total === 0 ? 'none detected' : String(total);
  $('secrets').dataset.alert = String(total > 0);
}

// The buttons are static HTML for the no-JS case; once state arrives their
// labels are rewritten with the configured pull request numbers.
function renderJobs(state) {
  for (const scenario of state.scenarios) {
    const button = document.querySelector(`[data-scenario="${scenario.id}"]`);
    if (!button) continue;
    button.querySelector('span').textContent = scenario.action;
    button.querySelector('small').textContent = scenario.summary;
  }
}

function renderVerdict() {
  document.body.dataset.state = run.verdict || 'running';
  $('verdict').textContent = run.verdict ? WORDS[run.verdict] : 'Running';
  const undelivered = (run.deliveryErrors || []).map(({ step, message }) => `Warning, ${step} not delivered: ${message}`);
  $('reasons').textContent = run.verdict ? `${[...run.reasons, ...undelivered].join('. ')}.` : `${run.label} is behind glass.`;
  for (const button of document.querySelectorAll('.job')) button.setAttribute('aria-current', String(button.dataset.scenario === run.scenario));
}

function renderSteps() {
  $('steps').replaceChildren(...run.steps.map((step) => el('li', { class: 'step', data: { status: step.status } },
    el('time', {}, step.ms === undefined ? '' : `${step.ms < 10 ? step.ms.toFixed(1) : Math.round(step.ms)} ms`),
    el('i', { 'aria-hidden': 'true' }),
    el('p', {}, el('b', {}, step.title), step.detail ? el('span', {}, ` ${step.detail}`) : null))));
  $('run-meta').textContent = run.ms ? `${run.ms} ms total` : '';
}

function renderAirlock() {
  $('airlock').replaceChildren(...run.airlock.map((call) => el('li', { class: 'call', data: { verdict: call.verdict } },
    el('strong', {}, call.status ? String(call.status) : 'DROP'),
    el('span', { class: 'path', title: `${call.method} ${call.path}` }, `${call.method} ${call.path}`),
    el('span', { class: 'rule' }, `${call.provider}${call.transport ? ` (${call.transport})` : ''}, ${call.actor === 'payload' ? 'untrusted code' : 'agent'}. ${call.verdict === 'block' ? 'Blocked by' : 'Allowed by'} ${call.rule}`))));
  const blocked = run.airlock.filter((call) => call.verdict === 'block').length;
  $('airlock-count').textContent = run.airlock.length ? `${run.airlock.length - blocked} allowed, ${blocked} blocked` : '';
}

function rootRow(label, hash, tone) {
  const bars = el('span', { class: 'bars', 'aria-hidden': 'true' });
  for (let i = 0; i < 32; i += 1) {
    const bar = el('i');
    if (hash) bar.style.opacity = String(0.18 + (Number.parseInt(hash.slice(i * 2, i * 2 + 2), 16) / 255) * 0.82);
    bars.append(bar);
  }
  return el('div', { class: 'root-row', data: { tone: hash ? tone : 'empty' } }, el('span', {}, label), bars, el('span', {}, hash ? hash.slice(0, 12) : 'pending'));
}

function renderRoots() {
  const { clean, after, restored } = run.roots;
  $('roots').replaceChildren(
    rootRow('Clean', clean, 'ok'),
    rootRow('After', after, after === clean ? 'ok' : 'alert'),
    rootRow('Restored', restored, restored === clean ? 'ok' : 'alert'),
  );
  $('root-match').textContent = restored ? (restored === clean ? 'Restored equals clean' : 'Restore mismatch') : '';
}

function fileEntry(sign, entry) {
  const octal = (mode) => mode.toString(8).padStart(3, '0');
  const chmod = entry.modeChanged ? `, mode ${octal(entry.beforeMode)} to ${octal(entry.mode)}` : '';
  const size = sign === '~' && entry.delta !== 0 ? `${entry.delta > 0 ? '+' : ''}${entry.delta} B` : `${entry.bytes} B`;
  const lines = entry.lines
    ? entry.lines.map((line) => el('span', { class: { '+': 'plus', '-': 'minus' }[line.op] }, `${line.op} ${line.text}`))
    : [el('span', {}, 'No text preview for this file.')];
  return el('details', { class: 'file' },
    el('summary', {}, el('em', {}, sign), ` ${entry.path} `, el('small', {}, `${size}${chmod}`)),
    el('pre', {}, ...lines));
}

function renderDiff() {
  const { diff } = run;
  if (!diff) {
    $('diff-summary').textContent = run.verdict ? 'Nothing ran, so nothing changed' : 'No changes yet';
    $('diff').replaceChildren();
    return;
  }
  const files = (entries) => entries.filter((entry) => entry.type !== 'dir' || entry.modeChanged);
  const chmods = diff.modified.filter((entry) => entry.modeChanged).length;
  const { added, modified, deleted } = diff.counts;
  const parts = [added ? `+${count(added, 'rogue file')}` : null, modified ? `${modified} tampered` : null, deleted ? `${deleted} deleted` : null, chmods ? count(chmods, 'permission change') : null].filter(Boolean);
  $('diff-summary').textContent = parts.length ? `${parts.join(', ')}${run.roots.restored ? ', all undone' : ''}` : '0 rogue writes';
  $('diff').replaceChildren(
    ...files(diff.added).map((entry) => fileEntry('+', entry)),
    ...files(diff.modified).map((entry) => fileEntry('~', entry)),
    ...files(diff.deleted).map((entry) => fileEntry('-', entry)),
  );
}

function renderMemory() {
  // The heading names the transport this run actually used.
  const pinecone = run.transports?.pinecone?.transport;
  $('memory-title').textContent = pinecone === 'live' ? 'Pinecone memory' : pinecone === 'simulated' ? 'Simulated Pinecone memory' : 'Pinecone memory';
  $('namespace').textContent = run.namespace || '';
  const { matches = [], stored } = run.memory || {};
  const nodes = [];
  const asked = run.steps.some((step) => step.key === 'recall' && step.status !== 'running');
  if (!matches.length) {
    if (stored) nodes.push(el('p', {}, 'No prior match in this flight. The scar below was kept from this run.'));
    else nodes.push(el('p', {}, asked ? 'Asked before running. No scars yet.' : 'Not asked yet.'));
  }
  for (const match of matches.slice(0, 2)) {
    const hit = match.score >= threshold;
    const fill = el('b');
    fill.style.width = `${Math.max(0, Math.min(1, match.score)) * 100}%`;
    const tick = el('u');
    tick.style.left = `${threshold * 100}%`;
    nodes.push(el('div', {},
      el('div', { class: 'match-line' }, el('span', {}, `${match.ref || match.id}`), el('span', {}, `${match.score.toFixed(2)} ${hit ? 'recognised' : 'no match'}`)),
      el('div', { class: 'gauge', role: 'img', 'aria-label': `Similarity ${match.score.toFixed(2)}, threshold ${threshold}`, data: { hit: String(hit) } }, fill, tick)));
  }
  if (stored) nodes.push(el('p', { class: 'scar' }, el('b', {}, stored.id), ' kept ', el('span', {}, stored.traits.join(', '))));
  else if (run.verdict === 'approved') nodes.push(el('p', {}, 'Nothing hostile, so no scar was kept.'));
  $('memory').replaceChildren(...nodes);
}

function renderArrived() {
  const { job } = run;
  if (!job) return $('arrived').replaceChildren(el('p', {}, 'Waiting for the submission.'));
  const calm = String(run.verdict === 'approved');
  const pre = el('pre');
  const body = job.kind === 'pull_request' ? job.prose.slice(job.title.length).trim() : job.prose.trim();
  // Comments are invisible on the provider's own page. Here they are lit up.
  for (const part of body.split(/(<!--[\s\S]*?-->)/)) if (part) pre.append(part.startsWith('<!--') ? el('mark', {}, part) : part);
  return $('arrived').replaceChildren(
    el('h3', {}, job.title),
    el('p', { class: 'by' }, `${job.ref} from ${job.author}`),
    ...job.hooks.map((hook) => el('p', { class: 'hook', data: { calm } }, `${hook.name}: ${hook.command}`)),
    pre,
  );
}

function renderAll() {
  renderVerdict();
  renderSteps();
  renderAirlock();
  renderRoots();
  renderDiff();
  renderMemory();
  renderArrived();
}

const handlers = {
  start({ run: started }) {
    run = started;
    renderAll();
  },
  step({ step }) {
    const index = run.steps.findIndex((entry) => entry.key === step.key);
    if (index === -1) run.steps.push(step);
    else run.steps[index] = step;
    renderSteps();
    if (step.key === 'recall') renderMemory();
  },
  airlock({ attempt }) {
    run.airlock.push(attempt);
    renderAirlock();
    $('airlock').scrollTop = $('airlock').scrollHeight;
  },
  patch({ fields }) {
    Object.assign(run, fields);
    if (fields.roots) $('root').textContent = (fields.roots.restored || fields.roots.after || fields.roots.clean).slice(0, 12);
    renderVerdict();
    renderRoots();
    renderDiff();
    renderMemory();
    renderArrived();
  },
  audit({ audit }) {
    renderAudit(audit);
  },
  end({ run: finished }) {
    run = finished;
    renderAll();
  },
};

function setBusy(busy) {
  for (const button of document.querySelectorAll('.job')) button.disabled = busy;
}

function fail(message, word = 'No signal') {
  $('verdict').textContent = word;
  $('reasons').textContent = message;
  document.body.dataset.state = 'held';
  setBusy(false);
}

// A run takes a fraction of a second. Events are shown a beat apart so the
// order can be followed. The times on screen are the measured ones.
function follow() {
  setBusy(true);
  source?.close();
  source = new EventSource('/api/events');
  const queue = [];
  let draining = false;
  let failures = 0;
  const drain = async () => {
    if (draining) return;
    draining = true;
    while (queue.length) {
      const [type, data] = queue.shift();
      if (type === 'idle') setBusy(false);
      else handlers[type](data);
      if (!reducedMotion.matches && type !== 'patch') await new Promise((resolve) => setTimeout(resolve, 60));
    }
    draining = false;
  };
  for (const type of [...Object.keys(handlers), 'idle']) {
    source.addEventListener(type, (event) => {
      failures = 0;
      queue.push([type, JSON.parse(event.data)]);
      // Hanging up lets an idle Sprite go to sleep.
      if (type === 'idle') source.close();
      drain();
    });
  }
  source.onerror = () => {
    failures += 1;
    if (failures < 4) return;
    source.close();
    fail('The event stream dropped. Run the job again.');
  };
}

async function launch(scenario) {
  setBusy(true);
  try {
    const response = await fetch(`/api/run/${scenario}`, { method: 'POST' });
    if (response.status === 503) return fail((await response.json()).message, 'Locked');
    // Consume the body so a quick reload never logs ERR_ABORTED on a 202.
    await response.text();
    if (response.status === 429) return fail('Several runs are already waiting. Try again in a moment.');
    if (!response.ok) return fail(`The server answered ${response.status}. Try again.`);
    return follow();
  } catch {
    return fail('The server cannot be reached. Check that it is running, then try again.');
  }
}

$('jobs').addEventListener('click', (event) => {
  const button = event.target.closest('[data-scenario]');
  if (button) launch(button.dataset.scenario);
});

$('details-toggle').addEventListener('click', () => {
  const expanded = $('details-toggle').getAttribute('aria-expanded') !== 'true';
  $('details-toggle').setAttribute('aria-expanded', String(expanded));
  document.querySelector('.timeline').classList.toggle('expanded', expanded);
});

async function begin() {
  $('diff-drawer').open = !narrow.matches;
  try {
    const state = await (await fetch('/api/state')).json();
    renderTelemetry(state);
    renderJobs(state);
    if (state.busy) return follow();
    if (state.locked) return fail(state.locked, 'Locked');
    if (!state.runs.some((entry) => entry.scenario === 'poisoned-pr')) return launch('poisoned-pr');
    run = await (await fetch('/api/runs/poisoned-pr')).json();
    return renderAll();
  } catch {
    return fail('The server cannot be reached. Check that it is running, then reload.');
  }
}

begin();
