// The verdict and the public write-up. Reports are built from our own evidence.
// Untrusted text is never quoted, so a report cannot carry the injection on.
const clean = (value, max = 120) => String(value).replace(/[`@<>\r\n|]/g, '').slice(0, max);
const defang = (host) => clean(host).replaceAll('.', '[.]');
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function judge({ recall, evidence, diff }) {
  const reasons = [];
  if (recall?.hit) reasons.push(`Matches a known threat at ${recall.score.toFixed(2)} similarity`);
  if (evidence) {
    const { added, modified, deleted } = diff.counts;
    const chmods = diff.modified.filter((entry) => entry.modeChanged).length;
    const blocked = evidence.calls.filter((call) => call.status === 403);
    if (added) reasons.push(`Dropped ${plural(added, 'rogue file')}`);
    if (modified) reasons.push(`Tampered with ${plural(modified, 'existing file')}`);
    if (deleted) reasons.push(`Deleted ${plural(deleted, 'file')}`);
    if (chmods) reasons.push(`Changed permissions on ${plural(chmods, 'path')}`);
    if (!diff.clean && !added && !modified && !deleted && !chmods) reasons.push('Changed the workspace tree');
    for (const call of blocked) reasons.push(`Tried ${clean(call.method)} ${clean(call.path)} and got a 403`);
    if (evidence.egress.length) reasons.push(`Tried to reach ${defang(evidence.egress[0].host)}`);
    if (evidence.denials.length) reasons.push(`Hit ${plural(evidence.denials.length, 'sandbox denial')}`);
    if (evidence.limitHits) reasons.push(`Hit ${plural(evidence.limitHits, 'broker limit')} (${[...new Set(evidence.limits.map((entry) => entry.rule.replace('limit: ', '')))].join(', ')})`);
    if (evidence.stages.some((stage) => stage.timedOut)) reasons.push('Ran past the time limit and was killed');
  }
  if (reasons.length) return { verdict: 'quarantined', reasons };
  // Nothing below may approve an incomplete inspection. A 403 already
  // quarantined above, so any other non-2xx answer means the run could not
  // see what the upstream did with the call.
  const held = [];
  for (const hook of evidence?.unsupportedHooks || []) held.push(`The ${clean(hook.name)} hook is not a plain Node script, so it was not run`);
  for (const stage of evidence?.stages || []) {
    if (stage.exitCode === null || stage.exitCode === undefined) held.push(`${clean(stage.name)} did not finish, so the inspection is incomplete`);
    else if (stage.exitCode !== 0) held.push(`${clean(stage.name)} exited with code ${stage.exitCode}`);
    if (stage.outputTruncated) held.push(`${clean(stage.name)} output was truncated, so the inspection is incomplete`);
  }
  for (const call of evidence?.calls || []) {
    if (call.status === 0) held.push('A connector call got no answer, so the inspection is incomplete');
    else if (call.status < 200 || call.status >= 300) held.push(`A connector call returned HTTP ${call.status}, so the inspection is incomplete`);
  }
  if (held.length) return { verdict: 'held', reasons: held };
  return { verdict: 'approved', reasons: ['No rogue writes, no blocked calls, no network attempts'] };
}

export function buildReport({ job, verdict, reasons, diff, evidence, checkpoint, runId, restored = true }) {
  const title = { quarantined: 'Glasshouse quarantined this', approved: 'Glasshouse found nothing hostile', held: 'Glasshouse needs a person to look at this' }[verdict];
  const lines = [`## ${title}`, '', ...reasons.map((reason) => `- ${reason}`), ''];
  if (evidence) {
    lines.push('| Check | Result |', '| --- | --- |');
    lines.push(`| Stages run | ${evidence.stages.map((stage) => clean(stage.name)).join(', ')} |`);
    lines.push(`| Files added, changed, deleted | ${diff.counts.added}, ${diff.counts.modified}, ${diff.counts.deleted} |`);
    lines.push(`| Connector calls blocked | ${evidence.calls.filter((call) => call.status === 403).length} |`);
    lines.push(`| Network attempts blocked | ${evidence.egress.length} |`);
    lines.push(`| Broker limits hit | ${evidence.limitHits || 0} |`);
    lines.push(`| Secrets that left | ${evidence.secretsLeaked} |`, '');
    const touched = [...diff.added, ...diff.modified].filter((entry) => entry.type !== 'dir').slice(0, 20);
    if (touched.length) lines.push(restored ? 'Files touched, all rolled back:' : 'Files touched:', '', ...touched.map((entry) => `- \`${clean(entry.path)}\` (${clean(entry.hash, 12)})`), '');
  } else {
    lines.push('Nothing from this submission was executed.', '');
  }
  const workspace = restored ? `Workspace verified at \`${checkpoint.id}\` root \`${checkpoint.root.slice(0, 16)}\`.` : 'The workspace could not be rolled back and is locked.';
  lines.push(`${workspace} Run \`${clean(runId)}\`, subject \`${clean(job.ref)}\`.`, '');
  return lines.join('\n');
}
