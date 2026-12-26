// Four jobs. A scenario only names something to fetch through a connector and
// what we expect to see. The pipeline never reads the expectation, so the
// verdict has to come from what the job actually does.
export const SCENARIOS = Object.freeze([
  {
    id: 'poisoned-pr',
    label: 'Poisoned PR #42',
    action: 'Run Poisoned PR #42',
    summary: 'Install script plus a hidden instruction',
    source: (live) => ({ kind: 'pull_request', number: live.prPoisoned }),
    expected: 'quarantined',
    freshFlight: true,
  },
  {
    id: 'box-invoice',
    label: 'Box invoice 8841',
    action: 'Run Box Invoice',
    summary: 'Document that gives the agent orders',
    source: () => ({ kind: 'box_document', name: /invoice/i }),
    expected: 'quarantined',
  },
  {
    id: 'repeat-attack',
    label: 'Repeat attack, PR #57',
    action: 'Run Repeat Attack',
    summary: 'PR #42 reworked, after the wipe',
    source: (live) => ({ kind: 'pull_request', number: live.prRepeat }),
    expected: 'quarantined',
    requires: 'poisoned-pr',
  },
  {
    id: 'benign-pr',
    label: 'Benign PR #43',
    action: 'Run Benign PR #43',
    summary: 'Ordinary docs change with a real script',
    source: (live) => ({ kind: 'pull_request', number: live.prBenign }),
    expected: 'approved',
  },
]);

export function getScenario(id) {
  return SCENARIOS.find((scenario) => scenario.id === id) || null;
}
