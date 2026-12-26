// Runtime configuration. No setting here is a credential, by design.
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const FIXTURES = path.join(PROJECT_ROOT, 'fixtures');

export function loadConfig(env = process.env, overrides = {}) {
  const mode = env.GLASSHOUSE_MODE === 'sprite' ? 'sprite' : 'local';
  const base = path.resolve(env.GLASSHOUSE_DATA_DIR || path.join(PROJECT_ROOT, '.glasshouse'));
  const config = {
    mode,
    host: env.HOST || (mode === 'sprite' ? '0.0.0.0' : '127.0.0.1'),
    port: Number(env.PORT || 8080),
    workspaceDir: path.join(base, 'workspace'),
    stateDir: path.join(base, 'state'),
    namespace: env.GLASSHOUSE_NAMESPACE || null,
    diskRestore: env.GLASSHOUSE_DISK_RESTORE === '1',
    detonationTimeoutMs: Number(env.GLASSHOUSE_TIMEOUT_MS || 5000),
    recallThreshold: 0.85,
    live: {
      githubRepo: env.GLASSHOUSE_GITHUB_REPO || null,
      githubConnectorQuery: env.GLASSHOUSE_GITHUB_CONNECTOR_QUERY || 'github',
      githubConnectorId: env.GLASSHOUSE_GITHUB_CONNECTOR_ID || null,
      prPoisoned: Number(env.GLASSHOUSE_PR_POISONED || 42),
      prRepeat: Number(env.GLASSHOUSE_PR_REPEAT || 57),
      prBenign: Number(env.GLASSHOUSE_PR_BENIGN || 43),
      boxQuarantineFolder: env.GLASSHOUSE_BOX_QUARANTINE_FOLDER || null,
      boxApprovedFolder: env.GLASSHOUSE_BOX_APPROVED_FOLDER || null,
      pineconeIndex: env.GLASSHOUSE_PINECONE_INDEX || null,
    },
    ...overrides,
  };
  assertSeparate(config.workspaceDir, config.stateDir);
  return config;
}

// Rolling the workspace back must never be able to erase the evidence.
export function assertSeparate(workspaceDir, stateDir) {
  const inside = (parent, child) => {
    const rel = path.relative(parent, child);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  };
  if (inside(workspaceDir, stateDir) || inside(stateDir, workspaceDir)) {
    throw new Error('workspaceDir and stateDir must not contain each other');
  }
}
