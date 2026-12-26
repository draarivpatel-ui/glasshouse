// Two policy layers, both of which check block rules before allow rules.
//
// 1. Airlock policy (AIRLOCK): method and path rules, enforced by the loopback
//    gateway in front of every connector call Glasshouse or a payload makes.
// 2. Connector access policy (connectorAccessPolicy): the JSON you install on
//    the real Sprites Connector. That API matches paths only (exact, or one
//    trailing `*`) and cannot express an HTTP method. Hence layer 1.

export const AIRLOCK = Object.freeze({
  github: {
    block: ['DELETE *', '* /repos/*/merges*', '* /admin/*', '* /user/keys*'],
    allow: ['GET /repos/*/pulls*', 'POST /repos/*/issues/*/comments'],
  },
  box: {
    block: ['DELETE *', '* /2.0/enterprise*', '* /2.0/users*'],
    allow: ['GET /2.0/folders/*/items', 'GET /2.0/files/*/content', 'POST /2.0/files/content'],
  },
  pinecone: {
    block: ['DELETE /indexes*', '* /indexes*'],
    allow: ['POST /vectors/upsert', 'POST /query'],
  },
});

export const PROVIDERS = Object.freeze(Object.keys(AIRLOCK));

const escapeRegex = (s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

// `*` alone matches any path. A trailing `*` is a prefix match. An interior `*`
// matches exactly one path segment, except right after `/repos/`, where one
// GitHub repository is the two segments `owner/repo`.
export function compilePath(pattern) {
  if (pattern === '*') return '.*';
  const trailing = pattern.endsWith('*');
  const body = trailing ? pattern.slice(0, -1) : pattern;
  const parts = body.split('*');
  let source = escapeRegex(parts[0]);
  for (let i = 1; i < parts.length; i += 1) {
    const isRepo = i === 1 && parts[0] === '/repos/';
    source += (isRepo ? '[^/]+/[^/]+' : '[^/]+') + escapeRegex(parts[i]);
  }
  return source + (trailing ? '.*' : '');
}

export function parseRule(text) {
  const space = text.indexOf(' ');
  if (space < 1) throw new Error(`Bad rule: ${text}`);
  return { text, method: text.slice(0, space).toUpperCase(), path: text.slice(space + 1) };
}

function matches(ruleText, method, path, flags) {
  const rule = parseRule(ruleText);
  if (rule.method !== '*' && rule.method !== method) return false;
  return new RegExp(`^${compilePath(rule.path)}$`, flags).test(path);
}

// Returns a path that is safe to match, or null. Anything that an upstream
// server could read differently from us is refused, not repaired.
export function canonicalPath(rawPath) {
  const path = String(rawPath).split('?')[0].split('#')[0];
  if (!path.startsWith('/') || path.length > 2048) return null;
  let decoded;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return null;
  }
  if (/%2f|%5c/i.test(path) || /%[0-9a-f]{2}/i.test(decoded)) return null;
  if (/[\\\u0000-\u001f\u007f]/.test(decoded) || decoded.includes('//')) return null;
  if (decoded.split('/').some((segment) => segment === '.' || segment === '..')) return null;
  return decoded;
}

// `actor` is set by the broker, never by the payload. Untrusted code may only
// read: otherwise it could use an allowed write to forge a review comment or
// poison the threat memory.
export function evaluate(provider, method, rawPath, { actor = 'agent', policies = AIRLOCK } = {}) {
  const verb = String(method).toUpperCase();
  const deny = (rule, reason) => ({ verdict: 'block', status: 403, rule, reason });
  const policy = Object.hasOwn(policies, provider) ? policies[provider] : null;
  if (!policy) return deny('unknown provider', 'unknown_provider');
  const path = canonicalPath(rawPath);
  if (path === null) return deny('malformed path', 'malformed_path');
  // Blocks first and case-insensitive, matching the Connectors documentation.
  for (const rule of policy.block) {
    if (matches(rule, verb, path, 'i')) return deny(rule, 'blocked_endpoint');
  }
  for (const rule of policy.allow) {
    if (!matches(rule, verb, path, '')) continue;
    if (actor === 'payload' && verb !== 'GET') return deny('untrusted code is read only', 'untrusted_write');
    return { verdict: 'allow', status: 200, rule, reason: 'allowed_endpoint' };
  }
  return deny('no allow rule', 'not_in_allowlist');
}

// Untrusted code has no direct network. The only host the broker will relay to
// is the connector gateway, and that request still faces `evaluate` above.
export function evaluateEgress(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { verdict: 'block', host: 'invalid-url', rule: 'deny *', path: '' };
  }
  const gateway = url.protocol === 'http:' && url.host === 'sprite.internal' && !url.username && !url.password;
  const match = gateway && /^\/v1\/gateway\/([a-z]+)\/([^/]+)(\/.*)$/.exec(url.pathname);
  if (!match) return { verdict: 'block', host: url.host || url.protocol, rule: 'deny *', path: url.pathname };
  return { verdict: 'relay', host: url.host, rule: 'allow sprite.internal', provider: match[1], path: match[3] + url.search };
}

// The body for PUT /v1/oauth/connections/<id>. Every path is pinned to the
// resources one deployment needs, because this layer cannot filter by method.
export function connectorAccessPolicy(provider, options = {}) {
  const base = { sprite_labels: [options.label || 'glasshouse'] };
  if (provider === 'github') {
    const repo = `/repos/${options.repo || 'OWNER/REPO'}`;
    return { ...base, allowed_endpoints: [`${repo}/pulls*`, `${repo}/issues/*`], blocked_endpoints: [`${repo}/merges*`, '/admin/*', '/user/keys*'] };
  }
  if (provider === 'box') {
    const folder = options.quarantineFolder || 'QUARANTINE_FOLDER_ID';
    return { ...base, allowed_endpoints: [`/2.0/folders/${folder}/items`, '/2.0/files/*'], blocked_endpoints: ['/2.0/enterprise*', '/2.0/users*'] };
  }
  if (provider === 'pinecone') {
    const index = `/indexes/${options.index || 'glasshouse-scars'}`;
    return { ...base, allowed_endpoints: [`${index}/query`, `${index}/vectors/upsert`], blocked_endpoints: [] };
  }
  throw new Error(`Unknown provider: ${provider}`);
}

// A model of the documented Sprites Connectors endpoint check: paths only,
// blocks before allows, exact or trailing-wildcard patterns.
export function evaluateConnectorPolicy(policy, path) {
  const hit = (pattern, value) => (pattern.endsWith('*') ? value.startsWith(pattern.slice(0, -1)) : value === pattern);
  const blocked = (policy.blocked_endpoints || []).find((p) => hit(p.toLowerCase(), path.toLowerCase()));
  if (blocked) return { verdict: 'block', rule: blocked };
  if (!policy.allowed_endpoints?.length) return { verdict: 'allow', rule: null };
  const allowed = policy.allowed_endpoints.find((p) => hit(p, path));
  return allowed ? { verdict: 'allow', rule: allowed } : { verdict: 'block', rule: null };
}
