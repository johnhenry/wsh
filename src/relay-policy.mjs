/**
 * `@johnhenry/wsh/relay-policy` -- the shared relay policy format, version 1 (wsh #364; spec/relay-policy.md,
 * spec/relay-policy.schema.json, spec/relay-policy.vectors.json).
 *
 * One JSON document says who may use a relay (`allowedOrigins`, `allowedKeys`), to which hosts and ports (`destinations`,
 * `ports`, `udp`, `addresses`), and with which caps (`caps`), plus the optional `registryProxy`. This module is its one
 * validator:
 *
 *  - `parseRelayPolicy(input)`: a document (JSON text or a parsed value) -> `{ ok: true, policy }` or `{ ok: false, error, path }`.
 *    It implements the schema exactly (types, patterns, limits, `version` required, unknown fields refused at every level)
 *    and the spec's rules beyond the schema. It never returns a partly understood policy.
 *  - `parseStreamRules(input)`: the embeddable part, `$defs/streamRules` (`ports`, `udp`, `addresses`, `caps`), for a system that
 *    already says who (a browsermesh egress grant); `combineStreamRules(a, b)` takes the stricter of each field.
 *  - `refuseAllPolicy(reason)`: what a missing or invalid document means -- refuse everything.
 *  - `portAllowed`, `originAllowed`, `keyAllowed`, `destinationAllowed`: the questions a relay asks of a policy.
 *  - `loadRelayPolicy(file)` and `openRelayPolicy(file)` (with `reload()`): read a file; missing, unreadable, not JSON or
 *    invalid gives a policy that refuses everything, never "allow all" and never "the defaults".
 *
 * Pure: the only import is the address classifier (which imports nothing), and the file reader is loaded by name when a
 * loader is called, so a page can bundle the validator.
 */

import { parseIp, sameAddress } from './address-class.mjs';

/** The format versions this module reads. */
export const RELAY_POLICY_VERSION = 1;

/** Refused whatever `ports` lists: a relay is never a mail relay. */
export const MAIL_PORTS = Object.freeze([25, 465, 587]);

/** `ports` when the document does not say. */
export const DEFAULT_PORTS = Object.freeze([80, 443]);

/** The `addresses` classes version 1 knows: public only. */
export const ADDRESS_MODES = Object.freeze(['public']);

/**
 * `caps` when the document does not say, field by field (spec/relay-policy.md, "Caps"). Counts are open streams; bytes are both
 * directions; `idleTimeout` is seconds.
 */
export const DEFAULT_CAPS = Object.freeze({
  perClient: 32,
  total: 128,
  streamsPerConnection: 32,
  bytesPerConnection: 1073741824,
  perHost: 8,
  idleTimeout: 300,
});

/** The largest value each cap may take (the schema's `maximum`). */
export const CAP_MAXIMUMS = Object.freeze({
  perClient: 1000000,
  total: 1000000,
  streamsPerConnection: 1000000,
  bytesPerConnection: 1099511627776,
  perHost: 1000000,
  idleTimeout: 86400,
});

/** The schema's patterns, verbatim (test/relay-policy.test.mjs checks them against spec/relay-policy.schema.json). */
export const PATTERNS = Object.freeze({
  origin: '^https?://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*|\\[[0-9a-f:.]+\\])(:[1-9][0-9]{0,4})?$',
  key: '^([0-9a-f]{64}|[A-Za-z0-9_-]{43})$',
  hostport: '^(\\*\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+|[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*|\\[[0-9a-f:.]+\\]):(\\*|[1-9][0-9]{0,4})$',
  portRange: '^[1-9][0-9]{0,4}-[1-9][0-9]{0,4}$',
});

const RE = Object.fromEntries(Object.entries(PATTERNS).map(([k, v]) => [k, new RegExp(v, 'u')]));

const TOP_FIELDS = new Set(['$schema', 'version', 'description', 'allowedOrigins', 'allowedKeys', 'destinations', 'ports', 'udp', 'addresses', 'caps', 'registryProxy']);
const RULE_FIELDS = new Set(['ports', 'udp', 'addresses', 'caps']);
const REGISTRY_FIELDS = new Set(['enabled', 'allow']);
const DEFAULT_PORT_OF = { 'https:': 443, 'http:': 80 };
const POD_ID_LAST = new Set('AEIMQUYcgkosw048');

class PolicyError extends Error {
  constructor(path, message) { super(`${path}: ${message}`); this.path = path; }
}
const fail = (path, message) => { throw new PolicyError(path, message); };
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const typeName = (v) => (v === null ? 'null' : Array.isArray(v) ? 'an array' : typeof v === 'object' ? 'an object' : `a ${typeof v}`);

const COMPILED = new WeakSet();
/** Compiled destination patterns, per policy. */
const PATTERNS_OF = new WeakMap();
const brand = (p, patterns) => { COMPILED.add(p); if (patterns) PATTERNS_OF.set(p, patterns); return p; };

/** Was this made by this module (`parseRelayPolicy`, `parseStreamRules`, `refuseAllPolicy`, `combineStreamRules`), and not written by hand? */
export function isCompiledRelayPolicy(p) {
  return p !== null && typeof p === 'object' && COMPILED.has(p);
}

// ── checks shared by the fields ─────────────────────────────────────

function list(v, path, { maxItems }) {
  if (!Array.isArray(v)) fail(path, `must be an array, not ${typeName(v)}`);
  if (v.length > maxItems) fail(path, `has more than ${maxItems} entries`);
  const seen = new Set();
  for (let i = 0; i < v.length; i++) {
    const key = JSON.stringify(v[i]);
    if (seen.has(key)) fail(`${path}[${i}]`, `${key} is listed twice (entries are unique)`);
    seen.add(key);
  }
  return v;
}

function string(v, path, { maxLength, pattern, what }) {
  if (typeof v !== 'string') fail(path, `must be a string, not ${typeName(v)}`);
  if (v.length > maxLength && [...v].length > maxLength) fail(path, `is longer than ${maxLength} characters`); // code points, as JSON Schema counts
  if (pattern && !pattern.test(v)) fail(path, `${JSON.stringify(v)} is not ${what}`);
  return v;
}

function integer(v, path, { min, max }) {
  if (typeof v !== 'number' || !Number.isInteger(v)) fail(path, `must be a whole number, not ${typeName(v) === 'a number' ? v : typeName(v)}`);
  if (v < min || v > max) fail(path, `must be from ${min} to ${max}`);
  return v;
}

/** An all-digits-and-dots host is four canonical decimal octets; a bracketed one is an IPv6 address. */
function checkLiteralHost(host, path) {
  if (host.startsWith('[')) {
    const ip = parseIp(host.slice(1, -1));
    if (!ip || ip.v !== 6) fail(path, `${host} is not an IPv6 address`);
    return;
  }
  if (/^[0-9.]+$/.test(host)) {
    const octets = host.split('.');
    const canonical = octets.length === 4 && octets.every((o) => /^(0|[1-9][0-9]{0,2})$/.test(o) && Number(o) <= 255);
    if (!canonical) fail(path, `${host} is not four canonical decimal octets (spellings like 127.1 or 010.0.0.1 are refused)`);
  }
}

function hostport(v, path) {
  string(v, path, { maxLength: 262, pattern: RE.hostport, what: 'a hostport pattern (name:port, *.suffix:port with two or more labels after the star, a canonical IPv4 address, or [IPv6]; port a number or *; no bare *)' });
  const i = v.lastIndexOf(':');
  const host = v.slice(0, i);
  const port = v.slice(i + 1);
  checkLiteralHost(host, path);
  if (port !== '*' && Number(port) > 65535) fail(path, `port ${port} is above 65535`);
  return v;
}

// ── the fields ──────────────────────────────────────────────────────

function parseOrigins(v, path) {
  return list(v, path, { maxItems: 256 }).map((o, i) => {
    const p = `${path}[${i}]`;
    string(o, p, { maxLength: 300, pattern: RE.origin, what: 'an origin as a browser sends it (http(s)://host[:port], lower case, no path, no trailing slash, no wildcard)' });
    const m = /^(https?:)\/\/(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(o);
    if (m[3] !== undefined) {
      if (Number(m[3]) > 65535) fail(p, `port ${m[3]} is above 65535`);
      if (Number(m[3]) === DEFAULT_PORT_OF[m[1]]) fail(p, `${o} writes the default port, so it could never equal an Origin header (write ${m[1]}//${m[2]})`);
    }
    if (m[2].startsWith('[')) {
      const ip = parseIp(m[2].slice(1, -1));
      if (!ip || ip.v !== 6) fail(p, `${m[2]} is not an IPv6 address`);
    }
    return o;
  });
}

/** base64url of 32 bytes -> 64 lower-case hex digits. */
function podIdToHex(id) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let bits = 0; let acc = 0; let hex = '';
  for (const ch of id) {
    acc = (acc << 6) | A.indexOf(ch);
    bits += 6;
    while (bits >= 8) { bits -= 8; hex += ((acc >> bits) & 0xff).toString(16).padStart(2, '0'); }
    acc &= (1 << bits) - 1;
  }
  return hex;
}

/** A key in either spelling as 64 hex digits, or null when it is neither. */
export function keyFingerprint(key) {
  if (typeof key !== 'string') return null;
  if (/^[0-9a-f]{64}$/.test(key)) return key;
  if (/^[A-Za-z0-9_-]{43}$/.test(key) && POD_ID_LAST.has(key[42])) return podIdToHex(key);
  return null;
}

function parseKeys(v, path) {
  return list(v, path, { maxItems: 1024 }).map((k, i) => {
    const p = `${path}[${i}]`;
    string(k, p, { maxLength: 64, pattern: RE.key, what: 'a key hash (a wsh fingerprint: 64 lower-case hex digits, or a pod id: 43 base64url characters)' });
    if (k.length === 43 && !POD_ID_LAST.has(k[42])) fail(p, `${k} is not the base64url of 32 bytes (its last character must be one of AEIMQUYcgkosw048)`);
    return k;
  });
}

function parsePorts(v, path) {
  const entries = list(v, path, { maxItems: 256 }).map((e, i) => {
    const p = `${path}[${i}]`;
    if (typeof e === 'number') return [integer(e, p, { min: 1, max: 65535 }), e];
    if (typeof e === 'string' && RE.portRange.test(e)) {
      const [lo, hi] = e.split('-').map(Number);
      if (!(lo < hi) || hi > 65535) fail(p, `${JSON.stringify(e)} must be LOW-HIGH with LOW below HIGH and HIGH at most 65535 (one port is written as a number)`);
      return [lo, hi];
    }
    return fail(p, `must be a port (1-65535) or a range "LOW-HIGH", not ${JSON.stringify(e)}`);
  });
  return entries;
}

/** Listed [lo, hi] entries -> merged ranges with the mail ports taken out, and which mail ports were listed. */
function resolvePorts(entries) {
  const sorted = entries.map(([lo, hi]) => [lo, hi]).sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const r of sorted) {
    const last = merged.at(-1);
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else merged.push(r);
  }
  const listedMailPorts = MAIL_PORTS.filter((m) => merged.some(([lo, hi]) => m >= lo && m <= hi));
  let ranges = merged;
  for (const m of MAIL_PORTS) {
    ranges = ranges.flatMap(([lo, hi]) => {
      if (m < lo || m > hi) return [[lo, hi]];
      const out = [];
      if (lo <= m - 1) out.push([lo, m - 1]);
      if (m + 1 <= hi) out.push([m + 1, hi]);
      return out;
    });
  }
  return { ranges, listedMailPorts };
}

function parseAddresses(v, path) {
  list(v, path, { maxItems: 1 });
  if (v.length < 1) fail(path, 'must name one address class: ["public"]');
  if (v[0] !== 'public') fail(`${path}[0]`, `${JSON.stringify(v[0])} is not an address class this version knows (version 1 has one mode: "public")`);
  return ['public'];
}

function parseCaps(v, path) {
  if (!isPlainObject(v)) fail(path, `must be an object, not ${typeName(v)}`);
  for (const k of Object.keys(v)) if (!Object.hasOwn(DEFAULT_CAPS, k)) fail(`${path}.${k}`, 'is not a cap (unknown fields are refused, not ignored)');
  const caps = { ...DEFAULT_CAPS };
  for (const k of Object.keys(DEFAULT_CAPS)) if (v[k] !== undefined) caps[k] = integer(v[k], `${path}.${k}`, { min: 1, max: CAP_MAXIMUMS[k] });
  return caps;
}

function parseRegistryProxy(v, path) {
  if (!isPlainObject(v)) fail(path, `must be an object, not ${typeName(v)}`);
  for (const k of Object.keys(v)) if (!REGISTRY_FIELDS.has(k)) fail(`${path}.${k}`, 'is not a field (unknown fields are refused, not ignored)');
  if (v.enabled !== undefined && typeof v.enabled !== 'boolean') fail(`${path}.enabled`, `must be true or false, not ${typeName(v.enabled)}`);
  const allow = v.allow === undefined ? [] : list(v.allow, `${path}.allow`, { maxItems: 256 }).map((e, i) => hostport(e, `${path}.allow[${i}]`));
  return { enabled: v.enabled === true, allow };
}

function parseRules(doc, path) {
  const ports = resolvePorts(doc.ports === undefined ? DEFAULT_PORTS.map((p) => [p, p]) : parsePorts(doc.ports, `${path}ports`));
  if (doc.udp !== undefined && typeof doc.udp !== 'boolean') fail(`${path}udp`, `must be true or false, not ${typeName(doc.udp)}`);
  return {
    ports: ports.ranges,
    listedMailPorts: ports.listedMailPorts,
    udp: doc.udp === true,
    addresses: doc.addresses === undefined ? ['public'] : parseAddresses(doc.addresses, `${path}addresses`),
    caps: doc.caps === undefined ? { ...DEFAULT_CAPS } : parseCaps(doc.caps, `${path}caps`),
  };
}

/** A destination pattern as a matcher: { kind: 'name' | 'suffix' | 'ip', host, port: number | '*' }. */
function compilePattern(entry) {
  const i = entry.lastIndexOf(':');
  const host = entry.slice(0, i);
  const port = entry.slice(i + 1) === '*' ? '*' : Number(entry.slice(i + 1));
  if (host.startsWith('*.')) return { kind: 'suffix', host: host.slice(2), port };
  if (host.startsWith('[')) return { kind: 'ip', host: host.slice(1, -1), port };
  if (parseIp(host)) return { kind: 'ip', host, port };
  return { kind: 'name', host, port };
}

const freezeDeep = (o) => {
  for (const v of Object.values(o)) if (v && typeof v === 'object' && !Object.isFrozen(v)) freezeDeep(v);
  return Object.freeze(o);
};

function parseText(input) {
  if (typeof input !== 'string') return input;
  try { return JSON.parse(input); } catch (e) { return fail('$', `not JSON (${e.message}); the file is plain JSON: no comments, no trailing commas`); }
}

/**
 * Validate a relay policy document. `input` is JSON text or a parsed value.
 *
 * @param {unknown} input
 * @returns {{ ok: true, policy: RelayPolicy } | { ok: false, error: string, path: string }}
 */
export function parseRelayPolicy(input) {
  try {
    const doc = parseText(input);
    if (!isPlainObject(doc)) fail('$', `the policy must be a JSON object, not ${typeName(doc)}`);
    for (const k of Object.keys(doc)) if (!TOP_FIELDS.has(k)) fail(`$.${k}`, 'unknown field (unknown fields are refused, not ignored)');
    if (!('version' in doc)) fail('$.version', `is required (this reader knows version ${RELAY_POLICY_VERSION})`);
    if (doc.version !== RELAY_POLICY_VERSION) fail('$.version', `${JSON.stringify(doc.version)} is not a version this reader knows (${RELAY_POLICY_VERSION}); refusing everything`);
    if (doc.$schema !== undefined) string(doc.$schema, '$.$schema', { maxLength: Infinity });
    if (doc.description !== undefined) string(doc.description, '$.description', { maxLength: 1024 });
    const allowedOrigins = doc.allowedOrigins === undefined ? [] : parseOrigins(doc.allowedOrigins, '$.allowedOrigins');
    const allowedKeys = doc.allowedKeys === undefined ? [] : parseKeys(doc.allowedKeys, '$.allowedKeys');
    const destinations = doc.destinations === undefined ? null
      : list(doc.destinations, '$.destinations', { maxItems: 1024 }).map((e, i) => hostport(e, `$.destinations[${i}]`));
    const rules = parseRules(doc, '$.');
    const registryProxy = doc.registryProxy === undefined ? { enabled: false, allow: [] } : parseRegistryProxy(doc.registryProxy, '$.registryProxy');
    const policy = freezeDeep({
      refuseAll: false,
      version: RELAY_POLICY_VERSION,
      description: doc.description,
      allowedOrigins,
      allowedKeys,
      keyFingerprints: [...new Set(allowedKeys.map(keyFingerprint))],
      destinations,
      ...rules,
      registryProxy,
      admitsNobody: allowedOrigins.length === 0 && allowedKeys.length === 0,
    });
    return { ok: true, policy: brand(policy, { destinations: destinations?.map(compilePattern) ?? null, registry: registryProxy.allow.map(compilePattern) }) };
  } catch (e) {
    if (e instanceof PolicyError) return { ok: false, error: e.message, path: e.path };
    throw e;
  }
}

/**
 * Validate an embeddable block, `$defs/streamRules`: `ports`, `udp`, `addresses`, `caps` and nothing else (no `version`, no
 * who-fields, no `destinations`, no `registryProxy`: the enclosing document has those).
 *
 * @param {unknown} input
 * @returns {{ ok: true, rules: StreamRules } | { ok: false, error: string, path: string }}
 */
export function parseStreamRules(input) {
  try {
    const doc = parseText(input);
    if (!isPlainObject(doc)) fail('$', `a stream-rules block must be a JSON object, not ${typeName(doc)}`);
    for (const k of Object.keys(doc)) {
      if (!RULE_FIELDS.has(k)) fail(`$.${k}`, 'is not a stream rule (a block has only ports, udp, addresses and caps; it names nobody and has no version)');
    }
    return { ok: true, rules: brand(freezeDeep({ refuseAll: false, ...parseRules(doc, '$.') })) };
  } catch (e) {
    if (e instanceof PolicyError) return { ok: false, error: e.message, path: e.path };
    throw e;
  }
}

/**
 * The stricter of two sets of stream rules (or policies), field by field: ports in both, UDP only if both, the smaller of each
 * cap. What a provider's ceiling and a grant's block become together.
 *
 * @param {StreamRules} a
 * @param {StreamRules} b
 * @returns {StreamRules}
 */
export function combineStreamRules(a, b) {
  for (const r of [a, b]) if (!isCompiledRelayPolicy(r)) throw new TypeError('combineStreamRules: both arguments must come from parseStreamRules or parseRelayPolicy');
  if (a.refuseAll || b.refuseAll) return refuseAllPolicy(a.refuseAll ? a.reason : b.reason);
  const ports = [];
  for (const [alo, ahi] of a.ports) {
    for (const [blo, bhi] of b.ports) {
      const lo = Math.max(alo, blo); const hi = Math.min(ahi, bhi);
      if (lo <= hi) ports.push([lo, hi]);
    }
  }
  ports.sort((x, y) => x[0] - y[0]);
  const caps = Object.fromEntries(Object.keys(DEFAULT_CAPS).map((k) => [k, Math.min(a.caps[k], b.caps[k])]));
  return brand(freezeDeep({
    refuseAll: false,
    ports,
    listedMailPorts: MAIL_PORTS.filter((m) => a.listedMailPorts.includes(m) || b.listedMailPorts.includes(m)),
    udp: a.udp && b.udp,
    addresses: ['public'],
    caps,
  }));
}

/**
 * The policy of a relay whose document was missing or invalid: every client and every stream is refused. `reason` says why.
 * @param {string} reason
 * @returns {RelayPolicy}
 */
export function refuseAllPolicy(reason) {
  return brand(freezeDeep({
    refuseAll: true,
    reason: String(reason),
    version: RELAY_POLICY_VERSION,
    description: undefined,
    allowedOrigins: [],
    allowedKeys: [],
    keyFingerprints: [],
    destinations: [],
    ports: [],
    listedMailPorts: [],
    udp: false,
    addresses: ['public'],
    caps: { ...DEFAULT_CAPS },
    registryProxy: { enabled: false, allow: [] },
    admitsNobody: true,
  }), { destinations: [], registry: [] });
}

// ── the questions a relay asks ──────────────────────────────────────

/** Is `port` allowed: in `ports`, never a mail port (and never under a refuse-all policy)? */
export function portAllowed(policy, port) {
  if (!policy || policy.refuseAll || !Number.isInteger(port)) return false;
  if (MAIL_PORTS.includes(port)) return false;
  return policy.ports.some(([lo, hi]) => port >= lo && port <= hi);
}

/** Is this `Origin` header listed, byte for byte? A missing or `null` origin never is. */
export function originAllowed(policy, origin) {
  if (!policy || policy.refuseAll || typeof origin !== 'string') return false;
  return policy.allowedOrigins.includes(origin);
}

/** Is this key (a wsh fingerprint or a pod id: either spelling) listed? */
export function keyAllowed(policy, key) {
  if (!policy || policy.refuseAll) return false;
  const fp = keyFingerprint(key);
  return fp !== null && policy.keyFingerprints.includes(fp);
}

function hostMatches(p, host) {
  if (p.kind === 'ip') return parseIp(host) !== null && sameAddress(p.host, host);
  if (parseIp(host)) return false; // a name pattern never matches an address, and no rule resolves anything
  if (p.kind === 'name') return host === p.host;
  return host.length > p.host.length + 1 && host.endsWith(`.${p.host}`);
}

function normalizeName(host) {
  if (typeof host !== 'string') return null;
  let h = host.trim();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (parseIp(h)) return h;
  h = h.toLowerCase();
  return h.endsWith('.') ? h.slice(0, -1) : h;
}

/**
 * May a stream name `host:port` as far as `destinations` goes? True when the policy has no `destinations` (then only the port and
 * address rules decide). A name pattern matches the name, never an address it resolves to, and the reverse. This answers for
 * `destinations` only: the caller still asks `portAllowed` and checks the address it dials.
 */
export function destinationAllowed(policy, host, port) {
  if (!policy || policy.refuseAll) return false;
  const compiled = PATTERNS_OF.get(policy);
  if (!compiled) throw new TypeError('destinationAllowed: the policy must come from parseRelayPolicy or refuseAllPolicy');
  if (compiled.destinations === null) return true;
  const h = normalizeName(host);
  if (!h) return false;
  return compiled.destinations.some((p) => (p.port === '*' || p.port === port) && hostMatches(p, h));
}

/** May the registry proxy fetch from `host:port` (enabled, and listed)? */
export function registryAllowed(policy, host, port) {
  if (!policy || policy.refuseAll || !policy.registryProxy.enabled) return false;
  const h = normalizeName(host);
  if (!h) return false;
  return PATTERNS_OF.get(policy).registry.some((p) => (p.port === '*' || p.port === port) && hostMatches(p, h));
}

/** Ports as text: `80, 443, 8000-8100`. */
export function formatPorts(ranges) {
  return ranges.map(([lo, hi]) => (lo === hi ? String(lo) : `${lo}-${hi}`)).join(', ');
}

/**
 * Exactly what a policy allows, one line per thing, as a relay prints it on start.
 * @param {RelayPolicy} policy
 * @param {{ url?: string, source?: string }} [where]
 * @returns {string[]}
 */
export function describeRelayPolicy(policy, { url, source } = {}) {
  const lines = [];
  if (url) lines.push(`listening on ${url} (loopback only)`);
  lines.push(`policy file: ${source ?? '(given in code)'}`);
  if (policy.refuseAll) {
    lines.push(`REFUSING EVERYTHING: ${policy.reason}`);
    return lines;
  }
  const c = policy.caps;
  if (policy.admitsNobody) lines.push('ADMITS NOBODY: no origin and no key is listed, so every client is refused');
  lines.push(`origins: ${policy.allowedOrigins.length ? policy.allowedOrigins.join(', ') : '(none)'}`);
  if (policy.allowedKeys.length) lines.push(`keys: ${policy.allowedKeys.join(', ')}`);
  lines.push(`destinations: ${policy.destinations === null ? 'any host the address and port rules admit' : policy.destinations.join(', ') || '(none)'}`);
  lines.push('addresses: public only, judged on the address actually dialled (private, loopback, link-local, metadata and the like are refused)');
  lines.push(`ports: ${policy.ports.length ? formatPorts(policy.ports) : '(none)'}; mail ports ${MAIL_PORTS.join(', ')} always refused${policy.listedMailPorts.length ? ` (listed but refused: ${policy.listedMailPorts.join(', ')})` : ''}`);
  lines.push(`udp: ${policy.udp ? 'ON' : 'off (TCP only)'}`);
  lines.push(`caps: ${c.perClient} streams per client, ${c.total} streams in total, ${c.streamsPerConnection} streams per connection, ${c.bytesPerConnection} bytes per connection, ${c.perHost} streams per destination host, idle cut after ${c.idleTimeout} s`);
  if (policy.registryProxy.enabled) lines.push(`registry proxy: ON for ${policy.registryProxy.allow.join(', ') || '(no host: it serves nothing)'}; the relay sees those requests and responses`);
  return lines;
}

// ── files ───────────────────────────────────────────────────────────

const FS = 'node:fs/promises'; // by name, so a bundler of the validator does not follow it

/**
 * Read a policy file once. A file that is missing, unreadable, not JSON or not a valid policy gives a policy that refuses
 * everything, with the reason; it never throws for those.
 *
 * @param {string | undefined} file
 * @returns {Promise<{ ok: true, source: string, policy: RelayPolicy } | { ok: false, source: string | null, error: string, policy: RelayPolicy }>}
 */
export async function loadRelayPolicy(file) {
  if (typeof file !== 'string' || file === '') {
    const error = 'no policy file was given';
    return { ok: false, source: null, error, policy: refuseAllPolicy(error) };
  }
  let text;
  try {
    text = await (await import(FS)).readFile(file, 'utf8');
  } catch (e) {
    const error = e?.code === 'ENOENT' ? `${file}: no such file` : `${file}: cannot be read (${e?.code ?? e?.message ?? e})`;
    return { ok: false, source: file, error, policy: refuseAllPolicy(error) };
  }
  if (text.trim() === '') {
    const error = `${file}: the file is empty`;
    return { ok: false, source: file, error, policy: refuseAllPolicy(error) };
  }
  const r = parseRelayPolicy(text);
  if (!r.ok) {
    const error = `${file}: ${r.error}`;
    return { ok: false, source: file, error, policy: refuseAllPolicy(error) };
  }
  return { ok: true, source: file, policy: r.policy };
}

/**
 * A policy file that can be read again. `policy` is always something a relay can apply: the last valid document, or a
 * refuse-all policy. A `reload()` whose file is now missing or invalid does NOT keep the old policy: it switches to refusing
 * everything (spec/relay-policy.md, "The one rule"), and the relay ends what is open.
 *
 * @param {string | undefined} file
 */
export async function openRelayPolicy(file) {
  let current = await loadRelayPolicy(file);
  return {
    source: typeof file === 'string' && file !== '' ? file : null,
    get ok() { return current.ok; },
    get policy() { return current.policy; },
    get error() { return current.ok ? undefined : current.error; },
    /** Read the file again. Resolves with `{ ok, changed, policy, error? }`; never rejects for a bad file. */
    async reload() {
      const before = current.policy;
      current = await loadRelayPolicy(file);
      return { ok: current.ok, changed: current.policy !== before, policy: current.policy, ...(current.ok ? {} : { error: current.error }) };
    },
  };
}

/**
 * @typedef {object} RelayPolicy
 * @property {boolean} refuseAll
 * @property {string} [reason]
 * @property {1} version
 * @property {string | undefined} description
 * @property {readonly string[]} allowedOrigins
 * @property {readonly string[]} allowedKeys
 * @property {readonly string[]} keyFingerprints  every listed key as 64 hex digits
 * @property {readonly string[] | null} destinations  null: any host the address and port rules admit
 * @property {ReadonlyArray<readonly [number, number]>} ports  merged ranges, mail ports taken out
 * @property {readonly number[]} listedMailPorts
 * @property {boolean} udp
 * @property {readonly ['public']} addresses
 * @property {Readonly<typeof DEFAULT_CAPS>} caps
 * @property {{ readonly enabled: boolean, readonly allow: readonly string[] }} registryProxy
 * @property {boolean} admitsNobody
 */
/**
 * @typedef {object} StreamRules
 * @property {boolean} refuseAll
 * @property {ReadonlyArray<readonly [number, number]>} ports
 * @property {readonly number[]} listedMailPorts
 * @property {boolean} udp
 * @property {readonly ['public']} addresses
 * @property {Readonly<typeof DEFAULT_CAPS>} caps
 */
