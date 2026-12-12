/**
 * The policy of the Wisp relay (wsh #362), read from a JSON document whose field names are those of the shared relay
 * policy format still being designed in wsh #364: `allowedOrigins`, `ports`, `udp`, `addresses`, `caps`. This is the
 * documented subset the relay understands until that format lands (spec/wisp-relay.md).
 *
 * The rule that matters most: a document that is missing or invalid REFUSES EVERYTHING. `parseRelayPolicy` never
 * returns a partly understood policy and never fills a hole with "allow"; it returns `{ ok: false, error }`, and the
 * relay given that result (`refuseAllPolicy(error)`) refuses every connection.
 *
 * Pure JavaScript with no import of its own, so it can be read (and its defaults shown) anywhere.
 */

/** Mail submission and relay ports: refused whatever `ports` lists, so the relay can never be used to send mail. */
export const MAIL_PORTS = Object.freeze([25, 465, 587]);

/** `ports` when the document does not say. */
export const DEFAULT_PORTS = Object.freeze([80, 443]);

/**
 * `caps` when the document does not say, field by field.
 *   perClient             WebSocket (Wisp) connections open at once from one client (one page origin)
 *   total                 streams open at once over the whole relay
 *   streamsPerConnection  streams open at once on one Wisp connection
 *   bytesPerConnection    bytes carried over one Wisp connection in its life, both directions; past it the connection is cut
 *   perHost               streams open at once to one destination host (the address actually dialled), over the whole relay
 *   idleTimeout           milliseconds: a stream that carried no byte either way, or a connection with no stream and no message, for this long is cut
 */
export const DEFAULT_CAPS = Object.freeze({
  perClient: 4,
  total: 64,
  streamsPerConnection: 32,
  bytesPerConnection: 1024 * 1024 * 1024,
  perHost: 16,
  idleTimeout: 300_000,
});

/** The one `addresses` mode there is: public addresses only, by the host classes of `@johnhenry/wsh/address-guard`. */
export const ADDRESS_MODES = Object.freeze(['public']);

/** The policy format version this relay reads. */
export const RELAY_POLICY_VERSION = 1;

const KNOWN_FIELDS = new Set(['$schema', 'version', 'allowedOrigins', 'allowedPeers', 'allowedKeys', 'ports', 'udp', 'addresses', 'caps', 'registryProxy']);
const CAP_FIELDS = Object.keys(DEFAULT_CAPS);

class PolicyError extends Error {}
const COMPILED = new WeakSet();
const brand = (p) => { COMPILED.add(p); return p; };

/** Was this policy made by `parseRelayPolicy` or `refuseAllPolicy` (and not written by hand)? */
export function isCompiledRelayPolicy(p) {
  return p !== null && typeof p === 'object' && COMPILED.has(p);
}
const fail = (message) => { throw new PolicyError(message); };
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** An origin as a browser sends it in `Origin`: `scheme://host[:port]`, nothing else. */
function normalizeOrigin(o, i) {
  if (typeof o !== 'string' || o === '') fail(`allowedOrigins[${i}] must be a non-empty string`);
  if (o === 'null') fail('allowedOrigins: "null" is the origin of every sandboxed or file page, so it cannot name one; it is refused');
  if (o.includes('*')) fail(`allowedOrigins[${i}]: ${JSON.stringify(o)}: origins are exact, there are no wildcards`);
  let u;
  try { u = new URL(o); } catch { fail(`allowedOrigins[${i}]: ${JSON.stringify(o)} is not an origin (scheme://host[:port])`); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') fail(`allowedOrigins[${i}]: ${JSON.stringify(o)}: only http and https origins can open a WebSocket from a page`);
  if (u.origin !== o) fail(`allowedOrigins[${i}]: ${JSON.stringify(o)} must be written exactly as a browser sends it: ${JSON.stringify(u.origin)} (no path, no trailing slash, lower case, default port left out)`);
  return o;
}

function positiveInteger(v, what) {
  if (!Number.isSafeInteger(v) || v < 1) fail(`${what} must be a whole number of at least 1`);
  return v;
}

function emptyOrAbsent(doc, field) {
  const v = doc[field];
  if (v === undefined) return;
  if (Array.isArray(v) && v.length === 0) return;
  fail(`${field}: this relay is reached by web pages over a loopback WebSocket, so it admits by origin only; a non-empty ${field} cannot be honoured and is refused`);
}

/**
 * Validate a policy document (a parsed JSON value, or its JSON text) and return the compiled policy, or why it is refused.
 * Unknown fields are refused, as are the #364 fields this relay cannot honour when they ask for something (`allowedPeers`,
 * `allowedKeys`, `registryProxy.enabled`). Nothing here ever turns a mistake into "allow".
 *
 * @param {unknown} input
 * @returns {{ ok: true, policy: CompiledRelayPolicy } | { ok: false, error: string }}
 */
export function parseRelayPolicy(input) {
  try {
    let doc = input;
    if (typeof doc === 'string') {
      try { doc = JSON.parse(doc); } catch (e) { fail(`not JSON: ${e.message}`); }
    }
    if (!isPlainObject(doc)) fail('the policy must be a JSON object');
    for (const k of Object.keys(doc)) if (!KNOWN_FIELDS.has(k)) fail(`unknown field ${JSON.stringify(k)} (unknown fields are refused, not ignored)`);
    if (doc.$schema !== undefined && typeof doc.$schema !== 'string') fail('$schema must be a string');
    if (doc.version !== undefined && doc.version !== RELAY_POLICY_VERSION) fail(`version must be ${RELAY_POLICY_VERSION} (this relay reads version ${RELAY_POLICY_VERSION})`);

    if (doc.allowedOrigins === undefined) fail('allowedOrigins is required: nothing is allowed by default, so a policy with no origin would refuse everything');
    if (!Array.isArray(doc.allowedOrigins)) fail('allowedOrigins must be an array of origins');
    const allowedOrigins = [...new Set(doc.allowedOrigins.map(normalizeOrigin))];

    emptyOrAbsent(doc, 'allowedPeers');
    emptyOrAbsent(doc, 'allowedKeys');
    if (doc.registryProxy !== undefined) {
      if (!isPlainObject(doc.registryProxy)) fail('registryProxy must be an object');
      if (doc.registryProxy.enabled === true) fail('registryProxy.enabled: this relay has no registry proxy; it is refused rather than ignored');
    }

    let ports = [...DEFAULT_PORTS];
    if (doc.ports !== undefined) {
      if (!Array.isArray(doc.ports)) fail('ports must be an array of port numbers');
      ports = doc.ports.map((p, i) => {
        if (!Number.isInteger(p) || p < 1 || p > 65535) fail(`ports[${i}] must be an integer from 1 to 65535`);
        return p;
      });
      ports = [...new Set(ports)].sort((a, b) => a - b);
    }
    const listedMailPorts = ports.filter((p) => MAIL_PORTS.includes(p));

    if (doc.udp !== undefined && typeof doc.udp !== 'boolean') fail('udp must be true or false');
    const udp = doc.udp === true;

    const addresses = doc.addresses ?? 'public';
    if (!ADDRESS_MODES.includes(addresses)) fail(`addresses must be ${ADDRESS_MODES.map((m) => JSON.stringify(m)).join(' or ')} (public addresses only is the one mode)`);

    const caps = { ...DEFAULT_CAPS };
    if (doc.caps !== undefined) {
      if (!isPlainObject(doc.caps)) fail('caps must be an object');
      for (const k of Object.keys(doc.caps)) if (!CAP_FIELDS.includes(k)) fail(`caps: unknown field ${JSON.stringify(k)}`);
      for (const k of CAP_FIELDS) if (doc.caps[k] !== undefined) caps[k] = positiveInteger(doc.caps[k], `caps.${k}`);
    }

    return {
      ok: true,
      policy: brand(Object.freeze({
        refuseAll: false,
        allowedOrigins: Object.freeze(allowedOrigins),
        ports: Object.freeze(ports),
        listedMailPorts: Object.freeze(listedMailPorts),
        udp,
        addresses,
        caps: Object.freeze(caps),
      })),
    };
  } catch (e) {
    if (e instanceof PolicyError) return { ok: false, error: e.message };
    throw e;
  }
}

/**
 * The policy of a relay whose document was missing or invalid: every connection is refused. `reason` says why, and is
 * what the relay prints and what `describe()` shows.
 * @param {string} reason
 * @returns {CompiledRelayPolicy}
 */
export function refuseAllPolicy(reason) {
  return brand(Object.freeze({
    refuseAll: true,
    reason: String(reason),
    allowedOrigins: Object.freeze([]),
    ports: Object.freeze([]),
    listedMailPorts: Object.freeze([]),
    udp: false,
    addresses: 'public',
    caps: DEFAULT_CAPS,
  }));
}

/** Is `port` allowed: listed, and never a mail port? */
export function portAllowed(policy, port) {
  return !policy.refuseAll && !MAIL_PORTS.includes(port) && policy.ports.includes(port);
}

/**
 * Exactly what the relay allows, one line per thing, as it prints on start.
 * @param {CompiledRelayPolicy} policy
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
  const effective = policy.ports.filter((p) => !MAIL_PORTS.includes(p));
  lines.push(`origins: ${policy.allowedOrigins.length ? policy.allowedOrigins.join(', ') : '(none: every connection is refused)'}`);
  lines.push('addresses: public only, judged on the address actually dialled (private, loopback, link-local, metadata and the like are refused)');
  lines.push(`ports: ${effective.length ? effective.join(', ') : '(none)'}; mail ports ${MAIL_PORTS.join(', ')} always refused${policy.listedMailPorts.length ? ` (listed but refused: ${policy.listedMailPorts.join(', ')})` : ''}`);
  lines.push(`udp: ${policy.udp ? 'ON' : 'off (TCP only)'}`);
  lines.push(`caps: ${c.perClient} connections per client, ${c.total} streams in total, ${c.streamsPerConnection} streams per connection, ${c.bytesPerConnection} bytes per connection, ${c.perHost} streams per destination host, idle cut after ${c.idleTimeout} ms`);
  return lines;
}

/**
 * @typedef {object} CompiledRelayPolicy
 * @property {boolean} refuseAll
 * @property {string} [reason]
 * @property {readonly string[]} allowedOrigins
 * @property {readonly number[]} ports
 * @property {readonly number[]} listedMailPorts
 * @property {boolean} udp
 * @property {'public'} addresses
 * @property {Readonly<typeof DEFAULT_CAPS>} caps
 */
