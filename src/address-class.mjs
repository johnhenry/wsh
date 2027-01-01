/**
 * The destination-address classifier of the gateway: what kind of address is this IP, and may a host dial it on a
 * client's behalf without an explicit rule? "Public" means globally routable unicast. Everything else has a class of
 * its own (`private`, `loopback`, `link-local`, `metadata`, ...) so a caller can say WHY an address was refused.
 *
 * An IPv6 address that merely wraps an IPv4 one is classified as the IPv4 address it wraps, because that is where a
 * translator or tunnel would send the packet: an IPv4-mapped address (`::ffff:127.0.0.1`), a NAT64 address
 * (`64:ff9b::7f00:1`) and a 6to4 address (`2002:7f00:1::`). A Teredo address (`2001::/32`) hides its server and client
 * addresses behind an obfuscation and is only ever reached through a relay the dialling host does not run, so it is
 * refused whatever it wraps (`teredo`). The deprecated IPv4-compatible form (`::127.0.0.1`) is `reserved`, and so is the
 * local-use NAT64 prefix (`64:ff9b:1::/48`).
 *
 * Pure JavaScript with no `node:*` import, so a bundler can take this file alone (it is part of the browser-safe memory
 * host's import graph). It parses text strictly: it is given the addresses a resolver RETURNED, never a name or a number
 * a client wrote, so the odd spellings `getaddrinfo` accepts (`2130706433`, `0x7f.1`) never reach it as an address.
 */

/** @returns {Uint8Array | null} 4 bytes */
function parseV4(text) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const part = m[i + 1];
    if (part.length > 1 && part[0] === '0') return null; // no leading zeros: "010" is octal to some parsers
    const n = Number(part);
    if (n > 255) return null;
    out[i] = n;
  }
  return out;
}

/** @returns {Uint8Array | null} 16 bytes */
function parseV6(text) {
  if (text.includes('%')) return null; // a zone id is local to the host's interfaces: never public
  let s = text;
  let tail = null;
  const lastColon = s.lastIndexOf(':');
  if (lastColon !== -1 && s.includes('.', lastColon)) {
    const v4 = parseV4(s.slice(lastColon + 1));
    if (!v4) return null;
    tail = v4;
    s = `${s.slice(0, lastColon + 1)}0:0`; // two groups stand in for the dotted tail
  }
  const dbl = s.split('::');
  if (dbl.length > 2) return null;
  const groups = (part) => (part === '' ? [] : part.split(':'));
  const head = groups(dbl[0]);
  const rest = dbl.length === 2 ? groups(dbl[1]) : [];
  const all = [...head, ...rest];
  if (all.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  let words;
  if (dbl.length === 2) {
    const fill = 8 - head.length - rest.length;
    if (fill < 1) return null;
    words = [...head, ...Array(fill).fill('0'), ...rest];
  } else {
    if (head.length !== 8) return null;
    words = head;
  }
  const out = new Uint8Array(16);
  words.forEach((w, i) => { const n = parseInt(w, 16); out[2 * i] = n >> 8; out[2 * i + 1] = n & 255; });
  if (tail) out.set(tail, 12);
  return out;
}

/**
 * @param {string} text
 * @returns {{ v: 4 | 6, bytes: Uint8Array } | null}
 */
export function parseIp(text) {
  if (typeof text !== 'string') return null;
  const t = text.trim();
  const v4 = parseV4(t);
  if (v4) return { v: 4, bytes: v4 };
  const v6 = parseV6(t);
  return v6 ? { v: 6, bytes: v6 } : null;
}

/**
 * Every class `classifyAddress` can return. `public` is the only one a host dials without a rule.
 * @type {readonly string[]}
 */
export const ADDRESS_CLASSES = Object.freeze([
  'public', 'invalid', 'unspecified', 'loopback', 'private', 'unique-local', 'link-local', 'metadata', 'carrier-nat',
  'documentation', 'benchmarking', 'multicast', 'teredo', 'reserved',
]);

/** [address, prefix bits, class], first match wins: the single addresses of cloud metadata services come before their blocks. */
const V4_RULES = [
  ['169.254.169.254', 32, 'metadata'], // AWS, GCP, Azure, DigitalOcean, OpenStack instance metadata
  ['169.254.170.2', 32, 'metadata'], // AWS ECS task metadata
  ['100.100.100.200', 32, 'metadata'], // Alibaba Cloud
  ['192.0.0.192', 32, 'metadata'], // Oracle Cloud
  ['168.63.129.16', 32, 'metadata'], // Azure's platform endpoint (a routable address that only exists inside the platform)
  ['0.0.0.0', 8, 'unspecified'], ['10.0.0.0', 8, 'private'], ['100.64.0.0', 10, 'carrier-nat'], ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'private'], ['192.0.0.0', 24, 'reserved'], ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, 'reserved'], ['192.168.0.0', 16, 'private'], ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'], ['203.0.113.0', 24, 'documentation'], ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved'],
].map(([a, bits, cls]) => ({ bytes: parseV4(a), bits, cls }));

/** Do the first `bits` bits of `a` and `b` agree? */
function samePrefix(a, b, bits) {
  const whole = bits >> 3;
  for (let i = 0; i < whole; i++) if (a[i] !== b[i]) return false;
  const rem = bits & 7;
  if (!rem) return true;
  const mask = (0xff << (8 - rem)) & 0xff;
  return (a[whole] & mask) === (b[whole] & mask);
}

function v4Class(b) {
  for (const r of V4_RULES) if (samePrefix(b, r.bytes, r.bits)) return r.cls;
  return 'public';
}

const zero = (b, from, to) => { for (let i = from; i < to; i++) if (b[i] !== 0) return false; return true; };

/** The IPv4 address an IPv6 one wraps (mapped, NAT64, 6to4), or null if it wraps none. */
function embeddedV4(b) {
  if (zero(b, 0, 10) && b[10] === 0xff && b[11] === 0xff) return b.subarray(12, 16); // ::ffff:a.b.c.d
  if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zero(b, 4, 12)) return b.subarray(12, 16); // 64:ff9b::/96
  if (b[0] === 0x20 && b[1] === 0x02) return b.subarray(2, 6); // 2002::/16 (6to4)
  return null;
}

/** The length of the prefix that makes an IPv6 address a translated IPv4 one: NAT64 (`64:ff9b::/96`), local-use NAT64 (`64:ff9b:1::/48`), 6to4 (`2002::/16`); else 0. */
function translationBits(b) {
  if (b[0] === 0x20 && b[1] === 0x02) return 16;
  if (b[0] !== 0 || b[1] !== 0x64 || b[2] !== 0xff || b[3] !== 0x9b) return 0;
  if (zero(b, 4, 12)) return 96;
  return b[4] === 0 && b[5] === 1 ? 48 : 0;
}

function v6Class(b) {
  const inner = embeddedV4(b);
  if (inner) return v4Class(inner);
  if (zero(b, 0, 12)) { // ::/96: unspecified, loopback, the deprecated IPv4-compatible form
    if (zero(b, 12, 16)) return 'unspecified';
    return zero(b, 12, 15) && b[15] === 1 ? 'loopback' : 'reserved';
  }
  if (b[0] === 0xfd && b[1] === 0x00 && b[2] === 0x0e && b[3] === 0xc2 && zero(b, 4, 14) && b[14] === 0x02 && b[15] === 0x54) return 'metadata'; // fd00:ec2::254, AWS over IPv6
  if ((b[0] & 0xfe) === 0xfc) return 'unique-local'; // fc00::/7
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return 'link-local'; // fe80::/10
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return 'private'; // fec0::/10, the deprecated site-local block
  if (b[0] === 0xff) return 'multicast';
  if ((b[0] & 0xe0) !== 0x20) return 'reserved'; // only 2000::/3 is global unicast
  if (b[0] === 0x20 && b[1] === 0x01) {
    if (b[2] === 0 && b[3] === 0) return 'teredo'; // 2001::/32
    if (b[2] === 0 && b[3] === 2 && b[4] === 0 && b[5] === 0) return 'benchmarking'; // 2001:2::/48
    if (b[2] <= 0x01) return 'reserved'; // 2001::/23: IETF protocol assignments, ORCHID, ...
    if (b[2] === 0x0d && b[3] === 0xb8) return 'documentation'; // 2001:db8::/32
  }
  if (b[0] === 0x3f && b[1] === 0xff && (b[2] & 0xf0) === 0) return 'documentation'; // 3fff::/20
  return 'public';
}

/**
 * What kind of address is `text` (as a resolver returns it)? One of `ADDRESS_CLASSES`: `public`, or the reason it is
 * not (`loopback`, `private`, `link-local`, `metadata`, ...). Anything that is not an IP address is `invalid`.
 * @param {unknown} text
 * @returns {string}
 */
export function classifyAddress(text) {
  const ip = parseIp(text);
  if (!ip) return 'invalid';
  return ip.v === 4 ? v4Class(ip.bytes) : v6Class(ip.bytes);
}

/** Is this address (text, as a resolver returns it) globally routable unicast, wrapped forms included? */
export function isPublicAddress(text) {
  return classifyAddress(text) === 'public';
}

const isMapped = (b) => zero(b, 0, 10) && b[10] === 0xff && b[11] === 0xff;

/**
 * What is wrong with a block that `parseCidr` does not read, when it can be said: an address written as IPv4-mapped with a prefix
 * below /96 is the IPv6 block around that notation, which holds no IPv4 address, and not the IPv4 block it looks like. Null for any other text.
 * @param {unknown} text a block, or what `parseCidr` gives
 * @returns {string | null}
 */
export function cidrMistake(text) {
  let ip = null; let bits = null;
  if (typeof text === 'string') {
    const m = /^([^/]+)\/(\d{1,3})$/.exec(text.trim());
    if (m) { ip = parseIp(m[1]); bits = Number(m[2]); }
  } else if (text?.bytes instanceof Uint8Array) { ip = text; bits = text.bits; }
  if (ip?.v !== 6 || bits >= 96 || !isMapped(ip.bytes)) return null;
  const v4 = [...ip.bytes.subarray(12, 16)].join('.');
  return `an IPv4-mapped address with a prefix below /96 names no IPv4 address${bits <= 32 ? ` (write "${v4}/${bits}" or "::ffff:${v4}/${bits + 96}")` : ''}`;
}

/**
 * A CIDR block or a single address: `10.0.0.0/8`, `127.0.0.1`, `::1`, `fd00::/8`. Null for anything else, and for an IPv4-mapped
 * address with a prefix below /96 (see `cidrMistake`).
 * @returns {{ v: 4 | 6, bytes: Uint8Array, bits: number } | null}
 */
export function parseCidr(text) {
  if (typeof text !== 'string') return null;
  const [addr, len, ...extra] = text.trim().split('/');
  if (extra.length) return null;
  const ip = parseIp(addr);
  if (!ip) return null;
  const max = ip.v === 4 ? 32 : 128;
  let bits = max;
  if (len !== undefined) {
    if (!/^\d{1,3}$/.test(len)) return null;
    bits = Number(len);
    if (bits > max) return null;
    if (ip.v === 6 && bits < 96 && isMapped(ip.bytes)) return null;
  }
  return { v: ip.v, bytes: ip.bytes, bits };
}

/** An IPv4-mapped IPv6 address is compared as the IPv4 address it wraps. */
function normalized(ip) {
  if (ip.v === 6 && isMapped(ip.bytes)) return { v: 4, bytes: ip.bytes.subarray(12, 16) };
  return ip;
}

/** Is the parsed address inside the parsed CIDR block? A mapped IPv6 address is tested as the IPv4 one it wraps. */
function ipInCidr(ip, cidr) {
  const a = normalized(ip);
  const c = normalized({ v: cidr.v, bytes: cidr.bytes });
  const bits = cidr.v === 6 && c.v === 4 ? cidr.bits - 96 : cidr.bits;
  if (a.v !== c.v || bits < 0) return false;
  return samePrefix(a.bytes, c.bytes, bits);
}

/**
 * Does an `allow` entry open the address? Whatever is in the block, with one exception: a NAT64 or 6to4 address that carries an IPv4
 * address which is not public, and any local-use NAT64 one, is opened only by a block inside that translation prefix. A wider one (`::/0`, `2000::/3`) names
 * IPv6 addresses; it says nothing of the IPv4 network behind a translator.
 */
function opens(ip, cidr) {
  if (!ipInCidr(ip, cidr)) return false;
  const a = normalized(ip);
  return a.v === 4 || cidr.bits >= translationBits(a.bytes) || v6Class(a.bytes) === 'public';
}

/** Is `text` inside the CIDR block (see `parseCidr`)? A mapped IPv6 address is tested as the IPv4 one it wraps. */
export function addressInCidr(text, cidr) {
  const ip = parseIp(text);
  if (!ip || !cidr) return false;
  return ipInCidr(ip, cidr);
}

/** Does an `allow` entry for this block open the address `text` (see `opens`)? */
export function cidrOpens(text, cidr) {
  const ip = parseIp(text);
  return ip !== null && opens(ip, cidr);
}

/** Do two address strings name the same address (a mapped IPv6 address equals the IPv4 one it wraps)? */
export function sameAddress(a, b) {
  const x = parseIp(a); const y = parseIp(b);
  if (!x || !y) return false;
  const nx = normalized(x); const ny = normalized(y);
  return nx.v === ny.v && samePrefix(nx.bytes, ny.bytes, nx.v === 4 ? 32 : 128);
}

/** RFC 5952: lower-case hex without leading zeros, the longest run of two or more zero groups (the first, when two tie) as `::`. */
function v6Text(b) {
  const words = Array.from({ length: 8 }, (_, i) => (b[2 * i] << 8) | b[2 * i + 1]);
  let at = -1;
  let len = 1;
  for (let i = 0; i < 8; i++) {
    let n = 0;
    while (i + n < 8 && words[i + n] === 0) n++;
    if (n > len) { at = i; len = n; }
    i += n;
  }
  const hex = (w) => w.map((x) => x.toString(16)).join(':');
  return at === -1 ? hex(words) : `${hex(words.slice(0, at))}::${hex(words.slice(at + len))}`;
}

const ipText = (ip) => (ip.v === 4 ? [...ip.bytes].join('.') : v6Text(ip.bytes));

/**
 * The one text of an address, for a key or a count: every spelling of an IPv6 address (compressed or not, either case, a dotted
 * tail, brackets) gives the same one, an IPv4-mapped address gives the IPv4 address it wraps, and a zone id is left out. Null
 * when `text` is not an address.
 * @param {unknown} text
 * @returns {string | null}
 */
export function canonicalAddress(text) {
  if (typeof text !== 'string') return null;
  const t = text.trim();
  const bare = t.startsWith('[') && t.endsWith(']') ? t.slice(1, -1) : t;
  const zone = bare.indexOf('%');
  const ip = parseIp(zone === -1 ? bare : bare.slice(0, zone));
  if (!ip || (ip.v === 4 && bare !== t) || (ip.v === 4 && zone !== -1)) return null;
  return ipText(normalized(ip));
}

/**
 * What a cap on streams to one destination counts an address by: its one text, and for a NAT64 or 6to4 address the IPv4 address
 * it carries, because that is where the packets go (as `classifyAddress` judges it). Null when `text` is not an address.
 * @param {unknown} text
 * @returns {string | null}
 */
export function destinationKey(text) {
  const canonical = canonicalAddress(text);
  if (canonical === null) return null;
  const ip = parseIp(canonical);
  const inner = ip.v === 6 ? embeddedV4(ip.bytes) : null;
  return inner ? ipText({ v: 4, bytes: inner }) : canonical;
}

/**
 * What a cap or a throttle counts a peer by, from the address its host reports: the one text of an address, and anything else
 * (a name, an embedder's own label) trimmed, in lower case and without one trailing dot. `''` when there is none.
 * @param {unknown} address
 * @returns {string}
 */
export function peerAddressKey(address) {
  const text = String(address ?? '').trim();
  return canonicalAddress(text) ?? text.toLowerCase().replace(/\.$/, '');
}

/**
 * What the throttle of failed logins counts a peer by: `peerAddressKey`, but the /64 of an IPv6 address, because one machine can use
 * every address in it. A NAT64 or 6to4 address counts as the IPv4 address it carries: all clients behind a translator share its /64.
 * `::1` is itself.
 * @param {unknown} address
 * @returns {string}
 */
export function loginPeerKey(address) {
  const key = destinationKey(String(address ?? '').trim());
  if (key === null) return peerAddressKey(address);
  const { v, bytes } = parseIp(key);
  if (v === 4 || key === '::1') return key;
  return `${v6Text(Uint8Array.from(bytes, (b, i) => (i < 8 ? b : 0)))}/64`;
}

// ── The policy ──────────────────────────────────────────────────────

/** The classes `allowPrivate: true` lets through: private-network space. Everything else needs an `allow` entry. */
const PRIVATE_NETWORK_CLASSES = new Set(['private', 'loopback', 'link-local', 'unique-local', 'carrier-nat']);

/**
 * @typedef {object} AddressPolicy
 * @property {boolean} [allowPrivate=false]  let the private-network classes through (`private`, `loopback`, `link-local`, `unique-local`, `carrier-nat`); never `metadata`, `unspecified`, `multicast`, `reserved`, `documentation`, `benchmarking`, `teredo`
 * @property {Array<string | { v: 4 | 6, bytes: Uint8Array, bits: number }>} [allow=[]]  CIDR blocks or addresses that are permitted whatever their class (a NAT64 or 6to4 address that carries a non-public IPv4 one only by a block inside `64:ff9b::/96` or `2002::/16`, a local-use NAT64 one only by a block inside `64:ff9b:1::/48`)
 * @property {Array<string | { v: 4 | 6, bytes: Uint8Array, bits: number }>} [deny=[]]  CIDR blocks or addresses that are always refused, public ones included; wins over `allow` and `allowPrivate`
 * @property {boolean} [refuseEmbeddedIPv4=false]  refuse every IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) address, whatever IPv4 address it carries; wins over `allow` and `allowPrivate`
 */

/**
 * Validate a policy once. A bad entry is a TypeError, never a silently open check.
 * @param {AddressPolicy | undefined} policy
 * @returns {{ allowPrivate: boolean, allow: object[], deny: object[], refuseEmbeddedIPv4: boolean }}
 */
export function compileAddressPolicy(policy) {
  if (policy === undefined || policy === null) policy = {};
  if (typeof policy !== 'object') throw new TypeError('the address policy must be an options object');
  if (policy.allowPrivate !== undefined && typeof policy.allowPrivate !== 'boolean') throw new TypeError('allowPrivate must be a boolean (list CIDR blocks in `allow`)');
  if (policy.refuseEmbeddedIPv4 !== undefined && typeof policy.refuseEmbeddedIPv4 !== 'boolean') throw new TypeError('refuseEmbeddedIPv4 must be a boolean');
  const reason = (r) => { const why = cidrMistake(r); return why ? `: ${why}` : ''; };
  const list = (v, what) => {
    if (v === undefined) return [];
    if (!Array.isArray(v)) throw new TypeError(`${what} must be an array of CIDR blocks or addresses`);
    return v.map((r) => {
      const c = typeof r === 'string' ? parseCidr(r) : (r && typeof r === 'object' && r.bytes instanceof Uint8Array && (r.v === 4 || r.v === 6) && Number.isInteger(r.bits) && !cidrMistake(r) ? r : null);
      if (!c) throw new TypeError(`${what}: ${JSON.stringify(r)} is not an address or CIDR block${reason(r)}`);
      return c;
    });
  };
  return { allowPrivate: policy.allowPrivate === true, allow: list(policy.allow, 'allow'), deny: list(policy.deny, 'deny'), refuseEmbeddedIPv4: policy.refuseEmbeddedIPv4 === true };
}

/**
 * The check on one address with an already compiled policy.
 * @returns {{ permitted: boolean, class: string, reason?: 'class' | 'deny' | 'embedded-ipv4' }}
 */
export function checkCompiled(address, compiled) {
  const ip = parseIp(address);
  if (!ip) return { permitted: false, class: 'invalid', reason: 'class' };
  const cls = ip.v === 4 ? v4Class(ip.bytes) : v6Class(ip.bytes);
  const wrapped = ip.v === 6 ? embeddedV4(ip.bytes) : null;
  if (compiled.deny.length) { // a denied IPv4 block is denied in its wrapped forms too
    for (const c of compiled.deny) {
      if (ipInCidr(ip, c) || (wrapped && ipInCidr({ v: 4, bytes: wrapped }, c))) return { permitted: false, class: cls, reason: 'deny' };
    }
  }
  if (wrapped && compiled.refuseEmbeddedIPv4) return { permitted: false, class: cls, reason: 'embedded-ipv4' };
  if (cls === 'public') return { permitted: true, class: cls };
  if (compiled.allow.some((c) => opens(ip, c))) return { permitted: true, class: cls };
  if (compiled.allowPrivate && PRIVATE_NETWORK_CLASSES.has(cls)) return { permitted: true, class: cls };
  return { permitted: false, class: cls, reason: 'class' };
}

/**
 * May a host dial this address? Public addresses, the classes `allowPrivate` names, and `allow` entries; never a `deny` entry,
 * and with `refuseEmbeddedIPv4` never an IPv6 address that carries an IPv4 one.
 * @param {unknown} address
 * @param {AddressPolicy} [policy]
 * @returns {{ permitted: boolean, class: string, reason?: 'class' | 'deny' | 'embedded-ipv4' }}
 */
export function checkAddress(address, policy) {
  return checkCompiled(address, compileAddressPolicy(policy));
}

/** Of the addresses of one name, how many are tried. All of them are checked. */
export const MAX_DIALLED = 16;
