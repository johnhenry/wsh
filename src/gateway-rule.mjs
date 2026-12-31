/**
 * Destination rules of the `gateway-rule` class of spec/hostport.md, read in JavaScript (wsh #356): the notation of `wsh --relay-gateway-allow`, which
 * crates/wsh-core/src/gateway/policy.rs reads in Rust. Both run the class's column of spec/hostport.vectors.json. Internal: the operator side of
 * `http-fetch` is what uses it.
 *
 * A rule says which host and port may be asked for. It is never the last word on the address: that is the address guard's.
 */

import { parseIp, parseCidr, cidrMistake, cidrOpens, sameAddress } from './address-class.mjs';
import { hostPatternMatches, unbracket } from './hostport.mjs';

/** What Rust's `str::trim` takes off: Unicode White_Space. `String.prototype.trim` differs in two (it takes off U+FEFF and leaves U+0085). */
const AROUND = /^\p{White_Space}+|\p{White_Space}+$/gu;
/** An address and nothing beside it: `parseIp` itself trims. */
const ipOf = (text) => (/^[0-9A-Fa-f:.]+$/.test(text) ? parseIp(text) : null);
/** What a requested host can be written with. A rule for any other host is read and names nothing. */
const NAMEABLE = /^[!-~]+$/;
const DOMAIN = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/;

/** @type {import('./hostport.mjs').HostPortClass} */
const GATEWAY_RULE = {
  shape: /^/, // the shape of this class has parts the shared parser does not know (no port, ranges, blocks): `parseGatewayRule` reads it
  what: 'a destination rule',
  normalize(host) {
    if (typeof host !== 'string') return null;
    const h = host.toLowerCase();
    if (h.startsWith('[') && h.endsWith(']')) return ipOf(unbracket(h)) ? unbracket(h) : null;
    if (h.includes('[')) return null;
    return h.endsWith('.') ? h.slice(0, -1) : h;
  },
  addresses: { is: (h) => ipOf(h) !== null, same: sameAddress },
};

/** @returns {[number, number] | null} both ends of a port or a range */
function parsePorts(text) {
  if (/^\d{1,6}$/.test(text)) return Number(text) <= 65535 ? [Number(text), Number(text)] : null;
  const m = /^([1-9]\d{0,4})-([1-9]\d{0,4})$/.exec(text);
  const [low, high] = m ? [Number(m[1]), Number(m[2])] : [0, 0];
  return low < high && high <= 65535 ? [low, high] : null;
}

/**
 * Read one rule.
 * @param {string} input
 * @returns {{ ok: true, rule: { any: boolean, host: string | null, cidr: object | null, ports: [number, number] | null } } | { ok: false, reason: string }}
 *   `host: null` with neither `any` nor `cidr`: a text the class accepts and that names nothing (`*:443`, `[ ::1 ]:443`)
 */
export function parseGatewayRule(input) {
  const no = (reason) => ({ ok: false, reason });
  if (typeof input !== 'string') return no('a rule is text');
  const text = input.replace(AROUND, '');
  const yes = (rule, portText) => {
    const ports = portText === null ? null : parsePorts(portText);
    if (portText !== null && !ports) return no(`${JSON.stringify(portText)} is not a port or a range LOW-HIGH`);
    return { ok: true, rule: { any: false, host: null, cidr: null, ...rule, ports } };
  };
  if (text === '') return no('the rule is empty');
  if (text === '*') return yes({ any: true }, null);

  if (text.includes('/')) {
    const m = /^(\[[^\]]*\]|[^/[\]]*)\/(\d{1,3})(?::(.*))?$/.exec(text);
    const block = m && ipOf(unbracket(m[1])) ? `${unbracket(m[1])}/${m[2]}` : '';
    const cidr = parseCidr(block);
    const why = cidrMistake(block);
    return cidr ? yes({ cidr }, m[3] ?? null) : no(`${JSON.stringify(text)} is not an address block${why ? `: ${why}` : ''}`);
  }
  let host = text;
  let port = null;
  if (text.startsWith('[')) {
    const m = /^\[([^\]]*)\](?::(.*))?$/s.exec(text);
    if (!m) return no(`${JSON.stringify(text)} is not a host in brackets, with or without a port`);
    [, host, port = null] = m;
  } else if (text.split(':').length === 2) [host, port] = text.split(':');
  if (host === '') return no('the host is empty');
  const h = host.toLowerCase();
  // Read, and names nothing (spec/hostport.md): a star anywhere but in front of a domain, and what no requested host is.
  const names = h.includes('*') ? h.startsWith('*.') && DOMAIN.test(h.slice(2)) : ipOf(h) !== null || (NAMEABLE.test(h) && !/[:[\]]/.test(h));
  return yes({ host: names ? h : null }, port);
}

/**
 * Is one of the rules this very address (not a name or a block), at this port? `host` as it was asked for: a name never is.
 * @param {ReadonlyArray<object>} rules what `parseGatewayRule` gave @param {string} host @param {number} port
 */
export function gatewayRulesNameAddress(rules, host, port) {
  return ipOf(host) !== null && rules.some((r) => r.host !== null && portNamed(r.ports, port) && sameAddress(r.host, host));
}

const portNamed = (ports, port) => ports === null || (port >= ports[0] && port <= ports[1]);

/**
 * Which addresses a request for `host:port` may be dialled at, before anything is looked up.
 * @param {ReadonlyArray<object>} rules what `parseGatewayRule` gave
 * @param {string} host a name or an address
 * @param {number} port
 * @returns {null | ((address: string) => boolean)} null: no rule names it. Otherwise whether the rules let it be dialled at `address`: a rule for the host
 *   itself does not narrow that; where only an address block could apply to a name, the address must be inside it.
 */
export function gatewayRulesAllow(rules, host, port) {
  const h = GATEWAY_RULE.normalize(host);
  if (h === null) return null;
  const isAddress = ipOf(h) !== null;
  const blocks = [];
  for (const { any, host: pattern, cidr, ports } of rules) {
    if (!portNamed(ports, port)) continue;
    if (any || (pattern !== null && hostPatternMatches(pattern, h, GATEWAY_RULE))) return () => true;
    if (!cidr) continue;
    if (!isAddress) blocks.push(cidr);
    else if (cidrOpens(h, cidr)) return () => true;
  }
  return blocks.length ? (address) => blocks.some((cidr) => cidrOpens(address, cidr)) : null;
}
