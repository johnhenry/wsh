/**
 * `host:port` patterns (spec/hostport.md): the one JavaScript parser and matcher of the notation. Internal. The classes of the
 * document differ in what they accept and in how a requested host is compared, so a reader declares its class as a
 * `HostPortClass` and passes it in: `capability` is in `key-options.mjs`, `relay-destination` in `relay-policy.mjs`.
 * `spec/hostport.vectors.json` says as data what each class accepts and matches.
 *
 * Pure, and it imports nothing: what a class needs beyond text (addresses compared as addresses) comes with the class.
 *
 * @typedef {object} HostPortClass
 * @property {RegExp} shape the whole text of a pattern, `HOST:PORT`
 * @property {string} what that shape in words, for a refusal
 * @property {(host: string) => string | null} [refuseHost] why a host of that shape is refused all the same, or null
 * @property {(host: unknown) => string | null} normalize a requested host as it is compared; null: no pattern names it
 * @property {{ is(host: string): boolean, same(a: string, b: string): boolean }} [addresses] compare addresses as addresses, so
 *   that only an address names an address. Without it they are compared as text.
 */

/** A port of a pattern: a number from 1 to 65535, `'*'`, or null when the text is neither. */
export function parsePortPattern(text) {
  if (text === '*') return '*';
  return /^[1-9][0-9]{0,4}$/.test(text) && Number(text) <= 65535 ? Number(text) : null;
}

/**
 * Read a pattern of one class.
 * @param {string} text
 * @param {HostPortClass} cls
 * @returns {{ ok: true, host: string, port: number | '*' } | { ok: false, reason: string }} `host` in lower case, an IPv6 address in its brackets
 */
export function parseHostPortPattern(text, cls) {
  if (!cls.shape.test(text)) return { ok: false, reason: `${JSON.stringify(text)} is not ${cls.what}` };
  const i = text.lastIndexOf(':');
  const host = text.slice(0, i);
  const reason = cls.refuseHost?.(host) ?? null;
  if (reason !== null) return { ok: false, reason };
  const port = parsePortPattern(text.slice(i + 1));
  if (port === null) return { ok: false, reason: `port ${text.slice(i + 1)} is above 65535` };
  return { ok: true, host: host.toLowerCase(), port };
}

/** An address without the brackets of the IPv6 form; any other host as it is. */
export const unbracket = (host) => (host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host);

/** Does the host of a pattern (as `parseHostPortPattern` gives it) name `host`? Nothing is resolved. */
export function hostPatternMatches(pattern, host, cls) {
  const h = cls.normalize(host);
  if (h === null) return false;
  if (pattern === '*') return true;
  if (cls.addresses) {
    const address = unbracket(pattern);
    if (cls.addresses.is(address) || cls.addresses.is(h)) return cls.addresses.same(address, h);
  }
  if (pattern.startsWith('*.')) return h.length > pattern.length - 1 && h.endsWith(pattern.slice(1));
  return h === pattern;
}

/** Does the port of a pattern name `port`? */
export const portPatternMatches = (pattern, port) => pattern === '*' || pattern === port;
