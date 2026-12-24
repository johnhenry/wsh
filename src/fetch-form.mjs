/**
 * The pure half of the fetch form (wsh #356, spec/fetch-form.md): which URL, method and headers a request may have, which headers come back, and what a
 * redirect leads to. No I/O, no Node built-in, so the side that asks and the side that fetches run the same functions, and both run
 * spec/fetch-form.vectors.json. The rules were lifted from the fetch form of `@johnhenry/browsermesh-egress`.
 *
 * Internal: no entry point of the package exports it yet. What asks (a host) and what answers (an operator) are not built.
 *
 * Both header lists are ALLOW-lists: a cookie, a proxy header, a hop-by-hop header or one nobody thought of stays off without being named.
 */

/** The longest URL, in characters, as given and as parsed. */
export const MAX_URL_LENGTH = 8192;
/** The most headers in one direction. */
export const MAX_HEADERS = 100;
export const DEFAULT_MAX_REDIRECTS = 5;
/** Methods an operator may allow. CONNECT and TRACE are never among them. */
export const FETCH_METHODS = Object.freeze(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
export const DEFAULT_FETCH_METHODS = Object.freeze(['GET', 'HEAD']);
/** Request headers that are sent on. */
export const REQUEST_HEADERS = Object.freeze(['accept', 'accept-language', 'authorization', 'cache-control', 'content-length', 'content-type',
  'if-match', 'if-modified-since', 'if-none-match', 'if-range', 'if-unmodified-since', 'pragma', 'range']);
/** Response headers that are handed back. */
export const RESPONSE_HEADERS = Object.freeze(['accept-ranges', 'age', 'cache-control', 'content-disposition', 'content-encoding', 'content-language',
  'content-length', 'content-range', 'content-type', 'date', 'etag', 'expires', 'last-modified', 'location', 'retry-after', 'vary',
  'www-authenticate', 'link', 'docker-distribution-api-version', 'docker-content-digest',
  'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset', 'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset']);
/** Every refusal code, with the extra fields it carries. */
export const FETCH_REFUSALS = Object.freeze({
  'bad-request': [], 'bad-url': [], 'bad-destination': [], 'method-not-allowed': [], 'no-grant': [], 'credentials-not-allowed': [], 'port-blocked': [],
  'name-not-found': [], 'lookup-failed': [], 'destination-refused': ['addressClass'], 'connect-failed': ['detail'], 'redirect-refused': [],
  'too-many-redirects': [], 'bad-response': [], 'budget-exceeded': ['budget'],
});
/** Why a body ended before its end. */
export const FETCH_END_REASONS = Object.freeze(['byte-budget', 'time-budget', 'idle', 'origin-error']);
/** Which addresses a URL may be written with (spec section 1, rule 2). */
export const HOST_CLASSES = Object.freeze(['any-address', 'name-or-ipv4']);

const REQUEST_ALLOWED = new Set(REQUEST_HEADERS);
const RESPONSE_ALLOWED = new Set(RESPONSE_HEADERS);
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;
const VALUE = /^[\t\x20-\x7e\x80-\xff]{0,8192}$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const NUMERIC_LABEL = /^(?:0x[0-9a-f]*|[0-9]+)$/;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/** A refusal: `code` is a key of `FETCH_REFUSALS`. */
export class FetchFormError extends Error {
  /** @param {string} code @param {string} [message] */
  constructor(code, message) {
    super(message ?? code);
    this.name = 'FetchFormError';
    this.code = code;
  }
}
const refuse = (code, message) => { throw new FetchFormError(code, message); };

/** @returns {{ host: string, kind: 'name' | 'ipv4' | 'ipv6' }} from a `hostname` the URL parser has written */
function checkHost(hostname, hostClass) {
  if (hostname.startsWith('[')) {
    if (hostClass !== 'any-address') refuse('bad-destination', 'An IPv6 address is not accepted here.');
    return { host: hostname.slice(1, -1), kind: 'ipv6' };
  }
  if (hostname.length === 0 || hostname.length > 253) refuse('bad-destination', 'The host is empty or too long.');
  const labels = hostname.split('.');
  if (labels.every((l) => NUMERIC_LABEL.test(l))) {
    if (!IPV4.test(hostname)) refuse('bad-destination', 'A numeric host must be an IPv4 address.');
    return { host: hostname, kind: 'ipv4' }; // the URL parser wrote it: four numbers from 0 to 255
  }
  if (!labels.every((l) => LABEL.test(l))) refuse('bad-destination', 'The host is not a DNS name (letters, digits and hyphens in labels, no trailing dot).');
  return { host: hostname, kind: 'name' };
}

/**
 * A URL as a destination (spec section 1, rules 1 and 2).
 * @param {string} input
 * @param {{ base?: string, hostClass?: 'any-address' | 'name-or-ipv4' }} [options] `base` for a redirect's `Location`
 * @returns {{ href: string, secure: boolean, host: string, kind: 'name' | 'ipv4' | 'ipv6', port: number }}
 * @throws {FetchFormError} `bad-url`, `bad-destination`
 */
export function parseTarget(input, { base, hostClass = 'any-address' } = {}) {
  if (!HOST_CLASSES.includes(hostClass)) throw new TypeError(`hostClass must be one of ${HOST_CLASSES.join(', ')}`);
  if (typeof input !== 'string') refuse('bad-url', 'The URL is not a string.');
  if (input.length > MAX_URL_LENGTH) refuse('bad-url', 'The URL is too long.');
  let url;
  try { url = new URL(input, base); } catch { refuse('bad-url', 'The URL does not parse.'); }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') refuse('bad-url', 'Only http: and https: URLs are fetched.');
  if (url.username || url.password) refuse('bad-url', 'A URL with credentials in it is not fetched.');
  url.hash = '';
  if (url.href.length > MAX_URL_LENGTH) refuse('bad-url', 'The URL is too long.');
  const secure = url.protocol === 'https:';
  const { host, kind } = checkHost(url.hostname, hostClass);
  const port = url.port === '' ? (secure ? 443 : 80) : Number(url.port);
  if (port === 0) refuse('bad-destination', 'Port 0 is not a destination.');
  return { href: url.href, secure, host, kind, port };
}

/** What a credential is bound to: the scheme, the host and the port. */
const originOf = (t) => `${t.secure} ${t.host} ${t.port}`;

/**
 * May this method be asked for (spec section 1, rule 3)?
 * @param {unknown} method
 * @param {{ allowed?: readonly string[], body?: boolean }} [options] what the operator allows, and whether the request has a body
 * @throws {FetchFormError} `bad-request`, `method-not-allowed`
 */
export function checkMethod(method, { allowed = DEFAULT_FETCH_METHODS, body = false } = {}) {
  if (!allowed.every((m) => FETCH_METHODS.includes(m))) throw new TypeError(`allowed is a list of ${FETCH_METHODS.join(', ')} (CONNECT and TRACE are never allowed)`);
  if (typeof method !== 'string' || !/^[A-Z]{3,7}$/.test(method)) refuse('bad-request', 'The method is not an upper-case word.');
  if (!allowed.includes(method)) refuse('method-not-allowed');
  if (body && (method === 'GET' || method === 'HEAD')) refuse('bad-request', 'A GET or HEAD request has no body.');
}

/** The bytes a header block takes on the wire: a name, a value, `: ` and a line end each. */
export const headerBytes = (pairs) => pairs.reduce((n, [k, v]) => n + k.length + v.length + 4, 0);

/**
 * The headers of a request that go to the destination (spec section 1, rule 4, and section 2): checked, then only the allow-listed ones.
 * @param {unknown} pairs `[name, value]` pairs as they arrived
 * @param {{ keepAuthorization?: boolean, maxBytes?: number }} [options] `keepAuthorization: false` off the origin the asker named
 * @returns {Array<[string, string]>} lower-case names, each once
 * @throws {FetchFormError} `bad-request`
 */
export function requestHeaders(pairs, { keepAuthorization = true, maxBytes } = {}) {
  if (!Array.isArray(pairs) || pairs.length > MAX_HEADERS) refuse('bad-request', 'The headers are not a short list of pairs.');
  const out = new Map();
  let bytes = 0;
  for (const pair of pairs) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string' || typeof pair[1] !== 'string' || !TOKEN.test(pair[0]) || !VALUE.test(pair[1])) {
      refuse('bad-request', 'A header is not a name and a value of plain characters.');
    }
    const name = pair[0].toLowerCase();
    const value = pair[1];
    bytes += headerBytes([[name, value]]);
    if (!REQUEST_ALLOWED.has(name)) continue;
    if (name === 'authorization' && !keepAuthorization) continue;
    if (name === 'content-length' && !/^\d{1,15}$/.test(value)) continue;
    const once = name === 'authorization' || name === 'content-length';
    out.set(name, out.has(name) && !once ? `${out.get(name)}, ${value}` : value);
  }
  if (maxBytes !== undefined && bytes > maxBytes) refuse('bad-request', 'The headers are larger than this side takes.');
  return [...out];
}

/**
 * The headers of a response that are handed back (spec section 4). The side that fetched applies it to what the destination sent, and the side that asked
 * applies it again to what it was told.
 * @param {Iterable<[string, string]>} pairs
 * @param {{ maxBytes?: number }} [options]
 * @returns {Array<[string, string]>}
 * @throws {FetchFormError} `bad-response`
 */
export function responseHeaders(pairs, { maxBytes } = {}) {
  const out = [];
  for (const [rawName, rawValue] of pairs) {
    const name = String(rawName).toLowerCase();
    const value = String(rawValue);
    if (!RESPONSE_ALLOWED.has(name) || !VALUE.test(value)) continue;
    out.push([name, value]);
    if (out.length >= MAX_HEADERS) break;
  }
  if (maxBytes !== undefined && headerBytes(out) > maxBytes) refuse('bad-response', 'The response headers are larger than this side takes.');
  return out;
}

/**
 * One response, and what follows from it (spec section 3, rules 1 to 5). The allow rule for the new destination (rule 6) and its address are the caller's to
 * judge, exactly as for the first request.
 * @param {{ first: string, from: string, status: number, location?: string | null, method: string, body?: boolean, redirect?: 'follow' | 'manual',
 *   followed?: number, maxRedirects?: number, hostClass?: 'any-address' | 'name-or-ipv4' }} step
 *   `first`: the URL the asker named; `from`: the one that answered; `followed`: redirects already followed
 * @returns {null | { target: ReturnType<typeof parseTarget>, method: string, body: boolean, dropContentHeaders: boolean, keepAuthorization: boolean }}
 *   `null`: this is the response. Otherwise the next request; `dropContentHeaders`: without `content-type` and `content-length`.
 * @throws {FetchFormError} `redirect-refused`, `too-many-redirects`
 */
export function nextRequest({ first, from, status, location, method, body = false, redirect = 'follow', followed = 0, maxRedirects = DEFAULT_MAX_REDIRECTS, hostClass }) {
  if (redirect !== 'follow' || !REDIRECTS.has(status) || location === undefined || location === null) return null;
  if (followed >= maxRedirects) refuse('too-many-redirects');
  const here = parseTarget(from, { hostClass });
  let target;
  try { target = parseTarget(location, { base: here.href, hostClass }); } catch (e) {
    if (!(e instanceof FetchFormError)) throw e;
    refuse('redirect-refused', `The redirect's target is not one that is fetched: ${e.message}`);
  }
  if (here.secure && !target.secure) refuse('redirect-refused', 'A redirect from https: to http: is not followed.');
  const becomesGet = (status === 303 && method !== 'HEAD') || (method === 'POST' && (status === 301 || status === 302));
  if (body && !becomesGet) refuse('redirect-refused', 'The redirect needs the request body again, which is not kept.');
  return {
    target,
    method: becomesGet ? 'GET' : method,
    body: false,
    dropContentHeaders: becomesGet,
    keepAuthorization: originOf(target) === originOf(parseTarget(first, { hostClass })),
  };
}
