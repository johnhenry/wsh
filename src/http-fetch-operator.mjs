/**
 * `@johnhenry/wsh/http-fetch-operator` -- the answering side of the rpc protocol `http-fetch` (#356, spec/fetch-form.md), for Node: an operator makes the HTTP
 * requests a host asks for, from this machine, under its own rules.
 *
 * ```js
 * const operator = createHttpFetchOperator({ allow: ['api.example:443', '*.cdn.example:443'] });
 * const channel = await operator.serve(client);   // a WshClient that is logged in to the host; channel.close() stops it
 * ```
 *
 * **It lends this machine's network position to the host.** Nothing is fetched without a rule in `allow`, and whatever a rule says:
 *  - only public addresses are dialled (`address-guard.mjs`, the classifier of the gateway and the Wisp relay), with one exception: an address that a rule names as
 *    itself (`127.0.0.1:8080`, no block and no `*`) and that the host asks for as an address. A name is resolved once for each hop, every answer must be public, and the connection goes to an address that passed, never to the name;
 *  - every redirect is judged again from the start: rule, lookup, address;
 *  - a request with `authorization` is refused unless `allowCredentials`, and off the origin the host named the header is dropped for good;
 *  - mail ports are never dialled, and certificates are always checked.
 *
 * A lookup cannot be called back once it is asked for, so a request keeps its place in `maxConcurrent` until what it started has settled, also when the host cancelled it.
 * The system resolver is asked for one name at a time for each host: Node runs two of its lookups at once by default, and one host must not take both.
 */

import http from 'node:http';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import { RpcError, RPC_ERROR } from './rpc.mjs';
import { HTTP_FETCH_PROTOCOL } from './http-fetch.mjs';
import { AddressGuardError, dialChecked, resolveChecked } from './address-guard.mjs';
import { MAX_DIALLED, canonicalAddress, parseIp } from './address-class.mjs';
import { MAIL_PORTS } from './relay-policy.mjs';
import { gatewayRulesAllow, gatewayRulesNameAddress, parseGatewayRule } from './gateway-rule.mjs';
import {
  DEFAULT_FETCH_METHODS, DEFAULT_MAX_REDIRECTS, FETCH_METHODS, FETCH_REFUSALS, FetchFormError, checkMethod, nextRequest, parseTarget, requestHeaders, responseHeaders,
} from './fetch-form.mjs';

const MAX_CHUNK = 65536;
const NO_BODY = new Set([204, 205, 304]);
/** Every host that `serve()` cannot tell from another one: what they left unsettled counts against each of them, what they ask now does not. */
const UNKNOWN_HOST = Symbol('unknown host');

/** What each limit is when the option does not say, and the largest it may be set to. */
const LIMITS = Object.freeze({
  maxRequestBytes: [1024 * 1024, 2 ** 40],
  maxResponseBytes: [8 * 1024 * 1024, 2 ** 40],
  maxHeaderBytes: [16 * 1024, 1024 * 1024],
  maxRedirects: [DEFAULT_MAX_REDIRECTS, 20],
  maxConcurrent: [16, 1024],
  maxConcurrentPerChannel: [undefined, 1024], // half of maxConcurrent, rounded up
  headTimeoutMs: [30_000, 2 ** 31 - 1],
  timeoutMs: [30_000, 2 ** 31 - 1],
});

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !ArrayBuffer.isView(v);

/** A refusal of spec section 6, before the head. `extra` is the one field its code defines. */
class Refused extends Error {
  constructor(code, extra = {}) { super(code); this.code = code; this.extra = extra; }
}
/** The body ended early (spec section 6, last line). */
class Ended extends Error {
  constructor(reason) { super(reason); this.reason = reason; }
}

/** An error of the guard, a socket or TLS as a refusal. No text of theirs goes further: it can name addresses of this network. */
function connectRefusal(e) {
  if (e instanceof Refused) return e;
  if (e instanceof AddressGuardError) {
    if (e.code === 'ADDRESS_REFUSED') return new Refused('destination-refused', { addressClass: e.refused?.[0]?.class ?? 'unknown' });
    if (e.code === 'NAME_NOT_FOUND') return new Refused('name-not-found');
    if (e.code === 'LOOKUP_FAILED') return new Refused('lookup-failed');
  }
  const code = String(e?.code ?? '');
  const detail = code === 'CONNECTION_REFUSED' || code === 'ECONNREFUSED' ? 'refused'
    : code === 'UNREACHABLE' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH' ? 'unreachable'
      : code === 'TIMEOUT' || code === 'ETIMEDOUT' ? 'timeout'
        : /CERT|UNABLE_TO|ALTNAME|HOSTNAME_MISMATCH/.test(code) ? 'certificate' : 'failed';
  return new Refused('connect-failed', { detail });
}

/** `work`, or the reason `signal` was aborted with, whichever is first. What arrives after that goes to `late`. */
function until(work, signal, late = () => {}) {
  return new Promise((resolve, reject) => {
    const onAbort = () => { reject(signal.reason); Promise.resolve(work).then(late, () => {}); };
    if (signal.aborted) { onAbort(); return; }
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(work).then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
  });
}

/** TLS over a socket that is connected already: the certificate is checked for `host`, whatever the environment says. */
function secure(socket, { host, kind }) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ socket, host, ...(kind === 'name' ? { servername: host } : {}), ALPNProtocols: ['http/1.1'], rejectUnauthorized: true });
    s.once('error', reject);
    s.once('close', () => reject(new Refused('connect-failed', { detail: 'failed' })));
    s.once('secureConnect', () => { s.off('error', reject); resolve(s); });
  });
}

/** One request over one connected socket, to the head of the response. */
function exchange(socket, { target, method, headers, body, maxHeaderBytes, userAgent }) {
  return new Promise((resolve, reject) => {
    const url = new URL(target.href);
    const sent = Object.fromEntries(headers);
    delete sent['content-length'];
    if (body) sent['content-length'] = String(body.length); // of the body that is sent, never the number the host wrote
    else if (method === 'POST' || method === 'PUT' || method === 'PATCH') sent['content-length'] = '0';
    const req = http.request({
      createConnection: () => socket, method, path: `${url.pathname}${url.search}`, setHost: false, insecureHTTPParser: false, maxHeaderSize: maxHeaderBytes,
      headers: { host: url.host, 'user-agent': userAgent, 'accept-encoding': 'identity', connection: 'close', ...sent },
    });
    req.on('error', (e) => reject(/^HPE_/.test(e?.code ?? '') ? new Refused('bad-response') : connectRefusal(e)));
    req.once('close', () => reject(new Refused('connect-failed', { detail: 'failed' })));
    req.once('upgrade', () => reject(new Refused('bad-response')));
    req.once('response', (res) => { res.on('error', () => {}); resolve(res); }); // the error comes again to whoever reads the body
    req.end(body);
  });
}

const pairsOf = (raw) => Array.from({ length: raw.length / 2 }, (_, i) => [raw[2 * i], raw[2 * i + 1]]);

/**
 * The answering side of `http-fetch`. Without rules it refuses every request.
 *
 * @param {object} [options]
 * @param {string[]} [options.allow=[]] which hosts and ports may be fetched from: destination rules of spec/hostport.md, class `gateway-rule` (`api.example:443`,
 *   `*.example.com:443`, `example.com` for every port, `93.184.216.0/24:443`, `*`). A text that is no rule is a TypeError. An address that is not public is opened by a rule that is
 *   this address (`127.0.0.1:8080`), and by no other
 * @param {string[]} [options.methods=['GET', 'HEAD']]
 * @param {boolean} [options.allowCredentials=false] send the `authorization` header a host gives. Without it such a request is refused, not sent without
 * @param {number} [options.maxRequestBytes=1048576]
 * @param {number} [options.maxResponseBytes=8388608]
 * @param {number} [options.maxHeaderBytes=16384] each way
 * @param {number} [options.maxRedirects=5]
 * @param {number} [options.maxConcurrent=16] requests at once, over every channel of this operator. A request that is over still counts while a lookup or
 *   a `dial` that it started has not settled (`unsettled`)
 * @param {number} [options.maxConcurrentPerChannel] the share one host may take of those, over all its channels (see `serve`); default: half, rounded up. On each channel
 *   a request that is over also counts while the host has not taken what was written to it. A number above `maxConcurrent` means no share limit
 * @param {number} [options.headTimeoutMs=30000] to the final response head, every hop together
 * @param {number} [options.timeoutMs=30000] the whole of one request
 * @param {string} [options.userAgent='wsh-http-fetch']
 * @param {(name: string, o: { family: 0 | 4 | 6 }) => Promise<Array<string | { address: string }>>} [options.lookup] every answer for a name; default: the system resolver,
 *   asked for one name at a time for each host
 * @param {(t: { address: string, port: number, family: 4 | 6, signal: AbortSignal }) => Promise<import('node:net').Socket>} [options.dial] connect a TCP socket to THIS address, which
 *   has been checked; default: Node's own
 * @param {(event: object) => void} [options.onEvent] one record for each request, when it is over: `{ method, host, port, status, bytes, redirects, refused, ended, unsettled }`. The host and
 *   port are of the last hop; `unsettled` is the operator's figure at that moment: one that stays up means a resolver or a `dial` that never answers. Never a path, a query, a header or a body
 */
export function createHttpFetchOperator(options = {}) {
  if (!isObj(options)) throw new TypeError('createHttpFetchOperator: options must be an object');
  const { allow = [], methods = DEFAULT_FETCH_METHODS, allowCredentials = false, userAgent = 'wsh-http-fetch', lookup, dial, onEvent } = options;
  if (!Array.isArray(allow)) throw new TypeError('createHttpFetchOperator: allow must be a list of destination rules');
  const rules = allow.map((text) => {
    const r = parseGatewayRule(text);
    if (!r.ok) throw new TypeError(`createHttpFetchOperator: allow: ${r.reason}`);
    if (!r.rule.any && !r.rule.cidr && r.rule.host === null) throw new TypeError(`createHttpFetchOperator: allow: ${JSON.stringify(text)} names no host`);
    return r.rule;
  });
  if (!Array.isArray(methods) || !methods.every((m) => FETCH_METHODS.includes(m))) throw new TypeError(`createHttpFetchOperator: methods is a list of ${FETCH_METHODS.join(', ')}`);
  if (typeof allowCredentials !== 'boolean') throw new TypeError('createHttpFetchOperator: allowCredentials must be true or false');
  if (typeof userAgent !== 'string' || !/^[\x20-\x7e]{1,256}$/.test(userAgent)) throw new TypeError('createHttpFetchOperator: userAgent must be 1 to 256 plain characters');
  for (const [name, fn] of [['lookup', lookup], ['dial', dial], ['onEvent', onEvent]]) if (fn !== undefined && typeof fn !== 'function') throw new TypeError(`createHttpFetchOperator: ${name} must be a function`);
  const limit = {};
  for (const [name, [fallback, max]] of Object.entries(LIMITS)) {
    const v = options[name] ?? fallback ?? Math.ceil(limit.maxConcurrent / 2);
    if (!Number.isSafeInteger(v) || v < (name === 'maxRedirects' ? 0 : 1) || v > max) throw new TypeError(`createHttpFetchOperator: ${name} must be a whole number up to ${max}`);
    limit[name] = v;
  }
  const allowed = Object.freeze([...methods]);
  /** Requests that hold a place: `over` once answered, `open` lookups and dials not settled, `writes` to `channel` not settled. */
  const places = new Set();
  /** Give back what is free: a request that is over, with nothing left of it. What was written to a channel that is closed is no longer waiting. */
  function sweep() {
    for (const p of places) if (p.over && p.open === 0 && (p.writes === 0 || p.channel?.closed === true)) places.delete(p);
  }
  const count = (which) => { sweep(); let n = 0; for (const p of places) if (which(p)) n++; return n; };
  const running = () => count((p) => !p.over);
  const unsettled = () => count((p) => p.over && p.open > 0);
  /** Is there no place for one more request of `channel`? What a host has not taken counts against its own share only: it must not lock out the others. */
  const full = ({ channel, host }) => running() + unsettled() >= limit.maxConcurrent
    || count((p) => p.channel === channel || (p.host === host && (p.over ? p.open > 0 : host !== UNKNOWN_HOST))) >= limit.maxConcurrentPerChannel;
  /** Count `work` in `place[kind]` until it settles, whoever has stopped waiting for it. */
  function track(place, kind, work) {
    const done = () => { place[kind]--; };
    place[kind]++;
    Promise.resolve(work).then(done, done);
    return work;
  }
  /** For each host: is a lookup of the system resolver not settled yet, and the requests that wait for it. @type {Map<unknown, { busy: boolean, waiting: Array<() => void> }>} */
  const lines = new Map();
  /** Ask the system resolver when the host's lookup before this one has settled. A request that ends while it waits asks nothing. */
  function systemLookup(name, o, { signal, place }) {
    const whose = place.host === UNKNOWN_HOST ? place.channel : place.host; // hosts that cannot be told apart must not wait for each other
    const line = lines.get(whose) ?? { busy: false, waiting: [] };
    lines.set(whose, line);
    return new Promise((resolve, reject) => {
      const drop = () => {
        const i = line.waiting.indexOf(start);
        if (i >= 0) line.waiting.splice(i, 1);
        reject(signal.reason ?? new Ended('over'));
      };
      const next = () => { line.busy = false; if (line.waiting.length) line.waiting.shift()(); else lines.delete(whose); };
      const start = () => {
        signal.removeEventListener('abort', drop);
        place.leave = undefined;
        line.busy = true;
        const work = track(place, 'open', (async () => dns.lookup(name, { ...o, all: true, verbatim: true }))()); // rejects, also where `lookup` throws
        work.then(resolve, reject);
        work.then(next, next);
      };
      if (!line.busy) { start(); return; }
      line.waiting.push(start);
      place.leave = drop; // `resolveChecked` has a time limit of its own: a request can end before its signal says so
      signal.addEventListener('abort', drop, { once: true });
    });
  }

  /** The checks of spec section 1 that need no network, for the first request. */
  function read(params) {
    const { url, method, headers, redirect, body } = isObj(params) ? params : {};
    const target = parseTarget(url);
    if (body !== undefined && !(body instanceof Uint8Array)) throw new Refused('bad-request');
    checkMethod(method, { allowed, body: body !== undefined });
    if (redirect !== 'follow' && redirect !== 'manual') throw new Refused('bad-request');
    const sent = requestHeaders(headers, { maxBytes: limit.maxHeaderBytes });
    if (body && body.length > limit.maxRequestBytes) throw new Refused('budget-exceeded', { budget: 'fetch-request-bytes' });
    if (!allowCredentials && sent.some(([k]) => k === 'authorization')) throw new Refused('credentials-not-allowed');
    return { target, method, headers, redirect, body };
  }

  /** A connected socket to an address of `target` that a rule allows and the guard passed. `followed`: a redirect led here. */
  async function connect(target, followed, { signal, place }) {
    if (signal.aborted) throw signal.reason; // between two hops: nobody would listen to what is started now
    const denied = () => new Refused(followed ? 'redirect-refused' : 'no-grant');
    const may = gatewayRulesAllow(rules, target.host, target.port);
    if (!may) throw denied();
    if (MAIL_PORTS.includes(target.port)) throw new Refused('port-blocked');
    const ask = lookup ? (name, o) => track(place, 'open', lookup(name, o)) : (name, o) => systemLookup(name, o, { signal, place });
    // What is not public is for a rule that is that very address, asked for as an address: no name, block or `*` leads there.
    const named = gatewayRulesNameAddress(rules, target.host, target.port) ? { allow: [target.host] } : {};
    const found = (await until(resolveChecked(target.host, { ...named, lookup: ask, refuseMixed: true, timeoutMs: limit.headTimeoutMs, signal }), signal)).filter((a) => may(a.address));
    if (!found.length) throw denied();
    let last;
    for (const checked of found.slice(0, MAX_DIALLED)) {
      const address = canonicalAddress(checked.address); // one text for each address, whatever the resolver wrote
      try {
        const work = dial ? track(place, 'open', dial({ address, port: target.port, family: parseIp(address).v, signal })) : dialChecked(address, target.port, { ...named, timeoutMs: limit.headTimeoutMs, signal }).then((r) => r.socket);
        return await until(work, signal, (s) => s?.destroy?.());
      } catch (e) {
        if (signal.aborted) throw signal.reason;
        last = e;
      }
    }
    throw last;
  }

  /** Follow the request to its final head. `use(socket)` is told of every socket, for whoever stops the fetch. */
  async function toHead(asked, { signal, use, event, place }) {
    let { target, method, body } = asked;
    let keepAuthorization = true;
    let keepContent = true;
    for (let followed = 0; ; followed++) {
      Object.assign(event, { host: target.host, port: target.port, redirects: followed });
      const raw = await connect(target, followed > 0, { signal, place });
      use(raw);
      raw.on('error', () => {}); // told through the request, or no longer of interest
      const socket = target.secure ? await until(secure(raw, target), signal) : raw;
      if (socket !== raw) socket.on('error', () => {});
      const headers = requestHeaders(asked.headers, { keepAuthorization }).filter(([k]) => keepContent || (k !== 'content-type' && k !== 'content-length'));
      const res = await until(exchange(socket, { target, method, headers, body, maxHeaderBytes: limit.maxHeaderBytes, userAgent }), signal);
      if (res.statusCode < 200 || res.statusCode > 599) throw new Refused('bad-response');
      const next = nextRequest({
        first: asked.target.href, from: target.href, status: res.statusCode, location: res.headers.location, method, body: body !== undefined, redirect: asked.redirect, followed, maxRedirects: limit.maxRedirects,
      });
      if (!next) return { res, method, url: target.href, redirected: followed > 0 };
      raw.destroy();
      ({ target, method } = next);
      body = undefined;
      keepAuthorization &&= next.keepAuthorization; // once off that origin it stays off, also on a way back
      keepContent &&= !next.dropContentHeaders;
    }
  }

  /** The body, in order; how many bytes it had. */
  async function sendBody(res, { signal, progress, event }) {
    try {
      for await (const chunk of res) {
        if (signal.aborted) throw signal.reason;
        if (event.bytes + chunk.length > limit.maxResponseBytes) throw new Ended('byte-budget');
        event.bytes += chunk.length;
        for (let at = 0; at < chunk.length; at += MAX_CHUNK) await until(progress(new Uint8Array(chunk.subarray(at, at + MAX_CHUNK))), signal);
      }
    } catch (e) {
      if (signal.aborted) throw signal.reason;
      throw e instanceof Ended ? e : new Ended('origin-error');
    }
  }

  async function answer(params, ctx, host) {
    const event = { method: undefined, host: undefined, port: undefined, status: undefined, bytes: 0, redirects: 0 };
    const stop = new AbortController();
    const onCancel = () => stop.abort(new Ended('cancelled'));
    ctx.signal.addEventListener('abort', onCancel, { once: true });
    if (ctx.signal.aborted) onCancel();
    const sockets = new Set();
    const onStop = () => { for (const s of sockets) s.destroy(); };
    stop.signal.addEventListener('abort', onStop, { once: true });
    let head = false;
    const late = () => stop.abort(head ? new Ended('time-budget') : new Refused('connect-failed', { detail: 'timeout' }));
    const headTimer = setTimeout(late, limit.headTimeoutMs);
    const timer = setTimeout(late, limit.timeoutMs);
    const place = { over: false, open: 0, writes: 0, channel: ctx.channel, host };
    const progress = (chunk) => track(place, 'writes', ctx.progress(chunk));
    try {
      if (full(place)) throw new Refused('budget-exceeded', { budget: 'fetch-concurrent' });
      places.add(place);
      const asked = read(params);
      event.method = asked.method;
      const { res, method, url, redirected } = await toHead(asked, { signal: stop.signal, use: (s) => sockets.add(s), event, place });
      const headers = responseHeaders(pairsOf(res.rawHeaders), { maxBytes: limit.maxHeaderBytes });
      const statusText = /^[\t\x20-\x7e\x80-\xff]{0,256}$/.test(res.statusMessage ?? '') ? res.statusMessage ?? '' : '';
      head = true;
      clearTimeout(headTimer);
      event.status = res.statusCode;
      await until(progress({ head: { status: res.statusCode, statusText, headers, url, redirected } }), stop.signal);
      if (method !== 'HEAD' && !NO_BODY.has(res.statusCode)) await sendBody(res, { signal: stop.signal, progress, event });
      return { bytes: event.bytes };
    } catch (e) {
      if (head) {
        event.ended = e instanceof Ended ? e.reason : 'origin-error';
        throw new RpcError(RPC_ERROR.CANCELLED, event.ended, { reason: event.ended });
      }
      if (e instanceof Ended) { event.ended = e.reason; throw new RpcError(RPC_ERROR.CANCELLED, e.reason, { reason: e.reason }); } // cancelled: nobody reads it
      const refused = e instanceof FetchFormError ? new Refused(e.code) : connectRefusal(e);
      event.refused = refused.code;
      const extra = Object.fromEntries(FETCH_REFUSALS[refused.code].filter((k) => refused.extra[k] !== undefined).map((k) => [k, refused.extra[k]]));
      throw new RpcError(RPC_ERROR.UNAUTHORIZED, refused.code, { reason: refused.code, ...extra });
    } finally {
      place.over = true;
      clearTimeout(headTimer);
      clearTimeout(timer);
      ctx.signal.removeEventListener('abort', onCancel);
      place.leave?.();
      onStop();
      event.unsettled = unsettled();
      if (onEvent) { try { onEvent(Object.freeze(event)); } catch { /* an observer's error is not the operator's */ } }
    }
  }

  /** `host`: whose share the requests on `channel` count for. */
  function answerOn(channel, host) {
    if (typeof host === 'string' ? !host : typeof host !== 'symbol' && host !== channel) throw new TypeError('http-fetch operator: host must be a text');
    channel.onRequest('fetch', (params, ctx) => answer(params, ctx, host));
  }

  return {
    /**
     * Open the `http-fetch` channel to the host `client` is logged in to, and answer on it. Rejects as `client.openRpc` does when the host does not offer the
     * protocol or this key may not open it. Closing the channel stops it, with every request on it.
     *
     * A host has one share of `maxConcurrent`, however often it is connected to: it is told by its key, when that was `pinned` or `known` (`client.hostKey.status`), or
     * by `host`, a name you give it. Any other one has a share for each channel, and what all of these left unsettled counts in it: such a host could show another key
     * each time.
     * @param {import('./client.mjs').WshClient} client @param {{ host?: string }} [options]
     */
    async serve(client, { host } = {}) {
      const key = client.hostKey;
      const whose = host ?? (key?.status === 'pinned' || key?.status === 'known' ? key.fingerprint : UNKNOWN_HOST);
      if (typeof whose === 'string' ? !whose : whose !== UNKNOWN_HOST) throw new TypeError('http-fetch operator: host must be a text');
      const channel = await client.openRpc(HTTP_FETCH_PROTOCOL, { hold: true }); // the host may ask at once: nothing is dispatched before the handler is there
      answerOn(channel, whose);
      channel.release();
      return channel;
    },
    /** Answer on an rpc channel opened another way. Without `host` (see `serve`) the channel has a share of its own. */
    answer(channel, { host } = {}) { answerOn(channel, host ?? channel); },
    /** Requests being answered now. */
    get running() { return running(); },
    /** Requests that are over and still hold a place in `maxConcurrent`: a lookup or a `dial` they started has not settled. */
    get unsettled() { return unsettled(); },
  };
}
