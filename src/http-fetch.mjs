/**
 * `@johnhenry/wsh/http-fetch` -- a host asks its operator for an HTTP request (#356): the asking side of the rpc protocol `http-fetch`
 * (spec/fetch-form.md).
 *
 * ```js
 * const web = createHttpFetch();
 * const host = await createPageHost({ window, relay, authorizedKeys, httpFetch: web });   // or createMemoryHost({ rpc: { 'http-fetch': web.handler } })
 * const response = await web.fetch('https://api.example/items', { headers: { accept: 'application/json' } });
 * ```
 *
 * An operator says that it is willing to fetch by opening the channel, and decides under its own rules what it fetches. Until one has, `fetch` refuses
 * with `no-operator`. **What comes back is the operator's word**: the operator is the HTTP client, reads both sides of every request (also of `https:`), and
 * nothing here can check that it asked the destination at all.
 *
 * Browser-safe: no Node built-in.
 */

import { RPC_ERROR } from './rpc.mjs';
import { FETCH_END_REASONS, FETCH_METHODS, FETCH_REFUSALS, FetchFormError, checkMethod, parseTarget, requestHeaders, responseHeaders } from './fetch-form.mjs';

/** The name of the rpc protocol, for a host's `rpc` option and an operator's `openRpc`. */
export const HTTP_FETCH_PROTOCOL = 'http-fetch';
/** The bytes of one response body taken when `maxResponseBytes` does not say. */
export const HTTP_FETCH_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

const MAX_CHUNK = 65536;
const NO_BODY = new Set([204, 205, 304]);
const REASON_PHRASE = /^[\t\x20-\x7e\x80-\xff]{0,256}$/;

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !ArrayBuffer.isView(v);

/**
 * Why a fetch did not give a response, or why its body ended early, in `code`: a refusal of spec/fetch-form.md section 6 (`no-grant`, `destination-refused`, ...,
 * with `addressClass`, `detail` or `budget` where the document gives one), a reason a body ended (`byte-budget`, `time-budget`, `idle`, `origin-error`), or
 * one of this side: `no-operator` (nobody opened the channel), `operator-left` (the channel closed before the end), `bad-answer` (the operator's answer is not the one the
 * document describes).
 */
export class HttpFetchError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{ addressClass?: string, detail?: string, budget?: string, cause?: unknown }} [extra]
   */
  constructor(code, message, { cause, ...extra } = {}) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = 'HttpFetchError';
    this.code = code;
    for (const k of ['addressClass', 'detail', 'budget']) if (extra[k] !== undefined) this[k] = extra[k];
  }
}

/** What the page passed as headers, as pairs; what cannot be a header is refused as the contract says. */
function headerPairs(headers) {
  try { return [...new Headers(headers ?? undefined)]; } catch (cause) { throw new HttpFetchError('bad-request', 'a header is not a name and a value of plain characters', { cause }); }
}

/** A body as bytes, and the content type it brings, by the platform's own rules for a `BodyInit`. */
async function readBody(body) {
  if (body === undefined || body === null) return {};
  if (typeof ReadableStream === 'function' && body instanceof ReadableStream) throw new TypeError('fetch: a stream is not taken as a body: the whole body travels in one message, so give it as text, bytes, a Blob or a form');
  const r = new Response(body);
  return { bytes: new Uint8Array(await r.arrayBuffer()), type: r.headers.get('content-type') };
}

/** An error response of the operator before any head: one of the contract's refusals, or an answer it does not describe. */
function refusalOf(e) {
  const reason = e?.data?.reason;
  if (e?.code === RPC_ERROR.UNAUTHORIZED && typeof reason === 'string' && Object.hasOwn(FETCH_REFUSALS, reason)) {
    const extra = {};
    for (const k of FETCH_REFUSALS[reason]) if (typeof e.data[k] === 'string') extra[k] = e.data[k].slice(0, 64);
    return new HttpFetchError(reason, `the operator refused the request: ${reason}${Object.values(extra).map((v) => ` (${v})`).join('')}`, { ...extra, cause: e });
  }
  return new HttpFetchError('bad-answer', `the operator failed the request: ${e?.message ?? e}`, { cause: e });
}

/** The first chunk, checked: the head of the response. Throws `bad-answer`. */
function readHead(chunk, method) {
  const bad = (what) => { throw new HttpFetchError('bad-answer', `the operator's answer is not a response: ${what}`); };
  const h = isObj(chunk) ? chunk.head : undefined;
  if (!isObj(h)) bad('its first chunk is not a head');
  if (!Number.isInteger(h.status) || h.status < 200 || h.status > 599) bad('the status is not one from 200 to 599');
  if (typeof h.statusText !== 'string' || !REASON_PHRASE.test(h.statusText)) bad('the status text');
  if (typeof h.redirected !== 'boolean') bad('`redirected`');
  if (!Array.isArray(h.headers) || !h.headers.every((p) => Array.isArray(p) && p.length === 2 && typeof p[0] === 'string' && typeof p[1] === 'string')) bad('the headers are not pairs');
  let url;
  try { url = parseTarget(h.url).href; } catch { bad('the final URL'); }
  // The list of section 4 again: an operator cannot add a header to it.
  return { status: h.status, statusText: h.statusText, headers: responseHeaders(h.headers), url, redirected: h.redirected, bodyless: method === 'HEAD' || NO_BODY.has(h.status) };
}

/** One request over one channel, to a `Response`. */
function ask(channel, params, { signal, maxResponseBytes }) {
  return new Promise((resolve, reject) => {
    let head = null;
    let received = 0;
    let stream = null; // the controller of the body, once there is one
    let over = false;
    const finish = (error) => {
      if (over) return;
      over = true;
      signal?.removeEventListener('abort', onAbort);
      if (!head) reject(error);
      else if (error) stream?.error(error);
      else stream?.close();
    };
    /** End it from this side: the operator stops, and whoever waits is told why. */
    const stop = (error) => { finish(error); call.cancel(); };
    const onAbort = () => stop(signal.reason);

    const onProgress = (chunk) => {
      if (over) return;
      try {
        if (!head) {
          const h = readHead(chunk, params.method);
          const body = h.bodyless ? null : new ReadableStream({ start(c) { stream = c; }, cancel() { over = true; signal?.removeEventListener('abort', onAbort); call.cancel(); } });
          const response = new Response(body, { status: h.status, statusText: h.statusText, headers: h.headers });
          Object.defineProperties(response, { url: { value: h.url }, redirected: { value: h.redirected } });
          head = h;
          resolve(response);
          return;
        }
        if (!(chunk instanceof Uint8Array) || chunk.length === 0 || chunk.length > MAX_CHUNK) throw new HttpFetchError('bad-answer', 'the operator sent a chunk that is not 1 to 65536 bytes of the body');
        if (head.bodyless) throw new HttpFetchError('bad-answer', 'the operator sent a body for a response that has none');
        received += chunk.length;
        if (received > maxResponseBytes) throw new HttpFetchError('byte-budget', `the response is larger than the ${maxResponseBytes} bytes this side takes`);
        stream.enqueue(chunk.slice());
      } catch (e) { stop(e); }
    };

    const call = channel.request('fetch', params, { onProgress });
    call.then((result) => {
      if (!head) finish(new HttpFetchError('bad-answer', 'the operator answered without a response'));
      else if (result?.bytes !== received) finish(new HttpFetchError('bad-answer', `the operator says the body has ${result?.bytes} bytes; ${received} came`));
      else finish();
    }, (e) => {
      if (over) return;
      if (e?.reason === 'message-too-large' && !head) finish(new HttpFetchError('budget-exceeded', 'the request does not fit one message of the channel', { budget: 'fetch-request-bytes', cause: e }));
      else if (channel.closed) finish(new HttpFetchError('operator-left', 'the operator closed the channel before the response ended', { cause: e }));
      else if (!head) finish(refusalOf(e));
      else if (FETCH_END_REASONS.includes(e?.data?.reason)) finish(new HttpFetchError(e.data.reason, `the body ended early: ${e.data.reason}`, { cause: e }));
      else finish(new HttpFetchError('bad-answer', `the operator failed the body: ${e?.message ?? e}`, { cause: e }));
    });
    if (signal?.aborted) onAbort();
    else signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * The asking side of `http-fetch`: `handler` for a host's `rpc` option (or the whole object for `createPageHost({ httpFetch })`), and `fetch`, which asks an operator
 * that opened the channel. Nothing is asked of anyone until `fetch` is called.
 *
 * @param {{ maxResponseBytes?: number }} [options] `maxResponseBytes` (8 MiB) bounds one response body, and so what a slow reader holds in memory
 * @returns {{
 *   handler: (channel: import('./rpc.mjs').RpcChannel, ctx?: { user?: string | null, fingerprint?: string | null }) => void,
 *   fetch: (url: string | URL, init?: object) => Promise<Response>,
 *   readonly operators: Array<{ username: string | null, fingerprint: string | null }>,
 * }}
 */
export function createHttpFetch({ maxResponseBytes = HTTP_FETCH_MAX_RESPONSE_BYTES } = {}) {
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) throw new TypeError('createHttpFetch: maxResponseBytes must be a positive whole number');
  /** Channels operators opened, oldest first. */
  const open = new Set();

  /** The host answers no request on this channel: it registers none. */
  const handler = (channel, ctx = {}) => {
    const entry = { channel, username: ctx.user ?? null, fingerprint: ctx.fingerprint ?? null };
    open.add(entry);
    const prior = channel.onClose;
    channel.onClose = (reason) => { open.delete(entry); try { prior?.(reason); } catch { /* theirs */ } };
  };

  const fetch = async (url, { method = 'GET', headers, body, redirect = 'follow', signal, operator } = {}) => {
    if (redirect !== 'follow' && redirect !== 'manual') throw new TypeError("fetch: redirect must be 'follow' or 'manual'");
    if (typeof url !== 'string' && !(url instanceof URL)) throw new TypeError('fetch: the URL must be a string or a URL');
    signal?.throwIfAborted();
    let params;
    try {
      const target = parseTarget(String(url));
      const verb = String(method).toUpperCase();
      const hasBody = body !== undefined && body !== null;
      checkMethod(verb, { allowed: FETCH_METHODS, body: hasBody }); // which of them are allowed is the operator's to say
      const pairs = headerPairs(headers).filter(([k]) => k !== 'content-length'); // the side that fetches counts the body it sends
      const { bytes, type } = await readBody(body);
      signal?.throwIfAborted();
      if (type && !pairs.some(([k]) => k === 'content-type')) pairs.push(['content-type', type]);
      params = { url: target.href, method: verb, headers: requestHeaders(pairs), redirect, ...(hasBody ? { body: bytes } : {}) };
    } catch (e) {
      throw e instanceof FetchFormError ? new HttpFetchError(e.code, e.message, { cause: e }) : e;
    }
    // The one that has been there longest: a later one does not take over by arriving.
    const entry = [...open].find((o) => !o.channel.closed && (operator === undefined || o.fingerprint === operator));
    if (!entry) throw new HttpFetchError('no-operator', operator === undefined ? 'no operator is connected that fetches for this host' : 'that operator is not connected, or does not fetch for this host');
    return ask(entry.channel, params, { signal, maxResponseBytes });
  };

  return {
    handler,
    fetch,
    get operators() { return [...open].map(({ username, fingerprint }) => ({ username, fingerprint })); },
  };
}
