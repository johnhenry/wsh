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
/** The largest header block of a response taken (spec section 5). */
const MAX_HEADER_BYTES = 16 * 1024;
/** A body is held in blocks of this many bytes, however small the pieces it comes in. */
const BLOCK = 65536;
/** How long a piece smaller than `BLOCK` waits for more before a waiting reader gets it, and what each piece handed over counts for at least: together
 *  they bound the objects a body can cost a reader that keeps every piece (`response.text()`). */
const GATHER_MS = 10;
const PIECE_COST = 256;
const MIN_PIECES_COST = 1024 * 1024; // a small `maxResponseBytes` is about bytes, not about pieces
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

/**
 * What the page passed as headers, as pairs; what cannot be a header is refused as the contract says. The platform's error is not kept: it quotes the
 * value, which may be a credential. Of several `authorization` the last one counts (the platform would join them).
 */
function headerPairs(headers) {
  if (headers === undefined || headers === null) return [];
  try {
    if (typeof headers !== 'object') throw new TypeError();
    const out = new Headers();
    for (const pair of typeof headers[Symbol.iterator] === 'function' ? headers : Object.entries(headers)) {
      if (typeof pair !== 'object') throw new TypeError();
      const parts = [...pair];
      if (parts.length !== 2) throw new TypeError();
      const [name, value] = parts;
      if (String(name).toLowerCase() === 'authorization') out.set(name, value);
      else out.append(name, value);
    }
    return [...out];
  } catch { throw new HttpFetchError('bad-request', 'a header is not a name and a value of plain characters'); }
}

/** Text the operator wrote, for one of our messages: short, on one line, nothing a terminal or a log would act on. */
const quoted = (text) => {
  const plain = String(text).slice(0, 1000).replace(/[\p{C}\p{Zl}\p{Zp}]+/gu, ' ').trim();
  return plain.length > 200 ? `${plain.slice(0, 200)}...` : plain;
};

/** A body as bytes, and the content type it brings, by the platform's own rules for a `BodyInit`. */
async function readBody(body) {
  if (body === undefined || body === null) return {};
  if (typeof ReadableStream === 'function' && body instanceof ReadableStream) throw new TypeError('fetch: a stream is not taken as a body: the whole body travels in one message, so give it as text, bytes, a Blob or a form');
  const r = new Response(body);
  return { bytes: new Uint8Array(await r.arrayBuffer()), type: r.headers.get('content-type') };
}

/** An error response of the operator before any head: one of the contract's refusals, or an answer it does not describe. Its text stays out of `cause`. */
function refusalOf(e) {
  const reason = e?.data?.reason;
  if (e?.code === RPC_ERROR.STREAM_LIMIT) return new HttpFetchError('budget-exceeded', 'the operator has as many requests of this host open as it takes', { budget: 'fetch-concurrent' });
  if (e?.code === RPC_ERROR.UNAUTHORIZED && typeof reason === 'string' && Object.hasOwn(FETCH_REFUSALS, reason)) {
    const extra = {};
    for (const k of FETCH_REFUSALS[reason]) if (typeof e.data[k] === 'string' && /^[a-z0-9-]{1,64}$/.test(e.data[k])) extra[k] = e.data[k];
    return new HttpFetchError(reason, `the operator refused the request: ${reason}${Object.values(extra).map((v) => ` (${v})`).join('')}`, extra);
  }
  return new HttpFetchError('bad-answer', `the operator failed the request: ${quoted(e?.message ?? e)}`);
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
  let headers;
  try { headers = responseHeaders(h.headers, { maxBytes: MAX_HEADER_BYTES }); } catch (e) { throw new HttpFetchError(e.code, e.message); }
  return { status: h.status, statusText: h.statusText, headers, url, redirected: h.redirected, bodyless: method === 'HEAD' || NO_BODY.has(h.status) };
}

/**
 * The body of a response, fed in pieces of any size. What nobody has read is held in blocks of `BLOCK` bytes; a reader that waits gets a piece once a
 * block is full or `GATHER_MS` after its first byte.
 * @param {{ cancel(): void, limit: number }} options `limit`: when the pieces handed over cost more than this, `push` throws `byte-budget`
 */
function gather({ cancel, limit }) {
  let controller;
  const blocks = [];
  let used = 0; // bytes in the last block
  let wanted = false;
  let timer = null;
  let cost = 0;
  const give = () => {
    clearTimeout(timer);
    timer = null;
    wanted = false;
    const full = blocks.length > 1 || used === BLOCK;
    const piece = full ? blocks.shift() : blocks.shift().slice(0, used);
    if (!blocks.length) used = 0;
    cost += Math.max(piece.length, PIECE_COST);
    controller.enqueue(piece);
  };
  /** Hand over what a waiting reader may have. */
  const offer = () => {
    if (!wanted || !blocks.length) return;
    if (blocks.length > 1 || used === BLOCK) give();
    else timer ??= setTimeout(() => { if (wanted && blocks.length) give(); }, GATHER_MS);
  };
  let closing = false;
  let ended = false;
  const finish = () => { if (ended || blocks.length) return; ended = true; controller.close(); };
  const stream = new ReadableStream({
    start(c) { controller = c; },
    pull() {
      wanted = true;
      if (!closing) { offer(); return; }
      if (blocks.length) give();
      finish();
    },
    cancel() { clearTimeout(timer); blocks.length = 0; cancel(); },
  }, { highWaterMark: 0 });
  return {
    stream,
    push(bytes) {
      if (cost > limit) throw new HttpFetchError('byte-budget', 'the response came in too many small pieces');
      for (let at = 0; at < bytes.length;) {
        if (!blocks.length || used === BLOCK) { blocks.push(new Uint8Array(BLOCK)); used = 0; }
        const n = Math.min(BLOCK - used, bytes.length - at);
        blocks.at(-1).set(bytes.subarray(at, at + n), used);
        used += n;
        at += n;
      }
      offer();
    },
    close() {
      closing = true;
      clearTimeout(timer);
      if (wanted && blocks.length) give();
      finish();
    },
    error(e) { clearTimeout(timer); blocks.length = 0; controller.error(e); },
  };
}

/** One request over one channel, to a `Response`. */
function ask(channel, params, { signal, maxResponseBytes }) {
  return new Promise((resolve, reject) => {
    let head = null;
    let received = 0;
    let body = null; // where the body goes, once there is one
    let over = false;
    const finish = (error) => {
      if (over) return;
      over = true;
      signal?.removeEventListener('abort', onAbort);
      if (!head) reject(error);
      else if (error) body?.error(error);
      else body?.close();
    };
    /** End it from this side: the operator stops, and whoever waits is told why. */
    const stop = (error) => { finish(error); call.cancel(); };
    const onAbort = () => stop(signal.reason);

    const onProgress = (chunk) => {
      if (over) return;
      try {
        if (!head) {
          const h = readHead(chunk, params.method);
          if (!h.bodyless) body = gather({ limit: Math.max(maxResponseBytes, MIN_PIECES_COST), cancel() { over = true; signal?.removeEventListener('abort', onAbort); call.cancel(); } });
          const response = new Response(body?.stream ?? null, { status: h.status, statusText: h.statusText, headers: h.headers });
          Object.defineProperties(response, { url: { value: h.url }, redirected: { value: h.redirected } });
          head = h;
          resolve(response);
          return;
        }
        if (!(chunk instanceof Uint8Array) || chunk.length === 0 || chunk.length > MAX_CHUNK) throw new HttpFetchError('bad-answer', 'the operator sent a chunk that is not 1 to 65536 bytes of the body');
        if (head.bodyless) throw new HttpFetchError('bad-answer', 'the operator sent a body for a response that has none');
        received += chunk.length;
        if (received > maxResponseBytes) throw new HttpFetchError('byte-budget', `the response is larger than the ${maxResponseBytes} bytes this side takes`);
        body.push(chunk);
      } catch (e) { stop(e); }
    };

    const before = channel.pendingCount;
    const call = channel.request('fetch', params, { onProgress });
    const sent = channel.pendingCount > before; // false: it did not fit a message, and the error is this side's own
    call.then((result) => {
      if (!head) finish(new HttpFetchError('bad-answer', 'the operator answered without a response'));
      else if (result?.bytes !== received) finish(new HttpFetchError('bad-answer', `the operator says the body has ${result?.bytes} bytes; ${received} came`));
      else finish();
    }, (e) => {
      if (over) return;
      if (!sent && e?.reason === 'message-too-large') finish(new HttpFetchError('budget-exceeded', 'the request does not fit one message of the channel', { budget: 'fetch-request-bytes' }));
      else if (channel.closed) finish(new HttpFetchError('operator-left', 'the operator closed the channel before the response ended'));
      else if (!head) finish(refusalOf(e));
      else if (FETCH_END_REASONS.includes(e?.data?.reason)) finish(new HttpFetchError(e.data.reason, `the body ended early: ${e.data.reason}`));
      else finish(new HttpFetchError('bad-answer', `the operator failed the body: ${quoted(e?.message ?? e)}`));
    });
    if (signal?.aborted) onAbort();
    else signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * The asking side of `http-fetch`: `handler` for a host's `rpc` option (or the whole object for `createPageHost({ httpFetch })`), and `fetch`, which asks an operator
 * that opened the channel. Nothing is asked of anyone until `fetch` is called.
 *
 * @param {{ maxResponseBytes?: number }} [options] `maxResponseBytes` (8 MiB) bounds one response body, and what is held of it for a
 *   slow reader: at most that many bytes, in blocks of 64 KiB, however small the pieces it comes in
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
    if (channel.closed) return; // it will not say so again
    const entry = { channel, username: ctx.user ?? null, fingerprint: ctx.fingerprint ?? null };
    open.add(entry);
    const prior = channel.onClose;
    channel.onClose = (reason) => { open.delete(entry); try { prior?.(reason); } catch { /* theirs */ } };
  };

  const fetch = async (url, init) => {
    const { method = 'GET', headers, body, redirect = 'follow', signal, operator } = init ?? {};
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
