/**
 * Wisp transports (wsh #363, spec/wisp-core.md section 5): message carriers with one small interface, so the session
 * (session.mjs) serves Wisp the same way over a WebSocket, an RTCDataChannel or a reliable byte stream.
 *
 *   {
 *     client,            // who is on the other end, as the carrier verified it: { kind: 'origin', origin, remoteAddress } | { kind: 'key', fingerprint }
 *     wispVersion,       // 2 or 1, when the carrier says (a WebSocket's subprotocol); else undefined
 *     maxMessageBytes,   // the largest message it carries; the session cuts DATA to fit
 *     highWater,         // bufferedAmount above which the session stops reading destinations
 *     send(frame), bufferedAmount, onDrain(cb), onMessage(cb), onClose(cb), close({ code, reason }),
 *     pauseReceive?(), resumeReceive?(),
 *   }
 *
 * Every message is exactly one Wisp frame. A byte stream gets a 4-byte big-endian length before each frame, because Wisp
 * frames carry no length of their own. Messages that arrive before the session listens are kept (up to 1 MiB, each counted as its
 * bytes and 512 more) and handed over in order.
 * Nothing here imports Node: the WebSocket adapter takes a `ws` socket the embedder already has.
 */

import { limitPongs } from './replies.mjs';

const KiB = 1024;
/** What may wait for a session that does not listen yet, each message counted as its bytes and `MESSAGE_COST` more. */
const MAX_EARLY_BYTES = 1024 * KiB;
const MESSAGE_COST = 512;
export const DEFAULT_MAX_MESSAGE_BYTES = 64 * KiB;
export const DEFAULT_HIGH_WATER = 1024 * KiB;

function checkSizes(who, { maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES, highWater = DEFAULT_HIGH_WATER, lowWater } = {}) {
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 64) throw new TypeError(`${who}: maxMessageBytes must be an integer of at least 64`);
  if (!Number.isInteger(highWater) || highWater < 1) throw new TypeError(`${who}: highWater must be a positive integer`);
  const low = lowWater ?? Math.floor(highWater / 2);
  if (!Number.isInteger(low) || low < 0 || low > highWater) throw new TypeError(`${who}: lowWater must be an integer from 0 to highWater`);
  return { maxMessageBytes, highWater, lowWater: low };
}

function checkClient(who, client) {
  if (client?.kind === 'origin' && typeof client.origin === 'string') return Object.freeze({ kind: 'origin', origin: client.origin, ...(client.remoteAddress ? { remoteAddress: String(client.remoteAddress) } : {}) });
  if (client?.kind === 'key' && typeof client.fingerprint === 'string') return Object.freeze({ kind: 'key', fingerprint: client.fingerprint });
  throw new TypeError(`${who}: client must be { kind: 'origin', origin } or { kind: 'key', fingerprint }, as the carrier verified it`);
}

const toBytes = (data) => {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (Array.isArray(data)) { // ws can hand a fragmented message over as a list of buffers
    const total = data.reduce((n, b) => n + b.byteLength, 0);
    const out = new Uint8Array(total);
    let at = 0;
    for (const b of data) { out.set(toBytes(b), at); at += b.byteLength; }
    return out;
  }
  return null;
};

/** The parts every adapter shares: handlers that may be set late, drain after high water, close once. */
function base(sizes, close) {
  const pending = [];
  let early = 0;
  let onMessage = null;
  const drainCbs = [];
  const closeCbs = [];
  let closedInfo = null;
  let high = false;
  return {
    sizes,
    deliver(frame) {
      if (closedInfo) return;
      if (onMessage) { onMessage(frame); return; }
      if (early > MAX_EARLY_BYTES) return;
      early += frame.byteLength + MESSAGE_COST;
      if (early > MAX_EARLY_BYTES) { pending.length = 0; close({ code: 1008, reason: 'too much before the session started' }); return; }
      pending.push(frame);
    },
    setOnMessage(cb) {
      onMessage = cb;
      while (pending.length && onMessage === cb && !closedInfo) cb(pending.shift());
    },
    onDrain(cb) { drainCbs.push(cb); },
    onClose(cb) { if (closedInfo) queueMicrotask(() => cb(closedInfo)); else closeCbs.push(cb); },
    /** Call after anything that may have changed bufferedAmount. */
    level(buffered) {
      if (buffered > sizes.highWater) high = true;
      else if (high && buffered <= sizes.lowWater) {
        high = false;
        for (const cb of drainCbs) { try { cb(); } catch { /* the session's */ } }
      }
    },
    closed(info = {}) {
      if (closedInfo) return false;
      closedInfo = Object.freeze({ code: info.code, reason: info.reason });
      pending.length = 0;
      for (const cb of closeCbs.splice(0)) { try { cb(closedInfo); } catch { /* the session's */ } }
      return true;
    },
    get isClosed() { return closedInfo !== null; },
  };
}

/**
 * A server-side `ws` WebSocket at the relay's path. `request` is the upgrade request: the `Origin` header and remote address
 * are the client (refuse an origin that is not admitted BEFORE the upgrade; see createWispRelay), and a
 * `Sec-WebSocket-Protocol` header means a Wisp v2 client, as wisp-js's own router decides. A text message ends the transport.
 *
 * @param {import('ws').WebSocket} ws
 * @param {{ request?: { headers: Record<string, string | string[] | undefined>, socket?: { remoteAddress?: string } }, client?: object, maxMessageBytes?: number, highWater?: number, lowWater?: number }} [options]
 */
export function websocketTransport(ws, options = {}) {
  const who = 'websocketTransport';
  if (!ws || typeof ws.send !== 'function' || typeof ws.on !== 'function') throw new TypeError(`${who}: a ws WebSocket is required`);
  const sizes = checkSizes(who, options);
  const req = options.request;
  const client = checkClient(who, options.client ?? {
    kind: 'origin',
    origin: typeof req?.headers?.origin === 'string' ? req.headers.origin : undefined,
    remoteAddress: req?.socket?.remoteAddress,
  });
  const b = base(sizes, (info) => transport.close(info));
  ws.binaryType = 'nodebuffer';
  const check = () => b.level(ws.bufferedAmount ?? 0);
  ws.on('message', (data, isBinary) => {
    if (isBinary === false) { transport.close({ code: 1003, reason: 'text message' }); return; }
    const bytes = toBytes(data);
    if (bytes) b.deliver(bytes);
  });
  ws.on('close', (code, reason) => b.closed({ code, reason: String(reason ?? '') }));
  ws.on('error', () => { /* 'close' follows */ });
  limitPongs(ws, () => transport.close({ code: 1008, reason: 'replies-not-read' }));
  let killTimer = null;
  const transport = {
    client,
    wispVersion: req?.headers?.['sec-websocket-protocol'] ? 2 : 1,
    maxMessageBytes: sizes.maxMessageBytes,
    highWater: sizes.highWater,
    get bufferedAmount() { return ws.bufferedAmount ?? 0; },
    send(frame) {
      if (b.isClosed || ws.readyState !== 1) return;
      ws.send(frame, { binary: true }, check);
      check();
    },
    onDrain: b.onDrain,
    onMessage: b.setOnMessage,
    onClose: b.onClose,
    close({ code = 1000, reason = '' } = {}) {
      if (killTimer) return;
      try { ws.close(code, String(reason).slice(0, 120)); } catch { try { ws.terminate?.(); } catch { /* gone */ } }
      killTimer = setTimeout(() => { try { ws.terminate?.(); } catch { /* gone */ } }, 1000);
      killTimer.unref?.();
    },
    pauseReceive() { ws.pause?.(); },
    resumeReceive() { ws.resume?.(); },
  };
  return transport;
}

/**
 * An RTCDataChannel (binary, reliable, ordered). `client` is the identity the peer connection was authenticated with
 * (normally `{ kind: 'key', fingerprint }`), supplied by the embedder: a data channel says nothing about who opened it.
 * `bufferedAmount` and `bufferedamountlow` gate relay to client; a data channel cannot pause its input, so CONTINUE and the
 * session's queue limit are the bound the other way. Frames sent before the channel opens wait for it.
 *
 * @param {RTCDataChannel} dc
 * @param {{ client: object, maxMessageBytes?: number, maxMessageSize?: number, highWater?: number, lowWater?: number }} options
 *   `maxMessageSize`: the SCTP transport's (`pc.sctp.maxMessageSize`), when known; the smaller of the two is used
 */
export function dataChannelTransport(dc, options = {}) {
  const who = 'dataChannelTransport';
  if (!dc || typeof dc.send !== 'function') throw new TypeError(`${who}: an RTCDataChannel is required`);
  const client = checkClient(who, options.client);
  const sctp = options.maxMessageSize;
  const sizes = checkSizes(who, { ...options, maxMessageBytes: Math.min(options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES, Number.isInteger(sctp) && sctp > 0 ? sctp : Infinity) });
  const b = base(sizes, (info) => transport.close(info));
  const listen = (type, fn) => {
    if (typeof dc.addEventListener === 'function') dc.addEventListener(type, fn);
    else dc[`on${type}`] = fn;
  };
  dc.binaryType = 'arraybuffer';
  try { dc.bufferedAmountLowThreshold = sizes.lowWater; } catch { /* read-only in some fakes */ }
  const waiting = [];
  listen('open', () => { for (const f of waiting.splice(0)) transport.send(f); });
  listen('message', (ev) => {
    if (typeof ev.data === 'string') { transport.close({ code: 1003, reason: 'text message' }); return; }
    const bytes = toBytes(ev.data);
    if (bytes) b.deliver(bytes);
  });
  listen('bufferedamountlow', () => b.level(dc.bufferedAmount ?? 0));
  listen('close', () => b.closed({ code: 1000, reason: 'data channel closed' }));
  listen('error', () => { /* 'close' follows */ });
  const transport = {
    client,
    wispVersion: undefined,
    maxMessageBytes: sizes.maxMessageBytes,
    highWater: sizes.highWater,
    get bufferedAmount() { return (dc.bufferedAmount ?? 0) + waiting.reduce((n, f) => n + f.byteLength, 0); },
    send(frame) {
      if (b.isClosed) return;
      if (dc.readyState === 'connecting') { waiting.push(frame); return; }
      if (dc.readyState !== 'open') return;
      try { dc.send(frame); } catch { transport.close({ code: 1011, reason: 'send failed' }); return; }
      b.level(dc.bufferedAmount ?? 0);
    },
    onDrain: b.onDrain,
    onMessage: b.setOnMessage,
    onClose: b.onClose,
    close({ code = 1000, reason = '' } = {}) {
      try { dc.close(); } catch { /* gone */ }
      b.closed({ code, reason }); // a data channel's own close event may never come for one closed locally
    },
  };
  return transport;
}

/**
 * Any reliable, ordered byte stream: a web `{ readable, writable }` pair (a wsh channel, a browsermesh protocol stream pair)
 * or a Node duplex (a TCP socket). Each frame travels as a 4-byte big-endian length and the frame; a length of 0 or above
 * `maxMessageBytes` ends the transport. `bufferedAmount` is the bytes handed to the stream and not yet written.
 *
 * @param {{ readable: ReadableStream<Uint8Array>, writable: WritableStream<Uint8Array> } | import('node:stream').Duplex} stream
 * @param {{ client: object, maxMessageBytes?: number, highWater?: number, lowWater?: number }} options
 */
export function framedStreamTransport(stream, options = {}) {
  const who = 'framedStreamTransport';
  const client = checkClient(who, options.client);
  const sizes = checkSizes(who, options);
  const b = base(sizes, (info) => transport.close(info));
  const web = stream && typeof stream.readable?.getReader === 'function' && typeof stream.writable?.getWriter === 'function';
  const node = !web && stream && typeof stream.write === 'function' && typeof stream.on === 'function';
  if (!web && !node) throw new TypeError(`${who}: a { readable, writable } pair of web streams or a Node duplex is required`);

  // Reading: lengths and frames out of the byte stream.
  let buf = new Uint8Array(0);
  const fail = (reason) => transport.close({ code: 1002, reason });
  const take = (chunk) => {
    if (b.isClosed) return;
    const bytes = toBytes(chunk);
    if (!bytes || bytes.byteLength === 0) return;
    const joined = new Uint8Array(buf.byteLength + bytes.byteLength);
    joined.set(buf, 0);
    joined.set(bytes, buf.byteLength);
    buf = joined;
    let at = 0;
    while (buf.byteLength - at >= 4) {
      const len = ((buf[at] << 24) >>> 0) + (buf[at + 1] << 16) + (buf[at + 2] << 8) + buf[at + 3];
      if (len === 0 || len > sizes.maxMessageBytes) { fail(`frame length ${len}`); return; }
      if (buf.byteLength - at - 4 < len) break;
      b.deliver(buf.slice(at + 4, at + 4 + len));
      at += 4 + len;
      if (b.isClosed) return;
    }
    buf = buf.slice(at);
  };

  let pending = 0; // bytes handed to the stream, not yet written
  let writer = null;
  let reader = null;
  let paused = false;
  let resumeRead = null;
  if (web) {
    writer = stream.writable.getWriter();
    reader = stream.readable.getReader();
    (async () => {
      try {
        for (;;) {
          if (paused) await new Promise((r) => { resumeRead = r; });
          const { value, done } = await reader.read();
          if (done) break;
          take(value);
        }
        b.closed({ code: 1000, reason: 'stream ended' });
      } catch (e) {
        b.closed({ code: 1006, reason: String(e?.message ?? e) });
      }
    })();
  } else {
    stream.on('data', take);
    stream.on('end', () => b.closed({ code: 1000, reason: 'stream ended' }));
    stream.on('close', () => b.closed({ code: 1006, reason: 'stream closed' }));
    stream.on('error', () => { /* 'close' follows */ });
  }

  const transport = {
    client,
    wispVersion: undefined,
    maxMessageBytes: sizes.maxMessageBytes,
    highWater: sizes.highWater,
    get bufferedAmount() { return node ? (stream.writableLength ?? 0) : pending; },
    send(frame) {
      if (b.isClosed) return;
      const out = new Uint8Array(4 + frame.byteLength);
      const n = frame.byteLength;
      out[0] = (n >>> 24) & 0xff; out[1] = (n >>> 16) & 0xff; out[2] = (n >>> 8) & 0xff; out[3] = n & 0xff;
      out.set(frame, 4);
      if (node) {
        stream.write(out, () => b.level(stream.writableLength ?? 0));
        b.level(stream.writableLength ?? 0);
        return;
      }
      pending += out.byteLength;
      b.level(pending);
      writer.write(out).then(() => { pending -= out.byteLength; b.level(pending); }, () => { pending -= out.byteLength; b.closed({ code: 1006, reason: 'write failed' }); });
    },
    onDrain: b.onDrain,
    onMessage: b.setOnMessage,
    onClose: b.onClose,
    close({ code = 1000, reason = '' } = {}) {
      if (b.isClosed) return;
      b.closed({ code, reason });
      if (node) { try { stream.end(); } catch { /* gone */ } setTimeout(() => { try { stream.destroy(); } catch { /* gone */ } }, 1000).unref?.(); return; }
      writer.close().catch(() => {});
      reader.cancel().catch(() => {});
    },
    pauseReceive() { paused = true; if (node) stream.pause(); },
    resumeReceive() {
      paused = false;
      if (node) stream.resume();
      const r = resumeRead; resumeRead = null; r?.();
    },
  };
  return transport;
}
