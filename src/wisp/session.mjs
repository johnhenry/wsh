/**
 * The Wisp session (wsh #363, spec/wisp-core.md section 7): serve the Wisp protocol over one transport, through a guard.
 *
 *   const server = createWispServer({ guard });
 *   const { reason } = await server.serve(transport);   // admits, handshakes, serves until either side ends
 *
 * The frames are frames.mjs's: no package is needed. Here are the handshake, the stream table, flow control, close reasons, and
 * the calls into the guard. The session never decides policy: every stream goes through `connection.openStream`, every byte
 * through `lease.account`.
 *
 * Flow control. Relay to client: destination sockets are read only while the transport's `bufferedAmount` is at or below
 * its `highWater`; above it every TCP socket of the connection is paused until the transport drains. Client to relay: Wisp
 * CONTINUE, counted in frames: each TCP stream may have `bufferFrames` DATA frames waiting for its destination; a frame is
 * consumed when the destination's write completes, and a CONTINUE goes out once half the grant is consumed. A client that
 * sends more than the protocol could have allowed it (the first grant plus every CONTINUE's figure: a CONTINUE can cross
 * frames already on the way) gets its stream closed (0x49). That allowance grows with every CONTINUE a slow client does not
 * use up, so it is capped: no more frames than could wait within `maxQueuedBytes` anyway. A destination that stops reading
 * stops the CONTINUEs and so the client; a connection whose waiting bytes pass `maxQueuedBytes` is ended whatever the client
 * does. A waiting frame counts as `FRAME_COST` bytes more than its data, so frames without data count too.
 */

import { WISP_CLOSE, RelayRefusal } from './guard.mjs';
import {
  WISP_FRAME, WISP_STREAM, WISP_EXTENSION, WISP_HEADER_BYTES, parseWispFrame,
  encodeWispClose, encodeWispContinue, encodeWispData, encodeWispInfo,
} from './frames.mjs';

/** What a frame that waits costs beside its data: its objects here and in the socket's queue. */
const FRAME_COST = 512;
const TYPES = { [WISP_STREAM.TCP]: 'tcp', [WISP_STREAM.UDP]: 'udp' };

/**
 * @param {object} options
 * @param {ReturnType<import('./guard.mjs').createRelayGuard>} options.guard required: there is no relay without one
 * @param {number} [options.bufferFrames=32] DATA frames a client may send per TCP stream before the next CONTINUE
 * @param {number} [options.maxQueuedBytes=8388608] bytes waiting for destinations over a whole connection; each waiting DATA frame counts as its data and 512 bytes more
 * @param {number} [options.handshakeTimeoutMs=10000] how long a v2 client has to answer INFO
 * @param {number} [options.version] 2 or 1 for every transport that does not say (a WebSocket says, by its subprotocol); default 2
 * @param {boolean} [options.requireUdpExtension=false] v2: refuse UDP streams (0x48, counted as `udpNotNegotiated`) from a client whose INFO did not list the UDP extension
 * @param {(event: object) => void} [options.onEvent] connections and protocol errors (the guard reports streams)
 */
export function createWispServer(options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('createWispServer: options must be an object');
  const { guard, bufferFrames = 32, maxQueuedBytes = 8 * 1024 * 1024, handshakeTimeoutMs = 10_000, version: defaultVersion = 2, requireUdpExtension = false, onEvent } = options;
  if (!guard || typeof guard.connect !== 'function') throw new TypeError('createWispServer: a guard (createRelayGuard) is required');
  if (!Number.isInteger(bufferFrames) || bufferFrames < 2 || bufferFrames > 65535) throw new TypeError('createWispServer: bufferFrames must be an integer from 2 to 65535');
  if (!Number.isInteger(maxQueuedBytes) || maxQueuedBytes < 1024) throw new TypeError('createWispServer: maxQueuedBytes must be an integer of at least 1024');
  if (!Number.isFinite(handshakeTimeoutMs) || handshakeTimeoutMs <= 0) throw new TypeError('createWispServer: handshakeTimeoutMs must be a positive number');
  if (defaultVersion !== 1 && defaultVersion !== 2) throw new TypeError('createWispServer: version must be 1 or 2');
  if (typeof requireUdpExtension !== 'boolean') throw new TypeError('createWispServer: requireUdpExtension must be true or false');
  if (onEvent !== undefined && typeof onEvent !== 'function') throw new TypeError('createWispServer: onEvent must be a function');

  /** The most DATA frames a client may be owed: more could not wait here. Far above what a client that follows the protocol has on the way. */
  const maxOwed = Math.max(4 * bufferFrames, Math.floor(maxQueuedBytes / FRAME_COST));
  const live = new Set();
  const stats = { connections: 0, served: 0, ignoredData: 0, protocolErrors: 0, droppedDatagrams: 0, grantExceeded: 0, udpNotNegotiated: 0 };
  const emit = (event) => {
    if (!onEvent) return;
    try { onEvent(Object.freeze(event)); } catch { /* an observer's error is not the server's */ }
  };

  async function serve(transport, { version } = {}) {
    for (const m of ['send', 'onMessage', 'onClose', 'onDrain', 'close']) {
      if (typeof transport?.[m] !== 'function') throw new TypeError(`serve: the transport has no ${m}()`);
    }
    const v = version ?? transport.wispVersion ?? defaultVersion;
    if (v !== 1 && v !== 2) throw new TypeError('serve: version must be 1 or 2');
    const admitted = guard.connect(transport.client);
    if (!admitted.ok) {
      transport.close({ code: 1008, reason: admitted.reason });
      return { reason: admitted.reason };
    }
    stats.served++;
    return run(transport, admitted.connection, v);
  }

  function run(transport, conn, version) {
    const maxData = Math.max(1, transport.maxMessageBytes - WISP_HEADER_BYTES);
    const highWater = transport.highWater ?? 1024 * 1024;
    const streams = new Map();
    let phase = version === 2 ? 'info' : 'open';
    let udpRefused = false; // v2 with requireUdpExtension: the client's INFO did not list UDP
    let ended = null;
    let queuedBytes = 0;
    let readingPaused = false;
    let inputPaused = false;
    let handshakeTimer = null;
    let resolveEnd;
    const done = new Promise((r) => { resolveEnd = r; });
    const record = { client: conn.client, version, streams };
    live.add(record);
    stats.connections++;
    emit({ type: 'connection', client: conn.client, version });

    const send = (bytes) => { if (!ended) transport.send(bytes); };
    const sendClose = (id, reason) => send(encodeWispClose(id, reason));
    const sendContinue = (id, n) => send(encodeWispContinue(id, n));
    const sendData = (id, bytes) => {
      for (let at = 0; at < bytes.byteLength; at += maxData) {
        send(encodeWispData(id, bytes.subarray(at, Math.min(at + maxData, bytes.byteLength))));
      }
      if (!readingPaused && transport.bufferedAmount > highWater) pauseReading();
    };

    function pauseReading() {
      readingPaused = true;
      for (const s of streams.values()) if (s.type === 'tcp' && s.socket) s.socket.pause?.();
    }
    let turn = 0;
    transport.onDrain(() => {
      if (!readingPaused || ended) return;
      readingPaused = false;
      const list = [...streams.values()].filter((s) => s.type === 'tcp' && s.socket);
      if (list.length === 0) return;
      turn = (turn + 1) % list.length; // round-robin: a different stream goes first each time
      for (let i = 0; i < list.length; i++) list[(turn + i) % list.length].socket.resume?.();
    });

    const protocolError = (why) => {
      stats.protocolErrors++;
      emit({ type: 'protocol-error', client: conn.client, why });
      end(why, 1002);
    };

    function queueChanged() {
      if (queuedBytes > maxQueuedBytes * (transport.pauseReceive ? 2 : 1)) { end('max-queued-bytes', 1008); return; }
      if (!transport.pauseReceive) return;
      if (!inputPaused && queuedBytes >= maxQueuedBytes) { inputPaused = true; transport.pauseReceive(); }
      else if (inputPaused && queuedBytes < maxQueuedBytes / 2) { inputPaused = false; transport.resumeReceive?.(); }
    }

    function closeStream(s, code, reason) {
      if (s.state === 'closed') return;
      const wasOpen = s.state === 'open';
      s.state = 'closed';
      streams.delete(s.id);
      if (code !== null && code !== undefined) sendClose(s.id, code);
      queuedBytes -= s.queuedBytes;
      s.queuedBytes = 0;
      s.pending.length = 0;
      const sock = s.socket;
      if (sock) {
        if (s.type === 'tcp') {
          if (reason === 'client-closed' && wasOpen && typeof sock.end === 'function') {
            try { sock.end(); } catch { /* gone */ }
            const t = setTimeout(() => destroy(sock), 2000);
            t.unref?.();
          } else destroy(sock);
        } else {
          try { sock.close(); } catch { /* gone */ }
        }
      }
      s.lease?.release(reason);
      queueChanged();
    }

    function write(s, bytes) {
      if (!s.lease.account('up', bytes.byteLength)) return; // the byte cap: the connection is ending
      if (s.type === 'udp') {
        s.queuedBytes -= bytes.byteLength + FRAME_COST;
        queuedBytes -= bytes.byteLength + FRAME_COST;
        try { s.socket.send(bytes); } catch { /* closed */ }
        return;
      }
      const n = bytes.byteLength + FRAME_COST;
      s.socket.write(bytes, () => {
        if (s.state === 'closed') return;
        s.queuedFrames--;
        s.queuedBytes -= n;
        queuedBytes -= n;
        s.consumed++;
        if (s.consumed >= bufferFrames / 2) {
          s.consumed = 0;
          // Never below zero: frames a client sent under earlier grants can still be waiting here, and a negative figure would
          // go out as a u32 near 2^32, an unlimited grant. With none to give, the next CONTINUE comes as the queue drains.
          const grant = Math.max(0, bufferFrames - s.queuedFrames);
          if (grant > 0) {
            s.limit = Math.min(s.limit + grant, s.received + maxOwed);
            sendContinue(s.id, grant);
          }
          s.lease.touch();
        }
        queueChanged();
      });
    }

    function attach(s, lease) {
      s.lease = lease;
      s.socket = lease.socket;
      s.state = 'open';
      lease.onEnd(({ reason, closeCode }) => closeStream(s, closeCode, reason));
      if (s.state === 'closed') return; // the guard or the embedder ended it before it got here
      const sock = s.socket;
      if (s.type === 'tcp') {
        sock.on('data', (chunk) => {
          if (s.state !== 'open') return;
          const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
          if (!lease.account('down', bytes.byteLength)) return;
          sendData(s.id, bytes);
        });
        sock.on('end', () => closeStream(s, WISP_CLOSE.voluntary, 'remote-closed'));
        sock.on('close', (hadError) => closeStream(s, hadError ? WISP_CLOSE.networkError : WISP_CLOSE.voluntary, hadError ? 'network-error' : 'remote-closed'));
        sock.on('error', () => { /* 'close' follows */ });
        if (readingPaused) sock.pause?.();
      } else {
        sock.on('message', (msg) => {
          if (s.state !== 'open') return;
          const bytes = msg instanceof Uint8Array ? msg : new Uint8Array(msg);
          if (transport.bufferedAmount > highWater) { stats.droppedDatagrams++; lease.touch(); return; } // UDP: dropped, not queued
          if (!lease.account('down', bytes.byteLength)) return;
          sendData(s.id, bytes);
        });
        sock.on('close', () => closeStream(s, WISP_CLOSE.voluntary, 'remote-closed'));
        sock.on('error', () => { /* 'close' follows */ });
      }
      for (const bytes of s.pending.splice(0)) { if (s.state === 'closed') return; write(s, bytes); }
    }

    function connect(id, frame) {
      const type = TYPES[frame.streamType] ?? `type-${frame.streamType}`;
      const s = { id, type, state: 'opening', lease: null, socket: null, pending: [], queuedFrames: 0, queuedBytes: 0, consumed: 0, received: 0, limit: bufferFrames };
      streams.set(id, s);
      conn.openStream({ type, host: frame.host, port: frame.port }).then((lease) => {
        if (s.state === 'closed' || ended) { destroy(lease.socket); lease.release('closed'); return; }
        attach(s, lease);
      }, (e) => {
        if (s.state === 'closed') return;
        closeStream(s, e instanceof RelayRefusal ? e.closeCode : WISP_CLOSE.networkError, e?.reason ?? 'error');
      });
    }

    function data(s, bytes) {
      if (s.type === 'tcp') {
        s.queuedFrames++;
        s.received++;
        // `limit` is the most DATA frames a client that follows the protocol can have sent: a client resets its count to each
        // CONTINUE's figure on arrival, while frames it sent before are still on the way, so each CONTINUE adds its figure (up to `maxOwed`).
        // More than that is a client ignoring its grant.
        if (s.received > s.limit) { stats.grantExceeded++; closeStream(s, WISP_CLOSE.throttled, 'grant-exceeded'); return; }
      } else if (s.state === 'opening' && s.pending.length >= bufferFrames) { stats.droppedDatagrams++; return; }
      s.queuedBytes += bytes.byteLength + FRAME_COST;
      queuedBytes += bytes.byteLength + FRAME_COST;
      queueChanged();
      if (ended || s.state === 'closed') return;
      if (s.state === 'opening') s.pending.push(bytes); else write(s, bytes);
    }

    function onFrame(bytes) {
      if (ended) return;
      conn.frame();
      if (bytes.byteLength > transport.maxMessageBytes) { protocolError('message too large'); return; }
      let f;
      try { f = parseWispFrame(bytes); } catch { protocolError(phase === 'info' && bytes[0] === WISP_FRAME.INFO ? 'malformed INFO' : 'malformed frame'); return; }
      if (phase === 'info') {
        if (f.type !== WISP_FRAME.INFO) { protocolError('expected INFO'); return; }
        clearTimeout(handshakeTimer);
        udpRefused = requireUdpExtension && !f.extensions.some((e) => e.id === WISP_EXTENSION.UDP);
        phase = 'open';
        sendContinue(0, bufferFrames);
        return;
      }
      if (f.streamId === 0) { protocolError(`frame type ${f.type} on stream 0`); return; }
      const s = streams.get(f.streamId);
      switch (f.type) {
        case WISP_FRAME.CONNECT:
          if (s) { protocolError('CONNECT for an open stream'); return; }
          if (udpRefused && f.streamType === WISP_STREAM.UDP) { stats.udpNotNegotiated++; sendClose(f.streamId, WISP_CLOSE.hostBlocked); return; }
          connect(f.streamId, f);
          return;
        case WISP_FRAME.DATA:
          if (!s) { stats.ignoredData++; return; }
          data(s, new Uint8Array(f.data)); // a copy: it waits for its destination, and the carrier may reuse its buffer
          return;
        case WISP_FRAME.CLOSE:
          if (s) closeStream(s, null, 'client-closed');
          return;
        case WISP_FRAME.CONTINUE:
          protocolError('CONTINUE from the client');
          return;
        default:
          protocolError(`frame type ${f.type}`);
      }
    }

    function end(reason, code = 1000) {
      if (ended) return;
      ended = reason;
      clearTimeout(handshakeTimer);
      for (const s of [...streams.values()]) closeStream(s, null, reason);
      conn.close(reason);
      live.delete(record);
      stats.connections--;
      transport.close({ code, reason });
      emit({ type: 'connection-ended', client: conn.client, reason });
      resolveEnd({ reason });
    }

    // The guard ends the connection: kill, the byte cap, the idle cut, a withdrawn policy. Its streams got their CLOSE first.
    conn.onEnd(({ reason, code }) => end(reason, code ?? 1000));
    transport.onClose((info) => end(ended ?? 'transport-closed', info?.code));

    if (version === 2) {
      send(encodeWispInfo({ extensions: guard.udpAvailable ? [{ id: WISP_EXTENSION.UDP }] : [] }));
      handshakeTimer = setTimeout(() => protocolError('handshake timed out'), handshakeTimeoutMs);
      handshakeTimer.unref?.();
    } else {
      sendContinue(0, bufferFrames);
    }
    transport.onMessage(onFrame);
    return done;
  }

  return {
    serve,
    counters: () => ({ ...stats }),
    get connections() { return live.size; },
  };
}

function destroy(sock) {
  try { if (typeof sock?.destroy === 'function') sock.destroy(); else sock?.close?.(); } catch { /* gone */ }
}
