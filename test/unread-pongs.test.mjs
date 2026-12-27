// A WebSocket client that sends pings: each is answered by `ws` itself. One that reads its pongs is never cut, over TLS too, where the
// socket always has something left to send; one that does not read them is cut (`limitPongs`, and its copy in the pipe relay).
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import net from 'node:net';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { WebSocketServer, WebSocket } from 'ws';
import { createWshServer } from '@johnhenry/wsh/server';
import { createPipeRelay } from '@johnhenry/wsh/pipe-relay';
import { createRelayGuard, createWispServer, parseRelayPolicy, websocketTransport } from '../src/wisp.mjs';
import { CONFORMANCE_KEY as KEY } from '../src/testing.mjs';
import { generateSelfSignedCertificate } from '../src/server/self-signed.mjs';

const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const PINGS = 17_500; // more than the 16384 pongs that may wait
const AHEAD = 2_000; // far fewer than may wait; a small number makes hundreds of round trips behind compressed data, minutes on a busy machine

/** @returns {Promise<{ url: string, close(): Promise<void> }>} */
const servers = {
  async 'createWshServer().listen()'(tls) {
    const s = createWshServer({ auth: { authorizedKeys: '' }, tls });
    const { port } = await s.listen();
    return { url: `127.0.0.1:${port}/`, close: () => s.close() };
  },
  async 'the pipe relay'(tls) {
    const relay = createPipeRelay({ rendezvousTimeoutMs: 120_000 });
    const { port } = await relay.listen({ tls });
    return { url: `127.0.0.1:${port}/r/${'a'.repeat(32)}?role=host`, close: () => relay.close() };
  },
  // `ws` keeps pongs in a queue of its own while it compresses a message, where the socket does not know of them. The same data
  // again and again becomes a hundredth of its size: what waits looks far larger than what the client gets.
  async 'a Wisp carrier that compresses'(tls) {
    const srv = tls ? https.createServer(tls) : http.createServer();
    const wss = new WebSocketServer({ server: srv, perMessageDeflate: { threshold: 0 } });
    wss.on('connection', (ws, request) => {
      ws.on('error', () => {});
      websocketTransport(ws, { request, client: { kind: 'key', fingerprint: KEY } });
      // 20 MB that become 20 kB: a pong behind them ends far earlier than the queue made it look.
      ws.send(Buffer.alloc(20e6));
      const data = randomBytes(30_000);
      const more = () => { while (ws.readyState === 1 && ws.bufferedAmount < 1 << 18) ws.send(data); if (ws.readyState === 1) setTimeout(more, 10); };
      more();
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    return { url: `127.0.0.1:${srv.address().port}/`, async close() { for (const c of wss.clients) c.terminate(); srv.closeAllConnections(); await new Promise((r) => srv.close(r)); } };
  },
  async 'a Wisp session'(tls) {
    const guard = createRelayGuard(parseRelayPolicy({ version: 1, allowedKeys: [KEY] }).policy);
    const wisp = createWispServer({ guard, handshakeTimeoutMs: 120_000 });
    const srv = tls ? https.createServer(tls) : http.createServer();
    const wss = new WebSocketServer({ server: srv });
    wss.on('connection', (ws, request) => { wisp.serve(websocketTransport(ws, { request, client: { kind: 'key', fingerprint: KEY } })); });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    return { url: `127.0.0.1:${srv.address().port}/`, async close() { for (const c of wss.clients) c.terminate(); srv.closeAllConnections(); await new Promise((r) => srv.close(r)); } };
  },
};

describe('pings of a WebSocket client', () => {
  let tls; let own; let walks = 0;
  before(() => {
    const c = generateSelfSignedCertificate();
    tls = { cert: c.cert, key: c.privKey };
    // `ws` since 8.21 has a limit of its own on pongs that wait; without it is how older ones, which this package accepts, behave.
    own = Object.getOwnPropertyDescriptor(WebSocket.prototype, '_maxPendingAutoPongs');
    Object.defineProperty(WebSocket.prototype, '_maxPendingAutoPongs', { configurable: true, get: () => 0, set() {} });
    // `bytesWritten` of a socket reads this and walks over it: all that waits.
    Object.defineProperty(net.Socket.prototype, 'writableBuffer', { configurable: true, get() { walks++; return this._writableState?.getBuffer(); } });
  });
  after(() => { delete net.Socket.prototype.writableBuffer; if (own) Object.defineProperty(WebSocket.prototype, '_maxPendingAutoPongs', own); else delete WebSocket.prototype._maxPendingAutoPongs; });

  for (const [what, start] of Object.entries(servers)) {
    for (const scheme of ['ws', 'wss']) {
      const open = async () => {
        const server = await start(scheme === 'wss' ? tls : undefined);
        const c = new WebSocket(`${scheme}://${server.url}`, { rejectUnauthorized: false });
        c.on('error', () => {});
        let closed = null;
        c.on('close', (code) => { closed = code; });
        await new Promise((r) => c.on('open', r));
        return { server, c, get closed() { return closed; } };
      };

      it(`${what}, ${scheme}: a client that reads its pongs may send any number of pings`, { timeout: 120_000 }, async () => {
        const t = await open();
        try {
          let pongs = 0; let wake = () => {};
          t.c.on('pong', () => { pongs++; wake(); });
          t.c.on('close', () => wake());
          for (let i = 0; i < PINGS && t.closed === null; i++) { t.c.ping(); if (i - pongs > AHEAD) await new Promise((r) => { wake = r; }); }
          for (let i = 0; i < 12_000 && pongs < PINGS && t.closed === null; i++) await tick(5);
          assert.deepEqual([t.closed, pongs], [null, PINGS]);
        } finally { t.c.terminate(); await t.server.close(); }
      });

      it(`${what}, ${scheme}: a client that reads none is cut, and counting its pongs stays cheap`, { timeout: 120_000 }, async () => {
        const t = await open();
        try {
          t.c.pause();
          const big = Buffer.alloc(125);
          let n = 0;
          walks = 0;
          // Far more than may wait and what the system's own buffers take. A busy machine only makes this slower; the limit of the test ends it.
          while (n < 400_000 && t.c.readyState === 1) {
            for (let i = 0; i < 500; i++, n++) t.c.ping(big);
            while (t.c.bufferedAmount > 1e5 && t.c.readyState === 1) await tick(1);
            await tick();
          }
          if (t.c.readyState === 1) t.c.resume(); // a close frame may be behind the pongs
          for (let i = 0; i < 3000 && t.closed === null; i++) await tick(10);
          assert.notEqual(t.closed, null, `${n} pings and still open`);
          assert.ok(walks < 5000, `${walks} walks over what waits`); // none now; one for each ping made 12 to 70 thousand, and seconds of work
        } finally { t.c.terminate(); await t.server.close(); }
      });
    }
  }
});
