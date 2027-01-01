// test/wisp-session.test.mjs -- the Wisp core's session (wsh #363, spec/wisp-core.md sections 5, 7 and 9): interoperability
// with wisp-js's own client (v2 and v1, 4 MiB each way over a real loopback WebSocket, every byte checked), the frames as
// wisp-js parses them, flow control both ways (CONTINUE counted when the destination's write completes, a client beyond its
// grant, the queue limit, a client that stops reading), and robustness (random and truncated frames, text, a client
// CONTINUE, a frame on stream 0, a handshake that never finishes).
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { Duplex } from 'node:stream';
import http from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { WebSocketServer } from 'ws';
import { client as wispClient, packet as wispPacket } from '@mercuryworkshop/wisp-js/client';

const { ClientConnection } = wispClient;
import {
  createRelayGuard, createWispServer, websocketTransport, dataChannelTransport, framedStreamTransport, WISP_CLOSE,
  WISP_FRAME, WISP_STREAM, parseWispFrame, encodeWispClose, encodeWispConnect, encodeWispData, encodeWispInfo,
} from '../src/wisp.mjs';
import { createFakeNetwork, wispTestClient, CONFORMANCE_KEY as KEY } from '../src/testing.mjs';
import { fakeDataChannelPair, webStreamPair } from './helpers/wisp-fakes.mjs';

const ORIGIN = 'https://app.example';
const PUBLIC = '93.184.216.34';
const doc = (more = {}) => ({ version: 1, allowedOrigins: [ORIGIN], allowedKeys: [KEY], ...more });
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const sha = (b) => createHash('sha256').update(b).digest('hex');

describe('interoperability with wisp-js\'s client over a real WebSocket', () => {
  let echo; let echoPort; let server; let url; let guard;
  before(async () => {
    echo = net.createServer((s) => { s.on('error', () => {}); s.pipe(s); });
    await new Promise((r) => echo.listen(0, '127.0.0.1', r));
    echoPort = echo.address().port;
    guard = createRelayGuard(doc({ caps: { bytesPerConnection: 1 << 30 } }), {
      lookup: async () => [{ address: PUBLIC }],
      dial: () => new Promise((resolve, reject) => { const s = net.connect(echoPort, '127.0.0.1'); s.once('connect', () => resolve(s)); s.once('error', reject); }),
    });
    const wisp = createWispServer({ guard });
    const wss = new WebSocketServer({ noServer: true });
    server = http.createServer();
    // wisp-js's client sends no Origin header, so this test server supplies the client identity itself.
    server.on('upgrade', (req, sock, head) => wss.handleUpgrade(req, sock, head, (ws) => {
      wisp.serve(websocketTransport(ws, { request: req, client: { kind: 'origin', origin: ORIGIN } })).catch(() => {});
    }));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    url = `ws://127.0.0.1:${server.address().port}/wisp/`;
  });
  after(async () => {
    guard.kill('done');
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
    echo.closeAllConnections?.();
    await new Promise((r) => echo.close(r));
  });

  for (const version of [2, 1]) {
    it(`v${version}: 4 MiB each way through one stream, every byte checked`, async () => {
      const conn = new ClientConnection(url, { wisp_version: version });
      await new Promise((resolve, reject) => { conn.onopen = resolve; conn.onerror = reject; setTimeout(() => reject(new Error('no open')), 5000); });
      const stream = conn.create_stream('echo.test', 443);
      const total = 4 * 1024 * 1024;
      const payload = randomBytes(total);
      const got = [];
      let received = 0;
      const done = new Promise((resolve, reject) => {
        stream.onmessage = (d) => { got.push(Buffer.from(d)); received += d.byteLength; if (received >= total) resolve(); };
        stream.onclose = (reason) => reject(new Error(`closed early: ${reason}`));
        setTimeout(() => reject(new Error(`${received} of ${total} bytes in time`)), 30_000);
      });
      for (let at = 0; at < total; at += 16 * 1024) stream.send(new Uint8Array(payload.subarray(at, at + 16 * 1024)));
      await done;
      assert.equal(sha(Buffer.concat(got)), sha(payload));
      stream.close(WISP_CLOSE.voluntary);
      conn.ws.close();
    });
  }
});

/** A core relay over a fake data channel pair, with the kit's client on the other end. */
async function dcRelay(policy = doc(), { dial, transport = {}, server: serverOptions = {}, version = 2 } = {}) {
  const network = createFakeNetwork();
  const guard = createRelayGuard(policy, { lookup: network.lookup, dial: dial ?? network.dial, dialUdp: network.dialUdp, clock: network.clock });
  const server = createWispServer({ guard, ...serverOptions });
  const [srv, cli] = fakeDataChannelPair();
  const t = dataChannelTransport(srv, { client: { kind: 'key', fingerprint: KEY }, ...transport });
  const ended = server.serve(t, { version });
  const raw = [];
  const pipe = {
    send: (b) => { if (cli.readyState === 'open') cli.send(b); else cli.addEventListener('open', () => cli.send(b)); },
    onMessage: (cb) => cli.addEventListener('message', (e) => { const b = new Uint8Array(e.data); raw.push(b); cb(b); }),
    onClose: (cb) => cli.addEventListener('close', () => cb({})),
    close: () => cli.close(),
  };
  const c = wispTestClient(pipe);
  return { network, guard, server, srv, cli, c, ended, raw, pipe };
}

/** A destination socket whose writes never complete: a destination that stopped reading. */
function stuckSocket() {
  const handlers = {};
  return {
    writes: 0,
    on(t, f) { (handlers[t] ??= []).push(f); return this; },
    write() { this.writes++; return false; },
    pause() {}, resume() {}, end() {}, destroy() { for (const f of handlers.close ?? []) f(false); },
  };
}

describe('the frames, as wisp-js parses them', () => {
  it('every frame the core sends parses with wisp-js\'s WispPacket.parse_all', async () => {
    const { c, raw, cli } = await dcRelay(doc({ udp: true }));
    await c.ready();
    c.connect(1, 'public.test', 443);
    c.data(1, 'x'.repeat(100));
    await c.read(1, 100);
    c.connect(2, 'private.test', 443);
    await c.closeOf(2);
    const names = raw.map((b) => wispPacket.WispPacket.parse_all(new wispPacket.WispBuffer(b)).payload.constructor.name);
    assert.deepEqual([...new Set(names)].sort(), ['CLOSE', 'CONTINUE', 'DATA', 'INFO']);
    cli.close();
  });

  it('DATA is cut to the carrier\'s message size (a data channel\'s SCTP maxMessageSize)', async () => {
    const { c, raw, cli } = await dcRelay(doc(), { transport: { maxMessageSize: 1024 } });
    await c.ready();
    c.connect(1, 'public.test', 443);
    const big = 'z'.repeat(1000);
    for (let i = 0; i < 5; i++) c.data(1, big);
    await c.read(1, 5000);
    assert.ok(raw.every((b) => b.byteLength <= 1024), `largest frame ${Math.max(...raw.map((b) => b.byteLength))}`);
    cli.close();
  });
});

describe('flow control', () => {
  it('client to relay: a CONTINUE goes out after half the grant is written, saying what is left', async () => {
    const { c, cli } = await dcRelay(doc(), { server: { bufferFrames: 8 } });
    const first = await c.ready();
    assert.equal(first.remaining, 8, 'the connection-wide CONTINUE grants bufferFrames');
    c.connect(1, 'public.test', 443);
    for (let i = 0; i < 4; i++) c.data(1, `frame ${i}`);
    const cont = await c.next((p) => p.type === 0x03 && p.id === 1);
    assert.ok(cont.remaining >= 4 && cont.remaining <= 8, String(cont.remaining));
    cli.close();
  });

  it('a destination that stops reading stops the CONTINUEs, and a client beyond its grant gets 0x49', async () => {
    const sock = stuckSocket();
    const { c, cli } = await dcRelay(doc(), { dial: async () => sock, server: { bufferFrames: 8 } });
    await c.ready();
    c.connect(1, 'public.test', 443);
    for (let i = 0; i < 8; i++) c.data(1, 'x');
    await tick(30);
    assert.equal(c.packets.filter((p) => p.type === 0x03 && p.id === 1).length, 0, 'no CONTINUE while nothing is written');
    assert.equal(c.packets.some((p) => p.type === 0x04 && p.id === 1), false, 'the whole grant is fine');
    c.data(1, 'one too many');
    assert.equal((await c.closeOf(1)).reason, WISP_CLOSE.throttled);
    cli.close();
  });

  it('a CONTINUE never carries a figure below zero, even when more frames wait than bufferFrames', async () => {
    // A socket that completes writes only when told: the test decides when frames count as written.
    const held = [];
    const handlers = {};
    const slow = {
      on(t, f) { (handlers[t] ??= []).push(f); return this; },
      write(_b, cb) { held.push(cb); return true; },
      pause() {}, resume() {}, end() {}, destroy() { for (const f of handlers.close ?? []) f(false); },
    };
    const release = async (n) => { for (const cb of held.splice(0, n)) cb(); await tick(10); };
    const { c, cli } = await dcRelay(doc(), { dial: async () => slow, server: { bufferFrames: 8 } });
    await c.ready();
    c.connect(1, 'public.test', 443);
    await tick(10);
    // Three rounds in which only half a grant is used: each CONTINUE grants 8, so the frames a client may have sent add up.
    for (let round = 0; round < 3; round++) { for (let i = 0; i < 4; i++) c.data(1, 'x'); await tick(10); await release(4); }
    for (let i = 0; i < 20; i++) c.data(1, 'y'); // 20 waiting: more than bufferFrames
    await tick(10);
    await release(4);
    const figures = c.packets.filter((p) => p.type === 0x03 && p.id === 1).map((p) => p.remaining);
    assert.ok(figures.length >= 3, String(figures));
    assert.ok(figures.every((n) => n >= 1 && n <= 8), `every CONTINUE is from 1 to bufferFrames: ${figures}`);
    assert.equal(c.packets.some((p) => p.type === 0x04 && p.id === 1), false, 'the stream stays open');
    await release(held.length);
    cli.close();
  });

  /** A destination that takes writes until `sock.stop()`, then none. */
  function stoppable() {
    const handlers = {}; let takes = true;
    return {
      waiting: 0,
      on(t, f) { (handlers[t] ??= []).push(f); return this; },
      write(_b, cb) { if (takes) queueMicrotask(cb); else this.waiting++; return takes; },
      stop() { takes = false; },
      sends(b) { for (const f of handlers.data ?? []) f(b); },
      pause() {}, resume() {}, end() {}, destroy() { for (const f of handlers.close ?? []) f(false); },
    };
  }
  const frame = (n = 0) => encodeWispData(1, new Uint8Array(n));
  /** A session over a carrier of the test's own, which can pause its input or not, and may go on sending while it is paused. */
  async function direct(sock, options, pauses, onSocket, perClient = 1024) {
    const dialHost = typeof sock === 'function' ? sock : async () => ({ socket: sock, address: PUBLIC, class: 'public' });
    const caps = { streamsPerConnection: 256, perClient, total: 4096, perHost: 256 };
    const guard = createRelayGuard(doc({ caps }), { dialHost: async (o) => { const d = await dialHost(o); onSocket?.(d.socket); return d; } });
    const t = { sent: [], paused: 0, resumed: 0, client: { kind: 'key', fingerprint: KEY }, maxMessageBytes: 65536, bufferedAmount: 0, send(b) { this.sent.push(parseWispFrame(b)); }, onMessage(cb) { this.receive = cb; }, onClose(cb) { this.end = cb; }, onDrain() {}, close(info) { this.closed = info; } };
    if (pauses) Object.assign(t, { pauseReceive() { this.paused++; }, resumeReceive() { this.resumed++; } });
    const server = createWispServer({ guard, ...options });
    server.serve(t);
    t.receive(encodeWispInfo());
    t.receive(encodeWispConnect(1, WISP_STREAM.TCP, 443, 'a.test'));
    await tick(10);
    return { t, server, guard, closeOf: () => t.sent.find((f) => f.type === WISP_FRAME.CLOSE)?.reason };
  }
  const paced = async (t, frames) => { for (let i = 0; i < frames; i++) { t.receive(frame()); if (i % 4 === 3) await null; } await tick(5); };

  it('a client that sent slowly for long has no more in hand for it: what may wait is bounded, in frames too', async () => {
    for (const pauses of [false, true]) {
      const sock = stoppable();
      const { t, server, closeOf } = await direct(sock, { bufferFrames: 8, maxQueuedBytes: 64 * 1024 }, pauses);
      await paced(t, 5000);
      assert.deepEqual([t.closed, closeOf()], [undefined, undefined], 'a client within its grant is served');
      sock.stop();
      let sent = 0;
      while (!t.closed && closeOf() === undefined && sent < 9000) { t.receive(frame(pauses ? 0 : 1)); sent++; }
      assert.ok(sent <= 2177, `${sent} frames were taken`); // 64 KiB / 512 and 2048, and the one too many
      if (pauses) assert.deepEqual([t.paused > 0, closeOf(), server.counters().grantExceeded], [true, WISP_CLOSE.throttled, 1]);
      else assert.equal(t.closed.reason, 'max-queued-bytes');
    }
  });

  it('a carrier that can pause its input is paused for frames that wait, however small they are', async () => {
    const sock = stoppable();
    const { t, closeOf } = await direct(sock, { bufferFrames: 4096, maxQueuedBytes: 16 * 1024 }, true);
    sock.stop();
    for (let i = 0; i < 4096; i++) t.receive(frame(1));
    assert.equal(t.paused, 0, 'a whole grant fits');
    await tick(5);
    for (let i = 0; i < 40; i++) t.receive(encodeWispConnect(2 + i, WISP_STREAM.TCP, 443, 'a.test'));
    for (let i = 0; i < 40; i++) t.receive(encodeWispData(2 + i, new Uint8Array(1)));
    assert.deepEqual([t.paused, t.closed, closeOf()], [1, undefined, undefined]);
  });

  it('a client that uses every CONTINUE in full, and one that has many on the way, is never cut', async () => {
    const sock = stoppable();
    const { t, closeOf } = await direct(sock, { bufferFrames: 32 }, true);
    // Every CONTINUE gives a new figure that is used up at once, so the frames in hand double from round to round.
    let seen = 0; let sent = 0; let next = 32;
    for (let round = 0; round < 8; round++) {
      for (let i = 0; i < next; i++) { t.receive(frame(100)); sent++; if (i % 16 === 15) await null; }
      await tick(1);
      const given = t.sent.filter((f) => f.type === WISP_FRAME.CONTINUE && f.streamId === 1).map((f) => f.remaining);
      next = given.slice(seen).reduce((a, b) => a + b, 0); seen = given.length;
    }
    assert.ok(sent > 2000, String(sent));
    assert.deepEqual([t.closed, closeOf()], [undefined, undefined]);
  });

  it('a client that never reads is ended once too many replies wait for it, whatever they answer; one that reads is not', async () => {
    const refused = (id) => encodeWispConnect(id, WISP_STREAM.TCP, 25, 'a.test'); // a mail port: refused
    for (const reads of [false, true]) {
      const { t } = await direct(stoppable(), {}, true);
      const send = t.send;
      t.send = function (b) { send.call(this, b); if (!reads) this.bufferedAmount += b.byteLength + 2; };
      let n = 0;
      for (; n < 40_000 && !t.closed; n++) { t.receive(refused(n + 2)); if (n % 100 === 99) await tick(); }
      if (reads) assert.deepEqual([n, t.closed], [40_000, undefined]);
      else { assert.equal(t.closed?.reason, 'replies-not-read'); assert.ok(n > 10_000 && n < 17_000, `${n} refusals`); }
    }
  });

  it('replies that went out are not counted, however full the carrier stays', async () => {
    const sock = stoppable();
    const { t } = await direct(sock, {}, true);
    // The carrier always holds 1 MiB of what the destination sent; each reply goes out behind it, some time later.
    const send = t.send;
    t.send = function (b) { send.call(this, b); this.bufferedAmount = 1024 * 1024; };
    const f = frame(1000);
    for (let i = 0; i < 400_000 && !t.closed; i++) { t.receive(f); if (i % 16 === 15) { sock.sends(new Uint8Array(1400)); await null; } if (i % 4096 === 0) t.sent.length = 0; }
    assert.equal(t.closed, undefined);
  });

  /** A TCP destination on this computer that reads only once told to. */
  async function destination(ctx) {
    const got = []; const socks = new Set(); let reading = false;
    const server = net.createServer({ pauseOnConnect: true, allowHalfOpen: true }, (s) => {
      socks.add(s); s.on('error', () => {}); s.on('close', () => socks.delete(s));
      s.on('data', (b) => got.push(b)); s.on('end', () => s.end());
      if (reading) s.resume(); else s.pause();
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    ctx.after(() => { for (const s of socks) s.destroy(); server.close(); });
    const dial = () => new Promise((resolve, reject) => { const s = net.connect(server.address().port, '127.0.0.1', () => resolve({ socket: s, address: PUBLIC, class: 'public' })); s.once('error', reject); });
    return { dial, socks, read() { reading = true; for (const s of socks) s.resume(); }, bytes: () => got.reduce((n, b) => n + b.byteLength, 0) };
  }
  const openStreams = async (t, from, n) => { for (let i = 0; i < n; i++) t.receive(encodeWispConnect(from + i, WISP_STREAM.TCP, 443, 'a.test')); await tick(30); };

  for (const pauses of [true, false]) {
    it(`data of a stream the client closed counts until it is written or dropped (a carrier that ${pauses ? 'pauses' : 'cannot pause'})`, async () => {
      // A socket that takes nothing: how much a kernel takes for a destination that does not read differs by system.
      const stuck = async () => ({ socket: new Duplex({ read() {}, write() {} }), address: PUBLIC, class: 'public' });
      const sockets = [];
      const { t } = await direct(stuck, { }, pauses, (s) => sockets.push(s));
      const big = new Uint8Array(65_000);
      let id = 2; let peak = 0; let taken = 0;
      for (let round = 0; round < 12 && !t.closed; round++) {
        await openStreams(t, id, 8);
        for (let s = id; s < id + 8; s++) {
          for (let i = 0; i < 32 && !(t.paused > t.resumed) && !t.closed; i++) { t.receive(encodeWispData(s, big)); taken += big.byteLength; }
          t.receive(encodeWispClose(s, 2));
        }
        id += 8;
        peak = Math.max(peak, sockets.reduce((n, s) => n + (s.destroyed ? 0 : s.writableLength), 0));
      }
      assert.equal(t.closed, undefined);
      assert.ok(peak < 17 * 1024 * 1024, `${Math.round(peak / 2 ** 20)} MiB waited`);
      if (pauses) assert.ok(t.paused > 0 && taken < 24 * 1024 * 1024, `paused ${t.paused}, taken ${taken}`);
      t.end();
      for (let i = 0; i < 60 && !sockets.every((s) => s.destroyed); i++) await tick(50);
      assert.ok(sockets.every((s) => s.destroyed), 'nothing is left open after 2 s');
    });
  }

  it('what a client sent just before its CLOSE arrives, and just before it left too', async (ctx) => {
    for (const leaves of [false, true]) {
      const dst = await destination(ctx);
      const { t } = await direct(dst.dial, {}, true);
      const chunk = new Uint8Array(65_000);
      for (let i = 0; i < 32; i++) t.receive(encodeWispData(1, chunk));
      t.receive(encodeWispClose(1, 2));
      if (leaves) t.end();
      await tick(100);
      dst.read();
      for (let i = 0; i < 100 && dst.bytes() < 32 * 65_000; i++) await tick(10);
      assert.equal(dst.bytes(), 32 * 65_000, `leaves ${leaves}`);
    }
  });

  /** Destinations that take what they get and never end their side; `stuck(n)`: number n takes nothing. */
  function silent(stuck = () => false) {
    const sockets = [];
    const dial = async () => {
      const n = sockets.length + 1;
      const s = new Duplex({ read() {}, write(b, _e, cb) { s.got = String(b); if (stuck(n)) s.take = cb; else cb(); } });
      sockets.push(s);
      return s;
    };
    return { dial, sockets, left: () => sockets.filter((s) => !s.destroyed).length };
  }

  it('a page at its limit can close and open, and what lingers is bounded', async () => {
    for (const caps of [{ perClient: 8 }, { total: 8 }]) {
      const net = silent();
      const network = createFakeNetwork();
      const guard = createRelayGuard(doc({ caps }), { lookup: network.lookup, dial: net.dial });
      const server = createWispServer({ guard });
      for (let again = 0; again < 3; again++) {
        const [srv, cli] = fakeDataChannelPair(); // what a page that left had closed counts too
        server.serve(dataChannelTransport(srv, { client: { kind: 'key', fingerprint: KEY } }), { version: 1 });
        const closes = [];
        cli.addEventListener('message', (e) => { const f = parseWispFrame(new Uint8Array(e.data)); if (f.type === WISP_FRAME.CLOSE) closes.push(f); });
        await tick(5);
        for (let id = 1; id <= 100; id++) {
          if (id > 8) cli.send(encodeWispClose(id - 8, 2));
          cli.send(encodeWispConnect(id, WISP_STREAM.TCP, 443, 'public.test'));
          for (let i = 0; i < 200 && net.sockets.length < again * 100 + id; i++) await tick(0);
          await tick(2);
          assert.ok(net.left() <= 16, `${net.left()} sockets`);
        }
        await tick(5);
        assert.deepEqual(closes, [], 'none is refused');
        assert.ok(net.left() > 8, 'some linger');
        cli.close();
        await tick(5);
      }
      assert.ok(net.left() > 1, 'they linger');
      guard.kill();
      assert.equal(net.left(), 0, 'after the kill');
    }
  });

  it('a closed stream whose destination closed makes room: the first may linger on', async () => {
    const { dial, sockets } = silent();
    const { c, cli } = await dcRelay(doc({ caps: { perClient: 2 } }), { dial });
    await c.ready();
    for (let id = 1; id <= 10; id++) {
      c.connect(id, 'public.test', 443);
      await tick(5);
      cli.send(encodeWispClose(id, 2));
      await tick(5);
      if (id > 1) sockets[id - 1].destroy();
      await tick(1);
    }
    assert.equal(sockets[0].destroyed, false);
    cli.close();
  });

  it('a closed stream with data to send is not cut for another, and none is refused', async () => {
    const { dial, sockets, left } = silent((n) => n === 1 || n === 5);
    const { c, cli } = await dcRelay(doc({ caps: { perClient: 2 } }), { dial });
    await c.ready();
    const gone = [];
    const next = async (id) => {
      c.connect(id, 'public.test', 443);
      c.data(id, 'hello');
      await tick(10);
      assert.equal(sockets[id - 1].got, 'hello');
      cli.send(encodeWispClose(id, 2));
      await tick(5);
      gone.push(sockets.map((s) => s.destroyed));
    };
    for (let id = 1; id <= 5; id++) await next(id);
    const no = false;
    assert.deepEqual(gone, [[no], [no, no], [no, no, no], [no, true, no, no], [no, true, no, no, no]]);
    for (const s of sockets) s.take?.();
    await tick(10);
    assert.equal(left(), 2, 'they have sent everything now');
    assert.equal(c.packets.some((p) => p.type === 0x04), false, 'none is refused');
    cli.close();
  });

  it('a closed stream whose destination sends is not cut for another, and has its 2 s', async () => {
    // `early`: what it sent waits for the page, which does not read, when the page closes the stream.
    for (const early of [false, true]) {
      const { dial, sockets, left } = silent();
      const { t } = await direct(async () => ({ socket: await dial(), address: PUBLIC, class: 'public' }), {}, true, null, 2);
      t.bufferedAmount = 1 << 30;
      for (let id = 1; id <= 10; id++) {
        if (id > 1) t.receive(encodeWispConnect(id, WISP_STREAM.TCP, 443, 'a.test'));
        await tick(5);
        const s = sockets[id - 1];
        if (early && id <= 5) { s.push('first'); await tick(5); s.push('then'); await tick(5); }
        t.receive(encodeWispClose(id, 2));
        await tick(5);
        if (!early && id <= 5) { s.push('more'); await tick(5); }
      }
      assert.deepEqual(sockets.map((s) => s.destroyed), [false, false, false, false, false, true, true, true, false, false], `early ${early}`);
      for (let i = 0; i < 300 && left(); i++) await tick(10);
      assert.equal(left(), 0, 'no longer than that');
    }
  });

  it('what has arrived from a destination is read before a closed stream is cut for another', async () => {
    const { dial, sockets } = silent();
    const { t } = await direct(async () => ({ socket: await dial(), address: PUBLIC, class: 'public' }), {}, true, null, 3);
    for (const id of [2, 3]) t.receive(encodeWispConnect(id, WISP_STREAM.TCP, 443, 'a.test'));
    await tick(10);
    t.receive(encodeWispClose(1, 2));
    await tick(5);
    t.receive(encodeWispConnect(4, WISP_STREAM.TCP, 443, 'a.test'));
    await tick(10);
    for (const id of [2, 3, 4]) t.receive(encodeWispClose(id, 2)); // one more than may linger
    sockets[0].push('more');
    await tick(10);
    assert.deepEqual(sockets.map((s) => s.destroyed), [false, false, false, false]);
  });

  it('a relay that is killed drops what closed streams still had to send', async (ctx) => {
    const dst = await destination(ctx);
    const sockets = [];
    const { t, guard } = await direct(dst.dial, {}, true, (s) => sockets.push(s));
    for (let i = 0; i < 32; i++) t.receive(encodeWispData(1, new Uint8Array(65_000)));
    t.receive(encodeWispClose(1, 2));
    assert.equal(sockets[0].destroyed, false);
    guard.kill();
    assert.equal(sockets[0].destroyed, true);
  });

  for (const [bufferFrames, maxQueuedBytes, bytes] of [[65_535, 8 * 1024 * 1024, 100], [20_000, 8 * 1024 * 1024, 400], [32, 1024, 32], [4096, 1024 * 1024, 200]]) {
    it(`a client can use its whole first grant with bufferFrames ${bufferFrames} and maxQueuedBytes ${maxQueuedBytes}, whatever the carrier`, async () => {
      for (const pauses of [false, true]) {
        const sock = stoppable();
        const { t, closeOf } = await direct(sock, { bufferFrames, maxQueuedBytes }, pauses);
        sock.stop();
        for (let i = 0; i < bufferFrames && !t.closed; i++) t.receive(frame(bytes));
        assert.deepEqual([t.closed, closeOf(), t.paused], [undefined, undefined, bufferFrames * bytes >= maxQueuedBytes && pauses ? 1 : 0], `pauses ${pauses}`);
      }
    });
  }

  it('a connection whose waiting bytes pass maxQueuedBytes is ended (a carrier that cannot pause its input)', async () => {
    const { c, ended } = await dcRelay(doc(), { dial: async () => stuckSocket(), server: { bufferFrames: 64, maxQueuedBytes: 4096 } });
    await c.ready();
    for (let id = 1; id <= 3; id++) c.connect(id, 'public.test', 443);
    await tick(10);
    for (let i = 0; i < 6; i++) c.data(1 + (i % 3), 'q'.repeat(1000));
    assert.deepEqual(await ended, { reason: 'max-queued-bytes' });
    await c.closed();
  });

  it('relay to client: a client that stops reading pauses the destination within highWater and one read; draining resumes it', async () => {
    const chunk = 8 * 1024;
    let pushed = 0;
    let paused = false;
    let resumed = 0;
    const handlers = {};
    const firehose = {
      on(t, f) { (handlers[t] ??= []).push(f); if (t === 'data') setTimeout(pump, 0); return this; },
      write(_b, cb) { cb?.(); return true; },
      pause() { paused = true; },
      resume() { paused = false; resumed++; setTimeout(pump, 0); },
      end() {}, destroy() { paused = true; },
    };
    function pump() {
      for (let i = 0; i < 4 && !paused; i++) { pushed += chunk; for (const f of handlers.data ?? []) f(new Uint8Array(chunk)); }
      if (!paused) setTimeout(pump, 0);
    }
    const highWater = 64 * 1024;
    const { c, srv, cli } = await dcRelay(doc(), { dial: async () => firehose, transport: { highWater } });
    await c.ready();
    srv.hold(); // the client stops reading: the server side's buffer fills
    c.connect(1, 'public.test', 443);
    await tick(100);
    assert.equal(paused, true, 'the destination was paused');
    assert.ok(srv.bufferedAmount <= highWater + chunk + 64, `buffered ${srv.bufferedAmount} with highWater ${highWater}`);
    const atPause = pushed;
    await tick(50);
    assert.equal(pushed, atPause, 'nothing more was read while paused');
    srv.release();
    await tick(50);
    assert.ok(resumed >= 1, 'resumed on drain');
    assert.ok(pushed > atPause);
    cli.close();
  });
});

describe('robustness', () => {
  it('random and truncated frames never throw out of the session and never leave a socket open', async () => {
    let seed = 7;
    const rand = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
    const valid = [
      [0x01, 1, 0, 0, 0, 0x01, 0xbb, 0x01, ...new TextEncoder().encode('public.test')],
      [0x02, 1, 0, 0, 0, 1, 2, 3],
      [0x04, 1, 0, 0, 0, 0x02],
      [0x03, 1, 0, 0, 0, 1, 0, 0, 0],
      [0x05, 0, 0, 0, 0, 2, 0],
    ];
    for (let round = 0; round < 150; round++) {
      const { c, network, ended, pipe } = await dcRelay(doc(), { version: rand(2) ? 2 : 1 });
      await c.ready().catch(() => {});
      for (let i = 0; i < 4; i++) {
        let bytes;
        const kind = rand(3);
        if (kind === 0) bytes = Uint8Array.from({ length: rand(40) }, () => rand(256));
        else {
          const v = valid[rand(valid.length)];
          bytes = Uint8Array.from(kind === 1 ? v.slice(0, rand(v.length + 1)) : v.map((b) => (rand(8) === 0 ? rand(256) : b)));
        }
        if (bytes.byteLength) pipe.send(bytes);
      }
      await tick(5);
      pipe.close();
      const r = await ended;
      assert.equal(typeof r.reason, 'string');
      await tick(5);
      assert.equal(network.sockets.open, 0, `round ${round}: destination sockets left open`);
    }
  });

  for (const [what, act] of [
    ['a text message', (t) => t.cli.send('hello')],
    ['a CONTINUE from the client', (t) => t.pipe.send(Uint8Array.from([0x03, 1, 0, 0, 0, 1, 0, 0, 0]))],
    ['a frame on stream 0 after the handshake', (t) => t.pipe.send(Uint8Array.from([0x02, 0, 0, 0, 0, 1]))],
    ['a frame of an unknown type', (t) => t.pipe.send(Uint8Array.from([0x09, 1, 0, 0, 0]))],
  ]) {
    it(`${what} ends the connection`, async () => {
      const t = await dcRelay();
      await t.c.ready();
      act(t);
      const r = await t.ended;
      assert.notEqual(r.reason, undefined);
      await t.c.closed();
    });
  }

  it('DATA for a stream that does not exist is ignored and counted', async () => {
    const t = await dcRelay();
    await t.c.ready();
    t.c.data(9, 'nobody');
    await tick(20);
    assert.equal(t.c.isClosed, false);
    assert.equal(t.server.counters().ignoredData, 1);
    t.cli.close();
  });

  it('a v2 client that never answers INFO is cut after handshakeTimeoutMs; one that sends something else first is cut at once', async () => {
    const network = createFakeNetwork();
    const guard = createRelayGuard(doc(), { lookup: network.lookup, dial: network.dial });
    const server = createWispServer({ guard, handshakeTimeoutMs: 50 });
    const [srv] = fakeDataChannelPair();
    assert.deepEqual(await server.serve(dataChannelTransport(srv, { client: { kind: 'key', fingerprint: KEY } }), { version: 2 }), { reason: 'handshake timed out' });
    const [srv2, cli2] = fakeDataChannelPair();
    const ended = server.serve(dataChannelTransport(srv2, { client: { kind: 'key', fingerprint: KEY } }), { version: 2 });
    cli2.addEventListener('open', () => cli2.send(Uint8Array.from([0x01, 1, 0, 0, 0, 1, 0xbb, 1, 0x61])));
    assert.deepEqual(await ended, { reason: 'expected INFO' });
  });
});

describe('transports', () => {
  it('a WebSocket whose client sends pings and reads no pong is ended; one that reads is not', () => {
    for (const reads of [false, true]) {
      let closed = null;
      const waiting = []; // callbacks of the pongs that the socket has not handed on
      const ws = { bufferedAmount: 0, readyState: 1, on() {}, send() {}, close(code, reason) { closed ??= [code, reason]; }, terminate() {}, pong(_data, _mask, cb) { waiting.push(cb); } };
      websocketTransport(ws, { client: { kind: 'key', fingerprint: KEY } });
      let n = 0; // the last pong is always still on its way, as over TLS
      for (; n < 40_000 && !closed; n++) { ws.pong(Buffer.alloc(0), false, () => {}); if (reads && waiting.length > 1) waiting.shift()(); }
      if (reads) assert.deepEqual([n, closed], [40_000, null]);
      else assert.deepEqual([n, closed], [16_385, [1008, 'replies-not-read']]);
    }
  });

  it('counting pongs leaves `ws.pong()` as it is: its data, its mask and its callback, wherever that comes', () => {
    const calls = [];
    const ws = { bufferedAmount: 0, readyState: 1, on() {}, send() {}, close() {}, terminate() {}, pong(data, mask, cb) { calls.push([data, mask]); cb('sent'); } };
    websocketTransport(ws, { client: { kind: 'key', fingerprint: KEY } });
    const said = [];
    ws.pong(); ws.pong('a'); ws.pong((e) => said.push(e)); ws.pong('b', (e) => said.push(e)); ws.pong('c', true, (e) => said.push(e));
    assert.deepEqual(calls, [[undefined, undefined], ['a', undefined], [undefined, undefined], ['b', undefined], ['c', true]]);
    assert.deepEqual(said, ['sent', 'sent', 'sent']);
  });

  it('what arrives before a session listens is bounded: past it the carrier is closed', () => {
    const on = {}; let closed = null;
    const ws = { bufferedAmount: 0, readyState: 1, _socket: { bytesWritten: 0, writableLength: 0 }, on(t, f) { (on[t] ??= []).push(f); }, send() {}, close(code, reason) { closed ??= [code, reason]; }, terminate() {} };
    websocketTransport(ws, { client: { kind: 'key', fingerprint: KEY } });
    let n = 0;
    for (; n < 40_000 && !closed; n++) for (const f of on.message) f(Buffer.alloc(1), true);
    assert.deepEqual(closed, [1008, 'too much before the session started']);
    assert.ok(n > 1000 && n < 3000, String(n));
  });

  it('framedStreamTransport ends on a zero length or a length above maxMessageBytes', async () => {
    for (const len of [0, 70000]) {
      const [srv, cli] = webStreamPair();
      const t = framedStreamTransport(srv, { client: { kind: 'key', fingerprint: KEY } });
      const closed = new Promise((r) => t.onClose(r));
      const w = cli.writable.getWriter();
      const head = new Uint8Array(4);
      new DataView(head.buffer).setUint32(0, len);
      await w.write(head);
      const info = await closed;
      assert.equal(info.code, 1002);
      assert.match(info.reason, /frame length/);
    }
  });

  it('a transport keeps messages that arrive before the session listens, in order', async () => {
    const [srv, cli] = webStreamPair();
    const t = framedStreamTransport(srv, { client: { kind: 'key', fingerprint: KEY } });
    const w = cli.writable.getWriter();
    for (const b of [1, 2, 3]) { const f = Uint8Array.from([0, 0, 0, 1, b]); await w.write(f); }
    await tick(10);
    const got = [];
    t.onMessage((m) => got.push(m[0]));
    assert.deepEqual(got, [1, 2, 3]);
  });

  it('every adapter checks the identity it is given', () => {
    const [srv] = webStreamPair();
    assert.throws(() => framedStreamTransport(srv, {}), /client must be/);
    const [dc] = fakeDataChannelPair();
    assert.throws(() => dataChannelTransport(dc, { client: { kind: 'peer' } }), /client must be/);
    assert.throws(() => dataChannelTransport(dc, { client: { kind: 'key', fingerprint: KEY }, maxMessageBytes: 10 }), /maxMessageBytes/);
  });
});
