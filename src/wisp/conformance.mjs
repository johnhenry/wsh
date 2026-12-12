/**
 * The Wisp relay guard conformance kit (wsh #363, spec/wisp-core.md section 9). One set of cases, run over any transport by
 * any relay built on the core: `wsh-wisp` over a WebSocket, a data channel, a length-prefixed stream, browsermesh egress
 * over its protocol channel. Exported from `@johnhenry/wsh/testing`.
 *
 *   import { describe, it } from 'node:test';
 *   import { runRelayGuardConformance } from '@johnhenry/wsh/testing';
 *   runRelayGuardConformance({ describe, it, name: 'my transport', makeRelay });
 *
 * `makeRelay({ policy, network })` builds a relay whose guard uses `network.lookup`, `network.dial`, `network.dialUdp` and
 * `network.clock` (an in-memory resolver, echo sockets and a clock moved by hand: nothing reaches a network), and returns
 *   { open(client, { version }) -> Promise<pipe>, sweep(), kill(), close() }
 * where a pipe is one connection as the client sees it: { send(frame), onMessage(cb), onClose(cb), close() }, one Wisp frame
 * per message. A client the relay refuses before Wisp starts is an `open` that rejects or a pipe that closes.
 *
 * The kit imports no test runner, no assertion library and nothing from Node, so it runs wherever the relay does.
 */

const T = { CONNECT: 0x01, DATA: 0x02, CONTINUE: 0x03, CLOSE: 0x04, INFO: 0x05 };
const C = { invalidInfo: 0x41, hostBlocked: 0x48, throttled: 0x49, transferTimeout: 0x47 };

/** What the kit's policies admit. */
export const CONFORMANCE_ORIGIN = 'https://app.example';
export const CONFORMANCE_KEY = 'a1'.repeat(32);
const OTHER_ORIGIN = 'https://other.example';
const OTHER_KEY = 'b2'.repeat(32);
const PUBLIC = '93.184.216.34';
const PUBLIC_2 = '93.184.216.35';

const enc = new TextEncoder();
const dec = new TextDecoder();

function fail(message) { throw new Error(`relay conformance: ${message}`); }
function equal(actual, expected, what) {
  if (actual !== expected) fail(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}
function deepEqual(actual, expected, what) {
  const a = JSON.stringify(actual); const e = JSON.stringify(expected);
  if (a !== e) fail(`${what}: expected ${e}, got ${a}`);
}
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

function emitter() {
  const handlers = new Map();
  const e = {
    on(type, fn) { if (!handlers.has(type)) handlers.set(type, []); handlers.get(type).push(fn); return e; },
    once(type, fn) { const w = (...a) => { e.off(type, w); fn(...a); }; return e.on(type, w); },
    off(type, fn) { const l = handlers.get(type); const i = l ? l.indexOf(fn) : -1; if (i >= 0) l.splice(i, 1); return e; },
    emit(type, ...args) { for (const fn of [...(handlers.get(type) ?? [])]) fn(...args); },
  };
  return e;
}

/** A TCP socket that echoes what it is sent: what a guard's `dial` returns in the kit. */
function echoSocket(record) {
  const s = emitter();
  let closed = false;
  let paused = false;
  const held = [];
  const flush = () => { while (!paused && !closed && held.length) s.emit('data', held.shift()); };
  Object.assign(s, {
    write(bytes, cb) {
      if (closed) { queueMicrotask(() => cb?.(new Error('closed'))); return false; }
      const copy = new Uint8Array(bytes);
      record.bytes += copy.byteLength;
      setTimeout(() => { if (!closed) { held.push(copy); flush(); } }, 0);
      queueMicrotask(() => cb?.());
      return true;
    },
    pause() { paused = true; },
    resume() { paused = false; flush(); },
    end() { if (closed) return; closed = true; record.open--; s.emit('end'); s.emit('close', false); },
    destroy() { if (closed) return; closed = true; record.open--; s.emit('close', false); },
    get destroyed() { return closed; },
  });
  record.open++;
  return s;
}

/** A connected UDP socket that echoes each datagram. */
function echoDatagramSocket(record) {
  const s = emitter();
  let closed = false;
  Object.assign(s, {
    send(bytes) { if (closed) return; const copy = new Uint8Array(bytes); setTimeout(() => { if (!closed) s.emit('message', copy); }, 0); },
    close() { if (closed) return; closed = true; record.open--; s.emit('close'); },
  });
  record.open++;
  return s;
}

/**
 * An in-memory network for a guard: `lookup` answers from `names` (an entry may be a function of how many times the name was
 * asked, for rebinding), `dial` and `dialUdp` give echo sockets and record what they were asked, `clock` is moved by hand.
 * Nothing here touches a real network.
 */
export function createFakeNetwork({ names = {} } = {}) {
  const table = {
    'public.test': [PUBLIC],
    'also-public.test': [PUBLIC],
    'other-public.test': [PUBLIC_2],
    'private.test': ['10.0.0.5'],
    'loopback.test': ['127.0.0.1'],
    'link-local.test': ['169.254.10.10'],
    'metadata.test': ['169.254.169.254'],
    'v6-loopback.test': ['::1'],
    'mapped.test': ['::ffff:127.0.0.1'],
    'nat64.test': ['64:ff9b::a00:1'],
    'sixtofour.test': ['2002:c0a8:101::1'],
    'teredo.test': ['2001:0:4136:e378:8000:63bf:3fff:fdd2'],
    'mixed.test': ['10.0.0.9', PUBLIC],
    ...names,
  };
  const asked = new Map();
  let now = 1_000_000;
  const net = {
    names: table,
    lookups: [],
    dials: [],
    udpDials: [],
    sockets: { open: 0, bytes: 0 },
    clock: { now: () => now, advance(ms) { now += ms; } },
    async lookup(name) {
      net.lookups.push(name);
      const n = (asked.get(name) ?? 0) + 1;
      asked.set(name, n);
      const entry = table[name];
      const answers = typeof entry === 'function' ? entry(n) : entry;
      if (!answers) throw Object.assign(new Error(`${name}: not found`), { code: 'ENOTFOUND' });
      return answers.map((address) => ({ address }));
    },
    async dial({ address, port }) {
      net.dials.push({ address, port });
      return echoSocket(net.sockets);
    },
    async dialUdp({ address, port }) {
      net.udpDials.push({ address, port });
      return echoDatagramSocket(net.sockets);
    },
  };
  return net;
}

function frame(type, id, payload) {
  const out = new Uint8Array(5 + payload.byteLength);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, id, true);
  out.set(payload, 5);
  return out;
}

/**
 * A minimal Wisp client on a pipe, written from the protocol and nothing in the core, so the kit sees exactly the frames a
 * real client would. `wantUdp` asks for the UDP extension in a v2 handshake.
 */
export function wispTestClient(pipe, { wantUdp = false } = {}) {
  const packets = [];
  const waiters = [];
  let closed = null;
  const closeWaiters = [];
  const settle = () => {
    for (const w of [...waiters]) {
      const p = packets.find(w.pred);
      if (p) { waiters.splice(waiters.indexOf(w), 1); w.resolve(p); }
    }
  };
  pipe.onMessage((bytes) => {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (b.byteLength < 5) return;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const p = { type: b[0], id: dv.getUint32(1, true), payload: b.slice(5) };
    if (p.type === T.CLOSE) p.reason = p.payload[0];
    if (p.type === T.CONTINUE) p.remaining = new DataView(p.payload.buffer).getUint32(0, true);
    if (p.type === T.INFO) {
      p.extensions = [];
      for (let i = 2; i + 5 <= p.payload.byteLength;) {
        const id = p.payload[i];
        const len = new DataView(p.payload.buffer).getUint32(i + 1, true);
        p.extensions.push(id);
        i += 5 + len;
      }
      const ext = wantUdp ? [0x01, 0, 0, 0, 0] : [];
      pipe.send(frame(T.INFO, 0, new Uint8Array([2, 0, ...ext])));
    }
    packets.push(p);
    settle();
  });
  pipe.onClose((info) => {
    closed = info ?? {};
    for (const w of closeWaiters.splice(0)) w(closed);
    for (const w of waiters.splice(0)) w.reject(new Error('the connection closed'));
  });
  const client = {
    packets,
    next(pred, ms = 5000) {
      const seen = packets.find(pred);
      if (seen) return Promise.resolve(seen);
      if (closed) return Promise.reject(new Error('the connection closed'));
      return new Promise((resolve, reject) => {
        const w = { pred, resolve: (p) => { clearTimeout(t); resolve(p); }, reject: (e) => { clearTimeout(t); reject(e); } };
        const t = setTimeout(() => { waiters.splice(waiters.indexOf(w), 1); reject(new Error('no such frame in time')); }, ms);
        waiters.push(w);
      });
    },
    /** The handshake is done: the connection-wide CONTINUE has come. */
    ready: () => client.next((p) => p.type === T.CONTINUE && p.id === 0),
    info: () => client.next((p) => p.type === T.INFO),
    connect(id, host, port, type = 0x01) {
      const name = enc.encode(host);
      const payload = new Uint8Array(3 + name.byteLength);
      payload[0] = type;
      payload[1] = port & 0xff;
      payload[2] = (port >> 8) & 0xff;
      payload.set(name, 3);
      pipe.send(frame(T.CONNECT, id, payload));
    },
    data(id, bytes) { pipe.send(frame(T.DATA, id, typeof bytes === 'string' ? enc.encode(bytes) : bytes)); },
    close(id, reason = 0x02) { pipe.send(frame(T.CLOSE, id, new Uint8Array([reason]))); },
    closeOf: (id, ms) => client.next((p) => p.type === T.CLOSE && p.id === id, ms),
    /** The next `n` bytes of DATA on stream `id`. */
    async read(id, n, ms = 5000) {
      const deadline = Date.now() + ms;
      for (;;) {
        const got = packets.filter((p) => p.type === T.DATA && p.id === id);
        const total = got.reduce((k, p) => k + p.payload.byteLength, 0);
        if (total >= n) {
          const out = new Uint8Array(total);
          let at = 0;
          for (const p of got) { out.set(p.payload, at); at += p.payload.byteLength; }
          for (const p of got) packets.splice(packets.indexOf(p), 1);
          return out;
        }
        if (closed) fail(`stream ${id}: the connection closed after ${total} of ${n} bytes`);
        if (Date.now() > deadline) fail(`stream ${id}: ${total} of ${n} bytes in time`);
        await tick(5);
      }
    },
    closed: (ms = 5000) => (closed ? Promise.resolve(closed) : new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('the connection did not close in time')), ms);
      closeWaiters.push((info) => { clearTimeout(t); resolve(info); });
    })),
    get isClosed() { return closed !== null; },
    end() { pipe.close(); },
  };
  return client;
}

/**
 * Run the conformance cases.
 *
 * @param {object} o
 * @param {Function} o.describe the test runner's (node:test's `describe`)
 * @param {Function} o.it the test runner's `it`
 * @param {string} o.name what is under test, for the suite's title
 * @param {(a: { policy: object, network: ReturnType<typeof createFakeNetwork> }) => Promise<{ open: Function, sweep: Function, kill: Function, close: Function }>} o.makeRelay
 * @param {Array<'origin' | 'key'>} [o.clientKinds=['origin', 'key']] the identities this transport carries
 * @param {Array<1 | 2>} [o.versions=[2, 1]] the Wisp versions to run the stream cases over
 */
export function runRelayGuardConformance({ describe, it, name, makeRelay, clientKinds = ['origin', 'key'], versions = [2, 1] }) {
  if (typeof describe !== 'function' || typeof it !== 'function') throw new TypeError('runRelayGuardConformance: pass the test runner\'s describe and it');
  if (typeof makeRelay !== 'function') throw new TypeError('runRelayGuardConformance: makeRelay is required');
  const kinds = clientKinds.filter((k) => k === 'origin' || k === 'key');
  if (kinds.length === 0) throw new TypeError('runRelayGuardConformance: clientKinds must name origin, key or both');
  const ORIGIN_CLIENT = { kind: 'origin', origin: CONFORMANCE_ORIGIN };
  const KEY_CLIENT = { kind: 'key', fingerprint: CONFORMANCE_KEY };
  const primary = kinds[0] === 'origin' ? ORIGIN_CLIENT : KEY_CLIENT;
  const doc = (more = {}) => ({ version: 1, allowedOrigins: [CONFORMANCE_ORIGIN], allowedKeys: [CONFORMANCE_KEY], ...more });

  /** Start a relay, run `fn`, and always close it. */
  async function withRelay(policy, fn, { names } = {}) {
    const network = createFakeNetwork({ names });
    const relay = await makeRelay({ policy, network });
    const pipes = [];
    const ctx = {
      relay,
      network,
      async connect(client = primary, { version = 2, wantUdp = false } = {}) {
        const pipe = await relay.open(client, { version });
        pipes.push(pipe);
        const c = wispTestClient(pipe, { wantUdp });
        await c.ready();
        return c;
      },
      async refused(client, { version = 2 } = {}) {
        let pipe;
        try { pipe = await relay.open(client, { version }); } catch { return; }
        pipes.push(pipe);
        const c = wispTestClient(pipe);
        const outcome = await Promise.race([c.closed(3000).then(() => 'closed'), c.ready().then(() => 'served', () => 'closed')]);
        if (outcome !== 'closed') fail(`${JSON.stringify(client)} should have been refused, and was served`);
      },
      async echoes(c, id, host, port = 443) {
        c.connect(id, host, port);
        const msg = `hello ${id}`;
        c.data(id, msg);
        equal(dec.decode(await c.read(id, msg.length)), msg, `stream ${id} to ${host}:${port} echoes`);
      },
      async blocked(c, id, host, port = 443, code = C.hostBlocked, type = 0x01) {
        c.connect(id, host, port, type);
        equal((await c.closeOf(id)).reason, code, `CONNECT ${host}:${port}${type === 0x02 ? ' (udp)' : ''} gets CLOSE`);
      },
    };
    try { await fn(ctx); } finally {
      for (const p of pipes) { try { p.close(); } catch { /* gone */ } }
      await relay.close();
    }
  }

  describe(`Wisp relay guard conformance: ${name}`, () => {
    describe('off by default', () => {
      it('with no policy (refuse-all) every client is refused and nothing is dialled', async () => withRelay((await import('../relay-policy.mjs')).refuseAllPolicy('no policy file'), async (t) => {
        for (const k of kinds) await t.refused(k === 'origin' ? ORIGIN_CLIENT : KEY_CLIENT);
        equal(t.network.dials.length + t.network.lookups.length, 0, 'lookups and dials');
      }));

      it('a valid policy that lists no origin and no key admits nobody', () => withRelay({ version: 1 }, async (t) => {
        for (const k of kinds) await t.refused(k === 'origin' ? ORIGIN_CLIENT : KEY_CLIENT);
      }));
    });

    describe('who', () => {
      if (kinds.includes('origin')) {
        it('an allowed origin is served; another origin is refused', () => withRelay(doc(), async (t) => {
          const c = await t.connect(ORIGIN_CLIENT);
          await t.echoes(c, 1, 'public.test');
          await t.refused({ kind: 'origin', origin: OTHER_ORIGIN });
          await t.refused({ kind: 'origin', origin: 'http://app.example' }); // the scheme is part of the origin
        }));
        it('an origin is never admitted by the key list', () => withRelay({ version: 1, allowedKeys: [CONFORMANCE_KEY] }, async (t) => {
          await t.refused(ORIGIN_CLIENT);
        }));
      }
      if (kinds.includes('key')) {
        it('an allowed key is served; another key is refused', () => withRelay(doc(), async (t) => {
          const c = await t.connect(KEY_CLIENT);
          await t.echoes(c, 1, 'public.test');
          await t.refused({ kind: 'key', fingerprint: OTHER_KEY });
        }));
        it('a key is never admitted by the origin list', () => withRelay({ version: 1, allowedOrigins: [CONFORMANCE_ORIGIN] }, async (t) => {
          await t.refused(KEY_CLIENT);
        }));
      }
    });

    for (const version of versions) {
      const v = { version };
      describe(`streams (Wisp v${version})`, () => {
        it('ports: a listed port is served, an unlisted one is refused (0x48) and not dialled', () => withRelay(doc({ ports: [443, 8443] }), async (t) => {
          const c = await t.connect(primary, v);
          await t.echoes(c, 1, 'public.test', 443);
          await t.echoes(c, 2, 'public.test', 8443);
          await t.blocked(c, 3, 'public.test', 80);
          await t.blocked(c, 4, 'public.test', 22);
          equal(t.network.dials.length, 2, 'dials');
        }));

        it('mail ports 25, 465 and 587 are refused even when listed, before any lookup', () => withRelay(doc({ ports: ['20-600'] }), async (t) => {
          const c = await t.connect(primary, v);
          for (const [id, port] of [[1, 25], [2, 465], [3, 587]]) await t.blocked(c, id, 'public.test', port);
          await t.echoes(c, 4, 'public.test', 443);
          equal(t.network.lookups.length, 1, 'only the allowed stream was looked up');
        }));

        it('private, loopback, link-local, metadata and wrapped literals are refused, and nothing is dialled', () => withRelay(doc(), async (t) => {
          const c = await t.connect(primary, v);
          const targets = ['127.0.0.1', '10.1.2.3', '192.168.0.1', '172.16.0.1', '169.254.169.254', '169.254.1.1', '100.64.0.1', '0.0.0.0',
            '::1', '[::1]', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::7f00:1', '64:ff9b::a00:1',
            '2002:7f00:1::', '2001:0:4136:e378:8000:63bf:3fff:fdd2'];
          let id = 1;
          for (const host of targets) await t.blocked(c, id++, host);
          equal(t.network.dials.length + t.network.lookups.length, 0, 'lookups and dials');
        }));

        it('names that resolve to private, loopback, link-local, metadata, NAT64 or other wrapped addresses are refused after one lookup each', () => withRelay(doc(), async (t) => {
          const c = await t.connect(primary, v);
          const names = ['private.test', 'loopback.test', 'link-local.test', 'metadata.test', 'v6-loopback.test', 'mapped.test', 'nat64.test', 'sixtofour.test', 'teredo.test'];
          let id = 1;
          for (const host of names) await t.blocked(c, id++, host);
          deepEqual(t.network.lookups, names, 'each name looked up once');
          equal(t.network.dials.length, 0, 'dials');
        }));

        it('rebinding: one lookup per stream, the checked address is dialled, a second answer that is private is refused', () => withRelay(doc(), async (t) => {
          const c = await t.connect(primary, v);
          await t.echoes(c, 1, 'rebind.test');
          await t.blocked(c, 2, 'rebind.test');
          deepEqual(t.network.lookups, ['rebind.test', 'rebind.test'], 'lookups');
          deepEqual(t.network.dials, [{ address: PUBLIC, port: 443 }], 'dials');
        }, { names: { 'rebind.test': (n) => (n === 1 ? [PUBLIC] : ['127.0.0.1']) } }));

        it('a name with any non-public answer is refused (refuseMixed)', () => withRelay(doc(), async (t) => {
          const c = await t.connect(primary, v);
          await t.blocked(c, 1, 'mixed.test');
          equal(t.network.dials.length, 0, 'dials');
        }));

        it('a host that is not a name or an address, or a legacy IPv4 spelling, is refused as invalid (0x41) without a lookup', () => withRelay(doc(), async (t) => {
          const c = await t.connect(primary, v);
          let id = 1;
          for (const host of ['bad host', '', 'a..b', `${'a'.repeat(64)}.test`, '127.1', '0x7f.0.0.1', '2130706433', '017.0.0.1']) await t.blocked(c, id++, host, 443, C.invalidInfo);
          equal(t.network.lookups.length, 0, 'lookups');
        }));

        it('destinations: only the listed hosts', () => withRelay(doc({ destinations: ['public.test:443'] }), async (t) => {
          const c = await t.connect(primary, v);
          await t.echoes(c, 1, 'public.test');
          await t.blocked(c, 2, 'other-public.test');
          await t.blocked(c, 3, PUBLIC); // the address a listed name resolves to is not the name
        }));

        it('caps: streamsPerConnection', () => withRelay(doc({ caps: { streamsPerConnection: 2 } }), async (t) => {
          const c = await t.connect(primary, v);
          await t.echoes(c, 1, 'public.test');
          await t.echoes(c, 2, 'other-public.test');
          await t.blocked(c, 3, 'public.test', 80, C.throttled);
          c.close(1);
          await tick(20);
          await t.echoes(c, 4, 'public.test', 80);
        }));

        it('caps: perClient counts one client\'s streams over all its connections', () => withRelay(doc({ caps: { perClient: 1 } }), async (t) => {
          const a = await t.connect(primary, v);
          const b = await t.connect(primary, v);
          await t.echoes(a, 1, 'public.test');
          await t.blocked(b, 1, 'other-public.test', 443, C.throttled);
        }));

        it('caps: total counts every stream of the relay', () => withRelay(doc({ caps: { total: 1 } }), async (t) => {
          const a = await t.connect(primary, v);
          const b = await t.connect(primary, v);
          await t.echoes(a, 1, 'public.test');
          await t.blocked(b, 1, 'other-public.test', 443, C.throttled);
          a.close(1);
          await tick(20);
          await t.echoes(b, 2, 'other-public.test');
        }));

        it('caps: perHost counts streams to one dialled address, whatever name reached it', () => withRelay(doc({ caps: { perHost: 1 } }), async (t) => {
          const c = await t.connect(primary, v);
          await t.echoes(c, 1, 'public.test');
          await t.blocked(c, 2, 'also-public.test', 443, C.throttled);
          await t.blocked(c, 3, PUBLIC, 80, C.throttled);
          await t.echoes(c, 4, 'other-public.test');
        }));

        it('caps: bytesPerConnection ends the connection and no byte passes the cap', () => withRelay(doc({ caps: { bytesPerConnection: 40 } }), async (t) => {
          const c = await t.connect(primary, v);
          c.connect(1, 'public.test', 443);
          c.data(1, 'x'.repeat(10));
          await c.read(1, 10);
          c.data(1, 'y'.repeat(30)); // would make 50
          await c.closed();
          const close = c.packets.find((p) => p.type === T.CLOSE && p.id === 1);
          if (close) equal(close.reason, C.throttled, 'the stream\'s CLOSE');
          if (t.network.sockets.bytes > 20) fail(`${t.network.sockets.bytes} bytes reached the destination; the cap allowed 20 up`);
        }));

        it('idle: a quiet stream gets CLOSE 0x47, then the empty connection is closed', () => withRelay(doc({ caps: { idleTimeout: 5 } }), async (t) => {
          const c = await t.connect(primary, v);
          await t.echoes(c, 1, 'public.test');
          t.network.clock.advance(4000);
          t.relay.sweep();
          await tick(20);
          equal(c.packets.some((p) => p.type === T.CLOSE && p.id === 1), false, 'not idle before idleTimeout');
          t.network.clock.advance(1000);
          t.relay.sweep();
          equal((await c.closeOf(1)).reason, C.transferTimeout, 'CLOSE');
          equal(c.isClosed, false, 'the connection outlives its last stream by idleTimeout');
          t.network.clock.advance(5000);
          t.relay.sweep();
          await c.closed();
          equal(t.network.sockets.open, 0, 'destination sockets left open');
        }));

        it('the kill switch ends every stream and connection, and later clients are refused', () => withRelay(doc(), async (t) => {
          const a = await t.connect(primary, v);
          const b = await t.connect(primary, v);
          await t.echoes(a, 1, 'public.test');
          await t.echoes(b, 1, 'other-public.test');
          await t.relay.kill();
          await a.closed();
          await b.closed();
          equal(t.network.sockets.open, 0, 'destination sockets left open');
          await t.refused(primary, v);
        }));
      });
    }

    describe('UDP', () => {
      it('off by default: the v2 handshake does not offer UDP, and a UDP stream is refused (0x48)', () => withRelay(doc(), async (t) => {
        const c = await t.connect(primary, { version: 2, wantUdp: true });
        const info = await c.info();
        equal(info.extensions.includes(0x01), false, 'UDP extension offered');
        await t.blocked(c, 1, 'public.test', 443, C.hostBlocked, 0x02);
        equal(t.network.udpDials.length, 0, 'UDP dials');
        await t.echoes(c, 2, 'public.test'); // TCP still works
      }));

      it('with udp: true UDP is offered and works to a public address; the address rules still apply', () => withRelay(doc({ udp: true, ports: [53, 443] }), async (t) => {
        const c = await t.connect(primary, { version: 2, wantUdp: true });
        const info = await c.info();
        equal(info.extensions.includes(0x01), true, 'UDP extension offered');
        c.connect(1, 'public.test', 53, 0x02);
        c.data(1, 'ping');
        equal(dec.decode(await c.read(1, 4)), 'ping', 'the datagram echoes');
        await t.blocked(c, 2, 'private.test', 53, C.hostBlocked, 0x02);
        await t.blocked(c, 3, 'public.test', 25, C.hostBlocked, 0x02);
        deepEqual(t.network.udpDials, [{ address: PUBLIC, port: 53 }], 'UDP dials');
      }));
    });
  });
}
