// test/wisp-embedder.test.mjs -- what an embedder with its own rules per client builds on the Wisp core (browsermesh #490, as
// browsermesh-egress does): one guard per client, a cap and budgets shared over all of them (`reserve`), its own reasons and
// close codes, its request context, and revocation of a stream or a client.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createRelayGuard, createWispServer, dataChannelTransport, encodeWispInfo, RelayRefusal, WISP_CLOSE, WISP_EXTENSION } from '../src/wisp.mjs';
import { AddressGuardError } from '../src/address-guard.mjs';
import { createFakeNetwork, wispTestClient, CONFORMANCE_KEY as KEY } from '../src/testing.mjs';
import { fakeDataChannelPair } from './helpers/wisp-fakes.mjs';

const OTHER = 'b'.repeat(64);
const who = (fingerprint) => ({ kind: 'key', fingerprint });
const doc = (more = {}) => ({ version: 1, allowedKeys: [KEY, OTHER], ...more });
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const req = (more = {}) => ({ type: 'tcp', host: 'public.test', port: 443, ...more });
const refused = (p, reason, closeCode) => assert.rejects(p, (e) => { assert.ok(e instanceof RelayRefusal, String(e)); assert.deepEqual([e.reason, e.closeCode], [reason, closeCode]); return true; });

function guardOn(network, policy = doc(), options = {}) {
  return createRelayGuard(policy, { lookup: network.lookup, dial: network.dial, dialUdp: network.dialUdp, clock: network.clock, ...options });
}

/** A counter several guards share: `held` now, and every reason something was given back. */
function shared(max) {
  const s = { held: 0, reasons: [], leases: new Set(), asked: [] };
  s.reserve = (d) => {
    s.asked.push(d);
    if (s.held >= max) return { reason: 'cap-total', closeCode: WISP_CLOSE.throttled };
    s.held++;
    let mine;
    return { opened(lease) { mine = lease; s.leases.add(lease); }, release(reason) { s.held--; s.reasons.push(reason); s.leases.delete(mine); } };
  };
  return s;
}

/** A session over a fake data channel, with the test kit's client. */
async function session(guard, { fingerprint = KEY, server: options = {}, extensions, version = 2 } = {}) {
  const [srv, cli] = fakeDataChannelPair();
  const server = createWispServer({ guard, ...options });
  const ended = server.serve(dataChannelTransport(srv, { client: who(fingerprint) }), { version });
  if (extensions) {
    const frames = [];
    cli.addEventListener('message', (e) => frames.push(new Uint8Array(e.data)));
    await new Promise((r) => cli.addEventListener('open', r));
    cli.send(encodeWispInfo({ extensions }));
    return { server, ended, cli, frames };
  }
  const c = wispTestClient({
    send: (b) => { if (cli.readyState === 'open') cli.send(b); else cli.addEventListener('open', () => cli.send(b)); },
    onMessage: (cb) => cli.addEventListener('message', (e) => cb(new Uint8Array(e.data))),
    onClose: (cb) => cli.addEventListener('close', () => cb({})),
    close: () => cli.close(),
  });
  await c.ready();
  return { server, ended, cli, c };
}

describe('reserve: what guards share', () => {
  it('one cap over two clients that each have their own policy and guard', async () => {
    const network = createFakeNetwork();
    const total = shared(2);
    const a = guardOn(network, doc({ ports: [443] }), { reserve: total.reserve }).connect(who(KEY)).connection;
    const b = guardOn(network, doc({ ports: [443, 80], caps: { perHost: 1 } }), { reserve: total.reserve }).connect(who(OTHER)).connection;
    await refused(a.openStream(req({ port: 80 })), 'port-refused', 0x48);
    const one = await a.openStream(req());
    await b.openStream(req({ port: 80 }));
    await refused(a.openStream(req()), 'cap-total', 0x49);
    assert.equal(network.lookups.length, 2, 'refused before the lookup');
    one.release('closed');
    assert.equal(total.held, 1);
    await refused(b.openStream(req({ port: 80 })), 'cap-per-host', 0x49);
    assert.equal(total.held, 1, 'a stream that failed to open gives its place back');
    assert.deepEqual(total.reasons, ['closed', 'cap-per-host']);
    b.close('gone');
    assert.deepEqual([total.held, total.reasons.at(-1)], [0, 'gone']);
  });

  it('streams opening at once cannot pass it together, and the guard\'s own caps are asked first', async () => {
    const network = createFakeNetwork();
    const total = shared(3);
    const conn = guardOn(network, doc({ caps: { streamsPerConnection: 4 } }), { reserve: total.reserve }).connect(who(KEY)).connection;
    const got = await Promise.allSettled(Array.from({ length: 6 }, () => conn.openStream(req())));
    assert.equal(got.filter((r) => r.status === 'fulfilled').length, 3);
    assert.ok(got.filter((r) => r.status === 'rejected').every((r) => r.reason.reason === 'cap-total'));
    const small = shared(3);
    const tight = guardOn(network, doc({ caps: { streamsPerConnection: 1 } }), { reserve: small.reserve }).connect(who(KEY)).connection;
    await tight.openStream(req());
    await refused(tight.openStream(req()), 'cap-per-connection', 0x49);
    assert.equal(small.asked.length, 1);
  });

  it('a reserve that throws, returns nothing or returns a promise refuses (not-reserved, 0x49)', async () => {
    for (const reserve of [() => { throw new Error('boom'); }, () => undefined, () => true, async () => ({ release() {} })]) {
      const guard = guardOn(createFakeNetwork(), doc(), { reserve });
      await refused(guard.connect(who(KEY)).connection.openStream(req()), 'not-reserved', 0x49);
      assert.equal(guard.counters().streams.opening, 0);
    }
    assert.throws(() => createRelayGuard(doc(), { reserve: {} }), /reserve must be a function/);
  });

  it('a kill from inside reserve gives back what it held', async () => {
    let released = 0;
    const guard = guardOn(createFakeNetwork(), doc(), { reserve: () => { guard.kill(); return { release() { released++; } }; } });
    await refused(guard.connect(who(KEY)).connection.openStream(req()), 'killed', 0x48);
    assert.equal(released, 1);
  });

  it('account ends one stream on a byte budget with the embedder\'s reason; the other stream goes on', async () => {
    let left = 10;
    const released = [];
    const reserve = ({ context }) => ({ account: (_d, n) => { if (context !== 'metered') return true; left -= n; return left >= 0 || 'byte-budget'; }, release: (r) => released.push(r) });
    const guard = guardOn(createFakeNetwork(), doc(), { reserve });
    const conn = guard.connect(who(KEY)).connection;
    const metered = await conn.openStream(req({ context: 'metered' }));
    const free = await conn.openStream(req());
    const ends = [];
    metered.onEnd((e) => ends.push(e));
    assert.equal(metered.account('up', 6), true);
    assert.equal(metered.account('down', 6), false);
    assert.equal(metered.account('down', 1), false);
    assert.deepEqual(ends, [{ reason: 'byte-budget', closeCode: 0x49 }]);
    assert.deepEqual(released, ['byte-budget']);
    assert.equal(free.account('up', 100), true);
    assert.equal(conn.bytes, 106, 'the bytes that were refused are not counted');
    assert.equal(guard.counters().ended.streams['byte-budget'], 1);
  });
});

describe('authorizeDestination', () => {
  it('is given the request\'s context and may choose the close code; one out of range falls back', async () => {
    const seen = [];
    const answers = [{ reason: 'budget', closeCode: 0x49, why: 'rate' }, { reason: 'odd', closeCode: 4000 }, true];
    const conn = guardOn(createFakeNetwork(), doc(), { authorizeDestination: (d) => { seen.push(d.context); return answers.shift(); } }).connect(who(KEY)).connection;
    const context = { grant: null };
    await refused(conn.openStream(req({ context })), 'budget', 0x49);
    await refused(conn.openStream(req()), 'odd', 0x48);
    await conn.openStream(req({ context }));
    assert.deepEqual(seen, [context, undefined, context]);
    assert.equal(seen[0], context);
  });
});

describe('a dialler that judges the address too', () => {
  it('its ADDRESS_REFUSED is address-refused (0x48) with the addresses; its RelayRefusal is kept, and no other answer is tried', async () => {
    const network = createFakeNetwork();
    const two = async () => ['93.184.216.34', '93.184.216.35'];
    const refusedList = [{ address: '64:ff9b::7f00:1', class: 'loopback' }];
    const judged = guardOn(network, doc(), { lookup: two, dial: async () => { throw new AddressGuardError('ADDRESS_REFUSED', 'no', { refused: refusedList }); } });
    await assert.rejects(judged.connect(who(KEY)).connection.openStream(req()), (e) => {
      assert.deepEqual([e.reason, e.closeCode, e.refused?.[0]?.class], ['address-refused', 0x48, 'loopback']);
      return true;
    });
    let dials = 0;
    const own = guardOn(network, doc(), { lookup: two, dial: async () => { dials++; throw new RelayRefusal('veto', 0x48); } });
    await refused(own.connect(who(KEY)).connection.openStream(req()), 'veto', 0x48);
    assert.equal(dials, 1);
  });

  it('a name with a private answer names the refused addresses on the refusal', async () => {
    const conn = guardOn(createFakeNetwork()).connect(who(KEY)).connection;
    await assert.rejects(conn.openStream(req({ host: 'mixed.test' })), (e) => e.reason === 'address-refused' && e.refused.some((r) => r.address === '10.0.0.9' && r.class === 'private'));
  });
});

describe('dialHost: the embedder\'s own checked dial, from the name to a socket', () => {
  const sock = () => ({ destroyed: false, on() {}, destroy() { this.destroyed = true; } });
  const via = (dialHost, policy = doc(), more = {}) => {
    const guard = createRelayGuard(policy, { dialHost, ...more });
    return { guard, conn: guard.connect(who(KEY)).connection };
  };

  it('is given the name once, with the context; the lease has the address it reports', async () => {
    const asked = [];
    const s = sock();
    const { conn } = via(async (t) => { asked.push([t.host, t.port, t.context, t.signal instanceof AbortSignal, t.timeoutMs]); return { socket: s, address: '93.184.216.34', class: 'public' }; }, doc(), { connectTimeoutMs: 700 });
    const lease = await conn.openStream(req({ context: 'ctx' }));
    assert.deepEqual(asked, [['public.test', 443, 'ctx', true, 700]]);
    assert.deepEqual([lease.address, lease.family, lease.class, lease.socket], ['93.184.216.34', 4, 'public', s]);
    await refused(conn.openStream(req({ port: 25 })), 'mail-port', 0x48);
    assert.equal(asked.length, 1);
  });

  it('an address that is not public is refused whatever the dialler calls it, and the socket is closed', async () => {
    for (const [address, cls, expected] of [['64:ff9b::7f00:1', 'public', 'loopback'], ['10.0.0.1', undefined, 'private'], ['93.184.216.34', 'private', 'private'], ['public.test', 'public', 'invalid']]) {
      const s = sock();
      const { conn, guard } = via(async () => ({ socket: s, address, class: cls }));
      await assert.rejects(conn.openStream(req()), (e) => { assert.deepEqual([e.reason, e.closeCode, e.refused], ['address-refused', 0x48, [{ address, class: expected }]]); return true; });
      assert.equal(s.destroyed, true, address);
      assert.equal(guard.counters().streams.opening, 0);
    }
  });

  it('a private address named as such is refused before the dialler is asked', async () => {
    let dials = 0;
    const { conn } = via(async () => { dials++; return { socket: sock(), address: '93.184.216.34' }; });
    for (const host of ['127.0.0.1', '[::1]', '169.254.169.254', '::ffff:10.0.0.1']) await refused(conn.openStream(req({ host })), 'address-refused', 0x48);
    assert.equal(dials, 0);
    await conn.openStream(req({ host: '93.184.216.34' }));
    assert.equal(dials, 1);
  });

  it('perHost counts the address it reports', async () => {
    const made = [];
    const { conn } = via(async () => { made.push(sock()); return { socket: made.at(-1), address: '93.184.216.34' }; }, doc({ caps: { perHost: 1 } }));
    const first = await conn.openStream(req());
    await refused(conn.openStream(req({ host: 'other-public.test' })), 'cap-per-host', 0x49);
    assert.deepEqual(made.map((s) => s.destroyed), [false, true]);
    first.release();
    await conn.openStream(req());
  });

  it('its errors keep their meaning; no answer in time, an abort and a kill close the socket that still comes', async () => {
    for (const [code, reason, close] of [['ADDRESS_REFUSED', 'address-refused', 0x48], ['NAME_NOT_FOUND', 'name-not-found', 0x42], ['LOOKUP_FAILED', 'lookup-failed', 0x42], ['CONNECTION_REFUSED', 'connect-refused', 0x44], ['TIMEOUT', 'timeout', 0x43]]) {
      await refused(via(async () => { throw new AddressGuardError(code, 'x'); }).conn.openStream(req()), reason, close);
    }
    await refused(via(() => { throw new Error('sync'); }).conn.openStream(req()), 'unreachable', 0x42);
    await refused(via(async () => undefined).conn.openStream(req()), 'unreachable', 0x42);
    const slow = () => { const h = { socket: sock() }; h.dial = (t) => { h.signal = t.signal; return new Promise((r) => { h.answer = () => r({ socket: h.socket, address: '93.184.216.34' }); }); }; return h; };
    const late = slow();
    await refused(via(late.dial, doc(), { connectTimeoutMs: 20 }).conn.openStream(req()), 'timeout', 0x43);
    assert.equal(late.signal.aborted, true);
    const given = slow();
    const ac = new AbortController();
    const p = via(given.dial).conn.openStream(req({ signal: ac.signal }));
    await tick();
    ac.abort();
    await refused(p, 'aborted', 0x01);
    const dead = slow();
    const k = via(dead.dial);
    const q = k.conn.openStream(req());
    await tick();
    k.guard.kill();
    dead.answer();
    await refused(q, 'killed', 0x48);
    for (const h of [late, given]) h.answer();
    await tick();
    assert.deepEqual([late, given, dead].map((h) => h.socket.destroyed), [true, true, true]);
  });

  it('UDP needs dialHostUdp; giving both kinds of dialler is a TypeError', async () => {
    const udp = { policy: doc({ udp: true }) };
    const tcpOnly = via(async () => ({ socket: sock(), address: '93.184.216.34' }), udp.policy);
    assert.equal(tcpOnly.guard.udpAvailable, false);
    await refused(tcpOnly.conn.openStream(req({ type: 'udp' })), 'udp-off', 0x48);
    const both = createRelayGuard(udp.policy, { dialHostUdp: async () => ({ socket: sock(), address: '93.184.216.34' }) });
    assert.equal(both.udpAvailable, true);
    assert.equal((await both.connect(who(KEY)).connection.openStream(req({ type: 'udp' }))).type, 'udp');
    const f = async () => ({});
    assert.throws(() => createRelayGuard(doc(), { dialHost: f, dial: f }), /not both/);
    assert.throws(() => createRelayGuard(doc(), { dialHost: f, lookup: f }), /not both/);
    assert.throws(() => createRelayGuard(doc(), { dialHostUdp: f, dialUdp: f }), /not both/);
  });
});

describe('revocation', () => {
  it('ending a lease closes that stream with the given code, closes its socket and leaves the session', async () => {
    const network = createFakeNetwork();
    const book = shared(10);
    const { c, cli, ended } = await session(guardOn(network, doc(), { reserve: book.reserve }));
    c.connect(1, 'public.test', 443);
    c.connect(2, 'other-public.test', 443);
    c.data(1, 'a'); c.data(2, 'b');
    await c.read(1, 1); await c.read(2, 1);
    [...book.leases].find((l) => l.host === 'public.test').end('revoked', WISP_CLOSE.hostBlocked);
    assert.equal((await c.closeOf(1)).reason, 0x48);
    assert.deepEqual([network.sockets.open, book.held, book.reasons], [1, 1, ['revoked']]);
    c.data(2, 'still');
    await c.read(2, 5);
    cli.close();
    await ended;
    assert.equal(book.held, 0);
  });

  it('a lease ended as it opens never carries a byte: the client gets the close code and no socket stays open', async () => {
    const network = createFakeNetwork();
    const guard = guardOn(network, doc(), { reserve: () => ({ release() {}, opened: (lease) => lease.end('too-late', 0x47) }) });
    const { c, cli } = await session(guard);
    c.connect(1, 'public.test', 443);
    c.data(1, 'waiting');
    assert.equal((await c.closeOf(1)).reason, 0x47);
    await tick(20);
    assert.equal(c.packets.some((p) => p.type === 0x02), false);
    assert.equal(network.sockets.open, 0);
    assert.equal(guard.counters().streams.open, 0);
    cli.close();
  });

  it('ending a connection closes its streams (0x48) and the session, with the embedder\'s reason', async () => {
    const network = createFakeNetwork();
    const guard = guardOn(network);
    let connection;
    const own = { get udpAvailable() { return guard.udpAvailable; }, connect: (client) => { const r = guard.connect(client); if (r.ok) connection = r.connection; return r; } };
    const { c, ended } = await session(own);
    c.connect(1, 'public.test', 443);
    c.data(1, 'a');
    await c.read(1, 1);
    connection.end('revoked');
    assert.deepEqual(await ended, { reason: 'revoked' });
    assert.equal(c.packets.filter((p) => p.type === 0x04 && p.id === 1).at(-1)?.reason ?? (await c.closeOf(1)).reason, 0x48);
    assert.deepEqual([network.sockets.open, guard.counters().connections, guard.killed], [0, 0, false]);
    connection.end('again');
    assert.equal(guard.counters().ended.connections.again, undefined);
  });
});

describe('an embedder that answers badly', () => {
  /** What `fn` leaves unhandled: any of it would end a real relay's process. */
  async function unhandledIn(fn) {
    const seen = [];
    const was = process.listeners('unhandledRejection');
    process.removeAllListeners('unhandledRejection');
    process.on('unhandledRejection', (e) => seen.push(e));
    try { await fn(); await tick(20); } finally {
      process.removeAllListeners('unhandledRejection');
      for (const l of was) process.on('unhandledRejection', l);
    }
    return seen;
  }

  it('a dialler\'s RelayRefusal without a close code, or with one that is no byte, still tells the client', async () => {
    for (const kind of ['dial', 'dialHost']) {
      for (const [error, code] of [[new RelayRefusal('veto'), 0x48], [new RelayRefusal('veto', 300), 0x48], [new RelayRefusal('timeout'), 0x43], [new RelayRefusal('veto', 0x49), 0x49]]) {
        assert.deepEqual(await unhandledIn(async () => {
          const network = createFakeNetwork();
          const { c, cli } = await session(kind === 'dial' ? guardOn(network, doc(), { dial: async () => { throw error; } }) : createRelayGuard(doc(), { dialHost: async () => { throw error; } }));
          c.connect(1, 'public.test', 443);
          assert.equal((await c.closeOf(1)).reason, code, `${kind} ${error.reason}`);
          cli.close();
        }), []);
      }
    }
  });

  it('a dialHost error that cannot be read is unreachable, at once', async () => {
    for (const error of [Object.create(null), Object.assign(new Error('x'), { code: 'ADDRESS_REFUSED', refused: [null] })]) {
      assert.deepEqual(await unhandledIn(async () => {
        const guard = createRelayGuard(doc(), { dialHost: async () => { throw error; }, connectTimeoutMs: 1000 });
        await refused(guard.connect(who(KEY)).connection.openStream(req()), 'unreachable', 0x42);
      }), []);
    }
  });

  it('a reservation hook that is async and rejects refuses or ends the stream, and leaves nothing unhandled', async () => {
    const no = async () => { throw new Error('later'); };
    assert.deepEqual(await unhandledIn(async () => {
      await refused(guardOn(createFakeNetwork(), doc(), { reserve: no }).connect(who(KEY)).connection.openStream(req()), 'not-reserved', 0x49);
      const lease = await guardOn(createFakeNetwork(), doc(), { reserve: () => ({ release: no, opened: no, account: no }) }).connect(who(KEY)).connection.openStream(req());
      assert.equal(lease.account('up', 1), false);
    }), []);
  });

  it('ending a connection with an empty reason ends it once, and for good', async () => {
    const guard = guardOn(createFakeNetwork());
    let connection;
    const own = { get udpAvailable() { return guard.udpAvailable; }, connect: (client) => { const r = guard.connect(client); connection = r.connection; return r; } };
    const { ended, server } = await session(own);
    connection.end('');
    assert.deepEqual(await ended, { reason: 'ended' });
    assert.equal(server.counters().connections, 0);
    await refused(connection.openStream(req()), 'killed', 0x48);
  });
});

describe('requireUdpExtension', () => {
  const connectUdp = Uint8Array.from([0x01, 1, 0, 0, 0, 0x02, 0xbb, 0x01, ...new TextEncoder().encode('public.test')]);
  it('refuses UDP from a v2 client that did not list the extension, and only then', async () => {
    for (const [requireUdpExtension, extensions, blocked] of [[true, [], true], [true, [{ id: WISP_EXTENSION.UDP }], false], [undefined, [], false]]) {
      const guard = guardOn(createFakeNetwork(), doc({ udp: true }));
      const { cli, frames, server } = await session(guard, { extensions, server: requireUdpExtension === undefined ? {} : { requireUdpExtension } });
      cli.send(connectUdp);
      await tick(30);
      assert.equal(frames.some((f) => f[0] === 0x04 && f[5] === 0x48), blocked, JSON.stringify([requireUdpExtension, extensions]));
      assert.equal(guard.counters().streams.opened, blocked ? 0 : 1);
      assert.equal(server.counters().udpNotNegotiated, blocked ? 1 : 0);
      cli.close();
    }
    assert.throws(() => createWispServer({ guard: guardOn(createFakeNetwork()), requireUdpExtension: 'yes' }), /requireUdpExtension/);
  });
});

it('a carrier that reuses its receive buffer does not change bytes that wait for their destination', async () => {
  const written = [];
  let open;
  const socket = { on() { return this; }, write(b, cb) { written.push(Buffer.from(b).toString()); cb?.(); return true; }, pause() {}, resume() {}, end() {}, destroy() {} };
  const guard = guardOn(createFakeNetwork(), doc(), { dial: () => new Promise((r) => { open = () => r(socket); }) });
  let deliver;
  const closers = [];
  const transport = { client: who(KEY), wispVersion: 1, maxMessageBytes: 65536, highWater: 1 << 20, bufferedAmount: 0, send() {}, onDrain() {}, onMessage: (cb) => { deliver = cb; }, onClose: (cb) => closers.push(cb), close() {} };
  const ended = createWispServer({ guard }).serve(transport);
  const buffer = new Uint8Array(64);
  const put = (...b) => { buffer.fill(0); buffer.set(b); deliver(buffer.subarray(0, b.length)); };
  put(0x01, 1, 0, 0, 0, 1, 0xbb, 1, ...new TextEncoder().encode('public.test'));
  put(0x02, 1, 0, 0, 0, 0x61, 0x62);
  put(0x02, 1, 0, 0, 0, 0x63, 0x64);
  buffer.fill(0x7a);
  while (!open) await tick();
  open();
  await tick(5);
  assert.deepEqual(written, ['ab', 'cd']);
  closers[0]({});
  await ended;
});
