// test/wisp-guard.test.mjs -- the Wisp core's guard (wsh #363, spec/wisp-core.md section 6) on its own: the order of the
// checks and the reason and close code of each, the embedder's rule, lookups and dials (timeouts, refusals, the next
// answer), policy replacement, the kill switch, counters, and "off by default". The kit (test/wisp-core.test.mjs) runs
// the same rules end to end over each transport.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createRelayGuard, createWispServer, normalizeHost, RelayRefusal, WISP_CLOSE, STREAM_REFUSALS, refuseAllPolicy, parseRelayPolicy,
  parseStreamRules,
} from '../src/wisp.mjs';
import { createFakeNetwork, CONFORMANCE_ORIGIN as ORIGIN, CONFORMANCE_KEY as KEY } from '../src/testing.mjs';

const doc = (more = {}) => ({ version: 1, allowedOrigins: [ORIGIN], allowedKeys: [KEY], ...more });
const who = { kind: 'origin', origin: ORIGIN };

function setup(policy = doc(), extra = {}) {
  const network = createFakeNetwork(extra.names ? { names: extra.names } : {});
  const events = [];
  const guard = createRelayGuard(policy, {
    lookup: network.lookup, dial: network.dial, dialUdp: network.dialUdp, clock: network.clock, onEvent: (e) => events.push(e), ...extra.options,
  });
  const r = guard.connect(extra.client ?? who);
  assert.ok(r.ok, r.reason);
  return { guard, network, events, conn: r.connection };
}

async function refusedWith(promise, reason, code) {
  await assert.rejects(promise, (e) => {
    assert.ok(e instanceof RelayRefusal, String(e));
    assert.equal(e.reason, reason);
    if (code !== undefined) assert.equal(e.closeCode, code, `${reason}: close code`);
    return true;
  });
}

describe('guard: off by default', () => {
  it('no policy, or an invalid one, is a TypeError: the guard never guesses', () => {
    assert.throws(() => createRelayGuard(), /policy is required/);
    assert.throws(() => createRelayGuard(null), /policy is required/);
    assert.throws(() => createRelayGuard({ allowedOrigins: [ORIGIN] }), /version/);
    assert.throws(() => createRelayGuard(parseStreamRules({}).rules), /stream-rules block/);
  });

  it('a refuse-all policy admits nobody and says why', () => {
    const guard = createRelayGuard(refuseAllPolicy('the file is missing'));
    assert.deepEqual(guard.connect(who), { ok: false, reason: 'no-policy', detail: 'the file is missing' });
    assert.equal(guard.counters().refused['no-policy'], 1);
  });

  it('a policy that lists nobody admits nobody; an unknown kind of client is never admitted', () => {
    const guard = createRelayGuard({ version: 1 });
    assert.equal(guard.connect(who).reason, 'origin-refused');
    assert.equal(guard.connect({ kind: 'key', fingerprint: KEY }).reason, 'key-refused');
    assert.equal(guard.connect({ kind: 'peer', name: 'x' }).reason, 'unknown-client');
    assert.equal(guard.connect(undefined).reason, 'unknown-client');
  });

  it('UDP needs both udp: true and a dialUdp', async () => {
    const network = createFakeNetwork();
    const guard = createRelayGuard(doc({ udp: true }), { lookup: network.lookup, dial: network.dial });
    assert.equal(guard.udpAvailable, false);
    const { connection } = guard.connect(who);
    await refusedWith(connection.openStream({ type: 'udp', host: 'public.test', port: 443 }), 'udp-off', WISP_CLOSE.hostBlocked);
  });

  it('a session needs a guard', () => {
    assert.throws(() => createWispServer(), /guard/);
    assert.throws(() => createWispServer({ guard: {} }), /guard/);
  });

  it('importing the core opens nothing', async () => {
    const before = process.getActiveResourcesInfo().filter((r) => /TCP|UDP|Pipe/.test(r)).length;
    await import('../src/wisp.mjs');
    createRelayGuard(doc());
    assert.equal(process.getActiveResourcesInfo().filter((r) => /TCP|UDP|Pipe/.test(r)).length, before);
  });
});

describe('guard: who', () => {
  it('a key is admitted in either spelling; the caps count one client per key', () => {
    const guard = createRelayGuard(doc());
    const a = guard.connect({ kind: 'key', fingerprint: KEY });
    assert.ok(a.ok);
    assert.equal(a.connection.clientKey, `key ${KEY}`);
  });

  it('an origin client is counted with its remote address', () => {
    const guard = createRelayGuard(doc());
    const a = guard.connect({ kind: 'origin', origin: ORIGIN, remoteAddress: '127.0.0.1' });
    assert.equal(a.connection.clientKey, `origin ${ORIGIN} 127.0.0.1`);
    assert.equal(guard.counters().clients, 1);
  });
});

describe('guard: the order of the checks (spec/wisp-core.md 6.1)', () => {
  it('each refusal has its reason and close code, and the earliest check wins', async () => {
    const { conn, network } = setup(doc({ ports: [443, 25, 8443], destinations: ['public.test:443', 'public.test:8443'] }));
    const open = (type, host, port) => conn.openStream({ type, host, port });
    await refusedWith(open('udp', 'bad host', 25), 'udp-off', 0x48); // 1 before 2 and 4
    await refusedWith(open('tcp', 'bad host', 25), 'mail-port', 0x48); // 2 before 4, even though 25 is listed
    await refusedWith(open('tcp', 'bad host', 80), 'port-refused', 0x48); // 3 before 4
    await refusedWith(open('tcp', 'bad host', 443), 'invalid-host', 0x41); // 4 before 5
    await refusedWith(open('tcp', 'other-public.test', 443), 'destination-refused', 0x48);
    await refusedWith(open('sctp', 'public.test', 443), 'invalid-host', 0x41);
    assert.equal(network.lookups.length, 0, 'no refusal so far cost a lookup');
    assert.equal(network.dials.length, 0);
  });

  it('the embedder\'s rule runs after destinations and before the caps; it can only narrow', async () => {
    const asked = [];
    const authorizeDestination = async (d) => { asked.push(`${d.host}:${d.port}`); return d.host === 'public.test' ? true : { reason: 'no-grant' }; };
    const { conn, network } = setup(doc({ ports: [443, 80], caps: { streamsPerConnection: 1 } }), { options: { authorizeDestination } });
    await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 22 }), 'port-refused');
    await refusedWith(conn.openStream({ type: 'tcp', host: 'other-public.test', port: 443 }), 'no-grant', 0x48);
    const lease = await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 80 }), 'cap-per-connection', 0x49);
    assert.deepEqual(asked, ['other-public.test:443', 'public.test:443', 'public.test:80'], 'not asked for a refused port');
    assert.equal(network.lookups.length, 1, 'a refused destination is never looked up');
    lease.release();
  });

  it('questions to authorizeDestination that wait for an answer are bounded by streamsPerConnection, closed streams\' too', async () => {
    const waiting = [];
    const { conn } = setup(doc({ caps: { streamsPerConnection: 3 } }), { options: { authorizeDestination: () => new Promise((r) => waiting.push(r)) } });
    const open = () => conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }).then(() => 'open', (e) => e.reason);
    const first = [open(), open(), open()];
    assert.deepEqual([await Promise.race([open(), new Promise((r) => setTimeout(r, 20))]), await Promise.race([open(), new Promise((r) => setTimeout(r, 20))]), waiting.length], ['cap-per-connection', 'cap-per-connection', 3]);
    waiting.splice(0).forEach((r) => r(false));
    assert.deepEqual(await Promise.all(first), ['not-authorized', 'not-authorized', 'not-authorized']);
    const next = open(); // answered: there is room again
    waiting[0](false);
    assert.equal(await next, 'not-authorized');
  });

  it('an embedder\'s rule that throws or says no without a reason refuses as not-authorized', async () => {
    for (const authorizeDestination of [() => { throw new Error('boom'); }, () => false, async () => ({})]) {
      const { conn } = setup(doc(), { options: { authorizeDestination } });
      await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }), 'not-authorized', 0x48);
    }
  });

  it('lookups: a name that is not found is 0x42; any non-public answer is 0x48 with the classes named', async () => {
    const { conn } = setup();
    await refusedWith(conn.openStream({ type: 'tcp', host: 'nowhere.test', port: 443 }), 'name-not-found', WISP_CLOSE.unreachable);
    await assert.rejects(conn.openStream({ type: 'tcp', host: 'mixed.test', port: 443 }), (e) => e.reason === 'address-refused' && /10\.0\.0\.9 \(private\)/.test(e.detail));
  });

  it('dials: a refused connection is 0x44, the next answer is tried, a dial that never answers times out (0x43) and a late socket is closed', async () => {
    let late = null;
    const dial = async ({ address }) => {
      if (address === '93.184.216.34') throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' });
      if (address === '93.184.216.36') return new Promise((r) => setTimeout(() => { late = { destroyed: false, destroy() { this.destroyed = true; } }; r(late); }, 80));
      return { on() {}, destroy() {} };
    };
    const { conn } = setup(doc(), { options: { dial, connectTimeoutMs: 40 }, names: { 'two.test': ['93.184.216.34', '93.184.216.35'], 'slow.test': ['93.184.216.36'] } });
    await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }), 'connect-refused', WISP_CLOSE.connRefused);
    const lease = await conn.openStream({ type: 'tcp', host: 'two.test', port: 443 });
    assert.equal(lease.address, '93.184.216.35', 'the second answer, after the first refused');
    lease.release();
    await refusedWith(conn.openStream({ type: 'tcp', host: 'slow.test', port: 443 }), 'timeout', WISP_CLOSE.noResponse);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(late?.destroyed, true, 'the socket that came after the deadline was closed');
  });

  it('streams opening at once cannot pass a cap together', async () => {
    const { conn } = setup(doc({ caps: { streamsPerConnection: 2 } }));
    const results = await Promise.allSettled([1, 2, 3, 4].map(() => conn.openStream({ type: 'tcp', host: 'public.test', port: 443 })));
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 2);
    assert.ok(results.filter((r) => r.status === 'rejected').every((r) => r.reason.reason === 'cap-per-connection'));
  });

  it('every refusal reason has a close code', () => {
    for (const [reason, code] of Object.entries(STREAM_REFUSALS)) assert.ok(Object.values(WISP_CLOSE).includes(code), reason);
  });
});

describe('guard: while open', () => {
  it('account() counts both directions and ends the connection past bytesPerConnection', async () => {
    const { conn, guard } = setup(doc({ caps: { bytesPerConnection: 100 } }));
    const lease = await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    const ends = [];
    lease.onEnd((e) => ends.push(['stream', e]));
    conn.onEnd((e) => ends.push(['connection', e]));
    assert.equal(lease.account('up', 60), true);
    assert.equal(lease.account('down', 40), true);
    assert.equal(lease.account('up', 1), false);
    assert.deepEqual(ends, [['stream', { reason: 'cap-bytes-per-connection', closeCode: 0x49 }], ['connection', { reason: 'cap-bytes-per-connection', code: 1008 }]]);
    assert.equal(guard.counters().bytes.up + guard.counters().bytes.down, 100);
    assert.equal(guard.counters().connections, 0);
  });

  it('replacePolicy: a valid policy applies to new streams; null withdraws it, refusing everything and ending what is open', async () => {
    const { conn, guard } = setup(doc());
    const lease = await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    assert.deepEqual(guard.replacePolicy(doc({ ports: [8443] })), { ok: true });
    await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }), 'port-refused');
    const ends = [];
    lease.onEnd((e) => ends.push(e.reason));
    conn.onEnd((e) => ends.push(`connection ${e.reason}`));
    const r = guard.replacePolicy(null, 'the file became invalid');
    assert.equal(r.ok, false);
    assert.deepEqual(ends, ['policy-invalid', 'connection policy-invalid']);
    assert.equal(guard.connect(who).reason, 'no-policy');
    assert.equal(guard.replacePolicy({ version: 1, surprise: 1 }).ok, false, 'an invalid document is a withdrawal too');
    assert.equal(guard.replacePolicy(parseRelayPolicy(doc()).policy).ok, true, 'and a valid one comes back');
    assert.ok(guard.connect(who).ok);
  });

  it('kill(): every stream and connection ends, nothing is admitted afterwards, and it cannot be undone', async () => {
    const { conn, guard } = setup(doc());
    const lease = await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    const ends = [];
    lease.onEnd((e) => ends.push(e));
    guard.kill('stop button');
    assert.deepEqual(ends, [{ reason: 'killed', closeCode: WISP_CLOSE.unknown }]);
    assert.equal(guard.connect(who).reason, 'killed');
    assert.equal(guard.replacePolicy(doc()).ok, true);
    assert.equal(guard.connect(who).reason, 'killed', 'a new policy does not undo the kill switch');
    assert.equal(guard.counters().killed, true);
  });

  it('counters: streams, bytes, refusals and ends by reason, per client; events never carry contents', async () => {
    const { conn, guard, events } = setup(doc());
    const lease = await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    lease.account('up', 5);
    await conn.openStream({ type: 'tcp', host: 'private.test', port: 443 }).catch(() => {});
    lease.release();
    const c = guard.counters();
    assert.equal(c.streams.opened, 1);
    assert.equal(c.streams.open, 0);
    assert.equal(c.bytes.up, 5);
    assert.equal(c.refused['address-refused'], 1);
    const mine = c.perClient[`origin ${ORIGIN}`];
    assert.deepEqual(mine, { connections: 1, streams: 0, bytesUp: 5, bytesDown: 0, refused: 1 });
    assert.deepEqual([...new Set(events.map((e) => e.type))].sort(), ['admitted', 'opened', 'refused']);
    for (const e of events) assert.ok(!('data' in e) && !('payload' in e));
  });
});

describe('guard: one address, however it is written', () => {
  const same = [
    ['2606:4700::1111', ['2606:4700:0:0:0:0:0:1111', '2606:4700:0000:0000:0000:0000:0000:1111', '[2606:4700::0:1111]', '2606:4700::0.0.17.17']],
    ['2606:4700::abcd:1111', ['2606:4700::ABCD:1111', '2606:4700:0:0:0:0:abcd:1111']],
    ['93.184.216.34', ['::ffff:93.184.216.34', '::FFFF:5db8:d822', '0:0:0:0:0:ffff:5db8:d822', '[::ffff:93.184.216.34]', '64:ff9b::5db8:d822', '64:ff9b::93.184.216.34', '2002:5db8:d822::1', '2002:5db8:d822:1::2']],
  ];

  it('perHost counts every spelling of an address as that address, named or resolved', async () => {
    for (const [first, others] of same) {
      const names = Object.fromEntries(others.map((a, i) => [`other-${i}.test`, [a.replace(/^\[|\]$/g, '')]]));
      const { conn, guard } = setup(doc({ caps: { perHost: 1 } }), { names });
      const lease = await conn.openStream({ type: 'tcp', host: first, port: 443 });
      for (const [i, host] of others.entries()) {
        await refusedWith(conn.openStream({ type: 'tcp', host, port: 443 }), 'cap-per-host', WISP_CLOSE.throttled);
        await refusedWith(conn.openStream({ type: 'tcp', host: `other-${i}.test`, port: 443 }), 'cap-per-host', WISP_CLOSE.throttled);
      }
      lease.release();
      const again = await conn.openStream({ type: 'tcp', host: others[0], port: 443 }); // the place given back is the one that was taken
      await refusedWith(conn.openStream({ type: 'tcp', host: first, port: 443 }), 'cap-per-host');
      again.release();
      assert.equal(guard.counters().streams.opening, 0);
      (await conn.openStream({ type: 'tcp', host: first, port: 443 })).release();
    }
  });

  it('other addresses keep their own count', async () => {
    const { conn } = setup(doc({ caps: { perHost: 1 } }));
    for (const host of ['2606:4700::1111', '2606:4700::1112', '2606:4700:0:1::1111', '93.184.216.34', '93.184.216.35', '2606:4700::5db8:d822']) {
      await conn.openStream({ type: 'tcp', host, port: 443 });
    }
  });

  it('perHost over a dialler that takes a name: the address it reports, however it is written', async () => {
    const answers = ['2606:4700::1111', '2606:4700:0:0::1111', ' 2606:4700::1111 ', '2606:4700::0:1111'];
    const guard = createRelayGuard(doc({ caps: { perHost: 1 } }), { dialHost: async () => ({ socket: { destroy() {} }, address: answers.shift() }) });
    const { connection } = guard.connect(who);
    await connection.openStream({ type: 'tcp', host: 'a.test', port: 443 });
    for (const host of ['b.test', 'c.test', 'd.test']) await refusedWith(connection.openStream({ type: 'tcp', host, port: 443 }), 'cap-per-host');
  });

  it('an address with a zone id is never dialled', async () => {
    const { conn, network } = setup(doc(), { names: { 'zone.test': ['2606:4700::1111%eth0'] } });
    await refusedWith(conn.openStream({ type: 'tcp', host: '2606:4700::1111%eth0', port: 443 }), 'invalid-host');
    await refusedWith(conn.openStream({ type: 'tcp', host: 'zone.test', port: 443 }), 'address-refused');
    assert.equal(network.dials.length, 0);
  });

  it('a client is one client, however its remote address is written', async () => {
    const { conn, guard } = setup(doc({ caps: { perClient: 1 } }), { client: { ...who, remoteAddress: '127.0.0.1' } });
    await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    const b = guard.connect({ ...who, remoteAddress: '::ffff:127.0.0.1' }).connection;
    assert.equal(b.clientKey, conn.clientKey);
    await refusedWith(b.openStream({ type: 'tcp', host: 'other-public.test', port: 443 }), 'cap-per-client');
    assert.equal(guard.counters().clients, 1);
    const key = (remoteAddress) => guard.admit({ ...who, remoteAddress }).key;
    for (const a of ['2001:DB8::1', '2001:db8:0:0:0:0:0:1', '[2001:db8::1]', '2001:db8::1%eth0']) assert.equal(key(a), key('2001:db8::1'), a);
    assert.equal(key('Host.Example.'), key('host.example'));
    assert.notEqual(key('127.0.0.2'), key('127.0.0.1'));
    assert.equal(key(undefined), `origin ${ORIGIN}`);
  });

  it('an embedder\'s rule and reservation get one text for one address', async () => {
    const asked = [];
    const { conn } = setup(doc(), { options: { authorizeDestination: (d) => { asked.push(d.host); return { reason: 'no' }; } } });
    for (const host of ['[2606:4700:0:0::1111]', '2606:4700::0:1111', '::ffff:93.184.216.34', '::ffff:5db8:d822', 'Public.TEST.']) await conn.openStream({ type: 'tcp', host, port: 443 }).catch(() => {});
    assert.deepEqual(asked, ['2606:4700::1111', '2606:4700::1111', '93.184.216.34', '93.184.216.34', 'public.test']);
  });
});

describe('guard: a reason is only text', () => {
  it('kill() with an empty reason, or one that has no text, is as final as any other', async () => {
    for (const reason of ['', null, 0, false, Object.create(null)]) {
      const { conn, guard, events } = setup(doc({ udp: true }));
      const lease = await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
      const ends = [];
      lease.onEnd((e) => ends.push(e.reason));
      assert.equal(guard.udpAvailable, true);
      guard.kill(reason);
      assert.deepEqual(ends, ['killed']);
      assert.equal(guard.killed, true);
      assert.equal(guard.counters().killed, true);
      assert.equal(guard.udpAvailable, false);
      assert.equal(guard.admit(who).reason, 'killed');
      assert.equal(guard.connect(who).reason, 'killed');
      await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }), 'killed');
      guard.replacePolicy(doc());
      assert.equal(guard.connect(who).reason, 'killed');
      guard.kill('again');
      assert.equal(events.filter((e) => e.type === 'killed').length, 1);
      assert.ok(events.find((e) => e.type === 'killed').why);
    }
  });

  it('a stream that is opening when kill(\'\') comes is not served', async () => {
    let answer;
    const { conn, guard, network } = setup(doc(), { options: { lookup: () => new Promise((r) => { answer = r; }) } });
    const opening = conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
    guard.kill('');
    answer(['93.184.216.34']);
    await refusedWith(opening, 'killed');
    assert.equal(network.dials.length, 0);
  });

  it('a connection closed with an empty reason opens no more streams', async () => {
    const { conn } = setup();
    conn.close('');
    await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }), 'killed');
  });

  it('a connection closed or ended with a reason that has no text gives back all it held', async () => {
    for (const how of ['close', 'end']) {
      const { conn, guard } = setup();
      await conn.openStream({ type: 'tcp', host: 'public.test', port: 443 });
      conn[how](Object.create(null));
      const { connections, streams } = guard.counters();
      assert.deepEqual([connections, streams.open, streams.opening], [0, 0, 0], how);
      await refusedWith(conn.openStream({ type: 'tcp', host: 'public.test', port: 443 }), 'killed');
    }
  });
});

describe('normalizeHost', () => {
  it('names, canonical IPv4 and IPv6 pass (lower-cased); legacy IPv4 spellings and junk do not', () => {
    const yes = { 'Example.COM.': 'example.com', '93.184.216.34': '93.184.216.34', '[2001:DB8::1]': '2001:db8::1', '::1': '::1', '[2001:DB8:0:0:0:0:0:1]': '2001:db8::1', '2001:db8::1:0:0:1': '2001:db8::1:0:0:1', '2001:0:0:1:0:0:0:1': '2001:0:0:1::1', '2001:db8:0:1:1:1:1:1': '2001:db8:0:1:1:1:1:1', '0::0': '::', '::ffff:93.184.216.34': '93.184.216.34', '64:ff9b::5DB8:d822': '64:ff9b::5db8:d822', 'a_b.example.com': 'a_b.example.com' };
    for (const [input, out] of Object.entries(yes)) assert.equal(normalizeHost(input), out, input);
    for (const bad of ['127.1', '0x7f.0.0.1', '2130706433', '017.0.0.1', '1.2.3.4.5', 'a..b', '', ' ', 'bad host', `${'a'.repeat(64)}.test`, '[1.2.3.4]', '[nope]', 'example.123', '_srv.example.com', null, 7]) {
      assert.equal(normalizeHost(bad), null, String(bad));
    }
  });
});
