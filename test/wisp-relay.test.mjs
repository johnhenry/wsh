// test/wisp-relay.test.mjs -- `@johnhenry/wsh/wisp`: the loopback Wisp relay (wsh #362). Every requirement of the issue has
// a test here: who (origins), where (public addresses only, judged on the address dialled, rebinding included), ports
// (and the mail ports), TCP only unless UDP is on, each cap and the idle cut, the kill switch, and off by default.
//
// Nothing here reaches the internet. A resolver stub maps names to addresses, and a `dial` seam connects an address the
// relay has ALREADY checked to a local echo server, so an "allowed" destination is a public address on paper and a
// loopback socket in fact. The refusals never get as far as the seam: the tests assert it was not called.
import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import dgram from 'node:dgram';
import { createWispRelay, WISP_CLOSE, REFUSAL_REASONS } from '../src/wisp.mjs';
import { openWisp, T } from './helpers/wisp-client.mjs';

const ORIGIN = 'https://app.example';
const PUBLIC = '93.184.216.34';
const PUBLIC_2 = '93.184.216.35';

const NAMES = {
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
};

let echo;
let echoPort;
before(async () => {
  echo = net.createServer((s) => { s.on('error', () => {}); s.pipe(s); });
  await new Promise((r) => echo.listen(0, '127.0.0.1', r));
  echoPort = echo.address().port;
});
after(async () => { echo.closeAllConnections?.(); await new Promise((r) => echo.close(r)); });

const relays = [];
const clients = [];
afterEach(async () => {
  for (const c of clients.splice(0)) c.end();
  for (const r of relays.splice(0)) await r.kill();
});

/** A relay with a resolver stub and a dial seam that records what it was asked to dial. */
async function start(policy, extra = {}) {
  const lookups = [];
  const dials = [];
  const names = { ...NAMES, ...(extra.names ?? {}) };
  const relay = createWispRelay({
    policy,
    wispLogLevel: 'none',
    lookup: extra.lookup ?? (async (name) => { lookups.push(name); if (!names[name]) throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); return names[name].map((address) => ({ address })); }),
    dial: ({ address, port }) => new Promise((resolve, reject) => {
      dials.push({ address, port });
      const s = net.connect(echoPort, '127.0.0.1');
      s.once('connect', () => resolve(s));
      s.once('error', reject);
    }),
    ...extra.options,
  });
  relays.push(relay);
  await relay.listen();
  return { relay, lookups, dials };
}

async function client(relay, opts = { origin: ORIGIN }) {
  const c = await openWisp(relay.url, opts);
  clients.push(c);
  return c;
}

// The relay policy format (#364) requires `version: 1`; a document without it refuses everything.
const policy = (more = {}) => ({ version: 1, allowedOrigins: [ORIGIN], ...more });

/** Open a stream and prove it carries bytes both ways (through the echo server). */
async function echoes(c, id, host, port = 443) {
  c.connect(id, host, port);
  const msg = `hello ${id}`;
  c.data(id, msg);
  const got = await c.read(id, msg.length);
  assert.equal(got.toString(), msg);
}

describe('off unless started (wsh #362)', () => {
  it('creating a relay binds nothing: no server handle, no URL, until listen()', async () => {
    const servers = () => process.getActiveResourcesInfo().filter((r) => r === 'TCPServerWrap').length;
    const beforeCount = servers();
    const relay = createWispRelay({ policy: policy() });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(servers(), beforeCount, 'no listening socket was opened');
    assert.equal(relay.url, null);
    assert.equal(relay.listening, false);
    await relay.listen();
    assert.equal(servers(), beforeCount + 1);
    await relay.kill();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(servers(), beforeCount);
  });

  it('with no policy it refuses everything, even when listening', async () => {
    const relay = createWispRelay({ wispLogLevel: 'none' });
    relays.push(relay);
    await relay.listen();
    assert.ok(relay.policy.refuseAll);
    await assert.rejects(openWisp(relay.url, { origin: ORIGIN }), (e) => e.status === 403);
    assert.equal(relay.counters().refused.policy, 1);
    assert.match(relay.describe().join('\n'), /REFUSING EVERYTHING: no policy was given/);
  });

  it('an invalid policy refuses everything (never "allow all")', async () => {
    for (const bad of [{}, { allowedOrigins: '*' }, { allowedOrigins: [ORIGIN], ports: 'all' }, { allowedOrigins: [ORIGIN], surprise: true }, 'not json']) {
      const relay = createWispRelay({ policy: bad, wispLogLevel: 'none' });
      relays.push(relay);
      await relay.listen();
      assert.ok(relay.policy.refuseAll, JSON.stringify(bad));
      await assert.rejects(openWisp(relay.url, { origin: ORIGIN }), (e) => e.status === 403);
    }
  });

  it('listens on loopback only: any other host is refused before anything is bound', () => {
    for (const host of ['0.0.0.0', '::', '192.168.1.10', '10.0.0.1', '8.8.8.8', 'example.com', '']) {
      assert.throws(() => createWispRelay({ policy: policy(), host }), /loopback/, host);
    }
    assert.doesNotThrow(() => createWispRelay({ policy: policy(), host: 'localhost' }));
    assert.doesNotThrow(() => createWispRelay({ policy: policy(), host: '::1' }));
  });

  it('the URL is ws://127.0.0.1:<port>/wisp/', async () => {
    const { relay } = await start(policy());
    assert.match(relay.url, /^ws:\/\/127\.0\.0\.1:\d+\/wisp\/$/);
  });
});

describe('who: exact origins, nothing by default', () => {
  it('an allowed origin connects and its stream carries bytes; a refused one gets HTTP 403', async () => {
    const { relay, dials } = await start(policy());
    const c = await client(relay);
    await echoes(c, 1, 'public.test');
    assert.deepEqual(dials, [{ address: PUBLIC, port: 443 }]);
    await assert.rejects(openWisp(relay.url, { origin: 'https://evil.example' }), (e) => e.status === 403);
    await assert.rejects(openWisp(relay.url, { origin: 'https://app.example.evil.example' }), (e) => e.status === 403);
    await assert.rejects(openWisp(relay.url, { origin: 'http://app.example' }), (e) => e.status === 403, 'scheme matters');
    await assert.rejects(openWisp(relay.url, {}), (e) => e.status === 403, 'no Origin header');
    assert.equal(relay.counters().refused.origin, 4);
  });

  it('an empty allowedOrigins allows nobody', async () => {
    const { relay } = await start({ version: 1, allowedOrigins: [] });
    await assert.rejects(openWisp(relay.url, { origin: ORIGIN }), (e) => e.status === 403);
  });

  it('only the Wisp path is served', async () => {
    const { relay } = await start(policy());
    await assert.rejects(openWisp(relay.url.replace('/wisp/', '/other/'), { origin: ORIGIN }), (e) => e.status === 404);
    const res = await fetch(relay.url.replace('ws:', 'http:'));
    assert.equal(res.status, 426);
  });
});

describe('ports', () => {
  it('a listed port is allowed, an unlisted one is refused (default 80 and 443)', async () => {
    const { relay, dials } = await start(policy());
    const c = await client(relay);
    await echoes(c, 1, 'public.test', 80);
    await echoes(c, 2, 'public.test', 443);
    c.connect(3, 'public.test', 22);
    assert.equal((await c.closeOf(3)).reason, WISP_CLOSE.hostBlocked);
    c.connect(4, 'public.test', 8080);
    assert.equal((await c.closeOf(4)).reason, WISP_CLOSE.hostBlocked);
    assert.equal(dials.length, 2);
    assert.equal(relay.counters().refused.port, 2);
  });

  it('a port list replaces the default', async () => {
    const { relay } = await start(policy({ ports: [8443] }));
    const c = await client(relay);
    await echoes(c, 1, 'public.test', 8443);
    c.connect(2, 'public.test', 443);
    assert.equal((await c.closeOf(2)).reason, WISP_CLOSE.hostBlocked);
  });

  it('the mail ports 25, 465 and 587 are refused even when listed', async () => {
    const { relay, dials } = await start(policy({ ports: [25, 443, 465, 587] }));
    const c = await client(relay);
    for (const [id, port] of [[1, 25], [2, 465], [3, 587]]) {
      c.connect(id, 'public.test', port);
      assert.equal((await c.closeOf(id)).reason, WISP_CLOSE.hostBlocked, `port ${port}`);
    }
    assert.equal(dials.length, 0);
    assert.equal(relay.counters().refused['mail-port'], 3);
    assert.match(relay.describe().join('\n'), /listed but refused: 25, 465, 587/);
  });
});

describe('where: public addresses only, judged on the address dialled', () => {
  it('private, loopback, link-local, metadata and wrapped literals are refused, and nothing is dialled', async () => {
    const { relay, dials } = await start(policy());
    const c = await client(relay);
    const targets = ['127.0.0.1', '10.1.2.3', '192.168.0.1', '172.16.0.1', '169.254.169.254', '169.254.1.1', '100.64.0.1', '0.0.0.0',
      '::1', '[::1]', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::7f00:1', '2002:7f00:1::', '2001:0:4136:e378:8000:63bf:3fff:fdd2'];
    let id = 1;
    for (const host of targets) {
      c.connect(id, host, 443);
      assert.equal((await c.closeOf(id)).reason, WISP_CLOSE.hostBlocked, host);
      id++;
    }
    assert.equal(dials.length, 0);
    assert.equal(relay.counters().refused.address, targets.length);
  });

  it('a name that resolves to a private, loopback, link-local or wrapped address is refused at connect time', async () => {
    const { relay, dials, lookups } = await start(policy());
    const c = await client(relay);
    const names = ['private.test', 'loopback.test', 'link-local.test', 'metadata.test', 'v6-loopback.test', 'mapped.test', 'nat64.test', 'sixtofour.test', 'teredo.test'];
    let id = 1;
    for (const host of names) {
      c.connect(id, host, 443);
      assert.equal((await c.closeOf(id)).reason, WISP_CLOSE.hostBlocked, host);
      id++;
    }
    assert.deepEqual(lookups, names, 'each name was looked up');
    assert.equal(dials.length, 0, 'and none was dialled');
  });

  it('rebinding: a name that re-resolves to a private address is refused; each stream resolves once and dials the address it checked', async () => {
    let n = 0;
    const lookups = [];
    const { relay, dials } = await start(policy(), {
      lookup: async (name) => { lookups.push(name); n++; return [{ address: n === 1 ? PUBLIC : '127.0.0.1' }]; },
    });
    const c = await client(relay);
    await echoes(c, 1, 'rebind.test');
    c.connect(2, 'rebind.test', 443);
    assert.equal((await c.closeOf(2)).reason, WISP_CLOSE.hostBlocked);
    assert.deepEqual(lookups, ['rebind.test', 'rebind.test'], 'no cache between streams, one lookup per stream');
    assert.deepEqual(dials, [{ address: PUBLIC, port: 443 }], 'the address that was checked was dialled, never the name');
  });

  it('a name with a public and a private answer is refused, and nothing is dialled (refuseMixed, #363)', async () => {
    const { relay, dials } = await start(policy(), { names: { 'mixed.test': ['10.0.0.9', PUBLIC] } });
    const c = await client(relay);
    c.connect(1, 'mixed.test', 443);
    assert.equal((await c.closeOf(1)).reason, WISP_CLOSE.hostBlocked);
    assert.deepEqual(dials, []);
    assert.equal(relay.counters().refused.address, 1);
  });

  it('a host that is neither an address nor a valid name is refused as invalid', async () => {
    const { relay } = await start(policy());
    const c = await client(relay);
    for (const [id, host] of [[1, 'bad host'], [2, ''], [3, 'a..b'], [4, `${'a'.repeat(64)}.test`]]) {
      c.connect(id, host, 443);
      assert.equal((await c.closeOf(id)).reason, WISP_CLOSE.invalidInfo, JSON.stringify(host));
    }
    assert.equal(relay.counters().refused['invalid-host'], 4);
  });
});

describe('TCP only unless UDP is on', () => {
  it('a UDP stream is refused by default, and the v2 handshake does not offer the UDP extension', async () => {
    const { relay, dials } = await start(policy());
    const c = await client(relay, { origin: ORIGIN, v2: true });
    const info = await c.next((p) => p.type === T.INFO);
    assert.ok(!info.extensions.includes(0x01), 'no UDP extension');
    c.connect(1, 'public.test', 443, 0x02);
    assert.equal((await c.closeOf(1)).reason, WISP_CLOSE.hostBlocked);
    assert.equal(relay.counters().refused.udp, 1);
    assert.equal(dials.length, 0);
    await echoes(c, 2, 'public.test'); // TCP still works on v2
  });

  it('with udp: true the extension is offered, a UDP stream to a public address works, and the address rules still apply', async () => {
    const udpEcho = dgram.createSocket('udp4');
    udpEcho.on('message', (m, rinfo) => udpEcho.send(m, rinfo.port, rinfo.address));
    await new Promise((r) => udpEcho.bind(0, '127.0.0.1', r));
    const udpDials = [];
    try {
      const { relay } = await start(policy({ udp: true }), {
        options: {
          dialUdp: ({ address, port }) => new Promise((resolve) => {
            udpDials.push({ address, port });
            const s = dgram.createSocket('udp4');
            s.connect(udpEcho.address().port, '127.0.0.1', () => resolve(s));
          }),
        },
      });
      const c = await client(relay, { origin: ORIGIN, v2: true });
      const info = await c.next((p) => p.type === T.INFO);
      assert.ok(info.extensions.includes(0x01), 'UDP extension offered');
      c.connect(1, 'public.test', 443, 0x02);
      await new Promise((r) => setTimeout(r, 50));
      c.data(1, 'ping');
      assert.equal((await c.read(1, 4)).toString(), 'ping');
      c.connect(2, 'private.test', 443, 0x02);
      assert.equal((await c.closeOf(2)).reason, WISP_CLOSE.hostBlocked);
      assert.deepEqual(udpDials, [{ address: PUBLIC, port: 443 }]);
    } finally {
      udpEcho.close();
    }
  });
});

describe('caps', () => {
  it('perClient: open streams of one origin, over all its connections, past the cap are refused (0x49)', async () => {
    const { relay } = await start(policy({ caps: { perClient: 1 } }));
    const a = await client(relay);
    const b = await client(relay); // a second connection is admitted: the cap counts streams (#364)
    await echoes(a, 1, 'public.test');
    b.connect(1, 'other-public.test', 443);
    assert.equal((await b.closeOf(1)).reason, WISP_CLOSE.throttled);
    assert.equal(relay.counters().refused['per-client'], 1);
    a.close(1);
    await new Promise((r) => setTimeout(r, 50));
    await echoes(b, 2, 'other-public.test'); // the slot is free again
  });

  it('total: streams over the whole relay past the cap are refused', async () => {
    const { relay } = await start(policy({ caps: { total: 1 } }));
    const a = await client(relay);
    const b = await client(relay);
    await echoes(a, 1, 'public.test');
    b.connect(1, 'other-public.test', 443);
    assert.equal((await b.closeOf(1)).reason, WISP_CLOSE.throttled);
    assert.equal(relay.counters().refused.total, 1);
    a.close(1);
    await new Promise((r) => setTimeout(r, 50));
    await echoes(b, 2, 'other-public.test'); // freed
  });

  it('streamsPerConnection: streams on one connection past the cap are refused', async () => {
    const { relay } = await start(policy({ caps: { streamsPerConnection: 2 } }));
    const c = await client(relay);
    await echoes(c, 1, 'public.test');
    await echoes(c, 2, 'other-public.test');
    c.connect(3, 'public.test', 80);
    assert.equal((await c.closeOf(3)).reason, WISP_CLOSE.throttled);
    assert.equal(relay.counters().refused['streams-per-connection'], 1);
  });

  it('perHost: streams to one destination address past the cap are refused, whatever name reached it', async () => {
    const { relay } = await start(policy({ caps: { perHost: 1 } }));
    const c = await client(relay);
    await echoes(c, 1, 'public.test');
    c.connect(2, 'also-public.test', 443); // another name, the same address
    assert.equal((await c.closeOf(2)).reason, WISP_CLOSE.throttled);
    c.connect(3, PUBLIC, 80); // the literal, another port
    assert.equal((await c.closeOf(3)).reason, WISP_CLOSE.throttled);
    await echoes(c, 4, 'other-public.test'); // another address is fine
    assert.equal(relay.counters().refused['per-host'], 2);
  });

  it('bytesPerConnection: a connection that would carry more is cut', async () => {
    const { relay } = await start(policy({ caps: { bytesPerConnection: 40 } }));
    const c = await client(relay);
    c.connect(1, 'public.test', 443);
    c.data(1, 'x'.repeat(10)); // 10 up + 10 back
    await c.read(1, 10);
    c.data(1, 'y'.repeat(30)); // 30 more up would make 50
    const closed = await c.closed();
    assert.equal(closed.code, 1008);
    assert.equal(relay.counters().cut['bytes-per-connection'], 1);
    assert.ok(relay.counters().bytesUp + relay.counters().bytesDown <= 40);
  });

  it('idleTimeout: a quiet stream is closed (0x47), and a connection with no stream is cut', async () => {
    // idleTimeout is in seconds (#364); the relay's clock is moved by hand instead of waiting.
    let now = 0;
    const { relay } = await start(policy({ caps: { idleTimeout: 1 } }), { options: { clock: { now: () => now } } });
    const c = await client(relay);
    await echoes(c, 1, 'public.test');
    now += 1000;
    relay.sweep();
    const close = await c.closeOf(1, 3000);
    assert.equal(close.reason, WISP_CLOSE.transferTimeout);
    now += 1000;
    relay.sweep();
    const closed = await c.closed();
    assert.equal(closed.code, 1000);
    assert.ok(relay.counters().cut.idle >= 2);
  });
});

describe('kill switch and counters', () => {
  it('kill() cuts every connection and destination socket at once and stops listening', async () => {
    const { relay } = await start(policy());
    const c = await client(relay);
    await echoes(c, 1, 'public.test');
    const before = relay.counters();
    assert.equal(before.connections, 1);
    assert.equal(before.streams, 1);
    assert.ok(before.bytesUp > 0 && before.bytesDown > 0);
    const { url } = relay;
    await relay.kill();
    await c.closed();
    const after = relay.counters();
    assert.equal(after.killed, true);
    assert.equal(after.cut.killed, 1);
    assert.equal(relay.listening, false);
    await assert.rejects(openWisp(url, { origin: ORIGIN }), (e) => e.code === 'ECONNREFUSED');
    await assert.rejects(relay.listen(), /killed/);
  });

  it('counters name every refusal reason', async () => {
    const { relay } = await start(policy());
    assert.deepEqual(Object.keys(relay.counters().refused).sort(), [...REFUSAL_REASONS].sort());
    const c = relay.counters();
    for (const k of ['connections', 'streams', 'streamsOpened', 'bytesUp', 'bytesDown', 'failed', 'refused', 'cut', 'killed']) assert.ok(k in c, k);
  });
});
