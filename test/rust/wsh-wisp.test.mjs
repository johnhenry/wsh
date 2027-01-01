// test/rust/wsh-wisp.test.mjs -- `wsh wisp` (#368), the Rust twin of `wsh-wisp`: its command line, its HTTP answers, and the cases of test/wisp-relay.test.mjs and
// test/wisp-cli.test.mjs over a real WebSocket, with the client of those tests and with the one of wisp-js. What a session does byte by byte is tested in
// crates/wsh-core/src/wisp_session.
//
// Needs the built CLI (WSH_BIN, or target/release/wsh) and the example `wisp_test_net` of wsh-cli, the same relay with a table of names and one local server behind every
// address it has checked. Nothing here reaches the internet.
import { describe, it, before, after, afterEach } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { client as wisp } from '@mercuryworkshop/wisp-js/client';
import { createWispRelay, loadRelayPolicy } from '@johnhenry/wsh/wisp';
import { openWisp, T } from '../helpers/wisp-client.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const TEST_NET = process.env.WSH_WISP_TEST_NET_BIN || path.join(REPO_ROOT, 'target', 'debug', 'examples', 'wisp_test_net');
const ORIGIN = 'https://app.example';
const PUBLIC = '93.184.216.34';
const NAMES = { 'public.test': [PUBLIC], 'also-public.test': [PUBLIC], 'other-public.test': ['93.184.216.35'], 'private.test': ['10.0.0.5'], 'mixed.test': ['10.0.0.5', PUBLIC] };

let dir; let echo; let udp;
before(async () => {
  assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN} (cargo build -p wsh-cli, or set WSH_BIN)`);
  assert.ok(existsSync(TEST_NET), `expected ${TEST_NET} (cargo build -p wsh-cli --example wisp_test_net --features wisp-test-net)`);
  dir = mkdtempSync(path.join(tmpdir(), 'wsh-wisp-rs-'));
  echo = net.createServer((s) => { s.on('error', () => {}); s.pipe(s); });
  await once(echo.listen(0, '127.0.0.1'), 'listening');
  udp = dgram.createSocket('udp4');
  udp.on('message', (m, from) => { udp.send(m, from.port, from.address); });
  await once(udp.bind(0, '127.0.0.1'), 'listening');
});
after(async () => { udp.close(); await new Promise((r) => { echo.close(r); }); rmSync(dir, { recursive: true, force: true }); });
const closers = [];
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c(); });

function run(bin, args, env = {}) {
  const child = spawn(bin, args, { env: { PATH: process.env.PATH, HOME: dir, USERPROFILE: dir, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  const out = { stdout: '', stderr: '' };
  child.stdout.on('data', (d) => { out.stdout += d; });
  child.stderr.on('data', (d) => { out.stderr += d; });
  const exited = new Promise((r) => { child.on('close', (code, signal) => r({ code, signal, ...out })); });
  closers.push(async () => { child.kill('SIGKILL'); await exited; });
  return { child, out, exited };
}
async function until(cond, what) {
  for (let i = 0; i < 1000; i++) { const v = cond(); if (v) return v; await new Promise((r) => setTimeout(r, 10)); }
  throw new Error(`timed out waiting for ${what}`);
}
let files = 0;
function policyFile(more = {}) {
  const file = path.join(dir, `policy-${++files}.json`);
  writeFileSync(file, JSON.stringify({ version: 1, allowedOrigins: [ORIGIN], ...more }));
  return file;
}
async function listening(r) {
  const url = (await until(() => /listening on (ws:\S+)/.exec(r.out.stdout), `the relay: ${r.out.stderr}`))[1];
  const counters = async () => {
    const had = r.out.stderr.length;
    r.child.kill('SIGUSR2');
    return JSON.parse((await until(() => /counters (\{.*\})\n/.exec(r.out.stderr.slice(had)), 'the counters'))[1]);
  };
  return { ...r, url, counters, dials: () => [...r.out.stderr.matchAll(/^test: (?:tcp|udp) (.*)$/gm)].map((m) => m[1]) };
}
/** The relay with the table of names. */
const start = (policy, args = []) => listening(run(TEST_NET, ['--policy', policyFile(policy), ...args], {
  WSH_WISP_TEST_NET: JSON.stringify({ names: NAMES, tcp: `127.0.0.1:${echo.address().port}`, udp: `127.0.0.1:${udp.address().port}` }),
}));
async function client(relay, opts = {}) {
  const c = await openWisp(relay.url, { origin: ORIGIN, ...opts });
  closers.push(() => c.end());
  return c;
}
async function echoes(c, id, host, port = 443, type = 1) {
  c.connect(id, host, port, type);
  c.data(id, `hello ${id}`);
  assert.equal((await c.read(id, 7)).toString(), `hello ${id}`);
}
const refusedWith = (status) => (e) => { assert.equal(e.status, status); return true; };

describe('wsh wisp: the command (#368)', () => {
  const cmd = (...args) => run(WSH_BIN, ['wisp', ...args]);

  it('does not start without a valid policy (exit 2), and says why', async () => {
    const bad = path.join(dir, 'bad.json');
    writeFileSync(bad, JSON.stringify({ version: 1, allowedOrigins: [ORIGIN], extra: 1 }));
    for (const [args, why] of [[[], /refusing everything, so not starting: no policy file was given/], [['--policy', path.join(dir, 'nope.json')], /no such file/], [['--policy', bad], /\$\.extra: unknown field/]]) {
      const r = await cmd(...args).exited;
      assert.equal(r.code, 2, String(why));
      assert.match(r.stderr, why);
      assert.equal(r.stdout, '', 'it never said it was listening');
    }
  });

  it('refuses an address that is not loopback, a path that is not one, a port that is not one, and a port in use (exit 2)', async () => {
    const file = policyFile();
    for (const host of ['0.0.0.0', '192.168.1.2', '::', 'example.com']) {
      const r = await cmd('--policy', file, '--host', host).exited;
      assert.equal(r.code, 2, host);
      assert.match(r.stderr, /loopback/);
    }
    for (const [args, why] of [[['--path', 'wisp'], /--path/], [['--port', '70000'], /70000/], [['--port', String(echo.address().port)], /could not start: cannot listen/]]) {
      const r = await cmd('--policy', file, ...args).exited;
      assert.equal(r.code, 2, String(why));
      assert.match(r.stderr, why);
    }
  });

  it('prints what it allows in the words of wsh-wisp, serves the page, and a signal cuts everything (exit 0)', async () => {
    const file = policyFile({ ports: [443, 25], caps: { perHost: 3 } });
    const r = await listening(cmd('--policy', file));
    assert.match(r.url, /^ws:\/\/127\.0\.0\.1:\d+\/wisp\/$/);
    assert.match(r.out.stdout, /an OPEN Wisp relay for the origins https:\/\/app\.example, within this policy:/);
    const loaded = await loadRelayPolicy(file);
    const node = createWispRelay({ policy: loaded.policy, policySource: loaded.source, host: '127.0.0.1', port: Number(new URL(r.url).port), path: '/wisp/' });
    const lines = r.out.stdout.trimEnd().split('\n').map((l) => l.trim());
    assert.deepEqual(lines.slice(2, -1), node.describe().filter((l) => !l.startsWith('listening on')));
    assert.match(lines.at(-1), /^stop: Ctrl-C/);
    await assert.rejects(openWisp(r.url, { origin: 'https://other.example' }), refusedWith(403));
    await assert.rejects(openWisp(r.url, {}), refusedWith(403));
    const c = await client(r);
    c.connect(1, '127.0.0.1', 443);
    assert.equal((await c.closeOf(1)).reason, 0x48);
    await until(() => /wsh wisp: refused \(address\) from https:\/\/app\.example tcp 127\.0\.0\.1:443/.test(r.out.stderr), 'the line');
    r.child.kill('SIGTERM');
    const { code, stderr } = await r.exited;
    assert.equal(code, process.platform === 'win32' ? null : 0);
    if (process.platform === 'win32') return;
    assert.deepEqual(await c.closed(), { code: 1001, reason: 'killed' });
    assert.match(stderr, /stopped \(SIGTERM\); every connection was cut/);
    const counters = JSON.parse(/counters (\{.*\})/.exec(stderr)[1]);
    assert.deepEqual([counters.killed, counters.refused.origin, counters.refused.address, counters.cut.killed, counters.connections], [true, 2, 1, 1, 0]);
    // The names of the Node relay, all of them.
    const ours = node.counters();
    for (const k of Object.keys(ours)) assert.ok(k in counters, k);
    for (const k of ['refused', 'cut']) assert.deepEqual(Object.keys(counters[k]).sort(), Object.keys(ours[k]).sort());
    await assert.rejects(openWisp(r.url, { origin: ORIGIN }), (e) => e.code === 'ECONNREFUSED');
  });

  it('--port, --path, --host ::1 and --quiet', async () => {
    const probe = net.createServer();
    await once(probe.listen(0, '127.0.0.1'), 'listening');
    const { port } = probe.address();
    await new Promise((r) => { probe.close(r); });
    const r = await listening(cmd('--policy', policyFile(), '--port', String(port), '--path', '/w/', '--quiet'));
    assert.equal(r.url, `ws://127.0.0.1:${port}/w/`);
    const c = await client(r);
    c.connect(1, '10.0.0.1', 443);
    assert.equal((await c.closeOf(1)).reason, 0x48);
    await assert.rejects(openWisp(r.url, { origin: 'https://other.example' }), refusedWith(403));
    r.child.kill('SIGINT');
    const end = await r.exited;
    if (process.platform !== 'win32') assert.equal(end.code, 0);
    assert.doesNotMatch(end.stderr, /refused \(/);
    const six = await listening(cmd('--policy', policyFile(), '--host', '::1'));
    assert.match(six.url, /^ws:\/\/\[::1\]:\d+\/wisp\/$/);
    await client(six);
  });
});

describe('wsh wisp: HTTP', () => {
  const ask = (url, headers = {}, method = 'GET') => new Promise((resolve, reject) => {
    const q = http.request(url.replace('ws:', 'http:'), { headers, method }, (r) => { r.resume(); resolve(r.statusCode); });
    q.on('upgrade', (r, s) => { s.destroy(); resolve(r.statusCode); });
    q.on('error', reject);
    q.end();
  });
  const upgrade = { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==' };

  it('answers 426, 404, 403, 400 and 101, in that order of checks', async () => {
    const r = await listening(run(WSH_BIN, ['wisp', '--policy', policyFile()]));
    const origin = ORIGIN;
    assert.equal(await ask(r.url), 426, 'no upgrade');
    assert.equal(await ask(r.url.replace('/wisp/', '/other'), { ...upgrade, origin }), 404);
    assert.equal(await ask(r.url.replace('/wisp/', '/wisp'), { ...upgrade, origin }), 404);
    assert.equal(await ask(r.url, { ...upgrade, origin: 'https://evil.example' }), 403);
    assert.equal(await ask(r.url, { ...upgrade, origin: [ORIGIN, 'https://evil.example'] }), 403, 'two origins are none');
    assert.equal(await ask(r.url, { ...upgrade, origin, 'sec-websocket-version': '8' }), 400);
    assert.equal(await ask(r.url, { ...upgrade, origin, 'sec-websocket-key': 'short' }), 400);
    assert.equal(await ask(r.url, { ...upgrade, origin }, 'POST'), 400);
    assert.equal(await ask(r.url, { ...upgrade, origin }), 101);
    const c = await r.counters();
    assert.deepEqual([c.refused.path, c.refused.origin], [2, 2]);
  });

  it('a client that never sends its request does not hold a connection for good', async () => {
    const r = await listening(run(WSH_BIN, ['wisp', '--policy', policyFile()]));
    const s = net.connect(Number(new URL(r.url).port), '127.0.0.1');
    s.on('error', () => {});
    s.write('GET /wisp/ HTTP/1.1\r\n');
    s.resume();
    await once(s, 'close');
  });

  it('the limit of 1 MiB is for the whole message, in however many frames it comes', { timeout: 20_000 }, async () => {
    const r = await start({});
    for (const [parts, code] of [[4, undefined], [5, 1009]]) {
      const c = await client(r);
      for (let i = 0; i < parts; i++) {
        const part = Buffer.alloc(256 * 1024);
        if (i === 0) { part[0] = T.DATA; part[1] = 9; } // no such stream: ignored
        c.ws.send(part, { fin: i === parts - 1, binary: true });
      }
      if (code) assert.equal((await c.closed()).code, code);
      else await echoes(c, 1, 'public.test');
    }
  });

  it('a text message, and one over 1 MiB, end the connection', async () => {
    const r = await listening(run(WSH_BIN, ['wisp', '--policy', policyFile()]));
    const text = await client(r);
    text.ws.send('hello');
    assert.equal((await text.closed()).code, 1003);
    // Several times and with more behind it: bytes that the relay left unread would reset the connection, and the code would be lost (1006).
    for (let i = 0; i < 10; i++) {
      const large = await client(r);
      large.ws.send(Buffer.alloc(1024 * 1024 + 1));
      large.ws.send(Buffer.alloc(1024 * 1024));
      assert.equal((await large.closed()).code, 1009, `message ${i}`);
    }
  });
});

describe('wsh wisp: streams, as the Node relay has them', { skip: process.platform === 'win32' && 'the counters need SIGUSR2' }, () => {
  it('opens a stream to an allowed name, and dials the address it checked', async () => {
    const r = await start({});
    await echoes(await client(r), 1, 'public.test');
    assert.deepEqual(r.dials(), [`${PUBLIC}:443`]);
    const c = await r.counters();
    assert.deepEqual([c.connections, c.streams, c.streamsOpened, c.bytesUp, c.bytesDown, c.killed], [1, 1, 1, 7, 7, false]);
    assert.deepEqual(Object.values(c.guard.perClient).map((k) => k.streams), [1]);
  });

  it('refuses ports, mail ports, private and mixed answers, invalid hosts; an unknown name is a failure, not a refusal', async () => {
    const r = await start({ ports: [25, 443] });
    const c = await client(r);
    for (const [id, host, port, reason] of [[1, 'public.test', 80, 0x48], [2, 'public.test', 25, 0x48], [3, 'private.test', 443, 0x48], [4, 'mixed.test', 443, 0x48], [5, '[::ffff:10.0.0.1]', 443, 0x48], [6, 'bad host', 443, 0x41], [7, 'absent.test', 443, 0x42]]) {
      c.connect(id, host, port);
      assert.equal((await c.closeOf(id)).reason, reason, `${host}:${port}`);
    }
    assert.deepEqual(r.dials(), []);
    const { refused, failed } = await r.counters();
    assert.deepEqual([refused.port, refused['mail-port'], refused.address, refused['invalid-host'], failed], [1, 1, 3, 1, 1]);
  });

  it('a control character in a host does not reach the terminal', async () => {
    const r = await start({});
    const c = await client(r);
    c.connect(1, 'a\u001b[31m.test', 443);
    await c.closeOf(1);
    await until(() => /refused \(invalid-host\)/.test(r.out.stderr), 'the line');
    assert.ok(!r.out.stderr.includes('\u001b'));
    c.connect(2, 'a'.repeat(1_000_000), 443);
    await c.closeOf(2);
    await until(() => /tcp a{253}\.\.\. \(1000000 bytes\):443\n/.test(r.out.stderr), 'the short line');
  });

  it('UDP: refused and not offered by default; with "udp": true offered, and datagrams go both ways', async () => {
    const off = await client(await start({}), { v2: true });
    assert.deepEqual((await off.next((p) => p.type === T.INFO)).extensions, []);
    off.connect(1, 'public.test', 443, 2);
    assert.equal((await off.closeOf(1)).reason, 0x48);
    const on = await client(await start({ udp: true }), { v2: true });
    assert.deepEqual((await on.next((p) => p.type === T.INFO)).extensions, [1]);
    await on.next((p) => p.type === T.CONTINUE && p.id === 0);
    await echoes(on, 1, 'public.test', 443, 2);
    on.connect(2, 'private.test', 443, 2);
    assert.equal((await on.closeOf(2)).reason, 0x48);
  });

  it('caps: per host over its names, and per client over its connections', async () => {
    const r = await start({ caps: { perHost: 1, perClient: 2 } });
    const c = await client(r);
    await echoes(c, 1, 'public.test');
    c.connect(2, 'also-public.test', 443);
    assert.equal((await c.closeOf(2)).reason, 0x49);
    await echoes(c, 3, 'other-public.test');
    const d = await client(r);
    d.connect(1, '93.184.216.36', 443);
    assert.equal((await d.closeOf(1)).reason, 0x49);
    const { refused } = await r.counters();
    assert.deepEqual([refused['per-host'], refused['per-client']], [1, 1]);
  });

  it('a connection over its bytes is cut (1008), and a quiet stream, then its connection, when idle', async () => {
    const r = await start({ caps: { bytesPerConnection: 1000 } });
    const c = await client(r);
    await echoes(c, 1, 'public.test');
    c.data(1, Buffer.alloc(2000));
    assert.deepEqual(await c.closed(), { code: 1008, reason: 'cap-bytes-per-connection' });
    assert.equal((await r.counters()).cut['bytes-per-connection'], 1);
    const quiet = await start({ caps: { idleTimeout: 1 } });
    const q = await client(quiet);
    await echoes(q, 1, 'public.test');
    assert.equal((await q.closeOf(1)).reason, 0x47);
    assert.deepEqual(await q.closed(), { code: 1000, reason: 'idle' });
    assert.equal((await quiet.counters()).cut.idle, 2);
  });

  it('the kill switch closes the sockets of the destinations', async () => {
    const sockets = [];
    const seen = (s) => { sockets.push(once(s, 'close')); };
    echo.on('connection', seen);
    const r = await start({});
    const c = await client(r);
    await echoes(c, 1, 'public.test');
    echo.off('connection', seen);
    r.child.kill('SIGHUP');
    assert.equal((await r.exited).code, 0);
    await Promise.all(sockets);
    assert.equal(sockets.length, 1);
  });
});

describe('wsh wisp: the client of wisp-js', { skip: process.platform === 'win32' && 'the test relay is a program for Unix here' }, () => {
  /** In Node that client sends no Origin, as a browser would: this stands before the relay and adds it. Gives the URL to dial. */
  async function asAPage(url) {
    const { port, pathname } = new URL(url);
    const between = net.createServer((near) => {
      const far = net.connect(Number(port), '127.0.0.1');
      for (const s of [near, far]) s.on('error', () => { near.destroy(); far.destroy(); });
      near.once('data', (d) => { far.write(Buffer.from(d.toString('latin1').replace('\r\n', `\r\nOrigin: ${ORIGIN}\r\n`), 'latin1')); near.pipe(far); });
      far.pipe(near);
    });
    await once(between.listen(0, '127.0.0.1'), 'listening');
    closers.push(() => { between.close(); });
    return `ws://127.0.0.1:${between.address().port}${pathname}`;
  }
  for (const version of [1, 2]) {
    it(`version ${version}: 4 MiB go through the relay and come back whole`, async () => {
      const r = await start({});
      const conn = new wisp.ClientConnection(await asAPage(r.url), { wisp_version: version });
      await new Promise((resolve, reject) => { conn.onopen = resolve; conn.onerror = reject; conn.onclose = () => reject(new Error('closed')); });
      const stream = conn.create_stream('public.test', 443);
      const data = Buffer.alloc(4 * 1024 * 1024, 'wisp over wsh ');
      const got = []; let n = 0;
      const whole = new Promise((resolve, reject) => {
        stream.onmessage = (d) => { got.push(Buffer.from(d)); n += d.length; if (n >= data.length) resolve(); };
        stream.onclose = (why) => reject(new Error(`closed ${why}`));
      });
      for (let i = 0; i < data.length; i += 16384) stream.send(data.subarray(i, i + 16384));
      await whole;
      assert.ok(Buffer.concat(got).equals(data));
      conn.close();
    });
  }
});
