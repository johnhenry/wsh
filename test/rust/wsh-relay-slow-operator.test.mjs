// test/rust/wsh-relay-slow-operator.test.mjs -- the Rust relay with an end that reads slowly: it gets everything, in order, or its connection ends with a reason. It is never
// left with a hole in what it was sent.
//
// Each end that is to stop reading connects through a TCP proxy that can stop taking bytes from the relay.
// Prerequisite: `cargo build --release -p wsh-server` (or WSH_SERVER_BIN).

import { describe, it, before, after, afterEach } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  WshClient, generateKeyPair, exportPublicKeySSH, exportPublicKeyRaw, fingerprint, cborEncode, MSG,
  reverseAccept, relayForward, sessionData,
} from '@johnhenry/wsh';
import { MULTI_OPERATOR_FEATURE } from '../../src/server/relay.mjs';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const ORIGINAL_TLS_REJECT = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
const MIB = 1024 * 1024;
const scratch = [];
const procs = [];
const closers = [];

before(() => {
  assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // the relay's dev certificate is self-signed
});
afterEach(async () => {
  for (const c of closers.splice(0).reverse()) await c();
  for (const p of procs.splice(0)) p.kill('SIGKILL');
});
after(() => {
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
  if (ORIGINAL_TLS_REJECT === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = ORIGINAL_TLS_REJECT;
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 60_000) {
  const t0 = Date.now();
  for (;;) { const v = await cond(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`); await sleep(20); }
}

async function identity(name) {
  const keyPair = await generateKeyPair(true);
  return { name, keyPair, fp: await fingerprint(await exportPublicKeyRaw(keyPair.publicKey)), ssh: `${await exportPublicKeySSH(keyPair.publicKey)} ${name}` };
}

async function startRelay(identities) {
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-slow-relay-'));
  scratch.push(home);
  mkdirSync(path.join(home, '.wsh'));
  writeFileSync(path.join(home, '.wsh', 'authorized_keys'), `${identities.map((i) => i.ssh).join('\n')}\n`);
  const config = path.join(home, '.wsh', 'config.toml');
  writeFileSync(config, '[relay]\nmax_operators_per_peer = 2\n');
  const env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, USER: 'tester' };
  const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--enable-relay', '--config', config], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  procs.push(proc);
  let logs = '';
  const port = await new Promise((resolve, reject) => {
    const onData = (d) => { logs += d; const p = listeningPort(logs); if (p) resolve(p); };
    proc.stdout.on('data', onData); proc.stderr.on('data', onData);
    proc.once('exit', (c) => reject(new Error(`wsh-server exited (${c}): ${logs}`)));
    setTimeout(() => reject(new Error(`wsh-server not ready: ${logs}`)), 20_000).unref();
  });
  return { port, url: `wss://127.0.0.1:${port}`, logs: () => logs };
}

/** A way to the relay whose bytes FROM the relay can be stopped. */
async function valve(relay) {
  const fromRelay = [];
  const sockets = [];
  const server = net.createServer({ allowHalfOpen: true }, (client) => {
    const up = net.connect({ port: relay.port, host: '127.0.0.1', allowHalfOpen: true });
    fromRelay.push(up);
    sockets.push(client, up);
    for (const s of [client, up]) s.on('error', () => { client.destroy(); up.destroy(); });
    client.pipe(up); up.pipe(client);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  closers.push(async () => { for (const s of sockets) s.destroy(); server.close(); });
  return {
    url: `wss://127.0.0.1:${server.address().port}`,
    stop: () => { for (const s of fromRelay) { s.cork(); s.pause(); } },
    go: () => { for (const s of fromRelay) { s.uncork(); s.resume(); } },
  };
}

/** Records the numbers of the SessionData messages that arrive, and how the connection ends. */
function record(c) {
  const seen = { numbers: [], closed: null, types: [] };
  c.addControlListener((m) => {
    seen.types.push(m.type);
    if (m.type === MSG.SESSION_DATA) seen.numbers.push(new DataView(m.data.buffer, m.data.byteOffset).getUint32(0));
  });
  c.onClose = (why) => { seen.closed = why ?? true; };
  closers.push(() => c.disconnect().catch(() => {}));
  return seen;
}

const numbered = (n, size) => {
  const data = new Uint8Array(size);
  new DataView(data.buffer).setUint32(0, n);
  return sessionData({ channelId: 1, data });
};
const to = (op, msg) => relayForward({ fromFingerprint: '', toFingerprint: op.fp, inner: cborEncode(msg) });
const upTo = (n) => Array.from({ length: n }, (_, i) => i);

/** A relay, a host and two operators bridged to it; `bob` and the host come through a valve. */
async function setUp() {
  const [host, bob, dave] = await Promise.all(['host', 'bob', 'dave'].map(identity));
  const relay = await startRelay([host, bob, dave]);
  const [hostValve, bobValve] = [await valve(relay), await valve(relay)];
  const h = new WshClient();
  await h.connectReverse(hostValve.url, { username: 'host', keyPair: host.keyPair, expose: { exec: true } });
  const hostSeen = record(h);
  h.onReverseConnect = async (req) => {
    h.trustRelayPeer(req.from_fingerprint);
    await h.sendRelayControl(reverseAccept({ targetFingerprint: host.fp, username: 'host', features: [MULTI_OPERATOR_FEATURE] }));
  };
  const operator = async (id, url) => {
    const c = new WshClient();
    await c.connect(url, { username: id.name, keyPair: id.keyPair });
    const seen = record(c);
    await until(async () => (await c.listPeers()).length, 'the host in the list');
    assert.equal((await c.reverseConnect(host.fp)).type, MSG.REVERSE_ACCEPT);
    return { c, seen, id };
  };
  return { relay, hostValve, bobValve, host: { c: h, seen: hostSeen }, bob: await operator(bob, bobValve.url), dave: await operator(dave, relay.url) };
}

describe('Rust relay: an end that reads slowly', { timeout: 180_000 }, () => {
  it('an operator that stops reading for a while gets every message, in order', async () => {
    const { host, bob, bobValve } = await setUp();
    bobValve.stop();
    const COUNT = 4000; // 16 MiB: more messages than the relay queued before, less than its bound in bytes
    for (let n = 0; n < COUNT; n++) await host.c.sendRelayControl(to(bob.id, numbered(n, 4096)));
    await sleep(1000);
    bobValve.go();
    await until(() => bob.seen.numbers.at(-1) === COUNT - 1 || bob.seen.closed, 'the last message');
    await sleep(100);
    assert.equal(bob.seen.closed, null);
    assert.equal(bob.seen.numbers.length, COUNT, 'none is missing');
    assert.deepEqual(bob.seen.numbers, upTo(COUNT));
  });

  it('an operator that is too far behind is ended with the reason, without a hole; the host and the other operator go on', async () => {
    const { relay, host, bob, dave, bobValve } = await setUp();
    bobValve.stop();
    const COUNT = 800; // 50 MiB
    for (let n = 0; n < COUNT; n++) await host.c.sendRelayControl(to(bob.id, numbered(n, MIB / 16)));
    await until(() => host.seen.types.includes(MSG.REVERSE_CLOSE), 'the host to hear that the operator is gone');
    bobValve.go();
    await until(() => bob.seen.closed, 'the end of the connection');
    assert.ok(bob.seen.numbers.length < COUNT);
    assert.deepEqual(bob.seen.numbers, upTo(bob.seen.numbers.length), 'what came is all there is up to the end');
    assert.match(String(bob.seen.closed?.reason ?? bob.seen.closed?.message ?? bob.seen.closed), /did not keep up/);
    assert.match(relay.logs(), /ending an operator that does not keep up/);

    await host.c.sendRelayControl(to(dave.id, numbered(0, 4)));
    await until(() => dave.seen.numbers.length === 1, 'the other operator to be served');
    assert.equal(host.seen.closed, null);
    assert.equal(dave.seen.closed, null);
  });

  it('an operator that sends a host more than it takes in is ended, not the host or the other operator', async () => {
    const { host, bob, dave, hostValve } = await setUp();
    hostValve.stop();
    let sent = 0;
    for (; sent < 800 && !bob.seen.closed; sent++) {
      const ok = await bob.c.sendRelayControl(numbered(sent, MIB / 16)).then(() => true, () => false);
      if (!ok) break;
    }
    await until(() => bob.seen.closed, 'the end of the connection');
    assert.match(String(bob.seen.closed?.reason ?? bob.seen.closed?.message ?? bob.seen.closed), /does not keep up/);
    await dave.c.sendRelayControl(numbered(1_000_000, 4));
    hostValve.go();
    await until(() => host.seen.numbers.includes(1_000_000), "the other operator's message");
    const bobs = host.seen.numbers.filter((n) => n !== 1_000_000);
    assert.deepEqual(bobs, upTo(bobs.length));
    assert.ok(bobs.length > 400, `${bobs.length} came`);
    assert.equal(host.seen.closed, null);
    assert.equal(dave.seen.closed, null);
  });
});
