// test/rust/wsh-relay-slow-operator-host.test.mjs -- the Rust `wsh reverse` host behind the Rust relay, with two operators: one asks for a lot
// of output and stops reading it. That is for the relay to settle with that operator; the host and the other operator go on.
//
// Every `wsh` and `wsh-server` runs with HOME, USERPROFILE and XDG_CONFIG_HOME in a scratch directory.
// Prerequisite: `cargo build -p wsh-cli -p wsh-server` (or --release), then WSH_BIN and WSH_SERVER_BIN if not in target/release.

import { describe, it, before, after, afterEach } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync, spawnSync } from 'node:child_process';
import net from 'node:net';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WshClient, generateKeyPair, exportPublicKeySSH, exportPublicKeyRaw, fingerprint, MSG } from '@johnhenry/wsh';
import { listeningPort } from './helpers/listening.mjs'; // the server binds port 0 and prints the port it got (#320)

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 60_000) {
  const t0 = Date.now();
  for (;;) { const v = await cond(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`); await sleep(10); }
}
const cleanEnv = (home, extra = {}) => ({ PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm', ...extra });
const dec = new TextDecoder();

const ORIGINAL_TLS_REJECT = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
const scratch = []; const procs = []; const closers = [];
before(() => {
  assert.ok(existsSync(WSH_BIN), `expected the built wsh binary at ${WSH_BIN}`);
  assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server binary at ${SERVER_BIN}`);
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
});
after(() => {
  for (const p of procs.splice(0)) p.kill('SIGKILL');
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
  if (ORIGINAL_TLS_REJECT === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = ORIGINAL_TLS_REJECT;
});
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c().catch(() => {}); });

const scratchHome = () => { const d = mkdtempSync(path.join(tmpdir(), 'wsh-slow-host-')); scratch.push(d); return d; };

async function hostIdentity() {
  const home = scratchHome();
  execFileSync(WSH_BIN, ['keygen', 'default'], { env: cleanEnv(home), stdio: 'ignore' });
  const pub = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
  const wire = Buffer.from(pub.split(/\s+/)[1], 'base64');
  return { home, pub, fp: await fingerprint(new Uint8Array(wire.subarray(wire.length - 32))) };
}

async function rustRelay(authorizedKeys, maxOperators) {
  const home = scratchHome();
  mkdirSync(path.join(home, '.wsh'));
  writeFileSync(path.join(home, '.wsh', 'authorized_keys'), `${authorizedKeys}\n`);
  const configPath = path.join(home, 'wsh-server.toml');
  writeFileSync(configPath, `[relay]\nmax_operators_per_peer = ${maxOperators}\n`);
  const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--enable-relay', '--config', configPath], { env: cleanEnv(home), stdio: ['ignore', 'pipe', 'pipe'] });
  procs.push(proc);
  let logs = '';
  const port = await new Promise((resolve, reject) => {
    const onData = (d) => { logs += d; const p = listeningPort(logs); if (p) resolve(p); };
    proc.stdout.on('data', onData); proc.stderr.on('data', onData);
    proc.once('exit', (c) => reject(new Error(`wsh-server exited (${c}): ${logs}`)));
    setTimeout(() => reject(new Error(`wsh-server not ready: ${logs}`)), 10_000);
  });
  return { url: `wss://127.0.0.1:${port}`, target: `wss://localhost:${port}/`, certFile: path.join(home, '.wsh', 'cert.pem') };
}

/** A way to the relay whose bytes FROM the relay can be stopped. */
async function valve(url) {
  const all = []; let up;
  const server = net.createServer({ allowHalfOpen: true }, (client) => {
    up = net.connect({ port: Number(new URL(url).port), host: '127.0.0.1', allowHalfOpen: true });
    all.push(client, up);
    for (const s of [client, up]) s.on('error', () => { client.destroy(); up.destroy(); });
    client.pipe(up); up.pipe(client);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  closers.push(async () => { for (const s of all) s.destroy(); server.close(); });
  return { url: `wss://127.0.0.1:${server.address().port}`, stop: () => { up.cork(); up.pause(); } };
}

/** A relay, a Rust host with `hostArgs(fp)` (the operators' fingerprints) and two operators, `a` through a valve, connected. */
async function setup(hostArgs) {
  const host = await hostIdentity();
  const ops = {};
  for (const name of ['a', 'b']) {
    const keyPair = await generateKeyPair(true);
    ops[name] = { keyPair, fp: await fingerprint(await exportPublicKeyRaw(keyPair.publicKey)), line: `${await exportPublicKeySSH(keyPair.publicKey)} ${name}` };
  }
  const relay = await rustRelay(`${host.pub}\n${Object.values(ops).map((o) => o.line).join('\n')}`, 2);
  const extra = hostArgs(Object.fromEntries(Object.entries(ops).map(([n, o]) => [n, o.fp])));
  const proc = spawn(WSH_BIN, ['-t', 'ws', '--accept-new-host-key', '--max-operators', '2', '--relay-gateway-trust-relay', ...extra, 'reverse', relay.target, '--capability', 'exec', '--capability', 'gateway'],
    { env: cleanEnv(host.home, { SSL_CERT_FILE: relay.certFile }), stdio: ['pipe', 'pipe', 'pipe'] });
  procs.push(proc);
  let out = ''; let err = '';
  proc.stdout.on('data', (d) => { out += d; }); proc.stderr.on('data', (d) => { err += d; });
  proc.stdin.on('error', () => {});
  await until(() => /Registered as peer/.test(out) || /error|failed/i.test(err), `the host to register (${err})`);
  assert.match(out, /Registered as peer/, err);
  const clients = {}; const stop = await valve(relay.url);
  for (const [name, o] of Object.entries(ops)) {
    const c = new WshClient();
    await c.connect(name === 'a' ? stop.url : relay.url, { username: name, keyPair: o.keyPair });
    closers.push(() => c.disconnect());
    await until(async () => (await c.listPeers()).length, 'the host in the peer list');
    const res = await c.reverseConnect(host.fp);
    assert.equal(res.type, MSG.REVERSE_ACCEPT, res.reason);
    clients[name] = c;
  }
  return { clients, stop: stop.stop, logs: () => `${out}${err}` };
}

describe('a Rust reverse host with an operator that stops reading', { timeout: 120_000 }, () => {
  it('goes on for the other operator, also when a connection the first one forwards has data for it', async () => {
    let origin;
    const server = net.createServer((s) => { origin = s; s.on('error', () => {}); });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    closers.push(async () => { origin?.destroy(); server.close(); });
    const { port } = server.address();
    const { clients: { a, b }, stop, logs } = await setup((fp) => ['--allow-operator', fp.a, '--allow-operator', fp.b, '--relay-gateway-allow', `${fp.a.slice(0, 12)}=127.0.0.1:${port}`]);
    let closed = null;
    b.onClose = (why) => { closed = why ?? true; };
    const run = async (command) => {
      const s = await b.openSession({ type: 'exec', command });
      let out = '';
      s.onData = (d) => { out += dec.decode(d); };
      await until(() => out.includes('done') || closed, 'the answer of the host');
      return out.trim();
    };
    assert.equal(await run('echo done'), 'done');

    await a.openTcp('127.0.0.1', port);
    const flood = await a.openSession({ type: 'exec', command: 'head -c 100000000 /dev/zero' });
    await new Promise((r) => { flood.onData = r; });
    stop();
    await sleep(3000);
    origin.write('data for an operator that reads nothing');
    await sleep(3000);

    assert.equal(closed, null, `the other operator was cut off: ${JSON.stringify(closed)}\n${logs()}`);
    assert.equal(await run('echo done'), 'done');
    assert.doesNotMatch(logs(), /connection (closed|lost)|disconnected/i);
  });
});
