// test/rust/wsh-reverse-connect-forward.test.mjs -- `wsh reverse-connect PEER RELAY -L / -R / -N` (#350): the Rust operator forwards
// through a relay bridge to a host that serves its gateway over the relay (`relay-gateway`, #289).
//
//   relay (wsh-server, or the JS relay) + host (`wsh reverse --relay-gateway-allow ...`, or a JS `createReverseHost({ gateway })`)
//   + the built CLI as the operator: bytes both ways through -L and -R, unsealed and sealed; the policy refusals; a relay that does
//   not carry the gateway (refused before anything is sent); a host that ends a -R (#346) over the bridge.
//
// Every `wsh` and `wsh-server` runs with HOME in a scratch directory.
// Prerequisite: `cargo build --release -p wsh-cli -p wsh-server` (or WSH_BIN and WSH_SERVER_BIN).

import { describe, it, before, after, afterEach } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import net from 'node:net';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createWshServer, createReverseHost } from '@johnhenry/wsh/server';
import { generateKeyPair, exportPublicKeySSH, exportPublicKeyRaw, fingerprint } from '@johnhenry/wsh';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 10_000) {
  const t0 = Date.now();
  for (;;) { const v = await cond(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`); await sleep(20); }
}
const cleanEnv = (home, extra = {}) => ({ PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm', ...extra });

const ORIGINAL_TLS_REJECT = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
const scratch = []; const procs = []; const closers = [];
before(() => {
  assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN}`);
  assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // the Rust relay's dev certificate is self-signed
});
after(() => {
  for (const p of procs.splice(0)) p.kill('SIGKILL');
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
  if (ORIGINAL_TLS_REJECT === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = ORIGINAL_TLS_REJECT;
});
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c().catch(() => {}); });

const scratchHome = (tag) => { const d = mkdtempSync(path.join(tmpdir(), `wsh-rcf-${tag}-`)); scratch.push(d); return d; };

/** A scratch HOME holding a Rust `wsh` identity. */
async function rustIdentity(name) {
  const home = scratchHome(name);
  execFileSync(WSH_BIN, ['keygen', 'default'], { env: cleanEnv(home), stdio: 'ignore' });
  const ssh = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
  const wire = Buffer.from(ssh.split(/\s+/)[1], 'base64');
  return { name, home, ssh, fp: await fingerprint(new Uint8Array(wire.subarray(wire.length - 32))) };
}

async function jsIdentity(name) {
  const keyPair = await generateKeyPair(true);
  const raw = await exportPublicKeyRaw(keyPair.publicKey);
  return { name, keyPair, fp: await fingerprint(raw), ssh: `${await exportPublicKeySSH(keyPair.publicKey)} ${name}` };
}

async function rustRelay(identities, { carry = true } = {}) {
  const home = scratchHome('relay');
  mkdirSync(path.join(home, '.wsh'));
  writeFileSync(path.join(home, '.wsh', 'authorized_keys'), `${identities.map((i) => i.ssh).join('\n')}\n`);
  const configPath = path.join(home, 'wsh-server.toml');
  writeFileSync(configPath, `[relay]\ncarry_gateway = ${carry}\n`);
  const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--enable-relay', '--config', configPath], { env: cleanEnv(home), stdio: ['ignore', 'pipe', 'pipe'] });
  procs.push(proc);
  let logs = '';
  const port = await new Promise((resolve, reject) => {
    const onData = (d) => { logs += d; const p = listeningPort(logs); if (p) resolve(p); };
    proc.stdout.on('data', onData); proc.stderr.on('data', onData);
    proc.once('exit', (c) => reject(new Error(`wsh-server exited (${c}): ${logs}`)));
    setTimeout(() => reject(new Error(`wsh-server not ready: ${logs}`)), 10_000);
  });
  const certFile = path.join(home, '.wsh', 'cert.pem');
  return { kind: 'rust', url: `wss://127.0.0.1:${port}`, cli: (h) => ({ target: `wss://localhost:${port}/`, env: cleanEnv(h, { SSL_CERT_FILE: certFile }), args: ['-t', 'ws'] }) };
}

async function jsRelay(identities, { carry = true } = {}) {
  const server = createWshServer({ auth: { authorizedKeys: identities.map((i) => i.ssh).join('\n') }, relay: { canRegister: () => true, canConnect: () => true, connectTimeoutMs: 8000, carryGateway: carry } });
  const { port } = await server.listen();
  closers.push(() => server.close());
  return { kind: 'js', url: `ws://127.0.0.1:${port}`, cli: (home) => ({ target: `ws://127.0.0.1:${port}/`, env: cleanEnv(home), args: ['-t', 'ws'] }) };
}

function spawnWsh(args, env) {
  const proc = spawn(WSH_BIN, args, { env, stdio: ['pipe', 'pipe', 'pipe'] });
  procs.push(proc);
  let out = ''; let err = '';
  proc.stdout.on('data', (d) => { out += d; });
  proc.stderr.on('data', (d) => { err += d; });
  proc.stdin.on('error', () => {});
  const done = new Promise((resolve) => proc.once('close', (code) => resolve(code)));
  closers.push(async () => { proc.kill('SIGKILL'); });
  return { proc, out: () => out, err: () => err, logs: () => out + err, done };
}

/** `wsh reverse` with its gateway on for `op` (`--relay-gateway-allow 127.0.0.0/8`, listening too unless `listen: false`). */
async function rustHost(relay, host, op, { gateway = true, listen = true, proof = false } = {}) {
  const c = relay.cli(host.home);
  const flags = gateway
    ? ['--relay-gateway-allow', '127.0.0.0/8', ...(listen ? ['--relay-gateway-listen'] : []), '--allow-operator', op.fp, ...(proof ? ['--require-operator-proof'] : ['--relay-gateway-trust-relay'])]
    : [];
  const p = spawnWsh([...c.args, '--accept-new-host-key', ...flags, 'reverse', c.target, '--capability', 'exec', '--capability', 'gateway'], c.env);
  await until(() => /Registered as peer/.test(p.out()) || (/error|failed/i.test(p.err()) && p.err()), `the Rust host to register (${p.err()})`);
  assert.match(p.out(), /Registered as peer/, p.err());
  return p;
}

async function echoOrigin(tag = 'echo') {
  const sockets = [];
  const server = net.createServer((s) => { sockets.push(s); s.on('data', (d) => s.write(Buffer.concat([Buffer.from(`${tag}:`), d]))); s.on('error', () => {}); });
  const port = await new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)));
  closers.push(async () => { for (const s of sockets) s.destroy(); server.close(); });
  return { port, sockets };
}

/** A TCP port nothing listens on right now. */
async function freePort() {
  const s = net.createServer();
  const port = await new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
  await new Promise((r) => s.close(r));
  return port;
}

/** Connect to 127.0.0.1:port, send `text`, read the first answer. Retries while nothing listens yet. */
async function ask(port, text, ms = 8000) {
  const t0 = Date.now();
  for (;;) {
    try {
      return await new Promise((resolve, reject) => {
        const s = net.connect(port, '127.0.0.1');
        s.once('error', reject);
        s.once('connect', () => s.write(text));
        s.once('data', (d) => { resolve(d.toString()); s.destroy(); });
        s.once('close', () => reject(new Error('closed before an answer')));
      });
    } catch (e) {
      if (Date.now() - t0 > ms) throw e;
      await sleep(50);
    }
  }
}

const refusedQuickly = async (p, ms = 10_000) => {
  const code = await Promise.race([p.done, sleep(ms).then(() => 'still running')]);
  assert.notEqual(code, 'still running', p.logs());
  return code;
};

for (const relayKind of ['rust', 'js']) {
  const makeRelay = relayKind === 'rust' ? rustRelay : jsRelay;

  describe(`wsh reverse-connect -L / -R / -N through the ${relayKind} relay to a Rust host`, () => {
    it('-N -L and -R: bytes both ways through the bridge, dialled and listened on by the HOST', async () => {
      const [host, op] = [await rustIdentity('host'), await rustIdentity('op')];
      const relay = await makeRelay([host, op]);
      await rustHost(relay, host, op);
      const origin = await echoOrigin('host-side');
      const local = await echoOrigin('operator-side');
      const [lport, rport] = [await freePort(), await freePort()];
      const c = relay.cli(op.home);
      const p = spawnWsh([...c.args, '-N', '-L', `${lport}:127.0.0.1:${origin.port}`, '-R', `${rport}:127.0.0.1:${local.port}`, 'reverse-connect', host.fp.slice(0, 12), c.target], c.env);
      await until(() => /Peer accepted/.test(p.out()) || p.proc.exitCode !== null, `the bridge (${p.logs()})`);
      assert.match(p.out(), /Peer accepted/, p.logs());
      assert.equal(await ask(lport, 'L'), 'host-side:L', p.logs());
      assert.equal(await ask(rport, 'R'), 'operator-side:R', p.logs());
      assert.equal(origin.sockets.length, 1);
      assert.equal(p.proc.exitCode, null, 'still forwarding');
      p.proc.kill('SIGINT');
      assert.equal(await p.done, 0, p.logs());
    });

    it('--sealed: the same, on a bridge sealed end to end', async () => {
      const [host, op] = [await rustIdentity('host'), await rustIdentity('op')];
      const relay = await makeRelay([host, op]);
      await rustHost(relay, host, op, { proof: true });
      const origin = await echoOrigin('sealed');
      const lport = await freePort();
      const c = relay.cli(op.home);
      const p = spawnWsh([...c.args, '--sealed', '-N', '-L', `${lport}:127.0.0.1:${origin.port}`, 'reverse-connect', host.fp.slice(0, 12), c.target], c.env);
      await until(() => /bridge sealed/.test(p.out()) || p.proc.exitCode !== null, `a sealed bridge (${p.logs()})`);
      assert.match(p.out(), /bridge sealed/, p.logs());
      assert.equal(await ask(lport, 'x'), 'sealed:x', p.logs());
    });

    it('a host whose owner did not turn its gateway on: refused with a sentence, nothing forwarded', async () => {
      const [host, op] = [await rustIdentity('host'), await rustIdentity('op')];
      const relay = await makeRelay([host, op]);
      await rustHost(relay, host, op, { gateway: false });
      const lport = await freePort();
      const c = relay.cli(op.home);
      const p = spawnWsh([...c.args, '-N', '-L', `${lport}:127.0.0.1:9`, 'reverse-connect', host.fp.slice(0, 12), c.target], c.env);
      assert.equal(await refusedQuickly(p), 1, p.logs());
      assert.match(p.err(), /the host behind this relay does not carry forwarding.*relay-gateway/, p.logs());
      await assert.rejects(ask(lport, 'x', 300), 'nothing listens on the -L port');
    });

    it('a -R the host does not allow (no --relay-gateway-listen): the host\'s refusal is said, as on a direct connection (exit 1)', async () => {
      const [host, op] = [await rustIdentity('host'), await rustIdentity('op')];
      const relay = await makeRelay([host, op]);
      await rustHost(relay, host, op, { listen: false });
      const rport = await freePort();
      const c = relay.cli(op.home);
      const p = spawnWsh([...c.args, '-N', '-R', `${rport}:127.0.0.1:9`, 'reverse-connect', host.fp.slice(0, 12), c.target], c.env);
      assert.equal(await refusedQuickly(p), 1, p.logs());
      assert.match(p.err(), new RegExp(`wsh: -R ${rport}:127\\.0\\.0\\.1:9: host refused to listen: reverse tunnels are disabled`), p.logs());
      await assert.rejects(ask(rport, 'x', 300), 'nothing listens on the host for a refused -R');
    });

    it('a relay that does not carry the gateway: refused before the ReverseConnect is sent', async () => {
      const [host, op] = [await rustIdentity('host'), await rustIdentity('op')];
      const relay = await makeRelay([host, op], { carry: false });
      const h = await rustHost(relay, host, op);
      const c = relay.cli(op.home);
      const p = spawnWsh([...c.args, '-N', '-L', `${await freePort()}:127.0.0.1:9`, 'reverse-connect', host.fp.slice(0, 12), c.target], c.env);
      assert.equal(await refusedQuickly(p), 1, p.logs());
      assert.match(p.err(), /this relay does not carry forwarding over a bridge.*nothing was sent/, p.logs());
      assert.doesNotMatch(p.out(), /Peer accepted/);
      await sleep(200);
      assert.doesNotMatch(h.logs(), /reverse connect|operator/i, 'the host heard no request');
    });
  });
}

describe('wsh reverse-connect: what a relay bridge cannot carry is refused at once (exit 2), before connecting', () => {
  const cases = [
    ['-L to the host\'s unix socket', ['-L', '7001:/var/run/x.sock'], /unix socket .* not carried over a relay bridge/],
    ['-L to a named endpoint', ['-L', '7002:endpoint=docker'], /named endpoint .* not carried over a relay bridge/],
    ['-R on the host\'s unix socket', ['-R', '/tmp/remote.sock:127.0.0.1:9'], /unix socket .* not carried over a relay bridge/],
    ['--share', ['--share', `docs=${tmpdir()}`], /--share applies to/],
    ['-N alone', ['-N'], /-N has nothing to do/],
  ];
  for (const [label, flags, pattern] of cases) {
    it(label, async () => {
      const home = scratchHome('usage');
      const p = spawnWsh([...flags, 'reverse-connect', 'abcdef123456', 'ws://127.0.0.1:9/'], cleanEnv(home));
      assert.equal(await refusedQuickly(p, 5000), 2, p.logs());
      assert.match(p.err(), pattern, p.logs());
    });
  }
});

describe('a JS host behind the Rust relay ends a -R (#346 over a bridge, #350)', () => {
  it('the operator is told why; -N with nothing left exits 3', async () => {
    const [host, op] = [await jsIdentity('host'), await rustIdentity('op')];
    const relay = await rustRelay([host, op]);
    let endListener = null;
    const closed = [];
    const network = {
      async listenTcp({ port, end }) {
        endListener = end;
        return { port, close() { closed.push(port); } };
      },
    };
    const reverse = createReverseHost({
      url: relay.url, username: 'host', keyPair: host.keyPair, exec: true, pty: false, reconnect: false,
      accept: () => ({ capabilities: ['exec', 'gateway:listen:tcp:7300'] }),
      gateway: { network, reverse: { ports: [7300] }, trustRelayIdentity: true },
    });
    await reverse.start();
    closers.push(() => reverse.close());
    await sleep(300);
    const c = relay.cli(op.home);
    const p = spawnWsh([...c.args, '-N', '-R', '7300:127.0.0.1:9', 'reverse-connect', host.fp.slice(0, 12), c.target], c.env);
    await until(() => endListener || p.proc.exitCode !== null, `the host to listen (${p.logs()})`);
    assert.ok(endListener, p.logs());
    await sleep(200);
    endListener('stopped in the tab');
    assert.equal(await refusedQuickly(p), 3, p.logs());
    assert.match(p.err(), /the host stopped listening on port 7300: stopped in the tab/, p.logs());
    assert.match(p.err(), /nothing left to forward/, p.logs());
    assert.deepEqual(closed, [7300]);
  });
});
