// test/rust/wsh-cli-webtransport.test.mjs -- the built Rust `wsh` logging in over WebTransport (`-t wt`, #407), to both hosts: a listening npm host
// (`createWshServer({ webTransport })`) and the real `wsh-server`. The certificate is pinned with `--cert-hash`.
//
// Prerequisite: `cargo build --release -p wsh-server -p wsh-cli` (or WSH_SERVER_BIN and WSH_BIN). The npm host needs the optional native
// packages (@fails-components/webtransport); where they do not run, only that case is skipped, with the reason.
import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { createWshServer } from '@johnhenry/wsh/server';
import { generateSelfSignedCertificate } from '../../src/server/self-signed.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');

let skipNpm = false;
try {
  const wt = await import('@fails-components/webtransport');
  await wt.quicheLoaded;
  // Prove the native transport really runs here, not merely imports.
  const probe = generateSelfSignedCertificate();
  const s = new wt.Http3Server({ port: 0, host: '127.0.0.1', secret: 'probe', cert: probe.cert, privKey: probe.privKey });
  s.startServer();
  await s.ready;
  s.stopServer();
} catch (err) {
  skipNpm = `the native WebTransport packages are unavailable (${String(err?.message ?? err).split('\n')[0]})`;
}

describe('the Rust wsh logs in over WebTransport', () => {
  let home; let env; let authorizedKeys;
  before(() => {
    for (const bin of [WSH_BIN, SERVER_BIN]) assert.ok(existsSync(bin), `expected the built binary at ${bin}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-wt-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' };
    for (const key of ['default', 'stranger']) execFileSync(WSH_BIN, ['keygen', key], { env, stdio: 'ignore' });
    authorizedKeys = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
  });
  after(() => { if (home) rmSync(home, { recursive: true, force: true }); });

  const wsh = (hash, args, { input, accept = true, pause = 0, extraEnv = {} } = {}) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, [...(accept ? ['--accept-new-host-key'] : []), ...(hash ? ['--cert-hash', hash] : []), ...args], { env: { ...env, ...extraEnv }, stdio: [input ? 'pipe' : 'ignore', 'pipe', 'pipe'] });
    proc.stdin?.on('error', () => {});
    proc.stdin?.end(input);
    const out = []; const err = [];
    proc.stdout.on('data', (d) => {
      out.push(d);
      if (pause && out.length === 1) { proc.stdout.pause(); setTimeout(() => proc.stdout.resume(), pause); }
    });
    proc.stderr.on('data', (d) => err.push(d));
    const timer = setTimeout(() => proc.kill('SIGKILL'), 60_000);
    proc.once('close', (code) => { clearTimeout(timer); const raw = Buffer.concat(out); resolve({ code, raw, stdout: raw.toString(), stderr: Buffer.concat(err).toString() }); });
  });

  it('to a listening npm host', { skip: skipNpm }, async () => {
    const logs = [];
    let started;
    const ran = new Promise((resolve) => { started = resolve; });
    const server = createWshServer({
      auth: { authorizedKeys }, webTransport: { selfSigned: true }, onLog: (l) => logs.push(l),
      exec: async (command) => { started(command); return 0; },
    });
    try {
      await server.listen();
      const wt = server.webTransport();
      // The command reaching the host is what shows the login.
      const client = wsh(wt.certificateHashHex, [`tester@${wt.url}`, 'over-quic']);
      const first = await Promise.race([ran, client.then((r) => `wsh ended first (${r.code}): ${r.stderr}\n${logs.join('\n')}`)]);
      assert.equal(first, 'over-quic');
      assert.deepEqual(logs.filter((l) => /decode error/.test(l)), []);
    } finally { await server.close(); }
  });

  /** Run `fn(certificate hash, port, user@host)` with a `wsh-server` of its own; its log goes with a failure. */
  async function withServer(fn, { hosts } = {}) {
    const dir = mkdtempSync(path.join(home, 'server-'));
    mkdirSync(path.join(dir, '.wsh'), { recursive: true, mode: 0o700 });
    writeFileSync(path.join(dir, '.wsh', 'authorized_keys'), `${authorizedKeys}\n`, { mode: 0o600 });
    const cert = generateSelfSignedCertificate(hosts ? { hosts } : {});
    writeFileSync(path.join(dir, 'cert.pem'), cert.cert);
    writeFileSync(path.join(dir, 'key.pem'), cert.privKey, { mode: 0o600 });
    const proc = spawn(SERVER_BIN, ['--port', '0', '--cert', path.join(dir, 'cert.pem'), '--key', path.join(dir, 'key.pem')], {
      env: { ...process.env, HOME: dir, USERPROFILE: dir }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    try {
      const port = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`wsh-server did not start: ${log}`)), 20_000);
        const more = (d) => {
          log += d;
          const m = /listening on [^\s]*:(\d+)/.exec(log.replace(/\x1b\[[0-9;]*m/g, ''));
          if (m) { clearTimeout(timer); resolve(Number(m[1])); }
        };
        proc.stdout.on('data', more);
        proc.stderr.on('data', more);
        proc.once('exit', (code) => { clearTimeout(timer); reject(new Error(`wsh-server exited (${code}): ${log}`)); });
      });
      const user = execFileSync('id', ['-un'], { encoding: 'utf8' }).trim();
      await fn(cert.hashHex, String(port), `${user}@127.0.0.1`, path.join(dir, 'cert.pem'));
    } catch (err) {
      err.message += `\n${log}`;
      throw err;
    } finally {
      const gone = new Promise((resolve) => { proc.once('exit', resolve); if (proc.exitCode !== null) resolve(); });
      proc.kill();
      await gone;
    }
  }

  it('to wsh-server, and runs a command there', async () => withServer(async (hash, port, target) => {
    const r = await wsh(hash, ['-t', 'wt', '-p', port, target, 'echo', 'over-quic']);
    assert.deepEqual([r.code, r.stdout.trim()], [0, 'over-quic'], r.stderr);
  }));

  // `localhost` is usually ::1 and 127.0.0.1; `wsh-server` listens on IPv4 only (#454).
  it('to wsh-server as `localhost`, without waiting for the address where nobody listens', async () => withServer(async (hash, port, target) => {
    const at = target.replace('127.0.0.1', 'localhost');
    for (const transport of [['-t', 'wt'], []]) {
      const began = Date.now();
      const r = await wsh(hash, [...transport, '-p', port, at, 'echo', 'by-name']);
      assert.deepEqual([r.code, r.stdout.trim()], [0, 'by-name'], r.stderr);
      assert.ok(Date.now() - began < 8000, `${Date.now() - began} ms`);
    }
  }));

  it('a certificate that nobody signed is told as the reason, with what to do about it', async () => withServer(async (_hash, port, target) => {
    for (const at of [target, target.replace('127.0.0.1', 'localhost')]) {
      for (const transport of [['-t', 'wt'], ['-t', 'ws'], []]) {
        const r = await wsh(null, [...transport, '-p', port, at, 'true']);
        assert.notEqual(r.code, 0);
        assert.match(r.stderr, /UnknownIssuer/);
        assert.match(r.stderr, /--cert-hash "\$\(openssl x509 /);
        assert.doesNotMatch(r.stderr, /timeout/);
      }
    }
  }));

  it('a trusted certificate must be for the name that was asked for', async () => withServer(async (_hash, port, target, certFile) => {
    const run = (host) => wsh(null, ['-t', 'ws', '-p', port, target.replace('127.0.0.1', host), 'echo', 'hi'], { extraEnv: { SSL_CERT_FILE: certFile } });
    const right = await run('127.0.0.1');
    assert.deepEqual([right.code, right.stdout.trim()], [0, 'hi'], right.stderr);
    const wrong = await run('localhost');
    assert.notEqual(wrong.code, 0);
    assert.match(wrong.stderr, /not valid for name/);
  }, { hosts: ['127.0.0.1'] }));

  // `wsh-server` handles one control message at a time, and its answer waits while the client does not read.
  for (const transport of [['-t', 'wt'], []]) {
    it(`8 MB go through a command on wsh-server and come back whole, ${transport.length ? 'over -t wt' : 'without -t'}`, async () => withServer(async (hash, port, target) => {
      const bytes = randomBytes(8 * 1024 * 1024);
      const sum = (b) => createHash('sha256').update(b).digest('hex');
      const r = await wsh(hash, [...transport, '-p', port, target, 'cat'], { input: bytes });
      assert.deepEqual([r.code, r.raw.length, sum(r.raw)], [0, bytes.length, sum(bytes)], r.stderr);
    }));
  }

  // QUIC gives a connection up after 30 s without a packet.
  it('a connection that is quiet for more than 30 s stays, and a reader that pauses that long gets every byte', { timeout: 90_000 }, async () => withServer(async (hash, port, target) => {
    const bytes = randomBytes(8 * 1024 * 1024);
    const [quiet, paused] = await Promise.all([
      wsh(hash, ['-t', 'wt', '-p', port, target, 'sleep 36; echo still-here']),
      wsh(hash, ['-t', 'wt', '-p', port, target, 'cat'], { input: bytes, pause: 36_000 }),
    ]);
    assert.deepEqual([quiet.code, quiet.stdout.trim()], [0, 'still-here'], quiet.stderr);
    assert.deepEqual([paused.code, paused.raw.length, paused.raw.equals(bytes)], [0, bytes.length, true], paused.stderr);
  }));

  // `wsh-server` allows five login attempts in a minute from one address (#410).
  it('a key that the host refuses is tried once, so five commands are five attempts', async () => withServer(async (hash, port, target) => {
    for (let i = 0; i < 5; i++) {
      const r = await wsh(hash, ['-i', 'stranger', '-p', port, target, 'true']);
      assert.notEqual(r.code, 0);
      assert.match(r.stderr, /key not authorized/);
      assert.doesNotMatch(r.stderr, /across transports|rate limited/);
    }
    assert.match((await wsh(hash, ['-i', 'stranger', '-p', port, target, 'true'])).stderr, /rate limited/);
  }));

  // The host closes after it refused: the refusal has to be out by then. `wsh-server` lost one of four or more (#410).
  const REFUSALS = 32;
  const REFUSED = /authentication failed|not authorized|rate limited/;
  // `wsh-server` waits for 8 clients of one address at once to read their refusal, for up to a second each (MAX_LAST_READS_PER_ADDRESS, LAST_READ).
  const SHARE = 8;
  const SHARE_IS_FREE_AGAIN = 1500;
  const refused = (hash, port, target, { transport = ['-t', 'wt'], ...options } = {}) => wsh(hash, [...transport, '-i', 'stranger', '-p', port, target, 'true'], options);
  async function refusedEveryTime(hash, port, target, { share = REFUSALS } = {}) {
    const other = [];
    for (let i = 0; i < REFUSALS; i++) {
      if (i && i % share === 0) await sleep(SHARE_IS_FREE_AGAIN);
      const r = await refused(hash, port, target);
      if (r.code === 0 || !REFUSED.test(r.stderr)) other.push(`${i}: ${r.code} ${r.stderr}`);
    }
    assert.deepEqual(other, []);
  }
  it('every refusal of wsh-server arrives, as long as one address has no more than its share', async () => withServer((hash, port, target) => refusedEveryTime(hash, port, target, { share: SHARE })));
  it('above its share an address can lose a refusal over WebTransport, but nobody hangs or gets in, and without -t everybody hears it', async () => withServer(async (hash, port, target, certFile) => {
    const together = (options) => Promise.all(Array.from({ length: 4 * SHARE }, () => refused(hash, port, target, options)));
    const over = await together();
    assert.deepEqual(over.filter((r) => r.code !== 1), []);
    const heard = over.filter((r) => REFUSED.test(r.stderr)).length;
    assert.ok(heard >= SHARE, `${heard} heard it`);
    // WebSocket is tried when WebTransport ended without an answer. (`--cert-hash` is for WebTransport only.)
    assert.deepEqual((await together({ transport: [], extraEnv: { SSL_CERT_FILE: certFile } })).filter((r) => r.code !== 1 || !REFUSED.test(r.stderr)), []);
    await sleep(SHARE_IS_FREE_AGAIN);
    assert.match((await refused(hash, port, target)).stderr, REFUSED, 'the places are free again');
  }, { hosts: ['127.0.0.1'] }));
  it('every refusal of a listening npm host arrives', { skip: skipNpm }, async () => {
    const cert = generateSelfSignedCertificate();
    const server = createWshServer({ auth: { authorizedKeys }, exec: true, webTransport: { cert: cert.cert, privKey: cert.privKey, path: '/' } });
    try {
      await server.listen();
      await refusedEveryTime(cert.hashHex, new URL(server.webTransport().url).port, 'tester@127.0.0.1');
    } finally { await server.close(); }
  });

  it('a host key that is not accepted ends it: WebSocket is not tried with the same question', { skip: skipNpm }, async () => {
    const cert = generateSelfSignedCertificate();
    const server = createWshServer({ auth: { authorizedKeys }, hostKey: true, exec: true, webTransport: { cert: cert.cert, privKey: cert.privKey, path: '/' } });
    try {
      await server.listen();
      const { port } = new URL(server.webTransport().url);
      const r = await wsh(cert.hashHex, ['-p', port, 'tester@127.0.0.1', 'true'], { accept: false });
      assert.notEqual(r.code, 0);
      assert.match(r.stderr, /authenticity of host/);
      assert.doesNotMatch(r.stderr, /across transports/);
    } finally { await server.close(); }
  });
});
