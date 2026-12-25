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
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    authorizedKeys = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
  });
  after(() => { if (home) rmSync(home, { recursive: true, force: true }); });

  const wsh = (hash, args) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, ['--accept-new-host-key', '--cert-hash', hash, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const out = []; const err = [];
    proc.stdout.on('data', (d) => out.push(d));
    proc.stderr.on('data', (d) => err.push(d));
    const timer = setTimeout(() => proc.kill('SIGKILL'), 20_000);
    proc.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() }); });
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

  it('to wsh-server, and runs a command there', async () => {
    const dir = path.join(home, 'server');
    mkdirSync(path.join(dir, '.wsh'), { recursive: true, mode: 0o700 });
    writeFileSync(path.join(dir, '.wsh', 'authorized_keys'), `${authorizedKeys}\n`, { mode: 0o600 });
    const cert = generateSelfSignedCertificate();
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
      const r = await wsh(cert.hashHex, ['-t', 'wt', '-p', String(port), `${user}@127.0.0.1`, 'echo', 'over-quic']);
      assert.deepEqual([r.code, r.stdout.trim()], [0, 'over-quic'], `${r.stderr}\n${log}`);
    } finally {
      const gone = new Promise((resolve) => { proc.once('exit', resolve); if (proc.exitCode !== null) resolve(); });
      proc.kill();
      await gone;
    }
  });
});
