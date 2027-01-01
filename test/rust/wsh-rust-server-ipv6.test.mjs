// test/rust/wsh-rust-server-ipv6.test.mjs -- what `wsh-server` listens on (`[server] bind`, `--bind`): IPv6 and IPv4 by default, on TCP (WebSocket) and
// UDP (WebTransport), and exactly the address it is given otherwise. An IPv4 client is an IPv4 client to it, whatever the socket says.
//
// Prerequisite: `cargo build --release -p wsh-cli -p wsh-server` (or WSH_BIN and WSH_SERVER_BIN). HOME is a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WshClient } from '../../src/index.mjs';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const NO_IPV6 = !Object.values(networkInterfaces()).flat().some((a) => a.address === '::1') && 'no ::1 here';

describe('the addresses wsh-server listens on', () => {
  let home; let env; let user;
  const servers = [];

  before(() => {
    for (const bin of [WSH_BIN, SERVER_BIN]) assert.ok(existsSync(bin), `expected ${bin}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-ipv6-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, USER: 'tester', TERM: 'xterm', SSL_CERT_FILE: path.join(home, '.wsh', 'cert.pem') };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    mkdirSync(path.join(home, '.wsh'), { recursive: true });
    writeFileSync(path.join(home, '.wsh', 'authorized_keys'), readFileSync(path.join(home, '.wsh', 'keys', 'default.pub')), { mode: 0o600 });
    user = execFileSync('id', ['-un'], { encoding: 'utf8' }).trim();
  });

  after(async () => {
    for (const { proc } of servers) if (proc.exitCode === null) { const gone = new Promise((r) => proc.once('exit', r)); proc.kill(); await gone; }
    rmSync(home, { recursive: true, force: true });
  });

  async function serve({ args = [], config = '' } = {}) {
    const file = path.join(home, `server-${servers.length}.toml`);
    writeFileSync(file, config);
    const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--config', file, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const server = { proc, log: '', text: () => server.log.replace(/\x1b\[[0-9;]*m/g, '') };
    servers.push(server);
    server.port = await new Promise((resolve, reject) => {
      const more = (d) => { server.log += d; const p = listeningPort(server.log); if (p) resolve(p); };
      proc.stdout.on('data', more);
      proc.stderr.on('data', more);
      proc.once('exit', (code) => reject(new Error(`wsh-server exited (${code}): ${server.log}`)));
      setTimeout(() => reject(new Error(`wsh-server not ready: ${server.log}`)), 20_000).unref();
    });
    return server;
  }

  /** `wsh` over `transport` to `address`: did the command run? */
  const reaches = (server, transport, address) => new Promise((resolve) => {
    const trust = transport === 'wt' ? ['--cert-hash', /sha256=([0-9a-f]{64})/.exec(server.text())[1]] : [];
    const proc = spawn(WSH_BIN, ['--accept-new-host-key', ...trust, '-t', transport, '-p', String(server.port), `${user}@${address}`, 'echo', 'hello'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    proc.stdout.on('data', (d) => { out += d; });
    const timer = setTimeout(() => proc.kill('SIGKILL'), 4000); // nobody answers over UDP
    proc.once('close', () => { clearTimeout(timer); resolve(out === 'hello\n'); });
  });

  const WHICH = [['ws', '127.0.0.1'], ['ws', '::1'], ['wt', '127.0.0.1'], ['wt', '::1']];
  const all = async (server) => {
    const got = [];
    for (const [transport, address] of WHICH) got.push(await reaches(server, transport, address));
    return got;
  };

  it('without a setting: IPv6 and IPv4, and an IPv4 client is named by its IPv4 address', { skip: NO_IPV6 }, async () => {
    const server = await serve();
    assert.deepEqual(await all(server), [true, true, true, true], server.text());
    assert.match(server.text(), /listening on \[::\]:\d+/);
    for (const kind of ['WebSocket', 'WebTransport']) {
      const clients = [...server.text().matchAll(new RegExp(`handling ${kind} connection remote=(\\S+):\\d+`, 'g'))].map((m) => m[1]);
      assert.deepEqual(clients, ['127.0.0.1', '[::1]'], server.text());
    }
    assert.doesNotMatch(server.text(), /::ffff:/);
  });

  for (const [name, options, expected] of [
    ['[server] bind = "0.0.0.0": IPv4 only', { config: '[server]\nbind = "0.0.0.0"\n' }, [true, false, true, false]],
    ['--bind 127.0.0.1: IPv4 only, whatever the file says', { config: '[server]\nbind = "::"\n', args: ['--bind', '127.0.0.1'] }, [true, false, true, false]],
    ['--bind ::1: IPv6 only', { args: ['--bind', '::1'] }, [false, true, false, true]],
    ['--bind ::: IPv6 only', { args: ['--bind', '::'] }, [false, true, false, true]],
  ]) {
    it(name, { skip: expected[1] && NO_IPV6 }, async () => {
      const server = await serve(options);
      assert.deepEqual(await all(server), expected, server.text());
    });
  }

  it('the limit of logins is one for an IPv4 address, and one for an IPv6 network', { skip: NO_IPV6 }, async () => {
    const server = await serve();
    const logins = async (address) => { let n = 0; for (let i = 0; i < 6; i++) if (await reaches(server, 'ws', address)) n++; return n; };
    assert.deepEqual([await logins('127.0.0.1'), await logins('::1')], [5, 5], server.text());
  });

  it('the limit of logins also holds for guesses at the same moment', async () => {
    const hash = execFileSync(SERVER_BIN, ['hash-password'], { env, input: 'right\n', encoding: 'utf8' }).trim();
    const server = await serve({ config: `[auth]\nallow_password = true\n[auth.password_hashes]\n"${user}" = '${hash}'\n` });
    const guess = () => new WshClient().connect(`wss://127.0.0.1:${server.port}`, { username: user, password: 'wrong', transport: 'ws' }).then(() => 'ok', (e) => e.reason ?? e.message);
    const before = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // its certificate was made a moment ago
    try {
      const answers = await Promise.all(Array.from({ length: 30 }, guess));
      const of = (text) => answers.filter((a) => a.includes(text)).length;
      assert.deepEqual([of('invalid password'), of('too many auth attempts')], [5, 25], JSON.stringify(answers));
    } finally {
      if (before === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; else process.env.NODE_TLS_REJECT_UNAUTHORIZED = before;
    }
  });

  it('a bind that is not an address is refused at the start', () => {
    const file = path.join(home, 'bad.toml');
    writeFileSync(file, '[server]\nbind = "localhost"\n');
    let refused;
    try { execFileSync(SERVER_BIN, ['--port', '0', '--generate-cert', '--config', file], { env, stdio: 'pipe', timeout: 20_000 }); } catch (e) { refused = e; }
    assert.equal(refused?.status, 1);
    assert.match(String(refused.stdout) + String(refused.stderr), /\[server\] bind must be an IP address/);
  });
});
