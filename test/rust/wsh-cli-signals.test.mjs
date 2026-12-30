// test/rust/wsh-cli-signals.test.mjs -- #471: signals end the built Rust `wsh`, whatever the host and the input do.
//
// Prerequisite: `cargo build --release -p wsh-server -p wsh-cli` (or WSH_SERVER_BIN and WSH_BIN).
import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, existsSync, openSync, closeSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { generateSelfSignedCertificate } from '../../src/server/self-signed.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');

describe('signals end the Rust wsh (#471)', { skip: process.platform === 'win32' && 'POSIX signals' }, () => {
  let home; let authorizedKeys;
  before(() => {
    for (const bin of [WSH_BIN, SERVER_BIN]) assert.ok(existsSync(bin), `expected the built binary at ${bin}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-signals-'));
    execFileSync(WSH_BIN, ['keygen', 'default'], { env: { PATH: process.env.PATH, HOME: home }, stdio: 'ignore' });
    authorizedKeys = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8');
    writeFileSync(path.join(home, 'much'), Buffer.alloc(20_000_000, 'x'));
  });
  after(() => { if (home) rmSync(home, { recursive: true, force: true }); });

  /** `wsh` with `input` ('much', 'little') runs `command`; `fn` gets it once the command has printed "ready". */
  async function running(transport, input, command, fn) {
    const dir = mkdtempSync(path.join(home, 'server-'));
    mkdirSync(path.join(dir, '.wsh'), { mode: 0o700 });
    writeFileSync(path.join(dir, '.wsh', 'authorized_keys'), authorizedKeys, { mode: 0o600 });
    const cert = generateSelfSignedCertificate({});
    writeFileSync(path.join(dir, 'cert.pem'), cert.cert);
    writeFileSync(path.join(dir, 'key.pem'), cert.privKey, { mode: 0o600 });
    const server = spawn(SERVER_BIN, ['--port', '0', '--cert', path.join(dir, 'cert.pem'), '--key', path.join(dir, 'key.pem')], { env: { ...process.env, HOME: dir, USERPROFILE: dir }, stdio: ['ignore', 'pipe', 'pipe'] });
    let client; let stdin;
    try {
      const port = await new Promise((resolve, reject) => {
        let log = '';
        const more = (d) => { log += d; const m = /listening on [^\s]*:(\d+)/.exec(log.replace(/\x1b\[[0-9;]*m/g, '')); if (m) resolve(m[1]); };
        server.stdout.on('data', more); server.stderr.on('data', more);
        server.once('exit', () => reject(new Error(`wsh-server did not start: ${log}`)));
      });
      stdin = input === 'much' ? openSync(path.join(home, 'much'), 'r') : null;
      client = spawn(WSH_BIN, ['--accept-new-host-key', '-t', transport, ...(transport === 'wt' ? ['--cert-hash', cert.hashHex] : []), '-p', port, `${userInfo().username}@127.0.0.1`, command], {
        env: { PATH: process.env.PATH, HOME: home, USER: 'tester', TERM: 'xterm', SSL_CERT_FILE: path.join(dir, 'cert.pem') }, stdio: [stdin ?? 'pipe', 'pipe', 'pipe'],
      });
      const seen = { bytes: 0, stderr: '' };
      let ready;
      const started = new Promise((r) => { ready = r; });
      client.stdout.on('data', (d) => { if (!seen.bytes) ready(); seen.bytes += d.length; });
      client.stderr.on('data', (d) => { seen.stderr += d; });
      const ended = new Promise((r) => client.once('close', (code, signal) => r(code ?? signal)));
      await Promise.race([started, ended.then((how) => assert.fail(`wsh ended first (${how}): ${seen.stderr}`))]);
      await sleep(500);
      await fn({ client, server, seen, within: (ms) => Promise.race([ended, sleep(ms, 'still there')]) });
    } finally {
      client?.kill('SIGKILL');
      server.kill('SIGKILL');
      if (stdin) closeSync(stdin);
    }
  }

  for (const transport of ['ws', 'wt']) {
    for (const [signal, status] of [['SIGTERM', 143], ['SIGINT', 130], ['SIGHUP', 129]]) {
      it(`${transport}: ${signal} while the command does not read its input: once is enough, twice is at once`, async () => {
        await running(transport, 'much', 'echo ready; exec sleep 60', async ({ client, within, seen }) => {
          client.kill(signal);
          assert.equal(await within(12_000), status, seen.stderr);
          assert.match(seen.stderr, new RegExp(`the host does not take the ${signal}: disconnecting`));
        });
        await running(transport, 'much', 'echo ready; exec sleep 60', async ({ client, within, seen }) => {
          client.kill(signal);
          await sleep(300);
          client.kill(signal);
          assert.equal(await within(2_000), status, seen.stderr);
        });
      });
    }

    it(`${transport}: one signal ends it when the host is silent`, async () => {
      await running(transport, 'little', 'echo ready; cat', async ({ client, server, within, seen }) => {
        server.kill('SIGSTOP');
        client.kill('SIGTERM');
        assert.equal(await within(14_000), 143, seen.stderr);
      });
    });

    it(`${transport}: a command that ignores the signal goes on, and its output is not cut while it waits for its reader`, async () => {
      await running(transport, 'little', 'trap "" TERM; echo ready; sleep 1; head -c 8000000 /dev/zero; exec cat', async ({ client, within, seen }) => {
        client.stdout.pause();
        client.kill('SIGTERM');
        assert.equal(await within(12_000), 'still there', seen.stderr);
        client.stdout.resume();
        client.stdin.end();
        assert.equal(await within(10_000), 0, seen.stderr);
        assert.equal(seen.bytes, 'ready\n'.length + 8_000_000);
      });
    });
  }
});
