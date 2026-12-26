// test/rust/wsh-input-waits.test.mjs -- input for a program on `wsh-server` that does not read it waits: nobody else is held up by it, the
// client's other messages get through, and all of it arrives once the program reads.
//
// Prerequisite: `cargo build --release -p wsh-server` (or WSH_SERVER_BIN). HOME is a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { WshClient, generateKeyPair, exportPublicKeySSH } from '../../src/index.mjs';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const MIB = 1024 * 1024;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const within = (promise, ms, what) => {
  let timer;
  const late = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${what}: not within ${ms} ms`)), ms); });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
};

describe('input for a program on wsh-server that does not read', { timeout: 120_000 }, () => {
  let home; let server; let keyPair; let url; let client; let other;
  const tlsBefore = process.env.NODE_TLS_REJECT_UNAUTHORIZED;

  before(async () => {
    assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // the certificate is self-signed
    home = mkdtempSync(path.join(tmpdir(), 'wsh-input-waits-'));
    keyPair = await generateKeyPair(true);
    mkdirSync(path.join(home, '.wsh'));
    writeFileSync(path.join(home, '.wsh', 'authorized_keys'), `${await exportPublicKeySSH(keyPair.publicKey)}\n`, { mode: 0o600 });
    server = spawn(SERVER_BIN, ['--port', '0', '--generate-cert'], {
      env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, SHELL: '/bin/sh' }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    const port = await new Promise((resolve, reject) => {
      const more = (d) => { log += d; const p = listeningPort(log); if (p) resolve(p); };
      server.stdout.on('data', more);
      server.stderr.on('data', more);
      server.once('exit', (code) => reject(new Error(`wsh-server exited (${code}): ${log}`)));
      setTimeout(() => reject(new Error(`wsh-server not ready: ${log}`)), 20_000).unref();
    });
    url = `wss://127.0.0.1:${port}`;
    [client, other] = [await connect(), await connect()];
  });

  after(async () => {
    if (server && server.exitCode === null) { const gone = new Promise((r) => server.once('exit', r)); server.kill('SIGKILL'); await gone; }
    for (const c of [client, other]) c?.disconnect().catch(() => {});
    rmSync(home, { recursive: true, force: true });
    if (tlsBefore === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; else process.env.NODE_TLS_REJECT_UNAUTHORIZED = tlsBefore;
  });

  async function connect(options) {
    const c = new WshClient(options);
    await c.connect(url, { username: 'tester', keyPair });
    return c;
  }

  /** Run `command`: its session, what it writes, and its exit code. */
  async function run(c, command, stdio) {
    const session = await c.openSession({ type: 'exec', command, stdio });
    const result = { session, out: '' };
    session.onData = (d) => { result.out += Buffer.from(d).toString('latin1'); };
    result.exit = new Promise((r) => { session.onExit = r; });
    return result;
  }

  const answers = async (c) => {
    const { exit } = await within(run(c, 'exit 3', 'pipes'), 5000, 'another session');
    assert.equal(await within(exit, 5000, 'its exit'), 3);
  };

  it('a paste into a terminal holds nobody up, and ^C ends the program', async () => {
    const { session, exit } = await run(client, 'sleep 60', 'pty');
    await sleep(300);
    const line = `${'y'.repeat(99)}\n`;
    await session.write(line.repeat(1000)); // 100 kB; a terminal takes a few
    await sleep(500);
    await answers(other);
    await answers(client);
    await session.write('\x03');
    assert.equal(await within(exit.then((code) => code !== 0), 5000, 'the exit after ^C'), true);
  });

  it('all of a large input arrives, and is not kept by the server meanwhile', async () => {
    const SIZE = 12 * MIB;
    const result = await run(client, 'sleep 3; wc -c', 'pipes');
    const piece = new Uint8Array(64 * 1024).fill(97);
    const start = Date.now();
    for (let n = 0; n < SIZE; n += piece.length) await result.session.write(piece);
    assert.ok(Date.now() - start > 2000, 'the client waited for the program');
    await result.session.closeStdin();
    assert.equal(await within(result.exit, 20_000, 'the exit'), 0);
    assert.equal(Number(result.out), SIZE);
    await answers(client);
  });

  it('there is room for as much whatever was sent before', async () => {
    const piece = new Uint8Array(64 * 1024);
    for (let round = 0; round < 4; round++) {
      const before = await run(client, 'cat > /dev/null', 'pipes');
      for (let n = 0; n < 11; n++) await before.session.write(piece);
      const { session, exit } = await run(client, 'exec sleep 60', 'pipes');
      const input = async () => { for (let n = 0; n < 3 * MIB; n += piece.length) await session.write(piece); };
      await within(input(), 5000, `the input, round ${round}`);
      await session.signal('KILL');
      await within(exit, 5000, 'the exit after the signal');
      await before.session.signal('KILL');
    }
  });

  /** Send `mib` MiB, or as much as there is room for; what waits is not awaited. */
  const fill = (session, mib) => (async () => { const piece = new Uint8Array(64 * 1024); for (let n = 0; n < mib * MIB; n += piece.length) await session.write(piece); })().catch(() => {});

  it('input of a closed session leaves the room to the others of the connection', async () => {
    const first = await run(client, 'exec sleep 20', 'pipes');
    await within(fill(first.session, 3), 5000, 'the input');
    await within(first.session.close(), 5000, 'close');
    const { session, exit } = await run(client, 'exec sleep 60', 'pipes');
    await within(fill(session, 3), 5000, 'the input of the second');
    await session.signal('KILL');
    await within(exit, 5000, 'the exit after the signal');
  });

  it('a client that is held up is told so, and can leave', async () => {
    const held = await connect({ pingIntervalMs: 100, pongTimeoutMs: 500 });
    const errors = [];
    held.onError = (e) => errors.push(e.message);
    const { session } = await run(held, 'exec sleep 20', 'pipes');
    void fill(session, 8);
    await sleep(2000);
    assert.equal(errors.length, 1, errors.join('; '));
    assert.match(errors[0], /nothing could be sent for \d+ms/);
    await within(held.disconnect(), 3000, 'disconnect()');
  });

  it('a signal gets through behind input that waits', async () => {
    const { session, exit } = await run(client, 'trap "exit 9" TERM; while :; do sleep 0.1; done', 'pipes');
    await sleep(300);
    const piece = new Uint8Array(64 * 1024);
    const input = async () => { for (let n = 0; n < 3 * MIB; n += piece.length) await session.write(piece); };
    await within(input(), 5000, 'the input');
    await session.signal('TERM');
    assert.equal(await within(exit, 5000, 'the exit after the signal'), 9);
  });
});
