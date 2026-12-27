// test/rust/wsh-server-stop.test.mjs -- the Rust `wsh-server` ends when it is asked to (SIGTERM, SIGINT), whatever its programs do (#457).
import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '../../src/index.mjs';
import { WebSocketTransport } from '../../src/transport-ws.mjs';
import { listeningPort } from './helpers/listening.mjs';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const SERVER_BIN = process.env.WSH_SERVER_BIN ?? path.resolve(import.meta.dirname, '../../target/release/wsh-server');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let keyPair;

async function withServer(body) {
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-stop-'));
  mkdirSync(path.join(home, '.wsh'));
  writeFileSync(path.join(home, '.wsh', 'authorized_keys'), `${await exportPublicKeySSH(keyPair.publicKey)}\n`, { mode: 0o600 });
  const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--config', '/dev/null/none'], {
    env: { PATH: process.env.PATH, HOME: home, SHELL: '/bin/sh', TERM: 'xterm' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  const over = new Promise((r) => proc.once('exit', (code, signal) => r(signal ?? code)));
  let log = '';
  for (const s of [proc.stdout, proc.stderr]) s.on('data', (d) => { log += d; });
  const transport = new WebSocketTransport();
  const client = new WshClient({ transportFactories: { ws: () => transport } });
  client.transport = transport;
  try {
    for (let i = 0; !listeningPort(log); i++) {
      assert.ok(i < 300, `the server did not start: ${log}`);
      await sleep(50);
    }
    await client.connect(`wss://127.0.0.1:${listeningPort(log)}`, { username: 'alice', keyPair, transport: 'ws' });
    await body({
      home, proc, client,
      /** A program that says `ready`, on a terminal or on pipes. */
      async run(command, options = { pty: true }) {
        const session = await client.openSession({ type: 'exec', command, ...options });
        let out = '';
        session.onData = (d) => { out += new TextDecoder().decode(d); };
        const exit = new Promise((r) => { session.onExit = r; });
        for (let i = 0; i < 100 && !out.includes('ready'); i++) await sleep(30);
        assert.match(out, /ready/);
        return { exit, output: () => out };
      },
      /** Send the signals; how long the server took to end after the last one, and how. */
      async stop(...names) {
        for (const [i, name] of names.entries()) { if (i) await sleep(300); proc.kill(name); }
        const from = Date.now();
        const how = await Promise.race([over, sleep(15_000).then(() => 'still there')]);
        return { how, ms: Date.now() - from };
      },
    });
  } finally {
    await client.disconnect().catch(() => {});
    proc.kill('SIGKILL');
    await over;
    rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

const isThere = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const eventually = async (what) => { for (let i = 0; i < 100 && !what(); i++) await sleep(50); return what(); };
const pidIn = (file) => Number(readFileSync(file, 'utf8'));

describe('wsh-server ends when it is asked to', () => {
  before(async () => { keyPair = await generateKeyPair(true); });

  it('at once when nothing runs', () => withServer(async ({ stop }) => {
    const { how, ms } = await stop('SIGTERM');
    assert.equal(how, 0);
    assert.ok(ms < 1500, `${ms} ms`);
  }));

  for (const options of [{ pty: true }, { stdio: 'pipes' }]) {
    it(`a program ${options.pty ? 'on a terminal' : 'on pipes'} gets its hangup, has time to end, and the client hears its last words`, () => withServer(async ({ home, client, run, stop }) => {
      const command = `trap 'sleep 0.3; echo bye; echo saved > ${home}/saved; exit 7' HUP; echo ready; while :; do sleep 0.05; done`;
      const { exit, output } = await run(command, options);
      const { how, ms } = await stop('SIGTERM');
      assert.equal(how, 0);
      assert.ok(ms < 2000, `it does not wait longer than the program: ${ms} ms`);
      assert.equal(readFileSync(`${home}/saved`, 'utf8'), 'saved\n');
      assert.equal(await Promise.race([exit, sleep(1000)]), 7);
      assert.match(output(), /bye/);
      assert.equal(client.shutdownReason, 'server shutdown');
    }));
  }

  it('a stopped program gets it too', () => withServer(async ({ home, run, stop }) => {
    await run(`trap 'echo > ${home}/heard; exit' HUP; echo ready; kill -STOP $$; sleep 60`);
    await sleep(300);
    const { how, ms } = await stop('SIGTERM');
    assert.equal(how, 0);
    assert.ok(ms < 2000, `${ms} ms`);
    assert.ok(existsSync(`${home}/heard`));
  }));

  it('a program that does not end is left behind after a short time, and a second signal does not wait for it', async () => {
    for (const [signals, atLeast, atMost] of [[['SIGTERM'], 1500, 5000], [['SIGTERM', 'SIGTERM'], 0, 1500], [['SIGINT', 'SIGTERM'], 0, 1500]]) {
      let pid;
      try {
        await withServer(async ({ home, run, stop }) => {
          await run(`trap '' HUP; echo $$ > ${home}/pid; echo ready; exec sleep 30`);
          pid = pidIn(`${home}/pid`);
          const { how, ms } = await stop(...signals);
          assert.equal(how, 0, `${signals}`);
          assert.ok(ms >= atLeast && ms < atMost, `${signals}: ${ms} ms`);
          assert.equal(isThere(pid), true, 'it asked not to be ended');
        });
      } finally { if (pid) { try { process.kill(pid, 'SIGKILL'); } catch { /* it ended */ } } }
    }
  });

  // The server waited for its read of the terminal. An echo of the terminal ended that, so without echo it waited for ever.
  it('something else that holds the terminal does not hold the server, with or without echo', async () => {
    for (const echo of ['echo', '-echo raw']) {
      let pid;
      try {
        await withServer(async ({ home, run, stop }) => {
          await run(`stty ${echo}; (trap '' HUP; exec sleep 30) & echo $! > ${home}/pid; echo ready; sleep 30`);
          pid = pidIn(`${home}/pid`);
          const { how, ms } = await stop('SIGTERM');
          assert.equal(how, 0);
          assert.ok(ms < 5000, `${ms} ms`);
          assert.equal(isThere(pid), true);
        });
      } finally { if (pid) { try { process.kill(pid, 'SIGKILL'); } catch { /* it ended */ } } }
    }
  });

  it('an ordinary program ends with the server', () => withServer(async ({ home, run, stop }) => {
    await run(`echo $$ > ${home}/pid; echo ready; exec sleep 30`);
    const pid = pidIn(`${home}/pid`);
    assert.equal((await stop('SIGINT')).how, 0);
    assert.equal(await eventually(() => !isThere(pid)), true);
  }));

  it('a background job of a command on pipes goes on, as before', async () => {
    let pid;
    try {
      await withServer(async ({ home, run, stop }) => {
        await run(`sleep 30 & echo $! > ${home}/pid; echo ready; sleep 30`, { stdio: 'pipes' });
        pid = pidIn(`${home}/pid`);
        assert.equal((await stop('SIGTERM')).how, 0);
        await sleep(300);
        assert.equal(isThere(pid), true);
      });
    } finally { if (pid) { try { process.kill(pid, 'SIGKILL'); } catch { /* it ended */ } } }
  });
});
