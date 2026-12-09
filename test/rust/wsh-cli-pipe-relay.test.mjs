// test/rust/wsh-cli-pipe-relay.test.mjs -- `wsh pipe-relay` (#343), the Rust pipe relay, against the JS side of the protocol:
//   - the real JS host (`createWshServer().accept(ws)`, dialled out as `pipeUrl(relay, id, 'host')`) and the built
//     `wsh --via` operator meet through it and run a command, sealed or not;
//   - a host that asks (`&paired=1`) is told with `PAIRED_FRAME` (`watchPairing` resolves);
//   - a web page's Origin must be named with --origin (HTTP 403 otherwise), a CLI's absent Origin is let through;
//   - it refuses to listen on anything but loopback;
//   - it refuses and closes as the JS relay does (HTTP 404 for a bad id or role; `PIPE_CLOSE_REASONS` texts and codes),
//     checked against BOTH relays.
//
// Prerequisite: `cargo build --release -p wsh-cli` (or WSH_BIN). Every `wsh` runs with HOME in a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocket as WsClient } from 'ws';

import { createPipeRelay, newRendezvousId, pipeUrl, watchPairing, PIPE_CLOSE_REASONS as R } from '@johnhenry/wsh/pipe-relay';
import { createWshServer } from '@johnhenry/wsh/server';
import { createMemoryHost } from '@johnhenry/wsh/memory';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');

const scratch = [];
const closers = [];

before(() => {
  assert.ok(existsSync(WSH_BIN), `expected the built wsh binary at ${WSH_BIN} (cargo build --release -p wsh-cli, or set WSH_BIN)`);
});

after(async () => {
  for (const close of closers.splice(0)) await close().catch(() => {});
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
});

const cleanEnv = (home) => ({ PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' });

function makeHome() {
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-pipe-relay-'));
  scratch.push(home);
  execFileSync(WSH_BIN, ['keygen', 'default'], { env: cleanEnv(home), stdio: 'ignore' });
  const pub = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
  return { home, pub };
}

function wsh(args, { home, timeoutMs = 20_000 } = {}) {
  return new Promise((resolve) => {
    const proc = spawn(WSH_BIN, ['--accept-new-host-key', ...args], { env: cleanEnv(home), stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    proc.stdout.on('data', (d) => out.push(d));
    proc.stderr.on('data', (d) => err.push(d));
    proc.stdin.on('error', () => {});
    proc.stdin.end();
    const timer = setTimeout(() => proc.kill('SIGKILL'), timeoutMs);
    proc.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() }); });
  });
}

/** Start the built `wsh pipe-relay` on a free loopback port; resolves with its ws:// base once it says where it listens. */
function startRustRelay(extra = []) {
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-pipe-relay-home-'));
  scratch.push(home);
  const proc = spawn(WSH_BIN, ['pipe-relay', '--listen', '127.0.0.1:0', ...extra], { env: cleanEnv(home), stdio: ['ignore', 'ignore', 'pipe'] });
  closers.push(async () => { proc.kill('SIGKILL'); });
  return new Promise((resolve, reject) => {
    let text = '';
    const timer = setTimeout(() => reject(new Error(`wsh pipe-relay did not start: ${text}`)), 10_000);
    proc.stderr.on('data', (d) => {
      text += d;
      const m = /listening on (ws:\/\/127\.0\.0\.1:(\d+))/.exec(text);
      if (m) { clearTimeout(timer); resolve({ url: m[1], port: Number(m[2]), proc, log: () => text }); }
    });
    proc.once('exit', (code) => { clearTimeout(timer); reject(new Error(`wsh pipe-relay exited ${code}: ${text}`)); });
  });
}

async function startJsRelay() {
  const relay = createPipeRelay({ rendezvousTimeoutMs: 15_000 });
  const { port } = await relay.listen();
  closers.push(() => relay.close());
  return { url: `ws://127.0.0.1:${port}`, port };
}

/** Open a raw WebSocket; resolves once open (or rejects with the HTTP status of a refused upgrade). Every message is kept
 *  in `ws.got` from the start: a relay may pass on early bytes in the same read as its upgrade response. */
function open(url, headers) {
  const ws = new WsClient(url, headers ? { headers } : undefined);
  ws.got = [];
  ws.on('message', (d, isBinary) => ws.got.push({ d: Buffer.from(d), isBinary }));
  ws.on('error', () => {});
  closers.push(async () => ws.terminate());
  return new Promise((resolve, reject) => {
    ws.once('open', () => resolve(ws));
    ws.once('unexpected-response', (_req, res) => reject(Object.assign(new Error(`HTTP ${res.statusCode}`), { status: res.statusCode })));
    ws.once('error', reject);
  });
}

/** Wait until `ws.got` holds `n` messages. */
const received = async (ws, n) => { while (ws.got.length < n) await new Promise((r) => setTimeout(r, 5)); return ws.got.slice(0, n); };

const closed = (ws) => new Promise((resolve) => ws.once('close', (code, reason) => resolve({ code, reason: reason.toString() })));

const makeExec = (ran) => async (command, io) => {
  ran.push(command);
  const [word, ...rest] = command.trim().split(/\s+/);
  if (word === 'echo') { await io.write(`${rest.join(' ')}\n`); return 0; }
  await io.write(`unknown: ${command}\n`);
  return 127;
};

function nodeHost(h, ran = []) {
  const server = createWshServer({ auth: { authorizedKeys: h.pub }, exec: makeExec(ran), hostKey: true });
  closers.push(() => server.close());
  return { ran, serve: (ws) => server.accept(ws, { dataStreams: false }) };
}

describe('wsh pipe-relay: the built CLI joins the JS host and the built wsh operator', () => {
  it('runs a command through it (a Node host)', async () => {
    const h = makeHome();
    const relay = await startRustRelay();
    const host = nodeHost(h);
    const id = newRendezvousId();
    const ws = await open(pipeUrl(relay.url, id, 'host'));
    await host.serve(ws);
    const r = await wsh(['--via', pipeUrl(relay.url, id), 'alice@tab', 'echo', 'through', 'rust'], { home: h.home });
    assert.equal(r.code, 0, r.stderr + relay.log());
    assert.equal(r.stdout, 'through rust\n');
    assert.deepEqual(host.ran, ['echo through rust']);
  });

  it('runs a command --sealed to a page-shaped host that requires sealing, and the command never crosses the relay in clear', async () => {
    const h = makeHome();
    const relay = await startRustRelay();
    const ran = [];
    const host = createMemoryHost({ auth: { authorizedKeys: h.pub }, exec: makeExec(ran), hostKey: true, dataStreams: false, sealSession: 'require' });
    closers.push(() => host.close());
    const id = newRendezvousId();
    const ws = await open(pipeUrl(relay.url, id, 'host'));
    const realSend = ws.send.bind(ws);
    const sent = [];
    ws.send = (data, ...rest) => { sent.push(Buffer.from(data)); return realSend(data, ...rest); };
    await host.accept(ws);
    const needle = `needle${Date.now()}`;
    const r = await wsh(['--sealed', '--via', pipeUrl(relay.url, id), 'alice@tab', 'echo', needle], { home: h.home });
    assert.equal(r.code, 0, r.stderr + relay.log());
    assert.equal(r.stdout, `${needle}\n`);
    assert.deepEqual(ran, [`echo ${needle}`]);
    const crossed = Buffer.concat([...ws.got.map((m) => m.d), ...sent]);
    assert.equal(crossed.includes(needle), false, 'the command and its output are sealed on the wire');
  });

  it('tells a host that asked when its partner arrives (PAIRED_FRAME), ahead of the partner\'s bytes', async () => {
    const h = makeHome();
    const relay = await startRustRelay();
    const host = nodeHost(h);
    const id = newRendezvousId();
    const raw = await open(pipeUrl(relay.url, id, 'host', { notifyPaired: true }));
    const { socket, paired } = watchPairing(raw);
    await host.serve(socket);
    let pairedFirst = false;
    paired.then(() => { pairedFirst = host.ran.length === 0; });
    const r = await wsh(['--via', pipeUrl(relay.url, id), 'alice@tab', 'echo', 'hi'], { home: h.home });
    assert.equal(r.code, 0, r.stderr);
    await paired;
    assert.equal(pairedFirst, true);
    assert.equal(r.stdout, 'hi\n', 'the signal frame never reached the wsh host as wsh bytes');
  });
});

describe('wsh pipe-relay: who may dial', () => {
  it('refuses a web page whose origin was not named, and serves one that was', async () => {
    const relay = await startRustRelay(['--origin', 'https://App.Example/']);
    const id = newRendezvousId();
    await assert.rejects(open(pipeUrl(relay.url, id, 'host'), { Origin: 'https://evil.example' }), (e) => e.status === 403);
    const ws = await open(pipeUrl(relay.url, id, 'host'), { Origin: 'https://app.example' });
    assert.equal(ws.readyState, WsClient.OPEN);
    // a client that sends no Origin (a CLI) is let through
    const op = await open(pipeUrl(relay.url, newRendezvousId()));
    assert.equal(op.readyState, WsClient.OPEN);
  });

  it('refuses every web page when no --origin was given', async () => {
    const relay = await startRustRelay();
    await assert.rejects(open(pipeUrl(relay.url, newRendezvousId(), 'host'), { Origin: 'https://app.example' }), (e) => e.status === 403);
  });

  it('answers 404 outside /r/', async () => {
    const relay = await startRustRelay();
    await assert.rejects(open(`${relay.url}/elsewhere`), (e) => e.status === 404);
  });

  for (const addr of ['0.0.0.0:0', '192.0.2.1:7690']) {
    it(`refuses to listen on ${addr}`, async () => {
      const home = mkdtempSync(path.join(tmpdir(), 'wsh-pipe-relay-home-'));
      scratch.push(home);
      const r = await new Promise((resolve) => {
        const p = spawn(WSH_BIN, ['pipe-relay', '--listen', addr], { env: cleanEnv(home), stdio: ['ignore', 'ignore', 'pipe'] });
        let err = '';
        p.stderr.on('data', (d) => { err += d; });
        p.once('close', (code) => resolve({ code, err }));
      });
      assert.equal(r.code, 2);
      assert.match(r.err, /loopback/);
    });
  }
});

// The same refusals and limits, against both relays: a program that compares close texts works with either.
for (const [name, start] of [['wsh pipe-relay (Rust)', () => startRustRelay()], ['createPipeRelay (JS)', startJsRelay]]) {
  describe(`close reasons match PIPE_CLOSE_REASONS: ${name}`, () => {
    it('a malformed id or an unknown role is refused before the upgrade (HTTP 404)', async () => {
      const relay = await start();
      await assert.rejects(open(`${relay.url}/r/short`), (e) => e.status === 404);
      await assert.rejects(open(`${relay.url}/r/${newRendezvousId()}?role=admin`), (e) => e.status === 404);
    });

    it('a second half with the same role', async () => {
      const relay = await start();
      const id = newRendezvousId();
      await open(pipeUrl(relay.url, id, 'host'));
      const dup = await open(pipeUrl(relay.url, id, 'host'));
      assert.deepEqual(await closed(dup), { code: 1008, reason: R.idInUse });
    });

    it('a text frame on a paired pipe closes both halves', async () => {
      const relay = await start();
      const id = newRendezvousId();
      const a = await open(pipeUrl(relay.url, id, 'host'));
      const b = await open(pipeUrl(relay.url, id));
      a.send(Buffer.from([1, 2, 3]));
      assert.deepEqual(await received(b, 1), [{ d: Buffer.from([1, 2, 3]), isBinary: true }]);
      const ca = closed(a);
      const cb = closed(b);
      b.send('not wsh');
      assert.deepEqual(await ca, { code: 1003, reason: R.binaryOnly });
      assert.deepEqual(await cb, { code: 1003, reason: R.binaryOnly });
    });

    it('bytes sent before the partner arrives are passed on, in order', async () => {
      const relay = await start();
      const id = newRendezvousId();
      const a = await open(pipeUrl(relay.url, id));
      a.send(Buffer.from('one'));
      a.send(Buffer.from('two'));
      await new Promise((r) => setTimeout(r, 100));
      const b = await open(pipeUrl(relay.url, id, 'host'));
      assert.deepEqual((await received(b, 2)).map((m) => m.d.toString()), ['one', 'two']);
    });

    it('when one half leaves, the other is closed with "peer closed" and its code', async () => {
      const relay = await start();
      const id = newRendezvousId();
      const a = await open(pipeUrl(relay.url, id, 'host'));
      const b = await open(pipeUrl(relay.url, id));
      // a round trip first, so both are paired
      a.send(Buffer.from([0]));
      await received(b, 1);
      const cb = closed(b);
      a.close(4001, 'bye');
      assert.deepEqual(await cb, { code: 4001, reason: R.peerClosed });
    });
  });
}
