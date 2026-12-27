// test/rust/wsh-wisp-tunnels.test.mjs -- the WebSocket paths /wisp/<name> and /wisp-connect/<name> of the Rust `wsh-server` ask for no login, so
// they are served only with `[relay] wisp_tunnels = true`. (Who keeps a name is tested in crates/wsh-server/src/server.rs.)
// Every process runs with HOME in a scratch directory. Prerequisite: cargo build --release -p wsh-server (or WSH_SERVER_BIN).

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocket } from 'ws';

import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');

const cleanups = [];
before(() => assert.ok(existsSync(SERVER_BIN), `expected the built binary at ${SERVER_BIN} (cargo build --release -p wsh-server)`));
after(() => { for (const c of cleanups.splice(0).reverse()) c(); });

async function startServer(config, args = []) {
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-wisp-tunnels-'));
  cleanups.push(() => rmSync(home, { recursive: true, force: true }));
  writeFileSync(path.join(home, 'config.toml'), config);
  const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--config', path.join(home, 'config.toml'), ...args], {
    env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, USER: 'tester' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  cleanups.push(() => proc.kill());
  let logs = '';
  const port = await new Promise((resolve, reject) => {
    const onData = (d) => { logs += d; const p = listeningPort(logs); if (p) resolve(p); };
    proc.stdout.on('data', onData); proc.stderr.on('data', onData);
    proc.once('exit', (c) => reject(new Error(`wsh-server exited (${c}): ${logs}`)));
  });
  return { url: `wss://127.0.0.1:${port}`, logs: () => logs };
}

function open(url) {
  const ws = new WebSocket(url, { rejectUnauthorized: false }); // the dev certificate is self-signed
  ws.on('error', () => {});
  cleanups.push(() => ws.terminate());
  return ws;
}

describe('wsh-server: /wisp/<name> and /wisp-connect/<name>', () => {
  for (const [what, args] of [['by default', []], ['with --enable-relay alone', ['--enable-relay']]]) {
    it(`are answered with 404 ${what}, and the message and the log name the setting`, async () => {
      const server = await startServer('', args);
      for (const p of ['/wisp/a-guest', '/wisp-connect/a-guest?port=22']) {
        const [, res] = await once(open(server.url + p), 'unexpected-response');
        assert.equal(res.statusCode, 404);
        let body = '';
        for await (const chunk of res) body += chunk;
        assert.match(body, /\[relay\] wisp_tunnels/);
      }
      assert.match(server.logs(), /refused a WISP tunnel: \[relay\] wisp_tunnels is off/);
      await once(open(server.url), 'open'); // any other path is wsh, as before
    });
  }

  it('are served with [relay] wisp_tunnels = true: a connection reaches the guest of that name', async () => {
    const server = await startServer('[relay]\nwisp_tunnels = true\n');
    const guest = open(`${server.url}/wisp/a-guest`);
    await once(guest, 'ping'); // registered
    const asked = once(guest, 'message');
    const client = open(`${server.url}/wisp-connect/a-guest`);
    const [frame] = await asked;
    assert.equal(frame[0], 0x10); // REVERSE_OPEN <stream> <port>
    const answer = once(client, 'message');
    guest.send(Buffer.concat([Buffer.from([2]), frame.subarray(1, 5), Buffer.from('hello')]));
    assert.equal(String((await answer)[0]), 'hello');
  });
});
