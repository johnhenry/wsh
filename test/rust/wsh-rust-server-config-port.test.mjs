// test/rust/wsh-rust-server-config-port.test.mjs -- `[server] port` in wsh-server's config file is the listen port unless
// `--port` is given (wsh #379).
//
// Prerequisite: cargo build -p wsh-server, then WSH_SERVER_BIN=<path> if it is not target/release/wsh-server.

import { describe, it } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

// The `listening on` line of helpers/listening.mjs is printed only for `--port 0`, so this reads the ready line of the log.
const readyPort = (logs) => /wsh-server ready .*?websocket_port=(\d+)/.exec(logs.join('').replace(/\u001b\[[0-9;]*m/g, ''))?.[1];

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');

async function freePort() {
  const s = net.createServer().listen(0, '127.0.0.1');
  await once(s, 'listening');
  const { port } = s.address();
  s.close();
  await once(s, 'close');
  return port;
}

/** The port a server started with `config` and `args` says it listens on. */
async function portOf(config, args = [], logs = []) {
  assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-port-rust-'));
  mkdirSync(path.join(home, '.wsh'));
  const configPath = path.join(home, '.wsh', 'config.toml');
  writeFileSync(configPath, config);
  const proc = spawn(SERVER_BIN, ['--generate-cert', '--config', configPath, ...args], {
    env: { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  proc.stdout.on('data', (d) => logs.push(d.toString()));
  proc.stderr.on('data', (d) => logs.push(d.toString()));
  try {
    const start = Date.now();
    while (!readyPort(logs)) {
      if (Date.now() - start > 15_000) throw new Error(`the server did not start: ${logs.join('')}`);
      await new Promise((r) => setTimeout(r, 20));
    }
    return Number(readyPort(logs));
  } finally {
    proc.kill();
    rmSync(home, { recursive: true, force: true });
  }
}

describe('wsh-server listen port', () => {
  it('uses [server] port from the config file when --port is not given', async () => {
    const port = await freePort();
    assert.equal(await portOf(`[server]\nport = ${port}\n`), port);
  });

  it('lets --port override the config file', async () => {
    const filePort = await freePort();
    const cliPort = await freePort();
    assert.equal(await portOf(`[server]\nport = ${filePort}\n`, ['--port', String(cliPort)]), cliPort);
  });
});

describe('wsh-server at its start', () => {
  it('warns of a gateway rule that can never match, and of no other (#358)', async () => {
    const logs = [];
    await portOf('[gateway]\nenabled = true\nallowed_destinations = ["*:443", "example.com:443"]\n', ['--port', String(await freePort())], logs);
    const warned = logs.join('').split('\n').filter((l) => l.includes('matches nothing'));
    assert.equal(warned.length, 1, logs.join(''));
    assert.match(warned[0], /\*:443/);
  });
});
