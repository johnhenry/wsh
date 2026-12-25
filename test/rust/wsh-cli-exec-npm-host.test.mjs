// test/rust/wsh-cli-exec-npm-host.test.mjs -- #405: the built Rust `wsh` running one command on a LISTENING npm host over ws://, which offers
// data streams (the default). The output arrives, and so does the exit code, which the host sends after the output's end.
//
// Prerequisite: `cargo build --release -p wsh-cli` (or WSH_BIN).
import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWshServer } from '@johnhenry/wsh/server';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');

describe('the Rust wsh runs a command on a listening npm host (#405)', () => {
  let home; let env; let server; let port;
  const logs = [];
  before(async () => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh binary at ${WSH_BIN} (cargo build --release -p wsh-cli, or set WSH_BIN)`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-cli-npm-host-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'tester', TERM: 'xterm' };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    server = createWshServer({
      auth: { authorizedKeys: readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim() },
      hostKey: true,
      onLog: (l) => logs.push(l),
      exec: async (command, io) => {
        if (command === 'silent') return 3;
        if (command === 'big') { for (let i = 0; i < 40; i++) await io.write('x'.repeat(50_000)); return 0; }
        await io.write(`ran ${command}\n`);
        return command === 'fails' ? 7 : 0;
      },
    });
    ({ port } = await server.listen());
  });
  after(async () => { await server?.close(); if (home) rmSync(home, { recursive: true, force: true }); });

  const wsh = (command) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, ['--accept-new-host-key', '-t', 'ws', '-p', String(port), `u@ws://127.0.0.1:${port}`, command], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const out = []; const err = [];
    proc.stdout.on('data', (d) => out.push(d));
    proc.stderr.on('data', (d) => err.push(d));
    const timer = setTimeout(() => proc.kill('SIGKILL'), 20_000);
    proc.once('close', (code) => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out).toString(), stderr: Buffer.concat(err).toString() }); });
  });

  it('prints the output and returns the exit code, every time', async () => {
    for (let i = 0; i < 10; i++) {
      const ok = await wsh('hello');
      assert.deepEqual([ok.stdout, ok.code], ['ran hello\n', 0], ok.stderr);
      const bad = await wsh('fails');
      assert.deepEqual([bad.stdout, bad.code], ['ran fails\n', 7], bad.stderr);
    }
    assert.deepEqual(logs.filter((l) => /never appeared/.test(l)), []);
  });

  it('a command without output returns its exit code; a long output arrives whole', async () => {
    const silent = await wsh('silent');
    assert.deepEqual([silent.stdout, silent.code], ['', 3], silent.stderr);
    const big = await wsh('big');
    assert.deepEqual([big.stdout.length, big.code], [2_000_000, 0], big.stderr);
  });
});
