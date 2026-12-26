// test/rust/wsh-cli-exec-output-closed.test.mjs -- `wsh host command | head`: whoever read the output has gone, so `wsh` ends, as
// ssh does, and so does the command.
//
// Prerequisite: `cargo build --release -p wsh-cli -p wsh-server` (or WSH_BIN and WSH_SERVER_BIN). HOME is a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

describe('the Rust wsh when nobody reads its output any more', () => {
  let home; let server; let env; let base;

  before(async () => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN}`);
    assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-output-closed-'));
    env = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, USER: 'tester', TERM: 'xterm', SSL_CERT_FILE: path.join(home, '.wsh', 'cert.pem') };
    execFileSync(WSH_BIN, ['keygen', 'default'], { env, stdio: 'ignore' });
    mkdirSync(path.join(home, '.wsh'), { recursive: true });
    writeFileSync(path.join(home, '.wsh', 'authorized_keys'), readFileSync(path.join(home, '.wsh', 'keys', 'default.pub')), { mode: 0o600 });
    server = spawn(SERVER_BIN, ['--port', '0', '--generate-cert'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let log = '';
    const port = await new Promise((resolve, reject) => {
      const more = (d) => { log += d; const p = listeningPort(log); if (p) resolve(p); };
      server.stdout.on('data', more);
      server.stderr.on('data', more);
      server.once('exit', (code) => reject(new Error(`wsh-server exited (${code}): ${log}`)));
      setTimeout(() => reject(new Error(`wsh-server not ready: ${log}`)), 20_000).unref();
    });
    const user = execFileSync('id', ['-un'], { encoding: 'utf8' }).trim();
    base = ['--accept-new-host-key', '-t', 'ws', '-p', String(port), `${user}@localhost`];
  });

  after(async () => {
    if (server && server.exitCode === null) { const gone = new Promise((r) => server.once('exit', r)); server.kill(); await gone; }
    rmSync(home, { recursive: true, force: true });
  });

  /** Run `wsh ... command`, read its first output and close the pipe. */
  const readOnce = (command) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, [...base, command], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let first = ''; let stderr = ''; let closedAt = 0;
    proc.stdout.once('data', (d) => { first = d.toString(); closedAt = Date.now(); proc.stdout.destroy(); });
    proc.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => proc.kill('SIGKILL'), 15_000);
    proc.once('exit', (code, signal) => { clearTimeout(timer); resolve({ code, signal, first, stderr, ms: Date.now() - closedAt }); });
  });

  it('ends, says nothing, and the command ends too', async () => {
    const pidFile = path.join(home, 'pid');
    const r = await readOnce(`echo $$ > ${pidFile}; exec yes`);
    assert.match(r.first, /^y/);
    assert.equal(r.signal, null, `still running after ${r.ms} ms`);
    assert.notEqual(r.code, 0);
    assert.equal(r.stderr, '');
    const pid = Number(readFileSync(pidFile, 'utf8'));
    const running = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
    for (let i = 0; i < 100 && running(); i++) await sleep(50);
    assert.equal(running(), false, 'the command runs on');
  });

  it('ends although the command ignores the hangup', async () => {
    const r = await readOnce("trap '' HUP; i=0; while [ $i -lt 100 ]; do echo line; sleep 0.1; i=$((i+1)); done");
    assert.equal(r.signal, null, `still running after ${r.ms} ms`);
    assert.equal(r.code, 255);
    assert.equal(r.stderr, '');
  });

  it('returns the status of a command that had ended', async () => {
    const r = await readOnce('echo one; sleep 1; echo two; exit 3');
    assert.deepEqual([r.signal, r.code, r.stderr], [null, 3, '']);
  });

  it('output that could not be written is no success, though the command was one', { skip: !existsSync('/dev/full') && 'no /dev/full here' }, async () => {
    const run = (command) => new Promise((resolve) => {
      const full = openSync('/dev/full', 'w');
      const proc = spawn(WSH_BIN, [...base, command], { env, stdio: ['ignore', full, 'pipe'] });
      closeSync(full);
      let stderr = '';
      proc.stderr.on('data', (d) => { stderr += d; });
      const timer = setTimeout(() => proc.kill('SIGKILL'), 15_000);
      proc.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, stderr }); });
    });
    const ok = await run('echo hi');
    assert.deepEqual([ok.code, ok.signal], [255, null]);
    assert.match(ok.stderr, /failed (writing|flushing)/);
    assert.equal((await run('echo hi; exit 3')).code, 3);
  });
});
