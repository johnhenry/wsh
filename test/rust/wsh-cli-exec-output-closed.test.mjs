// test/rust/wsh-cli-exec-output-closed.test.mjs -- `wsh host command | head`: whoever read the output has gone, so `wsh` ends, as
// ssh does, and so does the command.
//
// Prerequisite: `cargo build --release -p wsh-cli -p wsh-server` (or WSH_BIN and WSH_SERVER_BIN). HOME is a scratch directory.

import { describe, it, before, after, beforeEach, afterEach } from 'node:test';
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
  });

  // The server limits the logins of one address per minute, so each test gets its own.
  beforeEach(async () => {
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

  afterEach(async () => {
    if (server && server.exitCode === null) { const gone = new Promise((r) => server.once('exit', r)); server.kill(); await gone; }
  });

  after(() => rmSync(home, { recursive: true, force: true }));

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

  // `wsh` hangs up when it cannot write "two". That must not reach the shell before its own end, here and below.
  it('returns the status of a command that had ended', async () => {
    const r = await readOnce("trap '' HUP; echo one; sleep 1; echo two; exit 3");
    assert.deepEqual([r.signal, r.code, r.stderr], [null, 3, '']);
  });

  /** Run `command` with these for stdout and stderr (`'pipe'` or a file descriptor); `leave`: stop reading stderr after its first bytes. */
  const runWith = (command, stdout, stderr, leave = false) => new Promise((resolve) => {
    const proc = spawn(WSH_BIN, [...base, command], { env, stdio: ['ignore', stdout, stderr] });
    const got = { out: '', err: '' };
    proc.stdout?.on('data', (d) => { got.out += d; });
    proc.stderr?.on('data', (d) => { got.err += d; if (leave) proc.stderr.destroy(); });
    const timer = setTimeout(() => proc.kill('SIGKILL'), 20_000);
    proc.once('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, ...got }); });
  });

  // `wsh host command 2>&1 >file | head -1`: whoever read stderr has gone, and stdout is wanted.
  for (const [name, trap] of [['', ''], [' (a command that catches HUP)', "trap 'exit 0' HUP; "]]) {
    it(`goes on with stdout when only the reader of stderr has gone${name}`, async () => {
      const file = path.join(home, 'out');
      const fd = openSync(file, 'w');
      const r = await runWith(`${trap}i=0; while [ $i -lt 30 ]; do echo "out $i"; echo "err $i" >&2; sleep 0.05; i=$((i+1)); done; exit 4`, fd, 'pipe', true);
      closeSync(fd);
      assert.deepEqual([r.code, r.signal], [4, null]);
      assert.equal(readFileSync(file, 'utf8'), Array.from({ length: 30 }, (_, i) => `out ${i}\n`).join(''));
    });
  }

  it('a status of 0 stays 0 when only the reader of stderr has gone', async () => {
    const r = await runWith('echo err >&2; sleep 0.5; echo err >&2; echo out', 'pipe', 'pipe', true);
    assert.deepEqual([r.code, r.signal, r.out], [0, null, 'out\n']);
  });

  it('output that could not be written is no success, though the command was one', { skip: !existsSync('/dev/full') && 'no /dev/full here' }, async () => {
    const full = openSync('/dev/full', 'w');
    try {
      const ok = await runWith("trap '' HUP; echo hi", full, 'pipe');
      assert.deepEqual([ok.code, ok.signal], [255, null]);
      assert.match(ok.err, /failed (writing|flushing)/);
      assert.equal((await runWith("trap '' HUP; echo hi; exit 3", full, 'pipe')).code, 3);
      // Only stderr: stdout is complete.
      const lost = await runWith('echo e >&2; sleep 0.3; echo out', 'pipe', full);
      assert.deepEqual([lost.code, lost.signal, lost.out], [255, null, 'out\n']);
      const failed = await runWith('echo e >&2; sleep 0.3; echo out; exit 3', 'pipe', full);
      assert.deepEqual([failed.code, failed.signal, failed.out], [3, null, 'out\n']);
    } finally {
      closeSync(full);
    }
  });
});
