// test/rust/wsh-output-waits.test.mjs -- a command on `wsh-server` whose output nobody takes waits, as over ssh, and goes on when it is
// read again: nothing is missing, and the end of its output comes before its exit.
//
// Prerequisite: `cargo build --release -p wsh-cli -p wsh-server` (or WSH_BIN and WSH_SERVER_BIN). HOME is a scratch directory.

import { describe, it, before, after } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listeningPort } from './helpers/listening.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const SERVER_BIN = process.env.WSH_SERVER_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh-server');
const MIB = 1024 * 1024;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

describe('a command on wsh-server whose output is read slowly', { timeout: 150_000 }, () => {
  let home; let server; let env; let base;

  before(async () => {
    assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN}`);
    assert.ok(existsSync(SERVER_BIN), `expected the built wsh-server at ${SERVER_BIN}`);
    home = mkdtempSync(path.join(tmpdir(), 'wsh-output-waits-'));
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

  it('waits, and then nothing is missing', async () => {
    // One byte of `written` for each 64 KiB that the command got rid of.
    const written = path.join(home, 'written');
    const COUNT = 1600; // 100 MiB
    const command = `i=0; while [ $i -lt ${COUNT} ]; do head -c 65536 /dev/zero; printf x >> ${written}; i=$((i+1)); done; printf end; exit 7`;
    const proc = spawn(WSH_BIN, [...base, command], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    proc.stderr.on('data', (d) => { stderr += d; });
    const ended = new Promise((r) => proc.once('exit', (code) => r(code)));
    const size = () => (existsSync(written) ? statSync(written).size : 0);

    // Nothing is read here until the command has stood still for 3 s.
    let last = -1; let since = Date.now();
    while (Date.now() - since < 3000) { const n = size(); if (n !== last) { last = n; since = Date.now(); } await sleep(100); }
    assert.ok(last > 0 && last * 65536 < 24 * MIB, `${last * 65536} bytes were written although nobody read them`);

    let bytes = 0; let tail = Buffer.alloc(0);
    for await (const d of proc.stdout) { bytes += d.length; tail = Buffer.concat([tail, d]).subarray(-3); }
    assert.equal(await ended, 7, stderr);
    assert.equal(bytes, COUNT * 65536 + 3);
    assert.equal(tail.toString(), 'end');
  });

  it('much input and much output at once: both go through', async () => {
    const { createHash, randomBytes } = await import('node:crypto');
    const block = randomBytes(MIB);
    const proc = spawn(WSH_BIN, [...base, 'cat'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stderr = '';
    proc.stderr.on('data', (d) => { stderr += d; });
    const ended = new Promise((r) => proc.once('exit', (code) => r(code)));
    const [sent, got] = [createHash('sha256'), createHash('sha256')];
    let bytes = 0; let done = false;
    const late = setTimeout(() => { if (!done) proc.kill('SIGKILL'); }, 40_000);
    proc.stdin.on('error', () => {});
    const input = (async () => {
      for (let i = 0; i < 20; i++) { sent.update(block); if (!proc.stdin.write(block)) await Promise.race([new Promise((r) => proc.stdin.once('drain', r)), ended]); }
      proc.stdin.end();
    })();
    for await (const d of proc.stdout) { bytes += d.length; got.update(d); }
    const code = await ended;
    done = true; clearTimeout(late);
    await input;
    assert.equal(bytes, 20 * MIB, `it stood still: ${stderr}`);
    assert.equal(code, 0, stderr);
    assert.equal(got.digest('hex'), sent.digest('hex'));
  });

  it('the end of the output is not cut off when the command has gone before it is read', async () => {
    const proc = spawn(WSH_BIN, [...base, 'head -c 30000000 /dev/zero; printf end; exit 5'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const ended = new Promise((r) => proc.once('exit', (code) => r(code)));
    let bytes = 0; let tail = Buffer.alloc(0);
    for await (const d of proc.stdout) {
      bytes += d.length; tail = Buffer.concat([tail, d]).subarray(-3);
      await sleep(d.length / 3000); // about 3 MB/s
    }
    assert.equal(await ended, 5);
    assert.equal(bytes, 30_000_003);
    assert.equal(tail.toString(), 'end');
  });

  it('what is still in the pipe when the command ends arrives, however late it is read', async () => {
    // Blocks of 4 KiB, each its own number, and one byte of `marks` after each. The command is ended while its output stands still, and
    // nobody reads for 6 s more. It can be ended between a block and its mark: then there is one block more than marks.
    const marks = path.join(home, 'marks');
    const command = `trap 'exit 9' TERM; (sleep 4; kill -TERM $$) & i=0; while :; do printf '%04096d' $i && printf x >> ${marks}; i=$((i+1)); done`;
    const proc = spawn(WSH_BIN, [...base, command], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    const ended = new Promise((r) => proc.once('exit', (code) => r(code)));
    await sleep(10_000);
    const parts = [];
    for await (const d of proc.stdout) parts.push(d);
    assert.equal(await ended, 9);
    const out = Buffer.concat(parts).toString('latin1');
    const blocks = out.length / 4096; const marked = statSync(marks).size;
    for (let i = 0; i < blocks; i++) assert.equal(out.slice(i * 4096, (i + 1) * 4096), String(i).padStart(4096, '0'), `block ${i} of ${blocks}`);
    assert.ok(marked > 0 && (blocks === marked || blocks === marked + 1), `${blocks} blocks arrived, ${marked} were marked`);
  });
});
