// test/wisp-cli.test.mjs -- `wsh-wisp`, the command that starts the loopback Wisp relay (wsh #362): it does not start
// without a valid policy, listens on loopback only, prints exactly what it allows, and stops (cutting everything) on a signal.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openWisp } from './helpers/wisp-client.mjs';

const BIN = fileURLToPath(new URL('../bin/wsh-wisp.mjs', import.meta.url));
let dir;
before(() => { dir = mkdtempSync(path.join(tmpdir(), 'wsh-wisp-cli-')); });
after(() => rmSync(dir, { recursive: true, force: true }));

function run(args) {
  const child = spawn(process.execPath, [BIN, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  const out = { stdout: '', stderr: '' };
  child.stdout.on('data', (d) => { out.stdout += d; });
  child.stderr.on('data', (d) => { out.stderr += d; });
  const exited = new Promise((r) => child.on('exit', (code, signal) => r({ code, signal, ...out })));
  return { child, out, exited };
}

async function waitFor(fn, ms = 10_000) {
  const deadline = Date.now() + ms;
  while (!fn()) {
    if (Date.now() > deadline) throw new Error('timed out');
    await new Promise((r) => setTimeout(r, 20));
  }
}

describe('wsh-wisp (wsh #362)', () => {
  it('off by default: with no --policy it refuses everything and does not start (exit 2)', async () => {
    const r = await run([]).exited;
    assert.equal(r.code, 2);
    assert.match(r.stderr, /refusing everything, so not starting: no policy file was given/);
    assert.equal(r.stdout, '', 'it never said it was listening');
  });

  it('a missing or invalid policy file: refuses everything, does not start', async () => {
    const missing = await run(['--policy', path.join(dir, 'nope.json')]).exited;
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /no such file/);
    const file = path.join(dir, 'invalid.json');
    writeFileSync(file, JSON.stringify({ version: 1, allowedOrigins: ['https://app.example'], ports: [443], extra: 1 }));
    const invalid = await run(['--policy', file]).exited;
    assert.equal(invalid.code, 2);
    assert.match(invalid.stderr, /\$\.extra: unknown field/);
    writeFileSync(file, JSON.stringify({ allowedOrigins: ['https://app.example'] }));
    const noVersion = await run(['--policy', file]).exited;
    assert.equal(noVersion.code, 2, 'the format requires version (#364)');
    assert.match(noVersion.stderr, /version: is required/);
  });

  it('refuses a non-loopback --host before binding', async () => {
    const file = path.join(dir, 'ok.json');
    writeFileSync(file, JSON.stringify({ version: 1, allowedOrigins: ['https://app.example'] }));
    for (const host of ['0.0.0.0', '192.168.1.2', '::']) {
      const r = await run(['--policy', file, '--host', host]).exited;
      assert.equal(r.code, 2, host);
      assert.match(r.stderr, /loopback/);
    }
  });

  it('prints exactly what it allows, serves the allowed origin, and the kill switch (SIGTERM) cuts everything and exits 0', async () => {
    const file = path.join(dir, 'policy.json');
    writeFileSync(file, JSON.stringify({ version: 1, allowedOrigins: ['https://app.example'], ports: [443, 25], caps: { perHost: 3 } }));
    const { child, out, exited } = run(['--policy', file]);
    await waitFor(() => /listening on ws:\/\/127\.0\.0\.1:\d+\/wisp\//.test(out.stdout));
    const text = out.stdout;
    assert.match(text, /an OPEN Wisp relay for the origins https:\/\/app\.example/);
    assert.match(text, new RegExp(`policy file: ${file.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
    assert.match(text, /origins: https:\/\/app\.example/);
    assert.match(text, /addresses: public only/);
    assert.match(text, /ports: 443; mail ports 25, 465, 587 always refused \(listed but refused: 25\)/);
    assert.match(text, /udp: off \(TCP only\)/);
    assert.match(text, /caps: 32 streams per client, 128 streams in total, 32 streams per connection, \d+ bytes per connection, 3 streams per destination host, idle cut after 300 s/);
    assert.match(text, /stop: Ctrl-C or SIGTERM/);
    const url = /listening on (ws:\S+)/.exec(text)[1];
    await assert.rejects(openWisp(url, { origin: 'https://other.example' }), (e) => e.status === 403);
    const c = await openWisp(url, { origin: 'https://app.example' });
    c.connect(1, '127.0.0.1', 443);
    const close = await c.closeOf(1);
    assert.equal(close.reason, 0x48);
    await waitFor(() => /refused \(address\) from https:\/\/app\.example tcp 127\.0\.0\.1:443/.test(out.stderr));
    c.connect(21, 'a\u001b[31m\u009b\n.test', 443);
    await waitFor(() => out.stderr.includes('tcp a\\u{1b}[31m\\u{9b}\\u{a}.test:443\n'));
    c.connect(22, 'a'.repeat(1_000_000), 443);
    await waitFor(() => /tcp a{253}\.\.\. \(1000000 bytes\):443\n/.test(out.stderr));
    child.kill('SIGTERM');
    const r = await exited;
    await c.closed();
    assert.equal(r.code, 0);
    assert.match(r.stderr, /stopped \(SIGTERM\); every connection was cut/);
    const counters = JSON.parse(/counters (\{.*\})/.exec(r.stderr)[1]);
    assert.equal(counters.killed, true);
    assert.equal(counters.refused.origin, 1);
    assert.equal(counters.refused.address, 1);
    assert.equal(counters.cut.killed, 1);
    await assert.rejects(openWisp(url, { origin: 'https://app.example' }), (e) => e.code === 'ECONNREFUSED');
  });
});
