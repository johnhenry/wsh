// test/http-fetch-cli.test.mjs -- `wsh-http-fetch` (#356), the command that answers a host's `http-fetch`: what it refuses to start with, a request through it, and how it ends.
import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWshServer } from '@johnhenry/wsh/server';
import { createHttpFetch } from '@johnhenry/wsh/http-fetch';
import { loadIdentity } from '@johnhenry/wsh/mcp-stdio';
import { exportPublicKeySSH, importPublicKeyRaw } from '@johnhenry/wsh';

const BIN = fileURLToPath(new URL('../bin/wsh-http-fetch.mjs', import.meta.url));
let dir; let key; let authorizedKeys;
before(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'wsh-http-fetch-'));
  key = path.join(dir, 'key.pem');
  writeFileSync(key, generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  authorizedKeys = await exportPublicKeySSH(await importPublicKeyRaw((await loadIdentity(key)).publicKey));
});
after(() => rmSync(dir, { recursive: true, force: true }));
const closers = [];
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c(); });

function run(args) {
  const child = spawn(process.execPath, [BIN, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  const out = { stdout: '', stderr: '' };
  child.stdout.on('data', (d) => { out.stdout += d; });
  child.stderr.on('data', (d) => { out.stderr += d; });
  const exited = new Promise((r) => { child.on('close', (code, signal) => r({ code, signal, ...out })); });
  closers.push(async () => { child.kill('SIGKILL'); await exited; });
  return { child, out, exited };
}
async function until(cond, what) {
  for (let i = 0; i < 1000; i++) { if (cond()) return; await new Promise((r) => setTimeout(r, 10)); }
  throw new Error(`timed out waiting for ${what()}`);
}
async function host(options) {
  const h = createWshServer({ auth: { authorizedKeys: `${authorizedKeys} me@test\n` }, hostKey: true, ...options });
  const { port } = await h.listen();
  const url = `ws://127.0.0.1:${port}`;
  let open = true;
  const close = async () => { if (open) { open = false; await h.close(); } };
  closers.push(close);
  return { url, close };
}

describe('wsh-http-fetch', () => {
  it('does not start without a rule, with one that is none, or without one host (exit 2)', async () => {
    for (const [args, why] of [
      [['ws://127.0.0.1:1'], /at least one --allow RULE is required/],
      [['--allow', '*:443', 'ws://127.0.0.1:1'], /allow: "\*:443" names no host/],
      [['--allow', 'a.example:0-1', 'ws://127.0.0.1:1'], /not a port or a range/],
      [['--allow', 'a.example', '--method', 'TRACE', 'ws://127.0.0.1:1'], /methods is a list of/],
      [['--allow', 'a.example'], /exactly one host URL/],
      [['--allow', 'a.example', 'host.example'], /expected a ws:/],
      [['--allow', 'a.example', '-i', path.join(dir, 'none'), 'ws://127.0.0.1:1'], /no such file/],
      [['--allow', 'a.example', '-i', key, 'ws://127.0.0.1:1'], /./],
    ]) {
      const r = await run(args).exited;
      assert.equal(r.code, 2, `${args}: ${r.stderr}`);
      assert.match(r.stderr, why);
      assert.equal(r.stdout, '');
    }
  });

  it('a host that does not ask for requests: exit 2, and it says so', async () => {
    const { url } = await host({});
    const r = await run(['--allow', 'a.example', '-i', key, `me@${url}`]).exited;
    assert.equal(r.code, 2);
    assert.match(r.stderr, /offers no "http-fetch" channel/);
  });

  it('answers the host under its rules, prints a line for each request, and ends with the host (exit 1)', async () => {
    const asked = [];
    const site = http.createServer((q, r) => { asked.push([q.method, q.headers.authorization]); r.end('from here'); });
    await new Promise((r) => { site.listen(0, '127.0.0.1', r); });
    closers.push(() => new Promise((r) => { site.close(r); site.closeAllConnections(); }));
    const at = `127.0.0.1:${site.address().port}`;
    const web = createHttpFetch();
    const h = await host({ rpc: { 'http-fetch': web.handler } });
    const cmd = run(['--allow', at, '--method', 'post', '--allow-credentials', '-i', key, `me@${h.url}`]);
    await until(() => web.operators.length === 1 && /ready: /.test(cmd.out.stderr), () => `the operator: ${cmd.out.stderr}`);
    const res = await web.fetch(`http://${at}/secret-path?q=1`, { method: 'POST', body: 'x', headers: { authorization: 'Bearer hidden' } });
    assert.equal(await res.text(), 'from here');
    assert.deepEqual(asked, [['POST', 'Bearer hidden']]);
    await assert.rejects(web.fetch(`http://${at}/`), { code: 'method-not-allowed' }, 'only the methods that were named');
    await assert.rejects(web.fetch('http://other.example/', { method: 'POST' }), { code: 'no-grant' });
    await until(() => /other\.example/.test(cmd.out.stderr), () => `the lines: ${cmd.out.stderr}`);
    assert.match(cmd.out.stderr, new RegExp(`POST ${at}: 200, 9 bytes`));
    assert.match(cmd.out.stderr, /POST other\.example:80: refused \(no-grant\)/);
    assert.doesNotMatch(cmd.out.stderr, /secret-path|hidden/);
    await h.close();
    const r = await cmd.exited;
    assert.equal(r.code, 1, r.stderr);
    assert.match(r.stderr, /the (connection to the host was lost|host closed the channel)/);
  });

  it('without --allow-credentials such a request is refused; a signal ends it (exit 0)', { skip: process.platform === 'win32' && 'no signals' }, async () => {
    const web = createHttpFetch();
    const h = await host({ rpc: { 'http-fetch': web.handler } });
    const cmd = run(['--quiet', '--allow', 'a.example', '-i', key, `me@${h.url}`]);
    await until(() => web.operators.length === 1 && /ready: /.test(cmd.out.stderr), () => `the operator: ${cmd.out.stderr}`);
    await assert.rejects(web.fetch('http://a.example/', { headers: { authorization: 'Bearer x' } }), { code: 'credentials-not-allowed' });
    cmd.child.kill('SIGTERM');
    const r = await cmd.exited;
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stderr, /stopped \(SIGTERM\)/);
    assert.doesNotMatch(r.stderr, /credentials-not-allowed/, '--quiet');
  });
});
