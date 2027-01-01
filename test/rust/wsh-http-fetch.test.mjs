// test/rust/wsh-http-fetch.test.mjs -- `wsh http-fetch` (#356), the operator of `http-fetch` in the Rust `wsh`, asked by the real asking side (`createHttpFetch`) on a Node host
// and on a sealed page host behind a pipe relay. What it refuses, its budgets and TLS are tested in crates/wsh-client/src/http_fetch; here it is the command.
//
// Needs the built CLI: WSH_BIN, or target/release/wsh (cargo build --release -p wsh-cli). HOME and friends point at a scratch directory.
import { describe, it, before, after, afterEach } from 'node:test';
import './helpers/guard.mjs';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWshServer } from '@johnhenry/wsh/server';
import { createHttpFetch } from '@johnhenry/wsh/http-fetch';
import { createPageHost } from '@johnhenry/wsh/page';
import { createPipeRelay } from '@johnhenry/wsh/pipe-relay';
import { createFakeWindow } from '../helpers/fake-window.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
let home; let pub;
const env = () => ({ PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'alice' });
before(() => {
  assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN} (cargo build -p wsh-cli, or set WSH_BIN)`);
  home = realpathSync(mkdtempSync(path.join(tmpdir(), 'wsh-http-fetch-rs-')));
  execFileSync(WSH_BIN, ['keygen', 'default'], { env: env(), stdio: 'ignore' });
  pub = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
});
after(() => rmSync(home, { recursive: true, force: true }));
const closers = [];
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c(); });

/** `wsh [global...] http-fetch ...args` */
function run(args, { global = [], more = {} } = {}) {
  const child = spawn(WSH_BIN, ['--accept-new-host-key', ...global, 'http-fetch', ...args], { env: { ...env(), ...more }, stdio: ['ignore', 'pipe', 'pipe'] });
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
  const h = createWshServer({ auth: { authorizedKeys: `${pub}\n` }, hostKey: true, ...options });
  const { port } = await h.listen();
  let open = true;
  const close = async () => { if (open) { open = false; await h.close(); } };
  closers.push(close);
  return { target: `alice@ws://127.0.0.1:${port}`, close };
}
async function site(handler) {
  const asked = [];
  const s = http.createServer((q, r) => { asked.push([q.method, q.url, q.headers.authorization]); handler(q, r); });
  await new Promise((r) => { s.listen(0, '127.0.0.1', r); });
  closers.push(() => new Promise((r) => { s.close(r); s.closeAllConnections(); }));
  return { at: `127.0.0.1:${s.address().port}`, asked };
}
const ready = (web, cmd) => until(() => web.operators.length === 1 && /ready: /.test(cmd.out.stderr), () => `the operator: ${cmd.out.stderr}`);

describe('the Rust `wsh http-fetch`', () => {
  it('does not start without a rule, or with an option that is none (exit 2)', async () => {
    const to = 'alice@ws://127.0.0.1:1';
    for (const [args, why] of [
      [[to], /--allow/],
      [['--allow', '*:443', to], /"\*:443": .*matches nothing/],
      [['--allow', 'a.example:0-1', to], /not a port or a range/],
      [['--allow', 'a.example', '--method', 'TRACE', to], /"TRACE" is not one of/],
      [['--allow', 'a.example', '--host-key', 'x', to], /--host-key/],
      [['--allow', 'a.example', to], /cannot connect/],
    ]) {
      const r = await run(args).exited;
      assert.equal(r.code, 2, `${args}: ${r.stderr}`);
      assert.match(r.stderr, why);
      assert.equal(r.stdout, '');
    }
  });

  it('a host that does not ask for requests: exit 2, and it says so', async () => {
    const { target } = await host({});
    const r = await run(['--allow', 'a.example', target]).exited;
    assert.equal(r.code, 2);
    assert.match(r.stderr, /offers no "http-fetch" channel/);
  });

  it('answers the host under its rules, uses no proxy, prints a line for each request, and ends with the host (exit 1)', async () => {
    const s = await site((_q, r) => { r.writeHead(200, 'Fine', { etag: '"1"', 'set-cookie': 'a=b' }); r.end('from here'); });
    const proxy = await site((_q, r) => r.end('from the proxy'));
    const web = createHttpFetch();
    const h = await host({ rpc: { 'http-fetch': web.handler } });
    const proxies = Object.fromEntries(['http_proxy', 'HTTP_PROXY', 'all_proxy', 'ALL_PROXY'].map((k) => [k, `http://${proxy.at}`]));
    const cmd = run(['--allow', s.at, '--allow', 'localhost', '--allow', '*.invalid', '--method', 'post', '--allow-credentials', h.target], { more: proxies });
    await ready(web, cmd);
    const res = await web.fetch(`http://${s.at}/secret-path?q=1`, { method: 'POST', body: 'x', headers: { authorization: 'Bearer hidden' } });
    assert.deepEqual([res.status, res.statusText, res.headers.get('etag'), await res.text()], [200, 'Fine', '"1"', 'from here']);
    assert.deepEqual(s.asked, [['POST', '/secret-path?q=1', 'Bearer hidden']]);
    const post = (url) => web.fetch(url, { method: 'POST' });
    await assert.rejects(web.fetch(`http://${s.at}/`), { code: 'method-not-allowed' }, 'only the methods that were named');
    await assert.rejects(post('http://other.example/'), { code: 'no-grant' });
    // the resolver of the system
    await assert.rejects(post(`http://localhost:${s.at.split(':')[1]}/`), { code: 'destination-refused', addressClass: 'loopback' });
    await assert.rejects(post('http://nothing.invalid/'), { code: /name-not-found|lookup-failed/ });
    await until(() => /nothing\.invalid/.test(cmd.out.stderr), () => `the lines: ${cmd.out.stderr}`);
    assert.match(cmd.out.stderr, new RegExp(`POST ${s.at}: 200, 9 bytes`));
    assert.match(cmd.out.stderr, /POST other\.example:80: refused \(no-grant\)/);
    assert.doesNotMatch(cmd.out.stderr, /secret-path|hidden/);
    assert.equal(s.asked.length, 1);
    assert.deepEqual(proxy.asked, []);
    await h.close();
    const r = await cmd.exited;
    assert.equal(r.code, 1, r.stderr);
    assert.match(r.stderr, /the host closed the channel|connection .* was lost/);
  });

  it('without --allow-credentials such a request is refused; a signal ends it and its requests (exit 0)', { skip: process.platform === 'win32' && 'no signals' }, async () => {
    let gone = false;
    const s = await site((_q, r) => { r.on('close', () => { gone = true; }); });
    const web = createHttpFetch();
    const h = await host({ rpc: { 'http-fetch': web.handler } });
    const cmd = run(['--quiet', '--allow', s.at, h.target]);
    await ready(web, cmd);
    await assert.rejects(web.fetch(`http://${s.at}/`, { headers: { authorization: 'Bearer x' } }), { code: 'credentials-not-allowed' });
    const waits = assert.rejects(web.fetch(`http://${s.at}/`), { code: 'operator-left' });
    await until(() => s.asked.length === 1, () => 'the request');
    cmd.child.kill('SIGTERM');
    const r = await cmd.exited;
    assert.equal(r.code, 0, r.stderr);
    assert.doesNotMatch(r.stderr, /credentials-not-allowed/, '--quiet');
    await waits;
    await until(() => gone, () => 'the connection to close');
  });

  it('a page asks through a pipe relay on its sealed session', async () => {
    const big = Buffer.alloc(3_000_000, 'okapi ');
    const s = await site((_q, r) => r.end(big));
    const relay = createPipeRelay();
    const { port } = await relay.listen();
    closers.push(() => relay.close());
    const web = createHttpFetch();
    const page = await createPageHost({ window: createFakeWindow(), relay: `ws://127.0.0.1:${port}`, name: 'tab', authorizedKeys: [pub], httpFetch: web });
    closers.push(() => page.close());
    const cmd = run(['--allow', s.at, 'alice@tab.example'], { global: ['--sealed', '--via', page.operatorUrl] });
    await ready(web, cmd);
    const two = await Promise.all([1, 2].map(async () => Buffer.from(await (await web.fetch(`http://${s.at}/`)).arrayBuffer())));
    for (const body of two) assert.ok(big.equals(body));
  });
});
