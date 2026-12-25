// test/rust/wsh-mcp-page-host.test.mjs -- the Rust `wsh --sealed --via <pipe relay> mcp` reaches a REAL page host (`createPageHost` of
// `@johnhenry/wsh/page`, over a fake window): it lists only the allowed tools and calls one, and a recording relay sees no tool name.
// Needs the built CLI: WSH_BIN, or target/release/wsh (cargo build --release -p wsh-cli). HOME and friends point at a scratch directory.
import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { createPageHost, captureWebMcp } from '@johnhenry/wsh/page';
import { createFakeWindow } from '../helpers/fake-window.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WSH_BIN = process.env.WSH_BIN || path.join(REPO_ROOT, 'target', 'release', 'wsh');
const MARKER = 'PLANTED-MARKER-OKAPI-5521';
const scratch = [];
const closers = [];
before(() => { assert.ok(existsSync(WSH_BIN), `expected the built wsh at ${WSH_BIN} (cargo build -p wsh-cli, or set WSH_BIN)`); });
after(() => { for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true }); });
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c().catch(() => {}); });

const cleanEnv = (home) => ({ PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config'), USER: 'alice', TERM: 'xterm' });

/** A pipe relay that pairs the two halves of an id and copies bytes, recording them. */
async function copyingRelay() {
  const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise((r) => wss.once('listening', r));
  const waiting = new Map();
  const seen = [];
  wss.on('connection', (ws, req) => {
    const u = new URL(req.url, 'ws://x');
    const id = u.pathname.split('/').pop();
    const other = waiting.get(id);
    if (!other) {
      // Whoever comes first may speak at once: kept until the other side is here.
      const early = [];
      const hold = (data, isBinary) => early.push([data, isBinary]);
      ws.on('message', hold);
      waiting.set(id, { ws, early, hold });
      return;
    }
    waiting.delete(id);
    other.ws.off('message', other.hold);
    for (const [from, to] of [[ws, other.ws], [other.ws, ws]]) {
      from.on('message', (data, isBinary) => { seen.push(Buffer.from(data)); if (to.readyState === 1) to.send(data, { binary: isBinary }); });
      from.on('close', () => { if (to.readyState === 1) to.close(); });
    }
    for (const [data, isBinary] of other.early) other.ws.emit('message', data, isBinary);
  });
  closers.push(async () => { for (const c of wss.clients) c.terminate(); wss.close(); });
  return { url: `ws://127.0.0.1:${wss.address().port}`, text: () => Buffer.concat(seen).toString('latin1') };
}

describe('the Rust `wsh mcp --sealed --via` against a page host', () => {
  it('lists only the allowed tools, calls one, and the relay sees no tool name or payload', async () => {
    const home = realpathSync(mkdtempSync(path.join(tmpdir(), 'wsh-page-rust-')));
    scratch.push(home);
    execFileSync(WSH_BIN, ['keygen', 'default'], { env: cleanEnv(home), stdio: 'ignore' });
    const pub = readFileSync(path.join(home, '.wsh', 'keys', 'default.pub'), 'utf8').trim();
    const relay = await copyingRelay();
    const win = createFakeWindow();
    captureWebMcp(win);
    await win.document.modelContext.registerTool({ name: 'search_okapi', description: 'Search', annotations: { readOnlyHint: true }, inputSchema: { type: 'object', properties: { q: { type: 'string' } } }, execute: ({ q }) => ({ hits: [`found ${q}`] }) });
    await win.document.modelContext.registerTool({ name: 'hidden_okapi', description: 'Not allowed', annotations: { readOnlyHint: true }, execute: () => ({}) });
    const host = await createPageHost({ window: win, relay: relay.url, name: 'shop-tab', authorizedKeys: [pub], mcp: { allow: ['search_okapi'] } });
    closers.push(() => host.close());
    const transport = new StdioClientTransport({
      command: WSH_BIN, args: ['--accept-new-host-key', '--via', host.operatorUrl, '--sealed', 'mcp', 'alice@tab.example'], env: cleanEnv(home), stderr: 'pipe',
    });
    const client = new Client({ name: 'an-mcp-client', version: '1' }, { capabilities: {} });
    closers.push(() => client.close());
    await client.connect(transport);
    assert.equal(client.getServerVersion().name, 'shop-tab');
    assert.deepEqual((await client.listTools()).tools.map((t) => t.name), ['search_okapi']);
    assert.deepEqual((await client.callTool({ name: 'search_okapi', arguments: { q: MARKER } })).structuredContent, { hits: [`found ${MARKER}`] });
    const seen = relay.text();
    assert.ok(seen.length > 500);
    for (const word of [MARKER, 'search_okapi', 'tools/call', 'shop-tab']) assert.ok(!seen.includes(word), `"${word}" crossed the relay in the clear`);
  });

  it('the MCP face for named object paths (#219): the Rust bridge lists exactly the tools the host wrote, a call asks the person, and a key limited to get sees only the read', async () => {
    const home = realpathSync(mkdtempSync(path.join(tmpdir(), 'wsh-page-rust-objtools-')));
    scratch.push(home);
    for (const name of ['default', 'getter']) execFileSync(WSH_BIN, ['keygen', name], { env: cleanEnv(home), stdio: 'ignore' });
    const pub = (name) => readFileSync(path.join(home, '.wsh', 'keys', `${name}.pub`), 'utf8').trim();
    const relay = await copyingRelay();
    const win = createFakeWindow();
    win.document.title = `Shop ${MARKER}`;
    const calls = [];
    win.app = { cart: { items: [], add(item) { calls.push(item); this.items.push(item); return { count: this.items.length }; } }, secret: 'not listed' };
    const asked = [];
    const host = await createPageHost({
      window: win, relay: relay.url, name: 'shop-tab',
      authorizedKeys: [pub('default'), `capabilities="mcp:page_title,objects:window:get" ${pub('getter')}`],
      mcp: { prompt: async (call) => { asked.push(call.name); return true; } },
      expose: { window: {
        allow: { get: ['document.title', 'app.cart.**'], call: ['app.cart.add'] },
        mcp: { tools: [
          { name: 'cart_add', description: 'Add a product to the cart', call: 'app.cart.add', inputSchema: { type: 'object', properties: { sku: { type: 'string' } }, required: ['sku'], additionalProperties: false } },
          { name: 'page_title', description: 'The page title', get: 'document.title', readOnly: true },
        ] },
      } },
    });
    closers.push(() => host.close());
    const connect = async (identity) => {
      const transport = new StdioClientTransport({
        command: WSH_BIN, args: ['--accept-new-host-key', '--via', host.operatorUrl, '--sealed', ...(identity ? ['-i', identity] : []), 'mcp', 'alice@tab.example'], env: cleanEnv(home), stderr: 'pipe',
      });
      const client = new Client({ name: 'an-mcp-client', version: '1' }, { capabilities: {} });
      closers.push(() => client.close());
      await client.connect(transport);
      return client;
    };
    const a = await connect();
    assert.deepEqual((await a.listTools()).tools.map((t) => t.name).sort(), ['cart_add', 'page_title']);
    assert.equal((await a.callTool({ name: 'page_title', arguments: {} })).content[0].text, `Shop ${MARKER}`);
    assert.deepEqual(asked, [], 'a read marked read-only does not ask');
    assert.deepEqual((await a.callTool({ name: 'cart_add', arguments: { sku: 'Q' } })).structuredContent, { count: 1 });
    assert.deepEqual(asked, ['cart_add'], 'a call that is not read-only asks the person at the page');
    assert.deepEqual(calls, [{ sku: 'Q' }]);
    // arguments are checked before the person is asked, and a path no tool names is not a tool
    await assert.rejects(a.callTool({ name: 'cart_add', arguments: { sku: 'Q', extra: 1 } }), /invalid arguments/);
    assert.equal(asked.length, 1);
    await assert.rejects(a.callTool({ name: 'secret', arguments: {} }), /unknown tool/);
    await a.close();
    // a key with mcp:page_title and objects:window:get: the read and nothing else
    const b = await connect('getter');
    assert.deepEqual((await b.listTools()).tools.map((t) => t.name), ['page_title']);
    assert.equal((await b.callTool({ name: 'page_title', arguments: {} })).content[0].text, `Shop ${MARKER}`);
    await assert.rejects(b.callTool({ name: 'cart_add', arguments: { sku: 'Z' } }), /unknown tool/);
    assert.equal(calls.length, 1);
    const seen = relay.text();
    assert.ok(seen.length > 500);
    for (const word of [MARKER, 'cart_add', 'page_title', 'tools/call']) assert.ok(!seen.includes(word), `"${word}" crossed the relay in the clear`);
  });
});
