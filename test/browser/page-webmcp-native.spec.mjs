// The browser's own `document.modelContext` as a source of tools (#219: "not verified against a real implementation"). Chromium has the
// API behind `--enable-experimental-web-platform-features`, so this spec launches with that flag; where the browser still has no
// `document.modelContext` the tests are skipped and say so. The page does NOT install `captureWebMcp`: the tools are registered with
// the browser, and the page host must find them through `getTools()` and run them through `executeTool()`.
import { test, expect } from './fixtures.mjs';
import { startPipe } from './nodes.mjs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { WshClient, WebSocketTransport, generateKeyPair, exportPublicKeySSH, mcpClientTransport } from '@johnhenry/wsh';

const MARKER = 'PLANTED-MARKER-TAPIR-9026';

test.use({ launchOptions: { args: ['--enable-experimental-web-platform-features'] } });

test.describe('a page host: tools registered with the browser\'s own document.modelContext', () => {
  let pipe; let alice; let aliceLine;
  test.beforeAll(async () => { alice = await generateKeyPair(true); aliceLine = await exportPublicKeySSH(alice.publicKey); });
  test.beforeEach(async ({ page }) => {
    const native = await page.evaluate(() => typeof document.modelContext?.getTools === 'function' && typeof document.modelContext?.executeTool === 'function');
    test.skip(!native, 'this browser has no document.modelContext with getTools and executeTool, even with --enable-experimental-web-platform-features');
    pipe = await startPipe();
  });
  test.afterEach(async () => { await pipe?.close(); });

  /** The application's side, with no shim: tools registered with the browser, then the host. */
  async function startPage(page, allow) {
    await page.evaluate(async () => {
      window.__ran = [];
      const tool = (name, description, annotations, run) => document.modelContext.registerTool({
        name, description, annotations, inputSchema: { type: 'object', properties: { text: { type: 'string' } } },
        execute: async (input) => { window.__ran.push({ name, input }); return run(input); },
      });
      await tool('native_search', 'Search the catalogue', { readOnlyHint: true }, ({ text }) => ({ hits: [`found ${text}`] }));
      await tool('native_secret', 'Read something the page keeps to itself', { readOnlyHint: true }, () => ({ secret: 'not for the agent' }));
    });
    return page.evaluate((o) => window.h.startPageHost(o), { relay: pipe.hostUrl, authorizedKeys: [aliceLine], allow });
  }
  async function operator(host) {
    const wsh = new WshClient({ transportFactories: { ws: () => new WebSocketTransport() } });
    await wsh.connect(pipe.operatorUrl, { username: 'alice', keyPair: alice, transport: 'ws', sealSession: true, expectHostKey: host.fingerprint });
    const mcp = new Client({ name: 'agent', version: '1' }, { capabilities: {} });
    await mcp.connect(mcpClientTransport(await wsh.openRpc('mcp')));
    return { wsh, mcp, close: async () => { await mcp.close().catch(() => {}); await wsh.disconnect().catch(() => {}); } };
  }

  test('the capture shim is not installed, and the browser lists the tools', async ({ page }) => {
    await startPage(page, ['native_search']);
    const seen = await page.evaluate(async () => ({
      own: Object.getPrototypeOf(document.modelContext) !== Object.prototype,
      names: (await document.modelContext.getTools()).map((t) => t.name).sort(),
    }));
    expect(seen).toEqual({ own: true, names: ['native_search', 'native_secret'] });
  });

  test('lists only the allowed tool, with its schema and annotations, and a call returns the tool\'s result', async ({ page }) => {
    const host = await startPage(page, ['native_search']);
    const op = await operator(host);
    try {
      const { tools } = await op.mcp.listTools();
      expect(tools.map((t) => t.name)).toEqual(['native_search']);
      expect(tools[0].description).toBe('Search the catalogue');
      expect(tools[0].inputSchema).toMatchObject({ type: 'object', properties: { text: { type: 'string' } } });
      expect(tools[0].annotations).toMatchObject({ readOnlyHint: true });
      const r = await op.mcp.callTool({ name: 'native_search', arguments: { text: MARKER } });
      expect(r.isError).toBeFalsy();
      expect(r.structuredContent).toEqual({ hits: [`found ${MARKER}`] });
      expect(await page.evaluate(() => window.__ran)).toEqual([{ name: 'native_search', input: { text: MARKER } }]);
      await expect(op.mcp.callTool({ name: 'native_secret', arguments: {} })).rejects.toThrow(/unknown tool/);
    } finally { await op.close(); }
  });
});
