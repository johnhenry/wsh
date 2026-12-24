// Run by test/wisp-frames.test.mjs in a process where `@mercuryworkshop/wisp-js` does not resolve: `createWispRelay` on
// loopback, a v1 and a v2 client, one echoed stream each.
import { registerHooks } from 'node:module';
import net from 'node:net';
import assert from 'node:assert/strict';

let asked = 0;
registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith('@mercuryworkshop/')) {
      asked++;
      throw Object.assign(new Error(`Cannot find package '${specifier}'`), { code: 'ERR_MODULE_NOT_FOUND' });
    }
    return next(specifier, context);
  },
});

const { createWispRelay, loadWispCodec } = await import('../../src/wisp.mjs');
const { openWisp } = await import('./wisp-client.mjs');

const ORIGIN = 'https://app.example';
const echo = net.createServer((s) => { s.on('error', () => {}); s.pipe(s); });
await new Promise((r) => echo.listen(0, '127.0.0.1', r));
const relay = createWispRelay({
  policy: { version: 1, allowedOrigins: [ORIGIN] },
  lookup: async () => ['93.184.216.34'],
  dial: () => new Promise((resolve, reject) => { const s = net.connect(echo.address().port, '127.0.0.1', () => resolve(s)); s.once('error', reject); }),
});
const { url } = await relay.listen();
const done = [];
for (const v2 of [false, true]) {
  const c = await openWisp(url, { origin: ORIGIN, v2 });
  await c.next((p) => p.type === 0x03 && p.id === 0);
  c.connect(1, 'echo.test', 443);
  c.data(1, 'hello');
  assert.equal(String(await c.read(1, 5)), 'hello');
  c.end();
  done.push(`v${v2 ? 2 : 1} echoed`);
}
assert.equal(asked, 0);
await assert.rejects(loadWispCodec(), /npm install @mercuryworkshop\/wisp-js/);
await relay.kill();
echo.close();
console.log(`${done.join(', ')}, wisp-js never loaded`);
