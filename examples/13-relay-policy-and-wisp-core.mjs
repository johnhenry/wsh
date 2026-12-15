/**
 * A relay policy, and the Wisp core that enforces it, in one process (docs/guide/gateway.md, "A Wisp relay on your own computer").
 *
 * `wsh-wisp` is a relay a person runs on their own computer for the pages they name. What it allows is one JSON policy
 * document, read by `@johnhenry/wsh/relay-policy`; what enforces it is the transport-neutral Wisp core in `@johnhenry/wsh/wisp`
 * (a guard, a session and a carrier). Here the carrier is two function calls, the network is the test kit's fake one
 * (names resolve to fixed addresses and every destination is an echo), and the client is the kit's Wisp client. No socket opens.
 * Needs the optional peer `@mercuryworkshop/wisp-js` (the Wisp frame codec).
 */

import assert from 'node:assert/strict';
import { parseRelayPolicy, originAllowed, portAllowed, destinationAllowed } from '@johnhenry/wsh/relay-policy';
import { createRelayGuard, createWispServer, STREAM_REFUSALS, WISP_CLOSE } from '@johnhenry/wsh/wisp';
import { createFakeNetwork, wispTestClient } from '@johnhenry/wsh/testing';

const ORIGIN = 'https://app.example';

// ── 1. The policy document ────────────────────────────────────────────

console.log('1. parse a policy');
const parsed = parseRelayPolicy({ version: 1, allowedOrigins: [ORIGIN], ports: [443, '8000-8010'] });
assert.ok(parsed.ok);
const { policy } = parsed;
console.log(`   origin allowed? ${originAllowed(policy, ORIGIN)}; for https://other.example? ${originAllowed(policy, 'https://other.example')}`);
assert.equal(originAllowed(policy, ORIGIN), true);
assert.equal(originAllowed(policy, 'https://other.example'), false);
assert.equal(originAllowed(policy, undefined), false, 'a request with no Origin is refused');
assert.equal(portAllowed(policy, 8005), true);
assert.equal(portAllowed(policy, 22), false);
assert.equal(destinationAllowed(policy, 'anything.example', 443), true, 'no destinations list: any host, still only public addresses');

const misspelt = parseRelayPolicy({ version: 1, allowedOrigins: [ORIGIN], capz: {} });
assert.equal(misspelt.ok, false);
console.log(`   REFUSED: a misspelt field is an error, not a default (${misspelt.error})`);
assert.equal(parseRelayPolicy({ allowedOrigins: [ORIGIN] }).ok, false, 'version is required');
assert.throws(() => createRelayGuard(undefined), TypeError);
console.log('   REFUSED: a guard with no policy is a TypeError; the core never guesses');

// ── 2. The core: a guard and a session over a carrier ─────────────────

console.log('2. a page opens streams through the relay');
const network = createFakeNetwork({ names: { 'api.example': ['93.184.216.34'], 'intranet.example': ['10.0.0.5'] } });
const events = [];
const guard = createRelayGuard(policy, {
  lookup: network.lookup, dial: network.dial, clock: network.clock,   // an embedder supplies how names resolve and sockets open
  onEvent: (e) => events.push(e),                                     // one record per admit, refusal, open and end; never contents
});
const wisp = createWispServer({ guard });

// The carrier: anything that moves whole frames. Here, two function calls.
let toClient; let toServer; const closers = [];
const carrier = {
  client: { kind: 'origin', origin: ORIGIN },   // as the carrier verified it (the Origin header of a WebSocket upgrade)
  maxMessageBytes: 65536, highWater: 1 << 20, bufferedAmount: 0,
  send: (frame) => queueMicrotask(() => toClient?.(frame)),
  onDrain() {}, onMessage: (cb) => { toServer = cb; }, onClose: (cb) => closers.push(cb),
  close: () => closers.forEach((cb) => cb({})),
};
const ended = wisp.serve(carrier, { version: 2 });
const pipe = { send: (b) => queueMicrotask(() => toServer?.(b)), onMessage: (cb) => { toClient = cb; }, onClose() {}, close: () => carrier.close() };
const page = wispTestClient(pipe);
await page.ready();

page.connect(1, 'api.example', 443);
page.data(1, 'hello through the relay');
const echoed = await page.read(1, 23);
assert.equal(new TextDecoder().decode(echoed), 'hello through the relay');
console.log('   ALLOWED: api.example:443 resolved to a public address, dialled, and echoed');
assert.deepEqual(network.dials, [{ address: '93.184.216.34', port: 443 }], 'the socket went to the address that was checked');

page.connect(2, 'intranet.example', 443);
const privateName = await page.closeOf(2);
assert.equal(privateName.reason, WISP_CLOSE.hostBlocked);
console.log('   REFUSED: intranet.example resolves to 10.0.0.5, not a public address');

page.connect(3, 'api.example', 25);
assert.equal((await page.closeOf(3)).reason, WISP_CLOSE.hostBlocked);
console.log('   REFUSED: port 25, a mail port, whatever the policy says');

page.connect(4, 'api.example', 22);
assert.equal((await page.closeOf(4)).reason, STREAM_REFUSALS['port-refused']);
console.log('   REFUSED: port 22 is not in the policy\'s ports');

const refused = events.filter((e) => e.type === 'refused').map((e) => e.reason);
assert.deepEqual(refused, ['address-refused', 'mail-port', 'port-refused']);
assert.equal(network.dials.length, 1, 'nothing was dialled for a refused stream');
console.log(`   refusal reasons the embedder sees: ${refused.join(', ')}`);

// ── 3. The kill switch ────────────────────────────────────────────────

console.log('3. kill');
guard.kill('example over');
assert.deepEqual(await ended, { reason: 'killed' });
const again = guard.connect({ kind: 'origin', origin: ORIGIN });
assert.equal(again.ok, false);
assert.equal(again.reason, 'killed');
console.log(`   REFUSED: after kill the open connection ended and a new one is refused (${again.reason})`);
console.log('done');
