// test/objects-sealed-backpressure.test.mjs -- events and callbacks held back by credit on a REAL sealed channel (#219: "credit-driven backpressure for
// events and callbacks measured on a real sealed channel"; test/objects-events.test.mjs has the same on a memory transport with a gated `notify`).
//
// A page host (`createPageHost` over a fake window) behind a WebSocket relay in this process that copies and counts the bytes of each direction; the operator is a
// real `WshClient` on a sealed session, where `wsh-objects` rides the control plane under `GatewayCredit`. The operator stops taking messages in (`hold()` on its
// channel: nothing it holds is returned as credit), the page fires far more than the window can carry, and the test measures:
//   - what the host put on the wire while the operator was not reading: at most the credit window (plus the framing and the seal), not the burst;
//   - what arrives when the operator reads again: the notifications the window carried, the one that was waiting for credit, and the host's bounded queue;
//   - that everything else was dropped and counted, and the count reaches the operator with the next notification: delivered + dropped = fired, exactly.
import { describe, it, before, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { WebSocket, WebSocketServer } from 'ws';
import { createPageHost } from '@johnhenry/wsh/page';
import { createObjectsClient, on } from '@johnhenry/wsh/objects';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { RPC_CREDIT_WINDOW } from '../src/rpc-virtual.mjs';
import { createFakeWindow } from './helpers/fake-window.mjs';

const closers = [];
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c().catch(() => {}); });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 20_000) {
  const t0 = Date.now();
  for (;;) { const v = await cond(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`); await sleep(5); }
}
let alice; let aliceLine;
before(async () => { alice = await generateKeyPair(true); aliceLine = await exportPublicKeySSH(alice.publicKey); });

/** A relay that pairs the two halves of an id and copies bytes, counting each direction. The page host is the one that says `role=host`, whoever arrives first. */
async function countingRelay() {
  const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise((r) => wss.once('listening', r));
  const waiting = new Map();
  const bytes = { fromHost: 0, fromOperator: 0 };
  wss.on('connection', (ws, req) => {
    const url = new URL(req.url, 'ws://x');
    const id = url.pathname.split('/').pop();
    const mine = url.searchParams.get('role') === 'host' ? 'fromHost' : 'fromOperator';
    const first = waiting.get(id);
    if (!first) { waiting.set(id, { ws, key: mine }); ws.pause(); return; } // whoever dials first may send at once: nothing is read before there is a far side
    waiting.delete(id);
    for (const [from, to, key] of [[first.ws, ws, first.key], [ws, first.ws, mine]]) {
      from.on('message', (data, isBinary) => { bytes[key] += data.length; if (to.readyState === 1) to.send(data, { binary: isBinary }); });
      from.on('close', () => { if (to.readyState === 1) to.close(); });
    }
    first.ws.resume();
  });
  closers.push(async () => { for (const c of wss.clients) c.terminate(); wss.close(); });
  return { url: `ws://127.0.0.1:${wss.address().port}`, bytes };
}

const FIRED = 120;
const QUEUE = 4;
// One notification is about 12 KiB, so the window carries about 21 of them and the burst is several windows.
const PAYLOAD = 'x'.repeat(12 * 1024);
const ONE = PAYLOAD.length;

/** The page: an event source and a method that keeps the far side's function. */
async function start() {
  const relay = await countingRelay();
  const win = createFakeWindow();
  const bus = new EventTarget();
  const stubs = [];
  win.app = { bus, listen(fn) { stubs.push(fn); return stubs.length; } };
  const host = await createPageHost({
    window: win, relay: relay.url, name: 'shop-tab', authorizedKeys: [aliceLine],
    expose: { window: {
      allow: { on: ['app.bus@tick'], call: ['app.listen(callback)'] },
      eventFields: { tick: ['detail'] },
      // The rates are out of the way: what bounds the burst here is the credit and the queue.
      limits: { maxQueuedEvents: QUEUE, maxEventsPerSecond: 100_000, maxCallbacksPerSecond: 100_000 },
    } },
  });
  closers.push(() => host.close());
  const wsh = new WshClient();
  closers.push(() => wsh.disconnect());
  await wsh.connect(host.operatorUrl, { username: 'alice', keyPair: alice, transport: 'ws', sealSession: true, expectHostKey: host.fingerprint });
  assert.equal(wsh.sessionSealed, true, 'the session under test is sealed');
  const channel = await wsh.openRpc('wsh-objects');
  return { relay, bus, stubs, channel };
}

/**
 * Hold the operator's channel, let `fire(i)` run FIRED times in the page, and measure. `got` is what the operator's listener has collected: one `dropped` count per
 * notification that arrived.
 */
async function burst({ relay, channel }, fire, got, what) {
  assert.equal(got.length, 0);
  channel.hold();
  const sentBefore = relay.bytes.fromHost;
  // Paced, so that the host's pump runs between two of them: a burst in one turn would fill the queue before anything is written, credit or no credit.
  for (let i = 0; i < FIRED; i++) { fire(i); await sleep(2); }
  // The host writes until its credit is gone, then waits. Wait for its side of the wire to go quiet.
  let last = -1;
  await until(async () => { const now = relay.bytes.fromHost; if (now === last && now > sentBefore) return true; last = now; await sleep(150); return false; }, `the host to stop sending ${what}`);
  const onTheWire = relay.bytes.fromHost - sentBefore;
  assert.ok(onTheWire >= RPC_CREDIT_WINDOW - 2 * ONE, `the host used its credit: ${onTheWire} bytes for a window of ${RPC_CREDIT_WINDOW}`);
  assert.ok(onTheWire <= RPC_CREDIT_WINDOW * 1.25, `the host stopped at its credit: ${onTheWire} bytes on the wire for a window of ${RPC_CREDIT_WINDOW}, of a burst of ${FIRED * ONE}`);
  assert.equal(got.length, 0, 'the operator has taken nothing in');
  // More fired while the host waits: the queue is full, so each costs a counter and nothing reaches the wire.
  const quiet = relay.bytes.fromHost;
  for (let i = 0; i < 10; i++) { fire(FIRED + i); await sleep(2); }
  await sleep(200);
  assert.equal(relay.bytes.fromHost, quiet, 'nothing is sent without credit');

  channel.release();
  // What the window carried, the one that was waiting for credit, and the queue.
  const carried = Math.floor(RPC_CREDIT_WINDOW / ONE);
  await until(() => got.length >= carried, `the ${what} the window carried`);
  await sleep(300);
  const delivered = got.length;
  assert.ok(delivered <= carried + 1 + QUEUE, `${delivered} ${what} arrived: at most the ${carried} the window carries, one waiting for credit and ${QUEUE} queued`);
  assert.ok(delivered > Math.floor(onTheWire / (ONE + 512)), `${delivered} ${what} arrived: more than the window carried, so what waited for credit was sent when it came`);
  // The next one says how many were lost before it. (A count on an earlier one is a drop of the pacing above, on a slow machine: it is in the sum.)
  fire(-1);
  await until(() => got.length === delivered + 1, `the next of the ${what}`);
  const dropped = got.reduce((a, b) => a + b, 0);
  assert.equal(delivered + dropped, FIRED + 10, `delivered (${delivered}) + dropped (${dropped}) = fired (${FIRED + 10})`);
  assert.ok(got[delivered] >= 10, `the one after the burst reports the drops of the stall: ${got[delivered]}`);
  return { onTheWire, delivered, dropped };
}

it('the relay double counts by who is the host, not by who arrives first (#431)', async () => {
  for (const order of [['host', 'operator'], ['operator', 'host']]) {
    const relay = await countingRelay();
    const sockets = {};
    for (const role of order) {
      const ws = sockets[role] = new WebSocket(`${relay.url}/r/x${role === 'host' ? '?role=host' : ''}`);
      await new Promise((resolve, reject) => { ws.once('open', resolve); ws.once('error', reject); });
    }
    sockets.host.send('12345'); sockets.operator.send('12');
    await until(() => relay.bytes.fromHost + relay.bytes.fromOperator === 7, 'both messages');
    assert.deepEqual(relay.bytes, { fromHost: 5, fromOperator: 2 }, order.join(' first, then '));
  }
});

describe('wsh-objects on a sealed session through a relay: credit holds back events and callbacks', () => {
  it('events: an operator that stops reading gets one window and the bounded queue; the rest is dropped, counted and reported', async () => {
    const world = await start();
    const page = await createObjectsClient(world.channel);
    const got = [];
    let whole = 0;
    await on(page.window.app.bus, 'tick', (d, info) => { if (d.detail === PAYLOAD) whole++; got.push(info.dropped); }, { fields: ['detail'] });
    const fire = () => world.bus.dispatchEvent(new CustomEvent('tick', { detail: PAYLOAD }));
    const m = await burst(world, fire, got, 'events');
    assert.ok(m.dropped > FIRED / 2, `most of the burst was dropped: ${JSON.stringify(m)}`);
    assert.equal(whole, got.length, 'every event that arrived is whole');
  });

  it('callbacks: the same bound for calls of a far-side function', async () => {
    const world = await start();
    const got = [];
    // A callback's drops are told to `onCallbackDropped`, before the call that follows them.
    let toldDropped = 0; let whole = 0;
    const page = await createObjectsClient(world.channel, { onCallbackDropped: ({ dropped }) => { toldDropped = dropped; } });
    const listener = (text) => { if (text === PAYLOAD) whole++; got.push(toldDropped); toldDropped = 0; };
    assert.equal(await page.window.app.listen(listener), 1);
    const fire = () => { assert.equal(world.stubs[0](PAYLOAD), undefined, 'the stub returns at once, with or without credit'); };
    const m = await burst(world, fire, got, 'callback calls');
    assert.ok(m.dropped > FIRED / 2, `most of the burst was dropped: ${JSON.stringify(m)}`);
    assert.equal(whole, got.length, 'every call that arrived is whole');
  });
});
