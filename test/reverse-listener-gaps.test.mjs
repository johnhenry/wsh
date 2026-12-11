// test/reverse-listener-gaps.test.mjs -- what an embedder that serves `wsh -R` over its own network needs (#346, #347, #348, #349).
//
//  - #346: the network can END one listener (`end(reason)`, or the handle's `closed` promise): wsh closes it as if the caller had asked (the network's
//    `close()` once, nothing more announced), the session and the other listeners stay, and a client that stated `gateway-listen-end` is told with a
//    ListenClose carrying the reason. A client that did not state it is not told (it is not sent a message it would not understand).
//  - #347: a network with only `listenTcp` dials nothing, so `allow` may be left out; it stays required as soon as the network can reach out.
//  - #348: every network method is told `who` asked, the shape named endpoints get.
//  - #349: `host.close(reason)` tells each logged-in client why (a `Shutdown`) before the connection goes, sealed or not.
//  - A connection the network hands over before the listener is announced (right after `listenTcp` resolves) is held and announced after the ListenOk,
//    not dropped; bounded by `maxConnectionsPerListener`; one that cannot be used is released WITH a reason.
import { describe, it, afterEach, before } from 'node:test';
import assert from 'node:assert/strict';
import { createMemoryHost } from '@johnhenry/wsh/memory';
import { createReverseHost } from '@johnhenry/wsh/reverse';
import { createWshServer } from '@johnhenry/wsh/server';
import { normalizeGateway, createGatewaySession } from '@johnhenry/wsh/gateway';
import { generateKeyPair, exportPublicKeyRaw, fingerprint, MSG, GATEWAY_LISTEN_END_FEATURE, SHUTDOWN_REASON_FEATURE, WshClient, WebSocketTransport } from '@johnhenry/wsh';
import { createVirtualNetwork, echoService, readAll } from './helpers/virtual-network.mjs';

const enc = new TextEncoder();
const dec = new TextDecoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 8000) {
  const t0 = Date.now();
  for (;;) { const v = await cond(); if (v) return v; if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`); await sleep(10); }
}
const within = (p, ms, what) => Promise.race([p, sleep(ms).then(() => { throw new Error(`timed out waiting for ${what}`); })]);

describe('an embedder serving reverse listeners over its own network', () => {
  let keyPair; let raw; let fp;
  const hosts = []; const clients = [];
  before(async () => { keyPair = await generateKeyPair(true); raw = await exportPublicKeyRaw(keyPair.publicKey); fp = await fingerprint(raw); });
  afterEach(async () => {
    for (const c of clients.splice(0)) await c.disconnect().catch(() => {});
    for (const h of hosts.splice(0)) await h.close().catch(() => {});
  });
  async function setup(vnet, gateway, host = {}) {
    const h = createMemoryHost({ auth: { authorizedKeys: [raw] }, gateway: { network: vnet.network, ...gateway }, ...host });
    hosts.push(h);
    const client = await h.connect({ username: 'alice', keyPair });
    clients.push(client);
    return { host: h, client };
  }

  describe('#347: allow is optional for a network that only listens', () => {
    it('a listen-only network needs no allow list, and serves -R', async () => {
      const vnet = createVirtualNetwork({ methods: ['listenTcp'] });
      const { client } = await setup(vnet, { reverse: true });
      const handle = await client.listenTcp(0, { onConnection: (d) => { void d.readable.pipeTo(d.writable).catch(() => {}); } });
      const far = vnet.connectTo(handle.port);
      const w = far.writable.getWriter(); await w.write(enc.encode('ping')); await w.close();
      assert.equal(dec.decode(await readAll(far.readable)), 'ping');
    });

    it('a network that can reach out still needs it (TypeError), and a wrong value is still refused', () => {
      for (const method of ['connectTcp', 'resolve', 'openUdp']) {
        const network = { listenTcp() {}, [method]() {} };
        assert.throws(() => createMemoryHost({ gateway: { network, reverse: true } }), (e) => e instanceof TypeError && /allow is required/.test(e.message), method);
        assert.throws(() => normalizeGateway({ network }), /allow is required/, method);
        assert.throws(() => createReverseHost({ url: 'ws://x', username: 'h', keyPair, gateway: { network, trustRelayIdentity: true } }), /allow is required/, method);
      }
      assert.throws(() => createMemoryHost({ gateway: { network: { listenTcp() {} }, allow: 'x' } }), TypeError);
      assert.throws(() => normalizeGateway({ network: { listenTcp() {} }, allow: 'x' }), TypeError);
    });

    it('the same rule for the reverse host and the Node host', async () => {
      const network = { async listenTcp() { return { port: 1 }; } };
      const rh = createReverseHost({ url: 'ws://127.0.0.1:9', username: 'h', keyPair, reconnect: false, gateway: { network, reverse: true, trustRelayIdentity: true } });
      assert.ok(rh);
      const cfg = normalizeGateway({ network, reverse: true });
      assert.deepEqual(cfg.allow, [], 'nothing to dial');
      const server = createWshServer({ auth: { authorizedKeys: [raw] }, gateway: { network, reverse: true } });
      assert.ok(server);
    });
  });

  describe('#348: the network is told who asked', () => {
    it('connectTcp, resolve, openUdp and listenTcp each get { username, fingerprint }, frozen', async () => {
      const vnet = createVirtualNetwork({ services: { '93.184.216.7:7': echoService }, names: { 'svc.test': ['93.184.216.7'] }, udp: { '93.184.216.7:53': echoService } });
      const { client } = await setup(vnet, { allow: ['*'], dns: true, udp: true, reverse: true });
      const d = await client.openTcp('svc.test', 7);
      const w = d.writable.getWriter(); await w.write(enc.encode('x')); await w.close();
      assert.equal(dec.decode(await readAll(d.readable)), 'x');
      await client.openUdp('93.184.216.7', 53);
      await client.listenTcp(0, { onConnection() {} });
      const want = { username: 'alice', fingerprint: fp };
      for (const [what, list] of Object.entries({ connect: vnet.calls.connect, resolve: vnet.calls.resolve, udp: vnet.calls.udp, listen: vnet.calls.listen })) {
        assert.ok(list.length > 0, what);
        for (const c of list) {
          assert.deepEqual({ ...c.who }, want, what);
          assert.ok(Object.isFrozen(c.who), `${what}: frozen`);
        }
      }
    });
  });

  describe('#346: the network ends one listener', () => {
    it('end(reason): the client is told (closed resolves byHost with the reason), close() is called once, the session and the other listener stay', async () => {
      const vnet = createVirtualNetwork({ services: { '93.184.216.7:7': echoService } });
      const { client } = await setup(vnet, { allow: ['93.184.216.7:7'], reverse: true });
      const serve = (d) => { void d.readable.pipeTo(d.writable).catch(() => {}); };
      const a = await client.listenTcp(0, { onConnection: serve });
      const b = await client.listenTcp(0, { onConnection: serve });
      const [ca, cb] = vnet.calls.listen.map((c) => c.entry);
      ca.end('the person at the page stopped port A');
      assert.deepEqual(await within(a.closed, 3000, 'listener A to end'), { byHost: true, reason: 'the person at the page stopped port A' });
      await until(() => ca.closeCalls === 1 && ca.signal.aborted, 'the network\'s listener to be released');
      // a connection the network still delivers on the ended listener is released, never announced
      const late = new TransformStream(); const back = new TransformStream();
      ca.onConnection({ readable: late.readable, writable: back.writable }, { peerAddr: '10.0.0.9', peerPort: 1 });
      // (released: wsh aborts what it would have written, so the far end's read fails; nothing reaches the client)
      await assert.rejects(back.readable.getReader().read().then((r) => { if (r.done) throw new Error('ended'); return r; }));
      // calling end again does nothing (no second close)
      ca.end('again');
      await sleep(50);
      assert.equal(ca.closeCalls, 1);
      // listener B still serves, and the session still opens connections
      const far = vnet.connectTo(b.port);
      const w = far.writable.getWriter(); await w.write(enc.encode('still here')); await w.close();
      assert.equal(dec.decode(await readAll(far.readable)), 'still here');
      const d = await client.openTcp('93.184.216.7', 7);
      const dw = d.writable.getWriter(); await dw.write(enc.encode('y')); await dw.close();
      assert.equal(dec.decode(await readAll(d.readable)), 'y');
      assert.equal(cb.closeCalls, 0);
      // closing A from the client now sends a ListenClose the host ignores; B is unaffected
      await a.close();
      await b.close();
      assert.deepEqual(await b.closed, { byHost: false, reason: null });
    });

    it('a `closed` promise on the handle ends it too; a rejection\'s message is the reason', async () => {
      let rejectClosed;
      const closes = [];
      const network = {
        async listenTcp({ port }) {
          return { port: port || 41000, closed: new Promise((_, rej) => { rejectClosed = rej; }), close() { closes.push(port); } };
        },
      };
      const h = createMemoryHost({ auth: { authorizedKeys: [raw] }, gateway: { network, reverse: true } });
      hosts.push(h);
      const client = await h.connect({ username: 'alice', keyPair }); clients.push(client);
      const l = await client.listenTcp(0, { onConnection() {} });
      rejectClosed(new Error('the tab lost its port'));
      assert.deepEqual(await within(l.closed, 3000, 'the listener to end'), { byHost: true, reason: 'the tab lost its port' });
      assert.equal(closes.length, 1);
      assert.equal(client.state, 'authenticated');
    });

    it('ended before the listen was answered: the listen fails with that reason', async () => {
      const network = { async listenTcp({ end }) { end('not today'); return { port: 41001, close() {} }; } };
      const h = createMemoryHost({ auth: { authorizedKeys: [raw] }, gateway: { network, reverse: true } });
      hosts.push(h);
      const client = await h.connect({ username: 'alice', keyPair }); clients.push(client);
      await assert.rejects(client.listenTcp(0, { onConnection() {} }), /not today/);
      assert.equal(client.state, 'authenticated');
    });

    it('a client that did not state gateway-listen-end is not sent the ListenClose (the listener still ends)', async () => {
      const vnet = createVirtualNetwork({ methods: ['listenTcp'] });
      const run = async (features) => {
        const sent = [];
        const cfg = normalizeGateway({ network: vnet.network, reverse: true });
        const session = createGatewaySession(cfg, (m) => { sent.push(m); }, () => {}, { who: () => ({ username: 'alice', fingerprint: fp }) });
        session.setPeerFeatures(features);
        const id = 7;
        await session.handle({ type: MSG.LISTEN_REQUEST, listener_id: id, port: 0 });
        assert.equal(sent.at(-1).type, MSG.LISTEN_OK);
        assert.equal(session.listenerCount, 1);
        vnet.calls.listen.at(-1).entry.end('gone');
        await until(() => session.listenerCount === 0, 'the listener to close');
        await sleep(20);
        session.close();
        return sent.filter((m) => m.type === MSG.LISTEN_CLOSE);
      };
      assert.deepEqual(await run(['gateway-credit']), []);
      assert.deepEqual(await run(['gateway-credit', GATEWAY_LISTEN_END_FEATURE]), [{ type: MSG.LISTEN_CLOSE, listener_id: 7, reason: 'gone' }]);
    });
  });

  describe('#349: the host ends the session on purpose', () => {
    for (const sealed of [false, true]) {
      it(`host.close(reason) tells the client why before the connection goes${sealed ? ' (sealed session)' : ''}`, async () => {
        const hostKey = sealed ? await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) : undefined;
        const h = createMemoryHost({ auth: { authorizedKeys: [raw] }, ...(sealed ? { hostKey, sealSession: 'require', dataStreams: false } : {}) });
        hosts.push(h);
        const client = h.createClient(); clients.push(client);
        await client.connect(h.url, { username: 'alice', keyPair, transport: 'ws', ...(sealed ? { trustOnFirstUse: true } : {}) });
        if (sealed) assert.equal(client.sessionSealed, true);
        const warn = console.warn; console.warn = () => {};
        try {
          // onClose is called, as for any close the peer made, and says it was the host's Shutdown (it was never called after one before)
          const closed = new Promise((r) => { client.onClose = r; });
          await h.close('the person at the page clicked Disconnect');
          const info = await within(closed, 3000, 'onClose');
          assert.deepEqual({ ...info }, { source: 'shutdown', code: null, reason: 'the person at the page clicked Disconnect', wasClean: true });
          assert.deepEqual({ ...client.closeInfo }, { ...info });
        } finally { console.warn = warn; }
        assert.equal(client.shutdownReason, 'the person at the page clicked Disconnect');
        assert.equal(client.state, 'closed');
      });
    }

    it('a client that does not state shutdown-reason (a released one) is not sent the Shutdown: it is closed as before, onClose called', async () => {
      const h = createMemoryHost({ auth: { authorizedKeys: [raw] } });
      hosts.push(h);
      // A released client's Hello: everything this one states but `shutdown-reason`.
      class OlderHello extends WebSocketTransport {
        sendControl(msg) {
          if (msg?.type === MSG.HELLO) msg = { ...msg, features: msg.features.filter((f) => f !== SHUTDOWN_REASON_FEATURE) };
          return super.sendControl(msg);
        }
      }
      const client = new WshClient({ transportFactories: { ws: () => new OlderHello({ WebSocket: h.WebSocket }) } }); clients.push(client);
      await client.connect(h.url, { username: 'alice', keyPair, transport: 'ws' });
      const closed = new Promise((r) => { client.onClose = r; });
      await h.close('the person at the page clicked Disconnect');
      const info = await within(closed, 3000, 'onClose');
      assert.notEqual(info.source, 'shutdown');
      assert.equal(client.shutdownReason, null, 'no Shutdown was sent to it');
    });

    it('close() without a reason closes at once and sends nothing (as before)', async () => {
      const h = createMemoryHost({ auth: { authorizedKeys: [raw] } });
      hosts.push(h);
      const client = await h.connect({ username: 'alice', keyPair }); clients.push(client);
      await h.close();
      await until(() => client.state !== 'authenticated', 'the client to close');
      assert.equal(client.shutdownReason, null);
    });
  });

  describe('a connection the network delivers before the listener is announced', () => {
    // A network whose listener takes a connection at once: `listenTcp` resolves, and the first connection follows a microtask later (before wsh has
    // sent the ListenOk). `early` connections are delivered that way; each returns the far end.
    function eagerNetwork({ early = 1, port = 41002, endEarly = null } = {}) {
      const far = [];
      const calls = { close: 0 };
      const network = {
        async listenTcp({ onConnection, end }) {
          if (endEarly !== null) queueMicrotask(() => end(endEarly));
          queueMicrotask(() => {
            for (let i = 0; i < early; i++) {
              const toHost = new TransformStream(); const fromHost = new TransformStream();
              onConnection({ readable: toHost.readable, writable: fromHost.writable }, { peerAddr: '10.0.0.9', peerPort: 5000 + i });
              far.push({ writable: toHost.writable, readable: fromHost.readable });
            }
          });
          return { port, close() { calls.close++; } };
        },
      };
      return { network, far, calls };
    }
    const echo = (d) => { void d.readable.pipeTo(d.writable).catch(() => {}); };
    async function roundTrip(f, text) {
      const w = f.writable.getWriter(); await w.write(enc.encode(text)); await w.close();
      return dec.decode(await within(readAll(f.readable), 3000, `the echo of ${text}`));
    }

    for (const sealed of [false, true]) {
      it(`is held and announced after the ListenOk, not dropped${sealed ? ' (sealed session)' : ''}`, async () => {
        const { network, far } = eagerNetwork();
        const hostKey = sealed ? await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) : undefined;
        const h = createMemoryHost({ auth: { authorizedKeys: [raw] }, gateway: { network, reverse: true }, ...(sealed ? { hostKey, sealSession: 'require', dataStreams: false } : {}) });
        hosts.push(h);
        const client = h.createClient(); clients.push(client);
        await client.connect(h.url, { username: 'alice', keyPair, transport: 'ws', ...(sealed ? { trustOnFirstUse: true } : {}) });
        if (sealed) assert.equal(client.sessionSealed, true);
        await client.listenTcp(2375, { onConnection: echo });
        assert.equal(far.length, 1);
        assert.equal(await roundTrip(far[0], 'first request'), 'first request');
      });
    }

    it('the ListenOk is sent before the InboundOpen of a held connection', async () => {
      const { network } = eagerNetwork({ early: 2 });
      const sent = [];
      const session = createGatewaySession(normalizeGateway({ network, reverse: true }), (m) => { sent.push(m); }, () => {}, { who: () => ({ username: 'alice', fingerprint: fp }) });
      await session.handle({ type: MSG.LISTEN_REQUEST, listener_id: 3, port: 2375 });
      await until(() => sent.filter((m) => m.type === MSG.INBOUND_OPEN).length === 2, 'both InboundOpen');
      assert.deepEqual(sent.map((m) => m.type), [MSG.LISTEN_OK, MSG.INBOUND_OPEN, MSG.INBOUND_OPEN]);
      assert.deepEqual(sent.slice(1).map((m) => [m.listener_id, m.peer_port]), [[3, 5000], [3, 5001]]);
      session.close();
    });

    it('holds at most maxConnectionsPerListener; one more is released with a reason', async () => {
      const { network, far } = eagerNetwork({ early: 3 });
      const sent = [];
      const session = createGatewaySession(normalizeGateway({ network, reverse: { maxConnectionsPerListener: 2 } }), (m) => { sent.push(m); }, () => {}, { who: () => ({ username: 'alice', fingerprint: fp }) });
      await session.handle({ type: MSG.LISTEN_REQUEST, listener_id: 4, port: 2375 });
      await until(() => sent.filter((m) => m.type === MSG.INBOUND_OPEN).length === 2, 'two InboundOpen');
      await assert.rejects(far[2].readable.getReader().read(), (e) => e instanceof Error && /limit of 2 connections/.test(e.message));
      session.close();
    });

    it('a listen that fails releases what it held, with the reason', async () => {
      const { network, far } = eagerNetwork({ endEarly: 'not today' });
      const sent = [];
      const session = createGatewaySession(normalizeGateway({ network, reverse: true }), (m) => { sent.push(m); }, () => {}, { who: () => ({ username: 'alice', fingerprint: fp }) });
      await session.handle({ type: MSG.LISTEN_REQUEST, listener_id: 5, port: 2375 });
      assert.deepEqual(sent.map((m) => m.type), [MSG.LISTEN_FAIL]);
      await assert.rejects(far[0].readable.getReader().read(), (e) => e instanceof Error && /not today/.test(e.message));
      session.close();
    });

    it('a connection the client refuses ends with a reason, not with nothing', async () => {
      const { network, far } = eagerNetwork();
      const sent = [];
      const session = createGatewaySession(normalizeGateway({ network, reverse: true }), (m) => { sent.push(m); }, () => {}, { who: () => ({ username: 'alice', fingerprint: fp }) });
      await session.handle({ type: MSG.LISTEN_REQUEST, listener_id: 6, port: 2375 });
      const open = await until(() => sent.find((m) => m.type === MSG.INBOUND_OPEN), 'the InboundOpen');
      await session.handle({ type: MSG.INBOUND_REJECT, channel_id: open.channel_id, reason: 'listener closed' });
      await assert.rejects(far[0].readable.getReader().read(), (e) => e instanceof Error && /refused the connection: listener closed/.test(e.message));
      session.close();
    });
  });
});
