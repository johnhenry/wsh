// test/wisp-core.test.mjs -- the Wisp core (wsh #363): the shared guard conformance kit (`runRelayGuardConformance` from
// `@johnhenry/wsh/testing`) run over every transport the core has:
//   - a WebSocket, through `createWispRelay` (the loopback relay of #362, on a real loopback port);
//   - an RTCDataChannel (a fake with the API's bufferedAmount and events: no browser here);
//   - a length-prefixed byte stream over web streams, and over a real TCP socket.
// Nothing reaches a network beyond loopback: the kit's resolver and echo sockets are in memory.
import { describe, it } from 'node:test';
import net from 'node:net';
import { WebSocket } from 'ws';
import { runRelayGuardConformance } from '../src/testing.mjs';
import {
  createWispRelay, createRelayGuard, createWispServer, dataChannelTransport, framedStreamTransport,
} from '../src/wisp.mjs';
import { fakeDataChannelPair, webStreamPair } from './helpers/wisp-fakes.mjs';

/** One connection as the kit sees it, from anything with send, a message event and a close event. */
function pipeOf({ send, onMessage, onClose, close }) {
  const early = [];
  let messageCb = null;
  let closedInfo = null;
  const closeCbs = [];
  onMessage((bytes) => { if (messageCb) messageCb(bytes); else early.push(bytes); });
  onClose((info) => { if (closedInfo) return; closedInfo = info ?? {}; for (const cb of closeCbs.splice(0)) cb(closedInfo); });
  return {
    send,
    onMessage(cb) { messageCb = cb; for (const b of early.splice(0)) cb(b); },
    onClose(cb) { if (closedInfo) queueMicrotask(() => cb(closedInfo)); else closeCbs.push(cb); },
    close,
  };
}

/** A relay on the core with the kit's network, serving whatever transport `carrier` makes. */
function coreRelay(carrier) {
  return async ({ policy, network }) => {
    const guard = createRelayGuard(policy, { lookup: network.lookup, dial: network.dial, dialUdp: network.dialUdp, clock: network.clock });
    const server = createWispServer({ guard });
    const extra = await carrier.start?.();
    return {
      open: (client, { version }) => carrier.open({ client, version, server, extra }),
      sweep: () => guard.sweep(),
      kill: () => guard.kill(),
      close: async () => { guard.kill('closed'); await carrier.stop?.(extra); },
    };
  };
}

// A WebSocket: the loopback relay itself. Origins only (a WebSocket's identity is its Origin header).
runRelayGuardConformance({
  describe,
  it,
  name: 'WebSocket (createWispRelay)',
  clientKinds: ['origin'],
  makeRelay: async ({ policy, network }) => {
    const relay = createWispRelay({ policy, lookup: network.lookup, dial: network.dial, dialUdp: network.dialUdp, clock: network.clock });
    await relay.listen();
    const url = relay.url;
    return {
      open: (client, { version }) => new Promise((resolve, reject) => {
        if (client.kind !== 'origin') { reject(new Error('a WebSocket carries an origin')); return; }
        const ws = new WebSocket(url, version === 2 ? ['wisp-v2'] : [], { origin: client.origin });
        const msgs = [];
        const closes = [];
        ws.on('message', (d) => { for (const cb of msgs) cb(new Uint8Array(d)); });
        ws.on('close', (code, reason) => { for (const cb of closes) cb({ code, reason: String(reason) }); });
        ws.on('unexpected-response', (_req, res) => { res.resume(); reject(Object.assign(new Error(`upgrade refused: ${res.statusCode}`), { status: res.statusCode })); });
        ws.on('error', reject);
        const pipe = pipeOf({
          send: (b) => { if (ws.readyState === 1) ws.send(b); },
          onMessage: (cb) => msgs.push(cb),
          onClose: (cb) => closes.push(cb),
          close: () => ws.terminate(),
        });
        ws.on('open', () => resolve(pipe));
      }),
      sweep: () => relay.sweep(),
      kill: () => relay.kill(),
      close: () => relay.kill('closed'),
    };
  },
});

// An RTCDataChannel (a fake pair; the server side is wrapped by dataChannelTransport).
runRelayGuardConformance({
  describe,
  it,
  name: 'RTCDataChannel (dataChannelTransport)',
  makeRelay: coreRelay({
    async open({ client, version, server }) {
      const [srv, cli] = fakeDataChannelPair();
      server.serve(dataChannelTransport(srv, { client }), { version }).catch(() => {});
      return pipeOf({
        send: (b) => { if (cli.readyState === 'open') cli.send(b); else cli.addEventListener('open', () => cli.send(b)); },
        onMessage: (cb) => cli.addEventListener('message', (e) => cb(new Uint8Array(e.data))),
        onClose: (cb) => cli.addEventListener('close', () => cb({})),
        close: () => cli.close(),
      });
    },
  }),
});

/** The client end of a length-prefixed web stream pair. */
function framedWebClient(side) {
  const writer = side.writable.getWriter();
  const reader = side.readable.getReader();
  const msgs = [];
  const closes = [];
  let buf = new Uint8Array(0);
  (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        const joined = new Uint8Array(buf.byteLength + value.byteLength);
        joined.set(buf); joined.set(value, buf.byteLength); buf = joined;
        while (buf.byteLength >= 4) {
          const len = new DataView(buf.buffer, buf.byteOffset).getUint32(0);
          if (buf.byteLength < 4 + len) break;
          const f = buf.slice(4, 4 + len);
          buf = buf.slice(4 + len);
          for (const cb of msgs) cb(f);
        }
      }
    } catch { /* cancelled */ }
    for (const cb of closes) cb({});
  })();
  return pipeOf({
    send: (b) => { const out = new Uint8Array(4 + b.byteLength); new DataView(out.buffer).setUint32(0, b.byteLength); out.set(b, 4); writer.write(out).catch(() => {}); },
    onMessage: (cb) => msgs.push(cb),
    onClose: (cb) => closes.push(cb),
    close: () => { writer.close().catch(() => {}); reader.cancel().catch(() => {}); },
  });
}

runRelayGuardConformance({
  describe,
  it,
  name: 'length-prefixed web streams (framedStreamTransport)',
  makeRelay: coreRelay({
    async open({ client, version, server }) {
      const [srv, cli] = webStreamPair();
      server.serve(framedStreamTransport(srv, { client }), { version }).catch(() => {});
      return framedWebClient(cli);
    },
  }),
});

/** The client end of a length-prefixed TCP socket. */
function framedSocketClient(sock) {
  const msgs = [];
  const closes = [];
  let buf = Buffer.alloc(0);
  sock.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) break;
      const f = new Uint8Array(buf.subarray(4, 4 + len));
      buf = buf.subarray(4 + len);
      for (const cb of msgs) cb(f);
    }
  });
  sock.on('close', () => { for (const cb of closes) cb({}); });
  sock.on('error', () => {});
  return pipeOf({
    send: (b) => { const h = Buffer.alloc(4); h.writeUInt32BE(b.byteLength); sock.write(Buffer.concat([h, Buffer.from(b)])); },
    onMessage: (cb) => msgs.push(cb),
    onClose: (cb) => closes.push(cb),
    close: () => sock.destroy(),
  });
}

runRelayGuardConformance({
  describe,
  it,
  name: 'length-prefixed TCP socket (framedStreamTransport over node:net)',
  makeRelay: coreRelay({
    async start() {
      const waiting = [];
      const srv = net.createServer((sock) => { const next = waiting.shift(); if (next) next(sock); else sock.destroy(); });
      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      return { srv, waiting, port: srv.address().port };
    },
    async open({ client, version, server, extra }) {
      const accepted = new Promise((r) => extra.waiting.push(r));
      const sock = net.connect(extra.port, '127.0.0.1');
      await new Promise((resolve, reject) => { sock.once('connect', resolve); sock.once('error', reject); });
      const s = await accepted;
      server.serve(framedStreamTransport(s, { client }), { version }).catch(() => {});
      return framedSocketClient(sock);
    },
    async stop(extra) { extra.srv.closeAllConnections?.(); await new Promise((r) => extra.srv.close(r)); },
  }),
});
