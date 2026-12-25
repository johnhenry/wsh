// What a peer that has not logged in can make a host hold: a login is a few messages, so past 256 kB or 256 messages the connection is
// closed, a second Hello is refused, and a WebSocket message that is not finished counts as it comes in.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { WebSocket } from 'ws';
import { createWshServer } from '@johnhenry/wsh/server';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { encodeRecord, encodeStream, encodeTransportParameters, encodeVarint } from '../src/qmux.mjs';
import { frameEncode, FrameDecoder } from '../src/cbor.mjs';
import { hello, auth } from '../src/messages.mjs';
import { MSG } from '../src/messages.gen.mjs';
import { bindSocket } from '../src/server/socket.mjs';
import { QMuxConnection } from '../src/qmux-connection.mjs';

const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const HELLO = frameEncode(hello({ username: 'u' }));

describe('before the login', { timeout: 60_000 }, () => {
  let server; let url; let keyPair; let refused; 
  before(async () => {
    keyPair = await generateKeyPair(true);
    server = createWshServer({
      auth: { authorizedKeys: `${await exportPublicKeySSH(keyPair.publicKey)} u`, password: () => new Promise(() => {}) },
      onRefused: (r) => refused.push(r),
    });
    const { port } = await server.listen();
    url = `ws://127.0.0.1:${port}`;
  });
  after(() => server.close());

  /** A client that reads nothing, and its control stream. */
  async function raw() {
    refused = [];
    const c = new WebSocket(url);
    let closed = false; let offset = 0;
    c.on('close', () => { closed = true; });
    c.on('error', () => {});
    await new Promise((r) => c.on('open', r));
    const big = 2 ** 40;
    c.send(encodeRecord(encodeTransportParameters({ initial_max_data: big, initial_max_stream_data_bidi_local: big, initial_max_stream_data_bidi_remote: big, initial_max_streams_bidi: 100 })));
    return {
      c, get closed() { return closed; },
      put(data) { c.send(encodeRecord(encodeStream({ streamId: 0, offset, data, fin: false }))); offset += data.length; },
      /** Send with `step()` until the host closes it or `max` bytes went: how many went. */
      async flood(step, max = 20e6) {
        let sent = 0;
        while (!closed && c.readyState === 1 && sent < max) { sent += step(); while (c.bufferedAmount > 1e5 && c.readyState === 1) await tick(1); await tick(); }
        for (let i = 0; i < 100 && !closed; i++) await tick(10);
        return sent;
      },
    };
  }
  const repeat = (b, n) => { const out = new Uint8Array(b.length * n); for (let i = 0; i < n; i++) out.set(b, i * b.length); return out; };

  it('a second Hello is refused, and nothing after it is answered', async () => {
    refused = [];
    const got = [];
    const c = new WebSocket(url); c.binaryType = 'arraybuffer';
    const closed = new Promise((r) => c.on('close', r));
    await new Promise((r) => c.on('open', r));
    const q = new QMuxConnection({ isClient: true, send: (b) => c.readyState === 1 && c.send(b) });
    c.on('message', (d) => q.receiveBytes(new Uint8Array(d)));
    q.sendHandshake();
    const s = await q.openStream();
    const dec = new FrameDecoder();
    s.onData = (d) => got.push(...dec.feed(d).map((m) => m.type));
    await s.write(repeat(HELLO, 40));
    await Promise.race([closed, tick(5000)]);
    c.terminate();
    assert.deepEqual(got, [MSG.SERVER_HELLO, MSG.CHALLENGE, MSG.AUTH_FAIL]);
    assert.match(refused[0].detail, /second Hello/);
  });

  const floods = {
    'Hello messages': (t) => { const b = repeat(HELLO, 100); t.put(b); return b.length; },
    'small messages while a password is being checked': (t, first) => {
      if (first) { t.put(frameEncode(hello({ username: 'u', authMethod: 'password' }))); t.put(frameEncode(auth({ method: 'password', password: 'x' }))); }
      const b = repeat(frameEncode({ type: 1 }), 100); t.put(b); return b.length;
    },
    'a message that claims to be long': (t, first) => {
      const b = new Uint8Array(16_000); if (first) new DataView(b.buffer).setUint32(0, 12_000_000); t.put(b); return b.length;
    },
    'a record that never ends': (t, first) => { if (first) t.c.send(encodeVarint(2 ** 40)); t.c.send(new Uint8Array(16_000)); return 16_000; },
    'a WebSocket message that never ends': (t) => { t.c.send(new Uint8Array(16_000), { fin: false }); return 16_000; },
    'streams': (t) => {
      let n = 0;
      t.id ??= 4;
      for (let i = 0; i < 40; i++, t.id += 4) { const r = encodeRecord(encodeStream({ streamId: t.id, offset: 0, data: new Uint8Array(0), fin: true })); t.c.send(r); n += r.length; }
      return n;
    },
  };
  for (const [what, step] of Object.entries(floods)) {
    it(`${what}, without end: the connection is closed soon`, async () => {
      const t = await raw();
      t.c.pause();
      let first = true;
      const sent = await t.flood(() => { const n = step(t, first); first = false; return n; });
      t.c.resume();
      for (let i = 0; i < 200 && !t.closed; i++) await tick(10);
      assert.ok(t.closed, `still open after ${sent} bytes`);
      assert.ok(sent < 4e6, `closed after ${sent} bytes`); // what the network holds on the way is in it
      t.c.terminate();
    });
  }

  it('what comes in before the host has started is bounded too', () => {
    const on = {}; let closed = null;
    const socket = { readyState: 1, send() {}, close(code) { closed ??= code; }, on(t, f) { on[t] = f; } };
    void bindSocket(socket, new Promise(() => {}));
    let n = 0;
    for (; n < 10_000 && closed === null; n++) on.message(Buffer.alloc(10));
    assert.equal(closed, 1008);
    assert.ok(n > 1000 && n < 3000, String(n));
  });

  it('after the login none of it applies', async () => {
    refused = [];
    const client = new WshClient();
    await client.connect(url, { username: 'u', keyPair });
    try {
      for (let i = 0; i < 600; i++) await client.listRemoteSessions(); // more messages than a login may take
      const pad = 'x'.repeat(300_000); // and more bytes, in one
      await assert.rejects(client.openSession({ type: 'exec', command: pad }), /exec/);
      assert.deepEqual(refused, []);
    } finally { await client.disconnect(); }
  });
});
