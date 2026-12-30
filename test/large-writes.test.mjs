// One write of any size arrives (#476): it goes out in pieces that every receiver takes, in order, with no other write in between.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { WshSession } from '../src/session.mjs';
import { generateKeyPair, exportPublicKeyRaw } from '../src/index.mjs';
import { createMemoryHost } from '../src/memory-host.mjs';
import { QMuxConnection } from '../src/qmux-connection.mjs';
import { CHUNK_HARD_CAP_BYTES, inPieces } from '../src/stream-frame.mjs';
import { MSG } from '../src/messages.gen.mjs';

const data = Uint8Array.from({ length: 1_000_000 }, (_, i) => i % 251);
const newKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

/** Everything `session` gets, once `n` bytes are there. */
function received(session, n) {
  const got = []; let size = 0;
  return new Promise((resolve, reject) => {
    session.onData = (d) => { got.push(d); size += d.byteLength; if (size >= n) resolve(Buffer.concat(got)); };
    session.onClose = () => reject(new Error(`closed after ${size} bytes`));
  });
}

describe('one large write', () => {
  it('is cut without a copy, and no bytes are one piece', () => {
    assert.deepEqual(inPieces(new Uint8Array(0)).map((p) => p.byteLength), [0]);
    assert.deepEqual(inPieces(new Uint8Array(65_536)).map((p) => p.byteLength), [65_536]);
    assert.deepEqual(inPieces(new Uint8Array(65_537)).map((p) => p.byteLength), [65_536, 1]);
    assert.deepEqual([...inPieces(new Uint16Array([1, 2]))[0]], [...new Uint8Array(new Uint16Array([1, 2]).buffer)]);
  });

  for (const coalesce of [undefined, false, { maxBytes: 300_000 }]) {
    it(`arrives on an encrypted stream (coalesce: ${JSON.stringify(coalesce)})`, async () => {
      const key = await newKey();
      const ends = ['initiator', 'responder'].map(() => new WshSession({ sendControl: async () => {} }, 1, {}, 'exec', { dataMode: 'stream', sessionId: 's' }));
      const [ab, ba] = [new TransformStream(), new TransformStream()];
      ends[0]._bind(ba.readable, ab.writable);
      ends[1]._bind(ab.readable, ba.writable);
      ends[0].enableE2E(key, { role: 'initiator', coalesce });
      ends[1].enableE2E(key, { role: 'responder', coalesce });
      for (const [from, to] of [ends, ends.toReversed()]) {
        const all = received(to, data.length + 4);
        await Promise.all([from.write(data), from.write('next')]);
        const got = await all;
        assert.ok(got.subarray(0, data.length).equals(data));
        assert.equal(got.subarray(data.length).toString(), 'next');
      }
    });
  }

  for (const seal of [false, true]) {
    it(`arrives in messages of 64 KiB on ${seal ? 'an encrypted' : 'a'} session without a data stream`, async () => {
      const wire = [];
      const make = () => {
        const s = new WshSession({ sendControl: async () => {} }, 1, {}, 'exec', { dataMode: 'virtual', sessionId: 's' });
        s._activateVirtual(async (m) => { wire.push(m); });
        return s;
      };
      const [a, b] = [make(), make()];
      if (seal) {
        const key = await newKey();
        a.enableE2E(key, { role: 'initiator' });
        b.enableE2E(key, { role: 'responder' });
      }
      await Promise.all([a.write(data), a.write('next')]);
      assert.equal(wire.length, Math.ceil(data.length / CHUNK_HARD_CAP_BYTES) + 1);
      assert.ok(wire.every((m) => m.type === (seal ? MSG.ENCRYPTED_FRAME : MSG.SESSION_DATA)));
      const all = received(b, data.length + 4);
      for (const m of wire) b._handleControlMessage(m);
      const got = await all;
      assert.ok(got.subarray(0, data.length).equals(data));
      assert.equal(got.subarray(data.length).toString(), 'next');
    });
  }

  it('that fills the window of a stream goes out over WebSocket in messages well below 1 MiB', async () => {
    let client; let server; let largest = 0;
    client = new QMuxConnection({ isClient: true, send: (b) => { largest = Math.max(largest, b.byteLength); setTimeout(() => server.receiveBytes(b), 0); } });
    server = new QMuxConnection({ isClient: false, send: (b) => setTimeout(() => client.receiveBytes(b), 0) });
    const got = []; let size = 0;
    const all = new Promise((resolve) => {
      server.onStreamOpen = (s) => { s.onData = (d) => { got.push(d); size += d.byteLength; if (size === 3 * data.length) resolve(); }; };
    });
    client.sendHandshake(); server.sendHandshake();
    const stream = await client.openStream();
    await stream.write(Buffer.concat([data, data, data]));
    await all;
    assert.ok(Buffer.concat(got).equals(Buffer.concat([data, data, data])));
    assert.ok(largest <= 65_536 + 64, String(largest));
  });

  it('of a command on the host arrives in several messages', async () => {
    const keyPair = await generateKeyPair(true);
    const host = createMemoryHost({
      dataStreams: false,
      auth: { authorizedKeys: [await exportPublicKeyRaw(keyPair.publicKey)] },
      exec: async (_command, io) => { await io.write(data); await io.write('next'); return 0; },
    });
    const client = await host.connect({ username: 'u', keyPair });
    let largest = 0;
    client.addControlListener((m) => { if (m.type === MSG.SESSION_DATA) largest = Math.max(largest, m.data.byteLength); });
    const session = await client.openSession({ type: 'exec', command: 'x' });
    const got = await received(session, data.length + 4);
    assert.ok(got.subarray(0, data.length).equals(data));
    assert.equal(got.subarray(data.length).toString(), 'next');
    assert.equal(largest, CHUNK_HARD_CAP_BYTES);
    await client.disconnect();
    await host.close();
  });
});
