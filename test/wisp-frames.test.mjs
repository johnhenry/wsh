// test/wisp-frames.test.mjs -- the Wisp frames (browsermesh #490): the bytes the protocol's text gives, what is refused, and
// both directions against wisp-js's own packet classes (a development dependency only; its code is run, never copied).
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { packet, extensions as wispJsExtensions } from '@mercuryworkshop/wisp-js/client';
import {
  WISP_FRAME, WISP_STREAM, WISP_EXTENSION, WISP_CLOSE, WispFrameError, parseWispFrame, encodeWispConnect, encodeWispData,
  encodeWispContinue, encodeWispClose, encodeWispInfo, loadWispCodec,
} from '../src/wisp.mjs';

const u8 = (...b) => Uint8Array.from(b);
const { WispPacket, WispBuffer, ConnectPayload, DataPayload, ContinuePayload, ClosePayload, InfoPayload, packet_types: T } = packet;
const theirs = (type, stream_id, payload) => new WispPacket({ type, stream_id, payload }).serialize().bytes;
const readByThem = (bytes) => WispPacket.parse_all(new WispBuffer(new Uint8Array(bytes)));

describe('the bytes of each frame', () => {
  it('as the protocol lays them out, little-endian', () => {
    assert.deepEqual(encodeWispConnect(0x04030201, WISP_STREAM.TCP, 443, 'a.io'), u8(1, 1, 2, 3, 4, 1, 0xbb, 1, 0x61, 0x2e, 0x69, 0x6f));
    assert.deepEqual(encodeWispData(7, u8(9, 8)), u8(2, 7, 0, 0, 0, 9, 8));
    assert.deepEqual(encodeWispContinue(0, 0x01020304), u8(3, 0, 0, 0, 0, 4, 3, 2, 1));
    assert.deepEqual(encodeWispClose(0xffffffff, WISP_CLOSE.hostBlocked), u8(4, 255, 255, 255, 255, 0x48));
    assert.deepEqual(encodeWispInfo({ extensions: [{ id: WISP_EXTENSION.UDP }, { id: 9, payload: u8(5) }] }), u8(5, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 9, 1, 0, 0, 0, 5));
    assert.deepEqual(encodeWispInfo(), u8(5, 0, 0, 0, 0, 2, 0));
  });

  it('a value that does not fit its field is a TypeError, not a wrapped number', () => {
    for (const bad of [() => encodeWispContinue(1, -1), () => encodeWispContinue(1, 2 ** 32), () => encodeWispClose(-1, 1), () => encodeWispClose(1, 256), () => encodeWispConnect(1, 1, 65536, 'a'), () => encodeWispData(1.5, u8())]) {
      assert.throws(bad, TypeError);
    }
  });
});

it('bytes given as an ArrayBuffer or another view are the bytes sent, never zeros', () => {
  assert.deepEqual(encodeWispData(1, u8(7, 8).buffer), u8(2, 1, 0, 0, 0, 7, 8));
  assert.deepEqual(encodeWispData(1, new DataView(u8(6, 7, 8).buffer, 1)), u8(2, 1, 0, 0, 0, 7, 8));
  assert.deepEqual(encodeWispInfo({ extensions: [{ id: 9, payload: u8(5).buffer }] }), encodeWispInfo({ extensions: [{ id: 9, payload: u8(5) }] }));
  assert.throws(() => encodeWispData(1, { byteLength: 3 }), TypeError);
});

describe('reading', () => {
  it('reads a frame anywhere in a larger buffer; DATA is a view, not a copy', () => {
    const buffer = Buffer.concat([Buffer.from([99, 99]), encodeWispData(3, u8(1, 2, 3)), Buffer.from([99])]);
    const f = parseWispFrame(buffer.subarray(2, buffer.length - 1));
    assert.deepEqual({ type: f.type, streamId: f.streamId, data: [...f.data] }, { type: WISP_FRAME.DATA, streamId: 3, data: [1, 2, 3] });
    buffer[7] = 42;
    assert.equal(f.data[0], 42);
    assert.equal(parseWispFrame(encodeWispClose(3, 2).buffer).reason, 2, 'an ArrayBuffer too');
  });

  it('refuses what is not a frame', () => {
    const bad = [
      [], [2, 1, 0, 0], [0, 1, 0, 0, 0], [6, 1, 0, 0, 0], [1, 1, 0, 0, 0, 1, 80], [3, 1, 0, 0, 0, 1, 0, 0], [4, 1, 0, 0, 0], [5, 0, 0, 0, 0, 2],
      [5, 0, 0, 0, 0, 2, 0, 1], [5, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0], [5, 0, 0, 0, 0, 2, 0, 1, 2, 0, 0, 0, 7], [5, 0, 0, 0, 0, 2, 0, 1, 0xff, 0xff, 0xff, 0xff],
    ];
    for (const b of bad) assert.throws(() => parseWispFrame(u8(...b)), WispFrameError, JSON.stringify(b));
    assert.throws(() => parseWispFrame('text'), TypeError);
  });

  it('a host that is not clean UTF-8, or starts with a byte order mark, reads as it was sent', () => {
    assert.equal(parseWispFrame(u8(1, 1, 0, 0, 0, 1, 80, 0, 0xff, 0x61)).host, '\ufffda');
    assert.equal(parseWispFrame(u8(1, 1, 0, 0, 0, 1, 80, 0, 0xef, 0xbb, 0xbf, 0x61)).host, '\ufeffa');
    assert.equal(parseWispFrame(u8(1, 1, 0, 0, 0, 1, 80, 0)).host, '');
  });
});

describe('the vectors the Rust codec runs too (spec/wisp-frames.vectors.json, #368)', () => {
  const vectors = JSON.parse(readFileSync(new URL('../spec/wisp-frames.vectors.json', import.meta.url), 'utf8'));
  const hex = (b) => Buffer.from(b).toString('hex');
  const NAMES = Object.fromEntries(Object.entries(WISP_FRAME).map(([name, type]) => [type, name.toLowerCase()]));
  const plain = (f) => ({
    ...f,
    type: NAMES[f.type],
    ...(f.data && { data: hex(f.data) }),
    ...(f.extensions && { extensions: f.extensions.map((e) => ({ id: e.id, payload: hex(e.payload) })) }),
  });
  const write = {
    connect: (f) => encodeWispConnect(f.streamId, f.streamType, f.port, f.host),
    data: (f) => encodeWispData(f.streamId, f.data),
    continue: (f) => encodeWispContinue(f.streamId, f.remaining),
    close: (f) => encodeWispClose(f.streamId, f.reason),
    info: (f) => encodeWispInfo(f),
  };
  for (const { name, hex: text, frame, canonical = true } of vectors.frames) {
    it(name, () => {
      const read = parseWispFrame(Buffer.from(text, 'hex'));
      assert.deepEqual(plain(read), frame);
      if (canonical) assert.equal(hex(write[frame.type](read)), text);
    });
  }
  for (const { name, hex: text } of vectors.refused) {
    it(`refused: ${name}`, () => assert.throws(() => parseWispFrame(Buffer.from(text, 'hex')), WispFrameError));
  }
});

describe('interoperability with wisp-js', () => {
  it('wisp-js reads every frame written here', () => {
    const c = readByThem(encodeWispConnect(77, WISP_STREAM.UDP, 5353, 'höst.example'));
    assert.deepEqual([c.type, c.stream_id, c.payload.stream_type, c.payload.port, c.payload.hostname], [T.CONNECT, 77, 2, 5353, 'höst.example']);
    assert.deepEqual([...readByThem(encodeWispData(78, u8(1, 2, 3))).payload.data.bytes], [1, 2, 3]);
    assert.equal(readByThem(encodeWispContinue(79, 4_000_000_000)).payload.buffer_remaining, 4_000_000_000);
    assert.equal(readByThem(encodeWispClose(80, 0x49)).payload.reason, 0x49);
    const info = readByThem(encodeWispInfo({ extensions: [{ id: WISP_EXTENSION.UDP }] }));
    assert.deepEqual([info.payload.major_ver, info.payload.minor_ver], [2, 0]);
    const parsed = wispJsExtensions.parse_extensions(info.payload.extensions, [new wispJsExtensions.UDPExtension({ client_config: {} })], 'server');
    assert.equal(parsed.length, 1);
  });

  it('every frame wisp-js writes is read here, with the same bytes written here', () => {
    const connect = theirs(T.CONNECT, 5, new ConnectPayload({ stream_type: 1, port: 443, hostname: 'example.com' }));
    assert.deepEqual(parseWispFrame(connect), { type: 1, streamId: 5, streamType: 1, port: 443, host: 'example.com' });
    assert.deepEqual(new Uint8Array(connect), encodeWispConnect(5, 1, 443, 'example.com'));
    assert.deepEqual(new Uint8Array(theirs(T.DATA, 6, new DataPayload({ data: new WispBuffer(u8(4, 5)) }))), encodeWispData(6, u8(4, 5)));
    assert.deepEqual(new Uint8Array(theirs(T.CONTINUE, 7, new ContinuePayload({ buffer_remaining: 128 }))), encodeWispContinue(7, 128));
    assert.deepEqual(new Uint8Array(theirs(T.CLOSE, 8, new ClosePayload({ reason: 0x81 }))), encodeWispClose(8, 0x81));
    const ext = wispJsExtensions.serialize_extensions([new wispJsExtensions.UDPExtension({ client_config: {} })]);
    const info = theirs(T.INFO, 0, new InfoPayload({ major_ver: 2, minor_ver: 0, extensions: ext }));
    assert.deepEqual(new Uint8Array(info), encodeWispInfo({ extensions: [{ id: WISP_EXTENSION.UDP }] }));
  });

  it('for random bytes the two readers agree on what is a frame (but for a host\'s byte order mark, and INFO extensions, which wisp-js reads later)', () => {
    let seed = 11;
    const rand = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >>> 8) % n; };
    let read = 0;
    for (let i = 0; i < 5000; i++) {
      const bytes = Uint8Array.from({ length: rand(16) }, (_, at) => (at === 0 ? rand(7) : rand(256)));
      if (bytes[0] === WISP_FRAME.INFO && bytes.byteLength > 7) continue;
      let a = null; let b = null;
      try { a = parseWispFrame(bytes); } catch (e) { assert.ok(e instanceof WispFrameError); }
      try { b = readByThem(bytes); } catch { /* not a frame to wisp-js */ }
      assert.equal(a !== null, b !== null, `[${bytes}]`);
      if (!a) continue;
      read++;
      assert.deepEqual([a.type, a.streamId], [b.type, b.stream_id]);
      if (a.type === WISP_FRAME.CONNECT) assert.deepEqual([a.streamType, a.port, a.host], [b.payload.stream_type, b.payload.port, b.payload.hostname]);
      if (a.type === WISP_FRAME.CONTINUE) assert.equal(a.remaining, b.payload.buffer_remaining);
      if (a.type === WISP_FRAME.CLOSE) assert.equal(a.reason, b.payload.reason);
    }
    assert.ok(read > 1000, String(read));
  });

  it('loadWispCodec still loads wisp-js\'s codec', async () => {
    const codec = await loadWispCodec();
    assert.equal(codec.packet.WispPacket, WispPacket);
    assert.equal(codec.extensions, wispJsExtensions);
  });
});

it('the core and the relay serve a stream with no package installed for the frames', () => {
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('./helpers/wisp-without-wisp-js.mjs', import.meta.url))], { encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), 'v1 echoed, v2 echoed, wisp-js never loaded');
});
