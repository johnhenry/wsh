/**
 * The Wisp protocol's frames (https://github.com/MercuryWorkshop/wisp-protocol, versions 1 and 2), read and written here with
 * no dependency. Written from the protocol's text; no implementation's code is in it. Interoperability with wisp-js, both ways,
 * is a test (test/wisp-frames.test.mjs, test/wisp-session.test.mjs), not a dependency.
 *
 * A frame is `type (u8) | stream id (u32) | payload`, every number little-endian:
 *   CONNECT  0x01  stream type (u8: 0x01 TCP, 0x02 UDP) | port (u16) | host (UTF-8, the rest)
 *   DATA     0x02  the bytes
 *   CONTINUE 0x03  DATA frames the receiver may send on that stream before the next CONTINUE (u32)
 *   CLOSE    0x04  reason (u8)
 *   INFO     0x05  version 2 only: major (u8) | minor (u8) | extensions, each id (u8) | length (u32) | that many bytes
 *
 * Pure: no Node import, no `Buffer`.
 */

/** The frame types. */
export const WISP_FRAME = Object.freeze({ CONNECT: 0x01, DATA: 0x02, CONTINUE: 0x03, CLOSE: 0x04, INFO: 0x05 });
/** The stream types a CONNECT names. */
export const WISP_STREAM = Object.freeze({ TCP: 0x01, UDP: 0x02 });
/** The version 2 extension ids the protocol defines. The session here offers UDP only. */
export const WISP_EXTENSION = Object.freeze({ UDP: 0x01, PASSWORD: 0x02, KEY: 0x03, MOTD: 0x04, STREAM_OPEN: 0x05 });

/** Bytes before a frame's payload: a DATA frame carries this many less than the carrier's largest message. */
export const WISP_HEADER_BYTES = 5;
const CONNECT_FIXED = 3;
const EXTENSION_HEAD = 5;

/** Bytes that are not a Wisp frame. */
export class WispFrameError extends Error {
  constructor(message) {
    super(`not a Wisp frame: ${message}`);
    this.name = 'WispFrameError';
  }
}

const encoder = new TextEncoder();
// Not fatal: a host that is not clean UTF-8 is a bad host (CLOSE 0x41 for that stream), not a broken connection. A leading byte
// order mark is kept, so the host reads as it was sent; the guard normalizes it.
const decoder = new TextDecoder('utf-8', { ignoreBOM: true });

function uint(value, max, what) {
  if (!Number.isInteger(value) || value < 0 || value > max) throw new TypeError(`${what} must be an integer from 0 to ${max}`);
  return value;
}

/** The bytes of a view or an ArrayBuffer; `Uint8Array.set` would take an ArrayBuffer for an empty list and leave zeros. */
function bytesOf(data, who) {
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  throw new TypeError(`${who}: a Uint8Array (or an ArrayBuffer) is required`);
}

function start(type, streamId, size) {
  const out = new Uint8Array(WISP_HEADER_BYTES + size);
  const view = new DataView(out.buffer);
  view.setUint8(0, type);
  view.setUint32(1, uint(streamId, 0xffffffff, 'a stream id'), true);
  return { out, view };
}

/** A CONNECT frame: open `streamId` to `host:port`. */
export function encodeWispConnect(streamId, streamType, port, host) {
  const name = encoder.encode(host);
  const { out, view } = start(WISP_FRAME.CONNECT, streamId, CONNECT_FIXED + name.byteLength);
  view.setUint8(5, uint(streamType, 0xff, 'a stream type'));
  view.setUint16(6, uint(port, 0xffff, 'a port'), true);
  out.set(name, 8);
  return out;
}

/** A DATA frame; `bytes` are copied into it. */
export function encodeWispData(streamId, bytes) {
  const { out } = start(WISP_FRAME.DATA, streamId, bytes.byteLength);
  out.set(bytesOf(bytes, 'encodeWispData'), WISP_HEADER_BYTES);
  return out;
}

/** A CONTINUE frame: `remaining` more DATA frames may be sent on `streamId` (0: the first grant of every stream). */
export function encodeWispContinue(streamId, remaining) {
  const { out, view } = start(WISP_FRAME.CONTINUE, streamId, 4);
  view.setUint32(5, uint(remaining, 0xffffffff, 'the frames remaining'), true);
  return out;
}

/** A CLOSE frame; `reason` is one of WISP_CLOSE. */
export function encodeWispClose(streamId, reason) {
  const { out, view } = start(WISP_FRAME.CLOSE, streamId, 1);
  view.setUint8(5, uint(reason, 0xff, 'a close reason'));
  return out;
}

/**
 * An INFO frame (version 2, on stream 0).
 * @param {{ major?: number, minor?: number, extensions?: Array<{ id: number, payload?: Uint8Array }> }} [info]
 */
export function encodeWispInfo({ major = 2, minor = 0, extensions = [] } = {}) {
  const size = extensions.reduce((n, e) => n + EXTENSION_HEAD + (e.payload?.byteLength ?? 0), 0);
  const { out, view } = start(WISP_FRAME.INFO, 0, 2 + size);
  view.setUint8(5, uint(major, 0xff, 'a major version'));
  view.setUint8(6, uint(minor, 0xff, 'a minor version'));
  let at = 7;
  for (const { id, payload } of extensions) {
    const length = payload?.byteLength ?? 0;
    view.setUint8(at, uint(id, 0xff, 'an extension id'));
    view.setUint32(at + 1, length, true);
    if (length) out.set(bytesOf(payload, 'encodeWispInfo'), at + EXTENSION_HEAD);
    at += EXTENSION_HEAD + length;
  }
  return out;
}

/**
 * One frame, read. Throws a WispFrameError for bytes too short for their type, an unknown type, or an INFO whose extensions do
 * not fit in it. Bytes after a CONTINUE's or a CLOSE's fields are ignored. `data` (DATA) and an extension's `payload` are views
 * into `frame`: copy what you keep past this call if the carrier reuses its buffer.
 */
export function parseWispFrame(frame) {
  const bytes = bytesOf(frame, 'parseWispFrame');
  if (bytes.byteLength < WISP_HEADER_BYTES) throw new WispFrameError('shorter than its header');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = view.getUint8(0);
  const streamId = view.getUint32(1, true);
  const size = bytes.byteLength - WISP_HEADER_BYTES;
  const need = (n, name) => { if (size < n) throw new WispFrameError(`a ${name} of ${size} payload bytes`); };
  switch (type) {
    case WISP_FRAME.CONNECT:
      need(CONNECT_FIXED, 'CONNECT');
      return { type, streamId, streamType: view.getUint8(5), port: view.getUint16(6, true), host: decoder.decode(bytes.subarray(8)) };
    case WISP_FRAME.DATA:
      return { type, streamId, data: bytes.subarray(WISP_HEADER_BYTES) };
    case WISP_FRAME.CONTINUE:
      need(4, 'CONTINUE');
      return { type, streamId, remaining: view.getUint32(5, true) };
    case WISP_FRAME.CLOSE:
      need(1, 'CLOSE');
      return { type, streamId, reason: view.getUint8(5) };
    case WISP_FRAME.INFO: {
      need(2, 'INFO');
      const extensions = [];
      let at = 7;
      while (at < bytes.byteLength) {
        const left = bytes.byteLength - at - EXTENSION_HEAD;
        const length = left < 0 ? 0 : view.getUint32(at + 1, true);
        if (left < 0 || left < length) throw new WispFrameError('an INFO extension longer than the frame');
        extensions.push({ id: view.getUint8(at), payload: bytes.subarray(at + EXTENSION_HEAD, at + EXTENSION_HEAD + length) });
        at += EXTENSION_HEAD + length;
      }
      return { type, streamId, major: view.getUint8(5), minor: view.getUint8(6), extensions };
    }
    default:
      throw new WispFrameError(`type 0x${type.toString(16)}`);
  }
}
