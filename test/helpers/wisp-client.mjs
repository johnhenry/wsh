// test/helpers/wisp-client.mjs -- a minimal Wisp client for the relay tests (wsh #362), written against the protocol
// (https://github.com/MercuryWorkshop/wisp-protocol): one WebSocket, packets of [type u8][stream id u32 LE][payload].
// Nothing here comes from the relay under test, so a test sees exactly the bytes a page's Wisp client would.
import { WebSocket } from 'ws';

export const T = { CONNECT: 0x01, DATA: 0x02, CONTINUE: 0x03, CLOSE: 0x04, INFO: 0x05 };

function packet(type, id, payload) {
  const b = Buffer.alloc(5 + payload.length);
  b[0] = type;
  b.writeUInt32LE(id, 1);
  Buffer.from(payload).copy(b, 5);
  return b;
}

/**
 * Open a Wisp connection. Resolves with the client, or rejects with `{ status }` when the upgrade is refused.
 * `v2: true` offers a subprotocol (as wisp v2 clients do) and answers the server's INFO.
 */
export function openWisp(url, { origin, v2 = false } = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, v2 ? ['wisp-v2'] : [], origin ? { origin } : {});
    const packets = [];
    const waiters = [];
    let closed = null;
    const closeWaiters = [];
    ws.on('message', (data) => {
      const b = Buffer.from(data);
      const p = { type: b[0], id: b.readUInt32LE(1), payload: b.subarray(5) };
      if (p.type === T.CLOSE) p.reason = p.payload[0];
      if (v2 && p.type === T.INFO) {
        p.extensions = [];
        for (let i = 2; i + 5 <= p.payload.length;) { const id = p.payload[i]; const len = p.payload.readUInt32LE(i + 1); p.extensions.push(id); i += 5 + len; }
        ws.send(packet(T.INFO, 0, [2, 0]));
      }
      packets.push(p);
      for (const w of [...waiters]) if (w.pred(p)) { waiters.splice(waiters.indexOf(w), 1); w.resolve(p); }
    });
    ws.on('close', (code, reason) => { closed = { code, reason: String(reason) }; for (const w of closeWaiters.splice(0)) w(closed); for (const w of waiters.splice(0)) w.reject(new Error(`closed (${code})`)); });
    ws.on('unexpected-response', (_req, res) => { reject(Object.assign(new Error(`upgrade refused: ${res.statusCode}`), { status: res.statusCode })); res.resume(); });
    ws.on('error', (e) => reject(e));
    const client = {
      ws,
      packets,
      /** The first packet (already received or to come) matching `pred`. */
      next(pred, timeoutMs = 5000) {
        const seen = packets.find(pred);
        if (seen) return Promise.resolve(seen);
        return new Promise((res, rej) => {
          const w = { pred, resolve: (p) => { clearTimeout(t); res(p); }, reject: (e) => { clearTimeout(t); rej(e); } };
          const t = setTimeout(() => { waiters.splice(waiters.indexOf(w), 1); rej(new Error('no such packet in time')); }, timeoutMs);
          waiters.push(w);
        });
      },
      connect(id, host, port, type = 0x01) {
        const name = Buffer.from(host, 'utf8');
        const p = Buffer.alloc(3 + name.length);
        p[0] = type;
        p.writeUInt16LE(port, 1);
        name.copy(p, 3);
        ws.send(packet(T.CONNECT, id, p));
      },
      data(id, bytes) { ws.send(packet(T.DATA, id, Buffer.from(bytes))); },
      close(id, reason = 0x02) { ws.send(packet(T.CLOSE, id, [reason])); },
      /** The CLOSE the server sent for stream `id`. */
      closeOf(id, timeoutMs) { return client.next((p) => p.type === T.CLOSE && p.id === id, timeoutMs); },
      /** All DATA bytes for stream `id` until they add up to `length`. */
      async read(id, length, timeoutMs = 5000) {
        const deadline = Date.now() + timeoutMs;
        for (;;) {
          const got = Buffer.concat(packets.filter((p) => p.type === T.DATA && p.id === id).map((p) => p.payload));
          if (got.length >= length) return got;
          if (Date.now() > deadline) throw new Error(`read ${got.length} of ${length} bytes`);
          await new Promise((r) => setTimeout(r, 10));
        }
      },
      closed() { return closed ? Promise.resolve(closed) : new Promise((r) => closeWaiters.push(r)); },
      end() { try { ws.terminate(); } catch { /* gone */ } },
    };
    ws.on('open', () => resolve(client));
  });
}
