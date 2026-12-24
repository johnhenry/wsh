// test/stream-conformance.test.mjs -- spec/stream.md (#359): the byte-stream kit of `@johnhenry/wsh/testing` over the three carriers this package has: a named
// endpoint of a memory host, the same through a sealed session, and a TCP connection dialled by the Node gateway. And the kit itself: every rule of the
// document has a case, a carrier that breaks a rule fails it, and what is not stated is not run.
import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { createMemoryHost } from '@johnhenry/wsh/memory';
import { generateKeyPair, exportPublicKeySSH, GATEWAY_CREDIT_WINDOW } from '@johnhenry/wsh';
import { runStreamConformance } from '@johnhenry/wsh/testing';
import { fixture, listen } from './gateway-fixture.mjs';

let keyPair; let line;
before(async () => { keyPair = await generateKeyPair(true); line = `${await exportPublicKeySSH(keyPair.publicKey)} u`; });

/** A client on a memory host whose only endpoint hands its side of the connection to the case. */
const memoryPair = (hostOptions) => async ({ halfCloseIdleMs }) => {
  const bound = halfCloseIdleMs === undefined ? {} : { gatewayHalfCloseIdleMs: halfCloseIdleMs };
  const far = Promise.withResolvers();
  const host = createMemoryHost({ auth: { authorizedKeys: line }, endpoints: { stream: (duplex) => { far.resolve(duplex); return duplex.closed.then(() => {}); } }, ...bound, ...hostOptions });
  const client = await host.connect({ username: 'u', keyPair, ...bound });
  if (hostOptions?.sealSession) assert.equal(client.sessionSealed, true, 'the session under test is sealed');
  const a = await client.openEndpoint('stream');
  return { a, b: await far.promise, async close() { await client.disconnect(); await host.close(); } };
};

const STATED = { window: GATEWAY_CREDIT_WINDOW, halfCloseIdleMs: 500, lossless: true };
runStreamConformance(memoryPair(), { describe, it, name: 'a memory host\'s named endpoint', ...STATED });
runStreamConformance(memoryPair({ hostKey: true, dataStreams: false, sealSession: 'require' }), { describe, it, name: 'a named endpoint through a sealed session', ...STATED });

/**
 * A net.Socket (made with `allowHalfOpen`) in the shape of a gateway connection. The write side is made by hand: the `close()` of the one `Duplex.toWeb`
 * makes settles only when the peer has finished too, so an application that waits for it before it reads the answer waits for ever.
 */
function socketDuplex(socket) {
  const { promise: closed, resolve } = Promise.withResolvers();
  socket.on('error', () => {}); // an error is followed by 'close'
  socket.on('close', () => resolve(undefined));
  const done = (run) => new Promise((ok, no) => { run((e) => (e ? no(e) : ok())); });
  const writable = new WritableStream({
    write: (chunk) => done((cb) => socket.write(chunk, cb)),
    close: () => done((cb) => socket.end(cb)),
    abort: () => { socket.destroy(); },
  });
  const readable = Readable.toWeb(socket);
  return { readable, writable, close: () => { socket.end(); }, destroy: () => { socket.destroy(); }, closed };
}

// No `window`: what the kernel holds for the origin's socket comes on top of the credit window (S7). No `lossless`: the far end here is a plain socket, which has
// no word for a release (S5.4); test/gateway-lossless-close.test.mjs has the releases between the two wsh ends.
runStreamConformance(async ({ halfCloseIdleMs }) => {
  const f = fixture();
  const far = Promise.withResolvers();
  const origin = net.createServer({ allowHalfOpen: true }, (socket) => far.resolve(socketDuplex(socket)));
  const port = await listen(origin);
  f.nets.push(origin);
  const { client } = await f.setup({ allow: [`127.0.0.1:${port}`], ...(halfCloseIdleMs === undefined ? {} : { halfCloseIdleMs }) });
  const a = await client.openTcp('127.0.0.1', port, halfCloseIdleMs === undefined ? {} : { halfCloseIdleMs });
  return { a, b: await far.promise, close: () => f.teardown() };
}, { describe, it, name: 'a TCP connection of the Node gateway', halfCloseIdleMs: 500 });

/** Two ends joined in this process, right except for what `flaw` breaks. */
function toyPair(flaw = {}) {
  const make = () => {
    const t = new TransformStream({ transform(chunk, c) { flaw.transform ? flaw.transform(chunk, c) : c.enqueue(chunk); } }, { highWaterMark: 0 }, { highWaterMark: 1 });
    return t;
  };
  const ab = make(); const ba = make();
  const end = (out, inn) => ({
    readable: inn.readable, writable: out.writable, closed: new Promise(() => {}),
    close() { void out.writable.close(); }, destroy() {},
  });
  return { a: end(ab, ba), b: end(ba, ab) };
}

/** Runs the kit with a runner that only collects; returns the cases by title. */
function collect(makePair, options = {}) {
  const cases = new Map();
  runStreamConformance(makePair, { describe: (_n, fn) => fn(), it: (title, fn) => cases.set(title, fn), name: 'x', ...options });
  return cases;
}
const find = (cases, start) => [...cases].find(([title]) => title.startsWith(start))[1];

describe('the kit itself', () => {
  const document = readFileSync(new URL('../spec/stream.md', import.meta.url), 'utf8');
  const rules = [...document.matchAll(/^- \*\*(S\d+\.\d+)\*\*/gm)].map((m) => m[1]);

  it('has a case for every numbered rule, and names no rule that does not exist', () => {
    const named = new Set([...collect(() => {}, STATED).keys()].flatMap((title) => title.match(/S\d+\.\d+/g)));
    // S5.4 is about when `lossless` may be true at all: the kit takes the statement and holds the carrier to it.
    assert.deepEqual([...named].sort(), rules.filter((r) => r !== 'S5.4').sort());
  });

  it('runs an optional group only when the carrier states it', () => {
    const groups = (options) => [...new Set([...collect(() => {}, options).keys()].map((t) => t.slice(0, 2)))].sort().join(' ');
    assert.equal(groups({}), 'S1 S2 S3 S4');
    assert.equal(groups({ lossless: true }), 'S1 S2 S3 S4 S5');
    assert.equal(groups({ halfCloseIdleMs: 100 }), 'S1 S2 S3 S4 S6');
    assert.equal(groups({ window: 1000 }), 'S1 S2 S3 S4 S7');
  });

  it('passes a carrier that is right, and fails one that changes, loses or repeats bytes', async () => {
    const s1 = (flaw) => find(collect(async () => toyPair(flaw)), 'S1.1')();
    await s1();
    const nth = (fn) => { let n = 0; return { transform: (chunk, c) => { if (++n === 4) fn(chunk, c); else c.enqueue(chunk); } }; };
    await assert.rejects(s1(nth(() => {})), /stream conformance: . (read a wrong byte|saw the end)|bytes . read/);
    await assert.rejects(s1(nth((chunk, c) => { c.enqueue(chunk); c.enqueue(chunk); })), /stream conformance/);
    await assert.rejects(s1(nth((chunk, c) => { const x = chunk.slice(); x[0] ^= 1; c.enqueue(x); })), /read a wrong byte/);
  });

  it('fails a carrier that lets a writer run past the window it stated', async () => {
    const eager = async () => {
      const { readable, writable } = new TransformStream({}, { highWaterMark: 1000 }, { highWaterMark: 1000 });
      const never = new Promise(() => {});
      const end = { readable, writable, closed: never, close() {}, destroy() {} };
      return { a: end, b: end };
    };
    await assert.rejects(find(collect(eager, { window: 4096 }), 'S7.1')(), /were let through with nothing read; the window is 4096/);
  });

  it('refuses options it cannot use', () => {
    assert.throws(() => runStreamConformance(null, { describe, it, name: 'x' }), TypeError);
    for (const bad of [{ window: 0 }, { window: 1.5 }, { halfCloseIdleMs: 0 }, { halfCloseIdleMs: -1 }]) assert.throws(() => collect(() => {}, bad), TypeError);
  });
});
