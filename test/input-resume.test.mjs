// test/input-resume.test.mjs -- terminal input in flight when the socket drops (#384).
//
// The host counts the input bytes it passed to the process per writer and says so in the Presence that answers a Resume
// (`input_seq`); the client keeps recent input and sends again exactly what is missing. A TCP proxy between the two stands in
// for the dying link: it can discard what the client sends, hold it back, or cut the connection.
import { describe, it, before, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createWshServer } from '@johnhenry/wsh/server';
import { WshClient, generateKeyPair, exportPublicKeySSH, MSG } from '@johnhenry/wsh';
import { WebSocketTransport } from '../src/transport-ws.mjs';
import { InputLog } from '../src/input-log.mjs';

const dec = new TextDecoder();
const enc = new TextEncoder();
const FEATURE = 'input-resume';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 5000) {
  const t0 = Date.now();
  for (;;) {
    const v = await cond();
    if (v) return v;
    if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${typeof what === 'function' ? what() : what}`);
    await sleep(5);
  }
}

/** A link that can go bad. `mode`: 'pass' | 'discard' (client bytes vanish) | 'hold' (client bytes wait for `release()`). */
async function lossyLink(port) {
  const link = { mode: 'pass', held: [], sockets: [] };
  const server = net.createServer((c) => {
    const up = net.connect(port, '127.0.0.1');
    link.sockets.push(c, up);
    c.on('data', (d) => {
      if (link.mode === 'pass') up.write(d);
      else if (link.mode === 'hold') link.held.push(d);
    });
    up.on('data', (d) => { if (!c.destroyed) c.write(d); });
    c.on('close', () => { if (link.mode !== 'hold') up.destroy(); });
    up.on('close', () => c.destroy());
    c.on('error', () => {});
    up.on('error', () => {});
    link.release = () => { for (const d of link.held.splice(0)) up.write(d); };
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  link.url = `ws://127.0.0.1:${server.address().port}`;
  link.cut = () => { for (const s of link.sockets) s.destroy(); };
  link.close = () => { link.cut(); server.close(); };
  return link;
}

/** A transport that can pretend to be older than it is, and records what was sent. */
class Tap extends WebSocketTransport {
  sent = [];
  constructor({ hideFeature = false } = {}) { super(); this.hideFeature = hideFeature; }
  async sendControl(msg) { this.sent.push(msg); return super.sendControl(msg); }
  _emitControl(msg) {
    if (this.hideFeature && msg.type === MSG.SERVER_HELLO) msg.features = msg.features.filter((f) => f !== FEATURE);
    return super._emitControl(msg);
  }
}

describe('input across a resume (#384)', () => {
  let key; let authorizedKeys;
  const cleanup = [];

  before(async () => {
    key = await generateKeyPair(true);
    authorizedKeys = `${await exportPublicKeySSH(key.publicKey)} a\n`;
  });
  afterEach(async () => { for (const f of cleanup.splice(0).reverse()) await f(); });

  /** A host whose one program records every line it is given, and echoes it. */
  async function start(sessions = {}) {
    const got = { bytes: '', get lines() { return this.bytes.split('\n').slice(0, -1); } };
    const feed = (d, out) => { const t = dec.decode(d); got.bytes += t; out(enc.encode(t)); };
    const server = createWshServer({
      auth: { authorizedKeys }, sessions,
      exec: (command, io) => new Promise((resolve) => {
        io.onInput((d) => feed(d, (b) => io.write(b)));
        io.signal.addEventListener('abort', () => resolve(0));
      }),
      pty: {
        shell: 'sh',
        spawn() {
          let out = () => {}; let exit = () => {};
          return { onData: (cb) => { out = cb; }, onExit: (cb) => { exit = cb; }, write: (d) => feed(d, (b) => out(b)), resize() {}, kill: () => exit({ exitCode: 0 }) };
        },
      },
    });
    const { port } = await server.listen();
    cleanup.push(() => server.close());
    return { got, port, link: async () => { const l = await lossyLink(port); cleanup.push(() => l.close()); return l; } };
  }

  async function connect(url, { hideFeature, ...options } = {}) {
    const transport = new Tap({ hideFeature });
    const client = new WshClient({ transportFactories: { ws: () => transport }, ...options });
    await client.connect(url, { username: 'alice', keyPair: key, transport: 'ws' });
    cleanup.push(() => client.disconnect().catch(() => {}));
    return { client, transport };
  }

  const resume = async (host, s, options, clientOptions) => {
    const link = await host.link();
    const c = await connect(link.url, clientOptions);
    const presence = await c.client.resumeSession(s.sessionId, s.resumeToken, { lastSeq: s.seq, ...options });
    return { ...c, link, presence, session: presence.session };
  };
  const has = (host, line) => until(() => host.got.lines.includes(line), () => `${line}; got ${JSON.stringify(host.got.bytes)}`);

  for (const type of ['pty', 'exec']) {
    it(`${type}: input written just before the drop reaches the process after the resume, once and in order`, async () => {
      const host = await start();
      const link = await host.link();
      const { client } = await connect(link.url);
      const s1 = await client.openSession({ type, command: 'cat' });
      await s1.write('one\n');
      await has(host, 'one');
      link.mode = 'discard';
      await s1.write('two\n');       // resolves, and never arrives
      link.cut();
      const { session } = await resume(host, s1);
      await session.write('three\n');
      await has(host, 'three');
      assert.deepEqual(host.got.lines, ['one', 'two', 'three']);
      assert.deepEqual(session.inputRecovery, { status: 'ok', resent: 4, lost: 0, rejectedButReceived: 0 });
    });
  }

  it('input that did arrive is not sent again', async () => {
    const host = await start();
    const link = await host.link();
    const { client } = await connect(link.url);
    const s1 = await client.openSession({ type: 'pty' });
    await s1.write('one\n');
    await has(host, 'one');
    link.cut();
    const { session } = await resume(host, s1);
    assert.equal(session.inputRecovery.resent, 0);
    await session.write('two\n');
    await has(host, 'two');
    assert.deepEqual(host.got.lines, ['one', 'two']);
  });

  for (const type of ['pty', 'exec']) {
    it(`${type}: bytes that surface on the old socket after the resume do not run a second time`, async () => {
      const host = await start();
      const link = await host.link();
      const { client } = await connect(link.url);
      const s1 = await client.openSession({ type, command: 'cat' });
      await s1.write('one\n');
      await has(host, 'one');
      link.mode = 'hold';
      await s1.write('two\n');
      const { session } = await resume(host, s1); // the host has not noticed that the old socket is dead
      await has(host, 'two');
      link.release();
      await sleep(100);
      await session.write('three\n');
      await has(host, 'three');
      assert.deepEqual(host.got.lines, ['one', 'two', 'three']);
      await assert.rejects(() => s1.write('x\n'), /resumed on another connection|closed session/);
    });
  }

  it('repeated drops, some input arriving and some not, with the token and variables of the first session', async () => {
    const host = await start();
    const want = [];
    let link = await host.link();
    let { client } = await connect(link.url);
    let s = await client.openSession({ type: 'pty' });
    const { sessionId, resumeToken } = s;
    for (let round = 0; round < 8; round++) {
      await s.write(`${round}a\n`);
      want.push(`${round}a`);
      if (round % 3) await has(host, `${round}a`);
      link.mode = 'discard';
      for (const x of ['b', 'c'].slice(0, round % 3)) { await s.write(`${round}${x}\n`); want.push(`${round}${x}`); }
      link.cut();
      link = await host.link();
      ({ client } = await connect(link.url));
      if (round % 4 === 3) link.mode = 'pass';
      s = (await client.resumeSession(sessionId, resumeToken, { lastSeq: 0 })).session;
    }
    await s.write('end\n');
    await has(host, 'end');
    assert.deepEqual(host.got.lines, [...want, 'end']);
  });

  it('a drop right after a resume, before the resent input arrives', async () => {
    const host = await start();
    const link = await host.link();
    const { client } = await connect(link.url);
    const s1 = await client.openSession({ type: 'pty' });
    link.mode = 'discard';
    await s1.write('one\n');
    link.cut();
    // The host answers this Resume; the client's connection dies with the resent bytes on it.
    const link2 = await host.link();
    const c2 = await connect(link2.url);
    const send = c2.transport.sendControl.bind(c2.transport);
    c2.transport.sendControl = async (m) => { if (m.type === MSG.SESSION_DATA) return; await send(m); };
    const s2 = (await c2.client.resumeSession(s1.sessionId, s1.resumeToken, { lastSeq: 0 })).session;
    await s2.write('two\n');
    link2.cut();
    const { session } = await resume(host, s2);
    assert.equal(session.inputRecovery.resent, 8);
    await has(host, 'two');
    assert.deepEqual(host.got.lines, ['one', 'two']);
  });

  it('two writers on one session each get back exactly their own missing input', async () => {
    const host = await start();
    const [la, lb] = [await host.link(), await host.link()];
    const a = await connect(la.url);
    const b = await connect(lb.url);
    const a1 = await a.client.openSession({ type: 'pty' });
    const b1 = (await b.client.attachSession(a1.sessionId, { token: a1.resumeToken })).session;
    assert.equal(b1.inputRecovery, null, 'an attach is a new writer, not a recovery');
    await a1.write('a1\n'); await has(host, 'a1');
    await b1.write('b1 longer\n'); await has(host, 'b1 longer');
    la.mode = 'discard'; lb.mode = 'discard';
    await a1.write('a2\n');
    await b1.write('b2 longer\n');
    la.cut(); lb.cut();
    const b2 = await resume(host, b1);
    assert.equal(b2.session.inputRecovery.resent, 10);
    await has(host, 'b2 longer');
    const a2 = await resume(host, a1);
    assert.equal(a2.session.inputRecovery.resent, 3);
    await has(host, 'a2');
    await a2.session.write('a3\n'); await has(host, 'a3');
    await b2.session.write('b3\n'); await has(host, 'b3');
    assert.deepEqual(host.got.lines, ['a1', 'b1 longer', 'b2 longer', 'a2', 'a3', 'b3']);
  });

  it('resuming one writer leaves the other one attached and typing', async () => {
    const host = await start();
    const la = await host.link();
    const a = await connect(la.url);
    const b = await connect((await host.link()).url);
    const a1 = await a.client.openSession({ type: 'pty' });
    const b1 = (await b.client.attachSession(a1.sessionId)).session;
    la.mode = 'hold';
    await a1.write('a1\n');
    const a2 = await resume(host, a1);
    await has(host, 'a1');
    await b1.write('b1\n');
    await has(host, 'b1');
    assert.equal(a2.presence.attachments.filter((x) => x.session_id === a1.sessionId).length, 2, 'the replaced attachment is not in the roster');
  });

  it('attachSession({ from }) recovers input too: the way back when Resume is refused for an output gap', async () => {
    const host = await start({ ringBytes: 16 });
    const link = await host.link();
    const { client } = await connect(link.url);
    const s1 = await client.openSession({ type: 'pty' });
    await s1.write(`${'x'.repeat(40)}\n`);
    await until(() => s1.seq === 41, 'the echo');
    link.mode = 'discard';
    await s1.write('two\n');
    link.cut();
    const c2 = await connect((await host.link()).url);
    await assert.rejects(() => c2.client.resumeSession(s1.sessionId, s1.resumeToken, { lastSeq: 0 }), /output gap/);
    const { session } = await c2.client.attachSession(s1.sessionId, { from: s1 });
    assert.equal(session.inputRecovery.resent, 4);
    await has(host, 'two');
    assert.deepEqual(host.got.lines, ['x'.repeat(40), 'two']);
  });

  it('more missing input than the client kept: nothing is sent, the loss is reported, and the session goes on', async (t) => {
    const warn = t.mock.method(console, 'warn', () => {});
    const host = await start();
    const link = await host.link();
    const { client } = await connect(link.url, { inputLogBytes: 8 });
    const s1 = await client.openSession({ type: 'pty' });
    await s1.write('one\n');
    await has(host, 'one');
    link.mode = 'discard';
    await s1.write('rm -rf /tmp/scratch\n');
    link.cut();
    const r2 = await resume(host, s1);
    assert.deepEqual(r2.session.inputRecovery, { status: 'lost', resent: 0, lost: 20, rejectedButReceived: 0 });
    assert.equal(warn.mock.callCount(), 1);
    await r2.session.write('two\n');
    await has(host, 'two');
    r2.link.mode = 'discard';
    await r2.session.write('three\n');
    r2.link.cut();
    const r3 = await resume(host, r2.session);
    assert.equal(r3.session.inputRecovery.resent, 6, 'counting is right again after the gap');
    await has(host, 'three');
    assert.deepEqual(host.got.lines, ['one', 'two', 'three']);
  });

  it('a write() that rejected is not sent again behind the caller\'s back', async () => {
    const host = await start();
    const link = await host.link();
    const { client } = await connect(link.url);
    const s1 = await client.openSession({ type: 'pty' });
    await s1.write('one\n');
    await has(host, 'one');
    link.cut();
    await until(() => client.state !== 'authenticated', 'the client to notice');
    await assert.rejects(() => s1.write('two\n'));
    const { session } = await resume(host, s1);
    assert.equal(session.inputRecovery.resent, 0);
    await session.write('two\n');
    await has(host, 'two');
    assert.deepEqual(host.got.lines, ['one', 'two']);
  });

  it('a copied token cannot find the kept input: reported as unknown, or recovered with { from }', async () => {
    const host = await start();
    const link = await host.link();
    const { client } = await connect(link.url);
    const s1 = await client.openSession({ type: 'pty' });
    link.mode = 'discard';
    await s1.write('one\n');
    link.cut();
    const s2 = await resume(host, { sessionId: s1.sessionId, resumeToken: s1.resumeToken.slice(), seq: 0 });
    assert.deepEqual(s2.session.inputRecovery, { status: 'unknown', resent: 0, lost: null, rejectedButReceived: 0 });
    const s3 = await resume(host, { sessionId: s1.sessionId, resumeToken: s1.resumeToken.slice(), seq: 0 }, { from: s1 });
    assert.equal(s3.session.inputRecovery.resent, 4);
    await has(host, 'one');
  });

  it('a readonly attachment is no writer', async () => {
    const host = await start();
    const { client } = await connect((await host.link()).url);
    const s1 = await client.openSession({ type: 'pty' });
    const viewer = await connect((await host.link()).url);
    const presence = await viewer.client.attachSession(s1.sessionId, { readOnly: true });
    assert.ok(!viewer.transport.sent.some((m) => 'writer_id' in m && m.writer_id !== undefined));
    assert.ok(presence.attachments.every((a) => a.input_seq === undefined));
  });

  it('a new client sends an old host none of the new fields, and resumes as before', async () => {
    const host = await start();
    const link = await host.link();
    const c1 = await connect(link.url, { hideFeature: true });
    const s1 = await c1.client.openSession({ type: 'pty' });
    await s1.write('one\n');
    await has(host, 'one');
    link.mode = 'discard';
    await s1.write('two\n');
    link.cut();
    const c2 = await resume(host, s1, {}, { hideFeature: true });
    assert.deepEqual(c2.session.inputRecovery, { status: 'unknown', resent: 0, lost: null, rejectedButReceived: 0 });
    await c2.session.write('three\n');
    await has(host, 'three');
    assert.deepEqual(host.got.lines, ['one', 'three']);
    for (const m of [...c1.transport.sent, ...c2.transport.sent]) assert.ok(!Object.hasOwn(m, 'writer_id'), `${m.type} carries writer_id`);
  });

  it('a new host gives an old client no input_seq and keeps its other connection attached, as before', async () => {
    const host = await start();
    const c1 = await connect((await host.link()).url, { hideFeature: true });
    const s1 = await c1.client.openSession({ type: 'pty' });
    const c2 = await resume(host, s1, {}, { hideFeature: true });
    assert.ok(c2.presence.attachments.every((a) => !Object.hasOwn(a, 'input_seq')));
    await s1.write('one\n');
    await has(host, 'one');
    await c2.session.write('two\n');
    await has(host, 'two');
    assert.deepEqual(host.got.lines, ['one', 'two']);
  });

  it('the host advertises the feature only when it keeps sessions', async () => {
    const withSessions = await connect((await (await start()).link()).url);
    assert.ok(withSessions.client.hasFeature(FEATURE));
    const without = await connect((await (await start(null)).link()).url);
    assert.ok(!without.client.hasFeature(FEATURE));
  });
});

describe('InputLog', () => {
  const text = (u8) => dec.decode(u8);
  const add = (log, s) => log.add(enc.encode(s));

  it('keeps the newest bytes, addressed by absolute position', () => {
    const log = new InputLog(4);
    for (const c of 'abcdefghij') log.settle(add(log, c));
    assert.equal(log.end, 10);
    assert.equal(log.start, 6);
    assert.equal(text(log.since(7)), 'hij');
    log.settle(add(log, 'KLMNOPQ'));
    assert.equal(text(log.since(log.start)), 'NOPQ');
    assert.equal(log.end, 17);
  });

  it('copies what it is given', () => {
    const log = new InputLog(4);
    const small = enc.encode('ab'); const big = Buffer.from('wxyz');
    log.add(small); small.fill(0);
    assert.equal(text(log.since(0)), 'ab');
    log.add(big); big.fill(0);
    assert.equal(text(log.since(2)), 'wxyz');
  });

  it('forgets a failed write from the middle, and the writes after it move up', () => {
    const log = new InputLog(100);
    log.settle(add(log, 'one'));
    const b = add(log, 'TWO'); const c = add(log, 'three'); const d = add(log, 'four');
    assert.equal(log.fail(b), false);
    assert.equal(text(log.since(0)), 'onethreefour');
    assert.equal(log.fail(c), false);
    assert.equal(text(log.since(0)), 'onefour');
    log.settle(d);
    assert.equal(log.end, 7);
  });

  it('agrees with a plain model under random writes, failures and limits', () => {
    let seed = 1;
    const rnd = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
    for (let run = 0; run < 300; run++) {
      const max = rnd(40);
      const log = new InputLog(max);
      let model = [];
      const open = [];
      for (let step = 0; step < 60; step++) {
        if (open.length && rnd(3) === 0) {
          const [w] = open.splice(rnd(open.length), 1);
          if (rnd(2)) { log.settle(w.entry); } else { log.fail(w.entry); model = model.filter((x) => x.w !== w); }
        } else {
          const w = {};
          const bytes = Uint8Array.from({ length: 1 + rnd(12) }, () => rnd(256));
          w.entry = log.add(bytes);
          open.push(w);
          for (const v of bytes) model.push({ w, v });
        }
        assert.equal(log.end, model.length);
        assert.ok(log.end - log.start <= max);
        assert.deepEqual([...log.since(log.start)], model.slice(log.start).map((x) => x.v));
      }
    }
  });

  it('a write still pending when a resume takes it over did not fail; one the resume reported lost did', () => {
    const log = new InputLog(100);
    const a = add(log, 'abc');
    assert.equal(text(log.claim({}, log.nextAttempt(), 1).resend), 'bc');
    assert.equal(log.fail(a), true);
    assert.equal(log.end, 3);
    const small = new InputLog(1);
    const b = add(small, 'abc');
    assert.equal(small.claim({}, small.nextAttempt(), 0).recovery.status, 'lost');
    assert.equal(small.fail(b), false);
    assert.equal(small.end, 0);
  });

  it('a late answer to an earlier resume does not take the writer back', () => {
    const log = new InputLog(100);
    const [first, second] = [log.nextAttempt(), log.nextAttempt()];
    const s = {};
    assert.ok(log.claim(s, second, 0));
    assert.equal(log.claim({}, first, 0), null);
    assert.equal(log.owner, s);
  });

  it('a host ahead of the log says that part of a rejected write did arrive', () => {
    const log = new InputLog(100);
    log.settle(add(log, 'abc'));
    log.fail(add(log, 'defg'));
    assert.deepEqual(log.claim({}, log.nextAttempt(), 5).recovery, { status: 'ok', resent: 0, lost: 0, rejectedButReceived: 2 });
    assert.equal(log.end, 5);
  });

  it('encrypted input is counted and never kept', () => {
    const log = new InputLog(100);
    log.settle(add(log, 'abc'));
    log.settle(log.add(enc.encode('secret'), false));
    assert.equal(log.end, 9);
    assert.deepEqual(log.claim({}, log.nextAttempt(), 3).recovery, { status: 'lost', resent: 0, lost: 6, rejectedButReceived: 0 });
  });
});
