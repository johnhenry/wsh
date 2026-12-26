// A program waits when its output is not read, and a client is held up when its input is not: `src/server/flow.mjs`, `src/server/pty-io.mjs`
// and their use in the connection handler and the session registry.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '../src/index.mjs';
import { createWshServer } from '../src/server/index.mjs';
import { createConnectionFactory } from '../src/server/connection.mjs';
import { SessionRegistry } from '../src/session-registry.mjs';
import { close as closeMsg, open as openMsg, ping, sessionData, signal as signalMsg, MSG } from '../src/messages.gen.mjs';
import { ptyInput, ptyOutput } from '../src/server/pty-io.mjs';
import { INPUT_WINDOW, MAX_UNPAUSED_OUTPUT, MAX_WAITING_BESIDE_OTHERS, MAX_WAITING_INPUT, MAX_WAITING_OUTPUT, OutputQueue, TOO_MUCH_INPUT, waitForRoom, waitingLimit } from '../src/server/flow.mjs';

const MIB = 1024 * 1024;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, ok, ms = 10_000) {
  for (const end = Date.now() + ms; !ok();) { if (Date.now() > end) assert.fail(`not in time: ${what}`); await sleep(10); }
}

describe('output waits for the client, over WebSocket', () => {
  let dir; let server; let port; let keyPair; const open = [];
  before(async () => {
    dir = mkdtempSync(path.join(tmpdir(), 'wsh-wait-'));
    keyPair = await generateKeyPair(true);
    server = createWshServer({ auth: { authorizedKeys: `${await exportPublicKeySSH(keyPair.publicKey)} t\n` }, exec: true, sessions: true });
    ({ port } = await server.listen());
  });
  after(async () => { for (const f of open) await f(); await server.close(); rmSync(dir, { recursive: true, force: true }); });

  /** A client behind a pipe that can stand still in the direction of the client. */
  async function client() {
    let up; const socks = [];
    const pipe = net.createServer((c) => {
      up = net.connect(port, '127.0.0.1'); socks.push(c, up);
      c.pipe(up); up.pipe(c);
      for (const s of [c, up]) { s.on('error', () => {}); s.on('close', () => { c.destroy(); up.destroy(); }); }
    });
    await new Promise((r) => pipe.listen(0, '127.0.0.1', r));
    const c = new WshClient();
    await c.connect(`ws://127.0.0.1:${pipe.address().port}`, { username: 't', keyPair });
    open.push(async () => { for (const s of socks) s.destroy(); await new Promise((r) => pipe.close(r)); });
    let sock;
    return { c, stop() { sock = socks[0]; up.unpipe(sock); up.pause(); }, go() { up.pipe(sock); } };
  }

  it('a command stands still while its output is not read, and all of it arrives', async () => {
    const a = await client();
    const mark = path.join(dir, 'written');
    const s = await a.c.openSession({ type: 'exec', command: `sleep 0.3; head -c ${100 * MIB} /dev/zero; touch ${mark}; exit 9` });
    let got = 0; let code;
    s.onData = (d) => { got += d.length; };
    s.onExit = (c) => { code = c; };
    const closed = new Promise((r) => { s.onClose = r; });
    a.stop();
    await sleep(1500);
    assert.equal(existsSync(mark), false, 'the command has not written everything');
    a.go();
    await closed;
    assert.deepEqual({ got, code }, { got: 100 * MIB, code: 9 });
  });

  it('one that stands still is ended after 5 s for the sake of another, which goes on', async () => {
    const a = await client(); const b = await client();
    const s = await a.c.openSession({ type: 'exec', command: 'cat /dev/zero' });
    let got = 0;
    s.onData = (d) => { got += d.length; };
    const { session: view } = await b.c.attachSession(s.sessionId);
    let ended = false;
    view.onClose = () => { ended = true; };
    b.stop();
    const from = Date.now();
    await sleep(1500);
    const stood = got;
    await sleep(500);
    assert.ok(got - stood < 4 * MIB, 'the other waits first');
    await until('the output goes on', () => got > stood + 50 * MIB, 25_000);
    assert.ok(Date.now() - from > 4000, 'not at once');
    b.go();
    await until('the slow one hears that it was ended', () => ended);
    await s.close();
  });
});

describe('who has not kept up', () => {
  /** Attachments that take `rates` bytes per second of what a program writes without a pause, for `ms`. Returns who is left. */
  async function left(t, rates, ms) {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
    let now = 0;
    t.mock.method(performance, 'now', () => now);
    const atts = new Set(rates.map((rate, id) => ({ id, rate, queue: new OutputQueue(), debt: 0, chunks: [] })));
    let gate = null;
    for (; now < ms; now += 10) {
      for (let i = 0; i < 64 && !gate; i++) {
        for (const a of atts) a.queue.add(16384, new Promise((r) => { a.chunks.push(r); }));
        if ([...atts].some((a) => a.queue.isBehind(waitingLimit(atts)))) gate = waitForRoom(atts, (a) => atts.delete(a)).then(() => { gate = null; });
      }
      for (const a of atts) { a.debt = Math.min(a.debt + a.rate / 100, 1e7); while (a.chunks.length && a.debt >= 16384) { a.debt -= 16384; a.chunks.shift()(); } }
      t.mock.timers.tick(10);
      for (let i = 0; i < 20; i++) await null;
    }
    return [...atts].map((a) => a.id);
  }
  it('one that takes little by little is ended when another waits for it', async (t) => assert.deepEqual(await left(t, [6000, 1e9], 20_000), [1]));
  it('two that are slow do not hold a third up either', async (t) => assert.deepEqual(await left(t, [6000, 0, 1e9], 20_000), [2]));
  it('one alone is never ended', async (t) => assert.deepEqual(await left(t, [0], 60_000), [0]));
  it('one that others are attached beside may be 4 MiB behind before anybody waits', () => {
    const [slow, fast] = [{ queue: new OutputQueue() }, { queue: new OutputQueue() }];
    slow.queue.add(MAX_WAITING_BESIDE_OTHERS - 1000, new Promise(() => {}));
    assert.equal(slow.queue.isBehind(waitingLimit(new Set([slow, fast]))), false);
    assert.equal(slow.queue.isBehind(waitingLimit(new Set([slow]))), true, 'alone it holds the program up sooner');
    slow.queue.add(1000, new Promise(() => {}));
    assert.equal(slow.queue.isBehind(waitingLimit(new Set([slow, fast]))), true);
  });
  it('one that comes back goes on with the time for which it held others up', (t) => {
    let now = 1000;
    t.mock.method(performance, 'now', () => now);
    const reg = new SessionRegistry();
    const s = reg.create({ owner: { username: 't', principal: 't', fingerprint: null }, kind: 'exec' });
    const attach = (principal) => { const att = { principal, write() {}, notify() {}, exit() {} }; s.attach(att); return att; };
    const total = (att, ms = 0) => { const since = now; now += ms; return att.queue.held.count(since); };
    attach('a');
    const b = attach('b');
    assert.equal(total(b, 4000), 4000);
    const second = attach('b');
    assert.equal(total(second), 0, 'one beside it has its own');
    s.detach(b); s.detach(second);
    now += 1000;
    const back = attach('b');
    assert.equal(total(back, 500), 3500);
    assert.equal(total(attach('c')), 0);
    back.fenced = true; // its writer comes back on another connection
    const resumed = attach('b');
    s.detach(back);
    assert.equal(total(resumed), 3500);
    s.detach(resumed);
    now += 4000;
    assert.equal(total(attach('b')), 0, 'it goes down again');
    reg.closeAll();
  });
  it('links of about the same speed stay', async (t) => assert.deepEqual(await left(t, [20_000, 18_000], 60_000), [0, 1]));
});

/** A connection in message form, logged in, with what the host sends. */
async function messages(cfg) {
  const sent = []; const closed = [];
  const conn = createConnectionFactory({ authorize: async () => true, ...cfg })({
    sendMessage: cfg.send ?? ((m) => { sent.push(m); }), authenticated: { username: 't', fingerprint: 'f' }, dataStreams: cfg.dataStreams ?? false, ...(cfg.bridge ? {} : { closeTransport: (why) => closed.push(why ?? null) }),
  });
  return { conn, sent, closed };
}

describe('input waits for the program', () => {
  for (const sessions of [null, new SessionRegistry()]) {
    it(`what ignores its room is ended with a reason, and only then${sessions ? ' (hosted session)' : ''}`, async () => {
      let signals = 0; let taken = 0;
      const execRunner = (_c, io) => { io.onSignal(() => { signals++; }); io.onInput((d) => { taken += d.length; return new Promise(() => {}); }); return new Promise(() => {}); };
      const { conn, sent, closed } = await messages({ execRunner, sessions });
      conn.receiveMessage(openMsg({ kind: 'exec', command: 'x' }));
      await until('open', () => sent.length > 0);
      const data = new Uint8Array(MIB);
      for (let i = 0; i < 5; i++) conn.receiveMessage(sessionData({ channelId: 1, data }));
      conn.receiveMessage(signalMsg({ channelId: 1, signal: 'TERM' }));
      await until('the signal gets through', () => signals === 1);
      let room = false;
      void conn.room().then(() => { room = true; });
      await sleep(20);
      assert.equal(room, false, 'a transport is told not to read on');
      for (let i = 5; i < 31; i++) conn.receiveMessage(sessionData({ channelId: 1, data }));
      await sleep(20);
      assert.deepEqual([closed, taken], [[], 31 * MIB]); // and a message costs a little more than its data
      conn.receiveMessage(sessionData({ channelId: 1, data }));
      await until('ended', () => closed.length > 0);
      assert.deepEqual([closed, taken, room], [[TOO_MUCH_INPUT], 31 * MIB, true]);
      sessions?.closeAll();
    });
  }

  it('over a relay bridge the session is ended, and the operator is told', async () => {
    let aborted = false;
    const execRunner = (_c, io) => { io.signal.addEventListener('abort', () => { aborted = true; }); io.onInput(() => new Promise(() => {})); return new Promise(() => {}); };
    const { conn, sent } = await messages({ execRunner, bridge: true });
    conn.receiveMessage(openMsg({ kind: 'exec', command: 'x' }));
    for (let i = 0; i < 32; i++) conn.receiveMessage(sessionData({ channelId: 1, data: new Uint8Array(MIB) }));
    await sleep(20);
    assert.equal(aborted, false);
    conn.receiveMessage(sessionData({ channelId: 1, data: new Uint8Array(MIB) }));
    await until('closed', () => sent.at(-1).type === MSG.CLOSE);
    assert.equal(aborted, true);
    conn.receiveMessage(openMsg({ kind: 'exec', command: 'x' }));
    await until('the bridge still serves', () => sent.at(-1).type === MSG.OPEN_OK);
    conn.close();
  });

  it('what waits for a closed session does not take the room of the others', async () => {
    const execRunner = (_c, io) => { io.onInput(() => new Promise(() => {})); return new Promise(() => {}); };
    const { conn, sent, closed } = await messages({ execRunner });
    for (let channelId = 1; channelId <= 8; channelId++) {
      conn.receiveMessage(openMsg({ kind: 'exec', command: 'x' }));
      await until('open', () => sent.at(-1)?.channel_id === channelId);
      for (let i = 0; i < 6; i++) conn.receiveMessage(sessionData({ channelId, data: new Uint8Array(MIB) }));
      let room = false;
      void Promise.resolve(conn.room()).then(() => { room = true; });
      await sleep(5);
      assert.equal(room, false);
      conn.receiveMessage(closeMsg({ channelId }));
      await until('room again', () => room);
    }
    assert.deepEqual(closed, []);
    conn.close();
  });

  it('input that waits for a hosted session counts whoever sent it', () => {
    const reg = new SessionRegistry();
    const s = reg.create({ owner: { username: 't', principal: 't', fingerprint: null }, kind: 'exec' });
    s.handlers = { input: () => new Promise(() => {}) };
    for (let i = 0; i < 32; i++) assert.notEqual(s.input({}, new Uint8Array(MIB)), false);
    const att = { writer: { count: 0 } };
    assert.equal(s.input(att, new Uint8Array(1)), false);
    assert.equal(att.writer.count, 0, 'and what was refused is not counted');
    reg.closeAll();
  });

  /** An exec with a data stream, as a client that keeps to its window sees it. */
  async function execStream({ conn, sent }) {
    conn.receiveMessage(openMsg({ kind: 'exec', command: 'x' }));
    const n = sent.length;
    await until('open', () => sent.length > n);
    const s = { held: 0, write: async () => {}, close: async () => {}, hold(k) { this.held += k; }, release(k) { this.held -= k; } };
    conn.bindStream(s);
    s.onData(new Uint8Array(1)); // the primer
    return s;
  }

  for (const sessions of [null, new SessionRegistry()]) {
    it(`many small writes are put together while the program takes nothing${sessions ? ' (hosted session)' : ''}`, async () => {
      const pieces = []; let ended = false; const release = [];
      const execRunner = (_c, io) => { io.onInput((d) => { pieces.push(Uint8Array.from(d)); return new Promise((r) => release.push(r)); }); io.onInputEnd(() => { ended = true; }); return new Promise(() => {}); };
      const m = await messages({ execRunner, sessions, dataStreams: true });
      const s = await execStream(m);
      const N = 200_000;
      for (let i = 0; i < N; i++) s.onData(Uint8Array.of(i % 251));
      s.onData(new Uint8Array(5000).fill(9));
      s.onEnd();
      await sleep(20);
      assert.ok(pieces.length <= 64, `${pieces.length} pieces were given to it`);
      assert.deepEqual([s.held, ended], [N + 5000, false]);
      for (let i = 0; i < 1000 && !ended; i++) { for (const r of release.splice(0)) r(); await sleep(0); }
      for (const r of release.splice(0)) r();
      await until('taken', () => s.held === 0);
      const all = Buffer.concat(pieces);
      assert.equal(all.length, N + 5000);
      assert.ok(all.every((b, i) => b === (i < N ? i % 251 : 9)), 'in order');
      assert.ok(pieces.length < 100, `${pieces.length} pieces`);
      assert.deepEqual([ended, m.closed], [true, []]);
      m.conn.close();
      sessions?.closeAll();
    });
  }

  it('small messages that wait count for more than their bytes', async () => {
    const { conn, closed } = await messages({ send: () => new Promise(() => {}) });
    let n = 0;
    for (; n < 1_000_000 && !closed.length; n++) conn.receiveMessage(ping({ id: n }), 16);
    assert.deepEqual(closed, [TOO_MUCH_INPUT]);
    assert.ok(n < 200_000, `${n} were let in`);
  });

  it('a client that keeps to the window of each of its 64 streams stays', async () => {
    const execRunner = (_c, io) => { io.onInput(() => new Promise(() => {})); return new Promise(() => {}); };
    const m = await messages({ execRunner, dataStreams: true });
    const streams = [];
    for (let i = 0; i < 64; i++) {
      const s = await execStream(m);
      for (let k = 0; k < 16; k++) s.onData(new Uint8Array(65536));
      streams.push(s);
    }
    m.conn.receiveMessage(sessionData({ channelId: 99, data: new Uint8Array(4 * MIB) }));
    await sleep(20);
    assert.deepEqual(m.closed, []);
    for (let k = 0; k < 40 && !m.closed.length; k++) streams[0].onData(new Uint8Array(MIB));
    assert.deepEqual(m.closed, [TOO_MUCH_INPUT], 'but not one that does not');
  });

  it('a client that opens no data stream does not hold its command up for good', async () => {
    let wrote = 0;
    const execRunner = async (_c, io) => { for (let i = 0; i < 5; i++) { await io.write(new Uint8Array(MIB)); wrote++; } return 7; };
    const { conn, sent } = await messages({ execRunner, dataStreams: true, bindTimeoutMs: 50 });
    conn.receiveMessage(openMsg({ kind: 'exec', command: 'x' }));
    await until('the end', () => sent.at(-1)?.type === MSG.CLOSE, 3000);
    assert.deepEqual([wrote, sent.at(-2).code], [5, 7]);
    conn.close();
  });

  it('a client of this package is held up at its window, and all arrives', async () => {
    const keyPair = await generateKeyPair(true);
    let taken = 0; let go; let free = false; let release;
    const gate = new Promise((r) => { release = r; });
    const pty = { spawn: () => ({ onData() {}, onExit() {}, resize() {}, kill() {}, write: (d) => { taken += d.length; return free ? undefined : gate; } }) };
    const server = createWshServer({ auth: { authorizedKeys: `${await exportPublicKeySSH(keyPair.publicKey)} t\n` }, pty });
    const { port } = await server.listen();
    const c = new WshClient();
    await c.connect(`ws://127.0.0.1:${port}`, { username: 't', keyPair });
    try {
      const s = await c.openSession({ type: 'pty' });
      free = true;
      for (let i = 0; i < 28; i++) await s.write(new Uint8Array(65536)); // whatever was sent before
      await until('taken', () => taken === 28 * 65536);
      free = false;
      let written = 0;
      const all = (async () => { for (let i = 0; i < 160; i++) { await s.write(new Uint8Array(65536)); written += 65536; } })();
      go = all;
      await sleep(500);
      assert.ok(written <= INPUT_WINDOW + MIB, `${written} bytes were let in`);
      assert.ok(written >= INPUT_WINDOW * 0.8, `only ${written} bytes were let in`);
      free = true; release();
      await all;
      await until('all of it', () => taken === 188 * 65536);
    } finally { release(); await go?.catch(() => {}); await c.disconnect().catch(() => {}); await server.close(); }
  });
});

describe('an injected pty', () => {
  const fake = (more = {}) => ({ log: [], pause() { this.log.push('pause'); }, resume() { this.log.push('resume'); }, ...more });

  it('is paused while its output is not read', async () => {
    const proc = fake(); const waiting = [];
    const out = ptyOutput(proc, { write: () => new Promise((r) => { waiting.push(r); }), onTooMuch: () => assert.fail('it was paused') });
    for (let i = 0; i < 5; i++) out(new Uint8Array(65536));
    assert.deepEqual(proc.log, ['pause']);
    for (const r of waiting) r();
    await sleep(0);
    assert.deepEqual(proc.log, ['pause', 'resume']);
  });

  it('goes on when its process has ended, so that the last output is not lost', async () => {
    const proc = fake({ pid: 2 ** 30 }); // nobody has this one
    const out = ptyOutput(proc, { write: () => new Promise(() => {}), onTooMuch() {} });
    out(new Uint8Array(MAX_WAITING_OUTPUT + 1));
    assert.deepEqual(proc.log, ['pause']);
    await until('resumed', () => proc.log.length === 2, 2000);
    out(new Uint8Array(MAX_WAITING_OUTPUT));
    assert.deepEqual(proc.log, ['pause', 'resume']);
  });

  it('that cannot be paused ends its client once too much waits, and says why', async () => {
    let data; let kills = 0; let release;
    const gate = new Promise((r) => { release = r; });
    const got = [];
    const pty = { spawn: () => ({ onData: (cb) => { data = cb; }, onExit() {}, write() {}, resize() {}, kill: () => { kills++; } }), shell: 'sh' };
    const { conn } = await messages({ pty, send: (m) => { got.push(m); return m.type === MSG.SESSION_DATA ? gate : undefined; } });
    conn.receiveMessage(openMsg({ kind: 'pty' }));
    await until('open', () => got.length > 0);
    for (let i = 0; i < MAX_UNPAUSED_OUTPUT / MIB - 1; i++) data(new Uint8Array(MIB));
    assert.equal(kills, 0);
    data(new Uint8Array(2 * MIB));
    assert.equal(kills, 1);
    release();
    await until('closed', () => got.at(-1).type === MSG.CLOSE);
    assert.match(new TextDecoder().decode(got.at(-2).data), /has not kept up/);
    conn.close();
  });

  it('takes input in order, waits for a write that returns a promise, and lets go of it at the end', async () => {
    const wrote = []; let next;
    const p = ptyInput({ write: (d) => { wrote.push(d[0]); return new Promise((r) => { next = r; }); } }, () => {});
    let first = false; let second = false;
    void p.write(new Uint8Array([1])).then(() => { first = true; });
    void p.write(new Uint8Array([2])).then(() => { second = true; });
    await sleep(0);
    assert.deepEqual([wrote, first], [[1], false]);
    next(); await sleep(0);
    assert.deepEqual([wrote, first, second], [[1, 2], true, false]);
    p.end(); await sleep(0);
    assert.equal(second, true);
  });

  it('is looked into when it is node-pty', async () => {
    const queue = [];
    const p = ptyInput({ _writeStream: { _writeQueue: queue }, write: (d) => { queue.push({ buffer: d, offset: 0 }); } }, () => {});
    let done = false;
    void p.write(new Uint8Array(10_000)).then(() => { done = true; });
    await sleep(30);
    assert.deepEqual([queue.length, queue[0].buffer.length, done], [1, 4096, false]);
    for (let i = 0; i < 200 && !done; i++) { queue.length = 0; await sleep(5); }
    assert.equal(done, true);
    p.end();
  });
});
