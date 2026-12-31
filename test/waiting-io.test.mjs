// A program waits when its output is not read, and a client is held up when its input is not: `src/server/flow.mjs`, `src/server/pty-io.mjs`
// and their use in the connection handler and the session registry.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import v8 from 'node:v8';
import vm from 'node:vm';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '../src/index.mjs';
import { createWshServer } from '../src/server/index.mjs';
import { createConnectionFactory } from '../src/server/connection.mjs';
import { spawnRunner } from '../src/server/exec.mjs';
import { SessionRegistry } from '../src/session-registry.mjs';
import { attach as attachMsg, close as closeMsg, open as openMsg, ping, reverseConnect, sessionData, signal as signalMsg, MSG } from '../src/messages.gen.mjs';
import { ptyInput, ptyOutput } from '../src/server/pty-io.mjs';
import { FLOODED_PEER } from '../src/server/relay.mjs';
import { InputCredit, INPUT_WINDOW, MAX_UNPAUSED_OUTPUT, MAX_LAGGING, MAX_LAGGING_TOTAL, MAX_WAITING_INPUT, MAX_WAITING_OUTPUT, OutputQueue, TOO_MUCH_INPUT, paceSetter } from '../src/server/flow.mjs';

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

  it('nobody waits for a viewer that stands still; it is cut off, hears why, and can attach again', async () => {
    const a = await client(); const b = await client();
    const s = await a.c.openSession({ type: 'exec', command: 'cat /dev/zero' });
    let got = 0; let last = 0; let longest = 0;
    s.onData = (d) => { const now = Date.now(); if (last) longest = Math.max(longest, now - last); last = now; got += d.length; };
    const { session: view } = await b.c.attachSession(s.sessionId, { readOnly: true });
    const errors = []; let ended = false; let code; let about;
    b.c.addControlListener((m) => { if (m.type === MSG.ERROR) about = m.channel_id; });
    b.c.onError = (e) => errors.push(e.message);
    view.onExit = (c) => { code = c; };
    view.onClose = () => { ended = true; };
    b.stop();
    const from = got;
    await until('the output goes on', () => got > from + 200 * MIB, 60_000);
    assert.ok(longest < 4000, `the owner stood for ${longest} ms`);
    b.go();
    await until('the viewer hears that it was cut off', () => ended);
    assert.match(errors.join(), /detached from session .*: 32 MiB of its output waited for this client, which did not keep up/);
    assert.equal(about, view.channelId, 'the error names the channel (#439)');
    assert.equal(code, undefined, 'an exit status would look as if it had everything');
    const { session: again } = await b.c.attachSession(s.sessionId, { readOnly: true });
    let more = 0;
    again.onData = (d) => { more += d.length; };
    await until('it gets output again', () => more > MIB);
    await s.close();
  });
});

describe('what a command started ends with its session', () => {
  const gone = (pid) => { try { process.kill(pid, 0); return false; } catch { return true; } };
  // In both, `cat` is not the process that the host started, whatever the shell; in the second one that process has ended before.
  for (const [what, command] of [
    ['while the shell waits for it', (f) => `sh -c 'echo $$ > ${f}; exec cat /dev/zero'; true`],
    ['when the shell has gone before', (f) => `cat /dev/zero & echo $! > ${f}`],
  ]) {
    for (const sessions of [false, true]) {
      it(`${what}${sessions ? ' (hosted session)' : ''}`, async () => {
        const dir = mkdtempSync(path.join(tmpdir(), 'wsh-left-')); const file = path.join(dir, 'pid');
        const keyPair = await generateKeyPair(true);
        const server = createWshServer({ auth: { authorizedKeys: `${await exportPublicKeySSH(keyPair.publicKey)} t\n` }, exec: true, sessions });
        const { port } = await server.listen();
        const c = new WshClient(); let pid;
        try {
          await c.connect(`ws://127.0.0.1:${port}`, { username: 't', keyPair });
          const s = await c.openSession({ type: 'exec', command: command(file) });
          let got = 0; s.onData = (d) => { got += d.length; };
          await until('it writes', () => got > MIB);
          pid = Number(readFileSync(file, 'utf8'));
          assert.equal(gone(pid), false);
          await s.close();
          await until('it is gone', () => gone(pid));
        } finally {
          if (pid && !gone(pid)) process.kill(pid, 'SIGKILL');
          await c.disconnect().catch(() => {}); await server.close(); rmSync(dir, { recursive: true, force: true });
        }
      });
    }
  }

  it('but what the shell itself still says arrives, however slowly it is read', async () => {
    const abort = new AbortController(); let got = 0; let ready;
    const started = new Promise((r) => { ready = r; });
    const io = { env: {}, signal: abort.signal, onInput() {}, onInputEnd() {}, onSignal() {},
      write: async (d) => { ready(); await sleep(30); got += d.length; } };
    const ended = spawnRunner()(`trap 'printf "%03000000d" 7; exit 3' TERM; printf 1; while :; do sleep 0.05; done`, io);
    await started;
    abort.abort();
    assert.equal(await ended, 3);
    await until('all of it', () => got === 3_000_001);
  });

  it('one that writes little, but often, is not read for long', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wsh-left-')); const file = path.join(dir, 'pid'); let pid;
    const abort = new AbortController(); let got = 0;
    const io = { env: {}, signal: abort.signal, onInput() {}, onInputEnd() {}, onSignal() {}, write: async (d) => { got += d.length; } };
    const ended = spawnRunner()(`sh -c 'echo $$ > ${file}; while :; do printf 1; sleep 0.2; done'; true`, io);
    try {
      await until('it writes', () => got > 1);
      pid = Number(readFileSync(file, 'utf8'));
      abort.abort();
      await until('it is gone', () => gone(pid), 9000);
      assert.equal(await ended, 143);
    } finally { if (pid && !gone(pid)) process.kill(pid, 'SIGKILL'); rmSync(dir, { recursive: true, force: true }); }
  });

  it('and it ends after 30 s when the client takes nothing at all', async (t) => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wsh-left-')); const file = path.join(dir, 'pid');
    const session = new AbortController(); let ready; const wrote = new Promise((r) => { ready = r; });
    const io = { env: {}, signal: session.signal, onInput() {}, onInputEnd() {}, onSignal() {}, write: () => { ready(); return new Promise(() => {}); } };
    t.mock.timers.enable({ apis: ['setInterval'] });
    let pid;
    try {
      const ended = spawnRunner()(`sh -c 'echo $$ > ${file}; exec cat /dev/zero' & wait`, io);
      await wrote;
      pid = Number(readFileSync(file, 'utf8'));
      session.abort();
      await sleep(500); // the shell is gone
      t.mock.timers.tick(29_000);
      await sleep(100);
      assert.equal(gone(pid), false, 'a client may stand still for a while');
      t.mock.timers.tick(2000);
      await until('the end of what the command left behind', () => gone(pid));
      await ended;
    } finally { if (pid && !gone(pid)) process.kill(pid, 'SIGKILL'); rmSync(dir, { recursive: true, force: true }); }
  });

  it('and nothing keeps the host running once the command has ended, although its client took nothing', async () => {
    const timers = () => process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length;
    const before = timers();
    const dir = mkdtempSync(path.join(tmpdir(), 'wsh-left-'));
    const aborts = Array.from({ length: 20 }, (_, i) => {
      const abort = new AbortController();
      const io = { env: {}, signal: abort.signal, onInput() {}, onInputEnd() {}, onSignal() {}, write: () => new Promise(() => {}) };
      // Whether its pipes end is up to the system: the last of the output may be held up for good.
      void spawnRunner()(`head -c 300000 /dev/zero; echo $$ > ${dir}/${i}`, io);
      return abort;
    });
    const pid = (i) => { try { return Number(readFileSync(path.join(dir, String(i)), 'utf8')); } catch { return 0; } };
    await until('all have ended', () => aborts.every((_, i) => pid(i) > 0 && gone(pid(i))));
    await sleep(100);
    for (const abort of aborts) abort.abort();
    await sleep(100);
    const left = timers();
    rmSync(dir, { recursive: true, force: true });
    assert.equal(left, before);
  });
});

describe('the output on its way to one attachment', () => {
  it('keeps the order and counts exactly, whatever becomes of a write', async () => {
    for (let round = 0; round < 300; round++) {
      const q = new OutputQueue(); const ran = []; const open = []; let n = 0;
      const settle = () => { const [i] = open.splice(Math.floor(Math.random() * open.length), 1); i?.(); };
      const cutAt = round % 3 === 0 ? 60 : -1;
      for (let i = 0; i < 100; i++) {
        const id = n++;
        const kind = Math.floor(Math.random() * 4);
        q.add(Math.floor(Math.random() * 60_000), () => {
          ran.push(id);
          if (kind === 0) throw new Error('the connection is gone');
          if (kind === 1) return undefined;
          return new Promise((done, fail) => { open.push(kind === 2 ? done : () => fail(new Error('gone'))); });
        });
        if (Math.random() < 0.4) { settle(); await null; await null; }
        if (i === cutAt) { const before = ran.length; q.clear(); assert.equal(ran.length, before, 'nothing that was dropped is sent'); }
        assert.ok(q.waiting >= 0);
      }
      while (open.length) { settle(); await null; await null; }
      assert.equal(q.waiting, 0);
      assert.deepEqual(ran, [...ran].sort((a, b) => a - b));
      if (cutAt < 0) assert.equal(ran.length, n);
      q.add(5, () => ran.push('later')); // given back once: there is as much room as at first
      assert.equal(ran.at(-1), 'later');
      assert.equal(q.waiting, 0);
    }
  });
});

describe('who sets the pace', () => {
  /** A registry, a session of `owner`, and attachments that take nothing until told. */
  function setup() {
    const reg = new SessionRegistry();
    const create = () => reg.create({ owner: { username: 't', principal: 'owner', fingerprint: null }, kind: 'exec' });
    const attach = (s, principal, mode, reads = false) => {
      const att = { principal, mode, got: 0, open: [], why: null, exits: 0, reads,
        write(b) { this.got += b.byteLength; return this.reads ? undefined : new Promise((r) => { this.open.push(r); }); },
        notify() {}, exit() { this.exits++; }, tooSlow(why) { this.why = why; } };
      s.attach(att);
      return att;
    };
    return { reg, create, attach };
  }
  const chunk = new Uint8Array(MIB / 4);
  const push = (s, mib) => { let p; for (let i = 0; i < mib * 4; i++) p = s.push(chunk); return p; };
  const waiting = (...atts) => atts.reduce((n, a) => n + a.queue.waiting, 0);

  it('the owner, before another one that may type, and never a viewer', () => {
    const { reg, create, attach } = setup(); const s = create(); const first = () => paceSetter(s.attachments, 'owner');
    const viewer = attach(s, 'owner', 'readonly');
    assert.equal(first(), undefined);
    const guest = attach(s, 'guest', 'control');
    assert.equal(first(), guest);
    const owner = attach(s, 'owner', 'control');
    assert.equal(first(), owner);
    attach(s, 'owner', 'control');
    assert.equal(first(), owner, 'who came first');
    assert.ok(viewer);
    reg.closeAll();
  });

  for (const [what, principal, mode] of [['a viewer', 'owner', 'readonly'], ['another user who may type', 'guest', 'control']]) {
    it(`${what} is not waited for, and cut off at 32 MiB`, () => {
      const { reg, create, attach } = setup(); const s = create();
      const slow = attach(s, principal, mode); const owner = attach(s, 'owner', 'control', true);
      assert.equal(push(s, 31), undefined);
      assert.equal(slow.why, null);
      assert.equal(push(s, 2), undefined);
      assert.match(slow.why, /32 MiB/);
      assert.deepEqual([...s.attachments], [owner]);
      assert.ok(slow.queue.waiting <= 2 * MAX_WAITING_OUTPUT, 'only what the connection was given is left');
      assert.equal(owner.got, 33 * MIB);
      reg.closeAll();
    });
  }

  it('a slow owner is waited for and stays, however fast a viewer is; so it does when its machine sleeps', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let now = 0; t.mock.method(performance, 'now', () => now);
    const { reg, create, attach } = setup(); const s = create();
    const owner = attach(s, 'owner', 'control'); attach(s, 'guest', 'control', true); attach(s, 'owner', 'readonly', true);
    const gate = push(s, 5); let open = false;
    gate.then(() => { open = true; });
    for (; now < 60_000; now += 200) { t.mock.timers.tick(200); for (let i = 0; i < 9; i++) await null; }
    assert.equal(open, false);
    assert.equal(owner.why, null);
    owner.reads = true;
    while (owner.open.length) { owner.open.shift()(); for (let i = 0; i < 9; i++) await null; }
    t.mock.timers.tick(200);
    await gate;
    assert.equal(waiting(owner), 0);
    reg.closeAll();
  });

  it('one that takes nothing for 30 s is passed over for a second one of the owner, until it has caught up', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let now = 0; t.mock.method(performance, 'now', () => now);
    const { reg, create, attach } = setup(); const s = create();
    const asleep = attach(s, 'owner', 'control'); const here = attach(s, 'owner', 'control', true);
    const gate = push(s, 5); let at = 0;
    gate.then(() => { at = now; });
    for (; now < 40_000; now += 200) { t.mock.timers.tick(200); for (let i = 0; i < 9; i++) await null; }
    assert.ok(at >= 30_000 && at < 31_000, `${at} ms`);
    assert.equal(paceSetter(s.attachments, 'owner'), here);
    assert.equal(push(s, 5), undefined);
    asleep.reads = true;
    while (asleep.open.length) { asleep.open.shift()(); for (let i = 0; i < 9; i++) await null; }
    assert.equal(paceSetter(s.attachments, 'owner'), asleep);
    reg.closeAll();
  });

  it('there is a limit for all viewers of all sessions, also of those that are over', () => {
    const { reg, create, attach } = setup(); const all = []; let most = 0;
    for (let n = 0; n < 4; n++) {
      const s = create();
      const viewers = Array.from({ length: 10 }, () => attach(s, 'owner', 'readonly'));
      all.push(...viewers);
      for (let i = 0; i < 20; i++) { push(s, 1); most = Math.max(most, waiting(...all)); }
      if (n % 2) s.finish(0);
    }
    assert.ok(most <= MAX_LAGGING_TOTAL + 16 * MIB, `${most}`);
    assert.ok(all.some((a) => /a session that is over/.test(a.why)), 'who reads the rest of an ended session counts too');
    assert.ok(all.every((a) => a.why === null || a.exits === 0));
    assert.ok(MAX_LAGGING < MAX_LAGGING_TOTAL);
    reg.closeAll();
    assert.ok(waiting(...all) <= all.length * 2 * MAX_WAITING_OUTPUT);
  });

  for (const ends of [false, true]) {
    it(`a user with one viewer keeps it while more waits for another user${ends ? ', also when the sessions are over' : ''}`, () => {
      const { reg, create, attach } = setup();
      const one = create(); const alone = attach(one, 'guest', 'readonly');
      push(one, 30);
      const many = create(); const viewers = Array.from({ length: 13 }, () => attach(many, 'other', 'readonly'));
      if (ends) one.finish(0);
      push(many, 20);
      if (ends) many.finish(0);
      assert.equal(alone.why, null, 'the furthest behind, but of a user with little');
      assert.ok(viewers.some((a) => a.why !== null) && viewers.some((a) => a.why === null));
      reg.closeAll();
    });
  }

  it('sessions that end with a little waiting for each are limited too', () => {
    const { reg, create, attach } = setup(); const all = [];
    for (let n = 0; n < 90; n++) {
      const s = create();
      all.push(attach(s, 'guest', 'readonly'));
      push(s, 3.5);
      s.finish(0);
      assert.ok(waiting(...all) <= MAX_LAGGING_TOTAL + all.length * 2 * MAX_WAITING_OUTPUT);
    }
    // What a connection was given before it was cut off is no longer the queue's to drop.
    const kept = all.filter((a) => a.why === null);
    assert.ok(kept.length < 75 && waiting(...kept) > 200 * MIB, `${kept.length}`);
    reg.closeAll();
  });

  for (const ends of [true, false]) {
    it(`one that was behind when the turn came to it counts${ends ? ', also when the session ends then' : ''}`, () => {
      const { reg, create, attach } = setup(); const all = [];
      for (let n = 0; n < 14; n++) {
        const s = create(); const reads = attach(s, 'owner', 'control', true);
        all.push(attach(s, 'owner', 'control'));
        push(s, 30);
        s.detach(reads);
        if (ends) s.finish(0);
      }
      const kept = all.filter((a) => a.why === null);
      // What sets the pace may have 4 MiB waiting that are not in the total.
      assert.ok(waiting(...kept) <= MAX_LAGGING_TOTAL + (ends ? 1 : 4 * 14 + 30) * MIB, `${waiting(...kept) / MIB}`);
      assert.ok(kept.length >= 8);
      reg.closeAll();
    });
  }

  it('an owner on a slow link stays beside a second client of its own', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let now = 0; t.mock.method(performance, 'now', () => now);
    const { reg, create, attach } = setup(); const s = create();
    const slow = attach(s, 'owner', 'control'); attach(s, 'owner', 'control', true);
    // 20 KB/s, seen in steps of 512 KiB; the program writes when it may.
    let gate = null; let written = 0;
    for (; now < 1200_000; now += 200) {
      if (now % 26_000 === 0) for (let i = 0; i < 2 && slow.open.length; i++) { slow.open.shift()(); await null; await null; }
      for (let i = 0; i < 4 && !gate; i++) { written++; gate = push(s, 0.25) ?? null; gate?.then(() => { gate = null; }); }
      t.mock.timers.tick(200);
      for (let i = 0; i < 6; i++) await null;
    }
    assert.equal(slow.why, null);
    assert.ok(written > 80, `the program goes on at the pace of the slow one: ${written}`);
    assert.equal(paceSetter(s.attachments, 'owner'), slow);
    reg.closeAll();
  });

  it('one message says who is attached, however often that changes while it waits', async () => {
    const { reg, create, attach } = setup(); const s = create();
    const viewer = attach(s, 'guest', 'readonly'); const told = [];
    viewer.notify = (m) => { told.push(m.attachments.length); };
    push(s, 1);
    for (let i = 0; i < 100; i++) s.detach(attach(s, 'guest', 'readonly', true));
    attach(s, 'owner', 'control', true);
    assert.deepEqual(told, []);
    viewer.reads = true;
    while (viewer.open.length) { viewer.open.shift()(); await null; await null; }
    assert.deepEqual(told, [2]);
    reg.closeAll();
  });

  it('what is sent on attaching is limited too, and dropped when the client leaves', async () => {
    const sessions = new SessionRegistry(); const never = () => new Promise(() => {});
    const quiet = () => { const s = sessions.create({ owner: { username: 't', principal: 'f', fingerprint: 'f' }, kind: 'exec' }); push(s, 1); return s; };
    const atts = [];
    for (let n = 0; n < 20; n++) {
      const s = quiet();
      for (let i = 0; i < 15; i++) {
        const { conn } = await messages({ sessions, send: never });
        conn.receiveMessage(attachMsg({ sessionId: s.id, mode: 'readonly' }));
      }
      await until('attached', () => s.attachments.size > 0);
      await sleep(5);
      atts.push(...s.attachments);
      if (n % 5 === 4) assert.ok(waiting(...atts) <= MAX_LAGGING_TOTAL + 80 * MIB, `${waiting(...atts) / MIB}`);
    }
    const live = atts.filter((a) => !a.queue.isDropped);
    assert.ok(live.length < atts.length && waiting(...live) <= MAX_LAGGING_TOTAL + MIB);
    // Again and again over one connection that does not read.
    const s = quiet(); let bytes = 0; const seen = [];
    const { conn } = await messages({ sessions, send: (m) => { bytes += m.data?.byteLength ?? 0; seen.push(m); return m.data ? never() : undefined; } });
    for (let n = 1; n <= 1500; n++) {
      conn.receiveMessage(attachMsg({ sessionId: s.id, mode: 'readonly' }));
      const answered = seen.length;
      await until('answered', () => seen.length > answered || seen.at(-1)?.type === MSG.ERROR);
      if (seen.at(-1).type === MSG.ERROR) break;
      const own = seen.findLast((m) => m.type === MSG.PRESENCE);
      conn.receiveMessage(closeMsg({ channelId: own.attachments[0].channel_id }));
      await sleep(0);
    }
    assert.match(seen.at(-1).message, /too much output waits/);
    assert.ok(bytes <= 9 * MIB, `${bytes}`);
    sessions.closeAll();
  });

  it('an owner gets the end of the output and the exit, however much waits for others', async () => {
    const { reg, create, attach } = setup(); const crowd = [];
    reg.maxDetached = 1000;
    for (let n = 0; n < 12; n++) {
      const s = create();
      for (let i = 0; i < 15; i++) crowd.push(attach(s, 'guest', 'readonly'));
      push(s, 1.5);
    }
    assert.ok(waiting(...crowd) > 240 * MIB);
    const mine = create(); const owner = attach(mine, 'owner', 'control'); attach(mine, 'owner', 'readonly', true);
    push(mine, 3);
    mine.finish(7);
    assert.equal(owner.why, null);
    while (owner.open.length) { owner.open.shift()(); await null; await null; }
    assert.deepEqual([owner.got, owner.exits], [3 * MIB, 1]);
    // Those who set the pace are limited too, when nobody else is left.
    const last = [];
    for (let n = 0; n < 80; n++) {
      const s = create(); last.push(attach(s, 'owner', 'control')); attach(s, 'owner', 'readonly', true);
      push(s, 3.75);
      s.finish(0);
    }
    assert.ok(crowd.every((a) => a.why !== null));
    const kept = last.filter((a) => a.why === null);
    assert.ok(waiting(...kept) <= MAX_LAGGING_TOTAL && kept.length > 60, `${kept.length}`);
    reg.closeAll();
  });

  it('an owner whose session goes on stays, however much waits for sessions that are over', () => {
    const { reg, create, attach } = setup(); reg.maxDetached = 1000;
    const mine = create(); const owner = attach(mine, 'owner', 'control'); attach(mine, 'owner', 'readonly', true);
    while (!mine.push(new Uint8Array(65536)));
    const idle = attach(create(), 'owner', 'control', true);
    const last = [];
    for (let n = 0; n < 80; n++) {
      const s = create(); last.push(attach(s, 'owner', 'control')); attach(s, 'owner', 'readonly', true);
      while (!s.push(new Uint8Array(65536)));
      s.finish(0);
    }
    assert.deepEqual([owner.why, idle.why], [null, null]);
    assert.ok(waiting(...last.filter((a) => a.why === null)) <= MAX_LAGGING_TOTAL);
    assert.ok(last.some((a) => a.why !== null));
    reg.closeAll();
  });

  it('attaching and leaving again over a connection that takes nothing at all does not pile up output', async () => {
    v8.setFlagsFromString('--expose-gc');
    const gc = vm.runInNewContext('gc');
    const held = async () => { for (let i = 0; i < 3; i++) { gc(); await sleep(20); } return process.memoryUsage().arrayBuffers / MIB; };
    const sessions = new SessionRegistry();
    const s = sessions.create({ owner: { username: 't', principal: 'f', fingerprint: 'f' }, kind: 'exec' });
    push(s, 1);
    const never = []; // kept, or the promises and what hangs on them could be collected
    const { conn } = await messages({ sessions, send: () => new Promise((r) => { never.push(r); }) });
    const before = await held();
    for (let n = 1; n <= 200; n++) {
      conn.receiveMessage(attachMsg({ sessionId: s.id, mode: 'readonly' }));
      conn.receiveMessage(closeMsg({ channelId: n }));
      await sleep(0);
    }
    await sleep(20);
    assert.deepEqual([s.attachments.size, never.length], [0, 200]);
    const more = await held() - before;
    assert.ok(more < 20, `${more} MiB`);
    sessions.closeAll();
  });

  it('nothing waits any more once a viewer, a session or the host is closed', async () => {
    const { reg, create, attach } = setup();
    const settle = async (a) => { while (a.open.length) { a.open.shift()(); await null; await null; } };
    const leaves = async (end) => {
      const s = create(); const owner = attach(s, 'owner', 'control'); const viewer = attach(s, 'guest', 'readonly');
      const gate = push(s, 6);
      assert.ok(gate);
      end(s, owner, viewer);
      await Promise.race([gate, sleep(3000).then(() => assert.fail('the program still waits'))]);
      const given = [owner.got, viewer.got];
      await settle(owner); await settle(viewer);
      return { given, now: [owner.got, viewer.got], left: waiting(owner, viewer) };
    };
    for (const end of [(s, o, v) => { s.detach(v); s.detach(o); }, (s) => s.dispose(), () => reg.closeAll(), (s, o, v) => { s.finish(0); s.detach(v); s.detach(o); }]) {
      const { given, now, left } = await leaves(end);
      assert.equal(left, 0);
      assert.deepEqual(now, given, 'nothing is sent later');
    }
    reg.closeAll();
  });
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

  it('an operator on a relay hears of the host, not of a program (#442)', async () => {
    // A relay whose host takes nothing: all that comes for it waits.
    const relay = { operates: () => true, connect() {}, touch() {}, drop() {}, forward(from, m) { from.count(m.data.byteLength); return true; } };
    const { conn, closed } = await messages({ relay });
    conn.receiveMessage(reverseConnect({ targetFingerprint: 'host', username: 't' }));
    await sleep(5);
    for (let i = 0; i < 40 && !closed.length; i++) { conn.receiveMessage(sessionData({ channelId: 1, data: new Uint8Array(MIB) })); await sleep(1); }
    assert.deepEqual(closed, [FLOODED_PEER]);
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

  it('a client that keeps to InputCredit is given back what no longer waits, in steps (#484)', () => {
    const c = new InputCredit();
    c.waits(3 * MIB); c.came(3 * MIB - 128);
    assert.equal(c.due(), 0);
    c.waits(-1000);
    assert.equal(c.due(), 0, 'too little to tell');
    c.waits(-MIB);
    assert.deepEqual([c.due(), c.due()], [MIB + 1000, 0]);
    c.waits(-2 * MIB + 1000);
    assert.deepEqual([c.due(), c.due()], [2 * MIB - 1000, 0]);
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
