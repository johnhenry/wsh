// test/rust/wsh-session-access.test.mjs -- who may do what with a session of the Rust `wsh-server`, and that an id a client sends
// counts only for its own connection (`crates/wsh-server/src/session/access.rs`). The Node host's counterpart is
// test/server-session-access.test.mjs.
import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { WshClient, generateKeyPair, exportPublicKeyRaw, exportPublicKeySSH, fingerprint, MSG } from '../../src/index.mjs';
import { WebSocketTransport } from '../../src/transport-ws.mjs';
import * as messages from '../../src/messages.mjs';
import { listeningPort } from './helpers/listening.mjs';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const SERVER_BIN = process.env.WSH_SERVER_BIN ?? path.resolve(import.meta.dirname, '../../target/release/wsh-server');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const text = (s) => new TextEncoder().encode(s);

// A session whose terminal something else keeps open.
const HOLD = "(trap '' HUP; exec sleep 20) & sleep 30";
const OPTIONS = {
  owner: '', other: '', restrict: 'restrict', execonly: 'restrict,permit-exec', forced: `command="date >> $HOME/forced; ${HOLD}"`, limited: 'max-sessions=5',
};
const keys = {};

/** Run `body` with a server of its own (which takes five logins a minute from one address). */
async function withServer(body, more = [], extra = {}) {
  const home = mkdtempSync(path.join(tmpdir(), 'wsh-access-'));
  mkdirSync(path.join(home, '.wsh'));
  const lines = await Promise.all(Object.entries(OPTIONS).map(async ([k, o]) => `${o ? `${o} ` : ''}${await exportPublicKeySSH(keys[k].publicKey)}`));
  writeFileSync(path.join(home, '.wsh', 'authorized_keys'), `${[...lines, ...more].join('\n')}\n`, { mode: 0o600 });
  const proc = spawn(SERVER_BIN, ['--port', '0', '--generate-cert', '--config', '/dev/null/none'], {
    env: { PATH: process.env.PATH, HOME: home, SHELL: '/bin/sh', TERM: 'xterm', ...extra }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  for (const s of [proc.stdout, proc.stderr]) s.on('data', (d) => { log += d; });
  const clients = [];
  let marks = 0;
  try {
    for (let i = 0; !listeningPort(log); i++) {
      assert.ok(i < 300, `the server did not start: ${log}`);
      await sleep(50);
    }
    await body({
      home,
      async login(key, username) {
        const transport = new WebSocketTransport();
        const c = new WshClient({ transportFactories: { ws: () => transport } });
        clients.push(c);
        c.transport = transport;
        await c.connect(`wss://127.0.0.1:${listeningPort(log)}`, { username, keyPair: keys[key], transport: 'ws' });
        return c;
      },
      mark: () => path.join(home, `mark${++marks}`),
    });
  } finally {
    for (const c of clients) await c.disconnect().catch(() => {});
    // It waits for programs that still run when it is asked to end.
    const over = new Promise((r) => proc.once('exit', r));
    proc.kill('SIGKILL');
    await over;
    rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

const appears = async (file, ms = 3000) => { for (const t = Date.now(); Date.now() - t < ms;) { if (existsSync(file)) return true; await sleep(30); } return false; };
/** It does not appear, although whatever makes it had time to. */
const staysAway = async (file) => !(await appears(file, 700));
const settled = (c) => c.listRemoteSessions();
/** Attach; the channel, and the mode the server gave. */
async function attach(c, sid, options) {
  const presence = await c.attachSession(sid, options);
  const mine = presence.attachments.filter((a) => a.channel_id !== undefined).at(-1);
  return { mode: mine.mode, type: (s) => c.sendControl(messages.sessionData({ channelId: mine.channel_id, data: text(s) })) };
}
/** The errors that come to this connection from now on. */
function errorsOf(c) {
  const errors = [];
  const { onControl } = c.transport;
  c.transport.onControl = (m) => { if (m.type === MSG.ERROR) errors.push(m.message); onControl(m); };
  return errors;
}
const refused = (p) => assert.rejects(p, /not authorized/);
const listed = async (c, s) => (await c.listRemoteSessions()).some((x) => x.session_id === s.sessionId);

describe('Rust wsh-server: who may do what with a session', () => {
  before(async () => { for (const k of Object.keys(OPTIONS)) keys[k] = await generateKeyPair(true); });

  for (const key of ['restrict', 'execonly', 'forced', 'limited']) {
    it(`a key with ${JSON.stringify(OPTIONS[key].slice(0, 20))} that says the owner's name reaches nothing`, () => withServer(async ({ login }) => {
      const alice = await login('owner', 'alice');
      const s = await alice.openSession({ type: 'pty' });
      const c = await login(key, 'alice');
      await refused(c.attachSession(s.sessionId));
      await refused(c.resumeSession(s.sessionId, s.resumeToken, { lastSeq: 0 }));
      assert.equal(await listed(c, s), false);
      // No difference to a session that does not exist.
      const unknown = await c.attachSession('no-such-session').catch((e) => e.message);
      assert.equal(unknown, await c.attachSession(s.sessionId).catch((e) => e.message));
    }));
  }

  it('a key without any option that says the owner\'s name may attach', () => withServer(async ({ login, mark }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    const c = await login('other', 'alice');
    assert.equal(await listed(c, s), true);
    const a = await attach(c, s.sessionId);
    assert.equal(a.mode, 'control');
    const m = mark();
    await a.type(`touch ${m}\n`);
    assert.equal(await appears(m), true);
  }));

  for (const [key, name, mode] of [
    ['other', 'reader', 'readonly'], ['other', 'writer', 'control'], ['other', 'whoever', null], ['forced', 'writer', null],
    // Named by its fingerprint, whatever it calls itself; it has options, so it only reads.
    ['restrict', 'writer', 'readonly'], ['restrict', 'whoever', 'readonly'],
  ]) {
    it(`a grant gives what it names, and no more than the key allows: "${key}" as ${name}`, () => withServer(async ({ login, mark }) => {
      const alice = await login('owner', 'alice');
      const s = await alice.openSession({ type: 'pty' });
      await alice.grantSessionAccess(s.sessionId, 'reader', ['read']);
      await alice.grantSessionAccess(s.sessionId, 'writer', ['read', 'write']);
      await alice.grantSessionAccess(s.sessionId, await fingerprint(await exportPublicKeyRaw(keys.restrict.publicKey)), ['control']);
      await settled(alice);
      const c = await login(key, name);
      if (mode === null) return refused(c.attachSession(s.sessionId));
      const a = await attach(c, s.sessionId);
      const m = mark();
      await a.type(`touch ${m}\n`);
      assert.equal(mode === 'control' ? await appears(m) : !(await staysAway(m)), mode === 'control', 'types');
      assert.equal(a.mode, mode);
    }));
  }

  it('a grant by name does not count for a key with options', () => withServer(async ({ login }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    await alice.grantSessionAccess(s.sessionId, 'bob', ['control']);
    await settled(alice);
    const c = await login('restrict', 'bob');
    await refused(c.attachSession(s.sessionId));
    assert.equal(await listed(c, s), false);
  }));

  it('Resume gives what the grant names, and the token no more than the key allows', () => withServer(async ({ login, mark }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    await alice.grantSessionAccess(s.sessionId, 'reader', ['read']);
    await settled(alice);
    const reader = await login('other', 'reader');
    const m = mark();
    const { session } = await reader.resumeSession(s.sessionId, s.resumeToken, { lastSeq: 0 });
    await reader.sendControl(messages.sessionData({ channelId: session.channelId, data: text(`touch ${m}\n`) }));
    assert.equal(await staysAway(m), true, 'a reader typed after Resume');
    for (const [key, mode] of [['other', 'control'], ['restrict', 'readonly'], ['forced', 'readonly']]) {
      assert.equal((await attach(await login(key, 'x'), s.sessionId, { token: s.resumeToken })).mode, mode, key);
    }
  }));

  it('only the owner lets others in, and taking a grant or an invitation back ends what came from it', () => withServer(async ({ login, mark }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    for (const key of ['restrict', 'other']) {
      const c = await login(key, 'alice');
      await c.grantSessionAccess(s.sessionId, 'mallory', ['control']);
      await settled(c);
    }
    await refused((await login('other', 'mallory')).attachSession(s.sessionId));

    await alice.grantSessionAccess(s.sessionId, 'bob', ['control']);
    await settled(alice);
    const bob = await login('other', 'bob');
    const a = await attach(bob, s.sessionId);
    const [m1, m2] = [mark(), mark()];
    await a.type(`touch ${m1}\n`);
    assert.equal(await appears(m1), true);
    await alice.revokeSessionAccess(s.sessionId, 'bob');
    await settled(alice);
    await a.type(`touch ${m2}\n`);
    assert.equal(await staysAway(m2), true, 'typed after the grant was taken back');
  }));

  it('an invitation can be taken back after the server\'s cleaning, and before it is used', () => withServer(async ({ login, mark }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    const invite = async () => (await alice.inviteGuest(s.sessionId, 3600, ['control'])).session_id;
    const guest = await login('other', 'guest');
    const token = await invite();
    const presence = await guest.joinAsGuest(token, 'dev');
    const { channel_id: channelId } = presence.attachments.find((a) => a.channel_id !== undefined);
    const type = (m) => guest.sendControl(messages.sessionData({ channelId, data: text(`touch ${m}\n`) }));
    const [m1, m2] = [mark(), mark()];
    await type(m1);
    assert.equal(await appears(m1), true);
    await sleep(500); // cleaned some times meanwhile
    const heard = errorsOf(alice);
    await alice.revokeGuest(token);
    await settled(alice);
    assert.deepEqual(heard, []);
    await type(m2);
    assert.equal(await staysAway(m2), true, 'the guest typed after the invitation was taken back');
    assert.equal(await listed(guest, s), false);
    const unused = await invite();
    await alice.revokeGuest(unused);
    await settled(alice);
    assert.match((await guest.joinAsGuest(unused, 'dev')).reason, /guest token/);
    assert.equal(await listed(guest, s), false);
  }, [], { WSH_TEST_CLEANING_MS: '50' }));

  it('a grant to a key is taken back however its fingerprint is written, and who takes back nothing hears it', () => withServer(async ({ login, mark }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    const fp = await fingerprint(await exportPublicKeyRaw(keys.other.publicKey));
    const c = await login('other', 'whoever');
    const heard = errorsOf(alice);
    for (const [given, back] of [[fp, fp.toUpperCase()], [fp.toUpperCase(), fp]]) {
      await alice.grantSessionAccess(s.sessionId, given, ['control']);
      await settled(alice);
      const a = await attach(c, s.sessionId);
      assert.equal(a.mode, 'control');
      await alice.revokeSessionAccess(s.sessionId, back);
      await settled(alice);
      const m = mark();
      await a.type(`touch ${m}\n`);
      assert.equal(await staysAway(m), true, 'typed after the grant was taken back');
      await refused(c.attachSession(s.sessionId));
    }
    assert.deepEqual(heard, []);
    await alice.grantSessionAccess(s.sessionId, 'bob', ['read']);
    for (const [principal, why] of [[fp, /nothing to revoke/], ['Bob', /nothing to revoke/], [fp.slice(0, 40), /full fingerprint/]]) {
      await alice.revokeSessionAccess(s.sessionId, principal);
      await settled(alice);
      assert.match(heard.shift() ?? 'no error', why);
    }
    await alice.grantSessionAccess(s.sessionId, fp.slice(0, 40), ['read']);
    await settled(alice);
    assert.match(heard.shift() ?? 'no error', /full fingerprint/);
  }));

  it('RestartPty starts the command of a key that has one, not the client\'s', () => withServer(async ({ login, mark, home }) => {
    // A forced command stays the command.
    const f = await login('forced', 'f');
    const own = await f.openSession({ type: 'exec', command: 'whatever' });
    const times = () => (existsSync(path.join(home, 'forced')) ? readFileSync(path.join(home, 'forced'), 'utf8').trim().split('\n').filter(Boolean).length : 0);
    for (let i = 0; i < 300 && times() < 1; i++) await sleep(30);
    await f.sendControl(messages.detach({ sessionId: own.sessionId }));
    const m = mark();
    await f.restartPty(own.sessionId, `touch ${m}`);
    assert.equal(await staysAway(m), true, 'the client\'s command ran in place of the forced one');
    for (let i = 0; i < 300 && times() < 2; i++) await sleep(30);
    assert.equal(times(), 2, 'the forced one runs again');
  }));

  for (const [key, name] of [['restrict', 'alice'], ['restrict', 'reader'], ['other', 'reader'], ['other', 'mallory']]) {
    it(`RestartPty needs control: "${key}" as ${name} has none`, () => withServer(async ({ login, mark }) => {
      const alice = await login('owner', 'alice');
      const s = await alice.openSession({ type: 'exec', command: HOLD });
      await alice.grantSessionAccess(s.sessionId, 'reader', ['read']);
      await alice.sendControl(messages.detach({ sessionId: s.sessionId }));
      await settled(alice);
      const c = await login(key, name);
      const m = mark();
      await c.restartPty(s.sessionId, `touch ${m}`);
      await settled(c);
      assert.equal(await staysAway(m), true, 'restarted it');
    }));
  }

  it('after a RestartPty everybody attached stays, and hears the new program (#433)', () => withServer(async ({ login }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'exec', command: HOLD, pty: true });
    const second = await login('owner', 'alice');
    let heard1 = ''; let heard2 = '';
    s.onData = (d) => { heard1 += new TextDecoder().decode(d); };
    const p = await second.attachSession(s.sessionId);
    p.session.onData = (d) => { heard2 += new TextDecoder().decode(d); };
    for (const word of ['once', 'twice']) {
      await alice.restartPty(s.sessionId, `echo ${word}-$((1+1)); read l; echo got-$l; sleep 20`);
      for (let i = 0; i < 100 && !(heard1.includes(`${word}-2`) && heard2.includes(`${word}-2`)); i++) await sleep(30);
      assert.match(heard1, new RegExp(`${word}-2`));
      assert.match(heard2, new RegExp(`${word}-2`));
    }
    await s.write('hello\n');
    for (let i = 0; i < 100 && !heard2.includes('got-hello'); i++) await sleep(30);
    assert.match(heard2, /got-hello/);
    assert.equal(await listed(alice, s), true);
  }));

  it('Resize gives the terminal its size, and the program hears it; a reader changes nothing (#432)', () => withServer(async ({ login }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'exec', pty: true, command: 'trap "stty size" WINCH; echo ready; while :; do sleep 0.05; done' });
    let heard = '';
    s.onData = (d) => { heard += new TextDecoder().decode(d); };
    const hears = async (what) => { for (let i = 0; i < 100 && !heard.includes(what); i++) await sleep(30); assert.ok(heard.includes(what), `${what} in ${JSON.stringify(heard)}`); };
    await hears('ready');
    await s.resize(133, 41);
    await hears('41 133');
    await alice.grantSessionAccess(s.sessionId, 'reader', ['read']);
    await settled(alice);
    const reader = await login('other', 'reader');
    const presence = await reader.attachSession(s.sessionId);
    const { channel_id: channelId } = presence.attachments.find((a) => a.channel_id !== undefined);
    await reader.sendControl(messages.resize({ channelId, cols: 77, rows: 22 }));
    await settled(reader);
    const second = await login('other', 'alice');
    const { session } = await second.attachSession(s.sessionId);
    await session.resize(99, 33);
    await hears('33 99');
    assert.equal(heard.includes('22 77'), false);
  }));

  // The same steps as in test/server.test.mjs, on the npm host.
  it('a 0 for columns or rows keeps the last size (#432)', () => withServer(async ({ login }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'exec', pty: true, cols: 80, rows: 24, command: 'trap "stty size" WINCH; stty size; while :; do sleep 0.05; done' });
    let heard = '';
    s.onData = (d) => { heard += new TextDecoder().decode(d); };
    const hears = async (what) => { for (let i = 0; i < 100 && !heard.includes(what); i++) await sleep(30); assert.ok(heard.includes(what), `${what} in ${JSON.stringify(heard)}`); };
    await hears('24 80');
    for (const [c, r, size] of [[100, 30, '30 100'], [0, 40, '40 100'], [90, 0, '40 90']]) { await s.resize(c, r); await hears(size); }
  }));

  it('a key past its `expires` attaches to nothing any more, also with a login from before', async () => {
    keys.soon = await generateKeyPair(true);
    const at = (Math.floor(Date.now() / 1000) + 10) * 1000;
    const line = `expires="${new Date(at).toISOString().replace('.000Z', 'Z')}" ${await exportPublicKeySSH(keys.soon.publicKey)}`;
    await withServer(async ({ login }) => {
      const [a, b] = [await login('soon', 'x'), await login('soon', 'x')];
      const s = await a.openSession({ type: 'pty' });
      await sleep(at - Date.now() + 100);
      await refused(b.attachSession(s.sessionId, { token: s.resumeToken }));
      await refused(b.resumeSession(s.sessionId, s.resumeToken, { lastSeq: 0 }));
      assert.equal(await listed(b, s), false);
    }, [line]);
  });

  it('a channel or upload number of another connection counts for nothing', () => withServer(async ({ login, mark }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    const file = mark();
    const up = await alice.openSession({ type: 'file', command: `upload:${file}` });
    const c = await login('restrict', 'mallory');
    const m0 = mark();
    await c.sendControl(messages.sessionData({ channelId: s.channelId, data: text(`touch ${m0}\n`) }));
    await c.sendControl(messages.signal({ channelId: s.channelId, signal: 'KILL' }));
    await c.sendControl(messages.resize({ channelId: s.channelId, cols: 3, rows: 3 }));
    await c.sendControl(messages.close({ channelId: s.channelId }));
    await c.sendControl(messages.fileChunk({ channelId: up.channelId, offset: 0, data: text('FOREIGN'), isFinal: true, totalSize: 7 }));
    await settled(c);
    const m = mark();
    await s.write(`touch ${m}\n`);
    assert.equal(await appears(m), true, 'alice\'s own channel no longer works');
    assert.equal(existsSync(m0), false);
    await alice.sendControl(messages.fileChunk({ channelId: up.channelId, offset: 0, data: text('mine'), isFinal: true, totalSize: 4 }));
    for (let i = 0; i < 50 && !existsSync(file); i++) await sleep(30); // it is there when it is complete
    assert.equal(readFileSync(file, 'utf8'), 'mine');
  }));

  it('an upload that is cut off leaves the file as it was, and nothing beside it (#458)', () => withServer(async ({ home, login }) => {
    const dir = path.join(home, 'files');
    mkdirSync(dir);
    const file = path.join(dir, 'old');
    writeFileSync(file, 'what was there', { mode: 0o640 });
    const client = await login('owner', 'alice');
    const upload = async (c) => {
      const up = await c.openSession({ type: 'file', command: `upload:${file}` });
      return { up, chunk: (offset, data, isFinal) => c.sendControl(messages.fileChunk({ channelId: up.channelId, offset, data: text(data), isFinal, totalSize: 9 })) };
    };
    const only = async () => { for (let i = 0; i < 100 && readdirSync(dir).length > 1; i++) await sleep(30); return readdirSync(dir); };
    // The client closes the channel; the client is gone.
    const closed = await upload(client);
    await closed.chunk(0, 'half', false);
    await client.sendControl(messages.close({ channelId: closed.up.channelId }));
    const gone = await login('owner', 'alice');
    await (await upload(gone)).chunk(0, 'half', false);
    await settled(gone);
    gone.transport.close();
    assert.deepEqual(await only(), ['old']);
    assert.equal(readFileSync(file, 'utf8'), 'what was there');
    // One that is complete.
    const { up, chunk } = await upload(client);
    const code = new Promise((r) => { up.onExit = r; });
    await chunk(0, 'half', false);
    await settled(client);
    assert.equal(readFileSync(file, 'utf8'), 'what was there');
    await chunk(4, 'whole', true);
    assert.equal(await code, 0);
    assert.deepEqual([readFileSync(file, 'utf8'), statSync(file).mode & 0o777, readdirSync(dir)], ['halfwhole', 0o640, ['old']]);
  }));

  it('every message that names a session is refused to who has nothing to do with it', () => withServer(async ({ login }) => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    const id = s.sessionId;
    const M = messages;
    const attempts = {
      attach: M.attach({ sessionId: id, mode: 'control' }), resume: M.resume({ sessionId: id, token: s.resumeToken, lastSeq: 0 }),
      rename: M.rename({ sessionId: id, name: 'taken' }), restartPty: M.restartPty({ sessionId: id, command: 'date' }),
      recordingExport: M.recordingExport({ sessionId: id, format: 'jsonl' }), commandJournal: M.commandJournal({ sessionId: id, command: 'x', exitCode: 0, timestamp: 1 }),
      suspendSession: M.suspendSession({ sessionId: id, action: 'suspend' }), rateControl: M.rateControl({ sessionId: id, maxBytesPerSec: 1, policy: 'pause' }),
      guestInvite: M.guestInvite({ sessionId: id, ttl: 60, permissions: ['control'] }), shareSession: M.shareSession({ sessionId: id, mode: 'control', ttl: 60 }),
      sessionLink: M.sessionLink({ sourceSession: id, targetHost: 'h', targetPort: 1 }), copilotAttach: M.copilotAttach({ sessionId: id, model: 'm' }),
      copilotSuggest: M.copilotSuggest({ sessionId: id, suggestion: 'x' }), keyExchange: M.keyExchange({ sessionId: id, algorithm: 'x', publicKey: new Uint8Array(32) }),
      encryptedFrame: M.encryptedFrame({ sessionId: id, channelId: s.channelId, nonce: new Uint8Array(12), ciphertext: new Uint8Array(4) }),
      sessionGrant: M.sessionGrant({ sessionId: id, principal: 'mallory', permissions: ['control'] }), sessionRevoke: M.sessionRevoke({ sessionId: id, principal: 'x' }),
      detach: M.detach({ sessionId: id }),
    };
    for (const [key, name] of [['other', 'mallory'], ['restrict', 'alice']]) {
      const c = await login(key, name);
      const { onControl } = c.transport;
      for (const [what, message] of Object.entries(attempts)) {
        const got = await new Promise((resolve) => {
          c.transport.onControl = (m) => {
            onControl(m);
            if ([MSG.ERROR, MSG.DETACH_FAIL].includes(m.type)) resolve(m.message ?? m.reason);
            else resolve(`answered with ${m.type}`);
          };
          setTimeout(() => resolve('not refused'), 1000);
          c.sendControl(message);
        });
        assert.match(String(got), /not authorized/, `${what} by ${key} as ${name}`);
      }
    }
    assert.notEqual((await alice.listRemoteSessions()).find((x) => x.session_id === id).name, 'taken');
  }));
});
