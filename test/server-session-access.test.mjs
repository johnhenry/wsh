// test/server-session-access.test.mjs -- who may do what with a hosted session of `@johnhenry/wsh/server`: the key that opened it
// owns it, its token lets another one in, and nobody gets more than their own key allows. The Rust server's counterpart is
// test/rust/wsh-session-access.test.mjs.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createWshServer } from '@johnhenry/wsh/server';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { sessionData, signal, close, fileChunk } from '../src/messages.mjs';

const text = (s) => new TextEncoder().encode(s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const OPTIONS = {
  owner: '', other: '', restrict: 'restrict', nopty: 'no-pty', forced: 'command="date"', ptyonly: 'capabilities="pty"', both: 'capabilities="pty,exec"',
  full1: 'max-sessions=1',
};

describe('server sessions: who may do what', () => {
  const keys = {};
  let server;
  let url;
  const typed = [];
  const signals = [];
  const clients = [];
  before(async () => {
    const lines = [];
    for (const [name, options] of Object.entries(OPTIONS)) {
      keys[name] = await generateKeyPair(true);
      lines.push(`${options ? `${options} ` : ''}${await exportPublicKeySSH(keys[name].publicKey)}`);
    }
    // A terminal that writes down what reaches it.
    const spawn = () => ({ onData() {}, onExit() {}, write(d) { typed.push(Buffer.from(d).toString()); }, resize() {}, kill(s) { signals.push(s); } });
    server = createWshServer({
      auth: { authorizedKeys: `${lines.join('\n')}\n` }, exec: true, pty: { spawn, shell: '/bin/sh' }, sessions: {},
      targets: { box: { pty: { spawn, shell: '/bin/sh' }, authorize: (who) => who.username !== 'outsider' } },
    });
    url = `ws://127.0.0.1:${(await server.listen()).port}`;
  });
  after(async () => {
    for (const c of clients) await c.disconnect().catch(() => {});
    await server.close();
  });
  async function login(key, username) {
    const c = new WshClient();
    clients.push(c);
    await c.connect(url, { username, keyPair: keys[key], transport: 'ws' });
    return c;
  }
  const reached = async (what) => { await sleep(100); return typed.join('').includes(what); };

  it('the name of the owner gives nothing: no attach, and no session in the list', async () => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    for (const key of ['other', 'restrict']) {
      const c = await login(key, 'alice');
      await assert.rejects(c.attachSession(s.sessionId), /not authorized/);
      await assert.rejects(c.resumeSession(s.sessionId, s.resumeToken), /not authorized/);
      assert.deepEqual(await c.listRemoteSessions(), []);
      assert.equal(typeof (await c.detach(s.sessionId).catch((e) => e.message)), 'string');
    }
  });

  for (const [key, mode] of [['other', 'control'], ['both', 'control'], ['full1', 'control'], ['restrict', 'readonly'], ['nopty', 'readonly'], ['forced', 'readonly'], ['ptyonly', 'readonly']]) {
    it(`with the token, a key with ${JSON.stringify(OPTIONS[key])} gets "${mode}"`, async () => {
      const alice = await login('owner', 'alice');
      const s = await alice.openSession({ type: 'pty' });
      const c = await login(key, 'bob');
      const presence = await c.attachSession(s.sessionId, { token: s.resumeToken });
      const mine = presence.attachments.find((a) => a.channel_id !== undefined);
      assert.equal(mine.mode, mode);
      signals.length = 0;
      await c.sendControl(sessionData({ channelId: mine.channel_id, data: text(`from ${key};`) }));
      await c.sendControl(signal({ channelId: mine.channel_id, signal: 'INT' }));
      assert.equal(await reached(`from ${key};`), mode === 'control');
      assert.equal(signals.length, mode === 'control' ? 1 : 0);
    });
  }

  it('on a target, the token controls only for who may use that target', async () => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty', target: 'box' });
    for (const [name, mode] of [['bob', 'control'], ['outsider', 'readonly']]) {
      const c = await login('other', name);
      const presence = await c.attachSession(s.sessionId, { token: s.resumeToken });
      assert.equal(presence.attachments.find((a) => a.channel_id !== undefined).mode, mode);
    }
  });

  it('a key past its `expires` attaches to nothing any more, also with a login from before', async () => {
    const at = (Math.floor(Date.now() / 1000) + 4) * 1000;
    const keyPair = await generateKeyPair(true);
    const own = createWshServer({
      auth: { authorizedKeys: `expires="${new Date(at).toISOString().replace('.000Z', 'Z')}" ${await exportPublicKeySSH(keyPair.publicKey)}` },
      pty: { spawn: () => ({ onData() {}, onExit() {}, write() {}, resize() {}, kill() {} }), shell: '/bin/sh' }, sessions: {},
    });
    try {
      const to = `ws://127.0.0.1:${(await own.listen()).port}`;
      const [a, b] = [new WshClient(), new WshClient()];
      clients.push(a, b);
      for (const c of [a, b]) await c.connect(to, { username: 'x', keyPair, transport: 'ws' });
      const s = await a.openSession({ type: 'pty' });
      await sleep(at - Date.now() + 100);
      await assert.rejects(b.attachSession(s.sessionId, { token: s.resumeToken }), /not authorized/);
      await assert.rejects(b.resumeSession(s.sessionId, s.resumeToken, { lastSeq: 0 }), /not authorized/);
    } finally { await own.close(); }
  });

  it('a channel number counts only on its own connection', async () => {
    const alice = await login('owner', 'alice');
    const s = await alice.openSession({ type: 'pty' });
    const c = await login('other', 'mallory');
    signals.length = 0;
    await c.sendControl(sessionData({ channelId: s.channelId, data: text('foreign;') }));
    await c.sendControl(signal({ channelId: s.channelId, signal: 'KILL' }));
    await c.sendControl(fileChunk({ channelId: s.channelId, offset: 0, data: text('foreign;'), isFinal: true, totalSize: 8 }));
    await c.sendControl(close({ channelId: s.channelId }));
    await c.listRemoteSessions();
    assert.equal(await reached('foreign;'), false);
    assert.deepEqual(signals, []);
    await s.write('still there;');
    assert.equal(await reached('still there;'), true);
  });
});
