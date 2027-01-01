// test/server-parity.test.mjs -- host key / TOFU, password auth, fileWrite / fileRename
// for `@johnhenry/wsh/server`, driven by the stock client.
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, readFile, mkdir, symlink, stat, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createWshServer, hashPassword, passwordVerifier } from '@johnhenry/wsh/server';
import { createMemoryHost, createSocketPair } from '@johnhenry/wsh/memory';
import { FailureLimiter } from '../src/server/auth.mjs';
import {
  WshClient, WshKnownHosts, HostKeyError, generateKeyPair, exportPublicKeySSH, exportPublicKeyRaw,
  fingerprint, sign, MSG, WshTransport, WebSocketTransport,
} from '@johnhenry/wsh';
import { hostKeyProofMessage, newHostKeyNonce, toHex } from '../src/host-key.mjs';

const dec = new TextDecoder();

async function start(opts) {
  const server = createWshServer(opts);
  const { port } = await server.listen();
  return { server, port, url: `ws://127.0.0.1:${port}` };
}

async function refusal(promise) {
  try { await promise; } catch (e) { return e; }
  assert.fail('expected the call to be refused');
}

let keyPair;
let authorizedKeys;
before(async () => {
  keyPair = await generateKeyPair(true);
  authorizedKeys = await exportPublicKeySSH(keyPair.publicKey);
});

describe('host key advertisement and pinning', () => {
  it('surfaces the verified host key (client.hostKey, onHostKey) with no policy', async () => {
    const { server, url } = await start({ auth: { authorizedKeys }, hostKey: true });
    try {
      const seen = [];
      const client = new WshClient();
      client.onHostKey = (hk) => { seen.push(hk); };
      await client.connect(url, { username: 'alice', keyPair });
      const advertised = server.hostKey();
      assert.equal(client.hostKey.fingerprint, advertised.fingerprint);
      assert.equal(client.hostKey.openssh, advertised.openssh);
      assert.deepEqual(client.hostKey.publicKey, advertised.publicKey);
      assert.equal(client.hostKey.status, 'unpinned');
      assert.equal(seen.length, 1);
      assert.equal(seen[0].fingerprint, advertised.fingerprint);
      await client.disconnect();
    } finally { await server.close(); }
  });

  it('expectHostKey accepts a fingerprint, an ssh-ed25519 line, or raw key bytes', async () => {
    const { server, url } = await start({ auth: { authorizedKeys }, hostKey: true });
    try {
      const hk = server.hostKey();
      for (const expectHostKey of [hk.fingerprint, `sha256:${hk.fingerprint}`, hk.openssh, hk.publicKey]) {
        const client = new WshClient();
        await client.connect(url, { username: 'alice', keyPair, expectHostKey });
        assert.equal(client.hostKey.status, 'pinned');
        await client.disconnect();
      }
    } finally { await server.close(); }
  });

  it('refuses a mismatched pin BEFORE sending any credential', async () => {
    let authorizeCalls = 0;
    let passwordCalls = 0;
    const { server, url } = await start({
      auth: { authorizedKeys, authorize: () => { authorizeCalls++; return true; }, password: () => { passwordCalls++; return true; } },
      hostKey: true,
    });
    try {
      const wrong = 'ab'.repeat(32);
      for (const creds of [{ keyPair }, { password: 'hunter2' }]) {
        const err = await refusal(new WshClient().connect(url, { username: 'alice', ...creds, expectHostKey: wrong }));
        assert.ok(err instanceof HostKeyError);
        assert.equal(err.code, 'HOST_KEY_MISMATCH');
        assert.equal(err.expected, wrong);
        assert.equal(err.actual, server.hostKey().fingerprint);
      }
      assert.equal(authorizeCalls, 0, 'no signature reached the host');
      assert.equal(passwordCalls, 0, 'the password was never sent');
    } finally { await server.close(); }
  });

  it('refuses when a pin is requested but the host has no host key', async () => {
    const { server, url } = await start({ auth: { authorizedKeys } });
    try {
      const plain = new WshClient();
      await plain.connect(url, { username: 'alice', keyPair });
      assert.equal(plain.hostKey, null);
      await plain.disconnect();
      const err = await refusal(new WshClient().connect(url, { username: 'alice', keyPair, expectHostKey: 'ab'.repeat(32) }));
      assert.equal(err.code, 'HOST_KEY_MISSING');
      const err2 = await refusal(new WshClient().connect(url, { username: 'alice', keyPair, knownHosts: new WshKnownHosts() }));
      assert.equal(err2.code, 'HOST_KEY_MISSING');
    } finally { await server.close(); }
  });

  it('knownHosts: refuses an unseen host unless trustOnFirstUse, then pins and refuses a changed key', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'wsh-hk-'));
    const file = path.join(dir, 'host_key');
    const knownHosts = new WshKnownHosts();
    try {
      let ctx = await start({ auth: { authorizedKeys }, hostKey: { file } });
      const label = 'myhost:22';
      const unknown = await refusal(new WshClient().connect(ctx.url, { username: 'alice', keyPair, knownHosts, hostLabel: label }));
      assert.equal(unknown.code, 'HOST_KEY_UNKNOWN');
      assert.equal(knownHosts.list().length, 0, 'a refused host is not pinned');

      const first = new WshClient();
      await first.connect(ctx.url, { username: 'alice', keyPair, knownHosts, hostLabel: label, trustOnFirstUse: true });
      assert.equal(first.hostKey.status, 'unknown');
      await first.disconnect();
      assert.deepEqual(knownHosts.list(), [{ host: label, fingerprint: ctx.server.hostKey().fingerprint }]);
      const pinnedFp = ctx.server.hostKey().fingerprint;

      // Restart with the same persisted key: still the same host.
      await ctx.server.close();
      ctx = await start({ auth: { authorizedKeys }, hostKey: { file } });
      assert.equal(ctx.server.hostKey().fingerprint, pinnedFp, 'file-backed host key survives a restart');
      assert.equal((await stat(file)).mode & 0o077, 0, 'host key file is private');
      const again = new WshClient();
      await again.connect(ctx.url, { username: 'alice', keyPair, knownHosts, hostLabel: label });
      assert.equal(again.hostKey.status, 'known');
      await again.disconnect();

      // An impostor / reinstalled host on the same label.
      await ctx.server.close();
      ctx = await start({ auth: { authorizedKeys }, hostKey: true });
      const err = await refusal(new WshClient().connect(ctx.url, { username: 'alice', keyPair, knownHosts, hostLabel: label, trustOnFirstUse: true }));
      assert.equal(err.code, 'HOST_KEY_MISMATCH');
      assert.equal(err.expected, pinnedFp);
      assert.equal(knownHosts.list()[0].fingerprint, pinnedFp, 'a changed key never overwrites the pin');
      await ctx.server.close();
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  it('onHostKey can refuse a host (return false) or accept an unseen one for pinning', async () => {
    const { server, url } = await start({ auth: { authorizedKeys }, hostKey: true });
    try {
      const err = await refusal(new WshClient().connect(url, { username: 'alice', keyPair, onHostKey: () => false }));
      assert.equal(err.code, 'HOST_KEY_REJECTED');
      const knownHosts = new WshKnownHosts();
      const ok = new WshClient();
      await ok.connect(url, { username: 'alice', keyPair, knownHosts, onHostKey: (hk) => hk.status === 'unknown' });
      assert.equal(knownHosts.list().length, 1);
      await ok.disconnect();
    } finally { await server.close(); }
  });

  it('WshClient.exec passes the pin through', async () => {
    const { server, url } = await start({ auth: { authorizedKeys }, hostKey: true, exec: true });
    try {
      const { stdout } = await WshClient.exec(url, 'echo hello', {
        username: 'alice', keyPair, expectHostKey: server.hostKey().fingerprint, timeout: 5000,
      });
      assert.equal(dec.decode(stdout), 'hello\n');
      const err = await refusal(WshClient.exec(url, 'echo hello', { username: 'alice', keyPair, expectHostKey: 'cd'.repeat(32) }));
      assert.equal(err.code, 'HOST_KEY_MISMATCH');
    } finally { await server.close(); }
  });

  describe('a forged advertisement', () => {
    /** A transport that plays a server, letting each test choose what ServerHello claims. */
    class FakeHost extends WshTransport {
      constructor(makeHello) { super(); this.makeHello = makeHello; }
      async _doConnect() {}
      async _doClose() {}
      async _doOpenStream() { throw new Error('unused'); }
      async _doSendControl(msg) {
        if (msg.type !== MSG.HELLO) return;
        const nonce = msg.features.find((f) => f.startsWith('host-key-nonce:')).slice('host-key-nonce:'.length);
        const hello = await this.makeHello({ nonce, username: msg.username });
        setTimeout(() => this._emitControl(hello), 0);
      }
    }
    const advert = (hostKeys, sessionId, sig, fp) => ({
      type: MSG.SERVER_HELLO, session_id: sessionId, host_fingerprint: fp,
      features: [`host-key:${toHex(hostKeys.raw)}`, `host-key-sig:${toHex(sig)}`],
    });
    const attempt = (makeHello) => new WshClient().connectWithTransport(new FakeHost(makeHello), 'wsh://x/', {
      username: 'alice', keyPair, timeout: 500,
    });

    it('rejects a replayed proof (signed over a different client nonce), a bad signature, and a fingerprint mismatch', async () => {
      const kp = await generateKeyPair(true);
      const raw = await exportPublicKeyRaw(kp.publicKey);
      const fp = await fingerprint(raw);
      const hostKeys = { raw };
      // Proof is genuine for a nonce the client did not send -> replay.
      const replay = await refusal(attempt(async ({ username }) =>
        advert(hostKeys, 'sid', await sign(kp.privateKey, hostKeyProofMessage({ sessionId: 'sid', clientNonce: newHostKeyNonce(), username })), fp)));
      assert.equal(replay.code, 'HOST_KEY_INVALID');
      const garbage = await refusal(attempt(async () => advert(hostKeys, 'sid', new Uint8Array(64), fp)));
      assert.equal(garbage.code, 'HOST_KEY_INVALID');
      const wrongFp = await refusal(attempt(async ({ nonce, username }) =>
        advert(hostKeys, 'sid', await sign(kp.privateKey, hostKeyProofMessage({ sessionId: 'sid', clientNonce: nonce, username })), 'ee'.repeat(32))));
      assert.equal(wrongFp.code, 'HOST_KEY_INVALID');
    });

    it('a bare fingerprint with no key or proof cannot satisfy a pin', async () => {
      const err = await new WshClient().connectWithTransport(
        new FakeHost(async () => ({ type: MSG.SERVER_HELLO, session_id: 's', host_fingerprint: 'ab'.repeat(32), features: [] })),
        'wsh://x/', { username: 'alice', keyPair, timeout: 500, expectHostKey: 'ab'.repeat(32) },
      ).catch((e) => e);
      assert.equal(err.code, 'HOST_KEY_MISSING');
    });
  });
});

describe('password auth', () => {
  const users = { alice: 'correct horse', bob: 'battery staple' };
  const password = async (u, p) => users[u] === p;

  it('accepts the right password and refuses the wrong one, unknown users, and non-strings', async () => {
    const { server, url } = await start({ auth: { password, rateLimit: { failureDelayMs: 0 } }, exec: true });
    try {
      const { stdout } = await WshClient.exec(url, 'echo hi', { username: 'bob', password: 'battery staple', timeout: 5000 });
      assert.equal(dec.decode(stdout), 'hi\n');
      const bad = await refusal(new WshClient().connect(url, { username: 'alice', password: 'nope' }));
      assert.match(bad.message, /authentication failed/);
      const nobody = await refusal(new WshClient().connect(url, { username: 'mallory', password: 'x' }));
      assert.match(nobody.message, /authentication failed/);
    } finally { await server.close(); }
  });

  it('is independent of key auth: a password-only host refuses keys, a key-only host refuses passwords', async () => {
    const pwOnly = await start({ auth: { password } });
    const keyOnly = await start({ auth: { authorizedKeys } });
    try {
      const a = await refusal(new WshClient().connect(pwOnly.url, { username: 'alice', keyPair }));
      assert.match(a.message, /pubkey auth is not enabled/);
      const b = await refusal(new WshClient().connect(keyOnly.url, { username: 'alice', password: 'correct horse' }));
      assert.match(b.message, /password auth is not enabled/);
    } finally { await pwOnly.server.close(); await keyOnly.server.close(); }
  });

  it('a host with both methods serves both', async () => {
    const { server, url } = await start({ auth: { authorizedKeys, password, rateLimit: { failureDelayMs: 0 } } });
    try {
      const k = new WshClient(); await k.connect(url, { username: 'alice', keyPair }); await k.disconnect();
      const p = new WshClient(); await p.connect(url, { username: 'alice', password: 'correct horse' }); await p.disconnect();
    } finally { await server.close(); }
  });

  it('a throwing password callback is a refusal, not a crash', async () => {
    const { server, url } = await start({ auth: { password: () => { throw new Error('db down'); }, rateLimit: { failureDelayMs: 0 } } });
    try {
      const err = await refusal(new WshClient().connect(url, { username: 'alice', password: 'x' }));
      assert.match(err.message, /authentication failed/);
    } finally { await server.close(); }
  });

  it('rate-limits failures: after maxFailures the callback is no longer consulted, even for the right password', async () => {
    let calls = 0;
    const { server, url } = await start({
      auth: { password: async (u, p) => { calls++; return users[u] === p; }, rateLimit: { maxFailures: 3, lockoutMs: 60_000, failureDelayMs: 0 } },
    });
    try {
      for (let i = 0; i < 3; i++) await refusal(new WshClient().connect(url, { username: 'alice', password: `wrong${i}` }));
      assert.equal(calls, 3);
      const locked = await refusal(new WshClient().connect(url, { username: 'alice', password: 'correct horse' }));
      assert.match(locked.message, /too many failed attempts/);
      assert.equal(calls, 3, 'the callback was not called while locked out');
    } finally { await server.close(); }
  });

  it('the throttle counts a peer by its address, however that is written', async () => {
    let calls = 0;
    const password = async () => { calls++; return false; };
    const rateLimit = { maxFailures: 2, lockoutMs: 60_000, failureDelayMs: 0 };
    for (const make of [() => createWshServer({ auth: { password, rateLimit } }), () => createMemoryHost({ auth: { password, rateLimit } })]) {
      calls = 0;
      const host = make();
      try {
        const seen = [];
        for (const address of ['192.0.2.7', '::ffff:192.0.2.7', '::FFFF:c000:207', '192.0.2.8']) {
          const WebSocket = class { constructor() { const [c, s] = createSocketPair(); void host.accept(s, { remote: { address } }); return c; } };
          const client = new WshClient({ transportFactories: { ws: () => new WebSocketTransport({ WebSocket }) } });
          const err = await refusal(client.connect('ws://unused/', { username: 'alice', password: 'wrong', transport: 'ws' }));
          seen.push(/too many failed attempts/.test(err.message));
        }
        assert.deepEqual(seen, [false, false, true, false]);
        assert.equal(calls, 3);
      } finally { await host.close(); }
    }
  });

  it('the throttle counts the IPv6 addresses of one /64 as one peer, and no IPv4 address or other network with them', async () => {
    let calls = 0;
    const password = async () => { calls++; return false; };
    const rateLimit = { maxFailures: 5, lockoutMs: 60_000, failureDelayMs: 0 };
    for (const make of [() => createWshServer({ auth: { password, rateLimit } }), () => createMemoryHost({ auth: { password, rateLimit } })]) {
      calls = 0;
      const host = make();
      const guess = async (address) => {
        const WebSocket = class { constructor() { const [c, s] = createSocketPair(); void host.accept(s, { remote: { address } }); return c; } };
        const client = new WshClient({ transportFactories: { ws: () => new WebSocketTransport({ WebSocket }) } });
        const err = await refusal(client.connect('ws://unused/', { username: 'alice', password: 'wrong', transport: 'ws' }));
        return !/too many failed attempts/.test(err.message);
      };
      const guesses = async (addresses) => { let n = 0; for (const a of addresses) if (await guess(a)) n++; return n; };
      const twenty = Array.from({ length: 20 }, (_, i) => i + 1);
      try {
        assert.equal(await guesses(twenty.map((i) => `2001:db8:1:2:${i.toString(16)}::${i}`)), 5, 'one /64');
        assert.equal(calls, 5);
        assert.equal(await guesses(['2001:db8:1:3::1']), 1, 'the /64 beside it');
        assert.equal(await guesses(twenty.map((i) => `::ffff:192.0.2.${i}`)), 20, 'mapped IPv4 addresses are IPv4 addresses, each its own');
        assert.equal(await guesses(twenty.map((i) => `64:ff9b::198.51.100.${i}`)), 20, 'so are those behind a translator, which are all in one /64');
        assert.equal(await guesses(Array(7).fill('::1')), 5);
        assert.equal(await guesses(['127.0.0.1']), 1, '::1 and 127.0.0.1 are two');
      } finally { await host.close(); }
    }
  });

  it('a success clears the failure count; a custom key separates callers', async () => {
    const { server, url } = await start({
      auth: { password, rateLimit: { maxFailures: 2, failureDelayMs: 0, key: ({ username }) => username } },
    });
    try {
      await refusal(new WshClient().connect(url, { username: 'alice', password: 'bad' }));
      const ok = new WshClient(); await ok.connect(url, { username: 'alice', password: 'correct horse' }); await ok.disconnect();
      await refusal(new WshClient().connect(url, { username: 'alice', password: 'bad' }));
      const still = new WshClient(); await still.connect(url, { username: 'alice', password: 'correct horse' }); await still.disconnect();
      // bob is a different key: alice's failures never touched him
      await refusal(new WshClient().connect(url, { username: 'alice', password: 'bad' }));
      await refusal(new WshClient().connect(url, { username: 'alice', password: 'bad' }));
      const bob = new WshClient(); await bob.connect(url, { username: 'bob', password: 'battery staple' }); await bob.disconnect();
    } finally { await server.close(); }
  });

  it('FailureLimiter: window expiry and lockout expiry', async () => {
    let t = 0;
    const l = new FailureLimiter({ maxFailures: 2, windowMs: 1000, lockoutMs: 500, now: () => t });
    const fail = async () => (await l.take('k')).end(false);
    await fail(); assert.equal(l.lockedFor('k'), 0);
    await fail(); assert.equal(l.lockedFor('k'), 500);
    t = 499; assert.equal(l.lockedFor('k'), 1);
    assert.equal(await l.take('k'), null);
    t = 501; assert.equal(l.lockedFor('k'), 0);
    const one = await l.take('k'); // the window is not over: one check at a time
    const gone = new AbortController(); const second = l.take('k', gone.signal); gone.abort();
    assert.equal(await second, null);
    one.end(false); assert.equal(l.lockedFor('k'), 500, 'one more failure locks it again');
    t = 5000; await fail(); assert.equal(l.lockedFor('k'), 0, 'old failures aged out of the window');
  });

  it('FailureLimiter: failures on both sides of a minute count together', async () => {
    let t = 0;
    const l = new FailureLimiter({ now: () => t });
    for (const at of [0, 59_000, 59_000, 59_000, 59_000 + 1]) { assert.equal(l.lockedFor('k'), 0); t = at; (await l.take('k')).end(false); }
    assert.equal(l.lockedFor('k'), 60_000);
    const m = new FailureLimiter({ now: () => t });
    t = 0; (await m.take('k')).end(false);
    t = 59_000; for (let i = 0; i < 3; i++) (await m.take('k')).end(false);
    t = 61_000; (await m.take('k')).end(false); assert.equal(m.lockedFor('k'), 0);
    (await m.take('k')).end(false); assert.equal(m.lockedFor('k'), 60_000);
  });

  it('a login of one\'s own does not clear the failures for other users', async () => {
    const rateLimit = { maxFailures: 3, lockoutMs: 60_000, failureDelayMs: 0 };
    for (const make of [() => createWshServer({ auth: { password, rateLimit } }), () => createMemoryHost({ auth: { password, rateLimit } })]) {
      const host = make();
      const login = (username, pw) => {
        const WebSocket = class { constructor() { const [c, s] = createSocketPair(); void host.accept(s, { remote: { address: '192.0.2.7' } }); return c; } };
        return [new WshClient({ transportFactories: { ws: () => new WebSocketTransport({ WebSocket }) } }), { username, password: pw, transport: 'ws' }];
      };
      const wrong = async (username) => { const [c, o] = login(username, 'wrong'); return (await refusal(c.connect('ws://unused/', o))).message; };
      const right = async () => { const [c, o] = login('alice', users.alice); await c.connect('ws://unused/', o); await c.disconnect(); };
      try {
        for (let i = 0; i < 3; i++) { assert.match(await wrong('bob'), /authentication failed/); if (i < 2) await right(); }
        assert.match(await wrong('bob'), /too many failed attempts/);
      } finally { await host.close(); }
    }
  });

  it('FailureLimiter: a success clears the failures of its own user only', async (ctx) => {
    ctx.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
    const l = new FailureLimiter({ maxFailures: 2, windowMs: 600_000, now: () => Date.now() });
    const take = (user) => l.take('k', undefined, user);
    (await take('alice')).end(false);
    (await take('alice')).end(true);
    (await take('bob')).end(false);
    (await take('alice')).end(true);
    assert.equal(l.lockedFor('k'), 0);
    (await take('bob')).end(false);
    assert.ok(l.lockedFor('k') > 0, 'two for bob, with a login of alice between');

    // A slow check that counted as a failure, and was part of a lockout, succeeds after all: bob's failure stays.
    const m = new FailureLimiter({ maxFailures: 2, windowMs: 600_000, now: () => Date.now() });
    const slow = await m.take('k', undefined, 'alice');
    ctx.mock.timers.tick(60_000);
    (await m.take('k', undefined, 'bob')).end(false);
    assert.ok(m.lockedFor('k') > 0);
    slow.end(true);
    assert.equal(m.lockedFor('k'), 0);
    (await m.take('k', undefined, 'bob')).end(false);
    assert.ok(m.lockedFor('k') > 0);
  });

  it('FailureLimiter: a place is given back once, and one that was not used is no success', async () => {
    const l = new FailureLimiter({ maxFailures: 2 });
    (await l.take('k')).end(false);
    const unused = await l.take('k'); unused.end(null); unused.end(true);
    (await l.take('k')).end(false);
    assert.ok(l.lockedFor('k') > 0);
  });

  it('FailureLimiter: a check that never answers counts as a failure after a minute, and not for ever', async (ctx) => {
    ctx.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
    const l = new FailureLimiter({ maxFailures: 2, now: () => Date.now() });
    const stuck = [await l.take('k'), await l.take('k')];
    const waits = l.take('k');
    ctx.mock.timers.tick(8_000); assert.equal(await waits, null, 'it waited 8 s');
    ctx.mock.timers.tick(52_000); assert.ok(l.lockedFor('k') > 0);
    stuck[0].end(false); // too late to count twice
    ctx.mock.timers.tick(60_000); assert.equal(l.lockedFor('k'), 0);
    const again = [await l.take('k'), await l.take('k')]; assert.ok(again.every(Boolean));
    again[0].end(false); stuck[1].end(true); // an answer after all: a success
    assert.ok(await l.take('k'));
  });

  describe('logins at the same moment', () => {
    const hosts = { createWshServer, createMemoryHost };
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    /** `connect(password, address)` of a new client, and its socket. */
    const dialler = (host) => (password, address = '192.0.2.7') => {
      let socket;
      const WebSocket = class { constructor() { const [c, s] = createSocketPair(); socket = c; void host.accept(s, { remote: { address } }); return c; } };
      const client = new WshClient({ transportFactories: { ws: () => new WebSocketTransport({ WebSocket }) } });
      const result = client.connect('ws://unused/', { username: 'alice', password, transport: 'ws' }).then(() => 'ok', (e) => e.code ?? e.message);
      return { result, drop: () => socket.close() };
    };
    const count = (list) => list.reduce((o, r) => ({ ...o, [r]: (o[r] ?? 0) + 1 }), {});

    for (const [name, make] of Object.entries(hosts)) {
      for (const [how, answer] of Object.entries({ sync: () => false, async: async () => false, slow: () => wait(40).then(() => false), throws: () => { throw new Error('no database'); }, rejects: () => wait(10).then(() => { throw new Error('no database'); }) })) {
        it(`${name}: of 40 wrong passwords 5 are checked (${how})`, async () => {
          let calls = 0;
          const host = make({ auth: { password: () => { calls++; return answer(); }, rateLimit: { failureDelayMs: 0 } } });
          try {
            const dial = dialler(host);
            const results = await Promise.all(Array.from({ length: 40 }, (_, i) => dial(`wrong${i}`).result));
            assert.equal(calls, 5);
            assert.deepEqual(count(results), { AUTH_UNAUTHORIZED: 5, AUTH_RATE_LIMITED: 35 });
            assert.equal(await dial('right').result, 'AUTH_RATE_LIMITED');
            assert.equal(calls, 5);
          } finally { await host.close(); }
        });
      }

      it(`${name}: 40 right passwords all get in, also after 4 wrong ones`, async () => {
        let now = 0; let most = 0;
        const host = make({ auth: { password: async (_u, p) => { most = Math.max(most, ++now); await wait(20); now--; return p === 'right'; }, rateLimit: { failureDelayMs: 0 } } });
        try {
          const dial = dialler(host);
          assert.deepEqual(count(await Promise.all(Array.from({ length: 40 }, () => dial('right').result))), { ok: 40 });
          assert.equal(most, 5);
          for (let i = 0; i < 4; i++) assert.equal(await dial('wrong').result, 'AUTH_UNAUTHORIZED');
          assert.deepEqual(count(await Promise.all(Array.from({ length: 10 }, () => dial('right').result))), { ok: 10 });
        } finally { await host.close(); }
      });

      it(`${name}: a client that goes while it waits is not checked, and holds nobody up; another peer does not wait`, async () => {
        const open = []; const checked = [];
        const host = make({ auth: { password: (_u, p) => { checked.push(p); return new Promise((r) => open.push(r)); }, rateLimit: { maxFailures: 1, failureDelayMs: 0 } } });
        try {
          const dial = dialler(host);
          const first = dial('first'); while (!open.length) await wait(5);
          const leaves = dial('leaves'); await wait(30);
          const last = dial('last'); await wait(30);
          leaves.drop(); await wait(30);
          const other = dial('other', '192.0.2.8'); while (open.length < 2) await wait(5);
          assert.deepEqual(checked, ['first', 'other']);
          open[1](true); assert.equal(await other.result, 'ok');
          open[0](true); assert.equal(await first.result, 'ok');
          while (open.length < 3) await wait(5);
          open[2](true); assert.equal(await last.result, 'ok');
          assert.deepEqual(checked, ['first', 'other', 'last']);
        } finally { await host.close(); }
      });

      it(`${name}: a client that goes during its check has used its guess; no more than 1000 wait`, async () => {
        const open = [];
        const host = make({ auth: { password: () => new Promise((r) => open.push(r)), rateLimit: { maxFailures: 2, failureDelayMs: 0 } } });
        try {
          const dial = dialler(host);
          const two = [dial('a'), dial('b')]; while (open.length < 2) await wait(5);
          for (const d of two) d.drop();
          const rest = Array.from({ length: 1003 }, () => dial('c').result);
          const early = await Promise.race(rest);
          assert.equal(early, 'AUTH_RATE_LIMITED');
          await wait(50); assert.equal(open.length, 2);
          for (const answer of open) answer(false);
          assert.deepEqual(count(await Promise.all(rest)), { AUTH_RATE_LIMITED: 1003 });
          assert.equal(open.length, 2);
        } finally { await host.close(); }
      });
    }

    it('200 right passwords with scrypt all get in', async () => {
      const verify = passwordVerifier({ alice: await hashPassword('right', { ln: 14 }) });
      const host = createMemoryHost({ auth: { password: verify } });
      try {
        const dial = dialler(host);
        assert.deepEqual(count(await Promise.all(Array.from({ length: 200 }, () => dial('right').result))), { ok: 200 });
      } finally { await host.close(); }
    });

    it('over real sockets, with a key of your own', async () => {
      let calls = 0;
      const { server, url } = await start({ auth: { password: async () => { calls++; await wait(20); return false; }, rateLimit: { failureDelayMs: 0, key: ({ username }) => username } } });
      try {
        const guess = (username) => new WshClient().connect(url, { username, password: 'wrong' }).catch((e) => e.code);
        await Promise.all(Array.from({ length: 30 }, (_, i) => guess(i % 2 ? 'alice' : 'bob')));
        assert.equal(calls, 10);
      } finally { await server.close(); }
    });
  });

  it('works together with a verified host key (password sent only to the pinned host)', async () => {
    const { server, url } = await start({ auth: { password, rateLimit: { failureDelayMs: 0 } }, hostKey: true });
    try {
      const c = new WshClient();
      await c.connect(url, { username: 'alice', password: 'correct horse', expectHostKey: server.hostKey().fingerprint });
      assert.equal(c.hostKey.status, 'pinned');
      await c.disconnect();
    } finally { await server.close(); }
  });
});

describe('fileWrite / fileRename through the stock client', () => {
  let root; let outside; let ctx; let client;
  before(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'wsh-fs-'));
    outside = await mkdtemp(path.join(tmpdir(), 'wsh-out-'));
    await writeFile(path.join(root, 'a.txt'), 'hello world');
    await mkdir(path.join(root, 'sub'));
    await writeFile(path.join(outside, 'secret.txt'), 'secret');
    await symlink(outside, path.join(root, 'escape'));
    ctx = await start({ auth: { authorizedKeys }, fs: { root, maxFileBytes: 300_000 } });
    client = new WshClient();
    await client.connect(ctx.url, { username: 'alice', keyPair });
  });
  after(async () => {
    await client.disconnect();
    await ctx.server.close();
    await rm(root, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  });

  it('advertises file-write and file-rename only when fs is configured', async () => {
    assert.ok(client.hasFeature('file-write'));
    assert.ok(client.hasFeature('file-rename'));
    const bare = await start({ auth: { authorizedKeys } });
    try {
      const c = new WshClient();
      await c.connect(bare.url, { username: 'alice', keyPair });
      await assert.rejects(c.fileWrite('x', 'y'), /does not support file write/);
      await assert.rejects(c.fileRename('x', 'y'), /does not support file rename/);
      await c.disconnect();
    } finally { await bare.server.close(); }
  });

  it('round trip: write, read back, rename, list, remove', async () => {
    const w = await client.fileWrite('note.txt', 'first draft');
    assert.equal(w.success, true);
    assert.equal(w.metadata.written, 11);
    assert.equal(await readFile(path.join(root, 'note.txt'), 'utf8'), 'first draft');
    const r = await client.fileRead('note.txt', 0, 100);
    assert.equal(dec.decode(r.metadata.data), 'first draft');

    const mv = await client.fileRename('note.txt', 'sub/final.txt');
    assert.equal(mv.success, true, mv.error_message);
    await assert.rejects(stat(path.join(root, 'note.txt')));
    assert.equal(await readFile(path.join(root, 'sub/final.txt'), 'utf8'), 'first draft');
    const ls = await client.fileList('sub');
    assert.deepEqual(ls.entries.map((e) => e.name), ['final.txt']);
    assert.equal((await client.fileRemove('sub/final.txt')).success, true);
  });

  it('write replaces by default, writes in place at an offset, and sends binary and multi-chunk data intact', async () => {
    await client.fileWrite('b.bin', 'AAAAAAAA');
    await client.fileWrite('b.bin', 'xy', 3);
    assert.equal(await readFile(path.join(root, 'b.bin'), 'utf8'), 'AAAxyAAA');
    await client.fileWrite('b.bin', 'Z');
    assert.equal(await readFile(path.join(root, 'b.bin'), 'utf8'), 'Z');

    const big = new Uint8Array(200_000).map((_, i) => (i * 31) % 256);
    assert.equal((await client.fileWrite('big.bin', big)).success, true);
    assert.deepEqual(new Uint8Array(await readFile(path.join(root, 'big.bin'))), big);
    assert.equal((await client.fileWrite('empty.bin', new Uint8Array(0))).success, true);
    assert.equal((await stat(path.join(root, 'empty.bin'))).size, 0);
  });

  it('refuses traversal, symlink escapes and the root for both write and rename', async () => {
    for (const bad of ['../evil.txt', '/../evil.txt', 'escape/evil.txt', 'escape/secret.txt']) {
      const w = await client.fileWrite(bad, 'pwn');
      assert.equal(w.success, false, `write ${bad}`);
      assert.match(w.error_message, /escapes the file root/);
    }
    await assert.rejects(stat(path.join(outside, 'evil.txt')));
    assert.equal(await readFile(path.join(outside, 'secret.txt'), 'utf8'), 'secret');

    // out of the root, via ..
    const out = await client.fileRename('a.txt', '../stolen.txt');
    assert.equal(out.success, false);
    assert.match(out.error_message, /escapes the file root/);
    // out of the root, via a symlinked directory
    const viaLink = await client.fileRename('a.txt', 'escape/stolen.txt');
    assert.equal(viaLink.success, false);
    assert.match(viaLink.error_message, /escapes the file root/);
    // IN from outside, via a symlink
    const inFrom = await client.fileRename('escape/secret.txt', 'got.txt');
    assert.equal(inFrom.success, false);
    assert.match(inFrom.error_message, /escapes the file root/);
    assert.equal(await readFile(path.join(root, 'a.txt'), 'utf8'), 'hello world');
    assert.equal(await readFile(path.join(outside, 'secret.txt'), 'utf8'), 'secret');
    assert.deepEqual((await readdir(outside)).sort(), ['secret.txt']);

    for (const [from, to] of [['/', 'x'], ['a.txt', '/'], ['.', 'x']]) {
      const r = await client.fileRename(from, to);
      assert.equal(r.success, false, `${from} -> ${to}`);
    }
    assert.equal((await client.fileWrite('a\0b', 'x')).success, false);
  });

  it('rename refuses to clobber, to move a directory into itself, and reports a missing source', async () => {
    await client.fileWrite('one.txt', '1');
    await client.fileWrite('two.txt', '2');
    const clobber = await client.fileRename('one.txt', 'two.txt');
    assert.equal(clobber.success, false);
    assert.match(clobber.error_message, /already exists/);
    assert.equal(await readFile(path.join(root, 'two.txt'), 'utf8'), '2');
    const into = await client.fileRename('sub', 'sub/inner');
    assert.equal(into.success, false);
    assert.match(into.error_message, /into itself/);
    const missing = await client.fileRename('nope.txt', 'x.txt');
    assert.equal(missing.success, false);
    assert.match(missing.error_message, /no such file/);
  });

  it('enforces maxFileBytes, and a failed write leaves the file untouched', async () => {
    const r = await client.fileWrite('huge.bin', new Uint8Array(300_001));
    assert.equal(r.success, false);
    assert.match(r.error_message, /exceeds/);
    await assert.rejects(stat(path.join(root, 'huge.bin')));
    const sparse = await client.fileWrite('sparse.bin', 'x', 299_999_999);
    assert.equal(sparse.success, false);
    await assert.rejects(stat(path.join(root, 'sparse.bin')));
  });

  it('readOnly refuses write and rename', async () => {
    const ro = await start({ auth: { authorizedKeys }, fs: { root, readOnly: true } });
    try {
      const c = new WshClient();
      await c.connect(ro.url, { username: 'alice', keyPair });
      const w = await c.fileWrite('ro.txt', 'x');
      assert.equal(w.success, false);
      assert.match(w.error_message, /read-only/);
      const mv = await c.fileRename('a.txt', 'ro.txt');
      assert.equal(mv.success, false);
      assert.match(mv.error_message, /read-only/);
      await assert.rejects(stat(path.join(root, 'ro.txt')));
      await c.disconnect();
    } finally { await ro.server.close(); }
  });
});
