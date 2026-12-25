// test/http-fetch.test.mjs -- the asking side of `http-fetch` (#356, src/http-fetch.mjs): a host's `fetch` over the channel an operator opened, against operators
// that answer as spec/fetch-form.md says and ones that do not. The operator here is a script: nothing makes an HTTP request.
import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
import { createHttpFetch, HttpFetchError, HTTP_FETCH_PROTOCOL } from '@johnhenry/wsh/http-fetch';
import { createMemoryHost } from '@johnhenry/wsh/memory';
import { createPageHost } from '@johnhenry/wsh/page';
import { createPipeRelay } from '@johnhenry/wsh/pipe-relay';
import { createMemoryPair } from '@johnhenry/wsh/testing';
import { RpcChannel, RpcError, RPC_ERROR, WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { FETCH_REFUSALS } from '../src/fetch-form.mjs';
import { createFakeWindow } from './helpers/fake-window.mjs';

const closers = [];
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c(); });
async function until(cond, what) {
  for (let i = 0; i < 1000; i++) { if (cond()) return; await new Promise((r) => setTimeout(r, 5)); }
  throw new Error(`timed out waiting for ${what}`);
}
const code = (c, extra = {}) => (e) => {
  assert.ok(e instanceof HttpFetchError, `${e?.stack ?? e}`);
  assert.equal(e.code, c);
  for (const k of ['addressClass', 'detail', 'budget']) assert.equal(e[k], extra[k], k);
  return true;
};
const URL_ = 'https://api.example/items';
const head = (over = {}) => ({ head: { status: 200, statusText: 'OK', headers: [['content-type', 'text/plain']], url: URL_, redirected: false, ...over } });
const bytes = (s) => new TextEncoder().encode(s);
/** An operator that answers with these chunks and this result. */
const says = (chunks, result = { bytes: chunks.slice(1).reduce((n, c) => n + (c.length ?? 0), 0) }) => async (_p, ctx) => { for (const c of chunks) await ctx.progress(c); return result; };

/** A memory host that asks, and an operator logged in to it whose `http-fetch` channel runs `answer`. */
async function pair(answer, { web = createHttpFetch(), sealSession } = {}) {
  const p = await createMemoryPair({ host: { rpc: { [HTTP_FETCH_PROTOCOL]: web.handler }, ...(sealSession ? { hostKey: true, dataStreams: false, sealSession: 'offer' } : {}) }, credentials: { sealSession } });
  closers.push(() => p.close());
  const channel = await p.client.openRpc(HTTP_FETCH_PROTOCOL);
  if (answer) channel.onRequest('fetch', answer);
  await until(() => web.operators.length === 1, 'the channel');
  return { web, channel, client: p.client };
}

/** The same over two bare channels, for many messages: `op` is the operator's end. */
function wired(answer, web = createHttpFetch()) {
  const op = new RpcChannel({ write: (b) => mine.feed(b) });
  const mine = new RpcChannel({ write: (b) => op.feed(b) });
  web.handler(mine);
  op.onRequest('fetch', answer);
  return { web, op };
}

describe('http-fetch, the asking side (#356)', () => {
  it('refuses with no-operator until one opened the channel, and after it left', async () => {
    const web = createHttpFetch();
    assert.deepEqual(web.operators, []);
    await assert.rejects(web.fetch(URL_), code('no-operator'));
    const { channel } = await pair(says([head(), bytes('hi')]), { web });
    assert.equal(await (await web.fetch(URL_)).text(), 'hi');
    await assert.rejects(web.fetch(URL_, { operator: 'f'.repeat(64) }), code('no-operator'));
    await channel.close();
    await until(() => web.operators.length === 0, 'the operator to leave');
    await assert.rejects(web.fetch(URL_), code('no-operator'));
  });

  it('a host that is given none does not offer the protocol', async () => {
    const p = await createMemoryPair({ host: { rpc: { other() {} } } });
    closers.push(() => p.close());
    await assert.rejects(p.client.openRpc(HTTP_FETCH_PROTOCOL), (e) => e.reason === 'UNSUPPORTED_PROTOCOL');
  });

  for (const sealSession of [false, true]) {
    it(`sends what the contract says and gives a Response${sealSession ? ', on a sealed session' : ''}`, async () => {
      let asked;
      const big = new Uint8Array(150_000).map((_, i) => i % 251);
      const { web } = await pair(async (params, ctx) => {
        asked = params;
        await ctx.progress(head({ status: 404, statusText: 'Not Found', url: 'https://api.example/other', redirected: true, headers: [['ETag', '"a"'], ['set-cookie', 'a=b'], ['vary', 'x'], ['vary', 'y']] }));
        for (let i = 0; i < big.length; i += 65536) await ctx.progress(big.subarray(i, i + 65536));
        return { bytes: big.length };
      }, { sealSession: sealSession || undefined });
      const r = await web.fetch(new URL('https://API.example/items#part'), {
        method: 'post', body: new URLSearchParams({ a: '1' }), headers: { Accept: 'text/plain', Cookie: 'a=b', 'X-Other': '1', 'Content-Length': '999', Authorization: 'Bearer t' }, redirect: 'manual',
      });
      assert.deepEqual({ ...asked, headers: Object.fromEntries(asked.headers), body: new TextDecoder().decode(asked.body) }, {
        url: URL_, method: 'POST', redirect: 'manual', body: 'a=1',
        headers: { accept: 'text/plain', authorization: 'Bearer t', 'content-type': 'application/x-www-form-urlencoded;charset=UTF-8' },
      });
      assert.ok(r instanceof Response);
      assert.deepEqual([r.status, r.statusText, r.ok, r.url, r.redirected], [404, 'Not Found', false, 'https://api.example/other', true]);
      assert.deepEqual([...r.headers], [['etag', '"a"'], ['vary', 'x, y']], 'the allow-list is applied again on this side');
      assert.deepEqual(new Uint8Array(await r.arrayBuffer()), big);
    });
  }

  it('refuses on this side, without asking, what the contract never takes', async () => {
    let asked = 0;
    const { web } = await pair(() => { asked++; return {}; });
    for (const [url, init, want] of [
      ['/items', {}, 'bad-url'], ['ftp://a.example/', {}, 'bad-url'], ['https://u:p@a.example/', {}, 'bad-url'], ['https://a.example:0/', {}, 'bad-destination'],
      [URL_, { method: 'TRACE' }, 'method-not-allowed'], [URL_, { method: 'CONNECT' }, 'method-not-allowed'], [URL_, { body: 'x' }, 'bad-request'],
      [URL_, { headers: { 'bad name': 'x' } }, 'bad-request'], [URL_, { headers: { accept: 'é€' } }, 'bad-request'],
    ]) await assert.rejects(web.fetch(url, init), code(want), `${url} ${JSON.stringify(init)}`);
    await assert.rejects(web.fetch(URL_, { method: 'POST', body: new Uint8Array(1024 * 1024) }), code('budget-exceeded', { budget: 'fetch-request-bytes' }));
    await assert.rejects(web.fetch(URL_, { method: 'POST', body: new ReadableStream() }), TypeError);
    await assert.rejects(web.fetch(URL_, { redirect: 'error' }), TypeError);
    await assert.rejects(web.fetch({ url: URL_ }), TypeError);
    assert.equal(asked, 0);
  });

  it('gives every refusal of the operator by its name, with the one extra field its code defines', async () => {
    let next;
    const { web } = await pair(() => { throw next; });
    for (const [reason, fields] of Object.entries(FETCH_REFUSALS)) {
      const extra = Object.fromEntries(fields.map((f) => [f, 'loopback']));
      next = new RpcError(RPC_ERROR.UNAUTHORIZED, 'no', { reason, addressClass: 'loopback', detail: 'loopback', budget: 'loopback' });
      await assert.rejects(web.fetch(URL_), code(reason, extra), reason);
    }
    for (const e of [
      new RpcError(RPC_ERROR.UNAUTHORIZED, 'no', { reason: 'constructor' }), new RpcError(RPC_ERROR.UNAUTHORIZED, 'no', { reason: 'no-operator' }),
      new RpcError(RPC_ERROR.UNAUTHORIZED, 'no'), new RpcError(RPC_ERROR.INTERNAL, 'no', { reason: 'no-grant' }), new Error('x'),
    ]) { next = e; await assert.rejects(web.fetch(URL_), code('bad-answer')); }
  });

  it('an operator that registers nothing is a bad answer, not a wait', async () => {
    const { web } = await pair(null);
    await assert.rejects(web.fetch(URL_), code('bad-answer'));
  });

  describe('an answer the contract does not describe', () => {
    const before = {
      'no head': [], 'a byte before the head': [bytes('x')], 'a head that is not one': [{ head: 1 }], 'no head member': [{}],
      'status 101': [head({ status: 101 })], 'status 600': [head({ status: 600 })], 'a status as text': [head({ status: '200' })],
      'a status text with a line end': [head({ statusText: 'OK\r\nx: y' })], 'headers that are not pairs': [head({ headers: [['a']] })], 'a header value that is no text': [head({ headers: [['etag', 1]] })],
      'a final URL that is not http': [head({ url: 'file:///etc/passwd' })], 'no final URL': [head({ url: undefined })], 'redirected that is no boolean': [head({ redirected: 1 })],
    };
    for (const [what, chunks] of Object.entries(before)) {
      it(`${what}: fetch rejects with bad-answer`, async () => {
        const { web } = await pair(says(chunks));
        await assert.rejects(web.fetch(URL_), code('bad-answer'));
      });
    }
    const after = {
      'a second head': says([head(), head()]), 'text for bytes': says([head(), 'abc']), 'an empty chunk': says([head(), new Uint8Array(0)]), 'a chunk over 65536 bytes': says([head(), new Uint8Array(65537)]),
      'fewer bytes than it says': says([head(), bytes('abc')], { bytes: 4 }), 'more bytes than it says': says([head(), bytes('abc')], { bytes: 2 }), 'no count': says([head(), bytes('abc')], {}),
      'an error with no reason of the contract': async (_p, ctx) => { await ctx.progress(head()); throw new RpcError(RPC_ERROR.CANCELLED, 'x', { reason: 'other' }); },
    };
    for (const [what, answer] of Object.entries(after)) {
      it(`${what}: the body fails with bad-answer`, async () => {
        const { web } = await pair(answer);
        await assert.rejects((await web.fetch(URL_)).text(), code('bad-answer'));
      });
    }
    for (const [what, init, h] of [['HEAD', { method: 'HEAD' }, {}], ['204', {}, { status: 204 }], ['304', {}, { status: 304 }]]) {
      it(`${what} has no body, and bytes after it stop the operator`, async () => {
        let signal;
        const { web } = await pair(async (_p, ctx) => { signal = ctx.signal; await ctx.progress(head(h)); await ctx.progress(bytes('x')); await new Promise((r) => signal.addEventListener('abort', r)); });
        const r = await web.fetch(URL_, init);
        assert.equal(r.body, null);
        await until(() => signal.aborted, 'the cancel');
      });
    }
  });

  it('a body that ends early fails with the reason, never as a complete one', async () => {
    for (const reason of ['byte-budget', 'time-budget', 'idle', 'origin-error']) {
      const web = createHttpFetch();
      await pair(async (_p, ctx) => { await ctx.progress(head()); await ctx.progress(bytes('abc')); throw new RpcError(RPC_ERROR.CANCELLED, 'cut', { reason }); }, { web });
      await assert.rejects((await web.fetch(URL_)).text(), code(reason));
    }
  });

  it('a body over maxResponseBytes fails, and the operator is told to stop', async () => {
    let signal;
    const web = createHttpFetch({ maxResponseBytes: 5 });
    await pair(async (_p, ctx) => { signal = ctx.signal; await ctx.progress(head()); while (!signal.aborted) await ctx.progress(bytes('abc')); }, { web });
    await assert.rejects((await web.fetch(URL_)).text(), code('byte-budget'));
    await until(() => signal.aborted, 'the cancel');
    for (const maxResponseBytes of [0, -1, 1.5, '5', Infinity]) assert.throws(() => createHttpFetch({ maxResponseBytes }), TypeError);
  });

  it('abort, before the head and in the body, rejects with the reason given and stops the operator; so does cancelling the body', async () => {
    let ctx; let started = 0;
    const { web } = await pair(async (p, c) => { ctx = c; started++; if (p.url.endsWith('/body')) { await c.progress(head()); await c.progress(bytes('a')); } await new Promise((r) => c.signal.addEventListener('abort', r)); });
    await assert.rejects(web.fetch(URL_, { signal: AbortSignal.abort(new Error('early')) }), /early/);
    assert.equal(started, 0, 'nothing was asked');
    const first = new AbortController();
    const waiting = web.fetch(URL_, { signal: first.signal });
    await until(() => started === 1, 'the request');
    first.abort(new Error('mine'));
    await assert.rejects(waiting, /mine/);
    await until(() => ctx.signal.aborted, 'the first cancel');
    const second = new AbortController();
    const r = await web.fetch(`${URL_}/body`, { signal: second.signal });
    second.abort(new Error('later'));
    await assert.rejects(r.text(), /later/);
    await until(() => ctx.signal.aborted, 'the second cancel');
    await (await web.fetch(`${URL_}/body`)).body.cancel();
    await until(() => started === 3 && ctx.signal.aborted, 'the third cancel');
  });

  it('an operator that leaves in the middle ends the request and the body with operator-left', async () => {
    const { web, channel } = await pair(async (p, ctx) => { if (p.method === 'GET') await ctx.progress(head()); await new Promise(() => {}); });
    const r = await web.fetch(URL_);
    const waiting = web.fetch(URL_, { method: 'HEAD' });
    const both = [assert.rejects(r.text(), code('operator-left')), assert.rejects(waiting, code('operator-left'))];
    await channel.close();
    await Promise.all(both);
  });

  it('the operator that came first answers, a later one does not take over, and one can be named', async () => {
    const keys = await Promise.all([generateKeyPair(true), generateKeyPair(true)]);
    const web = createHttpFetch();
    const host = createMemoryHost({ auth: { authorizedKeys: await Promise.all(keys.map((k) => exportPublicKeySSH(k.publicKey))) }, rpc: { [HTTP_FETCH_PROTOCOL]: web.handler } });
    closers.push(() => host.close());
    const channels = [];
    for (const [i, keyPair] of keys.entries()) {
      const client = await host.connect({ username: `op${i}`, keyPair });
      closers.push(() => client.disconnect());
      const channel = await client.openRpc(HTTP_FETCH_PROTOCOL);
      channel.onRequest('fetch', says([head(), bytes(`op${i}`)]));
      channels.push(channel);
      await until(() => web.operators.length === i + 1, 'the channel');
    }
    assert.deepEqual(web.operators.map((o) => o.username), ['op0', 'op1']);
    const text = async (init) => (await web.fetch(URL_, init)).text();
    assert.equal(await text(), 'op0');
    assert.equal(await text({ operator: web.operators[1].fingerprint }), 'op1');
    await channels[0].close();
    await until(() => web.operators.length === 1, 'the first to leave');
    assert.equal(await text(), 'op1');
  });

  it('a key with a capability list needs rpc:http-fetch to answer', async () => {
    const keyPair = await generateKeyPair(true);
    const line = await exportPublicKeySSH(keyPair.publicKey);
    for (const [caps, allowed] of [['exec', false], ['rpc:http-fetch', true]]) {
      const web = createHttpFetch();
      const host = createMemoryHost({ auth: { authorizedKeys: `capabilities="${caps}" ${line}` }, rpc: { [HTTP_FETCH_PROTOCOL]: web.handler } });
      closers.push(() => host.close());
      const client = await host.connect({ username: 'op', keyPair });
      closers.push(() => client.disconnect());
      if (allowed) await client.openRpc(HTTP_FETCH_PROTOCOL);
      else await assert.rejects(client.openRpc(HTTP_FETCH_PROTOCOL), /capabilit/i);
      assert.equal(web.operators.length, allowed ? 1 : 0);
    }
  });

  it('a page host asks through a pipe relay on its sealed session, and refuses a wrong option', async () => {
    const relay = createPipeRelay();
    const { port } = await relay.listen();
    closers.push(() => relay.close());
    const keyPair = await generateKeyPair(true);
    const web = createHttpFetch();
    const base = { window: createFakeWindow(), relay: `ws://127.0.0.1:${port}`, name: 'tab', authorizedKeys: await exportPublicKeySSH(keyPair.publicKey) };
    await assert.rejects(createPageHost(base), /nothing to serve/);
    await assert.rejects(createPageHost({ ...base, httpFetch: true }), /createHttpFetch/);
    const host = await createPageHost({ ...base, httpFetch: web });
    closers.push(() => host.close());
    const client = new WshClient();
    closers.push(() => client.disconnect());
    await client.connect(host.operatorUrl, { username: 'op', keyPair, transport: 'ws', sealSession: true });
    await assert.rejects(client.openRpc('mcp'), (e) => e.reason === 'UNSUPPORTED_PROTOCOL');
    const channel = await client.openRpc(HTTP_FETCH_PROTOCOL);
    channel.onRequest('fetch', says([head(), bytes('through the relay')]));
    assert.equal(await (await web.fetch(URL_)).text(), 'through the relay');
    await host.revoke(host.sessions[0].fingerprint);
    await until(() => web.operators.length === 0, 'Stop to end it');
  });

  describe('what one answer may cost this side', () => {
    it('a body that comes one byte at a time is held as blocks, not as an object for each byte', async () => {
      const N = 100_000;
      const { web } = wired(async (_p, ctx) => {
        await ctx.progress(head());
        for (let i = 0; i < N; i++) await ctx.progress(Uint8Array.of(i % 251));
        return { bytes: N };
      });
      const reader = (await web.fetch(URL_)).body.getReader();
      let chunks = 0; let at = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks++;
        for (const b of value) assert.equal(b, at++ % 251);
      }
      assert.equal(at, N);
      assert.ok(chunks < N / 20, `${chunks} chunks for ${N} bytes`);
    });

    it('a body nobody reads is held as blocks too, and comes whole when it is read', async () => {
      let ended = false;
      const { web } = wired(async (_p, ctx) => {
        await ctx.progress(head());
        for (let i = 0; i < 70_000; i++) await ctx.progress(Uint8Array.of(i % 251));
        ended = true;
        return { bytes: 70_000 };
      });
      const r = await web.fetch(URL_);
      await until(() => ended, 'the end of the body');
      await new Promise((resolve) => setTimeout(resolve, 30));
      const reader = r.body.getReader();
      const sizes = [];
      for (;;) { const { done, value } = await reader.read(); if (done) break; sizes.push(value.length); }
      assert.deepEqual(sizes, [65536, 70_000 - 65536]);
    });

    it('two reads that wait at once get the last piece and the end', async () => {
      let go;
      const { web } = wired(async (_p, ctx) => { await ctx.progress(head()); await new Promise((r) => { go = r; }); await ctx.progress(bytes('a')); return { bytes: 1 }; });
      const reader = (await web.fetch(URL_)).body.getReader();
      const reads = [reader.read(), reader.read(), reader.read()];
      await until(() => go, 'the operator');
      go();
      assert.deepEqual((await Promise.all(reads)).map((r) => r.done), [false, true, true]);
    });

    it('a small limit is about bytes, not about pieces; without end, small pieces are cut', async () => {
      let n = 3;
      const { web } = wired(async (_p, ctx) => { await ctx.progress(head()); for (let i = 0; i < n; i++) { await ctx.progress(bytes('a')); await new Promise((r) => setTimeout(r, 15)); } return { bytes: n }; }, createHttpFetch({ maxResponseBytes: 5 }));
      assert.equal(await (await web.fetch(URL_)).text(), 'aaa');
      n = 6;
      await assert.rejects((await web.fetch(URL_)).text(), code('byte-budget'));
    });

    it('a small piece does not wait for a full block', async () => {
      let more;
      const { web } = await pair(async (_p, ctx) => { await ctx.progress(head()); await ctx.progress(bytes('a')); await new Promise((r) => { more = r; }); await ctx.progress(bytes('b')); return { bytes: 2 }; });
      const reader = (await web.fetch(URL_)).body.getReader();
      assert.deepEqual((await reader.read()).value, bytes('a'));
      await until(() => more, 'the operator');
      more();
      assert.deepEqual((await reader.read()).value, bytes('b'));
      assert.equal((await reader.read()).done, true);
    });

    it('response headers over 16 KiB are refused as the contract says', async () => {
      const { web } = await pair(says([head({ headers: Array.from({ length: 3 }, () => ['link', 'x'.repeat(8000)]) })]));
      await assert.rejects(web.fetch(URL_), code('bad-response'));
    });

    it('more requests at once than the channel takes are refused by name', async () => {
      let started = 0;
      const { web } = await pair(async (_p, ctx) => { started++; await new Promise((r) => ctx.signal.addEventListener('abort', r)); });
      const ac = new AbortController();
      const waiting = Array.from({ length: 64 }, () => web.fetch(URL_, { signal: ac.signal }).catch((e) => e));
      await until(() => started === 64, 'the requests');
      try { await assert.rejects(web.fetch(URL_), code('budget-exceeded', { budget: 'fetch-concurrent' })); } finally { ac.abort(); await Promise.all(waiting); }
    });
  });

  it('no error holds the value of a header, in its message or behind it', async () => {
    const { web } = await pair(says([head()]));
    for (const headers of [{ authorization: 'Bearer SECRET\n1' }, { authorization: 'Bearer SECRET\u20ac' }, [['authorization', 'Bearer SECRET\0']], [['authorization', 'SECRET', 'x']]]) {
      await assert.rejects(web.fetch(URL_, { headers }), (e) => {
        code('bad-request')(e);
        assert.doesNotMatch(inspect(e, { depth: 9, showHidden: true }).replaceAll(import.meta.url, ''), /SECRET/);
        assert.equal(e.cause, undefined);
        return true;
      });
    }
  });

  it('of several authorization headers the last one counts; others are joined', async () => {
    let asked;
    const { web } = await pair(async (p, ctx) => { asked = Object.fromEntries(p.headers); await ctx.progress(head()); return { bytes: 0 }; });
    for (const headers of [[['Authorization', 'a'], ['accept', 'x'], ['authorization', 'b'], ['Accept', 'y']], { Authorization: 'a', authorization: 'b', accept: 'x, y' }]) {
      await web.fetch(URL_, { headers });
      assert.deepEqual(asked, { accept: 'x, y', authorization: 'b' });
    }
  });

  it('what the operator writes in an error is short and plain in ours, and is not taken for this side\'s own', async () => {
    let next;
    const { web } = await pair(() => { throw next; });
    next = new RpcError(RPC_ERROR.INTERNAL, `\u001b[2J\r\nroot# \u202e\u0085${'x'.repeat(100_000)}`);
    await assert.rejects(web.fetch(URL_), (e) => {
      code('bad-answer')(e);
      assert.ok(e.message.length < 400, String(e.message.length));
      assert.doesNotMatch(e.message, /[\p{Cc}\p{Cf}]/u);
      assert.equal(e.cause, undefined);
      return true;
    });
    next = new RpcError(RPC_ERROR.INVALID_REQUEST, 'too large', { reason: 'message-too-large' });
    await assert.rejects(web.fetch(URL_), code('bad-answer'));
    next = new RpcError(RPC_ERROR.UNAUTHORIZED, 'no', { reason: 'connect-failed', detail: 'a\u001b[2Jb' });
    await assert.rejects(web.fetch(URL_), code('connect-failed'));
  });

  it('null for the options is no options', async () => {
    const { web } = await pair(says([head(), bytes('hi')]));
    assert.equal(await (await web.fetch(URL_, null)).text(), 'hi');
  });

  it('a channel that is closed already when it is handed over is not an operator', () => {
    const web = createHttpFetch();
    const channel = new RpcChannel({ write() {} });
    channel.handleClose('gone');
    web.handler(channel, { user: 'op' });
    assert.deepEqual(web.operators, []);
  });
});
