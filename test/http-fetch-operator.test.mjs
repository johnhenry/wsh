// test/http-fetch-operator.test.mjs -- the answering side of `http-fetch` (#356, src/http-fetch-operator.mjs), asked by the real asking side over a real session, against real HTTP and
// HTTPS servers. The servers are on loopback, which an operator never dials: the test gives it a resolver whose names have public addresses, and a dialler that takes a public
// address to a server here. Everything between the two (rules, the address guard, redirects, TLS, budgets) is the shipped code.
import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import { createHttpFetchOperator } from '@johnhenry/wsh/http-fetch-operator';
import { createHttpFetch, HttpFetchError, HTTP_FETCH_PROTOCOL } from '@johnhenry/wsh/http-fetch';
import { createMemoryPair } from '@johnhenry/wsh/testing';
import { createPageHost } from '@johnhenry/wsh/page';
import { createPipeRelay } from '@johnhenry/wsh/pipe-relay';
import { WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { createFakeWindow } from './helpers/fake-window.mjs';

const closers = [];
afterEach(async () => { for (const c of closers.splice(0).reverse()) await c(); });
async function eventually(cond, what) {
  for (let i = 0; i < 1000; i++) { if (cond()) return; await new Promise((r) => setTimeout(r, 5)); }
  throw new Error(`timed out waiting for ${what}`);
}
const code = (c, extra = {}) => (e) => {
  assert.ok(e instanceof HttpFetchError, `${e?.stack ?? e}`);
  assert.equal(e.code, c, inspect(e));
  for (const k of ['addressClass', 'detail', 'budget']) assert.equal(e[k], extra[k], k);
  return true;
};

const A = '93.184.216.34'; const B = '93.184.216.35';
const ZONE = { 'a.example': [A], 'b.example': [B], 'www.a.example': [A], 'inside.example': ['10.0.0.5'], 'mixed.example': [A, '127.0.0.1'], 'meta.example': ['169.254.169.254'], 'local.example': ['::1'], 'two.example': [B, A] };

/** A server on loopback, and every request it saw. */
async function server(handler, make = http.createServer) {
  const seen = [];
  const s = make((req, res) => {
    const body = [];
    req.on('data', (c) => body.push(c));
    req.on('end', () => { seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(body).toString() }); handler(req, res); });
  });
  s.on('clientError', (_e, sock) => sock.destroy());
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  closers.push(() => { s.closeAllConnections?.(); return new Promise((r) => s.close(r)); });
  return { port: s.address().port, seen };
}

/** An operator on a session of its own. `at`: `ADDRESS:PORT` -> a port on loopback; what is not there refuses. */
async function setup(options = {}, at = {}, { sealSession } = {}) {
  const web = createHttpFetch();
  const looked = []; const dialled = []; const events = [];
  const operator = createHttpFetchOperator({
    allow: ['*.example'],
    lookup: async (name) => { looked.push(name); if (!ZONE[name]) throw Object.assign(new Error(name), { code: 'ENOTFOUND' }); return ZONE[name]; },
    dial: ({ address, port }) => new Promise((resolve, reject) => {
      dialled.push(`${address}:${port}`);
      const to = at[`${address}:${port}`];
      if (!to) { reject(Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })); return; }
      const s = net.connect(to, '127.0.0.1', () => resolve(s));
      s.once('error', reject);
    }),
    onEvent: (e) => events.push(e),
    ...options,
  });
  const p = await createMemoryPair({ host: { rpc: { [HTTP_FETCH_PROTOCOL]: web.handler }, ...(sealSession ? { hostKey: true, dataStreams: false, sealSession: 'offer' } : {}) }, credentials: { sealSession } });
  closers.push(() => p.close());
  const channel = await operator.serve(p.client);
  await eventually(() => web.operators.length === 1, 'the operator');
  return { web, operator, channel, looked, dialled, events };
}
const text = (s, status = 200, headers = {}) => (_q, r) => { r.writeHead(status, headers); r.end(s); };
const to = (location, status = 302) => (_q, r) => { r.writeHead(status, { location }); r.end(); };

describe('http-fetch, both sides', () => {
  for (const sealSession of [undefined, true]) {
    it(`a request and its response${sealSession ? ', on a sealed session' : ''}`, async () => {
      const big = Buffer.alloc(300_000, 7);
      const s = await server((_q, r) => { r.writeHead(201, 'Made', { 'content-type': 'x/y', 'set-cookie': 'a=b', 'x-other': '1', etag: '"1"' }); r.end(big); });
      const { web, events } = await setup({ methods: ['GET', 'POST'] }, { [`${A}:8080`]: s.port }, { sealSession });
      const r = await web.fetch('http://a.example:8080/p?q=1', { method: 'POST', body: 'hello', headers: { accept: 'x/y', cookie: 'c=d', 'x-mine': '1' } });
      assert.deepEqual([r.status, r.statusText, r.url, r.redirected], [201, 'Made', 'http://a.example:8080/p?q=1', false]);
      assert.equal(r.headers.get('content-type'), 'x/y');
      assert.equal(r.headers.get('x-other'), null);
      assert.ok(big.equals(Buffer.from(await r.arrayBuffer())));
      assert.deepEqual(s.seen, [{ method: 'POST', url: '/p?q=1', body: 'hello', headers: {
        host: 'a.example:8080', 'user-agent': 'wsh-http-fetch', 'accept-encoding': 'identity', connection: 'close', accept: 'x/y', 'content-type': 'text/plain;charset=UTF-8', 'content-length': '5',
      } }]);
      await eventually(() => events.length, 'the event');
      assert.deepEqual(events, [{ method: 'POST', host: 'a.example', port: 8080, status: 201, bytes: 300_000, redirects: 0, unsettled: 0 }]);
    });
  }

  it('a page asks through a pipe relay on its sealed session', async () => {
    const relay = createPipeRelay();
    const { port } = await relay.listen();
    closers.push(() => relay.close());
    const s = await server(text('for the page'));
    const keyPair = await generateKeyPair(true);
    const web = createHttpFetch();
    const host = await createPageHost({ window: createFakeWindow(), relay: `ws://127.0.0.1:${port}`, name: 'tab', authorizedKeys: await exportPublicKeySSH(keyPair.publicKey), httpFetch: web });
    closers.push(() => host.close());
    const client = new WshClient();
    closers.push(() => client.disconnect());
    await client.connect(host.operatorUrl, { username: 'op', keyPair, transport: 'ws', sealSession: true });
    await createHttpFetchOperator({ allow: ['a.example:80'], lookup: async () => [A], dial: async () => net.connect(s.port, '127.0.0.1') }).serve(client);
    await eventually(() => web.operators.length === 1, 'the operator');
    assert.equal(await (await web.fetch('http://a.example/')).text(), 'for the page');
  });

  it('a host that asks the moment the channel opens is answered', async () => {
    const s = await server(text('early'));
    const web = createHttpFetch();
    let asked;
    const p = await createMemoryPair({ host: { rpc: { [HTTP_FETCH_PROTOCOL]: (ch, ctx) => { web.handler(ch, ctx); asked = web.fetch('http://a.example/').then((r) => r.text()); asked.catch(() => {}); } } } });
    closers.push(() => p.close());
    await createHttpFetchOperator({ allow: ['a.example'], lookup: async () => [A], dial: async () => net.connect(s.port, '127.0.0.1') }).serve(p.client);
    assert.equal(await asked, 'early');
  });

  it('HEAD, 204 and 304 have no body', async () => {
    const s = await server((q, r) => { r.writeHead(Number(q.url.slice(1)), q.method === 'HEAD' ? { 'content-length': 5 } : {}); r.end(); });
    const { web } = await setup({}, { [`${A}:80`]: s.port });
    for (const [path, method] of [['200', 'HEAD'], ['204', 'GET'], ['304', 'GET']]) {
      const r = await web.fetch(`http://a.example/${path}`, { method });
      assert.deepEqual([r.status, r.body], [Number(path), null]);
    }
  });
});

describe('what an operator refuses', () => {
  it('everything, without rules', async () => {
    for (const allow of [[], undefined]) {
      const { web, looked } = await setup({ allow });
      await assert.rejects(web.fetch('http://a.example/'), code('no-grant'));
      assert.deepEqual(looked, [], 'and before any lookup');
    }
  });

  it('a host or port no rule names, before any lookup', async () => {
    const { web, looked } = await setup({ allow: ['a.example:443', `${B}/32:80`] });
    for (const u of ['http://a.example:81/', 'https://b.example/', 'https://a.example:8443/', `http://${A}/`]) await assert.rejects(web.fetch(u), code('no-grant'), u);
    assert.deepEqual(looked, []);
    // only a block could name it: it is looked up, and its address is not in the block
    await assert.rejects(web.fetch('http://a.example:80/'), code('no-grant'));
    assert.deepEqual(looked, ['a.example']);
  });

  it('an address that is not public and that no rule is, however it is written, without dialling', async () => {
    const { web, dialled } = await setup({ allow: ['*', '127.0.0.0/8', '127.0.0.1/32', '127.0.0.1:81', '127.0.0.2', '10.0.0.0/8', 'inside.example', 'localhost', '::/0', '0.0.0.0/0'] });
    for (const [u, addressClass] of [
      ['http://127.0.0.1/', 'loopback'], ['http://127.1/', 'loopback'], ['http://2130706433/', 'loopback'], ['http://[::1]/', 'loopback'], ['http://[::ffff:127.0.0.1]/', 'loopback'],
      ['http://10.0.0.5/', 'private'], ['http://169.254.1.1/', 'link-local'], ['http://169.254.169.254/', 'metadata'], ['http://[fe80::1]/', 'link-local'], ['http://[64:ff9b::7f00:1]/', 'loopback'], ['http://0.0.0.0/', 'unspecified'],
      ['http://inside.example/', 'private'], ['http://meta.example/', 'metadata'], ['http://local.example/', 'loopback'], ['http://mixed.example/', 'loopback'],
    ]) await assert.rejects(web.fetch(u), code('destination-refused', { addressClass }), u);
    assert.deepEqual(dialled, []);
  });

  it('an address that is not public is opened by a rule that is this address, at its port, and only as an address (#356)', async () => {
    const s = await server(text('mine'));
    for (const dial of ['ours', undefined]) {
      const { web, dialled } = await setup({ allow: ['*', `127.0.0.1:${s.port}`, '10.0.0.5:80'], ...(dial ? {} : { dial }) }, { [`127.0.0.1:${s.port}`]: s.port });
      assert.equal(await (await web.fetch(`http://127.0.0.1:${s.port}/`)).text(), 'mine');
      assert.equal(await (await web.fetch(`http://127.1:${s.port}/`)).text(), 'mine', 'another spelling of it');
      await assert.rejects(web.fetch(`http://127.0.0.1:${s.port + 1 > 65535 ? 1 : s.port + 1}/`), code('destination-refused', { addressClass: 'loopback' }));
      await assert.rejects(web.fetch('http://inside.example/'), code('destination-refused', { addressClass: 'private' }), 'a name with that address');
      await assert.rejects(web.fetch(`http://mixed.example:${s.port}/`), code('destination-refused', { addressClass: 'loopback' }));
      assert.deepEqual([...new Set(dialled)], dial ? [`127.0.0.1:${s.port}`] : []);
    }
  });

  it('the default dialler too: a server on loopback is not reached', async () => {
    const s = await server(text('secret'));
    const { web } = await setup({ allow: ['*'], dial: undefined, lookup: undefined });
    for (const h of ['127.0.0.1', '[::1]', 'localhost']) await assert.rejects(web.fetch(`http://${h}:${s.port}/`), code('destination-refused', { addressClass: 'loopback' }), h);
    assert.equal(s.seen.length, 0);
  });

  it('a name is resolved once, and the address that was checked is dialled', async () => {
    const s = await server(text('ok'));
    let n = 0;
    const { web, dialled } = await setup({ lookup: async () => (n++ === 0 ? [A] : ['127.0.0.1']) }, { [`${A}:80`]: s.port });
    assert.equal(await (await web.fetch('http://a.example/')).text(), 'ok');
    assert.equal(n, 1);
    assert.deepEqual(dialled, [`${A}:80`]);
    await assert.rejects(web.fetch('http://a.example/'), code('destination-refused', { addressClass: 'loopback' }));
  });

  it('mail ports, methods it does not list, and requests not shaped as the contract says', async () => {
    const { web, channel, looked } = await setup({ allow: ['*'] });
    for (const p of [25, 465, 587]) await assert.rejects(web.fetch(`http://a.example:${p}/`), code('port-blocked'));
    await assert.rejects(web.fetch('http://a.example/', { method: 'DELETE' }), code('method-not-allowed'));
    assert.deepEqual(looked, []);
    // A host that does not check first: straight into the operator.
    const answer = await handlerOf({ allow: ['*'] });
    const ok = { url: 'http://a.example/', method: 'GET', headers: [], redirect: 'follow' };
    for (const [over, reason] of [
      [{ url: 5 }, 'bad-url'], [{ url: 'file:///etc/passwd' }, 'bad-url'], [{ url: 'http://u:p@a.example/' }, 'bad-url'], [{ method: 'get' }, 'bad-request'], [{ method: 'CONNECT' }, 'method-not-allowed'],
      [{ headers: { a: 'b' } }, 'bad-request'], [{ headers: [['accept', 'a\r\nx: y']] }, 'bad-request'], [{ headers: [['accept', 'x'.repeat(8192)], ['pragma', 'x'.repeat(8192)]] }, 'bad-request'],
      [{ redirect: 'error' }, 'bad-request'], [{ body: 'text' }, 'bad-request'], [{ body: null }, 'bad-request'], [{ body: new Uint8Array(1) }, 'bad-request'],
    ]) await assert.rejects(answer({ ...ok, ...over }), (e) => e.code === -32003 && e.data.reason === reason, JSON.stringify(over));
    for (const params of [undefined, null, [], 'x']) await assert.rejects(answer(params), (e) => e.data.reason === 'bad-url');
    await channel.close();
  });

  it('names what failed: the name, the lookup, the connection', async () => {
    const { web } = await setup();
    await assert.rejects(web.fetch('http://none.example/'), code('name-not-found'));
    await assert.rejects(web.fetch('http://a.example/'), code('connect-failed', { detail: 'refused' }));
    const other = await setup({ lookup: async () => { throw new Error('SERVFAIL at 10.0.0.1'); } });
    await assert.rejects(other.web.fetch('http://a.example/'), (e) => { code('lookup-failed')(e); assert.doesNotMatch(inspect(e), /10\.0\.0\.1/); return true; });
  });

  it('dials the one text of the address that was checked, not the text of the resolver', async () => {
    const seen = [];
    for (const [answer, address, family] of [['::ffff:93.184.216.34', A, 4], [` ${A} `, A, 4], ['2606:2800:0:0:0:0:0:ABCD', '2606:2800::abcd', 6]]) {
      const { web } = await setup({ lookup: async () => [answer], dial: async (t) => { seen.push([t.address, t.family]); throw new Error('no'); } });
      await assert.rejects(web.fetch('http://a.example/'), code('connect-failed', { detail: 'failed' }));
      assert.deepEqual(seen.pop(), [address, family]);
    }
  });

  it('tries the next checked address when one does not answer', async () => {
    const s = await server(text('second'));
    const { web, dialled } = await setup({}, { [`${A}:80`]: s.port });
    assert.equal(await (await web.fetch('http://two.example/')).text(), 'second');
    assert.deepEqual(dialled, [`${B}:80`, `${A}:80`]);
  });
});

describe('credentials', () => {
  it('a request with authorization is refused before anything is looked up, unless the operator allows it', async () => {
    const s = await server(text('ok'));
    const init = { headers: { authorization: 'Bearer SECRET' } };
    const { web, looked, events } = await setup({}, { [`${A}:80`]: s.port });
    await assert.rejects(web.fetch('http://a.example/', init), code('credentials-not-allowed'));
    assert.deepEqual([looked, s.seen], [[], []]);
    assert.equal(events[0].refused, 'credentials-not-allowed');
    const yes = await setup({ allowCredentials: true }, { [`${A}:80`]: s.port });
    await yes.web.fetch('http://a.example/', init);
    assert.equal(s.seen[0].headers.authorization, 'Bearer SECRET');
  });

  it('are kept on the origin that was named and dropped off it, for good', async () => {
    const auth = (s) => s.seen.map((r) => `${r.url} ${r.headers.authorization ?? '-'}`);
    const b = await server(to('http://a.example/back'));
    const a = await server((q, r) => ({ '/same': to('/there'), '/there': to('http://b.example/x'), '/port': to('http://a.example:81/x'), '/back': text('end'), '/sub': to('http://www.a.example/back') }[q.url] ?? text('?'))(q, r));
    const other = await server(text('end'));
    const { web } = await setup({ allowCredentials: true }, { [`${A}:80`]: a.port, [`${B}:80`]: b.port, [`${A}:81`]: other.port });
    for (const path of ['same', 'port', 'sub']) await (await web.fetch(`http://a.example/${path}`, { headers: { authorization: 'S' } })).text();
    assert.deepEqual(auth(a), ['/same S', '/there S', '/back -', '/port S', '/sub S', '/back -']);
    assert.deepEqual(auth(b), ['/x -']);
    assert.deepEqual(auth(other), ['/x -']);
  });
});

describe('redirects', () => {
  it('are judged again at every hop: the rule, the address, the scheme, how many', async () => {
    const s = await server((q, r) => (q.url.startsWith('/loop') ? to('/loop') : to(decodeURIComponent(q.url.slice(1))))(q, r));
    const { web, dialled } = await setup({ allow: ['*.example:80'] }, { [`${A}:80`]: s.port });
    const blocks = await setup({ allow: ['*.example:80', '127.0.0.0/8', '169.254.0.0/16'] }, { [`${A}:80`]: s.port });
    const via = (u) => web.fetch(`http://a.example/${encodeURIComponent(u)}`);
    await assert.rejects(via('http://other.test/'), code('redirect-refused'));
    await assert.rejects(via('http://b.example:81/'), code('redirect-refused'));
    await assert.rejects(via('file:///etc/passwd'), code('redirect-refused'));
    for (const [u, addressClass] of [['http://127.0.0.1/', 'loopback'], ['http://169.254.169.254/latest', 'metadata']]) {
      await assert.rejects(blocks.web.fetch(`http://a.example/${encodeURIComponent(u)}`), code('destination-refused', { addressClass }));
    }
    await assert.rejects(via('http://inside.example/'), code('destination-refused', { addressClass: 'private' }));
    await assert.rejects(web.fetch('http://a.example/loop'), code('too-many-redirects'));
    assert.deepEqual([...new Set([...dialled, ...blocks.dialled])], [`${A}:80`]);
    assert.equal(s.seen.length, 6 + 6);
  });

  it('manual gives the redirect itself; followed says so and gives the final URL', async () => {
    const s = await server((q, r) => (q.url === '/' ? to('/next#f') : text('there'))(q, r));
    const { web } = await setup({}, { [`${A}:80`]: s.port });
    const m = await web.fetch('http://a.example/', { redirect: 'manual' });
    assert.deepEqual([m.status, m.headers.get('location'), m.redirected], [302, '/next#f', false]);
    const f = await web.fetch('http://a.example/');
    assert.deepEqual([f.status, f.url, f.redirected, await f.text()], [200, 'http://a.example/next', true, 'there']);
  });

  it('303 after POST is a GET without the body and its headers; 307 is refused', async () => {
    const s = await server((q, r) => (q.url === '/end' ? text('ok') : to('/end', Number(q.url.slice(1))))(q, r));
    const { web } = await setup({ methods: ['GET', 'POST'] }, { [`${A}:80`]: s.port });
    await web.fetch('http://a.example/303', { method: 'POST', body: 'x' });
    assert.deepEqual([s.seen[1].method, s.seen[1].body, s.seen[1].headers['content-type'], s.seen[1].headers['content-length']], ['GET', '', undefined, undefined]);
    await assert.rejects(web.fetch('http://a.example/307', { method: 'POST', body: 'x' }), code('redirect-refused'));
  });
});

describe('budgets', () => {
  it('a response body over the limit ends with byte-budget, and its connection is closed', async () => {
    let gone = false;
    const s = await server((_q, r) => { r.on('close', () => { gone = true; }); r.writeHead(200); const more = () => { while (!r.destroyed && r.write(Buffer.alloc(10_000))); }; r.on('drain', more); more(); });
    const { web, events } = await setup({ maxResponseBytes: 50_000 }, { [`${A}:80`]: s.port });
    await assert.rejects((await web.fetch('http://a.example/')).text(), code('byte-budget'));
    await eventually(() => gone, 'the connection to close');
    assert.equal(events[0].ended, 'byte-budget');
    assert.ok(events[0].bytes <= 50_000);
  });

  it('time: to the head, and for the whole', async () => {
    const s = await server((q, r) => { if (q.url === '/body') { r.writeHead(200); r.write('a'); } });
    const at = { [`${A}:80`]: s.port };
    const { web, operator } = await setup({ timeoutMs: 80 }, at);
    await assert.rejects(web.fetch('http://a.example/'), code('connect-failed', { detail: 'timeout' }));
    await assert.rejects((await web.fetch('http://a.example/body')).text(), code('time-budget'));
    await eventually(() => operator.running === 0, 'nothing running');
    for (const over of [{ headTimeoutMs: 50 }, { headTimeoutMs: 50, lookup: () => new Promise(() => {}) }, { headTimeoutMs: 50, dial: () => new Promise(() => {}) }]) {
      await assert.rejects((await setup(over, at)).web.fetch('http://a.example/'), code('connect-failed', { detail: 'timeout' }));
    }
  });

  it('a socket that arrives after the time is closed', async () => {
    let late;
    const { web } = await setup({ headTimeoutMs: 30, dial: () => new Promise((r) => setTimeout(() => { late = new net.Socket(); r(late); }, 60)) });
    await assert.rejects(web.fetch('http://a.example/'), code('connect-failed', { detail: 'timeout' }));
    await eventually(() => late?.destroyed, 'the socket to be closed');
  });

  it('requests at once, over every channel; the place is given back', async () => {
    const waiting = [];
    const s = await server((_q, r) => waiting.push(r));
    const { web } = await setup({ maxConcurrent: 2, maxConcurrentPerChannel: 2 }, { [`${A}:80`]: s.port });
    const two = [web.fetch('http://a.example/'), web.fetch('http://a.example/')];
    await eventually(() => waiting.length === 2, 'two requests');
    await assert.rejects(web.fetch('http://a.example/'), code('budget-exceeded', { budget: 'fetch-concurrent' }));
    for (const r of waiting.splice(0)) r.end('x');
    for (const r of await Promise.all(two)) await r.text();
    const third = web.fetch('http://a.example/');
    await eventually(() => waiting.length === 1, 'the third');
    waiting[0].end();
    assert.equal((await third).status, 200);
  });

  for (const work of ['lookup', 'dial']) {
    it(`a ${work} that never settles keeps its place after the request is cancelled or out of time, and the owner is told`, async () => {
      const stuck = [];
      const { web, operator, events } = await setup({ maxConcurrent: 3, maxConcurrentPerChannel: 3, headTimeoutMs: 40, [work]: () => new Promise((_r, reject) => { stuck.push(reject); }) });
      const outcomes = [];
      for (let i = 0; i < 40; i++) {
        const ac = new AbortController();
        const r = web.fetch(`http://n${i}.example/`.replace(/n\d+/, work === 'dial' ? 'a' : '$&'), { signal: ac.signal }).catch((e) => outcomes.push(e.code ?? e.name));
        if (i === 0) await r; // out of time; the others are cancelled
        else { await new Promise((ok) => setTimeout(ok, 5)); ac.abort(); await r; }
      }
      assert.equal(stuck.length, 3, 'no more than maxConcurrent were started');
      assert.deepEqual([outcomes[0], outcomes.at(-1)], ['connect-failed', 'budget-exceeded']);
      await eventually(() => events.length === 40, 'the events');
      assert.deepEqual([operator.running, operator.unsettled], [0, 3]);
      assert.deepEqual([events[0].unsettled, events.at(-1).unsettled, events.at(-1).refused], [1, 3, 'budget-exceeded']);
      stuck[0](Object.assign(new Error('x'), { code: 'ECONNREFUSED' }));
      await eventually(() => operator.unsettled === 2, 'a place');
      const again = web.fetch('http://a.example/');
      again.catch(() => {});
      await eventually(() => stuck.length === 4, 'the next one');
      for (const f of stuck) f(new Error('x'));
      await assert.rejects(again);
      await eventually(() => operator.unsettled === 0, 'every place');
    });
  }

  it('a host that does not take what was written to it uses up its own share, not the places of another host', async () => {
    const s = await server(text('body'));
    const stuck = [];
    const operator = createHttpFetchOperator({ allow: ['*.example'], maxConcurrent: 4, timeoutMs: 100, lookup: (n) => (n === 'slow.example' ? new Promise((r) => stuck.push(r)) : Promise.resolve([A])), dial: async () => net.connect(s.port, '127.0.0.1') });
    const host = () => {
      let fn; const h = { channel: { closed: false, onRequest: (_n, f) => { fn = f; } }, taken: [], reads: true };
      operator.answer(h.channel);
      h.ask = (url = 'http://a.example/') => fn({ url, method: 'GET', headers: [], redirect: 'follow' }, { signal: new AbortController().signal, channel: h.channel, progress: () => (h.reads ? Promise.resolve() : new Promise((r) => h.taken.push(r))) }).catch((e) => e.data.budget ?? e.data.reason);
      return h;
    };
    const bad = host(); const good = host();
    bad.reads = false;
    assert.deepEqual(await Promise.all([bad.ask(), bad.ask(), bad.ask()]), ['time-budget', 'time-budget', 'fetch-concurrent']);
    assert.equal(await bad.ask(), 'fetch-concurrent', 'its share is used until it reads');
    assert.deepEqual([operator.running, operator.unsettled], [0, 0]);
    assert.deepEqual(await Promise.all([good.ask(), good.ask(), good.ask()]), [{ bytes: 4 }, { bytes: 4 }, 'fetch-concurrent']);
    for (const r of bad.taken.splice(0)) r();
    bad.reads = true;
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(await bad.ask(), { bytes: 4 });
    // lookups that never settle: the same share, and it stays when the channel closes
    assert.deepEqual(await Promise.all([1, 2, 3].map(() => bad.ask('http://slow.example/'))), ['connect-failed', 'connect-failed', 'fetch-concurrent']);
    bad.channel.closed = true;
    assert.deepEqual([operator.unsettled, await good.ask()], [2, { bytes: 4 }]);
    for (const r of stuck) r([]);
  });

  it('a host has one share however often it connects; what hosts without a known key leave behind counts for all of them', async () => {
    const open = [];
    const operator = createHttpFetchOperator({ allow: ['*.example'], maxConcurrent: 6, timeoutMs: 10, headTimeoutMs: 10, lookup: () => new Promise((_r, no) => open.push(no)) });
    /** One connection, one request whose lookup never settles, and it is closed again. */
    const once = async (hostKey, options) => {
      let fn; const channel = { closed: false, onRequest: (_n, f) => { fn = f; }, release() {} };
      await operator.serve({ hostKey, openRpc: async () => channel }, options);
      const got = await fn({ url: 'http://a.example/', method: 'GET', headers: [], redirect: 'follow' }, { signal: new AbortController().signal, channel, progress: async () => {} }).catch((e) => e.data?.reason);
      channel.closed = true;
      return got;
    };
    const times = async (n, ...a) => { const all = []; for (let i = 0; i < n; i++) all.push(await once(...a)); return all.filter((r) => r !== 'budget-exceeded').length; };
    const free = async () => { for (const no of open.splice(0)) no(new Error('x')); await new Promise((r) => setImmediate(r)); assert.equal(operator.unsettled, 0); };
    const known = (n) => ({ fingerprint: `SHA256:${n}`, status: 'known' });
    assert.deepEqual([await times(20, known(1)), await times(20, known(2))], [3, 3]);
    await free();
    let served = 0;
    for (const key of [null, { fingerprint: 'SHA256:3', status: 'unpinned' }, { fingerprint: 'SHA256:4', status: 'unknown' }, { fingerprint: 'SHA256:5', status: 'unpinned' }]) served += await times(3, key);
    assert.deepEqual([served, await times(3, { ...known(6), status: 'pinned' })], [3, 3]);
    await free();
    assert.deepEqual([await times(4, null, { host: 'a' }), await times(4, null, { host: 'b' })], [3, 3]);
    await free();
    for (const host of ['', 5]) await assert.rejects(once(null, { host }), TypeError);
  });

  it('of a name with very many addresses all are checked and the first 16 are dialled', async () => {
    const many = Array.from({ length: 300 }, (_, i) => `93.184.${i >> 8}.${i & 255}`);
    const all = await setup({ lookup: async () => many });
    await assert.rejects(all.web.fetch('http://a.example/'), code('connect-failed', { detail: 'refused' }));
    assert.deepEqual(all.dialled, many.slice(0, 16).map((a) => `${a}:80`));
    const mixed = await setup({ lookup: async () => [...many, '127.0.0.1'] });
    await assert.rejects(mixed.web.fetch('http://a.example/'), code('destination-refused', { addressClass: 'loopback' }));
    assert.deepEqual(mixed.dialled, []);
  });

  it('a real host that stops reading does not lock out another one', async () => {
    const big = await server((_q, r) => { r.writeHead(200); const more = () => { while (!r.destroyed && r.write(Buffer.alloc(65536))); }; r.on('drain', more); more(); });
    const s = await server(text('ok'));
    const { web, operator } = await setup({ timeoutMs: 400 }, { [`${A}:80`]: s.port, [`${B}:80`]: big.port });
    let ch;
    const p = await createMemoryPair({ host: { rpc: { [HTTP_FETCH_PROTOCOL]: (c) => { ch = c; } }, hostKey: true, dataStreams: false, sealSession: 'offer' }, credentials: { sealSession: true } });
    closers.push(() => p.close());
    await operator.serve(p.client);
    await eventually(() => ch, 'the channel');
    for (let i = 0; i < 16; i++) ch.request('fetch', { url: 'http://b.example/', method: 'GET', headers: [], redirect: 'follow' }).catch(() => {});
    ch.hold();
    await eventually(() => operator.running === 8, 'its share');
    assert.equal(await (await web.fetch('http://a.example/')).text(), 'ok');
    await eventually(() => operator.running === 0, 'the time');
    assert.equal(await (await web.fetch('http://a.example/')).text(), 'ok');
  });

  it('header blocks and request bodies', async () => {
    const s = await server((q, r) => { r.writeHead(200, q.url === '/raw' ? { 'x-big': 'x'.repeat(20_000) } : { etag: 'x'.repeat(3000) }); r.end(); });
    const { web } = await setup({ maxHeaderBytes: 2000, maxRequestBytes: 3, methods: ['POST', 'GET'] }, { [`${A}:80`]: s.port });
    await assert.rejects(web.fetch('http://a.example/raw'), code('bad-response'));
    await assert.rejects(web.fetch('http://a.example/'), code('bad-response'));
    await assert.rejects(web.fetch('http://a.example/', { method: 'POST', body: 'long' }), code('budget-exceeded', { budget: 'fetch-request-bytes' }));
  });

  it('a slow reader holds the destination back, not the operator\'s memory', async () => {
    let sent = 0;
    const s = await server((_q, r) => { r.writeHead(200); const more = () => { while (sent < 30_000_000) { sent += 65536; if (!r.write(Buffer.alloc(65536))) return; } r.end(); }; r.on('drain', more); more(); });
    const answer = await handlerOf({ allow: ['*.example'], lookup: async () => [A], dial: async () => net.connect(s.port, '127.0.0.1'), maxResponseBytes: 40_000_000 });
    let chunks = 0; let release;
    const ac = new AbortController();
    const running = answer({ url: 'http://a.example/', method: 'GET', headers: [], redirect: 'follow' }, { signal: ac.signal, progress: () => (++chunks < 3 ? Promise.resolve() : new Promise((r) => { release = r; })) }).catch((e) => e);
    await eventually(() => release, 'the third chunk');
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(chunks, 3);
    assert.ok(sent < 25_000_000, String(sent));
    ac.abort();
    await running;
  });
});

describe('lookups of the system resolver', () => { // Node runs at most two at a time (half of its thread pool); a third waits, whoever asked for it
  /** The system resolver, with two places. `slow*.example` settles when the test says so (`release`), the rest at once with `zone`. */
  function systemResolver(t, zone = () => [{ address: A, family: 4 }]) {
    const started = []; const stuck = []; const queue = [];
    let running = 0;
    const next = () => { while (running < 2 && queue.length) { running++; queue.shift()(); } };
    t.mock.method(dns, 'lookup', (name) => new Promise((resolve, reject) => {
      queue.push(() => {
        started.push(name);
        const settle = (f) => (v) => { running--; f(v); next(); };
        if (name.startsWith('slow')) stuck.push({ resolve: settle(resolve), reject: settle(reject) }); else settle(resolve)(zone(name));
      });
      next();
    }));
    return { started, stuck };
  }
  const ok = async (at = {}) => ({ [`${A}:80`]: (await server(text('ok'))).port, ...at });

  /** An operator with one host, and a second host on the same operator. */
  async function twoHosts(options, at) {
    const one = await setup({ lookup: undefined, ...options }, at);
    const web = createHttpFetch();
    const p = await createMemoryPair({ host: { rpc: { [HTTP_FETCH_PROTOCOL]: web.handler } } });
    closers.push(() => p.close());
    await one.operator.serve(p.client);
    await eventually(() => web.operators.length === 1, 'the second host');
    return { ...one, other: web };
  }

  it('slow ones of one host do not hold up another host', async (t) => {
    const { started, stuck } = systemResolver(t);
    const { web, other, operator } = await twoHosts({ headTimeoutMs: 2000 }, await ok());
    const ac = new AbortController();
    const mine = Array.from({ length: 8 }, (_, i) => web.fetch(`http://slow${i}.example/`, { signal: ac.signal }).catch((e) => e.name));
    await eventually(() => operator.running === 8, 'eight requests');
    assert.equal(await (await other.fetch('http://a.example/')).text(), 'ok');
    ac.abort();
    await Promise.all(mine);
    await eventually(() => operator.running === 0, 'the cancels');
    assert.equal(await (await other.fetch('http://a.example/')).text(), 'ok', 'also when the first host has gone on');
    assert.deepEqual(started, ['slow0.example', 'a.example', 'a.example']);
    assert.equal(operator.unsettled, 1, 'what never began to be looked up holds no place');
    stuck[0].reject(new Error('x'));
    await eventually(() => operator.unsettled === 0, 'the place');
  });

  it('the next one of a host starts when the one before has settled, however it settles', async (t) => {
    const { started, stuck } = systemResolver(t);
    const { web, operator } = await setup({ lookup: undefined, headTimeoutMs: 200 }, await ok());
    const first = web.fetch('http://slow1.example/').catch((e) => e.detail);
    await eventually(() => started.length === 1, 'the first');
    assert.equal(await first, 'timeout');
    const second = web.fetch('http://slow2.example/').catch((e) => e.code);
    await eventually(() => operator.running === 1, 'the second');
    assert.deepEqual(started, ['slow1.example'], 'out of time is not settled');
    stuck[0].resolve([{ address: A, family: 4 }]); // an answer nobody waits for any more
    await eventually(() => started.length === 2, 'the second lookup');
    const third = web.fetch('http://a.example/');
    stuck[1].reject(Object.assign(new Error('x'), { code: 'ENOTFOUND' }));
    assert.equal(await second, 'name-not-found');
    assert.equal(await (await third).text(), 'ok');
    assert.deepEqual([operator.running, operator.unsettled], [0, 0]);
  });

  it('a request that ends by the time limit of the resolver, before its own, leaves the line too', async (t) => {
    const { started, stuck } = systemResolver(t);
    const { web, operator } = await setup({ lookup: undefined, headTimeoutMs: 300 }, await ok());
    const first = web.fetch('http://slow1.example/').catch((e) => e.detail);
    await eventually(() => started.length === 1, 'the first');
    // Time jumps after the deadline was set, so that what is left of it is shorter than the request's own timer.
    const { now } = Date; let n = 0;
    t.mock.method(Date, 'now', () => now() + 50 * n++);
    const waiting = Array.from({ length: 5 }, (_, i) => web.fetch(`http://b${i}.example/`).catch((e) => e.detail));
    assert.deepEqual(await Promise.all([first, ...waiting]), Array(6).fill('timeout'));
    stuck[0].resolve([{ address: A, family: 4 }]);
    await eventually(() => operator.running + operator.unsettled === 0, 'every place');
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(started, ['slow1.example']);
  });

  it('one that throws instead of rejecting does not hold up the next', async (t) => {
    let n = 0;
    t.mock.method(dns, 'lookup', () => { if (n++ < 2) throw new Error('x'); return Promise.resolve([{ address: A, family: 4 }]); });
    const { web, operator } = await setup({ lookup: undefined, headTimeoutMs: 1000 }, await ok());
    const all = [1, 2, 3].map(() => web.fetch('http://a.example/').then((r) => r.text(), (e) => e.code));
    assert.deepEqual(await Promise.all(all), ['lookup-failed', 'lookup-failed', 'ok']);
    await eventually(() => operator.running + operator.unsettled === 0, 'every place');
  });

  it('a request that is cancelled just before the next hop asks nothing, and nothing is left unhandled', async (t) => {
    const { started } = systemResolver(t);
    const s = await server(to('http://b.example/'));
    const unhandled = []; const note = (e) => unhandled.push(e);
    process.on('unhandledRejection', note);
    closers.push(() => { process.off('unhandledRejection', note); });
    const ac = new AbortController();
    const dial = async () => { // the operator closes the connection of one hop right before it starts the next
      const c = net.connect(s.port, '127.0.0.1'); const destroy = c.destroy;
      c.destroy = function (...a) { ac.abort(); return destroy.apply(this, a); };
      return c;
    };
    let fetch;
    const channel = { closed: false, onRequest: (_n, f) => { fetch = f; } };
    createHttpFetchOperator({ allow: ['*.example'], dial }).answer(channel);
    await assert.rejects(fetch({ url: 'http://a.example/', method: 'GET', headers: [], redirect: 'follow' }, { signal: ac.signal, channel, progress: async () => {} }), (e) => e.data.reason === 'cancelled');
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual([started, unhandled], [['a.example'], []]);
  });

  it('a `lookup` of your own is not held back', async () => {
    const asked = [];
    const { web } = await setup({ lookup: (name) => new Promise((r) => asked.push([name, r])) }, await ok());
    const all = [1, 2, 3].map((n) => web.fetch(`http://n${n}.example/`));
    await eventually(() => asked.length === 3, 'three at once');
    for (const [, r] of asked) r([A]);
    for (const r of await Promise.all(all)) assert.equal(await r.text(), 'ok');
  });

  it('an answer that comes too late, or a second one, is never dialled', async () => {
    let settle;
    const { web, dialled } = await setup({ headTimeoutMs: 40, lookup: () => ({ then: (r) => { settle = r; } }) }, await ok());
    await assert.rejects(web.fetch('http://a.example/'), code('connect-failed', { detail: 'timeout' }));
    settle([A]);
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(dialled, []);
    const answers = [A];
    const twice = await setup({ lookup: () => ({ then: (r) => { r(answers); r(['127.0.0.1']); } }) }, await ok());
    assert.equal(await (await twice.web.fetch('http://a.example/')).text(), 'ok');
    assert.deepEqual(twice.dialled, [`${A}:80`]);
  });

  it('of many addresses each that is dialled was checked, and one that is not public refuses them all', async (t) => {
    const many = Array.from({ length: 300 }, (_, i) => ({ address: `93.184.${i >> 8}.${i & 255}`, family: 4 }));
    many[15] = { address: A, family: 4 }; // the last that is dialled
    systemResolver(t, (name) => (name === 'a.example' ? many : [...many, { address: '10.0.0.5', family: 4 }]));
    const { web, dialled } = await setup({ lookup: undefined }, await ok());
    assert.equal(await (await web.fetch('http://a.example/')).text(), 'ok');
    assert.deepEqual([dialled.length, dialled.at(-1)], [16, `${A}:80`]);
    await assert.rejects(web.fetch('http://b.example/'), code('destination-refused', { addressClass: 'private' }));
    assert.equal(dialled.length, 16, 'none of the others was dialled');
  });

  it('a host has one turn over all its connections, and hosts that are not known one for each channel', async (t) => {
    const s = await server(text('ok'));
    const operator = createHttpFetchOperator({ allow: ['*.example'], dial: async () => net.connect(s.port, '127.0.0.1'), headTimeoutMs: 1000 });
    const connection = async (hostKey, options) => {
      let fetch;
      const channel = { closed: false, onRequest: (_n, f) => { fetch = f; }, release() {} };
      await operator.serve({ hostKey, openRpc: async () => channel }, options);
      return (name) => fetch({ url: `http://${name}.example/`, method: 'GET', headers: [], redirect: 'follow' }, { signal: new AbortController().signal, channel, progress: async () => {} }).then(() => 'ok', (e) => e.data?.detail ?? String(e));
    };
    const { started, stuck } = systemResolver(t);
    const known = { status: 'known', fingerprint: 'k1' };
    for (const [key, options, expected] of [[known, undefined, 1], [null, { host: 'build' }, 1], [null, undefined, 2]]) {
      const [one, two] = [await connection(key, options), await connection(key, options)];
      const other = await connection({ status: 'known', fingerprint: 'k2' });
      const before = started.length;
      const mine = [one('slow1'), two('slow2')];
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(started.length - before, expected);
      if (expected === 1) assert.equal(await other('a'), 'ok');
      while (stuck.length) { stuck.shift().resolve([{ address: A, family: 4 }]); await new Promise((r) => setTimeout(r, 20)); }
      assert.deepEqual(await Promise.all(mine), ['ok', 'ok']);
    }
  });
});

describe('ending', () => {
  it('a cancel or a closed channel closes the connection and gives the place back', async () => {
    let open = 0;
    const s = await server((_q, r) => { open++; r.on('close', () => open--); r.writeHead(200); r.write('a'); });
    const { web, operator, channel } = await setup({}, { [`${A}:80`]: s.port });
    await (await web.fetch('http://a.example/')).body.cancel();
    await eventually(() => open === 0 && operator.running === 0, 'the cancel');
    const r = await web.fetch('http://a.example/');
    const body = assert.rejects(r.text(), code('operator-left'));
    await channel.close();
    await body;
    await eventually(() => open === 0 && operator.running === 0, 'the close');
  });

  it('a response cut short is origin-error, never a complete one; what is not HTTP is bad-response', async () => {
    const raw = net.createServer((c) => { c.on('error', () => {}); c.once('data', (d) => { if (/GET \/cut/.test(d)) c.end('HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc'); else if (/GET \/up/.test(d)) c.end('HTTP/1.1 101 S\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n'); else if (/GET \/none/.test(d)) c.end(); else if (/GET \/odd/.test(d)) c.end('HTTP/1.1 999 Odd\r\n\r\n'); else c.end('220 smtp ready\r\n'); }); });
    await new Promise((r) => raw.listen(0, '127.0.0.1', r));
    closers.push(() => new Promise((r) => raw.close(r)));
    const { web } = await setup({}, { [`${A}:80`]: raw.address().port });
    await assert.rejects((await web.fetch('http://a.example/cut')).text(), code('origin-error'));
    for (const p of ['smtp', 'up', 'odd']) await assert.rejects(web.fetch(`http://a.example/${p}`), code('bad-response'), p);
    await assert.rejects(web.fetch('http://a.example/none'), code('connect-failed', { detail: 'failed' }));
  });

  it('nothing secret is in an event or an error', async () => {
    const s = await server(to('http://b.example/?token=SECRET3'));
    const { web, events } = await setup({ allowCredentials: true, allow: ['*.example'] }, { [`${A}:80`]: s.port });
    await assert.rejects(web.fetch('http://a.example/SECRET1?k=SECRET2', { headers: { authorization: 'SECRET4' } }), (e) => { assert.doesNotMatch(inspect(e, { depth: 9 }), /SECRET/); return true; });
    await eventually(() => events.length, 'the event');
    assert.doesNotMatch(inspect(events), /SECRET/);
    assert.deepEqual(events, [{ method: 'GET', host: 'b.example', port: 80, status: undefined, bytes: 0, redirects: 1, refused: 'connect-failed', unsettled: 0 }]);
  });
});

describe('https', () => {
  let dir; let cert; let key; let defaults;
  before(() => {
    dir = mkdtempSync(join(tmpdir(), 'wsh-fetch-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=test', '-addext', `subjectAltName=DNS:a.example,IP:${B}`, '-keyout', join(dir, 'k'), '-out', join(dir, 'c')], { stdio: 'ignore' });
    cert = readFileSync(join(dir, 'c'), 'utf8'); key = readFileSync(join(dir, 'k'), 'utf8');
    defaults = tls.getCACertificates('default');
  });
  after(() => { tls.setDefaultCACertificates(defaults); rmSync(dir, { recursive: true }); });

  it('the certificate is checked, for the name or the address in the URL, whatever the environment says', async () => {
    const s = await server(text('safe'), (h) => https.createServer({ cert, key }, h));
    const at = { [`${A}:443`]: s.port, [`${B}:443`]: s.port };
    const { web } = await setup({ allow: ['*'] }, at);
    const prior = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    try { await assert.rejects(web.fetch('https://a.example/'), code('connect-failed', { detail: 'certificate' }), 'not trusted'); } finally { if (prior === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prior; }
    tls.setDefaultCACertificates([...defaults, cert]);
    assert.equal(await (await web.fetch('https://a.example/')).text(), 'safe');
    assert.equal(await (await web.fetch(`https://${B}/`)).text(), 'safe');
    await assert.rejects(web.fetch('https://b.example/'), code('connect-failed', { detail: 'certificate' }), 'another name');
    await assert.rejects(web.fetch(`https://${A}/`), code('connect-failed', { detail: 'certificate' }), 'another address');
  });

  it('authorization is dropped from http to https on one host, and nothing at all is sent from https to http', async () => {
    tls.setDefaultCACertificates([...defaults, cert]);
    const safe = await server((q, r) => (q.url === '/down' ? to('http://a.example/plain') : text('safe'))(q, r), (h) => https.createServer({ cert, key }, h));
    const plain = await server(to('https://a.example/up'));
    const { web } = await setup({ allowCredentials: true }, { [`${A}:443`]: safe.port, [`${A}:80`]: plain.port });
    const init = { headers: { authorization: 'S', accept: 'x/y' } };
    assert.equal(await (await web.fetch('http://a.example/', init)).text(), 'safe');
    const heads = (s) => s.seen.map((r) => [r.url, r.headers.authorization, r.headers.accept]);
    assert.deepEqual(heads(plain), [['/', 'S', 'x/y']]);
    assert.deepEqual(heads(safe), [['/up', undefined, 'x/y']]);
    await assert.rejects(web.fetch('https://a.example/down', init), code('redirect-refused'));
    assert.deepEqual(heads(safe).at(-1), ['/down', 'S', 'x/y']);
    assert.equal(plain.seen.length, 1, 'the plain server saw no second request');
  });

  it('https to http is not followed; not TLS at all is a failed connection', async () => {
    tls.setDefaultCACertificates([...defaults, cert]);
    const s = await server(to('http://a.example/'), (h) => https.createServer({ cert, key }, h));
    const plain = await server(text('x'));
    const { web, dialled } = await setup({}, { [`${A}:443`]: s.port, [`${A}:80`]: plain.port, [`${B}:443`]: plain.port });
    await assert.rejects(web.fetch('https://a.example/'), code('redirect-refused'));
    assert.deepEqual(dialled, [`${A}:443`]);
    await assert.rejects(web.fetch('https://b.example/'), code('connect-failed', { detail: 'failed' }));
  });
});

it('options that are wrong are refused at once', () => {
  for (const o of [null, { allow: 'a.example' }, { allow: ['a.example:x'] }, { allow: [''] }, { allow: ['*:443'] }, { allow: ['[ ::1 ]:443'] }, { allow: ['\ufeffa.example'] }, { methods: ['TRACE'] }, { methods: 'GET' }, { allowCredentials: 1 }, { maxResponseBytes: 0 }, { maxRedirects: -1 }, { maxRedirects: 21 }, { maxConcurrentPerChannel: 0 }, { timeoutMs: Infinity }, { userAgent: 'a\r\nb' }, { lookup: 1 }, { dial: 1 }, { onEvent: 1 }]) {
    assert.throws(() => createHttpFetchOperator(o), TypeError, inspect(o));
  }
});

/** The handler itself, as a host that checks nothing would reach it. */
async function handlerOf(options) {
  let fn;
  createHttpFetchOperator(options).answer({ onRequest: (_name, h) => { fn = h; } });
  return (params, ctx = { signal: new AbortController().signal, progress: async () => {} }) => fn(params, ctx);
}
