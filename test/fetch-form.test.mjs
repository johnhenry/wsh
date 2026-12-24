// test/fetch-form.test.mjs -- spec/fetch-form.vectors.json (#356) over the pure half of the fetch form (src/fetch-form.mjs), and the bounds that are too long to
// write out as vectors.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as form from '../src/fetch-form.mjs';

const read = (name) => readFileSync(new URL(`../spec/${name}`, import.meta.url), 'utf8');
const V = JSON.parse(read('fetch-form.vectors.json'));
const code = (c) => (e) => e instanceof form.FetchFormError && e.code === c;
/** What `fn` returns, or `{ refused: code }`. */
const answer = (fn) => { try { return fn(); } catch (e) { if (!(e instanceof form.FetchFormError)) throw e; return { refused: e.code }; } };

describe('spec/fetch-form.vectors.json (#356)', () => {
  it('has the lists the module has, and the document names every entry of them', () => {
    assert.equal(V.version, 1);
    assert.deepEqual(V.lists, {
      requestHeaders: form.REQUEST_HEADERS, responseHeaders: form.RESPONSE_HEADERS, methods: form.FETCH_METHODS, refusals: form.FETCH_REFUSALS, endReasons: form.FETCH_END_REASONS,
    });
    assert.deepEqual(Object.keys(V.classes), form.HOST_CLASSES);
    const text = read('fetch-form.md');
    for (const name of [...V.lists.requestHeaders, ...V.lists.responseHeaders, ...V.lists.methods, ...Object.keys(V.lists.refusals), ...V.lists.endReasons, ...form.HOST_CLASSES]) {
      assert.ok(text.includes(`\`${name}\``), `${name} is in spec/fetch-form.md`);
    }
  });

  for (const hostClass of form.HOST_CLASSES) {
    describe(`target, ${hostClass}`, () => {
      for (const { url, why, expect } of V.target) {
        it(`${JSON.stringify(url.length > 60 ? `${url.slice(0, 60)}...` : url)}${why ? ` (${why})` : ''}`, () => assert.deepEqual(answer(() => form.parseTarget(url, { hostClass })), expect[hostClass]));
      }
    });
  }

  describe('method', () => {
    for (const { method, allowed, body, expect } of V.method) {
      it(`${JSON.stringify(method)}${body ? ' with a body' : ''} where ${allowed.join(', ')} is allowed: ${expect}`, () => {
        assert.deepEqual(answer(() => { form.checkMethod(method, { allowed, body }); return 'ok'; }), expect === 'ok' ? 'ok' : { refused: expect });
      });
    }
  });

  describe('request headers', () => {
    for (const c of V.requestHeaders) {
      it(c.name, () => assert.deepEqual(answer(() => form.requestHeaders(c.in, { keepAuthorization: c.keepAuthorization })), c.out ?? { refused: c.refused }));
    }
  });

  describe('response headers', () => {
    for (const c of V.responseHeaders) {
      it(c.name, () => {
        assert.deepEqual(form.responseHeaders(c.in), c.out);
        assert.deepEqual(form.responseHeaders(c.out), c.out, 'the asker\'s second pass changes nothing');
      });
    }
  });

  describe('redirect', () => {
    for (const c of V.redirect) {
      it(c.name.length > 80 ? `${c.name.slice(0, 80)}...` : c.name, () => {
        const got = answer(() => {
          const next = form.nextRequest(c.given);
          if (next === null) return { respond: true };
          const { target, ...rest } = next;
          return { follow: { url: target.href, ...rest } };
        });
        assert.deepEqual(got, c.expect);
      });
    }
  });
});

describe('the bounds', () => {
  it('a URL of 8192 characters passes and one of 8193 does not, also when only parsing makes it longer', () => {
    const url = (n) => 'http://plain.test/' + 'a'.repeat(n - 18);
    assert.equal(form.parseTarget(url(8192)).href.length, 8192);
    assert.throws(() => form.parseTarget(url(8193)), code('bad-url'));
    assert.throws(() => form.parseTarget('http://plain.test/' + '\u00e9'.repeat(3000)), code('bad-url'));
  });

  it('a request has at most 100 headers, each value at most 8192 characters, and the block at most maxBytes', () => {
    assert.throws(() => form.requestHeaders(Array.from({ length: 101 }, () => ['accept', 'x'])), code('bad-request'));
    assert.equal(form.requestHeaders([['accept', 'x'.repeat(8192)]])[0][1].length, 8192);
    assert.throws(() => form.requestHeaders([['accept', 'x'.repeat(8193)]]), code('bad-request'));
    assert.throws(() => form.requestHeaders([['x'.repeat(65), 'x']]), code('bad-request'));
    assert.throws(() => form.requestHeaders([['x-dropped', 'x'.repeat(100)]], { maxBytes: 100 }), code('bad-request'), 'counted before anything is dropped');
  });

  it('a response hands on at most 100 headers, drops a value over 8192, and refuses a block over maxBytes', () => {
    assert.equal(form.responseHeaders(Array.from({ length: 400 }, (_, i) => ['www-authenticate', `Bearer realm="r${i}"`])).length, 100);
    assert.deepEqual(form.responseHeaders([['link', 'x'.repeat(8193)], ['etag', '"v"']]), [['etag', '"v"']]);
    assert.throws(() => form.responseHeaders([['link', 'x'.repeat(200)]], { maxBytes: 100 }), code('bad-response'));
  });

  it('CONNECT and TRACE cannot be allowed, and a host class nobody defined is a mistake of the caller', () => {
    for (const m of ['CONNECT', 'TRACE']) assert.throws(() => form.checkMethod('GET', { allowed: ['GET', m] }), TypeError);
    assert.throws(() => form.parseTarget('http://plain.test/', { hostClass: 'anything' }), TypeError);
  });
});
