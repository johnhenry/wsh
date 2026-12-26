// test/cbor-fuzz.test.mjs -- fixed-seed mutation fuzzing of the strict CBOR decoder (#317): no crash other than a CborError, no hang, bounded allocation,
// and whatever is accepted is the canonical encoding of what it decodes to. (JS against Rust: test/rust/cbor-differential.test.mjs.)
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { cborEncode, cborDecode, CborError } from '../src/cbor.mjs';
import { mutate, xorshift } from './helpers/cbor-fuzz.mjs';

const read = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), 'utf8'));
const corpus = read('../spec/cbor-vectors.json').vectors.flatMap((v) => [v.js, v.rust, v.js_released, v.rust_released].map((h) => Uint8Array.from(Buffer.from(h, 'hex'))));
const hex = (b) => Buffer.from(b).toString('hex');
/**
 * Bytes whose presence lets a valid input re-encode differently even in strict mode: a float with an integral value is read as the integer (JS has one
 * number type, COMPATIBILITY.md rule 7). Everything else accepted by strict mode is the canonical encoding of what it decodes to.
 */
const loose = (b) => b.some((x) => x === 0xf9 || x === 0xfa || x === 0xfb);
const STRICT = { strict: true, unsafeIntegers: 'bigint' };

describe('fuzz: fixed seed, mutated golden vectors', () => {
  it('30000 mutations: only CborError is ever thrown, nothing hangs, and what strict mode accepts is canonical (the window accepts it re-encoded)', () => {
    const rng = xorshift(0x9e3779b97f4a7c15n);
    const t0 = Date.now(); let accepted = 0; let refused = 0; let slowest = 0;
    const codes = new Set();
    for (let i = 0; i < 30000; i++) {
      const input = mutate(rng, corpus[rng.below(corpus.length)]);
      const t = performance.now();
      let value;
      try { value = cborDecode(input, STRICT); } catch (e) {
        assert.ok(e instanceof CborError, `${hex(input)}: ${e.stack}`);
        codes.add(e.code); refused++;
        slowest = Math.max(slowest, performance.now() - t);
        continue;
      }
      slowest = Math.max(slowest, performance.now() - t);
      accepted++;
      const again = cborEncode(value);
      assert.deepEqual(cborDecode(again, STRICT), value, `idempotent: ${hex(input)}`);
      if (!loose(input)) assert.equal(hex(again), hex(input), `accepted but not canonical: ${hex(input)}`);
    }
    assert.ok(accepted > 1000 && refused > 1000, `${accepted} accepted, ${refused} refused`);
    // Wide limits: on a busy machine the process may be held up at any moment. That time grows with the size alone is the next test's.
    assert.ok(Date.now() - t0 < 120_000, 'finishes');
    assert.ok(slowest < 5000, `no single input took ${slowest} ms`);
    for (const c of ['length-exceeds-buffer', 'trailing-bytes', 'non-shortest', 'truncated', 'non-canonical-key-order', 'non-canonical-float']) assert.ok(codes.has(c), `the mutations reached ${c}`);
  });

  it('the time to decode grows with the size of the input, not with its square', () => {
    const key = (i) => String(i).padStart(7, '0');
    const inputs = {
      'an array of numbers': (n) => Array.from({ length: n }, (_, i) => i),
      'an array of texts': (n) => Array.from({ length: n }, (_, i) => key(i)),
      'nested arrays': (n) => Array.from({ length: n }, () => [1]),
      'a map': (n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`k${key(i)}`, i])),
      'one long text': (n) => 'x'.repeat(n * 20),
    };
    // The best of several runs, short and long in turn: what else the machine does can only add to a run. A square would be 32 x 32 times as long.
    const [n, factor, limit] = [1_000, 32, 32 * 8];
    for (const [what, make] of Object.entries(inputs)) {
      const short = cborEncode(make(n)); const long = cborEncode(make(n * factor));
      const best = [Infinity, Infinity];
      const began = performance.now();
      const ratio = () => best[1] / Math.max(best[0], 0.05);
      for (let i = 0; i < 3 || (i < 40 && ratio() > limit && performance.now() - began < 5000); i++) {
        [short, long].forEach((b, k) => { const t = performance.now(); cborDecode(b, STRICT); best[k] = Math.min(best[k], performance.now() - t); });
      }
      assert.ok(ratio() <= limit, `${what}: ${factor} times the size took ${ratio().toFixed(0)} times as long`);
    }
  });

  it('30000 mutations in the compatibility window: only CborError, and whatever is read re-encodes to bytes that strict mode reads back as the same value', () => {
    const rng = xorshift(0x51ed270b1f2e3d4cn);
    let accepted = 0;
    for (let i = 0; i < 30000; i++) {
      const input = mutate(rng, corpus[rng.below(corpus.length)]);
      let value;
      try { value = cborDecode(input, { unsafeIntegers: 'bigint' }); } catch (e) { assert.ok(e instanceof CborError, `${hex(input)}: ${e.stack}`); continue; }
      accepted++;
      const again = cborEncode(value);
      assert.deepEqual(cborDecode(again, STRICT), value, `${hex(input)}`);
      assert.equal(hex(cborEncode(cborDecode(again, STRICT))), hex(again), 'the encoder output is a fixed point');
    }
    assert.ok(accepted > 1000, `${accepted} accepted`);
  });

  it('random heads with huge declared lengths on short buffers: refused at once, with bounded allocation', () => {
    const rng = xorshift(0x1234567812345678n);
    const before = process.memoryUsage();
    const t0 = performance.now();
    for (let i = 0; i < 20000; i++) {
      const major = 2 + rng.below(4); // bytes, text, array, map
      const ai = 24 + rng.below(4);
      const n = [1, 2, 4, 8][ai - 24];
      const head = [(major << 5) | ai, ...Array.from({ length: n }, () => (rng.below(4) === 0 ? 0 : 0x80 + rng.below(128)))];
      const input = Uint8Array.from([...head, ...Array.from({ length: rng.below(8) }, () => rng.below(256))]);
      try { cborDecode(input); } catch (e) { assert.ok(e instanceof CborError, hex(input)); }
    }
    const after = process.memoryUsage();
    assert.ok(performance.now() - t0 < 20_000, 'quick');
    assert.ok(after.arrayBuffers + after.heapUsed - before.arrayBuffers - before.heapUsed < 64 * 1024 * 1024, 'no allocation proportional to a declared length');
  });

  it('deep nesting is a CborError, not a stack overflow', () => {
    for (const depth of [129, 1000, 100000]) assert.throws(() => cborDecode(Uint8Array.from({ length: depth + 1 }, (_, i) => (i < depth ? 0x81 : 0))), (e) => e instanceof CborError && e.code === 'too-deep');
    assert.throws(() => cborDecode(Uint8Array.from([0xa1, ...Array.from({ length: 5000 }, () => [0x61, 0x61, 0xa1]).flat(), 0x61, 0x61, 0])), (e) => e instanceof CborError);
  });
});
