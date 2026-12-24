/**
 * The byte-stream conformance kit (wsh #359, spec/stream.md): the same cases for anything that has the shape of a gateway connection (`WshGatewayDuplex`),
 * over its own carrier. Exported from `@johnhenry/wsh/testing`. One case or more per numbered rule of the document, named by its number.
 *
 * The kit imports no test runner, no assertion library and nothing from Node, so it runs wherever the carrier does.
 */

const KIB = 1024;
/** How long something that must happen may take. Long, because it costs nothing when the rule holds. */
const DEADLINE_MS = 15_000;
/** How long something that must NOT happen is given to happen. */
const QUIET_MS = 150;

function fail(message) { throw new Error(`stream conformance: ${message}`); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The value of `promise`, or a failure that names what never came. */
async function within(promise, what, ms = DEADLINE_MS) {
  let timer;
  const late = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`stream conformance: ${what} did not happen within ${ms} ms`)), ms); });
  try { return await Promise.race([promise, late]); } finally { clearTimeout(timer); }
}

/** Has `promise` settled (either way) after `ms`? */
async function settledAfter(promise, ms) {
  let settled = false;
  promise.then(() => { settled = true; }, () => { settled = true; });
  await sleep(ms);
  return settled;
}

/** Byte `i` of the stream called `seed`. The period is a prime, so a lost, repeated or moved chunk of any usual size shows. */
const byteAt = (seed, i) => ((i % 65521) * 31 + (i >>> 8) + seed) & 0xff;
function pattern(seed, from, length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = byteAt(seed, from + i);
  return out;
}

/** Writes the pattern in uneven chunks, so no boundary is a round number. */
async function send(writer, seed, total, { from = 0 } = {}) {
  const sizes = [1, 7001, 65536, 13, 40000];
  let sent = 0;
  for (let n = 0; sent < total; n++) {
    const size = Math.min(sizes[n % sizes.length], total - sent);
    await writer.write(pattern(seed, from + sent, size));
    sent += size;
  }
}

/** Reads and checks the pattern. `take(n)` reads until `n` bytes in all; `rest()` reads to the end and returns the total. */
function receiver(duplex, seed, who) {
  const reader = duplex.readable.getReader();
  const state = { got: 0, ended: false };
  const step = async () => {
    const { value, done } = await reader.read();
    if (done) { state.ended = true; return; }
    for (let i = 0; i < value.byteLength; i++) {
      if (value[i] !== byteAt(seed, state.got + i)) fail(`${who} read a wrong byte at ${state.got + i}`);
    }
    state.got += value.byteLength;
  };
  return {
    state, reader,
    take: (n) => within((async () => {
      while (state.got < n && !state.ended) await step();
      if (state.got < n) fail(`${who} saw the end after ${state.got} of ${n} bytes`);
    })(), `${who} reading ${n} bytes`),
    rest: () => within((async () => { while (!state.ended) await step(); return state.got; })(), `${who} seeing the end`),
  };
}

function equal(actual, expected, what) {
  if (actual !== expected) fail(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

/** Writes until a write fails: a peer that has gone may show only there (S4.2). */
async function writesFail(writer, who) {
  await within((async () => {
    for (;;) {
      try { await writer.write(new Uint8Array(1024)); } catch { return; }
      await sleep(5);
    }
  })(), `${who}: a write failing`);
}

/** Silences the rejections a torn-down stream leaves on promises nobody awaits. */
const quiet = (...promises) => { for (const p of promises) p?.catch?.(() => {}); };

/**
 * Registers the cases of spec/stream.md for one carrier.
 *
 * `makePair({ halfCloseIdleMs })` makes one fresh connection and returns its two ends, `{ a, b, close? }`, each with `readable`, `writable`, `close()`,
 * `destroy()` and `closed`. `halfCloseIdleMs` is `undefined` (your default, which must be long) except in the cases of S6. `close` is called after each case.
 *
 * What the carrier states decides which optional rules run: `window` (S7), `halfCloseIdleMs` (S6: the short bound to ask `makePair` for) and
 * `lossless` (S5: end `a` has `lossless === true` and `release()`).
 *
 * @param {(ask: { halfCloseIdleMs?: number }) => Promise<{ a: any, b: any, close?: () => unknown }>} makePair
 * @param {{ describe: Function, it: Function, name: string, window?: number, halfCloseIdleMs?: number, lossless?: boolean }} options
 */
export function runStreamConformance(makePair, { describe, it, name, window, halfCloseIdleMs, lossless = false }) {
  if (typeof makePair !== 'function' || typeof describe !== 'function' || typeof it !== 'function') throw new TypeError('runStreamConformance(makePair, { describe, it, name })');
  if (window !== undefined && !(Number.isInteger(window) && window > 0)) throw new TypeError('window must be a positive number of bytes');
  if (halfCloseIdleMs !== undefined && !(Number.isInteger(halfCloseIdleMs) && halfCloseIdleMs > 0)) throw new TypeError('halfCloseIdleMs must be a positive number of milliseconds');

  const withPair = async (fn, ask = {}) => {
    const pair = await makePair(ask);
    quiet(pair.a.closed, pair.b.closed);
    try { await within(fn(pair), 'the end of the case', 4 * DEADLINE_MS); } finally { await pair.close?.(); }
  };
  /** The case, once from each end. */
  const bothWays = (title, fn, ask) => {
    it(`${title} (a to b)`, () => withPair(({ a, b }) => fn(a, b), ask));
    it(`${title} (b to a)`, () => withPair(({ a, b }) => fn(b, a), ask));
  };
  /** More than any window, so the case also passes through a full one. */
  const LONG = 700 * KIB;

  describe(`byte stream (spec/stream.md): ${name}`, () => {
    it('S1.1, S1.2 bytes arrive in order, none lost and none twice, in both directions at once', () => withPair(async ({ a, b }) => {
      const wa = a.writable.getWriter(); const wb = b.writable.getWriter();
      const ra = receiver(a, 2, 'a'); const rb = receiver(b, 1, 'b');
      await Promise.all([
        send(wa, 1, LONG).then(() => wa.close()), send(wb, 2, LONG).then(() => wb.close()),
        ra.rest().then((n) => equal(n, LONG, 'bytes a read')), rb.rest().then((n) => equal(n, LONG, 'bytes b read')),
      ]);
    }));

    bothWays('S2.1, S2.2 after a half-close the peer reads all of it, then the end, and what it answers later still arrives', async (from, to) => {
      const w = from.writable.getWriter(); const back = receiver(from, 4, 'the end that closed');
      const got = receiver(to, 3, 'the peer');
      await send(w, 3, 5000);
      await w.close();
      equal(await got.rest(), 5000, 'bytes the peer read');
      await sleep(QUIET_MS);
      const answer = to.writable.getWriter();
      await Promise.all([send(answer, 4, LONG).then(() => answer.close()), back.rest().then((n) => equal(n, LONG, 'bytes of the late answer'))]);
    });

    bothWays('S2.1 close() is a half-close too', async (from, to) => {
      from.close();
      equal(await receiver(to, 0, 'the peer').rest(), 0, 'bytes the peer read');
      const back = receiver(from, 5, 'the end that closed');
      const answer = to.writable.getWriter();
      await send(answer, 5, 5000);
      await answer.close();
      equal(await back.rest(), 5000, 'bytes of the answer');
    });

    bothWays('S2.3 the connection is not over while one end has not finished', async (from, to) => {
      from.close();
      await receiver(to, 0, 'the peer').rest();
      if (await settledAfter(Promise.race([from.closed, to.closed]), QUIET_MS)) fail('closed settled after one half-close');
    });

    bothWays('S3.1, S3.2 an end that reads only after both have closed gets everything, and then both are over', async (from, to) => {
      to.close();
      const w = from.writable.getWriter();
      await send(w, 6, 60 * KIB); // within the credit window: nobody is reading yet
      await w.close();
      await sleep(QUIET_MS);
      const [n] = await Promise.all([receiver(to, 6, 'the late reader').rest(), receiver(from, 0, 'the writer').rest()]);
      equal(n, 60 * KIB, 'bytes the late reader got');
      await within(Promise.all([from.closed, to.closed]), 'closed at both ends');
    });

    const discards = {
      'destroy()': (d) => d.destroy(),
      'cancelling readable': (d) => quiet(d.readable.cancel()),
      'aborting writable': (d) => quiet(d.writable.abort()),
    };
    for (const [how, discard] of Object.entries(discards)) {
      bothWays(`S4.1, S4.2 ${how} ends this end at once, and the peer's writes fail`, async (from, to) => {
        const w = to.writable.getWriter(); quiet(w.closed);
        await w.write(pattern(7, 0, 100)); // the connection is in use
        discard(from);
        await within(from.closed, 'closed at the discarding end');
        await writesFail(w, 'the peer');
        await within(to.closed, 'closed at the peer');
      });
    }

    bothWays('S4.2 a write that is waiting when the peer discards fails', async (from, to) => {
      const w = to.writable.getWriter(); quiet(w.closed);
      let failed = false;
      const pump = (async () => { try { for (;;) await w.write(new Uint8Array(256 * KIB)); } catch { failed = true; } })();
      await sleep(QUIET_MS); // nobody reads: the writer is waiting by now
      from.destroy();
      await within(pump, 'the waiting write failing');
      equal(failed, true, 'the waiting write failed');
      await within(to.closed, 'closed at the peer');
    });

    bothWays('S4.3 an end that has already half-closed can still discard', async (from, to) => {
      from.close();
      await receiver(to, 0, 'the peer').rest();
      const w = to.writable.getWriter(); quiet(w.closed);
      await w.write(pattern(8, 0, 100));
      from.destroy();
      await within(from.closed, 'closed at the discarding end');
      await writesFail(w, 'the peer');
      await within(to.closed, 'closed at the peer');
    });

    bothWays('S4.4 what a peer still reads after a discard is a correct beginning of what was sent', async (from, to) => {
      const w = from.writable.getWriter(); quiet(w.closed);
      await send(w, 9, 60 * KIB);
      from.destroy();
      const got = receiver(to, 9, 'the peer'); // checks every byte it is given
      await within((async () => { try { await got.rest(); } catch (e) { if (/stream conformance/.test(e?.message)) throw e; } })(), 'the end or an error');
      if (got.state.got > 60 * KIB) fail(`the peer read ${got.state.got} bytes, more than were sent`);
    });

    if (lossless) {
      it('S5.1, S5.2, S5.3 a release delivers everything, then ends; writes fail and closed says released', () => withPair(async ({ a, b }) => {
        equal(a.lossless, true, 'a.lossless');
        equal(typeof a.release, 'function', 'a.release');
        const w = a.writable.getWriter(); quiet(w.closed);
        await send(w, 10, 60 * KIB);
        a.release();
        await sleep(QUIET_MS); // the release has arrived, and nothing has been read
        const back = b.writable.getWriter(); quiet(back.closed);
        await writesFail(back, 'the receiving end');
        equal(await receiver(b, 10, 'b').rest(), 60 * KIB, 'bytes read after the release');
        equal(await within(b.closed, 'closed at the receiving end'), 'released', 'closed at the receiving end');
      }));

      it('S5.1 a release after a half-close loses nothing either', () => withPair(async ({ a, b }) => {
        const w = a.writable.getWriter();
        await send(w, 11, 60 * KIB);
        await w.close();
        a.release();
        await sleep(QUIET_MS);
        equal(await receiver(b, 11, 'b').rest(), 60 * KIB, 'bytes read after the release');
        equal(await within(b.closed, 'closed at the receiving end'), 'released', 'closed at the receiving end');
      }));
    }

    if (halfCloseIdleMs !== undefined) {
      const ask = { halfCloseIdleMs };
      bothWays('S6.1 a quiet half-closed connection is ended after the bound', async (from, to) => {
        const t0 = Date.now();
        from.close();
        await within(from.closed, 'closed at the end that half-closed', halfCloseIdleMs + DEADLINE_MS);
        const took = Date.now() - t0;
        if (took < halfCloseIdleMs * 0.9) fail(`ended after ${took} ms, before the bound of ${halfCloseIdleMs}`);
        if (!(await settledAfter(to.closed, QUIET_MS))) { // as after a discard, it may show only at the next write
          const w = to.writable.getWriter(); quiet(w.closed);
          await writesFail(w, 'the peer');
          await within(to.closed, 'closed at the peer');
        }
      }, ask);

      bothWays('S6.2 bytes in the open direction start the bound again', async (from, to) => {
        from.close();
        const got = receiver(from, 12, 'the end that closed');
        const w = to.writable.getWriter();
        const step = Math.max(1, Math.floor(halfCloseIdleMs / 8));
        let sent = 0;
        for (const t0 = Date.now(); Date.now() - t0 < halfCloseIdleMs * 2.5;) {
          await w.write(pattern(12, sent, 10));
          sent += 10;
          await got.take(sent);
          await sleep(step);
        }
        await w.close();
        equal(await got.rest(), sent, 'bytes of the slow answer');
      }, ask);

      it('S6.3 a quiet connection that nobody has half-closed is not ended by it', () => withPair(async ({ a, b }) => {
        if (await settledAfter(Promise.race([a.closed, b.closed]), halfCloseIdleMs * 2.5)) fail('ended while open in both directions');
        const w = a.writable.getWriter();
        await w.write(pattern(13, 0, 100));
        await receiver(b, 13, 'b').take(100);
      }, ask));

      bothWays('S6.4 a bound of 0 is never', async (from, to) => {
        from.close();
        if (await settledAfter(Promise.race([from.closed, to.closed]), halfCloseIdleMs * 2.5)) fail('ended with a bound of 0');
      }, { halfCloseIdleMs: 0 });
    }

    if (window !== undefined) {
      const CHUNK = Math.max(1, Math.min(16 * KIB, Math.floor(window / 4)));
      const TOTAL = window * 4;
      /** Writes TOTAL bytes chunk by chunk, counting what was let through. */
      const pump = (writer, seed) => {
        const state = { accepted: 0, lastAt: Date.now() };
        const done = (async () => {
          while (state.accepted < TOTAL) {
            const size = Math.min(CHUNK, TOTAL - state.accepted);
            await writer.write(pattern(seed, state.accepted, size));
            state.accepted += size;
            state.lastAt = Date.now();
          }
          await writer.close();
        })();
        quiet(done);
        /** Resolves once the writer has been let through nothing for a while. */
        const stalled = () => within((async () => { while (Date.now() - state.lastAt < QUIET_MS * 2) await sleep(20); })(), 'the writer stopping');
        return { state, done, stalled };
      };

      bothWays('S7.1, S7.2 a reader that stops stops the writer within the window, and reading lets it finish', async (from, to) => {
        const p = pump(from.writable.getWriter(), 14);
        await p.stalled();
        if (p.state.accepted > window) fail(`${p.state.accepted} bytes were let through with nothing read; the window is ${window}`);
        const got = receiver(to, 14, 'the reader');
        await got.take(window); // some, then stop again
        await p.stalled();
        const ahead = p.state.accepted - got.state.got;
        if (ahead > window) fail(`the writer is ${ahead} bytes ahead of the reader; the window is ${window}`);
        equal(await got.rest(), TOTAL, 'bytes read in the end');
        await within(p.done, 'the writer finishing');
      });

      bothWays('S7.3 a stalled direction does not stall the other', async (from, to) => {
        const p = pump(from.writable.getWriter(), 15);
        await p.stalled();
        const other = pump(to.writable.getWriter(), 16);
        equal(await receiver(from, 16, 'the end whose writes wait').rest(), TOTAL, 'bytes in the free direction');
        await within(other.done, 'the free direction finishing');
        equal(await receiver(to, 15, 'the reader').rest(), TOTAL, 'bytes in the stalled direction, in the end');
        await within(p.done, 'the stalled direction finishing');
      });
    }
  });
}
