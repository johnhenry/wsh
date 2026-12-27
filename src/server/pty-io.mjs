/**
 * The two directions of an injected pty: input that waits here until the pty has taken it, and output that pauses the pty while it is not
 * read. Browser-safe. `node-pty` fits; a pty of another kind says when it has taken input by returning a promise from `write()`, and can be
 * paused if it has `pause()` and `resume()`.
 */

import { pausing } from './flow.mjs';

/** Input goes to the pty in parts of this size, so that little of it waits where the host cannot see it. */
const PART_BYTES = 4096;
/** How often a paused pty is looked at: `node-pty` gives up what was not read 200 ms after its process has ended. */
const ALIVE_MS = 50;

/** Bytes that wait inside `node-pty` (its writes report nothing), or undefined for a pty that is not one. */
function backlog(proc) {
  const queue = proc._writeStream?._writeQueue; // 1.1 and later
  if (Array.isArray(queue)) return queue.reduce((n, t) => n + (t?.buffer?.byteLength ?? 0) - (t?.offset ?? 0), 0);
  const n = proc._socket?.writableLength; // before
  return typeof n === 'number' ? n : undefined;
}

/**
 * @param {object} proc - from `pty.spawn`
 * @param {(why: string) => void} log
 */
export function ptyInput(proc, log) {
  /** @type {{ data: Uint8Array, done: () => void }[]} */
  let queue = [];
  let running = false;
  let ended = false;
  const taken = async () => {
    for (let ms = 1; !ended && backlog(proc) > 0; ms = Math.min(ms * 2, 20)) await new Promise((r) => setTimeout(r, ms));
  };
  async function run() {
    running = true;
    while (queue.length) {
      const { data, done } = queue[0];
      const step = backlog(proc) === undefined ? data.byteLength : PART_BYTES; // unknown: as one piece, as it came
      try {
        for (let at = 0; at < data.byteLength && !ended; at += step) {
          await proc.write(data.slice(at, at + step));
          await taken();
        }
      } catch (e) {
        // A write to a process that has exited throws; that is expected and dropped.
        log(`input not written: ${e?.message ?? e}`);
      }
      if (ended) break;
      queue.shift();
      done();
    }
    running = false;
  }
  return {
    /** Resolves when the pty has taken it (at once, as far as can be seen, for one that does not say). */
    write: (bytes) => new Promise((done) => {
      if (ended || !bytes.byteLength) { done(); return; }
      queue.push({ data: Uint8Array.from(bytes), done });
      if (!running) void run();
    }),
    /** The process is gone: nothing waits for it any more. */
    end() {
      ended = true;
      for (const { done } of queue.splice(0)) done();
    },
  };
}

/**
 * @param {object} proc
 * @param {object} o
 * @param {(bytes: Uint8Array) => unknown} o.write
 * @param {() => void} o.onTooMuch - too much waits, and the pty cannot be paused
 * @returns {(bytes: Uint8Array) => void} takes the output
 */
export function ptyOutput(proc, { write, onTooMuch }) {
  const can = typeof proc.pause === 'function' && typeof proc.resume === 'function';
  let timer = null;
  let over = false;
  const resume = () => { clearInterval(timer); timer = null; try { proc.resume(); } catch { /* exited */ } };
  const alive = () => {
    if (typeof proc.pid !== 'number' || typeof globalThis.process?.kill !== 'function') return true;
    try { globalThis.process.kill(proc.pid, 0); return true; } catch (e) { return e?.code !== 'ESRCH'; }
  };
  const pause = () => {
    if (over || timer) return;
    try { proc.pause(); } catch { return; }
    timer = setInterval(() => { if (!alive()) { over = true; resume(); } }, ALIVE_MS);
  };
  return pausing({ write, pause: can ? pause : null, resume: can ? resume : null, onTooMuch });
}
