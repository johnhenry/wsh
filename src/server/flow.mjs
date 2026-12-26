/**
 * How a host waits: a program waits when its output is not read, and a client is held up when its input is not. Shared by the connection
 * handler, the session registry and the `exec` runner; browser-safe (no `node:*`). The numbers are those of the Rust `wsh-server`.
 */

/** An attachment with more output than this waiting is behind: the program waits for it. */
export const MAX_WAITING_OUTPUT = 256 * 1024;
/** The same for one that others are attached beside: they need not wait for a link that is slow for a moment. */
export const MAX_WAITING_BESIDE_OTHERS = 4 * 1024 * 1024;
/** Output that may wait when the program cannot be paused (an injected pty without `pause()`). */
export const MAX_UNPAUSED_OUTPUT = 32 * 1024 * 1024;
/** How long, all told, one attachment may hold up others that have read everything. Past it that attachment is ended. */
export const MAX_HOLDING_UP_MS = 5000;
/** How often a wait for an attachment looks at who else is attached. */
const LOOK_AGAIN_MS = 200;

/** How much a client may send on the control stream ahead of what was handled, or taken by the programs. */
export const INPUT_WINDOW = 4 * 1024 * 1024;
/** Most input that waits for one session, or from one connection: past it the client has not kept to its window, and is ended. */
export const MAX_WAITING_INPUT = 32 * 1024 * 1024;
export const TOO_MUCH_INPUT = 'too much input waits for the program';

/** What a message costs beside its data. */
const MESSAGE_COST = 128;

const isThenable = (p) => typeof p?.then === 'function';

/** The output on its way to one attachment: how much of it waits, and for how long it has held up others. */
export class OutputQueue {
  waiting = 0;
  /** Called whenever something was taken. @type {(() => void) | null} */
  onTaken = null;
  #total = 0;
  #until = performance.now();

  /** `bytes` wait until `sent` settles. */
  add(bytes, sent) {
    if (!isThenable(sent)) return;
    const cost = bytes + MESSAGE_COST;
    this.waiting += cost;
    const done = () => { this.waiting -= cost; this.onTaken?.(); };
    sent.then(done, done);
  }

  isBehind(limit) { return this.waiting > limit; }
  hasRoom(limit) { return this.waiting <= limit / 2; }
  get isIdle() { return this.waiting === 0; }

  /** It has held up others since `since`. Returns the total in ms, which goes down again in the time in which it does not. */
  heldUp(since) {
    const now = performance.now();
    this.#total = Math.max(0, this.#total - Math.max(0, since - this.#until));
    this.#total += now - Math.max(since, this.#until);
    this.#until = now;
    return this.#total;
  }
}

/** How much may wait for one of `attachments` before the program waits for it: one that is alone holds it up early. */
export const waitingLimit = (attachments) => (attachments.size > 1 ? MAX_WAITING_BESIDE_OTHERS : MAX_WAITING_OUTPUT);

/**
 * Wait until the attachments that are behind have room. One that alone holds others up, and does so for more than `MAX_HOLDING_UP_MS` all
 * told, is ended; while no other has read everything, it is waited for however long it takes.
 * @param {Set<{ queue: OutputQueue }>} attachments - live: who leaves is not waited for
 * @param {(att: any) => void} end - ends one attachment (and removes it from the set)
 */
export async function waitForRoom(attachments, end) {
  let waited = [...attachments].filter((a) => a.queue.isBehind(waitingLimit(attachments)));
  for (;;) {
    const limit = waitingLimit(attachments);
    waited = waited.filter((a) => attachments.has(a) && !a.queue.hasRoom(limit));
    if (waited.length === 0) return;
    const others = [...attachments].filter((a) => !waited.includes(a));
    const holdingUp = others.some((a) => a.queue.isIdle);
    const since = performance.now();
    const watched = holdingUp ? waited : [...waited, ...others];
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, LOOK_AGAIN_MS);
      const wake = () => { clearTimeout(timer); resolve(); };
      for (const a of watched) a.queue.onTaken = () => { if (waited.includes(a) ? a.queue.hasRoom(limit) : a.queue.isIdle) wake(); };
    });
    for (const a of watched) a.queue.onTaken = null;
    if (!holdingUp) continue;
    for (const a of waited) if (a.queue.heldUp(since) > MAX_HOLDING_UP_MS && !a.queue.hasRoom(limit) && attachments.has(a)) end(a);
  }
}

/**
 * Pass output on, and pause its source while more than `MAX_WAITING_OUTPUT` of it waits.
 * @param {object} o
 * @param {(chunk: Uint8Array) => unknown} o.write - a promise it returns settles when the output has room
 * @param {(() => void) | null} o.pause - null: the source cannot be paused
 * @param {(() => void) | null} o.resume
 * @param {() => void} [o.onTooMuch] - called once each time more than `MAX_UNPAUSED_OUTPUT` has come to wait
 * @returns {(chunk: Uint8Array) => void}
 */
export function pausing({ write, pause, resume, onTooMuch }) {
  let waiting = 0;
  let paused = false;
  let told = false;
  return (chunk) => {
    const sent = write(chunk);
    if (!isThenable(sent)) return;
    const n = chunk.byteLength + MESSAGE_COST;
    waiting += n;
    const done = () => {
      waiting -= n;
      if (waiting > MAX_WAITING_OUTPUT / 2) return;
      told = false;
      if (paused) { paused = false; resume?.(); }
    };
    sent.then(done, done);
    if (waiting > MAX_WAITING_OUTPUT && pause) { paused = true; pause(); }
    if (waiting > MAX_UNPAUSED_OUTPUT && !told) { told = true; onTooMuch?.(); }
  };
}

/** One promise for what several handlers return, or undefined when none of them says when it is done. */
export function allTaken(results) {
  const open = results.filter(isThenable);
  return open.length === 0 ? undefined : open.length === 1 ? open[0] : Promise.allSettled(open);
}
