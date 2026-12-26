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
/**
 * The same for a message from a client that waits to be handled or passed on: many small ones are not free. No more than this, or a client
 * that keeps to its window could reach `MAX_WAITING_INPUT` with 140,000 of the smallest input messages.
 */
export const QUEUED_MESSAGE_COST = 200;
/** What a client may have on the way on each of its data streams (the window QMux gives a stream). */
export const STREAM_WINDOW = 1024 * 1024;

/** Pieces of input that a program is given before it has taken the first of them. */
export const MAX_PIECES_OUT = 64;
/** Smaller pieces that wait are put together, in buffers of `GATHERED_BYTES`. */
const SMALL_PIECE = 4096;
const GATHERED_BYTES = 16 * 1024;

const isThenable = (p) => typeof p?.then === 'function';

/** For how long an attachment has held up others, in ms. It goes down again in the time in which it does not. */
class HeldUp {
  total = 0;
  #until = performance.now();

  /** The time from `since` to now is added. Returns the total. */
  count(since = performance.now()) {
    const now = performance.now();
    this.total = Math.max(0, this.total - Math.max(0, since - this.#until));
    this.total += now - Math.max(since, this.#until);
    this.#until = now;
    return this.total;
  }
}

/**
 * That time for the attachments of one session, and those of late: a user that comes back goes on with what an earlier attachment of it
 * has. Leaving does not make it nothing.
 */
export class HeldUpOfLate {
  /** @type {{ user: unknown, held: HeldUp }[]} */
  #all = [];
  /** @param {Iterable<{ queue: OutputQueue }>} live - who is attached now @param {unknown} user @param {OutputQueue} queue - the new one */
  keep(live, user, queue) {
    const inUse = new Set([...live].map((a) => a.queue.held));
    this.#all = this.#all.filter(({ held }) => inUse.has(held) || held.count() > 0);
    const mine = this.#all.filter((h) => h.user === user && !inUse.has(h.held)).sort((a, b) => b.held.total - a.held.total);
    if (mine.length) queue.held = mine[0].held; else this.#all.push({ user, held: queue.held });
  }
}

/** The output on its way to one attachment: how much of it waits, and for how long it has held up others. */
export class OutputQueue {
  waiting = 0;
  /** Called whenever something was taken. @type {(() => void) | null} */
  onTaken = null;
  held = new HeldUp();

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
    for (const a of waited) if (a.queue.held.count(since) > MAX_HOLDING_UP_MS && !a.queue.hasRoom(limit) && attachments.has(a)) end(a);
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

/** First in, first out; also quick when very many wait. */
export class Fifo {
  #first = null;
  #last = null;
  get isEmpty() { return this.#first === null; }
  get last() { return this.#last?.value; }
  push(value) {
    const node = { value, next: null };
    if (this.#last) this.#last.next = node; else this.#first = node;
    this.#last = node;
  }
  shift() {
    const node = this.#first;
    if (!node) return undefined;
    this.#first = node.next;
    if (!this.#first) this.#last = null;
    return node.value;
  }
  /** Take out what `match` says yes to. */
  remove(match) {
    const out = [];
    let node = this.#first;
    this.#first = this.#last = null;
    for (; node; node = node.next) if (match(node.value)) out.push(node.value); else this.push(node.value);
    return out;
  }
}

/** The input that one channel brought on one stream. It counts for the connection until a program has taken it, or the channel is over. */
export class InputShare {
  waiting = 0;
  #count;
  #over = false;
  #go = [];
  /** @param {(bytes: number) => void} count - told how much more waits, or (negative) less */
  constructor(count) { this.#count = count; }
  add(bytes) {
    if (this.#over) return;
    this.waiting += bytes;
    this.#count(bytes);
  }
  taken(bytes) {
    if (this.#over) return;
    this.waiting -= bytes;
    this.#count(-bytes);
    if (this.waiting <= STREAM_WINDOW) for (const go of this.#go.splice(0)) go();
  }
  /** For a transport that reads for itself: a promise while it should read nothing more, else undefined. */
  room() { return this.#over || this.waiting <= STREAM_WINDOW ? undefined : new Promise((go) => { this.#go.push(go); }); }
  end() {
    if (this.#over) return;
    this.taken(this.waiting);
    this.#over = true;
  }
}

/**
 * Input on its way to one program, in order. The program is given a few pieces at a time; what comes while it has not taken them is put
 * together, so that many small pieces cost about as much as their bytes.
 */
export class InputGate {
  /** Bytes that the program has not taken. */
  waiting = 0;
  #pass;
  #out = 0;
  #next = new Fifo();

  /** @param {(bytes: Uint8Array) => unknown} pass - gives a piece to the program; a promise settles when the program has taken it */
  constructor(pass) { this.#pass = pass; }

  /** @param {Uint8Array} bytes @param {InputShare} [share] - whose input it is */
  write(bytes, share) {
    const n = bytes.byteLength;
    if (n === 0) return;
    this.waiting += n;
    share?.add(n);
    if (this.#next.isEmpty && this.#out < MAX_PIECES_OUT) { this.#give({ buf: bytes, len: n, of: new Map([[share, n]]) }); return; }
    if (n >= SMALL_PIECE) { this.#next.push({ buf: bytes, len: n, of: new Map([[share, n]]) }); return; }
    let piece = this.#next.last;
    if (!piece?.gathers || piece.len + n > GATHERED_BYTES) this.#next.push(piece = { buf: new Uint8Array(GATHERED_BYTES), len: 0, of: new Map(), gathers: true });
    piece.buf.set(bytes, piece.len);
    piece.len += n;
    piece.of.set(share, (piece.of.get(share) ?? 0) + n);
  }

  /** Call `then` once the program was given all input so far. */
  end(then) { if (this.#next.isEmpty) then(); else this.#next.push({ then }); }

  /** The program is given nothing more. */
  clear() {
    for (let piece; (piece = this.#next.shift());) if (piece.of) this.#settle(piece);
  }

  #settle({ len, of }) {
    this.waiting -= len;
    for (const [share, n] of of) share?.taken(n);
  }

  #give(piece) {
    let taken;
    try { taken = this.#pass(piece.len === piece.buf.byteLength ? piece.buf : piece.buf.subarray(0, piece.len)); } catch { /* its own affair */ }
    if (!isThenable(taken)) { this.#settle(piece); return; }
    this.#out++;
    const done = () => {
      this.#out--;
      this.#settle(piece);
      while (!this.#next.isEmpty && this.#out < MAX_PIECES_OUT) {
        const next = this.#next.shift();
        if (next.then) next.then(); else this.#give(next);
      }
    };
    taken.then(done, done);
  }
}

/** One promise for what several handlers return, or undefined when none of them says when it is done. */
export function allTaken(results) {
  const open = results.filter(isThenable);
  return open.length === 0 ? undefined : open.length === 1 ? open[0] : Promise.allSettled(open);
}
