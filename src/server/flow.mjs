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
/** How far an attachment that nobody waits for may be behind before it is cut off, and how much may wait for all of those on a host. */
export const MAX_LAGGING = 32 * 1024 * 1024;
export const MAX_LAGGING_TOTAL = 256 * 1024 * 1024;
/** The total is looked at once this much more was queued, not at every piece. */
export const COUNT_AGAIN = 1024 * 1024;
/** No more sessions can be attached to over a connection that has this much output on its way to a client that does not read it. */
export const MAX_ON_ITS_WAY = 8 * 1024 * 1024;
/**
 * One that is waited for and has taken nothing for this long is passed over, if its user has another one attached. A slow client shows
 * only now and then that it reads: it gives room in steps of half its window (512 KiB), which take 30 s at 17 KB/s.
 */
export const MAX_WITHOUT_A_SIGN_MS = 30_000;
/** How often a wait for an attachment looks at who is attached. */
const LOOK_AGAIN_MS = 200;
/** `Error.code` for a client that was cut off because it was too far behind. */
export const NOT_KEPT_UP = 6;
/** @param {string} what @param {number} behind */
export const whyCutOff = (what, behind) => `detached from ${what}: ${Math.floor(behind / 1048576)} MiB of its output waited for this client, which did not keep up`;

/** How much a client may send on the control stream ahead of what was handled, or taken by the programs. */
export const INPUT_WINDOW = 4 * 1024 * 1024;
/** Most input that waits for one session, or from one connection: past it the client has not kept to its window, and is ended. */
export const MAX_WAITING_INPUT = 32 * 1024 * 1024;
export const TOO_MUCH_INPUT = 'too much input waits for the program';
/** Room for a client that keeps to `InputCredit` (#484) is given back in steps of at least this: an eighth of the 3 MiB it starts with. */
const INPUT_CREDIT_STEP = 3 * 1024 * 1024 / 8;
/** What a `SessionData` costs such a client beside its bytes. */
const INPUT_CREDIT_MESSAGE = 128;

/** How much room such a client was given back. */
export class InputCredit {
  #came = 0;
  #waits = 0;
  #given = 0;
  /** `bytes` more wait for a program, or (negative) no longer do. */
  waits(bytes) { this.#waits += bytes; }
  /** A `SessionData` with `bytes` of data came. */
  came(bytes) { this.#came += bytes + INPUT_CREDIT_MESSAGE; }
  /** What to give back now; 0: too little to tell. */
  due() {
    const room = this.#came - this.#waits - this.#given;
    if (room < INPUT_CREDIT_STEP) return 0;
    this.#given += room;
    return room;
  }
}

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

/** The output on its way to one attachment. What the connection has not been given yet can still be dropped. */
export class OutputQueue {
  waiting = 0;
  /** Set for good by `clear()`: output that is on its way to the connection need not be sent either. */
  isDropped = false;
  /** Called then. @type {(() => void) | null} */
  onDropped = null;
  /** A message that says who is attached waits; it is made when its turn comes. */
  rosterWaits = false;
  /** Called whenever something was taken. @type {(() => void) | null} */
  onTaken = null;
  #next = new Fifo();
  #given = 0;
  #lastSign = 0;
  #passedOver = false;

  /** Call `run` after everything before it; `bytes` wait until the promise it returns settles. */
  add(bytes, run) {
    const cost = bytes + MESSAGE_COST;
    if (this.waiting === 0) this.#lastSign = performance.now();
    this.waiting += cost;
    this.#next.push({ cost, run });
    this.#give();
  }

  #give() {
    while (!this.#next.isEmpty && this.#given < MAX_WAITING_OUTPUT) {
      const { cost, run } = this.#next.shift();
      const done = () => { this.waiting -= cost; this.#lastSign = performance.now(); };
      let sent;
      try { sent = run(); } catch { /* its connection is gone */ }
      if (!isThenable(sent)) { done(); continue; }
      this.#given += cost;
      const settled = () => { done(); this.#given -= cost; this.#give(); this.onTaken?.(); };
      sent.then(settled, settled);
    }
  }

  /** Drop what the connection has not been given. */
  clear() {
    this.isDropped = true;
    this.onDropped?.();
    for (let piece; (piece = this.#next.shift());) this.waiting -= piece.cost;
    this.onTaken?.();
  }

  isBehind(limit) { return this.waiting > limit; }
  hasRoom(limit) { return this.waiting <= limit / 2; }
  /** Whether it has taken nothing for so long that it is passed over. It stays so until it has room again. */
  isPassedOver(limit) {
    if (this.hasRoom(limit)) this.#passedOver = false;
    else if (this.isBehind(limit) && performance.now() - this.#lastSign > MAX_WITHOUT_A_SIGN_MS) this.#passedOver = true;
    return this.#passedOver;
  }
}

/** How much may wait for the one of `attachments` that sets the pace before the program waits for it: one that is alone holds it up early. */
export const waitingLimit = (attachments) => (attachments.size > 1 ? MAX_WAITING_BESIDE_OTHERS : MAX_WAITING_OUTPUT);

/**
 * Whom the program waits for: one that controls the session, of the principal it belongs to, or, when none of these is attached, of another
 * one. Among several it is the one that came first; but one that takes nothing at all for a while (its machine sleeps) is passed over until
 * it has caught up. Nobody is waited for when only viewers are attached.
 * @param {Set<{ mode: string, principal: string, queue: OutputQueue }>} attachments @param {string} owner
 */
export function paceSetter(attachments, owner) {
  const controls = [...attachments].filter((a) => a.mode === 'control');
  const owners = controls.filter((a) => a.principal === owner);
  const ranked = owners.length ? owners : controls;
  return ranked.find((a) => !a.queue.isPassedOver(waitingLimit(attachments))) ?? ranked[0];
}

/** Wait until the one who sets the pace is not behind. That can become another one meanwhile, or nobody. */
export async function waitForRoom(attachments, owner) {
  for (let waited; ;) {
    const a = paceSetter(attachments, owner);
    const limit = waitingLimit(attachments);
    if (!a || (a === waited ? a.queue.hasRoom(limit) : !a.queue.isBehind(limit))) return;
    waited = a;
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, LOOK_AGAIN_MS);
      a.queue.onTaken = () => { if (a.queue.hasRoom(limit)) { clearTimeout(timer); resolve(); } };
    });
    a.queue.onTaken = null;
  }
}

/**
 * Pass output on, and pause its source while more than `MAX_WAITING_OUTPUT` of it waits.
 * @param {object} o
 * @param {(chunk: Uint8Array, isError?: boolean) => unknown} o.write - a promise it returns settles when the output has room
 * @param {(() => void) | null} o.pause - null: the source cannot be paused
 * @param {(() => void) | null} o.resume
 * @param {() => void} [o.onTooMuch] - called once each time more than `MAX_UNPAUSED_OUTPUT` has come to wait
 * @returns {(chunk: Uint8Array, isError?: boolean) => void}
 */
export function pausing({ write, pause, resume, onTooMuch }) {
  let waiting = 0;
  let paused = false;
  let told = false;
  return (chunk, isError) => {
    const sent = write(chunk, isError);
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
