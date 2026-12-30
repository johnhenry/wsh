/**
 * The session store behind `createWshServer({ sessions })` and `createMemoryHost({ sessions })`: what lets an exec/pty
 * session outlive the connection that opened it. Imports nothing from `node:*` (a test keeps `src/memory-host.mjs`
 * honest), so a browser frame can host sessions too. `server/sessions.mjs` adds the Node-only part: HMAC session tokens.
 *
 * The registry is per host and holds a `HostedSession` for every session. A connection's channel is an *attachment*
 * to one: output is appended to the session's ring buffer and fanned out to every attachment, so when a socket drops
 * the process keeps running and its newest output keeps accumulating until `detachTtlMs` elapses or a client resumes.
 *
 * `seq` -- the one design question the wire does not answer -- is the cumulative count of output BYTES the host has
 * produced for a session. A client counts what it has received, passes that as `Resume.last_seq`, and the host replays
 * `ring[last_seq - ringStart ..]`. See spec/wsh-v1.yaml (`Resume`, `AttachmentInfo`).
 */

export const DEFAULT_RING_BYTES = 1024 * 1024;
export const DEFAULT_DETACH_TTL_MS = 300_000;
export const DEFAULT_MAX_DETACHED = 16;
/** Writers whose input count a session remembers; beyond it the longest-gone one is forgotten (its resume then says so). */
export const MAX_WRITERS = 64;
const MAX_WRITER_ID = 64;
import { MAX_ATTACHMENTS } from './server/constants.mjs';
import { COUNT_AGAIN, InputGate, MAX_LAGGING, MAX_LAGGING_TOTAL, MAX_WAITING_BESIDE_OTHERS, MAX_WAITING_INPUT, OutputQueue, paceSetter, waitForRoom, waitingLimit, whyCutOff } from './server/flow.mjs';
export { MAX_ATTACHMENTS };

/** What may wait for the one who sets the pace when its session ends: its limit, one more piece, and what messages cost. */
const MAX_LAST_OF_THE_FIRST = MAX_WAITING_BESIDE_OTHERS + 1024 * 1024;
const NO_EXPIRY = new Uint8Array(8).fill(0xff);

/**
 * A bounded byte history addressed by absolute stream position.
 * `start` is the seq of the oldest retained byte, `end` the seq one past the newest.
 */
export class ByteRing {
  #chunks = [];
  #size = 0;
  start = 0;
  end = 0;

  constructor(maxBytes) {
    this.max = maxBytes;
  }

  push(bytes) {
    if (!bytes.byteLength) return;
    this.#chunks.push(Uint8Array.from(bytes));
    this.#size += bytes.byteLength;
    this.end += bytes.byteLength;
    while (this.#size > this.max) {
      const excess = this.#size - this.max;
      const first = this.#chunks[0];
      if (first.byteLength <= excess) {
        this.#chunks.shift();
        this.#size -= first.byteLength;
        this.start += first.byteLength;
      } else {
        this.#chunks[0] = first.subarray(excess);
        this.#size -= excess;
        this.start += excess;
      }
    }
  }

  /** Bytes from absolute position `from` (clamped to `start`) to the end. */
  read(from = this.start) {
    const skip = Math.max(0, from - this.start);
    const out = new Uint8Array(Math.max(0, this.#size - skip));
    let at = 0;
    let seen = 0;
    for (const c of this.#chunks) {
      if (seen + c.byteLength > skip) {
        const part = c.subarray(Math.max(0, skip - seen));
        out.set(part, at);
        at += part.byteLength;
      }
      seen += c.byteLength;
    }
    return out;
  }
}

/**
 * One attached connection's view of a session; `connection.mjs` builds them.
 * @typedef {object} Attachment
 * @property {number} connId
 * @property {number} channelId
 * @property {'control' | 'readonly'} mode
 * @property {string} username
 * @property {string} principal - who this connection authenticated as (see `principalKey`)
 * @property {(bytes: Uint8Array) => unknown} write - live output; a promise it returns settles when the client has room for more
 * @property {OutputQueue} [queue] - what waits for it (set by `attach()` if it is not there)
 * @property {(why: string) => unknown} [tooSlow] - it has not kept up: leave, and tell the client (Error with `why`, then Close)
 * @property {(msg: object) => unknown} notify - an ordered control message (e.g. Presence)
 * @property {(code: number) => unknown} exit - the session ended
 * @property {() => unknown} [replaced] - its writer came back on another connection: leave, and tell the client (Close)
 * @property {Writer | null} [writer] - set by `takeWriter()`: whom its input is counted for
 * @property {boolean} [fenced] - its writer moved on: input that still turns up here is dropped
 */

/**
 * One source of input to a session (#384), which outlives its connections.
 * @typedef {object} Writer
 * @property {number} count - input bytes passed to the process: `input_seq`
 * @property {Attachment} attachment - where it types now, or did last
 */

export class HostedSession {
  /** @type {Set<Attachment>} */
  attachments = new Set();
  state = 'attached';
  /** Set by `dispose()`: a disposed session never arms a timer again. */
  disposed = false;
  exitCode = null;
  createdAt = Date.now();
  lastActivity = Date.now();
  detachedAt = 0;
  name;
  #timer = null;
  /** Pending while the output waits for an attachment. @type {Promise<void> | null} */
  #gate = null;
  /** Input that the process has not taken yet, whoever sent it. */
  #stdin = new InputGate((bytes) => this.handlers.input?.(bytes));
  /** `principal, writer id` -> Writer, the longest unused first. @type {Map<string, Writer>} */
  #writers = new Map();

  constructor(registry, { id, token, owner, kind, command, target, ringBytes }) {
    this.registry = registry;
    this.id = id;
    this.token = token;
    this.owner = owner;
    this.kind = kind;
    this.command = command;
    /** The execution target it runs on; absent on the host's own. */
    this.target = target;
    this.ring = new ByteRing(ringBytes);
    /** Set by the connection once the process exists: `{ input, inputEnd, resize, signal, kill }`. */
    this.handlers = {};
  }

  /**
   * Output from the process: retained in the ring, delivered to every attachment.
   * @returns {Promise<void> | undefined} while the one who sets the pace is behind: settles when the process may go on
   */
  push(bytes) {
    this.lastActivity = Date.now();
    this.ring.push(bytes);
    for (const a of this.attachments) a.queue.add(bytes.byteLength, () => a.write(bytes));
    this.registry._keepInBounds(this, bytes.byteLength * this.attachments.size);
    return this.#room();
  }

  /** Output for one attachment only (stderr on its own channel), which is not kept: `run` sends it in its turn. Returns what `push` does. */
  pushTo(att, bytes, run) {
    this.lastActivity = Date.now();
    if (!this.attachments.has(att)) return undefined;
    att.queue.add(bytes, run);
    this.registry._keepInBounds(this, bytes);
    return this.#room();
  }

  /** A promise while the process has to wait for whoever sets the pace. */
  #room() {
    const first = paceSetter(this.attachments, this.owner.principal);
    if (first?.queue.isBehind(waitingLimit(this.attachments))) {
      this.#gate ??= waitForRoom(this.attachments, this.owner.principal).finally(() => { this.#gate = null; });
    }
    return this.#gate ?? undefined;
  }

  /** Those that nobody waits for. */
  lagging() {
    const first = paceSetter(this.attachments, this.owner.principal);
    return [...this.attachments].filter((a) => a !== first);
  }

  /**
   * How much of the host's total waits for each: everything, but for the one who sets the pace only what is past its limit. (It can have
   * that when the turn came to it while it was behind.)
   * @returns {[number, Attachment][]}
   */
  behind() {
    const first = paceSetter(this.attachments, this.owner.principal);
    return [...this.attachments].map((a) => [Math.max(0, a.queue.waiting - (a === first ? MAX_LAST_OF_THE_FIRST : 0)), a]);
  }

  /** End an attachment that is too far behind. What waits for it is dropped. */
  cutOff(a) {
    const what = this.attachments.has(a) ? `session ${this.id}` : 'a session that is over';
    const why = whyCutOff(what, a.queue.waiting);
    this.registry.log(`connection ${a.connId} ${why}`);
    a.queue.clear();
    try { a.tooSlow?.(why); } catch { /* its connection is gone */ }
    this.detach(a);
  }

  /** Cut off whoever the process would have to wait for: it cannot be made to. */
  endBehind() {
    for (let a; (a = paceSetter(this.attachments, this.owner.principal))?.queue.isBehind(waitingLimit(this.attachments));) this.cutOff(a);
  }

  /**
   * Input from an attachment, on its way to the process. Every byte is counted for the attachment's writer, whether or not the
   * process still takes it: the count is a position in what the client sent.
   * @param {import('./server/flow.mjs').InputShare} [share] - told when the process has taken it
   * @returns {boolean} false when too much waits: it is then neither counted nor passed on, and the caller ends the connection
   */
  input(att, bytes, share) {
    const n = bytes?.byteLength ?? 0;
    const { waiting } = this.#stdin;
    if (!att.fenced && waiting > 0 && waiting + n > MAX_WAITING_INPUT) return false;
    if (this.countInput(att, n) && n > 0) this.#stdin.write(bytes, share);
    return true;
  }

  /** The attachment's input is over: tell the process, after all input before it. */
  endInput(att) { if (!att.fenced) this.#stdin.end(() => this.handlers.inputEnd?.()); }

  /** Count input that is consumed but not passed on (a primer). False if the attachment's writer has moved on. */
  countInput(att, n) {
    if (att.fenced) return false;
    if (att.writer && Number.isSafeInteger(n)) att.writer.count += n;
    return true;
  }

  #writerKey(att, id) {
    return typeof id === 'string' && id.length > 0 && id.length <= MAX_WRITER_ID ? JSON.stringify([att.principal, id]) : null;
  }

  /**
   * `att` types for writer `id` from now on (#384). If the session knows the writer, its earlier attachment is fenced off first,
   * so the returned `inputSeq` is final: nothing that still arrives there reaches the process. The caller ends `previous` (if
   * it is still attached) once `att` is attached. `inputSeq` is undefined for a writer the session does not know.
   */
  takeWriter(att, id) {
    const key = this.#writerKey(att, id);
    if (key === null) return {};
    const known = this.#writers.get(key);
    const writer = known ?? { count: 0, attachment: att };
    const previous = known?.attachment;
    if (previous) previous.fenced = true;
    writer.attachment = att;
    att.writer = writer;
    this.#writers.delete(key);
    this.#writers.set(key, writer);
    if (this.#writers.size > MAX_WRITERS) {
      for (const [k, w] of this.#writers) if (w !== writer && !this.attachments.has(w.attachment)) { this.#writers.delete(k); break; }
    }
    return { inputSeq: known?.count, previous: previous && this.attachments.has(previous) ? previous : undefined };
  }

  /** Whether `att` attaching as writer `id` would take the place of an attachment rather than add one. */
  replacesAttachment(att, id) {
    const known = this.#writers.get(this.#writerKey(att, id));
    return !!known && this.attachments.has(known.attachment);
  }

  attach(att) {
    att.queue ??= new OutputQueue();
    this.attachments.add(att);
    this.state = 'attached';
    this.#clearTimer();
    this.broadcastPresence(att);
  }

  detach(att) {
    att.queue?.clear();
    this.registry._dropRest(att);
    if (!this.attachments.delete(att)) return;
    this.broadcastPresence();
    if (this.attachments.size === 0) this.#markDetached();
  }

  roster(except) {
    return [...this.attachments].filter((a) => a !== except).map((a) => ({ session_id: this.id, mode: a.mode, username: a.username }));
  }

  /** Tell every attachment (except `except`) who is attached now. */
  broadcastPresence(except) {
    if (this.attachments.size === 0) return;
    for (const a of this.attachments) {
      if (a === except || a.queue.rosterWaits) continue;
      a.queue.rosterWaits = true;
      a.queue.add(0, () => {
        a.queue.rosterWaits = false;
        return this.attachments.has(a) ? a.notify({ attachments: this.roster() }) : undefined;
      });
    }
  }

  /** The process ended. Everyone attached hears Exit + Close; the record lingers for late resumes. */
  finish(code) {
    if (this.state === 'exited') return;
    this.exitCode = code;
    this.state = 'exited';
    const att = [...this.attachments];
    const first = paceSetter(this.attachments, this.owner.principal);
    this.attachments.clear();
    for (const a of att) a.queue.add(0, () => a.exit(code));
    this.registry._keepRests(this, att, first);
    this.#markDetached();
  }

  kill() {
    try { this.handlers.kill?.(); } catch { /* already gone */ }
  }

  /** Forget the session (and stop it if it is still running). */
  dispose() {
    this.disposed = true;
    this.#clearTimer();
    for (const a of this.attachments) a.queue.clear();
    this.attachments.clear();
    this.registry._forget(this);
    if (this.state !== 'exited') {
      this.kill();
      this.state = 'exited';
    }
  }

  #markDetached() {
    if (this.disposed) return;
    this.detachedAt = Date.now();
    if (this.state !== 'exited') this.state = 'detached';
    this.#clearTimer();
    const ttl = this.registry.detachTtlMs;
    if (ttl <= 0) { this.dispose(); return; }
    this.#timer = setTimeout(() => {
      this.registry.log(`session ${this.id} expired after ${ttl}ms detached`);
      this.dispose();
    }, ttl);
    this.#timer.unref?.();
    this.registry._enforceMaxDetached(this);
  }

  #clearTimer() {
    clearTimeout(this.#timer);
    this.#timer = null;
  }
}

export class SessionRegistry {
  /** @type {Map<string, HostedSession>} */
  #sessions = new Map();
  /** Who still reads the output of a session that is over; `first`: it set the pace. @type {Map<Attachment, { session: HostedSession, first: boolean }>} */
  #rests = new Map();
  /** Queued since the total was last looked at. */
  #sinceCounted = 0;

  constructor({ detachTtlMs = DEFAULT_DETACH_TTL_MS, maxDetached = DEFAULT_MAX_DETACHED, ringBytes = DEFAULT_RING_BYTES, log = () => {} } = {}) {
    this.detachTtlMs = detachTtlMs;
    this.maxDetached = maxDetached;
    this.ringBytes = ringBytes;
    this.log = log;
  }

  /** @param {{ owner: { username: string, principal: string, fingerprint: string | null }, kind: 'pty' | 'exec', command?: string }} spec */
  create({ owner, kind, command, target }) {
    const id = globalThis.crypto.randomUUID();
    const s = new HostedSession(this, { id, token: this.mintToken(id), owner, kind, command, target, ringBytes: this.ringBytes });
    this.#sessions.set(id, s);
    return s;
  }

  get(id) {
    return typeof id === 'string' ? this.#sessions.get(id) : undefined;
  }

  /** A session token in the spec's format: `[8B expiry][32B secret]` (expiry is the maximum: `detachTtlMs` governs life). */
  mintToken(_sessionId) {
    const token = new Uint8Array(40);
    token.set(NO_EXPIRY, 0);
    globalThis.crypto.getRandomValues(token.subarray(8));
    return token;
  }

  /** Constant-time check of a presented token against the one minted for this session. */
  checkToken(session, token) {
    if (!(token instanceof Uint8Array) || token.byteLength !== 40 || session.token.byteLength !== 40) return false;
    let diff = 0;
    for (let i = 0; i < 40; i++) diff |= token[i] ^ session.token[i];
    return diff === 0;
  }

  /** Sessions this principal owns. */
  listFor(principal) {
    return [...this.#sessions.values()].filter((s) => s.owner.principal === principal);
  }

  get size() { return this.#sessions.size; }

  /** Kill everything (server shutdown). */
  closeAll() {
    for (const s of [...this.#sessions.values()]) s.dispose();
    for (const a of this.#rests.keys()) a.queue.clear();
    this.#rests.clear();
  }

  _forget(session) {
    this.#sessions.delete(session.id);
  }

  /** `session` is over: what waits for these clients stays in the total. `first` was waited for until now. */
  _keepRests(session, attachments, first) {
    for (const a of this.#rests.keys()) if (a.queue.waiting === 0) this.#rests.delete(a);
    for (const a of attachments) if (a.queue.waiting > 0) this.#rests.set(a, { session, first: a === first });
    this._keepToTheTotal();
  }

  _dropRest(att) { this.#rests.delete(att); }

  /** Cut off those of `session` that nobody waits for and that are too far behind. `queued` more bytes wait now. */
  _keepInBounds(session, queued) {
    for (const a of session.lagging()) if (a.queue.isBehind(MAX_LAGGING)) session.cutOff(a);
    this.#sinceCounted += queued;
    if (this.#sinceCounted >= COUNT_AGAIN) this._keepToTheTotal();
  }

  /**
   * While too much waits for all on the host, cut off a client of the user for whom the most waits: the one furthest behind. The last to
   * go are those who set the pace of a session that is over: what they have not read yet is no more than they were allowed, unless the turn
   * came to them while they were behind.
   */
  _keepToTheTotal() {
    this.#sinceCounted = 0;
    const all = [...this.#rests].map(([a, { session, first }]) => [a.queue.waiting, a, session, first && a.queue.waiting <= MAX_LAST_OF_THE_FIRST]);
    for (const s of this.#sessions.values()) for (const [n, a] of s.behind()) if (n > 0) all.push([n, a, s, false]);
    let total = all.reduce((sum, [n]) => sum + n, 0);
    if (total <= MAX_LAGGING_TOTAL) return;
    all.sort((x, y) => x[0] - y[0]);
    const last = all.filter(([, , , isLast]) => isLast);
    const users = new Map();
    for (const one of all) {
      if (one[3]) continue;
      const user = users.get(one[1].principal) ?? { sum: 0, clients: [] };
      user.sum += one[0];
      user.clients.push(one);
      users.set(one[1].principal, user);
    }
    while (total > MAX_LAGGING_TOTAL) {
      let most = null;
      for (const user of users.values()) if (user.clients.length && !(most?.sum >= user.sum)) most = user;
      const [n, a, s] = (most?.clients ?? last).pop();
      if (most) most.sum -= n;
      total -= n;
      s.cutOff(a);
    }
  }

  /** Keep at most `maxDetached` unattended sessions: the longest-detached are killed first. */
  _enforceMaxDetached() {
    const detached = [...this.#sessions.values()].filter((s) => s.attachments.size === 0).sort((a, b) => a.detachedAt - b.detachedAt);
    while (detached.length > this.maxDetached) {
      const victim = detached.shift();
      this.log(`session ${victim.id} evicted (more than ${this.maxDetached} detached)`);
      victim.dispose();
    }
  }
}
