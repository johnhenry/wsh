/**
 * The input side of a resumable session (#384): what a client keeps so that input which was in flight when a connection
 * dropped can be sent again after a resume, once each, in order.
 *
 * One `InputLog` is one *writer*: it has an id the host counts input bytes under, and it outlives the `WshSession` that
 * created it -- each resume hands it to the new session. Positions are cumulative bytes this writer has sent, the
 * mirror image of the output `seq`.
 */

/** How much recent input a client keeps per writer, by default. */
export const DEFAULT_INPUT_LOG_BYTES = 256 * 1024;

const EMPTY = new Uint8Array(0);

function randomWriterId() {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export class InputLog {
  /** The newest input, contiguous: `#buf[0 .. #len]` ends at position `end`. Up to twice `max` is held between trims. */
  #buf = EMPTY;
  #len = 0;
  /** Writes whose promise has not settled: `{ from, to, taken }`. */
  #pending = new Set();
  #attempts = 0;
  #claimedBy = 0;

  /** Position one past the newest byte sent. */
  end = 0;
  /** The session this writer types through now; any other session of it was superseded. */
  owner = null;

  constructor(max = DEFAULT_INPUT_LOG_BYTES) {
    this.max = max;
    this.id = randomWriterId();
  }

  /** Position of the oldest byte that can still be sent again. */
  get start() {
    return this.end - Math.min(this.#len, this.max);
  }

  /**
   * Record a write that is about to be sent. `keep: false` counts the bytes without retaining them (end-to-end encrypted
   * input, which must not be sent again in the clear). Returns the entry to `settle()` or `fail()`.
   */
  add(bytes, keep = true) {
    const entry = { from: this.end, to: this.end + bytes.byteLength, taken: false };
    this.#pending.add(entry);
    if (keep) this.#append(bytes);
    else { this.end = entry.to; this.#buf = EMPTY; this.#len = 0; }
    return entry;
  }

  /** The write went out. */
  settle(entry) {
    this.#pending.delete(entry);
  }

  /**
   * The write was rejected. Returns true when a resume has taken its bytes over meanwhile (they were or will be delivered,
   * so it did not fail after all). Otherwise its bytes are forgotten: the caller is told it failed, and may write them again.
   */
  fail(entry) {
    if (entry.taken) return true;
    if (!this.#pending.delete(entry)) return false; // a resume reported it lost
    const size = entry.to - entry.from;
    // What is held is always the newest stretch, so if anything before the write is held, all of what follows it is.
    const held = this.end - this.#len;
    const head = this.#buf.slice(0, Math.max(0, entry.from - held));
    const tail = this.since(Math.max(entry.to, held));
    this.end -= size;
    this.#len = head.byteLength + tail.byteLength;
    this.#buf = new Uint8Array(this.#len);
    this.#buf.set(head);
    this.#buf.set(tail, head.byteLength);
    for (const p of this.#pending) if (p.from >= entry.to) { p.from -= size; p.to -= size; }
    return false;
  }

  /** A resume is about to be asked for: its number, to tell a late answer from the newest one. */
  nextAttempt() {
    return ++this.#attempts;
  }

  /**
   * `session` takes the writer over: the host answered attempt `attempt` and has passed `hostSeq` bytes of this writer to the
   * process (undefined: it does not know this writer). Returns `{ recovery, resend }`, or null if a newer attempt already
   * took it over. Nothing is ever sent again partially: after a gap the tail of a command could be a different command.
   */
  claim(session, attempt, hostSeq) {
    if (attempt <= this.#claimedBy) return null;
    this.#claimedBy = attempt;
    this.owner = session;
    const known = Number.isSafeInteger(hostSeq) && hostSeq >= 0;
    if (known && hostSeq >= this.start && hostSeq <= this.end) {
      const resend = this.since(hostSeq);
      this.#handOver(true);
      return { resend, recovery: { status: 'ok', resent: resend.byteLength, lost: 0, rejectedButReceived: 0 } };
    }
    const lost = known ? Math.max(0, this.end - hostSeq) : null;
    // Ahead of what was recorded: part of a write that rejected did reach the host.
    const extra = known ? Math.max(0, hostSeq - this.end) : 0;
    this.#handOver(extra > 0);
    this.#buf = EMPTY;
    this.#len = 0;
    this.end = known ? hostSeq : 0;
    return { resend: EMPTY, recovery: { status: !known ? 'unknown' : lost > 0 ? 'lost' : 'ok', resent: 0, lost, rejectedButReceived: extra } };
  }

  /** A copy of the bytes from position `from` (which must still be held) to the end. */
  since(from) {
    return this.#buf.slice(this.#len - (this.end - from), this.#len);
  }

  #handOver(delivered) {
    for (const p of this.#pending) p.taken = delivered;
    this.#pending.clear();
  }

  #append(bytes) {
    this.end += bytes.byteLength;
    if (bytes.byteLength >= this.max) {
      this.#buf = new Uint8Array(bytes.subarray(bytes.byteLength - this.max)); // a copy
      this.#len = this.#buf.byteLength;
      return;
    }
    if (this.#len + bytes.byteLength > this.#buf.byteLength) {
      const keep = Math.min(this.#len, this.max - bytes.byteLength);
      const next = new Uint8Array(Math.min(2 * this.max, Math.max(1024, 2 * (keep + bytes.byteLength))));
      next.set(this.#buf.subarray(this.#len - keep, this.#len));
      this.#buf = next;
      this.#len = keep;
    }
    this.#buf.set(bytes, this.#len);
    this.#len += bytes.byteLength;
  }
}
