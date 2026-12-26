/**
 * How many replies wait for a client that may not be reading them (wsh #363, spec/wisp-core.md section 7). A reply (a CLOSE for a
 * refused CONNECT, a CONTINUE, a pong) goes out whether or not the client reads, so nothing but a count of them bounds what a
 * client that sends requests and reads no answer makes a relay hold. Pure.
 */

/** Replies that may wait for one client. Each costs a few hundred bytes, so this is some MiB; a client that reads never has more than a few. */
export const MAX_WAITING_REPLIES = 16384;

/** Which of the replies sent over a carrier are still in its `bufferedAmount`, whatever else was sent between them. */
export class WaitingReplies {
  #sent = 0;
  /** Where each reply ends in all that was sent, oldest first, from `#from` on. */
  #ends = [];
  #from = 0;

  /** Call for every message of `n` bytes, a reply or not, before it is sent. */
  sent(n) { this.#sent += n; }

  /**
   * The last message was a reply: how many wait now, given the carrier's `bufferedAmount`? What the carrier adds of its own (headers) makes
   * this at most a little too high.
   */
  waiting(bufferedAmount) {
    const out = this.#sent - bufferedAmount;
    this.#ends.push(this.#sent);
    while (this.#from < this.#ends.length && this.#ends[this.#from] <= out) this.#from++;
    if (this.#from > 1024 && this.#from * 2 > this.#ends.length) { this.#ends = this.#ends.slice(this.#from); this.#from = 0; }
    return this.#ends.length - this.#from;
  }
}

/**
 * The `ws` library answers every ping by itself, through `ws.pong()`. End a WebSocket whose client sends pings and reads no pong: `cut`
 * is called once more than `MAX_WAITING_REPLIES` pongs wait. A pong waits until its callback, when the socket has handed it on. (The byte
 * counts of the socket are no measure: `bytesWritten` walks over all that waits in it, and messages that `ws` has yet to compress are not in them.)
 * @param {import('ws').WebSocket} ws
 * @param {() => void} cut
 */
export function limitPongs(ws, cut) {
  const pong = ws.pong;
  if (typeof pong !== 'function') return; // not of `ws`: nothing here answers a ping
  let waiting = 0;
  let done = false;
  ws.pong = (...args) => { // as `ws` takes them: (data, mask, cb), and the callback may come earlier
    const at = args.findIndex((a) => typeof a === 'function');
    const [cb] = at < 0 ? [] : args.splice(at);
    waiting++;
    pong.call(ws, args[0], args[1], (err) => { waiting--; cb?.(err); });
    if (waiting > MAX_WAITING_REPLIES && !done) { done = true; cut(); }
  };
}
