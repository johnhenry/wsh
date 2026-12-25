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
    this.#ends.push(this.#sent);
    const out = this.#sent - bufferedAmount;
    while (this.#from < this.#ends.length && this.#ends[this.#from] <= out) this.#from++;
    if (this.#from > 1024 && this.#from * 2 > this.#ends.length) { this.#ends = this.#ends.slice(this.#from); this.#from = 0; }
    return this.#ends.length - this.#from;
  }
}

/**
 * The `ws` library answers every ping by itself. End a WebSocket whose client sends pings and reads no pong: `cut` is called once
 * more than `MAX_WAITING_REPLIES` pings came since the socket had last sent everything.
 * @param {import('ws').WebSocket} ws
 * @param {() => void} cut
 */
export function limitPongs(ws, cut) {
  let pings = 0;
  ws.on('ping', () => {
    pings = (ws.bufferedAmount ?? 0) === 0 ? 0 : pings + 1;
    if (pings > MAX_WAITING_REPLIES) { pings = 0; cut(); }
  });
}
