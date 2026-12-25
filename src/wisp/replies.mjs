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
    return this.waitingAt(this.#sent, this.#sent - bufferedAmount);
  }

  /**
   * The same for a carrier that counts for itself: a reply ends at `end` of all it was given, and it has handed on `out` of that.
   * `end` may be too high while the carrier has yet to compress what it was given: an earlier reply never ends after a later one, so it
   * is corrected by the next.
   */
  waitingAt(end, out) {
    for (let i = this.#ends.length - 1; i >= this.#from && this.#ends[i] > end; i--) this.#ends[i] = end;
    this.#ends.push(end);
    while (this.#from < this.#ends.length && this.#ends[this.#from] <= out) this.#from++;
    if (this.#from > 1024 && this.#from * 2 > this.#ends.length) { this.#ends = this.#ends.slice(this.#from); this.#from = 0; }
    return this.#ends.length - this.#from;
  }
}

/**
 * The `ws` library answers every ping by itself. End a WebSocket whose client sends pings and reads no pong: `cut` is called once
 * more than `MAX_WAITING_REPLIES` pongs wait. A pong waits until the socket has handed on the bytes up to its end; that the socket
 * once has nothing to send is no measure (over TLS, and on a busy connection, that need never happen).
 * @param {import('ws').WebSocket} ws
 * @param {() => void} cut
 */
export function limitPongs(ws, cut) {
  const pongs = new WaitingReplies();
  let done = false;
  ws.on('ping', () => {
    const sock = ws._socket; // `ws` has written the pong; it has no public name for its socket
    if (done || typeof sock?.bytesWritten !== 'number') return;
    // What `ws` still holds itself (it compresses a message, and keeps what comes after it) follows what the socket has.
    if (pongs.waitingAt(sock.bytesWritten + ws.bufferedAmount - sock.writableLength, sock.bytesWritten - sock.writableLength) > MAX_WAITING_REPLIES) { done = true; cut(); }
  });
}
