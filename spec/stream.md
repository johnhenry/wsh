# The byte-stream contract: one gateway connection as an application holds it

Version 1. What a duplex of bytes promises to the code at each end, when it is a wsh gateway connection (`openTcp`, `openUnix`,
`openEndpoint`, a listener's connection) or something that stands in for one: another library's carrier, an embedding
application's adapter. The shape is `WshGatewayDuplex` (`src/index.d.ts`): `readable`, `writable`, `close()`, `destroy()`, `closed`,
and where stated `lossless` and `release()`. A UDP flow has the same shape and is **not** a byte stream: this contract is not its.

This is the layer above [`duplex-binding.md`](duplex-binding.md), which is about the carrier **under** a whole session (messages, a
maximum size, one session per duplex). The two share no rule. How each kind of gateway connection keeps these rules, with its options and
limits, is in [`docs/reference/gateway.md`](../docs/reference/gateway.md).

Each rule is **required**, or holds **only when stated**: a carrier that does not have the property says so and is still checked against the
rest. `runStreamConformance` of `@johnhenry/wsh/testing` has at least one case for every rule here, named by its number.

"An end" is one side of the connection. "Over" means nothing more can move in either direction and `closed` has settled.

## S1. Order (required)

- **S1.1** Bytes arrive in the order they were written, none lost, none twice, in both directions at once.
- **S1.2** Chunk boundaries are not kept: a reader takes whatever cut it is given, and never relies on one `write()` being one read.

## S2. Half-close (required)

- **S2.1** Closing the write side (`writable.close()`, or `close()`) means "I will send no more". Everything written before it arrives, and
  then the peer's `readable` ends. The promise of `writable.close()` does not wait for the peer to finish.
- **S2.2** The end that closed goes on receiving: what the peer writes afterwards still arrives, however late (S6 is the only limit).
- **S2.3** The connection is not over while one end has not finished: `closed` does not settle on the first close.

## S3. What a finished connection delivers (required)

- **S3.1** When both ends have closed by themselves, everything written before the closes is delivered, also to an end that starts reading only
  after both have closed.
- **S3.2** `closed` then settles at both ends, once what was received has been read.

## S4. Discard (required)

- **S4.1** `destroy()`, a cancelled `readable` and an aborted `writable` say "I read nothing more and send nothing more". The connection is over
  at that end at once.
- **S4.2** The peer learns it: its writes fail, a write that was waiting for its turn included, and its `closed` settles. Nothing it does makes
  the discarding end hold anything again. A carrier may learn it only from the next write (a TCP peer does).
- **S4.3** That holds also for an end that had already half-closed.
- **S4.4** What was sent and not yet read may be dropped, at either end, as after a TCP reset. No end may read bytes that were not sent.

## S5. Release (only when stated: `lossless`)

A release is "I read nothing more and send nothing more; deliver what I already sent, in order, then finish". It is how an end whose own
source has gone away ends without cutting its answer short.

- **S5.1** Everything the releasing end wrote before `release()` is delivered in order, and then `readable` ends.
- **S5.2** The receiving end's writes fail from then on.
- **S5.3** The receiving end's `closed` resolves with `'released'`.
- **S5.4** `lossless` is `true` only where this is a guarantee: both ends stated it, and nothing between them can forge or strip it. Where it
  is best effort `lossless` is `false`, and a release may act as a discard. An end that is a plain socket has no word for a release: the
  program behind it sees an end of file, or a reset.

## S6. The idle bound (only when stated: `halfCloseIdleMs`)

- **S6.1** A half-closed connection on which nothing has moved for the bound is ended, and `closed` settles at both ends (at the
  end that had not closed, a carrier may show it only at its next write, as in S4.2).
- **S6.2** Anything that moves, in either direction, starts the bound again: a slow answer is not cut.
- **S6.3** A connection that nobody has half-closed has no bound of this kind, however quiet.
- **S6.4** `0` is never.

## S7. Credit (only when stated: `window`, in bytes)

Judged by behaviour, not by messages, so a carrier with its own flow control can state it too.

- **S7.1** An end that has stopped reading stops its peer: what the peer's `write()` calls have been let through, and the reader has not taken, is
  at most the window. (A `write()` larger than what is left of the window stays pending.)
- **S7.2** Reading lets the writer go on, and nothing is lost for having waited.
- **S7.3** A stalled direction does not stall the other one.

A carrier that states no window must still not hold without bound for a reader that has stopped; how much it holds is its own to say.
For a gateway connection the window is 256 KiB per direction when both ends offer `gateway-credit`. On a connection to a socket, the kernel's
buffers at the far side come on top, which is why a TCP connection measured end to end states none.

## Running the cases

```js
import { describe, it } from 'node:test';
import { runStreamConformance } from '@johnhenry/wsh/testing';

runStreamConformance(async ({ halfCloseIdleMs }) => {
  const { near, far, stop } = await myCarrier({ halfCloseIdleMs });   // undefined: your default
  return { a: near, b: far, close: stop };
}, { describe, it, name: 'my carrier', window: 262144, lossless: true, halfCloseIdleMs: 400 });
```

Leave out `window`, `lossless` or `halfCloseIdleMs` and the rules that need them are not run: say in your own documentation which ones you left
out.
