// test/helpers/wisp-fakes.mjs -- carriers for the Wisp core's tests (wsh #363) that need no browser: an RTCDataChannel pair
// with the parts of the API the data channel transport uses (readyState, binaryType, bufferedAmount,
// bufferedAmountLowThreshold, the open, message, bufferedamountlow and close events), and web stream pairs.

/**
 * Two connected fake data channels. Each `send` adds to the sender's `bufferedAmount`; a message is delivered on a later
 * turn, and `bufferedAmount` drops (firing `bufferedamountlow` when it crosses the threshold). `hold()` stops delivery, so a
 * test can fill the buffer as a slow peer would; `release()` lets it go.
 */
export function fakeDataChannelPair({ openAfterMs = 0 } = {}) {
  const make = () => {
    const listeners = new Map();
    const dc = {
      readyState: 'connecting',
      binaryType: 'blob',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      peer: null,
      held: false,
      queue: [],
      addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
      dispatch(type, ev = {}) { for (const fn of [...(listeners.get(type) ?? [])]) fn({ type, ...ev }); },
      send(data) {
        if (dc.readyState !== 'open') throw new Error('InvalidStateError');
        const copy = typeof data === 'string' ? data : new Uint8Array(data).slice().buffer;
        dc.bufferedAmount += typeof copy === 'string' ? copy.length : copy.byteLength;
        dc.queue.push(copy);
        if (!dc.held) dc.pump();
      },
      pump() {
        setTimeout(() => {
          while (!dc.held && dc.queue.length) {
            const m = dc.queue.shift();
            const before = dc.bufferedAmount;
            dc.bufferedAmount -= typeof m === 'string' ? m.length : m.byteLength;
            if (dc.peer.readyState === 'open') dc.peer.dispatch('message', { data: m });
            if (before > dc.bufferedAmountLowThreshold && dc.bufferedAmount <= dc.bufferedAmountLowThreshold) dc.dispatch('bufferedamountlow');
          }
        }, 0);
      },
      hold() { dc.held = true; },
      release() { dc.held = false; dc.pump(); },
      close() {
        if (dc.readyState === 'closed') return;
        dc.readyState = 'closed';
        dc.dispatch('close');
        if (dc.peer.readyState !== 'closed') setTimeout(() => dc.peer.close(), 0);
      },
    };
    return dc;
  };
  const a = make();
  const b = make();
  a.peer = b;
  b.peer = a;
  setTimeout(() => { for (const dc of [a, b]) { dc.readyState = 'open'; dc.dispatch('open'); } }, openAfterMs);
  return [a, b];
}

/** Two `{ readable, writable }` pairs joined end to end, as a channel or a stream pair would give each side. */
export function webStreamPair() {
  const ab = new TransformStream();
  const ba = new TransformStream();
  return [{ readable: ba.readable, writable: ab.writable }, { readable: ab.readable, writable: ba.writable }];
}
