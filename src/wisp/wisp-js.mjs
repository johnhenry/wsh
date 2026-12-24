// `loadWispCodec`, kept for code that calls it: nothing in this package does since the frames are its own (frames.mjs). A module
// of its own so that a bundler drops it, and the optional package with it, from a bundle that does not use it.

let codecPromise = null;

/**
 * wisp-js's packet codec and extension classes; a clear error when the optional package `@mercuryworkshop/wisp-js` is not installed.
 * @deprecated the core no longer uses it: `parseWispFrame` and the `encodeWisp*` functions read and write frames with no dependency.
 */
export function loadWispCodec() {
  codecPromise ??= import('@mercuryworkshop/wisp-js/client').then(
    (m) => ({ packet: m.packet, extensions: m.extensions }),
    (e) => {
      codecPromise = null;
      throw new Error('loadWispCodec needs the optional package @mercuryworkshop/wisp-js (npm install @mercuryworkshop/wisp-js)', { cause: e });
    },
  );
  return codecPromise;
}
