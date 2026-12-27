/** How often a key is tried in all. */
const TRIES = 5;

/**
 * WebKit on Linux refuses about 1 in 100 Ed25519 and X25519 keys, and makes the next one
 * (https://bugs.webkit.org/show_bug.cgi?id=307095). A runtime that lacks the algorithm says `NotSupportedError`.
 * @param {unknown} err
 * @returns {boolean} Whether the error is about this one key.
 */
export const isRefusedKey = (err) => err?.name === 'OperationError';

/**
 * `crypto.subtle.generateKey()` for Ed25519 and X25519, tried again when one key is refused.
 * @param {AlgorithmIdentifier} algorithm
 * @param {boolean} extractable
 * @param {KeyUsage[]} usages
 * @returns {Promise<CryptoKeyPair>}
 */
export async function generateCurveKey(algorithm, extractable, usages) {
  for (let tries = 1; ; tries += 1) {
    try {
      return await crypto.subtle.generateKey(algorithm, extractable, usages);
    } catch (err) {
      if (tries === TRIES || !isRefusedKey(err)) throw err;
    }
  }
}
