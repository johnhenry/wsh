/**
 * Server-side authentication for `@johnhenry/wsh/server`: an allowlist of
 * Ed25519 public keys (SSH `authorized_keys` style) and/or a custom callback.
 */

import { fingerprint } from '../auth.mjs';
import { parseAuthorizedKeyLine, grantPermissions } from '../key-options.mjs';

/**
 * Parse an `authorized_keys`-style blob (one `[options] ssh-ed25519 AAAA... [comment]` per line; blank lines and `#` comments
 * ignored) into entries `{ key, options, permissions, line }` (raw 32-byte key, the raw options token or `null`, what the
 * options allow -- see `src/key-options.mjs` -- and the 1-based line number).
 *
 * A line this host cannot make sense of never yields a usable key: one whose options it does not understand is listed in
 * `refused` (`{ line, code, reason, key }`), and a malformed one or another key type is skipped. The same rules and vectors as
 * the Rust server's (`spec/key-options.vectors.json`).
 *
 * @param {string} text
 * @returns {{ entries: Array<{ key: Uint8Array, options: string | null, permissions: object, line: number }>, refused: Array<{ line: number, code: string, reason: string, key: Uint8Array }> }}
 */
export function parseAuthorizedKeyEntries(text) {
  const entries = [];
  const refused = [];
  String(text ?? '').split('\n').forEach((raw, i) => {
    const r = parseAuthorizedKeyLine(raw);
    if (r.refused) refused.push({ line: i + 1, ...r.refused, key: r.key });
    else if (r.key) entries.push({ key: r.key, options: r.options, permissions: r.permissions, line: i + 1 });
  });
  return { entries, refused };
}

/**
 * The raw 32-byte keys of the lines of an `authorized_keys`-style blob that carry NO options. A line with options is not
 * returned (its restrictions would be lost): use `parseAuthorizedKeyEntries` for those. Malformed lines are skipped.
 *
 * @param {string} text
 * @returns {Uint8Array[]}
 */
export function parseAuthorizedKeys(text) {
  return parseAuthorizedKeyEntries(text).entries.filter((e) => e.options === null).map((e) => e.key);
}

/**
 * Normalize the `auth` option into one `authorize()` function.
 *
 * `auth` is an `authorize` function itself, or an object with
 * `authorizedKeys` (a string of `ssh-ed25519` lines, a raw 32-byte
 * `Uint8Array`, or an array of either) and/or `authorize`. A key must be on
 * the list AND pass `authorize` (when both are given). With no `auth` at all
 * every connection is refused -- a server never defaults to open.
 *
 * @param {undefined | Function | {
 *   authorizedKeys?: string | Uint8Array | Array<string | Uint8Array>,
 *   authorize?: (who: {username: string, fingerprint: string, publicKey: Uint8Array}) => boolean | Promise<boolean>,
 * }} auth
 * The function also carries `permissionsFor(fingerprint)`: what the key's `authorized_keys` options allow (`null` for a key
 * without options, a raw key, or a custom `authorize`: full access). A line whose options this host does not understand puts
 * no key on the list and is logged with its reason (`log`).
 *
 * @param {{ log?: (line: string) => void }} [opts]
 * @returns {Promise<((who: {username: string, fingerprint: string, publicKey: Uint8Array}) => Promise<boolean>) & { permissionsFor(fingerprint: string | null | undefined): object | null }>}
 */
export async function buildAuthorizer(auth, { log = () => {} } = {}) {
  /** @type {Map<string, object>} */
  const perms = new Map();
  const withPerms = (fn) => Object.assign(fn, { permissionsFor: (fp) => (fp ? perms.get(fp) ?? null : null) });
  /** `true` stays `true`; `{ capabilities, expires? }` is a grant (`{ permissions }`, #122); anything else is no. */
  const verdict = (r) => {
    if (r === true) return true;
    if (r && typeof r === 'object' && !Array.isArray(r) && (r.capabilities !== undefined || r.expires !== undefined)) {
      const g = grantPermissions(r);
      if (g.ok) return { permissions: g.permissions };
      log(`authorize returned a grant that is not understood (${g.code}): ${g.reason}`);
    }
    return false;
  };
  if (typeof auth === 'function') return withPerms(async (who) => verdict(await auth(who)));
  if (!auth) return withPerms(async () => false);

  /** @type {Set<string> | null} */
  let allowed = null;
  if (auth.authorizedKeys !== undefined) {
    allowed = new Set();
    const items = Array.isArray(auth.authorizedKeys) ? auth.authorizedKeys : [auth.authorizedKeys];
    for (const item of items) {
      let list;
      if (typeof item === 'string') {
        const { entries, refused } = parseAuthorizedKeyEntries(item);
        for (const r of refused) log(`authorized_keys line ${r.line}: key refused (${r.code}): ${r.reason}`);
        list = entries;
      } else {
        list = [{ key: item, permissions: null }];
      }
      for (const { key: raw, permissions } of list) {
        if (!(raw instanceof Uint8Array) || raw.byteLength !== 32) {
          throw new TypeError('createWshServer: auth.authorizedKeys entries must be ssh-ed25519 lines or raw 32-byte Ed25519 keys');
        }
        const fp = await fingerprint(raw);
        // The first entry for a key decides what it may do, as on the Rust server.
        if (!allowed.has(fp) && permissions) perms.set(fp, permissions);
        allowed.add(fp);
      }
    }
  }
  const custom = typeof auth.authorize === 'function' ? auth.authorize : null;
  if (!allowed && !custom) return withPerms(async () => false);

  return withPerms(async (who) => {
    if (allowed && !allowed.has(who.fingerprint)) return false;
    if (custom) return verdict(await custom(who));
    return true;
  });
}

/**
 * Whether `auth` allows public-key login at all (an allowlist and/or an
 * `authorize` callback, or the function shorthand) and/or password login.
 *
 * @param {any} auth
 * @returns {{ pubkey: boolean, password: ((user: string, pass: string) => boolean | Promise<boolean>) | null }}
 */
export function authMethods(auth) {
  if (typeof auth === 'function') return { pubkey: true, password: null };
  if (!auth) return { pubkey: false, password: null };
  if (auth.password !== undefined && typeof auth.password !== 'function') {
    throw new TypeError('createWshServer: auth.password must be a function (user, pass) => boolean | Promise<boolean>');
  }
  return {
    pubkey: auth.authorizedKeys !== undefined || typeof auth.authorize === 'function',
    password: auth.password ?? null,
  };
}

/**
 * Logins of one key that may wait for a place, and how long: less than the 10 s that a client gives the answer. There is no bound over
 * all keys: each that waits is an open connection, which takes far more memory than its place in the queue.
 */
const MAX_WAITING = 1000;
const WAIT_MS = 8_000;
/** A password check that has not answered after this long counts as a failure, until it does answer. */
const CHECK_MS = 60_000;
const MAX_KEYS = 10_000;

/**
 * Failure throttle for password logins, keyed (by default) on the peer's
 * address. After `maxFailures` failures inside `windowMs` the key is locked
 * for `lockoutMs`, during which the password callback is not even called.
 * A success clears the failures of that user name only: somebody with a login of their own cannot use it to go on guessing the
 * passwords of others. In-memory and per-process, by design.
 *
 * Each check holds a place from before it starts (`take`) until its result is known, and there are only as many places as failures
 * are left: guesses made at the same moment cannot all pass before the first has failed. A login that finds no place waits for one.
 */
export class FailureLimiter {
  /** @type {Map<string, { failures: Array<{ at: number, user: string | undefined }>, lockedUntil: number, checking: number, waiting: Set<(ok: boolean) => void> }>} */
  #entries = new Map();
  #now;
  constructor({ maxFailures = 5, windowMs = 60_000, lockoutMs = 60_000, now = Date.now } = {}) {
    this.maxFailures = maxFailures;
    this.windowMs = windowMs;
    this.lockoutMs = lockoutMs;
    this.#now = now;
  }

  /** @returns {number} ms the key is still locked out (0 = free to try) */
  lockedFor(key) {
    const e = this.#entries.get(key);
    return e ? Math.max(0, e.lockedUntil - this.#now()) : 0;
  }

  /**
   * A place to check one password in. `end(ok)` gives it back, with the result: null when nothing was checked.
   * @param {string} key
   * @param {AbortSignal} [signal] - the client has gone: stop waiting
   * @param {string} [user] - whose password is checked
   * @returns {Promise<{ end(ok: boolean | null): void } | null>} null: locked out, too many are waiting, or it took too long
   */
  async take(key, signal, user) {
    if (signal?.aborted || this.lockedFor(key) > 0) return null;
    const e = this.#entry(key);
    if (e.waiting.size === 0 && this.#hasPlace(e)) return this.#place(key, e, user);
    if (e.waiting.size >= MAX_WAITING) return null;
    return new Promise((resolve) => {
      const leave = () => done(false);
      const timer = setTimeout(leave, WAIT_MS);
      timer.unref?.();
      const done = (ok) => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', leave);
        e.waiting.delete(done);
        resolve(ok ? this.#place(key, e, user) : null);
      };
      signal?.addEventListener('abort', leave, { once: true });
      e.waiting.add(done);
    });
  }

  #entry(key) {
    let e = this.#entries.get(key);
    if (e) return e;
    e = { failures: [], lockedUntil: 0, checking: 0, waiting: new Set() };
    this.#entries.set(key, e);
    if (this.#entries.size > MAX_KEYS) {
      for (const [k, old] of this.#entries) if (old !== e && old.checking === 0) { this.#entries.delete(k); break; }
    }
    return e;
  }

  /** There is always one: after a lockout that is shorter than the window, one check at a time. */
  #hasPlace(e) {
    const t = this.#now();
    while (e.failures.length && t - e.failures[0].at >= this.windowMs) e.failures.shift();
    return !(e.checking >= Math.max(1, this.maxFailures - e.failures.length));
  }

  #place(key, e, user) {
    e.checking++;
    let held = true;
    let ended = false;
    const giveBack = (ok) => {
      if (held) {
        held = false;
        clearTimeout(timer);
        e.checking--;
        if (ok === false) this.#failed(e, user);
      }
      if (ok) this.#succeeded(e, user);
      this.#next(key, e);
    };
    const timer = setTimeout(() => giveBack(false), CHECK_MS);
    timer.unref?.();
    return { end: (ok) => { if (!ended) { ended = true; giveBack(ok); } } };
  }

  #succeeded(e, user) {
    const others = e.failures.filter((f) => f.user !== user);
    if (others.length === e.failures.length) return; // nothing of this user's: a lockout is not theirs to end
    e.failures = others;
    if (others.length < this.maxFailures) e.lockedUntil = 0;
  }

  #failed(e, user) {
    const t = this.#now();
    e.failures.push({ at: t, user });
    this.#hasPlace(e); // forgets the old ones
    if (e.failures.length >= this.maxFailures) e.lockedUntil = t + this.lockoutMs;
  }

  /** Let those in that now have a place; nobody waits for the end of a lockout. */
  #next(key, e) {
    const locked = e.lockedUntil > this.#now();
    for (const done of e.waiting) {
      if (locked) done(false);
      else if (this.#hasPlace(e)) done(true);
      else break;
    }
    if (!locked && e.checking === 0 && e.failures.length === 0 && this.#entries.get(key) === e) this.#entries.delete(key);
  }
}
