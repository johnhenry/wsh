/**
 * The Wisp core's guard (wsh #363, spec/wisp-core.md section 6): every check a relay makes, in one place, for every
 * transport. The session (session.mjs) never decides policy; this module never parses a frame.
 *
 *   const guard = createRelayGuard(policy, { lookup, dial, dialUdp, authorizeDestination, reserve, connectTimeoutMs, clock, onEvent });
 *   const r = guard.connect(transport.client);         // { ok: true, connection } | { ok: false, reason }
 *   const lease = await r.connection.openStream({ type: 'tcp', host, port });   // or throws RelayRefusal { reason, closeCode }
 *   lease.account('up', n); lease.release('closed');
 *   guard.kill(); guard.replacePolicy(p); guard.counters();
 *
 * The order of the checks for one stream is the design's (section 6.1); each refuses before the next runs, so a refused
 * request costs no lookup and no dial. A name is resolved once and the address that was checked is dialled, never the name.
 * A guard has one policy. An embedder whose clients each have their own rules makes one guard per client, and counts what they
 * share (a cap over all of them, its own budgets) in `reserve`, which every guard of its can be given.
 *
 * An embedder whose own dialler takes a name (it resolves, checks and connects in one step, as address-guard's `dialChecked`
 * does) gives it as `dialHost` / `dialHostUdp` instead of `lookup` / `dial` / `dialUdp`. The guard then judges the address that
 * dialler says it connected to: not public, and the socket is closed and the stream refused.
 *
 * Pure apart from the default resolver and dialler, which are address-guard's (Node, loaded when first used); a browser
 * embedder passes its own `lookup` and `dial`.
 */

import { parseIp, classifyAddress, canonicalAddress, destinationKey, peerAddressKey } from '../address-class.mjs';
import { resolveChecked, dialChecked, AddressGuardError } from '../address-guard.mjs';
import {
  parseRelayPolicy, refuseAllPolicy, isCompiledRelayPolicy, portAllowed, originAllowed, keyAllowed, keyFingerprint,
  destinationAllowed, MAIL_PORTS,
} from '../relay-policy.mjs';

/** Wisp CLOSE reasons, as the protocol numbers them (wisp-protocol, "Close reasons"). */
export const WISP_CLOSE = Object.freeze({
  unknown: 0x01,
  voluntary: 0x02,
  networkError: 0x03,
  invalidInfo: 0x41,
  unreachable: 0x42,
  noResponse: 0x43,
  connRefused: 0x44,
  transferTimeout: 0x47,
  hostBlocked: 0x48,
  throttled: 0x49,
});

/** Why `admit` / `connect` refuse a client. */
export const ADMIT_REFUSALS = Object.freeze(['killed', 'no-policy', 'origin-refused', 'key-refused', 'unknown-client']);

/** Why `openStream` refuses, in the order the checks run, with the Wisp CLOSE reason each one sends. */
export const STREAM_REFUSALS = Object.freeze({
  killed: WISP_CLOSE.hostBlocked,
  'no-policy': WISP_CLOSE.hostBlocked,
  'udp-off': WISP_CLOSE.hostBlocked,
  'mail-port': WISP_CLOSE.hostBlocked,
  'port-refused': WISP_CLOSE.hostBlocked,
  'invalid-host': WISP_CLOSE.invalidInfo,
  'destination-refused': WISP_CLOSE.hostBlocked,
  'not-authorized': WISP_CLOSE.hostBlocked, // the embedder's authorizeDestination said no without a reason of its own
  'cap-per-connection': WISP_CLOSE.throttled,
  'cap-per-client': WISP_CLOSE.throttled,
  'cap-total': WISP_CLOSE.throttled,
  'not-reserved': WISP_CLOSE.throttled, // the embedder's reserve said no without a reason of its own
  'address-refused': WISP_CLOSE.hostBlocked,
  'name-not-found': WISP_CLOSE.unreachable,
  'lookup-failed': WISP_CLOSE.unreachable,
  'cap-per-host': WISP_CLOSE.throttled,
  'connect-refused': WISP_CLOSE.connRefused,
  timeout: WISP_CLOSE.noResponse,
  unreachable: WISP_CLOSE.unreachable,
  aborted: WISP_CLOSE.unknown,
});

/** Why the guard ends a stream or a connection that is open (an embedder that ends one gives its own reason). */
export const END_REASONS = Object.freeze(['idle', 'cap-bytes-per-connection', 'killed', 'policy-invalid']);

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
const PER_CLIENT_TRACKED = 10_000;

/**
 * A stream the guard refused: `reason` (a STREAM_REFUSALS key, or the embedder's), `closeCode` (the Wisp CLOSE reason).
 * A `closeCode` that is missing or is not a byte becomes the reason's own, or 0x48, so that the client is always told.
 */
export class RelayRefusal extends Error {
  constructor(reason, closeCode, detail) {
    super(detail ? `${reason}: ${detail}` : reason);
    this.name = 'RelayRefusal';
    this.reason = reason;
    this.closeCode = closeCodeOr(closeCode, STREAM_REFUSALS[reason] ?? WISP_CLOSE.hostBlocked);
    if (detail) this.detail = detail;
  }
}

/** An embedder's no (`{ reason, closeCode, why }`, anything else is a no without a reason) as a refusal. */
function embedderRefusal(verdict, fallback) {
  const reason = typeof verdict?.reason === 'string' && verdict.reason ? verdict.reason : fallback;
  return new RelayRefusal(reason, closeCodeOr(verdict?.closeCode, STREAM_REFUSALS[fallback]), verdict?.why);
}

const closeCodeOr = (code, fallback) => (Number.isInteger(code) && code >= 0 && code <= 0xff ? code : fallback);

const refusal = (reason, detail) => new RelayRefusal(reason, STREAM_REFUSALS[reason] ?? WISP_CLOSE.hostBlocked, detail);

/**
 * A host as a CONNECT names it, normalized: an IPv4 address in canonical dotted decimal, an IPv6 address (brackets allowed) in its
 * one RFC 5952 text, whichever way it was written, and an IPv4-mapped one as the IPv4 address it wraps; or a DNS name (RFC 1123
 * labels, lower-cased, one trailing dot dropped). Anything else is null: a legacy IPv4 spelling (`127.1`, `0x7f.1`, `017.0.0.1`,
 * `2130706433`), which a resolver might still turn into an address, is refused rather than resolved (#360).
 */
export function normalizeHost(raw) {
  if (typeof raw !== 'string') return null;
  let h = raw.trim();
  if (h.startsWith('[') && h.endsWith(']')) {
    const inner = h.slice(1, -1);
    return parseIp(inner)?.v === 6 ? canonicalAddress(inner) : null;
  }
  if (parseIp(h)) return canonicalAddress(h);
  h = h.toLowerCase();
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h.length === 0 || h.length > 253) return null;
  const labels = h.split('.');
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(l))) return null;
  // A name whose last label is numeric (or hex) is how the legacy IPv4 forms look; no real top-level domain is.
  if (/^(0x[0-9a-f]*|[0-9]+)$/.test(labels.at(-1))) return null;
  return h;
}

/** A caller's reason as text: `fallback` when it is empty or cannot be read, so that a reason never stops what it explains. */
function reasonText(reason, fallback) {
  try { return String(reason) || fallback; } catch { return fallback; }
}

/** The identity a transport verified, as the key caps are counted by. Null when it is not one. */
function clientKey(client) {
  if (!client || typeof client !== 'object') return null;
  if (client.kind === 'origin') return `origin ${client.origin} ${peerAddressKey(client.remoteAddress)}`.trimEnd();
  if (client.kind === 'key') {
    const fp = keyFingerprint(client.fingerprint);
    return fp ? `key ${fp}` : null;
  }
  return null;
}

function compile(policy, who) {
  if (policy === undefined || policy === null) throw new TypeError(`${who}: a policy is required (a missing policy file is refuseAllPolicy(reason), not nothing)`);
  if (isCompiledRelayPolicy(policy)) {
    if (!('allowedOrigins' in policy)) throw new TypeError(`${who}: give a whole relay policy, not a stream-rules block (combine a block into a policy first)`);
    return policy;
  }
  const r = parseRelayPolicy(policy);
  if (!r.ok) throw new TypeError(`${who}: invalid relay policy: ${r.error}`);
  return r.policy;
}

/** The deadline for one stream's lookup and connects together. */
function withDeadline(work, ms, onLate) {
  let timer;
  return Promise.race([
    Promise.resolve(work).then((v) => { clearTimeout(timer); return v; }, (e) => { clearTimeout(timer); throw e; }),
    new Promise((_, reject) => {
      timer = setTimeout(() => {
        // A socket that still arrives after the deadline is not wanted: hand it to onLate to close.
        Promise.resolve(work).then(onLate, () => {});
        reject(new AddressGuardError('TIMEOUT', 'connect timed out'));
      }, Math.max(ms, 1));
      timer.unref?.();
    }),
  ]);
}

function destroySocket(sock) {
  try { if (typeof sock?.destroy === 'function') sock.destroy(); else sock?.close?.(); } catch { /* gone */ }
}

/** `resolveChecked`'s answer for an address that may not be reached, with the addresses and their classes. */
function addressRefusal(e) {
  const r = refusal('address-refused', e.refused?.map((a) => `${a.address} (${a.class})`).join(', '));
  if (e.refused) r.refused = e.refused;
  return r;
}

/** A dial error as the guard's refusal. A dialler that judges too may throw a RelayRefusal or address-guard's ADDRESS_REFUSED. */
function dialRefusal(e) {
  if (e instanceof RelayRefusal) return e;
  const code = e?.code;
  if (code === 'ADDRESS_REFUSED') return addressRefusal(e);
  if (code === 'ECONNREFUSED' || code === 'CONNECTION_REFUSED') return refusal('connect-refused', code);
  if (code === 'TIMEOUT' || code === 'ETIMEDOUT') return refusal('timeout', code);
  if (code === 'ABORTED') return refusal('aborted');
  if (code === 'NAME_NOT_FOUND' || code === 'ENOTFOUND') return refusal('name-not-found', code);
  if (code === 'LOOKUP_FAILED' || code === 'EAI_AGAIN') return refusal('lookup-failed', code);
  return refusal('unreachable', String(code ?? e?.message ?? e));
}

/** Run an embedder's own dialler (`dialHost`): its answer, or a RelayRefusal. A socket that comes after the deadline or an abort is closed. */
function dialByHost(own, { host, port, signal, context }, ms) {
  return new Promise((resolve, reject) => {
    const ac = new AbortController();
    let done = false;
    const finish = (settle, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      settle(value);
    };
    const giveUp = (reason) => { finish(reject, refusal(reason)); ac.abort(); };
    const onAbort = () => giveUp('aborted');
    const timer = setTimeout(() => giveUp('timeout'), ms);
    timer.unref?.();
    if (signal?.aborted) { onAbort(); return; }
    signal?.addEventListener('abort', onAbort, { once: true });
    Promise.resolve().then(() => own({ host, port, signal: ac.signal, timeoutMs: ms, context })).then((d) => {
      if (!done && d?.socket && typeof d.address === 'string') { finish(resolve, d); return; }
      destroySocket(d?.socket);
      finish(reject, refusal('unreachable', 'the dialler gave no socket or no address'));
    }).catch((e) => finish(reject, dialRefusal(e))).catch(() => finish(reject, refusal('unreachable'))); // the last: an error that cannot be read
  });
}

/**
 * @param {object | string} policy a compiled policy (`parseRelayPolicy(...).policy`, `refuseAllPolicy(reason)`) or a document;
 *   undefined, null or an invalid document is a TypeError (the guard never guesses a policy)
 * @param {object} [options]
 * @param {(name: string, o: { family: 0 | 4 | 6 }) => Promise<Array<string | { address: string }>>} [options.lookup] every answer for a name; default: the system resolver (Node)
 * @param {(t: { address: string, port: number, family: 4 | 6, signal?: AbortSignal }) => Promise<object>} [options.dial] connect a TCP socket to THIS address; default: Node's net, through address-guard
 * @param {(t: { address: string, port: number, family: 4 | 6, signal?: AbortSignal }) => Promise<object>} [options.dialUdp] the same for a datagram socket; absent: UDP is refused whatever the policy says
 * @param {(t: { host: string, port: number, signal: AbortSignal, timeoutMs: number, context?: unknown }) => Promise<{ socket: object, address: string, class?: string }>} [options.dialHost]
 *   instead of `lookup` and `dial`: resolve `host` once, check, connect over TCP to an address that was checked, and say which. The guard judges that address again
 * @param {(t: { host: string, port: number, signal: AbortSignal, timeoutMs: number, context?: unknown }) => Promise<{ socket: object, address: string, class?: string }>} [options.dialHostUdp] the same for a datagram socket, instead of `dialUdp`
 * @param {(d: { client: object, type: 'tcp' | 'udp', host: string, port: number, context?: unknown }) => boolean | { reason: string, closeCode?: number } | Promise<boolean | { reason: string, closeCode?: number }>} [options.authorizeDestination] an embedder's own rule; it can only narrow. `context` is what `openStream` was given
 * @param {(d: { client: object, type: 'tcp' | 'udp', host: string, port: number, context?: unknown }) => { release(reason?: string): void, account?(direction: 'up' | 'down', bytes: number): boolean | string, opened?(lease: object): void } | { reason: string, closeCode?: number }} [options.reserve]
 *   an embedder's own count of one more stream, asked after the guard's caps and before the lookup; it can only narrow. It answers at
 *   once (never a promise), with what it holds: `release` is called exactly once, when the stream ends or fails to open; `account`
 *   may end the stream by not returning true (a string is the reason); `opened` gets the lease, whose `end(reason, closeCode)` ends it
 * @param {number} [options.connectTimeoutMs=15000] the lookup and the connects of one stream, together
 * @param {{ now(): number }} [options.clock] for the idle cut; tests pass one they move by hand and call `sweep()`
 * @param {(event: object) => void} [options.onEvent] one record per admit, refusal, open, end; never contents
 */
export function createRelayGuard(policy, options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('createRelayGuard: options must be an object');
  const { lookup, dial, dialUdp, dialHost, dialHostUdp, authorizeDestination, reserve, onEvent, connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS } = options;
  for (const [name, fn] of [['lookup', lookup], ['dial', dial], ['dialUdp', dialUdp], ['dialHost', dialHost], ['dialHostUdp', dialHostUdp], ['authorizeDestination', authorizeDestination], ['reserve', reserve], ['onEvent', onEvent]]) {
    if (fn !== undefined && typeof fn !== 'function') throw new TypeError(`createRelayGuard: ${name} must be a function`);
  }
  if (dialHost && (lookup || dial)) throw new TypeError('createRelayGuard: give dialHost, or lookup and dial, not both');
  if (dialHostUdp && dialUdp) throw new TypeError('createRelayGuard: give dialHostUdp or dialUdp, not both');
  const hasUdp = Boolean(dialUdp ?? dialHostUdp);
  if (!Number.isFinite(connectTimeoutMs) || connectTimeoutMs <= 0) throw new TypeError('createRelayGuard: connectTimeoutMs must be a positive number');
  const clock = options.clock ?? { now: () => Date.now() };
  if (typeof clock.now !== 'function') throw new TypeError('createRelayGuard: clock must have a now() method');

  let current = compile(policy, 'createRelayGuard');
  let killed = false; // a flag of its own: the reason is the caller's text, and may be empty
  let sweepTimer = null;

  const connections = new Set();
  const leases = new Set();
  const streamsOf = new Map(); // client key -> open streams (perClient)
  const hostsOf = new Map(); // client key -> Map(address -> open streams) (perHost)
  const perClient = new Map(); // client key -> counters (bounded)
  const totals = { opened: 0, tcp: 0, udp: 0, up: 0, down: 0, connectionsOpened: 0 };
  const refused = {};
  const ended = { streams: {}, connections: {} };
  let reserved = 0; // streams counted against `total` (opening and open)

  const emit = (event) => {
    if (!onEvent) return;
    try { onEvent(Object.freeze(event)); } catch { /* an observer's error is not the guard's */ }
  };
  // Sockets of streams that the client closed, which still send what came before: { key, keep(), cut() }, the oldest first. They do not count
  // as streams, so nobody is refused for them; there are at most `perClient` of one client, and `total`, of those that
  // have sent everything and whose destination is silent. No other is cut for another one.
  const lingering = new Set();
  const trimTo = (most, of) => {
    const those = [...lingering].filter((l) => of(l) && !l.keep());
    if (those.length <= most) return;
    const [oldest] = those;
    lingering.delete(oldest);
    oldest.cut();
  };
  /** Too many of those? The oldest is cut, once what has already arrived from the destinations is read: a whole turn of the event loop. */
  const trim = (key) => setImmediate(() => setImmediate(() => { trimTo(current.caps.perClient, (l) => l.key === key); trimTo(current.caps.total, () => true); }));
  const cutLingering = () => { for (const l of [...lingering]) { lingering.delete(l); l.cut(); } };
  const statsOf = (key) => {
    let s = perClient.get(key);
    if (!s) {
      if (perClient.size >= PER_CLIENT_TRACKED) {
        for (const [k, v] of perClient) if (v.connections === 0) { perClient.delete(k); break; } // oldest idle first
      }
      s = { connections: 0, streams: 0, bytesUp: 0, bytesDown: 0, refused: 0 };
      perClient.set(key, s);
    }
    return s;
  };
  const countRefusal = (reason, key, detail) => {
    refused[reason] = (refused[reason] ?? 0) + 1;
    if (key) statsOf(key).refused++;
    emit({ type: 'refused', reason, ...detail });
  };
  const countEnd = (scope, reason) => { ended[scope][reason] = (ended[scope][reason] ?? 0) + 1; };

  function ensureSweep() {
    if (sweepTimer || killed) return;
    const idleMs = current.caps.idleTimeout * 1000;
    sweepTimer = setInterval(sweep, Math.max(10, Math.min(1000, Math.floor(idleMs / 4))));
    sweepTimer.unref?.();
  }
  function stopSweepIfIdle() {
    if (sweepTimer && connections.size === 0) { clearInterval(sweepTimer); sweepTimer = null; }
  }

  /** End idle streams and idle connections. Runs on a timer; a test with its own clock calls it after moving the clock. */
  function sweep() {
    const now = clock.now();
    const idleMs = current.caps.idleTimeout * 1000;
    for (const lease of [...leases]) {
      if (now - lease.lastActivity >= idleMs) {
        lease.connection.lastFrame = now; // the connection's own idle clock starts when its last stream is cut
        lease.end('idle', WISP_CLOSE.transferTimeout);
      }
    }
    for (const c of [...connections]) {
      if (c.streams.size === 0 && c.opening === 0 && now - c.lastFrame >= idleMs) c.end('idle', 1000);
    }
  }

  /** Who: the transport's verified identity against the policy. Nothing else admits. */
  function admit(client) {
    if (killed) return { ok: false, reason: 'killed' };
    if (current.refuseAll) return { ok: false, reason: 'no-policy', detail: current.reason };
    const key = clientKey(client);
    if (!key) return { ok: false, reason: 'unknown-client' };
    if (client.kind === 'origin') return originAllowed(current, client.origin) ? { ok: true, key } : { ok: false, reason: 'origin-refused' };
    return keyAllowed(current, client.fingerprint) ? { ok: true, key } : { ok: false, reason: 'key-refused' };
  }

  function check(client) {
    const r = admit(client);
    if (!r.ok) countRefusal(r.reason, null, { client: eventClient(client), ...(r.detail ? { why: r.detail } : {}) });
    return r;
  }

  function connect(client) {
    const r = check(client);
    if (!r.ok) return r;
    const key = r.key;
    const stats = statsOf(key);
    stats.connections++;
    totals.connectionsOpened++;
    const endHandlers = [];
    const c = {
      key,
      client: Object.freeze({ ...client }),
      streams: new Set(),
      opening: 0,
      asking: 0, // authorizeDestination calls without an answer yet
      bytes: 0,
      lastFrame: clock.now(),
      ended: null,
      end(reason, code) {
        if (c.ended) return;
        c.ended = reason;
        countEnd('connections', reason);
        emit({ type: 'ended', scope: 'connection', reason, client: c.client });
        for (const lease of [...c.streams]) lease.end(reason, reason === 'cap-bytes-per-connection' ? WISP_CLOSE.throttled : reason === 'killed' ? WISP_CLOSE.unknown : WISP_CLOSE.hostBlocked);
        for (const h of endHandlers) { try { h({ reason, code }); } catch { /* the session's */ } }
        finish();
      },
    };
    const finish = () => {
      if (!connections.has(c)) return;
      connections.delete(c);
      stats.connections--;
      stopSweepIfIdle();
    };
    connections.add(c);
    ensureSweep();
    emit({ type: 'admitted', client: c.client });

    const connection = {
      get client() { return c.client; },
      get clientKey() { return key; },
      get ended() { return c.ended; },
      get streams() { return c.streams.size; },
      get bytes() { return c.bytes; },
      /** The session read a frame: the connection is not idle. */
      frame() { c.lastFrame = clock.now(); },
      /** The guard ends this connection (kill, the byte cap, the idle cut, a broken reload): `cb({ reason, code })`. */
      onEnd(cb) { endHandlers.push(cb); },
      /**
       * An embedder ends this connection for its own reason (a revoked grant): every stream is told (CLOSE 0x48), then the
       * session closes the carrier with `code`.
       */
      end(reason = 'ended', code = 1008) { c.end(reasonText(reason, 'ended'), code); }, // never '': `ended` is also the flag
      openStream: (req) => openStream(c, req),
      /** The transport is gone: release everything it held. */
      close(reason = 'closed') {
        if (c.ended) { finish(); return; }
        c.ended = reasonText(reason, 'closed'); // never '': `ended` is also the flag
        for (const lease of [...c.streams]) lease.release(reason);
        finish();
      },
    };
    return { ok: true, connection };
  }

  async function openStream(c, req) {
    const { type, port, signal, context } = req ?? {};
    const detail = { client: c.client, stream: type, host: req?.host, port };
    const refuse = (reason, why) => {
      const e = reason instanceof RelayRefusal ? reason : refusal(reason, why);
      countRefusal(e.reason, c.key, { ...detail, ...(e.detail ? { why: e.detail } : {}) });
      throw e;
    };
    // 0. killed, or no policy
    if (killed || c.ended) refuse('killed');
    const p = current;
    if (p.refuseAll) refuse('no-policy', p.reason);
    if (type !== 'tcp' && type !== 'udp') refuse('invalid-host', `stream type ${JSON.stringify(type)}`);
    // 1. UDP off
    if (type === 'udp' && (!p.udp || !hasUdp)) refuse('udp-off');
    // 2. mail ports, whatever the policy lists
    if (!Number.isInteger(port) || port < 1 || port > 65535) refuse('port-refused', String(port));
    if (MAIL_PORTS.includes(port)) refuse('mail-port');
    // 3. the port list
    if (!portAllowed(p, port)) refuse('port-refused');
    // 4. the host
    const host = normalizeHost(req?.host);
    if (!host) refuse('invalid-host');
    detail.host = host;
    // 5. destinations
    if (!destinationAllowed(p, host, port)) refuse('destination-refused');
    // 6. the embedder's own rule
    if (authorizeDestination) {
      // Questions that wait for an answer hold memory like streams: no more of them at once than this connection may have streams.
      if (c.asking >= p.caps.streamsPerConnection) refuse('cap-per-connection');
      c.asking++;
      let verdict;
      try { verdict = await authorizeDestination({ client: c.client, type, host, port, context }); } catch (e) { verdict = { reason: 'not-authorized', why: String(e?.message ?? e) }; } finally { c.asking--; }
      if (killed || c.ended) refuse('killed');
      if (verdict !== true) refuse(embedderRefusal(verdict, 'not-authorized'));
    }
    // 7. stream caps, reserved now so that streams opening at once cannot pass them together
    const caps = p.caps;
    if (c.streams.size + c.opening >= caps.streamsPerConnection) refuse('cap-per-connection');
    if ((streamsOf.get(c.key) ?? 0) >= caps.perClient) refuse('cap-per-client');
    if (reserved >= caps.total) refuse('cap-total');
    let reservation = null;
    if (reserve) {
      let r;
      try { r = reserve({ client: c.client, type, host, port, context }); } catch (e) { r = { reason: 'not-reserved', why: String(e?.message ?? e) }; }
      quiet(r);
      if (typeof r?.release !== 'function') refuse(embedderRefusal(r, 'not-reserved'));
      reservation = r;
      // The embedder may have killed the guard or ended the connection from inside reserve: what it holds goes back.
      if (killed || c.ended) { releaseReservation(reservation, 'killed'); refuse('killed'); }
    }
    c.opening++;
    reserved++;
    streamsOf.set(c.key, (streamsOf.get(c.key) ?? 0) + 1);
    let held = true;
    const unreserve = (reason) => {
      if (!held) return;
      held = false;
      if (reservation) releaseReservation(reservation, reason);
      c.opening--;
      reserved--;
      const n = (streamsOf.get(c.key) ?? 1) - 1;
      if (n <= 0) streamsOf.delete(c.key); else streamsOf.set(c.key, n);
    };
    let claimed = null;
    const unclaim = () => {
      if (!claimed) return;
      const hosts = hostsOf.get(c.key);
      const n = (hosts?.get(claimed) ?? 1) - 1;
      if (n <= 0) hosts?.delete(claimed); else hosts.set(claimed, n);
      if (hosts && hosts.size === 0) hostsOf.delete(c.key);
      claimed = null;
    };
    const claim = (address) => {
      const addr = destinationKey(address); // not the text: one address has many spellings
      const hosts = hostsOf.get(c.key) ?? new Map();
      if ((hosts.get(addr) ?? 0) >= current.caps.perHost) return false;
      hosts.set(addr, (hosts.get(addr) ?? 0) + 1);
      hostsOf.set(c.key, hosts);
      claimed = addr;
      return true;
    };
    const started = clock.now();
    const deadlineMs = connectTimeoutMs;
    try {
      const own = type === 'udp' ? dialHostUdp : dialHost;
      if (own) {
        // 8-10 in the embedder's hands: one step from the name to a socket. An address that was named is judged before it is
        // dialled; for a name, what the dialler connected to is judged after.
        if (parseIp(host) && classifyAddress(host) !== 'public') throw addressRefusal({ refused: [{ address: host, class: classifyAddress(host) }] });
        const d = await dialByHost(own, { host, port, signal, context }, deadlineMs);
        const cls = classifyAddress(d.address);
        const judged = cls !== 'public' ? cls : d.class ?? cls;
        try {
          if (killed || c.ended) throw refusal('killed');
          if (judged !== 'public') throw addressRefusal({ refused: [{ address: d.address, class: judged }] });
          if (!claim(d.address)) throw refusal('cap-per-host');
        } catch (e) { destroySocket(d.socket); throw e; }
        return makeLease(c, { socket: d.socket, address: d.address, family: parseIp(d.address).v, class: judged, type, host, port }, unreserve, unclaim, reservation);
      }
      // 8. resolve once; every answer must be public (refuseMixed)
      let candidates;
      try {
        candidates = await resolveChecked(host, { lookup, timeoutMs: deadlineMs, refuseMixed: true, signal });
      } catch (e) {
        if (e instanceof AddressGuardError) {
          if (e.code === 'ADDRESS_REFUSED') throw addressRefusal(e);
          if (e.code === 'NAME_NOT_FOUND') throw refusal('name-not-found');
          if (e.code === 'TIMEOUT') throw refusal('timeout', 'name lookup');
          if (e.code === 'ABORTED') throw refusal('aborted');
          throw refusal('lookup-failed', e.message);
        }
        throw e;
      }
      if (killed || c.ended) throw refusal('killed');
      // 9. perHost, by the address to be dialled; 10. dial that address (the next answer on failure, never the name)
      let last = null;
      let throttled = false;
      for (const cand of candidates) {
        if (!claim(cand.address)) { throttled = true; continue; }
        const remaining = deadlineMs - (clock.now() - started);
        if (remaining <= 0) { last = refusal('timeout'); break; }
        let socket;
        try {
          const target = { address: cand.address, port, family: cand.family, signal };
          const work = type === 'udp' ? dialUdp(target)
            : dial ? dial(target)
              : dialChecked(cand.address, port, { timeoutMs: remaining, signal }).then((r) => r.socket);
          socket = await withDeadline(work, remaining, destroySocket);
        } catch (e) {
          unclaim();
          last = dialRefusal(e);
          if (last.reason === 'aborted' || e instanceof RelayRefusal) break; // given up, or the dialler's own no: no other answer is tried
          continue;
        }
        if (killed || c.ended) { destroySocket(socket); unclaim(); throw refusal('killed'); }
        return makeLease(c, { socket, address: cand.address, family: cand.family, class: cand.class, type, host, port }, unreserve, unclaim, reservation);
      }
      if (last) throw last;
      if (throttled) throw refusal('cap-per-host');
      throw refusal('unreachable');
    } catch (e) {
      unclaim();
      unreserve(e?.reason ?? 'error');
      if (e instanceof RelayRefusal) refuse(e);
      throw e;
    }
  }

  function makeLease(c, info, unreserve, unclaim, reservation) {
    c.opening--;
    totals.opened++;
    totals[info.type]++;
    const stats = statsOf(c.key);
    stats.streams++;
    const endHandlers = [];
    let released = false;
    let endedAs = null; // { reason, closeCode }, once the guard or the embedder has ended it
    const tell = (h) => { try { h(endedAs); } catch { /* the session's */ } };
    const who = c.client;
    const lease = {
      ...info,
      connection: c,
      lastActivity: clock.now(),
      /**
       * Count `n` bytes moved in `direction` ('up': client to destination, 'down': back). False when that would pass the
       * connection's `bytesPerConnection`: the connection is then ended (every stream 0x49) and the bytes must be dropped.
       * False too when the embedder's reservation does not take them: this stream is then ended (0x49).
       */
      account(direction, n) {
        if (released || c.ended) return false;
        if (c.bytes + n > current.caps.bytesPerConnection) { c.end('cap-bytes-per-connection', 1008); return false; }
        if (reservation?.account) {
          let ok;
          try { ok = reservation.account(direction, n); quiet(ok); } catch { ok = false; }
          if (ok !== true) { lease.end(typeof ok === 'string' && ok ? ok : 'not-reserved', WISP_CLOSE.throttled); return false; }
          if (released || c.ended) return false; // the embedder ended it from inside account
        }
        c.bytes += n;
        lease.lastActivity = clock.now();
        c.lastFrame = lease.lastActivity;
        if (direction === 'up') { totals.up += n; stats.bytesUp += n; } else { totals.down += n; stats.bytesDown += n; }
        return true;
      },
      /** Activity without bytes (a CONTINUE sent, a datagram dropped): not idle. */
      touch() { lease.lastActivity = clock.now(); },
      /** The guard or the embedder ends this stream: `cb({ reason, closeCode })`, at once if it already has. */
      onEnd(cb) { endHandlers.push(cb); if (endedAs) tell(cb); },
      /** End this stream: tell the session (which sends CLOSE `closeCode` and closes the socket), then release. */
      end(reason = 'ended', closeCode = WISP_CLOSE.unknown) {
        if (released || endedAs) return;
        endedAs = { reason, closeCode: closeCodeOr(closeCode, WISP_CLOSE.unknown) };
        countEnd('streams', reason);
        emit({ type: 'ended', scope: 'stream', reason, client: who, stream: info.type, host: info.host, port: info.port, address: info.address });
        for (const h of [...endHandlers]) tell(h);
        lease.release(reason);
      },
      /**
       * The client closed the stream, and its socket stays open to send what came before: release, and count the socket on its own.
       * `keep()` says whether it must not be closed for another: there is still something to send, or the destination has sent
       * something since. `cut()` has to close the socket. Returns what to call when everything is sent (`written`) and when the
       * socket is closed (`gone`).
       */
      linger({ keep, cut }, reason = 'client-closed') {
        if (released) { cut(); return { written() {}, gone() {} }; }
        const entry = { key: c.key, keep, cut };
        lingering.add(entry);
        lease.release(reason);
        trim(c.key);
        return { written() { trim(c.key); }, gone() { lingering.delete(entry); } };
      },
      /** The stream is over (either side closed it, or the guard ended it). Idempotent. */
      release(reason = 'closed') {
        if (released) return;
        released = true;
        c.streams.delete(lease);
        leases.delete(lease);
        stats.streams--;
        c.opening++; // unreserve() takes it back off
        unreserve(reason);
        unclaim();
      },
    };
    c.streams.add(lease);
    leases.add(lease);
    emit({ type: 'opened', client: who, stream: info.type, host: info.host, port: info.port, address: info.address, class: info.class });
    if (reservation?.opened) { try { quiet(reservation.opened(lease)); } catch { /* the embedder's */ } }
    return lease;
  }

  /** The kill switch: end every connection and stream now; refuse everything afterwards. It cannot be undone. */
  function kill(reason = 'killed') {
    if (killed) return;
    killed = true; // first: nothing below may leave the guard serving
    emit({ type: 'killed', why: reasonText(reason, 'killed') });
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    for (const c of [...connections]) c.end('killed', 1001);
    cutLingering();
  }

  /**
   * A new policy for new streams and clients. A valid one replaces the old (open streams keep going). Null, or an invalid
   * document, means refuse everything, and every open stream and connection ends (`policy-invalid`), as spec/relay-policy.md
   * says of a failed reload.
   */
  function replacePolicy(next, why) {
    let compiled = null;
    let error = why ?? 'the policy was withdrawn';
    if (next !== null && next !== undefined) {
      try { compiled = compile(next, 'replacePolicy'); } catch (e) { error = e.message; }
    }
    if (compiled && !compiled.refuseAll) {
      current = compiled;
      if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; ensureSweep(); }
      emit({ type: 'policy', ok: true });
      return { ok: true };
    }
    current = compiled ?? refuseAllPolicy(error);
    emit({ type: 'policy', ok: false, why: current.reason });
    for (const c of [...connections]) c.end('policy-invalid', 1008);
    cutLingering();
    return { ok: false, error: current.reason };
  }

  function counters() {
    const open = leases.size;
    let tcp = 0;
    for (const l of leases) if (l.type === 'tcp') tcp++;
    return {
      policy: { version: current.version, refuseAll: current.refuseAll, admitsNobody: current.admitsNobody },
      killed,
      clients: new Set([...connections].map((c) => c.key)).size,
      connections: connections.size,
      connectionsOpened: totals.connectionsOpened,
      streams: { open, opening: reserved - open, opened: totals.opened, tcp, udp: open - tcp, tcpOpened: totals.tcp, udpOpened: totals.udp },
      bytes: { up: totals.up, down: totals.down },
      refused: { ...refused },
      ended: { streams: { ...ended.streams }, connections: { ...ended.connections } },
      perClient: Object.fromEntries([...perClient].map(([k, v]) => [k, { ...v }])),
    };
  }

  return {
    get policy() { return current; },
    get killed() { return killed; },
    get udpAvailable() { return !killed && !current.refuseAll && current.udp && hasUdp; },
    admit,
    check,
    connect,
    kill,
    replacePolicy,
    counters,
    sweep,
  };
}

function releaseReservation(reservation, reason) {
  try { quiet(reservation.release(reason)); } catch { /* the embedder's */ }
}

/** A hook that answers at once answered with a promise: its rejection is the embedder's, not an unhandled one that ends the process. */
function quiet(answer) {
  if (typeof answer?.then === 'function') Promise.resolve(answer).catch(() => {});
}

/** A client as an event carries it: the verified identity, never anything the client wrote in a frame. */
function eventClient(client) {
  if (client?.kind === 'origin') return Object.freeze({ kind: 'origin', origin: client.origin, ...(client.remoteAddress ? { remoteAddress: client.remoteAddress } : {}) });
  if (client?.kind === 'key') return Object.freeze({ kind: 'key', fingerprint: client.fingerprint });
  return Object.freeze({ kind: 'unknown' });
}
