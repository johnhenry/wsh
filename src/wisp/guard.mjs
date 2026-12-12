/**
 * The Wisp core's guard (wsh #363, spec/wisp-core.md section 6): every check a relay makes, in one place, for every
 * transport. The session (session.mjs) never decides policy; this module never parses a frame.
 *
 *   const guard = createRelayGuard(policy, { lookup, dial, dialUdp, authorizeDestination, connectTimeoutMs, clock, onEvent });
 *   const r = guard.connect(transport.client);         // { ok: true, connection } | { ok: false, reason }
 *   const lease = await r.connection.openStream({ type: 'tcp', host, port });   // or throws RelayRefusal { reason, closeCode }
 *   lease.account('up', n); lease.release('closed');
 *   guard.kill(); guard.replacePolicy(p); guard.counters();
 *
 * The order of the checks for one stream is the design's (section 6.1); each refuses before the next runs, so a refused
 * request costs no lookup and no dial. A name is resolved once and the address that was checked is dialled, never the name.
 * Pure apart from the default resolver and dialler, which are address-guard's (Node, loaded when first used); a browser
 * embedder passes its own `lookup` and `dial`.
 */

import { parseIp } from '../address-class.mjs';
import { resolveChecked, dialChecked, AddressGuardError } from '../address-guard.mjs';
import {
  parseRelayPolicy, refuseAllPolicy, isCompiledRelayPolicy, portAllowed, originAllowed, keyAllowed, keyFingerprint,
  destinationAllowed, MAIL_PORTS,
} from '../relay-policy.mjs';

/** Wisp CLOSE reasons (wisp-protocol, "Close reasons"); the same numbers as wisp-js's `close_reasons`. */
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
  'address-refused': WISP_CLOSE.hostBlocked,
  'name-not-found': WISP_CLOSE.unreachable,
  'lookup-failed': WISP_CLOSE.unreachable,
  'cap-per-host': WISP_CLOSE.throttled,
  'connect-refused': WISP_CLOSE.connRefused,
  timeout: WISP_CLOSE.noResponse,
  unreachable: WISP_CLOSE.unreachable,
  aborted: WISP_CLOSE.unknown,
});

/** Why the guard ends a stream or a connection that is open. */
export const END_REASONS = Object.freeze(['idle', 'cap-bytes-per-connection', 'killed', 'policy-invalid']);

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
const PER_CLIENT_TRACKED = 10_000;

/** A stream the guard refused: `reason` (a STREAM_REFUSALS key, or the embedder's), `closeCode` (the Wisp CLOSE reason). */
export class RelayRefusal extends Error {
  constructor(reason, closeCode, detail) {
    super(detail ? `${reason}: ${detail}` : reason);
    this.name = 'RelayRefusal';
    this.reason = reason;
    this.closeCode = closeCode;
    if (detail) this.detail = detail;
  }
}

const refusal = (reason, detail) => new RelayRefusal(reason, STREAM_REFUSALS[reason] ?? WISP_CLOSE.hostBlocked, detail);

/**
 * A host as a CONNECT names it, normalized: an IPv4 address in canonical dotted decimal, an IPv6 address (brackets allowed),
 * or a DNS name (RFC 1123 labels, lower-cased, one trailing dot dropped). Anything else is null: a legacy IPv4 spelling
 * (`127.1`, `0x7f.1`, `017.0.0.1`, `2130706433`), which a resolver might still turn into an address, is refused rather than
 * resolved (#360).
 */
export function normalizeHost(raw) {
  if (typeof raw !== 'string') return null;
  let h = raw.trim();
  if (h.startsWith('[') && h.endsWith(']')) {
    const inner = h.slice(1, -1);
    return parseIp(inner)?.v === 6 ? inner.toLowerCase() : null;
  }
  const ip = parseIp(h);
  if (ip) return ip.v === 6 ? h.toLowerCase() : h;
  h = h.toLowerCase();
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h.length === 0 || h.length > 253) return null;
  const labels = h.split('.');
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(l))) return null;
  // A name whose last label is numeric (or hex) is how the legacy IPv4 forms look; no real top-level domain is.
  if (/^(0x[0-9a-f]*|[0-9]+)$/.test(labels.at(-1))) return null;
  return h;
}

/** The identity a transport verified, as the key caps are counted by. Null when it is not one. */
function clientKey(client) {
  if (!client || typeof client !== 'object') return null;
  if (client.kind === 'origin') return `origin ${client.origin} ${client.remoteAddress ?? ''}`.trimEnd();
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

/** A dial error as the guard's refusal. */
function dialRefusal(e) {
  const code = e?.code;
  if (code === 'ECONNREFUSED' || code === 'CONNECTION_REFUSED') return refusal('connect-refused', code);
  if (code === 'TIMEOUT' || code === 'ETIMEDOUT') return refusal('timeout', code);
  if (code === 'ABORTED') return refusal('aborted');
  return refusal('unreachable', String(code ?? e?.message ?? e));
}

/**
 * @param {object | string} policy a compiled policy (`parseRelayPolicy(...).policy`, `refuseAllPolicy(reason)`) or a document;
 *   undefined, null or an invalid document is a TypeError (the guard never guesses a policy)
 * @param {object} [options]
 * @param {(name: string, o: { family: 0 | 4 | 6 }) => Promise<Array<string | { address: string }>>} [options.lookup] every answer for a name; default: the system resolver (Node)
 * @param {(t: { address: string, port: number, family: 4 | 6, signal?: AbortSignal }) => Promise<object>} [options.dial] connect a TCP socket to THIS address; default: Node's net, through address-guard
 * @param {(t: { address: string, port: number, family: 4 | 6, signal?: AbortSignal }) => Promise<object>} [options.dialUdp] the same for a datagram socket; absent: UDP is refused whatever the policy says
 * @param {(d: { client: object, type: 'tcp' | 'udp', host: string, port: number }) => boolean | { reason: string } | Promise<boolean | { reason: string }>} [options.authorizeDestination] an embedder's own rule; it can only narrow
 * @param {number} [options.connectTimeoutMs=15000] the lookup and the connects of one stream, together
 * @param {{ now(): number }} [options.clock] for the idle cut; tests pass one they move by hand and call `sweep()`
 * @param {(event: object) => void} [options.onEvent] one record per admit, refusal, open, end; never contents
 */
export function createRelayGuard(policy, options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('createRelayGuard: options must be an object');
  const { lookup, dial, dialUdp, authorizeDestination, onEvent, connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS } = options;
  for (const [name, fn] of [['lookup', lookup], ['dial', dial], ['dialUdp', dialUdp], ['authorizeDestination', authorizeDestination], ['onEvent', onEvent]]) {
    if (fn !== undefined && typeof fn !== 'function') throw new TypeError(`createRelayGuard: ${name} must be a function`);
  }
  if (!Number.isFinite(connectTimeoutMs) || connectTimeoutMs <= 0) throw new TypeError('createRelayGuard: connectTimeoutMs must be a positive number');
  const clock = options.clock ?? { now: () => Date.now() };
  if (typeof clock.now !== 'function') throw new TypeError('createRelayGuard: clock must have a now() method');

  let current = compile(policy, 'createRelayGuard');
  let killed = null;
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
      openStream: (req) => openStream(c, req),
      /** The transport is gone: release everything it held. */
      close(reason = 'closed') {
        if (c.ended) { finish(); return; }
        c.ended = reason;
        for (const lease of [...c.streams]) lease.release(reason);
        finish();
      },
    };
    return { ok: true, connection };
  }

  async function openStream(c, req) {
    const { type, port, signal } = req ?? {};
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
    if (type === 'udp' && (!p.udp || !dialUdp)) refuse('udp-off');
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
      let verdict;
      try { verdict = await authorizeDestination({ client: c.client, type, host, port }); } catch (e) { verdict = { reason: 'not-authorized', why: String(e?.message ?? e) }; }
      if (killed || c.ended) refuse('killed');
      if (verdict !== true) {
        const reason = typeof verdict?.reason === 'string' && verdict.reason ? verdict.reason : 'not-authorized';
        refuse(new RelayRefusal(reason, WISP_CLOSE.hostBlocked, verdict?.why));
      }
    }
    // 7. stream caps, reserved now so that streams opening at once cannot pass them together
    const caps = p.caps;
    if (c.streams.size + c.opening >= caps.streamsPerConnection) refuse('cap-per-connection');
    if ((streamsOf.get(c.key) ?? 0) >= caps.perClient) refuse('cap-per-client');
    if (reserved >= caps.total) refuse('cap-total');
    c.opening++;
    reserved++;
    streamsOf.set(c.key, (streamsOf.get(c.key) ?? 0) + 1);
    let held = true;
    const unreserve = () => {
      if (!held) return;
      held = false;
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
    const started = clock.now();
    const deadlineMs = connectTimeoutMs;
    try {
      // 8. resolve once; every answer must be public (refuseMixed)
      let candidates;
      try {
        candidates = await resolveChecked(host, { lookup, timeoutMs: deadlineMs, refuseMixed: true, signal });
      } catch (e) {
        if (e instanceof AddressGuardError) {
          if (e.code === 'ADDRESS_REFUSED') throw refusal('address-refused', e.refused?.map((r) => `${r.address} (${r.class})`).join(', '));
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
        const addr = cand.address.toLowerCase();
        const hosts = hostsOf.get(c.key) ?? new Map();
        if ((hosts.get(addr) ?? 0) >= current.caps.perHost) { throttled = true; continue; }
        hosts.set(addr, (hosts.get(addr) ?? 0) + 1);
        hostsOf.set(c.key, hosts);
        claimed = addr;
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
          if (last.reason === 'aborted') break;
          continue;
        }
        if (killed || c.ended) { destroySocket(socket); unclaim(); throw refusal('killed'); }
        return makeLease(c, { socket, address: cand.address, family: cand.family, class: cand.class, type, host, port }, unreserve, unclaim);
      }
      if (last) throw last;
      if (throttled) throw refusal('cap-per-host');
      throw refusal('unreachable');
    } catch (e) {
      unclaim();
      unreserve();
      if (e instanceof RelayRefusal) refuse(e);
      throw e;
    }
  }

  function makeLease(c, info, unreserve, unclaim) {
    c.opening--;
    totals.opened++;
    totals[info.type]++;
    const stats = statsOf(c.key);
    stats.streams++;
    const endHandlers = [];
    let released = false;
    const who = c.client;
    const lease = {
      ...info,
      connection: c,
      lastActivity: clock.now(),
      /**
       * Count `n` bytes moved in `direction` ('up': client to destination, 'down': back). False when that would pass the
       * connection's `bytesPerConnection`: the connection is then ended (every stream 0x49) and the bytes must be dropped.
       */
      account(direction, n) {
        if (released || c.ended) return false;
        if (c.bytes + n > current.caps.bytesPerConnection) { c.end('cap-bytes-per-connection', 1008); return false; }
        c.bytes += n;
        lease.lastActivity = clock.now();
        c.lastFrame = lease.lastActivity;
        if (direction === 'up') { totals.up += n; stats.bytesUp += n; } else { totals.down += n; stats.bytesDown += n; }
        return true;
      },
      /** Activity without bytes (a CONTINUE sent, a datagram dropped): not idle. */
      touch() { lease.lastActivity = clock.now(); },
      /** The guard ends this stream: `cb({ reason, closeCode })`. */
      onEnd(cb) { endHandlers.push(cb); },
      /** Called by the guard: tell the session, then release. */
      end(reason, closeCode) {
        if (released) return;
        countEnd('streams', reason);
        emit({ type: 'ended', scope: 'stream', reason, client: who, stream: info.type, host: info.host, port: info.port, address: info.address });
        for (const h of endHandlers) { try { h({ reason, closeCode }); } catch { /* the session's */ } }
        lease.release(reason);
      },
      /** The stream is over (either side closed it, or the guard ended it). Idempotent. */
      release() {
        if (released) return;
        released = true;
        c.streams.delete(lease);
        leases.delete(lease);
        stats.streams--;
        c.opening++; // unreserve() takes it back off
        unreserve();
        unclaim();
      },
    };
    c.streams.add(lease);
    leases.add(lease);
    emit({ type: 'opened', client: who, stream: info.type, host: info.host, port: info.port, address: info.address, class: info.class });
    return lease;
  }

  /** The kill switch: end every connection and stream now; refuse everything afterwards. It cannot be undone. */
  function kill(reason = 'killed') {
    if (killed) return;
    killed = String(reason);
    emit({ type: 'killed', why: killed });
    if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
    for (const c of [...connections]) c.end('killed', 1001);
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
    return { ok: false, error: current.reason };
  }

  function counters() {
    const open = leases.size;
    let tcp = 0;
    for (const l of leases) if (l.type === 'tcp') tcp++;
    return {
      policy: { version: current.version, refuseAll: current.refuseAll, admitsNobody: current.admitsNobody },
      killed: killed !== null,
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
    get killed() { return killed !== null; },
    get udpAvailable() { return !killed && !current.refuseAll && current.udp && typeof dialUdp === 'function'; },
    admit,
    check,
    connect,
    kill,
    replacePolicy,
    counters,
    sweep,
  };
}

/** A client as an event carries it: the verified identity, never anything the client wrote in a frame. */
function eventClient(client) {
  if (client?.kind === 'origin') return Object.freeze({ kind: 'origin', origin: client.origin, ...(client.remoteAddress ? { remoteAddress: client.remoteAddress } : {}) });
  if (client?.kind === 'key') return Object.freeze({ kind: 'key', fingerprint: client.fingerprint });
  return Object.freeze({ kind: 'unknown' });
}
