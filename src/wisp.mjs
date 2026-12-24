/**
 * `@johnhenry/wsh/wisp` -- the Wisp core (wsh #363) and the loopback Wisp relay built on it (wsh #362).
 *
 * The core (spec/wisp-core.md) serves the Wisp protocol (https://github.com/MercuryWorkshop/wisp-protocol) over any
 * transport, through one guard:
 *
 *  - `createRelayGuard(policy, seams)`: who is admitted (exact origins, or keys), ports (25, 465 and 587 always refused),
 *    UDP off unless on, `destinations`, public addresses judged on the address actually dialled (a name is resolved ONCE,
 *    a name with any non-public answer is refused, and the checked address is dialled, never the name; IPv4-mapped, NAT64
 *    and 6to4 judged by the IPv4 address they carry, Teredo never public), the caps, the idle cut, a kill switch and
 *    counters. Every refusal has a Wisp close reason (0x48 blocked, 0x49 throttled, ...).
 *  - `createWispServer({ guard })`: the session: the handshake (v1 and v2), stream table, CONTINUE and close reasons.
 *  - `parseWispFrame`, `encodeWispConnect` and the rest: the protocol's frames. The core needs no other package.
 *  - transports: `websocketTransport`, `dataChannelTransport` (RTCDataChannel, by `bufferedAmount`), `framedStreamTransport`
 *    (a length-prefixed byte stream: a wsh channel, a browsermesh stream pair, a TCP socket).
 *  - the policy is the shared relay policy format (#364, `@johnhenry/wsh/relay-policy`), re-exported here.
 *
 * `createWispRelay` is the relay a person runs on their own computer (`wsh-wisp`): `ws://127.0.0.1:<port>/wisp/`, loopback
 * only, off unless started. A WebSocket whose `Origin` the policy does not list is refused at the upgrade (HTTP 403), so no
 * Wisp frame is ever read from it. A missing or invalid policy refuses everything. Creating a relay binds nothing; only
 * `listen()` does. Importing this module starts nothing.
 */

import { classifyAddress } from './address-class.mjs';
import { dialUdpChecked } from './address-guard.mjs';
import { parseRelayPolicy, refuseAllPolicy, describeRelayPolicy, isCompiledRelayPolicy } from './relay-policy.mjs';
import { createRelayGuard } from './wisp/guard.mjs';
import { createWispServer } from './wisp/session.mjs';
import { websocketTransport } from './wisp/transports.mjs';

export {
  parseRelayPolicy, parseStreamRules, combineStreamRules, refuseAllPolicy, describeRelayPolicy, portAllowed, originAllowed,
  keyAllowed, destinationAllowed, isCompiledRelayPolicy, loadRelayPolicy, openRelayPolicy, MAIL_PORTS, DEFAULT_PORTS,
  DEFAULT_CAPS, ADDRESS_MODES, RELAY_POLICY_VERSION,
} from './relay-policy.mjs';
export { createRelayGuard, RelayRefusal, WISP_CLOSE, STREAM_REFUSALS, ADMIT_REFUSALS, END_REASONS, normalizeHost } from './wisp/guard.mjs';
export { createWispServer } from './wisp/session.mjs';
export {
  WISP_FRAME, WISP_STREAM, WISP_EXTENSION, WISP_HEADER_BYTES, WispFrameError, parseWispFrame, encodeWispConnect, encodeWispData,
  encodeWispContinue, encodeWispClose, encodeWispInfo,
} from './wisp/frames.mjs';
export { loadWispCodec } from './wisp/wisp-js.mjs';
export { websocketTransport, dataChannelTransport, framedStreamTransport } from './wisp/transports.mjs';

// Held in variables so a bundler does not follow them: the listener needs Node.
const WS = 'ws';
const HTTP = 'node:http';

/** Every refusal reason the relay's `counters().refused` counts. */
export const REFUSAL_REASONS = Object.freeze([
  'policy', 'origin', 'path', 'per-client', 'killed', 'udp', 'port', 'mail-port', 'invalid-host', 'destination', 'address',
  'streams-per-connection', 'total', 'per-host',
]);
/** Every reason a live connection or stream is cut. */
export const CUT_REASONS = Object.freeze(['idle', 'bytes-per-connection', 'killed', 'policy-invalid']);

/** The guard's refusal reasons as the relay names them (the names #362 shipped with). */
const RELAY_REASON = {
  killed: 'killed',
  'no-policy': 'policy',
  'origin-refused': 'origin',
  'key-refused': 'origin',
  'unknown-client': 'origin',
  'udp-off': 'udp',
  'mail-port': 'mail-port',
  'port-refused': 'port',
  'invalid-host': 'invalid-host',
  'destination-refused': 'destination',
  'not-authorized': 'destination',
  'cap-per-connection': 'streams-per-connection',
  'cap-per-client': 'per-client',
  'cap-total': 'total',
  'address-refused': 'address',
  'cap-per-host': 'per-host',
};
/** Refusals that are a failure to reach the destination, not a rule: `counters().failed`. */
const FAILURES = new Set(['name-not-found', 'lookup-failed', 'connect-refused', 'timeout', 'unreachable', 'aborted']);
const CUT_NAME = { idle: 'idle', 'cap-bytes-per-connection': 'bytes-per-connection', killed: 'killed', 'policy-invalid': 'policy-invalid' };

const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_MESSAGE_BYTES = 1024 * 1024;
const WISP_LOG_LEVELS = ['debug', 'info', 'warn', 'error', 'none'];

/**
 * @param {object} [options]
 * @param {object | string} [options.policy] a policy document (object or JSON text) or the `policy` of `loadRelayPolicy()`; missing or invalid refuses everything
 * @param {string} [options.policySource] the file it came from, for `describe()`
 * @param {string} [options.host='127.0.0.1'] a loopback address (or `localhost`); anything else is a TypeError
 * @param {number} [options.port=0]
 * @param {string} [options.path='/wisp/']
 * @param {Function} [options.lookup] the resolver (`(name, { family }) => Promise<Array<string | { address }>>`); tests stub it
 * @param {Function} [options.dial] how an already checked address is dialled over TCP: `({ address, port, family }) => Promise<Socket>`
 * @param {Function} [options.dialUdp] the same for UDP (a `connect()`ed dgram socket); default: Node's dgram, through address-guard
 * @param {Function} [options.authorizeDestination] an embedder's own rule, which can only narrow (see createRelayGuard)
 * @param {number} [options.connectTimeoutMs=10000] the lookup and the connect, together
 * @param {number} [options.maxMessageBytes=1048576] the largest WebSocket message, either way
 * @param {number} [options.bufferFrames=32] Wisp CONTINUE grant per TCP stream
 * @param {{ now(): number }} [options.clock] for the idle cut (tests move it and call `sweep()`)
 * @param {'debug' | 'info' | 'warn' | 'error' | 'none'} [options.wispLogLevel] accepted for compatibility; the core logs nothing
 * @param {(event: object) => void} [options.onEvent] told of every refusal, cut, connection and stream
 */
export function createWispRelay(options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('createWispRelay: options must be an object');
  const {
    host: hostOption = '127.0.0.1', port: portOption = 0, path = '/wisp/', lookup, dial, dialUdp, onEvent, authorizeDestination,
    connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS, maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES, wispLogLevel, policySource, clock,
    bufferFrames,
  } = options;

  const host = hostOption === 'localhost' ? '127.0.0.1' : hostOption;
  if (typeof host !== 'string' || classifyAddress(host) !== 'loopback') {
    throw new TypeError(`createWispRelay: host must be a loopback address (127.0.0.1, ::1 or localhost), not ${JSON.stringify(hostOption)}: this relay never listens beyond this computer`);
  }
  if (!Number.isInteger(portOption) || portOption < 0 || portOption > 65535) throw new TypeError('createWispRelay: port must be an integer from 0 to 65535');
  if (typeof path !== 'string' || !path.startsWith('/') || !path.endsWith('/')) throw new TypeError("createWispRelay: path must start and end with '/' (default '/wisp/')");
  for (const [name, fn] of [['lookup', lookup], ['dial', dial], ['dialUdp', dialUdp], ['onEvent', onEvent], ['authorizeDestination', authorizeDestination]]) {
    if (fn !== undefined && typeof fn !== 'function') throw new TypeError(`createWispRelay: ${name} must be a function`);
  }
  if (!Number.isFinite(connectTimeoutMs) || connectTimeoutMs <= 0) throw new TypeError('createWispRelay: connectTimeoutMs must be a positive number');
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024) throw new TypeError('createWispRelay: maxMessageBytes must be an integer of at least 1024');
  if (wispLogLevel !== undefined && !WISP_LOG_LEVELS.includes(wispLogLevel)) throw new TypeError(`createWispRelay: wispLogLevel must be one of ${WISP_LOG_LEVELS.join(', ')}`);

  let policy;
  if (options.policy === undefined || options.policy === null) policy = refuseAllPolicy('no policy was given');
  else if (isCompiledRelayPolicy(options.policy) && 'allowedOrigins' in options.policy) policy = options.policy;
  else {
    const r = parseRelayPolicy(options.policy);
    policy = r.ok ? r.policy : refuseAllPolicy(r.error);
  }

  const emit = (event) => {
    if (!onEvent) return;
    try { onEvent(Object.freeze(event)); } catch { /* an observer's error is not the relay's */ }
  };
  const extra = { path: 0, failed: 0 }; // what the guard does not see: the HTTP path, and a session that failed to start

  // The guard's events, in the relay's words (the CLI prints them).
  const fromGuard = (e) => {
    const origin = e.client?.kind === 'origin' ? e.client.origin : undefined;
    const where = e.host !== undefined ? { host: e.host, port: e.port, stream: e.stream } : {};
    if (e.type === 'refused') {
      if (FAILURES.has(e.reason)) emit({ type: 'failed', origin, ...where, why: e.reason });
      else emit({ type: 'refused', reason: RELAY_REASON[e.reason] ?? e.reason, origin: origin || undefined, ...where, ...(e.why ? { why: e.why } : {}) });
    } else if (e.type === 'ended' && CUT_NAME[e.reason]) {
      emit({ type: 'cut', reason: CUT_NAME[e.reason], origin, ...where });
    } else if (e.type === 'opened') {
      emit({ type: 'stream', origin, ...where, address: e.address });
    }
  };

  const guard = createRelayGuard(policy, {
    lookup,
    dial: dial ? ({ address, port, family }) => dial({ address, port, family }) : undefined,
    dialUdp: dialUdp ? ({ address, port, family }) => dialUdp({ address, port, family })
      : ({ address, port }) => dialUdpChecked(address, port, { timeoutMs: connectTimeoutMs }).then((r) => r.socket),
    authorizeDestination,
    connectTimeoutMs,
    clock,
    onEvent: fromGuard,
  });
  const server = createWispServer({
    guard,
    ...(bufferFrames !== undefined ? { bufferFrames } : {}),
    onEvent: (e) => { if (e.type === 'connection') emit({ type: 'connection', origin: e.client.origin, version: e.version }); },
  });

  let http = null;
  let wss = null;
  let url = null;
  let listening = null;
  let killing = null;
  const sockets = new Set();

  async function listen() {
    if (killing) throw new Error('this relay was killed; create a new one');
    if (listening) return listening;
    listening = (async () => {
      let WebSocketServer;
      try {
        ({ WebSocketServer } = await import(WS));
      } catch (e) {
        throw new Error('the Wisp relay needs the optional package ws (npm install ws)', { cause: e });
      }
      const { createServer } = await import(HTTP);
      wss = new WebSocketServer({ noServer: true, maxPayload: maxMessageBytes });
      http = createServer();
      http.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
      http.on('request', (_req, res) => { res.statusCode = 426; res.setHeader('Connection', 'close'); res.end('Wisp over WebSocket only\n'); });
      http.on('upgrade', (req, sock, head) => {
        const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
        const reject = (status, text) => {
          try { sock.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); } catch { /* gone */ }
          sock.destroy();
        };
        let pathname;
        try { pathname = new URL(req.url, 'http://relay').pathname; } catch { pathname = null; }
        if (pathname !== path) {
          extra.path++;
          emit({ type: 'refused', reason: 'path', origin });
          if (pathname === null) reject(400, 'Bad Request'); else reject(404, 'Not Found');
          return;
        }
        // Who, before the upgrade: a refused origin never gets to send a Wisp frame. The guard counts the refusal.
        const verdict = guard.check({ kind: 'origin', origin: origin ?? '', remoteAddress: req.socket.remoteAddress });
        if (!verdict.ok) {
          if (verdict.reason === 'killed') reject(503, 'Service Unavailable'); else reject(403, 'Forbidden');
          return;
        }
        wss.handleUpgrade(req, sock, head, (ws) => {
          const transport = websocketTransport(ws, { request: req, maxMessageBytes });
          server.serve(transport).catch(() => { extra.failed++; try { ws.terminate(); } catch { /* gone */ } });
        });
      });
      http.on('clientError', (_e, sock) => sock.destroy());
      await new Promise((resolve, reject) => {
        http.once('error', reject);
        http.listen(portOption, host, () => { http.off('error', reject); resolve(); });
      });
      const addr = http.address();
      if (classifyAddress(addr.address) !== 'loopback') { // cannot happen with a loopback host; refuse to run if it ever does
        http.close();
        throw new Error(`refusing to run: bound to ${addr.address}, which is not loopback`);
      }
      const shown = addr.family === 'IPv6' || addr.address.includes(':') ? `[${addr.address}]` : addr.address;
      url = `ws://${shown}:${addr.port}${path}`;
      return { url, port: addr.port, address: addr.address };
    })();
    try { return await listening; } catch (e) { listening = null; throw e; }
  }

  /** The kill switch: refuse everything from now on, cut every connection and destination socket at once, stop listening. */
  function kill(reason = 'killed') {
    if (killing) return killing;
    killing = (async () => {
      guard.kill(reason);
      if (wss) { for (const c of wss.clients) c.terminate(); await new Promise((r) => wss.close(() => r())); }
      if (http) {
        for (const s of sockets) s.destroy();
        await new Promise((r) => { http.close(() => r()); http.closeAllConnections?.(); });
      }
    })();
    return killing;
  }

  function counters() {
    const g = guard.counters();
    const refused = Object.fromEntries(REFUSAL_REASONS.map((r) => [r, 0]));
    let failed = extra.failed;
    for (const [reason, n] of Object.entries(g.refused)) {
      if (FAILURES.has(reason)) failed += n;
      else {
        const name = RELAY_REASON[reason] ?? reason;
        refused[name] = (refused[name] ?? 0) + n;
      }
    }
    refused.path += extra.path;
    const cut = Object.fromEntries(CUT_REASONS.map((r) => [r, 0]));
    cut.idle = (g.ended.streams.idle ?? 0) + (g.ended.connections.idle ?? 0);
    cut['bytes-per-connection'] = g.ended.connections['cap-bytes-per-connection'] ?? 0;
    cut.killed = g.ended.connections.killed ?? 0;
    cut['policy-invalid'] = g.ended.connections['policy-invalid'] ?? 0;
    return {
      connections: g.connections,
      streams: g.streams.open,
      streamsOpened: g.streams.opened,
      bytesUp: g.bytes.up,
      bytesDown: g.bytes.down,
      failed,
      refused,
      cut,
      killed: killing !== null,
      guard: g,
    };
  }

  return {
    listen,
    kill,
    close: () => kill('closed'),
    get url() { return url; },
    get policy() { return guard.policy; },
    get listening() { return url !== null && killing === null; },
    get killed() { return killing !== null; },
    /** A new policy for new connections and streams; null or an invalid one refuses everything and ends what is open. */
    replacePolicy: (next, why) => guard.replacePolicy(next, why),
    /** Run the idle cut now (a test that moves its own clock calls this). */
    sweep: () => guard.sweep(),
    describe: () => describeRelayPolicy(guard.policy, { url: url ?? undefined, source: policySource }),
    counters,
  };
}
