/**
 * `@johnhenry/wsh/wisp` -- a Wisp relay a person runs on their own computer (wsh #362), loopback only, off unless started.
 *
 * It serves the Wisp protocol (https://github.com/MercuryWorkshop/wisp-protocol) on `ws://127.0.0.1:<port>/wisp/`, so a
 * web page the person opened -- one that runs workloads in the browser, containers in a tab for example -- can give them
 * outbound TCP through the person's own connection, with no public relay in between. The protocol is served by the
 * public `@mercuryworkshop/wisp-js` server (an optional peer dependency, loaded when `listen()` is called); this module
 * puts a guard in front of it and in its stream-open path:
 *
 *  - WHO: a WebSocket whose `Origin` is not listed in the policy's `allowedOrigins`, exactly, is refused at the upgrade
 *    (HTTP 403). Nothing is allowed by default; a request with no `Origin` is refused too.
 *  - WHERE: public addresses only, judged on the address actually dialled. A name is resolved ONCE, every answer is
 *    classified by `@johnhenry/wsh/address-guard` (the host classes shared with the Rust server), and the connection is
 *    made to an address that passed, never to the name, so a name that resolves (or re-resolves) to a private,
 *    loopback, link-local or metadata address is refused at connect time. IPv4-mapped, NAT64 and 6to4 addresses are
 *    judged by the IPv4 address they wrap; Teredo is refused whatever it wraps. wisp-js's own filter and DNS cache are
 *    not used: `create_stream` is replaced, because its filter judges only the first answer, keeps a cache across
 *    streams, and does not unwrap NAT64.
 *  - PORTS: the policy's allow-list (default 80 and 443); 25, 465 and 587 are refused whatever it lists.
 *  - TCP only, unless the policy says `udp: true` (and then the UDP extension is advertised; otherwise it is not).
 *  - CAPS: connections per client (per origin), streams in total, streams per connection, bytes per connection, streams
 *    per destination host (the dialled address), and an idle cut.
 *  - A kill switch (`kill()`; `wsh-wisp` maps SIGINT, SIGTERM and SIGHUP to it) and counters (`counters()`).
 *
 * The policy comes from a JSON document (`loadRelayPolicy(file)`, field names of the shared relay policy format, #364).
 * A missing or invalid document refuses everything. Creating a relay binds nothing: only `listen()` does.
 */

import { parseIp, classifyAddress } from './address-class.mjs';
import { resolveChecked, dialChecked, dialUdpChecked, AddressGuardError } from './address-guard.mjs';
import { parseRelayPolicy, refuseAllPolicy, describeRelayPolicy, MAIL_PORTS, isCompiledRelayPolicy } from './wisp-policy.mjs';

export {
  parseRelayPolicy, refuseAllPolicy, describeRelayPolicy, portAllowed, MAIL_PORTS, DEFAULT_PORTS, DEFAULT_CAPS, ADDRESS_MODES,
  RELAY_POLICY_VERSION, isCompiledRelayPolicy,
} from './wisp-policy.mjs';

// Held in variables so a bundler does not follow them; this entry is Node-only anyway.
const WISP_SERVER = '@mercuryworkshop/wisp-js/server';
const WS = 'ws';
const HTTP = 'node:http';
const FS = 'node:fs/promises';

/** Wisp CLOSE reasons the relay sends (wisp-protocol, "Close reasons"). */
export const WISP_CLOSE = Object.freeze({
  networkError: 0x03,
  invalidInfo: 0x41,
  unreachable: 0x42,
  noResponse: 0x43,
  connRefused: 0x44,
  transferTimeout: 0x47,
  hostBlocked: 0x48,
  throttled: 0x49,
});

const TCP = 0x01;
const UDP = 0x02;

/** Every refusal reason `counters().refused` counts. */
export const REFUSAL_REASONS = Object.freeze([
  'policy', 'origin', 'path', 'per-client', 'killed', 'udp', 'port', 'mail-port', 'invalid-host', 'address', 'streams-per-connection',
  'total', 'per-host',
]);
/** Every reason a live connection or stream is cut. */
export const CUT_REASONS = Object.freeze(['idle', 'bytes-per-connection', 'killed']);

const HIGH_WATER_CHUNKS = 128; // chunks read from a destination and not yet sent to the page: past it the socket is paused
const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_MESSAGE_BYTES = 1024 * 1024;

const WISP_LOG_LEVELS = { debug: 0, info: 1, warn: 2, error: 3, none: 4 };

class RelayRefusal extends Error {
  constructor(reason, code, message) { super(message ?? reason); this.reason = reason; this.code = code; }
}
class StreamGone extends Error {}

/** A host as a Wisp CONNECT names it: an IP literal (brackets allowed around IPv6) or an RFC 1123 name. Else null. */
function normalizeHost(raw) {
  if (typeof raw !== 'string') return null;
  let h = raw.trim();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (parseIp(h)) return h;
  h = h.toLowerCase();
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h.length === 0 || h.length > 253) return null;
  return h.split('.').every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) ? h : null;
}

/**
 * Read the policy file. A file that is missing, unreadable, not JSON or not a valid policy gives a policy that refuses
 * everything, with the reason; it never throws for those.
 * @param {string | undefined} file
 */
export async function loadRelayPolicy(file) {
  if (typeof file !== 'string' || file === '') return { ok: false, source: null, error: 'no policy file was given', policy: refuseAllPolicy('no policy file was given') };
  let text;
  try {
    text = await (await import(FS)).readFile(file, 'utf8');
  } catch (e) {
    const error = e?.code === 'ENOENT' ? `${file}: no such file` : `${file}: cannot be read (${e?.code ?? e?.message ?? e})`;
    return { ok: false, source: file, error, policy: refuseAllPolicy(error) };
  }
  const r = parseRelayPolicy(text);
  if (!r.ok) {
    const error = `${file}: ${r.error}`;
    return { ok: false, source: file, error, policy: refuseAllPolicy(error) };
  }
  return { ok: true, source: file, policy: r.policy };
}

let wispClasses = null;
let wispModule = null;

/** wisp-js's ServerConnection, with the stream-open path replaced by the relay's and the accounting hooked in. */
function connectionClass(wisp) {
  if (wispClasses) return wispClasses;
  const { ServerConnection, ServerStream } = wisp.server;
  class RelayConnection extends ServerConnection {
    constructor(ws, path, options, relay, origin) {
      super(ws, path, options);
      this.relay = relay;
      this.origin = origin;
      this.bytes = 0;
      this.cut = null;
      this.lastActivity = Date.now();
    }

    route_packet(buffer) {
      this.lastActivity = Date.now();
      return super.route_packet(buffer);
    }

    create_stream(streamId, type, hostname, port) {
      this.relay.openStream(this, streamId, type, hostname, port);
    }

    close_stream(streamId, reason = null, sendPacket = true) {
      const stream = this.streams[streamId];
      const done = super.close_stream(streamId, reason, sendPacket); // removes the stream before its first await
      if (stream) this.relay.streamClosed(stream);
      return done;
    }
  }
  wispClasses = { RelayConnection, ServerStream };
  return wispClasses;
}

/** What a destination socket looks like to wisp-js's ServerStream: connect, recv, send, close, pause, resume. */
class RelaySocket {
  constructor(relay, conn, kind, hostname, port) {
    this.relay = relay;
    this.conn = conn;
    this.kind = kind;
    this.hostname = hostname; // wisp-js reads it for logging
    this.port = port;
    this.sock = null;
    this.address = null;
    this.queue = [];
    this.ended = false;
    this.closed = false;
    this.paused = false;
    this.waiter = null;
    this.lastActivity = Date.now();
  }

  touch() {
    this.lastActivity = Date.now();
    this.conn.lastActivity = this.lastActivity;
  }

  wake() {
    const w = this.waiter;
    this.waiter = null;
    w?.();
  }

  /** Resolve once, check every answer, then dial an address that passed (never the name). `ipOverride` from wisp-js is ignored. */
  async connect() {
    const address = await this.relay.resolveDestination(this.hostname);
    if (this.closed) throw new StreamGone();
    this.relay.claimHost(this.stream, address);
    this.address = address;
    const sock = this.kind === TCP ? await this.relay.dialTcp(address, this.port) : await this.relay.dialUdp(address, this.port);
    if (this.closed || this.relay.killed) { destroy(sock); throw new StreamGone(); }
    this.sock = sock;
    this.relay.sockets.add(this);
    this.touch();
    const onData = (d) => {
      const chunk = d instanceof Uint8Array ? d : new Uint8Array(d);
      if (!this.relay.countBytes(this.conn, chunk.byteLength, 'down')) return;
      this.touch();
      this.queue.push(chunk);
      if (this.kind === TCP && !this.paused && this.queue.length >= HIGH_WATER_CHUNKS) { this.paused = true; sock.pause?.(); }
      this.wake();
    };
    const onEnd = () => { this.ended = true; this.relay.sockets.delete(this); this.wake(); };
    sock.on(this.kind === TCP ? 'data' : 'message', onData);
    sock.on(this.kind === TCP ? 'end' : 'close', onEnd);
    sock.on('close', onEnd);
    sock.on('error', () => { /* 'close' follows */ });
  }

  async recv() {
    for (;;) {
      if (this.queue.length) {
        const chunk = this.queue.shift();
        if (this.paused && this.queue.length < HIGH_WATER_CHUNKS / 2) { this.paused = false; this.sock?.resume?.(); }
        return chunk;
      }
      if (this.ended || this.closed) return null;
      await new Promise((r) => { this.waiter = r; });
    }
  }

  async send(data) {
    const sock = this.sock;
    if (!sock || this.closed) return;
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (!this.relay.countBytes(this.conn, bytes.byteLength, 'up')) return;
    this.touch();
    if (this.kind === TCP) {
      if (sock.destroyed) return;
      await new Promise((r) => { sock.write(bytes, () => r()); });
    } else {
      try { sock.send(bytes); } catch { /* closed */ }
    }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.relay.sockets.delete(this);
    const sock = this.sock;
    if (sock) {
      if (this.kind === TCP) {
        sock.end();
        const t = setTimeout(() => sock.destroy(), 2000);
        t.unref?.();
        sock.once('close', () => clearTimeout(t));
      } else {
        try { sock.close(); } catch { /* closed */ }
      }
    }
    this.wake();
  }

  destroy() {
    this.closed = true;
    this.relay.sockets.delete(this);
    if (this.sock) destroy(this.sock);
    this.wake();
  }

  pause() { /* flow control is the queue's: see onData and recv */ }
  resume() { /* see recv */ }
}

function destroy(sock) {
  try { if (typeof sock.destroy === 'function') sock.destroy(); else sock.close(); } catch { /* gone */ }
}

/**
 * @param {object} [options]
 * @param {object | string} [options.policy] a policy document (object or JSON text) or the `policy` of `loadRelayPolicy()`; missing or invalid refuses everything
 * @param {string} [options.policySource] the file it came from, for `describe()`
 * @param {string} [options.host='127.0.0.1'] a loopback address (or `localhost`); anything else is a TypeError
 * @param {number} [options.port=0]
 * @param {string} [options.path='/wisp/']
 * @param {Function} [options.lookup] the resolver (`(name, { family }) => Promise<Array<string | { address }>>`); tests stub it
 * @param {Function} [options.dial] how an already checked address is dialled over TCP: `({ address, port, family }) => Promise<Socket>`
 * @param {Function} [options.dialUdp] the same for UDP (a `connect()`ed dgram socket)
 * @param {number} [options.connectTimeoutMs=10000] the lookup and the connect, together
 * @param {number} [options.maxMessageBytes=1048576] the largest WebSocket message accepted from a page
 * @param {'debug' | 'info' | 'warn' | 'error' | 'none'} [options.wispLogLevel] set wisp-js's (process-wide) log level on `listen()`
 * @param {(event: object) => void} [options.onEvent] told of every refusal, cut, connection and stream
 */
export function createWispRelay(options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('createWispRelay: options must be an object');
  const {
    host: hostOption = '127.0.0.1', port: portOption = 0, path = '/wisp/', lookup, dial, dialUdp, onEvent,
    connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS, maxMessageBytes = DEFAULT_MAX_MESSAGE_BYTES, wispLogLevel, policySource,
  } = options;

  const host = hostOption === 'localhost' ? '127.0.0.1' : hostOption;
  if (typeof host !== 'string' || classifyAddress(host) !== 'loopback') {
    throw new TypeError(`createWispRelay: host must be a loopback address (127.0.0.1, ::1 or localhost), not ${JSON.stringify(hostOption)}: this relay never listens beyond this computer`);
  }
  if (!Number.isInteger(portOption) || portOption < 0 || portOption > 65535) throw new TypeError('createWispRelay: port must be an integer from 0 to 65535');
  if (typeof path !== 'string' || !path.startsWith('/') || !path.endsWith('/')) throw new TypeError("createWispRelay: path must start and end with '/' (default '/wisp/')");
  for (const [name, fn] of [['lookup', lookup], ['dial', dial], ['dialUdp', dialUdp], ['onEvent', onEvent]]) {
    if (fn !== undefined && typeof fn !== 'function') throw new TypeError(`createWispRelay: ${name} must be a function`);
  }
  if (!Number.isFinite(connectTimeoutMs) || connectTimeoutMs <= 0) throw new TypeError('createWispRelay: connectTimeoutMs must be a positive number');
  if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024) throw new TypeError('createWispRelay: maxMessageBytes must be an integer of at least 1024');
  if (wispLogLevel !== undefined && !(wispLogLevel in WISP_LOG_LEVELS)) throw new TypeError(`createWispRelay: wispLogLevel must be one of ${Object.keys(WISP_LOG_LEVELS).join(', ')}`);

  let policy;
  if (options.policy === undefined || options.policy === null) policy = refuseAllPolicy('no policy was given');
  else if (isCompiledRelayPolicy(options.policy)) policy = options.policy;
  else {
    const r = parseRelayPolicy(options.policy);
    policy = r.ok ? r.policy : refuseAllPolicy(r.error);
  }
  const caps = policy.caps;

  const counters = {
    streamsOpened: 0,
    bytesUp: 0,
    bytesDown: 0,
    failed: 0,
    refused: Object.fromEntries(REFUSAL_REASONS.map((r) => [r, 0])),
    cut: Object.fromEntries(CUT_REASONS.map((r) => [r, 0])),
  };
  const conns = new Set();
  const openStreams = new Set();
  const perHost = new Map();
  const perClient = new Map();
  let server = null;
  let wss = null;
  let sweepTimer = null;
  let url = null;
  let listening = null;
  let killing = null;

  const emit = (event) => {
    if (!onEvent) return;
    try { onEvent(Object.freeze(event)); } catch { /* an observer's error is not the relay's */ }
  };
  const refused = (reason, detail = {}) => {
    counters.refused[reason]++;
    emit({ type: 'refused', reason, ...detail });
  };

  const relay = {
    sockets: new Set(),
    get killed() { return killing !== null; },

    async resolveDestination(name) {
      try {
        const permitted = await resolveChecked(name, { lookup, timeoutMs: connectTimeoutMs });
        return permitted[0].address;
      } catch (e) {
        if (e instanceof AddressGuardError && e.code === 'ADDRESS_REFUSED') {
          throw new RelayRefusal('address', WISP_CLOSE.hostBlocked, e.refused?.map((r) => `${r.address} (${r.class})`).join(', '));
        }
        throw e;
      }
    },

    claimHost(stream, address) {
      const key = address.toLowerCase();
      const n = perHost.get(key) ?? 0;
      if (n >= caps.perHost) throw new RelayRefusal('per-host', WISP_CLOSE.throttled, key);
      perHost.set(key, n + 1);
      stream.relayHost = key;
    },

    async dialTcp(address, port) {
      if (dial) return dial({ address, port, family: parseIp(address).v });
      return (await dialChecked(address, port, { timeoutMs: connectTimeoutMs })).socket;
    },

    async dialUdp(address, port) {
      if (dialUdp) return dialUdp({ address, port, family: parseIp(address).v });
      return (await dialUdpChecked(address, port, { timeoutMs: connectTimeoutMs })).socket;
    },

    /** Count `n` bytes on `conn`; false (and the connection is cut) if that would pass `bytesPerConnection`. */
    countBytes(conn, n, direction) {
      if (conn.cut) return false;
      if (conn.bytes + n > caps.bytesPerConnection) { cutConnection(conn, 'bytes-per-connection', 1008); return false; }
      conn.bytes += n;
      if (direction === 'up') counters.bytesUp += n; else counters.bytesDown += n;
      return true;
    },

    openStream(conn, streamId, type, hostname, port) {
      const detail = { origin: conn.origin, host: hostname, port, stream: type === UDP ? 'udp' : 'tcp' };
      const refuse = (reason, code) => {
        refused(reason, detail);
        conn.send_close_packet(streamId, code).catch(() => {});
      };
      if (killing || conn.cut) return refuse('killed', WISP_CLOSE.throttled);
      if (type === UDP && !policy.udp) return refuse('udp', WISP_CLOSE.hostBlocked);
      if (type !== TCP && type !== UDP) return refuse('invalid-host', WISP_CLOSE.invalidInfo);
      if (MAIL_PORTS.includes(port)) return refuse('mail-port', WISP_CLOSE.hostBlocked);
      if (!policy.ports.includes(port)) return refuse('port', WISP_CLOSE.hostBlocked);
      const name = normalizeHost(hostname);
      if (!name) return refuse('invalid-host', WISP_CLOSE.invalidInfo);
      if (Object.keys(conn.streams).length >= caps.streamsPerConnection) return refuse('streams-per-connection', WISP_CLOSE.throttled);
      if (openStreams.size >= caps.total) return refuse('total', WISP_CLOSE.throttled);

      const { ServerStream } = wispClasses;
      const socket = new RelaySocket(relay, conn, type, name, port);
      const stream = new ServerStream(conn, streamId, type, socket);
      socket.stream = stream;
      conn.streams[streamId] = stream;
      openStreams.add(stream);
      counters.streamsOpened++;
      (async () => {
        try {
          await stream.setup(null);
          emit({ type: 'stream', ...detail, address: socket.address });
        } catch (e) {
          if (conn.streams[streamId] !== stream) { socket.destroy(); return; } // closed meanwhile: nothing to say
          let code;
          if (e instanceof RelayRefusal) {
            refused(e.reason, { ...detail, address: socket.address ?? undefined, why: e.message });
            code = e.code;
          } else {
            counters.failed++;
            code = e?.code === 'NAME_NOT_FOUND' ? WISP_CLOSE.unreachable
              : e?.code === 'CONNECTION_REFUSED' ? WISP_CLOSE.connRefused
                : e?.code === 'TIMEOUT' ? WISP_CLOSE.noResponse
                  : WISP_CLOSE.unreachable;
            emit({ type: 'failed', ...detail, why: String(e?.code ?? e?.message ?? e) });
          }
          socket.destroy();
          conn.close_stream(streamId, code).catch(() => {});
        }
      })();
    },

    streamClosed(stream) {
      if (stream.relayDone) return;
      stream.relayDone = true;
      openStreams.delete(stream);
      if (stream.relayHost) {
        const n = (perHost.get(stream.relayHost) ?? 1) - 1;
        if (n <= 0) perHost.delete(stream.relayHost); else perHost.set(stream.relayHost, n);
      }
    },
  };

  function cutConnection(conn, reason, code = 1000) {
    if (conn.cut) return;
    conn.cut = reason;
    counters.cut[reason]++;
    emit({ type: 'cut', reason, origin: conn.origin });
    for (const stream of Object.values(conn.streams)) stream.socket?.destroy?.();
    const ws = conn.ws.ws;
    try { ws.close(code, reason); } catch { /* gone */ }
    const t = setTimeout(() => { try { ws.terminate(); } catch { /* gone */ } }, 1000);
    t.unref?.();
  }

  function sweep() {
    const now = Date.now();
    for (const conn of conns) {
      if (conn.cut) continue;
      for (const [id, stream] of Object.entries(conn.streams)) {
        if (now - (stream.socket?.lastActivity ?? now) > caps.idleTimeout) {
          counters.cut.idle++;
          conn.lastActivity = now; // the connection's own idle clock starts when its last stream is cut, so the CLOSE is sent first
          emit({ type: 'cut', reason: 'idle', origin: conn.origin, host: stream.socket?.hostname, port: stream.socket?.port });
          conn.close_stream(id, WISP_CLOSE.transferTimeout).catch(() => {});
        }
      }
      if (Object.keys(conn.streams).length === 0 && now - conn.lastActivity > caps.idleTimeout) cutConnection(conn, 'idle', 1000);
    }
  }

  async function serve(ws, origin, version) {
    // No await before conn.setup(): it installs the message handler, and a message that came before it would be lost.
    const { RelayConnection } = wispClasses;
    const extensions = version === 2 && policy.udp ? [new wispModule.extensions.UDPExtension({ server_config: {} })] : [];
    const conn = new RelayConnection(ws, path, { wisp_version: version, wisp_extensions: extensions }, relay, origin);
    conns.add(conn);
    emit({ type: 'connection', origin, version });
    try {
      await conn.setup();
      await conn.run();
    } catch { /* a failed handshake: the socket is closed below */ } finally {
      conns.delete(conn);
      for (const id of Object.keys(conn.streams)) conn.close_stream(id).catch(() => {});
      const n = (perClient.get(origin) ?? 1) - 1;
      if (n <= 0) perClient.delete(origin); else perClient.set(origin, n);
      try { ws.terminate(); } catch { /* gone */ }
    }
  }

  async function listen() {
    if (killing) throw new Error('this relay was killed; create a new one');
    if (listening) return listening;
    listening = (async () => {
      let wisp; let WebSocketServer;
      try {
        wisp = await import(WISP_SERVER);
        ({ WebSocketServer } = await import(WS));
      } catch (e) {
        throw new Error('the Wisp relay needs the optional packages @mercuryworkshop/wisp-js and ws (npm install @mercuryworkshop/wisp-js ws)', { cause: e });
      }
      wispModule = wisp;
      connectionClass(wisp);
      if (wispLogLevel !== undefined) wisp.logging.set_level(WISP_LOG_LEVELS[wispLogLevel]);
      const http = await import(HTTP);
      wss = new WebSocketServer({ noServer: true, maxPayload: maxMessageBytes });
      server = http.createServer();
      server.on('request', (_req, res) => { res.statusCode = 426; res.setHeader('Connection', 'close'); res.end('Wisp over WebSocket only\n'); });
      server.on('upgrade', (req, sock, head) => {
        const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
        const reject = (status, text, reason) => {
          refused(reason, { origin });
          try { sock.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); } catch { /* gone */ }
          sock.destroy();
        };
        if (killing) return reject(503, 'Service Unavailable', 'killed');
        let pathname;
        try { pathname = new URL(req.url, 'http://relay').pathname; } catch { return reject(400, 'Bad Request', 'path'); }
        if (pathname !== path) return reject(404, 'Not Found', 'path');
        if (policy.refuseAll) return reject(403, 'Forbidden', 'policy');
        if (!origin || !policy.allowedOrigins.includes(origin)) return reject(403, 'Forbidden', 'origin');
        const n = perClient.get(origin) ?? 0;
        if (n >= caps.perClient) return reject(429, 'Too Many Requests', 'per-client');
        perClient.set(origin, n + 1);
        const version = req.headers['sec-websocket-protocol'] ? 2 : 1; // as wisp-js's own router decides
        wss.handleUpgrade(req, sock, head, (ws) => {
          ws.binaryType = 'arraybuffer';
          serve(ws, origin, version);
        });
      });
      server.on('clientError', (_e, sock) => sock.destroy());
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(portOption, host, () => { server.off('error', reject); resolve(); });
      });
      const addr = server.address();
      if (classifyAddress(addr.address) !== 'loopback') { // cannot happen with a loopback host; refuse to run if it ever does
        server.close();
        throw new Error(`refusing to run: bound to ${addr.address}, which is not loopback`);
      }
      const shown = addr.family === 'IPv6' || addr.address.includes(':') ? `[${addr.address}]` : addr.address;
      url = `ws://${shown}:${addr.port}${path}`;
      sweepTimer = setInterval(sweep, Math.max(10, Math.min(1000, Math.floor(caps.idleTimeout / 4))));
      sweepTimer.unref?.();
      return { url, port: addr.port, address: addr.address };
    })();
    try { return await listening; } catch (e) { listening = null; throw e; }
  }

  /** The kill switch: refuse everything from now on, cut every connection and destination socket at once, stop listening. */
  function kill(reason = 'killed') {
    if (killing) return killing;
    killing = (async () => {
      clearInterval(sweepTimer);
      for (const s of [...relay.sockets]) s.destroy();
      for (const conn of conns) {
        if (!conn.cut) { conn.cut = 'killed'; counters.cut.killed++; emit({ type: 'cut', reason: 'killed', origin: conn.origin, why: reason }); }
        try { conn.ws.ws.terminate(); } catch { /* gone */ }
      }
      if (wss) { for (const c of wss.clients) c.terminate(); await new Promise((r) => wss.close(() => r())); }
      if (server) {
        await new Promise((r) => { server.close(() => r()); server.closeAllConnections?.(); });
      }
    })();
    return killing;
  }

  return {
    listen,
    kill,
    close: () => kill('closed'),
    get url() { return url; },
    get policy() { return policy; },
    get listening() { return url !== null && killing === null; },
    get killed() { return killing !== null; },
    describe: () => describeRelayPolicy(policy, { url: url ?? undefined, source: policySource }),
    counters: () => ({
      connections: conns.size,
      streams: openStreams.size,
      streamsOpened: counters.streamsOpened,
      bytesUp: counters.bytesUp,
      bytesDown: counters.bytesDown,
      failed: counters.failed,
      refused: { ...counters.refused },
      cut: { ...counters.cut },
      killed: killing !== null,
    }),
  };
}
