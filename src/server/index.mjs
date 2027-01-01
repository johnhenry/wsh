/**
 * `@johnhenry/wsh/server` -- a Node host for the wsh-v1 protocol, built on the
 * same primitives the client is. Node-only (`ws`, `node:child_process`,
 * `node:fs`); the package root stays browser-safe and never imports this.
 *
 * Everything that grants a client access to the machine -- `exec`, `pty`,
 * `fs` -- is OFF unless you pass it, and with no `auth` every connection is
 * refused.
 */

import { buildAuthorizer, parseAuthorizedKeys, parseAuthorizedKeyEntries, authMethods, FailureLimiter } from './auth.mjs';
import { loadHostKey } from './host-key.mjs';
import { assertEd25519HostKey } from '../host-key.mjs';
import { loginPeerKey } from '../address-class.mjs';
import { buildBackends } from './backends.mjs';
import { SessionRegistry } from './sessions.mjs';
import { RelayHub } from './relay.mjs';
import { startWebTransport } from './webtransport.mjs';
import { createConnectionFactory, STREAM_ANNOUNCE, DEFAULT_SEAL_TIMEOUT_MS, assertSealTimeoutMs, DEFAULT_LOGIN_TIMEOUT_MS, assertLoginTimeoutMs, MAX_LOGIN_BYTES } from './connection.mjs';
import { validateOnShare } from '../shares.mjs';
import { validateOnRefused } from '../refusal.mjs';
import { normalizeGateway, createGatewaySession } from './gateway.mjs';
import { createRpcHost, mcpServerAdapter } from './rpc.mjs';
import { bindSocket } from './socket.mjs';
import { resolveUsernamePattern } from './username.mjs';
import { warnUnknownOptions } from './known-options.mjs';
import { limitPongs } from '../wisp/replies.mjs';
import { TLS_EXPORTER_LABEL, TLS_EXPORTER_LENGTH, CHANNEL_BINDING_KINDS } from '../channel-binding.mjs';

export { parseAuthorizedKeys, parseAuthorizedKeyEntries, STREAM_ANNOUNCE, mcpServerAdapter };
export { createReverseHost } from './reverse-host.mjs';
export { generateSelfSignedCertificate } from './self-signed.mjs';
export { hashPassword, verifyPassword, passwordVerifier } from './password.mjs';

/** The TLS exporter of a `wss://` connection as a channel binding (#119); null on a plain socket or a TLS-terminating proxy hop. */
function tlsChannelBinding(socket) {
  try {
    if (!socket || socket.encrypted !== true || typeof socket.exportKeyingMaterial !== 'function') return null;
    const out = socket.exportKeyingMaterial(TLS_EXPORTER_LENGTH, TLS_EXPORTER_LABEL);
    return out?.length === TLS_EXPORTER_LENGTH ? { 'tls-exporter': [new Uint8Array(out.buffer, out.byteOffset, out.byteLength).slice()] } : null;
  } catch { return null; }
}

/** Bytes a socket may hold before the host waits for it: a peer can grant room without end and still read nothing. */
const MAX_SOCKET_BYTES = 1024 * 1024;

/** When TCP begins to ask whether an idle client is still there: the usual setting of a system, as for `sshd`. */
const KEEPALIVE_MS = 2 * 60 * 60 * 1000;

/** Pending while more than `MAX_SOCKET_BYTES` wait in the socket; undefined when they do not. */
function drainedSocket(ws, socket) {
  let pending = null;
  return () => {
    if (ws.readyState !== 1 || ws.bufferedAmount <= MAX_SOCKET_BYTES) return undefined;
    pending ??= new Promise((resolve) => {
      const done = () => { socket.off('drain', done); ws.off('close', done); pending = null; resolve(); };
      socket.on('drain', done);
      ws.on('close', done);
    });
    return pending;
  };
}

/**
 * @param {object} [options]
 * @param {string} [options.host='127.0.0.1']
 * @param {number} [options.port=0] - 0 picks a free port; read it back from `address()`.
 * @param {object | Function} [options.auth] - See `buildAuthorizer`. Omitted = refuse everyone.
 * @param {true | object | Function} [options.exec] - `true` (shell via child_process),
 *   `{ cwd, env, shell, timeoutMs, clientEnv }`, or a custom `run(command, io)` function.
 * @param {{ spawn: Function, shell?: string, cwd?: string, env?: object }} [options.pty]
 * @param {{ root: string, readOnly?: boolean, maxFileBytes?: number }} [options.fs]
 * @param {{ tools?: object[] | object, client?: object, authorize?: Function, maxConcurrent?: number, timeoutMs?: number }} [options.mcp]
 *   MCP tools served over `McpDiscover` / `McpCall`: `tools` (`{ name, description, inputSchema, call(args, { user, signal }) }`),
 *   and/or `client` (an `@modelcontextprotocol/sdk` Client to proxy). Off unless given.
 * @param {{ port?: number, host?: string, path?: string, cert?: string, privKey?: string, selfSigned?: boolean | object, secret?: string }} [options.webTransport]
 *   Also listen for WebTransport (HTTP/3 over UDP) clients, with the same auth and features as the WebSocket
 *   listener. `cert` / `privKey` are PEM; `selfSigned: true` makes a 13-day ECDSA P-256 certificate and exposes its
 *   SHA-256 through `webTransport()` / `certificateHashes()` for the client's `serverCertificateHashes`, and rotates it
 *   before it expires (`rotateCertificate()`). Needs the optional peers
 *   `@fails-components/webtransport` and `@fails-components/webtransport-transport-http3-quiche`. Off unless given.
 * @param {{ canRegister?: Function, canConnect?: Function, maxPeers?: number, maxOperatorsPerPeer?: number, connectTimeoutMs?: number }} [options.relay]
 *   Act as a relay: peers register (`ReverseRegister`, a signed record), operators list and connect to them
 *   (`ReverseList` / `ReverseConnect`) and traffic is carried between them as `RelayForward`. Default deny:
 *   `canRegister(who, record)` and `canConnect(from, to)` must both be given and return true. See `createReverseHost`.
 *   One operator per peer unless `maxOperatorsPerPeer` is raised -- and then only for peers that state
 *   `relay-multi-operator` (`createReverseHost({ maxOperators })`).
 * @param {true | { detachTtlMs?: number, maxDetached?: number, ringBytes?: number, sessionSecret?: string | Uint8Array }} [options.sessions]
 *   Keep pty/exec sessions alive across disconnects so a client can `resumeSession()` / `attachSession()`
 *   them: a per-server registry, a ring buffer of the newest `ringBytes` (default 1 MiB) of output, and
 *   `detachTtlMs` (default 300000; 0 = kill on disconnect) / `maxDetached` (default 16) bounds. Off unless given.
 * @param {Record<string, true | object | Function>} [options.rpc] - Typed RPC channels (wsh #85): `{ [protocol]: handler }`.
 *   Built-ins: `'wsh-host': true`, `'wsh-fs': true` (confined by `fs`) or `{ root, readOnly?, maxFileBytes? }`; anything else is a
 *   function `(channel, ctx) => void` run per opened channel -- e.g. `mcp: mcpServerAdapter(server)`. Each protocol is
 *   advertised as `rpc-protocol:<name>`. Off unless given.
 * @param {number} [options.rpcMaxMessageBytes=1048576] - Largest single rpc message (advertised as `rpc-max-message:<n>`).
 * @param {number} [options.rpcMaxInflight=64] - Concurrent requests per rpc channel before `-32002`.
 * @param {string | Uint8Array} [options.sessionSecret] - Alias for `sessions.sessionSecret`.
 * @param {true | { file: string } | CryptoKeyPair} [options.hostKey] - The server's own Ed25519
 *   identity, advertised (with proof of possession) so clients can pin it. See `src/host-key.mjs`.
 * @param {object} [options.auth.rateLimit] - Password-failure throttle: `{ maxFailures=5, windowMs=60000,
 *   lockoutMs=60000, failureDelayMs=250, key(info) }` (`key` defaults to the peer address; for IPv6, its /64).
 * @param {{ cert: string | Buffer, key: string | Buffer, ca?: string | Buffer, passphrase?: string }} [options.tls] - Serve the
 *   WebSocket listener over TLS (`wss://`) on the same port: the options of `https.createServer`. Off (plain `ws://`) unless given.
 *   The WebTransport listener has its own certificate (`webTransport.cert` / `selfSigned`).
 * @param {Record<string, (msg: object, ctx: { username: string, fingerprint: string | null, send: Function }) => unknown>} [options.extensions]
 *   Handlers for application-defined messages: a control message whose `type` is a *string* (every protocol message
 *   has a numeric type, so these cannot collide) from an authenticated connection is passed to `extensions[type]`.
 *   A handler that throws is logged and ignored. Off unless given.
 * @param {{ allow: string[], maxConnections?: number, connectTimeoutMs?: number, socks?: string | { host: string, port: number } }} [options.gateway]
 *   Answer the gateway opcodes (OpenTcp, ResolveDns, GatewayData/Close): the client opens TCP connections and resolves
 *   names from this host. Default deny: a destination must match `allow` (`"*"`, `"host"`, `"host:port"`). `socks` dials
 *   through a SOCKS5 proxy (Tor) with the name unresolved. UDP (`udp`: bounds, WebTransport datagrams) and TCP reverse tunnels (`reverse`, off unless given) are served. Off unless given. See `gateway.mjs`.
 * @param {Record<string, { description?: string, authorize?: Function, exec?: true | object | Function, pty?: object, fs?: object, endpoints?: object }>} [options.targets]
 *   Execution targets (#121): the host fronts several (containers, VMs, workers, sandboxes), each with its own `exec`, `pty`,
 *   `fs` and `endpoints` (the same forms as the host's own) and an `authorize(who, { target, kind })` (`kind`: `exec`, `pty`,
 *   `file`, `endpoint`, `list`) deciding who may use it; a client names one in `Open`, `FileOp` or `OpenEndpoint` and lists
 *   what it may use with `ListTargets`. Off unless given (the host then advertises no `targets` and refuses a request that
 *   names one). A refused target and one that does not exist look the same to the client.
 * @param {boolean} [options.requireTarget=false] - With `targets`: an `Open`, `FileOp` or `OpenEndpoint` that names no target is
 *   refused, so nothing runs on the host itself (`kind: 'rpc'` channels, which are not per target, are refused too). Does NOT
 *   cover the gateway (`OpenTcp`, `OpenUnix`, ...), MCP, or `Attach` to a session already open.
 * @param {number} [options.bindTimeoutMs=3000]
 * @param {number} [options.connectionTtlMs=0] - End every authenticated connection this long after login (0 = never).
 *   Advertised as `AuthOk.ttl` in whole seconds, rounded up; the client reads it as `client.authTtl`.
 * @param {false | 'offer' | 'require'} [options.sealSession=false] - #155: seal a session end to end when the client asks (`e2e-session`); see
 *   `createMemoryHost`. Offered on connections accepted with `dataStreams: false` (a socket handed to `server.accept`); a
 *   byte-stream connection with QMux data streams is not sealed.
 * @param {number} [options.sealTimeoutMs=30000] - #244: with `sealSession: 'require'`, how long after login the session may stay
 *   unsealed; then the host reports `seal-timeout` (`onRefused`), says so in an `Error` and closes the connection. 0 = no deadline.
 * @param {number} [options.loginTimeoutMs=60000] - #248: how long a connection may take, from the moment this server accepts it (the WebSocket upgrade
 *   has already completed), to complete its login (Hello and Auth); then the host reports `login-timeout` (`onRefused`), says so in an `AuthFail` and
 *   closes the connection. 0 = no deadline.
 * @param {(who: { username: string | null, fingerprint: string | null }) => void} [options.onSealed] - #240: called once per connection when
 *   its session has been sealed (after login). With `sealSession: 'require'`, `auth` runs BEFORE the client says whether it will seal (the key
 *   exchange follows the login), and is told `who.sealRequired: true`; count and audit here, not in `auth`.
 * @param {boolean | string[]} [options.requireChannelBinding=false] - Accept a key login only when its signature is bound to
 *   this connection (#119): `true` needs any binding kind, an array names kinds that must all be bound (`host` needs
 *   `hostKey`; `tls-exporter` needs `wss://` served by this process, not a TLS-terminating proxy; `cert-hash` needs
 *   WebTransport with `selfSigned`). Clients older than 0.36 cannot satisfy it. Off by default.
 * @param {(name: string, fs: object, who: { username: string | null, fingerprint: string | null }) => void | Promise<void>} [options.onShare]
 *   Folders of the operator's machine (`wsh --share`, #159), once per share, as an object of async file operations to mount;
 *   listing it makes the host state the `shares` feature. As for `createMemoryHost`.
 * @param {(refusal: { reason: string, who: { username?: string, fingerprint?: string, address?: string }, detail: string }) => void} [options.onRefused]
 *   Called once per connection this host turned away, with a stable `reason` code (`REFUSAL_REASONS`, from
 *   `@johnhenry/wsh/host`), what is known of `who` and a human `detail`. As for `createMemoryHost`.
 * @param {(line: string) => void} [options.onLog]
 * @returns {{ listen(): Promise<{address: string, port: number}>, accept(socket: object, options?: object): Promise<{ close(): void }>, close(): Promise<void>, address(): ({address: string, port: number} | null) }}
 */
export function createWshServer(options = {}) {
  const {
    host = '127.0.0.1', port = 0, tls, auth, exec, pty, fs, hostKey, mcp, rpc, rpcMaxMessageBytes, rpcMaxInflight, sessions, sessionSecret, relay, extensions, gateway, webTransport, bindTimeoutMs = 3000, connectionTtlMs = 0, sealTimeoutMs = DEFAULT_SEAL_TIMEOUT_MS, loginTimeoutMs = DEFAULT_LOGIN_TIMEOUT_MS, requireChannelBinding = false, sealSession = false, onSealed, onLog = () => {},
    onShare, onRefused, targets, requireTarget, usernamePattern,
  } = options;
  warnUnknownOptions(options);
  resolveUsernamePattern(usernamePattern, 'createWshServer');
  validateOnShare(onShare, 'createWshServer');
  validateOnRefused(onRefused, 'createWshServer');
  if (sealSession !== false && sealSession !== 'offer' && sealSession !== 'require') throw new TypeError("createWshServer: sealSession must be false, 'offer' or 'require'");
  if (onSealed !== undefined && typeof onSealed !== 'function') throw new TypeError('createWshServer: onSealed must be a function');
  if (hostKey !== undefined && hostKey !== null && hostKey !== false) assertEd25519HostKey(hostKey, 'createWshServer: hostKey');
  if (sealSession && !hostKey) throw new TypeError('createWshServer: sealSession needs a hostKey (the host signs its half of the key exchange with it)');
  if (requireChannelBinding !== false && requireChannelBinding !== true && !(Array.isArray(requireChannelBinding) && requireChannelBinding.every((k) => CHANNEL_BINDING_KINDS.includes(k)))) {
    throw new TypeError(`createWshServer: requireChannelBinding must be true, false or an array of kinds (${CHANNEL_BINDING_KINDS.join(', ')})`);
  }
  assertSealTimeoutMs(sealTimeoutMs, 'createWshServer');
  assertLoginTimeoutMs(loginTimeoutMs, 'createWshServer');
  if (!Number.isFinite(connectionTtlMs) || connectionTtlMs < 0) throw new TypeError('createWshServer: connectionTtlMs must be a non-negative number of milliseconds (0 = no limit)');
  let wss = null;
  let httpsServer = null;
  let bound = null;

  const { execRunner, execOptions, pty: ptyConfig, files, mcp: mcpHost, targets: targetTable, requireTarget: mustHaveTarget } = buildBackends({ exec, pty, fs, mcp, targets, requireTarget });
  const methods = authMethods(auth);
  const rl = auth?.rateLimit ?? {};
  const rateLimit = {
    limiter: new FailureLimiter(rl),
    key: typeof rl.key === 'function' ? rl.key : ({ address }) => loginPeerKey(address) || 'unknown',
    failureDelayMs: rl.failureDelayMs ?? 250,
  };
  if (relay && relay.maxOperatorsPerPeer !== undefined && (!Number.isSafeInteger(relay.maxOperatorsPerPeer) || relay.maxOperatorsPerPeer < 1)) {
    throw new TypeError('createWshServer: relay.maxOperatorsPerPeer must be a positive integer');
  }
  if (relay && relay.carryGateway !== undefined && typeof relay.carryGateway !== 'boolean') throw new TypeError('createWshServer: relay.carryGateway must be a boolean');
  const rpcHost = rpc ? createRpcHost(rpc, { files, maxMessageBytes: rpcMaxMessageBytes, maxInflight: rpcMaxInflight }) : null;
  let host_ = null;
  let registry = null;
  let hub = null;
  let wt = null;
  let gatewayCfg = gateway === undefined ? null : normalizeGateway(gateway);
  // A target's own named endpoints (#121) are served by the gateway session even when the host has no gateway of its own:
  // an endpoints-only one (no TCP, DNS or unix sockets), which advertises `gateway-endpoints`.
  if (targetTable && [...targetTable.values()].some((t) => t.endpoints)) gatewayCfg = { ...(gatewayCfg ?? normalizeGateway({ tcp: false })), targetEndpoints: true };
  const sessionOptions = sessions ? (sessions === true ? {} : sessions) : null;

  /** Sockets handed to `accept()` that are still open. */
  const accepted = new Set();
  /** The connection factory, built once on first use (`listen()` or `accept()`) and torn down by `close()`. */
  let ready = null;

  function start() {
    ready ??= (async () => {
      const authorize = await buildAuthorizer(auth, { log: onLog });
      host_ = hostKey ? await loadHostKey(hostKey) : null;
      if (sessionOptions) {
        const secret = sessionOptions.sessionSecret ?? sessionSecret;
        registry = new SessionRegistry({
          secret: secret === undefined ? undefined : Buffer.from(secret),
          detachTtlMs: sessionOptions.detachTtlMs,
          maxDetached: sessionOptions.maxDetached,
          ringBytes: sessionOptions.ringBytes,
          log: onLog,
        });
      }
      if (relay) hub = new RelayHub({ ...relay, log: onLog });
      if (extensions !== undefined && (extensions === null || typeof extensions !== 'object')) throw new TypeError('createWshServer: extensions must be an object of handlers');
      return createConnectionFactory({
        authorize, execRunner, execOptions, pty: ptyConfig, files, bindTimeoutMs, connectionTtlMs, requireChannelBinding, sealSession, sealTimeoutMs, loginTimeoutMs, log: onLog,
        methods, hostKey: host_, rateLimit, extensions, mcp: mcpHost, rpc: rpcHost, gateway: gatewayCfg, createGatewaySession, sessions: registry, relay: hub,
        onShare, onRefused, onSealed, targets: targetTable, requireTarget: mustHaveTarget, usernamePattern,
      });
    })();
    ready.catch(() => { ready = null; });
    return ready;
  }

  return {
    async listen() {
      if (wss) throw new Error('createWshServer: already listening');
      let WebSocketServer;
      try {
        ({ WebSocketServer } = await import('ws'));
      } catch (err) {
        throw new Error('@johnhenry/wsh/server needs the "ws" package: npm install ws', { cause: err });
      }
      const attach = await start();

      if (tls) {
        const { createServer } = await import('node:https');
        httpsServer = createServer(tls);
        wss = new WebSocketServer({ server: httpsServer });
      } else {
        wss = new WebSocketServer({ host, port });
      }
      wss.on('connection', (ws, req) => {
        const conn = attach({
          send: (b) => { if (ws.readyState === 1) ws.send(b); },
          remote: { address: req?.socket?.remoteAddress, headers: req?.headers ?? {} },
          closeTransport: (reason) => (reason ? ws.close(1008, reason) : ws.close(1000)),
          drained: drainedSocket(ws, req.socket),
          channelBinding: tlsChannelBinding(req?.socket),
        });
        ws.on('message', (d) => {
          const buf = Array.isArray(d) ? Buffer.concat(d) : Buffer.isBuffer(d) ? d : Buffer.from(d);
          conn.receive(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength));
        });
        ws.on('close', () => conn.close());
        // `ws` keeps a message until all of it is here (up to 100 MiB): before the login, count what comes in as it comes in.
        const sock = req.socket;
        sock.setKeepAlive(true, KEEPALIVE_MS); // a client that is gone without a word does not stay for good
        let early = 0;
        const count = (d) => {
          if (conn.loggedIn) { sock.off('data', count); return; }
          early += d.length;
          if (early > 2 * MAX_LOGIN_BYTES) { sock.off('data', count); ws.terminate(); }
        };
        sock.on('data', count);
        limitPongs(ws, () => ws.terminate());
        ws.on('error', () => {});
      });
      await new Promise((resolve, reject) => {
        if (httpsServer) {
          httpsServer.once('error', reject);
          httpsServer.listen(port, host, () => { httpsServer.off('error', reject); resolve(); });
        } else {
          wss.once('listening', resolve);
          wss.once('error', reject);
        }
      });
      const a = (httpsServer ?? wss).address();
      bound = { address: a.address, port: a.port };
      if (webTransport) {
        try {
          wt = await startWebTransport({ options: webTransport, host, attach, log: onLog });
        } catch (err) {
          await this.close();
          throw err;
        }
      }
      return bound;
    },

    /**
     * Serve a pre-upgraded transport: an already-accepted WebSocket-like duplex (see `socket.mjs`) that the embedder's
     * own HTTP server, Worker or test upgraded. Same auth, features and session registry as `listen()`'s connections, and
     * no listener of this server's own is needed -- `accept()` works without `listen()`, and with both.
     * `remote: { address, headers }` is what the embedder knows of the peer (`address` keys the password-failure throttle).
     * `close()` drops every accepted socket. Resolves once the connection is attached.
     *
     * @param {object} socket - `send`, `close`, `readyState`, and `on` or `addEventListener`
     * @param {{ remote?: { address?: string, headers?: object } }} [options]
     * @returns {Promise<{ close(): void }>}
     */
    async accept(socket, options = {}) {
      const handle = await bindSocket(socket, start(), options);
      const entry = { socket, handle };
      accepted.add(entry);
      const forget = () => accepted.delete(entry);
      if (typeof socket.addEventListener === 'function') socket.addEventListener('close', forget);
      else socket.on('close', forget);
      return handle;
    },

    async close() {
      for (const entry of [...accepted]) entry.handle.close();
      accepted.clear();
      const server = wss;
      wss = null;
      bound = null;
      if (server) {
        for (const client of server.clients) client.terminate();
        await wt?.close();
        wt = null;
        await new Promise((resolve) => server.close(resolve));
        if (httpsServer) { const h = httpsServer; httpsServer = null; await new Promise((resolve) => h.close(resolve)); }
      }
      registry?.closeAll();
      registry = null;
      hub?.closeAll();
      hub = null;
      ready = null;
    },

    address() {
      return bound;
    },

    /**
     * The WebTransport listener, or `null` (not configured, or `listen()` has not resolved). `certificateHash` is
     * the SHA-256 of a `selfSigned` certificate, for the client's `serverCertificateHashes`; `null` for your own.
     */
    webTransport() {
      if (!wt) return null;
      return {
        port: wt.port, host: wt.host, path: wt.path, url: `https://${wt.host.includes(':') ? `[${wt.host}]` : wt.host}:${wt.port}${wt.path}`,
        certificateHash: wt.certificateHash, certificateHashHex: wt.certificateHashHex, notAfter: wt.notAfter,
        certificateHashes: () => wt.certificateHashes(), certificates: () => wt.certificates(), rotateCertificate: (o) => wt.rotateCertificate(o),
      };
    },

    /**
     * The `serverCertificateHashes` a WebTransport client should pin right now: the `selfSigned` certificate being
     * presented and, during a rotation's overlap window, the next one too. `[]` with no WebTransport listener or
     * with a certificate you supplied.
     */
    certificateHashes() {
      return wt ? wt.certificateHashes() : [];
    },

    /**
     * Start rotating the `selfSigned` WebTransport certificate: generate the next one and publish its hash in
     * `certificateHashes()` now; it is switched to shortly before the current one expires (this happens by itself
     * unless `selfSigned: { rotate: false }`). `{ activate: true }` switches immediately, ending live sessions.
     */
    rotateCertificate(options) {
      if (!wt) return Promise.reject(new Error('rotateCertificate: there is no WebTransport listener (configure `webTransport` and `listen()`)'));
      return wt.rotateCertificate(options);
    },

    /** Counters of the gateway's UDP flows and reverse listeners (drops by cause, oversize handling), or `null` without a gateway. */
    gatewayStats() {
      return gatewayCfg ? JSON.parse(JSON.stringify(gatewayCfg.stats)) : null;
    },

    /** Fingerprints of the peers currently registered with this relay (`[]` when it is not one). */
    peerFingerprints() {
      return hub ? hub.peerFingerprints() : [];
    },

    /** The advertised host identity (`null` until `listen()` resolves, or with no `hostKey`). */
    hostKey() {
      return host_ ? { fingerprint: host_.fingerprint, publicKey: host_.publicKey, openssh: host_.openssh } : null;
    },
  };
}
