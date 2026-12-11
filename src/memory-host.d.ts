import type { WshClient, RpcChannel } from './index.js';
import type { WshSigner } from './index.js';
import type { WshFileBackend, WshHostKeyOption, WshOnShare, WshOnRefused } from './host.js';
import type {
  WshServerAuthOptions, WshServerPrincipal, WshServerMcpOptions, WshExecRunner, WshServerOptions, WshServerPtyOptions, WshClientEnv,
  WshAcceptableSocket, WshAcceptOptions, WshGatewayEndpointHandler as WshMemoryEndpointHandler,
} from './server/index.js';

export interface WshMemorySessionsOptions {
  /** How long a session nobody is attached to keeps running (default 300000; 0 = kill at once). */
  detachTtlMs?: number;
  /** Unattended sessions kept at once (default 16); beyond that the longest-detached is killed. */
  maxDetached?: number;
  /** Output history kept per session, i.e. what a resume can replay (default 1048576 bytes). */
  ringBytes?: number;
}

/** What an rpc handler is told about its channel. */
export interface WshMemoryRpcContext {
  protocol: string;
  channelId: number;
  user: string | null;
  fingerprint: string | null;
  features: string[];
  /** The capability list of the key this channel serves, or `null` for a key with none (for display: `permits` decides). */
  capabilities: string[] | null;
  /** Whether the key's options and capabilities allow a request such as `{ kind: 'mcp-tool', tool }`, asked afresh each call. */
  permits(request: { kind: string; [field: string]: unknown }, options?: { now?: number }): boolean;
  log(line: string): void;
  [key: string]: unknown;
}

export interface WshMemoryHostOptions {
  /** As for `createWshServer`. Omitted = refuse everyone. */
  auth?: WshServerAuthOptions | ((who: WshServerPrincipal) => boolean | { capabilities?: string | string[]; expires?: string | Date | number } | Promise<boolean | { capabilities?: string | string[]; expires?: string | Date | number }>);
  /** `run(command, io)`; there is no shell in memory, so there is no `true`. */
  exec?: WshExecRunner | { run: WshExecRunner; timeoutMs?: number; clientEnv?: WshClientEnv };
  /** `node-pty`-shaped `{ spawn }`, injected (a browser has no pty of its own). Input arrives at `write` as a `Uint8Array`. Off unless given. */
  pty?: WshServerPtyOptions;
  /** An object of file operations, not a root path (confining paths is the backend's job). Off unless given. */
  fs?: WshFileBackend;
  /**
   * This host's own identity, so clients can pin it: a `CryptoKeyPair` (the private key may be non-extractable), a signer
   * `{ publicKey, sign }` for a key held elsewhere, or `true` for a fresh non-extractable key. Off unless given.
   */
  hostKey?: WshHostKeyOption;
  /**
   * Offer client-opened QMux data streams (default `true`). `false` serves exec output as `SessionData` instead and
   * offers no `stream-announce`, and states rpc as `rpc-virtual` (rpc rides the control plane, #191) instead of `rpc`: needed for a peer that cannot open streams, the released Rust client over
   * WebSocket (#132). Released clients state nothing a host could choose on, so this is an option, not a negotiation;
   * `accept(socket, { dataStreams })` overrides it for one connection.
   */
  dataStreams?: boolean;
  mcp?: WshServerMcpOptions;
  extensions?: WshServerOptions['extensions'];
  /** Typed RPC channels: one handler per protocol, called once per opened channel to register methods. Handler functions only (the `wsh-host` / `wsh-fs` built-ins need Node). Off unless given. */
  rpc?: Record<string, ((channel: RpcChannel, ctx: WshMemoryRpcContext) => void | Promise<void>) | false | null | undefined>;
  /** Largest single rpc message (default 1048576; at least 256). */
  rpcMaxMessageBytes?: number;
  /** Concurrent requests per rpc channel before `-32002` (default 64). */
  rpcMaxInflight?: number;
  /**
   * Keep exec sessions alive across disconnects so `resumeSession()` / `attachSession()` work, with the same
   * defaults as `createWshServer`. `true` for the defaults. Off unless given.
   */
  sessions?: true | false | null | WshMemorySessionsOptions;
  /**
   * Named virtual endpoints: a host with no file system exposes these instead of unix sockets; a client reaches one with
   * `client.openEndpoint(name)`. The handler gets web streams with backpressure and `who` (the authenticated
   * `{ username, fingerprint }`) and refuses by throwing; `{ open, authorize(who) }` authorises per call. Only the
   * names listed exist. TCP, DNS, UDP and listening are served only over a network you supply (`gateway`, below); unix sockets are not available in memory.
   */
  endpoints?: Record<string, WshMemoryEndpointHandler | { open: WshMemoryEndpointHandler; authorize?: (who: { username: string | null; fingerprint: string | null }) => boolean | Promise<boolean>; halfCloseIdleMs?: number }>;
  /**
   * #299: the gateway (TCP, DNS, UDP, reverse tunnels) over a network YOU supply, for a host that has no sockets. Off unless given, then default-deny: `allow` is required
   * whenever the network can reach out (`connectTcp`, `resolve` or `openUdp`); a network with only `listenTcp` (a gateway that serves `wsh -R` and nothing else) may leave it out (#347).
   * Each network method is told `who` asked (#348); `listenTcp` can end its listener itself with `end(reason)` (#346).
   * `network` is `{ connectTcp, resolve, openUdp, listenTcp }` (each optional, one required; bytes as web streams). The destination policy is wsh's, applied BEFORE the
   * network is called and to the address the network's `resolve` answered with (the one `connectTcp` then receives; the name is never passed on); the network's own
   * non-public addresses are refused until `allowPrivate` names them. `udp`, `dns` and `reverse` are each off unless given and also need their network method. Same
   * session, credit flow control, half-close rules and bounds as `createWshServer`. wsh cannot vouch for what your network reaches. Works with `endpoints`.
   */
  gateway?: import('./gateway.js').WshNetworkGatewayOptions;
  /**
   * The half-close idle bound (#271) of this host's endpoint connections, the same rule as `gateway.halfCloseIdleMs` of
   * `createWshServer`: a connection one side has half-closed is ended after this many milliseconds with nothing moving in
   * either direction. A non-negative integer up to 2147483647; `0` = never; anything else is a `TypeError`. Default 300000. An
   * endpoint given as `{ open, halfCloseIdleMs }` uses its own bound instead (an endpoint with long-lived quiet streams wants a longer one).
   */
  gatewayHalfCloseIdleMs?: number;
  bindTimeoutMs?: number;
  /** End each authenticated connection this long after login; advertised as `AuthOk.ttl` in whole seconds. 0 / omitted = never. */
  connectionTtlMs?: number;
  /**
   * Accept a key login only when its signature is bound to this host's key (`host`, the one binding a memory host has).
   * Needs `hostKey`; a client older than 0.36 cannot satisfy it.
   */
  requireChannelBinding?: boolean | Array<'host'>;
  /**
   * Folders of the OPERATOR's machine (#159): `wsh --share NAME=/abs/dir[:ro|:rw]` offers them after login, and this is
   * called once per share with an object of async file operations the page can mount (a host with no disk of its own
   * can then serve `docker run -v $PWD:/app`). Listing it makes the host state the `shares` feature; a host without it
   * never hears a share offer. See `WshShareFs`.
   */
  onShare?: WshOnShare;
  /** #155: seal the whole session end to end (needs `hostKey`; offered where `dataStreams` is false). `'require'` serves nothing unsealed. */
  sealSession?: false | 'offer' | 'require';
  /** #244: with `sealSession: 'require'`, how long after login the session may stay unsealed before the host closes it as `seal-timeout` (default 30000; 0 = no deadline). */
  sealTimeoutMs?: number;
  /** #248: how long a connection may take, from the moment this host accepts it (or, for `accept(socket, { waitForPeer })`, from the moment the far side arrives: #253), to complete its login (Hello and Auth); at the deadline it is closed as `login-timeout` (default 60000; 0 = no deadline). */
  loginTimeoutMs?: number;
  /** #163: told once per connection this host turned away (a key it does not allow, a plain client on a host that requires a sealed session, ...), with a stable reason code. */
  onRefused?: WshOnRefused;
  /**
   * Called once per connection when its session has been sealed (after login). With `sealSession: 'require'` a login is not yet a session
   * that can do anything: `auth.authorize(who)` is told `who.sealRequired: true`, and audit or an indicator belongs here instead.
   * `auth` runs once for a client that never seals (the key exchange follows the login, so the host cannot know sooner; #240): count here, not there.
   */
  onSealed?: (who: { username: string | null; fingerprint: string | null }) => void;
  /**
   * #121: execution targets, each with its own `exec`, `pty`, `fs` and `endpoints` and an `authorize(who, { target, kind })`.
   * A client names one in `Open`, `FileOp` or `OpenEndpoint` and lists what it may use with `listTargets()`. Off unless given:
   * the host then advertises no `targets` and refuses a request that names one.
   */
  targets?: Record<string, import('./host.js').WshTargetOptions>;
  /** With `targets`: an `Open`, `FileOp` or `OpenEndpoint` that names no target is refused (nothing runs on the host itself). */
  requireTarget?: boolean;
  /**
   * Which login names this host admits (a RegExp, or a pattern string). Default `/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/`, the shape of an
   * OS account name. A host that does not map names to OS accounts (a page, a peer named by a base64url identity hash that may start
   * with a digit or `-`) can admit its own shape, e.g. `/^[A-Za-z0-9_-]{1,64}$/`. Whatever the pattern, a name is 1 to 256 characters
   * with no control character, no `/` and no `\`, and the pattern may not match the empty name.
   */
  usernamePattern?: RegExp | string;
  onLog?: (line: string) => void;
}

/** Credentials for `host.connect()`: the options of `WshClient.connect()` minus the URL. */
export interface WshMemoryConnectOptions {
  username: string;
  keyPair?: CryptoKeyPair;
  signer?: WshSigner;
  password?: string;
  timeout?: number;
  /** As for `WshClient.connect()`: the client's own half-close idle bound for gateway connections (default 300000; `0` = never). */
  gatewayHalfCloseIdleMs?: number;
}

export interface WshMemoryHost {
  /** The URL to give `client.connect()`; the host ignores it. */
  readonly url: string;
  /**
   * Resolves once the host is set up: its backends resolved and, when a `gateway` was given (#299), the gateway module loaded (it is fetched by a dynamic
   * import only then, so a bundler puts it in a chunk of its own) and the option fully validated. REJECTS with the reason when it could not be (a bad
   * value in `gateway`): every `accept()` and every connection then fails the same way, and `onLog` is told. A typo in the shape of `gateway` throws from `createMemoryHost` itself.
   */
  readonly ready: Promise<void>;
  /** The fingerprint of this host's key (64 hex digits), or `null` when it has none; never rejects. `connect(url, { expectHostKey: await host.hostFingerprint })` pins it. */
  readonly hostFingerprint: Promise<string | null>;
  /** A `WebSocket` constructor that dials this host. */
  readonly WebSocket: new (url?: string) => any;
  /** Serve any pre-upgraded socket (see `createSocketPair()`). The handle's `close(reason?)` drops that connection; with a reason the client is told first (#349). */
  accept(socket: WshAcceptableSocket, options?: WshAcceptOptions): Promise<{ close(reason?: string): Promise<void> }>;
  socketPair: typeof createSocketPair;
  /** A `WshClient` whose transport is this host: `await client.connect(host.url, { username, keyPair, transport: 'ws' })`. */
  createClient(options?: ConstructorParameters<typeof WshClient>[0]): WshClient;
  /** `createClient()` and `connect()` in one. */
  connect(credentials: WshMemoryConnectOptions): Promise<WshClient>;
  /**
   * Drop every connection. With a `reason` (#349) each logged-in client is first told the host ended the session on purpose (a `Shutdown` carrying it, best
   * effort, bounded): the Rust CLI then says `the host ended the session: <reason>` and exits with status 3 instead of reporting a lost connection.
   */
  close(reason?: string): Promise<void>;
}

/** Two connected in-memory WebSocket-like sockets. */
export function createSocketPair(): [WshAcceptableSocket & EventTarget, WshAcceptableSocket & EventTarget];

/** A browser-safe wsh host in this JavaScript realm: no sockets, no Node. */
export function createMemoryHost(options?: WshMemoryHostOptions): WshMemoryHost;
