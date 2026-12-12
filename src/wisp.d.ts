// `@johnhenry/wsh/wisp` (wsh #362): a Wisp relay on this computer's loopback, off unless started. Node only; needs the
// optional packages `@mercuryworkshop/wisp-js` and `ws` when `listen()` is called.

/** Mail ports: refused whatever `ports` lists. */
export const MAIL_PORTS: readonly [25, 465, 587];
/** `ports` when the document does not say. */
export const DEFAULT_PORTS: readonly [80, 443];
/** The one `addresses` mode: public addresses only. */
export const ADDRESS_MODES: readonly ['public'];
export const RELAY_POLICY_VERSION: 1;

export interface RelayCaps {
  /** WebSocket (Wisp) connections open at once from one client (one page origin). Default 4. */
  perClient: number;
  /** Streams open at once over the whole relay. Default 64. */
  total: number;
  /** Streams open at once on one Wisp connection. Default 32. */
  streamsPerConnection: number;
  /** Bytes carried over one Wisp connection in its life, both directions; past it the connection is cut. Default 1 GiB. */
  bytesPerConnection: number;
  /** Streams open at once to one destination host (the address actually dialled), over the whole relay. Default 16. */
  perHost: number;
  /** Milliseconds without a byte before a stream (or a connection with no stream) is cut. Default 300000. */
  idleTimeout: number;
}
export const DEFAULT_CAPS: Readonly<RelayCaps>;

/** The policy document: the field names of the shared relay policy format (#364), the subset this relay reads. */
export interface RelayPolicyDocument {
  $schema?: string;
  version?: 1;
  /** Exact page origins (`scheme://host[:port]`, as a browser sends them). Required; nothing is allowed by default. */
  allowedOrigins: string[];
  /** Must be absent or empty here (this relay admits by origin). */
  allowedPeers?: [];
  /** Must be absent or empty here (this relay admits by origin). */
  allowedKeys?: [];
  /** Default [80, 443]; 25, 465 and 587 are refused even when listed. */
  ports?: number[];
  /** Default false: TCP only. */
  udp?: boolean;
  /** Default 'public', the only mode. */
  addresses?: 'public';
  caps?: Partial<RelayCaps>;
  /** Must not be enabled here. */
  registryProxy?: { enabled?: false; allow?: string[] };
}

/** A validated policy (from `parseRelayPolicy`, `refuseAllPolicy` or `loadRelayPolicy`). */
export interface CompiledRelayPolicy {
  readonly refuseAll: boolean;
  /** Why everything is refused, when it is. */
  readonly reason?: string;
  readonly allowedOrigins: readonly string[];
  readonly ports: readonly number[];
  readonly listedMailPorts: readonly number[];
  readonly udp: boolean;
  readonly addresses: 'public';
  readonly caps: Readonly<RelayCaps>;
}

export function parseRelayPolicy(input: unknown): { ok: true; policy: CompiledRelayPolicy } | { ok: false; error: string };
export function refuseAllPolicy(reason: string): CompiledRelayPolicy;
export function isCompiledRelayPolicy(policy: unknown): policy is CompiledRelayPolicy;
export function portAllowed(policy: CompiledRelayPolicy, port: number): boolean;
export function describeRelayPolicy(policy: CompiledRelayPolicy, where?: { url?: string; source?: string }): string[];

/** Read a policy file. Missing, unreadable or invalid gives a policy that refuses everything (it never throws for those). */
export function loadRelayPolicy(file: string | undefined): Promise<
  { ok: true; source: string; policy: CompiledRelayPolicy } | { ok: false; source: string | null; error: string; policy: CompiledRelayPolicy }
>;

/** The Wisp CLOSE reasons the relay sends. */
export const WISP_CLOSE: Readonly<{
  networkError: 0x03; invalidInfo: 0x41; unreachable: 0x42; noResponse: 0x43; connRefused: 0x44; transferTimeout: 0x47; hostBlocked: 0x48; throttled: 0x49;
}>;

export type RelayRefusalReason =
  | 'policy' | 'origin' | 'path' | 'per-client' | 'killed' | 'udp' | 'port' | 'mail-port' | 'invalid-host' | 'address'
  | 'streams-per-connection' | 'total' | 'per-host';
export type RelayCutReason = 'idle' | 'bytes-per-connection' | 'killed';
export const REFUSAL_REASONS: readonly RelayRefusalReason[];
export const CUT_REASONS: readonly RelayCutReason[];

export interface RelayCounters {
  /** Wisp connections open now. */
  connections: number;
  /** Streams open now. */
  streams: number;
  streamsOpened: number;
  /** Bytes from pages to destinations. */
  bytesUp: number;
  /** Bytes from destinations to pages. */
  bytesDown: number;
  /** Streams that passed the policy but could not connect (no such name, refused, timed out). */
  failed: number;
  refused: Record<RelayRefusalReason, number>;
  cut: Record<RelayCutReason, number>;
  killed: boolean;
}

export interface RelayEvent {
  type: 'refused' | 'cut' | 'connection' | 'stream' | 'failed';
  reason?: RelayRefusalReason | RelayCutReason;
  origin?: string;
  host?: string;
  port?: number;
  stream?: 'tcp' | 'udp';
  address?: string;
  why?: string;
  version?: 1 | 2;
}

/** A connected socket for an address the relay has already checked: a `net.Socket` (TCP) or a `connect()`ed dgram socket (UDP). */
export type RelayDial = (target: { address: string; port: number; family: 4 | 6 }) => Promise<any>;

export interface WispRelayOptions {
  /** A policy document (object or JSON text) or a compiled policy. Missing or invalid: everything is refused. */
  policy?: RelayPolicyDocument | string | CompiledRelayPolicy;
  /** Where the policy came from, for `describe()`. */
  policySource?: string;
  /** A loopback address, or `localhost`. Default `127.0.0.1`. Anything else is a TypeError. */
  host?: string;
  /** Default 0 (the system picks). */
  port?: number;
  /** Default `/wisp/`. */
  path?: string;
  /** The resolver: `(name, { family }) => addresses`. Default: the system resolver, every answer. */
  lookup?: (name: string, options: { family: 0 | 4 | 6 }) => Promise<Array<string | { address: string }>>;
  /** How an already checked address is dialled over TCP (tests, embedders). Default: a direct connect to that address. */
  dial?: RelayDial;
  /** The same for UDP. */
  dialUdp?: RelayDial;
  /** The lookup and the connect together. Default 10000. */
  connectTimeoutMs?: number;
  /** The largest WebSocket message accepted from a page. Default 1 MiB. */
  maxMessageBytes?: number;
  /** Set wisp-js's process-wide log level when `listen()` runs. Default: leave it. */
  wispLogLevel?: 'debug' | 'info' | 'warn' | 'error' | 'none';
  /** Told of every refusal, cut, connection and stream. */
  onEvent?: (event: Readonly<RelayEvent>) => void;
}

export interface WispRelay {
  /** Bind and serve. Nothing is bound before this is called. */
  listen(): Promise<{ url: string; port: number; address: string }>;
  /** The kill switch: cut every connection and destination socket at once, stop listening, refuse everything after. */
  kill(reason?: string): Promise<void>;
  /** The same as `kill('closed')`. */
  close(): Promise<void>;
  /** `ws://127.0.0.1:<port>/wisp/` once listening, else null. */
  readonly url: string | null;
  readonly policy: CompiledRelayPolicy;
  readonly listening: boolean;
  readonly killed: boolean;
  /** Exactly what the relay allows, one line per thing. */
  describe(): string[];
  counters(): RelayCounters;
}

export function createWispRelay(options?: WispRelayOptions): WispRelay;
