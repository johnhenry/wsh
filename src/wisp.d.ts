// `@johnhenry/wsh/wisp`: the Wisp core (wsh #363) and the loopback Wisp relay built on it (wsh #362). The core needs
// no other package; the relay needs the optional package `ws`.

import type { RelayPolicy, RelayPolicyDocument } from './relay-policy.js';

export {
  parseRelayPolicy, parseStreamRules, combineStreamRules, refuseAllPolicy, describeRelayPolicy, portAllowed, originAllowed,
  keyAllowed, destinationAllowed, isCompiledRelayPolicy, loadRelayPolicy, openRelayPolicy, MAIL_PORTS, DEFAULT_PORTS,
  DEFAULT_CAPS, ADDRESS_MODES, RELAY_POLICY_VERSION,
} from './relay-policy.js';
export type { RelayPolicy, RelayPolicyDocument, RelayCaps, StreamRules, StreamRulesDocument, PortRange, LoadResult, OpenRelayPolicy } from './relay-policy.js';

// ── The guard ───────────────────────────────────────────────────────

/** Wisp CLOSE reasons, as the protocol numbers them. */
export const WISP_CLOSE: Readonly<{
  unknown: 0x01; voluntary: 0x02; networkError: 0x03; invalidInfo: 0x41; unreachable: 0x42; noResponse: 0x43; connRefused: 0x44;
  transferTimeout: 0x47; hostBlocked: 0x48; throttled: 0x49;
}>;

/** Who is on the other end of a transport, as the carrier verified it. Never read from a Wisp frame. */
export type WispClient =
  | { kind: 'origin'; origin: string; remoteAddress?: string }
  | { kind: 'key'; fingerprint: string };

export type AdmitRefusal = 'killed' | 'no-policy' | 'origin-refused' | 'key-refused' | 'unknown-client';
export const ADMIT_REFUSALS: readonly AdmitRefusal[];

/** Why a stream is refused, in the order the checks run. An embedder's `authorizeDestination` and `reserve` may give their own reason. */
export type StreamRefusal =
  | 'killed' | 'no-policy' | 'udp-off' | 'mail-port' | 'port-refused' | 'invalid-host' | 'destination-refused' | 'not-authorized'
  | 'cap-per-connection' | 'cap-per-client' | 'cap-total' | 'not-reserved' | 'address-refused' | 'name-not-found' | 'lookup-failed' | 'cap-per-host'
  | 'connect-refused' | 'timeout' | 'unreachable' | 'aborted';
/** Each stream refusal and the Wisp CLOSE reason it sends. */
export const STREAM_REFUSALS: Readonly<Record<StreamRefusal, number>>;

export type EndReason = 'idle' | 'cap-bytes-per-connection' | 'killed' | 'policy-invalid';
export const END_REASONS: readonly EndReason[];

/** A refused stream: `reason`, and `closeCode`, the Wisp CLOSE reason to send. */
export class RelayRefusal extends Error {
  readonly reason: StreamRefusal | string;
  readonly closeCode: number;
  readonly detail?: string;
  /** With `address-refused`: the addresses that were refused, and their classes. */
  readonly refused?: ReadonlyArray<{ address: string; class: string }>;
  /** A `closeCode` that is missing or is not a byte becomes the reason's own, or 0x48. */
  constructor(reason: string, closeCode?: number, detail?: string);
}

/** A host as a CONNECT names it, normalized (an IPv6 address in its one RFC 5952 text, an IPv4-mapped one as the IPv4 address it wraps); null for anything else (legacy IPv4 spellings included). */
export function normalizeHost(raw: unknown): string | null;

/** A destination socket: Node's `net.Socket` shape for TCP (data, end, close, error; write, pause, resume, end, destroy), a connected dgram socket's for UDP. */
export type DestinationSocket = any;

export type RelayDialer = (target: { address: string; port: number; family: 4 | 6; signal?: AbortSignal }) => Promise<DestinationSocket>;

/** A stream an embedder's rule is asked about. `context` is what `openStream` was given. */
export interface StreamRequest {
  client: Readonly<WispClient>;
  type: 'tcp' | 'udp';
  host: string;
  port: number;
  context?: unknown;
}

/** An embedder's no: its reason, and the Wisp CLOSE reason to send (default 0x48 from `authorizeDestination`, 0x49 from `reserve`). */
export interface StreamVeto { reason?: string; closeCode?: number; why?: string }

/** What an embedder holds for one stream, from `reserve`. */
export interface StreamReservation {
  /** Called exactly once, when the stream ends or fails to open. */
  release(reason?: string): void;
  /** Bytes about to move. Anything but true ends the stream (0x49) and drops them; a string is the reason. */
  account?(direction: 'up' | 'down', bytes: number): boolean | string;
  /** The stream is open. `lease.end(reason, closeCode)` ends it later (a time budget, a revoked grant). */
  opened?(lease: StreamLease): void;
}

/**
 * A dialler that takes a name: it resolves once, checks, connects to an address it checked and says which (address-guard's
 * `dialChecked` and `dialUdpChecked` answer in this shape).
 */
export type HostDialer = (target: { host: string; port: number; signal: AbortSignal; timeoutMs: number; context?: unknown }) => Promise<{ socket: DestinationSocket; address: string; class?: string }>;

export interface RelayGuardOptions {
  /** Every answer for a name. Default: the system resolver (Node). */
  lookup?: (name: string, options: { family: 0 | 4 | 6 }) => Promise<Array<string | { address: string }>>;
  /** Connect a TCP socket to THIS address. Default: Node's net, through address-guard. */
  dial?: RelayDialer;
  /** The same for UDP. Absent: UDP is refused whatever the policy says. */
  dialUdp?: RelayDialer;
  /**
   * Instead of `lookup` and `dial`: the embedder's own checked dial, from the name to a socket. The guard judges the address it
   * reports; one that is not public is refused and its socket closed. The connection is made before the guard sees the address.
   */
  dialHost?: HostDialer;
  /** The same for a datagram socket, instead of `dialUdp`. */
  dialHostUdp?: HostDialer;
  /** An embedder's own rule; it can only narrow. At most `streamsPerConnection` calls of a connection wait for an answer; a further stream is refused (`cap-per-connection`). */
  authorizeDestination?: (d: StreamRequest) => boolean | StreamVeto | Promise<boolean | StreamVeto>;
  /**
   * An embedder's own count of one more stream (a cap over several guards, a budget), asked after the guard's caps and before the
   * lookup; it can only narrow. It answers at once: a promise is a refusal.
   */
  reserve?: (d: StreamRequest) => StreamReservation | StreamVeto;
  /** The lookup and connects of one stream, together. Default 15000. */
  connectTimeoutMs?: number;
  /** For the idle cut. */
  clock?: { now(): number };
  /** One record per admit, refusal, open, end; never contents. */
  onEvent?: (event: Readonly<GuardEvent>) => void;
}

export interface GuardEvent {
  type: 'admitted' | 'refused' | 'opened' | 'ended' | 'killed' | 'policy';
  reason?: string;
  scope?: 'stream' | 'connection';
  client?: Readonly<WispClient> | { kind: 'unknown' };
  stream?: 'tcp' | 'udp' | string;
  host?: string;
  port?: number;
  address?: string;
  class?: string;
  why?: string;
  ok?: boolean;
}

export interface StreamLease {
  readonly socket: DestinationSocket;
  readonly address: string;
  readonly family: 4 | 6;
  readonly class: string;
  readonly type: 'tcp' | 'udp';
  readonly host: string;
  readonly port: number;
  /** Count bytes moved ('up': client to destination). False when the connection's byte cap is reached (it is then ending). */
  account(direction: 'up' | 'down', bytes: number): boolean;
  touch(): void;
  /** The guard or the embedder ended this stream; called at once if it already has. */
  onEnd(cb: (e: { reason: EndReason | string; closeCode: number }) => void): void;
  /** End this stream: the client gets CLOSE `closeCode` (default 0x01). */
  end(reason?: string, closeCode?: number): void;
  release(reason?: string): void;
  /**
   * The client closed the stream and its socket stays open to send what came before: releases, and counts the socket on its own.
   * `keep()`: must it not be closed for another, because there is still something to send or the destination has sent something since?
   * `cut()` must close the socket. Call `written()` when everything is sent, and `gone()` when the socket is closed.
   */
  linger(socket: { keep(): boolean; cut(): void }, reason?: string): { written(): void; gone(): void };
}

export interface GuardConnection {
  readonly client: Readonly<WispClient>;
  readonly clientKey: string;
  readonly ended: string | null;
  readonly streams: number;
  readonly bytes: number;
  frame(): void;
  onEnd(cb: (e: { reason: EndReason | string; code: number }) => void): void;
  /** End this connection for the embedder's own reason: every stream gets CLOSE 0x48, then the session closes the carrier with `code` (default 1008). */
  end(reason?: string, code?: number): void;
  /** Runs the checks in order; rejects with a RelayRefusal. */
  openStream(req: { type: 'tcp' | 'udp'; host: string; port: number; signal?: AbortSignal; context?: unknown }): Promise<StreamLease>;
  close(reason?: string): void;
}

export interface GuardCounters {
  policy: { version: 1; refuseAll: boolean; admitsNobody: boolean };
  killed: boolean;
  clients: number;
  connections: number;
  connectionsOpened: number;
  streams: { open: number; opening: number; opened: number; tcp: number; udp: number; tcpOpened: number; udpOpened: number };
  bytes: { up: number; down: number };
  refused: Record<string, number>;
  ended: { streams: Record<string, number>; connections: Record<string, number> };
  perClient: Record<string, { connections: number; streams: number; bytesUp: number; bytesDown: number; refused: number }>;
}

export interface RelayGuard {
  readonly policy: RelayPolicy;
  readonly killed: boolean;
  /** UDP is on in the policy and a `dialUdp` or `dialHostUdp` exists. */
  readonly udpAvailable: boolean;
  /** Would this client be admitted? Counts nothing. */
  admit(client: WispClient): { ok: true; key: string } | { ok: false; reason: AdmitRefusal; detail?: string };
  /** The same, counting a refusal (a relay that refuses before a transport exists, at an HTTP upgrade). */
  check(client: WispClient): { ok: true; key: string } | { ok: false; reason: AdmitRefusal; detail?: string };
  connect(client: WispClient): { ok: true; connection: GuardConnection } | { ok: false; reason: AdmitRefusal; detail?: string };
  kill(reason?: string): void;
  replacePolicy(next: RelayPolicy | RelayPolicyDocument | string | null | undefined, why?: string): { ok: true } | { ok: false; error: string };
  counters(): GuardCounters;
  /** End idle streams and connections now. */
  sweep(): void;
}

/** The guard. A missing or invalid policy is a TypeError: pass `refuseAllPolicy(reason)` for "refuse everything". */
export function createRelayGuard(policy: RelayPolicy | RelayPolicyDocument | string, options?: RelayGuardOptions): RelayGuard;

// ── Transports ──────────────────────────────────────────────────────

export interface WispTransport {
  readonly client: Readonly<WispClient>;
  /** 2 or 1 when the carrier says (a WebSocket's subprotocol). */
  readonly wispVersion?: 1 | 2;
  readonly maxMessageBytes: number;
  readonly highWater: number;
  readonly bufferedAmount: number;
  send(frame: Uint8Array): void;
  onDrain(cb: () => void): void;
  onMessage(cb: (frame: Uint8Array) => void): void;
  onClose(cb: (info: { code?: number; reason?: string }) => void): void;
  close(info?: { code?: number; reason?: string }): void;
  pauseReceive?(): void;
  resumeReceive?(): void;
}

export interface TransportSizes {
  /** Default 65536. */
  maxMessageBytes?: number;
  /** Default 1 MiB. */
  highWater?: number;
  /** Default highWater / 2. */
  lowWater?: number;
}

export function websocketTransport(ws: any, options?: TransportSizes & { request?: { headers: Record<string, string | string[] | undefined>; socket?: { remoteAddress?: string } }; client?: WispClient }): WispTransport;
export function dataChannelTransport(dc: any, options: TransportSizes & { client: WispClient; maxMessageSize?: number }): WispTransport;
export function framedStreamTransport(stream: { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array> } | any, options: TransportSizes & { client: WispClient }): WispTransport;

// ── The frames ──────────────────────────────────────────────────────

/** The frame types. */
export const WISP_FRAME: Readonly<{ CONNECT: 0x01; DATA: 0x02; CONTINUE: 0x03; CLOSE: 0x04; INFO: 0x05 }>;
/** The stream types a CONNECT names. */
export const WISP_STREAM: Readonly<{ TCP: 0x01; UDP: 0x02 }>;
/** The version 2 extension ids the protocol defines. The session offers UDP only. */
export const WISP_EXTENSION: Readonly<{ UDP: 0x01; PASSWORD: 0x02; KEY: 0x03; MOTD: 0x04; STREAM_OPEN: 0x05 }>;
/** Bytes before a frame's payload. */
export const WISP_HEADER_BYTES: 5;

export interface WispExtension { id: number; payload: Uint8Array }

export type WispFrame =
  | { type: 0x01; streamId: number; streamType: number; port: number; host: string }
  | { type: 0x02; streamId: number; data: Uint8Array }
  | { type: 0x03; streamId: number; remaining: number }
  | { type: 0x04; streamId: number; reason: number }
  | { type: 0x05; streamId: number; major: number; minor: number; extensions: WispExtension[] };

/** Bytes that are not a Wisp frame. */
export class WispFrameError extends Error {}

/** One frame, read; throws a WispFrameError. `data` and an extension's `payload` are views into the bytes given. */
export function parseWispFrame(frame: Uint8Array | ArrayBuffer): WispFrame;
export function encodeWispConnect(streamId: number, streamType: number, port: number, host: string): Uint8Array;
export function encodeWispData(streamId: number, bytes: Uint8Array | ArrayBuffer): Uint8Array;
export function encodeWispContinue(streamId: number, remaining: number): Uint8Array;
export function encodeWispClose(streamId: number, reason: number): Uint8Array;
export function encodeWispInfo(info?: { major?: number; minor?: number; extensions?: Array<{ id: number; payload?: Uint8Array | ArrayBuffer }> }): Uint8Array;

// ── The session ─────────────────────────────────────────────────────

export interface WispServerOptions {
  guard: RelayGuard;
  /** DATA frames a client may send per TCP stream before the next CONTINUE. Default 32. */
  bufferFrames?: number;
  /** Bytes waiting for destinations over a connection. Default 8 MiB. Beside it, a waiting DATA frame costs 512 bytes, and data and frames together may be `maxQueuedBytes` + 512 x max(`bufferFrames`, 2048). */
  maxQueuedBytes?: number;
  /** Default 10000. */
  handshakeTimeoutMs?: number;
  /** For transports that do not say. Default 2. */
  version?: 1 | 2;
  /** v2: refuse UDP streams (0x48) from a client whose INFO did not list the UDP extension. Default false. */
  requireUdpExtension?: boolean;
  onEvent?: (event: Readonly<{ type: 'connection' | 'connection-ended' | 'protocol-error'; client: Readonly<WispClient>; version?: 1 | 2; reason?: string; why?: string }>) => void;
}

export interface WispServer {
  /** Admit, handshake and serve until either side ends. Resolves with why it ended. */
  serve(transport: WispTransport, options?: { version?: 1 | 2 }): Promise<{ reason: string }>;
  counters(): { connections: number; served: number; ignoredData: number; protocolErrors: number; droppedDatagrams: number; grantExceeded: number; udpNotNegotiated: number };
  readonly connections: number;
}

export function createWispServer(options: WispServerOptions): WispServer;
/**
 * wisp-js's codec, loaded on demand; rejects with a clear message when the optional package is missing.
 * @deprecated the core no longer uses it: see `parseWispFrame` and the `encodeWisp*` functions.
 */
export function loadWispCodec(): Promise<{ packet: any; extensions: any }>;

// ── The loopback relay (wsh-wisp) ───────────────────────────────────

export type RelayRefusalReason =
  | 'policy' | 'origin' | 'path' | 'per-client' | 'killed' | 'udp' | 'port' | 'mail-port' | 'invalid-host' | 'destination' | 'address'
  | 'streams-per-connection' | 'total' | 'per-host';
export type RelayCutReason = 'idle' | 'bytes-per-connection' | 'killed' | 'policy-invalid';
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
  /** The guard's own counters, in full. */
  guard: GuardCounters;
}

export interface RelayEvent {
  type: 'refused' | 'cut' | 'connection' | 'stream' | 'failed';
  reason?: RelayRefusalReason | RelayCutReason | string;
  origin?: string;
  host?: string;
  port?: number;
  stream?: 'tcp' | 'udp' | string;
  address?: string;
  why?: string;
  version?: 1 | 2;
}

/** A connected socket for an address the relay has already checked: a `net.Socket` (TCP) or a `connect()`ed dgram socket (UDP). */
export type RelayDial = (target: { address: string; port: number; family: 4 | 6 }) => Promise<any>;

export interface WispRelayOptions {
  /** A policy document (object or JSON text) or a compiled policy. Missing or invalid: everything is refused. */
  policy?: RelayPolicyDocument | string | RelayPolicy;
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
  /** The same for UDP. Default: Node's dgram, connected to the checked address. */
  dialUdp?: RelayDial;
  authorizeDestination?: RelayGuardOptions['authorizeDestination'];
  /** The lookup and the connect together. Default 10000. */
  connectTimeoutMs?: number;
  /** The largest WebSocket message, either way. Default 1 MiB. */
  maxMessageBytes?: number;
  /** Wisp CONTINUE grant per TCP stream. Default 32. */
  bufferFrames?: number;
  /** For the idle cut (tests move it and call `sweep()`). */
  clock?: { now(): number };
  /** Accepted for compatibility; the core logs nothing. */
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
  readonly policy: RelayPolicy;
  readonly listening: boolean;
  readonly killed: boolean;
  /** A new policy; null or an invalid one refuses everything and ends what is open. */
  replacePolicy(next: RelayPolicy | RelayPolicyDocument | string | null | undefined, why?: string): { ok: true } | { ok: false; error: string };
  /** Run the idle cut now. */
  sweep(): void;
  /** Exactly what the relay allows, one line per thing. */
  describe(): string[];
  counters(): RelayCounters;
}

export function createWispRelay(options?: WispRelayOptions): WispRelay;
