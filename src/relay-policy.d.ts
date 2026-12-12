/**
 * `@johnhenry/wsh/relay-policy`: the shared relay policy format, version 1 (spec/relay-policy.md). Pure; the file loaders
 * read with `node:fs` (loaded on demand), the rest runs in a browser.
 */

/** The caps, all whole numbers of 1 or more. Counts are open streams; bytes are both directions; `idleTimeout` is seconds. */
export interface RelayCaps {
  readonly perClient: number;
  readonly total: number;
  readonly streamsPerConnection: number;
  readonly bytesPerConnection: number;
  readonly perHost: number;
  readonly idleTimeout: number;
}

/** An inclusive port range, `[low, high]`. A single port is `[p, p]`. */
export type PortRange = readonly [number, number];

/** `$defs/streamRules` after validation: the part of a policy that bounds streams and names nobody. */
export interface StreamRules {
  readonly refuseAll: boolean;
  readonly reason?: string;
  /** Merged ranges with the mail ports taken out. */
  readonly ports: readonly PortRange[];
  /** Mail ports the document listed (they are refused anyway). */
  readonly listedMailPorts: readonly number[];
  readonly udp: boolean;
  readonly addresses: readonly ['public'];
  readonly caps: RelayCaps;
}

/** A port, or a range written "LOW-HIGH". */
export type PortEntry = number | `${number}-${number}`;

/** `$defs/streamRules` as written: what a system that already says who (an egress grant) embeds. */
export interface StreamRulesDocument {
  /** Default [80, 443]; 25, 465 and 587 are refused even when listed. */
  ports?: PortEntry[];
  /** Default false: TCP only. */
  udp?: boolean;
  /** Default ["public"], the only class in version 1. */
  addresses?: ['public'];
  caps?: Partial<RelayCaps>;
}

/** A relay policy document as written (spec/relay-policy.schema.json). Unknown fields are refused. */
export interface RelayPolicyDocument extends StreamRulesDocument {
  $schema?: string;
  version: 1;
  description?: string;
  /** Exact origins, as a browser sends them. */
  allowedOrigins?: string[];
  /** Key hashes: a wsh fingerprint (64 hex digits) or a pod id (43 base64url characters). */
  allowedKeys?: string[];
  /** Hostport patterns; absent: any host the address and port rules admit. */
  destinations?: string[];
  registryProxy?: { enabled?: boolean; allow?: string[] };
}

/** A validated policy (the effective policy of the spec), or a refuse-all one. Frozen. */
export interface RelayPolicy extends StreamRules {
  readonly version: 1;
  readonly description: string | undefined;
  readonly allowedOrigins: readonly string[];
  /** As written: fingerprints and pod ids. */
  readonly allowedKeys: readonly string[];
  /** Every listed key as 64 lower-case hex digits. */
  readonly keyFingerprints: readonly string[];
  /** `null`: any host the address and port rules admit. */
  readonly destinations: readonly string[] | null;
  readonly registryProxy: { readonly enabled: boolean; readonly allow: readonly string[] };
  /** No origin and no key is listed. */
  readonly admitsNobody: boolean;
}

export type ParseResult<T> = ({ ok: true } & T) | { ok: false; error: string; path: string };

export const RELAY_POLICY_VERSION: 1;
export const MAIL_PORTS: readonly number[];
export const DEFAULT_PORTS: readonly number[];
export const ADDRESS_MODES: readonly ['public'];
export const DEFAULT_CAPS: RelayCaps;
export const CAP_MAXIMUMS: RelayCaps;
export const PATTERNS: { readonly origin: string; readonly key: string; readonly hostport: string; readonly portRange: string };

/** Validate a document (JSON text or a parsed value): the schema exactly, then the spec's rules. */
export function parseRelayPolicy(input: unknown): ParseResult<{ policy: RelayPolicy }>;
/** Validate an embeddable `$defs/streamRules` block. */
export function parseStreamRules(input: unknown): ParseResult<{ rules: StreamRules }>;
/** The stricter of two rule sets, field by field. */
export function combineStreamRules(a: StreamRules, b: StreamRules): StreamRules;
/** What a missing or invalid document means: refuse everything. */
export function refuseAllPolicy(reason: string): RelayPolicy;
export function isCompiledRelayPolicy(p: unknown): p is RelayPolicy | StreamRules;

export function portAllowed(policy: StreamRules | null | undefined, port: number): boolean;
export function originAllowed(policy: RelayPolicy | null | undefined, origin: string | null | undefined): boolean;
export function keyAllowed(policy: RelayPolicy | null | undefined, key: string): boolean;
export function destinationAllowed(policy: RelayPolicy | null | undefined, host: string, port: number): boolean;
export function registryAllowed(policy: RelayPolicy | null | undefined, host: string, port: number): boolean;
/** A key in either spelling (fingerprint or pod id) as 64 hex digits, or null. */
export function keyFingerprint(key: string): string | null;
export function formatPorts(ranges: readonly PortRange[]): string;
export function describeRelayPolicy(policy: RelayPolicy, where?: { url?: string; source?: string }): string[];

export type LoadResult =
  | { ok: true; source: string; policy: RelayPolicy }
  | { ok: false; source: string | null; error: string; policy: RelayPolicy };

/** Read a policy file. Missing, unreadable, empty, not JSON or invalid: a refuse-all policy, never a throw. */
export function loadRelayPolicy(file: string | undefined): Promise<LoadResult>;

export interface OpenRelayPolicy {
  readonly source: string | null;
  readonly ok: boolean;
  readonly policy: RelayPolicy;
  readonly error: string | undefined;
  /** Read the file again; a bad file switches to refusing everything. */
  reload(): Promise<{ ok: boolean; changed: boolean; policy: RelayPolicy; error?: string }>;
}
export function openRelayPolicy(file: string | undefined): Promise<OpenRelayPolicy>;
