/**
 * `@johnhenry/wsh/http-fetch`: a host asks its operator for an HTTP request (#356), the asking side of the rpc protocol `http-fetch`
 * (`spec/fetch-form.md`). Browser-safe. What answers is `@johnhenry/wsh/http-fetch-operator`;
 * until an operator has opened the channel, `fetch` rejects with `no-operator`. What comes back is the operator's word: see the Security model.
 */
import type { RpcChannel } from './index.js';

/** The name of the rpc protocol, for a host's `rpc` option and an operator's `openRpc`. */
export const HTTP_FETCH_PROTOCOL: 'http-fetch';
/** The bytes of one response body taken when `maxResponseBytes` does not say (8 MiB). */
export const HTTP_FETCH_MAX_RESPONSE_BYTES: number;

/** Why the operator refused, from `spec/fetch-form.md` section 6. */
export type HttpFetchRefusal =
  | 'bad-request' | 'bad-url' | 'bad-destination' | 'method-not-allowed' | 'no-grant' | 'credentials-not-allowed' | 'port-blocked'
  | 'name-not-found' | 'lookup-failed' | 'destination-refused' | 'connect-failed' | 'redirect-refused' | 'too-many-redirects' | 'bad-response'
  | 'budget-exceeded';
/** Why a body ended early. */
export type HttpFetchEnd = 'byte-budget' | 'time-budget' | 'idle' | 'origin-error';

/**
 * `fetch` rejects with it, and a body that ends early errors with it. `code` is a refusal, a reason a body ended, or one of this side: `no-operator` (nobody
 * opened the channel), `operator-left` (the channel closed before the end), `bad-answer` (the operator's answer is not the one the document describes).
 */
export class HttpFetchError extends Error {
  constructor(code: string, message: string, extra?: { addressClass?: string; detail?: string; budget?: string; cause?: unknown });
  readonly name: 'HttpFetchError';
  readonly code: HttpFetchRefusal | HttpFetchEnd | 'no-operator' | 'operator-left' | 'bad-answer';
  /** For `destination-refused`: the class of the address the name resolved to. */
  readonly addressClass?: string;
  /** For `connect-failed`: `refused`, `unreachable`, `timeout`, `certificate` or `failed`. */
  readonly detail?: string;
  /** For `budget-exceeded`: `fetch-request-bytes`, or `fetch-concurrent` (as many requests at once as the operator takes: 64 on a channel at most). */
  readonly budget?: string;
}

export interface HttpFetchInit {
  /** Default `GET`. Which methods are allowed is the operator's to say; `CONNECT` and `TRACE` are refused here. */
  method?: string;
  /** Only the headers of `spec/fetch-form.md` section 2 are sent; others are dropped without a word. `authorization` is refused unless the operator allows credentials; of several the last one counts. */
  headers?: HeadersInit;
  /** Travels in one message of the channel (1 MiB by default, with the rest of the request). A stream is a `TypeError`. */
  body?: string | Uint8Array | ArrayBuffer | ArrayBufferView | Blob | FormData | URLSearchParams | null;
  /** `follow` (default): the operator follows redirects under its rules. `manual`: a redirect is the response. */
  redirect?: 'follow' | 'manual';
  signal?: AbortSignal | null;
  /** Ask this operator only: the fingerprint of its key. Default: the one whose channel has been open longest. */
  operator?: string;
}

export interface HttpFetch {
  /** For a host's `rpc` option: `rpc: { 'http-fetch': web.handler }`. It answers no request. */
  handler(channel: RpcChannel, ctx?: { user?: string | null; fingerprint?: string | null }): void;
  /**
   * Ask for a request. The URL is absolute: there is no page to resolve it against. Resolves with a `Response` whose `url` and `redirected` are what the operator
   * said, and whose body is as the destination sent it, never decompressed (see `content-encoding`). A 4xx or 5xx is a response.
   */
  fetch(url: string | URL, init?: HttpFetchInit): Promise<Response>;
  /** The operators that fetch for this host now, the longest-connected first. */
  readonly operators: ReadonlyArray<{ username: string | null; fingerprint: string | null }>;
}

/** The asking side of `http-fetch`. `maxResponseBytes` (8 MiB) bounds one response body, and what is held of it for a slow reader: that many bytes, in blocks of 64 KiB. */
export function createHttpFetch(options?: { maxResponseBytes?: number }): HttpFetch;
