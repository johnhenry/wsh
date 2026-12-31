/**
 * `@johnhenry/wsh/http-fetch-operator`: the answering side of the rpc protocol `http-fetch` (#356, `spec/fetch-form.md`), for Node. It makes the HTTP requests a host
 * asks for from this machine, so it lends this machine's network position to the host: see the Security model.
 */
import type { Socket } from 'node:net';
import type { RpcChannel, WshClient } from './index.js';
import type { HttpFetchEnd, HttpFetchRefusal } from './http-fetch.js';

/** One request, when it is over. Never a path, a query, a header or a body. */
export interface HttpFetchEvent {
  /** Of the request the host asked for; undefined when it was not a readable request. */
  readonly method?: string;
  /** Of the last hop that was tried. */
  readonly host?: string;
  readonly port?: number;
  readonly status?: number;
  /** Bytes of the body handed to the host. */
  readonly bytes: number;
  readonly redirects: number;
  /** Why there was no response. */
  readonly refused?: HttpFetchRefusal;
  /** Why the body stopped early; `cancelled`: the host, or the channel closing. */
  readonly ended?: HttpFetchEnd | 'cancelled';
  /** `HttpFetchOperator.unsettled` at that moment, this request included. One that stays up means a resolver or a `dial` that never answers. */
  readonly unsettled: number;
}

export interface HttpFetchOperatorOptions {
  /**
   * Which hosts and ports may be fetched from: destination rules of `spec/hostport.md`, class `gateway-rule` (`api.example:443`, `*.example.com:443`, `example.com` for every
   * port, `93.184.216.0/24:443`, `*`). Default: none, and every request is refused. A text that is no rule, or that names no host (`*:443`), is a `TypeError`. Only public addresses are dialled, unless a rule is the very address the host asks for
   * (`127.0.0.1:8080`): a name, a block or `*` never opens one that is not public.
   */
  allow?: readonly string[];
  /** Default `['GET', 'HEAD']`. `CONNECT` and `TRACE` cannot be listed. */
  methods?: ReadonlyArray<'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS'>;
  /** Send the `authorization` header a host gives, to the origin it named only. Default false: such a request is refused with `credentials-not-allowed`. */
  allowCredentials?: boolean;
  /** Default 1 MiB. */
  maxRequestBytes?: number;
  /** Default 8 MiB. */
  maxResponseBytes?: number;
  /** Each way. Default 16 KiB, at most 1 MiB. */
  maxHeaderBytes?: number;
  /** Default 5, at most 20. */
  maxRedirects?: number;
  /**
   * Requests at once, over every channel of this operator. Default 16. A request that is over, cancelled ones too, counts until every lookup and `dial` it started has
   * settled: see `unsettled`.
   */
  maxConcurrent?: number;
  /**
   * The share of `maxConcurrent` one host may take, over all its channels (see `serve`). Default: half, rounded up. On each channel a request that is over also counts while
   * the host has not taken what was written to it. A number above `maxConcurrent` means no share limit.
   */
  maxConcurrentPerChannel?: number;
  /** To the final response head, every hop together. Default 30000. */
  headTimeoutMs?: number;
  /** The whole of one request. Default 30000. */
  timeoutMs?: number;
  /** Default `wsh-http-fetch`. */
  userAgent?: string;
  /** Every answer for a name, asked once for each hop. Default: the system resolver, asked for one name at a time for each host. One that never settles holds its request's place in `maxConcurrent`. */
  lookup?: (name: string, options: { family: 0 | 4 | 6 }) => Promise<ReadonlyArray<string | { address: string }>>;
  /** Connect a TCP socket to this address, which has been checked. Default: Node's own. One that never settles holds its request's place: heed `signal`. */
  dial?: (target: { address: string; port: number; family: 4 | 6; signal: AbortSignal }) => Promise<Socket>;
  onEvent?: (event: HttpFetchEvent) => void;
}

export interface HttpFetchOperator {
  /**
   * Open the `http-fetch` channel to the host `client` is logged in to, and answer on it. Rejects as `client.openRpc` does when the host does not offer the protocol or this key
   * may not open it. Closing the channel stops it, with every request on it.
   *
   * A host has one share of `maxConcurrent`, however often it is connected to: it is told by its key, when that was `pinned` or `known` (`client.hostKey.status`), or by
   * `host`, a name you give it. Any other one has a share for each channel, and what all of these left unsettled counts in it: such a host could show another key each time.
   */
  serve(client: WshClient, options?: { host?: string }): Promise<RpcChannel>;
  /** Answer on an rpc channel opened another way. Without `host` (see `serve`) the channel has a share of its own. */
  answer(channel: RpcChannel, options?: { host?: string }): void;
  /** Requests being answered now. */
  readonly running: number;
  /** Requests that are over and still hold a place in `maxConcurrent`, because a lookup or a `dial` they started has not settled. At `maxConcurrent` every request is refused. */
  readonly unsettled: number;
}

/** The answering side of `http-fetch`. Without `allow` it refuses every request. */
export function createHttpFetchOperator(options?: HttpFetchOperatorOptions): HttpFetchOperator;
