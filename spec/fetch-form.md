# The fetch form: an HTTP request that somebody else makes for you

Version 1 (the `version` field of [`fetch-form.vectors.json`](fetch-form.vectors.json)).

A program that cannot make an HTTP request itself (a web page, bound by CORS) asks a peer that can. The **asker** names a URL, a method
and some headers; the **fetcher** makes the request from its own machine, under its own rules, and hands back a status, some headers and a
body. This document is the contract between them: what may be asked, what is sent on, what comes back, how a redirect is followed, and the names
of the refusals. It has two users:

- `http-fetch`, an rpc protocol of wsh: a host (a page) asks its operator over the session that is already open. Its wire shape is
  [below](#over-a-wsh-session-http-fetch). **Status: a host asks with `@johnhenry/wsh/http-fetch` (JavaScript); an operator answers with
  `@johnhenry/wsh/http-fetch-operator` (Node, and the command `wsh-http-fetch`) or with Rust `wsh http-fetch` (`wsh_client::http_fetch`)** (#356).
- the fetch form of `@johnhenry/browsermesh-egress`, from which the rules were lifted. It has its own wire and its own grants.

**The fetcher is the HTTP client, so it reads everything**: the URL, the headers, both bodies, also for `https:`. The asker cannot check a
certificate itself, and what it gets is the fetcher's word. Whoever offers the form lends its network position to the asker, which is why nothing
is allowed until the fetcher's own rules allow it.

## 1. The request

1. **The URL** is absolute, `http:` or `https:`, without credentials, at most 8192 characters before and after parsing (`bad-url`). The
   fragment is dropped. It is parsed as the WHATWG URL standard says, so `http://Example.COM` is `example.com` and `http://127.1` is `127.0.0.1`.
2. **The host** is a DNS name (labels of 1 to 63 letters, digits and hyphens, no hyphen at an end, 253 characters in all, no trailing dot, not
   all labels numeric) or an address, and **the port** 1 to 65535, by default the scheme's (`bad-destination`). Which addresses may be written
   is a **host class**, which a user of this document declares:

   | Class | Accepts | Used by |
   | --- | --- | --- |
   | `any-address` | names, IPv4, and IPv6 in brackets | `http-fetch` |
   | `name-or-ipv4` | names and IPv4 | browsermesh-egress (which also refuses a host that looks like a pod id) |

3. **The method** is one the fetcher allows: `GET` and `HEAD` unless its operator lists more of `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`
   (`method-not-allowed`). `CONNECT` and `TRACE` are never allowed, and cannot be listed. A method is upper case, and a `GET` or `HEAD` has no body
   (`bad-request`).
4. **The headers** are a list of at most 100 `[name, value]` pairs: a name is an HTTP token of at most 64 characters, a value at most 8192
   characters without control characters other than tab. One malformed pair refuses the request (`bad-request`), and so does a block larger than
   the fetcher's limit.
5. **The allow rule** of the fetcher must cover the host and port (`no-grant`). It is judged before any lookup, and the answer does not say
   whether the destination exists.

## 2. What is sent

The request headers are an **allow-list**; everything else the asker sent is dropped without a word:

`accept`, `accept-language`, `authorization`, `cache-control`, `content-length`, `content-type`, `if-match`, `if-modified-since`,
`if-none-match`, `if-range`, `if-unmodified-since`, `pragma`, `range`

A name given more than once is sent once, its values joined with `, `; of `authorization` and `content-length` the last one counts.
`content-length` is sent only when it is 1 to 15 digits, and a fetcher that has the whole body sends the
length of that body instead. The fetcher sets `host` from the URL, `accept-encoding: identity`, `connection: close` and a
`user-agent` of its own. When the asker gives no `accept` it may add `accept: */*`, which means the same as none. It adds no cookie, no `origin`, no `referer` and no credential of its own.

**The address is checked, then dialled.** The name is resolved once per hop, the answers are judged by the address classes
([`address-class.vectors.json`](address-class.vectors.json)), and the connection goes to an address that passed: a second DNS answer changes
nothing (`destination-refused`, with `addressClass`). For `https:` the name is what SNI and the certificate check use.

## 3. Redirects

Followed by the fetcher, hop by hop. Each hop is a new request, judged again from the start: its allow rule, its lookup, its address. A redirect
is a 301, 302, 303, 307 or 308 **with** a `Location`; without one it is an ordinary response, and with `redirect: 'manual'` every 3xx is. For
each, in this order:

1. More than the fetcher's `maxRedirects` (5) already followed: `too-many-redirects`.
2. `Location` is resolved against the URL that answered and must pass section 1, rules 1 and 2: `redirect-refused` otherwise.
3. From `https:` to `http:`: `redirect-refused`. (From `http:` to `https:` is fine.)
4. The method: a 303 becomes `GET`, except after `HEAD`, which stays; a 301 or 302 after `POST` becomes `GET`. The body goes, and with it
   `content-type` and `content-length`. Any other redirect keeps the method, and if the request had a body it is `redirect-refused`: a body is
   not kept to be sent twice.
5. `authorization` goes only to the **origin** (scheme, host and port) the asker named. On any other it is dropped. A fetcher may leave it off from
   then on, also when a later redirect leads back; `http-fetch`'s does.
6. The allow rule must cover the new host and port: `redirect-refused` otherwise, before any lookup.

## 4. What comes back

The status, the final URL, whether a redirect was followed, the headers that are on this **allow-list**, and the body as the destination sent it,
never decompressed:

`accept-ranges`, `age`, `cache-control`, `content-disposition`, `content-encoding`, `content-language`, `content-length`, `content-range`,
`content-type`, `date`, `etag`, `expires`, `last-modified`, `location`, `retry-after`, `vary`, `www-authenticate`, `link`,
`docker-distribution-api-version`, `docker-content-digest`, `ratelimit-limit`, `ratelimit-remaining`, `ratelimit-reset`, `x-ratelimit-limit`,
`x-ratelimit-remaining`, `x-ratelimit-reset`

Repeated headers stay separate pairs. A malformed value is dropped, the rest kept; at most 100 are handed on; a block over the fetcher's limit is
`bad-response`. A fetcher may also refuse a head of more than 100 header lines (`bad-response`). So no cookie, hop-by-hop or proxy header ever comes back. **The asker applies the same list to what it is told**, so a fetcher
cannot add to it. A header that carries a URL (`location`, `link`, the realm of `www-authenticate`) is the destination's word: a request
to it is a new request.

A status outside 200 to 599 is `bad-response`. HEAD, 204, 205 and 304 have no body. A 4xx or 5xx is a response, not a refusal.

## 5. Budgets

| Budget | Default | Spent |
| --- | --- | --- |
| request body | 1 MiB | `budget-exceeded`, `budget: 'fetch-request-bytes'` |
| response body | 8 MiB | the body ends with `byte-budget` |
| requests open at once | the fetcher's to say; 64 on an rpc channel at most | `budget-exceeded`, `budget: 'fetch-concurrent'` |
| header block, each way | 16 KiB | `bad-request`, `bad-response` |
| redirects | 5 | `too-many-redirects` |
| time to the final response head, every hop together | 30 s | `connect-failed`, `detail: 'timeout'` |
| the whole fetch | 30 s | before the head `connect-failed` with `timeout`, after it the body ends with `time-budget` |

Every budget is the fetcher's to set. A response that was cut by one is never passed on as a complete one.

## 6. Refusals

A refusal comes before the response head, and has one of these codes and only the extra field its code defines.

| Code | Means | Extra |
| --- | --- | --- |
| `bad-request` | not shaped as section 1 says | |
| `bad-url` | the URL: does not parse, another scheme, credentials in it, too long | |
| `bad-destination` | the host or the port | |
| `method-not-allowed` | the fetcher does not allow this method | |
| `no-grant` | no allow rule covers the host and port | |
| `credentials-not-allowed` | the request has `authorization` and the fetcher was not told to send any (`http-fetch` only) | |
| `port-blocked` | a port the fetcher never dials | |
| `name-not-found`, `lookup-failed` | the name does not exist; the resolver failed | |
| `destination-refused` | the address is of a class the fetcher does not dial | `addressClass` |
| `connect-failed` | no connection, or no answer in time | `detail`: `refused`, `unreachable`, `timeout`, `certificate`, `failed` |
| `redirect-refused`, `too-many-redirects` | section 3 | |
| `bad-response` | the destination's head is malformed or too large | |
| `budget-exceeded` | a budget is spent before the head | `budget` |

A body that ends early ends with a reason: `byte-budget`, `time-budget`, `idle`, `origin-error`.

## Over a wsh session: `http-fetch`

An [rpc channel](../docs/reference/rpc.md) with the protocol name `http-fetch`. No message type and no feature is new.

- **Who opens, who asks.** The host lists `rpc-protocol:http-fetch`; the **operator** opens the channel, which is how it says that it is willing to
  fetch; the **host** then sends requests on it (either side of an rpc channel may). A host whose operator did not open one has nobody to ask.
  The host side of the channel answers no request.
- **Capability.** Opening it needs `rpc:http-fetch` on the operator's key, like any protocol ([`capabilities.md`](capabilities.md)). That limits the
  operator; what the host may ask for is limited by the operator's own allow rules.
- **The request**, method `fetch`:

  ```
  { url: text, method: text, headers: [[name, value], ...], redirect: 'follow' / 'manual', ? body: bytes }
  ```

  The body travels in the request, so the whole message must fit the channel's message limit (1 MiB by default) whatever the body budget says.
  The host refuses a larger one itself, with `budget-exceeded` and `fetch-request-bytes`. An unknown member is ignored. An rpc channel answers a request over its limit of requests in
  flight with code `-32002`; the host reads that as `budget-exceeded` with `fetch-concurrent`.
- **The answer** is a series of `$/progress` chunks for that request and then its result:

  ```
  chunk 1:       { head: { status: uint, statusText: text, headers: [[name, value], ...], url: text, redirected: bool } }
  chunk 2 .. n:  bytes      ; 1 to 65536 each, the body in order
  result:        { bytes: uint }   ; how many the body had
  ```

  A host that has not got exactly `bytes` bytes fails the body. A chunk that is not of this shape, a second head or a byte before the head ends the request.
- **Failing.** A refusal is an error response without any chunk before it, code `-32003`, `data: { reason: <code>, ... }` with the extra field of section 6.
  A body that ends early is an error response after the head, code `-32001`, `data: { reason: <reason> }`.
- **Cancel.** `$/cancel` for the request stops the fetch and closes its connection. The channel closing does the same for every request on it.
- **What is held.** `$/progress` has no acknowledgement of its own: a host that reads slowly holds at most the response budget. The operator
  writes the next chunk only when the channel has taken the last.
- **On a relay.** A sealed session hides all of it from the relay; on an unsealed one the relay reads the URL, the headers and the bodies.

The allow rules take the `gateway-rule` notation of [`hostport.md`](hostport.md), with two points of its own. A name that only an address block could cover is looked up, and is
`no-grant` when no address of it is in the block. And an address that is not public is opened only by a rule that is this address (`127.0.0.1:8080`), for a request
that has it as an address in its URL. A block, `*` or a name opens public addresses only, and a name is refused when any of its addresses is not public (`destination-refused`).
This is stricter than the gateway of `wsh-server`, where a block opens the private addresses in it.

## The vectors

`fetch-form.vectors.json` has `target` (per host class), `method`, `requestHeaders`, `responseHeaders` and `redirect` (one step: what was asked and
answered, and the next request or the refusal), and the lists of sections 2, 4 and 6 as data. The allow rule, lookups and budgets of
bytes and time need a network or a clock, and are not in them.
