# The loopback Wisp relay and its policy (wsh #362)

Status: implemented in JS (`@johnhenry/wsh/wisp`, `wsh-wisp`). The Rust relay (`wsh wisp`) is a follow-up and reads the
same policy file. The policy fields are those of the shared relay policy format (wsh #364, design in progress); this
document is the subset this relay reads until #364 lands, and where the two differ, #364 wins and this file follows.

## 1. What it is

A [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) server (v1 and v2) on a WebSocket at
`ws://<loopback>:<port><path>` (default path `/wisp/`). It gives a web page that runs workloads in the browser outbound
TCP (and UDP, if turned on) through the computer it runs on. It is off unless started, and it is an **open relay for the
allowed origins, within the policy**.

## 2. Listening

- The listening address MUST be a loopback address (`127.0.0.0/8`, `::1`; `localhost` means `127.0.0.1`). Any other
  address is refused before anything is bound. After binding, the bound address is checked again.
- Only the WebSocket upgrade on exactly `<path>` is served. Another path: HTTP 404. A plain HTTP request: 426.
- The Wisp version is 2 when the upgrade request carries `Sec-WebSocket-Protocol`, else 1 (wisp-js's own rule).

## 3. The policy document

A JSON object. A document that is **missing, unreadable, not JSON, or invalid by any rule below refuses everything**:
the relay does not start (`wsh-wisp` exits 2), and a relay given such a policy in code answers every upgrade with 403.
No rule ever turns a mistake into "allow".

| Field | Type | Default | Meaning |
|---|---|---|---|
| `allowedOrigins` | array of strings | (required) | Exact page origins, written as a browser sends `Origin`: `scheme://host[:port]`, lower case, default port left out, no path. `http` and `https` only. No wildcards; `"null"` is refused. An empty array allows nobody. |
| `ports` | array of integers 1-65535 | `[80, 443]` | Destination ports allowed. 25, 465 and 587 are refused even when listed. |
| `udp` | boolean | `false` | UDP streams. When false, a UDP CONNECT is refused and v2's UDP extension is not offered. |
| `addresses` | string | `"public"` | The only mode: public addresses only (section 5). |
| `caps` | object | see below | Each field optional; a missing one takes its default. |
| `$schema` | string | | Ignored. |
| `version` | `1` | | If present, must be 1. |
| `allowedPeers`, `allowedKeys` | array | | #364 fields for relays reached over a peer link. Must be absent or empty here; a non-empty list is refused (it cannot be honoured, and ignoring it would widen the policy). |
| `registryProxy` | object | | #364 field. `enabled: true` is refused here. |

Any other top-level field, and any unknown field in `caps`, makes the document invalid (unknown fields are refused, not
ignored).

`caps` (all positive integers):

| Field | Default | Meaning |
|---|---|---|
| `perClient` | 4 | WebSocket connections open at once from one client, that is one origin. Past it: HTTP 429. |
| `total` | 64 | Streams open at once over the whole relay. Past it: CLOSE `0x49`. |
| `streamsPerConnection` | 32 | Streams open at once on one Wisp connection. Past it: CLOSE `0x49`. |
| `bytesPerConnection` | 1073741824 | Bytes carried over one connection in its life, both directions (stream payload). A chunk that would pass it is not carried; the WebSocket is closed with 1008. |
| `perHost` | 16 | Streams open at once to one destination host over the whole relay, keyed by the address actually dialled (so two names for one address share it). Past it: CLOSE `0x49`. |
| `idleTimeout` | 300000 | Milliseconds. A stream that carried no byte either way for this long is closed with `0x47`; a connection with no stream and no message for this long is closed (1000). |

## 4. Admission (who)

An upgrade is accepted only if the relay is not killed, the path matches, the policy is not refuse-all, the `Origin`
header is present and exactly one of `allowedOrigins`, and that origin has fewer than `perClient` connections open.

## 5. Destinations (where)

For each CONNECT, in order: the relay is not killed; UDP only if `udp`; the port is not a mail port; the port is listed;
the host is an IP literal (IPv6 may be bracketed) or an RFC 1123 name (else `0x41`); `streamsPerConnection` and `total`
have room. Then:

1. The host is resolved once (an IP literal is its own answer). There is no cache between streams.
2. Every answer is classified with the host classes of `@johnhenry/wsh/address-guard` (`spec/address-class.vectors.json`,
   shared with the Rust server). Only `public` passes. IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) and 6to4
   (`2002::/16`) addresses are classified as the IPv4 address they wrap; Teredo (`2001::/32`) is refused whatever it wraps,
   because its addresses are obfuscated and reached through a relay this computer does not run.
3. If no answer passes: CLOSE `0x48`. Otherwise the first answer that passed is the destination; `perHost` is checked
   against it.
4. The connection is made to that address, never to the name, so the address that was checked is the address dialled
   (DNS rebinding cannot swap it).

Failures after the policy passed are not refusals: no such name `0x42`, connection refused `0x44`, timeout `0x43`.

## 6. Kill switch and counters

The kill switch (`kill()`; `wsh-wisp`: SIGINT, SIGTERM, SIGHUP) refuses everything from then on, destroys every
destination socket, terminates every WebSocket and closes the listening socket. Counters: open connections, open streams,
streams opened, bytes up (page to destination) and down, failed connects, refusals by reason (`policy`, `origin`, `path`,
`per-client`, `killed`, `udp`, `port`, `mail-port`, `invalid-host`, `address`, `streams-per-connection`, `total`,
`per-host`) and cuts by reason (`idle`, `bytes-per-connection`, `killed`). `wsh-wisp` prints them on SIGUSR2 and on exit.

## 7. On start

The relay prints exactly what it allows: the URL, the policy file, the origins, the address rule, the effective ports and
the mail ports (with any that were listed but are refused), whether UDP is on, and every cap.
