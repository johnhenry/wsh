# The loopback Wisp relay and its policy (wsh #362)

Status: implemented in JS (`@johnhenry/wsh/wisp`, `wsh-wisp`), on the Wisp core of #363 (`spec/wisp-core.md`: one guard,
one session, the transports), and in Rust (`wsh wisp`, #368, on `wsh_core::wisp_session`), with the same policy file. The policy is the
relay policy format, version 1 (#364, `spec/relay-policy.md`, `src/relay-policy.mjs`); this relay reads all of it, and
where this file and that one differ, that one wins.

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

The relay policy format, version 1: `spec/relay-policy.md` and `spec/relay-policy.schema.json`. In short: `version: 1` is
required and unknown fields are refused; a document that is **missing, unreadable, not JSON, of an unknown version or
invalid by any rule refuses everything**: the relay does not start (`wsh-wisp` and `wsh wisp` exit 2), and a relay given such a policy in
code answers every upgrade with 403. No rule ever turns a mistake into "allow".

This relay admits by `allowedOrigins` (a WebSocket from a page carries an `Origin`); `allowedKeys` admits nobody here,
because a WebSocket upgrade carries no key. `ports` (with ranges), `destinations`, `udp`, `addresses` and `caps` apply as the
format says. The caps (defaults from the format):

| Field | Default | Here |
|---|---|---|
| `perClient` | 32 | Streams open at once for one client: one origin together with the remote address, over all its connections. Past it: CLOSE `0x49`. |
| `total` | 128 | Streams open at once over the whole relay. Past it: CLOSE `0x49`. |
| `streamsPerConnection` | 32 | Streams open at once on one Wisp connection. Past it: CLOSE `0x49`. |
| `bytesPerConnection` | 1073741824 | Bytes carried over one connection in its life, both directions (stream payload). Past it: every stream of the connection is closed with `0x49`, then the WebSocket with 1008. |
| `perHost` | 8 | Streams open at once of one client to one dialled address (so two names for one address share it, and so do two spellings of one address, an IPv4-mapped, NAT64 or 6to4 address being the IPv4 address it carries). Past it: CLOSE `0x49`. |
| `idleTimeout` | 300 | Seconds. A stream that carried no byte either way for this long is closed with `0x47`; a connection left with no stream is then closed. |

## 4. Admission (who)

An upgrade is accepted only if the relay is not killed, the path matches, the policy is not refuse-all, and the `Origin`
header is present and exactly one of `allowedOrigins` (otherwise 403; 503 when killed).

## 5. Destinations (where)

Each CONNECT runs the core guard's checks, in order (`spec/wisp-core.md` section 6.1): not killed and a policy (`0x48`);
UDP only if `udp` and a UDP dialler (`0x48`); not a mail port (`0x48`); the port listed (`0x48`); the host an IP literal
(IPv6 may be bracketed) or a name, legacy IPv4 spellings such as `127.1` refused (`0x41`); `destinations`, when present
(`0x48`); then `streamsPerConnection`, `perClient` and `total` (`0x49`). Then:

1. The host is resolved once (an IP literal is its own answer). There is no cache between streams.
2. Every answer is classified with the host classes of `@johnhenry/wsh/address-guard` (`spec/address-class.vectors.json`,
   shared with the Rust server). Only `public` passes. IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) and 6to4
   (`2002::/16`) addresses are classified as the IPv4 address they wrap; Teredo (`2001::/32`) is refused whatever it wraps,
   because its addresses are obfuscated and reached through a relay this computer does not run.
3. **If any answer is not public, the name is refused** (CLOSE `0x48`), as egress does: a name that answers with a private
   address next to a public one is not dialled at all. Otherwise `perHost` is checked against the first answer (`0x49`).
4. The connection is made to that address, never to the name, so the address that was checked is the address dialled
   (DNS rebinding cannot swap it). A refused connection tries the next answer.

Failures after the policy passed are not refusals: no such name `0x42`, connection refused `0x44`, timeout `0x43`.

## 6. Kill switch and counters

The kill switch (`kill()`; `wsh-wisp` and `wsh wisp`: SIGINT, SIGTERM, SIGHUP) refuses everything from then on, destroys every
destination socket, terminates every WebSocket and closes the listening socket. Counters: open connections, open streams,
streams opened, bytes up (page to destination) and down, failed connects, refusals by reason (`policy`, `origin`, `path`,
`per-client`, `killed`, `udp`, `port`, `mail-port`, `invalid-host`, `address`, `streams-per-connection`, `total`,
`destination`, `per-host`) and cuts by reason (`idle`, `bytes-per-connection`, `killed`, `policy-invalid`), plus the core
guard's own counters in `guard`. Both commands print them on SIGUSR2 and on exit.

## 7. On start

The relay prints exactly what it allows: the URL, the policy file, the origins, the address rule, the effective ports and
the mail ports (with any that were listed but are refused), whether UDP is on, and every cap.
