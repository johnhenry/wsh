# A transport-neutral Wisp core with one guard layer

Status: **approved by the maintainers (2026-12-12, recorded on [#366](https://github.com/johnhenry/wsh/pull/366)) and implemented in
`src/wisp/` for [#363](https://github.com/johnhenry/wsh/issues/363).** Written 2026-12-12 against `main` (`@johnhenry/wsh` 0.66.0)
and `@mercuryworkshop/wisp-js` 0.5.4. The policy it applies is the relay policy format of
[#364](https://github.com/johnhenry/wsh/issues/364) (`spec/relay-policy.md`, `src/relay-policy.mjs`). Its first two users are
the wsh local relay ([#362](https://github.com/johnhenry/wsh/issues/362), `wsh-wisp`, now built on this core) and Wisp over
browsermesh egress ([johnhenry/browsermesh#487](https://github.com/johnhenry/browsermesh/issues/487), not moved yet).
Section 11 lists the names the code settled on, where they differ from the design text below. **Changed since:** the frame codec is
wsh's own (`src/wisp/frames.mjs`), so wisp-js is no longer needed at runtime; where the text below takes the codec from wisp-js
(sections 0, 2, 3, 4 and 9), section 11 has what the code does.

## 0. The short version

1. **Where:** an entry point of the existing package, **`@johnhenry/wsh/wisp`**, in this repository. Not a new repository, not
   a browsermesh package. The guard it needs is already here (`@johnhenry/wsh/address-guard`, `spec/address-class.vectors.json`,
   the hostport notation of #358), browsermesh already depends on wsh and not the reverse, and an entry point needs no new
   publish workflow or npm trust.
2. **Build on, not wrap:** use `@mercuryworkshop/wisp-js`'s **frame codec and v2 extension classes**, unchanged, as an optional
   peer dependency, and own the server side (the stream table, CONTINUE, close reasons, and the calls into the guard). Its
   server keeps its options in one process-wide object, resolves a name to one address through a process-wide cache, has no
   per-client accounting, no byte caps, no idle cut, no counters and no kill switch, and its client builds its own WebSocket.
   The codec is the part where interoperability lives, so it comes from upstream.
3. **Transports** are message carriers with one small interface: a WebSocket, an `RTCDataChannel`, and a byte stream with a
   length prefix (a wsh channel, a browsermesh protocol stream pair). Backpressure: the transport's `bufferedAmount` gates
   relay to client, and Wisp CONTINUE gates client to relay.
4. **One guard** (`createRelayGuard`) does all the checking: who is admitted, ports (mail ports always refused), UDP off unless
   on, public addresses judged on the address actually dialled, caps, the idle cut, a kill switch and counters. Every relay
   built on the core shares it, and so do its tests.
5. **#362 and #487 move onto it** without changing what their users see: same policy file, same flags, same refusals.

## 1. What exists today

| Piece | Where | What it gives the core |
| --- | --- | --- |
| Address classifier | `src/address-class.mjs`, `@johnhenry/wsh/address-guard` | `classifyAddress`, `isPublicAddress`, `checkAddress`: IPv4-mapped, NAT64 and 6to4 judged by the IPv4 address they carry, Teredo never public. Pure, browser-safe |
| Resolve once, dial the checked address | `resolveChecked`, `dialChecked`, `dialUdpChecked` (same module) | every answer checked, optional `refuseMixed`, the socket connected to an address that passed, never to the name again; UDP sockets `connect()`ed so other sources are dropped |
| Address vectors | `spec/address-class.vectors.json` | run by the Node gateway and the Rust `wsh-server` alike |
| Hostport notation | `spec/capabilities.md` (`hostport`); #358 makes it one parser with host classes | the `destinations` field of the policy |
| Backpressure precedent | `src/pipe-relay.mjs` | pause the sending socket when the receiver's `bufferedAmount` passes `highWaterBytes` (1 MiB), resume below half; close a socket that cannot pause rather than buffer without bound |
| Message duplex contract | `spec/duplex-binding.md`, `@johnhenry/wsh/duplex` | a duplex of byte messages with a returned-promise `send`, a known `maxMessageBytes` and bounded buffering |
| Policy format | #364 | `allowedOrigins`, `allowedKeys`, `destinations`, `ports`, `udp`, `addresses`, `caps`, `registryProxy`; missing or invalid means refuse everything |

Nothing in this repository speaks Wisp today. (`packages/browsermesh-transport/src/wisp-client.mjs` in the browsermesh
repository is a different, older framing: its CONNECT payload is `host NUL port` and its close reasons are `0x00`-`0x05`,
where the [Wisp protocol](https://github.com/MercuryWorkshop/wisp-protocol) has a stream type, a little-endian port and the
hostname, and close reasons such as `0x41`-`0x49`. It does not talk to a standard Wisp server and is not a base for this.)

## 2. Where it lives, and its name

**Proposal: `@johnhenry/wsh/wisp`, a new entry point of `@johnhenry/wsh`, source in `src/wisp/`.**

| Option | For | Against |
| --- | --- | --- |
| **An entry point of `@johnhenry/wsh` (chosen)** | the guard's pieces are already here and tested against shared vectors; the package already ships narrow entries (`./address-guard`, `./pipe-relay`, `./gateway`, `./duplex`) that bundlers can take alone; browsermesh-egress already peer-depends on wsh (`>=0.55.0`) for its Node dialer; no new repository, CI, publish workflow or npm trusted publisher | the package grows; wsh's own users who never run a relay carry the source (not the dependency: see below) |
| A second package in this repository | its own version | the repository has no workspaces; a second package means a second publish workflow and a new npm trust entry, which are fleet-wide changes, for a module of a few hundred lines |
| A browsermesh package | egress is a user | wrong direction: `wsh wisp` (#362) would depend on browsermesh, which depends on wsh |
| A new repository (`@johnhenry/wisp-relay`) | neutral name; a home for other languages | a third place to keep the address guard in step with, or a dependency on wsh anyway; new CI, publish workflow and npm trust |

The name says what it is (Wisp) and where its trust rules come from (wsh's guard). `@mercuryworkshop/wisp-js` becomes an
**optional peer dependency** of `@johnhenry/wsh` (as `ws` already is), loaded only by `./wisp`, so a wsh user who never imports
`./wisp` installs nothing new. A Rust counterpart, if wanted, is a follow-up in `crates/wsh-core` on the `wisp-mux` crate, and
runs the same vectors.

Exports (names to settle in the code PR):

```js
import {
  parseRelayPolicy,      // text or object -> frozen effective policy; throws RelayPolicyError { field, rule } (never a partial policy)
  createRelayGuard,      // the guard (section 6)
  createWispRelay,       // the session layer: serve Wisp over a transport, through a guard
  websocketTransport, dataChannelTransport, framedStreamTransport,   // section 5
  WISP_CLOSE,            // close reasons, re-exported from wisp-js's codec
} from '@johnhenry/wsh/wisp'
```

## 3. Build on wisp-js, or wrap it

`@mercuryworkshop/wisp-js` (LGPL-3.0-or-later, 0.5.4) was read from its npm tarball. In this document **wrap** means: run its
`ServerConnection` unchanged and put the guard around it. **Build on** means: take its protocol pieces and own the server's
state machine.

### What it gives

| | Where | Notes |
| --- | --- | --- |
| Frame codec, v1 and v2 | `src/packet.mjs` | `WispPacket`, `ConnectPayload`, `DataPayload`, `ContinuePayload`, `ClosePayload`, `InfoPayload`, `stream_types`, `close_reasons` (`0x01`-`0x04`, `0x41`-`0x49`, `0x81`, `0xc0`-`0xc2`) |
| v2 handshake and extensions | `src/extensions.mjs`, `ServerConnection.setup_wisp_v2` | INFO exchange, extension negotiation; UDP (`0x01`), password auth (`0x02`), MOTD (`0x04`) |
| A server per connection | `src/server/connection.mjs` | `new ServerConnection(ws, path, { TCPSocket, UDPSocket, ping_interval, wisp_version, wisp_extensions })`: takes any WebSocket-shaped object and socket classes; sends an initial CONTINUE, then a CONTINUE every `send_buffer_size / 2` packets written |
| Destination filter | `src/server/filter.mjs` | host and port allow/deny lists (regular expressions, ranges), `allow_direct_ip`, private and loopback switches; IPv4-mapped unwrapped, 6to4 and Teredo blocked; `stream_limit_total` and `stream_limit_per_host` per connection |
| A client | `src/client/connection.mjs` | v2 with fallback to v1, CONTINUE honoured per stream |

### What it lacks, for this

1. **One policy per process.** `options` (`src/server/options.mjs`) is a module-level object that every connection reads: two
   relays in one process (a laptop relay and an egress provider, or two tests) cannot have different rules.
2. **Resolution.** `lookup_ip` returns **one** address (the first answer) through a process-wide cache that also caches
   failures (`dns_ttl`, 120 s). The filter then checks that address and the socket connects to it, which is rebinding-safe for
   that one answer, but the other answers are never seen (no `refuseMixed`), and in a browser `lookup_ip` returns the name
   unchanged.
3. **Address classes.** The checks are `ipaddr.js` range names. NAT64 (`64:ff9b::/96`) is not in its lists, so a NAT64 address
   that carries a private IPv4 address is not refused; wsh's classifier and vectors judge it by the IPv4 address it carries.
4. **No per-client accounting.** Stream limits count one connection. A socket class is constructed with `(hostname, port)`
   only, so it cannot know who asked without a closure per connection. No byte caps, no idle cut, no counters, no kill switch.
5. **Defaults that are the opposite of ours:** `allow_udp_streams: true`, `allow_direct_ip: true`, no port list.
6. **Refusal reasons.** A refusal raised in a socket class reaches the client as `NetworkError` (`0x03`), not `HostBlocked`
   (`0x48`) or `ConnThrottled` (`0x49`); errors while routing a frame are logged and swallowed.
7. **Transport.** The server's `AsyncWebSocket` throttles when `bufferedAmount` passes 32 MiB, by polling every 10 ms. The
   client always constructs its own WebSocket from a URL (`compat.WebSocket`), so a data channel or a wsh channel cannot be
   handed to it.
8. **Global logging** (`src/logging.mjs`) and a dependency list (`ws`, `bufferutil`, `commander`, `ipaddr.js`) sized for its own
   command-line server.

### Decision: build on it

- **Take** `packet.mjs` and `extensions.mjs` through the package's own exports (`packet`, `extensions` from
  `@mercuryworkshop/wisp-js/client`, which in a browser bundle resolves to its browser compat file). These are the parts where a
  mismatch breaks interoperability, and the browsermesh framing above shows what happens when a Wisp is written from memory.
- **Own** the server session: about the size of `server/connection.mjs` (350 lines), written against the transport interface
  (section 5) and the guard (section 6). That is where every gap above sits; wrapping would leave the core fighting the
  process-wide options, the one-address lookup and the close reasons from outside.
- **Depend, do not copy.** wisp-js is LGPL-3.0-or-later. Using it unmodified as an npm dependency of an MIT package is fine;
  copying or adapting its source into `src/` would put that code under the LGPL. So nothing is vendored. A fix the core needs in
  the codec goes upstream as a pull request.
- **Interop is tested, not assumed:** wisp-js's own client (v1 and v2) against the core's server, and the core's frames against
  wisp-js's parser (section 9).
- **The first implementation may wrap.** #362 is likely to ship on wisp-js's `ServerConnection` with its checks in injected
  socket classes. That is a reasonable first step; section 8 is how it then moves onto the core.

Writing our own codec as well (no dependency at all) stays possible if the dependency's weight or license becomes a problem.
The frames are small, but INFO, extension negotiation and the close-reason table are where independent implementations drift.

## 4. Layers

```
 transport adapter       websocketTransport / dataChannelTransport / framedStreamTransport
        |   one Wisp frame per message; bufferedAmount; onDrain; verified client identity
 session (createWispRelay)  wisp-js codec; v1/v2 handshake; stream table; CONTINUE; close reasons
        |   admit(client) once, openStream(...) per CONNECT, account(...) per DATA
 guard (createRelayGuard)   policy; who; ports; UDP; destinations; caps; resolve once; class check; idle; kill; counters
        |   dial(checkedAddress, port)
 dialer                     Node: address-guard's dialChecked / dialUdpChecked; an embedder may inject its own
```

The session never decides policy and the guard never parses frames. A relay is a transport, a session and a guard; the
listener (a loopback HTTP server, a data channel handler, a protocol handler) is the embedder's.

## 5. Transports and backpressure

### The interface

```ts
interface WispTransport {
  /** Who is on the other end, as the transport verified it. Never read from a Wisp frame. */
  readonly client:
    | { kind: 'origin', origin: string, remoteAddress?: string }  // a WebSocket: the Origin header and the peer address
    | { kind: 'key', fingerprint: string }                         // a peer link or a wsh session: the key it is bound to
  /** The largest message the carrier takes; the session cuts DATA so a frame never exceeds it. */
  readonly maxMessageBytes: number
  /** Queue one frame. Never throws for backpressure; a transport that cannot take more ends itself. */
  send(frame: Uint8Array): void
  /** Bytes accepted by send() and not yet handed to the network. */
  readonly bufferedAmount: number
  /** Called once bufferedAmount falls to or below lowWater after having been above highWater. */
  onDrain(cb: () => void): void
  onMessage(cb: (frame: Uint8Array) => void): void
  onClose(cb: (info: { code?: number, reason?: string }) => void): void
  close(info?: { code?: number, reason?: string }): void
  /** Optional: stop and restart reading from the carrier (a ws socket can; a data channel cannot). */
  pauseReceive?(): void
  resumeReceive?(): void
}
```

Messages, not bytes: every message is exactly one Wisp frame. That is the difference from `spec/duplex-binding.md`, whose
duplex may cut a write anywhere because the layer above reads a byte stream; Wisp frames are not length-prefixed, so a
message carrier must keep boundaries, and a byte carrier gets a length prefix.

### Adapters

| Adapter | Carrier | `bufferedAmount` and drain | `maxMessageBytes` | Identity |
| --- | --- | --- | --- | --- |
| `websocketTransport(ws, { request })` | a server-side `ws` socket at `/wisp/` | `ws.bufferedAmount`; drain from the `send` callback; `pauseReceive` is `ws.pause()` (as the pipe relay does) | 64 KiB by default | the `Origin` header and remote address of the upgrade request. An origin that is not admitted is refused **before** the upgrade (HTTP 403), so no Wisp frame is ever read from it |
| `dataChannelTransport(dc, { peerKey })` | an `RTCDataChannel` (binary, reliable, ordered) | `dc.bufferedAmount`, `bufferedAmountLowThreshold` and `bufferedamountlow` | the smaller of 64 KiB and the SCTP `maxMessageSize` | the key the peer connection was authenticated with, supplied by the embedder |
| `framedStreamTransport(stream, { client })` | any reliable ordered byte stream: a wsh channel, a browsermesh protocol stream pair, a TCP socket | bytes waiting on the stream's write promise | negotiated by the embedder, 64 KiB by default | supplied by the embedder (a wsh login's key fingerprint, a mesh channel's verified peer) |

`framedStreamTransport` puts a 4-byte big-endian length before each frame. A length of 0 or above `maxMessageBytes` ends the
transport. (Over a wsh session the natural carrier is an `rpc` channel with protocol `wisp`, which the capability notation
already has a form for, `rpc:wisp`; whether wsh hosts offer that is a separate decision, open question 5.)

### Relay to client: `bufferedAmount`

The session reads a destination socket only while `transport.bufferedAmount` is below `highWater` (default 1 MiB, the pipe
relay's figure). Above it, every destination socket of that connection is paused; on drain to `lowWater` (half) they resume,
taken round-robin so one busy stream cannot starve the others. A read is cut to `maxMessageBytes - 5` (the frame header).
Memory per connection in this direction is bounded by `highWater` plus one read per stream.

### Client to relay: CONTINUE

The protocol's flow control counts **frames**: the server tells the client, per TCP stream, how many DATA frames it may send
before the next CONTINUE. The session:

- grants each TCP stream `bufferFrames` (default 32) in its first CONTINUE (the connection-wide CONTINUE on stream 0 at the
  start says the same);
- queues a stream's DATA for its destination socket and counts a frame consumed when the socket's write completes (Node's
  write callback), not when it arrives;
- sends a CONTINUE with `buffer_remaining = bufferFrames - queued` once half the grant has been consumed, so a destination that
  stops reading stops the client within one grant;
- closes a stream whose client sends beyond its grant (`0x49`), and the connection if the data queued over all its streams
  passes `maxQueuedBytes` (default 8 MiB; twice that where the transport can pause its input);
- counts each queued frame as 512 bytes beside its data, because frames without data take memory too: data and frames together may be
  `maxQueuedBytes` + 512 x max(`bufferFrames`, 2048), 9 MiB by default (where the transport can pause, twice that and at least 3 MiB
  more: what one read of its socket can still bring). A client can therefore use a whole grant of `bufferFrames` frames of any size whose data fits in
  `maxQueuedBytes`;
- writes what a client sent before its CLOSE, for up to 2 s, and counts it until it is written or the socket is gone. Where the connection would
  be over its limit because of such data, the oldest is dropped before the connection is ended. When the client has left, sockets that still
  write go on, up to eight times the limit over all clients of the server; a connection that is cut, or a guard that is killed, drops them at once.
  How many such sockets there may be is in `spec/relay-policy.md` (`caps`);
- UDP has no CONTINUE (as the protocol says): a datagram that arrives while the socket's queue is full is dropped and counted.

So client-to-relay memory is bounded per connection whatever the client does; a client that follows the protocol usually has no more than
`bufferFrames` frames a stream waiting. Where the transport can pause its input (`pauseReceive`), the session also pauses it while `maxQueuedBytes`
or the limit with the frames is reached; where it cannot (a data channel), CONTINUE and the close above are the bound.

### Replies

A reply (the CLOSE of a refused CONNECT, a CONTINUE) goes out whether the client reads or not. The session counts those that are still in the
transport's `bufferedAmount`, and ends the connection with 1008 `replies-not-read` past 16384 of them. `websocketTransport` does the same for the pongs that `ws`
sends by itself (counted by position in what the socket was given: over TLS the socket always has something left to send). A transport keeps messages that arrive before the session listens up to 1 MiB (each its bytes and 512 more), then closes.

### Name resolution in guests

Wisp has no lookup frame. A guest that resolves names itself needs UDP 53 (so `udp: true` and port 53 in the policy) or DNS
over HTTPS on 443; otherwise the client sends CONNECT **by name** and the relay resolves it, once, under the guard. The core
supports both; a page-side stub resolver that turns a guest's queries into names for CONNECT is the client's business, and is
documented with #362.

## 6. The guard

```js
const guard = createRelayGuard(policy, {
  resolve,               // (name, { signal }) => Promise<string[]>: every answer. Default: address-guard's lookup (Node)
  dial,                  // ({ address, port, signal }) => Promise<socket>: connect to THIS address. Default: Node net, through address-guard
  dialUdp,               // same for a datagram socket. Absent: UDP is refused whatever the policy says
  authorizeDestination,  // optional ({ client, type, host, port }) => true | { reason }: an embedder's own rule; it can only narrow
  connectTimeoutMs,      // default 15000 (address-guard's)
  clock,                 // for idle timers and tests
  onEvent,               // one record per admit, refusal, open, end; never contents
})

const who = guard.admit(transport.client)          // { ok: true, client } | { ok: false, reason }
const s = await who.openStream({ type: 'tcp' | 'udp', host, port, connection, signal })
  // -> { socket, address, family, class, account(direction, bytes) -> boolean, touch(), release(reason) }
  // throws RelayRefusal { reason, closeCode }
guard.kill(reason)       // ends every connection and stream now; the guard refuses everything afterwards; cannot be undone
guard.replacePolicy(p)   // a new valid policy for new streams; null or an invalid one means refuse everything (and #364's reload rule)
guard.counters()         // section 6.4
```

### 6.1 The order of checks for one stream

Each step refuses before the next runs, so a refused request costs no lookup and no dial.

| # | Check | Refusal reason | Wisp CLOSE |
| --- | --- | --- | --- |
| 0 | the guard is killed, or the policy is missing or invalid | `killed` / `no-policy` | `0x48` |
| 1 | UDP asked for, and `udp` is false or there is no `dialUdp` | `udp-off` | `0x48` |
| 2 | port 25, 465 or 587, whatever the policy lists | `mail-port` | `0x48` |
| 3 | port not in `ports` | `port-refused` | `0x48` |
| 4 | the host is not a DNS name, a canonical IPv4 address or an IPv6 address (legacy spellings refused, #360) | `invalid-host` | `0x41` |
| 5 | `destinations` is set and no entry matches | `destination-refused` | `0x48` |
| 6 | the embedder's `authorizeDestination` says no | its reason (egress: `no-grant`) | `0x48` |
| 6 | as many of the connection's questions to it wait for an answer as it may have streams | `cap-per-connection` | `0x49` |
| 7 | `streamsPerConnection`, `perClient` or `total` reached | `cap-per-connection` / `cap-per-client` / `cap-total` | `0x49` |
| 8 | resolve once; refuse if **any** answer is not public (`refuseMixed`, as egress does), or there is none | `address-refused` (with the classes) / `name-not-found` | `0x48` / `0x42` |
| 9 | `perHost` reached for the address to be dialled | `cap-per-host` | `0x49` |
| 10 | dial that address (the next answer on failure, never the name) | `connect-refused` / `timeout` / `unreachable` | `0x44` / `0x43` / `0x42` |

While the stream is open: `account()` adds to the connection's bytes and ends the connection at `bytesPerConnection`
(`cap-bytes-per-connection`, every stream `0x49`, then the transport); no byte either way for `idleTimeout` ends the stream
(`idle`, `0x47`), and a connection with no open stream and no frame for `idleTimeout` is closed.

### 6.2 Addresses, rebinding, and the IPv6 forms

The guard resolves a name **once** and dials an address it checked; it never hands the name to a socket. An IP literal is
checked as written. `perHost` counts the address, not its text: every spelling of an IPv6 address is one address, and a
mapped, NAT64 or 6to4 one is the IPv4 address it carries. The host that `authorizeDestination` and `reserve` are given is an
address in its one text (RFC 5952; a mapped one as the IPv4 address it wraps). The class of every address comes from
`src/address-class.mjs`, whose answers are pinned by `spec/address-class.vectors.json`: IPv4-mapped (`::ffff:0:0/96`), NAT64
(`64:ff9b::/96`) and 6to4 (`2002::/16`) by the IPv4 address they carry; Teredo (`2001::/32`) never public; `64:ff9b:1::/48`
and the IPv4-compatible form reserved; only `2000::/3` global unicast. A re-resolution (the second lookup a rebinding attack
relies on) never happens; the test proves it with a resolver that answers differently the second time and asserting it was
asked once.

### 6.3 Who

`admit()` takes the transport's verified identity: an `origin` client is admitted when its origin is in `allowedOrigins`; a
`key` client when its fingerprint (or the same hash as a pod id) is in `allowedKeys`. Nothing else admits: an origin never
admits a key client and the reverse. A **client**, for the caps, is the origin together with the remote address, or the key.
The remote address is compared as an address: an IPv4-mapped one is the IPv4 address it wraps, and a zone id is left out.

### 6.4 Kill switch and counters

- `guard.kill(reason)`, whatever the reason (an empty one too), ends every stream (`0x01`) and every transport (WebSocket close
  1001, reason `killed`), and from then on `admit()` refuses. An embedder wires it to a signal or a control command (#362 chooses which), and to a page's stop button.
- `guard.counters()` is a plain object: `{ policy: { version, admitsNobody }, killed, clients, connections, streams: { open,
  opened, tcp, udp }, bytes: { up, down }, refused: { [reason]: n }, ended: { [reason]: n }, perClient: { [client]: {
  connections, streams, bytesUp, bytesDown, refused } } }`. `perClient` is bounded (10 000 tracked, oldest idle first).
- `onEvent` records carry who, the destination, the address dialled and its class, bytes and the reason; never payloads.

### 6.5 Off by default

Importing `./wisp` starts nothing and binds nothing: the core has no listener. `createRelayGuard()` without a valid policy
throws; `createWispRelay()` without a guard throws; a valid policy that lists no origin and no key admits nobody; `dialUdp` has
no default. A test asserts each.

## 7. The session (`createWispRelay`)

```js
const relay = createWispRelay({ guard, versions: [2, 1], bufferFrames: 32, maxQueuedBytes: 8 << 20, highWater: 1 << 20 })
relay.serve(transport)   // admits, handshakes, serves until either side ends; returns a promise of the end reason
```

- v2 first: the server's INFO lists the UDP extension **only when the policy turns UDP on and a `dialUdp` exists**, no MOTD, no
  password extension (the identity is the transport's). A v1 client is served as v1.
- CONNECT runs `openStream`; a refusal is a CLOSE with the reason's code. DATA on a stream that does not exist is ignored and
  counted; a malformed frame ends the connection (`0x41` on a stream, else the transport), never the process.
- A text message, a frame on stream 0 after the handshake, or a CONTINUE from the client ends the connection.

## 8. How the two first relays move onto it

### `wsh wisp` (#362)

#362 is being written now, with this design's field names, and is likely to be JavaScript on wisp-js's `ServerConnection`.
Moving it is mechanical and changes nothing its users see:

1. its policy loader becomes `parseRelayPolicy` (the file format is #364's either way);
2. its WebSocket handler becomes `websocketTransport` plus `relay.serve()`; its loopback-only listener, its start-up summary and
   its stop command stay where they are;
3. its checks (in injected socket classes, if it wraps) are deleted in favour of the guard;
4. its tests stay, pointed at the core; the ones that are about the guard move into the shared kit (section 9) so egress runs
   them too.

If #362 lands in Rust instead, the core starts in JavaScript and the Rust relay keeps parity by running the same vectors (the
relay policy vectors, and guard vectors added with the code), as the address-class vectors are run today.

### Egress Wisp (browsermesh#487)

The egress side is designed in [johnhenry/browsermesh#488](https://github.com/johnhenry/browsermesh/pull/488)
(`docs/design/egress-wisp.md`).

The issue says: implement it in egress behind the same field names until the core exists, then move. The move:

1. a Wisp session over egress is a stream pair on the egress protocol channel; it becomes `framedStreamTransport` with
   `client: { kind: 'key', fingerprint }` from the channel's verified peer;
2. egress's grant check (its scopes, sets and wide mode) becomes the guard's `authorizeDestination`, so a Wisp stream needs the
   same grant a `connect` needs;
3. the provider's policy block and the grant's block combine (the stricter of each) into the policy the guard gets;
4. egress's own audit and meter subscribe to `onEvent`; its own per-connection limits keep applying to each stream;
5. its `@johnhenry/wsh` peer dependency floor goes up to the version that ships `./wisp` (floors only go up).

## 9. Test plan

All with `node:test`, in `test/wisp-*.test.mjs`, run by `npm test`. The guard cases are also exported as a kit,
`runRelayGuardConformance({ makeRelay })` from `@johnhenry/wsh/testing` (as #359 proposes for the byte-stream contract), so #362
and browsermesh egress run exactly the same cases over their own transports.

**Required by #363** (each over the WebSocket transport and an in-memory transport):

- an origin that is allowed and one that is refused (refused before the upgrade); a key that is allowed and one that is refused;
  an origin client never admitted by a key, and the reverse;
- ports inside and outside the policy; 25, 465 and 587 refused even when listed;
- private, loopback, link-local and metadata targets refused, as literals and as names that resolve to them; a name that
  resolves to public then private on a second lookup (one lookup asserted, the checked address dialled); a name with mixed
  answers refused; IPv4-mapped, NAT64, 6to4 and Teredo literals from `address-class.vectors.json`;
- UDP refused unless `udp: true` and a `dialUdp`; the UDP extension absent from INFO when off;
- each cap: `perClient` (over two connections), `total`, `streamsPerConnection`, `bytesPerConnection`, `perHost` (two names, one
  address), and the idle cut for a stream and for an empty connection (with an injected clock);
- the kill switch: every stream and transport ends, later admits are refused;
- off by default: importing binds nothing; no policy throws; a policy that admits nobody refuses; no `dialUdp` means no UDP.

**Interoperability:** wisp-js's client, v2 and forced v1, against the core over a real loopback WebSocket, moving 4 MiB each way
with every byte checked; the core's frames parsed by wisp-js's `WispPacket.parse_all`; close reasons as wisp-js names them.

**Backpressure:** a client that stops reading pauses the destination within `highWater` plus one read; a destination that stops
reading stops CONTINUE and so the client within one grant; a client that ignores its grant gets `0x49`; a connection over
`maxQueuedBytes` is closed; memory bounds asserted, not just behaviour.

**Robustness:** random and truncated frames never throw out of the session and never leave a socket open; a text message, a
client CONTINUE and a frame on stream 0 end the connection.

**Policy:** `parseRelayPolicy` runs `spec/relay-policy.vectors.json` (valid, invalid, unparseable, stream rules);
`replacePolicy(null)` and an invalid reload refuse everything.

**Real browser** (`npm run test:browser`, Playwright): a page's wisp-js client to `wsh wisp` on loopback, and an
`RTCDataChannel` transport between two pages. Not part of `npm test`.

## 10. Open questions for the maintainers

1. **Location and name:** `@johnhenry/wsh/wisp` in this package (this design), or a separate package or repository?
2. **wisp-js as an optional peer dependency** of `@johnhenry/wsh` (this design; LGPL-3.0-or-later, used unmodified), or an
   own codec with no dependency?
3. **`refuseMixed`:** refuse a name if any answer is not public (this design, as egress does), or dial the public answers?
4. **Defaults** `bufferFrames` 32, `maxQueuedBytes` 8 MiB, `highWater` 1 MiB, `maxMessageBytes` 64 KiB: right for a laptop relay
   and for a data channel?
5. **A wsh channel transport:** should a wsh host offer Wisp to its logged-in clients on an `rpc:wisp` channel (a relay reached
   by key with no WebSocket), or is that out of scope until someone asks?
6. **Rust:** a `wsh-core` Wisp on `wisp-mux` with parity by vectors, as a follow-up issue once the JavaScript core lands?

## 11. In code: the names settled

The design text above is kept as approved; where the code chose a name or a detail the design left open, this is what it is.

| Design | Code |
| --- | --- |
| `createWispRelay({ guard, … }).serve(transport)` (the session) | `createWispServer({ guard, bufferFrames, maxQueuedBytes, handshakeTimeoutMs, version }).serve(transport)`, in `src/wisp/session.mjs`. `createWispRelay` keeps its #362 meaning: the loopback WebSocket relay, built on `createWispServer`. |
| `parseRelayPolicy` throws `RelayPolicyError` | `parseRelayPolicy` returns `{ ok, policy }` or `{ ok: false, error, path }` and never throws (`src/relay-policy.mjs`); `createRelayGuard` throws a TypeError on a missing or invalid policy, so "refuse everything" is always explicit (`refuseAllPolicy(reason)`). |
| The guard | `createRelayGuard(policy, { lookup, dial, dialUdp, authorizeDestination, connectTimeoutMs, clock, onEvent })` in `src/wisp/guard.mjs`: `connect(client)` gives a connection whose `openStream({ type, host, port })` runs the checks of section 6.1 in order and rejects with a `RelayRefusal { reason, closeCode }`. Also `admit`, `check` (counts the refusal: for a relay that refuses at an HTTP upgrade), `kill`, `replacePolicy` (null or invalid refuses everything and ends what is open, `policy-invalid`), `sweep` (the idle cut, also run on a timer while anything is open) and `counters`. |
| Transports | `websocketTransport`, `dataChannelTransport`, `framedStreamTransport` in `src/wisp/transports.mjs`, as section 5. A message that arrives before the session listens is kept, in order. |
| Flow control | A client's grant is exact: a stream that receives more DATA than the first grant plus the figures of every CONTINUE sent so far is closed with `0x49` (a CONTINUE can cross frames already sent, which this bound allows for). What a client has not used of it adds up only to as many frames as could wait (18432 by default), or four times `bufferFrames` if that is more. |
| The conformance kit | `runRelayGuardConformance({ describe, it, name, makeRelay, clientKinds, versions })`, with `createFakeNetwork` and `wispTestClient`, exported from `@johnhenry/wsh/testing` (it has no Node imports, so it runs where the relay runs). `test/wisp-core.test.mjs` runs it over a WebSocket (`createWispRelay`), a data channel, length-prefixed web streams and a length-prefixed TCP socket. |
| wisp-js's codec and extension classes, as an optional peer dependency (sections 0 and 3) | Its own codec, `src/wisp/frames.mjs`, written from the protocol's text (johnhenry/browsermesh#490: an embedder must not gain an LGPL runtime dependency). wisp-js is a development dependency for the interoperability tests: its client against the session, and each side's frames read by the other. It is still an optional peer for the deprecated `loadWispCodec()`. |
| `authorizeDestination` (step 6 of section 6.1) | Also gets the `context` that `openStream` was given, and may answer with a `closeCode`. |
| Not in the design: an embedder's own counts | `reserve`, step 7b of section 6.1 (after the guard's caps, before the lookup): refused as `not-reserved` (`0x49`) or with the embedder's own reason and code. A guard has one policy; an embedder with rules per client makes one guard per client and counts what they share here. `lease.end()` and `connection.end()` are its revocation. |
| Not in the design: a dialler that takes a name | `dialHost` and `dialHostUdp`, in place of steps 8 to 10: the embedder resolves once, checks and connects, and reports the address; the guard classifies that address (refused as `address-refused`, the socket closed, unless public) and applies `perHost` to it. |
| The UDP extension | A UDP stream from a v2 client that did not list the extension is served, as before; `requireUdpExtension: true` refuses it. |
| Question 5 (an `rpc:wisp` channel) | Not built; still a follow-up. |
| Question 6 (Rust) | Built (#368), as `wsh wisp`: the policy (`wsh_core::relay_policy`), the guard (`wsh_core::relay_guard`), the frames (`wsh_core::wisp_frames`, no crate for them; `spec/wisp-frames.vectors.json` holds for both codecs) and the session (`wsh_core::wisp_session`, over two traits for the halves of a transport). The session always pauses its transport when too much waits, so what a client has not used of its grant has no bound of its own there. |

