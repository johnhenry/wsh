# Gateway

TCP and DNS egress from the host, UDP, reverse tunnels, a network you supply, and Unix-domain sockets and named endpoints.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh/gateway`](../api/gateway.md), [`@johnhenry/wsh/address-guard`](../api/address-guard.md).

## Gateway (TCP and DNS egress from the host)

`gateway: { allow: ['broker.lan:1883'], allowPrivate: ['10.0.0.0/8'], socks: '127.0.0.1:9050' }` makes the Node server
answer the gateway opcodes, so a client (a browser tab via netway's `GatewayBackend`, or `client.openTcp()`) can open TCP
connections and resolve names from the host. Default deny; `allow` takes `"*"`, `"host"` or `"host:port"`. `socks` routes
every dial through a SOCKS5 proxy (Tor) with the name unresolved. `OpenUdp` and TCP reverse tunnels are served too, each
with its own bounds; both are described below.

**The rules, numbered.** What a connection promises the code at each end is written as numbered rules in
[`spec/stream.md`](../../spec/stream.md): order (S1), half-close (S2), what a finished connection delivers (S3), discard (S4), and, only where
stated, release (S5), the idle bound (S6) and credit (S7). This page has the options, the limits and how each kind of socket keeps them.
`runStreamConformance` of `@johnhenry/wsh/testing` runs a case for each rule against any pair of ends with this shape (your own adapter or
carrier); it runs here over a memory host's endpoint, a sealed session and a TCP connection.

**Half-close (#271; rules S2, S6).** `GatewayClose` means "I will send no more"; the sender goes on receiving. A client that has nothing
to send half-closes at once (`duplex.close()`, or a local socket's `end()` through a forward) and gets everything the
origin sends later, however late, with backpressure; an origin that finishes first (its FIN) is passed on to the client
as a half-close and what the client sends afterwards still reaches the origin. A connection is over when both sides have
finished, on an error, or when it is half-closed and nothing has moved in either direction (data or credit) for
`gateway.halfCloseIdleMs` (default 300000, five minutes; `0` = never): that is how a peer that half-closes and never
reads is reaped, and it is the only timer a half-closed connection has (there used to be a fixed one second on the host
and five on the client). The client's own bound is `connect(url, { gatewayHalfCloseIdleMs })` (same default). Every way of
building a host takes it, with one meaning and one validation (a whole number of milliseconds from `0` to 2147483647,
`0` = never; NaN, a negative, a fraction or a non-number is a `TypeError`): `createWshServer({ gateway: { halfCloseIdleMs } })`,
`createMemoryHost({ gatewayHalfCloseIdleMs })` (the in-page / in-process host, which has no `gateway` object), and a named endpoint's own bound,
`endpoints: { name: { open, halfCloseIdleMs } }` on either (and in a target's `endpoints`), which wins over the host's: an
endpoint that carries long-lived quiet streams (an attached process's output) can have `0` or a long one while a
request/response endpoint keeps a short one. On the client, `openEndpoint(name, { halfCloseIdleMs })` (and the other `open*`
calls) bounds one connection; `host.connect({ ..., gatewayHalfCloseIdleMs })` on a memory host is `connect()`'s option. A page
host (`createPageHost`) and a pipe-relay pairing serve no gateway, so they have no such clock; a reverse host that was given a gateway
(#289, #299) has the gateway's `halfCloseIdleMs` like any other, and one without a gateway serves none. A
connection that is not half-closed has no idle bound of this kind; a reverse listener keeps its own `idleMs`, a UDP flow
its `udpIdleMs`. Not covered: an origin that closed its socket completely, without the client having closed, stays open
(until the client closes or the idle bound) because the host cannot tell a full close from a half-close.

**What a finished connection delivers (#285; rules S3).** When both sides have finished by themselves (each sent its `GatewayClose`; no
discard, error or idle timeout) the host ends its socket's write side and closes it only once the socket's peer has taken
everything that was handed to it: a caller that half-closed first and reads a long answer slowly gets the whole answer, also
when the service or origin sent it and closed completely at once (a reverse forward's local service, a TCP or unix origin).
A socket whose peer takes nothing for `gateway.halfCloseIdleMs` is cut then (`0` = never); every other end of a connection
(an error, a discard, the idle bound, the session ending) still destroys the socket at once and drops what was queued.
A service that answers and closes without reading its caller's request can lose its own answer to a reset in the kernel (the request reaches a closed socket, and a reset throws away what the reader has not read yet), with or without wsh.

**Choosing `0` (never) for `halfCloseIdleMs`.** With `0` a half-closed connection is held for as long as the session lives
unless something ends it, so know what does and what does not:

- Frees a never-bounded connection: both sides have finished (each has sent its `GatewayClose`); an error on the
  connection (a failed write, a reset, a buffer or credit violation); the discard signal; the session ending (the transport
  closing frees every connection of it).
- The discard signal is this (rules S4): a side that stops being able or willing to READ (a `destroy()` or a cancelled stream, a local
  socket that errored or was reset, an origin that is gone) sends `GatewayClose` with the reason `"discarded"`, and the peer
  ends its own direction at once and sends nothing back. That holds also for a side that had ALREADY half-closed: it then
  sends a second `GatewayClose` with that reason (in the JS client and host, the Rust `wsh-client` / `wsh` CLI forwards and
  `wsh-server` alike), so a client that half-closed and is then destroyed no longer leaves the host holding the slot and
  whatever the endpoint attached to it. Like a TCP reset, this second close drops what was received and not yet read. A first
  close with that reason does not: what was sent before it is still delivered, and the connection keeps its slot until then.
- Does NOT free it: a peer that vanishes without its transport noticing (a machine that loses power, a path that
  black-holes) is bounded by the transport's own liveness (the WebSocket / WebTransport keep-alive, the TCP timers), not by
  this option. A local program or origin that half-closed (its FIN was read) and was then killed IS noticed, by the side that
  holds its socket, without anything being written to it and with nothing added to the wire (#282; see "A local peer that
  half-closed and went away" below for how fast, per socket kind and platform): the connection is then ended as a destroyed
  one and the discard signal goes out. What is not noticed: a peer that is frozen rather than gone (a stopped or hung process
  still holds its socket and answers the kernel), a peer on a platform that is not covered (Windows), and a peer behind a path
  that black-holes. An endpoint whose streams are legitimately silent for hours and whose consumers can freeze, or sit
  behind such a path, therefore still wants either a keep-alive of its own (an application-level ping the consumer answers)
  or a finite bound.
- Against an older peer nothing changes: a 0.58.0 host ignores the second close (the connection it holds stays until its
  own bound, or for ever with `0`), and a 0.58.0 client ignores the host's second close in the same way; a new client or host
  is fully effective only when its peer is new as well.

### UDP (`client.openUdp`), and WebTransport datagrams (#98, #124)

`client.openUdp(host, port)` opens a UDP flow to ONE destination, fixed when it is opened. The destination goes through the
same name rule and resolved-address policy as TCP (a loopback or private address needs `allowPrivate` or an IP-literal
`allow` entry, and `allow: []` is still default deny), the host's socket is `connect()`ed to the resolved address so the
kernel delivers nothing to it from any other address or port, and `socks` refuses UDP. The result has `send(bytes) =>
Promise<boolean>`, `readable`, `writable`, `close()`, `transport`, `maxDatagramSize` and `stats`. **Datagram semantics:** a
payload may be dropped (a rate limit, transport back-pressure, a receive queue that is full) and nothing says which; a
slow reader loses the newest datagrams past 128 queued, it does not make anyone buffer.

- **Over WebTransport, when both ends list `gateway-datagram`**, payloads are WebTransport datagrams: a 4-byte big-endian
  flow id (the `gateway_id` of the `OpenUdp`) and the payload, nothing else. They are not ordered and not retransmitted, so
  loss on one flow does not delay another, and `GatewayCredit` does not apply to them. `OpenUdp`, `GatewayOk`/`GatewayFail`
  and `GatewayClose` stay on the control stream. The client lists `gateway-datagram` in `Hello.features` when its transport
  has datagrams (WebTransport: browsers and `@fails-components/webtransport`); the host lists it in `ServerHello.features`
  when it is on WebTransport, its gateway serves UDP and `udp.datagrams` is not `false`.
- **The size limit is read, not assumed.** `maxDatagramSize` comes from the transport (`WebTransport.datagrams.maxDatagramSize`,
  which the platform defines as the largest datagram you may write; the host side uses the same property of the session, and
  senders use `createWritable()` where present and the deprecated `writable` otherwise). It is about 1.2 KB on a QUIC path
  (1207 payload bytes on a loopback test connection) and can change, so it is read again for every payload. A payload bigger than
  `maxDatagramSize - 4` is **sent on the reliable control stream by default**, in both directions, rather than lost: real
  UDP semantics would drop it (or IP would fragment it), but a tunnel that cannot carry a 1252-byte QUIC Initial or an
  unfragmented big DNS answer is not useful, and the cost (that one payload is ordered and retransmitted) is stated, counted
  (`oversizeReliable`) and bounded by the same rate limits. For strict semantics set `udp: { oversize: 'drop' }` on the host
  (an oversize reply is dropped and counted in `oversizeDropped`) and `openUdp(h, p, { oversize: 'drop' })` on the client
  (`send()` rejects with a `RangeError`, the sender's error). A payload over 65507 bytes is always a `RangeError`.
- **Over WebSocket, or against a host without the feature (every released host), or with `udp.datagrams: false`**, one
  `GatewayData` is one datagram on the reliable control stream as before: ordered, retransmitted, credit-metered. `flow.transport` says
  which path a flow uses.
- **Bounds** (`gateway.udp`, all with defaults): `maxFlows` 16 per client; `packetsPerSecondPerFlow` 500 and
  `packetsPerSecondPerClient` 2000, as token buckets over both directions; `bytesPerSecondPerClient` 4 MiB/s over both
  directions; a flow idle for `udpIdleMs` (default 60 s) is closed. A datagram over a limit is dropped and counted, never
  queued. `server.gatewayStats().udp` has the counters (`datagramsFromClient`, `datagramsToClient`, `rateDropped`,
  `oversizeReliable`, `oversizeDropped`, `unknownFlow`, ...).

### TCP reverse tunnels (`client.listenTcp`, #98)

`gateway: { allow: [], reverse: { ... } }` lets a client ask the HOST to listen on a TCP port and be handed every connection
made to it (OpenSSH `-R`). This puts a port of the host on a network, so it is **off unless `reverse` is given** (a
separate switch from outbound use: `allow` has no say in it) and bounded:

```js
createWshServer({ auth, gateway: { allow: [], reverse: {
  bindAddr: '127.0.0.1',        // what the host binds, default loopback; the client's bind_addr is IGNORED unless listed in...
  allowBindAddrs: [],           // ...the addresses a client may pick (IP literals only). The default ListenRequest bind_addr, "0.0.0.0", is never honoured unless you list it.
  ports: [0, '1024-65535'],     // what a client may ask for (the default shown). A list you give REPLACES it: a port below 1024 only if you name it.
  maxListeners: 4, maxConnectionsPerListener: 16, backlog: 8, idleMs: 300000,
} } });
const l = await client.listenTcp(0, { onConnection: (duplex, { peer, peerPort }) => { /* web streams with backpressure */ } });
console.log(l.port);            // the port the host bound (the actual port for 0)
await l.close();
```

Each inbound connection is announced with `InboundOpen` (the real peer address and port), the client answers
`InboundAccept { gateway_id }` (or `InboundReject`), and data then flows exactly like any gateway connection, with the same
credit rules. Every refusal says why in the `ListenFail` text (`reverse tunnels are not enabled on this gateway`, `port 80
is not allowed by the reverse-tunnel policy (ports below 1024 must be listed ...)`, `too many reverse listeners (limit 4)`,
`address in use`). A connection over `maxConnectionsPerListener`, or over the client's `maxConnections`, is closed without
being announced; accepted connections idle for `idleMs` are closed; a connection nobody accepts within 30 s is dropped;
listeners and their connections close when the client goes away. The host advertises `gateway` (it lists no separate
feature for reverse tunnels, matching the Rust server), so against a host that has them off the answer is the `ListenFail`.

**The address is checked, not just the name.** The host resolves a name once, refuses every resolved address that is not
globally routable (loopback, private, link-local, CGNAT, ULA, multicast, reserved, and IPv4 addresses wrapped as
IPv4-mapped, NAT64 or 6to4 IPv6), and connects to the address it checked, so a name that resolves to something else a
moment later cannot redirect the connection. Reaching private space is an explicit rule: `allowPrivate` (CIDR blocks or
addresses) for names and `"*"`, or an `allow` entry that is itself an IP literal (`"127.0.0.1:1883"`), which permits
exactly that address. `ResolveDns` answers are filtered with the same rule. Through `socks` the proxy resolves the name,
so only IP literals can be checked there. See the Security model below and the CHANGELOG (this is a behaviour change).

**The guard is a public entry point: `@johnhenry/wsh/address-guard` (Node).** The gateway above calls these functions, so
another package that dials where someone else asks (a mesh egress provider, a DNS-lookup service) uses the same tested
check instead of writing a second one:

```js
import { classifyAddress, isPublicAddress, checkAddress, resolveChecked, dialChecked, dialUdpChecked } from '@johnhenry/wsh/address-guard';

classifyAddress('169.254.169.254');          // 'metadata'; isPublicAddress('8.8.8.8') is true
classifyAddress('::ffff:10.0.0.1');          // 'private' (the IPv4 address inside decides)
checkAddress('10.0.0.1', { allow: ['10.0.0.0/8'], deny: ['10.9.0.0/16'] }); // { permitted: true, class: 'private' }

// Resolve a name once; only the addresses that pass come back (the others are named in the error).
const addresses = await resolveChecked('example.com', { family: 4 }); // [{ address, family, class }]

// Resolve once, check, and connect to the address that passed; never to the name, so it is never resolved twice.
const { socket, address, family, class: cls } = await dialChecked('example.com', 443, { timeoutMs: 5000, signal });

// The same for UDP: a datagram socket connect()ed to the checked address, so a reply from any other address or port is dropped.
const { socket: udp } = await dialUdpChecked('example.com', 53);
```

- **Classes** (`ADDRESS_CLASSES`): `public`, or the reason it is not: `unspecified`, `loopback`, `private` (RFC 1918 and the
  deprecated site-local block), `unique-local`, `link-local`, `metadata` (the cloud instance-metadata addresses:
  `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `192.0.0.192`, `168.63.129.16`, `fd00:ec2::254`), `carrier-nat`,
  `documentation`, `benchmarking`, `multicast`, `teredo`, `reserved`; `invalid` is anything that is not an IP address.
  `isPublicAddress(ip)` and `classifyAddress(ip)` are pure and import nothing from Node: `import { isPublicAddress } from
  '@johnhenry/wsh/address-guard'` bundles for a browser at about 1.3 kB gzipped (the dial functions need Node and are only
  loaded when called). The Rust `wsh-server` classifies the same way: both implementations run
  `spec/address-class.vectors.json` (every class, IPv4 and IPv6, every wrapped form, the first and last address of each range).
- **Legacy IPv4 spellings are not addresses (#360).** Decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f.1`), fewer than four
  parts (`127.1`) and a trailing dot (`127.0.0.1.`) are `invalid` to the classifier, in both implementations (a group of the vectors
  file, each with the address `inet_aton` reads it as in `means`). `resolveChecked` / `dialChecked` therefore pass such text to the
  resolver as a name; the answer is what is classified and what is dialled, so the spelling cannot name one address to the check and
  another to the connection. What a resolver makes of them is not uniform (on macOS `inet_aton` reads `0177.0.0.1` as `127.0.0.1` and
  `getaddrinfo` reads it as `177.0.0.1`); the Wisp relay and the relay policy refuse them outright.
- **IPv6 forms that carry an IPv4 address** are judged as the IPv4 address they carry, because that is where a translator or
  tunnel sends the packet: IPv4-mapped (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`). `::ffff:10.0.0.1`
  is `private`; `64:ff9b::808:808` is `public`. Teredo (`2001::/32`) hides the addresses it carries and is refused whatever
  they are (`teredo`). The deprecated IPv4-compatible form (`::127.0.0.1`) and the local-use NAT64 prefix (`64:ff9b:1::/48`)
  are `reserved`. An IPv4-mapped address is matched by an `allow` or `deny` entry as the IPv4 address it carries, so `::/0` does not
  cover it. A NAT64 or 6to4 address that carries an IPv4 address which is not public is opened by an `allow` entry inside
  `64:ff9b::/96` or `2002::/16` only, and a local-use NAT64 address by one inside `64:ff9b:1::/48` only (no IPv4 address is read out of it: a `deny` entry for an
  IPv4 block does not cover it), not by a wider block such as `::/0`. `::ffff:10.0.0.0/8`, an IPv4-mapped address with a prefix below /96, is an error (write `10.0.0.0/8`) (`spec/address-rules.vectors.json`, run by the Rust gateway too).
- **Refusing those forms altogether (#381)**: `refuseEmbeddedIPv4: true`, on `checkAddress`, `resolveChecked` and the two dials,
  refuses an IPv4-mapped, NAT64 or 6to4 address whatever IPv4 address it carries. It is for a host that cannot vouch for the
  translator or tunnel on its path. The refused address keeps its class and the reason is `embedded-ipv4` (in `refused` too:
  `{ address, class, reason }`); it wins over `allow` and `allowPrivate`. Off by default. `deny` cannot do this for the mapped range:
  a mapped address is compared as the IPv4 one it carries, so `::ffff:0:0/96` there refuses all of IPv4. It is an option of the
  guard only: the gateway of `createWshServer`, the relay policy file and the Rust command lines have no such setting. In Rust it is
  `wsh_core::gateway::address_class::check_address`; both run `spec/address-class-strict.vectors.json`.
- **The policy**: `allowPrivate: true` lets the private-network classes through (`private`, `loopback`, `link-local`,
  `unique-local`, `carrier-nat`) and nothing else: not `metadata`, `unspecified`, `multicast`, `reserved`, `documentation`,
  `benchmarking` or `teredo`. `allow` is a list of CIDR blocks or addresses permitted whatever their class (this is what the
  gateway's `allowPrivate` array is, and the way to permit a metadata address on purpose); `deny` is refused always, public
  addresses included, wins over both, and also refuses the mapped, NAT64 and 6to4 forms of a denied IPv4 block. A bad entry
  is a `TypeError`, never an open check.
- **Mixed answers**: a name with some permitted and some refused answers keeps the permitted ones (`refuseMixed: true`
  refuses the whole name instead, for a service that must not talk to a name that points anywhere private). Every answer
  refused rejects with `AddressGuardError` (`code: 'ADDRESS_REFUSED'`, `refused: [{ address, class }]`), so a caller can say
  why in words. The other codes are `NAME_NOT_FOUND`, `LOOKUP_FAILED`, `CONNECTION_REFUSED`, `UNREACHABLE`, `TIMEOUT`, `ABORTED`.
- **What it does not do**: it is not a name allow list (the gateway's `allow` matches names and ports; this checks addresses);
  it does not limit rates, bytes or connections (the gateway's `maxConnections` and `udp` bounds do); it does not follow
  redirects or check an address a peer later hands over (check every address you are about to dial); and a host's own
  firewall or network policy remains the second layer under it.

**A relay's policy file: `@johnhenry/wsh/relay-policy` (#364).** A relay that dials out for its clients (a Wisp relay, a
mesh egress provider) reads one JSON document that says who may use it, to which hosts and ports, and with which caps:
[`spec/relay-policy.md`](../../spec/relay-policy.md), with a JSON Schema and test vectors beside it. The entry point is its one
reader, browser-safe except the two loaders:

```js
import { openRelayPolicy, originAllowed, portAllowed, destinationAllowed } from '@johnhenry/wsh/relay-policy';

const live = await openRelayPolicy('relay-policy.json');  // { "version": 1, "allowedOrigins": ["https://app.example"] }
live.policy;            // the document with its defaults filled in, or a policy that refuses everything (live.error says why)
await live.reload();    // a file that is now missing or broken switches to refusing everything; it never keeps the old one
originAllowed(live.policy, 'https://app.example'); portAllowed(live.policy, 443); destinationAllowed(live.policy, 'api.example.com', 443);
```

`version` is required and unknown fields are refused at every level, so a misspelt cap never silently means "the default".
Mail ports (25, 465, 587) are refused whatever `ports` says, and the address class is checked on the address actually dialled
(this module says what the policy allows; `address-guard` above is what checks the address). `parseRelayPolicy(text)` gives
`{ ok, policy }` or `{ ok: false, error, path }`; `parseStreamRules` and `combineStreamRules` read the `streamRules` block a
system that already knows who (an egress grant) embeds.

**Flow control (rules S7).** Gateway data is metered in both directions when both ends offer the `gateway-credit` feature: each
direction of each connection starts with 256 KiB of credit that the receiver tops up (`GatewayCredit`) as its
application consumes data, so a slow reader stops its peer (the origin socket is paused, `write()` results and `drain`
are honoured) instead of making the host buffer. Against a peer without the feature the host still holds the origin back
by the transport's own backpressure and bounds what a client can make it hold with `maxBufferedBytes` (default 4 MiB per
connection) and `maxClientBufferedBytes` (default 32 MiB per client), closing a connection that exceeds them.

### The gateway over a network you supply: a host in a page (#299)

The gateway above dials the machine's own network (`node:net`, `node:dgram`, `node:dns`), so a host that runs in a browser page had
none to offer. The same session, destination policy, credit flow control, half-close rules and bounds now run over **a network the
embedder passes in**, in `createMemoryHost`, in the browser-safe `createReverseHost` (`@johnhenry/wsh/reverse`), in
`createWshServer` and the Node `createReverseHost` (instead of the machine's), and in a host you build yourself on
`@johnhenry/wsh/host` with `@johnhenry/wsh/gateway`. The Node server's default network is still the machine's, and nothing about
it changed.

```js
import { createMemoryHost } from '@johnhenry/wsh/memory';

const host = createMemoryHost({
  auth: { authorizedKeys: [rawPublicKey] },
  gateway: {
    network: {                                  // every method optional (one required); bytes are web streams
      async connectTcp({ host, port, signal, who }) { return { readable, writable }; },   // `host` is an IP address, never a name
      async resolve({ name, family, signal, who }) { return ['10.0.0.5']; },              // the only place a name becomes an address
      async openUdp({ host, port, signal, who }) { return { readable, writable }; },       // each chunk is one datagram
      async listenTcp({ port, bindAddr, signal, who, onConnection, end }) {               // onConnection(duplex, { peerAddr, peerPort })
        return { port, close() {} };            // end(reason): stop this one listener yourself (below)
      },
    },
    allow: ['db.internal:5432'],                // default deny; required when the network can reach out (not for listenTcp alone)
    allowPrivate: ['10.0.0.0/8'],               // the network's own address space, named by YOU
    dns: true, udp: true, reverse: true,        // each off unless given, and each also needs its network method
  },
  endpoints: { /* named endpoints work alongside */ },
});
```

- **Off unless given, deny by default.** No `gateway`, no gateway feature. `allow` (`"*"`, `"host"`, `"host:port"`) is required whenever the
  network can reach out (`connectTcp`, `resolve` or `openUdp`); a network with only `listenTcp` (a gateway that serves `wsh -R` and nothing
  else) dials nothing, so it may leave `allow` out (#347; `allow: 'x'` or any other non-array is still a `TypeError`). The same rule on
  `createMemoryHost`, both `createReverseHost`s and `createWshServer({ gateway: { network } })`. Otherwise
  the limits and defaults are those of `createWshServer({ gateway })`: `maxConnections` (32), `maxBufferedBytes`, `maxClientBufferedBytes`,
  `connectTimeoutMs`, `halfCloseIdleMs`, `udp` bounds, `reverse` policy (ports, bind address, listeners). `socks`, `unix` and `tcp: false` are
  the machine's and are refused with a network, and an option that is not one of the gateway's (a typo such as `allowPrivte`) or a wrongly
  typed `dns` / `udp` / `reverse` is a `TypeError` on every host that takes a network. A key's `gateway:...` capabilities decide who may ask, as ever.
  **`allowPrivate: ["0.0.0.0/0"]` or `["::/0"]` permits every class of address** (loopback, private, link-local, metadata, multicast, ...): name
  the ranges your network really has, not everything.
- **What the policy sees (the address that is dialled).** wsh applies the destination policy itself, *before* the network is called:
  the name the caller sent must match `allow`; then the network's `resolve` is asked ONCE and **its answers are what is classified**
  (answers that are not plain IP literals are ignored: a zone id, a trailing dot or surrounding space makes it not an address; at most 64
  are taken from one answer, from the first 1024 entries) and what `connectTcp` / `openUdp` then receive, one permitted address at a
  time, in the order the network gave them, all within ONE `connectTimeoutMs` deadline for the lookup and every candidate together (as
  the machine's `dialChecked` has): the name is never passed on, so there is no second lookup to disagree with the first. A caller who sent an
  IP literal is checked as it is and the network is not asked to resolve. **A name the network cannot resolve is refused** (no `resolve`
  method: "this network cannot resolve names"; a name it does not know: name not found). `ResolveDns` answers are filtered the same way.
- **The network may have address space of its own, and you name it.** Private-looking addresses are normal inside a virtual network, but
  wsh refuses every address that is not public (loopback, private, link-local, CGNAT, ULA, ...) until you say otherwise: `allowPrivate:
  ['10.0.0.0/8']`, or an IP literal in `allow` (`'10.0.0.5:80'`). `"*"` never names them. There is no implicit allowance, so a
  virtual network that uses a public-looking range is trusted to be what it says, and one that uses a private range is unreachable until
  the embedder opens that range.
- **Who asked (#348).** Every method is given `who`, the same `{ username, fingerprint }` named endpoints get: the authenticated caller the
  request is for (a fresh frozen object per call), so a network can label, audit or scope what it does per operator. wsh's own policy
  (the key's capabilities, `allow`, the reverse port policy) has already passed by then; `who` is information, not a second gate wsh relies on.
- **Ending one listener yourself (#346).** `listenTcp` is given `end(reason)`: call it (or give the handle you return a `closed` promise
  that settles; its string value or the rejection's message is the reason) when the listener should stop for a reason of yours (the person
  at the page stopped that port, the port went away). wsh stops it as if the caller had asked: what is pending is dropped, your `close()` is
  called once, a connection you deliver afterwards is released unannounced. The session and its other listeners stay. A client that states
  `gateway-listen-end` in `Hello` (the JS client and `wsh` from this release) is told with a `ListenClose` carrying the reason: the JS
  handle's `closed` resolves `{ byHost: true, reason }`, and `wsh -R` prints `the host stopped listening on port P: REASON`. An older client
  is not told (the listener just stops accepting, as if nothing connected). Called before the listen was answered, the listen fails with
  that reason; after the listener is gone, a call does nothing. Over a reverse-host relay bridge (`relay-gateway`) too (#350): the operator states `gateway-listen-end` in `ReverseConnect.features`, which the JS host honours (the Rust host does not end listeners on its own).
- **UDP, DNS and listening need the switch and the method.** `udp: true` (or the bounds) and `network.openUdp`; `dns: true` and
  `network.resolve`; `reverse: true` (or its policy) and `network.listenTcp`. Either missing is a refusal with a sentence that says which
  ("UDP is not enabled on this gateway", "this network cannot open UDP flows", "this network cannot listen for connections").
- **Cleanup, and a network that never answers.** Every `signal` the network is given aborts when wsh is done with what it was given (the
  caller closed it or went away, the host closed, the connect, lookup or listen timed out), and wsh closes or aborts the streams: release
  the connection then. A request is bounded by `connectTimeoutMs` (a lookup, a connect, a `listenTcp`, and the handle's `close()`), so a
  network that never settles cannot hold the client's message loop or a listener slot; what it hands over after that (a connection, a
  listener that binds late) is released, not kept. A session that ends while the network is still working tells it at once, even with
  messages still queued. A connection the network delivers as soon as `listenTcp` has resolved, before wsh has told the caller the listener
  exists, is held (at most `maxConnectionsPerListener`, and only until the listen is answered) and announced right after the `ListenOk`; one
  the listen then fails for is released with that reason. A connection the network delivers after the listener was closed is released and
  never announced (a connection wsh releases or the caller refuses ends with an `Error` saying why, not with nothing); what the
  network says about a peer in an inbound connection is bounded (an IP literal and a port, else empty and 0), and a listen whose reported
  port is not 1-65535 fails. A network whose stream ends is a half-close towards the caller, exactly as an origin's FIN is; one that errors
  or aborts a stream is noticed even while nothing reads it. The bytes handed to your writable are a copy; the streams a malformed
  duplex came with are cancelled or aborted as far as they go.
- **Flow control and bounds are the Node path's, from the same code.** The credit window and per-connection and per-client byte bounds
  are the gateway channel's; wsh reads one chunk at a time and not while the caller is not reading, and hands the network's writable one
  chunk at a time only as the network takes them, so a slow reader or a slow origin stops the other side (the stream's own backpressure
  reaches your network). A connection of the network is not watched for a half-closed peer that vanished (there is no kernel to ask),
  not even where `gateway-lossless-close` is negotiated (#286): close the stream when the far end is gone.
- **Errors.** A thrown or rejected error is reported by its `code`: a number of `GATEWAY_FAIL` (1 refused, 2 unreachable, 3 name not found,
  8 timeout) or a Node-style name (`ECONNREFUSED`, `ENOTFOUND`, `ETIMEDOUT`); anything else is "unreachable".
- **Wire.** Nothing new: the host states the gateway features it always has, and only what it can serve. `gateway` is stated when the
  network can serve any of TCP (`connectTcp`), UDP (`openUdp` and `udp`), DNS (`resolve` and `dns: true`) or listening (`listenTcp` and
  `reverse`): a released client checks `gateway` for all four, so a network with only `openUdp` still states it and a TCP open is refused
  with "this network cannot open TCP connections"; a network that can serve none states nothing. `gateway-datagram` is stated only where
  the transport has datagrams (WebTransport; never an in-page host's) and the network has `openUdp` with UDP on; then UDP rides
  datagrams over an injected network as over the machine's, and a sink that does not keep up DROPS datagrams (the `highWaterMark` of
  your writable is the queue: give it room for a burst, e.g. `new WritableStream(sink, { highWaterMark: 32 })`), counted in
  `server.gatewayStats().udp.backpressureDropped`, never queued without bound. A released client works with it.
- **A reverse host in a page.** `createReverseHost({ ..., gateway: { network, allow, trustRelayIdentity | requireOperatorProof, udp, dns,
  reverse } })` from `@johnhenry/wsh/reverse` is the browser-safe form of the reverse host's gateway (#289), with the same owner switches
  and per-operator grants; without `gateway.network` it refuses to start (a page has no sockets).
- **Types and bundle: the session is loaded on demand.** `WshGatewayNetwork` and friends are in `@johnhenry/wsh/gateway` (`src/gateway.d.ts`);
  that entry point bundles for the browser with nothing from Node. `createMemoryHost` and the browser-safe `createReverseHost` fetch the
  gateway session (about 13 kB gzipped, with the address guard and the UDP and reverse-tunnel policies) by a dynamic `import()` **only when
  a `gateway` is given**, so a bundler (esbuild with `splitting`, Rollup, webpack, Vite) puts it in a chunk of its own and a page host that
  passes none never loads it: the entry points' sizes in the table below are the eager part, and `node scripts/bundle-size.mjs` prints the lazy
  chunk beside them. What that means at run time: the shape of `gateway` (a `network` object with at least one method, an `allow` array, no
  `socks`/`unix`/`tcp`; for a reverse host also `requireOperatorProof` or `trustRelayIdentity`) is checked by `createMemoryHost` /
  `createReverseHost` themselves and **throws at once**; the values (`maxConnections`, `allowPrivate`, ...) are validated when the module has
  loaded, and a bad one fails loudly: `host.ready` rejects (new, resolves when the host is set up), every `accept()` rejects, a connection
  through `host.connect()` / `host.WebSocket` is closed at once with the reason and `onLog` is told; a reverse host's `start()` rejects before
  it dials. The first connections wait for the load (several racing it are fine). To control the loading yourself, build the host on
  `@johnhenry/wsh/host` and pass `createConnectionFactory({ gateway: normalizeGateway(...), createGatewaySession })` from
  `@johnhenry/wsh/gateway`: no dynamic import.

**Not covered:** wsh cannot vouch for what your network reaches (see the Security model). Not built: a Node-side adapter that
exposes the machine's own network as a `network` object (the machine's is the built-in default), and UNIX sockets over a network. The
`@johnhenry/wsh/gateway` entry's `normalizeGateway` refuses a configuration with no `network` in an environment without Node (a page,
a Worker), with a sentence, instead of failing at a `node:` import; in Node a configuration without one is the machine's.

**Changed on the machine's gateway (an addition, not a break):** `gateway: { udp: false }` used to throw ("must be an options object"); it
now turns UDP off (opens are refused with "UDP is not enabled on this gateway" and `gateway-datagram` is not stated), and `gateway: { dns:
false }`, which was ignored, now turns `ResolveDns` off. A reverse host with UDP not turned on no longer states `gateway-datagram`.

### Unix-domain sockets (streamlocal) and named endpoints

Modelled on OpenSSH's streamlocal forwarding. Off unless configured:

```js
createWshServer({ auth, gateway: {
  allow: [],
  unix: {
    connect: ['/var/run/docker.sock'],          // OpenUnix: a client may connect to these (exact path, or "/dir/" prefix, or "@abstract")
    listen: ['/run/user/1000/wsh/'],             // ListenUnix: a client may ask the host to create sockets under here
    replaceStale: false,                         // a client may replace a STALE socket file only if it asks AND this is true
  },
  endpoints: { ping: async (duplex, who) => { /* ... */ } },   // named virtual endpoints, below
} });
```

Paths are checked after `realpath` of the parent directory (so `/var/run` and `/private/var/run` agree and a symlinked
directory cannot lead out of an allowed one), a `..` segment is refused, and the file must be a socket and not a symlink.
The abstract namespace (`@name`) is refused unless listed. Sockets the host creates are mode `0600` (the umask is
tightened while binding) and are unlinked when the listener closes or the connection ends; an existing socket file is
replaced only when the request says `replace` AND `replaceStale` is on AND nothing accepts connections on it, and a file
that is not a socket is never touched. Allow only directories no other local user can write to: the check cannot close
the instant between it and the connect.

```js
const duplex = await client.openUnix('/var/run/docker.sock');       // web streams with backpressure
await duplex.writable.getWriter().write(new TextEncoder().encode('GET /containers/json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n'));
// Node: ssh -L / -R shapes, unix and TCP ends mixed
await client.forwardUnix({ local: '127.0.0.1:2375', remote: '/var/run/docker.sock' });     // -L 127.0.0.1:2375:/var/run/docker.sock
await client.forwardUnix({ local: '/tmp/docker.sock', remote: '/var/run/docker.sock' });
await client.forwardUnix({ reverse: true, remote: '/run/user/1000/wsh/app.sock', local: '127.0.0.1:8080' }); // -R
```

**Named virtual endpoints** are for a host with no file system (the memory host, a browser tab):
`endpoints: { docker: (duplex, who) => ... }` registers handlers and a client reaches one with `client.openEndpoint('docker')`.
It is its own message (`OpenEndpoint { name }`) rather than a reserved `OpenUnix` path so that a name can never be
mistaken for (or smuggled as) a file-system path or an abstract-namespace name, and so a host's file-system policy is not
consulted for it; the registered names are an allow-list by construction. `who` is the authenticated
`{ username, fingerprint }`, so the embedder can authorise per call (throw to refuse, or `{ open, authorize(who) }`).

**Backpressure on an endpoint's streams (also through a sealed session).** `duplex.readable` and `duplex.writable` are
flow controlled end to end by the gateway credit window (256 KiB per direction): a `write()` waits for credit, and the
peer returns credit only as its application reads, so a slow reader stops the producer instead of making either side
buffer. Sealing the session (`sealSession`) does not change that. It is tested with 32 MiB each way over a sealed memory
host and a deliberately slow reader (`test/gateway-sealed-backpressure.test.mjs`): the writer never ran more than the
window ahead of the reader, memory stayed flat, and every byte arrived in order. To keep it that way, in the code that
produces: `await writer.ready` before each `write()` (or `await` the `write()` itself; a 5 MiB `write()` stays pending until
the reader has taken all but about the window), and read with `reader.read()` at the pace your own layer can take. What
defeats it is a layer of yours that takes every chunk at once and buffers it behind a callback (an `onData`-style
handler that pushes into an unbounded or fixed-size queue): the stream is then always "read", credit is always returned,
and the queue is where data piles up or is dropped. Give that layer's queue the same discipline (pull the next chunk only
when it has room) rather than a size limit that discards.

**Forwarding a local socket or port to a named endpoint (Node).** `client.forwardEndpoint({ local, endpoint })` is the
JavaScript form of the CLI's `wsh -N -L /tmp/d.sock:endpoint=NAME`: it listens locally and joins every connection to the
host's endpoint, so a tool on this machine that speaks to a unix socket or a TCP port can use a service a host exposes as a
named endpoint.

```js
const fwd = await client.forwardEndpoint({ local: '/tmp/d.sock', endpoint: 'docker', onError: (e) => console.error(e.message) });
// ... a local tool now talks to the endpoint through /tmp/d.sock ...
await fwd.close();   // stops listening, ends every live connection, removes the socket file
```

The semantics are the CLI's. `local` is a socket path or `host:port` (a bare port, or `127.0.0.1:0`, binds loopback; give an
address such as `0.0.0.0:8080` to listen elsewhere, and then anyone who can reach that address uses the forward). A unix socket
is created owner-only (`0600`) and an existing path is refused, whatever it is, unless `replace: true`, which replaces only a
stale socket (never one something is listening on, never a file that is not a socket). `close()` removes only what the forward
made: the socket is bound inside a private `0700` directory next to the path and hard-linked to it (so the path is a real
socket, `lstat` says so, and Node's own unlink-at-close never sees the path), and the path is removed only while it is still
that same socket, so a file or socket someone else put there since is left alone. While the forward is up a hidden `.w…`
directory sits next to the path; a killed process leaves its socket and that (empty) directory behind, as it left the socket
before. A path too long to stage a directory next to (the address limit is 103 bytes on macOS, 107 on Linux), or a file system
without hard links, is bound directly as before, and then a replacement made while the forward is up is still removed on
`close()`. A connection whose endpoint does not
exist, or refuses this caller, is closed and the reason (a `GatewayError`) goes to `onError`; the listener stays up. An end on
either side is passed on as a half-close, so a request that closes its write side still gets its answer, and a reader that
stops reading holds the peer back in both directions instead of buffering. A client that closes first is the end of that
connection, not an error. At most `maxConnections` (default 128, the CLI's) are open at once; one more is closed and reported.
`endpoint` follows the CLI's name rule (letters, digits, `.`, `_`, `-`; at most 64) and a host that does not advertise
`gateway-endpoints` is refused when the forward starts. `forwardUnix({ local, remote: 'endpoint=NAME' })` is the same forward in
the CLI's spelling. Not protected: whoever can connect to the local socket or port uses the forward with the caller's
authority on the host; the file mode is the only access control on a unix socket, and a killed process leaves its socket file.

**A local peer that half-closed and went away (#282).** A local program that connects through a forward (`-L`,
`forwardUnix`, `forwardEndpoint`), sends what it has, half-closes (its FIN, still reading) and is then killed gives the kernel's
user no event: the end of file was already read, and a vanished peer is reported to a writer only. The side that holds the
socket therefore looks for it, while and only while the socket is half-closed, and treats a peer that has gone away exactly as
a destroyed socket: it frees its resources and sends the existing second `GatewayClose` with the reason `discarded` (nothing new
on the wire, so an older peer behaves as it did), and the program never receives a byte it did not ask for. A forward reports
it to `onError` as an error with `code` `'WSH_LOCAL_PEER_GONE'` ("the local peer went away after finishing its side"):
informational, not a failure of the forward; a client that simply closes (both sides finish) is not reported. The same is done on a
host for the CALLER of one of its reverse listeners (a program that connected to the unix socket or TCP port the host listens on
for a client), which also half-closed and went away.

- **What is watched, and what is deliberately not.** A peer that is a CONNECTOR and reads the answer is always watched: the program that
  dialled a `-L` / `forwardUnix` / `forwardEndpoint` listener, and the caller of a host's reverse listener. When it is gone nobody reads what
  the other end still sends, so ending the connection loses nothing. A peer that is the ANSWERING side (an origin the host dialled, a TCP or
  unix origin, and the local service of a reverse forward, `-R`, `listenUnix`) is watched **only when both ends stated
  `gateway-lossless-close`** (below); otherwise it is not: such a peer that sent its whole answer, half-closed and then closed completely
  is the ordinary end of a response (an HTTP/1.0 server, `Connection: close`), and the other end may still be reading it; the second
  `GatewayClose` `discarded` makes the receiver drop what it has received and not yet read, so a watch there would cut the tail of the
  answer off. Without the feature the connection of such a peer stays until the other end closes, the idle bound, or the session ends,
  as it always did.

**The answering side, watched losslessly: `gateway-lossless-close` (#286; rules S5).** A side can say "I will read nothing more and send nothing
more; deliver what you already sent, in order, then finish" with a `GatewayClose` whose reason is `released` (no message or field is
added: the reason is the existing optional text). It is used only between two sides that both state the feature `gateway-lossless-close`
(a client in `Hello.features`, a host in `ServerHello.features`; behind a relay the operator in `ReverseConnect.features` and the host in
`ReverseAccept.features`, which both relays carry, the JS one only to a host whose record lists `gateway`). **Behind a relay it is two-sided**: the
operator's statement travels in a field a relay can drop or add, so the host answers it with the feature `gateway-lossless-close-ack` in
`ReverseAccept.features` ONLY when it actually received the statement, and the operator relies on the feature for that bridge only when it stated it
AND got the answer back (the host: only when it received the statement). A relay that drops the statement (a released JS relay does, for a host without
operator proof) leaves both sides on the earlier behaviour. **The guarantee holds on a SEALED bridge only (#318)**: there an operator that states it signs it into its proof (`wsh-operator-proof-v2`, see
`src/operator-proof.mjs`), only for a host whose VERIFIED registered record lists `gateway-lossless-close-signed`, the host acts on the statement it finds
SIGNED, never on the unsigned list (a relay that ADDS the statement is not believed, one that strips it changes nothing, and the unsigned `-ack` is
ignored), and only then does the operator report `lossless === true`. **On an unsealed bridge, or with no proof** (`trustRelayIdentity` /
`--relay-gateway-trust-relay`, an operator without a key) no carrier can stop a relay forging or stripping the plain `released`, so it is best-effort as
in 0.62.x / rust-v0.26.x: the relay's list is taken, the host may still watch and release, the operator reports `lossless === false` and ends the
connection promptly on a `released` it receives (what was sent is delivered first) instead of holding it to the idle bound. See
[COMPATIBILITY.md](../../COMPATIBILITY.md) for every pairing. With it the watch above covers the answering side: an
origin (or a reverse forward's local service) that half-closed and then vanished is noticed (a zero-length write probe in Node, write-closed
readiness in Rust, TCP keep-alive while half-closed: the same detection and the same per-kind speed as for a caller) and the connection
is freed with `released` instead of waiting for the idle bound, while a server that sent its whole answer, half-closed and closed completely
loses nothing, however slowly the other end reads: the receiver keeps what it already received, delivers it in order, fails its writes,
sends nothing back and finishes once its application has taken the last of it (an application that never reads falls to the idle bound,
as any half-closed connection does). **The default is on when negotiated**: `createWshServer({ gateway: { halfCloseProbeAnswers: false } })`,
`forwardUnix({ reverse: true, halfCloseProbeAnswers: false })`, `[gateway] half_close_probe_answers = false` on `wsh-server` and
`--no-half-close-probe-answers` on the `wsh` CLI (its reverse host and `-R`) turn just this off; `halfCloseProbeMs: 0` / `half_close_probe_secs = 0`
turn every probe off; a side declines to state the feature with `gateway: { losslessClose: false }`, `connect(url, { gatewayLosslessClose:
false })` or `[gateway] lossless_close = false` (the connection then behaves as it did before). **With either end lacking the feature: exactly the
earlier behaviour (the answering side is not watched).** A TCP origin that exits with nothing unread is noticed when its kernel drops the
socket (about a minute), exactly as a TCP caller is; so **a cleanly exiting TCP origin cannot be shown released in bounded time (the tests prove
every byte arrives and, for TCP, release on a reset, which is immediate), while a unix origin is released as soon as it is gone**. A half-closed
answering socket on ANOTHER machine gets a longer TCP keep-alive than a loopback or unix one, so a live origin behind a short network partition is not
released (and the client's remaining upload dropped) where TCP retransmission would have ridden it out: `halfCloseProbeRemoteMs` (default 30000;
`forwardUnix` too), `[gateway] half_close_probe_remote_secs` (default 30); `0` = the same as the short one; the Rust `wsh -R` uses the default.
**Late bytes after a release:** what the releasing side sent is delivered whole; a byte the receiving side's socket sends AFTER the release (a request
body still uploading after the answer was complete) can no longer be sent anywhere, is dropped, and does not destroy the socket while the tail is
still being written. **Cost:** with the feature negotiated each connection whose answering socket is watched holds one extra file descriptor in the
Rust implementation (the socket is split between its read and write halves, so the watch holds a duplicate; it is released with the connection), which
counts against the process's descriptor limit (about twice the descriptors per gateway connection on a host that serves origins only); a watch that
cannot be had (the limit) is logged once and that connection is served unwatched. `wsh --no-lossless-close` (also written by `agent install`) makes
the Rust CLI reverse host neither state the feature nor acknowledge an operator's. **The Rust CLI as an operator (`wsh reverse-connect`) does not
state `gateway-lossless-close`, so behind a relay it never gets the lossless close** (it has no gateway forwarding either). **A connection of an injected network (`gateway.network`) is never probed**: there is
no kernel to ask, so it ends when the network closes the stream (unchanged). What it does not do: it is no guard against an origin that is
frozen rather than gone, and `released` is not a way to cut a peer that is still reading (that is `discarded`, which drops).
- **How, by implementation.** Node has no hang-up event, so the socket is probed with a ZERO-LENGTH write every
  `halfCloseProbeMs` (default 2000; `0` turns it off; a whole number of milliseconds from 0 to 2147483647, else a `TypeError`;
  `forwardUnix({ ..., halfCloseProbeMs })` / `forwardEndpoint` per forward, `createWshServer({ gateway: { halfCloseProbeMs } })`
  per host for its reverse listeners' callers): it delivers nothing to a live peer (no byte, no wake-up), fails with `EPIPE` or `ECONNRESET` on a
  gone one, and is skipped while a real write is queued or the socket is draining, so it never interleaves with the stream's own
  writes or its backpressure. A TCP socket is also given keep-alive on that schedule (rounded up to whole seconds, three
  probes, Node 26's `setKeepAlive(true, delay, interval, count)`), because the kernel must learn of the reset before a write
  can fail. The Rust implementation (`wsh -L`, `wsh-client` `pump_watched`, `wsh-server` for a reverse listener's callers) waits for the kernel's
  hang-up of the socket (tokio's write-closed readiness on a duplicate of the descriptor: no timer, no interval, nothing
  written) and gives a TCP socket the same short keep-alive schedule (`[gateway] half_close_probe_secs`, default 2, `0` turns the
  watch off; the CLI uses the default).
- **How fast.** A unix socket: at once (Node: within `halfCloseProbeMs`, default two seconds; Rust: as soon as the peer is gone;
  measured on macOS: 0 to 3 ms with the Rust watch, and 2 ms to 2 s with the Node probe depending on where in its interval the
  peer died). A TCP socket whose peer was killed
  with data unread (the kernel resets the connection): at once (Rust) or within the probe interval (Node). A TCP socket
  whose peer exited with NOTHING unread: its kernel keeps the half-closed socket, answering everything except data, until it
  drops it (60 seconds by default on Linux and macOS, `tcp_fin_timeout`); the keep-alive probe after that is answered with a
  reset and the peer is noticed then, about a minute after it went away (measured 60 s on macOS). Keep-alive cannot do better
  without sending data, which this never does. A peer that is half-closed and ALIVE answers the probes and is never cut, however
  long the far side stays silent.
- **Not covered.** A peer that is frozen rather than gone (a stopped or hung process keeps its socket open and answers the
  kernel); Windows (named pipes and TCP there behave differently: the forwards and the server keep their earlier behaviour
  and are not watched); a peer behind a path that black-holes (the transport's own liveness applies); and a Node host whose
  `halfCloseProbeMs` is `0`, or a `wsh-server` with `half_close_probe_secs = 0`, which keep the earlier behaviour (noticed when
  the far side next sends).

**Rust side.** The Rust `wsh-server` serves the same messages with the same policy (`[gateway]`, off unless
`enabled = true`; `gateway-unix` is advertised only when a socket is listed):

```toml
[gateway]
enabled = true
unix_connect = ["/var/run/docker.sock", "/run/user/1000/wsh/"]  # OpenUnix: exact path, "/dir/" prefix, or "@abstract" (Linux)
unix_listen = ["/run/user/1000/wsh/"]                            # ListenUnix: sockets a client may ask the host to create
unix_replace_stale = false      # replace a stale socket file only if the request asks AND this is true
unix_max_listeners = 4          # per client connection
# TCP reverse tunnels (`enable_reverse_tunnels = true`) and UDP flows: the Node host's bounds and defaults
reverse_ports = [0, "1024-65535"]    # ports a client may ask for; a list REPLACES this default, so below 1024 only when named
reverse_max_listeners = 4            # per client connection
reverse_max_connections_per_listener = 16
reverse_backlog = 8                  # listen(2) backlog
reverse_idle_secs = 300              # an accepted connection quiet for this long is closed; 0 = never
udp_max_flows = 16                   # per client connection
udp_packets_per_second_per_flow = 500
udp_packets_per_second_per_client = 2000
udp_bytes_per_second_per_client = 4194304   # both directions; the amplification bound. 0 on any rate = no limit
udp_idle_secs = 60                   # no datagram in either direction for this long closes the flow (at least 1)
udp_datagrams = true                 # offer `gateway-datagram` on WebTransport: a client that lists it too gets UDP payloads as datagrams; false = control stream only
udp_oversize = "reliable"            # a payload over one datagram: "reliable" (control stream, ordered, retransmitted) or "drop"
max_buffered_bytes = 4194304    # per connection, for a peer without gateway-credit (at least 262144)
max_client_buffered_bytes = 33554432
half_close_idle_secs = 300      # a connection one side has half-closed, with nothing moving in either direction for this long, is closed; 0 = never (#271)
half_close_probe_secs = 2       # a reverse listener's caller that has half-closed is watched for having gone away (kernel hang-up; TCP also gets keep-alive on this schedule); 0 = off (#282)
half_close_probe_remote_secs = 30 # the TCP keep-alive schedule of a half-closed answering socket on ANOTHER machine (loopback and unix keep half_close_probe_secs); 0 = the same (#286)
half_close_probe_answers = true # with gateway-lossless-close negotiated, origins the host dialled are watched too once half-closed, and released (nothing lost) when gone; false = not watched (#286)
lossless_close = true           # state gateway-lossless-close (the reason "released" on a GatewayClose); false = not stated, as before the feature (#286)
```

The checks are the Node host's: paths judged after `realpath` of the parent, a `..` segment refused, the target must be a
socket and not a symlink, created sockets are `0600` and removed on close only while they are still the socket the host made, a socket that something still accepts on is
never replaced, a file that is not a socket is never touched; a bad pattern (`/`, a relative path, `..`) stops the server
at start-up. `GatewayCredit` is served with 256 KiB per direction when the client lists `gateway-credit`; without it the
host closes a connection that has more than `max_buffered_bytes` of unconsumed client data (or the client more than
`max_client_buffered_bytes`). The `gateway_id` and `listener_id` tables are per client connection (before, one table was
shared by every client). A Rust host does not offer named endpoints.

The CLI forwards like OpenSSH (see [Rust implementation](rust.md#running-a-command-with-wsh)): `wsh -L /tmp/docker.sock:/var/run/docker.sock user@host`,
`wsh -N -L 2375:/var/run/docker.sock user@host`, `wsh -N -L /tmp/d.sock:endpoint=docker --via wss://relay/r/<id> user@host`.
