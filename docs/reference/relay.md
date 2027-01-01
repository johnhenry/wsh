# Relay and reverse mode

Reverse hosts, relays, operator proof and sealed bridges, sealed sessions, the pipe relay, and a Wisp relay on your own computer.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh/reverse`](../api/reverse.md), [`@johnhenry/wsh/pipe-relay`](../api/pipe-relay.md), [`@johnhenry/wsh/relay-policy`](../api/relay-policy.md), [`@johnhenry/wsh/wisp`](../api/wisp.md).

## Relay / reverse mode

A host that cannot accept connections (behind NAT, or a browser tab) dials *out*
and registers; an operator reaches it through a relay. `@johnhenry/wsh/server`
is both ends:

```js
// The relay -- anyone who can reach it and authenticate; nothing is permitted by default.
createWshServer({
  auth: { authorizedKeys },
  relay: {
    canRegister: (who, record) => who.username === 'build-box',          // who may be a peer
    canConnect: (from, to) => from.username === 'alice',                  // who may list and reach which peer
  },
});

// The peer, on the machine behind the NAT: same backends as createWshServer.
const host = createReverseHost({
  url: 'wss://relay.example/', username: 'build-box', keyPair,
  exec: true, fs: { root: '/srv/share' }, mcp: { tools },
  accept: ({ fingerprint, username }) => fingerprint === aliceFingerprint, // default: nobody
});
await host.start();                    // host.fingerprint is what operators connect to

// The operator: stock client.
const peers = await client.listPeers();                       // each entry's signed record verified client-side
await client.reverseConnect(peers[0].fingerprint);            // ReverseAccept trusts the peer for RelayForward
const s = await client.openSession({ type: 'exec', command: 'echo hello' });
```

- **Default deny, twice.** The relay admits no peer (`canRegister`) and lets no
  one connect (`canConnect`) unless you say so, and the peer refuses every
  operator unless `accept` says otherwise -- the client's `trustRelayPeer()` is
  the third gate. A peer an operator may not connect to is not listed and is
  indistinguishable from an absent one (`ReverseReject: no such peer`).
  Relay roles need a **key** login (`from_fingerprint` is a key fingerprint);
  password logins can still use the relay server as an ordinary host.
- **Peer table.** Keyed by fingerprint. `ReverseRegister` is checked against the
  connection's own authenticated key (`public_key` must hash to it) and its
  self-signed record (`buildPeerRecordTranscript` / `signPeerRecord`) is verified
  here, not trusted; `ReversePeers` forwards the signed fields so operators verify
  them again themselves. The record `seq` must increase per fingerprint -- and is
  remembered across reconnects (the last 4096 fingerprints), so an old record
  cannot regress a peer. Failures answer an `Error` (the stock client surfaces it
  through `onError`); there is no acknowledgement of success on the wire, so poll
  `listPeers()` (or `server.peerFingerprints()`) if you need to know it landed.
  A host is listed for as long as its connection is there. One that is lost without a word over WebSocket is noticed by TCP: on `wsh-server` after
  about 10 minutes, on the Node relay after the system's keepalive time of 2 hours, and on both within about 15 minutes when data was on its way to it (Linux).
  So a host whose computer sleeps for longer than that has to register again; `wsh agent` does that by itself.
- **Bridge.** `ReverseConnect` is forwarded to the peer with `from_fingerprint`
  (and `username`) set from the operator's authenticated login, whatever the
  client wrote; the peer's `ReverseAccept`/`Reject` goes back, attributed to the
  peer that sent it, and an accept pairs the two connections. From then on every
  spec-`forwardable` message from either end is wrapped as `RelayForward {
  from_fingerprint, inner }` with `from_fingerprint` the sender's authenticated
  key. A `RelayForward` a client writes itself is unwrapped, its inner type
  checked against the allowlist (a non-forwardable or undecodable inner is
  dropped, logged), and re-wrapped with the real sender; traffic from a connection
  that is not bridged is never forwarded.
- **One operator per peer at a time, unless you raise it.** The default: a
  second `ReverseConnect` to a peer that already has an operator (or a request
  awaiting its answer) is rejected with `ReverseReject.reason` `busy: this peer
  already has an operator ...` (exported as `BUSY_PEER` from
  `src/server/relay.mjs`), and an operator that already has a bridge or a
  request in flight is rejected with `busy: you already have a bridge ...`
  (`BUSY_OPERATOR`); a request the peer does not answer within
  `connectTimeoutMs` (default 8 s) is `peer did not respond`. A bridge lasts as
  long as both connections: when either ends, the relay closes the other, so
  nothing an operator started outlives it (the reverse host kills its
  processes). `createReverseHost` redials with backoff by default
  (`reconnect: false` to turn it off), so it is registered again for the next
  operator.
- **Several operators per peer (opt-in on both ends).** Set
  `relay: { maxOperatorsPerPeer: n }` on the relay and
  `createReverseHost({ maxOperators: n })` on the peer. Three things make it
  work, all optional on the wire so nothing older breaks: a peer states
  `relay-multi-operator` in `ReverseAccept.features`; it addresses each message
  to one operator with `RelayForward.to_fingerprint` (the relay routes it there
  and re-wraps it with the peer as sender -- the field is never delivered, and
  a forward addressed to nobody it serves is dropped, as is an unaddressed one
  while two or more are bridged; with exactly one operator an unaddressed reply
  still goes to it); and when one operator leaves the relay sends the peer a
  `ReverseClose { target_fingerprint }` and keeps the peer registered, instead
  of closing it. Each operator is accepted on its own identity (`accept` runs
  per operator) and gets its own connection state on the host -- channels,
  processes, files -- so when one leaves only its work is cleaned up. The relay
  advertises `relay-multi-operator` in its `ServerHello` when it is configured
  for several, and a host only claims it then, so a host with `maxOperators` on
  an older or default relay serves one operator exactly as before. A peer that
  never stated the feature stays held to one operator (and is closed when its
  operator leaves) even on a multi-operator relay; a peer answers one
  `ReverseConnect` at a time (a concurrent one is told `busy: ... retry in a
  moment`), since a `ReverseAccept` does not name its operator; and at the cap
  the reason is `busy: this peer already has its maximum of n operators`
  (`busyPeerFull(n)`). The **Rust relay and the Rust peer do this too** (#93): `wsh-server --enable-relay`
  with `[relay] max_operators_per_peer = n` in its config (default `1`, 1 to 64; above 1 it advertises
  `relay-multi-operator`), and `wsh --max-operators n reverse ...` / `wsh --max-operators n agent run ...` on the
  peer (default `1`; the peer states the feature only to a relay that advertises it, and serves one operator at a
  time on any other). The Rust relay rejects a busy peer's next operator with a `ReverseReject` carrying the same
  `busy:` reasons. Differences from the JS relay, kept so nothing existing changes: when an operator leaves a peer
  that serves one, the Rust relay leaves the peer connected (it may take the operator back), where the JS relay
  closes it; and a peer that goes away leaves its operators connected **unless it carried a gateway (`relay-gateway`, #297): the Rust
  relay then sends each of its operators a `Shutdown` saying the bridge is over and closes its connection, as the JS relay does for every
  peer** (a peer that carried none is left as before). A Rust peer serving several operators keeps
  each operator's sessions, processes and files apart (when one leaves, only its work is killed), takes each
  operator's `--allow-operator` decision and operator proof on its own, and **does not seal bridges** (a
  connection holds one seal): `--max-operators` above 1 is refused together with `--require-operator-proof`, and
  an operator that insists on `--sealed` is refused by such a peer. The Rust relay also carries
  `KeyExchange.signature` and advertises `e2e-sign`, so a JS reverse host signs its half of an end-to-end
  exchange through it.
- **An end that reads slowly is waited for, or ended; nothing is left out.** The relay keeps what a connection has not read yet, in order, up to
  32 MiB. A pager that stands still for a while loses nothing. Past that the relay ends a connection, so both sides know. It keeps 32 MiB
  for each connection that sends to it, and always ends the operator, since a host may serve others: one that does not read, and one that
  sends more than its host takes in, which gets the reason `the host does not keep up with what this connection sends it` (WebSocket code
  1008). A client that keeps to its window is not ended for that: on the **JS relay** it is held up, like a client of the host itself,
  while the host's link is slower. The **Rust relay** also gives an operator that does not read a reason: `this connection did not keep up
  with what the relay had for it`. A host that serves several operators is sent a `ReverseClose` and stays registered.
  Plan memory for it: 32 MiB for each direction of each bridge at the most.
- **The gateway through a relay (#289): the host's owner turns it on, nothing else can.** An operator behind a relay can open a
  TCP connection, a UDP flow, a name lookup or a reverse tunnel **from the reverse host's network** (`OpenTcp`, `OpenUdp`,
  `ResolveDns`, `ListenRequest`, and their answers `DnsResult`, `ListenOk`, `ListenFail`, `ListenClose`, `InboundOpen`,
  `InboundAccept`, `InboundReject`; spec: `relay.gateway_forwardable`). That is a new power over a machine, so it is **off**
  unless the host's owner gave the host a gateway, and **negotiated** with the feature `relay-gateway`: a relay lists it in its
  `ServerHello.features` (`relay: { carryGateway: false }` / `[relay] carry_gateway = false` turns it off; default on), a reverse host
  that was given a gateway states it (with `gateway` and `gateway-credit`) in `ReverseAccept.features`, but only on a relay that lists
  it. The relay carries those messages **only for a bridge whose peer stated it** (both ways), the operator sends them only when the
  relay **and** the host did (otherwise `openTcp()` rejects locally and nothing is sent), and **every connection is metered** by
  `gateway-credit` (the feature implies it): a slow reader stops the origin; the host holds the credit window and its byte caps, the
  relay holds nothing, the operator what its application has not read. Half-close works both ways and a large answer arrives whole
  (the half-close rule of the gateway, unchanged). **Node host:** `createReverseHost({ gateway: { allow: ['db.example.com:5432'], ... } })`
  (`@johnhenry/wsh/server`; the policy of `createWshServer({ gateway })`: `allow`, `allowPrivate`, `maxConnections` per operator,
  `maxBufferedBytes`, `maxClientBufferedBytes`, `connectTimeoutMs`, `halfCloseIdleMs`, `socks`), **default deny**: nothing is reachable that no
  rule names, and no loopback, private or otherwise non-public address unless a rule or `allowPrivate` names it (checked on the address
  the name resolves to, which is the one dialled). `udp: true | { ... }`, `dns: true` (`ResolveDns`) and `reverse: true | { ... }`
  (`ListenRequest`, bound to loopback unless the policy says otherwise) are **each off unless given**; `unix`, `endpoints` and `tcp: false`
  are refused (the relay carries none of them). **Per operator:** `accept` must return `{ capabilities: ['gateway:tcp:db.example.com:5432'] }`
  (the notation of [`spec/capabilities.md`](../../spec/capabilities.md)); a plain `true` is accepted for everything else the host serves and
  **refused for the gateway**, and a grant that does not cover a request refuses it (a grant's `expires` is checked at each request, and
  the operator's gateway connections already open when it passes are ended, #297). **Who an operator is, on a bridge that is not sealed, is whatever the relay
  stamps**, so a gateway starts only when the owner has chosen: `requireOperatorProof: true` (operators prove themselves and the bridge
  is sealed), or `gateway: { trustRelayIdentity: true }` in so many words; anything else is a `TypeError` at construction. **Rust CLI
  host:** `wsh --relay-gateway-allow RULE --allow-operator FINGERPRINT (--require-operator-proof | --relay-gateway-trust-relay)
  [--relay-gateway-udp] [--relay-gateway-dns] [--relay-gateway-listen] [--relay-gateway-max-connections N] reverse RELAY --capability
  gateway` (also `agent run`; `agent install` writes them, and every other flag that narrows who is served or how the relay is
  checked, into the unit): the same gateway as `wsh-server`'s (it is the same code, `wsh_core::gateway`: destination rules including CIDR
  blocks, the address check after resolution, credit, the half-close rule, reverse tunnels), the same defaults. It needs the `gateway`
  capability, at least one rule, **at least one `--allow-operator`** (proof says who an operator is, not that it should reach this
  network, so proof does not replace the list) and either proof or `--relay-gateway-trust-relay`; a host serving several operators
  (`--max-operators` above 1) cannot seal its bridges (one seal per connection), so it always needs the explicit trust. The flags
  without a rule, a rule that does not parse, and any of the missing choices are errors at start. **Per operator (#296):** a rule written
  `--relay-gateway-allow FINGERPRINT=RULE` (at least 8 hex digits of the operator's fingerprint, covered by an `--allow-operator`) is that
  operator's only and is added to what is unscoped; a rule without `FINGERPRINT=` is every allowed operator's, **exactly as before**.
  `--relay-gateway-udp-for FINGERPRINT`, `--relay-gateway-dns-for FINGERPRINT` and `--relay-gateway-listen-for FINGERPRINT` (repeatable)
  scope those three switches the same way (the unscoped `--relay-gateway-udp` and the others stay everyone's). An operator that **no rule
  reaches** (none scoped to it, none unscoped) gets no gateway: its requests are refused (`GatewayFail` code 4, "this reverse host has no
  gateway rule for this operator"), nothing is dialled; it is still served what `--capability` and `--allow-operator` give it. The host
  still states `relay-gateway` (the relay keeps that per peer connection, so a statement that differed per operator would switch the
  carrying off for the others). `--relay-gateway-max-connections` is not scoped (it bounds each operator's own gateway), the rules are the
  destination rules of `--relay-gateway-allow` ([`spec/hostport.md`](../../spec/hostport.md), class `gateway-rule`; not the `gateway:tcp:HOST:PORT` notation of `spec/capabilities.md`, which the Node host's
  `accept` returns), and there is no config-file table (the CLI's relay-gateway policy has none: flags, written into the unit by
  `agent install`). The scope is matched against the fingerprint the host knows: with `--require-operator-proof` the proven one,
  otherwise **what the relay says**, as for `--allow-operator`. **Not carried:** `OpenUnix`, `OpenEndpoint`, `ListenUnix` (a unix
  socket or a named endpoint of the host) stay a direct-connection feature. **An operator is never answered by the wrong network:**
  bridged to a host, a client sends the gateway's requests only to that host (`openTcp()` and the others reject locally, and say why,
  when the relay or the host did not state `relay-gateway`, or when the host stated no features at all); the relay's own gateway is for
  a client that is not bridged. The registered record lists `gateway` among a peer's capabilities when the host offers one (the JS host:
  only on a relay that carries it; the Rust CLI: whenever `--capability gateway` is given): it says the host may offer a gateway, not
  that one is on; what is on is in `ReverseAccept.features`.
- **On the peer**, the bridged operator is served by the same connection code as
  a direct client, over an in-memory message pipe instead of a socket. Nothing a
  client opens can cross the relay but control messages, so exec sessions are
  `data_mode: 'virtual'` there (stdin and output ride `SessionData`; there is no
  stdin EOF).
- **End-to-end encryption through the bridge.** `KeyExchange` and `EncryptedFrame`
  are on the spec's `forwardable` list, so an operator and a peer can run
  `initiateE2E()` / `enableE2E()` with each other through the relay: it carries
  the CBOR of each as opaque bytes and holds no key, so it sees only public
  values and ciphertext (`test/server-relay-bridge.test.mjs` and
  `test/reverse-host-e2e.test.mjs` check the relay never holds the plaintext).
  **`createReverseHost` answers it too** (`e2e` option, on by default; `false`
  turns it off): for a session the host has opened (the id is the one in
  `OpenOk`), an operator's `KeyExchange` is answered -- X25519, or hybrid
  X25519+ML-KEM-768 when asked and available -- and from then on that session's
  output is sealed into `EncryptedFrame`s (AAD = the session id, strict
  counters, the `responder` role tag) and its input is opened from them.
  Plaintext `SessionData` input for an encrypted session is ignored, so a relay
  cannot inject stdin around the encryption, and a replayed, tampered or
  spliced frame is dropped without consuming a counter. The host advertises
  `e2e` (and `e2e-sign`) in `ReverseAccept.features`. Start E2E before the
  session produces output you need confidential: output sent before the key
  exists is plaintext, and a frame that reaches the operator before it has
  called `enableE2E()` is dropped (open the session with a command that waits
  for input, or use a shell and let the first prompt precede the exchange).
  This is virtual-mode E2E (`EncryptedFrame`), so it is offered over a relay
  bridge, not on direct connections (`createWshServer`).
  **`KeyExchange` is unauthenticated by itself**, which protects against a
  relay that only observes; to defeat one that substitutes keys the host
  **signs its reply** with its identity key (Ed25519 over the label, session
  id, algorithm and both ephemeral keys; the optional `KeyExchange.signature`),
  and the operator checks it: `client.initiateE2E(sessionId, algorithm,
  timeout, { verifyPeer: hostPublicKey })` -- the host's raw key, e.g. the
  `public_key` of the record `listPeers()` verified -- rejects with
  `code: 'E2E_PEER_UNAUTHENTICATED'` on a missing or wrong signature, and
  resolves `peerAuthenticated: true` otherwise. Without `verifyPeer` nothing is
  checked, as before. Signing is `e2e: { sign: 'auto' }` by default: the host
  signs when the relay's `ServerHello` carries `e2e-sign` (this package's relay
  does) because a relay built before the field existed -- notably Rust before
  the release that regenerates it -- drops a connection that sends one;
  `sign: true` forces it, `false` never. Key exchange from a connection that
  is not bridged is never carried.
- **Feature gates follow the host behind the bridge.** The host's own features
  (`file-write`, `file-rename`, `mcp-call-id`) are stated in the optional
  `ReverseAccept.features`; the relay forwards the list (bounded: at most 64
  strings of 128 characters, otherwise it is dropped) and, once
  `reverseConnect()` resolves, `client.hasFeature()` / `client.features` answer
  from it instead of the relay's `ServerHello`. `client.bridgedFeatures` is that
  list (`null` before a bridge, or when the peer did not say, in which case the
  gates fall back to `client.serverFeatures`, the relay's, as before).
  `createReverseHost` always states its features (`reportFeatures: false` leaves
  them out). A **Rust `wsh-server` / `wsh` older than `rust-v0.3.0` rejects a
  `ReverseAccept` that carries `features`** (the message is `deny_unknown_fields`
  there): against such a relay or operator, set `reportFeatures: false` on the
  host (and use `ReverseAccept` without the field in your own peers).

**Limits.** `relay: { maxPeers }` bounds the peers registered at once (default 1024); a new registration past it is refused with
`relay is full`. On a reverse host, `createReverseHost({ proofTimeoutMs })` is how long an operator has to answer the
`requireOperatorProof` challenge (default 5000 ms); with `requireOperatorProof`, the key exchange that seals the bridge has twice that.

### Operator proof and sealed bridges (#117)

Out of the box the relay tells the host who the operator is (`from_fingerprint`,
set from the operator's login at the relay) and the host's `accept` trusts it:
fine for a relay you run, not for a shared one. Two opt-ins close that, and both
are negotiated by feature strings so every released peer keeps working
(the JS relay and the Rust `wsh-server` relay list `operator-proof`; through a
relay that does not, the operator does not offer it).

**Who is offered proof.** `ReverseConnect.features` is a field a released Rust host (`rust-v0.6` to `v0.8`) cannot decode
(`deny_unknown_fields`: it drops the connection, which looks like a timeout). So a peer lists `operator-proof` in its
registered capabilities when it can answer a challenge (JS hosts and, since `rust-v0.9`, Rust hosts with an identity),
`reverseConnect()` offers proof only to a peer whose record lists it (`proof: 'auto'`, looked up with `listPeers()`;
`peerCapabilities` skips the lookup, `proof: true` offers regardless, `proof: false` never), and the JS relay strips the
field for a peer that did not advertise it. `requirePeerProof` and `sealed` against such a peer fail at once with a
sentence and send nothing. A JS host from npm 0.36-0.38 does not list the capability yet, so proof to it needs an upgrade
of the host.

```js
// host: do not take the operator's identity from the relay.
createReverseHost({ url, username, keyPair, exec: true,
  requireOperatorProof: true,
  accept: ({ fingerprint, username, proven, publicKey }) => fingerprint === aliceFingerprint });
// operator: prove yourself, and seal the bridge (nothing naming a command is sent before the key exists).
await client.reverseConnect(hostFingerprint, 10_000, { sealed: true, requirePeerProof: true });
```

1. **Operator proof.** After `ReverseConnect` the host sends a signed
   `ReverseChallenge` (its key, the operator fingerprint it saw, a nonce it chose and a
   session id); the operator checks the host's signature, that the key is the host it asked for and that
   the host saw the operator's *own* fingerprint (so a relay that rewrote `from_fingerprint` shows
   up here), and answers with a `ReverseProof`: an Ed25519 signature over the host's key, its own key, the
   username it claims, and the host's nonce and session id. The host verifies it **before `accept` runs**, takes
   the identity from the proof and refuses when it differs from what the relay asserted. `accept` receives
   `{ fingerprint, username, proven, publicKey }`; by default the proof is requested whenever the relay
   and operator can do it and merely *reported* (`proven`).
2. **Sealed bridge.** A proof is a point in time, and a relay can stamp any
   `from_fingerprint` on a plain message afterwards (an injected `Open`), so a host with
   `requireOperatorProof` also requires the bridge to be sealed: the operator opens it with a
   `KeyExchange` that **both** sides sign (the operator's half covers the session id, algorithm, its
   ephemeral key and the host's identity; the host's reply covers both ephemeral keys), hybrid
   X25519+ML-KEM-768 by default, and from then on every message that would cross the relay (`Open`, `OpenOk`,
   `SessionData`, `FileOp`, `McpCall` ...) travels as an `EncryptedFrame` on channel 0 with a strict counter.
   The host acts on nothing else. The only plaintext before the key exists is the key exchange itself (ephemeral
   public keys, signatures); before this change `Open` -- the command, the environment, the working size --
   and `OpenOk` with its resume token crossed the relay in the clear until a per-session `initiateE2E`.

What a relay can and cannot do, with and without these (a relay always sees who connects to whom, when, and how
many bytes):

| The relay can ... | Plain bridge (default) | + operator proof | + `requireOperatorProof` (sealed) |
|---|---|---|---|
| read commands, output, files, MCP calls | yes, until a per-session `initiateE2E` | yes | **no** (ciphertext; metadata and sizes only) |
| make the host think an operator it chose is connecting | yes (it stamps `from_fingerprint`) | **no**: the host verifies the operator's own signature before `accept` | no |
| replay an old operator's login to the host | n/a | **no**: the nonce is the host's, single use, signed over the host's key and the session | no |
| swap the operator's key or the host's ephemeral key | n/a | no (signature does not verify) | no (both halves are signed) |
| inject an `Open` / `SessionData` stamped as the operator | **yes** | **yes** (a proof is a point in time) | **no** (plain messages are dropped) |
| replay or reorder a sealed frame | n/a | n/a | **no** (strict counter and role tag) |
| drop, delay or truncate traffic, or end the bridge | yes | yes | yes (a denial of service is always open to a relay) |
| tell the host the operator is *absent* when it is present (`ReverseClose`) | yes | yes | yes |
| learn the operator's and host's keys, usernames, and the sizes and timing of traffic | yes | yes | yes |

A Rust host (`wsh reverse`, `wsh agent run`) is in the right-hand column only with `--require-operator-proof`
and an operator that seals (`wsh reverse-connect --sealed`, or a JS operator with `{ sealed: true }`); with proof alone
a relay can still inject a plain `Open` stamped with the operator's fingerprint, exactly as the middle column says.
Not covered: an operator or host that skips the checks (the options are opt-in on both
sides; a host that does not require proof is exactly as exposed as before), the Rust `wsh-server` relay (it carries these
messages and seals nothing itself), and a compromised *operator* key (it proves the key, not the
person). A relay can still refuse service by dropping the challenge.

### A sealed session (#155, host: JS and the Rust `wsh-server`; client: the JS client and the Rust CLI)

`createMemoryHost({ hostKey, dataStreams: false, sealSession: 'offer' | 'require' })` (and `createWshServer`, for a connection
accepted with `dataStreams: false`) seals the WHOLE session end to end. After login the client sends a `KeyExchange` whose
`session_id` is the connection's, signed with its login key and answered by the host with a signature of its host key (the
transcripts of the sealed bridge, bound to both identities and both ephemeral keys; hybrid X25519+ML-KEM-768). From then on every
message but the keepalive -- control messages, `GatewayData` for TCP / unix sockets / named endpoints, `GatewayCredit` -- is an
authenticated encrypted frame (`EncryptedFrame`, channel 0), so flow-control credit works as before. A plain message is not heard
once the session is sealed, and a frame that does not open (flipped bit, replay, reorder) closes it. So does an `EncryptedFrame` that is not this session's (#292): the
session id is the last field of a frame on the wire, so a relay that changes the last byte makes a frame whose id is not the session's; that used to be dropped as if it were a plain
message and now closes the session like any frame that does not open (on a sealed bridge, where several bridges share one connection, a frame of another id is dropped instead). A tampered TYPE field or an undecodable frame is still dropped (logged as plaintext or a decode error) and only noticed at the next frame, which fails the strict counter; a message of another type (a plain one a relay wrote) is dropped, counted and never acted on. A relay that drops a
frame outright is not silent either: the next frame fails the strict counter and ends the session (a frame withheld at the very end of the traffic is just a lost message, the denial
of service a relay can always do). Features: `e2e-session`
(offered), `e2e-session-required` (the host serves nothing on a session that is not sealed, and no password login). The Rust CLI
seals with `--sealed` (or on its own when the host says `e2e-session-required`) and refuses a host that does not offer it: no silent
downgrade. Only `--sealed` is a guarantee: sealing "on its own" rests on a `ServerHello` feature that a relay can strip before
login, so a client that must never talk in the clear passes `--sealed` (against a host that requires sealing, a stripped client is
refused, but what it sent before the refusal -- its commands, if any -- was already readable). What it does NOT cover: the handshake before login (the user name, the login public key and the host key proof are
readable by the relay; the signed key exchange is not secret), the sizes and timing of traffic, a host whose connection has client-opened
QMux data streams (not offered there), and a denial of service (a relay can always drop or cut).

**`auth` runs before a client says whether it seals (#240).** With `sealSession: 'require'`, a client that never seals is refused, but not before your `auth`
callback ran once for it: the key exchange is signed with the login key and bound to the session the login created, so it can only come AFTER the login, and the host cannot
know sooner. (A login by password is refused before `auth` is consulted: it has no key to seal with.) So do not count or spend anything in `auth` on a host that requires sealing.
`auth` is told `who.sealRequired: true` (typed) so it can skip the work, and **`onSealed({ username, fingerprint })`** (`createMemoryHost`, and `createWshServer` since #240; a page host
or a duplex host is a memory host) is called once per connection when the session is sealed: count and audit there. A client that does not seal is served nothing: its first message
that is not a keepalive is refused (`onRefused` reason `not-sealed`, one per connection) and the connection ends (`test/seal-require-auth.test.mjs` runs this against `createMemoryHost` and
`createWshServer`). A client that connects, logs in and then says nothing at all is closed at a deadline (#244): **`sealTimeoutMs`** (`createMemoryHost`, `createWshServer`, `createConnectionFactory`; default **30000**,
0 = no deadline) after the login, if the session is not sealed by then, the host sends an `Error` ending "(seal-timeout)", reports `onRefused` reason `seal-timeout` and closes the connection (and so
the relay pipe it held). 30 s is three times the 10 s the JS client gives each login step and its own key exchange, so a client on defaults gives up long before the host does and a slow link or a longer
client `timeout` is not cut off; the deadline starts at the login, not at the connection (the connection has its own, earlier one: the login deadline `loginTimeoutMs`, described under "Login deadline" near the top of this file). It applies only where sealing is required: with `'offer'` or no
`sealSession` a connection is never closed for not sealing, and a client that seals promptly is untouched; nothing changes on the wire. The Rust `wsh-server` with
`seal_session = "require"` has the same order: a password login is refused first, a key login is checked against `authorized_keys` as usual (the seal is only begun after `AuthOk`), and only then does it
refuse every message but the keepalive and the key exchange and close the connection on the first one; it has the same deadline, **`[server] seal_timeout_secs`** (default **30**, 0 = no deadline), with the same
`Error` text. It has no embedder callback, so there is nothing of yours to count in. A host that does not require sealing is not bounded by either; what a silent connection costs there is the
host's general limits (`connectionTtlMs`, `[server] session_ttl` / `idle_timeout`), not the seal's.

The JS client is the initiator too: `client.connect(url, { sealSession: false | 'auto' | true })` (also `WshClient.exec`).
`'auto'`, the default, seals only against a host that says `e2e-session-required` (so a client written before this option keeps
talking plainly to a host that merely offers it, and a host that requires sealing no longer refuses it); `true` seals or fails --
a host that does not offer `e2e-session`, one that proved no host key, or a password login is refused BEFORE a credential is
sent, with a sentence; `false` never seals. `client.sessionSealed` says whether it is. The exchange is bound to the host key the
host PROVED on this connection: it authenticates that key, not whose it is, so pin the host as well (`expectHostKey` /
`knownHosts`), or a relay that presents its own host key and terminates the exchange is the host to this client. Once sealed, a
plain message from the host is dropped (counted in `client.droppedMessages`, and reported to `client.onDrop({ reason, messageType })`; nothing is written to the console), a frame that does not open ends the connection (`onError`, then `onClose`), `openStream()`
is refused and datagrams are neither sent nor heard (UDP uses the reliable path). `'auto'` is not a guarantee, for the reason above;
`true` is.

The Rust `wsh-server` is a responder too: `[server] seal_session = "off" | "offer" | "require"` (default `off`: no feature is
advertised and no released client is affected; `offer` and `require` need `host_key`, else the config is refused at start). On a
WebSocket connection it advertises `e2e-session` (and `e2e-session-required` with `require`), and after a KEY login it answers the
signed key exchange (it verifies the login key's signature, signs its reply with the host key) with the same `SealGate` the CLI uses;
from then on every control message but ping/pong is an `EncryptedFrame` both ways, gateway data included, and a frame that does not open
closes the connection. `offer` serves a client that never asks as before. `require` serves nothing in the clear: a plain message before
the key exists is answered with an error and the connection is closed, a password login is refused, and WebTransport connections and
WISP tunnels are refused (they cannot be sealed; connect over WebSocket). **While `seal_session` is on, the typed rpc channels (`wsh-host`, and `wsh-fs` when `[rpc] fs_root` is set)
are offered in virtual data mode** (#191): the server states `rpc-virtual` instead of `rpc`, and a channel rides `SessionData` (inside
the seal on a sealed session, in the clear on an unsealed one under `offer`) metered by credit, with the `rpc:NAME`, `fs:read` /
`fs:write` and file-transfer checks of stream-mode rpc unchanged. With `seal_session` off (the default) rpc is stream-mode, exactly as before.
A client that only knows stream-mode rpc finds no `rpc` and is refused before anything is sent; see [RPC channels](rpc.md#rpc-channels-object-mode). WebTransport on an
`offer` server is served as before and does not list `e2e-session`, so a client that must seal (`sealSession: true`, `--sealed`) is
refused there before a credential is sent. The same limits apply as for the JS host: the handshake before login, sizes and timing,
and a denial of service are not covered, and sealing "on its own" (`'auto'`, the CLI without `--sealed`) against an `offer` server is
not a guarantee. Pin the server's host key on the client (`expectHostKey`, `known_hosts`): the exchange authenticates the key the server proved.

### Knowing who a host turned away: `onRefused` (#163)

`createMemoryHost`, `createWshServer` and `createReverseHost` take `onRefused({ reason, who, detail })`, called once per
connection the host turned away, so an embedder can tell the user why a terminal was refused without parsing `onLog`. `reason`
is a stable code, the list is exported as `REFUSAL_REASONS` from `@johnhenry/wsh/host`: `not-sealed` (a plain client on a
host that requires a sealed session, or a password login there), `unauthorized` (a key the host does not allow, a wrong
password, or an operator a reverse host's `accept` turned down), `binding-required`, `bad-signature`, `method-disabled`,
`rate-limited`, `bad-request`, `seal-failed` (a sealed session's key exchange failed or a frame did not open), `seal-timeout` (a host that requires sealing and a client that logged in and did not seal within `sealTimeoutMs`, #244), `login-timeout` (a connection that did not complete its login within `loginTimeoutMs`, #248), and for a reverse
host `busy`, `proof-required`, `proof-failed`. `who` holds what is known: `username`, `fingerprint` (a key login), `address` (when
the transport gives one); a refusal before the login names no one. `detail` is human text and not stable. New codes may be added;
none is renamed. It reports only what this host decided: it does not say what a relay in the middle dropped, a client
that never reached the host, or a frame the host silently ignored on an already-sealed session (a plain message after sealing
is dropped, as before, without a report).

### A pipe relay (`@johnhenry/wsh/pipe-relay`, #118)

When you do not want the relay to be a party at all, use a pipe: the host dials the relay, the operator dials the
relay, the relay matches them by an unguessable rendezvous id and copies bytes. **There is no relay-asserted identity**:
the host runs the ordinary handshake and verifies the operator's own signature (`authorize`, `authorizedKeys`,
channel binding, ...) exactly as on a direct connection, and the operator can pin the host key.

```js
import { createPipeRelay, newRendezvousId, pipeUrl } from '@johnhenry/wsh/pipe-relay';
const relay = createPipeRelay({ idleTimeoutMs: 300_000, maxWaiting: 1024 });
const { port } = await relay.listen({ port: 8443 });          // or relay.accept(socket, { id, role }) from your own HTTP server

const id = newRendezvousId();                                  // 128 bits; hand it to both sides out of band
// host (behind NAT): dial out, wait for the socket to open, serve it like any accepted connection
const ws = new WebSocket(pipeUrl('wss://relay.example', id, 'host'));
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
await server.accept(ws, { waitForPeer: true });                // createWshServer / createMemoryHost; the login clock starts when the operator does
// operator: the stock client, any URL form
await client.connect(pipeUrl('wss://relay.example', id), { username, keyPair, expectHostKey });
```

The module imports nothing that can execute code or read files (a test walks its module graph); it does not parse wsh.
**Browser and Node halves.** `@johnhenry/wsh/pipe-relay` itself is browser-safe -- `pipeUrl`, `newRendezvousId`, `watchPairing` and a relay's
`accept()` over sockets you hold bundle for a page (the bundle test covers it, next to `./memory`). `listen()` (an HTTP server through the optional
`ws` package) is a second module, `pipe-relay-node.mjs`, loaded when you call it, so a bundler never follows it. `createPipeRelay().listen()` works as it did.

**Knowing a host was paired.** A host that has dialled and is waiting cannot otherwise tell when its operator arrived. Dial with
`pipeUrl(relay, id, 'host', { notifyPaired: true })` (`?role=host&paired=1`; with your own HTTP server, `relay.accept(socket, { id, role: 'host', notifyPaired: true })`),
wrap the socket, and await the promise:

```js
const ws = new WebSocket(pipeUrl('wss://relay.example', id, 'host', { notifyPaired: true }));
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
const { socket, paired } = watchPairing(ws);                   // before anything else is attached
await server.accept(socket, { waitForPeer: paired });         // the wsh host never sees the signal frame
await paired;                                                  // the operator is here (rejects if the socket closes first)
```

**`accept(socket, { waitForPeer })`: a half that waits (#253).** `accept()` starts the login clock (`loginTimeoutMs`, 60 s) at once, which is right for a socket
whose peer just connected and wrong for the half you dialled to a relay before any operator has: it would be refused and closed 60 s after you dialled, with nobody there.
Say so: `waitForPeer: true` starts the clock at the first byte the far side sends; `waitForPeer: paired` (the promise above) starts it when the relay says the operator arrived
(or at the first byte, if that is first). Both `createMemoryHost().accept` and `createWshServer().accept`, and `serveWshOverDuplex(host, { waitForPeer })`, take it; the default
is unchanged (the clock starts at the accept), and `createWshServer`'s own connections never wait. **If you call `host.accept` behind a relay without it, your half is closed
after `loginTimeoutMs` of waiting** (as 0.54.0's page host was): add `waitForPeer`, or set `loginTimeoutMs: 0` on the host. Without the paired signal a far side that arrives
and sends nothing is not bounded by the login deadline (the relay's `idleTimeoutMs` still ends it); use `notifyPaired` where the relay supports it.

The relay sends the host ONE text frame, `wsh-pipe/1 paired`, when the operator arrives and before anything the operator said; everything else on a pipe is
binary, so it cannot be mistaken for wsh bytes. It is opt-in per host and costs nothing otherwise: a relay older than this ignores `paired=1` and never sends it (then
`paired` never settles and the connection works as before, so bound the wait with your own timer if you need to know), and a host that did not ask is sent nothing.
It tells the host the operator is there, not who it is: the handshake still decides that.

**Single-use ids (`retirePaired`, #240).** By default a relay forgets an id when its pipe pairs, so the same id can be used again: a second operator can
arrive after the first left, and a page host that redials (`createPageHost` with `reconnect`, the default) dials the id it already has. That reuse is
documented use, so the default stays as it was. `createPipeRelay({ retirePaired: true })` makes an id single-use: once a host and an operator have paired on it,
every later arrival with that id, in either role and while the pipe lives or after it ended, is refused (close code 1008, reason `rendezvous id already used`). An
id that never paired is not retired. **The bound:** the relay keeps at most `maxRetired` ids (default 10000; each is at most 128 characters, so a few MiB at
most), and when full the **oldest** is forgotten and can be used again; `relay.stats().retired` says how many it holds. The set lives in that relay
process: a restart, or a second relay behind a load balancer, does not share it. It does not make the id a credential: whoever holds an unused id can
still pair first (pin the host key), and a host that must be reachable again needs a fresh id from `newRendezvousId()` each time. A host that redials one id
(`createPageHost` with `reconnect`) will be refused after its first pairing, so do not combine them. `authorize` runs before this check.

**Why a pipe closed (#240).** When the relay ends a pipe for a limit, it closes **both** halves with the same code and the same reason text, so the far side can tell a
limit from the other person leaving. The texts are a stable list (`PIPE_CLOSE_REASONS`, exported with its types; texts may be added, none is renamed), and the
close codes are the ones the relay always used:

| Reason text (`PIPE_CLOSE_REASONS.`) | Code | When |
| --- | --- | --- |
| `peer closed` (`peerClosed`) | the partner's own | the partner's socket closed: the other person left. The only text that means that |
| `idle` (`idle`) | 1000 | no byte either way for `idleTimeoutMs` |
| `maximum lifetime reached` (`lifetime`) | 1000 | `maxLifetimeMs` after pairing |
| `byte limit reached` (`byteLimit`) | 1008 | `maxBytes` copied |
| `message too large` (`messageTooLarge`) | 1009 | one message over `maxMessageBytes` (also when `listen()`'s WebSocket server caught it first; a relay from 0.52.0 or earlier told the partner `peer closed` then) |
| `binary messages only` (`binaryOnly`) | 1003 | a text frame |
| `receiver too slow` (`receiverTooSlow`) | 1013 | the receiver is not draining and the sender cannot pause |
| `send failed` (`sendFailed`) | 1011 | writing to a socket threw |
| `relay is shutting down` (`shuttingDown`) | 1001 | `relay.close()` |
| `no partner arrived` (`noPartner`) | 1000 | a half waited `rendezvousTimeoutMs` for a partner (it has none to tell) |
| `too much before the partner arrived` (`earlyOverflow`) | 1009 / 1003 | a half sent more than `earlyBytes` (or a text frame) before its partner came; it has no partner to tell, and its id is free again |
| `bad rendezvous id`, `bad role`, `not permitted`, `rendezvous id in use`, `rendezvous id already used`, `too many waiting connections` | 1008 (1013 for the last) | the half was refused when it arrived |

A relay older than this already sent these texts for every limit except an oversize message on `listen()`; nothing on the wire is new, so a peer of any version
sees the same close frames, only with a more accurate reason in that one case. A browser's `CloseEvent.reason` carries it.

Bounds, all with defaults: `maxWaiting`, `rendezvousTimeoutMs`, `idleTimeoutMs`, `maxLifetimeMs`, `maxBytes`,
`maxMessageBytes`, `earlyBytes`, `highWaterBytes` (a receiver that is not draining pauses the sender; a socket that
cannot pause is closed), and, with `retirePaired`, `maxRetired`. **Trust difference:** relay mode has the relay vouch for the operator; a pipe relay vouches
for nothing, and the rendezvous id is the only thing standing between the host's socket and whoever dials first --
an impostor that reaches the id first is still a stranger to the operator, who must pin the host key
(`expectHostKey`) to notice; and the host still authenticates every operator. A pipe relay terminates the TLS of each leg, so what it copies -- the wsh
handshake and the session traffic -- is readable by it unless the two ends seal it themselves
(per-session `initiateE2E`, or the **sealed session** below); it cannot forge the operator's signature or the host's.
**Until you seal the session, treat a pipe relay as trusted for secrecy AND integrity**: it can read every control message and
all gateway and endpoint data (`GatewayData`: TCP, unix sockets, named endpoints) and alter forwarded bytes after the handshake
(#155; the JS client's `sealSession: true` and the CLI's `--sealed` seal it against a JS host that offers it). Pin the host key, require channel binding, use `wss://` to a relay you trust, or seal the session. It can drop, delay or
cut a connection, and it sees who dials which id and how much they send.

*A relay on your own computer (#343).* `wsh pipe-relay` runs this same relay in the Rust CLI, for a page and a `wsh` on one
machine: `wsh pipe-relay --origin https://app.example` listens on `ws://127.0.0.1:7690` (`--listen PORT`, `HOST:PORT` or
`[V6]:PORT`), the page dials `ws://127.0.0.1:7690/r/<id>?role=host` (an `https:` page may dial plain `ws://` to loopback;
Chromium may ask the person once, under Local Network Access), and `wsh --via ws://127.0.0.1:7690/r/<id> ...` reaches it.
It speaks the protocol of `createPipeRelay` (paths, `&paired=1`, binary frames only, the `PIPE_CLOSE_REASONS` texts and
the same defaults; test/rust/wsh-cli-pipe-relay.test.mjs checks the refusals against both relays) and is narrower in two ways:
it listens on a loopback address only, and since any web page in any browser on the machine can open a WebSocket to
loopback, a request with an `Origin` header is refused (HTTP 403) unless that origin was named with `--origin`
(repeatable). A command-line client sends no `Origin` and is let through: as everywhere, the rendezvous id is the capability,
and the host still authenticates the operator. `--rendezvous-timeout-secs` (default 120) and `--quiet` are the only other
options; the other limits are `createPipeRelay`'s defaults.

*CLI side (#145).* `wsh --via wss://relay/r/<id> user@host [command...]` dials the operator side
(`pipeUrl(relay, id)`; the URL must end in `/r/<22-128 base64url characters>`, may sit under a base path, and must not
be the `?role=host` URL). `user@host` stays the identity: the host key is recorded in `~/.wsh/known_hosts` under
`host:port` of that target (`--port`, default 4422), the key a direct connection uses, so the same host is the same
host whichever relay carried it and a different host behind that name is refused (`HOST KEY CHANGED`) before any
command is sent. A plain URL target (`wsh alice@wss://relay/r/<id> ...`) also dials but is recorded under the URL's
authority, which is the relay's, so prefer `--via`. `--via` works with `wsh [user@]host`, `connect`, `scp`, `ls`, `sftp`
and `copy-id`; it is an error elsewhere, and cannot be combined with a URL target. A pipe relay is WebSocket only: no
fallback, and `--transport` does not apply. The rendezvous id is not written to `last_session.json`, and the CLI never
prints it: errors and `--verbose` logs show the relay's host and the id shortened to its first characters
(`wss://relay/r/AbCd...`). The Rust client verifies the host-key proof and binds the login to it, as on a direct
connection; what it does not do (seal the pipe-relayed session) is listed under the Security model. The host side
is any process that can open a WebSocket to `pipeUrl(..., 'host')` and hand it to `accept`.

## A Wisp relay on your own computer: `wsh-wisp` (#362)

A web page that runs workloads in the browser (containers in a tab, for example) often needs outbound TCP that a page
cannot open by itself. The usual answer is a public [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) relay; this
is the other answer: a relay the person runs on their own computer, for the pages they name, so the traffic leaves through
their own connection and no third party carries it. It is **off unless started**: nothing in the package listens until you
run `wsh-wisp` (or call `listen()`), and it refuses to start without a valid policy file.

```
wsh-wisp --policy ./wisp-policy.json [--port N] [--host 127.0.0.1|::1|localhost] [--path /wisp/] [--quiet]
```

```json
{ "version": 1, "allowedOrigins": ["https://app.example"], "ports": [80, 443], "udp": false, "addresses": ["public"],
  "caps": { "perClient": 32, "total": 128, "streamsPerConnection": 32, "bytesPerConnection": 1073741824, "perHost": 8, "idleTimeout": 300 } }
```

The Rust CLI has the same relay, `wsh wisp`, with the same options and the same policy file (#368): what this section says holds for both. Only
the programs' own names in the lines they print differ. On Windows it has no `SIGUSR2`, so it prints its counters when it stops.

The page then dials `ws://127.0.0.1:<port>/wisp/` with any Wisp client (v1 or v2). On start it prints exactly what it allows:
the URL, the policy file it read, the origins, the address rule, the ports (and the mail ports it refuses even if listed),
whether UDP is on, and every cap. The policy is the relay policy format, version 1 (#364, [spec/relay-policy.md](../../spec/relay-policy.md));
what this relay does with it is in [spec/wisp-relay.md](../../spec/wisp-relay.md).

**It is an open relay for the allowed origins, within the policy.** Any page served from an allowed origin, in any browser
on this computer, can open connections through it as you: to any public address on an allowed port, from your IP address.
Name only origins you trust with that, and stop the relay when you are done. What it does and does not allow:

- **Who:** a WebSocket whose `Origin` is exactly one of `allowedOrigins` (`scheme://host[:port]`, as a browser sends it).
  Nothing is allowed by default; `null`, wildcards and requests with no `Origin` are refused (HTTP 403). The relay listens on
  a loopback address only (`--host 0.0.0.0` is refused before anything is bound), so other machines cannot reach it.
- **Where:** public addresses only, judged on the address actually dialled. A name is resolved once per stream (no cache),
  every answer is classified with the host classes of `@johnhenry/wsh/address-guard` (the ones the gateway and the Rust
  server use, `spec/address-class.vectors.json`), and the connection is made to an address that passed, never to the name:
  a name that resolves, or re-resolves, to a loopback, private, link-local, CGNAT or cloud-metadata address is refused at
  connect time (Wisp CLOSE `0x48`), and so is a name with any such answer among public ones. IPv4-mapped, NAT64 and 6to4
  addresses are judged by the IPv4 address they wrap; Teredo is refused whatever it wraps. `destinations` (hostport
  patterns) narrows it further when present.
- **Ports:** the `ports` allow-list (ports or `"LOW-HIGH"` ranges), default 80 and 443. 25, 465 and 587 are refused whatever it lists.
- **TCP only** unless `"udp": true` (only then is Wisp v2's UDP extension offered).
- **Caps:** `perClient` (streams of one origin from one address, over all its connections), `total` (streams over the whole
  relay), `streamsPerConnection`, `bytesPerConnection` (both directions; the streams are closed with `0x49` and the connection
  with 1008 rather than carry more), `perHost` (streams to one dialled address, whatever name reached it and however the address is written), each refused with
  Wisp CLOSE `0x49` past it; and `idleTimeout` in seconds (a quiet stream is closed with `0x47`; a connection left with no
  stream is closed).
- **Counters and the kill switch.** `SIGUSR2` prints the counters on stderr (open connections and streams, bytes each way,
  refusals and cuts by reason); each refusal is also printed as it happens unless `--quiet`.

**Stopping it.** Ctrl-C, `SIGTERM` or `SIGHUP` is the kill switch: every connection and destination socket is cut at once,
the port is closed, the counters are printed and it exits 0. In code, `relay.kill()`.

The same relay as a library, Node only, with the optional package `ws`:

```js
import { createWispRelay, loadRelayPolicy } from '@johnhenry/wsh/wisp';

const { policy, source } = await loadRelayPolicy('./wisp-policy.json'); // missing or invalid: a policy that refuses everything
const relay = createWispRelay({ policy, policySource: source });          // binds nothing yet
const { url } = await relay.listen();                                     // ws://127.0.0.1:<port>/wisp/
console.log(relay.describe().join('\n'), relay.counters());
await relay.kill();                                                       // the kill switch
```

**The Wisp core under it (#363).** The relay is one user of a transport-neutral core in the same entry: one guard
(`createRelayGuard`: who, ports, mail ports, destinations, addresses, caps, the idle cut, the kill switch, counters), one
session (`createWispServer`) and three transports: a WebSocket (`websocketTransport`), an `RTCDataChannel`
(`dataChannelTransport`, paced by `bufferedAmount`) and a length-prefixed byte stream (`framedStreamTransport`, web streams
or a Node socket). A relay over any of them applies the same policy the same way; `@johnhenry/wsh/testing` exports the
conformance kit (`runRelayGuardConformance`) that checks it. Design: [spec/wisp-core.md](../../spec/wisp-core.md).
With `perMessageDeflate` on in your own `ws` server (it is off by default), a client that pings without stopping can be cut although it reads, when the output
compresses extremely well (seen from 16,384 pings).

```js
import { createRelayGuard, createWispServer, dataChannelTransport, refuseAllPolicy } from '@johnhenry/wsh/wisp';

const guard = createRelayGuard(policy ?? refuseAllPolicy('no policy'), { dial, dialUdp });  // dial: connect to a checked address
const wisp = createWispServer({ guard });
await wisp.serve(dataChannelTransport(channel, { client: { kind: 'key', fingerprint } }));  // the carrier says who it is
```

The core imports no other package and no Node module, so a page can bundle it (and gives it a `lookup` and a `dial`: the defaults need Node); the frames are exported too
(`parseWispFrame`, `encodeWispConnect` and the other `encodeWisp*`). `loadWispCodec()`, which loads
`@mercuryworkshop/wisp-js` if it is installed, is deprecated: nothing here uses it.

**An embedder with rules of its own** (per client, or over several relays) adds them to the guard; each can only narrow:

- **Rules per client:** one guard per client, each with that client's policy, and one `createWispServer` per guard.
- **`authorizeDestination({ client, type, host, port, context })`**, asked after the policy: `true`, or `{ reason, closeCode }` (default `0x48`). While `streamsPerConnection` calls of a connection wait for an answer, a further stream is refused (`cap-per-connection`).
- **`reserve({ client, type, host, port, context })`**, asked after the guard's caps and before the lookup: its own count of one more
  stream (a cap over all its guards, a budget). It answers at once with `{ release(reason), account(direction, bytes), opened(lease) }`,
  of which only `release` is required and is called exactly once, or with `{ reason, closeCode }` (default `0x49`). Bytes for which
  `account` does not return `true` are dropped and end that stream.
- **`context`** is whatever was passed to `connection.openStream({ ..., context })`. `createWispServer` passes none: hand it an object
  with `udpAvailable` and `connect(client)` that wraps the guard's connection to add one.
- **Revocation:** `lease.end(reason, closeCode)` ends one stream, `connection.end(reason)` one client's connection.
- **`dialHost({ host, port, signal, timeoutMs, context })`** (and `dialHostUdp`) instead of `lookup` and `dial`, for a dialler that goes from
  the name to a socket and answers `{ socket, address }`, as address-guard's `dialChecked` does. An address named as
  such is judged before the call; for a name the guard judges the address reported, so only after the connection is made and only as
  truthfully as the dialler reports it: use `lookup` and `dial` when you can.
- **`createWispServer({ guard, requireUdpExtension: true })`** refuses UDP streams from a v2 client whose INFO did not list the UDP extension.

**Not in this release:** admission by key for the WebSocket relay (a
WebSocket upgrade carries no key; the core admits keys over carriers that verify one); any address class but public; Wisp
v2 password or key authentication (the origin is the admission). A browser asks the person before a public page reaches loopback in some cases (Chromium's Local
Network Access): that prompt is the browser's, not the relay's.
