# Security model

What wsh protects, what it does not, and who can do what.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh/capabilities`](../api/capabilities.md), [`@johnhenry/wsh/identity`](../api/identity.md), [`@johnhenry/wsh/address-guard`](../api/address-guard.md).

## Security model

wsh's protocol draws its line at authentication and message integrity: what
it guarantees is that a handshake and its messages are who and what they
claim to be. It does not guarantee confidentiality of every auth method, or
that a server's identity has actually been pinned yet -- both are called
out explicitly below rather than left to be discovered.

**What wsh guarantees:**

- **Auth transcript binding.** Challenge signatures cover
  `SHA-256("wsh-v1\0" || lp(username) || lp(session_id) || nonce || channel_binding)`,
  so a signature can't be replayed against a different session or relabeled
  to a different username. `channel_binding` is empty unless both ends agree
  on one (wsh #119): then it also names the connection (host key, pinned
  certificate, TLS exporter), so a relaying intermediary cannot reuse a
  signature -- but only against a host that requires it or a client that
  does; see [Channel binding](server.md#channel-binding-tie-the-login-to-the-connection).
- **A relay need not be believed about who the operator is (opt-in).** With
  `requireOperatorProof` on the host and `sealed` on the operator, the host
  verifies the operator's own signature before `accept`, and acts only on
  sealed traffic, so a relay cannot stamp an identity, replay a login or inject
  an `Open`; see the table under
  [Operator proof and sealed bridges](relay.md#operator-proof-and-sealed-bridges-117).
  Not default, not available through the Rust relay, and no defence against a
  relay that drops traffic.
- **A pipe relay vouches for nothing.** With `createPipeRelay` the host
  authenticates the operator itself (see [A pipe relay](relay.md#a-pipe-relay-johnhenrywshpipe-relay-118)).
  `retirePaired` makes an id single-use but is not authentication: whoever holds an unused id can still pair first, the
  retired set is bounded (the oldest id is forgotten when it is full) and is not shared between relay processes or kept across a restart.
  A close reason from the relay is the relay's word: a hostile relay can close a pipe with any text, so a client must not treat "this was a limit" as proof of anything.
- **`AuthOk.ttl` and `token`.** The token is an opaque per-connection value
  with no authority; `ttl` is enforced when `connectionTtlMs` is set (else 0:
  no limit) -- do not read either as a session credential.
- **A login deadline bounds one connection's time to log in, not how many connections a peer opens (#248).** `loginTimeoutMs` /
  `[server] login_timeout_secs` (default 60 s from the accept) closes a connection that has not completed Hello and Auth, so a silent
  or stalled one does not hold a connection, a relay pipe or a login slot for ever. It does NOT limit the number of connections a
  peer may hold open at once (each lives up to the deadline; put a connection limit in front of a host that needs one), and it says
  nothing about a peer that has logged in and then idles (`connectionTtlMs`, `sealTimeoutMs` and the session limits do). A peer that
  trickles bytes is closed at the deadline all the same: it bounds the whole login, not the gaps in it.
- **Client environment is an allow-list** (`clientEnv`, default `TERM`,
  `COLORTERM`, `LANG`, `LANGUAGE`, `LC_*`): a client cannot set `PATH`,
  `LD_PRELOAD` or `BASH_ENV` for a command your host runs through a shell
  unless you say so.
- **E2E through a relay is opt-in.** The relay carries `KeyExchange` /
  `EncryptedFrame` between a bridged operator and peer without being able to
  read the sealed frames. `KeyExchange` is unauthenticated unless the peer signs
  it and the operator asks for that (`initiateE2E(..., { verifyPeer })`; a
  `createReverseHost` signs by default): without `verifyPeer` a relay that
  substitutes keys is not detected (see the [relay section](relay.md#relay--reverse-mode)).
- **Signed peer records.** Reverse-mode registration is self-signed by the
  peer's identity key (the libp2p RFC 0002/0003 pattern), in a signing
  domain separate from the auth challenge. `listPeers()` verifies every
  entry client-side and reports a `verified` boolean, independent of
  trusting the relay.

- **Execution targets: a name the client sends and the host decides on (#121).** Off unless `targets` is given. The host runs
  `authorize(who, { target, kind })` for every request that names a target (and `listTargets()`), and a refused target looks like an
  unknown one. It does NOT isolate targets from each other: a key allowed on two can use both, the library only routes and refuses, so the
  isolation a target gives is your backends'. `requireTarget` does not cover the gateway, MCP or `Attach`; without it a request with no
  target runs on the host's own backends, which any authenticated key can use, so a deployment that confines a key to one target must set
  `requireTarget` (or leave the host with no backends of its own). The Rust `wsh-server` has no targets and refuses any request that names one.
- **A key's `authorized_keys` options mean the same on both hosts, and a line that is not understood never grants anything (#122).**
  `restrict`, `permit-*`, `no-pty`, `command=` and `max-sessions=` are enforced at every entry the table in
  [Authorized-key options](server.md#authorized-key-options-122) lists (`Open`, `FileOp`, the rpc channels, MCP, the relay entry
  points, installing a key), with the shared vectors run by both test suites. An option that is not understood -- or a value
  that is malformed, such as `max-sessions=0` -- keeps the key out altogether and is logged. They do NOT scope the gateway
  (TCP, DNS, unix, endpoints, reverse listeners) or the targets: a key that may not run commands can still use a gateway the host
  turned on, and `no-port-forwarding` is accepted and ignored. A key's permissions are read when the host starts (the Rust
  server) or when `createWshServer` is built (the Node host): editing the file does not change a running host. They limit what a
  key can ask for, not what a command it may run can do: `permit-exec` runs any command the client names (use `command=` to fix
  it), as the host's user.
- **Per-key capabilities and expiry narrow what a key may ask for; they are not a sandbox (#122).** `capabilities="..."` (and what
  `authorize` returns) is default-deny at the entry points in the [capability table](server.md#capabilities-and-expiry-122-step-two), on both
  hosts, with the same vectors. What they do NOT protect against: (1) **what a granted capability can reach.** `exec` runs any
  command as the host's user, `fs:write` writes anywhere the `fs` root allows, `gateway:tcp:*:*` is an open proxy -- a capability is
  as strong as the backend behind it; the gateway's own policy (`allow`, resolved-address checks, unix paths) and the `fs` root still
  apply on top, and the capability only narrows. (2) **Things already open.** `expires` is checked at login and at every request. **The
  gateway connections and reverse listeners the key holds are ended when it passes (#297; both hosts, and a reverse host's operator
  grant):** one timer for the connection, armed by its first request that opens something, ends every TCP, UDP, unix and endpoint
  connection with `GatewayClose` "key expired" and then "discarded", and stops its listeners; a connect still in flight when it
  passes is ended as soon as it is there. What it does NOT end: a running command (`exec`, a shell), a forwarded stream that is not a
  gateway connection, a hosted session, a file transfer under way, a login (use `connectionTtlMs` to end the whole connection), and what is attached already. What a key may do with a session is under
  [Who may do what with a session](#who-may-do-what-with-a-session). The timer follows what the host knows when it fires (a key list reloaded meanwhile decides), and a clock that is
  wrong ends them at the wrong time. A released peer sees the first close as an ordinary half-close (its own bounds free it). (3) **Host names are compared as the client wrote them**:
  `gateway:tcp:db.internal:5432` constrains the name a client sends, not where a granted name resolves (the gateway's address
  policy does that). (4) **Password logins** are not narrowed (no key). (5) **Clock:** `expires` trusts the host's clock. (6) A key
  file is read when the host starts (Rust) or is built (Node): editing it does not change a running host. (7) The Rust server has no
  endpoints or targets: `endpoint:` and `target:` are accepted in a key line (so one file serves both hosts) and grant nothing there.
- <a id="who-may-do-what-with-a-session"></a>**Who may do what with a session.** The key that opened a session owns it: it may attach, resume, type, restart, share and let others in. (A
  password login owns what the same user opened with a password.) On both hosts somebody else has what the session's token gives, and never more than their own key allows: only a
  key that may open both a `pty` and an `exec` channel, and has no `command=`, types into a session of another key. Any other key only reads (the attachment
  says `readonly`, whatever was asked for). A key past its `expires` gets nothing. An id (a channel, an upload, a gateway connection, a call) counts only on the connection it was given to.
  - The Rust server also has grants, guest invitations, and the user name. **The user name of a key login is what the client says**, so it counts only for a key with no option at all: such a key may run
    anything as the server's own account anyway. A key with any option (`restrict`, `command=`, `max-sessions=`, ...) does not reach a session by saying its owner's name, and **a grant to
    it must name its full fingerprint**, not a user name. A name also counts for a password login, which proves it.
  - `read` lets somebody watch; `write` and `control` are the same and let them type, signal, rename and restart. Only the owner grants, revokes, invites and shares.
    A guest invited with `control` may do the same (as far as its own key allows); any other guest only watches.
  - `RestartPty` starts what `Open` would: a key's `command=` runs in place of the command the client names.
  - A grant names a user, letter for letter (`Bob` is not `bob`), or a key by all 64 hex digits of its fingerprint, in capitals or not. Anything else that looks like a fingerprint is refused.
  - **Taking a grant or an invitation back ends the attachments that rest on it at once**, an invitation also long after the guest came with it. If there is nothing to take back, the owner gets an error. Granting less makes them read-only. Taking a key out of `authorized_keys` changes nothing for a running host (the file
    is read when it starts): restart it to end that key's logins and attachments.
- **An upload replaces the file when it is complete, where that is possible.** One that is cut off then leaves the file as it was. The Node host keeps the data in memory until the last chunk (up to `maxFileBytes`) and then writes the file. The Rust server writes to a
  temporary file beside the target (`.wsh-upload-...`) and renames it at the end:
  - That is done for a new file, and for a regular file that belongs to the server's account and is none of those in the list below. It keeps its mode and group, a symlink to it stays, and on macOS it keeps its extended attributes. Until it is complete, the temporary file for
    an existing target can only be read by the server's account.
  - **Every other target is written as the data arrives, so an upload that is cut off, or a full disk, damages the old file:** a file that belongs to another account, has more than one name (hard links), an ACL, a file flag (macOS), flags of `chattr` that a new file does not get (Linux; `m` does not count, and is lost), a set-user-ID or set-group-ID, or
    extended attributes that a new file does not get (Linux); a file that the account can write but not read, or that is a mount point (as in a container); a symlink to nothing; anything that is no regular file (`/dev/null`); and any existing file in a folder where the
    account cannot create or rename files, or whose ACL is passed on to new files.
  - It needs room for the old file and the new one at once. If there is none, the upload fails and the old file stays.
  - If the target becomes one of those others during the upload, the upload fails and the target stays. If the target is deleted during the upload, the new file has mode 0600.
  - The temporary file is removed when an upload ends early, also when its folder was moved meanwhile. Over WebTransport a client that was killed is noticed only after about half a minute, and the file stays until then. It also stays when the server is killed, or when the system does not let it be removed, for example because the folder was made read-only meanwhile, or when the account may not open the folder (on macOS, list it) and the folder was moved. In that case the server's log has its name, as it was at the start. The client gets it as an error when a write or the last chunk failed; a client that closed the upload itself hears nothing.
- **The lossless close and the answering-side watch (#286): what they do and do not protect.** With `gateway-lossless-close` negotiated,
  a host (and a client, for a reverse forward) also probes the socket of the ANSWERING side once it has half-closed, so a vanished origin
  or service no longer holds a connection slot until the idle bound. It protects a host's slots and bounded state from peers that vanish; it
  does NOT protect against an origin that is frozen rather than gone (it still answers the kernel), a TCP peer that exited with nothing
  unread for about a minute (the kernel's own rule), a path that black-holes, a connection of an injected network (never probed), or an
  application that never reads what a peer released (the idle bound applies). Nothing is written to the probed socket's peer. `released`
  is accepted only from a peer that stated the feature, drops nothing, and cannot make a side deliver more than it was already sent;
  the receiver's own queue and credit bounds are unchanged. A relay cannot forge a release for an operator or a host: on a sealed bridge it
  is a sealed frame, and on an unsealed one a relay can already close a bridge. The feature string in `ReverseConnect.features` is the
  operator's own claim and decides nothing at the relay. On a sealed bridge the host acts only on the statement the operator SIGNED (#318) and the operator reports a guarantee only then;
  on an unsealed one the unsigned statement is taken as stated, a relay that adds it only makes the host watch and release (the operator ends promptly and reports none).
  The host's `gateway-lossless-close-ack` is not signed: a relay that adds it to a
  bridge whose host did not see the statement makes the operator send `released` to a host that reads it as an ordinary reason.
- **A relay and a reverse host's gateway (#289): what a relay can and cannot do.** Off unless the host's owner gave the host a gateway
  (`createReverseHost({ gateway })`, `wsh --relay-gateway-allow`); then the **host** decides what is reachable (its destination rules,
  the address check after resolution, UDP, DNS and reverse tunnels each off unless turned on, connections and queued bytes bounded,
  every connection metered by credit) and **which operator** may ask (a granted `gateway:...` capability; the Rust host: its
  `--allow-operator` list, and which rules reach each of them: `--relay-gateway-allow FINGERPRINT=RULE` is one operator's, a rule without
  it is every allowed operator's, #296; **the fingerprint a scope is matched against is what the relay says unless operators prove
  themselves (`--require-operator-proof`)**, so with `--relay-gateway-trust-relay` a relay can speak as any operator and so reach what that
  operator's rules name). A relay **cannot open a connection on the host by itself** (it holds no policy of the host's and the host
  answers only what an accepted operator sent), **cannot make the host act where it did not agree** (a host that did not state
  `relay-gateway` is sent none of it, and one that did states it only on a relay that lists it), and on a **sealed bridge**
  (`requireOperatorProof` / `--require-operator-proof`, the operator `reverseConnect(fp, t, { sealed: true })`) **cannot read, forge,
  replay or reorder** the requests, the answers or the data: they travel as `EncryptedFrame`s like every other forwarded message. On a
  bridge that is **not sealed** it can do what it can already do to any plain forwarded message: **stamp an accepted operator's
  identity on a request** (`from_fingerprint` is the relay's word) and so open, to a destination the host's policy allows, whatever that
  operator could, and it reads what is sent. The host's policy bounds that, which is why the gateway needs rules, and why a host that
  grants it should seal. The relay can **also drop, delay or reorder** what it carries (a connection that loses a frame is ended by the
  credit rule, not repaired), and the **destination** is seen by the relay on an unsealed bridge. It does NOT protect against: an
  operator you accepted using what you allowed (a rule for `*` is every public host; a rule that names a private range is that range),
  a host whose policy names a destination it should not, a destination that answers with something hostile, or a relay that decides
  to stop carrying it. **What the relay holds is bounded and never has a hole in it.** Credit keeps a connection to 256 KiB in flight
  a direction; the relay delivers each recipient's forwards in order, one at a time (it queues at most 32 MiB for
  each connection that sends to one), and if a recipient does not keep up past that, the relay ENDS the operator's connection
  instead of skipping a frame: no frame is dropped, and nothing later is delivered after a gap. **A sealed bridge detects a relay that alters,
  replays or reorders a frame**: the host does not act on it, says `seal-failed` (`onRefused`) and ends the bridge, and nothing more is
  served over it; the operator's pending requests fail by timeout. **Who is asking:** the host chooses at start whether it takes an
  operator's identity from proof (`requireOperatorProof`, `--require-operator-proof`) or from the relay's word
  (`gateway.trustRelayIdentity`, `--relay-gateway-trust-relay`), and the Rust host also needs `--allow-operator`; several operators at
  once cannot be sealed on the Rust host, so that case is always "the relay's word".
- **Several operators per peer share one peer, and the relay decides who is who (#93).** Off unless both the relay
  (`maxOperatorsPerPeer`, `[relay] max_operators_per_peer`) and the peer (`maxOperators`, `--max-operators`) are
  set above 1. The relay stamps each message with its own record of the sender's authenticated key and removes
  `to_fingerprint`; it checks the inner of a forward a peer wrote (size, decodes, a forwardable type) and drops what it
  cannot address. It does NOT protect operators from each other beyond that: they run as the same OS user as the
  peer, so a command one operator starts can read or kill another's files and processes. A Rust peer serving several
  operators cannot seal bridges (one seal per connection), so its bridges are as private as the relay is honest;
  use one operator per peer where that matters (`--require-operator-proof` needs it and is refused otherwise).

- **The Node gateway checks where a connection goes, not only what it was called.** `gateway.allow` matches the name a
  client sent, and then the address it resolves to must be globally routable (or permitted by `allowPrivate` or an
  IP-literal rule); the connection is made to that checked address, and `ResolveDns` answers are filtered the same way.
  The check is public as `@johnhenry/wsh/address-guard` (see the gateway section); it classifies addresses and dials the
  checked one, and does not itself limit rates, bytes or connections or follow a later redirect to another address.
  Unix-domain sockets (`gateway.unix`) and named endpoints (`gateway.endpoints`) are off unless configured, are listed
  paths or names only, and sockets the host creates are `0600`.
- **An injected network (#299, `gateway.network`): wsh's policy runs before the network is called, and wsh cannot vouch for what the
  network reaches.** Off unless the embedder passes a gateway with a network and an `allow` list (required; empty reaches nothing).
  The destination policy is wsh's: the name must match `allow`, the network's `resolve` is asked once and its answers (IP addresses only)
  are classified by the same rules as the machine's (not public = refused), and `connectTcp` / `openUdp` receive the address that passed
  and never the name; a name the network cannot resolve is refused. The network's own non-public ranges are refused until `allowPrivate`
  or an IP-literal rule names them (`"*"` does not): there is no implicit allowance. UDP, DNS and listening need the embedder's switch
  AND the network's method. What wsh does NOT know is what the network does with an address it was given: a virtual network that routes
  `93.184.216.7` to somewhere else, a `connectTcp` that opens a socket to its own idea of "the name", or a network that is itself a proxy
  to the real internet, is the embedder's to account for; the policy classifies the answers of `resolve`, it cannot check that they are
  the truth, and `allow: ['*']` over a network that reaches the internet is an open proxy as it is on a machine. A connection of such a
  network is not probed for a half-closed peer that has gone (no kernel to ask): the network closes the stream. A key's `gateway:...`
  capabilities, the connection and byte bounds and the credit rules are the ones every gateway has.
- **TCP reverse tunnels (`gateway.reverse`) are off unless configured, bind where the operator says, and cap what they open.**
  A reverse listener is a port of the HOST that other machines can connect to, with the authenticated client on the other
  end of every connection. The host binds `reverse.bindAddr` (default `127.0.0.1`) and ignores the address the client
  asks for unless the operator listed it; ports come from an allow-list (default 0 and 1024-65535; privileged ports only
  if named); listeners per client, connections per listener, the listen backlog and idle time are bounded, and listeners
  die with the client's connection.
- **UDP flows are one destination, rate-limited in both directions.** An `OpenUdp` flow has the same destination and
  resolved-address policy as TCP, is `connect()`ed to the one address it passed (so no other source reaches the client
  through it), and is bounded by flows per client, packets per second per flow and per client, bytes per second per client
  and an idle timeout. The byte limit is the amplification bound: a small query to an open resolver or a UDP service
  that answers big (DNS, NTP, memcached-style services) can return no more than `bytesPerSecondPerClient` (4 MiB/s by
  default) to the client, and the same budget caps what the client can make the host send. Datagrams over a limit are
  dropped and counted (`server.gatewayStats()`).
- **A half-closed gateway connection is held open, bounded by idleness (#271).** After one side's `GatewayClose` the connection
  stays open while bytes or credit move in either direction, and is closed after `gateway.halfCloseIdleMs` (default five
  minutes; `[gateway] half_close_idle_secs` on `wsh-server`; `0` turns the bound off) with nothing moving. It does not shorten
  or extend any other bound: `maxConnections`, the byte caps and the credit window still apply, and a peer that moves one
  byte inside each interval keeps its connection (and its slot) for as long as it likes. A connection that is not half-closed
  has no such bound. With the bound at `0`, a peer that half-closed and then lost its reader still frees the connection (it
  sends a second `GatewayClose` with the reason `"discarded"`); one that vanishes without its transport noticing is bounded
  by the transport's own liveness only (see "Choosing `0`" above).

**What is still yours:**

- **A page host (`@johnhenry/wsh/page`, #190) lets a remote key call the page's allow-listed WebMCP tools, and nothing else.** What it narrows
  (key login, sealed session, an allow-list by tool name, the key's `mcp:TOOL` capabilities, the person's approval for consequential tools,
  bounds, a visible Stop) and what it cannot make safe (a tool does whatever its `execute` does with the user's session; results may carry
  third-party text and are untrusted to the MCP client; the dialog and the indicator belong to the page and are not a defence against code
  already in it; a fresh host key per page load means no pin outlives it unless `hostKeyStore` is given) are stated in
  [A page as a host](hosts.md#a-page-as-a-host-johnhenrywshpage-190). The **dial-out form** (`connect`, off unless written) makes the page dial an endpoint of the embedder's choosing:
  the page does not authenticate that endpoint (the operator pins the page's host key, the page checks keys), the endpoint learns the host key and the stated features before
  any login, and the page redials it while the host is open; the URL is not logged. The key login, sealing, approval, indicator and Stop are unchanged.
- **What `http-fetch` (`@johnhenry/wsh/http-fetch`, #356) gives a host is the operator's word.** The operator is the HTTP client: it reads the URL, the headers and both bodies, also of
  an `https:` request, and it can answer anything; the host checks only the shape of the answer and applies the header allow-list again. Any key that may open the channel
  can be the one that answers (`rpc:http-fetch` for a key with a capability list, any key without options), so give the page no secret and no code to fetch this way that
  you would not hand to every such operator, or name one (`{ operator: fingerprint }`). A page host's sessions are sealed; on an unsealed relayed session the relay reads it all as well.
- **What answering `http-fetch` (`@johnhenry/wsh/http-fetch-operator`, Rust `wsh http-fetch`, #356) gives the host is requests from your machine.** The host, or whoever controls the page, chooses the URL, the headers of the
  contract's list and the body, and reads the answer. It reaches what `allow` names at public addresses, and an address that is not public (loopback, private, link-local, metadata) only when a rule is that very
  address: not by a block, `*`, a name or a second DNS answer. So write `127.0.0.1:8080` only for a service that the host may use, and with its port. It does reach public services that trust your address, so name hosts and ports, not `*`. With `methods` beyond `GET` and `HEAD` it can change things there; with
  `allowCredentials` (`--allow-credentials`) it can sign in with credentials the host has.
- **Objects and MCP over a transport that is not wsh (`createDuplexPeer`, `serveMcpOverDuplex`, #220) are only as authenticated as that transport.** The
  identity they hand to `authorize(who, op)`, a prompt and `onCall` is whatever the adapter gave (`who`, `permit`, `permits`): `fingerprint` and `podId`
  are checked to agree, nothing else is verified, and the messages carry no proof of either. They bound what they receive (message size, requests in
  flight, one answer per id), refuse what is not the protocol, and fail closed when a `permit` throws or answers anything but `true`; they do not seal, and
  a hop that can read the duplex reads every tool result and every value. The capability notation (`spec/capabilities.md`) is a **reading** of a list, not a
  credential: an implementation that reads it more loosely than the vectors say grants more than the list does, which is why the vectors are shipped.
- **`wsh-objects` (`@johnhenry/wsh/objects`, #190) lets a key read, call and set the paths an allow-list names on the roots a host names, and nothing else.** An allow-list of paths means what it says
  only because nothing but cloneable values crosses (no handles in `values` mode; on a root that opted in to [handles](objects.md#handles), a handle is judged by the path that produced it and never widens it, and nodes need their own opt-in; an event subscription through a handle needs the producing path's own `allow.on` entry and ends with the handle); what it cannot make safe is stated in
  [Remote objects](objects.md#remote-objects-johnhenrywshobjects-190): a getter or a setter on an allowed path runs, a called function does whatever it does with the page's authority, a wide pattern means its width, and a
  few paths (`document.cookie`, storage, `fetch`, ...) need an entry that names them. A callback that returns a value (`(callback:returns)`) is not a way for the far side to call into the page more widely, but it is a way for the far side to make the page wait: that wait is bounded by the host (`callbackReturnTimeoutMs`, at most 30 s, and `maxPendingCallbackReturns` waiting calls per channel), and nothing the far side answers is more than plain data; it does not protect a page whose own code trusts the answer. The generated types (#219) are advisory text: the host's type map is host-authored text that is checked, bounded and never evaluated (see [Typed remotes](objects.md#typed-remotes-219)), and the file says only what the fetching key may do. The MCP face for named paths (#219) is the allow-list **plus** a list of the paths that are tools, **plus** the WebMCP bridge's approval for any tool not marked read-only: a tool needs the key's `mcp:TOOL` and `objects:ROOT:OP`, its arguments are validated before the person is asked, its results are labelled untrusted, and it makes no handle, event or callback; a called function still does whatever it does with the page's authority. Object access is off on every host unless `exposeObjects` or `createPageHost({ expose })` is written, and `rpc:wsh-objects` is the key capability that gates it. The Rust client (`wsh objects`, `wsh_client::objects`) is only as safe as the host it speaks to: a callback it passes lets the host's code push plain values at the process (bounded by its own queue and the host's rate and size limits; they are text from the host and are escaped in `wsh objects session` output, never interpreted), a subscription through a handle lives only as long as the handle, and `types` prints text the host wrote. None of it widens what the host's allow-lists and the key's capabilities allow.
- **`wsh-mcp` runs as a client with your key (#127).** It reads a private key file you point it at (no passphrase support: protect the
  file, `0600`), logs in as you and hands the MCP client everything the host's `mcp` channel serves; whatever the MCP client (or the
  model behind it) asks of those tools is done as you. It does not pin the host unless you pass `--host-key` (it warns once on stderr),
  so a first connection to an unpinned host trusts whoever answers. After a reconnect it re-sends the client's `initialize` to a new
  server-side session: server state from the old session (subscriptions, per-session data) is not carried over. It does not filter
  or inspect MCP messages; a tool's own authorization is the host's (`mcp.authorize`).

- **What a reverse listener exposes.** Whoever can reach the bound port can talk to whatever the client behind it serves,
  as the client, with no authentication of their own: wsh authenticates the operator that asks for the listener, not the
  peers that connect to it. `bindAddr: '0.0.0.0'` (or an `allowBindAddrs` entry that does the same) puts that on every
  interface of the host, so firewall it and keep `ports` narrow. The client sees each peer's address (`InboundOpen`) and
  can reject it, but behind a NAT or proxy that address is not the real source. The Rust server's defaults are the
  same (loopback, off, ports `0` and `1024-65535`, 4 listeners per client, 16 connections per listener, a backlog of
  8, a 5-minute idle limit): `reverse_ports`, `reverse_max_listeners`, `reverse_max_connections_per_listener`,
  `reverse_backlog` and `reverse_idle_secs` under `[gateway]`; the same applies to its UDP flows (`udp_*`).
- **UDP is not authenticated or private beyond the tunnel.** `allow: ['*']` with a public resolver lets every authorized
  client send UDP to the internet from the host's address (a DNS-sized query, or a spoofed-looking flood limited only by
  the packet rates above); the bounds make that slow, not impossible, and an origin that answers many large datagrams
  to one small one is bounded by `bytesPerSecondPerClient`, not eliminated. WebTransport datagrams can be dropped,
  reordered and duplicated by the network, and are only as private as the QUIC connection that carries them (a
  datagram flow is not covered by E2E sealing, which is for sessions). A payload that did not fit a datagram travels on the
  reliable stream by default (see the README section above). On the Rust server a datagram is heard only after the
  connection has authenticated, for a flow that connection opened (an unknown or malformed one is dropped), and goes
  through the same per-flow, per-client and byte limits as a payload on the control stream.

- **What the gateway does NOT protect against.** A name that resolves to a *public* address is dialled as the client
  asked, so `allow: ['*']` is an open proxy to the internet for every authorized client. Through `socks` the proxy
  resolves the name, so the host cannot check the address (only IP literals are checked) and the proxy's own network
  is the egress. The path check for unix sockets is made just before the connect: a local user who can write to an
  allowed directory can still swap a path between the two, so list only directories that are not writable by others.
  A client may open any listed socket as the host's user; a socket that speaks a powerful API (the Docker socket is
  root on the host) is exactly as powerful for every authorized client, so list it only for clients you would give that
  access. Named endpoints run embedder code with the caller's identity (`who`) but the handler decides what that
  identity may do. A `wsh-server` built before the Rust release that followed `rust-v0.6.0` only matches the name, not the
  resolved address (see the Rust defaults above): do not expose such a binary with a `"*"` allow list.

- **Hybrid post-quantum E2E is experimental and not fully wired (in
  progress).** `initiateE2E(sessionId, 'X25519+ML-KEM-768')` combines
  X25519 ECDH with ML-KEM-768 via HKDF-SHA256, preferring native WebCrypto
  ML-KEM-768 (Node 24.7+) with the optional `@noble/post-quantum` pure-JS
  fallback, and falling back to classical X25519 automatically when the
  peer can't do hybrid (check the returned `hybrid` flag). The derived
  AES-256-GCM key is not yet wired to actual frame encryption by default --
  treat `initiateE2E` as key agreement, not confidentiality, unless you've
  separately confirmed the session has sealing enabled.
- **Host identity (TOFU) has a known, named gap (wsh #59).**
  **Update (#145): the Rust `wsh-server` now has an opt-in host key
  (`[server] host_key = "<path>"`, created 0600 on first start; see the
  capability matrix) and the Rust client verifies the proof; the paragraph
  below describes the state before that and still applies to a Rust server
  with no `host_key` configured, which proves nothing.**
  `ServerHello.host_fingerprint` is the spec's formal host-identity slot:
  the SHA-256 fingerprint of a server's persistent Ed25519 host key, meant
  to be pinned across connections the way SSH pins a host key. **As of 0.19
  `@johnhenry/wsh/server` populates it** (with a signed proof of possession;
  see [Host key](server.md#host-key-fingerprint--tofu)) and the JS client pins it
  (`expectHostKey`, `knownHosts`) -- but **no Rust `wsh-server` release does
  yet**, and the paragraph below still describes that Rust-side gap -- minting and
  persisting a server host keypair is a separate, security-sensitive
  feature, deliberately not bundled into this change. Both clients ship
  the store this field is for: `WshKnownHosts` (JS, `localStorage`-backed)
  and `KnownHosts` (Rust, `~/.wsh/known_hosts`-backed) have matching
  verify/add/remove/list semantics. Today, against every real server,
  both report every host as unverified for host-identity purposes; the
  Rust client additionally still falls back to `fingerprints[0]` (an
  *authorized client key* this server happens to have, not this server's
  own identity -- see `ServerHello.fingerprints`' doc comment in
  `spec/wsh-v1.yaml`) with a logged warning, for backward compatibility.
  Do not treat either store as a MITM defense until a server actually
  populates `host_fingerprint`. `serverCertificateHashes` (below) is a
  different, narrower mechanism -- it pins a certificate supplied *per
  connection*, not a persisted record of what a host presented last time.
- **The Rust client verifies the server's WebTransport certificate, and what that does and does not protect.** By
  default the certificate must chain to the system trust store; with `--cert-hash` it must be the pinned one (no
  authority involved); only `--insecure-skip-cert-verification` skips the check, with a warning on every connection.
  Verification stops an on-path party from terminating the connection as the server. It does not prove WHICH host a
  person is talking to beyond what the certificate names (a pin proves "this certificate", and `known_hosts` /
  `--host-key` prove the host's own key, which is a separate and stronger check), it does not cover the `wss://`
  fallback's `WSH_INSECURE_LOOPBACK_TLS` development variable (which now applies to loopback destinations only: it skips
  verification when the socket connected to 127.0.0.0/8 or `::1`, judged on the address reached and not on the name, and
  for any other destination it is ignored, with one line on stderr saying so), and a pinned certificate must be re-pinned when it is
  rotated (at most every 14 days). With the opt-out, a host that proves no key is not authenticated at all.
- **Password auth has no confidentiality of its own -- it relies entirely
  on the transport.** `AUTH_METHOD.PASSWORD` sends the password as a plain
  string inside the `auth` control message (`client.mjs`'s `#performAuth()`
  calls `sendControl(authMsg({ method: AUTH_METHOD.PASSWORD, password }))`)
  -- there is no client-side hashing, salting, or key derivation before it
  goes on the wire. Its confidentiality is entirely a function of whether
  the underlying connection is encrypted: fine over `wss:`/WebTransport
  against a certificate the client actually trusts (CA-signed, or pinned
  via `serverCertificateHashes`), but sent in the clear if the connection
  is a plain, unencrypted `ws:`. Browsers block that combination from an
  `https:` page as mixed content (see "Pinning a Self-Signed Certificate"
  above), but nothing in this protocol or client stops a non-browser
  caller (Node, the Rust CLI) from dialing `ws://` directly. Prefer pubkey
  auth, or make sure the transport is actually encrypted, before sending a
  password. (The Rust `wsh` CLI refuses a plain `ws://` URL unless the host is
  loopback.)

### The Wisp relay (`wsh-wisp`, #362; Rust `wsh wisp`, #368): an open relay for the origins you name

It is off unless you start it, listens on loopback only, and refuses to start without a valid policy. Once started
it is an **open relay for its allowed origins**: a page from one of them can reach any public address on an allowed port
through your connection, as you, and nothing distinguishes that traffic from your own to the destination. The origin check
is only as good as the browser's `Origin` header: a local program (not a page) can send any `Origin`, but such a program
can already open connections itself. It never dials a non-public address (judged on the address dialled, so DNS rebinding
does not help) or a mail port, but a public address can still be a service that trusts your IP address. Stop it with
Ctrl-C or `SIGTERM`. The Wisp core under it (#363) trusts the identity its embedder hands each transport (an origin, or a
key the carrier verified): a relay built on it over a data channel or a byte stream must verify that identity itself;
nothing in a Wisp frame can name or change it.

### Rust `wsh-server`: what is off until you turn it on

An authorized key is a login, not a licence to use the machine as a network
position. From the Rust release after `rust-v0.6.0` the server's defaults are:

- **The gateway is off** (`[gateway] enabled = false`), and `gateway` is not
  advertised. Turning it on allows **no destination** until `allowed_destinations`
  lists some. `"*"` means any *public* destination: only global unicast is public,
  and an address that is anything else (loopback, link-local including
  `169.254.169.254`, private (RFC 1918), unique-local (`fc00::/7`), carrier-grade NAT
  (`100.64.0.0/10`), unspecified, multicast, a cloud metadata endpoint, a documentation
  or benchmarking range, Teredo, `240.0.0.0/4` and the rest of the reserved space, and
  IPv6 outside `2000::/3`) is refused **after the name is resolved**, whichever rule
  matched the name (a host name rule included), unless a rule names that address or
  range (`"10.1.0.0/16:5432"`, `"127.0.0.1:8080"`; a literal address is matched when a
  client asks for that address, a range also when a name resolves into it). An IPv6
  address that wraps an IPv4 one (IPv4-mapped, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) is
  judged by the IPv4 address it carries (a program that uses the guard itself can refuse all three forms with
  [`refuseEmbeddedIPv4`](gateway.md); the hosts have no such setting). This is the classifier the Node host uses
  (`@johnhenry/wsh/address-guard`); both run `spec/address-class.vectors.json`. The
  server connects to the address it checked, so a name cannot pass the check as one
  address and connect as another. `ResolveDns` follows the same rule and does not return
  internal answers. The class of a refused address (`private`, `metadata`, `teredo`, ...)
  is in the server's log, not in the answer the client gets.
- **Rust operators, after the release that made the two checks the same:** an earlier
  `wsh-server` also dialled addresses its list of ranges did not name. Under `"*"` or a
  host name rule these are now refused unless a rule names them: 6to4 addresses that
  carry a loopback, private, link-local or metadata address (a 6to4 address that carries
  a public one is still allowed), Teredo (`2001::/32`) and the rest of `2001::/23`, the
  local-use NAT64 prefix `64:ff9b:1::/48`, the IPv4-compatible form `::a.b.c.d`, the
  documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `2001:db8::/32`, `3fff::/20`), benchmarking (`198.18.0.0/15`, `2001:2::/48`),
  `192.0.0.0/24`, `192.88.99.0/24`, `240.0.0.0/4`, IPv6 outside `2000::/3`, and
  `168.63.129.16`. A rule that is an address range or a literal address permits whatever
  class that address has, as before (and as the Node host's `allow` does), so listing the
  range, for example `"192.0.2.0/24"`, keeps a lab setup working. The exception is an IPv6 address
  that a translator or tunnel turns into an IPv4 one: a NAT64 or 6to4 address with a non-public IPv4 address needs a
  rule inside `64:ff9b::/96` or `2002::/16`, a local-use NAT64 address one inside `64:ff9b:1::/48`, so `::/0` opens none of them. Unlike the Node host
  there is no `allowPrivate` switch: private space needs a rule that names it.
- **Reverse listeners are off** (`enable_reverse_tunnels = false`) and, when on,
  bind to `reverse_bind_addr` (default `127.0.0.1`). The client's own `bind_addr`
  in `ListenRequest` (its wire default is `0.0.0.0`) is ignored.
- **Password login is off** (`[auth] allow_password = false`). Stored hashes are
  Argon2id PHC strings with a per-user salt (`printf '%s' "$PW" | wsh-server
  --hash-password`), compared in constant time; an unknown user and a wrong password
  cost the same and fail with the same message. Old unsalted `sha256:` entries are
  **refused** (logged at start-up, naming the user) unless `allow_legacy_sha256 = true`,
  which accepts them with a warning at every start-up. Refusing, not warning, is the
  default because a warning nobody reads leaves the weak hash live on every
  deployment that is not watched; the edit that turns password login back on is the
  natural moment to rehash.

What this does **not** protect against:

- **A rule you write is trusted, as far as it says.** A hostname rule
  (`"partner.example.com"`) allows that name at a public address only, as the wildcard
  does: a name whose DNS answers an internal address is refused, so a name is not
  how the internal network is reached. An address range or literal address rule
  allows exactly what it says, so write `"10.1.2.3/32:5432"` to let `db.internal`
  resolve to that one address. It does not protect against a public address that
  forwards to something internal (a proxy, or a service you allow that fetches URLs).
- **It is not per-key.** Every authorized key gets the same gateway. A key that
  should not have it should not be in `authorized_keys`.
- **There is no bandwidth or request-rate limit** beyond `max_connections`
  (default 100 concurrent connections and listeners together), and a listener's
  port is chosen by the client within what the server's user may bind.
- **Hashing protects the stored file, not the wire.** The password still travels
  inside the auth message (see above); only use password login over `wss://` or
  WebTransport. The per-address auth rate limit bounds how fast one address can
  make the server run Argon2id (19 MiB each); it is not a defence against many
  addresses.
- **The dev certificate from `--generate-cert` is a self-signed leaf** (not
  flagged as a CA, since #145), so a TLS client can trust it as a server
  certificate by being given the file (`SSL_CERT_FILE=~/.wsh/cert.pem`); it is
  still self-signed, so nothing vouches for it but that file. Before, it was
  flagged as a CA, TLS clients rejected it, and the only way in was
  `WSH_INSECURE_LOOPBACK_TLS=1`, which disables verification (loopback testing
  only).
- **Rust `wsh-server`: the client's environment is an allow-list, and `Signal`
  is delivered.** Only `TERM`, `COLORTERM`, `LANG`, `LANGUAGE` and `LC_*` of
  `Open.env` reach the command (at most 64 variables, bounded sizes);
  `[server] client_env = true` re-opens everything (a client can then set `PATH`
  or `LD_PRELOAD` for what the server runs, and the server warns at start-up).
  `Signal` goes only to the process group of a channel the sending connection
  controls. This does not make a command safe to run: an authorized key still
  runs commands as the server's user.
- **Forwarding (`wsh -L`/`-R`, `OpenUnix`, `ListenUnix`) lends the host's reach, not a sandbox.** Listing a socket in
  `unix_connect` gives every authorized key everything that socket's service can do: Docker's socket is root on the
  machine. The policy checks the path, not the peer, and cannot close the instant between the check and the connect
  (allow only directories no other local user can write to). It is not per key and has no rate limit beyond
  `max_connections`. `wsh -L` publishes a local port or socket to whoever can reach it: loopback by default, but an explicit
  `bind_addr` of `0.0.0.0` (the CLI warns) hands the forward to the network, and a local unix socket is `0600` only against
  other users, not against your own processes. A forwarded connection is as private as the wsh connection under it (a pipe
  relay sees it unless the legs are TLS). The Rust host binds a created socket inside a private `0700` directory and links it into place, so it is never visible with a looser mode and the process umask is not touched. The Node host and `client.forwardUnix` / `forwardEndpoint` do the same, and on close remove the path only while it is still their own socket; that last check is made, then the file is moved into a private directory and checked again before it is unlinked, so the only remaining gap is an instant in which a file put at the path is briefly out of sight (it is put back, never deleted). Not protected: a path too long to stage a directory next to, or on a file system without hard links, is bound directly, and a file another process put there is then removed when the forward closes.
- **`wsh --share` hands a host a directory of YOUR machine, and the host is not trusted (#159).** What the host can do is
  exactly what the command line named: list and read everything under the directory (a read-only share still exposes every
  file in it, secrets included: share a directory made for the purpose, not `$HOME`), and with `:rw` change and delete all of it
  and fill the disk (the CLI bounds a file at 1 TiB and the read-plus-write rate, not the disk). What it cannot do is leave the
  directory: paths are resolved by descriptor with `O_NOFOLLOW` on every component (a link swapped in after a check is not
  followed), `..` is refused, a file with other hard links is never written, special files do not exist, a root that was
  replaced is refused (`ESTALE`), and nothing the host sends adds or widens a share. **Not covered:** a link that already
  exists inside the tree and points outside is simply not followed (so it appears broken to the host, but its name and target
  are listed); a local user who can write inside the shared tree is outside this model (they can race a rename, though never
  out of the root); the file *names and sizes* of everything under the share are visible to the host and to a relay that is not
  sealed (a share travels inside the session: a pipe relay sees it unless the legs are TLS and it is trusted, or the session
  is sealed, #155); a host that is itself malicious software on a page can read what the page's other code can ask for. The
  JS side treats the CLI as untrusted too (window, size, shape and deadline of every reply are checked), but an embedder
  that mounts `fs` is responsible for what it does with the files.
  **The root path (`ShareOffer.paths`, `fs.root`, #164) is a claim, not evidence.** By default the CLI tells the host where each
  shared directory is on your machine (so it can map a bind-mount source onto a share); the host cannot verify it, a modified
  client can send any string, and the CLI serves only the directory it opened whatever the path says. A host must use it to
  recognise a share, never to decide what is safe to mount or run. It reveals your directory layout (a user name, a project
  name) to the host and to a relay that is not sealed; `--share-hide-path` leaves it out.
- **Rust `wsh-server`'s `AuthOk.ttl` is 0 and its `token` is opaque** (as the
  JS host's, above): nothing is promised or enforced at connection level; do not
  treat the token as a credential.
- **`wsh --via` (pipe relay from the Rust CLI) is the operator side only, and
  not sealed unless you ask** (`wsh --sealed` seals a direct or pipe-relayed session, gateway
  data included, against a host that offers `e2e-session`: the JS host with `sealSession`, or
  `wsh-server` with `seal_session`; #155. Without `--sealed` the session is plain, and a relay reads
  it). The Rust client now verifies the host-key proof
  (`host-key` / `host-key-sig` over its own `host-key-nonce`) before sending
  any credential, records only a PROVEN key in `known_hosts`, binds the login
  signature to that key (channel binding `host`), and refuses a changed key
  always. A replayed `ServerHello` or an impostor's key is refused as the JS
  client refuses it. What is still unprotected without `--sealed`: the session is not sealed
  end to end, so the relay sees
  session traffic in the clear unless the legs are TLS and it is trusted not
  to read them (it terminates each leg's TLS), and it can stamp an identity on
  a plain message after the handshake. A host with no host key proves nothing:
  the CLI connects to it (as every release did) unless `--require-host-key`
  says otherwise.

- **A host that lives in a page (`createMemoryHost`, `@johnhenry/wsh/reverse`) is only as trustworthy as the page.** A
  non-extractable host key or client key keeps the private key from being *read*, not from being *used*: any script that
  runs in the page (an XSS, a malicious dependency, an extension with page access) can still have it sign, which means
  impersonate the host or log in as the user for as long as it runs. The injected `pty`, `fs` and `exec` backends are
  code you wrote and run with the page's authority -- wsh authenticates who may call them, and confines nothing about what
  they do: a file backend that resolves `..`, a `pty.spawn` that starts a real process, an `exec` that evals its
  command are yours to make safe (the Node server's `fs: { root }` is the one with confinement built in, and the
  browser-safe `fs` option takes no root). Pinning a page-held host key protects a client from the wrong host, not from
  a byte pipe or relay between them reading and altering the bytes: confidentiality needs `wss://` or the end-to-end layer.
  `dataStreams: false` changes how output is framed (as `SessionData`), not who is let in.
