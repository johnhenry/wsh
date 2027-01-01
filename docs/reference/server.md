# Node server

The Node host, `createWshServer` (`@johnhenry/wsh/server`): authorized-key options and capabilities, TLS, pre-upgraded transports, the WebTransport listener, sessions, the host key, channel binding, password authentication, files and execution targets.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh/server`](../api/server.md), [`@johnhenry/wsh/host`](../api/host.md).

## Node Server

`@johnhenry/wsh/server` is a Node host for the same protocol, over WebSocket
(QMux) and, optionally, [WebTransport](#webtransport-listener). It is a separate subpath -- the package root stays browser-safe and
never imports it -- and needs the optional peer dependency `ws`
(`npm install ws`).

```js
import { createWshServer } from '@johnhenry/wsh/server';
import { readFileSync } from 'node:fs';

const server = createWshServer({
  host: '127.0.0.1',
  port: 4422,                                          // 0 = pick a free port
  auth: { authorizedKeys: readFileSync('authorized_keys', 'utf8') },  // ssh-ed25519 lines
  hostKey: { file: '/etc/wsh/host_key' },              // advertise a pinnable host identity (created 0600 on first start)
  exec: true,                                          // opt in: run commands via /bin/sh
  fs: { root: '/srv/share', readOnly: false },         // opt in: list/stat/read/write/rename/mkdir/remove/upload/download
  // pty: { spawn: nodePty.spawn },                    // opt in: bring your own node-pty
});
const { port } = await server.listen();                // later: server.address(), await server.close()
```

Everything that touches the machine -- `exec`, `pty`, `fs` -- is **off unless
you pass it**, and with no `auth` every connection is refused. `auth` is
`{ authorizedKeys, authorize, password, rateLimit }` (a key must be on the
list and pass `authorize({ username, fingerprint, publicKey })` when both are
given) or just an `authorize` function. `exec` can also be `{ cwd, env,
shell, timeoutMs, clientEnv }` or a custom `run(command, io)` for a
restricted host with no shell. `fs.root` confines every path: `..`, absolute
paths and symlinks pointing out of it are refused -- for `write` and `rename`
(both paths) exactly as for `read`.

An option it does not know, such as a misspelled one, has no effect, and `createWshServer` says so: one Node warning per call
(code `WSH_UNKNOWN_OPTION`) names them all, with the option each may have been meant to be. Options inside `auth`, `exec`, `gateway` and
the like are checked too. Only names are shown, never values. What belongs to others is not checked: `tls` (the options of `https.createServer`),
`extensions`, and the names of your rpc protocols.

**Login names (`usernamePattern`).** A host admits only names of an OS account's shape, `^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`, because a name reaches
`exec` environments, file paths and logs. A host that does not map names to accounts (a page, or a mesh peer named by a base64url identity
hash, which may start with a digit or `-`) says what it admits: `createWshServer({ usernamePattern: /^[A-Za-z0-9_-]{1,64}$/ })`, also on
`createMemoryHost` and `createConnectionFactory`. Off unless given. **Not loosened by any pattern:** a name is 1 to 256 characters with no control
character, no `/` or `\`, and is not `.` or `..`, and a pattern that matches the empty name is refused at start. The pattern is the embedder's
decision: whatever `exec`, `fs` or `authorize` do with the name is theirs to keep safe, and a wider pattern widens what they must handle
(`createReverseHost` and the Rust `wsh-server` keep the default shape).

**Client environment (`clientEnv`).** A client may ask for environment
variables with `openSession({ env })`. Since 0.36 the host accepts only
`TERM`, `COLORTERM`, `LANG`, `LANGUAGE` and `LC_*` by default (the shape of
sshd's `AcceptEnv`); `PATH`, `LD_PRELOAD`, `BASH_ENV` and the like are dropped,
because they change what a shell or a restricted runner executes. Set
`exec: { clientEnv: true }` to accept everything (the old behaviour),
`false` for nothing, a list (`['TERM', 'LC_*', 'MY_APP_TOKEN']`, replacing the
default list) or a predicate `(name, value) => boolean`; `pty: { clientEnv }`
takes the same. At most 64 variables of at most 4096 bytes with plain names
are looked at. **This is a breaking default** for a host that relied on clients
setting arbitrary variables.

**Connection lifetime (`connectionTtlMs`).** `AuthOk` carries a `token` and a
`ttl`. The token is an opaque per-connection value that nothing accepts back
(session resume uses its own per-session token); it stays on the wire because
released clients require the field. `ttl` is now true: `connectionTtlMs: n`
ends every authenticated connection `n` ms after login and advertises it
(`client.authTtl`, whole seconds, rounded up); without it the host promises no
limit and sends `ttl: 0`. Before 0.36 it sent an unenforced 3600. The Rust
`wsh-server` still sends its `session_ttl` setting unenforced.

**What a peer can make the host hold.** Before the login is complete a connection may send 256 kB and 256 messages or streams, all told, and one `Hello`; past that it is closed
(`bad-request` for `onRefused`). A login is a few messages and a few kB. This holds for `listen()`, `accept()` and WebTransport. With `accept()` a WebSocket library may keep an unfinished message before the host sees any of it: set its
limit yourself (`maxPayload` in `ws`). The host has no limit on the number of connections: put one in front of a
host that strangers can reach. After the login these have no limit of their own, so give an account only to those you trust with the memory of the process, and give the process a memory limit:

- output for a client that granted a large flow-control window and does not read (`ws` holds it);
- messages that wait behind one that is still being handled, for example while the client withholds the credit an answer needs;
- one WebSocket message, up to the 100 MiB `ws` allows.

The Rust `wsh-server` closes a WebSocket that sends more than 256 KiB before its login, and at any time one that sends a message, or announces a QMux record, of more than 1 MiB. It has no limit on the number of connections either. For WebTransport it has one on those whose handshake is not complete: 512 in all, 128 for one IPv4 address or IPv6 /64, 30 s each; with 64 in progress a client first has to answer a QUIC Retry. Two things follow from these limits. Four addresses that answer the Retry can hold all 512 places, for up to 30 s at a time; new WebTransport clients are refused meanwhile, and `wss://` is the way in. And clients behind one NAT address share its 128: when more than 128 of them connect at the same moment, the rest are refused and can connect again or use `wss://`.

An `rpc` channel has limits once its handler has started; until then its messages wait without one ([rpc.md](rpc.md)).

**Login deadline (`loginTimeoutMs`, #248).** A connection that is accepted and never completes its login (Hello and Auth) -- one that
says nothing, or stops half way -- used to hold its connection (and, on a relay, its pipe) for as long as it liked. Every JS host
(`createWshServer`, `createMemoryHost`, `createConnectionFactory`; a page host and a duplex host are memory hosts and take the default) now ends it
**`loginTimeoutMs`** after the host accepted it (default **60000**, `0` = no deadline; a negative or non-numeric value is a `TypeError`):
the host sends an `AuthFail` ending "(login-timeout)", reports `onRefused` reason `login-timeout` (with `who.username` when the peer had
said who it was) and closes the connection. The Rust `wsh-server` has **`[server] login_timeout_secs`** (default **60**, `0` = none) with
the same `AuthFail` text; it also counts the TLS handshake and the WebSocket upgrade, which a Rust connection would otherwise sit in
unbounded (a TCP connection that never starts TLS is closed too), and it applies to WebTransport as well.
*Why 60 s, counted from the accept.* The clients give each of the three login steps (ServerHello, Challenge, AuthOk) 10 s, so a
login on defaults is over, or has failed on the client, within about 30 s whatever the link. The things a person does happen outside the
connection or inside one of those steps: a password is asked for before the connection is opened (`connect({ password })`; `wsh copy-id`
prompts first), the Rust CLI asks about an unknown host key after the connection is closed and dials again, and a JS `onHostKey`
callback runs between ServerHello and Challenge, where the client's own `timeout` (10 s) bounds it. 60 s is twice what the client
waits, so a client on defaults gives up first, and an application that waits for a person inside `onHostKey` or a signer and raises its
`timeout` for that up to about a minute is not cut off; raise `loginTimeoutMs` (or set 0) for a longer wait. Nothing changes on the wire
(an ordinary `AuthFail`, which every released peer reads), and a connection that logs in in time is untouched: the deadline is dropped
at `AuthOk`. A connection attached as already authenticated (a relay bridge) has no login here to bound.
*When the clock starts, for each kind of host (#253; 0.54.0 started it too early for the last two).* The deadline counts from the moment the far
side is **there**, because that is when a login can begin:
`createWshServer` over its own listener (`listen()`), WebTransport, and `host.accept(socket)` of a socket someone upgraded (a connection a client opened):
**at the accept**, so a peer that connects and says nothing is closed at the deadline (this is what #248 is for);
a **half held before its partner has arrived** (`host.accept(socket, { waitForPeer })`, below), and the **page host** (`createPageHost`, which holds one at all times):
**when the far side arrives**: the relay's paired signal, or the first byte the far side sends, whichever comes first; until then the half is neither
refused nor closed however long it waits, so a page waiting for its operator does not redial every minute and an operator who arrives late is not dropped by a clock
that ran while nobody was there. A far side that has arrived and does not log in is closed at the deadline, counted from its arrival.
A **dial-out page host** (`connect`) has no paired signal: its clock starts at the first byte the listener sends, so a listener that accepts the page and never sends
anything holds that one outgoing connection until it goes away (the page redials after a close). A **reverse host** (`createReverseHost`) is logged in by the
relay and each bridged operator is attached as already authenticated, so it has no login clock; a duplex host (`serveWshOverDuplex`) is a plain `accept()` unless you pass
`waitForPeer`. The sealed-session deadline (`sealTimeoutMs`, 30 s) starts at the login, so it is unaffected by any of this. The Rust `wsh-server` counts from the TCP accept of
the direct connection (the far side has just arrived, as above); the Rust CLI has no host that waits at a relay, so nothing there started a clock early.
Other bounds on this path, for
the record: a Node `http` server gives a request 60 s to send its headers (`headersTimeout`) and a TLS handshake 120 s (`handshakeTimeout`),
so `createWshServer` was bounded before the upgrade and unbounded after it; the pipe relay (`createPipeRelay`) ends a pipe nobody joins
after `rendezvousTimeoutMs` (120 s) and one idle for `idleTimeoutMs` (300 s), which a peer that sends one byte now and then
defeats; the Rust server had no bound at any step. What it does not do: it limits how long one connection may take, not how many a
peer may open (a host that wants that needs a limit in front of it), and a peer that logs in and does nothing is bounded only by the
host's other limits (`connectionTtlMs`, `sealTimeoutMs` where sealing is required).

### Authorized-key options (#122)

`auth.authorizedKeys` takes `authorized_keys` lines with options, and reads them the way the Rust `wsh-server` does: **the same
key file gives the same answer on both hosts.** The two parsers share one set of test vectors
(`spec/key-options.vectors.json`: a key line gives these permissions, a request is allowed or refused with this code), run by the
JS suite and by a Rust test, so they cannot drift.

```
restrict,permit-exec,max-sessions=2  ssh-ed25519 AAAA... ci@build
command="/usr/bin/uptime"            ssh-ed25519 AAAA... monitor
no-pty                               ssh-ed25519 AAAA... alice
```

A line is `[options] ssh-ed25519 <base64> [comment]`. The options are one token (spaces only inside double quotes) of
comma-separated items, each `name` or `name=value`; a value is `"..."` (`\"` is a quote, any other backslash is literal) or, for
values without spaces, a bare word. Single quotes are not quotes. Names are case-sensitive.

| Option | Meaning | Node host (`@johnhenry/wsh/server`) | Rust `wsh-server` |
|---|---|---|---|
| *(none)* | full access: everything the host is configured to offer | as before | as before |
| `restrict` | grant nothing; add back with `permit-*` | all entries below | all entries below |
| `permit-pty` | a pty shell, and commands (a shell can run them) | `Open` kind `pty`, `exec` | `Open` kind `pty`, `exec` |
| `permit-exec` | `exec` channels | `Open` kind `exec` | `Open` kind `exec` |
| `permit-file-transfer` | file channels, `FileOp`, `wsh-fs` | `Open` kind `file` (upload, download), `FileOp`, rpc `wsh-fs` | the same |
| `permit-mcp` | MCP discovery and calls | `McpDiscover` (an empty list otherwise), `McpCall`, rpc `mcp` | `McpDiscover`, `McpCall` (no rpc `mcp`) |
| `permit-relay` | relay registration, listing and connecting | `ReverseRegister`, `ReverseList`, `ReverseConnect` (`relay`) | the same (`--enable-relay`) |
| *(any restriction)* | a key that is not wholly unrestricted may not install another key | no `AuthorizedKeyAdd` handler | `AuthorizedKeyAdd` (the installed line has no options, so it would otherwise mint an unrestricted key) |
| `no-pty` | no pty, even when otherwise permitted | `Open` kind `pty` | `Open` kind `pty` |
| `command="..."` | the only command the key may run; it replaces what the client asks for, and the key gets no pty, files, MCP, relay or rpc | `Open` (exec only), `FileOp`, rpc | the same |
| `max-sessions=N` (N >= 1) | at most N live pty/exec sessions for the key, over all its connections | counted on this host (detached hosted sessions too) | counted by the session manager |
| `no-agent-forwarding`, `no-port-forwarding`, `no-X11-forwarding`, `no-user-rc` | accepted, **no effect** (see below) | ignored | ignored |

Without `restrict`, the `permit-*` options change nothing. Another rpc protocol (one the embedder added) is open only to a key
that is not restricted at all; `wsh-host` is open to every key but a forced-command one.

**An option this host does not understand refuses the key**: it is not on the allowlist, and the reason is logged (the Node
host's `onLog`, the Rust server's log: `key refused ... code=unknown-option`). It is never skipped and then granted. The same
for a malformed value: `max-sessions=0` (it used to mean "no limit" on the Rust server), an empty `command=""`, an option given
twice, a stray comma. Refusal codes: `unknown-option`, `bad-syntax`, `bad-value`, `duplicate-option`. A line whose options
cannot be separated from the key (an unterminated quote) or whose key is not `ssh-ed25519` is skipped. If a key appears on
several lines the first decides.

`parseAuthorizedKeys(text)` still returns bare keys, and now only for lines **without** options (it never hands out a key with
its restrictions dropped); `parseAuthorizedKeyEntries(text)` returns `{ entries, refused }` with each key's permissions.

Not covered by `restrict` and the `permit-*` options (see [Security model](security.md#security-model)): the **gateway** (TCP, DNS, unix,
endpoints, reverse listeners) and the **targets**, so `restrict` and `no-port-forwarding` do not stop a key from using a gateway
the host has turned on; scope them with `capabilities` below. `no-port-forwarding` is accepted for ssh compatibility and does nothing.

#### Capabilities and expiry (#122, step two)

Two more options give a key a finer, **default-deny** licence. Nothing changes for a key line that has neither. The notation is written
as a specification in [`spec/capabilities.md`](../../spec/capabilities.md) (see [Identity and capabilities for other implementations](#identity-and-capabilities-for-other-implementations-220)).

```
capabilities="exec,fs:read,gateway:tcp:db.internal:5432,mcp:search"  ssh-ed25519 AAAA... ci@build
expires="2030-01-01T00:00:00Z"                                      ssh-ed25519 AAAA... contractor
```

`capabilities="a,b,c"` (comma-separated, no spaces) lists what the key may do; **once the option is present the key may do only
that**, on top of what its other options allow (the two are ANDed: `restrict,permit-exec,capabilities="exec,pty"` still has no
pty). `capabilities=""` is a key that may do nothing. `expires="<RFC 3339>"` (`2030-01-01T00:00:00Z` or with an offset; whole
seconds; upper-case `T`/`Z`) refuses the key from that second: at login, and for every request after it. An unknown capability, a
malformed argument or a bad timestamp refuses the key (logged with the code `unknown-capability`, `bad-capability` or
`bad-value`), as unknown options do.

| Capability | What it allows | Entry points (Node host / Rust `wsh-server`) |
|---|---|---|
| `exec` | `exec` channels | `Open` kind `exec` / the same |
| `pty` | a pty shell (does **not** imply `exec`) | `Open` kind `pty` / the same |
| `fs:read` | stat, list, read, download | `FileOp` `stat` `list` `read`, `Open` kind `file` download / the same |
| `fs:write` | write, mkdir, remove, rename, upload (does not read) | `FileOp` `write` `mkdir` `remove` `rename` (an op nobody knows is a write), `Open` kind `file` upload / the same |
| `gateway:tcp:<host>:<port>` | `OpenTcp` to that destination; also `ResolveDns` for a host that matches | the Node gateway / the Rust gateway |
| `gateway:udp:<host>:<port>` | `OpenUdp` to that destination | the same |
| `gateway:listen:tcp:<port>` | a reverse TCP listener (`ListenRequest`) on that port | `gateway.reverse` / `enable_reverse_tunnels` |
| `unix:<path>` , `unix:listen:<path>` | connect to, or listen on, that unix socket | `OpenUnix` / `ListenUnix` |
| `endpoint:<name>` | a named endpoint | Node host only: the Rust server has none and refuses every `OpenEndpoint`, whatever a key holds |
| `mcp:<tool>` | list and call that tool (`mcp:*`: every tool, and the `mcp` rpc channel) | `McpDiscover` lists only these, `McpCall` / the same |
| `target:<name>` | name that target in `Open`, `FileOp`, `OpenEndpoint`; `ListTargets` shows only these | Node host only: the Rust server has no targets and refuses a request that names one |
| `rpc:<protocol>` | open that rpc protocol (`wsh-host`, or an embedder's own) | `Open` kind `rpc` / the same |
| `objects:<root>` , `objects:<root>:<op>` | on that root of `wsh-objects` (`*`: every root), every operation, or just `get`, `call`, `set` or `on` (events) (#190) | JS host only: a `wsh-objects` handler of `exposeObjects` / `createPageHost({ expose })`. The Rust server has none, and it refuses a key line that holds an `objects:` capability (an unknown capability fails closed) |
| `relay` | register, list and connect through the relay | `ReverseRegister` `ReverseList` `ReverseConnect` / the same |

`<host>` is a name, an IP literal (IPv6 in brackets), `*`, or `*.suffix` (any subdomain, not the apex; the name is compared
case-insensitively as the client sent it, so resolution is the gateway's `allow` policy's business). `<port>` is a number or `*`.
`<path>` is absolute with no `.` or `..`, exact or ending in `/*` (anything below that directory). `<name>`/`<tool>` are exact or `*`.
`objects:<root>[:<op>]` follows the roots a host named in `exposeObjects`: a key that holds none keeps what `rpc:wsh-objects` gives (every root, every operation the host's
allow-lists let through); a key that holds any is **limited to the roots and operations they name** (`objects:window:get` reads `window` and nothing else; `objects:store` is every
operation on `store`; `objects:*:get` reads every root), may open the channel without `rpc:wsh-objects`, is not told of the roots it cannot use, and still meets the host's
allow-lists (a capability narrows them and never widens them). Walking to a path (reading the properties on the way) counts as part of any operation on that root. The key
is asked afresh for every operation, so an `expires` holds at call time.
The `wsh-fs` rpc channel puts read and write methods on one channel, so it needs **both** `fs:read` and `fs:write`; a client without
both falls back to `FileOp` and the file channels, which are checked per operation. A request with no target runs on the host's own
backends and needs no `target:` capability (use `requireTarget` to confine keys to targets). Installing a key (`AuthorizedKeyAdd`) is never
allowed for a key with a capability list. A custom `authorize` on `createWshServer` / `createMemoryHost` may return `{ capabilities,
expires }` instead of `true`: the same grammar, narrowing the key's own options (it never widens them).

Refusals name the missing capability (`missing capability fs:write`, `missing capability gateway:tcp:db.internal:22`) in the answer
the client already gets (`OpenFail`, a failed `FileResult`, `GatewayFail`, `ListenFail`, an MCP result, a relay `Error` /
`ReverseReject`, `AuthFail` for an expired key), and the Node host reports each one to `onRefused` with the stable reason
`not-permitted` (`detail`: `capability-missing: missing capability exec (open exec)`), or `key-expired`. The Rust server logs them.
`capabilities` and `expires` apply to **key logins**: a password login has no key and is not narrowed by them.

#### Identity and capabilities for other implementations (#220)

The notation above is written down once, as a specification, with vectors that another implementation can run:

- **`spec/capabilities.md`** is the grammar of one capability, what each wildcard matches (and what it does not: `*.example.com`
  is not `example.com` and not `evilexample.com`; `/srv/*` is not `/srv`), what each request kind needs, the order of the checks
  (expiry, the options, the list), and what an implementation does with an entry it does not understand: **fail closed**, the whole
  list permits nothing and a key line that holds it is refused.
- **`spec/capabilities.vectors.json`** (with a `version`, and `spec/key-options.vectors.json` for the option syntax) is "does a
  holder of list L permit request R" as data. The JS evaluation and the Rust `wsh-server` both run it. A case names the host classes
  it applies to: the Rust server has no named endpoints, no targets and no `wsh-objects`, and **states that subset by refusing**:
  a key line with an `objects:` capability is refused at load there (`unknown-capability`), rather than accepted and ignored, so a
  key meant for a page cannot sit unnoticed on a machine that cannot honour it. Both files ship in the npm package:
  `import vectors from '@johnhenry/wsh/spec/capabilities.vectors.json' with { type: 'json' }`.
- **`@johnhenry/wsh/capabilities`** exports the evaluation: `permits(capabilities, request, { expires, now })` is a boolean,
  `checkCapabilities(...)` the refusal (`{ code, capability }`) when not. It is pure, browser-safe and fails closed (no list, an
  entry it does not know, or a request kind it does not know permits nothing).
- **`@johnhenry/wsh/identity`** is one stable module for a key's names: the raw 32-byte key, the OpenSSH `ssh-ed25519` line
  (`rawKeyToOpenSsh`, `openSshToRawKey`, `publicKeyToOpenSsh`), the hex **fingerprint** (SHA-256 of the raw key) and the base64url
  **pod id** (the same 32 bytes: `fingerprintToPodId`, `podIdToFingerprint`), `identityOf(key)` for all four, and
  `authorizedKeyLine(key, { capabilities, expires, comment })`, which builds a line for an `authorized_keys` file and **refuses
  unsafe input**: no `capabilities` unless you say `allowFullAccess: true` out loud (a line with none may do everything), only
  capabilities the notation knows, a timestamp it can read, no control character or line break in the comment, a plain Ed25519
  key, and it reads its own line back through a host's parser before returning it.
- **The gateway error table** is data too: `GATEWAY_FAIL`, `GATEWAY_FAIL_TABLE` and `gatewayFailName(code)` are exported from the
  package root (`@johnhenry/browsermesh-netway` decodes the same numbers; the vectors are `spec/gateway-fail.vectors.json`). `5` is
  `GATEWAY_DISABLED` (the spec and the Rust server) and `TIMEOUT` is `8` (#223). A Node gateway of 0.51.0 or earlier sent `5` for a timeout,
  so a reader keeps treating a `5` as "the gateway is disabled, or a timeout from an older Node gateway": `GATEWAY_FAIL_TABLE` and the
  message of a `GatewayError` that carries `5` say both. A new Node gateway sends `8` for a timeout, so a client written for the
  old number (`code === 5` meaning a timeout) must also accept `8`.
- **For the object and MCP layers**: the identity handed to `authorize(who, op)` is `{ username, fingerprint, podId? }`.
  `fingerprint` is always the hex hash of the caller's key; `podId` is there when the transport knows the caller by one. A
  transport that is not wsh gives an identity object (`createDuplexPeer({ send, who: { podId } })`, or `attach(peer, { who })`)
  instead of putting a pod id in a field named `fingerprint`; whichever of the two it gives, the other is derived, and an identity
  that names two different keys is refused. A wsh caller keeps the `{ username, fingerprint }` it always had. The transport's own
  grants are `createDuplexPeer({ permit })`, asked per operation (`get`, `call`, `set`, `on`, and `walk`); `permit` answering anything
  but `true`, or throwing, refuses.

What none of this is: `permits()` decides what a list says; it does not authenticate the holder, and a list is only as portable as
the oldest implementation that reads it (a newer notation's entries fail closed on an older reader). `authorizedKeyLine` writes a
grant; whoever may install it into a file a host reads is who decides, and a browser-stored key that is valid on real machines is
a decision to make deliberately (see [wsh and browsermesh](browsermesh.md)).

### TLS (`wss://`) and host extensions

`tls: { cert, key }` (PEM, the options of `https.createServer`) serves the WebSocket listener over TLS on the same
port. `extensions: { [type]: (msg, { username, fingerprint, send }) => void }` handles application-defined control
messages whose `type` is a string, from authenticated connections only. On a relay,
`relay: { onUnreachable(from, targetFingerprint, request) }` is told when an operator asked for a peer that is not
registered (the operator still gets `no such peer`), so the host can reach that peer another way, such as a Web Push.

### Pre-upgraded transports: `accept()`

`createWshServer()` normally opens its own listener. If your application already owns the HTTP server (or Worker, or
test harness) and has upgraded the connection itself, hand the socket over instead of bridging it to a per-session
loopback listener (which any local process could also connect to):

```js
const wsh = createWshServer({ auth: { authorizedKeys }, exec: true });   // no listen()
wss.on('connection', (ws, req) => wsh.accept(ws, { remote: { address: req.socket.remoteAddress } }));
```

`accept(socket, { remote })` takes any WebSocket-like duplex (`send`, `close`, `readyState`, and `on` or
`addEventListener`): a `ws` socket, a browser/Worker `WebSocket`, a test double. It applies the same auth, features,
rate limit and session registry as `listen()`'s connections, may be mixed with `listen()`, and resolves to
`{ close() }`. `remote.address` keys the password-failure throttle (sockets without one share a key). `server.close()`
drops every accepted socket.

### WebTransport listener

The client's ladder prefers WebTransport (`https://`) and falls back to `wss://`;
`webTransport` gives the Node host the first rung, with real independent QUIC
streams (no head-of-line blocking across channels):

```js
const server = createWshServer({
  auth, exec: true, fs: { root: '/srv/share' },
  webTransport: { port: 4433, selfSigned: true },        // or { cert, privKey } PEM
});
await server.listen();                                    // the WebSocket listener still runs
const { url, certificateHash } = server.webTransport();  // https://127.0.0.1:4433/wsh, sha-256 of the cert

// client (a browser, or Node with a WebTransport implementation)
await client.connect(url, {
  username, keyPair, transport: 'wt',
  webTransport: { serverCertificateHashes: [{ algorithm: 'sha-256', value: certificateHash }] },
});
```

- **Optional peers**, imported only when `webTransport` is set:
  `npm install @fails-components/webtransport @fails-components/webtransport-transport-http3-quiche`
  (a native HTTP/3 build, prebuilt for Linux/macOS/Windows on x64 and arm).
  Without them `listen()` rejects with that instruction, and a server with no `webTransport`
  never loads them.
- **Same host, other wire.** Auth (keys, password, host key), `exec`, `pty`, `fs`, `mcp`,
  `sessions` and `relay` behave identically; only the transport differs. The control stream is the
  session's first bidirectional stream (length-prefixed CBOR frames); every bidirectional stream the client
  opens afterwards is a data stream, bound to the next exec channel in `OpenOk` order. A client-created
  stream is visible to the host as soon as it exists, so the host advertises `stream-announce` and the
  client writes no primer.
- **`selfSigned: true`** generates (no dependency) an ECDSA P-256 certificate valid for 13 days -- a browser refuses a
  pinned certificate valid for more than 14 -- and exposes the SHA-256 for `serverCertificateHashes`
  (`{ selfSigned: { hosts, validityDays } }` to change the SANs or the lifetime). A certificate you pass as
  `cert`/`privKey` is used as is (`certificateHash` is then `null`, and nothing rotates).
  `generateSelfSignedCertificate()` is exported for the same certificate without a server. The web platform's other
  pinning rules apply (`https:` URL, HTTP/3 only; see
  [Pinning a Self-Signed Certificate](client.md#pinning-a-self-signed-certificate)). **It is rotated, see below.**
- Node has no `WebTransport` global: a Node *client* needs `globalThis.WebTransport = (await import(
  '@fails-components/webtransport')).WebTransport` first. UDP, so a firewall must allow `port`, and there
  is no `wss://`-style TLS terminator in front: the certificate is the one this process serves.
- Tests (`test/server-webtransport.test.mjs`) run the stock client against it over a real HTTP/3
  connection and are **skipped, with the reason, where the native binary cannot load**.

#### Certificate rotation

A pinned certificate cannot just be renewed in place: clients hold its hash, and the platform
takes none valid for more than 14 days. So a `selfSigned` certificate is rotated **ahead of its expiry, with an
overlap in which both hashes are published**:

```js
server.certificateHashes();       // [{ algorithm: 'sha-256', value }, ...]: what a client should pin right now
await server.rotateCertificate(); // make the next certificate now and publish its hash too -> [current, next]
await server.rotateCertificate({ activate: true });   // ... and switch the listener to it immediately
```

- **Automatically**: `prepareBeforeMs` before `notAfter` (default 3 days, at most a third of the validity) the next
  certificate is generated and `certificateHashes()` becomes `[current, next]`; `activateBeforeMs` before `notAfter`
  (default 1 hour, at most a sixth) the listener switches to it and the list drops the old hash. Then the next rotation
  is scheduled from the new certificate. `selfSigned: { rotate: false }` turns this off (restart before `notAfter`,
  as before); `{ prepareBeforeMs, activateBeforeMs, validityDays }` tune it (tests use a seconds-long validity).
  The same list is on `server.webTransport().certificateHashes()`, with validity and which one is active in
  `.certificates()`; `certificateHash`/`notAfter` there always describe the certificate being presented.
- **The switch restarts the HTTP/3 listener on the same port.** The native transport has no way to swap a certificate
  in place and presents one certificate at a time, so live WebTransport sessions end at the switch (the WebSocket
  listener is untouched) and clients reconnect. A client that pinned the overlap list `[current, next]` before the
  switch connects after it; one that only has the old hash does not, so it must **re-pin**.
- **Client re-pin flow.** `serverCertificateHashes` takes several values, and `connect()` / `WebTransportTransport` pass the
  whole array. Publish `server.certificateHashes()` over something the client already trusts (your page's
  HTTPS, an API call, a config endpoint) and have the client fetch it (a) before connecting and (b) again whenever
  the WebTransport handshake fails, then retry once:

  ```js
  // server: GET /wsh-pins -> hex strings (parseCertificateHash() on the client accepts hex)
  app.get('/wsh-pins', (req, res) => res.json(server.certificateHashes().map((h) => Buffer.from(h.value).toString('hex'))));

  // client
  async function connectPinned(url, opts) {
    for (let attempt = 0; ; attempt++) {
      const pins = (await (await fetch('/wsh-pins')).json()).map((hex) => ({ algorithm: 'sha-256', value: hexToBytes(hex) }));
      try { return await client.connect(url, { ...opts, transport: 'wt', webTransport: { serverCertificateHashes: pins } }); }
      catch (err) { if (attempt === 1) throw err; }   // stale pins: fetch the list again and retry once
    }
  }
  ```

  Because the next hash is published `prepareBeforeMs` (3 days) before the switch, a client that refreshes at least that
  often (or on any failure) never sees a certificate it has not pinned. A client that stays up for longer than a certificate
  lives and never refetches needs this retry; `transport: 'wt'` makes the failure explicit instead of falling back to
  `wss://`.
- Not covered: a certificate you supply (`cert`/`privKey`) is yours to renew; restart the server (or run it behind a
  CA-issued certificate, which needs no pinning).

- Node has no `WebTransport` global: a Node *client* needs `globalThis.WebTransport = (await import(
  '@fails-components/webtransport')).WebTransport` first. UDP, so a firewall must allow `port`, and there
  is no `wss://`-style TLS terminator in front: the certificate is the one this process serves.
- Tests (`test/server-webtransport.test.mjs`) run the stock client against it over a real HTTP/3
  connection and are **skipped, with the reason, where the native binary cannot load**.

### Sessions: attach / resume / detach

By default a pty/exec session dies with the connection that opened it. Pass
`sessions` and it outlives it, so a dropped socket (a flaky link, a closed
tab) can be picked up again:

```js
createWshServer({
  auth, exec: true, pty: { spawn: nodePty.spawn },
  sessions: {
    detachTtlMs: 300_000,   // how long a session nobody is attached to keeps running (0 = kill at once)
    maxDetached: 16,        // unattended sessions kept at once; the longest-detached is killed beyond that
    ringBytes: 1 << 20,     // output history kept per session: what a resume can replay
    // sessionSecret: process.env.WSH_SESSION_SECRET,  // fixes the token key (default: random per process)
  },
});
```

```js
// original connection
const s = await client.openSession({ type: 'pty' });
s.onData = (d) => term.write(d);            // s.seq counts the output bytes received so far
const { sessionId, resumeToken } = s;       // keep these
const lastSeq = s.seq;                      // ... the socket drops ...

// fresh connection, same key
const { session } = await client2.resumeSession(sessionId, resumeToken, { lastSeq });
session.onData = (d) => term.write(d);      // only the bytes after lastSeq, then live output
await session.write('ls\n');                // and it is the same process
```

- **`seq` is the cumulative count of output bytes** the host has produced for
  a session (stream data or `SessionData` alike). The client counts what it
  received -- `WshSession.seq` -- so no per-frame field exists, and
  `Resume.last_seq` is exactly that number. The host keeps the newest
  `ringBytes` of output and replays `ring[last_seq - ringStart ..]`. A
  `last_seq` older than the ring still holds is refused with an
  `output gap` error naming where the history starts (fall back to
  `attachSession()` for the retained tail); one newer than the session has
  produced is refused too. While nobody is attached the process keeps running
  and keeps filling the ring (it is never paused), so a chatty process loses its
  oldest output rather than blocking.
- **Token:** `HMAC-SHA256(secret, session_id || expiry)` in the spec's
  40-byte token format, minted at open, returned as `OpenOk.token` and checked
  in constant time. **`Resume` needs the token AND ownership** (the same key, or
  for a password login the same username) -- it is the credentialed connection
  coming back. **`Attach` accepts the token OR ownership**, so the owner can
  re-attach with nothing but the session id, and a token holder can join as a
  guest. Refusals do not say whether the session exists.
- **What arrives:** the Presence reply names a new channel (`channel_id`) and the
  `seq` of its first byte; the replay and live output follow as `SessionData` on
  it. That channel is always message-backed, even for an `exec` session that was
  opened on a data stream -- neither stock client opens a stream for attach/resume
  -- so `resumeSession()`/`attachSession()` return the Presence with a
  non-enumerable `session` (a `WshSession`) to read and write it. A client that
  ignores that can read the same frames with `addControlListener()`.
- **Input is counted too** (#384, feature `input-resume`, advertised whenever `sessions` is on). A client names itself as a writer when
  it opens or attaches (`writer_id`), and the host counts the input bytes it passed to the process for each. A `Resume` naming that
  writer is answered with the count (`input_seq`), and the client sends again what is missing; the writer's earlier attachment is cut
  off in the same step and closed, so late bytes on a dying socket never run a second time. The last 64 writers of a session are
  remembered. A client that names no writer gets the earlier behaviour: nothing is counted, and a session can be resumed beside a
  connection that is still open. See [Input in flight when the connection drops](client.md#input-in-flight-when-the-connection-drops).
- **Several connections** may attach to one session (up to 16): output fans out
  to all of them, `attachSession(id, { readOnly: true })` attaches a viewer whose
  input is dropped, and every change in who is attached is broadcast as `Presence`
  (the roster, without channel ids).
- **Ending vs leaving:** `Close` on a channel (which `session.close()` and a
  graceful `client.disconnect()` send) *ends* the session when its owner sends it,
  and merely leaves it for anyone else. To walk away from a session and keep it
  running, `client.detach(sessionId)` first; losing the connection also detaches.
  `client.listRemoteSessions()` lists the sessions your key owns, attached or not.
- Exit: when the process ends, everyone attached gets `Exit` + `Close`; the
  record then lingers for `detachTtlMs` so a late resume still collects the tail
  and the exit code.
- Not built: ACL grants (`SessionGrant`/`SessionRevoke`) and `ControlChanged` --
  only the owner re-attaches as a controller; everyone else needs the token.
  Sessions are in-memory: a server restart ends them all.

### Host key (fingerprint / TOFU)

Give the server an identity and the stock client can pin it:

```js
// server
const server = createWshServer({ auth, hostKey: { file: '/etc/wsh/host_key' } });
await server.listen();
server.hostKey();   // { fingerprint, publicKey, openssh } -- publish this out of band

// client
import { WshClient, WshKnownHosts, HostKeyError } from '@johnhenry/wsh';
const client = new WshClient();
await client.connect(url, { username, keyPair, expectHostKey: fingerprint });   // pin; refuses on mismatch
// or trust-on-first-use, remembered in a store:
await client.connect(url, { username, keyPair, knownHosts: new WshKnownHosts(), trustOnFirstUse: true });
client.hostKey;  // { fingerprint, publicKey, openssh, status: 'pinned' | 'known' | 'unknown' | 'unpinned' }
client.onHostKey = (hk) => confirm(`Trust ${hk.fingerprint}?`);   // or per call: connect(..., { onHostKey })
```

- `hostKey` is `{ file }` (a PKCS#8 PEM, created mode 0600 on first start --
  use this), a `CryptoKeyPair`, or `true` (a fresh key every start: every TOFU
  client will see "changed" after a restart; tests and demos only).
- `expectHostKey` takes a hex fingerprint (`sha256:` prefix fine), raw 32-byte
  key, or an `ssh-ed25519 AAAA...` line. With `knownHosts`, a **changed** key is
  always refused (and never overwrites the pin); an **unseen** host is refused
  unless `trustOnFirstUse` is set or `onHostKey` accepts it. Either option also
  refuses a host that presents no key at all. Refusals are `HostKeyError` with
  a `code` (`HOST_KEY_MISSING | _INVALID | _MISMATCH | _UNKNOWN | _REJECTED`),
  thrown **before any credential -- signature or password -- is sent**.
- `WshClient.exec()` and `connectReverse()` accept the same options.
- **A refused login is a `WshAuthError`, a failed connection a `WshConnectionError`** (both `Error`s, with the same message as ever). `WshAuthError` has
  `code` (`AUTH_UNAUTHORIZED | _BAD_SIGNATURE | _METHOD_DISABLED | _RATE_LIMITED | _KEY_EXPIRED | _BINDING_REQUIRED | _NOT_SEALED | _BAD_REQUEST`, else
  `AUTH_FAILED`), `reason` (what the host said) and `refusal`, the reason the host reported to its own `onRefused`. The wire carries only the host's
  words, so `refusal` is recognised from the wording of the Node host and the Rust `wsh-server` (a test keeps the table in step with the Node host's
  `onRefused` codes); a host that words it otherwise gives `AUTH_FAILED` and `refusal: null`, with the text in `reason`. `WshConnectionError` has `code`
  `CONNECTION_FAILED` (no transport opened; `attempts` lists each) or `HANDSHAKE_TIMEOUT`.
- `WshKnownHosts` defaults to `localStorage`, which in Node is not a persistent file store: for a real TOFU file pass `new WshKnownHosts({ storage })` with a `getItem`/`setItem`/`removeItem` object you back with a file.
- Wire shape: the spec's `ServerHello.host_fingerprint` is populated, and
  because a bare fingerprint proves nothing (anyone can repeat it) the key and
  a signature ride in `features` strings: the client sends `host-key-nonce:<hex>`
  in `Hello`; the server answers `host-key:<hex>` and `host-key-sig:<hex>`
  (Ed25519 over a tag, the session id, the client's nonce and the username).
  The fresh nonce makes the proof unreplayable. Hosts that don't know these
  strings ignore them. The Rust `wsh-server` proves a key only with `[server]
  host_key` set; without it, a pin against it is refused with
  `HOST_KEY_MISSING`, never silently skipped.
- **What it does not give you:** the proof authenticates the ServerHello, not
  the byte stream. Over plain `ws://` an active attacker can relay a genuine
  ServerHello and then read or alter the rest. Pinning keeps you from talking
  to the wrong host; confidentiality still needs `wss://` or a link you trust.

### Channel binding (tie the login to the connection)

A host key proves who the host is; it does not stop an intermediary from
passing a genuine challenge through to the host and getting your login
signature back. With binding, the signature also covers what the two ends of
*this* connection share, so a relayed signature is worthless to the host:

```js
// host: accept a key login only when it is bound (requires hostKey for `host`; wss served by this process for `tls-exporter`)
createWshServer({ auth, hostKey: { file }, requireChannelBinding: true });   // or ['host', 'tls-exporter']
// client: refuse to sign a login that cannot be bound
await client.connect(url, { username, keyPair, requireChannelBinding: true });
client.channelBinding;   // ['host'] -- which kinds this login's signature covered
```

| Kind | Bound to | Who can supply it |
|---|---|---|
| `host` | the Ed25519 host key that proved possession in `ServerHello` | a host with `hostKey`; any client that checked the proof (so a relay presenting its own key binds to *its* key) |
| `cert-hash` | the SHA-256 of the pinned WebTransport certificate | a `selfSigned` WebTransport host; a client with exactly one `serverCertificateHashes` entry |
| `tls-exporter` | 32 bytes of TLS keying material (RFC 5705/8446, label `EXPORTER-wsh-channel-binding`) | Node on both ends over `wss://` served by the process itself (the client must use the `ws` package, e.g. `new WebSocketTransport({ WebSocket })`; Node's global `WebSocket` and every browser expose no exporter) |

It is negotiated with feature strings (`channel-binding:<kind>`,
`channel-binding-required`), so released clients and hosts keep working: a
host that does not require binding still accepts an unbound login, and a
client binds whatever the host offers. A host that requires it refuses an
unbound signature with a reason. **What it does not do:** it protects only
what you require. An intermediary that strips the host's offer gets an unbound
signature from a client that did not set `requireChannelBinding`, and a host
that does not require binding accepts it -- set the option on whichever side
you control (a host protects every client; a client protects itself).
`tls-exporter` fails behind a TLS-terminating proxy by design. Password logins
are not bound (nothing is signed). The Rust `wsh-server` offers the `host` kind
when `[server] host_key` is set (`[server] require_channel_binding` makes it
required); without a host key it offers none, and a client with
`requireChannelBinding` refuses to log in. The `wsh` CLI binds `host`, and
`cert-hash` when pinned to exactly one certificate. Neither does `tls-exporter`.

### Password auth

```js
import { createWshServer, hashPassword, passwordVerifier } from '@johnhenry/wsh/server';

const stored = { alice: await hashPassword(process.env.ALICE_PASSWORD) };  // once, offline: keep the strings, not the passwords
createWshServer({
  auth: {
    password: passwordVerifier(stored),   // or any (username, password) => boolean | Promise<boolean>
    // authorizedKeys / authorize may be given too: both methods are then served.
    rateLimit: { maxFailures: 5, windowMs: 60_000, lockoutMs: 60_000, failureDelayMs: 250 },
  },
});
await client.connect(url, { username, password });
```

The wire already has it (`Hello.auth_method: 'password'` then `Auth{ method:
'password', password }`, no challenge), so no extension is involved -- and
that is also its limit: the password travels as plain text inside the
connection, so serve password logins over `wss://` (TLS-terminating proxy)
or a link you trust, and pin the host key so it is only ever sent to the right
host. A host with only `password` refuses key logins and
vice versa; with neither configured every connection is refused.

**Storing the passwords.** `hashPassword()` / `passwordVerifier()` (Node entry point only, `node:crypto`) store a password as a PHC
`$scrypt$ln=16,r=8,p=1$<salt>$<hash>` string: scrypt (memory-hard, 64 MiB by default), a random per-user salt, a constant-time
comparison, and the same derivation for an unknown user as for a wrong password, so neither the answer nor the time says which
users exist. An old unsalted `sha256:<hex>` entry is refused (with a warning that names the user, never the hash) unless
`allowLegacySha256: true`, which keeps it working with the warning until it is replaced. The Rust `wsh-server` does the same with
Argon2id (`wsh-server hash-password`, the password from standard input or a no-echo prompt, never an argument); the two formats are
not interchangeable. **Not covered:** this protects the stored file, not the wire (the password still travels inside the connection,
see the Security model); `scrypt` is not available to a host that lives in a page, whose `auth.password` stays a callback and whose
hash is yours to choose (WebCrypto offers PBKDF2, not scrypt or Argon2; use a high iteration count and a per-user salt); and the
throttle's counters are per process.

Failures are throttled per peer address (without the port, on both transports; an IPv4-mapped, NAT64
(`64:ff9b::/96`) or 6to4 address counts as the IPv4 address it carries, and the other IPv6 addresses of one `/64` count as one peer,
because a single machine can use them all; override with `rateLimit.key`, e.g.
read `x-forwarded-for` from `headers` behind a proxy): each connection gets one
guess, a failed one is answered after `failureDelayMs`, and after
`maxFailures` in `windowMs` the caller is locked out for `lockoutMs` -- the
callback is not even consulted during lockout, so the right password does not
get through either. The limit also holds for guesses made at the same moment: no more passwords of one peer are checked at once
than it has failures left, and further logins wait for their turn, up to 1,000 of them for up to 8 s (then `rate-limited`). So many users
behind one address can log in at the same time. A check that throws is a failure; one that has not answered after 60 s counts as one
until it answers. A successful login clears the failures of that user name only: those for other names still count, so an account of
one's own does not help to guess the passwords of others. With one failure left, logins are checked one at a time. In a
`rateLimit.key` of your own, take from `x-forwarded-for` only the part your own proxy added, because a client can write the rest; and
bring a user name to the form your password check uses (for example lower case), or each spelling has a limit of its own. The counter is in-process memory and per server.

### Files: write and rename

`client.fileWrite(path, data, offset?)` and `client.fileRename(from, to)` work
against the server's `fs` (earlier versions of the client sent neither the
bytes nor the new path). Without `offset`, `fileWrite` replaces the file
(creating it); with one, it writes in place at that byte offset without
truncating. `fileRename` refuses to overwrite an existing destination, to move
a directory into itself, or to touch the root. Both honour `readOnly` and
`maxFileBytes`, and a failure comes back as `success: false` with an
`error_message`.

`FileOp` has no field for the bytes or the destination, so both use
spec-conformant frames only: the `FileOp` is followed by `FileChunk` frame(s) on
the same channel id (for `rename`, one chunk holding the UTF-8 destination).
The host advertises `file-write` / `file-rename` in `ServerHello`; the client
throws instead of sending to a host without them (the Rust `wsh-server`
refuses these ops).

### Execution targets (#121)

A host that fronts several places to run things (containers, VMs, workers, sandboxes) names them, instead of overloading `username` or
prefixing the command. Off unless you give `targets` (to `createWshServer`, `createMemoryHost`, or `createConnectionFactory` through
`resolveBackends`); then the host advertises `targets` in `ServerHello.features`.

```js
createWshServer({
  auth: { authorizedKeys },
  targets: {
    web: { description: 'the web container', exec: true },
    db:  { description: 'the database VM', exec: (command, io) => runInVm(io.target, command, io), fs: dbFiles,
           authorize: (who, { target, kind }) => who.fingerprint === DBA_KEY }, // kind: exec | pty | file | endpoint | list
  },
  // requireTarget: true,  // an Open, FileOp or OpenEndpoint that names no target is refused: nothing runs on the host itself
});
const targets = await client.listTargets();   // [{ name, description?, capabilities }] -- only what THIS key may use
await client.openSession({ type: 'exec', command: 'psql -c ...', target: 'db' });   // also exec(url, cmd, { target })
await client.fileOperation('list', '/var/lib', { target: 'db' });                    // FileOp.target
await client.openEndpoint('metrics', { target: 'web' });                             // OpenEndpoint.target
```

Each target has its own `exec`, `pty`, `fs` and `endpoints` (the same forms as the host's own, `exec: true` and `fs: { root }` included on
Node); the host's own are used only by a request that names no target. A target without a backend for the request refuses it (`exec is
not enabled for this target`): a request is never run somewhere else. `io.target` (exec), `{ target }` in the pty `spawn` options, in every
file backend call and on an endpoint's `duplex.target` tell a shared function which target it serves. `authorize(who, { target, kind })` is
asked for every request that names the target and for `listTargets()`; only `true` lets the caller on, and a refused target and one that
does not exist get the same answer (`no such target`), so the reply does not say which targets exist. A target without `authorize` is open
to every key the host authenticated, as the host's own `exec` is. A `target` the client sends to a host that does not advertise `targets` is
not sent (the client throws); a raw one is refused (`this host has no targets`). `createReverseHost` takes no `targets`.

What it does **not** do: `requireTarget` covers `Open` (exec, pty, file, rpc), `FileOp` and `OpenEndpoint`, not the gateway (`OpenTcp`,
`OpenUnix`, `ListenRequest`, ...), MCP, the `rpc` channels (`wsh-fs`, ... are the host's own and are refused when a target is named), or
`Attach` to a session that already exists (it was opened on its target, and its owner may attach as before). A target is an authorization
boundary only as far as your `authorize` and your backends make it one: the library routes and refuses, it does not isolate anything.

The Rust CLI names one with `wsh --target NAME [user@]host [command...]` (or `wsh --target NAME connect [user@]host`) and lists them with
`wsh targets [user@]host [--json]`; `--target` is refused (exit 2) by file transfer, forwarding, `--share`, `-N` and every other subcommand,
and sent only to a host that advertises `targets`. The Rust `wsh-server` has no targets (it states no feature and refuses any request that
names one).

### Compatibility: announce vs. primer

An exec session's output flows on a second, client-opened stream, and a QMux
stream is invisible on the wire until its first byte. Two mechanisms exist for
the host to find it:

| Client | Host | What happens |
|---|---|---|
| Current stock client | `@johnhenry/wsh/server` (advertises `stream-announce`) | The client's transport announces the stream with an empty STREAM frame. **No primer is written.** |
| Current stock client | Host without `stream-announce` (e.g. the Rust `wsh-server`, older vendored hosts) | The client writes a one-byte primer (`0x00`) on the new stream so the host sees it; that host strips it. `primer: false` disables this (then such a host never binds the stream and the output is lost). |
| A client that primes anyway (older stock client, `primer` forced, other implementations) | `@johnhenry/wsh/server` | **The leading `0x00` is dropped:** if the first data on an exec stream is exactly one `0x00` byte it is discarded, never forwarded to the process's stdin. Only that first chunk is inspected; a later `0x00`, or a first chunk that is longer than one byte, is delivered untouched. The cost: a client whose genuine first stdin chunk is a lone NUL loses it. |
| A client that neither announces nor primes (a third-party QMux client; the stock client always does one or the other) | `@johnhenry/wsh/server` | The host waits `bindTimeoutMs` (default 3000) for the stream, then drops the output and logs it. This cannot be fixed host-side: nothing about the stream has been sent, so there is nothing to bind. Such a client must send `QMuxStream.announce()` (an empty STREAM frame) or any first write -- a zero-length `write()` now does the same. |
