# Client guide: sessions, keys and authentication

Exports: [`@johnhenry/wsh`](../api/index.md) (`WshClient`, `WshSession`, keys, `WshKnownHosts`).

This page is the client, `WshClient` from the package root. It works the same
against any host: the [Node server](server.md), a
[host in a page](hosts.md) or the [Rust `wsh-server`](rust.md). The snippets
here use placeholders (`keyPair`, `url`, `wss://shell.example.com`); to run a
client against a host in one file, start with [Getting started](getting-started.md).
The reference for the same calls is the [client reference](../reference/client.md).

## A full PTY session

```js
import { WshClient, generateKeyPair } from '@johnhenry/wsh';

const keyPair = await generateKeyPair();   // non-extractable unless you pass true

const client = new WshClient();
await client.connect('wss://shell.example.com', {
  username: 'alice',
  keyPair,
  transport: 'ws',
});

const session = await client.openSession({
  type: 'pty',
  command: '/bin/bash',
  cols: 120,
  rows: 40,
});

// Output arrives as bytes — decode it yourself. wsh does not assume UTF-8,
// because a PTY carries control sequences and raw bytes, not just text.
session.onData = (data) => process.stdout.write(new TextDecoder().decode(data));

await session.write('echo hello world\n');
await session.resize(160, 50);   // one size for everybody attached: the last one asked for
await session.close();
await client.disconnect();           // client.close() is the same call
```

Sessions can be opened, attached, resumed, and detached — a detached
session keeps running on the host, and you (or another client) can reattach to
it later. That's the difference between wsh and a raw socket: the session is a
first-class, resumable object, not just a pipe.

`session.onClose` receives a `closeReason` (`Error | null`) — `null` for
a clean close, an `Error` when the session ended abnormally, so a client can
distinguish "you closed it" from "it died" without guessing from side effects.
For a command, it comes after the last of the output. `session.onExit` can come before that: wait for `onClose` to have all of it.
Two reasons have a `code`:

- `'output-incomplete'`: the command is over, but part of its output is missing (the connection was lost before all of it was here, the host
  never ended the stream, or more came than is kept, see below).
- `'connection-lost'`: the connection ended while the session was open. A command was perhaps still running, and `onExit` is not called.

`onData`, `onStderr`, `onExit` and `onClose` can be set after `openSession()` has returned: what came earlier is kept and given to the first
handler. Small pieces of output are put together. Up to 1 MiB each of stdout and stderr is kept. If more comes before `onData` is set, the
handler gets that first part only, nothing that came later (it would look like a continuation), and the reason is `'output-incomplete'`. A
terminal (`kind: 'pty'`) goes on after the gap with what comes once the handler is set, so that it stays usable. The reason is
`'output-incomplete'` also when `onData` is never set, unless the session is read with `read()`. For a missing `onStderr` it is only said once the handler is set.

On both hosts (the Rust `wsh-server` and `createWshServer`) a command waits when its output is not read, as over `ssh`. When several clients are attached to a session, one of them sets the
pace: a client that may type, one of the user who owns the session if there is any. Among several it is the one that attached first. If it reads slowly, the command is slow. It is not detached for that, except in the two
cases below.

Nobody waits for the others: read-only clients, and further ones that may type. One that is more than 32 MiB behind is detached. It gets a server error that says
why (`client.onError`), and its session closes without an exit status. It can attach again and begins with the output that the session retains.

When more than 256 MiB of output wait on the whole server, for such clients and for clients of sessions that are over, a client of the user for whom
the most waits is detached: the one that is furthest behind. (A user is here whoever logs in with the same key, or by password with the same name.)
A client that may type counts there too if it was far behind when it began to set the pace. One that set the pace when its session ended is detached only after all
others. That is what waits in the server itself. What a connection has already taken over comes on top: about 10 MiB, as measured with one that does not read.
With only read-only clients attached, or nobody, the command runs on.

A client whose machine sleeps or has lost its network is still attached. If it sets the pace, it holds a command with much output up. When it has taken nothing for
30 s and the same user has another client attached that may type, that one sets the pace until the first has caught up; the first is then one of those that nobody waits
for. (A client on a link of less than about 17 KB/s can look like that too.) Otherwise the command waits until TCP gives up: about 15
minutes on Linux when data was on its way, and about 2 hours when none was (keepalive, the system's settings). Closing the client, or detaching, lets
the command go on at once.

Input works the same way in the other direction. What a command has not read waits on the server, and the client is held up once about 4 MiB
wait (1 MiB on the data stream of an `exec` session on the Node host). A signal, a resize or a `Close` that comes after less than 3.5 MiB gets
through. On the Rust `wsh-server`, `^C` in a terminal drops the input that waits, as terminals do; on the Node host it waits its turn behind it.

**A client that is held up is held up as a whole:** the input, signals and new sessions of its other sessions on the same connection wait too, until the
command reads or ends, or the connection is closed. Use a second connection for a command that may leave much input unread. (An `exec` session of the
JavaScript client on the Node host has a data stream of its own and holds up nobody else.) After `pongTimeoutMs` in that state the JavaScript client's
`onError` says that nothing could be sent; the connection stays open.

### Why the connection closed

When the host, a relay or the network ends the connection, `client.onClose`
is called with `{ source, code, reason, wasClean }`, and the same object stays
in `client.closeInfo` until the next `connect()`:

```js
client.onClose = ({ source, code, reason, wasClean }) => console.log(source, code, reason, wasClean);
// websocket 1000 'maximum lifetime reached' true   — a relay's limit, not the other side leaving
// websocket 1006 '' false                          — the socket was cut
```

`source` is `websocket`, `qmux` (the peer sent a CONNECTION_CLOSE frame),
`webtransport`, `shutdown` (the host sent a `Shutdown` with a reason before
closing; also in `client.shutdownReason`) or `transport` (a custom transport
that said nothing). It is not called for a `disconnect()` this side made. The
reason text is whatever the far end or a relay chose to send: use it to tell a
limit from a departure, not as proof of who closed.

A refused login throws a `WshAuthError` with a `code`
(`AUTH_UNAUTHORIZED`, `AUTH_BAD_SIGNATURE`, `AUTH_METHOD_DISABLED`,
`AUTH_RATE_LIMITED`, `AUTH_KEY_EXPIRED`, `AUTH_BINDING_REQUIRED`,
`AUTH_NOT_SEALED`, `AUTH_BAD_REQUEST`, else `AUTH_FAILED`) and the host's
words in `reason`. A connection that never opened throws a
`WshConnectionError` (`CONNECTION_FAILED`, with `attempts` listing each
transport tried, or `HANDSHAKE_TIMEOUT`).

## Detach, resume, attach

When a PTY or exec session is opened, the server mints a session id and a
session-scoped resume token, exposed as `session.sessionId` and
`session.resumeToken`. Those two values, plus how much output you have already
seen, are the whole story of coming back:

```js
const { sessionId, resumeToken } = session;
const lastSeq = session.seq;      // cumulative output bytes received so far

await client.detach(sessionId);   // release it; it keeps running host-side

// Later — possibly from a brand-new connection with the same key:
const { session: resumed } = await client2.resumeSession(sessionId, resumeToken, { lastSeq });
resumed.onData = (data) => process.stdout.write(new TextDecoder().decode(data));
// only the bytes after lastSeq arrive, then live output
```

`session.seq` is the running count of output bytes the client has received;
passing it as `lastSeq` makes the host replay only what you missed. A host
with a bounded history refuses a `lastSeq` older than it still holds (an
`output gap` error), in which case `attachSession()` gets you the retained
tail. `resumeSession()` and `attachSession()` return the `Presence` reply,
with a non-enumerable `session` property: the `WshSession` to read and write
the re-attached channel.

Input is covered too. `write()` resolves when the data is handed to the
connection, so the last thing typed before a drop may never have reached the
host. The client keeps recent input, and `resumeSession()` sends again exactly
what the host did not get, each byte once, before anything you write next.
`resumed.inputRecovery` says what happened:

| `status` | Meaning |
| --- | --- |
| `'ok'` | Everything whose `write()` resolved has arrived or is on its way again (`resent` bytes were missing). |
| `'lost'` | More was missing than the client had kept (256 KiB by default, `new WshClient({ inputLogBytes })`). `lost` bytes did not arrive, and none of them was sent: the tail of a command could be a different command. |
| `'unknown'` | It cannot be told: the host is older than this feature, or no longer knows this writer. What you typed just before the drop may be missing. |

A resume replaces the connection that was lost. Should that one still be open,
the host closes it; to have two connections on one session, use
`attachSession()`. Pass the `resumeToken` object itself, as above: the client
finds the kept input by it. If you only have a copy (from storage, say), pass
the old session as `{ from: session }`; after a page reload the kept input is
gone and the status is `'unknown'`.

Note that `session.close()` and a graceful `client.disconnect()` end a session
you own. To walk away and keep it running, call `detach()` first (a dropped
connection also detaches). The host has to opt in to keeping sessions alive:
`@johnhenry/wsh/server` does so with its `sessions` option, see
[Node server](server.md).

The distinction between the two reattachment calls is *who you are*:

- `resumeSession(sessionId, token)` — the token is **required**. Resume is
  for the original opener coming back and proving it holds the exact
  credential minted at open time.
- `attachSession(sessionId, { readOnly, token })` — the token is
  **optional**. Attach also works for a principal who owns the session or
  was granted access via `grantSessionAccess(sessionId, principal,
  permissions)` — such a principal never held the token, so the server
  accepts ownership or an ACL grant instead. Omit the token for that
  common case.

`principal` is a user name or a key's full fingerprint. Use the fingerprint for
a key that has options in `authorized_keys`: a name does not count for it. The
permissions are `'read'` (watch) and `'write'` or `'control'` (type as well).
Nobody gets more than their own key allows: see
[Who may do what with a session](../reference/security.md#who-may-do-what-with-a-session).

`listRemoteSessions()` asks the server which sessions your key owns or has
been granted (distinct from the purely local `listSessions()`), and
`revokeSessionAccess()` undoes a grant, and ends what is attached by it. If
there is no such grant, the server sends an error (`onError`). User names are
compared letter for letter; a fingerprint may be in capitals.

`inviteGuest(sessionId, ttl, permissions)` lets one guest in, who only watches.
With `['control']` the guest may also type, rename and restart, as far as their
own key allows. `revokeGuest(token)` takes the invitation back at any time: a
guest who came with it leaves.

## One-shot exec

When you don't need an interactive terminal, `WshClient.exec` is a static
convenience that connects, runs one command, collects output, and disconnects:

```js
const { stdout, exitCode } = await WshClient.exec(
  'wss://shell.example.com',
  'ls -la /tmp',
  { username: 'alice', keyPair },
);

console.log(new TextDecoder().decode(stdout), 'exit', exitCode);
```

`stdout` is bytes here too — same reason.

`stdin` feeds the command and then closes its write side, so `cat`, `wc -c`
and `sh -s` finish. It takes a string, a `Uint8Array`, a `ReadableStream` or
an (async) iterable:

```js
const { stdout } = await WshClient.exec(url, 'wc -c', { username, keyPair, stdin: new Uint8Array(1000) });
```

On an open exec session, `await session.write(data); await session.closeStdin()`
sends EOF without closing the session. Against a host that advertises
`exec-pipes` (the Rust `wsh-server`, and an npm host on a connection without
data streams, such as a relay bridge) the command runs on
plain pipes, so stderr arrives separately (`session.onStderr`, and `stderr` in
the `exec()` result). Against a host that can do neither, `closeStdin()` and
`exec({ stdin })` fail with a clear error instead of hanging.

A host that fronts several places to run things names them as
[targets](server.md#execution-targets): `client.listTargets()`, then
`openSession({ ..., target })` or `exec(url, cmd, { target })`.

A stream-mode exec session needs the host to notice the data stream the client
opened. A host that advertises `stream-announce` (the Node server does)
discovers it by itself; against a host that does not, the client writes a
one-byte primer for you, and that host strips it. Pass `primer: false` to
`WshClient.exec()` or `openSession()` to never send it.

## Keys and authentication

Auth is Ed25519 challenge-response over the Web Crypto API, and the key
material is the security boundary — treat it accordingly:

- `generateKeyPair(extractable)` — the default, `false`, keeps the private
  key non-extractable: page code can sign with it but nothing can read it
  out. Pass `true` only if you need to export or back the key up. To
  authorize a key on a host, export the public half
  (`exportPublicKeySSH(keyPair.publicKey)`).
- `WshKeyStore` persists keys in IndexedDB with an **OPFS encrypted backup**
  (PBKDF2 + AES-256-GCM). The backup is encrypted at rest; the passphrase is
  never stored.
- `fingerprint(publicKeyRaw)` gives the SHA-256 hex fingerprint of a raw
  32-byte key (`await exportPublicKeyRaw(keyPair.publicKey)`) — the thing to
  show a user or pin, not the raw key.
- `isEd25519Supported()` checks Web Crypto Ed25519 availability before you
  try to generate a key — useful for a clean unsupported-browser message
  instead of a `generateKeyPair()` throw.

A key that is not a `CryptoKeyPair` (one held by a wallet, a hardware token
or another realm) logs in with `signer: { publicKey, sign(data) }` in place of
`keyPair`: `publicKey` is the raw 32-byte key or a public `CryptoKey`, and
`sign` returns the 64-byte signature. `connect()`, `WshClient.exec()` and
`connectReverse()` all take it.

The handshake signs a transcript, not just a nonce — and the transcript binds
the username and session id, so a signature captured on one connection cannot
be replayed against another, or presented under a different identity.

`client.addAuthorizedKey()` sends an `AuthorizedKeyAdd` protocol message and
resolves with the server's `AuthorizedKeyResult`. The Rust `wsh-server`
handles it (a key with any restriction may not install another key); the Node
server has no handler for it.

### Channel binding

A host key proves who the host is. It does not stop an intermediary from
passing a genuine challenge through and getting your login signature back.
With binding, the signature also covers something the two ends of this
connection share, so a relayed signature is worthless:

```js
await client.connect(url, { username, keyPair, requireChannelBinding: true });
client.channelBinding;   // ['host'] — which kinds this login's signature covered
```

The kinds are `host` (the host key proven in `ServerHello`), `cert-hash` (a
pinned WebTransport certificate, with exactly one `serverCertificateHashes`
entry) and `tls-exporter` (Node on both ends over `wss://`, with the `ws`
package as the client's WebSocket). A client binds whatever the host offers
even without the option; the option makes the client refuse to sign a login
that cannot be bound. It protects only the side that requires it, and
password logins are not bound because nothing is signed.

## Reverse mode and verified peers

In reverse mode a peer registers with a relay and accepts incoming
connections. Registrations are **self-signed peer records** (the libp2p
signed-envelope pattern): `connectReverse()` signs your record
automatically, and `listPeers()` verifies each returned entry against the
peer's own key, adding a `verified: boolean` to every result. A relay that
tampers with or forges a registration produces `verified: false` — you're
trusting the peer's signature, not the relay's word.

By default the relay still tells the host who the operator is, and can read
the traffic. Two opt-ins close that:

```js
await client.reverseConnect(hostFingerprint, 10_000, { sealed: true, requirePeerProof: true });
```

`requirePeerProof` has the host and the operator prove their keys to each
other through the relay, and `sealed` then carries everything that crosses the
relay as encrypted frames. The host side is `createReverseHost({
requireOperatorProof: true })`; see
[Relay and reverse mode](server.md#relay-and-reverse-mode).

## End-to-end frame encryption

`initiateE2E(sessionId)` performs an ephemeral X25519 exchange and derives an
AES-256-GCM key. Pass `'X25519+ML-KEM-768'` to get the hybrid post-quantum
mode — native WebCrypto ML-KEM-768 where available (Node 26 has it), the
optional `@noble/post-quantum` package elsewhere — which combines both
secrets via HKDF-SHA256 and falls back to classical automatically if the
peer doesn't support it (check the returned `hybrid` flag).

The far side has to answer the `KeyExchange`. A `createReverseHost` host does,
over a relay (see [Relay and reverse mode](../reference/relay.md)).
`createWshServer` does not, so against it `initiateE2E()` times out. To encrypt
a direct connection, use `wss://`, or [seal the whole
connection](#sealing-a-whole-connection) with a host that offers that:
`createMemoryHost` with `dataStreams: false`, the Rust `wsh-server` with
`[server] seal_session`, or `createWshServer` for a socket handed to
`server.accept(socket, { dataStreams: false })`. A connection to
`createWshServer`'s own listener is not sealed, and `sealSession: true` against
it fails before a credential is sent.

The derived key is genuinely wired to real traffic encryption:
`session.enableE2E(sharedSecret, { role })` seals every `write()`'s output
into an `EncryptedFrame` (AES-256-GCM, an 8-byte monotonic counter plus a
4-byte per-role tag as the nonce, `session_id` bound as AEAD associated
data) and transparently opens incoming sealed frames before they reach
`onData` — for both virtual-mode sessions and stream-mode (PTY/exec)
sessions, with an optional `{ coalesce }` option tuning `WriteCoalescer`'s
batching profile (latency-first for a PTY, throughput-first for exec).
`role` matters: `openFrame()` checks the expected counterpart role tag, so
one end of a session must pass `'initiator'` (the side that called
`initiateE2E()`) and the other `'responder'`, or frames won't open. Any other
value throws.

## Sealing a whole connection

`initiateE2E` seals one session's data. `sealSession` seals the connection:
after login the client and the host run a signed key exchange (hybrid
X25519+ML-KEM-768), and from then on every message but the keepalive
— control messages, gateway and endpoint data, RPC — is an authenticated
encrypted frame that a relay in between cannot read or alter.

```js
await client.connect(url, { username, keyPair, expectHostKey, sealSession: true });
client.sessionSealed;   // true
```

- `'auto'` (the default) seals only against a host that says it requires
  sealing. `true` seals or fails: a host that does not offer it, one that
  proved no host key, or a password login is refused before a credential is
  sent. `false` never seals.
- `'auto'` is not a guarantee, because a relay can strip the host's
  "required" feature before login. If the client must never talk in the
  clear, pass `true`.
- The exchange authenticates the key the host proved on this connection, not
  whose key it is. Pin the host as well (`expectHostKey` or `knownHosts`), or
  a relay that presents its own key is the host to this client.
- Once sealed, a plain message from the host is dropped and counted
  (`client.droppedMessages`, `client.onDrop`), and a frame that does not open
  ends the connection.
- Not covered: the handshake before login (the user name, both public keys),
  the sizes and timing of traffic, and a relay dropping or cutting the
  connection.

The host side is `sealSession: 'offer' | 'require'`
([Node server](server.md#sealed-sessions)).

## Pinning the host: expectHostKey and trust on first use

A host that advertises a key (every JS host does with its `hostKey` option,
and the Rust `wsh-server` with `[server] host_key`) fills in `ServerHello.host_fingerprint` and proves it holds the key
with a signature bound to a fresh nonce from your `Hello`, so the proof cannot
be replayed. The client can then pin it:

```js
import { WshClient, WshKnownHosts, HostKeyError } from '@johnhenry/wsh';

const client = new WshClient();

// Pin a fingerprint you got out of band; refuses on mismatch.
await client.connect(url, { username, keyPair, expectHostKey: fingerprint });

// Or trust on first use, remembered in a store (the ssh_known_hosts model).
await client.connect(url, {
  username, keyPair,
  knownHosts: new WshKnownHosts(),
  trustOnFirstUse: true,
});

client.hostKey;  // { fingerprint, publicKey, openssh, status: 'pinned' | 'known' | 'unknown' | 'unpinned' }
```

The same, end to end, against a host in this process:

```js
// runnable
import { WshKnownHosts, HostKeyError, generateKeyPair, exportPublicKeyRaw } from '@johnhenry/wsh';
import { createMemoryHost } from '@johnhenry/wsh/memory';

const keyPair = await generateKeyPair();
const host = createMemoryHost({
  auth: { authorizedKeys: [await exportPublicKeyRaw(keyPair.publicKey)] },
  hostKey: true,                                  // a fresh host key for this demo
  exec: async () => 0,
});
const fingerprint = await host.hostFingerprint;   // what you would get out of band

const pinned = await host.connect({ username: 'alice', keyPair, expectHostKey: fingerprint });
console.log(pinned.hostKey.status);               // 'pinned'
await pinned.disconnect();

const wrong = await host.connect({ username: 'alice', keyPair, expectHostKey: 'ab'.repeat(32) }).catch((e) => e);
console.log(wrong instanceof HostKeyError, wrong.code);   // true 'HOST_KEY_MISMATCH', thrown before anything was signed

const store = new Map();                          // a real client backs this with a file
const knownHosts = new WshKnownHosts({
  storage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) },
});
const first = await host.connect({ username: 'alice', keyPair, knownHosts, trustOnFirstUse: true });
console.log(first.hostKey.status);                // 'unknown': accepted, and now remembered
await first.disconnect();
const second = await host.connect({ username: 'alice', keyPair, knownHosts });
console.log(second.hostKey.status);               // 'known': no option needed any more
await second.disconnect();
await host.close();
```

`expectHostKey` takes a hex fingerprint (a `sha256:` prefix is fine), a raw
32-byte key, or an `ssh-ed25519 AAAA...` line. With `knownHosts`, a changed key
is always refused and never overwrites the stored pin; an unseen host is
refused unless `trustOnFirstUse` is set or an `onHostKey` callback (on the
client, or per `connect()` call) accepts it. Either option also refuses a host
that presents no key at all. Refusals are `HostKeyError`, with a `code` of
`HOST_KEY_MISSING`, `HOST_KEY_INVALID`, `HOST_KEY_MISMATCH`,
`HOST_KEY_UNKNOWN` or `HOST_KEY_REJECTED`, and they are thrown before any
signature or password is sent. `WshClient.exec()` and `connectReverse()` take
the same options.

`WshKnownHosts` defaults to `localStorage`, which in Node is not a persistent
file store; pass `new WshKnownHosts({ storage })` with a `getItem` / `setItem`
/ `removeItem` object you back with a file. Pinning keeps you from talking to
the wrong host but does not encrypt anything: over plain `ws://` an active
attacker can relay a genuine host proof and then read or alter the rest, so
confidentiality still needs `wss://`, a [sealed session](#sealing-a-whole-connection)
or a link you trust. A host with no key configured (the Rust `wsh-server`'s
default) proves nothing, so a pin against it is refused with
`HOST_KEY_MISSING`, never silently skipped.

## Files: list, write, rename

Alongside `upload()` / `download()`, the client does directory operations
against a host that serves files (the Node server's `fs` option):

```js
await client.fileWrite('todo.txt', 'ship it\n');          // create or replace
await client.fileWrite('todo.txt', 'X', 3);               // write in place at byte 3, no truncation
await client.fileRename('todo.txt', 'done.txt');    // refuses to overwrite
const listing = await client.fileList('/');                  // listing.entries: name, size, modified, type
await client.fileRemove('done.txt');
// also: fileStat(path), fileRead(path), fileMkdir(path), and fileOperation(op, path, { target })
```

Each resolves with a `FileResult`-shaped object; a failure is
`success: false` with an `error_message`, not a throw. `fileWrite` and
`fileRename` send spec-conformant frames (a `FileOp` followed by `FileChunk`
frames on the same channel; for a rename, one chunk holding the UTF-8
destination), and need the host to advertise `file-write` / `file-rename` in
its `ServerHello`. The client throws instead of sending to a host that does
not, as the Rust `wsh-server` does not support those two operations.

Against a host that advertises the `wsh-fs` RPC protocol, the same calls ride
an RPC channel instead (results keep the `FileResult` shape;
`client.preferRpcFiles = false` opts out).

`upload()`, `download()` and `callTool()` take `{ signal }`. An aborted upload
writes nothing (the host writes the file when the last chunk arrives), and an
aborted `callTool` also tells a host that advertises `mcp-cancel` to stop the
tool.

## RPC channels

An `rpc` channel is a stream whose payload is a sequence of objects, not
bytes: each message is one CBOR item shaped as JSON-RPC 2.0. It is wsh's
counterpart of an SSH subsystem, and what MCP, `wsh-fs` and
[remote objects](hosts.md#remote-objects) ride on.

```js
const rpc = await client.openRpc('mcp', { timeoutMs: 30_000 });
const { tools } = await rpc.request('tools/list', {});            // rejects with RpcError
rpc.notify('notifications/initialized');
rpc.onRequest('sampling/createMessage', async (params, ctx) => ({ /* host -> client request */ }));
const call = rpc.request('read', { path: 'big.bin' }, { onProgress: (chunk) => {} });
call.cancel();                                                    // $/cancel
await rpc.close();
```

The host advertises each protocol it serves. `openRpc()` refuses an
unadvertised one with an `RpcError` (`reason: 'UNSUPPORTED_PROTOCOL'`) before
sending any bytes. Built in on the Node server are `wsh-host` (`host.info`,
`host.ping`), `wsh-fs` and whatever you mount, such as an MCP server
([Node server](server.md#rpc-channels)). With the MCP SDK,
`mcpClientTransport(channel)` is a `Transport` for its `Client`.

On a connection with no client-opened data streams (a sealed session, a host
behind a relay, a page host) the same channel rides the control plane with its
own credit-based flow control. `openRpc()` picks the form from what the host
states; callers change nothing.

## Reaching the network through the host

`client.openTcp()`, `openUdp()`, `openUnix()`, `openEndpoint()`,
`listenTcp()`, `listenUnix()`, and in Node `forwardUnix()` /
`forwardEndpoint()`, use a host's gateway. They are covered in
[Gateway, forwarding and Wisp](gateway.md).

## Beyond the basics

The same client also exposes file transfer (`WshFileTransfer` and
`client.upload`/`download` — `FileChunk` control messages in 64KB chunks, so
transfers work identically on stream-backed and virtual channels) with
structured directory listing (`client.fileList(path)` resolves with a
`FileResult` whose `entries` is a typed `FileEntry[]`, and
`WshFileTransfer.list()` decodes it for you; both back the CLI's `sftp`/`ls`
commands on both clients), session recording and playback (`SessionRecorder`
/ `SessionPlayer`; the recording uses wsh's own JSON schema, not asciicast
v2), and a remote-MCP bridge (`WshMcpBridge`, to discover and invoke MCP
tools over the control channel — calls carry a `call_id` for correlating
concurrent in-flight calls, against hosts that advertise `mcp-call-id`). To
serve all of this yourself, see [Node server](server.md). See the
[API](../reference/api.md) for the full surface.

A `SessionRecorder` export borrows asciicast v2's vocabulary but is one JSON
document, not the newline-delimited file `asciinema play` reads. The few lines
that convert one are in the [API reference](../reference/api.md#features).
