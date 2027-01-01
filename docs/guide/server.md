# Node server

Exports: [`@johnhenry/wsh/server`](../api/server.md), [`/capabilities`](../api/capabilities.md), [`/identity`](../api/identity.md), [`/relay-policy`](../api/relay-policy.md).

The package root is a client and stays browser-safe. `@johnhenry/wsh/server` is
a separate subpath: a Node host for the same protocol, over WebSocket (QMux)
and, optionally, WebTransport. The root never imports it. It needs the
optional peer dependency `ws`:

```sh
npm install @johnhenry/wsh ws
```

Node.js 26 or newer is required, like the rest of the package. To run a host
and a client in one file first, see [Getting started](getting-started.md); the
options below are the full reference for `createWshServer`
([reference](../reference/server.md)).

## A minimal host

```js
import { createWshServer } from '@johnhenry/wsh/server';
import { readFileSync } from 'node:fs';

const server = createWshServer({
  host: '127.0.0.1',
  port: 4422,                                     // 0 = pick a free port
  auth: { authorizedKeys: readFileSync('authorized_keys', 'utf8') },  // ssh-ed25519 lines
  hostKey: { file: '/etc/wsh/host_key' },         // advertise a pinnable identity
  exec: true,                                     // opt in: run commands via /bin/sh
  fs: { root: '/srv/share', readOnly: false },    // opt in: file operations under one directory
});

const { port } = await server.listen();           // later: server.address(), await server.close()
```

The design rule is **everything that touches the machine is off unless you
pass it**, and with no `auth` every connection is refused. `exec`, `pty`,
`fs`, `mcp`, `rpc`, `gateway`, `targets`, `sessions`, `relay` and
`webTransport` are each opt-in options;
leaving one out means that capability does not exist on the host, not that it
is merely unconfigured.

`auth` is `{ authorizedKeys, authorize, password, rateLimit }`, or just an
`authorize` function. When both `authorizedKeys` and `authorize` are given, a
key has to be on the list and pass `authorize({ username, fingerprint,
publicKey })`. `parseAuthorizedKeys(text)` is exported if you want the raw
32-byte keys.

The stock client connects with no changes:

```js
import { WshClient, generateKeyPair } from '@johnhenry/wsh';

const keyPair = await generateKeyPair();
const { stdout, exitCode } = await WshClient.exec(
  'ws://127.0.0.1:4422',
  'uname -a',
  { username: 'alice', keyPair },
);
```

### Listening, TLS and sockets you already hold

`tls: { cert, key }` (PEM) serves the WebSocket listener over `wss://` on the
same port. If your application already owns the HTTP server and has upgraded
the connection itself, hand the socket over instead of calling `listen()`:

```js
const wsh = createWshServer({ auth: { authorizedKeys }, exec: true });   // no listen()
wss.on('connection', (ws, req) => wsh.accept(ws, { remote: { address: req.socket.remoteAddress } }));
```

`accept()` takes any WebSocket-like object and applies the same auth,
features, rate limit and session registry as `listen()`'s connections.
`extensions: { [type]: (msg, { username, fingerprint, send }) => void }`
handles application-defined control messages from authenticated connections.

### Defaults worth knowing

- **Login names.** A host admits only names of an OS account's shape,
  `^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`, because a name reaches `exec`
  environments, file paths and logs. A host that does not map names to
  accounts widens it with `usernamePattern`. No pattern admits a name with a
  control character, `/`, `\`, or `.` / `..`.
- **Client environment.** A client may ask for environment variables with
  `openSession({ env })`. The host accepts only `TERM`, `COLORTERM`, `LANG`,
  `LANGUAGE` and `LC_*` by default; `PATH`, `LD_PRELOAD` and the like are
  dropped. `exec: { clientEnv }` (and `pty: { clientEnv }`) takes `true`
  (everything), `false`, a list that replaces the default, or a predicate.
  This default changed in 0.36: before it, every variable was accepted.
- **Login deadline.** A connection that never completes its login is closed
  `loginTimeoutMs` after the host accepted it (default 60000, `0` = none).
- **Connection lifetime.** `connectionTtlMs: n` ends every authenticated
  connection `n` ms after login and advertises it (`client.authTtl`). Without
  it the host promises no limit.
- **Refusals.** `onRefused({ reason, who, detail })` is called once per
  connection the host turned away, with a stable `reason` code
  ([the list](hosts.md#your-own-transport)), so an embedder can tell a user
  why without parsing logs.

## Authorized-key options, capabilities and expiry

`auth.authorizedKeys` takes `authorized_keys` lines with options, and reads
them the way the Rust `wsh-server` does: the two parsers share one set of test
vectors, so the same key file gives the same answer on both hosts.

```
restrict,permit-exec,max-sessions=2  ssh-ed25519 AAAA... ci@build
command="/usr/bin/uptime"            ssh-ed25519 AAAA... monitor
no-pty                               ssh-ed25519 AAAA... alice
capabilities="exec,fs:read,gateway:tcp:db.internal:5432,mcp:search"  ssh-ed25519 AAAA... ci@build
expires="2030-01-01T00:00:00Z"       ssh-ed25519 AAAA... contractor
```

A line with no options gets everything the host is configured to offer. The
options are `restrict`, `no-pty`, `command="..."`, `max-sessions=N`, the
default-deny `capabilities="a,b,c"` list and `expires="<RFC 3339>"`. Two rules
to carry with you:

- **An option or capability the host does not understand refuses the key.** It
  is never skipped and then granted, and neither is a malformed value.
- **`restrict` and `no-port-forwarding` do not cover the
  [gateway](gateway.md) or targets.** Scope those with `capabilities`.

The [reference](../reference/server.md#authorized-key-options-122) has the
option table, the [capability list and expiry
rules](../reference/server.md#capabilities-and-expiry-122-step-two), and the
[notation for other
implementations](../reference/server.md#identity-and-capabilities-for-other-implementations-220):
[`spec/capabilities.md`](../../spec/capabilities.md) with its vectors.
`permits(capabilities, request)` from `@johnhenry/wsh/capabilities` and the key
conversions in `@johnhenry/wsh/identity` (`authorizedKeyLine(key, {
capabilities, expires, comment })` refuses to write a line with no
`capabilities` unless you pass `allowFullAccess: true`) are pure and
browser-safe.

## exec and pty

`exec: true` runs each command with `/bin/sh`, in a process group of its own, which gets the client's signals. Pass an options object for
`{ cwd, env, shell, timeoutMs, clientEnv }`, or a custom `run(command, io)`
function for a restricted host with no shell at all. A runner gets the user,
the requested environment, an abort signal, `write()`, `writeErr()` (stderr,
kept apart where the client asked for that and the connection can), and
`onInput` / `onInputEnd` / `onSignal` hooks, and resolves with the exit code:

```js
createWshServer({
  auth,
  exec: async (command, io) => {
    if (command !== 'date') {
      await io.write('only `date` is allowed\n');
      return 1;
    }
    await io.write(new Date().toISOString() + '\n');
    return 0;
  },
});
```

`pty` is bring-your-own: the package has no native dependency, so you hand it
`node-pty`'s `spawn` (or anything shaped like it):

```js
import * as nodePty from 'node-pty';

createWshServer({ auth, pty: { spawn: nodePty.spawn, shell: '/bin/bash' } });
```

A client that does not read holds the program up, as over `ssh`, and a program that does not read holds its client up. For `exec: true` and for
`node-pty` the host sees to that. A runner of your own takes part by waiting for each `io.write()` (output that it does not wait for collects
in memory) and, if it cannot take input at once, by returning a promise from its `onInput` callback. A pty of your own takes part with
`pause()` and `resume()`, and by returning a promise from `write()`. Without `pause()` the client is ended once 32 MiB of output wait for it.

## Files

`fs: { root, readOnly, maxFileBytes }` serves list, stat, read, write,
rename, mkdir and remove, plus upload and download, from one directory.
`root` confines every path: `..`, absolute paths and symlinks that point out
of it are refused, for `write` and `rename` (both paths) exactly as for
`read`. The host advertises `file-write` / `file-rename` in `ServerHello`; the
client calls (`fileWrite`, `fileRename`, `fileList`) are in [Files: list, write,
rename](sessions-and-keys.md#files-list-write-rename), and example 12 writes,
renames, lists and tries to escape the root.

## Host key and trust on first use

With `hostKey`, the server has an Ed25519 identity and signs a proof of
possession into its `ServerHello`, so clients can pin it. `hostKey` is `{ file
}` (a PKCS#8 PEM, created mode 0600 on first start; use this), a
`CryptoKeyPair`, or `true` (a fresh key every start, for tests and demos). Any
other algorithm is a `TypeError` when the server is created.

```js
await server.listen();
server.hostKey();   // { fingerprint, publicKey, openssh } -- publish this out of band
```

Clients pin it with `expectHostKey` or trust it on first use; that half, with
the `HostKeyError` codes, is in [Pinning the
host](sessions-and-keys.md#pinning-the-host-expecthostkey-and-trust-on-first-use).

`requireChannelBinding: true` (or a list of kinds: `'host'`, `'tls-exporter'`)
makes the host accept a key login only when its signature is bound to this
connection, which defeats an intermediary relaying a genuine challenge. `host`
needs `hostKey`; `tls-exporter` needs `wss://` served by this process and
fails behind a TLS-terminating proxy by design. See
[Channel binding](sessions-and-keys.md#channel-binding).

A proof authenticates the `ServerHello`, not the byte stream: over plain
`ws://` an active attacker can relay a genuine hello and then read or alter the
rest. Pinning keeps you from talking to the wrong host; confidentiality still
needs `wss://`, a sealed session or a link you trust.

## Sealed sessions

`sealSession: 'offer' | 'require'` seals a whole connection end to end: after
login the client sends a signed key exchange, the host answers with a
signature of its host key, and every later message but the keepalive is an
authenticated encrypted frame. It needs `hostKey` and a connection without
client-opened data streams (`accept(socket, { dataStreams: false })`, or a
[memory host](hosts.md#in-memory-host) created with `dataStreams: false`).

- `'require'` serves nothing on a session that is not sealed and refuses
  password logins. A client that logs in and does not seal within
  `sealTimeoutMs` (default 30000) is closed.
- **`auth` runs before a client says whether it seals**, because the key
  exchange is signed with the login key. Do not count or spend anything in
  `auth` on a host that requires sealing; `onSealed({ username, fingerprint })`
  is called once per connection when the session is sealed, so count there.
- A frame that does not open closes the connection. A relay can still drop or
  cut traffic, and sees the handshake before login, sizes and timing.

The client side is `connect(url, { sealSession: true })`
([Guide](sessions-and-keys.md#sealing-a-whole-connection)).

## Password auth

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

The password travels as plain text inside the connection, so serve password
logins over `wss://` (a TLS-terminating proxy) or a link you trust, and pin
the host key so the password is only ever sent to the right host.

`hashPassword()` stores a password as a PHC `$scrypt$...` string with a random
per-user salt, and `passwordVerifier()` compares in constant time and does the
same work for an unknown user as for a wrong password. An old unsalted
`sha256:<hex>` entry is refused unless `allowLegacySha256: true`. The Rust
`wsh-server` uses Argon2id (`wsh-server hash-password`); the two formats are
not interchangeable. If you write your own callback, compare against stored
hashes in constant time, never with `===` on plaintext.

Failures are throttled per peer address, or for IPv6 per `/64` network (override with `rateLimit.key`, for
example to read `x-forwarded-for` behind a proxy). After `maxFailures` inside
`windowMs` the caller is locked out for `lockoutMs`, and the callback is not
even consulted during lockout, so the right password does not get through
either. A successful login clears the failures of that user name only, so the
failures of several users behind one address add up. With one failure left,
logins are checked one at a time. In a key of your own, take from
`x-forwarded-for` only the part your own proxy added (a client can write the
rest), and bring a user name to the form your password check uses, for example
lower case. The counter lives in
process memory, per server. A host configured
with only `password` refuses key logins, and vice versa.

## Resumable sessions

By default a pty or exec session dies with the connection that opened it.
Pass `sessions` and it outlives it:

```js
createWshServer({
  auth, exec: true,
  sessions: {
    detachTtlMs: 300_000,   // how long a session nobody is attached to keeps running
    maxDetached: 16,        // unattended sessions kept at once
    ringBytes: 1 << 20,     // output history kept per session: what a resume can replay
    // sessionSecret: process.env.WSH_SESSION_SECRET,  // fix the token key across restarts
  },
});
```

`sessions: true` takes the defaults. The client side (`detach`,
`resumeSession`, `attachSession`, `lastSeq`) is in [Detach, resume,
attach](sessions-and-keys.md#detach-resume-attach), and example 12 runs it.
What the host decides:

- The host keeps the newest `ringBytes` of output. A `lastSeq` older than the
  ring still holds is refused with an `output gap` error naming where the
  history starts; one newer than the session has produced is refused too.
  While nobody is attached the process keeps running and keeps filling the
  ring, so a chatty process loses its oldest output rather than blocking.
- Up to 16 connections can attach to one session. Output fans out to all of
  them, and `attachSession(id, { readOnly: true })` attaches a viewer whose
  input is dropped.
- Sessions are in memory: a server restart ends them all. ACL grants
  (`SessionGrant` / `SessionRevoke`) and `ControlChanged` are not built on
  this host.

## MCP tools

`mcp` makes the host answer `McpDiscover` and `McpCall`, so `client.discoverTools()`,
`client.callTool()` and `WshMcpBridge` work against it:

```js
createWshServer({
  auth,
  mcp: {
    tools: [{
      name: 'read_note',
      description: 'Read a note by id',
      inputSchema: {
        type: 'object',
        properties: { id: { type: 'string' } },
        required: ['id'],
        additionalProperties: false,
      },
      call: async ({ id }, { user, signal }) => ({ success: true, output: await readNote(id, { signal }) }),
    }],
    authorize: (user, tool) => tool.name !== 'admin_only' || user === 'root',
    // client: mcpSdkClient,   // proxy an @modelcontextprotocol/sdk Client's tools too
    // maxConcurrent: 8, timeoutMs: 30_000,
  },
});

const result = await client.callTool('read_note', { id: '7' });
```

Arguments are untrusted. They are validated against `inputSchema` before
`call()` runs, and invalid arguments never reach the tool. The package has no
runtime dependencies, so the validator covers the keywords tool schemas
actually use (`type`, `enum`, `const`, `properties`, `required`,
`additionalProperties`, `items`, length and range bounds, `pattern`,
`multipleOf`, `allOf` / `anyOf` / `oneOf` / `not`, local `$ref`). A schema
using any other keyword is refused when the server is created rather than
silently enforced less strictly. Only tools you list are reachable.

A tool that throws, an unknown tool, invalid arguments, a timeout, or the
concurrency cap all answer `{ success: false, error }`, so throw messages you
are happy for the caller to read. `authorize(user, tool, who)` filters
discovery and calls alike, and a hidden tool looks the same as one that does
not exist. `client` takes anything with `listTools()` / `callTool()`; this
package does not import the MCP SDK itself. Without `mcp`, discovery answers
an empty list. A client that aborts `callTool()` sends `McpCancel`, and the
tool's `signal` fires.

## RPC channels

`rpc` mounts typed, id-correlated protocols (JSON-RPC 2.0 over a CBOR
sequence) that a client opens with
[`client.openRpc(name)`](sessions-and-keys.md#rpc-channels):

```js
import { createWshServer, mcpServerAdapter } from '@johnhenry/wsh/server';

createWshServer({
  auth, fs: { root: '/srv/files' },
  rpc: {
    'wsh-host': true,                       // host.info, host.ping
    'wsh-fs': true,                         // the server's `fs`; or { root, readOnly, maxFileBytes }
    mcp: mcpServerAdapter(mcpServer),       // any @modelcontextprotocol/sdk Server, or a factory for one per channel
    custom: (channel, ctx) => {             // anything else: a function run per opened channel
      channel.onRequest('echo', (params, { signal, progress }) => params);
    },
  },
});
```

The `mcp` channel carries the MCP JSON-RPC surface verbatim, which is what
the [`wsh-mcp` stdio bridge](hosts.md#wsh-mcp-a-stdio-bridge) connects an
MCP client to. Pass `mcpServerAdapter` a factory so each channel, including a
reconnect, gets its own server. Limits are `rpcMaxMessageBytes` (default
1 MiB) and `rpcMaxInflight` (default 64). `wsh-fs` puts read and write methods
on one channel, so a key needs both `fs:read` and `fs:write` to open it.

## Execution targets

A host that fronts several places to run things (containers, VMs, workers)
names them, instead of overloading `username` or prefixing the command:

```js
createWshServer({
  auth: { authorizedKeys },
  targets: {
    web: { description: 'the web container', exec: true },
    db:  { description: 'the database VM', exec: (command, io) => runInVm(io.target, command, io), fs: dbFiles,
           authorize: (who, { target, kind }) => who.fingerprint === DBA_KEY },
  },
  // requireTarget: true,  // a request that names no target is refused: nothing runs on the host itself
});

const targets = await client.listTargets();   // only what this key may use
await client.openSession({ type: 'exec', command: 'psql -c ...', target: 'db' });
```

Each target has its own `exec`, `pty`, `fs` and `endpoints`. A target without
a backend for the request refuses it; a request is never run somewhere else.
A refused target and one that does not exist get the same answer, so the
reply does not say which targets exist. A target without `authorize` is open
to every key the host authenticated, unless the key's `target:<name>`
capabilities say otherwise.

## WebTransport listener

The client prefers WebTransport (`https://`) and falls back to `wss://`.
`webTransport` gives the Node host the first rung, with independent QUIC
streams and no head-of-line blocking across channels:

```js
const server = createWshServer({
  auth, exec: true, fs: { root: '/srv/share' },
  webTransport: { port: 4433, selfSigned: true },   // or { cert, privKey } as PEM
});
await server.listen();                               // the WebSocket listener still runs
const { url, certificateHash } = server.webTransport();   // https://127.0.0.1:4433/wsh, sha-256 of the cert

// a browser, or Node with a WebTransport implementation
await client.connect(url, {
  username, keyPair, transport: 'wt',
  webTransport: { serverCertificateHashes: [{ algorithm: 'sha-256', value: certificateHash }] },
});
```

- The listener needs two optional peers, imported only when `webTransport` is
  set: `npm install @fails-components/webtransport
  @fails-components/webtransport-transport-http3-quiche` (a native HTTP/3
  build). Without them `listen()` rejects with that instruction, and a server
  with no `webTransport` never loads them.
- Auth, `exec`, `pty`, `fs`, `mcp`, `sessions` and `relay` behave identically
  on both wires; only the transport differs.
- `selfSigned: true` generates an ECDSA P-256 certificate valid for 13 days,
  because browsers refuse a pinned certificate valid for more than 14, and
  exposes its SHA-256 for `serverCertificateHashes`. Pass `{ selfSigned: {
  hosts, validityDays } }` to change the names or the lifetime. A certificate
  you pass as `cert` / `privKey` is used as is, and `certificateHash` is then
  `null`.
- A pinned certificate cannot be renewed in place, because clients hold its
  hash, so a `selfSigned` certificate is rotated automatically ahead of its
  expiry with an overlap in which both hashes are published
  (`server.certificateHashes()` becomes `[current, next]`). The switch restarts
  the HTTP/3 listener and live WebTransport sessions reconnect; publish
  `certificateHashes()` somewhere the client already trusts. The schedule and
  `rotate: false` are under [Certificate
  rotation](../reference/server.md#certificate-rotation).
- `generateSelfSignedCertificate()` is exported for the same certificate
  without a server. It returns `{ cert, privKey, hash, hashHex, notBefore,
  notAfter }`.
- Node has no `WebTransport` global, so a Node client needs
  `globalThis.WebTransport = (await import('@fails-components/webtransport')).WebTransport`
  first. The transport is UDP, so a firewall must allow the port, and there is
  no TLS terminator in front: the certificate is the one this process serves.
- The platform's pinning rules apply: an `https:` URL and HTTP/3 only. If the
  WebTransport attempt fails and the client falls back to WebSocket, that
  connection is subject to the ordinary certificate check again; pass
  `transport: 'wt'` to fail instead.

## Relay and reverse mode

A host that cannot accept connections (behind NAT, or a browser tab) dials out
and registers; an operator reaches it through a relay. The server subpath
provides both ends:

```js
import { createWshServer, createReverseHost } from '@johnhenry/wsh/server';

// The relay: nothing is permitted by default.
createWshServer({
  auth: { authorizedKeys },
  relay: {
    canRegister: (who, record) => who.username === 'build-box',   // who may be a peer
    canConnect: (from, to) => from.username === 'alice',          // who may list and reach which peer
  },
});

// The peer, on the machine behind the NAT: same backends as createWshServer.
const host = createReverseHost({
  url: 'wss://relay.example/', username: 'build-box', keyPair,
  exec: true, fs: { root: '/srv/share' },
  accept: ({ fingerprint, username }) => fingerprint === aliceFingerprint,   // default: nobody
});
await host.start();     // host.fingerprint is what operators connect to

// The operator: the stock client.
const peers = await client.listPeers();        // each entry's signed record is verified client-side
await client.reverseConnect(peers[0].fingerprint);   // resolves with ReverseAccept or ReverseReject
const s = await client.openSession({ type: 'exec', command: 'echo hello' });
```

- **Default deny, three times.** The relay admits no peer (`canRegister`) and
  lets no one connect (`canConnect`) unless you say so; the peer refuses every
  operator unless `accept` says otherwise; and the client's `trustRelayPeer()`
  is the third gate. A peer an operator may not connect to is not listed and
  looks the same as an absent one. Relay roles need a key login; password
  logins can still use the relay server as an ordinary host.
- **Signed records.** A registration is checked against the connection's own
  authenticated key and its self-signed record is verified at the relay, then
  verified again by each operator. The record's `seq` must increase per
  fingerprint, so an old record cannot regress a peer.
- **One operator per peer at a time, unless you raise it.** A second
  `reverseConnect` is rejected as `busy`. A bridge lasts as long as both
  connections; when either ends the relay closes the other, so nothing an
  operator started outlives it. `createReverseHost` redials with backoff
  unless you pass `reconnect: false`. For several operators set
  `relay: { maxOperatorsPerPeer: n }` on the relay and
  `createReverseHost({ maxOperators: n })` on the peer; each operator is
  accepted on its own identity and gets its own connection state.
- **Across the relay,** exec sessions are `data_mode: 'virtual'`: stdin and
  output ride `SessionData`, and there is no stdin EOF.
- **By default the relay is trusted.** It tells the host who the operator is
  and can read the traffic. Two opt-ins remove that trust:

  ```js
  // host: do not take the operator's identity from the relay
  createReverseHost({ url, username, keyPair, exec: true,
    requireOperatorProof: true,
    accept: ({ fingerprint, username, proven, publicKey }) => fingerprint === aliceFingerprint });
  // operator: prove yourself, and seal the bridge
  await client.reverseConnect(hostFingerprint, 10_000, { sealed: true, requirePeerProof: true });
  ```

  With proof, the host verifies the operator's own signature before `accept`
  runs. A proof is a point in time, so a host with `requireOperatorProof` also
  requires the bridge to be sealed: everything that would cross the relay
  travels as encrypted frames, and a plain message is dropped. The relay can
  still see who connects to whom, sizes and timing, and can drop or end the
  bridge. Without these options, serve the relay over `wss://` and treat its
  operator as trusted.
- **The gateway through a relay** is off unless the host's owner gives the
  reverse host a `gateway`; see
  [Gateway: through a relay](gateway.md#through-a-relay).
- `relay: { onUnreachable(from, targetFingerprint, request) }` is told when an
  operator asked for a peer that is not registered, so the host can reach that
  peer another way.
- If you do not want the relay to be a party at all, use a
  [pipe relay](hosts.md#pipe-relay), which only copies bytes.

## Compatibility with other hosts

An exec session's output flows on a second, client-opened stream, and a QMux
stream is invisible on the wire until its first byte. This host advertises
`stream-announce`, so the stock client announces the stream itself and writes
no primer byte. Against a host that does not advertise it (for example the
Rust `wsh-server`), the client writes a one-byte primer for you, and that
host strips it. Pass `primer: false` to `WshClient.exec()` or `openSession()` to never send it.
If a client primes anyway, this server drops a leading lone `0x00` from the
first chunk of an exec stream rather than forwarding it to the process's
stdin.

The Rust `wsh-server` is a second host for the same protocol, with a
different feature set; see [Rust CLI and server](rust.md).

See the [Guide](sessions-and-keys.md) for the client side and the [API](../reference/api.md) for
the exports.
