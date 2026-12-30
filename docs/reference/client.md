# Client guide

Using `WshClient`: one-shot commands, stdin, why a connection closed, attach and resume, certificate pinning, a page-held signer, and cancelling transfers and tool calls.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh`](../api/index.md).

## Why a connection closed (`onClose(info)`, `client.closeInfo`)

When the host, a relay or the network ends the connection, `client.onClose` is called with
`{ source, code, reason, wasClean }` (the same object stays in `client.closeInfo` until the next `connect()`):

```js
client.onClose = ({ source, code, reason, wasClean }) => console.log(source, code, reason, wasClean);
// websocket 1000 'maximum lifetime reached' true     -- a pipe relay's limit (see "A pipe relay"): not the other person leaving
// websocket 1006 '' false                            -- the socket was cut (the browser reports 1006 and no reason)
```

| `source` | When | `code` | `reason` | `wasClean` |
| --- | --- | --- | --- | --- |
| `websocket` | the WebSocket transport's socket closed | the socket's close code | the socket's close reason | the platform's `wasClean` (1000 where the socket says none) |
| `qmux` | the peer sent a CONNECTION_CLOSE frame first (WebSocket transport) | the QMux error code | its text | true |
| `webtransport` | the WebTransport session ended | its close code (null when it failed) | its close reason, or the error text | true when it closed, false when it failed |
| `transport` | a custom transport did not say | null | `''` | false |

`reason` is cut at 256 characters. It is **not called, and `closeInfo` stays `null`, for a `disconnect()` / `close()` this side made**, and a handler that takes no
argument works exactly as before. The reason text is whatever the far end or a relay in between chose to send: use it to tell a limit from the other person leaving, not as proof of
who closed. A custom transport reports it by calling `_emitClose({ source, code, reason, wasClean })` (a `WshTransport` subclass) or `onClose(info)`; one that says nothing gets the `transport` row.
`new WshClient({ transportFactories: { ws: () => new WebSocketTransport({ WebSocket }) } })` is typed (it replaces the defaults, so list every kind you use).

## Keepalive

The client pings the host every `pingIntervalMs` (default 30000). If no pong has arrived for more than `pongTimeoutMs` (default
90000), checked at each ping, it stops pinging and calls `client.onError` with an `Error` (`peer stopped answering keepalive pings`).
It does not close the connection itself; call `disconnect()` if you want it gone.

A ping that cannot be sent, because the host has no room for more input (a command does not read it) or is gone, is not an unanswered one.
After `pongTimeoutMs` of that `onError` is called once with `nothing could be sent`, and pings go on when there is room again.

```js
const client = new WshClient({ pingIntervalMs: 10_000, pongTimeoutMs: 30_000 });
```

## One-Shot Command Execution

```js
import { WshClient, generateKeyPair } from '@johnhenry/wsh';

const keyPair = await generateKeyPair(); // non-extractable; see Quick Start
const { stdout, exitCode } = await WshClient.exec(
  'wss://shell.example.com',
  'ls -la /tmp',
  { username: 'alice', keyPair }
);

console.log(new TextDecoder().decode(stdout));
console.log('Exit code:', exitCode);
```

`exec` and `openSession({ type: 'exec' })` need no extra step to receive
output. Older hosts only discover the client-opened data stream once a byte
arrives on it, so against a host that does not advertise `stream-announce`
the client writes a one-byte primer for you (a host that strips it, as those
hosts do). Pass `primer: false` to never send it.

### Stdin and EOF

`stdin` feeds the command and then closes its write side, so `cat`, `wc -c` and `sh -s` finish:

```js
const { stdout } = await WshClient.exec(url, 'wc -c', { username, keyPair, stdin: new Uint8Array(1000) });
// stdin: a string, a Uint8Array, a ReadableStream, or an (async) iterable of strings / bytes
```

On an open exec session, `await session.write(data); await session.closeStdin()` sends EOF without closing the
session: output keeps arriving and `onExit` / `onClose` fire as usual. Without `stdin`, `exec` never touches stdin.

EOF is either the end of the session's stdin data stream (a **stream-mode** host: `@johnhenry/wsh/server`, any
version) or, on a virtual-mode host, a zero-length `SessionData`. The Rust `wsh-server` from `rust-v0.5.0` supports the
second form, and so do the hosts of this package on a connection without data streams (a relay bridge, a page host,
`accept(socket, { dataStreams: false })`) from the version after 0.73.1: such a host advertises the `exec-pipes` feature, and a client that sees it opens the exec channel with
`stdio: 'pipes'` (`exec({ stdin })` does this by itself), so the command runs on plain pipes -- byte-exact input, no
echo, stderr kept apart (`session.onStderr`, and `stderr` in the `exec()` result) -- and `closeStdin()` works. Against
an older host (no `exec-pipes`; the exec of a Rust one is a PTY) nothing is sent that it would reject, and `closeStdin()` /
`exec({ stdin })` fail with a clear error instead of hanging. `exec` without `stdin`, `pty` sessions and shells are as
before. `closeStdin()` does not work on a virtual-mode session that is end-to-end encrypted (`enableE2E`).

## Signing with a page-held signer

`connect()`, `WshClient.exec()` and `connectReverse()` take `signer: { publicKey, sign(data) }` instead of `keyPair`
(not both): `publicKey` is the raw 32-byte Ed25519 key or a public `CryptoKey`, `sign` returns the 64-byte signature
(sync or async). For keys that live in a wallet, a hardware token or another realm and are not a `CryptoKeyPair`.

## Cancelling transfers and tool calls

```js
const ac = new AbortController();
const p = client.upload(bytes, 'big.bin', { signal: ac.signal });
ac.abort();                       // p rejects with an AbortError and the file channel is closed
await client.download('big.bin', { signal });
await client.callTool('search', { q: 'x' }, { timeout: 30_000, signal });
const pty = client.getSession(client.listSessions()[0].channelId); // live session: write() / close()
```

An aborted upload writes nothing (the server writes the file only when the last chunk arrives). An aborted `callTool`
also sends `McpCancel` to a host advertising `mcp-cancel`, so the tool handler's `ctx.signal` fires. The Rust `wsh-server`
advertises it from `rust-v0.6.0`: it drops the call's task and kills the tool's process group, and offers CLI tools
from `[[mcp.tools]]` entries in its `config.toml`.

## Attach and Resume

Opening a PTY/exec session returns a session-scoped credential alongside the channel:

```js
session.sessionId;   // server-assigned session id (undefined for e.g. file channels)
session.resumeToken; // token minted at open time; only the opener receives it

// The original opener, reclaiming its session from a fresh connection,
// replaying only the output it has not yet seen (`session.seq` counts it):
await client.resumeSession(session.sessionId, session.resumeToken, { lastSeq });

// Any other authorized principal attaches without a token -- ownership
// or an ACL grant is enough:
await client.grantSessionAccess(session.sessionId, 'bob');  // by the owner; 'bob' may watch (['control']: type too)
await otherClient.attachSession(session.sessionId);         // by 'bob' (a key with options: grant to its fingerprint)

// Other session-management round trips:
await client.detach(session.sessionId);   // leave it running server-side
await client.listRemoteSessions();        // sessions this key may attach to
```

`@johnhenry/wsh/server` implements all of it with its [`sessions`
option](server.md#sessions-attach--resume--detach), and so does the Rust `wsh-server`
(since `rust-v0.2.0`): `Resume` replays only the output after `last_seq`
(the position is defined in [spec/wsh-v1.md](../../spec/wsh-v1.md)), and Attach/Resume
answer with a Presence carrying the new `channel_id` and `seq`, replay and live
output arriving as `SessionData` on it. The Rust host's ring is a fixed 256 KiB
per session and its sessions end with the server process; a session that exits
while no one is attached is kept (for the replay and the exit) until it is
resumed or expires.

### Input in flight when the connection drops

`write()` resolving means the data was handed to the transport, not that the host has it. Against a host that advertises
`input-resume` (`@johnhenry/wsh/server` and `createMemoryHost` with `sessions`, and `wsh-server`), a resume makes up for it (#384):

```js
const { session: resumed } = await client2.resumeSession(session.sessionId, session.resumeToken, { lastSeq: session.seq });
resumed.inputRecovery; // { status: 'ok' | 'lost' | 'unknown', resent, lost, rejectedButReceived }, in bytes
```

- The client keeps the newest `inputLogBytes` (`new WshClient({ inputLogBytes })`, default 256 KiB) of what it wrote to each session,
  in memory. That includes anything secret that was typed; `0` keeps nothing, and a loss is then only reported.
- The host counts the input bytes it passed to the process, per writer, and answers a resume with the count. The client sends the
  bytes past it, before any new input. Nothing runs twice: from the moment it reads the count, the host drops whatever still
  arrives from that writer's earlier connection, and closes its channel. `write()` on the replaced session rejects.
- If more was missing than was kept, **none** of it is sent (the tail of a command could be a different command), `status` is `'lost'`
  with the number of bytes, and a warning goes to the console. The resume itself succeeds.
- `status: 'unknown'` means the two sides could not be compared: a host without the feature (everything then behaves as before), a host
  that forgot the writer (it remembers 64 per session), or kept input that was not found. It is found by the `resumeToken` object
  itself, on any client in the same page or process; with a copy of the token pass `{ from: session }`.
- When the resume is refused for an output gap, `attachSession(sessionId, { from: session })` recovers the input the same way. Without
  `from`, an attachment is a new writer beside the others.
- A `write()` that rejected is never sent again: retry it if you want it. In the rare case that the host had received some of it,
  `rejectedButReceived` says how many bytes.
- Not covered: end-to-end encrypted input (`enableE2E()`) is counted but never kept, so a loss is reported and not repaired; the
  end-of-input of `closeStdin()`, resizes and signals are not repeated; kept input does not survive a page reload; and a write the
  process itself did not read before it ended is gone, as ever.

## Pinning a Self-Signed Certificate

Both transports normally need a certificate a public certificate authority
signed. On a LAN -- a phone talking to a desktop on `192.168.x.x`, a
browser talking to a device on the same Wi-Fi -- there is no such
certificate to be had, and a plaintext `ws://` from an `https://` page is
blocked as mixed content.

WebTransport is the one place in the web platform with an answer:
`serverCertificateHashes` lets the page pin a specific certificate by
SHA-256 digest, no certificate authority involved.

```js
// The digest can be raw bytes, base64, plain hex, or the colon-separated
// hex `openssl x509 -fingerprint -sha256 -noout -in cert.pem` prints --
// the whole `SHA256 Fingerprint=AB:CD:...` line is accepted as-is.
await client.connect('https://192.168.1.20:4433/wsh', {
  username: 'alice',
  keyPair,
  transport: 'wt',
  webTransport: {
    serverCertificateHashes: [
      'SHA256 Fingerprint=A1:B2:C3:...',
    ],
  },
});
```

`WebTransportTransport` also takes the same options directly, for use with
`connectWithTransport()`:

```js
const transport = new WebTransportTransport({
  serverCertificateHashes: [certDigestBytes],
});
```

A malformed digest throws locally (`RangeError` for the wrong length,
`TypeError` for an unrecognised shape) before any connection is
attempted -- a wrong hash otherwise surfaces only as an opaque
`WebTransportError` from `wt.ready`.

The constraints are the platform's, not wsh's:

- The URL must be `https:`; pinning is HTTP/3 only, with no HTTP/2 fallback.
- The certificate must use an **ECDSA P-256** key and be valid for **at most
  14 days**, so it has to be reissued on a schedule. `serverCertificateHashes`
  takes several digests: pin the current and the next one across a rotation
  (the Node host's `certificateHashes()` publishes both; see
  [Certificate rotation](server.md#certificate-rotation)).
- Connection pooling is disabled for a pinned connection.
- Only `sha-256` is accepted as the algorithm.

The option applies to the WebTransport rung of the transport ladder only.
If the WebTransport attempt fails and the client falls back to WebSocket,
that `wss:` connection is subject to the ordinary certificate-authority
check again -- there is no WebSocket equivalent of certificate pinning.
Pass `transport: 'wt'` if you would rather fail than fall back.

Any other key in `webTransport` is forwarded to the `WebTransport`
constructor verbatim (`congestionControl`, `allowPooling`,
`requireUnreliable`, the `anticipatedConcurrentIncoming*Streams` hints),
so options the platform gains later need no change here.
