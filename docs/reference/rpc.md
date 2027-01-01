# RPC channels

Typed JSON-RPC 2.0 channels over a CBOR sequence (`client.openRpc`).

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh`](../api/index.md) (`RpcChannel`, `RpcError`, `RPC_*`), [`@johnhenry/wsh/server`](../api/server.md), [`@johnhenry/wsh/http-fetch`](../api/http-fetch.md) and
[`@johnhenry/wsh/http-fetch-operator`](../api/http-fetch-operator.md).

## RPC channels (object mode)

An `rpc` channel is an ordinary QMux stream whose payload is a sequence of
**objects**, not bytes -- wsh's counterpart of an SSH *subsystem*: SSH channels
are byte streams, SFTP is a typed, id-correlated protocol layered inside one.
Each message is one CBOR data item (a [CBOR sequence](https://www.rfc-editor.org/rfc/rfc8742),
self-delimiting, no length prefix) shaped as JSON-RPC 2.0, so MCP maps 1:1 and
binary values are native byte strings (`Uint8Array`). Stream-announce,
backpressure and close/reset apply unchanged; the control plane, the Rust
codegen and exec/pty byte streams do not change.

```js
// client
const rpc = await client.openRpc('mcp', { timeoutMs: 30_000 });   // sugar over openSession({ type: 'rpc', protocol })
const { tools } = await rpc.request('tools/list', {});            // rejects with RpcError
rpc.notify('notifications/initialized');
rpc.onRequest('sampling/createMessage', async (params, ctx) => ({ /* server -> client request */ }));
const call = rpc.request('read', { path: 'big.bin' }, { onProgress: (chunk) => {} });   // $/progress chunks
call.cancel();                                                    // $/cancel; rejects -32001 now, late answer dropped
rpc.onProgress(call.id, (chunk) => {});                           // or attach to a request already in flight
await rpc.close();

// server
import { createWshServer, mcpServerAdapter } from '@johnhenry/wsh/server';
createWshServer({
  auth, fs: { root: '/srv/files' },
  rpc: {
    'wsh-host': true,                       // host.info, host.ping
    'wsh-fs': true,                         // the server's `fs`; or { root, readOnly, maxFileBytes }
    mcp: mcpServerAdapter(mcpServer),       // any @modelcontextprotocol/sdk Server (or a factory for one per channel)
    custom: (channel, ctx) => {             // anything else: a function run per opened channel
      channel.onRequest('echo', (params, { signal, progress }) => params);
    },
  },
});
```

**Over your own byte stream.** `new RpcChannel({ write, close, onConsumed })` runs the same protocol over any pipe you feed it. For
a transport that meters its sender, pass `onConsumed(bytes)`: the channel calls it with the number of received bytes it has taken in and
dispatched, so you can return that much credit.

**Virtual data mode (#191).** On a connection with no client-opened data streams -- a host behind a relay (`createReverseHost`,
`ReverseAccept.features`), a page host served with `dataStreams: false`, and every **sealed session** -- the same channel rides the control
plane: the same `Open { kind: 'rpc', command: <protocol> }`, the same CBOR sequence, in `SessionData` (inside `EncryptedFrame` when the
session is sealed, so a relay sees neither method names nor payloads). The host states `rpc-virtual` **instead of** `rpc`, with the same
`rpc-protocol:<name>` and `rpc-max-message:<bytes>`; `openRpc()` picks the form from what the host states and callers change nothing. Because
the control plane has no flow control, the channel carries its own: each direction starts with `RPC_CREDIT_WINDOW` (256 KiB) of credit,
returned in bytes as the receiver takes data in (`GatewayCredit` with `gateway_id` = `0x80000000 | channel_id`), so a reader that does not
read bounds the sender, a message larger than the window still arrives, and a peer that overruns its credit has the channel closed. The size
cap is enforced from the CBOR header, before a message is assembled. `wsh-mcp --sealed` (and `runMcpStdioBridge({ sealSession: true })`)
reach an `mcp` channel on a sealed host or a host behind a pipe relay. A released client looks for `rpc`, which a virtual-mode host does not
state, so it refuses with `UNSUPPORTED_PROTOCOL` before sending anything; a released host never states `rpc-virtual`, so this client uses
streams there. What it does **not** change: nothing about who may open a channel (`rpc:<protocol>` capabilities, `authorize`), and over an
unsealed relayed session the relay still sees the traffic (seal it).

**Negotiation.** The host advertises `rpc` (or `rpc-virtual`, above), one `rpc-protocol:<name>` per
protocol and `rpc-max-message:<bytes>` (default 1 MiB) in `ServerHello.features`.
`openRpc()` / `openSession({ type: 'rpc', protocol })` refuse an unadvertised
`rpc` or protocol with an `RpcError` (`code` -32000, `reason: 'UNSUPPORTED_PROTOCOL'`)
**before sending any bytes**. `Open.command` carries the protocol name (the
`Open` message has no other free field; `kind` is `'rpc'`).

**Semantics.** `id` is unique per direction per channel and both sides may
request. Responses are matched by `id` only (the class of bug behind #72).
`$/cancel { id }` asks the callee to stop: it answers `-32001` at once, its
`ctx.signal` aborts, and the caller drops any late result. `$/progress
{ id, chunk }` notifications may precede the final response (file reads, logs).
Closing the stream rejects every pending request with `-32001` / `reason:
'channel-closed'`. Error codes: JSON-RPC's `-32700..-32603`, plus `-32000`
unsupported protocol, `-32001` cancelled / timed out / closed, `-32002` too many
requests in flight (`rpcMaxInflight`, default 64), `-32003` unauthorized.
A message over the negotiated maximum is refused locally when sending and
closes the channel when received. A peer that sends requests and does not read
the answers has its channel closed (`replies-not-read`) once 16384 of them wait;
while more than `maxInflight` times the maximum message of answers wait, a further
request is refused with `-32002`.

**Built-in protocols**

| Protocol | Methods |
|---|---|
| `wsh-host` | `host.info` -> `{ version, protocol, features (this connection's ServerHello), hostFingerprint, user, rpc }`; `host.ping` -> `{ time }` |
| `wsh-fs` | `stat`, `list` (entries sorted by name in UTF-16 code-unit order on every platform and on both hosts: upper case before lower case, whatever the filesystem's case rules), `mkdir`, `remove`, `rename { path, newPath }`, `write { path, data, offset? }`, `upload { path, data, offset? }` (offset omitted/0 creates or truncates, later offsets continue in place: chunk big files), `read { path, offset?, length? }` and `download { path }` (the bytes arrive as `$/progress` chunks of at most 64 KiB; the result is `{ size, offset, length, eof }`). Same confinement as `fs`: no traversal or symlink escapes, `readOnly`, `maxFileBytes`; policy refusals are `-32003`. |
| `mcp` | The MCP JSON-RPC surface verbatim; see below |

When a host advertises `rpc-protocol:wsh-fs`, `fileStat` / `fileList` / `fileRead` /
`fileWrite` / `fileRename` / `fileMkdir` / `fileRemove` use it (results keep the
`FileResult` shape; `client.preferRpcFiles = false` opts out). The control-plane
`FileOp`/`FileResult` path stays for hosts that do not advertise it.

**MCP.** `mcpServerAdapter(server)` implements the official SDK's `Transport`
interface over the channel, so any `Server` can be exposed (pass a factory
`(ctx) => new Server(...)` for one per channel; an instance serves one channel
at a time). On the other end, `mcpClientTransport(channel)` is a `Transport` for
the SDK's `Client`:

```js
const channel = await client.openRpc('mcp');
const mcp = new Client({ name: 'me', version: '1' }, { capabilities: {} });
await mcp.connect(mcpClientTransport(channel));
await mcp.callTool({ name: 'echo', arguments: { text: 'hi' } });
```

MCP is already JSON-RPC, so the adapter is a pass-through: request ids,
results, errors and notifications (including `notifications/progress`) are
forwarded verbatim. The one translation is cancellation: an MCP client abort
(`notifications/cancelled`) becomes `$/cancel` on the wire, and an incoming
`$/cancel` is delivered to the SDK as `notifications/cancelled`, so the tool
handler's `signal` fires. The SDK is **not** imported by this package (the
transport is structural); `@modelcontextprotocol/sdk` is an optional peer for
whoever supplies the `Server`/`Client`, and the package root stays
dependency-free and browser-safe.

**Compatibility.** Purely additive. Old clients never open `rpc` sessions; an old
host does not advertise `rpc`, so a new client fails fast with
`UNSUPPORTED_PROTOCOL` instead of waiting on an `OpenFail`. `@johnhenry/wsh/server`
and the Rust `wsh-server` (see below) serve `rpc` today. Not goals: a
replacement for byte streams (exec/pty are unchanged), a new transport (`rpc`
rides WebSocket/QMux and WebTransport streams), or an auth change -- an `rpc`
session is opened on an authenticated connection and per-method authorization is
the handler's job (`-32003`; `ctx.user` / `ctx.fingerprint` identify the caller; `ctx.capabilities` is the caller's key's capability
list, or `null`, and `ctx.permits({ kind: 'mcp-tool', tool })` asks afresh whether the key's options and capabilities allow a request,
on the JS hosts; a handler that narrows by `permits` declares `handler.capabilityScoped = true`, see
[A page as a host](hosts.md#a-page-as-a-host-johnhenrywshpage-190)).
Handlers run per channel, so register methods synchronously (or before the
returned promise settles: inbound messages are held until it does).

**The Rust `wsh-server`** (since `rust-v0.4.0`) serves `wsh-host` and `wsh-fs`
exactly as the JS server does -- same features, methods, parameters, results,
error codes and messages, same CBOR-sequence decoder and size bound, same
`$/cancel` / `$/progress` -- over a WebSocket (QMux) connection. It does not
serve `mcp` (hosting an MCP server is an embedding concern) and does not offer
`rpc` on the native WebTransport listener, whose single control stream has no
client-opened data streams to carry a channel. `wsh-host` is on by default;
`wsh-fs` is **off until you give it a root** (file access is opt-in), and is
confined to it the way the JS `fs` option is. In `~/.wsh/config.toml`:

```toml
[rpc]
enabled = true            # default; false turns rpc off entirely
max_message_bytes = 1048576   # advertised as rpc-max-message:<n>; at least 256
max_inflight = 64         # concurrent requests per channel before -32002
fs_root = "/srv/files"    # unset (the default): wsh-fs is not offered
fs_read_only = false
fs_max_file_bytes = 67108864
```

Key options apply as they do to other channels: a key restricted to a forced
command opens no rpc channel, and `wsh-fs` needs the `file-transfer` scope
(`permit-file-transfer` under `restrict`). `host.info` reports the crate version
and `hostFingerprint: null` unless `[server] host_key` is configured. The JS client
needs nothing new: it reads `rpc` from `ServerHello`, and its file helpers prefer
`wsh-fs` automatically once the server offers it.

## `http-fetch`: a host asks its operator for an HTTP request (#356)

A page is bound by CORS; the operator it is connected to is not. With `http-fetch` the **host** asks and the **operator** makes the request from its own
machine, under its own rules. The contract (what may be asked, which headers go and come back, redirects, refusals, the wire shape) is
[`spec/fetch-form.md`](../../spec/fetch-form.md). `@johnhenry/wsh/http-fetch` is the asking side:

```js
import { createHttpFetch, HttpFetchError } from '@johnhenry/wsh/http-fetch';

const web = createHttpFetch();                                         // { maxResponseBytes }: 8 MiB for one body by default
const host = await createPageHost({ window, relay, name, authorizedKeys, httpFetch: web });
// any other host: rpc: { 'http-fetch': web.handler }

const response = await web.fetch('https://api.example/items', { headers: { accept: 'application/json' }, signal });
web.operators;                                                         // who fetches for this host now: [{ username, fingerprint }]
```

- **Off unless written.** A host that does not list the protocol does not offer it, and one that does asks nothing of anybody until `fetch` is called.
- **Somebody has to answer**: an operator that opened the channel, [below](#answering-the-operator). Until one has, `fetch` rejects with `no-operator`.
- **`fetch` is shaped like the platform's**, with these differences. The URL is absolute. Only the headers of the contract are sent and handed back, so no cookie
  goes or comes. The body travels in one message (1 MiB by default with the rest of the request), so a stream is not taken. `redirect` is `follow` or `manual`.
  The response body is as the destination sent it, not decompressed (`content-encoding` says so). A clone of the response does not keep its `url`.
- **Failures** are an `HttpFetchError` with a `code`: a refusal of the contract by its name (`no-grant`, `credentials-not-allowed`, `destination-refused` with
  `addressClass`, ...); after the head, the body errors with `byte-budget`, `time-budget`, `idle` or `origin-error`; and of this side `no-operator`, `operator-left` (the
  channel closed before the end) and `bad-answer` (the answer is not what the contract describes). There is no time limit of its own: pass a `signal`.
- **Limits of this side.** A body of at most `maxResponseBytes` (8 MiB); it is held for a slow reader in blocks of 64 KiB, however small the pieces it came in. Small pieces are gathered for up
  to 10 ms, and a body that keeps dribbling them (over 32,000 with the default) ends with `byte-budget`. Response headers of at most 16 KiB (`bad-response`). An operator takes at most 64
  requests at once on a channel; the next is refused with `budget-exceeded` and `budget: 'fetch-concurrent'`, and is not queued.
- **With several operators** the one whose channel has been open longest is asked, so one that arrives later does not take over; `{ operator: fingerprint }` names one.
- **Who may answer.** Opening the channel needs `rpc:http-fetch` for a key with a capability list; a key with no options may open it. The answer is that operator's word: see the
  [Security model](security.md#security-model).

### Answering: the operator

`@johnhenry/wsh/http-fetch-operator` (Node) answers on a session it is logged in to. It makes the requests from its own machine, so it **lends its place on the network to the host**:

```js
import { createHttpFetchOperator } from '@johnhenry/wsh/http-fetch-operator';

const operator = createHttpFetchOperator({ allow: ['api.example:443', '*.cdn.example:443'] });
const channel = await operator.serve(client);   // a connected WshClient; channel.close() stops it
```

- **Nothing is fetched without a rule.** `allow` takes the destination rules of [`spec/hostport.md`](../../spec/hostport.md), class `gateway-rule`: a host, `*.` and a domain, an address or a
  block, with a port or a range; a text that names no host (`*:443`) is an error. **A rule without a port means every port**, and `*` means every host. A host no rule names is refused (`no-grant`) before anything is looked up.
- **Only public addresses are dialled**, with one exception: an address that a rule names as itself, when the host asks for it as an address. `127.0.0.1:8080` in `allow` opens
  `http://127.0.0.1:8080/`; `10.0.0.0/8`, `*` and a name such as `localhost` open nothing that is not public. A name is resolved once for each hop, a name with any address that is not
  public is refused (`destination-refused`), and the connection goes to an address that was checked. Mail ports are never dialled (`port-blocked`). What is public but trusts this machine's
  address (an API that allows your office) is reachable for the host as soon as a rule names it.
- **Every redirect is judged again**: its rule, its lookup, its address. One to a host no rule names is `redirect-refused`.
- **Credentials.** A request with `authorization` is refused with `credentials-not-allowed` unless `allowCredentials: true`; then the header goes to the origin the host named, and is dropped
  for good at the first redirect off it. The operator adds no credential, cookie or proxy of its own. Certificates are always checked.
- **Methods**: `GET` and `HEAD` unless `methods` lists more.
- **Limits**: `maxRequestBytes` (1 MiB), `maxResponseBytes` (8 MiB), `maxHeaderBytes` (16 KiB each way), `maxRedirects` (5), `maxConcurrent` (16, over all channels), `maxConcurrentPerChannel` (8), `headTimeoutMs` and `timeoutMs`
  (30 s each). A destination is read only as fast as the host's channel takes the body.
- **A place is given back when the work is over, not when the host stops waiting.** The system resolver cannot be interrupted, so a request that was cancelled or ran out of time still counts in
  `maxConcurrent` until its lookup and its `dial` have settled; otherwise a host could pile up lookups by asking and cancelling. `operator.unsettled` is how many
  such requests there are, and every `onEvent` record has the figure. **If it stays at `maxConcurrent`, a resolver or `dial` never answers and every request is refused** with `budget-exceeded`
  (`fetch-concurrent`): fix that, or make a new operator.
- **Slow name lookups.** The system resolver runs on Node's small thread pool, and at most half of it (2 of 4 threads, unless `UV_THREADPOOL_SIZE` says more) looks up names at once, for the whole process.
  An operator therefore asks it for one name at a time for each host; the next request of that host waits until the lookup before it has settled, and so one name that never answers can cost the host its
  other requests by name. Hosts are told apart as for their share, see below; one that is not known has a turn for each channel. **When the lookups of two or more hosts are slow, requests of others can still
  time out** (`connect-failed`, `timeout`), and so can other lookups of the process. A `lookup` of your own that does not use the pool (`dns.resolve4`) avoids all of this: it is asked at once. A larger
  `UV_THREADPOOL_SIZE` helps. Requests to an address need no lookup.
- **One host cannot take every place.** `maxConcurrentPerChannel` (half of `maxConcurrent`, rounded up) is the most one host may have, however often it is connected to; a number above `maxConcurrent` means no share limit. It is told by its key, when that
  was `pinned` or `known` (`client.hostKey.status`), or by a name you give it: `operator.serve(client, { host: 'build' })`. Any other host has a share for each channel, and the lookups that all of these left
  unsettled count in it: such a host could show another key each time. On each channel, a request that is over also counts while the host has not
  taken what was written to it: a host that stops reading uses up its own share, and nobody else's.
- **What you can log.** `onEvent` gets one record for each request: method, host, port, status, bytes, redirects, `unsettled`, and why it was refused or ended. Never a path, a query, a header or a body.
- **Not there**: HTTP/2, a proxy, a switch for all private addresses.

### The command: `wsh-http-fetch`

The same operator without writing code:

```sh
npx -p @johnhenry/wsh wsh-http-fetch --sealed --allow api.example:443 --allow '*.cdn.example:443' alice@wss://relay.example/r/<id>
```

It logs in with the key of `wsh keygen` (`--identity`), answers until you stop it with Ctrl-C (exit status 0) or the connection is lost (1), and prints one line for each request: method, host, port and
status. `--allow` is required and may be repeated; `--method POST` allows other methods, `--allow-credentials` the `authorization` header, `--host-key` pins the host. It does not reconnect. `--help` has the rest.

### The Rust command: `wsh http-fetch`

```sh
wsh --sealed http-fetch --allow api.example:443 --allow '*.cdn.example:443' alice@wss://relay.example/r/<id>
```

The same contract, rules, refusals, limits, lines and exit statuses, without Node; exit status 2 means that it could not start. In a program it is `wsh_client::http_fetch::FetchOperator`. What differs:

- It answers one host, with 8 requests at once.
- It trusts the certificates of the system (`SSL_CERT_FILE` is read), where Node brings its own list.
- Without an `accept` from the host it sends `accept: */*`. A response with more than 100 header lines is `bad-response`.
