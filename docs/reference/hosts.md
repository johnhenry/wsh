# Hosts in a page or a process

The in-memory host (`@johnhenry/wsh/memory`), a page as a host (`@johnhenry/wsh/page`), and a wsh session over a duplex (`@johnhenry/wsh/duplex`).

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh/memory`](../api/memory.md), [`@johnhenry/wsh/page`](../api/page.md), [`@johnhenry/wsh/duplex`](../api/duplex.md), [`@johnhenry/wsh/host`](../api/host.md).

## In-memory host (`@johnhenry/wsh/memory`)

A browser-safe host for demos and tests: no sockets, no ports, no Node (nothing in its import graph is `node:*` or `ws`).

```js
import { createMemoryHost } from '@johnhenry/wsh/memory';

const host = createMemoryHost({
  auth: { authorizedKeys: [rawPublicKey] },                       // same shapes as createWshServer
  exec: async (command, io) => { await io.write(`ran ${command}\n`); return 0; },
});
const client = await host.connect({ username: 'demo', keyPair });   // or { signer } / { password }
const session = await client.openSession({ type: 'exec', command: 'hi' });
session.onData = (d) => console.log(new TextDecoder().decode(d));   // "ran hi"
```

It is the real connection handler speaking QMux over an in-memory socket pair, so the client code you test is the code
you ship. `host.createClient()` / `host.WebSocket` / `host.accept(socket)` / `createSocketPair()` are the lower-level pieces.
Supported: `auth`, `exec` (a function; there is no shell), `pty`, `fs` and `hostKey` (injected, below), `mcp`,
`extensions`, `rpc`, `sessions` (below), `endpoints` ([named virtual endpoints](gateway.md#unix-domain-sockets-streamlocal-and-named-endpoints):
`endpoints: { api: (duplex, who) => ... }`, reached with `client.openEndpoint('api')`, with flow control) and the TCP, DNS, UDP and
listening parts of `gateway` **over a network you supply** (`gateway: { network, allow, ... }`,
[#299](gateway.md#the-gateway-over-a-network-you-supply-a-host-in-a-page-299); a page has no sockets, so without a `network` there is
no gateway). Not available in memory: the unix-socket part of `gateway`, `relay`, WebTransport, `exec: true` and
`fs: { root }` (they need Node) and the `wsh-host` / `wsh-fs` rpc built-ins (use `@johnhenry/wsh/server`).

**Injected backends**, shaped like the Node host's, so a page can be a real host (#114):

- `pty: { spawn, shell?, cwd?, env?, term? }` -- `spawn` is `node-pty`'s `spawn(file, args, { name, cols, rows, cwd, env })`
  or anything shaped like it, returning `{ onData(cb), onExit(cb), write(data), resize(cols, rows), kill(signal?) }`, and `pause()` and `resume()` if it can
  stop while a client does not read.
  `write` receives a `Uint8Array` (there is no `Buffer` in a browser, and none is needed anywhere in the host). `shell` is
  the `file` your `spawn` is called with (default `/bin/sh`).
- `fs: { operate, readWhole, writeWhole, writeAt, openRange?, maxFileBytes? }` -- an object of operations, **not** a root path
  (`fs: { root }` needs Node and is refused here). The types are `WshFileBackend` in `@johnhenry/wsh/host`; the file
  operations (`list`, `stat`, `read`, `write`, `rename`, `mkdir`, `remove`) reach `operate` with the path exactly as the
  client sent it, so **confining paths is the backend's job** -- see [Security model](security.md#security-model).
- `hostKey` -- a `CryptoKeyPair` (generate it with `generateKeyPair()` and the private key stays non-extractable), a signer
  `{ publicKey, sign(data) }` for a key held elsewhere, or `true` for a fresh non-extractable key. Clients pin it as for
  any host ([Host key](server.md#host-key-fingerprint--tofu)); the proof is signed through `sign`, so the key never has to be readable.
  **Ed25519 only (#240):** a key of another algorithm (ECDSA P-256, RSA, a raw key that is not 32 bytes) is refused when the host is created --
  `createMemoryHost`, `createWshServer`, `createPageHost` (its promise rejects) and `resolveHostKey` -- with a `TypeError` that names the algorithm and what is accepted, not at the first `accept()` while the client waits out its timeout.
  A `{ file }` key of `createWshServer` is checked when the file is read.
- `dataStreams` (default `true`) -- whether to offer client-opened QMux data streams. **Set it to `false` for a peer that
  cannot open them: the released Rust client over WebSocket** (`wsh`, `rust-v0.6.0`: "WebSocket transport does not support
  real data streams for this server", #132). Exec output then rides `SessionData` (`data_mode: "virtual"`, as over a relay
  bridge) and `stream-announce` is not offered; rpc is stated as `rpc-virtual` instead of `rpc` (see
  [RPC channels](rpc.md#rpc-channels-object-mode)). It is an option rather than a negotiation because no released
  client says whether it can open streams: the Rust client's `Hello` carries only `mcp` and `file-transfer`. The JS client works
  either way. `host.accept(socket, { dataStreams })` overrides it per connection.

**Serving a socket you opened yourself:** `host.accept(new WebSocket(url))` works on a socket that is still connecting (the
host's first bytes are held until it opens). `accept()` of an in-page host through a relay or a byte pipe is what the
[browser suite](browser.md#browser-tests-and-bundle-size) runs against the released Rust CLI.

**`rpc`** takes handler functions only, `rpc: { calc: (channel, ctx) => channel.onRequest('add', ({ a, b }) => a + b) }`
(the `RpcChannel` is the one `@johnhenry/wsh/server` hands its handlers), with `rpcMaxMessageBytes` (default 1 MiB) and
`rpcMaxInflight` (default 64). Clients use `client.openRpc('calc')` unchanged. `createReverseHost({ rpc, rpcMaxMessageBytes,
rpcMaxInflight })` takes the same option, so a host behind a relay can offer rpc (it needs `reportFeatures`, the default).

**`sessions`** (`true` or `{ detachTtlMs, maxDetached, ringBytes }`) keeps *exec* sessions alive across a dropped link
or `client.detach()`, so `resumeSession()` / `attachSession()` work unchanged: the same Attach / Resume / Detach
messages, `seq` counted in output bytes, and the same errors (unknown or expired session, bad token, `last_seq` ahead
of the session, an output gap). The limits and defaults are the server's: 300000 ms detached before a session is
dropped, at most 16 detached sessions (the longest-detached is dropped first), 1 MiB of replayable output per session
(a resume older than the ring is refused as a gap; `attachSession` gets the retained tail). The session list lives in
the page's memory, so it ends with the page or `host.close()`. Input lost with a connection is
[sent again on a resume](client.md#input-in-flight-when-the-connection-drops), as with the server. Differences from the server: no `sessionSecret` (tokens are random per session instead of HMAC-signed, so they cannot be checked across restarts), and
the host still runs no command by itself: sessions only wrap whatever `exec` function you pass.

## A page as a host: `@johnhenry/wsh/page` (#190)

A page cannot listen, but it can dial a [pipe relay](relay.md#a-pipe-relay-johnhenrywshpipe-relay-118) it chose and be a wsh host behind it.
`createPageHost` does that for **the tools the page has registered with [WebMCP](https://webmachinelearning.github.io/webmcp/)**: the
page author has already chosen a small surface, named it, given each tool a schema and said which ones change things, and the bridge
carries exactly that to an MCP client (`wsh-mcp --sealed`, or `client.openRpc('mcp')` with `mcpClientTransport`). It is key login only,
sealed sessions only, and there is no anonymous mode, no password login, no exec and no file access.

```js
import { captureWebMcp, createPageHost } from '@johnhenry/wsh/page';

captureWebMcp(window);          // FIRST, before the application's code registers a tool (see "Three sources" below)

const host = await createPageHost({
  window,                       // required, and the only realm this touches: nothing is reached for on the global
  relay: 'wss://relay.example/pipe',
  name: 'shop-tab',
  authorizedKeys: [operatorKeyLine],   // required; `authorized_keys` lines, options apply (see "Per-key narrowing")
  mcp: {
    allow: ['search_products', 'add_to_cart'],   // by tool name; nothing is allowed by default
    approve: 'consequential',                    // 'never' | 'consequential' (default) | 'always'
  },
  onSession(who) {},            // a key logged in; return false to refuse it (ask the person first)
  onRefused(r) {},              // as for every host (REFUSAL_REASONS)
});

host.operatorUrl;   // give this to the operator: the rendezvous id in it pairs the operator with this page
host.fingerprint;   // this page's host key: the operator pins it (client option `expectHostKey`, `wsh-mcp --host-key`)
host.sessions;      // who is connected now
await host.revoke(fingerprint);   // end that key's session and refuse it until the host is closed
await host.close();               // an operator that states `shutdown-reason` is told "the page host was closed" (a Shutdown) first
```

With `httpFetch: createHttpFetch()` the page can also ask the operator for HTTP requests. An operator answers them with
`createHttpFetchOperator()`; until one does, `fetch` rejects with `no-operator`: see
[`http-fetch`](rpc.md#http-fetch-a-host-asks-its-operator-for-an-http-request-356). It is off unless written, and enough on its own (no `mcp`, no `expose`).

On the far side nothing new is needed: `wsh-mcp --sealed --host-key <host.fingerprint> --identity KEY <host.operatorUrl>` is a stdio MCP
server any MCP client can launch, and in code `client.connect(host.operatorUrl, { keyPair, sealSession: true })` then
`client.openRpc('mcp')`. The host serves one operator at a time and dials the relay again when a session ends.

**The dial-out form (`connect`, #219), off unless written.** For an operator that *listens* (a process of yours that accepts connections), the page can dial it itself
instead of waiting behind a relay: `createPageHost({ window, connect: 'wss://operator.example/pages/shop', name, authorizedKeys, mcp, expose })` (not together with `relay`;
there is no `operatorUrl` and no rendezvous id, both are `null`). The URL is dialled **exactly as written** (no role or rendezvous id is added), must be `ws://` or `wss://` with
no user name, password or fragment in it, and is **never logged** (its query may hold a secret). Everything after the socket opens is what it is behind a relay: key login only
(`authorizedKeys`), a sealed session, `onSession`, the person's approval for consequential tools, the visible indicator and **Stop** (which also refuses that key), the
`mcp`, `wsh-objects` and `http-fetch` channels, closing when the window leaves its origin, and dialling again after a session or a failed attempt (`reconnect`, with the same backoff). The login
deadline (`loginTimeoutMs`, default 60 s, also an option of `createPageHost`, behind a relay as well) counts from the first byte the listener sends, not from the dial (above). The operator
is the wsh *client* on what it accepts, for example in Node:

```js
import { WebSocketServer } from 'ws';
import { connectWshOverDuplex } from '@johnhenry/wsh/duplex';

new WebSocketServer({ port: 9000 }).on('connection', (ws) => {
  const link = connectWshOverDuplex({ send: (bytes) => ws.send(bytes), close: () => ws.close(1000) },
    { username: 'alice', keyPair, expectHostKey: pageHostFingerprint });   // the page shows host.fingerprint; the login is sealed and bound to it
  ws.on('message', (data) => link.receive(data));
  ws.on('close', () => link.end('the page left'));
  link.connected.then((client) => client.openRpc('mcp'));
});
```

What the form changes: **nothing sits between the page and the operator**, so there is no relay to see ciphertext (the sealed session still hides the traffic from a hop you did not
choose, such as a proxy), and **the page chooses whom to dial**: whoever answers at that URL learns the page's host key and what its handshake states before any key logs in, and can
only try to log in (a key that is not in `authorizedKeys`, or whose `capabilities` do not allow it, gets nothing). What it does **not** protect against: a URL that points at the wrong
listener is not noticed by the page (the operator must pin the page's host key, and the page does not pin the operator: it authenticates keys, not endpoints); a page that
is told to dial by code you did not write dials; the page redials the URL for as long as the host is open, so a listener that wants a quiet period must say no at login, or the host be
closed. Browser pages can dial `wss://` endpoints their content security policy allows (`connect-src`), and not `ws://` from an `https:` page.

**`window` is explicit.** `createPageHost`, `webmcpTools` and `captureWebMcp` read nothing but the object they are given: where tools are
registered (`window.document.modelContext`, the older `window.navigator.modelContext`), where the indicator is drawn
(`window.document`), which `WebSocket` dials the relay, and whose origin is reported. A test greps the entry point's source for
`globalThis`, `document`, `navigator`, timers and so on. So the same code serves an iframe's `contentWindow`, a popup, a worker's `self`
(no document: supply `indicator` callbacks and a `prompt`, or say `unattended: true`), or a fake window in a test. **Passing `window` is not
exposing it**: nothing of the page's object graph is reachable unless `expose` is written as well (see [Remote objects](objects.md#remote-objects-johnhenrywshobjects-190)). One window per host; serving two is two hosts with two names. The host
**never follows a navigation to another origin**: when `window.location.origin` changes (or cannot be read, as for a frame that went
cross-origin) or the window closes, it tells the operator why, ends the sessions and closes (`host.closedReason`, `onClose`). It checks on
`pagehide`, every second, and before every call. A host that runs in another realm than the window it serves (an opener serving a
popup, a parent serving an iframe) passes that realm's `timers: { setTimeout, clearTimeout, setInterval, clearInterval }`: the window's own timers die with its document.

**Three sources of tools** (the draft API has changed more than once, so none is relied on alone; they are merged by name, earlier wins):

1. an explicit list, `mcp: { tools: [...] }`: the same definitions the page passes to `registerTool`. The most robust, and the form to
   use when the page controls its own code;
2. the capture shim, `captureWebMcp(window)`, called before the application's code: it wraps `registerTool` on
   `document.modelContext` (the current draft) and `navigator.modelContext` (the older one; also `provideContext`, `unregisterTool`,
   `clearContext`), forgets a tool when its abort signal fires or `unregister()` is called, and where the browser has **no** `modelContext`
   provides a minimal one (registration in either generation's style, `getTools`, `executeTool`) so the application code runs everywhere;
3. the browser's own API, where it lets a page read its tools: `document.modelContext.getTools()` and `executeTool()` (both are in the
   current draft; feature-detected, and listed only for the served window), plus its `toolchange` event for `tools/list_changed`. Off by
   default in the browsers checked: Chromium 161 has it with `--enable-experimental-web-platform-features`, and there a tool the page
   registered with the browser (no shim) is listed with its schema and annotations and a call returns its result
   (`test/browser/page-webmcp-native.spec.mjs`, #219; skipped where the browser has no such API). The same spec runs its `toolchange`
   event (a tool the page registers or unregisters later reaches the operator as `tools/list_changed`; one the allow-list does not
   name is no notification) and cancelling a call (an MCP cancel rejects the browser's `executeTool` and aborts the signal the tool
   was given). Tools of other frames are exercised against a fake `modelContext` only.

**The mapping to MCP.** `tools/list` states `name`, `title`, `description`, `inputSchema` and `outputSchema` as registered and the
annotations: `readOnlyHint` stays, `consequentialHint` is `destructiveHint`, and what MCP has no field for (`untrustedContentHint`,
`consequentialHint`, `debugging`, and whether the bridge treated the tool as consequential) is in `_meta["webmcp/annotations"]`.
`tools/call` runs `execute(input, { signal })`; an MCP cancel (or the session ending, or `callTimeoutMs`) aborts the signal. An object result is
`structuredContent` with its JSON as the text rendering (a result already shaped `{ content: [...] }`, as the draft's examples return, is kept); a thrown
error or a rejected promise is a result with `isError` and **the message only, never a stack**; every result carries `_meta["wsh/untrusted"]`
and `initialize` says the results are untrusted. A tool registered or unregistered later is `notifications/tools/list_changed` (only for
tools the session may see). A tool that is not allowed, not permitted to the key, or not there answers the same way (`unknown tool`).

**Bounds, each refused by name** (`mcp.limits`): `maxTools` 64 (more are not listed), `maxSchemaBytes` 16384 per tool (a tool over it is not listed
or callable), `maxInputBytes` 65536, `maxResultBytes` 262144, `maxInflight` 4 per session, `maxCallsPerMinute` 30 per session (an unknown tool name counts),
`callTimeoutMs` 120000, `maxSubscriptions` 4 `subscriptions/listen` streams per session (below). The error names the bound (`refused: maxInflight: more than 2 calls in flight`); `onCall` hears of every one.

**Asking the person.** `approve: 'consequential'` (the default) asks before a tool that is **not marked `readOnlyHint`** runs (anything not
marked read-only is consequential; `consequentialHint` forces it), `'always'` before every call, `'never'` not at all. The question is `mcp.prompt(call, who, { signal })`
(true allows; anything else, a throw included, denies); the default, where the window has a document, is an accessible modal dialog that names the tool and
the caller's key fingerprint, shows the input **as text** (nothing is parsed as markup), puts focus on Deny, keeps Tab inside it, treats Escape as Deny,
returns focus afterwards and denies after 60 seconds. Questions are asked one at a time. Deny is an MCP error and the tool does not run.

**Over any duplex, not only a wsh channel (#220).** `webmcpTools(...)` is a handler written for a channel; `serveMcpOverDuplex(handler,
{ send, who, permits })` (also from `@johnhenry/wsh/page`) gives it one made of two functions you already have, so a transport that is not
wsh at all (a mesh channel, a `MessagePort`) can carry the same tools: feed what arrives to `session.receive(message)`, `send` what goes out,
`session.close(reason)` when the link ends. **The far side speaks plain MCP**: JSON-RPC 2.0 messages as objects (`{ jsonrpc: '2.0', id, method, params }`
and the matching result or error, notifications with no `id`; no batches), so an MCP SDK `Client` connects through any `Transport` that moves them.
The handler's bounds, `approve` and `prompt`, `onCall` and the untrusted labelling are unchanged. The seam adds `maxMessageBytes` (default 1 MiB,
either direction), `maxInflight` (default 64 requests of any kind), one answer per id, and refuses a message that is not JSON-RPC 2.0. `who` is
`{ username, fingerprint, podId }` (what the prompt and `onCall` see), and `permits` is asked per tool, so `(req) => permits(caps,
req)` of `@johnhenry/wsh/capabilities` narrows it by `mcp:TOOL`. **It authenticates and seals nothing**: who is on the other end, and what they
were granted, are the transport's to establish; they are not in the messages.

**MCP 2026-07-28 as well as the `initialize` session (#302; tools only).** The handler answers both eras of MCP on the same channel, whichever the far side
opens with, so a client that probes (the MCP SDK 2.x `Client` in `auto` mode, or pinned to `2026-07-28`) and one that does not (`legacy`, the SDK default) both
connect, and nothing wraps the handler any more to add it. The era is chosen **per request**: one whose `params._meta` has `io.modelcontextprotocol/protocolVersion`
is served statelessly, any other is what it always was.

| | a request with `_meta["io.modelcontextprotocol/protocolVersion"]: "2026-07-28"` | any other request (`initialize`, and `tools/list` or `tools/call` without it) |
|---|---|---|
| `server/discover` | `supportedVersions` (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`), `capabilities: { tools: { listChanged: true } }`, `instructions`, `ttlMs: 0`, `cacheScope: 'private'`, the server in `_meta`. **No tool names**: what a caller may see is `tools/list`'s answer, scoped to its key | `-32602` (it is a 2026-07-28 method) |
| a version this side does not speak | `-32022` `UnsupportedProtocolVersion`, `data: { supported, requested }`, before anything runs | |
| a result | `resultType: 'complete'` and `_meta["io.modelcontextprotocol/serverInfo"]` added; `tools/list` also `ttlMs: 0` (a tool can be registered at any moment) and `cacheScope: 'private'` (the list is what *this caller's key* may list) | unchanged: no `resultType`, `ttlMs` or `cacheScope` |
| `subscriptions/listen` `{ notifications: { toolsListChanged: true } }` | an open stream: `notifications/subscriptions/acknowledged` first (what it will announce: `toolsListChanged` only, the rest of the filter is left out), then `notifications/tools/list_changed` tagged `io.modelcontextprotocol/subscriptionId` (the request's id), for changes of the list **this caller** may see; ends on `notifications/cancelled` or when the session ends; `limits.maxSubscriptions` (4) at once, the next is `-32002` naming the bound | `-32602` |
| the list-changed notification | to a caller that sent `notifications/initialized`: untagged, as before | |

`tools/list` (and `handler.list()`) is in **order of name** in both eras (it was the order the page registered the tools in, which changes when a tool is
unregistered and registered again): the spec asks for a deterministic list so that a client's cache and a model's prompt cache hold. This is the only change
a caller of the `initialize` session sees. The cut at `maxTools` is still made in registration order, before the sort. A list-changed notification now fires
only when the list a caller would see changes, not when the same tools come back in another order.

**What `_meta` decides, and what it does not.** Only the protocol version, and whether `clientCapabilities` is present (the spec requires it; a 2026-07-28
request without it is `-32602`). `clientInfo` and the capabilities a caller declares are what the caller *says*: they are never read, so nothing in them reaches `permits`,
the limits, the approval prompt or `onCall` (whose `who` is the transport's verified identity). **Tools only**: resources, prompts, sampling, roots,
elicitation, tasks, skills, events and uploads are not offered, whatever a client declares (they stay `-32601`). `ping` and `initialize` are still answered, for callers of the
earlier revisions. The error codes are as they were (`-32602`, `-32002` for a bound, `-32601`); the one new one is the spec's own `-32022`. wsh's `-32000`..`-32003` are
in the range the spec leaves to implementations, and no wsh meaning uses one of `-32020`..`-32099`. (`-32002` is also what the earlier revisions used for "resource not found", which this server never says.)
**Closing:** `closeSessions(reason)` sends the `notifications/message` notice only to a caller that has spoken an earlier revision: 2026-07-28 forbids log messages to a caller that asked for none,
so one that has only spoken it sees the channel close. A server-side graceful end of a `subscriptions/listen` stream (the empty response the spec suggests) is not sent: the channel closes.
A host that wraps this handler to add the same from outside (browsermesh-mcp 0.3.0 does) keeps working: its own `server/discover`, `subscriptions/listen` and version check answer first, and what wsh adds is the same, once.

**The indicator.** While a session is connected, `window.document` has a visible element (`data-wsh-page="indicator"`, `role="status"`) saying so,
with the key's fingerprint and a **Stop** button that calls `revoke`. Stop ends the session (the operator is told why), and that key is refused until the host
is closed: a Stop that lets the same key straight back in is not a Stop. If something in the page removes the element while a session is connected it is put back. `indicator: false` is
refused unless `unattended: true`; a window with no document refuses to start unless the embedder supplies `indicator: { connected(who, { stop }), disconnected(who) }` or
`unattended: true`; an unattended host denies what needs approval unless `mcp.prompt` answers.

**Per-key narrowing.** Put `capabilities="mcp:search_products"` in the key's `authorized_keys` options and that key lists and calls only that tool: the intersection
with `mcp.allow`. A key whose capabilities name no `mcp:` tool cannot open the channel. For this the host tells every rpc handler what the key may do: `ctx.capabilities`
(the list, or `null`) and `ctx.permits({ kind: 'mcp-tool', tool })` (asked afresh each time, so `expires` holds). A handler that narrows by `permits` itself declares
`handler.capabilityScoped = true`; only then may a key that names tools but not `mcp:*` open the `mcp` channel (every other `mcp` handler still needs `mcp:*`).

**The host key.** Unless you pass `hostKey` (a key pair or a signer), each page load generates a fresh non-extractable key: the page can sign with it but nothing can read
it, and it dies with the load. So an operator can pin `host.fingerprint` for that load (show it in the page, or hand it over with `operatorUrl`), but a `known_hosts` entry from an
earlier load will not match and trust-on-first-use gives no continuity. To keep one identity across loads, inject a store: `hostKeyStore: { load(), save(pair) }` (a non-extractable
`CryptoKeyPair` can be kept in IndexedDB).

**What this narrows, and what it cannot make safe.**

- It narrows *who* may call *which* tool: a key login, a sealed session (the relay sees metadata and ciphertext, not a tool name or an argument, and cannot inject a call),
  an allow-list by name, the key's capabilities, the person's approval for consequential tools, bounds on every dimension, and a visible Stop.
- **A tool does whatever its `execute` does, with the user's session.** A tool that places an order, reads the account page or calls an API as the user does that for the remote
  caller; the allow-list and the dialog decide whether it may be asked, not what it does. Register tools you would be willing to hand to the key's holder, and mark every tool
  that only reads `readOnlyHint: true` (a mislabelled tool skips the question).
- **Results are the page's data and may carry text written by third parties** (a product review, a message). They are labelled untrusted and `initialize` says so, but an MCP
  client or its model has to treat them as data, not instructions: that is the client's job, not the bridge's.
- **The approval dialog is the page's own.** A page script (or a tool) can remove, cover or click it; the indicator is put back, not guarded. The bridge protects the person from a remote
  caller, not from code already running in the page.
- A host that is left open (`reconnect`, the default) can be reached by anyone who holds the rendezvous id **and** an authorized key; the id is a secret, not a credential.
- What is not offered: exec, files, gateway, more than one operator at a time (not planned: one approval prompt, one indicator and one Stop belong to one operator), and (unless `expose` is written) any access to the page's objects. With `expose`, what that adds is stated in
  [Remote objects](objects.md#remote-objects-johnhenrywshobjects-190); `createPageHost({ expose })` then also serves the `wsh-objects` channel, under its own capability (`rpc:wsh-objects`),
  with the same sealing, indicator, Stop and window guard.

## wsh over a duplex (#220)

`@johnhenry/wsh/duplex` runs a whole wsh session (login, host-key proof, sealed session, channels) over a duplex of messages that another library
provides, so a browser with no relay can be reached by hopping through a mesh peer, and a pod can reach a wsh host without a relay. The transport
is the one wsh already runs over a WebSocket; `createDuplexSocket` is a WebSocket-shaped object whose messages are the duplex's.

```js
// host (a page, a pod): a host with a host key
const host = createMemoryHost({ auth: { authorizedKeys }, hostKey: true, dataStreams: false, exec });
const served = serveWshOverDuplex(host, { send: (bytes) => channel.send(bytes) });
channel.onmessage = (bytes) => served.receive(bytes);
// client: it names the host key it expects (over a mesh: podIdToFingerprint(peerPodId))
const link = connectWshOverDuplex({ send: (bytes) => channel.send(bytes) }, { username, keyPair, expectHostKey });
channel.onmessage = (bytes) => link.receive(bytes);
const client = await link.connected;
```

**The duplex must** deliver messages of bytes reliably and in order, with a maximum size both ends know (`maxMessageBytes`, default 64 KiB; a larger
write is cut, a larger incoming message ends the link), and apply backpressure by `send` returning a promise (what waits is bounded by
`maxBufferedBytes`, default 4 MiB). One duplex carries one session. The full statement is [`spec/duplex-binding.md`](../../spec/duplex-binding.md).

**Channel binding here is not TLS's.** There is none of `cert-hash` or `tls-exporter`. The authentication is carried by the host-key proof (the client
compares the key with the one it named), the login bound to that key (`requireChannelBinding: ['host']`, the default) and the sealed session. So a hop on
the duplex cannot read or change a command, an output or a credential after login, cannot replay one, and cannot answer as the host to a client that named
its key. It can see that a session exists, its timing and sizes, and the plain handshake (the host key, the username, the client's public key); it can
drop or delay (the session stalls) or end the link. It is **not** protected against: a client that does not name the host key (`trustOnFirstUse: true` is
said out loud: the first answer is trusted), a **password** login (sent before the seal; refused unless `allowUnsealed: true`), or what the host's own
`auth` and capabilities allow. **Unsealed is refused by default**: the host serves a duplex only sealed (it needs a host key; `sealSession: 'require'`
can now be asked of one connection, `host.accept(socket, { sealSession: 'require' })`, and only strengthens the host's setting), and the client
refuses a host that cannot seal. `allowUnsealed: true` on either lifts it, and then a hop can read and change everything.

**What is deliberately not shared**

- **Sealing.** A wsh session is sealed once, after a signed key exchange, and everything after login travels in authenticated frames; the
  mesh seals one-shot routed messages in its own way. They are two schemes for two shapes of traffic, and neither is built on the other.
- **Wire codecs and addressing.** wsh speaks CBOR messages over QMux (WebSocket or WebTransport streams) and is reached by a URL or a rendezvous
  id; the mesh has its own encodings and names pods by id. Neither adopts the other's.
- **Exec and hosted pods.** Shells, commands, files and the gateway are wsh's; running things for other pods and hosting them is the mesh's.
  Discovery and state sync stay in the mesh.
- **Machine rights from mesh trust.** Being a peer of a pod, or holding a mesh grant, never gives a key exec, files or the gateway on a
  machine. What a mesh grant can reach in a page is objects and MCP tools only, and only what that page's host opted in to.

**One key in both worlds is possible, never automatic.** A pod's key can be exported as an OpenSSH line and a key from `authorized_keys`
can be imported as a pod identity (`rawKeyToOpenSsh`, `openSshToRawKey`), explicitly. Do not do it for a key that is stored in a browser
and valid on real machines: a key that can open a shell somewhere should not also be the identity a page presents to every peer it meets.
Capabilities from the mesh are written as an `authorized_keys` line only by `authorizedKeyLine`, which refuses a line that grants
more than it was asked for.
