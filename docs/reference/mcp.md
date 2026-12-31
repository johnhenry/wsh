# MCP

MCP tools through the control channel, and the `wsh-mcp` stdio bridge.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh/mcp-stdio`](../api/mcp-stdio.md).

## MCP tools

`createWshServer({ mcp })` answers `McpDiscover` and `McpCall`, so the stock
`client.discoverTools()` / `client.callTool()` and `WshMcpBridge` work against
it. Off unless you pass it.

```js
const server = createWshServer({
  auth,
  mcp: {
    tools: [{
      name: 'read_note',
      description: 'Read a note by id',
      inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'], additionalProperties: false },
      call: async ({ id }, { user, signal }) => ({ success: true, output: await readNote(id, { signal }) }),
    }],
    authorize: (user, tool) => tool.name !== 'admin_only' || user === 'root',   // optional
    // client: mcpSdkClient,   // optional: proxy an @modelcontextprotocol/sdk Client's tools too
    // maxConcurrent: 8, timeoutMs: 30_000,
  },
});
```

- **Tool shape:** `tools` is an array of `{ name, description, inputSchema,
  call(args, { user, fingerprint, signal }) }` or a `{ name: { ... } }` map.
  `inputSchema` is advertised to clients as `parameters` (the `McpToolSpec`
  field).
- **Arguments are untrusted.** They are validated against `inputSchema` before
  `call()` runs; invalid arguments never reach the tool. The package has no
  runtime dependencies, so the validator covers the keywords tool schemas use
  (`type`, `enum`, `const`, `properties`, `required`, `additionalProperties`,
  `items`, length/range/`pattern`/`multipleOf` bounds, `allOf`/`anyOf`/`oneOf`/
  `not`, local `$ref`); a schema using any other keyword (`if`,
  `patternProperties`, ...) is **refused when the server is created** rather than
  silently enforced less strictly. Only tools you list are reachable.
- **Results:** whatever `call()` returns is `McpResult.result` verbatim (the
  stock `WshMcpBridge` normalizes the `{ success, output, error }` shape, and
  wraps anything else as `{ success: true, output }`). A tool that throws, an
  unknown tool, invalid arguments, a timeout or the concurrency cap all answer
  `{ success: false, error }` -- the error text is the thrown `message`, so
  throw messages you are happy for the caller to read.
- **Correlation:** every `McpResult` echoes the call's `call_id`, and the
  server advertises `mcp-call-id` (when `mcp` is configured), so concurrent
  calls from one client get their own results, and a slow tool does not hold up
  the calls behind it.
- **Limits:** `maxConcurrent` in-flight calls per connection (default 8) and a
  `timeoutMs` per call (default 30000). On timeout or disconnect the tool's
  `signal` aborts; a tool that ignores it keeps running but its reply is dropped.
- **Access:** discovery and calls are answered after authentication only.
  `authorize(user, tool, { username, fingerprint })` filters both, and a tool
  hidden from a caller is indistinguishable from one that does not exist.
- **Proxying:** `client` takes anything with `listTools()` / `callTool()` (an
  `@modelcontextprotocol/sdk` `Client`; this package does not import the SDK).
  Its tools are re-listed on every discovery, validated against their own
  `inputSchema`s here, and `isError` results become `{ success: false, error }`,
  else the result is `structuredContent` or the `content` array. A proxied tool
  whose schema uses an unsupported keyword is not exposed.
- Without `mcp`, `McpDiscover` answers an empty list and `McpCall` an
  `{ success: false, error: 'mcp is not enabled on this server' }` result.

## `wsh-mcp`: a stdio bridge for MCP clients (#127)

An MCP client (Claude Desktop, Cursor, an SDK `StdioClientTransport`, ...) launches a command and speaks MCP over its stdio. The package
ships one, `wsh-mcp`, that connects to a wsh host, opens its `mcp` [rpc channel](rpc.md#rpc-channels-object-mode) and passes the messages
both ways, verbatim (ids, notifications, progress, cancellation). The host serves it with
`createWshServer({ rpc: { mcp: mcpServerAdapter(server) } })` or, in a page, `createMemoryHost({ rpc: { mcp } })` (reach a memory host
through whatever carries its WebSocket or a [pipe relay](relay.md#a-pipe-relay-johnhenrywshpipe-relay-118)); give each channel its own server with a factory
(`mcpServerAdapter(() => makeServer())`) so a reconnect is served.

```
npx -p @johnhenry/wsh wsh-mcp [options] [user@]<url>        # or install the package and run `wsh-mcp`

  -l, --user NAME          login name (default: the user@ in the URL, $WSH_USER, $USER, the OS user)
  -i, --identity FILE      Ed25519 private key (default ~/.wsh/keys/default.pem, what `wsh keygen` writes; a PKCS#8 PEM works too)
      --channel NAME       the rpc channel to open (default mcp)
      --sealed             seal the whole session end to end; refuse a host that cannot (key login only)
      --host-key KEY       pin the host (hex fingerprint or ssh-ed25519 line); unpinned, it warns on stderr
      --no-reconnect, --reconnect-attempts N, --timeout MS
```

An MCP client configuration:

```json
{ "mcpServers": { "remote": { "command": "wsh-mcp", "args": ["--identity", "/home/me/.wsh/keys/default.pem", "--host-key", "<fingerprint>", "wss://host.example:4422"] } } }
```

**Dialling a host behind a pipe relay (a pod's services host, a page host).** Both CLIs dial the operator side of a [pipe relay](relay.md#a-pipe-relay-johnhenrywshpipe-relay-118) directly. `wsh-mcp` takes the relay URL as its URL, since that is a `ws://` / `wss://` URL: `wsh-mcp --sealed --host-key <host fingerprint> --identity KEY wss://relay.example/r/<rendezvous id>` (the URL must end in `/r/<22-128 base64url characters>` and must not be the `?role=host` one). The Rust `wsh` has a flag for it: `wsh --sealed --via wss://relay.example/r/<id> mcp user@host` (and `wsh --via wss://relay.example/r/<id> user@host [command...]`), where `user@host` stays the identity the host key is recorded under. A host behind a relay that is a page or a mesh peer serves sealed sessions only, so pass `--sealed` and pin `--host-key`.

stdout carries MCP messages only (one JSON-RPC message per line); every diagnostic goes to stderr. Exit status: `0` the client closed
its side, `1` the host was lost for good, `2` it could not start -- no connection, a refused login or host key, or **a host that offers
no such channel** (the error lists the channels it does offer and how to serve one). After a dropped connection it reconnects (5
attempts from 500 ms, doubling), re-sends the client's `initialize` to the new channel without telling the client, answers a request
that was in flight with a JSON-RPC error (`-32603`, the client may retry) and delivers what the client sent meanwhile (at most 200
messages). When it gives up it answers what the client still sends with `-32603` and exits once nothing came for 50 ms (after 2 s in any case);
only a request that arrives in the instant it exits can go without an answer. `--target` is not offered: rpc channels are not per target on any host (#121). The same bridge is a function,
`runMcpStdioBridge()` from `@johnhenry/wsh/mcp-stdio`.

**Rust: `wsh mcp`** does the same without Node (the next `rust-v` release):

```
wsh mcp [options] [user@]host|URL      # a ws://, wss:// or https:// URL works as the target, as everywhere in wsh
  -i, --identity NAME     the key to log in with: a name in ~/.wsh/keys (what `wsh keygen NAME` makes), default "default"
      --channel NAME      the rpc channel to open (default mcp)
      --host-key KEY      pin the host: 64 hex digits or an ssh-ed25519 line; it must prove that key, known_hosts is neither read nor written
      --no-reconnect, --reconnect-attempts N, --timeout MS
      --via URL           through a pipe relay, as for every command that dials one host
```

```json
{ "mcpServers": { "remote": { "command": "wsh", "args": ["mcp", "-i", "default", "--host-key", "<fingerprint>", "me@host.example"] } } }
```

Behaviour, exit statuses, reconnect, the held-message bound and `stdout` carrying MCP only are as above. What differs from `wsh-mcp`:
the identity is a keystore name (`-i`), not a file; without `--host-key` the host is checked against `known_hosts` like every `wsh`
command (a first use is refused unless `--accept-new-host-key`, because stdin is the MCP stream and cannot answer a prompt; a key
that changed is always refused); `--target` is refused with the usual message. **The Rust `wsh-server` offers no `mcp` rpc channel**
(hosting an MCP server is an embedding concern), so `wsh mcp` against it exits 2 with `offers no "mcp" channel (it offers: wsh-host)`;
`wsh tools` reaches the tools a `wsh-server` is configured with (`[[mcp.tools]]`). Against a released `wsh-server`, `wsh mcp --channel
wsh-host` works (it is the same rpc channel, and a handy check). `wsh mcp` follows what the host states: `rpc` is a data stream, `rpc-virtual` (a sealed session, a host in a page behind a pipe relay) rides
`SessionData` with credit (#191), so `wsh mcp --sealed` and `wsh --via <pipe relay> mcp` work against a JS host, as the npm `wsh-mcp --sealed` does. Not covered: WebTransport (`https://`) opens the channel's stream but the Rust client has only
been run against WebSocket hosts.

**Rust: `wsh objects`** reads and drives a host's remote objects (`wsh-objects`, written down in `spec/objects.md`; `rust-v0.18.0` carries it). It is a client only, for **sealed sessions only**:

```
wsh --sealed [--via RELAY] objects user@host roots
wsh --sealed [--via RELAY] objects user@host get window.document.title
wsh --sealed [--via RELAY] objects user@host call window.app.cart.add '{"sku":"A1"}' 2   # each argument is one JSON value
wsh --sealed [--via RELAY] objects user@host set window.app.n 5
wsh --sealed [--via RELAY] objects user@host snapshot window.app.state --depth 3
wsh --sealed [--via RELAY] objects user@host describe window.app
wsh --sealed [--via RELAY] objects user@host watch window.app.bus@ready --field detail --count 3
wsh --sealed [--via RELAY] objects user@host types window   # what this key may do on the root, as the host describes it (needs the host to state `types`)
wsh --sealed [--via RELAY] objects user@host session     # JSON requests on stdin, one answer line each: one connection, so a handle, a subscription or a callback can be held across calls
```

JSON on stdout. Plain data is printed as the JSON it is; bytes as `{"$bytes":"<base64>"}`, what the host could not clone as `{"$nonValue":{"kind":"function","type":"fn"}}`, a handle as `{"$handle":{...}}` (a page can build plain data that looks like these: this is an inspection format; use the library where that matters).
**Text from the page is never interpreted**: names, strings, previews and error messages are printed as JSON strings in which every control character, C1 control, line or paragraph separator and bidirectional-text control is a `\uXXXX` escape. `watch` prints one line per event, `{"seq":N,"dropped":N,"dropped_here":N,"data":...}`: `dropped` is what the host dropped before it (its bounds: rate, size, queue), `dropped_here` what this side dropped when its bounded queue was full.
Exit status: 0 done; 1 other failure; 2 usage, or not `--sealed`; 3 the host refused (its allow-lists, a key's `objects:` capability, a bound); 4 not found; 5 unsupported (the host does not state the channel, or `events` / `handles` / `handle-events` / `callbacks` / `types`, which are refused locally before anything is sent). `wsh --help objects` lists the rest.

In a `session`, one line per request and one answer line each, in order. Events and callbacks live there because they need one connection: `{"op":"watch","path":"window.app.bus","event":"ready"}` answers `{"ok":true,"result":{"subscription":"s1"}}` (through a handle: `{"op":"watch","handle":"h1","path":"","event":"ready"}`; the host must state `handle-events`, and releasing the handle ends the subscription); `{"op":"next","subscription":"s1"}` waits (`timeoutMs`, default 10000) for the next event; `{"op":"callback"}` answers `{"callback":"c1"}`, which a call passes with `{"op":"call","path":"window.app.listen","args":[null],"callbacks":[[0,"c1"]]}` (the host must state `callbacks`, and the allow-list entry must end in `(callback)`); `{"op":"next","callback":"c1"}` waits for the host's next call of it; `unwatch` and `{"op":"release","callback":"c1"}` end them.

In Rust code, `wsh_client::objects::ObjectsClient::open(&client)` gives `roots()`, `root(name)`, `root_description(root)` (the `types` answer, as plain data), `callback(capacity)` and a `Target` with `get` / `call` / `call_with` (callbacks among the arguments) / `construct` / `set` / `snapshot` / `describe` / `resolve(Chain)` (a whole chain such as `app.getCart().items` is one request) and `subscribe` (a bounded `Subscription`, from a root or from a handle's `target()`), with typed `ObjectsError`s (`Refused`, `Limit`, `NotFound`, `Unsupported`, ...) carrying the host's `reason`, values as a serde-friendly `Value` (bytes native), `Handle`s (released with `release()`, when dropped, and when the session ends) and `Callback`s (a bounded queue of the host's calls; one-way: the host gets no return value).
**What it cannot do:** serve objects (`wsh-server` has no page host and no `wsh-objects` handler, and will not: see [why](../../spec/objects.md#11-what-the-released-peers-do)); WebTransport and Windows are not exercised. It protects nothing the host's allow-lists do not: it only speaks to a host that chose to expose objects. A callback hands the host's code a way to push plain values at this process: they are bounded (this side's queue, the host's rate and size limits) and untrusted like every other byte from the host, and a `session`'s `next` prints them as escaped JSON.
