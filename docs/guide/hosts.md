# Hosts in a page, relays and remote objects

Exports: [`/memory`](../api/memory.md), [`/host`](../api/host.md), [`/reverse`](../api/reverse.md), [`/pipe-relay`](../api/pipe-relay.md), [`/page`](../api/page.md), [`/objects`](../api/objects.md), [`/objects-types`](../api/objects-types.md), [`/duplex`](../api/duplex.md), [`/mcp-stdio`](../api/mcp-stdio.md).

[`@johnhenry/wsh/server`](server.md) is a host that listens. Everything on
this page is a host, or a way to reach one, for a place that cannot listen: a
browser tab, a Worker, a process behind NAT, a peer on another library's
network. All of these entry points are browser-safe. They share one connection
handler with the Node server, so the client code is the same
(`WshClient`, see the [Guide](sessions-and-keys.md)).

## In-memory host

`createMemoryHost()` is a full host in this realm: no sockets, no ports, no
Node. It is the real connection handler speaking QMux over an in-memory socket
pair, so the client code you test against it is the code you ship.

```js
// runnable
import { generateKeyPair, exportPublicKeyRaw } from '@johnhenry/wsh';
import { createMemoryHost } from '@johnhenry/wsh/memory';

const keyPair = await generateKeyPair();
const rawPublicKey = await exportPublicKeyRaw(keyPair.publicKey);   // authorizedKeys also takes ssh-ed25519 lines

const host = createMemoryHost({
  auth: { authorizedKeys: [rawPublicKey] },                       // same shapes as createWshServer
  exec: async (command, io) => { await io.write(`ran ${command}\n`); return 0; },
});
const client = await host.connect({ username: 'demo', keyPair });   // or { signer } / { password }
const session = await client.openSession({ type: 'exec', command: 'hi' });
session.onData = (d) => console.log(new TextDecoder().decode(d).trim());   // "ran hi"
await new Promise((resolve) => { session.onExit = resolve; });
await client.disconnect();
await host.close();
```

- **Supported:** `auth`, `exec` (a function; there is no shell), `pty`, `fs`,
  `hostKey`, `mcp`, `extensions`, `rpc` (handler functions), `sessions`,
  `endpoints`, `targets`, `sealSession`, `onRefused`, and the TCP, DNS, UDP and
  listening parts of `gateway` over
  [a network you supply](gateway.md#a-network-you-supply).
- **Not available** (they need Node): `exec: true`, `fs: { root }`, the
  unix-socket part of `gateway`, `relay`, WebTransport, and the `wsh-host` /
  `wsh-fs` RPC built-ins.
- **Backends are injected.** `pty: { spawn }` takes anything shaped like
  `node-pty`'s `spawn`. `fs` is an object of operations (`operate`,
  `readWhole`, `writeWhole`, `writeAt`), not a root path, and the path reaches
  it exactly as the client sent it: **confining paths is the backend's job.**
- **`hostKey`** is a `CryptoKeyPair`, a signer `{ publicKey, sign(data) }`, or
  `true` for a fresh non-extractable key. Ed25519 only: another algorithm is a
  `TypeError` when the host is created. `await host.hostFingerprint` is what a
  client pins.
- **`dataStreams: false`** serves a peer that cannot open QMux data streams
  (a Rust client from before the fix of [#405](https://github.com/johnhenry/wsh/issues/405)): exec output then rides the control stream
  and RPC is offered in its virtual form. It is also required for a
  [sealed session](server.md#sealed-sessions).
- `host.accept(socket)` serves a WebSocket-like object you opened yourself;
  `host.createClient()`, `host.WebSocket` and `createSocketPair()` are the
  lower-level pieces. `host.close(reason)` tells clients why before closing.

`@johnhenry/wsh/reverse` exports `createReverseHost()` for a page or Worker:
dial out to a [relay](server.md#relay-and-reverse-mode) and serve the
operator it bridges, with the memory host's limits.

### Your own transport

`@johnhenry/wsh/host` is what every host is built from:

```js
import { createConnectionFactory, bindSocket, resolveBackends, buildAuthorizer, authMethods } from '@johnhenry/wsh/host';

const auth = { authorizedKeys: [rawPublicKey] };
const attach = createConnectionFactory({                      // authorize is required: there is no open default
  authorize: await buildAuthorizer(auth), methods: authMethods(auth),
  ...resolveBackends({ exec: async (command, io) => { await io.write('hi\n'); return 0; } }),
});
await bindSocket(upgradedSocket, Promise.resolve(attach), { dataStreams: false });
```

It also exports `REFUSAL_REASONS`, the stable codes every host reports to
`onRefused({ reason, who, detail })`: `unauthorized`, `not-sealed`,
`binding-required`, `bad-signature`, `method-disabled`, `rate-limited`,
`bad-request`, `seal-failed`, `seal-timeout`, `login-timeout`, and for a
reverse host `busy`, `proof-required`, `proof-failed`. A capability refusal is
`not-permitted`, an expired key `key-expired`.

## Pipe relay

A pipe relay is not a party to the session. The host dials it, the operator
dials it, the relay matches them by an unguessable rendezvous id and copies
bytes. It does not parse wsh and asserts no identity: the host runs the
ordinary handshake and verifies the operator's own signature, and the operator
can pin the host key.

```js
import { createPipeRelay, newRendezvousId, pipeUrl } from '@johnhenry/wsh/pipe-relay';

const relay = createPipeRelay({ idleTimeoutMs: 300_000, maxWaiting: 1024 });
const { port } = await relay.listen({ port: 8443 });          // Node; or relay.accept(socket, { id, role }) from your own server

const id = newRendezvousId();                                  // 128 bits; hand it to both sides out of band
// host (behind NAT): dial out, then serve the socket like any accepted connection
const ws = new WebSocket(pipeUrl('wss://relay.example', id, 'host'));
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
await server.accept(ws, { waitForPeer: true });                // createWshServer or createMemoryHost
// operator: the stock client
await client.connect(pipeUrl('wss://relay.example', id), { username, keyPair, expectHostKey });
```

- **Pass `waitForPeer`** when you hand a relay half to `accept()` before the
  operator is there. Without it the host's 60 s login deadline starts at once
  and closes a half that is only waiting. `pipeUrl(..., { notifyPaired: true })`
  with `watchPairing()` tells a waiting host when its operator arrived.
- **The id is a capability.** Anyone who has it can take the operator's place
  at the relay, so authentication still rests on the host's `auth` and the
  operator's pin. `createPipeRelay({ retirePaired: true })` makes an id
  single-use once it has paired; do not combine that with a page host, which
  redials the id it already has.
- **The relay sees the bytes.** A pipe-relayed session is not encrypted by the
  relay. Seal it (`sealSession`) or serve the relay over `wss://` and trust
  its operator.
- The relay ends a pipe nobody joins after `rendezvousTimeoutMs` (120 s) and
  one idle for `idleTimeoutMs` (300 s). Each limit closes with a reason from
  `PIPE_CLOSE_REASONS`, which the client reports in
  [`onClose`](sessions-and-keys.md#why-the-connection-closed).
- `listen()` needs the optional `ws` package and is loaded only when called.
  The Rust CLI runs the same relay on loopback as `wsh pipe-relay`.

## A page as a host

A page cannot listen, but it can dial a pipe relay it chose and be a host
behind it. `createPageHost` does that for the tools the page registered with
[WebMCP](https://webmachinelearning.github.io/webmcp/): the page author has
already chosen a small surface, named it and given each tool a schema, and the
bridge carries exactly that to an MCP client.

```js
import { captureWebMcp, createPageHost } from '@johnhenry/wsh/page';

captureWebMcp(window);          // FIRST, before the application's code registers a tool

const host = await createPageHost({
  window,                       // required, and the only realm this touches
  relay: 'wss://relay.example/pipe',
  name: 'shop-tab',
  authorizedKeys: [operatorKeyLine],   // required; authorized_keys lines, options apply
  mcp: {
    allow: ['search_products', 'add_to_cart'],   // by tool name; nothing is allowed by default
    approve: 'consequential',                    // 'never' | 'consequential' (default) | 'always'
  },
  onSession(who) {},            // a key logged in; return false to refuse it
});

host.operatorUrl;   // give this to the operator: the rendezvous id in it pairs them with this page
host.fingerprint;   // this page's host key, for the operator to pin
await host.revoke(fingerprint);   // end that key's session and refuse it until the host is closed
```

The operator needs nothing new: `wsh-mcp --sealed --host-key <host.fingerprint>
--identity KEY <host.operatorUrl>` is a stdio MCP server any MCP client can
launch, and in code it is `client.connect(host.operatorUrl, { keyPair,
sealSession: true })` then `client.openRpc('mcp')`.

- **Key login only, sealed sessions only.** There is no anonymous mode, no
  password login, no exec and no file access.
- **Nothing is allowed by default.** A tool must be named in `mcp.allow`, and
  a key can be narrowed further with `capabilities="mcp:<tool>"` on its line.
  A tool that is not allowed, not permitted to the key, or absent answers the
  same way (`unknown tool`).
- **The person is asked.** With `approve: 'consequential'`, any tool not
  marked `readOnlyHint` raises a modal dialog naming the tool and the caller's
  key before it runs; it denies after 60 seconds. The page shows an indicator
  with a Stop control while a session is open.
- **It never follows a navigation.** When the window's origin changes or the
  window closes, the host tells the operator why, ends the sessions and
  closes.
- **Call `captureWebMcp` first.** It wraps tool registration, so tools the
  application registers before it runs are not seen. An explicit
  `mcp: { tools: [...] }` list is the most robust source.
- **Results are untrusted** and labelled so. A thrown error crosses as its
  message only, never a stack.
- One operator at a time; the host dials the relay again when a session ends.
- `createPageHost({ connect: 'wss://operator.example/...' })` is the dial-out
  form, for an operator that listens. The operator is then the wsh client on
  the socket it accepted (`connectWshOverDuplex`, below). The page does not
  pin the operator; it authenticates keys, so the operator must pin the page.
- The tool server speaks MCP `2026-07-28` beside the legacy `initialize`
  session, chosen per request, and `tools/list` is sorted by name.
  `serveMcpOverDuplex(handler, { send, who })` serves the same tools over a
  transport that is not wsh at all.

## Remote objects

`wsh-objects` is an RPC protocol that reaches an object graph by path: a
page's `window`, a worker's `self`, any object a host names as a root. Only
plain cloneable values cross. Nothing is reachable but the named roots, and
nothing in them is allowed until an allow-list says so.

```js
// the host: any host that takes `rpc`
import { exposeObjects } from '@johnhenry/wsh/objects';
createMemoryHost({ auth, hostKey: true, dataStreams: false, sealSession: 'require', rpc: {
  'wsh-objects': exposeObjects({
    roots: { window },
    mode: 'values',
    allow: {                                   // by operation; `*` is one segment, `**` any number
      get:  ['window.document.title', 'window.app.**'],
      call: ['window.app.**'],
      set:  ['window.app.settings.theme'],
    },
    authorize(who, op) { return true; },       // asked for each operation the allow-list let through
  }) } });

// the far side (importing the entry point also adds client.openObjects())
import { get, set, call, snapshot, describe } from '@johnhenry/wsh/objects';
const { window: win } = await client.openObjects();
await win.document.title;                       // one `await` sends one request, whatever the chain's length
await win.app.cart.add({ sku: 'A1', qty: 2 });  // a call with plain-data arguments
await set(win.document, 'title', 'Paid');       // not `=`: an assignment cannot be awaited or refused
await snapshot(win.app.state, { depth: 3 });    // a bounded deep copy
```

- **A reference is a lazy path, not a `Promise`.** To assert a refusal in a
  test, wrap it: `assert.rejects(async () => win.app.cart.add(x))`. The
  refusal's `reason` is `not-allowed` (the allow-list) or `not-permitted` (the
  key's capabilities).
- **`call()` takes the method's reference**: `call(win.app.cart.add, x)`.
  `call(win.app.cart, 'add', x)` is a call of `cart` itself and is refused.
- **Per-key narrowing.** A key holding `objects:<root>[:<op>]` capabilities is
  limited to those roots and operations (`get`, `call`, `set`, `on`). A
  capability narrows the host's allow-lists and never widens them.
- On a page host it is `createPageHost({ expose: { window: { mode: 'values',
  allow: { ... } } } })`, with paths relative to the root. Passing `window` to
  a page host exposes nothing until `expose` is written.
- Opt-in extras, each off by default: events (`on(ref, type, listener)`),
  handles to non-cloneable objects (`use` / `release`), callbacks as
  arguments, and an MCP face for named paths (`exposeObjects({ mcp: { tools }
  })`).
- **Types.** `@johnhenry/wsh/objects-types` and the `wsh-objects-types`
  command produce a `.d.ts` for a root from what a key may do, and
  `Remote<T>` types the far side.
- The Rust CLI is a client only: `wsh --sealed objects user@host get
  window.document.title`.

The wire is specified in the repo's
[`spec/objects.md`](../../spec/objects.md).

## Over a duplex

`@johnhenry/wsh/duplex` runs a whole wsh session (login, host-key proof,
sealed session, channels) over a duplex of messages another library provides:
a WebRTC data channel, a mesh link, a `MessagePort`.

```js
// runnable
import { generateKeyPair, exportPublicKeyRaw } from '@johnhenry/wsh';
import { createMemoryHost } from '@johnhenry/wsh/memory';
import { serveWshOverDuplex, connectWshOverDuplex } from '@johnhenry/wsh/duplex';

const keyPair = await generateKeyPair();
const authorizedKeys = [await exportPublicKeyRaw(keyPair.publicKey)];
const exec = async (command, io) => { await io.write(`ran ${command}\n`); return 0; };

// Any duplex that moves byte messages in order: a WebRTC data channel, a mesh link, a MessagePort.
const { port1: hostPort, port2: clientPort } = new MessageChannel();
hostPort.unref(); clientPort.unref();

// host
const host = createMemoryHost({ auth: { authorizedKeys }, hostKey: true, dataStreams: false, exec });
const served = serveWshOverDuplex(host, { send: (bytes) => hostPort.postMessage(bytes) });
hostPort.onmessage = (e) => served.receive(e.data);
const expectHostKey = await host.hostFingerprint;

// client: it names the host key it expects
const link = connectWshOverDuplex({ send: (bytes) => clientPort.postMessage(bytes) }, { username: 'alice', keyPair, expectHostKey });
clientPort.onmessage = (e) => link.receive(e.data);
const client = await link.connected;

const session = await client.openSession({ type: 'exec', command: 'hi' });
session.onData = (d) => console.log(new TextDecoder().decode(d).trim(), '(sealed:', client.sessionSealed + ')');
await new Promise((resolve) => { session.onExit = resolve; });
await link.close();
hostPort.close(); clientPort.close();
```

The duplex must deliver byte messages reliably and in order, with a maximum
size both ends know (`maxMessageBytes`, default 64 KiB), and apply
backpressure by `send` returning a promise (`maxBufferedBytes`, default
4 MiB). One duplex carries one session. Sessions are sealed by default and the
login is bound to the host key, so a hop on the duplex cannot read or change
anything after login; it can see that a session exists, its timing and sizes,
and the plain handshake. This is how
[browsermesh](../../spec/wsh-and-browsermesh.md) carries wsh between pods.

## `wsh-mcp`: a stdio bridge

An MCP client (a desktop assistant, an IDE, an SDK `StdioClientTransport`)
launches a command and speaks MCP over its stdio. `wsh-mcp` is that command:
it connects to a wsh host, opens its `mcp` RPC channel and passes the messages
both ways, verbatim.

```sh
wsh-mcp [options] [user@]<url>

  -l, --user NAME          login name
  -i, --identity FILE      Ed25519 private key (default ~/.wsh/keys/default.pem; a PKCS#8 PEM works)
      --channel NAME       the rpc channel to open (default mcp)
      --sealed             seal the whole session end to end; refuse a host that cannot
      --host-key KEY       pin the host (hex fingerprint or ssh-ed25519 line); unpinned, it warns on stderr
      --no-reconnect, --reconnect-attempts N, --timeout MS
```

```json
{ "mcpServers": { "remote": { "command": "wsh-mcp", "args": ["--identity", "/home/me/.wsh/keys/default.pem", "--host-key", "<fingerprint>", "wss://host.example:4422"] } } }
```

The host serves the channel with
`createWshServer({ rpc: { mcp: mcpServerAdapter(server) } })`, or it is a
[page host](#a-page-as-a-host). To reach a host behind a pipe relay, give the
relay's operator URL as the URL. stdout carries MCP messages only; every
diagnostic goes to stderr. The library form
is `runMcpStdioBridge()` from `@johnhenry/wsh/mcp-stdio`, and the Rust CLI has
the same bridge as `wsh mcp`.
