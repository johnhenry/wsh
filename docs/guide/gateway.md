# Gateway, forwarding and Wisp

Exports: [`/gateway`](../api/gateway.md), [`/address-guard`](../api/address-guard.md), [`/relay-policy`](../api/relay-policy.md), [`/wisp`](../api/wisp.md), [`/testing`](../api/testing.md).

The gateway lets an authenticated client open connections **from the host**:
the wsh counterpart of OpenSSH's `-L`, `-R` and streamlocal forwarding. It is
how a browser tab, which cannot open a TCP socket, reaches one. Everything
here is off unless the host's owner configures it, and denies by default once
configured. [`examples/10`](../../examples/README.md) runs the gateway against a
local echo service, and the [gateway reference](../reference/gateway.md) has
every bound and default.

## Turning it on

```js
import { createWshServer } from '@johnhenry/wsh/server';

createWshServer({
  auth,
  gateway: {
    allow: ['broker.lan:1883'],       // "*", "host" or "host:port"; default deny
    allowPrivate: ['10.0.0.0/8'],     // private address space a name or "*" may reach
    // socks: '127.0.0.1:9050',       // route every dial through a SOCKS5 proxy, name unresolved
  },
});
```

```js
const duplex = await client.openTcp('broker.lan', 1883);     // { readable, writable } web streams, with backpressure
const flow = await client.openUdp('ntp.example', 123);       // one destination, fixed when opened
```

**The address is checked, not just the name.** The host resolves a name once,
refuses every resolved address that is not globally routable (loopback,
private, link-local, CGNAT, unique-local, multicast, cloud metadata, and IPv4
addresses wrapped in IPv6), and connects to the address it checked, so a name
that resolves to something else a moment later cannot redirect the connection.
Reaching private space takes an explicit rule: `allowPrivate`, or an `allow`
entry that is itself an IP literal. `"*"` never reaches a non-public address.
DNS answers are filtered by the same rule. Through `socks` the proxy resolves
the name, so only IP literals can be checked.

**`restrict` and `no-port-forwarding` on a key do not stop the gateway.** Scope
a key with `capabilities="gateway:tcp:<host>:<port>"` and the other
`gateway:`, `unix:` and `endpoint:` capabilities
([key options](server.md#authorized-key-options-capabilities-and-expiry)).

### Flow control and half-close

- Data is metered in both directions when both ends state `gateway-credit`:
  each direction starts with 256 KiB of credit that the receiver tops up as
  its application reads, so a slow reader stops its peer. Against a peer
  without it the host bounds what it will hold (`maxBufferedBytes`, 4 MiB per
  connection; `maxClientBufferedBytes`, 32 MiB per client).
- `GatewayClose` is a half-close: "I will send no more". The sender goes on
  receiving. A connection is over when both sides have finished, on an error,
  or when it is half-closed and nothing has moved either way for
  `gateway.halfCloseIdleMs` (default five minutes, `0` = never; the client's
  is `connect(url, { gatewayHalfCloseIdleMs })`).
- A local program that half-closed and was then killed is noticed by a
  zero-length write probe (`halfCloseProbeMs`, default 2000). Not noticed: a
  process that is frozen rather than gone, and Windows.
- Failures are a `GatewayError` with a numeric code; `GATEWAY_FAIL`,
  `GATEWAY_FAIL_TABLE` and `gatewayFailName(code)` are exported from the root.
  Code `5` is `GATEWAY_DISABLED` and a timeout is `8`. A Node gateway of
  0.51.0 or earlier sent `5` for a timeout, so a reader should accept both.

### UDP

`client.openUdp(host, port)` returns `send(bytes)`, `readable`, `writable`,
`close()`, `transport`, `maxDatagramSize` and `stats`. It has datagram
semantics: a payload may be dropped and nothing says which. Over WebTransport,
when both ends list `gateway-datagram`, payloads travel as WebTransport
datagrams; over WebSocket each one rides the reliable control stream. A
payload too large for a datagram is sent on the reliable stream by default
(`oversize: 'drop'` for strict semantics). Bounds live under `gateway.udp`:
16 flows per client, token-bucket packet and byte rates, and a 60 s idle
close.

### Unix sockets and named endpoints

```js
createWshServer({ auth, gateway: {
  allow: [],
  unix: {
    connect: ['/var/run/docker.sock'],   // a client may connect to these
    listen: ['/run/user/1000/wsh/'],     // a client may ask the host to create sockets under here
  },
  endpoints: { ping: async (duplex, who) => { /* ... */ } },
} });

const duplex = await client.openUnix('/var/run/docker.sock');
const ep = await client.openEndpoint('ping');
```

Paths are checked after `realpath` of the parent directory, a `..` segment is
refused, and the file must be a socket and not a symlink. Allow only
directories no other local user can write to.

A **named endpoint** is a handler the host registers under a name, for a host
with no file system (the memory host, a browser tab). It is its own message,
so a name can never be mistaken for a path, and the registered names are an
allow-list by construction. `who` is the authenticated caller, so a handler
can authorize per call.

In Node, the client can listen locally and forward, in the shapes of
`ssh -L` and `-R`:

```js
await client.forwardUnix({ local: '127.0.0.1:2375', remote: '/var/run/docker.sock' });
await client.forwardUnix({ reverse: true, remote: '/run/user/1000/wsh/app.sock', local: '127.0.0.1:8080' });
const fwd = await client.forwardEndpoint({ local: '/tmp/d.sock', endpoint: 'docker' });
await fwd.close();   // stops listening, ends every live connection, removes the socket file
```

A forward removes only the socket file it created.

### Reverse tunnels

`gateway.reverse` lets a client ask the **host** to listen on a TCP port and
be handed every connection made to it. That puts a port of the host on a
network, so it is a separate switch from outbound use, and bounded:

```js
createWshServer({ auth, gateway: { allow: [], reverse: {
  bindAddr: '127.0.0.1',        // what the host binds; the client's choice is ignored unless listed in...
  allowBindAddrs: [],           // ...the addresses a client may pick
  ports: [0, '1024-65535'],     // the default; a list you give replaces it, so a port below 1024 only if you name it
  maxListeners: 4, maxConnectionsPerListener: 16, backlog: 8, idleMs: 300000,
} } });

const l = await client.listenTcp(0, { onConnection: (duplex, { peer, peerPort }) => { /* ... */ } });
l.port;            // the port the host bound
await l.close();
```

A connection nobody accepts within 30 s is dropped, and listeners close when
the client goes away. A host may also end one listener on its own; a client
that supports it sees the handle's `closed` resolve with
`{ byHost: true, reason }`.

## Through a relay

An operator behind a [relay](server.md#relay-and-reverse-mode) can use the
gateway of the reverse host it is bridged to, when that host's owner turned it
on. Three things must all be true: the relay carries it
(`relay: { carryGateway }`, default on), the host was given a gateway, and the
operator's grant names the destination.

```js
createReverseHost({
  url, username, keyPair,
  requireOperatorProof: true,                                   // or gateway: { trustRelayIdentity: true }
  gateway: { allow: ['db.example.com:5432'] },
  accept: ({ fingerprint }) => fingerprint === alice && { capabilities: ['gateway:tcp:db.example.com:5432'] },
});
```

- A plain `true` from `accept` is refused for the gateway: the grant must
  list capabilities.
- On a bridge that is not sealed, who the operator is is whatever the relay
  stamps. So a gateway starts only with `requireOperatorProof: true` (the
  bridge is then sealed) or `trustRelayIdentity: true` written out; anything
  else is a `TypeError` at construction.
- `udp`, `dns` and `reverse` are each off unless given. Unix sockets and named
  endpoints are not carried through a relay.
- Once bridged, a client's gateway requests go to the host or are refused
  locally. They are never answered by the relay's own gateway.
- When a grant's `expires` passes, the host ends the gateway connections it
  holds open.

## A network you supply

The Node server dials the machine's own network. A host in a page has none,
so the same session, policy, flow control and bounds run over a network the
embedder passes in: on `createMemoryHost`, either `createReverseHost`,
`createWshServer`, or a host you build on `@johnhenry/wsh/host` with
`@johnhenry/wsh/gateway`.

```js
createMemoryHost({
  auth,
  gateway: {
    network: {                                  // every method optional (one required); bytes are web streams
      async connectTcp({ host, port, signal, who }) { return { readable, writable }; },   // `host` is an IP address, never a name
      async resolve({ name, family, signal, who }) { return ['10.0.0.5']; },
      async openUdp({ host, port, signal, who }) { return { readable, writable }; },
      async listenTcp({ port, bindAddr, signal, who, onConnection, end }) { return { port, close() {} }; },
    },
    allow: ['db.internal:5432'],                // required when the network can reach out
    allowPrivate: ['10.0.0.0/8'],               // the network's own address space, named by you
    dns: true, udp: true, reverse: true,        // each off unless given, and each also needs its method
  },
});
```

The smallest working network is a resolver and a TCP stand-in. This one echoes, so the
page can be tested with no network at all:

```js
// runnable
import { generateKeyPair, exportPublicKeyRaw } from '@johnhenry/wsh';
import { createMemoryHost } from '@johnhenry/wsh/memory';

const keyPair = await generateKeyPair();
const host = createMemoryHost({
  auth: { authorizedKeys: [await exportPublicKeyRaw(keyPair.publicKey)] },
  gateway: {
    network: {
      resolve: async () => ['10.0.0.5'],
      connectTcp: async ({ host, port }) => {       // host is the checked address, not the name
        const echo = new TransformStream();         // whatever is written comes back
        return { readable: echo.readable, writable: echo.writable };
      },
    },
    allow: ['db.internal:5432'],
    allowPrivate: ['10.0.0.0/8'],
  },
});

const client = await host.connect({ username: 'alice', keyPair });
const duplex = await client.openTcp('db.internal', 5432);
const writer = duplex.writable.getWriter();
await writer.write(new TextEncoder().encode('ping'));
const { value } = await duplex.readable.getReader().read();
console.log(new TextDecoder().decode(value));       // ping

const refused = await client.openTcp('other.internal', 5432).catch((e) => e);
console.log(refused.name, refused.message);         // GatewayError destination not allowed by the gateway policy
await writer.close();
await client.disconnect();
await host.close();
```

- wsh applies the destination policy before the network is called, and to
  the address that is dialled: `resolve` is asked once and its answers are
  what is classified and what `connectTcp` then receives.
- Private-looking addresses are normal inside a virtual network, but wsh
  refuses every non-public address until you name the range.
  `allowPrivate: ['0.0.0.0/0']` permits every class of address, loopback and
  metadata included: name the ranges the network really has.
- `who` is `{ username, fingerprint }` of the caller, for labelling and
  auditing. wsh's own checks have already passed by then.
- A network that only listens (`listenTcp` alone) may leave `allow` out.
- `socks`, `unix` and `tcp: false` belong to the machine's network and are
  refused with an injected one. A misspelt option is a `TypeError`.

### Recipes for a host in a page

A page that hosts wsh usually sits behind a [pipe relay](hosts.md#pipe-relay)
and serves `wsh -R` (or `client.listenTcp`) over a network of its own. This
host listens and dials nothing, seals its sessions, grants one port to the
key, ends one listener on its own and then closes with a reason:

```js
// runnable
import { generateKeyPair, exportPublicKeyRaw } from '@johnhenry/wsh';
import { createMemoryHost } from '@johnhenry/wsh/memory';

const keyPair = await generateKeyPair();
const listeners = new Map();                         // port -> { who, onConnection, end }

const host = createMemoryHost({
  hostKey: true, dataStreams: false, sealSession: 'require',
  auth: {
    authorizedKeys: [await exportPublicKeyRaw(keyPair.publicKey)],
    authorize: () => ({ capabilities: ['gateway:listen:tcp:8080'] }),   // not `true`: see below
  },
  gateway: {
    network: {
      async listenTcp({ port, who, onConnection, end }) {
        listeners.set(port, { who, onConnection, end });   // call onConnection(duplex, { peerAddr, peerPort }) per connection
        return { port, close() { listeners.delete(port); } };
      },
    },
    reverse: { ports: [8080, 9090] },                // no `allow`: this network only listens
  },
});

const client = await host.connect({ username: 'alice', keyPair, sealSession: true, expectHostKey: await host.hostFingerprint });
const listener = await client.listenTcp(8080, { onConnection() {} });
console.log(listeners.get(8080).who.username);       // alice

const refused = await client.listenTcp(9090, { onConnection() {} }).catch((e) => e);
console.log(refused.message);                        // missing capability gateway:listen:tcp:9090

listeners.get(8080).end('the tab stopped sharing this port');
console.log(await listener.closed);                  // { byHost: true, reason: 'the tab stopped sharing this port' }

const closed = new Promise((resolve) => { client.onClose = resolve; });
await host.close('the page is closing');
await closed;
console.log(client.closeInfo.source, client.shutdownReason);   // shutdown the page is closing
```

- **A network that only listens needs no `allow`.** `allow` is about what the
  host dials. Add `connectTcp`, `resolve` or `openUdp` and it is required.
- **Seal the session when a relay carries it.** A pipe relay copies the bytes
  and can read them: the ports asked for, the data of every connection.
  `sealSession: 'require'` (with `hostKey` and `dataStreams: false`) serves
  nothing until the session is [sealed](server.md#sealed-sessions); the
  operator connects with `sealSession: true`, or `wsh --sealed`, and pins the
  host key.
- **`true` from `authorize` is every capability, listening included.** With
  `reverse` on, a key that is merely accepted may listen on every port
  `reverse.ports` permits (9090 above, had `authorize` returned `true`).
  Return `{ capabilities: [...] }` and list what the key may do:
  `gateway:listen:tcp:<port>` per port, next to whatever else it needs
  ([capabilities](../reference/server.md#capabilities-and-expiry-122-step-two)). The same goes for a key line
  without a `capabilities=` option.
- **`who` keeps operators apart.** Every network method receives
  `{ username, fingerprint }` of the caller, so a page serving several keys
  can label, scope or audit a listener per operator. wsh's own checks have
  passed by then.
- **`end(reason)` stops one listener.** Call it (or settle a `closed` promise
  on the handle you return) when the person at the page stops that port. The
  session and its other listeners stay; a current client sees `closed`
  resolve with `{ byHost: true, reason }`, and `wsh -R` prints the reason.
- **`close(reason)` is a deliberate end.** `host.close(reason)`, or
  `close(reason)` on the handle `accept()` returned, sends the reason before
  closing, so the operator sees `closeInfo.source === 'shutdown'` and the
  sentence instead of a lost connection; `wsh -N` prints it and exits with
  status 3.

The [gateway reference](../reference/gateway.md) has the detail behind each
point.

## The address guard

The check the gateway applies is a public entry point, so another package
that dials where someone else asks uses the same tested function:

```js
// runnable
import { classifyAddress, isPublicAddress, checkAddress } from '@johnhenry/wsh/address-guard';

console.log(classifyAddress('169.254.169.254'));   // 'metadata'
console.log(classifyAddress('::ffff:10.0.0.1'));   // 'private' (the IPv4 address inside decides)
console.log(isPublicAddress('93.184.216.34'));     // true
console.log(checkAddress('10.0.0.1', { allow: ['10.0.0.0/8'], deny: ['10.9.0.0/16'] })); // { permitted: true, class: 'private' }
console.log(checkAddress('10.9.0.1', { allow: ['10.0.0.0/8'], deny: ['10.9.0.0/16'] }).permitted); // false: deny wins
```

In Node, resolve once, check, and connect to the address that passed, never to the name:

```js
import { dialChecked } from '@johnhenry/wsh/address-guard';

const { socket, address } = await dialChecked('example.com', 443, { timeoutMs: 5000, signal });
```

`classifyAddress`, `isPublicAddress` and `checkAddress` are pure and bundle
for a browser; `resolveChecked`, `dialChecked` and `dialUdpChecked` are Node.
A refusal is an `AddressGuardError` (`code: 'ADDRESS_REFUSED'`, with the
refused addresses and their classes). It is not a name allow-list and does not
limit rates or connections; those are the gateway's `allow` and bounds. The
Rust `wsh-server` uses the same classifier, checked against shared vectors
(`spec/address-class.vectors.json`).

## A Wisp relay on your own computer

A page that runs workloads in the browser often needs outbound TCP it cannot
open itself. The usual answer is a public
[Wisp](https://github.com/MercuryWorkshop/wisp-protocol) relay. `wsh-wisp` is
the other answer: a relay a person runs on their own computer, for the pages
they name, so traffic leaves through their own connection. Nothing listens
until you start it, and it refuses to start without a valid policy file.
`wsh wisp`, in the Rust CLI, is the same relay with the same options.

```sh
wsh-wisp --policy ./wisp-policy.json [--port N] [--host 127.0.0.1|::1|localhost] [--path /wisp/] [--quiet]
```

```json
{ "version": 1, "allowedOrigins": ["https://app.example"], "ports": [80, 443], "udp": false, "addresses": ["public"],
  "caps": { "perClient": 32, "total": 128, "streamsPerConnection": 32, "bytesPerConnection": 1073741824, "perHost": 8, "idleTimeout": 300 } }
```

The page then dials `ws://127.0.0.1:<port>/wisp/` with any Wisp client (v1 or
v2). On start the relay prints exactly what it allows.

**It is an open relay for the allowed origins, within the policy.** Any page
served from an allowed origin, in any browser on that computer, can open
connections through it from the person's IP address. Name only origins you
trust with that, and stop the relay when done.

- **Who:** a WebSocket whose `Origin` is exactly one of `allowedOrigins`.
  `null`, wildcards and requests with no `Origin` are refused with HTTP 403.
  It listens on loopback only; `--host 0.0.0.0` is refused before anything is
  bound.
- **Where:** public addresses only, judged with the address guard on the
  address actually dialled. A name with any non-public answer is refused.
  `destinations` narrows it further.
- **Ports:** the `ports` allow-list, default 80 and 443. Mail ports 25, 465
  and 587 are refused whatever it lists.
- **TCP only** unless `"udp": true`.
- **Caps** on streams per client, in total, per connection and per dialled
  address, on bytes per connection, and an idle timeout.
- **Stopping it:** Ctrl-C, `SIGTERM` or `SIGHUP` cuts every connection at once
  and exits 0. `SIGUSR2` prints the counters.

As a library it is Node only and needs the optional peer `ws`:

```js
import { createWispRelay, loadRelayPolicy } from '@johnhenry/wsh/wisp';

const { policy, source } = await loadRelayPolicy('./wisp-policy.json'); // missing or invalid: a policy that refuses everything
const relay = createWispRelay({ policy, policySource: source });          // binds nothing yet
const { url } = await relay.listen();                                     // ws://127.0.0.1:<port>/wisp/
await relay.kill();                                                       // the kill switch
```

Under it is a transport-neutral core in the same entry: one guard
(`createRelayGuard`), one session (`createWispServer`) and three transports
(`websocketTransport`, `dataChannelTransport` for an `RTCDataChannel`,
`framedStreamTransport` for a byte stream). A relay over any of them applies
the same policy the same way, and `runRelayGuardConformance` in
`@johnhenry/wsh/testing` checks one that you build.

[`examples/13`](../../examples/README.md) runs a policy and the core in one
process, with a fake network, and shows each refusal.

Not built: admission by key for the WebSocket relay, any address class but
public, Wisp v2 password or key authentication, and the relay in the Rust CLI.
A browser may ask the person before a public page reaches loopback; that
prompt is the browser's.

### The relay policy format

`@johnhenry/wsh/relay-policy` is the one reader of the policy document above
(version 1), browser-safe except its two file loaders:

```js
// runnable
import { parseRelayPolicy, originAllowed, portAllowed } from '@johnhenry/wsh/relay-policy';

const parsed = parseRelayPolicy({ version: 1, allowedOrigins: ['https://app.example'], ports: [443] });
console.log(parsed.ok, originAllowed(parsed.policy, 'https://app.example'), portAllowed(parsed.policy, 22)); // true true false

const misspelt = parseRelayPolicy({ version: 1, caps: { perClinet: 4 } });
console.log(misspelt.ok, misspelt.path);   // false $.caps.perClinet: a misspelt cap is an error, never "the default"
```

From a file, which is what `wsh-wisp` does, and reloadable:

```js
import { openRelayPolicy } from '@johnhenry/wsh/relay-policy';

const live = await openRelayPolicy('relay-policy.json');
live.policy;            // defaults filled in, or a policy that refuses everything (live.error says why)
await live.reload();    // a file now missing or broken switches to refusing everything
```

`version` is required and unknown fields are refused at every level, so a
misspelt cap never silently means "the default". `parseRelayPolicy(text)`
returns `{ ok, policy }` or `{ ok: false, error, path }`. The format, its JSON
Schema and its test vectors are in the repo's
[`spec/relay-policy.md`](../../spec/relay-policy.md)
and ship in the package under `@johnhenry/wsh/spec/`.
