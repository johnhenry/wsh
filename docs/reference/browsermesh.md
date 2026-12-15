# wsh and browsermesh

How wsh and browsermesh relate: where they meet, what is deliberately not shared, and one key in both worlds. The counterpart page with the version table is [`spec/wsh-and-browsermesh.md`](../../spec/wsh-and-browsermesh.md).

Part of the wsh reference. Back to the [README](../../README.md).

## wsh and browsermesh

**wsh** is the authenticated, capability-scoped door into **one machine or one page**: a key login in both directions, a host key a dialler
can pin, a session sealed end to end, and what a key may do written down as capabilities. **[browsermesh](https://github.com/johnhenry/browsermesh)**
is the **peer fabric**: pods that find each other, link, route messages and share state, with no machine at the centre. One is a way
into a place; the other is the place between places. They are separate packages with separate versions, and **wsh has no dependency on
browsermesh** (a test of the pod id derivation uses `@johnhenry/browsermesh-primitives` as a dev dependency only).

The full page, with which browsermesh packages build on wsh and the exports they import, the shared capability notation and gateway failure table, key conversion, which versions go together
and what has not been verified, is **[`spec/wsh-and-browsermesh.md`](../../spec/wsh-and-browsermesh.md)** (browsermesh has the counterpart, `docs/wsh-and-browsermesh.md`).

**Where they meet**

- **The mesh's wsh peer link** (`@johnhenry/browsermesh-transport`, off by default): a link between two pods is one wsh session, sealed and
  authenticated in both directions, carrying one named endpoint (`mesh`) on which the mesh's frames travel. A pod's Ed25519 key is its wsh
  login; the pod id it claims must equal the hash of the key wsh authenticated. wsh supplies the session (login, host key, seal, endpoints);
  the mesh supplies the frames. `@johnhenry/wsh/identity` is where the pod id and the fingerprint convert.
- **The relay's pipe route**: browsermesh's relay server serves wsh's [pipe relay](relay.md#a-pipe-relay-johnhenrywshpipe-relay-118) (rendezvous and
  byte copying, no keys), so two pods that cannot reach each other directly still run the ordinary wsh handshake end to end. `@johnhenry/wsh/testing`
  has the same relay in process, with a tap for a hostile one, as a test double.
- **netway's gateway backend** (`@johnhenry/browsermesh-netway`): its `GatewayBackend` takes a `WshClient` and proxies every network
  operation through the host's [gateway](gateway.md#gateway-tcp-and-dns-egress-from-the-host); it decodes the `GatewayFail` codes of
  `GATEWAY_FAIL` / `GATEWAY_FAIL_TABLE`, exported here as data so there is one table.
- **Objects and MCP over a mesh channel**, through the browsermesh adapter package (a separate, small package that peer-depends on
  `@johnhenry/wsh`): a page's [remote objects](objects.md#remote-objects-johnhenrywshobjects-190) and WebMCP tools reachable over a protocol channel
  with no wsh relay. wsh exports the seams it needs: `createDuplexPeer({ send, who, permit })` and `createObjectsServer(...).attach` for objects,
  `serveMcpOverDuplex` for MCP, the identity object `{ username, fingerprint, podId }`, and `permits()` of the
  [capability notation](server.md#identity-and-capabilities-for-other-implementations-220), which the mesh's own grants run the same vectors against.
