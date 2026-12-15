# wsh and browsermesh

[browsermesh](https://github.com/johnhenry/browsermesh) keeps the counterpart of this page:
[`docs/wsh-and-browsermesh.md`](https://github.com/johnhenry/browsermesh/blob/main/docs/wsh-and-browsermesh.md). It is the one that says,
package by package, which wsh range each browsermesh package accepts and why, so this page does not repeat those numbers. This page is
written from wsh's side: what wsh exports for browsermesh, what it checks, and what it has not seen. It is a guide, not a protocol; the
protocol documents are the other files in this directory.

## What each is for

**wsh** is the authenticated, capability-scoped door into one machine or one page. A client logs in with an Ed25519 key (optionally over a session sealed end to
end), and the host gives that key what its `authorized_keys` line says: `exec`, `pty`, files, a TCP gateway, MCP tools, the remote-object protocol
(`wsh-objects`) on a page. It has a Node and browser implementation and a Rust `wsh-server` that serves a subset (no `wsh-objects`, no named endpoints, no
execution targets).

**browsermesh** is the peer fabric: pods with Ed25519 identities that find and talk to one another, with a capability registry per pod. One is a way into a place; the
other is the way between places.

**wsh does not depend on browsermesh.** `@johnhenry/browsermesh-primitives` is a dev dependency of this repository, used by a test of the pod id
derivation (`test/identity.test.mjs`) and by the gateway code table test (`test/gateway-errors.test.mjs`). Every browsermesh package that depends on wsh at all
does so as a peer or a dev dependency, never the other way.

## Where they meet

- **The mesh's wsh peer link** (`@johnhenry/browsermesh-transport`, off by default): a link between two pods is one wsh session, sealed and
  authenticated in both directions, carrying one named endpoint (`mesh`) on which the mesh's frames travel. A pod's Ed25519 key is its wsh
  login, and the pod id it claims must equal the hash of the key wsh authenticated. wsh supplies the session (login, host key, seal,
  endpoints); the mesh supplies the frames.
- **The relay's pipe route:** browsermesh's relay server serves wsh's [pipe relay](../docs/reference/relay.md#a-pipe-relay-johnhenrywshpipe-relay-118)
  (rendezvous and byte copying, no keys), so two pods that cannot reach each other directly still run the ordinary wsh handshake end to end.
  `@johnhenry/wsh/testing` has the same relay in process, with a tap for a hostile one, as a test double.
- **netway's gateway backend** (`@johnhenry/browsermesh-netway`): its `GatewayBackend` takes a `WshClient` and proxies every network
  operation through the host's [gateway](../docs/reference/gateway.md); it decodes the `GatewayFail` codes of `GATEWAY_FAIL` /
  `GATEWAY_FAIL_TABLE`, exported here as data so there is one table (see "The gateway failure table both share").
- **Objects and MCP over a mesh channel**, through the browsermesh adapter package (a separate, small package that peer-depends on
  `@johnhenry/wsh`): a page's [remote objects](../docs/reference/objects.md) and WebMCP tools reachable over a protocol channel with no wsh
  relay. wsh exports the seams it needs: `createDuplexPeer({ send, who, permit })` and `createObjectsServer(...).attach` for objects,
  `serveMcpOverDuplex` for MCP, the identity object `{ username, fingerprint, podId }`, and `permits()` of the notation under "One
  capability notation".

## Which browsermesh packages build on wsh

This table says which wsh entry points each package uses. It names no versions: for the peer range of each package and the reason for its floor, read
[browsermesh's table](https://github.com/johnhenry/browsermesh/blob/main/docs/wsh-and-browsermesh.md), which is checked there against each
`package.json`.

| Package | Relation to wsh | wsh entry points and exports it imports |
| --- | --- | --- |
| `@johnhenry/browsermesh-objects` | peer dependency | `@johnhenry/wsh/objects`: `createObjectsServer`, `createObjectsClient`, `createDuplexPeer`; `@johnhenry/wsh/identity`: `normalizeIdentity` |
| `@johnhenry/browsermesh-mcp` | peer dependency | `@johnhenry/wsh/page`: `webmcpTools`, `serveMcpOverDuplex`; `@johnhenry/wsh/identity`: `podIdToFingerprint` |
| `@johnhenry/browsermesh-transport` | optional peer; the wsh code is behind its `/wsh` subpath (`./wsh`, and `./wsh-in-process` for tests), off unless constructed | `@johnhenry/wsh`: `WshClient`, `WebSocketTransport` (the peer link dials with them: `connect`, `sessionSealed`, `openEndpoint`); `/memory`: `createMemoryHost`, `createSocketPair`; `/page`: `webmcpTools`, `exposeObjects`; `/duplex`: `serveWshOverDuplex`, `connectWshOverDuplex` (the services and the relaying pod); `/pipe-relay`: `createPipeRelay` (in-process) |
| `@johnhenry/browsermesh-netway` | no runtime import and no peer; dev dependency | none: `GatewayBackend` is handed a `WshClient` and uses its `state`, `onGatewayMessage` and `sendControl` |
| `@johnhenry/browsermesh-apps` | none of its own; `createMeshNode({ wsh })` reaches wsh through the transport's `/wsh` subpath | none directly |
| `@johnhenry/browsermesh-primitives` | dev dependency; no runtime import | none: it implements the same conversions (see Identity) |
| `@johnhenry/browsermesh-egress` | optional peer, needed only by its `./node` entry; the consumer entry imports no wsh | `@johnhenry/wsh/address-guard`, loaded dynamically by `./node` (`nodeDialer`): `dialChecked`, `dialUdpChecked`, `resolveChecked`, `isPublicAddress`, `checkAddress`. The package classifies no address itself: every decision about a destination address is wsh's. It does not run a wsh gateway |
| `@johnhenry/browsermesh-ingress` | no peer on wsh and no wsh import; it asks only whether a link was a wsh peer link | none: it reads `node.wsh.links` (the transport's `WshPeerLinks`) to label a link's identity `verified: 'wsh'` (key-authenticated in both directions, sealed), as against `'bound'` or `'key'` |
| `@johnhenry/browsermesh-meshctl` | optional peer; no wsh import of its own | none directly: `--wsh-relay` reaches a host through a pipe relay over the transport's `WshPeerLinks` (sealed, key-authenticated, the host pinned to the pod id asked for), so wsh is used through `@johnhenry/browsermesh-transport/wsh` |
| `@johnhenry/browsermesh-realm` | none: no peer on wsh and no wsh import | none: realm descriptors and credentials are plain signed data. They cross a mesh over a link, which can be a wsh peer link (`browsermesh-apps` tests a realm exchange over a real wsh link), so wsh sees them only as the link's payload. A realm credential carries no `wsh-` scope |

The pieces, from the browsermesh side: the sealed **wsh peer link** (`WshPeerLinks`, a link between two pods is one wsh session carrying one endpoint), **`WshServices`** (a stock
wsh client using a pod's objects and MCP tools), and the **relaying pod** (`WshRelay`: a pod carrying another pod's wsh session to a target, granted per target as
`wsh-relay:<target>:open`). The wsh-side seams they use are the duplex binding ([`duplex-binding.md`](duplex-binding.md)), the memory host, `onSealed` and the
caller identity `{ username, fingerprint, podId }`.

## One capability notation

[`capabilities.md`](capabilities.md) says what a capability list means (grammar, wildcards, order of checks, fail-closed on what it does not understand), and
[`capabilities.vectors.json`](capabilities.vectors.json) is that as data. The JS evaluation is `permits` in `@johnhenry/wsh/capabilities`, the Rust `wsh-server` runs the same vectors, and the files ship in the
npm package (`@johnhenry/wsh/spec/capabilities.vectors.json`). browsermesh's registry has scopes of its own; for the forms the two share it is run against these vectors
(`packages/browsermesh-apps/test/capability-vectors.test.mjs` there, with `REQUIRE_WSH_VECTORS=1` in its test script). The forms that coincide:

| wsh key capability | mesh scope |
| --- | --- |
| `objects:ROOT[:get\|call\|set\|on]` | the same string (check: `objects:ROOT` with the operation) |
| `mcp:TOOL` | `mcp:TOOL` (browsermesh-mcp spells the action: `mcp:TOOL:call`, `mcp:TOOL:list`) |
| `rpc:NAME` | `protocol:NAME:open` |
| `expires="..."` | a grant's `expiresAt`; both refuse at the instant (`now >= expires`) |
| `exec`, `pty`, `fs:*`, `gateway:*`, `unix:*`, `endpoint:*`, `target:*`, `relay` | none: machine rights are not granted from mesh trust |

Differences on purpose: wsh has no `rpc:*` and refuses `objects:ROOT:*` (`bad-capability`); a wsh list with only `rpc:wsh-objects` means every root, while the mesh asks for
the protocol and a grant per root and action. The mesh side keeps the full table in its `docs/capability-notation.md`.

## Identity: a wsh key and a pod id

A pod id is `base64url(SHA-256(raw Ed25519 public key))` (43 characters). A wsh fingerprint is the same hash in hex (64 characters). An OpenSSH `ssh-ed25519` line is the key itself.
`@johnhenry/wsh/identity` converts, and browsermesh-primitives has its own copy of the same functions (compared against this one in its tests):

| | wsh (`@johnhenry/wsh/identity`) | browsermesh-primitives |
| --- | --- | --- |
| pod id to fingerprint | `podIdToFingerprint` | `podIdToFingerprint` |
| fingerprint to pod id | `fingerprintToPodId` | `fingerprintToPodId` |
| raw key to OpenSSH line | `rawKeyToOpenSsh` | `openSSHPublicKeyFromRaw` (`PodIdentity#toOpenSSHPublicKey`) |
| OpenSSH line to raw key | `openSshToRawKey` | `rawPublicKeyFromOpenSSH`, `podIdFromOpenSSHPublicKey` |
| an `authorized_keys` line | `authorizedKeyLine` | `authorizedKeysLine` (`PodIdentity#toAuthorizedKeysLine`) |

Checked here: on a fresh key, `podIdToFingerprint(podId(raw))` equals `fingerprint(raw)`, `fingerprintToPodId` inverts it, and an OpenSSH line round-trips to the raw key.

**Both directions are possible and never automatic.** Nothing in wsh writes a key into `authorized_keys` for a pod, and nothing in browsermesh does either. A pod's key often lives in
browser storage; listing it on a machine lets whoever can use that browser profile reach the machine. In the peer link a dialler logs in as `pod_<pod id>` and the host
checks that name against the hash of the key wsh authenticated, so the link needs the equality, not a key shared with a machine.

## The gateway failure table both share

`GatewayFail.code` is one table, in [`gateway-fail.vectors.json`](gateway-fail.vectors.json) and exported from wsh as `GATEWAY_FAIL` and `GATEWAY_FAIL_TABLE`. `@johnhenry/browsermesh-netway` keeps its
`GATEWAY_ERROR` equal to it (a parity test compares them there) and decodes what `GatewayBackend` receives; the Rust client checks the same file.

| Code | Name | Sent by |
| --- | --- | --- |
| 1 | `CONNECTION_REFUSED` | node, rust |
| 2 | `HOST_UNREACHABLE` | node, rust |
| 3 | `DNS_FAILED` | node |
| 4 | `POLICY_DENIED` | node, rust |
| 5 | `GATEWAY_DISABLED` (also read as a timeout from an older node gateway) | rust; node before 0.52.0 sent 5 for a timeout |
| 6 | `CLOSED` | node |
| 7 | `QUEUE_FULL` | node, rust |
| 8 | `TIMEOUT` | node (0.52.0 on) |

A reader that gets a 5 says "disabled, or a timeout from an older gateway"; a number it does not know is reported as unknown, not guessed. A code is never reused or renumbered.

## Which versions go together

browsermesh's page holds the table of peer ranges and the wsh release each floor comes from. On this side, the one thing worth stating is
what the floors inside browsermesh-transport mean for wsh: its services (`WshServices`) need `onSealed`, `authorizesItself` and
`@johnhenry/wsh/duplex`, and its peer link needs a named endpoint on a sealed session. The netway codes need a wsh gateway that sends 8 for a timeout
(wsh 0.52.0 on); against an older Node gateway netway reads a 5 as described under the gateway table.

## What is not verified

- **No browsermesh package is run from this repository.** The table above comes from the packages' manifests and sources. The claims about what the
  browsermesh test suites do (the capability vectors, the netway parity test, a netway test against `createWshServer`) come from reading their test files, not
  from running them here. This repository's only runtime contact with browsermesh is `@johnhenry/browsermesh-primitives`, the version its dev dependency installs.
- **No browser.** What is run on the wsh side is in Node. The wsh peer link, `WshServices` and the relaying pod are exercised in browsermesh over in-process
  pipe relays and real wsh handshakes, not in a browser against the real relay server; browsermesh's page says which of its pieces were run in a browser.
- **The Rust `wsh-server` has none of the object work**: no `wsh-objects`, no named endpoints, no execution targets. A key line with an `objects:` entry is refused at load there.
- **The conversions** are checked here on valid keys only, with the primitives version the dev dependency installs; browsermesh's own test compares malformed input.
- **A key moved between a pod and a machine** was never tried against a running `wsh-server` or `sshd` by anything here.
