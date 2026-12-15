# API and protocol overview

Features, the glossary, the wire protocol (QMux), the exported API at a glance, and where the specification lives.

Part of the wsh reference. Back to the [README](../../README.md).

## Features

- **Ed25519 authentication** -- challenge-response via Web Crypto API with a transcript binding username and session id, SSH key format support
- **Dual transport** -- WebTransport (native streams) and WebSocket (QMux-multiplexed streams) with identical API
- **Self-signed certificate pinning** -- `serverCertificateHashes` on the WebTransport path, so page JavaScript can reach a server whose certificate no certificate authority signed
- **CBOR encoding** -- compact binary wire format with length-prefixed framing
- **Session management** -- open, attach, resume, detach, rename PTY/exec sessions, with session-scoped resume tokens and per-principal access grants
- **Reverse mode** -- register as a peer (via a signed peer record) and accept incoming connections through a relay
- **File transfer** -- scp-like upload/download as `FileChunk` control messages in 64KB chunks
- **MCP bridge** -- discover and invoke remote MCP tools through the control channel
- **Session recording** -- own JSON schema (asciicast-v2-shaped, not a playable asciicast file -- see note below) recording and playback with seek/pause/resume
- **Key management** -- IndexedDB storage with OPFS encrypted backup (PBKDF2 + AES-256-GCM)
- **110 message types** -- handshake, channel, gateway, guest sharing, compression negotiation, copilot, policy, authorized-key management, and more. [`spec/message-matrix.md`](../../spec/message-matrix.md) says, for each, whether the JS host, JS client, Rust host and Rust client implement it (generated from the spec and the source; CI fails when it is stale), and [COMPATIBILITY.md](../../COMPATIBILITY.md) is the policy for changing the protocol without breaking a released peer

> **Session recording is asciicast-v2-shaped, but not an asciicast file.**
> The JS `SessionRecorder.toJSON()` export borrows asciicast v2's vocabulary --
> `version: 2`, `width`, `height`, `timestamp`, `env`, and events as
> `[seconds, "o" | "i" | "r", data]` -- so it is easy to convert, but it is not
> something `asciinema play` can read as-is:
>
> - it is **one JSON document** with an `events` array; asciicast v2 is
>   newline-delimited JSON (a header line, then one event per line);
> - the header carries wsh's own `sessionId`, and `width`/`height` follow the
>   latest resize rather than the size at the start;
> - session lifecycle events (`open`, `exit`) use codes asciicast v2 does not
>   define (the Rust recorder also has `Start`/`Exit`/`Snapshot`, and uses a
>   different, incompatible schema from the JS one);
> - `RecordingExport`'s `format: "asciicast"` option is accepted on the wire but
>   not implemented server-side -- it returns the same custom JSONL as
>   `format: "jsonl"`.
>
> To play a JS recording in asciinema, write the header and the `o`/`i`/`r`
> events out as lines (lossy: lifecycle events are dropped):
>
> ```js
> const { version, width, height, timestamp, env, events } = recorder.toJSON();
> const cast = [JSON.stringify({ version, width, height, timestamp, env }),
>   ...events.filter((e) => 'oir'.includes(e[1])).map((e) => JSON.stringify(e))].join('\n') + '\n';
> // write `cast` to session.cast, then: asciinema play session.cast
> ```
>
> A first-class `.cast` exporter is not provided; the conversion above is the
> supported path (it is covered by `test/recording-format.test.mjs`).

## Wire Protocol: QMux

Over WebSocket, wsh multiplexes streams with QMux (draft-ietf-quic-qmux-02):
QUIC-v1 frames -- RFC 9000 varints, STREAM, RESET_STREAM, STOP_SENDING,
MAX_DATA/MAX_STREAM_DATA/MAX_STREAMS, CONNECTION_CLOSE, DATAGRAM, plus
RESET_STREAM_AT from draft-ietf-quic-reliable-stream-reset -- carried in
self-delimiting Records over the ordered, reliable WebSocket byte stream.
The control channel is QMux stream 0, and every stream gets QUIC-style
windowed flow control, so a slow consumer exerts real backpressure.
`QMuxConnection` and the frame codec primitives are exported so alternate
server implementations can speak the same framing.

## API Overview

### Core Classes

| Class | Description |
|-------|-------------|
| `WshClient` | Full lifecycle client: connect, auth, sessions, reverse mode, MCP |
| `WshSession` | Single PTY or exec channel with read/write/resize/signal |
| `WshTransport` | Abstract transport base class |
| `WebTransportTransport` | WebTransport implementation (native streams); takes `serverCertificateHashes` and other `WebTransport` options |
| `WebSocketTransport` | WebSocket implementation (multiplexed virtual streams) |

### Utilities

| Class / Function | Description |
|------------------|-------------|
| `WshKeyStore` | Ed25519 key management via IndexedDB + OPFS encrypted backup |
| `WshFileTransfer` | File upload/download over dedicated streams |
| `WshMcpBridge` | Remote MCP tool discovery and invocation |
| `RpcChannel` / `RpcError` | Typed RPC channel (JSON-RPC 2.0 over a CBOR sequence): `client.openRpc(protocol)`; `RPC_FEATURE`, `RPC_VIRTUAL_FEATURE`, `rpcProtocolFeature(name)`, `RPC_ERROR`, `CborSequenceDecoder` |
| `mcpClientTransport()` / `mcpServerAdapter()` (`/server`) | MCP SDK `Transport` over an `rpc` channel |
| `SessionRecorder` | Record PTY I/O with timestamps (asciicast-v2-shaped JSON; convert to play in asciinema, see the note under Session recording) |
| `SessionPlayer` | Replay recordings with original timing |
| `generateKeyPair()` | Create Ed25519 key pair via Web Crypto |
| `sign(privateKey, message)` / `verify(publicKey, signature, message)` | Raw Ed25519 sign / verify. This positional order (WebCrypto's) is the one canonical form across wsh, raijin and browsermesh |
| `signChallenge()` | Build transcript + sign for auth handshake |
| `signPeerRecord()` / `verifyPeerRecord()` | Sign / verify reverse-mode peer records |
| `fingerprint()` | SHA-256 hex fingerprint of a public key |
| `podId()` / `fingerprintToPodId()` / `podIdToFingerprint()` | The same SHA-256 as base64url, the BrowserMesh pod ID: `await podId(raw) === await derivePodId(cryptoKey)` (`@johnhenry/browsermesh-primitives`) for the same Ed25519 key, so one key carries both the wsh fingerprint and the mesh identity. The two converters are pure re-encodings between the two forms |
| `parseCertificateHash()` | Decode a certificate digest from hex / base64 / bytes |
| `normalizeWebTransportOptions()` | Build a `WebTransportOptions` dictionary from loose input |

### Protocol

| Export | Description |
|--------|-------------|
| `MSG` | 110 message type constants (hex opcodes) |
| `CHANNEL_KIND` | Channel types: `pty`, `exec`, `meta`, `file`, `tcp`, `udp`, `job`, `rpc` |
| `AUTH_METHOD` | Auth methods: `pubkey`, `password` |
| `cborEncode` / `cborDecode` / `cborDecodePrefix` / `CborError` | CBOR codec (maps, arrays, strings, ints, bytes, bools, null, floats). The decoder is strict: one canonical item, lengths within the buffer, no tags, indefinite lengths or duplicate keys (see COMPATIBILITY.md rule 7) |
| `frameEncode` / `FrameDecoder` | 4-byte big-endian length-prefixed framing |
| `QMuxConnection` + QMux primitives | QMux stream state machine, error codes, and stream-id helpers for building alternate servers |

## Protocol Specification

The `spec/` directory contains the protocol definition:

- `wsh-v1.yaml` -- machine-readable protocol schema
- `wsh-v1.md` -- human-readable protocol specification
- `codegen.mjs` -- generates `messages.gen.mjs` from the YAML spec

## Glossary

The terms wsh uses, and the browsermesh terms it shares. browsermesh's own glossary is
[`docs/concepts.md`](https://github.com/johnhenry/browsermesh/blob/main/docs/concepts.md). The spellings are `wsh`, `browsermesh`,
`Wisp`, `pod id` and `WebMCP`.

**Host.** The wsh side that accepts logins and serves sessions: `createWshServer` (Node, [Node server](server.md#node-server)),
`createMemoryHost` and `createPageHost` (a page or Worker, [Hosts](hosts.md)), `createReverseHost` (dials out to a relay), and the Rust
`wsh-server` ([Rust implementation](rust.md)). Older text calls the same thing a server.

**Client.** The side that logs in to a host and asks for work: `WshClient` and the Rust `wsh` command ([Client guide](client.md)).

**Session.** What a login opens and keeps: a PTY or an exec, with a session id and a resume token. A session can be detached and
attached again ([Attach and Resume](client.md#attach-and-resume)), so it can outlive the connection it started on.

**Channel.** One stream in a connection, with a kind from `CHANNEL_KIND` (`pty`, `exec`, `meta`, `file`, `tcp`, `udp`, `job`, `rpc`).
The control channel is stream 0.

**Sealed session.** A session whose frames after login travel encrypted and authenticated end to end, under keys from a signed key
exchange, so a relay or a hop cannot read or change them (see [Relay and reverse mode](relay.md) and the [Security model](security.md)).

**Relay.** A process that passes a connection between two parties that cannot reach each other, such as an operator and a reverse
host ([Relay and reverse mode](relay.md)).

**Pipe relay.** The relay that only pairs two connections by an id and copies bytes, with no keys and no login
(`@johnhenry/wsh/pipe-relay`). The two parties run the ordinary handshake end to end through it.

**Reverse host.** A host that dials out to a relay and waits there, so that something behind a firewall or in a page can be reached.

**Operator.** The client that reaches a reverse host through a relay. Operator proof is how it shows the host which key it holds.

**Gateway.** The host's network egress offered to the client: TCP, UDP and DNS from the host, reverse tunnels and Unix-domain
sockets, under a policy the host's owner writes ([Gateway](gateway.md)).

**Endpoint.** A named stream the host exposes on a session (a Unix-domain socket or a named service), reached by name rather than by
address. browsermesh's wsh link carries the mesh's frames over one endpoint called `mesh`.

**Fingerprint and pod id.** The same SHA-256 of a raw Ed25519 public key, written two ways: the wsh fingerprint is hex, the
browsermesh pod id is base64url. `podIdToFingerprint` and `fingerprintToPodId` convert between them (`@johnhenry/wsh/identity`).

**Capability.** What a key may do on a host, written on its `authorized_keys` line (`capabilities="..."`) and evaluated by
`permits()` from `@johnhenry/wsh/capabilities` (see [Node server](server.md)). The mesh's scopes are a different notation that
overlaps on a few forms; [`spec/capabilities.md`](../../spec/capabilities.md) is the wsh side.

**Browsermesh terms.** These are browsermesh's, defined in its
[`docs/concepts.md`](https://github.com/johnhenry/browsermesh/blob/main/docs/concepts.md); wsh meets them at the points in
[wsh and browsermesh](browsermesh.md):

- **Pod.** One execution context with an identity that can be addressed: a window, a worker, a Node process.
- **Link.** An established connection between two mesh nodes; the wsh link is one wsh session carrying the mesh's frames.
- **Mesh node.** A pod plus a registry, transports, discovery and services.
- **Registry.** The table of peers and their grants that a node keeps.
- **Scope.** One permission, written `<namespace>:<resource>:<action>`.
- **Grant.** A scope given to a peer by the holder of the resource.
- **Protocol channel.** The small interface (`send`, `request`, `notify`) that layered protocols such as remote objects and WebMCP
  tools are written against, and which `@johnhenry/wsh/duplex` can carry.
- **Realm.** A signed description of one mesh and who may be in it. Not the JavaScript realm in "a host in this realm".
- **Hosted pod.** A pod that runs outside a browser and is started and controlled by a pod host.
