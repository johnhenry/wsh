# API and protocol overview

Features, the glossary, the wire protocol (QMux), the exported API at a glance, and where the specification lives.

Part of the wsh reference. Back to the [README](../../README.md). Every export of every entry point is listed, with its kind, signature and summary, in the [API index](../api/README.md).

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
- **111 message types** -- handshake, channel, gateway, guest sharing, compression negotiation, copilot, policy, authorized-key management, and more. [`spec/message-matrix.md`](../../spec/message-matrix.md) says, for each, whether the JS host, JS client, Rust host and Rust client implement it (generated from the spec and the source; CI fails when it is stale), and [COMPATIBILITY.md](../../COMPATIBILITY.md) is the policy for changing the protocol without breaking a released peer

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
| `MSG` | 111 message type constants (hex opcodes) |
| `CHANNEL_KIND` | Channel types: `pty`, `exec`, `meta`, `file`, `tcp`, `udp`, `job`, `rpc` |
| `AUTH_METHOD` | Auth methods: `pubkey`, `password` |
| `cborEncode` / `cborDecode` / `cborDecodePrefix` / `CborError` | CBOR codec (maps, arrays, strings, ints, bytes, bools, null, floats). The decoder is strict: one canonical item, lengths within the buffer, no tags, indefinite lengths or duplicate keys (see COMPATIBILITY.md rule 7) |
| `frameEncode` / `FrameDecoder` | 4-byte big-endian length-prefixed framing |
| `QMuxConnection` + QMux primitives | QMux stream state machine, error codes, and stream-id helpers for building alternate servers |

## Defined on the wire

Every message of the protocol, in opcode order. A message being defined does not mean a given peer answers it: the four right-hand columns say whether the JS host (`createWshServer`, `createMemoryHost`, `createReverseHost`, the relay), the JS client (`WshClient` and its helpers), the Rust host (`wsh-server`) and the Rust client (`wsh-client` and the `wsh` CLI) name it in code that is neither generated nor a test. `yes` means a handler or a sender exists, not that every field is honoured; [`spec/message-matrix.md`](../../spec/message-matrix.md) explains how the columns are derived, and [COMPATIBILITY.md](../../COMPATIBILITY.md) says what to do about a message a peer does not know. "Sent by" lists the `WshClient` (`client.`) and `WshSession` (`session.`) methods that build the message, so a feature in the list above (guest sharing, compression, copilot, policy, session linking) can be traced to the method that uses it. The builder of each message is exported from `@johnhenry/wsh` ([API index](../api/index.md)). The table is generated by `scripts/api-index.mjs`; `npm run docs:api` rewrites it.

<!-- wire-table:start (generated by scripts/api-index.mjs; do not edit) -->

| Section | Message | Code | Builder | Sent by | JS host | JS client | Rust host | Rust client | What it is |
| --- | --- | --- | --- | --- | :---: | :---: | :---: | :---: | --- |
| handshake | Hello | 0x01 | `hello` | `client.connect()` | yes | yes | yes | yes | First message sent by the client to initiate a connection. |
| handshake | ServerHello | 0x02 | `serverHello` | - | yes | yes | yes | yes | Server response to Hello. |
| handshake | Challenge | 0x03 | `challenge` | - | yes | yes | yes | yes | Sent by the server with a random nonce for the client to sign with its private key (pubkey auth) or as part of password auth. |
| handshake | AuthMethods | 0x04 | `authMethods` | - | - | - | - | - | Sent by the server to advertise which authentication methods are available (pubkey, password, or both). |
| handshake | Auth | 0x05 | `auth` | `client.connect()` | yes | yes | yes | yes | Client authentication response. |
| handshake | AuthOk | 0x06 | `authOk` | - | yes | yes | yes | yes | Sent by the server on successful authentication. |
| handshake | AuthFail | 0x07 | `authFail` | - | yes | yes | yes | yes | Sent by the server when authentication fails. |
| channel | Open | 0x10 | `open` | `client.openSession()` | yes | yes | yes | yes | Request to open a new channel (PTY, exec, meta, or file). |
| channel | OpenOk | 0x11 | `openOk` | - | yes | yes | yes | yes | Sent by the server to confirm a channel was opened successfully. |
| channel | OpenFail | 0x12 | `openFail` | - | yes | yes | yes | yes | Sent by the server when a channel open request fails. |
| channel | SessionData | 0x17 | `sessionData` | - | yes | yes | yes | yes | Bidirectional data frame for sessions that use virtual message-backed transport instead of transport-opened byte streams. |
| channel | Resize | 0x13 | `resize` | `session.resize()` | yes | yes | yes | yes | Sent by the client to resize a PTY channel's terminal dimensions. |
| channel | Signal | 0x14 | `signal` | `session.signal()` | yes | yes | yes | yes | Sent by the client to deliver a signal to the process group associated with a channel (e.g. |
| channel | Exit | 0x15 | `exit` | - | yes | yes | yes | yes | Sent by the server when the process in a channel exits. |
| channel | Close | 0x16 | `close` | `session.close()` | yes | yes | yes | yes | Sent by either side to close a channel and release its resources. |
| transport | Error | 0x20 | `error` | - | yes | yes | yes | yes | Generic error message sent by either side. |
| transport | Ping | 0x21 | `ping` | - | yes | yes | yes | yes | Keepalive ping. |
| transport | Pong | 0x22 | `pong` | - | yes | yes | yes | yes | Keepalive pong. |
| session | Attach | 0x30 | `attach` | `client.attachSession()` | yes | yes | yes | yes | Attach to an existing session. |
| session | Resume | 0x31 | `resume` | `client.resumeSession()` | yes | yes | yes | yes | Resume a session from a specific sequence number. |
| session | Rename | 0x32 | `rename` | - | - | - | yes | - | Rename a session. |
| session | IdleWarning | 0x33 | `idleWarning` | - | - | yes | yes | - | Sent by the server when a session is approaching its idle timeout. |
| session | Shutdown | 0x34 | `shutdown` | - | yes | yes | yes | yes | Sent by the server on graceful shutdown (SIGTERM), to a client that states the feature shutdown-reason. |
| session | Snapshot | 0x35 | `snapshot` | - | - | - | yes | - | EXPERIMENTAL, not yet functional: intended to mark a named position in the session recording for time-travel. |
| session | Presence | 0x36 | `presence` | - | yes | yes | yes | yes | Broadcast to all attached clients when attachments change. |
| session | ControlChanged | 0x37 | `controlChanged` | - | - | yes | yes | - | Broadcast when the controlling client of a session changes. |
| session | Metrics | 0x38 | `metrics` | - | - | yes | yes | - | Server metrics snapshot (CPU, memory, session count, RTT). |
| session | Clipboard | 0x39 | `clipboard` | - | - | yes | yes | - | Clipboard sync message for OSC 52 support. |
| session | RecordingExport | 0x3a | `recordingExport` | - | - | - | yes | - | Request or deliver a session recording export. |
| session | CommandJournal | 0x3b | `commandJournal` | - | - | - | yes | - | Structured shell command history entry with metadata. |
| session | MetricsRequest | 0x3c | `metricsRequest` | `client.requestMetrics()` | - | yes | yes | - | Client request for server metrics. |
| session | SuspendSession | 0x3d | `suspendSession` | `client.suspendSession()` | - | yes | yes | - | Suspend or resume a session's PTY process (SIGSTOP/SIGCONT). |
| session | RestartPty | 0x3e | `restartPty` | `client.restartPty()` | - | yes | yes | - | Restart the PTY shell without killing the session. |
| session | SessionListRequest | 0x3f | `sessionListRequest` | `client.listRemoteSessions()` | yes | yes | yes | yes | Request a list of sessions visible to the authenticated user. |
| session | SessionList | 0x5f | `sessionList` | - | yes | yes | yes | yes | Server response to SessionListRequest. |
| session | Detach | 0x60 | `detach` | `client.detach()` | yes | yes | yes | yes | Detach the current client from a specific session. |
| session | DetachOk | 0x61 | `detachOk` | - | yes | yes | yes | yes | Server acknowledgment for a successful detach operation. |
| session | DetachFail | 0x62 | `detachFail` | - | yes | yes | yes | yes | Server response when detaching from a session fails. |
| mcp | McpDiscover | 0x40 | `mcpDiscover` | `client.discoverTools()` | yes | yes | yes | yes | Request the list of available MCP tools from the server. |
| mcp | McpTools | 0x41 | `mcpTools` | - | yes | yes | yes | yes | Server response to McpDiscover. |
| mcp | McpCall | 0x42 | `mcpCall` | - | yes | yes | yes | yes | Invoke an MCP tool by name with JSON arguments. |
| mcp | McpResult | 0x43 | `mcpResult` | - | yes | yes | yes | yes | Result of an MCP tool invocation. |
| mcp | McpCancel | 0x44 | `mcpCancel` | - | yes | yes | yes | - | Ask the server to stop an in-flight McpCall (the caller aborted). |
| reverse | ReverseRegister | 0x50 | `reverseRegister` | `client.connectReverse()` | yes | yes | yes | yes | Register as a reverse peer so other clients can connect to this client through the server. |
| reverse | ReverseList | 0x51 | `reverseList` | `client.listPeers()` | yes | yes | yes | yes | Request the list of registered reverse peers. |
| reverse | ReversePeers | 0x52 | `reversePeers` | - | yes | yes | yes | yes | Server response to ReverseList. |
| reverse | ReverseConnect | 0x53 | `reverseConnect` | `client.reverseConnect()` | yes | yes | yes | yes | Connect to a registered reverse peer by fingerprint. |
| reverse | ReverseAccept | 0x54 | `reverseAccept` | - | yes | yes | yes | yes | Sent by the target peer after it has created a reverse peer context and is ready to receive channel open requests. |
| reverse | ReverseReject | 0x55 | `reverseReject` | - | yes | yes | yes | yes | Sent by the target peer when it cannot accept a pending reverse connection request. |
| reverse | ReverseClose | 0x57 | `reverseClose` | - | yes | yes | yes | yes | Sent by the relay to a PEER that serves several operators, when one of them leaves (its connection ended, or it was dropped): the peer should end that operator's bridge and clean up what belongs to it (its channels,… |
| reverse | ReverseChallenge | 0x58 | `reverseChallenge` | - | yes | yes | yes | yes | Peer -&gt; operator, between a ReverseConnect and the peer's ReverseAccept/Reject (wsh #117): the peer asks the operator to prove its identity to the PEER, instead of the peer taking the identity the relay stamped on… |
| reverse | ReverseProof | 0x59 | `reverseProof` | `client.reverseConnect()` | yes | yes | yes | yes | Operator -&gt; peer, answering a ReverseChallenge (wsh #117). |
| reverse | RelayForward | 0x56 | `relayForward` | `client.sendRelayControl()` | yes | yes | yes | yes | Wraps a message the relay is forwarding between two peers over an established reverse connection (post-handshake channel/session/ tool traffic -- Open, Close, McpCall, SessionData, etc; see each message's… |
| gateway | OpenTcp | 0x70 | `openTcp` | `client.openTcp()` | yes | yes | yes | yes | Sent by the client to request a TCP connection through the gateway. |
| gateway | OpenUdp | 0x71 | `openUdp` | `client.openUdp()` | yes | yes | yes | yes | Sent by the client to request a UDP socket through the gateway. |
| gateway | ResolveDns | 0x72 | `resolveDns` | - | yes | - | yes | yes | Sent by the client to perform a DNS lookup through the gateway. |
| gateway | GatewayOk | 0x73 | `gatewayOk` | - | yes | yes | yes | yes | Sent by the server to confirm that an OpenTcp or OpenUdp request succeeded. |
| gateway | GatewayFail | 0x74 | `gatewayFail` | - | yes | yes | yes | yes | Sent by the server when a gateway request (OpenTcp, OpenUdp, or ResolveDns) fails. |
| gateway | GatewayClose | 0x75 | `gatewayClose` | - | yes | yes | yes | yes | Sent by either side to close an open gateway channel. |
| gateway | InboundOpen | 0x76 | `inboundOpen` | - | yes | yes | yes | yes | Sent by the server when a new inbound connection arrives on an active listener. |
| gateway | InboundAccept | 0x77 | `inboundAccept` | - | yes | yes | yes | yes | Sent by the client in response to InboundOpen to accept the inbound connection. |
| gateway | InboundReject | 0x78 | `inboundReject` | - | yes | yes | yes | yes | Sent by the client in response to InboundOpen to refuse the inbound connection. |
| gateway | DnsResult | 0x79 | `dnsResult` | - | yes | - | yes | yes | Sent by the server in response to ResolveDns with the resolved addresses. |
| gateway | ListenRequest | 0x7a | `listenRequest` | `client.listenTcp()` | yes | yes | yes | yes | Sent by the client to ask the server to open a listening socket on the given port and bind address. |
| gateway | ListenOk | 0x7b | `listenOk` | - | yes | yes | yes | yes | Sent by the server to confirm that a ListenRequest succeeded. |
| gateway | ListenFail | 0x7c | `listenFail` | - | yes | yes | yes | yes | Sent by the server when a ListenRequest fails, for example because the port is already in use or policy denies the bind. |
| gateway | ListenClose | 0x7d | `listenClose` | `client.listenTcp()`, `client.listenUnix()` | yes | yes | yes | yes | Sent by the client to stop listening on a previously opened listener. |
| gateway | GatewayData | 0x7e | `gatewayData` | - | yes | yes | yes | yes | Bidirectional data relay for an active gateway connection. |
| gateway | GatewayCredit | 0x7f | `gatewayCredit` | `client.openRpc()` | yes | yes | yes | yes | Per-connection flow control for GatewayData (feature "gateway-credit"). |
| gateway | OpenUnix | 0x63 | `openUnix` | `client.openUnix()` | yes | yes | yes | yes | Sent by the client to ask the host to connect to a unix-domain socket at `path` on the HOST's file system (OpenSSH streamlocal, `-L ...:/remote.sock`). |
| gateway | OpenEndpoint | 0x64 | `openEndpoint` | `client.openEndpoint()` | yes | yes | yes | yes | Sent by the client to open the host's NAMED VIRTUAL ENDPOINT `name`: an in-process handler the host's embedder registered (a host with no file system, such as a browser tab, offers these instead of unix sockets). |
| gateway | ListenUnix | 0x65 | `listenUnix` | `client.listenUnix()` | yes | yes | yes | yes | Sent by the client to ask the host to LISTEN on a unix-domain socket at `path` on the host's file system and hand each connection to the client (OpenSSH `-R /remote.sock:...`). |
| guest | GuestInvite | 0x80 | `guestInvite` | `client.inviteGuest()` | - | yes | yes | - | Sent by the session owner to create an ephemeral guest token. |
| guest | GuestJoin | 0x81 | `guestJoin` | `client.joinAsGuest()` | - | yes | yes | - | Sent by a guest to join a session using an ephemeral token. |
| guest | GuestRevoke | 0x82 | `guestRevoke` | `client.revokeGuest()` | - | yes | yes | - | Sent by the session owner to revoke a guest token, used or not. |
| sharing | ShareSession | 0x83 | `shareSession` | `client.shareSession()` | - | yes | yes | - | Sent by the session owner to create a shareable read-only link. |
| sharing | ShareRevoke | 0x84 | `shareRevoke` | `client.revokeShare()` | - | yes | yes | - | Sent by the session owner to revoke an active share link. |
| compression | CompressBegin | 0x85 | `compressBegin` | `client.negotiateCompression()` | - | yes | yes | - | Propose stream compression. |
| compression | CompressAck | 0x86 | `compressAck` | - | - | yes | yes | - | Accept or reject a compression proposal. |
| ratecontrol | RateControl | 0x87 | `rateControl` | `client.setRateControl()` | - | yes | yes | - | Set per-attachment rate limits. |
| ratecontrol | RateWarning | 0x88 | `rateWarning` | - | - | yes | yes | - | Sent by the server when a client is falling behind. |
| linking | SessionLink | 0x89 | `sessionLink` | `client.linkSession()` | - | yes | yes | - | Request a cross-session link (jump host). |
| linking | SessionUnlink | 0x8a | `sessionUnlink` | `client.unlinkSession()` | - | yes | yes | - | Tear down a cross-session link. |
| copilot | CopilotAttach | 0x8b | `copilotAttach` | `client.copilotAttach()` | - | yes | yes | - | Sent by an AI agent to attach as a read-only co-pilot observer. |
| copilot | CopilotSuggest | 0x8c | `copilotSuggest` | `client.copilotSuggest()` | - | yes | yes | - | Sent by the co-pilot to offer a suggestion to the session user. |
| copilot | CopilotDetach | 0x8d | `copilotDetach` | `client.copilotDetach()` | - | yes | yes | - | Sent by either side to end the co-pilot attachment. |
| e2e | KeyExchange | 0x8e | `keyExchange` | `client.initiateE2E()` | yes | yes | yes | yes | Key exchange for establishing a shared secret, X25519 or hybrid X25519+ML-KEM-768. |
| e2e | EncryptedFrame | 0x8f | `encryptedFrame` | - | yes | yes | yes | yes | An encrypted payload carrying virtual-mode session data, once KeyExchange's derived secret is wired to real encryption via WshSession.enableE2E() (see the e2e section note above). |
| echo | EchoAck | 0x90 | `echoAck` | - | - | yes | yes | yes | Sent by the server to confirm that input up to echo_seq has been processed and rendered. |
| echo | EchoState | 0x91 | `echoState` | - | - | yes | yes | yes | Sent by the server with current terminal cursor state so the client can reconcile local predictions with actual state. |
| termsync | TermSync | 0x92 | `termSync` | - | - | yes | yes | yes | Full terminal state synchronization point. |
| termsync | TermDiff | 0x93 | `termDiff` | - | - | yes | yes | yes | Incremental screen diff. |
| scaling | NodeAnnounce | 0x94 | `nodeAnnounce` | - | - | - | yes | - | Sent between cluster nodes to announce presence and load. |
| scaling | NodeRedirect | 0x95 | `nodeRedirect` | - | - | - | yes | - | Sent by a node to redirect a client to a different node. |
| principals | SessionGrant | 0x96 | `sessionGrant` | `client.grantSessionAccess()` | - | yes | yes | - | Grant another principal access to a session. |
| principals | SessionRevoke | 0x97 | `sessionRevoke` | `client.revokeSessionAccess()` | - | yes | yes | - | Revoke a previously granted session access. |
| filechannel | FileOp | 0x98 | `fileOp` | `client.fileOperation()` | yes | yes | yes | yes | Request a file operation (stat, list, read, write, mkdir, remove, rename). |
| filechannel | FileResult | 0x99 | `fileResult` | - | yes | yes | yes | yes | Result of a file operation. |
| filechannel | FileChunk | 0x9a | `fileChunk` | `client.fileOperation()` | yes | yes | yes | yes | Data chunk for file read/write transfers -- the single wire scheme for moving file bytes, replacing the old raw-stream length-prefixed header (WshClient.upload/download) and WshFileTransfer's ad-hoc Open.path/Open.size… |
| keys | AuthorizedKeyAdd | 0x9f | `authorizedKeyAdd` | `client.addAuthorizedKey()` | - | yes | yes | yes | Install a public key into the authenticated user's ~/.wsh/authorized_keys, idempotently (a key already present is left as-is, reported via AuthorizedKeyResult.added = false). |
| keys | AuthorizedKeyResult | 0xa0 | `authorizedKeyResult` | - | - | yes | yes | yes | Result of an AuthorizedKeyAdd request. |
| policy | PolicyEval | 0x9b | `policyEval` | `client.evaluatePolicy()` | - | yes | yes | - | Request policy evaluation for an action. |
| policy | PolicyResult | 0x9c | `policyResult` | - | - | yes | yes | - | Policy evaluation result. |
| policy | PolicyUpdate | 0x9d | `policyUpdate` | `client.updatePolicy()` | - | yes | yes | - | Push a policy update. |
| terminal | TerminalConfig | 0x9e | `terminalConfig` | - | - | - | yes | - | Sent by the client to configure the terminal frontend for a channel. |
| shares | ShareOffer | 0xa8 | `shareOffer` | - | yes | - | - | yes | Sent once by the client after authentication to a host that listed "shares", naming the directories it serves. |
| shares | ShareRequest | 0xa9 | `shareRequest` | - | yes | - | - | yes | Sent by the HOST to ask the client for one file operation on a share. |
| shares | ShareReply | 0xaa | `shareReply` | - | yes | - | - | yes | The client's answer to one ShareRequest. |
| targets | ListTargets | 0xab | `listTargets` | `client.listTargets()` | yes | yes | yes | yes | Sent by the client to a host that listed "targets" to ask which execution targets it may use. |
| targets | TargetList | 0xac | `targetList` | - | yes | yes | - | yes | The host's answer to ListTargets: the targets the caller is allowed on (the host decides what to reveal per key), in the host's order. |
| targets | InputCredit | 0xad | `inputCredit` | - | yes | - | yes | yes | Flow control for the input of a client (feature "input-credit"), sent by the host: the client may send `bytes` more of SessionData on this connection, whatever the channels. |

<!-- wire-table:end -->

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
