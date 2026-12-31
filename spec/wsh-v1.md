# wsh Protocol Specification — wsh-v1

> Auto-generated from `wsh-v1.yaml`. Do not edit.
> Run: `node spec/codegen.mjs` (from the @johnhenry/wsh repo root)

## Table of Contents

1. [Overview](#overview)
2. [Enums](#enums)
3. [Message Types](#message-types)
4. [Message Details](#message-details)
5. [Nested Types](#nested-types)
6. [Crypto Primitives](#crypto-primitives)
7. [Transport Bindings](#transport-bindings)

## Overview

- **Protocol**: wsh
- **Version**: `wsh-v1`
- **Wire format**: CBOR
- **Framing**: length prefixed be32
- **Total message types**: 111

## Enums

### ChannelKind

Type: `string`

| Value |
|-------|
| `pty` |
| `exec` |
| `meta` |
| `file` |
| `tcp` |
| `udp` |
| `job` |
| `rpc` |

### AuthMethod

Type: `string`

| Value |
|-------|
| `pubkey` |
| `password` |

### SessionDataMode

Type: `string`

| Value |
|-------|
| `stream` |
| `virtual` |

### FileEntryType

Type: `string`

| Value |
|-------|
| `file` |
| `directory` |
| `symlink` |
| `device` |
| `pipe` |
| `socket` |

## Message Types

| Code | Name | Category |
|------|------|----------|
| `0x01` | Hello | handshake |
| `0x02` | ServerHello | handshake |
| `0x03` | Challenge | handshake |
| `0x04` | AuthMethods | handshake |
| `0x05` | Auth | handshake |
| `0x06` | AuthOk | handshake |
| `0x07` | AuthFail | handshake |
| `0x10` | Open | channel |
| `0x11` | OpenOk | channel |
| `0x12` | OpenFail | channel |
| `0x13` | Resize | channel |
| `0x14` | Signal | channel |
| `0x15` | Exit | channel |
| `0x16` | Close | channel |
| `0x17` | SessionData | channel |
| `0x20` | Error | transport |
| `0x21` | Ping | transport |
| `0x22` | Pong | transport |
| `0x30` | Attach | session |
| `0x31` | Resume | session |
| `0x32` | Rename | session |
| `0x33` | IdleWarning | session |
| `0x34` | Shutdown | session |
| `0x35` | Snapshot | session |
| `0x36` | Presence | session |
| `0x37` | ControlChanged | session |
| `0x38` | Metrics | session |
| `0x39` | Clipboard | session |
| `0x3a` | RecordingExport | session |
| `0x3b` | CommandJournal | session |
| `0x3c` | MetricsRequest | session |
| `0x3d` | SuspendSession | session |
| `0x3e` | RestartPty | session |
| `0x3f` | SessionListRequest | session |
| `0x40` | McpDiscover | mcp |
| `0x41` | McpTools | mcp |
| `0x42` | McpCall | mcp |
| `0x43` | McpResult | mcp |
| `0x44` | McpCancel | mcp |
| `0x50` | ReverseRegister | reverse |
| `0x51` | ReverseList | reverse |
| `0x52` | ReversePeers | reverse |
| `0x53` | ReverseConnect | reverse |
| `0x54` | ReverseAccept | reverse |
| `0x55` | ReverseReject | reverse |
| `0x56` | RelayForward | reverse |
| `0x57` | ReverseClose | reverse |
| `0x58` | ReverseChallenge | reverse |
| `0x59` | ReverseProof | reverse |
| `0x5f` | SessionList | session |
| `0x60` | Detach | session |
| `0x61` | DetachOk | session |
| `0x62` | DetachFail | session |
| `0x63` | OpenUnix | gateway |
| `0x64` | OpenEndpoint | gateway |
| `0x65` | ListenUnix | gateway |
| `0x70` | OpenTcp | gateway |
| `0x71` | OpenUdp | gateway |
| `0x72` | ResolveDns | gateway |
| `0x73` | GatewayOk | gateway |
| `0x74` | GatewayFail | gateway |
| `0x75` | GatewayClose | gateway |
| `0x76` | InboundOpen | gateway |
| `0x77` | InboundAccept | gateway |
| `0x78` | InboundReject | gateway |
| `0x79` | DnsResult | gateway |
| `0x7a` | ListenRequest | gateway |
| `0x7b` | ListenOk | gateway |
| `0x7c` | ListenFail | gateway |
| `0x7d` | ListenClose | gateway |
| `0x7e` | GatewayData | gateway |
| `0x7f` | GatewayCredit | gateway |
| `0x80` | GuestInvite | guest |
| `0x81` | GuestJoin | guest |
| `0x82` | GuestRevoke | guest |
| `0x83` | ShareSession | sharing |
| `0x84` | ShareRevoke | sharing |
| `0x85` | CompressBegin | compression |
| `0x86` | CompressAck | compression |
| `0x87` | RateControl | ratecontrol |
| `0x88` | RateWarning | ratecontrol |
| `0x89` | SessionLink | linking |
| `0x8a` | SessionUnlink | linking |
| `0x8b` | CopilotAttach | copilot |
| `0x8c` | CopilotSuggest | copilot |
| `0x8d` | CopilotDetach | copilot |
| `0x8e` | KeyExchange | e2e |
| `0x8f` | EncryptedFrame | e2e |
| `0x90` | EchoAck | echo |
| `0x91` | EchoState | echo |
| `0x92` | TermSync | termsync |
| `0x93` | TermDiff | termsync |
| `0x94` | NodeAnnounce | scaling |
| `0x95` | NodeRedirect | scaling |
| `0x96` | SessionGrant | principals |
| `0x97` | SessionRevoke | principals |
| `0x98` | FileOp | filechannel |
| `0x99` | FileResult | filechannel |
| `0x9a` | FileChunk | filechannel |
| `0x9b` | PolicyEval | policy |
| `0x9c` | PolicyResult | policy |
| `0x9d` | PolicyUpdate | policy |
| `0x9e` | TerminalConfig | terminal |
| `0x9f` | AuthorizedKeyAdd | keys |
| `0xa0` | AuthorizedKeyResult | keys |
| `0xa8` | ShareOffer | shares |
| `0xa9` | ShareRequest | shares |
| `0xaa` | ShareReply | shares |
| `0xab` | ListTargets | targets |
| `0xac` | TargetList | targets |
| `0xad` | InputCredit | targets |

## Message Details

### Hello (`0x01`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `version` | `string` | yes | — |
| `username` | `string` | yes | — |
| `features` | `string[]` | no | `[]` |
| `auth_method` | `AuthMethod` | no | — |

### ServerHello (`0x02`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `features` | `string[]` | no | `[]` |
| `fingerprints` | `string[]` | no | `[]` |
| `host_fingerprint` | `string` | no | — |

### Challenge (`0x03`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `nonce` | `bytes` | yes | — |
| `session_id` | `string` | yes | — |

### AuthMethods (`0x04`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `methods` | `AuthMethod[]` | yes | — |

### Auth (`0x05`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `method` | `AuthMethod` | yes | — |
| `signature` | `bytes` | no | — |
| `public_key` | `bytes` | no | — |
| `password` | `string` | no | — |

### AuthOk (`0x06`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `token` | `bytes` | yes | — |
| `ttl` | `u64` | yes | — |

### AuthFail (`0x07`)

Category: **handshake**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `reason` | `string` | yes | — |

### Open (`0x10`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `kind` | `ChannelKind` | yes | — |
| `command` | `string` | no | — |
| `cols` | `u16` | no | — |
| `rows` | `u16` | no | — |
| `env` | `map<string,string>` | no | — |
| `stdio` | `string` | no | — |
| `target` | `string` | no | — |
| `writer_id` | `string` | no | — |

### OpenOk (`0x11`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `stream_ids` | `u32[]` | no | `[]` |
| `data_mode` | `SessionDataMode` | no | `"stream"` |
| `capabilities` | `string[]` | no | `[]` |
| `session_id` | `string` | no | — |
| `token` | `bytes` | no | — |
| `stderr_channel_id` | `u32` | no | — |

### OpenFail (`0x12`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `reason` | `string` | yes | — |

### Resize (`0x13`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `cols` | `u16` | yes | — |
| `rows` | `u16` | yes | — |

### Signal (`0x14`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `signal` | `string` | yes | — |

### Exit (`0x15`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `code` | `i32` | yes | — |

### Close (`0x16`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |

### SessionData (`0x17`)

Category: **channel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `data` | `bytes` | yes | — |

### Error (`0x20`)

Category: **transport**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `code` | `u32` | yes | — |
| `message` | `string` | yes | — |
| `channel_id` | `u32` | no | — |

### Ping (`0x21`)

Category: **transport**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `id` | `u64` | yes | — |

### Pong (`0x22`)

Category: **transport**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `id` | `u64` | yes | — |

### Attach (`0x30`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `token` | `bytes` | no | — |
| `mode` | `string` | no | `"control"` |
| `device_label` | `string` | no | — |
| `writer_id` | `string` | no | — |

### Resume (`0x31`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `token` | `bytes` | yes | — |
| `last_seq` | `u64` | yes | — |
| `writer_id` | `string` | no | — |

### Rename (`0x32`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `name` | `string` | yes | — |

### IdleWarning (`0x33`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `expires_in` | `u64` | yes | — |

### Shutdown (`0x34`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `reason` | `string` | yes | — |
| `retry_after` | `u64` | no | — |

### Snapshot (`0x35`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `label` | `string` | yes | — |

### Presence (`0x36`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `attachments` | `AttachmentInfo[]` | yes | — |

### ControlChanged (`0x37`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `new_controller` | `string` | yes | — |

### Metrics (`0x38`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `cpu` | `f64` | no | — |
| `memory` | `u64` | no | — |
| `sessions` | `u32` | no | — |
| `rtt` | `u64` | no | — |

### Clipboard (`0x39`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `direction` | `string` | yes | — |
| `data` | `string` | yes | — |

### RecordingExport (`0x3a`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `format` | `string` | no | `"jsonl"` |
| `data` | `string` | no | — |

### CommandJournal (`0x3b`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `command` | `string` | yes | — |
| `exit_code` | `i32` | no | — |
| `duration_ms` | `u64` | no | — |
| `cwd` | `string` | no | — |
| `timestamp` | `u64` | yes | — |

### MetricsRequest (`0x3c`)

Category: **session**

> >

*No fields.*

### SuspendSession (`0x3d`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `action` | `string` | yes | — |

### RestartPty (`0x3e`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `command` | `string` | no | — |

### SessionListRequest (`0x3f`)

Category: **session**

> >

*No fields.*

### McpDiscover (`0x40`)

Category: **mcp**

> >

*No fields.*

### McpTools (`0x41`)

Category: **mcp**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `tools` | `McpToolSpec[]` | yes | — |

### McpCall (`0x42`)

Category: **mcp**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `tool` | `string` | yes | — |
| `arguments` | `json` | yes | — |
| `call_id` | `string` | no | — |

### McpResult (`0x43`)

Category: **mcp**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `result` | `json` | yes | — |
| `call_id` | `string` | no | — |

### McpCancel (`0x44`)

Category: **mcp**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `call_id` | `string` | yes | — |

### ReverseRegister (`0x50`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `username` | `string` | yes | — |
| `capabilities` | `string[]` | no | `[]` |
| `peer_type` | `string` | no | `"host"` |
| `shell_backend` | `string` | no | `"pty"` |
| `supports_attach` | `bool` | no | `false` |
| `supports_replay` | `bool` | no | `false` |
| `supports_echo` | `bool` | no | `false` |
| `supports_term_sync` | `bool` | no | `false` |
| `public_key` | `bytes` | yes | — |
| `seq` | `u64` | yes | — |
| `record_signature` | `bytes` | yes | — |

### ReverseList (`0x51`)

Category: **reverse**

> >

*No fields.*

### ReversePeers (`0x52`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `peers` | `PeerInfo[]` | yes | — |

### ReverseConnect (`0x53`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_fingerprint` | `string` | yes | — |
| `username` | `string` | yes | — |
| `from_fingerprint` | `string` | yes | — |
| `features` | `string[]` | no | — |

### ReverseAccept (`0x54`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_fingerprint` | `string` | yes | — |
| `username` | `string` | yes | — |
| `capabilities` | `string[]` | no | `[]` |
| `peer_type` | `string` | no | `"host"` |
| `shell_backend` | `string` | no | `"pty"` |
| `supports_attach` | `bool` | no | `false` |
| `supports_replay` | `bool` | no | `false` |
| `supports_echo` | `bool` | no | `false` |
| `supports_term_sync` | `bool` | no | `false` |
| `features` | `string[]` | no | — |

### ReverseReject (`0x55`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_fingerprint` | `string` | yes | — |
| `username` | `string` | yes | — |
| `reason` | `string` | yes | — |

### RelayForward (`0x56`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `from_fingerprint` | `string` | yes | — |
| `inner` | `bytes` | yes | — |
| `to_fingerprint` | `string` | no | — |

### ReverseClose (`0x57`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_fingerprint` | `string` | yes | — |
| `reason` | `string` | no | — |

### ReverseChallenge (`0x58`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_fingerprint` | `string` | yes | — |
| `public_key` | `bytes` | yes | — |
| `operator_fingerprint` | `string` | yes | — |
| `nonce` | `bytes` | yes | — |
| `session_id` | `string` | yes | — |
| `signature` | `bytes` | yes | — |

### ReverseProof (`0x59`)

Category: **reverse**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_fingerprint` | `string` | yes | — |
| `public_key` | `bytes` | yes | — |
| `username` | `string` | yes | — |
| `nonce` | `bytes` | yes | — |
| `session_id` | `string` | yes | — |
| `signature` | `bytes` | yes | — |
| `from_fingerprint` | `string` | no | — |

### SessionList (`0x5f`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `sessions` | `SessionSummary[]` | yes | — |

### Detach (`0x60`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |

### DetachOk (`0x61`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |

### DetachFail (`0x62`)

Category: **session**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `reason` | `string` | yes | — |

### OpenUnix (`0x63`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `path` | `string` | yes | — |

### OpenEndpoint (`0x64`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `name` | `string` | yes | — |
| `target` | `string` | no | — |

### ListenUnix (`0x65`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `listener_id` | `u32` | yes | — |
| `path` | `string` | yes | — |
| `replace` | `bool` | no | — |

### OpenTcp (`0x70`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `host` | `string` | yes | — |
| `port` | `u16` | yes | — |

### OpenUdp (`0x71`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `host` | `string` | yes | — |
| `port` | `u16` | yes | — |

### ResolveDns (`0x72`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `name` | `string` | yes | — |
| `record_type` | `string` | no | `"A"` |

### GatewayOk (`0x73`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `resolved_addr` | `string` | no | — |

### GatewayFail (`0x74`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `code` | `u32` | yes | — |
| `message` | `string` | yes | — |

### GatewayClose (`0x75`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `reason` | `string` | no | — |

### InboundOpen (`0x76`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `listener_id` | `u32` | yes | — |
| `channel_id` | `u32` | yes | — |
| `peer_addr` | `string` | yes | — |
| `peer_port` | `u16` | yes | — |

### InboundAccept (`0x77`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `gateway_id` | `u32` | no | — |

### InboundReject (`0x78`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `reason` | `string` | no | — |

### DnsResult (`0x79`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `addresses` | `string[]` | yes | — |
| `ttl` | `u32` | no | — |

### ListenRequest (`0x7a`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `listener_id` | `u32` | yes | — |
| `port` | `u16` | yes | — |
| `bind_addr` | `string` | no | `"0.0.0.0"` |

### ListenOk (`0x7b`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `listener_id` | `u32` | yes | — |
| `actual_port` | `u16` | yes | — |

### ListenFail (`0x7c`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `listener_id` | `u32` | yes | — |
| `reason` | `string` | yes | — |

### ListenClose (`0x7d`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `listener_id` | `u32` | yes | — |
| `reason` | `string` | no | — |

### GatewayData (`0x7e`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `data` | `bytes` | yes | — |

### GatewayCredit (`0x7f`)

Category: **gateway**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `gateway_id` | `u32` | yes | — |
| `bytes` | `u32` | yes | — |

### GuestInvite (`0x80`)

Category: **guest**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `ttl` | `u64` | yes | — |
| `permissions` | `string[]` | no | `["read"]` |

### GuestJoin (`0x81`)

Category: **guest**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `token` | `string` | yes | — |
| `device_label` | `string` | no | — |

### GuestRevoke (`0x82`)

Category: **guest**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `token` | `string` | yes | — |
| `reason` | `string` | no | — |

### ShareSession (`0x83`)

Category: **sharing**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `mode` | `string` | no | `"read"` |
| `ttl` | `u64` | yes | — |

### ShareRevoke (`0x84`)

Category: **sharing**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `share_id` | `string` | yes | — |
| `reason` | `string` | no | — |

### CompressBegin (`0x85`)

Category: **compression**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `algorithm` | `string` | yes | — |
| `level` | `u32` | no | `3` |

### CompressAck (`0x86`)

Category: **compression**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `algorithm` | `string` | yes | — |
| `accepted` | `bool` | yes | — |

### RateControl (`0x87`)

Category: **ratecontrol**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `max_bytes_per_sec` | `u64` | yes | — |
| `policy` | `string` | no | `"pause"` |

### RateWarning (`0x88`)

Category: **ratecontrol**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `queued_bytes` | `u64` | yes | — |
| `action` | `string` | yes | — |

### SessionLink (`0x89`)

Category: **linking**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `source_session` | `string` | yes | — |
| `target_host` | `string` | yes | — |
| `target_port` | `u16` | yes | — |
| `target_user` | `string` | no | — |

### SessionUnlink (`0x8a`)

Category: **linking**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `link_id` | `string` | yes | — |
| `reason` | `string` | no | — |

### CopilotAttach (`0x8b`)

Category: **copilot**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `model` | `string` | yes | — |
| `context_window` | `u64` | no | — |

### CopilotSuggest (`0x8c`)

Category: **copilot**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `suggestion` | `string` | yes | — |
| `confidence` | `f64` | no | — |

### CopilotDetach (`0x8d`)

Category: **copilot**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `reason` | `string` | no | — |

### KeyExchange (`0x8e`)

Category: **e2e**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `algorithm` | `string` | yes | — |
| `public_key` | `bytes` | no | — |
| `session_id` | `string` | yes | — |
| `kem_public_key` | `bytes` | no | — |
| `kem_ciphertext` | `bytes` | no | — |
| `signature` | `bytes` | no | — |

### EncryptedFrame (`0x8f`)

Category: **e2e**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `nonce` | `bytes` | yes | — |
| `ciphertext` | `bytes` | yes | — |
| `session_id` | `string` | yes | — |

### EchoAck (`0x90`)

Category: **echo**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `echo_seq` | `u64` | yes | — |

### EchoState (`0x91`)

Category: **echo**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `echo_seq` | `u64` | yes | — |
| `cursor_x` | `u16` | yes | — |
| `cursor_y` | `u16` | yes | — |
| `pending` | `u32` | yes | — |

### TermSync (`0x92`)

Category: **termsync**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `frame_seq` | `u64` | yes | — |
| `state_hash` | `bytes` | yes | — |

### TermDiff (`0x93`)

Category: **termsync**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `frame_seq` | `u64` | yes | — |
| `base_seq` | `u64` | yes | — |
| `patch` | `bytes` | yes | — |

### NodeAnnounce (`0x94`)

Category: **scaling**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `node_id` | `string` | yes | — |
| `endpoint` | `string` | yes | — |
| `load` | `f64` | yes | — |
| `capacity` | `u32` | yes | — |

### NodeRedirect (`0x95`)

Category: **scaling**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `target_node` | `string` | yes | — |
| `target_endpoint` | `string` | yes | — |
| `session_id` | `string` | yes | — |
| `reason` | `string` | no | — |

### SessionGrant (`0x96`)

Category: **principals**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `principal` | `string` | yes | — |
| `permissions` | `string[]` | no | `["read"]` |

### SessionRevoke (`0x97`)

Category: **principals**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `principal` | `string` | yes | — |
| `reason` | `string` | no | — |

### FileOp (`0x98`)

Category: **filechannel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `op` | `string` | yes | — |
| `path` | `string` | yes | — |
| `offset` | `u64` | no | — |
| `length` | `u64` | no | — |
| `target` | `string` | no | — |

### FileResult (`0x99`)

Category: **filechannel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `success` | `bool` | yes | — |
| `metadata` | `json` | no | `{}` |
| `entries` | `FileEntry[]` | no | `[]` |
| `error_message` | `string` | no | — |

### FileChunk (`0x9a`)

Category: **filechannel**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `offset` | `u64` | yes | — |
| `data` | `bytes` | yes | — |
| `is_final` | `bool` | yes | — |
| `total_size` | `u64` | yes | — |

### PolicyEval (`0x9b`)

Category: **policy**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `request_id` | `string` | yes | — |
| `action` | `string` | yes | — |
| `principal` | `string` | yes | — |
| `context` | `json` | no | `{}` |

### PolicyResult (`0x9c`)

Category: **policy**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `request_id` | `string` | yes | — |
| `allowed` | `bool` | yes | — |
| `reason` | `string` | no | — |

### PolicyUpdate (`0x9d`)

Category: **policy**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `policy_id` | `string` | yes | — |
| `rules` | `json` | yes | — |
| `version` | `u64` | yes | — |

### TerminalConfig (`0x9e`)

Category: **terminal**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `channel_id` | `u32` | yes | — |
| `frontend` | `string` | yes | — |
| `options` | `json` | no | `{}` |

### AuthorizedKeyAdd (`0x9f`)

Category: **keys**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `public_key` | `bytes` | yes | — |
| `comment` | `string` | no | — |

### AuthorizedKeyResult (`0xa0`)

Category: **keys**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `success` | `bool` | yes | — |
| `added` | `bool` | no | `false` |
| `error_message` | `string` | no | — |

### ShareOffer (`0xa8`)

Category: **shares**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `shares` | `string[]` | yes | — |
| `writable` | `string[]` | no | `[]` |
| `max_inflight` | `u32` | yes | — |
| `max_bytes` | `u32` | yes | — |
| `paths` | `string[]` | no | — |

### ShareRequest (`0xa9`)

Category: **shares**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `request_id` | `u32` | yes | — |
| `share` | `string` | yes | — |
| `op` | `string` | yes | — |
| `path` | `string` | no | — |
| `to` | `string` | no | — |
| `handle` | `u32` | no | — |
| `offset` | `u64` | no | — |
| `length` | `u32` | no | — |
| `mode` | `u32` | no | — |
| `flags` | `string[]` | no | `[]` |
| `cursor` | `string` | no | — |
| `attr` | `json` | no | `{}` |
| `data` | `bytes` | no | — |

### ShareReply (`0xaa`)

Category: **shares**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `request_id` | `u32` | yes | — |
| `ok` | `bool` | yes | — |
| `errno` | `string` | no | — |
| `message` | `string` | no | — |
| `attr` | `json` | no | `{}` |
| `entries` | `json` | no | `[]` |
| `cursor` | `string` | no | — |
| `handle` | `u32` | no | — |
| `data` | `bytes` | no | — |
| `eof` | `bool` | no | — |
| `written` | `u32` | no | — |
| `target` | `string` | no | — |

### ListTargets (`0xab`)

Category: **targets**

> >

*No fields.*

### TargetList (`0xac`)

Category: **targets**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `targets` | `TargetInfo[]` | yes | — |

### InputCredit (`0xad`)

Category: **targets**

> >

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `bytes` | `u32` | yes | — |

## Nested Types

### TargetInfo

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `name` | `string` | yes | — |
| `description` | `string` | no | — |
| `capabilities` | `string[]` | no | `[]` |

### FileEntry

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `name` | `string` | yes | — |
| `size` | `u64` | yes | — |
| `modified` | `u64` | yes | — |
| `type` | `FileEntryType` | yes | — |
| `symlink_target` | `string` | no | — |

### AttachmentInfo

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `mode` | `string` | yes | — |
| `username` | `string` | no | — |
| `channel_id` | `u32` | no | — |
| `seq` | `u64` | no | — |
| `input_seq` | `u64` | no | — |

### PeerInfo

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `fingerprint` | `string` | yes | — |
| `fingerprint_short` | `string` | yes | — |
| `username` | `string` | yes | — |
| `capabilities` | `string[]` | no | `[]` |
| `peer_type` | `string` | no | `"host"` |
| `shell_backend` | `string` | no | `"pty"` |
| `source` | `string` | no | `"wsh-relay"` |
| `supports_attach` | `bool` | no | `false` |
| `supports_replay` | `bool` | no | `false` |
| `supports_echo` | `bool` | no | `false` |
| `supports_term_sync` | `bool` | no | `false` |
| `last_seen` | `u64` | no | — |
| `public_key` | `bytes` | no | — |
| `seq` | `u64` | no | — |
| `record_signature` | `bytes` | no | — |

### McpToolSpec

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `name` | `string` | yes | — |
| `description` | `string` | yes | — |
| `parameters` | `json` | no | `{}` |

### SessionSummary

| Field | Type | Required | Default |
|-------|------|----------|---------|
| `session_id` | `string` | yes | — |
| `name` | `string` | no | — |
| `username` | `string` | yes | — |
| `fingerprint_short` | `string` | yes | — |
| `created_at_secs` | `u64` | yes | — |
| `idle_secs` | `u64` | yes | — |
| `attached_count` | `u32` | yes | — |

## Crypto Primitives

### Auth Transcript

- **Algorithm**: SHA-256
- **Formula**: `SHA-256(PROTOCOL_VERSION || " " || lp(username) || lp(session_id) || nonce)`
- **Note**: lp() is a 4-byte big-endian length prefix, applied to username and session_id since both are variable-length strings that would otherwise be ambiguous when concatenated. username binds the transcript to a specific identity so a signature can't be replayed under a different username. channelBinding can be appended but defaults to empty (no server host-identity binding exists in the protocol yet).

### Fingerprint

- **Algorithm**: SHA-256
- **Input**: raw_ed25519_public_key_32_bytes
- **Output**: hex_encoded_64_chars

### Session Token

- **Format**: `[8B expiry_be][32B HMAC-SHA256(secret, session_id || expiry)]`
- **Total bytes**: 40

### Key Type: Ed25519

- **SSH wire format**: `[4B len]["ssh-ed25519"][4B len][32B raw_key]`

## Transport Bindings

### WebTransport

QUIC streams as channels. 1 bidi = control. Per channel: 1 bidi + optional uni.

### WebSocket

- **Framing**: `[1B frame_type][4B stream_id][payload]`
- **control frame type**: `0x01`
- **data frame type**: `0x02`
- **open_stream frame type**: `0x03`
- **close_stream frame type**: `0x04`

Stream 0 carries length-prefixed CBOR control messages (frameEncode/FrameDecoder); other stream IDs carry raw data bytes with no extra framing. See src/transport-ws.mjs for the reference implementation.
