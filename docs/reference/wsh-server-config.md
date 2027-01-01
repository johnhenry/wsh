# `wsh-server` configuration reference

Every key of the `wsh-server` config file, with its type, default and section. Part of the wsh reference; back to the
[README](../../README.md). The command-line options are in the [Rust command-line reference](rust-cli.md#wsh-server); how to
run the server is in [Rust implementation](rust.md).

The file is TOML. It is read from `--config` (default `~/.wsh/config.toml`); if that file does not exist the server starts
with the defaults below and says so in its log. A file that exists but is not valid TOML stops start-up. A leading `~` in a
path is expanded to the home directory. Every section and every key is optional.

```toml
[server]
max_sessions = 50
host_key = "~/.wsh/host_key.pem"

[auth]
allow_pubkey = true

[gateway]
enabled = false
```

Command-line options override the file for the seven `[server]` keys they name: `--port`, `--bind`, `--cert`, `--key`,
`--max-sessions`, `--session-ttl` and `--idle-timeout`. `--enable-relay` has no key in the file. The listen port is
`--port` when given, else `[server] port`, else 4422 (up to `rust-v0.33.0` the file's `port` was never used).

Values the server checks at start-up (it refuses to start, naming the key): `[server] require_channel_binding` and
`seal_session` other than `"off"` need `host_key`; `[server] bind` and `[gateway] reverse_bind_addr` must each be an IP address;
`max_buffered_bytes` at least 262144 and `max_client_buffered_bytes` at least `max_buffered_bytes`; `udp_idle_secs`,
`reverse_max_connections_per_listener` and `reverse_backlog` at least 1; `udp_oversize` one of `"reliable"` and `"drop"`;
`[relay] max_operators_per_peer` between 1 and 64.

Unknown keys are ignored, so a misspelled key leaves the default in force.

## `[server]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `port` | integer | `4422` | Listen port. `--port` overrides it. |
| `bind` | string (IP address) | unset: every address, IPv6 and IPv4 | The address to listen on, for WebSocket (TCP) and WebTransport (UDP). See [the address to listen on](#the-address-to-listen-on). `--bind` overrides it. |
| `cert` | string (path) | `"~/.wsh/cert.pem"` | TLS certificate, PEM. `--cert` overrides when given. |
| `key` | string (path) | `"~/.wsh/key.pem"` | TLS private key, PEM. `--key` overrides when given. |
| `max_sessions` | integer | `100` | Concurrent authenticated sessions. `--max-sessions` overrides. |
| `session_ttl` | integer (seconds) | `86400` | Session token lifetime. `--session-ttl` overrides. |
| `idle_timeout` | integer (seconds) | `3600` | Idle time before a session is reaped. `--idle-timeout` overrides. |
| `client_env` | `true`, `false` or array of strings | unset: `TERM`, `COLORTERM`, `LANG`, `LANGUAGE`, `LC_*` | Which environment variables a client may set for what it runs (`Open.env`). `true`: every variable (the server logs a warning: `PATH` and `LD_PRELOAD` included). `false`: none. An array: exactly those names, where a trailing `*` makes a prefix. Entries must be non-empty. |
| `host_key` | string (path) | unset | The server's own Ed25519 identity (PKCS#8 PEM, the file format the Node host reads); created with mode 0600 on first start. Unset: no host key, the server sends no `host_fingerprint` and proves nothing. Turning it on makes new clients verify and pin the host; a client that pinned the old guess will report the host key as changed. |
| `require_channel_binding` | boolean | `false` | Accept a login only if the client's signature is bound to this connection. Needs `host_key`. A released client that cannot bind is refused: turn this on only when every client is new enough. |
| `seal_session` | `"off"`, `"offer"` or `"require"` | `"off"` | Seal a WebSocket session end to end. `"offer"`: a client that asks (`wsh --sealed`, `connect({ sealSession: true })`) gets a sealed session, any other is served as before. `"require"`: nothing is served on a session that is not sealed (no password login, no WebTransport, no relay tunnels). Needs `host_key`. Typed rpc channels are not offered while this is on. |
| `seal_timeout_secs` | integer (seconds) | `30` | With `seal_session = "require"`: how long after a login the session may stay unsealed. At the deadline the server sends an `Error` and closes the connection. `0`: no deadline. No effect where sealing is not required. |
| `login_timeout_secs` | integer (seconds) | `60` | How long a connection may take, from accept, to complete its login (TLS and WebSocket handshakes, `Hello`, `Auth`). At the deadline the server sends an `AuthFail` and closes. `0`: no deadline. |

### The address to listen on

| `bind` | Clients come in over |
|---|---|
| unset | IPv6 and IPv4, on every address of the host. IPv4 only where the system has no IPv6; the log says so. |
| `"0.0.0.0"` | IPv4 only, on every address |
| `"::"` | IPv6 only, on every address |
| `"127.0.0.1"`, `"::1"`, `"192.0.2.7"`, ... | that address only |

An address is never widened. A host behind NAT can often be reached directly over IPv6, without a port forward: keep the port closed in its
firewall, or set `bind`, if it is not meant to be reached from outside. Up to `rust-v0.44.0` the server listened on IPv4 only, as with `"0.0.0.0"`.

An IPv4 client is shown and counted by its IPv4 address. The limit of logins, 5 in a minute, is for one IPv4 address, or for one IPv6
network (`/64`), because a single machine can use every address in that. A NAT64
(`64:ff9b::/96`) or 6to4 address counts as the IPv4 address it carries.
So everybody in one `/64` shares the limit, which can be all devices of a private network such as a VPN. There is no setting for it; devices that
connect over IPv4, each with an address of its own, are counted one by one. The listeners that clients ask for (`-R`) are not affected:
they have `[gateway] reverse_bind_addr`.

## `[auth]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `allow_pubkey` | boolean | `true` | Accept public-key login. |
| `allow_password` | boolean | `false` | Accept password login at all. With no usable `password_hashes` the server warns that nobody can log in with a password. |
| `allow_legacy_sha256` | boolean | `false` | Accept old unsalted `sha256:<hex>` entries in `password_hashes`. Without it those entries are refused (logged at start-up) and the user cannot log in; with it each logs a deprecation warning at every start-up. |
| `password_hashes` | table of string to string | empty | Username to Argon2id hash in PHC format, each with its own salt. Make one with `printf '%s' "$PASSWORD" \| wsh-server --hash-password`. Entries that cannot be parsed are logged and left out. |

```toml
[auth]
allow_password = true

[auth.password_hashes]
alice = "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>"
```

## `[gateway]`

The gateway lets an authenticated client open connections from the machine the server runs on (TCP, UDP, DNS, unix
sockets, reverse listeners). All of it is off by default. With `enabled = false` and other gateway keys set, the server
warns that the gateway stays off. See [Gateway](gateway.md) for the model.

### Switch, destinations and connection limits

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `false` | Master switch. Off: every gateway message (`OpenTcp`, `OpenUdp`, `ResolveDns`, `ListenRequest`) is refused with error code 5 (`GATEWAY_DISABLED`) and `gateway` is not advertised. |
| `allowed_destinations` | array of strings | `[]` (nothing allowed) | Destination rules for outbound connections and DNS lookups: `"example.com"`, `"example.com:443"`, `"10.0.0.0/8"`, `"10.0.0.0/8:5432"`, `"127.0.0.1:5432"`, `"*.example.com"` (any name below that domain, not the domain itself), `"*.example.com:443"` and `"*"`. A port may be a range (`"example.com:8000-8100"`); no port means every port. The notation is written in [`spec/hostport.md`](../../spec/hostport.md). `"*"` means any public destination: an address that is loopback, link-local, private, unique-local, carrier-grade NAT, unspecified or multicast is refused after the name is resolved unless a rule names that host or address. An IPv4-mapped address (`::ffff:a.b.c.d`) is matched as the IPv4 address, so `::/0` does not cover it, and a NAT64 or 6to4 address that carries a non-public IPv4 address needs a rule inside `64:ff9b::/96` or `2002::/16` (a local-use NAT64 address one inside `64:ff9b:1::/48`). An IPv4-mapped address with a prefix below /96 (`::ffff:10.0.0.0/8`) is no rule: like any text that is none, it is logged and ignored. |
| `max_connections` | integer | `100` | Concurrent gateway connections (TCP, UDP and reverse listeners together). |
| `max_buffered_bytes` | integer (bytes) | `4194304` (4 MiB) | Bytes a client may have sent for one gateway connection that its origin has not yet taken. With `gateway-credit` negotiated a client cannot exceed its credit (256 KiB); for an older client this is the only bound, and a connection that exceeds it is closed. At least 262144. |
| `max_client_buffered_bytes` | integer (bytes) | `33554432` (32 MiB) | The same, summed over every connection of one client. At least `max_buffered_bytes`. |

### Reverse tunnels

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enable_reverse_tunnels` | boolean | `false` | Whether clients may open reverse listeners (`ListenRequest`). |
| `reverse_bind_addr` | string (IP address) | `"127.0.0.1"` | Address reverse listeners bind to. The client's own `bind_addr` is ignored. Must be an IP address. |
| `reverse_ports` | array of integers and `"lo-hi"` strings | unset: `[0, "1024-65535"]` | Ports a client may ask a reverse listener to bind, for example `[0, "20000-20100", 8080]`. A list replaces the default, so a port below 1024 is allowed only when listed. A bad entry stops start-up. |
| `reverse_max_listeners` | integer | `4` | Reverse listeners one client connection may hold. |
| `reverse_max_connections_per_listener` | integer | `16` | Open, not yet answered connections one reverse listener may have; the next is closed. At least 1. |
| `reverse_backlog` | integer | `8` | The `listen(2)` backlog of a reverse listener. At least 1. |
| `reverse_idle_secs` | integer (seconds) | `300` | Seconds without a byte in either direction before an accepted reverse connection is closed. `0`: never closed for being idle. |

### UDP

| Key | Type | Default | Meaning |
|---|---|---|---|
| `udp_max_flows` | integer | `16` | UDP flows (`OpenUdp`) one client connection may hold. |
| `udp_packets_per_second_per_flow` | integer | `500` | Datagrams per second one flow may move, both directions together; the rest are dropped. `0`: no limit. |
| `udp_packets_per_second_per_client` | integer | `2000` | The same over all of one client's flows. `0`: no limit. |
| `udp_bytes_per_second_per_client` | integer (bytes) | `4194304` (4 MiB) | Payload bytes per second over all of one client's flows, both directions together; this bounds amplification. `0`: no limit. |
| `udp_idle_secs` | integer (seconds) | `60` | Seconds without a datagram in either direction before a flow is closed. At least 1. |
| `udp_datagrams` | boolean | `true` | Offer `gateway-datagram` on WebTransport: when the client lists it too, UDP payloads travel as WebTransport datagrams instead of `GatewayData` on the control stream. `false` keeps every flow on the control stream. No effect over WebSocket. |
| `udp_oversize` | `"reliable"` or `"drop"` | `"reliable"` | A UDP payload that does not fit one WebTransport datagram: `"reliable"` sends it on the control stream, `"drop"` drops it. |

### Unix sockets

| Key | Type | Default | Meaning |
|---|---|---|---|
| `unix_connect` | array of strings | `[]` (none reachable) | Unix-domain sockets a client may connect to (`OpenUnix`, `wsh -L ...:/remote.sock`). Needs `enabled = true`. Each entry is an absolute path, exact (`"/var/run/docker.sock"`) or a directory prefix with a trailing slash; on Linux `"@name"` and `"@prefix/"` list abstract-namespace sockets. The parent directory is resolved with realpath, the target must be a socket, and a symlink is never followed out of the allowed place. Listing a daemon socket such as Docker's gives every authorized client the daemon's full power. |
| `unix_listen` | array of strings | `[]` | Sockets a client may ask the host to create and listen on (`ListenUnix`, `wsh -R /remote.sock:...`); same pattern forms. Created with mode 0600 and removed when the listener closes or the connection ends. |
| `unix_replace_stale` | boolean | `false` | Let a client replace an existing, stale socket file at a `unix_listen` path (like OpenSSH `StreamLocalBindUnlink`): only when the client asks, nothing is accepting on the old socket and the file is a socket. |
| `unix_max_listeners` | integer | `4` | Unix listeners one client connection may hold. |

`gateway-unix` is advertised only when `unix_connect` or `unix_listen` is non-empty.

### Half-close handling

| Key | Type | Default | Meaning |
|---|---|---|---|
| `half_close_idle_secs` | integer (seconds) | `300` | A connection one side of which has half-closed stays open while anything moves in either direction; it is closed after this many seconds with nothing moving. `0`: no bound. |
| `half_close_probe_secs` | integer (seconds) | `2` | While a reverse-listener caller is half-closed the host waits for the kernel's hang-up of it (immediate for unix sockets) and, for TCP, gives it keep-alive: first probe after this long, then one per this long, three in all. A caller that went away is closed with the reason `discarded`. `0`: no watch. |
| `lossless_close` | boolean | `true` | State `gateway-lossless-close`: the host understands a `GatewayClose` with the reason `released` and, with a client that states it too, uses it. `false`: not stated, connections behave as before the feature. |
| `half_close_probe_answers` | boolean | `true` | With `gateway-lossless-close` negotiated, also watch the answering socket of a half-closed connection (an origin the host dialled) on the `half_close_probe_secs` schedule. `false` turns just this off. |
| `half_close_probe_remote_secs` | integer (seconds) | `30` | The keep-alive schedule of a half-closed answering socket on another machine; loopback and unix origins keep `half_close_probe_secs`. `0`: the same as `half_close_probe_secs`. |

## `[rpc]`

Typed rpc channels (`Open { kind: "rpc" }`). `wsh-host` (`host.info`, `host.ping`) is offered whenever rpc is enabled;
`wsh-fs` (file access) only when `fs_root` is set.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | `true` | Serve rpc channels at all. |
| `max_message_bytes` | integer (bytes) | `1048576` (1 MiB) | Largest single rpc message, advertised as `rpc-max-message:<n>`. At least 256. |
| `max_inflight` | integer | `64` | Concurrent requests per channel before the error `-32002`. |
| `fs_root` | string (path) | unset: `wsh-fs` not offered | Directory `wsh-fs` is confined to. |
| `fs_read_only` | boolean | `false` | Refuse every `wsh-fs` operation that changes anything. |
| `fs_max_file_bytes` | integer (bytes) | `67108864` (64 MiB) | Largest file `wsh-fs` reads or writes in one operation. |

## `[relay]`

How the relay (started with `--enable-relay`) bridges operators to peers.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `max_operators_per_peer` | integer | `1` | How many operators one peer may be bridged to at once, 1 to 64. Above 1 the relay advertises `relay-multi-operator`; only a peer that states the same feature in its `ReverseAccept` is bridged to several, every other peer stays at one. |
| `carry_gateway` | boolean | `true` | Carry a reverse host's gateway requests (`OpenTcp`, `OpenUdp`, `ResolveDns`, `ListenRequest` and their answers) between an operator and a peer whose owner turned its gateway on. The relay lists `relay-gateway` in its `ServerHello.features`. `false`: it carries none. The relay opens nothing on a host by itself either way: the host's own policy decides. |
| `wisp_tunnels` | boolean | `false` | Serve the WebSocket paths `/wisp/<name>` (the tunnel of a guest, such as a virtual machine in a page) and `/wisp-connect/<name>` (a connection to a port in it). Off: both are answered with 404. **They ask for no login:** whoever reaches the port can use a name that is free and connect to any guest, so the guest has to ask for its own login. A name stays with the guest that has it until that one leaves or has not answered a ping for 90 s; another is closed with 1008. For each connection that does not read, up to 64 messages wait, and the number of connections has no limit. Works without `--enable-relay`, and not with `seal_session = "require"`. |

## `[[mcp.tools]]`

Command-line tools offered over `McpDiscover` and `McpCall`. Default: no tools. A tool runs `sh -c <command>` with each
`{arg}` replaced by the call's argument of that name, so register only commands you are happy for every authenticated
client to run. Each `[[mcp.tools]]` entry is one tool:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | The tool's name. |
| `command` | string | required | The command line, with `{arg}` placeholders. |
| `description` | string | `""` | What the tool does, shown to the client. |
| `parameters` | table of string to string | empty | Argument name to a description of it. |
| `working_dir` | string | unset | Directory the command runs in. |
| `env` | table of string to string | empty | Extra environment variables for the command. |
| `timeout_secs` | integer (seconds) | `0` | Seconds before the call fails. `0`: no limit. |

```toml
[[mcp.tools]]
name = "disk-free"
description = "Free space under a path"
command = "df -h {path}"
parameters = { path = "directory to inspect" }
timeout_secs = 10
```
