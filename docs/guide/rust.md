# Rust CLI and server

The repo's `crates/` directory is a native Rust implementation of the same
wire protocol: `wsh-core` (protocol types, generated from the spec),
`wsh-client` (a library), `wsh-cli` (the `wsh` binary) and `wsh-server` (the
`wsh-server` binary, with real PTY sessions). It has its own version line,
released as `rust-vX.Y.Z` tags. `wsh --version` prints the version you have;
the [releases page](https://github.com/johnhenry/wsh/releases) lists the latest.

The binaries are not part of the npm package. Each
`rust-v*` [GitHub release](https://github.com/johnhenry/wsh/releases) carries
`wsh-cli-<target>.tar.gz` (the binary is `wsh`) and
`wsh-server-<target>.tar.gz` for `x86_64-unknown-linux-gnu`,
`aarch64-apple-darwin`, `x86_64-apple-darwin` and `i686-unknown-linux-musl`,
with a `SHA256SUMS` file. The crates are not on crates.io (the crates.io `wsh`
is an unrelated project), so install from a release, or from source with
`cargo install --git https://github.com/johnhenry/wsh --tag rust-vX.Y.Z --locked wsh-cli`
(and `wsh-server`). The download-and-verify steps are in
[Install](../reference/rust.md#install).

## Running commands

```sh
wsh alice@host ls -l                          # dials https://host:4422, then wss://host:4422
wsh -t ws -p 8443 alice@host ls -l            # wss:// only, on port 8443
wsh wss://host:8443/some/path ls -l           # a full URL, dialled exactly as written
printf 'a\nb\n' | wsh alice@host sort         # stdin is forwarded; its end reaches the command as EOF
wsh --tty alice@host top                      # a terminal for the command
```

stdout and stderr stay separate where the host offers `exec-pipes`, and the
exit status is the command's. SIGINT, SIGTERM and SIGHUP are forwarded to the
command; the same signal twice disconnects. A plain `ws://` URL is accepted
only for a loopback host.

The host can be an IPv6 address: `wsh alice@2001:db8::7`. `scp` and `ls` need it
in brackets, `alice@[2001:db8::7]:/path`. A link-local address also needs its
zone, which is the network interface it is on: `wsh alice@fe80::1%en0`, or
`https://[fe80::1%25en0]:4422` as a URL. The zone is only used to connect.
Over WebSocket the server's certificate has to name the address without it.
WebTransport to such an address needs the certificate pinned with
`--cert-hash`; without that, `wsh` uses WebSocket. `known_hosts` keeps the
address with its zone.

Other subcommands: `connect` (an interactive shell), `scp`, `sftp`, `ls`,
`keygen`, `keys` (list stored keys), `copy-id`, `targets`, `sessions`, `attach`,
`detach`, `peers` (peers on a relay), `check` (self-checks for common relay
failures), `tools`, `mcp` (a stdio MCP bridge, as
[`wsh-mcp`](hosts.md#wsh-mcp-a-stdio-bridge)), `objects` (a
[remote objects](hosts.md#remote-objects) client), `reverse` and `agent`
(a reverse host, with startup-unit install), `reverse-connect` (an operator
through a relay) and `pipe-relay` (a pipe relay on loopback). `wsh --help` and
`wsh <subcommand> --help` list every flag, and the
[command-line reference](../reference/rust-cli.md) has them all in one page. The
[`wsh-server` config reference](../reference/wsh-server-config.md) lists every key
of the server's config file. The [Rust reference](../reference/rust.md) has the
build, the release binaries and the capability matrix.

**Identity.** Keys live in `~/.wsh/keys` (`wsh keygen NAME`). The client pins
host keys in `~/.wsh/known_hosts`, pins only a key the host proved, and a
first use needs `--accept-new-host-key` or a yes at a terminal.
`--require-host-key` refuses a host with no proof, `--require-channel-binding`
binds the login to the proven key, and `--sealed` seals the whole session and
refuses a host that cannot.

**Certificates.** The server's certificate is verified on both transports. A
WebTransport server with a self-signed certificate is reached by pinning it
with `--cert-hash <sha256>` (repeatable across a rotation, `https://` only).

**Behind a pipe relay.** `wsh --via wss://relay/r/<id> user@host command`
dials the operator side of a [pipe relay](hosts.md#pipe-relay), which is
how the CLI reaches a host that runs in a browser page. The rendezvous id is a
capability, so it is never printed in full or saved.

## Forwarding

Modelled on OpenSSH. Forwards live as long as the connection does, may be
repeated, and work with `--via`. `-N` only forwards, until Ctrl-C.

```sh
wsh -L 8080:db.internal:5432 alice@host                         # the HOST connects to db.internal
wsh -N -L /tmp/docker.sock:/var/run/docker.sock alice@host      # local unix socket -> a unix socket on the host
wsh -N -L 127.0.0.1:2375:/var/run/docker.sock alice@host        # local TCP port -> a unix socket on the host
wsh -N -L /tmp/docker.sock:endpoint=docker --via wss://relay/r/<id> alice@tab.example   # a named endpoint of an in-page host
wsh -N -R 9000:localhost:3000 alice@host                        # the host listens on a TCP port (loopback by default)
wsh -N -R 1080 --dynamic-allow 192.168.1.0/24 alice@host        # reverse dynamic forward: SOCKS5 on the host, dialled here
```

- The host must have its [gateway](gateway.md) turned on, and the key must
  be allowed the destination.
- Local TCP listeners bind `127.0.0.1` unless you say otherwise. Local unix
  sockets are created `0600` and removed on exit; an existing file at the path
  is refused unless `--replace-socket`, which replaces only a stale socket.
- `endpoint=NAME` as the remote end of `-L` reaches a named endpoint, which is
  what a host with no file system offers in place of unix sockets.
- **A reverse dynamic forward** (`-R [bind:]PORT` with no destination) makes
  the host listen on PORT; each connection starts with a SOCKS5 request that
  this machine answers and dials. Only destinations a `--dynamic-allow RULE`
  names are reachable, checked like the gateway's destinations. `CONNECT`
  only, no authentication.
- `reverse-connect` takes `-L`, `-R` and `-N` too (from `rust-v0.31.0`),
  through a relay bridge to a reverse host whose owner turned its gateway on.
  They go before the subcommand: `wsh -L SPEC reverse-connect PEER RELAY`.
- Exit statuses: 0 done, 1 an error or a lost connection, 2 a usage error, 3
  the host ended the session or the last forward on purpose.

`wsh --share NAME=/abs/dir[:ro|:rw]` offers a directory of this machine to the
host for the life of the session, read-only unless `:rw`. It exists for a host
with no disk of its own (a browser tab) that needs the operator's files. The
JS hosts receive it as `onShare(name, fs, who)`.

## `wsh-server`

A server with WebTransport and WebSocket listeners, real PTY sessions, a
relay, and a gateway. It reads `~/.wsh/authorized_keys` with the same
[options, capabilities and expiry](server.md#authorized-key-options-capabilities-and-expiry)
as the Node server, from shared test vectors. `--port 0` binds first and
prints the address and port it got. It listens on every address, IPv6 and
IPv4; `--bind` or `[server] bind` names one
([what each means](../reference/wsh-server-config.md#the-address-to-listen-on)).

Off until you turn it on, in its `config.toml`:

| Setting | What it turns on |
| --- | --- |
| `[server] host_key` | A host identity clients can pin. Without it the server proves nothing, and a client that requires a host key refuses it |
| `[server] require_channel_binding` | Refuse a key login that is not bound to the host key (needs `host_key`) |
| `[server] seal_session = "offer" \| "require"` | Sealed sessions on WebSocket (needs `host_key`). `require` refuses WebTransport and password logins |
| `[gateway] enabled`, `allowed_destinations` | The gateway. Enabled with no destinations, it allows none. `"*"` means any public destination, with the same address classifier as the Node host |
| `--enable-relay` | Be a relay: hosts can register, be listed and be reached. Refused without it (up to `rust-v0.40.0` they were served all the same) |
| `[auth] allow_password` | Password logins |
| `[rpc] fs_root` | The `wsh-fs` RPC protocol |
| `[[mcp.tools]]` | CLI tools offered as MCP tools |

It has a login deadline (`[server] login_timeout_secs`, default 60) and a seal
deadline (`seal_timeout_secs`, default 30) like the JS hosts, and stores
passwords as Argon2id (`wsh-server hash-password`).

**Stopping it.** On `SIGTERM` or `SIGINT` (Ctrl-C) the server takes no new connections, sends every program a hangup (`SIGHUP`) and
gives them up to 2 s to end. Clients get the last output, the exit code and, if they state `shutdown-reason`, a `Shutdown`; then the server ends with status 0, after
about 4 s at the latest. A second signal ends it within half a second. A program on a terminal that ignores the hangup goes on without the
server; a command on pipes is ended with it, and its background jobs go on.

## Where Rust and JS differ

Both sides implement one spec, and the repo's
[capability matrix](../reference/rust.md#capability-matrix-js-sdk-vs-rust-cliclient)
lists every row. The differences that most often matter:

| | JS (`@johnhenry/wsh`) | Rust |
| --- | --- | --- |
| File write and rename | Client and Node server | `wsh-server` refuses both; the client throws rather than send them |
| Named endpoints, targets, `wsh-objects` host | Yes | `wsh-server` has none, and refuses a key line holding an `objects:` capability. The CLI is a client for all three |
| A host in a browser page | `createMemoryHost`, `createPageHost`, `/reverse` | None; a Rust host is a process. The CLI can operate one |
| Pipe relay | Both sides, and the relay | Operator side (`--via`) and the relay (`wsh pipe-relay`); not the host side |
| Session over a duplex | `@johnhenry/wsh/duplex` | None |
| Channel binding kinds | `host`, `cert-hash`, `tls-exporter` | `host`, and `cert-hash` in the client; no `tls-exporter` |
| Loopback Wisp relay for named page origins | `wsh-wisp` | `wsh wisp` |
| Reverse dynamic forward (`-R PORT`) | Not built | CLI only |
| Session recording | `SessionRecorder` / `SessionPlayer` | None |
| Interactive shell UI | None: pair the client with a terminal widget | `wsh connect`, `wsh sftp` |
| Data streams over WebSocket | The client opens QMux data streams | The client opens them; one from before the fix of [#405](https://github.com/johnhenry/wsh/issues/405) needs `dataStreams: false` on a JS host |
| `onRefused` callback | Every JS host | None; refusals are logged |

Cross-implementation tests in the repo drive the real `wsh-server` and `wsh`
binaries with the JS client and hosts, and
[`spec/message-matrix.md`](../../spec/message-matrix.md)
says which of the four sides implements each message.
