# Rust implementation

The native crates, how to install the `wsh` and `wsh-server` commands, the capability matrix, the build, and related projects.

See also the [command-line reference](rust-cli.md) and the [`wsh-server` config reference](wsh-server-config.md).

Part of the wsh reference. Back to the [README](../../README.md).

## Rust implementation

`crates/` is a native Rust implementation of the wsh protocol, living next to the JS client whose wire spec
(`spec/wsh-v1.yaml`) it implements. It provides a client library, a command-line client and a server, and ships prebuilt
binaries (see [Install](#install)).

Four crates, workspace-versioned (see the latest `rust-v*` release for the current version):

| Crate | Kind | Description |
|-------|------|--------------|
| `wsh-core` | library | Shared protocol types -- CBOR messages (generated, see below), codec, identity, auth, QMux |
| `wsh-client` | library | Native Rust client -- WebTransport/WebSocket transports, sessions, file transfer, E2E |
| `wsh-cli` | binary (`wsh`) | SSH-like CLI: connect, exec, scp-style copy, reverse tunnels, key management |
| `wsh-server` | binary (`wsh-server`) | Server: WebTransport/WebSocket listener, real PTY sessions (`portable-pty`), relay/reverse-connect, WISP bridging |

### Install

The crates are not published to crates.io. (The crates.io package named `wsh` is an unrelated project; `cargo install wsh`
does not install this one.) Two ways to get the binaries:

**Prebuilt binaries** from a [`rust-v*` GitHub release](https://github.com/johnhenry/wsh/releases?q=rust-v&expanded=true). The `v*`
releases on the same page are the npm package and carry no binaries, and one of them is usually marked Latest. The quickest way:

```sh
curl -fsSL https://raw.githubusercontent.com/johnhenry/wsh/main/scripts/install.sh | sh                       # wsh, into ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/johnhenry/wsh/main/scripts/install.sh | WSH_SERVER=1 sh          # wsh and wsh-server
curl -fsSL https://raw.githubusercontent.com/johnhenry/wsh/main/scripts/install.sh | WSH_VERSION=rust-v0.43.0 sh  # a given release
```

It finds the newest `rust-v*` release, picks the archive for the system, checks it against `SHA256SUMS` and installs it
(`WSH_INSTALL_DIR` changes where). Targets: `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`,
`i686-unknown-linux-musl`, and from rust-v0.33.0 also `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`
(static: any distribution; the second is Linux on arm64, such as a 64-bit Raspberry Pi). No Windows build. By hand, on Linux x86_64:

```sh
TAG=rust-v0.43.0   # pick the latest rust-v* release
TARGET=x86_64-unknown-linux-gnu
BASE=https://github.com/johnhenry/wsh/releases/download/$TAG

curl -fsSLO $BASE/wsh-cli-$TARGET.tar.gz
curl -fsSLO $BASE/wsh-server-$TARGET.tar.gz
curl -fsSLO $BASE/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS      # macOS: shasum -a 256 -c SHA256SUMS (it reports the archives you did not download as missing)

tar -xzf wsh-cli-$TARGET.tar.gz               # unpacks `wsh`
tar -xzf wsh-server-$TARGET.tar.gz            # unpacks `wsh-server`
install -m 0755 wsh wsh-server ~/.local/bin/  # any directory on your PATH
wsh --version
```

**From source** with a Rust toolchain, from a tag (the lockfile is committed, so use `--locked`):

```sh
cargo install --git https://github.com/johnhenry/wsh --tag rust-v0.43.0 --locked wsh-cli      # installs `wsh`
cargo install --git https://github.com/johnhenry/wsh --tag rust-v0.43.0 --locked wsh-server   # installs `wsh-server`
```

Or clone the repository and run `cargo build --release -p wsh-cli -p wsh-server`; the binaries are in `target/release/`.

Next: [`wsh` and `wsh-server` command-line reference](rust-cli.md) (generated from `--help`) and the
[`wsh-server` config reference](wsh-server-config.md).

### Running a command with `wsh`

```sh
wsh alice@host ls -l                          # dials https://host:4422, then wss://host:4422
wsh -t ws -p 8443 alice@host ls -l            # wss:// only, on port 8443
wsh wss://host:8443/rendezvous/ab12 ls -l     # a full URL, dialled exactly as written (path and query kept)
printf 'a\nb\n' | wsh alice@host sort         # stdin is forwarded; its end reaches the command as EOF
wsh --tty alice@host top                      # a terminal for the command: raw keys, resizes forwarded
```

stdout and stderr stay separate where the host offers `exec-pipes`; the exit status is the command's.
SIGINT, SIGTERM and SIGHUP sent to `wsh` are forwarded to the command, and the same signal twice
disconnects at once, with 128 + the signal's number, whatever still waits to be sent. One signal goes to the command and never ends `wsh` by itself: the
command may ignore it, or be slow. It goes before the input that still waits in `wsh`, and reaches a command that reads none, as in
`wsh host 'sleep 300' < bigfile`. Input that `wsh` has already sent off is still before it, up to about 4 MiB, so over a slow link the signal can come late. For that, both ends
have to be newer than `rust-v0.42.0` (npm host: 0.75.1). With an older host over WebTransport, or on a sealed connection, and with a reverse host behind a relay, the
signal can wait for ever if the command reads nothing, until the second one. For a script: `timeout -k 5 60 wsh ...` sends SIGKILL if SIGTERM was not enough.
`wsh connect` ends when the remote session does. Diagnostics go to stderr (`-v` for more),
never into the command's stdout. A plain `ws://` URL is accepted only for a loopback host.

**A host that has gone silent** (the network dropped the connection without a word, or the host is frozen) ends the session after 30 to 40 s, over both transports.
Over WebSocket it can take up to 60 s while much input is under way. A link with less than about 40 kbit/s can be taken for a silent host then. The same signal twice ends `wsh` at once in any case.
Through a relay (`--via`, or a reverse host) it is the relay that answers: one that goes silent is noticed, a silent host behind it is not:
`wsh` waits until the relay ends the connection, or until you do. And when the relay's own link to the host has less than about 80 kbit/s, a pipe relay with more than 1 MiB of your
input waiting can stop reading for so long that it is itself taken for silent (by calculation; it did not happen in tests).

**A computer that sleeps** loses its session over WebTransport after about 30 s, because QUIC gives a connection up that long after the last packet, on both
sides: `wsh` then ends with status 255 (#473). Over WebSocket the session goes on afterwards (measured with 60 s), as long as the network has kept the
connection. So `-t ws` is the better choice for a laptop.

**A name with several addresses** (`localhost` is usually `::1` and `127.0.0.1`) is tried on all of them, over both transports: each address gets a head start of 250 ms, or less when it
refuses at once, and the first that connects is used. The certificate is checked against the name whichever address answers.

**The server's certificate is verified**, on both transports. `wss://` and `https://` (WebTransport) use the platform trust store; `SSL_CERT_FILE` points the
`wss://` check at another certificate. A WebTransport server with a self-signed certificate (`wsh-server --generate-cert`) is reached by pinning it:

```sh
wsh --cert-hash "$(openssl x509 -fingerprint -sha256 -noout -in ~/.wsh/cert.pem)" alice@host ls   # also: 64 hex digits, colons optional
```

`wsh-server` prints the same hash at start-up. `wsh localhost` needs one of the two as well: that a server runs on this machine does not say whose it is. `--cert-hash` is repeatable (the current and the next certificate across a rotation) and has the semantics of
`serverCertificateHashes`: the certificate's SHA-256 must be one of the pins, with an ECDSA P-256 key and a validity of at most 14 days (the dev certificate is
13), and no certificate authority is consulted. It applies to `https://` only: with a `wss://` URL it is refused rather than ignored. A single pin is also the
`cert-hash` [channel binding](security.md#security-model) kind, which `--require-channel-binding` can then be satisfied by. `ConnectConfig.cert_hash` / `cert_hashes` are the
same for the library. **Development only:** `--insecure-skip-cert-verification` (`ConnectConfig.insecure_skip_cert_verification`) turns the check off
for WebTransport, prints a warning on every connection, and is refused together with `--cert-hash` and with a password login (a password cannot be sealed end
to end, so it would go to whoever answers the unverified connection). A login by key is still covered by the host-key check (`known_hosts`, `--host-key`)
and the channel binding; a host that proves no key is simply not authenticated in this mode.

`wsh --target NAME [user@]host [command...]` runs on one of the host's execution targets and `wsh targets [user@]host` lists the ones this key may
use (see [Execution targets](server.md#execution-targets-121)); it is sent only to a host that advertises `targets`.

### Forwarding with `wsh -L` / `-R` / `-N`

Modelled on OpenSSH. The forwards live as long as the connection does (`wsh -L ... user@host` also runs the command or
shell; `-N` only forwards, until Ctrl-C), work with `--via` (the pipe relay carries them like anything else), and may be
repeated:

```sh
wsh -L 8080:db.internal:5432 alice@host                  # [bind_addr:]port:host:hostport  (the HOST connects to db.internal)
wsh -N -L /tmp/docker.sock:/var/run/docker.sock alice@host     # local unix socket -> a unix socket on the host
wsh -N -L 127.0.0.1:2375:/var/run/docker.sock alice@host       # local TCP port -> a unix socket on the host
wsh -N -L /tmp/db.sock:db.internal:5432 alice@host             # local unix socket -> TCP the host reaches
wsh -N -L /tmp/docker.sock:endpoint=docker --via wss://relay/r/<id> alice@tab.example   # a NAMED ENDPOINT of an in-page host
wsh -N -R /run/user/1000/wsh/app.sock:127.0.0.1:3000 alice@host # the HOST listens on a unix socket; connections come here
wsh -N -R 9000:localhost:3000 alice@host                        # the host listens on a TCP port (loopback by default)
wsh -N -R 1080 --dynamic-allow 192.168.1.0/24 alice@host        # a reverse DYNAMIC forward: SOCKS5 on the host, dialled HERE
```

**A reverse dynamic forward** (`-R [bind:]PORT` with no destination, OpenSSH's `ssh -R port`, #355): the host listens on
PORT, and each connection it hands back starts with a SOCKS5 request that **this** machine answers and dials. It is how a
host lends its guests this machine's network. What may be reached is only what `--dynamic-allow RULE` names (repeatable,
required; the `--relay-gateway-allow` rule syntax: `HOST`, `HOST:PORT`, `*.DOMAIN[:PORT]`, `CIDR[:PORT]`, `*`, a port or a range `LOW-HIGH`; see [`spec/hostport.md`](../../spec/hostport.md)), checked like the gateway's
destinations: a loopback, private, link-local or metadata address only when a rule names it (`*` never does), and a name
is resolved once here and connected to as resolved. `CONNECT` with no authentication only; `BIND` and `UDP ASSOCIATE` get
"command not supported" (0x07), a refused destination 0x02. No wire change: it is an ordinary `-R` whose local end is a
SOCKS5 server. Rust CLI only.

A named endpoint is written `endpoint=NAME` as the remote end of `-L` (`NAME`: letters, digits, `.`, `_`, `-`; at most 64).
The `=` cannot occur in a host name, a port or a path, so it can never be mistaken for a host called "endpoint" (that is
`endpoint:80`), and `@NAME` is already the Linux abstract-namespace socket (`-L 8080:@name`). A host with no file system
(an in-page host) offers endpoints instead of unix sockets; `wsh -L ...:endpoint=docker` plus `DOCKER_HOST=unix:///tmp/docker.sock`
is the shape of reaching a daemon behind one. `-R` cannot name an endpoint (a host offers those, it does not listen on them).

Local TCP listeners bind `127.0.0.1` unless `bind_addr` says otherwise (`*` or `0.0.0.0` listens on every interface, and `wsh`
warns). Local unix sockets are created `0600`, removed on exit (a killed `wsh` leaves its file), and an existing file at the
path is **refused** unless `--replace-socket` is given, which replaces only a stale socket: never a live one, never a file that
is not a socket. With `-R`, `--replace-socket` asks the host to replace its own stale socket (its policy decides). A host that
cannot do what a forward needs says so (`this host does not offer unix-socket forwarding`, `no such endpoint`, `not allowed by
the gateway policy`); a malformed spec exits with status 2 before anything is dialled. Up to 128 forwarded connections are
open at once. `-L`/`-R`/`-N` apply to `wsh [user@]host [command...]`, `wsh connect` and `wsh reverse-connect` (#350, from `rust-v0.31.0`; a reverse
host must have turned its gateway on). `-L`, `-R` and `-N` go before the subcommand: `wsh -L SPEC reverse-connect PEER RELAY`.

**When the host ends things (#346, #349).** A host may stop one `-R` listener on its own (an in-page host whose person stopped that
port): `wsh` prints `wsh: the host stopped listening on port P: REASON (the session goes on)` and keeps the session and every other
forward. This follows OpenSSH, where `ExitOnForwardFailure` covers setting a forward up, not one that ends later: the session keeps
running. The one exception is `-N` with nothing left to do (the host ended every `-R`, and there is no `-L` and no `--share`): `wsh`
says `nothing left to forward` and exits with **status 3**. A host that ends the whole session on purpose and says why (a `Shutdown`:
an in-page host closed with a reason, sent to a client that states `shutdown-reason` as `wsh` now does; a server going down, though with a `wsh-server` up to `rust-v0.39.1` `wsh` can also see only a lost connection then and end with status 1, #478) is reported as `wsh: the host ended the session: REASON`, with **status 3**
for `-N` and `wsh connect`, instead of `the connection to the host was lost` and status 1 (which still mean a lost connection).
`wsh user@host command` keeps 255 for a command that never reported its status (every other status is the command's) and prints the
host's reason. Exit statuses: 0 done, 1 an error or a lost connection, 2 a usage error, 3 the host ended it on purpose.

### Sharing a directory with the host: `wsh --share` (#159)

A host with no disk of its own (a browser tab) sometimes needs files that live on the OPERATOR's machine: `docker run -v
$PWD:/app` through `wsh -L /tmp/docker.sock:endpoint=docker` is the case that asked for this. `--share` offers a directory of
THIS machine to the host for the life of the session; the CLI serves file operations on it, and nothing else.

```bash
wsh -N --share src=/home/me/project --share out=/home/me/build:rw --via wss://relay/r/<id> alice@tab.example
wsh -N -L /tmp/docker.sock:endpoint=docker --share app=$PWD alice@tab.example   # one connection, both
```

`--share NAME=/abs/dir[:ro|:rw]`, repeatable (at most 16; `NAME`: letters, digits, `.`, `_`, `-`, at most 64). **Read-only unless
`:rw`.** The path must be absolute and an existing directory, or the CLI exits with status 2 before dialling. It says once, on
stderr, what it shares and how (`wsh: sharing "src" = /home/me/project (read-only)`). It works with `-N`, `-L`, `--via` and a
command, applies to `wsh [user@]host [command...]` and `wsh connect` only (`scp`, `ls`, `sftp`, `copy-id` refuse it), and fails
with a sentence when the host does not say it can use shares: a share that silently does not exist is worse than none. Unix only.

**The path is sent too (#164).** The offer carries each share's root as an absolute path, as you typed it (made tidy: `//`, `.`
and a trailing `/` removed; `..` is left as typed), so a host that was asked for `-v /home/me/project:/in` can recognise the share
it belongs to (`fs.root`) instead of a hash in the share name. It is advisory (see [Security model](security.md#security-model)): the host
cannot verify it. To keep your directory layout to yourself add `--share-hide-path`: the offer then has no path (exactly what
0.40.0 / `rust-v0.11.0` clients sent), `fs.root` is `undefined` on the host, and everything else works.

**What the host can do.** Stat and lstat, readdir (every entry WITH its attributes, in pages), readlink, open and read (ranges; a
small file's content rides the open, so reading it is one message), write, create, mkdir, rename, unlink, rmdir, setattr (mode,
times, truncate) and close, each a bounded `ShareRequest` the host sends and the CLI answers with an errno-like code. At most 16
requests are in flight (the rest are refused `EAGAIN` at once), no data in a request or reply exceeds 256 KiB, a stalled host
cannot make the CLI queue more than a few replies, at most 64 files are open at once, and the session's total read-plus-write rate
is capped (256 MiB/s after a 32 MiB burst). The host's own API is [`onShare(name, fs, who)`](#serving-the-operators-files-from-a-host-onshare).

**What it will not do, whatever the host sends** (each rule has a test that fails when it is broken; see the Security model):
the share exists only because it was named on the command line (nothing a host sends adds or widens one); every path is resolved
component by component from a directory descriptor opened at start-up, with `O_NOFOLLOW` on each step, so a symlink in the middle
of a path is `ELOOP` and one swapped in between a check and its use is never followed; `..` is refused; a symlink is only ever
seen as a symlink; sockets, devices and FIFOs do not exist (and a FIFO cannot hang the CLI); names that are not valid UTF-8 are
skipped; another file system mounted inside the tree is not entered; the root's device and inode are re-checked before every
request, so a root that was moved or replaced answers `ESTALE`; a file with more than one hard link is never opened for writing,
truncated or chmod'ed; a created file or directory gets the requested mode limited to `0755`'s bits (never setuid, never
group- or other-writable), created with `O_EXCL` so a link planted in its place is never written through; there is no operation
that makes a link. Case-insensitive file systems (the macOS default) cannot be used to reach outside: confinement is by
descriptor, never by comparing names, so `LINK` is the same symlink as `link` and is refused like it.

**Not done:** change notification (the host re-reads; nothing is cached on the CLI's side), Windows (`--share` is unix-only), a
Rust host that uses shares (the JS host does), and sharing over `wsh reverse-connect` (a direct or pipe-relayed session only).

#### Serving the operator's files from a host: `onShare`

```js
const host = createMemoryHost({
  auth, hostKey: true, dataStreams: false,           // a page host, reached through a pipe relay
  onShare: async (name, fs, who) => {                // once per share the operator's CLI offers
    if (name !== 'app') return;
    const entries = await fs.readdir('/');           // [{ name, type, size, mode, mtimeMs, ... }] -- attributes included
    const pkg = JSON.parse(new TextDecoder().decode(await fs.readFile('/package.json')));
    if (fs.writable) await fs.writeFile('/out/built.txt', new TextEncoder().encode('done'));
    if (fs.root === '/home/me/project') { /* a request for `-v /home/me/project:/in` is this share */ }
  },
});
```

`fs.root` (a string or `undefined`) is the directory's path on the operator's machine, as the operator typed it (#164). **It is
advisory and unverified**: the operator's client sends it, the host cannot check it, and the CLI still enforces the real
boundary (it serves only the directory it opened, whatever the path says). It is `undefined` when the client is older, sent
`--share-hide-path`, or sent something the host does not accept: the host keeps a path only if it is an absolute string of at
most 4096 bytes without a NUL and `paths` has exactly one entry per share; anything else is ignored, never an error. Use it to
recognise a share, not to decide what is safe.

`createMemoryHost`, `createWshServer` and `createReverseHost` take `onShare`; listing it makes the host state the feature
`shares`, and a host without it never hears an offer. `fs` is an object of async operations (`stat`, `lstat`, `readlink`,
`readdir`, `open` / `create` returning a file with `read(offset, length)` / `write` / `setattr` / `close`, `readFile`,
`writeFile`, `mkdir`, `rename`, `unlink`, `rmdir`, `setattr`, `truncate`, `chmod`, `utimes`), `fs.writable`, `fs.signal`
(aborted when the operator goes), `fs.stats` (requests, replies, bytes: the evidence that batching works), and the
`operate` / `readWhole` / `writeWhole` / `writeAt` shape of an injected [`fs` backend](hosts.md#in-memory-host-johnhenrywshmemory), so a share can be served on.
Errors are `ShareError`s with `.code` (`ENOENT`, `EROFS`, `ELOOP`, `EPERM`, `EEXIST`, ...). The host keeps to the window the
CLI offered, gives every request a deadline (30 s), treats a reply that is too big or the wrong shape as `EIO`, and rejects every
pending call when the connection ends. Browser-safe: `src/shares.mjs` imports nothing from `node:*`.

### Capability matrix: JS SDK vs Rust CLI/client

Two implementations of one protocol will always have *some* asymmetry --
the question wsh #59 asks is whether it is visible and deliberate, or
discovered by accident. This table is that answer, made explicit rather
than left to be found.

| Capability | JS SDK (browser) | Rust CLI/client | Unified via |
|---|---|---|---|
| Directory listing (`list`) | `WshFileTransfer.list()` | `wsh_client::file_transfer::list()`, `wsh ls`, `wsh sftp` | **Wire-unified**: `FileOp`/`FileResult` with the generated `FileEntry` type (wsh #59) -- both languages decode the same shape, including symlink targets |
| Upload/download | `WshClient.upload()`/`.download()` | `file_transfer::upload()`/`download()`, `wsh scp` | **Wire-unified**: `FileChunk` over a `'file'`-kind channel (wsh #13). Before the Rust client of the next `rust-v` release (#140) it read a raw stream (an 8-byte size, then the data) that no host sends, so `wsh scp` hung against every host (JS and `wsh-server`); the CLI is now tested against a Node host through a pipe relay and against `wsh-server` (`test/rust/wsh-cli-scp.test.mjs`), uploads and downloads of 0 B to 300 KiB |
| Remove a remote file | `WshClient.fileRemove()` | `file_transfer::remove()`, `wsh sftp`'s `rm` | **Wire-unified**: `FileOp`/`FileResult` (`op: "remove"`) -- refused today by every `wsh-server` release ("not yet implemented"), the same refusal on both sides |
| Install an authorized key | `WshClient.addAuthorizedKey()` | `wsh_client::WshClient::add_authorized_key()`, `wsh copy-id` | **Wire-unified** (wsh #59): `AuthorizedKeyAdd`/`AuthorizedKeyResult`, replacing a Rust-CLI-only shell command with a message every implementation can send |
| Host identity / TOFU | `WshKnownHosts` (localStorage-backed) | `KnownHosts`/`HostStatus` (`~/.wsh/known_hosts`-backed); the client sends `host-key-nonce`, verifies `host-key`/`host-key-sig`, pins only a proven key, and a first use needs `--accept-new-host-key` or a yes at a terminal (`--require-host-key` refuses a host with no proof); `wsh-server` has an opt-in host key (`[server] host_key`) | **Unified** (wsh #59, #145): both pin a PROVEN `ServerHello.host_fingerprint`. A Rust server with no `host_key` configured (the default, so released clients keep working) proves nothing |
| Typed RPC channels (`openRpc`, `rpc` sessions; `wsh-host`, `wsh-fs`, `mcp`) | `WshClient.openRpc()`, `RpcChannel` | Rust `wsh-server` (`rust-v0.4.0`+): `wsh-host`, and `wsh-fs` when `[rpc] fs_root` is set. **Client:** `WshClient::open_rpc(protocol)` in `wsh-client` (the next `rust-v` release; #127) returns an `RpcChannel` that sends and receives JSON-RPC messages (`rpc_offer()` tells what the host serves); it opens the channel's data stream over WebSocket/QMux (and WebTransport, not exercised against a host) and enforces `rpc-max-message`. It does not correlate requests or interpret `$/cancel` / `$/progress` (its one user, `wsh mcp`, passes MCP through), and there are no typed `wsh-fs` helpers in Rust (the Rust file commands use `FileOp`) | **No wire change**: `Open { kind: 'rpc', command: <protocol> }` plus `rpc*` `ServerHello` features, negotiated so it fails fast elsewhere; the Rust server serves it on WebSocket/QMux only. **Virtual data mode (#191; the next `rust-v` release): both sides.** `RpcOffer` reads `rpc-virtual` and `open_rpc` chooses the form from what the host states (a host that states `rpc` is opened with a stream as before); a virtual-mode `RpcChannel` writes `SessionData` and `GatewayCredit` (`gateway_id = 0x80000000 | channel_id`, 256 KiB per direction, returned as `recv()` takes messages in, so a slow reader bounds the sender; an overrun closes the channel; the size cap is checked from the CBOR header). `wsh-server` with `seal_session` on states `rpc-virtual` instead of `rpc` (it no longer withholds rpc), with the checks stream-mode rpc applies (`rpc:NAME`, `fs:read` / `fs:write`, file-transfer). A released Rust client looks for `rpc`, finds none, and refuses before sending anything. (`rpc` is now listed in the spec's `ChannelKind`; the bytes are what they were, the Rust server already read the kind from the raw message) |
| A host asks its operator for an HTTP request (#356): `http-fetch` | the asking side: `createHttpFetch()` from `@johnhenry/wsh/http-fetch`, `createPageHost({ httpFetch })`; the answering side: `createHttpFetchOperator()` from `@johnhenry/wsh/http-fetch-operator` (Node), and the command `wsh-http-fetch` | the answering side: `wsh http-fetch --allow RULE HOST`, and `wsh_client::http_fetch` ([rpc](rpc.md#the-rust-command-wsh-http-fetch)). The asking side: not implemented |
| MCP over stdio for MCP clients that launch a command (#127) | `wsh-mcp` (the package's `bin`) and `runMcpStdioBridge()` from `@johnhenry/wsh/mcp-stdio`: opens the host's `mcp` rpc channel, reconnects, a clear error when the host offers none | `wsh mcp [user@]host\|URL` (the next `rust-v` release): the same bridge, behaviour for behaviour (`--channel`, `--host-key`, reconnect with `initialize` replayed, in-flight requests answered with an error, 200 held messages, exit 2 with the channels the host offers). Identity is `-i NAME` (a `wsh keygen` key), the host is pinned by `known_hosts` or `--host-key`, `--via` works, and so does `--sealed` and a host in a page behind a pipe relay (rpc in virtual data mode, #191; `test/rust/wsh-rpc-virtual.test.mjs`). **`wsh-server` serves no `mcp` rpc channel, so `wsh mcp` to it exits 2 and says it offers `wsh-host`** (use `wsh tools` there: it answers `McpDiscover` / `McpCall`) | **Unified** -- no wire change (the channel is #85's); tested against a Node host and a memory host with the MCP SDK's stdio client (`test/rust/wsh-mcp.test.mjs`) |
| Exec stdin + EOF, separate stderr | `exec({ stdin })`, `session.closeStdin()`, `session.onStderr` | `SessionOpts { stdio: Some("pipes") }`, `WshSession::read_stderr()` / `close_stdin()`; `wsh host command` uses them whenever its stdin is a pipe or a file and the host offers `exec-pipes` | **Wire-unified, negotiated** (#105): `Open.stdio = "pipes"` + `OpenOk.stderr_channel_id` + zero-length `SessionData` as EOF, offered by the `exec-pipes` `ServerHello` feature. `@johnhenry/wsh/server` needs none of it with data streams (stream-mode EOF) and offers it without them (#446); the Rust `wsh-server` (`rust-v0.5.0`+) runs such an exec on pipes, everything else on the PTY. Against a host without `exec-pipes` the CLI still forwards stdin, but cannot tell the command it ended, and says so when the command goes on for 5 s |
| Signals and resize for a one-off command | `session.signal()`, `session.resize()` | `wsh host command` forwards SIGINT/SIGTERM/SIGHUP (the same signal twice disconnects); `wsh --tty host command` also forwards terminal resizes | **Wire-unified** (`Signal`, `Resize`). The Rust `wsh-server` delivers `Signal` (#145) to a pty session's foreground process group (what ^C reaches) and to an exec-on-pipes command's own process group, for `HUP INT QUIT TERM KILL USR1 USR2 WINCH CONT STOP TSTP ALRM` (with or without `SIG`); another name is ignored, and only the control attachment of the connection that owns the channel can send one. Not delivered on Windows |
| A Wisp relay on loopback for named page origins (#362), on the Wisp core (#363) | `wsh-wisp` (the package's `bin`) and `createWispRelay()` from `@johnhenry/wsh/wisp`; the core (`createRelayGuard`, `createWispServer`, WebSocket, data channel and framed transports) on its own frame codec | no relay yet (`wsh wisp`, #368). The policy reader is there: `wsh_core::relay_policy` (`parse_relay_policy`, `load_relay_policy`, the questions a relay asks), and so is the guard over it, `wsh_core::relay_guard` (the checks of one CONNECT, the caps, the idle cut, the kill switch, the counters; not the embedder's `reserve`, `dialHost` and `context`), the frames, `wsh_core::wisp_frames`, and the session over them, `wsh_core::wisp_session`; no command uses any of them yet | **JS-only** for now. Both readers run `spec/relay-policy.vectors.json` (#364), so the Rust relay will read the same policy file; both frame codecs run `spec/wisp-frames.vectors.json` |
| Dial target | a URL | `wsh [user@]host` (dials `https://` then `wss://` on `--port`), or a full URL: `wsh wss://host:8443/rendezvous/ab12 command`, `ws://127.0.0.1:PORT/` | **CLI-only convenience**: a URL is dialled exactly as given (no transport fallback; `--port` and `--transport` do not apply). Plain `ws://` is accepted only to a loopback host |
| Host that runs in a browser page (`createMemoryHost`, `@johnhenry/wsh/reverse`) | yes, with injected `pty` / `fs` / `hostKey` | no (a Rust host is a process) | **JS-only**. A Rust *client* can operate such a host only with `dataStreams: false` (#132): the released Rust client over WebSocket cannot open QMux data streams, and says nothing in `Hello` that a host could use to decide. `wsh scp` works against such a host with the Rust client of the next `rust-v` release (it speaks `FileChunk`, #140); a released `rust-v0.11.0` or older `wsh scp` hangs against it (`wsh ls` and exec work) |
| A page's WebMCP tools served as MCP, behind a pipe relay (#190) | `createPageHost`, `webmcpTools`, `captureWebMcp` from `@johnhenry/wsh/page`; the far side is `wsh-mcp --sealed` or `openRpc('mcp')` | the far side only: `wsh --sealed --via <relay>/r/<id> mcp user@host` (the Rust CLI, `rust-v0.17.1`+) lists and calls a page host's tools (`test/rust/wsh-mcp-page-host.test.mjs`); the Rust `wsh objects` is a `wsh-objects` client (next row), and no Rust host serves either | **JS-only** host (a page); the far side is unchanged wire (`mcp` rpc in virtual mode, #191) |
| A page host that dials an operator that listens, instead of a relay (#219): `createPageHost({ connect })` | `@johnhenry/wsh/page`; the operator is any process that accepts the socket and logs in as the client (`connectWshOverDuplex` from `@johnhenry/wsh/duplex`) | none: the Rust CLI has no listening operator mode (`wsh --via` dials a relay's operator side), so a Rust far side cannot be the listener | **JS-only**, no wire change: the same handshake and sealed session over a socket the page opened, URL as written |
| Remote objects by path, `values` mode (#190): `wsh-objects`, `client.openObjects()` | `exposeObjects` / `createObjectsServer` / `createPageHost({ expose })` host side; `get`, `set`, `call`, `construct`, `snapshot`, `describe` far side (`@johnhenry/wsh/objects`) | **Client only** (`rust-v0.18.0`, #219): `wsh_client::objects` (`ObjectsClient`, values mode, events with a bounded `Subscription`, handles; from `rust-v0.19.0`: events through a handle, callbacks, `root_description`) and `wsh --sealed [--via RELAY] objects user@host roots\|get\|call\|set\|snapshot\|describe\|watch\|types\|session` (sealed sessions only; JSON on stdout; exit 3 refused, 4 not found, 5 unsupported); a feature the host does not state is refused locally. Callback return values (`(callback:returns)`, a JS host notation) are not asked of it: it never lists `callback-returns`, so a callback it passes stays one-way. Not planned: a host in `wsh-server` (it has no object graph to expose, see `spec/objects.md` section 11); it serves no `wsh-objects` and refuses an `objects:` key capability. The wire is `spec/objects.md`; tested against a real page host through a recording relay (`test/rust/wsh-objects.test.mjs`) | **JS host, Rust or JS far side**; an rpc protocol on the existing `rpc` channel (no new message or feature string), so a released peer simply does not offer or open it. The Rust codec gained a CBOR-value read path so byte strings survive (the existing `rpc` channels still reject them) |
| Events through a handle (#219): `on(use(handle).path, type, listener)` | `@johnhenry/wsh/objects` (`exposeObjects({ handles })`); the host states `handle-events` in the `features` of its `roots` answer | **Client only** (`rust-v0.19.0`): `Target::subscribe` on a handle's `target()` and, in `wsh objects session`, `{"op":"watch","handle":...}`; refused locally unless the host states `handle-events`; releasing the handle ends the subscription. No Rust host | **JS host**; a new `subscribe` parameter (`handle`) on the existing `wsh-objects` rpc channel, offered only to a client that saw `handle-events`. A 0.50.0 host does not say it, and a new client then refuses to subscribe through a handle with a named `unsupported` error without sending anything; a 0.50.0 client cannot write such a request |
| Typed remotes (#219): `describeRootTypes`, `rootDescription`, `Remote<T>`, `wsh-objects-types` | `@johnhenry/wsh/objects` (the `types` method, the `types` option, `Remote<T>`, `RemoteRoots<T>`), `@johnhenry/wsh/objects-types` (the pure generator), the `wsh-objects-types` bin | **Client only, the data not the generator** (`rust-v0.19.0`): `ObjectsClient::root_description` and `wsh objects types ROOT` print the host's `types` answer as JSON; refused locally unless the host states `types`. No `.d.ts` generator and no `Remote<T>` in Rust; no Rust host | **JS host**; a new `types` method on the existing `wsh-objects` rpc channel and a `types` string in the `features` of its `roots` answer (no new message type or `ServerHello` feature). A 0.50.0 host does not state it, and a new client then refuses with a named `unsupported` error and sends nothing; a 0.50.0 client never calls it |
| An MCP face for named object paths (#219): `exposeObjects({ mcp: { tools } })`, `createPageHost({ expose: { ROOT: { mcp: { tools } } } })` | `@johnhenry/wsh/objects` (`handler.mcpTools`, `server.invoke`) served by `webmcpTools` / `serveMcpOverDuplex` on the `mcp` channel; the far side is any MCP client (`wsh-mcp --sealed`, `client.openRpc('mcp')`) | the far side only: `wsh --sealed --via <relay>/r/<id> mcp user@host` lists and calls these tools like any `mcp` tool; no Rust `wsh-objects` host | **JS-only host**; **wire: nothing new** (the existing `mcp` rpc channel and its methods, no feature string), so any released MCP-speaking peer reaches it |
| Interactive shell UI | none -- this SDK is a protocol client, not a terminal emulator; pair with xterm.js/ghostty-web | `wsh connect`, `wsh sftp` (line-oriented REPL) | **Deliberately not unified** -- a browser embeds a terminal widget the host page owns; a CLI process owns its own TTY |
| Attach / resume | `attachSession()`, `resumeSession()`, `WshSession.seq` | `attach_session()`, `resume_session()` | **Wire-unified** (`Attach`/`Resume`/`Presence`); `seq` = cumulative output bytes. `@johnhenry/wsh/server` honours `last_seq` (bounded ring, gap errors) and answers Presence with `channel_id`/`seq`; the Rust `wsh-server` does the same (`rust-v0.2.0`+; fixed 256 KiB ring) |
| Input lost with a connection, sent again on a resume (#384) | `resumeSession()`, `attachSession({ from })`, `WshSession.inputRecovery`, `WshClient({ inputLogBytes })`; host side in `@johnhenry/wsh/server` and `createMemoryHost` with `sessions` | **Host only** (`wsh-server`, from the release after `rust-v0.33.0`): it advertises `input-resume`, counts input per writer and answers `input_seq`. `wsh-client` never sends `writer_id`, so the host treats it as before: its `resume_session()` returns no session to type into, and `wsh attach` starts none, so there is nothing to send the input on yet | **Wire-unified, negotiated**: `writer_id` on `Open`/`Attach`/`Resume` goes only to a host that states `input-resume`, and `input_seq` only to a client that sent one, so every older peer sees what it always did |
| Reverse-connect / relay peer | `connectReverse()`, `trustRelayPeer()`; `@johnhenry/wsh/server`: `relay` option and `createReverseHost()` | `wsh reverse`, `wsh agent` (persistent, with startup-unit install) | **Wire-unified** (registration, discovery, signed peer records); **daemonization is CLI-only** -- a browser tab cannot be a background OS service. The Node relay is default-deny and bridges one operator per peer unless `maxOperatorsPerPeer` is raised (`busy:` reasons say so); E2E and bridged feature gates need `rust-v0.3.0`+ on the Rust side. **Several operators per peer (#93): both relays** (`maxOperatorsPerPeer`; `[relay] max_operators_per_peer`, default 1) **and both peers** (`createReverseHost({ maxOperators })`; `wsh --max-operators n reverse` / `agent run`, default 1), negotiated by `relay-multi-operator`; a Rust peer serving several operators does not seal bridges (see the reverse-mode notes), and the Rust relay leaves a peer connected when its operator leaves (and, since #297, closes the operators of a peer that carried a gateway when that peer leaves, as the JS relay does for every peer). The signed `KeyExchange` (`e2e-sign`) is carried by the Rust relay too |
| Post-quantum E2E (experimental) | `initiateE2E()` (WebCrypto ML-KEM-768 or `@noble/post-quantum` fallback) | `E2eKeyExchange` (`ml-kem` crate) | **Wire-unified** algorithm and transcript; key material backends differ by platform necessity |
| Unix-domain socket forwarding, both directions; named endpoints (#120) | `client.openUnix()`, `listenUnix()`, `forwardUnix()` (Node: `-L`/`-R` shapes with unix and TCP ends mixed), `openEndpoint()`, `forwardEndpoint()` (Node: the CLI's `-L SOCK:endpoint=NAME`); host: `gateway: { unix, endpoints }`, `createMemoryHost({ endpoints })` | `wsh-server` serves `OpenUnix`/`ListenUnix` (`[gateway] unix_connect`, `unix_listen`, `unix_replace_stale`, `unix_max_listeners`; same policy as the Node host); `wsh-client` has `open_tcp`/`open_unix`/`open_endpoint`/`listen_unix`/`listen_tcp`; CLI `wsh -L` / `-R` / `-N` with TCP, unix and `endpoint=NAME` ends, also through `--via` | **Wire-unified, both directions** (#145). A Rust host does not offer named endpoints (an in-page host does); the CLI reaches them. See [Forwarding with `wsh -L`](#forwarding-with-wsh--l---r---n) |
| Gateway flow control (#123) | credit per connection (`GatewayCredit`, feature `gateway-credit`); host caps for peers without it | `wsh-server` and `wsh-client`: 256 KiB per direction when both list `gateway-credit`; without it, per-connection and per-client byte caps (`max_buffered_bytes` 4 MiB, `max_client_buffered_bytes` 32 MiB) close the connection that exceeds them | **Wire-unified, negotiated**; an older peer on either side keeps working under the caps. `OpenUdp` flows are metered too (a datagram without credit is dropped) |
| The gateway of a reverse host, through a relay (#289): `OpenTcp`, `OpenUdp`, `ResolveDns`, `ListenRequest` and their answers carried to a host that turned it on | Operator: `client.openTcp()`, `openUdp()`, `listenTcp()` after `reverseConnect()` (refused locally unless relay and host state `relay-gateway`). Host: `createReverseHost({ gateway })` from `@johnhenry/wsh/server` (`allow`, `allowPrivate`, bounds; `udp`, `dns`, `reverse` each off unless given; `accept` returns `{ capabilities }` per operator). Relay: `relay: { carryGateway }` | Host: `wsh --relay-gateway-allow RULE [--relay-gateway-udp\|-dns\|-listen] [--relay-gateway-max-connections N] reverse\|agent run --capability gateway` (the `wsh-server` gateway, `wsh_core::gateway`). Relay: `wsh-server` `[relay] carry_gateway` (default true). Operator (#350): `wsh reverse-connect PEER RELAY -L ... -R ... [-N]` (TCP targets and TCP ports only; unix sockets and endpoints refused locally, exit 2; refused before anything is sent by a relay that does not state `relay-gateway`, and after the accept, nothing forwarded, by a host that does not); `wsh-client`'s `GatewayHandle` follows the host's `ReverseAccept.features` once bridged | **Wire-unified, negotiated (`relay-gateway`, implies `gateway-credit`), off unless the host's owner turns it on.** Both relays carry it to both hosts; sealed bridges carry it as sealed frames. Differences: the JS host grants per operator (`accept` -> capabilities), the Rust host per operator by fingerprint-scoped flags (`--relay-gateway-allow FINGERPRINT=RULE`, `--relay-gateway-udp-for\|-dns-for\|-listen-for`; an unscoped rule is every allowed operator's, #296), with destination rules rather than capability notation and no config table; the Rust host serves `OpenTcp`/`OpenUdp`/`ResolveDns`/`ListenRequest` only (as the JS one: no unix sockets or endpoints over a relay); `agent install` writes the flags into the unit |
| The gateway over a network the embedder supplies (#299): TCP, DNS, UDP and listening for a host with no sockets | `createMemoryHost({ gateway: { network, allow, allowPrivate, udp, dns, reverse } })`, the browser-safe `createReverseHost({ gateway: { network, ... } })`, and `createWshServer({ gateway: { network } })` (`@johnhenry/wsh/gateway` for your own host); the session, policy, credit and bounds are the Node gateway's, from the same code | No: the Rust `wsh-server` and CLI dial the machine's network only | **Wire-unchanged**: no new message, field or feature string (the host states `gateway`, `gateway-credit` as ever). `allow` may be left out for a network with only `listenTcp` (#347); every method gets `who` (#348) |
| A listener the host ends on its own (#346): `ListenClose` sent by the host, with `reason` | Host: `listenTcp({ end })` or the handle's `closed` (injected networks only; the Node host's own sockets do not end a listener by themselves). Client: states `gateway-listen-end`; `listenTcp()` / `listenUnix()` handles have `closed` (`{ byHost, reason }`) | Client: `wsh-client` states `gateway-listen-end`, `GatewayListener::ended_by_host()`; `wsh -R` prints it and keeps the session (`-N` with nothing left exits 3). Host: `wsh-server` and the CLI reverse host never end a listener by themselves (they already answer a client's `ListenClose` with one of the same id, which a client ignores) | **Wire-unified, negotiated** (`gateway-listen-end` in `Hello.features`; `ListenClose.reason` is a new optional field a client never sets). An older client is not told; an older host never sends it. Not over a reverse-host relay bridge |
| Room for input (#484): `InputCredit`, feature `input-credit` | Host: gives room to a client that states it (3 MiB, over every transport). JS client: does not state it, and is held up by the window of the transport as before, so its `signal()` can wait behind input | `wsh-server`: the same as the JS host; `wsh-client` states it, sends input only within the room, and signals at any time | **Wire-unified, negotiated**; not used over a relay bridge. A client that states it and does not keep to it is held up as one that does not |
| An error about one channel (#439): `Error.channel_id` | Host: sent to a client that states `error-channel`. Client: states it; such an error goes to `onError` and answers no request | `wsh-server`: the same; `wsh-client`: the same, the error is logged | **Wire-unified, negotiated**; without the feature the field is left out |
| A host that ends the session on purpose (#349): `Shutdown { reason }` before the close | `createMemoryHost().close(reason)`, the `accept()` handle's `close(reason)`, `bindSocket` likewise, and the page host's close / unload; client: states `shutdown-reason`, `client.shutdownReason`, `onClose` with `source: 'shutdown'` | `wsh`: `the host ended the session: REASON`, exit 3 (`-N`, `connect`); `wsh-client` states `shutdown-reason`, `WshClient::shutdown_reason()` | **Existing message** (`Shutdown`, 0x34), **negotiated** (`shutdown-reason` in `Hello.features`): sent for an embedder's close only to a client that states it. A released client is closed as before (a released JS client disconnected on a `Shutdown` without calling `onClose`) |
| Gateway half-close (#271) | `GatewayClose` is a half-close in both directions: nothing ends a connection but both sides having closed, an error, or `gateway.halfCloseIdleMs` (default 300000, `0` = never) of silence in BOTH directions on a half-closed one; the same bound on a memory host `createMemoryHost({ gatewayHalfCloseIdleMs })`, per named endpoint `{ open, halfCloseIdleMs }` (host and target endpoints), client `connect(url, { gatewayHalfCloseIdleMs })` and per connection `openEndpoint(name, { halfCloseIdleMs })` (JS only: `wsh-server` has the global `half_close_idle_secs` only, no per-endpoint or in-page form); origin FINs are passed on as a half-close and the client's later bytes still reach the origin | `wsh-server`: the same rule, `[gateway] half_close_idle_secs` (default 300, `0` = never); `wsh-client` `GatewayStream::pump` / `pump_with_idle(local, idle)` keep a half-closed exchange open the same way (they used to end it 200 ms after the host closed) and `write_all` works after the host's close; so do `wsh -L` / `-R`. The CLI's reverse host (`wsh reverse`, `wsh agent run`) holds an `OpenTcp` connection by the same rule since #285 (it ended it at the first `GatewayClose`, or at the origin's first end of file, before); a UDP flow there still ends at the operator's close, the half-close idle bound is its fixed 300 s, and its connections have no credit flow control. `OpenTcp` / `OpenUdp` / `ResolveDns` / `ListenRequest` are not on the spec's relay-forwardable list, so neither relay carries them to a reverse host: an operator behind a relay cannot open a gateway connection on one at all, whatever its `gateway` capability | **Wire-unified, nothing negotiated** (no message, field or feature string): a release before this one ended a half-closed connection a fixed time after the first `GatewayClose` (host: 1 s after the client's; client: 5 s), so against an older host a client that half-closes still loses what the origin sends later than a second, and an older client against a newer host is served as before (it half-closes and its own timer may end it sooner). Not protected: a peer that keeps one byte in either direction inside the bound holds its connection (and its slot under `maxConnections`) open; the connection cap and the byte budgets still apply. A side that had already half-closed and then loses its reader (destroy, a socket error or reset, an origin that is gone) sends a second `GatewayClose` with the reason `"discarded"` (no new field or feature string); an older peer ignores it, so against one the old behaviour (its idle bound, or never with `0`) stays. A program that half-closed and was killed is noticed since #282 (next row) |
| A half-closed local peer that went away (#282) | A forward's local program (the connector of a `-L`), or the caller of a Node host's reverse listener, that half-closed (FIN) and was then killed is noticed by a zero-length write probe every `halfCloseProbeMs` (default 2000, `0` = off; `forwardUnix` / `forwardEndpoint` per forward, `gateway.halfCloseProbeMs` per host) while the socket is half-closed, plus keep-alive on that schedule for TCP (Node 26 `setKeepAlive(true, delay, interval, count)`); on detection the socket is destroyed and the existing second `GatewayClose` `"discarded"` goes out; the forward reports `error.code === 'WSH_LOCAL_PEER_GONE'` to `onError` | `wsh-client` `GatewayStream::pump_watched` (the CLI's `-L` uses it; `-R` does not) and `wsh-server` for a reverse listener's callers wait for the kernel's hang-up on a duplicate of the descriptor (tokio `Ready::is_write_closed`: nothing is written, no interval) and give a TCP socket keep-alive on `[gateway] half_close_probe_secs` (default 2, `0` = off) once it is half-closed; `wsh_core::peer_watch` | **Wire-unified, nothing added** (the existing second `discarded` close carries the news; an older peer ignores a repeated close as before). Speed: unix at once (Node: within the probe interval); TCP killed with data unread at once (Node: within the probe interval); TCP exited with nothing unread when the peer's kernel drops the half-closed socket, about 60 s by default, then a keep-alive probe is reset. Asymmetries: Node is a timer, Rust is event driven, and only Node has a per-forward interval. Not watched without `gateway-lossless-close` (#286, the next row): an origin the host dialled and the local service of a `-R` / `listenUnix` (a complete close after the last byte is the normal end of a response, and the discard would drop what the other end has not read). Not covered: a peer that is frozen rather than gone; Windows (not watched: unchanged behaviour); a black-holed path |
| The answering side watched losslessly (#286): `gateway-lossless-close`, the `GatewayClose` reason `released` | Client: `connect(url, { gatewayLosslessClose })` (default states it), `forwardUnix({ reverse: true, halfCloseProbeAnswers })`. Host: `gateway: { losslessClose, halfCloseProbeAnswers }` on `createWshServer` / `createMemoryHost` / the reverse hosts. An origin the host dialled over the machine's sockets, and a reverse forward's local service, that half-closed and vanished release the connection; a connection of an injected network (`gateway.network`) is never probed | `wsh-server`: `[gateway] lossless_close`, `half_close_probe_answers` (default true; origins it dialled, TCP and unix). `wsh`: `-R` local service (`GatewayStream::pump_answering`), the reverse host's origins, `--no-half-close-probe-answers` (also written by `agent install`); `ConnectConfig.lossless_close` | **Wire-unified, negotiated by the feature `gateway-lossless-close` (both ends state it; behind a relay the operator in `ReverseConnect.features`, the host in `ReverseAccept.features`); no message or field added.** Without it from either end: the answering side is not watched, as before. Asymmetries: Node probes with a zero-length write, Rust waits for the write-closed readiness; a TCP peer that exited with nothing unread is noticed after about a minute on both; the Rust client states the feature in `Hello` always (a library option turns it off), a Rust operator (`wsh reverse-connect -L/-R`, #350) states `gateway-lossless-close` on an unsealed bridge to a peer whose record lists `gateway` (not on a sealed one, where it would have to be signed, #318), so there it gets the lossless close once the host acknowledges; behind a relay the host acknowledges the operator's statement with `gateway-lossless-close-ack` and the operator relies on it only then; the Rust CLI reverse host can decline with `--no-lossless-close`; a half-closed answering socket on another machine gets the longer keep-alive (`halfCloseProbeRemoteMs`, `half_close_probe_remote_secs`); the Rust watch costs one extra descriptor per watched connection. Not covered: a peer that is frozen rather than gone; Windows (not watched); an injected network |
| TCP reverse tunnels (`ListenRequest`, #98) | `@johnhenry/wsh/server` `gateway.reverse` (off by default; loopback unless the operator lists addresses; port allow-list, nothing below 1024 unless named; bounded listeners/connections/backlog/idle); client `listenTcp(port, { onConnection })` | `wsh-server` `[gateway] enable_reverse_tunnels` + `reverse_bind_addr` (off by default, loopback, client `bind_addr` ignored); **`reverse_ports`** (default `[0, "1024-65535"]`, a list replaces it), **`reverse_max_listeners`** 4, **`reverse_max_connections_per_listener`** 16, **`reverse_backlog`** 8, **`reverse_idle_secs`** 300, with the Node host's defaults and refusal sentences (the next `rust-v` release; **breaking** for a deployment that listened below 1024 or kept a quiet tunnel for more than 5 minutes, see the CHANGELOG) | **Wire-unified** (`ListenRequest`/`ListenOk`/`ListenFail`/`InboundOpen`/`InboundAccept`; the JS host sends the real `peer_addr`/`peer_port`); **same bounds on both hosts**. Accepted connections are metered by `gateway-credit`. The Rust idle limit watches only a connection the relay is reading (one parked on the client's credit is bounded by the credit window and the caps instead) |
| UDP (`OpenUdp`) as WebTransport datagrams (#124) | `client.openUdp()` over WebTransport when both ends list `gateway-datagram`: payloads are datagrams (4-byte flow id + payload), read from `maxDatagramSize`; oversize goes on the control stream (or drops); bounds: flows, packet and byte rates, idle; policy as TCP. Host: `gateway.udp`; Playwright test from Chromium | `wsh-server` (the next `rust-v` release): the socket is `connect()`ed to the checked address, with **the same bounds as the JS host**: `udp_max_flows` 16, `udp_packets_per_second_per_flow` 500, `udp_packets_per_second_per_client` 2000, `udp_bytes_per_second_per_client` 4 MiB (both directions, `0` = no limit), `udp_idle_secs` 60 counted in both directions, on BOTH paths. **Over WebTransport it lists `gateway-datagram` in `ServerHello.features`** (`udp_datagrams`, default `true`) and, for a client that lists it too, carries the payloads as datagrams `[gateway_id u32 BE][payload]` (a datagram for an unknown flow or one that is malformed is dropped); the limit is read from the QUIC connection for every payload (`max_datagram_size`) and a payload over it goes on the control stream as `GatewayData`, or is dropped with `udp_oversize = "drop"`. A client that did not list the feature, and every WebSocket client, is served over the control stream (one `GatewayData` per datagram) exactly as before. No `gatewayStats()` counters yet (the Node host's `datagramsFromClient`, `rateDropped`, ...); drops are logged at `debug` | **Same on both hosts** (negotiated by `gateway-datagram`: a released peer on either side keeps the reliable path). Tested end to end: the JS client over a real QUIC session against the Rust binary (`test/rust/wsh-rust-server-udp-datagrams.test.mjs`) and unit tests of the framing, the policy and the bounds; **not tested**: a browser (Chromium) against the Rust server (the Playwright test runs against the Node host), and datagrams on a sealed session (WebTransport is never sealed on `wsh-server`, and the JS client sends none when it seals) |
| Gateway destination policy by resolved address | `@johnhenry/wsh/server` `gateway`: resolved address checked, `allowPrivate` | fixed in the Rust release after `rust-v0.6.0`: a loopback/private/link-local/ULA/CGNAT/unspecified/multicast address is refused after resolution unless a rule names it, and the server connects to the address it checked. From the next `rust-v` release the check is the Node host's classifier (only global unicast is public; metadata, documentation, benchmarking, Teredo, reserved space, IPv6 outside `2000::/3`, and the 6to4, NAT64 and mapped forms judged by the IPv4 address they carry), with the class names in its refusal log; an address-range or literal rule still permits any class, and there is no `allowPrivate` switch (a rule names private space) | **Same classes on both sides**, checked by `spec/address-class.vectors.json` (a Rust server released before that dialled a few addresses the Node host refuses: 6to4, Teredo, the documentation and benchmarking ranges, `240.0.0.0/4`, `168.63.129.16`; a server before `rust-v0.6.0` still has the name-only check) |
| Operator proof to the peer, sealed bridge, signed initiator half (#117) | `reverseConnect(.., { sealed, requirePeerProof })`; host `createReverseHost({ requireOperatorProof })`; relay lists `operator-proof` | **Operator proof: yes.** The Rust relay lists `operator-proof` and carries `ReverseChallenge`/`ReverseProof`/`ReverseConnect.features`; `wsh reverse-connect` answers a challenge (`--operator-proof` / `--no-operator-proof`; by default only for a peer that registered the `operator-proof` capability, because a released Rust host cannot decode the field); `wsh reverse` / `wsh agent run` challenge, verify BEFORE accepting, and take `--require-operator-proof` and `--allow-operator`. **Sealed bridge and both signed `KeyExchange` halves: yes** (`wsh reverse-connect --sealed`; a host with an identity states `e2e` / `e2e-sign` / `e2e-sealed` in its `ReverseAccept` once it has proven the operator). The exchange is byte-identical to JS (transcripts compared against vectors printed by the JS code), hybrid X25519+ML-KEM-768 negotiated exactly as JS does, X25519 when the peer lists no ML-KEM key. A host started with `--require-operator-proof` REQUIRES the sealed bridge (the JS rule): until the key exists it hears and sends nothing but the key exchange, and drops a bridge that has not sealed in 10 s; an operator that does not seal gets no answer to its plain messages. Every message that would cross the relay travels as an `EncryptedFrame` on channel 0; a plain message (wrapped or not) is dropped; **a frame that does not open (tampered, replayed, reordered) closes the bridge** (stricter than the JS host, which drops the frame and ignores the rest). Not covered: a direct or pipe-relayed connection, and `GatewayData` outside a reverse bridge (#155) | **Wire-unified, negotiated** (`ReverseConnect.features`, `operator-proof`, `e2e-sealed`); both implementations seal a reverse bridge |
| Channel binding of the login signature (#119) | `requireChannelBinding` (client and server); kinds `host`, `cert-hash`, `tls-exporter` | Kind `host`: the client binds to the proven host key (`--require-channel-binding`, and it honours `channel-binding-required`), and `wsh-server` offers it and can require it (`[server] require_channel_binding`, needs `host_key`). `cert-hash`: in the Rust client when the connection is pinned to exactly one certificate (`--cert-hash`, `ConnectConfig.cert_hash`); `tls-exporter`: not in Rust | **Wire-unified, negotiated** (`channel-binding:<kind>` features); verified against the spec's test vectors |
| Pipe relay (#118) | `@johnhenry/wsh/pipe-relay` | operator side only (#145): `wsh --via wss://relay/r/<id> user@host command...` (also `connect`, `scp`, `ls`, `sftp`, `copy-id`), or the URL as the target. The host side of a pipe is not implemented in Rust. As on a direct connection the Rust client verifies the host-key proof (`host-key` / `host-key-sig` over its own nonce) before sending a credential, pins only a proven key, and binds the login to it (channel binding `host`; `test/rust/wsh-cli-identity.test.mjs`); the pipe-relayed session itself is not sealed (see Security model). `wsh -N -L` exits non-zero when the host drops the session (#156), and the error lines show the relay and a shortened id, never the whole rendezvous id | **Deliberately a relay without wsh parsing** -- nothing to unify on the wire. `--via` keeps `user@host` as the identity: its key is recorded in `known_hosts` under `host:port` (what a direct connection uses), never under the relay's address; a URL target is recorded under the URL's own authority, i.e. the relay's. The URL is not saved to `last_session.json` (the id is a capability) |
| Execution targets (#121): `Open.target`, `FileOp.target`, `OpenEndpoint.target`, `ListTargets` / `TargetList` | host: `targets` on `createWshServer` / `createMemoryHost` (own backends and `authorize(who, { target, kind })` per target, `requireTarget`); client: `openSession({ target })`, `exec(.., { target })`, `fileOperation(.., { target })`, `openEndpoint(.., { target })`, `listTargets()` | CLI: `wsh --target NAME [user@]host [command...]` and `wsh connect` (exec and shells only; every other subcommand, `-L`/`-R`/`-N` and `--share` refuse `--target`), `wsh targets [user@]host [--json]`; the client's `open_session(SessionOpts { target })` and `list_targets()` (file and endpoint calls send no target). **A Rust host with targets: not built**: `wsh-server` states no `targets`, refuses a request that names one and answers `ListTargets` with an error | **Wire-unified, negotiated** (`targets` feature; every new field optional, never sent to a host that did not advertise it) |
| Operator-side shared folders (`--share`, #159) | host side: `onShare(name, fs, who)` on `createMemoryHost` / `createWshServer` / `createReverseHost` (the host *uses* the operator's directories; `fs` is an object of async file operations, also shaped like an `fs` backend; `fs.root` is the operator's advisory, unverified path for the share, #164). The JS client does not offer shares | CLI side: `wsh --share NAME=/abs/dir[:ro\|:rw]` offers them, with each directory's path unless `--share-hide-path` (`wsh_client::share`, `wsh-cli`'s `sharefs`: descriptor-relative, never follows a link, see [Sharing a directory](#sharing-a-directory-with-the-host-wsh---share-159)); unix only. **A Rust host that uses shares: not built** (`wsh-server` does not state `shares`) | **Wire-unified, negotiated**: the host states the feature `shares`; the client sends one `ShareOffer` after login (opcodes `0xa8` `ShareOffer`, `0xa9` `ShareRequest`, host to client, `0xaa` `ShareReply`). No change notification, no sharing over `reverse-connect` |
| Sealed session: any authenticated connection incl. gateway/endpoint data (#155) | host `sealSession: 'offer' \| 'require'` (stage b); client `connect(url, { sealSession: false \| 'auto' \| true })` (stage c) | `wsh --sealed ...` (or automatic against `e2e-session-required`) seals a direct or pipe-relayed session; `wsh-server` offers or requires it on WebSocket (`[server] seal_session = "off" \| "offer" \| "require"`, needs `host_key`; `require` refuses WebTransport, WISP tunnels and password logins, and closes a connection that logged in and did not seal within `[server] seal_timeout_secs`, default 30, 0 = none, #244 -- the JS hosts' `sealTimeoutMs`, default 30000; with it on, the typed rpc channels (`wsh-host`, and `wsh-fs` when `[rpc] fs_root` is set) are offered in virtual data mode, #191: stated `rpc-virtual` instead of `rpc`, riding `SessionData` inside the seal, with the same credit accounting and the same per-key capability checks as stream-mode rpc) | **Wire-unified, negotiated** (`e2e-session`, `e2e-session-required`, `KeyExchange` for the connection's session id, `EncryptedFrame` channel 0) |
| Refusal event with stable reason codes (`onRefused`, #163) | `onRefused({ reason, who, detail })` on `createMemoryHost` / `createWshServer` / `createReverseHost`; `REFUSAL_REASONS` from `@johnhenry/wsh/host` | none: `wsh-server` and `wsh reverse` log a refusal, they have no callback (an embedding process has none) | **JS-only** -- a host-side callback of the embedding API, no wire change |
| `AuthOk.ttl` enforced, `token` opaque (#125) | `connectionTtlMs`; `client.authTtl` | `wsh-server` sends `ttl: 0` (no lifetime promised; `session_ttl` is the lifetime of a *detached* session) and an HMAC token that nothing accepts back | **Wire-compatible**: both fields are still sent (released peers require them). **Changed in the Rust server after `rust-v0.6.0`**: it used to send `session_ttl` (86400), which nothing enforced. The Rust client ignores `ttl` |
| A connection that never completes its login is closed (#248) | host `loginTimeoutMs` (`createWshServer`, `createMemoryHost`, `createConnectionFactory`; default 60000, 0 = none); `onRefused` reason `login-timeout` | `wsh-server` `[server] login_timeout_secs` (default 60, 0 = none): also counts the TLS handshake and WebSocket upgrade, and covers WebTransport; sends the same `AuthFail` text | **Wire-compatible**: an ordinary `AuthFail`, which every released peer reads; nothing negotiated. **A default that now ends connections**: a login that takes longer than 60 s from the accept (a client with a raised `timeout` waiting on a person) is closed; raise it or set 0 |
| `clientEnv` allow-list (#126) | default `TERM`, `COLORTERM`, `LANG`, `LANGUAGE`, `LC_*` | `wsh-server`: the same default; `[server] client_env = true` (everything, the old behaviour), `false` (nothing) or a list of names / `PREFIX*` (replaces the default) | **Both hosts**; wire unchanged. **Breaking default in the Rust server**, see the CHANGELOG |
| `authorized_keys` options (#122): `restrict`, `permit-*`, `no-pty`, `command=`, `max-sessions=` | `auth.authorizedKeys` lines with options on `createWshServer` / `createMemoryHost`; `parseAuthorizedKeyEntries()` | `wsh-server` reads `~/.wsh/authorized_keys` (then `~/.ssh/authorized_keys`) | **Same rules and the same vectors on both hosts** (`spec/key-options.vectors.json`, run by the JS suite and a Rust test); an option that is not understood keeps the key out, on both. See [Authorized-key options](server.md#authorized-key-options-122) for the per-host column |
| Per-key capabilities and expiry (#122): `capabilities="..."`, `expires="..."`; `authorize()` may return a set | every entry the host has: `Open` kinds, `FileOp` read vs write, gateway TCP/UDP/unix/endpoint open and listen, MCP discovery and calls, targets, rpc channels, relay; refusals through `onRefused` (`not-permitted`, `key-expired`) | the same, except **no endpoints and no targets** (`endpoint:` / `target:` parse and grant nothing; such requests are refused); refusals are logged, there is no callback; no `authorize` | **Same grammar, same vectors, same refusal codes on both hosts**; default-deny only for a key whose line has `capabilities`. Neither covers sessions already open, see [Security model](security.md#security-model) (**gateway connections and reverse listeners are the exception: both hosts end them at the key's `expires`, #297; the Rust CLI reverse host has no grants with an expiry**). The notation is written in `spec/capabilities.md` and its vectors (`spec/capabilities.vectors.json`, `version` 1) ship in the npm package and are run by both; the Rust server's subset is stated by refusal: a key line with an `objects:` capability is refused at load (`unknown-capability`) |
| A session over a caller-supplied duplex (#220): `serveWshOverDuplex`, `connectWshOverDuplex` from `@johnhenry/wsh/duplex` | exported, browser-safe; sealed by default | none: the Rust server and client dial a WebSocket, TLS or a pipe relay (a pipe relay carries the same bytes) | **Unified on the wire** (nothing new); the binding is the JS implementation's |
| `permits(capabilities, request)`, `@johnhenry/wsh/identity` (fingerprint, pod id, OpenSSH line, `authorized_keys` line builder), the `GATEWAY_FAIL` table, `serveMcpOverDuplex`, `createDuplexPeer({ who, permit })` (#220) | exported pure functions and seams of the JS package, browser-safe | none: the Rust server and CLI export no library function of these; the Rust server sends the same `GatewayFail` numbers, with `5` meaning "gateway disabled"; the Node gateway sends `8` for a timeout (older Node gateways sent `5`, so a reader still takes a `5` as "disabled, or a timeout from an older Node gateway") | **Notation unified by vectors**; the functions are the JS implementation's and are not a wire feature |
| Why a connection closed (#240): `WshClient.onClose(info)`, `closeInfo`, and `close()` as `disconnect()` | `{ source, code, reason, wasClean }` for the WebSocket, QMux and WebTransport transports (`source: 'shutdown'` when the host sent a `Shutdown`, #349); a custom transport may say or not | none: the Rust client has no close-reason API | **JS-only**; nothing on the wire (the reason is the close frame's own) |
| Session recording/replay | `SessionRecorder`/`SessionPlayer` (asciicast-v2-shaped JSON) | none | **JS-only** -- no current Rust consumer needs playback; the vocabulary is asciicast v2's, so a Rust port could share it |
| Self-signed cert pinning | `serverCertificateHashes` (WebTransport option) | `--cert-hash <sha256>` (repeatable) and `ConnectConfig.cert_hash`/`cert_hashes`, with the same rules (SHA-256, ECDSA P-256, at most 14 days); `wsh-server` prints its certificate hash at start-up. Without a pin the certificate is validated against the system trust store; `--insecure-skip-cert-verification` is the development-only opt-out | **Not a wire concept**; a default changed in the Rust client, see the CHANGELOG |

### Build and test

```sh
cargo build --workspace
cargo test --workspace
```

The Node-to-Rust cross-implementation tests (`test/rust/*.test.mjs`) spawn
the real `wsh-server` binary and drive it with this repo's own JS client --
they're kept out of the default `npm test` glob so JS-only contributors
never need a Rust toolchain. Build the release binary first (or set
`WSH_SERVER_BIN` to point at one), then:

```sh
cargo build --release -p wsh-server
npm run test:rust
```

#### Requirements

What each part of the repository needs on the machine. `npm install` and `cargo` provide none of the system tools.

| Command | Needs |
|---|---|
| `npm test`, `npm run typecheck`, `npm run examples` (the JavaScript side) | Node.js 26 or later and npm, installed with `npm install --no-save --include=optional` (there is no lockfile). No Rust toolchain and no browser. `git` is used to list the documentation files when it is there. The tests of WebTransport skip, with the reason, where the optional native `@fails-components/webtransport` packages did not install |
| `cargo build --workspace`, `cargo test --workspace` | a stable Rust toolchain with `cargo` (no version is pinned; CI uses the current stable) and a C compiler, because `ring` and `aws-lc-sys` in `Cargo.lock` compile C. `aws-lc-sys` also lists `cmake` among its build dependencies. `cargo fmt` and `cargo clippy` need the `rustfmt` and `clippy` components |
| `npm run test:rust` | the release binaries (`cargo build --release -p wsh-server -p wsh-cli`, or `WSH_SERVER_BIN` and `WSH_BIN`), `cargo` (it builds the examples of `wsh-core`), plus `openssl` (reads the server certificate's fingerprint), `ps` and `mkfifo`. One `wsh-cli.test.mjs` case skips without `/usr/bin/script` |
| `npm run test:browser` | Chromium for Playwright: `npx playwright install chromium` (CI adds `--with-deps`). CI also builds `wsh` first (`cargo build -p wsh-cli`) and passes it as `WSH_CLI_BIN` |

On NixOS the nixpkgs attributes are `cargo rustc rustfmt clippy gcc cmake openssl procps coreutils util-linux`.

### Codegen: regenerate, don't hand-edit

`crates/wsh-core/src/messages.gen.rs` is generated from `spec/wsh-v1.yaml`
by `spec/codegen.mjs`, alongside the JS (`src/messages.gen.mjs`) and
Markdown (`spec/wsh-v1.md`) outputs -- all three come from the same schema
and must never be hand-edited. After changing `wsh-v1.yaml`:

```sh
npm run codegen        # regenerate all three outputs
npm run codegen:check  # CI check: fails if any output has drifted from the schema
```

### Release binaries

Each `rust-vX.Y.Z` release carries prebuilt `wsh-server` and `wsh` binaries for four targets (see [Install](#install)):

- `x86_64-unknown-linux-gnu`
- `aarch64-apple-darwin`
- `x86_64-apple-darwin`
- `i686-unknown-linux-musl` (a statically linked 32-bit build, for guest images that emulate 32-bit x86)

Each target produces two archives, each containing a single binary at the archive root:

```
wsh-server-<target>.tar.gz   # binary: wsh-server
wsh-cli-<target>.tar.gz      # binary: wsh
```

plus one `SHA256SUMS` file covering every archive in the release. These names are a stable contract that downstream
consumers pin and download by: do not change them without coordinating downstream.

`wsh --version` and `wsh-server --version` print the workspace version the binary was built from (`wsh X.Y.Z`), which is the
number in the `rust-vX.Y.Z` tag. Binaries of `rust-v0.9.0` to `rust-v0.10.0` printed a fixed `0.1.0`, so against one of those the
version cannot be read from the binary (look for a flag in `wsh --help` instead).

### Releasing

For maintainers. Tagging `rust-vX.Y.Z` (or running the `Release Rust binaries` workflow manually with a tag input) builds and
publishes the archives above to a GitHub Release. The crates are not published to crates.io (`publish = false` on all four).
The CLI reference ([`rust-cli.md`](rust-cli.md)) is generated from the built binaries and checked in CI: after a change to a
command or option, run `cargo build --workspace && npm run cli-reference` and commit the result.

## Related projects

- **[`@johnhenry/browsermesh-netway`](https://github.com/johnhenry/browsermesh)** takes a `WshClient` as its gateway backend
  and the rest of browsermesh meets wsh in several places (see [wsh and browsermesh](browsermesh.md)).
- **The Rust crates** in [`crates/`](../../crates) (`wsh-core`, `wsh-client`, `wsh-cli`, `wsh-server`) are a native
  implementation of the same wire protocol, versioned separately (`rust-v*` tags) and generated from the same
  `spec/wsh-v1.yaml`; see [Rust implementation](#rust-implementation) for what each side can do.
- **Downstream consumers** download the Rust release binaries by their archive names, which is why those names are a stable contract
  (see [Release binaries](#release-binaries)).
