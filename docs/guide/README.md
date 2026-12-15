# Guides

Task-oriented pages: each one takes a job from start to a working result. The dense, complete material (every option, every
default, the protocol) is in the [reference](../reference/api.md), and the wire protocol itself is in [`spec/`](../../spec).
Blocks that start with `// runnable` are run as written by the repository's checks.

| Guide | You will |
| --- | --- |
| [Getting started](getting-started.md) | start a host and a client in one file, then over a real socket on loopback; make and authorize a key |
| [The handshake by hand](handshake-by-hand.md) | run the login and one command frame by frame, to see the protocol |
| [Client guide](sessions-and-keys.md) | open a terminal, run one-shot commands, detach and resume, pin a host key, seal a connection, manage keys, use files and RPC channels |
| [Node server](server.md) | run a host with `createWshServer`: keys and capabilities, exec and pty, files, passwords, sessions, MCP tools, WebTransport, relays |
| [Hosts in a page, relays and remote objects](hosts.md) | host a page, test against a host in memory, use remote objects, run a session over a duplex, bridge MCP over stdio |
| [Gateway, forwarding and Wisp](gateway.md) | reach TCP, UDP, DNS and Unix sockets through a host; guard addresses; run a Wisp relay on your own computer |
| [Rust CLI and server](rust.md) | run commands, forward ports and share directories with the `wsh` binary; run `wsh-server` |

Every export of every entry point is listed in the [API index](../api/README.md).

The runnable files in [`examples/`](../../examples/README.md) show the same things in more detail, and the
[security model](../reference/security.md) says what wsh protects and what it does not. For how wsh and
[browsermesh](https://github.com/johnhenry/browsermesh) fit together, see [`spec/wsh-and-browsermesh.md`](../../spec/wsh-and-browsermesh.md).
