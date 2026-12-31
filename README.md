# @johnhenry/wsh

[![npm version](https://img.shields.io/npm/v/%40johnhenry%2Fwsh.svg)](https://www.npmjs.com/package/@johnhenry/wsh)
[![CI](https://github.com/johnhenry/wsh/actions/workflows/ci.yml/badge.svg)](https://github.com/johnhenry/wsh/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/%40johnhenry%2Fwsh.svg)](LICENSE)

Browser-native remote command execution over WebTransport and WebSocket, with Ed25519 authentication.

wsh lets a browser, a Node process or a native command log in to a remote machine with a key and run shells, commands, file transfers,
network forwards and MCP tools over one multiplexed connection. It speaks its own binary protocol (CBOR messages over WebTransport
streams or QMux-multiplexed WebSocket), with challenge-response login, resumable sessions and an optional end-to-end sealed session.
The client and the optional Node server are JavaScript, and a native Rust implementation of the same wire protocol lives under [`crates/`](crates).

Full documentation: [opensource.johnhenry.me/wsh](https://opensource.johnhenry.me/wsh/)

## What it does

- **Key login.** Ed25519 challenge-response through Web Crypto, with a transcript that binds the username and session; `authorized_keys` lines can carry capabilities and an expiry.
- **Two transports, one API.** WebTransport (native streams) and WebSocket (QMux-multiplexed streams), with self-signed certificate pinning for pages.
- **Sessions you can resume.** PTY and exec sessions that survive a dropped connection, with recording and playback.
- **More than a shell.** File transfer, a gateway for TCP, UDP and DNS from the host, remote objects, and MCP tools.
- **Reachable anywhere.** Reverse mode and relays, a host inside a page, and a sealed session that a relay cannot read.
- **Two implementations.** JavaScript, and a native Rust client and server for the same wire protocol.

The full list is under [Features](docs/reference/api.md#features).

## Install

**The `wsh` command** (a native binary, for macOS and Linux; not on npm):

```sh
curl -fsSL https://raw.githubusercontent.com/johnhenry/wsh/main/scripts/install.sh | sh
```

It installs `wsh` from the newest [`rust-v*` release](https://github.com/johnhenry/wsh/releases?q=rust-v&expanded=true) into `~/.local/bin`
(`WSH_SERVER=1` adds `wsh-server`). The archives are listed on each `rust-v*` release; the `v*` releases are the npm package and have
none. Details and other ways: [docs/reference/rust.md](docs/reference/rust.md#install).

**The JavaScript library:**

```bash
npm install @johnhenry/wsh
```

Use the scoped name: the unscoped `wsh` package on npm is a different project. The library needs a browser or **Node.js 26 or
later** (`engines.node`). It has no runtime dependencies; five optional peer dependencies are loaded only by the entry points that
use them:

| Peer dependency | Needed by |
|-----------------|-----------|
| `ws` | `@johnhenry/wsh/server` (the WebSocket listener), the Node side of `@johnhenry/wsh/pipe-relay`, and `createWispRelay` / `wsh-wisp` |
| `@fails-components/webtransport` and `@fails-components/webtransport-transport-http3-quiche` | WebTransport in `@johnhenry/wsh/server` (optional; WebSocket works without them) |
| `@modelcontextprotocol/sdk` | MCP clients you pass to the `mcp` option of `@johnhenry/wsh/server` or wrap with the MCP transport over `openRpc('mcp')` (your code creates the `Client`) |
| `@mercuryworkshop/wisp-js` | only the deprecated `loadWispCodec()` of `@johnhenry/wsh/wisp`; the Wisp core and relay do not use it |

Or via CDN:

```html
<script type="module">
  import { WshClient, generateKeyPair } from 'https://esm.sh/@johnhenry/wsh';
</script>
```

## Quick Start

```js
// runnable-exempt: dials a wss:// host that must already exist; the next page runs a host and a client in one file
import { WshClient, generateKeyPair } from '@johnhenry/wsh';

// Generate an Ed25519 key pair. Non-extractable (the default): this page's code can sign with the private key
// but nothing can read it out. Authorize it on the host by exporting the PUBLIC half
// (`exportPublicKeySSH(keyPair.publicKey)`); keep keys across reloads with `WshKeyStore`.
const keyPair = await generateKeyPair();

// Connect to a wsh server
const client = new WshClient();
const sessionId = await client.connect('wss://shell.example.com', {
  username: 'alice',
  keyPair,
  transport: 'ws',
});

// Open a PTY session
const session = await client.openSession({
  type: 'pty',
  command: '/bin/bash',
  cols: 120,
  rows: 40,
});

// Handle output
session.onData = (data) => {
  const text = new TextDecoder().decode(data);
  process.stdout.write(text);
};

// Write input
await session.write('echo hello world\n');

// Resize the terminal
await session.resize(160, 50);

// Close when done
await session.close();
await client.disconnect();                                    // `client.close()` is the same call
```

That dials a host that already exists. To run a host and a client in one file, on one machine, start with
[Getting started](docs/guide/getting-started.md). Then: [one-shot commands](docs/reference/client.md#one-shot-command-execution),
[running your own host](docs/guide/server.md), and the [runnable examples](examples/README.md).

## What is in the package

Every import below is a subpath of `@johnhenry/wsh`. All of them are browser-safe except `/server`
([sizes](docs/reference/browser.md#browser-entry-points-the-connection-factory-and-bundle-size)).

| Entry point | What it is | Reference |
| --- | --- | --- |
| `@johnhenry/wsh` | the client: `WshClient`, `WshKeyStore`, keys, signing, recording | [client](docs/reference/client.md) |
| `@johnhenry/wsh/server` | the Node host: `createWshServer`, relay, pipe relay, gateway (Node only) | [server](docs/reference/server.md) |
| `@johnhenry/wsh/memory` | `createMemoryHost()`, a host inside this JavaScript realm | [hosts](docs/reference/hosts.md) |
| `@johnhenry/wsh/page` | `createPageHost()`, a page as a host, with WebMCP tools | [hosts](docs/reference/hosts.md) |
| `@johnhenry/wsh/http-fetch` | `createHttpFetch()`: a host asks its operator for an HTTP request | [rpc](docs/reference/rpc.md#http-fetch-a-host-asks-its-operator-for-an-http-request-356) |
| `@johnhenry/wsh/http-fetch-operator` | `createHttpFetchOperator()`: the operator that answers it, under its own rules (Node) | [rpc](docs/reference/rpc.md#answering-the-operator) |
| `@johnhenry/wsh/host` | the pieces under the hosts, for your own transport: `createConnectionFactory` | [browser](docs/reference/browser.md#browser-entry-points-the-connection-factory-and-bundle-size) |
| `@johnhenry/wsh/reverse` | `createReverseHost()`: dial out to a relay and serve the operator it bridges | [relay](docs/reference/relay.md) |
| `@johnhenry/wsh/pipe-relay` | the pipe relay: rendezvous and byte copying, no keys | [relay](docs/reference/relay.md) |
| `@johnhenry/wsh/relay-policy` | the relay policy format and its checker | [relay](docs/reference/relay.md) |
| `@johnhenry/wsh/gateway` | the gateway session and its policy, with no Node under it | [gateway](docs/reference/gateway.md) |
| `@johnhenry/wsh/address-guard` | which addresses a gateway may dial: `classifyAddress`, `dialChecked` | [gateway](docs/reference/gateway.md) |
| `@johnhenry/wsh/objects` | remote objects: a page's objects reached over a session | [objects](docs/reference/objects.md) |
| `@johnhenry/wsh/objects-types` | `describeRootTypes`: the `.d.ts` text for a remote root | [objects](docs/reference/objects.md) |
| `@johnhenry/wsh/mcp-stdio` | the stdio MCP bridge behind `wsh-mcp` | [mcp](docs/reference/mcp.md) |
| `@johnhenry/wsh/capabilities` | `permits()`: the key-capability notation as a pure function | [server](docs/reference/server.md) |
| `@johnhenry/wsh/identity` | a key as fingerprint, pod id and `authorized_keys` line | [api](docs/reference/api.md#glossary) |
| `@johnhenry/wsh/duplex` | a whole wsh session over a duplex of messages another library provides | [hosts](docs/reference/hosts.md) |
| `@johnhenry/wsh/wisp` | the Wisp frames, core (guard, session, transports) and relay | [relay](docs/reference/relay.md) |
| `@johnhenry/wsh/testing` | QMux codec and in-process test doubles (experimental) | [browser](docs/reference/browser.md#browser-entry-points-the-connection-factory-and-bundle-size) |

| Command | What it does | Reference |
| --- | --- | --- |
| `wsh-http-fetch` | makes the HTTP requests a host asks for, from your computer, under rules you give | [rpc](docs/reference/rpc.md#the-command-wsh-http-fetch) |
| `wsh-mcp` | a stdio bridge so an MCP client can reach an MCP server behind a wsh host | [mcp](docs/reference/mcp.md) |
| `wsh-objects-types` | prints the TypeScript declarations for a host's remote objects | [objects](docs/reference/objects.md) |
| `wsh-wisp` | a Wisp relay on your own computer | [relay](docs/reference/relay.md) |
| `wsh` (Rust) | the native client: run a command, forward ports, share a directory | [install](docs/reference/rust.md#install), [commands](docs/reference/rust-cli.md) |
| `wsh-server` (Rust) | the native host | [install](docs/reference/rust.md#install), [commands](docs/reference/rust-cli.md#wsh-server), [config file](docs/reference/wsh-server-config.md) |

The Rust commands are built from [`crates/`](crates) and released as binaries under `rust-v*` tags on the
[releases page](https://github.com/johnhenry/wsh/releases?q=rust-v&expanded=true) (`scripts/install.sh` fetches the newest); they are not on npm.

## Documentation

**Guides** ([`docs/guide/`](docs/guide/README.md)) take a job from start to a working result; the **reference** pages below are the dense, complete
material.

| Guide | What is in it |
| --- | --- |
| [Getting started](docs/guide/getting-started.md) | a host and a client in one file, then over a real socket on loopback; keys and authorization |
| [The handshake by hand](docs/guide/handshake-by-hand.md) | the login and one command, frame by frame |
| [Client guide](docs/guide/sessions-and-keys.md) | terminal sessions, one-shot commands, detach and resume, pinning a host key, sealing a connection, keys, files, RPC channels |
| [Node server](docs/guide/server.md) | `createWshServer`: keys and capabilities, exec and pty, files, passwords, sessions, MCP tools, WebTransport, relays |
| [Hosts, relays and remote objects](docs/guide/hosts.md) | the in-memory host, a page as a host, the pipe relay, remote objects, a session over a duplex, `wsh-mcp` |
| [Gateway, forwarding and Wisp](docs/guide/gateway.md) | TCP, UDP, DNS and Unix sockets through a host, the address guard, a Wisp relay on your own computer |
| [Rust CLI and server](docs/guide/rust.md) | `wsh` and `wsh-server`: commands, forwarding, sharing, and where Rust and JS differ |

| Reference | What is in it |
| --- | --- |
| [Client guide](docs/reference/client.md) | one-shot commands, stdin, why a connection closed, attach and resume, certificate pinning, cancelling |
| [Node server](docs/reference/server.md) | `createWshServer`: authorized keys and capabilities, TLS, sessions, host key, channel binding, passwords, files, targets |
| [Hosts](docs/reference/hosts.md) | the in-memory host, a page as a host, a session over a duplex |
| [Gateway](docs/reference/gateway.md) | TCP, UDP and DNS egress, reverse tunnels, Unix sockets and named endpoints |
| [Relay and reverse mode](docs/reference/relay.md) | reverse hosts, operator proof, sealed sessions, the pipe relay, a Wisp relay |
| [Remote objects](docs/reference/objects.md) | objects over a session, handles, callbacks, typed remotes |
| [MCP](docs/reference/mcp.md) | MCP tools through the control channel, and `wsh-mcp` |
| [RPC channels](docs/reference/rpc.md) | typed JSON-RPC channels (`client.openRpc`) |
| [Browser](docs/reference/browser.md) | entry points, bundle sizes, browser support, browser tests |
| [API index](docs/api/README.md) | every export of every entry point, one page each, generated from the source |
| [API and protocol](docs/reference/api.md) | features, **[glossary](docs/reference/api.md#glossary)**, QMux, exports at a glance |
| [Rust implementation](docs/reference/rust.md) | install, the crates, `wsh` and `wsh-server`, capability matrix, build |
| [Rust command-line reference](docs/reference/rust-cli.md) | every `wsh` and `wsh-server` command and option, generated from `--help` |
| [`wsh-server` config reference](docs/reference/wsh-server-config.md) | every key of the server's config file, with type and default |
| [Security model](docs/reference/security.md) | what wsh protects, and what it does not |
| [Errors and troubleshooting](docs/reference/errors.md) | error codes, host-key refusals, common failures and what to change |
| [Protocol specification](spec/wsh-v1.md) | the wire protocol, generated from [`spec/wsh-v1.yaml`](spec/wsh-v1.yaml); see also [`spec/`](spec) |
| [Message matrix](spec/message-matrix.md) | which implementation handles which message |
| [Compatibility policy](COMPATIBILITY.md) | how the protocol changes without breaking a released peer |
| [Examples](examples/README.md) | self-verifying examples, run by `npm run examples` |
| [Changelog](CHANGELOG.md) | what changed in each release |

## wsh and browsermesh

wsh is the authenticated, capability-scoped door into one machine or one page: a key login in both directions, a host key a dialler can
pin, a session sealed end to end, and what a key may do written down as capabilities.
[browsermesh](https://github.com/johnhenry/browsermesh) is the peer fabric: pods that find each other, link, route messages and share
state, with no machine at the centre. They are separate packages with separate versions, and wsh has no dependency on browsermesh.

- The mesh's wsh peer link is one sealed wsh session carrying one named endpoint.
- browsermesh's relay serves wsh's pipe relay, so two pods that cannot reach each other still run the ordinary handshake end to end.
- netway's gateway backend takes a `WshClient` and proxies network operations through the host's gateway.
- Remote objects and MCP tools reach a page over a mesh channel through `@johnhenry/wsh/duplex`.
- A pod id and a wsh fingerprint are the same hash, converted by `@johnhenry/wsh/identity`; the mesh never grants machine rights.

The boundary page is [`spec/wsh-and-browsermesh.md`](spec/wsh-and-browsermesh.md), and the shared terms are in the
[glossary](docs/reference/api.md#glossary).

## Related projects

- **[wsh](https://github.com/johnhenry/wsh)**: this package. [Documentation](https://opensource.johnhenry.me/wsh/).
- **[browsermesh](https://github.com/johnhenry/browsermesh)**: pods, links and a mesh of them in the browser and Node. [Documentation](https://opensource.johnhenry.me/browsermesh/).
- **[browsermesh-servers](https://github.com/johnhenry/browsermesh-servers)**: the signalling and relay servers, including the server for wsh's pipe relay.
- **[dialback](https://github.com/johnhenry/dialback)**: a WebSocket-based HTTP proxy agent that forwards requests between servers.
- **[keyvault](https://github.com/johnhenry/keyvault)**: a zero-dependency WebCrypto key vault that turns a human secret into keys and seals small secrets with them.
- **[andbox](https://github.com/johnhenry/andbox)**: a sandboxed JavaScript runtime with Worker isolation, RPC and timeouts.
- **[raijin](https://github.com/johnhenry/raijin)**: a browser-native mesh rollup framework; it uses the same `sign`/`verify` argument order as wsh.

## Provenance

Previously published as `wsh-upon-star` (last release 0.1.1, now deprecated) and renamed to `@johnhenry/wsh` on import into the
`@johnhenry` family. wsh did **not** restart its version at `0.0.0` on adoption: it was already a mature, depended-upon release, so
versioning continued forward (see [CHANGELOG.md](CHANGELOG.md) for the current version). This is a deliberate, permanent exception to the
family's usual restart convention.

## License

MIT
