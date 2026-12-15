# Getting started

Exports used here: [`@johnhenry/wsh`](../api/index.md), [`/memory`](../api/memory.md), [`/server`](../api/server.md).

This page starts a wsh host and a client in one file, on one machine, then does the same over a real socket. It takes about
ten minutes, needs no account and contacts no other machine. Blocks that start with `// runnable` are run as written by the
repository's checks, so what you read is what works.

wsh has two sides. A **host** accepts logins and decides what a key may do; a **client** logs in with an Ed25519 key and opens
sessions. Everything below is the JavaScript implementation; the same wire protocol is spoken by the Rust `wsh` and
`wsh-server` binaries ([Rust CLI and server](rust.md)).

## 1. Install

```sh
npm install @johnhenry/wsh
```

You need **Node.js 26 or later** (the `engines` floor of the package) or a browser with Ed25519 in
Web Crypto. Step 3 also needs the optional package `ws`, which is the WebSocket listener of the Node server:

```sh
npm install ws
```

Save each block below as its own `.mjs` file and run it with `node`.

## 2. A host and a client in one file

`createMemoryHost()` is a complete host that lives in your process: no socket, no port. It runs the same connection
handler as the Node server, so the client code you test against it is the code you ship.

```js
// runnable
import { WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { createMemoryHost } from '@johnhenry/wsh/memory';

// A key pair. The private key is non-extractable by default: code can sign with it, nothing can read it out.
const keyPair = await generateKeyPair();

// The host lists the keys that may log in, as authorized_keys lines, and says what a login may do.
// With no `exec` the host runs nothing; here a function stands in for a shell.
const host = createMemoryHost({
  auth: { authorizedKeys: await exportPublicKeySSH(keyPair.publicKey) },
  exec: async (command, io) => {
    await io.write(`you asked for: ${command}\n`);
    return 0; // the exit code
  },
});

// Log in, run one command, read its output (bytes: decode it yourself) and its exit code.
const client = await host.connect({ username: 'alice', keyPair });
const session = await client.openSession({ type: 'exec', command: 'whoami' });

const chunks = [];
session.onData = (bytes) => chunks.push(new TextDecoder().decode(bytes));
await new Promise((resolve) => { session.onExit = resolve; });

console.log(chunks.join('').trim()); // you asked for: whoami
await client.disconnect();
await host.close();
```

Three things happened that hold everywhere in wsh:

- The client **proved it holds the key** with a signed challenge (the transcript binds the username and the session, so a
  signature cannot be replayed on another connection). The private key never left the client.
- The host **only served a key it was told about**. A key that is not in `authorizedKeys` is refused with a
  `WshAuthError`.
- The host **did only what it was configured to do**: it has `exec` and nothing else, so file access, forwarding and the rest
  do not exist on it. Every capability that touches the machine is off unless the host owner passes it.

## 3. The same over a real socket

`@johnhenry/wsh/server` is the Node host: it listens on a port and speaks WebSocket (and optionally WebTransport). Here it
listens on loopback, and `exec: true` runs commands with `/bin/sh`.

```js
// runnable
import { WshClient, generateKeyPair, exportPublicKeySSH } from '@johnhenry/wsh';
import { createWshServer } from '@johnhenry/wsh/server';

const keyPair = await generateKeyPair();

const server = createWshServer({
  host: '127.0.0.1',                 // loopback only: nothing off this machine can reach it
  port: 0,                           // let the OS pick a free port
  auth: { authorizedKeys: await exportPublicKeySSH(keyPair.publicKey) },
  hostKey: true,                     // a host identity clients can pin; real hosts use { file: '/path/to/host_key' }
  exec: true,                        // opt in: run commands with /bin/sh
});
const { port } = await server.listen();
const { fingerprint } = server.hostKey(); // what a client pins; publish it out of band

// The one-shot client: connect, run one command, collect the output, disconnect.
const { stdout, exitCode } = await WshClient.exec(`ws://127.0.0.1:${port}`, 'echo hello from the host', {
  username: 'alice',
  keyPair,
  expectHostKey: fingerprint,        // refuse any host that does not prove it holds this key
});

console.log(new TextDecoder().decode(stdout).trim(), '- exit', exitCode); // hello from the host - exit 0
await server.close();
```

`ws://` is acceptable here because the traffic never leaves the machine. Across a network, serve `wss://` (`tls: { cert, key }`)
or put the host behind a TLS terminator, and keep `expectHostKey`: pinning keeps you from talking to the wrong host, and TLS
or a [sealed session](sessions-and-keys.md#sealing-a-whole-connection) keeps others from reading.

Example 12 ([`examples/12-node-server-on-loopback.mjs`](../../examples/README.md)) goes further with the same server: a wrong
pin, an unlisted key, a key limited to `exec`, files confined to one directory, and a session that is detached and resumed from a
new connection.

## 4. Keys and authorization

A key pair is the identity. These calls are the whole key lifecycle:

```js
// runnable
import { generateKeyPair, exportPublicKeySSH, exportPublicKeyRaw, fingerprint, isEd25519Supported } from '@johnhenry/wsh';

console.log('Ed25519 in Web Crypto:', await isEd25519Supported());

const keyPair = await generateKeyPair();              // pass true only if you must export or back up the private key
const line = await exportPublicKeySSH(keyPair.publicKey);
console.log(line.split(' ')[0]);                      // ssh-ed25519: a line you can put in an authorized_keys file
console.log('fingerprint:', (await fingerprint(await exportPublicKeyRaw(keyPair.publicKey))).slice(0, 16) + '...'); // what you show a user or pin
```

To authorize a key on a host, put its `ssh-ed25519 AAAA...` line in the host's `auth.authorizedKeys`. A line may carry options
that narrow what the key can do, written the way OpenSSH writes them:

```
capabilities="exec,fs:read"  ssh-ed25519 AAAA... ci@build
```

A key with `capabilities` can do only what it names, on top of what the host offers at all; a key with no options gets
everything the host is configured to offer. The options, the capability notation and expiry are in [Node
server](server.md#authorized-key-options-capabilities-and-expiry). In a browser, `WshKeyStore` keeps keys in IndexedDB with an
encrypted backup ([Keys and authentication](sessions-and-keys.md#keys-and-authentication)). The Rust CLI keeps keys in
`~/.wsh/keys` (`wsh keygen`).

## 5. Where to go next

| You want to | Read |
| --- | --- |
| See the protocol itself: the login and a command, frame by frame | [The handshake by hand](handshake-by-hand.md) |
| Open a terminal, detach and resume a session, pin a host key, seal a connection | [Client guide](sessions-and-keys.md) |
| Run a real host: files, MCP tools, passwords, targets, WebTransport, relays | [Node server](server.md) |
| Host a page, test against a host in memory, use remote objects, bridge MCP | [Hosts in a page, relays and remote objects](hosts.md) |
| Reach a TCP service, a Unix socket or the network through a host | [Gateway, forwarding and Wisp](gateway.md) |
| Use the `wsh` command | [Rust CLI and server](rust.md) |
| Look up every option | [Reference](../reference/server.md) |
| Run more examples | [Examples](../../examples/README.md) |
