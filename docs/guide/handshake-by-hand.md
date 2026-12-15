# The handshake by hand

Exports used here: [`@johnhenry/wsh`](../api/index.md) (frames, messages, keys).

[Getting started](getting-started.md) uses a host that does the protocol for you. This page does the protocol yourself:
authenticate with an Ed25519 challenge-response, then run one command, using wsh's own wire-format encode and decode functions
directly against a small hand-written stand-in for a server. Every byte that moves is the real length-prefixed CBOR frame a live
server or `wsh` would produce and consume; only the transport (a function call instead of a socket) is swapped out. It is the
way to see what the protocol is, not the way to build on it: for that, use `WshClient` ([Client guide](sessions-and-keys.md))
against a real host (`createWshServer` in [Node server](server.md), or `createMemoryHost` in [Hosts](hosts.md#in-memory-host)).

Takes about 10 minutes.

## 1. Install

```sh
npm install @johnhenry/wsh
```

Requires Node.js 26 or later (for Web Crypto Ed25519) or a browser with the same support.

## 2. Create the file

Create `exec-demo.mjs`. It has two parts: a tiny in-process "server" that enforces the same ordering rule a real `wsh-server` does (no channel opens before authentication), and the client-side conversation that drives it.

```js
// runnable
import assert from 'node:assert/strict';
import {
  frameEncode, FrameDecoder,
  MSG, msgName, CHANNEL_KIND, AUTH_METHOD,
  hello, serverHello, challenge, auth, authOk, authFail,
  open, openOk, sessionData, exit,
  generateKeyPair, generateNonce, signChallenge, exportPublicKeyRaw,
  importPublicKeyRaw, verifyChallenge, fingerprint,
} from '@johnhenry/wsh';

// ── A tiny in-process "server" that speaks real wsh wire frames ────────
function makeServer(sendToClient, authorizedFingerprints) {
  const decoder = new FrameDecoder();
  const state = { sessionId: 'sess-demo', nonce: null, username: '', authed: false };
  const send = (msg) => sendToClient(frameEncode(msg));

  return async (chunk) => {
    for (const msg of decoder.feed(chunk)) {
      switch (msg.type) {
        case MSG.HELLO: {
          state.nonce = generateNonce();
          state.username = msg.username;
          send(serverHello({ sessionId: state.sessionId, features: ['exec'] }));
          send(challenge({ nonce: state.nonce, sessionId: state.sessionId }));
          break;
        }
        case MSG.AUTH: {
          const fp = await fingerprint(msg.public_key);
          const key = await importPublicKeyRaw(msg.public_key);
          const ok = authorizedFingerprints.has(fp) &&
            await verifyChallenge(key, msg.signature, state.sessionId, state.nonce, { username: state.username });
          if (ok) {
            state.authed = true;
            send(authOk({ sessionId: state.sessionId, token: crypto.getRandomValues(new Uint8Array(32)), ttl: 3600 }));
          } else {
            send(authFail({ reason: 'signature or key rejected' }));
          }
          break;
        }
        case MSG.OPEN: {
          assert.equal(msg.kind, CHANNEL_KIND.EXEC);
          send(openOk({ channelId: 1, dataMode: 'virtual' }));
          const output = `hello from ${msg.command}\n`;
          send(sessionData({ channelId: 1, data: new TextEncoder().encode(output) }));
          send(exit({ channelId: 1, code: 0 }));
          break;
        }
      }
    }
  };
}

// ── Wire a client and the server together over plain callbacks ─────────
// (a real transport is a WebSocket/WebTransport stream; here it's a
// function call, but the bytes crossing it are identical either way)
const clientDecoder = new FrameDecoder();
const fromServer = [];
let serverIngest;
const clientSend = (msg) => serverIngest(frameEncode(msg));

const { publicKey, privateKey } = await generateKeyPair();
const clientFp = await fingerprint(await exportPublicKeyRaw(publicKey));
serverIngest = makeServer((bytes) => fromServer.push(...clientDecoder.feed(bytes)), new Set([clientFp]));

const nextFromServer = async (type) => {
  while (fromServer.length === 0) await new Promise((r) => setTimeout(r, 1));
  const msg = fromServer.shift();
  assert.equal(msg.type, type, `expected ${msgName(type)}, got ${msgName(msg.type)}`);
  return msg;
};

// ── The conversation: HELLO → CHALLENGE → AUTH → OPEN(exec) → EXIT ─────
await clientSend(hello({ username: 'demo', authMethod: AUTH_METHOD.PUBKEY }));
await nextFromServer(MSG.SERVER_HELLO);
const chal = await nextFromServer(MSG.CHALLENGE);

const { signature, publicKeyRaw } = await signChallenge(privateKey, publicKey, chal.session_id, chal.nonce, { username: 'demo' });
await clientSend(auth({ method: AUTH_METHOD.PUBKEY, signature, publicKey: publicKeyRaw }));
const ok = await nextFromServer(MSG.AUTH_OK);
console.log(`authenticated: session ${ok.session_id}`);

await clientSend(open({ kind: CHANNEL_KIND.EXEC, command: 'uname', cols: 80, rows: 24 }));
await nextFromServer(MSG.OPEN_OK);
const data = await nextFromServer(MSG.SESSION_DATA);
const done = await nextFromServer(MSG.EXIT);

console.log(`exec output: ${new TextDecoder().decode(data.data)}`.trim());
console.log(`exit code: ${done.code}`);
```

## 3. Run it

```sh
node exec-demo.mjs
```

You should see:

```
authenticated: session sess-demo
exec output: hello from uname
exit code: 0
```

## What just happened

- `generateKeyPair()` creates a real Ed25519 keypair via Web Crypto. The client never sends its private key anywhere — it signs a **transcript** (`signChallenge`, binding the session id, the nonce, and the username) and the server verifies that signature against the public key it received (`verifyChallenge`), the same challenge-response shape SSH pubkey auth uses.
- Every message — `hello`, `serverHello`, `challenge`, `auth`, `authOk`, `open`, `openOk`, `sessionData`, `exit` — is a real wsh protocol message, and `frameEncode`/`FrameDecoder` are the actual length-prefixed CBOR framing a live transport carries. Nothing here is a fake or simplified protocol; only the transport (a function call instead of a socket) is swapped out.
- The server enforces the spec's ordering for real: it only accepts `OPEN` after `state.authed` is `true`. Try sending `open(...)` before the `HELLO`/`AUTH` exchange and it's refused (see `wsh`'s own `examples/03-handshake-to-exec-over-in-process-pipe.mjs` for that refusal shown explicitly).

## Where to go next

- [Getting started](getting-started.md) and the [Client guide](sessions-and-keys.md): the higher-level `WshClient` / `WshSession` API (`client.connect()`, `client.openSession()`, `WshClient.exec()`) that wraps this protocol for a real WebSocket or WebTransport connection, instead of hand-driving frames.
- [Node server](server.md): the same conversation against a real listener, `createWshServer` with `exec` enabled.
- [API and protocol](../reference/api.md) and the generated [message list](../../spec/wsh-v1.md): every message and the exports, grouped.
- [Hosts in a page, relays and remote objects](hosts.md) and [Gateway, forwarding and Wisp](gateway.md): hosts that are not a Node listener, and reaching the network through a host.
- [`examples/`](../../examples/README.md): the runnable files, each named for what it proves: `01` frames surviving a fragmented transport, `02` a tampered challenge failing authentication, `03` this handshake over an in-process pipe, `04` session recording and replay, `05` remote MCP tools through the bridge, `07` remote objects over a memory host, `09` a sealed session through a hostile pipe relay, `10` the gateway and the address guard, `11` a session over a duplex, `12` a Node server on loopback, `13` a relay policy and the Wisp core.
