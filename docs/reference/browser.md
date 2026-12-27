# Browser

Browser entry points and the connection factory, bundle sizes, browser compatibility, and the browser tests.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh`](../api/index.md), [`@johnhenry/wsh/testing`](../api/testing.md).

## Browser entry points, the connection factory and bundle size

Every `exports` entry except `./server` is browser-safe: no `node:*` import and no `Buffer` is reachable from it (a test
bundles each one for the browser and fails if one is, `test/browser-bundle.test.mjs`), and `"sideEffects": false` lets a
bundler drop what you do not use.

| Entry | What it is |
|---|---|
| `@johnhenry/wsh` | the client (`WshClient`, `WshKeyStore`, ...) |
| `@johnhenry/wsh/memory` | `createMemoryHost()`, a host in this realm (above) |
| `@johnhenry/wsh/host` | the pieces under it, for your own transport: `createConnectionFactory(config)` -- the connection handler `createWshServer`, `createMemoryHost` and `createReverseHost` all run -- plus `bindSocket(socket, ready, { dataStreams })`, `resolveBackends()`, `resolveHostKey()`, `buildAuthorizer()` and `authMethods()`. It does not import the client |
| `@johnhenry/wsh/reverse` | `createReverseHost()` for a page or Worker: dial out to a relay and serve the operator it bridges. The same function `@johnhenry/wsh/server` exports, minus `exec: true` and `fs: { root }`; its `gateway` dials only a `network` you supply (#299) |
| `@johnhenry/wsh/gateway` | the gateway session and its policy with no Node under it (#299): `normalizeGateway`, `createGatewaySession`, `GATEWAY_FAIL`, and the `WshGatewayNetwork` types of the network you pass to `createMemoryHost({ gateway })`, the reverse host or your own `createConnectionFactory` |
| `@johnhenry/wsh/testing` | the QMux record and frame codec (`encodeStream`, `encodeRecord`, `RecordDecoder`, `decodeFrames`, the varint and the other frame encoders), for a test that reads, alters and re-wraps what travels on a connection; and two test doubles for code that embeds wsh: `createInProcessPipeRelay({ tap })` (the real pipe relay in this process, with a `WebSocket` that dials it, a record of every message it copied, and a `tap` that may change, drop, repeat or add to what it writes, like a hostile relay) and `createMemoryPair({ host, username })` (a memory host and a client already logged in to it). **Experimental: not part of the stable API**; it may change or disappear in any release. Importing only the codec costs under 1 kB: the doubles are separate exports a bundler drops |
| `@johnhenry/wsh/identity` | a key in its four spellings, and `authorized_keys` lines: `fingerprint` and `podId` of a raw key, `fingerprintToPodId` / `podIdToFingerprint`, `rawKeyToOpenSsh` / `openSshToRawKey` / `parseOpenSshKey` / `publicKeyToOpenSsh`, `identityOf`, `normalizeIdentity`, `authorizedKeyLine`. Stable; see [Identity and capabilities for other implementations](server.md#identity-and-capabilities-for-other-implementations-220) |
| `@johnhenry/wsh/http-fetch` | `createHttpFetch()`: a host asks its operator for an HTTP request over the session. What answers is `@johnhenry/wsh/http-fetch-operator`, for Node; see [http-fetch](rpc.md#http-fetch-a-host-asks-its-operator-for-an-http-request-356) |
| `@johnhenry/wsh/duplex` | a full wsh session over a duplex of messages another library provides: `serveWshOverDuplex(host, { send })`, `connectWshOverDuplex({ send }, credentials)`, `createDuplexSocket`. Sealed by default; see [wsh over a duplex](hosts.md#wsh-over-a-duplex-220) |
| `@johnhenry/wsh/objects-types` | `describeRootTypes(description, { name, strict })`: the `.d.ts` text for a root of `wsh-objects`, from what a key may do (a pure function), and `checkTypeText`; see [Typed remotes](objects.md#typed-remotes-219) |
| `@johnhenry/wsh/capabilities` | `permits(capabilities, request)`: the notation of key capabilities as a pure function, the one `@johnhenry/wsh/server` and the memory host evaluate. Stable; same section |
| `@johnhenry/wsh/spec/*.json`, `*.md`, `wsh-v1.yaml` | the data files of the specification: `capabilities.md`, `capabilities.vectors.json`, `key-options.vectors.json`, the wire spec |
| `@johnhenry/wsh/server` | Node only |

```js
import { createConnectionFactory, bindSocket, resolveBackends, buildAuthorizer, authMethods } from '@johnhenry/wsh/host';

const auth = { authorizedKeys: [rawPublicKey] };
const attach = createConnectionFactory({                      // authorize is required: there is no open default
  authorize: await buildAuthorizer(auth), methods: authMethods(auth),
  ...resolveBackends({ exec: async (command, io) => { await io.write('hi\n'); return 0; } }),
});
await bindSocket(upgradedSocket, Promise.resolve(attach), { dataStreams: false });   // or attach({ send, ... }) on a byte pipe
```

`npm run size` prints raw and gzip bytes per entry point (and a few single-import probes, which show tree-shaking at
work) against `scripts/bundle-budget.json`; CI runs it (and writes the table to the job summary) and `npm test` fails a
bundle more than 10% over its budget. `npm run size -- --update` rewrites the budget and the table below after a deliberate
change; CI fails when the table is not the budget's. Sizes are of this package's own code: `@noble/post-quantum`, the
optional ML-KEM backend, is left out of the measurement. What a page ships is what its bundler keeps of these
(`"sideEffects": false`; the single-import rows show how little a `generateKeyPair` or `createConnectionFactory` import pulls in).

<!-- bundle-size:start (generated by `npm run size -- --update`; do not edit) -->
| browser bundle | minified | gzip |
| --- | ---: | ---: |
| `@johnhenry/wsh` (whole entry point) | 186.6 kB | 58.1 kB |
| `@johnhenry/wsh/memory` (whole entry point) | 280.1 kB | 90.2 kB |
| `@johnhenry/wsh/host` (whole entry point) | 146.2 kB | 48.9 kB |
| `@johnhenry/wsh/reverse` (whole entry point) | 259.3 kB | 82.7 kB |
| `@johnhenry/wsh/pipe-relay` (whole entry point) | 8.0 kB | 3.3 kB |
| `@johnhenry/wsh/testing` (whole entry point) | 311.9 kB | 101.1 kB |
| `@johnhenry/wsh/page` (whole entry point) | 383.5 kB | 125.0 kB |
| `@johnhenry/wsh/objects` (whole entry point) | 226.7 kB | 71.3 kB |
| `@johnhenry/wsh/objects-types` (whole entry point) | 10.6 kB | 4.4 kB |
| `@johnhenry/wsh/capabilities` (whole entry point) | 10.9 kB | 3.9 kB |
| `@johnhenry/wsh/identity` (whole entry point) | 15.8 kB | 5.8 kB |
| `@johnhenry/wsh/http-fetch` (whole entry point) | 11.1 kB | 4.7 kB |
| `@johnhenry/wsh/duplex` (whole entry point) | 161.6 kB | 50.4 kB |
| `@johnhenry/wsh/address-guard` (whole entry point) | 10.1 kB | 4.0 kB |
| `@johnhenry/wsh/gateway` (whole entry point) | 63.1 kB | 20.2 kB |
| `@johnhenry/wsh/relay-policy` (whole entry point) | 15.4 kB | 6.1 kB |
| `import { createRelayGuard, createWispServer } from '@johnhenry/wsh/wisp'` | 42.9 kB | 15.9 kB |
| `import { encodeRecord } from '@johnhenry/wsh/testing'` | 1.9 kB | 0.9 kB |
| `import { generateKeyPair } from '@johnhenry/wsh'` | 0.5 kB | 0.4 kB |
| `import { WshClient } from '@johnhenry/wsh'` | 157.4 kB | 48.8 kB |
| `import { isPublicAddress } from '@johnhenry/wsh/address-guard'` | 3.1 kB | 1.3 kB |
| `import { createConnectionFactory } from '@johnhenry/wsh/host'` | 120.7 kB | 40.2 kB |
<!-- bundle-size:end -->

## Browser Compatibility

Requires a browser, or Node.js 26 or later, with `TextEncoder`/`TextDecoder`,
`ReadableStream`/`WritableStream`, `WebSocket` (universal), and:

### WebCrypto Ed25519 -- the real floor

This is what actually gates the library, because pubkey auth is not
optional to the protocol. Roughly: **Safari 17+, Chrome/Edge 137+,
Firefox 130+, Node 26+**.

There is deliberately **no pure-JS fallback**. A JS Ed25519 needs the
private scalar as ordinary bytes, which would give up the property
`WshKeyStore` is built around -- keys are non-extractable `CryptoKey`
objects by default, so a compromised page can *use* a key but cannot
exfiltrate it. Trading that away on exactly the oldest, least-patched
engines is the wrong direction, and doing it silently would be worse.

Ask before you commit to pubkey auth:

```js
import { isEd25519Supported } from '@johnhenry/wsh';

if (await isEd25519Supported()) {
  await client.connect(url, { username, keyPair });
} else {
  await client.connect(url, { username, password });
}
```

`isEd25519Supported()` measures by generating a key rather than sniffing a
version string, and memoizes. WebKit on Linux refuses a single key now and
then, so a key is tried up to five times; a `false` that comes only from such
refusals is not kept. `generateKeyPair()` throws with an
actionable message where support is missing, rather than passing the
platform's "Unrecognized name" straight through.

### WebTransport

WebTransport is optional -- the transport ladder falls back to WebSocket.
It matters if you want `serverCertificateHashes` (see [Pinning a
Self-Signed Certificate](client.md#pinning-a-self-signed-certificate)), which has
no WebSocket equivalent.

**Safari supports WebTransport, and more of it than Chromium does.**
That is the opposite of the usual assumption, and the earlier version of
this section propagated the assumption by listing only Chrome, Edge and
Firefox. Measured on 2026-09-04, both engines on a `localhost` secure
context:

| | `WebTransport.prototype` members | Ed25519 | X25519 | ML-KEM-768 |
|---|---|---|---|---|
| WebKit -- Safari 26.5, iOS 26.5 simulator | **17** | OK | OK | fails (`TypeError`) |
| Chromium 148, macOS | 10 | OK | OK | fails (`NotSupportedError`) |

WebKit's extra seven are `congestionControl`, `reliability`, `draining`,
`getStats`, `createSendGroup`, and the two
`anticipatedConcurrentIncoming*Streams` hints; both engines have
`datagrams`, both bidirectional and unidirectional stream creation, and
`ready`/`closed`.

Approximate first-support versions, which are *not* measured here: Chrome
and Edge 97, Firefox 114, Safari 26. Below Safari 26, the ladder falls
back to WebSocket.

Both engines accept a `serverCertificateHashes` entry without a
synchronous throw, but that is weak evidence on its own -- unknown WebIDL
dictionary members are silently ignored, so acceptance does not prove the
option is honoured. Confirming it needs a real HTTP/3 server presenting a
matching short-lived certificate.

### ML-KEM-768

The hybrid post-quantum path prefers native WebCrypto ML-KEM (Node 24.7+).
**No browser tested has it** -- it failed on both engines above -- so in a
browser the optional `@noble/post-quantum` dependency is what actually
runs, loaded dynamically by `src/mlkem.mjs`. Treat it as required, not
optional, if you want the hybrid handshake on the web today.

## Browser tests and bundle size

`npm test` is JS-only and needs no browser. `npm run test:browser` runs the real-Chromium suite (Playwright; install it
once with `npx playwright install chromium`) and has its own CI job:

- a browser client against a Node `createWshServer` over a real WebSocket: auth with a non-extractable key, exec, a pty with
  resize, file transfer, and resuming a session after the socket drops;
- a host that lives in the page, `createMemoryHost().accept(new WebSocket(url))`, joined to its operator by a tiny byte pipe
  the test owns, driven by the JS client (exec, stdin, pty, files, a pinned non-extractable host key) **and by the released
  Rust `wsh` CLI**: that test downloads the latest `rust-v*` release's archive for the platform from this repository's
  GitHub releases, verifies it against the release's `SHA256SUMS`, and runs it with `HOME` pointed at a temp directory (so
  it never touches `~/.wsh`). It is skipped, with the reason printed, on a platform with no release asset or when the
  download fails, and fails (rather than skips) in CI. The released CLI only dials `wss://`, so the pipe terminates TLS with
  a self-signed certificate and the CLI runs with its loopback-only `WSH_INSECURE_LOOPBACK_TLS=1`;
- `WshKeyStore` with a non-extractable key surviving a reload and still authenticating.

The bundle-size report is described under [Browser entry points](#browser-entry-points-the-connection-factory-and-bundle-size).
