# wsh examples

Small, self-contained, runnable demonstrations of wsh behavior. Every example runs headless under plain Node (>= 26, as `package.json` `engines` says) and contacts no other machine. Most simulate the protocol peers in-process, exchanging the same wire bytes a real transport would carry. Three use an optional peer package that `npm install` provides in a clone: examples 10 and 12 start a real server on loopback (`ws`), and example 13 uses the Wisp frame codec (`@mercuryworkshop/wisp-js`).

Run one with `npm run example:01` (etc.), or all of them with `npm run examples` (every `examples/[0-9]*.mjs`, which CI runs).

| Example | Demonstrates |
|---|---|
| [`01-frames-survive-fragmented-transport.mjs`](./01-frames-survive-fragmented-transport.mjs) | Length-prefixed CBOR frames reassemble intact no matter how the byte stream is fragmented in transit. |
| [`02-tampered-challenge-fails-authentication.mjs`](./02-tampered-challenge-fails-authentication.mjs) | Ed25519 challenge-response: the transcript binds signatures to username + session + nonce, so replays, forged nonces, relabeled identities, and impostor keys are all rejected. |
| [`03-handshake-to-exec-over-in-process-pipe.mjs`](./03-handshake-to-exec-over-in-process-pipe.mjs) | A full HELLO → CHALLENGE → AUTH → OPEN(exec) → SESSION_DATA → EXIT conversation in wire format, with pre-auth channel opens refused. |
| [`04-recording-replays-with-original-timing.mjs`](./04-recording-replays-with-original-timing.mjs) | Session recording round-trips through its JSON export (asciicast-v2-shaped, not a playable asciicast file) and replays with inter-event timing preserved. |
| [`05-remote-mcp-tools-called-through-bridge.mjs`](./05-remote-mcp-tools-called-through-bridge.mjs) | MCP tools on a remote host are discovered and invoked over the control channel, with undiscovered tools rejected client-side. |
| [`06-rpc-requests-answered-out-of-order.mjs`](./06-rpc-requests-answered-out-of-order.mjs) | Typed RPC channels (JSON-RPC 2.0 over a CBOR sequence): a fast answer overtakes a slow one yet each caller gets its own result; `$/progress` chunks and `$/cancel`. |
| [`07-remote-objects-over-memory-host.mjs`](./07-remote-objects-over-memory-host.mjs) | Remote objects (`@johnhenry/wsh/objects`): values, an event, a handle and a callback over a memory host; a key holding `objects:window:get` can read `window`, is refused calls and sets, and does not even see the other root. |
| [`08-page-host-webmcp-via-wsh-mcp.mjs`](./08-page-host-webmcp-via-wsh-mcp.mjs) | A page host serves its allow-listed WebMCP tools behind a pipe relay; the real `wsh-mcp` bridge lists them and calls one, while a consequential tool nobody approved and an unlisted tool are refused. |
| [`09-sealed-session-through-a-hostile-pipe-relay.mjs`](./09-sealed-session-through-a-hostile-pipe-relay.mjs) | Two parties meet through the in-process pipe relay: it records everything and never sees the command or output, a relay that flips one bit kills the session, and a substituted host fails the pinned host key. |
| [`10-gateway-and-address-guard.mjs`](./10-gateway-and-address-guard.mjs) | `@johnhenry/wsh/address-guard`: a name resolved once, every answer classified (loopback, private, link-local, metadata refused), and a gateway that dials a local stand-in only once a rule names it. |
| [`11-session-over-a-duplex.mjs`](./11-session-over-a-duplex.mjs) | `@johnhenry/wsh/duplex`: a sealed, host-key-bound wsh session over a plain `MessageChannel` with a 512-byte message limit; a client that names no host key, or the wrong one, is refused. |
| [`12-node-server-on-loopback.mjs`](./12-node-server-on-loopback.mjs) | `@johnhenry/wsh/server` on 127.0.0.1 and the stock client over a real socket: a pinned host key (a wrong pin is refused before anything is signed), an unlisted key and a key limited to `exec` both refused, files confined to one directory, and a session detached and resumed from a new connection. |
| [`13-relay-policy-and-wisp-core.mjs`](./13-relay-policy-and-wisp-core.mjs) | `@johnhenry/wsh/relay-policy` and the Wisp core in `@johnhenry/wsh/wisp`: a policy parsed (a misspelt field is an error), then enforced by a guard and a session over a function-call carrier and a fake network, so a public name is dialled and a private address, a mail port and an unlisted port are refused; then the kill switch. |

## Not covered here

Examples 10 and 12 are the only ones that listen on a socket, and only on loopback; the rest simulate the peers in-process. None of them runs a relay or a reverse host over a real socket, the WebTransport listener, the Wisp relay as a server on a port (`wsh-wisp`), or the Rust `wsh` and `wsh-server` binaries; those are exercised by `npm test` and `npm run test:rust`. The guides in [`docs/guide/`](../docs/guide/README.md) describe them.
