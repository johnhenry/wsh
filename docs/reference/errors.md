# Errors and troubleshooting

What a failed connection or login throws, and what to do about the common ones.

Part of the wsh reference. Back to the [README](../../README.md). Exports: [`@johnhenry/wsh`](../api/index.md).

## Login and connection errors

Branch on `code`, not on the message. `WSH_ERROR_CODES` lists the values of the first two classes.

```js
import { WshClient, WshAuthError, WshConnectionError, HostKeyError } from '@johnhenry/wsh';

try {
  await client.connect(url, { username, keyPair });
} catch (error) {
  if (error instanceof WshAuthError) console.log(error.code, error.reason);        // the host refused the login
  else if (error instanceof WshConnectionError) console.log(error.code);           // no connection, or a step timed out
  else if (error instanceof HostKeyError) console.log(error.code);                 // the host key was refused
  else throw error;
}
```

### `WshAuthError`

The host sends only a text reason. The client recognises the wording of the Node host and the Rust `wsh-server`; `error.reason`
is the text, and `error.refusal` is the matching [`onRefused` reason](relay.md#knowing-who-a-host-turned-away-onrefused-163) or `null`.

| `code` | The host said |
| --- | --- |
| `AUTH_UNAUTHORIZED` | the key is not allowed, or the password is wrong |
| `AUTH_BAD_SIGNATURE` | the signature does not verify |
| `AUTH_METHOD_DISABLED` | this login method (password or key) is off |
| `AUTH_RATE_LIMITED` | too many attempts |
| `AUTH_KEY_EXPIRED` | the key's entry has expired |
| `AUTH_BINDING_REQUIRED` | the host accepts only a login bound to the connection ([channel binding](server.md#channel-binding-tie-the-login-to-the-connection)) |
| `AUTH_NOT_SEALED` | the host serves only sealed sessions |
| `AUTH_BAD_REQUEST` | the login was malformed, for example a bad username |
| `AUTH_FAILED` | anything the client does not recognise |

### `WshConnectionError`

| `code` | Meaning |
| --- | --- |
| `CONNECTION_FAILED` | no transport opened; `error.attempts` has one line per transport tried |
| `HANDSHAKE_TIMEOUT` | the host did not answer a step of the login in time |

### `HostKeyError`

Thrown before any credential is sent ([Host key](server.md#host-key-fingerprint--tofu)).

| `code` | Meaning |
| --- | --- |
| `HOST_KEY_MISSING` | you asked for a host key (`expectHostKey`, `knownHosts`) and the host presented none: give the host one (`hostKey`, or `[server] host_key` on `wsh-server`) |
| `HOST_KEY_INVALID` | the key or its proof is malformed or does not verify |
| `HOST_KEY_MISMATCH` | the host's key is not the one expected or pinned |
| `HOST_KEY_UNKNOWN` | no pin in `knownHosts`: pass `trustOnFirstUse: true` or an `onHostKey` |
| `HOST_KEY_REJECTED` | your `onHostKey` returned `false` or threw |

## A connection that ended

`client.onClose` and `client.closeInfo` say which side or layer closed it: see
[Why a connection closed](client.md#why-a-connection-closed-oncloseinfo-clientcloseinfo).

## Common failures

| Message | Cause and fix |
| --- | --- |
| `Timed out waiting for peer key exchange` from `initiateE2E()` | nothing on the far side answered. `createWshServer` does not; see [End-to-end frame encryption](../guide/sessions-and-keys.md#end-to-end-frame-encryption) |
| `sealed session: ... -- nothing was sent` | `sealSession: true` against a host that does not offer it on this connection; see [Sealing a whole connection](../guide/sessions-and-keys.md#sealing-a-whole-connection) |
| `channel binding required but not available` | `requireChannelBinding` and the host offers no kind this client can compute: give the host a `hostKey` |
| `enableE2E: opts.role must be 'initiator' or 'responder'` | pass `'initiator'` on the side that called `initiateE2E()` and `'responder'` on the other |
| `peer stopped answering keepalive pings` (`onError`) | no pong within `pongTimeoutMs`; see [Keepalive](client.md#keepalive) |
| `nothing could be sent for ...ms: the host has no room for more input, or is gone` (`onError`) | a command does not read its input and about 4 MiB wait for it, or the network is gone; see [Keepalive](client.md#keepalive) |
| `wsh`: `timeout`, or `(wt: timeout; ws: timeout)`, for every address but `127.0.0.1` | often a firewall for outgoing connections on the client's machine: it holds a program that it does not know until somebody allows it, also when it dials the machine's own address. Allow `wsh` there. To tell: `nc -vz <host> <port>` connects to the server's TCP port while `wsh -t ws` does not (#461) |
| `relay is full` | the relay has `maxPeers` peers registered; see [Relay and reverse mode](relay.md#relay--reverse-mode) |
