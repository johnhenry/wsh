/**
 * Feature strings both the client and the host handlers state or look for. Kept in a module of their own so a host
 * (`@johnhenry/wsh/host`, `/memory`, `/reverse`) can name them without importing the whole client.
 */

/**
 * ServerHello feature advertising that McpResult echoes McpCall's call_id.
 *
 * Negotiated rather than assumed: McpCallPayload is `deny_unknown_fields` on
 * the Rust side, so sending call_id to a server predating it does not
 * degrade -- it makes the server reject the call.
 */
export const MCP_CALL_ID_FEATURE = 'mcp-call-id';

/**
 * ServerHello feature advertising that the host understands `McpCancel` (stop an in-flight `McpCall`).
 * Negotiated rather than assumed: McpCancelPayload is `deny_unknown_fields` on the Rust side, so an older
 * server would reject it. Implies `mcp-call-id` (the cancel names a call by its id).
 */
export const MCP_CANCEL_FEATURE = 'mcp-cancel';

/**
 * ServerHello feature: the host discovers a client-opened exec data stream
 * on its own (the transport announces it), so the client must NOT write the
 * one-byte "primer" -- against such a host it would reach the process's stdin.
 */
export const STREAM_ANNOUNCE_FEATURE = 'stream-announce';
export const EXEC_PIPES_FEATURE = 'exec-pipes';

/**
 * ServerHello feature (#121): this host serves several execution targets. `Open`, `FileOp` and `OpenEndpoint` take an optional
 * `target`, and `ListTargets` is answered with `TargetList`. Negotiated rather than assumed: the Rust types deny unknown
 * fields, so an older host rejects an `Open` that carries `target`.
 */
export const TARGETS_FEATURE = 'targets';

/**
 * ServerHello feature (#384): this host counts the input bytes of each writer of a resumable session, so that input lost with a
 * connection is sent again after a resume. `Open`, `Attach` and `Resume` take an optional `writer_id`, and the Presence answering an
 * Attach/Resume carries `input_seq`. Negotiated rather than assumed: the Rust types deny unknown fields.
 */
export const INPUT_RESUME_FEATURE = 'input-resume';

/**
 * Relay and reverse-host feature (#289): the gateway's requests (`OpenTcp`, `OpenUdp`, `ResolveDns`, `ListenRequest` and their
 * answers: the spec's `relay.gateway_forwardable`) cross a relay bridge. A relay lists it in `ServerHello.features`; a reverse host
 * whose owner turned its gateway on lists it in `ReverseAccept.features`. The relay carries those messages only for a bridge whose
 * peer stated it, and an operator sends them only when the relay AND the host did. It implies `gateway-credit`: every connection
 * opened this way is metered, whether or not the operator listed that feature.
 */
export const RELAY_GATEWAY_FEATURE = 'relay-gateway';

/**
 * Client feature (#349): this client treats a host's `Shutdown` as the host ending the session on purpose and reports its reason as such (the JS
 * client calls `onClose` with `source: 'shutdown'`; `wsh` says "the host ended the session" and exits 3). A host whose embedder ends a session with
 * a reason sends that `Shutdown` only to a client that stated this: a released JS client disconnected on a `Shutdown` without calling `onClose`,
 * so it is closed as before instead (a plain close, `onClose` called). Stated in `Hello.features`.
 */
export const SHUTDOWN_REASON_FEATURE = 'shutdown-reason';

/** Client feature (#439): this client takes `Error.channel_id`. Such an error is about that channel, and answers no request. Stated in `Hello.features`. */
export const ERROR_CHANNEL_FEATURE = 'error-channel';

/**
 * Client and host feature (#484): the client sends only as much input as the host has room for, and the host says in `InputCredit` when there is more.
 * So the host never has to stop reading, and a signal gets through while much input waits. Used when both state it at login (`Hello.features`,
 * `ServerHello.features`); not over a relay bridge. The JS hosts and `wsh-server` do, and of the clients the Rust `wsh`.
 */
export const INPUT_CREDIT_FEATURE = 'input-credit';

/**
 * Host feature (#155): this host seals the whole session end to end when asked (a signed `KeyExchange` for the
 * connection's session id, then every message but the keepalive as an `EncryptedFrame` on channel 0).
 */
export const SESSION_SEAL_FEATURE = 'e2e-session';
/** Host feature (#155): this host serves nothing on a session that is not sealed. */
export const SESSION_SEAL_REQUIRED_FEATURE = 'e2e-session-required';
