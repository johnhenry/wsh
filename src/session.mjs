/**
 * WshSession — shared facade for stream-backed and virtual-backed channels.
 *
 * Stream-backed sessions use raw transport streams for stdin/stdout.
 * Virtual-backed sessions use control messages (`SESSION_DATA`) for bytes.
 */

import {
  MSG, resize as resizeMsg, signal as signalMsg, close as closeMsg,
} from './messages.mjs';
import { WshVirtualSessionBackend, normalizeSessionData } from './virtual-session.mjs';
import { sealFrame, openFrame, ROLE_TAGS } from './e2e-frame.mjs';
import {
  ChunkAccumulator, encodeChunk, inPieces, resolveCoalesceOptions, WriteCoalescer, StreamAuthenticationError,
} from './stream-frame.mjs';

// ── Session states ────────────────────────────────────────────────────

const STATE_OPENING = 'opening';
const STATE_ACTIVE  = 'active';
const STATE_CLOSED  = 'closed';

/**
 * Stream-mode data and control streams are independently-multiplexed
 * transport streams (QUIC/QMux) with no guaranteed relative delivery
 * order (wsh #24). When the data stream reaches EOF, the server-sent
 * `CLOSE` control message -- not the data-stream FIN -- is the
 * authoritative close signal, so `_pumpDataStream()` waits up to this
 * long for `CLOSE` to arrive before falling back to closing on data-EOF
 * alone (a safety net for servers that never send `CLOSE`).
 */
const DATA_EOF_CLOSE_GRACE_MS = 300;

/**
 * The other order: `CLOSE` overtakes the last data (over WebTransport, when streams wait for each other or for a lost packet). What the
 * host wrote before it is still on its way and ends with the FIN of the data stream, so the session waits for that. A host that sends no
 * FIN is waited for this long after the last data.
 */
const CLOSE_DATA_IDLE_MS = 2000;

/** How much output is kept, of stdout and of stderr each, while no handler is set for it: a stream's flow-control window. */
const MAX_HELD_BYTES = 1024 * 1024;

/** Output that is kept and comes in pieces smaller than this is put together: a piece costs some hundred bytes, however small it is. */
const HELD_PIECE_BYTES = 16 * 1024;
/** How many pieces are kept, of stdout and of stderr each, where they cannot be put together. */
const MAX_HELD_PIECES = 4096;

/** The `closeReason` of a session whose output is not all there. */
function outputIncomplete(why) {
  return Object.assign(new Error(`wsh: the output of the command is incomplete: ${why}`), { name: 'OutputIncompleteError', code: 'output-incomplete' });
}

/** The `closeReason` of a session that was open when the connection ended. */
function connectionLostError() {
  return Object.assign(new Error('wsh: the connection ended while the session was open'), { name: 'ConnectionLostError', code: 'connection-lost' });
}

/** How the sealed frames of one key go out: `failedAt` is the number of the first that did not leave, `before` settles with the last that did. */
const newSending = () => ({ failedAt: Infinity, cause: undefined, before: Promise.resolve(), told: false });
const afterFailure = ({ cause }) => new Error('Cannot write: an earlier write of this end-to-end encrypted session failed, and the host takes nothing after it', { cause });

/** Input sent again after a resume goes in messages of at most this many bytes. */
const INPUT_RESEND_CHUNK_BYTES = 16 * 1024;

// ── Text encoding ─────────────────────────────────────────────────────

const textEncoder = new TextEncoder();

// ── Session class ─────────────────────────────────────────────────────

export class WshSession {
  /** @type {string} Unique session identifier (typically matches channelId). */
  id;

  /** @type {'pty'|'exec'} Channel kind. */
  kind;

  /** @type {number} Channel identifier assigned by the server. */
  channelId;

  /** @type {'opening'|'active'|'closed'} Current session state. */
  #state = STATE_OPENING;

  /** @type {import('./transport.mjs').WshTransport} Transport reference. */
  #transport;

  /** @type {'stream'|'virtual'} Session data plane. */
  #dataMode = 'stream';

  /** @type {string[]} Advertised session capabilities. */
  #capabilities = [];

  /**
   * The server-assigned session_id this channel belongs to, from OPEN_OK.
   * `undefined` for channel kinds with no Attach/Resume-able
   * session (e.g. file channels).
   * @type {string|undefined}
   */
  #sessionId;

  /**
   * The session-scoped HMAC token minted by the server at Open time.
   * Also from OPEN_OK. Pass it to `WshClient.resumeSession`
   * (or optionally `attachSession`) from a later connection to reclaim
   * this exact session. `undefined` alongside `#sessionId`.
   * @type {Uint8Array|undefined}
   */
  #resumeToken;

  /**
   * Cumulative session OUTPUT BYTES received so far (see `seq`).
   * @type {number}
   */
  #seq = 0;

  /** What this client sent on the session and can send again after a resume (#384); null where the host does not count input. */
  #inputLog = null;
  #inputRecovery = null;

  /**
   * Stream IDs returned by the server in OPEN_OK.
   * Typically { stdin: number, stdout: number } or a single bidirectional ID.
   * @type {object}
   */
  #streamIds;

  /**
   * The writable side of the stdin data stream.
   * @type {WritableStreamDefaultWriter|null}
   */
  #stdinWriter = null;

  /** True once `closeStdin()` has sent EOF on the stdin stream (#104). */
  #stdinClosed = false;

  /** @type {WshVirtualSessionBackend|null} */
  #virtualBackend = null;

  /**
   * Non-extractable AES-256-GCM CryptoKey set by `enableE2E()`, or `null`
   * if E2E is not enabled for this session. Connection-scoped -- see
   * `enableE2E`'s doc comment for why this must never be reused across a
   * Resume/Attach.
   * @type {CryptoKey|null}
   */
  #e2eKey = null;

  /** @type {Uint8Array|null} This side's 4-byte nonce role tag, set by `enableE2E()`. */
  #e2eSendRoleTag = null;

  /** @type {Uint8Array|null} The peer's 4-byte nonce role tag, set by `enableE2E()`. */
  #e2eRecvRoleTag = null;

  /** @type {number} Next outgoing frame counter for this side. */
  #e2eSendCounter = 0;

  /** Whether a sealed frame did not leave, and why: the peer takes nothing after it (#430). A new object for each key. */
  #e2eSending = newSending();

  /** @type {number} Next expected incoming frame counter from the peer. */
  #e2eRecvCounter = 0;

  /**
   * Reassembles the raw stdout byte stream into complete sealed chunks
   * when E2E is enabled on a stream-mode session. `null` for virtual-mode
   * sessions or when E2E is not enabled.
   * @type {import('./stream-frame.mjs').ChunkAccumulator|null}
   */
  #streamAccumulator = null;

  /**
   * Batches outgoing stream-mode writes before sealing, per the
   * write-coalescing design (wsh #22). `null` means coalescing is
   * disabled (`coalesce: false`) -- every write() seals immediately.
   * @type {WriteCoalescer|null}
   */
  #streamCoalescer = null;

  /**
   * The readable side of the stdout data stream.
   * @type {ReadableStream<Uint8Array>|null}
   */
  #stdoutReadable = null;

  /** Whether the data stream is being read, and whether the host's CLOSE came while it was. */
  #pumping = false;
  #closeReceived = false;
  #closeEmitted = false;
  /** Encrypted frames that are being opened: how many, and when the last of them is done. */
  #framesOpening = 0;
  #frameOpening = Promise.resolve();
  /** `read()` is in use: it has a queue of its own, and nothing is kept for `onData`. */
  #readDirectly = false;
  /** @type {ReadableStreamDefaultReader<Uint8Array>|null} */
  #stdoutReader = null;
  /** Done when every encrypted frame written so far has been handed on. */
  #sealing = Promise.resolve();

  /** @type {AbortController} Cancels the background data pump. */
  #abort = new AbortController();

  /** @type {Promise<void>|null} Resolves when the data pump finishes. */
  #pumpDone = null;

  /** @type {number|null} Exit code received from the server. */
  #exitCode = null;

  /**
   * Pending fallback timer scheduled when the data stream hits EOF
   * before a `CLOSE` control message has arrived (wsh #24). Cleared
   * as soon as `CLOSE` arrives (or the session is otherwise closed) so
   * a prompt `CLOSE` short-circuits the wait instead of idling out the
   * full grace period.
   * @type {ReturnType<typeof setTimeout>|null}
   */
  #closeGraceTimer = null;
  /** Why the session closed, when it closed for a reason worth naming. */
  #closeReason = null;

  // ── Callbacks ───────────────────────────────────────────────────────
  //
  // `onData`, `onStderr`, `onExit` and `onClose` can come before the caller had a chance to set a handler: the session is resolved by a
  // promise, and a short command can be over by then. What comes before the first handler is kept and given to it (#420).

  #handlers = { onData: null, onStderr: null, onExit: null, onClose: null };
  /** Which of them had a handler at some time. */
  #handled = { onData: false, onStderr: false, onExit: false, onClose: false };
  /**
   * What came without a handler, in order. `value`: the bytes (`size` of them are in use), or what the handler is called with.
   * @type {Array<{type: string, value: any, size: number}>}
   */
  #held = [];
  #heldOutput = { onData: { bytes: 0, pieces: 0, gap: false }, onStderr: { bytes: 0, pieces: 0, gap: false } };
  #deliveryDue = false;

  /**
   * Called when stdout/stderr data arrives.
   * @type {function(Uint8Array): void|null}
   */
  get onData() { return this.#handlers.onData; }
  set onData(fn) { this.#setHandler('onData', fn); }

  /**
   * Called when stderr data arrives, for a session opened with `stdio: 'pipes'`
   * (a host advertising `exec-pipes` keeps stderr apart from stdout). Always
   * null-safe to leave unset: it only ever fires for such sessions.
   * @type {function(Uint8Array): void|null}
   */
  get onStderr() { return this.#handlers.onStderr; }
  set onStderr(fn) { this.#setHandler('onStderr', fn); }

  /**
   * Called when the remote process exits.
   * @type {function(number): void|null}
   */
  get onExit() { return this.#handlers.onExit; }
  set onExit(fn) { this.#setHandler('onExit', fn); }

  /**
   * Called when the session is fully closed.
   * @type {function(): void|null}
   */
  get onClose() { return this.#handlers.onClose; }
  set onClose(fn) { this.#setHandler('onClose', fn); }

  /**
   * Called when speculative local echo is acknowledged by the remote peer.
   * @type {function(object): void|null}
   */
  onEchoAck = null;

  /**
   * Called when the remote peer reports current cursor/echo state.
   * @type {function(object): void|null}
   */
  onEchoState = null;

  /**
   * Called when the remote peer emits a full terminal sync hash.
   * @type {function(object): void|null}
   */
  onTermSync = null;

  /**
   * Called when the remote peer emits an incremental terminal diff.
   * @type {function(object): void|null}
   */
  onTermDiff = null;

  /** @type {object|null} */
  #lastEchoAck = null;

  /** @type {object|null} */
  #lastEchoState = null;

  /** @type {object|null} */
  #lastTermSync = null;

  /** @type {object|null} */
  #lastTermDiff = null;

  /**
   * Queue of received FileChunk payloads not yet consumed by
   * _readFileChunk(). 'file'-kind sessions only.
   * @type {Array<object>}
   */
  #fileChunkQueue = [];

  /** @type {{resolve: function, reject: function}|null} */
  #fileChunkWaiter = null;

  // ── Constructor ─────────────────────────────────────────────────────

  /**
   * @param {import('./transport.mjs').WshTransport} transport
   * @param {number} channelId
   * @param {object} streamIds - Stream identifiers from OPEN_OK.
   * @param {'pty'|'exec'} kind
   * @param {object} [opts]
   * @param {'stream'|'virtual'} [opts.dataMode='stream']
   * @param {string[]} [opts.capabilities=[]]
   * @param {string} [opts.sessionId] - Server session_id from OPEN_OK (pty/exec only)
   * @param {Uint8Array} [opts.resumeToken] - Session-scoped resume token from OPEN_OK
   */
  constructor(
    transport, channelId, streamIds, kind,
    { dataMode = 'stream', capabilities = [], sessionId, resumeToken, stderrChannelId } = {}
  ) {
    this.#transport = transport;
    this.channelId = channelId;
    /** Channel id carrying stderr for a `stdio: 'pipes'` session, else undefined. */
    this.stderrChannelId = Number.isSafeInteger(stderrChannelId) ? stderrChannelId : undefined;
    this.#streamIds = streamIds;
    this.kind = kind;
    this.id = String(channelId);
    this.#dataMode = dataMode === 'virtual' ? 'virtual' : 'stream';
    this.#capabilities = Array.isArray(capabilities) ? [...capabilities] : [];
    this.#sessionId = sessionId;
    this.#resumeToken = resumeToken;
  }

  /**
   * The server-assigned session_id this channel belongs to, if any
   * (`undefined` for channel kinds with no Attach/Resume-able
   * session, e.g. file channels). Pass to `WshClient.attachSession`/
   * `resumeSession` from another connection.
   */
  get sessionId() {
    return this.#sessionId;
  }

  /**
   * The session-scoped resume token minted at Open time, if any. Pass it to `WshClient.resumeSession` from a later connection to
   * reclaim this exact session, proving you're the same credentialed
   * opener rather than merely an authorized principal.
   */
  get resumeToken() {
    return this.#resumeToken;
  }

  /**
   * How many bytes of this session's output this client has received: the
   * host's `seq` for the next byte. Pass it as `lastSeq` to
   * `WshClient.resumeSession()` so a resume replays only what was missed. For a
   * session obtained from `attachSession()`/`resumeSession()` it starts at the
   * host's position of the first replayed byte, so it is an absolute position
   * either way. Counts bytes delivered to `onData`.
   * @returns {number}
   */
  get seq() {
    return this.#seq;
  }

  /**
   * Set the starting position of a session obtained by attach/resume.
   * @internal
   */
  _setSeq(n) {
    this.#seq = n;
  }

  /**
   * What became of the input that was in flight when the earlier connection dropped (#384). `null` unless this session came from
   * `resumeSession()`, or from `attachSession()` with `from`. Otherwise `{ status, resent, lost, rejectedButReceived }`, in bytes:
   *
   * - `status: 'ok'`: the host has, or is being sent again, everything whose `write()` resolved. `resent` says how much was missing.
   * - `status: 'lost'`: more was missing than the client had kept (or it was end-to-end encrypted, which is never kept). `lost` bytes
   *   did not reach the process, and none of them was sent again: the tail of a command could be a different command.
   * - `status: 'unknown'`: the two could not be compared (`lost` is null): the host does not count input, no longer knows this
   *   writer, or the kept input was not found (see `resumeSession({ from })`). Input sent just before the drop may be missing.
   *
   * `rejectedButReceived` counts bytes of a `write()` that rejected although the host had received them.
   * @returns {{ status: 'ok'|'lost'|'unknown', resent: number, lost: number|null, rejectedButReceived: number } | null}
   */
  get inputRecovery() {
    return this.#inputRecovery ? { ...this.#inputRecovery } : null;
  }

  /** @internal */
  get _inputLog() {
    return this.#inputLog;
  }

  /** Record what this (new) session sends in `log`. @internal */
  _logInput(log) {
    log.owner = this;
    this.#inputLog = log;
  }

  /**
   * Take over the writer of an earlier session: send again what the host did not get, ahead of anything written from now on.
   * @param {import('./input-log.mjs').InputLog | null} log
   * @param {number} attempt - from `log.nextAttempt()`
   * @param {number | undefined} hostSeq - `input_seq` of the answer
   * @param {boolean} report - whether this is a recovery, and not the first attachment of a new writer
   * @internal
   */
  _takeOverInput(log, attempt, hostSeq, report) {
    const unknown = { status: 'unknown', resent: 0, lost: null, rejectedButReceived: 0 };
    if (!log) { if (report) this.#inputRecovery = unknown; return; }
    this.#inputLog = log;
    const taken = log.claim(this, attempt, hostSeq);
    if (report) this.#inputRecovery = taken?.recovery ?? unknown;
    if (!taken) return;
    if (taken.recovery.status === 'lost') {
      console.warn(`[wsh:session] ${taken.recovery.lost} bytes of input were lost with the previous connection and could not be sent again (see WshSession.inputRecovery)`);
    }
    for (let at = 0; at < taken.resend.byteLength; at += INPUT_RESEND_CHUNK_BYTES) {
      // A failure means this connection is gone too: the log still has the bytes for the next resume.
      this.#virtualBackend.write(taken.resend.subarray(at, at + INPUT_RESEND_CHUNK_BYTES)).catch(() => {});
    }
  }

  /** Current session state. */
  get state() {
    return this.#state;
  }

  /** Exit code, if the process has exited. */
  get exitCode() {
    return this.#exitCode;
  }

  /** Session data plane: stream-backed or control-message-backed. */
  get dataMode() {
    return this.#dataMode;
  }

  /** Advertised session capabilities. */
  get capabilities() {
    return [...this.#capabilities];
  }

  /** Last echo acknowledgment received for this session. */
  get lastEchoAck() {
    return this.#lastEchoAck ? { ...this.#lastEchoAck } : null;
  }

  /** Last echo-state update received for this session. */
  get lastEchoState() {
    return this.#lastEchoState ? { ...this.#lastEchoState } : null;
  }

  /** Last terminal sync hash received for this session. */
  get lastTermSync() {
    if (!this.#lastTermSync) return null;
    return {
      ...this.#lastTermSync,
      state_hash: this.#lastTermSync.state_hash?.slice?.() || this.#lastTermSync.state_hash,
    };
  }

  /** Last terminal diff received for this session. */
  get lastTermDiff() {
    if (!this.#lastTermDiff) return null;
    return {
      ...this.#lastTermDiff,
      patch: this.#lastTermDiff.patch?.slice?.() || this.#lastTermDiff.patch,
    };
  }

  // ── Stream binding ──────────────────────────────────────────────────

  /**
   * Bind the raw data streams to this session and start the read pump.
   * Called by WshClient after stream setup.
   *
   * @param {ReadableStream<Uint8Array>} readable - stdout/stderr bytes from server
   * @param {WritableStream<Uint8Array>} writable - stdin bytes to server
   */
  _bind(readable, writable) {
    if (this.#dataMode !== 'stream') {
      throw new Error('Cannot bind transport streams to a virtual session');
    }
    if (this.#state === STATE_CLOSED) {
      throw new Error('Cannot bind streams to a closed session');
    }
    this.#stdoutReadable = readable;
    this.#stdinWriter = writable.getWriter();
    this.#state = STATE_ACTIVE;
    this.#pumpDone = this._pumpDataStream();
  }

  /**
   * Activate a message-backed virtual session.
   *
   * @param {function(object): Promise<void>} sendControl
   */
  _activateVirtual(sendControl) {
    if (this.#dataMode !== 'virtual') {
      throw new Error('Cannot activate virtual backend for a stream session');
    }
    if (this.#state === STATE_CLOSED) {
      throw new Error('Cannot activate a closed session');
    }
    this.#virtualBackend = new WshVirtualSessionBackend(sendControl, this.channelId);
    this.#state = STATE_ACTIVE;
  }

  /** Whether `enableE2E()` has been called and E2E sealing is active for this session. */
  get e2eEnabled() {
    return this.#e2eKey !== null;
  }

  /**
   * Opt in to end-to-end encryption for this session's data plane.
   * Works for both virtual-mode and stream-mode sessions (wsh #22
   * generalized this from virtual-mode-only, #19).
   *
   * Virtual-mode: after this call, `write()` seals outgoing data into
   * `EncryptedFrame` control messages instead of plaintext
   * `SessionData`, and incoming `EncryptedFrame` messages are opened and
   * delivered via `onData` exactly like `SessionData` is today;
   * plaintext `SessionData` from a peer is no longer expected once this
   * side has opted in (it's simply passed through unchanged, as before
   * -- this method doesn't add any negotiation-failure handling; that's
   * a later PR).
   *
   * Stream-mode: outgoing bytes are sealed and framed inline in the raw
   * byte stream (`stream-frame.mjs`'s `[len][nonce][ciphertext]` chunk
   * format, reusing the same `sealFrame`/`openFrame` primitives) --
   * invisible to the control-message spec, no new CBOR message type.
   * Small writes are batched before sealing per `opts.coalesce` (see
   * below); incoming bytes are reassembled via a `ChunkAccumulator` and
   * opened per-chunk before reaching `onData`.
   *
   * IMPORTANT -- key lifetime: `sharedSecret` must come from a *fresh*
   * `WshClient.initiateE2E()` call on the *current* connection. E2E
   * state here is connection-scoped, not session-scoped: if this
   * session is later detached and Resumed/Attached on a new connection,
   * callers MUST run `initiateE2E()` again and call `enableE2E()` again
   * with the new key -- never persist or reuse a `sharedSecret` (or its
   * counters) across a resume. Calling `enableE2E()` again on an
   * already-enabled session is fine and resets counters cleanly (a
   * fresh key naturally means fresh counters), but the caller is
   * responsible for actually supplying a fresh key when doing so.
   *
   * @param {CryptoKey} sharedSecret - AES-256-GCM CryptoKey from `WshClient.initiateE2E()`
   * @param {object} opts
   * @param {'initiator'|'responder'} opts.role - which side of the KeyExchange this session was;
   *   determines this side's nonce role tag (see `e2e-frame.mjs`'s `ROLE_TAGS`). The two peers of
   *   one session MUST pick opposite roles, or their nonces can collide.
   * @param {false|{maxBytes?: number, maxDelayMs?: number}} [opts.coalesce] - stream-mode only:
   *   override the default write-coalescing profile derived from this session's `kind`
   *   ('pty'|'exec'), or pass `false` to seal every write() immediately with no batching.
   *   Ignored for virtual-mode sessions (each write() is already one EncryptedFrame).
   */
  enableE2E(sharedSecret, { role, coalesce } = {}) {
    if (!sharedSecret || typeof sharedSecret !== 'object') {
      throw new Error('enableE2E: sharedSecret must be a CryptoKey (see WshClient.initiateE2E)');
    }
    if (role !== 'initiator' && role !== 'responder') {
      throw new Error("enableE2E: opts.role must be 'initiator' or 'responder'");
    }
    if (!this.#sessionId) {
      throw new Error('enableE2E: session has no server-assigned session_id to bind as AAD -- was OPEN_OK missing session_id?');
    }
    this.#e2eKey = sharedSecret;
    this.#e2eSendRoleTag = ROLE_TAGS[role];
    this.#e2eRecvRoleTag = role === 'initiator' ? ROLE_TAGS.responder : ROLE_TAGS.initiator;
    this.#e2eSendCounter = 0;
    this.#e2eSending = newSending();
    this.#e2eRecvCounter = 0;

    if (this.#dataMode === 'stream') {
      // Two-data-plane counter isolation note: send/recv counters above
      // are per-session (this instance), not shared with any other data
      // plane -- a session is always exactly one of stream/virtual today,
      // so there's nothing to cross-wire, but a future refactor that let
      // one session span both planes simultaneously would need separate
      // counters per plane.
      this.#streamAccumulator = new ChunkAccumulator();
      const profile = resolveCoalesceOptions(this.kind, coalesce);
      this.#streamCoalescer = profile
        ? new WriteCoalescer(profile, (bytes) => this.#sealAndWriteStreamChunk(bytes))
        : null;
    } else {
      this.#streamAccumulator = null;
      this.#streamCoalescer = null;
    }
  }

  /**
   * Seal one stream-mode chunk and write it to the stdin stream. Used
   * directly by write() when coalescing is disabled, and as the flush
   * callback for `#streamCoalescer` otherwise.
   * @private
   */
  async #sealAndWriteStreamChunk(bytes) {
    if (this.#stdinWriter === null) {
      throw new Error('Session not yet bound — stdin writer unavailable');
    }
    await this.#sealPieces(bytes, ({ nonce, ciphertext }) => this.#stdinWriter.write(encodeChunk(nonce, ciphertext)));
  }

  /** `#sealInTurn()` for each piece of `bytes` that a receiver takes (#476). All take their turn at once: no other write gets between them. */
  async #sealPieces(bytes, send) {
    await Promise.all(inPieces(bytes).map((piece) => this.#sealInTurn(piece, send)));
  }

  /**
   * Seal `bytes` and send them, in the order of the calls: a small frame is sealed before a large one that was started first, and the
   * receiver takes a frame that is out of turn for a replay (#425). Only the start of `send` is waited for by the next one. Once a frame has
   * not left, those after it are refused: the receiver would drop them (#430).
   * @private
   */
  async #sealInTurn(bytes, send) {
    const sending = this.#e2eSending;
    const goOn = (counter) => { if (sending.failedAt < counter) throw afterFailure(sending); };
    goOn(this.#e2eSendCounter);
    const counter = this.#e2eSendCounter++;
    const fail = (err) => { if (counter < sending.failedAt) { sending.failedAt = counter; sending.cause = err; } };
    const sealed = sealFrame(this.#e2eKey, this.#sessionId, this.#e2eSendRoleTag, counter, bytes);
    const turn = Promise.all([sealed, this.#sealing]).then(([frame]) => {
      goOn(counter);
      const own = Promise.resolve(send(frame));
      own.catch(fail);
      // Not before those that were sent earlier: when one of them fails late, the receiver does not take this one (#482).
      const sent = sending.before.then(() => { goOn(counter); return own; });
      sending.before = sent.catch(() => {});
      return { sent };
    });
    this.#sealing = turn.catch(fail);
    await (await turn).sent;
  }

  /**
   * Feed newly-read bytes through the stream E2E accumulator and open
   * every complete chunk it yields.
   *
   * @param {Uint8Array} bytes
   * @returns {Promise<Uint8Array[]|null>} the opened plaintext chunks, in order,
   *   or `null` if framing was corrupt or a chunk failed authentication
   *   (already logged; caller should tear the pump down).
   * @private
   */
  async #openStreamChunks(bytes) {
    let wireChunks;
    try {
      wireChunks = this.#streamAccumulator.feed(bytes);
    } catch (err) {
      console.error('[wsh:session] stream E2E framing error:', err);
      return null;
    }
    const plaintexts = [];
    for (const { nonce, ciphertext } of wireChunks) {
      const counter = this.#e2eRecvCounter++;
      try {
        const plaintext = await openFrame(this.#e2eKey, this.#sessionId, counter, { nonce, ciphertext, expectedRoleTag: this.#e2eRecvRoleTag });
        plaintexts.push(plaintext);
      } catch (err) {
        console.error(
          '[wsh:session] stream E2E chunk failed authentication:',
          new StreamAuthenticationError(err.message)
        );
        return null;
      }
    }
    return plaintexts;
  }

  // ── Public API ──────────────────────────────────────────────────────

  /**
   * Write data to the session's stdin stream.
   * Accepts a Uint8Array for raw bytes or a string (UTF-8 encoded).
   *
   * The promise resolves when the data was handed to the transport, not when the host has it. If the connection drops in between,
   * a resume sends it again (see `inputRecovery`), as long as the host advertises `input-resume`. A write that rejected is not
   * sent again. Rejects once the session was resumed on another connection.
   *
   * @param {Uint8Array|string} data
   */
  async write(data) {
    const log = this.#inputLog;
    if (!log) return this.#writeNow(data);
    if (this.#state === STATE_CLOSED) throw new Error('Cannot write to a closed session');
    if (log.owner !== this) throw new Error('Cannot write: this session was resumed on another connection');
    const bytes = data instanceof Uint8Array ? data : normalizeSessionData(data);
    if (bytes.byteLength === 0) return this.#writeNow(bytes);
    const entry = log.add(bytes, this.#e2eKey === null);
    try {
      await this.#writeNow(bytes);
    } catch (err) {
      if (log.fail(entry)) return; // a resume took these bytes over while the write was still waiting
      throw err;
    }
    log.settle(entry);
  }

  /** `write()` without the bookkeeping. */
  async #writeNow(data) {
    if (this.#state === STATE_CLOSED) {
      throw new Error('Cannot write to a closed session');
    }
    if (this.#dataMode === 'virtual') {
      if (this.#virtualBackend === null) {
        throw new Error('Session not yet activated — virtual backend unavailable');
      }
      if (this.#stdinClosed) {
        throw new Error('Cannot write to a session whose stdin is closed');
      }
      // A zero-length SessionData is the EOF signal on a pipes session; an empty
      // write must never be mistaken for it.
      if (this.#capabilities.includes('stdin-eof') && (typeof data === 'string' ? data.length === 0 : data.byteLength === 0)) return;
      if (this.#e2eKey !== null) {
        const bytes = typeof data === 'string' ? textEncoder.encode(data) : data;
        await this.#sealPieces(bytes, ({ nonce, ciphertext }) => this.#virtualBackend.writeEncrypted({ nonce, ciphertext, sessionId: this.#sessionId }));
        return;
      }
      await Promise.all(inPieces(normalizeSessionData(data)).map((piece) => this.#virtualBackend.write(piece)));
      return;
    }
    if (this.#stdinWriter === null) {
      throw new Error('Session not yet bound — stdin writer unavailable');
    }
    if (this.#stdinClosed) {
      throw new Error('Cannot write to a session whose stdin is closed');
    }

    const bytes = typeof data === 'string' ? textEncoder.encode(data) : data;

    if (this.#e2eKey !== null) {
      if (this.#streamCoalescer) {
        const sending = this.#e2eSending;
        if (sending.failedAt < Infinity) throw afterFailure(sending);
        try {
          await this.#streamCoalescer.write(bytes);
        } catch (err) {
          // Writes that were gathered after the one that failed get its error too: only the first says it as it is.
          if (err !== sending.cause) throw err;
          if (sending.told) throw afterFailure(sending);
          sending.told = true;
          throw err;
        }
      } else {
        await this.#sealAndWriteStreamChunk(bytes);
      }
      return;
    }

    await this.#stdinWriter.write(bytes);
  }

  /**
   * Close the write side of the session (send EOF on stdin) without closing
   * the session: the process sees end-of-input (`cat` finishes, `sh -s` runs
   * what it read), its output keeps arriving, and `onExit`/`onClose` fire as
   * usual. Bytes still batched by write-coalescing are flushed first. Safe to
   * call more than once; later `write()` calls reject.
   *
   * Stream-mode sessions only (the `stdin` data stream ends, which every
   * `@johnhenry/wsh/server` host treats as EOF). A virtual-mode session has
   * no separate stdin stream and no EOF message, so this throws there
   * (the Rust `wsh-server` is such a host, see docs/reference/rust.md#capability-matrix-js-sdk-vs-rust-cliclient).
   *
   * @returns {Promise<void>}
   */
  async closeStdin() {
    if (this.#stdinClosed) return;
    if (this.#state === STATE_CLOSED) return;
    if (this.#dataMode === 'virtual' && this.#capabilities.includes('stdin-eof')) {
      // Pipes exec on a host that granted `stdio: 'pipes'`: a zero-length
      // SessionData is the EOF (spec Open.stdio / OpenOk.stderr_channel_id).
      if (this.#virtualBackend === null) {
        throw new Error('Session not yet activated — virtual backend unavailable');
      }
      if (this.#e2eKey !== null) {
        throw new Error('closeStdin() is not supported on an end-to-end encrypted virtual session');
      }
      this.#stdinClosed = true;
      await this.#virtualBackend.write(new Uint8Array(0));
      return;
    }
    if (this.#dataMode !== 'stream') {
      throw new Error('closeStdin() needs a stream-mode session or a host advertising "exec-pipes"; this session\'s host carries stdin as control messages, which have no EOF');
    }
    if (this.#stdinWriter === null) {
      throw new Error('Session not yet bound — stdin writer unavailable');
    }
    this.#stdinClosed = true;
    if (this.#streamCoalescer) await this.#streamCoalescer.flush();
    await this.#stdinWriter.close();
  }

  /**
   * Read one chunk from the session data plane.
   *
   * Returns `null` on EOF.
   *
   * @returns {Promise<Uint8Array|null>}
   */
  async read() {
    if (this.#dataMode === 'virtual') {
      if (this.#virtualBackend === null) {
        if (this.#state === STATE_CLOSED) {
          return null;
        }
        throw new Error('Session not yet activated — virtual backend unavailable');
      }
      if (!this.#readDirectly && !this.#handlers.onData) {
        this.#readDirectly = true;
        this.#held = this.#held.filter((e) => e.type !== 'onData');
        this.#heldOutput.onData = { bytes: 0, pieces: 0, gap: false };
      }
      const { done, value } = await this.#virtualBackend.read();
      return done ? null : value || new Uint8Array();
    }

    if (!this.#stdoutReadable) {
      throw new Error('Session not yet bound — stdout stream unavailable');
    }

    const reader = this.#stdoutReadable.getReader();
    try {
      const { done, value } = await reader.read();
      return done ? null : value || new Uint8Array();
    } finally {
      reader.releaseLock();
    }
  }

  /**
   * Request the remote PTY to resize.
   *
   * @param {number} cols - Terminal columns
   * @param {number} rows - Terminal rows
   */
  async resize(cols, rows) {
    this.#assertNotClosed('resize');
    await this.#transport.sendControl(
      resizeMsg({ channelId: this.channelId, cols, rows })
    );
  }

  /**
   * Send a signal to the remote process (e.g. 'SIGINT', 'SIGTERM').
   *
   * @param {string} sig - Signal name
   */
  async signal(sig) {
    this.#assertNotClosed('signal');
    await this.#transport.sendControl(
      signalMsg({ channelId: this.channelId, signal: sig })
    );
  }

  /**
   * Close this session. Sends a CLOSE control message and tears down
   * the data streams. Safe to call multiple times.
   */
  async close() {
    if (this.#state === STATE_CLOSED) return;

    // The host has closed it already, and only the rest of its data was awaited: there is nobody to tell and nothing to wait for.
    if (this.#closeReceived) {
      this.#clearCloseGraceTimer();
      this.#closeNow();
      return;
    }

    // Optimistically mark closed so no further writes are accepted.
    this.#state = STATE_CLOSED;
    this.#abort.abort();
    this.#clearCloseGraceTimer();

    // What was written before goes first.
    await this.#sealing;

    // Send CLOSE to the server (best-effort).
    try {
      await this.#transport.sendControl(
        closeMsg({ channelId: this.channelId })
      );
    } catch {
      // Transport may already be closed; ignore.
    }

    if (this.#dataMode === 'stream') {
      // Flush any bytes still batched by write-coalescing before closing
      // the writer, so a pending buffer isn't silently dropped.
      if (this.#streamCoalescer) {
        try {
          await this.#streamCoalescer.flush();
        } catch (err) {
          console.error('[wsh:session] failed to flush coalesced stream E2E writes on close:', err);
        }
      }

      // Release the stdin writer.
      try {
        await this.#stdinWriter?.close();
      } catch {
        // May already be closed or errored.
      }

      // Wait for the data pump to finish. The host ends the data stream only when nothing holds the output of the command any more, and
      // nobody wants the rest of it: it is not read to its end (#426).
      this.#stdoutReader?.cancel().catch(() => {});
      if (this.#pumpDone) {
        await this.#pumpDone.catch(() => {});
      }
    }

    this.#stdinWriter = null;
    this.#stdoutReadable = null;
    this.#resolvePendingFileChunk(null);
    this.#emitClose();
  }

  // ── Handlers ────────────────────────────────────────────────────────

  #setHandler(type, fn) {
    this.#handlers[type] = fn ?? null;
    if (typeof fn !== 'function') return;
    this.#handled[type] = true;
    if (this.#heldOutput[type]?.gap && !this.#closeReason) {
      this.#gapIsLoss(type);
      if (this.#state !== STATE_CLOSED) console.error('[wsh:session]', this.#closeReason.message); // it can be long until onClose
    }
    if (this.#deliveryDue || !this.#held.some((e) => e.type === type)) return;
    // Not at once: the caller sets the other handlers in the same turn, and they are to be called in the order things came.
    this.#deliveryDue = true;
    queueMicrotask(() => this.#deliverHeld());
  }

  #deliverHeld() {
    // One at a time, always the first that has a handler: a handler can set another one, for something that came earlier.
    for (let i; (i = this.#held.findIndex((e) => this.#handlers[e.type])) !== -1;) {
      const [{ type, value, size }] = this.#held.splice(i, 1);
      const output = this.#heldOutput[type];
      if (output) { output.bytes -= size; output.pieces--; }
      this.#call(type, output && value.byteLength !== size ? value.slice(0, size) : value);
    }
    this.#deliveryDue = false;
  }

  /** Call a handler, or keep the call for the first one that will be set. `value`: the bytes for `onData` and `onStderr`. */
  #emit(type, value) {
    const output = this.#heldOutput[type];
    // More came than is kept. What follows is not given to a handler either: it would look like the continuation of what was kept.
    // A terminal goes on with what comes after its handler was set: without it, it would look dead while it still takes input.
    if (output?.gap && !(this.kind === 'pty' && this.#handlers[type])) return;
    if (this.#handlers[type]) {
      if (!this.#deliveryDue) this.#call(type, value);
      else this.#hold(type, value);
      return;
    }
    // A handler that was taken away again wants no more, unless it has not yet had everything.
    if (this.#handled[type] && !this.#held.some((e) => e.type === type)) return;
    if (output) {
      if (type === 'onData' && this.#readDirectly) return;
      if (output.bytes + value.byteLength > MAX_HELD_BYTES || output.pieces >= MAX_HELD_PIECES) {
        output.gap = true;
        if (this.#handled[type]) this.#gapIsLoss(type);
        return;
      }
    }
    this.#hold(type, value);
  }

  #hold(type, value) {
    const output = this.#heldOutput[type];
    if (!output) { this.#held.push({ type, value, size: 0 }); return; }
    const size = value.byteLength;
    output.bytes += size;
    const last = this.#held.at(-1);
    // The messages of an rpc channel are not put together.
    if (last?.type === type && this.kind !== 'rpc' && last.size + size <= HELD_PIECE_BYTES) {
      if (last.value.byteLength < last.size + size) {
        const larger = new Uint8Array(Math.min(HELD_PIECE_BYTES, 2 * (last.size + size)));
        larger.set(last.value.subarray(0, last.size));
        last.value = larger;
      }
      last.value.set(value, last.size);
      last.size += size;
      return;
    }
    output.pieces++;
    // A copy of a small piece: it can be a view of a much larger message.
    this.#held.push({ type, value: size < HELD_PIECE_BYTES ? new Uint8Array(value) : value, size });
  }

  /** Output that is wanted was not kept. */
  #gapIsLoss(type) {
    this.#closeReason ??= outputIncomplete(`more came than is kept (${MAX_HELD_BYTES} bytes) before ${type} was set`);
  }

  #call(type, value) {
    try {
      this.#handlers[type]?.call(this, type === 'onClose' ? this.#closeReason : value);
    } catch (err) {
      console.error(`[wsh:session] ${type} handler error:`, err);
    }
  }

  // ── Control message dispatch ────────────────────────────────────────

  /**
   * Handle a control message dispatched by WshClient for this channel.
   * @param {object} msg - Decoded CBOR control message
   * @internal
   */
  _handleControlMessage(msg, { connectionLost = false } = {}) {
    if (this.#framesOpening > 0 && (msg.type === MSG.EXIT || msg.type === MSG.CLOSE)) {
      void this.#frameOpening.then(() => this._handleControlMessage(msg, { connectionLost }));
      return;
    }
    switch (msg.type) {
      case MSG.SESSION_DATA: {
        if (this.stderrChannelId !== undefined && msg.channel_id === this.stderrChannelId) {
          if (msg.data && msg.data.byteLength > 0) {
            this.#emit('onStderr', msg.data);
          }
          break;
        }
        if (msg.data && msg.data.byteLength > 0) {
          // An rpc channel is read through `onData` only (its credit window bounds what is in flight): nothing is queued for read().
          if (this.kind !== 'rpc') this.#virtualBackend?.pushData(msg.data);
          this.#seq += msg.data.byteLength;
          this.#emit('onData', msg.data);
        }
        break;
      }

      case MSG.ENCRYPTED_FRAME: {
        if (this.#e2eKey === null) {
          console.error('[wsh:session] received EncryptedFrame but E2E is not enabled on this session — dropping');
          break;
        }
        if (msg.session_id !== this.#sessionId) {
          console.error('[wsh:session] EncryptedFrame session_id mismatch — dropping (possible splice attempt)');
          break;
        }
        // openFrame is async; _handleControlMessage is a synchronous
        // dispatch entry point (see the SESSION_DATA case above and its
        // callers), so this fires the decrypt-and-deliver as a
        // background task rather than awaiting it here. Per-channel
        // control messages are already dispatched serially by the
        // caller (see transport.mjs's dispatchSerially/SerialQueue), so
        // frames still arrive at openFrame() in wire order. A small one
        // can be opened before a large one that came first, so each waits
        // for those before it; EXIT and CLOSE do too.
        const counter = this.#e2eRecvCounter++;
        const opened = openFrame(this.#e2eKey, this.#sessionId, counter, { nonce: msg.nonce, ciphertext: msg.ciphertext, expectedRoleTag: this.#e2eRecvRoleTag });
        this.#frameOpening = Promise.allSettled([this.#frameOpening, opened]).then(([, { value: plaintext, reason }]) => {
          this.#framesOpening--;
          if (reason) {
            console.error('[wsh:session] failed to open EncryptedFrame:', reason);
            return;
          }
          this.#virtualBackend?.pushData(plaintext);
          this.#seq += plaintext.byteLength;
          this.#emit('onData', plaintext);
        });
        this.#framesOpening++;
        break;
      }

      case MSG.FILE_CHUNK: {
        if (this.#fileChunkWaiter) {
          const { resolve } = this.#fileChunkWaiter;
          this.#fileChunkWaiter = null;
          resolve(msg);
        } else {
          this.#fileChunkQueue.push(msg);
        }
        break;
      }

      case MSG.EXIT: {
        this.#exitCode = msg.code ?? -1;
        this.#emit('onExit', this.#exitCode);
        break;
      }

      case MSG.CLOSE: {
        // Server-initiated close. This is the authoritative close signal
        // for stream-mode sessions (wsh #24) -- it always short-circuits
        // any pending data-EOF grace timer, regardless of which arrived
        // first. Data that it overtook is delivered before the session
        // closes (wsh #418), unless the connection itself is gone.
        this.#clearCloseGraceTimer();
        // The same if it overtook even the binding of the data stream.
        if ((this.#pumping || this.#unbound()) && !connectionLost) {
          this.#closeAfterData();
          break;
        }
        if (connectionLost && this.#state !== STATE_CLOSED) {
          if (!this.#hasEnded()) this.#closeReason ??= connectionLostError();
          else if (this.#pumping || this.#unbound()) this.#closeReason ??= outputIncomplete('the connection was lost');
        }
        this.#closeNow();
        break;
      }

      case MSG.RESIZE: {
        // Server acknowledgment of resize; currently a no-op on the client.
        break;
      }

      case MSG.ECHO_ACK:
        this.#lastEchoAck = this.#virtualBackend?.recordEchoAck(msg) || {
          channel_id: this.channelId,
          echo_seq: msg.echo_seq ?? 0,
        };
        try {
          this.onEchoAck?.(this.lastEchoAck);
        } catch (err) {
          console.error('[wsh:session] onEchoAck handler error:', err);
        }
        break;

      case MSG.ECHO_STATE:
        this.#lastEchoState = this.#virtualBackend?.recordEchoState(msg) || {
          channel_id: this.channelId,
          echo_seq: msg.echo_seq ?? 0,
          cursor_x: msg.cursor_x ?? 0,
          cursor_y: msg.cursor_y ?? 0,
          pending: msg.pending ?? 0,
        };
        try {
          this.onEchoState?.(this.lastEchoState);
        } catch (err) {
          console.error('[wsh:session] onEchoState handler error:', err);
        }
        break;

      case MSG.TERM_SYNC:
        this.#lastTermSync = this.#virtualBackend?.recordTermSync(msg) || {
          channel_id: this.channelId,
          frame_seq: msg.frame_seq ?? 0,
          state_hash: msg.state_hash?.slice?.() || msg.state_hash || new Uint8Array(),
        };
        try {
          this.onTermSync?.(this.lastTermSync);
        } catch (err) {
          console.error('[wsh:session] onTermSync handler error:', err);
        }
        break;

      case MSG.TERM_DIFF:
        this.#lastTermDiff = this.#virtualBackend?.recordTermDiff(msg) || {
          channel_id: this.channelId,
          frame_seq: msg.frame_seq ?? 0,
          base_seq: msg.base_seq ?? 0,
          patch: msg.patch?.slice?.() || msg.patch || new Uint8Array(),
        };
        try {
          this.onTermDiff?.(this.lastTermDiff);
        } catch (err) {
          console.error('[wsh:session] onTermDiff handler error:', err);
        }
        break;

      default:
        // Unknown control message for this channel — ignore gracefully.
        break;
    }
  }

  // ── File transfer ────────────────────────────────────────────────────

  /**
   * Wait for the next FileChunk control message on this channel.
   * Used by WshClient.upload/download for 'file'-kind sessions — file
   * transfer moves bytes as ordinary FileChunk control messages rather
   * than through write()/read(), so it works the same whether the
   * channel's data plane is stream- or virtual-backed.
   *
   * Returns `null` if the session closes before another chunk arrives
   * (a truncated transfer, distinct from a chunk with is_final=true).
   *
   * @returns {Promise<object|null>}
   * @internal
   */
  async _readFileChunk() {
    if (this.#fileChunkQueue.length > 0) {
      return this.#fileChunkQueue.shift();
    }
    if (this.#state === STATE_CLOSED) {
      return null;
    }
    return new Promise((resolve, reject) => {
      this.#fileChunkWaiter = { resolve, reject };
    });
  }

  /**
   * Resolve (or clear) any pending _readFileChunk() waiter.
   * @private
   */
  #resolvePendingFileChunk(value) {
    if (this.#fileChunkWaiter) {
      const { resolve } = this.#fileChunkWaiter;
      this.#fileChunkWaiter = null;
      resolve(value);
    }
  }

  // ── Data stream pump ────────────────────────────────────────────────

  /**
   * Continuously read from the stdout data stream and invoke onData.
   * Runs until the stream ends, errors, or the session is aborted.
   * @private
   */
  async _pumpDataStream() {
    if (!this.#stdoutReadable) return;

    const reader = this.#stdoutReadable.getReader();
    this.#stdoutReader = reader;
    this.#pumping = true;
    try {
      while (true) {
        if (this.#abort.signal.aborted) break;

        const { done, value } = await reader.read();
        if (this.#closeReceived) this.#closeAfterData(); // more came: wait on
        if (done) {
          // Clean EOF: catch a torn (truncated) chunk left in the E2E
          // accumulator, if any -- per the design, no partial-chunk
          // plaintext is ever released, so this is purely a diagnostic
          // (the stream is ending either way).
          if (this.#e2eKey !== null && this.#streamAccumulator && !this.#abort.signal.aborted) {
            try {
              this.#streamAccumulator.finish();
            } catch (err) {
              console.error('[wsh:session] stream E2E torn chunk at stream end:', err);
            }
          }
          break;
        }

        if (value && value.byteLength > 0) {
          if (this.#e2eKey !== null && this.#streamAccumulator) {
            const deliverable = await this.#openStreamChunks(value);
            if (deliverable === null) {
              /*
               * Authentication failure (or corrupt framing) -- the strict
               * "no skip-and-continue" philosophy of virtual-mode's counter
               * check: tear the session down rather than deliver anything
               * from this point on.
               *
               * `break` alone did not tear anything down. It left the loop,
               * and control fell through to the data-EOF grace timer, so the
               * session stayed `active` and writable for the full 300ms and
               * then closed as an ordinary EOF: onClose with no error,
               * onExit never fired, exitCode still null. An application could
               * not tell "the peer forged data at me" from "the process
               * exited and the server forgot to send CLOSE" -- the two were
               * byte-identical to observe.
               *
               * Closed immediately, and the reason recorded so the two are
               * distinguishable. `StreamAuthenticationError` was already
               * built here and handed only to console.error; it is now the
               * close reason as well.
               */
              this.#closeReason = new StreamAuthenticationError(
                'wsh: stream authentication failed -- session torn down'
              );
              this.#clearCloseGraceTimer();
              this.#closeNow();
              return;
            }
            for (const plaintext of deliverable) {
              this.#seq += plaintext.byteLength;
              this.#emit('onData', plaintext);
            }
          } else {
            this.#seq += value.byteLength;
            this.#emit('onData', value);
          }
        }
      }
    } catch (err) {
      // Only report errors if we haven't been intentionally aborted.
      if (!this.#abort.signal.aborted) {
        console.error('[wsh:session] data stream read error:', err);
        if (this.#hasEnded()) this.#closeReason ??= outputIncomplete('its stream was lost');
      }
    } finally {
      this.#pumping = false;
      this.#stdoutReader = null;
      reader.releaseLock();
    }

    // The host's CLOSE was here first: nothing is missing now.
    if (this.#closeReceived) {
      this.#clearCloseGraceTimer();
      this.#closeNow();
      return;
    }

    // The data stream ended, but its FIN carries no ordering guarantee
    // relative to the control stream (wsh #24): a server that closes the
    // data stream and sends EXIT/CLOSE around the same time can have
    // this EOF arrive before those control messages. Closing the session
    // here unconditionally would resolve onClose without onExit ever
    // having fired. Instead, give the (expected) CLOSE control message a
    // bounded grace period to arrive -- its handler clears this timer and
    // performs the real transition -- and only self-close on timeout as a
    // fallback for servers that never send CLOSE after ending the data
    // stream.
    if (this.#state !== STATE_CLOSED && this.#closeGraceTimer === null) {
      this.#closeGraceTimer = setTimeout(() => {
        this.#closeGraceTimer = null;
        this.#closeNow();
      }, DATA_EOF_CLOSE_GRACE_MS);
      this.#closeGraceTimer?.unref?.();
    }
  }

  // ── Private helpers ─────────────────────────────────────────────────

  /**
   * Cancel any pending data-EOF close-grace timer (wsh #24). Safe to call
   * whether or not a timer is currently scheduled.
   * @private
   */
  /**
   * Close the session once, releasing everything a close has to release.
   *
   * There were two ways a stream-mode session reached `closed` and they did
   * not agree. The CLOSE control handler aborted, closed the virtual backend,
   * released the streams AND settled any parked file chunk. The data-EOF
   * grace fallback -- the path taken when a server ends the data stream
   * without sending CLOSE, which the comment above it says is real -- only
   * released the streams and fired onClose.
   *
   * So `download()`, parked on `_readFileChunk()`, was never settled on that
   * path. It documents returning `null` for a truncated transfer and
   * `download()` turns that into a thrown error; via the fallback it returned
   * nothing at all and the download hung forever, while `onClose` had already
   * fired and the session read `closed`.
   *
   * One method rather than two call sites kept in step by hand: the drift is
   * the bug, and the next field added to a close would have drifted the same
   * way.
   */
  #closeNow() {
    if (this.#state === STATE_CLOSED) return;
    this.#state = STATE_CLOSED;
    this.#abort.abort();
    this.#virtualBackend?.close();
    // After CLOSE nothing else ends a read that waits for data which does not come.
    if (this.#closeReceived && this.#pumping) this.#stdoutReader?.cancel().catch(() => {});
    this.#releaseStreams();
    this.#resolvePendingFileChunk(null);
    this.#emitClose();
  }

  /** The host has said that the command is over. */
  #hasEnded() {
    return this.#closeReceived || this.#exitCode !== null;
  }

  /** A stream-mode session whose data stream is still being opened. */
  #unbound() {
    return this.#dataMode === 'stream' && this.#stdoutReadable === null && this.#state !== STATE_CLOSED;
  }

  /** The host said CLOSE and the data stream has not ended: close when it does, or when nothing more comes. */
  #closeAfterData() {
    if (this.#state === STATE_CLOSED) return;
    this.#closeReceived = true;
    this.#clearCloseGraceTimer();
    this.#closeGraceTimer = setTimeout(() => {
      this.#closeGraceTimer = null;
      this.#closeReason ??= outputIncomplete(`it did not end, and nothing came for ${CLOSE_DATA_IDLE_MS} ms`);
      this.#closeNow();
    }, CLOSE_DATA_IDLE_MS);
    this.#closeGraceTimer?.unref?.();
  }

  #clearCloseGraceTimer() {
    if (this.#closeGraceTimer !== null) {
      clearTimeout(this.#closeGraceTimer);
      this.#closeGraceTimer = null;
    }
  }

  /**
   * Release stream resources without sending a CLOSE message.
   * @private
   */
  #releaseStreams() {
    try {
      // Already closed after closeStdin(): the rejection is expected.
      this.#stdinWriter?.close()?.catch?.(() => {});
    } catch {
      // Ignore.
    }
    this.#stdinWriter = null;
    this.#stdoutReadable = null;
    this.#virtualBackend?.close();
  }

  /**
   * Emit the onClose callback exactly once.
   * @private
   */
  /**
   * Why the session closed, or null for an ordinary close.
   *
   * A torn-down session and a clean exit used to be indistinguishable from
   * the outside; this is what tells them apart.
   */
  get closeReason() {
    return this.#closeReason;
  }

  #emitClose() {
    if (this.#closeEmitted) return;
    this.#closeEmitted = true;
    if (this.#heldOutput.onData.gap) this.#gapIsLoss('onData'); // also when no handler was ever set: there was more than anybody can have
    this.#emit('onClose');
  }

  /**
   * Throw if the session is closed.
   * @param {string} action - Description of the attempted action.
   * @private
   */
  #assertNotClosed(action) {
    if (this.#state === STATE_CLOSED) {
      throw new Error(`Cannot ${action}: session is closed`);
    }
  }
}
