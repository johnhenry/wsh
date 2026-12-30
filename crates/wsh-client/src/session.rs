//! Client-side wsh session.
//!
//! A `WshSession` wraps either a transport byte stream or a virtual-session
//! message queue and provides read/write/resize/signal/close operations on a
//! single channel.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, watch, Mutex};
use wsh_core::error::{WshError, WshResult};
use wsh_core::messages::{
    ChannelKind, EchoAckPayload, EchoStatePayload, Envelope, FileChunkPayload, Payload,
    SessionDataMode, TermDiffPayload, TermSyncPayload,
};
use wsh_core::transport::{ByteReader, ByteStream, ByteWriter};

use crate::e2e_frame::{self, RoleTag};
use crate::stream_frame::{self, ChunkAccumulator, CoalesceOverride, WriteCoalescer};
use crate::virtual_session::VirtualSessionBackend;

/// Boxed flush callback for a stream-mode session's [`WriteCoalescer`] --
/// seals + frames the merged bytes and writes them to the underlying
/// `ByteStream`. Boxed (rather than a bare generic) so `WshSession` can
/// name a concrete field type without threading a type parameter through
/// the whole struct.
type StreamFlushFn =
    Box<dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send>> + Send + Sync>;

/// The state of a session channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// The channel is open and active.
    Open,
    /// The channel is closing (sent close, waiting for confirmation).
    Closing,
    /// The channel is fully closed.
    Closed,
}

/// Options for opening a new session.
#[derive(Debug, Clone)]
pub struct SessionOpts {
    /// Channel kind (pty, exec, meta, file).
    pub kind: ChannelKind,
    /// Command to execute (for exec channels).
    pub command: Option<String>,
    /// Terminal columns (for pty channels).
    pub cols: Option<u16>,
    /// Terminal rows (for pty channels).
    pub rows: Option<u16>,
    /// Environment variables to set.
    pub env: Option<std::collections::HashMap<String, String>>,
    /// `Some("pipes")` asks an `exec-pipes` host to run an exec channel on plain
    /// pipes (no terminal, stderr kept apart, stdin EOF -- see
    /// [`WshSession::read_stderr`] and [`WshSession::close_stdin`]). Send it only to a
    /// host that advertised `exec-pipes`; an older host rejects the unknown field.
    pub stdio: Option<String>,
    /// Which of the host's execution targets this channel runs on (wsh #121; see
    /// [`WshClient::list_targets`](crate::WshClient::list_targets)). `None`: the host's own
    /// default, as before. [`open_session`](crate::WshClient::open_session) refuses to send one to
    /// a host that did not advertise `targets`: an older host rejects the unknown field, and one
    /// that ignored it would run the command somewhere else.
    pub target: Option<String>,
}

impl Default for SessionOpts {
    fn default() -> Self {
        Self {
            kind: ChannelKind::Pty,
            command: None,
            cols: Some(80),
            rows: Some(24),
            env: None,
            stdio: None,
            target: None,
        }
    }
}

/// Information about an existing session.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Session identifier.
    pub session_id: String,
    /// Channel ID.
    pub channel_id: u32,
    /// Channel kind.
    pub kind: ChannelKind,
    /// Current state.
    pub state: SessionState,
    /// Human-readable name (if set).
    pub name: Option<String>,
}

/// A client-side wsh session wrapping a data stream.
///
/// Provides buffered read/write operations plus control actions
/// (resize, signal, close) that are dispatched via the control channel.
pub struct WshSession {
    /// Channel ID assigned by the server.
    channel_id: u32,
    /// Channel kind.
    kind: ChannelKind,
    /// Session data mode negotiated in `OpenOk`.
    data_mode: SessionDataMode,
    /// Server-advertised capabilities for this session.
    capabilities: Vec<String>,
    /// The server-assigned session_id this channel belongs to, from
    /// `OpenOk`. `None` for channel kinds without
    /// Attach/Resume-able sessions (e.g. file channels).
    session_id: Option<String>,
    /// The session-scoped HMAC token minted by the server at Open time.
    /// Also from `OpenOk`. Pass it to `resume_session` (or
    /// optionally to `attach_session`) from a later connection to reclaim
    /// this exact session. `None` alongside `session_id`.
    resume_token: Option<Vec<u8>>,
    /// Current state.
    state: Arc<Mutex<SessionState>>,
    /// Last known remote exit code, when available.
    exit_code: Arc<Mutex<Option<i32>>>,
    /// The session backend for stream-backed or virtual-backed data.
    backend: SessionBackend,
    /// Sender for control messages (resize, signal, close) — sent to the client's
    /// control dispatch loop.
    control_tx: tokio::sync::mpsc::Sender<ControlAction>,
    /// Sender for signals: a queue of their own, where the client has one.
    signal_tx: tokio::sync::mpsc::Sender<ControlAction>,
    /// End-to-end encryption state (wsh #19), set by
    /// `enable_e2e`. `None` means E2E is not active and `write()`/
    /// `handle_control` use plaintext `SessionData` as before.
    e2e: Mutex<Option<E2eState>>,
    /// Stream-mode E2E chunk reassembly buffer (wsh #22): reassembles the raw stdout byte stream into complete sealed
    /// chunks. `Some` only while E2E is enabled on a stream-mode session;
    /// reset to a fresh accumulator on every `enable_e2e` call.
    stream_accumulator: Mutex<Option<ChunkAccumulator>>,
    /// Decrypted plaintext bytes queued for delivery via `read()`, drained
    /// FIFO. Mirrors `VirtualSessionBackend`'s "pending" byte-queue pattern
    /// for the "queue decrypted plaintext, deliver into a possibly-smaller
    /// caller buffer" problem.
    stream_read_pending: Mutex<VecDeque<u8>>,
    /// Write coalescer for a stream-mode E2E session (wsh #22). `None`
    /// while E2E is disabled, or while enabled with coalescing turned off
    /// (`CoalesceOverride::Disabled`) -- either way `write()` seals+frames
    /// each call immediately in that case.
    stream_coalescer: Mutex<Option<Arc<WriteCoalescer<StreamFlushFn>>>>,
    /// Held by a write to a virtual session until all its messages are queued.
    virtual_writes: Mutex<()>,
    /// The stderr half of a `stdio: "pipes"` exec channel, which the host delivers
    /// on a channel id of its own (`OpenOk.stderr_channel_id`).
    stderr: Option<Arc<WshSession>>,
    /// `FileChunk` messages of a file channel (the one framing every host and client speaks for
    /// file transfer, #140), in arrival order. The sender is dropped when the channel closes, so
    /// a reader drains what arrived and then sees the end.
    file_chunks: FileChunks,
    /// For an rpc channel in virtual data mode (wsh #191): where its `SessionData` and `GatewayCredit` go instead of
    /// the read queue (the channel's credit window bounds what is in flight, so nothing here can grow without limit).
    rpc_inbound: std::sync::OnceLock<Arc<crate::rpc::VirtualInbound>>,
}

struct FileChunks {
    tx: Mutex<Option<mpsc::UnboundedSender<FileChunkPayload>>>,
    rx: Mutex<mpsc::UnboundedReceiver<FileChunkPayload>>,
}

impl FileChunks {
    fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            tx: Mutex::new(Some(tx)),
            rx: Mutex::new(rx),
        }
    }
}

/// Per-session E2E state set by `WshSession::enable_e2e`. Connection-scoped,
/// not session-scoped -- see `enable_e2e`'s doc comment for why this must
/// never be reused across a Resume/Attach onto a new connection.
struct E2eState {
    /// The AES-256-GCM key derived from `WshClient::initiate_e2e`.
    key: [u8; 32],
    /// This channel's server-assigned session_id, bound as AAD. Cached here
    /// (rather than re-reading `WshSession::session_id`) so `enable_e2e`
    /// can fail fast once and every subsequent seal/open just uses it.
    session_id: String,
    /// This side's nonce role tag for frames it sends.
    send_role: RoleTag,
    /// The peer's nonce role tag, expected on frames this side receives.
    /// Not currently read back anywhere (open_frame derives the counter
    /// straight from the nonce bytes and doesn't re-derive/verify the role
    /// tag portion) -- kept for symmetry with `send_role`/the JS side's
    /// `#e2eRecvRoleTag` and as a hook for future stricter validation.
    #[allow(dead_code)]
    recv_role: RoleTag,
    /// Whose turn it is to send, and under which counter. `Arc`-wrapped so
    /// that a stream-mode session's `WriteCoalescer` flush closure -- which
    /// can't borrow `&self` (see `StreamFlushFn`) -- shares it with the
    /// direct path.
    sending: Arc<Mutex<SendTurn>>,
    /// Next monotonic receive counter this side expects from the peer.
    /// Incremented by `handle_control` on every `EncryptedFrame` regardless
    /// of whether it successfully opens, mirroring the JS side's
    /// `#e2eRecvCounter++` (a rejected frame still consumes the expected
    /// slot -- v1's strict-next-counter semantics don't retry).
    recv_counter: AtomicU64,
}

/// The state of the sealed frames this side sends. The peer takes them strictly in turn, so one that did not leave whole is the end
/// of it: whatever is sent after it, the peer drops (#430).
#[derive(Default)]
struct SendTurn {
    /// The counter of the next frame (0, 1, 2, ...).
    next: u64,
    /// A frame is on its way, or it failed there, or its write was given up (dropped) half way.
    unfinished: bool,
}

enum SessionBackend {
    Stream(Arc<StreamBackend>),
    Virtual(Arc<VirtualSessionBackend>),
}

/// How long the end of a session waits for the peer to take the end of its stream.
const STREAM_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// How long it waits before that for small writes that were still being gathered, if the peer is slow to take what went before.
const STREAM_FLUSH_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The data stream of a stream-mode session, its two directions apart: a read that waits for output does not hold up
/// input, and a write that waits for the peer does not hold up output.
struct StreamBackend {
    reader: Mutex<Box<dyn ByteReader>>,
    /// `None` once the end of the input has been sent.
    writer: Mutex<Option<Box<dyn ByteWriter>>>,
    /// Set when the session is over, so that a write the peer no longer takes ends.
    over: watch::Sender<bool>,
}

impl StreamBackend {
    fn new(stream: Box<dyn ByteStream>) -> Self {
        let (reader, writer) = stream.split();
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(Some(writer)),
            over: watch::channel(false).0,
        }
    }

    async fn read(&self, buf: &mut [u8]) -> WshResult<usize> {
        self.reader.lock().await.read(buf).await
    }

    async fn write_all(&self, data: &[u8]) -> WshResult<()> {
        let mut over = self.over.subscribe();
        tokio::select! {
            biased;
            _ = over.wait_for(|over| *over) => Err(WshError::Channel("the session is over".into())),
            result = async {
                match self.writer.lock().await.as_mut() {
                    Some(writer) => writer.write_all(data).await,
                    None => Err(WshError::Channel("the input of the session has been closed".into())),
                }
            } => result,
        }
    }

    /// Send the end of the input; once.
    async fn close_write(&self) -> WshResult<()> {
        match self.writer.lock().await.take() {
            Some(mut writer) => writer.close().await,
            None => Ok(()),
        }
    }

    fn end_writes(&self) {
        self.over.send_replace(true);
    }
}

/// Internal control actions that the session sends to the client dispatch loop.
#[derive(Debug)]
pub enum ControlAction {
    Data {
        channel_id: u32,
        data: Vec<u8>,
    },
    /// A sealed `EncryptedFrame` (wsh #19), sent instead
    /// of `Data` once `WshSession::enable_e2e` has been called. `nonce`
    /// and `ciphertext` are already-sealed bytes from
    /// `crate::e2e_frame::seal_frame`.
    EncryptedData {
        channel_id: u32,
        session_id: String,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    Resize {
        channel_id: u32,
        cols: u16,
        rows: u16,
    },
    Signal {
        channel_id: u32,
        signal: String,
    },
    Close {
        channel_id: u32,
    },
    /// One `FileChunk` of an upload (#140).
    FileChunk {
        channel_id: u32,
        offset: u64,
        data: Vec<u8>,
        is_final: bool,
        total_size: u64,
    },
}

/// Seal one stream-mode chunk and write it to the underlying `ByteStream`.
/// Used directly by `WshSession::write` when coalescing is disabled, and as
/// the flush callback for a session's `stream_coalescer` otherwise. A free
/// function (not a `WshSession` method) so the `WriteCoalescer` flush
/// closure can capture only the specific `Arc`s it needs rather than a
/// whole `Arc<WshSession>` -- avoids a reference cycle between the session
/// (which owns the coalescer) and the coalescer's flush closure.
async fn seal_and_write_stream_chunk(
    stream: &StreamBackend,
    key: &[u8; 32],
    session_id: &str,
    role: RoleTag,
    sending: &Mutex<SendTurn>,
    bytes: &[u8],
) -> WshResult<()> {
    // Held until the chunk is written: chunks go out whole, and in the order of their counters.
    let mut turn = sending.lock().await;
    if turn.unfinished {
        return Err(stream_frame::earlier_write_failed());
    }
    // In pieces that the receiver takes (#476).
    for piece in stream_frame::in_pieces(bytes) {
        let (nonce, ciphertext) = e2e_frame::seal_frame(key, session_id, role, turn.next, piece)?;
        let wire = stream_frame::encode_chunk(&nonce, &ciphertext)?;
        turn.unfinished = true; // stays, if the write fails or this future is dropped
        stream.write_all(&wire).await?;
        turn.next += 1;
    }
    turn.unfinished = false;
    Ok(())
}

impl WshSession {
    /// Create a new stream-backed session.
    pub(crate) fn new_stream(
        channel_id: u32,
        kind: ChannelKind,
        stream: Box<dyn ByteStream>,
        control_tx: tokio::sync::mpsc::Sender<ControlAction>,
        capabilities: Vec<String>,
    ) -> Self {
        Self {
            signal_tx: control_tx.clone(),
            channel_id,
            kind,
            data_mode: SessionDataMode::Stream,
            capabilities,
            session_id: None,
            resume_token: None,
            state: Arc::new(Mutex::new(SessionState::Open)),
            exit_code: Arc::new(Mutex::new(None)),
            backend: SessionBackend::Stream(Arc::new(StreamBackend::new(stream))),
            control_tx,
            e2e: Mutex::new(None),
            stream_accumulator: Mutex::new(None),
            stream_read_pending: Mutex::new(VecDeque::new()),
            stream_coalescer: Mutex::new(None),
            virtual_writes: Mutex::new(()),
            stderr: None,
            file_chunks: FileChunks::new(),
            rpc_inbound: std::sync::OnceLock::new(),
        }
    }

    /// Create a new virtual-session-backed session.
    pub(crate) fn new_virtual(
        channel_id: u32,
        kind: ChannelKind,
        control_tx: tokio::sync::mpsc::Sender<ControlAction>,
        capabilities: Vec<String>,
    ) -> Self {
        Self {
            signal_tx: control_tx.clone(),
            channel_id,
            kind,
            data_mode: SessionDataMode::Virtual,
            capabilities,
            session_id: None,
            resume_token: None,
            state: Arc::new(Mutex::new(SessionState::Open)),
            exit_code: Arc::new(Mutex::new(None)),
            backend: SessionBackend::Virtual(Arc::new(VirtualSessionBackend::new())),
            control_tx,
            e2e: Mutex::new(None),
            stream_accumulator: Mutex::new(None),
            stream_read_pending: Mutex::new(VecDeque::new()),
            stream_coalescer: Mutex::new(None),
            virtual_writes: Mutex::new(()),
            stderr: None,
            file_chunks: FileChunks::new(),
            rpc_inbound: std::sync::OnceLock::new(),
        }
    }

    /// Attach the server-provided session_id/token from `OpenOk`. Builder-style; call once right after construction, before the
    /// session is wrapped in `Arc` (the fields never change afterward).
    /// `None`/`None` for channel kinds without an Attach/Resume-able
    /// session (e.g. file channels), matching `OpenOk`'s own optionality.
    #[must_use]
    pub(crate) fn with_session_credentials(
        mut self,
        session_id: Option<String>,
        resume_token: Option<Vec<u8>>,
    ) -> Self {
        self.session_id = session_id;
        self.resume_token = resume_token;
        self
    }

    /// Attach the stderr companion of a `stdio: "pipes"` exec channel. Builder-style,
    /// before the session is wrapped in `Arc`.
    #[must_use]
    pub(crate) fn with_stderr(mut self, stderr: Arc<WshSession>) -> Self {
        self.stderr = Some(stderr);
        self
    }

    /// The stderr half, for the client to route its channel id to.
    pub(crate) fn stderr_session(&self) -> Option<Arc<WshSession>> {
        self.stderr.clone()
    }

    /// Whether this channel delivers stderr separately (`stdio: "pipes"` was granted).
    pub fn has_stderr(&self) -> bool {
        self.stderr.is_some()
    }

    /// Read the command's stderr, for a session opened with `stdio: "pipes"`.
    ///
    /// Returns 0 at end of stderr -- which is also what a session without a separate
    /// stderr returns immediately (check [`has_stderr`](Self::has_stderr)). Drain it
    /// alongside [`read`](Self::read): a host that writes more stderr than the
    /// buffer holds stalls the connection until it is read.
    pub async fn read_stderr(&self, buf: &mut [u8]) -> WshResult<usize> {
        match &self.stderr {
            Some(stderr) => stderr.read(buf).await,
            None => Ok(0),
        }
    }

    /// Whether the host will treat an empty write as end-of-input (`stdin-eof`,
    /// granted with `stdio: "pipes"`). A stream-mode session needs none of it: see [`close_stdin`](Self::close_stdin).
    pub fn supports_stdin_eof(&self) -> bool {
        self.capabilities.iter().any(|c| c == "stdin-eof")
    }

    /// Tell the command its stdin has ended: in stream mode the end of this side of the data stream, else, when the
    /// host supports it ([`supports_stdin_eof`](Self::supports_stdin_eof)), a zero-length `SessionData`.
    /// Returns `false` (and sends nothing) on a host that cannot take it. Output can still be read; a later
    /// [`write`](Self::write) in stream mode is an error.
    pub async fn close_stdin(&self) -> WshResult<bool> {
        if let SessionBackend::Stream(stream) = &self.backend {
            // Sealed input that is still being gathered goes first.
            let coalescer = self.stream_coalescer.lock().await.clone();
            if let Some(coalescer) = coalescer {
                coalescer.flush().await?;
            }
            stream.close_write().await?;
            return Ok(true);
        }
        if !self.supports_stdin_eof() {
            return Ok(false);
        }
        self.control_tx
            .send(ControlAction::Data {
                channel_id: self.channel_id,
                data: Vec::new(),
            })
            .await
            .map_err(|_| WshError::Channel("control channel closed".into()))?;
        Ok(true)
    }

    /// The channel ID assigned by the server.
    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    /// The server-assigned session_id this channel belongs to, if any
    /// (`None` for channel kinds with no Attach/Resume-able
    /// session, e.g. file channels).
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// The session-scoped resume token minted at Open time, if any.
    /// Pass it to `WshClient::resume_session` from a later
    /// connection to reclaim this exact session, proving you're the same
    /// credentialed opener rather than merely an authorized principal.
    pub fn resume_token(&self) -> Option<&[u8]> {
        self.resume_token.as_deref()
    }

    /// The kind of this channel.
    pub fn kind(&self) -> &ChannelKind {
        &self.kind
    }

    /// The negotiated data mode for this session.
    pub fn data_mode(&self) -> &SessionDataMode {
        &self.data_mode
    }

    /// Server-advertised capabilities for this session.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// Current session state.
    pub async fn state(&self) -> SessionState {
        *self.state.lock().await
    }

    /// Last known remote process exit code, if one has been reported.
    pub async fn exit_code(&self) -> Option<i32> {
        *self.exit_code.lock().await
    }

    /// Last echo acknowledgement received for this session, if available.
    pub async fn last_echo_ack(&self) -> Option<EchoAckPayload> {
        match &self.backend {
            SessionBackend::Virtual(backend) => backend.last_echo_ack().await,
            SessionBackend::Stream(_) => None,
        }
    }

    /// Last echo state received for this session, if available.
    pub async fn last_echo_state(&self) -> Option<EchoStatePayload> {
        match &self.backend {
            SessionBackend::Virtual(backend) => backend.last_echo_state().await,
            SessionBackend::Stream(_) => None,
        }
    }

    /// Last terminal sync hash received for this session, if available.
    pub async fn last_term_sync(&self) -> Option<TermSyncPayload> {
        match &self.backend {
            SessionBackend::Virtual(backend) => backend.last_term_sync().await,
            SessionBackend::Stream(_) => None,
        }
    }

    /// Last terminal diff received for this session, if available.
    pub async fn last_term_diff(&self) -> Option<TermDiffPayload> {
        match &self.backend {
            SessionBackend::Virtual(backend) => backend.last_term_diff().await,
            SessionBackend::Stream(_) => None,
        }
    }

    /// Whether `enable_e2e` has been called and E2E sealing is active for
    /// this session.
    pub async fn e2e_enabled(&self) -> bool {
        self.e2e.lock().await.is_some()
    }

    /// Opt in to end-to-end encryption for this session's data plane.
    /// Works for both virtual-mode and stream-mode sessions (wsh #22
    /// generalized this from virtual-mode-only, #19).
    ///
    /// Virtual-mode: after this call, `write()` seals outgoing data into
    /// `EncryptedFrame` messages instead of plaintext `SessionData`, and
    /// incoming `EncryptedFrame` messages are opened and delivered via the
    /// same path `SessionData` uses today.
    ///
    /// Stream-mode: outgoing bytes are sealed and framed inline in the raw
    /// byte stream (`crate::stream_frame`'s `[len][nonce][ciphertext]`
    /// chunk format, reusing the same `seal_frame`/`open_frame`
    /// primitives) -- invisible to the control-message spec, no new
    /// message type. Small writes are batched before sealing per
    /// `coalesce` (see [`crate::stream_frame::CoalesceOverride`]);
    /// incoming bytes are reassembled via a `ChunkAccumulator` and opened
    /// per-chunk before reaching `read()`. `coalesce` is ignored for
    /// virtual-mode sessions (each `write()` is already one
    /// `EncryptedFrame`).
    ///
    /// Mirrors `@johnhenry/wsh`'s `WshSession.enableE2E` (`src/session.mjs`)
    /// API shape and semantics exactly.
    ///
    /// IMPORTANT -- key lifetime: `shared_secret` must come from a *fresh*
    /// `WshClient::initiate_e2e` call on the *current* connection. E2E
    /// state here is connection-scoped, not session-scoped: if this session
    /// is later detached and Resumed/Attached on a new connection, callers
    /// MUST run `initiate_e2e` again and call `enable_e2e` again with the
    /// new key -- never persist or reuse a `shared_secret` (or its
    /// counters) across a resume. Calling `enable_e2e` again on an
    /// already-enabled session is fine and resets counters cleanly (a fresh
    /// key naturally means fresh counters, and a fresh `ChunkAccumulator`
    /// for stream-mode), but the caller is responsible for actually
    /// supplying a fresh key when doing so.
    ///
    /// `role` is which side of the `KeyExchange` this session was; it
    /// determines this side's nonce role tag. The two peers of one session
    /// MUST pick opposite roles, or their nonces can collide.
    pub async fn enable_e2e(
        &self,
        shared_secret: [u8; 32],
        role: RoleTag,
        coalesce: CoalesceOverride,
    ) -> WshResult<()> {
        let session_id = self.session_id.clone().ok_or_else(|| {
            WshError::Channel(
                "enable_e2e: session has no server-assigned session_id to bind as AAD -- was OpenOk missing session_id?"
                    .into(),
            )
        })?;

        let sending = Arc::new(Mutex::new(SendTurn::default()));
        {
            let mut e2e = self.e2e.lock().await;
            *e2e = Some(E2eState {
                key: shared_secret,
                session_id: session_id.clone(),
                send_role: role,
                recv_role: role.peer(),
                sending: sending.clone(),
                recv_counter: AtomicU64::new(0),
            });
        }

        if matches!(self.data_mode, SessionDataMode::Stream) {
            let SessionBackend::Stream(stream) = &self.backend else {
                unreachable!("data_mode Stream implies a Stream backend");
            };
            *self.stream_accumulator.lock().await = Some(ChunkAccumulator::new());
            self.stream_read_pending.lock().await.clear();

            let coalescer =
                stream_frame::resolve_coalesce_options(&self.kind, coalesce).map(|options| {
                    let stream = stream.clone();
                    let key = shared_secret;
                    let sealed_session_id = session_id.clone();
                    let sending = sending.clone();
                    let flush: StreamFlushFn = Box::new(move |bytes: Vec<u8>| {
                        let stream = stream.clone();
                        let sealed_session_id = sealed_session_id.clone();
                        let sending = sending.clone();
                        Box::pin(async move {
                            seal_and_write_stream_chunk(
                                &stream,
                                &key,
                                &sealed_session_id,
                                role,
                                &sending,
                                &bytes,
                            )
                            .await
                        })
                    });
                    Arc::new(WriteCoalescer::new(options, flush))
                });
            *self.stream_coalescer.lock().await = coalescer;
        } else {
            *self.stream_accumulator.lock().await = None;
            *self.stream_coalescer.lock().await = None;
        }

        Ok(())
    }

    /// Write data to the session's data stream.
    pub async fn write(&self, data: &[u8]) -> WshResult<()> {
        // On a `stdin-eof` host a zero-length write IS the end-of-input signal; an
        // empty write must never be mistaken for it (use `close_stdin`).
        if data.is_empty() && self.supports_stdin_eof() {
            return Ok(());
        }
        let state = self.state.lock().await;
        if *state != SessionState::Open {
            return Err(WshError::Channel(format!(
                "channel {} is not open (state: {:?})",
                self.channel_id, *state
            )));
        }
        drop(state);

        match &self.backend {
            SessionBackend::Stream(stream) => {
                let e2e_guard = self.e2e.lock().await;
                let Some(e2e) = e2e_guard.as_ref() else {
                    drop(e2e_guard);
                    return stream.write_all(data).await;
                };
                let key = e2e.key;
                let session_id = e2e.session_id.clone();
                let role = e2e.send_role;
                let sending = e2e.sending.clone();
                drop(e2e_guard);

                let coalescer_guard = self.stream_coalescer.lock().await;
                if let Some(coalescer) = coalescer_guard.as_ref() {
                    let coalescer = coalescer.clone();
                    drop(coalescer_guard);
                    coalescer.write(data).await
                } else {
                    drop(coalescer_guard);
                    seal_and_write_stream_chunk(stream, &key, &session_id, role, &sending, data)
                        .await
                }
            }
            SessionBackend::Virtual(_) => {
                // Large data goes out in pieces that the receiver takes (#476), and no other write gets between them.
                let _turn = self.virtual_writes.lock().await;
                for piece in stream_frame::in_pieces(data) {
                    self.write_virtual(piece).await?;
                }
                Ok(())
            }
        }
    }

    /// Queue `data` as one message.
    async fn write_virtual(&self, data: &[u8]) -> WshResult<()> {
        // Room in the queue first. From there on nothing waits for the host, so a counter is used up only by a frame
        // that is sent, also when this future is dropped (#430), and frames are queued in the order of their counters.
        let room = self
            .control_tx
            .reserve()
            .await
            .map_err(|_| WshError::Channel("control channel closed".into()))?;
        let e2e_guard = self.e2e.lock().await;
        let action = if let Some(e2e) = e2e_guard.as_ref() {
            let mut turn = e2e.sending.lock().await;
            let (nonce, ciphertext) =
                e2e_frame::seal_frame(&e2e.key, &e2e.session_id, e2e.send_role, turn.next, data)?;
            turn.next += 1;
            ControlAction::EncryptedData {
                channel_id: self.channel_id,
                session_id: e2e.session_id.clone(),
                nonce,
                ciphertext,
            }
        } else {
            ControlAction::Data {
                channel_id: self.channel_id,
                data: data.to_vec(),
            }
        };
        room.send(action);
        Ok(())
    }

    /// Read data from the session's data stream.
    ///
    /// Returns the number of bytes read. Returns 0 on EOF.
    pub async fn read(&self, buf: &mut [u8]) -> WshResult<usize> {
        match &self.backend {
            SessionBackend::Stream(stream) => {
                let e2e_enabled = self.e2e.lock().await.is_some();
                if e2e_enabled {
                    self.read_stream_e2e(stream, buf).await
                } else {
                    stream.read(buf).await
                }
            }
            SessionBackend::Virtual(backend) => backend.read(buf).await,
        }
    }

    /// Stream-mode E2E read path: pull decrypted plaintext already queued
    /// from a previous call, or -- if none is queued -- read more raw bytes
    /// from the underlying stream, feed them through the `ChunkAccumulator`,
    /// open every complete chunk it yields, and queue the results before
    /// looping back to serve `buf`. Mirrors `session.mjs`'s
    /// `_pumpDataStream`/`#openStreamChunks`, adapted from a push-driven
    /// background pump to a pull-driven `read()` (this crate has no
    /// standing read-loop task per session).
    async fn read_stream_e2e(&self, stream: &StreamBackend, buf: &mut [u8]) -> WshResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            {
                let mut pending = self.stream_read_pending.lock().await;
                if !pending.is_empty() {
                    let to_copy = pending.len().min(buf.len());
                    for slot in buf.iter_mut().take(to_copy) {
                        *slot = pending.pop_front().expect("checked non-empty above");
                    }
                    return Ok(to_copy);
                }
            }

            let mut raw = vec![0_u8; stream_frame::CHUNK_HARD_CAP_BYTES];
            let n = stream.read(&mut raw).await?;

            if n == 0 {
                // Clean EOF: catch a torn (truncated) chunk left in the E2E
                // accumulator, if any -- per the design, no partial-chunk
                // plaintext is ever released, so this is purely
                // diagnostic (the stream is ending either way).
                if let Some(accumulator) = self.stream_accumulator.lock().await.as_ref() {
                    if let Err(err) = accumulator.finish() {
                        tracing::error!("[wsh:session] stream E2E torn chunk at stream end: {err}");
                    }
                }
                return Ok(0);
            }
            raw.truncate(n);

            let wire_chunks = {
                let mut accumulator_guard = self.stream_accumulator.lock().await;
                let accumulator = accumulator_guard
                    .as_mut()
                    .expect("stream_accumulator set while E2E is enabled on a stream session");
                accumulator.feed(&raw)?
            };
            if wire_chunks.is_empty() {
                continue;
            }

            let mut opened_chunks = Vec::with_capacity(wire_chunks.len());
            {
                let e2e_guard = self.e2e.lock().await;
                let e2e = e2e_guard.as_ref().ok_or_else(|| {
                    WshError::Channel(
                        "stream E2E chunk arrived but E2E was disabled mid-read".into(),
                    )
                })?;
                for (nonce, ciphertext) in wire_chunks {
                    let counter = e2e.recv_counter.fetch_add(1, Ordering::SeqCst);
                    let plaintext = e2e_frame::open_frame(
                        &e2e.key,
                        &e2e.session_id,
                        counter,
                        &nonce,
                        &ciphertext,
                    )?;
                    opened_chunks.push(plaintext);
                }
            }

            let mut pending = self.stream_read_pending.lock().await;
            for plaintext in opened_chunks {
                pending.extend(plaintext);
            }
        }
    }

    /// Send one `FileChunk` of an upload over this file channel (#140): the data at `offset`,
    /// `is_final` on the last, `total_size` the size of the whole file. The host confirms
    /// completion with `Exit` and `Close` (see [`wait_closed`](Self::wait_closed)).
    pub async fn write_file_chunk(
        &self,
        offset: u64,
        data: &[u8],
        is_final: bool,
        total_size: u64,
    ) -> WshResult<()> {
        if *self.state.lock().await != SessionState::Open {
            return Err(WshError::Channel(format!(
                "channel {} is not open",
                self.channel_id
            )));
        }
        self.control_tx
            .send(ControlAction::FileChunk {
                channel_id: self.channel_id,
                offset,
                data: data.to_vec(),
                is_final,
                total_size,
            })
            .await
            .map_err(|_| WshError::Channel("control channel closed".into()))
    }

    /// The next `FileChunk` the host sent on this file channel (a download, #140), or `None`
    /// once the channel has closed and every chunk that arrived has been read.
    pub async fn read_file_chunk(&self) -> Option<FileChunkPayload> {
        self.file_chunks.rx.lock().await.recv().await
    }

    /// Wait until the host has closed this channel (an upload is confirmed by `Exit` then
    /// `Close`), at most `timeout`. Returns whether it closed in time.
    pub async fn wait_closed(&self, timeout: std::time::Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if *self.state.lock().await == SessionState::Closed {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Resize the terminal (for pty sessions).
    pub async fn resize(&self, cols: u16, rows: u16) -> WshResult<()> {
        self.control_tx
            .send(ControlAction::Resize {
                channel_id: self.channel_id,
                cols,
                rows,
            })
            .await
            .map_err(|_| WshError::Channel("control channel closed".into()))
    }

    /// Where signals go, if not into the queue of the input. Builder-style.
    pub(crate) fn with_signals(
        mut self,
        signal_tx: tokio::sync::mpsc::Sender<ControlAction>,
    ) -> Self {
        self.signal_tx = signal_tx;
        self
    }

    /// Send a signal to the session process. It goes before input that still waits here (wsh #484).
    pub async fn signal(&self, sig: &str) -> WshResult<()> {
        self.signal_tx
            .send(ControlAction::Signal {
                channel_id: self.channel_id,
                signal: sig.to_string(),
            })
            .await
            .map_err(|_| WshError::Channel("control channel closed".into()))
    }

    /// Close this session.
    pub async fn close(&self) -> WshResult<()> {
        {
            let mut state = self.state.lock().await;
            if *state == SessionState::Closed {
                return Ok(());
            }
            *state = SessionState::Closing;
        }

        self.control_tx
            .send(ControlAction::Close {
                channel_id: self.channel_id,
            })
            .await
            .map_err(|_| WshError::Channel("control channel closed".into()))?;

        match &self.backend {
            SessionBackend::Stream(stream) => {
                // Flush any bytes still buffered by the write coalescer
                // before closing the stream, mirroring `session.mjs`'s
                // close(): coalescing must not silently drop trailing
                // bytes that never hit the byte/timer threshold.
                let coalescer = self.stream_coalescer.lock().await.clone();
                if let Some(coalescer) = coalescer {
                    match tokio::time::timeout(STREAM_FLUSH_WAIT, coalescer.flush()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => tracing::error!(
                            "[wsh:session] failed to flush coalesced stream E2E writes on close: {err}"
                        ),
                        Err(_) => tracing::error!(
                            "[wsh:session] the peer did not take the last writes before the close"
                        ),
                    }
                }
                stream.end_writes();
                // The peer may have gone, or may no longer read: the session ends all the same.
                match tokio::time::timeout(STREAM_CLOSE_WAIT, stream.close_write()).await {
                    Ok(Err(err)) => {
                        tracing::debug!("the end of the data stream was not sent: {err}")
                    }
                    Ok(Ok(())) => {}
                    Err(_) => tracing::debug!("the peer did not take the end of the data stream"),
                }
            }
            SessionBackend::Virtual(backend) => {
                backend.close().await;
            }
        }

        {
            let mut state = self.state.lock().await;
            *state = SessionState::Closed;
        }
        self.file_chunks.tx.lock().await.take();

        Ok(())
    }

    /// Mark this session as closed (called externally when an Exit message is received).
    pub(crate) async fn mark_closed(&self) {
        // A reader of file chunks drains what arrived and then sees the end.
        self.file_chunks.tx.lock().await.take();
        // An rpc channel in virtual data mode ends with its session (the host closed it, or the connection is gone).
        if let Some(inbound) = self.rpc_inbound.get() {
            inbound.on_close();
        }
        match &self.backend {
            SessionBackend::Virtual(backend) => backend.close().await,
            SessionBackend::Stream(stream) => stream.end_writes(),
        }
        if let Some(stderr) = &self.stderr {
            // stderr always arrives before the channel's Exit, so everything of it
            // is already queued: closing lets a reader drain it and then see EOF.
            if let SessionBackend::Virtual(backend) = &stderr.backend {
                backend.close().await;
            }
        }
        let mut state = self.state.lock().await;
        *state = SessionState::Closed;
    }

    /// Mark this session closed with a known remote exit code.
    pub(crate) async fn mark_exited(&self, code: i32) {
        {
            let mut exit = self.exit_code.lock().await;
            *exit = Some(code);
        }
        self.mark_closed().await;
    }

    /// Mark this session as open (called when transitioning from a connecting state).
    #[allow(dead_code)]
    pub(crate) async fn mark_open(&self) {
        let mut state = self.state.lock().await;
        *state = SessionState::Open;
    }

    /// Route this session's `SessionData` to an rpc channel in virtual data mode.
    pub(crate) fn set_rpc_inbound(&self, inbound: Arc<crate::rpc::VirtualInbound>) {
        let _ = self.rpc_inbound.set(inbound);
    }

    /// Credit for this session's rpc channel arrived (`GatewayCredit`); false if it has none.
    pub(crate) fn rpc_credit(&self, bytes: u32) -> bool {
        match self.rpc_inbound.get() {
            Some(inbound) => {
                inbound.on_credit(bytes);
                true
            }
            None => false,
        }
    }

    /// Handle a session-specific control message from the server.
    pub(crate) async fn handle_control(&self, envelope: &Envelope) -> WshResult<()> {
        if let Some(inbound) = self.rpc_inbound.get() {
            match &envelope.payload {
                Payload::SessionData(data) => {
                    inbound.on_data(&data.data);
                    return Ok(());
                }
                Payload::Close(_) | Payload::Exit(_) => inbound.on_close(),
                _ => {}
            }
        }
        match &envelope.payload {
            Payload::SessionData(data) => match &self.backend {
                SessionBackend::Virtual(backend) => backend.push_data(data.data.clone()).await,
                SessionBackend::Stream(_) => Ok(()),
            },
            Payload::EncryptedFrame(frame) => {
                let e2e_guard = self.e2e.lock().await;
                let e2e = e2e_guard.as_ref().ok_or_else(|| {
                    WshError::Channel(format!(
                        "received EncryptedFrame on channel {} but E2E is not enabled on this session",
                        self.channel_id
                    ))
                })?;
                if frame.session_id != e2e.session_id {
                    return Err(WshError::Channel(
                        "EncryptedFrame session_id mismatch -- possible splice attempt".into(),
                    ));
                }
                // Mirrors the JS side: the expected counter is consumed
                // (incremented) regardless of whether open_frame below
                // succeeds -- v1's strict-next-counter semantics don't
                // retry a rejected frame.
                let counter = e2e.recv_counter.fetch_add(1, Ordering::SeqCst);
                let plaintext = e2e_frame::open_frame(
                    &e2e.key,
                    &e2e.session_id,
                    counter,
                    &frame.nonce,
                    &frame.ciphertext,
                )?;
                drop(e2e_guard);
                match &self.backend {
                    SessionBackend::Virtual(backend) => backend.push_data(plaintext).await,
                    SessionBackend::Stream(_) => Ok(()),
                }
            }
            Payload::FileChunk(chunk) => {
                if let Some(tx) = self.file_chunks.tx.lock().await.as_ref() {
                    let _ = tx.send(chunk.clone());
                }
                Ok(())
            }
            Payload::Close(_) => {
                self.mark_closed().await;
                Ok(())
            }
            Payload::Exit(exit) => {
                self.mark_exited(exit.code).await;
                Ok(())
            }
            Payload::EchoAck(payload) => {
                if let SessionBackend::Virtual(backend) = &self.backend {
                    backend.record_echo_ack(payload.clone()).await;
                }
                Ok(())
            }
            Payload::EchoState(payload) => {
                if let SessionBackend::Virtual(backend) = &self.backend {
                    backend.record_echo_state(payload.clone()).await;
                }
                Ok(())
            }
            Payload::TermSync(payload) => {
                if let SessionBackend::Virtual(backend) = &self.backend {
                    backend.record_term_sync(payload.clone()).await;
                }
                Ok(())
            }
            Payload::TermDiff(payload) => {
                if let SessionBackend::Virtual(backend) = &self.backend {
                    backend.record_term_diff(payload.clone()).await;
                }
                Ok(())
            }
            _ => Err(WshError::InvalidMessage(format!(
                "unsupported session control payload for channel {}",
                self.channel_id
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;
    use wsh_core::messages::{
        ChannelKind, ClosePayload, EchoAckPayload, EchoStatePayload, Envelope, ExitPayload,
        MsgType, Payload, TermDiffPayload, TermSyncPayload,
    };

    use super::{ControlAction, SessionState, WshSession};

    #[tokio::test]
    async fn virtual_session_write_sends_session_data_action() {
        let (control_tx, mut control_rx) = mpsc::channel(4);
        let session = WshSession::new_virtual(7, ChannelKind::Pty, control_tx, vec![]);

        session.write(b"pwd\n").await.unwrap();

        let action = control_rx.recv().await.unwrap();
        assert!(matches!(
            action,
            ControlAction::Data { channel_id, data } if channel_id == 7 && data == b"pwd\n"
        ));
    }

    #[tokio::test]
    async fn virtual_session_reads_incoming_session_data() {
        let (control_tx, _control_rx) = mpsc::channel(4);
        let session = WshSession::new_virtual(8, ChannelKind::Pty, control_tx, vec![]);
        let envelope = Envelope {
            msg_type: MsgType::SessionData,
            payload: Payload::SessionData(wsh_core::messages::SessionDataPayload {
                channel_id: 8,
                data: b"ls\n".to_vec(),
            }),
        };

        session.handle_control(&envelope).await.unwrap();

        let mut buf = [0_u8; 8];
        let n = session.read(&mut buf).await.unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf[..n], b"ls\n");
    }

    #[tokio::test]
    async fn close_payload_marks_virtual_session_closed() {
        let (control_tx, _control_rx) = mpsc::channel(4);
        let session = WshSession::new_virtual(9, ChannelKind::Pty, control_tx, vec![]);
        let envelope = Envelope {
            msg_type: MsgType::Close,
            payload: Payload::Close(ClosePayload { channel_id: 9 }),
        };

        session.handle_control(&envelope).await.unwrap();

        assert_eq!(session.state().await, SessionState::Closed);
        let mut buf = [0_u8; 1];
        assert_eq!(session.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn exit_payload_tracks_remote_exit_code() {
        let (control_tx, _control_rx) = mpsc::channel(4);
        let session = WshSession::new_virtual(10, ChannelKind::Exec, control_tx, vec![]);
        let envelope = Envelope {
            msg_type: MsgType::Exit,
            payload: Payload::Exit(ExitPayload {
                channel_id: 10,
                code: 17,
            }),
        };

        session.handle_control(&envelope).await.unwrap();

        assert_eq!(session.exit_code().await, Some(17));
        assert_eq!(session.state().await, SessionState::Closed);
    }

    #[tokio::test]
    async fn virtual_session_tracks_echo_and_terminal_metadata() {
        let (control_tx, _control_rx) = mpsc::channel(4);
        let session = WshSession::new_virtual(11, ChannelKind::Pty, control_tx, vec![]);

        session
            .handle_control(&Envelope {
                msg_type: MsgType::EchoAck,
                payload: Payload::EchoAck(EchoAckPayload {
                    channel_id: 11,
                    echo_seq: 9,
                }),
            })
            .await
            .unwrap();
        session
            .handle_control(&Envelope {
                msg_type: MsgType::EchoState,
                payload: Payload::EchoState(EchoStatePayload {
                    channel_id: 11,
                    echo_seq: 9,
                    cursor_x: 2,
                    cursor_y: 1,
                    pending: 0,
                }),
            })
            .await
            .unwrap();
        session
            .handle_control(&Envelope {
                msg_type: MsgType::TermSync,
                payload: Payload::TermSync(TermSyncPayload {
                    channel_id: 11,
                    frame_seq: 4,
                    state_hash: vec![1, 2, 3],
                }),
            })
            .await
            .unwrap();
        session
            .handle_control(&Envelope {
                msg_type: MsgType::TermDiff,
                payload: Payload::TermDiff(TermDiffPayload {
                    channel_id: 11,
                    frame_seq: 4,
                    base_seq: 3,
                    patch: vec![4, 5],
                }),
            })
            .await
            .unwrap();

        assert_eq!(session.last_echo_ack().await.unwrap().echo_seq, 9);
        assert_eq!(session.last_echo_state().await.unwrap().cursor_y, 1);
        assert_eq!(session.last_term_sync().await.unwrap().frame_seq, 4);
        assert_eq!(session.last_term_diff().await.unwrap().base_seq, 3);
    }
}
