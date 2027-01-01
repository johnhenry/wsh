//! The Wisp session (`spec/wisp-core.md` section 7; wsh #363, #368): serve the Wisp protocol, versions 1 and 2, over one transport,
//! through a guard. The Rust half of `src/wisp/session.mjs`.
//!
//! The frames are [`crate::wisp_frames`]'s and every decision is [`crate::relay_guard`]'s: each stream goes through
//! [`Connection::open_stream`], each byte through [`Lease::account`]. Here are the handshake, the stream table, flow control and the
//! close reasons. The transport is a pair of traits, [`Incoming`] and [`Outgoing`], so nothing here knows a WebSocket.
//!
//! **Relay to client.** What a destination sent waits for room among the bytes that are not yet on the transport
//! ([`SessionOptions::high_water`]), and the destination is not read meanwhile. Streams wait in line, so each gets its turn. A
//! datagram that finds no room is dropped.
//!
//! **Client to relay.** CONTINUE, counted in frames: a TCP stream may have [`SessionOptions::buffer_frames`] DATA frames waiting for its
//! destination, and a CONTINUE goes out once half of them are written. A client that sends more than the protocol could have allowed it
//! has its stream closed (0x49). Over the whole connection at most about [`SessionOptions::max_queued_bytes`] wait, and a waiting frame
//! costs [`FRAME_COST`] bytes more than its data; past that the transport is not read until half of it is written.
//!
//! **Replies** (CLOSE, CONTINUE) have no flow control, so a client that sends requests and reads no answer is ended once
//! [`MAX_WAITING_REPLIES`] of them wait for it.
//!
//! What a client sent before it closed a stream, or closed a stream and left, still goes to the destination, for at most [`LINGER`].

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::relay_guard::{
    close_reason, AdmitRefusal, BoxFuture, Client, Connection, Dialer, Direction, EndReason, Lease,
    RelayGuard, StreamKind, StreamRefused,
};
use crate::wisp_frames::{self as frames, extension_id, stream_type, Extension, Frame};

/// What a frame that waits costs beside its data.
pub const FRAME_COST: usize = 512;
/// Frames that may wait beside a full `max_queued_bytes`, when `buffer_frames` is not more.
const MIN_WAITING_FRAMES: usize = 2048;
/// Replies that may wait for a client that is not reading.
pub const MAX_WAITING_REPLIES: usize = 16384;
/// How long a destination may take to accept what its client sent before closing the stream.
pub const LINGER: Duration = Duration::from_secs(2);
/// How long the last frames of a connection that ends may take to go out.
const GOODBYE: Duration = Duration::from_secs(1);
/// The most that is read from a destination at once.
const READ_SIZE: usize = 64 * 1024 - frames::HEADER_BYTES;

// ── the edges ────────────────────────────────────────────────────────

/// Why a transport cannot go on: a WebSocket close code and a reason.
pub type Broken = (u16, &'static str);

/// The receiving half of a transport. Every message is one Wisp frame.
pub trait Incoming: Send {
    /// The next message; `None` when the client is gone. It must be safe to drop the future and ask again.
    fn next(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>, Broken>> + Send;
}

/// The sending half of a transport.
pub trait Outgoing: Send {
    /// Send one message. Returns when the transport has room for the next, so a client that does not read is felt here.
    fn send(&mut self, frame: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send;
    /// Close the transport.
    fn close(&mut self, code: u16, reason: &str) -> impl Future<Output = ()> + Send;
}

/// A byte stream to a destination.
pub trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}

/// What a dialler for this session gives.
pub enum Socket {
    /// TCP.
    Tcp(Box<dyn ByteStream>),
    /// UDP, connected to its destination.
    Udp(UdpSocket),
}

/// Connects the sockets of the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDialer;

impl Dialer for SystemDialer {
    type Socket = Socket;

    fn dial_tcp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
        Box::pin(async move {
            let s = TcpStream::connect(to).await?;
            let _ = s.set_nodelay(true);
            Ok(Socket::Tcp(Box::new(s)))
        })
    }

    fn udp(&self) -> bool {
        true
    }

    fn dial_udp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
        Box::pin(async move {
            let any: SocketAddr = if to.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                ([0u16; 8], 0).into()
            };
            let s = UdpSocket::bind(any).await?;
            s.connect(to).await?; // so that nobody else's datagrams are taken
            Ok(Socket::Udp(s))
        })
    }
}

// ── the server ───────────────────────────────────────────────────────

/// The version a client speaks. A WebSocket says it at the upgrade: 2 with a `Sec-WebSocket-Protocol` header, else 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// No handshake.
    V1,
    /// INFO first, both ways.
    V2,
}

/// Limits of a session.
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// DATA frames a client may send on a TCP stream before the next CONTINUE; at least 2.
    pub buffer_frames: u32,
    /// Bytes waiting for the destinations of one connection.
    pub max_queued_bytes: usize,
    /// Bytes of destinations waiting for the client; at least 64 KiB.
    pub high_water: usize,
    /// The largest message sent; DATA is cut to it. At least 64.
    pub max_message_bytes: usize,
    /// How long a version 2 client has to answer INFO.
    pub handshake_timeout: Duration,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            buffer_frames: 32,
            max_queued_bytes: 8 * 1024 * 1024,
            high_water: 1024 * 1024,
            max_message_bytes: 1024 * 1024,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct End {
    /// The reason, as the Node host names it.
    pub reason: &'static str,
    /// The WebSocket close code that was sent.
    pub code: u16,
}

/// What happens in a session, for an operator's log.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<'a> {
    /// A client was admitted.
    Connected(&'a Client),
    /// A stream was refused, or its destination could not be reached.
    Refused(&'a Client, &'a Target, &'a StreamRefused),
    /// The guard ended a stream.
    StreamCut(&'a Client, &'a Target, EndReason),
    /// The guard ended the connection.
    ConnectionCut(&'a Client, EndReason),
}

/// Where a CONNECT wanted to go, as the client wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// TCP or UDP.
    pub kind: StreamKind,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
}

/// Counters of the sessions; the guard has those of the streams.
#[derive(Debug, Default)]
pub struct SessionCounters {
    /// DATA for a stream that does not exist.
    pub ignored_data: AtomicU64,
    /// Connections ended for something that is not Wisp.
    pub protocol_errors: AtomicU64,
    /// Datagrams for which there was no room.
    pub dropped_datagrams: AtomicU64,
    /// Streams closed because the client sent more than it was granted.
    pub grant_exceeded: AtomicU64,
}

type OnEvent = Box<dyn Fn(Event<'_>) + Send + Sync>;

struct Shared {
    options: SessionOptions,
    /// `max_queued_bytes` and the cost of the frames.
    max_charge: usize,
    counters: SessionCounters,
    /// What closed streams of clients that have left still hold, over all of them.
    left_behind: AtomicUsize,
    on_event: OnEvent,
}

/// Serves Wisp through one guard.
pub struct WispServer<D: Dialer> {
    guard: RelayGuard<D>,
    shared: Arc<Shared>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl<D: Dialer<Socket = Socket> + 'static> WispServer<D> {
    /// A server for this guard. `on_event` must not block.
    pub fn new(
        guard: RelayGuard<D>,
        mut options: SessionOptions,
        on_event: impl Fn(Event<'_>) + Send + Sync + 'static,
    ) -> Self {
        options.buffer_frames = options.buffer_frames.clamp(2, 65535);
        options.high_water = options.high_water.max(64 * 1024);
        options.max_message_bytes = options.max_message_bytes.max(64);
        let waiting = MIN_WAITING_FRAMES.max(options.buffer_frames as usize);
        let max_charge = options.max_queued_bytes + FRAME_COST * waiting;
        WispServer {
            guard,
            shared: Arc::new(Shared {
                options,
                max_charge,
                counters: SessionCounters::default(),
                left_behind: AtomicUsize::new(0),
                on_event: Box::new(on_event),
            }),
        }
    }

    /// The guard.
    pub fn guard(&self) -> &RelayGuard<D> {
        &self.guard
    }

    /// Counted so far.
    pub fn counters(&self) -> &SessionCounters {
        &self.shared.counters
    }

    /// Admit `client`, as the transport verified it, and serve it until either side ends. Dropping the future cuts everything.
    ///
    /// # Errors
    /// The guard does not admit it; the transport is closed with 1008.
    pub async fn serve(
        &self,
        client: Client,
        version: Version,
        incoming: &mut impl Incoming,
        outgoing: &mut impl Outgoing,
    ) -> Result<End, AdmitRefusal> {
        let connection = match self.guard.connect(client) {
            Ok(c) => c,
            Err(why) => {
                let _ = timeout(GOODBYE, outgoing.close(1008, why.as_str())).await;
                return Err(why);
            }
        };
        (self.shared.on_event)(Event::Connected(connection.client()));
        let (outbox, mut queue) = Outbox::new(self.shared.options.high_water);
        let mut session = Session {
            shared: self.shared.clone(),
            connection: Arc::new(connection),
            outbox: outbox.clone(),
            load: Arc::default(),
            table: Arc::default(),
            closing: Vec::new(),
        };
        let udp = self.guard.udp_available();
        let ended = {
            let connection = session.connection.clone();
            let mut write = std::pin::pin!(queue.run(outgoing));
            let ended = tokio::select! {
                biased;
                why = connection.ended() => Over::Guard(why),
                () = outbox.not_read() => Over::Here("replies-not-read", 1008),
                _ = &mut write => Over::Left,
                over = session.read(version, udp, incoming) => over,
            };
            session.finish(&ended);
            if !matches!(ended, Over::Left) {
                // The CLOSE frames of what just ended go out first. Past the time they are dropped with the connection.
                outbox.finish();
                let _ = timeout(GOODBYE, &mut write).await;
            }
            ended
        };
        let end = match ended {
            Over::Guard(why) => End {
                reason: why.as_str(),
                code: why.websocket_close_code(),
            },
            Over::Left => End {
                reason: "transport-closed",
                code: 1000,
            },
            Over::Here(reason, code) => End { reason, code },
        };
        let _ = timeout(GOODBYE, outgoing.close(end.code, end.reason)).await;
        Ok(end)
    }
}

/// Why a session is over.
enum Over {
    /// The guard ended it.
    Guard(EndReason),
    /// The client is gone.
    Left,
    /// The session ends it.
    Here(&'static str, u16),
}

// ── relay to client ──────────────────────────────────────────────────

/// What waits for the client, in order.
struct Outbox {
    queue: mpsc::UnboundedSender<Out>,
    /// Room for the bytes of destinations.
    room: Semaphore,
    replies: AtomicUsize,
    flood: Notify,
}

enum Out {
    Reply(Vec<u8>),
    /// The bytes it took of the room.
    Data(Vec<u8>, usize),
    /// The last one.
    End,
}

struct Queue {
    outbox: Arc<Outbox>,
    rx: mpsc::UnboundedReceiver<Out>,
}

impl Outbox {
    fn new(high_water: usize) -> (Arc<Self>, Queue) {
        let (queue, rx) = mpsc::unbounded_channel();
        let outbox = Arc::new(Outbox {
            queue,
            room: Semaphore::new(high_water),
            replies: AtomicUsize::new(0),
            flood: Notify::new(),
        });
        let q = Queue {
            outbox: outbox.clone(),
            rx,
        };
        (outbox, q)
    }

    fn reply(&self, frame: Vec<u8>) {
        if self.replies.fetch_add(1, Ordering::Relaxed) >= MAX_WAITING_REPLIES {
            self.flood.notify_one();
            return;
        }
        let _ = self.queue.send(Out::Reply(frame));
    }

    /// Resolves once too many replies wait.
    async fn not_read(&self) {
        self.flood.notified().await
    }

    fn finish(&self) {
        let _ = self.queue.send(Out::End);
    }

    /// `n` bytes of the room, in turn. Given back when they are sent, or with [`Outbox::give_back`].
    async fn take(&self, n: usize) -> bool {
        match self.room.acquire_many(n as u32).await {
            Ok(p) => {
                p.forget();
                true
            }
            Err(_) => false,
        }
    }

    fn give_back(&self, n: usize) {
        self.room.add_permits(n);
    }
}

impl Queue {
    /// Send until [`Outbox::finish`], or until the transport fails.
    async fn run(&mut self, to: &mut impl Outgoing) {
        while let Some(next) = self.rx.recv().await {
            let sent = match next {
                Out::End => return,
                Out::Reply(f) => {
                    let sent = to.send(f).await;
                    self.outbox.replies.fetch_sub(1, Ordering::Relaxed);
                    sent
                }
                Out::Data(f, n) => {
                    let sent = to.send(f).await;
                    self.outbox.give_back(n);
                    sent
                }
            };
            if sent.is_err() {
                return;
            }
        }
    }
}

// ── client to relay ──────────────────────────────────────────────────

/// What waits for the destinations of one connection.
#[derive(Default)]
struct Load {
    /// Bytes, and bytes with [`FRAME_COST`] for each frame.
    waiting: Mutex<(usize, usize)>,
    eased: Notify,
}

/// A DATA message that waits. Dropped, it waits no more.
struct Waiting {
    message: Vec<u8>,
    load: Arc<Load>,
}

impl Waiting {
    fn new(message: Vec<u8>, load: &Arc<Load>) -> Self {
        let mut w = lock(&load.waiting);
        let n = message.len() - frames::HEADER_BYTES;
        w.0 += n;
        w.1 += n + FRAME_COST;
        drop(w);
        Waiting {
            message,
            load: load.clone(),
        }
    }
    fn data(&self) -> &[u8] {
        &self.message[frames::HEADER_BYTES..]
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let n = self.data().len();
        let mut w = lock(&self.load.waiting);
        w.0 -= n;
        w.1 -= n + FRAME_COST;
        drop(w);
        self.load.eased.notify_one();
    }
}

enum State<D: Dialer> {
    /// Being checked, looked up and dialled; so many bytes wait and are not counted yet.
    Opening(u64),
    Open(Arc<Lease<D>>),
    Closed,
}

struct Flow<D: Dialer> {
    state: State<D>,
    /// Frames for the destination. `None` once the client has closed the stream.
    frames: Option<mpsc::UnboundedSender<Waiting>>,
    /// DATA frames that wait.
    queued: u32,
    /// Written since the last CONTINUE.
    written: u32,
    received: u64,
    /// The most DATA frames a client that follows the protocol can have sent.
    limit: u64,
}

/// One stream, as the table and its task see it.
struct Entry<D: Dialer> {
    id: u32,
    target: Target,
    flow: Mutex<Flow<D>>,
    /// The client has closed it.
    gone: Notify,
}

impl<D: Dialer> Entry<D> {
    /// End it, once: true for the one who did.
    fn close(&self) -> bool {
        self.end(Lease::release)
    }

    fn end(&self, give_back: impl FnOnce(&Lease<D>)) -> bool {
        let mut flow = lock(&self.flow);
        let was = std::mem::replace(&mut flow.state, State::Closed);
        if let State::Open(lease) = &was {
            give_back(lease); // first: what follows lets its task go on
        }
        self.gone.notify_one();
        flow.frames = None;
        !matches!(was, State::Closed)
    }
}

type Table<D> = Mutex<HashMap<u32, (Arc<Entry<D>>, JoinHandle<()>)>>;

struct Session<D: Dialer> {
    shared: Arc<Shared>,
    connection: Arc<Connection<D>>,
    outbox: Arc<Outbox>,
    load: Arc<Load>,
    table: Arc<Table<D>>,
    /// Streams the client has closed, whose data is still on its way.
    closing: Vec<JoinHandle<()>>,
}

impl<D: Dialer> Drop for Session<D> {
    fn drop(&mut self) {
        for (_, (_, task)) in lock(&self.table).drain() {
            task.abort();
        }
        for task in &self.closing {
            task.abort();
        }
    }
}

impl<D: Dialer<Socket = Socket> + 'static> Session<D> {
    fn protocol_error(&self, why: &'static str) -> Over {
        let errors = &self.shared.counters.protocol_errors;
        errors.fetch_add(1, Ordering::Relaxed);
        Over::Here(why, 1002)
    }

    /// The handshake, then every frame, until the client is gone or breaks the protocol.
    async fn read(&mut self, version: Version, udp: bool, from: &mut impl Incoming) -> Over {
        let grant = self.shared.options.buffer_frames;
        if version == Version::V2 {
            let offer = Extension {
                id: extension_id::UDP,
                payload: &[],
            };
            let offers = if udp { &[offer][..] } else { &[] };
            self.outbox.reply(frames::info(2, 0, offers));
            let first = match timeout(self.shared.options.handshake_timeout, from.next()).await {
                Err(_) => return self.protocol_error("handshake timed out"),
                Ok(Ok(Some(m))) => m,
                Ok(Ok(None)) => return Over::Left,
                Ok(Err((code, why))) => return Over::Here(why, code),
            };
            self.connection.frame();
            match frames::parse(&first) {
                Ok(Frame::Info { stream_id: 0, .. }) => {}
                Ok(_) => return self.protocol_error("expected INFO"),
                Err(_) => return self.protocol_error("malformed INFO"),
            }
        }
        self.outbox.reply(frames::continue_(0, grant));
        loop {
            let message = match from.next().await {
                Ok(Some(m)) => m,
                Ok(None) => return Over::Left,
                Err((code, why)) => return Over::Here(why, code),
            };
            self.connection.frame();
            // The bytes of DATA stay in their message; the rest is done with here.
            let data = match frames::parse(&message) {
                Err(_) => return self.protocol_error("malformed frame"),
                Ok(Frame::Data { stream_id, .. }) if stream_id != 0 => Some(stream_id),
                Ok(other) => match self.control(other) {
                    Ok(()) => None,
                    Err(why) => return self.protocol_error(why),
                },
            };
            if let Some(id) = data {
                self.data(id, message);
                self.eased().await;
            }
        }
    }

    /// Too much waits for the destinations: read nothing more until half of it is gone.
    async fn eased(&self) {
        let (bytes, charge) = (self.shared.options.max_queued_bytes, self.shared.max_charge);
        let waiting = || *lock(&self.load.waiting);
        let now = waiting();
        if now.0 < bytes && now.1 < charge {
            return;
        }
        loop {
            self.load.eased.notified().await;
            let now = waiting();
            if now.0 <= bytes / 2 && now.1 <= charge / 2 {
                return;
            }
        }
    }

    fn control(&mut self, frame: Frame<'_>) -> Result<(), &'static str> {
        match frame {
            Frame::Connect {
                stream_id: id @ 1..,
                stream_type,
                port,
                host,
            } => {
                let kind = match stream_type {
                    stream_type::TCP => StreamKind::Tcp,
                    stream_type::UDP => StreamKind::Udp,
                    _ => {
                        self.outbox
                            .reply(frames::close(id, close_reason::INVALID_INFO));
                        return Ok(());
                    }
                };
                self.open(id, Target { kind, host, port })
            }
            Frame::Close {
                stream_id: id @ 1..,
                ..
            } => {
                self.closed_by_client(id);
                Ok(())
            }
            Frame::Continue { stream_id: 1.., .. } => Err("CONTINUE from the client"),
            Frame::Info { stream_id: 1.., .. } => Err("INFO on a stream"),
            _ => Err("a frame on stream 0"),
        }
    }

    fn open(&mut self, id: u32, target: Target) -> Result<(), &'static str> {
        let mut table = lock(&self.table);
        if table.contains_key(&id) {
            return Err("CONNECT for an open stream");
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let entry = Arc::new(Entry {
            id,
            target,
            flow: Mutex::new(Flow {
                state: State::Opening(0),
                frames: Some(tx),
                queued: 0,
                written: 0,
                received: 0,
                limit: self.shared.options.buffer_frames.into(),
            }),
            gone: Notify::new(),
        });
        let carrier = Carrier {
            shared: self.shared.clone(),
            connection: self.connection.clone(),
            outbox: self.outbox.clone(),
            table: self.table.clone(),
            entry: entry.clone(),
        };
        // The table is locked: the task cannot take itself out before it is in.
        table.insert(id, (entry, tokio::spawn(carrier.run(rx))));
        Ok(())
    }

    fn data(&mut self, id: u32, message: Vec<u8>) {
        let counters = &self.shared.counters;
        let entry = lock(&self.table).get(&id).map(|(e, _)| e.clone());
        let Some(entry) = entry else {
            counters.ignored_data.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut guard = lock(&entry.flow);
        let flow = &mut *guard;
        if entry.target.kind == StreamKind::Tcp {
            flow.received += 1;
            if flow.received > flow.limit {
                drop(guard);
                counters.grant_exceeded.fetch_add(1, Ordering::Relaxed);
                self.cut(&entry, close_reason::THROTTLED);
                return;
            }
        } else if flow.queued >= self.shared.options.buffer_frames {
            counters.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let n = (message.len() - frames::HEADER_BYTES) as u64;
        match &mut flow.state {
            State::Opening(waiting) => *waiting += n,
            // Past the cap of the connection: the guard is ending it.
            State::Open(lease) if !lease.account(Direction::Up, n) => return,
            State::Open(_) => {}
            State::Closed => return,
        }
        if let Some(to) = &flow.frames {
            flow.queued += 1;
            let _ = to.send(Waiting::new(message, &self.load));
        }
    }

    /// End a stream for the client's fault.
    fn cut(&self, entry: &Entry<D>, code: u8) {
        if let Some((_, task)) = lock(&self.table).remove(&entry.id) {
            task.abort();
        }
        if entry.close() {
            self.outbox.reply(frames::close(entry.id, code));
        }
    }

    fn closed_by_client(&mut self, id: u32) {
        let Some((entry, task)) = lock(&self.table).remove(&id) else {
            return;
        };
        let open = matches!(lock(&entry.flow).state, State::Open(_));
        entry.end(Lease::linger);
        if open {
            self.closing.retain(|t| !t.is_finished());
            self.closing.push(task); // it sends what it has, for a while
        } else {
            task.abort();
        }
    }

    /// The session is over: end its streams and give everything back to the guard.
    fn finish(&mut self, over: &Over) {
        for (_, (entry, task)) in lock(&self.table).drain() {
            task.abort();
            let open = matches!(lock(&entry.flow).state, State::Open(_));
            if !entry.close() || !open {
                continue;
            }
            if let Over::Guard(why) = over {
                self.outbox
                    .reply(frames::close(entry.id, why.stream_close_code()));
                let client = self.connection.client();
                (self.shared.on_event)(Event::StreamCut(client, &entry.target, *why));
            }
        }
        if let Over::Guard(why) = over {
            (self.shared.on_event)(Event::ConnectionCut(self.connection.client(), *why));
        }
        if matches!(over, Over::Left) {
            self.leave();
        }
        for task in self.closing.drain(..) {
            task.abort();
        }
        self.connection.release();
    }

    /// A client that left keeps its promise to the streams it had closed, unless too much of that waits already, over all clients.
    fn leave(&mut self) {
        self.closing.retain(|t| !t.is_finished());
        if self.closing.is_empty() {
            return;
        }
        let holds = lock(&self.load.waiting).1;
        let before = self.shared.left_behind.fetch_add(holds, Ordering::Relaxed);
        if before + holds > 8 * self.shared.max_charge {
            self.shared.left_behind.fetch_sub(holds, Ordering::Relaxed);
            return;
        }
        let (tasks, shared) = (std::mem::take(&mut self.closing), self.shared.clone());
        tokio::spawn(async move {
            for task in tasks {
                let _ = task.await;
            }
            shared.left_behind.fetch_sub(holds, Ordering::Relaxed);
        });
    }
}

// ── one stream ───────────────────────────────────────────────────────

/// What the task of one stream works with.
struct Carrier<D: Dialer> {
    shared: Arc<Shared>,
    connection: Arc<Connection<D>>,
    outbox: Arc<Outbox>,
    table: Arc<Table<D>>,
    entry: Arc<Entry<D>>,
}

impl<D: Dialer<Socket = Socket> + 'static> Carrier<D> {
    async fn run(self, frames: mpsc::UnboundedReceiver<Waiting>) {
        let (client, target) = (self.connection.client(), &self.entry.target);
        let opening = self
            .connection
            .open_stream(target.kind, &target.host, target.port);
        match opening.await {
            Err(why) => {
                if self.close(why.close_code()) {
                    (self.shared.on_event)(Event::Refused(client, target, &why));
                }
            }
            Ok(stream) => {
                let (socket, lease) = stream.into_parts();
                let lease = Arc::new(lease);
                if !self.attach(&lease) {
                    return;
                }
                let over = match socket {
                    Socket::Tcp(s) => self.tcp(s, &lease, frames).await,
                    Socket::Udp(s) => self.udp(s, &lease, frames).await,
                };
                match over {
                    None => {}
                    Some(Ok(code)) => {
                        self.close(code);
                    }
                    Some(Err(why)) => {
                        if self.close(why.stream_close_code()) {
                            (self.shared.on_event)(Event::StreamCut(client, target, why));
                        }
                    }
                }
            }
        }
    }

    /// The stream is open: count what waited for that. False when it was closed meanwhile.
    fn attach(&self, lease: &Arc<Lease<D>>) -> bool {
        let mut flow = lock(&self.entry.flow);
        let State::Opening(waiting) = flow.state else {
            return false;
        };
        flow.state = State::Open(lease.clone());
        // False: past the cap of the connection, and the guard is ending it.
        waiting == 0 || lease.account(Direction::Up, waiting)
    }

    /// End the stream and tell the client, unless someone did.
    fn close(&self, code: u8) -> bool {
        let mut table = lock(&self.table);
        let id = self.entry.id;
        if table
            .get(&id)
            .is_some_and(|(e, _)| Arc::ptr_eq(e, &self.entry))
        {
            table.remove(&id);
        }
        drop(table);
        let mine = self.entry.close();
        if mine {
            self.outbox.reply(frames::close(id, code));
        }
        mine
    }

    /// Carry TCP. The code to close with, or why the guard ended it; `None` when the client closed it.
    async fn tcp(
        &self,
        socket: Box<dyn ByteStream>,
        lease: &Lease<D>,
        mut frames: mpsc::UnboundedReceiver<Waiting>,
    ) -> Option<Result<u8, EndReason>> {
        let (mut from, mut to) = tokio::io::split(socket);
        // Ends without an error only when the client has closed the stream.
        let mut up = std::pin::pin!(async {
            while let Some(frame) = frames.recv().await {
                to.write_all(frame.data()).await?;
                drop(frame);
                self.written();
            }
            to.shutdown().await
        });
        // Something of the destination waits for the client to read.
        let holds = AtomicBool::new(false);
        let mut down = std::pin::pin!(async {
            let mut buf = vec![0u8; READ_SIZE];
            loop {
                let n = from.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(());
                }
                // Once the client has closed it, what still comes is read and dropped: unread, it would reset the connection.
                if !self.is_open() {
                    lease.heard();
                    continue;
                }
                holds.store(true, Ordering::Relaxed);
                if self.outbox.take(n).await {
                    self.deliver(lease, &buf[..n]);
                }
                holds.store(false, Ordering::Relaxed);
            }
        });
        tokio::select! {
            biased;
            why = lease.ended() => Some(Err(why)),
            () = self.entry.gone.notified() => {
                if holds.load(Ordering::Relaxed) {
                    lease.heard(); // and there may be more that is not read
                }
                let up = async {
                    let _ = up.await;
                    lease.written();
                };
                self.linger(lease, async { tokio::join!(up, down) }).await;
                None
            }
            r = &mut up => match r {
                Err(_) => Some(Ok(close_reason::NETWORK_ERROR)),
                Ok(()) => {
                    if holds.load(Ordering::Relaxed) {
                        lease.heard();
                    }
                    lease.written();
                    self.linger(lease, down).await;
                    None
                }
            },
            r = &mut down => Some(Ok(match r {
                Ok(()) => close_reason::VOLUNTARY,
                Err(_) => close_reason::NETWORK_ERROR,
            })),
        }
    }

    /// The same for UDP: a datagram a frame.
    async fn udp(
        &self,
        socket: UdpSocket,
        lease: &Lease<D>,
        mut frames: mpsc::UnboundedReceiver<Waiting>,
    ) -> Option<Result<u8, EndReason>> {
        // The other side was not there for an earlier datagram: no reason to give up.
        let passing = |e: &io::Error| {
            matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            )
        };
        let mut up = std::pin::pin!(async {
            while let Some(frame) = frames.recv().await {
                let _ = socket.send(frame.data()).await; // a datagram may be lost
                lock(&self.entry.flow).queued -= 1;
            }
        });
        let down = async {
            let mut buf = vec![0u8; 65536];
            loop {
                match socket.recv(&mut buf).await {
                    Ok(0) => {}
                    Ok(n) => match self.outbox.room.try_acquire_many(n as u32) {
                        Ok(room) => {
                            room.forget();
                            self.deliver(lease, &buf[..n]);
                        }
                        Err(_) => {
                            let dropped = &self.shared.counters.dropped_datagrams;
                            dropped.fetch_add(1, Ordering::Relaxed);
                            lease.touch();
                        }
                    },
                    Err(e) if passing(&e) => {}
                    Err(_) => return,
                }
            }
        };
        tokio::select! {
            biased;
            why = lease.ended() => Some(Err(why)),
            () = self.entry.gone.notified() => {
                self.linger(lease, up).await;
                None
            }
            () = &mut up => None,
            () = down => Some(Ok(close_reason::NETWORK_ERROR)),
        }
    }

    /// Let a stream that the client has closed finish, for a while.
    async fn linger(&self, lease: &Lease<D>, rest: impl Future) {
        tokio::select! {
            _ = timeout(LINGER, rest) => {}
            () = lease.linger_over() => {}
        }
    }

    fn is_open(&self) -> bool {
        matches!(lock(&self.entry.flow).state, State::Open(_))
    }

    /// Hand the client what its destination sent; the room for it is taken.
    fn deliver(&self, lease: &Lease<D>, bytes: &[u8]) {
        let flow = lock(&self.entry.flow); // held: after a CLOSE from the client its number may be another stream's
        let open = matches!(flow.state, State::Open(_));
        if !open || !lease.account(Direction::Down, bytes.len() as u64) {
            self.outbox.give_back(bytes.len());
            return;
        }
        let most = self.shared.options.max_message_bytes - frames::HEADER_BYTES;
        for piece in bytes.chunks(most) {
            let frame = frames::data(self.entry.id, piece);
            let _ = self.outbox.queue.send(Out::Data(frame, piece.len()));
        }
    }

    /// The destination took a frame: let the client send more once half the grant is written.
    fn written(&self) {
        let options = &self.shared.options;
        let mut flow = lock(&self.entry.flow);
        flow.queued -= 1;
        let State::Open(lease) = &flow.state else {
            return;
        };
        let lease = lease.clone();
        flow.written += 1;
        if flow.written * 2 < options.buffer_frames {
            return;
        }
        flow.written = 0;
        lease.touch();
        // Frames sent under earlier grants can still wait here, more than one grant of them: then the next CONTINUE comes later.
        let grant = options.buffer_frames.saturating_sub(flow.queued);
        if grant > 0 {
            // A CONTINUE can cross frames that are on their way, so each adds its figure. A client that was slow for long can be owed
            // many; what may wait here is bounded all the same (`Session::eased`).
            flow.limit += u64::from(grant);
            self.outbox.reply(frames::continue_(self.entry.id, grant));
        }
    }
}

#[cfg(test)]
mod tests;
