//! The guard of a Wisp relay (`spec/wisp-core.md` section 6; wsh #363, #368): every check a relay
//! makes before and while it carries a stream, in one place, for any framing and any transport.
//!
//! This is the same guard as `createRelayGuard` in `src/wisp/guard.mjs`: the same order of checks,
//! the same refusal names and Wisp CLOSE reasons, the same caps and counters. It parses no frame,
//! owns no socket and binds nothing. [`crate::wisp_session`] serves the protocol
//! through it.
//!
//! - [`RelayGuard::connect`]: may this client use the relay? Gives a [`Connection`].
//! - [`Connection::open_stream`]: the checks of one CONNECT, in the order of section 6.1, each
//!   before the next, so a refused request costs no lookup and no dial. A name is resolved once,
//!   every answer must be public, and an address that was checked is dialled, never the name.
//!   Gives a [`Stream`], or a [`StreamRefused`] with the CLOSE reason to send.
//! - [`Stream::account`]: count bytes; false once the connection has passed its cap.
//! - [`RelayGuard::sweep`]: the idle cut. The caller runs it on a timer ([`RelayGuard::sweep_every`]).
//! - [`RelayGuard::kill`], [`RelayGuard::replace_policy`], [`RelayGuard::counters`].
//!
//! The resolver and the dialler are traits ([`Resolver`], [`Dialer`]): that is what lets the tests
//! reach no network.
//!
//! Dropping is releasing: a dropped [`Stream`] or [`Connection`] gives back what it held, and
//! dropping the future of `open_stream` abandons the dial and gives back the caps it had reserved.
//! What outlives its stream is bounded too: a lookup, which the system cannot cancel, and the socket
//! of a stream that the client closed ([`Lease::linger`]). So there is no `aborted` refusal here, which the Node host has for its
//! `AbortSignal`. Three more things of the Node guard are not here: what it offers an embedder
//! (`authorizeDestination`, step 6; `reserve`, step 7b, with its refusal `not-reserved`; `dialHost`),
//! ending one stream or one connection for the embedder's own reason, and `onEvent`.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::{watch, Notify};

use crate::gateway::address_class::{classify_address, destination_key, AddressClass};
use crate::relay_policy::{
    key_fingerprint, parse_address, peer_address_key, RelayPolicy, MAIL_PORTS,
};

/// The Wisp CLOSE reasons a relay sends (wisp-protocol, "Close reasons").
pub mod close_reason {
    /// No reason given.
    pub const UNKNOWN: u8 = 0x01;
    /// The stream ended by itself.
    pub const VOLUNTARY: u8 = 0x02;
    /// A network error while the stream was open.
    pub const NETWORK_ERROR: u8 = 0x03;
    /// The CONNECT is not usable.
    pub const INVALID_INFO: u8 = 0x41;
    /// The destination cannot be reached or does not exist.
    pub const UNREACHABLE: u8 = 0x42;
    /// The destination did not answer in time.
    pub const NO_RESPONSE: u8 = 0x43;
    /// The destination refused the connection.
    pub const CONN_REFUSED: u8 = 0x44;
    /// Nothing moved for too long.
    pub const TRANSFER_TIMEOUT: u8 = 0x47;
    /// The relay's policy refuses the destination.
    pub const HOST_BLOCKED: u8 = 0x48;
    /// A cap is reached.
    pub const THROTTLED: u8 = 0x49;
}

/// The lookup and the connects of one stream, together.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Clients whose counters are kept at once.
const PER_CLIENT_TRACKED: usize = 10_000;

/// A boxed future, so the traits below can be implemented without a macro.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a lookup gave no address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LookupError {
    /// The name does not exist.
    NotFound,
    /// The resolver failed.
    Failed(String),
}

/// Resolves names. Asked once for each stream that names a host by name.
pub trait Resolver: Send + Sync {
    /// Every address of `name`, in the order they should be tried.
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>>;
}

/// The resolver of the operating system.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name, 0)).await;
            let found = found.map_err(|e| lookup_error(&e.to_string()))?;
            let mut all: Vec<IpAddr> = Vec::new();
            for ip in found.map(|a| a.ip()) {
                if !all.contains(&ip) {
                    all.push(ip);
                }
            }
            Ok(all)
        })
    }
}

/// The system says why only in words: those of glibc, musl, macOS and Windows for a name that does not exist.
fn lookup_error(text: &str) -> LookupError {
    let absent = [
        "not known",
        "does not resolve",
        "No address associated",
        "has no usable address",
        "No such host is known",
    ];
    if absent.iter().any(|t| text.contains(t)) {
        LookupError::NotFound
    } else {
        LookupError::Failed(text.to_string())
    }
}

/// Connects sockets, to addresses only: there is no way to hand it a name.
pub trait Dialer: Send + Sync {
    /// An open connection to a destination.
    type Socket: Send;

    /// Connect a TCP socket to this address.
    fn dial_tcp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Self::Socket>>;

    /// Can this dialler make UDP sockets? Without one, UDP is refused whatever the policy says.
    fn udp(&self) -> bool {
        false
    }

    /// Connect a UDP socket to this address.
    fn dial_udp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Self::Socket>> {
        let _ = to;
        Box::pin(async { Err(io::Error::from(io::ErrorKind::Unsupported)) })
    }
}

/// Who a transport verified its client to be. Never something the client wrote in a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Client {
    /// A page, by the `Origin` a browser sent.
    Origin {
        /// The origin, as the header has it.
        origin: String,
        /// Where the connection came from: two addresses with one origin are two clients, two
        /// spellings of one address are one.
        remote_address: Option<String>,
    },
    /// A key a session was authenticated with.
    Key {
        /// Its fingerprint, or its pod id.
        fingerprint: String,
    },
}

impl Client {
    /// What the caps count this client by. `None` for a key that is not one.
    fn key(&self) -> Option<String> {
        match self {
            Client::Origin {
                origin,
                remote_address,
            } => Some(
                match remote_address.as_deref().map(peer_address_key).as_deref() {
                    Some(a) if !a.is_empty() => format!("origin {origin} {a}"),
                    _ => format!("origin {origin}"),
                },
            ),
            Client::Key { fingerprint } => key_fingerprint(fingerprint).map(|f| format!("key {f}")),
        }
    }
}

/// Why a client is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdmitRefusal {
    /// The kill switch was used.
    Killed,
    /// The policy is missing or invalid.
    NoPolicy,
    /// The origin is not in `allowedOrigins`.
    Origin,
    /// The key is not in `allowedKeys`.
    Key,
    /// The client has no identity the caps could count.
    UnknownClient,
}

impl AdmitRefusal {
    /// Every one, in the order of `ADMIT_REFUSALS` in the Node host.
    pub const ALL: [AdmitRefusal; 5] = [
        AdmitRefusal::Killed,
        AdmitRefusal::NoPolicy,
        AdmitRefusal::Origin,
        AdmitRefusal::Key,
        AdmitRefusal::UnknownClient,
    ];

    /// The name the counters and the Node host use.
    pub fn as_str(self) -> &'static str {
        match self {
            AdmitRefusal::Killed => "killed",
            AdmitRefusal::NoPolicy => "no-policy",
            AdmitRefusal::Origin => "origin-refused",
            AdmitRefusal::Key => "key-refused",
            AdmitRefusal::UnknownClient => "unknown-client",
        }
    }
}

/// Why a stream is refused, in the order the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StreamRefusal {
    /// The kill switch was used, or the connection has ended.
    Killed,
    /// The policy is missing or invalid.
    NoPolicy,
    /// UDP, and the policy or the dialler has none.
    UdpOff,
    /// Port 25, 465 or 587, whatever the policy lists.
    MailPort,
    /// The port is not in `ports`.
    Port,
    /// The host is not a DNS name or an address in its canonical spelling.
    InvalidHost,
    /// `destinations` does not have it.
    Destination,
    /// `streamsPerConnection`.
    CapPerConnection,
    /// `perClient`.
    CapPerClient,
    /// `total`.
    CapTotal,
    /// An address the name resolves to is not public.
    Address,
    /// The name does not exist.
    NameNotFound,
    /// The resolver failed.
    LookupFailed,
    /// `perHost`, for the address that would be dialled.
    CapPerHost,
    /// The destination refused the connection.
    ConnectRefused,
    /// The lookup or the connect took too long.
    Timeout,
    /// The connect failed in another way.
    Unreachable,
}

impl StreamRefusal {
    /// Every one, in the order of `STREAM_REFUSALS` in the Node host.
    pub const ALL: [StreamRefusal; 17] = [
        StreamRefusal::Killed,
        StreamRefusal::NoPolicy,
        StreamRefusal::UdpOff,
        StreamRefusal::MailPort,
        StreamRefusal::Port,
        StreamRefusal::InvalidHost,
        StreamRefusal::Destination,
        StreamRefusal::CapPerConnection,
        StreamRefusal::CapPerClient,
        StreamRefusal::CapTotal,
        StreamRefusal::Address,
        StreamRefusal::NameNotFound,
        StreamRefusal::LookupFailed,
        StreamRefusal::CapPerHost,
        StreamRefusal::ConnectRefused,
        StreamRefusal::Timeout,
        StreamRefusal::Unreachable,
    ];

    /// The name the counters and the Node host use.
    pub fn as_str(self) -> &'static str {
        match self {
            StreamRefusal::Killed => "killed",
            StreamRefusal::NoPolicy => "no-policy",
            StreamRefusal::UdpOff => "udp-off",
            StreamRefusal::MailPort => "mail-port",
            StreamRefusal::Port => "port-refused",
            StreamRefusal::InvalidHost => "invalid-host",
            StreamRefusal::Destination => "destination-refused",
            StreamRefusal::CapPerConnection => "cap-per-connection",
            StreamRefusal::CapPerClient => "cap-per-client",
            StreamRefusal::CapTotal => "cap-total",
            StreamRefusal::Address => "address-refused",
            StreamRefusal::NameNotFound => "name-not-found",
            StreamRefusal::LookupFailed => "lookup-failed",
            StreamRefusal::CapPerHost => "cap-per-host",
            StreamRefusal::ConnectRefused => "connect-refused",
            StreamRefusal::Timeout => "timeout",
            StreamRefusal::Unreachable => "unreachable",
        }
    }

    /// The Wisp CLOSE reason to send for it.
    pub fn close_code(self) -> u8 {
        match self {
            StreamRefusal::Killed
            | StreamRefusal::NoPolicy
            | StreamRefusal::UdpOff
            | StreamRefusal::MailPort
            | StreamRefusal::Port
            | StreamRefusal::Destination
            | StreamRefusal::Address => close_reason::HOST_BLOCKED,
            StreamRefusal::InvalidHost => close_reason::INVALID_INFO,
            StreamRefusal::CapPerConnection
            | StreamRefusal::CapPerClient
            | StreamRefusal::CapTotal
            | StreamRefusal::CapPerHost => close_reason::THROTTLED,
            StreamRefusal::NameNotFound
            | StreamRefusal::LookupFailed
            | StreamRefusal::Unreachable => close_reason::UNREACHABLE,
            StreamRefusal::ConnectRefused => close_reason::CONN_REFUSED,
            StreamRefusal::Timeout => close_reason::NO_RESPONSE,
        }
    }
}

/// A stream the guard refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRefused {
    /// Why.
    pub reason: StreamRefusal,
    /// More, for the operator's log. Not for the client: it can name an address.
    pub detail: Option<String>,
}

impl StreamRefused {
    /// The Wisp CLOSE reason to send.
    pub fn close_code(&self) -> u8 {
        self.reason.close_code()
    }
}

impl std::fmt::Display for StreamRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason.as_str())?;
        match &self.detail {
            Some(d) => write!(f, ": {d}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for StreamRefused {}

fn refused(reason: StreamRefusal) -> StreamRefused {
    StreamRefused {
        reason,
        detail: None,
    }
}

fn refused_with(reason: StreamRefusal, detail: impl Into<String>) -> StreamRefused {
    StreamRefused {
        reason,
        detail: Some(detail.into()),
    }
}

/// Why the guard ended an open stream or connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EndReason {
    /// Nothing moved for `idleTimeout`.
    Idle,
    /// The connection passed `bytesPerConnection`.
    CapBytesPerConnection,
    /// The kill switch.
    Killed,
    /// The policy was replaced by none, or by an invalid one.
    PolicyInvalid,
}

impl EndReason {
    /// Every one, in the order of `END_REASONS` in the Node host.
    pub const ALL: [EndReason; 4] = [
        EndReason::Idle,
        EndReason::CapBytesPerConnection,
        EndReason::Killed,
        EndReason::PolicyInvalid,
    ];

    /// The name the counters and the Node host use.
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::Idle => "idle",
            EndReason::CapBytesPerConnection => "cap-bytes-per-connection",
            EndReason::Killed => "killed",
            EndReason::PolicyInvalid => "policy-invalid",
        }
    }

    /// The Wisp CLOSE reason for a stream that ends so.
    pub fn stream_close_code(self) -> u8 {
        match self {
            EndReason::Idle => close_reason::TRANSFER_TIMEOUT,
            EndReason::CapBytesPerConnection => close_reason::THROTTLED,
            EndReason::Killed => close_reason::UNKNOWN,
            EndReason::PolicyInvalid => close_reason::HOST_BLOCKED,
        }
    }

    /// The WebSocket close code for a connection that ends so.
    pub fn websocket_close_code(self) -> u16 {
        match self {
            EndReason::Idle => 1000,
            EndReason::Killed => 1001,
            EndReason::CapBytesPerConnection | EndReason::PolicyInvalid => 1008,
        }
    }
}

/// What a stream carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamKind {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Which way bytes move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Client to destination.
    Up,
    /// Destination to client.
    Down,
}

/// Counters of one client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientCounters {
    /// Open connections.
    pub connections: u64,
    /// Open streams.
    pub streams: u64,
    /// Bytes from the client.
    pub bytes_up: u64,
    /// Bytes to the client.
    pub bytes_down: u64,
    /// Refused streams.
    pub refused: u64,
}

/// What [`RelayGuard::counters`] gives (section 6.4). The maps have the names of the reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counters {
    /// The policy refuses everything (missing or invalid).
    pub refuse_all: bool,
    /// The policy lists no origin and no key.
    pub admits_nobody: bool,
    /// The kill switch was used.
    pub killed: bool,
    /// Clients with an open connection.
    pub clients: u64,
    /// Open connections.
    pub connections: u64,
    /// Connections admitted so far.
    pub connections_opened: u64,
    /// Open streams.
    pub streams_open: u64,
    /// Streams being looked up or dialled.
    pub streams_opening: u64,
    /// Open TCP streams.
    pub streams_tcp: u64,
    /// Open UDP streams.
    pub streams_udp: u64,
    /// Streams opened so far.
    pub streams_opened: u64,
    /// TCP streams opened so far.
    pub streams_tcp_opened: u64,
    /// UDP streams opened so far.
    pub streams_udp_opened: u64,
    /// Bytes from clients.
    pub bytes_up: u64,
    /// Bytes to clients.
    pub bytes_down: u64,
    /// Refused clients and streams, by reason.
    pub refused: BTreeMap<&'static str, u64>,
    /// Streams the guard ended, by reason.
    pub streams_ended: BTreeMap<&'static str, u64>,
    /// Connections the guard ended, by reason.
    pub connections_ended: BTreeMap<&'static str, u64>,
    /// By client: `origin https://a.example 127.0.0.1`, `key <fingerprint>`. At most 10 000, the
    /// oldest one with no open connection dropped first.
    pub per_client: BTreeMap<String, ClientCounters>,
}

struct ConnectionState {
    client: String,
    streams: u64,
    opening: u64,
    bytes: u64,
    last_frame: Duration,
    ended: watch::Sender<Option<EndReason>>,
}

struct StreamState {
    connection: u64,
    client: String,
    address: IpAddr,
    kind: StreamKind,
    last_activity: Duration,
    ended: watch::Sender<Option<EndReason>>,
}

/// What goes on after its stream is over: the socket of one that the client closed, or a lookup that nobody waits for.
struct Lingering {
    client: String,
    /// Ends it: only once nothing waits for the destination any more. A lookup cannot be ended.
    end: Option<Arc<Notify>>,
    written: bool,
}

struct Tracked {
    since: u64,
    counters: ClientCounters,
}

struct State {
    policy: Arc<RelayPolicy>,
    killed: bool,
    next_id: u64,
    connections: HashMap<u64, ConnectionState>,
    streams: HashMap<u64, StreamState>,
    /// The oldest first. With the streams that are open never more than twice `perClient` of one client, and twice `total`.
    lingering: BTreeMap<u64, Lingering>,
    /// Streams of a client, opening and open (`perClient`).
    streams_of: HashMap<String, u64>,
    /// Streams of a client to an address ([`destination_key`]), dialling and open (`perHost`).
    hosts_of: HashMap<(String, IpAddr), u64>,
    /// Streams opening and open (`total`).
    reserved: u64,
    per_client: HashMap<String, Tracked>,
    connections_opened: u64,
    tcp_opened: u64,
    udp_opened: u64,
    bytes_up: u64,
    bytes_down: u64,
    refused: BTreeMap<&'static str, u64>,
    streams_ended: BTreeMap<&'static str, u64>,
    connections_ended: BTreeMap<&'static str, u64>,
}

/// Take one off a count and forget it at zero.
fn decrement<K: std::hash::Hash + Eq>(map: &mut HashMap<K, u64>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl State {
    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn client(&mut self, key: &str) -> &mut ClientCounters {
        if !self.per_client.contains_key(key) {
            if self.per_client.len() >= PER_CLIENT_TRACKED {
                let oldest = self
                    .per_client
                    .iter()
                    .filter(|(_, t)| t.counters.connections == 0)
                    .min_by_key(|(_, t)| t.since)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.per_client.remove(&k);
                }
            }
            let since = self.id();
            self.per_client.insert(
                key.to_string(),
                Tracked {
                    since,
                    counters: ClientCounters::default(),
                },
            );
        }
        &mut self
            .per_client
            .get_mut(key)
            .expect("it was just inserted")
            .counters
    }

    fn unreserve(&mut self, client: &str) {
        self.reserved = self.reserved.saturating_sub(1);
        decrement(&mut self.streams_of, &client.to_string());
    }

    /// A stream is over, whoever ended it. Once.
    fn release_stream(&mut self, id: u64) -> Option<StreamState> {
        let s = self.streams.remove(&id)?;
        if let Some(c) = self.connections.get_mut(&s.connection) {
            c.streams = c.streams.saturating_sub(1);
        }
        self.unreserve(&s.client);
        decrement(
            &mut self.hosts_of,
            &(s.client.clone(), destination_key(s.address)),
        );
        let counters = self.client(&s.client);
        counters.streams = counters.streams.saturating_sub(1);
        Some(s)
    }

    fn end_stream(&mut self, id: u64, reason: EndReason) {
        if let Some(s) = self.release_stream(id) {
            *self.streams_ended.entry(reason.as_str()).or_default() += 1;
            s.ended.send_replace(Some(reason));
        }
    }

    fn streams_in(&self, connection: u64) -> Vec<u64> {
        self.streams
            .iter()
            .filter(|(_, s)| s.connection == connection)
            .map(|(id, _)| *id)
            .collect()
    }

    /// The connection is over, whoever ended it. Once.
    fn release_connection(&mut self, id: u64) -> Option<ConnectionState> {
        for s in self.streams_in(id) {
            self.release_stream(s);
        }
        let c = self.connections.remove(&id)?;
        let counters = self.client(&c.client);
        counters.connections = counters.connections.saturating_sub(1);
        Some(c)
    }

    fn end_connection(&mut self, id: u64, reason: EndReason) {
        if !self.connections.contains_key(&id) {
            return;
        }
        for s in self.streams_in(id) {
            self.end_stream(s, reason);
        }
        if let Some(c) = self.release_connection(id) {
            *self.connections_ended.entry(reason.as_str()).or_default() += 1;
            c.ended.send_replace(Some(reason));
        }
    }

    /// Is there room for one more stream beside those that linger, of this client or (`None`) of all? Ends the oldest that has
    /// nothing left to send, if that is needed.
    fn room(&mut self, client: Option<&str>, open: u64, cap: u64) -> bool {
        let of = |l: &Lingering| client.is_none_or(|c| l.client == c);
        let lingering = self.lingering.values().filter(|l| of(l)).count() as u64;
        if open + lingering < cap.saturating_mul(2) {
            return true;
        }
        let mut all = self.lingering.iter();
        let done = all.find(|(_, l)| of(l) && l.written && l.end.is_some());
        let Some(id) = done.map(|(id, _)| *id) else {
            return false;
        };
        self.end_lingering(id);
        true
    }

    fn end_lingering(&mut self, id: u64) {
        if let Some(end) = self.lingering.remove(&id).and_then(|l| l.end) {
            end.notify_one();
        }
    }

    fn end_everything(&mut self, reason: EndReason) {
        let sockets = self.lingering.iter().filter(|(_, l)| l.end.is_some());
        for id in sockets.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.end_lingering(id);
        }
        for id in self.connections.keys().copied().collect::<Vec<_>>() {
            self.end_connection(id, reason);
        }
    }
}

struct Inner<D: Dialer> {
    resolver: Arc<dyn Resolver>,
    dialer: D,
    connect_timeout: Duration,
    now: Box<dyn Fn() -> Duration + Send + Sync>,
    state: Arc<Mutex<State>>,
}

impl<D: Dialer> Inner<D> {
    /// The state is changed only in the short sections of this module and none of them can leave it half
    /// changed by a panic of someone else's code, so a poisoned lock is still good.
    fn state(&self) -> MutexGuard<'_, State> {
        locked(&self.state)
    }
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// A lookup in a task of its own. The system's cannot be cancelled: dropped before it has settled, it lingers until then.
struct Lookup {
    state: Arc<Mutex<State>>,
    client: String,
    settled: Arc<AtomicBool>,
    id: u64,
}

impl Lookup {
    async fn run(
        state: Arc<Mutex<State>>,
        resolver: Arc<dyn Resolver>,
        client: String,
        name: String,
    ) -> Result<Vec<IpAddr>, LookupError> {
        let id = locked(&state).id();
        let settled = Arc::<AtomicBool>::default();
        let _place = Lookup {
            state: state.clone(),
            client,
            settled: settled.clone(),
            id,
        };
        let end = Settled { state, settled, id };
        let work = tokio::spawn(async move {
            let _end = end; // also when the resolver panics
            resolver.lookup(&name).await
        });
        work.await
            .unwrap_or_else(|e| Err(LookupError::Failed(e.to_string())))
    }
}

struct Settled {
    state: Arc<Mutex<State>>,
    settled: Arc<AtomicBool>,
    id: u64,
}

impl Drop for Settled {
    fn drop(&mut self) {
        // Both under the lock, as in the other `drop`: one of the two comes first.
        let mut s = locked(&self.state);
        self.settled.store(true, Ordering::Relaxed);
        s.lingering.remove(&self.id);
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        let mut s = locked(&self.state);
        if !self.settled.load(Ordering::Relaxed) {
            let lookup = Lingering {
                client: std::mem::take(&mut self.client),
                end: None,
                written: false,
            };
            s.lingering.insert(self.id, lookup);
        }
    }
}

/// The guard. Cloning it gives another handle to the same one.
pub struct RelayGuard<D: Dialer> {
    inner: Arc<Inner<D>>,
}

impl<D: Dialer> Clone for RelayGuard<D> {
    fn clone(&self) -> Self {
        RelayGuard {
            inner: self.inner.clone(),
        }
    }
}

impl<D: Dialer> RelayGuard<D> {
    /// A guard for this policy. A missing policy file is [`RelayPolicy::refuse_all`], which
    /// [`crate::relay_policy::load_relay_policy`] gives: there is no guard without a policy.
    pub fn new(policy: RelayPolicy, resolver: impl Resolver + 'static, dialer: D) -> Self {
        let start = Instant::now();
        Self::with_options(
            policy,
            resolver,
            dialer,
            DEFAULT_CONNECT_TIMEOUT,
            move || start.elapsed(),
        )
    }

    /// The same with a bound for the lookup and the connects of one stream together, and a clock for
    /// the idle cut (time since any fixed moment).
    pub fn with_options(
        policy: RelayPolicy,
        resolver: impl Resolver + 'static,
        dialer: D,
        connect_timeout: Duration,
        now: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Self {
        RelayGuard {
            inner: Arc::new(Inner {
                resolver: Arc::new(resolver),
                dialer,
                connect_timeout,
                now: Box::new(now),
                state: Arc::new(Mutex::new(State {
                    policy: Arc::new(policy),
                    killed: false,
                    next_id: 0,
                    connections: HashMap::new(),
                    streams: HashMap::new(),
                    lingering: BTreeMap::new(),
                    streams_of: HashMap::new(),
                    hosts_of: HashMap::new(),
                    reserved: 0,
                    per_client: HashMap::new(),
                    connections_opened: 0,
                    tcp_opened: 0,
                    udp_opened: 0,
                    bytes_up: 0,
                    bytes_down: 0,
                    refused: BTreeMap::new(),
                    streams_ended: BTreeMap::new(),
                    connections_ended: BTreeMap::new(),
                })),
            }),
        }
    }

    /// The policy in force.
    pub fn policy(&self) -> Arc<RelayPolicy> {
        self.inner.state().policy.clone()
    }

    /// Was the kill switch used?
    pub fn killed(&self) -> bool {
        self.inner.state().killed
    }

    /// Whether a relay may offer UDP now: only when a UDP stream could be opened.
    pub fn udp_available(&self) -> bool {
        let s = self.inner.state();
        !s.killed && !s.policy.refuses_all() && s.policy.udp() && self.inner.dialer.udp()
    }

    fn judge(state: &State, client: &Client) -> Result<String, AdmitRefusal> {
        if state.killed {
            return Err(AdmitRefusal::Killed);
        }
        if state.policy.refuses_all() {
            return Err(AdmitRefusal::NoPolicy);
        }
        let key = client.key().ok_or(AdmitRefusal::UnknownClient)?;
        match client {
            Client::Origin { origin, .. } if !state.policy.origin_allowed(Some(origin)) => {
                Err(AdmitRefusal::Origin)
            }
            Client::Key { fingerprint } if !state.policy.key_allowed(fingerprint) => {
                Err(AdmitRefusal::Key)
            }
            _ => Ok(key),
        }
    }

    /// Would this client be admitted? Counts nothing.
    ///
    /// # Errors
    /// Why not.
    pub fn admit(&self, client: &Client) -> Result<(), AdmitRefusal> {
        Self::judge(&self.inner.state(), client).map(|_| ())
    }

    /// Admit a client. Dropping the [`Connection`] (its transport is gone) releases all it holds.
    ///
    /// # Errors
    /// Why not; the refusal is counted.
    pub fn connect(&self, client: Client) -> Result<Connection<D>, AdmitRefusal> {
        let now = (self.inner.now)();
        let mut s = self.inner.state();
        let key = Self::judge(&s, &client).inspect_err(|r| {
            *s.refused.entry(r.as_str()).or_default() += 1;
        })?;
        let id = s.id();
        let (tx, rx) = watch::channel(None);
        s.client(&key).connections += 1;
        s.connections_opened += 1;
        s.connections.insert(
            id,
            ConnectionState {
                client: key.clone(),
                streams: 0,
                opening: 0,
                bytes: 0,
                last_frame: now,
                ended: tx,
            },
        );
        drop(s);
        Ok(Connection {
            inner: self.inner.clone(),
            id,
            key,
            client,
            ended: rx,
        })
    }

    /// End idle streams, then connections that have had no stream and no frame for as long. Call it
    /// every [`RelayGuard::sweep_every`].
    pub fn sweep(&self) {
        let now = (self.inner.now)();
        let mut s = self.inner.state();
        let idle = Duration::from_secs(s.policy.caps().idle_timeout);
        let due = |since: Duration| now.saturating_sub(since) >= idle;
        let streams: Vec<(u64, u64)> = s
            .streams
            .iter()
            .filter(|(_, l)| due(l.last_activity))
            .map(|(id, l)| (*id, l.connection))
            .collect();
        for (id, connection) in streams {
            // the connection's own idle clock starts when its last stream is cut
            if let Some(c) = s.connections.get_mut(&connection) {
                c.last_frame = now;
            }
            s.end_stream(id, EndReason::Idle);
        }
        let connections: Vec<u64> = s
            .connections
            .iter()
            .filter(|(_, c)| c.streams == 0 && c.opening == 0 && due(c.last_frame))
            .map(|(id, _)| *id)
            .collect();
        for id in connections {
            s.end_connection(id, EndReason::Idle);
        }
    }

    /// How often to call [`RelayGuard::sweep`] under the policy in force: a quarter of
    /// `idleTimeout`, at most a second.
    pub fn sweep_every(&self) -> Duration {
        let idle = self.inner.state().policy.caps().idle_timeout;
        Duration::from_millis((idle * 1000 / 4).clamp(10, 1000))
    }

    /// The kill switch: end every stream and connection now and refuse everything afterwards. It
    /// cannot be undone.
    pub fn kill(&self) {
        let mut s = self.inner.state();
        s.killed = true;
        s.end_everything(EndReason::Killed);
    }

    /// A new policy, for new streams and clients; what is open goes on under it. One that refuses
    /// everything (a reload that failed) ends all that is open too. Gives whether it serves.
    pub fn replace_policy(&self, policy: RelayPolicy) -> bool {
        let mut s = self.inner.state();
        let serves = !policy.refuses_all();
        s.policy = Arc::new(policy);
        if !serves {
            s.end_everything(EndReason::PolicyInvalid);
        }
        serves
    }

    /// Everything counted so far.
    pub fn counters(&self) -> Counters {
        let s = self.inner.state();
        let open = s.streams.len() as u64;
        let tcp = s
            .streams
            .values()
            .filter(|l| l.kind == StreamKind::Tcp)
            .count() as u64;
        let clients: std::collections::HashSet<&str> =
            s.connections.values().map(|c| c.client.as_str()).collect();
        Counters {
            refuse_all: s.policy.refuses_all(),
            admits_nobody: s.policy.admits_nobody(),
            killed: s.killed,
            clients: clients.len() as u64,
            connections: s.connections.len() as u64,
            connections_opened: s.connections_opened,
            streams_open: open,
            streams_opening: s.reserved.saturating_sub(open),
            streams_tcp: tcp,
            streams_udp: open - tcp,
            streams_opened: s.tcp_opened + s.udp_opened,
            streams_tcp_opened: s.tcp_opened,
            streams_udp_opened: s.udp_opened,
            bytes_up: s.bytes_up,
            bytes_down: s.bytes_down,
            refused: s.refused.clone(),
            streams_ended: s.streams_ended.clone(),
            connections_ended: s.connections_ended.clone(),
            per_client: s
                .per_client
                .iter()
                .map(|(k, t)| (k.clone(), t.counters))
                .collect(),
        }
    }
}

/// Wait until the guard has ended this. Never returns if whoever holds it released it instead.
async fn ended(rx: &watch::Receiver<Option<EndReason>>) -> EndReason {
    let mut rx = rx.clone();
    let reason = rx.wait_for(Option::is_some).await.ok().and_then(|r| *r);
    match reason {
        Some(r) => r,
        None => std::future::pending().await,
    }
}

/// One admitted client connection.
pub struct Connection<D: Dialer> {
    inner: Arc<Inner<D>>,
    id: u64,
    key: String,
    client: Client,
    ended: watch::Receiver<Option<EndReason>>,
}

impl<D: Dialer> Drop for Connection<D> {
    fn drop(&mut self) {
        self.inner.state().release_connection(self.id);
    }
}

/// What a stream holds while it is looked up and dialled. Dropped, it gives it back.
struct Reservation<'a, D: Dialer> {
    connection: &'a Connection<D>,
    claimed: Option<IpAddr>,
    /// The stream is open and owns the reservation now.
    kept: bool,
}

impl<D: Dialer> Reservation<'_, D> {
    fn unclaim(&mut self) {
        if let Some(address) = self.claimed.take() {
            let key = (self.connection.key.clone(), address);
            decrement(&mut self.connection.inner.state().hosts_of, &key);
        }
    }
}

impl<D: Dialer> Drop for Reservation<'_, D> {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        self.unclaim();
        let mut s = self.connection.inner.state();
        s.unreserve(&self.connection.key);
        if let Some(c) = s.connections.get_mut(&self.connection.id) {
            c.opening = c.opening.saturating_sub(1);
        }
    }
}

impl<D: Dialer> Connection<D> {
    /// Who it is.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// The guard ended this connection, and why.
    pub fn end_reason(&self) -> Option<EndReason> {
        *self.ended.borrow()
    }

    /// Resolves once the guard has ended this connection: close the transport then.
    pub async fn ended(&self) -> EndReason {
        ended(&self.ended).await
    }

    /// Release the connection now, whoever else still holds it: the client is gone. Its streams are over with it.
    pub fn release(&self) {
        self.inner.state().release_connection(self.id);
    }

    /// A frame was read: the connection is not idle.
    pub fn frame(&self) {
        let now = (self.inner.now)();
        if let Some(c) = self.inner.state().connections.get_mut(&self.id) {
            c.last_frame = now;
        }
    }

    /// The checks of one CONNECT, and the connection to its destination.
    ///
    /// # Errors
    /// The first check that failed; it is counted.
    pub async fn open_stream(
        &self,
        kind: StreamKind,
        host: &str,
        port: u16,
    ) -> Result<Stream<D>, StreamRefused> {
        let r = self.try_open(kind, host, port).await;
        if let Err(e) = &r {
            let mut s = self.inner.state();
            *s.refused.entry(e.reason.as_str()).or_default() += 1;
            s.client(&self.key).refused += 1;
        }
        r
    }

    /// Checks 0 to 7: everything that needs no network. Reserves the stream's place in the caps, so
    /// that streams opening at once cannot pass a cap together.
    fn reserve(
        &self,
        kind: StreamKind,
        host: &str,
        port: u16,
    ) -> Result<(Host, Reservation<'_, D>), StreamRefused> {
        let mut s = self.inner.state();
        if s.killed || !s.connections.contains_key(&self.id) {
            return Err(refused(StreamRefusal::Killed));
        }
        let policy = s.policy.clone();
        if policy.refuses_all() {
            return Err(StreamRefused {
                reason: StreamRefusal::NoPolicy,
                detail: policy.reason().map(str::to_string),
            });
        }
        if kind == StreamKind::Udp && !(policy.udp() && self.inner.dialer.udp()) {
            return Err(refused(StreamRefusal::UdpOff));
        }
        if MAIL_PORTS.contains(&port) {
            return Err(refused(StreamRefusal::MailPort));
        }
        if port == 0 || !policy.port_allowed(port) {
            return Err(refused(StreamRefusal::Port));
        }
        let host = normalize_host(host).ok_or_else(|| refused(StreamRefusal::InvalidHost))?;
        if !policy.destination_allowed(&host.text, port) {
            return Err(refused(StreamRefusal::Destination));
        }
        let caps = policy.caps();
        let of_client = s.streams_of.get(&self.key).copied().unwrap_or(0);
        let total = s.reserved;
        let c = s
            .connections
            .get(&self.id)
            .ok_or_else(|| refused(StreamRefusal::Killed))?;
        if c.streams + c.opening >= caps.streams_per_connection {
            return Err(refused(StreamRefusal::CapPerConnection));
        }
        if of_client >= caps.per_client {
            return Err(refused(StreamRefusal::CapPerClient));
        }
        if total >= caps.total {
            return Err(refused(StreamRefusal::CapTotal));
        }
        // Streams that are over can hold sockets for a while: as many again as may be open.
        let waits = "streams that were closed are not done";
        if !s.room(Some(&self.key), of_client, caps.per_client) {
            return Err(refused_with(StreamRefusal::CapPerClient, waits));
        }
        if !s.room(None, total, caps.total) {
            return Err(refused_with(StreamRefusal::CapTotal, waits));
        }
        if let Some(c) = s.connections.get_mut(&self.id) {
            c.opening += 1;
        }
        s.reserved += 1;
        *s.streams_of.entry(self.key.clone()).or_default() += 1;
        Ok((
            host,
            Reservation {
                connection: self,
                claimed: None,
                kept: false,
            },
        ))
    }

    /// Check 8: one lookup, and every answer must be public.
    async fn resolve(
        &self,
        host: &Host,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<IpAddr>, StreamRefused> {
        let addresses = match host.address {
            Some(ip) => vec![ip],
            None => {
                let (state, resolver) = (self.inner.state.clone(), self.inner.resolver.clone());
                let lookup = Lookup::run(state, resolver, self.key.clone(), host.text.clone());
                match tokio::time::timeout_at(deadline, lookup).await {
                    Ok(Ok(a)) if a.is_empty() => return Err(refused(StreamRefusal::NameNotFound)),
                    Ok(Ok(a)) => a,
                    Ok(Err(LookupError::NotFound)) => {
                        return Err(refused(StreamRefusal::NameNotFound))
                    }
                    Ok(Err(LookupError::Failed(why))) => {
                        return Err(refused_with(StreamRefusal::LookupFailed, why))
                    }
                    Err(_) => return Err(refused_with(StreamRefusal::Timeout, "name lookup")),
                }
            }
        };
        let not_public: Vec<String> = addresses
            .iter()
            .map(|&ip| (ip, classify_address(ip)))
            .filter(|(_, class)| *class != AddressClass::Public)
            .map(|(ip, class)| format!("{ip} ({class})"))
            .collect();
        if !not_public.is_empty() {
            return Err(refused_with(StreamRefusal::Address, not_public.join(", ")));
        }
        Ok(addresses)
    }

    async fn try_open(
        &self,
        kind: StreamKind,
        host: &str,
        port: u16,
    ) -> Result<Stream<D>, StreamRefused> {
        let (host, mut held) = self.reserve(kind, host, port)?;
        let deadline = tokio::time::Instant::now() + self.inner.connect_timeout;
        let addresses = self.resolve(&host, deadline).await?;
        let mut last = None;
        for address in addresses {
            {
                // Check 9: `perHost`, by the address about to be dialled.
                let mut s = self.inner.state();
                if s.killed || !s.connections.contains_key(&self.id) {
                    return Err(refused(StreamRefusal::Killed));
                }
                let per_host = s.policy.caps().per_host;
                let n = s
                    .hosts_of
                    .entry((self.key.clone(), destination_key(address)))
                    .or_default();
                if *n >= per_host {
                    last.get_or_insert_with(|| refused(StreamRefusal::CapPerHost));
                    continue;
                }
                *n += 1;
            }
            held.claimed = Some(address);
            // Check 10: that address, never the name. A dial that is late is dropped with its socket.
            let to = SocketAddr::new(address, port);
            let dial = match kind {
                StreamKind::Tcp => self.inner.dialer.dial_tcp(to),
                StreamKind::Udp => self.inner.dialer.dial_udp(to),
            };
            let why = match tokio::time::timeout_at(deadline, dial).await {
                Ok(Ok(socket)) => return self.opened(held, socket, kind, host.text, address, port),
                Ok(Err(e)) => match e.kind() {
                    io::ErrorKind::ConnectionRefused => StreamRefusal::ConnectRefused,
                    io::ErrorKind::TimedOut => StreamRefusal::Timeout,
                    _ => StreamRefusal::Unreachable,
                },
                Err(_) => StreamRefusal::Timeout,
            };
            held.unclaim();
            last = Some(refused_with(why, address.to_string()));
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        Err(last.unwrap_or_else(|| refused(StreamRefusal::Unreachable)))
    }

    fn opened(
        &self,
        mut held: Reservation<'_, D>,
        socket: D::Socket,
        kind: StreamKind,
        host: String,
        address: IpAddr,
        port: u16,
    ) -> Result<Stream<D>, StreamRefused> {
        let now = (self.inner.now)();
        let mut s = self.inner.state();
        let id = s.id();
        let alive = !s.killed;
        let Some(c) = s.connections.get_mut(&self.id).filter(|_| alive) else {
            drop(s); // the reservation takes the lock to give itself back
            return Err(refused(StreamRefusal::Killed));
        };
        c.opening = c.opening.saturating_sub(1);
        c.streams += 1;
        held.kept = true;
        let (tx, rx) = watch::channel(None);
        s.streams.insert(
            id,
            StreamState {
                connection: self.id,
                client: self.key.clone(),
                address,
                kind,
                last_activity: now,
                ended: tx,
            },
        );
        match kind {
            StreamKind::Tcp => s.tcp_opened += 1,
            StreamKind::Udp => s.udp_opened += 1,
        }
        s.client(&self.key).streams += 1;
        drop(s);
        Ok(Stream {
            socket: Some(socket),
            lease: Lease {
                inner: self.inner.clone(),
                connection: self.id,
                client: self.key.clone(),
                id,
                ended: rx,
                end: Arc::default(),
            },
            kind,
            host,
            address,
            port,
        })
    }
}

/// An open stream's place in the caps and its byte counter, apart from its socket. Dropping it
/// releases the stream.
pub struct Lease<D: Dialer> {
    inner: Arc<Inner<D>>,
    connection: u64,
    client: String,
    id: u64,
    ended: watch::Receiver<Option<EndReason>>,
    /// The guard wants the lingering socket closed.
    end: Arc<Notify>,
}

impl<D: Dialer> Drop for Lease<D> {
    fn drop(&mut self) {
        let mut s = self.inner.state();
        s.release_stream(self.id);
        s.lingering.remove(&self.id);
    }
}

impl<D: Dialer> Lease<D> {
    /// Count `n` bytes about to move. False when that would pass the connection's
    /// `bytesPerConnection` (the connection is then ended), or when the stream is over: the bytes must
    /// be dropped.
    #[must_use = "false means the bytes must not be passed on"]
    pub fn account(&self, direction: Direction, n: u64) -> bool {
        let now = (self.inner.now)();
        let mut guard = self.inner.state();
        let s = &mut *guard;
        if !s.streams.contains_key(&self.id) {
            return false;
        }
        let cap = s.policy.caps().bytes_per_connection;
        let Some(c) = s.connections.get_mut(&self.connection) else {
            return false;
        };
        if c.bytes.saturating_add(n) > cap {
            s.end_connection(self.connection, EndReason::CapBytesPerConnection);
            return false;
        }
        c.bytes += n;
        c.last_frame = now;
        if let Some(l) = s.streams.get_mut(&self.id) {
            l.last_activity = now;
        }
        match direction {
            Direction::Up => {
                s.bytes_up += n;
                s.client(&self.client).bytes_up += n;
            }
            Direction::Down => {
                s.bytes_down += n;
                s.client(&self.client).bytes_down += n;
            }
        }
        true
    }

    /// Give the stream's place back now, whoever else still holds this lease. Nothing is counted for it afterwards.
    pub fn release(&self) {
        self.inner.state().release_stream(self.id);
    }

    /// The client has closed the stream, and its socket stays open to send what came before: gives the place back like
    /// [`Lease::release`], and counts the socket as lingering until this lease is dropped. Drop the socket when
    /// [`Lease::linger_over`] resolves.
    pub fn linger(&self) {
        let mut s = self.inner.state();
        if s.release_stream(self.id).is_some() {
            let socket = Lingering {
                client: self.client.clone(),
                end: Some(self.end.clone()),
                written: false,
            };
            s.lingering.insert(self.id, socket);
        }
    }

    /// The destination of the lingering socket has all that the client sent.
    pub fn written(&self) {
        if let Some(l) = self.inner.state().lingering.get_mut(&self.id) {
            l.written = true;
        }
    }

    /// Resolves when the lingering socket has to go: its place is needed, or the guard was killed.
    pub async fn linger_over(&self) {
        self.end.notified().await;
    }

    /// Activity without bytes (a CONTINUE sent, a datagram dropped): the stream is not idle.
    pub fn touch(&self) {
        let now = (self.inner.now)();
        if let Some(l) = self.inner.state().streams.get_mut(&self.id) {
            l.last_activity = now;
        }
    }

    /// The guard ended this stream, and why.
    pub fn end_reason(&self) -> Option<EndReason> {
        *self.ended.borrow()
    }

    /// Resolves once the guard has ended this stream: send CLOSE with
    /// [`EndReason::stream_close_code`] and drop the socket.
    pub async fn ended(&self) -> EndReason {
        ended(&self.ended).await
    }
}

/// A stream the guard opened.
pub struct Stream<D: Dialer> {
    socket: Option<D::Socket>,
    lease: Lease<D>,
    /// TCP or UDP.
    pub kind: StreamKind,
    /// The host as the client named it, normalized.
    pub host: String,
    /// The address that was checked and dialled.
    pub address: IpAddr,
    /// The port.
    pub port: u16,
}

impl<D: Dialer> std::fmt::Debug for Stream<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("address", &self.address)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl<D: Dialer> std::ops::Deref for Stream<D> {
    type Target = Lease<D>;
    fn deref(&self) -> &Lease<D> {
        &self.lease
    }
}

impl<D: Dialer> Stream<D> {
    /// The socket and the lease, to move into the tasks that carry the stream. Keep the lease as
    /// long as the socket: dropping it gives the stream's place away.
    pub fn into_parts(mut self) -> (D::Socket, Lease<D>) {
        let socket = self.socket.take().expect("taken only here, by value");
        (socket, self.lease)
    }
}

/// A host as a CONNECT names it, normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// A name in lower case with no trailing dot, or an address in its one text (RFC 5952, no
    /// brackets).
    pub text: String,
    /// The address, when it is one.
    pub address: Option<IpAddr>,
}

/// A host as a CONNECT names it: an IPv4 address in canonical dotted decimal, an IPv6 address
/// (brackets allowed) in any spelling, an IPv4-mapped one being the IPv4 address it wraps, or a DNS
/// name. `None` for anything else, a legacy IPv4 spelling among it
/// (`127.1`, `0x7f.1`, `017.0.0.1`, `2130706433`): a resolver might still turn one into an address,
/// so it is refused, not resolved (#360).
pub fn normalize_host(raw: &str) -> Option<Host> {
    let h = raw.trim().to_lowercase();
    let bracketed = h.strip_prefix('[').and_then(|r| r.strip_suffix(']'));
    if let Some(inner) = bracketed {
        let address = parse_address(inner).filter(IpAddr::is_ipv6)?.to_canonical();
        return Some(Host {
            text: address.to_string(),
            address: Some(address),
        });
    }
    if let Some(address) = parse_address(&h) {
        let address = address.to_canonical();
        return Some(Host {
            text: address.to_string(),
            address: Some(address),
        });
    }
    let name = h.strip_suffix('.').unwrap_or(&h);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let label = |l: &str| {
        let b = l.as_bytes();
        (1..=63).contains(&b.len())
            && alnum(b[0])
            && alnum(b[b.len() - 1])
            && b.iter().all(|&c| alnum(c) || c == b'-' || c == b'_')
    };
    if !name.split('.').all(label) {
        return None;
    }
    // A name whose last label is a number is how the legacy IPv4 forms look; no top-level domain is.
    let last = name.rsplit('.').next().unwrap_or(name);
    let numeric = last.bytes().all(|c| c.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|x| x.bytes().all(|c| c.is_ascii_hexdigit()));
    (!numeric).then(|| Host {
        text: name.to_string(),
        address: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_policy::parse_relay_policy_value;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const PUBLIC: &str = "93.184.216.34";
    const PUBLIC_2: &str = "93.184.216.35";
    const ORIGIN: &str = "https://app.example";

    /// A network in memory: names, what was looked up and dialled, and which sockets are open.
    #[derive(Default)]
    struct Net {
        names: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
        lookups: Mutex<Vec<String>>,
        dials: Mutex<Vec<(StreamKind, SocketAddr)>>,
        open: AtomicUsize,
        clock_ms: AtomicU64,
    }

    /// A name that ends in `.invalid` never exists. Where no resolver answers at all, that is a failure, not an absent name.
    #[tokio::test]
    async fn the_system_resolver() {
        let local = SystemResolver.lookup("localhost").await.unwrap();
        assert!(!local.is_empty() && local.iter().all(|ip| ip.is_loopback()));
        assert!(SystemResolver.lookup("nothing.invalid").await.is_err());
        for text in [
            "failed to lookup address information: Name or service not known",
            "failed to lookup address information: Name does not resolve",
            "failed to lookup address information: nodename nor servname provided, or not known",
            "No such host is known. (os error 11001)",
        ] {
            assert!(
                matches!(lookup_error(text), LookupError::NotFound),
                "{text}"
            );
        }
        let text = "failed to lookup address information: Temporary failure in name resolution";
        assert!(matches!(lookup_error(text), LookupError::Failed(_)));
    }

    struct Socket(Arc<Net>);
    impl Drop for Socket {
        fn drop(&mut self) {
            self.0.open.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct TestResolver(Arc<Net>);
    impl Resolver for TestResolver {
        fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
            Box::pin(async move {
                self.0.lookups.lock().unwrap().push(name.to_string());
                match name {
                    "broken.test" => return Err(LookupError::Failed("SERVFAIL".into())),
                    "slow.test" => std::future::pending::<()>().await,
                    _ => {}
                }
                let mut names = self.0.names.lock().unwrap();
                let answers = names.get_mut(name).ok_or(LookupError::NotFound)?;
                // the last answer stays; one before it is given once (a name that rebinds)
                Ok(if answers.len() > 1 {
                    answers.remove(0)
                } else {
                    answers[0].clone()
                })
            })
        }
    }

    struct TestDialer {
        net: Arc<Net>,
        udp: bool,
    }
    impl TestDialer {
        fn dial(&self, kind: StreamKind, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
            Box::pin(async move {
                self.net.dials.lock().unwrap().push((kind, to));
                tokio::task::yield_now().await;
                match to.port() {
                    8001 => return Err(io::ErrorKind::ConnectionRefused.into()),
                    8002 => return Err(io::ErrorKind::HostUnreachable.into()),
                    8003 => std::future::pending::<()>().await,
                    8004 if to.ip().to_string() == PUBLIC => {
                        return Err(io::ErrorKind::ConnectionRefused.into())
                    }
                    _ => {}
                }
                self.net.open.fetch_add(1, Ordering::SeqCst);
                Ok(Socket(self.net.clone()))
            })
        }
    }
    impl Dialer for TestDialer {
        type Socket = Socket;
        fn dial_tcp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
            self.dial(StreamKind::Tcp, to)
        }
        fn udp(&self) -> bool {
            self.udp
        }
        fn dial_udp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
            self.dial(StreamKind::Udp, to)
        }
    }

    fn policy(extra: Value) -> RelayPolicy {
        let mut doc =
            json!({ "version": 1, "allowedOrigins": [ORIGIN], "ports": [80, 443, "8000-8100"] });
        for (k, v) in extra.as_object().unwrap() {
            doc[k] = v.clone();
        }
        parse_relay_policy_value(&doc).expect("a valid policy")
    }

    fn guard_with(p: RelayPolicy, udp: bool) -> (RelayGuard<TestDialer>, Arc<Net>) {
        let net = Arc::new(Net::default());
        let table: [(&str, &[&[&str]]); 11] = [
            ("public.test", &[&[PUBLIC]]),
            ("also-public.test", &[&[PUBLIC]]),
            ("other-public.test", &[&[PUBLIC_2]]),
            ("two.test", &[&[PUBLIC, PUBLIC_2]]),
            ("private.test", &[&["10.0.0.5"]]),
            ("metadata.test", &[&["169.254.169.254"]]),
            ("mapped.test", &[&["::ffff:127.0.0.1"]]),
            ("nat64.test", &[&["64:ff9b::a00:1"]]),
            ("mixed.test", &[&[PUBLIC, "10.0.0.9"]]),
            ("rebind.test", &[&[PUBLIC], &["127.0.0.1"]]),
            ("empty.test", &[&[]]),
        ];
        for (name, answers) in table {
            let answers = answers
                .iter()
                .map(|a| a.iter().map(|ip| ip.parse().unwrap()).collect())
                .collect();
            net.names.lock().unwrap().insert(name.into(), answers);
        }
        let clock = net.clone();
        let guard = RelayGuard::with_options(
            p,
            TestResolver(net.clone()),
            TestDialer {
                net: net.clone(),
                udp,
            },
            Duration::from_millis(80),
            move || Duration::from_millis(clock.clock_ms.load(Ordering::SeqCst)),
        );
        (guard, net)
    }

    fn guard(extra: Value) -> (RelayGuard<TestDialer>, Arc<Net>) {
        guard_with(policy(extra), true)
    }

    fn page() -> Client {
        Client::Origin {
            origin: ORIGIN.into(),
            remote_address: None,
        }
    }

    async fn reason(c: &Connection<TestDialer>, host: &str, port: u16) -> StreamRefusal {
        c.open_stream(StreamKind::Tcp, host, port)
            .await
            .expect_err(host)
            .reason
    }

    #[test]
    fn who_is_admitted() {
        let fp = "a1".repeat(32);
        let (g, _) = guard(json!({ "allowedKeys": [fp] }));
        let origin = |o: &str| Client::Origin {
            origin: o.into(),
            remote_address: None,
        };
        let key = |k: &str| Client::Key {
            fingerprint: k.into(),
        };
        assert_eq!(g.admit(&page()), Ok(()));
        assert_eq!(g.admit(&key(&fp)), Ok(()));
        for o in ["https://other.example", "null", "", "https://app.example/"] {
            assert_eq!(g.admit(&origin(o)), Err(AdmitRefusal::Origin), "{o:?}");
        }
        assert_eq!(g.admit(&key(&"b2".repeat(32))), Err(AdmitRefusal::Key));
        assert_eq!(g.admit(&key("not a key")), Err(AdmitRefusal::UnknownClient));
        assert_eq!(
            g.admit(&origin(&fp)),
            Err(AdmitRefusal::Origin),
            "a key is no origin"
        );

        let (none, _) = guard_with(RelayPolicy::refuse_all("no file"), true);
        assert_eq!(none.connect(page()).err(), Some(AdmitRefusal::NoPolicy));
        assert_eq!(none.counters().refused["no-policy"], 1);
        assert!(!none.udp_available());
    }

    #[tokio::test]
    async fn each_refusal_has_its_reason_and_the_earliest_check_wins() {
        let (g, net) = guard(
            json!({ "udp": false, "destinations": ["*.test.example:*", "private.test:443", "10.0.0.5:443", "broken.test:*", "empty.test:*", "nowhere.test:*"] }),
        );
        let c = g.connect(page()).unwrap();
        // every later rule would refuse these too
        let udp = c.open_stream(StreamKind::Udp, "127.1", 25).await;
        assert_eq!(udp.unwrap_err().reason, StreamRefusal::UdpOff);
        assert_eq!(reason(&c, "127.1", 25).await, StreamRefusal::MailPort);
        assert_eq!(reason(&c, "127.1", 22).await, StreamRefusal::Port);
        assert_eq!(reason(&c, "127.1", 0).await, StreamRefusal::Port);
        assert_eq!(reason(&c, "127.1", 443).await, StreamRefusal::InvalidHost);
        assert_eq!(
            reason(&c, "metadata.test", 443).await,
            StreamRefusal::Destination
        );
        assert!(net.lookups.lock().unwrap().is_empty(), "none cost a lookup");
        assert_eq!(
            reason(&c, "private.test", 443).await,
            StreamRefusal::Address
        );
        assert_eq!(reason(&c, "10.0.0.5", 443).await, StreamRefusal::Address);
        assert_eq!(
            reason(&c, "nowhere.test", 443).await,
            StreamRefusal::NameNotFound
        );
        assert_eq!(
            reason(&c, "empty.test", 443).await,
            StreamRefusal::NameNotFound
        );
        assert_eq!(
            reason(&c, "broken.test", 443).await,
            StreamRefusal::LookupFailed
        );
        assert!(net.dials.lock().unwrap().is_empty(), "none cost a dial");
        let n = g.counters();
        assert_eq!(n.refused["port-refused"], 2);
        assert_eq!(n.refused["address-refused"], 2);
        assert_eq!(n.per_client["origin https://app.example"].refused, 11);
        assert_eq!((n.streams_open, n.streams_opening), (0, 0));
    }

    #[tokio::test]
    async fn every_answer_must_be_public_and_the_checked_address_is_dialled_once_resolved() {
        let (g, net) = guard(json!({}));
        let c = g.connect(page()).unwrap();
        for name in [
            "private.test",
            "metadata.test",
            "mapped.test",
            "nat64.test",
            "mixed.test",
        ] {
            assert_eq!(
                reason(&c, name, 443).await,
                StreamRefusal::Address,
                "{name}"
            );
        }
        let e = c
            .open_stream(StreamKind::Tcp, "mixed.test", 443)
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "address-refused: 10.0.0.9 (private)");
        assert_eq!(e.close_code(), 0x48);
        for literal in ["127.0.0.1", "[::1]", "::ffff:10.0.0.1", "169.254.169.254"] {
            assert_eq!(reason(&c, literal, 443).await, StreamRefusal::Address);
        }
        assert!(net.dials.lock().unwrap().is_empty());

        net.lookups.lock().unwrap().clear();
        let s = c
            .open_stream(StreamKind::Tcp, "Rebind.Test.", 443)
            .await
            .unwrap();
        assert_eq!(
            (s.host.as_str(), s.address.to_string().as_str()),
            ("rebind.test", PUBLIC)
        );
        assert_eq!(*net.lookups.lock().unwrap(), ["rebind.test"], "asked once");
        assert_eq!(
            *net.dials.lock().unwrap(),
            [(StreamKind::Tcp, format!("{PUBLIC}:443").parse().unwrap())]
        );
        assert_eq!(
            reason(&c, "rebind.test", 443).await,
            StreamRefusal::Address,
            "the next stream asks again"
        );
    }

    #[tokio::test]
    async fn dials_fail_with_their_own_reason_and_the_next_answer_is_tried() {
        let (g, net) = guard(json!({}));
        let c = g.connect(page()).unwrap();
        let cases = [
            (8001, StreamRefusal::ConnectRefused, 0x44),
            (8002, StreamRefusal::Unreachable, 0x42),
            (8003, StreamRefusal::Timeout, 0x43),
        ];
        for (port, want, code) in cases {
            let e = c
                .open_stream(StreamKind::Tcp, "public.test", port)
                .await
                .unwrap_err();
            assert_eq!((e.reason, e.close_code()), (want, code));
        }
        assert_eq!(reason(&c, "slow.test", 443).await, StreamRefusal::Timeout);
        net.dials.lock().unwrap().clear();
        let s = c
            .open_stream(StreamKind::Tcp, "two.test", 8004)
            .await
            .unwrap();
        assert_eq!(s.address.to_string(), PUBLIC_2);
        assert_eq!(net.dials.lock().unwrap().len(), 2);
        assert_eq!(
            g.inner.state().hosts_of.len(),
            1,
            "a failed address is not held"
        );
    }

    #[tokio::test]
    async fn udp_needs_the_policy_and_a_dialler() {
        for (allowed, dialler) in [(true, true), (true, false), (false, true)] {
            let (g, net) = guard_with(policy(json!({ "udp": allowed })), dialler);
            let c = g.connect(page()).unwrap();
            let r = c.open_stream(StreamKind::Udp, "public.test", 443).await;
            assert_eq!(g.udp_available(), allowed && dialler);
            match r {
                Ok(_) => {
                    assert!(allowed && dialler);
                    assert_eq!(net.dials.lock().unwrap()[0].0, StreamKind::Udp);
                    assert_eq!(g.counters().streams_udp, 1);
                }
                Err(e) => {
                    assert!(!(allowed && dialler));
                    assert_eq!(e.reason, StreamRefusal::UdpOff);
                }
            }
        }
    }

    #[tokio::test]
    async fn the_stream_caps_hold_and_a_dropped_stream_gives_its_place_back() {
        let caps = json!({ "caps": { "streamsPerConnection": 2, "perClient": 3, "total": 4 } });
        let (g, net) = guard(caps);
        let who = |a: &str| Client::Origin {
            origin: ORIGIN.into(),
            remote_address: Some(a.into()),
        };
        let (a, b, other) = (
            g.connect(who("1")).unwrap(),
            g.connect(who("1")).unwrap(),
            g.connect(who("2")).unwrap(),
        );
        let first = a
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        let _second = a
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert_eq!(
            a.open_stream(StreamKind::Tcp, "public.test", 443)
                .await
                .unwrap_err()
                .reason,
            StreamRefusal::CapPerConnection
        );
        let _third = b
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert_eq!(
            b.open_stream(StreamKind::Tcp, "public.test", 443)
                .await
                .unwrap_err()
                .reason,
            StreamRefusal::CapPerClient
        );
        let _fourth = other
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert_eq!(
            other
                .open_stream(StreamKind::Tcp, "public.test", 443)
                .await
                .unwrap_err()
                .reason,
            StreamRefusal::CapTotal
        );
        assert_eq!(g.counters().clients, 2);
        drop(first);
        assert_eq!(net.open.load(Ordering::SeqCst), 3, "its socket is closed");
        let _again = a
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        drop(a);
        assert_eq!(g.counters().streams_open, 2, "a's streams went with it");
        assert_eq!(g.counters().connections, 2);
    }

    #[tokio::test]
    async fn streams_opening_at_once_cannot_pass_a_cap_together() {
        let (g, _) = guard(json!({ "caps": { "streamsPerConnection": 2 } }));
        let c = g.connect(page()).unwrap();
        let open = || c.open_stream(StreamKind::Tcp, "public.test", 443);
        let (x, y, z, w) = tokio::join!(open(), open(), open(), open());
        let ok = [&x, &y, &z, &w].iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, 2);
        assert_eq!(g.counters().refused["cap-per-connection"], 2);
    }

    #[tokio::test]
    async fn per_host_counts_the_address_that_is_dialled() {
        let (g, _) = guard(json!({ "caps": { "perHost": 1 } }));
        let c = g.connect(page()).unwrap();
        let _one = c
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert_eq!(
            reason(&c, "also-public.test", 443).await,
            StreamRefusal::CapPerHost
        );
        assert_eq!(reason(&c, PUBLIC, 80).await, StreamRefusal::CapPerHost);
        let two = c
            .open_stream(StreamKind::Tcp, "two.test", 443)
            .await
            .unwrap();
        assert_eq!(two.address.to_string(), PUBLIC_2, "the answer with room");
        assert_eq!(
            g.counters().streams_opening,
            0,
            "nothing is left reserved by the refusals"
        );
    }

    #[tokio::test]
    async fn per_host_counts_an_address_however_it_is_written() {
        let v6 = "2606:4700::1111";
        for (first, others) in [
            (
                v6,
                vec![
                    "2606:4700:0:0:0:0:0:1111",
                    "[2606:4700::0:1111]",
                    "2606:4700::0.0.17.17",
                ],
            ),
            (
                PUBLIC,
                vec![
                    "::ffff:93.184.216.34",
                    "::FFFF:5db8:d822",
                    "[0:0:0:0:0:ffff:5db8:d822]",
                    "64:ff9b::5db8:d822",
                    "2002:5db8:d822::1",
                    "2002:5db8:d822:1::2",
                ],
            ),
        ] {
            let (g, net) = guard(json!({ "caps": { "perHost": 1 } }));
            let c = g.connect(page()).unwrap();
            for other in others {
                let ip: IpAddr = other.trim_matches(['[', ']']).parse().unwrap();
                net.names
                    .lock()
                    .unwrap()
                    .insert("other.test".into(), vec![vec![ip]]);
                let one = c.open_stream(StreamKind::Tcp, first, 443).await.unwrap();
                assert_eq!(reason(&c, other, 443).await, StreamRefusal::CapPerHost);
                assert_eq!(
                    reason(&c, "other.test", 443).await,
                    StreamRefusal::CapPerHost,
                    "{other}"
                );
                drop(one);
                let two = c.open_stream(StreamKind::Tcp, other, 443).await.unwrap();
                assert_eq!(reason(&c, first, 443).await, StreamRefusal::CapPerHost);
                drop(two);
            }
            for apart in ["2606:4700::1112", PUBLIC_2, "2606:4700::5db8:d822"] {
                assert!(c.open_stream(StreamKind::Tcp, apart, 443).await.is_ok());
            }
        }
    }

    #[tokio::test]
    async fn a_client_is_one_client_however_its_address_is_written() {
        let (g, _) = guard(json!({ "caps": { "perClient": 1 } }));
        let from = |a: &str| Client::Origin {
            origin: ORIGIN.into(),
            remote_address: Some(a.into()),
        };
        let a = g.connect(from("127.0.0.1")).unwrap();
        let b = g.connect(from("::ffff:127.0.0.1")).unwrap();
        let _one = a
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert_eq!(
            reason(&b, "other-public.test", 443).await,
            StreamRefusal::CapPerClient
        );
        assert_eq!(g.counters().clients, 1);
        for same in [
            "2001:DB8::1",
            "2001:db8:0:0:0:0:0:1",
            "[2001:db8::1]",
            "2001:db8::1%eth0",
        ] {
            assert_eq!(from(same).key(), from("2001:db8::1").key(), "{same}");
        }
        assert_eq!(from("Host.Example.").key(), from("host.example").key());
        assert_ne!(from("127.0.0.2").key(), from("127.0.0.1").key());
        assert_eq!(from(" ").key(), page().key());
    }

    #[tokio::test]
    async fn lookups_that_nobody_waits_for_are_bounded_until_they_settle() {
        struct Asked(Arc<tokio::sync::Semaphore>, Arc<AtomicUsize>);
        impl Resolver for Asked {
            fn lookup<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
                self.1.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    self.0.acquire().await.unwrap().forget();
                    self.1.fetch_sub(1, Ordering::SeqCst);
                    Ok(vec![PUBLIC.parse().unwrap()])
                })
            }
        }
        let (answer, running) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::<AtomicUsize>::default(),
        );
        let g = RelayGuard::new(
            policy(json!({ "caps": { "perClient": 3 } })),
            Asked(answer.clone(), running.clone()),
            TestDialer {
                net: Arc::default(),
                udp: false,
            },
        );
        let c = g.connect(page()).unwrap();
        let mut refusals = 0;
        for _ in 0..20 {
            let opening = c.open_stream(StreamKind::Tcp, "public.test", 443);
            match tokio::time::timeout(Duration::from_millis(5), opening).await {
                Err(_) => {} // closed while it was looked up
                Ok(Err(e)) => {
                    assert_eq!(e.reason, StreamRefusal::CapPerClient);
                    refusals += 1;
                }
                Ok(Ok(_)) => panic!("no answer was given"),
            }
        }
        assert_eq!((running.load(Ordering::SeqCst), refusals), (6, 14));
        let other = Client::Origin {
            origin: ORIGIN.into(),
            remote_address: Some("192.0.2.1".into()),
        };
        let other = g.connect(other).unwrap();
        answer.add_permits(7);
        let opened = other.open_stream(StreamKind::Tcp, "public.test", 443);
        assert!(opened.await.is_ok(), "another client has its own");
        while running.load(Ordering::SeqCst) > 0 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        assert!(g.inner.state().lingering.is_empty());
    }

    #[tokio::test]
    async fn a_dropped_open_gives_back_what_it_reserved() {
        let (g, _) = guard(json!({ "caps": { "streamsPerConnection": 1, "perHost": 1 } }));
        let c = g.connect(page()).unwrap();
        let opening = c.open_stream(StreamKind::Tcp, "public.test", 8003);
        let short = tokio::time::timeout(Duration::from_millis(20), opening).await;
        assert!(short.is_err(), "still dialling when it was dropped");
        assert_eq!(g.counters().streams_opening, 0);
        assert!(g.inner.state().hosts_of.is_empty());
        c.open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn account_counts_both_directions_and_ends_the_connection_past_the_cap() {
        let (g, _) = guard(json!({ "caps": { "bytesPerConnection": 100 } }));
        let c = g.connect(page()).unwrap();
        let a = c
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        let b = c
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert!(a.account(Direction::Up, 60));
        assert!(b.account(Direction::Down, 40), "exactly the cap");
        assert!(!b.account(Direction::Down, 1), "one more");
        assert_eq!(c.ended().await, EndReason::CapBytesPerConnection);
        assert_eq!(a.ended().await.stream_close_code(), 0x49);
        assert_eq!(b.end_reason(), Some(EndReason::CapBytesPerConnection));
        assert!(!a.account(Direction::Up, 1), "the stream is over");
        assert_eq!(reason(&c, "public.test", 443).await, StreamRefusal::Killed);
        let n = g.counters();
        assert_eq!((n.bytes_up, n.bytes_down), (60, 40));
        assert_eq!((n.connections, n.streams_open), (0, 0));
        assert_eq!(n.connections_ended["cap-bytes-per-connection"], 1);
        assert_eq!(n.streams_ended["cap-bytes-per-connection"], 2);
        assert_eq!(n.per_client["origin https://app.example"].streams, 0);
    }

    #[tokio::test]
    async fn the_idle_cut_takes_the_stream_and_later_the_empty_connection() {
        let (g, net) = guard(json!({ "caps": { "idleTimeout": 5 } }));
        assert_eq!(g.sweep_every(), Duration::from_secs(1));
        let at = |ms: u64| {
            net.clock_ms.store(ms, Ordering::SeqCst);
            g.sweep();
        };
        let c = g.connect(page()).unwrap();
        let s = c
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        at(4_000);
        assert_eq!(s.end_reason(), None);
        assert!(s.account(Direction::Down, 1), "it moved");
        at(8_999);
        assert_eq!(s.end_reason(), None);
        s.touch();
        at(13_998);
        assert_eq!(s.end_reason(), None);
        at(13_999);
        assert_eq!(s.ended().await, EndReason::Idle);
        assert_eq!(EndReason::Idle.stream_close_code(), 0x47);
        assert_eq!(c.end_reason(), None, "the connection outlives its stream");
        at(18_998);
        c.frame();
        at(23_997);
        assert_eq!(c.end_reason(), None);
        at(23_998);
        assert_eq!(c.ended().await.websocket_close_code(), 1000);
    }

    #[tokio::test]
    async fn the_kill_switch_ends_everything_also_what_is_being_dialled() {
        let (g, net) = guard(json!({}));
        let c = g.connect(page()).unwrap();
        let s = c
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        let killer = g.clone();
        let (opening, ()) = tokio::join!(
            c.open_stream(StreamKind::Tcp, "public.test", 443),
            async move { killer.kill() }
        );
        assert_eq!(opening.unwrap_err().reason, StreamRefusal::Killed);
        assert_eq!(s.ended().await, EndReason::Killed);
        assert_eq!(c.ended().await.websocket_close_code(), 1001);
        assert_eq!(g.connect(page()).err(), Some(AdmitRefusal::Killed));
        assert!(!g.replace_policy(RelayPolicy::refuse_all("x")));
        assert!(g.replace_policy(policy(json!({}))), "a policy is taken");
        assert_eq!(
            g.connect(page()).err(),
            Some(AdmitRefusal::Killed),
            "and undoes nothing"
        );
        drop(s);
        assert_eq!(net.open.load(Ordering::SeqCst), 0);
        assert_eq!(g.counters().streams_opening, 0);
    }

    #[tokio::test]
    async fn a_new_policy_is_for_new_streams_and_none_ends_what_is_open() {
        let (g, _) = guard(json!({}));
        let c = g.connect(page()).unwrap();
        let s = c
            .open_stream(StreamKind::Tcp, "public.test", 443)
            .await
            .unwrap();
        assert!(g.replace_policy(policy(json!({ "ports": [80] }))));
        assert_eq!(s.end_reason(), None);
        assert_eq!(reason(&c, "public.test", 443).await, StreamRefusal::Port);
        assert!(!g.replace_policy(RelayPolicy::refuse_all("the file is gone")));
        assert_eq!(s.ended().await.stream_close_code(), 0x48);
        assert_eq!(c.ended().await, EndReason::PolicyInvalid);
        assert_eq!(g.connect(page()).err(), Some(AdmitRefusal::NoPolicy));
        assert!(g.replace_policy(policy(json!({}))));
        assert!(g.connect(page()).is_ok(), "a good reload serves again");
    }

    #[test]
    fn the_counters_of_clients_are_bounded() {
        let (g, _) = guard(json!({}));
        let client = |n: usize| Client::Origin {
            origin: ORIGIN.into(),
            remote_address: Some(n.to_string()),
        };
        let held = g.connect(client(0)).unwrap();
        for n in 1..=PER_CLIENT_TRACKED + 5 {
            drop(g.connect(client(n)).unwrap());
        }
        let n = g.counters();
        assert_eq!(n.per_client.len(), PER_CLIENT_TRACKED);
        assert!(n.per_client.contains_key("origin https://app.example 0"));
        assert!(!n.per_client.contains_key("origin https://app.example 1"));
        drop(held);
    }

    #[test]
    fn hosts_in_their_canonical_spelling_only() {
        let text = |h: &str| normalize_host(h).map(|n| n.text);
        assert_eq!(text("Example.COM."), Some("example.com".into()));
        assert_eq!(text(" a_b.example "), Some("a_b.example".into()));
        assert_eq!(text("93.184.216.34"), Some(PUBLIC.into()));
        assert_eq!(text("[2606:4700::1111]"), Some("2606:4700::1111".into()));
        assert_eq!(text("2606:4700::ABCD"), Some("2606:4700::abcd".into()));
        assert_eq!(
            text("[2606:4700:0:0::0:1111]"),
            Some("2606:4700::1111".into())
        );
        assert_eq!(text("::ffff:93.184.216.34"), Some(PUBLIC.into()));
        assert_eq!(text("[::ffff:5DB8:d822]"), Some(PUBLIC.into()));
        assert_eq!(
            text("64:ff9b::93.184.216.34"),
            Some("64:ff9b::5db8:d822".into())
        );
        for bad in [
            "",
            ".",
            "127.1",
            "0x7f.1",
            "017.0.0.1",
            "2130706433",
            "1.2.3.4.5",
            "a..b",
            "-a.test",
            "a-.test",
            "a b.test",
            "a/b",
            "a.test:80",
            "[127.0.0.1]",
            "[::1",
            "fe80::1%eth0",
            "b\u{fc}cher.test",
            "x.0xff",
        ] {
            assert_eq!(text(bad), None, "{bad:?}");
        }
        assert_eq!(text(&format!("{}.test", "a".repeat(64))), None);
    }

    /// The names and the CLOSE reasons are the Node guard's: read from its source, so a reason added
    /// there without one here fails.
    #[test]
    fn the_reasons_are_those_of_the_node_guard() {
        let js = include_str!("../../../src/wisp/guard.mjs");
        let block = |start: &str, end: &str| {
            let from = js.find(start).expect(start) + start.len();
            js[from..].split(end).next().unwrap().to_string()
        };
        let names = |text: &str| -> Vec<String> {
            text.split(',')
                .map(|n| n.trim().trim_matches('\'').to_string())
                .filter(|n| !n.is_empty())
                .collect()
        };
        assert_eq!(
            names(&block("ADMIT_REFUSALS = Object.freeze([", "]")),
            AdmitRefusal::ALL.map(AdmitRefusal::as_str)
        );
        assert_eq!(
            names(&block("END_REASONS = Object.freeze([", "]")),
            EndReason::ALL.map(EndReason::as_str)
        );
        let code = |name: &str| match name {
            "unknown" => close_reason::UNKNOWN,
            "unreachable" => close_reason::UNREACHABLE,
            "invalidInfo" => close_reason::INVALID_INFO,
            "noResponse" => close_reason::NO_RESPONSE,
            "connRefused" => close_reason::CONN_REFUSED,
            "hostBlocked" => close_reason::HOST_BLOCKED,
            "throttled" => close_reason::THROTTLED,
            other => panic!("a CLOSE reason nobody mapped: {other}"),
        };
        let theirs: Vec<(String, u8)> = block("STREAM_REFUSALS = Object.freeze({", "});")
            .lines()
            .filter_map(|l| l.split_once(": WISP_CLOSE."))
            .map(|(name, rest)| {
                let close = rest.split(',').next().unwrap();
                (name.trim().trim_matches('\'').to_string(), code(close))
            })
            // an embedder's rule, its own count and an AbortSignal, which this guard does not have (module docs)
            .filter(|(name, _)| {
                !["not-authorized", "not-reserved", "aborted"].contains(&name.as_str())
            })
            .collect();
        let ours = StreamRefusal::ALL.map(|r| (r.as_str().to_string(), r.close_code()));
        assert_eq!(theirs, ours);
    }
}
