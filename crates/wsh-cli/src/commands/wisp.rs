//! `wsh wisp --policy FILE` (#368): a Wisp relay on this computer's loopback, for the web pages a policy names. The Rust twin of
//! `wsh-wisp` (`spec/wisp-relay.md`): the same policy file, the same refusals, close reasons and counters, the same lines on start.
//!
//! Every decision about a client or a stream is `wsh_core::relay_guard`'s, the protocol is `wsh_core::wisp_session`'s. Here are the
//! listener (loopback only, checked before and after binding), the HTTP answers, and the signals.
//!
//! Exit status: 0 stopped by a signal, 2 it could not start.

use std::convert::Infallible;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use hyper::body::Incoming as Body;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Map, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;
use wsh_core::gateway::address_class::{classify_address, AddressClass};
use wsh_core::relay_guard::{
    AdmitRefusal, Client, Counters, Dialer, RelayGuard, Resolver, StreamRefusal, SystemResolver,
};
use wsh_core::relay_policy::load_relay_policy;
use wsh_core::wisp_session::{
    Broken, Event, Incoming, Outgoing, SessionOptions, Socket, SystemDialer, Target, Version,
    WispServer,
};

/// The lookup and the connects of one stream, together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest message, either way.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// How long a client may take to send its request, and to answer a close.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long the kill switch waits for the last frames to go out. Every destination is cut before that.
const FAREWELL: Duration = Duration::from_millis(500);

/// What the command was asked to do.
#[derive(Debug, Clone, clap::Args)]
pub struct Options {
    /// The relay policy, a JSON file (spec/relay-policy.md). Without it, or when it is missing or invalid, the relay refuses everything and does not start
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// A loopback address to listen on; ::1 and localhost also work, nothing else
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1")]
    pub host: String,
    /// The port to listen on; 0 is one that the system picks, printed on start
    // The same id as the option of `wsh` for the port of a server, so it takes the place of that one here.
    #[arg(short, long, value_name = "N", default_value_t = 0)]
    pub port: u16,
    /// The WebSocket path
    #[arg(long, value_name = "P", default_value = "/wisp/")]
    pub path: String,
    /// Do not print each refusal and cut on stderr
    #[arg(long)]
    pub quiet: bool,
}

fn note(line: &str) {
    say!("wsh wisp: {line}");
}

/// The address to listen on; anything that is not loopback is refused here, before a socket exists.
fn listen_address(host: &str, port: u16) -> Result<SocketAddr, String> {
    let ip = match host {
        "localhost" => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        _ => host.trim_matches(['[', ']']).parse().ok(),
    };
    ip.filter(|ip| classify_address(*ip) == AddressClass::Loopback)
        .map(|ip| SocketAddr::new(ip, port))
        .ok_or_else(|| {
            format!(
                "--host must be a loopback address (127.0.0.1, ::1 or localhost), not {host:?}: this relay never listens beyond \
                 this computer"
            )
        })
}

/// The refusals as the Node relay names them (`REFUSAL_REASONS` of `@johnhenry/wsh/wisp`). `None`: not a rule, the destination
/// could not be reached.
fn stream_reason(why: StreamRefusal) -> Option<&'static str> {
    use StreamRefusal::*;
    Some(match why {
        Killed => "killed",
        NoPolicy => "policy",
        UdpOff => "udp",
        MailPort => "mail-port",
        Port => "port",
        InvalidHost => "invalid-host",
        Destination => "destination",
        CapPerConnection => "streams-per-connection",
        CapPerClient => "per-client",
        CapTotal => "total",
        CapPerHost => "per-host",
        Address => "address",
        _ => return None,
    })
}

fn admit_reason(why: AdmitRefusal) -> &'static str {
    match why {
        AdmitRefusal::Killed => "killed",
        AdmitRefusal::NoPolicy => "policy",
        _ => "origin",
    }
}

fn cut_reason(why: &str) -> &str {
    match why {
        "cap-bytes-per-connection" => "bytes-per-connection",
        other => other,
    }
}

/// The counters in the shape of `wsh-wisp`'s, with the guard's own beside them.
fn counters(c: &Counters, bad_path: u64) -> Value {
    let mut refused = Map::new();
    let mut failed = 0;
    let names = StreamRefusal::ALL
        .map(|r| (r.as_str(), stream_reason(r)))
        .into_iter()
        .chain(AdmitRefusal::ALL.map(|r| (r.as_str(), Some(admit_reason(r)))));
    let mut seen = Vec::new();
    for (of_guard, name) in names {
        if seen.contains(&of_guard) {
            continue; // `killed` and `no-policy` are in both lists
        }
        seen.push(of_guard);
        let n = c.refused.get(of_guard).copied().unwrap_or(0);
        match name {
            None => failed += n,
            Some(name) => {
                let before = refused.get(name).and_then(Value::as_u64).unwrap_or(0);
                refused.insert(name.to_string(), (before + n).into());
            }
        }
    }
    refused.insert("path".to_string(), bad_path.into());
    let ended = |of: &std::collections::BTreeMap<&'static str, u64>, why: &str| {
        of.get(why).copied().unwrap_or(0)
    };
    let connections = |why| ended(&c.connections_ended, why);
    json!({
        "connections": c.connections,
        "streams": c.streams_open,
        "streamsOpened": c.streams_opened,
        "bytesUp": c.bytes_up,
        "bytesDown": c.bytes_down,
        "failed": failed,
        "refused": refused,
        "cut": {
            "idle": connections("idle") + ended(&c.streams_ended, "idle"),
            "bytes-per-connection": connections("cap-bytes-per-connection"),
            "killed": connections("killed"),
            "policy-invalid": connections("policy-invalid"),
        },
        "killed": c.killed,
        "guard": {
            "clients": c.clients,
            "connectionsOpened": c.connections_opened,
            "streams": {
                "opening": c.streams_opening,
                "tcp": c.streams_tcp,
                "udp": c.streams_udp,
                "tcpOpened": c.streams_tcp_opened,
                "udpOpened": c.streams_udp_opened,
            },
            "refused": c.refused,
            "ended": { "streams": c.streams_ended, "connections": c.connections_ended },
            "perClient": c.per_client.iter().map(|(k, v)| (k.clone(), json!({
                "connections": v.connections,
                "streams": v.streams,
                "bytesUp": v.bytes_up,
                "bytesDown": v.bytes_down,
                "refused": v.refused,
            }))).collect::<Map<_, _>>(),
        },
    })
}

/// What a page wrote, for a line of the log: every control character escaped, and no longer than a host name can be.
fn shown(text: &str) -> String {
    const MOST: usize = 253;
    match text.char_indices().nth(MOST) {
        None => text.escape_debug().to_string(),
        Some((at, _)) => format!("{}... ({} bytes)", text[..at].escape_debug(), text.len()),
    }
}

/// The lines of refusals and cuts.
fn log(event: Event<'_>) {
    let from = |c: &Client| match c {
        Client::Origin { origin, .. } => format!(" from {origin}"),
        Client::Key { .. } => String::new(),
    };
    let place = |t: &Target| {
        let kind = format!("{:?}", t.kind).to_lowercase();
        format!(" {kind} {}:{}", shown(&t.host), t.port)
    };
    match event {
        Event::Refused(client, target, why) => {
            if let Some(reason) = stream_reason(why.reason) {
                let more = why
                    .detail
                    .as_ref()
                    .map_or(String::new(), |d| format!(": {d}"));
                note(&format!(
                    "refused ({reason}){}{}{more}",
                    from(client),
                    place(target)
                ));
            }
        }
        Event::StreamCut(client, target, why) => note(&format!(
            "cut ({}){}{}",
            cut_reason(why.as_str()),
            from(client),
            place(target)
        )),
        Event::ConnectionCut(client, why) => note(&format!(
            "cut ({}){}",
            cut_reason(why.as_str()),
            from(client)
        )),
        _ => {}
    }
}

// ── one connection ───────────────────────────────────────────────────

type WebSocket = WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>;

struct FromPage(SplitStream<WebSocket>);

impl Incoming for FromPage {
    async fn next(&mut self) -> Result<Option<Vec<u8>>, Broken> {
        loop {
            return match self.0.next().await {
                Some(Ok(Message::Binary(b))) => Ok(Some(b)),
                Some(Ok(Message::Text(_))) => Err((1003, "text message")),
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Err(WsError::Capacity(_))) => Err((1009, "message too large")),
                Some(Ok(Message::Close(_)) | Err(_)) | None => Ok(None),
            };
        }
    }
}

struct ToPage(SplitSink<WebSocket, Message>);

impl Outgoing for ToPage {
    async fn send(&mut self, frame: Vec<u8>) -> io::Result<()> {
        let sent = self.0.send(Message::Binary(frame)).await;
        sent.map_err(io::Error::other)
    }

    async fn close(&mut self, code: u16, reason: &str) {
        let frame = CloseFrame {
            code: code.into(),
            reason: reason.to_string().into(),
        };
        let _ = self.0.send(Message::Close(Some(frame))).await;
    }
}

struct Relay<D: Dialer> {
    server: WispServer<D>,
    path: String,
    quiet: bool,
    bad_path: AtomicU64,
    sessions: AtomicUsize,
}

fn answer(status: StatusCode, text: &'static str) -> Response<String> {
    let mut r = Response::new(text.to_string());
    *r.status_mut() = status;
    let close = HeaderValue::from_static("close");
    r.headers_mut().insert(header::CONNECTION, close);
    r
}

/// The one value of a header; `None` without it, or with more than one.
fn only(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    let mut all = headers.get_all(name).iter();
    let one = all.next()?.to_str().ok();
    one.filter(|_| all.next().is_none())
}

fn lists(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    let mut all = headers.get_all(name).iter().filter_map(|v| v.to_str().ok());
    all.any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

impl<D: Dialer<Socket = Socket> + Sync + 'static> Relay<D> {
    fn refused(&self, reason: &str, origin: Option<&str>) {
        if !self.quiet {
            let from = origin.map_or(String::new(), |o| format!(" from {}", shown(o)));
            note(&format!("refused ({reason}){from}"));
        }
    }

    /// Answer one request: the upgrade of a page that is admitted, or why not. A refused origin never gets to send a Wisp frame.
    fn request(self: &Arc<Self>, peer: SocketAddr, mut req: Request<Body>) -> Response<String> {
        let headers = req.headers();
        if !lists(headers, header::UPGRADE, "websocket") {
            return answer(StatusCode::UPGRADE_REQUIRED, "Wisp over WebSocket only\n");
        }
        let origin = only(headers, header::ORIGIN).map(str::to_string);
        if req.uri().path() != self.path {
            self.bad_path.fetch_add(1, Ordering::Relaxed);
            self.refused("path", origin.as_deref());
            return answer(StatusCode::NOT_FOUND, "");
        }
        let guard = self.server.guard();
        let client = Client::Origin {
            origin: origin.clone().unwrap_or_default(),
            remote_address: Some(peer.ip().to_string()),
        };
        if guard.admit(&client).is_err() {
            if let Err(why) = guard.connect(client.clone()) {
                // counted now
                self.refused(admit_reason(why), origin.as_deref());
            }
            return match guard.killed() {
                true => answer(StatusCode::SERVICE_UNAVAILABLE, ""),
                false => answer(StatusCode::FORBIDDEN, ""),
            };
        }
        let key = only(headers, header::SEC_WEBSOCKET_KEY).filter(|k| k.len() == 24);
        let version = only(headers, header::SEC_WEBSOCKET_VERSION);
        let (Some(key), Some("13"), &hyper::Method::GET) = (key, version, req.method()) else {
            return answer(StatusCode::BAD_REQUEST, "");
        };
        let mut res = answer(StatusCode::SWITCHING_PROTOCOLS, "");
        let (to, accept) = (res.headers_mut(), derive_accept_key(key.as_bytes()));
        to.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        to.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let accept = HeaderValue::from_str(&accept).expect("base64");
        to.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
        // The rule of wisp-js: a client that names a subprotocol speaks version 2. A browser wants one of its own back.
        let offered = headers.get(header::SEC_WEBSOCKET_PROTOCOL);
        let speaks = match offered {
            Some(_) => Version::V2,
            None => Version::V1,
        };
        let first = offered.and_then(|v| v.to_str().ok()?.split(',').next());
        if let Some(Ok(p)) = first.map(|p| HeaderValue::from_str(p.trim())) {
            to.insert(header::SEC_WEBSOCKET_PROTOCOL, p);
        }
        let (relay, upgrade) = (self.clone(), hyper::upgrade::on(&mut req));
        tokio::spawn(async move {
            if let Ok(io) = upgrade.await {
                relay.session(client, speaks, TokioIo::new(io)).await;
            }
        });
        res
    }

    async fn session(
        &self,
        client: Client,
        version: Version,
        io: TokioIo<hyper::upgrade::Upgraded>,
    ) {
        let config = WebSocketConfig {
            max_message_size: Some(MAX_MESSAGE_BYTES),
            max_frame_size: Some(MAX_MESSAGE_BYTES),
            ..Default::default()
        };
        let ws = WebSocketStream::from_raw_socket(io, Role::Server, Some(config)).await;
        let (to, from) = ws.split();
        let (mut to, mut from) = (ToPage(to), FromPage(from));
        self.sessions.fetch_add(1, Ordering::SeqCst);
        let _ = self.server.serve(client, version, &mut from, &mut to).await;
        self.sessions.fetch_sub(1, Ordering::SeqCst);
        // What the client still sends is read until it closes: unread, it would reset the connection and the close code would be
        // lost. Read as bytes, because after a message that is too large the WebSocket gives no more.
        let _ = timeout(PATIENCE, async {
            while let Some(Ok(_)) = from.0.next().await {}
            let Ok(mut ws) = from.0.reunite(to.0) else {
                return;
            };
            let io = ws.get_mut();
            let _ = io.shutdown().await;
            let _ = tokio::io::copy(io, &mut tokio::io::sink()).await;
        })
        .await;
    }
}

/// Serve HTTP on one connection until it is upgraded or closed.
async fn connection<D: Dialer<Socket = Socket> + Sync + 'static>(
    relay: Arc<Relay<D>>,
    stream: TcpStream,
    peer: SocketAddr,
) {
    let _ = stream.set_nodelay(true);
    let service = hyper::service::service_fn(move |req| {
        let res = relay.request(peer, req);
        async move { Ok::<_, Infallible>(res) }
    });
    let served = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(PATIENCE)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    let _ = served.await;
}

// ── the command ──────────────────────────────────────────────────────

/// What the process is told: the name of a signal that stops the relay, or `None` for the one that prints the counters.
#[cfg(unix)]
fn signals() -> io::Result<mpsc::UnboundedReceiver<Option<&'static str>>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = mpsc::unbounded_channel();
    for (kind, name) in [
        (SignalKind::interrupt(), Some("SIGINT")),
        (SignalKind::terminate(), Some("SIGTERM")),
        (SignalKind::hangup(), Some("SIGHUP")),
        (SignalKind::user_defined2(), None),
    ] {
        let (mut signal, tx) = (signal(kind)?, tx.clone());
        tokio::spawn(async move {
            while signal.recv().await.is_some() {
                let _ = tx.send(name);
            }
        });
    }
    Ok(rx)
}

#[cfg(not(unix))]
fn signals() -> io::Result<mpsc::UnboundedReceiver<Option<&'static str>>> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            let _ = tx.send(Some("SIGINT"));
        }
    });
    Ok(rx)
}

/// Runs until it is stopped. Gives the exit status.
pub async fn run(opts: Options) -> i32 {
    relay(opts, SystemResolver, SystemDialer).await
}

/// With a network of its own, which the test relay (`examples/wisp_test_net.rs`) has; `wsh` has no other than the system's.
pub async fn relay<D: Dialer<Socket = Socket> + Sync + 'static>(
    opts: Options,
    resolver: impl Resolver + 'static,
    dialer: D,
) -> i32 {
    let failed = |why: &str| {
        note(why);
        2
    };
    let loaded = load_relay_policy(opts.policy.as_deref());
    if let Some(why) = &loaded.error {
        return failed(&format!("refusing everything, so not starting: {why}"));
    }
    let at = match listen_address(&opts.host, opts.port) {
        Ok(a) => a,
        Err(why) => return failed(&why),
    };
    if !(opts.path.starts_with('/') && opts.path.ends_with('/')) {
        return failed("--path must start and end with '/' (default /wisp/)");
    }
    // Before the first line: whoever reads that line may send a signal.
    let mut signals = match signals() {
        Ok(s) => s,
        Err(e) => return failed(&format!("could not start: {e}")),
    };
    let bound = TcpListener::bind(at).await;
    let (listener, local) = match bound.and_then(|l| l.local_addr().map(|a| (l, a))) {
        Ok(b) => b,
        Err(e) => return failed(&format!("could not start: cannot listen on {at}: {e}")),
    };
    if classify_address(local.ip()) != AddressClass::Loopback {
        return failed(&format!(
            "refusing to run: bound to {local}, which is not loopback"
        ));
    }

    let policy = loaded.policy;
    let url = format!("ws://{local}{}", opts.path);
    let source = loaded.source.map(|p| p.display().to_string());
    let who = match policy.allowed_origins() {
        [] => "no origin at all".to_string(),
        all => format!("the origins {}", all.join(", ")),
    };
    let mut lines = vec![format!(
        "wsh wisp {}: an OPEN Wisp relay for {who}, within this policy:",
        env!("CARGO_PKG_VERSION")
    )];
    let allowed = policy.describe(Some(&url), source.as_deref());
    lines.extend(allowed.iter().map(|l| format!("  {l}")));
    let told = if cfg!(unix) {
        "Ctrl-C or SIGTERM (the kill switch); SIGUSR2 prints the counters"
    } else {
        "Ctrl-C (the kill switch)"
    };
    lines.push(format!("  stop: {told}\n"));

    let start = Instant::now();
    let now = move || start.elapsed();
    let guard = RelayGuard::with_options(policy, resolver, dialer, CONNECT_TIMEOUT, now);
    let options = SessionOptions {
        max_message_bytes: MAX_MESSAGE_BYTES,
        ..Default::default()
    };
    let quiet = opts.quiet;
    let relay = Arc::new(Relay {
        server: WispServer::new(guard, options, move |e| {
            if !quiet {
                log(e)
            }
        }),
        path: opts.path,
        quiet,
        bad_path: AtomicU64::new(0),
        sessions: AtomicUsize::new(0),
    });
    // A closed stdout is no reason to stop.
    let _ = io::stdout().write_all(lines.join("\n").as_bytes());
    let _ = io::stdout().flush();

    let guard = relay.server.guard();
    let print_counters = || {
        let all = counters(&guard.counters(), relay.bad_path.load(Ordering::Relaxed));
        note(&format!("counters {all}"));
    };
    let mut idle = tokio::time::interval(guard.sweep_every());
    idle.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let signal = loop {
        tokio::select! {
            told = signals.recv() => match told {
                Some(None) => print_counters(),
                Some(Some(signal)) => break signal,
                None => break "no signals",
            },
            _ = idle.tick() => guard.sweep(),
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tokio::spawn(connection(relay.clone(), stream, peer));
                }
                // Out of descriptors, or a client that left at once: the relay goes on.
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
        }
    };
    guard.kill();
    drop(listener);
    let gone = async {
        while relay.sessions.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let _ = timeout(FAREWELL, gone).await;
    note(&format!("stopped ({signal}); every connection was cut"));
    print_counters();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_addresses_are_listened_on() {
        for (host, at) in [
            ("localhost", "127.0.0.1:7"),
            ("127.0.0.1", "127.0.0.1:7"),
            ("127.9.9.9", "127.9.9.9:7"),
            ("::1", "[::1]:7"),
            ("[::1]", "[::1]:7"),
        ] {
            assert_eq!(listen_address(host, 7).unwrap().to_string(), at);
        }
        for host in [
            "0.0.0.0",
            "::",
            "192.168.1.10",
            "10.0.0.1",
            "8.8.8.8",
            "example.com",
            "",
            "127.1",
        ] {
            let why = listen_address(host, 7).unwrap_err();
            assert!(why.contains("loopback"), "{host}");
        }
    }

    /// `REFUSAL_REASONS` and `CUT_REASONS` of the Node relay.
    #[test]
    fn the_counters_have_every_reason_of_the_node_relay() {
        let policy = wsh_core::relay_policy::RelayPolicy::refuse_all("test");
        let guard = RelayGuard::new(policy, SystemResolver, SystemDialer);
        let client = Client::Origin {
            origin: "https://a.example".into(),
            remote_address: None,
        };
        assert!(guard.connect(client).is_err());
        let all = counters(&guard.counters(), 3);
        let keys = |of: &str| {
            let mut keys: Vec<_> = all[of].as_object().unwrap().keys().cloned().collect();
            keys.sort();
            keys
        };
        assert_eq!(
            keys("refused"),
            [
                "address",
                "destination",
                "invalid-host",
                "killed",
                "mail-port",
                "origin",
                "path",
                "per-client",
                "per-host",
                "policy",
                "port",
                "streams-per-connection",
                "total",
                "udp"
            ]
        );
        assert_eq!(
            keys("cut"),
            ["bytes-per-connection", "idle", "killed", "policy-invalid"]
        );
        assert_eq!(all["refused"]["policy"], 1);
        assert_eq!(all["refused"]["path"], 3);
    }
}
