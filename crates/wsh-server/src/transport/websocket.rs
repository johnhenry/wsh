//! WebSocket listener using tokio-tungstenite.
//!
//! Provides a fallback transport for clients that cannot use WebTransport/QUIC.
//! Each WebSocket connection is wrapped in an adapter that provides multiplexed
//! stream semantics over the single WS connection.

use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, error, info, warn};
use wsh_core::{WshError, WshResult};

use super::{peer_address, Bind};

pub(crate) trait WsIo: AsyncRead + AsyncWrite + Unpin + Send {
    /// The TCP socket below, for its options.
    fn socket(&self) -> Option<socket2::SockRef<'_>> {
        None
    }
}
impl WsIo for tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    fn socket(&self) -> Option<socket2::SockRef<'_>> {
        Some(socket2::SockRef::from(self.get_ref().0))
    }
}
#[cfg(test)]
impl WsIo for tokio::io::DuplexStream {}

pub(crate) type BoxedWsIo = Box<dyn WsIo>;

/// A handle to an accepted WebSocket connection.
pub struct WebSocketConnection {
    /// The WebSocket stream (split into sink + stream in usage).
    pub ws_stream: WebSocketStream<BoxedWsIo>,
    /// Remote address.
    pub remote_addr: SocketAddr,
    /// When the TCP connection was accepted: the clock of the login deadline (wsh #248) starts here.
    pub accepted_at: tokio::time::Instant,
}

/// How long the connection of a host of the relay is silent before TCP asks whether it is still there, and how long it waits for each of the
/// [`HOST_PROBES`] answers. The system of the host answers, also while the host itself has much to do: only one that is gone is ended.
const HOST_SILENT: std::time::Duration = std::time::Duration::from_secs(300);
const HOST_PROBE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
const HOST_PROBES: u32 = 5;

impl WebSocketConnection {
    /// A host that registers is listed for as long as its connection is there: one that is lost without a word is noticed after about
    /// 10 minutes, not after the system's 2 hours (wsh #452).
    pub fn notice_its_loss_sooner(&self) {
        let socket = self.ws_stream.get_ref().socket();
        if let Some(Err(e)) = socket.as_deref().map(ask_sooner) {
            debug!(remote = %self.remote_addr, error = %e, "no shorter TCP keepalive");
        }
    }
}

fn ask_sooner(socket: &socket2::Socket) -> std::io::Result<()> {
    let times = socket2::TcpKeepalive::new()
        .with_time(HOST_SILENT)
        .with_interval(HOST_PROBE_EVERY);
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let times = times.with_retries(HOST_PROBES);
    socket.set_tcp_keepalive(&times)
}

/// A guest's outbound WISP tunnel connection (`/wisp/<fingerprint>`), #38
/// Phase 2. One of these is created per v86 guest that dials in with its
/// (patched) `wisp_network.js`.
pub struct WispGuestConnection {
    pub ws_stream: WebSocketStream<BoxedWsIo>,
    pub remote_addr: SocketAddr,
    pub fingerprint: String,
}

/// An external `wsh connect <fingerprint>` client requesting a reverse
/// bridge into a WISP-registered guest (`/wisp-connect/<fingerprint>`), #38
/// Phase 2. `local_port` is the guest-local TCP port to target (parsed from
/// `?port=N`; defaults to `wisp::DEFAULT_REVERSE_PORT` if absent/invalid).
pub struct WispConnectRequest {
    pub ws_stream: WebSocketStream<BoxedWsIo>,
    pub remote_addr: SocketAddr,
    pub fingerprint: String,
    pub local_port: u16,
}

/// The three kinds of WebSocket connection this listener can route to,
/// decided from the HTTP request path during the WS handshake.
enum Route {
    Wsh,
    WispGuest {
        fingerprint: String,
    },
    WispConnect {
        fingerprint: String,
        local_port: u16,
    },
}

/// Parse the request path into a [`Route`]. Anything not matching the WISP
/// prefixes falls back to the existing wsh Envelope/QMux protocol path,
/// preserving today's behavior (which ignores the path entirely) for
/// clients that don't send one of the new prefixes.
fn parse_route(path: &str) -> Route {
    if let Some(fp) = path.strip_prefix("/wisp/") {
        let fp = fp.split(['?', '/']).next().unwrap_or("").to_string();
        if !fp.is_empty() {
            return Route::WispGuest { fingerprint: fp };
        }
    } else if let Some(rest) = path.strip_prefix("/wisp-connect/") {
        let (fp_and_more, query) = match rest.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        let fp = fp_and_more.split('/').next().unwrap_or("").to_string();
        if !fp.is_empty() {
            let local_port = query
                .and_then(|q| {
                    q.split('&').find_map(|kv| {
                        let (k, v) = kv.split_once('=')?;
                        if k == "port" {
                            v.parse::<u16>().ok()
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or(crate::relay::wisp::DEFAULT_REVERSE_PORT);
            return Route::WispConnect {
                fingerprint: fp,
                local_port,
            };
        }
    }
    Route::Wsh
}

/// Receivers for all three routed connection kinds, produced by
/// [`start_listener`].
pub struct ListenerChannels {
    pub ws_rx: mpsc::Receiver<WebSocketConnection>,
    pub wisp_guest_rx: mpsc::Receiver<WispGuestConnection>,
    pub wisp_connect_rx: mpsc::Receiver<WispConnectRequest>,
}

/// Run a handshake step under the login deadline (wsh #248): `None` = no deadline. A step that
/// is not done by then fails with a timed-out I/O error, and dropping it closes the connection.
async fn within_login<T, E: From<std::io::Error>>(
    deadline: Option<tokio::time::Instant>,
    step: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, E> {
    match deadline {
        None => step.await,
        Some(at) => match tokio::time::timeout_at(at, step).await {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the login was not completed in time (login-timeout)",
            )
            .into()),
        },
    }
}

/// Start the WebSocket listener.
///
/// Returns receivers that yield accepted connections, routed by request
/// path into the wsh Envelope protocol, a guest's WISP tunnel, or an
/// external WISP reverse-connect bridge request (#38 Phase 2).
///
/// `login_timeout` (`[server] login_timeout_secs`, wsh #248) bounds the TLS handshake and the
/// WebSocket upgrade of each connection, counted from the TCP accept; `None` = no bound. The
/// accept time travels with a wsh connection so the login that follows is held to the same clock.
///
/// `wisp_tunnels` (`[relay] wisp_tunnels`): without it the two WISP paths are answered with 404.
pub async fn start_listener(
    bind: Bind,
    port: u16,
    tls_config: Arc<rustls::ServerConfig>,
    login_timeout: Option<std::time::Duration>,
    wisp_tunnels: bool,
) -> WshResult<ListenerChannels> {
    let tcp_listener = bind_tcp(bind, port)?;
    start_listener_on(tcp_listener, tls_config, login_timeout, wisp_tunnels)
}

pub fn bind_tcp(bind: Bind, port: u16) -> WshResult<TcpListener> {
    bind.tcp(port)
        .map_err(|e| WshError::Transport(format!("WSS bind failed: {e}")))
}

/// [`start_listener`] on a socket the caller already bound. `--port 0` needs the TCP port before the
/// WebTransport (UDP) listener is bound, because both must share one number.
pub fn start_listener_on(
    tcp_listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    login_timeout: Option<std::time::Duration>,
    wisp_tunnels: bool,
) -> WshResult<ListenerChannels> {
    let bind_addr = tcp_listener
        .local_addr()
        .map_err(|e| WshError::Transport(format!("WSS local_addr failed: {e}")))?;
    let tls_acceptor = TlsAcceptor::from(tls_config);

    info!(addr = %bind_addr, "WebSocket TLS listener started");

    let (tx, ws_rx) = mpsc::channel::<WebSocketConnection>(64);
    let (wisp_guest_tx, wisp_guest_rx) = mpsc::channel::<WispGuestConnection>(64);
    let (wisp_connect_tx, wisp_connect_rx) = mpsc::channel::<WispConnectRequest>(64);

    tokio::spawn(async move {
        loop {
            match tcp_listener.accept().await {
                Ok((stream, addr)) => {
                    let addr = peer_address(addr);
                    // As sshd: a client that is gone without a word is noticed in the end, on the system's schedule (2 hours by default).
                    if let Err(e) = socket2::SockRef::from(&stream).set_keepalive(true) {
                        debug!(remote = %addr, error = %e, "no TCP keepalive");
                    }
                    // A small frame, such as new room for the client, does not wait for an acknowledgement (wsh #504).
                    if let Err(e) = stream.set_nodelay(true) {
                        debug!(remote = %addr, error = %e, "no TCP_NODELAY");
                    }
                    let tx = tx.clone();
                    let wisp_guest_tx = wisp_guest_tx.clone();
                    let wisp_connect_tx = wisp_connect_tx.clone();
                    let tls_acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        // One clock for the TLS handshake, the WebSocket upgrade and (in `handle_websocket`) the login (wsh #248).
                        let accepted_at = tokio::time::Instant::now();
                        let deadline = login_timeout.map(|t| accepted_at + t);
                        match within_login(deadline, tls_acceptor.accept(stream)).await {
                            Ok(tls_stream) => {
                                let boxed_stream: BoxedWsIo = Box::new(tls_stream);
                                let path_slot: Arc<StdMutex<String>> =
                                    Arc::new(StdMutex::new(String::new()));
                                let cb_slot = path_slot.clone();
                                let callback =
                                    move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                                        if !wisp_tunnels && !matches!(parse_route(req.uri().path()), Route::Wsh) {
                                            warn!(remote = %addr, path = req.uri().path(), "refused a WISP tunnel: [relay] wisp_tunnels is off");
                                            let mut refused = ErrorResponse::new(Some(
                                                "WISP tunnels are off on this server ([relay] wisp_tunnels)\n".into(),
                                            ));
                                            *refused.status_mut() = StatusCode::NOT_FOUND;
                                            return Err(refused);
                                        }
                                        if let Ok(mut slot) = cb_slot.lock() {
                                            *slot = req.uri().path().to_string();
                                        }
                                        Ok(resp)
                                    };
                                match within_login(
                                    deadline,
                                    tokio_tungstenite::accept_hdr_async_with_config(
                                        boxed_stream,
                                        callback,
                                        Some(ws_config()),
                                    ),
                                )
                                .await
                                {
                                    Ok(ws_stream) => {
                                        let path =
                                            path_slot.lock().map(|s| s.clone()).unwrap_or_default();
                                        match parse_route(&path) {
                                            Route::WispGuest { fingerprint } => {
                                                debug!(remote = %addr, %fingerprint, "WISP guest tunnel accepted");
                                                let conn = WispGuestConnection {
                                                    ws_stream,
                                                    remote_addr: addr,
                                                    fingerprint,
                                                };
                                                if wisp_guest_tx.send(conn).await.is_err() {
                                                    warn!("WISP guest connection channel closed");
                                                }
                                            }
                                            Route::WispConnect {
                                                fingerprint,
                                                local_port,
                                            } => {
                                                debug!(remote = %addr, %fingerprint, local_port, "WISP reverse-connect request accepted");
                                                let conn = WispConnectRequest {
                                                    ws_stream,
                                                    remote_addr: addr,
                                                    fingerprint,
                                                    local_port,
                                                };
                                                if wisp_connect_tx.send(conn).await.is_err() {
                                                    warn!("WISP connect channel closed");
                                                }
                                            }
                                            Route::Wsh => {
                                                debug!(remote = %addr, "WebSocket connection accepted");
                                                let conn = WebSocketConnection {
                                                    ws_stream,
                                                    remote_addr: addr,
                                                    accepted_at,
                                                };
                                                if tx.send(conn).await.is_err() {
                                                    warn!("WebSocket connection channel closed");
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        warn!(remote = %addr, error = %e, "WebSocket handshake failed");
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(remote = %addr, error = %e, "TLS handshake failed");
                            }
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "TCP accept failed");
                }
            }
        }
    });

    Ok(ListenerChannels {
        ws_rx,
        wisp_guest_rx,
        wisp_connect_rx,
    })
}

/// Send a raw binary WebSocket message. The bytes are handed to us
/// already-framed by the QMux layer (a QMux record) — this is a plain
/// pass-through, unlike the old `FRAME_CONTROL`-wrapping `ws_send_control`
/// it replaces.
pub async fn ws_send_raw(ws: &mut WebSocketStream<BoxedWsIo>, data: &[u8]) -> WshResult<()> {
    ws.send(Message::Binary(data.to_vec().into()))
        .await
        .map_err(|e| WshError::Transport(format!("WS send failed: {e}")))
}

/// Maximum frame size for WebSocket messages (1 MiB, consistent with QUIC limit).
const MAX_WS_FRAME_SIZE: usize = 1_048_576;

/// No message is collected past what `ws_recv_raw` takes.
fn ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        max_message_size: Some(MAX_WS_FRAME_SIZE),
        max_frame_size: Some(MAX_WS_FRAME_SIZE),
        ..Default::default()
    }
}

/// The next binary message of the reading half of a WebSocket; `None` at its end. `max_message_size` limits it, and pings are
/// answered by the library.
pub async fn ws_next_raw<S>(from: &mut S) -> WshResult<Option<Vec<u8>>>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match from.next().await {
            Some(Ok(Message::Binary(data))) => return Ok(Some(data.to_vec())),
            Some(Ok(Message::Close(_))) | None => return Ok(None),
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(WshError::Transport(format!("WS recv failed: {e}"))),
        }
    }
}

/// Receive the next raw binary WebSocket message, to be fed to
/// `QMuxConnection::receive_bytes`.
///
/// Returns `None` if the connection is closed. Text messages are ignored.
/// Rejects frames larger than 1 MiB (consistent with QUIC transport limit).
pub async fn ws_recv_raw(ws: &mut WebSocketStream<BoxedWsIo>) -> WshResult<Option<Vec<u8>>> {
    ws_recv_heard(ws, &mut tokio::time::Instant::now()).await
}

/// [`ws_recv_raw`] that also notes when anything arrived, a pong too.
pub async fn ws_recv_heard(
    ws: &mut WebSocketStream<BoxedWsIo>,
    heard: &mut tokio::time::Instant,
) -> WshResult<Option<Vec<u8>>> {
    loop {
        let message = ws.next().await;
        *heard = tokio::time::Instant::now();
        match message {
            Some(Ok(Message::Binary(data))) => {
                if data.len() > MAX_WS_FRAME_SIZE {
                    return Err(WshError::InvalidMessage(format!(
                        "WS frame too large: {} bytes (max {})",
                        data.len(),
                        MAX_WS_FRAME_SIZE
                    )));
                }
                return Ok(Some(data.to_vec()));
            }
            Some(Ok(Message::Close(_))) => return Ok(None),
            Some(Ok(Message::Ping(payload))) => {
                // Respond to pings automatically
                let _ = ws.send(Message::Pong(payload)).await;
            }
            Some(Ok(_)) => {
                // Ignore text and other message types
                continue;
            }
            Some(Err(e)) => {
                return Err(WshError::Transport(format!("WS recv failed: {e}")));
            }
            None => return Ok(None),
        }
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn plain_path_routes_to_wsh() {
        assert!(matches!(parse_route("/"), Route::Wsh));
        assert!(matches!(parse_route(""), Route::Wsh));
        assert!(matches!(parse_route("/anything"), Route::Wsh));
    }

    #[test]
    fn wisp_guest_path_extracts_fingerprint() {
        match parse_route("/wisp/abc123def") {
            Route::WispGuest { fingerprint } => assert_eq!(fingerprint, "abc123def"),
            _ => panic!("expected WispGuest route"),
        }
    }

    #[test]
    fn wisp_guest_path_without_fingerprint_falls_back_to_wsh() {
        assert!(matches!(parse_route("/wisp/"), Route::Wsh));
    }

    #[test]
    fn wisp_connect_path_defaults_port_when_absent() {
        match parse_route("/wisp-connect/fp-guest-1") {
            Route::WispConnect {
                fingerprint,
                local_port,
            } => {
                assert_eq!(fingerprint, "fp-guest-1");
                assert_eq!(local_port, crate::relay::wisp::DEFAULT_REVERSE_PORT);
            }
            _ => panic!("expected WispConnect route"),
        }
    }

    #[test]
    fn wisp_connect_path_parses_explicit_port_query_param() {
        match parse_route("/wisp-connect/fp-guest-1?port=2222") {
            Route::WispConnect {
                fingerprint,
                local_port,
            } => {
                assert_eq!(fingerprint, "fp-guest-1");
                assert_eq!(local_port, 2222);
            }
            _ => panic!("expected WispConnect route"),
        }
    }

    #[test]
    fn wisp_connect_path_ignores_malformed_port_and_uses_default() {
        match parse_route("/wisp-connect/fp-guest-1?port=not-a-number") {
            Route::WispConnect { local_port, .. } => {
                assert_eq!(local_port, crate::relay::wisp::DEFAULT_REVERSE_PORT);
            }
            _ => panic!("expected WispConnect route"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_registered_host_that_is_gone_is_noticed_after_ten_minutes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = socket2::SockRef::from(&stream);
        ask_sooner(&socket).unwrap();
        assert!(socket.keepalive().unwrap());
        let silent = socket.tcp_keepalive_time().unwrap();
        let probes =
            socket.tcp_keepalive_interval().unwrap() * socket.tcp_keepalive_retries().unwrap();
        assert_eq!((silent + probes).as_secs(), 600);
    }
}
