//! WebSocket transport implementation for wsh.
//!
//! Speaks QMux (draft-ietf-quic-qmux-02) over the single WebSocket
//! connection, mirroring the server's `handle_websocket`
//! (`crates/wsh-server/src/server.rs`) and its `transport/websocket.rs`
//! (`ws_send_raw`/`ws_recv_raw`): every WS binary message is a raw QMux
//! record, fed straight into a `wsh_core::qmux_connection::QMuxConnection`.
//! The client's first (and only) locally-initiated bidirectional QMux
//! stream is always ID 0 (`first_bidi_stream_id(Client) == 0`), matching
//! the server's `CONTROL_STREAM_ID` constant, and carries every control
//! *and* session-data envelope -- length-prefix-framed via
//! `wsh_core::codec::{frame_encode, FrameDecoder}` -- because this server
//! always declares `SessionDataMode::Virtual` (see that constant's doc
//! comment in `server.rs`: no per-session second QMux stream exists yet).
//! `open_stream` opens a client-initiated data stream, which only a typed
//! `rpc` channel (wsh #85, `Open { kind: "rpc" }`) uses; `accept_stream`
//! returns an error rather than pretending to support something nothing
//! on the wire implements.
//!
//! This replaces an earlier, unrelated hand-rolled `[type][stream_id]`
//! framing that predated the server's QMux migration and was never
//! actually compatible with it (issue #38's Phase 1 loopback proof is
//! what first exercised a real `wss://` connection all the way through
//! TLS to the protocol layer and caught the mismatch).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::stream::SplitStream;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use wsh_core::codec::FrameDecoder;
use wsh_core::error::{WshError, WshResult};
use wsh_core::qmux::ErrorCode;
use wsh_core::qmux_connection::{QMuxConnection, QMuxConnectionConfig, QMuxEvent};
use wsh_core::transport::{ByteReader, ByteStream, ByteWriter, IdentifiedStream, TransportSession};

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

/// What a client-opened data stream is told by the connection's event loop.
enum StreamItem {
    Data(Vec<u8>),
    /// The peer finished its side (FIN).
    End,
    /// The peer reset the stream, or the connection died under it.
    Reset,
}

/// Where the event loop delivers the bytes of each client-opened data stream, by QMux stream id.
type StreamSinks = Arc<std::sync::Mutex<HashMap<u64, mpsc::UnboundedSender<StreamItem>>>>;

/// A client-opened QMux data stream as a `ByteStream` (wsh #127: the typed `rpc` channel rides one).
/// Received bytes are bounded by the stream's flow-control window (a host gets room for what was read), so the queue behind `rx` cannot
/// grow past what the connection granted.
struct QMuxDataStream {
    reader: QMuxReader,
    writer: QMuxWriter,
}

impl ByteStream for QMuxDataStream {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<usize>> + Send + 'a>> {
        self.reader.read(buf)
    }

    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + 'a>> {
        self.writer.write_all(data)
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + '_>> {
        self.writer.close()
    }

    fn split(self: Box<Self>) -> (Box<dyn ByteReader>, Box<dyn ByteWriter>) {
        (Box::new(self.reader), Box::new(self.writer))
    }
}

struct QMuxWriter {
    qmux: Arc<QMuxConnection>,
    id: u64,
}

struct QMuxReader {
    qmux: Arc<QMuxConnection>,
    id: u64,
    rx: mpsc::UnboundedReceiver<StreamItem>,
    leftover: Vec<u8>,
    ended: bool,
    sinks: StreamSinks,
}

impl ByteReader for QMuxReader {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<usize>> + Send + 'a>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            loop {
                if !self.leftover.is_empty() {
                    let n = self.leftover.len().min(buf.len());
                    buf[..n].copy_from_slice(&self.leftover[..n]);
                    self.leftover.drain(..n);
                    return Ok(n);
                }
                if self.ended {
                    return Ok(0);
                }
                match self.rx.recv().await {
                    Some(StreamItem::Data(d)) => {
                        self.qmux.consumed(self.id, d.len());
                        self.leftover = d;
                    }
                    Some(StreamItem::End) | None => {
                        self.ended = true;
                        return Ok(0);
                    }
                    Some(StreamItem::Reset) => {
                        self.ended = true;
                        return Err(WshError::Transport(format!(
                            "QMux stream {} was reset",
                            self.id
                        )));
                    }
                }
            }
        })
    }
}

impl ByteWriter for QMuxWriter {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + 'a>> {
        Box::pin(async move {
            if data.is_empty() {
                return Ok(());
            }
            self.qmux
                .write_stream(self.id, data)
                .await
                .map_err(WshError::from)
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + '_>> {
        Box::pin(async move { self.qmux.close_stream(self.id).map_err(WshError::from) })
    }
}

impl Drop for QMuxReader {
    fn drop(&mut self) {
        if let Ok(mut sinks) = self.sinks.lock() {
            sinks.remove(&self.id);
        }
    }
}

/// Environment variable that, when set to `1` or `true`, disables TLS
/// certificate verification for a `wss://` connection **whose socket
/// connected to a loopback address** (127.0.0.0/8 or `::1`, decided on the
/// peer address and not on the name in the URL). For any other destination
/// it has no effect: the certificate is verified and the client says once on
/// stderr that the variable was ignored.
///
/// **This exists solely for the Phase 1 loopback proof harness
/// (`tools/guest-image/init.sh`, driven by
/// `tools/guest-image/boot-test.mjs` — see issue #38).** `wsh-server`'s dev cert is
/// self-signed and there is currently no hash-pinning trust path for
/// `wss://` in this codebase (WebTransport has `--cert-hash`, see
/// `transport/webtransport.rs`; trusting the dev cert for `wss://` is
/// `SSL_CERT_FILE`). Skipping verification is, for that harness, the only way to
/// complete a loopback `wss://127.0.0.1` handshake against that cert
/// without a CA-trusted certificate, which the minimal guest image used
/// for the Phase 1 proof doesn't have anyway (no `/etc/ssl/certs`).
///
/// Nothing in this codebase sets this variable except the loopback test
/// harnesses — it is off by default.
const INSECURE_LOOPBACK_TLS_ENV: &str = "WSH_INSECURE_LOOPBACK_TLS";

/// A pipe-relay URL (`wss://relay/r/<id>`) with its rendezvous id shortened for a log line: the id is a
/// capability (whoever holds it can dial the other half while it waits), #156. Same rule as the CLI's.
fn redact_rendezvous(url: &str) -> String {
    match url.split_once("/r/") {
        Some((head, tail)) => {
            let (id, rest) = tail
                .find(['?', '#', '/'])
                .map_or((tail, ""), |i| tail.split_at(i));
            if id.chars().count() > 4 {
                let shown: String = id.chars().take(4).collect();
                format!("{head}/r/{shown}...{rest}")
            } else {
                url.to_string()
            }
        }
        None => url.to_string(),
    }
}

fn insecure_loopback_tls_requested() -> bool {
    matches!(
        std::env::var(INSECURE_LOOPBACK_TLS_ENV).as_deref(),
        Ok("1") | Ok("true")
    )
}

/// What to do about a `wss://` certificate, given whether [`INSECURE_LOOPBACK_TLS_ENV`] is set and the address the
/// socket actually connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsTrust {
    /// Verify the certificate as usual (the variable is not set).
    Verify,
    /// The variable is set but the peer is not a loopback address: verify as usual, and say the variable was ignored.
    VerifyIgnored,
    /// The variable is set and the peer is a loopback address: skip verification.
    SkipLoopback,
}

/// The decision is made on the address the socket connected to, never on the name in the URL: `localhost` that resolves
/// to a non-loopback address, or a name that resolves to one, is verified.
fn tls_trust(requested: bool, peer: std::net::IpAddr) -> TlsTrust {
    if !requested {
        TlsTrust::Verify
    } else if peer.to_canonical().is_loopback() {
        TlsTrust::SkipLoopback
    } else {
        TlsTrust::VerifyIgnored
    }
}

/// The socket under a WebSocket, with a count of the reads that brought something. A large message is handed on only when all of it is
/// there, and over a slow link that takes longer than a silent host is given (wsh #485).
struct Counted {
    socket: TcpStream,
    reads: Arc<AtomicU64>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.socket).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        read
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Open the WebSocket: the socket first, on the first of the name's addresses that takes it, and then TLS and the upgrade
/// for the name in the URL.
/// With it comes the count of its reads (see [`Counted`]).
async fn open_websocket(
    url: &str,
) -> WshResult<(WebSocketStream<MaybeTlsStream<Counted>>, Arc<AtomicU64>)> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let transport = |e: String| WshError::Transport(format!("WebSocket connect error: {e}"));
    let zoned = super::zoned(url)?;
    let request = zoned
        .as_ref()
        .map_or(url, |zoned| &zoned.url)
        .into_client_request()
        .map_err(|e| transport(e.to_string()))?;
    let uri = request.uri().clone();
    let host = uri
        .host()
        .ok_or_else(|| transport("no host in the URL".into()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let secure = uri.scheme_str() == Some("wss");
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let addresses = match &zoned {
        Some(zoned) => super::addresses::resolve_zoned(&zoned.address, port).await,
        None => super::addresses::resolve(&host, port)
            .await
            .map_err(|e| format!("IO error: {e}")),
    }
    .map_err(&transport)?;
    let socket = open_socket(&addresses).await.map_err(&transport)?;
    let connector = if secure {
        connector_for(&host, &socket).map_err(|e| transport(e.to_string()))?
    } else {
        None
    };
    let reads = Arc::new(AtomicU64::new(0));
    let socket = Counted {
        socket,
        reads: reads.clone(),
    };
    let (stream, _response) =
        tokio_tungstenite::client_async_tls_with_config(request, socket, None, connector)
            .await
            .map_err(|e| {
                let e = e.to_string();
                let hint = if e.contains("UnknownIssuer") {
                    " (the server's certificate is validated against the system trust store; for a self-signed \
                     server use WebTransport with --cert-hash <sha256>, or name its certificate in SSL_CERT_FILE)"
                } else {
                    ""
                };
                transport(format!("{e}{hint}"))
            })?;
    Ok((stream, reads))
}

/// A TCP connection to the first of `addresses` that takes one, see [`super::addresses`].
async fn open_socket(addresses: &[std::net::SocketAddr]) -> Result<TcpStream, String> {
    // A refused connection says nothing about the other addresses, so none of these errors ends the wait for them.
    let socket = super::addresses::race(addresses, TcpStream::connect, |_| false)
        .await
        .map_err(|e| format!("IO error: {e}"))?;
    // A small frame does not wait until the host has acknowledged what was sent before (wsh #504).
    if let Err(e) = socket.set_nodelay(true) {
        tracing::debug!("no TCP_NODELAY: {e}");
    }
    Ok(socket)
}

/// How the certificate of a `wss://` server is checked: `None` is the usual check against the system trust store. With
/// [`INSECURE_LOOPBACK_TLS_ENV`] set, the address that the socket reached decides.
fn connector_for(host: &str, socket: &TcpStream) -> std::io::Result<Option<Connector>> {
    let peer = socket.peer_addr()?.ip();
    Ok(match tls_trust(insecure_loopback_tls_requested(), peer) {
        TlsTrust::Verify => None,
        TlsTrust::SkipLoopback => {
            tracing::warn!(
                "{} is set and {host} is a loopback address: skipping wss:// certificate verification",
                INSECURE_LOOPBACK_TLS_ENV
            );
            Some(build_insecure_loopback_connector())
        }
        TlsTrust::VerifyIgnored => {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| {
                super::say(&format!(
                    "wsh: {INSECURE_LOOPBACK_TLS_ENV} is ignored: {host} is not a loopback address, so its certificate is verified"
                ));
            });
            None
        }
    })
}

#[cfg(test)]
mod address_tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddr};

    #[tokio::test]
    async fn a_server_on_one_kind_of_address_is_found_whichever_is_tried_first() {
        for here in ["127.0.0.1:0", "[::1]:0"] {
            let server = tokio::net::TcpListener::bind(here).await.unwrap();
            let port = server.local_addr().unwrap().port();
            let v4: SocketAddr = ([127, 0, 0, 1], port).into();
            let v6: SocketAddr = (Ipv6Addr::LOCALHOST, port).into();
            for order in [[v6, v4], [v4, v6]] {
                let socket = open_socket(&order).await.unwrap();
                assert_eq!(socket.peer_addr().unwrap(), server.local_addr().unwrap());
                assert!(socket.nodelay().unwrap());
            }
            drop(server);
            let e = open_socket(&[v6, v4]).await.unwrap_err();
            assert!(
                e.contains(&v4.to_string()) && e.contains(&v6.to_string()),
                "{e}"
            );
        }
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod zone_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The zone is for this machine only: the host does not see it.
    #[tokio::test]
    async fn an_address_with_a_zone_is_reached_and_the_host_is_not_told_the_zone() {
        let server = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let asked = tokio::spawn(async move {
            let (mut socket, _) = server.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            let no = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n";
            socket.write_all(no).await.unwrap();
            String::from_utf8(request).unwrap().to_ascii_lowercase()
        });
        // The loopback interface has the number 1.
        let refused = open_websocket(&format!("ws://[::1%251]:{port}/x")).await;
        assert!(refused.err().unwrap().to_string().contains("403"));
        let request = asked.await.unwrap();
        assert!(
            request.contains(&format!("\r\nhost: [::1]:{port}\r\n")),
            "{request}"
        );
        assert!(!request.contains('%'), "{request}");
    }
}

#[cfg(test)]
mod trust_tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_peers_skip_verification_when_the_variable_is_set() {
        for a in ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(tls_trust(true, ip(a)), TlsTrust::SkipLoopback, "{a}");
        }
    }

    #[test]
    fn any_other_peer_is_verified_despite_the_variable() {
        for a in [
            "10.0.0.5",
            "192.0.2.7",
            "203.0.113.9",
            "0.0.0.0",
            "128.0.0.1",
            "2001:db8::1",
            "::ffff:10.0.0.5",
            "fe80::1",
        ] {
            assert_eq!(tls_trust(true, ip(a)), TlsTrust::VerifyIgnored, "{a}");
        }
    }

    #[test]
    fn without_the_variable_every_peer_is_verified() {
        for a in ["127.0.0.1", "::1", "10.0.0.5"] {
            assert_eq!(tls_trust(false, ip(a)), TlsTrust::Verify, "{a}");
        }
    }
}

/// A `rustls` certificate verifier that accepts any certificate chain,
/// for any server name, unconditionally.
///
/// Only ever constructed when [`INSECURE_LOOPBACK_TLS_ENV`] is set — see
/// that constant's doc comment for the full scoping rationale. This is
/// the `wss://` analogue of the WebTransport opt-out
/// (`CertPolicy::InsecureSkipVerification`, `transport/webtransport.rs`).
#[derive(Debug)]
struct NoOpServerCertVerifier {
    supported_schemes: Vec<rustls::SignatureScheme>,
}

impl rustls::client::danger::ServerCertVerifier for NoOpServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_schemes.clone()
    }
}

/// Build a `tokio-tungstenite` connector that skips TLS certificate
/// verification. Only called when [`insecure_loopback_tls_requested`]
/// returns true.
fn build_insecure_loopback_connector() -> Connector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(NoOpServerCertVerifier {
        supported_schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions are always valid")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Connector::Rustls(Arc::new(config))
}

/// Maximum frame size for WebSocket messages (1 MiB, matching the
/// server's `MAX_WS_FRAME_SIZE`).
const MAX_WS_FRAME_SIZE: usize = 1_048_576;

type WsSink = futures_util::stream::SplitSink<WebSocketStream<MaybeTlsStream<Counted>>, Message>;

pub struct WebSocketSession {
    qmux: Arc<QMuxConnection>,
    control_stream_id: u64,
    /// Frames, each with the bytes of the control stream that are taken with it.
    control_rx: mpsc::Receiver<(Vec<u8>, usize)>,
    io_handle: tokio::task::JoinHandle<()>,
    event_handle: tokio::task::JoinHandle<()>,
    connected: Arc<Mutex<bool>>,
    streams: StreamSinks,
}

/// Open and announce a client-initiated QMux data stream (see `TransportSession::open_stream` below).
async fn open_qmux_stream(
    qmux: Arc<QMuxConnection>,
    streams: StreamSinks,
) -> WshResult<IdentifiedStream> {
    let id = qmux.open_stream().await.map_err(WshError::from)?;
    let (tx, rx) = mpsc::unbounded_channel();
    streams
        .lock()
        .map_err(|_| WshError::Transport("stream table poisoned".into()))?
        .insert(id, tx);
    let stream = QMuxDataStream {
        reader: QMuxReader {
            qmux: qmux.clone(),
            id,
            rx,
            leftover: Vec::new(),
            ended: false,
            sinks: streams,
        },
        writer: QMuxWriter {
            qmux: qmux.clone(),
            id,
        },
    };
    // Dropping `stream` on failure removes the sink again.
    qmux.announce_stream(id).map_err(WshError::from)?;
    Ok(IdentifiedStream {
        id: id as u32,
        stream: Box::new(stream),
    })
}

/// How often the host is asked whether it is still there, with a ping of the WebSocket protocol: other than one of ours it does not wait behind
/// the input that the host has no room for.
const ASK_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
/// Pings without an answer after which the host is gone: after 30 to 40 s, as over WebTransport.
const MAX_UNANSWERED: u64 = 3;
/// While much is sent, there is a ping between it, with no more than this before it (a single message can be larger): on a slow link its answers show
/// that the host is there (wsh #485).
const BYTES_PER_PING: u64 = 64 * 1024;
/// The host has the time of one ping more for each of these that it must take before the next ping that it can answer.
const BYTES_PER_TICK: u64 = BYTES_PER_PING / 2;

impl WebSocketSession {
    /// A handle that opens data streams without the transport lock.
    pub fn stream_opener(&self) -> super::StreamOpener {
        let qmux = self.qmux.clone();
        let streams = self.streams.clone();
        super::StreamOpener::new(move || open_qmux_stream(qmux.clone(), streams.clone()))
    }

    /// Connect to a wsh server over WebSocket.
    pub async fn connect(url: &str) -> WshResult<Self> {
        Self::connect_asking(url, ASK_EVERY).await
    }

    async fn connect_asking(url: &str, ask_every: std::time::Duration) -> WshResult<Self> {
        super::install_crypto_provider();
        let (ws_stream, reads) = open_websocket(url).await?;

        tracing::info!("WebSocket connected to {}", redact_rendezvous(url));

        let (ws_sink, ws_read) = ws_stream.split();
        let alive = Arc::new(Mutex::new(true));

        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (event_tx, event_rx) = mpsc::unbounded_channel::<QMuxEvent>();
        let event_tx_for_io = event_tx.clone();

        let qmux = Arc::new(QMuxConnection::new(
            QMuxConnectionConfig {
                is_client: true,
                // A host that sends faster than its data is read waits.
                grant_consumed: true,
                ..Default::default()
            },
            move |bytes: &[u8]| {
                let _ = outbound_tx.send(bytes.to_vec());
            },
            event_tx,
        ));
        qmux.send_handshake()?;
        let control_stream_id = qmux.open_stream().await?;
        let qmux_for_io = qmux.clone();
        let qmux_for_close = qmux.clone();
        let alive_for_io = alive.clone();
        let io_handle = tokio::spawn(async move {
            Self::io_loop(
                ws_read,
                ws_sink,
                outbound_rx,
                qmux_for_io,
                alive_for_io,
                ask_every,
                reads,
            )
            .await;
            // The socket is gone (the peer closed it, or it failed): say so to whoever reads the control
            // stream. The QMux connection (and so the event channel) is held by this session as well, so
            // without this nothing would ever tell the dispatch loop that the host went away, and a
            // `wsh -N -L` would wait forever (#156).
            let _ = event_tx_for_io.send(QMuxEvent::ConnectionClosed {
                error_code: wsh_core::qmux::ErrorCode::NoError,
                reason: "websocket closed".to_string(),
            });
            // Nor would a write that waits for room: the host that would have granted it is gone.
            qmux_for_close.destroy();
        });

        let (control_tx, control_rx) = mpsc::channel::<(Vec<u8>, usize)>(256);
        let alive_for_events = alive.clone();
        let streams: StreamSinks = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let streams_for_events = streams.clone();
        let qmux_for_events = qmux.clone();
        let event_handle = tokio::spawn(async move {
            Self::event_loop(
                event_rx,
                control_stream_id,
                control_tx,
                qmux_for_events,
                alive_for_events,
                streams_for_events,
            )
            .await;
        });

        Ok(Self {
            qmux,
            control_stream_id,
            control_rx,
            io_handle,
            event_handle,
            connected: alive,
            streams,
        })
    }

    async fn io_loop(
        mut ws_read: SplitStream<WebSocketStream<MaybeTlsStream<Counted>>>,
        mut ws_sink: WsSink,
        mut outbound_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        qmux: Arc<QMuxConnection>,
        alive: Arc<Mutex<bool>>,
        ask_every: std::time::Duration,
        reads: Arc<AtomicU64>,
    ) {
        // Pings and pongs. They are of no use late, so what does not fit is left out.
        let (keepalive_tx, mut keepalive_rx) = mpsc::channel::<Message>(4);
        // Written apart from reading: a host that takes nothing must not keep us from noticing that it is gone.
        // What was sent, and how much of it has reached the host: a ping has the first number, and so has its answer.
        let sent = std::sync::atomic::AtomicU64::new(0);
        let mut arrived = 0;
        // The numbers of the pings that have no answer yet.
        let asked = std::sync::Mutex::new(std::collections::VecDeque::new());
        let ping = || {
            let before = sent.load(Ordering::Relaxed);
            if let Ok(mut asked) = asked.lock() {
                asked.push_back(before);
            }
            let ping = Message::Ping(before.to_be_bytes().to_vec().into());
            sent.fetch_add(ping.len() as u64, Ordering::Relaxed);
            ping
        };
        let writing = async {
            // What was sent up to the last ping, with it.
            let mut asked_at = 0;
            loop {
                let message = tokio::select! {
                    Some(message) = keepalive_rx.recv() => message,
                    bytes = outbound_rx.recv() => match bytes {
                        Some(bytes) => Message::Binary(bytes.into()),
                        None => break,
                    },
                };
                if message.is_ping() {
                    let ping = ping();
                    asked_at = sent.load(Ordering::Relaxed);
                    if ws_sink.send(ping).await.is_err() {
                        break;
                    }
                    continue;
                }
                let since = sent.load(Ordering::Relaxed) - asked_at;
                if since > 0 && since + message.len() as u64 > BYTES_PER_PING {
                    // It goes out with the message.
                    let ping = ping();
                    asked_at = sent.load(Ordering::Relaxed);
                    if ws_sink.feed(ping).await.is_err() {
                        break;
                    }
                }
                sent.fetch_add(message.len() as u64, Ordering::Relaxed);
                if ws_sink.send(message).await.is_err() {
                    break;
                }
            }
        };
        let reading = async {
            let mut ask = tokio::time::interval(ask_every);
            ask.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ask.tick().await;
            // Pings since the host was last heard. They are counted, not timed: a computer that was asleep asks first.
            let mut unanswered = 0;
            let mut reads_before = reads.load(Ordering::Relaxed);
            loop {
                let msg = tokio::select! {
                    // What has arrived counts before the time that has passed.
                    biased;
                    msg = ws_read.next() => msg,
                    _ = ask.tick() => {
                        // A part of a message is a sign of the host as well.
                        let reads_now = reads.load(Ordering::Relaxed);
                        if reads_now != reads_before {
                            unanswered = 0;
                        }
                        reads_before = reads_now;
                        let under_way = sent.load(Ordering::Relaxed).saturating_sub(arrived);
                        let next = asked.lock().ok().and_then(|asked| asked.front().copied());
                        let before_next = next.map_or(under_way, |next| next.saturating_sub(arrived));
                        // With much under way, no less than for a whole part, also if the next ping is near: a slow link can stand still.
                        let ahead = before_next.max(under_way.min(BYTES_PER_PING));
                        if unanswered >= MAX_UNANSWERED + ahead / BYTES_PER_TICK {
                            tracing::error!(
                                "the host has not answered for {} s: giving the connection up",
                                ask_every.as_secs() * unanswered
                            );
                            break;
                        }
                        unanswered += 1;
                        let _ = keepalive_tx.try_send(Message::Ping(Vec::new().into()));
                        continue;
                    }
                };
                unanswered = 0;
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        if data.len() > MAX_WS_FRAME_SIZE {
                            tracing::warn!("WS frame too large: {} bytes", data.len());
                            break;
                        }
                        qmux.receive_bytes(&data);
                    }
                    Some(Ok(Message::Close(_))) => {
                        tracing::debug!("WebSocket close frame received");
                        break;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = keepalive_tx.try_send(Message::Pong(payload));
                    }
                    Some(Ok(Message::Pong(payload))) => {
                        if let Ok(before) = <[u8; 8]>::try_from(&payload[..]) {
                            arrived = arrived.max(u64::from_be_bytes(before));
                            if let Ok(mut asked) = asked.lock() {
                                while asked.front().is_some_and(|at| *at <= arrived) {
                                    asked.pop_front();
                                }
                            }
                            // A host up to rust-v0.41.0 holds back what it says next, as more room for our input, until it
                            // knows that its answer has arrived. Linux tells it only after 40 ms if we send nothing.
                            if sent.load(Ordering::Relaxed) > arrived + payload.len() as u64 {
                                let _ = keepalive_tx.try_send(Message::Pong(Vec::new().into()));
                            }
                        }
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => {
                        // After our own `close()` the host may just drop the connection.
                        if *alive.lock().await {
                            tracing::error!("WebSocket read error: {}", e);
                        }
                        break;
                    }
                    None => break,
                }
            }
        };
        tokio::select! {
            () = writing => {}
            () = reading => {}
        }
        *alive.lock().await = false;
    }

    pub(crate) fn control_writer(&self) -> (Arc<QMuxConnection>, u64) {
        (self.qmux.clone(), self.control_stream_id)
    }

    async fn event_loop(
        mut event_rx: mpsc::UnboundedReceiver<QMuxEvent>,
        control_stream_id: u64,
        control_tx: mpsc::Sender<(Vec<u8>, usize)>,
        qmux: Arc<QMuxConnection>,
        alive: Arc<Mutex<bool>>,
        streams: StreamSinks,
    ) {
        let mut control_decoder = FrameDecoder::new();
        // Tell every open data stream the connection is gone (their readers see a reset).
        let finish_streams = |streams: &StreamSinks| {
            if let Ok(mut sinks) = streams.lock() {
                for (_, sink) in sinks.drain() {
                    let _ = sink.send(StreamItem::Reset);
                }
            }
        };
        let deliver = |streams: &StreamSinks, stream_id: u64, item: StreamItem, last: bool| {
            let sink = {
                let Ok(mut sinks) = streams.lock() else {
                    return false;
                };
                if last {
                    sinks.remove(&stream_id)
                } else {
                    sinks.get(&stream_id).cloned()
                }
            };
            match sink {
                Some(sink) => {
                    let _ = sink.send(item);
                    true
                }
                None => false,
            }
        };
        while let Some(event) = event_rx.recv().await {
            match event {
                QMuxEvent::StreamData { stream_id, data } if stream_id == control_stream_id => {
                    let frames = control_decoder.feed_raw(&data);
                    if let Some(len) = control_decoder.refused() {
                        tracing::error!("{}", wsh_core::codec::too_large(len));
                        break;
                    }
                    // A frame that is not complete is taken as it comes, or one larger than the window would never be. The
                    // rest is taken when its frames are.
                    let partial = control_decoder.pending().min(data.len());
                    let mut left = data.len() - partial;
                    let count = frames.len();
                    for (i, frame) in frames.into_iter().enumerate() {
                        let size = if i + 1 == count {
                            left
                        } else {
                            left.min(frame.len() + 4)
                        };
                        left -= size;
                        if control_tx.send((frame, size)).await.is_err() {
                            finish_streams(&streams);
                            return;
                        }
                    }
                    qmux.consumed(control_stream_id, partial);
                }
                QMuxEvent::StreamData { stream_id, data } => {
                    let size = data.len();
                    if !deliver(&streams, stream_id, StreamItem::Data(data), false) {
                        tracing::warn!(stream_id, "ignoring StreamData on an unknown QMux stream");
                        qmux.consumed(stream_id, size);
                    }
                }
                QMuxEvent::StreamEnd { stream_id } if stream_id != control_stream_id => {
                    deliver(&streams, stream_id, StreamItem::End, true);
                }
                QMuxEvent::StreamReset { stream_id, .. }
                | QMuxEvent::StreamDestroyed { stream_id }
                    if stream_id != control_stream_id =>
                {
                    deliver(&streams, stream_id, StreamItem::Reset, true);
                }
                QMuxEvent::StreamEnd { stream_id } | QMuxEvent::StreamReset { stream_id, .. }
                    if stream_id == control_stream_id =>
                {
                    tracing::debug!("QMux control stream ended");
                    break;
                }
                QMuxEvent::StreamDestroyed { stream_id } if stream_id == control_stream_id => {
                    break;
                }
                QMuxEvent::ConnectionClosed { reason, .. } => {
                    tracing::debug!(reason, "QMux connection closed");
                    break;
                }
                QMuxEvent::Error { message } => {
                    tracing::error!("QMux error: {}", message);
                    break;
                }
                _ => {}
            }
        }
        finish_streams(&streams);
        *alive.lock().await = false;
    }

    /// Server-initiated streams are not used by any message this client speaks yet: fail loudly
    /// instead of pretending to support them.
    fn no_real_data_stream_error() -> WshResult<IdentifiedStream> {
        Err(WshError::Transport(
            "WebSocket transport does not support real data streams for this server".into(),
        ))
    }
}

impl TransportSession for WebSocketSession {
    async fn send_control(&mut self, data: &[u8]) -> WshResult<()> {
        self.qmux
            .write_stream(self.control_stream_id, data)
            .await
            .map_err(WshError::from)
    }

    async fn recv_control(&mut self) -> WshResult<Vec<u8>> {
        self.control_rx
            .recv()
            .await
            .map(|(frame, size)| {
                self.qmux.consumed(self.control_stream_id, size);
                frame
            })
            .ok_or_else(|| WshError::Transport("control channel closed".into()))
    }

    /// Open a client-initiated QMux data stream and announce it, so the host sees it before the
    /// first payload byte (the typed `rpc` channel needs this: wsh #127). The server this client
    /// was written against only ever asks for it when it answered `OpenOk` with `data_mode: stream`.
    async fn open_stream(&mut self) -> WshResult<IdentifiedStream> {
        open_qmux_stream(self.qmux.clone(), self.streams.clone()).await
    }

    async fn accept_stream(&mut self) -> WshResult<IdentifiedStream> {
        Self::no_real_data_stream_error()
    }

    async fn close(&mut self) -> WshResult<()> {
        *self.connected.lock().await = false;
        let _ = self.qmux.close(ErrorCode::NoError, "client disconnect");
        self.io_handle.abort();
        self.event_handle.abort();
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.try_lock().map(|c| *c).unwrap_or(false)
    }
}

impl Drop for WebSocketSession {
    fn drop(&mut self) {
        self.io_handle.abort();
        self.event_handle.abort();
    }
}

#[cfg(test)]
mod close_tests {
    use super::*;
    use std::time::Duration;

    /// A host that takes what fits, grants nothing more and goes away.
    #[tokio::test]
    async fn a_write_that_waits_for_the_host_ends_when_the_host_goes_away() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            let mut taken = 0;
            while taken < 1_000_000 {
                taken += ws.next().await.unwrap().unwrap().len();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let mut session = WebSocketSession::connect(&format!("ws://127.0.0.1:{port}/"))
            .await
            .unwrap();
        let sent = tokio::time::timeout(
            Duration::from_secs(10),
            session.send_control(&vec![0u8; 3_000_000]),
        )
        .await
        .expect("still waiting for a host that is gone");
        assert!(sent.is_err());
        assert!(session.recv_control().await.is_err());
        host.await.unwrap();
    }

    /// A host that no longer reads, as a stopped one, is noticed, also while input waits for it; one that only answers pings is not given up.
    #[tokio::test]
    async fn a_host_that_has_gone_silent_is_noticed() {
        // Whether the host answers, what is sent to it, and for how long it is still there or by when it must be given up.
        for (answers, input, wait) in [(false, 0, 10), (false, 20_000_000, 3), (true, 0, 3)] {
            let end = given_up(answers, None, input, wait).await;
            assert_eq!(end, !answers, "answers: {answers}, input: {input}");
        }
    }

    /// The host takes 4 s for what is under way to it, much longer than one that is silent has (wsh #485).
    #[tokio::test]
    async fn a_slow_link_with_much_input_under_way_is_not_taken_for_a_silent_host() {
        assert!(!given_up(true, Some(Duration::from_millis(250)), 20_000_000, 3).await);
    }

    /// One message takes 3 s to come in, and nothing else can come meanwhile: the answers to the pings stand behind it (wsh #485).
    #[tokio::test]
    async fn a_host_whose_message_is_still_coming_in_is_not_taken_for_a_silent_one() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            let socket = ws.get_mut();
            // A binary message of 60,000 bytes, by hand: 0x82, a length of 16 bits. (It is no QMux record.)
            let mut message = vec![0x82, 126];
            message.extend_from_slice(&60_000u16.to_be_bytes());
            message.resize(message.len() + 60_000, 0);
            for part in message.chunks(2_000) {
                if socket.write_all(part).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            std::future::pending::<()>().await;
        });
        let mut session = WebSocketSession::connect_asking(
            &format!("ws://127.0.0.1:{port}/"),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        let end = tokio::time::timeout(Duration::from_millis(2_500), session.recv_control()).await;
        assert!(end.is_err(), "given up while the message comes in");
        host.abort();
    }

    /// Whether the client gives up a host within `wait` seconds that takes one message in each `pause`. It asks every 200 ms.
    async fn given_up(answers: bool, pause: Option<Duration>, input: usize, wait: u64) -> bool {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            while answers {
                let Some(Ok(message)) = ws.next().await else {
                    break;
                };
                if let (Some(pause), Message::Binary(_)) = (pause, message) {
                    tokio::time::sleep(pause).await;
                }
            }
            std::future::pending::<()>().await;
        });
        let mut session = WebSocketSession::connect_asking(
            &format!("ws://127.0.0.1:{port}/"),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        if input > 0 {
            let (qmux, id) = session.control_writer();
            tokio::spawn(async move { qmux.write_stream(id, &vec![0u8; input]).await });
        }
        let end = tokio::time::timeout(Duration::from_secs(wait), session.recv_control()).await;
        host.abort();
        end.is_ok()
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    /// A host over a real socket: `serve` writes to the control stream once the client has opened it. The counter is what
    /// the host has put on the wire.
    async fn host<F, Fut>(
        serve: F,
    ) -> (
        WebSocketSession,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    )
    where
        F: FnOnce(Arc<QMuxConnection>, mpsc::UnboundedSender<Vec<u8>>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let on_wire = sent.clone();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (mut sink, mut source) = tokio_tungstenite::accept_async(socket)
                .await
                .unwrap()
                .split();
            let (out, mut outbound) = mpsc::unbounded_channel::<Vec<u8>>();
            let (events, mut opened) = mpsc::unbounded_channel();
            let raw = out.clone();
            let qmux = Arc::new(QMuxConnection::new(
                QMuxConnectionConfig {
                    is_client: false,
                    ..Default::default()
                },
                move |b: &[u8]| {
                    let _ = out.send(b.to_vec());
                },
                events,
            ));
            qmux.send_handshake().unwrap();
            let receiver = qmux.clone();
            tokio::spawn(async move {
                while let Some(Ok(m)) = source.next().await {
                    receiver.receive_bytes(&m.into_data());
                }
            });
            tokio::spawn(async move {
                while let Some(b) = outbound.recv().await {
                    let n = b.len();
                    if sink.send(Message::Binary(b.into())).await.is_err() {
                        break;
                    }
                    on_wire.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                }
            });
            opened.recv().await;
            serve(qmux, raw).await;
            std::future::pending::<()>().await;
        });
        let mut session = WebSocketSession::connect(&format!("ws://127.0.0.1:{port}/"))
            .await
            .unwrap();
        session.send_control(&framed(b"hello")).await.unwrap();
        (session, sent, task)
    }

    /// Frames of every size arrive whole and in order, also ones larger than the stream's window.
    #[tokio::test]
    async fn frames_arrive_whole_whatever_their_size() {
        let sizes = [
            1usize, 10, 70_000, 3_000_000, 5, 1_048_576, 1_048_572, 9_000_000, 2,
        ];
        let (mut session, _, task) = host(move |qmux, _| async move {
            for round in 0..3u8 {
                for size in sizes {
                    // A record is one WebSocket message, which may not exceed MAX_WS_FRAME_SIZE.
                    for piece in framed(&vec![round; size]).chunks(60_000) {
                        qmux.write_stream(0, piece).await.unwrap();
                    }
                }
            }
        })
        .await;
        for round in 0..3u8 {
            for size in sizes {
                let frame = tokio::time::timeout(Duration::from_secs(20), session.recv_control())
                    .await
                    .expect("the host waits for room")
                    .unwrap();
                assert!(frame.len() == size && frame.iter().all(|b| *b == round));
            }
        }
        task.abort();
    }

    /// What a host sends faster than it is handled waits at the host.
    #[tokio::test]
    async fn a_host_that_sends_without_end_waits_for_the_client() {
        for size in [4usize, 60_000] {
            let (mut session, sent, task) = host(move |qmux, _| async move {
                let batch = framed(&vec![1u8; size]).repeat(1 + 60_000 / size);
                while qmux.write_stream(0, &batch).await.is_ok() {}
            })
            .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let first = sent.load(std::sync::atomic::Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(1)).await;
            let then = sent.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(first, then, "the host goes on sending");
            assert!(then < 3 * 1024 * 1024, "{then} bytes sent and not read");
            for _ in 0..(8_000_000 / (size + 4)).min(200_000) {
                assert_eq!(session.recv_control().await.unwrap().len(), size);
            }
            task.abort();
        }
    }

    /// One that does not keep to the window, or announces a frame or a record past the limit, is cut off.
    #[tokio::test]
    async fn a_host_that_ignores_the_limits_is_cut_off() {
        for kind in ["window", "frame", "record"] {
            let (mut session, _, task) = host(move |qmux, raw| async move {
                if kind == "frame" {
                    let _ = qmux.write_stream(0, &[0xff, 0xff, 0xff, 0xf0, 0]).await;
                    return;
                }
                if kind == "record" {
                    let _ = raw.send((0xc000_0000_0000_0000u64 | 1 << 40).to_be_bytes().to_vec());
                    return;
                }
                let payload = framed(&vec![0u8; 60_000]);
                for n in 0..100u64 {
                    let frame =
                        wsh_core::qmux::encode_stream(0, n * payload.len() as u64, &payload, false)
                            .unwrap();
                    let _ = raw.send(wsh_core::qmux::encode_record(&frame).unwrap());
                }
            })
            .await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut frames = 0;
            let end = tokio::time::timeout(Duration::from_secs(10), async {
                while session.recv_control().await.is_ok() {
                    frames += 1;
                }
            });
            end.await.expect("not cut off");
            assert!(frames < 20, "{kind}: {frames} frames taken");
            task.abort();
        }
    }
}
