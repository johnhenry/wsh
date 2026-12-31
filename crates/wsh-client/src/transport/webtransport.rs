//! Browser-compatible WebTransport implementation for wsh.
//!
//! Uses the `wtransport` crate to establish a real WebTransport-over-HTTP/3
//! session so browser clients and Rust clients speak the same transport.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use wtransport::config::{DnsLookupFuture, DnsResolver};
use wtransport::endpoint::endpoint_side;
use wtransport::error::{ConnectingError, ConnectionError};
use wtransport::{ClientConfig, Connection, Endpoint, RecvStream, SendStream};

use wsh_core::codec::FrameDecoder;
use wsh_core::error::{WshError, WshResult};
use wsh_core::transport::{ByteReader, ByteStream, ByteWriter, IdentifiedStream, TransportSession};

/// The frames of the control stream: bytes in, whole frames out one at a time. A single read can complete several frames,
/// so the ones not yet handed on are kept (taking only the first of what a read decoded would drop the rest).
struct ControlFrames {
    decoder: FrameDecoder,
    ready: std::collections::VecDeque<Vec<u8>>,
}

/// How often a quiet connection says that it is still there. QUIC gives a connection up after 30 s without a packet, and
/// the client's own ping is neither sooner nor sent at all while the reader of a session's output pauses.
const KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(10);

impl ControlFrames {
    fn new() -> Self {
        Self {
            decoder: FrameDecoder::new(),
            ready: std::collections::VecDeque::new(),
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        for frame in self.decoder.feed_raw(bytes) {
            self.ready.push_back(frame);
        }
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        self.ready.pop_front()
    }
}

/// A WebTransport bidirectional stream wrapped as a `ByteStream`.
struct WebTransportStream {
    send: WebTransportWriter,
    recv: WebTransportReader,
}

struct WebTransportReader(RecvStream);

struct WebTransportWriter(SendStream);

impl WebTransportStream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send: WebTransportWriter(send),
            recv: WebTransportReader(recv),
        }
    }
}

impl ByteStream for WebTransportStream {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<usize>> + Send + 'a>> {
        self.recv.read(buf)
    }

    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + 'a>> {
        self.send.write_all(data)
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + '_>> {
        self.send.close()
    }

    fn split(self: Box<Self>) -> (Box<dyn ByteReader>, Box<dyn ByteWriter>) {
        (Box::new(self.recv), Box::new(self.send))
    }
}

impl ByteReader for WebTransportReader {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<usize>> + Send + 'a>> {
        Box::pin(async move {
            match self.0.read(buf).await {
                Ok(Some(n)) => Ok(n),
                Ok(None) => Ok(0),
                Err(e) => Err(WshError::Transport(format!("WebTransport read error: {e}"))),
            }
        })
    }
}

impl ByteWriter for WebTransportWriter {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .write_all(data)
                .await
                .map_err(|e| WshError::Transport(format!("WebTransport write error: {e}")))
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = WshResult<()>> + Send + '_>> {
        Box::pin(async move {
            self.0
                .finish()
                .await
                .map_err(|e| WshError::Transport(format!("WebTransport close error: {e}")))?;
            Ok(())
        })
    }
}

/// The sending side of the control stream. It can be held apart from the session, so that reading goes on while a write waits.
pub(crate) type ControlSend = std::sync::Arc<tokio::sync::Mutex<SendStream>>;

pub(crate) async fn write_control(send: &ControlSend, frame: &[u8]) -> WshResult<()> {
    let mut send = send.lock().await;
    send.write_all(frame)
        .await
        .map_err(|e| WshError::Transport(format!("control send error: {e}")))
}

/// WebTransport session backed by a browser-compatible HTTP/3 session.
pub struct WebTransportSession {
    _endpoint: Endpoint<endpoint_side::Client>,
    connection: Connection,
    control_send: ControlSend,
    control_recv: RecvStream,
    decoder: ControlFrames,
    next_stream_id: u32,
    connected: bool,
}

/// How a WebTransport connection decides whether to trust the server's TLS certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CertPolicy {
    /// The certificate must chain to a root in the platform's trust store and name the host
    /// (what a browser does without `serverCertificateHashes`). The default.
    #[default]
    SystemRoots,
    /// The certificate's SHA-256 must be one of these (the JS client's `serverCertificateHashes`):
    /// no certificate authority is involved, and the certificate must be valid for at most 14 days
    /// with an ECDSA P-256 key, as the WebTransport specification requires of a pinned one. Several
    /// hashes allow a rotation (the current and the next certificate).
    Pinned(Vec<[u8; 32]>),
    /// The certificate is not checked at all: anyone on the path can be the server. For development
    /// against a throwaway server only; every connection prints a warning.
    InsecureSkipVerification,
}

/// Parse a certificate hash as `openssl x509 -fingerprint -sha256` prints it (colon-separated hex,
/// with or without the `SHA256 Fingerprint=` prefix) or as plain hex, upper or lower case.
pub fn parse_cert_hash(text: &str) -> WshResult<[u8; 32]> {
    let trimmed = text.trim();
    let body = match trimmed.split_once('=') {
        Some((label, rest)) if label.to_ascii_lowercase().contains("fingerprint") => rest,
        _ => trimmed,
    };
    let hex: String = body
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .filter(|b| b.len() == 32 && hex.len() == 64)
        .ok_or_else(|| {
            WshError::Transport(
                "a certificate hash is the SHA-256 of the certificate: 64 hex digits, optionally \
                 colon-separated (openssl x509 -fingerprint -sha256 -noout -in cert.pem)"
                    .into(),
            )
        })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

static INSECURE_WARNINGS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many connections have printed the unverified-certificate warning in this process.
pub fn insecure_warnings_printed() -> usize {
    INSECURE_WARNINGS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The warning printed on every connection made with [`CertPolicy::InsecureSkipVerification`].
pub fn insecure_warning(url: &str) -> String {
    format!(
        "wsh: WARNING: the server certificate of {url} is not verified (--insecure-skip-cert-verification). \
         Anyone on the network path can impersonate this server. Use it for development only; \
         pin the certificate with --cert-hash instead."
    )
}

tokio::task_local! {
    /// The address this attempt is for, see [`ChosenAddress`].
    static ADDRESS: SocketAddr;
}

/// Gives `wtransport` the address that the attempt was made for. The URL, and with it the name that the certificate is
/// checked against, stays as it is.
#[derive(Debug)]
struct ChosenAddress;

impl DnsResolver for ChosenAddress {
    fn resolve(&self, _host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
        let address = ADDRESS.try_with(|a| *a).ok();
        Box::pin(async move { Ok(address) })
    }
}

/// `wtransport` takes an IPv6 address from the URL itself, where a zone has no place, and asks [`ChosenAddress`] only for a name.
/// So it gets a name. The certificate cannot be checked against that one; a pinned certificate is compared by its hash, with
/// no name (`wsh` #469). The host is told this name.
fn url_for_zone(url: &str, policy: &CertPolicy) -> WshResult<String> {
    if matches!(policy, CertPolicy::SystemRoots) {
        return Err(WshError::Transport(
            "WebTransport to an IPv6 address with a zone needs the certificate pinned with \
             --cert-hash <sha256>; WebSocket (-t ws) does not"
                .into(),
        ));
    }
    let mut url =
        url::Url::parse(url).map_err(|e| WshError::Transport(format!("invalid URL: {e}")))?;
    url.set_host(Some("address-with-zone.invalid"))
        .map_err(|e| WshError::Transport(format!("invalid URL: {e}")))?;
    Ok(url.into())
}

/// The addresses of the host in a WebTransport URL.
async fn addresses_of(url: &str, zoned: Option<&super::Zoned>) -> Result<Vec<SocketAddr>, String> {
    let url = url::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
    let port = url.port_or_known_default().unwrap_or(443);
    if let Some(zoned) = zoned {
        return super::addresses::resolve_zoned(&zoned.address, port).await;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => Ok(vec![(ip, port).into()]),
        Some(url::Host::Ipv6(ip)) => Ok(vec![(ip, port).into()]),
        Some(url::Host::Domain(name)) => super::addresses::resolve(name, port)
            .await
            .map_err(|e| format!("cannot resolve domain: {e}")),
        None => Err("invalid URL: no host".into()),
    }
}

/// Whether a host said no, in contrast to an address where nothing answers.
fn host_answered(e: &ConnectingError) -> bool {
    match e {
        ConnectingError::ConnectionError(e) => !matches!(e, ConnectionError::TimedOut),
        ConnectingError::SessionRejected => true,
        _ => false,
    }
}

impl WebTransportSession {
    /// Connect to a wsh server over WebTransport, validating its certificate against the
    /// system trust store ([`CertPolicy::SystemRoots`]).
    pub async fn connect(url: &str) -> WshResult<Self> {
        Self::connect_with(url, &CertPolicy::default()).await
    }

    /// Connect to a wsh server over WebTransport under `policy`. A name with several addresses is tried on all of them,
    /// each with a short head start; the certificate is checked against the name in the URL.
    pub async fn connect_with(url: &str, policy: &CertPolicy) -> WshResult<Self> {
        let mut normalized_url = normalize_webtransport_url(url)?;
        let zoned = super::zoned(&normalized_url)?;
        if let Some(zoned) = &zoned {
            normalized_url = url_for_zone(&zoned.url, policy)?;
        }
        let addresses = addresses_of(&normalized_url, zoned.as_ref())
            .await
            .map_err(|e| WshError::Transport(format!("WebTransport connect error: {e}")))?;
        Self::connect_at(normalized_url, policy, &addresses).await
    }

    async fn connect_at(
        normalized_url: String,
        policy: &CertPolicy,
        addresses: &[SocketAddr],
    ) -> WshResult<Self> {
        install_rustls_crypto_provider();
        let builder = ClientConfig::builder().with_bind_default();
        let builder = match policy {
            CertPolicy::SystemRoots => builder.with_native_certs(),
            CertPolicy::Pinned(hashes) => {
                if hashes.is_empty() {
                    return Err(WshError::Transport(
                        "no certificate hash given to pin the WebTransport server to".into(),
                    ));
                }
                builder.with_server_certificate_hashes(
                    hashes
                        .iter()
                        .copied()
                        .map(wtransport::tls::Sha256Digest::new),
                )
            }
            CertPolicy::InsecureSkipVerification => {
                INSECURE_WARNINGS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                eprintln!("{}", insecure_warning(&normalized_url));
                builder.with_no_cert_validation()
            }
        };
        let mut client_config = builder.keep_alive_interval(Some(KEEP_ALIVE)).build();
        client_config.set_dns_resolver(ChosenAddress);
        let endpoint = Endpoint::client(client_config)
            .map_err(|e| WshError::Transport(format!("endpoint error: {e}")))?;
        let connection = super::addresses::race(
            addresses,
            |address| ADDRESS.scope(address, endpoint.connect(&normalized_url)),
            host_answered,
        )
        .await
        .map_err(|e| {
            let e = e.to_string();
            let hint = match policy {
                _ if !e.contains("certificate") => "",
                CertPolicy::SystemRoots => {
                    " (the server's certificate is validated against the system trust store; \
                         for a self-signed server pin its certificate with --cert-hash <sha256>)"
                }
                CertPolicy::Pinned(_) => " (the server's certificate does not match --cert-hash)",
                CertPolicy::InsecureSkipVerification => "",
            };
            WshError::Transport(format!("WebTransport connect error: {e}{hint}"))
        })?;

        tracing::info!("WebTransport connected to {}", normalized_url);

        let (control_send, control_recv) = connection
            .open_bi()
            .await
            .map_err(|e| WshError::Transport(format!("control stream open failed: {e}")))?
            .await
            .map_err(|e| {
                WshError::Transport(format!("control stream initialization failed: {e}"))
            })?;

        Ok(Self {
            _endpoint: endpoint,
            connection,
            control_send: std::sync::Arc::new(tokio::sync::Mutex::new(control_send)),
            control_recv,
            decoder: ControlFrames::new(),
            next_stream_id: 1,
            connected: true,
        })
    }
}

impl WebTransportSession {
    /// A handle that opens data streams without the transport lock. The peer sees a WebTransport
    /// stream only once its first byte arrives (there is no empty announce frame here), which a
    /// typed rpc channel's first message provides.
    pub fn stream_opener(&self) -> super::StreamOpener {
        let connection = self.connection.clone();
        let next = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1 << 30));
        super::StreamOpener::new(move || {
            let connection = connection.clone();
            let next = next.clone();
            async move {
                let (send, recv) = connection
                    .open_bi()
                    .await
                    .map_err(|e| WshError::Transport(format!("failed to open stream: {e}")))?
                    .await
                    .map_err(|e| {
                        WshError::Transport(format!("failed to initialize stream: {e}"))
                    })?;
                Ok(IdentifiedStream {
                    id: next.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                    stream: Box::new(WebTransportStream::new(send, recv)),
                })
            }
        })
    }
}

fn install_rustls_crypto_provider() {
    super::install_crypto_provider();
}

impl TransportSession for WebTransportSession {
    async fn send_control(&mut self, data: &[u8]) -> WshResult<()> {
        // `data` is a whole frame: the callers build it with `frame_encode`, which writes the length prefix.
        write_control(&self.control_send, data).await
    }

    async fn recv_control(&mut self) -> WshResult<Vec<u8>> {
        loop {
            // Frames already read, whole, come first -- also after the stream has ended.
            if let Some(frame) = self.decoder.pop() {
                return Ok(frame);
            }
            if let Some(len) = self.decoder.decoder.refused() {
                self.connected = false;
                return Err(wsh_core::codec::too_large(len));
            }

            let mut buf = vec![0u8; 8192];
            match self.control_recv.read(&mut buf).await {
                Ok(Some(n)) => self.decoder.push(&buf[..n]),
                Ok(None) => {
                    self.connected = false;
                    return Err(WshError::Transport("control stream closed".into()));
                }
                Err(e) => {
                    self.connected = false;
                    return Err(WshError::Transport(format!("control recv error: {e}")));
                }
            }
        }
    }

    async fn open_stream(&mut self) -> WshResult<IdentifiedStream> {
        let (send, recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|e| WshError::Transport(format!("failed to open stream: {e}")))?
            .await
            .map_err(|e| WshError::Transport(format!("failed to initialize stream: {e}")))?;

        let id = self.next_stream_id;
        self.next_stream_id += 1;

        Ok(IdentifiedStream {
            id,
            stream: Box::new(WebTransportStream::new(send, recv)),
        })
    }

    async fn accept_stream(&mut self) -> WshResult<IdentifiedStream> {
        let (send, recv) = self
            .connection
            .accept_bi()
            .await
            .map_err(|e| WshError::Transport(format!("failed to accept stream: {e}")))?;

        let id = self.next_stream_id;
        self.next_stream_id += 1;

        Ok(IdentifiedStream {
            id,
            stream: Box::new(WebTransportStream::new(send, recv)),
        })
    }

    async fn close(&mut self) -> WshResult<()> {
        self.connected = false;
        self.connection.close(0u32.into(), b"client disconnect");
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected
    }
}

impl WebTransportSession {
    /// See [`AnyTransport::control_writer`](super::AnyTransport::control_writer).
    pub(crate) fn control_writer(&self) -> ControlSend {
        self.control_send.clone()
    }
}

/// Normalize a WebTransport URL so the Rust client accepts both `https://`
/// and the legacy `wt://` alias.
pub fn normalize_webtransport_url(url: &str) -> WshResult<String> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        Ok(url.to_string())
    } else if lower.starts_with("wt://") {
        Ok(format!("https://{}", &url[5..]))
    } else {
        Err(WshError::Transport(format!(
            "invalid WebTransport URL: {url}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use wtransport::tls::Identity;
    use wtransport::ServerConfig;

    /// Held by a test that connects without verification: the count of the printed warnings is one for the process.
    static WARNINGS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A WebTransport server with a fresh self-signed certificate (ECDSA P-256, 14 days, the
    /// shape `serverCertificateHashes` accepts). Returns its URL and the certificate's SHA-256.
    async fn self_signed_server() -> (String, [u8; 32], tokio::task::JoinHandle<()>) {
        let (address, hash, task) = self_signed_server_on("127.0.0.1:0").await;
        (format!("https://{address}/wsh"), hash, task)
    }

    async fn self_signed_server_on(
        address: &str,
    ) -> (SocketAddr, [u8; 32], tokio::task::JoinHandle<()>) {
        let identity = Identity::self_signed(["localhost", "127.0.0.1", "::1"]).unwrap();
        let hash = *identity.certificate_chain().as_slice()[0].hash().as_ref();
        let config = ServerConfig::builder()
            .with_bind_address(address.parse().unwrap())
            .with_identity(identity)
            .build();
        let endpoint = wtransport::Endpoint::server(config).unwrap();
        let address = endpoint.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let incoming = endpoint.accept().await;
                tokio::spawn(async move {
                    if let Ok(request) = incoming.await {
                        if let Ok(connection) = request.accept().await {
                            tokio::time::sleep(Duration::from_secs(20)).await;
                            drop(connection);
                        }
                    }
                });
            }
        });
        (address, hash, task)
    }

    /// A host that sends `count` numbered frames of `size` bytes on the control stream and reads nothing until all of them
    /// are taken; then it reads one frame and answers with its length.
    async fn host_that_sends_before_it_reads(
        count: u32,
        size: usize,
    ) -> (WebTransportSession, tokio::task::JoinHandle<()>) {
        let identity = Identity::self_signed(["localhost", "127.0.0.1"]).unwrap();
        let config = ServerConfig::builder()
            .with_bind_address("127.0.0.1:0".parse().unwrap())
            .with_identity(identity)
            .build();
        let endpoint = wtransport::Endpoint::server(config).unwrap();
        let port = endpoint.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let request = endpoint.accept().await.await.unwrap();
            let connection = request.accept().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            for n in 0..count {
                let mut payload = vec![0u8; size];
                payload[..4].copy_from_slice(&n.to_be_bytes());
                if send.write_all(&framed(&payload)).await.is_err() {
                    return;
                }
            }
            let mut len = [0u8; 4];
            recv.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            recv.read_exact(&mut body).await.unwrap();
            send.write_all(&framed(&(body.len() as u32).to_be_bytes()))
                .await
                .unwrap();
            connection.closed().await;
        });
        let url = format!("https://127.0.0.1:{port}/wsh");
        let _warnings = WARNINGS.lock().await;
        let session = try_connect(&url, &CertPolicy::InsecureSkipVerification)
            .await
            .unwrap();
        (session, task)
    }

    /// Two sides that each write more than fits on the way: the message goes out because what arrives is read meanwhile.
    #[tokio::test]
    async fn a_control_message_goes_out_while_what_the_host_sends_is_read() {
        let (mut session, host) = host_that_sends_before_it_reads(100, 60_000).await;
        let writer = session.control_writer();
        let message = framed(&vec![7u8; 4_000_000]);
        let write = write_control(&writer, &message);
        let read = async {
            for n in 0..100u32 {
                let frame = session.recv_control().await.unwrap();
                assert_eq!((frame.len(), &frame[..4]), (60_000, &n.to_be_bytes()[..]));
            }
            session.recv_control().await.unwrap()
        };
        let (sent, answer) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(write, read) })
                .await
                .expect("both sides wait for each other");
        sent.unwrap();
        assert_eq!(answer, 4_000_000u32.to_be_bytes());
        host.abort();
    }

    async fn try_connect(url: &str, policy: &CertPolicy) -> WshResult<WebTransportSession> {
        tokio::time::timeout(
            Duration::from_secs(8),
            WebTransportSession::connect_with(url, policy),
        )
        .await
        .unwrap_or_else(|_| Err(WshError::Timeout))
    }

    /// The addresses of this machine that need a zone, with it.
    #[cfg(target_os = "linux")]
    fn link_local() -> Vec<String> {
        let all = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        all.lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                let ip = u128::from_str_radix(fields.first()?, 16).ok()?;
                let ip = std::net::Ipv6Addr::from(ip);
                (ip.segments()[0] == 0xfe80).then(|| format!("{ip}%{}", fields[5]))
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_address_with_a_zone_is_reached() {
        let (server_address, hash, server) = self_signed_server_on("[::]:0").await;
        let port = server_address.port();
        // The loopback interface has the number 1.
        let mut hosts = vec!["::1%1".to_string()];
        hosts.extend(link_local().into_iter().take(1));
        for host in hosts {
            let url = format!("https://[{}]:{port}/wsh", host.replace('%', "%25"));
            let session = try_connect(&url, &CertPolicy::Pinned(vec![hash])).await;
            assert!(session.is_ok(), "{url}: {:?}", session.err());
        }
        // The name in the certificate cannot be checked, so without a pin there is no connection.
        let url = format!("https://[::1%251]:{port}/wsh");
        let e = try_connect(&url, &CertPolicy::SystemRoots).await;
        let e = e.err().unwrap().to_string();
        assert!(e.contains("--cert-hash"), "{e}");
        let url = format!("https://[fe80::1%25nosuch0]:{port}/wsh");
        let e = try_connect(&url, &CertPolicy::Pinned(vec![hash])).await;
        let e = e.err().unwrap().to_string();
        assert!(
            e.contains("no network interface for 'fe80::1%nosuch0'"),
            "{e}"
        );
        server.abort();
    }

    /// A name with both kinds of addresses, and a server on one of them only.
    #[tokio::test]
    async fn a_server_on_one_kind_of_address_is_found_whichever_is_tried_first() {
        let _warnings = WARNINGS.lock().await;
        for here in ["127.0.0.1", "[::1]"] {
            let (server_address, hash, server) = self_signed_server_on(&format!("{here}:0")).await;
            let port = server_address.port();
            let url = || format!("https://localhost:{port}/wsh");
            let v4: SocketAddr = ([127, 0, 0, 1], port).into();
            let v6: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, port).into();
            for order in [[v6, v4], [v4, v6]] {
                // QUIC waits 30 s for an address that is silent.
                let connect = async |policy: &CertPolicy| {
                    tokio::time::timeout(
                        Duration::from_secs(20),
                        WebTransportSession::connect_at(url(), policy, &order),
                    )
                    .await
                    .expect("waited for the silent address")
                };
                let warned = insecure_warnings_printed();
                for policy in [
                    CertPolicy::Pinned(vec![hash]),
                    CertPolicy::InsecureSkipVerification,
                ] {
                    let session = connect(&policy)
                        .await
                        .unwrap_or_else(|e| panic!("server on {here}, tried {order:?}: {e}"));
                    let peer = session.connection.remote_address();
                    assert_eq!(peer.ip().to_canonical(), server_address.ip());
                }
                assert_eq!(
                    insecure_warnings_printed() - warned,
                    1,
                    "one warning for a connection, not one for each address"
                );

                // A certificate that is not accepted is told as such, and not hidden behind the silence of the other address.
                for (policy, hint) in [
                    (CertPolicy::SystemRoots, "--cert-hash <sha256>"),
                    (
                        CertPolicy::Pinned(vec![[7; 32]]),
                        "does not match --cert-hash",
                    ),
                ] {
                    let Err(e) = connect(&policy).await else {
                        panic!("the certificate must be refused under {policy:?}");
                    };
                    let e = e.to_string();
                    assert!(e.contains("certificate") && e.contains(hint), "{e}");
                    assert!(e.contains(&server_address.to_string()), "{e}");
                }
            }
            server.abort();
        }
    }

    /// The address is chosen here, the certificate is still checked for the name in the URL.
    #[tokio::test]
    async fn the_certificate_is_checked_for_the_name_and_not_for_the_address() {
        install_rustls_crypto_provider();
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                identity.certificate_chain().as_slice()[0]
                    .der()
                    .to_vec()
                    .into(),
            )
            .unwrap();
        let config = ServerConfig::builder()
            .with_bind_address("127.0.0.1:0".parse().unwrap())
            .with_identity(identity)
            .build();
        let server = wtransport::Endpoint::server(config).unwrap();
        let address = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                if let Ok(request) = server.accept().await.await {
                    let connection = request.accept().await.unwrap();
                    tokio::spawn(async move { connection.closed().await });
                }
            }
        });
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut config = ClientConfig::builder()
            .with_bind_default()
            .with_custom_tls(tls)
            .build();
        config.set_dns_resolver(ChosenAddress);
        let client = Endpoint::client(config).unwrap();
        let dial = |name: &str| {
            let url = format!("https://{name}:{}/wsh", address.port());
            ADDRESS.scope(address, client.connect(url))
        };
        dial("localhost").await.unwrap();
        let e = dial("other.test").await.unwrap_err().to_string();
        assert!(e.contains("not valid for name"), "{e}");
        task.abort();
    }

    #[tokio::test]
    async fn the_addresses_of_a_url_are_its_literal_or_what_the_name_resolves_to() {
        let of = |url: &'static str| addresses_of(url, None);
        assert_eq!(
            of("https://192.0.2.7/wsh").await.unwrap(),
            ["192.0.2.7:443".parse().unwrap()]
        );
        assert_eq!(
            of("https://[2001:db8::1]:4422/").await.unwrap(),
            ["[2001:db8::1]:4422".parse().unwrap()]
        );
        let local = of("https://localhost:4422/").await.unwrap();
        assert!(!local.is_empty());
        assert!(local
            .iter()
            .all(|a| a.ip().is_loopback() && a.port() == 4422));
        assert!(of("https://:4422/").await.is_err());
    }

    #[tokio::test]
    async fn a_self_signed_server_is_refused_by_default() {
        let (url, _hash, server) = self_signed_server().await;
        let err = try_connect(&url, &CertPolicy::default()).await.err();
        assert!(
            matches!(err, Some(WshError::Transport(_))),
            "the default policy must validate the certificate against the system roots: {err:?}"
        );
        // The convenience entry point has the same default.
        assert!(WebTransportSession::connect(&url).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn a_pinned_certificate_hash_is_accepted_and_a_wrong_one_is_refused() {
        let (url, hash, server) = self_signed_server().await;
        assert!(try_connect(&url, &CertPolicy::Pinned(vec![hash]))
            .await
            .is_ok());

        let mut wrong = hash;
        wrong[0] ^= 0xff;
        assert!(
            try_connect(&url, &CertPolicy::Pinned(vec![wrong]))
                .await
                .is_err(),
            "a hash that is not the server's certificate must be refused"
        );
        // Several pins (a rotation): any one of them may match.
        assert!(try_connect(&url, &CertPolicy::Pinned(vec![wrong, hash]))
            .await
            .is_ok());
        server.abort();
    }

    #[tokio::test]
    async fn an_empty_pin_list_is_an_error_not_no_verification() {
        let (url, _hash, server) = self_signed_server().await;
        let err = try_connect(&url, &CertPolicy::Pinned(Vec::new()))
            .await
            .err();
        assert!(matches!(err, Some(WshError::Transport(m)) if m.contains("no certificate hash")));
        server.abort();
    }

    #[tokio::test]
    async fn the_development_opt_out_connects_and_warns_on_every_connection() {
        let (url, _hash, server) = self_signed_server().await;
        let _warnings = WARNINGS.lock().await;
        let before = insecure_warnings_printed();
        assert!(try_connect(&url, &CertPolicy::InsecureSkipVerification)
            .await
            .is_ok());
        assert!(try_connect(&url, &CertPolicy::InsecureSkipVerification)
            .await
            .is_ok());
        assert_eq!(
            insecure_warnings_printed() - before,
            2,
            "one warning per connection"
        );
        server.abort();
    }

    #[test]
    fn the_warning_names_the_flag_and_what_is_lost() {
        let text = insecure_warning("https://127.0.0.1:4433/wsh");
        assert!(text.contains("--insecure-skip-cert-verification"));
        assert!(text.contains("not verified"));
        assert!(text.contains("127.0.0.1:4433"));
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    /// One read of the control stream can carry several frames (a ServerHello and the Challenge behind it): every one is
    /// handed on, in order, and none is lost.
    #[test]
    fn several_frames_in_one_read_are_all_delivered_in_order() {
        let mut frames = ControlFrames::new();
        let mut chunk = framed(b"one");
        chunk.extend(framed(b"two"));
        chunk.extend(framed(b"three"));
        frames.push(&chunk);
        assert_eq!(frames.pop().as_deref(), Some(&b"one"[..]));
        assert_eq!(frames.pop().as_deref(), Some(&b"two"[..]));
        assert_eq!(frames.pop().as_deref(), Some(&b"three"[..]));
        assert_eq!(frames.pop(), None);
    }

    #[test]
    fn a_frame_split_across_reads_is_delivered_once_complete_and_frames_after_it_are_kept() {
        let mut frames = ControlFrames::new();
        let whole = framed(b"split-frame");
        frames.push(&whole[..6]);
        assert_eq!(frames.pop(), None);
        let mut rest = whole[6..].to_vec();
        rest.extend(framed(b"next"));
        frames.push(&rest);
        assert_eq!(frames.pop().as_deref(), Some(&b"split-frame"[..]));
        assert_eq!(frames.pop().as_deref(), Some(&b"next"[..]));
        assert_eq!(frames.pop(), None);
    }

    #[test]
    fn a_certificate_hash_is_parsed_from_the_spellings_openssl_prints() {
        let want = [0xab; 32];
        let plain = "ab".repeat(32);
        assert_eq!(parse_cert_hash(&plain).unwrap(), want);
        assert_eq!(parse_cert_hash(&plain.to_uppercase()).unwrap(), want);
        let colons = vec!["AB"; 32].join(":");
        assert_eq!(parse_cert_hash(&colons).unwrap(), want);
        assert_eq!(
            parse_cert_hash(&format!("SHA256 Fingerprint={colons}\n")).unwrap(),
            want
        );
        assert_eq!(
            parse_cert_hash(&format!("sha256 Fingerprint = {colons}")).unwrap(),
            want
        );
    }

    #[test]
    fn a_malformed_certificate_hash_is_refused() {
        for bad in [
            "",
            "abcd",
            &"zz".repeat(32),
            &"ab".repeat(31),
            &"ab".repeat(33),
        ] {
            assert!(parse_cert_hash(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_policy_never_turns_on_by_itself() {
        assert_eq!(CertPolicy::default(), CertPolicy::SystemRoots);
    }

    #[test]
    fn normalize_webtransport_url_preserves_path_and_query() {
        assert_eq!(
            normalize_webtransport_url("wt://example.com:4433/wsh?transport=web").unwrap(),
            "https://example.com:4433/wsh?transport=web"
        );
    }

    #[test]
    fn normalize_webtransport_url_rejects_non_webtransport_schemes() {
        for url in [
            "ws://example.com",
            "wss://example.com",
            "http://example.com",
        ] {
            assert!(
                normalize_webtransport_url(url).is_err(),
                "{url} should be rejected"
            );
        }
    }
}
