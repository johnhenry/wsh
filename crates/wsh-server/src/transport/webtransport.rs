//! Browser-compatible WebTransport listener using `wtransport`.

use std::collections::HashMap;
use std::future::IntoFuture;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use wsh_core::{WshError, WshResult};
use wtransport::config::Ipv6DualStackConfig;
use wtransport::endpoint::endpoint_side;
use wtransport::{Endpoint, Identity, ServerConfig};

use super::{network, peer_address, Bind};

/// A handle to an accepted WebTransport connection.
pub struct WebTransportConnection {
    /// The established WebTransport session connection.
    pub connection: wtransport::Connection,
    /// Remote address.
    pub remote_addr: SocketAddr,
    /// When the QUIC connection was accepted: the clock of the login deadline (wsh #248) starts here.
    pub accepted_at: tokio::time::Instant,
    /// Counts this session, for [`MAX_UNFINISHED`].
    _session: Option<Arc<()>>,
}

/// Shared endpoint handle used to keep the listener alive.
pub type WebTransportEndpoint = Arc<Endpoint<endpoint_side::Server>>;

/// What a connection may send that nobody has read yet, on all its streams together, until [`logged_in`]. A login is a few KiB.
const UNREAD_BEFORE_LOGIN: u32 = 1024 * 1024;

/// Connections at once whose handshake, or request for a session, is not complete. Each costs about 25 to 40 kB, for one packet of 1.2 kB.
/// Past it a connection is refused: four addresses that are their own can hold all places, for up to twice [`HANDSHAKE_TIMEOUT`] at a time, and
/// new WebTransport clients then have to use `wss://`.
const MAX_HANDSHAKES: usize = 512;
/// With as many in progress, a peer first has to show that it receives what is sent to its address (a Retry, one more round trip): a
/// packet can name any address as its source.
const HANDSHAKES_WITHOUT_RETRY: usize = 64;
/// The part of [`MAX_HANDSHAKES`] that one address can have, so that it cannot keep all others out. More than
/// [`HANDSHAKES_WITHOUT_RETRY`], or packets with a made-up source could use up the part of the one they name.
/// Clients behind one NAT address share it: of more than this many handshakes at the same moment, the rest are refused.
const MAX_HANDSHAKES_PER_ADDRESS: usize = 128;
/// How long a handshake and the request for a session may take together. A peer can keep an idle connection open for good.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
/// `quinn` keeps a connection that failed while it winds down, for three probe timeouts: this long when no round trip was measured.
/// `wtransport` gives no handle for it, so its place is kept for the time it should take ([`winding_down`]).
const WINDING_DOWN: Duration = Duration::from_secs(3);
/// A place is kept no longer than this after a handshake failed, whatever its round trips were.
const WINDING_DOWN_AT_MOST: Duration = Duration::from_secs(30);
/// Connections at once that are not a session, however long their peers make them wind down: past it a new one is refused.
const MAX_UNFINISHED: usize = 2 * MAX_HANDSHAKES;

/// How long a connection stays after its handshake failed, `elapsed` after its start. A round trip that took all of that time makes a
/// probe timeout of three times as much.
fn winding_down(elapsed: Duration) -> Duration {
    (elapsed * 9).clamp(WINDING_DOWN, WINDING_DOWN_AT_MOST)
}

/// How many of something there are at the moment, by address: handshakes in progress, or connections that are over ([`LastReads`]).
#[derive(Clone, Default)]
struct Places(Arc<Mutex<HashMap<IpAddr, usize>>>);

/// What to do with a new connection.
enum Answer {
    /// Go on; the handshake counts until this is dropped.
    Accept(Place),
    Retry,
    Refuse,
}

struct Place {
    all: Places,
    from: IpAddr,
}

impl Places {
    fn by_address(&self) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn start(&self, from: IpAddr, validated: bool) -> Answer {
        let from = network(from);
        let mut by_address = self.by_address();
        let all: usize = by_address.values().sum();
        if all >= HANDSHAKES_WITHOUT_RETRY && !validated {
            return Answer::Retry;
        }
        let of_this = by_address.get(&from).copied().unwrap_or(0);
        if all >= MAX_HANDSHAKES || of_this >= MAX_HANDSHAKES_PER_ADDRESS {
            return Answer::Refuse;
        }
        by_address.insert(from, of_this + 1);
        Answer::Accept(Place {
            all: self.clone(),
            from,
        })
    }
}

/// Connections at once that are over for the host and wait until the client has read the last message, such as the refusal of a login. Past it
/// they are closed at once, and that message can get lost.
const MAX_LAST_READS: usize = 64;
/// The part of [`MAX_LAST_READS`] that one address can have.
const MAX_LAST_READS_PER_ADDRESS: usize = 8;
/// How long a client has to read the last message and close; then the host closes. Long enough for a lost packet to be sent again.
const LAST_READ: Duration = Duration::from_secs(1);

/// Refused connections waiting for their answer to be read are limited: this counts them.
#[derive(Default)]
pub struct LastReads(Places);

/// A connection that stays open until this is dropped, also when the host is done with it. It counts as a session until then, not for
/// [`MAX_UNFINISHED`].
pub struct LastRead {
    connection: wtransport::Connection,
    from: IpAddr,
    _session: Option<Arc<()>>,
}

impl WebTransportConnection {
    pub fn last_read(&self) -> LastRead {
        LastRead {
            connection: self.connection.clone(),
            from: self.remote_addr.ip(),
            _session: self._session.clone(),
        }
    }
}

impl LastReads {
    /// Dropping the last handle of a connection closes it and discards what was not sent yet. This waits until the client, which has read the
    /// last message then, closes it; `None` when too many wait already.
    pub fn wait(&self, last: LastRead) -> Option<impl std::future::Future<Output = ()>> {
        let from = network(last.from);
        let mut by_address = self.0.by_address();
        let of_this = by_address.get(&from).copied().unwrap_or(0);
        if by_address.values().sum::<usize>() >= MAX_LAST_READS
            || of_this >= MAX_LAST_READS_PER_ADDRESS
        {
            return None;
        }
        by_address.insert(from, of_this + 1);
        let place = Place {
            all: self.0.clone(),
            from,
        };
        Some(async move {
            let _ = tokio::time::timeout(LAST_READ, last.connection.closed()).await;
            drop((last, place));
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut by_address = self.all.by_address();
        if let Some(n) = by_address.get_mut(&self.from) {
            *n -= 1;
            if *n == 0 {
                by_address.remove(&self.from);
            }
        }
    }
}

fn before_login() -> wtransport::config::QuicTransportConfig {
    let mut config = wtransport::config::QuicTransportConfig::default();
    config.receive_window(wtransport::quinn::VarInt::from_u32(UNREAD_BEFORE_LOGIN));
    config
}

/// The login is complete: from here each stream has its own limit only, the default of `quinn`.
pub fn logged_in(connection: &wtransport::Connection) {
    connection
        .quic_connection()
        .set_receive_window(wtransport::quinn::VarInt::MAX);
}

/// Start the WebTransport listener.
pub async fn start_listener(
    bind: Bind,
    port: u16,
    cert_path: &Path,
    key_path: &Path,
) -> WshResult<(WebTransportEndpoint, mpsc::Receiver<WebTransportConnection>)> {
    let identity = Identity::load_pemfiles(cert_path, key_path)
        .await
        .map_err(|e| WshError::Transport(format!("failed to load WebTransport identity: {e}")))?;
    bind.ipv4_is_free(socket2::Type::DGRAM, port)
        .map_err(|e| WshError::Transport(format!("WebTransport bind failed: {e}")))?;
    let bind_addr = bind.at(port);
    let builder = ServerConfig::builder();
    let server_config = match bind_addr {
        SocketAddr::V4(_) => builder.with_bind_address(bind_addr),
        SocketAddr::V6(addr) if bind.both => {
            builder.with_bind_address_v6(addr, Ipv6DualStackConfig::Allow)
        }
        SocketAddr::V6(addr) => builder.with_bind_address_v6(addr, Ipv6DualStackConfig::Deny),
    };
    let server_config = server_config
        .with_custom_transport(identity, before_login())
        .build();
    let endpoint = Arc::new(
        Endpoint::server(server_config)
            .map_err(|e| WshError::Transport(format!("WebTransport bind failed: {e}")))?,
    );

    info!(addr = %bind_addr, "WebTransport listener started");

    let (tx, rx) = mpsc::channel::<WebTransportConnection>(64);
    let listener_endpoint = endpoint.clone();

    tokio::spawn(async move {
        let handshakes = Places::default();
        let sessions = Arc::new(());
        loop {
            let incoming = listener_endpoint.accept().await;
            let from = peer_address(incoming.remote_address()).ip();
            let unfinished = listener_endpoint
                .open_connections()
                .saturating_sub(Arc::strong_count(&sessions) - 1);
            if unfinished >= MAX_UNFINISHED {
                debug!(%from, "refused a WebTransport connection: too many are not finished");
                incoming.refuse();
                continue;
            }
            let handshake = match handshakes.start(from, incoming.remote_address_validated()) {
                Answer::Accept(handshake) => handshake,
                Answer::Retry => {
                    incoming.retry();
                    continue;
                }
                Answer::Refuse => {
                    debug!(%from, "refused a WebTransport connection: too many handshakes in progress");
                    incoming.refuse();
                    continue;
                }
            };
            let tx = tx.clone();
            let sessions = Arc::downgrade(&sessions);
            let accepted_at = tokio::time::Instant::now();
            tokio::spawn(async move {
                let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, accept(incoming)).await;
                match accepted {
                    Ok(Some((connection, remote_addr))) => {
                        drop(handshake);
                        let wt_conn = WebTransportConnection {
                            connection,
                            remote_addr,
                            accepted_at,
                            _session: sessions.upgrade(),
                        };
                        if tx.send(wt_conn).await.is_err() {
                            warn!("WebTransport connection channel closed");
                        }
                        return;
                    }
                    Ok(None) => {}
                    Err(_) => debug!(%from, "WebTransport handshake timed out"),
                }
                tokio::time::sleep(winding_down(accepted_at.elapsed())).await;
                drop(handshake);
            });
        }
    });

    Ok((endpoint, rx))
}

/// The handshake and the request for a session. What fails is logged here.
async fn accept(
    incoming: wtransport::endpoint::IncomingSession,
) -> Option<(wtransport::Connection, SocketAddr)> {
    let request = match incoming.into_future().await {
        Ok(request) => request,
        Err(e) => {
            warn!(error = %e, "WebTransport handshake failed");
            return None;
        }
    };
    let remote = peer_address(request.remote_address());
    debug!(
        remote = %remote,
        authority = %request.authority(),
        path = %request.path(),
        "WebTransport session request accepted"
    );
    match request.accept().await {
        Ok(connection) => Some((connection, remote)),
        Err(e) => {
            warn!(remote = %remote, error = %e, "WebTransport session accept failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use wsh_core::WshError;

    fn ipv4_loopback() -> Bind {
        Bind::new(Some("127.0.0.1".parse().unwrap()))
    }

    #[tokio::test]
    async fn start_listener_fails_when_identity_files_are_missing() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let cert_path = PathBuf::from(format!("/tmp/wsh-missing-cert-{suffix}.pem"));
        let key_path = PathBuf::from(format!("/tmp/wsh-missing-key-{suffix}.pem"));

        let err = match start_listener(ipv4_loopback(), 0, &cert_path, &key_path).await {
            Ok(_) => panic!("listener startup unexpectedly succeeded"),
            Err(err) => err,
        };

        match err {
            WshError::Transport(message) => {
                assert!(message.contains("failed to load WebTransport identity"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn accepted(answer: Answer) -> Place {
        match answer {
            Answer::Accept(handshake) => handshake,
            Answer::Retry => panic!("retry"),
            Answer::Refuse => panic!("refused"),
        }
    }

    #[test]
    fn handshakes_in_progress_are_limited_in_all_and_for_an_address() {
        let all = Places::default();
        let mut held: Vec<_> = (0..HANDSHAKES_WITHOUT_RETRY)
            .map(|_| accepted(all.start(ip("192.0.2.1"), false)))
            .collect();
        assert!(matches!(all.start(ip("192.0.2.2"), false), Answer::Retry));
        while held.len() < MAX_HANDSHAKES_PER_ADDRESS {
            held.push(accepted(all.start(ip("192.0.2.1"), true)));
        }
        assert!(matches!(
            all.start(ip("::ffff:192.0.2.1"), true),
            Answer::Refuse
        ));
        // Any address of one /64 is the same one.
        for n in 0..MAX_HANDSHAKES_PER_ADDRESS {
            held.push(accepted(all.start(ip(&format!("2001:db8::{n:x}")), true)));
        }
        assert!(matches!(
            all.start(ip("2001:db8::1:0:0:1"), true),
            Answer::Refuse
        ));
        for n in held.len()..MAX_HANDSHAKES {
            held.push(accepted(all.start(ip(&format!("2001:db8:{n:x}::1")), true)));
        }
        assert!(matches!(
            all.start(ip("198.51.100.1"), true),
            Answer::Refuse
        ));
        held.pop();
        drop(accepted(all.start(ip("198.51.100.1"), true)));
        held.clear();
        assert!(all.by_address().is_empty());
    }

    async fn listener() -> (WebTransportEndpoint, mpsc::Receiver<WebTransportConnection>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        static LISTENERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let nth = LISTENERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wsh-wt-{}-{nth}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        let started = start_listener(ipv4_loopback(), 0, &cert_path, &key_path).await;
        std::fs::remove_dir_all(&dir).unwrap();
        started.unwrap()
    }

    fn client() -> Endpoint<endpoint_side::Client> {
        let config = wtransport::ClientConfig::builder()
            .with_bind_address("127.0.0.1:0".parse().unwrap())
            .with_no_cert_validation()
            .build();
        Endpoint::client(config).unwrap()
    }

    #[tokio::test]
    async fn refused_connections_that_wait_are_limited_and_new_clients_get_in() {
        let (endpoint, mut connections) = listener().await;
        let url = format!(
            "https://127.0.0.1:{}/",
            endpoint.local_addr().unwrap().port()
        );
        let clients = client();
        let mut open = Vec::new();
        let mut over = Vec::new();
        for _ in 0..MAX_LAST_READS + 1 {
            open.push(clients.connect(&url).await.unwrap());
            over.push(connections.recv().await.unwrap());
        }
        let last_reads = LastReads::default();
        let last = |n: usize, from: &str| {
            let mut last = over[n].last_read();
            last.from = ip(from);
            last_reads.wait(last)
        };
        // One address has its part only, all /64 of it.
        let mut waiting: Vec<_> = (0..MAX_LAST_READS_PER_ADDRESS)
            .map(|n| last(n, &format!("2001:db8::{n:x}")).unwrap())
            .collect();
        assert!(last(MAX_LAST_READS, "2001:db8::ffff").is_none());
        for n in waiting.len()..MAX_LAST_READS {
            waiting.push(last(n, &format!("192.0.2.{n}")).unwrap());
        }
        assert!(last(MAX_LAST_READS, "198.51.100.1").is_none());

        // The share is full, and nobody reads: a new client gets in.
        open.push(clients.connect(&url).await.unwrap());
        assert!(connections.recv().await.is_some());

        // Nobody closes either: after a while the host does.
        drop(over);
        futures_util::future::join_all(waiting).await;
        assert!(last_reads.0.by_address().is_empty());
        for connection in &open[..MAX_LAST_READS] {
            connection.closed().await;
        }
    }

    /// Starts connections to `server` that never hear its answers. Gives back how many were answered with a Retry.
    async fn unfinished(server: SocketAddr, count: usize) -> usize {
        let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = relay.local_addr().unwrap().port();
        let clients = client();
        let connecting = tokio::spawn(async move {
            let one = |_| clients.connect(format!("https://127.0.0.1:{port}/"));
            futures_util::future::join_all((0..count).map(one)).await;
        });
        let mut packet = [0u8; 2048];
        let (mut sent, mut retries) = (0, 0);
        loop {
            // A busy machine takes its time to begin; the answers to the last packets come soon.
            let patience = if sent < count { 60_000 } else { 1_000 };
            let received = relay.recv_from(&mut packet);
            let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(patience), received).await
            else {
                break;
            };
            if from == server {
                // A long header of type 3 is a Retry.
                retries += usize::from(packet[0] & 0xf0 == 0xf0);
            } else if sent < count {
                sent += 1;
                relay.send_to(&packet[..n], server).await.unwrap();
            }
        }
        connecting.abort();
        assert_eq!(sent, count);
        retries
    }

    /// A client that breaks a handshake off leaves a connection that `quinn` keeps for some round trips.
    #[tokio::test]
    async fn handshakes_that_fail_count_as_long_as_their_connections_are_there() {
        let (endpoint, _connections) = listener().await;
        let server = endpoint.local_addr().unwrap();
        // Each packet takes 100 ms on its way.
        let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = relay.local_addr().unwrap().port();
        let slow = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            let mut client = None;
            while let Ok((n, from)) = relay.recv_from(&mut packet).await {
                if from != server {
                    client = Some(from);
                }
                let to = if from == server {
                    client.unwrap()
                } else {
                    server
                };
                let (relay, packet) = (relay.clone(), packet[..n].to_vec());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = relay.send_to(&packet, to).await;
                });
            }
        });
        // It does not accept the certificate.
        let config = wtransport::ClientConfig::builder()
            .with_bind_address("127.0.0.1:0".parse().unwrap())
            .with_server_certificate_hashes([])
            .build();
        let clients = Endpoint::client(config).unwrap();
        let mut open = vec![];
        for _ in 0..4 {
            let one = |_| clients.connect(format!("https://127.0.0.1:{port}/"));
            let ended = futures_util::future::join_all((0..60).map(one)).await;
            assert!(ended.iter().all(Result::is_err));
            open.push(endpoint.open_connections());
        }
        slow.abort();
        let most = *open.iter().max().unwrap();
        assert!(
            most > 0 && most <= MAX_HANDSHAKES_PER_ADDRESS,
            "{open:?} open"
        );
    }

    #[tokio::test]
    async fn unfinished_handshakes_are_limited_and_end_and_others_still_connect() {
        let (endpoint, mut connections) = listener().await;
        let server = endpoint.local_addr().unwrap();
        let started = std::time::Instant::now();
        let retries = unfinished(server, 200).await;
        assert!(retries > 0);
        let open = endpoint.open_connections();
        // On a busy machine the first ones have ended by now, and others have taken their places while `quinn` still winds them down.
        if started.elapsed() < HANDSHAKE_TIMEOUT {
            assert!(open <= HANDSHAKES_WITHOUT_RETRY, "{open} open");
        }

        // Somebody who does receive the Retry goes on.
        let honest = client();
        let connection = honest
            .connect(format!("https://127.0.0.1:{}/", server.port()))
            .await
            .unwrap();
        assert!(connections.recv().await.is_some());
        drop(connection);

        tokio::time::timeout(Duration::from_secs(60), async {
            while endpoint.open_connections() > 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the unfinished ones end");
        // Their places are free some time later.
        tokio::time::timeout(Duration::from_secs(60), async {
            while unfinished(server, 1).await > 0 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("their places are free");
    }
}
