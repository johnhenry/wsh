//! Browser-compatible WebTransport listener using `wtransport`.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use wsh_core::{WshError, WshResult};
use wtransport::endpoint::endpoint_side;
use wtransport::{Endpoint, Identity, ServerConfig};

/// A handle to an accepted WebTransport connection.
pub struct WebTransportConnection {
    /// The established WebTransport session connection.
    pub connection: wtransport::Connection,
    /// Remote address.
    pub remote_addr: SocketAddr,
    /// When the QUIC connection was accepted: the clock of the login deadline (wsh #248) starts here.
    pub accepted_at: tokio::time::Instant,
}

/// Shared endpoint handle used to keep the listener alive.
pub type WebTransportEndpoint = Arc<Endpoint<endpoint_side::Server>>;

/// What a connection may send that nobody has read yet, on all its streams together, until [`logged_in`]. A login is a few KiB.
const UNREAD_BEFORE_LOGIN: u32 = 1024 * 1024;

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
    bind_addr: SocketAddr,
    cert_path: &Path,
    key_path: &Path,
) -> WshResult<(WebTransportEndpoint, mpsc::Receiver<WebTransportConnection>)> {
    let identity = Identity::load_pemfiles(cert_path, key_path)
        .await
        .map_err(|e| WshError::Transport(format!("failed to load WebTransport identity: {e}")))?;
    let server_config = ServerConfig::builder()
        .with_bind_address(bind_addr)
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
        loop {
            let incoming_session = listener_endpoint.accept().await;
            let tx = tx.clone();
            let accepted_at = tokio::time::Instant::now();
            tokio::spawn(async move {
                match incoming_session.await {
                    Ok(session_request) => {
                        let remote = session_request.remote_address();
                        debug!(
                            remote = %remote,
                            authority = %session_request.authority(),
                            path = %session_request.path(),
                            "WebTransport session request accepted"
                        );

                        match session_request.accept().await {
                            Ok(connection) => {
                                let wt_conn = WebTransportConnection {
                                    connection,
                                    remote_addr: remote,
                                    accepted_at,
                                };
                                if tx.send(wt_conn).await.is_err() {
                                    warn!("WebTransport connection channel closed");
                                }
                            }
                            Err(e) => {
                                warn!(remote = %remote, error = %e, "WebTransport session accept failed");
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "WebTransport handshake failed");
                    }
                }
            });
        }
    });

    Ok((endpoint, rx))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::start_listener;
    use wsh_core::WshError;

    #[tokio::test]
    async fn start_listener_fails_when_identity_files_are_missing() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let cert_path = PathBuf::from(format!("/tmp/wsh-missing-cert-{suffix}.pem"));
        let key_path = PathBuf::from(format!("/tmp/wsh-missing-key-{suffix}.pem"));

        let err = match start_listener("127.0.0.1:0".parse().unwrap(), &cert_path, &key_path).await
        {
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
}
