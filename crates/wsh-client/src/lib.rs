//! wsh-client: Rust client library for the Web Shell protocol.
//!
//! Provides a native async client that connects over WebTransport (QUIC) or
//! WebSocket, authenticates via Ed25519 challenge-response, and manages
//! multiplexed terminal/exec/file sessions.
//!
//! # Quick Start
//!
//! ```no_run
//! use wsh_client::{WshClient, ConnectConfig, SessionOpts};
//!
//! # async fn example() -> wsh_core::WshResult<()> {
//! let client = WshClient::connect("wss://example.com:8022/wsh", ConnectConfig {
//!     username: "alice".into(),
//!     key_name: Some("default".into()),
//!     ..Default::default()
//! }).await?;
//!
//! let session = client.open_session(SessionOpts::default()).await?;
//! session.write(b"echo hello\n").await?;
//!
//! let mut buf = vec![0u8; 4096];
//! let n = session.read(&mut buf).await?;
//! println!("{}", String::from_utf8_lossy(&buf[..n]));
//!
//! client.disconnect().await?;
//! # Ok(())
//! # }
//! ```

pub mod auth;
pub mod bridge_seal;
pub mod client;
pub mod e2e;
pub mod e2e_frame;
pub mod file_transfer;
pub mod gateway;
pub mod http_fetch;
pub mod keystore;
pub mod known_hosts;
pub mod mcp;
pub mod objects;
pub mod rpc;
pub mod seal_gate;
pub mod session;
pub mod share;
pub mod stream_frame;
pub mod transport;
pub mod virtual_session;

pub use wsh_core::{channel_binding, host_key};

// Re-export primary public types.
pub use client::{
    ConnectConfig, FirstUse, GatewayHandle, RemoteSessionInfo, ReverseConnectOptions,
    ReverseOutcome, SealOptions, SessionSeal, WshClient,
};
pub use e2e::{
    E2eKeyExchange, E2eOptions, E2eResponder, InitiatorAuth, Responded, ALGORITHM_HYBRID,
    ALGORITHM_X25519,
};
pub use e2e_frame::RoleTag;
pub use gateway::{GatewayListener, GatewayStream, PendingInbound};
pub use keystore::{KeyInfo, KeyStore};
pub use known_hosts::{HostStatus, KnownHosts};
pub use session::{SessionInfo, SessionOpts, SessionState, WshSession};
pub use stream_frame::{CoalesceOptions, CoalesceOverride};
pub use transport::{AnyTransport, TransportKind, WebSocketSession, WebTransportSession};
pub use virtual_session::VirtualSessionBackend;

// Re-export wsh-core error types for convenience.
pub use wsh_core::{WshError, WshResult};
