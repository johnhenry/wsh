//! Peer registry for reverse connections.
//!
//! Stores connected peers indexed by their public key fingerprint,
//! allowing other clients to discover and connect to them.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use tracing::{debug, info};
use wsh_core::identity::FingerprintIndex;

/// Additional metadata advertised by a reverse peer.
#[derive(Debug, Clone)]
pub struct PeerMetadata {
    pub peer_type: String,
    pub shell_backend: String,
    pub supports_attach: bool,
    pub supports_replay: bool,
    pub supports_echo: bool,
    pub supports_term_sync: bool,
    /// Raw 32-byte Ed25519 public key from the peer's signed record
    /// (wsh #17). Populated only once the record has been verified to
    /// belong to the registering connection's own authenticated identity.
    pub public_key: Vec<u8>,
    /// The signing peer's own monotonic counter, from the signed record.
    /// Used to reject stale re-registrations (a lower-or-equal `seq`
    /// than the last accepted one for this fingerprint).
    pub seq: u64,
    /// Raw Ed25519 signature over the peer record's transcript (wsh #17),
    /// forwarded verbatim in `ReversePeers` so operators can re-verify
    /// independent of trusting this relay.
    pub record_signature: Vec<u8>,
}

impl Default for PeerMetadata {
    fn default() -> Self {
        Self {
            peer_type: "host".to_string(),
            shell_backend: "pty".to_string(),
            supports_attach: false,
            supports_replay: false,
            supports_echo: false,
            supports_term_sync: false,
            public_key: Vec::new(),
            seq: 0,
            record_signature: Vec::new(),
        }
    }
}

/// A registered peer available for reverse connections.
#[derive(Debug, Clone)]
pub struct PeerEntry {
    /// Full fingerprint of the peer's public key.
    pub fingerprint: String,
    /// Username of the peer.
    pub username: String,
    /// Capabilities advertised by the peer.
    pub capabilities: Vec<String>,
    /// Canonical peer category.
    pub peer_type: String,
    /// Shell/runtime backend exposed by the peer.
    pub shell_backend: String,
    /// Whether the peer supports attach semantics.
    pub supports_attach: bool,
    /// Whether the peer supports replay semantics.
    pub supports_replay: bool,
    /// Whether the peer emits echo telemetry.
    pub supports_echo: bool,
    /// Whether the peer emits terminal sync telemetry.
    pub supports_term_sync: bool,
    /// Raw 32-byte Ed25519 public key from the peer's signed record (wsh #17).
    pub public_key: Vec<u8>,
    /// The signing peer's own monotonic counter, from the signed record.
    pub seq: u64,
    /// Raw Ed25519 signature over the peer record's transcript (wsh #17).
    pub record_signature: Vec<u8>,
    /// When the peer registered.
    pub registered_at: Instant,
    /// Opaque connection handle (index into an internal connection table).
    pub connection_id: u64,
}

/// Registry of peers available for reverse connections.
pub struct PeerRegistry {
    /// Peers indexed by full fingerprint.
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    /// Fingerprint index for prefix lookups.
    index: Arc<RwLock<FingerprintIndex>>,
    /// Monotonic connection ID counter.
    next_conn_id: Arc<tokio::sync::Mutex<u64>>,
}

impl PeerRegistry {
    /// Create a new empty peer registry.
    pub fn new() -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
            index: Arc::new(RwLock::new(FingerprintIndex::new())),
            next_conn_id: Arc::new(tokio::sync::Mutex::new(1)),
        }
    }

    /// Register a peer with a specific connection ID (from the server's ID space).
    /// This ensures the registry's connection_id matches peer_senders keys.
    /// If `server_conn_id` is `None`, generates an internal one (legacy fallback).
    pub async fn register(
        &self,
        fingerprint: String,
        username: String,
        capabilities: Vec<String>,
    ) -> u64 {
        self.register_with_conn_id(
            fingerprint,
            username,
            capabilities,
            PeerMetadata::default(),
            None,
        )
        .await
    }

    /// Register a peer with an explicit server-assigned connection ID.
    pub async fn register_with_conn_id(
        &self,
        fingerprint: String,
        username: String,
        capabilities: Vec<String>,
        metadata: PeerMetadata,
        server_conn_id: Option<u64>,
    ) -> u64 {
        let conn_id = match server_conn_id {
            Some(id) => id,
            None => {
                let mut conn_id_lock = self.next_conn_id.lock().await;
                let id = *conn_id_lock;
                *conn_id_lock += 1;
                id
            }
        };

        let entry = PeerEntry {
            fingerprint: fingerprint.clone(),
            username: username.clone(),
            capabilities,
            peer_type: metadata.peer_type,
            shell_backend: metadata.shell_backend,
            supports_attach: metadata.supports_attach,
            supports_replay: metadata.supports_replay,
            supports_echo: metadata.supports_echo,
            supports_term_sync: metadata.supports_term_sync,
            public_key: metadata.public_key,
            seq: metadata.seq,
            record_signature: metadata.record_signature,
            registered_at: Instant::now(),
            connection_id: conn_id,
        };

        let mut peers = self.peers.write().await;
        peers.insert(fingerprint.clone(), entry);

        let mut index = self.index.write().await;
        index.remove(&fingerprint); // twice, it would be ambiguous
        index.insert(fingerprint.clone(), username.clone());

        info!(fingerprint = %&fingerprint[..8.min(fingerprint.len())], username = %username, "peer registered");

        conn_id
    }

    /// The connection `conn_id` has ended: its registration goes, but not one that the same peer has made on another connection since.
    pub async fn unregister(&self, fingerprint: &str, conn_id: u64) {
        let mut peers = self.peers.write().await;
        if peers
            .get(fingerprint)
            .is_some_and(|p| p.connection_id == conn_id)
        {
            peers.remove(fingerprint);
            let mut index = self.index.write().await;
            index.remove(fingerprint);
            debug!(fingerprint = %&fingerprint[..8.min(fingerprint.len())], "peer unregistered");
        }
    }

    /// Look up a peer by its exact (full) fingerprint, e.g. to check the
    /// last-accepted `seq` before accepting a re-registration (wsh #17).
    pub async fn get(&self, fingerprint: &str) -> Option<PeerEntry> {
        self.peers.read().await.get(fingerprint).cloned()
    }

    /// List all registered peers.
    pub async fn list(&self) -> Vec<PeerEntry> {
        let peers = self.peers.read().await;
        peers.values().cloned().collect()
    }

    /// Look up a peer by fingerprint prefix.
    pub async fn resolve(&self, prefix: &str) -> Option<PeerEntry> {
        let peers = self.peers.read().await; // first, as everywhere else: in the other order they wait for each other
        let index = self.index.read().await;
        match index.resolve(prefix) {
            Ok(Some((fp, _))) => peers.get(fp).cloned(),
            _ => None,
        }
    }

    /// Remove the registrations whose connection is not there any more, should its end not have removed them. However old
    /// one is, it stays while the host is connected: a host registers once.
    pub async fn retain(&self, is_connected: impl Fn(u64) -> bool) {
        let mut peers = self.peers.write().await;
        let mut index = self.index.write().await;
        peers.retain(|fp, entry| {
            let stays = is_connected(entry.connection_id);
            if !stays {
                index.remove(fp);
            }
            stays
        });
    }

    /// Number of registered peers.
    pub async fn count(&self) -> usize {
        self.peers.read().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_registration_stays_as_long_as_its_connection() {
        let registry = PeerRegistry::new();
        let here = registry.register("fp1".into(), "a".into(), vec![]).await;
        registry.register("fp2".into(), "b".into(), vec![]).await;
        for _ in 0..2 {
            registry.retain(|id| id == here).await;
            assert_eq!(registry.count().await, 1);
            assert!(registry.resolve("fp1").await.is_some());
            assert!(registry.resolve("fp2").await.is_none());
        }
    }

    #[tokio::test]
    async fn a_peer_that_registers_again_is_listed_and_found_whenever_its_old_connection_ends() {
        for old_ends in ["before", "after", "never"] {
            let registry = PeerRegistry::new();
            let register = || registry.register("fp1".into(), "host".into(), vec![]);
            let old = register().await;
            if old_ends == "before" {
                registry.unregister("fp1", old).await;
                assert!(registry.resolve("fp").await.is_none());
            }
            let new = register().await;
            if old_ends == "after" {
                registry.unregister("fp1", old).await;
            }
            assert_eq!(registry.list().await.len(), 1, "{old_ends}");
            let found = registry.resolve("fp").await.map(|p| p.connection_id);
            assert_eq!(found, Some(new), "{old_ends}");
            registry.unregister("fp1", new).await;
            assert_eq!(registry.count().await, 0, "{old_ends}");
            assert!(registry.resolve("fp").await.is_none(), "{old_ends}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn looking_up_and_registering_at_the_same_time_do_not_wait_for_each_other() {
        let registry = Arc::new(PeerRegistry::new());
        let tasks = (0..8).map(|n| {
            let registry = registry.clone();
            tokio::spawn(async move {
                for _ in 0..20_000 {
                    if n % 2 == 0 {
                        registry.resolve("fp").await;
                    } else {
                        let id = registry.register("fp1".into(), "host".into(), vec![]).await;
                        registry.unregister("fp1", id).await;
                    }
                }
            })
        });
        let all = futures_util::future::join_all(tasks);
        let done = tokio::time::timeout(std::time::Duration::from_secs(60), all).await;
        assert!(done.is_ok(), "they wait for each other");
    }
}
