//! What waits for one attachment of a session: in order, and with a count of its bytes, so that whoever produces output can wait for
//! those who read it.

use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use wsh_core::messages::{Envelope, Payload};

/// An attachment with more than this waiting is behind: the session's output waits for it (`SessionManager::push_output`).
pub const MAX_WAITING_BYTES: usize = 256 * 1024;

/// What a message costs beside its data.
const MESSAGE_COST: usize = 128;

fn cost(envelope: &Envelope) -> usize {
    MESSAGE_COST
        + match &envelope.payload {
            Payload::SessionData(d) => d.data.len(),
            _ => 0,
        }
}

/// The writing end, held by the session.
#[derive(Debug, Clone)]
pub struct AttachmentQueue {
    tx: mpsc::UnboundedSender<Envelope>,
    waiting: Arc<watch::Sender<usize>>,
}

/// The reading end, held by the attachment's connection.
#[derive(Debug)]
pub struct AttachmentOutput {
    rx: mpsc::UnboundedReceiver<Envelope>,
    waiting: Arc<watch::Sender<usize>>,
}

/// The connection that reads the queue is gone.
#[derive(Debug, PartialEq, Eq)]
pub struct Gone;

impl AttachmentQueue {
    pub fn new() -> (Self, AttachmentOutput) {
        let (tx, rx) = mpsc::unbounded_channel();
        let waiting = Arc::new(watch::Sender::new(0));
        let queue = Self {
            tx,
            waiting: waiting.clone(),
        };
        (queue, AttachmentOutput { rx, waiting })
    }

    /// Queue `envelope`. It is always taken: how much waits is for the caller to look at, with [`is_behind`](Self::is_behind).
    pub fn send(&self, envelope: Envelope) -> Result<(), Gone> {
        self.waiting.send_modify(|n| *n += cost(&envelope));
        self.tx.send(envelope).map_err(|_| Gone)
    }

    pub fn is_behind(&self) -> bool {
        !self.tx.is_closed() && *self.waiting.borrow() > MAX_WAITING_BYTES
    }

    /// Resolves once half of [`MAX_WAITING_BYTES`] is free, or both ends are gone.
    pub fn room(&self) -> impl std::future::Future<Output = ()> {
        let mut level = self.waiting.subscribe();
        async move {
            let _ = level.wait_for(|n| *n <= MAX_WAITING_BYTES / 2).await;
        }
    }
}

impl AttachmentOutput {
    /// The next message; `None` once the attachment is over and all was read.
    pub async fn recv(&mut self) -> Option<Envelope> {
        let envelope = self.rx.recv().await?;
        self.waiting.send_modify(|n| *n -= cost(&envelope));
        Some(envelope)
    }

    #[cfg(test)]
    pub fn try_recv(&mut self) -> Option<Envelope> {
        let envelope = self.rx.try_recv().ok()?;
        self.waiting.send_modify(|n| *n -= cost(&envelope));
        Some(envelope)
    }
}
