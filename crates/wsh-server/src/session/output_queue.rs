//! What waits for one attachment of a session: in order, and with a count of its bytes, so that whoever produces output can wait for
//! those who read it.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use wsh_core::messages::{Envelope, Payload};

/// An attachment with more than this waiting is behind: the session's output waits for it (`SessionManager::push_output`).
pub const MAX_WAITING_BYTES: usize = 256 * 1024;

/// The same for one that others are attached beside: they need not wait for a link that is slow for a moment.
pub const MAX_WAITING_BESIDE_OTHERS: usize = 4 * 1024 * 1024;

/// What a message costs beside its data.
const MESSAGE_COST: usize = 128;

fn cost(envelope: &Envelope) -> usize {
    MESSAGE_COST
        + match &envelope.payload {
            Payload::SessionData(d) => d.data.len(),
            _ => 0,
        }
}

/// How long an attachment has held up others that had room. It goes down again in the time in which it does not.
#[derive(Debug, Clone)]
pub struct HeldUp(Arc<Mutex<Held>>);

#[derive(Debug)]
struct Held {
    total: Duration,
    /// Up to when `total` counts.
    until: Instant,
}

impl HeldUp {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Held {
            total: Duration::ZERO,
            until: Instant::now(),
        })))
    }

    /// The time from `since` (if there is one) to now is added. Returns the total.
    fn count(&self, since: Option<Instant>) -> Duration {
        let now = Instant::now();
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let from = since.unwrap_or(now).max(held.until);
        held.total = held.total.saturating_sub(from - held.until) + (now - from);
        held.until = now;
        held.total
    }

    /// The total of an attachment that is gone.
    pub fn left(&self) -> Duration {
        self.count(None)
    }

    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// The writing end, held by the session.
#[derive(Debug, Clone)]
pub struct AttachmentQueue {
    tx: mpsc::UnboundedSender<Envelope>,
    waiting: Arc<watch::Sender<usize>>,
    held_up: HeldUp,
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
            held_up: HeldUp::new(),
        };
        (queue, AttachmentOutput { rx, waiting })
    }

    /// Queue `envelope`. It is always taken: how much waits is for the caller to look at, with [`is_behind`](Self::is_behind).
    pub fn send(&self, envelope: Envelope) -> Result<(), Gone> {
        self.waiting.send_modify(|n| *n += cost(&envelope));
        self.tx.send(envelope).map_err(|_| Gone)
    }

    pub fn is_behind(&self, limit: usize) -> bool {
        !self.tx.is_closed() && *self.waiting.borrow() > limit
    }

    /// Whether nobody reads it any more.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Whether its reader has taken everything and could take more.
    pub fn is_idle(&self) -> bool {
        !self.tx.is_closed() && *self.waiting.borrow() == 0
    }

    /// Whether half of `limit` is free, or nobody reads any more.
    pub fn has_room(&self, limit: usize) -> bool {
        self.tx.is_closed() || *self.waiting.borrow() <= limit / 2
    }

    /// Resolves once it [`has_room`](Self::has_room).
    pub fn room(&self, limit: usize) -> impl std::future::Future<Output = ()> {
        self.down_to(limit / 2)
    }

    /// Resolves once it [`is_idle`](Self::is_idle), or nobody reads any more.
    pub fn idle(&self) -> impl std::future::Future<Output = ()> {
        self.down_to(0)
    }

    fn down_to(&self, bytes: usize) -> impl std::future::Future<Output = ()> {
        let mut level = self.waiting.subscribe();
        let tx = self.tx.clone();
        async move {
            tokio::select! {
                _ = level.wait_for(|n| *n <= bytes) => {}
                () = tx.closed() => {}
            }
        }
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }

    /// How long it has held others up. With `since`, the time from then to now is added.
    pub fn held_up(&self, since: Option<Instant>) -> Duration {
        self.held_up.count(since)
    }

    pub fn held_up_count(&self) -> &HeldUp {
        &self.held_up
    }

    /// Go on with the count of an attachment that is gone.
    pub fn take_over(&mut self, held_up: HeldUp) {
        self.held_up = held_up;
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
