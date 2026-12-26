//! What waits for one attachment of a session: in order, and with a count of its bytes, so that whoever produces output can wait for
//! those who read it.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use wsh_core::messages::{Envelope, ErrorPayload, MsgType, Payload};

/// An attachment with more than this waiting is behind: the session's output waits for it (`SessionManager::push_output`).
pub const MAX_WAITING_BYTES: usize = 256 * 1024;

/// The same for one that others are attached beside: they need not wait for a link that is slow for a moment.
pub const MAX_WAITING_BESIDE_OTHERS: usize = 4 * 1024 * 1024;

/// How far one that nobody waits for may be behind before it is cut off.
pub const MAX_LAGGING: usize = 32 * 1024 * 1024;

/// How much may wait for all of those on the server.
pub const MAX_LAGGING_TOTAL: usize = 256 * 1024 * 1024;

/// What a message costs beside its data: itself, and what the allocator adds.
const MESSAGE_COST: usize = std::mem::size_of::<Envelope>() + 32;

/// One that is waited for and has taken nothing for this long is not waited for any more, if there is another to go by.
const MAX_WITHOUT_A_SIGN: Duration = Duration::from_secs(5);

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
    cut: Arc<watch::Sender<Option<Cut>>>,
    pace: Arc<Mutex<Pace>>,
}

/// An attachment that is over although not everything was read: what the client is told, if anything.
#[derive(Debug, Clone)]
struct Cut {
    why: Option<String>,
}

/// `Error.code` for a client that was cut off because it was too far behind.
const NOT_KEPT_UP: u32 = 6;

/// What still waits for an attachment whose session is over.
#[derive(Debug)]
pub struct Rest {
    waiting: Arc<watch::Sender<usize>>,
    cut: Arc<watch::Sender<Option<Cut>>>,
}

impl Rest {
    pub fn waiting(&self) -> usize {
        *self.waiting.borrow()
    }

    pub fn cut(&self, why: String) {
        self.cut.send_replace(Some(Cut { why: Some(why) }));
    }
}

#[derive(Debug)]
struct Pace {
    /// When it last took something, or had taken everything.
    last_sign: Instant,
    /// It took nothing for too long, and has not caught up since.
    passed_over: bool,
}

/// The reading end, held by the attachment's connection.
#[derive(Debug)]
pub struct AttachmentOutput {
    rx: mpsc::UnboundedReceiver<Envelope>,
    waiting: Arc<watch::Sender<usize>>,
    cut: Arc<watch::Sender<Option<Cut>>>,
    pace: Arc<Mutex<Pace>>,
}

/// The connection that reads the queue is gone.
#[derive(Debug, PartialEq, Eq)]
pub struct Gone;

impl AttachmentQueue {
    pub fn new() -> (Self, AttachmentOutput) {
        let (tx, rx) = mpsc::unbounded_channel();
        let waiting = Arc::new(watch::Sender::new(0));
        let cut = Arc::new(watch::Sender::new(None));
        let pace = Arc::new(Mutex::new(Pace {
            last_sign: Instant::now(),
            passed_over: false,
        }));
        let queue = Self {
            tx,
            waiting: waiting.clone(),
            cut: cut.clone(),
            pace: pace.clone(),
        };
        let output = AttachmentOutput {
            rx,
            waiting,
            cut,
            pace,
        };
        (queue, output)
    }

    /// Queue `envelope`. It is always taken: how much waits is for the caller to look at, with [`is_behind`](Self::is_behind).
    pub fn send(&self, envelope: Envelope) -> Result<(), Gone> {
        if self.waiting() == 0 {
            lock(&self.pace).last_sign = Instant::now();
        }
        self.waiting.send_modify(|n| *n += cost(&envelope));
        self.tx.send(envelope).map_err(|_| Gone)
    }

    pub fn waiting(&self) -> usize {
        *self.waiting.borrow()
    }

    /// Nothing more is sent, and the output that still waits is dropped at once, whether or not the client reads. It gets the other
    /// messages, and with `why` an Error that says it, in place of an exit status that would look as if it had everything.
    pub fn cut(&self, why: Option<String>) {
        self.cut.send_replace(Some(Cut { why }));
    }

    pub fn rest(&self) -> Rest {
        Rest {
            waiting: self.waiting.clone(),
            cut: self.cut.clone(),
        }
    }

    /// Whether it has taken nothing for so long that it is passed over. It stays so until it has caught up to half of `limit`.
    pub fn is_passed_over(&self, limit: usize) -> bool {
        let waiting = self.waiting();
        let mut pace = lock(&self.pace);
        if waiting <= limit / 2 {
            pace.passed_over = false;
        } else if waiting > limit && pace.last_sign.elapsed() > MAX_WITHOUT_A_SIGN {
            pace.passed_over = true;
        }
        pace.passed_over
    }

    pub fn is_behind(&self, limit: usize) -> bool {
        !self.tx.is_closed() && *self.waiting.borrow() > limit
    }

    /// Whether nobody reads it any more.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// Whether half of `limit` is free, or nobody reads any more.
    pub fn has_room(&self, limit: usize) -> bool {
        self.tx.is_closed() || *self.waiting.borrow() <= limit / 2
    }

    /// Resolves once it [`has_room`](Self::has_room).
    pub fn room(&self, limit: usize) -> impl std::future::Future<Output = ()> {
        let mut level = self.waiting.subscribe();
        let tx = self.tx.clone();
        async move {
            tokio::select! {
                _ = level.wait_for(|n| *n <= limit / 2) => {}
                () = tx.closed() => {}
            }
        }
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }
}

impl AttachmentOutput {
    /// The next message; `None` once the attachment is over and all was read.
    pub async fn recv(&mut self) -> Option<Envelope> {
        let envelope = self.rx.recv().await?;
        self.took(&envelope);
        Some(envelope)
    }

    pub fn try_recv(&mut self) -> Option<Envelope> {
        let envelope = self.rx.try_recv().ok()?;
        self.took(&envelope);
        Some(envelope)
    }

    fn took(&self, envelope: &Envelope) {
        self.waiting.send_modify(|n| *n -= cost(envelope));
        lock(&self.pace).last_sign = Instant::now();
    }

    /// Pass everything on to a connection, until either is over.
    pub async fn forward(mut self, to: mpsc::Sender<Envelope>) {
        let mut cut = self.cut.subscribe();
        while let Some(envelope) = self.recv().await {
            let is_cut = async {
                cut.wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|cut| cut.clone())
            };
            let cut = tokio::select! {
                biased;
                cut = is_cut => cut,
                room = to.reserve() => match room {
                    Ok(room) => {
                        room.send(envelope);
                        continue;
                    }
                    Err(_) => return,
                }
            };
            let why = cut.and_then(|cut| cut.why);
            let mut kept = Vec::new();
            let mut next = Some(envelope);
            while let Some(envelope) = next {
                match envelope.payload {
                    Payload::SessionData(_) => {}
                    Payload::Exit(_) if why.is_some() => {}
                    _ => kept.push(envelope),
                }
                next = self.try_recv();
            }
            drop(self);
            if let Some(message) = why {
                let is_close = |e: &Envelope| matches!(e.payload, Payload::Close(_));
                let at = kept.iter().position(is_close).unwrap_or(kept.len());
                let code = NOT_KEPT_UP;
                let payload = Payload::Error(ErrorPayload { code, message });
                let msg_type = MsgType::Error;
                kept.insert(at, Envelope { msg_type, payload });
            }
            for envelope in kept {
                if to.send(envelope).await.is_err() {
                    return;
                }
            }
            return;
        }
    }
}

/// What nobody will read no longer waits.
impl Drop for AttachmentOutput {
    fn drop(&mut self) {
        self.rx.close();
        self.waiting.send_replace(0);
    }
}

fn lock(pace: &Mutex<Pace>) -> std::sync::MutexGuard<'_, Pace> {
    pace.lock().unwrap_or_else(PoisonError::into_inner)
}
