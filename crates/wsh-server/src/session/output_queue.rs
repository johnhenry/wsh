//! What waits for one attachment of a session: in order, and with a count of its bytes, so that whoever produces output can wait for
//! those who read it.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use wsh_core::messages::{AttachmentInfo, Envelope, ErrorPayload, MsgType, Payload};

/// An attachment with more than this waiting is behind: the session's output waits for it (`SessionManager::push_output`).
pub const MAX_WAITING_BYTES: usize = 256 * 1024;

/// The same for one that others are attached beside: they need not wait for a link that is slow for a moment.
pub const MAX_WAITING_BESIDE_OTHERS: usize = 4 * 1024 * 1024;

/// What may wait for the one who sets the pace when its session ends: its limit, one more piece, and what messages cost.
pub const MAX_LAST_OF_THE_FIRST: usize = MAX_WAITING_BESIDE_OTHERS + 1024 * 1024;

/// How far one that nobody waits for may be behind before it is cut off.
pub const MAX_LAGGING: usize = 32 * 1024 * 1024;

/// How much may wait for all of those on the server.
pub const MAX_LAGGING_TOTAL: usize = 256 * 1024 * 1024;

/// What a message costs beside its data: itself, and what the allocator adds.
const MESSAGE_COST: usize = std::mem::size_of::<Envelope>() + 32;

/// The same for one who is attached, in a roster: the entry, and three strings.
const ENTRY_COST: usize = std::mem::size_of::<AttachmentInfo>() + 3 * 32;

/// One that is waited for and has taken nothing for this long is not waited for any more, if there is another to go by. A slow client
/// shows only now and then that it reads: it gives room in steps of half its window (512 KiB), which take 30 s at 17 KB/s.
pub const MAX_WITHOUT_A_SIGN: Duration = Duration::from_secs(30);

fn cost(envelope: &Envelope) -> usize {
    MESSAGE_COST
        + match &envelope.payload {
            Payload::SessionData(d) => d.data.len(),
            Payload::Presence(p) => p.attachments.iter().map(entry_cost).sum(),
            _ => 0,
        }
}

fn entry_cost(entry: &AttachmentInfo) -> usize {
    let username = entry.username.as_ref().map_or(0, String::len);
    ENTRY_COST + entry.session_id.len() + entry.mode.len() + username
}

/// Whether it says who is attached now. (The Presence that answers an Attach has a `channel_id` in it.)
fn is_roster(envelope: &Envelope) -> bool {
    matches!(&envelope.payload, Payload::Presence(p) if p.attachments.iter().all(|a| a.channel_id.is_none()))
}

/// What the queue holds. Only the newest roster is kept, in the place of the first one that waits.
#[derive(Debug)]
enum Item {
    Message(Envelope),
    Roster,
}

type Roster = Arc<Mutex<Option<Envelope>>>;

/// The writing end, held by the session.
#[derive(Debug, Clone)]
pub struct AttachmentQueue {
    tx: mpsc::UnboundedSender<Item>,
    roster: Roster,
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
    /// It set the pace, and was waited for until the end.
    set_the_pace: bool,
    waiting: Arc<watch::Sender<usize>>,
    cut: Arc<watch::Sender<Option<Cut>>>,
}

impl Rest {
    pub fn waiting(&self) -> usize {
        *self.waiting.borrow()
    }

    /// Which of them goes first, the last one: whoever is furthest behind; but those who set the pace only after all others. What they have
    /// not read yet is no more than they were allowed, unless the turn came to them while they were behind.
    pub fn rank(&self) -> (bool, usize) {
        let waiting = self.waiting();
        (
            !self.set_the_pace || waiting > MAX_LAST_OF_THE_FIRST,
            waiting,
        )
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
    rx: mpsc::UnboundedReceiver<Item>,
    roster: Roster,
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
        let roster = Roster::default();
        let pace = Arc::new(Mutex::new(Pace {
            last_sign: Instant::now(),
            passed_over: false,
        }));
        let queue = Self {
            tx,
            roster: roster.clone(),
            waiting: waiting.clone(),
            cut: cut.clone(),
            pace: pace.clone(),
        };
        let output = AttachmentOutput {
            rx,
            roster,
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
        let cost = cost(&envelope);
        self.waiting.send_modify(|n| *n += cost);
        self.push(Item::Message(envelope), cost)
    }

    /// Queue who is attached now. One that still waits is out of date and makes room for it.
    pub fn send_roster(&self, envelope: Envelope) -> Result<(), Gone> {
        let mut roster = lock(&self.roster);
        let new = cost(&envelope);
        let old = roster.replace(envelope).as_ref().map(cost);
        self.waiting
            .send_modify(|n| *n = (*n + new).saturating_sub(old.unwrap_or(0)));
        match old {
            Some(_) => Ok(()),
            None => self.push(Item::Roster, new).inspect_err(|_| {
                roster.take();
            }),
        }
    }

    fn push(&self, item: Item, cost: usize) -> Result<(), Gone> {
        self.tx.send(item).map_err(|_| {
            self.waiting.send_modify(|n| *n = n.saturating_sub(cost));
            Gone
        })
    }

    pub fn waiting(&self) -> usize {
        *self.waiting.borrow()
    }

    /// Nothing more is sent, and the output that still waits is dropped at once, whether or not the client reads. It gets the other
    /// messages, and with `why` an Error that says it, in place of an exit status that would look as if it had everything.
    pub fn cut(&self, why: Option<String>) {
        self.cut.send_replace(Some(Cut { why }));
    }

    pub fn rest(&self, set_the_pace: bool) -> Rest {
        Rest {
            set_the_pace,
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
        let item = self.rx.recv().await?;
        Some(self.took(item))
    }

    pub fn try_recv(&mut self) -> Option<Envelope> {
        let item = self.rx.try_recv().ok()?;
        Some(self.took(item))
    }

    fn took(&self, item: Item) -> Envelope {
        let mut roster = lock(&self.roster);
        let envelope = match item {
            Item::Message(envelope) => envelope,
            Item::Roster => roster.take().expect("it is there while its item waits"),
        };
        self.waiting.send_modify(|n| *n -= cost(&envelope));
        lock(&self.pace).last_sign = Instant::now();
        envelope
    }

    /// Pass everything on to a connection, until either is over. `error_channel`: the attachment's channel, for a client that takes it
    /// in an `Error`.
    pub async fn forward(mut self, to: mpsc::Sender<Envelope>, error_channel: Option<u32>) {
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
                    _ if is_roster(&envelope) => {}
                    _ => kept.push(envelope),
                }
                next = self.try_recv();
            }
            drop(self);
            if let Some(message) = why {
                let is_close = |e: &Envelope| matches!(e.payload, Payload::Close(_));
                let at = kept.iter().position(is_close).unwrap_or(kept.len());
                let code = NOT_KEPT_UP;
                let payload = Payload::Error(ErrorPayload {
                    code,
                    message,
                    channel_id: error_channel,
                });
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
        lock(&self.roster).take();
        self.waiting.send_replace(0);
    }
}

fn lock<T>(of: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}
