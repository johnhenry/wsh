//! Input on its way from a client to a program that may not read it: it waits here, counted, and never on the connection that brought it
//! or under a lock. The client gets room for more only as the program takes it.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use tokio::sync::watch;

/// How much input may wait for the programs of one connection before the client gets no more room. Its other messages (`Signal`,
/// `Resize`, `Close`) come after the input on the same ordered stream: up to here they get through while it waits.
pub const MAX_WAITING_PER_CONNECTION: usize = 4 * 1024 * 1024;

/// How much input may wait for one program, whoever sent it: connections that come, write and go would add up otherwise.
pub const MAX_WAITING_PER_SESSION: usize = 32 * 1024 * 1024;

/// What a piece of input costs beside its bytes.
const PIECE_COST: usize = 64;

/// The input of one connection that no program has taken yet, and with it how much the client may still send.
pub struct InputMeter {
    /// Bytes received, and bytes the client was told it has room for again.
    counts: Mutex<(u64, u64)>,
    held: watch::Sender<usize>,
    /// Tells the client that it has room for so many bytes more.
    grant: Box<dyn Fn(usize) + Send + Sync>,
}

impl InputMeter {
    pub fn new(grant: impl Fn(usize) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::default(),
            held: watch::Sender::new(0),
            grant: Box::new(grant),
        })
    }

    /// `bytes` of the client's stream, input or not, have arrived.
    pub fn received(&self, bytes: usize) {
        self.settle(bytes);
    }

    /// Count `bytes` of input as waiting until what is returned is dropped.
    pub fn hold(self: &Arc<Self>, bytes: usize) -> Held {
        let cost = bytes + PIECE_COST;
        self.held.send_modify(|n| *n += cost);
        Held {
            meter: self.clone(),
            cost,
        }
    }

    /// Resolves once less waits than [`MAX_WAITING_PER_CONNECTION`]; for a transport whose client is held up by not reading.
    pub async fn room(&self) {
        let _ = self
            .held
            .subscribe()
            .wait_for(|n| *n < MAX_WAITING_PER_CONNECTION)
            .await;
    }

    fn settle(&self, received: usize) {
        let room = {
            let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
            counts.0 += received as u64;
            let due = counts.0.saturating_sub(*self.held.borrow() as u64);
            let room = due.saturating_sub(counts.1);
            counts.1 += room;
            room as usize
        };
        if room > 0 {
            (self.grant)(room);
        }
    }
}

/// Input that waits. Dropped when the program has it, or never will.
pub struct Held {
    meter: Arc<InputMeter>,
    cost: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.meter.held.send_modify(|n| *n -= self.cost);
        self.meter.settle(0);
    }
}

/// A piece of input.
pub struct Input {
    pub data: Vec<u8>,
    pub held: Option<Held>,
}

impl Input {
    fn cost(&self) -> usize {
        self.data.len() + PIECE_COST
    }
}

/// As much waits as may.
#[derive(Debug, PartialEq, Eq)]
pub struct Full;

#[derive(Default)]
struct Queue {
    pieces: VecDeque<Input>,
    /// The cost of all that was put in and is not written yet, the piece being written included.
    waiting: usize,
    /// Raised when what waits is dropped; a write that was going on stops.
    dropped: u64,
    closed: bool,
}

/// The input of one program, between those who send it and the task or thread that writes it.
#[derive(Default)]
pub struct InputQueue {
    queue: Mutex<Queue>,
    more: Condvar,
    more_async: tokio::sync::Notify,
}

/// A piece to write, and whether it still is.
pub struct Taken {
    pub input: Input,
    dropped: u64,
}

impl InputQueue {
    fn locked(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, queue: &mut Queue, input: Input) {
        queue.waiting += input.cost();
        queue.pieces.push_back(input);
        self.more.notify_one();
        self.more_async.notify_one();
    }

    /// `Ok(false)`: nobody writes any more, and the input is gone.
    pub fn push(&self, input: Input) -> Result<bool, Full> {
        let mut queue = self.locked();
        if queue.closed {
            return Ok(false);
        }
        if queue.waiting + input.cost() > MAX_WAITING_PER_SESSION {
            return Err(Full);
        }
        self.put(&mut queue, input);
        Ok(true)
    }

    /// Drop all that waits and put `input` in its place.
    pub fn replace(&self, input: Input) {
        let mut queue = self.locked();
        for piece in std::mem::take(&mut queue.pieces) {
            queue.waiting -= piece.cost();
        }
        queue.dropped += 1;
        if !queue.closed {
            self.put(&mut queue, input);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.locked().waiting == 0
    }

    /// Nothing more is put in; what is there is still written.
    pub fn close(&self) {
        self.locked().closed = true;
        self.more.notify_one();
        self.more_async.notify_one();
    }

    /// Nobody writes any more: what waits is dropped.
    pub fn abandon(&self) {
        let mut queue = self.locked();
        queue.closed = true;
        queue.dropped += 1;
        queue.pieces.clear();
        queue.waiting = 0;
        self.more.notify_one();
        self.more_async.notify_one();
    }

    fn take(queue: &mut Queue) -> Option<Taken> {
        let dropped = queue.dropped;
        queue
            .pieces
            .pop_front()
            .map(|input| Taken { input, dropped })
    }

    /// The next piece, for a thread; `None` once closed and empty.
    pub fn next_blocking(&self) -> Option<Taken> {
        let mut queue = self.locked();
        loop {
            if let Some(taken) = Self::take(&mut queue) {
                return Some(taken);
            }
            if queue.closed {
                return None;
            }
            queue = self
                .more
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The next piece, for a task; `None` once closed and empty.
    pub async fn next(&self) -> Option<Taken> {
        loop {
            {
                let mut queue = self.locked();
                if let Some(taken) = Self::take(&mut queue) {
                    return Some(taken);
                }
                if queue.closed {
                    return None;
                }
            }
            self.more_async.notified().await; // one waiter: a notification that came first is kept for it
        }
    }

    /// Whether `taken` was dropped while it is written.
    pub fn is_dropped(&self, taken: &Taken) -> bool {
        self.locked().dropped != taken.dropped
    }

    /// `taken` is written, or never will be.
    pub fn done(&self, taken: Taken) {
        let mut queue = self.locked();
        queue.waiting = queue.waiting.saturating_sub(taken.input.cost());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn meter() -> (Arc<InputMeter>, Arc<AtomicUsize>) {
        let granted = Arc::new(AtomicUsize::new(0));
        let sum = granted.clone();
        let meter = InputMeter::new(move |n| {
            sum.fetch_add(n, Ordering::Relaxed);
        });
        (meter, granted)
    }

    #[test]
    fn room_is_given_for_what_was_taken_only() {
        let (meter, granted) = meter();
        meter.received(1000);
        assert_eq!(granted.load(Ordering::Relaxed), 1000, "nothing waits");
        let held = meter.hold(900);
        meter.received(1000);
        assert_eq!(granted.load(Ordering::Relaxed), 2000 - 900 - PIECE_COST);
        drop(held);
        assert_eq!(
            granted.load(Ordering::Relaxed),
            2000,
            "and all of it in the end"
        );
    }

    #[test]
    fn a_queue_is_bounded_and_replacing_what_waits_frees_it() {
        let (meter, granted) = meter();
        let queue = InputQueue::default();
        let piece = |n: usize| Input {
            data: vec![0; n],
            held: Some(meter.hold(n)),
        };
        meter.received(MAX_WAITING_PER_SESSION);
        assert_eq!(queue.push(piece(1000)), Ok(true));
        assert_eq!(queue.push(piece(MAX_WAITING_PER_SESSION - 1000)), Err(Full));
        let taken = queue.next_blocking().unwrap();
        assert!(!queue.is_empty(), "it is not written yet");
        assert!(!queue.is_dropped(&taken));
        queue.push(piece(5)).unwrap();
        queue.replace(piece(1));
        assert!(queue.is_dropped(&taken));
        queue.done(taken);
        let last = queue.next_blocking().unwrap();
        assert_eq!(last.input.data.len(), 1);
        assert!(!queue.is_dropped(&last));
        queue.done(last);
        assert!(queue.is_empty());
        meter.received(0);
        assert_eq!(granted.load(Ordering::Relaxed), MAX_WAITING_PER_SESSION);
        queue.close();
        assert!(queue.next_blocking().is_none());
        assert_eq!(queue.push(piece(1)), Ok(false));
    }
}
