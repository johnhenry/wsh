//! What waits for one connection of what other connections send it through this server: in order, and bounded by bytes.
//!
//! A connection that reads slowly is waited for, up to [`MAX_WAITING_BYTES`] from each sender, the bound of the JavaScript relay
//! (`ForwardQueue` in `src/server/relay.mjs`). Past that a message is refused, and it is the caller's part to end a connection, so that
//! both sides see that it is over: a message that was left out is something its reader could not notice.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::{mpsc, Notify};
use wsh_core::messages::Envelope;
use wsh_core::{WshError, WshResult};

/// The most that may wait for one connection from one other.
pub const MAX_WAITING_BYTES: usize = 32 * 1024 * 1024;

/// What a message costs beside its data, so that many small ones are bounded too.
const MESSAGE_COST: usize = 256;

/// The sender of what this server itself has to say.
pub const SERVER: u64 = 0;

/// Why a connection was ended; a WebSocket client gets it as the reason of the close.
pub const TOO_SLOW: &str = "this connection did not keep up with what the relay had for it";

/// The bytes that wait, by sender.
type Waiting = Arc<Mutex<HashMap<u64, usize>>>;

fn locked(waiting: &Waiting) -> MutexGuard<'_, HashMap<u64, usize>> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}

/// As much as may wait from this sender does, or the connection is being ended.
#[derive(Debug, PartialEq, Eq)]
pub struct Full;

struct Queued {
    envelope: Envelope,
    from: u64,
    cost: usize,
}

/// The way to one connection for all others.
pub struct Outbox {
    queue: mpsc::UnboundedSender<Queued>,
    waiting: Waiting,
    end: EndSignal,
}

/// The connection's own end of its [`Outbox`].
pub struct Relayed {
    queue: mpsc::UnboundedReceiver<Queued>,
    waiting: Waiting,
}

/// Ends the session loop of a connection from outside.
#[derive(Clone, Default)]
pub struct EndSignal(Arc<(AtomicBool, Notify)>);

impl Outbox {
    pub fn new() -> (Self, Relayed, EndSignal) {
        let (tx, rx) = mpsc::unbounded_channel();
        let waiting = Waiting::default();
        let end = EndSignal::default();
        let outbox = Self {
            queue: tx,
            waiting: waiting.clone(),
            end: end.clone(),
        };
        (outbox, Relayed { queue: rx, waiting }, end)
    }

    /// Queue a message that carries `size` bytes of data from the connection `from`, after all that were queued before.
    pub fn push(&self, from: u64, envelope: Envelope, size: usize) -> Result<(), Full> {
        if self.end.is_set() {
            return Err(Full);
        }
        let cost = size + MESSAGE_COST;
        {
            let mut waiting = locked(&self.waiting);
            let sum = waiting.entry(from).or_default();
            if *sum + cost > MAX_WAITING_BYTES {
                return Err(Full);
            }
            *sum += cost;
        }
        // Err: the connection is gone, and its links are cleared elsewhere.
        let _ = self.queue.send(Queued {
            envelope,
            from,
            cost,
        });
        Ok(())
    }

    /// End the connection this leads to. It is sent nothing more.
    pub fn end(&self) {
        self.end.0 .0.store(true, Ordering::Release);
        self.end.0 .1.notify_waiters();
    }
}

impl Relayed {
    /// The next message; `None` once the [`Outbox`] is gone. Nothing is lost if the future is dropped.
    pub async fn recv(&mut self) -> Option<Envelope> {
        let Queued {
            envelope,
            from,
            cost,
        } = self.queue.recv().await?;
        let mut waiting = locked(&self.waiting);
        if let Some(sum) = waiting.get_mut(&from) {
            *sum -= cost;
            if *sum == 0 {
                waiting.remove(&from);
            }
        }
        Some(envelope)
    }
}

impl EndSignal {
    fn is_set(&self) -> bool {
        self.0 .0.load(Ordering::Acquire)
    }

    /// Resolves, with the reason, once the connection is to end.
    pub async fn wait(&self) -> WshError {
        let notified = self.0 .1.notified();
        tokio::pin!(notified);
        // Listen first, then look: an end between the two is not missed.
        notified.as_mut().enable();
        if !self.is_set() {
            notified.await;
        }
        WshError::Other(TOO_SLOW.into())
    }

    /// `work`, or the reason once the connection is to end.
    pub async fn or<T>(&self, work: impl Future<Output = WshResult<T>>) -> WshResult<T> {
        tokio::select! {
            biased;
            why = self.wait() => Err(why),
            result = work => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wsh_core::messages::{ClosePayload, Payload};
    use wsh_core::MsgType;

    fn message(channel_id: u32) -> Envelope {
        Envelope {
            msg_type: MsgType::Close,
            payload: Payload::Close(ClosePayload { channel_id }),
        }
    }

    fn number(envelope: Envelope) -> u32 {
        match envelope.payload {
            Payload::Close(p) => p.channel_id,
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_slow_reader_gets_everything_in_order_and_what_it_took_no_longer_counts() {
        let (outbox, mut relayed, _end) = Outbox::new();
        for round in 0..20 {
            for n in 0..10_000 {
                assert_eq!(outbox.push(1, message(n), 1_000), Ok(()), "round {round}");
            }
            for n in 0..10_000 {
                assert_eq!(number(relayed.recv().await.unwrap()), n);
            }
        }
        assert!(locked(&relayed.waiting).is_empty());
    }

    #[tokio::test]
    async fn past_the_bound_a_message_is_refused_but_not_another_senders() {
        let (outbox, _relayed, _end) = Outbox::new();
        let taken = (0..100)
            .take_while(|n| outbox.push(1, message(*n), 1024 * 1024).is_ok())
            .count();
        assert_eq!(taken, 31);
        assert_eq!(outbox.push(2, message(0), 1024 * 1024), Ok(()));
        let small = (0..1_000_000)
            .take_while(|n| outbox.push(3, message(*n), 0).is_ok())
            .count();
        assert_eq!(small, MAX_WAITING_BYTES / MESSAGE_COST);
    }

    #[tokio::test]
    async fn an_ended_connection_takes_nothing_more_and_hears_of_it_whenever_it_asks() {
        let (outbox, _relayed, end) = Outbox::new();
        assert_eq!(end.or(async { Ok(7) }).await.unwrap(), 7);
        let waiting = tokio::spawn({
            let end = end.clone();
            async move { end.wait().await.to_string() }
        });
        tokio::task::yield_now().await;
        outbox.end();
        assert_eq!(waiting.await.unwrap(), TOO_SLOW);
        assert_eq!(end.wait().await.to_string(), TOO_SLOW);
        assert!(end.or(async { Ok(7) }).await.is_err());
        assert_eq!(outbox.push(1, message(0), 0), Err(Full));
    }
}
