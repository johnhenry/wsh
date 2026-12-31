//! How much input a client may send ahead of the programs of a host (`InputCredit`, wsh #484).
//!
//! `Signal`, `Resize` and `Close` come after the input on the same ordered stream. A host that stops reading while too much input waits
//! does not hear them either. With this feature the client keeps to the room the host gave, so the host never has to stop, and a
//! signal needs no room.
//!
//! Used only when both ends stated [`INPUT_CREDIT_FEATURE`] at login. It is about this connection: a relay bridge does without.

use std::sync::{Mutex, MutexGuard, PoisonError};
use tokio::sync::Notify;

/// `Hello.features` of a client that keeps to the room it is given, and `ServerHello.features` of a host that gives it.
pub const INPUT_CREDIT_FEATURE: &str = "input-credit";

/// The room a client has from its login on.
pub const INPUT_CREDIT_WINDOW: usize = 3 * 1024 * 1024;

/// Room is given back in steps of this at least.
pub const INPUT_CREDIT_STEP: usize = INPUT_CREDIT_WINDOW / 8;

/// What a `SessionData` costs beside its bytes.
pub const INPUT_CREDIT_MESSAGE: usize = 128;

/// What a `SessionData` with so many bytes costs.
pub fn input_cost(bytes: usize) -> usize {
    bytes + INPUT_CREDIT_MESSAGE
}

/// The client's side.
#[derive(Default)]
pub struct InputRoom {
    /// `None`: no limit.
    left: Mutex<Option<i64>>,
    more: Notify,
}

impl InputRoom {
    fn left(&self) -> MutexGuard<'_, Option<i64>> {
        self.left.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on there is a limit (`true`), or none.
    pub fn limit(&self, on: bool) {
        *self.left() = on.then_some(INPUT_CREDIT_WINDOW as i64);
        self.more.notify_one();
    }

    /// An `InputCredit` came.
    pub fn give(&self, bytes: u32) {
        if let Some(left) = self.left().as_mut() {
            *left = left.saturating_add(bytes.into());
        }
        self.more.notify_one();
    }

    /// Take the room for a `SessionData` with so many bytes. One caller at a time.
    /// A message that is larger than half of the window goes when half of it is free, or it might never.
    pub async fn take(&self, bytes: usize) {
        let cost = input_cost(bytes) as i64;
        loop {
            match self.left().as_mut() {
                None => return,
                Some(left) if *left >= cost.min(INPUT_CREDIT_WINDOW as i64 / 2) => {
                    *left -= cost;
                    return;
                }
                Some(_) => {}
            }
            self.more.notified().await; // what was given in between is kept for the one who waits
        }
    }
}

/// The host's side: all that came, and how much of it the client was given back.
#[derive(Default)]
pub struct InputGiven {
    came: u64,
    given: u64,
}

impl InputGiven {
    /// A `SessionData` with so many bytes was dealt with.
    pub fn came(&mut self, bytes: usize) {
        self.came += input_cost(bytes) as u64;
    }

    /// How much to give back while `waiting` of it waits for the programs; `None`: too little to tell.
    pub fn due(&mut self, waiting: usize) -> Option<u32> {
        let free = self.came.saturating_sub(waiting as u64);
        let room = free.saturating_sub(self.given).min(u32::MAX.into());
        if room < INPUT_CREDIT_STEP as u64 {
            return None;
        }
        self.given += room;
        Some(room as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn fits(room: &InputRoom, bytes: usize) -> bool {
        tokio::time::timeout(Duration::from_millis(50), room.take(bytes))
            .await
            .is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_sends_as_much_as_it_was_given() {
        let room = InputRoom::default();
        assert!(fits(&room, 100 * INPUT_CREDIT_WINDOW).await, "no limit");
        room.limit(true);
        let piece = INPUT_CREDIT_WINDOW / 4 - INPUT_CREDIT_MESSAGE;
        for _ in 0..4 {
            assert!(fits(&room, piece).await);
        }
        assert!(!fits(&room, 0).await);
        room.give(input_cost(10) as u32);
        assert!(!fits(&room, 11).await);
        assert!(fits(&room, 10).await);
        room.limit(false);
        assert!(fits(&room, 100 * INPUT_CREDIT_WINDOW).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_message_larger_than_the_window_is_sent_and_paid_for() {
        let room = InputRoom::default();
        room.limit(true);
        assert!(fits(&room, 2 * INPUT_CREDIT_WINDOW).await);
        room.give(INPUT_CREDIT_WINDOW as u32);
        assert!(!fits(&room, 0).await);
        room.give(INPUT_CREDIT_WINDOW as u32);
        assert!(fits(&room, 0).await);
    }

    #[test]
    fn a_host_gives_back_what_no_longer_waits() {
        let mut given = InputGiven::default();
        given.came(INPUT_CREDIT_WINDOW);
        assert_eq!(given.due(INPUT_CREDIT_WINDOW), None);
        let step = INPUT_CREDIT_STEP + INPUT_CREDIT_MESSAGE;
        assert_eq!(
            given.due(INPUT_CREDIT_WINDOW - INPUT_CREDIT_STEP),
            Some(step as u32)
        );
        assert_eq!(given.due(INPUT_CREDIT_WINDOW - INPUT_CREDIT_STEP), None);
        assert_eq!(
            given.due(0),
            Some((INPUT_CREDIT_WINDOW + INPUT_CREDIT_MESSAGE - step) as u32)
        );
    }
}
