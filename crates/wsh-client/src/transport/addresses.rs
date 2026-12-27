//! Connecting to a name that has several addresses (RFC 8305, "Happy Eyeballs").
//!
//! `localhost` is usually `::1` and `127.0.0.1`, and a server may listen on one of them only. The addresses are tried one
//! after the other with a short head start for each, the first that connects is used, and the others are dropped. Which
//! address is used says nothing about who answers: the certificate is checked against the name in the URL on each.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use tokio::time::{sleep_until, Instant};

/// How long an address is waited for before the next one is tried as well.
pub(crate) const HEAD_START: Duration = Duration::from_millis(250);

/// When a host has answered on one address and could not be used (its certificate, say), how long the addresses that are
/// silent so far still have. Without a limit the silence would hide the answer behind the connection timeout.
pub(crate) const AFTER_ANSWER: Duration = Duration::from_millis(500);

/// The addresses of `host`, in the order to try them.
pub(crate) async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if found.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{host} has no address"),
        ));
    }
    Ok(interleave(found))
}

/// The system's order, but with the two kinds of addresses taking turns, so that one kind that does not work costs one
/// head start and not one for each of its addresses.
fn interleave(found: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut unique: Vec<SocketAddr> = Vec::with_capacity(found.len());
    for a in found {
        if !unique.contains(&a) {
            unique.push(a);
        }
    }
    let first_is_v6 = unique.first().is_some_and(SocketAddr::is_ipv6);
    let (first, second): (Vec<_>, Vec<_>) =
        unique.into_iter().partition(|a| a.is_ipv6() == first_is_v6);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    let mut order = Vec::new();
    loop {
        let (a, b) = (first.next(), second.next());
        if a.is_none() && b.is_none() {
            return order;
        }
        order.extend(a);
        order.extend(b);
    }
}

/// Why no address worked: one entry for each, `None` for one that had not answered when the race ended.
#[derive(Debug)]
pub(crate) struct Failures<E>(pub(crate) Vec<(SocketAddr, Option<E>)>);

impl<E: std::fmt::Display> std::fmt::Display for Failures<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let several = self.0.len() > 1;
        for (i, (address, error)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            if several {
                write!(f, "{address}: ")?;
            }
            match error {
                Some(e) => write!(f, "{e}")?,
                None => f.write_str("no answer")?,
            }
        }
        Ok(())
    }
}

/// Run `attempt` for each address, each [`HEAD_START`] after the one before or as soon as that one failed. The first
/// success ends the race. `answered` tells an error that a host sent from mere silence, see [`AFTER_ANSWER`].
pub(crate) async fn race<T, E, Fut>(
    addresses: &[SocketAddr],
    attempt: impl Fn(SocketAddr) -> Fut,
    answered: impl Fn(&E) -> bool,
) -> Result<T, Failures<E>>
where
    Fut: Future<Output = Result<T, E>>,
{
    let mut failures: Vec<(SocketAddr, Option<E>)> = addresses.iter().map(|a| (*a, None)).collect();
    let mut running = FuturesUnordered::new();
    let mut started = 0;
    let mut start_next = Instant::now();
    let mut give_up: Option<Instant> = None;
    loop {
        if started < addresses.len() && Instant::now() >= start_next {
            let index = started;
            let connecting = attempt(addresses[index]);
            running.push(async move { (index, connecting.await) });
            started += 1;
            start_next = Instant::now() + HEAD_START;
            give_up = give_up.map(|_| Instant::now() + AFTER_ANSWER);
        }
        let all_started = started == addresses.len();
        if running.is_empty() && all_started {
            return Err(Failures(failures));
        }
        tokio::select! {
            biased;
            Some((index, result)) = running.next(), if !running.is_empty() => match result {
                Ok(connected) => return Ok(connected),
                Err(e) => {
                    if answered(&e) && give_up.is_none() {
                        give_up = Some(Instant::now() + AFTER_ANSWER);
                    }
                    failures[index].1 = Some(e);
                    start_next = Instant::now();
                }
            },
            _ = sleep_until(start_next), if !all_started => {}
            _ = sleep_until(give_up.unwrap_or(start_next)), if all_started && give_up.is_some() => {
                return Err(Failures(failures));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_two_kinds_of_addresses_take_turns_and_the_systems_first_stays_first() {
        let v6 = [a("[2001:db8::1]:1"), a("[2001:db8::2]:1")];
        let v4 = [a("192.0.2.1:1"), a("192.0.2.2:1"), a("192.0.2.3:1")];
        assert_eq!(
            interleave(vec![v6[0], v6[1], v4[0], v4[1], v4[2], v6[0]]),
            [v6[0], v4[0], v6[1], v4[1], v4[2]]
        );
        assert_eq!(interleave(vec![v4[0], v6[0]]), [v4[0], v6[0]]);
        assert_eq!(interleave(vec![v4[0], v4[1]]), [v4[0], v4[1]]);
    }

    /// What an address does in these tests, told by its port: 1 silence, 2 connects after 100 ms, 3 refuses at once,
    /// 4 answers with an error at once, 5 connects after 400 ms.
    async fn act(
        address: SocketAddr,
        tried: &Mutex<Vec<(u16, u128)>>,
        began: Instant,
    ) -> Result<u16, &'static str> {
        let port = address.port();
        tried
            .lock()
            .unwrap()
            .push((port, began.elapsed().as_millis()));
        let ms = |n| tokio::time::sleep(Duration::from_millis(n));
        match port {
            1 => std::future::pending().await,
            2 => ms(100).await,
            3 => return Err("refused"),
            4 => return Err("answer"),
            _ => ms(400).await,
        }
        Ok(port)
    }

    /// The result, the time it took and when each address was tried, in ms.
    async fn run(ports: &[u16]) -> (Result<u16, String>, u128, Vec<(u16, u128)>) {
        let addresses: Vec<_> = ports
            .iter()
            .map(|p| SocketAddr::from(([127, 0, 0, 1], *p)))
            .collect();
        let tried = Mutex::new(Vec::new());
        let began = Instant::now();
        let result = race(&addresses, |a| act(a, &tried, began), |e| *e == "answer").await;
        let took = began.elapsed().as_millis();
        (
            result.map_err(|e| e.to_string()),
            took,
            tried.into_inner().unwrap(),
        )
    }

    fn near(took: u128, expected: u128) -> bool {
        (expected..expected + 20).contains(&took)
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_costs_one_head_start() {
        let (result, took, tried) = run(&[1, 2]).await;
        assert_eq!(result, Ok(2));
        assert!(near(took, 350), "{took} ms, tried {tried:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_connects_in_its_head_start_is_the_only_one_tried() {
        let (result, _, tried) = run(&[2, 5]).await;
        assert_eq!((result, tried.len()), (Ok(2), 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_address_costs_nothing_and_a_slow_one_can_still_win() {
        let (result, took, tried) = run(&[3, 2]).await;
        assert_eq!(result, Ok(2));
        assert!(near(took, 100), "{took} ms, tried {tried:?}");
        let (result, took, tried) = run(&[5, 1]).await;
        assert_eq!(result, Ok(5));
        assert!(near(took, 400), "{took} ms, tried {tried:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_is_told_soon_although_another_address_is_silent() {
        for ports in [[1, 4], [4, 1]] {
            let (result, took, _) = run(&ports).await;
            let text = result.unwrap_err();
            assert!(text.contains("127.0.0.1:4: answer"), "{text}");
            assert!(text.contains("127.0.0.1:1: no answer"), "{text}");
            assert!(took < 800, "{took} ms");
        }
        // An address that is only slow still has its time after the answer of another.
        assert_eq!(run(&[4, 5]).await.0, Ok(5));
        // Nobody is at the first: that is no answer, so the race goes on (the caller has a timeout).
        assert!(tokio::time::timeout(Duration::from_secs(9), run(&[3, 1]))
            .await
            .is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn when_none_works_every_address_is_told_and_a_single_one_without_its_number() {
        let (result, took, _) = run(&[3, 3]).await;
        assert_eq!(
            result,
            Err("127.0.0.1:3: refused; 127.0.0.1:3: refused".into())
        );
        assert!(took < 20, "{took} ms");
        assert_eq!(run(&[3]).await.0, Err("refused".into()));
    }
}
