//! Sliding-window rate limiter for auth and attach attempts.
//!
//! Uses a simple token-bucket style approach with per-key counters
//! that decay over a rolling window.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// A rate limiter with configurable per-key limits and window duration.
#[derive(Debug)]
pub struct RateLimiter {
    /// Maximum attempts allowed within the window.
    max_attempts: u32,
    /// Duration of the sliding window.
    window: Duration,
    /// Per-key tracking: key → list of attempt timestamps.
    entries: HashMap<String, Vec<Instant>>,
}

impl RateLimiter {
    /// Create a new rate limiter.
    ///
    /// * `max_attempts` - Maximum allowed attempts within the window.
    /// * `window_secs` - Window duration in seconds.
    pub fn new(max_attempts: u32, window_secs: u64) -> Self {
        Self {
            max_attempts,
            window: Duration::from_secs(window_secs),
            entries: HashMap::new(),
        }
    }

    /// Check if an attempt is allowed for the given key, and record it if so.
    ///
    /// Returns `true` if allowed, `false` if rate-limited.
    pub fn check_and_record(&mut self, key: &str) -> bool {
        let now = Instant::now();
        let cutoff = now - self.window;

        let attempts = self.entries.entry(key.to_string()).or_default();

        // Remove expired entries
        attempts.retain(|t| *t > cutoff);

        if attempts.len() as u32 >= self.max_attempts {
            return false;
        }

        attempts.push(now);
        true
    }

    /// Check if an attempt would be allowed without recording it.
    pub fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let cutoff = now - self.window;

        match self.entries.get(key) {
            Some(attempts) => {
                let active = attempts.iter().filter(|t| **t > cutoff).count();
                (active as u32) < self.max_attempts
            }
            None => true,
        }
    }

    /// Garbage-collect expired entries to prevent memory growth.
    pub fn gc(&mut self) {
        let now = Instant::now();
        let cutoff = now - self.window;

        self.entries.retain(|_, attempts| {
            attempts.retain(|t| *t > cutoff);
            !attempts.is_empty()
        });
    }
}

/// Pre-configured rate limiters for the wsh server.
#[derive(Debug)]
pub struct ServerRateLimits {
    /// Auth attempts: max 5 per minute per IPv4 address, or per /64 of IPv6 addresses.
    pub auth: RateLimiter,
    /// Attach attempts: max 10 per minute per principal (fingerprint).
    pub attach: RateLimiter,
}

impl Default for ServerRateLimits {
    fn default() -> Self {
        Self {
            auth: RateLimiter::new(5, 60),
            attach: RateLimiter::new(10, 60),
        }
    }
}

impl ServerRateLimits {
    /// Check if an auth attempt from the given IP is allowed. An IPv4-mapped IPv6 address (what a
    /// dual-stack listener reports for an IPv4 peer) counts as the IPv4 address it wraps, and the IPv6
    /// addresses of one /64 as one: a single machine can use as many of them as it likes.
    pub fn check_auth(&mut self, ip: &IpAddr) -> bool {
        self.auth
            .check_and_record(&crate::transport::network(*ip).to_string())
    }

    /// Check if an attach attempt from the given principal is allowed.
    pub fn check_attach(&mut self, fingerprint: &str) -> bool {
        self.attach.check_and_record(fingerprint)
    }

    /// Run garbage collection on all limiters.
    pub fn gc(&mut self) {
        self.auth.gc();
        self.attach.gc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_attempts_count_an_address_however_it_is_reported() {
        let mut limits = ServerRateLimits {
            auth: RateLimiter::new(2, 60),
            attach: RateLimiter::new(2, 60),
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(limits.check_auth(&ip("192.0.2.7")));
        assert!(limits.check_auth(&ip("::ffff:192.0.2.7")));
        assert!(!limits.check_auth(&ip("192.0.2.7")));
        assert!(!limits.check_auth(&ip("::ffff:192.0.2.7")));
        assert!(limits.check_auth(&ip("192.0.2.8")));
        // A new address for each guess does not help within one /64.
        assert!(limits.check_auth(&ip("2001:db8:0:1::1")));
        assert!(limits.check_auth(&ip("2001:db8:0:1::2")));
        assert!(!limits.check_auth(&ip("2001:db8:0:1:ffff::3")));
        assert!(limits.check_auth(&ip("2001:db8:0:2::1")));
        // Behind a translator: each its own IPv4 address, however it comes in, though all are in one /64.
        for last in 1..=9 {
            assert!(limits.check_auth(&ip(&format!("64:ff9b::198.51.100.{last}"))));
        }
        assert!(limits.check_auth(&ip("2002:c633:6401:5::1"))); // 198.51.100.1
        assert!(!limits.check_auth(&ip("198.51.100.1")));
        // The translation prefix of a local network says nothing about the address in it.
        assert!(limits.check_auth(&ip("64:ff9b:1::198.51.100.1")));
        assert!(limits.check_auth(&ip("64:ff9b:1::198.51.100.2")));
        assert!(!limits.check_auth(&ip("64:ff9b:1::198.51.100.3")));
    }
}
