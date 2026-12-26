//! Very many small records or frames that arrive in one chunk are read in one pass. Letting go of each on its own copied the rest of the
//! chunk every time, which took far longer.
//!
//! In a file of its own (its own process): a unit test of the gateway measures the memory of the process.

use std::time::{Duration, Instant};

use wsh_core::codec::FrameDecoder;
use wsh_core::qmux::RecordDecoder;

#[test]
fn records() {
    let mut decoder = RecordDecoder::new();
    let started = Instant::now();
    let mut chunk = [1u8, 0].repeat(512 * 1024);
    chunk.extend_from_slice(&[3, 7]); // and the start of one more
    assert_eq!(decoder.feed(&chunk).unwrap().len(), 512 * 1024);
    assert_eq!(decoder.feed(&[8, 9]).unwrap(), vec![vec![7, 8, 9]]);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn frames() {
    let mut decoder = FrameDecoder::new();
    let started = Instant::now();
    let mut chunk = [0u8, 0, 0, 1, 7].repeat(200_000);
    chunk.extend_from_slice(&[0, 0, 0, 2, 8]); // and the start of one more
    assert_eq!(decoder.feed_raw(&chunk).len(), 200_000);
    assert_eq!(decoder.feed_raw(&[9]), vec![vec![8, 9]]);
    assert!(started.elapsed() < Duration::from_secs(5));
}
