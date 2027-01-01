//! stdout for everything that prints, also when it cannot be written.
//!
//! The standard `println!` panics then, and `wsh keys | head -1` aborted. Here a command goes on without its output instead, so that it
//! ends as always: the connection closed, tunnels taken down, the terminal restored. Taking SIGPIPE's default action back would be
//! shorter, but that kills the process on the spot, also for a write to a connection that was lost, and programs started from here
//! would inherit it.

use std::fmt;
use std::io::{self, Write};
use std::sync::OnceLock;

/// The first write that failed. What follows would have a hole before it, so nothing more is written.
static LOST: OnceLock<io::ErrorKind> = OnceLock::new();

/// Somebody wanted this output and could not have it, as with a full disk. A reader that has gone (`| head`; with a socket it can be a
/// reset, and on macOS "not connected") wants no more, and with ssh too that is no error.
pub fn is_loss(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected};
    !matches!(kind, BrokenPipe | ConnectionReset | NotConnected)
}

/// Remember that a write failed, and say so if it matters.
pub fn check(result: io::Result<()>) {
    if let Err(e) = result {
        if LOST.set(e.kind()).is_ok() && is_loss(e.kind()) {
            say!("wsh: cannot write to stdout: {e}");
        }
    }
}

/// Nothing written from now on arrives anywhere: what only prints can stop.
pub fn lost() -> bool {
    LOST.get().is_some()
}

/// Write with `write` and flush, unless a write failed before.
pub fn write(write: impl FnOnce(&mut io::StdoutLock<'static>) -> io::Result<()>) {
    if !lost() {
        check(crate::apart(|| {
            let mut out = io::stdout().lock();
            write(&mut out)?;
            out.flush()
        }));
    }
}

/// What `print!` and `println!` do in this program.
pub fn print(args: fmt::Arguments<'_>) {
    write(|out| out.write_fmt(args));
}

/// Exit with `code`, but not as a success when output was lost.
pub fn exit(code: i32) -> ! {
    write(|_| Ok(()));
    let loss = LOST.get().is_some_and(|kind| is_loss(*kind));
    std::process::exit(if code == 0 && loss { 1 } else { code });
}
