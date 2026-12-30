//! `wsh user@host command` — one-off remote command execution.
//!
//! Connects to the remote host, opens an exec channel with the given command,
//! pipes the command's output to the local stdout/stderr, and exits with the remote
//! exit code. Local stdin goes to the command, and signals sent to `wsh` are passed on
//! to it; with `--tty` the command gets a terminal, and terminal resizes follow.
//!
//! What reaches the command depends on what the host offers:
//!
//! - stdin that is a pipe or a file (not a terminal) on a host advertising
//!   `exec-pipes`: the command runs on plain pipes, so its stdout and stderr stay apart
//!   and the end of stdin reaches it as EOF.
//! - stdin that is a pipe or a file on a host that opens a data stream for the command (a
//!   listening npm host): the end of stdin is the end of our side of that stream.
//! - stdin that is a pipe or a file on a host with neither: the bytes are forwarded, but
//!   such a host has no way to be told that stdin ended.
//! - stdin that is a terminal and no `--tty`: nothing is forwarded (the command runs as
//!   it always did, on the host's terminal); use `--tty` or `wsh connect` to type to it.

use std::io::{IsTerminal as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::AsyncReadExt as _;
use tracing::{debug, info};
use wsh_client::client::EXEC_PIPES_FEATURE;
use wsh_client::session::SessionOpts;
use wsh_client::WshSession;
use wsh_core::messages::ChannelKind;

use crate::commands::common::{connect_client, resolve_target, save_last_session};
use crate::commands::interactive;
use crate::terminal as term;

/// Size of the read buffers for output and stdin.
const OUTPUT_BUFFER: usize = 64 * 1024;

/// How long the exit status may come after the end of the output.
const EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a command whose output nobody takes has to end.
const HANG_UP_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long nothing may move before we leave after a signal that the host has not taken. Hosts give room for input in steps of up to
/// 512 KiB, so a command that reads less than that in this time counts as one that does not read.
#[cfg(unix)]
const SIGNAL_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the end of a session has to be sent when we leave after a signal.
#[cfg(unix)]
const LEAVE_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// Counts the output: one step before a piece is written, one after. So it is odd while we wait for our own reader.
static OUTPUT_STEPS: AtomicU64 = AtomicU64::new(0);

/// Write output of the session. A session has one task that does this.
pub(crate) fn counted<T>(write: impl FnOnce() -> T) -> T {
    OUTPUT_STEPS.fetch_add(1, Ordering::Relaxed);
    let written = write();
    OUTPUT_STEPS.fetch_add(1, Ordering::Relaxed);
    written
}

/// How the output ended, when all of it that can be written is.
struct Copied {
    /// Why the connection cut the output short, if it did.
    cut_short: Option<String>,
    /// stderr could not be written; stdout is not affected.
    stderr_lost: Option<std::io::Error>,
}

/// Somebody wanted this output and could not have it, as with a full disk. A reader that has gone (`| head`; a reset, if it is a socket)
/// wants no more, and with ssh too that is no error.
fn is_loss(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset};
    !matches!(e.kind(), BrokenPipe | ConnectionReset)
}

/// Lost output is not a success, whatever the command says.
fn status_after_loss(code: i32) -> i32 {
    if code == 0 {
        255
    } else {
        code
    }
}

/// Execute a remote command and print its output.
pub async fn run(
    target: &str,
    command: &str,
    port: u16,
    identity: &str,
    transport: Option<&str>,
    tty: bool,
) -> Result<()> {
    let resolved = resolve_target(target, port, transport)?;
    info!(user = %resolved.user, host = %resolved.host, command = %command, "exec");
    debug!(url = %crate::commands::common::redact_rendezvous(&resolved.url), "transport URL");

    let stdin_is_tty = std::io::stdin().is_terminal();
    let want_tty = tty && stdin_is_tty;
    if tty && !stdin_is_tty {
        say!("wsh: --tty ignored: standard input is not a terminal");
    }

    let client = Arc::new(connect_client(&resolved, identity).await?);
    let use_pipes = !want_tty && !stdin_is_tty && client.has_feature(EXEC_PIPES_FEATURE).await;
    let (cols, rows) = if want_tty {
        let (cols, rows) = term::get_terminal_size();
        (Some(cols), Some(rows))
    } else {
        (None, None)
    };
    let session = client
        .open_session(SessionOpts {
            kind: ChannelKind::Exec,
            command: Some(command.to_string()),
            cols,
            rows,
            env: None,
            stdio: use_pipes.then(|| "pipes".to_string()),
            target: crate::commands::common::target(),
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("failed to open exec session")?;
    save_last_session(&resolved, port, identity)?;

    forward_signals(session.clone(), client.clone());

    // Not all of the output is where it should be.
    let mut incomplete = false;
    if want_tty {
        // A terminal for the command: raw keys out, output and resizes handled by the
        // same loop `wsh connect` runs, without its banners.
        interactive::run_session_with(session.clone(), None).await?;
    } else {
        if !stdin_is_tty {
            forward_stdin(session.clone());
        }
        match copy_output(&session).await {
            Ok(copied) => {
                if let Some(reason) = &copied.cut_short {
                    say!("wsh: the output ended early: {reason}");
                }
                incomplete =
                    copied.cut_short.is_some() || copied.stderr_lost.as_ref().is_some_and(is_loss);
            }
            Err(e) => {
                // Only our own stdout fails here, with an `io::Error`.
                let loss = e
                    .chain()
                    .find_map(|c| c.downcast_ref::<std::io::Error>())
                    .is_none_or(is_loss);
                if loss {
                    say!("wsh: {e:#}");
                }
                let code = end_unread(&session, &client).await;
                std::process::exit(if loss { status_after_loss(code) } else { code });
            }
        }
    }

    // On a data stream the output ends before the host's `Exit` arrives on the control stream (#405).
    if session.exit_code().await.is_none() {
        session.wait_closed(EXIT_WAIT).await;
    }
    let exit_code = session.exit_code().await;
    // Input that the host never took can still be in the way.
    let _ = tokio::time::timeout(HANG_UP_WAIT, async {
        let _ = session.close().await;
        let _ = client.disconnect().await;
    })
    .await;

    let code = match exit_code {
        Some(code) => code,
        // Every status is the command's to use, so the host's own end of the session (wsh #349)
        // keeps 255 and is told apart by what is said.
        None => match client.shutdown_reason() {
            Some(reason) => {
                say!(
                    "{} (before the command reported an exit status)",
                    crate::commands::forward::host_ended_message(&reason)
                );
                255
            }
            None => {
                say!("wsh: the connection closed before the command reported an exit status");
                255
            }
        },
    };
    let code = if incomplete {
        status_after_loss(code)
    } else {
        code
    };
    if code != 0 {
        say!("wsh: remote command exited with code {code}");
    }
    // Exit here rather than return: the stdin reader is blocked in a read nothing can
    // cancel, and returning would wait for it.
    std::io::stdout().flush().ok();
    crate::commands::forward::cleanup();
    std::process::exit(code);
}

/// Nobody takes the output any more: hang up on the command, and return its exit status, or 255 without one.
///
/// What still arrives is read and dropped meanwhile, or the connection would stop at it and carry neither the signal nor
/// the status. A command that ignores the signal is left to the host after [`HANG_UP_WAIT`].
async fn end_unread(session: &WshSession, client: &wsh_client::WshClient) -> i32 {
    let out = async {
        let mut buf = vec![0u8; OUTPUT_BUFFER];
        while matches!(session.read(&mut buf).await, Ok(n) if n > 0) {}
    };
    let err = async {
        let mut buf = vec![0u8; OUTPUT_BUFFER];
        while matches!(session.read_stderr(&mut buf).await, Ok(n) if n > 0) {}
    };
    let ending = async {
        let _ = session.signal("HUP").await;
        session.wait_closed(HANG_UP_WAIT).await;
    };
    let _ = tokio::time::timeout(HANG_UP_WAIT, async { tokio::join!(out, err, ending) }).await;
    let code = session.exit_code().await.unwrap_or(255);
    let _ = tokio::time::timeout(HANG_UP_WAIT, client.disconnect()).await;
    crate::commands::forward::cleanup();
    code
}

/// Copy the command's stdout and stderr to ours until both end, or until stdout cannot be written.
///
/// stderr that cannot be written is read and dropped, so that `2>&1 >file | head` gets the whole file.
/// A connection that fails meanwhile is part of the answer; an error is one of ours, writing stdout.
///
/// The handles are not `.lock()`ed: a lock held across an `await` blocks every other
/// thread that prints (the client's own `eprintln!` for an exit, the tracing output),
/// and the client's dispatch loop is one of them -- it would wait for a lock that this
/// task releases only after the dispatch loop delivers the data.
async fn copy_output(session: &Arc<WshSession>) -> Result<Copied> {
    let stdout_side = async {
        let mut stdout = std::io::stdout();
        let mut buf = vec![0u8; OUTPUT_BUFFER];
        loop {
            let n = match session.read(&mut buf).await {
                Ok(0) => return Ok::<_, anyhow::Error>(None),
                Ok(n) => n,
                Err(e) => return Ok(Some(e.to_string())),
            };
            counted(|| stdout.write_all(&buf[..n])).context("failed writing exec output")?;
            counted(|| stdout.flush()).context("failed flushing stdout")?;
        }
    };
    // Drained alongside stdout: stderr that nobody reads would fill its queue and
    // stall the whole connection.
    let stderr_side = async {
        let mut stderr = std::io::stderr();
        let mut buf = vec![0u8; OUTPUT_BUFFER];
        let mut lost = None;
        loop {
            let n = match session.read_stderr(&mut buf).await {
                Ok(0) => return Ok((None, lost)),
                Ok(n) => n,
                Err(e) => return Ok::<_, anyhow::Error>((Some(e.to_string()), lost)),
            };
            if lost.is_none() {
                lost = counted(|| stderr.write_all(&buf[..n]).and_then(|()| stderr.flush())).err();
            }
        }
    };
    let (out, (err, stderr_lost)) = tokio::try_join!(stdout_side, stderr_side)?;
    Ok(Copied {
        cut_short: out.or(err),
        stderr_lost,
    })
}

/// Send local stdin to the command, and its end as EOF where the host can take it.
fn forward_stdin(session: Arc<WshSession>) {
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; OUTPUT_BUFFER];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if session.write(&buf[..n]).await.is_err() {
                        // The command is gone: nothing left to feed.
                        return;
                    }
                }
            }
        }
        match session.close_stdin().await {
            Ok(true) => debug!("stdin closed on the remote command"),
            Ok(false) => debug!("host cannot be told stdin ended"),
            Err(e) => debug!("closing remote stdin failed: {e}"),
        }
    });
}

/// Pass SIGINT, SIGTERM and SIGHUP to the remote command instead of dying with them.
/// The same signal twice means the user wants out and the command is not listening:
/// leave, with the conventional 128 + signal status. The same after one signal that the host does not take while nothing moves: it is gone, or the
/// command does not read the input that waits before the signal.
#[cfg(unix)]
fn forward_signals(session: Arc<WshSession>, client: Arc<wsh_client::WshClient>) {
    use tokio::signal::unix::{signal, SignalKind};

    for (kind, name, number) in [
        (SignalKind::interrupt(), "SIGINT", 2),
        (SignalKind::terminate(), "SIGTERM", 15),
        (SignalKind::hangup(), "SIGHUP", 1),
    ] {
        let Ok(mut stream) = signal(kind) else {
            continue;
        };
        let session = session.clone();
        let client = client.clone();
        tokio::spawn(async move {
            let mut seen = 0;
            while stream.recv().await.is_some() {
                seen += 1;
                if seen > 1 {
                    say!("\nwsh: {name} again: disconnecting");
                    leave(&session, 128 + number).await;
                }
                // Not waited for here: the signal may have to wait, and the next one must be heard.
                let session = session.clone();
                let client = client.clone();
                tokio::spawn(async move {
                    let taken = async {
                        if let Err(e) = session.signal(name).await {
                            debug!("forwarding {name} failed: {e}");
                            return;
                        }
                        say!("wsh: {name} sent to the remote command (again to disconnect)");
                        // The answer comes once the host has come to the signal.
                        client.answers(std::time::Duration::MAX).await;
                    };
                    tokio::select! {
                        // It has it, or the connection is over, and `run` says how.
                        () = taken => {}
                        () = nothing_moves(&client) => {
                            say!("wsh: the host does not take the {name}: disconnecting");
                            leave(&session, 128 + number).await;
                        }
                    }
                });
            }
        });
    }
}

#[cfg(not(unix))]
fn forward_signals(_session: Arc<WshSession>, _client: Arc<wsh_client::WshClient>) {}

/// Resolves once nothing has moved for [`SIGNAL_WAIT`]: the host gave no room for more input, and there was no output, nor any that waits for
/// our own reader. What we send does not count, so input that comes in drips does not keep us with a host that is gone.
#[cfg(unix)]
async fn nothing_moves(client: &wsh_client::WshClient) {
    let signs = || (OUTPUT_STEPS.load(Ordering::Relaxed), client.room_given());
    let mut last = signs();
    let mut since = tokio::time::Instant::now();
    while since.elapsed() < SIGNAL_WAIT {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let now = signs();
        if now != last || now.0 % 2 == 1 {
            last = now;
            since = tokio::time::Instant::now();
        }
    }
}

/// End the session, if the host still takes that, and then `wsh`, whatever is still waiting.
#[cfg(unix)]
async fn leave(session: &WshSession, status: i32) -> ! {
    let _ = tokio::time::timeout(LEAVE_WAIT, session.close()).await;
    // `exit` runs no destructors, and `--tty` has changed the terminal.
    let _ = term::exit_raw_mode();
    crate::commands::forward::cleanup();
    std::process::exit(status);
}
