//! Plain-pipe exec backend (`Open.stdio = "pipes"`, feature `exec-pipes`).
//!
//! The PTY backend merges stdout and stderr, echoes input and rewrites
//! newlines, and has no way to say "end of input". A non-interactive `exec`
//! that wants to feed a command its stdin (`cat > file`, `sh -s`, `wc -c`)
//! needs the opposite: separate stdout/stderr, byte-exact stdin, and an EOF.
//! Interactive sessions (`pty`, shells) never use this module.

use super::input::{Input, InputQueue};
use super::pty::{command_spec, PtyHandle};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use tokio::sync::mpsc;
use tracing::info;
use wsh_core::{WshError, WshResult};

/// Everything the output pump needs to own once the session is running.
pub struct PipeParts {
    pub child: Child,
    pub stdout: ChildStdout,
    pub stderr: ChildStderr,
    pub kill_rx: mpsc::UnboundedReceiver<()>,
}

/// Why input was refused; the connection that sent it is ended with this.
pub const TOO_MUCH_INPUT: &str = "too much input waits for the program";

/// A command running on plain pipes.
pub struct PipeHandle {
    /// What a task writes to stdin; closing it is the EOF. A message never waits for it on the connection's loop (a blocked loop
    /// could not drain the output the command needs to make progress).
    input: Arc<InputQueue>,
    kill_tx: mpsc::UnboundedSender<()>,
    parts: std::sync::Mutex<Option<PipeParts>>,
    /// The child's pid; it leads its own process group (see `spawn`).
    pid: Option<u32>,
}

impl PipeHandle {
    /// Spawn `command` (run as `$SHELL -c`, like the PTY backend) on pipes.
    /// Must be called inside a tokio runtime.
    pub fn spawn(command: Option<&str>, env: Option<&HashMap<String, String>>) -> WshResult<Self> {
        let Some(command) = command else {
            return Err(WshError::Other("stdio pipes needs a command".into()));
        };
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        let (program, args) = command_spec(Some(command), &shell)?;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Its own process group, so a `Signal` reaches the shell AND what the
        // shell started (a shell that did not exec its last command would
        // otherwise swallow SIGINT while `sleep` runs on).
        #[cfg(unix)]
        cmd.process_group(0);
        if let Some(env) = env {
            cmd.envs(env);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| WshError::Other(format!("failed to spawn command: {e}")))?;
        let pid = child.id();
        let mut stdin = child.stdin.take().expect("stdin piped");
        let stdout = child.stdout.take().expect("stdout piped");
        let stderr = child.stderr.take().expect("stderr piped");

        let input = Arc::new(InputQueue::default());
        let queue = input.clone();
        tokio::spawn(async move {
            while let Some(taken) = queue.next().await {
                let written = stdin.write_all(&taken.input.data).await;
                queue.done(taken);
                if written.is_err() {
                    // The command closed its stdin (or exited): drop the rest.
                    break;
                }
            }
            queue.abandon();
            // Dropping `stdin` closes the pipe: that is the EOF.
            let _ = stdin.shutdown().await;
        });

        let (kill_tx, kill_rx) = mpsc::unbounded_channel();
        info!("exec spawned on pipes");
        Ok(Self {
            input,
            kill_tx,
            parts: std::sync::Mutex::new(Some(PipeParts {
                child,
                stdout,
                stderr,
                kill_rx,
            })),
            pid,
        })
    }

    /// Deliver `sig` to the command's process group.
    pub fn signal(&self, sig: i32) -> bool {
        match self.pid {
            Some(pid) => super::signals::kill_group(pid as i32, pid as i32, sig),
            None => false,
        }
    }

    /// Queue stdin bytes.
    pub fn write(&self, input: Input) -> WshResult<()> {
        match self.input.push(input) {
            Ok(true) => Ok(()),
            Ok(false) => Err(WshError::Other("stdin is closed".into())),
            Err(_) => Err(WshError::Other(TOO_MUCH_INPUT.into())),
        }
    }

    /// Close the command's stdin (EOF). Idempotent.
    pub fn close_stdin(&self) {
        self.input.close();
    }

    pub fn kill(&self) {
        let _ = self.kill_tx.send(());
    }

    /// Hand the pump the child and its output pipes (once).
    pub fn take_parts(&self) -> Option<PipeParts> {
        self.parts.lock().ok()?.take()
    }
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        self.input.close();
    }
}

/// What backs a session: a PTY (shells, interactive, historical exec) or
/// plain pipes (`exec` that asked for `stdio: "pipes"`).
pub enum SessionIo {
    Pty(PtyHandle),
    Pipes(PipeHandle),
}

impl SessionIo {
    /// Client input. On pipes a zero-length write is the EOF signal; on a PTY
    /// it stays a (harmless) empty write, exactly as before.
    ///
    /// Neither blocks: the input waits in a queue until the program reads.
    pub fn write_input(&self, input: Input) -> WshResult<()> {
        match self {
            SessionIo::Pty(p) => p.write(input),
            SessionIo::Pipes(p) => {
                if input.data.is_empty() {
                    p.close_stdin();
                    Ok(())
                } else {
                    p.write(input)
                }
            }
        }
    }

    pub fn kill(&self) -> WshResult<()> {
        match self {
            SessionIo::Pty(p) => p.kill(),
            SessionIo::Pipes(p) => {
                p.kill();
                Ok(())
            }
        }
    }

    /// Deliver a named signal to the channel's process group. Names this
    /// server does not deliver are refused (`false`).
    pub fn signal(&self, name: &str) -> bool {
        let Some(sig) = super::signals::parse_signal(name) else {
            return false;
        };
        match self {
            SessionIo::Pty(p) => p.signal(sig),
            SessionIo::Pipes(p) => p.signal(sig),
        }
    }

    /// Send the program what the end of a terminal sends: SIGHUP, and SIGCONT so that a stopped one gets it. On a terminal its process group and
    /// the foreground one get it too. On pipes only the program does: its background jobs are in its group and go on without the server.
    /// Returns its pid, if it is running.
    pub fn hang_up(&self) -> Option<i32> {
        let (pid, foreground) = match self {
            SessionIo::Pty(p) => (p.pid(), p.foreground()),
            SessionIo::Pipes(p) => (p.pid, None),
        };
        let pid = i32::try_from(pid?)
            .ok()
            .filter(|pid| super::signals::is_running(*pid))?;
        for name in ["HUP", "CONT"] {
            let signal = super::signals::parse_signal(name)?;
            match self {
                SessionIo::Pty(_) => super::signals::kill_group(pid, pid, signal),
                SessionIo::Pipes(_) => super::signals::kill_group(0, pid, signal),
            };
            if let Some(group) = foreground.filter(|group| *group != pid) {
                super::signals::kill_group(group, group, signal);
            }
        }
        Some(pid)
    }

    pub fn as_pty(&self) -> Option<&PtyHandle> {
        match self {
            SessionIo::Pty(p) => Some(p),
            SessionIo::Pipes(_) => None,
        }
    }

    pub fn is_pipes(&self) -> bool {
        matches!(self, SessionIo::Pipes(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn input(data: &[u8]) -> Input {
        Input {
            data: data.to_vec(),
            held: None,
        }
    }

    async fn run(cmd: &str, chunks: &[&[u8]]) -> (Vec<u8>, Vec<u8>, i32) {
        let io = SessionIo::Pipes(PipeHandle::spawn(Some(cmd), None).unwrap());
        let SessionIo::Pipes(h) = &io else {
            unreachable!()
        };
        let mut parts = h.take_parts().unwrap();
        for chunk in chunks {
            io.write_input(input(chunk)).unwrap();
        }
        // A zero-length write is the EOF.
        io.write_input(input(&[])).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (a, b) = tokio::join!(
            parts.stdout.read_to_end(&mut out),
            parts.stderr.read_to_end(&mut err)
        );
        a.unwrap();
        b.unwrap();
        let code = parts.child.wait().await.unwrap().code().unwrap();
        (out, err, code)
    }

    #[tokio::test]
    async fn eof_ends_cat_and_input_is_byte_exact() {
        let (out, err, code) = run("cat", &[b"a\nb\n", b"\x00\xff"]).await;
        assert_eq!(out, b"a\nb\n\x00\xff");
        assert!(err.is_empty());
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn stderr_is_kept_apart_and_the_exit_code_is_reported() {
        let (out, err, code) = run("echo out; echo err >&2; exit 3", &[]).await;
        assert_eq!(out, b"out\n");
        assert_eq!(err, b"err\n");
        assert_eq!(code, 3);
    }

    #[tokio::test]
    async fn pipes_need_a_command() {
        assert!(PipeHandle::spawn(None, None).is_err());
    }
}
