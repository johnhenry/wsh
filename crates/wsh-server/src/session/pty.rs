//! PTY wrapper using portable-pty.
//!
//! Opens a pseudo-terminal with a given command and size, providing
//! async read/write and resize operations.

use super::input::{Input, InputQueue};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, info};
use wsh_core::{WshError, WshResult};

/// Input is written in parts of this size, so that little is left of what was dropped meanwhile.
const INPUT_PART_BYTES: usize = 1024;

/// A managed PTY instance.
pub struct PtyHandle {
    /// The master side of the PTY (read/write).
    master_reader: Arc<Mutex<Box<dyn Read + Send>>>,
    /// What a thread of its own writes to the PTY: that blocks while the program does not read.
    input: Arc<InputQueue>,
    /// The master for resize operations (Mutex because MasterPty is not Sync).
    master: Arc<std::sync::Mutex<Box<dyn MasterPty + Send>>>,
    /// Child process handle.
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send>>>,
    pid: Option<u32>,
    /// Current terminal size.
    cols: u16,
    rows: u16,
}

impl PtyHandle {
    /// Spawn a new PTY with the given command and terminal size.
    ///
    /// If `command` is None, the user's default shell is used.
    pub fn spawn(
        command: Option<&str>,
        cols: u16,
        rows: u16,
        env: Option<&std::collections::HashMap<String, String>>,
    ) -> WshResult<Self> {
        let pty_system = native_pty_system();

        let size = PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        };

        let pair = pty_system
            .openpty(size)
            .map_err(|e| WshError::Other(format!("failed to open PTY: {e}")))?;

        let mut cmd = build_command_builder(command)?;

        // Set environment variables
        if let Some(env_map) = env {
            for (key, value) in env_map {
                cmd.env(key, value);
            }
        }

        // Set TERM if the client did not (its own TERM is on the default
        // `client_env` allow-list).
        if env.map_or(true, |m| !m.contains_key("TERM")) {
            cmd.env("TERM", "xterm-256color");
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| WshError::Other(format!("failed to spawn command: {e}")))?;

        info!(cols, rows, "PTY spawned");

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| WshError::Other(format!("failed to clone PTY reader: {e}")))?;
        let mut writer = pair
            .master
            .take_writer()
            .map_err(|e| WshError::Other(format!("failed to take PTY writer: {e}")))?;

        let input = Arc::new(InputQueue::default());
        let queue = input.clone();
        std::thread::Builder::new()
            .name("pty-input".into())
            .spawn(move || {
                'pieces: while let Some(taken) = queue.next_blocking() {
                    for part in taken.input.data.chunks(INPUT_PART_BYTES) {
                        if queue.is_dropped(&taken) {
                            break;
                        }
                        if writer
                            .write_all(part)
                            .and_then(|()| writer.flush())
                            .is_err()
                        {
                            break 'pieces;
                        }
                    }
                    queue.done(taken);
                }
                queue.abandon();
            })
            .map_err(WshError::Io)?;

        Ok(Self {
            master_reader: Arc::new(Mutex::new(reader)),
            input,
            master: Arc::new(std::sync::Mutex::new(pair.master)),
            pid: child.process_id(),
            child: Arc::new(Mutex::new(child)),
            cols,
            rows,
        })
    }

    /// Read from the PTY output (blocking — call from a spawn_blocking context).
    pub fn read_blocking(&self, buf: &mut [u8]) -> WshResult<usize> {
        let mut reader = self
            .master_reader
            .try_lock()
            .map_err(|_| WshError::Other("PTY reader lock contention".into()))?;
        reader.read(buf).map_err(|e| WshError::Io(e))
    }

    /// Queue input for the program; does not block.
    ///
    /// A terminal that is full of unread input takes no `^C` either. The kernel drops unread input at a `^C` anyway (unless the
    /// program asked otherwise), so what waits here is dropped then too, and the `^C` gets through.
    pub fn write(&self, mut input: Input) -> WshResult<()> {
        if !self.input.is_empty() {
            if let Some(at) = self.last_interrupt(&input.data) {
                // The `^C` goes in after the flush, which would drop what follows it otherwise.
                self.input.clear();
                self.drop_unread_input();
                input.data.drain(..at);
            }
        }
        match self.input.push(input) {
            Ok(true) => Ok(()),
            Ok(false) => Err(WshError::Other("the terminal is closed".into())),
            Err(_) => Err(WshError::Other(super::pipes::TOO_MUCH_INPUT.into())),
        }
    }

    /// Where the last character of `data` is that makes the terminal signal its program and drop unread input.
    #[cfg(unix)]
    fn last_interrupt(&self, data: &[u8]) -> Option<usize> {
        let mode = self.with_master_fd(|fd| {
            let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: `fd` is open for the call, and `mode` is only read when tcgetattr has filled it.
            (unsafe { libc::tcgetattr(fd, mode.as_mut_ptr()) } == 0)
                .then(|| unsafe { mode.assume_init() })
        })??;
        if mode.c_lflag & libc::ISIG == 0 || mode.c_lflag & libc::NOFLSH != 0 {
            return None;
        }
        let characters = [libc::VINTR, libc::VQUIT, libc::VSUSP].map(|i| mode.c_cc[i]);
        data.iter()
            .rposition(|b| *b != libc::_POSIX_VDISABLE && characters.contains(b))
    }

    #[cfg(not(unix))]
    fn last_interrupt(&self, _: &[u8]) -> Option<usize> {
        None
    }

    /// Empty the terminal of what its program has not read. A write that waits for room goes on.
    fn drop_unread_input(&self) {
        // SAFETY: `fd` is open for the call.
        #[cfg(all(unix, not(target_os = "linux")))]
        self.with_master_fd(|fd| unsafe { libc::tcflush(fd, libc::TCIFLUSH) });
        // On Linux a flush from this side leaves what the program's side holds already, so that a `^C` still waits behind it, and wakes
        // no write. From the program's side it does both. (TIOCGPTPEER is in Linux 4.13 and later. Without it nothing is dropped here:
        // the `^C` waits until the program reads, and the thread that writes stays until then or until the terminal is closed. Nobody else
        // waits for either.)
        #[cfg(target_os = "linux")]
        self.with_master_fd(|fd| {
            let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
            // SAFETY: `fd` is open for the call; what the first call opens is closed here and used nowhere else.
            unsafe {
                let program_side = libc::ioctl(fd, libc::TIOCGPTPEER, flags);
                if program_side >= 0 {
                    libc::tcflush(program_side, libc::TCIFLUSH);
                    libc::close(program_side);
                }
            }
        });
    }

    #[cfg(unix)]
    fn with_master_fd<T>(&self, f: impl FnOnce(libc::c_int) -> T) -> Option<T> {
        let master = self.master.lock().ok()?;
        master.as_raw_fd().map(f)
    }

    /// Resize the PTY.
    pub fn resize(&mut self, cols: u16, rows: u16) -> WshResult<()> {
        let size = PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        };
        let master = self
            .master
            .lock()
            .map_err(|_| WshError::Other("PTY master lock poisoned".into()))?;
        master
            .resize(size)
            .map_err(|e| WshError::Other(format!("PTY resize failed: {e}")))?;
        drop(master);
        self.cols = cols;
        self.rows = rows;
        debug!(cols, rows, "PTY resized");
        Ok(())
    }

    /// Wait for the child process to exit. Returns the exit code.
    pub async fn wait(&self) -> WshResult<i32> {
        let child = self.child.clone();
        let status = tokio::task::spawn_blocking(move || {
            let mut child = child.blocking_lock();
            child.wait()
        })
        .await
        .map_err(|e| WshError::Other(format!("join error: {e}")))?
        .map_err(|e| WshError::Other(format!("wait error: {e}")))?;

        let code = status.exit_code().try_into().unwrap_or(-1);
        info!(code, "PTY child exited");
        Ok(code as i32)
    }

    /// Kill the child process.
    pub fn kill(&self) -> WshResult<()> {
        let mut child = self
            .child
            .try_lock()
            .map_err(|_| WshError::Other("child lock contention".into()))?;
        child
            .kill()
            .map_err(|e| WshError::Other(format!("kill failed: {e}")))?;
        Ok(())
    }

    /// Deliver `sig` to the terminal's foreground process group (what ^C
    /// reaches), or to the child's own group when that is not known.
    pub fn signal(&self, sig: i32) -> bool {
        let pid = self
            .child
            .try_lock()
            .ok()
            .and_then(|c| c.process_id())
            .map(|p| p as i32)
            .unwrap_or(0);
        super::signals::kill_group(self.foreground().unwrap_or(pid), pid, sig)
    }

    /// The program's pid; it leads its session and its process group.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// The terminal's foreground process group.
    pub fn foreground(&self) -> Option<i32> {
        let master = self.master.lock().ok()?;
        master.process_group_leader().filter(|group| *group > 1)
    }

    /// Get a clone of the reader Arc for use in spawned tasks.
    pub fn reader(&self) -> Arc<Mutex<Box<dyn Read + Send>>> {
        self.master_reader.clone()
    }

    /// Get a clone of the child process handle Arc, for waiting on exit from
    /// a spawned task without holding a borrow of the owning `Session`/`PtyHandle`.
    pub fn child_handle(&self) -> Arc<Mutex<Box<dyn portable_pty::Child + Send>>> {
        self.child.clone()
    }

    /// Current terminal size.
    pub fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }
}

impl Drop for PtyHandle {
    fn drop(&mut self) {
        // The thread ends, and with it goes its hold on the terminal.
        self.input.abandon();
        self.drop_unread_input();
    }
}

fn build_command_builder(command: Option<&str>) -> WshResult<CommandBuilder> {
    let shell = default_shell();
    let (program, args) = command_spec(command, &shell)?;
    let mut builder = CommandBuilder::new(program);
    for arg in args {
        builder.arg(arg);
    }
    Ok(builder)
}

pub(super) fn command_spec(command: Option<&str>, shell: &str) -> WshResult<(String, Vec<String>)> {
    match command {
        Some(command) => {
            let trimmed = command.trim();
            if trimmed.is_empty() {
                return Err(WshError::Other("empty command".into()));
            }
            Ok((
                shell.to_string(),
                vec!["-c".to_string(), trimmed.to_string()],
            ))
        }
        None => Ok((shell.to_string(), Vec::new())),
    }
}

fn default_shell() -> String {
    std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
}

/// Detect OSC 52 clipboard escape sequences in PTY output.
///
/// OSC 52 format: `\x1b]52;c;<base64-data>\x07` or `\x1b]52;c;<base64-data>\x1b\\`
/// Returns the base64-encoded clipboard data if found.
pub fn detect_osc52(data: &[u8]) -> Option<String> {
    // Look for ESC ] 52 ; c ; ... (ST)
    // ST can be BEL (0x07) or ESC \ (0x1b 0x5c)
    let prefix = b"\x1b]52;c;";
    let start = data.windows(prefix.len()).position(|w| w == prefix)?;
    let payload_start = start + prefix.len();

    // Find the string terminator
    let remaining = &data[payload_start..];

    // Look for BEL or ESC backslash
    let end = remaining
        .iter()
        .position(|&b| b == 0x07)
        .or_else(|| remaining.windows(2).position(|w| w == b"\x1b\\"))?;

    let payload = &remaining[..end];
    String::from_utf8(payload.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::{command_spec, default_shell};

    #[test]
    fn command_spec_uses_shell_c_for_commands() {
        let (program, args) = command_spec(Some("echo hello"), "/bin/sh").unwrap();
        assert_eq!(program, "/bin/sh");
        assert_eq!(args, vec!["-c".to_string(), "echo hello".to_string()]);
    }

    #[test]
    fn command_spec_preserves_shell_syntax_in_single_argument() {
        let command = r#"echo "a b" | sed 's/ /_/g' > out.txt"#;
        let (_program, args) = command_spec(Some(command), "/bin/sh").unwrap();
        assert_eq!(args[1], command);
    }

    #[test]
    fn command_spec_uses_default_shell_for_interactive_sessions() {
        let shell = default_shell();
        let (program, args) = command_spec(None, &shell).unwrap();
        assert_eq!(program, shell);
        assert!(args.is_empty());
    }

    /// A terminal that is full of input nobody reads: `^C` gets through to the program, whatever waits before it.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_interrupt_gets_past_input_that_nobody_reads() {
        for setup in ["", "stty -icanon -echo;"] {
            let pty =
                super::PtyHandle::spawn(Some(&format!("{setup} exec sleep 60")), 80, 24, None)
                    .unwrap();
            let reader = pty.reader();
            std::thread::spawn(move || {
                let mut buf = [0; 8192];
                while matches!(
                    std::io::Read::read(&mut *reader.blocking_lock(), &mut buf),
                    Ok(1..)
                ) {}
            });
            let input = |data: Vec<u8>| super::Input { data, held: None };
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            pty.write(input(b"0123456789\n".repeat(20_000))).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            assert!(!pty.input.is_empty(), "it waits");
            pty.write(input(vec![3])).unwrap();
            let wait = tokio::time::timeout(std::time::Duration::from_secs(5), pty.wait());
            assert!(wait.await.is_ok(), "{setup} the program is not interrupted");
        }
    }

    /// What follows the `^C` in the same message is for whoever reads next.
    #[cfg(unix)]
    #[tokio::test]
    async fn text_after_an_interrupt_is_kept() {
        for _ in 0..5 {
            let command = "trap : INT; sleep 60; read x; exit $x";
            let pty = super::PtyHandle::spawn(Some(command), 80, 24, None).unwrap();
            let reader = pty.reader();
            std::thread::spawn(move || {
                let mut buf = [0; 8192];
                while matches!(
                    std::io::Read::read(&mut *reader.blocking_lock(), &mut buf),
                    Ok(1..)
                ) {}
            });
            let input = |data: Vec<u8>| super::Input { data, held: None };
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            pty.write(input(b"0123456789\n".repeat(20_000))).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            pty.write(input(b"lost\n\x037\n".to_vec())).unwrap();
            let wait = tokio::time::timeout(std::time::Duration::from_secs(5), pty.wait());
            assert_eq!(wait.await.expect("the program is interrupted").unwrap(), 7);
        }
    }

    /// A program that goes on in the background keeps the terminal; the thread that writes the input must not stay for it.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_input_thread_ends_with_the_handle() {
        let pty = super::PtyHandle::spawn(Some("trap '' HUP; sleep 20"), 80, 24, None).unwrap();
        let queue = std::sync::Arc::downgrade(&pty.input);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        pty.write(super::Input {
            data: b"0123456789\n".repeat(20_000),
            held: None,
        })
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        drop(pty);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(queue.strong_count(), 0);
    }
}
