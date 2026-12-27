//! Delivering a named `Signal` (wsh 0x14) to the process group of a channel.
//!
//! The wire says "a signal to the process group associated with a channel".
//! Names are accepted as `INT`, `SIGINT` or `int`; only the ones in
//! [`parse_signal`] are delivered, anything else is ignored (and logged), so a
//! client cannot use the message for anything an ordinary job-control signal
//! would not do.

/// Map a wire name to a signal number, or `None` for a name this server does
/// not deliver.
#[cfg(unix)]
pub fn parse_signal(name: &str) -> Option<i32> {
    let n = name.trim().to_ascii_uppercase();
    let n = n.strip_prefix("SIG").unwrap_or(&n);
    Some(match n {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "TERM" => libc::SIGTERM,
        "KILL" => libc::SIGKILL,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        "WINCH" => libc::SIGWINCH,
        "CONT" => libc::SIGCONT,
        "STOP" => libc::SIGSTOP,
        "TSTP" => libc::SIGTSTP,
        "ALRM" => libc::SIGALRM,
        _ => return None,
    })
}

#[cfg(not(unix))]
pub fn parse_signal(_name: &str) -> Option<i32> {
    None
}

/// Send `sig` to the process group `pgid` (and, failing that, to the process
/// `pid` itself).
#[cfg(unix)]
pub fn kill_group(pgid: i32, pid: i32, sig: i32) -> bool {
    // SAFETY: plain syscalls with integers; a stale id can at worst miss.
    unsafe {
        if pgid > 1 && libc::kill(-pgid, sig) == 0 {
            return true;
        }
        pid > 1 && libc::kill(pid, sig) == 0
    }
}

#[cfg(not(unix))]
pub fn kill_group(_pgid: i32, _pid: i32, _sig: i32) -> bool {
    false
}

/// Whether the child process `pid` is there and has not ended. One that ended and was not waited for has; a stopped one has not.
#[cfg(unix)]
pub fn is_running(pid: i32) -> bool {
    let Ok(id) = libc::id_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `info` is plain data that waitid fills in; WNOWAIT leaves the child for whoever waits for it.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        libc::waitid(libc::P_PID, id, &mut info, flags) == 0
            // macOS also tells of a child that is stopped.
            && (info.si_pid() == 0
                || ![libc::CLD_EXITED, libc::CLD_KILLED, libc::CLD_DUMPED].contains(&info.si_code))
    }
}

#[cfg(not(unix))]
pub fn is_running(_pid: i32) -> bool {
    false
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn names_with_or_without_the_prefix_in_any_case() {
        assert_eq!(parse_signal("INT"), Some(libc::SIGINT));
        assert_eq!(parse_signal("SIGINT"), Some(libc::SIGINT));
        assert_eq!(parse_signal("sigterm"), Some(libc::SIGTERM));
        assert_eq!(parse_signal(" HUP "), Some(libc::SIGHUP));
    }

    #[test]
    fn a_child_is_running_until_it_ends_not_until_it_is_waited_for() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        assert!(is_running(pid));
        assert!(kill_group(0, pid, libc::SIGSTOP));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(is_running(pid), "stopped");
        child.kill().unwrap();
        for _ in 0..500 {
            if !is_running(pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!is_running(pid));
        child.wait().unwrap();
        assert!(!is_running(pid));
        assert!(!is_running(std::process::id() as i32), "no child");
    }

    #[test]
    fn unknown_names_are_not_delivered() {
        for n in ["", "SIG", "SEGV", "9", "INT; rm -rf /", "SIGSIGINT"] {
            assert_eq!(parse_signal(n), None, "{n:?}");
        }
    }
}
