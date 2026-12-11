//! `wsh -L` / `-R` / `-N`: port, unix-socket and named-endpoint forwarding through the host,
//! modelled on OpenSSH.
//!
//! ```text
//! wsh -L [bind_addr:]port:host:hostport   local TCP port   -> the HOST connects to host:hostport
//! wsh -L /local.sock:/remote.sock         local unix socket-> a unix socket on the host
//! wsh -L [bind_addr:]port:/remote.sock    local TCP port   -> a unix socket on the host
//! wsh -L /local.sock:host:hostport        local unix socket-> the HOST connects to host:hostport
//! wsh -L ...:endpoint=NAME                either local end -> the host's NAMED endpoint NAME
//!
//! wsh -R [bind_addr:]port:host:hostport   the HOST listens   -> we connect to host:hostport
//! wsh -R /remote.sock:/local.sock         the HOST listens on a unix socket -> a local socket
//! wsh -R /remote.sock:host:hostport       the HOST listens on a unix socket -> local host:hostport
//! wsh -R [bind_addr:]port:/local.sock     the HOST listens   -> a local unix socket
//! ```
//!
//! `-N` forwards without running a command; several `-L`/`-R` can be given. A named endpoint is
//! written `endpoint=NAME` (the `=` cannot occur in a host name, a port or a path, so it can never
//! be confused with a host called "endpoint", and `@NAME` already means an abstract-namespace unix
//! socket). Local unix sockets are created 0600, an existing socket file is refused unless
//! `--replace-socket` is given (and then only a stale one is replaced), and they are removed on
//! exit. Local TCP listeners bind loopback unless `bind_addr` says otherwise.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{bail, Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use wsh_client::gateway::{
    valid_endpoint_name, WatchablePeer, DEFAULT_HALF_CLOSE_IDLE, DEFAULT_HALF_CLOSE_PROBE,
};
use wsh_client::{GatewayHandle, WshClient};

/// How many forwarded connections may be open at once, per `wsh` process.
const MAX_FORWARDED_CONNECTIONS: usize = 128;

/// The exit status when the HOST ended the session on purpose (wsh #349: it sent `Shutdown`), or,
/// under `-N`, ended every forward there was (wsh #346). Distinct from 1 (an error, or a connection
/// that was lost) and 2 (a usage error). `wsh host command` keeps its own rule: every status is the
/// command's, and one that never reported one is 255.
pub const EXIT_HOST_ENDED: i32 = 3;

/// `-R` forwards still listening on the host (wsh #346).
static REMOTES_LEFT: AtomicUsize = AtomicUsize::new(0);

/// `-N`: the process only forwards, so it ends when nothing is left to forward.
static FORWARD_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// `wsh reverse-connect` (wsh #350): the forwards belong to the host BEHIND the relay, so they start once it accepted the bridge
/// ([`start_bridged`]), not when the connection to the relay is made.
static OVER_A_BRIDGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The forwards will ride a relay bridge (`wsh reverse-connect`): [`start_configured`] leaves them to [`start_bridged`].
pub fn set_over_a_bridge() {
    OVER_A_BRIDGE.store(true, Ordering::SeqCst);
}

/// Are there forwards to start (`-L` or `-R`)?
pub fn configured() -> bool {
    CONFIG.get().is_some_and(|c| !c.is_empty())
}

/// The forwards' targets that a relay bridge cannot carry (wsh #350): a reverse host serves TCP connections and TCP
/// listening to an operator behind a relay (#289), not unix sockets or named endpoints on ITS side. `Err` says which.
pub fn check_bridgeable(config: &ForwardConfig) -> Result<(), String> {
    for l in &config.locals {
        match &l.target {
            Target::Tcp { .. } => {}
            Target::Unix(p) => {
                return Err(format!(
                    "-L to the host's unix socket {p} is not carried over a relay bridge (only TCP targets are)"
                ))
            }
            Target::Endpoint(n) => {
                return Err(format!(
                    "-L to the host's named endpoint {n} is not carried over a relay bridge (only TCP targets are)"
                ))
            }
        }
    }
    for r in &config.remotes {
        if let RemoteListen::Unix(p) = &r.listen {
            return Err(format!(
                "-R on the host's unix socket {p} is not carried over a relay bridge (only TCP ports are)"
            ));
        }
    }
    Ok(())
}

/// `wsh reverse-connect` with `-L` / `-R` (wsh #350): the host behind the relay accepted, so start them now, through the bridge.
/// Refused, having sent nothing, when the bridge does not carry the gateway's requests.
pub async fn start_bridged(client: &WshClient) -> Result<()> {
    if !configured() {
        return Ok(());
    }
    let handle = client.gateway();
    if !handle.has_feature(wsh_core::RELAY_GATEWAY_FEATURE).await
        || !client.has_feature(wsh_core::RELAY_GATEWAY_FEATURE).await
    {
        anyhow::bail!(
            "{} does not carry forwarding over the bridge (it does not state \"{}\"; the host's owner turns it on with \
             --relay-gateway-allow) -- nothing was forwarded",
            if client.has_feature(wsh_core::RELAY_GATEWAY_FEATURE).await {
                "the host behind this relay"
            } else {
                "this relay"
            },
            wsh_core::RELAY_GATEWAY_FEATURE
        );
    }
    start_now(client).await
}

/// Woken when `-N` has nothing left to forward: the host ended every `-R` and there is no `-L`
/// and no `--share` (wsh #346).
fn nothing_left() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

/// What the CLI says when the host ended the session on purpose (wsh #349).
pub fn host_ended_message(reason: &str) -> String {
    if reason.is_empty() {
        "wsh: the host ended the session".to_string()
    } else {
        format!("wsh: the host ended the session: {reason}")
    }
}

/// What the CLI says when the host stopped one `-R` listener on its own (wsh #346); `goes_on`:
/// the session stays (it has something left to do, or it is not a `-N`).
pub fn host_stopped_listening_message(shown: &str, reason: &str, goes_on: bool) -> String {
    if goes_on {
        format!("wsh: the host stopped listening on {shown}: {reason} (the session goes on)")
    } else {
        format!("wsh: the host stopped listening on {shown}: {reason}")
    }
}

/// After the host ended one `-R`: is there nothing left for a `-N` to do? Only when no `-R` is
/// left, there is no `-L`, and nothing is shared.
fn nothing_left_after_remote_end(remotes_left: usize, locals: usize, shares: bool) -> bool {
    remotes_left == 0 && locals == 0 && !shares
}

/// Where the host connects to for a `-L` forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Tcp { host: String, port: u16 },
    Unix(String),
    Endpoint(String),
}

/// Where `wsh` listens for a `-L` forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalListen {
    Tcp { bind: String, port: u16 },
    Unix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub spec: String,
    pub listen: LocalListen,
    pub target: Target,
}

/// Where the host listens for a `-R` forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteListen {
    Tcp { bind: String, port: u16 },
    Unix(String),
}

/// What `wsh` connects to when the host hands it a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalTarget {
    Tcp {
        host: String,
        port: u16,
    },
    Unix(String),
    /// A reverse dynamic forward (`-R [bind:]PORT`, wsh #355): each connection carries a SOCKS5 request, and this machine
    /// dials it under `--dynamic-allow`.
    Socks,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub spec: String,
    pub listen: RemoteListen,
    pub target: LocalTarget,
}

#[derive(Debug, Clone, Default)]
pub struct ForwardConfig {
    pub locals: Vec<Local>,
    pub remotes: Vec<Remote>,
    /// `--replace-socket`.
    pub replace: bool,
}

impl ForwardConfig {
    pub fn is_empty(&self) -> bool {
        self.locals.is_empty() && self.remotes.is_empty()
    }

    /// Parse the command-line specs, all of them, so every mistake is reported at once.
    pub fn parse(locals: &[String], remotes: &[String], replace: bool) -> Result<Self> {
        let mut errors = Vec::new();
        let mut cfg = ForwardConfig {
            replace,
            ..Default::default()
        };
        for s in locals {
            match parse_local(s) {
                Ok(l) => cfg.locals.push(l),
                Err(e) => errors.push(format!("-L {s}: {e}")),
            }
        }
        for s in remotes {
            match parse_remote(s) {
                Ok(r) => cfg.remotes.push(r),
                Err(e) => errors.push(format!("-R {s}: {e}")),
            }
        }
        if !errors.is_empty() {
            bail!("{}", errors.join("\n"));
        }
        Ok(cfg)
    }
}

/// Split on `:` except inside `[...]` (an IPv6 literal).
fn tokens(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0;
    for c in spec.chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth -= 1;
                cur.push(c);
            }
            ':' if depth == 0 => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn port(s: &str, what: &str) -> Result<u16, String> {
    match s.parse::<u16>() {
        Ok(p) => Ok(p),
        Err(_) => Err(format!("{what} {s:?} is not a port (0-65535)")),
    }
}

fn nonzero_port(s: &str, what: &str) -> Result<u16, String> {
    match port(s, what)? {
        0 => Err(format!("{what} must not be 0")),
        p => Ok(p),
    }
}

fn host_ok(h: &str) -> Result<String, String> {
    if h.is_empty() {
        return Err("empty host".into());
    }
    Ok(h.trim_start_matches('[').trim_end_matches(']').to_string())
}

fn local_unix_ok(p: &str) -> Result<String, String> {
    if p.starts_with('@') {
        return Err(format!(
            "{p:?}: a local abstract-namespace socket is not supported; use a path"
        ));
    }
    if p.contains('\0') || p.len() > 4096 {
        return Err("bad socket path".into());
    }
    Ok(p.to_string())
}

const USAGE_L: &str = "expected [bind_addr:]port:host:hostport, /local.sock:/remote.sock, \
[bind_addr:]port:/remote.sock, /local.sock:host:hostport, or either local end with \
:endpoint=NAME";
const USAGE_R: &str = "expected [bind_addr:]port:host:hostport, /remote.sock:/local.sock, \
/remote.sock:host:hostport, [bind_addr:]port:/local.sock, or [bind_addr:]port alone (a dynamic forward: SOCKS5)";

/// Parse a `-L` spec.
pub fn parse_local(spec: &str) -> Result<Local, String> {
    let t = tokens(spec);
    if t.len() < 2 {
        return Err(USAGE_L.into());
    }
    let n = t.len();
    let last = &t[n - 1];
    // The end the HOST connects to.
    let (target, head) = if let Some(name) = last.strip_prefix("endpoint=") {
        if !valid_endpoint_name(name) {
            return Err(format!(
                "{name:?} is not a valid endpoint name (letters, digits, \".\", \"_\", \"-\"; at most 64)"
            ));
        }
        (Target::Endpoint(name.to_string()), &t[..n - 1])
    } else if last.starts_with('/') || last.starts_with('@') {
        (Target::Unix(last.clone()), &t[..n - 1])
    } else {
        if n < 3 {
            return Err(USAGE_L.into());
        }
        let host = host_ok(&t[n - 2])?;
        let p = nonzero_port(last, "the remote port")?;
        (Target::Tcp { host, port: p }, &t[..n - 2])
    };
    // The end we listen on.
    let listen = match head {
        [only] if only.starts_with('/') => LocalListen::Unix(local_unix_ok(only)?),
        [p] => LocalListen::Tcp {
            bind: "127.0.0.1".into(),
            port: port(p, "the local port")?,
        },
        [bind, p] => LocalListen::Tcp {
            bind: host_ok(bind)?,
            port: port(p, "the local port")?,
        },
        _ => return Err(USAGE_L.into()),
    };
    Ok(Local {
        spec: spec.to_string(),
        listen,
        target,
    })
}

/// Parse a `-R` spec.
pub fn parse_remote(spec: &str) -> Result<Remote, String> {
    let t = tokens(spec);
    if t.last().is_some_and(|l| l.starts_with("endpoint=")) {
        return Err(
            "a named endpoint is something a host offers; the host cannot listen on one".into(),
        );
    }
    // `-R [bind:]PORT` with no destination: a reverse dynamic forward (wsh #355, OpenSSH's `ssh -R port`).
    if t.len() == 1 && t[0].starts_with(['/', '@']) {
        return Err(
            "a dynamic forward (no destination) listens on a TCP port, not a socket".into(),
        );
    }
    let names_a_local_end = t
        .last()
        .is_some_and(|l| l.starts_with('/') || l.starts_with('@'));
    if (t.len() == 1 || t.len() == 2) && !names_a_local_end {
        if t.first()
            .is_some_and(|f| f.starts_with('/') || f.starts_with('@'))
        {
            return Err(
                "a dynamic forward (no destination) listens on a TCP port, not a socket".into(),
            );
        }
        let listen = match t.as_slice() {
            [p] => RemoteListen::Tcp {
                bind: "127.0.0.1".into(),
                port: port(p, "the remote port")?,
            },
            [bind, p] => RemoteListen::Tcp {
                bind: host_ok(bind)?,
                port: port(p, "the remote port")?,
            },
            _ => return Err(USAGE_R.into()),
        };
        return Ok(Remote {
            spec: spec.to_string(),
            listen,
            target: LocalTarget::Socks,
        });
    }
    if t.len() < 2 {
        return Err(USAGE_R.into());
    }
    let n = t.len();
    let last = &t[n - 1];
    let (target, head) = if last.starts_with('/') {
        (LocalTarget::Unix(local_unix_ok(last)?), &t[..n - 1])
    } else if last.starts_with('@') {
        return Err(format!(
            "{last:?}: a local abstract-namespace socket is not supported; use a path"
        ));
    } else {
        if n < 3 {
            return Err(USAGE_R.into());
        }
        (
            LocalTarget::Tcp {
                host: host_ok(&t[n - 2])?,
                port: nonzero_port(last, "the local port")?,
            },
            &t[..n - 2],
        )
    };
    let listen = match head {
        [only] if only.starts_with('/') || only.starts_with('@') => {
            RemoteListen::Unix(only.clone())
        }
        [p] => RemoteListen::Tcp {
            bind: "127.0.0.1".into(),
            port: port(p, "the remote port")?,
        },
        [bind, p] => RemoteListen::Tcp {
            bind: host_ok(bind)?,
            port: port(p, "the remote port")?,
        },
        _ => return Err(USAGE_R.into()),
    };
    Ok(Remote {
        spec: spec.to_string(),
        listen,
        target,
    })
}

// ── process-wide state ───────────────────────────────────────────────

static CONFIG: OnceLock<ForwardConfig> = OnceLock::new();

/// Remember the forwards to start once the connection is up. A process-wide value, as `--via`
/// is, so `connect` and `wsh host command` get them without another argument each.
pub fn set(config: ForwardConfig) {
    let _ = CONFIG.set(config);
}

/// Sockets this process created, so they can be removed on the way out.
fn created() -> &'static Mutex<Vec<(PathBuf, Option<(u64, u64)>)>> {
    static CREATED: OnceLock<Mutex<Vec<(PathBuf, Option<(u64, u64)>)>>> = OnceLock::new();
    CREATED.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(unix)]
fn identity(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn identity(_p: &Path) -> Option<(u64, u64)> {
    None
}

/// A fresh private (`0700`) directory next to `path`, for a socket being bound or a file being
/// moved aside.
#[cfg(unix)]
fn scratch_dir(path: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let parent = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let dir = parent.join(format!(
        ".w{:x}.{:x}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

/// Remove `path` only while it is the socket `id` names: checked, then moved into a private
/// directory and checked again there before it is unlinked, so a file put at the name between the
/// first check and the removal is not deleted (it is put back, never replacing anything newer).
/// Returns whether `path` was removed.
#[cfg(unix)]
fn remove_if_identity(path: &Path, id: (u64, u64)) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let ours = |m: &std::fs::Metadata| m.file_type().is_socket() && (m.dev(), m.ino()) == id;
    match std::fs::symlink_metadata(path) {
        Ok(m) if ours(&m) => {}
        _ => return false,
    }
    let Ok(aside) = scratch_dir(path) else {
        return false;
    };
    let held = aside.join("x");
    let removed = if std::fs::rename(path, &held).is_err() {
        false
    } else {
        match std::fs::symlink_metadata(&held) {
            Ok(m) if ours(&m) => {
                let _ = std::fs::remove_file(&held);
                true
            }
            Ok(_) => {
                // A stranger took the name in that instant: give it back.
                let back = std::fs::hard_link(&held, path).is_ok()
                    || (std::fs::symlink_metadata(path).is_err()
                        && std::fs::rename(&held, path).is_ok());
                if back {
                    let _ = std::fs::remove_file(&held);
                } else {
                    eprintln!(
                        "wsh: {} was replaced while it was being removed; the replacement is kept at {}",
                        path.display(),
                        held.display()
                    );
                }
                false
            }
            Err(_) => false,
        }
    };
    let _ = std::fs::remove_dir(&aside); // not empty only when something is being kept there
    removed
}

#[cfg(not(unix))]
fn remove_if_identity(_path: &Path, _id: (u64, u64)) -> bool {
    false
}

/// Remove the local socket files this process created (and only those: the inode must still be
/// ours). Called before every exit.
pub fn cleanup() {
    let list = std::mem::take(&mut *created().lock().expect("created"));
    for (path, id) in list {
        if let Some(id) = id {
            remove_if_identity(&path, id);
        }
    }
}

// ── local unix sockets ───────────────────────────────────────────────

/// Create the listening socket for `path`: private from the first instant, an existing file
/// refused unless `replace` and then only a stale socket. The process umask is never touched (it
/// is process-wide, and a file another thread makes in that instant gets the wrong mode): the
/// socket is bound inside a fresh `0700` directory next to `path`, set to `0600` there, and then
/// hard-linked to its name, which fails if something appeared at that name meanwhile. The same
/// scheme as the server's `bind_private`.
#[cfg(unix)]
pub fn bind_local_unix(path: &str, replace: bool) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let p = Path::new(path);
    match std::fs::symlink_metadata(p) {
        Ok(m) => {
            if !m.file_type().is_socket() {
                bail!("{path} exists and is not a socket");
            }
            if !replace {
                bail!("{path} already exists (use --replace-socket to replace a stale socket)");
            }
            // Only a socket nothing is listening on.
            if std::os::unix::net::UnixStream::connect(p).is_ok() {
                bail!("{path} is in use by another process");
            }
            // The socket that was looked at, not whatever is at the name by now.
            use std::os::unix::fs::MetadataExt;
            if !remove_if_identity(p, (m.dev(), m.ino())) {
                bail!("{path} changed while it was being checked; not replacing it");
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot look at {path}")),
    }
    let staging = scratch_dir(p)
        .with_context(|| format!("cannot listen on {path}: no private directory next to it"))?;
    let inner = staging.join("s");
    let bound = (|| -> Result<(std::os::unix::net::UnixListener, Option<(u64, u64)>)> {
        let l = std::os::unix::net::UnixListener::bind(&inner)
            .with_context(|| format!("cannot listen on {path}"))?;
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict {path} to its owner"))?;
        // The identity of the socket itself (read before it has a public name), so that what is
        // recorded for removal can never be a file that took the name in between.
        let id = identity(&inner);
        std::fs::hard_link(&inner, p).with_context(|| format!("cannot listen on {path}"))?;
        Ok((l, id))
    })();
    let _ = std::fs::remove_file(&inner);
    let _ = std::fs::remove_dir(&staging);
    let (l, id) = bound?;
    created()
        .lock()
        .expect("created")
        .push((p.to_path_buf(), id));
    l.set_nonblocking(true)?;
    Ok(tokio::net::UnixListener::from_std(l)?)
}

// ── starting the forwards ────────────────────────────────────────────

/// Start every configured forward on `client`. Any that cannot be set up is an error: a
/// forward that silently does not exist is worse than none.
pub async fn start_configured(client: &WshClient) -> Result<()> {
    if OVER_A_BRIDGE.load(Ordering::SeqCst) {
        return Ok(());
    }
    start_now(client).await
}

async fn start_now(client: &WshClient) -> Result<()> {
    let Some(cfg) = CONFIG.get() else {
        return Ok(());
    };
    if cfg.is_empty() {
        return Ok(());
    }
    let handle = client.gateway();
    let gate = Arc::new(Semaphore::new(MAX_FORWARDED_CONNECTIONS));
    for l in &cfg.locals {
        start_local(&handle, l.clone(), cfg.replace, gate.clone()).await?;
    }
    REMOTES_LEFT.store(cfg.remotes.len(), Ordering::SeqCst);
    for r in &cfg.remotes {
        start_remote(&handle, r.clone(), cfg.replace, gate.clone()).await?;
    }
    Ok(())
}

/// The host ended a `-R` (wsh #346): say so, and when it was the last thing a `-N` had to do,
/// wake `wait_for_exit`.
fn remote_ended_by_host(shown: &str, reason: &str) {
    let left = REMOTES_LEFT
        .fetch_sub(1, Ordering::SeqCst)
        .saturating_sub(1);
    let locals = CONFIG.get().map_or(0, |c| c.locals.len());
    let done = FORWARD_ONLY.load(Ordering::SeqCst)
        && nothing_left_after_remote_end(left, locals, crate::commands::share::any());
    eprintln!("{}", host_stopped_listening_message(shown, reason, !done));
    if done {
        nothing_left().notify_one();
    }
}

fn describe_target(t: &Target) -> String {
    match t {
        Target::Tcp { host, port } => format!("{host}:{port}"),
        Target::Unix(p) => p.clone(),
        Target::Endpoint(n) => format!("endpoint {n}"),
    }
}

async fn open_target(
    handle: &GatewayHandle,
    t: &Target,
) -> wsh_client::WshResult<wsh_client::GatewayStream> {
    match t {
        Target::Tcp { host, port } => handle.open_tcp(host, *port).await,
        Target::Unix(path) => handle.open_unix(path).await,
        Target::Endpoint(name) => handle.open_endpoint(name).await,
    }
}

async fn start_local(
    handle: &GatewayHandle,
    l: Local,
    replace: bool,
    gate: Arc<Semaphore>,
) -> Result<()> {
    let what = describe_target(&l.target);
    match l.listen.clone() {
        LocalListen::Tcp { bind, port } => {
            let bind_addr = if bind == "*" {
                "0.0.0.0".to_string()
            } else {
                bind.clone()
            };
            let listener = TcpListener::bind((bind_addr.as_str(), port))
                .await
                .with_context(|| format!("-L {}: cannot listen on {bind_addr}:{port}", l.spec))?;
            let local = listener.local_addr()?;
            if !local.ip().is_loopback() {
                eprintln!(
                    "wsh: warning: -L {} listens on {local}, which other machines can reach; anyone who can connect uses this forward",
                    l.spec
                );
            }
            eprintln!("wsh: forwarding {local} -> {what} (through the host)");
            let handle = handle.clone();
            let spec = l.spec.clone();
            let target = l.target.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    };
                    let _ = sock.set_nodelay(true);
                    spawn_forward(&handle, &spec, &target, &gate, sock);
                }
            });
        }
        #[cfg(unix)]
        LocalListen::Unix(path) => {
            let listener =
                bind_local_unix(&path, replace).with_context(|| format!("-L {}", l.spec))?;
            eprintln!("wsh: forwarding {path} -> {what} (through the host)");
            let handle = handle.clone();
            let spec = l.spec.clone();
            let target = l.target.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    };
                    spawn_forward(&handle, &spec, &target, &gate, sock);
                }
            });
        }
        #[cfg(not(unix))]
        LocalListen::Unix(_) => {
            let _ = replace;
            bail!(
                "-L {}: local unix sockets are not available on this platform",
                l.spec
            );
        }
    }
    Ok(())
}

/// Join a forwarded connection (`-L`) to the local socket of the program that dialled it. A
/// local program that half-closed and then went away (killed, crashed) is noticed from the
/// socket's hang-up and the host is told the connection is discarded, instead of holding it until
/// the far side next sends (wsh #282); not covered on Windows, where this is a plain pump. Only for
/// the program that CONNECTED and reads the answer: a `-R`'s local service is not watched, since a
/// service that finished and closed completely is the normal end of a response.
async fn pump_local<S>(
    stream: wsh_client::gateway::GatewayStream,
    local: S,
) -> std::io::Result<(u64, u64)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static + WatchablePeer,
{
    stream
        .pump_watched(
            local,
            Some(DEFAULT_HALF_CLOSE_IDLE),
            Some(DEFAULT_HALF_CLOSE_PROBE),
        )
        .await
}

/// The probe schedule for the local service of a `-R` (wsh #286): the default, unless `--no-half-close-probe-answers` turned it off.
fn answering_probe() -> Option<std::time::Duration> {
    (!crate::commands::common::identity_policy().no_probe_answers)
        .then_some(DEFAULT_HALF_CLOSE_PROBE)
}

/// Open the remote end for an accepted local connection and join the two.
fn spawn_forward<S>(
    handle: &GatewayHandle,
    spec: &str,
    target: &Target,
    gate: &Arc<Semaphore>,
    local: S,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static + WatchablePeer,
{
    let Ok(permit) = gate.clone().try_acquire_owned() else {
        eprintln!(
            "wsh: forward {spec}: more than {MAX_FORWARDED_CONNECTIONS} connections are open; refusing another"
        );
        return;
    };
    let handle = handle.clone();
    let spec = spec.to_string();
    let target = target.clone();
    tokio::spawn(async move {
        let _permit = permit;
        match open_target(&handle, &target).await {
            Ok(stream) => {
                let _ = pump_local(stream, local).await;
            }
            Err(e) => eprintln!("wsh: forward {spec} -> {}: {e}", describe_target(&target)),
        }
    });
}

async fn start_remote(
    handle: &GatewayHandle,
    r: Remote,
    replace: bool,
    gate: Arc<Semaphore>,
) -> Result<()> {
    let (mut listener, shown) = match &r.listen {
        RemoteListen::Unix(path) => (
            handle
                .listen_unix(path, replace)
                .await
                .map_err(|e| anyhow::anyhow!("-R {}: {e}", r.spec))?,
            path.clone(),
        ),
        RemoteListen::Tcp { bind, port } => {
            let l = handle
                .listen_tcp(*port, bind)
                .await
                .map_err(|e| anyhow::anyhow!("-R {}: {e}", r.spec))?;
            let shown = format!("port {}", l.actual_port());
            (l, shown)
        }
    };
    eprintln!(
        "wsh: the host is listening on {shown} -> {} (this machine)",
        match &r.target {
            LocalTarget::Tcp { host, port } => format!("{host}:{port}"),
            LocalTarget::Unix(p) => p.clone(),
            LocalTarget::Socks => "SOCKS5: this machine dials what --dynamic-allow allows".into(),
        }
    );
    let target = r.target.clone();
    let spec = r.spec.clone();
    tokio::spawn(async move {
        // The loop ends when the listener does: the host ended it (wsh #346: said, and the
        // session goes on), or the connection ended (reported where the connection is watched).
        while let Some(pending) = listener.next().await {
            let Ok(permit) = gate.clone().try_acquire_owned() else {
                pending.reject("too many connections").await;
                continue;
            };
            let target = target.clone();
            let spec = spec.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if target == LocalTarget::Socks {
                    serve_dynamic(pending, &spec).await;
                    return;
                }
                match connect_local(&target).await {
                    // The local end of a `-R` is a service that answers: one that finished and closed completely is
                    // the ordinary end of a response, and the caller may still be reading it, so a `discarded` close
                    // would cost the caller the tail. It is watched only where the host and this client both stated
                    // `gateway-lossless-close` (wsh #286): a vanished service then RELEASES the connection (the host
                    // delivers what it has, then ends it), and one that sent its whole answer and closed loses nothing.
                    // `--no-half-close-probe-answers`, or no feature: not watched, as before.
                    Ok(Local_::Tcp(sock)) => {
                        if let Ok(stream) = pending.accept().await {
                            let _ = stream
                                .pump_answering(
                                    sock,
                                    Some(DEFAULT_HALF_CLOSE_IDLE),
                                    answering_probe(),
                                )
                                .await;
                        }
                    }
                    #[cfg(unix)]
                    Ok(Local_::Unix(sock)) => {
                        if let Ok(stream) = pending.accept().await {
                            let _ = stream
                                .pump_answering(
                                    sock,
                                    Some(DEFAULT_HALF_CLOSE_IDLE),
                                    answering_probe(),
                                )
                                .await;
                        }
                    }
                    Err(e) => {
                        eprintln!("wsh: forward -R {spec}: cannot reach the local end: {e}");
                        pending.reject("local end unreachable").await;
                    }
                }
            });
        }
        if let Some(reason) = listener.ended_by_host() {
            remote_ended_by_host(&shown, &reason);
        }
    });
    Ok(())
}

/// One connection of a dynamic forward (wsh #355): the SOCKS5 handshake, the dial under `--dynamic-allow`, then the bytes.
async fn serve_dynamic(pending: wsh_client::PendingInbound, spec: &str) {
    let Some(rules) = DYNAMIC.get() else {
        pending.reject("no --dynamic-allow rules").await;
        return;
    };
    let Ok(stream) = pending.accept().await else {
        return;
    };
    match crate::commands::socks::handshake(&stream, rules).await {
        Ok(c) => {
            if !c.early.is_empty() {
                use tokio::io::AsyncWriteExt;
                let mut sock = c.sock;
                if sock.write_all(&c.early).await.is_err() {
                    return;
                }
                let _ = stream
                    .pump_answering(sock, Some(DEFAULT_HALF_CLOSE_IDLE), answering_probe())
                    .await;
            } else {
                let _ = stream
                    .pump_answering(c.sock, Some(DEFAULT_HALF_CLOSE_IDLE), answering_probe())
                    .await;
            }
        }
        Err(why) => eprintln!("wsh: -R {spec} (SOCKS5): {why}"),
    }
}

static DYNAMIC: OnceLock<crate::commands::socks::DynamicRules> = OnceLock::new();

/// The `--dynamic-allow` rules, checked: required with a dynamic `-R`, refused without one.
pub fn set_dynamic_rules(config: &ForwardConfig, rules: &[String]) -> Result<(), String> {
    let dynamic = config
        .remotes
        .iter()
        .any(|r| r.target == LocalTarget::Socks);
    if !dynamic {
        if rules.is_empty() {
            return Ok(());
        }
        return Err(
            "--dynamic-allow applies to a dynamic forward: -R [bind:]PORT with no destination"
                .into(),
        );
    }
    let built = crate::commands::socks::DynamicRules::new(rules)?;
    let _ = DYNAMIC.set(built);
    Ok(())
}

#[allow(non_camel_case_types)]
enum Local_ {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

async fn connect_local(t: &LocalTarget) -> std::io::Result<Local_> {
    match t {
        LocalTarget::Tcp { host, port } => {
            let s = TcpStream::connect((host.as_str(), *port)).await?;
            let _ = s.set_nodelay(true);
            Ok(Local_::Tcp(s))
        }
        #[cfg(unix)]
        LocalTarget::Unix(path) => Ok(Local_::Unix(tokio::net::UnixStream::connect(path).await?)),
        #[cfg(not(unix))]
        LocalTarget::Unix(_) => Err(std::io::Error::other(
            "local unix sockets are not available on this platform",
        )),
        LocalTarget::Socks => Err(std::io::Error::other(
            "a dynamic forward has no fixed local end",
        )),
    }
}

/// `wsh -N [user@]host`: connect, start the forwards, and wait.
pub async fn run_forward_only(
    target: &str,
    port: u16,
    identity: &str,
    transport: Option<&str>,
) -> Result<()> {
    use crate::commands::common::{connect_client, resolve_target};
    FORWARD_ONLY.store(true, Ordering::SeqCst);
    let resolved = resolve_target(target, port, transport)?;
    let client = connect_client(&resolved, identity).await?;
    wait_for_exit(&client).await;
    Ok(())
}

/// The connection ended without this side ending it: the host's decision when it said so first
/// (wsh #349: a `Shutdown`, exit `EXIT_HOST_ENDED`), a lost connection otherwise (exit 1).
pub fn exit_for_lost_connection(client: &WshClient) -> ! {
    match client.shutdown_reason() {
        Some(reason) => {
            eprintln!("{}", host_ended_message(&reason));
            cleanup();
            std::process::exit(EXIT_HOST_ENDED);
        }
        None => {
            eprintln!("wsh: the connection to the host was lost");
            cleanup();
            std::process::exit(1);
        }
    }
}

/// `wsh reverse-connect -N` (wsh #350): forward only, over the bridge, until Ctrl-C, the loss of the connection, the host's
/// end, or nothing left to forward.
/// Call [`mark_forward_only`] before the forwards start.
pub async fn run_bridged_forward_only(client: &WshClient) {
    wait_for_exit(client).await;
}

/// `-N`: there is nothing but the forwards, so when the host ends the last `-R` and there is no `-L`, the session ends.
pub fn mark_forward_only() {
    FORWARD_ONLY.store(true, Ordering::SeqCst);
}

/// Wait for Ctrl-C, SIGTERM, SIGHUP, the loss of the connection, or (`-N`) nothing left to forward.
async fn wait_for_exit(client: &WshClient) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).ok();
        let mut hup = signal(SignalKind::hangup()).ok();
        let lost = async {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                if !client.is_connected().await {
                    return;
                }
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async { match term.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending::<()>().await } } => {}
            _ = async { match hup.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending::<()>().await } } => {}
            () = lost => {
                exit_for_lost_connection(client);
            }
            // -N with nothing left: the host ended every -R and there is no -L or --share (wsh #346).
            () = nothing_left().notified() => {
                eprintln!("wsh: nothing left to forward (the host stopped every -R); ending the session");
                cleanup();
                let _ = client.disconnect().await;
                std::process::exit(EXIT_HOST_ENDED);
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    if !client.is_connected().await {
                        return;
                    }
                }
            } => exit_for_lost_connection(client),
            () = nothing_left().notified() => {
                eprintln!("wsh: nothing left to forward (the host stopped every -R); ending the session");
                cleanup();
                let _ = client.disconnect().await;
                std::process::exit(EXIT_HOST_ENDED);
            }
        }
    }
    cleanup();
    let _ = client.disconnect().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remote_spec_with_no_destination_is_a_dynamic_forward() {
        let r = parse_remote("1080").unwrap();
        assert_eq!(r.target, LocalTarget::Socks);
        assert_eq!(
            r.listen,
            RemoteListen::Tcp {
                bind: "127.0.0.1".into(),
                port: 1080
            }
        );
        let r = parse_remote("0.0.0.0:1080").unwrap();
        assert_eq!(
            r.listen,
            RemoteListen::Tcp {
                bind: "0.0.0.0".into(),
                port: 1080
            }
        );
        assert_eq!(r.target, LocalTarget::Socks);
        assert!(parse_remote("/tmp/r.sock")
            .unwrap_err()
            .contains("TCP port"));
        // the other forms are unchanged
        assert_eq!(
            parse_remote("8080:/tmp/l.sock").unwrap().target,
            LocalTarget::Unix("/tmp/l.sock".into())
        );
        assert!(matches!(
            parse_remote("8080:127.0.0.1:80").unwrap().target,
            LocalTarget::Tcp { .. }
        ));
        // rules: required with a dynamic -R, refused without one
        let dynamic = ForwardConfig::parse(&[], &["1080".to_string()], false).unwrap();
        assert!(set_dynamic_rules(&dynamic, &[])
            .unwrap_err()
            .contains("--dynamic-allow"));
        let fixed = ForwardConfig::parse(&[], &["8080:127.0.0.1:80".to_string()], false).unwrap();
        assert!(set_dynamic_rules(&fixed, &["*".to_string()])
            .unwrap_err()
            .contains("applies to a dynamic forward"));
        assert!(set_dynamic_rules(&fixed, &[]).is_ok());
    }

    #[test]
    fn a_relay_bridge_carries_tcp_targets_and_tcp_ports_only() {
        let cfg = |l: &[&str], r: &[&str]| {
            ForwardConfig::parse(
                &l.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &r.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                false,
            )
            .unwrap()
        };
        assert!(check_bridgeable(&cfg(
            &["8080:127.0.0.1:80", "/tmp/l.sock:db.internal:5432"],
            &["9000:127.0.0.1:22"]
        ))
        .is_ok());
        let unix = check_bridgeable(&cfg(&["8080:/var/run/docker.sock"], &[])).unwrap_err();
        assert!(unix.contains("unix socket /var/run/docker.sock"), "{unix}");
        let endpoint = check_bridgeable(&cfg(&["8080:endpoint=docker"], &[])).unwrap_err();
        assert!(endpoint.contains("named endpoint docker"), "{endpoint}");
        let remote = check_bridgeable(&cfg(&[], &["/tmp/r.sock:127.0.0.1:22"])).unwrap_err();
        assert!(
            remote.contains("-R on the host's unix socket /tmp/r.sock"),
            "{remote}"
        );
    }

    fn local(spec: &str) -> Local {
        parse_local(spec).unwrap_or_else(|e| panic!("{spec}: {e}"))
    }

    #[test]
    fn a_dash_n_with_something_left_keeps_the_session() {
        // wsh #346: the host ending one -R ends a -N only when nothing is left to forward.
        assert!(nothing_left_after_remote_end(0, 0, false));
        assert!(!nothing_left_after_remote_end(1, 0, false), "another -R");
        assert!(!nothing_left_after_remote_end(0, 1, false), "a -L");
        assert!(!nothing_left_after_remote_end(0, 0, true), "a --share");
    }

    #[test]
    fn what_the_host_ending_things_says() {
        assert_eq!(
            host_ended_message("the person at the page clicked Disconnect"),
            "wsh: the host ended the session: the person at the page clicked Disconnect"
        );
        assert_eq!(host_ended_message(""), "wsh: the host ended the session");
        assert_eq!(
            host_stopped_listening_message("port 2375", "stopped from the page", true),
            "wsh: the host stopped listening on port 2375: stopped from the page (the session goes on)"
        );
        assert_eq!(
            host_stopped_listening_message("port 2375", "stopped from the page", false),
            "wsh: the host stopped listening on port 2375: stopped from the page"
        );
        assert_ne!(EXIT_HOST_ENDED, 1);
        assert_ne!(EXIT_HOST_ENDED, 2);
    }

    #[test]
    fn every_documented_l_form_parses() {
        assert_eq!(
            local("8080:db:5432"),
            Local {
                spec: "8080:db:5432".into(),
                listen: LocalListen::Tcp {
                    bind: "127.0.0.1".into(),
                    port: 8080
                },
                target: Target::Tcp {
                    host: "db".into(),
                    port: 5432
                },
            }
        );
        let l = local("0.0.0.0:8080:db.example.com:5432");
        assert_eq!(
            l.listen,
            LocalListen::Tcp {
                bind: "0.0.0.0".into(),
                port: 8080
            }
        );
        assert_eq!(
            l.target,
            Target::Tcp {
                host: "db.example.com".into(),
                port: 5432
            }
        );
        assert_eq!(
            local("/tmp/l.sock:/var/run/docker.sock"),
            Local {
                spec: "/tmp/l.sock:/var/run/docker.sock".into(),
                listen: LocalListen::Unix("/tmp/l.sock".into()),
                target: Target::Unix("/var/run/docker.sock".into()),
            }
        );
        let l = local("127.0.0.1:2375:/var/run/docker.sock");
        assert_eq!(
            l.listen,
            LocalListen::Tcp {
                bind: "127.0.0.1".into(),
                port: 2375
            }
        );
        assert_eq!(l.target, Target::Unix("/var/run/docker.sock".into()));
        let l = local("2375:/var/run/docker.sock");
        assert_eq!(
            l.listen,
            LocalListen::Tcp {
                bind: "127.0.0.1".into(),
                port: 2375
            }
        );
        let l = local("/tmp/l.sock:db:5432");
        assert_eq!(l.listen, LocalListen::Unix("/tmp/l.sock".into()));
        assert_eq!(
            l.target,
            Target::Tcp {
                host: "db".into(),
                port: 5432
            }
        );
    }

    #[test]
    fn ipv6_literals_keep_their_colons() {
        let l = local("[::1]:8080:[2001:db8::1]:443");
        assert_eq!(
            l.listen,
            LocalListen::Tcp {
                bind: "::1".into(),
                port: 8080
            }
        );
        assert_eq!(
            l.target,
            Target::Tcp {
                host: "2001:db8::1".into(),
                port: 443
            }
        );
    }

    #[test]
    fn a_named_endpoint_is_endpoint_equals_name_and_a_host_called_endpoint_is_still_a_host() {
        let l = local("/tmp/docker.sock:endpoint=docker");
        assert_eq!(l.listen, LocalListen::Unix("/tmp/docker.sock".into()));
        assert_eq!(l.target, Target::Endpoint("docker".into()));
        let l = local("2375:endpoint=docker.sock");
        assert_eq!(l.target, Target::Endpoint("docker.sock".into()));
        // A host that happens to be called "endpoint" (or an endpoint whose name is numeric).
        let l = local("8080:endpoint:80");
        assert_eq!(
            l.target,
            Target::Tcp {
                host: "endpoint".into(),
                port: 80
            }
        );
        let l = local("/tmp/x.sock:endpoint=8080");
        assert_eq!(l.target, Target::Endpoint("8080".into()));
        assert!(parse_local("/tmp/x.sock:endpoint=bad name").is_err());
        assert!(parse_local("/tmp/x.sock:endpoint=").is_err());
    }

    #[test]
    fn remote_abstract_sockets_are_a_target_but_local_ones_are_not() {
        assert_eq!(local("8080:@name").target, Target::Unix("@name".into()));
        assert!(parse_local("@name:/remote.sock").is_err());
    }

    #[test]
    fn malformed_l_specs_are_refused_readably() {
        for bad in [
            "",
            "8080",
            "8080:db",
            "db:5432",
            "x:db:5432",
            "8080:db:0",
            "8080:db:99999",
            "8080:db:x",
            "a:b:c:d:e",
            ":db:5432",
            "70000:db:5432",
        ] {
            let e = parse_local(bad)
                .err()
                .unwrap_or_else(|| panic!("{bad:?} should not parse"));
            assert!(!e.is_empty(), "{bad:?}");
        }
        assert!(parse_local("8080").unwrap_err().contains("expected"));
    }

    #[test]
    fn r_forms_parse() {
        let r = parse_remote("9000:localhost:3000").unwrap();
        assert_eq!(
            r.listen,
            RemoteListen::Tcp {
                bind: "127.0.0.1".into(),
                port: 9000
            }
        );
        assert_eq!(
            r.target,
            LocalTarget::Tcp {
                host: "localhost".into(),
                port: 3000
            }
        );
        let r = parse_remote("/run/app.sock:/tmp/local.sock").unwrap();
        assert_eq!(r.listen, RemoteListen::Unix("/run/app.sock".into()));
        assert_eq!(r.target, LocalTarget::Unix("/tmp/local.sock".into()));
        let r = parse_remote("/run/app.sock:localhost:3000").unwrap();
        assert_eq!(r.listen, RemoteListen::Unix("/run/app.sock".into()));
        let r = parse_remote("0.0.0.0:9000:/tmp/local.sock").unwrap();
        assert_eq!(
            r.listen,
            RemoteListen::Tcp {
                bind: "0.0.0.0".into(),
                port: 9000
            }
        );
        assert_eq!(r.target, LocalTarget::Unix("/tmp/local.sock".into()));
        assert!(parse_remote("/run/app.sock:endpoint=x")
            .unwrap_err()
            .contains("cannot listen"));
        assert!(parse_remote("9000:@abstract").is_err());
        // `-R 9000` alone is a dynamic forward now (#355), not a mistake.
        assert_eq!(parse_remote("9000").unwrap().target, LocalTarget::Socks);
    }

    #[test]
    fn all_mistakes_are_reported_together() {
        let e = ForwardConfig::parse(
            &["nope".into(), "8080:db:5432".into()],
            &["also-nope".into()],
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("-L nope") && e.contains("-R also-nope"), "{e}");
        let ok = ForwardConfig::parse(&["8080:db:5432".into()], &[], true).unwrap();
        assert!(ok.replace && !ok.is_empty());
    }

    #[cfg(unix)]
    mod unix_sockets {
        use super::super::*;
        use std::os::unix::fs::PermissionsExt;

        /// The created-sockets list is process-wide, so these tests take turns.
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        fn turn() -> std::sync::MutexGuard<'static, ()> {
            TURN.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// A socket file nothing can ever accept on: a stream socket that is bound and never put into
        /// the listening state. (A listener that is merely dropped is not the same: a child forked by
        /// another test in this binary at that instant holds a copy of the descriptor until it execs,
        /// the socket stays listening meanwhile, and the liveness probe rightly finds it in use.)
        fn stale_socket(p: &std::path::Path) {
            use std::os::unix::ffi::OsStrExt;
            let b = p.as_os_str().as_bytes();
            unsafe {
                let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                assert!(fd >= 0);
                let mut addr: libc::sockaddr_un = std::mem::zeroed();
                addr.sun_family = libc::AF_UNIX as _;
                assert!(b.len() < addr.sun_path.len());
                for (i, c) in b.iter().enumerate() {
                    addr.sun_path[i] = *c as _;
                }
                let r = libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                );
                assert_eq!(r, 0, "bind");
                libc::close(fd);
            }
        }

        fn names(d: &std::path::Path) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        }

        fn dir() -> tempfile::TempDir {
            // Short, so the path fits a unix socket address.
            tempfile::Builder::new()
                .prefix("wf")
                .tempdir_in("/tmp")
                .unwrap()
        }

        #[tokio::test]
        async fn a_local_socket_is_private_and_removed_by_cleanup() {
            let _turn = turn();
            let d = dir();
            let p = d.path().join("a.sock");
            let l = bind_local_unix(p.to_str().unwrap(), false).unwrap();
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            drop(l);
            cleanup();
            assert!(!p.exists());
        }

        /// The process umask is process-wide: a bind that swaps it hands a file or directory another
        /// thread creates in that instant the wrong mode (a directory at `0600` cannot be entered).
        #[tokio::test]
        async fn binding_a_local_socket_never_changes_the_umask_other_threads_see() {
            use std::os::unix::fs::PermissionsExt;
            let _turn = turn();
            let d = dir();
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let binder = {
                let (stop, root) = (stop.clone(), d.path().to_path_buf());
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    rt.block_on(async {
                        let mut n = 0;
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) && n < 20_000 {
                            let p = root.join(format!("s{n}.sock"));
                            drop(bind_local_unix(p.to_str().unwrap(), false).unwrap());
                            let _ = std::fs::remove_file(&p);
                            n += 1;
                        }
                    })
                })
            };
            for i in 0..20_000 {
                let sub = d.path().join(format!("d{i}"));
                std::fs::create_dir(&sub).unwrap();
                let mode = std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
                std::fs::remove_dir(&sub).unwrap();
                assert_eq!(
                    mode & 0o700,
                    0o700,
                    "a directory made while a socket was bound came out {mode:o}"
                );
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            binder.join().unwrap();
        }

        #[tokio::test]
        async fn an_existing_socket_file_is_refused_without_the_flag() {
            let _turn = turn();
            let d = dir();
            let p = d.path().join("b.sock");
            let _stale = std::os::unix::net::UnixListener::bind(&p).unwrap();
            let e = bind_local_unix(p.to_str().unwrap(), false)
                .err()
                .unwrap()
                .to_string();
            assert!(
                e.contains("already exists") && e.contains("--replace-socket"),
                "{e}"
            );
            assert!(p.exists(), "the file is untouched");
        }

        #[tokio::test]
        async fn with_the_flag_only_a_stale_socket_is_replaced() {
            let _turn = turn();
            let d = dir();
            let stale = d.path().join("stale.sock");
            stale_socket(&stale);
            assert!(stale.exists());
            let l = bind_local_unix(stale.to_str().unwrap(), true).unwrap();
            drop(l);
            cleanup();

            let live = d.path().join("live.sock");
            let _alive = std::os::unix::net::UnixListener::bind(&live).unwrap();
            let e = bind_local_unix(live.to_str().unwrap(), true)
                .err()
                .unwrap()
                .to_string();
            assert!(e.contains("in use"), "{e}");
            assert!(live.exists());
        }

        #[tokio::test]
        async fn a_file_that_is_not_a_socket_is_never_touched() {
            let _turn = turn();
            let d = dir();
            let p = d.path().join("plain");
            std::fs::write(&p, b"keep me").unwrap();
            for replace in [false, true] {
                let e = bind_local_unix(p.to_str().unwrap(), replace)
                    .err()
                    .unwrap()
                    .to_string();
                assert!(e.contains("not a socket"), "{e}");
            }
            assert_eq!(std::fs::read(&p).unwrap(), b"keep me");
        }

        #[tokio::test]
        async fn cleanup_leaves_a_socket_someone_else_put_there() {
            let _turn = turn();
            let d = dir();
            let p = d.path().join("c.sock");
            let l = bind_local_unix(p.to_str().unwrap(), false).unwrap();
            drop(l);
            // Moved aside, not deleted: a freed inode number can be handed out again (Linux does), which
            // would make "someone else's socket" look like ours.
            std::fs::rename(&p, d.path().join("ours-moved.sock")).unwrap();
            let _other = std::os::unix::net::UnixListener::bind(&p).unwrap();
            cleanup();
            assert!(
                p.exists(),
                "a different socket at the same path is not ours to remove"
            );
        }

        #[tokio::test]
        async fn cleanup_leaves_a_regular_file_someone_else_put_there_and_no_directory_behind() {
            let _turn = turn();
            let d = dir();
            let p = d.path().join("f.sock");
            drop(bind_local_unix(p.to_str().unwrap(), false).unwrap());
            std::fs::remove_file(&p).unwrap();
            std::fs::write(&p, b"not ours").unwrap();
            cleanup();
            assert_eq!(std::fs::read(&p).unwrap(), b"not ours");
            assert_eq!(names(d.path()), ["f.sock"], "no scratch directory is left");
        }

        #[tokio::test]
        async fn cleanup_removes_our_socket_and_leaves_nothing_else() {
            let _turn = turn();
            let d = dir();
            let p = d.path().join("g.sock");
            drop(bind_local_unix(p.to_str().unwrap(), false).unwrap());
            assert_eq!(names(d.path()), ["g.sock"], "bound, no scratch directory");
            cleanup();
            assert!(names(d.path()).is_empty());
        }

        #[tokio::test]
        async fn a_stale_socket_that_was_swapped_since_it_was_looked_at_is_not_removed() {
            use std::os::unix::fs::MetadataExt;
            let _turn = turn();
            let d = dir();
            let p = d.path().join("h.sock");
            stale_socket(&p);
            let looked_at = std::fs::symlink_metadata(&p).unwrap();
            let id = (looked_at.dev(), looked_at.ino());
            std::fs::rename(&p, d.path().join("moved.sock")).unwrap();
            let _live = std::os::unix::net::UnixListener::bind(&p).unwrap();
            assert!(
                !remove_if_identity(&p, id),
                "a different socket is not removed"
            );
            assert!(std::os::unix::net::UnixStream::connect(&p).is_ok());
            std::fs::remove_file(&p).unwrap();
            std::fs::write(&p, b"file").unwrap();
            assert!(!remove_if_identity(&p, id));
            assert_eq!(std::fs::read(&p).unwrap(), b"file");
            assert_eq!(names(d.path()), ["h.sock", "moved.sock"]);
            // and the one that was looked at is removed
            let moved = d.path().join("moved.sock");
            assert!(remove_if_identity(&moved, id));
            assert_eq!(names(d.path()), ["h.sock"]);
        }
    }
}
