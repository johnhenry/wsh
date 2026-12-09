//! `wsh pipe-relay` (#343): a pipe relay on loopback, the Rust twin of `createPipeRelay().listen()` in
//! `src/pipe-relay.mjs`. Two parties that cannot reach each other directly -- typically a browser page that
//! hosts wsh (it can only dial out) and this machine's `wsh --via` -- both dial `ws://127.0.0.1:PORT/r/<id>`
//! with the same unguessable rendezvous id, the host with `?role=host` (and `&paired=1` to be told when its
//! partner arrives), and the relay joins them and copies binary WebSocket messages both ways. It does not parse
//! wsh: it holds no keys, runs nothing and reads no files. The host still verifies the operator's own signature,
//! the operator still pins the host key, and `--sealed` keeps everything after login unreadable to the relay.
//!
//! The wire protocol, the defaults and the close texts are the JS relay's (`PIPE_CLOSE_REASONS`), so either relay
//! serves either side. Two things are narrower than the JS relay, by default:
//!   - it listens on a loopback address only (it speaks plain `ws://`);
//!   - a request that carries an `Origin` header (any web page in any browser on this machine can open a
//!     WebSocket to loopback) is refused with HTTP 403 unless that origin was named with `--origin`. Command-line
//!     clients send no `Origin` and are let through: the rendezvous id is their capability, as on the JS relay.

use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep_until, Instant};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{http, Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

/// The one text frame sent to a host that asked (`&paired=1`) when its partner arrives. Everything else on a pipe
/// is binary, so a text frame can never be wsh bytes. Same as the JS relay's `PAIRED_FRAME`.
pub const PAIRED_FRAME: &str = "wsh-pipe/1 paired";

/// Close reason texts, word for word the JS relay's `PIPE_CLOSE_REASONS` (a stable list programs compare against).
pub mod reason {
    pub const PEER_CLOSED: &str = "peer closed";
    pub const NO_PARTNER: &str = "no partner arrived";
    pub const IDLE: &str = "idle";
    pub const LIFETIME: &str = "maximum lifetime reached";
    pub const BYTE_LIMIT: &str = "byte limit reached";
    pub const MESSAGE_TOO_LARGE: &str = "message too large";
    pub const BINARY_ONLY: &str = "binary messages only";
    pub const EARLY_OVERFLOW: &str = "too much before the partner arrived";
    pub const SEND_FAILED: &str = "send failed";
    pub const ID_IN_USE: &str = "rendezvous id in use";
    pub const TOO_MANY_WAITING: &str = "too many waiting connections";
}

/// The bounds of the relay; the defaults are the JS relay's.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_waiting: usize,
    pub rendezvous_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub max_bytes: u64,
    pub max_message_bytes: usize,
    pub early_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_waiting: 1024,
            rendezvous_timeout: Duration::from_millis(120_000),
            idle_timeout: Duration::from_millis(300_000),
            max_lifetime: Duration::from_secs(12 * 3600),
            max_bytes: 1024 * 1024 * 1024,
            max_message_bytes: 4 * 1024 * 1024,
            early_bytes: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PipeRelayOptions {
    pub listen: SocketAddr,
    /// Web origins allowed to dial (exact, normalised: `scheme://host[:port]`, lower case, no trailing slash).
    pub origins: Vec<String>,
    pub limits: Limits,
    pub quiet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Host,
    Operator,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Host => "host",
            Role::Operator => "operator",
        }
    }
}

/// What a request asked for, read from its path and query before the upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// A well-formed `/r/<id>` with a known role.
    Half {
        id: String,
        role: Role,
        notify_paired: bool,
    },
    /// Under `/r/` but the id is malformed (HTTP 404, as the JS relay's listener answers).
    BadId,
    /// Under `/r/` but the role is neither `host` nor `operator` (HTTP 404, likewise).
    BadRole,
    /// Not under `/r/` at all (HTTP 404).
    NotFound,
}

/// The rendezvous id rule of the JS relay: 22 to 128 base64url characters.
pub fn valid_id(id: &str) -> bool {
    (22..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Read `/r/<id>?role=...&paired=1` (the path the JS `pipeUrl` builds; a trailing base path is not supported here).
pub fn parse_path(path_and_query: &str) -> Ask {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };
    let Some(id) = path.strip_prefix("/r/") else {
        return Ask::NotFound;
    };
    if !valid_id(id) {
        return Ask::BadId;
    }
    let mut role = Role::Operator;
    let mut notify = false;
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "role" => {
                role = match v {
                    "host" => Role::Host,
                    "operator" => Role::Operator,
                    _ => return Ask::BadRole,
                }
            }
            "paired" => notify = v == "1",
            _ => {}
        }
    }
    Ask::Half {
        id: id.to_string(),
        role,
        // only a host may ask; an operator that asks is not told (the JS relay refuses the call outright; a URL
        // cannot be refused more politely than by ignoring the flag)
        notify_paired: notify && role == Role::Host,
    }
}

/// Normalise a `--origin`: `scheme://host[:port]`, http(s) only, no path, query or fragment.
pub fn normalize_origin(s: &str) -> Result<String> {
    let t = s.trim().trim_end_matches('/').to_ascii_lowercase();
    let rest = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .with_context(|| format!("--origin {s:?}: an origin starts with https:// or http://"))?;
    if rest.is_empty()
        || rest
            .chars()
            .any(|c| matches!(c, '/' | '?' | '#' | '@' | ' ' | '\t'))
    {
        bail!("--origin {s:?}: an origin is scheme://host[:port], with nothing after it");
    }
    Ok(t)
}

/// Parse `--listen`: `PORT`, `HOST:PORT` or `[V6]:PORT`, where HOST is a loopback address or `localhost`.
pub fn parse_listen(s: &str) -> Result<SocketAddr> {
    let s = s.trim();
    let addr: SocketAddr = if let Ok(port) = s.parse::<u16>() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else if let Some(port) = s.strip_prefix("localhost:") {
        let port = port
            .parse::<u16>()
            .with_context(|| format!("--listen {s:?}: not a port"))?;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        s.parse()
            .with_context(|| format!("--listen {s:?}: expected PORT, HOST:PORT or [V6]:PORT"))?
    };
    if !addr.ip().is_loopback() {
        bail!(
            "refusing to listen on {addr}: wsh pipe-relay serves plain ws:// and listens on a loopback address only \
             (127.0.0.1, ::1 or localhost). To reach a page from another computer, run a relay behind TLS (wss://) there"
        );
    }
    Ok(addr)
}

type Ws = WebSocketStream<TcpStream>;

/// The arriving half, handed to the one that waits.
struct Partner {
    ws: Ws,
    role: Role,
    notify_paired: bool,
}

struct Waiting {
    role: Role,
    token: u64,
    tx: oneshot::Sender<Partner>,
}

#[derive(Default)]
struct State {
    waiting: HashMap<String, Waiting>,
    next_token: u64,
}

/// `wsh pipe-relay`: listen until interrupted.
pub async fn run(opts: PipeRelayOptions) -> Result<()> {
    let listener = TcpListener::bind(opts.listen)
        .await
        .with_context(|| format!("could not listen on {}", opts.listen))?;
    let local = listener.local_addr()?;
    let pages = if opts.origins.is_empty() {
        "none (name each with --origin)".to_string()
    } else {
        opts.origins.join(", ")
    };
    // The address first, alone on its line, for scripts that start the relay on port 0 (tests do).
    eprintln!("wsh pipe-relay: listening on ws://{local}");
    eprintln!("  web pages allowed: {pages}; command-line clients (no Origin header): always");
    eprintln!("  a page dials ws://{local}/r/<id>?role=host, wsh dials --via ws://{local}/r/<id>");
    serve(listener, Arc::new(opts)).await
}

async fn serve(listener: TcpListener, opts: Arc<PipeRelayOptions>) -> Result<()> {
    let state = Arc::new(Mutex::new(State::default()));
    loop {
        let (stream, _) = tokio::select! {
            r = listener.accept() => r?,
            _ = tokio::signal::ctrl_c() => return Ok(()),
        };
        let state = state.clone();
        let opts = opts.clone();
        tokio::spawn(async move {
            handle(stream, state, opts).await;
        });
    }
}

fn http_error(status: u16, text: &str) -> ErrorResponse {
    let mut r = http::Response::new(Some(text.to_string()));
    *r.status_mut() = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::FORBIDDEN);
    r
}

/// The decision about a request, before the upgrade: refuse (HTTP status) or accept with what it asked for.
pub fn decide(
    path_and_query: &str,
    origin: Option<&str>,
    allowed: &[String],
) -> Result<Ask, (u16, String)> {
    if let Some(o) = origin {
        let o = o.trim().trim_end_matches('/').to_ascii_lowercase();
        if !allowed.contains(&o) {
            return Err((
                403,
                format!("this relay does not serve pages from {o}: start it with --origin {o}"),
            ));
        }
    }
    match parse_path(path_and_query) {
        ask @ Ask::Half { .. } => Ok(ask),
        // what the JS relay's listener answers for all three (it refuses before the upgrade)
        Ask::BadId => Err((404, "wsh pipe-relay: bad rendezvous id".to_string())),
        Ask::BadRole => Err((404, "wsh pipe-relay: role is host or operator".to_string())),
        Ask::NotFound => Err((404, "wsh pipe-relay: dial /r/<rendezvous id>".to_string())),
    }
}

async fn handle(stream: TcpStream, state: Arc<Mutex<State>>, opts: Arc<PipeRelayOptions>) {
    let asked: Arc<Mutex<Option<Ask>>> = Arc::new(Mutex::new(None));
    let asked_cb = asked.clone();
    let allowed = opts.origins.clone();
    let quiet = opts.quiet;
    let callback = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| req.uri().path().to_string());
        let origin = req
            .headers()
            .get(http::header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        match decide(&pq, origin, &allowed) {
            Ok(ask) => {
                *asked_cb.lock().unwrap() = Some(ask);
                Ok(resp)
            }
            Err((status, text)) => {
                if !quiet {
                    eprintln!("wsh pipe-relay: refused ({status}): {text}");
                }
                Err(http_error(status, &text))
            }
        }
    };
    let config = WebSocketConfig {
        max_message_size: Some(opts.limits.max_message_bytes),
        max_frame_size: Some(opts.limits.max_message_bytes),
        ..Default::default()
    };
    let Ok(ws) =
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(config)).await
    else {
        return; // not a WebSocket upgrade, or refused above
    };
    let ask = asked.lock().unwrap().take();
    let (id, role, notify_paired) = match ask {
        Some(Ask::Half {
            id,
            role,
            notify_paired,
        }) => (id, role, notify_paired),
        _ => return, // decide() let only a well-formed half through
    };

    // Pair with the half that waits for this id, or wait for one.
    enum Next {
        Handed,
        Wait(u64, oneshot::Receiver<Partner>),
        Refuse(u16, &'static str),
    }
    let mut me = Some(Partner {
        ws,
        role,
        notify_paired,
    });
    let next = {
        let mut st = state.lock().unwrap();
        match st.waiting.remove(&id) {
            Some(w) if w.role == role => {
                st.waiting.insert(id.clone(), w);
                Next::Refuse(1008, reason::ID_IN_USE)
            }
            Some(w) => match w.tx.send(me.take().unwrap()) {
                Ok(()) => Next::Handed,
                // the waiting half went away between its close and its removal: wait in its place
                Err(back) => {
                    me = Some(back);
                    let token = st.next_token;
                    st.next_token += 1;
                    let (tx, rx) = oneshot::channel();
                    st.waiting.insert(id.clone(), Waiting { role, token, tx });
                    Next::Wait(token, rx)
                }
            },
            None if st.waiting.len() >= opts.limits.max_waiting => {
                Next::Refuse(1013, reason::TOO_MANY_WAITING)
            }
            None => {
                let token = st.next_token;
                st.next_token += 1;
                let (tx, rx) = oneshot::channel();
                st.waiting.insert(id.clone(), Waiting { role, token, tx });
                Next::Wait(token, rx)
            }
        }
    };
    match next {
        Next::Handed => {
            if !opts.quiet {
                eprintln!("pipe {}: paired", short(&id));
            }
        }
        Next::Refuse(code, text) => {
            if let Some(mut p) = me {
                close(&mut p.ws, code, text).await;
            }
        }
        Next::Wait(token, rx) => {
            let me = me.expect("a half that waits keeps its socket");
            wait_then_pipe(id, token, me, rx, state, opts).await;
        }
    }
}

fn short(id: &str) -> &str {
    &id[..6.min(id.len())]
}

fn forget(state: &Mutex<State>, id: &str, token: u64) {
    let mut st = state.lock().unwrap();
    if st.waiting.get(id).is_some_and(|w| w.token == token) {
        st.waiting.remove(id);
    }
}

async fn close(ws: &mut Ws, code: u16, text: &str) {
    let _ = ws
        .close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: text.to_string().into(),
        }))
        .await;
}

/// A close code the far side may be sent (the JS relay's `sane`): reserved and out-of-range codes become 1000.
fn sane(code: u16) -> u16 {
    if (1000..=4999).contains(&code) && ![1004, 1005, 1006, 1015].contains(&code) {
        code
    } else {
        1000
    }
}

async fn wait_then_pipe(
    id: String,
    token: u64,
    mut me: Partner,
    mut rx: oneshot::Receiver<Partner>,
    state: Arc<Mutex<State>>,
    opts: Arc<PipeRelayOptions>,
) {
    let deadline = Instant::now() + opts.limits.rendezvous_timeout;
    let mut early: Vec<Vec<u8>> = Vec::new();
    let mut early_bytes = 0usize;
    let partner = loop {
        tokio::select! {
            p = &mut rx => match p {
                Ok(p) => break p,
                Err(_) => return forget(&state, &id, token),
            },
            m = me.ws.next() => match m {
                Some(Ok(Message::Binary(b))) => {
                    early_bytes += b.len();
                    if early_bytes > opts.limits.early_bytes {
                        forget(&state, &id, token);
                        return close(&mut me.ws, 1009, reason::EARLY_OVERFLOW).await;
                    }
                    early.push(b);
                }
                Some(Ok(Message::Text(_))) => {
                    forget(&state, &id, token);
                    return close(&mut me.ws, 1003, reason::EARLY_OVERFLOW).await;
                }
                Some(Ok(_)) => {} // ping, pong, raw frames
                Some(Err(WsError::Capacity(_))) => {
                    forget(&state, &id, token);
                    return close(&mut me.ws, 1009, reason::EARLY_OVERFLOW).await;
                }
                _ => return forget(&state, &id, token), // it left before its partner came
            },
            _ = sleep_until(deadline) => {
                forget(&state, &id, token);
                if !opts.quiet {
                    eprintln!("pipe {}: {} waited too long", short(&id), me.role.name());
                }
                return close(&mut me.ws, 1000, reason::NO_PARTNER).await;
            }
        }
    };
    pipe(&id, me, partner, early, &opts).await;
}

/// How a pipe ended: the code and text both halves (or the one still there) are closed with.
struct End {
    code: u16,
    text: &'static str,
    /// The half that left on its own (0 or 1), which is not closed again.
    gone: Option<usize>,
}

async fn pipe(
    id: &str,
    first: Partner,
    second: Partner,
    early: Vec<Vec<u8>>,
    opts: &PipeRelayOptions,
) {
    let limits = &opts.limits;
    let mut halves = [first, second];
    // A host that asked is told its partner is here, ahead of anything the partner said (not counted as traffic).
    for h in halves.iter_mut() {
        if h.notify_paired {
            let _ = h.ws.send(Message::Text(PAIRED_FRAME.to_string())).await;
        }
    }
    let mut bytes: u64 = 0;
    let started = Instant::now();
    let mut last = Instant::now();
    let life = started + limits.max_lifetime;
    let [a, b] = &mut halves;

    // what the waiting half said before its partner came, in order
    let mut end: Option<End> = None;
    for m in early {
        bytes += m.len() as u64;
        if b.ws.send(Message::Binary(m)).await.is_err() {
            end = Some(End {
                code: 1011,
                text: reason::SEND_FAILED,
                gone: None,
            });
            break;
        }
    }

    let end = match end {
        Some(e) => e,
        None => loop {
            let idle_at = last + limits.idle_timeout;
            let (from, m) = tokio::select! {
                m = a.ws.next() => (0usize, m),
                m = b.ws.next() => (1usize, m),
                _ = sleep_until(idle_at) => break End { code: 1000, text: reason::IDLE, gone: None },
                _ = sleep_until(life) => break End { code: 1000, text: reason::LIFETIME, gone: None },
            };
            let to = if from == 0 { &mut *b } else { &mut *a };
            match m {
                Some(Ok(Message::Binary(d))) => {
                    if d.len() > limits.max_message_bytes {
                        break End {
                            code: 1009,
                            text: reason::MESSAGE_TOO_LARGE,
                            gone: None,
                        };
                    }
                    bytes += d.len() as u64;
                    last = Instant::now();
                    if bytes > limits.max_bytes {
                        break End {
                            code: 1008,
                            text: reason::BYTE_LIMIT,
                            gone: None,
                        };
                    }
                    if to.ws.send(Message::Binary(d)).await.is_err() {
                        break End {
                            code: 1011,
                            text: reason::SEND_FAILED,
                            gone: None,
                        };
                    }
                }
                Some(Ok(Message::Text(_))) => {
                    break End {
                        code: 1003,
                        text: reason::BINARY_ONLY,
                        gone: None,
                    }
                }
                Some(Ok(Message::Close(frame))) => {
                    let code = frame.map(|f| u16::from(f.code)).unwrap_or(1000);
                    break End {
                        code: sane(code),
                        text: reason::PEER_CLOSED,
                        gone: Some(from),
                    };
                }
                Some(Ok(_)) => {} // ping and pong are each socket's own (tungstenite answers pings)
                Some(Err(WsError::Capacity(_))) => {
                    break End {
                        code: 1009,
                        text: reason::MESSAGE_TOO_LARGE,
                        gone: Some(from),
                    };
                }
                Some(Err(_)) | None => {
                    break End {
                        code: 1000,
                        text: reason::PEER_CLOSED,
                        gone: Some(from),
                    };
                }
            }
        },
    };
    for (i, h) in halves.iter_mut().enumerate() {
        if end.gone != Some(i) {
            close(&mut h.ws, end.code, end.text).await;
        }
    }
    if !opts.quiet {
        eprintln!(
            "pipe {} closed ({}) after {bytes} bytes",
            short(id),
            end.text
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn paths_are_read_as_the_js_relay_builds_them() {
        assert_eq!(
            parse_path(&format!("/r/{ID}")),
            Ask::Half {
                id: ID.into(),
                role: Role::Operator,
                notify_paired: false
            }
        );
        assert_eq!(
            parse_path(&format!("/r/{ID}?role=host&paired=1")),
            Ask::Half {
                id: ID.into(),
                role: Role::Host,
                notify_paired: true
            }
        );
        // only a host is told
        assert_eq!(
            parse_path(&format!("/r/{ID}?role=operator&paired=1")),
            Ask::Half {
                id: ID.into(),
                role: Role::Operator,
                notify_paired: false
            }
        );
        assert_eq!(parse_path(&format!("/r/{ID}?role=admin")), Ask::BadRole);
        assert_eq!(parse_path("/r/short"), Ask::BadId);
        assert_eq!(parse_path(&format!("/r/{}", "a".repeat(129))), Ask::BadId);
        assert_eq!(parse_path("/r/AAAAAAAAAAAAAAAAAAAAA!A"), Ask::BadId);
        assert_eq!(parse_path("/"), Ask::NotFound);
        assert_eq!(parse_path(&format!("/x/{ID}")), Ask::NotFound);
    }

    #[test]
    fn a_web_page_needs_its_origin_named_and_a_cli_needs_none() {
        let allowed = vec!["https://app.example".to_string()];
        let path = format!("/r/{ID}?role=host");
        assert!(decide(&path, None, &allowed).is_ok());
        assert!(decide(&path, Some("https://app.example"), &allowed).is_ok());
        assert!(decide(&path, Some("https://APP.example/"), &allowed).is_ok());
        let (status, text) = decide(&path, Some("https://evil.example"), &allowed).unwrap_err();
        assert_eq!(status, 403);
        assert!(text.contains("--origin https://evil.example"));
        assert_eq!(
            decide(&path, Some("https://app.example"), &[])
                .unwrap_err()
                .0,
            403
        );
        assert_eq!(decide("/elsewhere", None, &allowed).unwrap_err().0, 404);
        assert_eq!(decide("/r/short", None, &allowed).unwrap_err().0, 404);
        assert_eq!(
            decide(&format!("/r/{ID}?role=admin"), None, &allowed)
                .unwrap_err()
                .0,
            404
        );
    }

    #[test]
    fn origins_are_normalised_and_checked() {
        assert_eq!(
            normalize_origin("https://App.Example/").unwrap(),
            "https://app.example"
        );
        assert_eq!(
            normalize_origin("http://localhost:5273").unwrap(),
            "http://localhost:5273"
        );
        assert!(normalize_origin("app.example").is_err());
        assert!(normalize_origin("https://app.example/path").is_err());
        assert!(normalize_origin("ftp://app.example").is_err());
        assert!(normalize_origin("https://").is_err());
    }

    #[test]
    fn it_listens_on_loopback_only() {
        assert_eq!(
            parse_listen("7690").unwrap(),
            "127.0.0.1:7690".parse().unwrap()
        );
        assert_eq!(
            parse_listen("localhost:0").unwrap(),
            "127.0.0.1:0".parse().unwrap()
        );
        assert_eq!(
            parse_listen("[::1]:7690").unwrap(),
            "[::1]:7690".parse().unwrap()
        );
        assert!(parse_listen("0.0.0.0:7690").is_err());
        assert!(parse_listen("192.168.1.2:7690")
            .unwrap_err()
            .to_string()
            .contains("loopback"));
        assert!(parse_listen("nonsense").is_err());
    }

    #[test]
    fn close_codes_sent_on_are_sane() {
        assert_eq!(sane(1000), 1000);
        assert_eq!(sane(4001), 4001);
        assert_eq!(sane(1006), 1000);
        assert_eq!(sane(1005), 1000);
        assert_eq!(sane(999), 1000);
        assert_eq!(sane(5000), 1000);
    }
}
