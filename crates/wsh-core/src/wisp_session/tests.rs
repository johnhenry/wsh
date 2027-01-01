//! The cases of `test/wisp-relay.test.mjs` and of the session half of `test/wisp-session.test.mjs`, over a transport in memory. No
//! network: a table has the names, and an address that the guard has checked is "dialled" by handing the far end of a pipe to the test.

use super::*;
use crate::relay_guard::{LookupError, Resolver};
use crate::relay_policy::parse_relay_policy_value;
use serde_json::{json, Value};
use std::net::IpAddr;
use tokio::io::DuplexStream;

const ORIGIN: &str = "https://app.example";
const PUBLIC: &str = "93.184.216.34";
const PUBLIC_2: &str = "93.184.216.35";

fn answers(name: &str) -> Option<Vec<&'static str>> {
    Some(match name {
        "public.test" | "also-public.test" => vec![PUBLIC],
        "other-public.test" => vec![PUBLIC_2],
        "two.test" => vec![PUBLIC_2, PUBLIC],
        "private.test" => vec!["10.0.0.5"],
        "loopback.test" => vec!["127.0.0.1"],
        "link-local.test" => vec!["169.254.10.10"],
        "metadata.test" => vec!["169.254.169.254"],
        "v6-loopback.test" => vec!["::1"],
        "mapped.test" => vec!["::ffff:127.0.0.1"],
        "nat64.test" => vec!["64:ff9b::a00:1"],
        "sixtofour.test" => vec!["2002:c0a8:101::1"],
        "teredo.test" => vec!["2001:0:4136:e378:8000:63bf:3fff:fdd2"],
        "mixed.test" => vec!["10.0.0.9", PUBLIC],
        _ => return None,
    })
}

/// How a destination behaves.
#[derive(Clone, Copy, PartialEq)]
enum Far {
    /// Sends back what it gets.
    Echo,
    /// Its end of the pipe goes to the test ([`Net::take`]).
    Held,
    /// Refuses the connection at [`PUBLIC_2`], and echoes elsewhere.
    HalfDead,
    /// Never answers a connect.
    Silent,
}

#[derive(Default)]
struct Log {
    lookups: Vec<String>,
    dials: Vec<SocketAddr>,
    held: Vec<DuplexStream>,
}

#[derive(Clone)]
struct Net {
    far: Far,
    /// What a pipe takes before its reader reads.
    pipe: usize,
    udp: Option<SocketAddr>,
    log: Arc<Mutex<Log>>,
}

impl Net {
    fn take(&self) -> DuplexStream {
        lock(&self.log).held.remove(0)
    }
}

impl Resolver for Net {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
        let mut log = lock(&self.log);
        log.lookups.push(name.to_string());
        let found = match name {
            "rebind.test" if log.lookups.len() == 1 => Some(vec![PUBLIC]),
            "rebind.test" => Some(vec!["127.0.0.1"]),
            _ => answers(name),
        };
        let found = found.ok_or(LookupError::NotFound);
        Box::pin(async move { Ok(found?.iter().map(|a| a.parse().unwrap()).collect()) })
    }
}

impl Dialer for Net {
    type Socket = Socket;

    fn dial_tcp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
        lock(&self.log).dials.push(to);
        Box::pin(async move {
            if self.far == Far::Silent {
                std::future::pending::<()>().await;
            }
            if self.far == Far::HalfDead && to.ip().to_string() == PUBLIC_2 {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            let (near, mut far) = tokio::io::duplex(self.pipe);
            if self.far == Far::Held {
                lock(&self.log).held.push(far);
            } else {
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(&mut far);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
            Ok(Socket::Tcp(Box::new(near)))
        })
    }

    fn udp(&self) -> bool {
        self.udp.is_some()
    }

    fn dial_udp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
        lock(&self.log).dials.push(to);
        Box::pin(async move { SystemDialer.dial_udp(self.udp.unwrap()).await })
    }
}

/// The relay's half of a transport in memory. The client reads `out`; when it does not, `send` waits once the channel is full.
struct In(mpsc::UnboundedReceiver<Vec<u8>>);
impl Incoming for In {
    async fn next(&mut self) -> Result<Option<Vec<u8>>, Broken> {
        match self.0.recv().await {
            Some(m) if m == b"text" => Err((1003, "text message")),
            m => Ok(m),
        }
    }
}
struct OutTo(mpsc::Sender<Vec<u8>>);
impl Outgoing for OutTo {
    async fn send(&mut self, frame: Vec<u8>) -> io::Result<()> {
        let sent = self.0.send(frame).await;
        sent.map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    async fn close(&mut self, _code: u16, _reason: &str) {}
}

/// A client: what it sends, and what it got and has not looked at.
struct Page {
    to: Option<mpsc::UnboundedSender<Vec<u8>>>,
    from: mpsc::Receiver<Vec<u8>>,
    got: Vec<Vec<u8>>,
    session: JoinHandle<Result<End, AdmitRefusal>>,
}

struct Relay {
    server: Arc<WispServer<Net>>,
    net: Net,
    clock: Arc<AtomicU64>,
    events: Arc<Mutex<Vec<String>>>,
}

struct Setup {
    policy: Value,
    far: Far,
    pipe: usize,
    udp: Option<SocketAddr>,
    options: SessionOptions,
}

fn setup(more: Value) -> Setup {
    let mut policy = json!({ "version": 1, "allowedOrigins": [ORIGIN] });
    for (k, v) in more.as_object().unwrap() {
        policy[k] = v.clone();
    }
    Setup {
        policy,
        far: Far::Echo,
        pipe: 256 * 1024,
        udp: None,
        options: SessionOptions::default(),
    }
}

impl Setup {
    fn start(self) -> Relay {
        let net = Net {
            far: self.far,
            pipe: self.pipe,
            udp: self.udp,
            log: Arc::default(),
        };
        let policy = parse_relay_policy_value(&self.policy).unwrap();
        let clock = Arc::<AtomicU64>::default();
        let events = Arc::<Mutex<Vec<String>>>::default();
        let (now, log) = (clock.clone(), events.clone());
        let guard = RelayGuard::with_options(
            policy,
            net.clone(),
            net.clone(),
            Duration::from_millis(300),
            move || Duration::from_millis(now.load(Ordering::SeqCst)),
        );
        let server = WispServer::new(guard, self.options, move |e| {
            lock(&log).push(match e {
                Event::Connected(_) => "connected".into(),
                Event::Refused(_, t, why) => {
                    format!("refused {}:{} {}", t.host, t.port, why.reason.as_str())
                }
                Event::StreamCut(_, t, why) => {
                    format!("cut {}:{} {}", t.host, t.port, why.as_str())
                }
                Event::ConnectionCut(_, why) => format!("cut {}", why.as_str()),
            })
        });
        Relay {
            server: Arc::new(server),
            net,
            clock,
            events,
        }
    }
}

impl Relay {
    fn join(&self, version: Version, origin: &str, room: usize) -> Page {
        let (to, rx) = mpsc::unbounded_channel();
        let (tx, from) = mpsc::channel(room);
        let server = self.server.clone();
        let client = Client::Origin {
            origin: origin.to_string(),
            remote_address: Some("127.0.0.1".into()),
        };
        let session = tokio::spawn(async move {
            server
                .serve(client, version, &mut In(rx), &mut OutTo(tx))
                .await
        });
        Page {
            to: Some(to),
            from,
            got: Vec::new(),
            session,
        }
    }
    /// A version 1 client that has its first grant.
    async fn page(&self) -> Page {
        let mut p = self.join(Version::V1, ORIGIN, 100_000);
        p.grant(0).await;
        p
    }
    fn refused(&self, why: &str) -> u64 {
        let counted = self.server.guard().counters().refused;
        counted.get(why).copied().unwrap_or(0)
    }
    fn dials(&self) -> Vec<String> {
        let log = lock(&self.net.log);
        log.dials.iter().map(|d| d.to_string()).collect()
    }
}

impl Page {
    fn send(&self, frame: Vec<u8>) {
        let _ = self.to.as_ref().unwrap().send(frame);
    }
    fn connect(&self, id: u32, host: &str, port: u16) {
        self.send(frames::connect(id, stream_type::TCP, port, host));
    }
    fn data(&self, id: u32, bytes: &[u8]) {
        self.send(frames::data(id, bytes));
    }
    /// The first frame, now or later, for which `f` gives something.
    async fn next<T>(&mut self, f: impl Fn(Frame<'_>) -> Option<T>) -> T {
        let mut at = 0;
        loop {
            while at < self.got.len() {
                if let Some(t) = f(frames::parse(&self.got[at]).unwrap()) {
                    self.got.remove(at);
                    return t;
                }
                at += 1;
            }
            let more = timeout(Duration::from_secs(10), self.from.recv()).await;
            self.got
                .push(more.expect("a frame in time").expect("a frame"));
        }
    }
    async fn grant(&mut self, id: u32) -> u32 {
        self.next(|f| match f {
            Frame::Continue {
                stream_id,
                remaining,
            } if stream_id == id => Some(remaining),
            _ => None,
        })
        .await
    }
    async fn closed(&mut self, id: u32) -> u8 {
        self.next(|f| match f {
            Frame::Close { stream_id, reason } if stream_id == id => Some(reason),
            _ => None,
        })
        .await
    }
    async fn read(&mut self, id: u32, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < n {
            out.extend(
                self.next(|f| match f {
                    Frame::Data { stream_id, data } if stream_id == id => Some(data.to_vec()),
                    _ => None,
                })
                .await,
            );
        }
        out
    }
    async fn echoes(&mut self, id: u32, host: &str, port: u16) {
        self.connect(id, host, port);
        let text = format!("hello {id}");
        self.data(id, text.as_bytes());
        assert_eq!(self.read(id, text.len()).await, text.as_bytes());
    }
    /// The client goes away.
    fn leave(&mut self) {
        self.to = None;
    }
    async fn end(&mut self) -> End {
        let end = timeout(Duration::from_secs(10), &mut self.session).await;
        end.expect("an end").unwrap().expect("admitted")
    }
    /// Every frame there is, for a while.
    async fn settle(&mut self) {
        while let Ok(Some(f)) = timeout(Duration::from_millis(60), self.from.recv()).await {
            self.got.push(f);
        }
    }
    fn has_close(&self, id: u32) -> bool {
        let of = |f: &Vec<u8>| matches!(frames::parse(f), Ok(Frame::Close { stream_id, .. }) if stream_id == id);
        self.got.iter().any(of)
    }
}

async fn eventually(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

// ── who, where, which ports ──────────────────────────────────────────

#[tokio::test]
async fn an_allowed_origin_is_served_and_others_are_not() {
    let r = setup(json!({})).start();
    r.page().await.echoes(1, "public.test", 443).await;
    assert_eq!(r.dials(), [format!("{PUBLIC}:443")]);
    for other in ["https://evil.example", "http://app.example", ""] {
        let end = r.join(Version::V1, other, 10).session.await.unwrap();
        assert_eq!(end, Err(AdmitRefusal::Origin), "{other}");
    }
    assert_eq!(r.refused("origin-refused"), 3);
}

#[tokio::test]
async fn ports_that_are_not_listed_and_mail_ports_are_refused() {
    let r = setup(json!({ "ports": [25, 443, 465, 587, 8443] })).start();
    let mut p = r.page().await;
    p.echoes(1, "public.test", 443).await;
    p.echoes(2, "public.test", 8443).await;
    for (id, port) in [(3, 80), (4, 22), (5, 25), (6, 465), (7, 587)] {
        p.connect(id, "public.test", port);
        assert_eq!(p.closed(id).await, close_reason::HOST_BLOCKED, "{port}");
    }
    assert_eq!(r.dials().len(), 2);
    assert_eq!((r.refused("port-refused"), r.refused("mail-port")), (2, 3));
    assert!(lock(&r.events).contains(&"refused public.test:22 port-refused".to_string()));
}

#[tokio::test]
async fn only_public_addresses_are_dialled_whatever_the_spelling_or_the_name() {
    let r = setup(json!({})).start();
    let mut p = r.page().await;
    let hosts = [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "[::1]",
        "fe80::1",
        "fd00::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "private.test",
        "loopback.test",
        "link-local.test",
        "metadata.test",
        "v6-loopback.test",
        "mapped.test",
        "nat64.test",
        "sixtofour.test",
        "teredo.test",
        "mixed.test",
    ];
    for (id, host) in (1..).zip(hosts) {
        p.connect(id, host, 443);
        assert_eq!(p.closed(id).await, close_reason::HOST_BLOCKED, "{host}");
    }
    assert_eq!(r.refused("address-refused"), hosts.len() as u64);
    for (id, host) in (100..).zip(["bad host", "", "a..b", "127.1"]) {
        p.connect(id, host, 443);
        assert_eq!(p.closed(id).await, close_reason::INVALID_INFO, "{host:?}");
    }
    p.connect(200, "absent.test", 443);
    assert_eq!(p.closed(200).await, close_reason::UNREACHABLE);
    assert!(r.dials().is_empty());
}

#[tokio::test]
async fn a_name_is_looked_up_once_a_stream_and_the_checked_address_is_dialled() {
    let r = setup(json!({})).start();
    let mut p = r.page().await;
    p.echoes(1, "rebind.test", 443).await;
    p.connect(2, "rebind.test", 443);
    assert_eq!(p.closed(2).await, close_reason::HOST_BLOCKED);
    assert_eq!(lock(&r.net.log).lookups.len(), 2);
    assert_eq!(r.dials(), [format!("{PUBLIC}:443")]);
}

#[tokio::test]
async fn a_destination_that_refuses_or_is_silent_has_its_own_reason() {
    let mut s = setup(json!({}));
    s.far = Far::HalfDead;
    let r = s.start();
    let mut p = r.page().await;
    p.connect(1, "other-public.test", 443);
    assert_eq!(p.closed(1).await, close_reason::CONN_REFUSED);
    p.echoes(2, "two.test", 443).await; // the next address
    let mut s = setup(json!({}));
    s.far = Far::Silent;
    let mut p = s.start().page().await;
    p.connect(1, "public.test", 443);
    assert_eq!(p.closed(1).await, close_reason::NO_RESPONSE);
}

// ── versions and UDP ─────────────────────────────────────────────────

async fn info(p: &mut Page) -> Vec<u8> {
    p.next(|f| match f {
        Frame::Info {
            major: 2,
            extensions,
            ..
        } => Some(extensions.iter().map(|e| e.id).collect()),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn udp_is_refused_and_not_offered_unless_the_policy_has_it() {
    let r = setup(json!({})).start();
    let mut p = r.join(Version::V2, ORIGIN, 1000);
    assert!(info(&mut p).await.is_empty());
    p.send(frames::info(2, 0, &[]));
    assert_eq!(p.grant(0).await, 32);
    p.send(frames::connect(1, stream_type::UDP, 443, "public.test"));
    assert_eq!(p.closed(1).await, close_reason::HOST_BLOCKED);
    assert_eq!(r.refused("udp-off"), 1);
    p.send(frames::connect(2, 9, 443, "public.test"));
    assert_eq!(p.closed(2).await, close_reason::INVALID_INFO);
    p.echoes(3, "public.test", 443).await;
}

#[tokio::test]
async fn with_udp_datagrams_go_both_ways_and_the_address_rules_hold() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut s = setup(json!({ "udp": true }));
    s.udp = Some(echo.local_addr().unwrap());
    tokio::spawn(async move {
        let mut buf = [0; 2000];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });
    let r = s.start();
    let mut p = r.join(Version::V2, ORIGIN, 1000);
    assert_eq!(info(&mut p).await, [extension_id::UDP]);
    p.send(frames::info(2, 0, &[]));
    p.grant(0).await;
    p.send(frames::connect(1, stream_type::UDP, 443, "public.test"));
    p.data(1, b"ping");
    assert_eq!(p.read(1, 4).await, b"ping");
    p.data(1, b"pong!");
    assert_eq!(p.read(1, 5).await, b"pong!");
    p.send(frames::connect(2, stream_type::UDP, 443, "private.test"));
    assert_eq!(p.closed(2).await, close_reason::HOST_BLOCKED);
    assert_eq!(r.dials(), [format!("{PUBLIC}:443")]);
}

#[tokio::test]
async fn a_version_2_client_has_to_answer_info_first_and_in_time() {
    let mut s = setup(json!({}));
    s.options.handshake_timeout = Duration::from_millis(50);
    let r = s.start();
    let end = |reason| End { reason, code: 1002 };
    let mut p = r.join(Version::V2, ORIGIN, 1000);
    assert_eq!(p.end().await, end("handshake timed out"));
    for (first, why) in [
        (
            frames::connect(1, stream_type::TCP, 443, "public.test"),
            "expected INFO",
        ),
        (vec![5, 0, 0, 0, 0, 2], "malformed INFO"),
        (vec![5, 1, 0, 0, 0, 2, 0], "expected INFO"),
    ] {
        let mut p = r.join(Version::V2, ORIGIN, 1000);
        p.send(first);
        assert_eq!(p.end().await, end(why));
    }
    assert_eq!(r.server.guard().counters().connections, 0);
}

// ── caps ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn each_cap_on_streams_refuses_with_0x49_and_a_closed_stream_makes_room() {
    for (cap, name) in [
        ("perClient", "cap-per-client"),
        ("total", "cap-total"),
        ("streamsPerConnection", "cap-per-connection"),
    ] {
        let r = setup(json!({ "caps": { cap: 1 } })).start();
        let mut a = r.page().await;
        let other = r.page().await;
        a.echoes(1, "public.test", 443).await;
        let mut b = if cap == "streamsPerConnection" {
            None
        } else {
            Some(other)
        };
        let p = b.as_mut().unwrap_or(&mut a);
        p.connect(2, "other-public.test", 443);
        assert_eq!(p.closed(2).await, close_reason::THROTTLED, "{cap}");
        assert_eq!(r.refused(name), 1);
        a.send(frames::close(1, close_reason::VOLUNTARY));
        eventually("the place", || {
            r.server.guard().counters().streams_open == 0
        })
        .await;
        b.as_mut()
            .unwrap_or(&mut a)
            .echoes(3, "other-public.test", 443)
            .await;
    }
}

#[tokio::test]
async fn per_host_counts_the_address_whatever_name_reached_it() {
    let r = setup(json!({ "caps": { "perHost": 1 } })).start();
    let mut p = r.page().await;
    p.echoes(1, "public.test", 443).await;
    for (id, host) in [(2, "also-public.test"), (3, PUBLIC)] {
        p.connect(id, host, 80);
        assert_eq!(p.closed(id).await, close_reason::THROTTLED);
    }
    p.echoes(4, "other-public.test", 443).await;
    assert_eq!(r.refused("cap-per-host"), 2);
}

#[tokio::test]
async fn a_connection_that_would_carry_more_than_its_bytes_is_cut_with_a_close_for_its_stream() {
    let r = setup(json!({ "caps": { "bytesPerConnection": 40 } })).start();
    let mut p = r.page().await;
    p.connect(1, "public.test", 443);
    p.data(1, &[b'x'; 10]);
    p.read(1, 10).await;
    p.data(1, &[b'y'; 30]);
    assert_eq!(p.closed(1).await, close_reason::THROTTLED);
    let end = End {
        reason: "cap-bytes-per-connection",
        code: 1008,
    };
    assert_eq!(p.end().await, end);
    let c = r.server.guard().counters();
    assert!(c.bytes_up + c.bytes_down <= 40);
    // What was sent before the stream was open counts too.
    let mut p = r.page().await;
    p.connect(1, "public.test", 443);
    p.data(1, &[b'x'; 41]);
    assert_eq!(p.end().await, end);
    assert_eq!(r.server.guard().counters().bytes_up, c.bytes_up);
}

#[tokio::test]
async fn a_quiet_stream_is_closed_with_0x47_and_a_connection_without_streams_after_it() {
    let r = setup(json!({ "caps": { "idleTimeout": 1 } })).start();
    let mut p = r.page().await;
    p.echoes(1, "public.test", 443).await;
    let later = || {
        r.clock.fetch_add(1000, Ordering::SeqCst);
        r.server.guard().sweep();
    };
    later();
    assert_eq!(p.closed(1).await, close_reason::TRANSFER_TIMEOUT);
    later();
    let end = End {
        reason: "idle",
        code: 1000,
    };
    assert_eq!(p.end().await, end);
    assert_eq!(
        lock(&r.events)[1..],
        ["cut public.test:443 idle", "cut idle"]
    );
}

#[tokio::test]
async fn the_kill_switch_cuts_everything_and_admits_nobody() {
    let mut s = setup(json!({}));
    s.far = Far::Held;
    s.pipe = 16;
    let r = s.start();
    let mut p = r.page().await;
    p.connect(1, "public.test", 443);
    p.connect(2, "public.test", 443);
    p.data(1, b"x");
    p.data(2, b"closed, and not read yet");
    eventually("both dials", || lock(&r.net.log).held.len() == 2).await;
    let (mut one, mut two) = (r.net.take(), r.net.take());
    eventually("the data", || r.server.guard().counters().bytes_up == 25).await;
    p.send(frames::close(2, close_reason::VOLUNTARY));
    eventually("the close", || {
        r.server.guard().counters().streams_open == 1
    })
    .await;
    r.server.guard().kill();
    let end = End {
        reason: "killed",
        code: 1001,
    };
    assert_eq!(p.end().await, end);
    let mut rest = Vec::new();
    for far in [&mut one, &mut two] {
        let gone = timeout(Duration::from_millis(500), far.read_to_end(&mut rest));
        gone.await.expect("the socket is closed at once").unwrap();
    }
    assert_eq!(rest, b"xclosed, and not ", "nothing more is written");
    let refused = r.join(Version::V1, ORIGIN, 10).session.await.unwrap();
    assert_eq!(refused, Err(AdmitRefusal::Killed));
}

// ── what ends a stream or a connection ───────────────────────────────

#[tokio::test]
async fn a_destination_that_ends_closes_the_stream_after_its_last_byte() {
    let mut s = setup(json!({}));
    s.far = Far::Held;
    let r = s.start();
    let mut p = r.page().await;
    p.connect(1, "public.test", 443);
    eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
    let mut far = r.net.take();
    far.write_all(&vec![7; 200_000]).await.unwrap();
    drop(far);
    assert_eq!(p.closed(1).await, close_reason::VOLUNTARY);
    let before: usize = p.got.iter().map(|f| f.len() - frames::HEADER_BYTES).sum();
    assert_eq!(before, 200_000, "all of it came before the CLOSE");
    // The number is free again.
    p.connect(1, "public.test", 443);
    eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
    assert_eq!(r.server.guard().counters().streams_open, 1);
}

#[tokio::test]
async fn what_is_not_wisp_ends_the_connection_and_nothing_stays_open() {
    let r = setup(json!({})).start();
    let connect = frames::connect(1, stream_type::TCP, 443, "public.test");
    for (bad, reason, code) in [
        (b"text".to_vec(), "text message", 1003),
        (vec![], "malformed frame", 1002),
        (vec![9, 1, 0, 0, 0], "malformed frame", 1002),
        (frames::continue_(1, 5), "CONTINUE from the client", 1002),
        (frames::data(0, b"x"), "a frame on stream 0", 1002),
        (frames::info(2, 0, &[]), "a frame on stream 0", 1002),
        (connect.clone(), "CONNECT for an open stream", 1002),
    ] {
        let mut p = r.page().await;
        p.echoes(1, "public.test", 443).await;
        p.send(bad);
        assert_eq!(p.end().await, End { reason, code });
        let c = r.server.guard().counters();
        assert_eq!((c.connections, c.streams_open), (0, 0), "{reason}");
    }
    let mut p = r.page().await;
    p.data(9, b"nobody");
    p.echoes(1, "public.test", 443).await;
    let ignored = &r.server.counters().ignored_data;
    assert_eq!(ignored.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn random_frames_never_break_the_relay_or_leave_a_stream_open() {
    let r = setup(json!({})).start();
    let mut seed = 7u64;
    let mut rand = |n: usize| {
        seed = (seed * 1_103_515_245 + 12_345) & 0x7fff_ffff;
        (seed >> 8) as usize % n
    };
    let valid = [
        frames::connect(1, stream_type::TCP, 443, "public.test"),
        frames::data(1, b"abc"),
        frames::close(1, 2),
        frames::continue_(1, 1),
        frames::info(2, 0, &[]),
    ];
    for _ in 0..300 {
        let version = [Version::V1, Version::V2][rand(2)];
        let mut p = r.join(version, ORIGIN, 1000);
        for _ in 0..5 {
            let mut f = valid[rand(valid.len())].clone();
            match rand(3) {
                0 => f.truncate(rand(f.len() + 1)),
                1 => f = (0..rand(40)).map(|_| rand(256) as u8).collect(),
                _ => {}
            }
            p.send(f);
        }
        p.leave();
        p.end().await;
        let c = r.server.guard().counters();
        assert_eq!(
            (c.connections, c.streams_open, c.streams_opening),
            (0, 0, 0)
        );
    }
}

#[tokio::test]
async fn dropping_the_session_closes_its_sockets() {
    let mut s = setup(json!({}));
    s.far = Far::Held;
    let r = s.start();
    let p = r.page().await;
    p.connect(1, "public.test", 443);
    eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
    p.session.abort();
    let mut rest = Vec::new();
    let mut far = r.net.take();
    timeout(Duration::from_secs(5), far.read_to_end(&mut rest))
        .await
        .expect("closed")
        .unwrap();
    eventually("the guard", || r.server.guard().counters().connections == 0).await;
}

// ── flow control ─────────────────────────────────────────────────────

/// A relay whose destination reads nothing unless the test does, behind a pipe of `pipe` bytes.
fn slow(pipe: usize, buffer_frames: u32, max_queued_bytes: usize) -> Relay {
    let mut s = setup(
        json!({ "caps": { "perHost": 256, "streamsPerConnection": 256, "perClient": 256, "total": 256 } }),
    );
    s.far = Far::Held;
    s.pipe = pipe;
    s.options.buffer_frames = buffer_frames;
    s.options.max_queued_bytes = max_queued_bytes;
    s.start()
}

#[tokio::test]
async fn a_continue_goes_out_after_half_the_grant_is_written_and_says_what_is_left() {
    let r = slow(1024, 8, 1 << 20);
    let mut p = r.join(Version::V1, ORIGIN, 1000);
    assert_eq!(p.grant(0).await, 8);
    p.connect(1, "public.test", 443);
    eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
    let mut far = r.net.take();
    for _ in 0..8 {
        p.data(1, &[1; 1024]); // one fits in the pipe
    }
    p.settle().await;
    assert!(
        p.got.is_empty(),
        "nothing is granted while nothing is written"
    );
    let mut buf = vec![0; 3 * 1024];
    far.read_exact(&mut buf).await.unwrap(); // the fourth is written now
    assert_eq!(p.grant(1).await, 4);
    // The whole grant and no more.
    for _ in 0..4 {
        p.data(1, &[1; 1024]);
    }
    p.settle().await;
    assert!(!p.has_close(1));
    p.data(1, b"one too many");
    assert_eq!(p.closed(1).await, close_reason::THROTTLED);
    let exceeded = &r.server.counters().grant_exceeded;
    assert_eq!(exceeded.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn past_what_may_wait_the_client_is_not_read_until_half_is_written() {
    // By bytes on one stream, and by frames without any on three: one stream cannot have more frames waiting than its grant.
    for (streams, granted, queued, size) in [(1, 1000, 64 * 1024, 4096), (3, 1000, 1024, 0)] {
        let r = slow(16, granted, queued);
        let mut p = r.page().await;
        for id in 1..=streams {
            p.connect(id, "public.test", 443);
        }
        let dialled = || r.dials().len() as u32;
        eventually("the dials", || dialled() == streams).await;
        for id in 1..=streams {
            p.data(id, &[1; 17]); // one byte of it does not fit
        }
        let first = 17 * u64::from(streams);
        eventually("the first", || {
            r.server.guard().counters().bytes_up == first
        })
        .await;
        for id in 1..=streams {
            for _ in 0..granted - 1 {
                p.data(id, &vec![0; size]);
            }
        }
        p.connect(99, "public.test", 443);
        p.settle().await;
        assert_eq!(dialled(), streams, "what comes after is not read");
        let taken = r.server.guard().counters().bytes_up - first;
        let most = if size > 0 { queued + size } else { 0 };
        assert!(taken as usize <= most, "{taken} bytes were taken");
        if size > 0 {
            // A little of it is written: that is no reason to read on.
            let mut far = r.net.take();
            far.read_exact(&mut vec![0; 2 * size]).await.unwrap();
            p.settle().await;
            let now = r.server.guard().counters().bytes_up - first;
            assert_eq!(now, taken);
            lock(&r.net.log).held.push(far);
        }
        // The destinations read: everything arrives.
        let fars = std::mem::take(&mut lock(&r.net.log).held);
        for mut far in fars {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut far, &mut tokio::io::sink()).await;
            });
        }
        eventually("the next stream", || dialled() == streams + 1).await;
        let all = first + u64::from(streams * (granted - 1)) * size as u64;
        eventually("all of it", || r.server.guard().counters().bytes_up == all).await;
        assert!((1..=streams).all(|id| !p.has_close(id)));
    }
}

#[tokio::test]
async fn a_client_that_does_not_read_stops_its_destinations_and_each_gets_its_turn() {
    let mut s = setup(json!({}));
    s.far = Far::Held;
    s.options.high_water = 128 * 1024;
    let r = s.start();
    let mut p = r.join(Version::V1, ORIGIN, 1);
    p.grant(0).await;
    let written = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    for i in 0..2 {
        p.connect(i as u32 + 1, "public.test", 443);
        eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
        let (mut far, written) = (r.net.take(), written.clone());
        tokio::spawn(async move {
            while far.write_all(&[i as u8; 8192]).await.is_ok() {
                written[i].fetch_add(8192, Ordering::SeqCst);
            }
        });
    }
    let sum = || {
        written
            .iter()
            .map(|w| w.load(Ordering::SeqCst))
            .sum::<usize>()
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stalled = sum();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sum(), stalled, "nothing more is read");
    // The two pipes, the room, and a read of each stream and of the transport.
    assert!(
        stalled <= 2 * 256 * 1024 + 128 * 1024 + 4 * 64 * 1024,
        "{stalled}"
    );
    let one = p.read(1, 1 << 20).await;
    let two = p.read(2, 1 << 20).await;
    assert!(one.iter().all(|b| *b == 0) && two.iter().all(|b| *b == 1));
    let waiting: usize = p.got.iter().map(Vec::len).sum();
    assert!(waiting < 1 << 20, "neither ran far ahead: {waiting}");
}

#[tokio::test]
async fn data_is_cut_to_the_largest_message() {
    let mut s = setup(json!({}));
    s.options.max_message_bytes = 1024;
    let r = s.start();
    let mut p = r.page().await;
    p.connect(1, "public.test", 443);
    p.data(1, &[9; 5000]);
    let mut got = 0;
    while got < 5000 {
        let n = p.next(|f| match f {
            Frame::Data { data, .. } => Some(data.len()),
            _ => None,
        });
        let n = n.await;
        assert!(n <= 1024 - 5);
        got += n;
    }
}

#[tokio::test]
async fn a_client_that_reads_no_answer_is_ended_and_one_that_reads_is_not() {
    let r = setup(json!({})).start();
    let mut p = r.join(Version::V1, ORIGIN, 1);
    for id in 1..40_000 {
        p.connect(id, "public.test", 25);
    }
    let end = End {
        reason: "replies-not-read",
        code: 1008,
    };
    assert_eq!(p.end().await, end);
    let refused = r.refused("mail-port");
    assert!(
        (MAX_WAITING_REPLIES as u64..20_000).contains(&refused),
        "{refused}"
    );
    let mut p = r.page().await;
    for id in 1..40_000 {
        p.connect(id, "public.test", 25);
        if id % 100 == 0 {
            p.closed(id).await;
            p.got.clear();
        }
    }
    p.echoes(50_000, "public.test", 443).await;
}

#[tokio::test]
async fn what_a_client_sent_before_its_close_arrives_also_when_it_leaves() {
    for leaves in [false, true] {
        let r = slow(1024, 32, 8 << 20);
        let mut p = r.page().await;
        p.connect(1, "public.test", 443);
        eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
        let mut far = r.net.take();
        for _ in 0..32 {
            p.data(1, &vec![3; 60_000]);
        }
        p.send(frames::close(1, close_reason::VOLUNTARY));
        eventually("the close", || {
            r.server.guard().counters().streams_open == 0
        })
        .await;
        if leaves {
            p.leave();
            assert_eq!(p.end().await.reason, "transport-closed");
        }
        // The destination may still talk, more than a pipe holds; it is read, and dropped.
        let bye = timeout(Duration::from_secs(5), far.write_all(&[0; 9000]));
        bye.await.expect("it is read").unwrap();
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), far.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.len(), 32 * 60_000, "leaves: {leaves}");
        let left = &r.server.shared.left_behind;
        drop(far);
        eventually("nothing is left behind", || {
            left.load(Ordering::SeqCst) == 0
        })
        .await;
    }
}

/// Has the relay dropped its end of this socket? (That it sends no more says nothing of that.)
async fn dropped(far: &mut DuplexStream) -> bool {
    let wrote = timeout(Duration::ZERO, far.write(&[])).await; // nothing: it stays silent
    matches!(wrote, Ok(Err(_)))
}

async fn open(held: &mut [DuplexStream]) -> usize {
    let mut n = 0;
    for far in held {
        n += usize::from(!dropped(far).await);
    }
    n
}

#[tokio::test]
async fn a_page_at_its_limit_can_close_and_open_and_what_lingers_is_bounded() {
    for caps in [json!({ "perClient": 8 }), json!({ "total": 8 })] {
        let mut s = setup(json!({ "caps": caps }));
        s.far = Far::Held; // none of them closes
        let r = s.start();
        let mut held = Vec::new();
        for again in 0..3 {
            let mut p = r.page().await; // what a page that left had closed counts too
            for id in 1..=100 {
                if id > 8 {
                    p.send(frames::close(id - 8, close_reason::VOLUNTARY));
                }
                p.connect(id, "public.test", 443);
                eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
                held.push(r.net.take());
            }
            p.settle().await;
            assert!((1..=100).all(|id| !p.has_close(id)), "{again}: refused");
            let n = open(&mut held).await;
            assert!((9..=16).contains(&n), "{again}: {n}");
            p.leave();
            p.end().await;
        }
        assert!(open(&mut held).await > 1, "they linger");
        r.server.guard().kill();
        for _ in 0..100 {
            if open(&mut held).await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(open(&mut held).await, 0, "after the kill");
    }
}

#[tokio::test]
async fn a_closed_stream_with_data_to_send_does_not_end_for_another() {
    let mut s = setup(json!({ "caps": { "perClient": 2 } }));
    s.far = Far::Held;
    s.pipe = 4;
    let r = s.start();
    let mut p = r.page().await;
    let mut held = Vec::new();
    // What is longer than the pipe waits.
    for (id, data) in [
        (1, "hello"),
        (2, "hey"),
        (3, "hey"),
        (4, "hey"),
        (5, "hello"),
    ] {
        p.connect(id, "public.test", 443);
        p.data(id, data.as_bytes());
        eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
        held.push(r.net.take());
        p.settle().await;
        p.send(frames::close(id, close_reason::VOLUNTARY));
        p.settle().await;
        assert!(!p.has_close(id));
        let mut gone = Vec::new();
        for far in &mut held {
            gone.push(dropped(far).await);
        }
        let want: &[bool] = match id {
            4 => &[false, true, false, false],
            5 => &[false, true, false, false, false],
            _ => &[false; 3][..id as usize],
        };
        assert_eq!(gone, want, "{id}");
    }
    held.remove(1);
    for far in &mut held {
        let mut got = [0; 3];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..2], b"he");
    }
    p.settle().await;
    assert_eq!(open(&mut held).await, 2, "they have sent everything now");
}

#[tokio::test]
async fn a_closed_stream_whose_destination_sends_is_not_closed_for_another() {
    // `early`: what it sent waits for the page, which does not read, when the page closes the stream.
    for early in [false, true] {
        let mut s = setup(json!({ "caps": { "perClient": 2 } }));
        s.far = Far::Held;
        s.options.high_water = 64 * 1024;
        let r = s.start();
        let mut p = r.join(Version::V1, ORIGIN, 1);
        p.grant(0).await;
        let mut held = Vec::new();
        for id in 1..=10 {
            p.connect(id, "public.test", 443);
            eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
            let mut far = r.net.take();
            if early && id <= 5 {
                far.write_all(&[7; 200 * 1024]).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            p.send(frames::close(id, close_reason::VOLUNTARY));
            tokio::time::sleep(Duration::from_millis(10)).await;
            if !early && id <= 5 {
                far.write_all(&[7]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            held.push(far);
        }
        let silent = &mut held.split_off(5);
        assert_eq!(open(&mut held).await, 5, "{early}");
        assert_eq!(
            open(silent).await,
            2,
            "{early}: the others have their limit"
        );
        tokio::time::sleep(LINGER).await;
        assert_eq!(open(&mut held).await, 0, "{early}: no longer than that");
    }
}

#[tokio::test]
async fn a_closed_stream_whose_destination_closed_makes_room() {
    let mut s = setup(json!({ "caps": { "perClient": 2 } }));
    s.far = Far::Held;
    let r = s.start();
    let mut p = r.page().await;
    let mut first = None;
    for id in 1..=10 {
        p.connect(id, "public.test", 443);
        eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
        let far = r.net.take();
        p.send(frames::close(id, close_reason::VOLUNTARY));
        if id == 1 {
            first = Some(far);
        } else {
            drop(far);
        }
        p.settle().await;
    }
    assert!(!dropped(&mut first.unwrap()).await);
}

#[tokio::test]
async fn a_destination_that_takes_nothing_after_the_close_is_dropped_after_a_while() {
    let r = slow(1, 32, 8 << 20);
    let mut p = r.page().await;
    p.connect(1, "public.test", 443);
    p.data(1, b"abc");
    eventually("the dial", || !lock(&r.net.log).held.is_empty()).await;
    let mut far = r.net.take();
    eventually("the data", || r.server.guard().counters().bytes_up == 3).await;
    p.send(frames::close(1, close_reason::VOLUNTARY));
    p.settle().await;
    assert!(!p.has_close(1), "the client closed it itself");
    tokio::time::sleep(LINGER + Duration::from_millis(300)).await;
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"a");
}
