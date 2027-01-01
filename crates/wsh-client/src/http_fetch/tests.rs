//! The operator against real HTTP and HTTPS servers. They are on loopback, which an operator never dials, so names have public
//! addresses here and a checked public address is taken to a server on loopback. The rest is the shipped code. The test plays the host.

use super::*;
use crate::rpc::{test_channel, VirtualInbound};
use crate::session::ControlAction;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use wsh_core::relay_guard::BoxFuture;
use wsh_core::rpc_codec::{encode_cbor, CborSequenceDecoder};

const A: &str = "93.184.216.34";
const B: &str = "93.184.216.35";

/// Names, and what was looked up.
struct Names {
    looked: Mutex<Vec<String>>,
    /// A lookup of `slow.example` waits for a permit.
    slow: Semaphore,
}

impl Resolver for Names {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
        Box::pin(async move {
            let times = {
                let mut looked = self.looked.lock().unwrap();
                looked.push(name.to_string());
                looked.iter().filter(|n| *n == name).count()
            };
            let ips: &[&str] = match name {
                "a.example" | "www.a.example" => &[A],
                "b.example" => &[B],
                "two.example" => &[B, A],
                "inside.example" => &["10.0.0.5"],
                "mixed.example" => &[A, "127.0.0.1"],
                "meta.example" => &["169.254.169.254"],
                "local.example" => &["::1"],
                "rebinds.example" if times == 1 => &[A],
                "rebinds.example" => &["127.0.0.1"],
                "broken.example" => return Err(LookupError::Failed("SERVFAIL".into())),
                "empty.example" => &[],
                "slow.example" => {
                    self.slow.acquire().await.unwrap().forget();
                    &[A]
                }
                _ => return Err(LookupError::NotFound),
            };
            Ok(ips.iter().map(|i| i.parse().unwrap()).collect())
        })
    }
}

/// A server on loopback: `answer` gives the raw response for a raw request; `None`: it says nothing and keeps the connection.
struct Site {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    /// Connections that the other side has closed.
    gone: Arc<AtomicUsize>,
}

async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    answer: impl Fn(&str) -> Option<Vec<u8>>,
    seen: &Mutex<Vec<String>>,
) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let Ok(n @ 1..) = s.read(&mut buf).await else {
            return;
        };
        got.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&got).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .map_or(0, |n| n.parse().unwrap());
        if body.len() < length {
            continue;
        }
        seen.lock().unwrap().push(text.clone());
        let Some(out) = answer(&text) else {
            while !matches!(s.read(&mut buf).await, Ok(0) | Err(_)) {}
            return;
        };
        let _ = s.write_all(&out).await;
        if !out.ends_with(b"MORE") {
            let _ = s.shutdown().await;
        }
        while !matches!(s.read(&mut buf).await, Ok(0) | Err(_)) {}
        return;
    }
}

async fn site(
    answer: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Site {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (seen, gone) = (
        Arc::<Mutex<Vec<String>>>::default(),
        Arc::<AtomicUsize>::default(),
    );
    let (log, over, answer) = (seen.clone(), gone.clone(), Arc::new(answer));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (log, over, answer, tls) = (log.clone(), over.clone(), answer.clone(), tls.clone());
            tokio::spawn(async move {
                match tls {
                    None => talk(tcp, |t| answer(t), &log).await,
                    Some(c) => {
                        if let Ok(s) = tokio_rustls::TlsAcceptor::from(c).accept(tcp).await {
                            talk(s, |t| answer(t), &log).await
                        }
                    }
                }
                over.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    Site { port, seen, gone }
}

fn ok(body: &str) -> Option<Vec<u8>> {
    Some(
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}
fn to(location: &str) -> Option<Vec<u8>> {
    Some(
        format!("HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n")
            .into_bytes(),
    )
}
fn path(request: &str) -> &str {
    request.split(' ').nth(1).unwrap()
}

/// What came back for one request.
#[derive(Debug, Default, Clone, PartialEq)]
struct Got {
    status: u64,
    text: String,
    headers: Vec<(String, String)>,
    url: String,
    redirected: bool,
    body: Vec<u8>,
    /// The result's `bytes`, or the reason, with its extra field, and the code.
    end: Option<Result<u64, (i64, String)>>,
}

impl Got {
    fn refused(&self) -> &str {
        match &self.end {
            Some(Err((-32003, why))) if self.status == 0 => why,
            _ => panic!("not refused: {self:?}"),
        }
    }
    fn ended(&self) -> &str {
        match &self.end {
            Some(Err((-32001, why))) => why,
            _ => panic!("not ended early: {self:?}"),
        }
    }
}

fn int(v: &Cbor) -> i64 {
    i128::from(v.as_integer().unwrap()) as i64
}

struct Host {
    inbound: Arc<VirtualInbound>,
    actions: mpsc::Receiver<ControlAction>,
    decoder: CborSequenceDecoder,
    answers: HashMap<i64, Got>,
    next: i64,
    names: Arc<Names>,
    dialled: Arc<Mutex<Vec<String>>>,
    events: Arc<Mutex<Vec<FetchEvent>>>,
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// An operator on a channel of its own. `at`: `ADDRESS:PORT` and the loopback port it is taken to; the rest refuses. A port that
/// the URL has is the one that is dialled, so there it is the port of the site itself.
fn setup_with(
    options: FetchOptions,
    at: &[(&str, u16)],
    roots: rustls::RootCertStore,
    limit: usize,
) -> Host {
    let names = Arc::new(Names {
        looked: Mutex::default(),
        slow: Semaphore::new(0),
    });
    let dialled = Arc::<Mutex<Vec<String>>>::default();
    let events = Arc::<Mutex<Vec<FetchEvent>>>::default();
    let mut inner = Inner::new(options, names.clone(), roots).unwrap();
    let at: HashMap<String, u16> = at.iter().map(|(a, p)| (a.to_string(), *p)).collect();
    let log = dialled.clone();
    inner.reroute = Some(Box::new(move |a| {
        log.lock().unwrap().push(a.to_string());
        // Port 1 on loopback: nothing listens there.
        SocketAddr::from(([127, 0, 0, 1], *at.get(&a.to_string()).unwrap_or(&1)))
    }));
    let tc = test_channel(limit, true);
    let log = events.clone();
    tokio::spawn(async move {
        FetchOperator(Arc::new(inner))
            .serve(tc.channel, move |e| log.lock().unwrap().push(e))
            .await
    });
    Host {
        inbound: tc.inbound,
        actions: tc.actions,
        decoder: CborSequenceDecoder::new(limit),
        answers: HashMap::new(),
        next: 1,
        names,
        dialled,
        events,
    }
}
fn setup(options: FetchOptions, at: &[(&str, u16)]) -> Host {
    setup_with(options, at, rustls::RootCertStore::empty(), 1024 * 1024)
}
fn allow(rules: &[&str]) -> FetchOptions {
    FetchOptions {
        allow: list(rules),
        ..Default::default()
    }
}

/// Request parameters as a host sends them; `over` replaces members.
fn params(url: &str, over: Vec<(&str, Cbor)>) -> Cbor {
    let mut all = vec![
        ("url", Cbor::from(url)),
        ("method", "GET".into()),
        ("headers", Cbor::Array(vec![])),
        ("redirect", "follow".into()),
    ];
    all.retain(|(k, _)| !over.iter().any(|(o, _)| o == k));
    all.extend(over);
    Cbor::Map(all.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
fn headers(pairs: &[(&str, &str)]) -> (&'static str, Cbor) {
    let one = |(k, v): &(&str, &str)| Cbor::Array(vec![(*k).into(), (*v).into()]);
    ("headers", Cbor::Array(pairs.iter().map(one).collect()))
}

impl Host {
    fn write(&self, message: Cbor) {
        self.inbound.on_data(&encode_cbor(&message).unwrap());
    }
    /// Send a request and do not wait for it.
    fn start(&mut self, params: Cbor) -> i64 {
        let id = self.next;
        self.next += 1;
        self.write(map([
            ("jsonrpc", "2.0".into()),
            ("id", id.into()),
            ("method", "fetch".into()),
            ("params", params),
        ]));
        id
    }
    fn cancel(&self, id: i64) {
        self.write(map([
            ("jsonrpc", "2.0".into()),
            ("method", "$/cancel".into()),
            ("params", map([("id", id.into())])),
        ]));
    }
    /// Take in one message, or a part of one.
    async fn step(&mut self) {
        let wait = tokio::time::timeout(Duration::from_secs(20), self.actions.recv());
        let Some(ControlAction::Data { data, .. }) = wait.await.expect("an answer") else {
            panic!("the operator closed the channel");
        };
        self.inbound.on_credit(data.len() as u32);
        for m in self.decoder.feed_values(&data).unwrap() {
            if let Some(p) = member(&m, "params") {
                let got = self
                    .answers
                    .entry(int(member(p, "id").unwrap()))
                    .or_default();
                match member(p, "chunk").unwrap() {
                    Cbor::Bytes(b) => {
                        assert!((1..=MAX_CHUNK).contains(&b.len()) && got.status != 0);
                        got.body.extend(b);
                    }
                    chunk => {
                        let head = member(chunk, "head").unwrap();
                        let text = |k| member(head, k).unwrap().as_text().unwrap().to_string();
                        assert_eq!(got.status, 0, "one head");
                        got.status = int(member(head, "status").unwrap()) as u64;
                        got.text = text("statusText");
                        got.url = text("url");
                        got.headers = pairs(member(head, "headers")).unwrap();
                        got.redirected = member(head, "redirected").unwrap().as_bool().unwrap();
                    }
                }
                continue;
            }
            let id = match member(&m, "id").unwrap() {
                Cbor::Null => -1,
                id => int(id),
            };
            let got = self.answers.entry(id).or_default();
            assert!(got.end.is_none(), "one answer");
            got.end = Some(match member(&m, "result") {
                Some(r) => Ok(int(member(r, "bytes").unwrap()) as u64),
                None => {
                    let e = member(&m, "error").unwrap();
                    let data = member(e, "data").and_then(|d| d.as_map());
                    let mut words: Vec<_> = data.into_iter().flatten().collect();
                    words.sort_by_key(|(k, _)| k.as_text() != Some("reason"));
                    let mut words: Vec<_> =
                        words.iter().map(|(_, v)| v.as_text().unwrap()).collect();
                    if words.is_empty() {
                        words.push(member(e, "message").unwrap().as_text().unwrap());
                    }
                    Err((int(member(e, "code").unwrap()), words.join(" ")))
                }
            });
        }
    }
    async fn end(&mut self, id: i64) -> Got {
        while self.answers.get(&id).is_none_or(|g| g.end.is_none()) {
            self.step().await;
        }
        let got = self.answers.remove(&id).unwrap();
        if let Some(Ok(n)) = got.end {
            assert_eq!(n, got.body.len() as u64);
        }
        got
    }
    async fn fetch(&mut self, params: Cbor) -> Got {
        let id = self.start(params);
        self.end(id).await
    }
    async fn get(&mut self, url: &str) -> Got {
        self.fetch(params(url, vec![])).await
    }
    fn looked(&self) -> Vec<String> {
        self.names.looked.lock().unwrap().clone()
    }
    fn dialled(&self) -> Vec<String> {
        self.dialled.lock().unwrap().clone()
    }
}

async fn eventually(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..2000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn a_request_and_its_response() {
    let big = "7".repeat(300_000);
    let reply = format!(
        "HTTP/1.1 201 Made\r\ncontent-type: x/y\r\nset-cookie: a=b\r\nx-other: 1\r\netag: \"1\"\r\ncontent-length: 300000\r\n\r\n{big}"
    );
    let s = site(move |_| Some(reply.clone().into_bytes()), None).await;
    let options = FetchOptions {
        methods: list(&["GET", "POST"]),
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:{}", s.port), s.port)]);
    let got = h
        .fetch(params(
            &format!("http://a.example:{}/p?q=1#f", s.port),
            vec![
                ("method", "POST".into()),
                ("body", Cbor::Bytes(b"hello".to_vec())),
                headers(&[
                    ("Accept", "x/y"),
                    ("cookie", "c=d"),
                    ("x-mine", "1"),
                    ("content-length", "77"),
                    ("content-type", "t/\u{e9}"),
                ]),
            ],
        ))
        .await;
    assert_eq!((got.status, got.text.as_str()), (201, "Made"));
    assert_eq!(got.url, format!("http://a.example:{}/p?q=1", s.port));
    assert!(!got.redirected && got.body == big.as_bytes());
    let names: Vec<_> = got.headers.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["content-type", "etag", "content-length"]);

    let seen = s.seen.lock().unwrap().clone();
    let (head, body) = seen[0].split_once("\r\n\r\n").unwrap();
    let mut lines: Vec<_> = head.lines().collect();
    assert_eq!(lines.remove(0), "POST /p?q=1 HTTP/1.1");
    lines.sort();
    assert_eq!(
        lines,
        [
            "accept-encoding: identity",
            "accept: x/y",
            "connection: close",
            "content-length: 5",
            "content-type: t/\u{fffd}", // one byte, 0xe9
            &format!("host: a.example:{}", s.port),
            "user-agent: wsh-http-fetch",
        ]
    );
    assert_eq!(body, "hello");
    assert_eq!(
        *h.events.lock().unwrap(),
        [FetchEvent {
            method: Some("POST".into()),
            host: Some("a.example".into()),
            port: s.port,
            status: Some(201),
            bytes: 300_000,
            ..Default::default()
        }]
    );
}

#[tokio::test]
async fn head_204_and_304_have_no_body_and_a_post_without_one_says_so() {
    let s = site(
        |r| {
            let n = &path(r)[1..];
            let length = if r.starts_with("HEAD") {
                "content-length: 5\r\n"
            } else {
                ""
            };
            Some(format!("HTTP/1.1 {n} X\r\n{length}\r\n").into_bytes())
        },
        None,
    )
    .await;
    let options = FetchOptions {
        methods: list(&["GET", "HEAD", "POST"]),
        ..allow(&["a.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    for (status, method) in [(200, "HEAD"), (204, "GET"), (304, "GET"), (204, "POST")] {
        let url = format!("http://a.example/{status}");
        let got = h.fetch(params(&url, vec![("method", method.into())])).await;
        assert_eq!((got.status, got.end), (status, Some(Ok(0))));
    }
    let last = s.seen.lock().unwrap().pop().unwrap();
    assert!(last.contains("content-length: 0\r\n"), "{last}");
}

#[tokio::test]
async fn nothing_is_fetched_without_a_rule_and_a_rule_is_judged_before_any_lookup() {
    let mut h = setup(FetchOptions::default(), &[]);
    assert_eq!(h.get("http://a.example/").await.refused(), "no-grant");
    let mut h = setup(allow(&["a.example:443", &format!("{B}/32:80")]), &[]);
    for url in [
        "http://a.example:81/",
        "https://b.example/",
        "https://a.example:8443/",
        &format!("http://{A}/"),
    ] {
        assert_eq!(h.get(url).await.refused(), "no-grant", "{url}");
    }
    assert!(h.looked().is_empty());
    // Only a block could name it: it is looked up, and its address is not in the block.
    assert_eq!(h.get("http://a.example/").await.refused(), "no-grant");
    assert_eq!(h.looked(), ["a.example"]);
    assert!(h.dialled().is_empty());

    for bad in ["*:443", "a.example:0-1", "", "10.0.0.0/33"] {
        assert!(FetchOperator::new(allow(&[bad])).is_err(), "{bad:?}");
    }
    let trace = FetchOptions {
        methods: list(&["TRACE"]),
        ..allow(&["*"])
    };
    assert!(FetchOperator::new(trace).is_err());
}

#[tokio::test]
async fn an_address_that_is_not_public_is_refused_however_it_is_written() {
    let rules = [
        "*",
        "127.0.0.0/8",
        "127.0.0.1/32",
        "127.0.0.1:81",
        "127.0.0.2",
        "10.0.0.0/8",
        "inside.example",
        "::/0",
        "0.0.0.0/0",
    ];
    let mut h = setup(allow(&rules), &[]);
    for (url, class) in [
        ("http://127.0.0.1/", "loopback"),
        ("http://127.1/", "loopback"),
        ("http://2130706433/", "loopback"),
        ("http://[::1]/", "loopback"),
        ("http://[::ffff:127.0.0.1]/", "loopback"),
        ("http://10.0.0.5/", "private"),
        ("http://169.254.1.1/", "link-local"),
        ("http://169.254.169.254/", "metadata"),
        ("http://[fe80::1]/", "link-local"),
        ("http://[64:ff9b::7f00:1]/", "loopback"),
        ("http://0.0.0.0/", "unspecified"),
        ("http://inside.example/", "private"),
        ("http://meta.example/", "metadata"),
        ("http://local.example/", "loopback"),
        ("http://mixed.example/", "loopback"),
    ] {
        let want = format!("destination-refused {class}");
        assert_eq!(h.get(url).await.refused(), want, "{url}");
    }
    assert!(h.dialled().is_empty());
}

#[tokio::test]
async fn a_rule_that_is_the_address_opens_it_at_its_port_and_only_as_an_address() {
    let s = site(|_| ok("mine"), None).await;
    let at = format!("127.0.0.1:{}", s.port);
    let mut h = setup(allow(&["*", &at, "10.0.0.5:80"]), &[(&at, s.port)]);
    for host in ["127.0.0.1", "127.1", "[::ffff:127.0.0.1]"] {
        let got = h.get(&format!("http://{host}:{}/", s.port)).await;
        assert_eq!(got.body, b"mine", "{host}");
    }
    let asked = s.seen.lock().unwrap().last().unwrap().clone();
    let host = format!("\r\nhost: [::ffff:7f00:1]:{}\r\n", s.port);
    assert!(asked.contains(&host), "{asked}");
    let mut other = vec![format!("http://127.0.0.1:{}/", s.port ^ 1)];
    other.push(format!("http://mixed.example:{}/", s.port));
    for url in other {
        let want = "destination-refused loopback";
        assert_eq!(h.get(&url).await.refused(), want, "{url}");
    }
    let inside = h.get("http://inside.example/").await;
    assert_eq!(inside.refused(), "destination-refused private");
}

/// On Windows an IPv6 socket does not reach `::ffff:a.b.c.d`, so the IPv4 address is what is dialled.
#[test]
fn an_ipv4_address_in_its_ipv6_form_is_dialled_as_ipv4() {
    for (asked, dialled, host) in [
        (
            "http://[::ffff:127.0.0.1]:81/p?q",
            "http://127.0.0.1:81/p?q",
            Some("[::ffff:7f00:1]:81"),
        ),
        (
            "https://[::ffff:5db8:d822]/",
            "https://93.184.216.34/",
            Some("[::ffff:5db8:d822]"),
        ),
        ("http://[2606:4700::1]/", "http://[2606:4700::1]/", None),
        ("http://127.0.0.1/", "http://127.0.0.1/", None),
        ("http://a.example/", "http://a.example/", None),
    ] {
        let (url, header) = to_dial(&asked.parse().unwrap());
        assert_eq!(url.as_str(), dialled);
        let header = header.as_ref().map(|h| h.to_str().unwrap());
        assert_eq!(header, host, "{asked}");
    }
}

#[tokio::test]
async fn an_empty_body_has_a_length() {
    let s = site(|_| ok("ok"), None).await;
    let options = FetchOptions {
        methods: list(&["GET", "POST", "PUT", "PATCH", "DELETE"]),
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    for (method, body, lengths) in [
        ("POST", Some(""), 1),
        ("PUT", Some(""), 1),
        ("PATCH", Some(""), 1),
        ("DELETE", Some(""), 1),
        ("POST", None, 1),
        ("DELETE", None, 0),
        ("GET", None, 0),
    ] {
        let mut over = vec![("method", method.into())];
        if let Some(body) = body {
            over.push(("body", Cbor::Bytes(body.into())));
        }
        assert_eq!(h.fetch(params("http://a.example/", over)).await.body, b"ok");
        let asked = s.seen.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            asked.matches("content-length: 0\r\n").count(),
            lengths,
            "{method} {body:?}: {asked}"
        );
    }
}

#[tokio::test]
async fn a_name_is_resolved_once_and_the_checked_address_is_dialled() {
    let s = site(|_| ok("ok"), None).await;
    let mut h = setup(allow(&["*.example"]), &[(&format!("{A}:80"), s.port)]);
    assert_eq!(h.get("http://rebinds.example/").await.body, b"ok");
    assert_eq!(h.looked().len(), 1);
    assert_eq!(h.dialled(), [format!("{A}:80")]);
    let again = h.get("http://rebinds.example/").await;
    assert_eq!(again.refused(), "destination-refused loopback");
    // The next checked address, when one does not answer.
    assert_eq!(h.get("http://two.example/").await.body, b"ok");
}

#[tokio::test]
async fn requests_not_shaped_as_the_contract_says_are_refused() {
    let mut h = setup(allow(&["*"]), &[]);
    let long = "x".repeat(8192);
    let url = "http://a.example/";
    for (over, why) in [
        (("url", Cbor::from(5)), "bad-url"),
        (("url", "file:///etc/passwd".into()), "bad-url"),
        (("url", "http://u:p@a.example/".into()), "bad-url"),
        (("url", "http://a.example:0/".into()), "bad-destination"),
        (("url", "http://a.example:25/".into()), "port-blocked"),
        (("url", "http://a.example:465/".into()), "port-blocked"),
        (("url", "http://a.example:587/".into()), "port-blocked"),
        (("method", "get".into()), "bad-request"),
        (("method", 5.into()), "bad-request"),
        (("method", "CONNECT".into()), "method-not-allowed"),
        (("method", "DELETE".into()), "method-not-allowed"),
        (("headers", Cbor::Map(vec![])), "bad-request"),
        (headers(&[("accept", "a\r\nx: y")]), "bad-request"),
        (headers(&[("accept", "\u{100}")]), "bad-request"),
        (
            headers(&[("accept", &long), ("pragma", &long)]),
            "bad-request",
        ),
        (("redirect", "error".into()), "bad-request"),
        (("body", "text".into()), "bad-request"),
        (("body", Cbor::Null), "bad-request"),
        (("body", Cbor::Bytes(vec![1])), "bad-request"),
    ] {
        let got = h.fetch(params(url, vec![over.clone()])).await;
        assert_eq!(got.refused(), why, "{over:?}");
    }
    for params in [Cbor::Null, Cbor::Array(vec![]), "x".into()] {
        assert_eq!(h.fetch(params).await.refused(), "bad-url");
    }
    assert!(h.looked().is_empty() && h.dialled().is_empty());

    // Not a request of this protocol.
    for (message, id, code) in [
        (map([("id", 900.into())]), 900, -32600),
        (
            map([
                ("jsonrpc", "2.0".into()),
                ("id", 901.into()),
                ("method", "exec".into()),
            ]),
            901,
            -32601,
        ),
        (
            map([
                ("jsonrpc", "2.0".into()),
                ("id", Cbor::Bool(true)),
                ("method", "fetch".into()),
            ]),
            -1,
            -32600,
        ),
    ] {
        h.write(message);
        assert!(matches!(h.end(id).await.end, Some(Err((c, _))) if c == code));
    }
}

#[tokio::test]
async fn it_names_what_failed() {
    let junk = site(|_| Some(b"SSH-2.0-x\r\n\r\n".to_vec()), None).await;
    let up = site(
        |_| Some(b"HTTP/1.1 101 X\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n".to_vec()),
        None,
    )
    .await;
    let mute = site(|_| Some(Vec::new()), None).await;
    // No TLS there: it answers the first bytes with something else.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = tcp.read(&mut [0u8; 4096]).await;
        }
    });
    let mut h = setup(
        allow(&["*.example"]),
        &[
            (&format!("{A}:{}", junk.port), junk.port),
            (&format!("{A}:{}", up.port), up.port),
            (&format!("{A}:{}", mute.port), mute.port),
            (&format!("{A}:443"), plain),
        ],
    );
    for (url, why) in [
        ("http://none.example/", "name-not-found"),
        ("http://empty.example/", "name-not-found"),
        ("http://broken.example/", "lookup-failed"),
        ("http://a.example/", "connect-failed refused"),
        (&format!("http://a.example:{}/", junk.port), "bad-response"),
        (&format!("http://a.example:{}/", up.port), "bad-response"),
        (
            &format!("http://a.example:{}/", mute.port),
            "connect-failed failed",
        ),
        ("https://a.example/", "connect-failed failed"),
    ] {
        assert_eq!(h.get(url).await.refused(), why, "{url}");
    }
}

#[tokio::test]
async fn credentials_need_the_option_and_are_dropped_off_their_origin_for_good() {
    let b = site(|_| to("http://a.example/back"), None).await;
    let other = site(|_| ok("end"), None).await;
    let off = format!("http://a.example:{}/x", other.port);
    let a = site(
        move |r| match path(r) {
            "/same" => to("/there"),
            "/there" => to("http://b.example/x"),
            "/port" => to(&off),
            "/sub" => to("http://www.a.example/back"),
            _ => ok("end"),
        },
        None,
    )
    .await;
    let at = [
        (&*format!("{A}:80"), a.port),
        (&*format!("{B}:80"), b.port),
        (&*format!("{A}:{}", other.port), other.port),
    ];
    let secret = || vec![headers(&[("authorization", "S")])];
    let mut h = setup(allow(&["*.example"]), &at);
    let got = h.fetch(params("http://a.example/same", secret())).await;
    assert_eq!(got.refused(), "credentials-not-allowed");
    assert!(h.looked().is_empty());

    let options = FetchOptions {
        allow_credentials: true,
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &at);
    for p in ["same", "port", "sub"] {
        let url = format!("http://a.example/{p}");
        assert_eq!(h.fetch(params(&url, secret())).await.body, b"end");
    }
    let auth = |s: &Site| -> Vec<String> {
        let seen = s.seen.lock().unwrap();
        let has = |r: &str| r.contains("authorization: S\r\n");
        let line = |r: &String| format!("{} {}", path(r), if has(r) { "S" } else { "-" });
        seen.iter().map(line).collect()
    };
    let want = [
        "/same S", "/there S", "/back -", "/port S", "/sub S", "/back -",
    ];
    assert_eq!(auth(&a), want);
    assert_eq!(auth(&b), ["/x -"]);
    assert_eq!(auth(&other), ["/x -"]);
}

#[tokio::test]
async fn every_redirect_is_judged_again() {
    let s = site(
        |r| match path(r) {
            "/loop" => to("/loop"),
            "/next" => to("/end#f"),
            "/end" => ok("there"),
            p => to(&p[1..].replace("%20", "")),
        },
        None,
    )
    .await;
    let rules = ["*.example:80", "127.0.0.0/8", "169.254.0.0/16"];
    let at = [(&*format!("{A}:80"), s.port)];
    let mut names_only = setup(allow(&rules[..1]), &at);
    let mut h = setup(allow(&rules), &at);
    for (location, why) in [
        ("http://other.test/", "redirect-refused"),
        ("http://b.example:81/", "redirect-refused"),
        ("file:///etc/passwd", "redirect-refused"),
        ("http://127.0.0.1/", "destination-refused loopback"),
        (
            "http://169.254.169.254/latest",
            "destination-refused metadata",
        ),
        ("http://inside.example/", "destination-refused private"),
    ] {
        // A block has a name looked up, so what no rule can name is asked of the operator without blocks.
        let who = if why == "redirect-refused" {
            &mut names_only
        } else {
            &mut h
        };
        let got = who.get(&format!("http://a.example/{location}")).await;
        assert_eq!(got.refused(), why, "{location}");
    }
    assert!(names_only.looked().iter().all(|n| n == "a.example"));
    assert_eq!(
        h.get("http://a.example/loop").await.refused(),
        "too-many-redirects"
    );
    assert_eq!(s.seen.lock().unwrap().len(), 6 + 6);
    assert!(h.dialled().iter().all(|d| *d == format!("{A}:80")));

    let got = h.get("http://a.example/next").await;
    assert_eq!(
        (got.url.as_str(), got.redirected),
        ("http://a.example/end", true)
    );
    let manual = params("http://a.example/next", vec![("redirect", "manual".into())]);
    let got = h.fetch(manual).await;
    assert_eq!((got.status, got.redirected), (302, false));
    assert!(got.headers.contains(&("location".into(), "/end#f".into())));
}

#[tokio::test]
async fn a_303_after_a_post_is_a_get_without_the_body_and_a_307_is_refused() {
    let s = site(
        |r| match path(r) {
            "/end" => ok("ok"),
            p => Some(format!("HTTP/1.1 {} X\r\nlocation: /end\r\n\r\n", &p[1..]).into_bytes()),
        },
        None,
    )
    .await;
    let options = FetchOptions {
        methods: list(&["GET", "POST"]),
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    let post = |url| {
        let body = ("body", Cbor::Bytes(b"x".to_vec()));
        let over = vec![
            ("method", "POST".into()),
            body,
            headers(&[("content-type", "t/t")]),
        ];
        params(url, over)
    };
    assert_eq!(h.fetch(post("http://a.example/303")).await.body, b"ok");
    let second = s.seen.lock().unwrap()[1].clone();
    assert!(second.starts_with("GET /end ") && !second.contains("content-"));
    let got = h.fetch(post("http://a.example/307")).await;
    assert_eq!(got.refused(), "redirect-refused");
}

#[tokio::test]
async fn the_budgets_of_bytes() {
    let s = site(
        |r| match path(r) {
            "/dropped" => {
                Some(format!("HTTP/1.1 200 X\r\nx-big: {}\r\n\r\n", "x".repeat(3000)).into_bytes())
            }
            "/many" => {
                Some(format!("HTTP/1.1 200 X\r\n{}\r\n", "a: b\r\n".repeat(200)).into_bytes())
            }
            "/cut" => Some(b"HTTP/1.1 200 X\r\ncontent-length: 10\r\n\r\nabc".to_vec()),
            _ => ok(&"x".repeat(200_000)),
        },
        None,
    )
    .await;
    let options = FetchOptions {
        max_response_bytes: 50_000,
        max_header_bytes: 2000,
        max_request_bytes: 3,
        methods: list(&["GET", "POST"]),
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    let got = h.get("http://a.example/").await;
    assert_eq!(got.ended(), "byte-budget");
    assert!(got.body.len() <= 50_000);
    assert_eq!(
        h.get("http://a.example/dropped").await.refused(),
        "bad-response"
    );
    assert_eq!(
        h.get("http://a.example/many").await.refused(),
        "bad-response"
    );
    let got = h.get("http://a.example/cut").await;
    assert_eq!(
        (got.ended(), got.body.as_slice()),
        ("origin-error", &b"abc"[..])
    );
    let over = vec![("method", "POST".into()), ("body", Cbor::Bytes(vec![1; 4]))];
    let got = h.fetch(params("http://a.example/", over)).await;
    assert_eq!(got.refused(), "budget-exceeded fetch-request-bytes");
    eventually("every connection to close", || {
        s.gone.load(Ordering::SeqCst) == s.seen.lock().unwrap().len()
    })
    .await;
}

#[tokio::test]
async fn the_budgets_of_time() {
    let s = site(
        |r| match path(r) {
            "/body" => Some(b"HTTP/1.1 200 X\r\n\r\nMORE".to_vec()),
            _ => None,
        },
        None,
    )
    .await;
    let options = FetchOptions {
        head_timeout: Duration::from_millis(150),
        timeout: Duration::from_millis(400),
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    for url in ["http://a.example/", "http://slow.example/"] {
        assert_eq!(h.get(url).await.refused(), "connect-failed timeout");
    }
    let got = h.get("http://a.example/body").await;
    assert_eq!(
        (got.ended(), got.body.as_slice()),
        ("time-budget", &b"MORE"[..])
    );
    eventually("both connections to close", || {
        s.gone.load(Ordering::SeqCst) == 2
    })
    .await;
}

#[tokio::test]
async fn a_cancelled_request_ends_at_once_and_its_connection_is_closed() {
    let s = site(|_| None, None).await;
    let mut h = setup(allow(&["*.example"]), &[(&format!("{A}:80"), s.port)]);
    let id = h.start(params("http://a.example/", vec![]));
    eventually("the request", || s.seen.lock().unwrap().len() == 1).await;
    h.cancel(id);
    assert_eq!(h.end(id).await.ended(), "cancelled");
    eventually("the connection to close", || {
        s.gone.load(Ordering::SeqCst) == 1
    })
    .await;
    // The channel closing does the same.
    h.start(params("http://a.example/", vec![]));
    eventually("the request", || s.seen.lock().unwrap().len() == 2).await;
    h.inbound.on_close();
    eventually("the connection to close", || {
        s.gone.load(Ordering::SeqCst) == 2
    })
    .await;
}

#[tokio::test]
async fn requests_at_once_and_a_lookup_that_does_not_settle_keeps_its_place() {
    let s = site(|_| ok("x"), None).await;
    let options = FetchOptions {
        max_concurrent: 2,
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    for n in 1..=2 {
        let id = h.start(params("http://slow.example/", vec![]));
        eventually("the lookup", || h.looked().len() == n).await;
        h.cancel(id);
        assert_eq!(h.end(id).await.ended(), "cancelled");
    }
    let full = "budget-exceeded fetch-concurrent";
    assert_eq!(h.get("http://a.example/").await.refused(), full);
    h.names.slow.add_permits(2);
    let names = h.names.clone();
    eventually("the lookups to settle", || {
        names.slow.available_permits() == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.get("http://a.example/").await.body, b"x");
}

#[tokio::test]
async fn a_host_that_stops_reading_holds_the_destination_back_and_gets_whole_messages() {
    let s = site(|_| ok(&"x".repeat(6_000_000)), None).await;
    let options = FetchOptions {
        timeout: Duration::from_millis(600),
        ..allow(&["*.example"])
    };
    let mut h = setup(options, &[(&format!("{A}:80"), s.port)]);
    let id = h.start(params("http://a.example/", vec![]));
    // Nothing is read: the credit is used up, and the time runs out in the middle of a message.
    eventually("the connection to close", || {
        s.gone.load(Ordering::SeqCst) == 1
    })
    .await;
    let got = h.end(id).await; // the decoder would fail on a message that was cut
    assert_eq!(got.ended(), "time-budget");
    assert!(got.body.len() < 1_000_000, "{}", got.body.len());
}

#[tokio::test]
async fn a_channel_with_a_small_message_limit_gets_small_pieces() {
    let s = site(|_| ok(&"x".repeat(20_000)), None).await;
    let at = [(&*format!("{A}:80"), s.port)];
    let roots = rustls::RootCertStore::empty();
    let mut h = setup_with(allow(&["*.example"]), &at, roots, 2048);
    assert_eq!(h.get("http://a.example/").await.body.len(), 20_000);
}

#[tokio::test]
async fn certificates_are_checked_for_the_name_that_was_asked() {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let made = rcgen::generate_simple_self_signed(list(&["a.example"])).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .unwrap();
    let s = site(
        |r| match path(r) {
            "/down" => to("http://a.example/"),
            _ => ok("private"),
        },
        Some(Arc::new(server)),
    )
    .await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let at = [
        (&*format!("{A}:443"), s.port),
        (&*format!("{B}:443"), s.port),
    ];
    let mut h = setup_with(allow(&["*.example"]), &at, roots, 1024 * 1024);
    assert_eq!(h.get("https://a.example/").await.body, b"private");
    let certificate = "connect-failed certificate";
    assert_eq!(h.get("https://b.example/").await.refused(), certificate);
    let down = h.get("https://a.example/down").await;
    assert_eq!(down.refused(), "redirect-refused");
    // Nobody vouches for it.
    let mut h = setup(allow(&["*.example"]), &at);
    assert_eq!(h.get("https://a.example/").await.refused(), certificate);
}
