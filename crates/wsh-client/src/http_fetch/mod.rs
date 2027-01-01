//! The answering side of the rpc protocol `http-fetch` (wsh #356, `spec/fetch-form.md`): an operator makes the HTTP requests that a
//! host asks for, from this machine, under its own rules. The Rust twin of `src/http-fetch-operator.mjs`; `wsh http-fetch` is it.
//!
//! **It lends this machine's network position to the host.** Nothing is fetched without a rule, and whatever a rule says:
//!  - only public addresses are dialled, with one exception: an address that a rule names as itself (`127.0.0.1:8080`, no block and no
//!    `*`) and that the host asks for as an address. A name is resolved once for each hop, every answer must be public, and the
//!    connection goes to an address that passed. This is stricter than the gateway, where a block opens private addresses too;
//!  - every redirect is judged again from the start: rule, lookup, address;
//!  - a request with `authorization` is refused unless [`FetchOptions::allow_credentials`], and off the origin the host named the
//!    header is dropped for good;
//!  - mail ports are never dialled, certificates are always checked, and no proxy of the environment is used.

mod form;

use std::collections::HashMap;
use std::error::Error as StdError;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{sleep_until, timeout_at, Instant};
use wsh_core::error::WshResult;
use wsh_core::gateway::address_class::{classify_address, AddressClass};
use wsh_core::gateway::policy::DestinationRules;
use wsh_core::relay_guard::{LookupError, Resolver, SystemResolver};
use wsh_core::relay_policy::MAIL_PORTS;
use wsh_core::rpc_codec::Cbor;

use crate::rpc::RpcChannel;
pub use form::FETCH_METHODS;
use form::{FormError, Headers, Step, Target};

/// The name of the rpc protocol.
pub const HTTP_FETCH_PROTOCOL: &str = "http-fetch";

/// The largest piece of a body in one message.
const MAX_CHUNK: usize = 65536;
/// Of a name with many addresses, how many are dialled. All of them are checked first.
const MAX_DIALLED: usize = 16;
const USER_AGENT: &str = "wsh-http-fetch";

const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const CANCELLED: i64 = -32001;
const UNAUTHORIZED: i64 = -32003;

/// What an operator allows. [`Default`] allows nothing: `allow` is empty.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// Which hosts and ports may be fetched from: destination rules of `spec/hostport.md`, class `gateway-rule`.
    pub allow: Vec<String>,
    /// The methods, of [`FETCH_METHODS`].
    pub methods: Vec<String>,
    /// Send the `authorization` header a host gives. Without it such a request is refused, not sent without.
    pub allow_credentials: bool,
    pub max_request_bytes: usize,
    pub max_response_bytes: u64,
    /// Each way.
    pub max_header_bytes: usize,
    pub max_redirects: u32,
    /// Requests at once. One that is over still counts while a name lookup that it started has not settled.
    pub max_concurrent: usize,
    /// To the final response head, every hop together.
    pub head_timeout: Duration,
    /// The whole of one request.
    pub timeout: Duration,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            methods: vec!["GET".into(), "HEAD".into()],
            allow_credentials: false,
            max_request_bytes: 1024 * 1024,
            max_response_bytes: 8 * 1024 * 1024,
            max_header_bytes: 16 * 1024,
            max_redirects: 5,
            max_concurrent: 8,
            head_timeout: Duration::from_secs(30),
            timeout: Duration::from_secs(30),
        }
    }
}

/// One request, when it is over. The host and port are of the last hop. Never a path, a query, a header or a body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchEvent {
    pub method: Option<String>,
    pub host: Option<String>,
    pub port: u16,
    pub status: Option<u16>,
    pub bytes: u64,
    /// The refusal, by its code.
    pub refused: Option<&'static str>,
    /// Why it ended early: a reason of the contract, or `cancelled`.
    pub ended: Option<&'static str>,
}

/// A refusal of section 6, before the head, with the one extra field its code defines.
#[derive(Debug, PartialEq, Eq)]
struct Refused(&'static str, Option<(&'static str, &'static str)>);

impl From<FormError> for Refused {
    fn from(e: FormError) -> Self {
        Refused(e.0, None)
    }
}

fn connect_failed(detail: &'static str) -> Refused {
    Refused("connect-failed", Some(("detail", detail)))
}

/// How a request ends without its result.
enum Over {
    Refused(Refused),
    /// After the head, by a reason of the contract.
    Ended(&'static str),
    Cancelled,
    /// The channel took no more.
    Gone,
}

/// A request as the host sent it, checked.
struct Asked {
    target: Target,
    method: String,
    headers: Headers,
    follow: bool,
    body: Option<Vec<u8>>,
}

struct Inner {
    options: FetchOptions,
    rules: DestinationRules,
    tls: rustls::ClientConfig,
    resolver: Arc<dyn Resolver>,
    places: Arc<Semaphore>,
    /// Tests only: where a checked address is really dialled.
    #[cfg(test)]
    reroute: Option<Box<dyn Fn(SocketAddr) -> SocketAddr + Send + Sync>>,
}

/// The answering side of `http-fetch`.
#[derive(Clone)]
pub struct FetchOperator(Arc<Inner>);

impl FetchOperator {
    /// Reads the rules and this machine's trusted certificates. An error is a mistake in `options`.
    pub fn new(options: FetchOptions) -> Result<Self, String> {
        let mut roots = rustls::RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(found.certs);
        Inner::new(options, Arc::new(SystemResolver), roots).map(|i| Self(Arc::new(i)))
    }

    /// Answer the host on `channel` (opened with `open_rpc_values`) until the channel ends. Dropping the future cuts every request.
    pub async fn serve(
        &self,
        channel: RpcChannel,
        on_event: impl Fn(FetchEvent) + Send + Sync + 'static,
    ) -> WshResult<()> {
        let channel = Arc::new(channel);
        let on_event = Arc::new(on_event);
        // The requests in flight, by id: dropping the sender cancels one.
        let running: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>> = Arc::default();
        let mut tasks = JoinSet::new();
        loop {
            let message = tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                m = channel.recv_values() => match m {
                    None => return Ok(()),
                    Some(m) => m?,
                },
            };
            let refuse = |id: Cbor, code: i64, text: &str| {
                let reply = error(id, code, text, None);
                let channel = channel.clone();
                async move { channel.send_values(&reply).await }
            };
            let id = member(&message, "id").cloned();
            let valid_id = matches!(id, Some(Cbor::Text(_) | Cbor::Integer(_) | Cbor::Float(_)));
            let method = match (member(&message, "jsonrpc"), member(&message, "method")) {
                (Some(Cbor::Text(v)), Some(Cbor::Text(m))) if v == "2.0" => m.as_str(),
                // An answer to nothing: this side asks no request.
                (Some(Cbor::Text(v)), None) if v == "2.0" => continue,
                _ => {
                    let id = id.filter(|_| valid_id).unwrap_or(Cbor::Null);
                    refuse(id, INVALID_REQUEST, "invalid JSON-RPC 2.0 message").await?;
                    continue;
                }
            };
            let Some(id) = id else {
                if method == "$/cancel" {
                    if let Some(of) = member(&message, "params").and_then(|p| member(p, "id")) {
                        running.lock().expect("running").remove(&key(of));
                    }
                }
                continue;
            };
            if !valid_id {
                refuse(Cbor::Null, INVALID_REQUEST, "invalid request id").await?;
                continue;
            }
            if method != "fetch" {
                refuse(id, METHOD_NOT_FOUND, "method not found").await?;
                continue;
            }
            if running.lock().expect("running").contains_key(&key(&id)) {
                refuse(id, INVALID_REQUEST, "this request id is in flight").await?;
                continue;
            }
            let Ok(place) = self.0.places.clone().try_acquire_owned() else {
                let why = Refused("budget-exceeded", Some(("budget", "fetch-concurrent")));
                on_event(FetchEvent {
                    refused: Some(why.0),
                    ..FetchEvent::default()
                });
                channel.send_values(&refusal(id, &why)).await?;
                continue;
            };
            let (stop, cancelled) = oneshot::channel();
            running.lock().expect("running").insert(key(&id), stop);
            let inner = self.0.clone();
            let (channel, on_event, running) = (channel.clone(), on_event.clone(), running.clone());
            tasks.spawn(async move {
                let place = Arc::new(place);
                let mut event = FetchEvent::default();
                let params = member(&message, "params").unwrap_or(&Cbor::Null);
                let end = inner
                    .answer(&channel, &id, params, cancelled, &place, &mut event)
                    .await;
                running.lock().expect("running").remove(&key(&id));
                let reply = match end {
                    Ok(()) => {
                        let bytes = Cbor::Integer(event.bytes.into());
                        reply(id, "result", map([("bytes", bytes)]))
                    }
                    Err(Over::Refused(why)) => {
                        event.refused = Some(why.0);
                        refusal(id, &why)
                    }
                    Err(Over::Ended(why)) => {
                        event.ended = Some(why);
                        error(id, CANCELLED, why, Some(map([("reason", why.into())])))
                    }
                    Err(Over::Cancelled) => {
                        event.ended = Some("cancelled");
                        let data = map([("reason", "cancelled".into())]);
                        error(id, CANCELLED, "request cancelled", Some(data))
                    }
                    Err(Over::Gone) => return on_event(event),
                };
                on_event(event);
                // The place is held until the host has taken the answer: one that stops reading uses up its own places.
                let _ = channel.send_values(&reply).await;
            });
        }
    }
}

impl Inner {
    fn new(
        options: FetchOptions,
        resolver: Arc<dyn Resolver>,
        roots: rustls::RootCertStore,
    ) -> Result<Self, String> {
        let rules = DestinationRules::parse(&options.allow)?;
        let known = |m: &&String| !FETCH_METHODS.contains(&m.as_str());
        if let Some(m) = options.methods.iter().find(known) {
            return Err(format!(
                "method {m:?} is not one of {}",
                FETCH_METHODS.join(", ")
            ));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            places: Arc::new(Semaphore::new(options.max_concurrent)),
            options,
            rules,
            tls,
            resolver,
            #[cfg(test)]
            reroute: None,
        })
    }

    /// One request, to the end of its body.
    async fn answer(
        &self,
        channel: &RpcChannel,
        id: &Cbor,
        params: &Cbor,
        mut cancelled: oneshot::Receiver<()>,
        place: &Arc<OwnedSemaphorePermit>,
        event: &mut FetchEvent,
    ) -> Result<(), Over> {
        let start = Instant::now();
        let end_by = start + self.options.timeout;
        let head_by = end_by.min(start + self.options.head_timeout);
        let asked = self.read(params).map_err(Over::Refused)?;
        event.method = Some(asked.method.clone());
        let head = tokio::select! {
            biased;
            _ = &mut cancelled => return Err(Over::Cancelled),
            r = timeout_at(head_by, self.to_head(&asked, place, event)) => r,
        };
        let (mut response, method, url, redirected) = head
            .unwrap_or_else(|_| Err(connect_failed("timeout")))
            .map_err(Over::Refused)?;
        let status = response.status().as_u16();
        let arrived = response.headers().iter();
        let headers = form::response_headers(
            arrived.map(|(k, v)| (k.as_str().to_string(), latin1(v.as_bytes()))),
            self.options.max_header_bytes,
        )
        .map_err(|e| Over::Refused(e.into()))?;
        event.status = Some(status);
        let headers = headers
            .into_iter()
            .map(|(k, v)| Cbor::Array(vec![k.into(), v.into()]));
        let head = map([
            ("status", Cbor::Integer(status.into())),
            ("statusText", status_text(&response).into()),
            ("headers", Cbor::Array(headers.collect())),
            ("url", url.into()),
            ("redirected", Cbor::Bool(redirected)),
        ]);
        // Hands one chunk to the channel. When the time is up or the host cancels meanwhile the connection is closed at once, but the
        // write goes on: a message must not be cut in the middle.
        macro_rules! progress {
            ($chunk:expr) => {{
                let message = map([
                    ("jsonrpc", "2.0".into()),
                    ("method", "$/progress".into()),
                    ("params", map([("id", id.clone()), ("chunk", $chunk)])),
                ]);
                let mut write = std::pin::pin!(channel.send_values(&message));
                let stopped = tokio::select! {
                    biased;
                    r = &mut write => { r.map_err(|_| Over::Gone)?; None }
                    _ = &mut cancelled => Some(Over::Cancelled),
                    _ = sleep_until(end_by) => Some(Over::Ended("time-budget")),
                };
                if let Some(why) = stopped {
                    drop(response);
                    write.await.map_err(|_| Over::Gone)?;
                    return Err(why);
                }
            }};
        }
        progress!(map([("head", head)]));
        if method == "HEAD" || matches!(status, 204 | 205 | 304) {
            return Ok(());
        }
        // Room for what is around the bytes, on a channel with a small limit.
        let most = MAX_CHUNK.min(channel.max_message_bytes().saturating_sub(256).max(1));
        loop {
            let chunk = tokio::select! {
                biased;
                _ = &mut cancelled => return Err(Over::Cancelled),
                _ = sleep_until(end_by) => return Err(Over::Ended("time-budget")),
                c = response.chunk() => c.map_err(|_| Over::Ended("origin-error"))?,
            };
            let Some(chunk) = chunk else { return Ok(()) };
            if event.bytes + chunk.len() as u64 > self.options.max_response_bytes {
                return Err(Over::Ended("byte-budget"));
            }
            event.bytes += chunk.len() as u64;
            for piece in chunk.chunks(most) {
                progress!(Cbor::Bytes(piece.to_vec()));
            }
        }
    }

    /// The checks of section 1 that need no network, for the first request.
    fn read(&self, params: &Cbor) -> Result<Asked, Refused> {
        let bad = || Refused("bad-request", None);
        let text = |name: &str| match member(params, name) {
            Some(Cbor::Text(t)) => Some(t.as_str()),
            _ => None,
        };
        let target = form::parse_target(text("url").ok_or(Refused("bad-url", None))?, None)?;
        let body = match member(params, "body") {
            None => None,
            Some(Cbor::Bytes(b)) => Some(b.clone()),
            Some(_) => return Err(bad()),
        };
        let method = text("method").ok_or_else(bad)?;
        form::check_method(method, &self.options.methods, body.is_some())?;
        let follow = match text("redirect") {
            Some("follow") => true,
            Some("manual") => false,
            _ => return Err(bad()),
        };
        let headers = pairs(member(params, "headers")).ok_or_else(bad)?;
        let sent = form::request_headers(&headers, true, self.options.max_header_bytes)?;
        let size = body.as_ref().map_or(0, Vec::len);
        if size > self.options.max_request_bytes {
            let budget = ("budget", "fetch-request-bytes");
            return Err(Refused("budget-exceeded", Some(budget)));
        }
        if !self.options.allow_credentials && sent.iter().any(|(k, _)| k == "authorization") {
            return Err(Refused("credentials-not-allowed", None));
        }
        Ok(Asked {
            target,
            method: method.to_string(),
            headers,
            follow,
            body,
        })
    }

    /// The addresses to dial for one hop: a rule covers them and each is one that may be dialled. `followed`: a redirect led here.
    async fn addresses(
        &self,
        target: &Target,
        followed: bool,
        place: &Arc<OwnedSemaphorePermit>,
    ) -> Result<Vec<SocketAddr>, Refused> {
        let denied = if followed {
            "redirect-refused"
        } else {
            "no-grant"
        };
        let covered = self
            .rules
            .covers(&target.host, target.port)
            .ok_or(Refused(denied, None))?;
        if MAIL_PORTS.contains(&target.port) {
            return Err(Refused("port-blocked", None));
        }
        let literal: Option<IpAddr> = target.host.parse().ok();
        let found = match literal {
            Some(ip) => vec![ip],
            None => self.lookup(&target.host, place).await?,
        };
        // What is not public is for a rule that is that very address, asked for as an address: no name, block or `*` leads there.
        if !literal.is_some_and(|ip| self.rules.names_address(ip, target.port)) {
            let mut classes = found.iter().map(|ip| classify_address(*ip));
            if let Some(class) = classes.find(|c| *c != AddressClass::Public) {
                let class = ("addressClass", class.as_str());
                return Err(Refused("destination-refused", Some(class)));
            }
        }
        let to: Vec<_> = found
            .iter()
            .filter(|ip| covered.holds(**ip))
            .take(MAX_DIALLED)
            .map(|ip| SocketAddr::new(ip.to_canonical(), target.port))
            .collect();
        if to.is_empty() {
            return Err(Refused(denied, None));
        }
        Ok(to)
    }

    /// Every address of a name. The system's lookup cannot be interrupted, so it runs by itself and keeps the request's place until it
    /// has settled: otherwise a host could pile up lookups by asking and cancelling.
    async fn lookup(
        &self,
        name: &str,
        place: &Arc<OwnedSemaphorePermit>,
    ) -> Result<Vec<IpAddr>, Refused> {
        let (resolver, name, place) = (self.resolver.clone(), name.to_string(), place.clone());
        let work = tokio::spawn(async move {
            let found = resolver.lookup(&name).await;
            drop(place);
            found
        });
        match work.await {
            Ok(Ok(found)) if !found.is_empty() => Ok(found),
            Ok(Ok(_) | Err(LookupError::NotFound)) => Err(Refused("name-not-found", None)),
            _ => Err(Refused("lookup-failed", None)),
        }
    }

    /// Follow the request to its final head: the response, the method and URL of its hop, and whether a redirect was followed.
    async fn to_head(
        &self,
        asked: &Asked,
        place: &Arc<OwnedSemaphorePermit>,
        event: &mut FetchEvent,
    ) -> Result<(reqwest::Response, String, String, bool), Refused> {
        let mut target = asked.target.clone();
        let mut method = asked.method.clone();
        let mut body = asked.body.as_deref();
        let mut keep_authorization = true;
        let mut keep_content = true;
        let mut followed = 0;
        loop {
            event.host = Some(target.host.clone());
            event.port = target.port;
            let to = self.addresses(&target, followed > 0, place).await?;
            #[cfg(test)]
            let to = match &self.reroute {
                Some(f) => to.into_iter().map(f).collect(),
                None => to,
            };
            let most = self.options.max_header_bytes;
            let mut headers = form::request_headers(&asked.headers, keep_authorization, most)?;
            // The length is that of the body that is sent, never the number the host wrote.
            headers.retain(|(k, _)| k != "content-length" && (keep_content || k != "content-type"));
            let response = self.send(&target, &method, headers, body, to).await?;
            let status = response.status().as_u16();
            if !(200..=599).contains(&status) {
                return Err(Refused("bad-response", None));
            }
            let location = response.headers().get("location");
            let location = location.map(|v| latin1(v.as_bytes()));
            let next = form::next_request(&Step {
                first: &asked.target,
                from: &target,
                status,
                location: location.as_deref(),
                method: &method,
                body: body.is_some(),
                follow: asked.follow,
                followed,
                max_redirects: self.options.max_redirects,
            })?;
            let Some(next) = next else {
                return Ok((response, method, target.url.to_string(), followed > 0));
            };
            followed += 1;
            target = next.target;
            method = next.method;
            body = None;
            keep_authorization &= next.keep_authorization; // once off that origin it stays off, also on a way back
            keep_content &= !next.drop_content_headers;
        }
    }

    /// One request over one new connection to one of the addresses `to`, to the head of the response.
    async fn send(
        &self,
        target: &Target,
        method: &str,
        headers: Headers,
        body: Option<&[u8]>,
        to: Vec<SocketAddr>,
    ) -> Result<reqwest::Response, Refused> {
        let bad = || Refused("bad-request", None);
        let mut map = HeaderMap::new();
        map.insert("accept-encoding", HeaderValue::from_static("identity"));
        map.insert("connection", HeaderValue::from_static("close"));
        for (name, value) in &headers {
            let value: Vec<u8> = value.chars().map(|c| c as u8).collect(); // checked: one byte each
            map.insert(
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| bad())?,
                HeaderValue::from_bytes(&value).map_err(|_| bad())?,
            );
        }
        let empty = body.map_or(matches!(method, "POST" | "PUT" | "PATCH"), <[u8]>::is_empty);
        if empty {
            map.insert("content-length", HeaderValue::from_static("0")); // the client leaves it out
        }
        // A client for each hop: its resolver knows the addresses that were checked and nothing else.
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(self.tls.clone())
            .dns_resolver(Arc::new(Checked(to)))
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .no_proxy()
            .http1_only()
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .pool_max_idle_per_host(0)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| connect_failed("failed"))?;
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| bad())?;
        let (url, host) = to_dial(&target.url);
        if let Some(host) = host {
            map.insert("host", host);
        }
        let mut request = client.request(method, url).headers(map);
        if let Some(b) = body {
            request = request.body(b.to_vec());
        }
        request.send().await.map_err(|e| why_not(&e))
    }
}

/// The URL to give to the client. An address in it is dialled as it is, without the resolver, and an IPv4 address in its IPv6 form
/// (`[::ffff:a.b.c.d]`) cannot be dialled on every system (Windows). It becomes the IPv4 address, and `Host` stays what was asked for.
fn to_dial(asked: &url::Url) -> (url::Url, Option<HeaderValue>) {
    let mut url = asked.clone();
    let Some(url::Host::Ipv6(ip)) = asked.host() else {
        return (url, None);
    };
    let Some(v4) = ip.to_ipv4_mapped() else {
        return (url, None);
    };
    let name = asked.host_str().unwrap_or_default();
    let host = match asked.port() {
        Some(port) => format!("{name}:{port}"),
        None => name.to_string(),
    };
    match (url.set_ip_host(v4.into()), HeaderValue::from_str(&host)) {
        (Ok(()), Ok(host)) => (url, Some(host)),
        _ => (asked.clone(), None),
    }
}

/// The resolver of one hop's client: whatever name it is asked for, the addresses that were checked.
struct Checked(Vec<SocketAddr>);

impl reqwest::dns::Resolve for Checked {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let to: reqwest::dns::Addrs = Box::new(self.0.clone().into_iter());
        Box::pin(std::future::ready(Ok(to)))
    }
}

/// An error of the HTTP client as a refusal. No text of it goes further: it can name addresses of this network.
fn why_not(e: &reqwest::Error) -> Refused {
    if e.is_builder() {
        return Refused("bad-url", None);
    }
    let mut at: Option<&(dyn StdError + 'static)> = Some(e);
    while let Some(e) = at {
        let parse = |h: &hyper::Error| h.is_parse();
        if e.downcast_ref().is_some_and(parse) {
            return Refused("bad-response", None);
        }
        if let Some(rustls::Error::InvalidCertificate(_)) = e.downcast_ref() {
            return connect_failed("certificate");
        }
        at = e.source();
        if let Some(io) = e.downcast_ref::<io::Error>() {
            match io.kind() {
                io::ErrorKind::ConnectionRefused => return connect_failed("refused"),
                io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
                    return connect_failed("unreachable")
                }
                io::ErrorKind::TimedOut => return connect_failed("timeout"),
                _ => {}
            }
            // `source` of an `io::Error` skips the error it wraps.
            if let Some(inner) = io.get_ref() {
                at = Some(inner);
            }
        }
    }
    connect_failed("failed")
}

/// The reason phrase, when it is one that can be handed on.
fn status_text(response: &reqwest::Response) -> String {
    let own = response.extensions().get::<hyper::ext::ReasonPhrase>();
    let text = match own {
        Some(r) => latin1(r.as_bytes()),
        None => response
            .status()
            .canonical_reason()
            .unwrap_or("")
            .to_string(),
    };
    let plain = |c: char| matches!(c, '\t' | ' '..='~' | '\u{80}'..='\u{ff}');
    if text.chars().count() <= 256 && text.chars().all(plain) {
        text
    } else {
        String::new()
    }
}

/// Bytes of a header as text: one character for each byte.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

// ── messages ─────────────────────────────────────────────────────────

fn member<'a>(v: &'a Cbor, name: &str) -> Option<&'a Cbor> {
    let mut members = v.as_map()?.iter();
    members
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

fn map<const N: usize>(members: [(&str, Cbor); N]) -> Cbor {
    Cbor::Map(members.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

/// `[[name, value], ...]`, or `None` for anything else.
fn pairs(v: Option<&Cbor>) -> Option<Headers> {
    v?.as_array()?
        .iter()
        .map(|p| match p.as_array()?.as_slice() {
            [Cbor::Text(k), Cbor::Text(v)] => Some((k.clone(), v.clone())),
            _ => None,
        })
        .collect()
}

/// A request id as the key of a map.
fn key(id: &Cbor) -> String {
    format!("{id:?}")
}

fn reply(id: Cbor, kind: &str, value: Cbor) -> Cbor {
    map([("jsonrpc", "2.0".into()), ("id", id), (kind, value)])
}

fn error(id: Cbor, code: i64, message: &str, data: Option<Cbor>) -> Cbor {
    let mut members = vec![
        ("code".into(), Cbor::Integer(code.into())),
        ("message".into(), message.into()),
    ];
    members.extend(data.map(|d| ("data".into(), d)));
    reply(id, "error", Cbor::Map(members))
}

fn refusal(id: Cbor, why: &Refused) -> Cbor {
    let mut data = vec![("reason".into(), why.0.into())];
    data.extend(why.1.map(|(k, v)| (k.into(), v.into())));
    error(id, UNAUTHORIZED, why.0, Some(Cbor::Map(data)))
}

#[cfg(test)]
mod tests;
