//! The relay policy format, version 1 (`spec/relay-policy.md`, `spec/relay-policy.schema.json`,
//! `spec/relay-policy.vectors.json`; wsh #364), read in Rust.
//!
//! One JSON document says who may use a relay (`allowedOrigins`, `allowedKeys`), to which hosts and
//! ports (`destinations`, `ports`, `udp`, `addresses`), and with which caps (`caps`), plus the
//! optional `registryProxy`. This is the same reader as `src/relay-policy.mjs`
//! (`@johnhenry/wsh/relay-policy`), and both run the vectors file, so the two agree document by
//! document on what is valid and on the effective policy. It is the first part of `wsh wisp`
//! (wsh #368); [`crate::relay_guard`] is the second, and no command uses either yet.
//!
//! - [`parse_relay_policy`] / [`parse_relay_policy_value`]: a document to a [`RelayPolicy`], or a
//!   [`PolicyError`] naming the field. Never a partly understood policy.
//! - [`parse_stream_rules`] / [`parse_stream_rules_value`]: the embeddable block
//!   (`$defs/streamRules`); [`combine_stream_rules`] takes the stricter of two.
//! - [`RelayPolicy::refuse_all`]: what a missing or invalid document means.
//! - [`RelayPolicy::origin_allowed`], [`RelayPolicy::key_allowed`], [`RelayPolicy::port_allowed`],
//!   [`RelayPolicy::destination_allowed`], [`RelayPolicy::registry_allowed`]: the questions a relay
//!   asks. None of them resolves a name or classifies an address: the address a relay dials is
//!   checked separately ([`crate::gateway::address_class`]).
//! - [`load_relay_policy`]: read a file; missing, unreadable, empty, not JSON or invalid gives a
//!   policy that refuses everything, never "allow all" and never "the defaults".
//!
//! A [`RelayPolicy`] and a [`StreamRules`] have no public fields and no public constructor but the
//! functions above, so one that exists was validated.
//!
//! Where this reader is stricter than the JavaScript one: a document whose text is not valid UTF-8,
//! or that has an escaped lone surrogate (`"\ud800"`) in a string, does not parse here and is
//! refused; the JavaScript reader accepts both. The wording of an error can differ between the two;
//! the path it names is the same for a document with one mistake.

use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// The format version this module reads.
pub const RELAY_POLICY_VERSION: u64 = 1;

/// Refused whatever `ports` lists: a relay is never a mail relay.
pub const MAIL_PORTS: [u16; 3] = [25, 465, 587];

/// `ports` when the document does not say.
pub const DEFAULT_PORTS: [u16; 2] = [80, 443];

/// The bounds of a relay (`caps`). Counts are open streams; bytes are both directions;
/// `idle_timeout` is seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// Open streams of one client, over all its connections.
    pub per_client: u64,
    /// Open streams of the whole relay.
    pub total: u64,
    /// Open streams in one connection.
    pub streams_per_connection: u64,
    /// Bytes over the life of one connection, both directions, all its streams.
    pub bytes_per_connection: u64,
    /// Open streams of one client to one destination address (the address dialled).
    pub per_host: u64,
    /// Seconds without a byte either way before a stream, or an empty connection, ends.
    pub idle_timeout: u64,
}

/// `caps` when the document does not say, field by field.
pub const DEFAULT_CAPS: Caps = Caps {
    per_client: 32,
    total: 128,
    streams_per_connection: 32,
    bytes_per_connection: 1_073_741_824,
    per_host: 8,
    idle_timeout: 300,
};

/// The largest value each cap may take (the schema's `maximum`).
pub const CAP_MAXIMUMS: Caps = Caps {
    per_client: 1_000_000,
    total: 1_000_000,
    streams_per_connection: 1_000_000,
    bytes_per_connection: 1_099_511_627_776,
    per_host: 1_000_000,
    idle_timeout: 86_400,
};

impl Default for Caps {
    fn default() -> Self {
        DEFAULT_CAPS
    }
}

/// The cap names as the document writes them, in the order the format lists them.
const CAP_NAMES: [&str; 6] = [
    "perClient",
    "total",
    "streamsPerConnection",
    "bytesPerConnection",
    "perHost",
    "idleTimeout",
];

impl Caps {
    fn get(&self, name: &str) -> u64 {
        match name {
            "perClient" => self.per_client,
            "total" => self.total,
            "streamsPerConnection" => self.streams_per_connection,
            "bytesPerConnection" => self.bytes_per_connection,
            "perHost" => self.per_host,
            _ => self.idle_timeout,
        }
    }

    fn set(&mut self, name: &str, value: u64) {
        match name {
            "perClient" => self.per_client = value,
            "total" => self.total = value,
            "streamsPerConnection" => self.streams_per_connection = value,
            "bytesPerConnection" => self.bytes_per_connection = value,
            "perHost" => self.per_host = value,
            _ => self.idle_timeout = value,
        }
    }

    fn min(self, other: Caps) -> Caps {
        Caps {
            per_client: self.per_client.min(other.per_client),
            total: self.total.min(other.total),
            streams_per_connection: self
                .streams_per_connection
                .min(other.streams_per_connection),
            bytes_per_connection: self.bytes_per_connection.min(other.bytes_per_connection),
            per_host: self.per_host.min(other.per_host),
            idle_timeout: self.idle_timeout.min(other.idle_timeout),
        }
    }
}

/// An address class a relay may dial. Version 1 has one: globally routable unicast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressMode {
    /// `"public"`.
    Public,
}

impl AddressMode {
    /// The word the document uses.
    pub fn as_str(self) -> &'static str {
        "public"
    }
}

/// Why a document was refused: the field (`$.caps.perClient`) and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// The field, as a path from the document (`$`).
    pub path: String,
    /// What is wrong with it.
    pub message: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for PolicyError {}

type Res<T> = Result<T, PolicyError>;

fn fail<T>(path: &str, message: impl Into<String>) -> Res<T> {
    Err(PolicyError {
        path: path.to_string(),
        message: message.into(),
    })
}

/// The stream rules of a policy, and the whole of an embedded block: ports, UDP, address classes
/// and caps. It names nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRules {
    refuse_all: bool,
    reason: Option<String>,
    ports: Vec<(u16, u16)>,
    listed_mail_ports: Vec<u16>,
    udp: bool,
    addresses: Vec<AddressMode>,
    caps: Caps,
}

impl StreamRules {
    /// True for the rules of a missing or invalid document: nothing is served.
    pub fn refuses_all(&self) -> bool {
        self.refuse_all
    }

    /// Why everything is refused, when it is.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The allowed ports as merged `(low, high)` ranges, mail ports taken out.
    pub fn ports(&self) -> &[(u16, u16)] {
        &self.ports
    }

    /// The mail ports the document listed (they are refused all the same).
    pub fn listed_mail_ports(&self) -> &[u16] {
        &self.listed_mail_ports
    }

    /// Whether UDP streams are served at all.
    pub fn udp(&self) -> bool {
        self.udp
    }

    /// The address classes that may be dialled.
    pub fn addresses(&self) -> &[AddressMode] {
        &self.addresses
    }

    /// The caps, defaults filled in.
    pub fn caps(&self) -> Caps {
        self.caps
    }

    /// Is `port` allowed: in `ports`, never a mail port, and never under refuse-all?
    pub fn port_allowed(&self, port: u16) -> bool {
        if self.refuse_all || MAIL_PORTS.contains(&port) {
            return false;
        }
        self.ports.iter().any(|&(lo, hi)| port >= lo && port <= hi)
    }

    fn refuse_all(reason: &str) -> StreamRules {
        StreamRules {
            refuse_all: true,
            reason: Some(reason.to_string()),
            ports: Vec::new(),
            listed_mail_ports: Vec::new(),
            udp: false,
            addresses: vec![AddressMode::Public],
            caps: DEFAULT_CAPS,
        }
    }
}

/// `registryProxy`: an HTTP fetch to container registries, off unless enabled.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegistryProxy {
    enabled: bool,
    allow: Vec<String>,
}

impl RegistryProxy {
    /// Whether the proxy is on.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The registry hosts, as hostport patterns.
    pub fn allow(&self) -> &[String] {
        &self.allow
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatternKind {
    Name,
    Suffix,
    Ip,
}

/// A destination pattern as a matcher. `port: None` is `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern {
    kind: PatternKind,
    host: String,
    port: Option<u16>,
}

/// A validated relay policy with its defaults filled in, or the policy that refuses everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPolicy {
    description: Option<String>,
    allowed_origins: Vec<String>,
    allowed_keys: Vec<String>,
    key_fingerprints: Vec<String>,
    destinations: Option<Vec<String>>,
    rules: StreamRules,
    registry_proxy: RegistryProxy,
    destination_patterns: Option<Vec<Pattern>>,
    registry_patterns: Vec<Pattern>,
}

// ── text checks: the schema's patterns, written out ─────────────────

fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, with `_` also allowed inside when `underscore`.
fn is_label(label: &str, underscore: bool) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if !is_lower_alnum(b[0]) || !is_lower_alnum(b[b.len() - 1]) {
        return false;
    }
    b.iter()
        .all(|&c| is_lower_alnum(c) || c == b'-' || (underscore && c == b'_'))
}

/// `[1-9][0-9]{0,4}`
fn is_port_digits(text: &str) -> bool {
    let b = text.as_bytes();
    (1..=5).contains(&b.len()) && b[0] != b'0' && b.iter().all(u8::is_ascii_digit)
}

/// `\[[0-9a-f:.]+\]`
fn is_bracketed(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() >= 3
        && b[0] == b'['
        && b[b.len() - 1] == b']'
        && b[1..b.len() - 1]
            .iter()
            .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || c == b':' || c == b'.')
}

/// The schema's origin pattern. Gives the scheme, the host as written and the port text.
fn split_origin(text: &str) -> Option<(&'static str, &str, Option<&str>)> {
    let (scheme, rest) = if let Some(r) = text.strip_prefix("https://") {
        ("https:", r)
    } else if let Some(r) = text.strip_prefix("http://") {
        ("http:", r)
    } else {
        return None;
    };
    let (host, after) = if rest.starts_with('[') {
        let end = rest.find(']')?;
        (&rest[..=end], &rest[end + 1..])
    } else {
        match rest.find(':') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        }
    };
    let host_ok = if host.starts_with('[') {
        is_bracketed(host)
    } else {
        host.split('.').all(|l| is_label(l, false))
    };
    if !host_ok {
        return None;
    }
    let port = match after {
        "" => None,
        p => {
            let digits = p.strip_prefix(':')?;
            if !is_port_digits(digits) {
                return None;
            }
            Some(digits)
        }
    };
    Some((scheme, host, port))
}

/// The schema's hostport pattern. Gives the host as written and the port text (`*` or digits).
fn split_hostport(text: &str) -> Option<(&str, &str)> {
    let i = text.rfind(':')?;
    let (host, port) = (&text[..i], &text[i + 1..]);
    if port != "*" && !is_port_digits(port) {
        return None;
    }
    let host_ok = if let Some(suffix) = host.strip_prefix("*.") {
        let mut labels = 0;
        suffix.split('.').all(|l| {
            labels += 1;
            is_label(l, false)
        }) && labels >= 2
    } else if host.starts_with('[') {
        is_bracketed(host)
    } else {
        host.split('.').all(|l| is_label(l, true))
    };
    host_ok.then_some((host, port))
}

/// `[1-9][0-9]{0,4}-[1-9][0-9]{0,4}`
fn split_port_range(text: &str) -> Option<(u32, u32)> {
    let (lo, hi) = text.split_once('-')?;
    if !is_port_digits(lo) || !is_port_digits(hi) {
        return None;
    }
    Some((lo.parse().ok()?, hi.parse().ok()?))
}

// ── addresses as text: the parser of `src/address-class.mjs`, so both readers take the same spellings ──

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ip {
    V4([u8; 4]),
    V6([u8; 16]),
}

fn parse_v4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None; // no leading zeros: "010" is octal to some parsers
        }
        *slot = u8::try_from(part.parse::<u16>().ok()?).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn parse_v6(text: &str) -> Option<[u8; 16]> {
    if text.contains('%') {
        return None; // a zone id is local to the host's interfaces
    }
    let mut s = text.to_string();
    let mut tail = None;
    if let Some(last_colon) = s.rfind(':') {
        if s[last_colon..].contains('.') {
            tail = Some(parse_v4(&s[last_colon + 1..])?);
            s.truncate(last_colon + 1);
            s.push_str("0:0"); // two groups stand in for the dotted tail
        }
    }
    let halves: Vec<&str> = s.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let groups = |part: &str| -> Vec<String> {
        if part.is_empty() {
            Vec::new()
        } else {
            part.split(':').map(str::to_string).collect()
        }
    };
    let head = groups(halves[0]);
    let rest = if halves.len() == 2 {
        groups(halves[1])
    } else {
        Vec::new()
    };
    let is_group =
        |g: &String| (1..=4).contains(&g.len()) && g.bytes().all(|c| c.is_ascii_hexdigit());
    if !head.iter().chain(rest.iter()).all(is_group) {
        return None;
    }
    let mut words: Vec<u16> = Vec::with_capacity(8);
    let word = |g: &String| u16::from_str_radix(g, 16).unwrap_or(0);
    if halves.len() == 2 {
        if head.len() + rest.len() > 7 {
            return None;
        }
        words.extend(head.iter().map(word));
        words.resize(8 - rest.len(), 0);
        words.extend(rest.iter().map(word));
    } else {
        if head.len() != 8 {
            return None;
        }
        words.extend(head.iter().map(word));
    }
    let mut out = [0u8; 16];
    for (i, w) in words.iter().enumerate() {
        out[2 * i] = (w >> 8) as u8;
        out[2 * i + 1] = (w & 255) as u8;
    }
    if let Some(v4) = tail {
        out[12..].copy_from_slice(&v4);
    }
    Some(out)
}

fn parse_ip(text: &str) -> Option<Ip> {
    let t = js_trim(text);
    parse_v4(t).map(Ip::V4).or_else(|| parse_v6(t).map(Ip::V6))
}

/// An IP address in a spelling both readers take: canonical IPv4, any IPv6 without a zone.
pub(crate) fn parse_address(text: &str) -> Option<std::net::IpAddr> {
    Some(match parse_ip(text)? {
        Ip::V4(b) => std::net::IpAddr::from(b),
        Ip::V6(b) => std::net::IpAddr::from(b),
    })
}

/// What a cap counts a peer by, from the address its host reports: an address as an address (any
/// spelling, brackets allowed, an IPv4-mapped one as the IPv4 address it wraps, no zone), and
/// anything else trimmed, in lower case and without one trailing dot. The counterpart of
/// `peerAddressKey` in the Node host.
pub(crate) fn peer_address_key(text: &str) -> String {
    let t = js_trim(text);
    let bracketed = t.strip_prefix('[').and_then(|r| r.strip_suffix(']'));
    let bare = bracketed.unwrap_or(t);
    let (address, zone) = match bare.split_once('%') {
        Some((a, _)) => (a, true),
        None => (bare, false),
    };
    match parse_address(address) {
        Some(ip) if ip.is_ipv6() || (bracketed.is_none() && !zone) => ip.to_canonical().to_string(),
        _ => {
            let lower = t.to_lowercase();
            lower.strip_suffix('.').unwrap_or(&lower).to_string()
        }
    }
}

/// `String.prototype.trim`: Unicode white space, the line terminators and U+FEFF.
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

/// A mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4 address it wraps.
fn normalized(ip: Ip) -> Ip {
    match ip {
        Ip::V6(b) if b[..10].iter().all(|&x| x == 0) && b[10] == 0xff && b[11] == 0xff => {
            Ip::V4([b[12], b[13], b[14], b[15]])
        }
        other => other,
    }
}

fn same_address(a: &str, b: &str) -> bool {
    match (parse_ip(a), parse_ip(b)) {
        (Some(x), Some(y)) => normalized(x) == normalized(y),
        _ => false,
    }
}

// ── values ──────────────────────────────────────────────────────────

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
        Value::String(_) => "a string",
        Value::Number(_) => "a number",
        Value::Bool(_) => "a boolean",
    }
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| format!("{text:?}"))
}

/// What makes two list entries the same entry: their JSON text, with a number in one spelling
/// (`80` and `80.0` are one port).
fn entry_key(v: &Value) -> String {
    match v {
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e15 => format!("{}", f as i64),
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

fn list<'a>(v: &'a Value, path: &str, max_items: usize) -> Res<&'a Vec<Value>> {
    let Value::Array(items) = v else {
        return fail(path, format!("must be an array, not {}", type_name(v)));
    };
    if items.len() > max_items {
        return fail(path, format!("has more than {max_items} entries"));
    }
    let mut seen = std::collections::HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let key = entry_key(item);
        if seen.contains(&key) {
            return fail(
                &format!("{path}[{i}]"),
                format!("{key} is listed twice (entries are unique)"),
            );
        }
        seen.insert(key);
    }
    Ok(items)
}

fn string<'a>(v: &'a Value, path: &str, max_length: Option<usize>) -> Res<&'a str> {
    let Value::String(s) = v else {
        return fail(path, format!("must be a string, not {}", type_name(v)));
    };
    if let Some(max) = max_length {
        // Code points, as JSON Schema counts.
        if s.len() > max && s.chars().count() > max {
            return fail(path, format!("is longer than {max} characters"));
        }
    }
    Ok(s)
}

fn integer(v: &Value, path: &str, min: u64, max: u64) -> Res<u64> {
    let Value::Number(n) = v else {
        return fail(
            path,
            format!("must be a whole number, not {}", type_name(v)),
        );
    };
    // A double, as the JavaScript reader has it: `1.0` is the whole number 1.
    let f = n.as_f64().unwrap_or(f64::NAN);
    if !f.is_finite() || f.fract() != 0.0 {
        return fail(path, format!("must be a whole number, not {n}"));
    }
    if f < min as f64 || f > max as f64 {
        return fail(path, format!("must be from {min} to {max}"));
    }
    Ok(f as u64)
}

fn boolean(v: &Value, path: &str) -> Res<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        other => fail(
            path,
            format!("must be true or false, not {}", type_name(other)),
        ),
    }
}

fn object<'a>(v: &'a Value, path: &str) -> Res<&'a Map<String, Value>> {
    match v {
        Value::Object(m) => Ok(m),
        other => fail(path, format!("must be an object, not {}", type_name(other))),
    }
}

/// An all-digits-and-dots host is four canonical decimal octets; a bracketed one is an IPv6 address.
fn check_literal_host(host: &str, path: &str) -> Res<()> {
    if host.starts_with('[') {
        return match parse_ip(&host[1..host.len() - 1]) {
            Some(Ip::V6(_)) => Ok(()),
            _ => fail(path, format!("{host} is not an IPv6 address")),
        };
    }
    if !host.is_empty() && host.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        let octets: Vec<&str> = host.split('.').collect();
        let canonical = octets.len() == 4
            && octets.iter().all(|o| {
                (1..=3).contains(&o.len())
                    && (*o == "0" || !o.starts_with('0'))
                    && o.parse::<u16>().is_ok_and(|n| n <= 255)
            });
        if !canonical {
            return fail(
                path,
                format!("{host} is not four canonical decimal octets (spellings like 127.1 or 010.0.0.1 are refused)"),
            );
        }
    }
    Ok(())
}

fn hostport(v: &Value, path: &str) -> Res<String> {
    let s = string(v, path, Some(262))?;
    let Some((host, port)) = split_hostport(s) else {
        return fail(
            path,
            format!(
                "{} is not a hostport pattern (name:port, *.suffix:port with two or more labels after the star, a canonical IPv4 address, or [IPv6]; port a number or *; no bare *)",
                quoted(s)
            ),
        );
    };
    check_literal_host(host, path)?;
    if port != "*" && port.parse::<u32>().unwrap_or(u32::MAX) > 65535 {
        return fail(path, format!("port {port} is above 65535"));
    }
    Ok(s.to_string())
}

// ── the fields ──────────────────────────────────────────────────────

fn parse_origins(v: &Value, path: &str) -> Res<Vec<String>> {
    let mut out = Vec::new();
    for (i, o) in list(v, path, 256)?.iter().enumerate() {
        let p = format!("{path}[{i}]");
        let s = string(o, &p, Some(300))?;
        let Some((scheme, host, port)) = split_origin(s) else {
            return fail(
                &p,
                format!(
                    "{} is not an origin as a browser sends it (http(s)://host[:port], lower case, no path, no trailing slash, no wildcard)",
                    quoted(s)
                ),
            );
        };
        if let Some(port) = port {
            let n: u32 = port.parse().unwrap_or(u32::MAX);
            if n > 65535 {
                return fail(&p, format!("port {port} is above 65535"));
            }
            let default = if scheme == "https:" { 443 } else { 80 };
            if n == default {
                return fail(
                    &p,
                    format!("{s} writes the default port, so it could never equal an Origin header (write {scheme}//{host})"),
                );
            }
        }
        if host.starts_with('[') && !matches!(parse_ip(&host[1..host.len() - 1]), Some(Ip::V6(_))) {
            return fail(&p, format!("{host} is not an IPv6 address"));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

const POD_ID_LAST: &str = "AEIMQUYcgkosw048";
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn is_hex_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_pod_id_shape(key: &str) -> bool {
    key.len() == 43 && key.bytes().all(|c| BASE64URL.contains(&c))
}

/// A key in either spelling (a wsh fingerprint: 64 lower-case hex digits, or a pod id: the
/// base64url of the same 32 bytes) as 64 hex digits, or `None` when it is neither.
pub fn key_fingerprint(key: &str) -> Option<String> {
    if is_hex_key(key) {
        return Some(key.to_string());
    }
    if !is_pod_id_shape(key) || !POD_ID_LAST.contains(&key[42..]) {
        return None;
    }
    let mut hex = String::with_capacity(64);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in key.bytes() {
        let value = BASE64URL.iter().position(|&a| a == c)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            hex.push_str(&format!("{:02x}", (acc >> bits) & 0xff));
        }
        acc &= (1 << bits) - 1;
    }
    Some(hex)
}

fn parse_keys(v: &Value, path: &str) -> Res<Vec<String>> {
    let mut out = Vec::new();
    for (i, k) in list(v, path, 1024)?.iter().enumerate() {
        let p = format!("{path}[{i}]");
        let s = string(k, &p, Some(64))?;
        if !is_hex_key(s) && !is_pod_id_shape(s) {
            return fail(
                &p,
                format!(
                    "{} is not a key hash (a wsh fingerprint: 64 lower-case hex digits, or a pod id: 43 base64url characters)",
                    quoted(s)
                ),
            );
        }
        if s.len() == 43 && !POD_ID_LAST.contains(&s[42..]) {
            return fail(
                &p,
                format!("{s} is not the base64url of 32 bytes (its last character must be one of {POD_ID_LAST})"),
            );
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_ports(v: &Value, path: &str) -> Res<Vec<(u16, u16)>> {
    let mut out = Vec::new();
    for (i, e) in list(v, path, 256)?.iter().enumerate() {
        let p = format!("{path}[{i}]");
        match e {
            Value::Number(_) => {
                let port = integer(e, &p, 1, 65535)? as u16;
                out.push((port, port));
            }
            Value::String(s) if split_port_range(s).is_some() => {
                let (lo, hi) = split_port_range(s).unwrap_or((0, 0));
                if lo >= hi || hi > 65535 {
                    return fail(
                        &p,
                        format!(
                            "{} must be LOW-HIGH with LOW below HIGH and HIGH at most 65535 (one port is written as a number)",
                            quoted(s)
                        ),
                    );
                }
                out.push((lo as u16, hi as u16));
            }
            other => {
                return fail(
                    &p,
                    format!("must be a port (1-65535) or a range \"LOW-HIGH\", not {other}"),
                )
            }
        }
    }
    Ok(out)
}

/// Listed entries to merged ranges with the mail ports taken out, and which mail ports were listed.
fn resolve_ports(mut entries: Vec<(u16, u16)>) -> (Vec<(u16, u16)>, Vec<u16>) {
    entries.sort_by_key(|r| r.0);
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in entries {
        let (lo, hi) = (u32::from(lo), u32::from(hi));
        match merged.last_mut() {
            Some(last) if lo <= last.1 + 1 => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    let listed: Vec<u16> = MAIL_PORTS
        .iter()
        .copied()
        .filter(|&m| {
            merged
                .iter()
                .any(|&(lo, hi)| u32::from(m) >= lo && u32::from(m) <= hi)
        })
        .collect();
    let mut ranges = merged;
    for m in MAIL_PORTS.map(u32::from) {
        ranges = ranges
            .into_iter()
            .flat_map(|(lo, hi)| {
                if m < lo || m > hi {
                    return vec![(lo, hi)];
                }
                let mut out = Vec::new();
                if lo < m {
                    out.push((lo, m - 1));
                }
                if m < hi {
                    out.push((m + 1, hi));
                }
                out
            })
            .collect();
    }
    (
        ranges
            .into_iter()
            .map(|(lo, hi)| (lo as u16, hi as u16))
            .collect(),
        listed,
    )
}

fn parse_addresses(v: &Value, path: &str) -> Res<Vec<AddressMode>> {
    let items = list(v, path, 1)?;
    let Some(first) = items.first() else {
        return fail(path, "must name one address class: [\"public\"]");
    };
    if first.as_str() != Some("public") {
        return fail(
            &format!("{path}[0]"),
            format!("{first} is not an address class this version knows (version 1 has one mode: \"public\")"),
        );
    }
    Ok(vec![AddressMode::Public])
}

fn parse_caps(v: &Value, path: &str) -> Res<Caps> {
    let map = object(v, path)?;
    for k in map.keys() {
        if !CAP_NAMES.contains(&k.as_str()) {
            return fail(
                &format!("{path}.{k}"),
                "is not a cap (unknown fields are refused, not ignored)",
            );
        }
    }
    let mut caps = DEFAULT_CAPS;
    for name in CAP_NAMES {
        if let Some(value) = map.get(name) {
            let n = integer(value, &format!("{path}.{name}"), 1, CAP_MAXIMUMS.get(name))?;
            caps.set(name, n);
        }
    }
    Ok(caps)
}

fn parse_registry_proxy(v: &Value, path: &str) -> Res<RegistryProxy> {
    let map = object(v, path)?;
    for k in map.keys() {
        if k != "enabled" && k != "allow" {
            return fail(
                &format!("{path}.{k}"),
                "is not a field (unknown fields are refused, not ignored)",
            );
        }
    }
    let enabled = match map.get("enabled") {
        Some(e) => boolean(e, &format!("{path}.enabled"))?,
        None => false,
    };
    let mut allow = Vec::new();
    if let Some(a) = map.get("allow") {
        let p = format!("{path}.allow");
        for (i, e) in list(a, &p, 256)?.iter().enumerate() {
            allow.push(hostport(e, &format!("{p}[{i}]"))?);
        }
    }
    Ok(RegistryProxy { enabled, allow })
}

/// `ports`, `udp`, `addresses` and `caps` of `doc`; `prefix` is `"$."`.
fn parse_rules(doc: &Map<String, Value>, prefix: &str) -> Res<StreamRules> {
    let entries = match doc.get("ports") {
        Some(p) => parse_ports(p, &format!("{prefix}ports"))?,
        None => DEFAULT_PORTS.iter().map(|&p| (p, p)).collect(),
    };
    let (ports, listed_mail_ports) = resolve_ports(entries);
    let udp = match doc.get("udp") {
        Some(u) => boolean(u, &format!("{prefix}udp"))?,
        None => false,
    };
    let addresses = match doc.get("addresses") {
        Some(a) => parse_addresses(a, &format!("{prefix}addresses"))?,
        None => vec![AddressMode::Public],
    };
    let caps = match doc.get("caps") {
        Some(c) => parse_caps(c, &format!("{prefix}caps"))?,
        None => DEFAULT_CAPS,
    };
    Ok(StreamRules {
        refuse_all: false,
        reason: None,
        ports,
        listed_mail_ports,
        udp,
        addresses,
        caps,
    })
}

fn compile_pattern(entry: &str) -> Pattern {
    let i = entry.rfind(':').unwrap_or(entry.len());
    let host = &entry[..i];
    let port = entry.get(i + 1..).and_then(|p| p.parse::<u16>().ok());
    let (kind, host) = if let Some(suffix) = host.strip_prefix("*.") {
        (PatternKind::Suffix, suffix)
    } else if host.starts_with('[') {
        (PatternKind::Ip, &host[1..host.len() - 1])
    } else if parse_ip(host).is_some() {
        (PatternKind::Ip, host)
    } else {
        (PatternKind::Name, host)
    };
    Pattern {
        kind,
        host: host.to_string(),
        port,
    }
}

fn parse_text(text: &str) -> Res<Value> {
    serde_json::from_str(text).or_else(|e| {
        fail(
            "$",
            format!("not JSON ({e}); the file is plain JSON: no comments, no trailing commas"),
        )
    })
}

const TOP_FIELDS: [&str; 11] = [
    "$schema",
    "version",
    "description",
    "allowedOrigins",
    "allowedKeys",
    "destinations",
    "ports",
    "udp",
    "addresses",
    "caps",
    "registryProxy",
];
const RULE_FIELDS: [&str; 4] = ["ports", "udp", "addresses", "caps"];

/// Validate a relay policy document given as JSON text.
pub fn parse_relay_policy(text: &str) -> Result<RelayPolicy, PolicyError> {
    parse_relay_policy_value(&parse_text(text)?)
}

/// Validate a relay policy document given as a parsed value. It implements the schema (types,
/// patterns, limits, `version` required, unknown fields refused at every level) and the spec's
/// rules beyond the schema.
pub fn parse_relay_policy_value(doc: &Value) -> Result<RelayPolicy, PolicyError> {
    let Value::Object(map) = doc else {
        return fail(
            "$",
            format!("the policy must be a JSON object, not {}", type_name(doc)),
        );
    };
    for k in map.keys() {
        if !TOP_FIELDS.contains(&k.as_str()) {
            return fail(
                &format!("$.{k}"),
                "unknown field (unknown fields are refused, not ignored)",
            );
        }
    }
    let Some(version) = map.get("version") else {
        return fail(
            "$.version",
            format!("is required (this reader knows version {RELAY_POLICY_VERSION})"),
        );
    };
    if !matches!(version, Value::Number(n) if n.as_f64() == Some(RELAY_POLICY_VERSION as f64)) {
        return fail(
            "$.version",
            format!("{version} is not a version this reader knows ({RELAY_POLICY_VERSION}); refusing everything"),
        );
    }
    if let Some(s) = map.get("$schema") {
        string(s, "$.$schema", None)?;
    }
    let description = match map.get("description") {
        Some(d) => Some(string(d, "$.description", Some(1024))?.to_string()),
        None => None,
    };
    let allowed_origins = match map.get("allowedOrigins") {
        Some(o) => parse_origins(o, "$.allowedOrigins")?,
        None => Vec::new(),
    };
    let allowed_keys = match map.get("allowedKeys") {
        Some(k) => parse_keys(k, "$.allowedKeys")?,
        None => Vec::new(),
    };
    let destinations = match map.get("destinations") {
        Some(d) => {
            let mut out = Vec::new();
            for (i, e) in list(d, "$.destinations", 1024)?.iter().enumerate() {
                out.push(hostport(e, &format!("$.destinations[{i}]"))?);
            }
            Some(out)
        }
        None => None,
    };
    let rules = parse_rules(map, "$.")?;
    let registry_proxy = match map.get("registryProxy") {
        Some(r) => parse_registry_proxy(r, "$.registryProxy")?,
        None => RegistryProxy::default(),
    };
    let mut key_fingerprints: Vec<String> = Vec::new();
    for fp in allowed_keys.iter().filter_map(|k| key_fingerprint(k)) {
        if !key_fingerprints.contains(&fp) {
            key_fingerprints.push(fp);
        }
    }
    Ok(RelayPolicy {
        description,
        destination_patterns: destinations
            .as_ref()
            .map(|d| d.iter().map(|e| compile_pattern(e)).collect()),
        registry_patterns: registry_proxy
            .allow
            .iter()
            .map(|e| compile_pattern(e))
            .collect(),
        allowed_origins,
        allowed_keys,
        key_fingerprints,
        destinations,
        rules,
        registry_proxy,
    })
}

/// Validate an embeddable block (`$defs/streamRules`) given as JSON text.
pub fn parse_stream_rules(text: &str) -> Result<StreamRules, PolicyError> {
    parse_stream_rules_value(&parse_text(text)?)
}

/// Validate an embeddable block, `$defs/streamRules`: `ports`, `udp`, `addresses`, `caps` and
/// nothing else (no `version`, no who-fields, no `destinations`, no `registryProxy`: the enclosing
/// document has those).
pub fn parse_stream_rules_value(doc: &Value) -> Result<StreamRules, PolicyError> {
    let Value::Object(map) = doc else {
        return fail(
            "$",
            format!(
                "a stream-rules block must be a JSON object, not {}",
                type_name(doc)
            ),
        );
    };
    for k in map.keys() {
        if !RULE_FIELDS.contains(&k.as_str()) {
            return fail(
                &format!("$.{k}"),
                "is not a stream rule (a block has only ports, udp, addresses and caps; it names nobody and has no version)",
            );
        }
    }
    parse_rules(map, "$.")
}

/// The stricter of two sets of stream rules, field by field: ports in both, UDP only if both, the
/// smaller of each cap. What a provider's ceiling and a grant's block become together. If either
/// refuses everything, so does the result.
pub fn combine_stream_rules(a: &StreamRules, b: &StreamRules) -> StreamRules {
    if a.refuse_all || b.refuse_all {
        let reason = if a.refuse_all { &a.reason } else { &b.reason };
        return StreamRules::refuse_all(reason.as_deref().unwrap_or(""));
    }
    let mut ports = Vec::new();
    for &(alo, ahi) in &a.ports {
        for &(blo, bhi) in &b.ports {
            let (lo, hi) = (alo.max(blo), ahi.min(bhi));
            if lo <= hi {
                ports.push((lo, hi));
            }
        }
    }
    ports.sort_by_key(|r| r.0);
    StreamRules {
        refuse_all: false,
        reason: None,
        ports,
        listed_mail_ports: MAIL_PORTS
            .iter()
            .copied()
            .filter(|m| a.listed_mail_ports.contains(m) || b.listed_mail_ports.contains(m))
            .collect(),
        udp: a.udp && b.udp,
        addresses: vec![AddressMode::Public],
        caps: a.caps.min(b.caps),
    }
}

/// A host as a stream names it, ready to compare: brackets off an address, a name in lower case
/// without its trailing dot.
fn normalize_name(host: &str) -> Option<String> {
    let mut h = js_trim(host);
    if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
        h = &h[1..h.len() - 1];
    }
    if parse_ip(h).is_some() {
        return Some(h.to_string());
    }
    let lower = h.to_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    (!name.is_empty()).then(|| name.to_string())
}

fn host_matches(p: &Pattern, host: &str) -> bool {
    let is_ip = parse_ip(host).is_some();
    match p.kind {
        PatternKind::Ip => is_ip && same_address(&p.host, host),
        _ if is_ip => false, // a name pattern never matches an address, and no rule resolves anything
        PatternKind::Name => host == p.host,
        PatternKind::Suffix => {
            host.len() > p.host.len() + 1 && host.ends_with(&format!(".{}", p.host))
        }
    }
}

fn any_pattern(patterns: &[Pattern], host: &str, port: u16) -> bool {
    let Some(h) = normalize_name(host) else {
        return false;
    };
    patterns
        .iter()
        .any(|p| p.port.is_none_or(|x| x == port) && host_matches(p, &h))
}

impl RelayPolicy {
    /// The policy of a relay whose document was missing or invalid: every client and every stream
    /// is refused. `reason` says why.
    pub fn refuse_all(reason: &str) -> RelayPolicy {
        RelayPolicy {
            description: None,
            allowed_origins: Vec::new(),
            allowed_keys: Vec::new(),
            key_fingerprints: Vec::new(),
            destinations: Some(Vec::new()),
            rules: StreamRules::refuse_all(reason),
            registry_proxy: RegistryProxy::default(),
            destination_patterns: Some(Vec::new()),
            registry_patterns: Vec::new(),
        }
    }

    /// True for the policy of a missing or invalid document.
    pub fn refuses_all(&self) -> bool {
        self.rules.refuse_all
    }

    /// Why everything is refused, when it is.
    pub fn reason(&self) -> Option<&str> {
        self.rules.reason()
    }

    /// The format version of the document.
    pub fn version(&self) -> u64 {
        RELAY_POLICY_VERSION
    }

    /// The document's free text for people.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The listed origins, as written.
    pub fn allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    /// The listed keys, as written (either spelling).
    pub fn allowed_keys(&self) -> &[String] {
        &self.allowed_keys
    }

    /// Every listed key as 64 hex digits, each once.
    pub fn key_fingerprints(&self) -> &[String] {
        &self.key_fingerprints
    }

    /// The destination patterns, or `None` when the document has no `destinations`: any host the
    /// address and port rules admit.
    pub fn destinations(&self) -> Option<&[String]> {
        self.destinations.as_deref()
    }

    /// Ports, UDP, address classes and caps.
    pub fn rules(&self) -> &StreamRules {
        &self.rules
    }

    /// The allowed ports as merged `(low, high)` ranges, mail ports taken out.
    pub fn ports(&self) -> &[(u16, u16)] {
        self.rules.ports()
    }

    /// The mail ports the document listed (they are refused all the same).
    pub fn listed_mail_ports(&self) -> &[u16] {
        self.rules.listed_mail_ports()
    }

    /// Whether UDP streams are served at all.
    pub fn udp(&self) -> bool {
        self.rules.udp
    }

    /// The address classes that may be dialled.
    pub fn addresses(&self) -> &[AddressMode] {
        self.rules.addresses()
    }

    /// The caps, defaults filled in.
    pub fn caps(&self) -> Caps {
        self.rules.caps
    }

    /// `registryProxy`, defaults filled in.
    pub fn registry_proxy(&self) -> &RegistryProxy {
        &self.registry_proxy
    }

    /// True when no origin and no key is listed, so every client is refused.
    pub fn admits_nobody(&self) -> bool {
        self.allowed_origins.is_empty() && self.allowed_keys.is_empty()
    }

    /// Is `port` allowed: in `ports`, never a mail port, and never under refuse-all?
    pub fn port_allowed(&self, port: u16) -> bool {
        self.rules.port_allowed(port)
    }

    /// Is this `Origin` header listed, byte for byte? A missing origin never is.
    pub fn origin_allowed(&self, origin: Option<&str>) -> bool {
        match origin {
            Some(o) if !self.refuses_all() => self.allowed_origins.iter().any(|a| a == o),
            _ => false,
        }
    }

    /// Is this key (a wsh fingerprint or a pod id: either spelling) listed?
    pub fn key_allowed(&self, key: &str) -> bool {
        if self.refuses_all() {
            return false;
        }
        key_fingerprint(key).is_some_and(|fp| self.key_fingerprints.contains(&fp))
    }

    /// May a stream name `host:port` as far as `destinations` goes? True when the policy has no
    /// `destinations` (then only the port and address rules decide). A name pattern matches the
    /// name, never an address it resolves to, and the reverse. This answers for `destinations`
    /// only: the caller still asks [`RelayPolicy::port_allowed`] and checks the address it dials.
    pub fn destination_allowed(&self, host: &str, port: u16) -> bool {
        if self.refuses_all() {
            return false;
        }
        match &self.destination_patterns {
            None => true,
            Some(patterns) => any_pattern(patterns, host, port),
        }
    }

    /// May the registry proxy fetch from `host:port` (enabled, and listed)?
    pub fn registry_allowed(&self, host: &str, port: u16) -> bool {
        if self.refuses_all() || !self.registry_proxy.enabled {
            return false;
        }
        any_pattern(&self.registry_patterns, host, port)
    }

    /// Exactly what the policy allows, one line per thing, as a relay prints it on start: the same
    /// lines `describeRelayPolicy` gives. `url` is where the relay listens, `source` the policy
    /// file.
    pub fn describe(&self, url: Option<&str>, source: Option<&str>) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(url) = url {
            lines.push(format!("listening on {url} (loopback only)"));
        }
        lines.push(format!(
            "policy file: {}",
            source.unwrap_or("(given in code)")
        ));
        if self.refuses_all() {
            lines.push(format!(
                "REFUSING EVERYTHING: {}",
                self.reason().unwrap_or("")
            ));
            return lines;
        }
        let join = |items: &[String], empty: &str| {
            if items.is_empty() {
                empty.to_string()
            } else {
                items.join(", ")
            }
        };
        if self.admits_nobody() {
            lines.push(
                "ADMITS NOBODY: no origin and no key is listed, so every client is refused"
                    .to_string(),
            );
        }
        lines.push(format!(
            "origins: {}",
            join(&self.allowed_origins, "(none)")
        ));
        if !self.allowed_keys.is_empty() {
            lines.push(format!("keys: {}", self.allowed_keys.join(", ")));
        }
        lines.push(format!(
            "destinations: {}",
            match &self.destinations {
                None => "any host the address and port rules admit".to_string(),
                Some(d) => join(d, "(none)"),
            }
        ));
        lines.push("addresses: public only, judged on the address actually dialled (private, loopback, link-local, metadata and the like are refused)".to_string());
        let mail = |ports: &[u16]| {
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        lines.push(format!(
            "ports: {}; mail ports {} always refused{}",
            if self.ports().is_empty() {
                "(none)".to_string()
            } else {
                format_ports(self.ports())
            },
            mail(&MAIL_PORTS),
            if self.listed_mail_ports().is_empty() {
                String::new()
            } else {
                format!(" (listed but refused: {})", mail(self.listed_mail_ports()))
            }
        ));
        lines.push(format!(
            "udp: {}",
            if self.udp() { "ON" } else { "off (TCP only)" }
        ));
        let c = self.caps();
        lines.push(format!(
            "caps: {} streams per client, {} streams in total, {} streams per connection, {} bytes per connection, {} streams per destination host, idle cut after {} s",
            c.per_client, c.total, c.streams_per_connection, c.bytes_per_connection, c.per_host, c.idle_timeout
        ));
        if self.registry_proxy.enabled {
            lines.push(format!(
                "registry proxy: ON for {}; the relay sees those requests and responses",
                join(&self.registry_proxy.allow, "(no host: it serves nothing)")
            ));
        }
        lines
    }
}

/// Ports as text: `80, 443, 8000-8100`.
pub fn format_ports(ranges: &[(u16, u16)]) -> String {
    ranges
        .iter()
        .map(|&(lo, hi)| {
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What [`load_relay_policy`] read: the policy to apply, and why it refuses everything if the file
/// was not a valid policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRelayPolicy {
    /// The file that was asked for, if one was.
    pub source: Option<PathBuf>,
    /// Why the file gave no policy. `None` when it did.
    pub error: Option<String>,
    /// Always something a relay can apply: the document, or a policy that refuses everything.
    pub policy: RelayPolicy,
}

impl LoadedRelayPolicy {
    /// Did the file hold a valid policy?
    pub fn ok(&self) -> bool {
        self.error.is_none()
    }

    fn refused(source: Option<&Path>, error: String) -> LoadedRelayPolicy {
        LoadedRelayPolicy {
            source: source.map(Path::to_path_buf),
            policy: RelayPolicy::refuse_all(&error),
            error: Some(error),
        }
    }
}

/// Read a policy file once. A file that is missing, unreadable, empty, not UTF-8, not JSON or not a
/// valid policy gives a policy that refuses everything, with the reason; this never fails for
/// those. Call it again to read the file again: a file that is now missing or invalid gives
/// refuse-all, never the earlier policy.
pub fn load_relay_policy(file: Option<&Path>) -> LoadedRelayPolicy {
    let Some(path) = file.filter(|p| !p.as_os_str().is_empty()) else {
        return LoadedRelayPolicy::refused(None, "no policy file was given".to_string());
    };
    let shown = path.display();
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return LoadedRelayPolicy::refused(Some(path), format!("{shown}: no such file"))
        }
        Err(e) => {
            return LoadedRelayPolicy::refused(Some(path), format!("{shown}: cannot be read ({e})"))
        }
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return LoadedRelayPolicy::refused(Some(path), format!("{shown}: the file is not UTF-8"));
    };
    if js_trim(&text).is_empty() {
        return LoadedRelayPolicy::refused(Some(path), format!("{shown}: the file is empty"));
    }
    match parse_relay_policy(&text) {
        Ok(policy) => LoadedRelayPolicy {
            source: Some(path.to_path_buf()),
            error: None,
            policy,
        },
        Err(e) => LoadedRelayPolicy::refused(Some(path), format!("{shown}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The vectors the JavaScript reader runs too (`test/relay-policy.test.mjs`).
    const VECTORS: &str = include_str!("../../../spec/relay-policy.vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("the vectors file is JSON")
    }

    fn caps_json(c: Caps) -> Value {
        json!({
            "perClient": c.per_client, "total": c.total, "streamsPerConnection": c.streams_per_connection,
            "bytesPerConnection": c.bytes_per_connection, "perHost": c.per_host, "idleTimeout": c.idle_timeout,
        })
    }

    fn ports_json(ports: &[(u16, u16)]) -> Value {
        Value::Array(ports.iter().map(|&(lo, hi)| json!([lo, hi])).collect())
    }

    fn addresses_json(a: &[AddressMode]) -> Value {
        Value::Array(a.iter().map(|m| json!(m.as_str())).collect())
    }

    /// The effective policy's fields as the vectors write them.
    fn effective_of(p: &RelayPolicy) -> Value {
        json!({
            "allowedOrigins": p.allowed_origins(),
            "allowedKeys": p.allowed_keys(),
            "destinations": p.destinations(),
            "ports": ports_json(p.ports()),
            "udp": p.udp(),
            "addresses": addresses_json(p.addresses()),
            "caps": caps_json(p.caps()),
            "registryProxy": { "enabled": p.registry_proxy().enabled(), "allow": p.registry_proxy().allow() },
            "admitsNobody": p.admits_nobody(),
        })
    }

    fn rules_of(r: &StreamRules) -> Value {
        json!({ "ports": ports_json(r.ports()), "udp": r.udp(), "addresses": addresses_json(r.addresses()), "caps": caps_json(r.caps()) })
    }

    fn ok(doc: Value) -> RelayPolicy {
        let mut full = json!({ "version": 1 });
        for (k, v) in doc.as_object().unwrap() {
            full[k] = v.clone();
        }
        parse_relay_policy_value(&full).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn the_constants_are_the_vectors_file_s() {
        let v = vectors();
        assert_eq!(json!(MAIL_PORTS), v["mailPorts"]);
        assert_eq!(caps_json(DEFAULT_CAPS), v["defaults"]["caps"]);
        let defaults: Vec<(u16, u16)> = DEFAULT_PORTS.iter().map(|&p| (p, p)).collect();
        assert_eq!(ports_json(&defaults), v["defaults"]["ports"]);
        assert_eq!(json!(RELAY_POLICY_VERSION), v["version"]);
    }

    #[test]
    fn every_valid_vector_resolves_to_its_effective_policy() {
        let v = vectors();
        let valid = v["valid"].as_array().unwrap();
        assert!(valid.len() >= 10, "the vectors file is read");
        for case in valid {
            let name = case["name"].as_str().unwrap();
            let policy = parse_relay_policy_value(&case["document"])
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!policy.refuses_all(), "{name}");
            assert_eq!(effective_of(&policy), case["effective"], "{name}");
            // The same document as text parses the same.
            let again = parse_relay_policy(&case["document"].to_string()).unwrap();
            assert_eq!(effective_of(&again), case["effective"], "{name} as text");
        }
    }

    #[test]
    fn every_invalid_vector_is_refused_whole_and_names_a_field() {
        let v = vectors();
        let invalid = v["invalid"].as_array().unwrap();
        assert!(invalid.len() >= 44, "the vectors file is read");
        let (mut by_schema, mut by_rule) = (0, 0);
        for case in invalid {
            let name = case["name"].as_str().unwrap();
            match case["by"].as_str() {
                Some("schema") => by_schema += 1,
                Some("rule") => by_rule += 1,
                other => panic!("{name}: by {other:?}"),
            }
            let e = parse_relay_policy_value(&case["document"])
                .expect_err(&format!("{name} must be refused"));
            assert!(e.path.starts_with('$'), "{name}: {e}");
            assert!(
                e.to_string().starts_with(&format!("{}: ", e.path)),
                "{name}"
            );
            assert!(
                parse_relay_policy(&case["document"].to_string()).is_err(),
                "{name} as text"
            );
        }
        assert!(by_schema > 0 && by_rule > 0);
    }

    #[test]
    fn unparseable_text_is_refused_as_not_json() {
        let v = vectors();
        let cases = v["unparseable"].as_array().unwrap();
        assert_eq!(cases.len(), 3);
        for case in cases {
            let e = parse_relay_policy(case["text"].as_str().unwrap()).unwrap_err();
            assert_eq!(e.path, "$", "{}", case["name"]);
            assert!(e.message.contains("not JSON"), "{}: {e}", case["name"]);
        }
    }

    #[test]
    fn the_stream_rules_vectors() {
        let v = vectors();
        let valid = v["streamRules"]["valid"].as_array().unwrap();
        let invalid = v["streamRules"]["invalid"].as_array().unwrap();
        assert!(!valid.is_empty() && !invalid.is_empty());
        for case in valid {
            let rules = parse_stream_rules_value(&case["rules"])
                .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            assert_eq!(rules_of(&rules), case["effective"], "{}", case["name"]);
        }
        for case in invalid {
            assert!(
                parse_stream_rules_value(&case["rules"]).is_err(),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn ports_listed_ones_only_mail_ports_never() {
        let p = ok(json!({ "allowedOrigins": ["https://a.example"], "ports": ["20-600", 8080] }));
        for port in [20, 24, 26, 464, 466, 586, 588, 600, 8080] {
            assert!(p.port_allowed(port), "{port}");
        }
        for port in [19, 25, 465, 587, 601, 8079, 0, 65535] {
            assert!(!p.port_allowed(port), "{port}");
        }
        assert_eq!(p.listed_mail_ports(), [25, 465, 587]);
        assert!(!RelayPolicy::refuse_all("x").port_allowed(443));
        // Neighbours merge, as in the JavaScript reader.
        assert_eq!(
            ok(json!({ "ports": [80, 81, "82-90"] })).ports(),
            [(80, 90)]
        );
        // A whole number written with a fraction part is that number, and the same entry.
        assert_eq!(ok(json!({ "ports": [443.0] })).ports(), [(443, 443)]);
        assert!(parse_relay_policy(r#"{ "version": 1, "ports": [443, 443.0] }"#).is_err());
        assert!(parse_relay_policy(r#"{ "version": 1.0 }"#).is_ok());
    }

    #[test]
    fn origins_match_byte_for_byte() {
        let p = ok(json!({ "allowedOrigins": ["https://a.example", "http://localhost:5173"] }));
        assert!(p.origin_allowed(Some("https://a.example")));
        assert!(p.origin_allowed(Some("http://localhost:5173")));
        for o in [
            "https://A.example",
            "https://a.example/",
            "http://a.example",
            "null",
        ] {
            assert!(!p.origin_allowed(Some(o)), "{o}");
        }
        assert!(!p.origin_allowed(None));
    }

    #[test]
    fn keys_match_in_either_spelling() {
        // One key in its two spellings, from the vectors.
        let v = vectors();
        let case = v["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "peer-link-relay")
            .unwrap();
        let keys = case["document"]["allowedKeys"].as_array().unwrap();
        let (fp, pod_id) = (keys[0].as_str().unwrap(), keys[1].as_str().unwrap());
        assert_eq!(key_fingerprint(pod_id).as_deref(), Some(fp));
        assert_eq!(key_fingerprint(fp).as_deref(), Some(fp));
        let both = parse_relay_policy_value(&case["document"]).unwrap();
        assert_eq!(
            both.key_fingerprints(),
            [fp.to_string()],
            "two spellings admit one peer"
        );
        for doc in [
            json!({ "allowedKeys": [fp] }),
            json!({ "allowedKeys": [pod_id] }),
        ] {
            let p = ok(doc);
            assert!(p.key_allowed(fp) && p.key_allowed(pod_id));
            assert!(!p.key_allowed(&"b".repeat(64)));
            assert!(!p.key_allowed("not a key"));
            assert!(!p.admits_nobody());
        }
        assert_eq!(key_fingerprint(&"A".repeat(64)), None);
    }

    /// The `relay-destination` class of the shared `host:port` vectors.
    #[test]
    fn the_hostport_vectors_hold_for_destinations() {
        let v: Value = serde_json::from_str(include_str!("../../../spec/hostport.vectors.json"))
            .expect("the vectors file is JSON");
        let with = |pattern: &str| {
            parse_relay_policy_value(&json!({
                "version": 1,
                "allowedOrigins": ["https://a.example"],
                "destinations": [pattern],
            }))
        };
        for case in v["patterns"].as_array().unwrap() {
            let pattern = case["pattern"].as_str().unwrap();
            let want = &case["accepted"]["relay-destination"];
            assert_eq!(with(pattern).is_ok(), *want, "{pattern:?}");
        }
        for case in v["matches"].as_array().unwrap() {
            let Some(want) = case["matches"]["relay-destination"].as_bool() else {
                continue; // this class does not accept the pattern
            };
            let pattern = case["pattern"].as_str().unwrap();
            let host = case["host"].as_str().unwrap();
            let port = u16::try_from(case["port"].as_u64().unwrap()).unwrap();
            let policy = with(pattern).unwrap();
            assert_eq!(
                policy.destination_allowed(host, port),
                want,
                "{pattern:?} against {host}:{port}"
            );
        }
    }

    #[test]
    fn destinations_match_as_written() {
        let any = ok(json!({ "allowedOrigins": ["https://a.example"] }));
        assert_eq!(any.destinations(), None);
        assert!(any.destination_allowed("anything.example", 443));
        let p = ok(json!({
            "allowedOrigins": ["https://a.example"],
            "ports": [80, 443, 8443],
            "destinations": ["api.example.com:443", "*.cdn.example.net:*", "203.0.113.7:8443", "[2001:db8::1]:443"],
        }));
        let yes = [
            ("api.example.com", 443),
            ("API.example.com.", 443),
            ("img.cdn.example.net", 80),
            ("a.b.cdn.example.net", 8443),
            ("203.0.113.7", 8443),
            ("2001:db8::1", 443),
            ("[2001:db8:0::1]", 443),
            ("::ffff:203.0.113.7", 8443),
        ];
        let no = [
            ("api.example.com", 80),
            ("example.com", 443),
            ("cdn.example.net", 80),
            ("evilcdn.example.net", 80),
            ("203.0.113.7", 443),
            ("203.0.113.8", 8443),
            ("2001:db8::2", 443),
            ("", 443),
        ];
        for (h, port) in yes {
            assert!(p.destination_allowed(h, port), "{h}:{port}");
        }
        for (h, port) in no {
            assert!(!p.destination_allowed(h, port), "{h}:{port}");
        }
        // A name pattern never matches an address, even one the name would resolve to.
        let named = ok(
            json!({ "allowedOrigins": ["https://a.example"], "destinations": ["localhost:443"] }),
        );
        assert!(!named.destination_allowed("127.0.0.1", 443));
        assert!(!RelayPolicy::refuse_all("x").destination_allowed("api.example.com", 443));
        let none = ok(json!({ "allowedOrigins": ["https://a.example"], "destinations": [] }));
        assert_eq!(none.destinations(), Some(&[][..]));
        assert!(!none.destination_allowed("a.example", 443));
    }

    #[test]
    fn the_registry_proxy_fetches_only_when_enabled_and_listed() {
        let off = ok(json!({ "registryProxy": { "allow": ["registry.example:443"] } }));
        assert!(!off.registry_allowed("registry.example", 443));
        let on = ok(
            json!({ "registryProxy": { "enabled": true, "allow": ["registry.example:443", "*.blobs.example:443"] } }),
        );
        assert!(on.registry_allowed("registry.example", 443));
        assert!(on.registry_allowed("eu.blobs.example", 443));
        assert!(!on.registry_allowed("registry.example", 80));
        assert!(!on.registry_allowed("other.example", 443));
    }

    #[test]
    fn combine_takes_the_stricter_of_each_field() {
        let ceiling = parse_stream_rules_value(&json!({ "ports": ["400-500", 8080], "udp": true, "caps": { "total": 64, "perClient": 16 } })).unwrap();
        let grant = parse_stream_rules_value(
            &json!({ "ports": [443, 8080, 9000], "caps": { "perClient": 32, "idleTimeout": 60 } }),
        )
        .unwrap();
        let both = combine_stream_rules(&ceiling, &grant);
        assert_eq!(both.ports(), [(443, 443), (8080, 8080)]);
        assert!(!both.udp());
        assert_eq!(
            both.caps(),
            Caps {
                total: 64,
                per_client: 16,
                idle_timeout: 60,
                ..DEFAULT_CAPS
            }
        );
        let gone = RelayPolicy::refuse_all("gone");
        let refused = combine_stream_rules(&both, gone.rules());
        assert!(refused.refuses_all());
        assert_eq!(refused.reason(), Some("gone"));
        assert!(!refused.port_allowed(443));
    }

    #[test]
    fn the_size_limits_hold() {
        let make = |field: &str, n: usize| -> Value {
            let items: Vec<Value> = (0..n)
                .map(|i| match field {
                    "allowedOrigins" => json!(format!("https://h{i}.example")),
                    "allowedKeys" => json!(format!("{i:064x}")),
                    "destinations" => json!(format!("h{i}.example:443")),
                    _ => json!(1000 + i),
                })
                .collect();
            json!({ "version": 1, field: items })
        };
        for (field, max) in [
            ("allowedOrigins", 256),
            ("allowedKeys", 1024),
            ("destinations", 1024),
            ("ports", 256),
        ] {
            assert!(
                parse_relay_policy_value(&make(field, max)).is_ok(),
                "{field}: {max}"
            );
            let e = parse_relay_policy_value(&make(field, max + 1)).unwrap_err();
            assert!(e.message.contains("more than"), "{field}: {e}");
        }
        assert!(parse_relay_policy_value(
            &json!({ "version": 1, "description": "x".repeat(1024) })
        )
        .is_ok());
        assert!(parse_relay_policy_value(
            &json!({ "version": 1, "description": "x".repeat(1025) })
        )
        .is_err());
        // Code points, not bytes.
        assert!(parse_relay_policy_value(
            &json!({ "version": 1, "description": "é".repeat(1024) })
        )
        .is_ok());
        assert!(parse_relay_policy_value(&json!({ "version": 1, "ports": [443, 443] })).is_err());
    }

    #[test]
    fn errors_name_the_field() {
        let cases = [
            (
                json!({ "version": 1, "caps": { "perClient": 0 } }),
                "$.caps.perClient",
            ),
            (
                json!({ "version": 1, "allowedOrigins": ["https://a.example/"] }),
                "$.allowedOrigins[0]",
            ),
            (json!({ "version": 1, "ports": [80, "9-3"] }), "$.ports[1]"),
            (json!({ "version": 1, "allowAll": true }), "$.allowAll"),
            (
                json!({ "version": 1, "registryProxy": { "enabled": true, "allow": ["*:443"] } }),
                "$.registryProxy.allow[0]",
            ),
            (json!({ "allowedOrigins": [] }), "$.version"),
            (json!({ "version": 1, "caps": null }), "$.caps"),
            (json!({ "version": 1, "udp": null }), "$.udp"),
        ];
        for (doc, path) in cases {
            let e = parse_relay_policy_value(&doc).unwrap_err();
            assert_eq!(e.path, path, "{e}");
        }
        assert_eq!(
            parse_relay_policy_value(&json!({ "version": 1, "caps": { "perClient": 0 } }))
                .unwrap_err()
                .to_string(),
            "$.caps.perClient: must be from 1 to 1000000"
        );
    }

    #[test]
    fn address_text_is_read_as_the_javascript_reader_reads_it() {
        for good in [
            "::1",
            "2001:db8::1",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::",
            "::ffff:1.2.3.4",
            "1:2:3:4:5:6:1.2.3.4",
            "::",
        ] {
            assert!(matches!(parse_ip(good), Some(Ip::V6(_))), "{good}");
            assert!(good.parse::<std::net::Ipv6Addr>().is_ok(), "{good}");
        }
        for bad in [
            "1::2::3",
            "1:2:3:4:5:6:7:8::",
            "1:2:3:4:5:6:7",
            ":1:2:3:4:5:6:7:8",
            "12345::",
            "fe80::1%eth0",
            "::1.2.3",
            "::01.2.3.4",
            ":::",
        ] {
            assert_eq!(parse_ip(bad), None, "{bad}");
            assert!(bad.parse::<std::net::IpAddr>().is_err(), "{bad}");
        }
        assert_eq!(parse_ip("1.2.3.4"), Some(Ip::V4([1, 2, 3, 4])));
        for bad in [
            "1.2.3",
            "01.2.3.4",
            "256.1.1.1",
            "1.2.3.4.5",
            "1.2.3.",
            "0x7f.1",
        ] {
            assert_eq!(parse_ip(bad), None, "{bad}");
        }
        assert!(same_address("::ffff:203.0.113.7", "203.0.113.7"));
        assert!(!same_address("::203.0.113.7", "203.0.113.7"));
    }

    #[test]
    fn describe_says_exactly_what_is_allowed() {
        let p = ok(json!({ "allowedOrigins": ["https://a.example"], "ports": [443, 25] }));
        assert_eq!(
            p.describe(Some("ws://127.0.0.1:4444/"), Some("/etc/relay.json")),
            [
                "listening on ws://127.0.0.1:4444/ (loopback only)",
                "policy file: /etc/relay.json",
                "origins: https://a.example",
                "destinations: any host the address and port rules admit",
                "addresses: public only, judged on the address actually dialled (private, loopback, link-local, metadata and the like are refused)",
                "ports: 443; mail ports 25, 465, 587 always refused (listed but refused: 25)",
                "udp: off (TCP only)",
                "caps: 32 streams per client, 128 streams in total, 32 streams per connection, 1073741824 bytes per connection, 8 streams per destination host, idle cut after 300 s",
            ]
        );
        assert!(ok(json!({}))
            .describe(None, None)
            .iter()
            .any(|l| l.starts_with("ADMITS NOBODY")));
        assert_eq!(
            RelayPolicy::refuse_all("bad file").describe(None, None),
            [
                "policy file: (given in code)",
                "REFUSING EVERYTHING: bad file"
            ]
        );
    }

    #[test]
    fn the_loader_refuses_everything_for_a_file_that_is_not_a_valid_policy() {
        let dir = std::env::temp_dir().join(format!(
            "wsh-relay-policy-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, text: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p
        };

        let good = file(
            "good.json",
            br#"{ "version": 1, "allowedOrigins": ["https://a.example"] }"#,
        );
        let loaded = load_relay_policy(Some(&good));
        assert!(loaded.ok() && !loaded.policy.refuses_all());
        assert!(loaded.policy.origin_allowed(Some("https://a.example")));
        assert_eq!(loaded.source.as_deref(), Some(good.as_path()));

        let none = load_relay_policy(None);
        assert!(!none.ok() && none.policy.refuses_all() && none.source.is_none());
        assert!(none.error.as_deref().unwrap().contains("no policy file"));
        assert!(load_relay_policy(Some(Path::new(""))).policy.refuses_all());

        let cases: [(std::path::PathBuf, &str); 7] = [
            (dir.join("missing.json"), "no such file"),
            (file("empty.json", b" \n"), "empty"),
            (file("bad.json", b"{ \"version\": 1, }"), "not JSON"),
            (file("v2.json", b"{ \"version\": 2 }"), "$.version"),
            (
                file("invalid.json", b"{ \"version\": 1, \"ports\": [0] }"),
                "$.ports[0]",
            ),
            (
                file(
                    "latin1.json",
                    b"{ \"version\": 1, \"description\": \"\xe9\" }",
                ),
                "not UTF-8",
            ),
            (dir.clone(), "cannot be read"),
        ];
        for (path, expect) in &cases {
            let r = load_relay_policy(Some(path));
            let error = r.error.clone().unwrap_or_default();
            assert!(!r.ok() && r.policy.refuses_all(), "{}", path.display());
            assert!(error.contains(expect), "{error}");
            assert!(
                error.starts_with(&path.display().to_string()),
                "the error names the file: {error}"
            );
            assert_eq!(r.policy.reason(), Some(error.as_str()));
            assert!(
                !r.policy.origin_allowed(Some("https://a.example")) && !r.policy.port_allowed(443)
            );
        }

        // Read again after the file broke: refuse everything, never the earlier policy.
        std::fs::write(&good, b"{").unwrap();
        assert!(load_relay_policy(Some(&good)).policy.refuses_all());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
