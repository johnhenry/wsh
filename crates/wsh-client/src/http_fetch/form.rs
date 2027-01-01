//! The pure half of the fetch form (`spec/fetch-form.md`, wsh #356): which URL, method and headers a request may have, which headers
//! come back, and what a redirect leads to. No I/O. The Rust twin of `src/fetch-form.mjs`; both run `spec/fetch-form.vectors.json`.
//!
//! Both header lists are ALLOW-lists: a cookie, a proxy header, a hop-by-hop header or one nobody thought of stays off without
//! being named.

use url::Url;

/// The longest URL, in characters, as given and as parsed.
const MAX_URL_LENGTH: usize = 8192;
/// The most headers in one direction.
pub const MAX_HEADERS: usize = 100;
/// The longest header value, in characters.
const MAX_VALUE: usize = 8192;
/// Methods an operator may allow. CONNECT and TRACE are never among them.
pub const FETCH_METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
/// Request headers that are sent on.
const REQUEST_HEADERS: [&str; 13] = [
    "accept",
    "accept-language",
    "authorization",
    "cache-control",
    "content-length",
    "content-type",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "pragma",
    "range",
];
/// Response headers that are handed back.
const RESPONSE_HEADERS: [&str; 26] = [
    "accept-ranges",
    "age",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-range",
    "content-type",
    "date",
    "etag",
    "expires",
    "last-modified",
    "location",
    "retry-after",
    "vary",
    "www-authenticate",
    "link",
    "docker-distribution-api-version",
    "docker-content-digest",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
];

/// `[name, value]` pairs. A character of a value is one byte of the header (Latin-1).
pub type Headers = Vec<(String, String)>;

/// A refusal of section 6, by its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormError(pub &'static str);

/// A URL as a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub url: Url,
    pub secure: bool,
    /// A name, or an address without brackets.
    pub host: String,
    pub port: u16,
}

impl Target {
    /// What a credential is bound to: the scheme, the host and the port.
    fn origin(&self) -> (bool, &str, u16) {
        (self.secure, &self.host, self.port)
    }
}

/// The host as the URL parser wrote it, checked (section 1, rule 2; the host class `any-address`).
fn check_host(hostname: &str) -> Result<String, FormError> {
    let bad = Err(FormError("bad-destination"));
    if let Some(v6) = hostname.strip_prefix('[') {
        return Ok(v6.trim_end_matches(']').to_string());
    }
    if hostname.is_empty() || hostname.len() > 253 {
        return bad;
    }
    let numeric = |l: &str| {
        (!l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
            || l.strip_prefix("0x").is_some_and(|x| {
                x.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    };
    if hostname.split('.').all(numeric) {
        return match hostname.parse::<std::net::Ipv4Addr>() {
            Ok(_) => Ok(hostname.to_string()),
            Err(_) => bad,
        };
    }
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let label = |l: &str| {
        let b = l.as_bytes();
        (1..=63).contains(&b.len())
            && alnum(b[0])
            && alnum(b[b.len() - 1])
            && b.iter().all(|&c| alnum(c) || c == b'-')
    };
    if !hostname.split('.').all(label) {
        return bad;
    }
    Ok(hostname.to_string())
}

/// A URL as a destination (section 1, rules 1 and 2). `base`: for a redirect's `Location`.
pub fn parse_target(input: &str, base: Option<&Url>) -> Result<Target, FormError> {
    let bad = FormError("bad-url");
    if input.encode_utf16().count() > MAX_URL_LENGTH {
        return Err(bad);
    }
    let mut url = match base {
        Some(b) => b.join(input),
        None => Url::parse(input),
    }
    .map_err(|_| bad)?;
    let secure = match url.scheme() {
        "http" => false,
        "https" => true,
        _ => return Err(bad),
    };
    if !url.username().is_empty() || url.password().is_some_and(|p| !p.is_empty()) {
        return Err(bad);
    }
    url.set_fragment(None);
    if url.as_str().len() > MAX_URL_LENGTH {
        return Err(bad);
    }
    let host = check_host(url.host_str().unwrap_or(""))?;
    let port = url.port().unwrap_or(if secure { 443 } else { 80 });
    if port == 0 {
        return Err(FormError("bad-destination"));
    }
    Ok(Target {
        url,
        secure,
        host,
        port,
    })
}

/// May this method be asked for (section 1, rule 3)?
pub fn check_method(method: &str, allowed: &[String], body: bool) -> Result<(), FormError> {
    if !(3..=7).contains(&method.len()) || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(FormError("bad-request"));
    }
    if !allowed.iter().any(|m| m == method) {
        return Err(FormError("method-not-allowed"));
    }
    if body && matches!(method, "GET" | "HEAD") {
        return Err(FormError("bad-request"));
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b))
}

fn valid_value(value: &str) -> bool {
    value.chars().count() <= MAX_VALUE
        && value
            .chars()
            .all(|c| matches!(c, '\t' | ' '..='~' | '\u{80}'..='\u{ff}'))
}

/// The bytes one header takes on the wire: the name, the value, `: ` and a line end.
pub fn header_bytes(name: &str, value: &str) -> usize {
    name.len() + value.chars().count() + 4
}

/// The headers of a request that go to the destination (section 1, rule 4, and section 2): checked, then only the allow-listed
/// ones, in lower case and each once. `keep_authorization`: false off the origin the asker named.
pub fn request_headers(
    pairs: &[(String, String)],
    keep_authorization: bool,
    max_bytes: usize,
) -> Result<Headers, FormError> {
    let bad = FormError("bad-request");
    if pairs.len() > MAX_HEADERS {
        return Err(bad);
    }
    let mut out: Headers = Vec::new();
    let mut bytes = 0;
    for (name, value) in pairs {
        if !valid_name(name) || !valid_value(value) {
            return Err(bad);
        }
        let name = name.to_ascii_lowercase();
        bytes += header_bytes(&name, value);
        if !REQUEST_HEADERS.contains(&name.as_str())
            || (name == "authorization" && !keep_authorization)
            || (name == "content-length"
                && !((1..=15).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())))
        {
            continue;
        }
        match out.iter_mut().find(|(k, _)| *k == name) {
            Some((k, v)) if k == "authorization" || k == "content-length" => *v = value.clone(),
            Some((_, v)) => {
                v.push_str(", ");
                v.push_str(value);
            }
            None => out.push((name, value.clone())),
        }
    }
    if bytes > max_bytes {
        return Err(bad);
    }
    Ok(out)
}

/// The headers of a response that are handed back (section 4). `max_bytes` bounds the block that arrived, before anything is dropped.
pub fn response_headers(
    pairs: impl IntoIterator<Item = (String, String)>,
    max_bytes: usize,
) -> Result<Headers, FormError> {
    let mut out = Vec::new();
    let mut bytes = 0;
    for (name, value) in pairs {
        bytes += header_bytes(&name, &value);
        let name = name.to_ascii_lowercase();
        if out.len() < MAX_HEADERS
            && RESPONSE_HEADERS.contains(&name.as_str())
            && valid_value(&value)
        {
            out.push((name, value));
        }
    }
    if bytes > max_bytes {
        return Err(FormError("bad-response"));
    }
    Ok(out)
}

/// One response, and what was asked.
pub struct Step<'a> {
    /// The URL the asker named.
    pub first: &'a Target,
    /// The one that answered.
    pub from: &'a Target,
    pub status: u16,
    pub location: Option<&'a str>,
    pub method: &'a str,
    pub body: bool,
    /// `redirect: 'follow'`, not `'manual'`.
    pub follow: bool,
    /// Redirects already followed.
    pub followed: u32,
    pub max_redirects: u32,
}

/// The next request after a redirect. It never has a body.
#[derive(Debug, PartialEq, Eq)]
pub struct Next {
    pub target: Target,
    pub method: String,
    /// Send it without `content-type` and `content-length`.
    pub drop_content_headers: bool,
    pub keep_authorization: bool,
}

/// What follows from a response (section 3, rules 1 to 5). `None`: this is the response. The allow rule for the new destination and
/// its address are the caller's to judge, exactly as for the first request.
pub fn next_request(step: &Step<'_>) -> Result<Option<Next>, FormError> {
    let refused = FormError("redirect-refused");
    let location = match step.location {
        Some(l) if step.follow && matches!(step.status, 301 | 302 | 303 | 307 | 308) => l,
        _ => return Ok(None),
    };
    if step.followed >= step.max_redirects {
        return Err(FormError("too-many-redirects"));
    }
    let target = parse_target(location, Some(&step.from.url)).map_err(|_| refused)?;
    if step.from.secure && !target.secure {
        return Err(refused);
    }
    let becomes_get = (step.status == 303 && step.method != "HEAD")
        || (step.method == "POST" && matches!(step.status, 301 | 302));
    if step.body && !becomes_get {
        return Err(refused);
    }
    Ok(Some(Next {
        keep_authorization: target.origin() == step.first.origin(),
        method: if becomes_get { "GET" } else { step.method }.to_string(),
        drop_content_headers: becomes_get,
        target,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../../spec/fetch-form.vectors.json")).unwrap()
    }
    fn pairs(v: &Value) -> Option<Headers> {
        v.as_array()?
            .iter()
            .map(|p| match p.as_array()?.as_slice() {
                [Value::String(k), Value::String(v)] => Some((k.clone(), v.clone())),
                _ => None,
            })
            .collect()
    }
    fn refusal(e: FormError) -> Value {
        json!({ "refused": e.0 })
    }
    fn cases(v: &Value, group: &str) -> Vec<Value> {
        let all = v[group].as_array().unwrap().clone();
        assert!(!all.is_empty(), "{group}");
        all
    }

    #[test]
    fn the_lists_are_those_of_the_contract() {
        let v = vectors();
        assert_eq!(v["version"], 1);
        assert_eq!(v["lists"]["requestHeaders"], json!(REQUEST_HEADERS));
        assert_eq!(
            v["lists"]["responseHeaders"],
            json!(RESPONSE_HEADERS.as_slice())
        );
        assert_eq!(v["lists"]["methods"], json!(FETCH_METHODS));
    }

    #[test]
    fn the_target_vectors_hold() {
        for c in cases(&vectors(), "target") {
            let url = c["url"].as_str().unwrap();
            let want = &c["expect"]["any-address"];
            let got = match parse_target(url, None) {
                Err(e) => refusal(e),
                Ok(t) => {
                    let kind = match t.host.parse::<std::net::IpAddr>() {
                        Ok(a) if a.is_ipv4() => "ipv4",
                        Ok(_) => "ipv6",
                        Err(_) => "name",
                    };
                    json!({ "href": t.url.as_str(), "secure": t.secure, "host": t.host, "kind": kind, "port": t.port })
                }
            };
            assert_eq!(&got, want, "{url:?}");
        }
    }

    #[test]
    fn the_method_vectors_hold() {
        for c in cases(&vectors(), "method") {
            // A method that is no text is the operator's to refuse, before this.
            let Some(method) = c["method"].as_str() else {
                assert_eq!(c["expect"], "bad-request");
                continue;
            };
            let allowed: Vec<String> = serde_json::from_value(c["allowed"].clone()).unwrap();
            let got = match check_method(method, &allowed, c["body"] == true) {
                Ok(()) => "ok",
                Err(e) => e.0,
            };
            assert_eq!(c["expect"], got, "{c}");
        }
    }

    #[test]
    fn the_header_vectors_hold() {
        let v = vectors();
        for c in cases(&v, "requestHeaders") {
            let got = match pairs(&c["in"]) {
                None => Err(FormError("bad-request")), // the operator's reader refuses what is no list of pairs
                Some(p) => request_headers(&p, c["keepAuthorization"] != false, usize::MAX),
            };
            match got {
                Ok(out) => assert_eq!(json!(out), c["out"], "{}", c["name"]),
                Err(e) => assert_eq!(c["refused"], e.0, "{}", c["name"]),
            }
        }
        for c in cases(&v, "responseHeaders") {
            let got = response_headers(pairs(&c["in"]).unwrap(), usize::MAX).unwrap();
            assert_eq!(json!(got), c["out"], "{}", c["name"]);
        }
    }

    #[test]
    fn the_redirect_vectors_hold() {
        for c in cases(&vectors(), "redirect") {
            let g = &c["given"];
            let first = parse_target(g["first"].as_str().unwrap(), None).unwrap();
            let from = parse_target(g["from"].as_str().unwrap(), None).unwrap();
            let got = match next_request(&Step {
                first: &first,
                from: &from,
                status: g["status"].as_u64().unwrap() as u16,
                location: g["location"].as_str(),
                method: g["method"].as_str().unwrap(),
                body: g["body"] == true,
                follow: g["redirect"] != "manual",
                followed: g["followed"].as_u64().unwrap_or(0) as u32,
                max_redirects: g["maxRedirects"].as_u64().unwrap_or(5) as u32,
            }) {
                Err(e) => refusal(e),
                Ok(None) => json!({ "respond": true }),
                Ok(Some(n)) => {
                    json!({ "follow": { "url": n.target.url.as_str(), "method": n.method, "body": false,
                        "dropContentHeaders": n.drop_content_headers, "keepAuthorization": n.keep_authorization } })
                }
            };
            assert_eq!(got, c["expect"], "{}", c["name"]);
        }
    }

    #[test]
    fn the_bounds_that_are_too_long_for_vectors() {
        let url = |n: usize| format!("http://plain.test/{}", "a".repeat(n - 18));
        assert_eq!(
            parse_target(&url(8192), None).unwrap().url.as_str().len(),
            8192
        );
        assert_eq!(
            parse_target(&url(8193), None),
            Err(FormError("bad-url")),
            "one more"
        );
        let grows = format!("http://plain.test/{}", "\u{e9}".repeat(3000));
        assert_eq!(parse_target(&grows, None), Err(FormError("bad-url")));

        let h = |k: &str, n: usize| (k.to_string(), "x".repeat(n));
        let bad = Err(FormError("bad-request"));
        assert_eq!(
            request_headers(&vec![h("accept", 1); 101], true, 1 << 20),
            bad
        );
        assert!(request_headers(&[h("accept", 8192)], true, 1 << 20).is_ok());
        assert_eq!(request_headers(&[h("accept", 8193)], true, 1 << 20), bad);
        assert_eq!(
            request_headers(&[h("x-dropped", 100)], true, 100),
            bad,
            "counted before anything is dropped"
        );
        assert_eq!(
            response_headers(vec![h("etag", 1); 400], 1 << 20)
                .unwrap()
                .len(),
            100
        );
        assert_eq!(
            response_headers([h("x-dropped", 200)], 100),
            Err(FormError("bad-response"))
        );
    }
}
