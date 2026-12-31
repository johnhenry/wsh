//! The local end of a reverse dynamic forward (`wsh -R [bind:]PORT` with no destination, wsh #355): OpenSSH's `ssh -R port`.
//!
//! The host listens on PORT; each connection it hands back to this CLI starts with a SOCKS5 request (RFC 1928), and THIS
//! machine dials the destination, under the rules the person gave (`--dynamic-allow RULE`, the relay-gateway rule syntax) and
//! the gateway's address check: nothing is reachable that no rule names, and a loopback, private, link-local or metadata
//! address only when a rule names it (the wildcard never does). Only `CONNECT` and no authentication: what the host's guests
//! need to reach out; `BIND` and `UDP ASSOCIATE` are refused with "command not supported".
//!
//! No wire change: it is a `-R` whose local end is this SOCKS5 server. A name is resolved here (ATYP 3), so a host that
//! lends its guests this machine's network can answer their lookups with a synthetic address and send the name.

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use wsh_client::GatewayStream;
use wsh_core::gateway::policy::{GatewayPolicy, GatewayPolicyEnforcer};
use wsh_core::gateway::GatewayForwarder;

/// SOCKS5 reply codes (RFC 1928 section 6).
pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// How long a client may take to send its greeting and request.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest greeting plus request there can be: 2 + 255 methods, and 4 + 1 + 255 + 2.
const MAX_HANDSHAKE_BYTES: usize = 257 + 262;

/// What a client asked to reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    pub port: u16,
}

/// The greeting (`VER NMETHODS METHODS...`): `Ok(None)` while incomplete, else the bytes it took and whether it offered "no
/// authentication" (0x00). `Err` for a version that is not 5.
pub fn parse_greeting(buf: &[u8]) -> Result<Option<(usize, bool)>, String> {
    let Some(&ver) = buf.first() else {
        return Ok(None);
    };
    if ver != 5 {
        return Err(format!("not a SOCKS5 client (version byte {ver})"));
    }
    let Some(&n) = buf.get(1) else {
        return Ok(None);
    };
    let end = 2 + n as usize;
    if buf.len() < end {
        return Ok(None);
    }
    Ok(Some((end, buf[2..end].contains(&0))))
}

/// The request (`VER CMD RSV ATYP DST.ADDR DST.PORT`): `Ok(None)` while incomplete, else the bytes it took and what it asks
/// for. `Err(rep)` is the reply code to refuse it with (and the request's length, when known, is irrelevant: the connection
/// is closed after the reply).
pub fn parse_request(buf: &[u8]) -> Result<Option<(usize, Request)>, u8> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != 5 {
        return Err(REP_GENERAL_FAILURE);
    }
    let (host, at) = match buf[3] {
        1 => {
            if buf.len() < 4 + 4 {
                return Ok(None);
            }
            (
                std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]).to_string(),
                8,
            )
        }
        3 => {
            let Some(&len) = buf.get(4) else {
                return Ok(None);
            };
            let end = 5 + len as usize;
            if buf.len() < end {
                return Ok(None);
            }
            let name = std::str::from_utf8(&buf[5..end]).map_err(|_| REP_GENERAL_FAILURE)?;
            if name.is_empty() {
                return Err(REP_GENERAL_FAILURE);
            }
            (name.to_string(), end)
        }
        4 => {
            if buf.len() < 4 + 16 {
                return Ok(None);
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[4..20]);
            (std::net::Ipv6Addr::from(b).to_string(), 20)
        }
        _ => return Err(REP_ADDRESS_TYPE_NOT_SUPPORTED),
    };
    if buf.len() < at + 2 {
        return Ok(None);
    }
    // The command is checked once the request is whole, so a client is answered for the request it sent.
    if buf[1] != 1 {
        return Err(REP_COMMAND_NOT_SUPPORTED);
    }
    let port = u16::from_be_bytes([buf[at], buf[at + 1]]);
    Ok(Some((at + 2, Request { host, port })))
}

/// The reply to a request: `VER REP RSV ATYP=1 0.0.0.0:0` (the bound address is not useful to a client of a forward).
pub fn reply(rep: u8) -> [u8; 10] {
    [5, rep, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// The reply code for a destination the policy or the network refused.
pub fn reply_for_policy(code: u32) -> u8 {
    match code {
        4 => REP_NOT_ALLOWED,
        3 => REP_HOST_UNREACHABLE,
        _ => REP_GENERAL_FAILURE,
    }
}

/// The reply code for a connect that failed.
pub fn reply_for_io(e: &std::io::Error) -> u8 {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => REP_CONNECTION_REFUSED,
        TimedOut => REP_TTL_EXPIRED,
        NetworkUnreachable => REP_NETWORK_UNREACHABLE,
        HostUnreachable => REP_HOST_UNREACHABLE,
        _ => REP_GENERAL_FAILURE,
    }
}

/// What the person allowed a dynamic forward to reach: `--dynamic-allow` rules, as `--relay-gateway-allow`'s.
pub struct DynamicRules {
    forwarder: GatewayForwarder,
}

impl DynamicRules {
    /// Rules as given on the command line; `Err` names the first that does not parse, or says none were given.
    pub fn new(rules: &[String]) -> Result<Self, String> {
        if rules.is_empty() {
            return Err(
                "a dynamic -R (-R [bind:]PORT, no destination) needs at least one --dynamic-allow RULE: nothing is reachable \
                 that no rule names"
                    .into(),
            );
        }
        for r in rules {
            wsh_core::gateway::policy::parse_rule_check(r)
                .map_err(|e| format!("--dynamic-allow {r}: {e}"))?;
            if let Some(why) = wsh_core::gateway::policy::rule_matches_nothing(r) {
                say!("wsh: warning: --dynamic-allow {r}: {why}");
            }
        }
        let policy = GatewayPolicy {
            allowed_destinations: rules.to_vec(),
            ..GatewayPolicy::default()
        };
        Ok(Self {
            forwarder: GatewayForwarder::new(Arc::new(GatewayPolicyEnforcer::new(policy))),
        })
    }
}

/// Bytes the client sent beyond its request, to be written to the destination first; and the connected destination.
pub struct Connected {
    pub sock: TcpStream,
    pub early: Vec<u8>,
}

/// Serve one SOCKS5 handshake on `stream` (a connection the host handed back), and dial what it asks for under `rules`.
/// On success the client has been told `succeeded`; on failure it has been told why (when it got as far as a request) and
/// `Err` says so in words for this machine's log.
pub async fn handshake(stream: &GatewayStream, rules: &DynamicRules) -> Result<Connected, String> {
    let mut buf: Vec<u8> = Vec::with_capacity(64);
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    // The greeting.
    let (used, no_auth) = loop {
        if let Some(g) = parse_greeting(&buf)? {
            break g;
        }
        read_more(stream, &mut buf, deadline).await?;
    };
    buf.drain(..used);
    if !no_auth {
        let _ = stream.write_all(&[5, 0xff]).await;
        return Err(
            "the client offers no method this forward takes (only \"no authentication\")".into(),
        );
    }
    stream
        .write_all(&[5, 0])
        .await
        .map_err(|e| format!("the client went away: {e}"))?;
    // The request.
    let parsed = loop {
        match parse_request(&buf) {
            Ok(Some(r)) => break Ok(r),
            Ok(None) => read_more(stream, &mut buf, deadline).await?,
            Err(rep) => break Err(rep),
        }
    };
    let (used, request) = match parsed {
        Ok(r) => r,
        Err(rep) => {
            let _ = stream.write_all(&reply(rep)).await;
            return Err(match rep {
                REP_COMMAND_NOT_SUPPORTED => {
                    "the client asked for BIND or UDP ASSOCIATE (only CONNECT is taken)".into()
                }
                REP_ADDRESS_TYPE_NOT_SUPPORTED => {
                    "the client used an address type SOCKS5 does not define".into()
                }
                _ => "the client sent a malformed request".into(),
            });
        }
    };
    buf.drain(..used);
    let where_to = format!("{}:{}", request.host, request.port);
    let addrs = match rules
        .forwarder
        .authorized_destination(&request.host, request.port)
        .await
    {
        Ok(a) => a,
        Err((code, why)) => {
            let _ = stream.write_all(&reply(reply_for_policy(code))).await;
            return Err(if code == 4 {
                format!("{where_to} refused: no --dynamic-allow rule lets this machine reach it ({why})")
            } else {
                format!("{where_to}: {why}")
            });
        }
    };
    let sock = match wsh_core::gateway::forwarder::connect_first(&addrs).await {
        Ok(s) => s,
        Err(e) => {
            let _ = stream.write_all(&reply(reply_for_io(&e))).await;
            return Err(format!("{where_to}: {e}"));
        }
    };
    let _ = sock.set_nodelay(true);
    stream
        .write_all(&reply(REP_SUCCEEDED))
        .await
        .map_err(|e| format!("the client went away: {e}"))?;
    Ok(Connected { sock, early: buf })
}

async fn read_more(
    stream: &GatewayStream,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    if buf.len() >= MAX_HANDSHAKE_BYTES {
        return Err("the client's handshake is too long".into());
    }
    let mut chunk = [0u8; 512];
    match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
        Err(_) => Err("the client did not finish its SOCKS5 handshake in time".into()),
        Ok(Err(e)) => Err(format!("the client went away: {e}")),
        Ok(Ok(0)) => Err("the client closed before finishing its SOCKS5 handshake".into()),
        Ok(Ok(n)) => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_greeting_needs_version_5_and_says_whether_no_authentication_is_offered() {
        assert_eq!(parse_greeting(&[]), Ok(None));
        assert_eq!(parse_greeting(&[5]), Ok(None));
        assert_eq!(parse_greeting(&[5, 2, 0]), Ok(None));
        assert_eq!(parse_greeting(&[5, 2, 2, 0]), Ok(Some((4, true))));
        assert_eq!(parse_greeting(&[5, 1, 2, 9, 9]), Ok(Some((3, false))));
        assert!(parse_greeting(&[4, 1, 0]).is_err());
    }

    #[test]
    fn a_request_names_an_ipv4_address_a_name_or_an_ipv6_address() {
        let v4 = [5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90];
        assert_eq!(
            parse_request(&v4),
            Ok(Some((
                10,
                Request {
                    host: "127.0.0.1".into(),
                    port: 8080
                }
            )))
        );
        assert_eq!(parse_request(&v4[..9]), Ok(None));
        let mut name = vec![5, 1, 0, 3, 11];
        name.extend_from_slice(b"example.com");
        name.extend_from_slice(&443u16.to_be_bytes());
        name.extend_from_slice(b"GET");
        assert_eq!(
            parse_request(&name),
            Ok(Some((
                18,
                Request {
                    host: "example.com".into(),
                    port: 443
                }
            )))
        );
        let mut v6 = vec![5, 1, 0, 4];
        v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&22u16.to_be_bytes());
        assert_eq!(
            parse_request(&v6),
            Ok(Some((
                22,
                Request {
                    host: "::1".into(),
                    port: 22
                }
            )))
        );
    }

    #[test]
    fn bind_udp_an_unknown_address_type_and_an_empty_name_are_refused_with_their_codes() {
        assert_eq!(
            parse_request(&[5, 2, 0, 1, 1, 2, 3, 4, 0, 80]),
            Err(REP_COMMAND_NOT_SUPPORTED)
        );
        assert_eq!(
            parse_request(&[5, 3, 0, 1, 1, 2, 3, 4, 0, 80]),
            Err(REP_COMMAND_NOT_SUPPORTED)
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 9, 0, 0]),
            Err(REP_ADDRESS_TYPE_NOT_SUPPORTED)
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 3, 0, 0, 80]),
            Err(REP_GENERAL_FAILURE)
        );
    }

    #[test]
    fn refusals_map_to_socks_reply_codes() {
        assert_eq!(reply_for_policy(4), REP_NOT_ALLOWED);
        assert_eq!(reply_for_policy(3), REP_HOST_UNREACHABLE);
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(reply_for_io(&refused), REP_CONNECTION_REFUSED);
        assert_eq!(reply(REP_NOT_ALLOWED)[1], 2);
    }

    #[test]
    fn rules_are_required_and_must_parse() {
        assert!(DynamicRules::new(&[])
            .err()
            .unwrap()
            .contains("--dynamic-allow"));
        assert!(DynamicRules::new(&["127.0.0.1:8080".into()]).is_ok());
        assert!(DynamicRules::new(&["example.com:99999".into()]).is_err());
    }
}
