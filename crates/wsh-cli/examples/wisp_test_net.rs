//! `wsh wisp` with a network for the tests (#368): names from a table, and every address that the guard has checked is dialled at one local
//! server, so that a destination is a public address for the relay and a loopback socket in fact. `wsh wisp` itself never dials loopback,
//! and has no switch for this: that is why it is a program of its own, and only built with the feature `wisp-test-net`. Used by `test/rust/wsh-wisp.test.mjs`.

/// As in `main.rs`.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

#[allow(dead_code)]
#[path = "../src/commands/wisp.rs"]
mod wisp;

use clap::Parser;
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use wsh_core::relay_guard::{BoxFuture, Dialer, LookupError, Resolver};
use wsh_core::wisp_session::{Socket, SystemDialer};

/// `WSH_WISP_TEST_NET`: `{"names": {"a.test": ["93.184.216.34"]}, "tcp": "127.0.0.1:1", "udp": "127.0.0.1:2"}`. Each lookup and dial is a
/// line on stderr.
#[derive(Clone, serde::Deserialize)]
struct TestNet {
    names: HashMap<String, Vec<IpAddr>>,
    tcp: SocketAddr,
    udp: SocketAddr,
}

fn told(line: String) {
    let _ = writeln!(io::stderr(), "test: {line}");
}

impl Resolver for TestNet {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
        told(format!("lookup {name}"));
        let found = self.names.get(name).cloned();
        Box::pin(std::future::ready(found.ok_or(LookupError::NotFound)))
    }
}

impl Dialer for TestNet {
    type Socket = Socket;
    fn dial_tcp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
        told(format!("tcp {to}"));
        SystemDialer.dial_tcp(self.tcp)
    }
    fn udp(&self) -> bool {
        true
    }
    fn dial_udp(&self, to: SocketAddr) -> BoxFuture<'_, io::Result<Socket>> {
        told(format!("udp {to}"));
        SystemDialer.dial_udp(self.udp)
    }
}

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    options: wisp::Options,
}

#[tokio::main]
async fn main() {
    let net = std::env::var("WSH_WISP_TEST_NET").expect("WSH_WISP_TEST_NET");
    let net: TestNet = serde_json::from_str(&net).expect("WSH_WISP_TEST_NET");
    std::process::exit(wisp::relay(Cli::parse().options, net.clone(), net).await);
}
