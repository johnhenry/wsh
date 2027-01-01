//! Transport layer: WebTransport (QUIC) and WebSocket listeners.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, SockRef, Socket, Type};
use tokio::net::{TcpListener, TcpSocket};

pub mod websocket;
pub mod webtransport;

/// What the listeners are bound to (`[server] bind`, `--bind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bind {
    ip: IpAddr,
    /// IPv4 comes in on the same IPv6 socket.
    both: bool,
}

impl Bind {
    /// An address the owner chose means that address only: `0.0.0.0` is IPv4, `::` is IPv6. Without one it is every address of this host,
    /// or every IPv4 address where the system has no IPv6.
    pub fn new(chosen: Option<IpAddr>) -> Self {
        match chosen {
            Some(ip) => Self {
                ip: ip.to_canonical(),
                both: false,
            },
            None if takes_both() => Self {
                ip: Ipv6Addr::UNSPECIFIED.into(),
                both: true,
            },
            None => Self {
                ip: Ipv4Addr::UNSPECIFIED.into(),
                both: false,
            },
        }
    }

    pub fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.ip, port)
    }

    /// As `TcpListener::bind`.
    fn tcp(&self, port: u16) -> io::Result<TcpListener> {
        let port = self.ipv4_is_free(Type::STREAM, port)?;
        let socket = match self.ip {
            IpAddr::V4(_) => TcpSocket::new_v4()?,
            IpAddr::V6(_) => {
                let socket = TcpSocket::new_v6()?;
                SockRef::from(&socket).set_only_v6(!self.both)?;
                socket
            }
        };
        #[cfg(unix)]
        socket.set_reuseaddr(true)?;
        socket.bind(self.at(port))?;
        socket.listen(1024)
    }

    /// Linux refuses a port that another program has for IPv4. macOS gives it away, and IPv4 clients would reach the other program.
    fn ipv4_is_free(&self, kind: Type, port: u16) -> io::Result<u16> {
        if !self.both || cfg!(target_os = "linux") {
            return Ok(port);
        }
        let socket = Socket::new(Domain::IPV4, kind, None)?;
        #[cfg(unix)]
        if kind == Type::STREAM {
            socket.set_reuse_address(true)?;
        }
        socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
        let taken = socket.local_addr()?.as_socket().map(|a| a.port());
        Ok(taken.unwrap_or(port))
    }
}

/// Can one socket take both IPv6 and IPv4 here? Not where IPv6 is turned off.
fn takes_both() -> bool {
    let bound = || -> io::Result<()> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
    };
    match bound() {
        Ok(()) => true,
        Err(e) => {
            tracing::info!(error = %e, "no IPv6 on this host: listening on IPv4 only");
            false
        }
    }
}

/// The address of a peer. A socket for both reports an IPv4 peer as `::ffff:a.b.c.d`; here it is the IPv4 address, so that logs and
/// limits see one peer and not two.
pub fn peer_address(reported: SocketAddr) -> SocketAddr {
    match reported.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), reported.port()),
        IpAddr::V6(_) => reported,
    }
}

/// What counts as one peer for a limit: an IPv4 address, or the /64 of an IPv6 address, which one machine can use as it likes.
/// A NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address counts as the IPv4 address it carries: all clients behind a translator
/// share its /64.
pub fn network(address: IpAddr) -> IpAddr {
    let v6 = match address.to_canonical() {
        IpAddr::V6(v6) => v6,
        v4 => return v4,
    };
    let bits = u128::from(v6);
    let v4 = |bits: u128| IpAddr::V4((bits as u32).into());
    if bits >> 32 == 0x0064_ff9b << 64 {
        v4(bits)
    } else if bits >> 112 == 0x2002 {
        v4(bits >> 80)
    } else {
        IpAddr::V6((bits >> 64 << 64).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    async fn connects(ip: IpAddr, port: u16) -> bool {
        TcpStream::connect((ip, port)).await.is_ok()
    }

    fn ipv6_here() -> bool {
        std::net::TcpListener::bind((V6, 0)).is_ok()
    }

    #[tokio::test]
    async fn an_address_that_was_chosen_means_that_address_only() {
        for (chosen, v4, v6) in [
            ("127.0.0.1", true, false),
            ("0.0.0.0", true, false),
            ("::ffff:127.0.0.1", true, false),
            ("::1", false, true),
            ("::", false, true),
        ] {
            if v6 && !ipv6_here() {
                continue;
            }
            let listener = Bind::new(Some(chosen.parse().unwrap())).tcp(0).unwrap();
            let port = listener.local_addr().unwrap().port();
            assert_eq!(connects(V4, port).await, v4, "{chosen} over IPv4");
            assert_eq!(connects(V6, port).await, v6, "{chosen} over IPv6");
        }
    }

    #[tokio::test]
    async fn without_one_it_is_both_and_an_ipv4_peer_is_an_ipv4_peer() {
        let bind = Bind::new(None);
        assert_eq!(bind.both, ipv6_here());
        let listener = bind.tcp(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        for ip in [V4, V6] {
            if ip == V6 && !bind.both {
                continue;
            }
            let client = TcpStream::connect((ip, port)).await.unwrap();
            let (_stream, reported) = listener.accept().await.unwrap();
            assert_eq!(peer_address(reported), client.local_addr().unwrap());
        }
    }

    #[tokio::test]
    async fn a_port_that_another_program_has_for_ipv4_is_taken() {
        let other = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = other.local_addr().unwrap().port();
        let taken = Bind::new(None).tcp(port).map(|_| ()).unwrap_err();
        assert_eq!(taken.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn the_peer_is_named_as_it_is() {
        for (reported, peer) in [
            ("[::ffff:192.0.2.7]:5", "192.0.2.7:5"),
            ("192.0.2.7:5", "192.0.2.7:5"),
            ("[2001:db8::7]:5", "[2001:db8::7]:5"),
            ("[::1]:5", "[::1]:5"),
        ] {
            assert_eq!(peer_address(reported.parse().unwrap()).to_string(), peer);
        }
    }
}
