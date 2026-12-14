use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

/// Default socket send/receive buffer size (1 MiB) matching TailRTC.
pub const DEFAULT_UDP_SOCKET_BUF_SIZE: usize = 1024 * 1024;

/// Packet classification per RFC 5764 / RFC 7983 and RFC 5761 §4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    Stun,
    Dtls,
    Rtp,
    Rtcp,
    Unknown,
}

/// Classify a multiplexed UDP datagram from its first two bytes.
///
/// Follows RFC 7983 §7 and RFC 5761 §4:
/// - `b0 <= 3` -> `Stun`
/// - `20 <= b0 <= 63` -> `Dtls`
/// - `128 <= b0 <= 191`: `192 <= b1 <= 223` -> `Rtcp` (unmasked), else `Rtp`
/// - otherwise -> `Unknown`
#[inline]
pub fn demux_packet(buf: &[u8]) -> PacketKind {
    if buf.len() < 2 {
        return PacketKind::Unknown;
    }
    let b0 = buf[0];
    if b0 <= 3 {
        return PacketKind::Stun;
    }
    if (20..=63).contains(&b0) {
        return PacketKind::Dtls;
    }
    if (128..=191).contains(&b0) {
        let b1 = buf[1];
        if (192..=223).contains(&b1) {
            return PacketKind::Rtcp;
        }
        return PacketKind::Rtp;
    }
    PacketKind::Unknown
}

/// Check whether an IPv4 address belongs to the Tailscale CGNAT range `100.64.0.0/10`.
#[inline]
pub fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    (u32::from(ip) & 0xFFC0_0000) == 0x6440_0000
}

/// Check whether an IP address belongs to Tailscale ranges:
/// - `100.64.0.0/10`
/// - `::ffff:100.64.0.0/106`
/// - `fd7a:115c:a1e0::/48`
#[inline]
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_tailscale_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_tailscale_ipv4(v4);
            }
            let b = v6.octets();
            b[0] == 0xfd
                && b[1] == 0x7a
                && b[2] == 0x11
                && b[3] == 0x5c
                && b[4] == 0xa1
                && b[5] == 0xe0
        }
    }
}

/// Check whether a socket address belongs to Tailscale CIDR ranges.
#[inline]
pub fn is_tailscale_addr(addr: SocketAddr) -> bool {
    is_tailscale_ip(addr.ip())
}

/// Compare two socket addresses, treating IPv4 and `::ffff:` IPv4-mapped IPv6 as equal.
pub fn sockaddr_eq(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    match (canonical_ip(a), canonical_ip(b)) {
        (CanonicalAddr::V4(x), CanonicalAddr::V4(y)) => x == y,
        (CanonicalAddr::V6(x, sx), CanonicalAddr::V6(y, sy)) => x == y && sx == sy,
        _ => false,
    }
}

enum CanonicalAddr {
    V4(Ipv4Addr),
    V6(Ipv6Addr, u32),
}

fn canonical_ip(addr: SocketAddr) -> CanonicalAddr {
    match addr {
        SocketAddr::V4(v4) => CanonicalAddr::V4(*v4.ip()),
        SocketAddr::V6(v6) => {
            if let Some(mapped) = v6.ip().to_ipv4_mapped() {
                CanonicalAddr::V4(mapped)
            } else {
                CanonicalAddr::V6(*v6.ip(), v6.scope_id())
            }
        }
    }
}

/// Normalize a peer address to match the local socket family.
///
/// When `is_dual_stack` is true, IPv4 addresses are converted to IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
/// When `is_dual_stack` is false, IPv4-mapped IPv6 addresses are converted to IPv4 and native IPv6
/// returns `None`.
pub fn normalize_peer_addr(addr: SocketAddr, is_dual_stack: bool) -> Option<SocketAddr> {
    if is_dual_stack {
        match addr {
            SocketAddr::V4(v4) => Some(SocketAddr::V6(SocketAddrV6::new(
                v4.ip().to_ipv6_mapped(),
                v4.port(),
                0,
                0,
            ))),
            SocketAddr::V6(_) => Some(addr),
        }
    } else {
        match addr {
            SocketAddr::V4(_) => Some(addr),
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map(|ip4| SocketAddr::V4(SocketAddrV4::new(ip4, v6.port()))),
        }
    }
}

/// Dual-stack (or IPv4 fallback) non-blocking UDP socket bound for a TailRTC session.
pub struct DualStackUdpSocket {
    pub socket: UdpSocket,
    pub local_port: u16,
    pub is_dual_stack: bool,
}

/// Bind a synchronous non-blocking UDP socket, trying dual-stack `AF_INET6` (`IPV6_V6ONLY = 0`)
/// first and falling back to `AF_INET`, with 1 MiB send/receive buffers.
pub fn bind_dual_stack_std_udp(port: u16) -> io::Result<(std::net::UdpSocket, u16, bool)> {
    let (sock, is_dual_stack) = match try_bind_v6_dual_stack(port) {
        Ok(s) => (s, true),
        Err(_) => (bind_v4_only(port)?, false),
    };

    sock.set_nonblocking(true)?;
    let _ = sock.set_send_buffer_size(DEFAULT_UDP_SOCKET_BUF_SIZE);
    let _ = sock.set_recv_buffer_size(DEFAULT_UDP_SOCKET_BUF_SIZE);

    let std_sock: std::net::UdpSocket = sock.into();
    let local_port = std_sock.local_addr()?.port();
    Ok((std_sock, local_port, is_dual_stack))
}

/// Bind a Tokio async dual-stack UDP socket (with IPv4 fallback) and 1 MiB socket buffers.
pub fn bind_dual_stack_udp(port: u16) -> io::Result<DualStackUdpSocket> {
    let (std_sock, local_port, is_dual_stack) = bind_dual_stack_std_udp(port)?;
    let socket = UdpSocket::from_std(std_sock)?;
    Ok(DualStackUdpSocket {
        socket,
        local_port,
        is_dual_stack,
    })
}

fn try_bind_v6_dual_stack(port: u16) -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(false)?;
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    sock.bind(&addr.into())?;
    Ok(sock)
}

fn bind_v4_only(port: u16) -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    sock.bind(&addr.into())?;
    Ok(sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc7983_and_rfc5761_demux() {
        assert_eq!(demux_packet(&[]), PacketKind::Unknown);
        assert_eq!(demux_packet(&[0x00]), PacketKind::Unknown);

        assert_eq!(demux_packet(&[0x00, 0x01, 0x00, 0x00]), PacketKind::Stun);
        assert_eq!(demux_packet(&[0x03, 0xFF]), PacketKind::Stun);
        assert_eq!(demux_packet(&[0x04, 0x00]), PacketKind::Unknown);

        assert_eq!(demux_packet(&[0x13, 0x00]), PacketKind::Unknown);
        assert_eq!(demux_packet(&[0x14, 0xFE]), PacketKind::Dtls);
        assert_eq!(demux_packet(&[0x16, 0xFE, 0xFD, 0x00]), PacketKind::Dtls);
        assert_eq!(demux_packet(&[0x3F, 0x00]), PacketKind::Dtls);
        assert_eq!(demux_packet(&[0x40, 0x00]), PacketKind::Unknown);

        // RTP vs RTCP (RFC 5761 §4 unmasked second byte 192..=223)
        assert_eq!(demux_packet(&[0x80, 0x60, 0x00, 0x01]), PacketKind::Rtp);
        assert_eq!(demux_packet(&[0x80, 0x48, 0x00, 0x01]), PacketKind::Rtp); // M=0, PT=72 -> RTP
        assert_eq!(demux_packet(&[0x80, 0xBF, 0x00, 0x01]), PacketKind::Rtp); // 191 -> RTP
        assert_eq!(demux_packet(&[0x80, 0xC0, 0x00, 0x01]), PacketKind::Rtcp); // 192 -> RTCP
        assert_eq!(demux_packet(&[0x80, 0xC8, 0x00, 0x06]), PacketKind::Rtcp); // 200 SR -> RTCP
        assert_eq!(demux_packet(&[0x80, 0xDF, 0x00, 0x01]), PacketKind::Rtcp); // 223 -> RTCP
        assert_eq!(demux_packet(&[0x80, 0xE0, 0x00, 0x01]), PacketKind::Rtp); // 224 -> RTP
        assert_eq!(demux_packet(&[0x80, 0xE8, 0x00, 0x01]), PacketKind::Rtp); // M=1, PT=104 (232) -> RTP
        assert_eq!(demux_packet(&[0xC0, 0x00]), PacketKind::Unknown);
    }

    #[test]
    fn test_tailscale_cidr_filter() {
        assert!(!is_tailscale_ip("100.63.255.255".parse().unwrap()));
        assert!(is_tailscale_ip("100.64.0.0".parse().unwrap()));
        assert!(is_tailscale_ip("100.100.100.100".parse().unwrap()));
        assert!(is_tailscale_ip("100.127.255.255".parse().unwrap()));
        assert!(!is_tailscale_ip("100.128.0.0".parse().unwrap()));
        assert!(!is_tailscale_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_tailscale_ip("192.168.1.1".parse().unwrap()));

        assert!(is_tailscale_ip("::ffff:100.64.1.2".parse().unwrap()));
        assert!(is_tailscale_ip("::ffff:100.127.255.254".parse().unwrap()));
        assert!(!is_tailscale_ip("::ffff:100.63.255.255".parse().unwrap()));
        assert!(!is_tailscale_ip("::ffff:192.168.1.1".parse().unwrap()));

        assert!(is_tailscale_ip("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(is_tailscale_ip("fd7a:115c:a1e0:ffff::1234".parse().unwrap()));
        assert!(!is_tailscale_ip("fd7a:115c:a1e1::1".parse().unwrap()));
        assert!(!is_tailscale_ip("::1".parse().unwrap()));
    }

    #[test]
    fn test_sockaddr_eq_and_normalize() {
        let v4: SocketAddr = "100.64.1.2:41234".parse().unwrap();
        let v4_mapped: SocketAddr = "[::ffff:100.64.1.2]:41234".parse().unwrap();
        let v6: SocketAddr = "[fd7a:115c:a1e0::1234:5678]:41234".parse().unwrap();
        let v4_diff_port: SocketAddr = "100.64.1.2:41235".parse().unwrap();

        assert!(sockaddr_eq(v4, v4_mapped));
        assert!(!sockaddr_eq(v4, v6));
        assert!(!sockaddr_eq(v4, v4_diff_port));

        assert_eq!(normalize_peer_addr(v4, true), Some(v4_mapped));
        assert_eq!(normalize_peer_addr(v6, true), Some(v6));
        assert_eq!(normalize_peer_addr(v4_mapped, false), Some(v4));
        assert_eq!(normalize_peer_addr(v6, false), None);
    }

    #[tokio::test]
    async fn test_dual_stack_udp_bind_and_loopback() {
        let a = bind_dual_stack_udp(0).expect("bind socket a");
        let b = bind_dual_stack_udp(0).expect("bind socket b");
        assert_ne!(a.local_port, 0);
        assert_ne!(b.local_port, 0);

        let target_v4: SocketAddr = format!("127.0.0.1:{}", b.local_port).parse().unwrap();
        let dest = normalize_peer_addr(target_v4, a.is_dual_stack).unwrap();
        a.socket.send_to(b"tailrtc-ping", dest).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, from) = b.socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"tailrtc-ping");
        assert_eq!(from.port(), a.local_port);
    }
}
