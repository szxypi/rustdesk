#[cfg(not(target_os = "ios"))]
use hbb_common::whoami;
use hbb_common::{
    allow_err,
    anyhow::bail,
    config::{self, Config, RENDEZVOUS_PORT},
    lazy_static::lazy_static,
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    tokio::{
        self,
        sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
    },
    ResultType,
};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Message = RendezvousMessage;

/// Default LAN direct TCP listen/connect port (`RENDEZVOUS_PORT + 2 = 21118`).
pub const DEFAULT_DIRECT_PORT: u16 = (RENDEZVOUS_PORT + 2) as u16;

/// Target send/receive socket buffer size for high-throughput 2K/4K LAN streams.
pub const LAN_TCP_SOCK_BUF_BYTES: usize = 4 * 1024 * 1024;
const LAN_TCP_SOCK_BUF_FALLBACK_BYTES: usize = 1024 * 1024;

/// Direct LAN TCP connect timeout (milliseconds).
pub const LAN_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Maximum idle wait after last UDP discovery reply (milliseconds).
const DISCOVERY_IDLE_TIMEOUT_MS: u128 = 2_000;

static DIRECT_SERVER_RUNNING: AtomicBool = AtomicBool::new(false);

lazy_static! {
    static ref DIRECT_SERVER_BIND_ERROR: RwLock<String> = RwLock::new(String::new());
    static ref PEER_RUNTIME_META: RwLock<HashMap<String, PeerRuntimeMeta>> =
        RwLock::new(HashMap::new());
}

#[derive(Debug, Clone)]
struct PeerRuntimeMeta {
    preferred_ip: String,
    port: u16,
    last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerEntry {
    pub id: String,
    pub ip: String,
    pub port: u16,
    pub mac: String,
    pub username: String,
    pub hostname: String,
    pub platform: String,
    pub online: bool,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectLanTarget {
    pub host: String,
    pub port: u16,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn set_direct_server_status(running: bool, bind_error: String) {
    DIRECT_SERVER_RUNNING.store(running, Ordering::SeqCst);
    if let Ok(mut guard) = DIRECT_SERVER_BIND_ERROR.write() {
        *guard = bind_error;
    }
}

pub fn is_direct_server_running() -> bool {
    DIRECT_SERVER_RUNNING.load(Ordering::SeqCst)
}

pub fn get_direct_server_bind_error() -> String {
    DIRECT_SERVER_BIND_ERROR
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn get_direct_listen_port() -> u16 {
    let port = Config::get_option("direct-access-port")
        .trim()
        .parse::<u16>()
        .unwrap_or(0);
    if port == 0 {
        DEFAULT_DIRECT_PORT
    } else {
        port
    }
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !ip.is_broadcast() && !ip.is_multicast()
}

fn ipv4_lan_rank(ip: Ipv4Addr) -> u8 {
    let octets = ip.octets();
    if octets[0] == 192 && octets[1] == 168 {
        0
    } else if octets[0] == 10 {
        1
    } else if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        2
    } else if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        // CGNAT / overlay LAN (Tailscale, EasyTier, etc.)
        3
    } else {
        4
    }
}

fn sort_and_filter_lan_ips(raw: impl IntoIterator<Item = Ipv4Addr>) -> Vec<String> {
    let mut ips: Vec<Ipv4Addr> = raw.into_iter().filter(|ip| is_usable_lan_ipv4(*ip)).collect();
    ips.sort_by_key(|ip| (ipv4_lan_rank(*ip), *ip));
    ips.dedup();
    ips.into_iter().map(|ip| ip.to_string()).collect()
}

pub fn get_local_lan_ips() -> Vec<String> {
    #[cfg(not(target_os = "ios"))]
    {
        let mut addrs = Vec::new();
        for interface in default_net::get_interfaces() {
            for ipv4 in &interface.ipv4 {
                addrs.push(ipv4.addr);
            }
        }
        sort_and_filter_lan_ips(addrs)
    }
    #[cfg(target_os = "ios")]
    {
        Vec::new()
    }
}

pub fn get_primary_lan_ip() -> String {
    get_local_lan_ips()
        .into_iter()
        .next()
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

fn select_preferred_ip(ip_mac: &HashMap<String, String>) -> (String, String) {
    let mut best: Option<(u8, String, String)> = None;
    for (ip, mac) in ip_mac {
        let rank = ip
            .parse::<Ipv4Addr>()
            .map(|v4| {
                if is_usable_lan_ipv4(v4) {
                    ipv4_lan_rank(v4)
                } else {
                    10
                }
            })
            .unwrap_or(20);
        let replace = match &best {
            None => true,
            Some((best_rank, best_ip, _)) => (rank, ip.as_str()) < (*best_rank, best_ip.as_str()),
        };
        if replace {
            best = Some((rank, ip.clone(), mac.clone()));
        }
    }
    match best {
        Some((_, ip, mac)) => (ip, mac),
        None => (String::new(), String::new()),
    }
}

pub fn get_lan_peer_entries() -> Vec<LanPeerEntry> {
    let meta_map = PEER_RUNTIME_META
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    config::LanPeers::load()
        .peers
        .into_iter()
        .map(|peer| {
            let (fallback_ip, fallback_mac) = select_preferred_ip(&peer.ip_mac);
            let meta = meta_map.get(&peer.id);
            let ip = meta
                .filter(|m| !m.preferred_ip.is_empty() && peer.ip_mac.contains_key(&m.preferred_ip))
                .map(|m| m.preferred_ip.clone())
                .unwrap_or(fallback_ip);
            let mac = peer
                .ip_mac
                .get(&ip)
                .cloned()
                .unwrap_or(fallback_mac);
            let port = meta.map(|m| m.port).unwrap_or(DEFAULT_DIRECT_PORT);
            let last_seen_ms = meta.map(|m| m.last_seen_ms).unwrap_or(0);
            LanPeerEntry {
                id: peer.id,
                ip,
                port,
                mac,
                username: peer.username,
                hostname: peer.hostname,
                platform: peer.platform,
                online: peer.online,
                last_seen_ms,
            }
        })
        .collect()
}

fn resolve_peer_in_entries(peer: &str, entries: &[LanPeerEntry]) -> Option<(String, u16)> {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        return None;
    }
    let find_best = |pred: &dyn Fn(&LanPeerEntry) -> bool| -> Option<(String, u16)> {
        entries
            .iter()
            .filter(|e| !e.ip.is_empty() && pred(e))
            .max_by_key(|e| (e.online, e.last_seen_ms))
            .map(|e| (e.ip.clone(), e.port))
    };

    find_best(&|e| e.id == trimmed)
        .or_else(|| find_best(&|e| e.hostname.eq_ignore_ascii_case(trimmed)))
        .or_else(|| find_best(&|e| e.ip == trimmed))
}

pub fn resolve_lan_peer_endpoint(peer: &str) -> Option<(String, u16)> {
    let entries = get_lan_peer_entries();
    resolve_peer_in_entries(peer, &entries)
}

pub fn resolve_lan_peer_ip(peer: &str) -> Option<String> {
    resolve_lan_peer_endpoint(peer).map(|(ip, _)| ip)
}

fn is_valid_lan_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('-') || host.ends_with('-') || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if host.chars().all(|c| c.is_ascii_digit()) {
        // Pure numeric strings are RustDesk IDs, not hostnames.
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn parse_host_and_port(input: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Bracketed IPv6: `[fe80::1]:21118` or `[::1]`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr_part, suffix) = rest.split_once(']')?;
        let ip: IpAddr = addr_part.parse().ok()?;
        if suffix.is_empty() {
            return Some((ip.to_string(), default_port));
        }
        let port_str = suffix.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok().filter(|&p| p > 0)?;
        return Some((ip.to_string(), port));
    }

    // Bare IPv4 or IPv6
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some((ip.to_string(), default_port));
    }

    // `host:port` (IPv4:port or hostname:port)
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 && (host.parse::<Ipv4Addr>().is_ok() || is_valid_lan_hostname(host)) {
                    return Some((host.to_owned(), port));
                }
            }
            return None;
        }
    }

    // Bare LAN hostname (e.g. `workstation`, `dev-pc.local`)
    if is_valid_lan_hostname(trimmed) {
        return Some((trimmed.to_owned(), default_port));
    }

    None
}

pub(crate) fn resolve_direct_target_with_entries(
    peer: &str,
    entries: &[LanPeerEntry],
) -> ResultType<DirectLanTarget> {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        bail!("LAN connection failed: target address is empty.");
    }

    // First check explicit IP / IP:port / [IPv6]:port
    if hbb_common::is_ip_str(trimmed) {
        if let Some((host, port)) = parse_host_and_port(trimmed, DEFAULT_DIRECT_PORT) {
            return Ok(DirectLanTarget { host, port });
        }
    }

    // Check explicit host:port (excluding pure numeric IDs)
    if trimmed.contains(':') {
        if let Some((host, port)) = parse_host_and_port(trimmed, DEFAULT_DIRECT_PORT) {
            return Ok(DirectLanTarget { host, port });
        }
        bail!(
            "LAN connection failed: invalid target '{}'. Use IP, IP:port, or LAN hostname.",
            trimmed
        );
    }

    // Resolve discovered LAN peer by ID or hostname before falling back to OS hostname lookup
    if let Some((ip, port)) = resolve_peer_in_entries(trimmed, entries) {
        return Ok(DirectLanTarget { host: ip, port });
    }

    // Bare LAN hostname (resolved by local DNS / mDNS / NetBIOS)
    if is_valid_lan_hostname(trimmed) {
        return Ok(DirectLanTarget {
            host: trimmed.to_owned(),
            port: DEFAULT_DIRECT_PORT,
        });
    }

    bail!(
        "LAN-only mode: '{}' was not found on the local network. Enter a LAN IP (e.g. 192.168.1.100), IP:port, or refresh LAN Discovery.",
        trimmed
    )
}

pub(crate) fn resolve_direct_target(peer: &str) -> ResultType<DirectLanTarget> {
    let entries = get_lan_peer_entries();
    resolve_direct_target_with_entries(peer, &entries)
}

pub fn is_lan_target(peer: &str) -> bool {
    resolve_direct_target(peer).is_ok()
}

/// True when `username` in a direct LAN `LoginRequest` is acceptable without rendezvous ID matching.
pub(crate) fn is_lan_direct_username(username: &str) -> bool {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return false;
    }
    if hbb_common::is_ip_str(trimmed) || hbb_common::is_domain_port_str(trimmed) {
        return true;
    }
    if is_valid_lan_hostname(trimmed) {
        return true;
    }
    parse_host_and_port(trimmed, DEFAULT_DIRECT_PORT).is_some()
}

/// Apply low-latency, high-throughput TCP socket options for LAN streaming.
pub fn configure_lan_tcp_socket(stream: &tokio::net::TcpStream) {
    if let Err(err) = stream.set_nodelay(true) {
        log::debug!("LAN socket set_nodelay failed: {}", err);
    }
    let sock_ref = SockRef::from(stream);
    if sock_ref
        .set_send_buffer_size(LAN_TCP_SOCK_BUF_BYTES)
        .is_err()
    {
        let _ = sock_ref.set_send_buffer_size(LAN_TCP_SOCK_BUF_FALLBACK_BYTES);
    }
    if sock_ref
        .set_recv_buffer_size(LAN_TCP_SOCK_BUF_BYTES)
        .is_err()
    {
        let _ = sock_ref.set_recv_buffer_size(LAN_TCP_SOCK_BUF_FALLBACK_BYTES);
    }
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "android"))]
    let keepalive = keepalive.with_retries(3);
    if let Err(err) = sock_ref.set_tcp_keepalive(&keepalive) {
        log::debug!("LAN socket set_tcp_keepalive failed: {}", err);
    }
}

fn bind_discovery_listener(port: u16) -> ResultType<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_broadcast(true).ok();
    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    socket.bind(&SockAddr::from(addr))?;
    let std_socket: UdpSocket = socket.into();
    std_socket.set_read_timeout(Some(Duration::from_millis(1000)))?;
    Ok(std_socket)
}

#[cfg(not(target_os = "ios"))]
pub(super) fn start_listening() -> ResultType<()> {
    let port = get_broadcast_port();
    let socket = bind_discovery_listener(port)?;
    log::info!("lan discovery listener started on udp 0.0.0.0:{}", port);
    loop {
        let mut buf = [0; 2048];
        if let Ok((len, addr)) = socket.recv_from(&mut buf) {
            if let Ok(msg_in) = Message::parse_from_bytes(&buf[0..len]) {
                match msg_in.union {
                    Some(rendezvous_message::Union::PeerDiscovery(p)) => {
                        if p.cmd == "ping"
                            && config::option2bool(
                                "enable-lan-discovery",
                                &Config::get_option("enable-lan-discovery"),
                            )
                        {
                            let id = Config::get_id();
                            if p.id == id {
                                continue;
                            }
                            if let Some(self_addr) = get_ipaddr_by_peer(&addr) {
                                let mut msg_out = Message::new();
                                let mut hostname = crate::whoami_hostname();
                                // The default hostname is "localhost" which is a bit confusing
                                if hostname == "localhost" {
                                    hostname = "unknown".to_owned();
                                }
                                let peer = PeerDiscovery {
                                    cmd: "pong".to_owned(),
                                    mac: get_mac(&self_addr),
                                    id,
                                    hostname,
                                    username: crate::platform::get_active_username(),
                                    platform: whoami::platform().to_string(),
                                    ..Default::default()
                                };
                                msg_out.set_peer_discovery(peer);
                                socket.send_to(&msg_out.write_to_bytes()?, addr).ok();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
pub async fn discover() -> ResultType<()> {
    let sockets = send_query()?;
    let rx = spawn_wait_responses(sockets);
    handle_received_peers(rx).await?;

    log::info!("discover ping done");
    Ok(())
}

pub fn send_wol(id: String) {
    let interfaces = default_net::get_interfaces();
    for peer in &config::LanPeers::load().peers {
        if peer.id == id || peer.ip_mac.contains_key(&id) {
            for (_, mac) in peer.ip_mac.iter() {
                if let Ok(mac_addr) = mac.parse() {
                    for interface in &interfaces {
                        for ipv4 in &interface.ipv4 {
                            log::info!("Send wol to {mac_addr} of {}", ipv4.addr);
                            allow_err!(wol::send_wol(mac_addr, None, Some(IpAddr::V4(ipv4.addr))));
                        }
                    }
                }
            }
            break;
        }
    }
}

#[inline]
fn get_broadcast_port() -> u16 {
    (RENDEZVOUS_PORT + 3) as _
}

fn get_mac(_ip: &IpAddr) -> String {
    #[cfg(not(target_os = "ios"))]
    if let Ok(mac) = get_mac_by_ip(_ip) {
        mac.to_string()
    } else {
        "".to_owned()
    }
    #[cfg(target_os = "ios")]
    "".to_owned()
}

#[cfg(not(target_os = "ios"))]
fn get_mac_by_ip(ip: &IpAddr) -> ResultType<String> {
    for interface in default_net::get_interfaces() {
        match ip {
            IpAddr::V4(local_ipv4) => {
                if interface.ipv4.iter().any(|x| x.addr == *local_ipv4) {
                    if let Some(mac_addr) = interface.mac_addr {
                        return Ok(mac_addr.address());
                    }
                }
            }
            IpAddr::V6(local_ipv6) => {
                if interface.ipv6.iter().any(|x| x.addr == *local_ipv6) {
                    if let Some(mac_addr) = interface.mac_addr {
                        return Ok(mac_addr.address());
                    }
                }
            }
        }
    }
    bail!("No interface found for ip: {:?}", ip);
}

// Mainly from https://github.com/shellrow/default-net/blob/cf7ca24e7e6e8e566ed32346c9cfddab3f47e2d6/src/interface/shared.rs#L4
fn get_ipaddr_by_peer<A: ToSocketAddrs>(peer: A) -> Option<IpAddr> {
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return None,
    };

    match socket.connect(peer) {
        Ok(()) => (),
        Err(_) => return None,
    };

    match socket.local_addr() {
        Ok(addr) => Some(addr.ip()),
        Err(_) => None,
    }
}

fn compute_ipv4_broadcast(addr: Ipv4Addr, netmask: Ipv4Addr) -> Option<Ipv4Addr> {
    if !is_usable_lan_ipv4(addr) {
        return None;
    }
    let mask = u32::from(netmask);
    if mask == 0 || mask == u32::MAX {
        return None;
    }
    let bcast = Ipv4Addr::from(u32::from(addr) | !mask);
    if bcast == addr || bcast.is_unspecified() {
        return None;
    }
    Some(bcast)
}

fn build_broadcast_targets(interfaces: &[(Ipv4Addr, Ipv4Addr)]) -> Vec<(Ipv4Addr, Vec<Ipv4Addr>)> {
    let mut seen_local = HashSet::new();
    let mut targets: Vec<(Ipv4Addr, Vec<Ipv4Addr>)> = Vec::new();
    for &(addr, netmask) in interfaces {
        if !is_usable_lan_ipv4(addr) || !seen_local.insert(addr) {
            continue;
        }
        let mut dests = Vec::new();
        if let Some(subnet_bcast) = compute_ipv4_broadcast(addr, netmask) {
            dests.push(subnet_bcast);
        }
        if !dests.contains(&Ipv4Addr::BROADCAST) {
            dests.push(Ipv4Addr::BROADCAST);
        }
        targets.push((addr, dests));
    }
    // Always include unspecified fallback socket for OS default route broadcast.
    targets.push((Ipv4Addr::UNSPECIFIED, vec![Ipv4Addr::BROADCAST]));
    targets
}

fn create_broadcast_sockets() -> Vec<(UdpSocket, Vec<Ipv4Addr>)> {
    let mut iface_nets: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
    // `default_net::get_interfaces()` causes undefined symbols error when `flutter build` on iOS simulator x86_64
    #[cfg(not(any(target_os = "ios")))]
    for interface in default_net::get_interfaces() {
        for ipv4 in &interface.ipv4 {
            iface_nets.push((ipv4.addr, ipv4.netmask()));
        }
    }
    let targets = build_broadcast_targets(&iface_nets);
    let mut sockets = Vec::new();
    for (v4_addr, dests) in targets {
        if let Ok(s) = UdpSocket::bind(SocketAddr::from((v4_addr, 0))) {
            if s.set_broadcast(true).is_ok() {
                sockets.push((s, dests));
            }
        }
    }
    sockets
}

fn send_query() -> ResultType<Vec<UdpSocket>> {
    let socket_targets = create_broadcast_sockets();
    if socket_targets.is_empty() {
        bail!("Found no bindable ipv4 addresses");
    }

    let mut msg_out = Message::new();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let id = crate::ui_interface::get_id();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let id = "".to_owned();
    let peer = PeerDiscovery {
        cmd: "ping".to_owned(),
        id,
        ..Default::default()
    };
    msg_out.set_peer_discovery(peer);
    let out = msg_out.write_to_bytes()?;
    let port = get_broadcast_port();
    let mut sockets = Vec::with_capacity(socket_targets.len());
    for (socket, dests) in socket_targets {
        for bcast_ip in dests {
            let maddr = SocketAddr::from((bcast_ip, port));
            allow_err!(socket.send_to(&out, maddr));
        }
        sockets.push(socket);
    }
    log::info!("discover ping sent across {} sockets", sockets.len());
    Ok(sockets)
}

fn wait_response(
    socket: UdpSocket,
    timeout: Option<Duration>,
    tx: UnboundedSender<config::DiscoveryPeer>,
) -> ResultType<()> {
    let mut last_recv_time = Instant::now();

    let local_addr = socket.local_addr();
    let try_get_ip_by_peer = match local_addr.as_ref() {
        Err(..) => true,
        Ok(addr) => addr.ip().is_unspecified(),
    };
    let mut mac: Option<String> = None;

    socket.set_read_timeout(timeout)?;
    loop {
        let mut buf = [0; 2048];
        if let Ok((len, addr)) = socket.recv_from(&mut buf) {
            if let Ok(msg_in) = Message::parse_from_bytes(&buf[0..len]) {
                match msg_in.union {
                    Some(rendezvous_message::Union::PeerDiscovery(p)) => {
                        last_recv_time = Instant::now();
                        if p.cmd == "pong" {
                            if !crate::common::is_valid_untrusted_peer_id(&p.id) {
                                log::warn!(
                                    "Ignoring LAN discovery response from {} with invalid peer id",
                                    addr
                                );
                                continue;
                            }

                            let local_mac = if try_get_ip_by_peer {
                                if let Some(self_addr) = get_ipaddr_by_peer(&addr) {
                                    get_mac(&self_addr)
                                } else {
                                    "".to_owned()
                                }
                            } else {
                                match mac.as_ref() {
                                    Some(m) => m.clone(),
                                    None => {
                                        let m = if let Ok(local_addr) = local_addr {
                                            get_mac(&local_addr.ip())
                                        } else {
                                            "".to_owned()
                                        };
                                        mac = Some(m.clone());
                                        m
                                    }
                                }
                            };

                            if local_mac.is_empty() && p.mac.is_empty() || local_mac != p.mac {
                                allow_err!(tx.send(config::DiscoveryPeer {
                                    id: p.id.clone(),
                                    ip_mac: HashMap::from([
                                        (addr.ip().to_string(), p.mac.clone(),)
                                    ]),
                                    username: p.username.clone(),
                                    hostname: p.hostname.clone(),
                                    platform: p.platform.clone(),
                                    online: true,
                                }));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if last_recv_time.elapsed().as_millis() > DISCOVERY_IDLE_TIMEOUT_MS {
            break;
        }
    }
    Ok(())
}

fn spawn_wait_responses(sockets: Vec<UdpSocket>) -> UnboundedReceiver<config::DiscoveryPeer> {
    let (tx, rx) = unbounded_channel::<_>();
    for socket in sockets {
        let tx_clone = tx.clone();
        std::thread::spawn(move || {
            allow_err!(wait_response(
                socket,
                Some(Duration::from_millis(10)),
                tx_clone
            ));
        });
    }
    rx
}

fn record_peer_runtime_meta(peer: &config::DiscoveryPeer) {
    let (preferred_ip, _) = select_preferred_ip(&peer.ip_mac);
    if let Ok(mut meta) = PEER_RUNTIME_META.write() {
        meta.insert(
            peer.id.clone(),
            PeerRuntimeMeta {
                preferred_ip,
                port: DEFAULT_DIRECT_PORT,
                last_seen_ms: now_epoch_ms(),
            },
        );
    }
}

async fn handle_received_peers(mut rx: UnboundedReceiver<config::DiscoveryPeer>) -> ResultType<()> {
    let mut peers = config::LanPeers::load().peers;
    peers.iter_mut().for_each(|peer| {
        peer.online = false;
    });

    let mut response_set = HashSet::new();
    let mut last_write_time: Option<Instant> = None;
    loop {
        tokio::select! {
            data = rx.recv() => match data {
                Some(mut peer) => {
                    let in_response_set = !response_set.insert(peer.id.clone());
                    if let Some(pos) = peers.iter().position(|x| x.is_same_peer(&peer)) {
                        let peer1 = peers.remove(pos);
                        if in_response_set {
                            peer.ip_mac.extend(peer1.ip_mac);
                            peer.online = true;
                        }
                    }
                    record_peer_runtime_meta(&peer);
                    peers.insert(0, peer);
                    if last_write_time.map(|t| t.elapsed().as_millis() > 300).unwrap_or(true) {
                        config::LanPeers::store(&peers);
                        #[cfg(feature = "flutter")]
                        crate::flutter_ffi::main_load_lan_peers();
                        last_write_time = Some(Instant::now());
                    }
                }
                None => {
                    break
                }
            }
        }
    }

    config::LanPeers::store(&peers);
    #[cfg(feature = "flutter")]
    crate::flutter_ffi::main_load_lan_peers();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<LanPeerEntry> {
        vec![
            LanPeerEntry {
                id: "123456789".to_owned(),
                ip: "192.168.1.50".to_owned(),
                port: DEFAULT_DIRECT_PORT,
                mac: "aa:bb:cc:dd:ee:ff".to_owned(),
                username: "alice".to_owned(),
                hostname: "office-pc".to_owned(),
                platform: "Windows".to_owned(),
                online: true,
                last_seen_ms: 2_000,
            },
            LanPeerEntry {
                id: "987654321".to_owned(),
                ip: "10.0.0.12".to_owned(),
                port: 21120,
                mac: "11:22:33:44:55:66".to_owned(),
                username: "bob".to_owned(),
                hostname: "linux-box".to_owned(),
                platform: "Linux".to_owned(),
                online: false,
                last_seen_ms: 1_000,
            },
        ]
    }

    #[test]
    fn test_compute_ipv4_broadcast_and_targets() {
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(255, 255, 255, 0)),
            Some(Ipv4Addr::new(192, 168, 1, 255))
        );
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::new(10, 10, 4, 9), Ipv4Addr::new(255, 255, 254, 0)),
            Some(Ipv4Addr::new(10, 10, 5, 255))
        );
        // Loopback, link-local, and /32 point-to-point masks do not produce subnet broadcasts.
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)),
            None
        );
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::new(169, 254, 1, 2), Ipv4Addr::new(255, 255, 0, 0)),
            None
        );
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(255, 255, 255, 255)),
            None
        );

        let targets = build_broadcast_targets(&[
            (Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)),
            (Ipv4Addr::new(192, 168, 50, 10), Ipv4Addr::new(255, 255, 255, 0)),
            (Ipv4Addr::new(192, 168, 50, 10), Ipv4Addr::new(255, 255, 255, 0)),
            (Ipv4Addr::new(10, 0, 2, 15), Ipv4Addr::new(255, 255, 0, 0)),
        ]);
        assert_eq!(targets.len(), 3);
        assert_eq!(
            targets[0],
            (
                Ipv4Addr::new(192, 168, 50, 10),
                vec![Ipv4Addr::new(192, 168, 50, 255), Ipv4Addr::BROADCAST]
            )
        );
        assert_eq!(
            targets[1],
            (
                Ipv4Addr::new(10, 0, 2, 15),
                vec![Ipv4Addr::new(10, 0, 255, 255), Ipv4Addr::BROADCAST]
            )
        );
        assert_eq!(targets[2], (Ipv4Addr::UNSPECIFIED, vec![Ipv4Addr::BROADCAST]));
    }

    #[test]
    fn test_sort_and_filter_lan_ips() {
        let ips = sort_and_filter_lan_ips([
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 10, 1),
            Ipv4Addr::new(172, 18, 0, 5),
            Ipv4Addr::new(10, 0, 0, 8),
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(100, 64, 0, 2),
        ]);
        assert_eq!(
            ips,
            vec!["192.168.1.20", "10.0.0.8", "172.18.0.5", "100.64.0.2"]
        );
    }

    #[test]
    fn test_resolve_direct_target_cases() {
        let entries = sample_entries();

        assert_eq!(
            resolve_direct_target_with_entries("192.168.1.100", &entries).unwrap(),
            DirectLanTarget {
                host: "192.168.1.100".to_owned(),
                port: DEFAULT_DIRECT_PORT,
            }
        );
        assert_eq!(
            resolve_direct_target_with_entries("192.168.1.100:21125", &entries).unwrap(),
            DirectLanTarget {
                host: "192.168.1.100".to_owned(),
                port: 21125,
            }
        );
        assert_eq!(
            resolve_direct_target_with_entries("[::1]:21118", &entries).unwrap(),
            DirectLanTarget {
                host: "::1".to_owned(),
                port: 21118,
            }
        );
        // Discovered LAN peer ID resolves to its IP + port.
        assert_eq!(
            resolve_direct_target_with_entries("123456789", &entries).unwrap(),
            DirectLanTarget {
                host: "192.168.1.50".to_owned(),
                port: DEFAULT_DIRECT_PORT,
            }
        );
        assert_eq!(
            resolve_direct_target_with_entries("987654321", &entries).unwrap(),
            DirectLanTarget {
                host: "10.0.0.12".to_owned(),
                port: 21120,
            }
        );
        // Discovered hostname matches case-insensitively to its IP.
        assert_eq!(
            resolve_direct_target_with_entries("OFFICE-PC", &entries).unwrap(),
            DirectLanTarget {
                host: "192.168.1.50".to_owned(),
                port: DEFAULT_DIRECT_PORT,
            }
        );
        // Undiscovered LAN hostname still passes through for local DNS/mDNS resolution.
        assert_eq!(
            resolve_direct_target_with_entries("workstation.local", &entries).unwrap(),
            DirectLanTarget {
                host: "workstation.local".to_owned(),
                port: DEFAULT_DIRECT_PORT,
            }
        );
        assert_eq!(
            resolve_direct_target_with_entries("workstation.local:22000", &entries).unwrap(),
            DirectLanTarget {
                host: "workstation.local".to_owned(),
                port: 22000,
            }
        );
        // Unknown pure numeric cloud ID must be rejected (no rendezvous fallback).
        assert!(resolve_direct_target_with_entries("555666777", &entries).is_err());
        assert!(resolve_direct_target_with_entries("", &entries).is_err());
        assert!(resolve_direct_target_with_entries("bad host name", &entries).is_err());
    }

    #[tokio::test]
    async fn test_configure_lan_tcp_socket_sets_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_res, server_res) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let client = client_res.unwrap();
        let (server, _) = server_res.unwrap();
        configure_lan_tcp_socket(&client);
        configure_lan_tcp_socket(&server);
        assert!(client.nodelay().unwrap());
        assert!(server.nodelay().unwrap());
    }
}
