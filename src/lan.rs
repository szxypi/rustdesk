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
use serde_derive::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Message = RendezvousMessage;

/// Default LAN direct TCP listen/connect port (`RENDEZVOUS_PORT + 2 = 21118`).
pub const DEFAULT_DIRECT_PORT: u16 = (RENDEZVOUS_PORT + 2) as u16;

/// Candidate fallback ports tried automatically when default port `21118` is occupied.
pub const FALLBACK_DIRECT_PORTS: &[u16] = &[21118, 21128, 21138, 21148, 21158, 21168];

/// Target send/receive socket buffer size for high-throughput 2K/4K LAN streams.
pub const LAN_TCP_SOCK_BUF_BYTES: usize = 4 * 1024 * 1024;
const LAN_TCP_SOCK_BUF_FALLBACK_BYTES: usize = 1024 * 1024;
/// TCP_NOTSENT_LOWAT cap (128 KiB ≈ 1 ms at 1 Gbps) to prevent kernel send-queue bufferbloat
/// while still keeping full 4 MiB BDP window in flight.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub const LAN_TCP_NOTSENT_LOWAT_BYTES: i32 = 128 * 1024;
/// Interactive video DSCP AF41 (34 << 2 = 0x88) for Wi-Fi WMM AC_VI and router QoS queues.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub const LAN_TCP_DSCP_AF41_TOS: i32 = 0x88;
/// Linux SO_PRIORITY level for interactive video sockets (matches Moonlight PlatformSockets).
#[cfg(target_os = "linux")]
pub const LAN_TCP_SO_PRIORITY_VIDEO: i32 = 5;
/// macOS SO_NET_SERVICE_TYPE (`0x1116`) = NET_SERVICE_TYPE_VI (`3`, Interactive Video).
#[cfg(target_os = "macos")]
const MACOS_SO_NET_SERVICE_TYPE: i32 = 0x1116;
#[cfg(target_os = "macos")]
pub const LAN_TCP_NET_SERVICE_TYPE_VI: i32 = 3;

/// Direct LAN TCP connect timeout (milliseconds).
pub const LAN_CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Short probe timeout when opportunistically trying a cached numeric LAN peer ID
/// before falling back to cloud rendezvous (real LAN SYN-ACK completes in <5 ms).
pub const CACHED_LAN_PROBE_TIMEOUT_MS: u64 = 600;

/// Maximum idle wait after last UDP discovery reply (milliseconds).
const DISCOVERY_IDLE_TIMEOUT_MS: u128 = 600;

/// TTL for cached IPC LAN status queries in separate UI processes (refreshed every 1s by persistent IPC).
const IPC_LAN_STATUS_CACHE_MS: u128 = 2_500;
/// Short TTL for cached local LAN IP/MAC enumeration (avoids repeated OS adapter scans).
const LOCAL_LAN_IPS_CACHE_TTL: Duration = Duration::from_secs(5);

static DIRECT_SERVER_RUNNING: AtomicBool = AtomicBool::new(false);
static ACTIVE_DIRECT_PORT: AtomicU16 = AtomicU16::new(0);
static ACTIVE_TAILHTTP_PORT: AtomicU16 = AtomicU16::new(0);

lazy_static! {
    static ref DIRECT_SERVER_BIND_ERROR: RwLock<String> = RwLock::new(String::new());
    static ref PEER_RUNTIME_META: RwLock<HashMap<String, PeerRuntimeMeta>> =
        RwLock::new(HashMap::new());
    static ref CACHED_IPC_LAN_STATUS: RwLock<Option<(Instant, LanServerStatus)>> =
        RwLock::new(None);
    static ref CACHED_LOCAL_LAN_IPS: RwLock<Option<(Instant, Vec<String>)>> = RwLock::new(None);
    static ref CACHED_IP_MAC_MAP: RwLock<Option<(Instant, HashMap<IpAddr, String>)>> =
        RwLock::new(None);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanServerStatus {
    pub running: bool,
    pub port: u16,
    pub configured_port: u16,
    pub error: String,
}

#[derive(Debug, Clone)]
struct PeerRuntimeMeta {
    preferred_ip: String,
    port: u16,
    tailhttp_port: u16,
    last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerEntry {
    pub id: String,
    pub ip: String,
    pub port: u16,
    pub tailhttp_port: u16,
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

#[derive(Debug, Clone)]
struct LanInterfaceCandidate {
    ip: Ipv4Addr,
    name: String,
    friendly_name: Option<String>,
    description: Option<String>,
    has_gateway: bool,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn set_direct_server_status(running: bool, active_port: u16, bind_error: String) {
    DIRECT_SERVER_RUNNING.store(running, Ordering::SeqCst);
    ACTIVE_DIRECT_PORT.store(if running { active_port } else { 0 }, Ordering::SeqCst);
    if let Ok(mut guard) = DIRECT_SERVER_BIND_ERROR.write() {
        *guard = bind_error;
    }
}

pub(crate) fn set_active_tailhttp_port(port: u16) {
    ACTIVE_TAILHTTP_PORT.store(port, Ordering::SeqCst);
}

pub fn get_active_tailhttp_port() -> u16 {
    ACTIVE_TAILHTTP_PORT.load(Ordering::SeqCst)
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

pub fn get_configured_direct_listen_port() -> u16 {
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

pub fn get_active_direct_listen_port() -> u16 {
    let active = ACTIVE_DIRECT_PORT.load(Ordering::SeqCst);
    if active > 0 {
        active
    } else {
        get_configured_direct_listen_port()
    }
}

pub fn get_direct_listen_port() -> u16 {
    get_active_direct_listen_port()
}

pub(crate) fn direct_listen_candidate_ports(configured_option: &str) -> Vec<u16> {
    let parsed = configured_option.trim().parse::<u16>().unwrap_or(0);
    if parsed == 0 || parsed == DEFAULT_DIRECT_PORT {
        FALLBACK_DIRECT_PORTS.to_vec()
    } else {
        vec![parsed]
    }
}

pub fn get_local_lan_server_status() -> LanServerStatus {
    let running = is_direct_server_running();
    let configured_port = get_configured_direct_listen_port();
    let active = ACTIVE_DIRECT_PORT.load(Ordering::SeqCst);
    let port = if running && active > 0 {
        active
    } else if running {
        configured_port
    } else {
        0
    };
    LanServerStatus {
        running,
        port,
        configured_port,
        error: get_direct_server_bind_error(),
    }
}

pub(crate) fn update_cached_ipc_lan_status(status: LanServerStatus) {
    if let Ok(mut guard) = CACHED_IPC_LAN_STATUS.write() {
        *guard = Some((Instant::now(), status));
    }
}

pub fn get_effective_lan_server_status() -> LanServerStatus {
    let local = get_local_lan_server_status();
    if local.running || !local.error.is_empty() {
        return local;
    }
    {
        if let Ok(guard) = CACHED_IPC_LAN_STATUS.read() {
            if let Some((at, status)) = guard.as_ref() {
                if at.elapsed().as_millis() < IPC_LAN_STATUS_CACHE_MS {
                    return status.clone();
                }
            }
        }
        if let Some(remote) = crate::ipc::get_lan_status() {
            if let Ok(mut guard) = CACHED_IPC_LAN_STATUS.write() {
                *guard = Some((Instant::now(), remote.clone()));
            }
            return remote;
        }
    }
    local
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_multicast()
}

fn is_overlay_or_tun_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 100.64.0.0/10 (CGNAT / Tailscale / EasyTier overlay)
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    // 198.18.0.0/15 (RFC 2544 / Clash / Mihomo TUN fake-IP)
    let is_clash_tun = octets[0] == 198 && (18..=19).contains(&octets[1]);
    is_cgnat || is_clash_tun
}

fn is_gateway_dot_one(ip: Ipv4Addr) -> bool {
    ip.octets()[3] == 1
}

fn is_virtual_interface_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "vethernet",
        "wsl",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "docker",
        "br-",
        "virbr",
        "veth",
        "utun",
        "tun",
        "tap",
        "tailscale",
        "meta",
        "clash",
        "mihomo",
        "loopback",
        "hyper-v",
        "zerotier",
        "wintun",
        "wireguard",
        "npcap",
        "bluetooth",
        "hamachi",
        "radmin",
        "teredo",
        "isatap",
        "podman",
        "cni",
        "flannel",
        "calico",
        "lxc",
        "virtual",
    ];
    VIRTUAL_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_virtual_interface(candidate: &LanInterfaceCandidate) -> bool {
    is_virtual_interface_label(&candidate.name)
        || candidate
            .friendly_name
            .as_deref()
            .is_some_and(is_virtual_interface_label)
        || candidate
            .description
            .as_deref()
            .is_some_and(is_virtual_interface_label)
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
        3
    } else {
        4
    }
}

/// Non-sending UDP route probe: asks the OS kernel routing table which local IPv4
/// handles outbound default-route traffic (sends zero packets on the network).
fn probe_active_outbound_ipv4() -> Option<Ipv4Addr> {
    for target in ["223.5.5.5:80", "1.1.1.1:80", "192.168.1.1:80", "10.0.0.1:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                    let ip = *v4.ip();
                    if is_usable_lan_ipv4(ip) && !is_overlay_or_tun_ipv4(ip) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

fn rank_and_filter_lan_ips(
    candidates: &[LanInterfaceCandidate],
    active_route_ip: Option<Ipv4Addr>,
) -> Vec<String> {
    // Deduplicate by IP while keeping the best interface metadata for each IP.
    let mut by_ip: HashMap<Ipv4Addr, (u8, u8)> = HashMap::new();
    for c in candidates {
        if !is_usable_lan_ipv4(c.ip) {
            continue;
        }
        let is_active = active_route_ip == Some(c.ip);
        let is_virtual = is_virtual_interface(c);
        let is_overlay = is_overlay_or_tun_ipv4(c.ip);
        let is_dot_one = is_gateway_dot_one(c.ip);

        let tier = if is_active {
            0
        } else if !is_virtual && !is_overlay && !is_dot_one && c.has_gateway {
            1
        } else if !is_virtual && !is_overlay && !is_dot_one {
            2
        } else if !is_virtual && !is_overlay {
            3
        } else {
            4
        };
        let sub_rank = ipv4_lan_rank(c.ip);
        by_ip
            .entry(c.ip)
            .and_modify(|existing| {
                if (tier, sub_rank) < *existing {
                    *existing = (tier, sub_rank);
                }
            })
            .or_insert((tier, sub_rank));
    }

    // Ensure the OS active route IP is included even if default_net omitted it.
    if let Some(active) = active_route_ip {
        if is_usable_lan_ipv4(active) && !is_overlay_or_tun_ipv4(active) {
            by_ip.entry(active).or_insert((0, ipv4_lan_rank(active)));
        }
    }

    let mut ranked: Vec<(u8, u8, Ipv4Addr)> = by_ip
        .into_iter()
        .map(|(ip, (tier, sub_rank))| (tier, sub_rank, ip))
        .collect();
    ranked.sort_by_key(|&(tier, sub_rank, ip)| (tier, sub_rank, ip));

    // When real physical non-`.1` LAN IPs exist (tiers 0..=2), filter out virtual/host-only/`.1` noise.
    let has_physical = ranked.iter().any(|&(tier, _, _)| tier <= 2);
    if has_physical {
        ranked.retain(|&(tier, _, _)| tier <= 2);
    } else if ranked.iter().any(|&(tier, _, _)| tier <= 3) {
        ranked.retain(|&(tier, _, _)| tier <= 3);
    }

    ranked.into_iter().map(|(_, _, ip)| ip.to_string()).collect()
}

#[cfg(test)]
fn sort_and_filter_lan_ips(raw: impl IntoIterator<Item = Ipv4Addr>) -> Vec<String> {
    let candidates: Vec<LanInterfaceCandidate> = raw
        .into_iter()
        .map(|ip| LanInterfaceCandidate {
            ip,
            name: "eth0".to_owned(),
            friendly_name: None,
            description: None,
            has_gateway: false,
        })
        .collect();
    rank_and_filter_lan_ips(&candidates, None)
}

pub fn invalidate_local_lan_ips_cache() {
    if let Ok(mut guard) = CACHED_LOCAL_LAN_IPS.write() {
        *guard = None;
    }
    if let Ok(mut guard) = CACHED_IP_MAC_MAP.write() {
        *guard = None;
    }
}

pub fn get_local_lan_ips() -> Vec<String> {
    if let Ok(guard) = CACHED_LOCAL_LAN_IPS.read() {
        if let Some((at, ips)) = guard.as_ref() {
            if at.elapsed() < LOCAL_LAN_IPS_CACHE_TTL {
                return ips.clone();
            }
        }
    }
    let active_route_ip = probe_active_outbound_ipv4();
    let mut candidates = Vec::new();
    for interface in default_net::get_interfaces() {
        let has_gateway = interface.gateway.is_some();
        for ipv4 in &interface.ipv4 {
            candidates.push(LanInterfaceCandidate {
                ip: ipv4.addr,
                name: interface.name.clone(),
                friendly_name: interface.friendly_name.clone(),
                description: interface.description.clone(),
                has_gateway,
            });
        }
    }
    let ranked = rank_and_filter_lan_ips(&candidates, active_route_ip);
    if let Ok(mut guard) = CACHED_LOCAL_LAN_IPS.write() {
        *guard = Some((Instant::now(), ranked.clone()));
    }
    ranked
}

pub fn get_primary_lan_ip() -> String {
    get_local_lan_ips()
        .into_iter()
        .next()
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

/// Host IP list advertised in TailRTC SDP answers.
/// When `tailscale_only` is true, only Tailscale overlay IPs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`)
/// are included; otherwise physical LAN IPs plus any Tailscale IPs are returned.
pub fn get_tailrtc_host_ips(tailscale_only: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if !tailscale_only {
        for ip in get_local_lan_ips() {
            if seen.insert(ip.clone()) {
                out.push(ip);
            }
        }
    }

    for interface in default_net::get_interfaces() {
        for ipv4 in &interface.ipv4 {
            let ip = IpAddr::V4(ipv4.addr);
            if tailproto::tailrtc::demux::is_tailscale_ip(ip) {
                let s = ipv4.addr.to_string();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
        for ipv6 in &interface.ipv6 {
            let ip = IpAddr::V6(ipv6.addr);
            if tailproto::tailrtc::demux::is_tailscale_ip(ip) {
                let s = ipv6.addr.to_string();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
    }

    if out.is_empty() && !tailscale_only {
        out.push("127.0.0.1".to_owned());
    }
    out
}

fn select_preferred_ip(ip_mac: &HashMap<String, String>) -> (String, String) {
    let mut best: Option<(u8, String, String)> = None;
    for (ip, mac) in ip_mac {
        let rank = ip
            .parse::<Ipv4Addr>()
            .map(|v4| {
                if is_usable_lan_ipv4(v4) && !is_overlay_or_tun_ipv4(v4) && !is_gateway_dot_one(v4) {
                    ipv4_lan_rank(v4)
                } else if is_usable_lan_ipv4(v4) {
                    10 + ipv4_lan_rank(v4)
                } else {
                    20
                }
            })
            .unwrap_or(25);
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

fn encode_discovery_misc(port: u16, tailhttp_port: Option<u16>) -> String {
    match tailhttp_port.filter(|&p| p > 0) {
        Some(tp) => format!("port={},tailhttp={}", port, tp),
        None => format!("port={}", port),
    }
}

fn parse_discovery_port_field(misc: &str, key: &str, default_port: u16) -> u16 {
    let trimmed = misc.trim();
    if trimmed.is_empty() {
        return default_port;
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(p) = v.get(key).and_then(|p| p.as_u64()) {
            if (1..=65535).contains(&p) {
                return p as u16;
            }
        }
    }
    let prefix = format!("{}=", key);
    for part in trimmed.split([',', ';', '&', ' ']) {
        if let Some(val) = part.trim().strip_prefix(&prefix) {
            if let Ok(port) = val.trim().parse::<u16>() {
                if port > 0 {
                    return port;
                }
            }
        }
    }
    default_port
}

fn parse_discovery_port(misc: &str) -> u16 {
    parse_discovery_port_field(misc, "port", DEFAULT_DIRECT_PORT)
}

fn parse_discovery_tailhttp_port(misc: &str) -> u16 {
    parse_discovery_port_field(misc, "tailhttp", 0)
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
            let mac = peer.ip_mac.get(&ip).cloned().unwrap_or(fallback_mac);
            let port = meta.map(|m| m.port).unwrap_or(DEFAULT_DIRECT_PORT);
            let tailhttp_port = meta.map(|m| m.tailhttp_port).unwrap_or(0);
            let last_seen_ms = meta.map(|m| m.last_seen_ms).unwrap_or(0);
            LanPeerEntry {
                id: peer.id,
                ip,
                port,
                tailhttp_port,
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
    if host.starts_with('-')
        || host.ends_with('-')
        || host.starts_with('.')
        || host.ends_with('.')
    {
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

    // Explicit `host:port` or `[IPv6]:port` always honors the explicit port.
    if trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err() {
        if let Some((host, port)) = parse_host_and_port(trimmed, DEFAULT_DIRECT_PORT) {
            return Ok(DirectLanTarget { host, port });
        }
        bail!(
            "LAN connection failed: invalid target '{}'. Use IP, IP:port, or LAN hostname.",
            trimmed
        );
    }

    // Check discovered LAN peers first so a bare IP/hostname/ID picks up advertised fallback ports.
    if let Some((ip, port)) = resolve_peer_in_entries(trimmed, entries) {
        return Ok(DirectLanTarget { host: ip, port });
    }

    // Bare IPv4 or IPv6
    if hbb_common::is_ip_str(trimmed) {
        if let Some((host, port)) = parse_host_and_port(trimmed, DEFAULT_DIRECT_PORT) {
            return Ok(DirectLanTarget { host, port });
        }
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

fn resolve_peer_tailhttp_in_entries(peer: &str, entries: &[LanPeerEntry]) -> Option<(String, u16)> {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        return None;
    }
    let find_best = |pred: &dyn Fn(&LanPeerEntry) -> bool| -> Option<(String, u16)> {
        entries
            .iter()
            .filter(|e| !e.ip.is_empty() && pred(e))
            .max_by_key(|e| (e.online, e.last_seen_ms))
            .map(|e| (e.ip.clone(), e.tailhttp_port))
    };

    find_best(&|e| e.id == trimmed)
        .or_else(|| find_best(&|e| e.hostname.eq_ignore_ascii_case(trimmed)))
        .or_else(|| find_best(&|e| e.ip == trimmed))
}

pub(crate) fn resolve_tailhttp_target_with_entries(
    peer: &str,
    entries: &[LanPeerEntry],
    default_tailhttp_port: u16,
) -> ResultType<DirectLanTarget> {
    let trimmed = peer.trim();
    if trimmed.is_empty() {
        bail!("TailHTTP connection failed: target address is empty.");
    }
    let fallback_port = if default_tailhttp_port > 0 {
        default_tailhttp_port
    } else {
        config::DEFAULT_TAILHTTP_PORT
    };

    // Explicit `host:port` or `[IPv6]:port` always honors the explicit port.
    if trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err() {
        if let Some((host, port)) = parse_host_and_port(trimmed, fallback_port) {
            return Ok(DirectLanTarget { host, port });
        }
        bail!(
            "TailHTTP connection failed: invalid target '{}'. Use IP, IP:port, or LAN hostname.",
            trimmed
        );
    }

    if let Some((ip, advertised_tailhttp_port)) = resolve_peer_tailhttp_in_entries(trimmed, entries) {
        let port = if advertised_tailhttp_port > 0 {
            advertised_tailhttp_port
        } else {
            fallback_port
        };
        return Ok(DirectLanTarget { host: ip, port });
    }

    if hbb_common::is_ip_str(trimmed) {
        if let Some((host, port)) = parse_host_and_port(trimmed, fallback_port) {
            return Ok(DirectLanTarget { host, port });
        }
    }

    if is_valid_lan_hostname(trimmed) {
        return Ok(DirectLanTarget {
            host: trimmed.to_owned(),
            port: fallback_port,
        });
    }

    bail!(
        "TailHTTP target '{}' was not found on the local network. Enter an IP, IP:port, or refresh LAN Discovery.",
        trimmed
    )
}

pub(crate) fn resolve_tailhttp_target(peer: &str) -> ResultType<DirectLanTarget> {
    let entries = get_lan_peer_entries();
    resolve_tailhttp_target_with_entries(peer, &entries, config::tailhttp_port())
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
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive.with_retries(3);
    if let Err(err) = sock_ref.set_tcp_keepalive(&keepalive) {
        log::debug!("LAN socket set_tcp_keepalive failed: {}", err);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::io::AsRawFd;
        #[cfg(target_os = "linux")]
        const TCP_NOTSENT_LOWAT_OPT: hbb_common::libc::c_int = hbb_common::libc::TCP_NOTSENT_LOWAT;
        // Darwin <netinet/tcp.h>: #define TCP_NOTSENT_LOWAT 0x201
        #[cfg(target_os = "macos")]
        const TCP_NOTSENT_LOWAT_OPT: hbb_common::libc::c_int = 0x201;

        let lowat = LAN_TCP_NOTSENT_LOWAT_BYTES;
        let rc = unsafe {
            hbb_common::libc::setsockopt(
                stream.as_raw_fd(),
                hbb_common::libc::IPPROTO_TCP,
                TCP_NOTSENT_LOWAT_OPT,
                (&lowat as *const i32).cast(),
                std::mem::size_of::<i32>() as hbb_common::libc::socklen_t,
            )
        };
        if rc != 0 {
            log::debug!(
                "LAN socket TCP_NOTSENT_LOWAT failed: {}",
                std::io::Error::last_os_error()
            );
        }

        // Set IP_TOS / IPV6_TCLASS before SO_PRIORITY because Linux IP_TOS overwrites sk_priority via rt_tos2priority.
        let tos = LAN_TCP_DSCP_AF41_TOS;
        match stream.local_addr() {
            Ok(SocketAddr::V4(_)) => {
                let rc = unsafe {
                    hbb_common::libc::setsockopt(
                        stream.as_raw_fd(),
                        hbb_common::libc::IPPROTO_IP,
                        hbb_common::libc::IP_TOS,
                        (&tos as *const i32).cast(),
                        std::mem::size_of::<i32>() as hbb_common::libc::socklen_t,
                    )
                };
                if rc != 0 {
                    log::debug!(
                        "LAN socket IP_TOS failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
            Ok(SocketAddr::V6(_)) => {
                let rc = unsafe {
                    hbb_common::libc::setsockopt(
                        stream.as_raw_fd(),
                        hbb_common::libc::IPPROTO_IPV6,
                        hbb_common::libc::IPV6_TCLASS,
                        (&tos as *const i32).cast(),
                        std::mem::size_of::<i32>() as hbb_common::libc::socklen_t,
                    )
                };
                if rc != 0 {
                    log::debug!(
                        "LAN socket IPV6_TCLASS failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
            Err(_) => {}
        }

        #[cfg(target_os = "macos")]
        {
            let svc_type = LAN_TCP_NET_SERVICE_TYPE_VI;
            let rc = unsafe {
                hbb_common::libc::setsockopt(
                    stream.as_raw_fd(),
                    hbb_common::libc::SOL_SOCKET,
                    MACOS_SO_NET_SERVICE_TYPE,
                    (&svc_type as *const i32).cast(),
                    std::mem::size_of::<i32>() as hbb_common::libc::socklen_t,
                )
            };
            if rc != 0 {
                log::debug!(
                    "LAN socket SO_NET_SERVICE_TYPE failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }

        #[cfg(target_os = "linux")]
        {
            let prio = LAN_TCP_SO_PRIORITY_VIDEO;
            let rc = unsafe {
                hbb_common::libc::setsockopt(
                    stream.as_raw_fd(),
                    hbb_common::libc::SOL_SOCKET,
                    hbb_common::libc::SO_PRIORITY,
                    (&prio as *const i32).cast(),
                    std::mem::size_of::<i32>() as hbb_common::libc::socklen_t,
                )
            };
            if rc != 0 {
                log::debug!(
                    "LAN socket SO_PRIORITY failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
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

pub(super) fn start_listening() -> ResultType<()> {
    let port = get_broadcast_port();
    let socket = loop {
        match bind_discovery_listener(port) {
            Ok(sock) => break sock,
            Err(err) => {
                log::warn!(
                    "LAN discovery UDP port {} unavailable ({}); retrying in 5s without affecting direct TCP server",
                    port,
                    err
                );
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    };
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
                                let active_port = get_active_direct_listen_port();
                                let active_tailhttp_port = get_active_tailhttp_port();
                                let tailhttp_opt = if active_tailhttp_port > 0 {
                                    Some(active_tailhttp_port)
                                } else {
                                    match config::transport_protocol_mode() {
                                        config::TransportProtocol::TailRtc
                                        | config::TransportProtocol::TailHttp => {
                                            Some(config::tailhttp_port())
                                        }
                                        config::TransportProtocol::Traditional => None,
                                    }
                                };
                                let peer = PeerDiscovery {
                                    cmd: "pong".to_owned(),
                                    mac: get_mac(&self_addr),
                                    id,
                                    hostname,
                                    username: crate::platform::get_active_username(),
                                    platform: whoami::platform().to_string(),
                                    misc: encode_discovery_misc(active_port, tailhttp_opt),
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
    invalidate_local_lan_ips_cache();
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

fn get_mac(ip: &IpAddr) -> String {
    if let Ok(mac) = get_mac_by_ip(ip) {
        mac.to_string()
    } else {
        "".to_owned()
    }
}

fn get_mac_by_ip(ip: &IpAddr) -> ResultType<String> {
    if let Ok(guard) = CACHED_IP_MAC_MAP.read() {
        if let Some((at, map)) = guard.as_ref() {
            if at.elapsed() < LOCAL_LAN_IPS_CACHE_TTL {
                return map
                    .get(ip)
                    .cloned()
                    .ok_or_else(|| hbb_common::anyhow::anyhow!("No interface found for ip: {:?}", ip));
            }
        }
    }
    let mut map = HashMap::new();
    for interface in default_net::get_interfaces() {
        if let Some(mac_addr) = interface.mac_addr {
            let mac = mac_addr.address();
            for v4 in &interface.ipv4 {
                map.entry(IpAddr::V4(v4.addr)).or_insert_with(|| mac.clone());
            }
            for v6 in &interface.ipv6 {
                map.entry(IpAddr::V6(v6.addr)).or_insert_with(|| mac.clone());
            }
        }
    }
    let res = map
        .get(ip)
        .cloned()
        .ok_or_else(|| hbb_common::anyhow::anyhow!("No interface found for ip: {:?}", ip));
    if let Ok(mut guard) = CACHED_IP_MAC_MAP.write() {
        *guard = Some((Instant::now(), map));
    }
    res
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
    tx: UnboundedSender<(config::DiscoveryPeer, u16, u16)>,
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
                                let peer_port = parse_discovery_port(&p.misc);
                                let peer_tailhttp_port = parse_discovery_tailhttp_port(&p.misc);
                                allow_err!(tx.send((
                                    config::DiscoveryPeer {
                                        id: p.id.clone(),
                                        ip_mac: HashMap::from([
                                            (addr.ip().to_string(), p.mac.clone(),)
                                        ]),
                                        username: p.username.clone(),
                                        hostname: p.hostname.clone(),
                                        platform: p.platform.clone(),
                                        online: true,
                                    },
                                    peer_port,
                                    peer_tailhttp_port,
                                )));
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

fn spawn_wait_responses(
    sockets: Vec<UdpSocket>,
) -> UnboundedReceiver<(config::DiscoveryPeer, u16, u16)> {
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

fn record_peer_runtime_meta(peer: &config::DiscoveryPeer, port: u16, tailhttp_port: u16) {
    let (preferred_ip, _) = select_preferred_ip(&peer.ip_mac);
    if let Ok(mut meta) = PEER_RUNTIME_META.write() {
        meta.insert(
            peer.id.clone(),
            PeerRuntimeMeta {
                preferred_ip,
                port: if port > 0 { port } else { DEFAULT_DIRECT_PORT },
                tailhttp_port,
                last_seen_ms: now_epoch_ms(),
            },
        );
    }
}

fn discovery_peers_equal(a: &[config::DiscoveryPeer], b: &[config::DiscoveryPeer]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| {
            x.id == y.id
                && x.ip_mac == y.ip_mac
                && x.username == y.username
                && x.hostname == y.hostname
                && x.platform == y.platform
                && x.online == y.online
        })
}

async fn handle_received_peers(
    mut rx: UnboundedReceiver<(config::DiscoveryPeer, u16, u16)>,
) -> ResultType<()> {
    let mut peers = config::LanPeers::load().peers;
    let mut last_persisted = peers.clone();
    peers.iter_mut().for_each(|peer| {
        peer.online = false;
    });

    let mut response_set = HashSet::new();
    let mut last_write_time: Option<Instant> = None;
    loop {
        tokio::select! {
            data = rx.recv() => match data {
                Some((mut peer, peer_port, peer_tailhttp_port)) => {
                    let in_response_set = !response_set.insert(peer.id.clone());
                    if let Some(pos) = peers.iter().position(|x| x.is_same_peer(&peer)) {
                        let peer1 = peers.remove(pos);
                        if in_response_set {
                            peer.ip_mac.extend(peer1.ip_mac);
                            peer.online = true;
                        }
                    }
                    record_peer_runtime_meta(&peer, peer_port, peer_tailhttp_port);
                    peers.insert(0, peer);
                    if last_write_time.map(|t| t.elapsed().as_millis() > 300).unwrap_or(true)
                        && !discovery_peers_equal(&peers, &last_persisted)
                    {
                        config::LanPeers::store(&peers);
                        last_persisted = peers.clone();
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

    if !discovery_peers_equal(&peers, &last_persisted) {
        config::LanPeers::store(&peers);
        #[cfg(feature = "flutter")]
        crate::flutter_ffi::main_load_lan_peers();
    }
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
                tailhttp_port: 21120,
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
                tailhttp_port: 21190,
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
            compute_ipv4_broadcast(
                Ipv4Addr::new(192, 168, 1, 42),
                Ipv4Addr::new(255, 255, 255, 0)
            ),
            Some(Ipv4Addr::new(192, 168, 1, 255))
        );
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::new(10, 10, 4, 9), Ipv4Addr::new(255, 255, 254, 0)),
            Some(Ipv4Addr::new(10, 10, 5, 255))
        );
        assert_eq!(
            compute_ipv4_broadcast(Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)),
            None
        );
        assert_eq!(
            compute_ipv4_broadcast(
                Ipv4Addr::new(169, 254, 1, 2),
                Ipv4Addr::new(255, 255, 0, 0)
            ),
            None
        );
        assert_eq!(
            compute_ipv4_broadcast(
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(255, 255, 255, 255)
            ),
            None
        );

        let targets = build_broadcast_targets(&[
            (Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0)),
            (
                Ipv4Addr::new(192, 168, 50, 10),
                Ipv4Addr::new(255, 255, 255, 0),
            ),
            (
                Ipv4Addr::new(192, 168, 50, 10),
                Ipv4Addr::new(255, 255, 255, 0),
            ),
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
        assert_eq!(
            targets[2],
            (Ipv4Addr::UNSPECIFIED, vec![Ipv4Addr::BROADCAST])
        );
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
        // Overlay CGNAT 100.64.0.2 is filtered out when real physical LAN IPs exist.
        assert_eq!(ips, vec!["192.168.1.20", "10.0.0.8", "172.18.0.5"]);
    }

    #[test]
    fn test_rank_and_filter_lan_ips_prefers_active_route_and_filters_virtual_dot_one() {
        let candidates = vec![
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(192, 168, 10, 1),
                name: "VMware Network Adapter VMnet1".to_owned(),
                friendly_name: Some("VMnet1".to_owned()),
                description: Some("VMware Virtual Ethernet Adapter".to_owned()),
                has_gateway: false,
            },
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(192, 168, 204, 1),
                name: "vEthernet (WSL)".to_owned(),
                friendly_name: Some("vEthernet (WSL)".to_owned()),
                description: Some("Hyper-V Virtual Ethernet Adapter".to_owned()),
                has_gateway: false,
            },
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(172, 30, 224, 1),
                name: "eth-bridge".to_owned(),
                friendly_name: None,
                description: None,
                has_gateway: false,
            },
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(198, 18, 0, 1),
                name: "Meta".to_owned(),
                friendly_name: Some("Clash".to_owned()),
                description: None,
                has_gateway: true,
            },
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(100, 64, 0, 5),
                name: "Tailscale".to_owned(),
                friendly_name: Some("Tailscale".to_owned()),
                description: None,
                has_gateway: false,
            },
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(192, 168, 82, 12),
                name: "Ethernet".to_owned(),
                friendly_name: Some("Ethernet".to_owned()),
                description: Some("Intel(R) Ethernet Controller".to_owned()),
                has_gateway: true,
            },
            LanInterfaceCandidate {
                ip: Ipv4Addr::new(10, 20, 30, 40),
                name: "Wi-Fi".to_owned(),
                friendly_name: Some("Wi-Fi".to_owned()),
                description: Some("Intel(R) Wi-Fi 6E".to_owned()),
                has_gateway: false,
            },
        ];

        // Active route is 192.168.82.12: it must rank #1, Wi-Fi #2, all virtual/.1/TUN filtered out.
        let ips = rank_and_filter_lan_ips(&candidates, Some(Ipv4Addr::new(192, 168, 82, 12)));
        assert_eq!(ips, vec!["192.168.82.12", "10.20.30.40"]);

        // Even without active_route_ip probe, physical gateway NIC ranks #1 and virtual/.1 are excluded.
        let ips_no_probe = rank_and_filter_lan_ips(&candidates, None);
        assert_eq!(ips_no_probe, vec!["192.168.82.12", "10.20.30.40"]);

        // If the active route IP happens to be Wi-Fi 10.20.30.40, it beats Ethernet 192.168.82.12.
        let ips_wifi_active =
            rank_and_filter_lan_ips(&candidates, Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(ips_wifi_active, vec!["10.20.30.40", "192.168.82.12"]);
    }

    #[test]
    fn test_rank_and_filter_lan_ips_fallback_when_only_virtual_or_dot_one() {
        let only_dot_one = vec![LanInterfaceCandidate {
            ip: Ipv4Addr::new(192, 168, 5, 1),
            name: "eth0".to_owned(),
            friendly_name: None,
            description: None,
            has_gateway: false,
        }];
        assert_eq!(
            rank_and_filter_lan_ips(&only_dot_one, None),
            vec!["192.168.5.1"]
        );

        let only_virtual = vec![LanInterfaceCandidate {
            ip: Ipv4Addr::new(100, 64, 0, 9),
            name: "Tailscale".to_owned(),
            friendly_name: None,
            description: None,
            has_gateway: false,
        }];
        assert_eq!(
            rank_and_filter_lan_ips(&only_virtual, None),
            vec!["100.64.0.9"]
        );
    }

    #[test]
    fn test_direct_listen_candidate_ports_default_and_custom() {
        assert_eq!(
            direct_listen_candidate_ports(""),
            FALLBACK_DIRECT_PORTS.to_vec()
        );
        assert_eq!(
            direct_listen_candidate_ports("0"),
            FALLBACK_DIRECT_PORTS.to_vec()
        );
        assert_eq!(
            direct_listen_candidate_ports("21118"),
            FALLBACK_DIRECT_PORTS.to_vec()
        );
        assert_eq!(direct_listen_candidate_ports("21150"), vec![21150]);
    }

    #[test]
    fn test_discovery_misc_port_roundtrip() {
        let encoded = encode_discovery_misc(21128, None);
        assert_eq!(encoded, "port=21128");
        assert_eq!(parse_discovery_port(&encoded), 21128);
        assert_eq!(parse_discovery_tailhttp_port(&encoded), 0);

        let encoded_tail = encode_discovery_misc(21128, Some(21190));
        assert_eq!(encoded_tail, "port=21128,tailhttp=21190");
        assert_eq!(parse_discovery_port(&encoded_tail), 21128);
        assert_eq!(parse_discovery_tailhttp_port(&encoded_tail), 21190);

        assert_eq!(parse_discovery_port(r#"{"port":21138,"tailhttp":21125}"#), 21138);
        assert_eq!(
            parse_discovery_tailhttp_port(r#"{"port":21138,"tailhttp":21125}"#),
            21125
        );
        assert_eq!(parse_discovery_port(""), DEFAULT_DIRECT_PORT);
        assert_eq!(parse_discovery_port("port=0"), DEFAULT_DIRECT_PORT);
    }

    #[test]
    fn test_resolve_tailhttp_target_cases() {
        let entries = sample_entries();
        assert_eq!(
            resolve_tailhttp_target_with_entries("192.168.1.100", &entries, 21120).unwrap(),
            DirectLanTarget {
                host: "192.168.1.100".to_owned(),
                port: 21120,
            }
        );
        assert_eq!(
            resolve_tailhttp_target_with_entries("192.168.1.100:22222", &entries, 21120).unwrap(),
            DirectLanTarget {
                host: "192.168.1.100".to_owned(),
                port: 22222,
            }
        );
        assert_eq!(
            resolve_tailhttp_target_with_entries("987654321", &entries, 21120).unwrap(),
            DirectLanTarget {
                host: "10.0.0.12".to_owned(),
                port: 21190,
            }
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
        // Bare discovered IP picks up its advertised fallback port automatically.
        assert_eq!(
            resolve_direct_target_with_entries("10.0.0.12", &entries).unwrap(),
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
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::io::AsRawFd;
            #[cfg(target_os = "linux")]
            const TCP_NOTSENT_LOWAT_OPT: hbb_common::libc::c_int =
                hbb_common::libc::TCP_NOTSENT_LOWAT;
            #[cfg(target_os = "macos")]
            const TCP_NOTSENT_LOWAT_OPT: hbb_common::libc::c_int = 0x201;

            let mut val: i32 = 0;
            let mut len = std::mem::size_of::<i32>() as hbb_common::libc::socklen_t;
            let rc = unsafe {
                hbb_common::libc::getsockopt(
                    client.as_raw_fd(),
                    hbb_common::libc::IPPROTO_TCP,
                    TCP_NOTSENT_LOWAT_OPT,
                    (&mut val as *mut i32).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(val, LAN_TCP_NOTSENT_LOWAT_BYTES);

            let mut tos: i32 = 0;
            let mut tos_len = std::mem::size_of::<i32>() as hbb_common::libc::socklen_t;
            let tos_rc = unsafe {
                hbb_common::libc::getsockopt(
                    client.as_raw_fd(),
                    hbb_common::libc::IPPROTO_IP,
                    hbb_common::libc::IP_TOS,
                    (&mut tos as *mut i32).cast(),
                    &mut tos_len,
                )
            };
            assert_eq!(tos_rc, 0);
            assert_eq!(tos, LAN_TCP_DSCP_AF41_TOS);

            #[cfg(target_os = "linux")]
            {
                let mut prio: i32 = 0;
                let mut prio_len = std::mem::size_of::<i32>() as hbb_common::libc::socklen_t;
                let prio_rc = unsafe {
                    hbb_common::libc::getsockopt(
                        client.as_raw_fd(),
                        hbb_common::libc::SOL_SOCKET,
                        hbb_common::libc::SO_PRIORITY,
                        (&mut prio as *mut i32).cast(),
                        &mut prio_len,
                    )
                };
                assert_eq!(prio_rc, 0);
                assert_eq!(prio, LAN_TCP_SO_PRIORITY_VIDEO);
            }

            #[cfg(target_os = "macos")]
            {
                let mut svc_type: i32 = 0;
                let mut svc_len = std::mem::size_of::<i32>() as hbb_common::libc::socklen_t;
                let svc_rc = unsafe {
                    hbb_common::libc::getsockopt(
                        client.as_raw_fd(),
                        hbb_common::libc::SOL_SOCKET,
                        MACOS_SO_NET_SERVICE_TYPE,
                        (&mut svc_type as *mut i32).cast(),
                        &mut svc_len,
                    )
                };
                assert_eq!(svc_rc, 0);
                assert_eq!(svc_type, LAN_TCP_NET_SERVICE_TYPE_VI);
            }
        }
    }

    #[test]
    fn test_local_lan_ips_cache_and_invalidation() {
        invalidate_local_lan_ips_cache();
        {
            let mut guard = CACHED_LOCAL_LAN_IPS.write().unwrap();
            *guard = Some((Instant::now(), vec!["10.99.88.77".to_owned()]));
        }
        assert_eq!(get_local_lan_ips(), vec!["10.99.88.77".to_owned()]);
        invalidate_local_lan_ips_cache();
        assert!(CACHED_LOCAL_LAN_IPS.read().unwrap().is_none());
        let fresh = get_local_lan_ips();
        assert_ne!(fresh, vec!["10.99.88.77".to_owned()]);
        invalidate_local_lan_ips_cache();
    }
}
