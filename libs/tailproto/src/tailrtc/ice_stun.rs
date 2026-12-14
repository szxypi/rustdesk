use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use super::demux::{is_tailscale_addr, sockaddr_eq};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_FINGERPRINT_XOR: u32 = 0x5354_554E;

pub const STUN_METHOD_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_METHOD_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_METHOD_BINDING_ERROR_RESPONSE: u16 = 0x0111;

pub const STUN_ATTR_USERNAME: u16 = 0x0006;
pub const STUN_ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const STUN_ATTR_ERROR_CODE: u16 = 0x0009;
pub const STUN_ATTR_MESSAGE_INTEGRITY_SHA256: u16 = 0x001C;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const STUN_ATTR_PRIORITY: u16 = 0x0024;
pub const STUN_ATTR_USE_CANDIDATE: u16 = 0x0025;
pub const STUN_ATTR_FINGERPRINT: u16 = 0x8028;
pub const STUN_ATTR_ICE_CONTROLLED: u16 = 0x8029;
pub const STUN_ATTR_ICE_CONTROLLING: u16 = 0x802A;

pub const STUN_TX_RING_SIZE: usize = 32;
pub const CONSENT_TIMEOUT_MS: u64 = 30_000;
pub const STUN_CHECK_INTERVAL_CONNECTING_MS: u64 = 50;
pub const STUN_CHECK_INTERVAL_CONNECTED_MS: u64 = 5_000;
const DEFAULT_HOST_PRIORITY: u32 = 0x6E00_01FF;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StunError {
    #[error("malformed STUN packet")]
    MalformedPacket,
    #[error("invalid or mismatched ICE USERNAME")]
    InvalidUsername,
    #[error("invalid or missing STUN MESSAGE-INTEGRITY")]
    InvalidIntegrity,
    #[error("invalid STUN FINGERPRINT or trailing attributes")]
    InvalidFingerprint,
    #[error("unmatched STUN transaction ID or source address")]
    UnmatchedTransaction,
    #[error("invalid STUN credentials or arguments")]
    InvalidArguments,
    #[error("HMAC computation failed")]
    CryptoError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceRole {
    Controlled,
    Controlling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunTxEntry {
    pub tx_id: [u8; 12],
    pub dest: SocketAddr,
    pub sent_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunEvent {
    BindingRequest {
        tx_id: [u8; 12],
        use_candidate: bool,
        use_sha256: bool,
        response: Vec<u8>,
    },
    BindingResponse {
        tx_id: [u8; 12],
        matched_tx_idx: usize,
        mapped_addr: Option<SocketAddr>,
    },
    BindingError {
        tx_id: [u8; 12],
        matched_tx_idx: usize,
        error_code: u16,
    },
    Ignored,
}

/// Compute IEEE 802.3 CRC-32 (used by RFC 5389 STUN FINGERPRINT).
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Generate RFC 8839 alphanumeric local ICE credentials (8-char ufrag, 24-char pwd).
pub fn generate_ice_credentials() -> (String, String) {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    let mut rand_str = |len: usize| -> String {
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        raw.into_iter()
            .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
            .collect()
    };
    (rand_str(8), rand_str(24))
}

/// Generate a random non-zero 12-byte STUN transaction ID.
pub fn generate_tx_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut id);
    if is_zero_tx_id(&id) {
        id[0] = 1;
    }
    id
}

fn is_zero_tx_id(id: &[u8; 12]) -> bool {
    id.iter().fold(0u8, |acc, &b| acc | b) == 0
}

fn compute_hmac_sha1(key: &str, data: &[u8]) -> Result<[u8; 20], StunError> {
    let mut mac = HmacSha1::new_from_slice(key.as_bytes()).map_err(|_| StunError::CryptoError)?;
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 20];
    res.copy_from_slice(&out);
    Ok(res)
}

fn compute_hmac_sha256(key: &str, data: &[u8]) -> Result<[u8; 32], StunError> {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).map_err(|_| StunError::CryptoError)?;
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    Ok(res)
}

fn verify_stun_mi(pkt: &[u8], offset: usize, val_off: usize, pwd: &str) -> bool {
    if pwd.is_empty() || offset < 20 || offset > 1500 || val_off + 20 > pkt.len() {
        return false;
    }
    let mut tmp = pkt[..offset].to_vec();
    let adjusted_len = (offset - 20 + 24) as u16;
    tmp[2..4].copy_from_slice(&adjusted_len.to_be_bytes());
    match compute_hmac_sha1(pwd, &tmp) {
        Ok(expected) => bool::from(expected.ct_eq(&pkt[val_off..val_off + 20])),
        Err(_) => false,
    }
}

fn verify_stun_mi_sha256(pkt: &[u8], offset: usize, val_off: usize, pwd: &str) -> bool {
    if pwd.is_empty() || offset < 20 || offset > 1500 || val_off + 32 > pkt.len() {
        return false;
    }
    let mut tmp = pkt[..offset].to_vec();
    let adjusted_len = (offset - 20 + 36) as u16;
    tmp[2..4].copy_from_slice(&adjusted_len.to_be_bytes());
    match compute_hmac_sha256(pwd, &tmp) {
        Ok(expected) => bool::from(expected.ct_eq(&pkt[val_off..val_off + 32])),
        Err(_) => false,
    }
}

fn verify_stun_fingerprint(pkt: &[u8], offset: usize, val_off: usize) -> bool {
    if val_off + 4 > pkt.len() {
        return false;
    }
    let expected = crc32(&pkt[..offset]) ^ STUN_FINGERPRINT_XOR;
    let actual = u32::from_be_bytes([
        pkt[val_off],
        pkt[val_off + 1],
        pkt[val_off + 2],
        pkt[val_off + 3],
    ]);
    actual == expected
}

fn decode_xor_mapped_address(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 if val.len() == 8 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        0x02 if val.len() == 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = val[4 + i] ^ mask[i];
            }
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            )))
        }
        _ => None,
    }
}

fn append_mi_sha1(buf: &mut Vec<u8>, pwd: &str) -> Result<(), StunError> {
    let adjusted_len = (buf.len() - 20 + 24) as u16;
    buf[2..4].copy_from_slice(&adjusted_len.to_be_bytes());
    let mi = compute_hmac_sha1(pwd, buf)?;
    buf.extend_from_slice(&STUN_ATTR_MESSAGE_INTEGRITY.to_be_bytes());
    buf.extend_from_slice(&20u16.to_be_bytes());
    buf.extend_from_slice(&mi);
    Ok(())
}

fn append_mi_sha256(buf: &mut Vec<u8>, pwd: &str) -> Result<(), StunError> {
    let adjusted_len = (buf.len() - 20 + 36) as u16;
    buf[2..4].copy_from_slice(&adjusted_len.to_be_bytes());
    let mi = compute_hmac_sha256(pwd, buf)?;
    buf.extend_from_slice(&STUN_ATTR_MESSAGE_INTEGRITY_SHA256.to_be_bytes());
    buf.extend_from_slice(&32u16.to_be_bytes());
    buf.extend_from_slice(&mi);
    Ok(())
}

fn append_fingerprint(buf: &mut Vec<u8>) {
    let total_attr_len = (buf.len() - 20 + 8) as u16;
    buf[2..4].copy_from_slice(&total_attr_len.to_be_bytes());
    let fp = crc32(buf) ^ STUN_FINGERPRINT_XOR;
    buf.extend_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&fp.to_be_bytes());
}

/// Build a STUN Binding Request with USERNAME, PRIORITY, ICE-CONTROLLED/ICE-CONTROLLING,
/// optional USE-CANDIDATE, HMAC-SHA1 MESSAGE-INTEGRITY, and FINGERPRINT.
pub fn build_binding_request(
    remote_ufrag: &str,
    local_ufrag: &str,
    remote_pwd: &str,
    role: IceRole,
    tie_breaker: u64,
    tx_id: &[u8; 12],
    use_candidate: bool,
) -> Result<Vec<u8>, StunError> {
    if remote_ufrag.is_empty() || local_ufrag.is_empty() || remote_pwd.is_empty() {
        return Err(StunError::InvalidArguments);
    }
    let uname = format!("{remote_ufrag}:{local_ufrag}");
    if uname.len() > 513 {
        return Err(StunError::InvalidArguments);
    }
    let uname_padded = (uname.len() + 3) & !3;

    let mut out = Vec::with_capacity(20 + 4 + uname_padded + 8 + 12 + 4 + 24 + 8);
    out.extend_from_slice(&STUN_METHOD_BINDING_REQUEST.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx_id);

    // USERNAME
    out.extend_from_slice(&STUN_ATTR_USERNAME.to_be_bytes());
    out.extend_from_slice(&(uname.len() as u16).to_be_bytes());
    out.extend_from_slice(uname.as_bytes());
    out.resize(out.len() + (uname_padded - uname.len()), 0);

    // PRIORITY
    out.extend_from_slice(&STUN_ATTR_PRIORITY.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&DEFAULT_HOST_PRIORITY.to_be_bytes());

    // ICE-CONTROLLED or ICE-CONTROLLING
    let role_attr = match role {
        IceRole::Controlled => STUN_ATTR_ICE_CONTROLLED,
        IceRole::Controlling => STUN_ATTR_ICE_CONTROLLING,
    };
    out.extend_from_slice(&role_attr.to_be_bytes());
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&tie_breaker.to_be_bytes());

    if use_candidate {
        out.extend_from_slice(&STUN_ATTR_USE_CANDIDATE.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }

    append_mi_sha1(&mut out, remote_pwd)?;
    append_fingerprint(&mut out);
    Ok(out)
}

/// Build a STUN Binding Success Response with `XOR-MAPPED-ADDRESS` (normalizing `::ffff:` IPv4-mapped
/// IPv6 to IPv4 family `0x01`), HMAC-SHA1 or HMAC-SHA256 integrity, and FINGERPRINT.
pub fn build_binding_response(
    tx_id: &[u8; 12],
    mapped_addr: SocketAddr,
    local_pwd: &str,
    use_sha256: bool,
) -> Result<Vec<u8>, StunError> {
    if local_pwd.is_empty() {
        return Err(StunError::InvalidArguments);
    }

    let port = mapped_addr.port();
    let normalized_ip = match mapped_addr.ip() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };

    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&STUN_METHOD_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx_id);

    // XOR-MAPPED-ADDRESS
    out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match normalized_ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&8u16.to_be_bytes());
            out.push(0x00);
            out.push(0x01);
            out.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from(v4) ^ STUN_MAGIC_COOKIE;
            out.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&20u16.to_be_bytes());
            out.push(0x00);
            out.push(0x02);
            out.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let ip6 = v6.octets();
            for i in 0..16 {
                out.push(ip6[i] ^ mask[i]);
            }
        }
    }

    if use_sha256 {
        append_mi_sha256(&mut out, local_pwd)?;
    } else {
        append_mi_sha1(&mut out, local_pwd)?;
    }
    append_fingerprint(&mut out);
    Ok(out)
}

/// Build an authenticated STUN Binding Error Response (e.g., 403 Forbidden for RFC 7675 consent revocation).
pub fn build_binding_error_response(
    tx_id: &[u8; 12],
    local_pwd: &str,
    error_code: u16,
    use_sha256: bool,
) -> Result<Vec<u8>, StunError> {
    if local_pwd.is_empty() || !(300..=699).contains(&error_code) {
        return Err(StunError::InvalidArguments);
    }
    let class = (error_code / 100) as u8;
    let number = (error_code % 100) as u8;

    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&STUN_METHOD_BINDING_ERROR_RESPONSE.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx_id);

    out.extend_from_slice(&STUN_ATTR_ERROR_CODE.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, class & 0x07, number]);

    if use_sha256 {
        append_mi_sha256(&mut out, local_pwd)?;
    } else {
        append_mi_sha1(&mut out, local_pwd)?;
    }
    append_fingerprint(&mut out);
    Ok(out)
}

/// Validate and process an inbound STUN packet with strict constant-time authentication.
pub fn handle_stun_packet(
    pkt: &[u8],
    from: SocketAddr,
    local_ufrag: &str,
    local_pwd: &str,
    remote_ufrag: &str,
    remote_pwd: &str,
    expected_txs: &[Option<StunTxEntry>],
) -> Result<StunEvent, StunError> {
    if pkt.len() < 20 {
        return Err(StunError::MalformedPacket);
    }
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(StunError::MalformedPacket);
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if (msg_len & 3) != 0 || 20 + msg_len > pkt.len() {
        return Err(StunError::MalformedPacket);
    }

    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);
    let end = 20 + msg_len;

    if msg_type == STUN_METHOD_BINDING_RESPONSE || msg_type == STUN_METHOD_BINDING_ERROR_RESPONSE {
        if remote_pwd.is_empty() || expected_txs.is_empty() {
            return Err(StunError::UnmatchedTransaction);
        }

        let mut matched_idx = None;
        for (i, entry) in expected_txs.iter().enumerate() {
            if let Some(tx) = entry {
                if is_zero_tx_id(&tx.tx_id) {
                    continue;
                }
                if bool::from(tx_id.ct_eq(&tx.tx_id)) && sockaddr_eq(from, tx.dest) {
                    matched_idx = Some(i);
                    break;
                }
            }
        }
        let matched_tx_idx = matched_idx.ok_or(StunError::UnmatchedTransaction)?;

        let mut saw_mi = false;
        let mut mi_valid = false;
        let mut saw_mi256 = false;
        let mut mi256_valid = false;
        let mut saw_fp = false;
        let mut error_code: u16 = 0;
        let mut mapped_addr: Option<SocketAddr> = None;

        let mut offset = 20usize;
        while offset + 4 <= end {
            let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
            let attr_len = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) as usize;
            let val_off = offset + 4;
            if attr_len > end - val_off {
                return Err(StunError::MalformedPacket);
            }
            if saw_fp {
                return Err(StunError::InvalidFingerprint);
            }

            if attr_type == STUN_ATTR_MESSAGE_INTEGRITY {
                if saw_mi || saw_mi256 || attr_len != 20 {
                    return Err(StunError::InvalidIntegrity);
                }
                saw_mi = true;
                mi_valid = verify_stun_mi(pkt, offset, val_off, remote_pwd);
                if !mi_valid {
                    return Err(StunError::InvalidIntegrity);
                }
            } else if attr_type == STUN_ATTR_MESSAGE_INTEGRITY_SHA256 {
                if saw_mi256 || attr_len != 32 {
                    return Err(StunError::InvalidIntegrity);
                }
                saw_mi256 = true;
                mi256_valid = verify_stun_mi_sha256(pkt, offset, val_off, remote_pwd);
                if !mi256_valid {
                    return Err(StunError::InvalidIntegrity);
                }
            } else if attr_type == STUN_ATTR_FINGERPRINT {
                if (!saw_mi && !saw_mi256)
                    || attr_len != 4
                    || !verify_stun_fingerprint(pkt, offset, val_off)
                {
                    return Err(StunError::InvalidFingerprint);
                }
                saw_fp = true;
            } else if !saw_mi && !saw_mi256 {
                if msg_type == STUN_METHOD_BINDING_ERROR_RESPONSE
                    && attr_type == STUN_ATTR_ERROR_CODE
                {
                    if attr_len < 4 {
                        return Err(StunError::MalformedPacket);
                    }
                    let err_class = pkt[val_off + 2] & 0x07;
                    let err_num = pkt[val_off + 3];
                    if !(3..=6).contains(&err_class) || err_num > 99 {
                        return Err(StunError::MalformedPacket);
                    }
                    error_code = (err_class as u16) * 100 + (err_num as u16);
                } else if msg_type == STUN_METHOD_BINDING_RESPONSE
                    && attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS
                {
                    mapped_addr = decode_xor_mapped_address(&pkt[val_off..val_off + attr_len], &tx_id);
                }
            }

            let padded = (attr_len + 3) & !3;
            if padded > end - val_off {
                return Err(StunError::MalformedPacket);
            }
            offset = val_off + padded;
        }

        if !((saw_mi && mi_valid) || (saw_mi256 && mi256_valid)) {
            return Err(StunError::InvalidIntegrity);
        }

        return if msg_type == STUN_METHOD_BINDING_ERROR_RESPONSE {
            if error_code == 0 {
                return Err(StunError::MalformedPacket);
            }
            Ok(StunEvent::BindingError {
                tx_id,
                matched_tx_idx,
                error_code,
            })
        } else {
            Ok(StunEvent::BindingResponse {
                tx_id,
                matched_tx_idx,
                mapped_addr,
            })
        };
    }

    if msg_type != STUN_METHOD_BINDING_REQUEST {
        return Ok(StunEvent::Ignored);
    }

    if local_ufrag.is_empty() || local_pwd.is_empty() || remote_ufrag.is_empty() {
        return Err(StunError::InvalidArguments);
    }

    let expected_uname = format!("{local_ufrag}:{remote_ufrag}");
    if expected_uname.len() > 513 {
        return Err(StunError::InvalidArguments);
    }
    let expected_uname_bytes = expected_uname.as_bytes();

    let mut use_candidate = false;
    let mut saw_username = false;
    let mut saw_mi = false;
    let mut mi_valid = false;
    let mut saw_mi256 = false;
    let mut mi256_valid = false;
    let mut saw_fp = false;

    let mut offset = 20usize;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let attr_len = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) as usize;
        let val_off = offset + 4;
        if attr_len > end - val_off {
            return Err(StunError::MalformedPacket);
        }
        if saw_fp {
            return Err(StunError::InvalidFingerprint);
        }

        if attr_type == STUN_ATTR_MESSAGE_INTEGRITY {
            if saw_mi || saw_mi256 || attr_len != 20 {
                return Err(StunError::InvalidIntegrity);
            }
            saw_mi = true;
            mi_valid = verify_stun_mi(pkt, offset, val_off, local_pwd);
            if !mi_valid {
                return Err(StunError::InvalidIntegrity);
            }
        } else if attr_type == STUN_ATTR_MESSAGE_INTEGRITY_SHA256 {
            if saw_mi256 || attr_len != 32 {
                return Err(StunError::InvalidIntegrity);
            }
            saw_mi256 = true;
            mi256_valid = verify_stun_mi_sha256(pkt, offset, val_off, local_pwd);
            if !mi256_valid {
                return Err(StunError::InvalidIntegrity);
            }
        } else if attr_type == STUN_ATTR_FINGERPRINT {
            if (!saw_mi && !saw_mi256)
                || attr_len != 4
                || !verify_stun_fingerprint(pkt, offset, val_off)
            {
                return Err(StunError::InvalidFingerprint);
            }
            saw_fp = true;
        } else if !saw_mi && !saw_mi256 {
            if attr_type == STUN_ATTR_USE_CANDIDATE {
                use_candidate = true;
            } else if attr_type == STUN_ATTR_USERNAME {
                if attr_len != expected_uname_bytes.len()
                    || !bool::from(
                        pkt[val_off..val_off + attr_len].ct_eq(expected_uname_bytes),
                    )
                {
                    return Err(StunError::InvalidUsername);
                }
                saw_username = true;
            }
        }

        let padded = (attr_len + 3) & !3;
        if padded > end - val_off {
            return Err(StunError::MalformedPacket);
        }
        offset = val_off + padded;
    }

    if !saw_username || !((saw_mi && mi_valid) || (saw_mi256 && mi256_valid)) {
        return Err(StunError::InvalidIntegrity);
    }

    let response = build_binding_response(&tx_id, from, local_pwd, saw_mi256)?;
    Ok(StunEvent::BindingRequest {
        tx_id,
        use_candidate,
        use_sha256: saw_mi256,
        response,
    })
}

/// Actions returned by [`IceAgent::on_stun_packet`].
#[derive(Debug, Default, Clone)]
pub struct IcePacketAction {
    /// Outbound STUN packets to transmit immediately (Binding Responses or migration probes).
    pub outbound: Vec<(SocketAddr, Vec<u8>)>,
    /// True if ICE transitioned to connected on this packet.
    pub became_connected: bool,
    /// True if the active peer revoked consent with STUN 403 and session must disconnect.
    pub disconnected_by_403: bool,
    /// Measured RTT in milliseconds if this packet matched an outbound STUN check.
    pub measured_rtt_ms: Option<f64>,
}

/// Stateful ICE-lite/full connectivity, verified peer migration, RTT measurement,
/// and RFC 7675 consent freshness engine.
pub struct IceAgent {
    role: IceRole,
    local_ufrag: String,
    local_pwd: String,
    remote_ufrag: String,
    remote_pwd: String,
    tie_breaker: u64,
    tailscale_only: bool,
    remote_candidates: Vec<SocketAddr>,

    active_peer: Option<SocketAddr>,
    pending_peer: Option<SocketAddr>,
    remote_nominated: bool,
    ice_connected: bool,
    dtls_connected: bool,
    disconnected: bool,
    last_consent_ms: u64,
    last_check_ms: u64,
    initial_rtt_ms: Option<f64>,

    tx_ring: [Option<StunTxEntry>; STUN_TX_RING_SIZE],
    tx_next: usize,
}

impl IceAgent {
    pub fn new(
        role: IceRole,
        local_ufrag: String,
        local_pwd: String,
        tailscale_only: bool,
    ) -> Self {
        let tie_breaker = rand::thread_rng().next_u64();
        Self {
            role,
            local_ufrag,
            local_pwd,
            remote_ufrag: String::new(),
            remote_pwd: String::new(),
            tie_breaker,
            tailscale_only,
            remote_candidates: Vec::new(),
            active_peer: None,
            pending_peer: None,
            remote_nominated: false,
            ice_connected: false,
            dtls_connected: false,
            disconnected: false,
            last_consent_ms: 0,
            last_check_ms: 0,
            initial_rtt_ms: None,
            tx_ring: [None; STUN_TX_RING_SIZE],
            tx_next: 0,
        }
    }

    pub fn set_remote(
        &mut self,
        remote_ufrag: String,
        remote_pwd: String,
        candidates: Vec<SocketAddr>,
    ) {
        self.remote_ufrag = remote_ufrag;
        self.remote_pwd = remote_pwd;
        self.remote_candidates = candidates
            .into_iter()
            .filter(|addr| !self.tailscale_only || is_tailscale_addr(*addr))
            .collect();
    }

    pub fn set_tailscale_only(&mut self, enabled: bool) {
        self.tailscale_only = enabled;
        if enabled {
            self.remote_candidates.retain(|a| is_tailscale_addr(*a));
        }
    }

    pub fn set_dtls_connected(&mut self, connected: bool, now_ms: u64) {
        self.dtls_connected = connected;
        if connected && self.last_consent_ms == 0 {
            self.last_consent_ms = now_ms;
        }
    }

    pub fn role(&self) -> IceRole {
        self.role
    }

    pub fn local_ufrag(&self) -> &str {
        &self.local_ufrag
    }

    pub fn local_pwd(&self) -> &str {
        &self.local_pwd
    }

    pub fn is_connected(&self) -> bool {
        self.ice_connected && !self.disconnected
    }

    pub fn is_disconnected(&self) -> bool {
        self.disconnected
    }

    pub fn active_peer(&self) -> Option<SocketAddr> {
        self.active_peer
    }

    pub fn pending_peer(&self) -> Option<SocketAddr> {
        self.pending_peer
    }

    pub fn initial_rtt_ms(&self) -> Option<f64> {
        self.initial_rtt_ms
    }

    pub fn last_consent_ms(&self) -> u64 {
        self.last_consent_ms
    }

    /// Check RFC 7675 §5.1 30-second consent freshness. Returns `true` if still fresh,
    /// `false` if consent expired (marking the agent disconnected).
    pub fn check_consent_freshness(&mut self, now_ms: u64) -> bool {
        if self.disconnected {
            return false;
        }
        if self.ice_connected
            && self.dtls_connected
            && self.last_consent_ms > 0
            && now_ms > self.last_consent_ms
            && (now_ms - self.last_consent_ms) > CONSENT_TIMEOUT_MS
        {
            self.disconnected = true;
            self.ice_connected = false;
            return false;
        }
        true
    }

    /// Generate periodic outbound STUN connectivity/consent checks (50ms connecting / 5000ms steady).
    pub fn poll_outbound_checks(
        &mut self,
        now_ms: u64,
        now_us: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        if self.disconnected || self.remote_ufrag.is_empty() || self.remote_pwd.is_empty() {
            return Vec::new();
        }
        let interval = if self.ice_connected && self.pending_peer.is_none() {
            STUN_CHECK_INTERVAL_CONNECTED_MS
        } else {
            STUN_CHECK_INTERVAL_CONNECTING_MS
        };
        if self.last_check_ms != 0 && now_ms.saturating_sub(self.last_check_ms) < interval {
            return Vec::new();
        }
        self.last_check_ms = now_ms;

        let mut out = Vec::new();
        if self.ice_connected {
            if let Some(peer) = self.active_peer {
                if let Some(pkt) = self.build_and_record_check(peer, now_us) {
                    out.push((peer, pkt));
                }
            }
            if let Some(pending) = self.pending_peer {
                if let Some(pkt) = self.build_and_record_check(pending, now_us) {
                    out.push((pending, pkt));
                }
            }
            return out;
        }

        let candidates = self.remote_candidates.clone();
        for cand in candidates {
            if let Some(pkt) = self.build_and_record_check(cand, now_us) {
                out.push((cand, pkt));
            }
        }
        out
    }

    /// Handle an inbound STUN datagram from `from`.
    pub fn on_stun_packet(
        &mut self,
        pkt: &[u8],
        from: SocketAddr,
        now_ms: u64,
        now_us: u64,
    ) -> IcePacketAction {
        let mut action = IcePacketAction::default();
        if self.disconnected {
            return action;
        }
        if self.tailscale_only && !is_tailscale_addr(from) {
            return action;
        }

        let event = match handle_stun_packet(
            pkt,
            from,
            &self.local_ufrag,
            &self.local_pwd,
            &self.remote_ufrag,
            &self.remote_pwd,
            &self.tx_ring,
        ) {
            Ok(ev) => ev,
            Err(_) => return action,
        };

        let was_connected = self.ice_connected;
        match event {
            StunEvent::BindingRequest {
                use_candidate,
                response,
                ..
            } => {
                action.outbound.push((from, response));
                if self.active_peer.is_none() {
                    if self.set_active_peer(from) {
                        self.remote_nominated = use_candidate;
                        self.pending_peer = None;
                        if !self.ice_connected {
                            self.last_consent_ms = now_ms;
                            self.ice_connected = true;
                        }
                    }
                } else if use_candidate {
                    if self.active_peer.is_some_and(|p| sockaddr_eq(from, p)) {
                        self.remote_nominated = true;
                        self.pending_peer = None;
                        if !self.ice_connected {
                            self.last_consent_ms = now_ms;
                            self.ice_connected = true;
                        }
                    } else if !self.ice_connected
                        || (!self.remote_nominated && !self.dtls_connected)
                    {
                        if self.set_active_peer(from) {
                            self.remote_nominated = true;
                            self.pending_peer = None;
                            self.last_consent_ms = now_ms;
                            self.ice_connected = true;
                        }
                    } else if self.set_pending_peer(from) {
                        if let Some(probe) = self.build_and_record_check(from, now_us) {
                            action.outbound.push((from, probe));
                        }
                    }
                }
            }
            StunEvent::BindingResponse { matched_tx_idx, .. } => {
                let matched_sent_us = self.tx_ring[matched_tx_idx]
                    .take()
                    .map(|e| e.sent_us)
                    .unwrap_or(0);

                if self.active_peer.is_none() {
                    if self.set_active_peer(from) {
                        self.pending_peer = None;
                        self.last_consent_ms = now_ms;
                        self.ice_connected = true;
                    }
                } else if self.pending_peer.is_some_and(|p| sockaddr_eq(from, p)) {
                    if self.set_active_peer(from) {
                        self.pending_peer = None;
                        self.last_consent_ms = now_ms;
                    }
                } else if self.active_peer.is_some_and(|p| sockaddr_eq(from, p)) {
                    self.last_consent_ms = now_ms;
                    self.ice_connected = true;
                }

                if matched_sent_us > 0
                    && self.active_peer.is_some_and(|p| sockaddr_eq(from, p))
                    && now_us >= matched_sent_us
                {
                    let rtt_ms = if now_us > matched_sent_us {
                        (now_us - matched_sent_us) as f64 / 1000.0
                    } else {
                        0.001
                    };
                    if self.initial_rtt_ms.is_none() {
                        self.initial_rtt_ms = Some(rtt_ms);
                    }
                    action.measured_rtt_ms = Some(rtt_ms);
                }
            }
            StunEvent::BindingError {
                matched_tx_idx,
                error_code,
                ..
            } => {
                self.tx_ring[matched_tx_idx] = None;
                if error_code == 403 {
                    if self.active_peer.is_some_and(|p| sockaddr_eq(from, p)) {
                        self.disconnected = true;
                        self.ice_connected = false;
                        action.disconnected_by_403 = true;
                    } else if self.pending_peer.is_some_and(|p| sockaddr_eq(from, p)) {
                        self.pending_peer = None;
                    }
                }
            }
            StunEvent::Ignored => {}
        }

        if !was_connected && self.ice_connected {
            action.became_connected = true;
        }
        action
    }

    fn set_active_peer(&mut self, peer: SocketAddr) -> bool {
        if self.tailscale_only && !is_tailscale_addr(peer) {
            return false;
        }
        let changed = self
            .active_peer
            .map(|p| !sockaddr_eq(p, peer))
            .unwrap_or(true);
        self.active_peer = Some(peer);
        if changed && !self.dtls_connected {
            self.initial_rtt_ms = None;
        }
        true
    }

    fn set_pending_peer(&mut self, peer: SocketAddr) -> bool {
        if self.tailscale_only && !is_tailscale_addr(peer) {
            return false;
        }
        self.pending_peer = Some(peer);
        true
    }

    fn build_and_record_check(&mut self, dest: SocketAddr, now_us: u64) -> Option<Vec<u8>> {
        if self.tailscale_only && !is_tailscale_addr(dest) {
            return None;
        }
        let tx_id = generate_tx_id();
        let use_candidate = self.role == IceRole::Controlling;
        let pkt = build_binding_request(
            &self.remote_ufrag,
            &self.local_ufrag,
            &self.remote_pwd,
            self.role,
            self.tie_breaker,
            &tx_id,
            use_candidate,
        )
        .ok()?;
        self.tx_ring[self.tx_next] = Some(StunTxEntry {
            tx_id,
            dest,
            sent_us: now_us,
        });
        self.tx_next = (self.tx_next + 1) % STUN_TX_RING_SIZE;
        Some(pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailrtc::demux::{demux_packet, PacketKind};

    fn build_raw_response(
        tx_id: &[u8; 12],
        pwd: &str,
        include_mi: bool,
        include_mi256: bool,
        include_fp: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&STUN_METHOD_BINDING_RESPONSE.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(tx_id);
        if include_mi {
            append_mi_sha1(&mut out, pwd).unwrap();
        }
        if include_mi256 {
            append_mi_sha256(&mut out, pwd).unwrap();
        }
        if include_fp {
            append_fingerprint(&mut out);
        } else {
            let l = (out.len() - 20) as u16;
            out[2..4].copy_from_slice(&l.to_be_bytes());
        }
        out
    }

    fn build_sha256_only_request(
        local_ufrag: &str,
        peer_ufrag: &str,
        local_pwd: &str,
        tx_id: &[u8; 12],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&STUN_METHOD_BINDING_REQUEST.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(tx_id);
        let uname = format!("{local_ufrag}:{peer_ufrag}");
        let padded = (uname.len() + 3) & !3;
        out.extend_from_slice(&STUN_ATTR_USERNAME.to_be_bytes());
        out.extend_from_slice(&(uname.len() as u16).to_be_bytes());
        out.extend_from_slice(uname.as_bytes());
        out.resize(out.len() + (padded - uname.len()), 0);
        append_mi_sha256(&mut out, local_pwd).unwrap();
        append_fingerprint(&mut out);
        out
    }

    fn recompute_trailing_fp(pkt: &mut Vec<u8>) {
        let fp_pos = pkt.len() - 8;
        pkt.truncate(fp_pos);
        append_fingerprint(pkt);
    }

    #[test]
    fn test_stun_binding_request_response_v4_and_adversarial() {
        let local_ufrag = "locufrag";
        let local_pwd = "localpassword123456789012";
        let peer_ufrag = "peerufrg";
        let remote_pwd = "remotepassword1234567890";
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let from: SocketAddr = "127.0.0.1:51234".parse().unwrap();
        let wrong_from: SocketAddr = "127.0.0.1:59999".parse().unwrap();

        let expected_tx_id = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22];
        let expected_txs = [Some(StunTxEntry {
            tx_id: expected_tx_id,
            dest: from,
            sent_us: 1000,
        })];

        let req = build_binding_request(
            local_ufrag,
            peer_ufrag,
            local_pwd,
            IceRole::Controlling,
            0x0102_0304_0506_0708,
            &tx_id,
            false,
        )
        .unwrap();
        assert_eq!(demux_packet(&req), PacketKind::Stun);

        let ev = handle_stun_packet(
            &req,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs,
        )
        .unwrap();
        let resp = match ev {
            StunEvent::BindingRequest {
                use_candidate,
                use_sha256,
                response,
                ..
            } => {
                assert!(!use_candidate);
                assert!(!use_sha256);
                response
            }
            other => panic!("expected BindingRequest, got {other:?}"),
        };
        assert_eq!(resp.len(), 64);
        assert_eq!(&resp[0..2], &[0x01, 0x01]);
        assert_eq!(&resp[8..20], &tx_id);

        // Verify XOR-MAPPED-ADDRESS decodes to 127.0.0.1:51234
        let xport = u16::from_be_bytes([resp[26], resp[27]]);
        assert_eq!(xport ^ 0x2112, 51234);
        let xaddr = u32::from_be_bytes([resp[28], resp[29], resp[30], resp[31]]);
        assert_eq!(xaddr ^ STUN_MAGIC_COOKIE, 0x7F00_0001);

        // Verify FINGERPRINT
        let exp_fp = crc32(&resp[..56]) ^ STUN_FINGERPRINT_XOR;
        let act_fp = u32::from_be_bytes([resp[60], resp[61], resp[62], resp[63]]);
        assert_eq!(act_fp, exp_fp);

        // Truncated & bad msg_len
        assert!(handle_stun_packet(
            &req[..19],
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs
        )
        .is_err());

        let mut bad_len = req[..24].to_vec();
        bad_len[2..4].copy_from_slice(&100u16.to_be_bytes());
        assert!(handle_stun_packet(
            &bad_len,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs
        )
        .is_err());
        bad_len[2..4].copy_from_slice(&2u16.to_be_bytes());
        assert!(handle_stun_packet(
            &bad_len,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs
        )
        .is_err());

        // Bare Binding Request missing USERNAME & MI
        let mut bare = vec![0u8; 20];
        bare[0..2].copy_from_slice(&STUN_METHOD_BINDING_REQUEST.to_be_bytes());
        bare[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        assert!(handle_stun_packet(
            &bare,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs
        )
        .is_err());

        // Wrong remote_ufrag rejected
        let wrong_user = build_binding_request(
            local_ufrag,
            "wrongufr",
            local_pwd,
            IceRole::Controlling,
            1,
            &tx_id,
            false,
        )
        .unwrap();
        assert_eq!(
            handle_stun_packet(
                &wrong_user,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Err(StunError::InvalidUsername)
        );

        // RFC 8489 §14.5: USE-CANDIDATE injected AFTER MESSAGE-INTEGRITY must be ignored
        let without_fp = req.len() - 8;
        let mut post_mi_uc = req[..without_fp].to_vec();
        post_mi_uc.extend_from_slice(&STUN_ATTR_USE_CANDIDATE.to_be_bytes());
        post_mi_uc.extend_from_slice(&0u16.to_be_bytes());
        let new_len = (post_mi_uc.len() - 20) as u16;
        post_mi_uc[2..4].copy_from_slice(&new_len.to_be_bytes());
        match handle_stun_packet(
            &post_mi_uc,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs,
        )
        .unwrap()
        {
            StunEvent::BindingRequest { use_candidate, .. } => assert!(!use_candidate),
            other => panic!("unexpected {other:?}"),
        }

        // Tampered FINGERPRINT rejected
        let mut bad_fp = req.clone();
        *bad_fp.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            handle_stun_packet(
                &bad_fp,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Err(StunError::InvalidFingerprint)
        );

        // Tampered MESSAGE-INTEGRITY rejected
        let mut bad_mi = req.clone();
        let idx = bad_mi.len() - 12;
        bad_mi[idx] ^= 0xFF;
        assert_eq!(
            handle_stun_packet(
                &bad_mi,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Err(StunError::InvalidIntegrity)
        );

        // Authenticated Binding Response accepted; wrong source / tx / pwd / missing MI rejected
        let bresp = build_raw_response(&expected_tx_id, remote_pwd, true, false, true);
        assert!(matches!(
            handle_stun_packet(
                &bresp,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Ok(StunEvent::BindingResponse {
                matched_tx_idx: 0,
                ..
            })
        ));
        assert_eq!(
            handle_stun_packet(
                &bresp,
                wrong_from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Err(StunError::UnmatchedTransaction)
        );
        let no_mi_resp = build_raw_response(&expected_tx_id, remote_pwd, false, false, true);
        assert!(handle_stun_packet(
            &no_mi_resp,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs
        )
        .is_err());
        let bad_pwd_resp = build_raw_response(&expected_tx_id, "wrongpassword123456", true, false, true);
        assert_eq!(
            handle_stun_packet(
                &bad_pwd_resp,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Err(StunError::InvalidIntegrity)
        );
    }

    #[test]
    fn test_stun_sha256_ipv6_v4mapped_and_403() {
        let local_ufrag = "locufrag";
        let local_pwd = "localpassword123456789012";
        let peer_ufrag = "peerufrg";
        let remote_pwd = "remotepassword1234567890";
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let from: SocketAddr = "127.0.0.1:51234".parse().unwrap();

        let expected_txs = [Some(StunTxEntry {
            tx_id,
            dest: from,
            sent_us: 100,
        })];

        // SHA-256-only request -> echoes SHA-256 response (76B for IPv4)
        let mut req256 = build_sha256_only_request(local_ufrag, peer_ufrag, local_pwd, &tx_id);
        let resp256 = match handle_stun_packet(
            &req256,
            from,
            local_ufrag,
            local_pwd,
            peer_ufrag,
            remote_pwd,
            &expected_txs,
        )
        .unwrap()
        {
            StunEvent::BindingRequest {
                use_sha256,
                response,
                ..
            } => {
                assert!(use_sha256);
                assert_eq!(response.len(), 76);
                response
            }
            other => panic!("unexpected {other:?}"),
        };

        // Peer validates echoed SHA-256 response
        assert!(matches!(
            handle_stun_packet(
                &resp256,
                from,
                peer_ufrag,
                remote_pwd,
                local_ufrag,
                local_pwd,
                &expected_txs
            ),
            Ok(StunEvent::BindingResponse {
                matched_tx_idx: 0,
                mapped_addr: Some(a),
                ..
            }) if a == from
        ));

        // Tampered SHA-256 request rejected even with recomputed FINGERPRINT
        let idx = req256.len() - 12;
        req256[idx] ^= 0x01;
        recompute_trailing_fp(&mut req256);
        assert_eq!(
            handle_stun_packet(
                &req256,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Err(StunError::InvalidIntegrity)
        );

        // Native IPv6 XOR-MAPPED-ADDRESS (76B SHA-1, 88B SHA-256)
        let from6: SocketAddr = "[fd7a:115c:a1e0::1234:5678]:54321".parse().unwrap();
        let resp6 = build_binding_response(&tx_id, from6, local_pwd, false).unwrap();
        assert_eq!(resp6.len(), 76);
        assert_eq!(&resp6[20..26], &[0x00, 0x20, 0x00, 20, 0x00, 0x02]);
        let resp6_256 = build_binding_response(&tx_id, from6, local_pwd, true).unwrap();
        assert_eq!(resp6_256.len(), 88);
        let peer_tx6 = [Some(StunTxEntry {
            tx_id,
            dest: from6,
            sent_us: 100,
        })];
        assert!(matches!(
            handle_stun_packet(
                &resp6_256,
                from6,
                peer_ufrag,
                remote_pwd,
                local_ufrag,
                local_pwd,
                &peer_tx6
            ),
            Ok(StunEvent::BindingResponse {
                mapped_addr: Some(a),
                ..
            }) if a == from6
        ));

        // ::ffff:100.64.1.2 normalizes to IPv4 family 0x01 (64B)
        let v4mapped: SocketAddr = "[::ffff:100.64.1.2]:41234".parse().unwrap();
        let resp_mapped = build_binding_response(&tx_id, v4mapped, local_pwd, false).unwrap();
        assert_eq!(resp_mapped.len(), 64);
        assert_eq!(&resp_mapped[24..26], &[0x00, 0x01]);

        // Authenticated STUN 403 Error Response
        let err403 = build_binding_error_response(&tx_id, remote_pwd, 403, false).unwrap();
        assert!(matches!(
            handle_stun_packet(
                &err403,
                from,
                local_ufrag,
                local_pwd,
                peer_ufrag,
                remote_pwd,
                &expected_txs
            ),
            Ok(StunEvent::BindingError {
                matched_tx_idx: 0,
                error_code: 403,
                ..
            })
        ));

        // 256-char RFC 8839 §5.4 credentials
        let lu = "L".repeat(256);
        let ru = "R".repeat(256);
        let lp = "P".repeat(256);
        let rp = "Q".repeat(256);
        let long_req =
            build_binding_request(&lu, &ru, &lp, IceRole::Controlled, 0x1122, &tx_id, false)
                .unwrap();
        assert!(long_req.len() > 512);
        assert!(matches!(
            handle_stun_packet(&long_req, from, &lu, &lp, &ru, &rp, &expected_txs),
            Ok(StunEvent::BindingRequest { .. })
        ));
    }

    #[test]
    fn test_ice_agent_handshake_rtt_migration_consent_and_403() {
        let host_addr: SocketAddr = "100.64.0.1:40000".parse().unwrap();
        let client_addr: SocketAddr = "100.64.0.2:40001".parse().unwrap();
        let migrated_addr: SocketAddr = "100.64.0.2:40002".parse().unwrap();

        let (hu, hp) = generate_ice_credentials();
        let (cu, cp) = generate_ice_credentials();

        let mut host = IceAgent::new(IceRole::Controlled, hu.clone(), hp.clone(), true);
        let mut client = IceAgent::new(IceRole::Controlling, cu.clone(), cp.clone(), true);
        host.set_remote(cu, cp, vec![client_addr]);
        client.set_remote(hu, hp, vec![host_addr]);

        // Client sends outbound check (with USE-CANDIDATE)
        let checks = client.poll_outbound_checks(1000, 1_000_000);
        assert_eq!(checks.len(), 1);
        let (dest, req) = &checks[0];
        assert_eq!(*dest, host_addr);

        // Host receives request -> becomes connected, replies with Binding Response
        let host_act = host.on_stun_packet(req, client_addr, 1005, 1_005_000);
        assert!(host_act.became_connected);
        assert_eq!(host.active_peer(), Some(client_addr));
        assert_eq!(host_act.outbound.len(), 1);

        // Client receives response -> becomes connected, measures 10ms RTT
        let cli_act = client.on_stun_packet(&host_act.outbound[0].1, host_addr, 1010, 1_010_000);
        assert!(cli_act.became_connected);
        assert_eq!(client.active_peer(), Some(host_addr));
        assert!((cli_act.measured_rtt_ms.unwrap() - 10.0).abs() < 0.01);

        // Mark DTLS connected -> peer migration requires verification probe
        host.set_dtls_connected(true, 1010);
        let mig_req = build_binding_request(
            host.local_ufrag(),
            client.local_ufrag(),
            host.local_pwd(),
            IceRole::Controlling,
            42,
            &generate_tx_id(),
            true,
        )
        .unwrap();
        let mig_act = host.on_stun_packet(&mig_req, migrated_addr, 2000, 2_000_000);
        // Active peer NOT switched yet; host sets pending_peer and emits response + verification probe
        assert_eq!(host.active_peer(), Some(client_addr));
        assert_eq!(host.pending_peer(), Some(migrated_addr));
        assert_eq!(mig_act.outbound.len(), 2);

        // Client answers host's probe from migrated_addr -> host migrates active_peer
        let probe_reply = client.on_stun_packet(&mig_act.outbound[1].1, host_addr, 2005, 2_005_000);
        assert_eq!(probe_reply.outbound.len(), 1);
        host.on_stun_packet(&probe_reply.outbound[0].1, migrated_addr, 2010, 2_010_000);
        assert_eq!(host.active_peer(), Some(migrated_addr));
        assert_eq!(host.pending_peer(), None);

        // Consent freshness: fresh at +29s, expired at +31s
        assert!(host.check_consent_freshness(2010 + 29_000));
        assert!(!host.check_consent_freshness(2010 + 31_000));
        assert!(host.is_disconnected());

        // STUN 403 disconnect on client
        client.set_dtls_connected(true, 1010);
        let checks2 = client.poll_outbound_checks(7000, 7_000_000);
        assert_eq!(checks2.len(), 1);
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&checks2[0].1[8..20]);
        let err403 = build_binding_error_response(&tx_id, host.local_pwd(), 403, false).unwrap();
        let act403 = client.on_stun_packet(&err403, host_addr, 7010, 7_010_000);
        assert!(act403.disconnected_by_403);
        assert!(client.is_disconnected());
    }
}
