use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes128;
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const SRTP_MASTER_KEY_LEN: usize = 16;
pub const SRTP_MASTER_SALT_LEN: usize = 14;
pub const SRTP_KEY_MATERIAL_LEN: usize = SRTP_MASTER_KEY_LEN + SRTP_MASTER_SALT_LEN;
pub const SRTP_SESSION_KEY_LEN: usize = 16;
pub const SRTP_AUTH_KEY_LEN: usize = 20;
pub const SRTP_SALT_LEN: usize = 14;
pub const SRTP_AUTH_TAG_LEN: usize = 10;
pub const SRTCP_INDEX_LEN: usize = 4;
pub const SRTCP_TRAILER_LEN: usize = SRTCP_INDEX_LEN + SRTP_AUTH_TAG_LEN;

const SRTP_LABEL_RTP_ENC: u8 = 0x00;
const SRTP_LABEL_RTP_AUTH: u8 = 0x01;
const SRTP_LABEL_RTP_SALT: u8 = 0x02;
const SRTP_LABEL_RTCP_ENC: u8 = 0x03;
const SRTP_LABEL_RTCP_AUTH: u8 = 0x04;
const SRTP_LABEL_RTCP_SALT: u8 = 0x05;

pub const SRTP_MAX_SSRCS: usize = 16;
pub const SRTP_REPLAY_WINDOW: u64 = 64;

type HmacSha1 = Hmac<Sha1>;
type Aes128Ctr = Ctr128BE<Aes128>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SrtpError {
    #[error("packet buffer too short or lacks headroom")]
    BufferTooSmall,
    #[error("invalid RTP/RTCP header")]
    InvalidHeader,
    #[error("maximum tracked SSRCs ({SRTP_MAX_SSRCS}) exceeded")]
    SsrcTableFull,
    #[error("ROC estimation overflow or underflow")]
    RocOutOfRange,
    #[error("packet replayed, duplicate, or outside 64-packet window")]
    ReplayOrDuplicate,
    #[error("SRTCP index exhausted")]
    SrtcpIndexExhausted,
    #[error("SRTP/SRTCP authentication tag mismatch")]
    AuthFailed,
    #[error("cryptographic primitive initialization failed")]
    CryptoInit,
}

/// Exported DTLS-SRTP keying material for `SRTP_AES128_CM_HMAC_SHA1_80`:
/// each side holds `16B master key || 14B master salt`.
#[derive(Clone, PartialEq, Eq)]
pub struct SrtpKeyMaterial {
    pub local_key: [u8; SRTP_KEY_MATERIAL_LEN],
    pub remote_key: [u8; SRTP_KEY_MATERIAL_LEN],
}

impl std::fmt::Debug for SrtpKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrtpKeyMaterial")
            .field("local_key", &"[REDACTED]")
            .field("remote_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SrtpKeyMaterial {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.local_key);
        zeroize_bytes(&mut self.remote_key);
    }
}

#[derive(Default, Clone, Copy)]
struct RtpSsrcState {
    used: bool,
    ssrc: u32,
    initialized: bool,
    roc: u32,
    s_l: u16,
    replay_mask: u64,
}

#[derive(Default, Clone, Copy)]
struct RtcpSsrcState {
    used: bool,
    ssrc: u32,
    initialized: bool,
    next_index: u32,
    max_index: u32,
    replay_mask: u64,
}

/// Single-direction RFC 3711 `AES_CM_128_HMAC_SHA1_80` state.
pub struct SrtpDirection {
    rtp_enc_key: [u8; SRTP_SESSION_KEY_LEN],
    rtp_auth_key: [u8; SRTP_AUTH_KEY_LEN],
    rtp_salt: [u8; SRTP_SALT_LEN],
    rtcp_enc_key: [u8; SRTP_SESSION_KEY_LEN],
    rtcp_auth_key: [u8; SRTP_AUTH_KEY_LEN],
    rtcp_salt: [u8; SRTP_SALT_LEN],
    rtp_ssrcs: [RtpSsrcState; SRTP_MAX_SSRCS],
    rtcp_ssrcs: [RtcpSsrcState; SRTP_MAX_SSRCS],
}

impl Drop for SrtpDirection {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.rtp_enc_key);
        zeroize_bytes(&mut self.rtp_auth_key);
        zeroize_bytes(&mut self.rtp_salt);
        zeroize_bytes(&mut self.rtcp_enc_key);
        zeroize_bytes(&mut self.rtcp_auth_key);
        zeroize_bytes(&mut self.rtcp_salt);
    }
}

impl SrtpDirection {
    pub fn new(master_key_salt: &[u8; SRTP_KEY_MATERIAL_LEN]) -> Result<Self, SrtpError> {
        let mut master_key = [0u8; SRTP_MASTER_KEY_LEN];
        let mut master_salt = [0u8; SRTP_MASTER_SALT_LEN];
        master_key.copy_from_slice(&master_key_salt[..SRTP_MASTER_KEY_LEN]);
        master_salt.copy_from_slice(&master_key_salt[SRTP_MASTER_KEY_LEN..]);

        let mut rtp_enc_key = [0u8; SRTP_SESSION_KEY_LEN];
        let mut rtp_auth_key = [0u8; SRTP_AUTH_KEY_LEN];
        let mut rtp_salt = [0u8; SRTP_SALT_LEN];
        let mut rtcp_enc_key = [0u8; SRTP_SESSION_KEY_LEN];
        let mut rtcp_auth_key = [0u8; SRTP_AUTH_KEY_LEN];
        let mut rtcp_salt = [0u8; SRTP_SALT_LEN];

        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTP_ENC, &mut rtp_enc_key);
        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTP_AUTH, &mut rtp_auth_key);
        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTP_SALT, &mut rtp_salt);
        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTCP_ENC, &mut rtcp_enc_key);
        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTCP_AUTH, &mut rtcp_auth_key);
        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTCP_SALT, &mut rtcp_salt);

        zeroize_bytes(&mut master_key);
        zeroize_bytes(&mut master_salt);

        Ok(Self {
            rtp_enc_key,
            rtp_auth_key,
            rtp_salt,
            rtcp_enc_key,
            rtcp_auth_key,
            rtcp_salt,
            rtp_ssrcs: [RtpSsrcState::default(); SRTP_MAX_SSRCS],
            rtcp_ssrcs: [RtcpSsrcState::default(); SRTP_MAX_SSRCS],
        })
    }

    /// Protect an RTP packet in place. `buf[..len]` contains the plaintext RTP packet and
    /// `buf.len()` must be at least `len + SRTP_AUTH_TAG_LEN`. Returns the new length.
    pub fn protect_rtp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        if len < 12 || buf.len() < len.saturating_add(SRTP_AUTH_TAG_LEN) {
            return Err(SrtpError::BufferTooSmall);
        }

        let (hdr_len, seq, ssrc) = parse_rtp_header(&buf[..len])?;
        let slot_idx = self
            .find_or_create_rtp_ssrc(ssrc)
            .ok_or(SrtpError::SsrcTableFull)?;
        let slot = self.rtp_ssrcs[slot_idx];

        let (v, delta) = if slot.initialized {
            let v = estimate_roc(slot.roc, slot.s_l, seq)?;
            let pkt_idx = ((v as u64) << 16) | (seq as u64);
            let top_idx = ((slot.roc as u64) << 16) | (slot.s_l as u64);
            let delta = (pkt_idx as i64) - (top_idx as i64);
            if delta <= -(SRTP_REPLAY_WINDOW as i64) {
                return Err(SrtpError::ReplayOrDuplicate);
            }
            if delta <= 0 {
                let shift = (-delta) as u32;
                if ((slot.replay_mask >> shift) & 1) != 0 {
                    return Err(SrtpError::ReplayOrDuplicate);
                }
            }
            (v, delta)
        } else {
            (0u32, 0i64)
        };

        let pkt_idx = ((v as u64) << 16) | (seq as u64);
        ctr_crypt_in_place(
            &self.rtp_enc_key,
            &self.rtp_salt,
            ssrc,
            pkt_idx,
            &mut buf[hdr_len..len],
        );

        let tag = compute_rtp_tag(&self.rtp_auth_key, &buf[..len], v)?;
        buf[len..len + SRTP_AUTH_TAG_LEN].copy_from_slice(&tag);

        let slot = &mut self.rtp_ssrcs[slot_idx];
        commit_rtp_replay(slot, v, seq, delta);

        Ok(len + SRTP_AUTH_TAG_LEN)
    }

    /// Protect an RTP packet stored in a `Vec<u8>`, appending the 10-byte auth tag.
    pub fn protect_rtp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        let orig_len = pkt.len();
        if orig_len < 12 {
            return Err(SrtpError::BufferTooSmall);
        }
        pkt.resize(orig_len + SRTP_AUTH_TAG_LEN, 0);
        match self.protect_rtp_in_place(pkt.as_mut_slice(), orig_len) {
            Ok(new_len) => {
                pkt.truncate(new_len);
                Ok(())
            }
            Err(e) => {
                pkt.truncate(orig_len);
                Err(e)
            }
        }
    }

    /// Authenticate and decrypt an SRTP packet in place.
    ///
    /// Performs constant-time HMAC-SHA1-80 verification before decrypting or mutating replay state.
    pub fn unprotect_rtp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        if len < 12 + SRTP_AUTH_TAG_LEN || buf.len() < len {
            return Err(SrtpError::BufferTooSmall);
        }

        let auth_len = len - SRTP_AUTH_TAG_LEN;
        let (hdr_len, seq, ssrc) = parse_rtp_header(&buf[..auth_len])?;

        let existing_idx = self.find_rtp_ssrc(ssrc);
        if existing_idx.is_none() && !self.has_free_rtp_ssrc() {
            return Err(SrtpError::SsrcTableFull);
        }

        let (v, delta) = match existing_idx {
            Some(idx) if self.rtp_ssrcs[idx].initialized => {
                let slot = self.rtp_ssrcs[idx];
                let v = estimate_roc(slot.roc, slot.s_l, seq)?;
                let pkt_idx = ((v as u64) << 16) | (seq as u64);
                let top_idx = ((slot.roc as u64) << 16) | (slot.s_l as u64);
                let delta = (pkt_idx as i64) - (top_idx as i64);
                if delta <= -(SRTP_REPLAY_WINDOW as i64) {
                    return Err(SrtpError::ReplayOrDuplicate);
                }
                if delta <= 0 {
                    let shift = (-delta) as u32;
                    if ((slot.replay_mask >> shift) & 1) != 0 {
                        return Err(SrtpError::ReplayOrDuplicate);
                    }
                }
                (v, delta)
            }
            _ => (0u32, 0i64),
        };

        let expected_tag = compute_rtp_tag(&self.rtp_auth_key, &buf[..auth_len], v)?;
        let actual_tag = &buf[auth_len..len];
        if !bool::from(expected_tag.ct_eq(actual_tag)) {
            return Err(SrtpError::AuthFailed);
        }

        let pkt_idx = ((v as u64) << 16) | (seq as u64);
        ctr_crypt_in_place(
            &self.rtp_enc_key,
            &self.rtp_salt,
            ssrc,
            pkt_idx,
            &mut buf[hdr_len..auth_len],
        );

        let slot_idx = match existing_idx {
            Some(idx) => idx,
            None => self
                .find_or_create_rtp_ssrc(ssrc)
                .ok_or(SrtpError::SsrcTableFull)?,
        };
        commit_rtp_replay(&mut self.rtp_ssrcs[slot_idx], v, seq, delta);

        Ok(auth_len)
    }

    /// Authenticate and decrypt an SRTP packet in a `Vec<u8>`, truncating the 10-byte auth tag.
    pub fn unprotect_rtp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        let len = pkt.len();
        let new_len = self.unprotect_rtp_in_place(pkt.as_mut_slice(), len)?;
        pkt.truncate(new_len);
        Ok(())
    }

    /// Protect an RTCP packet in place (`E=1`, 4B SRTCP index + 10B HMAC-SHA1-80 tag).
    pub fn protect_rtcp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        if len < 8 || buf.len() < len.saturating_add(SRTCP_TRAILER_LEN) {
            return Err(SrtpError::BufferTooSmall);
        }
        if (buf[0] >> 6) != 2 {
            return Err(SrtpError::InvalidHeader);
        }

        let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let slot_idx = self
            .find_or_create_rtcp_ssrc(ssrc)
            .ok_or(SrtpError::SsrcTableFull)?;
        let srtcp_index = self.rtcp_ssrcs[slot_idx].next_index;
        if srtcp_index >= 0x8000_0000 {
            return Err(SrtpError::SrtcpIndexExhausted);
        }

        ctr_crypt_in_place(
            &self.rtcp_enc_key,
            &self.rtcp_salt,
            ssrc,
            srtcp_index as u64,
            &mut buf[8..len],
        );

        let e_and_idx = 0x8000_0000u32 | srtcp_index;
        buf[len..len + SRTCP_INDEX_LEN].copy_from_slice(&e_and_idx.to_be_bytes());
        let tag = compute_rtcp_tag(&self.rtcp_auth_key, &buf[..len + SRTCP_INDEX_LEN])?;
        buf[len + SRTCP_INDEX_LEN..len + SRTCP_TRAILER_LEN].copy_from_slice(&tag);

        let slot = &mut self.rtcp_ssrcs[slot_idx];
        slot.initialized = true;
        slot.next_index = srtcp_index + 1;

        Ok(len + SRTCP_TRAILER_LEN)
    }

    /// Protect an RTCP packet in a `Vec<u8>`.
    pub fn protect_rtcp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        let orig_len = pkt.len();
        if orig_len < 8 {
            return Err(SrtpError::BufferTooSmall);
        }
        pkt.resize(orig_len + SRTCP_TRAILER_LEN, 0);
        match self.protect_rtcp_in_place(pkt.as_mut_slice(), orig_len) {
            Ok(new_len) => {
                pkt.truncate(new_len);
                Ok(())
            }
            Err(e) => {
                pkt.truncate(orig_len);
                Err(e)
            }
        }
    }

    /// Authenticate and decrypt an SRTCP packet in place (supports both `E=1` and `E=0`).
    pub fn unprotect_rtcp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        if len < 8 + SRTCP_TRAILER_LEN || buf.len() < len {
            return Err(SrtpError::BufferTooSmall);
        }
        if (buf[0] >> 6) != 2 {
            return Err(SrtpError::InvalidHeader);
        }

        let auth_len = len - SRTP_AUTH_TAG_LEN;
        let rtcp_len = auth_len - SRTCP_INDEX_LEN;
        let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let e_and_index = u32::from_be_bytes([
            buf[rtcp_len],
            buf[rtcp_len + 1],
            buf[rtcp_len + 2],
            buf[rtcp_len + 3],
        ]);
        let encrypted = (e_and_index & 0x8000_0000) != 0;
        let srtcp_index = e_and_index & 0x7FFF_FFFF;

        let existing_idx = self.find_rtcp_ssrc(ssrc);
        if existing_idx.is_none() && !self.has_free_rtcp_ssrc() {
            return Err(SrtpError::SsrcTableFull);
        }

        let delta = match existing_idx {
            Some(idx) if self.rtcp_ssrcs[idx].initialized => {
                let slot = self.rtcp_ssrcs[idx];
                let delta = (srtcp_index as i64) - (slot.max_index as i64);
                if delta <= -(SRTP_REPLAY_WINDOW as i64) {
                    return Err(SrtpError::ReplayOrDuplicate);
                }
                if delta <= 0 {
                    let shift = (-delta) as u32;
                    if ((slot.replay_mask >> shift) & 1) != 0 {
                        return Err(SrtpError::ReplayOrDuplicate);
                    }
                }
                delta
            }
            _ => 0i64,
        };

        let expected_tag = compute_rtcp_tag(&self.rtcp_auth_key, &buf[..auth_len])?;
        let actual_tag = &buf[auth_len..len];
        if !bool::from(expected_tag.ct_eq(actual_tag)) {
            return Err(SrtpError::AuthFailed);
        }

        if encrypted && rtcp_len > 8 {
            ctr_crypt_in_place(
                &self.rtcp_enc_key,
                &self.rtcp_salt,
                ssrc,
                srtcp_index as u64,
                &mut buf[8..rtcp_len],
            );
        }

        let slot_idx = match existing_idx {
            Some(idx) => idx,
            None => self
                .find_or_create_rtcp_ssrc(ssrc)
                .ok_or(SrtpError::SsrcTableFull)?,
        };
        let slot = &mut self.rtcp_ssrcs[slot_idx];
        if !slot.initialized {
            slot.initialized = true;
            slot.max_index = srtcp_index;
            slot.replay_mask = 1;
        } else if delta > 0 {
            slot.max_index = srtcp_index;
            if (delta as u64) >= SRTP_REPLAY_WINDOW {
                slot.replay_mask = 1;
            } else {
                slot.replay_mask = (slot.replay_mask << (delta as u32)) | 1;
            }
        } else {
            let shift = (-delta) as u32;
            slot.replay_mask |= 1u64 << shift;
        }

        Ok(rtcp_len)
    }

    /// Authenticate and decrypt an SRTCP packet in a `Vec<u8>`.
    pub fn unprotect_rtcp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        let len = pkt.len();
        let new_len = self.unprotect_rtcp_in_place(pkt.as_mut_slice(), len)?;
        pkt.truncate(new_len);
        Ok(())
    }

    fn find_rtp_ssrc(&self, ssrc: u32) -> Option<usize> {
        self.rtp_ssrcs
            .iter()
            .position(|slot| slot.used && slot.ssrc == ssrc)
    }

    fn has_free_rtp_ssrc(&self) -> bool {
        self.rtp_ssrcs.iter().any(|slot| !slot.used)
    }

    fn find_or_create_rtp_ssrc(&mut self, ssrc: u32) -> Option<usize> {
        if let Some(idx) = self.find_rtp_ssrc(ssrc) {
            return Some(idx);
        }
        let free_idx = self.rtp_ssrcs.iter().position(|slot| !slot.used)?;
        self.rtp_ssrcs[free_idx] = RtpSsrcState {
            used: true,
            ssrc,
            ..RtpSsrcState::default()
        };
        Some(free_idx)
    }

    fn find_rtcp_ssrc(&self, ssrc: u32) -> Option<usize> {
        self.rtcp_ssrcs
            .iter()
            .position(|slot| slot.used && slot.ssrc == ssrc)
    }

    fn has_free_rtcp_ssrc(&self) -> bool {
        self.rtcp_ssrcs.iter().any(|slot| !slot.used)
    }

    fn find_or_create_rtcp_ssrc(&mut self, ssrc: u32) -> Option<usize> {
        if let Some(idx) = self.find_rtcp_ssrc(ssrc) {
            return Some(idx);
        }
        let free_idx = self.rtcp_ssrcs.iter().position(|slot| !slot.used)?;
        self.rtcp_ssrcs[free_idx] = RtcpSsrcState {
            used: true,
            ssrc,
            ..RtcpSsrcState::default()
        };
        Some(free_idx)
    }
}

/// Bidirectional RFC 3711 SRTP/SRTCP session context (`tx` + `rx`).
pub struct SrtpContext {
    pub tx: SrtpDirection,
    pub rx: SrtpDirection,
}

impl SrtpContext {
    pub fn new(keys: &SrtpKeyMaterial) -> Result<Self, SrtpError> {
        Ok(Self {
            tx: SrtpDirection::new(&keys.local_key)?,
            rx: SrtpDirection::new(&keys.remote_key)?,
        })
    }

    pub fn into_split(self) -> (SrtpDirection, SrtpDirection) {
        (self.tx, self.rx)
    }

    pub fn protect_rtp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        self.tx.protect_rtp_in_place(buf, len)
    }

    pub fn protect_rtp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        self.tx.protect_rtp(pkt)
    }

    pub fn unprotect_rtp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        self.rx.unprotect_rtp_in_place(buf, len)
    }

    pub fn unprotect_rtp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        self.rx.unprotect_rtp(pkt)
    }

    pub fn protect_rtcp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        self.tx.protect_rtcp_in_place(buf, len)
    }

    pub fn protect_rtcp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        self.tx.protect_rtcp(pkt)
    }

    pub fn unprotect_rtcp_in_place(&mut self, buf: &mut [u8], len: usize) -> Result<usize, SrtpError> {
        self.rx.unprotect_rtcp_in_place(buf, len)
    }

    pub fn unprotect_rtcp(&mut self, pkt: &mut Vec<u8>) -> Result<(), SrtpError> {
        self.rx.unprotect_rtcp(pkt)
    }
}

fn zeroize_bytes(slice: &mut [u8]) {
    for b in slice.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn commit_rtp_replay(slot: &mut RtpSsrcState, v: u32, seq: u16, delta: i64) {
    if !slot.initialized {
        slot.initialized = true;
        slot.roc = v;
        slot.s_l = seq;
        slot.replay_mask = 1;
    } else if delta > 0 {
        slot.roc = v;
        slot.s_l = seq;
        if (delta as u64) >= SRTP_REPLAY_WINDOW {
            slot.replay_mask = 1;
        } else {
            slot.replay_mask = (slot.replay_mask << (delta as u32)) | 1;
        }
    } else {
        let shift = (-delta) as u32;
        slot.replay_mask |= 1u64 << shift;
    }
}

/// RFC 3711 §4.3.1 & §4.3.3 KDF (`key_derivation_rate = 0`).
pub(crate) fn srtp_kdf(
    master_key: &[u8; SRTP_MASTER_KEY_LEN],
    master_salt: &[u8; SRTP_MASTER_SALT_LEN],
    label: u8,
    out: &mut [u8],
) {
    let mut iv = [0u8; 16];
    iv[..SRTP_MASTER_SALT_LEN].copy_from_slice(master_salt);
    iv[7] ^= label;
    out.fill(0);

    let mut cipher = Aes128Ctr::new(master_key.into(), (&iv).into());
    cipher.apply_keystream(out);
    zeroize_bytes(&mut iv);
}

/// RFC 3711 §4.1.1 16-byte AES-CM IV: `(k_s << 16) XOR (ssrc << 64) XOR (index << 16)`.
fn build_iv(salt: &[u8; SRTP_SALT_LEN], ssrc: u32, index: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..SRTP_SALT_LEN].copy_from_slice(salt);

    let ssrc_be = ssrc.to_be_bytes();
    iv[4] ^= ssrc_be[0];
    iv[5] ^= ssrc_be[1];
    iv[6] ^= ssrc_be[2];
    iv[7] ^= ssrc_be[3];

    iv[8] ^= ((index >> 40) & 0xFF) as u8;
    iv[9] ^= ((index >> 32) & 0xFF) as u8;
    iv[10] ^= ((index >> 24) & 0xFF) as u8;
    iv[11] ^= ((index >> 16) & 0xFF) as u8;
    iv[12] ^= ((index >> 8) & 0xFF) as u8;
    iv[13] ^= (index & 0xFF) as u8;
    iv
}

fn ctr_crypt_in_place(
    key: &[u8; SRTP_SESSION_KEY_LEN],
    salt: &[u8; SRTP_SALT_LEN],
    ssrc: u32,
    index: u64,
    data: &mut [u8],
) {
    if data.is_empty() {
        return;
    }
    let mut iv = build_iv(salt, ssrc, index);
    let mut cipher = Aes128Ctr::new(key.into(), (&iv).into());
    cipher.apply_keystream(data);
    zeroize_bytes(&mut iv);
}

fn compute_rtp_tag(
    auth_key: &[u8; SRTP_AUTH_KEY_LEN],
    pkt: &[u8],
    roc: u32,
) -> Result<[u8; SRTP_AUTH_TAG_LEN], SrtpError> {
    let mut mac = HmacSha1::new_from_slice(auth_key).map_err(|_| SrtpError::CryptoInit)?;
    mac.update(pkt);
    mac.update(&roc.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; SRTP_AUTH_TAG_LEN];
    tag.copy_from_slice(&digest[..SRTP_AUTH_TAG_LEN]);
    Ok(tag)
}

fn compute_rtcp_tag(
    auth_key: &[u8; SRTP_AUTH_KEY_LEN],
    pkt: &[u8],
) -> Result<[u8; SRTP_AUTH_TAG_LEN], SrtpError> {
    let mut mac = HmacSha1::new_from_slice(auth_key).map_err(|_| SrtpError::CryptoInit)?;
    mac.update(pkt);
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; SRTP_AUTH_TAG_LEN];
    tag.copy_from_slice(&digest[..SRTP_AUTH_TAG_LEN]);
    Ok(tag)
}

fn parse_rtp_header(buf: &[u8]) -> Result<(usize, u16, u32), SrtpError> {
    if buf.len() < 12 || (buf[0] >> 6) != 2 {
        return Err(SrtpError::InvalidHeader);
    }
    let cc = (buf[0] & 0x0F) as usize;
    let has_ext = (buf[0] & 0x10) != 0;
    let mut hdr_len = 12 + cc * 4;
    if hdr_len > buf.len() {
        return Err(SrtpError::InvalidHeader);
    }
    if has_ext {
        if hdr_len + 4 > buf.len() {
            return Err(SrtpError::InvalidHeader);
        }
        let ext_words = u16::from_be_bytes([buf[hdr_len + 2], buf[hdr_len + 3]]) as usize;
        let ext_bytes = ext_words.saturating_mul(4);
        if ext_bytes > buf.len() - (hdr_len + 4) {
            return Err(SrtpError::InvalidHeader);
        }
        hdr_len += 4 + ext_bytes;
    }
    let seq = u16::from_be_bytes([buf[2], buf[3]]);
    let ssrc = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    Ok((hdr_len, seq, ssrc))
}

/// RFC 3711 Appendix A ROC estimation.
fn estimate_roc(roc: u32, s_l: u16, seq: u16) -> Result<u32, SrtpError> {
    if s_l < 32768 {
        if (seq as i32) - (s_l as i32) > 32768 {
            roc.checked_sub(1).ok_or(SrtpError::RocOutOfRange)
        } else {
            Ok(roc)
        }
    } else if (s_l as i32) - 32768 > (seq as i32) {
        roc.checked_add(1).ok_or(SrtpError::RocOutOfRange)
    } else {
        Ok(roc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_rtp_packet(
        ssrc: u32,
        seq: u16,
        ts: u32,
        csrc_count: u8,
        with_ext: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64 + payload.len());
        let vpxcc = 0x80u8 | if with_ext { 0x10 } else { 0x00 } | (csrc_count & 0x0F);
        buf.push(vpxcc);
        buf.push(0xE8); // M=1, PT=104
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&ts.to_be_bytes());
        buf.extend_from_slice(&ssrc.to_be_bytes());
        for i in 0..csrc_count {
            buf.extend_from_slice(&[0xAA, 0xBB, 0xCC, i]);
        }
        if with_ext {
            buf.extend_from_slice(&[0xBE, 0xDE, 0x00, 0x02]);
            buf.extend_from_slice(&[0x12, 0x00, 0x05, 0x21, 0x00, 0x01, 0x00, 0x00]);
        }
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_rfc3711_appendix_b3_kat() {
        // RFC 3711 Appendix B.3 master key (16B) + master salt (14B)
        let master_key_salt: [u8; 30] = [
            0xE1, 0xF9, 0x7A, 0x0D, 0x3E, 0x01, 0x8B, 0xE0, 0xD6, 0x4F, 0xA3, 0x2C, 0x06, 0xDE,
            0x41, 0x39, 0x0E, 0xC6, 0x75, 0xAD, 0x49, 0x8A, 0xFE, 0xEB, 0xB6, 0x96, 0x0B, 0x3A,
            0xAB, 0xE6,
        ];
        let exp_k_e: [u8; 16] = [
            0xC6, 0x1E, 0x7A, 0x93, 0x74, 0x4F, 0x39, 0xEE, 0x10, 0x73, 0x4A, 0xFE, 0x3F, 0xF7,
            0xA0, 0x87,
        ];
        let exp_k_a: [u8; 20] = [
            0xCE, 0xBE, 0x32, 0x1F, 0x6F, 0xF7, 0x71, 0x6B, 0x6F, 0xD4, 0xAB, 0x49, 0xAF, 0x25,
            0x6A, 0x15, 0x6D, 0x38, 0xBA, 0xA4,
        ];
        let exp_k_s: [u8; 14] = [
            0x30, 0xCB, 0xBC, 0x08, 0x86, 0x3D, 0x8C, 0x85, 0xD4, 0x9D, 0xB3, 0x4A, 0x9A, 0xE1,
        ];

        let dir = SrtpDirection::new(&master_key_salt).unwrap();
        assert_eq!(dir.rtp_enc_key, exp_k_e);
        assert_eq!(dir.rtp_auth_key, exp_k_a);
        assert_eq!(dir.rtp_salt, exp_k_s);

        let keys = SrtpKeyMaterial {
            local_key: master_key_salt,
            remote_key: master_key_salt,
        };
        let mut tx = SrtpContext::new(&keys).unwrap();
        let mut rx = SrtpContext::new(&keys).unwrap();

        let plain_payload = [0xABu8; 16];
        let mut pkt = build_rtp_packet(0xCAFE_BABE, 0x1234, 0xDECA_DE00, 0, false, &plain_payload);
        assert_eq!(pkt.len(), 28);

        let mut expected = pkt.clone();
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&exp_k_s);
        iv[4] ^= 0xCA;
        iv[5] ^= 0xFE;
        iv[6] ^= 0xBA;
        iv[7] ^= 0xBE;
        iv[12] ^= 0x12;
        iv[13] ^= 0x34;
        let mut cipher = Aes128Ctr::new((&exp_k_e).into(), (&iv).into());
        cipher.apply_keystream(&mut expected[12..]);
        let mut mac = HmacSha1::new_from_slice(&exp_k_a).unwrap();
        mac.update(&expected);
        mac.update(&0u32.to_be_bytes());
        let digest = mac.finalize().into_bytes();
        expected.extend_from_slice(&digest[..10]);

        tx.protect_rtp(&mut pkt).unwrap();
        assert_eq!(pkt, expected);

        rx.unprotect_rtp(&mut pkt).unwrap();
        assert_eq!(pkt.len(), 28);
        assert_eq!(&pkt[12..], &plain_payload);
    }

    #[test]
    fn test_srtp_csrc_extension_and_empty_payload() {
        let keys = SrtpKeyMaterial {
            local_key: [0x11; 30],
            remote_key: [0x11; 30],
        };
        let mut tx = SrtpContext::new(&keys).unwrap();
        let mut rx = SrtpContext::new(&keys).unwrap();

        // 2 CSRCs (8B) + extension (12B) -> 32B header
        let payload = b"CSRC + RFC 8285 extension payload!";
        let orig = build_rtp_packet(0x1122_3344, 42, 90000, 2, true, payload);
        assert_eq!(orig.len(), 32 + payload.len());
        let mut pkt = orig.clone();
        tx.protect_rtp(&mut pkt).unwrap();
        assert_eq!(pkt.len(), orig.len() + 10);
        assert_eq!(&pkt[..32], &orig[..32]);
        assert_ne!(&pkt[32..32 + payload.len()], payload);

        rx.unprotect_rtp(&mut pkt).unwrap();
        assert_eq!(pkt, orig);

        // Header-only RTP packet (0-byte payload)
        let orig_empty = build_rtp_packet(0x1122_3344, 43, 93000, 0, false, &[]);
        let mut pkt_empty = orig_empty.clone();
        tx.protect_rtp(&mut pkt_empty).unwrap();
        assert_eq!(pkt_empty.len(), 22);
        rx.unprotect_rtp(&mut pkt_empty).unwrap();
        assert_eq!(pkt_empty, orig_empty);
    }

    #[test]
    fn test_srtp_malformed_headers_rejected() {
        let keys = SrtpKeyMaterial {
            local_key: [0x22; 30],
            remote_key: [0x22; 30],
        };
        let mut tx = SrtpContext::new(&keys).unwrap();

        let mut bad = vec![0u8; 24];
        bad[0] = 0x40; // V != 2
        assert_eq!(tx.protect_rtp(&mut bad), Err(SrtpError::InvalidHeader));

        bad[0] = 0x8F; // V=2, CC=15 -> 72B header > 24B
        assert_eq!(tx.protect_rtp(&mut bad), Err(SrtpError::InvalidHeader));

        bad[0] = 0x90; // V=2, X=1
        bad[14] = 0x00;
        bad[15] = 0x20; // 32 words = 128B > 24B
        assert_eq!(tx.protect_rtp(&mut bad), Err(SrtpError::InvalidHeader));
    }

    #[test]
    fn test_srtp_roc_wraparound_and_delayed_pre_wrap() {
        let keys = SrtpKeyMaterial {
            local_key: [0x33; 30],
            remote_key: [0x33; 30],
        };
        let mut tx = SrtpContext::new(&keys).unwrap();
        let mut rx = SrtpContext::new(&keys).unwrap();
        let ssrc = 0x2233_4455;

        let late_orig = build_rtp_packet(ssrc, 65533, 1000, 0, false, b"delayed-pre-wrap");
        let mut late_pkt = late_orig.clone();
        tx.protect_rtp(&mut late_pkt).unwrap();

        let mut seq0_protected = Vec::new();
        for (i, seq) in [65534u16, 65535, 0, 1].iter().enumerate() {
            let orig = build_rtp_packet(ssrc, *seq, 2000 + (i as u32) * 3000, 0, false, &[0x30 + i as u8; 16]);
            let mut pkt = orig.clone();
            tx.protect_rtp(&mut pkt).unwrap();
            if *seq == 0 {
                seq0_protected = pkt.clone();
            }
            rx.unprotect_rtp(&mut pkt).unwrap();
            assert_eq!(pkt, orig);
        }

        // Delayed pre-wrap seq=65533 (ROC=0) while receiver is at (ROC=1, s_l=1)
        rx.unprotect_rtp(&mut late_pkt).unwrap();
        assert_eq!(late_pkt, late_orig);

        // ROC=1 packet seq=0 must fail on a fresh receiver expecting ROC=0
        let mut fresh_rx = SrtpContext::new(&keys).unwrap();
        assert_eq!(
            fresh_rx.unprotect_rtp(&mut seq0_protected),
            Err(SrtpError::AuthFailed)
        );
    }

    #[test]
    fn test_srtp_replay_window_and_tx_duplicate_guard() {
        let keys = SrtpKeyMaterial {
            local_key: [0x44; 30],
            remote_key: [0x44; 30],
        };
        let mut tx = SrtpContext::new(&keys).unwrap();
        let mut rx = SrtpContext::new(&keys).unwrap();
        let ssrc = 0x3344_5566;

        let mut origs = Vec::new();
        let mut pkts = Vec::new();
        for i in 0..65u16 {
            let orig = build_rtp_packet(ssrc, 99 + i, 5000 + i as u32, 0, false, &[i as u8; 8]);
            let mut pkt = orig.clone();
            tx.protect_rtp(&mut pkt).unwrap();
            origs.push(orig);
            pkts.push(pkt);
        }

        // Deliver highest seq=163 (index 64) first
        let mut dup163 = pkts[64].clone();
        rx.unprotect_rtp(&mut pkts[64]).unwrap();
        assert_eq!(pkts[64], origs[64]);
        assert_eq!(rx.unprotect_rtp(&mut dup163), Err(SrtpError::ReplayOrDuplicate));

        // seq=99 (delta=-64) outside 64-pkt window -> rejected
        assert_eq!(rx.unprotect_rtp(&mut pkts[0]), Err(SrtpError::ReplayOrDuplicate));

        // seq=100 (delta=-63) oldest valid slot -> accepted, replay rejected
        let mut dup100 = pkts[1].clone();
        rx.unprotect_rtp(&mut pkts[1]).unwrap();
        assert_eq!(pkts[1], origs[1]);
        assert_eq!(rx.unprotect_rtp(&mut dup100), Err(SrtpError::ReplayOrDuplicate));

        // Mid-window out-of-order packets succeed
        for idx in [31usize, 63, 2] {
            rx.unprotect_rtp(&mut pkts[idx]).unwrap();
            assert_eq!(pkts[idx], origs[idx]);
        }

        // TX duplicate (ssrc, seq) rejected to prevent AES-CTR nonce reuse
        let mut tx_dup = build_rtp_packet(0xDEAD_BEEF, 42, 0, 0, false, b"first");
        tx.protect_rtp(&mut tx_dup).unwrap();
        let mut tx_dup2 = build_rtp_packet(0xDEAD_BEEF, 42, 0, 0, false, b"second");
        assert_eq!(tx.protect_rtp(&mut tx_dup2), Err(SrtpError::ReplayOrDuplicate));
    }

    #[test]
    fn test_srtp_tamper_does_not_corrupt_state() {
        let keys = SrtpKeyMaterial {
            local_key: [0x55; 30],
            remote_key: [0x55; 30],
        };
        let mut tx = SrtpContext::new(&keys).unwrap();
        let mut rx = SrtpContext::new(&keys).unwrap();

        let orig = build_rtp_packet(0x4455_6677, 200, 12345, 0, false, b"tamper-integrity-check");
        let mut prot = orig.clone();
        tx.protect_rtp(&mut prot).unwrap();

        for (byte_idx, mask) in [(5usize, 0x01u8), (12, 0x80), (prot.len() - 1, 0x01)] {
            let mut tampered = prot.clone();
            tampered[byte_idx] ^= mask;
            assert_eq!(rx.unprotect_rtp(&mut tampered), Err(SrtpError::AuthFailed));
        }

        // Original untampered packet still succeeds
        rx.unprotect_rtp(&mut prot).unwrap();
        assert_eq!(prot, orig);
    }

    #[test]
    fn test_srtcp_roundtrip_replay_tamper_and_unencrypted_e0() {
        let keys = SrtpKeyMaterial {
            local_key: [0x66; 30],
            remote_key: [0x66; 30],
        };
        let mut tx = SrtpContext::new(&keys).unwrap();
        let mut rx = SrtpContext::new(&keys).unwrap();
        let ssrc = 0x5566_7788u32;

        let mut origs = Vec::new();
        let mut pkts = Vec::new();
        for i in 0..66u8 {
            let mut rtcp = vec![0u8; 28];
            rtcp[0] = 0x80;
            rtcp[1] = 200; // SR
            rtcp[3] = 6;
            rtcp[4..8].copy_from_slice(&ssrc.to_be_bytes());
            for b in 8..28 {
                rtcp[b] = i.wrapping_add(b as u8);
            }
            let mut prot = rtcp.clone();
            tx.protect_rtcp(&mut prot).unwrap();
            assert_eq!(prot.len(), 28 + 14);
            assert_eq!(&prot[..8], &rtcp[..8]);
            assert_ne!(&prot[8..28], &rtcp[8..28]);
            assert_ne!(prot[28] & 0x80, 0);
            origs.push(rtcp);
            pkts.push(prot);
        }

        // Tamper header, ciphertext, SRTCP index, tag on packet 0
        for (idx, mask) in [(1usize, 0x01u8), (10, 0x40), (31, 0x01), (41, 0x80)] {
            let mut bad = pkts[0].clone();
            bad[idx] ^= mask;
            assert_eq!(rx.unprotect_rtcp(&mut bad), Err(SrtpError::AuthFailed));
        }

        // Deliver packet 65 first
        let mut dup65 = pkts[65].clone();
        rx.unprotect_rtcp(&mut pkts[65]).unwrap();
        assert_eq!(pkts[65], origs[65]);
        assert_eq!(rx.unprotect_rtcp(&mut dup65), Err(SrtpError::ReplayOrDuplicate));

        // Packet 1 (delta=-64) rejected
        assert_eq!(rx.unprotect_rtcp(&mut pkts[1]), Err(SrtpError::ReplayOrDuplicate));

        // Packet 2 (delta=-63) accepted, replay rejected
        let mut dup2 = pkts[2].clone();
        rx.unprotect_rtcp(&mut pkts[2]).unwrap();
        assert_eq!(pkts[2], origs[2]);
        assert_eq!(rx.unprotect_rtcp(&mut dup2), Err(SrtpError::ReplayOrDuplicate));

        // Unencrypted authenticated SRTCP (E = 0) per RFC 3711 §3.4
        let mut k_a_rtcp = [0u8; 20];
        let mut master_key = [0u8; 16];
        let mut master_salt = [0u8; 14];
        master_key.copy_from_slice(&keys.local_key[..16]);
        master_salt.copy_from_slice(&keys.local_key[16..]);
        srtp_kdf(&master_key, &master_salt, SRTP_LABEL_RTCP_AUTH, &mut k_a_rtcp);

        let mut plain_rtcp = Vec::new();
        plain_rtcp.extend_from_slice(&[0x80, 201, 0, 3, 0x33, 0x44, 0x55, 0x66]);
        plain_rtcp.extend_from_slice(b"PLAIN_RTCP_BODY!");
        plain_rtcp.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // E=0, index=1
        let tag = compute_rtcp_tag(&k_a_rtcp, &plain_rtcp).unwrap();
        plain_rtcp.extend_from_slice(&tag);

        rx.unprotect_rtcp(&mut plain_rtcp).unwrap();
        assert_eq!(plain_rtcp.len(), 24);
        assert_eq!(&plain_rtcp[8..], b"PLAIN_RTCP_BODY!");
    }
}
