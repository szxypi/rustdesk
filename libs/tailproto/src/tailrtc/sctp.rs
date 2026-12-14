//! Pure-Rust SCTP-over-DTLS (RFC 4960/9260/8261), PR-SCTP (RFC 3758), and DCEP (RFC 8832).
//!
//! Supports both active initiator (DTLS client) and passive responder (DTLS server) roles,
//! stateless HMAC-SHA256-128 `"TRC1"` cookies, CRC-32C framing, delayed/immediate SACKs,
//! fast-retransmit, T3-rtx, SACK reneging handling, zero-window probing, PR-SCTP `FORWARD-TSN`,
//! zero-HoL unordered & independent-stream fast paths, and WebRTC DataChannel `"input"`/`"mouse"` helpers.

use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::{collections::VecDeque, fmt};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

// RFC 4960 / 3758 chunk types
pub const SCTP_CHUNK_DATA: u8 = 0;
pub const SCTP_CHUNK_INIT: u8 = 1;
pub const SCTP_CHUNK_INIT_ACK: u8 = 2;
pub const SCTP_CHUNK_SACK: u8 = 3;
pub const SCTP_CHUNK_HEARTBEAT: u8 = 4;
pub const SCTP_CHUNK_HEARTBEAT_ACK: u8 = 5;
pub const SCTP_CHUNK_ABORT: u8 = 6;
pub const SCTP_CHUNK_SHUTDOWN: u8 = 7;
pub const SCTP_CHUNK_SHUTDOWN_ACK: u8 = 8;
pub const SCTP_CHUNK_COOKIE_ECHO: u8 = 10;
pub const SCTP_CHUNK_COOKIE_ACK: u8 = 11;
pub const SCTP_CHUNK_SHUTDOWN_COMPLETE: u8 = 14;
pub const SCTP_CHUNK_FORWARD_TSN: u8 = 192;

// DATA chunk flags
pub const SCTP_DATA_FLAG_E: u8 = 0x01;
pub const SCTP_DATA_FLAG_B: u8 = 0x02;
pub const SCTP_DATA_FLAG_U: u8 = 0x04;

// WebRTC DataChannel PPIDs (RFC 8831)
pub const SCTP_PPID_DCEP: u32 = 50;
pub const SCTP_PPID_STRING: u32 = 51;
pub const SCTP_PPID_BINARY: u32 = 53;
pub const SCTP_PPID_STRING_EMPTY: u32 = 56;
pub const SCTP_PPID_BINARY_EMPTY: u32 = 57;

// DCEP message types & channel types (RFC 8832)
pub const DCEP_TYPE_ACK: u8 = 0x02;
pub const DCEP_TYPE_OPEN: u8 = 0x03;
pub const DCEP_CHANNEL_RELIABLE: u8 = 0x00;
pub const DCEP_CHANNEL_RELIABLE_UNORDERED: u8 = 0x80;
pub const DCEP_CHANNEL_PARTIAL_RELIABLE_REXMIT: u8 = 0x01;
pub const DCEP_CHANNEL_PARTIAL_RELIABLE_REXMIT_UNORDERED: u8 = 0x81;
pub const DCEP_CHANNEL_PARTIAL_RELIABLE_TIMED: u8 = 0x02;
pub const DCEP_CHANNEL_PARTIAL_RELIABLE_TIMED_UNORDERED: u8 = 0x82;

pub const SCTP_COOKIE_MAGIC: u32 = 0x5452_4331; // "TRC1"
pub const SCTP_COOKIE_SIZE: usize = 48;
pub const SCTP_PARAM_STATE_COOKIE: u16 = 0x0007;
pub const SCTP_PARAM_FORWARD_TSN_SUPPORTED: u16 = 0xC000;

pub const SCTP_MAX_CHUNK_PAYLOAD: usize = 1024;
pub const SCTP_TX_WINDOW: usize = 512;
pub const SCTP_TX_MASK: usize = SCTP_TX_WINDOW - 1;
pub const SCTP_RX_OOO_SLOTS: usize = 128;
pub const SCTP_RX_OOO_MASK: usize = SCTP_RX_OOO_SLOTS - 1;
pub const SCTP_TX_MSG_RING_CAP: usize = 32;
pub const SCTP_TX_MSG_BUF_CAP: usize = 524_288;
pub const SCTP_MAX_STREAMS: usize = 64;
pub const SCTP_DEFAULT_RWND: u32 = 262_144;
pub const SCTP_MAX_MSG_SIZE: usize = 262_144;

const SCTP_MAX_RAW_PACKET: usize = 1400;
const SCTP_MAX_HB_ACK_PACKET: usize = 1120;
const SCTP_COOKIE_LIFETIME_MS: u64 = 60_000;

// ---- Compile-time CRC-32C (Castagnoli, poly 0x82F63B78) ----

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0x82F6_3B78 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i as usize] = c;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

#[inline]
fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

pub fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(0xFFFF_FFFF, data)
}

fn sctp_packet_crc32c(pkt: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    c = crc32c_update(c, &pkt[..8]);
    c = crc32c_update(c, &[0, 0, 0, 0]);
    if pkt.len() > 12 {
        c = crc32c_update(c, &pkt[12..]);
    }
    !c
}

#[inline]
fn rd_be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

#[inline]
fn rd_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn rd_le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn wr_be16(p: &mut [u8], v: u16) {
    p[..2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn wr_be32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn wr_le32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn tsn_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn tsn_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
fn tsn_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn compute_cookie_mac(secret: &[u8; 32], body: &[u8]) -> Option<[u8; 16]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&body[..32]);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpState {
    Closed = 0,
    CookieWait = 1,
    CookieEchoed = 2,
    Established = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpSendResult {
    Sent(usize),
    WantWrite,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpError {
    PacketTooShort,
    BadChecksum,
    MalformedChunk,
    ProtocolViolation,
    MessageTooLarge,
    NotEstablished,
    DataChannelNotOpen,
    QueueFull,
    TxWindowFull,
}

impl fmt::Display for SctpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SctpError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SctpEvent {
    Established,
    Closed,
    DataChannelOpen {
        stream_id: u16,
        label: String,
        channel_type: u8,
    },
    DataChannelAck {
        stream_id: u16,
    },
    DataChannelMessage {
        stream_id: u16,
        ppid: u32,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct SctpConfig {
    pub local_port: u16,
    pub remote_port: u16,
    /// `true` = active initiator (DTLS client), `false` = passive responder (DTLS server).
    pub is_client: bool,
    pub peer_max_message_size: usize,
}

impl Default for SctpConfig {
    fn default() -> Self {
        Self {
            local_port: 5000,
            remote_port: 5000,
            is_client: false,
            peer_max_message_size: SCTP_MAX_MSG_SIZE,
        }
    }
}

#[derive(Clone)]
struct SctpTxChunk {
    tsn: u32,
    ppid: u32,
    stream_id: u16,
    stream_seq: u16,
    len: u16,
    flags: u8,
    sent: bool,
    /// 0 = unacked, 1 = gap-acked, 2 = pending re-confirmation (renege detection).
    sacked: u8,
    miss_indications: u8,
    send_ms: u64,
    unordered_unreliable: bool,
    data: [u8; SCTP_MAX_CHUNK_PAYLOAD],
}

impl SctpTxChunk {
    fn new() -> Self {
        Self {
            tsn: 0,
            ppid: 0,
            stream_id: 0,
            stream_seq: 0,
            len: 0,
            flags: 0,
            sent: false,
            sacked: 0,
            miss_indications: 0,
            send_ms: 0,
            unordered_unreliable: false,
            data: [0u8; SCTP_MAX_CHUNK_PAYLOAD],
        }
    }
}

#[derive(Clone)]
struct SctpRxOoo {
    valid: bool,
    delivered: bool,
    flags: u8,
    stream_id: u16,
    stream_seq: u16,
    len: u16,
    tsn: u32,
    ppid: u32,
    data: [u8; 1200],
}

impl SctpRxOoo {
    fn new() -> Self {
        Self {
            valid: false,
            delivered: false,
            flags: 0,
            stream_id: 0,
            stream_seq: 0,
            len: 0,
            tsn: 0,
            ppid: 0,
            data: [0u8; 1200],
        }
    }
}

#[derive(Clone, Copy, Default)]
struct SctpTxMsgDesc {
    buf_offset: u32,
    len: u32,
    ppid: u32,
    stream_id: u16,
}

/// Pure-Rust SCTP-over-DTLS association and DCEP state machine.
pub struct SctpEndpoint {
    cfg: SctpConfig,
    state: SctpState,

    local_vtag: u32,
    peer_vtag: u32,
    local_init_tsn: u32,
    next_tsn: u32,
    peer_cum_tsn: u32,
    has_peer_tsn: bool,

    peer_a_rwnd: u32,
    cwnd: u32,
    ssthresh: u32,
    flight_bytes: u32,

    cookie_secret: [u8; 32],
    peer_cookie: [u8; 512],
    peer_cookie_len: usize,

    t1_expire_ms: u64,
    t1_active: bool,
    t3_expire_ms: u64,
    t3_active: bool,
    rto_ms: u64,
    sack_expire_ms: u64,
    sack_pending: bool,
    rx_unacked_pkts: u32,
    dup_tsns: [u32; 8],
    dup_tsn_count: usize,

    out_ssn: [u16; SCTP_MAX_STREAMS],
    in_ssn: [u16; SCTP_MAX_STREAMS],

    dc_open: bool,
    dc_stream_id: u16,

    tx_chunks: Box<[SctpTxChunk]>,
    tx_tail: u32,
    tx_next_send: u32,
    tx_head: u32,

    tx_msgs: [SctpTxMsgDesc; SCTP_TX_MSG_RING_CAP],
    tx_msg_head: u32,
    tx_msg_tail: u32,
    tx_buf_head: u32,
    tx_buf_tail: u32,
    tx_msg_buf: Box<[u8]>,

    rx_ooo: Box<[SctpRxOoo]>,
    rx_msg_in_progress: bool,
    rx_msg_stream_id: u16,
    rx_msg_stream_seq: u16,
    rx_msg_ppid: u32,
    rx_msg_len: usize,
    rx_msg_buf: Box<[u8]>,

    events: VecDeque<SctpEvent>,
}

impl Drop for SctpEndpoint {
    fn drop(&mut self) {
        self.cookie_secret.fill(0);
    }
}

impl SctpEndpoint {
    pub fn new(mut cfg: SctpConfig) -> Self {
        if cfg.local_port == 0 {
            cfg.local_port = 5000;
        }
        if cfg.remote_port == 0 {
            cfg.remote_port = 5000;
        }
        if cfg.peer_max_message_size == 0 {
            cfg.peer_max_message_size = SCTP_MAX_MSG_SIZE;
        }

        let mut rng_buf = [0u8; 40];
        OsRng.fill_bytes(&mut rng_buf);
        let mut local_vtag = u32::from_ne_bytes([rng_buf[0], rng_buf[1], rng_buf[2], rng_buf[3]]);
        if local_vtag == 0 {
            local_vtag = 0x5452_4301;
        }
        let local_init_tsn = u32::from_ne_bytes([rng_buf[4], rng_buf[5], rng_buf[6], rng_buf[7]]);
        let mut cookie_secret = [0u8; 32];
        cookie_secret.copy_from_slice(&rng_buf[8..40]);

        Self {
            cfg,
            state: SctpState::Closed,
            local_vtag,
            peer_vtag: 0,
            local_init_tsn,
            next_tsn: local_init_tsn,
            peer_cum_tsn: 0,
            has_peer_tsn: false,

            peer_a_rwnd: SCTP_DEFAULT_RWND,
            cwnd: 65_536,
            ssthresh: SCTP_DEFAULT_RWND,
            flight_bytes: 0,

            cookie_secret,
            peer_cookie: [0u8; 512],
            peer_cookie_len: 0,

            t1_expire_ms: 0,
            t1_active: false,
            t3_expire_ms: 0,
            t3_active: false,
            rto_ms: 200,
            sack_expire_ms: 0,
            sack_pending: false,
            rx_unacked_pkts: 0,
            dup_tsns: [0u32; 8],
            dup_tsn_count: 0,

            out_ssn: [0u16; SCTP_MAX_STREAMS],
            in_ssn: [0u16; SCTP_MAX_STREAMS],

            dc_open: false,
            dc_stream_id: 0,

            tx_chunks: vec![SctpTxChunk::new(); SCTP_TX_WINDOW].into_boxed_slice(),
            tx_tail: 0,
            tx_next_send: 0,
            tx_head: 0,

            tx_msgs: [SctpTxMsgDesc::default(); SCTP_TX_MSG_RING_CAP],
            tx_msg_head: 0,
            tx_msg_tail: 0,
            tx_buf_head: 0,
            tx_buf_tail: 0,
            tx_msg_buf: vec![0u8; SCTP_TX_MSG_BUF_CAP].into_boxed_slice(),

            rx_ooo: vec![SctpRxOoo::new(); SCTP_RX_OOO_SLOTS].into_boxed_slice(),
            rx_msg_in_progress: false,
            rx_msg_stream_id: 0,
            rx_msg_stream_seq: 0,
            rx_msg_ppid: 0,
            rx_msg_len: 0,
            rx_msg_buf: vec![0u8; SCTP_MAX_MSG_SIZE].into_boxed_slice(),

            events: VecDeque::new(),
        }
    }

    pub fn state(&self) -> SctpState {
        self.state
    }

    pub fn is_established(&self) -> bool {
        self.state == SctpState::Established
    }

    pub fn is_dc_open(&self) -> bool {
        self.dc_open
    }

    pub fn default_dc_stream_id(&self) -> u16 {
        self.dc_stream_id
    }

    pub fn set_peer_max_message_size(&mut self, limit: usize) {
        self.cfg.peer_max_message_size = limit.clamp(1, SCTP_MAX_MSG_SIZE);
    }

    pub fn effective_max_message_size(&self) -> usize {
        self.cfg.peer_max_message_size.min(SCTP_MAX_MSG_SIZE)
    }

    pub fn poll_event(&mut self) -> Option<SctpEvent> {
        self.events.pop_front()
    }

    pub fn drain_events(&mut self) -> Vec<SctpEvent> {
        self.events.drain(..).collect()
    }

    fn send_raw_packet(
        &self,
        vtag: u32,
        chunks: &[u8],
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> SctpSendResult {
        if 12 + chunks.len() > SCTP_MAX_RAW_PACKET {
            return SctpSendResult::Error;
        }
        let mut pkt = [0u8; SCTP_MAX_RAW_PACKET];
        wr_be16(&mut pkt[0..2], self.cfg.local_port);
        wr_be16(&mut pkt[2..4], self.cfg.remote_port);
        wr_be32(&mut pkt[4..8], vtag);
        wr_le32(&mut pkt[8..12], 0);
        let total_len = 12 + chunks.len();
        pkt[12..total_len].copy_from_slice(chunks);
        let crc = sctp_packet_crc32c(&pkt[..total_len]);
        wr_le32(&mut pkt[8..12], crc);
        send_fn(&pkt[..total_len])
    }

    fn send_init(&mut self, now_ms: u64, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        let mut chunk = [0u8; 24];
        chunk[0] = SCTP_CHUNK_INIT;
        chunk[1] = 0;
        wr_be16(&mut chunk[2..4], 24);
        wr_be32(&mut chunk[4..8], self.local_vtag);
        wr_be32(&mut chunk[8..12], SCTP_DEFAULT_RWND);
        wr_be16(&mut chunk[12..14], SCTP_MAX_STREAMS as u16);
        wr_be16(&mut chunk[14..16], SCTP_MAX_STREAMS as u16);
        wr_be32(&mut chunk[16..20], self.local_init_tsn);
        wr_be16(&mut chunk[20..22], SCTP_PARAM_FORWARD_TSN_SUPPORTED);
        wr_be16(&mut chunk[22..24], 4);

        let _ = self.send_raw_packet(0, &chunk, send_fn);
        self.t1_active = true;
        self.t1_expire_ms = now_ms.saturating_add(self.rto_ms);
    }

    fn send_init_ack(
        &self,
        peer_vtag: u32,
        peer_init_tsn: u32,
        peer_rwnd: u32,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        let mut cookie = [0u8; SCTP_COOKIE_SIZE];
        wr_be32(&mut cookie[0..4], SCTP_COOKIE_MAGIC);
        wr_be32(&mut cookie[4..8], self.local_vtag);
        wr_be32(&mut cookie[8..12], peer_vtag);
        wr_be32(&mut cookie[12..16], self.local_init_tsn);
        wr_be32(&mut cookie[16..20], peer_init_tsn);
        wr_be32(&mut cookie[20..24], peer_rwnd);
        wr_be32(&mut cookie[24..28], (now_ms >> 32) as u32);
        wr_be32(&mut cookie[28..32], (now_ms & 0xFFFF_FFFF) as u32);
        let Some(mac) = compute_cookie_mac(&self.cookie_secret, &cookie) else {
            return;
        };
        cookie[32..48].copy_from_slice(&mac);

        let mut chunk = [0u8; 20 + 4 + SCTP_COOKIE_SIZE + 4];
        let chunk_len = chunk.len() as u16;
        chunk[0] = SCTP_CHUNK_INIT_ACK;
        chunk[1] = 0;
        wr_be16(&mut chunk[2..4], chunk_len);
        wr_be32(&mut chunk[4..8], self.local_vtag);
        wr_be32(&mut chunk[8..12], SCTP_DEFAULT_RWND);
        wr_be16(&mut chunk[12..14], SCTP_MAX_STREAMS as u16);
        wr_be16(&mut chunk[14..16], SCTP_MAX_STREAMS as u16);
        wr_be32(&mut chunk[16..20], self.local_init_tsn);
        wr_be16(&mut chunk[20..22], SCTP_PARAM_STATE_COOKIE);
        wr_be16(&mut chunk[22..24], (4 + SCTP_COOKIE_SIZE) as u16);
        chunk[24..24 + SCTP_COOKIE_SIZE].copy_from_slice(&cookie);
        wr_be16(
            &mut chunk[24 + SCTP_COOKIE_SIZE..26 + SCTP_COOKIE_SIZE],
            SCTP_PARAM_FORWARD_TSN_SUPPORTED,
        );
        wr_be16(
            &mut chunk[26 + SCTP_COOKIE_SIZE..28 + SCTP_COOKIE_SIZE],
            4,
        );

        let _ = self.send_raw_packet(peer_vtag, &chunk, send_fn);
    }

    fn send_cookie_echo(
        &mut self,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if self.peer_cookie_len == 0 || self.peer_cookie_len > self.peer_cookie.len() {
            return;
        }
        let clen = 4 + self.peer_cookie_len;
        let padded = (clen + 3) & !3;
        let mut chunk = [0u8; 4 + 512 + 4];
        chunk[0] = SCTP_CHUNK_COOKIE_ECHO;
        chunk[1] = 0;
        wr_be16(&mut chunk[2..4], clen as u16);
        chunk[4..4 + self.peer_cookie_len]
            .copy_from_slice(&self.peer_cookie[..self.peer_cookie_len]);

        let _ = self.send_raw_packet(self.peer_vtag, &chunk[..padded], send_fn);
        self.t1_active = true;
        self.t1_expire_ms = now_ms.saturating_add(self.rto_ms);
    }

    fn send_cookie_ack(&self, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        let mut chunk = [0u8; 4];
        chunk[0] = SCTP_CHUNK_COOKIE_ACK;
        wr_be16(&mut chunk[2..4], 4);
        let _ = self.send_raw_packet(self.peer_vtag, &chunk, send_fn);
    }

    /// Initiates the SCTP 4-way handshake when configured as active initiator (DTLS client).
    pub fn start(&mut self, now_ms: u64, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        if self.cfg.is_client && self.state == SctpState::Closed {
            self.state = SctpState::CookieWait;
            self.send_init(now_ms, send_fn);
        }
    }

    /// Feeds one decrypted SCTP packet from DTLS.
    pub fn feed_packet(
        &mut self,
        pkt: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        if pkt.len() < 16 {
            return Err(SctpError::PacketTooShort);
        }
        let rx_vtag = rd_be32(&pkt[4..8]);
        let rx_crc = rd_le32(&pkt[8..12]);
        let calc_crc = sctp_packet_crc32c(pkt);
        if rx_crc != calc_crc {
            return Err(SctpError::BadChecksum);
        }

        let mut off = 12usize;
        while off + 4 <= pkt.len() {
            let ctype = pkt[off];
            let cflags = pkt[off + 1];
            let clen = rd_be16(&pkt[off + 2..off + 4]) as usize;
            if clen < 4 || off + clen > pkt.len() {
                return Err(SctpError::MalformedChunk);
            }
            let body = &pkt[off + 4..off + clen];

            match ctype {
                SCTP_CHUNK_INIT => {
                    if rx_vtag != 0 || body.len() < 16 {
                        return Err(SctpError::ProtocolViolation);
                    }
                    let peer_vtag = rd_be32(&body[0..4]);
                    let peer_rwnd = rd_be32(&body[4..8]);
                    let peer_init_tsn = rd_be32(&body[12..16]);
                    if peer_vtag == 0 {
                        return Err(SctpError::ProtocolViolation);
                    }
                    self.send_init_ack(peer_vtag, peer_init_tsn, peer_rwnd, now_ms, send_fn);
                }
                SCTP_CHUNK_INIT_ACK => {
                    if rx_vtag != self.local_vtag || body.len() < 16 {
                        return Err(SctpError::ProtocolViolation);
                    }
                    if self.state == SctpState::CookieWait {
                        let peer_vtag = rd_be32(&body[0..4]);
                        let peer_rwnd = rd_be32(&body[4..8]);
                        let peer_init_tsn = rd_be32(&body[12..16]);
                        if peer_vtag == 0 {
                            return Err(SctpError::ProtocolViolation);
                        }
                        let mut poff = 16usize;
                        let mut cookie_slice: Option<&[u8]> = None;
                        while poff + 4 <= body.len() {
                            let ptype = rd_be16(&body[poff..poff + 2]);
                            let plen = rd_be16(&body[poff + 2..poff + 4]) as usize;
                            if plen < 4 || poff + plen > body.len() {
                                break;
                            }
                            if ptype == SCTP_PARAM_STATE_COOKIE {
                                cookie_slice = Some(&body[poff + 4..poff + plen]);
                                break;
                            }
                            let step = (plen + 3) & !3;
                            if step > body.len() - poff {
                                break;
                            }
                            poff += step;
                        }
                        if let Some(cs) = cookie_slice {
                            if !cs.is_empty() && cs.len() <= self.peer_cookie.len() {
                                self.peer_vtag = peer_vtag;
                                self.peer_a_rwnd = if peer_rwnd > 0 {
                                    peer_rwnd
                                } else {
                                    SCTP_DEFAULT_RWND
                                };
                                self.peer_cum_tsn = peer_init_tsn.wrapping_sub(1);
                                self.has_peer_tsn = true;
                                self.peer_cookie[..cs.len()].copy_from_slice(cs);
                                self.peer_cookie_len = cs.len();
                                self.state = SctpState::CookieEchoed;
                                self.send_cookie_echo(now_ms, send_fn);
                            }
                        }
                    }
                }
                SCTP_CHUNK_COOKIE_ECHO => {
                    if rx_vtag != self.local_vtag || body.len() != SCTP_COOKIE_SIZE {
                        return Err(SctpError::ProtocolViolation);
                    }
                    if rd_be32(&body[0..4]) != SCTP_COOKIE_MAGIC
                        || rd_be32(&body[4..8]) != self.local_vtag
                    {
                        return Err(SctpError::ProtocolViolation);
                    }
                    let expected_mac = compute_cookie_mac(&self.cookie_secret, body)
                        .ok_or(SctpError::ProtocolViolation)?;
                    if !bool::from(expected_mac.ct_eq(&body[32..48])) {
                        return Err(SctpError::ProtocolViolation);
                    }
                    let cookie_ts =
                        ((rd_be32(&body[24..28]) as u64) << 32) | (rd_be32(&body[28..32]) as u64);
                    if now_ms < cookie_ts || (now_ms - cookie_ts) > SCTP_COOKIE_LIFETIME_MS {
                        return Err(SctpError::ProtocolViolation);
                    }
                    if self.state != SctpState::Established {
                        self.peer_vtag = rd_be32(&body[8..12]);
                        self.peer_cum_tsn = rd_be32(&body[16..20]).wrapping_sub(1);
                        self.has_peer_tsn = true;
                        let rwnd = rd_be32(&body[20..24]);
                        self.peer_a_rwnd = if rwnd > 0 { rwnd } else { SCTP_DEFAULT_RWND };
                        self.state = SctpState::Established;
                        self.t1_active = false;
                        self.events.push_back(SctpEvent::Established);
                    }
                    self.send_cookie_ack(send_fn);
                    self.drain_user_queue(now_ms, send_fn);
                }
                SCTP_CHUNK_COOKIE_ACK => {
                    if rx_vtag != self.local_vtag {
                        return Err(SctpError::ProtocolViolation);
                    }
                    if self.state == SctpState::CookieEchoed {
                        self.state = SctpState::Established;
                        self.t1_active = false;
                        self.events.push_back(SctpEvent::Established);
                        self.drain_user_queue(now_ms, send_fn);
                    }
                }
                SCTP_CHUNK_DATA => {
                    if rx_vtag != self.local_vtag {
                        return Err(SctpError::ProtocolViolation);
                    }
                    self.handle_data(cflags, body, now_ms, send_fn);
                }
                SCTP_CHUNK_SACK => {
                    if rx_vtag != self.local_vtag {
                        return Err(SctpError::ProtocolViolation);
                    }
                    self.handle_sack(body, now_ms, send_fn);
                }
                SCTP_CHUNK_FORWARD_TSN => {
                    if rx_vtag != self.local_vtag {
                        return Err(SctpError::ProtocolViolation);
                    }
                    self.handle_forward_tsn(body, now_ms, send_fn);
                }
                SCTP_CHUNK_HEARTBEAT => {
                    if rx_vtag != self.local_vtag {
                        return Err(SctpError::ProtocolViolation);
                    }
                    let hlen = 4 + body.len();
                    let padded = (hlen + 3) & !3;
                    if 12 + padded <= SCTP_MAX_HB_ACK_PACKET {
                        let mut hb = [0u8; SCTP_MAX_HB_ACK_PACKET];
                        hb[0] = SCTP_CHUNK_HEARTBEAT_ACK;
                        wr_be16(&mut hb[2..4], hlen as u16);
                        hb[4..4 + body.len()].copy_from_slice(body);
                        let _ = self.send_raw_packet(self.peer_vtag, &hb[..padded], send_fn);
                    }
                }
                SCTP_CHUNK_SHUTDOWN => {
                    if rx_vtag == self.local_vtag {
                        let ack = [SCTP_CHUNK_SHUTDOWN_ACK, 0, 0, 4];
                        let _ = self.send_raw_packet(self.peer_vtag, &ack, send_fn);
                        self.state = SctpState::Closed;
                        self.dc_open = false;
                        self.events.push_back(SctpEvent::Closed);
                    }
                }
                SCTP_CHUNK_SHUTDOWN_ACK => {
                    if rx_vtag == self.local_vtag {
                        let comp = [SCTP_CHUNK_SHUTDOWN_COMPLETE, 0, 0, 4];
                        let _ = self.send_raw_packet(self.peer_vtag, &comp, send_fn);
                        self.state = SctpState::Closed;
                        self.dc_open = false;
                        self.events.push_back(SctpEvent::Closed);
                    }
                }
                SCTP_CHUNK_ABORT => {
                    self.state = SctpState::Closed;
                    self.dc_open = false;
                    self.events.push_back(SctpEvent::Closed);
                    return Ok(());
                }
                _ => {}
            }

            let padded = (clen + 3) & !3;
            if padded > pkt.len() - off {
                break;
            }
            off += padded;
        }
        Ok(())
    }

    /// Drives T1 handshake retransmits, delayed SACKs (20 ms), T3-rtx, and TX queue flushing.
    pub fn tick(&mut self, now_ms: u64, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        if self.t1_active && now_ms >= self.t1_expire_ms {
            if self.rto_ms < 1000 {
                self.rto_ms = (self.rto_ms * 2).min(1000);
            }
            match self.state {
                SctpState::CookieWait => self.send_init(now_ms, send_fn),
                SctpState::CookieEchoed => self.send_cookie_echo(now_ms, send_fn),
                _ => self.t1_active = false,
            }
        }

        if self.sack_pending && now_ms >= self.sack_expire_ms {
            self.send_sack(send_fn);
        }

        if self.state == SctpState::Established && self.t3_active && now_ms >= self.t3_expire_ms {
            if self.tx_tail == self.tx_next_send {
                self.t3_active = false;
            } else {
                // Skip abandoned unordered PR-SCTP chunks at the tail via FORWARD-TSN.
                self.advance_pr_sctp_tail(send_fn);
                if self.tx_tail == self.tx_next_send {
                    self.t3_active = false;
                } else {
                    self.ssthresh = (self.cwnd / 2).max(4 * SCTP_MAX_CHUNK_PAYLOAD as u32);
                    self.cwnd = 4 * SCTP_MAX_CHUNK_PAYLOAD as u32;

                    let mut rtx_budget = 16usize;
                    let mut idx = self.tx_tail;
                    while idx != self.tx_next_send && rtx_budget > 0 {
                        let slot_i = (idx as usize) & SCTP_TX_MASK;
                        if self.tx_chunks[slot_i].sacked == 0
                            && !self.tx_chunks[slot_i].unordered_unreliable
                        {
                            let _ = self.send_data_chunk_at(slot_i, send_fn);
                            self.tx_chunks[slot_i].send_ms = now_ms;
                            self.tx_chunks[slot_i].miss_indications = 0;
                            rtx_budget -= 1;
                        }
                        idx = idx.wrapping_add(1);
                    }
                    if self.rto_ms < 1000 {
                        self.rto_ms = (self.rto_ms * 2).min(1000);
                    }
                    self.t3_expire_ms = now_ms.saturating_add(self.rto_ms);
                }
            }
        }

        self.drain_user_queue(now_ms, send_fn);
        self.flush_tx(now_ms, send_fn);
    }

    fn advance_pr_sctp_tail(&mut self, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        let mut new_cum_tsn: Option<u32> = None;
        while self.tx_tail != self.tx_next_send {
            let slot_i = (self.tx_tail as usize) & SCTP_TX_MASK;
            let c = &self.tx_chunks[slot_i];
            if !c.unordered_unreliable {
                break;
            }
            if c.sent && c.sacked == 0 {
                self.flight_bytes = self.flight_bytes.saturating_sub(c.len as u32);
            }
            new_cum_tsn = Some(c.tsn);
            self.tx_tail = self.tx_tail.wrapping_add(1);
        }
        if let Some(cum) = new_cum_tsn {
            let mut chunk = [0u8; 8];
            chunk[0] = SCTP_CHUNK_FORWARD_TSN;
            wr_be16(&mut chunk[2..4], 8);
            wr_be32(&mut chunk[4..8], cum);
            let _ = self.send_raw_packet(self.peer_vtag, &chunk, send_fn);
        }
    }

    /// Enqueues a UTF-8 string message onto the default reliable DataChannel (`"input"`).
    pub fn enqueue_text(&mut self, utf8: &[u8]) -> Result<(), SctpError> {
        let ppid = if utf8.is_empty() {
            SCTP_PPID_STRING_EMPTY
        } else {
            SCTP_PPID_STRING
        };
        self.enqueue_default_channel(utf8, ppid)
    }

    /// Enqueues a binary message onto the default reliable DataChannel (`"input"`).
    pub fn enqueue_binary(&mut self, data: &[u8]) -> Result<(), SctpError> {
        let ppid = if data.is_empty() {
            SCTP_PPID_BINARY_EMPTY
        } else {
            SCTP_PPID_BINARY
        };
        self.enqueue_default_channel(data, ppid)
    }

    fn enqueue_default_channel(&mut self, data: &[u8], ppid: u32) -> Result<(), SctpError> {
        if data.len() > self.effective_max_message_size() {
            return Err(SctpError::MessageTooLarge);
        }
        if !self.dc_open {
            return Err(SctpError::DataChannelNotOpen);
        }
        let sid = self.dc_stream_id;
        let msg_used = self.tx_msg_head.wrapping_sub(self.tx_msg_tail) as usize;
        let buf_used = self.tx_buf_head.wrapping_sub(self.tx_buf_tail) as usize;
        if msg_used >= SCTP_TX_MSG_RING_CAP || buf_used + data.len() > SCTP_TX_MSG_BUF_CAP {
            return Err(SctpError::QueueFull);
        }

        let bpos = (self.tx_buf_head as usize) % SCTP_TX_MSG_BUF_CAP;
        if !data.is_empty() {
            let first = SCTP_TX_MSG_BUF_CAP - bpos;
            if first >= data.len() {
                self.tx_msg_buf[bpos..bpos + data.len()].copy_from_slice(data);
            } else {
                self.tx_msg_buf[bpos..SCTP_TX_MSG_BUF_CAP].copy_from_slice(&data[..first]);
                self.tx_msg_buf[..data.len() - first].copy_from_slice(&data[first..]);
            }
            self.tx_buf_head = self.tx_buf_head.wrapping_add(data.len() as u32);
        }

        let idx = (self.tx_msg_head as usize) % SCTP_TX_MSG_RING_CAP;
        self.tx_msgs[idx] = SctpTxMsgDesc {
            buf_offset: bpos as u32,
            len: data.len() as u32,
            ppid,
            stream_id: sid,
        };
        self.tx_msg_head = self.tx_msg_head.wrapping_add(1);
        Ok(())
    }

    /// Direct send of an ordered reliable message on a specific stream and PPID.
    pub fn send_message(
        &mut self,
        stream_id: u16,
        ppid: u32,
        data: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        if self.state != SctpState::Established {
            return Err(SctpError::NotEstablished);
        }
        self.enqueue_chunks(stream_id, ppid, data, false, now_ms, send_fn)
    }

    /// Direct send of an unordered PR-SCTP (`maxRetransmits=0`) single-fragment message (e.g. `"mouse"`).
    pub fn send_unordered_unreliable(
        &mut self,
        stream_id: u16,
        ppid: u32,
        data: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        if self.state != SctpState::Established {
            return Err(SctpError::NotEstablished);
        }
        if data.len() > SCTP_MAX_CHUNK_PAYLOAD {
            return Err(SctpError::MessageTooLarge);
        }
        self.enqueue_chunks(stream_id, ppid, data, true, now_ms, send_fn)
    }

    /// Opens a DataChannel via RFC 8832 `DATA_CHANNEL_OPEN`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_datachannel(
        &mut self,
        stream_id: u16,
        label: &str,
        channel_type: u8,
        reliability_param: u32,
        protocol: &str,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        let lb = label.as_bytes();
        let pb = protocol.as_bytes();
        let mut msg = vec![0u8; 12 + lb.len() + pb.len()];
        msg[0] = DCEP_TYPE_OPEN;
        msg[1] = channel_type;
        wr_be16(&mut msg[2..4], 0); // priority
        wr_be32(&mut msg[4..8], reliability_param);
        wr_be16(&mut msg[8..10], lb.len() as u16);
        wr_be16(&mut msg[10..12], pb.len() as u16);
        msg[12..12 + lb.len()].copy_from_slice(lb);
        msg[12 + lb.len()..].copy_from_slice(pb);
        self.send_message(stream_id, SCTP_PPID_DCEP, &msg, now_ms, send_fn)
    }

    /// Opens the standard reliable ordered `"input"` DataChannel.
    pub fn open_input_channel(
        &mut self,
        stream_id: u16,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        self.open_datachannel(
            stream_id,
            "input",
            DCEP_CHANNEL_RELIABLE,
            0,
            "",
            now_ms,
            send_fn,
        )
    }

    /// Opens the standard unordered `maxRetransmits: 0` `"mouse"` DataChannel.
    pub fn open_mouse_channel(
        &mut self,
        stream_id: u16,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        self.open_datachannel(
            stream_id,
            "mouse",
            DCEP_CHANNEL_PARTIAL_RELIABLE_REXMIT_UNORDERED,
            0,
            "",
            now_ms,
            send_fn,
        )
    }

    fn advance_in_ssn(&mut self, stream_id: u16, completed_ssn: u16) {
        let cur = &mut self.in_ssn[(stream_id as usize) % SCTP_MAX_STREAMS];
        let next = completed_ssn.wrapping_add(1);
        if (next.wrapping_sub(*cur) as i16) > 0 {
            *cur = next;
        }
    }

    fn send_sack(&mut self, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        if !self.has_peer_tsn || self.state != SctpState::Established {
            return;
        }
        let mut gap_starts = [0u16; 32];
        let mut gap_ends = [0u16; 32];
        let mut gap_count = 0usize;

        let mut in_gap = false;
        for d in 1u32..(SCTP_RX_OOO_SLOTS as u32) {
            let tsn = self.peer_cum_tsn.wrapping_add(d);
            let slot = &self.rx_ooo[(tsn as usize) & SCTP_RX_OOO_MASK];
            let present = slot.valid && slot.tsn == tsn;
            if present && !in_gap {
                if gap_count < 32 {
                    gap_starts[gap_count] = d as u16;
                    gap_ends[gap_count] = d as u16;
                    in_gap = true;
                }
            } else if present && in_gap {
                gap_ends[gap_count] = d as u16;
            } else if !present && in_gap {
                gap_count += 1;
                in_gap = false;
            }
        }
        if in_gap {
            gap_count += 1;
        }

        let dup_count = self.dup_tsn_count;
        let clen = 16 + gap_count * 4 + dup_count * 4;
        let mut chunk = [0u8; 16 + 32 * 4 + 8 * 4];
        chunk[0] = SCTP_CHUNK_SACK;
        wr_be16(&mut chunk[2..4], clen as u16);
        wr_be32(&mut chunk[4..8], self.peer_cum_tsn);
        let rwnd = if self.rx_msg_len < (SCTP_DEFAULT_RWND as usize) - 65_536 {
            SCTP_DEFAULT_RWND - self.rx_msg_len as u32
        } else {
            65_536
        };
        wr_be32(&mut chunk[8..12], rwnd);
        wr_be16(&mut chunk[12..14], gap_count as u16);
        wr_be16(&mut chunk[14..16], dup_count as u16);

        let mut off = 16;
        for i in 0..gap_count {
            wr_be16(&mut chunk[off..off + 2], gap_starts[i]);
            wr_be16(&mut chunk[off + 2..off + 4], gap_ends[i]);
            off += 4;
        }
        for i in 0..dup_count {
            wr_be32(&mut chunk[off..off + 4], self.dup_tsns[i]);
            off += 4;
        }

        self.dup_tsn_count = 0;
        self.rx_unacked_pkts = 0;
        self.sack_pending = false;
        let _ = self.send_raw_packet(self.peer_vtag, &chunk[..clen], send_fn);
    }

    fn send_data_chunk_at(
        &self,
        slot_i: usize,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> SctpSendResult {
        let c = &self.tx_chunks[slot_i];
        let mut chunk = [0u8; 16 + SCTP_MAX_CHUNK_PAYLOAD + 4];
        let clen = 16 + c.len as usize;
        let padded = (clen + 3) & !3;
        chunk[0] = SCTP_CHUNK_DATA;
        chunk[1] = c.flags;
        wr_be16(&mut chunk[2..4], clen as u16);
        wr_be32(&mut chunk[4..8], c.tsn);
        wr_be16(&mut chunk[8..10], c.stream_id);
        wr_be16(&mut chunk[10..12], c.stream_seq);
        wr_be32(&mut chunk[12..16], c.ppid);
        if c.len > 0 {
            chunk[16..16 + c.len as usize].copy_from_slice(&c.data[..c.len as usize]);
        }
        self.send_raw_packet(self.peer_vtag, &chunk[..padded], send_fn)
    }

    fn flush_tx(&mut self, now_ms: u64, send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult) {
        if self.state != SctpState::Established {
            return;
        }
        let limit = self.cwnd.min(self.peer_a_rwnd);

        while self.tx_next_send != self.tx_head {
            let slot_i = (self.tx_next_send as usize) & SCTP_TX_MASK;
            let clen = self.tx_chunks[slot_i].len as u32;
            if self.peer_a_rwnd == 0 {
                if self.flight_bytes > 0 {
                    break;
                }
            } else if self.flight_bytes > 0 && self.flight_bytes + clen > limit {
                break;
            }
            match self.send_data_chunk_at(slot_i, send_fn) {
                SctpSendResult::Sent(n) if n > 0 => {}
                _ => break,
            }
            self.tx_chunks[slot_i].sent = true;
            self.tx_chunks[slot_i].send_ms = now_ms;
            self.flight_bytes = self.flight_bytes.saturating_add(clen);
            self.tx_next_send = self.tx_next_send.wrapping_add(1);
            if !self.t3_active {
                self.t3_active = true;
                self.t3_expire_ms = now_ms.saturating_add(self.rto_ms);
            }
            if self.peer_a_rwnd == 0 {
                break;
            }
        }
    }

    fn enqueue_chunks(
        &mut self,
        stream_id: u16,
        mut ppid: u32,
        mut data: &[u8],
        unordered_unreliable: bool,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) -> Result<(), SctpError> {
        if data.len() > SCTP_MAX_MSG_SIZE {
            return Err(SctpError::MessageTooLarge);
        }
        const ZERO_BYTE: [u8; 1] = [0u8; 1];
        if data.is_empty() {
            data = &ZERO_BYTE;
            if ppid == SCTP_PPID_STRING {
                ppid = SCTP_PPID_STRING_EMPTY;
            } else if ppid == SCTP_PPID_BINARY {
                ppid = SCTP_PPID_BINARY_EMPTY;
            }
        }

        let n_chunks = data.len().div_ceil(SCTP_MAX_CHUNK_PAYLOAD);
        let used = self.tx_head.wrapping_sub(self.tx_tail) as usize;
        if used + n_chunks > SCTP_TX_WINDOW {
            return Err(SctpError::TxWindowFull);
        }

        let ssn = if unordered_unreliable {
            0
        } else {
            let slot = &mut self.out_ssn[(stream_id as usize) % SCTP_MAX_STREAMS];
            let s = *slot;
            *slot = slot.wrapping_add(1);
            s
        };

        let mut off = 0usize;
        for i in 0..n_chunks {
            let rem = data.len() - off;
            let clen = rem.min(SCTP_MAX_CHUNK_PAYLOAD);
            let slot_i = (self.tx_head as usize) & SCTP_TX_MASK;
            let c = &mut self.tx_chunks[slot_i];
            c.tsn = self.next_tsn;
            self.next_tsn = self.next_tsn.wrapping_add(1);
            c.ppid = ppid;
            c.stream_id = stream_id;
            c.stream_seq = ssn;
            c.len = clen as u16;
            c.flags = 0;
            if i == 0 {
                c.flags |= SCTP_DATA_FLAG_B;
            }
            if i + 1 == n_chunks {
                c.flags |= SCTP_DATA_FLAG_E;
            }
            if unordered_unreliable {
                c.flags |= SCTP_DATA_FLAG_U;
            }
            c.sent = false;
            c.sacked = 0;
            c.miss_indications = 0;
            c.send_ms = 0;
            c.unordered_unreliable = unordered_unreliable;
            c.data[..clen].copy_from_slice(&data[off..off + clen]);
            self.tx_head = self.tx_head.wrapping_add(1);
            off += clen;
        }

        self.flush_tx(now_ms, send_fn);
        Ok(())
    }

    fn drain_user_queue(
        &mut self,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if self.state != SctpState::Established {
            return;
        }
        loop {
            if self.tx_msg_tail == self.tx_msg_head {
                break;
            }
            let desc = self.tx_msgs[(self.tx_msg_tail as usize) % SCTP_TX_MSG_RING_CAP];
            let eff_len = if desc.len == 0 { 1 } else { desc.len as usize };
            let n_chunks = eff_len.div_ceil(SCTP_MAX_CHUNK_PAYLOAD);
            let used = self.tx_head.wrapping_sub(self.tx_tail) as usize;
            if used + n_chunks > SCTP_TX_WINDOW {
                break;
            }

            let ssn_slot = &mut self.out_ssn[(desc.stream_id as usize) % SCTP_MAX_STREAMS];
            let ssn = *ssn_slot;
            *ssn_slot = ssn_slot.wrapping_add(1);

            if desc.len == 0 {
                let slot_i = (self.tx_head as usize) & SCTP_TX_MASK;
                let c = &mut self.tx_chunks[slot_i];
                c.tsn = self.next_tsn;
                self.next_tsn = self.next_tsn.wrapping_add(1);
                c.ppid = if desc.ppid == SCTP_PPID_STRING {
                    SCTP_PPID_STRING_EMPTY
                } else {
                    desc.ppid
                };
                c.stream_id = desc.stream_id;
                c.stream_seq = ssn;
                c.len = 1;
                c.flags = SCTP_DATA_FLAG_B | SCTP_DATA_FLAG_E;
                c.sent = false;
                c.sacked = 0;
                c.miss_indications = 0;
                c.send_ms = 0;
                c.unordered_unreliable = false;
                c.data[0] = 0;
                self.tx_head = self.tx_head.wrapping_add(1);
            } else {
                let mut off = 0usize;
                for i in 0..n_chunks {
                    let rem = desc.len as usize - off;
                    let clen = rem.min(SCTP_MAX_CHUNK_PAYLOAD);
                    let slot_i = (self.tx_head as usize) & SCTP_TX_MASK;
                    let c = &mut self.tx_chunks[slot_i];
                    c.tsn = self.next_tsn;
                    self.next_tsn = self.next_tsn.wrapping_add(1);
                    c.ppid = desc.ppid;
                    c.stream_id = desc.stream_id;
                    c.stream_seq = ssn;
                    c.len = clen as u16;
                    c.flags = 0;
                    if i == 0 {
                        c.flags |= SCTP_DATA_FLAG_B;
                    }
                    if i + 1 == n_chunks {
                        c.flags |= SCTP_DATA_FLAG_E;
                    }
                    c.sent = false;
                    c.sacked = 0;
                    c.miss_indications = 0;
                    c.send_ms = 0;
                    c.unordered_unreliable = false;

                    let bpos = (desc.buf_offset as usize + off) % SCTP_TX_MSG_BUF_CAP;
                    let first = SCTP_TX_MSG_BUF_CAP - bpos;
                    if first >= clen {
                        c.data[..clen].copy_from_slice(&self.tx_msg_buf[bpos..bpos + clen]);
                    } else {
                        c.data[..first]
                            .copy_from_slice(&self.tx_msg_buf[bpos..SCTP_TX_MSG_BUF_CAP]);
                        c.data[first..clen].copy_from_slice(&self.tx_msg_buf[..clen - first]);
                    }
                    self.tx_head = self.tx_head.wrapping_add(1);
                    off += clen;
                }
            }

            self.tx_buf_tail = self.tx_buf_tail.wrapping_add(desc.len);
            self.tx_msg_tail = self.tx_msg_tail.wrapping_add(1);
            self.flush_tx(now_ms, send_fn);
        }
    }

    fn dispatch_message(
        &mut self,
        stream_id: u16,
        ppid: u32,
        data: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if ppid == SCTP_PPID_DCEP {
            if data.len() >= 12 && data[0] == DCEP_TYPE_OPEN {
                let channel_type = data[1];
                let label_len = rd_be16(&data[8..10]) as usize;
                let proto_len = rd_be16(&data[10..12]) as usize;
                if 12 + label_len + proto_len <= data.len() {
                    let label = String::from_utf8_lossy(&data[12..12 + label_len]).into_owned();
                    if label != "mouse" {
                        if !self.dc_open || label == "input" {
                            self.dc_stream_id = stream_id;
                        }
                        self.dc_open = true;
                    }
                    let ack = [DCEP_TYPE_ACK];
                    let _ = self.enqueue_chunks(stream_id, SCTP_PPID_DCEP, &ack, false, now_ms, send_fn);
                    self.events.push_back(SctpEvent::DataChannelOpen {
                        stream_id,
                        label,
                        channel_type,
                    });
                }
            } else if !data.is_empty() && data[0] == DCEP_TYPE_ACK {
                if !self.dc_open {
                    self.dc_stream_id = stream_id;
                }
                self.dc_open = true;
                self.events.push_back(SctpEvent::DataChannelAck { stream_id });
            }
            return;
        }

        if ppid == SCTP_PPID_STRING || ppid == SCTP_PPID_BINARY {
            self.events.push_back(SctpEvent::DataChannelMessage {
                stream_id,
                ppid,
                data: data.to_vec(),
            });
        } else if ppid == SCTP_PPID_STRING_EMPTY || ppid == SCTP_PPID_BINARY_EMPTY {
            self.events.push_back(SctpEvent::DataChannelMessage {
                stream_id,
                ppid,
                data: Vec::new(),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_ordered_chunk(
        &mut self,
        stream_id: u16,
        stream_seq: u16,
        ppid: u32,
        flags: u8,
        payload: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        let is_u = (flags & SCTP_DATA_FLAG_U) != 0;
        let is_b = (flags & SCTP_DATA_FLAG_B) != 0;
        let is_e = (flags & SCTP_DATA_FLAG_E) != 0;

        if is_b && is_e {
            if !is_u {
                self.advance_in_ssn(stream_id, stream_seq);
            }
            self.dispatch_message(stream_id, ppid, payload, now_ms, send_fn);
            return;
        }

        if is_b {
            self.rx_msg_in_progress = true;
            self.rx_msg_stream_id = stream_id;
            self.rx_msg_stream_seq = stream_seq;
            self.rx_msg_ppid = ppid;
            self.rx_msg_len = 0;
        } else if !self.rx_msg_in_progress
            || stream_id != self.rx_msg_stream_id
            || (!is_u && stream_seq != self.rx_msg_stream_seq)
        {
            self.rx_msg_in_progress = false;
            self.rx_msg_len = 0;
            return;
        }

        if self.rx_msg_len + payload.len() > SCTP_MAX_MSG_SIZE {
            self.rx_msg_in_progress = false;
            self.rx_msg_len = 0;
            return;
        }
        if !payload.is_empty() {
            self.rx_msg_buf[self.rx_msg_len..self.rx_msg_len + payload.len()]
                .copy_from_slice(payload);
            self.rx_msg_len += payload.len();
        }

        if is_e {
            let total = self.rx_msg_len;
            let sid = self.rx_msg_stream_id;
            let sseq = self.rx_msg_stream_seq;
            let mppid = self.rx_msg_ppid;
            self.rx_msg_in_progress = false;
            self.rx_msg_len = 0;
            if !is_u {
                self.advance_in_ssn(sid, sseq);
            }
            let assembled = self.rx_msg_buf[..total].to_vec();
            self.dispatch_message(sid, mppid, &assembled, now_ms, send_fn);
        }
    }

    fn release_stream_ooo(
        &mut self,
        stream_id: u16,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if (stream_id as usize) >= SCTP_MAX_STREAMS || self.rx_msg_in_progress {
            return;
        }
        loop {
            let mut progressed = false;
            for k in 1u32..(SCTP_RX_OOO_SLOTS as u32) {
                let t = self.peer_cum_tsn.wrapping_add(k);
                let slot_i = (t as usize) & SCTP_RX_OOO_MASK;
                let matches = {
                    let s = &self.rx_ooo[slot_i];
                    s.valid
                        && !s.delivered
                        && s.tsn == t
                        && s.stream_id == stream_id
                        && (s.flags & SCTP_DATA_FLAG_U) == 0
                        && (s.flags & SCTP_DATA_FLAG_B) != 0
                        && (s.flags & SCTP_DATA_FLAG_E) != 0
                        && s.stream_seq == self.in_ssn[stream_id as usize]
                };
                if matches {
                    let ppid = self.rx_ooo[slot_i].ppid;
                    let len = self.rx_ooo[slot_i].len as usize;
                    let mut tmp = [0u8; 1200];
                    tmp[..len].copy_from_slice(&self.rx_ooo[slot_i].data[..len]);
                    self.in_ssn[stream_id as usize] =
                        self.in_ssn[stream_id as usize].wrapping_add(1);
                    self.rx_ooo[slot_i].delivered = true;
                    self.rx_ooo[slot_i].len = 0;
                    self.dispatch_message(stream_id, ppid, &tmp[..len], now_ms, send_fn);
                    progressed = true;
                    if self.rx_msg_in_progress {
                        return;
                    }
                }
            }
            if !progressed {
                break;
            }
        }
    }

    fn drain_rx_ooo(
        &mut self,
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        let mut ordered_streams = 0u64;
        loop {
            let next_tsn = self.peer_cum_tsn.wrapping_add(1);
            let slot_i = (next_tsn as usize) & SCTP_RX_OOO_MASK;
            if !self.rx_ooo[slot_i].valid || self.rx_ooo[slot_i].tsn != next_tsn {
                break;
            }
            let was_delivered = self.rx_ooo[slot_i].delivered;
            let sflags = self.rx_ooo[slot_i].flags;
            let sid = self.rx_ooo[slot_i].stream_id;
            let sseq = self.rx_ooo[slot_i].stream_seq;
            let ppid = self.rx_ooo[slot_i].ppid;
            let len = self.rx_ooo[slot_i].len as usize;
            let mut tmp = [0u8; 1200];
            if !was_delivered && len > 0 {
                tmp[..len].copy_from_slice(&self.rx_ooo[slot_i].data[..len]);
            }
            self.rx_ooo[slot_i].valid = false;
            self.rx_ooo[slot_i].delivered = false;
            self.peer_cum_tsn = next_tsn;
            if !was_delivered {
                self.deliver_ordered_chunk(sid, sseq, ppid, sflags, &tmp[..len], now_ms, send_fn);
                if (sflags & SCTP_DATA_FLAG_U) == 0 && (sid as usize) < SCTP_MAX_STREAMS {
                    ordered_streams |= 1u64 << sid;
                }
            }
        }
        if ordered_streams != 0 {
            for sid in 0..(SCTP_MAX_STREAMS as u16) {
                if (ordered_streams & (1u64 << sid)) != 0 {
                    ordered_streams &= !(1u64 << sid);
                    self.release_stream_ooo(sid, now_ms, send_fn);
                }
            }
        }
    }

    fn handle_data(
        &mut self,
        flags: u8,
        body: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if self.state != SctpState::Established || body.len() < 12 {
            return;
        }
        let tsn = rd_be32(&body[0..4]);
        let stream_id = rd_be16(&body[4..6]);
        let stream_seq = rd_be16(&body[6..8]);
        let ppid = rd_be32(&body[8..12]);
        let payload = &body[12..];

        if !self.has_peer_tsn {
            self.peer_cum_tsn = tsn.wrapping_sub(1);
            self.has_peer_tsn = true;
        }

        if tsn_le(tsn, self.peer_cum_tsn) {
            if self.dup_tsn_count < self.dup_tsns.len() {
                self.dup_tsns[self.dup_tsn_count] = tsn;
                self.dup_tsn_count += 1;
            }
            self.send_sack(send_fn);
            return;
        }

        let diff = tsn.wrapping_sub(self.peer_cum_tsn);
        if diff == 1 {
            self.peer_cum_tsn = tsn;
            self.deliver_ordered_chunk(stream_id, stream_seq, ppid, flags, payload, now_ms, send_fn);
            self.drain_rx_ooo(now_ms, send_fn);
            if (flags & SCTP_DATA_FLAG_U) == 0 && (stream_id as usize) < SCTP_MAX_STREAMS {
                self.release_stream_ooo(stream_id, now_ms, send_fn);
            }

            self.rx_unacked_pkts += 1;
            if self.rx_unacked_pkts >= 2 {
                self.send_sack(send_fn);
            } else if !self.sack_pending {
                self.sack_pending = true;
                self.sack_expire_ms = now_ms.saturating_add(20);
            }
        } else if (diff as usize) < SCTP_RX_OOO_SLOTS {
            let slot_i = (tsn as usize) & SCTP_RX_OOO_MASK;
            if self.rx_ooo[slot_i].valid && self.rx_ooo[slot_i].tsn == tsn {
                if self.dup_tsn_count < self.dup_tsns.len() {
                    self.dup_tsns[self.dup_tsn_count] = tsn;
                    self.dup_tsn_count += 1;
                }
            } else if (flags & SCTP_DATA_FLAG_U) != 0
                && (flags & SCTP_DATA_FLAG_B) != 0
                && (flags & SCTP_DATA_FLAG_E) != 0
            {
                // Fast-path A: unordered single-fragment delivered immediately (0 ms HoL).
                self.rx_ooo[slot_i].valid = true;
                self.rx_ooo[slot_i].delivered = true;
                self.rx_ooo[slot_i].tsn = tsn;
                self.rx_ooo[slot_i].len = 0;
                self.dispatch_message(stream_id, ppid, payload, now_ms, send_fn);
            } else if (flags & SCTP_DATA_FLAG_U) == 0
                && (flags & SCTP_DATA_FLAG_B) != 0
                && (flags & SCTP_DATA_FLAG_E) != 0
                && !self.rx_msg_in_progress
                && (stream_id as usize) < SCTP_MAX_STREAMS
                && stream_seq == self.in_ssn[stream_id as usize]
            {
                // Fast-path B: ordered single-fragment on independent stream delivered immediately.
                self.in_ssn[stream_id as usize] = self.in_ssn[stream_id as usize].wrapping_add(1);
                self.rx_ooo[slot_i].valid = true;
                self.rx_ooo[slot_i].delivered = true;
                self.rx_ooo[slot_i].tsn = tsn;
                self.rx_ooo[slot_i].len = 0;
                self.dispatch_message(stream_id, ppid, payload, now_ms, send_fn);
                self.release_stream_ooo(stream_id, now_ms, send_fn);
            } else if payload.len() <= self.rx_ooo[slot_i].data.len() {
                let s = &mut self.rx_ooo[slot_i];
                s.valid = true;
                s.delivered = false;
                s.tsn = tsn;
                s.stream_id = stream_id;
                s.stream_seq = stream_seq;
                s.ppid = ppid;
                s.flags = flags;
                s.len = payload.len() as u16;
                s.data[..payload.len()].copy_from_slice(payload);
            }
            self.send_sack(send_fn);
        } else {
            self.send_sack(send_fn);
        }
    }

    fn handle_forward_tsn(
        &mut self,
        body: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if self.state != SctpState::Established || body.len() < 4 {
            return;
        }
        let new_cum_tsn = rd_be32(&body[0..4]);
        if !self.has_peer_tsn {
            self.peer_cum_tsn = new_cum_tsn;
            self.has_peer_tsn = true;
            self.send_sack(send_fn);
            return;
        }

        if tsn_gt(new_cum_tsn, self.peer_cum_tsn) {
            if self.rx_msg_in_progress {
                self.rx_msg_in_progress = false;
                self.rx_msg_len = 0;
            }
            let gap = new_cum_tsn.wrapping_sub(self.peer_cum_tsn);
            let limit = gap.min((SCTP_RX_OOO_SLOTS - 1) as u32);
            for k in 1..=limit {
                let t = self.peer_cum_tsn.wrapping_add(k);
                let slot_i = (t as usize) & SCTP_RX_OOO_MASK;
                if self.rx_ooo[slot_i].valid && self.rx_ooo[slot_i].tsn == t {
                    let was_delivered = self.rx_ooo[slot_i].delivered;
                    let sid = self.rx_ooo[slot_i].stream_id;
                    let sseq = self.rx_ooo[slot_i].stream_seq;
                    let ppid = self.rx_ooo[slot_i].ppid;
                    let flags = self.rx_ooo[slot_i].flags;
                    let len = self.rx_ooo[slot_i].len as usize;
                    let mut tmp = [0u8; 1200];
                    if !was_delivered && len > 0 {
                        tmp[..len].copy_from_slice(&self.rx_ooo[slot_i].data[..len]);
                    }
                    self.rx_ooo[slot_i].valid = false;
                    self.rx_ooo[slot_i].delivered = false;
                    if !was_delivered {
                        self.deliver_ordered_chunk(
                            sid,
                            sseq,
                            ppid,
                            flags,
                            &tmp[..len],
                            now_ms,
                            send_fn,
                        );
                    }
                } else {
                    self.rx_msg_in_progress = false;
                    self.rx_msg_len = 0;
                }
            }
            if gap >= SCTP_RX_OOO_SLOTS as u32 {
                self.rx_msg_in_progress = false;
                self.rx_msg_len = 0;
            }
            self.peer_cum_tsn = new_cum_tsn;

            let mut off = 4usize;
            while off + 4 <= body.len() {
                let sid = rd_be16(&body[off..off + 2]);
                let sseq = rd_be16(&body[off + 2..off + 4]);
                self.advance_in_ssn(sid, sseq);
                off += 4;
            }

            self.drain_rx_ooo(now_ms, send_fn);
        }

        self.send_sack(send_fn);
    }

    fn handle_sack(
        &mut self,
        body: &[u8],
        now_ms: u64,
        send_fn: &mut impl FnMut(&[u8]) -> SctpSendResult,
    ) {
        if self.state != SctpState::Established || body.len() < 12 {
            return;
        }
        let cum_tsn = rd_be32(&body[0..4]);
        let a_rwnd = rd_be32(&body[4..8]);
        let num_gaps = rd_be16(&body[8..10]) as usize;
        if 12 + num_gaps * 4 > body.len() {
            return;
        }

        if self.tx_tail != self.tx_next_send {
            let last_cum_acked =
                self.tx_chunks[(self.tx_tail as usize) & SCTP_TX_MASK].tsn.wrapping_sub(1);
            if tsn_lt(cum_tsn, last_cum_acked) {
                return;
            }
        }

        self.peer_a_rwnd = a_rwnd;

        let mut newly_acked_bytes = 0u32;
        let mut cum_advanced = false;
        while self.tx_tail != self.tx_next_send {
            let slot_i = (self.tx_tail as usize) & SCTP_TX_MASK;
            let c = &self.tx_chunks[slot_i];
            if !tsn_le(c.tsn, cum_tsn) {
                break;
            }
            if c.sent && c.sacked == 0 {
                self.flight_bytes = self.flight_bytes.saturating_sub(c.len as u32);
                newly_acked_bytes = newly_acked_bytes.saturating_add(c.len as u32);
            }
            self.tx_tail = self.tx_tail.wrapping_add(1);
            cum_advanced = true;
        }

        // RFC 9260 §6.2: mark previously gap-acked slots as pending re-confirmation (2).
        let mut idx = self.tx_tail;
        while idx != self.tx_next_send {
            let c = &mut self.tx_chunks[(idx as usize) & SCTP_TX_MASK];
            if c.sacked == 1 {
                c.sacked = 2;
            }
            idx = idx.wrapping_add(1);
        }

        let mut highest_gap_tsn = cum_tsn;
        for g in 0..num_gaps {
            let gstart = rd_be16(&body[12 + g * 4..14 + g * 4]);
            let gend = rd_be16(&body[14 + g * 4..16 + g * 4]);
            if gstart == 0 || gend < gstart {
                continue;
            }
            let lo = cum_tsn.wrapping_add(gstart as u32);
            let hi = cum_tsn.wrapping_add(gend as u32);
            if tsn_lt(highest_gap_tsn, hi) {
                highest_gap_tsn = hi;
            }
            let mut idx = self.tx_tail;
            while idx != self.tx_next_send {
                let c = &mut self.tx_chunks[(idx as usize) & SCTP_TX_MASK];
                if tsn_le(lo, c.tsn) && tsn_le(c.tsn, hi) {
                    if c.sacked == 0 {
                        self.flight_bytes = self.flight_bytes.saturating_sub(c.len as u32);
                        newly_acked_bytes = newly_acked_bytes.saturating_add(c.len as u32);
                    }
                    c.sacked = 1;
                }
                idx = idx.wrapping_add(1);
            }
        }

        // Slots still at sacked == 2 were reneged by peer: clear sacked & restore flight_bytes.
        let mut reneged = false;
        let mut idx = self.tx_tail;
        while idx != self.tx_next_send {
            let c = &mut self.tx_chunks[(idx as usize) & SCTP_TX_MASK];
            if c.sacked == 2 {
                c.sacked = 0;
                self.flight_bytes = self.flight_bytes.saturating_add(c.len as u32);
                reneged = true;
            }
            idx = idx.wrapping_add(1);
        }
        if reneged && !self.t3_active && self.tx_tail != self.tx_next_send {
            self.t3_active = true;
            self.t3_expire_ms = now_ms.saturating_add(self.rto_ms);
        }

        if num_gaps > 0 {
            self.advance_pr_sctp_tail(send_fn);
            let mut fast_rtx_budget = 8usize;
            let mut idx = self.tx_tail;
            while idx != self.tx_next_send && fast_rtx_budget > 0 {
                let slot_i = (idx as usize) & SCTP_TX_MASK;
                let should_rtx = {
                    let c = &mut self.tx_chunks[slot_i];
                    if c.sacked == 0
                        && !c.unordered_unreliable
                        && tsn_lt(c.tsn, highest_gap_tsn)
                    {
                        c.miss_indications = c.miss_indications.saturating_add(1);
                        c.miss_indications == 3
                    } else {
                        false
                    }
                };
                if should_rtx {
                    let _ = self.send_data_chunk_at(slot_i, send_fn);
                    self.tx_chunks[slot_i].send_ms = now_ms;
                    fast_rtx_budget -= 1;
                }
                idx = idx.wrapping_add(1);
            }
        }

        if newly_acked_bytes > 0 {
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(newly_acked_bytes);
            } else {
                self.cwnd = self.cwnd.saturating_add(SCTP_MAX_CHUNK_PAYLOAD as u32);
            }
            if self.cwnd > SCTP_DEFAULT_RWND {
                self.cwnd = SCTP_DEFAULT_RWND;
            }
        }

        if self.tx_tail == self.tx_next_send {
            self.t3_active = false;
            self.rto_ms = 200;
        } else if cum_advanced {
            self.rto_ms = 200;
            self.t3_active = true;
            self.t3_expire_ms = now_ms.saturating_add(self.rto_ms);
        }

        self.drain_user_queue(now_ms, send_fn);
        self.flush_tx(now_ms, send_fn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct WireQueue {
        pkts: VecDeque<Vec<u8>>,
        drop_every_n: usize,
        tx_counter: usize,
        dropped_count: usize,
        want_write_count: usize,
    }

    impl WireQueue {
        fn send(&mut self, pkt: &[u8]) -> SctpSendResult {
            if self.want_write_count > 0 {
                self.want_write_count -= 1;
                return SctpSendResult::WantWrite;
            }
            self.tx_counter += 1;
            if self.drop_every_n > 0 && (self.tx_counter % self.drop_every_n) == 0 {
                self.dropped_count += 1;
                return SctpSendResult::Sent(pkt.len());
            }
            self.pkts.push_back(pkt.to_vec());
            SctpSendResult::Sent(pkt.len())
        }
    }

    fn build_raw_sctp_pkt(vtag: u32, chunk: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 12 + chunk.len()];
        wr_be16(&mut out[0..2], 5000);
        wr_be16(&mut out[2..4], 5000);
        wr_be32(&mut out[4..8], vtag);
        out[12..].copy_from_slice(chunk);
        let crc = crc32c(&out);
        wr_le32(&mut out[8..12], crc);
        out
    }

    fn build_data_pkt(
        vtag: u32,
        tsn: u32,
        stream_id: u16,
        stream_seq: u16,
        ppid: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let clen = 16 + payload.len();
        let padded = (clen + 3) & !3;
        let mut chunk = vec![0u8; padded];
        chunk[0] = SCTP_CHUNK_DATA;
        chunk[1] = flags;
        wr_be16(&mut chunk[2..4], clen as u16);
        wr_be32(&mut chunk[4..8], tsn);
        wr_be16(&mut chunk[8..10], stream_id);
        wr_be16(&mut chunk[10..12], stream_seq);
        wr_be32(&mut chunk[12..16], ppid);
        chunk[16..16 + payload.len()].copy_from_slice(payload);
        build_raw_sctp_pkt(vtag, &chunk)
    }

    fn build_sack_pkt(
        vtag: u32,
        cum_tsn: u32,
        a_rwnd: u32,
        gaps: &[(u16, u16)],
    ) -> Vec<u8> {
        let clen = 16 + gaps.len() * 4;
        let mut chunk = vec![0u8; clen];
        chunk[0] = SCTP_CHUNK_SACK;
        wr_be16(&mut chunk[2..4], clen as u16);
        wr_be32(&mut chunk[4..8], cum_tsn);
        wr_be32(&mut chunk[8..12], a_rwnd);
        wr_be16(&mut chunk[12..14], gaps.len() as u16);
        for (i, &(gs, ge)) in gaps.iter().enumerate() {
            wr_be16(&mut chunk[16 + i * 4..18 + i * 4], gs);
            wr_be16(&mut chunk[18 + i * 4..20 + i * 4], ge);
        }
        build_raw_sctp_pkt(vtag, &chunk)
    }

    fn build_forward_tsn_pkt(vtag: u32, new_cum_tsn: u32, streams: &[(u16, u16)]) -> Vec<u8> {
        let clen = 8 + streams.len() * 4;
        let mut chunk = vec![0u8; clen];
        chunk[0] = SCTP_CHUNK_FORWARD_TSN;
        wr_be16(&mut chunk[2..4], clen as u16);
        wr_be32(&mut chunk[4..8], new_cum_tsn);
        for (i, &(sid, sseq)) in streams.iter().enumerate() {
            wr_be16(&mut chunk[8 + i * 4..10 + i * 4], sid);
            wr_be16(&mut chunk[10 + i * 4..12 + i * 4], sseq);
        }
        build_raw_sctp_pkt(vtag, &chunk)
    }

    fn handshake_synthetic_peer(
        server: &mut SctpEndpoint,
        s_to_c: &mut WireQueue,
        peer_vtag: u32,
        peer_init_tsn: u32,
        now_ms: u64,
        complete: bool,
    ) -> (u32, [u8; 48]) {
        let mut init_chunk = [0u8; 20];
        init_chunk[0] = SCTP_CHUNK_INIT;
        wr_be16(&mut init_chunk[2..4], 20);
        wr_be32(&mut init_chunk[4..8], peer_vtag);
        wr_be32(&mut init_chunk[8..12], 262_144);
        wr_be16(&mut init_chunk[12..14], 64);
        wr_be16(&mut init_chunk[14..16], 64);
        wr_be32(&mut init_chunk[16..20], peer_init_tsn);

        let pkt = build_raw_sctp_pkt(0, &init_chunk);
        server
            .feed_packet(&pkt, now_ms, &mut |p| s_to_c.send(p))
            .unwrap();
        let ack = s_to_c.pkts.pop_front().unwrap();
        assert_eq!(ack[12], SCTP_CHUNK_INIT_ACK);
        let srv_vtag = rd_be32(&ack[16..20]);
        let mut cookie = [0u8; 48];
        cookie.copy_from_slice(&ack[36..84]);

        if complete {
            let mut ce = [0u8; 52];
            ce[0] = SCTP_CHUNK_COOKIE_ECHO;
            wr_be16(&mut ce[2..4], 52);
            ce[4..52].copy_from_slice(&cookie);
            let cepkt = build_raw_sctp_pkt(srv_vtag, &ce);
            server
                .feed_packet(&cepkt, now_ms + 5, &mut |p| s_to_c.send(p))
                .unwrap();
            assert!(server.is_established());
            s_to_c.pkts.clear();
        }
        (srv_vtag, cookie)
    }

    fn pump_wires(
        a: &mut SctpEndpoint,
        a_to_b: &mut WireQueue,
        b: &mut SctpEndpoint,
        b_to_a: &mut WireQueue,
        now_ms: &mut u64,
        steps: usize,
    ) {
        for _ in 0..steps {
            let mut progressed = false;
            while let Some(p) = a_to_b.pkts.pop_front() {
                b.feed_packet(&p, *now_ms, &mut |out| b_to_a.send(out))
                    .unwrap();
                progressed = true;
            }
            while let Some(p) = b_to_a.pkts.pop_front() {
                a.feed_packet(&p, *now_ms, &mut |out| a_to_b.send(out))
                    .unwrap();
                progressed = true;
            }
            if !progressed {
                *now_ms += 25;
            }
            a.tick(*now_ms, &mut |out| a_to_b.send(out));
            b.tick(*now_ms, &mut |out| b_to_a.send(out));
        }
    }

    #[test]
    fn test_crc32c_and_malformed_packets() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);

        let mut srv = SctpEndpoint::new(SctpConfig::default());
        let mut q = WireQueue::default();
        assert_eq!(
            srv.feed_packet(&[0u8; 8], 1000, &mut |p| q.send(p)),
            Err(SctpError::PacketTooShort)
        );

        let mut bad_crc = [0u8; 32];
        bad_crc[12] = 1;
        bad_crc[15] = 20;
        assert_eq!(
            srv.feed_packet(&bad_crc, 1000, &mut |p| q.send(p)),
            Err(SctpError::BadChecksum)
        );

        let mut trunc = [0u8; 16];
        trunc[12] = 1;
        trunc[15] = 2;
        let c = crc32c(&trunc);
        wr_le32(&mut trunc[8..12], c);
        assert_eq!(
            srv.feed_packet(&trunc, 1000, &mut |p| q.send(p)),
            Err(SctpError::MalformedChunk)
        );
    }

    #[test]
    fn test_handshake_dcep_80k_and_loss_recovery() {
        let mut cli = SctpEndpoint::new(SctpConfig {
            is_client: true,
            ..Default::default()
        });
        let mut srv = SctpEndpoint::new(SctpConfig {
            is_client: false,
            ..Default::default()
        });
        let mut c2s = WireQueue::default();
        let mut s2c = WireQueue::default();
        let mut now_ms = 1000u64;

        cli.start(now_ms, &mut |p| c2s.send(p));
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        assert!(cli.is_established());
        assert!(srv.is_established());

        cli.open_input_channel(0, now_ms, &mut |p| c2s.send(p))
            .unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        assert!(srv.is_dc_open());
        assert!(cli.is_dc_open());
        let srv_ev = srv.drain_events();
        assert!(srv_ev
            .iter()
            .any(|e| matches!(e, SctpEvent::DataChannelOpen { label, .. } if label == "input")));
        cli.drain_events();

        // Small bidirectional + empty string
        let msg = b"{\"type\":\"mouse-move\",\"x\":100}";
        cli.enqueue_text(msg).unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        let evs = srv.drain_events();
        assert!(evs
            .iter()
            .any(|e| matches!(e, SctpEvent::DataChannelMessage { data, .. } if data == msg)));

        srv.enqueue_text(b"").unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        let cevs = cli.drain_events();
        assert!(cevs
            .iter()
            .any(|e| matches!(e, SctpEvent::DataChannelMessage { data, .. } if data.is_empty())));

        // 80 KiB fragmented message + ORDER_SENTINEL under ~14% packet loss
        let big: Vec<u8> = (0..81_920).map(|i| b'A' + (i % 26) as u8).collect();
        s2c.drop_every_n = 7;
        srv.enqueue_text(&big).unwrap();
        srv.enqueue_text(b"ORDER_SENTINEL").unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 220);
        assert!(s2c.dropped_count >= 5);
        let msgs: Vec<Vec<u8>> = cli
            .drain_events()
            .into_iter()
            .filter_map(|e| match e {
                SctpEvent::DataChannelMessage { data, .. } => Some(data),
                _ => None,
            })
            .collect();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0], big);
        assert_eq!(msgs[1], b"ORDER_SENTINEL");

        // Peer max-message-size enforcement
        srv.set_peer_max_message_size(1024);
        assert_eq!(
            srv.enqueue_text(&vec![b'A'; 1025]),
            Err(SctpError::MessageTooLarge)
        );
    }

    #[test]
    fn test_cookie_security_tsn_wrap_pmtu_and_reneging() {
        // Adversarial cookie checks
        let mut srv = SctpEndpoint::new(SctpConfig::default());
        let mut q = WireQueue::default();
        let t0 = 100_000u64;
        let (srv_vtag, cookie) =
            handshake_synthetic_peer(&mut srv, &mut q, 0x1234_5678, 1000, t0, false);

        let mut ce = [0u8; 52];
        ce[0] = SCTP_CHUNK_COOKIE_ECHO;
        wr_be16(&mut ce[2..4], 52);
        ce[4..52].copy_from_slice(&cookie);

        // Wrong vtag
        let p1 = build_raw_sctp_pkt(srv_vtag ^ 1, &ce);
        assert_eq!(
            srv.feed_packet(&p1, t0 + 10, &mut |p| q.send(p)),
            Err(SctpError::ProtocolViolation)
        );
        // Tampered HMAC
        let mut ce_bad = ce;
        ce_bad[44] ^= 0x80;
        let p2 = build_raw_sctp_pkt(srv_vtag, &ce_bad);
        assert_eq!(
            srv.feed_packet(&p2, t0 + 10, &mut |p| q.send(p)),
            Err(SctpError::ProtocolViolation)
        );
        // Expired > 60s
        let p3 = build_raw_sctp_pkt(srv_vtag, &ce);
        assert_eq!(
            srv.feed_packet(&p3, t0 + 60_001, &mut |p| q.send(p)),
            Err(SctpError::ProtocolViolation)
        );
        // Valid at 59999ms
        assert!(srv.feed_packet(&p3, t0 + 59_999, &mut |p| q.send(p)).is_ok());
        assert!(srv.is_established());

        // TSN wraparound 0xFFFFFFFE..0x00000002 + PMTU probe drop
        let mut srv2 = SctpEndpoint::new(SctpConfig::default());
        let mut q2 = WireQueue::default();
        let (v2, _) = handshake_synthetic_peer(&mut srv2, &mut q2, 0xCAFE_BABE, 0xFFFF_FFFE, 5000, true);
        let tsns = [0xFFFF_FFFE, 0xFFFF_FFFF, 0, 1, 2];
        let names = [b"M0", b"M1", b"M2", b"M3", b"M4"];
        for &k in &[1usize, 3, 4, 0, 2] {
            let p = build_data_pkt(v2, tsns[k], 0, k as u16, 51, 0x03, names[k]);
            srv2.feed_packet(&p, 5000, &mut |o| q2.send(o)).unwrap();
        }
        let got: Vec<Vec<u8>> = srv2
            .drain_events()
            .into_iter()
            .filter_map(|e| match e {
                SctpEvent::DataChannelMessage { data, .. } => Some(data),
                _ => None,
            })
            .collect();
        assert_eq!(got, vec![b"M0", b"M1", b"M2", b"M3", b"M4"]);

        // Oversized 1200-byte PMTU HEARTBEAT silently dropped
        q2.pkts.clear();
        let mut pmtu_hb = vec![0x41u8; 1188];
        pmtu_hb[0] = SCTP_CHUNK_HEARTBEAT;
        pmtu_hb[1] = 0;
        wr_be16(&mut pmtu_hb[2..4], 1188);
        let hbpkt = build_raw_sctp_pkt(v2, &pmtu_hb);
        assert_eq!(hbpkt.len(), 1200);
        srv2.feed_packet(&hbpkt, 5000, &mut |o| q2.send(o)).unwrap();
        assert!(q2.pkts.is_empty());

        // Withdrawn SACK gap-ack retransmission on T3 RTO
        let mut srv3 = SctpEndpoint::new(SctpConfig::default());
        let mut q3 = WireQueue::default();
        let (v3, _) = handshake_synthetic_peer(&mut srv3, &mut q3, 0x1122_3344, 100, 10_000, true);
        srv3.send_message(0, 51, &vec![b'X'; 2560], 10_000, &mut |o| q3.send(o))
            .unwrap();
        assert_eq!(q3.pkts.len(), 3);
        let tsn0 = rd_be32(&q3.pkts[0][16..20]);
        let tsn1 = rd_be32(&q3.pkts[1][16..20]);
        let tsn2 = rd_be32(&q3.pkts[2][16..20]);
        q3.pkts.clear();
        let s1 = build_sack_pkt(v3, tsn0, 262_144, &[(2, 2)]);
        srv3.feed_packet(&s1, 10_010, &mut |o| q3.send(o)).unwrap();
        let s2 = build_sack_pkt(v3, tsn0, 262_144, &[]);
        srv3.feed_packet(&s2, 10_020, &mut |o| q3.send(o)).unwrap();
        q3.pkts.clear();
        srv3.tick(10_250, &mut |o| q3.send(o));
        assert_eq!(q3.pkts.len(), 2);
        assert_eq!(rd_be32(&q3.pkts[0][16..20]), tsn1);
        assert_eq!(rd_be32(&q3.pkts[1][16..20]), tsn2);
    }

    #[test]
    fn test_want_write_retry_and_zero_rwnd_probe() {
        // DTLS WANT_WRITE retry without waiting for RTO
        let mut cli = SctpEndpoint::new(SctpConfig {
            is_client: true,
            ..Default::default()
        });
        let mut srv = SctpEndpoint::new(SctpConfig::default());
        let mut c2s = WireQueue::default();
        let mut s2c = WireQueue::default();
        let mut now_ms = 2000u64;
        cli.start(now_ms, &mut |p| c2s.send(p));
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        cli.open_input_channel(0, now_ms, &mut |p| c2s.send(p))
            .unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        cli.drain_events();

        s2c.pkts.clear();
        s2c.want_write_count = 4;
        srv.enqueue_text(b"WANT_WRITE_RETRY_PAYLOAD").unwrap();
        for _ in 0..3 {
            srv.tick(now_ms, &mut |p| s2c.send(p));
            assert!(s2c.pkts.is_empty());
        }
        srv.tick(now_ms, &mut |p| s2c.send(p));
        assert_eq!(s2c.pkts.len(), 1);

        // Zero-rwnd probe
        let mut srv2 = SctpEndpoint::new(SctpConfig::default());
        let mut q2 = WireQueue::default();
        let (v2, _) = handshake_synthetic_peer(&mut srv2, &mut q2, 0x5566_7788, 200, 20_000, true);
        srv2.send_message(0, 51, b"probe-setup", 20_000, &mut |p| q2.send(p))
            .unwrap();
        let tsn0 = rd_be32(&q2.pkts.pop_front().unwrap()[16..20]);
        let sack_zero = build_sack_pkt(v2, tsn0, 0, &[]);
        srv2.feed_packet(&sack_zero, 20_010, &mut |p| q2.send(p))
            .unwrap();
        srv2.send_message(0, 51, &vec![b'Z'; 5000], 20_020, &mut |p| q2.send(p))
            .unwrap();
        assert_eq!(q2.pkts.len(), 1);
        srv2.tick(20_050, &mut |p| q2.send(p));
        assert_eq!(q2.pkts.len(), 1);
        let probe_tsn = rd_be32(&q2.pkts.pop_front().unwrap()[16..20]);
        let sack_open = build_sack_pkt(v2, probe_tsn, 65_536, &[]);
        srv2.feed_packet(&sack_open, 20_060, &mut |p| q2.send(p))
            .unwrap();
        assert_eq!(q2.pkts.len(), 4);
    }

    #[test]
    fn test_pr_sctp_zero_hol_mouse_and_forward_tsn() {
        // Mouse channel must not steal default outbound stream from input channel
        let mut cli = SctpEndpoint::new(SctpConfig {
            is_client: true,
            ..Default::default()
        });
        let mut srv = SctpEndpoint::new(SctpConfig::default());
        let mut c2s = WireQueue::default();
        let mut s2c = WireQueue::default();
        let mut now_ms = 30_000u64;

        cli.start(now_ms, &mut |p| c2s.send(p));
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        cli.open_mouse_channel(2, now_ms, &mut |p| c2s.send(p))
            .unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        assert!(!srv.is_dc_open());
        assert_eq!(srv.enqueue_text(b"early"), Err(SctpError::DataChannelNotOpen));

        cli.open_input_channel(0, now_ms, &mut |p| c2s.send(p))
            .unwrap();
        pump_wires(&mut cli, &mut c2s, &mut srv, &mut s2c, &mut now_ms, 10);
        assert!(srv.is_dc_open());
        assert_eq!(srv.default_dc_stream_id(), 0);

        // Zero-HoL Fast-path A (unordered mouse) & Fast-path B (independent stream) & FORWARD-TSN
        let mut s = SctpEndpoint::new(SctpConfig::default());
        let mut q = WireQueue::default();
        let base_tsn = 500u32;
        let (vtag, _) = handshake_synthetic_peer(&mut s, &mut q, 0xABCD_1234, base_tsn, now_ms, true);
        s.drain_events();

        // TSN 500 missing; TSN 501 unordered mouse arrives -> delivered immediately (0 ms HoL)
        let p501 = build_data_pkt(vtag, base_tsn + 1, 2, 0, 51, 0x07, b"MOVE_1");
        s.feed_packet(&p501, now_ms, &mut |o| q.send(o)).unwrap();
        assert!(matches!(
            s.poll_event(),
            Some(SctpEvent::DataChannelMessage { ref data, .. }) if data == b"MOVE_1"
        ));
        // Duplicate TSN 501 ignored
        s.feed_packet(&p501, now_ms, &mut |o| q.send(o)).unwrap();
        assert!(s.poll_event().is_none());

        // TSN 502 ordered stream 0 SSN 0 arrives while TSN 500 missing -> delivered immediately
        let p502 = build_data_pkt(vtag, base_tsn + 2, 0, 0, 51, 0x03, b"CLICK_0");
        s.feed_packet(&p502, now_ms, &mut |o| q.send(o)).unwrap();
        assert!(matches!(
            s.poll_event(),
            Some(SctpEvent::DataChannelMessage { ref data, .. }) if data == b"CLICK_0"
        ));

        // TSN 504 ordered stream 0 SSN 2 buffered (SSN 1 at TSN 503 missing)
        let p504 = build_data_pkt(vtag, base_tsn + 4, 0, 2, 51, 0x03, b"CLICK_2");
        s.feed_packet(&p504, now_ms, &mut |o| q.send(o)).unwrap();
        assert!(s.poll_event().is_none());

        // Late TSN 500 arrives -> delivers MOVE_0 only, no duplicate of 501 or 502
        let p500 = build_data_pkt(vtag, base_tsn, 2, 0, 51, 0x07, b"MOVE_0");
        s.feed_packet(&p500, now_ms, &mut |o| q.send(o)).unwrap();
        assert!(matches!(
            s.poll_event(),
            Some(SctpEvent::DataChannelMessage { ref data, .. }) if data == b"MOVE_0"
        ));
        assert!(s.poll_event().is_none());

        // FORWARD-TSN skips TSN 503 (stream 0, SSN 1) -> drains buffered TSN 504 ("CLICK_2")
        q.pkts.clear();
        let ftsn = build_forward_tsn_pkt(vtag, base_tsn + 3, &[(0, 1)]);
        s.feed_packet(&ftsn, now_ms, &mut |o| q.send(o)).unwrap();
        assert!(matches!(
            s.poll_event(),
            Some(SctpEvent::DataChannelMessage { ref data, .. }) if data == b"CLICK_2"
        ));
        let sack = q.pkts.pop_front().unwrap();
        assert_eq!(sack[12], SCTP_CHUNK_SACK);
        assert_eq!(rd_be32(&sack[16..20]), base_tsn + 4);
    }
}
