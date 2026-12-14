//! Pure-Rust RTP/RTCP media data-plane for TailRTC.
//!
//! Provides zero-allocation TX slab and priority audio rings, RFC 8285 1-byte
//! header extensions (`playout-delay` and `transport-wide-cc`), H.264 (RFC 6184),
//! H.265/HEVC (RFC 7798), Opus, and generic frame packetizers/depacketizers,
//! RFC 4588 RTX history/wrapping, NACK/TWCC receiver feedback generators, and
//! compound RTCP builders/parsers.

use std::fmt;

pub const RTP_HDR_LEN: usize = 12;
pub const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

pub const SLAB_SLOTS: usize = 1024;
pub const SLAB_MASK: usize = SLAB_SLOTS - 1;
pub const SLAB_SLOT_SIZE: usize = 1500;
pub const SRTP_HEADROOM: usize = 32;

pub const AUDIO_RING_SLOTS: usize = 64;
pub const AUDIO_RING_MASK: usize = AUDIO_RING_SLOTS - 1;
pub const AUDIO_SLOT_MAX: usize = 512;

pub const HISTORY_SLOTS: usize = 2048;
pub const HISTORY_MASK: usize = HISTORY_SLOTS - 1;

pub const MAX_NACK_SEQS: usize = 256;
pub const RTX_MAX_AGE_MS: u64 = 2000;
pub const RTX_COOLDOWN_MS: u64 = 20;
pub const RTX_MAX_PER_NACK: usize = 24;
pub const RTCP_SR_INTERVAL_MS: u64 = 500;

pub const DEFAULT_GENERIC_PT: u8 = 98;
pub const GENERIC_FLAG_START: u8 = 0x80;
pub const GENERIC_FLAG_END: u8 = 0x40;
pub const GENERIC_FLAG_KEYFRAME: u8 = 0x20;
pub const GENERIC_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtpError {
    InvalidInput,
    BufferTooSmall,
    SlabFull,
    AudioRingFull,
    PayloadTooLarge,
    MalformedPacket,
}

impl fmt::Display for RtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => write!(f, "invalid RTP/RTCP input"),
            Self::BufferTooSmall => write!(f, "output buffer too small"),
            Self::SlabFull => write!(f, "video TX slab ring full"),
            Self::AudioRingFull => write!(f, "audio TX ring full"),
            Self::PayloadTooLarge => write!(f, "payload exceeds slot limit"),
            Self::MalformedPacket => write!(f, "malformed RTP/RTCP packet"),
        }
    }
}

impl std::error::Error for RtpError {}

#[inline]
fn rd_be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

#[inline]
fn rd_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn wr_be16(p: &mut [u8], v: u16) {
    let b = v.to_be_bytes();
    p[0] = b[0];
    p[1] = b[1];
}

#[inline]
fn wr_be32(p: &mut [u8], v: u32) {
    let b = v.to_be_bytes();
    p[0] = b[0];
    p[1] = b[1];
    p[2] = b[2];
    p[3] = b[3];
}

/// 4-byte-aligned video TX slab slot for zero-alloc RTP packetization and in-place SRTP protection.
#[repr(C, align(4))]
#[derive(Clone)]
pub struct SlabSlot {
    pub data: [u8; SLAB_SLOT_SIZE],
    pub len: u16,
    pub hdr_len: u8,
    pub twcc_offset: u8,
    pub enqueue_ms: u64,
}

impl SlabSlot {
    fn new() -> Self {
        Self {
            data: [0u8; SLAB_SLOT_SIZE],
            len: 0,
            hdr_len: 0,
            twcc_offset: 0,
            enqueue_ms: 0,
        }
    }
}

/// 1024-slot zero-allocation ring buffer for outbound video RTP packets.
pub struct VideoTxSlab {
    slots: Box<[SlabSlot]>,
    head: u32,
    tail: u32,
    drops: u64,
}

impl Default for VideoTxSlab {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoTxSlab {
    pub fn new() -> Self {
        let slots = vec![SlabSlot::new(); SLAB_SLOTS].into_boxed_slice();
        Self {
            slots,
            head: 0,
            tail: 0,
            drops: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.head.wrapping_sub(self.tail) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    pub fn drops(&self) -> u64 {
        self.drops
    }

    pub fn add_drops(&mut self, n: u64) {
        self.drops = self.drops.saturating_add(n);
    }

    /// Acquires the next writable slot buffer and index, reserving 32B SRTP headroom.
    pub fn acquire_write(&mut self) -> Option<(u32, &mut [u8])> {
        if self.head.wrapping_sub(self.tail) as usize >= SLAB_SLOTS {
            self.drops = self.drops.saturating_add(1);
            return None;
        }
        let idx = self.head;
        let slot = &mut self.slots[(idx as usize) & SLAB_MASK];
        Some((idx, &mut slot.data[..SLAB_SLOT_SIZE - SRTP_HEADROOM]))
    }

    /// Commits a written packet into the ring with metadata.
    pub fn commit_write_ex(
        &mut self,
        idx: u32,
        len: u16,
        hdr_len: u8,
        twcc_offset: u8,
        enqueue_ms: u64,
    ) {
        let slot = &mut self.slots[(idx as usize) & SLAB_MASK];
        slot.len = len;
        slot.hdr_len = hdr_len;
        slot.twcc_offset = twcc_offset;
        slot.enqueue_ms = enqueue_ms;
        self.head = idx.wrapping_add(1);
    }

    pub fn commit_write(&mut self, idx: u32, len: u16, enqueue_ms: u64) {
        self.commit_write_ex(idx, len, 0, 0, enqueue_ms);
    }

    pub fn peek_slot(&self) -> Option<(u32, &SlabSlot)> {
        if self.tail == self.head {
            return None;
        }
        let idx = self.tail;
        Some((idx, &self.slots[(idx as usize) & SLAB_MASK]))
    }

    pub fn peek_slot_mut(&mut self) -> Option<(u32, &mut SlabSlot)> {
        if self.tail == self.head {
            return None;
        }
        let idx = self.tail;
        Some((idx, &mut self.slots[(idx as usize) & SLAB_MASK]))
    }

    pub fn release_read(&mut self, idx: u32) {
        self.tail = idx.wrapping_add(1);
    }

    /// Drops all queued slots and returns the number dropped.
    pub fn flush(&mut self) -> u64 {
        let n = self.head.wrapping_sub(self.tail) as u64;
        self.tail = self.head;
        n
    }
}

/// Priority audio slot (512B, 4-byte aligned).
#[repr(C, align(4))]
#[derive(Clone)]
pub struct AudioSlot {
    pub data: [u8; AUDIO_SLOT_MAX],
    pub len: u16,
    pub rtp_ts: u32,
}

impl AudioSlot {
    fn new() -> Self {
        Self {
            data: [0u8; AUDIO_SLOT_MAX],
            len: 0,
            rtp_ts: 0,
        }
    }
}

/// 64-slot priority ring for outbound Opus audio packets (bypasses video pacer).
pub struct AudioTxRing {
    slots: Box<[AudioSlot]>,
    head: u32,
    tail: u32,
}

impl Default for AudioTxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioTxRing {
    pub fn new() -> Self {
        Self {
            slots: vec![AudioSlot::new(); AUDIO_RING_SLOTS].into_boxed_slice(),
            head: 0,
            tail: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.head.wrapping_sub(self.tail) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    pub fn push(&mut self, opus_data: &[u8], rtp_ts_48khz: u32) -> Result<(), RtpError> {
        if opus_data.is_empty() || opus_data.len() > AUDIO_SLOT_MAX - SRTP_HEADROOM {
            return Err(RtpError::PayloadTooLarge);
        }
        if self.head.wrapping_sub(self.tail) as usize >= AUDIO_RING_SLOTS {
            return Err(RtpError::AudioRingFull);
        }
        let slot = &mut self.slots[(self.head as usize) & AUDIO_RING_MASK];
        slot.data[..opus_data.len()].copy_from_slice(opus_data);
        slot.len = opus_data.len() as u16;
        slot.rtp_ts = rtp_ts_48khz;
        self.head = self.head.wrapping_add(1);
        Ok(())
    }

    pub fn peek(&self) -> Option<&AudioSlot> {
        if self.tail == self.head {
            return None;
        }
        Some(&self.slots[(self.tail as usize) & AUDIO_RING_MASK])
    }

    pub fn release(&mut self) {
        if self.tail != self.head {
            self.tail = self.tail.wrapping_add(1);
        }
    }

    pub fn clear(&mut self) {
        self.tail = self.head;
    }
}

/// Sink abstraction allowing packetizers to write directly into a `VideoTxSlab` or custom buffer.
pub trait RtpPacketSink {
    fn write_packet(
        &mut self,
        pkt_len: usize,
        hdr_len: u8,
        twcc_offset: u8,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), RtpError>;
}

/// Adapter binding a `VideoTxSlab` with an enqueue timestamp.
pub struct SlabSink<'a> {
    pub slab: &'a mut VideoTxSlab,
    pub enqueue_ms: u64,
    pub packets_added: usize,
}

impl<'a> SlabSink<'a> {
    pub fn new(slab: &'a mut VideoTxSlab, enqueue_ms: u64) -> Self {
        Self {
            slab,
            enqueue_ms,
            packets_added: 0,
        }
    }
}

impl RtpPacketSink for SlabSink<'_> {
    fn write_packet(
        &mut self,
        pkt_len: usize,
        hdr_len: u8,
        twcc_offset: u8,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), RtpError> {
        if pkt_len == 0 || pkt_len > SLAB_SLOT_SIZE - SRTP_HEADROOM {
            return Err(RtpError::PayloadTooLarge);
        }
        let (idx, buf) = self.slab.acquire_write().ok_or(RtpError::SlabFull)?;
        if buf.len() < pkt_len {
            return Err(RtpError::BufferTooSmall);
        }
        fill(&mut buf[..pkt_len]);
        self.slab
            .commit_write_ex(idx, pkt_len as u16, hdr_len, twcc_offset, self.enqueue_ms);
        self.packets_added += 1;
        Ok(())
    }
}

impl RtpPacketSink for Vec<Vec<u8>> {
    fn write_packet(
        &mut self,
        pkt_len: usize,
        _hdr_len: u8,
        _twcc_offset: u8,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), RtpError> {
        let mut buf = vec![0u8; pkt_len];
        fill(&mut buf);
        self.push(buf);
        Ok(())
    }
}

/// Stamps a wire-order 16-bit TWCC sequence number into an RTP packet header extension.
pub fn stamp_twcc_seq(pkt: &mut [u8], twcc_offset: u8, twcc_seq: u16) -> bool {
    let off = twcc_offset as usize;
    if off >= RTP_HDR_LEN + 4 && off + 2 <= pkt.len() {
        wr_be16(&mut pkt[off..off + 2], twcc_seq);
        true
    } else {
        false
    }
}

/// Stateful RTP sender covering H.264, H.265, Opus, and generic RustDesk frame packetization.
#[derive(Debug, Clone)]
pub struct RtpSender {
    pub ssrc: u32,
    pub seq: u16,
    pub pt: u8,
    pub playout_delay_ext_id: u8,
    pub twcc_ext_id: u8,
    pub max_payload: u16,
    pub packets_sent: u32,
    pub octets_sent: u32,
    pub last_rtp_ts: u32,
    pub last_rtp_mono_ms: u64,
}

impl RtpSender {
    pub fn new(ssrc: u32, pt: u8, max_payload: u16) -> Self {
        Self {
            ssrc,
            seq: 1,
            pt,
            playout_delay_ext_id: 0,
            twcc_ext_id: 0,
            max_payload: if max_payload > 256 { max_payload } else { 1180 },
            packets_sent: 0,
            octets_sent: 0,
            last_rtp_ts: 0,
            last_rtp_mono_ms: 0,
        }
    }

    pub fn set_playout_delay(&mut self, ext_id: u8) {
        self.playout_delay_ext_id = if (1..=14).contains(&ext_id) { ext_id } else { 0 };
    }

    pub fn set_twcc(&mut self, ext_id: u8) {
        self.twcc_ext_id = if (1..=14).contains(&ext_id) { ext_id } else { 0 };
    }

    fn ext_len(&self) -> usize {
        let has_pd = (1..=14).contains(&self.playout_delay_ext_id);
        let has_twcc = (1..=14).contains(&self.twcc_ext_id);
        if !has_pd && !has_twcc {
            return 0;
        }
        let mut body = 0usize;
        if has_pd {
            body += 4;
        }
        if has_twcc {
            body += 3;
        }
        let padded = (body + 3) & !3;
        4 + padded
    }

    pub fn header_len(&self) -> usize {
        RTP_HDR_LEN + self.ext_len()
    }

    pub fn twcc_offset(&self) -> u8 {
        if !(1..=14).contains(&self.twcc_ext_id) {
            return 0;
        }
        let has_pd = (1..=14).contains(&self.playout_delay_ext_id);
        (RTP_HDR_LEN + 4 + if has_pd { 4 } else { 0 } + 1) as u8
    }

    pub fn effective_max_payload(&self) -> usize {
        let ext = self.ext_len();
        let max_p = self.max_payload as usize;
        if max_p > ext + 16 {
            max_p - ext
        } else {
            max_p
        }
    }

    fn write_rtp_header(&self, dst: &mut [u8], marker: bool, seq: u16, ts: u32) -> usize {
        let has_pd = (1..=14).contains(&self.playout_delay_ext_id);
        let has_twcc = (1..=14).contains(&self.twcc_ext_id);
        let has_ext = has_pd || has_twcc;

        dst[0] = if has_ext { 0x90 } else { 0x80 };
        dst[1] = (if marker { 0x80 } else { 0x00 }) | (self.pt & 0x7F);
        wr_be16(&mut dst[2..4], seq);
        wr_be32(&mut dst[4..8], ts);
        wr_be32(&mut dst[8..12], self.ssrc);

        if !has_ext {
            return RTP_HDR_LEN;
        }

        let ext_total = self.ext_len();
        let ext_words = ((ext_total - 4) / 4) as u16;
        dst[12] = 0xBE;
        dst[13] = 0xDE;
        wr_be16(&mut dst[14..16], ext_words);

        let mut pos = 16;
        if has_pd {
            dst[pos] = (self.playout_delay_ext_id << 4) | 2;
            dst[pos + 1] = 0;
            dst[pos + 2] = 0;
            dst[pos + 3] = 0;
            pos += 4;
        }
        if has_twcc {
            dst[pos] = (self.twcc_ext_id << 4) | 1;
            dst[pos + 1] = 0;
            dst[pos + 2] = 0;
            pos += 3;
        }
        while pos < RTP_HDR_LEN + ext_total {
            dst[pos] = 0;
            pos += 1;
        }
        RTP_HDR_LEN + ext_total
    }

    fn emit_single_nal(
        &mut self,
        nal: &[u8],
        rtp_ts: u32,
        marker: bool,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        let hdr_len = self.header_len();
        let twcc_off = self.twcc_offset();
        let seq = self.seq;
        let pkt_len = hdr_len + nal.len();

        sink.write_packet(pkt_len, hdr_len as u8, twcc_off, |buf| {
            self.write_rtp_header(buf, marker, seq, rtp_ts);
            buf[hdr_len..pkt_len].copy_from_slice(nal);
        })?;

        self.seq = self.seq.wrapping_add(1);
        self.packets_sent = self.packets_sent.wrapping_add(1);
        self.octets_sent = self.octets_sent.wrapping_add(nal.len() as u32);
        self.last_rtp_ts = rtp_ts;
        Ok(1)
    }

    fn emit_stap_a(
        &mut self,
        sps: &[u8],
        pps: &[u8],
        rtp_ts: u32,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        let max_pay = self.effective_max_payload();
        let payload_len = 1 + 2 + sps.len() + 2 + pps.len();
        if payload_len > max_pay || sps.is_empty() || pps.is_empty() {
            let n1 = self.emit_single_nal(sps, rtp_ts, false, sink)?;
            let n2 = self.emit_single_nal(pps, rtp_ts, false, sink)?;
            return Ok(n1 + n2);
        }

        let hdr_len = self.header_len();
        let twcc_off = self.twcc_offset();
        let seq = self.seq;
        let pkt_len = hdr_len + payload_len;
        let nri = (sps[0] & 0x60).max(pps[0] & 0x60);

        sink.write_packet(pkt_len, hdr_len as u8, twcc_off, |buf| {
            self.write_rtp_header(buf, false, seq, rtp_ts);
            let mut p = hdr_len;
            buf[p] = nri | 24;
            p += 1;
            wr_be16(&mut buf[p..p + 2], sps.len() as u16);
            p += 2;
            buf[p..p + sps.len()].copy_from_slice(sps);
            p += sps.len();
            wr_be16(&mut buf[p..p + 2], pps.len() as u16);
            p += 2;
            buf[p..p + pps.len()].copy_from_slice(pps);
        })?;

        self.seq = self.seq.wrapping_add(1);
        self.packets_sent = self.packets_sent.wrapping_add(1);
        self.octets_sent = self.octets_sent.wrapping_add(payload_len as u32);
        self.last_rtp_ts = rtp_ts;
        Ok(1)
    }

    fn emit_fu_a(
        &mut self,
        nal: &[u8],
        rtp_ts: u32,
        is_last_nal: bool,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        let nal_hdr = nal[0];
        let fu_indicator = (nal_hdr & 0xE0) | 28;
        let nal_type = nal_hdr & 0x1F;

        let hdr_len = self.header_len();
        let twcc_off = self.twcc_offset();
        let max_frag = self.effective_max_payload().saturating_sub(2);
        if max_frag == 0 {
            return Err(RtpError::InvalidInput);
        }

        let mut offset = 1usize;
        let mut pkts = 0usize;
        while offset < nal.len() {
            let rem = nal.len() - offset;
            let chunk = rem.min(max_frag);
            let is_first = offset == 1;
            let is_end = offset + chunk == nal.len();
            let marker = is_last_nal && is_end;

            let mut fu_hdr = nal_type;
            if is_first {
                fu_hdr |= 0x80;
            }
            if is_end {
                fu_hdr |= 0x40;
            }

            let payload_len = 2 + chunk;
            let pkt_len = hdr_len + payload_len;
            let seq = self.seq;
            let frag = &nal[offset..offset + chunk];

            sink.write_packet(pkt_len, hdr_len as u8, twcc_off, |buf| {
                self.write_rtp_header(buf, marker, seq, rtp_ts);
                buf[hdr_len] = fu_indicator;
                buf[hdr_len + 1] = fu_hdr;
                buf[hdr_len + 2..pkt_len].copy_from_slice(frag);
            })?;

            self.seq = self.seq.wrapping_add(1);
            self.packets_sent = self.packets_sent.wrapping_add(1);
            self.octets_sent = self.octets_sent.wrapping_add(payload_len as u32);
            self.last_rtp_ts = rtp_ts;
            offset += chunk;
            pkts += 1;
        }
        Ok(pkts)
    }

    fn emit_hevc_ap(
        &mut self,
        vps: &[u8],
        sps: &[u8],
        pps: &[u8],
        rtp_ts: u32,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        let max_pay = self.effective_max_payload();
        let payload_len = 2 + (2 + vps.len()) + (2 + sps.len()) + (2 + pps.len());
        if payload_len > max_pay || vps.len() < 2 || sps.len() < 2 || pps.len() < 2 {
            let n1 = self.emit_single_nal(vps, rtp_ts, false, sink)?;
            let n2 = self.emit_single_nal(sps, rtp_ts, false, sink)?;
            let n3 = self.emit_single_nal(pps, rtp_ts, false, sink)?;
            return Ok(n1 + n2 + n3);
        }

        let hdr_len = self.header_len();
        let twcc_off = self.twcc_offset();
        let seq = self.seq;
        let pkt_len = hdr_len + payload_len;

        let f_bit = (vps[0] | sps[0] | pps[0]) & 0x80;
        let mut min_tid = (vps[1] & 0x07).min(sps[1] & 0x07).min(pps[1] & 0x07);
        if min_tid == 0 {
            min_tid = 1;
        }

        sink.write_packet(pkt_len, hdr_len as u8, twcc_off, |buf| {
            self.write_rtp_header(buf, false, seq, rtp_ts);
            let mut p = hdr_len;
            buf[p] = f_bit | (48 << 1);
            buf[p + 1] = min_tid;
            p += 2;
            wr_be16(&mut buf[p..p + 2], vps.len() as u16);
            p += 2;
            buf[p..p + vps.len()].copy_from_slice(vps);
            p += vps.len();
            wr_be16(&mut buf[p..p + 2], sps.len() as u16);
            p += 2;
            buf[p..p + sps.len()].copy_from_slice(sps);
            p += sps.len();
            wr_be16(&mut buf[p..p + 2], pps.len() as u16);
            p += 2;
            buf[p..p + pps.len()].copy_from_slice(pps);
        })?;

        self.seq = self.seq.wrapping_add(1);
        self.packets_sent = self.packets_sent.wrapping_add(1);
        self.octets_sent = self.octets_sent.wrapping_add(payload_len as u32);
        self.last_rtp_ts = rtp_ts;
        Ok(1)
    }

    fn emit_hevc_fu(
        &mut self,
        nal: &[u8],
        rtp_ts: u32,
        is_last_nal: bool,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        if nal.len() <= 2 {
            return self.emit_single_nal(nal, rtp_ts, is_last_nal, sink);
        }
        let fu_hdr0 = (nal[0] & 0x81) | (49 << 1);
        let fu_hdr1 = nal[1];
        let fu_type = (nal[0] >> 1) & 0x3F;

        let hdr_len = self.header_len();
        let twcc_off = self.twcc_offset();
        let max_frag = self.effective_max_payload().saturating_sub(3);
        if max_frag == 0 {
            return Err(RtpError::InvalidInput);
        }

        let mut offset = 2usize;
        let mut pkts = 0usize;
        while offset < nal.len() {
            let rem = nal.len() - offset;
            let chunk = rem.min(max_frag);
            let is_first = offset == 2;
            let is_end = offset + chunk == nal.len();
            let marker = is_last_nal && is_end;

            let mut fu_hdr = fu_type;
            if is_first {
                fu_hdr |= 0x80;
            }
            if is_end {
                fu_hdr |= 0x40;
            }

            let payload_len = 3 + chunk;
            let pkt_len = hdr_len + payload_len;
            let seq = self.seq;
            let frag = &nal[offset..offset + chunk];

            sink.write_packet(pkt_len, hdr_len as u8, twcc_off, |buf| {
                self.write_rtp_header(buf, marker, seq, rtp_ts);
                buf[hdr_len] = fu_hdr0;
                buf[hdr_len + 1] = fu_hdr1;
                buf[hdr_len + 2] = fu_hdr;
                buf[hdr_len + 3..pkt_len].copy_from_slice(frag);
            })?;

            self.seq = self.seq.wrapping_add(1);
            self.packets_sent = self.packets_sent.wrapping_add(1);
            self.octets_sent = self.octets_sent.wrapping_add(payload_len as u32);
            self.last_rtp_ts = rtp_ts;
            offset += chunk;
            pkts += 1;
        }
        Ok(pkts)
    }

    /// Packetizes an H.264 frame (Annex B or AVCC) per RFC 6184 (STAP-A + Single NAL + FU-A).
    #[allow(clippy::too_many_arguments)]
    pub fn packetize_h264(
        &mut self,
        frame: &[u8],
        is_avcc: bool,
        rtp_ts: u32,
        is_keyframe: bool,
        sps: Option<&[u8]>,
        pps: Option<&[u8]>,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        if frame.is_empty() {
            return Err(RtpError::InvalidInput);
        }
        let mut cursor = NalCursor::new(frame, is_avcc);
        let mut cur_nal = match cursor.next_nal() {
            Some(n) => n,
            None => return Ok(0),
        };

        let mut total_pkts = 0usize;
        if is_keyframe {
            if let (Some(sps), Some(pps)) = (sps, pps) {
                if !sps.is_empty() && !pps.is_empty() {
                    total_pkts += self.emit_stap_a(sps, pps, rtp_ts, sink)?;
                }
            }
        }

        let max_pay = self.effective_max_payload();
        loop {
            let next = cursor.next_nal();
            let is_last = next.is_none();
            let n = if cur_nal.len() <= max_pay {
                self.emit_single_nal(cur_nal, rtp_ts, is_last, sink)?
            } else {
                self.emit_fu_a(cur_nal, rtp_ts, is_last, sink)?
            };
            total_pkts += n;
            match next {
                Some(n_slice) => cur_nal = n_slice,
                None => break,
            }
        }
        Ok(total_pkts)
    }

    /// Packetizes an H.265/HEVC frame (Annex B or HVCC) per RFC 7798 (AP + Single NAL + FU).
    #[allow(clippy::too_many_arguments)]
    pub fn packetize_h265(
        &mut self,
        frame: &[u8],
        is_hvcc: bool,
        rtp_ts: u32,
        is_keyframe: bool,
        vps: Option<&[u8]>,
        sps: Option<&[u8]>,
        pps: Option<&[u8]>,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        if frame.is_empty() {
            return Err(RtpError::InvalidInput);
        }
        let mut cursor = NalCursor::new(frame, is_hvcc);
        let mut cur_nal = match cursor.next_nal() {
            Some(n) => n,
            None => return Ok(0),
        };

        let mut total_pkts = 0usize;
        if is_keyframe {
            if let (Some(vps), Some(sps), Some(pps)) = (vps, sps, pps) {
                if !vps.is_empty() && !sps.is_empty() && !pps.is_empty() {
                    total_pkts += self.emit_hevc_ap(vps, sps, pps, rtp_ts, sink)?;
                }
            }
        }

        let max_pay = self.effective_max_payload();
        loop {
            let next = cursor.next_nal();
            let is_last = next.is_none();
            let n = if cur_nal.len() <= max_pay {
                self.emit_single_nal(cur_nal, rtp_ts, is_last, sink)?
            } else {
                self.emit_hevc_fu(cur_nal, rtp_ts, is_last, sink)?
            };
            total_pkts += n;
            match next {
                Some(n_slice) => cur_nal = n_slice,
                None => break,
            }
        }
        Ok(total_pkts)
    }

    /// Packetizes an arbitrary RustDesk video payload (VP8/VP9/AV1/protobuf) with a 2-byte fragment header.
    pub fn packetize_generic_frame(
        &mut self,
        payload: &[u8],
        rtp_ts: u32,
        is_keyframe: bool,
        codec_id: u8,
        sink: &mut impl RtpPacketSink,
    ) -> Result<usize, RtpError> {
        if payload.is_empty() {
            return Err(RtpError::InvalidInput);
        }
        let hdr_len = self.header_len();
        let twcc_off = self.twcc_offset();
        let max_frag = self.effective_max_payload().saturating_sub(2);
        if max_frag == 0 {
            return Err(RtpError::InvalidInput);
        }

        let mut offset = 0usize;
        let mut pkts = 0usize;
        while offset < payload.len() {
            let rem = payload.len() - offset;
            let chunk = rem.min(max_frag);
            let is_start = offset == 0;
            let is_end = offset + chunk == payload.len();

            let mut flags = 0u8;
            if is_start {
                flags |= GENERIC_FLAG_START;
            }
            if is_end {
                flags |= GENERIC_FLAG_END;
            }
            if is_keyframe {
                flags |= GENERIC_FLAG_KEYFRAME;
            }

            let payload_len = 2 + chunk;
            let pkt_len = hdr_len + payload_len;
            let seq = self.seq;
            let frag = &payload[offset..offset + chunk];

            sink.write_packet(pkt_len, hdr_len as u8, twcc_off, |buf| {
                self.write_rtp_header(buf, is_end, seq, rtp_ts);
                buf[hdr_len] = flags;
                buf[hdr_len + 1] = codec_id;
                buf[hdr_len + 2..pkt_len].copy_from_slice(frag);
            })?;

            self.seq = self.seq.wrapping_add(1);
            self.packets_sent = self.packets_sent.wrapping_add(1);
            self.octets_sent = self.octets_sent.wrapping_add(payload_len as u32);
            self.last_rtp_ts = rtp_ts;
            offset += chunk;
            pkts += 1;
        }
        Ok(pkts)
    }

    /// Builds a single unencrypted Opus RTP packet (no header extensions; M=1 on first packet only).
    pub fn packetize_opus(
        &mut self,
        opus_data: &[u8],
        rtp_ts_48khz: u32,
        now_ms_mono: u64,
        out: &mut [u8],
    ) -> Result<usize, RtpError> {
        if opus_data.is_empty() {
            return Err(RtpError::InvalidInput);
        }
        let pkt_len = RTP_HDR_LEN + opus_data.len();
        if out.len() < pkt_len {
            return Err(RtpError::BufferTooSmall);
        }
        let marker = self.packets_sent == 0;
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);

        out[0] = 0x80;
        out[1] = (if marker { 0x80 } else { 0x00 }) | (self.pt & 0x7F);
        wr_be16(&mut out[2..4], seq);
        wr_be32(&mut out[4..8], rtp_ts_48khz);
        wr_be32(&mut out[8..12], self.ssrc);
        out[12..pkt_len].copy_from_slice(opus_data);

        self.packets_sent = self.packets_sent.wrapping_add(1);
        self.octets_sent = self.octets_sent.wrapping_add(opus_data.len() as u32);
        self.last_rtp_ts = rtp_ts_48khz;
        self.last_rtp_mono_ms = now_ms_mono;
        Ok(pkt_len)
    }
}

struct NalCursor<'a> {
    buf: &'a [u8],
    off: usize,
    is_avcc: bool,
}

impl<'a> NalCursor<'a> {
    fn new(buf: &'a [u8], is_avcc: bool) -> Self {
        Self {
            buf,
            off: 0,
            is_avcc,
        }
    }

    fn next_nal(&mut self) -> Option<&'a [u8]> {
        if self.is_avcc {
            if self.off + 4 > self.buf.len() {
                return None;
            }
            let nlen = rd_be32(&self.buf[self.off..self.off + 4]) as usize;
            self.off += 4;
            if nlen == 0 || nlen > self.buf.len() - self.off {
                self.off = self.buf.len();
                return None;
            }
            let slice = &self.buf[self.off..self.off + nlen];
            self.off += nlen;
            return Some(slice);
        }

        let buf = self.buf;
        let len = buf.len();
        let mut i = self.off;
        while i + 3 <= len {
            let sc_len = if i + 4 <= len
                && buf[i] == 0
                && buf[i + 1] == 0
                && buf[i + 2] == 0
                && buf[i + 3] == 1
            {
                4
            } else if buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1 {
                3
            } else {
                i += 1;
                continue;
            };

            let nal_start = i + sc_len;
            let mut j = nal_start;
            while j + 3 <= len {
                if (j + 4 <= len
                    && buf[j] == 0
                    && buf[j + 1] == 0
                    && buf[j + 2] == 0
                    && buf[j + 3] == 1)
                    || (buf[j] == 0 && buf[j + 1] == 0 && buf[j + 2] == 1)
                {
                    break;
                }
                j += 1;
            }
            let nal_end = if j + 3 <= len { j } else { len };
            self.off = nal_end;
            if nal_end > nal_start {
                return Some(&buf[nal_start..nal_end]);
            }
            i = nal_end;
        }
        self.off = len;
        None
    }
}

/// Entry in the 2048-slot unencrypted RTP history ring for RFC 4588 RTX.
#[derive(Clone)]
pub struct RtpHistEntry {
    pub seq: u16,
    pub hdr_len: u16,
    pub payload_len: u16,
    pub valid: bool,
    pub twcc_offset: u8,
    pub send_ms: u64,
    pub last_rtx_ms: u64,
    pub data: [u8; SLAB_SLOT_SIZE],
}

impl RtpHistEntry {
    fn new() -> Self {
        Self {
            seq: 0,
            hdr_len: 0,
            payload_len: 0,
            valid: false,
            twcc_offset: 0,
            send_ms: 0,
            last_rtx_ms: 0,
            data: [0u8; SLAB_SLOT_SIZE],
        }
    }
}

/// 2048-slot unencrypted RTP history ring supporting RFC 4588 RTX retransmissions.
pub struct RtpHistoryRing {
    entries: Box<[RtpHistEntry]>,
}

impl Default for RtpHistoryRing {
    fn default() -> Self {
        Self::new()
    }
}

impl RtpHistoryRing {
    pub fn new() -> Self {
        Self {
            entries: vec![RtpHistEntry::new(); HISTORY_SLOTS].into_boxed_slice(),
        }
    }

    pub fn record(&mut self, raw_pkt: &[u8], hdr_len: u8, twcc_offset: u8, send_ms: u64) {
        if raw_pkt.len() < RTP_HDR_LEN || raw_pkt.len() > SLAB_SLOT_SIZE {
            return;
        }
        let seq = rd_be16(&raw_pkt[2..4]);
        let eff_hdr = (hdr_len as usize).max(RTP_HDR_LEN).min(raw_pkt.len());
        let entry = &mut self.entries[(seq as usize) & HISTORY_MASK];
        entry.seq = seq;
        entry.hdr_len = eff_hdr as u16;
        entry.payload_len = (raw_pkt.len() - eff_hdr) as u16;
        entry.twcc_offset = twcc_offset;
        entry.send_ms = send_ms;
        entry.last_rtx_ms = 0;
        entry.data[..raw_pkt.len()].copy_from_slice(raw_pkt);
        entry.valid = true;
    }

    pub fn get(&self, orig_seq: u16) -> Option<&RtpHistEntry> {
        let entry = &self.entries[(orig_seq as usize) & HISTORY_MASK];
        if entry.valid && entry.seq == orig_seq {
            Some(entry)
        } else {
            None
        }
    }

    /// Generates RTX packets for NACKed sequence numbers enforcing age, cooldown, and batch limits.
    ///
    /// `emit` receives `(unencrypted_rtx_pkt, optional_twcc_seq)` and returns `true` if sent.
    #[allow(clippy::too_many_arguments)]
    pub fn process_nack(
        &mut self,
        nack_seqs: &[u16],
        rtx_pt: u8,
        rtx_ssrc: u32,
        rtx_seq: &mut u16,
        twcc_seq: &mut u16,
        now_ms: u64,
        mut emit: impl FnMut(&[u8], Option<u16>) -> bool,
    ) -> usize {
        if rtx_pt == 0 {
            return 0;
        }
        let mut rtx_buf = [0u8; SLAB_SLOT_SIZE];
        let mut sent_count = 0usize;

        for &orig_seq in nack_seqs {
            if sent_count >= RTX_MAX_PER_NACK {
                break;
            }
            let entry = &mut self.entries[(orig_seq as usize) & HISTORY_MASK];
            if !entry.valid || entry.seq != orig_seq {
                continue;
            }
            if now_ms < entry.send_ms || (now_ms - entry.send_ms) > RTX_MAX_AGE_MS {
                continue;
            }
            if entry.last_rtx_ms > 0
                && now_ms >= entry.last_rtx_ms
                && (now_ms - entry.last_rtx_ms) < RTX_COOLDOWN_MS
            {
                continue;
            }

            let has_twcc = entry.twcc_offset >= 16
                && (entry.twcc_offset as usize + 2) <= entry.hdr_len as usize;
            let cand_twcc = *twcc_seq;
            let cand_rtx = *rtx_seq;

            let pkt_len = match build_rtx_packet(
                &entry.data,
                entry.hdr_len as usize,
                entry.payload_len as usize,
                rtx_pt,
                rtx_ssrc,
                cand_rtx,
                entry.twcc_offset,
                if has_twcc { cand_twcc } else { 0 },
                &mut rtx_buf[..SLAB_SLOT_SIZE - SRTP_HEADROOM],
            ) {
                Ok(n) => n,
                Err(_) => continue,
            };

            let sent = emit(
                &rtx_buf[..pkt_len],
                if has_twcc { Some(cand_twcc) } else { None },
            );
            if sent {
                *rtx_seq = cand_rtx.wrapping_add(1);
                if has_twcc {
                    *twcc_seq = cand_twcc.wrapping_add(1);
                }
                entry.last_rtx_ms = now_ms;
                sent_count += 1;
            }
        }
        sent_count
    }
}

/// Builds an unencrypted RFC 4588 RTX packet from an unencrypted original RTP packet.
#[allow(clippy::too_many_arguments)]
pub fn build_rtx_packet(
    orig_pkt: &[u8],
    orig_hdr_len: usize,
    orig_payload_len: usize,
    rtx_pt: u8,
    rtx_ssrc: u32,
    rtx_seq: u16,
    twcc_offset: u8,
    twcc_seq: u16,
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    let total = orig_hdr_len + 2 + orig_payload_len;
    if orig_hdr_len < RTP_HDR_LEN
        || orig_hdr_len + orig_payload_len > orig_pkt.len()
        || total > out_buf.len()
    {
        return Err(RtpError::BufferTooSmall);
    }
    let orig_seq = rd_be16(&orig_pkt[2..4]);
    out_buf[..orig_hdr_len].copy_from_slice(&orig_pkt[..orig_hdr_len]);
    out_buf[1] = (orig_pkt[1] & 0x80) | (rtx_pt & 0x7F);
    wr_be16(&mut out_buf[2..4], rtx_seq);
    wr_be32(&mut out_buf[8..12], rtx_ssrc);
    if twcc_offset as usize >= RTP_HDR_LEN + 4 && (twcc_offset as usize + 2) <= orig_hdr_len {
        wr_be16(
            &mut out_buf[twcc_offset as usize..twcc_offset as usize + 2],
            twcc_seq,
        );
    }
    wr_be16(&mut out_buf[orig_hdr_len..orig_hdr_len + 2], orig_seq);
    if orig_payload_len > 0 {
        out_buf[orig_hdr_len + 2..total]
            .copy_from_slice(&orig_pkt[orig_hdr_len..orig_hdr_len + orig_payload_len]);
    }
    Ok(total)
}

/// Unwraps an RFC 4588 RTX packet back into an original RTP packet, returning `(len, orig_seq)`.
pub fn unwrap_rtx_packet(
    rtx_pkt: &[u8],
    orig_pt: u8,
    orig_ssrc: u32,
    out_buf: &mut [u8],
) -> Result<(usize, u16), RtpError> {
    let hdr = parse_rtp_header(rtx_pkt, 0, 0).ok_or(RtpError::MalformedPacket)?;
    let pay_end = rtx_pkt.len().saturating_sub(hdr.padding_len);
    if hdr.header_len + 2 > pay_end {
        return Err(RtpError::MalformedPacket);
    }
    let orig_seq = rd_be16(&rtx_pkt[hdr.header_len..hdr.header_len + 2]);
    let orig_payload = &rtx_pkt[hdr.header_len + 2..pay_end];
    let total = hdr.header_len + orig_payload.len();
    if out_buf.len() < total {
        return Err(RtpError::BufferTooSmall);
    }
    out_buf[..hdr.header_len].copy_from_slice(&rtx_pkt[..hdr.header_len]);
    // Clear padding bit because padding was stripped.
    out_buf[0] &= !0x20;
    out_buf[1] = (rtx_pkt[1] & 0x80) | (orig_pt & 0x7F);
    wr_be16(&mut out_buf[2..4], orig_seq);
    wr_be32(&mut out_buf[8..12], orig_ssrc);
    out_buf[hdr.header_len..total].copy_from_slice(orig_payload);
    Ok((total, orig_seq))
}

/// Parsed RTP header including RFC 8285 1-byte header extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub marker: bool,
    pub pt: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub header_len: usize,
    pub padding_len: usize,
    pub twcc_seq: Option<u16>,
    pub playout_delay: Option<(u16, u16)>,
}

/// Parses an RTP header and optionally extracts TWCC and playout-delay 1-byte extensions.
pub fn parse_rtp_header(
    pkt: &[u8],
    twcc_ext_id: u8,
    playout_delay_ext_id: u8,
) -> Option<RtpHeader> {
    if pkt.len() < RTP_HDR_LEN {
        return None;
    }
    let v = pkt[0] >> 6;
    if v != 2 {
        return None;
    }
    let has_padding = (pkt[0] & 0x20) != 0;
    let has_ext = (pkt[0] & 0x10) != 0;
    let cc = (pkt[0] & 0x0F) as usize;
    let marker = (pkt[1] & 0x80) != 0;
    let pt = pkt[1] & 0x7F;
    let seq = rd_be16(&pkt[2..4]);
    let timestamp = rd_be32(&pkt[4..8]);
    let ssrc = rd_be32(&pkt[8..12]);

    let mut off = RTP_HDR_LEN + cc * 4;
    if off > pkt.len() {
        return None;
    }

    let mut twcc_seq = None;
    let mut playout_delay = None;

    if has_ext {
        if off + 4 > pkt.len() {
            return None;
        }
        let profile = rd_be16(&pkt[off..off + 2]);
        let ext_words = rd_be16(&pkt[off + 2..off + 4]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_words * 4)?;
        if ext_end > pkt.len() {
            return None;
        }
        if profile == 0xBEDE {
            let mut pos = off;
            while pos < ext_end {
                let b = pkt[pos];
                if b == 0 {
                    pos += 1;
                    continue;
                }
                let id = b >> 4;
                if id == 15 {
                    break;
                }
                let elen = ((b & 0x0F) as usize) + 1;
                pos += 1;
                if pos + elen > ext_end {
                    break;
                }
                if twcc_ext_id != 0 && id == twcc_ext_id && elen == 2 {
                    twcc_seq = Some(rd_be16(&pkt[pos..pos + 2]));
                } else if playout_delay_ext_id != 0 && id == playout_delay_ext_id && elen == 3 {
                    let min_d = ((pkt[pos] as u16) << 4) | ((pkt[pos + 1] as u16) >> 4);
                    let max_d = (((pkt[pos + 1] & 0x0F) as u16) << 8) | (pkt[pos + 2] as u16);
                    playout_delay = Some((min_d, max_d));
                }
                pos += elen;
            }
        }
        off = ext_end;
    }

    let padding_len = if has_padding {
        let p = *pkt.last()? as usize;
        if p == 0 || off + p > pkt.len() {
            return None;
        }
        p
    } else {
        0
    };

    Some(RtpHeader {
        marker,
        pt,
        seq,
        timestamp,
        ssrc,
        header_len: off,
        padding_len,
        twcc_seq,
        playout_delay,
    })
}

// ---- RTCP Builders & Compound Parser ----

pub fn build_rtcp_sr_clock(
    sender: &RtpSender,
    clock_rate_hz: u32,
    now_us_unix: u64,
    now_ms_mono: u64,
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    if out_buf.len() < 28 || clock_rate_hz == 0 {
        return Err(RtpError::BufferTooSmall);
    }
    let sec = (now_us_unix / 1_000_000) + NTP_UNIX_EPOCH_DELTA;
    let usec = now_us_unix % 1_000_000;
    let ntp_msw = sec as u32;
    let ntp_lsw = ((usec << 32) / 1_000_000) as u32;

    let mut sr_rtp_ts = sender.last_rtp_ts;
    if sender.last_rtp_mono_ms > 0 && now_ms_mono > sender.last_rtp_mono_ms {
        let delta_ms = now_ms_mono - sender.last_rtp_mono_ms;
        let delta_ts = ((delta_ms * clock_rate_hz as u64) / 1000) as u32;
        sr_rtp_ts = sr_rtp_ts.wrapping_add(delta_ts);
    }

    out_buf[0] = 0x80;
    out_buf[1] = 200;
    wr_be16(&mut out_buf[2..4], 6);
    wr_be32(&mut out_buf[4..8], sender.ssrc);
    wr_be32(&mut out_buf[8..12], ntp_msw);
    wr_be32(&mut out_buf[12..16], ntp_lsw);
    wr_be32(&mut out_buf[16..20], sr_rtp_ts);
    wr_be32(&mut out_buf[20..24], sender.packets_sent);
    wr_be32(&mut out_buf[24..28], sender.octets_sent);
    Ok(28)
}

pub fn build_rtcp_sr(
    sender: &RtpSender,
    now_us_unix: u64,
    now_ms_mono: u64,
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    build_rtcp_sr_clock(sender, 90_000, now_us_unix, now_ms_mono, out_buf)
}

/// Report block parameters for building an RTCP Receiver Report (PT=201).
#[derive(Debug, Clone, Copy, Default)]
pub struct RtcpReportBlock {
    pub media_ssrc: u32,
    pub fraction_lost: u8,
    pub cumulative_lost: i32,
    pub extended_highest_seq: u32,
    pub jitter: u32,
    pub lsr: u32,
    pub dlsr: u32,
}

/// Builds a 32-byte RTCP Receiver Report (PT=201) with one report block.
pub fn build_rtcp_rr(
    sender_ssrc: u32,
    rb: &RtcpReportBlock,
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    if out_buf.len() < 32 {
        return Err(RtpError::BufferTooSmall);
    }
    out_buf[0] = 0x81; // V=2, P=0, RC=1
    out_buf[1] = 201;
    wr_be16(&mut out_buf[2..4], 7);
    wr_be32(&mut out_buf[4..8], sender_ssrc);
    wr_be32(&mut out_buf[8..12], rb.media_ssrc);
    let clamped_lost = rb.cumulative_lost.clamp(-0x0080_0000, 0x007F_FFFF) as u32 & 0x00FF_FFFF;
    let frac_cum = ((rb.fraction_lost as u32) << 24) | clamped_lost;
    wr_be32(&mut out_buf[12..16], frac_cum);
    wr_be32(&mut out_buf[16..20], rb.extended_highest_seq);
    wr_be32(&mut out_buf[20..24], rb.jitter);
    wr_be32(&mut out_buf[24..28], rb.lsr);
    wr_be32(&mut out_buf[28..32], rb.dlsr);
    Ok(32)
}

/// Builds an RTCP Generic NACK packet (PT=205, FMT=1), coalescing nearby seqs into PID+BLP entries.
pub fn build_rtcp_nack(
    sender_ssrc: u32,
    media_ssrc: u32,
    missing_seqs: &[u16],
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    if missing_seqs.is_empty() {
        return Err(RtpError::InvalidInput);
    }
    let mut fci_entries: Vec<(u16, u16)> = Vec::new();
    let mut i = 0;
    while i < missing_seqs.len() {
        let pid = missing_seqs[i];
        let mut blp = 0u16;
        i += 1;
        while i < missing_seqs.len() {
            let diff = missing_seqs[i].wrapping_sub(pid);
            if (1..=16).contains(&diff) {
                blp |= 1u16 << (diff - 1);
                i += 1;
            } else if diff == 0 {
                i += 1;
            } else {
                break;
            }
        }
        fci_entries.push((pid, blp));
    }

    let total = 12 + fci_entries.len() * 4;
    if out_buf.len() < total {
        return Err(RtpError::BufferTooSmall);
    }
    out_buf[0] = 0x81; // V=2, FMT=1
    out_buf[1] = 205;
    wr_be16(&mut out_buf[2..4], ((total / 4) - 1) as u16);
    wr_be32(&mut out_buf[4..8], sender_ssrc);
    wr_be32(&mut out_buf[8..12], media_ssrc);
    let mut off = 12;
    for (pid, blp) in fci_entries {
        wr_be16(&mut out_buf[off..off + 2], pid);
        wr_be16(&mut out_buf[off + 2..off + 4], blp);
        off += 4;
    }
    Ok(total)
}

/// Builds a 12-byte RTCP Picture Loss Indication packet (PT=206, FMT=1).
pub fn build_rtcp_pli(
    sender_ssrc: u32,
    media_ssrc: u32,
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    if out_buf.len() < 12 {
        return Err(RtpError::BufferTooSmall);
    }
    out_buf[0] = 0x81; // V=2, FMT=1
    out_buf[1] = 206;
    wr_be16(&mut out_buf[2..4], 2);
    wr_be32(&mut out_buf[4..8], sender_ssrc);
    wr_be32(&mut out_buf[8..12], media_ssrc);
    Ok(12)
}

/// Builds a 20-byte RTCP Full Intra Request packet (PT=206, FMT=4).
pub fn build_rtcp_fir(
    sender_ssrc: u32,
    media_ssrc: u32,
    fir_seq: u8,
    out_buf: &mut [u8],
) -> Result<usize, RtpError> {
    if out_buf.len() < 20 {
        return Err(RtpError::BufferTooSmall);
    }
    out_buf[0] = 0x84; // V=2, FMT=4
    out_buf[1] = 206;
    wr_be16(&mut out_buf[2..4], 4);
    wr_be32(&mut out_buf[4..8], sender_ssrc);
    wr_be32(&mut out_buf[8..12], 0);
    wr_be32(&mut out_buf[12..16], media_ssrc);
    out_buf[16] = fir_seq;
    out_buf[17] = 0;
    out_buf[18] = 0;
    out_buf[19] = 0;
    Ok(20)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RtcpFirState {
    pub has_seq: bool,
    pub last_seq: u8,
}

#[derive(Debug, Clone, Default)]
pub struct RtcpEvents {
    pub got_sr: bool,
    pub sr_ssrc: u32,
    pub sr_ntp_mid: u32,
    pub sr_rtp_ts: u32,
    pub got_rr: bool,
    pub got_pli: bool,
    pub got_fir: bool,
    pub got_nack: bool,
    pub got_twcc: bool,
    pub rtt_ms: Option<f64>,
    pub nack_seqs: Vec<u16>,
    pub twcc_range: Option<(usize, usize)>,
}

/// Parses a compound RTCP packet, matching events against `local_ssrc`.
pub fn parse_rtcp_compound(
    pkt: &[u8],
    local_ssrc: u32,
    now_us_unix: u64,
    fir_state: Option<&mut RtcpFirState>,
) -> RtcpEvents {
    let mut ev = RtcpEvents::default();
    if pkt.len() < 8 {
        return ev;
    }

    let mut fir_state = fir_state;
    let mut off = 0usize;
    while off + 4 <= pkt.len() {
        let v = pkt[off] >> 6;
        let fmt_rc = pkt[off] & 0x1F;
        let pt = pkt[off + 1];
        let words = rd_be16(&pkt[off + 2..off + 4]) as usize;
        let pkt_bytes = (words + 1) * 4;
        if v != 2 || pkt_bytes > pkt.len() - off {
            break;
        }

        if pt == 200 && pkt_bytes >= 28 {
            ev.got_sr = true;
            ev.sr_ssrc = rd_be32(&pkt[off + 4..off + 8]);
            let ntp_msw = rd_be32(&pkt[off + 8..off + 12]);
            let ntp_lsw = rd_be32(&pkt[off + 12..off + 16]);
            ev.sr_ntp_mid = ((ntp_msw & 0xFFFF) << 16) | (ntp_lsw >> 16);
            ev.sr_rtp_ts = rd_be32(&pkt[off + 16..off + 20]);
        } else if pt == 201 && pkt_bytes >= 8 {
            ev.got_rr = true;
            let mut rb_off = off + 8;
            for _ in 0..fmt_rc {
                if rb_off + 24 > off + pkt_bytes {
                    break;
                }
                let rb_ssrc = rd_be32(&pkt[rb_off..rb_off + 4]);
                if rb_ssrc == local_ssrc {
                    let lsr = rd_be32(&pkt[rb_off + 16..rb_off + 20]);
                    let dlsr = rd_be32(&pkt[rb_off + 20..rb_off + 24]);
                    if lsr != 0 {
                        let sec = (now_us_unix / 1_000_000) + NTP_UNIX_EPOCH_DELTA;
                        let usec = now_us_unix % 1_000_000;
                        let now_ntp_mid = (((sec & 0xFFFF) << 16)
                            | (((usec << 16) / 1_000_000) & 0xFFFF))
                            as u32;
                        let rtt_fixed = now_ntp_mid.wrapping_sub(lsr).wrapping_sub(dlsr);
                        if rtt_fixed < 0x8000_0000 {
                            ev.rtt_ms = Some((rtt_fixed as f64 / 65536.0) * 1000.0);
                        }
                    }
                }
                rb_off += 24;
            }
        } else if pt == 205 && pkt_bytes >= 12 {
            if fmt_rc == 1 && pkt_bytes >= 16 {
                let media_ssrc = rd_be32(&pkt[off + 8..off + 12]);
                if media_ssrc == local_ssrc {
                    ev.got_nack = true;
                    let mut fci = off + 12;
                    while fci + 4 <= off + pkt_bytes {
                        let pid = rd_be16(&pkt[fci..fci + 2]);
                        let blp = rd_be16(&pkt[fci + 2..fci + 4]);
                        if ev.nack_seqs.len() < MAX_NACK_SEQS {
                            ev.nack_seqs.push(pid);
                        }
                        for bit in 0..16u16 {
                            if (blp & (1u16 << bit)) != 0 && ev.nack_seqs.len() < MAX_NACK_SEQS {
                                ev.nack_seqs.push(pid.wrapping_add(1 + bit));
                            }
                        }
                        fci += 4;
                    }
                }
            } else if fmt_rc == 15 && pkt_bytes >= 20 {
                ev.got_twcc = true;
                ev.twcc_range = Some((off, off + pkt_bytes));
            }
        } else if pt == 206 && pkt_bytes >= 12 {
            if fmt_rc == 1 {
                let media_ssrc = rd_be32(&pkt[off + 8..off + 12]);
                if media_ssrc == local_ssrc {
                    ev.got_pli = true;
                }
            } else if fmt_rc == 4 && pkt_bytes >= 20 {
                let mut fci = off + 12;
                while fci + 8 <= off + pkt_bytes {
                    let fci_ssrc = rd_be32(&pkt[fci..fci + 4]);
                    if fci_ssrc == local_ssrc {
                        let fir_seq = pkt[fci + 4];
                        let accept = match fir_state.as_deref() {
                            None => true,
                            Some(st) => !st.has_seq || fir_seq != st.last_seq,
                        };
                        if accept {
                            ev.got_fir = true;
                            if let Some(st) = fir_state.as_deref_mut() {
                                st.has_seq = true;
                                st.last_seq = fir_seq;
                            }
                        }
                    }
                    fci += 8;
                }
            }
        }

        off += pkt_bytes;
    }

    ev
}

// ---- Receiver Side: Depacketizers, NACK Tracker & TWCC Feedback Builder ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedVideoFrame {
    pub data: Vec<u8>,
    pub rtp_ts: u32,
    pub is_keyframe: bool,
    pub codec_id: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedAudioPacket {
    pub data: Vec<u8>,
    pub rtp_ts: u32,
    pub seq: u16,
    pub marker: bool,
}

/// Reassembles RFC 6184 H.264 RTP packets (Single NAL, STAP-A, FU-A) into Annex B frames.
#[derive(Debug, Default)]
pub struct H264Depacketizer {
    frame_buf: Vec<u8>,
    cur_ts: Option<u32>,
    is_keyframe: bool,
    fu_active: bool,
    fu_last_seq: u16,
    corrupted: bool,
    pub needs_keyframe: bool,
}

impl H264Depacketizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.frame_buf.clear();
        self.cur_ts = None;
        self.is_keyframe = false;
        self.fu_active = false;
        self.corrupted = false;
    }

    fn append_annexb_nal(&mut self, nal: &[u8]) {
        if nal.is_empty() {
            return;
        }
        let nal_type = nal[0] & 0x1F;
        if nal_type == 5 || nal_type == 7 || nal_type == 8 {
            self.is_keyframe = true;
        }
        self.frame_buf.extend_from_slice(&[0, 0, 0, 1]);
        self.frame_buf.extend_from_slice(nal);
    }

    /// Feeds an unencrypted RTP packet and returns a complete Annex B frame when ready.
    pub fn push_rtp(&mut self, pkt: &[u8], hdr: &RtpHeader) -> Option<ReceivedVideoFrame> {
        let pay_end = pkt.len().saturating_sub(hdr.padding_len);
        if hdr.header_len >= pay_end {
            return None;
        }
        let payload = &pkt[hdr.header_len..pay_end];

        if let Some(ts) = self.cur_ts {
            if ts != hdr.timestamp {
                self.reset();
                self.needs_keyframe = true;
            }
        }
        self.cur_ts = Some(hdr.timestamp);

        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.fu_active = false;
                if self.frame_buf.len() + 4 + payload.len() <= GENERIC_MAX_FRAME_BYTES {
                    self.append_annexb_nal(payload);
                } else {
                    self.corrupted = true;
                }
            }
            24 => {
                // STAP-A
                self.fu_active = false;
                let mut pos = 1usize;
                while pos + 2 <= payload.len() {
                    let nlen = rd_be16(&payload[pos..pos + 2]) as usize;
                    pos += 2;
                    if nlen == 0 || pos + nlen > payload.len() {
                        self.corrupted = true;
                        break;
                    }
                    if self.frame_buf.len() + 4 + nlen <= GENERIC_MAX_FRAME_BYTES {
                        self.append_annexb_nal(&payload[pos..pos + nlen]);
                    } else {
                        self.corrupted = true;
                        break;
                    }
                    pos += nlen;
                }
            }
            28 => {
                // FU-A
                if payload.len() < 2 {
                    self.corrupted = true;
                    return None;
                }
                let fu_ind = payload[0];
                let fu_hdr = payload[1];
                let is_start = (fu_hdr & 0x80) != 0;
                let is_end = (fu_hdr & 0x40) != 0;
                let orig_nal_hdr = (fu_ind & 0xE0) | (fu_hdr & 0x1F);
                let frag = &payload[2..];

                if is_start {
                    self.fu_active = true;
                    self.fu_last_seq = hdr.seq;
                    let orig_type = orig_nal_hdr & 0x1F;
                    if orig_type == 5 || orig_type == 7 || orig_type == 8 {
                        self.is_keyframe = true;
                    }
                    if self.frame_buf.len() + 5 + frag.len() <= GENERIC_MAX_FRAME_BYTES {
                        self.frame_buf.extend_from_slice(&[0, 0, 0, 1, orig_nal_hdr]);
                        self.frame_buf.extend_from_slice(frag);
                    } else {
                        self.corrupted = true;
                        self.fu_active = false;
                    }
                } else if self.fu_active && hdr.seq == self.fu_last_seq.wrapping_add(1) {
                    self.fu_last_seq = hdr.seq;
                    if self.frame_buf.len() + frag.len() <= GENERIC_MAX_FRAME_BYTES {
                        self.frame_buf.extend_from_slice(frag);
                    } else {
                        self.corrupted = true;
                        self.fu_active = false;
                    }
                } else {
                    self.fu_active = false;
                    self.corrupted = true;
                    self.needs_keyframe = true;
                }
                if is_end {
                    self.fu_active = false;
                }
            }
            _ => {
                self.corrupted = true;
            }
        }

        if hdr.marker {
            let valid = !self.corrupted && !self.fu_active && !self.frame_buf.is_empty();
            let frame = if valid {
                if self.is_keyframe {
                    self.needs_keyframe = false;
                }
                Some(ReceivedVideoFrame {
                    data: std::mem::take(&mut self.frame_buf),
                    rtp_ts: hdr.timestamp,
                    is_keyframe: self.is_keyframe,
                    codec_id: 4,
                })
            } else {
                self.needs_keyframe = true;
                None
            };
            self.reset();
            return frame;
        }
        None
    }
}

/// Reassembles RFC 7798 H.265/HEVC RTP packets (Single NAL, AP, FU) into Annex B frames.
#[derive(Debug, Default)]
pub struct H265Depacketizer {
    frame_buf: Vec<u8>,
    cur_ts: Option<u32>,
    is_keyframe: bool,
    fu_active: bool,
    fu_last_seq: u16,
    corrupted: bool,
    pub needs_keyframe: bool,
}

impl H265Depacketizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.frame_buf.clear();
        self.cur_ts = None;
        self.is_keyframe = false;
        self.fu_active = false;
        self.corrupted = false;
    }

    fn is_hevc_key_nal(nal_type: u8) -> bool {
        (16..=21).contains(&nal_type) || (32..=34).contains(&nal_type)
    }

    fn append_annexb_nal(&mut self, nal: &[u8]) {
        if nal.len() < 2 {
            return;
        }
        let nal_type = (nal[0] >> 1) & 0x3F;
        if Self::is_hevc_key_nal(nal_type) {
            self.is_keyframe = true;
        }
        self.frame_buf.extend_from_slice(&[0, 0, 0, 1]);
        self.frame_buf.extend_from_slice(nal);
    }

    /// Feeds an unencrypted RTP packet and returns a complete Annex B frame when ready.
    pub fn push_rtp(&mut self, pkt: &[u8], hdr: &RtpHeader) -> Option<ReceivedVideoFrame> {
        let pay_end = pkt.len().saturating_sub(hdr.padding_len);
        if hdr.header_len + 2 > pay_end {
            return None;
        }
        let payload = &pkt[hdr.header_len..pay_end];

        if let Some(ts) = self.cur_ts {
            if ts != hdr.timestamp {
                self.reset();
                self.needs_keyframe = true;
            }
        }
        self.cur_ts = Some(hdr.timestamp);

        let nal_type = (payload[0] >> 1) & 0x3F;
        match nal_type {
            0..=47 => {
                self.fu_active = false;
                if self.frame_buf.len() + 4 + payload.len() <= GENERIC_MAX_FRAME_BYTES {
                    self.append_annexb_nal(payload);
                } else {
                    self.corrupted = true;
                }
            }
            48 => {
                // AP
                self.fu_active = false;
                let mut pos = 2usize;
                while pos + 2 <= payload.len() {
                    let nlen = rd_be16(&payload[pos..pos + 2]) as usize;
                    pos += 2;
                    if nlen == 0 || pos + nlen > payload.len() {
                        self.corrupted = true;
                        break;
                    }
                    if self.frame_buf.len() + 4 + nlen <= GENERIC_MAX_FRAME_BYTES {
                        self.append_annexb_nal(&payload[pos..pos + nlen]);
                    } else {
                        self.corrupted = true;
                        break;
                    }
                    pos += nlen;
                }
            }
            49 => {
                // FU
                if payload.len() < 3 {
                    self.corrupted = true;
                    return None;
                }
                let p_hdr0 = payload[0];
                let p_hdr1 = payload[1];
                let fu_hdr = payload[2];
                let is_start = (fu_hdr & 0x80) != 0;
                let is_end = (fu_hdr & 0x40) != 0;
                let fu_type = fu_hdr & 0x3F;
                let orig0 = (p_hdr0 & 0x81) | (fu_type << 1);
                let orig1 = p_hdr1;
                let frag = &payload[3..];

                if is_start {
                    self.fu_active = true;
                    self.fu_last_seq = hdr.seq;
                    if Self::is_hevc_key_nal(fu_type) {
                        self.is_keyframe = true;
                    }
                    if self.frame_buf.len() + 6 + frag.len() <= GENERIC_MAX_FRAME_BYTES {
                        self.frame_buf
                            .extend_from_slice(&[0, 0, 0, 1, orig0, orig1]);
                        self.frame_buf.extend_from_slice(frag);
                    } else {
                        self.corrupted = true;
                        self.fu_active = false;
                    }
                } else if self.fu_active && hdr.seq == self.fu_last_seq.wrapping_add(1) {
                    self.fu_last_seq = hdr.seq;
                    if self.frame_buf.len() + frag.len() <= GENERIC_MAX_FRAME_BYTES {
                        self.frame_buf.extend_from_slice(frag);
                    } else {
                        self.corrupted = true;
                        self.fu_active = false;
                    }
                } else {
                    self.fu_active = false;
                    self.corrupted = true;
                    self.needs_keyframe = true;
                }
                if is_end {
                    self.fu_active = false;
                }
            }
            _ => {
                self.corrupted = true;
            }
        }

        if hdr.marker {
            let valid = !self.corrupted && !self.fu_active && !self.frame_buf.is_empty();
            let frame = if valid {
                if self.is_keyframe {
                    self.needs_keyframe = false;
                }
                Some(ReceivedVideoFrame {
                    data: std::mem::take(&mut self.frame_buf),
                    rtp_ts: hdr.timestamp,
                    is_keyframe: self.is_keyframe,
                    codec_id: 5,
                })
            } else {
                self.needs_keyframe = true;
                None
            };
            self.reset();
            return frame;
        }
        None
    }
}

/// Reassembles generic RustDesk RTP frames (VP8/VP9/AV1/protobuf payloads).
#[derive(Debug, Default)]
pub struct GenericFrameDepacketizer {
    buf: Vec<u8>,
    active: bool,
    cur_ts: u32,
    last_seq: u16,
    is_keyframe: bool,
    codec_id: u8,
    pub needs_keyframe: bool,
}

impl GenericFrameDepacketizer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.active = false;
    }

    pub fn push_rtp(&mut self, pkt: &[u8], hdr: &RtpHeader) -> Option<ReceivedVideoFrame> {
        let pay_end = pkt.len().saturating_sub(hdr.padding_len);
        if hdr.header_len + 2 > pay_end {
            return None;
        }
        let payload = &pkt[hdr.header_len..pay_end];
        let flags = payload[0];
        let codec_id = payload[1];
        let frag = &payload[2..];

        let is_start = (flags & GENERIC_FLAG_START) != 0;
        let is_end = (flags & GENERIC_FLAG_END) != 0;
        let is_kf = (flags & GENERIC_FLAG_KEYFRAME) != 0;

        if is_start {
            self.buf.clear();
            self.active = true;
            self.cur_ts = hdr.timestamp;
            self.last_seq = hdr.seq;
            self.is_keyframe = is_kf;
            self.codec_id = codec_id;
            if frag.len() > GENERIC_MAX_FRAME_BYTES {
                self.reset();
                self.needs_keyframe = true;
                return None;
            }
            self.buf.extend_from_slice(frag);
        } else if self.active
            && hdr.timestamp == self.cur_ts
            && hdr.seq == self.last_seq.wrapping_add(1)
        {
            self.last_seq = hdr.seq;
            if self.buf.len() + frag.len() > GENERIC_MAX_FRAME_BYTES {
                self.reset();
                self.needs_keyframe = true;
                return None;
            }
            self.buf.extend_from_slice(frag);
        } else {
            self.reset();
            self.needs_keyframe = true;
            return None;
        }

        if is_end || hdr.marker {
            if is_end && self.active {
                if self.is_keyframe {
                    self.needs_keyframe = false;
                }
                let frame = ReceivedVideoFrame {
                    data: std::mem::take(&mut self.buf),
                    rtp_ts: self.cur_ts,
                    is_keyframe: self.is_keyframe,
                    codec_id: self.codec_id,
                };
                self.active = false;
                return Some(frame);
            }
            self.reset();
            self.needs_keyframe = true;
        }
        None
    }
}

/// Unpacks unencrypted Opus RTP packets on the receiver side.
pub fn depacketize_opus(pkt: &[u8], hdr: &RtpHeader) -> Option<ReceivedAudioPacket> {
    let pay_end = pkt.len().saturating_sub(hdr.padding_len);
    if hdr.header_len >= pay_end {
        return None;
    }
    Some(ReceivedAudioPacket {
        data: pkt[hdr.header_len..pay_end].to_vec(),
        rtp_ts: hdr.timestamp,
        seq: hdr.seq,
        marker: hdr.marker,
    })
}

#[derive(Debug, Clone, Copy)]
struct MissingSeqEntry {
    seq: u16,
    first_seen_ms: u64,
    last_nack_ms: u64,
    retries: u8,
}

/// Receiver-side RTP sequence tracker, NACK generator, and RTCP RR statistics accumulator.
#[derive(Debug)]
pub struct RtpRecvTracker {
    initialized: bool,
    base_seq: u16,
    highest_seq: u16,
    cycles: u32,
    received_total: u32,
    expected_prior: u32,
    received_prior: u32,
    missing: Vec<MissingSeqEntry>,
    pub needs_pli: bool,
    pub last_sr_ntp_mid: u32,
    pub last_sr_recv_us: u64,
    pub jitter_est: f64,
    last_transit: Option<i64>,
}

impl Default for RtpRecvTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RtpRecvTracker {
    pub fn new() -> Self {
        Self {
            initialized: false,
            base_seq: 0,
            highest_seq: 0,
            cycles: 0,
            received_total: 0,
            expected_prior: 0,
            received_prior: 0,
            missing: Vec::new(),
            needs_pli: false,
            last_sr_ntp_mid: 0,
            last_sr_recv_us: 0,
            jitter_est: 0.0,
            last_transit: None,
        }
    }

    pub fn on_sr(&mut self, sr_ntp_mid: u32, now_us: u64) {
        self.last_sr_ntp_mid = sr_ntp_mid;
        self.last_sr_recv_us = now_us;
    }

    /// Records an incoming RTP packet and updates missing-sequence state.
    pub fn on_rtp_packet(&mut self, seq: u16, rtp_ts: u32, clock_hz: u32, now_us: u64) {
        let now_ms = now_us / 1000;
        self.received_total = self.received_total.wrapping_add(1);

        if clock_hz > 0 {
            let arrival_ts = ((now_us as u128 * clock_hz as u128) / 1_000_000) as i64;
            let transit = arrival_ts - rtp_ts as i64;
            if let Some(prev) = self.last_transit {
                let d = (transit - prev).abs() as f64;
                self.jitter_est += (d - self.jitter_est) / 16.0;
            }
            self.last_transit = Some(transit);
        }

        if !self.initialized {
            self.initialized = true;
            self.base_seq = seq;
            self.highest_seq = seq;
            return;
        }

        let delta = seq.wrapping_sub(self.highest_seq) as i16;
        if delta > 0 {
            if seq < self.highest_seq {
                self.cycles = self.cycles.wrapping_add(1 << 16);
            }
            let gap = delta as usize - 1;
            if gap > MAX_NACK_SEQS {
                // Excessive jump: abandon NACK list and request keyframe via PLI.
                self.missing.clear();
                self.needs_pli = true;
            } else if gap > 0 {
                for step in 1..=(gap as u16) {
                    let miss_seq = self.highest_seq.wrapping_add(step);
                    if self.missing.len() < MAX_NACK_SEQS {
                        self.missing.push(MissingSeqEntry {
                            seq: miss_seq,
                            first_seen_ms: now_ms,
                            last_nack_ms: 0,
                            retries: 0,
                        });
                    }
                }
            }
            self.highest_seq = seq;
        } else if delta < 0 {
            self.missing.retain(|e| e.seq != seq);
        }
    }

    /// Collects due missing sequence numbers for Generic NACK generation.
    pub fn collect_nack_list(&mut self, now_ms: u64, cooldown_ms: u64) -> Vec<u16> {
        let mut out = Vec::new();
        self.missing.retain(|e| {
            let age = now_ms.saturating_sub(e.first_seen_ms);
            age <= 1000 && e.retries < 10
        });
        for e in &mut self.missing {
            if e.retries == 0 || now_ms.saturating_sub(e.last_nack_ms) >= cooldown_ms {
                out.push(e.seq);
                e.last_nack_ms = now_ms;
                e.retries = e.retries.saturating_add(1);
            }
        }
        out
    }

    pub fn missing_count(&self) -> usize {
        self.missing.len()
    }

    /// Builds an RTCP Report Block snapshot for RR emission.
    pub fn build_report_block(&mut self, media_ssrc: u32, now_us: u64) -> RtcpReportBlock {
        let ext_max = self.cycles | (self.highest_seq as u32);
        let expected = if self.initialized {
            ext_max.wrapping_sub(self.base_seq as u32).wrapping_add(1)
        } else {
            0
        };
        let expected_interval = expected.wrapping_sub(self.expected_prior);
        self.expected_prior = expected;
        let received_interval = self.received_total.wrapping_sub(self.received_prior);
        self.received_prior = self.received_total;

        let lost_interval = expected_interval as i64 - received_interval as i64;
        let fraction_lost = if expected_interval == 0 || lost_interval <= 0 {
            0
        } else {
            ((lost_interval * 256) / expected_interval as i64).min(255) as u8
        };
        let cumulative_lost = expected as i64 - self.received_total as i64;
        let dlsr = if self.last_sr_ntp_mid != 0 && now_us >= self.last_sr_recv_us {
            let dt_us = now_us - self.last_sr_recv_us;
            ((dt_us as u128 * 65536) / 1_000_000) as u32
        } else {
            0
        };

        RtcpReportBlock {
            media_ssrc,
            fraction_lost,
            cumulative_lost: cumulative_lost.clamp(-0x0080_0000, 0x007F_FFFF) as i32,
            extended_highest_seq: ext_max,
            jitter: self.jitter_est.max(0.0) as u32,
            lsr: self.last_sr_ntp_mid,
            dlsr,
        }
    }
}

const TWCC_RX_RING: usize = 4096;
const TWCC_RX_MASK: usize = TWCC_RX_RING - 1;

#[derive(Debug, Clone, Copy, Default)]
struct TwccRxSlot {
    seq: u16,
    recv_us: i64,
    valid: bool,
}

/// Receiver-side TWCC arrival recorder and RTCP TWCC feedback (PT=205, FMT=15) builder.
pub struct TwccReceiver {
    ring: Box<[TwccRxSlot]>,
    has_rx: bool,
    highest_seq: u16,
    next_fb_seq: u16,
    fb_pkt_count: u8,
}

impl Default for TwccReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl TwccReceiver {
    pub fn new() -> Self {
        Self {
            ring: vec![TwccRxSlot::default(); TWCC_RX_RING].into_boxed_slice(),
            has_rx: false,
            highest_seq: 0,
            next_fb_seq: 0,
            fb_pkt_count: 0,
        }
    }

    pub fn record_packet(&mut self, twcc_seq: u16, recv_time_us: i64) {
        let slot = &mut self.ring[(twcc_seq as usize) & TWCC_RX_MASK];
        slot.seq = twcc_seq;
        slot.recv_us = recv_time_us;
        slot.valid = true;

        if !self.has_rx {
            self.has_rx = true;
            self.highest_seq = twcc_seq;
            self.next_fb_seq = twcc_seq;
        } else if (twcc_seq.wrapping_sub(self.highest_seq) as i16) > 0 {
            self.highest_seq = twcc_seq;
        }
    }

    /// Builds an RTCP TWCC feedback packet covering pending received/missing packets.
    ///
    /// Uses Run-Length chunks for uniform runs and 1-bit or 2-bit Status Vector chunks otherwise.
    pub fn build_feedback(
        &mut self,
        sender_ssrc: u32,
        media_ssrc: u32,
        out: &mut [u8],
    ) -> Option<usize> {
        if !self.has_rx || out.len() < 24 {
            return None;
        }
        let diff = self.highest_seq.wrapping_sub(self.next_fb_seq) as i16;
        if diff < 0 {
            return None;
        }
        let mut count = (diff as usize) + 1;
        if count > 400 {
            self.next_fb_seq = self.highest_seq.wrapping_sub(399);
            count = 400;
        }
        let base_seq = self.next_fb_seq;

        let mut first_recv_us: Option<i64> = None;
        for i in 0..count {
            let seq = base_seq.wrapping_add(i as u16);
            let slot = self.ring[(seq as usize) & TWCC_RX_MASK];
            if slot.valid && slot.seq == seq {
                first_recv_us = Some(slot.recv_us);
                break;
            }
        }
        let first_recv_us = first_recv_us?;

        let ref_64ms = first_recv_us.div_euclid(64_000);
        let mut cur_us = ref_64ms * 64_000;

        let mut syms = Vec::with_capacity(count);
        let mut deltas = Vec::with_capacity(count);
        for i in 0..count {
            let seq = base_seq.wrapping_add(i as u16);
            let slot = self.ring[(seq as usize) & TWCC_RX_MASK];
            if slot.valid && slot.seq == seq {
                let d250 = (slot.recv_us - cur_us) / 250;
                if (0..=255).contains(&d250) {
                    syms.push(1u8);
                    deltas.push(d250 as i16);
                    cur_us += d250 * 250;
                } else {
                    let clamped = d250.clamp(i16::MIN as i64, i16::MAX as i64) as i16;
                    syms.push(2u8);
                    deltas.push(clamped);
                    cur_us += (clamped as i64) * 250;
                }
            } else {
                syms.push(0u8);
                deltas.push(0i16);
            }
        }

        // Encode status chunks compactly: Run-Length when run >= 7, 1-bit vector when all <= 1, else 2-bit vector.
        let mut chunks: Vec<u16> = Vec::new();
        let mut idx = 0usize;
        while idx < count {
            let sym = syms[idx];
            let mut run = 1usize;
            while idx + run < count && syms[idx + run] == sym && run < 0x1FFF {
                run += 1;
            }
            if run >= 7 || idx + run == count {
                chunks.push(((sym as u16) << 13) | (run as u16));
                idx += run;
                continue;
            }

            let rem = count - idx;
            let can_1bit = syms[idx..idx + rem.min(14)].iter().all(|&s| s <= 1);
            if can_1bit {
                let n = rem.min(14);
                let mut chunk = 0x8000u16;
                for k in 0..n {
                    chunk |= (syms[idx + k] as u16) << (13 - k);
                }
                chunks.push(chunk);
                idx += n;
            } else {
                let n = rem.min(7);
                let mut chunk = 0xC000u16;
                for k in 0..n {
                    chunk |= (syms[idx + k] as u16) << (12 - 2 * k);
                }
                chunks.push(chunk);
                idx += n;
            }
        }

        let delta_bytes: usize = syms
            .iter()
            .map(|&s| match s {
                1 => 1,
                2 => 2,
                _ => 0,
            })
            .sum();
        let raw_len = 20 + chunks.len() * 2 + delta_bytes;
        let padded_len = (raw_len + 3) & !3;
        if padded_len > out.len() {
            return None;
        }
        let pad_bytes = padded_len - raw_len;

        out[0] = if pad_bytes > 0 { 0xAF } else { 0x8F };
        out[1] = 205;
        wr_be16(&mut out[2..4], ((padded_len / 4) - 1) as u16);
        wr_be32(&mut out[4..8], sender_ssrc);
        wr_be32(&mut out[8..12], media_ssrc);
        wr_be16(&mut out[12..14], base_seq);
        wr_be16(&mut out[14..16], count as u16);
        let ref24 = (ref_64ms as u32) & 0x00FF_FFFF;
        out[16] = ((ref24 >> 16) & 0xFF) as u8;
        out[17] = ((ref24 >> 8) & 0xFF) as u8;
        out[18] = (ref24 & 0xFF) as u8;
        out[19] = self.fb_pkt_count;
        self.fb_pkt_count = self.fb_pkt_count.wrapping_add(1);

        let mut off = 20;
        for c in chunks {
            wr_be16(&mut out[off..off + 2], c);
            off += 2;
        }
        for i in 0..count {
            if syms[i] == 1 {
                out[off] = deltas[i] as u8;
                off += 1;
            } else if syms[i] == 2 {
                wr_be16(&mut out[off..off + 2], deltas[i] as u16);
                off += 2;
            }
        }
        if pad_bytes > 0 {
            for b in &mut out[off..padded_len - 1] {
                *b = 0;
            }
            out[padded_len - 1] = pad_bytes as u8;
        }

        self.next_fb_seq = self.highest_seq.wrapping_add(1);
        Some(padded_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slab_capacity_drops_and_wraparound() {
        assert_eq!(SLAB_SLOTS, 1024);
        let mut slab = VideoTxSlab::new();

        for seq in 0..SLAB_SLOTS as u32 {
            let (widx, buf) = slab.acquire_write().unwrap();
            assert_eq!(buf.as_ptr() as usize % 4, 0);
            buf[..4].copy_from_slice(&seq.to_le_bytes());
            slab.commit_write(widx, 4, 1000 + seq as u64);
        }
        assert_eq!(slab.drops(), 0);
        assert!(slab.acquire_write().is_none());
        assert!(slab.acquire_write().is_none());
        assert_eq!(slab.drops(), 2);

        for expected in 0..512u32 {
            let (ridx, slot) = slab.peek_slot().unwrap();
            assert_eq!(slot.len, 4);
            assert_eq!(slot.enqueue_ms, 1000 + expected as u64);
            let got = u32::from_le_bytes([slot.data[0], slot.data[1], slot.data[2], slot.data[3]]);
            assert_eq!(got, expected);
            slab.release_read(ridx);
        }

        for seq in 1024..1536u32 {
            let (widx, buf) = slab.acquire_write().unwrap();
            assert_eq!(buf.as_ptr() as usize % 4, 0);
            buf[..4].copy_from_slice(&seq.to_le_bytes());
            slab.commit_write(widx, 4, 1000 + seq as u64);
        }
        assert_eq!(slab.drops(), 2);
        assert!(slab.acquire_write().is_none());
        assert_eq!(slab.drops(), 3);

        for expected in 512..1536u32 {
            let (ridx, slot) = slab.peek_slot().unwrap();
            assert_eq!(slot.len, 4);
            assert_eq!(slot.enqueue_ms, 1000 + expected as u64);
            let got = u32::from_le_bytes([slot.data[0], slot.data[1], slot.data[2], slot.data[3]]);
            assert_eq!(got, expected);
            slab.release_read(ridx);
        }
        assert!(slab.peek_slot().is_none());
    }

    #[test]
    fn test_h264_packetize_and_depacketize_roundtrip() {
        let mut sender = RtpSender::new(0xAABB_CCDD, 104, 1180);
        let mut pkts: Vec<Vec<u8>> = Vec::new();

        let mut sps = [0x42u8; 16];
        sps[0] = 0x47; // NRI=2, SPS
        let mut pps = [0x24u8; 8];
        pps[0] = 0x28; // NRI=1, PPS

        let mut avcc_idr = vec![0u8; 4 + 3000];
        avcc_idr[2] = (3000u16 >> 8) as u8;
        avcc_idr[3] = (3000u16 & 0xFF) as u8;
        avcc_idr[4] = 0x65;
        for i in 1..3000 {
            avcc_idr[4 + i] = (i & 0xFF) as u8;
        }

        let n = sender
            .packetize_h264(&avcc_idr, true, 90_000, true, Some(&sps), Some(&pps), &mut pkts)
            .unwrap();
        assert_eq!(n, 4);
        assert_eq!(pkts.len(), 4);

        // STAP-A: M=0, NRI=max(2,1)=2 -> 0x58
        assert_eq!(pkts[0][1] & 0x80, 0);
        assert_eq!(pkts[0][1] & 0x7F, 104);
        assert_eq!(pkts[0][12], 0x40 | 24);

        // FU-A fragments
        assert_eq!(pkts[1][12] & 0x1F, 28);
        assert_eq!(pkts[1][13] & 0xE0, 0x80);
        assert_eq!(pkts[1][13] & 0x1F, 5);
        assert_eq!(pkts[2][1] & 0x80, 0);
        assert_eq!(pkts[2][13] & 0xC0, 0x00);
        assert_eq!(pkts[3][1] & 0x80, 0x80);
        assert_eq!(pkts[3][13] & 0xC0, 0x40);

        // Depacketize and check exact Annex B reconstruction
        let mut dep = H264Depacketizer::new();
        let mut out_frame = None;
        for p in &pkts {
            let hdr = parse_rtp_header(p, 0, 0).unwrap();
            if let Some(f) = dep.push_rtp(p, &hdr) {
                out_frame = Some(f);
            }
        }
        let f = out_frame.unwrap();
        assert!(f.is_keyframe);
        assert_eq!(f.rtp_ts, 90_000);
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&sps);
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&pps);
        expected.extend_from_slice(&[0, 0, 0, 1]);
        expected.extend_from_slice(&avcc_idr[4..]);
        assert_eq!(f.data, expected);
    }

    #[test]
    fn test_h264_avcc_edge_cases_and_playout_delay_ext() {
        let mut sender = RtpSender::new(0xAABB_CCDD, 104, 1180);
        let mut pkts: Vec<Vec<u8>> = Vec::new();

        // AVCC with 300-byte NAL (00 00 01 2C) must not be misclassified as Annex B.
        let mut avcc_300 = vec![0x55u8; 4 + 300];
        avcc_300[0] = 0x00;
        avcc_300[1] = 0x00;
        avcc_300[2] = 0x01;
        avcc_300[3] = 0x2C;
        avcc_300[4] = 0x41;
        assert_eq!(
            sender
                .packetize_h264(&avcc_300, true, 91_000, false, None, None, &mut pkts)
                .unwrap(),
            1
        );
        assert_eq!(pkts[0].len(), 12 + 300);
        assert_eq!(pkts[0][12], 0x41);

        // AVCC with 1-byte NAL (00 00 00 01) followed by 10-byte NAL
        let mut avcc_1 = vec![0x77u8; 4 + 1 + 4 + 10];
        avcc_1[0..4].copy_from_slice(&1u32.to_be_bytes());
        avcc_1[4] = 0x09;
        avcc_1[5..9].copy_from_slice(&10u32.to_be_bytes());
        avcc_1[9] = 0x41;
        pkts.clear();
        assert_eq!(
            sender
                .packetize_h264(&avcc_1, true, 92_000, false, None, None, &mut pkts)
                .unwrap(),
            2
        );
        assert_eq!(pkts[0].len(), 13);
        assert_eq!(pkts[0][12], 0x09);
        assert_eq!(pkts[0][1] & 0x80, 0);
        assert_eq!(pkts[1].len(), 22);
        assert_eq!(pkts[1][12], 0x41);
        assert_eq!(pkts[1][1] & 0x80, 0x80);

        // Adversarial AVCC: overflow and truncated lengths
        let avcc_overflow = [0xFF, 0xFF, 0xFF, 0xFF, 0x41, 0, 0, 0];
        pkts.clear();
        assert_eq!(
            sender
                .packetize_h264(&avcc_overflow, true, 92_500, false, None, None, &mut pkts)
                .unwrap(),
            0
        );
        let avcc_trunc = [0x00, 0x00, 0x01, 0x00, 0x41, 0, 0, 0];
        assert_eq!(
            sender
                .packetize_h264(&avcc_trunc, true, 92_600, false, None, None, &mut pkts)
                .unwrap(),
            0
        );

        // 100 NALs in one frame
        let mut many_nals = vec![0u8; 100 * 8];
        for i in 0..100 {
            let o = i * 8;
            many_nals[o..o + 4].copy_from_slice(&4u32.to_be_bytes());
            many_nals[o + 4] = 0x41;
            many_nals[o + 5] = i as u8;
            many_nals[o + 6] = 0xAA;
            many_nals[o + 7] = 0xBB;
        }
        pkts.clear();
        assert_eq!(
            sender
                .packetize_h264(&many_nals, true, 93_000, false, None, None, &mut pkts)
                .unwrap(),
            100
        );
        for p in &pkts[..99] {
            assert_eq!(p[1] & 0x80, 0);
        }
        assert_eq!(pkts[99][1] & 0x80, 0x80);

        // Annex B + playout-delay extension (id=5)
        sender.set_playout_delay(5);
        let mut annexb = vec![0xAAu8; 4 + 200];
        annexb[0..4].copy_from_slice(&[0, 0, 0, 1]);
        annexb[4] = 0x41;
        pkts.clear();
        assert_eq!(
            sender
                .packetize_h264(&annexb, false, 94_000, false, None, None, &mut pkts)
                .unwrap(),
            1
        );
        assert_eq!(pkts[0][0], 0x90);
        assert_eq!(pkts[0][1] & 0x80, 0x80);
        assert_eq!(&pkts[0][12..16], &[0xBE, 0xDE, 0x00, 0x01]);
        assert_eq!(pkts[0][16], (5 << 4) | 2);
        assert_eq!(&pkts[0][17..20], &[0, 0, 0]);
        assert_eq!(pkts[0][20], 0x41);
        assert_eq!(pkts[0].len(), 220);
        let hdr = parse_rtp_header(&pkts[0], 0, 5).unwrap();
        assert_eq!(hdr.playout_delay, Some((0, 0)));
    }

    #[test]
    fn test_h265_multi_ext_rtx_and_depacketize() {
        let mut sender = RtpSender::new(0xCAFE_BABE, 108, 1180);
        sender.set_playout_delay(5);
        sender.set_twcc(3);
        assert_eq!(sender.header_len(), 24);
        assert_eq!(sender.twcc_offset(), 21);

        let vps = [0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60, 0, 0, 3, 0];
        let hsps = [0x42, 0x01, 0x01, 0x01, 0x60, 0, 0, 3, 0, 0x90];
        let hpps = [0x44, 0x01, 0xC1, 0x72, 0xB4, 0x62, 0x40, 0];

        let mut hvcc_idr = vec![0u8; 4 + 2600];
        hvcc_idr[0..4].copy_from_slice(&2600u32.to_be_bytes());
        hvcc_idr[4] = 19 << 1;
        hvcc_idr[5] = 0x01;
        for i in 2..2600 {
            hvcc_idr[4 + i] = (i & 0xFF) as u8;
        }

        let mut pkts: Vec<Vec<u8>> = Vec::new();
        let n = sender
            .packetize_h265(
                &hvcc_idr,
                true,
                180_000,
                true,
                Some(&vps),
                Some(&hsps),
                Some(&hpps),
                &mut pkts,
            )
            .unwrap();
        assert_eq!(n, 4);
        assert_eq!(pkts[0][0], 0x90);
        assert_eq!(&pkts[0][12..16], &[0xBE, 0xDE, 0x00, 0x02]);
        assert_eq!(pkts[0][16], (5 << 4) | 2);
        assert_eq!(pkts[0][20], (3 << 4) | 1);
        assert_eq!(pkts[0][23], 0x00);
        assert_eq!((pkts[0][24] >> 1) & 0x3F, 48);
        assert_eq!(pkts[0][25] & 0x07, 1);
        assert_eq!(pkts[1][26], 0x80 | 19);
        assert_eq!(pkts[2][26], 19);
        assert_eq!(pkts[3][26], 0x40 | 19);
        assert_eq!(pkts[3][1] & 0x80, 0x80);

        // RTX build & unwrap roundtrip
        let orig_hdr = 24usize;
        let orig_pay = pkts[1].len() - orig_hdr;
        let mut rtx_out = [0u8; 1500];
        let rtx_len = build_rtx_packet(
            &pkts[1],
            orig_hdr,
            orig_pay,
            109,
            0xDEAD_BEEF,
            42,
            21,
            0x1234,
            &mut rtx_out,
        )
        .unwrap();
        assert_eq!(rtx_len, orig_hdr + 2 + orig_pay);
        assert_eq!(rtx_out[1] & 0x7F, 109);
        assert_eq!(rd_be16(&rtx_out[2..4]), 42);
        assert_eq!(rd_be32(&rtx_out[8..12]), 0xDEAD_BEEF);
        assert_eq!(rd_be16(&rtx_out[21..23]), 0x1234);
        assert_eq!(&rtx_out[24..26], &pkts[1][2..4]);

        let mut unwrapped = [0u8; 1500];
        let (ulen, orig_seq) =
            unwrap_rtx_packet(&rtx_out[..rtx_len], 108, 0xCAFE_BABE, &mut unwrapped).unwrap();
        assert_eq!(ulen, pkts[1].len());
        assert_eq!(orig_seq, rd_be16(&pkts[1][2..4]));
        assert_eq!(&unwrapped[24..ulen], &pkts[1][24..]);

        // Adversarial RTX checks
        assert!(build_rtx_packet(
            &pkts[1],
            orig_hdr,
            orig_pay,
            109,
            0xDEAD_BEEF,
            42,
            21,
            0x1234,
            &mut rtx_out[..orig_hdr + 2 + orig_pay - 1],
        )
        .is_err());
        assert!(build_rtx_packet(
            &pkts[1],
            8,
            orig_pay,
            109,
            0xDEAD_BEEF,
            42,
            21,
            0x1234,
            &mut rtx_out,
        )
        .is_err());

        // Depacketize H.265 back to Annex B and verify
        let mut dep = H265Depacketizer::new();
        let mut out_frame = None;
        for p in &pkts {
            let hdr = parse_rtp_header(p, 3, 5).unwrap();
            if let Some(f) = dep.push_rtp(p, &hdr) {
                out_frame = Some(f);
            }
        }
        let f = out_frame.unwrap();
        assert!(f.is_keyframe);
        let mut expected = Vec::new();
        for nal in [&vps[..], &hsps[..], &hpps[..], &hvcc_idr[4..]] {
            expected.extend_from_slice(&[0, 0, 0, 1]);
            expected.extend_from_slice(nal);
        }
        assert_eq!(f.data, expected);

        // Oversized VPS+SPS+PPS fallback to 3 single NALs + 1 IDR
        let mut big_vps = [0x40u8; 500];
        big_vps[1] = 0x01;
        let mut big_sps = [0x42u8; 500];
        big_sps[1] = 0x01;
        let mut big_pps = [0x44u8; 500];
        big_pps[1] = 0x01;
        let mut small_idr = [0x99u8; 20];
        small_idr[0..4].copy_from_slice(&16u32.to_be_bytes());
        small_idr[4] = 19 << 1;
        small_idr[5] = 0x01;
        pkts.clear();
        let n2 = sender
            .packetize_h265(
                &small_idr,
                true,
                182_000,
                true,
                Some(&big_vps),
                Some(&big_sps),
                Some(&big_pps),
                &mut pkts,
            )
            .unwrap();
        assert_eq!(n2, 4);
        assert_eq!(pkts[0].len(), 524);
        assert_eq!(pkts[1].len(), 524);
        assert_eq!(pkts[2].len(), 524);
        assert_eq!(pkts[3].len(), 40);
    }

    #[test]
    fn test_generic_frame_and_opus_roundtrip() {
        let mut sender = RtpSender::new(0x1234_5678, DEFAULT_GENERIC_PT, 1180);
        sender.set_twcc(3);
        let payload: Vec<u8> = (0..4000).map(|i| (i % 251) as u8).collect();
        let mut pkts: Vec<Vec<u8>> = Vec::new();
        let n = sender
            .packetize_generic_frame(&payload, 90_000, true, 3, &mut pkts)
            .unwrap();
        assert!(n >= 4);

        let mut dep = GenericFrameDepacketizer::new();
        let mut got = None;
        for (i, p) in pkts.iter_mut().enumerate() {
            assert!(stamp_twcc_seq(p, sender.twcc_offset(), 100 + i as u16));
            let hdr = parse_rtp_header(p, 3, 0).unwrap();
            assert_eq!(hdr.twcc_seq, Some(100 + i as u16));
            if let Some(f) = dep.push_rtp(p, &hdr) {
                got = Some(f);
            }
        }
        let frame = got.unwrap();
        assert_eq!(frame.data, payload);
        assert!(frame.is_keyframe);
        assert_eq!(frame.codec_id, 3);

        // Opus audio ring + packetize/depacketize
        let mut audio_ring = AudioTxRing::new();
        let opus_bytes = [0xFCu8, 0x01, 0x02, 0x03, 0x04];
        audio_ring.push(&opus_bytes, 48_000).unwrap();
        let mut audio_sender = RtpSender::new(0x9999_0001, 111, 512);
        let slot = audio_ring.peek().unwrap();
        let mut pkt = [0u8; 512];
        let plen = audio_sender
            .packetize_opus(&slot.data[..slot.len as usize], slot.rtp_ts, 1000, &mut pkt)
            .unwrap();
        audio_ring.release();
        let ahdr = parse_rtp_header(&pkt[..plen], 0, 0).unwrap();
        assert!(ahdr.marker);
        let apkt = depacketize_opus(&pkt[..plen], &ahdr).unwrap();
        assert_eq!(apkt.data, opus_bytes);
    }

    #[test]
    fn test_rtcp_sr_rr_nack_pli_fir_and_history() {
        let mut sender = RtpSender::new(0xAABB_CCDD, 104, 1180);
        sender.last_rtp_ts = 94_000;
        sender.last_rtp_mono_ms = 10_000;
        let mut sr = [0u8; 64];
        let sr_len = build_rtcp_sr(&sender, 1_700_000_000_000_000, 10_500, &mut sr).unwrap();
        assert_eq!(sr_len, 28);
        assert_eq!(rd_be32(&sr[16..20]), 94_000 + 500 * 90);

        // FIR deduplication + SSRC filtering
        let mut fir_state = RtcpFirState::default();
        let mut pli_buf = [0u8; 12];
        let mut fir_buf = [0u8; 20];
        build_rtcp_pli(1, 0xAABB_CCDD, &mut pli_buf).unwrap();
        build_rtcp_fir(1, 0xAABB_CCDD, 1, &mut fir_buf).unwrap();
        let mut compound = Vec::new();
        compound.extend_from_slice(&pli_buf);
        compound.extend_from_slice(&fir_buf);

        let ev = parse_rtcp_compound(&compound, 0xAABB_CCDD, 1_700_000_000_000_000, Some(&mut fir_state));
        assert!(ev.got_pli && ev.got_fir);
        let ev_dup = parse_rtcp_compound(&fir_buf, 0xAABB_CCDD, 1_700_000_000_000_000, Some(&mut fir_state));
        assert!(!ev_dup.got_fir);
        build_rtcp_fir(1, 0xAABB_CCDD, 2, &mut fir_buf).unwrap();
        let ev_next = parse_rtcp_compound(&fir_buf, 0xAABB_CCDD, 1_700_000_000_000_000, Some(&mut fir_state));
        assert!(ev_next.got_fir);

        // NACK wraparound around 0xFFFF + 256 cap
        let mut nack_buf = [0u8; 64];
        let nlen = build_rtcp_nack(1, 0xCAFE_BABE, &[0xFFFF, 0x0000, 0x0002], &mut nack_buf).unwrap();
        let nev = parse_rtcp_compound(&nack_buf[..nlen], 0xCAFE_BABE, 0, None);
        assert!(nev.got_nack);
        assert_eq!(nev.nack_seqs, vec![0xFFFF, 0x0000, 0x0002]);

        // Receiver tracker + RR RTT roundtrip
        let mut tracker = RtpRecvTracker::new();
        tracker.on_rtp_packet(10, 90_000, 90_000, 1_000_000);
        tracker.on_rtp_packet(13, 93_000, 90_000, 1_033_000);
        let missing = tracker.collect_nack_list(1033, 20);
        assert_eq!(missing, vec![11, 12]);
        tracker.on_rtp_packet(11, 91_000, 90_000, 1_040_000);
        assert_eq!(tracker.missing_count(), 1);

        let sr_ev = parse_rtcp_compound(&sr[..sr_len], 0xAABB_CCDD, 0, None);
        assert!(sr_ev.got_sr);
        tracker.on_sr(sr_ev.sr_ntp_mid, 1_000_000);
        let rb = tracker.build_report_block(0xAABB_CCDD, 1_010_000);
        let mut rr = [0u8; 32];
        build_rtcp_rr(1, &rb, &mut rr).unwrap();
        // 30 ms later -> ~20 ms RTT after 10 ms DLSR
        let rr_ev = parse_rtcp_compound(&rr, 0xAABB_CCDD, 1_700_000_000_030_000, None);
        assert!(rr_ev.got_rr);
        let rtt = rr_ev.rtt_ms.unwrap();
        assert!((18.0..=22.0).contains(&rtt), "rtt={rtt}");

        // History ring RTX cooldown & max batch
        let mut hist = RtpHistoryRing::new();
        let mut raw = [0u8; 64];
        raw[0] = 0x80;
        raw[1] = 104;
        wr_be16(&mut raw[2..4], 500);
        wr_be32(&mut raw[8..12], 0xAABB_CCDD);
        hist.record(&raw, 12, 0, 1000);
        let mut rtx_seq = 1u16;
        let mut twcc_seq = 1u16;
        let mut count = 0;
        let s1 = hist.process_nack(&[500], 105, 0xDEAD, &mut rtx_seq, &mut twcc_seq, 1010, |_, _| {
            count += 1;
            true
        });
        assert_eq!(s1, 1);
        // Within 20 ms cooldown -> skipped
        let s2 = hist.process_nack(&[500], 105, 0xDEAD, &mut rtx_seq, &mut twcc_seq, 1025, |_, _| {
            count += 1;
            true
        });
        assert_eq!(s2, 0);
        // After 20 ms cooldown -> resent
        let s3 = hist.process_nack(&[500], 105, 0xDEAD, &mut rtx_seq, &mut twcc_seq, 1031, |_, _| {
            count += 1;
            true
        });
        assert_eq!(s3, 1);
        assert_eq!(count, 2);
    }

    #[test]
    fn test_twcc_receiver_builds_valid_feedback() {
        let mut rx = TwccReceiver::new();
        rx.record_packet(10, 1_000_000);
        rx.record_packet(11, 1_002_000);
        // seq 12 lost
        rx.record_packet(13, 1_006_000);
        rx.record_packet(14, 1_008_000);

        let mut buf = [0u8; 256];
        let len = rx.build_feedback(0x1111, 0x2222, &mut buf).unwrap();
        assert!(len >= 24 && len % 4 == 0);
        assert_eq!(buf[0] & 0x1F, 15);
        assert_eq!(buf[1], 205);
        assert_eq!(rd_be16(&buf[12..14]), 10);
        assert_eq!(rd_be16(&buf[14..16]), 5);
    }
}
