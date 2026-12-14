//! Token-Bucket RTP Pacer for TailRTC.
//!
//! Faithful port of `tailrtc_media.c`'s pacing and backpressure engine:
//! - Dynamic pacing multipliers: 2.5x clean, 1.75x post-overuse, 1.25x in-overuse.
//! - Clean-LAN (`rtt < 15 ms`) 256 KiB burst floor and mid-frame completion without pacing pause.
//! - WAN clean burst `24..32 KiB`, overuse burst `8..24 KiB`.
//! - RTX budget deduction floor `max(-0.25 * max_burst, -4096.0)`.
//! - Stale-queue flush (`> 1000 ms`) and socket-stall drop (`> 150 ms`) with keyframe request.

use crate::tailrtc::bwe::{BwUsage, Bwe, RateState};
use crate::tailrtc::rtp_rtcp::{VideoTxSlab, RTP_HDR_LEN};

pub const PACER_STALE_QUEUE_MS: u64 = 1000;
pub const PACER_SOCKET_STALL_MS: u64 = 150;
pub const PACER_MIN_WAIT_US: u64 = 50;
pub const PACER_MAX_WAIT_US: u64 = 15_000;
pub const PACER_MAX_REFILL_DT_US: u64 = 50_000;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PacerParams {
    pub pacing_bps: f64,
    pub max_burst_bytes: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacerBackpressure {
    None = 0,
    WouldBlock = 1,
    NoBufs = 2,
    Paced = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacerDecision {
    Send,
    Wait { wait_us: u64 },
    FlushStaleAndRequestKeyframe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressureAction {
    Backoff(PacerBackpressure),
    DropStaleAndRequestKeyframe { max_age_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Sent(usize),
    WouldBlock,
    NoBufs,
    FatalDrop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainResult {
    pub backpressure: PacerBackpressure,
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub dropped_packets: u64,
    pub request_keyframe: bool,
    pub next_wait_us: u64,
}

#[inline]
fn rtp_header_ts(hdr: &[u8]) -> u32 {
    u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]])
}

#[derive(Debug, Clone)]
pub struct TokenBucketPacer {
    pub tokens_bytes: f64,
    pub last_refill_us: u64,
    pub next_wait_us: u64,
    pub tx_mid_frame: bool,
    pub tx_mid_frame_ts: u32,
    pub socket_stall_since_ms: u64,
}

impl Default for TokenBucketPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenBucketPacer {
    pub fn new() -> Self {
        Self {
            tokens_bytes: 0.0,
            last_refill_us: 0,
            next_wait_us: 0,
            tx_mid_frame: false,
            tx_mid_frame_ts: 0,
            socket_stall_since_ms: 0,
        }
    }

    pub fn reset(&mut self) {
        self.tokens_bytes = 0.0;
        self.last_refill_us = 0;
        self.next_wait_us = 0;
        self.tx_mid_frame = false;
        self.tx_mid_frame_ts = 0;
        self.socket_stall_since_ms = 0;
    }

    pub fn compute_params(bwe: &Bwe, rtt_ms: f64) -> PacerParams {
        let target_bps = if bwe.target_bps > 0 {
            bwe.target_bps as f64
        } else {
            4_000_000.0
        };
        let in_overuse =
            bwe.bw_state == BwUsage::Overuse || bwe.rate_state == RateState::Decrease;
        let pacing_mult = if in_overuse {
            1.25
        } else if bwe.had_overuse {
            1.75
        } else {
            2.5
        };
        let pacing_floor = if in_overuse {
            1_000_000.0
        } else if bwe.had_overuse {
            1_500_000.0
        } else {
            2_500_000.0
        };
        let pacing_bps = (target_bps * pacing_mult).max(pacing_floor);

        let max_burst_bytes = if in_overuse {
            let floor_bytes = ((target_bps / 8.0) * 0.060).clamp(8_192.0, 24_576.0);
            ((pacing_bps / 8.0) * 0.015).max(floor_bytes)
        } else if !bwe.had_overuse {
            let clean_floor = if rtt_ms < 15.0 { 262_144.0 } else { 24_576.0 };
            let mut mb = ((pacing_bps / 8.0) * 0.040).max(clean_floor);
            if rtt_ms >= 15.0 && mb > 32_768.0 {
                mb = 32_768.0;
            }
            mb
        } else {
            let floor_bytes = ((target_bps / 8.0) * 0.060).clamp(12_288.0, 65_536.0);
            ((pacing_bps / 8.0) * 0.040).max(floor_bytes)
        };

        PacerParams {
            pacing_bps,
            max_burst_bytes,
        }
    }

    pub fn is_clean_lan(bwe: &Bwe, rtt_ms: f64, now_us: u64) -> bool {
        let in_overuse =
            bwe.bw_state == BwUsage::Overuse || bwe.rate_state == RateState::Decrease;
        let recovered = !bwe.had_overuse
            || (bwe.last_decrease_us > 0 && (now_us as i64) > bwe.last_decrease_us + 1_500_000);
        !in_overuse
            && rtt_ms < 15.0
            && bwe.qdelay_ms < 15.0
            && bwe.last_loss_rate < 0.02
            && recovered
    }

    pub fn refill(&mut self, bwe: &Bwe, rtt_ms: f64, now_us: u64) -> PacerParams {
        self.next_wait_us = 0;
        let params = Self::compute_params(bwe, rtt_ms);
        if self.last_refill_us == 0 {
            self.last_refill_us = now_us;
            self.tokens_bytes = params.max_burst_bytes;
        }
        let dt_us = now_us
            .saturating_sub(self.last_refill_us)
            .min(PACER_MAX_REFILL_DT_US);
        self.last_refill_us = now_us;

        self.tokens_bytes += (params.pacing_bps / 8.0) * (dt_us as f64 / 1e6);
        if self.tokens_bytes > params.max_burst_bytes {
            self.tokens_bytes = params.max_burst_bytes;
        }
        params
    }

    /// Evaluates whether the head slab slot may be sent now, must wait, or triggers a stale flush.
    #[allow(clippy::too_many_arguments)]
    pub fn check_slot(
        &mut self,
        slot_data: &[u8],
        enqueue_ms: u64,
        now_ms: u64,
        now_us: u64,
        bwe: &Bwe,
        rtt_ms: f64,
        params: &PacerParams,
    ) -> PacerDecision {
        if self.tokens_bytes >= 0.0 {
            return PacerDecision::Send;
        }

        if now_ms > enqueue_ms && (now_ms - enqueue_ms) > PACER_STALE_QUEUE_MS {
            return PacerDecision::FlushStaleAndRequestKeyframe;
        }

        if self.tx_mid_frame
            && (slot_data.len() < RTP_HDR_LEN || rtp_header_ts(slot_data) != self.tx_mid_frame_ts)
        {
            self.tx_mid_frame = false;
        }

        let clean_lan = Self::is_clean_lan(bwe, rtt_ms, now_us);
        if clean_lan && self.tx_mid_frame {
            return PacerDecision::Send;
        }

        let deficit_bytes = -self.tokens_bytes;
        let bytes_per_us = (params.pacing_bps / 8.0) / 1e6;
        let wait_us = if bytes_per_us > 0.0 {
            ((deficit_bytes / bytes_per_us) as u64).saturating_add(1)
        } else {
            1000
        }
        .clamp(PACER_MIN_WAIT_US, PACER_MAX_WAIT_US);
        self.next_wait_us = wait_us;
        PacerDecision::Wait { wait_us }
    }

    pub fn on_stale_flushed(&mut self, max_burst_bytes: f64) {
        self.tx_mid_frame = false;
        self.tokens_bytes = max_burst_bytes;
    }

    /// Updates mid-frame tracking and deducts sent bytes from the token bucket.
    pub fn on_packet_sent(&mut self, sent_bytes: usize, rtp_hdr: &[u8], max_burst_bytes: f64) {
        self.socket_stall_since_ms = 0;
        if rtp_hdr.len() >= RTP_HDR_LEN && (rtp_hdr[1] & 0x80) == 0 {
            self.tx_mid_frame = true;
            self.tx_mid_frame_ts = rtp_header_ts(rtp_hdr);
        } else {
            self.tx_mid_frame = false;
        }
        self.tokens_bytes -= sent_bytes as f64;
        if self.tokens_bytes < -max_burst_bytes {
            self.tokens_bytes = -max_burst_bytes;
        }
    }

    /// Deducts RTX bytes from the token bucket with floor `max(-0.25 * max_burst, -4096)`.
    pub fn deduct_rtx(&mut self, sent_bytes: usize, max_burst_bytes: f64) {
        self.tokens_bytes -= sent_bytes as f64;
        let rtx_floor = (-max_burst_bytes * 0.25).max(-4096.0);
        if self.tokens_bytes < rtx_floor {
            self.tokens_bytes = rtx_floor;
        }
    }

    /// Tracks socket EAGAIN/ENOBUFS stall duration and triggers stale drop after 150 ms.
    pub fn on_socket_backpressure(&mut self, now_ms: u64, is_nobufs: bool) -> BackpressureAction {
        if self.socket_stall_since_ms == 0 {
            self.socket_stall_since_ms = now_ms;
        }
        if now_ms > self.socket_stall_since_ms
            && (now_ms - self.socket_stall_since_ms) > PACER_SOCKET_STALL_MS
        {
            self.socket_stall_since_ms = 0;
            self.tx_mid_frame = false;
            return BackpressureAction::DropStaleAndRequestKeyframe {
                max_age_ms: PACER_SOCKET_STALL_MS,
            };
        }
        BackpressureAction::Backoff(if is_nobufs {
            PacerBackpressure::NoBufs
        } else {
            PacerBackpressure::WouldBlock
        })
    }

    /// Drains queued video packets from `slab` using the token bucket and a caller-supplied sender.
    ///
    /// `try_send` receives `(slot_idx, slot_data, hdr_len, twcc_offset)` and performs history
    /// recording, TWCC stamping, SRTP protect, and non-blocking UDP send.
    pub fn drain_slab<F>(
        &mut self,
        slab: &mut VideoTxSlab,
        bwe: &Bwe,
        rtt_ms: f64,
        now_us: u64,
        now_ms: u64,
        mut try_send: F,
    ) -> DrainResult
    where
        F: FnMut(u32, &mut [u8], usize, u8, u8) -> SendOutcome,
    {
        let params = self.refill(bwe, rtt_ms, now_us);
        let mut backpressure = PacerBackpressure::None;
        let mut sent_packets = 0u64;
        let mut sent_bytes = 0u64;
        let mut dropped_packets = 0u64;
        let mut request_keyframe = false;

        while let Some((_idx, slot)) = slab.peek_slot() {
            let slot_len = slot.len as usize;
            let enqueue_ms = slot.enqueue_ms;
            let decision = self.check_slot(
                &slot.data[..slot_len.min(slot.data.len())],
                enqueue_ms,
                now_ms,
                now_us,
                bwe,
                rtt_ms,
                &params,
            );
            match decision {
                PacerDecision::FlushStaleAndRequestKeyframe => {
                    let dropped = slab.flush();
                    slab.add_drops(dropped);
                    dropped_packets += dropped;
                    self.on_stale_flushed(params.max_burst_bytes);
                    request_keyframe = true;
                    break;
                }
                PacerDecision::Wait { .. } => {
                    backpressure = PacerBackpressure::Paced;
                    break;
                }
                PacerDecision::Send => {}
            }

            let Some((idx, slot_mut)) = slab.peek_slot_mut() else {
                break;
            };
            let len = slot_mut.len as usize;
            let hdr_len = slot_mut.hdr_len;
            let twcc_off = slot_mut.twcc_offset;

            let outcome = try_send(idx, &mut slot_mut.data, len, hdr_len, twcc_off);
            match outcome {
                SendOutcome::Sent(n) => {
                    let mut hdr_copy = [0u8; RTP_HDR_LEN];
                    if len >= RTP_HDR_LEN {
                        hdr_copy.copy_from_slice(&slot_mut.data[..RTP_HDR_LEN]);
                    }
                    self.on_packet_sent(n, &hdr_copy, params.max_burst_bytes);
                    sent_packets += 1;
                    sent_bytes += n as u64;
                    slab.release_read(idx);
                }
                SendOutcome::WouldBlock | SendOutcome::NoBufs => {
                    let is_nobufs = matches!(outcome, SendOutcome::NoBufs);
                    match self.on_socket_backpressure(now_ms, is_nobufs) {
                        BackpressureAction::DropStaleAndRequestKeyframe { max_age_ms } => {
                            let mut dropped = 0u64;
                            // Always drop the currently stalled head slot, then any additional stale slots.
                            slab.release_read(idx);
                            dropped += 1;
                            while let Some((nidx, nslot)) = slab.peek_slot() {
                                if now_ms > nslot.enqueue_ms
                                    && (now_ms - nslot.enqueue_ms) > max_age_ms
                                {
                                    slab.release_read(nidx);
                                    dropped += 1;
                                } else {
                                    break;
                                }
                            }
                            slab.add_drops(dropped);
                            dropped_packets += dropped;
                            request_keyframe = true;
                        }
                        BackpressureAction::Backoff(bp) => {
                            backpressure = bp;
                            break;
                        }
                    }
                }
                SendOutcome::FatalDrop => {
                    self.tx_mid_frame = false;
                    slab.add_drops(1);
                    dropped_packets += 1;
                    slab.release_read(idx);
                }
            }
        }

        DrainResult {
            backpressure,
            sent_packets,
            sent_bytes,
            dropped_packets,
            request_keyframe,
            next_wait_us: self.next_wait_us,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rtp_packet(marker: bool, ts: u32, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x80;
        p[1] = if marker { 0x80 | 104 } else { 104 };
        p[4..8].copy_from_slice(&ts.to_be_bytes());
        p
    }

    #[test]
    fn test_pacer_multipliers_and_burst_floors() {
        let mut bwe = Bwe::new(300_000, 25_000_000);
        bwe.target_bps = 4_000_000;

        // Clean LAN (rtt < 15ms): 2.5x mult, 256 KiB burst floor
        let lan = TokenBucketPacer::compute_params(&bwe, 2.0);
        assert!((lan.pacing_bps - 10_000_000.0).abs() < 1.0);
        assert!((lan.max_burst_bytes - 262_144.0).abs() < 1.0);

        // Clean WAN (rtt >= 15ms): 2.5x mult, 24..32 KiB burst
        let wan = TokenBucketPacer::compute_params(&bwe, 40.0);
        assert!((wan.pacing_bps - 10_000_000.0).abs() < 1.0);
        assert!((24_576.0..=32_768.0).contains(&wan.max_burst_bytes));

        // Post-overuse (had_overuse=true, not currently in overuse): 1.75x mult
        bwe.had_overuse = true;
        bwe.bw_state = BwUsage::Normal;
        bwe.rate_state = RateState::Increase;
        let post = TokenBucketPacer::compute_params(&bwe, 40.0);
        assert!((post.pacing_bps - 7_000_000.0).abs() < 1.0);

        // In-overuse: 1.25x mult, burst 8..24 KiB
        bwe.bw_state = BwUsage::Overuse;
        let over = TokenBucketPacer::compute_params(&bwe, 40.0);
        assert!((over.pacing_bps - 5_000_000.0).abs() < 1.0);
        assert!((8_192.0..=24_576.0).contains(&over.max_burst_bytes));
    }

    #[test]
    fn test_clean_lan_mid_frame_completion_and_wan_pacing_wait() {
        let mut bwe = Bwe::new(300_000, 25_000_000);
        bwe.target_bps = 4_000_000;
        let mut pacer = TokenBucketPacer::new();
        let params = pacer.refill(&bwe, 2.0, 1_000_000);

        // Exhaust tokens mid-frame on clean LAN -> mid-frame packet still allowed
        let p_mid = make_rtp_packet(false, 90_000, 1200);
        pacer.on_packet_sent(1200, &p_mid, params.max_burst_bytes);
        pacer.tokens_bytes = -5000.0;
        assert_eq!(
            pacer.check_slot(&p_mid, 1000, 1005, 1_005_000, &bwe, 2.0, &params),
            PacerDecision::Send
        );

        // Next frame (different timestamp) on clean LAN -> now paces!
        let p_next_frame = make_rtp_packet(false, 93_000, 1200);
        let dec = pacer.check_slot(&p_next_frame, 1005, 1006, 1_006_000, &bwe, 2.0, &params);
        assert!(matches!(dec, PacerDecision::Wait { wait_us } if (50..=15_000).contains(&wait_us)));

        // WAN (rtt = 35 ms) does not bypass pacing mid-frame
        let wan_params = TokenBucketPacer::compute_params(&bwe, 35.0);
        pacer.on_packet_sent(1200, &p_mid, wan_params.max_burst_bytes);
        pacer.tokens_bytes = -5000.0;
        let dec_wan = pacer.check_slot(&p_mid, 1000, 1005, 1_005_000, &bwe, 35.0, &wan_params);
        assert!(matches!(dec_wan, PacerDecision::Wait { .. }));
    }

    #[test]
    fn test_rtx_deduction_floor_stale_flush_and_socket_stall() {
        let mut bwe = Bwe::new(300_000, 25_000_000);
        bwe.target_bps = 4_000_000;
        let mut pacer = TokenBucketPacer::new();

        // RTX deduction floor: max(-0.25 * 262144, -4096) == -4096
        pacer.tokens_bytes = 0.0;
        pacer.deduct_rtx(10_000, 262_144.0);
        assert!((pacer.tokens_bytes - (-4096.0)).abs() < 1e-6);

        // RTX deduction floor when max_burst = 8192 -> -2048
        pacer.tokens_bytes = 0.0;
        pacer.deduct_rtx(10_000, 8_192.0);
        assert!((pacer.tokens_bytes - (-2048.0)).abs() < 1e-6);

        // Stale queue > 1000 ms flushes entire slab and requests keyframe
        let mut slab = VideoTxSlab::new();
        for _ in 0..3 {
            let (idx, buf) = slab.acquire_write().unwrap();
            let p = make_rtp_packet(false, 90_000, 1000);
            buf[..1000].copy_from_slice(&p);
            slab.commit_write(idx, 1000, 1000);
        }
        pacer.tokens_bytes = -1000.0;
        pacer.last_refill_us = 2_500_000;
        let res = pacer.drain_slab(&mut slab, &bwe, 35.0, 2_500_000, 2500, |_, _, _, _, _| {
            SendOutcome::Sent(1000)
        });
        assert!(res.request_keyframe);
        assert_eq!(res.dropped_packets, 3);
        assert!(slab.is_empty());

        // Socket stall > 150 ms drops stale packets and requests keyframe
        let mut slab2 = VideoTxSlab::new();
        for ts_off in [0u64, 5, 200] {
            let (idx, buf) = slab2.acquire_write().unwrap();
            let p = make_rtp_packet(true, 90_000, 1000);
            buf[..1000].copy_from_slice(&p);
            slab2.commit_write(idx, 1000, 5000 + ts_off);
        }
        let mut pacer2 = TokenBucketPacer::new();
        // First stall at t=5010 -> WouldBlock backoff
        let r1 = pacer2.drain_slab(&mut slab2, &bwe, 5.0, 5_010_000, 5010, |_, _, _, _, _| {
            SendOutcome::WouldBlock
        });
        assert_eq!(r1.backpressure, PacerBackpressure::WouldBlock);
        assert!(!r1.request_keyframe);
        assert_eq!(slab2.len(), 3);

        // Stall persists past 150 ms (t=5200): drops head + second stale slot (age > 150), sends 3rd
        let mut calls = 0;
        let r2 = pacer2.drain_slab(&mut slab2, &bwe, 5.0, 5_200_000, 5200, |_, _, _, _, _| {
            calls += 1;
            if calls == 1 {
                SendOutcome::WouldBlock
            } else {
                SendOutcome::Sent(1000)
            }
        });
        assert!(r2.request_keyframe);
        assert_eq!(r2.dropped_packets, 2);
        assert_eq!(r2.sent_packets, 1);
        assert!(slab2.is_empty());
    }
}
