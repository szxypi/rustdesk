//! Pure-Rust TWCC + Trendline Delay-Based GCC Bandwidth Estimator (BWE).
//!
//! Faithful port of `tailrtc/src/bwe.c`: atomic-validated RTCP TWCC parser,
//! 4096-slot sent ring with 16384-bit dedup bitmap, 5 ms send-burst Trendline
//! filter, 2-bucket 10 s min-OWD queuing delay tracker with route-shift reset,
//! AIMD controller with idle-ALR and semi-idle guards, initial RTT fast-start,
//! loss-based controller, queue-drain scaling, and 5% / 200 ms notification gate.

pub const BWE_DEFAULT_MIN_BPS: u32 = 300_000;
pub const BWE_DEFAULT_MAX_BPS: u32 = 25_000_000;
pub const BWE_PKT_RING: usize = 4096;
pub const BWE_PKT_MASK: usize = BWE_PKT_RING - 1;
pub const BWE_FB_WIN: usize = 16384;
pub const BWE_FB_MASK: usize = BWE_FB_WIN - 1;
pub const BWE_TREND_WINDOW: usize = 20;
pub const BWE_ACK_WINDOW: usize = 64;

const BWE_BURST_GROUP_US: i64 = 5_000;
const BWE_BURST_MAX_RECV_US: i64 = 35_000;
const BWE_TREND_GAIN: f64 = 4.0;
const BWE_TREND_SMOOTH: f64 = 0.9;
const BWE_K_UP: f64 = 0.0087;
const BWE_K_DOWN: f64 = 0.00018;
const BWE_MIN_THRESH_MS: f64 = 6.0;
const BWE_MAX_THRESH_MS: f64 = 600.0;
const BWE_MAX_THRESH_DT_MS: f64 = 100.0;
const BWE_OVERUSE_TIME_MS: f64 = 85.0;
const BWE_ACK_WINDOW_US: i64 = 350_000;
const BWE_FAST_ACK_WINDOW_US: i64 = 120_000;
const BWE_SENT_BUCKET_US: i64 = 20_000;
const BWE_OWD_WIN_US: i64 = 10_000_000;

#[inline]
fn rd_be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

#[inline]
fn clamp_u32(v: f64, lo: u32, hi: u32) -> u32 {
    if v < lo as f64 {
        lo
    } else if v > hi as f64 {
        hi
    } else {
        v as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BwUsage {
    Normal = 0,
    Underuse = 1,
    Overuse = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateState {
    Increase = 0,
    Hold = 1,
    Decrease = 2,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BweSentPkt {
    pub twcc_seq: u16,
    pub size_bytes: u16,
    pub valid: bool,
    pub is_rtx: bool,
    /// 0 = unreported, 1 = reported lost, 2 = reported received.
    pub reported: u8,
    pub send_time_us: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BweBurst {
    valid: bool,
    first_send_us: i64,
    last_send_us: i64,
    first_recv_us: i64,
    last_recv_us: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct BweTrendPt {
    arrival_ms: f64,
    smoothed_delay_ms: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BweAckSample {
    pub time_us: i64,
    pub bytes: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Bwe {
    pub min_bps: u32,
    pub max_bps: u32,
    pub delay_target_bps: u32,
    pub loss_target_bps: u32,
    pub target_bps: u32,
    pub last_notified_bps: u32,
    pub last_notify_us: i64,

    pub sent_ring: Box<[BweSentPkt]>,
    fb_reported: Box<[u64]>,
    last_sent_seq: u16,
    has_sent_seq: bool,

    pub has_ref_time: bool,
    pub last_ref_time_24: i32,
    pub ref_time_base_us: i64,

    prev_burst: BweBurst,
    cur_burst: BweBurst,

    accumulated_delay_ms: f64,
    smoothed_delay_ms: f64,
    first_arrival_ms: f64,
    has_first_arrival: bool,
    last_trend_arrival_ms: f64,
    prev_modified_trend: f64,
    pub threshold_ms: f64,
    overuse_time_ms: f64,
    overuse_counter: i32,
    pub num_deltas: u32,
    trend_hist: [BweTrendPt; BWE_TREND_WINDOW],
    trend_count: usize,
    trend_head: usize,
    pub bw_state: BwUsage,

    pub rate_state: RateState,
    last_rate_update_us: i64,
    last_overuse_us: i64,
    pub last_decrease_us: i64,
    fb_max_send_us: i64,
    has_fb_max_send: bool,
    pub had_overuse: bool,
    was_idle_alr: bool,
    idle_exit_us: i64,
    burst_ramp_until_us: i64,

    pub ack_ring: [BweAckSample; BWE_ACK_WINDOW],
    ack_head: usize,
    pub ack_count: usize,
    pub acked_bps: f64,
    pub fast_acked_bps: f64,

    has_owd: bool,
    owd_win_cur_us: i64,
    owd_win_prev_us: i64,
    owd_win_start_us: i64,
    owd_anchor_us: i64,
    last_owd_change_us: i64,
    qdelay_high_since_us: i64,
    pub qdelay_ms: f64,

    sent_rate_ring: [BweAckSample; BWE_ACK_WINDOW],
    sent_rate_head: usize,
    sent_rate_count: usize,
    sent_bucket_start_us: i64,
    pub sent_bps: f64,

    pub loss_win_recv: u32,
    pub loss_win_lost: u32,
    loss_win_start_us: i64,
    last_loss_decrease_us: i64,
    pub last_loss_rate: f64,
}

impl Default for Bwe {
    fn default() -> Self {
        Self::new(BWE_DEFAULT_MIN_BPS, BWE_DEFAULT_MAX_BPS)
    }
}

impl Bwe {
    pub fn new(min_bps: u32, max_bps: u32) -> Self {
        let min_b = if min_bps > 0 {
            min_bps
        } else {
            BWE_DEFAULT_MIN_BPS
        };
        let mut max_b = if max_bps > 0 {
            max_bps
        } else {
            BWE_DEFAULT_MAX_BPS
        };
        if max_b < min_b {
            max_b = min_b;
        }
        let start_bps = clamp_u32(4_000_000.0, min_b, max_b);

        Self {
            min_bps: min_b,
            max_bps: max_b,
            delay_target_bps: start_bps,
            loss_target_bps: max_b,
            target_bps: start_bps,
            last_notified_bps: start_bps,
            last_notify_us: 0,

            sent_ring: vec![BweSentPkt::default(); BWE_PKT_RING].into_boxed_slice(),
            fb_reported: vec![0u64; BWE_FB_WIN / 64].into_boxed_slice(),
            last_sent_seq: 0,
            has_sent_seq: false,

            has_ref_time: false,
            last_ref_time_24: 0,
            ref_time_base_us: 0,

            prev_burst: BweBurst::default(),
            cur_burst: BweBurst::default(),

            accumulated_delay_ms: 0.0,
            smoothed_delay_ms: 0.0,
            first_arrival_ms: 0.0,
            has_first_arrival: false,
            last_trend_arrival_ms: 0.0,
            prev_modified_trend: 0.0,
            threshold_ms: 12.5,
            overuse_time_ms: 0.0,
            overuse_counter: 0,
            num_deltas: 0,
            trend_hist: [BweTrendPt::default(); BWE_TREND_WINDOW],
            trend_count: 0,
            trend_head: 0,
            bw_state: BwUsage::Normal,

            rate_state: RateState::Increase,
            last_rate_update_us: 0,
            last_overuse_us: 0,
            last_decrease_us: 0,
            fb_max_send_us: 0,
            has_fb_max_send: false,
            had_overuse: false,
            was_idle_alr: false,
            idle_exit_us: 0,
            burst_ramp_until_us: 0,

            ack_ring: [BweAckSample::default(); BWE_ACK_WINDOW],
            ack_head: 0,
            ack_count: 0,
            acked_bps: 0.0,
            fast_acked_bps: 0.0,

            has_owd: false,
            owd_win_cur_us: 0,
            owd_win_prev_us: 0,
            owd_win_start_us: 0,
            owd_anchor_us: 0,
            last_owd_change_us: 0,
            qdelay_high_since_us: 0,
            qdelay_ms: 0.0,

            sent_rate_ring: [BweAckSample::default(); BWE_ACK_WINDOW],
            sent_rate_head: 0,
            sent_rate_count: 0,
            sent_bucket_start_us: 0,
            sent_bps: 0.0,

            loss_win_recv: 0,
            loss_win_lost: 0,
            loss_win_start_us: 0,
            last_loss_decrease_us: 0,
            last_loss_rate: 0.0,
        }
    }

    pub fn set_limits(&mut self, min_bps: u32, max_bps: u32) {
        if min_bps > 0 {
            self.min_bps = min_bps;
        }
        if max_bps > 0 {
            self.max_bps = max_bps;
        }
        if self.max_bps < self.min_bps {
            self.max_bps = self.min_bps;
        }
        self.delay_target_bps = clamp_u32(self.delay_target_bps as f64, self.min_bps, self.max_bps);
        self.loss_target_bps = clamp_u32(self.loss_target_bps as f64, self.min_bps, self.max_bps);
        let combined = self.delay_target_bps.min(self.loss_target_bps);
        self.target_bps = clamp_u32(combined as f64, self.min_bps, self.max_bps);
    }

    /// Fast-starts target bitrate on low initial STUN/RTCP RTT before TWCC begins.
    ///
    /// Returns `Some(new_target_bps)` if the target bitrate jumped upward.
    pub fn on_initial_rtt(&mut self, rtt_ms: f64) -> Option<u32> {
        if rtt_ms <= 0.0 || rtt_ms >= 20.0 {
            return None;
        }
        if self.had_overuse || self.num_deltas != 0 {
            return None;
        }
        let start_bps = if rtt_ms < 15.0 {
            if self.max_bps >= 30_000_000 {
                18_000_000.0
            } else {
                12_000_000.0
            }
        } else {
            10_000_000.0
        };
        let init_start = clamp_u32(start_bps, self.min_bps, self.max_bps);
        if init_start <= self.delay_target_bps {
            return None;
        }
        self.delay_target_bps = init_start;
        let combined = self.delay_target_bps.min(self.loss_target_bps);
        self.target_bps = clamp_u32(combined as f64, self.min_bps, self.max_bps);
        self.last_notified_bps = self.target_bps;
        Some(self.target_bps)
    }

    fn rate_window_estimate(
        ring: &[BweAckSample; BWE_ACK_WINDOW],
        count: usize,
        now_us: i64,
        window_us: i64,
        use_ema: bool,
        io_bps: &mut f64,
    ) {
        let mut win_start_us = now_us;
        let mut fallback_start_us = 0i64;
        let mut has_fallback = false;
        for sample in ring.iter().take(count) {
            let t = sample.time_us;
            if now_us > t {
                let age = now_us - t;
                if age <= window_us {
                    if t < win_start_us {
                        win_start_us = t;
                    }
                } else if age <= 1_000_000 && (!has_fallback || t > fallback_start_us) {
                    fallback_start_us = t;
                    has_fallback = true;
                }
            }
        }
        if win_start_us == now_us && has_fallback {
            win_start_us = fallback_start_us;
        }
        if now_us <= win_start_us {
            return;
        }

        let span_us = now_us - win_start_us;
        if span_us < 40_000 {
            return;
        }

        let mut sum_bytes = 0u64;
        for sample in ring.iter().take(count) {
            let t = sample.time_us;
            if t > win_start_us && t <= now_us {
                sum_bytes += sample.bytes as u64;
            }
        }
        if sum_bytes > 0 {
            let inst_bps = (sum_bytes as f64 * 8.0 * 1e6) / (span_us as f64);
            if !use_ema || *io_bps <= 0.0 {
                *io_bps = inst_bps;
            } else {
                let alpha = if inst_bps < *io_bps { 0.55 } else { 0.35 };
                *io_bps = (1.0 - alpha) * (*io_bps) + alpha * inst_bps;
            }
        }
    }

    fn sent_estimator_update(&mut self, send_time_us: i64, sent_bytes: u32) {
        if sent_bytes == 0 {
            return;
        }
        if self.sent_rate_count > 0
            && send_time_us >= self.sent_bucket_start_us
            && (send_time_us - self.sent_bucket_start_us) < BWE_SENT_BUCKET_US
        {
            let last = (self.sent_rate_head + BWE_ACK_WINDOW - 1) % BWE_ACK_WINDOW;
            self.sent_rate_ring[last].bytes =
                self.sent_rate_ring[last].bytes.saturating_add(sent_bytes);
            self.sent_rate_ring[last].time_us = send_time_us;
            return;
        }
        self.sent_rate_ring[self.sent_rate_head].time_us = send_time_us;
        self.sent_rate_ring[self.sent_rate_head].bytes = sent_bytes;
        self.sent_rate_head = (self.sent_rate_head + 1) % BWE_ACK_WINDOW;
        if self.sent_rate_count < BWE_ACK_WINDOW {
            self.sent_rate_count += 1;
        }
        self.sent_bucket_start_us = send_time_us;
        Self::rate_window_estimate(
            &self.sent_rate_ring,
            self.sent_rate_count,
            send_time_us,
            BWE_ACK_WINDOW_US,
            true,
            &mut self.sent_bps,
        );
    }

    fn is_idle_alr(&self) -> bool {
        self.sent_bps > 0.0
            && self.sent_bps < 500_000.0
            && self.sent_bps < 0.5 * (self.delay_target_bps as f64)
            && self.sent_bps < 0.5 * (self.target_bps as f64)
    }

    fn is_semi_idle_healthy(&self) -> bool {
        self.sent_bps > 0.0
            && self.sent_bps < 2_500_000.0
            && self.sent_bps < 0.20 * (self.delay_target_bps as f64)
            && self.acked_bps >= 0.50 * self.sent_bps
            && self.last_loss_rate < 0.02
    }

    fn fb_bitmap_test(&self, seq: u16) -> bool {
        let idx = (seq as usize) & BWE_FB_MASK;
        (self.fb_reported[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    fn fb_bitmap_set(&mut self, seq: u16) {
        let idx = (seq as usize) & BWE_FB_MASK;
        self.fb_reported[idx >> 6] |= 1u64 << (idx & 63);
    }

    fn fb_bitmap_clear(&mut self, seq: u16) {
        let idx = (seq as usize) & BWE_FB_MASK;
        self.fb_reported[idx >> 6] &= !(1u64 << (idx & 63));
    }

    pub fn on_packet_sent(
        &mut self,
        twcc_seq: u16,
        send_time_us: i64,
        size_bytes: u16,
        is_rtx: bool,
    ) {
        let slot = &mut self.sent_ring[(twcc_seq as usize) & BWE_PKT_MASK];
        slot.twcc_seq = twcc_seq;
        slot.size_bytes = size_bytes;
        slot.valid = true;
        slot.is_rtx = is_rtx;
        slot.reported = 0;
        slot.send_time_us = send_time_us;
        self.fb_bitmap_clear(twcc_seq);
        if !self.has_sent_seq || (twcc_seq.wrapping_sub(self.last_sent_seq) as i16) > 0 {
            self.has_sent_seq = true;
            self.last_sent_seq = twcc_seq;
        }
        self.sent_estimator_update(send_time_us, size_bytes as u32);
    }

    fn trendline_linear_fit(&self) -> f64 {
        if self.trend_count < 2 {
            return 0.0;
        }
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        for pt in self.trend_hist.iter().take(self.trend_count) {
            sum_x += pt.arrival_ms;
            sum_y += pt.smoothed_delay_ms;
        }
        let x_avg = sum_x / (self.trend_count as f64);
        let y_avg = sum_y / (self.trend_count as f64);
        let mut num = 0.0;
        let mut den = 0.0;
        for pt in self.trend_hist.iter().take(self.trend_count) {
            let dx = pt.arrival_ms - x_avg;
            let dy = pt.smoothed_delay_ms - y_avg;
            num += dx * dy;
            den += dx * dx;
        }
        if den <= 1e-9 {
            return 0.0;
        }
        num / den
    }

    fn trendline_update(&mut self, recv_time_ms: f64, delay_delta_ms: f64) {
        if !self.has_first_arrival {
            self.has_first_arrival = true;
            self.first_arrival_ms = recv_time_ms;
            self.last_trend_arrival_ms = recv_time_ms;
        }

        let delta_t_ms = (recv_time_ms - self.last_trend_arrival_ms).clamp(0.0, 500.0);
        self.last_trend_arrival_ms = recv_time_ms;

        self.num_deltas = (self.num_deltas + 1).min(1000);

        self.accumulated_delay_ms += delay_delta_ms;
        self.smoothed_delay_ms = BWE_TREND_SMOOTH * self.smoothed_delay_ms
            + (1.0 - BWE_TREND_SMOOTH) * self.accumulated_delay_ms;

        let rel_arrival_ms = recv_time_ms - self.first_arrival_ms;
        self.trend_hist[self.trend_head] = BweTrendPt {
            arrival_ms: rel_arrival_ms,
            smoothed_delay_ms: self.smoothed_delay_ms,
        };
        self.trend_head = (self.trend_head + 1) % BWE_TREND_WINDOW;
        if self.trend_count < BWE_TREND_WINDOW {
            self.trend_count += 1;
        }

        let trend = if self.trend_count >= 5 {
            self.trendline_linear_fit()
        } else {
            0.0
        };

        let min_deltas = self.num_deltas.min(60) as f64;
        let modified_trend = min_deltas * trend * BWE_TREND_GAIN;

        if modified_trend > self.threshold_ms {
            if self.overuse_time_ms < 0.0 {
                self.overuse_time_ms = delta_t_ms * 0.5;
            } else {
                self.overuse_time_ms += delta_t_ms;
            }
            self.overuse_counter += 1;
            if self.overuse_time_ms > BWE_OVERUSE_TIME_MS
                && self.overuse_counter > 1
                && modified_trend >= self.prev_modified_trend
            {
                self.overuse_time_ms = 0.0;
                self.overuse_counter = 0;
                self.bw_state = BwUsage::Overuse;
            }
        } else if modified_trend < -self.threshold_ms {
            self.overuse_time_ms = -1.0;
            self.overuse_counter = 0;
            self.bw_state = BwUsage::Underuse;
        } else {
            self.overuse_time_ms = -1.0;
            self.overuse_counter = 0;
            self.bw_state = BwUsage::Normal;
        }

        let abs_trend = modified_trend.abs();
        if abs_trend <= self.threshold_ms + 15.0 {
            let thresh_dt_ms = delta_t_ms.min(BWE_MAX_THRESH_DT_MS);
            if abs_trend < self.threshold_ms {
                self.threshold_ms -= BWE_K_DOWN * self.threshold_ms * thresh_dt_ms;
            } else {
                self.threshold_ms += BWE_K_UP * (abs_trend - self.threshold_ms) * thresh_dt_ms;
            }
            self.threshold_ms = self.threshold_ms.clamp(BWE_MIN_THRESH_MS, BWE_MAX_THRESH_MS);
        }

        self.prev_modified_trend = modified_trend;
    }

    fn burst_add_packet(&mut self, send_us: i64, recv_us: i64) {
        if !self.cur_burst.valid {
            self.cur_burst = BweBurst {
                valid: true,
                first_send_us: send_us,
                last_send_us: send_us,
                first_recv_us: recv_us,
                last_recv_us: recv_us,
            };
            return;
        }

        if send_us < self.cur_burst.first_send_us {
            return;
        }

        if send_us - self.cur_burst.first_send_us <= BWE_BURST_GROUP_US
            && recv_us - self.cur_burst.first_recv_us <= BWE_BURST_MAX_RECV_US
        {
            if send_us >= self.cur_burst.last_send_us {
                self.cur_burst.last_send_us = send_us;
                self.cur_burst.last_recv_us = recv_us;
            }
            return;
        }

        if self.prev_burst.valid {
            let send_delta_ms =
                (self.cur_burst.last_send_us - self.prev_burst.last_send_us) as f64 / 1000.0;
            let recv_delta_ms =
                (self.cur_burst.last_recv_us - self.prev_burst.last_recv_us) as f64 / 1000.0;
            if send_delta_ms >= 0.0
                && send_delta_ms < 1000.0
                && (send_delta_ms > 0.0 || recv_delta_ms > 5.0)
                && recv_delta_ms > -1000.0
                && recv_delta_ms < 2000.0
            {
                let delay_delta_ms = recv_delta_ms - send_delta_ms;
                let recv_time_ms = (self.cur_burst.last_recv_us as f64) / 1000.0;
                self.trendline_update(recv_time_ms, delay_delta_ms);
            }
        }

        self.prev_burst = self.cur_burst;
        self.cur_burst = BweBurst {
            valid: true,
            first_send_us: send_us,
            last_send_us: send_us,
            first_recv_us: recv_us,
            last_recv_us: recv_us,
        };
    }

    fn ack_estimator_update(&mut self, now_us: i64, acked_bytes: u32) {
        if acked_bytes == 0 {
            return;
        }
        self.ack_ring[self.ack_head] = BweAckSample {
            time_us: now_us,
            bytes: acked_bytes,
        };
        self.ack_head = (self.ack_head + 1) % BWE_ACK_WINDOW;
        if self.ack_count < BWE_ACK_WINDOW {
            self.ack_count += 1;
        }
        Self::rate_window_estimate(
            &self.ack_ring,
            self.ack_count,
            now_us,
            BWE_ACK_WINDOW_US,
            true,
            &mut self.acked_bps,
        );
        Self::rate_window_estimate(
            &self.ack_ring,
            self.ack_count,
            now_us,
            BWE_FAST_ACK_WINDOW_US,
            false,
            &mut self.fast_acked_bps,
        );
    }

    fn owd_update(&mut self, now_us: i64, fb_min_owd_us: i64) {
        if !self.has_owd {
            self.has_owd = true;
            self.owd_win_cur_us = fb_min_owd_us;
            self.owd_win_prev_us = fb_min_owd_us;
            self.owd_anchor_us = fb_min_owd_us;
            self.owd_win_start_us = now_us;
            self.last_owd_change_us = now_us;
            self.qdelay_ms = 0.0;
            return;
        }
        if now_us - self.owd_win_start_us >= BWE_OWD_WIN_US {
            self.owd_win_prev_us = self.owd_win_cur_us;
            self.owd_win_cur_us = fb_min_owd_us;
            self.owd_win_start_us = now_us;
        } else if fb_min_owd_us < self.owd_win_cur_us {
            self.owd_win_cur_us = fb_min_owd_us;
        }
        let base_us = self.owd_win_cur_us.min(self.owd_win_prev_us);
        let mut new_q = ((fb_min_owd_us - base_us) as f64 / 1000.0).max(0.0);
        let anchor_diff = (fb_min_owd_us - self.owd_anchor_us).abs();
        if anchor_diff >= 3_000 {
            self.owd_anchor_us = fb_min_owd_us;
            self.last_owd_change_us = now_us;
        } else if new_q > 50.0 && (now_us - self.last_owd_change_us) >= 600_000 {
            self.owd_win_cur_us = fb_min_owd_us;
            self.owd_win_prev_us = fb_min_owd_us;
            self.owd_anchor_us = fb_min_owd_us;
            self.owd_win_start_us = now_us;
            self.qdelay_high_since_us = 0;
            new_q = 0.0;
        }
        if new_q > 145.0 {
            if self.qdelay_high_since_us == 0 {
                self.qdelay_high_since_us = now_us;
            }
        } else if new_q <= 120.0 {
            self.qdelay_high_since_us = 0;
        }
        self.qdelay_ms = new_q;
    }

    fn is_severe_mismatch(&self) -> bool {
        self.qdelay_ms > 95.0
            && self.fast_acked_bps > 0.0
            && self.sent_bps >= 2_500_000.0
            && self.fast_acked_bps < 0.38 * self.sent_bps
            && (self.acked_bps <= 0.0 || self.acked_bps < 0.65 * self.sent_bps)
    }

    fn aimd_update(&mut self, now_us: i64) {
        if self.last_rate_update_us == 0 {
            self.last_rate_update_us = now_us;
        }
        let dt_sec = ((now_us - self.last_rate_update_us) as f64 / 1e6).clamp(0.0, 1.0);

        let idle_alr = self.is_idle_alr();
        if idle_alr {
            self.was_idle_alr = true;
            self.burst_ramp_until_us = 0;
        } else if self.was_idle_alr && self.sent_bps >= 0.40 * (self.delay_target_bps as f64) {
            self.was_idle_alr = false;
            self.idle_exit_us = now_us;
            if !self.had_overuse && self.last_loss_rate == 0.0 && self.qdelay_ms < 20.0 {
                self.burst_ramp_until_us = now_us + 1_000_000;
            }
        }

        let recent_idle = self.idle_exit_us > 0
            && (now_us - self.idle_exit_us) < 250_000
            && self.qdelay_ms <= 135.0;
        let owd_active = self.has_owd && (now_us - self.last_owd_change_us) < 500_000;
        let sustained_qdelay = owd_active
            && self.qdelay_high_since_us > 0
            && (now_us - self.qdelay_high_since_us) >= 1_000_000;
        let semi_idle = self.is_semi_idle_healthy() && !sustained_qdelay;
        let rate_mismatch = owd_active && !recent_idle && self.is_severe_mismatch();

        if self.bw_state != BwUsage::Overuse
            && !idle_alr
            && owd_active
            && ((!semi_idle && self.qdelay_ms > 145.0) || rate_mismatch)
        {
            self.bw_state = BwUsage::Overuse;
        }

        if self.bw_state == BwUsage::Overuse {
            self.bw_state = BwUsage::Normal;
            if idle_alr {
                self.last_rate_update_us = now_us;
                return;
            }
            let isolated_overuse =
                self.last_overuse_us == 0 || (now_us - self.last_overuse_us) >= 1_000_000;
            self.last_overuse_us = now_us;
            if isolated_overuse && semi_idle {
                self.last_rate_update_us = now_us;
                return;
            }
            self.rate_state = RateState::Decrease;
            self.had_overuse = true;
            self.burst_ramp_until_us = 0;

            let mut ref_bps = if self.acked_bps > 0.0 {
                self.acked_bps
            } else {
                self.delay_target_bps as f64
            };
            let high_queue = !semi_idle && owd_active && self.qdelay_ms > 135.0;
            if rate_mismatch && self.fast_acked_bps > 0.0 && self.fast_acked_bps < ref_bps {
                ref_bps = self.fast_acked_bps;
            } else if high_queue && self.fast_acked_bps > 0.0 && self.fast_acked_bps < ref_bps {
                let floor_ref = 0.60 * ref_bps;
                ref_bps = self.fast_acked_bps.max(floor_ref);
            }

            let since_dec_us = if self.last_decrease_us > 0 {
                now_us - self.last_decrease_us
            } else {
                1_000_000
            };
            let post_cut_feedback = !self.has_fb_max_send
                || self.last_decrease_us == 0
                || self.fb_max_send_us >= self.last_decrease_us;
            let urgent_cut = rate_mismatch
                && since_dec_us >= 120_000
                && 0.80 * ref_bps < 0.70 * (self.delay_target_bps as f64);

            if (since_dec_us >= 220_000 && post_cut_feedback)
                || since_dec_us >= 450_000
                || urgent_cut
            {
                let sustained_overuse = since_dec_us < 1_000_000;
                let app_limited = !rate_mismatch
                    && self.sent_bps > 0.0
                    && self.sent_bps < 0.75 * (self.delay_target_bps as f64)
                    && (self.acked_bps <= 0.0 || self.acked_bps >= 0.50 * self.sent_bps)
                    && ((!sustained_overuse
                        && (self.qdelay_ms <= 135.0 || semi_idle)
                        && self.last_loss_rate < 0.06)
                        || (self.qdelay_ms <= 135.0
                            && self.last_loss_rate < 0.05
                            && self.acked_bps >= 0.70 * self.sent_bps));

                let mut candidate = if app_limited {
                    0.80 * (self.delay_target_bps as f64)
                } else {
                    let mut c = 0.80 * ref_bps;
                    if !rate_mismatch
                        && self.qdelay_ms <= 95.0
                        && self.last_loss_rate < 0.05
                        && (recent_idle
                            || (self.sent_bps > 0.0 && self.acked_bps < 0.35 * self.sent_bps))
                    {
                        c = c.max(0.75 * (self.delay_target_bps as f64));
                    }
                    if self.target_bps < self.delay_target_bps && !rate_mismatch {
                        c = c.max(0.75 * (self.delay_target_bps as f64));
                    }
                    c.min(0.80 * (self.delay_target_bps as f64))
                };
                if candidate.is_nan() {
                    candidate = self.min_bps as f64;
                }
                self.delay_target_bps = clamp_u32(candidate, self.min_bps, self.max_bps);
                self.last_decrease_us = now_us;
                self.last_rate_update_us = now_us;
            }
        } else if self.bw_state == BwUsage::Underuse
            || (!idle_alr && owd_active && self.qdelay_ms > 125.0)
        {
            self.rate_state = RateState::Hold;
            self.last_rate_update_us = now_us;
        } else {
            let hold_us = if self.qdelay_ms < 25.0 && self.last_loss_rate < 0.05 {
                250_000
            } else {
                400_000
            };
            if self.rate_state == RateState::Decrease
                && self.last_decrease_us > 0
                && (now_us - self.last_decrease_us) < hold_us
            {
                self.last_rate_update_us = now_us;
                return;
            }
            if self.rate_state == RateState::Hold || self.rate_state == RateState::Decrease {
                self.rate_state = RateState::Increase;
            }
            let reset_us = if self.qdelay_ms < 15.0 && self.last_loss_rate < 0.02 {
                1_500_000
            } else {
                4_000_000
            };
            if self.had_overuse
                && self.last_decrease_us > 0
                && now_us > self.last_decrease_us + reset_us
                && self.last_loss_rate < 0.05
            {
                self.had_overuse = false;
            }
            if dt_sec >= 0.02 {
                let near_max_us = if self.qdelay_ms < 25.0 && self.last_loss_rate < 0.05 {
                    350_000
                } else {
                    750_000
                };
                let near_max = self.had_overuse
                    && self.last_decrease_us > 0
                    && (now_us - self.last_decrease_us) < near_max_us;
                let mut next_bps = if near_max {
                    (self.delay_target_bps as f64) + 60_000.0 * dt_sec
                } else {
                    let mut growth_per_sec: f64 = if !self.had_overuse {
                        1.50
                    } else if self.qdelay_ms < 15.0
                        && self.last_loss_rate < 0.05
                        && self.delay_target_bps < 3_000_000
                    {
                        2.0
                    } else if self.qdelay_ms < 20.0 && self.last_loss_rate < 0.05 {
                        1.65
                    } else {
                        1.45
                    };
                    if !self.had_overuse
                        && self.burst_ramp_until_us > now_us
                        && self.last_loss_rate == 0.0
                        && self.qdelay_ms < 20.0
                        && self.delay_target_bps < 16_000_000
                    {
                        growth_per_sec = 2.0;
                    }
                    let mult = growth_per_sec.powf(dt_sec);
                    (self.delay_target_bps as f64) * mult + 120_000.0 * dt_sec
                };

                if self.acked_bps > 0.0 {
                    let app_cap = if !self.had_overuse && self.last_loss_rate < 0.05 {
                        4.0 * self.acked_bps + 2_000_000.0
                    } else if self.last_loss_rate < 0.06 {
                        2.25 * self.acked_bps + 1_000_000.0
                    } else {
                        1.50 * self.acked_bps + 500_000.0
                    };
                    if next_bps > app_cap {
                        next_bps = app_cap.max(self.delay_target_bps as f64);
                    }
                }
                self.delay_target_bps = clamp_u32(next_bps, self.min_bps, self.max_bps);
                self.last_rate_update_us = now_us;
            }
        }
    }

    fn loss_controller_update(&mut self, now_us: i64, recv_cnt: u32, lost_cnt: u32) {
        if self.loss_win_start_us == 0 {
            self.loss_win_start_us = now_us;
        }
        self.loss_win_recv = self.loss_win_recv.saturating_add(recv_cnt);
        self.loss_win_lost = self.loss_win_lost.saturating_add(lost_cnt);

        let total = self.loss_win_recv.saturating_add(self.loss_win_lost);
        let elapsed_us = now_us - self.loss_win_start_us;
        let ready = total >= 100
            || (total >= 20 && elapsed_us >= 250_000)
            || (total >= 20 && self.loss_win_lost >= 10)
            || elapsed_us >= 500_000;
        if !ready {
            return;
        }

        if total > 0 {
            let loss_rate = (self.loss_win_lost as f64) / (total as f64);
            let sparse_sample = total < 15 || self.loss_win_lost < 3;
            let is_idle_alr = self.is_idle_alr();
            if !sparse_sample || loss_rate < 0.02 {
                self.last_loss_rate = loss_rate;
            }
            if loss_rate > 0.10 && !sparse_sample && !is_idle_alr {
                let since_any_dec = if self.last_decrease_us > 0 {
                    now_us - self.last_decrease_us
                } else {
                    1_000_000
                };
                if (self.last_loss_decrease_us == 0
                    || (now_us - self.last_loss_decrease_us) >= 350_000)
                    && since_any_dec >= 250_000
                {
                    let factor = (1.0 - 0.5 * loss_rate).max(0.72);
                    let base = if self.qdelay_ms > 100.0
                        && self.acked_bps > 0.0
                        && self.acked_bps < self.target_bps as f64
                    {
                        self.acked_bps
                    } else {
                        self.target_bps as f64
                    };
                    self.loss_target_bps = clamp_u32(base * factor, self.min_bps, self.max_bps);
                    if self.loss_target_bps < self.delay_target_bps {
                        self.delay_target_bps = self.loss_target_bps;
                    }
                    self.had_overuse = true;
                    self.rate_state = RateState::Decrease;
                    self.last_decrease_us = now_us;
                    self.last_loss_decrease_us = now_us;
                }
            } else if loss_rate < 0.02 {
                self.loss_target_bps = self.max_bps;
            } else if loss_rate <= 0.08
                && self.loss_target_bps < self.max_bps
                && self.qdelay_ms < 85.0
            {
                let recovered = (self.loss_target_bps as f64) * 1.35 + 500_000.0;
                self.loss_target_bps = clamp_u32(recovered, self.min_bps, self.max_bps);
            }
        }

        self.loss_win_recv = 0;
        self.loss_win_lost = 0;
        self.loss_win_start_us = now_us;
    }

    /// Processes an RTCP TWCC feedback packet (PT=205, FMT=15).
    ///
    /// Validates all chunks and delta bytes before mutating any state.
    /// Returns `Ok(Some(new_bps))` when encoder notification triggers, `Ok(None)` when
    /// accepted without notification, or `Err(())` on a malformed packet.
    pub fn on_twcc_feedback(&mut self, pkt: &[u8], now_us: i64) -> Result<Option<u32>, ()> {
        if pkt.len() < 20 {
            return Err(());
        }
        let v = pkt[0] >> 6;
        let pad = (pkt[0] >> 5) & 1;
        let fmt = pkt[0] & 0x1F;
        let pt = pkt[1];
        if v != 2 || pt != 205 || fmt != 15 {
            return Err(());
        }

        let payload_end = if pad != 0 {
            let pad_len = pkt[pkt.len() - 1] as usize;
            if pad_len == 0 || pad_len > pkt.len() - 20 {
                return Err(());
            }
            pkt.len() - pad_len
        } else {
            pkt.len()
        };

        let base_seq = rd_be16(&pkt[12..14]);
        let pkt_count = rd_be16(&pkt[14..16]) as usize;
        if pkt_count == 0 || pkt_count > BWE_PKT_RING {
            return Err(());
        }

        let mut statuses = [0u8; BWE_PKT_RING];
        let mut decoded = 0usize;
        let mut off = 20usize;
        let mut needed_delta_bytes = 0usize;

        while decoded < pkt_count {
            if off + 2 > payload_end {
                return Err(());
            }
            let chunk = rd_be16(&pkt[off..off + 2]);
            off += 2;

            if (chunk & 0x8000) == 0 {
                let sym = ((chunk >> 13) & 0x03) as u8;
                let mut run = (chunk & 0x1FFF) as usize;
                if run == 0 {
                    return Err(());
                }
                let rem = pkt_count - decoded;
                if run > rem {
                    run = rem;
                }
                for _ in 0..run {
                    statuses[decoded] = sym;
                    decoded += 1;
                }
                if sym == 1 {
                    needed_delta_bytes += run;
                } else if sym == 2 {
                    needed_delta_bytes += run * 2;
                }
            } else if (chunk & 0x4000) == 0 {
                for bit in (0..=13).rev() {
                    if decoded >= pkt_count {
                        break;
                    }
                    let sym = ((chunk >> bit) & 1) as u8;
                    statuses[decoded] = sym;
                    decoded += 1;
                    if sym == 1 {
                        needed_delta_bytes += 1;
                    }
                }
            } else {
                for k in 0..7 {
                    if decoded >= pkt_count {
                        break;
                    }
                    let shift = 12 - 2 * k;
                    let sym = ((chunk >> shift) & 0x03) as u8;
                    statuses[decoded] = sym;
                    decoded += 1;
                    if sym == 1 {
                        needed_delta_bytes += 1;
                    } else if sym == 2 {
                        needed_delta_bytes += 2;
                    }
                }
            }
        }

        if needed_delta_bytes > payload_end - off {
            return Err(());
        }

        // Validation succeeded: commit reference time and per-packet updates.
        let ref_24 = ((pkt[16] as u32) << 16) | ((pkt[17] as u32) << 8) | (pkt[18] as u32);
        if !self.has_ref_time {
            self.has_ref_time = true;
            self.last_ref_time_24 = ref_24 as i32;
            self.ref_time_base_us = 0;
        } else {
            let diff_u = ref_24.wrapping_sub(self.last_ref_time_24 as u32) & 0x00FF_FFFF;
            let diff_s = if (diff_u & 0x0080_0000) != 0 {
                (diff_u | 0xFF00_0000) as i32
            } else {
                diff_u as i32
            };
            self.ref_time_base_us += (diff_s as i64) * 64_000;
            self.last_ref_time_24 = ref_24 as i32;
        }

        let mut recv_time_us = self.ref_time_base_us;
        let mut fb_last_owd_us = 0i64;
        let mut has_fb_owd = false;
        let mut fb_max_send_us = 0i64;
        let mut has_fb_max_send = false;
        let mut acked_bytes = 0u32;
        let mut recv_cnt = 0u32;
        let mut lost_cnt = 0u32;

        for (i, &st) in statuses.iter().take(pkt_count).enumerate() {
            let mut pkt_recv_us = 0i64;
            if st == 1 {
                let d = pkt[off];
                off += 1;
                recv_time_us += (d as i64) * 250;
                pkt_recv_us = recv_time_us;
            } else if st == 2 {
                let d = rd_be16(&pkt[off..off + 2]) as i16;
                off += 2;
                recv_time_us += (d as i64) * 250;
                pkt_recv_us = recv_time_us;
            }

            let seq = base_seq.wrapping_add(i as u16);
            let slot_idx = (seq as usize) & BWE_PKT_MASK;
            let slot_valid = self.sent_ring[slot_idx].valid;
            let slot_matches = slot_valid && self.sent_ring[slot_idx].twcc_seq == seq;

            if !slot_matches {
                if slot_valid && self.has_sent_seq {
                    let age = self.last_sent_seq.wrapping_sub(seq);
                    let is_recent = (self.last_sent_seq.wrapping_sub(seq) as i16) >= 0
                        && (age as usize) < BWE_FB_WIN;
                    if is_recent && !self.fb_bitmap_test(seq) {
                        self.fb_bitmap_set(seq);
                        if st == 0 {
                            lost_cnt += 1;
                        } else {
                            recv_cnt += 1;
                        }
                    }
                }
                continue;
            }

            if st == 1 || st == 2 {
                if self.sent_ring[slot_idx].reported != 2 {
                    self.sent_ring[slot_idx].reported = 2;
                    let sz = self.sent_ring[slot_idx].size_bytes;
                    let send_t = self.sent_ring[slot_idx].send_time_us;
                    self.fb_bitmap_set(seq);
                    acked_bytes = acked_bytes.saturating_add(sz as u32);
                    recv_cnt += 1;

                    let owd_us = pkt_recv_us - send_t;
                    fb_last_owd_us = owd_us;
                    has_fb_owd = true;
                    if !has_fb_max_send || send_t > fb_max_send_us {
                        fb_max_send_us = send_t;
                        has_fb_max_send = true;
                    }
                    self.burst_add_packet(send_t, pkt_recv_us);
                }
            } else if st == 3 {
                if self.sent_ring[slot_idx].reported != 2 {
                    self.sent_ring[slot_idx].reported = 2;
                    let sz = self.sent_ring[slot_idx].size_bytes;
                    self.fb_bitmap_set(seq);
                    acked_bytes = acked_bytes.saturating_add(sz as u32);
                    recv_cnt += 1;
                }
            } else if self.sent_ring[slot_idx].reported == 0 {
                self.sent_ring[slot_idx].reported = 1;
                self.fb_bitmap_set(seq);
                lost_cnt += 1;
            }
        }

        if has_fb_owd {
            self.owd_update(now_us, fb_last_owd_us);
        }
        if has_fb_max_send {
            self.fb_max_send_us = fb_max_send_us;
            self.has_fb_max_send = true;
        }
        self.ack_estimator_update(now_us, acked_bytes);
        self.aimd_update(now_us);
        self.loss_controller_update(now_us, recv_cnt, lost_cnt);

        let mut combined = self.delay_target_bps.min(self.loss_target_bps);
        let sustained_qdelay = self.has_owd
            && (now_us - self.last_owd_change_us) < 500_000
            && self.qdelay_high_since_us > 0
            && (now_us - self.qdelay_high_since_us) >= 1_000_000;
        if !self.is_idle_alr()
            && (!self.is_semi_idle_healthy() || sustained_qdelay)
            && self.had_overuse
            && (now_us - self.last_owd_change_us) < 500_000
            && (self.qdelay_ms > 130.0 || self.is_severe_mismatch())
        {
            let drain_factor = if self.qdelay_ms > 150.0 { 0.35 } else { 0.55 };
            let mut drain_ref = if self.acked_bps > 0.0 {
                self.acked_bps
            } else {
                combined as f64
            };
            if self.fast_acked_bps > 0.0
                && self.fast_acked_bps < drain_ref
                && self.sent_bps >= 2_500_000.0
                && self.fast_acked_bps < 0.38 * self.sent_bps
            {
                drain_ref = self.fast_acked_bps;
            }
            let mut drain_bps = clamp_u32(drain_ref * drain_factor, self.min_bps, self.max_bps);
            let drain_floor = clamp_u32(
                0.55 * (self.delay_target_bps as f64),
                self.min_bps,
                self.max_bps,
            );
            if drain_bps < drain_floor {
                drain_bps = drain_floor;
            }
            if drain_bps < combined {
                combined = drain_bps;
            }
        }
        self.target_bps = clamp_u32(combined as f64, self.min_bps, self.max_bps);

        let prev = self.last_notified_bps;
        let diff = self.target_bps.abs_diff(prev);
        let significant = prev == 0 || (diff as u64) * 20 >= prev as u64;
        let periodic = self.target_bps != prev
            && (self.last_notify_us == 0 || (now_us - self.last_notify_us) >= 200_000);

        if significant || periodic {
            self.last_notified_bps = self.target_bps;
            self.last_notify_us = now_us;
            Ok(Some(self.target_bps))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailrtc::rtp_rtcp::TwccReceiver;

    fn wr_be16(p: &mut [u8], v: u16) {
        p[0] = (v >> 8) as u8;
        p[1] = (v & 0xFF) as u8;
    }

    fn wr_be32(p: &mut [u8], v: u32) {
        p[..4].copy_from_slice(&v.to_be_bytes());
    }

    fn build_twcc_header(
        buf: &mut [u8],
        base_seq: u16,
        count: u16,
        ref_time_64ms: u32,
        fb_cnt: u8,
    ) -> usize {
        buf[0] = 0x8F;
        buf[1] = 205;
        wr_be32(&mut buf[4..8], 0x1111_1111);
        wr_be32(&mut buf[8..12], 0x2222_2222);
        wr_be16(&mut buf[12..14], base_seq);
        wr_be16(&mut buf[14..16], count);
        buf[16] = ((ref_time_64ms >> 16) & 0xFF) as u8;
        buf[17] = ((ref_time_64ms >> 8) & 0xFF) as u8;
        buf[18] = (ref_time_64ms & 0xFF) as u8;
        buf[19] = fb_cnt;
        20
    }

    fn finalize_twcc(buf: &mut [u8], mut pos: usize) -> usize {
        while (pos & 3) != 0 {
            buf[pos] = 0;
            pos += 1;
        }
        wr_be16(&mut buf[2..4], ((pos / 4) - 1) as u16);
        pos
    }

    fn build_twcc_rl_small(
        buf: &mut [u8],
        base_seq: u16,
        count: u16,
        ref_time_64ms: u32,
        fb_cnt: u8,
        deltas: &[u8],
    ) -> usize {
        let mut pos = build_twcc_header(buf, base_seq, count, ref_time_64ms, fb_cnt);
        let chunk = (1u16 << 13) | (count & 0x1FFF);
        wr_be16(&mut buf[pos..pos + 2], chunk);
        pos += 2;
        buf[pos..pos + count as usize].copy_from_slice(&deltas[..count as usize]);
        pos += count as usize;
        finalize_twcc(buf, pos)
    }

    #[test]
    fn test_twcc_malformed_and_truncated() {
        let mut bwe = Bwe::new(300_000, 25_000_000);
        assert!(bwe.on_twcc_feedback(&[], 1000).is_err());
        let short_pkt = [0x8F, 205, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(bwe.on_twcc_feedback(&short_pkt, 1000).is_err());

        let mut wrong_fmt = [0u8; 24];
        wrong_fmt[0] = 0x81;
        wrong_fmt[1] = 205;
        assert!(bwe.on_twcc_feedback(&wrong_fmt, 1000).is_err());

        let mut zero_cnt = [0u8; 24];
        zero_cnt[0] = 0x8F;
        zero_cnt[1] = 205;
        assert!(bwe.on_twcc_feedback(&zero_cnt, 1000).is_err());

        let mut trunc_delta = [0u8; 24];
        trunc_delta[0] = 0x8F;
        trunc_delta[1] = 205;
        wr_be16(&mut trunc_delta[14..16], 10);
        wr_be16(&mut trunc_delta[20..22], (1 << 13) | 10);
        assert!(bwe.on_twcc_feedback(&trunc_delta, 1000).is_err());

        let mut bad_pad = [0u8; 24];
        bad_pad[0] = 0xAF;
        bad_pad[1] = 205;
        wr_be16(&mut bad_pad[14..16], 1);
        bad_pad[23] = 200;
        assert!(bwe.on_twcc_feedback(&bad_pad, 1000).is_err());
    }

    #[test]
    fn test_trendline_overuse_and_recovery() {
        let mut bwe = Bwe::new(300_000, 20_000_000);
        let start_bps = bwe.target_bps;
        assert!(start_bps >= 3_000_000);

        let mut seq = 1u16;
        let mut send_us = 1_000_000i64;
        let mut recv_us = 1_020_000i64;
        let mut fb_cnt = 0u8;

        for _ in 0..20 {
            let mut deltas = [0u8; 10];
            let base = seq;
            let ref_64ms = (recv_us / 64_000) as u32;
            let mut prev_r = (ref_64ms as i64) * 64_000;
            for d_slot in &mut deltas {
                bwe.on_packet_sent(seq, send_us, 1200, false);
                seq = seq.wrapping_add(1);
                let d = ((recv_us - prev_r) / 250).clamp(0, 255);
                *d_slot = d as u8;
                prev_r += d * 250;
                send_us += 1_000;
                recv_us += 1_000;
            }
            send_us += 20_000;
            recv_us += 20_000;
            let mut pkt = [0u8; 256];
            let plen = build_twcc_rl_small(&mut pkt, base, 10, ref_64ms, fb_cnt, &deltas);
            fb_cnt = fb_cnt.wrapping_add(1);
            assert!(bwe.on_twcc_feedback(&pkt[..plen], send_us).is_ok());
        }
        let p1_bps = bwe.target_bps;
        assert!(p1_bps > start_bps);

        for _ in 0..35 {
            let mut deltas = [0u8; 4];
            let base = seq;
            let ref_64ms = (recv_us / 64_000) as u32;
            let mut prev_r = (ref_64ms as i64) * 64_000;
            for d_slot in &mut deltas {
                bwe.on_packet_sent(seq, send_us, 1200, false);
                seq = seq.wrapping_add(1);
                let d = ((recv_us - prev_r) / 250).clamp(0, 255);
                *d_slot = d as u8;
                prev_r += d * 250;
                send_us += 1_000;
                recv_us += 4_000;
            }
            send_us += 25_000;
            recv_us += 25_000;
            let mut pkt = [0u8; 256];
            let plen = build_twcc_rl_small(&mut pkt, base, 4, ref_64ms, fb_cnt, &deltas);
            fb_cnt = fb_cnt.wrapping_add(1);
            assert!(bwe.on_twcc_feedback(&pkt[..plen], send_us).is_ok());
        }
        let p2_bps = bwe.target_bps;
        assert!((p2_bps as f64) < (p1_bps as f64) * 0.7);
        assert!(p2_bps < 2_200_000);

        for _ in 0..60 {
            let mut deltas = [0u8; 6];
            let base = seq;
            let ref_64ms = (recv_us / 64_000) as u32;
            let mut prev_r = (ref_64ms as i64) * 64_000;
            for d_slot in &mut deltas {
                bwe.on_packet_sent(seq, send_us, 1200, false);
                seq = seq.wrapping_add(1);
                let d = ((recv_us - prev_r) / 250).clamp(0, 255);
                *d_slot = d as u8;
                prev_r += d * 250;
                send_us += 1_000;
                recv_us += 1_000;
            }
            send_us += 30_000;
            recv_us += 30_000;
            let mut pkt = [0u8; 256];
            let plen = build_twcc_rl_small(&mut pkt, base, 6, ref_64ms, fb_cnt, &deltas);
            fb_cnt = fb_cnt.wrapping_add(1);
            assert!(bwe.on_twcc_feedback(&pkt[..plen], send_us).is_ok());
        }
        assert!((bwe.target_bps as f64) > (p2_bps as f64) * 1.4);
    }

    #[test]
    fn test_twcc_status_vector_2bit_wraparound_and_atomic_rejection() {
        // 1-bit status vector with 50% loss
        let mut bwe = Bwe::new(300_000, 10_000_000);
        let init_bps = bwe.target_bps;
        let t = 5_000_000i64;
        for i in 0..28u16 {
            bwe.on_packet_sent(100 + i, t + (i as i64) * 2000, 1200, false);
        }
        let mut pkt = [0u8; 128];
        let mut pos = build_twcc_header(&mut pkt, 100, 28, 100, 1);
        wr_be16(&mut pkt[pos..pos + 2], 0xAAAA);
        pos += 2;
        wr_be16(&mut pkt[pos..pos + 2], 0xAAAA);
        pos += 2;
        for _ in 0..14 {
            pkt[pos] = 8;
            pos += 1;
        }
        let plen = finalize_twcc(&mut pkt, pos);
        assert!(bwe.on_twcc_feedback(&pkt[..plen], t + 100_000).is_ok());
        assert!(bwe.target_bps < init_bps);

        // 2-bit vector + signed deltas + sym=3 + late arrival
        let mut bwe2 = Bwe::new(300_000, 25_000_000);
        let t2 = 2_000_000i64;
        for i in 0..7u16 {
            bwe2.on_packet_sent(50 + i, t2 + (i as i64) * 6000, 1200, false);
        }
        let chunk2 = 0xC000u16
            | (1 << 12)
            | (2 << 10)
            | (2 << 8)
            | (3 << 6)
            | (0 << 4)
            | (1 << 2)
            | 3;
        let mut pkt2 = [0u8; 128];
        let mut p2 = build_twcc_header(&mut pkt2, 50, 7, 100, 1);
        wr_be16(&mut pkt2[p2..p2 + 2], chunk2);
        p2 += 2;
        pkt2[p2] = 4;
        p2 += 1;
        wr_be16(&mut pkt2[p2..p2 + 2], 400);
        p2 += 2;
        wr_be16(&mut pkt2[p2..p2 + 2], (-40i16) as u16);
        p2 += 2;
        pkt2[p2] = 8;
        p2 += 1;
        let plen2 = finalize_twcc(&mut pkt2, p2);
        assert!(bwe2.on_twcc_feedback(&pkt2[..plen2], t2 + 100_000).is_ok());
        assert_eq!(bwe2.sent_ring[54 & BWE_PKT_MASK].reported, 1);
        assert_eq!(bwe2.sent_ring[53 & BWE_PKT_MASK].reported, 2);
        assert_eq!(bwe2.loss_win_recv, 6);
        assert_eq!(bwe2.loss_win_lost, 1);

        // Late arrival of seq 54
        let mut late_pkt = [0u8; 64];
        let lplen = build_twcc_rl_small(&mut late_pkt, 54, 1, 101, 2, &[12]);
        assert!(bwe2
            .on_twcc_feedback(&late_pkt[..lplen], t2 + 164_000)
            .is_ok());
        assert_eq!(bwe2.sent_ring[54 & BWE_PKT_MASK].reported, 2);
        assert_eq!(bwe2.loss_win_recv, 7);

        // 16-bit seq wrap + 24-bit ref_time wrap + atomic rejection
        let mut bwe3 = Bwe::new(300_000, 25_000_000);
        let deltas = [8u8; 16];
        for i in 0..16u16 {
            bwe3.on_packet_sent(0xFFF8u16.wrapping_add(i), 3_000_000 + (i as i64) * 2000, 1000, false);
        }
        let mut wp1 = [0u8; 128];
        let wl1 = build_twcc_rl_small(&mut wp1, 0xFFF8, 8, 0x00FF_FFFE, 1, &deltas[..8]);
        assert!(bwe3.on_twcc_feedback(&wp1[..wl1], 3_050_000).is_ok());
        let mut wp2 = [0u8; 128];
        let wl2 = build_twcc_rl_small(&mut wp2, 0x0000, 8, 0x0000_0002, 2, &deltas[8..]);
        assert!(bwe3.on_twcc_feedback(&wp2[..wl2], 3_306_000).is_ok());
        assert_eq!(bwe3.ref_time_base_us, 256_000);

        let snap = bwe3.clone();
        let mut bad_rl = [0u8; 24];
        let mut bp = build_twcc_header(&mut bad_rl, 8, 4, 0x123456, 3);
        wr_be16(&mut bad_rl[bp..bp + 2], 1 << 13);
        bp += 2;
        let bl = finalize_twcc(&mut bad_rl, bp);
        assert!(bwe3.on_twcc_feedback(&bad_rl[..bl], 3_400_000).is_err());
        assert_eq!(bwe3, snap);
    }

    #[test]
    fn test_owd_route_shift_initial_rtt_and_idle_alr() {
        // Initial RTT fast-start
        let mut bwe = Bwe::new(300_000, 25_000_000);
        assert_eq!(bwe.on_initial_rtt(0.0), None);
        assert_eq!(bwe.on_initial_rtt(20.0), None);
        assert_eq!(bwe.on_initial_rtt(15.0), Some(10_000_000));
        let mut bwe_lan = Bwe::new(300_000, 25_000_000);
        assert_eq!(bwe_lan.on_initial_rtt(2.5), Some(12_000_000));
        assert_eq!(bwe_lan.on_initial_rtt(1.0), None);

        // Permanent +80ms route shift resets OWD baseline cleanly
        let mut bwe_rs = Bwe::new(300_000, 20_000_000);
        let mut seq = 1u16;
        let mut send_us = 1_000_000i64;
        let base_owd_us = 20_000i64;
        for round in 0..19 {
            let owd_us = if round == 0 {
                base_owd_us
            } else {
                base_owd_us + 80_000 + if (round & 1) != 0 { 1_000 } else { -1_000 }
            };
            let recv_us = send_us + owd_us;
            let ref_64ms = (recv_us / 64_000) as u32;
            let ref_us = (ref_64ms as i64) * 64_000;
            let d = ((recv_us - ref_us) / 250).clamp(0, 255) as u8;
            bwe_rs.on_packet_sent(seq, send_us, 1200, false);
            let mut pkt = [0u8; 64];
            let plen = build_twcc_rl_small(&mut pkt, seq, 1, ref_64ms, round as u8, &[d]);
            seq = seq.wrapping_add(1);
            assert!(bwe_rs.on_twcc_feedback(&pkt[..plen], send_us).is_ok());
            send_us += 50_000;
        }
        assert!(bwe_rs.qdelay_ms <= 5.0);

        // Interop check with TwccReceiver -> Bwe
        let mut rx = TwccReceiver::new();
        let mut bwe_io = Bwe::new(300_000, 25_000_000);
        for i in 0..10u16 {
            let s_us = 1_000_000 + (i as i64) * 2000;
            bwe_io.on_packet_sent(i, s_us, 1200, false);
            if i != 4 {
                rx.record_packet(i, s_us + 10_000);
            }
        }
        let mut fb = [0u8; 256];
        let flen = rx.build_feedback(1, 2, &mut fb).unwrap();
        assert!(bwe_io.on_twcc_feedback(&fb[..flen], 1_050_000).is_ok());
        assert_eq!(bwe_io.loss_win_recv, 9);
        assert_eq!(bwe_io.loss_win_lost, 1);
    }

    #[test]
    fn test_severe_congestion_and_ring_wraparound_dedup() {
        let mut bwe = Bwe::new(300_000, 20_000_000);
        let mut send_seq = 1u16;
        let mut ack_seq = 1u16;
        let mut send_us = 1_000_000i64;
        let mut recv_us = 1_020_000i64;
        let mut fb_cnt = 0u8;

        for _ in 0..18 {
            for _ in 0..32 {
                bwe.on_packet_sent(send_seq, send_us, 1200, false);
                send_seq = send_seq.wrapping_add(1);
                send_us += 2_000;
            }
            let base = ack_seq;
            let ref_64ms = (recv_us / 64_000) as u32;
            let mut prev_r = (ref_64ms as i64) * 64_000;
            let mut deltas = [0u8; 2];
            for d_slot in &mut deltas {
                let d = ((recv_us - prev_r) / 250).clamp(0, 255);
                *d_slot = d as u8;
                prev_r += d * 250;
                recv_us += 32_000;
                ack_seq = ack_seq.wrapping_add(1);
            }
            let mut pkt = [0u8; 64];
            let plen = build_twcc_rl_small(&mut pkt, base, 2, ref_64ms, fb_cnt, &deltas);
            fb_cnt = fb_cnt.wrapping_add(1);
            assert!(bwe.on_twcc_feedback(&pkt[..plen], send_us).is_ok());
        }
        assert!(bwe.sent_bps >= 4_000_000.0);
        assert!(bwe.acked_bps > 0.0 && bwe.acked_bps <= 400_000.0);
        assert!(bwe.target_bps <= 500_000);
        assert!(bwe.had_overuse);

        // Reordered TWCC after 4096-slot wraparound must not double-count lost packets
        let mut bwe2 = Bwe::new(300_000, 25_000_000);
        let start = bwe2.target_bps;
        let mut t = 1_000_000i64;
        for s in 0..5000u16 {
            bwe2.on_packet_sent(s, t, 1200, false);
            t += 1000;
        }
        let deltas = [4u8; 100];
        let mut fb_recv = [0u8; 256];
        let rlen = build_twcc_rl_small(&mut fb_recv, 100, 100, 100, 1, &deltas);
        assert!(bwe2.on_twcc_feedback(&fb_recv[..rlen], t + 20_000).is_ok());

        let mut fb_lost = [0u8; 64];
        let mut pos = build_twcc_header(&mut fb_lost, 0, 100, 101, 2);
        wr_be16(&mut fb_lost[pos..pos + 2], 100);
        pos += 2;
        let llen = finalize_twcc(&mut fb_lost, pos);
        assert!(bwe2.on_twcc_feedback(&fb_lost[..llen], t + 40_000).is_ok());
        assert!(bwe2.last_loss_rate > 0.4);
        assert!(bwe2.target_bps < start);
        let backed_off = bwe2.target_bps;

        assert!(bwe2.on_twcc_feedback(&fb_lost[..llen], t + 600_000).is_ok());
        assert_eq!(bwe2.loss_win_lost, 0);
        assert_eq!(bwe2.target_bps, backed_off);
    }

    #[test]
    fn test_bwe_chaos_multi_seed_invariants() {
        fn rng_next(state: &mut u64) -> u64 {
            let mut x = *state;
            if x == 0 {
                x = 0x9e37_79b9_7f4a_7c15;
            }
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            *state = x;
            x.wrapping_mul(2_685_821_657_736_338_717)
        }
        fn rng_uniform(state: &mut u64) -> f64 {
            ((rng_next(state) >> 11) as f64) * (1.0 / 9_007_199_254_740_992.0)
        }
        fn rng_range(state: &mut u64, lo: f64, hi: f64) -> f64 {
            lo + (hi - lo) * rng_uniform(state)
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum NetRegime {
            Clean,
            WifiJitter,
            NarrowBottleneck,
            BufferbloatLoss,
            Blackout,
            HighRttMildLoss,
        }

        let fps_choices = [30i64, 60, 120];
        for seed in 1u64..=24 {
            let fps = fps_choices[(seed % 3) as usize];
            let frame_us = 1_000_000 / fps;
            let dt = frame_us as f64 / 1e6;
            let mut rng = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mut sim_rng = seed ^ 0xA5A5_A5A5;

            let mut bwe = Bwe::new(300_000, 25_000_000);
            let mut twcc_rx = TwccReceiver::new();
            let mut now_us = 1_000_000i64;
            let mut queue_drain_us = now_us;
            let mut last_fb_us = now_us;
            let mut next_seq = 0u16;
            let mut byte_credit = 0.0f64;

            let mut inflight: std::collections::VecDeque<(u16, i64)> =
                std::collections::VecDeque::new();
            let mut fb_q: std::collections::VecDeque<(i64, Vec<u8>)> =
                std::collections::VecDeque::new();

            let mut regime = NetRegime::Clean;
            let mut cap_bps = 22e6f64;
            let mut prop_ms = 15.0f64;
            let mut loss_rate = 0.0f64;
            let mut blackout = false;
            let mut demand_bps = 18e6f64;
            let mut net_rem = 5.0f64;

            let mut clean_active_s = 0.0f64;
            let mut q_high_s = 0.0f64;
            let mut heavy_loss_s = 0.0f64;
            let mut heavy_loss_start_tgt = 0u32;
            let mut needs_liveness = false;
            let mut liveness_clean_s = 0.0f64;

            let total_frames = (35.0 / dt) as i32;
            for _ in 0..total_frames {
                net_rem -= dt;
                if net_rem <= 0.0 {
                    let u = rng_uniform(&mut rng);
                    regime = if matches!(
                        regime,
                        NetRegime::Blackout | NetRegime::BufferbloatLoss | NetRegime::NarrowBottleneck
                    ) && u < 0.65
                    {
                        NetRegime::Clean
                    } else if u < 0.35 {
                        NetRegime::Clean
                    } else if u < 0.50 {
                        NetRegime::WifiJitter
                    } else if u < 0.68 {
                        NetRegime::NarrowBottleneck
                    } else if u < 0.80 {
                        NetRegime::BufferbloatLoss
                    } else if u < 0.90 {
                        NetRegime::Blackout
                    } else {
                        NetRegime::HighRttMildLoss
                    };
                    blackout = false;
                    loss_rate = 0.0;
                    match regime {
                        NetRegime::Clean => {
                            cap_bps = rng_range(&mut rng, 15e6, 25e6);
                            prop_ms = rng_range(&mut rng, 5.0, 35.0);
                            demand_bps = rng_range(&mut rng, 14e6, 22e6);
                            net_rem = rng_range(&mut rng, 9.0, 12.0);
                        }
                        NetRegime::WifiJitter => {
                            cap_bps = rng_range(&mut rng, 18e6, 25e6);
                            prop_ms = rng_range(&mut rng, 8.0, 25.0);
                            demand_bps = rng_range(&mut rng, 14e6, 20e6);
                            net_rem = rng_range(&mut rng, 6.0, 9.0);
                        }
                        NetRegime::NarrowBottleneck => {
                            cap_bps = rng_range(&mut rng, 0.8e6, 2.2e6);
                            prop_ms = rng_range(&mut rng, 10.0, 40.0);
                            demand_bps = rng_range(&mut rng, 14e6, 20e6);
                            net_rem = rng_range(&mut rng, 7.0, 10.0);
                        }
                        NetRegime::BufferbloatLoss => {
                            cap_bps = rng_range(&mut rng, 8e6, 20e6);
                            prop_ms = rng_range(&mut rng, 15.0, 45.0);
                            loss_rate = rng_range(&mut rng, 0.16, 0.28);
                            demand_bps = rng_range(&mut rng, 14e6, 20e6);
                            net_rem = rng_range(&mut rng, 5.0, 7.0);
                        }
                        NetRegime::Blackout => {
                            cap_bps = 20e6;
                            prop_ms = 20.0;
                            blackout = true;
                            net_rem = rng_range(&mut rng, 1.5, 3.0);
                        }
                        NetRegime::HighRttMildLoss => {
                            cap_bps = rng_range(&mut rng, 15e6, 25e6);
                            prop_ms = rng_range(&mut rng, 65.0, 95.0);
                            loss_rate = rng_range(&mut rng, 0.005, 0.015);
                            demand_bps = rng_range(&mut rng, 14e6, 20e6);
                            net_rem = rng_range(&mut rng, 8.0, 11.0);
                        }
                    }
                    clean_active_s = 0.0;
                    heavy_loss_s = 0.0;
                }

                now_us += frame_us;
                while let Some((deliver_us, _)) = fb_q.front() {
                    if *deliver_us > now_us {
                        break;
                    }
                    let (del_us, fb_pkt) = fb_q.pop_front().unwrap();
                    let _ = bwe.on_twcc_feedback(&fb_pkt, del_us);
                }

                let enc_cap_bps = 0.80 * (bwe.target_bps as f64) * 0.75;
                let send_bps = demand_bps.min(enc_cap_bps).max(50_000.0);
                byte_credit += send_bps * dt / 8.0;
                let mut frame_bytes = byte_credit as u32;
                if frame_bytes >= 200 {
                    byte_credit -= frame_bytes as f64;
                } else {
                    frame_bytes = 0;
                }

                let npkts = frame_bytes.div_ceil(1200);
                let pace_span_us = frame_us.min(4_000);
                for k in 0..npkts {
                    let sz = frame_bytes.min(1200) as u16;
                    frame_bytes -= sz as u32;
                    let pace_us = if npkts > 1 {
                        (k as i64) * pace_span_us / (npkts as i64)
                    } else {
                        0
                    };
                    let send_us = now_us + pace_us;
                    let seq = next_seq;
                    next_seq = next_seq.wrapping_add(1);
                    bwe.on_packet_sent(seq, send_us, sz, false);

                    if queue_drain_us < send_us {
                        queue_drain_us = send_us;
                    }
                    let q_wait_us = queue_drain_us - send_us;
                    let ser_us = (((sz as f64) * 8.0 * 1e6) / cap_bps).max(1.0) as i64;
                    if blackout || ((q_wait_us + ser_us) as f64) > 2_000_000.0 {
                        continue;
                    }
                    queue_drain_us += ser_us;
                    if loss_rate > 0.0 && rng_uniform(&mut sim_rng) < loss_rate {
                        continue;
                    }
                    let recv_us = queue_drain_us + (prop_ms * 1000.0) as i64;
                    inflight.push_back((seq, recv_us));
                }

                let cur_queue_ms = if queue_drain_us > now_us {
                    (queue_drain_us - now_us) as f64 / 1000.0
                } else {
                    0.0
                };

                while let Some(&(_, r_us)) = inflight.front() {
                    if r_us > now_us {
                        break;
                    }
                    let (seq, recv_us) = inflight.pop_front().unwrap();
                    twcc_rx.record_packet(seq, recv_us);
                }

                if now_us - last_fb_us >= 50_000 {
                    let mut fb_buf = [0u8; 2048];
                    if let Some(flen) = twcc_rx.build_feedback(1, 2, &mut fb_buf) {
                        let del_us = now_us + (prop_ms * 1000.0) as i64;
                        fb_q.push_back((del_us, fb_buf[..flen].to_vec()));
                    }
                    last_fb_us = now_us;
                }

                let is_clean_active =
                    regime == NetRegime::Clean && cap_bps >= 12e6 && demand_bps >= 10e6;
                if is_clean_active {
                    clean_active_s += dt;
                    let goal = 0.50 * cap_bps.min(demand_bps);
                    assert!(
                        clean_active_s < 9.0 || (bwe.target_bps as f64) >= goal,
                        "seed={seed} starvation tgt={} goal={goal}",
                        bwe.target_bps
                    );
                } else {
                    clean_active_s = 0.0;
                }

                if !blackout && cur_queue_ms > 700.0 && bwe.target_bps > 350_000 {
                    q_high_s += dt;
                    assert!(
                        q_high_s < 4.0,
                        "seed={seed} queue runaway q={cur_queue_ms} tgt={}",
                        bwe.target_bps
                    );
                } else {
                    q_high_s = 0.0;
                }

                if !blackout && loss_rate >= 0.15 && bwe.sent_bps >= 1.5e6 {
                    if heavy_loss_s == 0.0 {
                        heavy_loss_start_tgt = bwe.target_bps;
                    }
                    heavy_loss_s += dt;
                    assert!(
                        heavy_loss_s < 3.5
                            || heavy_loss_start_tgt < 6_000_000
                            || bwe.target_bps <= (0.85 * heavy_loss_start_tgt as f64) as u32,
                        "seed={seed} no loss backoff start={heavy_loss_start_tgt} cur={}",
                        bwe.target_bps
                    );
                } else {
                    heavy_loss_s = 0.0;
                }

                if blackout || loss_rate >= 0.15 || bwe.target_bps < 2_000_000 {
                    needs_liveness = true;
                    liveness_clean_s = 0.0;
                } else if needs_liveness && is_clean_active {
                    liveness_clean_s += dt;
                    let goal = 0.50 * cap_bps.min(demand_bps);
                    if (bwe.target_bps as f64) >= goal {
                        needs_liveness = false;
                        liveness_clean_s = 0.0;
                    } else {
                        assert!(
                            liveness_clean_s < 10.0,
                            "seed={seed} no liveness recovery tgt={} goal={goal}",
                            bwe.target_bps
                        );
                    }
                } else {
                    liveness_clean_s = 0.0;
                }
            }
        }
    }
}
