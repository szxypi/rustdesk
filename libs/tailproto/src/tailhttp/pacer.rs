use serde::{Deserialize, Serialize};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

pub const INITIAL_YIELD_CAP_BPS: u64 = 2 * 1024 * 1024;
pub const MIN_YIELD_CAP_BPS: u64 = 512 * 1024;
pub const MAX_YIELD_CAP_BPS: u64 = 32 * 1024 * 1024;
pub const DECREASE_COOLDOWN_NS: u64 = 500_000_000;
pub const RECOVERY_DELAY_NS: u64 = 2_000_000_000;
pub const RECOVERY_STEP_INTERVAL_NS: u64 = 1_000_000_000;
pub const MAX_BURST_NS: u64 = 20_000_000;
pub const MAX_SINGLE_WAIT_NS: u64 = 250_000_000;
pub const ABORT_SLICE_NS: u64 = 50_000_000;
pub const DOWNLOAD_PACE_THRESHOLD_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacerSnapshot {
    pub current_cap_bps: u64,
    pub active_sessions: usize,
    pub congestion_events: u64,
    pub total_paced_bytes: u64,
    pub total_wait_ms: u64,
}

struct PacerState {
    active_sessions: usize,
    last_congestion_ns: u64,
    last_adjust_ns: u64,
    next_allowed_ns: u64,
}

type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

fn monotonic_now_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(Instant::now);
    let elapsed = Instant::now().saturating_duration_since(epoch).as_nanos();
    let offset = 1_000_000_000u64;
    offset.saturating_add(u64::try_from(elapsed).unwrap_or(u64::MAX - offset))
}

/// Congestion-aware virtual-time token-bucket pacer shared across concurrent HTTP transfers.
pub struct HttpTransferPacer {
    cap_bps: AtomicU64,
    active_sessions_atomic: AtomicUsize,
    congestion_events: AtomicU64,
    total_paced_bytes: AtomicU64,
    total_wait_ns: AtomicU64,
    state: Mutex<PacerState>,
    clock: ClockFn,
}

impl Default for HttpTransferPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransferPacer {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(monotonic_now_ns))
    }

    pub fn with_clock(clock: ClockFn) -> Self {
        Self {
            cap_bps: AtomicU64::new(0),
            active_sessions_atomic: AtomicUsize::new(0),
            congestion_events: AtomicU64::new(0),
            total_paced_bytes: AtomicU64::new(0),
            total_wait_ns: AtomicU64::new(0),
            state: Mutex::new(PacerState {
                active_sessions: 0,
                last_congestion_ns: 0,
                last_adjust_ns: 0,
                next_allowed_ns: 0,
            }),
            clock,
        }
    }

    pub fn global() -> &'static Arc<Self> {
        static GLOBAL: OnceLock<Arc<HttpTransferPacer>> = OnceLock::new();
        GLOBAL.get_or_init(|| Arc::new(HttpTransferPacer::new()))
    }

    pub fn current_cap_bps(&self) -> u64 {
        self.cap_bps.load(Ordering::Acquire)
    }

    pub fn session_started(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_sessions = st.active_sessions.saturating_add(1);
        self.active_sessions_atomic
            .store(st.active_sessions, Ordering::Release);
    }

    pub fn session_ended(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active_sessions = st.active_sessions.saturating_sub(1);
        self.active_sessions_atomic
            .store(st.active_sessions, Ordering::Release);
        if st.active_sessions == 0 {
            self.cap_bps.store(0, Ordering::Release);
            st.last_congestion_ns = 0;
            st.last_adjust_ns = 0;
            st.next_allowed_ns = 0;
        }
    }

    /// Records a congestion signal from the real-time media transport.
    pub fn note_congestion(&self) {
        let now = (self.clock)();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.active_sessions == 0 {
            return;
        }
        self.congestion_events.fetch_add(1, Ordering::Relaxed);
        st.last_congestion_ns = now;
        let cap = self.cap_bps.load(Ordering::Relaxed);
        if cap == 0 {
            self.cap_bps.store(INITIAL_YIELD_CAP_BPS, Ordering::Release);
            st.last_adjust_ns = now;
        } else if now >= st.last_adjust_ns && (now - st.last_adjust_ns) >= DECREASE_COOLDOWN_NS {
            let next_cap = (cap / 2).max(MIN_YIELD_CAP_BPS);
            self.cap_bps.store(next_cap, Ordering::Release);
            st.last_adjust_ns = now;
        }
    }

    /// Triggers congestion yield when the media target bitrate drops by at least 5%.
    pub fn note_bitrate_change(&self, prev_bps: u64, new_bps: u64) {
        if prev_bps > 0 && u128::from(new_bps) * 100 <= u128::from(prev_bps) * 95 {
            self.note_congestion();
        }
    }

    /// Reserves a virtual-time transmission deadline (in monotonic ns) for `bytes`.
    /// Returns `0` immediately on the lock-free fast path when unlimited.
    pub fn reserve_deadline_ns(&self, bytes: usize) -> u64 {
        if bytes == 0 || self.cap_bps.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let now = (self.clock)();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut cap = self.cap_bps.load(Ordering::Relaxed);
        if cap == 0 || st.active_sessions == 0 {
            return 0;
        }

        let recovery_start = st.last_congestion_ns.saturating_add(RECOVERY_DELAY_NS);
        if now >= recovery_start {
            let rbase = recovery_start.saturating_sub(RECOVERY_STEP_INTERVAL_NS);
            let base = st.last_adjust_ns.max(rbase);
            if now >= base {
                let steps = (now - base) / RECOVERY_STEP_INTERVAL_NS;
                if steps > 0 {
                    for _ in 0..steps {
                        cap = cap.saturating_add(cap / 2);
                        if cap >= MAX_YIELD_CAP_BPS {
                            self.cap_bps.store(0, Ordering::Release);
                            st.next_allowed_ns = 0;
                            return 0;
                        }
                    }
                    self.cap_bps.store(cap, Ordering::Release);
                    st.last_adjust_ns =
                        base.saturating_add(steps.saturating_mul(RECOVERY_STEP_INTERVAL_NS));
                }
            }
        }

        let bytes_u64 = bytes as u64;
        self.total_paced_bytes
            .fetch_add(bytes_u64, Ordering::Relaxed);
        let slot_ns = match bytes_u64.checked_mul(1_000_000_000) {
            Some(prod) => prod / cap,
            None => MAX_SINGLE_WAIT_NS,
        };
        let floor_ns = now.saturating_sub(MAX_BURST_NS);
        let base_ns = floor_ns.max(st.next_allowed_ns);
        let next_ns = base_ns.saturating_add(slot_ns);
        st.next_allowed_ns = next_ns;
        if next_ns > now {
            next_ns
        } else {
            0
        }
    }

    pub fn reserve_delay_ns(&self, bytes: usize) -> u64 {
        let target = self.reserve_deadline_ns(bytes);
        if target == 0 {
            return 0;
        }
        let now = (self.clock)();
        target.saturating_sub(now)
    }

    /// Asynchronously paces `bytes` across concurrent transfers without holding locks across `.await`.
    pub async fn pace(&self, bytes: usize, cancel: &AtomicBool) {
        let target = self.reserve_deadline_ns(bytes);
        if target == 0 {
            return;
        }
        loop {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let now = (self.clock)();
            if now >= target || self.cap_bps.load(Ordering::Acquire) == 0 {
                return;
            }
            let rem = target - now;
            let wait_ns = rem.min(ABORT_SLICE_NS);
            if wait_ns < 1_000_000 {
                return;
            }
            tokio::time::sleep(Duration::from_nanos(wait_ns)).await;
            self.total_wait_ns.fetch_add(wait_ns, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> PacerSnapshot {
        PacerSnapshot {
            current_cap_bps: self.cap_bps.load(Ordering::Acquire),
            active_sessions: self.active_sessions_atomic.load(Ordering::Acquire),
            congestion_events: self.congestion_events.load(Ordering::Relaxed),
            total_paced_bytes: self.total_paced_bytes.load(Ordering::Relaxed),
            total_wait_ms: self.total_wait_ns.load(Ordering::Relaxed) / 1_000_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_state_machine_exact_transitions() {
        let now = Arc::new(AtomicU64::new(10_000_000_000));
        let now_clone = Arc::clone(&now);
        let pacer = HttpTransferPacer::with_clock(Arc::new(move || now_clone.load(Ordering::SeqCst)));

        // Idle: no active sessions -> congestion ignored.
        assert_eq!(pacer.current_cap_bps(), 0);
        assert_eq!(pacer.reserve_delay_ns(65_536), 0);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), 0);
        assert_eq!(pacer.snapshot().congestion_events, 0);

        // Active session starts unlimited.
        pacer.session_started();
        assert_eq!(pacer.current_cap_bps(), 0);
        assert_eq!(pacer.reserve_delay_ns(65_536), 0);

        // < 5% bitrate drop does not trigger congestion.
        pacer.note_bitrate_change(10_000_000, 9_600_000);
        assert_eq!(pacer.current_cap_bps(), 0);

        // >= 5% bitrate drop triggers initial 2 MiB/s cap.
        pacer.note_bitrate_change(10_000_000, 9_500_000);
        assert_eq!(pacer.current_cap_bps(), INITIAL_YIELD_CAP_BPS);

        // 500 ms cooldown prevents rapid collapse.
        now.fetch_add(100_000_000, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), INITIAL_YIELD_CAP_BPS);
        now.fetch_add(399_000_000, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), INITIAL_YIELD_CAP_BPS);

        // After >= 500 ms cooldown, halves down to 512 KiB/s floor.
        now.fetch_add(1_000_000, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), 1024 * 1024);

        now.fetch_add(DECREASE_COOLDOWN_NS, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), MIN_YIELD_CAP_BPS);

        // Stays clamped at floor.
        now.fetch_add(DECREASE_COOLDOWN_NS, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), MIN_YIELD_CAP_BPS);

        // Concurrent reservations accumulate virtual time across streams.
        let d1 = pacer.reserve_delay_ns(65_536);
        let d2 = pacer.reserve_delay_ns(65_536);
        let d3 = pacer.reserve_delay_ns(65_536);
        assert!(d1 > 0);
        assert!(d2 > d1);
        assert!(d3 > MAX_SINGLE_WAIT_NS);

        // < 2s calm does not ramp yet.
        now.fetch_add(1_900_000_000, Ordering::SeqCst);
        let _ = pacer.reserve_delay_ns(1);
        assert_eq!(pacer.current_cap_bps(), MIN_YIELD_CAP_BPS);

        // At 2.0s calm, first 1.5x ramp step triggers.
        now.fetch_add(100_000_000, Ordering::SeqCst);
        let _ = pacer.reserve_delay_ns(1);
        assert_eq!(pacer.current_cap_bps(), (MIN_YIELD_CAP_BPS * 3) / 2);

        // Continues ramping 1.5x/s until >= 32 MiB/s resets to 0 (unlimited).
        let mut prev = pacer.current_cap_bps();
        let mut steps = 0;
        while pacer.current_cap_bps() > 0 && steps < 30 {
            now.fetch_add(RECOVERY_STEP_INTERVAL_NS, Ordering::SeqCst);
            let delay = pacer.reserve_delay_ns(1);
            let next = pacer.current_cap_bps();
            if next == 0 {
                assert_eq!(delay, 0);
            } else {
                assert!(next > prev);
                prev = next;
            }
            steps += 1;
        }
        assert_eq!(pacer.current_cap_bps(), 0);
        assert_eq!(pacer.reserve_delay_ns(65_536), 0);

        // 60s calm recovers from floor to unlimited in a single call.
        pacer.note_congestion();
        now.fetch_add(DECREASE_COOLDOWN_NS, Ordering::SeqCst);
        pacer.note_congestion();
        now.fetch_add(DECREASE_COOLDOWN_NS, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), MIN_YIELD_CAP_BPS);
        now.fetch_add(60_000_000_000, Ordering::SeqCst);
        assert_eq!(pacer.reserve_deadline_ns(65_536), 0);
        assert_eq!(pacer.current_cap_bps(), 0);

        // Multiple sessions persist cap until the last session ends.
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), INITIAL_YIELD_CAP_BPS);
        pacer.session_started();
        pacer.session_ended();
        assert_eq!(pacer.current_cap_bps(), INITIAL_YIELD_CAP_BPS);
        pacer.session_ended();
        assert_eq!(pacer.current_cap_bps(), 0);

        // Extra session_ended saturates cleanly at 0.
        pacer.session_ended();
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), 0);

        let snap = pacer.snapshot();
        assert_eq!(snap.active_sessions, 0);
        assert!(snap.congestion_events >= 8);
        assert!(snap.total_paced_bytes >= 3 * 65_536);
    }

    #[tokio::test]
    async fn pacer_eight_concurrent_streams_respect_floor_cap() {
        let offset = Arc::new(AtomicU64::new(0));
        let offset_clone = Arc::clone(&offset);
        let pacer = Arc::new(HttpTransferPacer::with_clock(Arc::new(move || {
            monotonic_now_ns().saturating_add(offset_clone.load(Ordering::SeqCst))
        })));

        pacer.session_started();
        pacer.note_congestion();
        offset.fetch_add(DECREASE_COOLDOWN_NS, Ordering::SeqCst);
        pacer.note_congestion();
        offset.fetch_add(DECREASE_COOLDOWN_NS, Ordering::SeqCst);
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), MIN_YIELD_CAP_BPS);

        let streams = 8usize;
        let chunks_per_stream = 2usize;
        let chunk_bytes = 64 * 1024usize;
        let total_bytes = streams * chunks_per_stream * chunk_bytes;
        let cancel = Arc::new(AtomicBool::new(false));

        let start = Instant::now();
        let mut handles = Vec::with_capacity(streams);
        for _ in 0..streams {
            let p = Arc::clone(&pacer);
            let c = Arc::clone(&cancel);
            handles.push(tokio::spawn(async move {
                for _ in 0..chunks_per_stream {
                    p.pace(chunk_bytes, &c).await;
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let elapsed = start.elapsed().as_secs_f64();
        let agg_kibs = (total_bytes as f64 / 1024.0) / elapsed.max(0.0001);
        assert!(
            elapsed > 1.5,
            "8 concurrent streams at 512 KiB/s must wait ~2.0s for 1 MiB, got {elapsed:.3}s"
        );
        assert!(
            agg_kibs < 680.0,
            "8 concurrent streams must stay bounded near 512 KiB/s, got {agg_kibs:.1} KiB/s"
        );
        assert!(pacer.snapshot().total_wait_ms > 1000);
    }

    #[tokio::test]
    async fn pacer_respects_cancel_flag() {
        let pacer = Arc::new(HttpTransferPacer::new());
        pacer.session_started();
        pacer.note_congestion();
        let cancel = Arc::new(AtomicBool::new(false));

        let p = Arc::clone(&pacer);
        let c = Arc::clone(&cancel);
        let start = Instant::now();
        let task = tokio::spawn(async move {
            // 4 MiB at 2 MiB/s would normally wait ~2s.
            p.pace(4 * 1024 * 1024, &c).await;
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel.store(true, Ordering::Relaxed);
        task.await.unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "cancel flag must abort pacer sleep promptly"
        );
    }
}
