// 24FPS (actually 23.976FPS) is what video professionals ages ago determined to be the
// slowest playback rate that still looks smooth enough to feel real.
// Our eyes can see a slight difference and even though 30FPS actually shows
// more information and is more realistic.
// 60FPS is commonly used in game, teamviewer 12 support this for video editing user.

// how to capture with mouse cursor:
// https://docs.microsoft.com/zh-cn/windows/win32/direct3ddxgi/desktop-dup-api?redirectedfrom=MSDN

// RECORD: The following Project has implemented audio capture, hardware codec and mouse cursor drawn.
// https://github.com/PHZ76/DesktopSharing

// dxgi memory leak issue
// https://stackoverflow.com/questions/47801238/memory-leak-in-creating-direct2d-device
// but per my test, it is more related to AcquireNextFrame,
// https://forums.developer.nvidia.com/t/dxgi-outputduplication-memory-leak-when-using-nv-but-not-amd-drivers/108582

// to-do:
// https://slhck.info/video/2017/03/01/rate-control.html

use super::{display_service::check_display_changed, service::ServiceTmpl, video_qos::VideoQoS, *};
#[cfg(target_os = "linux")]
use crate::common::SimpleCallOnReturn;
#[cfg(target_os = "linux")]
use crate::platform::linux::is_x11;
use crate::privacy_mode::{get_privacy_mode_conn_id, INVALID_PRIVACY_MODE_CONN_ID};
#[cfg(windows)]
use crate::{
    platform::windows::is_process_consent_running,
    privacy_mode::{is_current_privacy_mode_impl, PRIVACY_MODE_IMPL_WIN_MAG},
    ui_interface::is_installed,
};
use hbb_common::{anyhow::anyhow, config};
#[cfg(feature = "hwcodec")]
use scrap::hwcodec::{HwRamEncoder, HwRamEncoderConfig};
#[cfg(feature = "vram")]
use scrap::vram::{VRamEncoder, VRamEncoderConfig};
#[cfg(not(windows))]
use scrap::Capturer;
use scrap::{
    aom::AomEncoderConfig,
    codec::{Encoder, EncoderCfg},
    record::{Recorder, RecorderContext},
    vpxcodec::{VpxEncoderConfig, VpxVideoCodecId},
    CodecFormat, Display, EncodeInput, TraitCapturer, TraitPixelBuffer,
};
#[cfg(windows)]
use std::io::ErrorKind::ConnectionReset;
#[cfg(windows)]
use std::sync::Once;
use std::{
    collections::HashSet,
    io::ErrorKind::WouldBlock,
    ops::{Deref, DerefMut},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Condvar,
    },
    time::{self, Duration, Instant},
};

pub const OPTION_REFRESH: &'static str = "refresh";

mod static_refresh;

#[cfg(windows)]
const DXGI_RECOVERY_LIMIT: usize = 3;
#[cfg(windows)]
const DXGI_RECOVERY_WINDOW: Duration = Duration::from_secs(10);
#[cfg(windows)]
const DXGI_RECOVERY_FRAME_GRACE: Duration = Duration::from_secs(2);
#[cfg(any(windows, test))]
const DXGI_INITIAL_FALLBACK_DELAY: Duration = Duration::from_millis(250);
#[cfg(any(windows, test))]
const DXGI_INITIAL_FALLBACK_MIN_TICKS: u32 = 4;

/// Gates the initial DXGI -> GDI fallback when `AcquireNextFrame` only returns
/// `WouldBlock` (e.g., static desktop right after Windows lock/unlock).
/// Requiring both `DXGI_INITIAL_FALLBACK_MIN_TICKS` polls and
/// `DXGI_INITIAL_FALLBACK_DELAY` elapsed prevents 60/120/144 FPS loops from
/// flipping prematurely from DXGI/VRAM to slower CPU GDI in ~28-67ms.
#[cfg(any(windows, test))]
struct DxgiInitialFallback {
    pending: bool,
    first_would_block_at: Option<Instant>,
    would_block_ticks: u32,
}

#[cfg(any(windows, test))]
impl DxgiInitialFallback {
    fn new() -> Self {
        Self {
            pending: true,
            first_would_block_at: None,
            would_block_ticks: 0,
        }
    }

    fn on_frame(&mut self) -> bool {
        let was_pending = self.pending;
        self.pending = false;
        self.first_would_block_at = None;
        was_pending
    }

    fn on_would_block(&mut self, now: Instant) -> bool {
        if !self.pending {
            return false;
        }
        let started = *self.first_would_block_at.get_or_insert(now);
        self.would_block_ticks = self.would_block_ticks.saturating_add(1);
        if self.would_block_ticks >= DXGI_INITIAL_FALLBACK_MIN_TICKS
            && now.duration_since(started) >= DXGI_INITIAL_FALLBACK_DELAY
        {
            self.pending = false;
            true
        } else {
            false
        }
    }
}

#[cfg(windows)]
struct DxgiRecoveryState {
    attempts: usize,
    window_started: Option<Instant>,
    restart_pending: bool,
    fallback_pending: bool,
}

#[cfg(windows)]
impl DxgiRecoveryState {
    fn new() -> Self {
        Self {
            attempts: 0,
            window_started: None,
            restart_pending: false,
            fallback_pending: false,
        }
    }

    fn next_attempt(&mut self) -> Option<usize> {
        if self
            .window_started
            .map(|started| started.elapsed() > DXGI_RECOVERY_WINDOW)
            .unwrap_or(true)
        {
            self.attempts = 0;
            self.window_started = Some(Instant::now());
        }
        if self.attempts >= DXGI_RECOVERY_LIMIT {
            self.fallback_pending = true;
            return None;
        }
        self.attempts += 1;
        self.restart_pending = true;
        Some(self.attempts)
    }

    fn take_restart_pending(&mut self) -> bool {
        std::mem::take(&mut self.restart_pending)
    }

    fn take_fallback_pending(&mut self) -> bool {
        std::mem::take(&mut self.fallback_pending)
    }
}

struct FrameFetchedNotifier {
    state: Mutex<Vec<(i32, Option<Instant>)>>,
    cvar: Condvar,
}

impl FrameFetchedNotifier {
    fn new() -> Self {
        Self {
            state: Mutex::new(Vec::with_capacity(8)),
            cvar: Condvar::new(),
        }
    }

    #[inline]
    fn notify(&self, conn_id: i32, frame_tm: Option<Instant>) {
        let mut queue = self.state.lock().unwrap();
        queue.push((conn_id, frame_tm));
        drop(queue);
        self.cvar.notify_one();
    }

    #[inline]
    fn clear(&self) {
        self.state.lock().unwrap().clear();
    }

    #[inline]
    fn wait_drain(
        &self,
        fetched_conn_ids: &mut HashSet<i32>,
        expected: usize,
        timeout: Duration,
    ) {
        let mut queue = self.state.lock().unwrap();
        let drain = |q: &mut Vec<(i32, Option<Instant>)>, out: &mut HashSet<i32>| {
            for (id, instant) in q.drain(..) {
                if let Some(tm) = instant {
                    log::trace!("Channel recv latency: {}", tm.elapsed().as_secs_f32());
                }
                out.insert(id);
            }
        };
        drain(&mut queue, fetched_conn_ids);
        if fetched_conn_ids.len() >= expected {
            return;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (guard, wait_res) = self.cvar.wait_timeout(queue, remaining).unwrap();
            queue = guard;
            drain(&mut queue, fetched_conn_ids);
            if fetched_conn_ids.len() >= expected || wait_res.timed_out() {
                break;
            }
        }
    }
}

lazy_static::lazy_static! {
    static ref FRAME_FETCHED_NOTIFIERS: Mutex<HashMap<usize, Arc<FrameFetchedNotifier>>> = Mutex::new(HashMap::default());

    // display_idx -> set of conn id.
    // Used to record which connections need to be notified when
    // 1. A new frame is received from a web client.
    //   Because web client does not send the display index in message `VideoReceived`.
    // 2. The client is closing.
    static ref DISPLAY_CONN_IDS: Arc<Mutex<HashMap<usize, HashSet<i32>>>> = Default::default();
    pub static ref VIDEO_QOS: Arc<Mutex<VideoQoS>> = Default::default();
    pub static ref IS_UAC_RUNNING: Arc<Mutex<bool>> = Default::default();
    pub static ref IS_FOREGROUND_WINDOW_ELEVATED: Arc<Mutex<bool>> = Default::default();
    static ref SCREENSHOTS: Mutex<HashMap<(VideoSource, usize), Screenshot>> = Default::default();
}

static PENDING_SCREENSHOTS: AtomicUsize = AtomicUsize::new(0);

struct Screenshot {
    sid: String,
    tx: Sender,
    restore_vram: bool,
}

#[inline]
fn get_or_create_frame_notifier(display_idx: usize) -> Arc<FrameFetchedNotifier> {
    FRAME_FETCHED_NOTIFIERS
        .lock()
        .unwrap()
        .entry(display_idx)
        .or_insert_with(|| Arc::new(FrameFetchedNotifier::new()))
        .clone()
}

#[inline]
pub fn notify_video_frame_fetched(display_idx: usize, conn_id: i32, frame_tm: Option<Instant>) {
    let notifier = FRAME_FETCHED_NOTIFIERS
        .lock()
        .unwrap()
        .get(&display_idx)
        .cloned();
    if let Some(notifier) = notifier {
        notifier.notify(conn_id, frame_tm);
    }
}

#[inline]
pub fn notify_video_frame_fetched_by_conn_id(conn_id: i32, frame_tm: Option<Instant>) {
    let vec_display_idx: Vec<usize> = {
        let display_conn_ids = DISPLAY_CONN_IDS.lock().unwrap();
        display_conn_ids
            .iter()
            .filter_map(|(display_idx, conn_ids)| {
                if conn_ids.contains(&conn_id) {
                    Some(*display_idx)
                } else {
                    None
                }
            })
            .collect()
    };
    let notifiers: Vec<Arc<FrameFetchedNotifier>> = {
        let map = FRAME_FETCHED_NOTIFIERS.lock().unwrap();
        vec_display_idx
            .into_iter()
            .filter_map(|idx| map.get(&idx).cloned())
            .collect()
    };
    for notifier in notifiers {
        notifier.notify(conn_id, frame_tm);
    }
}

struct VideoFrameController {
    display_idx: usize,
    cur: Instant,
    send_conn_ids: HashSet<i32>,
    registered_conn_ids: HashSet<i32>,
    notifier: Arc<FrameFetchedNotifier>,
}

impl VideoFrameController {
    fn new(display_idx: usize) -> Self {
        Self {
            display_idx,
            cur: Instant::now(),
            send_conn_ids: HashSet::new(),
            registered_conn_ids: HashSet::new(),
            notifier: get_or_create_frame_notifier(display_idx),
        }
    }

    fn reset(&mut self) {
        self.send_conn_ids.clear();
        self.notifier.clear();
    }

    #[inline]
    fn set_send(&mut self, tm: Instant, conn_ids: HashSet<i32>) {
        self.set_send_ref(tm, &conn_ids);
    }

    #[inline]
    fn set_send_ref(&mut self, tm: Instant, conn_ids: &HashSet<i32>) {
        if !conn_ids.is_empty() {
            self.cur = tm;
            self.send_conn_ids.clone_from(conn_ids);
            if self.send_conn_ids != self.registered_conn_ids {
                self.registered_conn_ids.clone_from(&self.send_conn_ids);
                DISPLAY_CONN_IDS
                    .lock()
                    .unwrap()
                    .insert(self.display_idx, self.registered_conn_ids.clone());
            }
        }
    }

    fn try_wait_next(&mut self, fetched_conn_ids: &mut HashSet<i32>, timeout_millis: u64) {
        if self.send_conn_ids.is_empty() {
            return;
        }
        self.notifier.wait_drain(
            fetched_conn_ids,
            self.send_conn_ids.len(),
            Duration::from_millis(timeout_millis),
        );
    }
}

#[cfg(windows)]
struct HighResTimerGuard(bool);

#[cfg(windows)]
impl HighResTimerGuard {
    fn new() -> Self {
        #[link(name = "winmm")]
        extern "system" {
            fn timeBeginPeriod(uPeriod: u32) -> u32;
        }
        Self(unsafe { timeBeginPeriod(1) == 0 })
    }
}

#[cfg(windows)]
impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            #[link(name = "winmm")]
            extern "system" {
                fn timeEndPeriod(uPeriod: u32) -> u32;
            }
            unsafe {
                timeEndPeriod(1);
            }
        }
    }
}

/// Drift-free frame pacer for 60/120/144 FPS capture loops.
/// Uses a short yield tail on active motion frames to avoid coarse OS sleep overshoot,
/// while sleeping purely on static/idle ticks to keep idle CPU low.
struct FramePacer {
    next_deadline: Instant,
}

impl FramePacer {
    #[cfg(windows)]
    const SPIN_TAIL: Duration = Duration::from_micros(300);
    #[cfg(not(windows))]
    const SPIN_TAIL: Duration = Duration::from_micros(200);

    fn new(now: Instant) -> Self {
        Self { next_deadline: now }
    }

    fn advance(&mut self, now: Instant, spf: Duration) -> Duration {
        let target = self.next_deadline + spf;
        if target <= now {
            // Fell behind (slow frame or idle period): anchor to now without burst catch-up.
            self.next_deadline = now;
            Duration::ZERO
        } else if target - now > spf {
            // Target FPS increased: adopt the shorter interval immediately.
            self.next_deadline = now + spf;
            spf
        } else {
            self.next_deadline = target;
            target - now
        }
    }

    fn wait(&mut self, spf: Duration, active_frame: bool) {
        let remaining = self.advance(Instant::now(), spf);
        if remaining.is_zero() {
            return;
        }
        if !active_frame {
            std::thread::sleep(remaining);
            return;
        }
        if remaining > Self::SPIN_TAIL {
            std::thread::sleep(remaining - Self::SPIN_TAIL);
        }
        while Instant::now() < self.next_deadline {
            std::thread::yield_now();
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum VideoSource {
    Monitor,
    Camera,
}

impl VideoSource {
    pub fn service_name_prefix(&self) -> &'static str {
        match self {
            VideoSource::Monitor => "monitor",
            VideoSource::Camera => "camera",
        }
    }

    pub fn is_monitor(&self) -> bool {
        matches!(self, VideoSource::Monitor)
    }

    pub fn is_camera(&self) -> bool {
        matches!(self, VideoSource::Camera)
    }
}

#[derive(Clone)]
pub struct VideoService {
    sp: GenericService,
    idx: usize,
    source: VideoSource,
    #[cfg(windows)]
    dxgi_recovery_state: Arc<Mutex<DxgiRecoveryState>>,
}

impl Deref for VideoService {
    type Target = ServiceTmpl<ConnInner>;

    fn deref(&self) -> &Self::Target {
        &self.sp
    }
}

impl DerefMut for VideoService {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.sp
    }
}

pub fn get_service_name(source: VideoSource, idx: usize) -> String {
    format!("{}{}", source.service_name_prefix(), idx)
}

pub fn new(source: VideoSource, idx: usize) -> GenericService {
    let _ = get_or_create_frame_notifier(idx);
    let vs = VideoService {
        sp: GenericService::new(get_service_name(source, idx), true),
        idx,
        source,
        #[cfg(windows)]
        dxgi_recovery_state: Arc::new(Mutex::new(DxgiRecoveryState::new())),
    };
    GenericService::run(&vs, run);
    vs.sp
}

// Capturer object is expensive, avoiding to create it frequently.
fn create_capturer(
    privacy_mode_id: i32,
    display: Display,
    _current: usize,
    _portable_service_running: bool,
) -> ResultType<Box<dyn TraitCapturer>> {
    #[cfg(not(windows))]
    let c: Option<Box<dyn TraitCapturer>> = None;
    #[cfg(windows)]
    let mut c: Option<Box<dyn TraitCapturer>> = None;
    if privacy_mode_id > 0 {
        #[cfg(windows)]
        {
            // Windows Mode 1 can cover every local monitor with overlay windows,
            // but the legacy magnifier capture backend is still single-monitor
            // constrained. Keep display-switch gating aligned with that backend
            // limit, not just the overlay coverage.
            if let Some(c1) = crate::privacy_mode::win_mag::create_capturer(
                privacy_mode_id,
                display.origin(),
                display.width(),
                display.height(),
            )? {
                c = Some(Box::new(c1));
            }
        }
    }

    match c {
        Some(c1) => return Ok(c1),
        None => {
            #[cfg(windows)]
            {
                log::debug!("Create capturer dxgi|gdi");
                return crate::portable_service::client::create_capturer(
                    _current,
                    display,
                    _portable_service_running,
                );
            }
            #[cfg(not(windows))]
            {
                log::debug!("Create capturer from scrap");
                return Ok(Box::new(
                    Capturer::new(display).with_context(|| "Failed to create capturer")?,
                ));
            }
        }
    };
}

// This function works on privacy mode. Windows only for now.
pub fn test_create_capturer(
    privacy_mode_id: i32,
    display_idx: usize,
    timeout_millis: u64,
) -> String {
    let test_begin = Instant::now();
    loop {
        let err = match Display::all() {
            Ok(mut displays) => {
                if displays.len() <= display_idx {
                    anyhow!(
                        "Failed to get display {}, the displays' count is {}",
                        display_idx,
                        displays.len()
                    )
                } else {
                    let display = displays.remove(display_idx);
                    match create_capturer(privacy_mode_id, display, display_idx, false) {
                        Ok(_) => return "".to_owned(),
                        Err(e) => e,
                    }
                }
            }
            Err(e) => e.into(),
        };
        if test_begin.elapsed().as_millis() >= timeout_millis as _ {
            return err.to_string();
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

// Note: This function is extremely expensive, do not call it frequently.
#[cfg(windows)]
fn check_uac_switch(privacy_mode_id: i32, capturer_privacy_mode_id: i32) -> ResultType<()> {
    if capturer_privacy_mode_id != INVALID_PRIVACY_MODE_CONN_ID
        && is_current_privacy_mode_impl(PRIVACY_MODE_IMPL_WIN_MAG)
    {
        if !is_installed() {
            if privacy_mode_id != capturer_privacy_mode_id {
                if !is_process_consent_running()? {
                    bail!("consent.exe is not running");
                }
            }
            if is_process_consent_running()? {
                bail!("consent.exe is running");
            }
        }
    }
    Ok(())
}

pub(super) struct CapturerInfo {
    pub origin: (i32, i32),
    pub width: usize,
    pub height: usize,
    pub ndisplay: usize,
    pub current: usize,
    pub privacy_mode_id: i32,
    pub _capturer_privacy_mode_id: i32,
    pub capturer: Box<dyn TraitCapturer>,
}

impl Deref for CapturerInfo {
    type Target = Box<dyn TraitCapturer>;

    fn deref(&self) -> &Self::Target {
        &self.capturer
    }
}

impl DerefMut for CapturerInfo {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.capturer
    }
}

fn get_capturer_monitor(
    current: usize,
    portable_service_running: bool,
) -> ResultType<CapturerInfo> {
    #[cfg(target_os = "linux")]
    {
        if !is_x11() {
            return super::wayland::get_capturer_for_display(current);
        }
    }

    let mut displays = Display::all()?;
    let ndisplay = displays.len();
    if ndisplay <= current {
        bail!(
            "Failed to get display {}, displays len: {}",
            current,
            ndisplay
        );
    }

    let display = displays.remove(current);

    #[cfg(target_os = "linux")]
    if let Display::X11(inner) = &display {
        if let Err(err) = inner.get_shm_status() {
            log::warn!(
                "MIT-SHM extension not working properly on select X11 server: {:?}",
                err
            );
        }
    }

    let (origin, width, height) = (display.origin(), display.width(), display.height());
    let name = display.name();
    log::debug!(
        "#displays={}, current={}, origin: {:?}, width={}, height={}, cpus={}/{}, name:{}",
        ndisplay,
        current,
        &origin,
        width,
        height,
        num_cpus::get_physical(),
        num_cpus::get(),
        &name,
    );

    let privacy_mode_id = get_privacy_mode_conn_id().unwrap_or(INVALID_PRIVACY_MODE_CONN_ID);
    #[cfg(not(windows))]
    let capturer_privacy_mode_id = privacy_mode_id;
    #[cfg(windows)]
    let mut capturer_privacy_mode_id = privacy_mode_id;
    #[cfg(windows)]
    {
        if capturer_privacy_mode_id != INVALID_PRIVACY_MODE_CONN_ID
            && is_current_privacy_mode_impl(PRIVACY_MODE_IMPL_WIN_MAG)
        {
            if !is_installed() {
                if is_process_consent_running()? {
                    capturer_privacy_mode_id = INVALID_PRIVACY_MODE_CONN_ID;
                }
            }
        }
    }
    log::debug!(
        "Try create capturer with capturer privacy mode id {}",
        capturer_privacy_mode_id,
    );

    if privacy_mode_id != INVALID_PRIVACY_MODE_CONN_ID {
        if privacy_mode_id != capturer_privacy_mode_id {
            log::info!("In privacy mode, but show UAC prompt window for now");
        } else {
            log::info!("In privacy mode, the peer side cannot watch the screen");
        }
    }
    let capturer = create_capturer(
        capturer_privacy_mode_id,
        display,
        current,
        portable_service_running,
    )?;
    Ok(CapturerInfo {
        origin,
        width,
        height,
        ndisplay,
        current,
        privacy_mode_id,
        _capturer_privacy_mode_id: capturer_privacy_mode_id,
        capturer,
    })
}

fn get_capturer_camera(current: usize) -> ResultType<CapturerInfo> {
    let cameras = camera::Cameras::get_sync_cameras();
    let ncamera = cameras.len();
    if ncamera <= current {
        bail!("Failed to get camera {}, cameras len: {}", current, ncamera,);
    }
    let Some(camera) = cameras.get(current) else {
        bail!(
            "Camera of index {} doesn't exist or platform not supported",
            current
        );
    };
    let capturer = camera::Cameras::get_capturer(current)?;
    let (width, height) = (camera.width as usize, camera.height as usize);
    let origin = (camera.x as i32, camera.y as i32);
    let name = &camera.name;
    let privacy_mode_id = get_privacy_mode_conn_id().unwrap_or(INVALID_PRIVACY_MODE_CONN_ID);
    let _capturer_privacy_mode_id = privacy_mode_id;
    log::debug!(
        "#cameras={}, current={}, origin: {:?}, width={}, height={}, cpus={}/{}, name:{}",
        ncamera,
        current,
        &origin,
        width,
        height,
        num_cpus::get_physical(),
        num_cpus::get(),
        name,
    );
    return Ok(CapturerInfo {
        origin,
        width,
        height,
        ndisplay: ncamera,
        current,
        privacy_mode_id,
        _capturer_privacy_mode_id: privacy_mode_id,
        capturer,
    });
}
fn get_capturer(
    source: VideoSource,
    current: usize,
    portable_service_running: bool,
) -> ResultType<CapturerInfo> {
    match source {
        VideoSource::Monitor => get_capturer_monitor(current, portable_service_running),
        VideoSource::Camera => get_capturer_camera(current),
    }
}

fn run(vs: VideoService) -> ResultType<()> {
    let mut _raii = Raii::new(vs.idx, vs.sp.name());
    // Wayland only support one video capturer for now. It is ok to call ensure_inited() here.
    //
    // ensure_inited() is needed because clear() may be called.
    // to-do: wayland ensure_inited should pass current display index.
    // But for now, we do not support multi-screen capture on wayland.
    #[cfg(target_os = "linux")]
    super::wayland::ensure_inited()?;
    #[cfg(target_os = "linux")]
    let _wayland_call_on_ret = {
        // Increment active display count when starting
        let _display_count = super::wayland::increment_active_display_count();

        SimpleCallOnReturn {
            b: true,
            f: Box::new(|| {
                // Decrement active display count and only clear if this was the last display
                let remaining_count = super::wayland::decrement_active_display_count();
                if remaining_count == 0 {
                    super::wayland::clear();
                }
            }),
        }
    };

    #[cfg(windows)]
    let last_portable_service_running = crate::portable_service::client::running();
    #[cfg(not(windows))]
    let last_portable_service_running = false;

    let display_idx = vs.idx;
    #[cfg(windows)]
    let dxgi_recovery_state = vs.dxgi_recovery_state.clone();
    let sp = vs.sp;
    let mut c = get_capturer(vs.source, display_idx, last_portable_service_running)?;
    #[cfg(windows)]
    // ACCESS_LOST marks the next successful capturer creation as a recovery. This timestamp is
    // consumed once and temporarily holds off the normal WouldBlock-to-GDI fallback, giving the
    // replacement DXGI capturer time to produce its first frame. Normal startup is unaffected.
    let dxgi_recovery_started = dxgi_recovery_state
        .lock()
        .unwrap()
        .take_restart_pending()
        .then(Instant::now);
    #[cfg(windows)]
    if dxgi_recovery_state.lock().unwrap().take_fallback_pending() {
        c.set_gdi();
        log::info!("dxgi recovery exhausted, fall back to gdi");
    }
    #[cfg(windows)]
    if !scrap::codec::enable_directx_capture() && !c.is_gdi() {
        log::info!("disable dxgi with option, fall back to gdi");
        c.set_gdi();
    }
    let mut video_qos = VIDEO_QOS.lock().unwrap();
    let mut spf = video_qos.spf();
    let mut quality = video_qos.ratio();
    let record_incoming = config::option2bool(
        "allow-auto-record-incoming",
        &Config::get_option("allow-auto-record-incoming"),
    );
    let client_record = video_qos.record();
    drop(video_qos);
    let (mut encoder, encoder_cfg, codec_format, use_i444, recorder) = match setup_encoder(
        &c,
        sp.name(),
        quality,
        client_record,
        record_incoming,
        last_portable_service_running,
        vs.source,
        display_idx,
    ) {
        Ok(result) => result,
        Err(err) => {
            log::error!("Failed to create encoder: {err:?}, fallback to VP9");
            Encoder::set_fallback(&EncoderCfg::VPX(VpxEncoderConfig {
                width: c.width as _,
                height: c.height as _,
                quality,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval: None,
            }));
            setup_encoder(
                &c,
                sp.name(),
                quality,
                client_record,
                record_incoming,
                last_portable_service_running,
                vs.source,
                display_idx,
            )?
        }
    };
    #[cfg(feature = "vram")]
    c.set_output_texture(encoder.input_texture());
    #[cfg(target_os = "android")]
    if vs.source.is_monitor() {
        if let Err(e) = check_change_scale(encoder.is_hardware()) {
            try_broadcast_display_changed(&sp, display_idx, &c, true).ok();
            bail!(e);
        }
    }
    VIDEO_QOS.lock().unwrap().store_bitrate(encoder.bitrate());
    VIDEO_QOS
        .lock()
        .unwrap()
        .set_support_changing_quality(&sp.name(), encoder.support_changing_quality());
    log::info!("initial quality: {quality:?}");

    if sp.is_option_true(OPTION_REFRESH) {
        sp.set_option_bool(OPTION_REFRESH, false);
    }

    let mut frame_controller = VideoFrameController::new(display_idx);
    let mut fetched_conn_ids = HashSet::new();
    #[cfg(windows)]
    let _high_res_timer = HighResTimerGuard::new();

    let start = time::Instant::now();
    let mut pacer = FramePacer::new(start);
    let mut last_check_displays = time::Instant::now();
    #[cfg(windows)]
    let mut initial_gdi_fallback = DxgiInitialFallback::new();
    #[cfg(windows)]
    log::info!("gdi: {}", c.is_gdi());
    #[cfg(windows)]
    start_uac_elevation_check();

    #[cfg(target_os = "linux")]
    let mut would_block_count = 0u32;
    let mut yuv = Vec::new();
    let mut mid_data = Vec::new();
    let mut repeat_encode_counter = 0;
    let repeat_encode_max = 10;
    let mut encode_fail_counter = 0;
    let mut first_frame = true;
    // Set once the encoder emits its first packet; until then it may legitimately return nothing.
    let mut encoder_warmed_up = false;
    let capture_width = c.width;
    let capture_height = c.height;
    let mut static_refresh = static_refresh::StaticRefresh::new(
        vs.source,
        codec_format,
        &encoder_cfg,
        &sp,
        &recorder,
        display_idx,
        capture_width,
        capture_height,
    );
    let (mut second_instant, mut send_counter) = (Instant::now(), 0);
    let mut send_conn_ids: HashSet<i32> = HashSet::new();
    let service_name = sp.name();
    #[cfg(windows)]
    let mut last_desktop_check = Instant::now();
    while sp.ok() {
        #[cfg(windows)]
        check_uac_switch(c.privacy_mode_id, c._capturer_privacy_mode_id)?;
        check_qos(
            &mut encoder,
            &mut quality,
            &mut spf,
            client_record,
            &mut send_counter,
            &mut second_instant,
            &service_name,
        )?;
        // On macOS, a refresh here would destroy a hardware encoder that has been fed a frame but
        // not yet produced its first packet, restarting the warm-up forever. Defer until it has;
        // one that never does is still switched away from by max_fail_times in handle_one_frame.
        if sp.is_option_true(OPTION_REFRESH)
            && refresh_allowed(first_frame, encoder_warmed_up, encoder.latency_free())
        {
            if vs.source.is_monitor() {
                try_broadcast_display_changed(&sp, display_idx, &c, true)?;
            }
            if encoder.request_keyframe() {
                sp.set_option_bool(OPTION_REFRESH, false);
                log::info!("in-place keyframe requested for refresh");
            } else {
                log::info!("switch to refresh");
                bail!("SWITCH");
            }
        }
        if codec_format != Encoder::negotiated_codec() {
            log::info!(
                "switch due to codec changed, {:?} -> {:?}",
                codec_format,
                Encoder::negotiated_codec()
            );
            bail!("SWITCH");
        }
        #[cfg(windows)]
        if last_portable_service_running != crate::portable_service::client::running() {
            log::info!("switch due to portable service running changed");
            bail!("SWITCH");
        }
        if Encoder::use_i444(&encoder_cfg) != use_i444 {
            log::info!("switch due to i444 changed");
            bail!("SWITCH");
        }
        #[cfg(all(windows, feature = "vram"))]
        if c.is_gdi() && encoder.input_texture() {
            log::info!("changed to gdi when using vram");
            VRamEncoder::set_fallback_gdi(sp.name(), true);
            bail!("SWITCH");
        }
        if vs.source.is_monitor() {
            check_privacy_mode_changed(&sp, display_idx, &c)?;
        }
        #[cfg(windows)]
        if last_desktop_check.elapsed() >= Duration::from_millis(200) {
            last_desktop_check = Instant::now();
            if crate::platform::windows::desktop_changed()
                && !crate::portable_service::client::running()
            {
                bail!("Desktop changed");
            }
        }
        let now = time::Instant::now();
        if vs.source.is_monitor() && last_check_displays.elapsed().as_millis() > 1000 {
            last_check_displays = now;
            // This check may be redundant, but it is better to be safe.
            // The previous check in `sp.is_option_true(OPTION_REFRESH)` block may be enough.
            try_broadcast_display_changed(&sp, display_idx, &c, false)?;
        }

        frame_controller.reset();

        let time = now - start;
        let ms = (time.as_secs() * 1000 + time.subsec_millis() as u64) as i64;
        let res = match c.frame(spf) {
            Ok(frame) => {
                repeat_encode_counter = 0;
                if frame.valid() {
                    let screenshot = if PENDING_SCREENSHOTS.load(Ordering::Relaxed) > 0 {
                        let screenshot_key = (vs.source, display_idx);
                        let removed = SCREENSHOTS.lock().unwrap().remove(&screenshot_key);
                        if removed.is_some() {
                            PENDING_SCREENSHOTS.fetch_sub(1, Ordering::Relaxed);
                        }
                        removed
                    } else {
                        None
                    };
                    if let Some(mut screenshot) = screenshot {
                        let screenshot_key = (vs.source, display_idx);
                        let restore_vram = screenshot.restore_vram;
                        let (msg, w, h, data) = match &frame {
                            scrap::Frame::PixelBuffer(f) => match get_rgba_from_pixelbuf(f) {
                                Ok(rgba) => ("".to_owned(), f.width(), f.height(), rgba),
                                Err(e) => {
                                    let serr = e.to_string();
                                    log::error!(
                                        "Failed to convert the pix format into rgba, {}",
                                        &serr
                                    );
                                    (format!("Convert pixfmt: {}", serr), 0, 0, vec![])
                                }
                            },
                            scrap::Frame::Texture(_) => {
                                if restore_vram {
                                    // Already set one time, just ignore to break infinite loop.
                                    // Though it's unreachable, this branch is kept to avoid infinite loop.
                                    (
                                        "Please change codec and try again.".to_owned(),
                                        0,
                                        0,
                                        vec![],
                                    )
                                } else {
                                    #[cfg(all(windows, feature = "vram"))]
                                    VRamEncoder::set_not_use(sp.name(), true);
                                    screenshot.restore_vram = true;
                                    if SCREENSHOTS
                                        .lock()
                                        .unwrap()
                                        .insert(screenshot_key, screenshot)
                                        .is_none()
                                    {
                                        PENDING_SCREENSHOTS.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _raii.try_vram = false;
                                    bail!("SWITCH");
                                }
                            }
                        };
                        std::thread::spawn(move || {
                            handle_screenshot(screenshot, msg, w, h, data);
                        });
                        if restore_vram {
                            bail!("SWITCH");
                        }
                    }

                    let frame = frame.to(encoder.yuvfmt(), &mut yuv, &mut mid_data)?;
                    static_refresh.on_frame(&frame);
                    let vpx_no_output = handle_one_frame_into(
                        display_idx,
                        &sp,
                        frame,
                        ms,
                        &mut encoder,
                        recorder.clone(),
                        record_incoming,
                        &mut encode_fail_counter,
                        &mut first_frame,
                        &mut encoder_warmed_up,
                        capture_width,
                        capture_height,
                        &mut send_conn_ids,
                    )?;
                    let result = static_refresh::FrameEncodeResult {
                        send_conn_ids: HashSet::new(),
                        vpx_no_output,
                    };
                    static_refresh.on_encoded(
                        !send_conn_ids.is_empty()
                            || (matches!(codec_format, CodecFormat::VP8 | CodecFormat::VP9)
                                && result.vpx_no_output),
                    );
                    frame_controller.set_send_ref(now, &send_conn_ids);
                    send_counter += 1;
                }
                #[cfg(windows)]
                {
                    let first_ok = initial_gdi_fallback.on_frame();
                    #[cfg(feature = "vram")]
                    if first_ok && !c.is_gdi() {
                        VRamEncoder::set_fallback_gdi(sp.name(), false);
                    }
                    let _ = first_ok;
                }
                Ok(())
            }
            Err(err) => Err(err),
        };

        match res {
            Err(ref e) if e.kind() == WouldBlock => {
                #[cfg(windows)]
                if dxgi_recovery_started
                    .map(|started| started.elapsed() >= DXGI_RECOVERY_FRAME_GRACE)
                    .unwrap_or(true)
                {
                    if !c.is_gdi() && initial_gdi_fallback.on_would_block(Instant::now()) {
                        c.set_gdi();
                        log::info!(
                            "No image after {:?}, fall back to gdi",
                            DXGI_INITIAL_FALLBACK_DELAY
                        );
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    would_block_count += 1;
                    if !is_x11() {
                        if would_block_count >= 100 {
                            // to-do: Unknown reason for WouldBlock 100 times (seconds = 100 * 1 / fps)
                            // https://github.com/rustdesk/rustdesk/blob/63e6b2f8ab51743e77a151e2b7ff18816f5fa2fb/libs/scrap/src/common/wayland.rs#L81
                            //
                            // Do not reset the capturer for now, as it will cause the prompt to show every few minutes.
                            // https://github.com/rustdesk/rustdesk/issues/4276
                            //
                            // super::wayland::clear();
                            // bail!("Wayland capturer none 100 times, try restart capture");
                        }
                    }
                }
                if encoder.has_pending_keyframe() && !yuv.is_empty() {
                    let vpx_no_output = handle_one_frame_into(
                        display_idx,
                        &sp,
                        EncodeInput::YUV(&yuv),
                        ms,
                        &mut encoder,
                        recorder.clone(),
                        record_incoming,
                        &mut encode_fail_counter,
                        &mut first_frame,
                        &mut encoder_warmed_up,
                        capture_width,
                        capture_height,
                        &mut send_conn_ids,
                    )?;
                    static_refresh.on_encoded(
                        !send_conn_ids.is_empty()
                            || (matches!(codec_format, CodecFormat::VP8 | CodecFormat::VP9)
                                && vpx_no_output),
                    );
                    frame_controller.set_send_ref(now, &send_conn_ids);
                    send_counter += 1;
                } else {
                    if !encoder.latency_free() && yuv.len() > 0 {
                        // yun.len() > 0 means the frame is not texture.
                        if repeat_encode_counter < repeat_encode_max {
                            repeat_encode_counter += 1;
                            handle_one_frame_into(
                                display_idx,
                                &sp,
                                EncodeInput::YUV(&yuv),
                                ms,
                                &mut encoder,
                                recorder.clone(),
                                record_incoming,
                                &mut encode_fail_counter,
                                &mut first_frame,
                                &mut encoder_warmed_up,
                                capture_width,
                                capture_height,
                                &mut send_conn_ids,
                            )?;
                            static_refresh.on_encoded(!send_conn_ids.is_empty());
                            frame_controller.set_send_ref(now, &send_conn_ids);
                            send_counter += 1;
                        }
                    }
                    static_refresh.try_encode(
                        &yuv,
                        spf,
                        quality,
                        now,
                        ms,
                        &mut encoder,
                        &mut frame_controller,
                    )?;
                }
            }
            Err(err) => {
                #[cfg(windows)]
                // The display-change check can restart capture before error handling below.
                let recovery_attempt = if !c.is_gdi() && err.kind() == ConnectionReset {
                    dxgi_recovery_state.lock().unwrap().next_attempt()
                } else {
                    None
                };
                // This check may be redundant, but it is better to be safe.
                // The previous check in `sp.is_option_true(OPTION_REFRESH)` block may be enough.
                if vs.source.is_monitor() {
                    try_broadcast_display_changed(&sp, display_idx, &c, true)?;
                }

                #[cfg(windows)]
                if !c.is_gdi() {
                    if err.kind() == ConnectionReset {
                        if let Some(attempt) = recovery_attempt {
                            log::debug!(
                                "dxgi access lost, restart capture: attempt {attempt}, error: {err:?}"
                            );
                            bail!("SWITCH");
                        }
                        log::warn!(
                            "dxgi access lost after {DXGI_RECOVERY_LIMIT} restarts in {} seconds, fall back to gdi: {err:?}",
                            DXGI_RECOVERY_WINDOW.as_secs()
                        );
                        dxgi_recovery_state.lock().unwrap().take_fallback_pending();
                    }
                    c.set_gdi();
                    log::info!("dxgi error, fall back to gdi: {:?}", err);
                    continue;
                }
                return Err(err.into());
            }
            _ => {
                #[cfg(target_os = "linux")]
                {
                    would_block_count = 0;
                }
            }
        }

        let active_frame = res.is_ok();
        if !frame_controller.send_conn_ids.is_empty() {
            fetched_conn_ids.clear();
            let timeout_millis = 3_000u64;
            let wait_begin = Instant::now();
            while sp.ok() && wait_begin.elapsed().as_millis() < timeout_millis as _ {
                if vs.source.is_monitor() {
                    check_privacy_mode_changed(&sp, display_idx, &c)?;
                }
                frame_controller.try_wait_next(&mut fetched_conn_ids, 50);
                // break if all connections have received current frame
                if fetched_conn_ids.len() >= frame_controller.send_conn_ids.len() {
                    break;
                }
            }
        }

        let elapsed = now.elapsed();
        // may need to enable frame(timeout)
        log::trace!("{:?} {:?}", time::Instant::now(), elapsed);
        pacer.wait(spf, active_frame);
    }

    Ok(())
}

struct Raii {
    display_idx: usize,
    name: String,
    try_vram: bool,
}

impl Raii {
    fn new(display_idx: usize, name: String) -> Self {
        log::info!("new video service: {}", name);
        VIDEO_QOS.lock().unwrap().new_display(name.clone());
        Raii {
            display_idx,
            name,
            try_vram: true,
        }
    }
}

impl Drop for Raii {
    fn drop(&mut self) {
        log::info!("stop video service: {}", self.name);
        #[cfg(feature = "vram")]
        if self.try_vram {
            VRamEncoder::set_not_use(self.name.clone(), false);
        }
        #[cfg(feature = "vram")]
        Encoder::update(scrap::codec::EncodingUpdate::Check);
        VIDEO_QOS.lock().unwrap().remove_display(&self.name);
        DISPLAY_CONN_IDS.lock().unwrap().remove(&self.display_idx);
    }
}

fn setup_encoder(
    c: &CapturerInfo,
    name: String,
    quality: f32,
    client_record: bool,
    record_incoming: bool,
    last_portable_service_running: bool,
    source: VideoSource,
    display_idx: usize,
) -> ResultType<(
    Encoder,
    EncoderCfg,
    CodecFormat,
    bool,
    Arc<Mutex<Option<Recorder>>>,
)> {
    let encoder_cfg = get_encoder_config(
        &c,
        name.to_string(),
        quality,
        client_record || record_incoming,
        last_portable_service_running,
        source,
    );
    Encoder::set_fallback(&encoder_cfg);
    let codec_format = Encoder::negotiated_codec();
    let recorder = get_recorder(record_incoming, display_idx, source == VideoSource::Camera);
    let use_i444 = Encoder::use_i444(&encoder_cfg);
    let encoder = Encoder::new(encoder_cfg.clone(), use_i444)?;
    Ok((encoder, encoder_cfg, codec_format, use_i444, recorder))
}

fn get_encoder_config(
    c: &CapturerInfo,
    _name: String,
    quality: f32,
    record: bool,
    _portable_service: bool,
    _source: VideoSource,
) -> EncoderCfg {
    #[cfg(all(windows, feature = "vram"))]
    if _portable_service || c.is_gdi() || _source == VideoSource::Camera {
        log::info!("gdi:{}, portable:{}", c.is_gdi(), _portable_service);
        VRamEncoder::set_not_use(_name, true);
    }
    #[cfg(feature = "vram")]
    Encoder::update(scrap::codec::EncodingUpdate::Check);
    // https://www.wowza.com/community/t/the-correct-keyframe-interval-in-obs-studio/95162
    let keyframe_interval = if record { Some(240) } else { None };
    let negotiated_codec = Encoder::negotiated_codec();
    match negotiated_codec {
        CodecFormat::H264 | CodecFormat::H265 => {
            #[cfg(feature = "vram")]
            if let Some(feature) = VRamEncoder::try_get(&c.device(), negotiated_codec) {
                return EncoderCfg::VRAM(VRamEncoderConfig {
                    device: c.device(),
                    width: c.width,
                    height: c.height,
                    quality,
                    feature,
                    keyframe_interval,
                });
            }
            #[cfg(feature = "hwcodec")]
            if let Some(hw) = HwRamEncoder::try_get(negotiated_codec) {
                return EncoderCfg::HWRAM(HwRamEncoderConfig {
                    name: hw.name,
                    mc_name: hw.mc_name,
                    width: c.width,
                    height: c.height,
                    quality,
                    keyframe_interval,
                });
            }
            EncoderCfg::VPX(VpxEncoderConfig {
                width: c.width as _,
                height: c.height as _,
                quality,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval,
            })
        }
        format @ (CodecFormat::VP8 | CodecFormat::VP9) => EncoderCfg::VPX(VpxEncoderConfig {
            width: c.width as _,
            height: c.height as _,
            quality,
            codec: if format == CodecFormat::VP8 {
                VpxVideoCodecId::VP8
            } else {
                VpxVideoCodecId::VP9
            },
            keyframe_interval,
        }),
        CodecFormat::AV1 => EncoderCfg::AOM(AomEncoderConfig {
            width: c.width as _,
            height: c.height as _,
            quality,
            keyframe_interval,
        }),
        _ => EncoderCfg::VPX(VpxEncoderConfig {
            width: c.width as _,
            height: c.height as _,
            quality,
            codec: VpxVideoCodecId::VP9,
            keyframe_interval,
        }),
    }
}

fn get_recorder(
    record_incoming: bool,
    display_idx: usize,
    camera: bool,
) -> Arc<Mutex<Option<Recorder>>> {
    #[cfg(windows)]
    let root = crate::platform::is_root();
    #[cfg(not(windows))]
    let root = false;
    let recorder = if record_incoming {
        use crate::hbbs_http::record_upload;

        let tx = if record_upload::is_enable() {
            let (tx, rx) = std::sync::mpsc::channel();
            record_upload::run(rx);
            Some(tx)
        } else {
            None
        };
        Recorder::new(RecorderContext {
            server: true,
            id: Config::get_id(),
            dir: crate::ui_interface::video_save_directory(root),
            display_idx,
            camera,
            tx,
        })
        .map_or(Default::default(), |r| Arc::new(Mutex::new(Some(r))))
    } else {
        Default::default()
    };

    recorder
}

#[cfg(target_os = "android")]
fn check_change_scale(hardware: bool) -> ResultType<()> {
    use base::config::keys::OPTION_ENABLE_ANDROID_SOFTWARE_ENCODING_HALF_SCALE as SCALE_SOFT;

    // isStart flag is set at the end of startCapture() in Android, wait it to be set.
    let n = 60; // 3s
    for i in 0..n {
        if scrap::is_start() == Some(true) {
            log::info!("start flag is set");
            break;
        }
        log::info!("wait for start, {i}");
        std::thread::sleep(Duration::from_millis(50));
        if i == n - 1 {
            log::error!("wait for start timeout");
        }
    }
    let screen_size = scrap::screen_size();
    let scale_soft = hbb_common::config::option2bool(SCALE_SOFT, &Config::get_option(SCALE_SOFT));
    let half_scale = !hardware && scale_soft;
    log::info!("hardware: {hardware}, scale_soft: {scale_soft}, screen_size: {screen_size:?}",);
    scrap::android::call_main_service_set_by_name(
        "half_scale",
        Some(half_scale.to_string().as_str()),
        None,
    )
    .ok();
    let old_scale = screen_size.2;
    let new_scale = scrap::screen_size().2;
    log::info!("old_scale: {old_scale}, new_scale: {new_scale}");
    if old_scale != new_scale {
        log::info!("switch due to scale changed, {old_scale} -> {new_scale}");
        // switch is not a must, but it is better to do so.
        bail!("SWITCH");
    }
    Ok(())
}

fn check_privacy_mode_changed(
    sp: &GenericService,
    display_idx: usize,
    ci: &CapturerInfo,
) -> ResultType<()> {
    let privacy_mode_id_2 = get_privacy_mode_conn_id().unwrap_or(INVALID_PRIVACY_MODE_CONN_ID);
    if ci.privacy_mode_id != privacy_mode_id_2 {
        if privacy_mode_id_2 != INVALID_PRIVACY_MODE_CONN_ID {
            let msg_out = crate::common::make_privacy_mode_msg(
                back_notification::PrivacyModeState::PrvOnByOther,
                "".to_owned(),
            );
            sp.send_to_others_ref(msg_out, privacy_mode_id_2);
        }
        log::info!("switch due to privacy mode changed");
        try_broadcast_display_changed(&sp, display_idx, ci, true).ok();
        bail!("SWITCH");
    }
    Ok(())
}

#[inline]
fn refresh_allowed(unfed: bool, warmed_up: bool, latency_free: bool) -> bool {
    // Only VideoToolbox has been seen to need this; other platforms keep refreshing as before.
    !cfg!(target_os = "macos") || unfed || warmed_up || latency_free
}

#[inline]
fn handle_one_frame(
    display: usize,
    sp: &GenericService,
    frame: EncodeInput,
    ms: i64,
    encoder: &mut Encoder,
    recorder: Arc<Mutex<Option<Recorder>>>,
    encode_fail_counter: &mut usize,
    first_frame: &mut bool,
    encoder_warmed_up: &mut bool,
    width: usize,
    height: usize,
) -> ResultType<static_refresh::FrameEncodeResult> {
    let mut send_conn_ids = HashSet::new();
    let vpx_no_output = handle_one_frame_into(
        display,
        sp,
        frame,
        ms,
        encoder,
        recorder,
        true,
        encode_fail_counter,
        first_frame,
        encoder_warmed_up,
        width,
        height,
        &mut send_conn_ids,
    )?;
    Ok(static_refresh::FrameEncodeResult {
        send_conn_ids,
        vpx_no_output,
    })
}

#[inline]
fn handle_one_frame_into(
    display: usize,
    sp: &GenericService,
    frame: EncodeInput,
    ms: i64,
    encoder: &mut Encoder,
    recorder: Arc<Mutex<Option<Recorder>>>,
    record_incoming: bool,
    encode_fail_counter: &mut usize,
    first_frame: &mut bool,
    encoder_warmed_up: &mut bool,
    width: usize,
    height: usize,
    send_conn_ids: &mut HashSet<i32>,
) -> ResultType<bool> {
    sp.snapshot(|sps| {
        // so that new sub and old sub share the same encoder after switch
        if sps.has_subscribes() {
            if encoder.request_keyframe() {
                log::info!("in-place keyframe requested for new subscriber");
                return Ok(());
            }
            log::info!("switch due to new subscriber");
            bail!("SWITCH");
        }
        Ok(())
    })?;

    send_conn_ids.clear();
    let mut vpx_no_output = false;
    let first = *first_frame;
    *first_frame = false;
    match encoder.encode_to_message(frame, ms) {
        Ok(mut vf) => {
            *encode_fail_counter = 0;
            *encoder_warmed_up = true;
            vf.display = display as _;
            let mut msg = Message::new();
            msg.set_video_frame(vf);
            if record_incoming {
                recorder
                    .lock()
                    .unwrap()
                    .as_mut()
                    .map(|r| r.write_message(&msg, width, height));
            }
            sp.send_video_frame_into(msg, send_conn_ids);
        }
        Err(e) => {
            vpx_no_output = e.is::<scrap::VpxNoOutput>();
            *encode_fail_counter += 1;
            // Encoding errors are not frequent except on Android
            if !cfg!(target_os = "android") {
                log::error!("encode fail: {e:?}, times: {}", *encode_fail_counter,);
            }
            let max_fail_times = if cfg!(target_os = "android") && encoder.is_hardware() {
                9
            } else {
                3
            };
            let repeat = !encoder.latency_free();
            // repeat encoders can reach max_fail_times on the first frame
            if (first && !repeat) || *encode_fail_counter >= max_fail_times {
                *encode_fail_counter = 0;
                if encoder.is_hardware() {
                    encoder.disable();
                    log::error!("switch due to encoding fails, first frame: {first}, error: {e:?}");
                    bail!("SWITCH");
                }
            }
            match e.to_string().as_str() {
                scrap::codec::ENCODE_NEED_SWITCH => {
                    encoder.disable();
                    log::error!("switch due to encoder need switch");
                    bail!("SWITCH");
                }
                _ => {}
            }
        }
    }
    Ok(vpx_no_output)
}

#[inline]
pub fn refresh() {
    #[cfg(target_os = "android")]
    Display::refresh_size();
}

#[cfg(windows)]
fn start_uac_elevation_check() {
    static START: Once = Once::new();
    START.call_once(|| {
        if !crate::platform::is_installed() && !crate::platform::is_root() {
            std::thread::spawn(|| loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if let Ok(uac) = is_process_consent_running() {
                    *IS_UAC_RUNNING.lock().unwrap() = uac;
                }
                if !crate::platform::is_elevated(None).unwrap_or(false) {
                    if let Ok(elevated) = crate::platform::is_foreground_window_elevated() {
                        *IS_FOREGROUND_WINDOW_ELEVATED.lock().unwrap() = elevated;
                    }
                }
            });
        }
    });
}

#[inline]
fn try_broadcast_display_changed(
    sp: &GenericService,
    display_idx: usize,
    cap: &CapturerInfo,
    refresh: bool,
) -> ResultType<()> {
    if refresh {
        // Get display information immediately.
        crate::display_service::check_displays_changed().ok();
    }
    if let Some(display) = check_display_changed(
        cap.ndisplay,
        cap.current,
        (cap.origin.0, cap.origin.1, cap.width, cap.height),
    ) {
        log::info!("Display {} changed", display);
        if let Some(msg_out) =
            make_display_changed_msg(display_idx, Some(display), VideoSource::Monitor)
        {
            let msg_out = Arc::new(msg_out);
            sp.send_shared_ref(msg_out.clone());
            // switch display may occur before the first video frame, add snapshot to send to new subscribers
            sp.snapshot(move |sps| {
                sps.send_shared(msg_out.clone());
                Ok(())
            })?;
            bail!("SWITCH");
        }
    }
    Ok(())
}

pub fn make_display_changed_msg(
    display_idx: usize,
    opt_display: Option<DisplayInfo>,
    source: VideoSource,
) -> Option<Message> {
    let display = match opt_display {
        Some(d) => d,
        None => match source {
            VideoSource::Monitor => display_service::get_display_info(display_idx)?,
            VideoSource::Camera => camera::Cameras::get_sync_cameras()
                .get(display_idx)?
                .clone(),
        },
    };
    let mut misc = Misc::new();
    misc.set_switch_display(SwitchDisplay {
        display: display_idx as _,
        x: display.x,
        y: display.y,
        width: display.width,
        height: display.height,
        cursor_embedded: match source {
            VideoSource::Monitor => display_service::capture_cursor_embedded(),
            VideoSource::Camera => false,
        },
        #[cfg(not(target_os = "android"))]
        resolutions: Some(SupportedResolutions {
            resolutions: match source {
                VideoSource::Monitor => {
                    if display.name.is_empty() {
                        vec![]
                    } else {
                        crate::platform::resolutions(&display.name)
                    }
                }
                VideoSource::Camera => camera::Cameras::get_camera_resolution(display_idx)
                    .ok()
                    .into_iter()
                    .collect(),
            },
            ..SupportedResolutions::default()
        })
        .into(),
        original_resolution: display.original_resolution,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_misc(misc);
    Some(msg_out)
}

fn check_qos(
    encoder: &mut Encoder,
    ratio: &mut f32,
    spf: &mut Duration,
    client_record: bool,
    send_counter: &mut usize,
    second_instant: &mut Instant,
    name: &str,
) -> ResultType<()> {
    let mut video_qos = VIDEO_QOS.lock().unwrap();
    *spf = video_qos.spf();
    if *ratio != video_qos.ratio() {
        *ratio = video_qos.ratio();
        if encoder.support_changing_quality() {
            allow_err!(encoder.set_quality(*ratio));
            video_qos.store_bitrate(encoder.bitrate());
        } else {
            // Now only vaapi doesn't support changing quality
            if !video_qos.in_vbr_state() && !video_qos.latest_quality().is_custom() {
                log::info!("switch to change quality");
                bail!("SWITCH");
            }
        }
    }
    if client_record != video_qos.record() {
        log::info!("switch due to record changed");
        bail!("SWITCH");
    }
    if second_instant.elapsed() > Duration::from_secs(1) {
        *second_instant = Instant::now();
        video_qos.update_display_data(&name, *send_counter);
        *send_counter = 0;
    }
    drop(video_qos);
    Ok(())
}

pub fn set_take_screenshot(source: VideoSource, display_idx: usize, sid: String, tx: Sender) {
    if SCREENSHOTS
        .lock()
        .unwrap()
        .insert(
            (source, display_idx),
            Screenshot {
                sid,
                tx,
                restore_vram: false,
            },
        )
        .is_none()
    {
        PENDING_SCREENSHOTS.fetch_add(1, Ordering::Relaxed);
    }
}

// We need to this function, because the `stride` may be larger than `width * 4`.
fn get_rgba_from_pixelbuf<'a>(pixbuf: &scrap::PixelBuffer<'a>) -> ResultType<Vec<u8>> {
    let w = pixbuf.width();
    let h = pixbuf.height();
    let stride = pixbuf.stride();
    let Some(s) = stride.get(0) else {
        bail!("Invalid pixel buf stride.")
    };

    if *s == w * 4 {
        let mut rgba = vec![];
        scrap::convert(pixbuf, scrap::Pixfmt::RGBA, &mut rgba)?;
        Ok(rgba)
    } else {
        let bgra = pixbuf.data();
        let mut bit_flipped = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            for x in 0..w {
                let i = s * y + 4 * x;
                bit_flipped.extend_from_slice(&[bgra[i + 2], bgra[i + 1], bgra[i], bgra[i + 3]]);
            }
        }
        Ok(bit_flipped)
    }
}

fn handle_screenshot(screenshot: Screenshot, msg: String, w: usize, h: usize, data: Vec<u8>) {
    let mut response = ScreenshotResponse::new();
    response.sid = screenshot.sid;
    if msg.is_empty() {
        if data.is_empty() {
            response.msg = "Failed to take screenshot, please try again later.".to_owned();
        } else {
            fn encode_png(width: usize, height: usize, rgba: Vec<u8>) -> ResultType<Vec<u8>> {
                let mut png = Vec::new();
                let mut encoder =
                    repng::Options::smallest(width as _, height as _).build(&mut png)?;
                encoder.write(&rgba)?;
                encoder.finish()?;
                Ok(png)
            }
            match encode_png(w as _, h as _, data) {
                Ok(png) => {
                    response.data = png.into();
                }
                Err(e) => {
                    response.msg = format!("Error encoding png: {}", e);
                }
            }
        }
    } else {
        response.msg = msg;
    }
    let mut msg_out = Message::new();
    msg_out.set_screenshot_response(response);
    if let Err(e) = screenshot
        .tx
        .send((hbb_common::tokio::time::Instant::now(), Arc::new(msg_out)))
    {
        log::error!("Failed to send screenshot, {}", e);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        refresh_allowed, DxgiInitialFallback, FramePacer, DXGI_INITIAL_FALLBACK_DELAY,
        DXGI_INITIAL_FALLBACK_MIN_TICKS,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn refresh_waits_for_hw_encoder_warmup() {
        // Deferred on macOS only; everywhere else a refresh is always allowed.
        assert_eq!(
            refresh_allowed(false, false, false),
            !cfg!(target_os = "macos")
        );
        assert!(refresh_allowed(false, true, false));
        assert!(refresh_allowed(false, false, true));
        // Nothing fed yet: no warm-up to lose, and a refresh can restart a stalled capturer.
        assert!(refresh_allowed(true, false, false));
    }

    #[test]
    fn frame_pacer_avoids_drift_and_resets_after_stall() {
        let base = Instant::now();
        let spf_144 = Duration::from_secs_f64(1.0 / 144.0);
        let mut pacer = FramePacer::new(base);

        // Frame took 2ms: wait fills exact remainder of 1/144s.
        let w1 = pacer.advance(base + Duration::from_millis(2), spf_144);
        assert_eq!(w1, spf_144 - Duration::from_millis(2));

        // Next frame finishes 3ms past first deadline: advances cleanly from previous deadline.
        let w2 = pacer.advance(base + spf_144 + Duration::from_millis(3), spf_144);
        assert_eq!(w2, spf_144 - Duration::from_millis(3));

        // Stall longer than spf: returns zero wait and anchors to now (no burst catch-up).
        let stalled_at = base + Duration::from_millis(50);
        assert_eq!(pacer.advance(stalled_at, spf_144), Duration::ZERO);
        let after_stall = pacer.advance(stalled_at + Duration::from_millis(1), spf_144);
        assert_eq!(after_stall, spf_144 - Duration::from_millis(1));
    }

    #[test]
    fn dxgi_initial_fallback_waits_for_elapsed_delay_at_high_fps() {
        let base = Instant::now();
        let mut fallback = DxgiInitialFallback::new();

        // At 144 FPS (~7ms/tick), 30 consecutive WouldBlock ticks (< 250ms) must NOT
        // prematurely flip from DXGI/VRAM to slower CPU GDI.
        for i in 0..30 {
            let t = base + Duration::from_millis(i * 7);
            assert!(
                !fallback.on_would_block(t),
                "unexpected GDI fallback at tick {i} ({}ms)",
                i * 7
            );
        }

        // Once >= 250ms and >= 4 ticks have elapsed with no frame, fallback triggers once.
        assert!(fallback.on_would_block(base + DXGI_INITIAL_FALLBACK_DELAY));
        // Subsequent WouldBlock ticks do not re-trigger fallback.
        assert!(!fallback.on_would_block(base + Duration::from_secs(1)));
        assert!(!fallback.on_frame());
    }

    #[test]
    fn dxgi_initial_fallback_requires_min_ticks_and_disarms_on_first_frame() {
        let base = Instant::now();
        let mut fallback = DxgiInitialFallback::new();

        // Even if >= 250ms elapses in fewer than DXGI_INITIAL_FALLBACK_MIN_TICKS polls,
        // wait until the minimum poll count is also reached.
        for i in 0..(DXGI_INITIAL_FALLBACK_MIN_TICKS - 1) {
            assert!(!fallback.on_would_block(base + Duration::from_millis(200 * i as u64)));
        }
        // First DXGI frame arriving before fallback disarms GDI fallback permanently.
        assert!(fallback.on_frame());
        assert!(!fallback.on_frame());
        assert!(!fallback.on_would_block(base + Duration::from_secs(5)));
    }

    #[test]
    fn frame_fetched_notifier_wakes_and_drains_without_tokio_runtime() {
        use super::FrameFetchedNotifier;
        use std::collections::HashSet;
        use std::sync::Arc;

        let notifier = Arc::new(FrameFetchedNotifier::new());
        let tx = notifier.clone();
        let producer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            tx.notify(42, Some(Instant::now()));
        });

        let mut fetched = HashSet::new();
        notifier.wait_drain(&mut fetched, 1, Duration::from_millis(500));
        producer.join().unwrap();
        assert!(fetched.contains(&42));
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_video_frame_controller_wakeup_ab() {
        use super::FrameFetchedNotifier;
        use hbb_common::tokio::sync::{mpsc::unbounded_channel, Mutex as TokioMutex};
        use std::collections::HashSet;
        use std::sync::{Arc, Barrier};

        const ITERS: usize = 10_000;

        // Baseline: old TokioMutex + UnboundedChannel + rt.block_on round-trip wakeup.
        let (tx_old, rx_old) = unbounded_channel::<(i32, Option<Instant>)>();
        let rx_old = Arc::new(TokioMutex::new(rx_old));
        let (req_tx, req_rx) = std::sync::mpsc::channel::<()>();
        let barrier = Arc::new(Barrier::new(2));
        let b2 = barrier.clone();
        let prod_old = std::thread::spawn(move || {
            b2.wait();
            for _ in 0..ITERS {
                req_rx.recv().unwrap();
                tx_old.send((1, None)).unwrap();
            }
        });
        let rt = hbb_common::tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut fetched = HashSet::new();
        barrier.wait();
        let t0 = Instant::now();
        for _ in 0..ITERS {
            fetched.clear();
            req_tx.send(()).unwrap();
            rt.block_on(async {
                let mut guard = rx_old.lock().await;
                if let Ok(Some((id, _))) =
                    hbb_common::tokio::time::timeout(Duration::from_millis(50), guard.recv()).await
                {
                    fetched.insert(id);
                }
            });
            debug_assert_eq!(fetched.len(), 1);
        }
        let old_elapsed = t0.elapsed();
        prod_old.join().unwrap();

        // New: lightweight std::sync::Mutex + Condvar notifier.
        let notifier = Arc::new(FrameFetchedNotifier::new());
        let notifier_tx = notifier.clone();
        let (req_tx2, req_rx2) = std::sync::mpsc::channel::<()>();
        let barrier2 = Arc::new(Barrier::new(2));
        let b3 = barrier2.clone();
        let prod_new = std::thread::spawn(move || {
            b3.wait();
            for _ in 0..ITERS {
                req_rx2.recv().unwrap();
                notifier_tx.notify(1, None);
            }
        });
        barrier2.wait();
        let t1 = Instant::now();
        for _ in 0..ITERS {
            fetched.clear();
            req_tx2.send(()).unwrap();
            notifier.wait_drain(&mut fetched, 1, Duration::from_millis(50));
            debug_assert_eq!(fetched.len(), 1);
        }
        let new_elapsed = t1.elapsed();
        prod_new.join().unwrap();

        let old_us = old_elapsed.as_secs_f64() * 1e6 / ITERS as f64;
        let new_us = new_elapsed.as_secs_f64() * 1e6 / ITERS as f64;
        println!(
            "BENCH VideoFrameController ({ITERS} frames): old_tokio={:.2} us/frame ({:.2} ms total) vs new_condvar={:.2} us/frame ({:.2} ms total), speedup={:.2}x",
            old_us,
            old_elapsed.as_secs_f64() * 1e3,
            new_us,
            new_elapsed.as_secs_f64() * 1e3,
            old_us / new_us.max(1e-9),
        );
    }
}
