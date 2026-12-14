#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(improper_ctypes)]
#![allow(dead_code)]

include!(concat!(env!("OUT_DIR"), "/aom_ffi.rs"));

use crate::codec::{codec_thread_num, target_bitrate, EncodedFrameSlab};
use crate::{codec::EncoderApi, EncodeFrame, STRIDE_ALIGN};
use crate::{common::GoogleImage, generate_call_macro, generate_call_ptr_macro, Error, Result};
use crate::{EncodeInput, EncodeYuvFormat, Pixfmt};
use hbb_common::{
    anyhow::{anyhow, Context},
    log, ResultType,
};
use base::message_proto::{Chroma, EncodedVideoFrame, EncodedVideoFrames, VideoFrame};
use std::{ptr, slice};

generate_call_macro!(call_aom, false);
generate_call_macro!(call_aom_allow_err, true);
generate_call_ptr_macro!(call_aom_ptr);

impl Default for aom_codec_enc_cfg_t {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

impl Default for aom_codec_ctx_t {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

impl Default for aom_image_t {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AomEncoderConfig {
    pub width: u32,
    pub height: u32,
    pub quality: f32,
    pub keyframe_interval: Option<usize>,
}

pub struct AomEncoder {
    ctx: aom_codec_ctx_t,
    width: usize,
    height: usize,
    i444: bool,
    yuvfmt: EncodeYuvFormat,
    force_keyframe: bool,
    frame_slab: EncodedFrameSlab,
}

// https://webrtc.googlesource.com/src/+/refs/heads/main/modules/video_coding/codecs/av1/libaom_av1_encoder.cc
mod webrtc {
    use super::*;

    const kUsageProfile: u32 = AOM_USAGE_REALTIME;
    const kBitDepth: u32 = 8;
    const kLagInFrames: u32 = 0; // No look ahead.
    pub(super) const kTimeBaseDen: i64 = 1000;

    // Only positive speeds, range for real-time coding currently is: 6 - 8.
    // Lower means slower/better quality, higher means fastest/lower quality.
    fn get_cpu_speed(width: u32, height: u32) -> u32 {
        // aux_config_ = nullptr, kComplexityHigh
        if width * height <= 320 * 180 {
            8
        } else if width * height <= 640 * 360 {
            9
        } else {
            10
        }
    }

    pub(super) fn tile_log2(threads: u32) -> std::os::raw::c_uint {
        (threads as f64).log2().ceil() as _
    }

    fn max_tile_log2(dim: u32, min_tile_px: u32) -> u32 {
        let max_tiles = (dim / min_tile_px).max(1);
        (31 - max_tiles.leading_zeros()).min(6)
    }

    /// Computes `(tile_cols_log2, tile_rows_log2)` for libaom realtime encoding.
    /// For >=2K or high thread counts (>=8), uses a balanced 2D tile grid bounded
    /// by a 256px minimum tile dimension so high-core hosts avoid narrow columns.
    pub(super) fn tile_grid_log2(
        width: u32,
        height: u32,
        threads: u32,
    ) -> (std::os::raw::c_uint, std::os::raw::c_uint) {
        if threads <= 1 {
            return (0, 0);
        }
        if threads == 4 && width == 640 && (height == 360 || height == 480) {
            return (0, tile_log2(threads));
        }
        const MIN_TILE_PX: u32 = 256;
        let max_cols = max_tile_log2(width, MIN_TILE_PX);
        let max_rows = max_tile_log2(height, MIN_TILE_PX);
        let target_log2 = tile_log2(threads).min(6);
        let pixels = (width as u64) * (height as u64);

        if pixels < 2560 * 1440 && threads < 8 {
            return (target_log2.min(max_cols) as _, 0);
        }

        let (mut cols, mut rows) = if width >= height {
            let c = ((target_log2 + 1) / 2).min(max_cols);
            let r = (target_log2 - c).min(max_rows);
            (c, r)
        } else {
            let r = ((target_log2 + 1) / 2).min(max_rows);
            let c = (target_log2 - r).min(max_cols);
            (c, r)
        };

        let remaining = target_log2.saturating_sub(cols + rows);
        if remaining > 0 {
            if width >= height {
                let add_c = remaining.min(max_cols - cols);
                cols += add_c;
                rows += (remaining - add_c).min(max_rows - rows);
            } else {
                let add_r = remaining.min(max_rows - rows);
                rows += add_r;
                cols += (remaining - add_r).min(max_cols - cols);
            }
        }
        (cols as _, rows as _)
    }

    fn get_super_block_size(width: u32, height: u32, threads: u32) -> aom_superblock_size_t {
        use aom_superblock_size::*;
        let resolution = (width as u64) * (height as u64);
        if threads >= 4 && resolution >= 960 * 540 && resolution < 1920 * 1080 {
            AOM_SUPERBLOCK_SIZE_64X64
        } else {
            AOM_SUPERBLOCK_SIZE_DYNAMIC
        }
    }

    pub fn enc_cfg(
        i: *const aom_codec_iface,
        cfg: AomEncoderConfig,
        i444: bool,
    ) -> ResultType<aom_codec_enc_cfg> {
        let mut c = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
        call_aom!(aom_codec_enc_config_default(i, &mut c, kUsageProfile));

        // Overwrite default config with input encoder settings & RTC-relevant values.
        c.g_w = cfg.width;
        c.g_h = cfg.height;
        c.g_threads = codec_thread_num(64) as _;
        c.g_timebase.num = 1;
        c.g_timebase.den = kTimeBaseDen as _;
        c.g_input_bit_depth = kBitDepth;
        if let Some(keyframe_interval) = cfg.keyframe_interval {
            c.kf_min_dist = 0;
            c.kf_max_dist = keyframe_interval as _;
        } else {
            c.kf_mode = aom_kf_mode::AOM_KF_DISABLED;
        }
        let (q_min, q_max) = AomEncoder::calc_q_values(cfg.quality, i444);
        c.rc_min_quantizer = q_min;
        c.rc_max_quantizer = q_max;
        c.rc_target_bitrate = AomEncoder::bitrate(cfg.width as _, cfg.height as _, cfg.quality);
        c.rc_undershoot_pct = 50;
        c.rc_overshoot_pct = 40;
        c.rc_buf_initial_sz = 350;
        c.rc_buf_optimal_sz = 350;
        c.rc_buf_sz = 500;
        // Disable internal encoder frame-dropping to prevent micro-stutters on 2K/4K LAN.
        c.rc_dropframe_thresh = 0;
        c.g_usage = kUsageProfile;
        c.g_error_resilient = 0;
        // Low-latency settings.
        c.rc_end_usage = aom_rc_mode::AOM_CBR; // Constant Bit Rate (CBR) mode
        c.g_pass = aom_enc_pass::AOM_RC_ONE_PASS; // One-pass rate control
        c.g_lag_in_frames = kLagInFrames; // No look ahead when lag equals 0.

        // https://aomedia.googlesource.com/aom/+/refs/tags/v3.6.0/av1/common/enums.h#82
        c.g_profile = if i444 { 1 } else { 0 };

        Ok(c)
    }

    pub fn set_controls(ctx: *mut aom_codec_ctx_t, cfg: &aom_codec_enc_cfg) -> ResultType<()> {
        use aom_tune_content::*;
        use aome_enc_control_id::*;
        macro_rules! call_ctl {
            ($ctx:expr, $av1e:expr, $arg:expr) => {{
                call_aom_allow_err!(aom_codec_control($ctx, $av1e as i32, $arg));
            }};
        }

        let pixels = (cfg.g_w as u64) * (cfg.g_h as u64);
        let high_res = pixels >= 2560 * 1440;
        call_ctl!(ctx, AOME_SET_CPUUSED, get_cpu_speed(cfg.g_w, cfg.g_h));
        if high_res {
            // Best-effort speed 11 on libaom >= 3.6; older libaom keeps 10 cleanly.
            call_ctl!(ctx, AOME_SET_CPUUSED, 11 as std::os::raw::c_int);
        }
        // Disable expensive CDEF in-loop filter on >=2K realtime LAN (speeds up both encode & decode).
        call_ctl!(
            ctx,
            AV1E_SET_ENABLE_CDEF,
            if high_res { 0 } else { 1 }
        );
        call_ctl!(ctx, AV1E_SET_ENABLE_TPL_MODEL, 0);
        call_ctl!(ctx, AV1E_SET_DELTAQ_MODE, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_ORDER_HINT, 0);
        // Keep AQ_MODE=3 (cyclic refresh) and PALETTE=1: improves both screen-content speed & decode efficiency.
        call_ctl!(ctx, AV1E_SET_AQ_MODE, 3);
        call_ctl!(ctx, AOME_SET_MAX_INTRA_BITRATE_PCT, 280);
        call_ctl!(ctx, AV1E_SET_COEFF_COST_UPD_FREQ, 3);
        call_ctl!(ctx, AV1E_SET_MODE_COST_UPD_FREQ, 3);
        call_ctl!(ctx, AV1E_SET_MV_COST_UPD_FREQ, 3);
        // kScreensharing
        call_ctl!(ctx, AV1E_SET_TUNE_CONTENT, AOM_CONTENT_SCREEN);
        call_ctl!(ctx, AV1E_SET_ENABLE_PALETTE, 1);
        let (tile_cols, tile_rows) = webrtc::tile_grid_log2(cfg.g_w, cfg.g_h, cfg.g_threads);
        call_ctl!(ctx, AV1E_SET_TILE_COLUMNS, tile_cols);
        call_ctl!(ctx, AV1E_SET_TILE_ROWS, tile_rows);
        call_ctl!(ctx, AV1E_SET_ROW_MT, 1);
        call_ctl!(ctx, AV1E_SET_ENABLE_OBMC, 0);
        call_ctl!(ctx, AV1E_SET_NOISE_SENSITIVITY, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_WARPED_MOTION, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_GLOBAL_MOTION, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_REF_FRAME_MVS, 0);
        call_ctl!(
            ctx,
            AV1E_SET_SUPERBLOCK_SIZE,
            get_super_block_size(cfg.g_w, cfg.g_h, cfg.g_threads)
        );
        call_ctl!(ctx, AV1E_SET_ENABLE_CFL_INTRA, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_SMOOTH_INTRA, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_ANGLE_DELTA, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_FILTER_INTRA, 0);
        call_ctl!(ctx, AV1E_SET_INTRA_DEFAULT_TX_ONLY, 1);
        call_ctl!(ctx, AV1E_SET_DISABLE_TRELLIS_QUANT, 1);
        call_ctl!(ctx, AV1E_SET_ENABLE_DIST_WTD_COMP, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_DIFF_WTD_COMP, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_DUAL_FILTER, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_INTERINTRA_COMP, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_INTERINTRA_WEDGE, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_INTRA_EDGE_FILTER, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_INTRABC, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_MASKED_COMP, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_PAETH_INTRA, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_QM, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_RECT_PARTITIONS, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_RESTORATION, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_SMOOTH_INTERINTRA, 0);
        call_ctl!(ctx, AV1E_SET_ENABLE_TX64, 0);
        call_ctl!(ctx, AV1E_SET_MAX_REFERENCE_FRAMES, 3);

        Ok(())
    }
}

impl EncoderApi for AomEncoder {
    fn new(cfg: crate::codec::EncoderCfg, i444: bool) -> ResultType<Self>
    where
        Self: Sized,
    {
        match cfg {
            crate::codec::EncoderCfg::AOM(config) => {
                let i = call_aom_ptr!(aom_codec_av1_cx());
                let c = webrtc::enc_cfg(i, config, i444)?;

                let mut ctx = Default::default();
                // Flag options: AOM_CODEC_USE_PSNR and AOM_CODEC_USE_HIGHBITDEPTH
                let flags: aom_codec_flags_t = 0;
                call_aom!(aom_codec_enc_init_ver(
                    &mut ctx,
                    i,
                    &c,
                    flags,
                    AOM_ENCODER_ABI_VERSION as _
                ));
                webrtc::set_controls(&mut ctx, &c)?;
                Ok(Self {
                    ctx,
                    width: config.width as _,
                    height: config.height as _,
                    i444,
                    yuvfmt: Self::get_yuvfmt(config.width, config.height, i444),
                    force_keyframe: false,
                    frame_slab: EncodedFrameSlab::default(),
                })
            }
            _ => Err(anyhow!("encoder type mismatch")),
        }
    }

    fn encode_to_message(&mut self, input: EncodeInput, ms: i64) -> ResultType<VideoFrame> {
        let mut frames = Vec::new();
        for ref frame in Self::encode_ctx(
            &mut self.ctx,
            self.width,
            self.height,
            self.i444,
            &mut self.force_keyframe,
            ms,
            input.yuv()?,
            STRIDE_ALIGN,
        )
        .with_context(|| "Failed to encode")?
        {
            frames.push(Self::create_frame(&mut self.frame_slab, frame));
        }
        if frames.len() > 0 {
            Ok(Self::create_video_frame(frames))
        } else {
            Err(anyhow!("no valid frame"))
        }
    }

    fn yuvfmt(&self) -> crate::EncodeYuvFormat {
        self.yuvfmt.clone()
    }

    #[cfg(feature = "vram")]
    fn input_texture(&self) -> bool {
        false
    }

    fn set_quality(&mut self, ratio: f32) -> ResultType<()> {
        let mut c = unsafe { *self.ctx.config.enc.to_owned() };
        let (q_min, q_max) = Self::calc_q_values(ratio, self.i444);
        c.rc_min_quantizer = q_min;
        c.rc_max_quantizer = q_max;
        c.rc_target_bitrate = Self::bitrate(self.width as _, self.height as _, ratio);
        call_aom!(aom_codec_enc_config_set(&mut self.ctx, &c));
        Ok(())
    }

    fn bitrate(&self) -> u32 {
        let c = unsafe { *self.ctx.config.enc.to_owned() };
        c.rc_target_bitrate
    }

    fn support_changing_quality(&self) -> bool {
        true
    }

    fn latency_free(&self) -> bool {
        true
    }

    fn is_hardware(&self) -> bool {
        false
    }

    fn disable(&self) {}

    fn request_keyframe(&mut self) -> bool {
        self.force_keyframe = true;
        true
    }

    fn has_pending_keyframe(&self) -> bool {
        self.force_keyframe
    }
}

impl AomEncoder {
    fn encode_ctx<'a>(
        ctx: &'a mut aom_codec_ctx_t,
        width: usize,
        height: usize,
        i444: bool,
        force_keyframe: &mut bool,
        ms: i64,
        data: &[u8],
        stride_align: usize,
    ) -> Result<EncodeFrames<'a>> {
        let bpp = if i444 { 24 } else { 12 };
        if data.len() < width * height * bpp / 8 {
            return Err(Error::FailedCall("len not enough".to_string()));
        }
        let fmt = if i444 {
            aom_img_fmt::AOM_IMG_FMT_I444
        } else {
            aom_img_fmt::AOM_IMG_FMT_I420
        };

        let mut image = Default::default();
        call_aom_ptr!(aom_img_wrap(
            &mut image,
            fmt,
            width as _,
            height as _,
            stride_align as _,
            data.as_ptr() as _,
        ));
        let pts = webrtc::kTimeBaseDen / 1000 * ms;
        let duration = webrtc::kTimeBaseDen / 1000;
        let flags: aom_enc_frame_flags_t = if *force_keyframe {
            AOM_EFLAG_FORCE_KF as _
        } else {
            0
        };
        call_aom!(aom_codec_encode(
            ctx,
            &image,
            pts as _,
            duration as _, // Duration
            flags,
        ));
        *force_keyframe = false;

        Ok(EncodeFrames {
            ctx,
            iter: ptr::null(),
        })
    }

    pub fn encode<'a>(&'a mut self, ms: i64, data: &[u8], stride_align: usize) -> Result<EncodeFrames<'a>> {
        Self::encode_ctx(
            &mut self.ctx,
            self.width,
            self.height,
            self.i444,
            &mut self.force_keyframe,
            ms,
            data,
            stride_align,
        )
    }

    #[inline]
    pub fn create_video_frame(frames: Vec<EncodedVideoFrame>) -> VideoFrame {
        let mut vf = VideoFrame::new();
        let av1s = EncodedVideoFrames {
            frames: frames.into(),
            ..Default::default()
        };
        vf.set_av1s(av1s);
        vf
    }

    #[inline]
    fn create_frame(frame_slab: &mut EncodedFrameSlab, frame: &EncodeFrame) -> EncodedVideoFrame {
        EncodedVideoFrame {
            data: frame_slab.copy_slice(frame.data),
            key: frame.key,
            pts: frame.pts,
            ..Default::default()
        }
    }

    fn bitrate(width: u32, height: u32, ratio: f32) -> u32 {
        target_bitrate(width, height, ratio)
    }

    #[inline]
    fn calc_q_values(ratio: f32, i444: bool) -> (u32, u32) {
        let b = (ratio * 100.0) as u32;
        let b = std::cmp::min(b, 200);
        let (q_min1, q_min2, q_max1, q_max2) = if i444 {
            (14, 2, 42, 22)
        } else {
            (18, 4, 44, 24)
        };

        let t = b as f32 / 200.0;

        let mut q_min: u32 = ((1.0 - t) * q_min1 as f32 + t * q_min2 as f32).round() as u32;
        let mut q_max = ((1.0 - t) * q_max1 as f32 + t * q_max2 as f32).round() as u32;

        q_min = q_min.clamp(q_min2, q_min1);
        q_max = q_max.clamp(q_max2, q_max1);

        (q_min, q_max)
    }

    #[cfg(test)]
    pub(crate) fn apply_legacy_rate_control_for_test(&mut self, width: u32, height: u32, ratio: f32) {
        let mut c = unsafe { *self.ctx.config.enc.to_owned() };
        let b = std::cmp::min((ratio * 100.0) as u32, 200);
        let t = b as f32 / 200.0;
        c.rc_min_quantizer = (((1.0 - t) * 24.0 + t * 5.0).round() as u32).clamp(5, 24);
        c.rc_max_quantizer = (((1.0 - t) * 45.0 + t * 25.0).round() as u32).clamp(25, 45);
        c.rc_overshoot_pct = 50;
        c.rc_buf_initial_sz = 400;
        c.rc_buf_optimal_sz = 400;
        c.rc_buf_sz = 600;
        c.rc_target_bitrate = (crate::codec::base_bitrate(width, height) as f32 * ratio) as u32;
        unsafe {
            aom_codec_enc_config_set(&mut self.ctx, &c);
            aom_codec_control(
                &mut self.ctx,
                aome_enc_control_id::AOME_SET_MAX_INTRA_BITRATE_PCT as i32,
                300 as std::os::raw::c_uint,
            );
        }
    }

    fn get_yuvfmt(width: u32, height: u32, i444: bool) -> EncodeYuvFormat {
        let mut img = Default::default();
        let fmt = if i444 {
            aom_img_fmt::AOM_IMG_FMT_I444
        } else {
            aom_img_fmt::AOM_IMG_FMT_I420
        };
        unsafe {
            aom_img_wrap(
                &mut img,
                fmt,
                width as _,
                height as _,
                crate::STRIDE_ALIGN as _,
                0x1 as _,
            );
        }
        let pixfmt = if i444 { Pixfmt::I444 } else { Pixfmt::I420 };
        EncodeYuvFormat {
            pixfmt,
            w: img.w as _,
            h: img.h as _,
            stride: img.stride.map(|s| s as usize).to_vec(),
            u: img.planes[1] as usize - img.planes[0] as usize,
            v: img.planes[2] as usize - img.planes[0] as usize,
        }
    }
}

impl Drop for AomEncoder {
    fn drop(&mut self) {
        unsafe {
            let result = aom_codec_destroy(&mut self.ctx);
            if result != aom_codec_err_t::AOM_CODEC_OK {
                panic!("failed to destroy aom codec");
            }
        }
    }
}

pub struct EncodeFrames<'a> {
    ctx: &'a mut aom_codec_ctx_t,
    iter: aom_codec_iter_t,
}

impl<'a> Iterator for EncodeFrames<'a> {
    type Item = EncodeFrame<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            unsafe {
                let pkt = aom_codec_get_cx_data(self.ctx, &mut self.iter);
                if pkt.is_null() {
                    return None;
                } else if (*pkt).kind == aom_codec_cx_pkt_kind::AOM_CODEC_CX_FRAME_PKT {
                    let f = &(*pkt).data.frame;
                    return Some(Self::Item {
                        data: slice::from_raw_parts(f.buf as _, f.sz as _),
                        key: (f.flags & AOM_FRAME_IS_KEY) != 0,
                        pts: f.pts,
                    });
                } else {
                    // Ignore the packet.
                }
            }
        }
    }
}

pub struct AomDecoder {
    ctx: aom_codec_ctx_t,
}

impl AomDecoder {
    pub fn new() -> Result<Self> {
        let i = call_aom_ptr!(aom_codec_av1_dx());
        let mut ctx = Default::default();
        let cfg = aom_codec_dec_cfg_t {
            threads: codec_thread_num(64) as _,
            w: 0,
            h: 0,
            allow_lowbitdepth: 1,
        };
        call_aom!(aom_codec_dec_init_ver(
            &mut ctx,
            i,
            &cfg,
            0,
            AOM_DECODER_ABI_VERSION as _,
        ));
        // Tile-column MT already saturates cores on 2K/4K streams; libaom's default
        // decoder ROW_MT adds row-sync contention that slows 2K/4K realtime decode.
        call_aom_allow_err!(aom_codec_control(
            &mut ctx,
            aom_dec_control_id::AV1D_SET_ROW_MT as i32,
            0 as std::os::raw::c_uint
        ));
        call_aom_allow_err!(aom_codec_control(
            &mut ctx,
            aom_dec_control_id::AV1D_SET_SKIP_FILM_GRAIN as i32,
            1 as std::os::raw::c_int
        ));
        Ok(Self { ctx })
    }

    pub fn decode<'a>(&'a mut self, data: &[u8]) -> Result<DecodeFrames<'a>> {
        call_aom!(aom_codec_decode(
            &mut self.ctx,
            data.as_ptr(),
            data.len() as _,
            ptr::null_mut(),
        ));

        Ok(DecodeFrames {
            ctx: &mut self.ctx,
            iter: ptr::null(),
        })
    }

    /// Notify the decoder to return any pending frame
    pub fn flush<'a>(&'a mut self) -> Result<DecodeFrames<'a>> {
        call_aom!(aom_codec_decode(
            &mut self.ctx,
            ptr::null(),
            0,
            ptr::null_mut(),
        ));
        Ok(DecodeFrames {
            ctx: &mut self.ctx,
            iter: ptr::null(),
        })
    }
}

impl Drop for AomDecoder {
    fn drop(&mut self) {
        unsafe {
            let result = aom_codec_destroy(&mut self.ctx);
            if result != aom_codec_err_t::AOM_CODEC_OK {
                panic!("failed to destroy aom codec");
            }
        }
    }
}

pub struct DecodeFrames<'a> {
    ctx: &'a mut aom_codec_ctx_t,
    iter: aom_codec_iter_t,
}

impl<'a> Iterator for DecodeFrames<'a> {
    type Item = Image;
    fn next(&mut self) -> Option<Self::Item> {
        let img = unsafe { aom_codec_get_frame(self.ctx, &mut self.iter) };
        if img.is_null() {
            return None;
        } else {
            return Some(Image(img));
        }
    }
}

pub struct Image(*mut aom_image_t);
impl Image {
    #[inline]
    pub fn new() -> Self {
        Self(std::ptr::null_mut())
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        self.0.is_null()
    }

    #[inline]
    pub fn format(&self) -> aom_img_fmt_t {
        self.inner().fmt
    }

    #[inline]
    pub fn inner(&self) -> &aom_image_t {
        unsafe { &*self.0 }
    }
}

impl GoogleImage for Image {
    #[inline]
    fn width(&self) -> usize {
        self.inner().d_w as _
    }

    #[inline]
    fn height(&self) -> usize {
        self.inner().d_h as _
    }

    #[inline]
    fn stride(&self) -> Vec<i32> {
        self.inner().stride.iter().map(|x| *x as i32).collect()
    }

    #[inline]
    fn planes(&self) -> Vec<*mut u8> {
        self.inner().planes.iter().map(|p| *p as *mut u8).collect()
    }

    fn chroma(&self) -> Chroma {
        match self.inner().fmt {
            aom_img_fmt::AOM_IMG_FMT_I444 => Chroma::I444,
            _ => Chroma::I420,
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { aom_img_free(self.0) };
        }
    }
}

unsafe impl Send for aom_codec_ctx_t {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::EncoderCfg;

    fn make_synthetic_i420(fmt: &EncodeYuvFormat, frame_idx: usize) -> Vec<u8> {
        let mut buf = vec![0x80u8; fmt.h * fmt.stride[0] * 2];
        let sy = fmt.stride[0];
        for y in 0..fmt.h {
            let row_val = ((y / 16) as u8).wrapping_mul(7).wrapping_add(32);
            buf[y * sy..y * sy + fmt.w].fill(row_val);
        }
        let bw = (fmt.w / 4).min(640);
        let bh = (fmt.h / 4).min(360);
        let x0 = (frame_idx * 37) % (fmt.w - bw);
        let y0 = (frame_idx * 23) % (fmt.h - bh);
        for y in y0..y0 + bh {
            let row = &mut buf[y * sy + x0..y * sy + x0 + bw];
            for (i, px) in row.iter_mut().enumerate() {
                *px = ((i + y + frame_idx * 13) & 0xFF) as u8;
            }
        }
        buf
    }

    #[test]
    fn av1_realtime_encode_decode_roundtrip() {
        let cfg = EncoderCfg::AOM(AomEncoderConfig {
            width: 640,
            height: 360,
            quality: 1.0,
            keyframe_interval: None,
        });
        let mut enc = AomEncoder::new(cfg, false).unwrap();
        let mut dec = AomDecoder::new().unwrap();
        let yuv = make_synthetic_i420(&enc.yuvfmt(), 0);
        let vf = enc.encode_to_message(EncodeInput::YUV(&yuv), 0).unwrap();
        let pkts = &vf.av1s().frames;
        assert!(!pkts.is_empty());
        let decoded: Vec<_> = dec.decode(&pkts[0].data).unwrap().collect();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].width(), 640);
        assert_eq!(decoded[0].height(), 360);
    }

    #[test]
    fn av1_request_keyframe_forces_in_place_idr() {
        let cfg = EncoderCfg::AOM(AomEncoderConfig {
            width: 640,
            height: 360,
            quality: 1.0,
            keyframe_interval: None,
        });
        let mut enc = AomEncoder::new(cfg, false).unwrap();
        let mut dec = AomDecoder::new().unwrap();
        let fmt = enc.yuvfmt();

        let vf0 = enc
            .encode_to_message(EncodeInput::YUV(&make_synthetic_i420(&fmt, 0)), 0)
            .unwrap();
        assert!(vf0.av1s().frames[0].key);

        let vf1 = enc
            .encode_to_message(EncodeInput::YUV(&make_synthetic_i420(&fmt, 1)), 16)
            .unwrap();
        assert!(!vf1.av1s().frames[0].key);

        assert!(enc.request_keyframe());
        assert!(enc.has_pending_keyframe());

        let vf2 = enc
            .encode_to_message(EncodeInput::YUV(&make_synthetic_i420(&fmt, 2)), 32)
            .unwrap();
        assert!(!enc.has_pending_keyframe());
        assert!(vf2.av1s().frames[0].key);

        for pkt in [&vf0.av1s().frames[0], &vf1.av1s().frames[0], &vf2.av1s().frames[0]] {
            let decoded: Vec<_> = dec.decode(&pkt.data).unwrap().collect();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].width(), 640);
            assert_eq!(decoded[0].height(), 360);
        }
    }

    #[test]
    fn av1_tile_grid_balanced_2d_avoids_narrow_columns() {
        // 4K across 16 / 32 / 64 threads uses a balanced 2D grid with >=256px tiles.
        assert_eq!(webrtc::tile_grid_log2(3840, 2160, 16), (2, 2)); // 4x4 = 16 tiles (960x540)
        assert_eq!(webrtc::tile_grid_log2(3840, 2160, 32), (3, 2)); // 8x4 = 32 tiles (480x540)
        assert_eq!(webrtc::tile_grid_log2(3840, 2160, 64), (3, 3)); // 8x8 = 64 tiles (480x270)

        // 2K across 16 / 32 / 64 threads stays >=256px in both axes.
        assert_eq!(webrtc::tile_grid_log2(2560, 1440, 16), (2, 2)); // 4x4 = 16 tiles (640x360)
        assert_eq!(webrtc::tile_grid_log2(2560, 1440, 32), (3, 2)); // 8x4 = 32 tiles (320x360)
        assert_eq!(webrtc::tile_grid_log2(2560, 1440, 64), (3, 2)); // clamped to 320x360

        // 1080p on high-core hosts avoids <256px columns; low-core preserves 1D columns.
        assert_eq!(webrtc::tile_grid_log2(1920, 1080, 16), (2, 2)); // 4x4 = 16 tiles (480x270)
        assert_eq!(webrtc::tile_grid_log2(1920, 1080, 4), (2, 0)); // 4x1 = 4 tiles (480x1080)

        // WebRTC 640x360/480 @ 4 threads special case and single-thread fallback.
        assert_eq!(webrtc::tile_grid_log2(640, 360, 4), (0, 2));
        assert_eq!(webrtc::tile_grid_log2(1920, 1080, 1), (0, 0));

        for (w, h, t) in [
            (3840, 2160, 16),
            (3840, 2160, 64),
            (2560, 1440, 16),
            (1920, 1080, 16),
            (1280, 720, 16),
        ] {
            let (c, r) = webrtc::tile_grid_log2(w, h, t);
            assert!(w / (1 << c) >= 256, "{}x{} t={} cols_log2={}", w, h, t, c);
            assert!(h / (1 << r) >= 256, "{}x{} t={} rows_log2={}", w, h, t, r);
        }
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_av1_2k_4k_ab() {
        use aome_enc_control_id::*;
        use std::time::Instant;
        for (label, w, h, frames) in [("2K", 2560u32, 1440u32, 16usize), ("4K", 3840u32, 2160u32, 10usize)] {
            let cfg = AomEncoderConfig {
                width: w,
                height: h,
                quality: 1.0,
                keyframe_interval: None,
            };
            let mut tuned = AomEncoder::new(EncoderCfg::AOM(cfg), false).unwrap();
            let fmt = tuned.yuvfmt();
            let inputs: Vec<Vec<u8>> = (0..frames).map(|i| make_synthetic_i420(&fmt, i)).collect();

            // Baseline encoder with prior controls (cpu_used=10, CDEF=1, AQ=3, PALETTE=1, SB=DYNAMIC, 1D tile_cols).
            let mut base = AomEncoder::new(EncoderCfg::AOM(cfg), false).unwrap();
            let base_threads = unsafe { (*base.ctx.config.enc).g_threads };
            unsafe {
                aom_codec_control(&mut base.ctx, AOME_SET_CPUUSED as i32, 10 as std::os::raw::c_int);
                aom_codec_control(&mut base.ctx, AV1E_SET_ENABLE_CDEF as i32, 1 as std::os::raw::c_uint);
                aom_codec_control(&mut base.ctx, AV1E_SET_AQ_MODE as i32, 3 as std::os::raw::c_uint);
                aom_codec_control(&mut base.ctx, AV1E_SET_ENABLE_PALETTE as i32, 1 as std::os::raw::c_int);
                aom_codec_control(
                    &mut base.ctx,
                    AV1E_SET_TILE_COLUMNS as i32,
                    webrtc::tile_log2(base_threads),
                );
                aom_codec_control(&mut base.ctx, AV1E_SET_TILE_ROWS as i32, 0 as std::os::raw::c_uint);
                aom_codec_control(
                    &mut base.ctx,
                    AV1E_SET_SUPERBLOCK_SIZE as i32,
                    aom_superblock_size::AOM_SUPERBLOCK_SIZE_DYNAMIC as std::os::raw::c_uint,
                );
            }

            let mut base_pkts = Vec::with_capacity(frames);
            let t0 = Instant::now();
            for (i, yuv) in inputs.iter().enumerate() {
                let vf = base.encode_to_message(EncodeInput::YUV(yuv), (i * 16) as i64).unwrap();
                for f in &vf.av1s().frames {
                    base_pkts.push(f.data.to_vec());
                }
            }
            let base_enc_ms = t0.elapsed().as_secs_f64() * 1e3 / frames as f64;

            let mut tuned_pkts = Vec::with_capacity(frames);
            let t1 = Instant::now();
            for (i, yuv) in inputs.iter().enumerate() {
                let vf = tuned.encode_to_message(EncodeInput::YUV(yuv), (i * 16) as i64).unwrap();
                for f in &vf.av1s().frames {
                    tuned_pkts.push(f.data.to_vec());
                }
            }
            let tuned_enc_ms = t1.elapsed().as_secs_f64() * 1e3 / frames as f64;

            let mut base_dec = AomDecoder::new().unwrap();
            unsafe {
                // Baseline upstream decoder left libaom's default AV1D_SET_ROW_MT=1.
                aom_codec_control(&mut base_dec.ctx, aom_dec_control_id::AV1D_SET_ROW_MT as i32, 1 as std::os::raw::c_uint);
            }
            let t2 = Instant::now();
            for pkt in &base_pkts {
                let _ = base_dec.decode(pkt).unwrap().count();
            }
            let base_dec_ms = t2.elapsed().as_secs_f64() * 1e3 / base_pkts.len().max(1) as f64;

            let mut tuned_dec = AomDecoder::new().unwrap();
            let t3 = Instant::now();
            for pkt in &tuned_pkts {
                let _ = tuned_dec.decode(pkt).unwrap().count();
            }
            let tuned_dec_ms = t3.elapsed().as_secs_f64() * 1e3 / tuned_pkts.len().max(1) as f64;

            println!(
                "BENCH AV1 {label} ({w}x{h}, {frames}f): enc base={base_enc_ms:.2}ms ({:.1}fps) vs tuned={tuned_enc_ms:.2}ms ({:.1}fps, {:.2}x) | dec base={base_dec_ms:.2}ms ({:.1}fps) vs tuned={tuned_dec_ms:.2}ms ({:.1}fps, {:.2}x)",
                1000.0 / base_enc_ms,
                1000.0 / tuned_enc_ms,
                base_enc_ms / tuned_enc_ms.max(1e-9),
                1000.0 / base_dec_ms,
                1000.0 / tuned_dec_ms,
                base_dec_ms / tuned_dec_ms.max(1e-9),
            );
        }
    }
}
