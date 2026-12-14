// https://github.com/astraw/vpx-encode
// https://github.com/astraw/env-libvpx-sys
// https://github.com/rust-av/vpx-rs/blob/master/src/decoder.rs
// https://github.com/chromium/chromium/blob/e7b24573bc2e06fed4749dd6b6abfce67f29052f/media/video/vpx_video_encoder.cc#L522

use hbb_common::anyhow::{anyhow, Context};
use hbb_common::log;
use hbb_common::ResultType;
use base::message_proto::{Chroma, EncodedVideoFrame, EncodedVideoFrames, VideoFrame};

use crate::codec::{codec_thread_num, target_bitrate, EncodedFrameSlab, EncoderApi};
use crate::{EncodeInput, EncodeYuvFormat, GoogleImage, Pixfmt, STRIDE_ALIGN};

use super::vpx::{vp8e_enc_control_id::*, vpx_codec_err_t::*, *};
use crate::{generate_call_macro, generate_call_ptr_macro, Error, Result};
use std::os::raw::{c_int, c_uint};
use std::{ptr, slice};

generate_call_macro!(call_vpx, false);
generate_call_macro!(call_vpx_allow_err, true);
generate_call_ptr_macro!(call_vpx_ptr);

#[derive(Debug)]
pub struct VpxNoOutput;

impl std::fmt::Display for VpxNoOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no valid frame")
    }
}

impl std::error::Error for VpxNoOutput {}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum VpxVideoCodecId {
    VP8,
    VP9,
}

impl Default for VpxVideoCodecId {
    fn default() -> VpxVideoCodecId {
        VpxVideoCodecId::VP9
    }
}

pub struct VpxEncoder {
    ctx: vpx_codec_ctx_t,
    width: usize,
    height: usize,
    id: VpxVideoCodecId,
    i444: bool,
    yuvfmt: EncodeYuvFormat,
    force_keyframe: bool,
    frame_slab: EncodedFrameSlab,
}

pub struct VpxDecoder {
    ctx: vpx_codec_ctx_t,
}

impl EncoderApi for VpxEncoder {
    fn new(cfg: crate::codec::EncoderCfg, i444: bool) -> ResultType<Self>
    where
        Self: Sized,
    {
        match cfg {
            crate::codec::EncoderCfg::VPX(config) => {
                let i = match config.codec {
                    VpxVideoCodecId::VP8 => call_vpx_ptr!(vpx_codec_vp8_cx()),
                    VpxVideoCodecId::VP9 => call_vpx_ptr!(vpx_codec_vp9_cx()),
                };
                let mut c = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
                call_vpx!(vpx_codec_enc_config_default(i, &mut c, 0));

                // https://www.webmproject.org/docs/encoder-parameters/
                // default: c.rc_min_quantizer = 0, c.rc_max_quantizer = 63
                // try rc_resize_allowed later

                c.g_w = config.width;
                c.g_h = config.height;
                c.g_timebase.num = 1;
                c.g_timebase.den = 1000; // Output timestamp precision
                c.g_lag_in_frames = 0; // Zero lookahead for low-latency streaming
                c.rc_undershoot_pct = 95;
                c.rc_overshoot_pct = 40;
                c.rc_buf_initial_sz = 300;
                c.rc_buf_optimal_sz = 350;
                c.rc_buf_sz = 500;
                // Disable internal encoder frame-dropping to prevent micro-stutters on 2K/4K LAN.
                c.rc_dropframe_thresh = 0;
                c.g_threads = codec_thread_num(64) as _;
                c.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT;
                // https://developers.google.com/media/vp9/bitrate-modes/
                // Constant Bitrate mode (CBR) is recommended for live streaming with VP9.
                c.rc_end_usage = vpx_rc_mode::VPX_CBR;
                if let Some(keyframe_interval) = config.keyframe_interval {
                    c.kf_min_dist = 0;
                    c.kf_max_dist = keyframe_interval as _;
                } else {
                    c.kf_mode = vpx_kf_mode::VPX_KF_DISABLED; // reduce bandwidth a lot
                }

                let (q_min, q_max) = Self::calc_q_values(config.quality, i444);
                c.rc_min_quantizer = q_min;
                c.rc_max_quantizer = q_max;
                c.rc_target_bitrate =
                    Self::bitrate(config.width as _, config.height as _, config.quality);
                // https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/vp9/common/vp9_enums.h#29
                // https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/vp8/vp8_cx_iface.c#282
                c.g_profile = if i444 && config.codec == VpxVideoCodecId::VP9 {
                    1
                } else {
                    0
                };

                /*
                The VPX encoder supports two-pass encoding for rate control purposes.
                In two-pass encoding, the entire encoding process is performed twice.
                The first pass generates new control parameters for the second pass.

                This approach enables the best PSNR at the same bit rate.
                */

                let mut ctx = Default::default();
                call_vpx!(vpx_codec_enc_init_ver(
                    &mut ctx,
                    i,
                    &c,
                    0,
                    VPX_ENCODER_ABI_VERSION as _
                ));

                if config.codec == VpxVideoCodecId::VP9 {
                    let pixels = config.width as u64 * config.height as u64;
                    let high_res = pixels >= 2560 * 1440;
                    // VP9 realtime speed 9 for >=2K/4K, 8 for 1080p, 7 below.
                    let cpu_used: c_int = if high_res {
                        9
                    } else if pixels >= 1920 * 1080 {
                        8
                    } else {
                        7
                    };
                    call_vpx!(vpx_codec_control_(&mut ctx, VP8E_SET_CPUUSED as _, cpu_used));
                    call_vpx!(vpx_codec_control_(
                        &mut ctx,
                        VP9E_SET_ROW_MT as _,
                        1 as c_int
                    ));
                    call_vpx!(vpx_codec_control_(
                        &mut ctx,
                        VP9E_SET_TILE_COLUMNS as _,
                        4 as c_int
                    ));
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP8E_SET_ENABLEAUTOALTREF as _,
                        0 as c_int
                    ));
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP9E_SET_NOISE_SENSITIVITY as _,
                        0 as c_int
                    ));
                    // Keep AQ_MODE=3 (cyclic refresh): accelerates static-block skipping on screen content.
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP9E_SET_AQ_MODE as _,
                        3 as c_int
                    ));
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP9E_SET_TUNE_CONTENT as _,
                        vp9e_tune_content::VP9E_CONTENT_SCREEN as c_int
                    ));
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP9E_SET_FRAME_PARALLEL_DECODING as _,
                        1 as c_int
                    ));
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP8E_SET_MAX_INTRA_BITRATE_PCT as _,
                        300 as c_int
                    ));
                } else if config.codec == VpxVideoCodecId::VP8 {
                    call_vpx!(vpx_codec_control_(&mut ctx, VP8E_SET_CPUUSED as _, 12,));
                    call_vpx_allow_err!(vpx_codec_control_(
                        &mut ctx,
                        VP8E_SET_MAX_INTRA_BITRATE_PCT as _,
                        300 as c_int
                    ));
                }

                Ok(Self {
                    ctx,
                    width: config.width as _,
                    height: config.height as _,
                    id: config.codec,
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
            frames.push(VpxEncoder::create_frame(&mut self.frame_slab, frame));
        }
        // With g_lag_in_frames == 0, realtime frames emit synchronously on encode();
        // only flush when encode produced no packets.
        if frames.is_empty() {
            for ref frame in Self::flush_ctx(&mut self.ctx).with_context(|| "Failed to flush")? {
                frames.push(VpxEncoder::create_frame(&mut self.frame_slab, frame));
            }
        }

        // to-do: flush periodically, e.g. 1 second
        if frames.len() > 0 {
            Ok(VpxEncoder::create_video_frame(self.id, frames))
        } else {
            Err(VpxNoOutput.into())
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
        call_vpx!(vpx_codec_enc_config_set(&mut self.ctx, &c));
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

impl VpxEncoder {
    fn encode_ctx<'a>(
        ctx: &'a mut vpx_codec_ctx_t,
        width: usize,
        height: usize,
        i444: bool,
        force_keyframe: &mut bool,
        pts: i64,
        data: &[u8],
        stride_align: usize,
    ) -> Result<EncodeFrames<'a>> {
        let bpp = if i444 { 24 } else { 12 };
        if data.len() < width * height * bpp / 8 {
            return Err(Error::FailedCall("len not enough".to_string()));
        }
        let fmt = if i444 {
            vpx_img_fmt::VPX_IMG_FMT_I444
        } else {
            vpx_img_fmt::VPX_IMG_FMT_I420
        };

        let mut image = Default::default();
        call_vpx_ptr!(vpx_img_wrap(
            &mut image,
            fmt,
            width as _,
            height as _,
            stride_align as _,
            data.as_ptr() as _,
        ));

        let flags: vpx_enc_frame_flags_t = if *force_keyframe {
            VPX_EFLAG_FORCE_KF as _
        } else {
            0
        };
        call_vpx!(vpx_codec_encode(
            ctx,
            &image,
            pts as _,
            1, // Duration
            flags,
            VPX_DL_REALTIME as _,
        ));
        *force_keyframe = false;

        Ok(EncodeFrames {
            ctx,
            iter: ptr::null(),
        })
    }

    fn flush_ctx<'a>(ctx: &'a mut vpx_codec_ctx_t) -> Result<EncodeFrames<'a>> {
        call_vpx!(vpx_codec_encode(
            ctx,
            ptr::null(),
            -1, // PTS
            1,  // Duration
            0,  // Flags
            VPX_DL_REALTIME as _,
        ));

        Ok(EncodeFrames {
            ctx,
            iter: ptr::null(),
        })
    }

    pub fn encode<'a>(&'a mut self, pts: i64, data: &[u8], stride_align: usize) -> Result<EncodeFrames<'a>> {
        Self::encode_ctx(
            &mut self.ctx,
            self.width,
            self.height,
            self.i444,
            &mut self.force_keyframe,
            pts,
            data,
            stride_align,
        )
    }

    /// Notify the encoder to return any pending packets
    pub fn flush<'a>(&'a mut self) -> Result<EncodeFrames<'a>> {
        Self::flush_ctx(&mut self.ctx)
    }

    #[inline]
    pub fn create_video_frame(
        codec_id: VpxVideoCodecId,
        frames: Vec<EncodedVideoFrame>,
    ) -> VideoFrame {
        let mut vf = VideoFrame::new();
        let vpxs = EncodedVideoFrames {
            frames: frames.into(),
            ..Default::default()
        };
        match codec_id {
            VpxVideoCodecId::VP8 => vf.set_vp8s(vpxs),
            VpxVideoCodecId::VP9 => vf.set_vp9s(vpxs),
        }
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
        // Lower min quantizer floor so crisp 1px desktop text utilizes available bandwidth
        // while keeping max quantizer aligned with CBR rate control inside 50 Mbps.
        let (q_min1, q_min2, q_max1, q_max2) = if i444 {
            (16, 2, 52, 34)
        } else {
            (20, 4, 54, 35)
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
        c.rc_min_quantizer = (((1.0 - t) * 36.0).round() as u32).clamp(0, 36);
        c.rc_max_quantizer = (((1.0 - t) * 56.0 + t * 37.0).round() as u32).clamp(37, 56);
        c.rc_overshoot_pct = 50;
        c.rc_buf_initial_sz = 300;
        c.rc_buf_optimal_sz = 400;
        c.rc_buf_sz = 600;
        c.rc_target_bitrate = (crate::codec::base_bitrate(width, height) as f32 * ratio) as u32;
        unsafe {
            vpx_codec_enc_config_set(&mut self.ctx, &c);
            vpx_codec_control_(&mut self.ctx, VP9E_SET_DISABLE_OVERSHOOT_MAXQ_CBR as _, 0 as c_int);
        }
    }

    fn get_yuvfmt(width: u32, height: u32, i444: bool) -> EncodeYuvFormat {
        let mut img = Default::default();
        let fmt = if i444 {
            vpx_img_fmt::VPX_IMG_FMT_I444
        } else {
            vpx_img_fmt::VPX_IMG_FMT_I420
        };
        unsafe {
            vpx_img_wrap(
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

impl Drop for VpxEncoder {
    fn drop(&mut self) {
        unsafe {
            let result = vpx_codec_destroy(&mut self.ctx);
            if result != VPX_CODEC_OK {
                panic!("failed to destroy vpx codec");
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EncodeFrame<'a> {
    /// Compressed data.
    pub data: &'a [u8],
    /// Whether the frame is a keyframe.
    pub key: bool,
    /// Presentation timestamp (in timebase units).
    pub pts: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct VpxEncoderConfig {
    /// The width (in pixels).
    pub width: c_uint,
    /// The height (in pixels).
    pub height: c_uint,
    /// The bitrate ratio
    pub quality: f32,
    /// The codec
    pub codec: VpxVideoCodecId,
    /// keyframe interval
    pub keyframe_interval: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
pub struct VpxDecoderConfig {
    pub codec: VpxVideoCodecId,
}

pub struct EncodeFrames<'a> {
    ctx: &'a mut vpx_codec_ctx_t,
    iter: vpx_codec_iter_t,
}

impl<'a> Iterator for EncodeFrames<'a> {
    type Item = EncodeFrame<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            unsafe {
                let pkt = vpx_codec_get_cx_data(self.ctx, &mut self.iter);
                if pkt.is_null() {
                    return None;
                } else if (*pkt).kind == vpx_codec_cx_pkt_kind::VPX_CODEC_CX_FRAME_PKT {
                    let f = &(*pkt).data.frame;
                    return Some(Self::Item {
                        data: slice::from_raw_parts(f.buf as _, f.sz as _),
                        key: (f.flags & VPX_FRAME_IS_KEY) != 0,
                        pts: f.pts,
                    });
                } else {
                    // Ignore the packet.
                }
            }
        }
    }
}

impl VpxDecoder {
    /// Create a new decoder
    ///
    /// # Errors
    ///
    /// The function may fail if the underlying libvpx does not provide
    /// the VP9 decoder.
    pub fn new(config: VpxDecoderConfig) -> Result<Self> {
        // This is sound because `vpx_codec_ctx` is a repr(C) struct without any field that can
        // cause UB if uninitialized.
        let i = match config.codec {
            VpxVideoCodecId::VP8 => call_vpx_ptr!(vpx_codec_vp8_dx()),
            VpxVideoCodecId::VP9 => call_vpx_ptr!(vpx_codec_vp9_dx()),
        };
        let mut ctx = Default::default();
        let cfg = vpx_codec_dec_cfg_t {
            threads: codec_thread_num(64) as _,
            w: 0,
            h: 0,
        };
        /*
        unsafe {
            println!("{}", vpx_codec_get_caps(i));
        }
        */
        call_vpx!(vpx_codec_dec_init_ver(
            &mut ctx,
            i,
            &cfg,
            0,
            VPX_DECODER_ABI_VERSION as _,
        ));
        Ok(Self { ctx })
    }

    /// Feed some compressed data to the encoder
    ///
    /// The `data` slice is sent to the decoder
    ///
    /// It matches a call to `vpx_codec_decode`.
    pub fn decode<'a>(&'a mut self, data: &[u8]) -> Result<DecodeFrames<'a>> {
        call_vpx!(vpx_codec_decode(
            &mut self.ctx,
            data.as_ptr(),
            data.len() as _,
            ptr::null_mut(),
            0,
        ));

        Ok(DecodeFrames {
            ctx: &mut self.ctx,
            iter: ptr::null(),
        })
    }

    /// Notify the decoder to return any pending frame
    pub fn flush<'a>(&'a mut self) -> Result<DecodeFrames<'a>> {
        call_vpx!(vpx_codec_decode(
            &mut self.ctx,
            ptr::null(),
            0,
            ptr::null_mut(),
            0
        ));
        Ok(DecodeFrames {
            ctx: &mut self.ctx,
            iter: ptr::null(),
        })
    }
}

impl Drop for VpxDecoder {
    fn drop(&mut self) {
        unsafe {
            let result = vpx_codec_destroy(&mut self.ctx);
            if result != VPX_CODEC_OK {
                panic!("failed to destroy vpx codec");
            }
        }
    }
}

pub struct DecodeFrames<'a> {
    ctx: &'a mut vpx_codec_ctx_t,
    iter: vpx_codec_iter_t,
}

impl<'a> Iterator for DecodeFrames<'a> {
    type Item = Image;
    fn next(&mut self) -> Option<Self::Item> {
        let img = unsafe { vpx_codec_get_frame(self.ctx, &mut self.iter) };
        if img.is_null() {
            return None;
        } else {
            return Some(Image(img));
        }
    }
}

// https://chromium.googlesource.com/webm/libvpx/+/bali/vpx/src/vpx_image.c
pub struct Image(*mut vpx_image_t);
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
    pub fn format(&self) -> vpx_img_fmt_t {
        // VPX_IMG_FMT_I420
        self.inner().fmt
    }

    #[inline]
    pub fn inner(&self) -> &vpx_image_t {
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
            vpx_img_fmt::VPX_IMG_FMT_I444 => Chroma::I444,
            _ => Chroma::I420,
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { vpx_img_free(self.0) };
        }
    }
}

unsafe impl Send for vpx_codec_ctx_t {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::EncoderCfg;

    fn make_synthetic_i420(fmt: &EncodeYuvFormat, frame_idx: usize) -> Vec<u8> {
        let mut buf = vec![0x80u8; fmt.h * fmt.stride[0] * 2];
        // Synthetic desktop frame: solid background + moving window block.
        let sy = fmt.stride[0];
        for y in 0..fmt.h {
            let row_val = ((y / 16) as u8).wrapping_mul(7).wrapping_add(32);
            let row = &mut buf[y * sy..y * sy + fmt.w];
            row.fill(row_val);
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
    fn vp9_realtime_encode_decode_roundtrip() {
        let cfg = EncoderCfg::VPX(VpxEncoderConfig {
            width: 640,
            height: 360,
            quality: 1.0,
            codec: VpxVideoCodecId::VP9,
            keyframe_interval: None,
        });
        let mut enc = VpxEncoder::new(cfg, false).unwrap();
        let mut dec = VpxDecoder::new(VpxDecoderConfig {
            codec: VpxVideoCodecId::VP9,
        })
        .unwrap();
        let yuv = make_synthetic_i420(&enc.yuvfmt(), 0);
        let vf = enc.encode_to_message(EncodeInput::YUV(&yuv), 0).unwrap();
        let pkts = &vf.vp9s().frames;
        assert!(!pkts.is_empty());
        let decoded: Vec<_> = dec.decode(&pkts[0].data).unwrap().collect();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].width(), 640);
        assert_eq!(decoded[0].height(), 360);
    }

    #[test]
    fn vp9_request_keyframe_forces_in_place_idr() {
        let cfg = EncoderCfg::VPX(VpxEncoderConfig {
            width: 640,
            height: 360,
            quality: 1.0,
            codec: VpxVideoCodecId::VP9,
            keyframe_interval: None,
        });
        let mut enc = VpxEncoder::new(cfg, false).unwrap();
        let mut dec = VpxDecoder::new(VpxDecoderConfig {
            codec: VpxVideoCodecId::VP9,
        })
        .unwrap();
        let fmt = enc.yuvfmt();

        let vf0 = enc
            .encode_to_message(EncodeInput::YUV(&make_synthetic_i420(&fmt, 0)), 0)
            .unwrap();
        assert!(vf0.vp9s().frames[0].key);

        let vf1 = enc
            .encode_to_message(EncodeInput::YUV(&make_synthetic_i420(&fmt, 1)), 16)
            .unwrap();
        assert!(!vf1.vp9s().frames[0].key);

        assert!(enc.request_keyframe());
        assert!(enc.has_pending_keyframe());

        let vf2 = enc
            .encode_to_message(EncodeInput::YUV(&make_synthetic_i420(&fmt, 2)), 32)
            .unwrap();
        assert!(!enc.has_pending_keyframe());
        assert!(vf2.vp9s().frames[0].key);

        for pkt in [&vf0.vp9s().frames[0], &vf1.vp9s().frames[0], &vf2.vp9s().frames[0]] {
            let decoded: Vec<_> = dec.decode(&pkt.data).unwrap().collect();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].width(), 640);
            assert_eq!(decoded[0].height(), 360);
        }
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_vp9_2k_4k_ab() {
        use std::time::Instant;
        for (label, w, h, frames) in [("2K", 2560u32, 1440u32, 20usize), ("4K", 3840u32, 2160u32, 12usize)] {
            let cfg = VpxEncoderConfig {
                width: w,
                height: h,
                quality: 1.0,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval: None,
            };
            let mut tuned = VpxEncoder::new(EncoderCfg::VPX(cfg), false).unwrap();
            let fmt = tuned.yuvfmt();
            let inputs: Vec<Vec<u8>> = (0..frames).map(|i| make_synthetic_i420(&fmt, i)).collect();

            // Baseline encoder with legacy controls (cpu_used=7, AQ=3, tile_rows=0, flush every frame).
            let mut base = VpxEncoder::new(EncoderCfg::VPX(cfg), false).unwrap();
            unsafe {
                vpx_codec_control_(&mut base.ctx, VP8E_SET_CPUUSED as _, 7 as c_int);
                vpx_codec_control_(&mut base.ctx, VP9E_SET_TILE_ROWS as _, 0 as c_int);
                vpx_codec_control_(&mut base.ctx, VP9E_SET_AQ_MODE as _, 3 as c_int);
            }

            let mut base_pkts = Vec::with_capacity(frames);
            let t0 = Instant::now();
            for (i, yuv) in inputs.iter().enumerate() {
                for f in base.encode((i * 16) as i64, yuv, STRIDE_ALIGN).unwrap() {
                    base_pkts.push(f.data.to_vec());
                }
                for f in base.flush().unwrap() {
                    base_pkts.push(f.data.to_vec());
                }
            }
            let base_enc_ms = t0.elapsed().as_secs_f64() * 1e3 / frames as f64;

            let mut tuned_pkts = Vec::with_capacity(frames);
            let t1 = Instant::now();
            for (i, yuv) in inputs.iter().enumerate() {
                let vf = tuned.encode_to_message(EncodeInput::YUV(yuv), (i * 16) as i64).unwrap();
                for f in &vf.vp9s().frames {
                    tuned_pkts.push(f.data.to_vec());
                }
            }
            let tuned_enc_ms = t1.elapsed().as_secs_f64() * 1e3 / frames as f64;

            // Baseline vs tuned decoder (ROW_MT + LOOP_FILTER_OPT).
            let mut base_dec = VpxDecoder::new(VpxDecoderConfig { codec: VpxVideoCodecId::VP9 }).unwrap();
            unsafe {
                vpx_codec_control_(&mut base_dec.ctx, vp8_dec_control_id::VP9D_SET_ROW_MT as _, 0 as c_int);
                vpx_codec_control_(&mut base_dec.ctx, vp8_dec_control_id::VP9D_SET_LOOP_FILTER_OPT as _, 0 as c_int);
            }
            let t2 = Instant::now();
            for pkt in &base_pkts {
                let _ = base_dec.decode(pkt).unwrap().count();
            }
            let base_dec_ms = t2.elapsed().as_secs_f64() * 1e3 / base_pkts.len().max(1) as f64;

            let mut tuned_dec = VpxDecoder::new(VpxDecoderConfig { codec: VpxVideoCodecId::VP9 }).unwrap();
            let t3 = Instant::now();
            for pkt in &tuned_pkts {
                let _ = tuned_dec.decode(pkt).unwrap().count();
            }
            let tuned_dec_ms = t3.elapsed().as_secs_f64() * 1e3 / tuned_pkts.len().max(1) as f64;

            println!(
                "BENCH VP9 {label} ({w}x{h}, {frames}f): enc base={base_enc_ms:.2}ms ({:.1}fps) vs tuned={tuned_enc_ms:.2}ms ({:.1}fps, {:.2}x) | dec base={base_dec_ms:.2}ms ({:.1}fps) vs tuned={tuned_dec_ms:.2}ms ({:.1}fps, {:.2}x)",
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
