use hbb_common::{anyhow::Error, bail, log, ResultType};
use ndk::media::media_codec::{MediaCodec, MediaCodecDirection, MediaFormat};
use std::ops::Deref;
use std::{
    io::Write,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use crate::ImageFormat;
use crate::{
    codec::{EncoderApi, EncoderCfg},
    CodecFormat, I420ToABGR, I420ToARGB, ImageRgb,
};

/// MediaCodec low-latency timeouts and realtime operating rate hints.
const DEQUEUE_INPUT_TIMEOUT: Duration = Duration::from_millis(5);
const DEQUEUE_OUTPUT_TIMEOUT: Duration = Duration::from_millis(16);
const REALTIME_OPERATING_RATE_FPS: i32 = 120;

/// MediaCodec mime type name
const H264_MIME_TYPE: &str = "video/avc";
const H265_MIME_TYPE: &str = "video/hevc";
// const VP8_MIME_TYPE: &str = "video/x-vnd.on2.vp8";
// const VP9_MIME_TYPE: &str = "video/x-vnd.on2.vp9";

// TODO MediaCodecEncoder

pub static H264_DECODER_SUPPORT: AtomicBool = AtomicBool::new(false);
pub static H265_DECODER_SUPPORT: AtomicBool = AtomicBool::new(false);

pub struct MediaCodecDecoder {
    decoder: MediaCodec,
    name: String,
}

impl Deref for MediaCodecDecoder {
    type Target = MediaCodec;

    fn deref(&self) -> &Self::Target {
        &self.decoder
    }
}

impl MediaCodecDecoder {
    pub fn new(format: CodecFormat) -> Option<MediaCodecDecoder> {
        match format {
            CodecFormat::H264 => create_media_codec(H264_MIME_TYPE, MediaCodecDirection::Decoder),
            CodecFormat::H265 => create_media_codec(H265_MIME_TYPE, MediaCodecDirection::Decoder),
            _ => {
                log::error!("Unsupported codec format: {}", format);
                None
            }
        }
    }

    // rgb [in/out] fmt and stride must be set in ImageRgb
    pub fn decode(&mut self, data: &[u8], rgb: &mut ImageRgb) -> ResultType<bool> {
        match self.dequeue_input_buffer(DEQUEUE_INPUT_TIMEOUT)? {
            Some(mut input_buffer) => {
                let mut buf = input_buffer.buffer_mut();
                if data.len() > buf.len() {
                    log::error!("Failed to decode, the input data size is bigger than input buf");
                    bail!("The input data size is bigger than input buf");
                }
                buf.write_all(&data)?;
                self.queue_input_buffer(input_buffer, 0, data.len(), 0, 0)?;
            }
            None => {
                log::debug!("Failed to dequeue_input_buffer: No available input_buffer");
            }
        };

        return match self.dequeue_output_buffer(DEQUEUE_OUTPUT_TIMEOUT)? {
            Some(output_buffer) => {
                let res_format = self.output_format();
                let w = res_format
                    .i32("width")
                    .ok_or(Error::msg("Failed to dequeue_output_buffer, width is None"))?
                    as usize;
                let h = res_format.i32("height").ok_or(Error::msg(
                    "Failed to dequeue_output_buffer, height is None",
                ))? as usize;
                let stride = res_format.i32("stride").ok_or(Error::msg(
                    "Failed to dequeue_output_buffer, stride is None",
                ))?;
                let slice_height = res_format
                    .i32("slice-height")
                    .filter(|&sh| sh >= h as i32)
                    .unwrap_or(h as i32) as usize;
                let buf = output_buffer.buffer();
                let bps = 4usize;
                let stride_usize = stride.max(w as i32) as usize;
                let uv_stride = stride / 2;
                let y_plane_bytes = stride_usize.saturating_mul(slice_height);
                let uv_plane_bytes = (stride_usize / 2).saturating_mul((slice_height + 1) / 2);
                let (u, v) = if y_plane_bytes + uv_plane_bytes * 2 <= buf.len() {
                    (y_plane_bytes, y_plane_bytes + uv_plane_bytes)
                } else {
                    (buf.len() * 2 / 3, buf.len() * 5 / 6)
                };
                rgb.w = w;
                rgb.h = h;
                let dst_stride = rgb.stride().max(w * bps);
                rgb.raw.resize(h * dst_stride, 0);
                let y_ptr = crate::convert::SendConstPtr(buf.as_ptr());
                let u_ptr = crate::convert::SendConstPtr(buf[u..].as_ptr());
                let v_ptr = crate::convert::SendConstPtr(buf[v..].as_ptr());
                let dst_ptr = crate::convert::SendMutPtr(rgb.raw.as_mut_ptr());
                let conv: unsafe extern "C" fn(
                    *const u8,
                    i32,
                    *const u8,
                    i32,
                    *const u8,
                    i32,
                    *mut u8,
                    i32,
                    i32,
                    i32,
                ) -> i32 = match rgb.fmt() {
                    ImageFormat::ARGB => I420ToARGB,
                    ImageFormat::ABGR => I420ToABGR,
                    _ => {
                        let _ = self.release_output_buffer(output_buffer, false);
                        bail!("Unsupported image format");
                    }
                };
                let conv_res = crate::convert::run_parallel_bands(w, h, |y0, band_h| unsafe {
                    let uv_y0 = y0 >> 1;
                    conv(
                        y_ptr.0.offset((y0 as isize) * (stride as isize)),
                        stride,
                        u_ptr.0.offset((uv_y0 as isize) * (uv_stride as isize)),
                        uv_stride,
                        v_ptr.0.offset((uv_y0 as isize) * (uv_stride as isize)),
                        uv_stride,
                        dst_ptr.0.add(y0 * dst_stride),
                        dst_stride as _,
                        w as _,
                        band_h as _,
                    )
                });
                self.release_output_buffer(output_buffer, false)?;
                conv_res?;
                Ok(true)
            }
            None => {
                log::debug!("Failed to dequeue_output: No available dequeue_output");
                Ok(false)
            }
        };
    }
}

fn configure_decoder_format(name: &str, low_latency_hints: bool) -> MediaFormat {
    let media_format = MediaFormat::new();
    media_format.set_str("mime", name);
    media_format.set_i32("width", 0);
    media_format.set_i32("height", 0);
    media_format.set_i32("color-format", 19); // COLOR_FormatYUV420Planar
    if low_latency_hints {
        // Android realtime priority (0 = realtime), API 30+ low-latency flag,
        // and high-FPS operating-rate hint (keeps mobile VPU out of 30fps power-save).
        media_format.set_i32("priority", 0);
        media_format.set_i32("low-latency", 1);
        media_format.set_i32("operating-rate", REALTIME_OPERATING_RATE_FPS);
    }
    media_format
}

fn create_media_codec(name: &str, direction: MediaCodecDirection) -> Option<MediaCodecDecoder> {
    let codec = MediaCodec::from_decoder_type(name)?;
    let media_format = configure_decoder_format(name, true);
    if let Err(e) = codec.configure(&media_format, None, direction) {
        log::warn!(
            "Low-latency MediaCodec configure failed ({:?}), retrying base format",
            e
        );
        let fallback_format = configure_decoder_format(name, false);
        if let Err(e2) = codec.configure(&fallback_format, None, direction) {
            log::error!("Failed to init decoder: {:?}", e2);
            return None;
        }
    }
    log::debug!("MediaCodec decoder configured: {:?}", name);
    if let Err(e) = codec.start() {
        log::error!("Failed to start decoder: {:?}", e);
        return None;
    }
    log::debug!("Init decoder succeeded!: {:?}", name);
    Some(MediaCodecDecoder {
        decoder: codec,
        name: name.to_owned(),
    })
}

pub fn check_mediacodec() {
    std::thread::spawn(move || {
        // check decoders
        let decoders = MediaCodecDecoder::new_decoders();
        H264_DECODER_SUPPORT.swap(decoders.h264.is_some(), Ordering::SeqCst);
        H265_DECODER_SUPPORT.swap(decoders.h265.is_some(), Ordering::SeqCst);
        decoders.h264.map(|d| d.stop());
        decoders.h265.map(|d| d.stop());
        // TODO encoders
    });
}
