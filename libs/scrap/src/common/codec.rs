use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex},
    time::Instant,
};

#[cfg(feature = "hwcodec")]
use crate::hwcodec::*;
#[cfg(feature = "mediacodec")]
use crate::mediacodec::{MediaCodecDecoder, H264_DECODER_SUPPORT, H265_DECODER_SUPPORT};
#[cfg(feature = "vram")]
use crate::vram::*;
use crate::{
    aom::{self, AomDecoder, AomEncoder, AomEncoderConfig},
    common::GoogleImage,
    vpxcodec::{self, VpxDecoder, VpxDecoderConfig, VpxEncoder, VpxEncoderConfig, VpxVideoCodecId},
    CodecFormat, EncodeInput, EncodeYuvFormat, ImageRgb, ImageTexture,
};

use base::message_proto::{
    supported_decoding::PreferCodec, video_frame, Chroma, CodecAbility, EncodedVideoFrames,
    SupportedDecoding, SupportedEncoding, VideoFrame,
};
#[cfg(any(
    feature = "hwcodec",
    feature = "mediacodec",
    feature = "vram",
    target_os = "windows"
))]
use hbb_common::config::option2bool;
use hbb_common::{
    anyhow::anyhow,
    bail,
    bytes::{Bytes, BytesMut},
    config::{Config, PeerConfig, UserDefaultConfig},
    lazy_static, log,
    sysinfo::System,
    ResultType,
};

lazy_static::lazy_static! {
    static ref PEER_DECODINGS: Arc<Mutex<HashMap<i32, SupportedDecoding>>> = Default::default();
    static ref ENCODE_CODEC_FORMAT: Arc<Mutex<CodecFormat>> = Arc::new(Mutex::new(CodecFormat::VP9));
    static ref THREAD_LOG_TIME: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    static ref USABLE_ENCODING: Arc<Mutex<Option<SupportedEncoding>>> = Arc::new(Mutex::new(None));
}

pub const ENCODE_NEED_SWITCH: &'static str = "ENCODE_NEED_SWITCH";

pub const DEFAULT_ENCODED_FRAME_MAX_SLOT_SIZE: usize = 2 * 1024 * 1024;
const ENCODED_FRAME_POOL_SLOTS: usize = 8;
const ENCODED_FRAME_MIN_SLOT_SIZE: usize = 16 * 1024;

struct FramePoolSlot {
    buf: BytesMut,
    backing_cap: usize,
}

/// Fixed-size reusable buffer pool for encoded video packets.
///
/// Each slot holds a `BytesMut` backing buffer whose slices are returned as
/// reference-counted `Bytes` via `split().freeze()`. Once a consumer drops the
/// packet, `try_reclaim` rewinds that slot in O(1) with zero heap allocation
/// and preserves L1/L2 cache locality.
pub struct EncodedFrameSlab {
    slots: [FramePoolSlot; ENCODED_FRAME_POOL_SLOTS],
    min_slot_size: usize,
    max_slot_size: usize,
}

impl Default for EncodedFrameSlab {
    fn default() -> Self {
        Self::new(DEFAULT_ENCODED_FRAME_MAX_SLOT_SIZE)
    }
}

impl EncodedFrameSlab {
    pub fn new(max_slot_size: usize) -> Self {
        let max_slot_size = max_slot_size.max(1);
        let min_slot_size = ENCODED_FRAME_MIN_SLOT_SIZE.min(max_slot_size);
        Self {
            slots: std::array::from_fn(|_| FramePoolSlot {
                buf: BytesMut::new(),
                backing_cap: 0,
            }),
            min_slot_size,
            max_slot_size,
        }
    }

    #[inline]
    pub fn copy_slice(&mut self, src: &[u8]) -> Bytes {
        if src.is_empty() {
            return Bytes::new();
        }
        if src.len() > self.max_slot_size {
            return Bytes::copy_from_slice(src);
        }
        let mut empty_idx: Option<usize> = None;
        let mut growable_idx: Option<usize> = None;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.backing_cap == 0 {
                if empty_idx.is_none() {
                    empty_idx = Some(idx);
                }
                continue;
            }
            if slot.buf.try_reclaim(slot.backing_cap) {
                if slot.backing_cap >= src.len() {
                    slot.buf.extend_from_slice(src);
                    return slot.buf.split().freeze();
                }
                if growable_idx.is_none() {
                    growable_idx = Some(idx);
                }
            }
        }
        if let Some(idx) = growable_idx.or(empty_idx) {
            let alloc_cap = src
                .len()
                .next_power_of_two()
                .clamp(self.min_slot_size, self.max_slot_size);
            let slot = &mut self.slots[idx];
            slot.buf = BytesMut::with_capacity(alloc_cap);
            slot.backing_cap = slot.buf.capacity();
            slot.buf.extend_from_slice(src);
            return slot.buf.split().freeze();
        }
        Bytes::copy_from_slice(src)
    }
}

#[derive(Debug, Clone)]
pub enum EncoderCfg {
    VPX(VpxEncoderConfig),
    AOM(AomEncoderConfig),
    #[cfg(feature = "hwcodec")]
    HWRAM(HwRamEncoderConfig),
    #[cfg(feature = "vram")]
    VRAM(VRamEncoderConfig),
}

pub trait EncoderApi {
    fn new(cfg: EncoderCfg, i444: bool) -> ResultType<Self>
    where
        Self: Sized;

    fn encode_to_message(&mut self, frame: EncodeInput, ms: i64) -> ResultType<VideoFrame>;

    fn yuvfmt(&self) -> EncodeYuvFormat;

    #[cfg(feature = "vram")]
    fn input_texture(&self) -> bool;

    fn set_quality(&mut self, ratio: f32) -> ResultType<()>;

    fn bitrate(&self) -> u32;

    fn support_changing_quality(&self) -> bool;

    fn latency_free(&self) -> bool;

    fn is_hardware(&self) -> bool;

    fn disable(&self);

    /// Request an in-place keyframe on the next encoded frame without recreating
    /// the encoder or capturer. Returns `true` if supported by this encoder.
    fn request_keyframe(&mut self) -> bool {
        false
    }

    /// Returns `true` if an in-place keyframe request is still queued for the next frame.
    fn has_pending_keyframe(&self) -> bool {
        false
    }
}

pub struct Encoder {
    pub codec: Box<dyn EncoderApi>,
}

impl Deref for Encoder {
    type Target = Box<dyn EncoderApi>;

    fn deref(&self) -> &Self::Target {
        &self.codec
    }
}

impl DerefMut for Encoder {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.codec
    }
}

pub struct Decoder {
    vp8: Option<VpxDecoder>,
    vp9: Option<VpxDecoder>,
    av1: Option<AomDecoder>,
    #[cfg(feature = "hwcodec")]
    h264_ram: Option<HwRamDecoder>,
    #[cfg(feature = "hwcodec")]
    h265_ram: Option<HwRamDecoder>,
    #[cfg(feature = "vram")]
    h264_vram: Option<VRamDecoder>,
    #[cfg(feature = "vram")]
    h265_vram: Option<VRamDecoder>,
    #[cfg(feature = "mediacodec")]
    h264_media_codec: MediaCodecDecoder,
    #[cfg(feature = "mediacodec")]
    h265_media_codec: MediaCodecDecoder,
    format: CodecFormat,
    valid: bool,
    #[cfg(feature = "hwcodec")]
    i420: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum EncodingUpdate {
    Update(i32, SupportedDecoding),
    Remove(i32),
    NewOnlyVP9(i32),
    Check,
}

impl Encoder {
    pub fn new(config: EncoderCfg, i444: bool) -> ResultType<Encoder> {
        log::info!("new encoder: {config:?}, i444: {i444}");
        match config {
            EncoderCfg::VPX(_) => Ok(Encoder {
                codec: Box::new(VpxEncoder::new(config, i444)?),
            }),
            EncoderCfg::AOM(_) => Ok(Encoder {
                codec: Box::new(AomEncoder::new(config, i444)?),
            }),

            #[cfg(feature = "hwcodec")]
            EncoderCfg::HWRAM(_) => match HwRamEncoder::new(config, i444) {
                Ok(hw) => Ok(Encoder {
                    codec: Box::new(hw),
                }),
                Err(e) => {
                    log::error!("new hw encoder failed: {e:?}, clear config");
                    HwCodecConfig::clear(false, true);
                    *ENCODE_CODEC_FORMAT.lock().unwrap() = CodecFormat::VP9;
                    Err(e)
                }
            },
            #[cfg(feature = "vram")]
            EncoderCfg::VRAM(_) => match VRamEncoder::new(config, i444) {
                Ok(tex) => Ok(Encoder {
                    codec: Box::new(tex),
                }),
                Err(e) => {
                    log::error!("new vram encoder failed: {e:?}, clear config");
                    HwCodecConfig::clear(true, true);
                    *ENCODE_CODEC_FORMAT.lock().unwrap() = CodecFormat::VP9;
                    Err(e)
                }
            },
        }
    }

    pub fn update(update: EncodingUpdate) {
        log::info!("update:{:?}", update);
        let mut decodings = PEER_DECODINGS.lock().unwrap();
        match update {
            EncodingUpdate::Update(id, decoding) => {
                decodings.insert(id, decoding);
            }
            EncodingUpdate::Remove(id) => {
                decodings.remove(&id);
            }
            EncodingUpdate::NewOnlyVP9(id) => {
                decodings.insert(
                    id,
                    SupportedDecoding {
                        ability_vp9: 1,
                        ..Default::default()
                    },
                );
            }
            EncodingUpdate::Check => {}
        }

        let vp8_useable = decodings.len() > 0 && decodings.iter().all(|(_, s)| s.ability_vp8 > 0);
        let av1_useable = decodings.len() > 0
            && decodings.iter().all(|(_, s)| s.ability_av1 > 0)
            && !disable_av1();
        let _all_support_h264_decoding =
            decodings.len() > 0 && decodings.iter().all(|(_, s)| s.ability_h264 > 0);
        let _all_support_h265_decoding =
            decodings.len() > 0 && decodings.iter().all(|(_, s)| s.ability_h265 > 0);
        #[allow(unused_mut)]
        let mut h264vram_encoding = false;
        #[allow(unused_mut)]
        let mut h265vram_encoding = false;
        #[cfg(feature = "vram")]
        if enable_vram_option(true) {
            if _all_support_h264_decoding {
                if VRamEncoder::available(CodecFormat::H264).len() > 0 {
                    h264vram_encoding = true;
                }
            }
            if _all_support_h265_decoding {
                if VRamEncoder::available(CodecFormat::H265).len() > 0 {
                    h265vram_encoding = true;
                }
            }
        }
        #[allow(unused_mut)]
        let mut h264hw_encoding: Option<String> = None;
        #[allow(unused_mut)]
        let mut h265hw_encoding: Option<String> = None;
        #[cfg(feature = "hwcodec")]
        if enable_hwcodec_option() {
            if _all_support_h264_decoding {
                h264hw_encoding =
                    HwRamEncoder::try_get(CodecFormat::H264).map_or(None, |c| Some(c.name));
            }
            if _all_support_h265_decoding {
                h265hw_encoding =
                    HwRamEncoder::try_get(CodecFormat::H265).map_or(None, |c| Some(c.name));
            }
        }
        let h264_useable =
            _all_support_h264_decoding && (h264vram_encoding || h264hw_encoding.is_some());
        let h265_useable =
            _all_support_h265_decoding && (h265vram_encoding || h265hw_encoding.is_some());
        let mut format = ENCODE_CODEC_FORMAT.lock().unwrap();
        let preferences: Vec<_> = decodings
            .iter()
            .filter(|(_, s)| {
                s.prefer == PreferCodec::VP9.into()
                    || s.prefer == PreferCodec::VP8.into() && vp8_useable
                    || s.prefer == PreferCodec::AV1.into() && av1_useable
                    || s.prefer == PreferCodec::H264.into() && h264_useable
                    || s.prefer == PreferCodec::H265.into() && h265_useable
            })
            .map(|(_, s)| s.prefer)
            .collect();
        let all_prefer_i444 = !decodings.is_empty()
            && decodings
                .iter()
                .all(|(_, s)| s.prefer_chroma == Chroma::I444.into());
        let i444_vp9_useable = !decodings.is_empty() && decodings.iter().all(|(_, s)| s.i444.vp9);
        let i444_av1_useable =
            av1_useable && !decodings.is_empty() && decodings.iter().all(|(_, s)| s.i444.av1);
        *USABLE_ENCODING.lock().unwrap() = Some(SupportedEncoding {
            vp8: vp8_useable,
            av1: av1_useable,
            h264: h264_useable,
            h265: h265_useable,
            i444: Some(CodecAbility {
                vp9: i444_vp9_useable,
                av1: i444_av1_useable,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        });
        // find the most frequent preference
        let mut counts = Vec::new();
        for pref in &preferences {
            match counts.iter_mut().find(|(p, _)| p == pref) {
                Some((_, count)) => *count += 1,
                None => counts.push((pref.clone(), 1)),
            }
        }
        let max_count = counts.iter().map(|(_, count)| *count).max().unwrap_or(0);
        let (most_frequent, _) = counts
            .into_iter()
            .find(|(_, count)| *count == max_count)
            .unwrap_or((PreferCodec::Auto.into(), 0));
        let preference = most_frequent.enum_value_or(PreferCodec::Auto);

        let av1_test = Config::get_option(base::config::keys::OPTION_AV1_TEST) != "N";
        let low_memory_vp8 = if vp8_useable && !h264_useable && !h265_useable && !all_prefer_i444 {
            let mut system = System::new();
            system.refresh_memory();
            system.total_memory() <= 4 * 1024 * 1024 * 1024
        } else {
            false
        };

        *format = select_negotiated_codec(
            preference,
            all_prefer_i444,
            vp8_useable,
            av1_useable,
            av1_test,
            h264_useable,
            h265_useable,
            h264vram_encoding || h264hw_encoding.is_some(),
            h265vram_encoding || h265hw_encoding.is_some(),
            i444_vp9_useable,
            i444_av1_useable,
            low_memory_vp8,
        );
        if decodings.len() > 0 {
            log::info!(
                "usable: vp8={vp8_useable}, av1={av1_useable}, h264={h264_useable}, h265={h265_useable}, i444_vp9={i444_vp9_useable}, i444_av1={i444_av1_useable}",
            );
            log::info!(
                "connection count: {}, used preference: {:?}, prefer_i444: {}, encoder: {:?}",
                decodings.len(),
                preference,
                all_prefer_i444,
                *format
            )
        }
    }

    #[inline]
    pub fn negotiated_codec() -> CodecFormat {
        ENCODE_CODEC_FORMAT.lock().unwrap().clone()
    }

    pub fn supported_encoding() -> SupportedEncoding {
        #[allow(unused_mut)]
        let mut encoding = SupportedEncoding {
            vp8: true,
            av1: !disable_av1(),
            i444: Some(CodecAbility {
                vp9: true,
                av1: true,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        #[cfg(feature = "hwcodec")]
        if enable_hwcodec_option() {
            encoding.h264 |= HwRamEncoder::try_get(CodecFormat::H264).is_some();
            encoding.h265 |= HwRamEncoder::try_get(CodecFormat::H265).is_some();
        }
        #[cfg(feature = "vram")]
        if enable_vram_option(true) {
            encoding.h264 |= VRamEncoder::available(CodecFormat::H264).len() > 0;
            encoding.h265 |= VRamEncoder::available(CodecFormat::H265).len() > 0;
        }
        encoding
    }

    pub fn usable_encoding() -> Option<SupportedEncoding> {
        USABLE_ENCODING.lock().unwrap().clone()
    }

    pub fn set_fallback(config: &EncoderCfg) {
        let format = match config {
            EncoderCfg::VPX(vpx) => match vpx.codec {
                VpxVideoCodecId::VP8 => CodecFormat::VP8,
                VpxVideoCodecId::VP9 => CodecFormat::VP9,
            },
            EncoderCfg::AOM(_) => CodecFormat::AV1,
            #[cfg(feature = "hwcodec")]
            EncoderCfg::HWRAM(hw) => {
                let name = hw.name.to_lowercase();
                if name.contains("vp8") {
                    CodecFormat::VP8
                } else if name.contains("vp9") {
                    CodecFormat::VP9
                } else if name.contains("av1") {
                    CodecFormat::AV1
                } else if name.contains("h264") {
                    CodecFormat::H264
                } else {
                    CodecFormat::H265
                }
            }
            #[cfg(feature = "vram")]
            EncoderCfg::VRAM(vram) => match vram.feature.data_format {
                hwcodec::common::DataFormat::H264 => CodecFormat::H264,
                hwcodec::common::DataFormat::H265 => CodecFormat::H265,
                _ => {
                    log::error!(
                        "should not reach here, vram not support {:?}",
                        vram.feature.data_format
                    );
                    return;
                }
            },
        };
        let current = ENCODE_CODEC_FORMAT.lock().unwrap().clone();
        if current != format {
            log::info!("codec fallback: {:?} -> {:?}", current, format);
            *ENCODE_CODEC_FORMAT.lock().unwrap() = format;
        }
    }

    pub fn use_i444(config: &EncoderCfg) -> bool {
        let is_vp9 = match config {
            EncoderCfg::VPX(vpx) => match vpx.codec {
                VpxVideoCodecId::VP8 => return false,
                VpxVideoCodecId::VP9 => true,
            },
            EncoderCfg::AOM(_) => false,
            #[cfg(feature = "hwcodec")]
            EncoderCfg::HWRAM(_) => return false,
            #[cfg(feature = "vram")]
            EncoderCfg::VRAM(_) => return false,
        };
        let decodings = PEER_DECODINGS.lock().unwrap();
        if decodings.is_empty() {
            return false;
        }
        let prefer_i444 = decodings
            .values()
            .all(|d| d.prefer_chroma == Chroma::I444.into());
        if !prefer_i444 {
            return false;
        }
        if is_vp9 {
            decodings.values().all(|d| d.i444.vp9)
        } else {
            decodings.values().all(|d| d.i444.av1)
        }
    }
}

impl Decoder {
    pub fn supported_decodings(
        id_for_perfer: Option<&str>,
        _use_texture_render: bool,
        _luid: Option<i64>,
        mark_unsupported: &Vec<CodecFormat>,
    ) -> SupportedDecoding {
        let (prefer, prefer_chroma) = Self::preference(id_for_perfer);

        #[allow(unused_mut)]
        let mut decoding = SupportedDecoding {
            ability_vp8: 1,
            ability_vp9: 1,
            ability_av1: if disable_av1() { 0 } else { 1 },
            i444: Some(CodecAbility {
                vp9: true,
                av1: true,
                ..Default::default()
            })
            .into(),
            prefer: prefer.into(),
            prefer_chroma: prefer_chroma.into(),
            ..Default::default()
        };
        #[cfg(feature = "hwcodec")]
        {
            decoding.ability_h264 |= if HwRamDecoder::try_get(CodecFormat::H264).is_some() {
                1
            } else {
                0
            };
            decoding.ability_h265 |= if HwRamDecoder::try_get(CodecFormat::H265).is_some() {
                1
            } else {
                0
            };
        }
        #[cfg(feature = "vram")]
        if enable_vram_option(false) && _use_texture_render {
            decoding.ability_h264 |= if VRamDecoder::available(CodecFormat::H264, _luid).len() > 0 {
                1
            } else {
                0
            };
            decoding.ability_h265 |= if VRamDecoder::available(CodecFormat::H265, _luid).len() > 0 {
                1
            } else {
                0
            };
        }
        #[cfg(feature = "mediacodec")]
        if enable_hwcodec_option() {
            decoding.ability_h264 =
                if H264_DECODER_SUPPORT.load(std::sync::atomic::Ordering::SeqCst) {
                    1
                } else {
                    0
                };
            decoding.ability_h265 =
                if H265_DECODER_SUPPORT.load(std::sync::atomic::Ordering::SeqCst) {
                    1
                } else {
                    0
                };
        }
        for unsupported in mark_unsupported {
            match unsupported {
                CodecFormat::VP8 => decoding.ability_vp8 = 0,
                CodecFormat::VP9 => decoding.ability_vp9 = 0,
                CodecFormat::AV1 => decoding.ability_av1 = 0,
                CodecFormat::H264 => decoding.ability_h264 = 0,
                CodecFormat::H265 => decoding.ability_h265 = 0,
                _ => {}
            }
        }
        decoding
    }

    pub fn new(format: CodecFormat, _luid: Option<i64>) -> Decoder {
        log::info!("try create new decoder, format: {format:?}, _luid: {_luid:?}");
        let (mut vp8, mut vp9, mut av1) = (None, None, None);
        #[cfg(feature = "hwcodec")]
        let (mut h264_ram, mut h265_ram) = (None, None);
        #[cfg(feature = "vram")]
        let (mut h264_vram, mut h265_vram) = (None, None);
        #[cfg(feature = "mediacodec")]
        let (mut h264_media_codec, mut h265_media_codec) = (None, None);
        let mut valid = false;

        match format {
            CodecFormat::VP8 => {
                match VpxDecoder::new(VpxDecoderConfig {
                    codec: VpxVideoCodecId::VP8,
                }) {
                    Ok(v) => vp8 = Some(v),
                    Err(e) => log::error!("create VP8 decoder failed: {}", e),
                }
                valid = vp8.is_some();
            }
            CodecFormat::VP9 => {
                match VpxDecoder::new(VpxDecoderConfig {
                    codec: VpxVideoCodecId::VP9,
                }) {
                    Ok(v) => vp9 = Some(v),
                    Err(e) => log::error!("create VP9 decoder failed: {}", e),
                }
                valid = vp9.is_some();
            }
            CodecFormat::AV1 => {
                match AomDecoder::new() {
                    Ok(v) => av1 = Some(v),
                    Err(e) => log::error!("create AV1 decoder failed: {}", e),
                }
                valid = av1.is_some();
            }
            CodecFormat::H264 => {
                #[cfg(feature = "vram")]
                if !valid && enable_vram_option(false) && _luid.clone().unwrap_or_default() != 0 {
                    match VRamDecoder::new(format, _luid) {
                        Ok(v) => h264_vram = Some(v),
                        Err(e) => log::error!("create H264 vram decoder failed: {}", e),
                    }
                    valid = h264_vram.is_some();
                }
                #[cfg(feature = "hwcodec")]
                if !valid {
                    match HwRamDecoder::new(format) {
                        Ok(v) => h264_ram = Some(v),
                        Err(e) => log::error!("create H264 ram decoder failed: {}", e),
                    }
                    valid = h264_ram.is_some();
                }
                #[cfg(feature = "mediacodec")]
                if !valid && enable_hwcodec_option() {
                    h264_media_codec = MediaCodecDecoder::new(format);
                    if h264_media_codec.is_none() {
                        log::error!("create H264 media codec decoder failed");
                    }
                    valid = h264_media_codec.is_some();
                }
            }
            CodecFormat::H265 => {
                #[cfg(feature = "vram")]
                if !valid && enable_vram_option(false) && _luid.clone().unwrap_or_default() != 0 {
                    match VRamDecoder::new(format, _luid) {
                        Ok(v) => h265_vram = Some(v),
                        Err(e) => log::error!("create H265 vram decoder failed: {}", e),
                    }
                    valid = h265_vram.is_some();
                }
                #[cfg(feature = "hwcodec")]
                if !valid {
                    match HwRamDecoder::new(format) {
                        Ok(v) => h265_ram = Some(v),
                        Err(e) => log::error!("create H265 ram decoder failed: {}", e),
                    }
                    valid = h265_ram.is_some();
                }
                #[cfg(feature = "mediacodec")]
                if !valid && enable_hwcodec_option() {
                    h265_media_codec = MediaCodecDecoder::new(format);
                    if h265_media_codec.is_none() {
                        log::error!("create H265 media codec decoder failed");
                    }
                    valid = h265_media_codec.is_some();
                }
            }
            CodecFormat::Unknown => {
                log::error!("unknown codec format, cannot create decoder");
            }
        }
        if !valid {
            log::error!("failed to create {format:?} decoder");
        } else {
            log::info!("create {format:?} decoder success");
        }
        Decoder {
            vp8,
            vp9,
            av1,
            #[cfg(feature = "hwcodec")]
            h264_ram,
            #[cfg(feature = "hwcodec")]
            h265_ram,
            #[cfg(feature = "vram")]
            h264_vram,
            #[cfg(feature = "vram")]
            h265_vram,
            #[cfg(feature = "mediacodec")]
            h264_media_codec,
            #[cfg(feature = "mediacodec")]
            h265_media_codec,
            format,
            valid,
            #[cfg(feature = "hwcodec")]
            i420: vec![],
        }
    }

    pub fn format(&self) -> CodecFormat {
        self.format
    }

    pub fn valid(&self) -> bool {
        self.valid
    }

    // rgb [in/out] fmt and stride must be set in ImageRgb
    pub fn handle_video_frame(
        &mut self,
        frame: &video_frame::Union,
        rgb: &mut ImageRgb,
        _texture: &mut ImageTexture,
        _pixelbuffer: &mut bool,
        chroma: &mut Option<Chroma>,
    ) -> ResultType<bool> {
        match frame {
            video_frame::Union::Vp8s(vp8s) => {
                if let Some(vp8) = &mut self.vp8 {
                    Decoder::handle_vpxs_video_frame(vp8, vp8s, rgb, chroma)
                } else {
                    bail!("vp8 decoder not available");
                }
            }
            video_frame::Union::Vp9s(vp9s) => {
                if let Some(vp9) = &mut self.vp9 {
                    Decoder::handle_vpxs_video_frame(vp9, vp9s, rgb, chroma)
                } else {
                    bail!("vp9 decoder not available");
                }
            }
            video_frame::Union::Av1s(av1s) => {
                if let Some(av1) = &mut self.av1 {
                    Decoder::handle_av1s_video_frame(av1, av1s, rgb, chroma)
                } else {
                    bail!("av1 decoder not available");
                }
            }
            #[cfg(any(feature = "hwcodec", feature = "vram"))]
            video_frame::Union::H264s(h264s) => {
                *chroma = Some(Chroma::I420);
                #[cfg(feature = "vram")]
                if let Some(decoder) = &mut self.h264_vram {
                    *_pixelbuffer = false;
                    return Decoder::handle_vram_video_frame(decoder, h264s, _texture);
                }
                #[cfg(feature = "hwcodec")]
                if let Some(decoder) = &mut self.h264_ram {
                    return Decoder::handle_hwram_video_frame(decoder, h264s, rgb, &mut self.i420);
                }
                Err(anyhow!("don't support h264!"))
            }
            #[cfg(any(feature = "hwcodec", feature = "vram"))]
            video_frame::Union::H265s(h265s) => {
                *chroma = Some(Chroma::I420);
                #[cfg(feature = "vram")]
                if let Some(decoder) = &mut self.h265_vram {
                    *_pixelbuffer = false;
                    return Decoder::handle_vram_video_frame(decoder, h265s, _texture);
                }
                #[cfg(feature = "hwcodec")]
                if let Some(decoder) = &mut self.h265_ram {
                    return Decoder::handle_hwram_video_frame(decoder, h265s, rgb, &mut self.i420);
                }
                Err(anyhow!("don't support h265!"))
            }
            #[cfg(feature = "mediacodec")]
            video_frame::Union::H264s(h264s) => {
                *chroma = Some(Chroma::I420);
                if let Some(decoder) = &mut self.h264_media_codec {
                    Decoder::handle_mediacodec_video_frame(decoder, h264s, rgb)
                } else {
                    Err(anyhow!("don't support h264!"))
                }
            }
            #[cfg(feature = "mediacodec")]
            video_frame::Union::H265s(h265s) => {
                *chroma = Some(Chroma::I420);
                if let Some(decoder) = &mut self.h265_media_codec {
                    Decoder::handle_mediacodec_video_frame(decoder, h265s, rgb)
                } else {
                    Err(anyhow!("don't support h265!"))
                }
            }
            _ => Err(anyhow!("unsupported video frame type!")),
        }
    }

    // rgb [in/out] fmt and stride must be set in ImageRgb
    fn handle_vpxs_video_frame(
        decoder: &mut VpxDecoder,
        vpxs: &EncodedVideoFrames,
        rgb: &mut ImageRgb,
        chroma: &mut Option<Chroma>,
    ) -> ResultType<bool> {
        let mut last_frame = vpxcodec::Image::new();
        for vpx in vpxs.frames.iter() {
            for frame in decoder.decode(&vpx.data)? {
                drop(last_frame);
                last_frame = frame;
            }
        }
        if last_frame.is_null() {
            for frame in decoder.flush()? {
                drop(last_frame);
                last_frame = frame;
            }
        }
        if last_frame.is_null() {
            Ok(false)
        } else {
            *chroma = Some(last_frame.chroma());
            last_frame.to(rgb);
            Ok(true)
        }
    }

    // rgb [in/out] fmt and stride must be set in ImageRgb
    fn handle_av1s_video_frame(
        decoder: &mut AomDecoder,
        av1s: &EncodedVideoFrames,
        rgb: &mut ImageRgb,
        chroma: &mut Option<Chroma>,
    ) -> ResultType<bool> {
        let mut last_frame = aom::Image::new();
        for av1 in av1s.frames.iter() {
            for frame in decoder.decode(&av1.data)? {
                drop(last_frame);
                last_frame = frame;
            }
        }
        if last_frame.is_null() {
            for frame in decoder.flush()? {
                drop(last_frame);
                last_frame = frame;
            }
        }
        if last_frame.is_null() {
            Ok(false)
        } else {
            *chroma = Some(last_frame.chroma());
            last_frame.to(rgb);
            Ok(true)
        }
    }

    // rgb [in/out] fmt and stride must be set in ImageRgb
    #[cfg(feature = "hwcodec")]
    fn handle_hwram_video_frame(
        decoder: &mut HwRamDecoder,
        frames: &EncodedVideoFrames,
        rgb: &mut ImageRgb,
        i420: &mut Vec<u8>,
    ) -> ResultType<bool> {
        let mut ret = false;
        for h264 in frames.frames.iter() {
            let images = decoder.decode(&h264.data)?;
            if let Some(image) = images.last() {
                if image.to_fmt(rgb, i420).is_ok() {
                    ret = true;
                }
            }
        }
        Ok(ret)
    }

    #[cfg(feature = "vram")]
    fn handle_vram_video_frame(
        decoder: &mut VRamDecoder,
        frames: &EncodedVideoFrames,
        texture: &mut ImageTexture,
    ) -> ResultType<bool> {
        let mut ret = false;
        for h26x in frames.frames.iter() {
            for image in decoder.decode(&h26x.data)? {
                *texture = ImageTexture {
                    texture: image.frame.texture,
                    w: image.frame.width as _,
                    h: image.frame.height as _,
                };
                ret = true;
            }
        }
        return Ok(ret);
    }

    // rgb [in/out] fmt and stride must be set in ImageRgb
    #[cfg(feature = "mediacodec")]
    fn handle_mediacodec_video_frame(
        decoder: &mut MediaCodecDecoder,
        frames: &EncodedVideoFrames,
        rgb: &mut ImageRgb,
    ) -> ResultType<bool> {
        let mut ret = false;
        for h264 in frames.frames.iter() {
            return decoder.decode(&h264.data, rgb);
        }
        return Ok(false);
    }

    fn preference(id: Option<&str>) -> (PreferCodec, Chroma) {
        let id = id.unwrap_or_default();
        let default_cfg = UserDefaultConfig::load();
        let mut default_options = HashMap::new();
        for key in ["codec-preference", "i444"] {
            let v = default_cfg.get(key);
            if !v.is_empty() {
                default_options.insert(key.to_owned(), v);
            }
        }
        let peer_options = if id.is_empty() {
            HashMap::new()
        } else {
            PeerConfig::load(id).options
        };
        resolve_preference(&peer_options, &default_options)
    }
}

#[allow(clippy::too_many_arguments)]
fn select_negotiated_codec(
    preference: PreferCodec,
    all_prefer_i444: bool,
    vp8_useable: bool,
    av1_useable: bool,
    av1_test: bool,
    h264_useable: bool,
    h265_useable: bool,
    h264_hw_available: bool,
    h265_hw_available: bool,
    i444_vp9_useable: bool,
    i444_av1_useable: bool,
    low_memory_vp8: bool,
) -> CodecFormat {
    // Hardware H264/H265 and VP8 encoders only output 4:2:0 (`Encoder::use_i444` returns false).
    // When all connected viewers request 4:4:4 true color, route to an I444-capable codec
    // (preferring VP9 for 2K/4K speed, or honoring explicit AV1 when usable) instead of letting
    // hardware H265/H264 silently downgrade chroma to 4:2:0.
    if all_prefer_i444 && (i444_vp9_useable || i444_av1_useable) {
        let best_i444 = if i444_vp9_useable {
            CodecFormat::VP9
        } else {
            CodecFormat::AV1
        };
        return match preference {
            PreferCodec::AV1 if i444_av1_useable => CodecFormat::AV1,
            PreferCodec::VP9 if i444_vp9_useable => CodecFormat::VP9,
            _ => best_i444,
        };
    }

    // auto: h265 > h264 > av1/vp9/vp8
    let mut auto_codec = if av1_useable && av1_test {
        CodecFormat::AV1
    } else {
        CodecFormat::VP9
    };
    if h264_useable {
        auto_codec = CodecFormat::H264;
    }
    if h265_useable {
        auto_codec = CodecFormat::H265;
    }
    if (auto_codec == CodecFormat::VP9 || auto_codec == CodecFormat::AV1)
        && vp8_useable
        && low_memory_vp8
    {
        auto_codec = CodecFormat::VP8;
    }

    match preference {
        PreferCodec::VP8 => CodecFormat::VP8,
        PreferCodec::VP9 => CodecFormat::VP9,
        PreferCodec::AV1 => CodecFormat::AV1,
        PreferCodec::H264 => {
            if h264_hw_available {
                CodecFormat::H264
            } else {
                auto_codec
            }
        }
        PreferCodec::H265 => {
            if h265_hw_available {
                CodecFormat::H265
            } else {
                auto_codec
            }
        }
        PreferCodec::Auto => auto_codec,
    }
}

fn resolve_preference(
    peer_options: &HashMap<String, String>,
    default_options: &HashMap<String, String>,
) -> (PreferCodec, Chroma) {
    let get_opt = |key: &str| -> &str {
        peer_options
            .get(key)
            .filter(|v| !v.is_empty())
            .or_else(|| default_options.get(key).filter(|v| !v.is_empty()))
            .map(|s| s.as_str())
            .unwrap_or("")
    };
    let codec = match get_opt("codec-preference") {
        "vp8" => PreferCodec::VP8,
        "vp9" => PreferCodec::VP9,
        "av1" => PreferCodec::AV1,
        "h264" => PreferCodec::H264,
        "h265" => PreferCodec::H265,
        _ => PreferCodec::Auto,
    };
    let chroma = if get_opt("i444") == "Y" {
        Chroma::I444
    } else {
        Chroma::I420
    };
    (codec, chroma)
}

#[cfg(any(feature = "hwcodec", feature = "mediacodec"))]
pub fn enable_hwcodec_option() -> bool {
    use base::config::keys::OPTION_ENABLE_HWCODEC;

    if !cfg!(target_os = "ios") {
        return option2bool(
            OPTION_ENABLE_HWCODEC,
            &Config::get_option(OPTION_ENABLE_HWCODEC),
        );
    }
    false
}
#[cfg(feature = "vram")]
pub fn enable_vram_option(encode: bool) -> bool {
    use base::config::keys::OPTION_ENABLE_HWCODEC;

    if cfg!(windows) {
        let enable = option2bool(
            OPTION_ENABLE_HWCODEC,
            &Config::get_option(OPTION_ENABLE_HWCODEC),
        );
        if encode {
            enable && enable_directx_capture()
        } else {
            enable && allow_d3d_render()
        }
    } else {
        false
    }
}

#[cfg(windows)]
pub fn enable_directx_capture() -> bool {
    use base::config::keys::OPTION_ENABLE_DIRECTX_CAPTURE as OPTION;
    option2bool(OPTION, &Config::get_option(OPTION))
}

#[cfg(windows)]
pub fn allow_d3d_render() -> bool {
    use base::config::keys::OPTION_ALLOW_D3D_RENDER as OPTION;
    hbb_common::config::LocalConfig::get_option(OPTION) != "N"
}

pub const BR_BEST: f32 = 2.0;
pub const BR_BALANCED: f32 = 0.67;
pub const BR_SPEED: f32 = 0.5;
/// Standard preset ceiling (50 Mbps) to maximize 2K/4K fidelity without overflowing 50 Mbps links.
pub const MAX_STANDARD_BITRATE_KBPS: u32 = 50_000;

#[inline]
pub fn target_bitrate(width: u32, height: u32, ratio: f32) -> u32 {
    let raw = (base_bitrate(width, height) as f32 * ratio)
        .round()
        .max(1.0) as u32;
    if ratio <= BR_BEST {
        raw.min(MAX_STANDARD_BITRATE_KBPS)
    } else {
        raw
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Quality {
    Best,
    Balanced,
    Low,
    Custom(f32),
}

impl Default for Quality {
    fn default() -> Self {
        Self::Balanced
    }
}

impl Quality {
    pub fn is_custom(&self) -> bool {
        match self {
            Quality::Custom(_) => true,
            _ => false,
        }
    }

    pub fn ratio(&self) -> f32 {
        match self {
            Quality::Best => BR_BEST,
            Quality::Balanced => BR_BALANCED,
            Quality::Low => BR_SPEED,
            Quality::Custom(v) => *v,
        }
    }
}

pub fn base_bitrate(width: u32, height: u32) -> u32 {
    const RESOLUTION_PRESETS: &[(u32, u32, u32)] = &[
        (640, 480, 600),     // VGA, 307k pixels
        (800, 600, 800),     // SVGA, 480k pixels
        (1024, 768, 1200),   // XGA, 786k pixels
        (1280, 720, 2500),   // 720p, 921k pixels
        (1366, 768, 2800),   // HD, 1049k pixels
        (1440, 900, 3400),   // WXGA+, 1296k pixels
        (1600, 900, 4000),   // HD+, 1440k pixels
        (1920, 1080, 6000),  // 1080p, 2073k pixels
        (2048, 1080, 6500),  // 2K DCI, 2211k pixels
        (2560, 1440, 12000), // 2K QHD, 3686k pixels
        (3440, 1440, 16000), // UWQHD, 4953k pixels
        (3840, 2160, 24000), // 4K UHD, 8294k pixels
        (7680, 4320, 48000), // 8K UHD, 33177k pixels
    ];
    let pixels = width * height;

    let (preset_pixels, preset_bitrate) = RESOLUTION_PRESETS
        .iter()
        .map(|(w, h, bitrate)| (w * h, bitrate))
        .min_by_key(|(preset_pixels, _)| {
            if *preset_pixels >= pixels {
                preset_pixels - pixels
            } else {
                pixels - preset_pixels
            }
        })
        .unwrap_or(((1920 * 1080) as u32, &6000)); // default 1080p

    let bitrate = (*preset_bitrate as f32 * (pixels as f32 / preset_pixels as f32)).round() as u32;

    #[cfg(target_os = "android")]
    {
        let fix = crate::Display::fix_quality() as u32;
        log::debug!("Android screen, fix quality:{}", fix);
        bitrate * fix
    }
    #[cfg(not(target_os = "android"))]
    {
        bitrate
    }
}

pub fn codec_thread_num(limit: usize) -> usize {
    let max: usize = num_cpus::get();
    let mut res;
    let info;
    let mut s = System::new();
    s.refresh_memory();
    let memory = s.available_memory() / 1024 / 1024 / 1024;
    #[cfg(windows)]
    {
        res = 0;
        let percent = base::platform::windows::cpu_uage_one_minute();
        info = format!("cpu usage: {:?}", percent);
        if let Some(pecent) = percent {
            if pecent < 100.0 {
                res = ((100.0 - pecent) * (max as f64) * 0.75 / 100.0).round() as usize;
            }
        }
    }
    #[cfg(not(windows))]
    {
        s.refresh_cpu_usage();
        // https://man7.org/linux/man-pages/man3/getloadavg.3.html
        let avg = s.load_average();
        info = format!("cpu loadavg: {}", avg.one);
        res = (((max as f64) - avg.one).max(1.0) * 0.75).round() as usize;
    }
    res = std::cmp::min(res, (max * 3 / 4).max(1));
    res = std::cmp::min(res, (memory as usize).max(2));
    //  Use common thread count
    res = match res {
        _ if res >= 64 => 64,
        _ if res >= 32 => 32,
        _ if res >= 16 => 16,
        _ if res >= 8 => 8,
        _ if res >= 4 => 4,
        _ if res >= 2 => 2,
        _ => 1,
    };
    // https://aomedia.googlesource.com/aom/+/refs/heads/main/av1/av1_cx_iface.c#677
    // https://aomedia.googlesource.com/aom/+/refs/heads/main/aom_util/aom_thread.h#26
    // https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/vp8/vp8_cx_iface.c#148
    // https://chromium.googlesource.com/webm/libvpx/+/refs/heads/main/vp9/vp9_cx_iface.c#190
    // https://github.com/FFmpeg/FFmpeg/blob/7c16bf0829802534004326c8e65fb6cdbdb634fa/libavcodec/pthread.c#L65
    // https://github.com/FFmpeg/FFmpeg/blob/7c16bf0829802534004326c8e65fb6cdbdb634fa/libavcodec/pthread_internal.h#L26
    // libaom: MAX_NUM_THREADS = 64
    // libvpx: MAX_NUM_THREADS = 64
    // ffmpeg: MAX_AUTO_THREADS = 16
    res = std::cmp::min(res, limit);
    // avoid frequent log
    let log = match THREAD_LOG_TIME.lock().unwrap().clone() {
        Some(instant) => instant.elapsed().as_secs() > 1,
        None => true,
    };
    if log {
        log::info!("cpu num: {max}, {info}, available memory: {memory}G, codec thread: {res}");
        *THREAD_LOG_TIME.lock().unwrap() = Some(Instant::now());
    }
    res
}

fn disable_av1() -> bool {
    // aom is very slow for x86 sciter version on windows x64
    // disable it for all 32 bit platforms
    std::mem::size_of::<usize>() == 4
}

#[cfg(not(target_os = "ios"))]
pub fn test_av1() {
    use base::config::keys::OPTION_AV1_TEST;
    use hbb_common::rand::Rng;
    use std::{sync::Once, time::Duration};

    if disable_av1() || !Config::get_option(OPTION_AV1_TEST).is_empty() {
        log::info!("skip test av1");
        return;
    }

    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let f = || {
            let (width, height, quality, keyframe_interval, i444) = (1920, 1080, 1.0, None, false);
            let frame_count = 10;
            let block_size = 300;
            let move_step = 50;
            let generate_fake_data =
                |frame_index: u32, dst_fmt: EncodeYuvFormat| -> ResultType<Vec<u8>> {
                    let mut rng = hbb_common::rand::thread_rng();
                    let mut bgra = vec![0u8; (width * height * 4) as usize];
                    let gradient = frame_index as f32 / frame_count as f32;
                    // floating block
                    let x0 = (frame_index * move_step) % (width - block_size);
                    let y0 = (frame_index * move_step) % (height - block_size);
                    // Fill the block with random colors
                    for y in 0..block_size {
                        for x in 0..block_size {
                            let index = (((y0 + y) * width + x0 + x) * 4) as usize;
                            if index + 3 < bgra.len() {
                                let noise = rng.gen_range(0..255) as f32 / 255.0;
                                let value = (255.0 * gradient + noise * 50.0) as u8;
                                bgra[index] = value;
                                bgra[index + 1] = value;
                                bgra[index + 2] = value;
                                bgra[index + 3] = 255;
                            }
                        }
                    }
                    let dst_stride_y = dst_fmt.stride[0];
                    let dst_stride_uv = dst_fmt.stride[1];
                    let mut dst = vec![0u8; (dst_fmt.h * dst_stride_y * 2) as usize];
                    let dst_y = dst.as_mut_ptr();
                    let dst_u = dst[dst_fmt.u..].as_mut_ptr();
                    let dst_v = dst[dst_fmt.v..].as_mut_ptr();
                    let res = unsafe {
                        crate::ARGBToI420(
                            bgra.as_ptr(),
                            (width * 4) as _,
                            dst_y,
                            dst_stride_y as _,
                            dst_u,
                            dst_stride_uv as _,
                            dst_v,
                            dst_stride_uv as _,
                            width as _,
                            height as _,
                        )
                    };
                    if res != 0 {
                        bail!("ARGBToI420 failed: {}", res);
                    }
                    Ok(dst)
                };
            let Ok(mut av1) = AomEncoder::new(
                EncoderCfg::AOM(AomEncoderConfig {
                    width,
                    height,
                    quality,
                    keyframe_interval,
                }),
                i444,
            ) else {
                return false;
            };
            let mut key_frame_time = Duration::ZERO;
            let mut non_key_frame_time_sum = Duration::ZERO;
            let pts = Instant::now();
            let yuvfmt = av1.yuvfmt();
            for i in 0..frame_count {
                let Ok(yuv) = generate_fake_data(i, yuvfmt.clone()) else {
                    return false;
                };
                let start = Instant::now();
                if av1
                    .encode(pts.elapsed().as_millis() as _, &yuv, super::STRIDE_ALIGN)
                    .is_err()
                {
                    log::debug!("av1 encode failed");
                    if i == 0 {
                        return false;
                    }
                }
                if i == 0 {
                    key_frame_time = start.elapsed();
                } else {
                    non_key_frame_time_sum += start.elapsed();
                }
            }
            let non_key_frame_time = non_key_frame_time_sum / (frame_count - 1);
            log::info!(
                "av1 time: key: {:?}, non-key: {:?}, consume: {:?}",
                key_frame_time,
                non_key_frame_time,
                pts.elapsed()
            );
            key_frame_time < Duration::from_millis(45)
                && non_key_frame_time < Duration::from_millis(14)
        };
        std::thread::spawn(move || {
            let v = f();
            Config::set_option(
                OPTION_AV1_TEST.to_string(),
                if v { "Y" } else { "N" }.to_string(),
            );
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_base_bitrate_scales_for_1080p_2k_and_4k() {
        let br_1080p = base_bitrate(1920, 1080);
        let br_2k = base_bitrate(2560, 1440);
        let br_uwqhd = base_bitrate(3440, 1440);
        let br_4k = base_bitrate(3840, 2160);
        let br_8k = base_bitrate(7680, 4320);

        assert_eq!(br_1080p, 6000);
        assert_eq!(br_2k, 12000);
        assert_eq!(br_uwqhd, 16000);
        assert_eq!(br_4k, 24000);
        assert_eq!(br_8k, 48000);
        assert!(br_1080p < br_2k && br_2k < br_uwqhd && br_uwqhd < br_4k && br_4k < br_8k);
    }

    #[test]
    fn quality_ratios_yield_expected_lan_bitrates() {
        assert!(BR_SPEED < BR_BALANCED && BR_BALANCED < BR_BEST);
        assert_eq!(Quality::Low.ratio(), BR_SPEED);
        assert_eq!(Quality::Balanced.ratio(), BR_BALANCED);
        assert_eq!(Quality::Best.ratio(), BR_BEST);

        // 4K UHD balanced ~16 Mbps, best 48 Mbps (within 50 Mbps budget)
        assert_eq!(target_bitrate(3840, 2160, Quality::Balanced.ratio()), 16_080);
        assert_eq!(target_bitrate(3840, 2160, Quality::Best.ratio()), 48_000);
        // 8K standard preset is capped cleanly to the 50 Mbps envelope.
        assert_eq!(
            target_bitrate(7680, 4320, Quality::Best.ratio()),
            MAX_STANDARD_BITRATE_KBPS
        );

        // 2K QHD balanced ~8 Mbps, best 24 Mbps
        assert_eq!(target_bitrate(2560, 1440, Quality::Balanced.ratio()), 8_040);
        assert_eq!(target_bitrate(2560, 1440, Quality::Best.ratio()), 24_000);
    }

    #[test]
    fn i444_negotiates_vp9_over_h265_and_h264_and_populates_usable_encoding() {
        // Under Auto (or H265/H264/VP8), requesting I444 selects VP9 over hardware H265/H264.
        for pref in [
            PreferCodec::Auto,
            PreferCodec::H265,
            PreferCodec::H264,
            PreferCodec::VP8,
            PreferCodec::VP9,
        ] {
            assert_eq!(
                select_negotiated_codec(pref, true, true, true, true, true, true, true, true, true, true, false),
                CodecFormat::VP9,
                "pref={pref:?} with I444 should select VP9"
            );
        }
        // Explicit AV1 + I444 keeps AV1 when AV1 I444 is usable.
        assert_eq!(
            select_negotiated_codec(
                PreferCodec::AV1,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
            ),
            CodecFormat::AV1
        );
        // Without I444, Auto still prefers H265 > H264.
        assert_eq!(
            select_negotiated_codec(
                PreferCodec::Auto,
                false,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
            ),
            CodecFormat::H265
        );

        // Exercise live Encoder::update / use_i444 / usable_encoding state machine.
        let sd = SupportedDecoding {
            ability_vp8: 1,
            ability_vp9: 1,
            ability_av1: 1,
            ability_h264: 1,
            ability_h265: 1,
            prefer: PreferCodec::Auto.into(),
            prefer_chroma: Chroma::I444.into(),
            i444: Some(CodecAbility {
                vp9: true,
                av1: true,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        Encoder::update(EncodingUpdate::Update(99001, sd));
        assert_eq!(Encoder::negotiated_codec(), CodecFormat::VP9);
        assert!(Encoder::use_i444(&EncoderCfg::VPX(VpxEncoderConfig {
            width: 1920,
            height: 1080,
            quality: 1.0,
            codec: VpxVideoCodecId::VP9,
            keyframe_interval: None,
        })));
        let usable = Encoder::usable_encoding().unwrap();
        assert!(usable.i444.vp9);
        Encoder::update(EncodingUpdate::Remove(99001));
    }

    #[test]
    fn preference_falls_back_to_user_default_i444_when_peer_option_absent() {
        let mut defaults = HashMap::new();
        defaults.insert("i444".to_owned(), "Y".to_owned());
        defaults.insert("codec-preference".to_owned(), "vp9".to_owned());

        // Existing peer without explicit i444 inherits global UserDefaultConfig.
        let empty_peer = HashMap::new();
        assert_eq!(
            resolve_preference(&empty_peer, &defaults),
            (PreferCodec::VP9, Chroma::I444)
        );

        // Explicit per-peer override ("N") wins over global default ("Y").
        let mut peer_override = HashMap::new();
        peer_override.insert("i444".to_owned(), "N".to_owned());
        peer_override.insert("codec-preference".to_owned(), "auto".to_owned());
        assert_eq!(
            resolve_preference(&peer_override, &defaults),
            (PreferCodec::Auto, Chroma::I420)
        );
    }

    #[cfg(not(target_os = "ios"))]
    #[test]
    fn vp9_and_av1_i444_encode_decode_and_rgb_roundtrip() {
        use crate::{convert_to_yuv, ImageFormat, PixelBuffer};
        let (w, h) = (320usize, 180usize);
        let mut bgra = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 4;
                bgra[idx] = ((x * 5 + y) & 0xFF) as u8;
                bgra[idx + 1] = ((x + y * 3) & 0xFF) as u8;
                bgra[idx + 2] = ((x * 7 ^ y) & 0xFF) as u8;
                bgra[idx + 3] = 255;
            }
        }
        let pb = PixelBuffer::new(&bgra, crate::Pixfmt::BGRA, w, h);

        // 1) VP9 Profile 1 (I444) full roundtrip.
        let mut vp9_enc = Encoder::new(
            EncoderCfg::VPX(VpxEncoderConfig {
                width: w as _,
                height: h as _,
                quality: 1.0,
                codec: VpxVideoCodecId::VP9,
                keyframe_interval: None,
            }),
            true,
        )
        .unwrap();
        let mut yuv = Vec::new();
        let mut mid = Vec::new();
        convert_to_yuv(&pb, vp9_enc.yuvfmt(), &mut yuv, &mut mid).unwrap();
        let vf = vp9_enc
            .encode_to_message(EncodeInput::YUV(&yuv), 0)
            .unwrap();
        let mut vp9_dec = Decoder::new(CodecFormat::VP9, None);
        let mut rgb = ImageRgb::new(ImageFormat::ARGB, 1);
        let mut tex = ImageTexture::default();
        let mut pixbuf = true;
        let mut chroma = None;
        assert!(vp9_dec
            .handle_video_frame(
                vf.union.as_ref().unwrap(),
                &mut rgb,
                &mut tex,
                &mut pixbuf,
                &mut chroma,
            )
            .unwrap());
        assert_eq!(chroma, Some(Chroma::I444));
        assert_eq!(rgb.raw.len(), w * h * 4);
        assert!(rgb.raw.iter().any(|&b| b != 0));

        // 2) AV1 Profile 1 (I444) full roundtrip.
        let mut av1_enc = Encoder::new(
            EncoderCfg::AOM(AomEncoderConfig {
                width: w as _,
                height: h as _,
                quality: 1.0,
                keyframe_interval: None,
            }),
            true,
        )
        .unwrap();
        convert_to_yuv(&pb, av1_enc.yuvfmt(), &mut yuv, &mut mid).unwrap();
        let vf = av1_enc
            .encode_to_message(EncodeInput::YUV(&yuv), 0)
            .unwrap();
        let mut av1_dec = Decoder::new(CodecFormat::AV1, None);
        let mut rgb2 = ImageRgb::new(ImageFormat::ARGB, 1);
        let mut chroma2 = None;
        assert!(av1_dec
            .handle_video_frame(
                vf.union.as_ref().unwrap(),
                &mut rgb2,
                &mut tex,
                &mut pixbuf,
                &mut chroma2,
            )
            .unwrap());
        assert_eq!(chroma2, Some(Chroma::I444));
        assert_eq!(rgb2.raw.len(), w * h * 4);
        assert!(rgb2.raw.iter().any(|&b| b != 0));
    }

    #[cfg(not(target_os = "ios"))]
    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_50mbps_quality_psnr_ab() {
        use crate::{convert_to_yuv, ImageFormat, PixelBuffer};
        use std::time::Instant;

        // High-contrast desktop frame: sharp 1px text-like grids + colored syntax lines + gradient + moving window.
        fn make_desktop_bgra(w: usize, h: usize, frame_idx: usize) -> Vec<u8> {
            let mut bgra = vec![0u8; w * h * 4];
            for y in 0..h {
                let is_text_band = (y % 24) >= 4 && (y % 24) <= 16;
                let grad = ((y * 255) / h.max(1)) as u8;
                for x in 0..w {
                    let idx = (y * w + x) * 4;
                    let (mut b, mut g, mut r) = (242u8, 244u8, 246u8);
                    if x < w / 3 {
                        // Smooth gradient wallpaper strip
                        b = grad;
                        g = ((x * 255) / (w / 3).max(1)) as u8;
                        r = 255u8.saturating_sub(grad / 2);
                    } else if is_text_band && (x % 9 == 1 || x % 9 == 4 || (y % 3 == 0 && x % 9 < 6)) {
                        // Crisp 1px colored/dark text-like strokes (stresses 4:2:0 vs 4:4:4 & Q floor)
                        match (y / 24) % 3 {
                            0 => { r = 20; g = 24; b = 30; }
                            1 => { r = 200; g = 35; b = 45; }
                            _ => { r = 20; g = 130; b = 60; }
                        }
                    }
                    bgra[idx] = b;
                    bgra[idx + 1] = g;
                    bgra[idx + 2] = r;
                    bgra[idx + 3] = 255;
                }
            }
            // Moving high-contrast terminal/editor box
            let bw = (w / 4).min(640);
            let bh = (h / 4).min(360);
            let x0 = (frame_idx * 41) % (w - bw);
            let y0 = (frame_idx * 29) % (h - bh);
            for y in y0..y0 + bh {
                for x in x0..x0 + bw {
                    let idx = (y * w + x) * 4;
                    let glyph = ((x - x0) % 7 == 1 || (y - y0) % 14 == 2) && ((x + y) % 3 != 0);
                    if glyph {
                        bgra[idx] = 250;
                        bgra[idx + 1] = 220;
                        bgra[idx + 2] = 70;
                    } else {
                        bgra[idx] = 34;
                        bgra[idx + 1] = 26;
                        bgra[idx + 2] = 22;
                    }
                    bgra[idx + 3] = 255;
                }
            }
            bgra
        }

        fn rgb_psnr_db(src_bgra: &[u8], dec_argb: &[u8]) -> f64 {
            let mut mse_sum = 0.0f64;
            let pixels = src_bgra.len() / 4;
            for i in 0..pixels {
                let o = i * 4;
                // Both libyuv ARGB/BGRA layout on little-endian are [B, G, R, A].
                for c in 0..3 {
                    let d = src_bgra[o + c] as f64 - dec_argb[o + c] as f64;
                    mse_sum += d * d;
                }
            }
            let mse = mse_sum / (pixels as f64 * 3.0);
            if mse <= 1e-12 {
                99.99
            } else {
                10.0 * (255.0f64 * 255.0 / mse).log10()
            }
        }

        for (res_label, w, h, frames) in [("2K", 2560usize, 1440usize, 30usize), ("4K", 3840usize, 2160usize, 24usize)] {
            let raw_frames: Vec<Vec<u8>> = (0..frames).map(|i| make_desktop_bgra(w, h, i)).collect();
            let fps_ref = 60.0f64;

            for (mode, codec_fmt, i444, old_ratio, new_ratio) in [
                ("VP9_I420_Balanced", CodecFormat::VP9, false, BR_BALANCED, BR_BALANCED),
                ("VP9_I420_Best", CodecFormat::VP9, false, BR_BEST, BR_BEST),
                ("VP9_I444_Best", CodecFormat::VP9, true, BR_BEST, BR_BEST),
                ("AV1_I420_Balanced", CodecFormat::AV1, false, BR_BALANCED, BR_BALANCED),
                ("AV1_I444_Best", CodecFormat::AV1, true, BR_BEST, BR_BEST),
            ] {
                let make_enc = |ratio: f32, legacy: bool| -> Box<dyn EncoderApi> {
                    match codec_fmt {
                        CodecFormat::VP9 => {
                            let mut enc = VpxEncoder::new(
                                EncoderCfg::VPX(VpxEncoderConfig {
                                    width: w as _,
                                    height: h as _,
                                    quality: ratio,
                                    codec: VpxVideoCodecId::VP9,
                                    keyframe_interval: None,
                                }),
                                i444,
                            )
                            .unwrap();
                            if legacy {
                                enc.apply_legacy_rate_control_for_test(w as _, h as _, ratio);
                            }
                            Box::new(enc)
                        }
                        CodecFormat::AV1 => {
                            let mut enc = AomEncoder::new(
                                EncoderCfg::AOM(AomEncoderConfig {
                                    width: w as _,
                                    height: h as _,
                                    quality: ratio,
                                    keyframe_interval: None,
                                }),
                                i444,
                            )
                            .unwrap();
                            if legacy {
                                enc.apply_legacy_rate_control_for_test(w as _, h as _, ratio);
                            }
                            Box::new(enc)
                        }
                        _ => unreachable!(),
                    }
                };

                let run_pass = |ratio: f32, legacy: bool| -> (f64, f64, f64, f64) {
                    let mut enc = make_enc(ratio, legacy);
                    let mut dec = Decoder::new(codec_fmt, None);
                    let yuvfmt = enc.yuvfmt();
                    let mut yuv = Vec::new();
                    let mut mid = Vec::new();
                    let mut rgb = ImageRgb::new(ImageFormat::ARGB, 1);
                    let mut tex = ImageTexture::default();
                    let mut pixbuf = true;
                    let mut chroma = None;
                    let mut total_bytes = 0usize;
                    let mut enc_time = std::time::Duration::ZERO;
                    let mut dec_time = std::time::Duration::ZERO;
                    let mut psnr_sum = 0.0f64;

                    for (i, bgra) in raw_frames.iter().enumerate() {
                        let pb = PixelBuffer::new(bgra, crate::Pixfmt::BGRA, w, h);
                        convert_to_yuv(&pb, yuvfmt.clone(), &mut yuv, &mut mid).unwrap();
                        let t0 = Instant::now();
                        let vf = enc
                            .encode_to_message(EncodeInput::YUV(&yuv), (i * 16) as i64)
                            .unwrap();
                        enc_time += t0.elapsed();
                        let union = vf.union.as_ref().unwrap();
                        match union {
                            video_frame::Union::Vp9s(v) => {
                                total_bytes += v.frames.iter().map(|f| f.data.len()).sum::<usize>();
                            }
                            video_frame::Union::Av1s(v) => {
                                total_bytes += v.frames.iter().map(|f| f.data.len()).sum::<usize>();
                            }
                            _ => {}
                        }
                        let t1 = Instant::now();
                        assert!(dec
                            .handle_video_frame(union, &mut rgb, &mut tex, &mut pixbuf, &mut chroma)
                            .unwrap());
                        dec_time += t1.elapsed();
                        psnr_sum += rgb_psnr_db(bgra, &rgb.raw);
                    }
                    let kbps = (total_bytes as f64 * 8.0 / 1000.0) / (frames as f64 / fps_ref);
                    let psnr = psnr_sum / frames as f64;
                    let enc_ms = enc_time.as_secs_f64() * 1e3 / frames as f64;
                    let dec_ms = dec_time.as_secs_f64() * 1e3 / frames as f64;
                    (psnr, kbps, enc_ms, dec_ms)
                };

                let (old_psnr, old_kbps, old_enc, old_dec) = run_pass(old_ratio, true);
                let (new_psnr, new_kbps, new_enc, new_dec) = run_pass(new_ratio, false);
                println!(
                    "BENCH 50M {res_label} {mode}: PSNR {old_psnr:.2}dB -> {new_psnr:.2}dB ({:+.2}dB) | kbps {old_kbps:.0} -> {new_kbps:.0} | enc {old_enc:.2}ms -> {new_enc:.2}ms | dec {old_dec:.2}ms -> {new_dec:.2}ms",
                    new_psnr - old_psnr
                );
            }
        }
    }

    #[test]
    fn encoded_frame_slab_reuses_backing_and_rotates_safely() {
        let mut slab = EncodedFrameSlab::new(256);

        // 1. Empty slice -> empty Bytes.
        let empty = slab.copy_slice(&[]);
        assert!(empty.is_empty());

        // 2. Steady-state O(1) reuse on slot 0.
        let pat1 = vec![0x11u8; 128];
        let pat2 = vec![0x22u8; 128];
        let b1 = slab.copy_slice(&pat1);
        assert_eq!(&b1[..], &pat1[..]);
        let ptr0 = b1.as_ptr();
        drop(b1);

        let b2 = slab.copy_slice(&pat2);
        assert_eq!(&b2[..], &pat2[..]);
        assert_eq!(b2.as_ptr(), ptr0);

        // 3. Pipelined slot reuse without corruption.
        let pat3 = vec![0x33u8; 128];
        let pat4 = vec![0x44u8; 128];
        let pat5 = vec![0x55u8; 128];
        let b3 = slab.copy_slice(&pat3);
        let b4 = slab.copy_slice(&pat4);
        let b5 = slab.copy_slice(&pat5);
        assert_ne!(b3.as_ptr(), ptr0);
        assert_ne!(b4.as_ptr(), ptr0);
        assert_ne!(b5.as_ptr(), ptr0);

        drop(b2);
        let pat6 = vec![0x66u8; 128];
        let b6 = slab.copy_slice(&pat6);
        assert_eq!(&b6[..], &pat6[..]);
        assert_eq!(b6.as_ptr(), ptr0);
        assert_eq!(&b3[..], &pat3[..]);
        assert_eq!(&b4[..], &pat4[..]);
        assert_eq!(&b5[..], &pat5[..]);

        // 4. Backpressure fallback when all 8 slots are held simultaneously.
        let mut live = vec![b3, b4, b5, b6];
        for i in 4..8u8 {
            let pat = vec![0x70 + i; 128];
            let b = slab.copy_slice(&pat);
            assert_eq!(&b[..], &pat[..]);
            live.push(b);
        }
        let pat_overflow = vec![0x99u8; 128];
        let b_overflow = slab.copy_slice(&pat_overflow);
        assert_eq!(&b_overflow[..], &pat_overflow[..]);
        assert_eq!(&live[0][..], &pat3[..]);
        assert_eq!(&live[1][..], &pat4[..]);
        assert_eq!(&live[2][..], &pat5[..]);
        assert_eq!(&live[3][..], &pat6[..]);

        // 5. Oversized slice copies directly without panicking or evicting held slots.
        let oversized = vec![0xAAu8; 300];
        let b_big = slab.copy_slice(&oversized);
        assert_eq!(&b_big[..], &oversized[..]);
        assert_eq!(&live[0][..], &pat3[..]);
        assert_eq!(&live[7][..], &[0x77u8; 128][..]);
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_encoded_frame_slab_ab() {
        const FRAMES_PER_PASS: usize = 20_000;
        let sizes = [16 * 1024usize, 64 * 1024usize, 256 * 1024usize];

        for &sz in &sizes {
            let payload = vec![0x5Au8; sz];

            // Steady mode: copy and drop immediately.
            let t0 = Instant::now();
            for _ in 0..FRAMES_PER_PASS {
                let b = std::hint::black_box(Bytes::copy_from_slice(std::hint::black_box(&payload)));
                std::hint::black_box(&b);
            }
            let base_steady = t0.elapsed();

            let mut slab = EncodedFrameSlab::default();
            let t1 = Instant::now();
            for _ in 0..FRAMES_PER_PASS {
                let b = std::hint::black_box(slab.copy_slice(std::hint::black_box(&payload)));
                std::hint::black_box(&b);
            }
            let slab_steady = t1.elapsed();

            let base_steady_us = base_steady.as_secs_f64() * 1e6 / FRAMES_PER_PASS as f64;
            let slab_steady_us = slab_steady.as_secs_f64() * 1e6 / FRAMES_PER_PASS as f64;
            println!(
                "BENCH SLAB {sz_kib}KiB steady: Bytes::copy_from_slice {base_steady_us:.3}us -> EncodedFrameSlab {slab_steady_us:.3}us ({:.2}x)",
                base_steady_us / slab_steady_us,
                sz_kib = sz / 1024
            );

            // Pipelined(4) mode: keep 4 frames in flight before dropping oldest.
            let mut ring: [Option<Bytes>; 4] = [None, None, None, None];
            let t2 = Instant::now();
            for i in 0..FRAMES_PER_PASS {
                ring[i & 3] = Some(std::hint::black_box(Bytes::copy_from_slice(
                    std::hint::black_box(&payload),
                )));
            }
            std::hint::black_box(&ring);
            let base_pipe = t2.elapsed();
            drop(ring);

            let mut slab = EncodedFrameSlab::default();
            let mut ring: [Option<Bytes>; 4] = [None, None, None, None];
            let t3 = Instant::now();
            for i in 0..FRAMES_PER_PASS {
                ring[i & 3] = Some(std::hint::black_box(slab.copy_slice(std::hint::black_box(
                    &payload,
                ))));
            }
            std::hint::black_box(&ring);
            let slab_pipe = t3.elapsed();

            let base_pipe_us = base_pipe.as_secs_f64() * 1e6 / FRAMES_PER_PASS as f64;
            let slab_pipe_us = slab_pipe.as_secs_f64() * 1e6 / FRAMES_PER_PASS as f64;
            println!(
                "BENCH SLAB {sz_kib}KiB pipelined(4): Bytes::copy_from_slice {base_pipe_us:.3}us -> EncodedFrameSlab {slab_pipe_us:.3}us ({:.2}x)",
                base_pipe_us / slab_pipe_us,
                sz_kib = sz / 1024
            );
        }
    }
}
