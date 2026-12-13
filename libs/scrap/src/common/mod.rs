pub use self::vpxcodec::*;
use base::message_proto::{video_frame, Chroma, VideoFrame};
use hbb_common::{bail, log, ResultType};
use std::{ffi::c_void, slice};

cfg_if! {
    if #[cfg(quartz)] {
        mod quartz;
        pub use self::quartz::*;
    } else if #[cfg(x11)] {
        cfg_if! {
            if #[cfg(feature="wayland")] {
                mod linux;
                mod wayland;
                mod x11;
                #[cfg(all(target_os = "linux", feature = "drm"))]
                pub mod drmtap_dl;
                #[cfg(all(target_os = "linux", feature = "drm"))]
                pub mod drm_reader;
                #[cfg(all(target_os = "linux", feature = "drm"))]
                pub mod drm_render;
                pub use self::linux::*;
                pub use self::wayland::set_map_err;
                pub use self::x11::PixelBuffer;
            } else {
                mod x11;
                pub use self::x11::*;
            }
        }
    } else if #[cfg(dxgi)] {
        mod dxgi;
        pub use self::dxgi::*;
    } else if #[cfg(target_os = "android")] {
        mod android;
        pub use self::android::*;
    } else {
        //TODO: Fallback implementation.
    }
}

pub mod codec;
pub mod convert;
#[cfg(feature = "hwcodec")]
pub mod hwcodec;
#[cfg(feature = "mediacodec")]
pub mod mediacodec;
pub mod vpxcodec;
#[cfg(feature = "vram")]
pub mod vram;
pub use self::convert::*;
pub const STRIDE_ALIGN: usize = 64; // commonly used in libvpx vpx_img_alloc caller
pub const HW_STRIDE_ALIGN: usize = 0; // recommended by av_frame_get_buffer

pub mod aom;
#[cfg(not(any(target_os = "ios")))]
pub mod camera;
pub mod record;
mod vpx;

#[repr(usize)]
#[derive(Debug, Copy, Clone)]
pub enum ImageFormat {
    Raw,
    ABGR,
    ARGB,
}

#[repr(C)]
#[derive(Clone)]
pub struct ImageRgb {
    pub raw: Vec<u8>,
    pub w: usize,
    pub h: usize,
    pub fmt: ImageFormat,
    pub align: usize,
}

impl ImageRgb {
    pub fn new(fmt: ImageFormat, align: usize) -> Self {
        Self {
            raw: Vec::new(),
            w: 0,
            h: 0,
            fmt,
            align,
        }
    }

    #[inline]
    pub fn fmt(&self) -> ImageFormat {
        self.fmt
    }

    #[inline]
    pub fn align(&self) -> usize {
        self.align
    }

    #[inline]
    pub fn set_align(&mut self, align: usize) {
        self.align = align;
    }
}

pub struct ImageTexture {
    pub texture: *mut c_void,
    pub w: usize,
    pub h: usize,
}

impl Default for ImageTexture {
    fn default() -> Self {
        Self {
            texture: std::ptr::null_mut(),
            w: 0,
            h: 0,
        }
    }
}

#[inline]
pub fn would_block_if_equal(old: &mut Vec<u8>, b: &[u8]) -> std::io::Result<()> {
    if old.len() != b.len() {
        old.clear();
        old.extend_from_slice(b);
        return Ok(());
    }
    // Page-wise dirty compare+copy avoids rewriting untouched 4 KiB pages on partial
    // 2K/4K screen updates (e.g., cursor/terminal/clock changes in a 33 MiB 4K buffer),
    // while keeping full-static frames at pure memcmp speed with zero writes.
    const PAGE: usize = 4096;
    const PARALLEL_DIFF_MIN_BYTES: usize = 1920 * 1080 * 4;

    if b.len() >= PARALLEL_DIFF_MIN_BYTES {
        let bands = convert::csc_max_workers();
        let total_pages = b.len() / PAGE;
        if bands > 1 && total_pages >= bands {
            use std::sync::atomic::{AtomicBool, Ordering};

            let changed = AtomicBool::new(false);
            let old_ptr = convert::SendMutPtr(old.as_mut_ptr());
            let new_ptr = convert::SendConstPtr(b.as_ptr());
            let total_len = b.len();
            convert::run_parallel_tasks(bands, |band, total_bands| {
                let p0 = total_pages * band / total_bands;
                let byte_start = p0 * PAGE;
                let byte_end = if band + 1 == total_bands {
                    total_len
                } else {
                    (total_pages * (band + 1) / total_bands) * PAGE
                };
                let slice_len = byte_end - byte_start;
                let (old_slice, new_slice) = unsafe {
                    (
                        std::slice::from_raw_parts_mut(old_ptr.0.add(byte_start), slice_len),
                        std::slice::from_raw_parts(new_ptr.0.add(byte_start), slice_len),
                    )
                };
                let mut band_changed = false;
                let mut old_chunks = old_slice.chunks_exact_mut(PAGE);
                let mut new_chunks = new_slice.chunks_exact(PAGE);
                for (o, n) in (&mut old_chunks).zip(&mut new_chunks) {
                    if o != n {
                        o.copy_from_slice(n);
                        band_changed = true;
                    }
                }
                let old_rem = old_chunks.into_remainder();
                let new_rem = new_chunks.remainder();
                if old_rem != new_rem {
                    old_rem.copy_from_slice(new_rem);
                    band_changed = true;
                }
                if band_changed {
                    changed.store(true, Ordering::Relaxed);
                }
            });
            if !changed.load(Ordering::Relaxed) {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            return Ok(());
        }
    }

    let mut changed = false;
    let mut old_chunks = old.chunks_exact_mut(PAGE);
    let mut new_chunks = b.chunks_exact(PAGE);
    for (o, n) in (&mut old_chunks).zip(&mut new_chunks) {
        if o != n {
            o.copy_from_slice(n);
            changed = true;
        }
    }
    let old_rem = old_chunks.into_remainder();
    let new_rem = new_chunks.remainder();
    if old_rem != new_rem {
        old_rem.copy_from_slice(new_rem);
        changed = true;
    }
    if !changed {
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

pub trait TraitCapturer {
    // We doesn't support
    #[cfg(not(any(target_os = "ios")))]
    fn frame<'a>(&'a mut self, timeout: std::time::Duration) -> std::io::Result<Frame<'a>>;

    #[cfg(windows)]
    fn is_gdi(&self) -> bool;
    #[cfg(windows)]
    fn set_gdi(&mut self) -> bool;

    #[cfg(feature = "vram")]
    fn device(&self) -> AdapterDevice;

    #[cfg(feature = "vram")]
    fn set_output_texture(&mut self, texture: bool);
}

#[derive(Debug, Clone, Copy)]
pub struct AdapterDevice {
    pub device: *mut c_void,
    pub vendor_id: ::std::os::raw::c_uint,
    pub luid: i64,
}

impl Default for AdapterDevice {
    fn default() -> Self {
        Self {
            device: std::ptr::null_mut(),
            vendor_id: Default::default(),
            luid: Default::default(),
        }
    }
}

pub trait TraitPixelBuffer {
    fn data(&self) -> &[u8];

    fn width(&self) -> usize;

    fn height(&self) -> usize;

    fn stride(&self) -> Vec<usize>;

    fn pixfmt(&self) -> Pixfmt;
}

#[cfg(not(any(target_os = "ios")))]
pub enum Frame<'a> {
    PixelBuffer(PixelBuffer<'a>),
    Texture((*mut c_void, usize)),
}

#[cfg(not(any(target_os = "ios")))]
impl Frame<'_> {
    pub fn valid<'a>(&'a self) -> bool {
        match self {
            Frame::PixelBuffer(pixelbuffer) => !pixelbuffer.data().is_empty(),
            Frame::Texture((texture, _)) => !texture.is_null(),
        }
    }

    pub fn to<'a>(
        &'a self,
        yuvfmt: EncodeYuvFormat,
        yuv: &'a mut Vec<u8>,
        mid_data: &mut Vec<u8>,
    ) -> ResultType<EncodeInput<'a>> {
        match self {
            Frame::PixelBuffer(pixelbuffer) => {
                convert_to_yuv(&pixelbuffer, yuvfmt, yuv, mid_data)?;
                Ok(EncodeInput::YUV(yuv))
            }
            Frame::Texture(texture) => Ok(EncodeInput::Texture(*texture)),
        }
    }
}

pub enum EncodeInput<'a> {
    YUV(&'a [u8]),
    Texture((*mut c_void, usize)),
    #[cfg(all(windows, feature = "vram"))]
    Repeat,
}

impl<'a> EncodeInput<'a> {
    pub fn yuv(&self) -> ResultType<&'_ [u8]> {
        match self {
            Self::YUV(f) => Ok(f),
            _ => bail!("not pixelfbuffer frame"),
        }
    }

    pub fn texture(&self) -> ResultType<(*mut c_void, usize)> {
        match self {
            Self::Texture(f) => Ok(*f),
            _ => bail!("not texture frame"),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Pixfmt {
    BGRA,
    RGBA,
    RGB565LE,
    I420,
    NV12,
    I444,
}

impl Pixfmt {
    pub fn bpp(&self) -> usize {
        match self {
            Pixfmt::BGRA | Pixfmt::RGBA => 32,
            Pixfmt::RGB565LE => 16,
            Pixfmt::I420 | Pixfmt::NV12 => 12,
            Pixfmt::I444 => 24,
        }
    }

    pub fn bytes_per_pixel(&self) -> usize {
        (self.bpp() + 7) / 8
    }
}

#[derive(Debug, Clone)]
pub struct EncodeYuvFormat {
    pub pixfmt: Pixfmt,
    pub w: usize,
    pub h: usize,
    pub stride: Vec<usize>,
    pub u: usize,
    pub v: usize,
}

#[cfg(x11)]
#[inline]
pub fn is_x11() -> bool {
    base::platform::linux::is_x11_or_headless()
}

#[cfg(x11)]
#[inline]
pub fn is_cursor_embedded() -> bool {
    if is_x11() {
        x11::IS_CURSOR_EMBEDDED
    } else {
        false
    }
}

#[cfg(not(x11))]
#[inline]
pub fn is_cursor_embedded() -> bool {
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecName {
    VP8,
    VP9,
    AV1,
    H264RAM(String),
    H265RAM(String),
    H264VRAM,
    H265VRAM,
}

#[derive(PartialEq, Debug, Clone, Copy)]
pub enum CodecFormat {
    VP8,
    VP9,
    AV1,
    H264,
    H265,
    Unknown,
}

impl From<&VideoFrame> for CodecFormat {
    fn from(it: &VideoFrame) -> Self {
        match it.union {
            Some(video_frame::Union::Vp8s(_)) => CodecFormat::VP8,
            Some(video_frame::Union::Vp9s(_)) => CodecFormat::VP9,
            Some(video_frame::Union::Av1s(_)) => CodecFormat::AV1,
            Some(video_frame::Union::H264s(_)) => CodecFormat::H264,
            Some(video_frame::Union::H265s(_)) => CodecFormat::H265,
            _ => CodecFormat::Unknown,
        }
    }
}

impl From<&video_frame::Union> for CodecFormat {
    fn from(it: &video_frame::Union) -> Self {
        match it {
            video_frame::Union::Vp8s(_) => CodecFormat::VP8,
            video_frame::Union::Vp9s(_) => CodecFormat::VP9,
            video_frame::Union::Av1s(_) => CodecFormat::AV1,
            video_frame::Union::H264s(_) => CodecFormat::H264,
            video_frame::Union::H265s(_) => CodecFormat::H265,
            _ => CodecFormat::Unknown,
        }
    }
}

impl From<&CodecName> for CodecFormat {
    fn from(value: &CodecName) -> Self {
        match value {
            CodecName::VP8 => Self::VP8,
            CodecName::VP9 => Self::VP9,
            CodecName::AV1 => Self::AV1,
            CodecName::H264RAM(_) | CodecName::H264VRAM => Self::H264,
            CodecName::H265RAM(_) | CodecName::H265VRAM => Self::H265,
        }
    }
}

impl ToString for CodecFormat {
    fn to_string(&self) -> String {
        match self {
            CodecFormat::VP8 => "VP8".into(),
            CodecFormat::VP9 => "VP9".into(),
            CodecFormat::AV1 => "AV1".into(),
            CodecFormat::H264 => "H264".into(),
            CodecFormat::H265 => "H265".into(),
            CodecFormat::Unknown => "Unknown".into(),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    FailedCall(String),
    BadPtr(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::result::Result<(), std::fmt::Error> {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[macro_export]
macro_rules! generate_call_macro {
    ($func_name:ident, $allow_err:expr) => {
        macro_rules! $func_name {
            ($x:expr) => {{
                let result = unsafe { $x };
                let result_int = unsafe { std::mem::transmute::<_, i32>(result) };
                if result_int != 0 {
                    let message = format!(
                        "errcode={} {}:{}:{}:{}",
                        result_int,
                        module_path!(),
                        file!(),
                        line!(),
                        column!()
                    );
                    if $allow_err {
                        log::warn!("Failed to call {}, {}", stringify!($func_name), message);
                    } else {
                        return Err(crate::Error::FailedCall(message).into());
                    }
                }
                result
            }};
        }
    };
}

#[macro_export]
macro_rules! generate_call_ptr_macro {
    ($func_name:ident) => {
        macro_rules! $func_name {
            ($x:expr) => {{
                let result = unsafe { $x };
                let result_int = unsafe { std::mem::transmute::<_, isize>(result) };
                if result_int == 0 {
                    return Err(crate::Error::BadPtr(format!(
                        "errcode={} {}:{}:{}:{}",
                        result_int,
                        module_path!(),
                        file!(),
                        line!(),
                        column!()
                    ))
                    .into());
                }
                result
            }};
        }
    };
}

pub trait GoogleImage {
    fn width(&self) -> usize;
    fn height(&self) -> usize;
    fn stride(&self) -> Vec<i32>;
    fn planes(&self) -> Vec<*mut u8>;
    fn chroma(&self) -> Chroma;
    fn get_bytes_per_row(w: usize, fmt: ImageFormat, align: usize) -> usize {
        let bytes_per_pixel = match fmt {
            ImageFormat::Raw => 3,
            ImageFormat::ARGB | ImageFormat::ABGR => 4,
        };
        // https://github.com/lemenkov/libyuv/blob/6900494d90ae095d44405cd4cc3f346971fa69c9/source/convert_argb.cc#L128
        // https://github.com/lemenkov/libyuv/blob/6900494d90ae095d44405cd4cc3f346971fa69c9/source/convert_argb.cc#L129
        (w * bytes_per_pixel + align - 1) & !(align - 1)
    }
    // rgb [in/out] fmt and stride must be set in ImageRgb
    fn to(&self, rgb: &mut ImageRgb) {
        rgb.w = self.width();
        rgb.h = self.height();
        let bytes_per_row = Self::get_bytes_per_row(rgb.w, rgb.fmt, rgb.align());
        rgb.raw.resize(rgb.h * bytes_per_row, 0);
        let stride = self.stride();
        let planes = self.planes();
        unsafe {
            let y_ptr = convert::SendConstPtr(planes[0]);
            let u_ptr = convert::SendConstPtr(planes[1]);
            let v_ptr = convert::SendConstPtr(planes[2]);
            let dst_ptr = convert::SendMutPtr(rgb.raw.as_mut_ptr());
            let w = self.width();
            let h = self.height();
            let s0 = stride[0];
            let s1 = stride[1];
            let s2 = stride[2];
            match (self.chroma(), rgb.fmt()) {
                (Chroma::I420, ImageFormat::Raw)
                | (Chroma::I420, ImageFormat::ARGB)
                | (Chroma::I420, ImageFormat::ABGR) => {
                    let f: unsafe extern "C" fn(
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
                        ImageFormat::Raw => super::I420ToRAW,
                        ImageFormat::ARGB => super::I420ToARGB,
                        ImageFormat::ABGR => super::I420ToABGR,
                    };
                    let _ = convert::run_parallel_bands(w, h, |y0, band_h| {
                        let uv_y0 = y0 >> 1;
                        f(
                            y_ptr.0.offset((y0 as isize) * (s0 as isize)),
                            s0,
                            u_ptr.0.offset((uv_y0 as isize) * (s1 as isize)),
                            s1,
                            v_ptr.0.offset((uv_y0 as isize) * (s2 as isize)),
                            s2,
                            dst_ptr.0.add(y0 * bytes_per_row),
                            bytes_per_row as _,
                            w as _,
                            band_h as _,
                        )
                    });
                }
                (Chroma::I444, ImageFormat::ARGB) | (Chroma::I444, ImageFormat::ABGR) => {
                    let f: unsafe extern "C" fn(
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
                        ImageFormat::ARGB => super::I444ToARGB,
                        ImageFormat::ABGR => super::I444ToABGR,
                        ImageFormat::Raw => unreachable!(),
                    };
                    let _ = convert::run_parallel_bands(w, h, |y0, band_h| {
                        f(
                            y_ptr.0.offset((y0 as isize) * (s0 as isize)),
                            s0,
                            u_ptr.0.offset((y0 as isize) * (s1 as isize)),
                            s1,
                            v_ptr.0.offset((y0 as isize) * (s2 as isize)),
                            s2,
                            dst_ptr.0.add(y0 * bytes_per_row),
                            bytes_per_row as _,
                            w as _,
                            band_h as _,
                        )
                    });
                }
                // (Chroma::I444, ImageFormat::Raw), new version libyuv have I444ToRAW
                _ => log::error!("unsupported pixfmt: {:?}", self.chroma()),
            }
        }
    }
    fn data(&self) -> (&[u8], &[u8], &[u8]) {
        unsafe {
            let stride = self.stride();
            let planes = self.planes();
            let h = (self.height() as usize + 1) & !1;
            let n = stride[0] as usize * h;
            let y = slice::from_raw_parts(planes[0], n);
            let n = stride[1] as usize * (h >> 1);
            let u = slice::from_raw_parts(planes[1], n);
            let v = slice::from_raw_parts(planes[2], n);
            (y, u, v)
        }
    }
}

#[cfg(target_os = "android")]
pub fn screen_size() -> (u16, u16, u16) {
    SCREEN_SIZE.lock().unwrap().clone()
}

#[cfg(target_os = "android")]
pub fn is_start() -> Option<bool> {
    android::is_start()
}

#[cfg(test)]
pub(crate) fn parallel_i420_to_rgb(
    y: &[u8],
    sy: i32,
    u: &[u8],
    su: i32,
    v: &[u8],
    sv: i32,
    dst: &mut [u8],
    dst_stride: i32,
    w: usize,
    h: usize,
    fmt: ImageFormat,
) {
    let f: unsafe extern "C" fn(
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
    ) -> i32 = match fmt {
        ImageFormat::Raw => super::I420ToRAW,
        ImageFormat::ARGB => super::I420ToARGB,
        ImageFormat::ABGR => super::I420ToABGR,
    };
    let y_ptr = convert::SendConstPtr(y.as_ptr());
    let u_ptr = convert::SendConstPtr(u.as_ptr());
    let v_ptr = convert::SendConstPtr(v.as_ptr());
    let dst_ptr = convert::SendMutPtr(dst.as_mut_ptr());
    convert::run_parallel_bands(w, h, |y0, band_h| unsafe {
        let uv_y0 = y0 >> 1;
        f(
            y_ptr.0.offset((y0 as isize) * (sy as isize)),
            sy,
            u_ptr.0.offset((uv_y0 as isize) * (su as isize)),
            su,
            v_ptr.0.offset((uv_y0 as isize) * (sv as isize)),
            sv,
            dst_ptr.0.offset((y0 as isize) * (dst_stride as isize)),
            dst_stride,
            w as _,
            band_h as _,
        )
    })
    .unwrap();
}

#[cfg(test)]
mod common_perf_tests {
    use super::*;

    #[test]
    fn would_block_if_equal_handles_static_partial_and_tail_bytes() {
        let mut old = Vec::new();
        let mut frame = vec![0x11u8; 4096 * 4 + 137];
        assert!(would_block_if_equal(&mut old, &frame).is_ok());
        assert_eq!(old, frame);

        // Identical frame returns WouldBlock.
        assert_eq!(
            would_block_if_equal(&mut old, &frame).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // Partial page update in the middle + tail remainder both propagate.
        frame[4096 * 2 + 17] = 0x99;
        assert!(would_block_if_equal(&mut old, &frame).is_ok());
        assert_eq!(old, frame);

        let last = frame.len() - 1;
        frame[last] = 0xEE;
        assert!(would_block_if_equal(&mut old, &frame).is_ok());
        assert_eq!(old, frame);
    }

    #[test]
    fn would_block_if_equal_parallel_1080p_and_concurrent() {
        let len = 1920 * 1080 * 4 + 111;
        let mut old = vec![0x22u8; len];
        let mut frame = old.clone();
        assert_eq!(
            would_block_if_equal(&mut old, &frame).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // Start, middle, and trailing non-page-aligned bytes all synchronize across bands.
        frame[5] = 0xAA;
        frame[len / 2 + 19] = 0xBB;
        frame[len - 1] = 0xCC;
        assert!(would_block_if_equal(&mut old, &frame).is_ok());
        assert_eq!(old, frame);

        // Concurrent calls exercise the inline fallback when the worker pool is busy.
        std::thread::scope(|s| {
            for seed in 1u8..=4u8 {
                s.spawn(move || {
                    let mut o = vec![0u8; len];
                    let mut f = vec![seed; len];
                    assert!(would_block_if_equal(&mut o, &f).is_ok());
                    assert_eq!(o, f);
                    f[len / 3] ^= 0x55;
                    assert!(would_block_if_equal(&mut o, &f).is_ok());
                    assert_eq!(o, f);
                });
            }
        });
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_would_block_if_equal_4k_ab() {
        use std::time::Instant;
        let len = 3840 * 2160 * 4; // 33.18 MB 4K BGRA frame
        let base = vec![0x2Au8; len];
        let mut partial = base.clone();
        // Dirty 5% of screen (cursor + active window region).
        for b in &mut partial[..len / 20] {
            *b ^= 0xFF;
        }
        const ITERS: usize = 60;

        let mut old_legacy = base.clone();
        let t0 = Instant::now();
        for _ in 0..ITERS {
            old_legacy.copy_from_slice(&base);
            if partial != old_legacy {
                old_legacy.clear();
                old_legacy.extend_from_slice(&partial);
            }
        }
        let legacy_ms = t0.elapsed().as_secs_f64() * 1e3 / ITERS as f64;

        let mut old_new = base.clone();
        let t1 = Instant::now();
        for _ in 0..ITERS {
            old_new[..len / 20].copy_from_slice(&base[..len / 20]);
            let _ = would_block_if_equal(&mut old_new, &partial);
        }
        let new_ms = t1.elapsed().as_secs_f64() * 1e3 / ITERS as f64;
        println!(
            "BENCH would_block_if_equal 4K 5%-dirty ({ITERS}x): legacy_full_copy={legacy_ms:.2}ms vs page_dirty_copy={new_ms:.2}ms ({:.2}x)",
            legacy_ms / new_ms.max(1e-9)
        );
    }
}
