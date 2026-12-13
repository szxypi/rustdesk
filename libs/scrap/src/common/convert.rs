#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]
#![allow(improper_ctypes)]
#![allow(dead_code)]

include!(concat!(env!("OUT_DIR"), "/yuv_ffi.rs"));

#[cfg(not(target_os = "ios"))]
use crate::PixelBuffer;
use crate::{generate_call_macro, EncodeYuvFormat, TraitPixelBuffer};
use hbb_common::{bail, log, ResultType};

generate_call_macro!(call_yuv, false);

use std::sync::{
    atomic::{AtomicI32, AtomicUsize, Ordering},
    Condvar, Mutex, OnceLock,
};

// Parallelize at >=1080p where persistent worker dispatch (~2-5 us) is negligible
// compared to single-threaded libyuv conversion (~320-430 us at 1080p).
const PARALLEL_CSC_MIN_PIXELS: usize = 1920 * 1080;
const PARALLEL_CSC_MIN_HEIGHT: usize = 64;
const PARALLEL_CSC_MAX_BANDS: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct SendConstPtr(pub(crate) *const u8);
unsafe impl Send for SendConstPtr {}
unsafe impl Sync for SendConstPtr {}

#[derive(Clone, Copy)]
pub(crate) struct SendMutPtr(pub(crate) *mut u8);
unsafe impl Send for SendMutPtr {}
unsafe impl Sync for SendMutPtr {}

struct ActiveJob {
    generation: u64,
    task_count: usize,
    fn_ptr: unsafe fn(*const (), usize),
    ctx_ptr: usize,
}

struct CscWorkerPool {
    num_workers: usize,
    dispatch_lock: Mutex<()>,
    shared: Mutex<ActiveJob>,
    work_cvar: Condvar,
    done_cvar: Condvar,
    remaining: AtomicUsize,
}

impl CscWorkerPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<&'static CscWorkerPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let num_workers = num_cpus::get().clamp(1, PARALLEL_CSC_MAX_BANDS).saturating_sub(1);
            let pool: &'static CscWorkerPool = Box::leak(Box::new(Self {
                num_workers,
                dispatch_lock: Mutex::new(()),
                shared: Mutex::new(ActiveJob {
                    generation: 0,
                    task_count: 0,
                    fn_ptr: Self::noop_trampoline,
                    ctx_ptr: 0,
                }),
                work_cvar: Condvar::new(),
                done_cvar: Condvar::new(),
                remaining: AtomicUsize::new(0),
            }));
            for worker_idx in 1..=num_workers {
                let _ = std::thread::Builder::new()
                    .name(format!("scrap-csc-{worker_idx}"))
                    .spawn(move || pool.worker_loop(worker_idx));
            }
            pool
        })
    }

    unsafe fn noop_trampoline(_ctx: *const (), _task_idx: usize) {}

    unsafe fn call_trampoline<F: Fn(usize) + Sync>(ctx: *const (), task_idx: usize) {
        let f = &*ctx.cast::<F>();
        f(task_idx);
    }

    fn worker_loop(&self, worker_idx: usize) {
        let mut last_gen = 0u64;
        loop {
            let (gen, task_count, fn_ptr, ctx_ptr) = {
                let mut job = self.shared.lock().unwrap();
                while job.generation == last_gen {
                    job = self.work_cvar.wait(job).unwrap();
                }
                last_gen = job.generation;
                (job.generation, job.task_count, job.fn_ptr, job.ctx_ptr)
            };
            if worker_idx < task_count {
                let step = self.num_workers + 1;
                let mut idx = worker_idx;
                while idx < task_count {
                    unsafe {
                        fn_ptr(ctx_ptr as *const (), idx);
                    }
                    idx += step;
                }
                if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                    let _guard = self.shared.lock().unwrap();
                    self.done_cvar.notify_one();
                }
            }
            let _ = gen;
        }
    }

    fn dispatch<F: Fn(usize) + Sync>(&self, task_count: usize, f: F) {
        if task_count <= 1 || self.num_workers == 0 {
            for idx in 0..task_count {
                f(idx);
            }
            return;
        }
        // Run inline if another display/thread already holds the pool to prevent contention.
        let Ok(_dispatch_guard) = self.dispatch_lock.try_lock() else {
            for idx in 0..task_count {
                f(idx);
            }
            return;
        };
        let active_workers = self.num_workers.min(task_count - 1);
        self.remaining.store(active_workers, Ordering::Release);
        {
            let mut job = self.shared.lock().unwrap();
            job.generation = job.generation.wrapping_add(1);
            job.task_count = task_count;
            job.fn_ptr = Self::call_trampoline::<F>;
            job.ctx_ptr = (&f as *const F) as usize;
            self.work_cvar.notify_all();
        }

        // Wait for all active workers on Drop so even a panic on caller tasks cannot
        // invalidate `&f` while workers are still executing.
        struct WaitWorkersGuard<'a>(&'a CscWorkerPool);
        impl Drop for WaitWorkersGuard<'_> {
            fn drop(&mut self) {
                if self.0.remaining.load(Ordering::Acquire) > 0 {
                    let mut job = self.0.shared.lock().unwrap();
                    while self.0.remaining.load(Ordering::Acquire) > 0 {
                        job = self.0.done_cvar.wait(job).unwrap();
                    }
                }
            }
        }
        let _wait_guard = WaitWorkersGuard(self);

        let step = self.num_workers + 1;
        let mut idx = 0usize;
        while idx < task_count {
            f(idx);
            idx += step;
        }
    }
}

#[inline]
pub(crate) fn csc_band_count(width: usize, height: usize) -> usize {
    if width.saturating_mul(height) < PARALLEL_CSC_MIN_PIXELS || height < PARALLEL_CSC_MIN_HEIGHT {
        return 1;
    }
    num_cpus::get().clamp(1, PARALLEL_CSC_MAX_BANDS)
}

#[inline]
pub(crate) fn csc_max_workers() -> usize {
    num_cpus::get().clamp(1, PARALLEL_CSC_MAX_BANDS)
}

#[inline]
pub(crate) fn csc_band_range(height: usize, band: usize, bands: usize) -> (usize, usize) {
    let y0 = (height * band / bands) & !1;
    let y1 = if band + 1 == bands {
        height
    } else {
        (height * (band + 1) / bands) & !1
    };
    (y0, y1)
}

#[inline]
pub(crate) fn run_parallel_tasks<F>(task_count: usize, f: F)
where
    F: Fn(usize, usize) + Sync,
{
    if task_count <= 1 {
        if task_count == 1 {
            f(0, 1);
        }
        return;
    }
    CscWorkerPool::global().dispatch(task_count, |idx| f(idx, task_count));
}

#[inline]
pub(crate) fn run_parallel_bands<F>(width: usize, height: usize, f: F) -> ResultType<()>
where
    F: Fn(usize, usize) -> i32 + Sync,
{
    let bands = csc_band_count(width, height);
    if bands <= 1 {
        let rc = f(0, height);
        if rc != 0 {
            bail!("libyuv conversion failed: errcode={rc}");
        }
        return Ok(());
    }
    let err_code = AtomicI32::new(0);
    run_parallel_tasks(bands, |band, total| {
        let (y0, y1) = csc_band_range(height, band, total);
        if y1 > y0 {
            let rc = f(y0, y1 - y0);
            if rc != 0 {
                let _ = err_code.compare_exchange(0, rc, Ordering::Relaxed, Ordering::Relaxed);
            }
        }
    });
    let err = err_code.load(Ordering::Relaxed);
    if err != 0 {
        bail!("libyuv parallel conversion failed: errcode={err}");
    }
    Ok(())
}

#[cfg(not(target_os = "ios"))]
pub fn convert_to_yuv(
    captured: &PixelBuffer,
    dst_fmt: EncodeYuvFormat,
    dst: &mut Vec<u8>,
    mid_data: &mut Vec<u8>,
) -> ResultType<()> {
    let src = captured.data();
    let src_stride = captured.stride();
    let src_pixfmt = captured.pixfmt();
    let src_width = captured.width();
    let src_height = captured.height();
    if src_width > dst_fmt.w || src_height > dst_fmt.h {
        bail!(
            "src rect > dst rect: ({src_width}, {src_height}) > ({},{})",
            dst_fmt.w,
            dst_fmt.h
        );
    }
    if src_pixfmt == crate::Pixfmt::BGRA
        || src_pixfmt == crate::Pixfmt::RGBA
        || src_pixfmt == crate::Pixfmt::RGB565LE
    {
        // stride is calculated, not real, so we need to check it
        if src_stride[0] < src_width * src_pixfmt.bytes_per_pixel() {
            bail!(
                "src_stride too small: {} < {}",
                src_stride[0],
                src_width * src_pixfmt.bytes_per_pixel()
            );
        }
        if src.len() < src_stride[0] * src_height {
            bail!(
                "wrong src len, {} < {} * {}",
                src.len(),
                src_stride[0],
                src_height
            );
        }
    }
    let align = |x: usize| (x + 63) / 64 * 64;

    match (src_pixfmt, dst_fmt.pixfmt) {
        (crate::Pixfmt::BGRA, crate::Pixfmt::I420)
        | (crate::Pixfmt::RGBA, crate::Pixfmt::I420)
        | (crate::Pixfmt::RGB565LE, crate::Pixfmt::I420) => {
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_uv = dst_fmt.stride[1];
            dst.resize(dst_fmt.h * dst_stride_y * 2, 0); // waste some memory to ensure memory safety
            let dst_y = dst.as_mut_ptr();
            let dst_u = dst[dst_fmt.u..].as_mut_ptr();
            let dst_v = dst[dst_fmt.v..].as_mut_ptr();
            let f: unsafe extern "C" fn(
                *const u8,
                std::os::raw::c_int,
                *mut u8,
                std::os::raw::c_int,
                *mut u8,
                std::os::raw::c_int,
                *mut u8,
                std::os::raw::c_int,
                std::os::raw::c_int,
                std::os::raw::c_int,
            ) -> std::os::raw::c_int = match src_pixfmt {
                crate::Pixfmt::BGRA => ARGBToI420,
                crate::Pixfmt::RGBA => ABGRToI420,
                crate::Pixfmt::RGB565LE => RGB565ToI420,
                _ => bail!("unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}", dst_fmt.pixfmt),
            };
            let src_ptr = SendConstPtr(src.as_ptr());
            let dst_y_ptr = SendMutPtr(dst_y);
            let dst_u_ptr = SendMutPtr(dst_u);
            let dst_v_ptr = SendMutPtr(dst_v);
            let src_s = src_stride[0];
            run_parallel_bands(src_width, src_height, |y0, band_h| unsafe {
                let uv_y0 = y0 >> 1;
                f(
                    src_ptr.0.add(y0 * src_s),
                    src_s as _,
                    dst_y_ptr.0.add(y0 * dst_stride_y),
                    dst_stride_y as _,
                    dst_u_ptr.0.add(uv_y0 * dst_stride_uv),
                    dst_stride_uv as _,
                    dst_v_ptr.0.add(uv_y0 * dst_stride_uv),
                    dst_stride_uv as _,
                    src_width as _,
                    band_h as _,
                )
            })?;
        }
        (crate::Pixfmt::BGRA, crate::Pixfmt::NV12)
        | (crate::Pixfmt::RGBA, crate::Pixfmt::NV12)
        | (crate::Pixfmt::RGB565LE, crate::Pixfmt::NV12) => {
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_uv = dst_fmt.stride[1];
            dst.resize(
                align(dst_fmt.h) * (align(dst_stride_y) + align(dst_stride_uv / 2)),
                0,
            );
            let dst_y = dst.as_mut_ptr();
            let dst_uv = dst[dst_fmt.u..].as_mut_ptr();
            let (input, input_stride) = match src_pixfmt {
                crate::Pixfmt::BGRA => (src.as_ptr(), src_stride[0]),
                crate::Pixfmt::RGBA => (src.as_ptr(), src_stride[0]),
                crate::Pixfmt::RGB565LE => {
                    let mid_stride = src_width * 4;
                    mid_data.resize(mid_stride * src_height, 0);
                    call_yuv!(RGB565ToARGB(
                        src.as_ptr(),
                        src_stride[0] as _,
                        mid_data.as_mut_ptr(),
                        mid_stride as _,
                        src_width as _,
                        src_height as _,
                    ));
                    (mid_data.as_ptr(), mid_stride)
                }
                _ => bail!("unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}", dst_fmt.pixfmt),
            };
            let f: unsafe extern "C" fn(
                *const u8,
                std::os::raw::c_int,
                *mut u8,
                std::os::raw::c_int,
                *mut u8,
                std::os::raw::c_int,
                std::os::raw::c_int,
                std::os::raw::c_int,
            ) -> std::os::raw::c_int = match src_pixfmt {
                crate::Pixfmt::BGRA => ARGBToNV12,
                crate::Pixfmt::RGBA => ABGRToNV12,
                crate::Pixfmt::RGB565LE => ARGBToNV12,
                _ => bail!("unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}", dst_fmt.pixfmt),
            };
            let src_ptr = SendConstPtr(input);
            let dst_y_ptr = SendMutPtr(dst_y);
            let dst_uv_ptr = SendMutPtr(dst_uv);
            run_parallel_bands(src_width, src_height, |y0, band_h| unsafe {
                let uv_y0 = y0 >> 1;
                f(
                    src_ptr.0.add(y0 * input_stride),
                    input_stride as _,
                    dst_y_ptr.0.add(y0 * dst_stride_y),
                    dst_stride_y as _,
                    dst_uv_ptr.0.add(uv_y0 * dst_stride_uv),
                    dst_stride_uv as _,
                    src_width as _,
                    band_h as _,
                )
            })?;
        }
        (crate::Pixfmt::BGRA, crate::Pixfmt::I444)
        | (crate::Pixfmt::RGBA, crate::Pixfmt::I444)
        | (crate::Pixfmt::RGB565LE, crate::Pixfmt::I444) => {
            let dst_stride_y = dst_fmt.stride[0];
            let dst_stride_u = dst_fmt.stride[1];
            let dst_stride_v = dst_fmt.stride[2];
            dst.resize(
                align(dst_fmt.h)
                    * (align(dst_stride_y) + align(dst_stride_u) + align(dst_stride_v)),
                0,
            );
            let dst_y = dst.as_mut_ptr();
            let dst_u = dst[dst_fmt.u..].as_mut_ptr();
            let dst_v = dst[dst_fmt.v..].as_mut_ptr();
            let (input, input_stride) = match src_pixfmt {
                crate::Pixfmt::BGRA => (src.as_ptr(), src_stride[0]),
                crate::Pixfmt::RGBA => {
                    mid_data.resize(src.len(), 0);
                    call_yuv!(ABGRToARGB(
                        src.as_ptr(),
                        src_stride[0] as _,
                        mid_data.as_mut_ptr(),
                        src_stride[0] as _,
                        src_width as _,
                        src_height as _,
                    ));
                    (mid_data.as_ptr(), src_stride[0])
                }
                crate::Pixfmt::RGB565LE => {
                    let mid_stride = src_width * 4;
                    mid_data.resize(mid_stride * src_height, 0);
                    call_yuv!(RGB565ToARGB(
                        src.as_ptr(),
                        src_stride[0] as _,
                        mid_data.as_mut_ptr(),
                        mid_stride as _,
                        src_width as _,
                        src_height as _,
                    ));
                    (mid_data.as_ptr(), mid_stride)
                }
                _ => bail!("unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}", dst_fmt.pixfmt),
            };

            let src_ptr = SendConstPtr(input);
            let dst_y_ptr = SendMutPtr(dst_y);
            let dst_u_ptr = SendMutPtr(dst_u);
            let dst_v_ptr = SendMutPtr(dst_v);
            run_parallel_bands(src_width, src_height, |y0, band_h| unsafe {
                ARGBToI444(
                    src_ptr.0.add(y0 * input_stride),
                    input_stride as _,
                    dst_y_ptr.0.add(y0 * dst_stride_y),
                    dst_stride_y as _,
                    dst_u_ptr.0.add(y0 * dst_stride_u),
                    dst_stride_u as _,
                    dst_v_ptr.0.add(y0 * dst_stride_v),
                    dst_stride_v as _,
                    src_width as _,
                    band_h as _,
                )
            })?;
        }
        _ => {
            bail!("unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}", dst_fmt.pixfmt);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "ios"))]
pub fn convert(captured: &PixelBuffer, pixfmt: crate::Pixfmt, dst: &mut Vec<u8>) -> ResultType<()> {
    if captured.pixfmt() == pixfmt {
        dst.extend_from_slice(captured.data());
        return Ok(());
    }

    let src = captured.data();
    let src_stride = captured.stride();
    let src_pixfmt = captured.pixfmt();
    let src_width = captured.width();
    let src_height = captured.height();

    match (src_pixfmt, pixfmt) {
        (crate::Pixfmt::BGRA, crate::Pixfmt::RGBA) | (crate::Pixfmt::RGBA, crate::Pixfmt::BGRA) => {
            dst.resize(src.len(), 0);
            let src_ptr = SendConstPtr(src.as_ptr());
            let dst_ptr = SendMutPtr(dst.as_mut_ptr());
            let stride = src_stride[0];
            run_parallel_bands(src_width, src_height, |y0, band_h| unsafe {
                ABGRToARGB(
                    src_ptr.0.add(y0 * stride),
                    stride as _,
                    dst_ptr.0.add(y0 * stride),
                    stride as _,
                    src_width as _,
                    band_h as _,
                )
            })?;
        }
        _ => {
            bail!("unsupported pixfmt conversion: {src_pixfmt:?} -> {:?}", pixfmt);
        }
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "ios")))]
mod tests {
    use super::*;
    use crate::{ImageFormat, ImageRgb};

    fn make_pattern_bgra(w: usize, h: usize) -> Vec<u8> {
        let mut buf = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 4;
                buf[idx] = ((x * 3 + y) & 0xFF) as u8;
                buf[idx + 1] = ((x + y * 5) & 0xFF) as u8;
                buf[idx + 2] = ((x ^ y) & 0xFF) as u8;
                buf[idx + 3] = 255;
            }
        }
        buf
    }

    #[test]
    fn parallel_bgra_to_i420_and_nv12_match_single_thread_bit_exact() {
        for (w, h) in [(1920usize, 1080usize), (2560usize, 1440usize)] {
            let bgra = make_pattern_bgra(w, h);
            let stride_y = w;
            let stride_uv = w / 2;
            let fmt_i420 = EncodeYuvFormat {
                pixfmt: crate::Pixfmt::I420,
                w,
                h,
                stride: vec![stride_y, stride_uv, stride_uv],
                u: stride_y * h,
                v: stride_y * h + stride_uv * (h / 2),
            };
            let mut par_i420 = Vec::new();
            let mut mid = Vec::new();
            let pb = PixelBuffer::new(&bgra, crate::Pixfmt::BGRA, w, h);
            convert_to_yuv(&pb, fmt_i420.clone(), &mut par_i420, &mut mid).unwrap();

            let mut seq_i420 = vec![0u8; h * stride_y * 2];
            unsafe {
                assert_eq!(
                    ARGBToI420(
                        bgra.as_ptr(),
                        (w * 4) as _,
                        seq_i420.as_mut_ptr(),
                        stride_y as _,
                        seq_i420[fmt_i420.u..].as_mut_ptr(),
                        stride_uv as _,
                        seq_i420[fmt_i420.v..].as_mut_ptr(),
                        stride_uv as _,
                        w as _,
                        h as _,
                    ),
                    0
                );
            }
            assert_eq!(par_i420, seq_i420);

            // Also verify NV12 bit-exactness.
            let fmt_nv12 = EncodeYuvFormat {
                pixfmt: crate::Pixfmt::NV12,
                w,
                h,
                stride: vec![w, w],
                u: w * h,
                v: 0,
            };
            let mut par_nv12 = Vec::new();
            convert_to_yuv(&pb, fmt_nv12.clone(), &mut par_nv12, &mut mid).unwrap();
            let mut seq_nv12 = vec![0u8; par_nv12.len()];
            unsafe {
                assert_eq!(
                    ARGBToNV12(
                        bgra.as_ptr(),
                        (w * 4) as _,
                        seq_nv12.as_mut_ptr(),
                        w as _,
                        seq_nv12[fmt_nv12.u..].as_mut_ptr(),
                        w as _,
                        w as _,
                        h as _,
                    ),
                    0
                );
            }
            assert_eq!(par_nv12, seq_nv12);

            // Also verify decode-side I420 -> ARGB parallel vs single-thread bit-exactness.
            let mut par_rgb = ImageRgb::new(ImageFormat::ARGB, 1);
            par_rgb.w = w;
            par_rgb.h = h;
            par_rgb.raw.resize(w * h * 4, 0);
            crate::common::parallel_i420_to_rgb(
                &seq_i420,
                stride_y as i32,
                &seq_i420[fmt_i420.u..],
                stride_uv as i32,
                &seq_i420[fmt_i420.v..],
                stride_uv as i32,
                &mut par_rgb.raw,
                (w * 4) as i32,
                w,
                h,
                ImageFormat::ARGB,
            );
            let mut seq_rgb = vec![0u8; w * h * 4];
            unsafe {
                assert_eq!(
                    I420ToARGB(
                        seq_i420.as_ptr(),
                        stride_y as _,
                        seq_i420[fmt_i420.u..].as_ptr(),
                        stride_uv as _,
                        seq_i420[fmt_i420.v..].as_ptr(),
                        stride_uv as _,
                        seq_rgb.as_mut_ptr(),
                        (w * 4) as _,
                        w as _,
                        h as _,
                    ),
                    0
                );
            }
            assert_eq!(par_rgb.raw, seq_rgb);
        }
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_csc_2k_4k_ab() {
        use std::time::Instant;
        for (label, w, h, iters) in [
            ("1080p", 1920usize, 1080usize, 80usize),
            ("2K", 2560usize, 1440usize, 60usize),
            ("4K", 3840usize, 2160usize, 40usize),
        ] {
            let bgra = make_pattern_bgra(w, h);
            let stride_y = w;
            let stride_uv = w / 2;
            let fmt = EncodeYuvFormat {
                pixfmt: crate::Pixfmt::I420,
                w,
                h,
                stride: vec![stride_y, stride_uv, stride_uv],
                u: stride_y * h,
                v: stride_y * h + stride_uv * (h / 2),
            };
            let pb = PixelBuffer::new(&bgra, crate::Pixfmt::BGRA, w, h);
            let mut yuv = vec![0u8; h * stride_y * 2];
            let mut mid = Vec::new();
            let mut rgb = vec![0u8; w * h * 4];

            // Warm up
            convert_to_yuv(&pb, fmt.clone(), &mut yuv, &mut mid).unwrap();

            let t0 = Instant::now();
            for _ in 0..iters {
                unsafe {
                    ARGBToI420(
                        bgra.as_ptr(),
                        (w * 4) as _,
                        yuv.as_mut_ptr(),
                        stride_y as _,
                        yuv[fmt.u..].as_mut_ptr(),
                        stride_uv as _,
                        yuv[fmt.v..].as_mut_ptr(),
                        stride_uv as _,
                        w as _,
                        h as _,
                    );
                }
            }
            let seq_enc_ms = t0.elapsed().as_secs_f64() * 1e3 / iters as f64;

            let t1 = Instant::now();
            for _ in 0..iters {
                convert_to_yuv(&pb, fmt.clone(), &mut yuv, &mut mid).unwrap();
            }
            let par_enc_ms = t1.elapsed().as_secs_f64() * 1e3 / iters as f64;

            let t2 = Instant::now();
            for _ in 0..iters {
                unsafe {
                    I420ToARGB(
                        yuv.as_ptr(),
                        stride_y as _,
                        yuv[fmt.u..].as_ptr(),
                        stride_uv as _,
                        yuv[fmt.v..].as_ptr(),
                        stride_uv as _,
                        rgb.as_mut_ptr(),
                        (w * 4) as _,
                        w as _,
                        h as _,
                    );
                }
            }
            let seq_dec_ms = t2.elapsed().as_secs_f64() * 1e3 / iters as f64;

            let t3 = Instant::now();
            for _ in 0..iters {
                crate::common::parallel_i420_to_rgb(
                    &yuv,
                    stride_y as i32,
                    &yuv[fmt.u..],
                    stride_uv as i32,
                    &yuv[fmt.v..],
                    stride_uv as i32,
                    &mut rgb,
                    (w * 4) as i32,
                    w,
                    h,
                    ImageFormat::ARGB,
                );
            }
            let par_dec_ms = t3.elapsed().as_secs_f64() * 1e3 / iters as f64;

            println!(
                "BENCH CSC {label} ({w}x{h}, {} bands): BGRA->I420 seq={seq_enc_ms:.2}ms vs par={par_enc_ms:.2}ms ({:.2}x) | I420->ARGB seq={seq_dec_ms:.2}ms vs par={par_dec_ms:.2}ms ({:.2}x)",
                csc_band_count(w, h),
                seq_enc_ms / par_enc_ms.max(1e-9),
                seq_dec_ms / par_dec_ms.max(1e-9),
            );
        }
    }
}
