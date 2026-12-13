use std::{
    cell::RefCell,
    convert::TryFrom,
    io::{self, Read},
};
use zstd::bulk::{Compressor, Decompressor};

const MAX_DECOMPRESSED_SIZE: usize = 256 * 1024 * 1024;

// The library supports regular compression levels from 1 up to ZSTD_maxCLevel(),
// which is currently 22. Levels >= 20
// Default level is ZSTD_CLEVEL_DEFAULT==3.
// value 0 means default, which is controlled by ZSTD_CLEVEL_DEFAULT
thread_local! {
    static COMPRESSOR: RefCell<io::Result<Compressor<'static>>> = RefCell::new(Compressor::new(crate::config::COMPRESS_LEVEL));
    static DECOMPRESSOR: RefCell<io::Result<Decompressor<'static>>> = RefCell::new(Decompressor::new());
}

pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    COMPRESSOR.with(|c| {
        if let Ok(mut c) = c.try_borrow_mut() {
            match &mut *c {
                Ok(c) => match c.compress(data) {
                    Ok(res) => out = res,
                    Err(err) => {
                        crate::log::debug!("Failed to compress: {}", err);
                    }
                },
                Err(err) => {
                    crate::log::debug!("Failed to get compressor: {}", err);
                }
            }
        }
    });
    out
}

pub fn compress_with_level(data: &[u8], level: i32) -> Vec<u8> {
    if level == crate::config::COMPRESS_LEVEL {
        return compress(data);
    }
    Compressor::new(level)
        .and_then(|mut c| c.compress(data))
        .unwrap_or_default()
}

pub fn decompress(data: &[u8]) -> Vec<u8> {
    decompress_with_limit(data, MAX_DECOMPRESSED_SIZE).unwrap_or_default()
}

fn decompress_streaming_with_limit(data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    // Cursor<&[u8]> already implements BufRead, avoiding Decoder::new's 128 KiB BufReader alloc.
    let decoder = zstd::Decoder::with_buffer(io::Cursor::new(data))?;
    let mut output = Vec::new();
    decoder
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut output)?;
    if output.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decompressed data exceeds size limit",
        ));
    }
    Ok(output)
}

fn decompress_with_limit(data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    // Single-frame fast path: reuse thread-local DCtx + exact preallocation (zero BufReader,
    // zero DCtx setup/teardown, zero Vec growth copies).
    if zstd::zstd_safe::find_frame_compressed_size(data) == Ok(data.len()) {
        if let Ok(Some(exact_u64)) = zstd::zstd_safe::get_frame_content_size(data) {
            let exact = usize::try_from(exact_u64).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decompressed data exceeds size limit",
                )
            })?;
            if exact > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decompressed data exceeds size limit",
                ));
            }
            let bulk_res = DECOMPRESSOR.with(|d| -> Option<io::Result<Vec<u8>>> {
                let Ok(mut guard) = d.try_borrow_mut() else {
                    return None;
                };
                let Ok(decompressor) = &mut *guard else {
                    return None;
                };
                let mut output = Vec::with_capacity(exact);
                Some(
                    decompressor
                        .decompress_to_buffer(data, &mut output)
                        .map(|_| output),
                )
            });
            if let Some(res) = bulk_res {
                return res;
            }
        }
    }
    decompress_streaming_with_limit(data, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_data_larger_than_limit() {
        let compressed = zstd::encode_all(&vec![0u8; 1025][..], 0).unwrap();
        assert!(decompress_with_limit(&compressed, 1024).is_err());
    }

    #[test]
    fn accepts_data_at_limit() {
        let input = vec![0u8; 1024];
        let compressed = zstd::encode_all(&input[..], 0).unwrap();
        assert_eq!(
            decompress_with_limit(&compressed, input.len()).unwrap(),
            input
        );
    }

    #[test]
    fn roundtrips_empty_512k_streaming_and_concatenated_frames() {
        assert!(decompress(&[]).is_empty());

        let empty_compressed = compress(&[]);
        assert!(decompress(&empty_compressed).is_empty());

        let mut payload = vec![0u8; 512 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31) ^ (i >> 7)) as u8;
        }
        let compressed = compress(&payload);
        assert_eq!(decompress(&compressed), payload);

        // Streaming frame without frame content size in header falls back cleanly.
        let streaming = zstd::encode_all(&payload[..16384], 1).unwrap();
        assert_eq!(decompress(&streaming), payload[..16384]);

        // Concatenated two frames fall back cleanly.
        let mut concat = compress(&payload[..8192]);
        concat.extend_from_slice(&compress(&payload[8192..16384]));
        assert_eq!(decompress(&concat), payload[..16384]);
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_zstd_decompress_512k_ab() {
        use std::time::Instant;
        let mut payload = vec![0u8; 512 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i % 251) ^ (i / 17)) as u8;
        }
        let compressed = compress(&payload);
        const ITERS: usize = 500;

        // Warm thread-local DCtx.
        let _ = decompress(&compressed);

        let t0 = Instant::now();
        for _ in 0..ITERS {
            let decoder = zstd::Decoder::new(&compressed[..]).unwrap();
            let mut out = Vec::new();
            decoder
                .take((MAX_DECOMPRESSED_SIZE + 1) as u64)
                .read_to_end(&mut out)
                .unwrap();
            assert_eq!(out.len(), payload.len());
        }
        let legacy_us = t0.elapsed().as_secs_f64() * 1e6 / ITERS as f64;

        let t1 = Instant::now();
        for _ in 0..ITERS {
            let out = decompress(&compressed);
            assert_eq!(out.len(), payload.len());
        }
        let fast_us = t1.elapsed().as_secs_f64() * 1e6 / ITERS as f64;

        println!(
            "[BENCH zstd decompress 512KiB] legacy={legacy_us:.1} us/blk | bulk_tl={fast_us:.1} us/blk | speedup={:.2}x",
            legacy_us / fast_us.max(1e-9)
        );
    }
}
