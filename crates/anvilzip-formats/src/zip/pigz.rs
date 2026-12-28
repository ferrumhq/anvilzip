use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Seek, Write};
use std::sync::{Condvar, Mutex};

use anvilzip_types::{AnvilZipError, Result};
use flate2::{Compress, Compression, Crc, FlushCompress, Status};

use super::raw_writer::{RawEntryHandle, RawZipWriter};
use crate::common::SlabPool;

pub(super) const PIGZ_BLOCK_SIZE: usize = 1024 * 1024;
pub(super) const PIGZ_MIN_SINGLE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const DEFLATE_WINDOW_SIZE: usize = 32 * 1024;
const MAX_IN_FLIGHT_CAP: usize = 24;
const EMPTY_FINAL_DEFLATE_BLOCK: [u8; 2] = [0x03, 0x00];

struct BlockTask {
    idx: usize,
    input: Vec<u8>,
    dict: Vec<u8>,
    is_last: bool,
}

struct CompressedBlock {
    out: Vec<u8>,
    crc: Crc,
    uncompressed_len: u64,
}

struct PipelineState {
    pending: VecDeque<BlockTask>,
    completed: BTreeMap<usize, CompressedBlock>,
    in_flight: usize,
    producer_done: bool,
    total_blocks: Option<usize>,
    abort: bool,
    first_error: Option<AnvilZipError>,
}

impl PipelineState {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            completed: BTreeMap::new(),
            in_flight: 0,
            producer_done: false,
            total_blocks: None,
            abort: false,
            first_error: None,
        }
    }

    fn record_error(&mut self, err: AnvilZipError) {
        self.abort = true;
        if self.first_error.is_none() {
            self.first_error = Some(err);
        }
    }
}

/// Compresses a single file stream in parallel using Pigz-style independent raw Deflate
/// blocks with a 32 KiB sliding LZ77 dictionary across block boundaries and SIMD CRC32 combine.
///
/// Produces a standard RFC 1951 Deflate stream fully compatible with Windows 11 Explorer.
#[allow(clippy::too_many_arguments)]
pub(super) fn compress_deflate_parallel_to_writer<W: Write + Seek, R: Read + Send>(
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
    prefix: &[u8],
    reader: &mut R,
    expected_file_len: u64,
    level: Compression,
    threads: usize,
    pool: &SlabPool,
) -> Result<(u32, u64)> {
    compress_deflate_parallel_with_block_size(
        zip,
        handle,
        prefix,
        reader,
        expected_file_len,
        level,
        threads,
        pool,
        PIGZ_BLOCK_SIZE,
    )
}

#[allow(clippy::too_many_arguments)]
fn compress_deflate_parallel_with_block_size<W: Write + Seek, R: Read + Send>(
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
    prefix: &[u8],
    reader: &mut R,
    expected_file_len: u64,
    level: Compression,
    threads: usize,
    pool: &SlabPool,
    block_size: usize,
) -> Result<(u32, u64)> {
    let block_size = block_size.max(DEFLATE_WINDOW_SIZE);
    let est_blocks =
        usize::try_from(expected_file_len.div_ceil(block_size as u64).max(1)).unwrap_or(usize::MAX);
    let worker_count = threads.max(1).min(est_blocks);
    let max_in_flight = (worker_count.saturating_mul(2)).clamp(2, MAX_IN_FLIGHT_CAP);

    let shared = (Mutex::new(PipelineState::new()), Condvar::new());
    let mut total_crc = Crc::new();
    let mut total_uncompressed = 0u64;
    let mut writer_err: Option<AnvilZipError> = None;

    let join_results: Vec<Result<()>> =
        std::thread::scope(|scope| {
            let shared_ref = &shared;
            let producer = scope.spawn(move || {
                run_producer(prefix, reader, block_size, max_in_flight, pool, shared_ref);
            });

            let workers: Vec<_> = (0..worker_count)
                .map(|_| {
                    scope.spawn(move || {
                        run_worker(level, pool, shared_ref);
                    })
                })
                .collect();

            // Main thread acts as the ordered sequential writer so RawZipWriter never needs Sync.
            writer_err = run_writer(
                zip,
                handle,
                pool,
                shared_ref,
                &mut total_crc,
                &mut total_uncompressed,
            )
            .err();

            let mut results = Vec::with_capacity(worker_count + 1);
            results.push(
                producer.join().map_err(|_| {
                    AnvilZipError::Io(io::Error::other("pigz producer thread panicked"))
                }),
            );
            for w in workers {
                results.push(w.join().map_err(|_| {
                    AnvilZipError::Io(io::Error::other("pigz worker thread panicked"))
                }));
            }
            results
        });

    let pipeline_err = lock_state(&shared.0).first_error.take();
    if let Some(err) = pipeline_err {
        return Err(err);
    }
    if let Some(err) = writer_err {
        return Err(err);
    }
    for join_res in join_results {
        join_res?;
    }

    Ok((total_crc.sum(), total_uncompressed))
}

fn run_producer<R: Read>(
    prefix: &[u8],
    reader: &mut R,
    block_size: usize,
    max_in_flight: usize,
    pool: &SlabPool,
    shared: &(Mutex<PipelineState>, Condvar),
) {
    let (lock, cvar) = shared;
    let mut prefix_pos = 0usize;
    let mut current = match read_block_slab(prefix, &mut prefix_pos, reader, block_size, pool) {
        Ok(buf) => buf,
        Err(err) => {
            let mut state = lock_state(lock);
            state.record_error(err);
            cvar.notify_all();
            return;
        }
    };

    if current.is_empty() {
        pool.release(current);
        let mut state = lock_state(lock);
        state.producer_done = true;
        state.total_blocks = Some(0);
        cvar.notify_all();
        return;
    }

    let mut idx = 0usize;
    let mut prev_tail: Vec<u8> = Vec::new();

    loop {
        let mut next_block = None;
        let is_last = if current.len() < block_size {
            true
        } else {
            match read_block_slab(prefix, &mut prefix_pos, reader, block_size, pool) {
                Ok(buf) if buf.is_empty() => {
                    pool.release(buf);
                    true
                }
                Ok(buf) => {
                    next_block = Some(buf);
                    false
                }
                Err(err) => {
                    pool.release(current);
                    let mut state = lock_state(lock);
                    state.record_error(err);
                    cvar.notify_all();
                    return;
                }
            }
        };

        let next_tail = if is_last {
            Vec::new()
        } else {
            let tail_start = current.len().saturating_sub(DEFLATE_WINDOW_SIZE);
            current[tail_start..].to_vec()
        };

        let task = BlockTask {
            idx,
            input: current,
            dict: prev_tail,
            is_last,
        };
        idx += 1;
        prev_tail = next_tail;

        {
            let mut state = lock_state(lock);
            while state.in_flight >= max_in_flight && !state.abort {
                state = wait_state(cvar, state);
            }
            if state.abort {
                pool.release(task.input);
                if let Some(buf) = next_block {
                    pool.release(buf);
                }
                return;
            }
            state.in_flight += 1;
            state.pending.push_back(task);
            if is_last {
                state.producer_done = true;
                state.total_blocks = Some(idx);
            }
            cvar.notify_all();
        }

        match next_block {
            Some(buf) => current = buf,
            None => return,
        }
    }
}

fn run_worker(level: Compression, pool: &SlabPool, shared: &(Mutex<PipelineState>, Condvar)) {
    let (lock, cvar) = shared;
    let mut compressor = Compress::new(level, false);

    loop {
        let task = {
            let mut state = lock_state(lock);
            loop {
                if state.abort {
                    return;
                }
                if let Some(task) = state.pending.pop_front() {
                    break task;
                }
                if state.producer_done {
                    return;
                }
                state = wait_state(cvar, state);
            }
        };

        let mut block_crc = Crc::new();
        block_crc.update(&task.input);
        let uncompressed_len = task.input.len() as u64;
        let mut out = pool.acquire((task.input.len() / 2).max(64 * 1024));
        let res = compress_deflate_block(
            &mut compressor,
            &task.input,
            &task.dict,
            task.is_last,
            level,
            &mut out,
        );
        pool.release(task.input);

        match res {
            Ok(()) => {
                let mut state = lock_state(lock);
                if state.abort {
                    pool.release(out);
                    return;
                }
                state.completed.insert(
                    task.idx,
                    CompressedBlock {
                        out,
                        crc: block_crc,
                        uncompressed_len,
                    },
                );
                cvar.notify_all();
            }
            Err(err) => {
                pool.release(out);
                let mut state = lock_state(lock);
                state.record_error(err);
                cvar.notify_all();
                return;
            }
        }
    }
}

fn run_writer<W: Write + Seek>(
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
    pool: &SlabPool,
    shared: &(Mutex<PipelineState>, Condvar),
    total_crc: &mut Crc,
    total_uncompressed: &mut u64,
) -> Result<()> {
    let (lock, cvar) = shared;
    let mut next_to_write = 0usize;

    loop {
        let maybe_block = {
            let mut state = lock_state(lock);
            loop {
                if state.abort {
                    return Ok(());
                }
                if let Some(block) = state.completed.remove(&next_to_write) {
                    state.in_flight = state.in_flight.saturating_sub(1);
                    cvar.notify_all();
                    break Some(block);
                }
                if state.total_blocks == Some(next_to_write) {
                    break None;
                }
                state = wait_state(cvar, state);
            }
        };

        let Some(block) = maybe_block else {
            if next_to_write == 0 {
                zip.write_raw_chunk(handle, &EMPTY_FINAL_DEFLATE_BLOCK)?;
            }
            return Ok(());
        };

        let write_res = zip.write_raw_chunk(handle, &block.out);
        pool.release(block.out);
        if let Err(err) = write_res {
            let mut state = lock_state(lock);
            state.record_error(err);
            cvar.notify_all();
            return Ok(());
        }

        total_crc.combine(&block.crc);
        *total_uncompressed = total_uncompressed.saturating_add(block.uncompressed_len);
        next_to_write += 1;
    }
}

fn read_block_slab<R: Read>(
    prefix: &[u8],
    prefix_pos: &mut usize,
    reader: &mut R,
    block_size: usize,
    pool: &SlabPool,
) -> Result<Vec<u8>> {
    let mut buf = pool.acquire(block_size);
    let mut filled = 0usize;

    if *prefix_pos < prefix.len() {
        let take = (prefix.len() - *prefix_pos).min(block_size);
        buf.extend_from_slice(&prefix[*prefix_pos..*prefix_pos + take]);
        *prefix_pos += take;
        filled = take;
    }

    if filled < block_size {
        buf.resize(block_size, 0);
        while filled < block_size {
            match reader.read(&mut buf[filled..block_size]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    pool.release(buf);
                    return Err(AnvilZipError::Io(err));
                }
            }
        }
        buf.truncate(filled);
    }

    Ok(buf)
}

fn compress_deflate_block(
    compressor: &mut Compress,
    input: &[u8],
    dict: &[u8],
    is_last: bool,
    level: Compression,
    out: &mut Vec<u8>,
) -> Result<()> {
    compressor.reset();
    if !dict.is_empty() && level != Compression::none() {
        compressor.set_dictionary(dict).map_err(|err| {
            AnvilZipError::Io(io::Error::other(format!(
                "deflate set_dictionary failed: {err}"
            )))
        })?;
    }

    let mut offset = 0usize;
    while offset < input.len() {
        if out.capacity() - out.len() < 16 * 1024 {
            out.reserve(64 * 1024);
        }
        let before_in = compressor.total_in();
        let status = compressor
            .compress_vec(&input[offset..], out, FlushCompress::None)
            .map_err(|err| {
                AnvilZipError::Io(io::Error::other(format!("deflate compress failed: {err}")))
            })?;
        let consumed =
            usize::try_from(compressor.total_in().saturating_sub(before_in)).unwrap_or(usize::MAX);
        offset = offset.saturating_add(consumed);
        if matches!(status, Status::BufError) && consumed == 0 {
            out.reserve(64 * 1024);
        }
    }

    let final_flush = if is_last {
        FlushCompress::Finish
    } else {
        FlushCompress::Sync
    };

    loop {
        if out.capacity() - out.len() < 64 * 1024 {
            out.reserve(64 * 1024);
        }
        let status = compressor
            .compress_vec(&[], out, final_flush)
            .map_err(|err| {
                AnvilZipError::Io(io::Error::other(format!("deflate flush failed: {err}")))
            })?;
        if is_last {
            if matches!(status, Status::StreamEnd) {
                break;
            }
        } else if matches!(status, Status::Ok) && out.len() < out.capacity() {
            break;
        }
        out.reserve(64 * 1024);
    }

    Ok(())
}

fn lock_state(mutex: &Mutex<PipelineState>) -> std::sync::MutexGuard<'_, PipelineState> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::warn!("pigz pipeline mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}

fn wait_state<'a>(
    cvar: &Condvar,
    guard: std::sync::MutexGuard<'a, PipelineState>,
) -> std::sync::MutexGuard<'a, PipelineState> {
    match cvar.wait(guard) {
        Ok(g) => g,
        Err(poisoned) => {
            tracing::warn!("pigz pipeline condvar wait poisoned; recovering");
            poisoned.into_inner()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use flate2::read::DeflateDecoder;

    use super::*;
    use crate::zip::pack::raw_writer::{RawZipMethod, ZipEntryHeader};

    fn run_pigz_zip_roundtrip(
        data: &[u8],
        prefix_len: usize,
        block_size: usize,
        level: Compression,
        threads: usize,
    ) -> (Vec<u8>, u32, usize) {
        let prefix = &data[..prefix_len.min(data.len())];
        let mut rest = Cursor::new(&data[prefix.len()..]);
        let pool = SlabPool::new(16, 4 * 1024 * 1024);
        let mut buf = Cursor::new(Vec::new());
        let mut zip = RawZipWriter::new(&mut buf).expect("new writer");
        let meta = ZipEntryHeader {
            name: "payload.bin",
            method: RawZipMethod::Deflate,
            modified_unix_secs: None,
            unix_mode: None,
            is_dir: false,
        };
        let mut handle = zip
            .begin_raw_entry(&meta, data.len() as u64)
            .expect("begin");
        let (crc, written) = compress_deflate_parallel_with_block_size(
            &mut zip,
            &mut handle,
            prefix,
            &mut rest,
            data.len() as u64,
            level,
            threads,
            &pool,
            block_size,
        )
        .expect("pigz compress");
        assert_eq!(written, data.len() as u64);
        zip.finish_raw_entry(handle, crc, written)
            .expect("finish entry");
        zip.finish(&[]).expect("finish zip");

        let mut expected_crc = Crc::new();
        expected_crc.update(data);
        assert_eq!(crc, expected_crc.sum(), "CRC32 mismatch");

        let archive_bytes = buf.into_inner();
        let compressed_size = {
            let mut archive =
                ::zip::ZipArchive::new(Cursor::new(&archive_bytes)).expect("open zip");
            let compressed_size = {
                let mut entry = archive.by_index(0).expect("entry 0");
                let size = usize::try_from(entry.compressed_size()).expect("usize");
                let mut decoded = Vec::new();
                entry.read_to_end(&mut decoded).expect("read zip entry");
                assert_eq!(decoded, data, "ZipArchive roundtrip mismatch");
                size
            };

            // Also validate raw deflate stream directly via flate2::read::DeflateDecoder.
            let mut raw_stream = Vec::new();
            archive
                .by_index_raw(0)
                .expect("raw entry 0")
                .read_to_end(&mut raw_stream)
                .expect("read raw");
            let mut inflater = DeflateDecoder::new(Cursor::new(&raw_stream));
            let mut raw_out = Vec::new();
            inflater.read_to_end(&mut raw_out).expect("inflate raw");
            assert_eq!(raw_out, data, "DeflateDecoder roundtrip mismatch");
            compressed_size
        };

        (archive_bytes, crc, compressed_size)
    }

    #[test]
    fn multi_block_roundtrip_and_levels() {
        let block_size = 64 * 1024;
        let mut data = Vec::with_capacity(block_size * 4 + 137);
        for i in 0..4096usize {
            let line = format!("line-{i:05} anvilzip-pigz-parallel-deflate-stream-block\n");
            data.extend_from_slice(line.as_bytes());
        }
        data.truncate(block_size * 3 + 137);

        for level in [0u32, 1, 6, 9] {
            run_pigz_zip_roundtrip(&data, 16 * 1024, block_size, Compression::new(level), 4);
        }
    }

    #[test]
    fn boundary_sizes_exact_plus_one_and_smaller() {
        let block_size = 64 * 1024;
        let pattern = b"boundary-check-payload-0123456789abcdef\n";
        let full: Vec<u8> = pattern
            .iter()
            .copied()
            .cycle()
            .take(block_size * 2 + 1)
            .collect();

        for len in [
            0usize,
            17,
            block_size - 1,
            block_size,
            block_size + 1,
            block_size * 2,
            block_size * 2 + 1,
        ] {
            run_pigz_zip_roundtrip(
                &full[..len],
                16 * 1024,
                block_size,
                Compression::default(),
                4,
            );
        }
    }

    #[test]
    fn sliding_32k_dictionary_compresses_cross_boundary_pattern() {
        let block_size = 64 * 1024;
        // Build a pseudo-random 24 KiB pattern that repeats right across the 64 KiB block boundary.
        let mut state: u64 = 0xCAFE_BABE_1234_5678;
        let mut unique_24k = Vec::with_capacity(24 * 1024);
        for _ in 0..(24 * 1024) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            unique_24k.push((state >> 56) as u8);
        }

        let mut payload = vec![0u8; block_size - unique_24k.len()];
        payload.extend_from_slice(&unique_24k); // Ends block 0 (inside last 32 KiB window)
        payload.extend_from_slice(&unique_24k); // Starts block 1 (should match block 0 dictionary!)

        let (_, _, with_dict_size) =
            run_pigz_zip_roundtrip(&payload, 0, block_size, Compression::new(6), 2);

        // Without the 32 KiB dictionary, block 1 would have to store the 24 KiB random chunk literally
        // (> 48 KiB total compressed). With the dictionary, block 1 references block 0's tail (~24 KiB total).
        assert!(
            with_dict_size < 32 * 1024,
            "expected cross-boundary 32 KiB dictionary match to compress below 32 KiB, got {with_dict_size} B"
        );
    }
}
