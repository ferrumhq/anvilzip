use std::io::{self, Read, Seek, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anvilzip_entropy::EntropyClassifier;
use anvilzip_types::{AnvilZipError, Result};
use flate2::{Compress, Compression, Crc, FlushCompress, Status};

use super::raw_writer::{RawZipMethod, RawZipWriter};
use super::{DirectStreamCtx, QueuedZipFile, classify_and_open, entry_header, stream_file_direct};
use crate::common::{PackReport, SlabPool};
use crate::zip::ZipPackOptions;

const MICRO_CHUNK_TARGET_BYTES: u64 = 2 * 1024 * 1024;
const MICRO_CHUNK_MAX_FILES: usize = 64;
const WORKER_READ_BUF_LEN: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct ParallelBatch<'a> {
    pub(super) items: Vec<QueuedZipFile<'a>>,
    pub(super) bytes: u64,
}

struct PreparedEntryMeta<'a> {
    queued: &'a QueuedZipFile<'a>,
    method: RawZipMethod,
    crc32: u32,
    uncompressed_size: u64,
    data_start: usize,
    data_end: usize,
}

struct PreparedChunk<'a> {
    entries: Vec<PreparedEntryMeta<'a>>,
    data: Vec<u8>,
}

type IndexedChunkResult<'a> = (usize, Result<PreparedChunk<'a>>);

impl ParallelBatch<'_> {
    pub(super) fn flush<W: Write + Seek>(
        &mut self,
        zip: &mut RawZipWriter<W>,
        ctx: &mut DirectStreamCtx<'_>,
        report: &mut PackReport,
    ) -> Result<()> {
        self.bytes = 0;
        if self.items.is_empty() {
            return Ok(());
        }
        if self.items.len() == 1 {
            let res = stream_file_direct(zip, &self.items[0], ctx, report);
            self.items.clear();
            return res;
        }

        let items = std::mem::take(&mut self.items);
        let micro_chunks = build_micro_chunks(&items, ctx.threads);
        let mut ordered = compress_chunks_parallel(
            &micro_chunks,
            ctx.options,
            ctx.classifier,
            ctx.deflate_level,
            ctx.zstd_level,
            ctx.threads,
            ctx.pool,
        )?;

        for slot in &mut ordered {
            if matches!(slot, Some(Err(_)))
                && let Some(Err(err)) = slot.take()
            {
                release_ordered_slabs(ordered, ctx.pool);
                return Err(err);
            }
        }

        for slot in ordered {
            let chunk = slot.ok_or_else(|| {
                AnvilZipError::Io(io::Error::other(
                    "missing zip compression chunk from worker pool",
                ))
            })??;
            let write_res = (|| -> Result<()> {
                for prepared in &chunk.entries {
                    let header = entry_header(prepared.queued, prepared.method);
                    zip.write_prepared_entry(
                        &header,
                        prepared.crc32,
                        prepared.uncompressed_size,
                        &chunk.data[prepared.data_start..prepared.data_end],
                    )?;
                    report.entries_packed += 1;
                    report.uncompressed_bytes = report
                        .uncompressed_bytes
                        .saturating_add(prepared.uncompressed_size);
                    if prepared.method == RawZipMethod::Store {
                        report.files_stored += 1;
                    } else {
                        report.files_compressed += 1;
                    }
                }
                Ok(())
            })();
            ctx.pool.release(chunk.data);
            write_res?;
        }
        Ok(())
    }
}

fn release_ordered_slabs(ordered: Vec<Option<Result<PreparedChunk<'_>>>>, pool: &SlabPool) {
    for chunk in ordered.into_iter().flatten().flatten() {
        pool.release(chunk.data);
    }
}

#[allow(clippy::too_many_arguments)]
fn compress_chunks_parallel<'a>(
    micro_chunks: &[&'a [QueuedZipFile<'a>]],
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    deflate_level: Compression,
    zstd_level: i32,
    threads: usize,
    pool: &SlabPool,
) -> Result<Vec<Option<Result<PreparedChunk<'a>>>>> {
    let total_chunks = micro_chunks.len();
    let worker_count = threads.min(total_chunks);
    let next_idx = AtomicUsize::new(0);
    let abort_on_err = AtomicBool::new(false);

    let worker_outputs: Vec<Result<Vec<IndexedChunkResult<'a>>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| {
                let next_ref = &next_idx;
                let abort_ref = &abort_on_err;
                scope.spawn(move || {
                    let mut local = Vec::new();
                    let mut compressor = Compress::new(deflate_level, false);
                    let mut crc = Crc::new();
                    let mut prefix_buf = Vec::new();
                    let mut read_buf = vec![0u8; WORKER_READ_BUF_LEN];
                    loop {
                        if abort_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= micro_chunks.len() {
                            break;
                        }
                        let res = compress_micro_chunk(
                            micro_chunks[idx],
                            options,
                            classifier,
                            zstd_level,
                            pool,
                            &mut compressor,
                            &mut crc,
                            &mut prefix_buf,
                            &mut read_buf,
                        );
                        let failed = res.is_err();
                        local.push((idx, res));
                        if failed {
                            abort_ref.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    local
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| {
                h.join().map_err(|_| {
                    AnvilZipError::Io(io::Error::other("zip compression worker thread panicked"))
                })
            })
            .collect()
    });

    let mut ordered: Vec<Option<Result<PreparedChunk<'a>>>> =
        (0..total_chunks).map(|_| None).collect();
    for worker_res in worker_outputs {
        for (idx, chunk_res) in worker_res? {
            ordered[idx] = Some(chunk_res);
        }
    }
    Ok(ordered)
}

fn build_micro_chunks<'a, 'b>(
    items: &'b [QueuedZipFile<'a>],
    threads: usize,
) -> Vec<&'b [QueuedZipFile<'a>]> {
    let max_chunks = threads.saturating_mul(8).max(1);
    let max_files = MICRO_CHUNK_MAX_FILES.min(items.len().div_ceil(threads.max(1)).max(1));
    let mut chunks = Vec::with_capacity(max_chunks.min(items.len()));
    let mut start = 0usize;
    let mut chunk_bytes = 0u64;
    let mut chunk_files = 0usize;

    for (idx, item) in items.iter().enumerate() {
        let exceeds_budget = chunk_files >= max_files
            || chunk_bytes.saturating_add(item.file_len) > MICRO_CHUNK_TARGET_BYTES;
        if chunk_files > 0 && exceeds_budget && chunks.len() + 1 < max_chunks {
            chunks.push(&items[start..idx]);
            start = idx;
            chunk_bytes = 0;
            chunk_files = 0;
        }
        chunk_bytes = chunk_bytes.saturating_add(item.file_len);
        chunk_files += 1;
    }

    if start < items.len() {
        chunks.push(&items[start..]);
    }
    chunks
}

#[allow(clippy::too_many_arguments)]
fn compress_micro_chunk<'a>(
    chunk: &'a [QueuedZipFile<'a>],
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    zstd_level: i32,
    pool: &SlabPool,
    compressor: &mut Compress,
    crc: &mut Crc,
    prefix_buf: &mut Vec<u8>,
    read_buf: &mut [u8],
) -> Result<PreparedChunk<'a>> {
    let total_len = chunk
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.file_len));
    let est_cap = usize::try_from(total_len).unwrap_or(0).min(4 * 1024 * 1024);
    let mut data = pool.acquire(est_cap);
    let mut entries = Vec::with_capacity(chunk.len());

    for queued in chunk {
        match compress_batch_entry(
            queued, options, classifier, zstd_level, compressor, crc, prefix_buf, read_buf,
            &mut data,
        ) {
            Ok(prepared) => entries.push(prepared),
            Err(err) => {
                pool.release(data);
                return Err(err);
            }
        }
    }

    Ok(PreparedChunk { entries, data })
}

#[allow(clippy::too_many_arguments)]
fn compress_batch_entry<'a>(
    queued: &'a QueuedZipFile<'a>,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    zstd_level: i32,
    compressor: &mut Compress,
    crc: &mut Crc,
    prefix_buf: &mut Vec<u8>,
    read_buf: &mut [u8],
    data: &mut Vec<u8>,
) -> Result<PreparedEntryMeta<'a>> {
    let data_start = data.len();
    if queued.file_len == 0 {
        return Ok(PreparedEntryMeta {
            queued,
            method: RawZipMethod::Store,
            crc32: 0,
            uncompressed_size: 0,
            data_start,
            data_end: data_start,
        });
    }

    let (mut file, method, prefix_len, reached_eof) =
        classify_and_open(queued, options, classifier, prefix_buf)?;

    let (crc32, uncompressed_size) = match method {
        RawZipMethod::Store => {
            encode_store_into_vec(&prefix_buf[..prefix_len], reached_eof, &mut file, crc, data)?
        }
        RawZipMethod::Deflate => encode_deflate_into_vec(
            compressor,
            crc,
            &prefix_buf[..prefix_len],
            reached_eof,
            &mut file,
            read_buf,
            data,
        )?,
        RawZipMethod::Zstd => encode_zstd_into_vec(
            zstd_level,
            crc,
            &prefix_buf[..prefix_len],
            reached_eof,
            &mut file,
            read_buf,
            data,
        )?,
    };

    Ok(PreparedEntryMeta {
        queued,
        method,
        crc32,
        uncompressed_size,
        data_start,
        data_end: data.len(),
    })
}

fn encode_store_into_vec<R: Read>(
    prefix: &[u8],
    reached_eof: bool,
    reader: &mut R,
    crc: &mut Crc,
    out: &mut Vec<u8>,
) -> Result<(u32, u64)> {
    let start = out.len();
    out.extend_from_slice(prefix);
    if !reached_eof {
        reader.read_to_end(out)?;
    }
    let written_slice = &out[start..];
    crc.reset();
    crc.update(written_slice);
    Ok((crc.sum(), written_slice.len() as u64))
}

fn encode_deflate_into_vec<R: Read>(
    compressor: &mut Compress,
    crc: &mut Crc,
    prefix: &[u8],
    reached_eof: bool,
    reader: &mut R,
    read_buf: &mut [u8],
    out: &mut Vec<u8>,
) -> Result<(u32, u64)> {
    compressor.reset();
    crc.reset();
    let mut total = 0u64;

    if !prefix.is_empty() {
        crc.update(prefix);
        total = total.saturating_add(prefix.len() as u64);
        feed_deflate_slice(compressor, prefix, out)?;
    }

    if !reached_eof {
        loop {
            let n = match reader.read(read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnvilZipError::Io(err)),
            };
            crc.update(&read_buf[..n]);
            total = total.saturating_add(n as u64);
            feed_deflate_slice(compressor, &read_buf[..n], out)?;
        }
    }

    loop {
        if out.capacity() - out.len() < 8 * 1024 {
            out.reserve(32 * 1024);
        }
        let status = compressor
            .compress_vec(&[], out, FlushCompress::Finish)
            .map_err(|err| {
                AnvilZipError::Io(io::Error::other(format!("deflate finish failed: {err}")))
            })?;
        if matches!(status, Status::StreamEnd) {
            break;
        }
        out.reserve(32 * 1024);
    }

    Ok((crc.sum(), total))
}

fn feed_deflate_slice(compressor: &mut Compress, input: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut offset = 0usize;
    while offset < input.len() {
        if out.capacity() - out.len() < 8 * 1024 {
            out.reserve(32 * 1024);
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
            out.reserve(32 * 1024);
        }
    }
    Ok(())
}

fn encode_zstd_into_vec<R: Read>(
    zstd_level: i32,
    crc: &mut Crc,
    prefix: &[u8],
    reached_eof: bool,
    reader: &mut R,
    read_buf: &mut [u8],
    out: &mut Vec<u8>,
) -> Result<(u32, u64)> {
    crc.reset();
    let mut total = 0u64;
    let mut encoder = zstd::stream::write::Encoder::new(out, zstd_level)?;

    if !prefix.is_empty() {
        crc.update(prefix);
        total = total.saturating_add(prefix.len() as u64);
        encoder.write_all(prefix)?;
    }

    if !reached_eof {
        loop {
            let n = match reader.read(read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnvilZipError::Io(err)),
            };
            crc.update(&read_buf[..n]);
            total = total.saturating_add(n as u64);
            encoder.write_all(&read_buf[..n])?;
        }
    }

    encoder.finish()?;
    Ok((crc.sum(), total))
}
