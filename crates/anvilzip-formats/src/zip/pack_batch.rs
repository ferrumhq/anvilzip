use std::io::{self, Cursor, Seek, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ::zip::{CompressionMethod as ZipMethod, ZipArchive, ZipWriter};
use anvilzip_entropy::EntropyClassifier;
use anvilzip_types::{AnvilZipError, Result};

use super::{QueuedZipFile, stream_file_direct, write_queued_file};
use crate::common::PackReport;
use crate::zip::{ZipPackOptions, map_zip_error};

const MICRO_CHUNK_TARGET_BYTES: u64 = 2 * 1024 * 1024;
const MICRO_CHUNK_MAX_FILES: usize = 64;

#[derive(Default)]
pub(super) struct ParallelBatch<'a> {
    pub(super) items: Vec<QueuedZipFile<'a>>,
    pub(super) bytes: u64,
}

struct CompressedChunk {
    buf: Vec<u8>,
    files_compressed: u64,
    files_stored: u64,
    uncompressed_bytes: u64,
}

type IndexedChunkResult = (usize, Result<CompressedChunk>);

impl ParallelBatch<'_> {
    pub(super) fn flush<W: Write + Seek>(
        &mut self,
        zip: &mut ZipWriter<W>,
        options: &ZipPackOptions,
        classifier: &EntropyClassifier,
        threads: usize,
        direct_prefix_buf: &mut Vec<u8>,
        report: &mut PackReport,
    ) -> Result<()> {
        self.bytes = 0;
        if self.items.is_empty() {
            return Ok(());
        }
        if self.items.len() == 1 {
            let res = stream_file_direct(
                zip,
                &self.items[0],
                options,
                classifier,
                direct_prefix_buf,
                report,
            );
            self.items.clear();
            return res;
        }

        let items = std::mem::take(&mut self.items);
        let micro_chunks = build_micro_chunks(&items, threads);
        let mut ordered = compress_chunks_parallel(&micro_chunks, options, classifier, threads)?;

        // Surface the earliest worker error before merging any chunks into the output archive.
        for slot in &mut ordered {
            if matches!(slot, Some(Err(_)))
                && let Some(Err(err)) = slot.take()
            {
                return Err(err);
            }
        }

        for slot in ordered {
            let compressed = slot.ok_or_else(|| {
                AnvilZipError::Io(io::Error::other(
                    "missing zip compression chunk from worker pool",
                ))
            })??;
            let archive = ZipArchive::new(Cursor::new(compressed.buf)).map_err(map_zip_error)?;
            zip.merge_archive(archive).map_err(map_zip_error)?;
            report.entries_packed = report
                .entries_packed
                .saturating_add(compressed.files_compressed)
                .saturating_add(compressed.files_stored);
            report.files_compressed = report
                .files_compressed
                .saturating_add(compressed.files_compressed);
            report.files_stored = report.files_stored.saturating_add(compressed.files_stored);
            report.uncompressed_bytes = report
                .uncompressed_bytes
                .saturating_add(compressed.uncompressed_bytes);
        }
        Ok(())
    }
}

fn compress_chunks_parallel(
    micro_chunks: &[&[QueuedZipFile<'_>]],
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    threads: usize,
) -> Result<Vec<Option<Result<CompressedChunk>>>> {
    let total_chunks = micro_chunks.len();
    let worker_count = threads.min(total_chunks);
    let next_idx = AtomicUsize::new(0);
    let abort_on_err = AtomicBool::new(false);

    let worker_outputs: Vec<Result<Vec<IndexedChunkResult>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| {
                let next_ref = &next_idx;
                let abort_ref = &abort_on_err;
                scope.spawn(move || {
                    let mut local = Vec::new();
                    let mut prefix_buf = Vec::new();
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
                            &mut prefix_buf,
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

    let mut ordered: Vec<Option<Result<CompressedChunk>>> =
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

fn compress_micro_chunk(
    chunk: &[QueuedZipFile<'_>],
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    prefix_buf: &mut Vec<u8>,
) -> Result<CompressedChunk> {
    let total_len = chunk
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.file_len));
    let cap = usize::try_from(total_len).unwrap_or(0).min(4 * 1024 * 1024);
    let mut cursor = Cursor::new(Vec::with_capacity(cap));
    let mut part_zip = ZipWriter::new(&mut cursor);
    let mut files_compressed = 0u64;
    let mut files_stored = 0u64;
    let mut uncompressed_bytes = 0u64;

    for queued in chunk {
        let (method, written) =
            write_queued_file(&mut part_zip, queued, options, classifier, prefix_buf)?;
        uncompressed_bytes = uncompressed_bytes.saturating_add(written);
        if method == ZipMethod::Stored {
            files_stored += 1;
        } else {
            files_compressed += 1;
        }
    }

    part_zip.finish().map_err(map_zip_error)?;
    Ok(CompressedChunk {
        buf: cursor.into_inner(),
        files_compressed,
        files_stored,
        uncompressed_bytes,
    })
}
