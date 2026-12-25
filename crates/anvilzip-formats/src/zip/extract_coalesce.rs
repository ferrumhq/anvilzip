use std::io::{self, Read};

use ::zip::CompressionMethod as ZipMethod;
use anvilzip_guard::ParallelGuard;
use anvilzip_types::{AnvilZipError, EntryMetadata, QuotaKind, Result, SafeRelativePath};
use flate2::read::DeflateDecoder;
use flate2::{Crc, Decompress, FlushDecompress, Status};

use crate::common::SlabPool;
use crate::extract_pipeline::{DiskWriterHandle, SMALL_FILE_THRESHOLD};
use crate::offset_reader::SharedOffsetFile;

pub(super) const LOCAL_FILE_HEADER_LEN: usize = 30;
pub(super) const LOCAL_FILE_HEADER_SIG: &[u8; 4] = b"PK\x03\x04";

const COALESCED_EXTENT_MAX_BYTES: u64 = 4 * 1024 * 1024;
const COALESCED_MAX_GAP_BYTES: u64 = 64 * 1024;
const COALESCED_HEADER_PAD_BYTES: u64 = 1024;
const FALLBACK_SCRATCH_LEN: usize = 32 * 1024;

pub(super) struct ParallelZipTask {
    pub(super) header_start: u64,
    pub(super) compressed_size: u64,
    pub(super) uncompressed_size: u64,
    pub(super) crc32: u32,
    pub(super) compression: ZipMethod,
    pub(super) meta: EntryMetadata,
}

pub(super) enum ZipWorkUnit {
    CoalescedBatch {
        offset: u64,
        len: usize,
        tasks: Vec<ParallelZipTask>,
    },
    LargeFile(ParallelZipTask),
}

pub(super) struct CoalesceScratch {
    raw_chunk: Vec<u8>,
    decompress: Decompress,
    zstd_bulk: Option<zstd::bulk::Decompressor<'static>>,
    fallback_scratch: Vec<u8>,
}

impl CoalesceScratch {
    pub(super) fn new() -> Self {
        Self {
            raw_chunk: Vec::new(),
            decompress: Decompress::new(false),
            zstd_bulk: zstd::bulk::Decompressor::new().ok(),
            fallback_scratch: vec![0u8; FALLBACK_SCRATCH_LEN],
        }
    }
}

/// Groups offset-adjacent small/medium ZIP entries into contiguous `<= 4 MiB` read
/// extents so each worker performs a single sequential `read_exact_at` per batch
/// instead of `2 * N` separate LFH + payload reads.
pub(super) fn plan_work_units(
    mut tasks: Vec<ParallelZipTask>,
    logical_len: u64,
) -> Vec<ZipWorkUnit> {
    tasks.sort_unstable_by_key(|t| t.header_start);

    let mut units = Vec::new();
    let mut batch_start = 0u64;
    let mut batch_end = 0u64;
    let mut batch_tasks: Vec<ParallelZipTask> = Vec::new();

    let flush_batch = |units: &mut Vec<ZipWorkUnit>,
                       batch_start: u64,
                       batch_end: u64,
                       batch_tasks: &mut Vec<ParallelZipTask>| {
        if batch_tasks.is_empty() {
            return;
        }
        let span = batch_end
            .saturating_sub(batch_start)
            .min(COALESCED_EXTENT_MAX_BYTES);
        let len = usize::try_from(span).unwrap_or(0);
        units.push(ZipWorkUnit::CoalescedBatch {
            offset: batch_start,
            len,
            tasks: std::mem::take(batch_tasks),
        });
    };

    for task in tasks {
        if task.uncompressed_size > SMALL_FILE_THRESHOLD as u64
            || task.compressed_size > COALESCED_EXTENT_MAX_BYTES
        {
            flush_batch(&mut units, batch_start, batch_end, &mut batch_tasks);
            units.push(ZipWorkUnit::LargeFile(task));
            continue;
        }

        let est_end = task
            .header_start
            .saturating_add(LOCAL_FILE_HEADER_LEN as u64)
            .saturating_add(task.meta.path.as_str().len() as u64)
            .saturating_add(COALESCED_HEADER_PAD_BYTES)
            .saturating_add(task.compressed_size)
            .min(logical_len);

        if batch_tasks.is_empty() {
            batch_start = task.header_start;
            batch_end = est_end;
            batch_tasks.push(task);
            continue;
        }

        let gap = task.header_start.saturating_sub(batch_end);
        let new_end = batch_end.max(est_end);
        let new_span = new_end.saturating_sub(batch_start);
        if gap <= COALESCED_MAX_GAP_BYTES && new_span <= COALESCED_EXTENT_MAX_BYTES {
            batch_end = new_end;
            batch_tasks.push(task);
        } else {
            flush_batch(&mut units, batch_start, batch_end, &mut batch_tasks);
            batch_start = task.header_start;
            batch_end = est_end;
            batch_tasks.push(task);
        }
    }

    flush_batch(&mut units, batch_start, batch_end, &mut batch_tasks);
    units
}

#[allow(clippy::too_many_arguments)]
pub(super) fn process_coalesced_batch(
    source: &SharedOffsetFile,
    offset: u64,
    len: usize,
    tasks: &[ParallelZipTask],
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
    scratch: &mut CoalesceScratch,
) -> Result<()> {
    if len > 0 {
        scratch.raw_chunk.resize(len, 0);
        if let Err(err) = source.read_exact_at(offset, &mut scratch.raw_chunk[..len]) {
            if let Some(first) = tasks.first() {
                return Err(map_decode_io_error(err, &first.meta.path));
            }
            return Err(AnvilZipError::Io(err));
        }
    }

    let chunk = &scratch.raw_chunk[..len];
    for task in tasks {
        if writer_handle.is_aborted() {
            return Ok(());
        }
        check_small_quotas(task, session, task.uncompressed_size)?;

        let (buf, lfh_mtime) = match extract_in_chunk_slice(chunk, offset, task)? {
            Some((compressed_slice, mtime)) => (
                decode_small_from_slice(
                    compressed_slice,
                    task,
                    session,
                    slab_pool,
                    &mut scratch.decompress,
                    scratch.zstd_bulk.as_mut(),
                    &mut scratch.fallback_scratch,
                    || writer_handle.is_aborted(),
                )?,
                mtime,
            ),
            None => decode_small_from_source(
                source,
                task,
                session,
                slab_pool,
                &mut scratch.fallback_scratch,
                || writer_handle.is_aborted(),
            )?,
        };

        let mut meta = task.meta.clone();
        if let Some(secs) = lfh_mtime {
            meta.modified_unix_secs = Some(secs);
        }
        if writer_handle.submit(meta, buf).is_err() {
            return Ok(());
        }
    }

    Ok(())
}

fn extract_in_chunk_slice<'a>(
    chunk: &'a [u8],
    chunk_offset: u64,
    task: &ParallelZipTask,
) -> Result<Option<(&'a [u8], Option<i64>)>> {
    let Some(rel_u64) = task.header_start.checked_sub(chunk_offset) else {
        return Ok(None);
    };
    let Ok(rel) = usize::try_from(rel_u64) else {
        return Ok(None);
    };
    let Some(lfh_end) = rel.checked_add(LOCAL_FILE_HEADER_LEN) else {
        return Ok(None);
    };
    if lfh_end > chunk.len() {
        return Ok(None);
    }

    let lfh = &chunk[rel..lfh_end];
    if &lfh[0..4] != LOCAL_FILE_HEADER_SIG {
        return Err(AnvilZipError::CorruptArchive {
            context: format!(
                "invalid local file header signature for `{}`",
                task.meta.path
            ),
        });
    }

    let name_len = usize::from(u16::from_le_bytes([lfh[26], lfh[27]]));
    let extra_len = usize::from(u16::from_le_bytes([lfh[28], lfh[29]]));
    let Ok(comp_len) = usize::try_from(task.compressed_size) else {
        return Ok(None);
    };
    let Some(extra_start) = lfh_end.checked_add(name_len) else {
        return Err(AnvilZipError::CorruptArchive {
            context: format!("local file header offset overflow for `{}`", task.meta.path),
        });
    };
    let Some(data_start) = extra_start.checked_add(extra_len) else {
        return Err(AnvilZipError::CorruptArchive {
            context: format!("local file header offset overflow for `{}`", task.meta.path),
        });
    };
    let Some(data_end) = data_start.checked_add(comp_len) else {
        return Ok(None);
    };
    if data_end > chunk.len() {
        return Ok(None);
    }
    let lfh_mtime = parse_extended_timestamp_mtime(&chunk[extra_start..data_start]);
    Ok(Some((&chunk[data_start..data_end], lfh_mtime)))
}

fn parse_extended_timestamp_mtime(mut extra: &[u8]) -> Option<i64> {
    while extra.len() >= 4 {
        let header_id = u16::from_le_bytes([extra[0], extra[1]]);
        let data_size = usize::from(u16::from_le_bytes([extra[2], extra[3]]));
        let rest = extra.get(4..)?;
        let field = rest.get(..data_size)?;
        if header_id == 0x5455 && field.len() >= 5 && (field[0] & 0x01) != 0 {
            let secs = u32::from_le_bytes([field[1], field[2], field[3], field[4]]);
            return Some(i64::from(secs));
        }
        extra = &rest[data_size..];
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn decode_small_from_slice<F: Fn() -> bool>(
    compressed_slice: &[u8],
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    decompress: &mut Decompress,
    zstd_bulk: Option<&mut zstd::bulk::Decompressor<'static>>,
    fallback_scratch: &mut [u8],
    is_aborted: F,
) -> Result<Vec<u8>> {
    let expected_usize =
        usize::try_from(task.uncompressed_size).map_err(|_| AnvilZipError::CorruptArchive {
            context: format!("uncompressed size overflow for `{}`", task.meta.path),
        })?;

    let mut buf = slab_pool.acquire(expected_usize);
    let decode_res = match task.compression {
        ZipMethod::Stored => {
            if task.compressed_size == task.uncompressed_size {
                buf.extend_from_slice(compressed_slice);
                verify_crc(task, &buf)
            } else {
                Err(AnvilZipError::CorruptArchive {
                    context: format!(
                        "stored entry `{}` compressed/uncompressed length mismatch",
                        task.meta.path
                    ),
                })
            }
        }
        ZipMethod::Deflated => decode_deflate_one_shot(
            compressed_slice,
            task,
            expected_usize,
            session,
            decompress,
            &mut buf,
            fallback_scratch,
            is_aborted,
        ),
        ZipMethod::Zstd => decode_zstd_in_memory(
            compressed_slice,
            task,
            expected_usize,
            session,
            zstd_bulk,
            &mut buf,
            fallback_scratch,
            is_aborted,
        ),
        other => Err(AnvilZipError::UnsupportedFormat(format!(
            "unsupported parallel zip method: {other:?}"
        ))),
    };

    if let Err(err) = decode_res {
        slab_pool.release(buf);
        return Err(err);
    }
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn decode_deflate_one_shot<F: Fn() -> bool>(
    compressed_slice: &[u8],
    task: &ParallelZipTask,
    expected_usize: usize,
    session: &ParallelGuard<'_>,
    decompress: &mut Decompress,
    buf: &mut Vec<u8>,
    fallback_scratch: &mut [u8],
    is_aborted: F,
) -> Result<()> {
    if expected_usize > 0 {
        decompress.reset(false);
        buf.resize(expected_usize, 0);
        match decompress.decompress(
            compressed_slice,
            &mut buf[..expected_usize],
            FlushDecompress::Finish,
        ) {
            Ok(Status::StreamEnd) => {
                let out_len = decompress.total_out();
                if out_len == task.uncompressed_size {
                    return verify_crc(task, buf);
                }
                return Err(AnvilZipError::CorruptArchive {
                    context: format!(
                        "entry `{}` length mismatch: expected {}, got {out_len}",
                        task.meta.path, task.uncompressed_size
                    ),
                });
            }
            Ok(Status::Ok | Status::BufError) => {
                // Stream did not end at declared size (e.g. lying header or zip-bomb):
                // fall back to bounded streaming decode to enforce quotas deterministically.
                buf.clear();
            }
            Err(err) => {
                return Err(AnvilZipError::CorruptArchive {
                    context: format!("corrupt deflate stream for `{}`: {err}", task.meta.path),
                });
            }
        }
    }

    let mut decoder = DeflateDecoder::new(compressed_slice);
    decode_small_stream(
        &mut decoder,
        task,
        session,
        buf,
        fallback_scratch,
        is_aborted,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_zstd_in_memory<F: Fn() -> bool>(
    compressed_slice: &[u8],
    task: &ParallelZipTask,
    expected_usize: usize,
    session: &ParallelGuard<'_>,
    zstd_bulk: Option<&mut zstd::bulk::Decompressor<'static>>,
    buf: &mut Vec<u8>,
    fallback_scratch: &mut [u8],
    is_aborted: F,
) -> Result<()> {
    if expected_usize > 0
        && let Some(decompressor) = zstd_bulk
    {
        buf.resize(expected_usize, 0);
        if let Ok(n) =
            decompressor.decompress_to_buffer(compressed_slice, &mut buf[..expected_usize])
            && n == expected_usize
        {
            return verify_crc(task, buf);
        }
        buf.clear();
    }

    let mut decoder = zstd::stream::read::Decoder::new(compressed_slice)
        .map_err(|err| map_decode_io_error(err, &task.meta.path))?;
    decode_small_stream(
        &mut decoder,
        task,
        session,
        buf,
        fallback_scratch,
        is_aborted,
    )
}

fn decode_small_from_source<F: Fn() -> bool>(
    source: &SharedOffsetFile,
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    scratch: &mut [u8],
    is_aborted: F,
) -> Result<(Vec<u8>, Option<i64>)> {
    let (data_start, lfh_mtime) = parse_local_header(source, task)?;
    let expected_usize =
        usize::try_from(task.uncompressed_size).map_err(|_| AnvilZipError::CorruptArchive {
            context: format!("uncompressed size overflow for `{}`", task.meta.path),
        })?;

    let mut buf = slab_pool.acquire(expected_usize);
    let decode_res = match task.compression {
        ZipMethod::Stored => {
            if task.compressed_size == task.uncompressed_size {
                buf.resize(expected_usize, 0);
                source
                    .read_exact_at(data_start, &mut buf)
                    .map_err(|err| map_decode_io_error(err, &task.meta.path))
                    .and_then(|()| verify_crc(task, &buf))
            } else {
                Err(AnvilZipError::CorruptArchive {
                    context: format!(
                        "stored entry `{}` compressed/uncompressed length mismatch",
                        task.meta.path
                    ),
                })
            }
        }
        ZipMethod::Deflated => {
            let payload = source.slice(data_start, task.compressed_size)?;
            let mut decoder = DeflateDecoder::new(payload);
            decode_small_stream(&mut decoder, task, session, &mut buf, scratch, is_aborted)
        }
        ZipMethod::Zstd => {
            let payload = source.slice(data_start, task.compressed_size)?;
            let mut decoder = zstd::stream::read::Decoder::new(payload)
                .map_err(|err| map_decode_io_error(err, &task.meta.path))?;
            decode_small_stream(&mut decoder, task, session, &mut buf, scratch, is_aborted)
        }
        other => Err(AnvilZipError::UnsupportedFormat(format!(
            "unsupported parallel zip method: {other:?}"
        ))),
    };

    if let Err(err) = decode_res {
        slab_pool.release(buf);
        return Err(err);
    }
    Ok((buf, lfh_mtime))
}

fn decode_small_stream<R: Read, F: Fn() -> bool>(
    decoder: &mut R,
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    buf: &mut Vec<u8>,
    scratch: &mut [u8],
    is_aborted: F,
) -> Result<()> {
    let hard_limit = task
        .uncompressed_size
        .min(SMALL_FILE_THRESHOLD as u64)
        .saturating_add(1);
    let mut crc = Crc::new();
    let mut total: u64 = 0;

    loop {
        if is_aborted() {
            return Err(aborted_error());
        }
        let remaining = hard_limit.saturating_sub(total);
        if remaining == 0 {
            break;
        }
        let to_read = usize::try_from(remaining)
            .unwrap_or(scratch.len())
            .min(scratch.len());
        let n = match decoder.read(&mut scratch[..to_read]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(map_decode_io_error(err, &task.meta.path)),
        };
        total = total.saturating_add(n as u64);
        check_small_quotas(task, session, total)?;
        crc.update(&scratch[..n]);
        buf.extend_from_slice(&scratch[..n]);
    }

    verify_len_and_crc(task, total, crc.sum())
}

pub(super) fn parse_local_header(
    source: &SharedOffsetFile,
    task: &ParallelZipTask,
) -> Result<(u64, Option<i64>)> {
    let mut lfh = [0u8; LOCAL_FILE_HEADER_LEN];
    source
        .read_exact_at(task.header_start, &mut lfh)
        .map_err(|err| map_decode_io_error(err, &task.meta.path))?;
    if &lfh[0..4] != LOCAL_FILE_HEADER_SIG {
        return Err(AnvilZipError::CorruptArchive {
            context: format!(
                "invalid local file header signature for `{}`",
                task.meta.path
            ),
        });
    }
    let name_len = u64::from(u16::from_le_bytes([lfh[26], lfh[27]]));
    let extra_len = usize::from(u16::from_le_bytes([lfh[28], lfh[29]]));
    let extra_start = task
        .header_start
        .checked_add(LOCAL_FILE_HEADER_LEN as u64)
        .and_then(|v| v.checked_add(name_len))
        .ok_or_else(|| AnvilZipError::CorruptArchive {
            context: format!("local file header offset overflow for `{}`", task.meta.path),
        })?;
    let data_start =
        extra_start
            .checked_add(extra_len as u64)
            .ok_or_else(|| AnvilZipError::CorruptArchive {
                context: format!("local file header offset overflow for `{}`", task.meta.path),
            })?;

    let lfh_mtime = if extra_len > 0 && extra_len <= 4096 {
        let mut extra_buf = vec![0u8; extra_len];
        source
            .read_exact_at(extra_start, &mut extra_buf)
            .map_err(|err| map_decode_io_error(err, &task.meta.path))?;
        parse_extended_timestamp_mtime(&extra_buf)
    } else {
        None
    };

    Ok((data_start, lfh_mtime))
}

fn check_small_quotas(
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    observed_bytes: u64,
) -> Result<()> {
    let policy = session.policy();
    if let Some(limit) = policy.max_entry_bytes
        && observed_bytes > limit
    {
        return Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryBytes,
            limit,
            observed: observed_bytes,
        });
    }
    let prior = session.total_bytes_processed();
    let cumulative = prior.saturating_add(observed_bytes);
    if let Some(limit) = policy.max_total_bytes
        && cumulative > limit
    {
        return Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit,
            observed: cumulative,
        });
    }
    if let Some(max_ratio) = policy.max_compression_ratio {
        if task.compressed_size > 0 && observed_bytes >= policy.ratio_check_min_bytes {
            let ratio = observed_bytes / task.compressed_size.max(1);
            if ratio > max_ratio {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::CompressionRatio,
                    limit: max_ratio,
                    observed: ratio,
                });
            }
        }
        if let Some(archive_bytes) = session.archive_bytes()
            && cumulative >= policy.global_ratio_min_bytes()
        {
            let ratio = cumulative / archive_bytes.max(1);
            if ratio > max_ratio {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::CompressionRatio,
                    limit: max_ratio,
                    observed: ratio,
                });
            }
        }
    }
    Ok(())
}

fn verify_crc(task: &ParallelZipTask, data: &[u8]) -> Result<()> {
    let mut crc = Crc::new();
    crc.update(data);
    verify_len_and_crc(task, data.len() as u64, crc.sum())
}

pub(super) fn verify_len_and_crc(
    task: &ParallelZipTask,
    actual_len: u64,
    actual_crc: u32,
) -> Result<()> {
    if actual_len != task.uncompressed_size {
        return Err(AnvilZipError::CorruptArchive {
            context: format!(
                "entry `{}` length mismatch: expected {}, got {actual_len}",
                task.meta.path, task.uncompressed_size
            ),
        });
    }
    if actual_crc != task.crc32 {
        return Err(AnvilZipError::CorruptArchive {
            context: format!(
                "entry `{}` CRC32 mismatch: expected {:#010x}, got {actual_crc:#010x}",
                task.meta.path, task.crc32
            ),
        });
    }
    Ok(())
}

pub(super) fn map_decode_io_error(err: io::Error, path: &SafeRelativePath) -> AnvilZipError {
    if matches!(
        err.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof
    ) {
        return AnvilZipError::CorruptArchive {
            context: format!("corrupt zip stream for `{path}`: {err}"),
        };
    }
    AnvilZipError::Io(err)
}

pub(super) fn aborted_error() -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "parallel zip extraction aborted due to an earlier error",
    ))
}
