use std::collections::HashSet;
use std::io::{self, BufReader, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use ::zip::{CompressionMethod as ZipMethod, ZipArchive};
use anvilzip_guard::{GuardContext, ParallelGuard, extract_anvilzip_error};
use anvilzip_types::{
    AnvilZipError, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use flate2::Crc;
use flate2::read::DeflateDecoder;
use tracing::warn;

use crate::common::{ExtractReport, SlabPool, default_worker_threads};
use crate::extract_pipeline::{DiskWriterHandle, DiskWriterPool};
use crate::offset_reader::{PositionedFileCursor, SharedOffsetFile};
use crate::zip::datetime::zip_datetime_to_unix_secs;
use crate::zip::extract::{extract_entry_at, is_symlink_entry, resolve_target_indices};
use crate::zip::{map_compression_method, map_zip_error};

const CD_BUF_CAPACITY: usize = 64 * 1024;
const LOCAL_FILE_HEADER_LEN: usize = 30;
const LOCAL_FILE_HEADER_SIG: &[u8; 4] = b"PK\x03\x04";
const SMALL_FILE_THRESHOLD: usize = 2 * 1024 * 1024;
const SMALL_READ_CHUNK: usize = 32 * 1024;
const LARGE_STREAM_BUF_LEN: usize = 256 * 1024;

struct ParallelZipTask {
    header_start: u64,
    compressed_size: u64,
    uncompressed_size: u64,
    crc32: u32,
    compression: ZipMethod,
    meta: EntryMetadata,
}

enum ExtractionPlan {
    Sequential,
    Parallel {
        dirs: Vec<EntryMetadata>,
        parallel_files: Vec<ParallelZipTask>,
        fallback_indices: Vec<usize>,
    },
}

/// Extracts all entries from a [`SharedOffsetFile`] `.zip` archive using parallel
/// decompression and asynchronous disk writing when beneficial.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, ZIP decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_shared_file(
    source: SharedOffsetFile,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_shared_indices(&source, None, None, guard)
}

/// Extracts all entries from an optionally encrypted [`SharedOffsetFile`] `.zip` archive.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, password, ZIP decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_shared_file_with_password(
    source: SharedOffsetFile,
    password: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_shared_indices(&source, password, None, guard)
}

/// Extracts the selected `targets` from a [`SharedOffsetFile`] `.zip` archive.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, ZIP decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_many_from_shared_file(
    source: SharedOffsetFile,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_many_from_shared_file_with_password(source, None, targets, guard)
}

/// Extracts the selected `targets` from an optionally encrypted [`SharedOffsetFile`] `.zip` archive.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, password, ZIP decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_many_from_shared_file_with_password(
    source: SharedOffsetFile,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }
    extract_shared_indices(&source, password, Some(targets), guard)
}

fn extract_shared_indices(
    source: &SharedOffsetFile,
    password: Option<&str>,
    targets: Option<&[SafeRelativePath]>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let mut archive = ZipArchive::new(BufReader::with_capacity(CD_BUF_CAPACITY, source.cursor()))
        .map_err(map_zip_error)?;

    let indices: Vec<usize> = match targets {
        None => (0..archive.len()).collect(),
        Some(ts) => resolve_target_indices(&archive, ts, guard)?,
    };

    let threads = default_worker_threads();
    if threads <= 1 || indices.len() < 2 {
        return extract_sequential(&mut archive, &indices, password, guard);
    }

    let plan = build_extraction_plan(&archive, &indices)?;
    let ExtractionPlan::Parallel {
        dirs,
        parallel_files,
        fallback_indices,
    } = plan
    else {
        return extract_sequential(&mut archive, &indices, password, guard);
    };

    if parallel_files.is_empty() {
        return extract_sequential(&mut archive, &indices, password, guard);
    }

    let mut report = ExtractReport::default();
    for dir_meta in &dirs {
        guard.create_directory(dir_meta)?;
        report.dirs_created += 1;
    }

    guard.precreate_parent_dirs(parallel_files.iter().map(|task| &task.meta.path))?;

    let (par_files, par_bytes) = guard.with_parallel_session(|session| {
        run_parallel_tasks(source, &parallel_files, threads, session)
    })?;
    report.files_extracted = report.files_extracted.saturating_add(par_files);
    report.bytes_written = report.bytes_written.saturating_add(par_bytes);

    for idx in fallback_indices {
        extract_entry_at(&mut archive, idx, password, guard, &mut report)?;
    }

    Ok(report)
}

fn extract_sequential(
    archive: &mut ZipArchive<BufReader<PositionedFileCursor>>,
    indices: &[usize],
    password: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let mut report = ExtractReport::default();
    for &idx in indices {
        extract_entry_at(archive, idx, password, guard, &mut report)?;
    }
    Ok(report)
}

fn build_extraction_plan(
    archive: &ZipArchive<BufReader<PositionedFileCursor>>,
    indices: &[usize],
) -> Result<ExtractionPlan> {
    let mut seen_paths = HashSet::with_capacity(indices.len());
    let mut dirs = Vec::new();
    let mut parallel_files = Vec::with_capacity(indices.len());
    let mut fallback_indices = Vec::new();

    for &idx in indices {
        let entry = archive.by_index_data(idx).map_err(map_zip_error)?;
        let name = entry.name().map_err(map_zip_error)?;
        let path = SafeRelativePath::parse(name.as_ref())?;

        if is_symlink_entry(&entry) || !seen_paths.insert(path.clone()) {
            return Ok(ExtractionPlan::Sequential);
        }

        if entry.is_dir() {
            dirs.push(EntryMetadata {
                path,
                kind: EntryKind::Directory,
                uncompressed_size: entry.size(),
                compressed_size: entry.compressed_size(),
                method: map_compression_method(entry.compression()),
                modified_unix_secs: entry.last_modified().and_then(zip_datetime_to_unix_secs),
                unix_mode: entry.unix_mode(),
                encrypted: entry.encrypted(),
            });
            continue;
        }

        let compression = entry.compression();
        if !entry.encrypted()
            && matches!(
                compression,
                ZipMethod::Stored | ZipMethod::Deflated | ZipMethod::Zstd
            )
        {
            let meta = EntryMetadata {
                path,
                kind: EntryKind::File,
                uncompressed_size: entry.size(),
                compressed_size: entry.compressed_size(),
                method: map_compression_method(compression),
                modified_unix_secs: entry.last_modified().and_then(zip_datetime_to_unix_secs),
                unix_mode: entry.unix_mode(),
                encrypted: false,
            };
            parallel_files.push(ParallelZipTask {
                header_start: entry.header_start(),
                compressed_size: entry.compressed_size(),
                uncompressed_size: entry.size(),
                crc32: entry.crc32(),
                compression,
                meta,
            });
        } else {
            fallback_indices.push(idx);
        }
    }

    Ok(ExtractionPlan::Parallel {
        dirs,
        parallel_files,
        fallback_indices,
    })
}

fn run_parallel_tasks(
    source: &SharedOffsetFile,
    tasks: &[ParallelZipTask],
    threads: usize,
    session: &ParallelGuard<'_>,
) -> Result<(u64, u64)> {
    let has_small = tasks
        .iter()
        .any(|t| t.uncompressed_size <= SMALL_FILE_THRESHOLD as u64);
    let decompress_threads = threads.min(tasks.len()).max(1);
    let next_idx = AtomicUsize::new(0);
    let large_files = AtomicU64::new(0);
    let large_bytes = AtomicU64::new(0);

    if !has_small {
        let aborted = AtomicBool::new(false);
        let first_err: Mutex<Option<AnvilZipError>> = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..decompress_threads {
                scope.spawn(|| {
                    while !aborted.load(Ordering::Acquire) {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some(task) = tasks.get(idx) else {
                            break;
                        };
                        match extract_large_task(source, task, session, || {
                            aborted.load(Ordering::Acquire)
                        }) {
                            Ok(written) => {
                                large_files.fetch_add(1, Ordering::Relaxed);
                                large_bytes.fetch_add(written, Ordering::Relaxed);
                            }
                            Err(err) => {
                                record_first_error(&aborted, &first_err, err);
                                break;
                            }
                        }
                    }
                });
            }
        });
        if let Some(err) = take_first_error(&first_err) {
            return Err(err);
        }
        return Ok((
            large_files.load(Ordering::Relaxed),
            large_bytes.load(Ordering::Relaxed),
        ));
    }

    let slab_pool = SlabPool::new((threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);
    let (small_files, small_bytes) =
        DiskWriterPool::run(session, &slab_pool, threads, |writer_handle| {
            std::thread::scope(|scope| {
                for _ in 0..decompress_threads {
                    scope.spawn(|| {
                        decompress_worker(
                            source,
                            tasks,
                            &next_idx,
                            session,
                            &slab_pool,
                            writer_handle,
                            &large_files,
                            &large_bytes,
                        );
                    });
                }
            });
            Ok(())
        })?;

    Ok((
        small_files.saturating_add(large_files.load(Ordering::Relaxed)),
        small_bytes.saturating_add(large_bytes.load(Ordering::Relaxed)),
    ))
}

#[allow(clippy::too_many_arguments)]
fn decompress_worker(
    source: &SharedOffsetFile,
    tasks: &[ParallelZipTask],
    next_idx: &AtomicUsize,
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
    large_files: &AtomicU64,
    large_bytes: &AtomicU64,
) {
    let mut small_scratch = vec![0u8; SMALL_READ_CHUNK];
    while !writer_handle.is_aborted() {
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        let Some(task) = tasks.get(idx) else {
            break;
        };

        if task.uncompressed_size <= SMALL_FILE_THRESHOLD as u64 {
            match decode_small_task(source, task, session, slab_pool, &mut small_scratch, || {
                writer_handle.is_aborted()
            }) {
                Ok(buf) => {
                    if writer_handle.submit(task.meta.clone(), buf).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    writer_handle.abort(err);
                    break;
                }
            }
        } else {
            match extract_large_task(source, task, session, || writer_handle.is_aborted()) {
                Ok(written) => {
                    large_files.fetch_add(1, Ordering::Relaxed);
                    large_bytes.fetch_add(written, Ordering::Relaxed);
                }
                Err(err) => {
                    writer_handle.abort(err);
                    break;
                }
            }
        }
    }
}

fn parse_local_data_start(source: &SharedOffsetFile, task: &ParallelZipTask) -> Result<u64> {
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
    let extra_len = u64::from(u16::from_le_bytes([lfh[28], lfh[29]]));
    task.header_start
        .checked_add(LOCAL_FILE_HEADER_LEN as u64)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| AnvilZipError::CorruptArchive {
            context: format!("local file header offset overflow for `{}`", task.meta.path),
        })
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

fn decode_small_task<F>(
    source: &SharedOffsetFile,
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    scratch: &mut [u8],
    is_aborted: F,
) -> Result<Vec<u8>>
where
    F: Fn() -> bool,
{
    check_small_quotas(task, session, task.uncompressed_size)?;
    let data_start = parse_local_data_start(source, task)?;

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
    Ok(buf)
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

fn extract_large_task<F: Fn() -> bool>(
    source: &SharedOffsetFile,
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    is_aborted: F,
) -> Result<u64> {
    let data_start = parse_local_data_start(source, task)?;
    if task.compression == ZipMethod::Stored && task.compressed_size != task.uncompressed_size {
        return Err(AnvilZipError::CorruptArchive {
            context: format!(
                "stored entry `{}` compressed/uncompressed length mismatch",
                task.meta.path
            ),
        });
    }

    let mut guarded = session.create_file(&task.meta)?;
    let payload = source.slice(data_start, task.compressed_size)?;
    let (total, actual_crc) = match task.compression {
        ZipMethod::Stored => {
            let mut reader = payload;
            stream_to_large_guarded(&mut reader, &mut guarded, task, is_aborted)?
        }
        ZipMethod::Deflated => {
            let mut decoder = DeflateDecoder::new(payload);
            stream_to_large_guarded(&mut decoder, &mut guarded, task, is_aborted)?
        }
        ZipMethod::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(payload)
                .map_err(|err| map_decode_io_error(err, &task.meta.path))?;
            stream_to_large_guarded(&mut decoder, &mut guarded, task, is_aborted)?
        }
        other => {
            return Err(AnvilZipError::UnsupportedFormat(format!(
                "unsupported parallel zip method: {other:?}"
            )));
        }
    };

    verify_len_and_crc(task, total, actual_crc)?;
    guarded.finish()
}

fn stream_to_large_guarded<R: Read, F: Fn() -> bool>(
    reader: &mut R,
    guarded: &mut anvilzip_guard::ParallelGuardedFile<'_>,
    task: &ParallelZipTask,
    is_aborted: F,
) -> Result<(u64, u32)> {
    let mut scratch = vec![0u8; LARGE_STREAM_BUF_LEN];
    let mut crc = Crc::new();
    let mut total: u64 = 0;

    loop {
        if is_aborted() {
            return Err(aborted_error());
        }
        let n = match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(map_decode_io_error(err, &task.meta.path)),
        };
        total = total.saturating_add(n as u64);
        guarded
            .write_all(&scratch[..n])
            .map_err(extract_anvilzip_error)?;
        if total > task.uncompressed_size {
            return Err(AnvilZipError::CorruptArchive {
                context: format!(
                    "entry `{}` stream exceeded declared uncompressed size {}",
                    task.meta.path, task.uncompressed_size
                ),
            });
        }
        crc.update(&scratch[..n]);
    }
    Ok((total, crc.sum()))
}

fn verify_crc(task: &ParallelZipTask, data: &[u8]) -> Result<()> {
    let mut crc = Crc::new();
    crc.update(data);
    verify_len_and_crc(task, data.len() as u64, crc.sum())
}

fn verify_len_and_crc(task: &ParallelZipTask, actual_len: u64, actual_crc: u32) -> Result<()> {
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

fn map_decode_io_error(err: io::Error, path: &SafeRelativePath) -> AnvilZipError {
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

fn aborted_error() -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "parallel zip extraction aborted due to an earlier error",
    ))
}

fn record_first_error(
    aborted: &AtomicBool,
    slot: &Mutex<Option<AnvilZipError>>,
    err: AnvilZipError,
) {
    aborted.store(true, Ordering::Release);
    let mut guard = match slot.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            warn!("parallel zip error slot mutex poisoned; recovering");
            poisoned.into_inner()
        }
    };
    if guard.is_none() {
        *guard = Some(err);
    }
}

fn take_first_error(slot: &Mutex<Option<AnvilZipError>>) -> Option<AnvilZipError> {
    let mut guard = match slot.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            warn!("parallel zip error slot mutex poisoned; recovering");
            poisoned.into_inner()
        }
    };
    guard.take()
}
