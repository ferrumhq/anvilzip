use std::collections::HashSet;
use std::io::{self, BufReader, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use ::zip::{CompressionMethod as ZipMethod, ZipArchive};
use anvilzip_guard::{GuardContext, ParallelGuard, extract_anvilzip_error};
use anvilzip_types::{AnvilZipError, EntryKind, EntryMetadata, Result, SafeRelativePath};
use flate2::Crc;
use flate2::read::DeflateDecoder;
use tracing::warn;

use crate::common::{ExtractReport, SlabPool, default_worker_threads};
use crate::extract_pipeline::{DiskWriterHandle, DiskWriterPool, SMALL_FILE_THRESHOLD};
use crate::offset_reader::{
    ExtentCloneOutcome, PositionedFileCursor, REFLINK_MIN_BYTES, SharedOffsetFile,
};
use crate::zip::datetime::zip_datetime_to_unix_secs;
use crate::zip::extract::{extract_entry_at, is_symlink_entry, resolve_target_indices};
use crate::zip::extract_coalesce::{
    CoalesceScratch, ParallelZipTask, ZipWorkUnit, aborted_error, map_decode_io_error,
    parse_local_header, plan_work_units, process_coalesced_batch, verify_len_and_crc,
};
use crate::zip::{map_compression_method, map_zip_error};

const CD_BUF_CAPACITY: usize = 64 * 1024;
const LARGE_STREAM_BUF_LEN: usize = 256 * 1024;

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
        run_parallel_tasks(source, parallel_files, threads, session)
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
    tasks: Vec<ParallelZipTask>,
    threads: usize,
    session: &ParallelGuard<'_>,
) -> Result<(u64, u64)> {
    let units = plan_work_units(tasks, source.logical_len());
    let has_small = units
        .iter()
        .any(|u| matches!(u, ZipWorkUnit::CoalescedBatch { .. }));
    let decompress_threads = threads.min(units.len()).max(1);
    let next_idx = AtomicUsize::new(0);

    if !has_small {
        let aborted = AtomicBool::new(false);
        let first_err: Mutex<Option<AnvilZipError>> = Mutex::new(None);
        let large_files = AtomicU64::new(0);
        let large_bytes = AtomicU64::new(0);

        std::thread::scope(|scope| {
            for _ in 0..decompress_threads {
                scope.spawn(|| {
                    while !aborted.load(Ordering::Acquire) {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some(ZipWorkUnit::LargeFile(task)) = units.get(idx) else {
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
    DiskWriterPool::run(session, &slab_pool, threads, |writer_handle| {
        std::thread::scope(|scope| {
            for _ in 0..decompress_threads {
                scope.spawn(|| {
                    decompress_worker(
                        source,
                        &units,
                        &next_idx,
                        session,
                        &slab_pool,
                        writer_handle,
                    );
                });
            }
        });
        Ok(())
    })
}

fn decompress_worker(
    source: &SharedOffsetFile,
    units: &[ZipWorkUnit],
    next_idx: &AtomicUsize,
    session: &ParallelGuard<'_>,
    slab_pool: &SlabPool,
    writer_handle: &DiskWriterHandle<'_>,
) {
    let mut scratch = CoalesceScratch::new();
    while !writer_handle.is_aborted() {
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        let Some(unit) = units.get(idx) else {
            break;
        };

        let step_res = match unit {
            ZipWorkUnit::CoalescedBatch { offset, len, tasks } => process_coalesced_batch(
                source,
                *offset,
                *len,
                tasks,
                session,
                slab_pool,
                writer_handle,
                &mut scratch,
            ),
            ZipWorkUnit::LargeFile(task) => {
                extract_large_task(source, task, session, || writer_handle.is_aborted())
                    .map(|written| writer_handle.record_direct_file(written))
            }
        };

        if let Err(err) = step_res {
            writer_handle.abort(err);
            break;
        }
    }
}

fn extract_large_task<F: Fn() -> bool>(
    source: &SharedOffsetFile,
    task: &ParallelZipTask,
    session: &ParallelGuard<'_>,
    is_aborted: F,
) -> Result<u64> {
    let (data_start, lfh_mtime) = parse_local_header(source, task)?;
    if task.compression == ZipMethod::Stored && task.compressed_size != task.uncompressed_size {
        return Err(AnvilZipError::CorruptArchive {
            context: format!(
                "stored entry `{}` compressed/uncompressed length mismatch",
                task.meta.path
            ),
        });
    }

    let mut meta = task.meta.clone();
    if let Some(secs) = lfh_mtime {
        meta.modified_unix_secs = Some(secs);
    }
    let mut guarded = session.create_file(&meta)?;
    let payload = source.slice(data_start, task.compressed_size)?;
    let (total, actual_crc) = match task.compression {
        ZipMethod::Stored => {
            if task.uncompressed_size >= REFLINK_MIN_BYTES
                && guarded.try_clone_from(task.uncompressed_size, |dst_file| {
                    source.try_clone_extent(data_start, dst_file, 0, task.uncompressed_size)
                        == ExtentCloneOutcome::Cloned
                })?
            {
                let mut reader = payload;
                compute_slice_crc32(&mut reader, task, is_aborted)?
            } else {
                let mut reader = payload;
                stream_to_large_guarded(&mut reader, &mut guarded, task, is_aborted)?
            }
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

fn compute_slice_crc32<R: Read, F: Fn() -> bool>(
    reader: &mut R,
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
