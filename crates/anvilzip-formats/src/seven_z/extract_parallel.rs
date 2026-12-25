use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufReader, Read};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use anvilzip_guard::{ExtractionPolicy, GuardContext, ParallelGuard};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, Result, SafeRelativePath,
};
use sevenz_rust2::{Archive, BlockDecoder, Password};

use crate::common::{ExtractReport, SlabPool, check_decompressed_quota};
use crate::extract_pipeline::{
    DiskWriterHandle, DiskWriterPool, SMALL_FILE_THRESHOLD, STREAM_SCRATCH_LEN,
};
use crate::offset_reader::SharedOffsetFile;
use crate::seven_z::extract::{
    check_total_bytes_with_skipped, extract_blocks_pipelined, extract_blocks_sequential,
    extract_many_from_reader_with_password, extract_streamed_entry_pipelined,
    extract_streamless_entry, partition_target_entries, to_password,
};
use crate::seven_z::{
    block_packed_size, collect_metadata, default_threads, map_7z_block_error, map_7z_open_error,
    map_block_method, map_encrypted_decode_error,
};

const HEADER_BUF_CAPACITY: usize = 64 * 1024;
const BLOCK_BUF_CAPACITY: usize = 256 * 1024;
const SKIP_SCRATCH_LEN: usize = 16 * 1024;

/// Extracts all entries from a [`SharedOffsetFile`] `.7z` archive, decoding independent
/// solid and `Copy` blocks across multiple cores when beneficial.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, 7z decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_shared_file(
    source: SharedOffsetFile,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_shared_file_with_password(source, None, guard)
}

/// Extracts all entries from an optionally encrypted [`SharedOffsetFile`] `.7z` archive,
/// decoding independent solid and `Copy` blocks across multiple cores when beneficial.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, password, 7z decoding, or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_shared_file_with_password(
    source: SharedOffsetFile,
    password: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let has_password = password.is_some();
    let pw = to_password(password);
    let archive = Archive::read(
        &mut BufReader::with_capacity(HEADER_BUF_CAPACITY, source.cursor()),
        &pw,
    )
    .map_err(|err| map_7z_open_error(err, has_password))?;

    let metadata = collect_metadata(&archive)?;
    let threads = default_threads();
    let worker_threads = usize::try_from(threads).unwrap_or(1);
    let mut report = ExtractReport::default();

    guard.precreate_parent_dirs(
        metadata
            .iter()
            .filter(|m| matches!(m.kind, EntryKind::File))
            .map(|m| &m.path),
    )?;

    for (idx, file) in archive.files.iter().enumerate() {
        if !file.has_stream {
            extract_streamless_entry(&metadata[idx], guard, &mut report)?;
        }
    }

    if archive.blocks.is_empty() {
        return Ok(report);
    }

    if worker_threads <= 1 {
        let mut reader = BufReader::with_capacity(BLOCK_BUF_CAPACITY, source.cursor());
        extract_blocks_sequential(
            &archive,
            &metadata,
            &pw,
            has_password,
            threads,
            &mut reader,
            guard,
            &mut report,
        )?;
        return Ok(report);
    }

    let has_duplicates = {
        let mut seen = HashSet::with_capacity(metadata.len());
        metadata.iter().any(|m| !seen.insert(&m.path))
    };

    if has_duplicates || archive.blocks.len() < 2 {
        let mut reader = BufReader::with_capacity(BLOCK_BUF_CAPACITY, source.cursor());
        extract_blocks_pipelined(
            &archive,
            &metadata,
            &pw,
            has_password,
            threads,
            worker_threads,
            &mut reader,
            guard,
            &mut report,
        )?;
        return Ok(report);
    }

    let mut block_indices: Vec<usize> = (0..archive.blocks.len()).collect();
    sort_blocks_lpt(&archive, &mut block_indices);

    let (files_extracted, dirs_created, bytes_written) = extract_all_blocks_parallel(
        &source,
        &archive,
        &metadata,
        &block_indices,
        &pw,
        has_password,
        worker_threads,
        guard,
    )?;
    report.files_extracted = report.files_extracted.saturating_add(files_extracted);
    report.dirs_created = report.dirs_created.saturating_add(dirs_created);
    report.bytes_written = report.bytes_written.saturating_add(bytes_written);
    Ok(report)
}

/// Extracts the selected `targets` from a [`SharedOffsetFile`] `.7z` archive, decoding
/// touched blocks in parallel when two or more blocks are involved.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, MoTW, 7z,
/// or filesystem I/O errors.
#[allow(clippy::needless_pass_by_value)]
pub fn extract_many_from_shared_file(
    source: SharedOffsetFile,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_many_from_shared_file_with_password(source, None, targets, guard)
}

/// Extracts the selected `targets` from an optionally encrypted [`SharedOffsetFile`] `.7z`
/// archive, decoding touched blocks in parallel when two or more blocks are involved.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, MoTW, password,
/// 7z, or filesystem I/O errors.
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

    let worker_threads = usize::try_from(default_threads()).unwrap_or(1);
    if worker_threads <= 1 {
        let reader = BufReader::with_capacity(BLOCK_BUF_CAPACITY, source.cursor());
        return extract_many_from_reader_with_password(reader, password, targets, guard);
    }

    let has_password = password.is_some();
    let pw = to_password(password);
    let archive = Archive::read(
        &mut BufReader::with_capacity(HEADER_BUF_CAPACITY, source.cursor()),
        &pw,
    )
    .map_err(|err| map_7z_open_error(err, has_password))?;

    let policy = guard.policy().clone();
    let (streamless, by_block) =
        partition_target_entries(&archive, targets, guard.entries_seen(), &policy)?;

    if by_block.len() <= 1 {
        let reader = BufReader::with_capacity(BLOCK_BUF_CAPACITY, source.cursor());
        return extract_many_from_reader_with_password(reader, password, targets, guard);
    }

    let mut report = ExtractReport::default();
    for meta in &streamless {
        extract_streamless_entry(meta, guard, &mut report)?;
    }

    guard.precreate_parent_dirs(
        by_block
            .values()
            .flat_map(|entries| entries.values())
            .filter(|meta| matches!(meta.kind, EntryKind::File))
            .map(|meta| &meta.path),
    )?;

    let mut block_indices: Vec<usize> = by_block.keys().copied().collect();
    sort_blocks_lpt(&archive, &mut block_indices);

    let (files_extracted, dirs_created, bytes_written) = extract_selected_blocks_parallel(
        &source,
        &archive,
        &by_block,
        &block_indices,
        &pw,
        has_password,
        &policy,
        worker_threads,
        guard,
    )?;

    report.files_extracted = report.files_extracted.saturating_add(files_extracted);
    report.dirs_created = report.dirs_created.saturating_add(dirs_created);
    report.bytes_written = report.bytes_written.saturating_add(bytes_written);
    Ok(report)
}

fn is_copy_block(archive: &Archive, block_index: usize) -> bool {
    let (method, _) = map_block_method(&archive.blocks[block_index]);
    method == CompressionMethod::Store
}

fn sort_blocks_lpt(archive: &Archive, indices: &mut [usize]) {
    indices.sort_unstable_by(|&a, &b| {
        let a_copy = is_copy_block(archive, a);
        let b_copy = is_copy_block(archive, b);
        a_copy
            .cmp(&b_copy)
            .then_with(|| block_packed_size(archive, b).cmp(&block_packed_size(archive, a)))
            .then_with(|| a.cmp(&b))
    });
}

#[allow(clippy::too_many_arguments)]
fn extract_all_blocks_parallel(
    source: &SharedOffsetFile,
    archive: &Archive,
    metadata: &[EntryMetadata],
    block_indices: &[usize],
    pw: &Password,
    has_password: bool,
    worker_threads: usize,
    guard: &mut GuardContext,
) -> Result<(u64, u64, u64)> {
    let decoder_threads = worker_threads.min(block_indices.len()).max(1);
    let slab_pool = SlabPool::new((worker_threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);
    let next_slot = AtomicUsize::new(0);
    let dirs_created = AtomicU64::new(0);

    let (files_extracted, bytes_written) = guard.with_parallel_session(|session| {
        DiskWriterPool::run(session, &slab_pool, worker_threads, |writer_handle| {
            std::thread::scope(|scope| {
                for _ in 0..decoder_threads {
                    scope.spawn(|| {
                        let mut cursor =
                            BufReader::with_capacity(BLOCK_BUF_CAPACITY, source.cursor());
                        let mut scratch = vec![0u8; STREAM_SCRATCH_LEN];
                        let mut local_dirs = 0u64;

                        while !writer_handle.is_aborted() {
                            let slot = next_slot.fetch_add(1, Ordering::Relaxed);
                            let Some(&block_index) = block_indices.get(slot) else {
                                break;
                            };
                            if let Err(err) = decode_full_block(
                                archive,
                                metadata,
                                block_index,
                                pw,
                                has_password,
                                &mut cursor,
                                session,
                                writer_handle,
                                &mut scratch,
                                &mut local_dirs,
                            ) {
                                writer_handle.abort(err);
                                break;
                            }
                        }

                        if local_dirs > 0 {
                            dirs_created.fetch_add(local_dirs, Ordering::Relaxed);
                        }
                    });
                }
            });
            Ok(())
        })
    })?;

    Ok((
        files_extracted,
        dirs_created.load(Ordering::Relaxed),
        bytes_written,
    ))
}

#[allow(clippy::too_many_arguments)]
fn decode_full_block(
    archive: &Archive,
    metadata: &[EntryMetadata],
    block_index: usize,
    pw: &Password,
    has_password: bool,
    cursor: &mut BufReader<crate::offset_reader::PositionedFileCursor>,
    session: &ParallelGuard<'_>,
    writer_handle: &DiskWriterHandle<'_>,
    scratch: &mut [u8],
    local_dirs: &mut u64,
) -> Result<()> {
    let (_, block_encrypted) = map_block_method(&archive.blocks[block_index]);
    let mut file_idx = archive.stream_map.block_first_file_index[block_index];
    let mut callback_err: Option<AnvilZipError> = None;

    let decoder = BlockDecoder::new(1, block_index, archive, pw, cursor);
    let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
        let current = file_idx;
        file_idx += 1;
        if writer_handle.is_aborted() {
            return Ok(false);
        }
        if !entry.has_stream {
            return Ok(true);
        }

        let Some(meta) = metadata.get(current) else {
            callback_err = Some(AnvilZipError::CorruptArchive {
                context: format!("7z block {block_index} file index {current} out of range"),
            });
            return Ok(false);
        };

        let step_res = extract_streamed_entry_pipelined(
            meta,
            entry_reader,
            session,
            writer_handle,
            scratch,
            local_dirs,
        );
        if let Err(err) = step_res {
            callback_err = Some(map_encrypted_decode_error(
                err,
                meta.encrypted || block_encrypted,
                has_password,
            ));
            return Ok(false);
        }
        Ok(true)
    });

    if let Some(err) = callback_err {
        return Err(err);
    }
    if writer_handle.is_aborted() {
        return Ok(());
    }
    decode_res
        .map(|_| ())
        .map_err(|err| map_7z_block_error(err, block_encrypted, has_password))
}

#[allow(clippy::too_many_arguments)]
fn extract_selected_blocks_parallel(
    source: &SharedOffsetFile,
    archive: &Archive,
    by_block: &BTreeMap<usize, BTreeMap<usize, EntryMetadata>>,
    block_indices: &[usize],
    pw: &Password,
    has_password: bool,
    policy: &ExtractionPolicy,
    worker_threads: usize,
    guard: &mut GuardContext,
) -> Result<(u64, u64, u64)> {
    let decoder_threads = worker_threads.min(block_indices.len()).max(1);
    let slab_pool = SlabPool::new((worker_threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);
    let next_slot = AtomicUsize::new(0);
    let skipped_bytes = AtomicU64::new(0);
    let dirs_created = AtomicU64::new(0);
    let archive_bytes = guard.archive_bytes();

    let (files_extracted, bytes_written) = guard.with_parallel_session(|session| {
        DiskWriterPool::run(session, &slab_pool, worker_threads, |writer_handle| {
            std::thread::scope(|scope| {
                for _ in 0..decoder_threads {
                    scope.spawn(|| {
                        let mut cursor =
                            BufReader::with_capacity(BLOCK_BUF_CAPACITY, source.cursor());
                        let mut scratch = vec![0u8; STREAM_SCRATCH_LEN];
                        let mut skip_scratch = [0u8; SKIP_SCRATCH_LEN];
                        let mut local_dirs = 0u64;

                        while !writer_handle.is_aborted() {
                            let slot = next_slot.fetch_add(1, Ordering::Relaxed);
                            let Some(&block_index) = block_indices.get(slot) else {
                                break;
                            };
                            let Some(block_targets) = by_block.get(&block_index) else {
                                continue;
                            };
                            if let Err(err) = decode_selected_block(
                                archive,
                                block_index,
                                block_targets,
                                pw,
                                has_password,
                                policy,
                                archive_bytes,
                                &skipped_bytes,
                                &mut cursor,
                                session,
                                writer_handle,
                                &mut scratch,
                                &mut skip_scratch,
                                &mut local_dirs,
                            ) {
                                writer_handle.abort(err);
                                break;
                            }
                        }

                        if local_dirs > 0 {
                            dirs_created.fetch_add(local_dirs, Ordering::Relaxed);
                        }
                    });
                }
            });
            Ok(())
        })
    })?;

    Ok((
        files_extracted,
        dirs_created.load(Ordering::Relaxed),
        bytes_written,
    ))
}

#[allow(clippy::too_many_arguments)]
fn decode_selected_block(
    archive: &Archive,
    block_index: usize,
    block_targets: &BTreeMap<usize, EntryMetadata>,
    pw: &Password,
    has_password: bool,
    policy: &ExtractionPolicy,
    archive_bytes: Option<u64>,
    skipped_bytes: &AtomicU64,
    cursor: &mut BufReader<crate::offset_reader::PositionedFileCursor>,
    session: &ParallelGuard<'_>,
    writer_handle: &DiskWriterHandle<'_>,
    scratch: &mut [u8],
    skip_scratch: &mut [u8],
    local_dirs: &mut u64,
) -> Result<()> {
    let Some((&last_target_idx, _)) = block_targets.last_key_value() else {
        return Ok(());
    };
    let (_, block_encrypted) = map_block_method(&archive.blocks[block_index]);
    let mut file_idx = archive.stream_map.block_first_file_index[block_index];
    let block_compressed = block_packed_size(archive, block_index).max(1);
    let mut local_skipped = 0u64;
    let mut callback_err: Option<AnvilZipError> = None;

    let decoder = BlockDecoder::new(1, block_index, archive, pw, cursor);
    let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
        let current = file_idx;
        file_idx += 1;
        if writer_handle.is_aborted() {
            return Ok(false);
        }

        if let Some(meta) = block_targets.get(&current) {
            let additional = if matches!(meta.kind, EntryKind::File) {
                meta.uncompressed_size
            } else {
                0
            };
            if let Err(err) = check_total_bytes_with_skipped(
                policy,
                session.total_bytes_processed(),
                skipped_bytes.load(Ordering::Acquire),
                additional,
            ) {
                callback_err = Some(err);
                return Ok(false);
            }
            if let Err(err) = extract_streamed_entry_pipelined(
                meta,
                entry_reader,
                session,
                writer_handle,
                scratch,
                local_dirs,
            ) {
                callback_err = Some(map_encrypted_decode_error(
                    err,
                    meta.encrypted || block_encrypted,
                    has_password,
                ));
                return Ok(false);
            }
            if let Err(err) = check_total_bytes_with_skipped(
                policy,
                session.total_bytes_processed(),
                skipped_bytes.load(Ordering::Acquire),
                0,
            ) {
                callback_err = Some(err);
                return Ok(false);
            }
            return Ok(current < last_target_idx);
        }

        if current >= last_target_idx {
            return Ok(false);
        }

        if entry.has_stream
            && let Err(err) = skip_reader_atomic_quota(
                entry_reader,
                policy,
                archive_bytes,
                session,
                skipped_bytes,
                &mut local_skipped,
                block_compressed,
                skip_scratch,
                writer_handle,
            )
        {
            callback_err = Some(map_encrypted_decode_error(
                err,
                block_encrypted,
                has_password,
            ));
            return Ok(false);
        }
        Ok(true)
    });

    if let Some(err) = callback_err {
        return Err(err);
    }
    if writer_handle.is_aborted() {
        return Ok(());
    }
    decode_res
        .map(|_| ())
        .map_err(|err| map_7z_block_error(err, block_encrypted, has_password))
}

#[allow(clippy::too_many_arguments)]
fn skip_reader_atomic_quota<R: Read + ?Sized>(
    reader: &mut R,
    policy: &ExtractionPolicy,
    archive_bytes: Option<u64>,
    session: &ParallelGuard<'_>,
    skipped_bytes: &AtomicU64,
    local_skipped: &mut u64,
    block_compressed: u64,
    scratch: &mut [u8],
    writer_handle: &DiskWriterHandle<'_>,
) -> Result<()> {
    loop {
        if writer_handle.is_aborted() {
            return Ok(());
        }
        let n = match reader.read(scratch) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AnvilZipError::Io(err)),
        };
        let delta = n as u64;
        *local_skipped = local_skipped.saturating_add(delta);
        let global_skipped = skipped_bytes
            .fetch_add(delta, Ordering::AcqRel)
            .saturating_add(delta);
        let written = session.total_bytes_processed();
        check_total_bytes_with_skipped(policy, written, global_skipped, 0)?;
        let other_bytes = written.saturating_add(global_skipped.saturating_sub(*local_skipped));
        check_decompressed_quota(
            policy,
            archive_bytes,
            other_bytes,
            None,
            *local_skipped,
            block_compressed,
        )?;
    }
}
