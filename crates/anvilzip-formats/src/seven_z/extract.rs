use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::Path;

use anvilzip_guard::{ExtractionPolicy, GuardContext, ParallelGuard};
use anvilzip_types::{
    AnvilZipError, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use sevenz_rust2::{Archive, BlockDecoder, Password};

use crate::common::{ExtractReport, SlabPool, copy_to_guarded, skip_reader_with_quota};
use crate::extract_pipeline::{
    DiskWriterHandle, DiskWriterPool, SMALL_FILE_THRESHOLD, STREAM_SCRATCH_LEN,
};
use crate::offset_reader::SharedOffsetFile;
use crate::seven_z::extract_parallel::extract_shared_file_with_password;
use crate::seven_z::{
    block_packed_size, collect_metadata, default_threads, entry_metadata, map_7z_block_error,
    map_7z_open_error, map_block_method, map_encrypted_decode_error,
};

pub(super) const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;

/// Lists all entries in a `.7z` archive from header metadata without decompressing payloads.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] if any entry has an unsafe path, or 7z/I/O errors.
pub fn list_reader<R: Read + Seek>(reader: R) -> Result<Vec<EntryMetadata>> {
    list_reader_with_password(reader, None)
}

/// Lists all entries in a `.7z` archive (optionally encrypted) from header metadata.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] if any entry has an unsafe path, or 7z/I/O errors.
pub fn list_reader_with_password<R: Read + Seek>(
    mut reader: R,
    password: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    let pw = to_password(password);
    let archive = Archive::read(&mut reader, &pw)
        .map_err(|err| map_7z_open_error(err, password.is_some()))?;
    collect_metadata(&archive)
}

/// Lists all entries in a `.7z` file on disk.
///
/// # Errors
///
/// Returns validation, 7z parsing, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    list_file_with_password(archive_path, None)
}

/// Lists all entries in an optionally encrypted `.7z` file on disk.
///
/// # Errors
///
/// Returns validation, 7z parsing, or filesystem I/O errors.
pub fn list_file_with_password(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    let file = BufReader::with_capacity(64 * 1024, File::open(archive_path)?);
    list_reader_with_password(file, password)
}

/// Extracts all entries from a `.7z` archive through `guard`, enforcing path safety,
/// symlink blocking, streaming quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, 7z decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek>(
    reader: R,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_reader_with_password(reader, None, guard)
}

/// Extracts all entries from an optionally encrypted `.7z` archive through `guard`.
///
/// # Errors
///
/// Returns security policy, quota, 7z decoding, or filesystem I/O errors.
pub fn extract_reader_with_password<R: Read + Seek>(
    mut reader: R,
    password: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let has_password = password.is_some();
    let pw = to_password(password);
    let archive =
        Archive::read(&mut reader, &pw).map_err(|err| map_7z_open_error(err, has_password))?;
    let metadata = collect_metadata(&archive)?;
    let threads = default_threads();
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

    let worker_threads = usize::try_from(threads).unwrap_or(1);
    if worker_threads > 1 && archive.files.len() >= 2 && !archive.blocks.is_empty() {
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

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_blocks_sequential<R: Read + Seek>(
    archive: &Archive,
    metadata: &[EntryMetadata],
    pw: &Password,
    has_password: bool,
    threads: u32,
    reader: &mut R,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    for block_index in 0..archive.blocks.len() {
        let (_, block_encrypted) = map_block_method(&archive.blocks[block_index]);
        let start = archive.stream_map.block_first_file_index[block_index];
        let mut file_idx = start;
        let mut callback_err: Option<AnvilZipError> = None;

        let decoder = BlockDecoder::new(threads, block_index, archive, pw, reader);
        let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
            let current = file_idx;
            file_idx += 1;
            if !entry.has_stream {
                return Ok(true);
            }

            if let Err(err) =
                extract_streamed_entry(&metadata[current], entry_reader, guard, report)
            {
                callback_err = Some(map_encrypted_decode_error(
                    err,
                    metadata[current].encrypted || block_encrypted,
                    has_password,
                ));
                return Ok(false);
            }
            Ok(true)
        });

        if let Some(err) = callback_err {
            return Err(err);
        }
        decode_res.map_err(|err| map_7z_block_error(err, block_encrypted, has_password))?;
    }
    Ok(())
}

/// Extracts a `.7z` file from disk into `dest_root`, automatically inheriting any
/// Windows Mark-of-the-Web (`Zone.Identifier`) from `archive_path`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, 7z decoding, or filesystem I/O errors.
pub fn extract_file(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    extract_file_with_password(archive_path, None, dest_root, policy)
}

/// Extracts an optionally encrypted `.7z` file from disk into `dest_root`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, 7z decoding, or filesystem I/O errors.
pub fn extract_file_with_password(
    archive_path: &Path,
    password: Option<&str>,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let file = File::open(archive_path)?;
    let shared = SharedOffsetFile::new(file, 0)?;
    extract_shared_file_with_password(shared, password, &mut guard)
}

/// Extracts the selected `targets` from a `.7z` archive, decoding each touched solid block once.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, 7z, or I/O errors.
pub fn extract_many_from_reader<R: Read + Seek>(
    reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_many_from_reader_with_password(reader, None, targets, guard)
}

/// Extracts the selected `targets` from an optionally encrypted `.7z` archive, decoding
/// each touched solid block once and sharing cumulative quota accounting across `guard`.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, 7z, or I/O errors.
pub fn extract_many_from_reader_with_password<R: Read + Seek>(
    mut reader: R,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }

    let has_password = password.is_some();
    let pw = to_password(password);
    let archive =
        Archive::read(&mut reader, &pw).map_err(|err| map_7z_open_error(err, has_password))?;

    let policy = guard.policy().clone();
    let (streamless, by_block) =
        partition_target_entries(&archive, targets, guard.entries_seen(), &policy)?;

    let mut report = ExtractReport::default();
    for meta in &streamless {
        extract_streamless_entry(meta, guard, &mut report)?;
    }

    let threads = default_threads();
    let archive_bytes = guard.archive_bytes();
    let mut skipped_bytes = 0u64;

    for (block_index, block_targets) in &by_block {
        let Some((&last_target_idx, _)) = block_targets.last_key_value() else {
            continue;
        };
        let (_, block_encrypted) = map_block_method(&archive.blocks[*block_index]);
        let mut file_idx = archive.stream_map.block_first_file_index[*block_index];
        let mut callback_err: Option<AnvilZipError> = None;
        let block_compressed = block_packed_size(&archive, *block_index).max(1);

        let decoder = BlockDecoder::new(threads, *block_index, &archive, &pw, &mut reader);
        let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
            let current = file_idx;
            file_idx += 1;

            if let Some(meta) = block_targets.get(&current) {
                if let Err(err) = check_total_bytes_with_skipped(
                    &policy,
                    guard.total_bytes_written(),
                    skipped_bytes,
                    if matches!(meta.kind, EntryKind::File) {
                        meta.uncompressed_size
                    } else {
                        0
                    },
                ) {
                    callback_err = Some(err);
                    return Ok(false);
                }
                if let Err(err) = extract_streamed_entry(meta, entry_reader, guard, &mut report) {
                    callback_err = Some(map_encrypted_decode_error(
                        err,
                        meta.encrypted || block_encrypted,
                        has_password,
                    ));
                    return Ok(false);
                }
                if let Err(err) = check_total_bytes_with_skipped(
                    &policy,
                    guard.total_bytes_written(),
                    skipped_bytes,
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

            if entry.has_stream {
                let current_written = guard.total_bytes_written();
                let max_total_remaining = policy
                    .max_total_bytes
                    .map(|limit| limit.saturating_sub(current_written));
                if let Err(err) = skip_reader_with_quota(
                    entry_reader,
                    &policy,
                    archive_bytes,
                    current_written,
                    max_total_remaining,
                    &mut skipped_bytes,
                    || block_compressed,
                ) {
                    callback_err = Some(map_encrypted_decode_error(
                        err,
                        block_encrypted,
                        has_password,
                    ));
                    return Ok(false);
                }
            }
            Ok(true)
        });

        if let Some(err) = callback_err {
            return Err(err);
        }
        decode_res.map_err(|err| map_7z_block_error(err, block_encrypted, has_password))?;
    }

    Ok(report)
}

/// Extracts a single entry matching `target` by decoding only the solid block (or
/// `COPY` stream) containing `target`, without touching unrelated solid blocks.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not exist, or security policy, quota, 7z, or I/O errors.
pub fn extract_one_from_reader<R: Read + Seek>(
    reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_one_from_reader_with_password(reader, None, target, guard)
}

/// Extracts a single entry matching `target` from an optionally encrypted `.7z` reader.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not exist, or security policy, quota, 7z, or I/O errors.
pub fn extract_one_from_reader_with_password<R: Read + Seek>(
    reader: R,
    password: Option<&str>,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_many_from_reader_with_password(reader, password, std::slice::from_ref(target), guard)
        .map(|r| r.bytes_written)
}

type PartitionedTargets = (
    Vec<EntryMetadata>,
    BTreeMap<usize, BTreeMap<usize, EntryMetadata>>,
);

pub(super) fn partition_target_entries(
    archive: &Archive,
    targets: &[SafeRelativePath],
    base_entries_seen: u64,
    policy: &ExtractionPolicy,
) -> Result<PartitionedTargets> {
    let mut remaining: BTreeSet<&SafeRelativePath> = targets.iter().collect();
    let mut streamless = Vec::new();
    let mut by_block: BTreeMap<usize, BTreeMap<usize, EntryMetadata>> = BTreeMap::new();
    let mut entries_scanned = 0u64;

    for (idx, entry) in archive.files.iter().enumerate() {
        entries_scanned = entries_scanned.saturating_add(1);
        let observed = base_entries_seen.saturating_add(entries_scanned);
        if let Some(max_entries) = policy.max_entries
            && observed > max_entries
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryCount,
                limit: max_entries,
                observed,
            });
        }
        let parsed = SafeRelativePath::parse(entry.name())?;
        if !remaining.remove(&parsed) {
            continue;
        }
        let meta = entry_metadata(archive, idx)?;
        if entry.has_stream {
            let block_index = archive
                .stream_map
                .file_block_index
                .get(idx)
                .copied()
                .flatten()
                .ok_or_else(|| AnvilZipError::CorruptArchive {
                    context: format!("7z entry `{parsed}` has stream flag without a block"),
                })?;
            by_block.entry(block_index).or_default().insert(idx, meta);
        } else {
            streamless.push(meta);
        }
        if remaining.is_empty() {
            break;
        }
    }

    if let Some(missing) = remaining.iter().next() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{missing}` not found in 7z archive"),
        )));
    }

    Ok((streamless, by_block))
}

pub(super) fn check_total_bytes_with_skipped(
    policy: &ExtractionPolicy,
    written: u64,
    skipped: u64,
    additional: u64,
) -> Result<()> {
    if let Some(limit) = policy.max_total_bytes {
        let observed = written.saturating_add(skipped).saturating_add(additional);
        if observed > limit {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::TotalBytes,
                limit,
                observed,
            });
        }
    }
    Ok(())
}

/// Extracts a single entry matching `target` from a `.7z` file on disk, inheriting
/// any Windows Mark-of-the-Web tag from `archive_path`.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, 7z decoding, or filesystem I/O errors.
pub fn extract_one_from_file(
    archive_path: &Path,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    extract_one_from_file_with_password(archive_path, None, target, dest_root, policy)
}

/// Extracts a single entry matching `target` from an optionally encrypted `.7z` file on disk.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, 7z decoding, or filesystem I/O errors.
pub fn extract_one_from_file_with_password(
    archive_path: &Path,
    password: Option<&str>,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let file = File::open(archive_path)?;
    extract_one_from_reader_with_password(file, password, target, &mut guard)
}

pub(super) fn extract_streamless_entry(
    meta: &EntryMetadata,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    match &meta.kind {
        EntryKind::Directory => {
            guard.create_directory(meta)?;
            report.dirs_created += 1;
        }
        EntryKind::File => {
            let guarded = guard.create_file(meta)?;
            guarded.finish()?;
            report.files_extracted += 1;
        }
        EntryKind::Symlink { target } => {
            guard.validate_entry(meta)?;
            return Err(AnvilZipError::SymlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
        EntryKind::Hardlink { target } => {
            guard.validate_entry(meta)?;
            return Err(AnvilZipError::HardlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
    }
    Ok(())
}

fn extract_streamed_entry(
    meta: &EntryMetadata,
    reader: &mut dyn Read,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    match &meta.kind {
        EntryKind::Directory => {
            guard.create_directory(meta)?;
            report.dirs_created += 1;
        }
        EntryKind::File => {
            let guarded = guard.create_file(meta)?;
            let written = copy_to_guarded(&mut { reader }, guarded)?;
            report.files_extracted += 1;
            report.bytes_written = report.bytes_written.saturating_add(written);
        }
        EntryKind::Symlink { .. } => {
            let mut target_buf = Vec::new();
            reader
                .take(MAX_SYMLINK_TARGET_BYTES)
                .read_to_end(&mut target_buf)?;
            let target = String::from_utf8_lossy(&target_buf).into_owned();
            let mut with_target = meta.clone();
            with_target.kind = EntryKind::Symlink {
                target: target.clone(),
            };
            guard.validate_entry(&with_target)?;
            return Err(AnvilZipError::SymlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target,
            });
        }
        EntryKind::Hardlink { target } => {
            guard.validate_entry(meta)?;
            return Err(AnvilZipError::HardlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_blocks_pipelined<R: Read + Seek>(
    archive: &Archive,
    metadata: &[EntryMetadata],
    pw: &Password,
    has_password: bool,
    threads: u32,
    worker_threads: usize,
    reader: &mut R,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    let slab_pool = SlabPool::new((worker_threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);
    let mut stream_scratch = vec![0u8; STREAM_SCRATCH_LEN];
    let mut seen_paths: HashSet<SafeRelativePath> = HashSet::new();
    let mut pipelined_dirs = 0u64;

    let (pipelined_files, pipelined_bytes) = guard.with_parallel_session(|session| {
        DiskWriterPool::run(session, &slab_pool, worker_threads, |writer_handle| {
            for block_index in 0..archive.blocks.len() {
                let (_, block_encrypted) = map_block_method(&archive.blocks[block_index]);
                let start = archive.stream_map.block_first_file_index[block_index];
                let mut file_idx = start;
                let mut callback_err: Option<AnvilZipError> = None;

                let decoder = BlockDecoder::new(threads, block_index, archive, pw, reader);
                let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
                    let current = file_idx;
                    file_idx += 1;
                    if !entry.has_stream {
                        return Ok(true);
                    }

                    let meta = &metadata[current];
                    if !seen_paths.insert(meta.path.clone())
                        && let Err(err) = writer_handle.flush_barrier()
                    {
                        callback_err = Some(err);
                        return Ok(false);
                    }

                    let step_res = extract_streamed_entry_pipelined(
                        meta,
                        entry_reader,
                        session,
                        writer_handle,
                        &mut stream_scratch,
                        &mut pipelined_dirs,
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
                decode_res.map_err(|err| map_7z_block_error(err, block_encrypted, has_password))?;
            }
            Ok(())
        })
    })?;

    report.files_extracted = report.files_extracted.saturating_add(pipelined_files);
    report.dirs_created = report.dirs_created.saturating_add(pipelined_dirs);
    report.bytes_written = report.bytes_written.saturating_add(pipelined_bytes);
    Ok(())
}

pub(super) fn extract_streamed_entry_pipelined(
    meta: &EntryMetadata,
    reader: &mut dyn Read,
    session: &ParallelGuard<'_>,
    writer_handle: &DiskWriterHandle<'_>,
    scratch: &mut [u8],
    dirs_created: &mut u64,
) -> Result<()> {
    match &meta.kind {
        EntryKind::Directory => {
            session.create_directory(meta)?;
            *dirs_created = dirs_created.saturating_add(1);
        }
        EntryKind::File => {
            writer_handle.submit_reader_entry(meta.clone(), reader, scratch)?;
        }
        EntryKind::Symlink { .. } => {
            let mut target_buf = Vec::new();
            reader
                .take(MAX_SYMLINK_TARGET_BYTES)
                .read_to_end(&mut target_buf)?;
            let target = String::from_utf8_lossy(&target_buf).into_owned();
            let mut with_target = meta.clone();
            with_target.kind = EntryKind::Symlink {
                target: target.clone(),
            };
            session.validate_entry(&with_target)?;
            return Err(AnvilZipError::SymlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target,
            });
        }
        EntryKind::Hardlink { target } => {
            session.validate_entry(meta)?;
            return Err(AnvilZipError::HardlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
    }
    Ok(())
}

pub(super) fn to_password(password: Option<&str>) -> Password {
    match password {
        Some(pw) if !pw.is_empty() => Password::from(pw),
        _ => Password::empty(),
    }
}
