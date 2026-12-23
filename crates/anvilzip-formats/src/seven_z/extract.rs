use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{
    AnvilZipError, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use sevenz_rust2::{Archive, BlockDecoder, Password};

use crate::common::{ExtractReport, copy_to_guarded, skip_reader_with_quota};
use crate::seven_z::{
    block_packed_size, collect_metadata, default_threads, entry_metadata, map_7z_block_error,
    map_7z_open_error, map_block_method, map_encrypted_decode_error,
};

const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;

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
    let file = File::open(archive_path)?;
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

    for (idx, file) in archive.files.iter().enumerate() {
        if !file.has_stream {
            extract_streamless_entry(&metadata[idx], guard, &mut report)?;
        }
    }

    for block_index in 0..archive.blocks.len() {
        let (_, block_encrypted) = map_block_method(&archive.blocks[block_index]);
        let start = archive.stream_map.block_first_file_index[block_index];
        let mut file_idx = start;
        let mut callback_err: Option<AnvilZipError> = None;

        let decoder = BlockDecoder::new(threads, block_index, &archive, &pw, &mut reader);
        let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
            let current = file_idx;
            file_idx += 1;
            if !entry.has_stream {
                return Ok(true);
            }

            if let Err(err) =
                extract_streamed_entry(&metadata[current], entry_reader, guard, &mut report)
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

    Ok(report)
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
    extract_reader_with_password(file, password, &mut guard)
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
    mut reader: R,
    password: Option<&str>,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    let has_password = password.is_some();
    let pw = to_password(password);
    let archive =
        Archive::read(&mut reader, &pw).map_err(|err| map_7z_open_error(err, has_password))?;

    let policy = guard.policy().clone();
    let target_idx = find_target_entry_index(&archive, target, guard.entries_seen(), &policy)?;
    let target_meta = entry_metadata(&archive, target_idx)?;
    let mut report = ExtractReport::default();

    if !archive.files[target_idx].has_stream {
        extract_streamless_entry(&target_meta, guard, &mut report)?;
        return Ok(report.bytes_written);
    }

    let block_index = archive
        .stream_map
        .file_block_index
        .get(target_idx)
        .copied()
        .flatten()
        .ok_or_else(|| AnvilZipError::CorruptArchive {
            context: format!("7z entry `{target}` has stream flag without a block"),
        })?;

    let (_, block_encrypted) = map_block_method(&archive.blocks[block_index]);
    let start = archive.stream_map.block_first_file_index[block_index];
    let mut file_idx = start;
    let mut callback_err: Option<AnvilZipError> = None;
    let archive_bytes = guard.archive_bytes();
    let base_total_bytes = guard.total_bytes_written();
    let max_total_remaining = policy
        .max_total_bytes
        .map(|limit| limit.saturating_sub(base_total_bytes));
    let block_compressed = block_packed_size(&archive, block_index).max(1);
    let mut skipped_bytes = 0u64;
    let decoder = BlockDecoder::new(default_threads(), block_index, &archive, &pw, &mut reader);
    let decode_res = decoder.for_each_entries(&mut |entry, entry_reader| {
        let current = file_idx;
        file_idx += 1;

        if current < target_idx {
            if entry.has_stream
                && let Err(err) = skip_reader_with_quota(
                    entry_reader,
                    &policy,
                    archive_bytes,
                    base_total_bytes,
                    max_total_remaining,
                    &mut skipped_bytes,
                    || block_compressed,
                )
            {
                callback_err = Some(map_encrypted_decode_error(
                    err,
                    block_encrypted,
                    has_password,
                ));
                return Ok(false);
            }
            return Ok(true);
        }

        if current == target_idx {
            if matches!(target_meta.kind, EntryKind::File)
                && let (Some(limit), Some(remaining)) =
                    (policy.max_total_bytes, max_total_remaining)
                && skipped_bytes.saturating_add(target_meta.uncompressed_size) > remaining
            {
                callback_err = Some(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::TotalBytes,
                    limit,
                    observed: base_total_bytes
                        .saturating_add(skipped_bytes)
                        .saturating_add(target_meta.uncompressed_size),
                });
                return Ok(false);
            }
            if let Err(err) = extract_streamed_entry(&target_meta, entry_reader, guard, &mut report)
            {
                callback_err = Some(map_encrypted_decode_error(
                    err,
                    target_meta.encrypted || block_encrypted,
                    has_password,
                ));
            }
            return Ok(false);
        }

        Ok(false)
    });

    if let Some(err) = callback_err {
        return Err(err);
    }
    decode_res.map_err(|err| map_7z_block_error(err, block_encrypted, has_password))?;
    Ok(report.bytes_written)
}

fn find_target_entry_index(
    archive: &Archive,
    target: &SafeRelativePath,
    base_entries_seen: u64,
    policy: &ExtractionPolicy,
) -> Result<usize> {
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
        if SafeRelativePath::parse(entry.name())? == *target {
            return Ok(idx);
        }
    }
    Err(AnvilZipError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        format!("entry `{target}` not found in 7z archive"),
    )))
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

fn extract_streamless_entry(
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

fn to_password(password: Option<&str>) -> Password {
    match password {
        Some(pw) if !pw.is_empty() => Password::from(pw),
        _ => Password::empty(),
    }
}
