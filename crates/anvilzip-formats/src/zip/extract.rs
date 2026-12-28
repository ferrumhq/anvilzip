use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use ::zip::read::{ZipFile, ZipFileEntry};
use ::zip::{ExtraField, ZipArchive};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{
    AnvilZipError, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};

use crate::common::{ExtractReport, copy_to_guarded};
use crate::offset_reader::SharedOffsetFile;
use crate::zip::datetime::zip_datetime_to_unix_secs;
use crate::zip::extract_parallel::{
    extract_many_from_shared_file_with_password, extract_shared_file_with_password,
};
use crate::zip::{map_compression_method, map_zip_error};

const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
const LIST_BUF_CAPACITY: usize = 64 * 1024;
const CENTRAL_DIR_HEADER_LEN: usize = 46;
const CENTRAL_DIR_SIGNATURE: &[u8; 4] = b"PK\x01\x02";
const EXTRA_FIELD_EXTENDED_TIMESTAMP: u16 = 0x5455;

/// Lists all entries from a `.zip` archive using Central Directory metadata without
/// seeking to local file headers or decompressing file payloads.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] if any archive entry contains an unsafe path,
/// or ZIP/I/O errors if the archive is unreadable or corrupt.
pub fn list_reader<R: Read + Seek>(reader: R) -> Result<Vec<EntryMetadata>> {
    list_reader_with_comment(reader).map(|(entries, _)| entries)
}

/// Lists entries like [`list_reader`] and also returns the raw bytes of the archive comment.
///
/// # Errors
///
/// Returns validation, ZIP parsing, or I/O errors.
pub fn list_reader_with_comment<R: Read + Seek>(
    reader: R,
) -> Result<(Vec<EntryMetadata>, Option<Vec<u8>>)> {
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let comment = (!archive.comment().is_empty()).then(|| archive.comment().to_vec());
    let mut entries = Vec::with_capacity(archive.len());
    let mut cd_offsets = Vec::with_capacity(archive.len());

    for idx in 0..archive.len() {
        let (meta, cd_offset, needs_symlink_target) = {
            let entry = archive.by_index_data(idx).map_err(map_zip_error)?;
            let name = entry.name().map_err(map_zip_error)?;
            let path = SafeRelativePath::parse(name.as_ref())?;
            let is_symlink = is_symlink_entry(&entry);
            let kind = if is_symlink {
                EntryKind::Symlink {
                    target: String::new(),
                }
            } else if entry.is_dir() {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            let meta = EntryMetadata {
                path,
                kind,
                uncompressed_size: entry.size(),
                compressed_size: entry.compressed_size(),
                method: map_compression_method(entry.compression()),
                modified_unix_secs: entry.last_modified().and_then(zip_datetime_to_unix_secs),
                unix_mode: entry.unix_mode(),
                encrypted: entry.encrypted(),
            };
            (
                meta,
                entry.central_header_start(),
                is_symlink && !entry.encrypted(),
            )
        };

        let mut meta = meta;
        if needs_symlink_target {
            let mut file = archive.by_index(idx).map_err(map_zip_error)?;
            let target = read_symlink_target(&mut file)?;
            meta.kind = EntryKind::Symlink { target };
        }

        entries.push(meta);
        cd_offsets.push(cd_offset);
    }

    if !entries.is_empty() {
        let mut reader = archive.into_inner();
        apply_central_extended_timestamps(&mut reader, &mut entries, &cd_offsets)?;
    }

    Ok((entries, comment))
}

/// Lists all entries from a `.zip` file on disk.
///
/// # Errors
///
/// Returns validation, ZIP parsing, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    let file = BufReader::with_capacity(LIST_BUF_CAPACITY, File::open(archive_path)?);
    list_reader(file)
}

/// Extracts all entries from a `.zip` reader through `guard`, enforcing path safety,
/// symlink blocking, streaming decompression quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, ZIP decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek>(
    reader: R,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_reader_with_password(reader, None, guard)
}

/// Extracts all entries from an optionally encrypted `.zip` reader through `guard`.
///
/// # Errors
///
/// Returns security policy, quota, password, ZIP decoding, or filesystem I/O errors.
pub fn extract_reader_with_password<R: Read + Seek>(
    reader: R,
    password: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let mut report = ExtractReport::default();

    for idx in 0..archive.len() {
        extract_entry_at(&mut archive, idx, password, guard, &mut report)?;
    }

    Ok(report)
}

/// Extracts a `.zip` file from disk into `dest_root`, automatically inheriting any
/// Windows Mark-of-the-Web (`Zone.Identifier`) from `archive_path`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, ZIP decoding, or filesystem I/O errors.
pub fn extract_file(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    extract_file_with_password(archive_path, None, dest_root, policy)
}

/// Extracts an optionally encrypted `.zip` file from disk into `dest_root`, automatically
/// inheriting any Windows Mark-of-the-Web (`Zone.Identifier`) from `archive_path`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, password, ZIP decoding, or filesystem I/O errors.
pub fn extract_file_with_password(
    archive_path: &Path,
    password: Option<&str>,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let shared = SharedOffsetFile::new(File::open(archive_path)?, 0)?;
    extract_shared_file_with_password(shared, password, &mut guard)
}

/// Extracts the selected `targets` from a `.zip` reader through a single `guard`.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, ZIP decoding, or I/O errors.
pub fn extract_many_from_reader<R: Read + Seek>(
    reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_many_from_reader_with_password(reader, None, targets, guard)
}

/// Extracts the selected `targets` from an optionally encrypted `.zip` reader through a single `guard`.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, password, ZIP decoding, or I/O errors.
pub fn extract_many_from_reader_with_password<R: Read + Seek>(
    reader: R,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }

    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let indices = resolve_target_indices(&archive, targets, guard)?;
    let mut report = ExtractReport::default();

    for idx in indices {
        extract_entry_at(&mut archive, idx, password, guard, &mut report)?;
    }

    Ok(report)
}

/// Extracts a single entry matching `target` by seeking directly via the ZIP Central
/// Directory without decompressing unrelated archive entries.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not exist in the archive, or security policy,
/// quota, ZIP decoding, or I/O errors.
pub fn extract_one_from_reader<R: Read + Seek>(
    reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_one_from_reader_with_password(reader, None, target, guard)
}

/// Extracts a single entry matching `target` from an optionally encrypted `.zip` reader.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not exist in the archive, or security policy,
/// quota, password, ZIP decoding, or I/O errors.
pub fn extract_one_from_reader_with_password<R: Read + Seek>(
    reader: R,
    password: Option<&str>,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_many_from_reader_with_password(reader, password, std::slice::from_ref(target), guard)
        .map(|r| r.bytes_written)
}

/// Extracts a single entry matching `target` from a `.zip` file on disk, inheriting
/// any Windows Mark-of-the-Web tag from `archive_path`.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, ZIP decoding, or I/O errors.
pub fn extract_one_from_file(
    archive_path: &Path,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    extract_one_from_file_with_password(archive_path, None, target, dest_root, policy)
}

/// Extracts a single entry matching `target` from an optionally encrypted `.zip` file on disk.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, password, ZIP decoding, or I/O errors.
pub fn extract_one_from_file_with_password(
    archive_path: &Path,
    password: Option<&str>,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let shared = SharedOffsetFile::new(File::open(archive_path)?, 0)?;
    extract_many_from_shared_file_with_password(
        shared,
        password,
        std::slice::from_ref(target),
        &mut guard,
    )
    .map(|report| report.bytes_written)
}

pub(super) fn resolve_target_indices<R: Read + Seek>(
    archive: &ZipArchive<R>,
    targets: &[SafeRelativePath],
    guard: &GuardContext,
) -> Result<Vec<usize>> {
    let unique: BTreeSet<&SafeRelativePath> = targets.iter().collect();
    let mut indices = Vec::with_capacity(unique.len());
    let mut unresolved: BTreeSet<&SafeRelativePath> = BTreeSet::new();

    for target in unique {
        if let Some(idx) = archive.index_for_name(target.as_str()) {
            indices.push(idx);
        } else {
            unresolved.insert(target);
        }
    }

    if !unresolved.is_empty() {
        let max_entries = guard.policy().max_entries;
        let base_entries_seen = guard.entries_seen();
        let mut entries_scanned = 0u64;

        for idx in 0..archive.len() {
            entries_scanned = entries_scanned.saturating_add(1);
            let observed = base_entries_seen.saturating_add(entries_scanned);
            if let Some(limit) = max_entries
                && observed > limit
            {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::EntryCount,
                    limit,
                    observed,
                });
            }
            let Some(name_res) = archive.name_for_index(idx) else {
                continue;
            };
            let name = name_res.map_err(map_zip_error)?;
            let parsed = SafeRelativePath::parse(name.as_ref())?;
            if unresolved.remove(&parsed) {
                indices.push(idx);
                if unresolved.is_empty() {
                    break;
                }
            }
        }
    }

    if let Some(missing) = unresolved.iter().next() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{missing}` not found in zip archive"),
        )));
    }

    indices.sort_unstable();
    indices.dedup();
    Ok(indices)
}

pub(super) fn extract_entry_at<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    idx: usize,
    password: Option<&str>,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    let mut file = match password {
        Some(pw) => archive
            .by_index_decrypt(idx, pw.as_bytes())
            .map_err(map_zip_error)?,
        None => archive.by_index(idx).map_err(map_zip_error)?,
    };
    let name = file.name().map_err(map_zip_error)?;
    let path = SafeRelativePath::parse(name.as_ref())?;

    let kind = if is_zip_symlink(&file) {
        let target = read_symlink_target(&mut file)?;
        EntryKind::Symlink { target }
    } else if file.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    };

    let meta = EntryMetadata {
        path,
        kind,
        uncompressed_size: file.size(),
        compressed_size: file.compressed_size(),
        method: map_compression_method(file.compression()),
        modified_unix_secs: entry_modified_unix_secs(&file),
        unix_mode: file.unix_mode(),
        encrypted: file.encrypted(),
    };

    match &meta.kind {
        EntryKind::Directory => {
            guard.create_directory(&meta)?;
            report.dirs_created += 1;
        }
        EntryKind::File => {
            let guarded = guard.create_file(&meta)?;
            let written = copy_to_guarded(&mut file, guarded)?;
            report.files_extracted += 1;
            report.bytes_written = report.bytes_written.saturating_add(written);
        }
        EntryKind::Symlink { target } => {
            guard.validate_entry(&meta)?;
            return Err(AnvilZipError::SymlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
        EntryKind::Hardlink { target } => {
            guard.validate_entry(&meta)?;
            return Err(AnvilZipError::HardlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
    }

    Ok(())
}

fn entry_modified_unix_secs<R: Read>(file: &ZipFile<'_, R>) -> Option<i64> {
    for field in file.extra_data_fields() {
        if let ExtraField::ExtendedTimestamp(ts) = field
            && let Some(mtime) = ts.mod_time()
        {
            return Some(i64::from(mtime));
        }
    }
    file.last_modified().and_then(zip_datetime_to_unix_secs)
}

/// Scans Central Directory headers sequentially to pick up 0x5455 UTC timestamps without
/// seeking to local file headers (since `ZipFileEntry` does not expose extra fields).
fn apply_central_extended_timestamps<R: Read + Seek>(
    reader: &mut R,
    entries: &mut [EntryMetadata],
    cd_offsets: &[u64],
) -> Result<()> {
    let mut pos: Option<u64> = None;
    let mut hdr = [0u8; CENTRAL_DIR_HEADER_LEN];
    let mut scratch = Vec::new();

    for (meta, &cd_offset) in entries.iter_mut().zip(cd_offsets) {
        if pos != Some(cd_offset) {
            reader.seek(SeekFrom::Start(cd_offset))?;
        }
        reader.read_exact(&mut hdr)?;
        if &hdr[0..4] != CENTRAL_DIR_SIGNATURE {
            pos = None;
            continue;
        }
        let name_len = usize::from(u16::from_le_bytes([hdr[28], hdr[29]]));
        let extra_len = usize::from(u16::from_le_bytes([hdr[30], hdr[31]]));
        let comment_len = usize::from(u16::from_le_bytes([hdr[32], hdr[33]]));
        let tail_len = name_len + extra_len + comment_len;
        if tail_len > 0 {
            scratch.resize(tail_len, 0);
            reader.read_exact(&mut scratch)?;
            if extra_len > 0
                && let Some(mtime) =
                    parse_extended_timestamp_mtime(&scratch[name_len..name_len + extra_len])
            {
                meta.modified_unix_secs = Some(mtime);
            }
        }
        pos = cd_offset
            .checked_add(CENTRAL_DIR_HEADER_LEN as u64)
            .and_then(|v| v.checked_add(tail_len as u64));
    }

    Ok(())
}

fn parse_extended_timestamp_mtime(mut extra: &[u8]) -> Option<i64> {
    while extra.len() >= 4 {
        let id = u16::from_le_bytes([extra[0], extra[1]]);
        let len = usize::from(u16::from_le_bytes([extra[2], extra[3]]));
        let rest = &extra[4..];
        if rest.len() < len {
            break;
        }
        if id == EXTRA_FIELD_EXTENDED_TIMESTAMP && len >= 5 && ((rest[0] & 0x01) != 0 || len == 13)
        {
            let secs = u32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]);
            return Some(i64::from(secs));
        }
        extra = &rest[len..];
    }
    None
}

pub(super) fn is_symlink_entry(entry: &ZipFileEntry<'_>) -> bool {
    entry.is_symlink()
        || entry
            .unix_mode()
            .is_some_and(|m| (m & 0o170_000) == 0o120_000)
}

fn is_zip_symlink<R: Read>(file: &ZipFile<'_, R>) -> bool {
    file.is_symlink()
        || file
            .unix_mode()
            .is_some_and(|m| (m & 0o170_000) == 0o120_000)
}

fn read_symlink_target<R: Read>(file: &mut ZipFile<'_, R>) -> Result<String> {
    let mut buf = Vec::new();
    file.take(MAX_SYMLINK_TARGET_BYTES).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
