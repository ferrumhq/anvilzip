use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

use ::zip::read::ZipFile;
use ::zip::{ExtraField, ZipArchive};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, EntryKind, EntryMetadata, Result, SafeRelativePath};

use crate::common::{ExtractReport, copy_to_guarded};
use crate::zip::datetime::zip_datetime_to_unix_secs;
use crate::zip::{map_compression_method, map_zip_error};

const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;

/// Lists all entries from a `.zip` archive using Central Directory metadata without
/// decompressing file payloads.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] if any archive entry contains an unsafe path,
/// or ZIP/I/O errors if the archive is unreadable or corrupt.
pub fn list_reader<R: Read + Seek>(reader: R) -> Result<Vec<EntryMetadata>> {
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let mut entries = Vec::with_capacity(archive.len());

    for idx in 0..archive.len() {
        let (meta, needs_symlink_target) = {
            let raw = archive.by_index_raw(idx).map_err(map_zip_error)?;
            let name = raw.name().map_err(map_zip_error)?;
            let path = SafeRelativePath::parse(name.as_ref())?;
            let is_symlink = is_zip_symlink(&raw);
            let kind = if is_symlink {
                EntryKind::Symlink {
                    target: String::new(),
                }
            } else if raw.is_dir() {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            let meta = EntryMetadata {
                path,
                kind,
                uncompressed_size: raw.size(),
                compressed_size: raw.compressed_size(),
                method: map_compression_method(raw.compression()),
                modified_unix_secs: entry_modified_unix_secs(&raw),
                unix_mode: raw.unix_mode(),
                encrypted: raw.encrypted(),
            };
            (meta, is_symlink && !raw.encrypted())
        };

        let mut meta = meta;
        if needs_symlink_target {
            let mut file = archive.by_index(idx).map_err(map_zip_error)?;
            let target = read_symlink_target(&mut file)?;
            meta.kind = EntryKind::Symlink { target };
        }

        entries.push(meta);
    }

    Ok(entries)
}

/// Lists all entries from a `.zip` file on disk.
///
/// # Errors
///
/// Returns validation, ZIP parsing, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    let file = File::open(archive_path)?;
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
    let file = File::open(archive_path)?;
    extract_reader_with_password(file, password, &mut guard)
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
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let idx = find_entry_index(&archive, target)?.ok_or_else(|| {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{target}` not found in zip archive"),
        ))
    })?;

    let mut report = ExtractReport::default();
    extract_entry_at(&mut archive, idx, password, guard, &mut report)?;
    Ok(report.bytes_written)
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
    let file = File::open(archive_path)?;
    extract_one_from_reader_with_password(file, password, target, &mut guard)
}

fn find_entry_index<R: Read + Seek>(
    archive: &ZipArchive<R>,
    target: &SafeRelativePath,
) -> Result<Option<usize>> {
    if let Some(idx) = archive.index_for_name(target.as_str()) {
        return Ok(Some(idx));
    }

    for idx in 0..archive.len() {
        let Some(name_res) = archive.name_for_index(idx) else {
            continue;
        };
        let name = name_res.map_err(map_zip_error)?;
        if SafeRelativePath::parse(name.as_ref())? == *target {
            return Ok(Some(idx));
        }
    }

    Ok(None)
}

fn extract_entry_at<R: Read + Seek>(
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
