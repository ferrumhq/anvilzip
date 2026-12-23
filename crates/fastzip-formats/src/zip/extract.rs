use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

use ::zip::ZipArchive;
use ::zip::read::ZipFile;
use fastzip_guard::{ExtractionPolicy, GuardContext};
use fastzip_types::{EntryKind, EntryMetadata, FastZipError, Result, SafeRelativePath};

use crate::common::{ExtractReport, copy_to_guarded};
use crate::zip::{map_compression_method, map_zip_error};

const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;

/// Lists all entries from a `.zip` archive using Central Directory metadata without
/// decompressing file payloads.
///
/// # Errors
///
/// Returns [`FastZipError::InvalidPath`] if any archive entry contains an unsafe path,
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
                modified_unix_secs: raw.last_modified().and_then(zip_datetime_to_unix_secs),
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
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let mut report = ExtractReport::default();

    for idx in 0..archive.len() {
        extract_entry_at(&mut archive, idx, guard, &mut report)?;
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
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let file = File::open(archive_path)?;
    extract_reader(file, &mut guard)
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
    let mut archive = ZipArchive::new(reader).map_err(map_zip_error)?;
    let idx = find_entry_index(&archive, target)?.ok_or_else(|| {
        FastZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{target}` not found in zip archive"),
        ))
    })?;

    let mut report = ExtractReport::default();
    extract_entry_at(&mut archive, idx, guard, &mut report)?;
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
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let file = File::open(archive_path)?;
    extract_one_from_reader(file, target, &mut guard)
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
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    let mut file = archive.by_index(idx).map_err(map_zip_error)?;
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
        modified_unix_secs: file.last_modified().and_then(zip_datetime_to_unix_secs),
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
            return Err(FastZipError::SymlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
        EntryKind::Hardlink { target } => {
            guard.validate_entry(&meta)?;
            return Err(FastZipError::HardlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
    }

    Ok(())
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

fn zip_datetime_to_unix_secs(dt: ::zip::DateTime) -> Option<i64> {
    civil_datetime_to_unix_secs(
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

fn civil_datetime_to_unix_secs(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<i64> {
    if year == 0 || !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }

    let days = days_from_civil(i64::from(year), month, day);
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))
}

fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::{civil_datetime_to_unix_secs, zip_datetime_to_unix_secs};

    #[test]
    fn converts_valid_zip_datetimes_and_rejects_invalid_ones() {
        let dos_epoch = ::zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(zip_datetime_to_unix_secs(dos_epoch), Some(315_532_800));

        let leap_day = ::zip::DateTime::from_date_and_time(2024, 2, 29, 23, 59, 58).unwrap();
        assert_eq!(zip_datetime_to_unix_secs(leap_day), Some(1_709_251_198));
        assert_eq!(
            civil_datetime_to_unix_secs(2024, 2, 29, 23, 59, 59),
            Some(1_709_251_199)
        );

        assert_eq!(civil_datetime_to_unix_secs(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_datetime_to_unix_secs(2023, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 4, 31, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 13, 1, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 0, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 1, 24, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 1, 0, 60, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 1, 0, 0, 60), None);
        assert_eq!(civil_datetime_to_unix_secs(0, 1, 1, 0, 0, 0), None);
    }
}
