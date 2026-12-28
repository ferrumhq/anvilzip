//! Read-only RAR archive inspection and extraction (`unrar-rs` backend).

// UnRAR source code may be used in any software to handle
// RAR archives without limitations free of charge, but cannot be
// used to develop RAR (WinRAR) compatible archiver and to
// re-create RAR compression algorithm, which is proprietary.
// Distribution of modified UnRAR source code in separate form
// or as a part of other software is permitted, provided that
// full text of this paragraph, starting from "UnRAR source code"
// words, is included in license, or in documentation if license
// is not available, and in source code comments of resulting package.

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;
use std::time::UNIX_EPOCH;

use anvilzip_guard::{ExtractionPolicy, GuardContext, extract_anvilzip_error};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use unrar_rs::{HostOs, LimitKind, MemberInfo, RarArchive, RarError};

use crate::common::{ExtractReport, SlabPool, default_worker_threads};
use crate::extract_pipeline::{DiskWriterPool, SMALL_FILE_THRESHOLD, SlabSpillWriter};

/// Lists all entries in a `.rar` archive from header metadata without decompressing payloads.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] if any entry has an unsafe path, or RAR/I/O errors.
pub fn list_reader<R: Read + Seek + Send + 'static>(reader: R) -> Result<Vec<EntryMetadata>> {
    list_reader_with_password(reader, None)
}

/// Lists all entries in an optionally encrypted `.rar` archive from header metadata.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] if any entry has an unsafe path, or RAR/I/O errors.
pub fn list_reader_with_password<R: Read + Seek + Send + 'static>(
    reader: R,
    password: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    list_reader_with_comment(reader, password).map(|(entries, _)| entries)
}

/// Lists entries and returns the archive comment as UTF-8 bytes.
///
/// An unreadable comment is logged and left out instead of failing the listing.
///
/// # Errors
///
/// Returns validation, RAR parsing, or I/O errors.
pub fn list_reader_with_comment<R: Read + Seek + Send + 'static>(
    reader: R,
    password: Option<&str>,
) -> Result<(Vec<EntryMetadata>, Option<Vec<u8>>)> {
    let mut archive = open_archive(reader, password)?;
    let comment = match archive.comment() {
        Ok(comment) => comment.map(String::into_bytes),
        Err(err) => {
            tracing::warn!(error = %err, "failed to read the RAR archive comment");
            None
        }
    };
    let entries = archive
        .entries()
        .map(|member| member_to_metadata(&member))
        .collect::<Result<Vec<_>>>()?;
    Ok((entries, comment))
}

/// Lists all entries in a `.rar` file on disk.
///
/// # Errors
///
/// Returns validation, RAR parsing, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    list_file_with_password(archive_path, None)
}

/// Lists all entries in an optionally encrypted `.rar` file on disk.
///
/// # Errors
///
/// Returns validation, RAR parsing, or filesystem I/O errors.
pub fn list_file_with_password(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    let file = File::open(archive_path)?;
    list_reader_with_password(file, password)
}

/// Extracts all entries from a `.rar` archive through `guard`, enforcing path safety,
/// link blocking, streaming quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, RAR decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek + Send + 'static>(
    reader: R,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_reader_with_password(reader, None, guard)
}

/// Extracts all entries from an optionally encrypted `.rar` archive through `guard`.
///
/// # Errors
///
/// Returns security policy, quota, RAR decoding, or filesystem I/O errors.
pub fn extract_reader_with_password<R: Read + Seek + Send + 'static>(
    reader: R,
    password: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let has_password = password.is_some();
    let mut archive = open_archive(reader, password)?;
    let entries: Vec<EntryMetadata> = archive
        .entries()
        .map(|member| member_to_metadata(&member))
        .collect::<Result<_>>()?;

    guard.precreate_parent_dirs(
        entries
            .iter()
            .filter(|m| matches!(m.kind, EntryKind::File))
            .map(|m| &m.path),
    )?;

    let threads = default_worker_threads();
    if threads <= 1 || entries.len() < 2 {
        let mut report = ExtractReport::default();
        for (idx, meta) in entries.iter().enumerate() {
            extract_member(&mut archive, idx, meta, has_password, guard, &mut report)?;
        }
        return Ok(report);
    }

    let slab_pool = SlabPool::new((threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);
    let mut seen_paths: HashSet<SafeRelativePath> = HashSet::with_capacity(entries.len());
    let mut dirs_created = 0u64;

    let (files_extracted, bytes_written) = guard.with_parallel_session(|session| {
        DiskWriterPool::run(session, &slab_pool, threads, |writer_handle| {
            for (idx, meta) in entries.iter().enumerate() {
                if !seen_paths.insert(meta.path.clone()) {
                    writer_handle.flush_barrier()?;
                }

                match &meta.kind {
                    EntryKind::Directory => {
                        session.create_directory(meta)?;
                        dirs_created = dirs_created.saturating_add(1);
                    }
                    EntryKind::File => {
                        if meta.uncompressed_size <= SMALL_FILE_THRESHOLD as u64 {
                            let mut sink = SlabSpillWriter::new(writer_handle, meta.clone());
                            archive
                                .by_index(idx)
                                .map_err(|err| map_rar_error(err, has_password))?
                                .copy_to(&mut sink)
                                .map_err(|err| map_rar_error(err, has_password))?;
                            sink.finish()?;
                        } else {
                            let mut guarded = session.create_file(meta)?;
                            archive
                                .by_index(idx)
                                .map_err(|err| map_rar_error(err, has_password))?
                                .copy_to(&mut guarded)
                                .map_err(|err| map_rar_error(err, has_password))?;
                            let written = guarded.finish()?;
                            writer_handle.record_direct_file(written);
                        }
                    }
                    EntryKind::Symlink { target } => {
                        session.validate_entry(meta)?;
                        return Err(AnvilZipError::SymlinkBlocked {
                            path: meta.path.as_str().to_owned(),
                            target: target.clone(),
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
            }
            Ok(())
        })
    })?;

    Ok(ExtractReport {
        files_extracted,
        dirs_created,
        bytes_written,
    })
}

/// Extracts a `.rar` file from disk into `dest_root`, inheriting any Windows
/// Mark-of-the-Web (`Zone.Identifier`) tag from `archive_path`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, RAR decoding, or filesystem I/O errors.
pub fn extract_file(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    extract_file_with_password(archive_path, None, dest_root, policy)
}

/// Extracts an optionally encrypted `.rar` file from disk into `dest_root`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, RAR decoding, or filesystem I/O errors.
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

/// Extracts the selected `targets` from a `.rar` archive through a single `guard`.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, RAR, or I/O errors.
pub fn extract_many_from_reader<R: Read + Seek + Send + 'static>(
    reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_many_from_reader_with_password(reader, None, targets, guard)
}

/// Extracts the selected `targets` from an optionally encrypted `.rar` reader in archive order.
///
/// # Errors
///
/// Returns `NotFound` if any target is missing, or security policy, quota, RAR, or I/O errors.
pub fn extract_many_from_reader_with_password<R: Read + Seek + Send + 'static>(
    reader: R,
    password: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }

    let has_password = password.is_some();
    let mut archive = open_archive(reader, password)?;
    let mut remaining: BTreeSet<&SafeRelativePath> = targets.iter().collect();
    let mut matched: Vec<(usize, EntryMetadata)> = Vec::with_capacity(remaining.len());
    let max_entries = guard.policy().max_entries;
    let base_entries_seen = guard.entries_seen();
    let mut entries_scanned = 0u64;

    for (idx, member) in archive.entries().enumerate() {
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
        let meta = member_to_metadata(&member)?;
        if remaining.remove(&meta.path) {
            matched.push((idx, meta));
            if remaining.is_empty() {
                break;
            }
        }
    }

    if let Some(missing) = remaining.iter().next() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{missing}` not found in rar archive"),
        )));
    }

    let mut report = ExtractReport::default();
    for (idx, meta) in &matched {
        extract_member(&mut archive, *idx, meta, has_password, guard, &mut report)?;
    }
    Ok(report)
}

/// Extracts a single entry matching `target` from a `.rar` archive through `guard`.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not exist, or security policy, quota, RAR, or I/O errors.
pub fn extract_one_from_reader<R: Read + Seek + Send + 'static>(
    reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_one_from_reader_with_password(reader, None, target, guard)
}

/// Extracts a single entry matching `target` from an optionally encrypted `.rar` reader.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not exist, or security policy, quota, RAR, or I/O errors.
pub fn extract_one_from_reader_with_password<R: Read + Seek + Send + 'static>(
    reader: R,
    password: Option<&str>,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_many_from_reader_with_password(reader, password, std::slice::from_ref(target), guard)
        .map(|r| r.bytes_written)
}

/// Extracts a single entry matching `target` from a `.rar` file on disk, inheriting
/// any Windows Mark-of-the-Web tag from `archive_path`.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, RAR decoding, or filesystem I/O errors.
pub fn extract_one_from_file(
    archive_path: &Path,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    extract_one_from_file_with_password(archive_path, None, target, dest_root, policy)
}

/// Extracts a single entry matching `target` from an optionally encrypted `.rar` file on disk.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, RAR decoding, or filesystem I/O errors.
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

fn open_archive<R: Read + Seek + Send + 'static>(
    reader: R,
    password: Option<&str>,
) -> Result<RarArchive> {
    let has_password = password.is_some();
    let res = match password {
        Some(pw) if !pw.is_empty() => RarArchive::open_with_password(reader, pw),
        _ => RarArchive::open(reader),
    };
    res.map_err(|err| map_rar_error(err, has_password))
}

fn member_to_metadata(member: &MemberInfo) -> Result<EntryMetadata> {
    let path = SafeRelativePath::parse(&member.raw_name)?;
    let kind = if member.is_symlink {
        EntryKind::Symlink {
            target: member.link_target.clone().unwrap_or_default(),
        }
    } else if member.is_hardlink || member.is_file_copy {
        EntryKind::Hardlink {
            target: member.link_target.clone().unwrap_or_default(),
        }
    } else if member.is_directory {
        EntryKind::Directory
    } else {
        EntryKind::File
    };

    let method = match member.compression.method {
        unrar_rs::CompressionMethod::Store => CompressionMethod::Store,
        _ => CompressionMethod::Other,
    };

    let modified_unix_secs = member
        .mtime
        .and_then(|t| match t.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).ok(),
            Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
        });

    let unix_mode = matches!(member.host_os, HostOs::Unix | HostOs::Darwin)
        .then(|| member.attributes.unix_mode());

    Ok(EntryMetadata {
        path,
        kind,
        uncompressed_size: member.unpacked_size.unwrap_or(0),
        compressed_size: member.compressed_size,
        method,
        modified_unix_secs,
        unix_mode,
        encrypted: member.is_encrypted,
    })
}

fn extract_member(
    archive: &mut RarArchive,
    idx: usize,
    meta: &EntryMetadata,
    has_password: bool,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    match &meta.kind {
        EntryKind::Directory => {
            guard.create_directory(meta)?;
            report.dirs_created += 1;
        }
        EntryKind::File => {
            let mut guarded = guard.create_file(meta)?;
            archive
                .by_index(idx)
                .map_err(|err| map_rar_error(err, has_password))?
                .copy_to(&mut guarded)
                .map_err(|err| map_rar_error(err, has_password))?;
            let written = guarded.finish()?;
            report.files_extracted += 1;
            report.bytes_written = report.bytes_written.saturating_add(written);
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

fn map_rar_error(err: RarError, has_password: bool) -> AnvilZipError {
    match err {
        RarError::Io(io_err) => extract_anvilzip_error(io_err),
        RarError::EncryptedArchive | RarError::EncryptedMember { .. } => {
            if has_password {
                AnvilZipError::InvalidPassword
            } else {
                AnvilZipError::PasswordRequired
            }
        }
        RarError::InvalidPassword | RarError::WrongPassword { .. } => {
            AnvilZipError::InvalidPassword
        }
        err @ (RarError::UnsupportedFormat { .. }
        | RarError::UnsupportedCompression { .. }
        | RarError::UnsupportedEncryption { .. }
        | RarError::UnsupportedEncryptionKdf { .. }
        | RarError::UnsupportedFilter { .. }
        | RarError::UnsupportedLinkType { .. }) => {
            AnvilZipError::UnsupportedFormat(err.to_string())
        }
        RarError::ResourceLimit {
            kind,
            requested,
            max,
            ..
        } => match kind {
            LimitKind::UnpackedSize => AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes,
                limit: max,
                observed: requested,
            },
            LimitKind::HeadersPerVolume => AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryCount,
                limit: max,
                observed: requested,
            },
            other => AnvilZipError::CorruptArchive {
                context: format!(
                    "RAR resource limit exceeded ({other:?}): requested {requested}, max {max}"
                ),
            },
        },
        err @ (RarError::MemberNotFound { .. } | RarError::MemberIndexOutOfRange { .. }) => {
            AnvilZipError::Io(io::Error::new(io::ErrorKind::NotFound, err.to_string()))
        }
        other => AnvilZipError::CorruptArchive {
            context: other.to_string(),
        },
    }
}
