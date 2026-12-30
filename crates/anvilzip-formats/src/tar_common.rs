use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};
use std::io::{self, Read};
use std::rc::Rc;

use anvilzip_guard::GuardContext;
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};

use crate::common::{
    ExtractReport, SlabPool, copy_to_guarded, default_worker_threads, skip_reader_with_quota,
};
use crate::extract_pipeline::{DiskWriterPool, SMALL_FILE_THRESHOLD, STREAM_SCRATCH_LEN};

pub(crate) struct SharedCountReader<R> {
    inner: R,
    bytes_read: Rc<Cell<u64>>,
}

impl<R> SharedCountReader<R> {
    pub(crate) fn new(inner: R) -> (Self, Rc<Cell<u64>>) {
        let counter = Rc::new(Cell::new(0u64));
        let reader = Self {
            inner,
            bytes_read: Rc::clone(&counter),
        };
        (reader, counter)
    }
}

impl<R: Read> Read for SharedCountReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read
            .set(self.bytes_read.get().saturating_add(n as u64));
        Ok(n)
    }
}

pub(crate) fn list_tar_stream<R: Read>(
    stream: R,
    method: CompressionMethod,
) -> Result<Vec<EntryMetadata>> {
    let mut archive = tar::Archive::new(stream);
    let mut entries = Vec::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        entries.push(tar_entry_metadata(&entry, 0, method)?);
    }
    Ok(entries)
}

/// A tar entry has no compressed size of its own, so its ratio is taken against the whole
/// archive. The bytes read so far stand in only when that size is unknown: before the first
/// large entry they are a few headers, which makes ordinary data look like a bomb.
fn ratio_base(archive_bytes: Option<u64>, compressed_read: &Cell<u64>) -> u64 {
    archive_bytes
        .unwrap_or_else(|| compressed_read.get())
        .max(1)
}

pub(crate) fn extract_tar_stream<R: Read>(
    stream: R,
    compressed_read: &Cell<u64>,
    method: CompressionMethod,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let archive_bytes = guard.archive_bytes();
    let threads = default_worker_threads();
    if threads <= 1 {
        let mut archive = tar::Archive::new(stream);
        let mut report = ExtractReport::default();

        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let compressed_hint = ratio_base(archive_bytes, compressed_read);
            let meta = tar_entry_metadata(&entry, compressed_hint, method)?;
            extract_tar_entry_with_meta(&mut entry, &meta, guard, &mut report)?;
        }

        return Ok(report);
    }

    let mut archive = tar::Archive::new(stream);
    let mut dirs_created = 0u64;
    let slab_pool = SlabPool::new((threads * 6).clamp(16, 96), SMALL_FILE_THRESHOLD);
    let mut stream_scratch = vec![0u8; STREAM_SCRATCH_LEN];
    let mut seen_paths: HashSet<SafeRelativePath> = HashSet::new();

    let (files_extracted, bytes_written) = guard.with_parallel_session(|session| {
        DiskWriterPool::run(session, &slab_pool, threads, |writer_handle| {
            for entry_res in archive.entries()? {
                let mut entry = entry_res?;
                let compressed_hint = ratio_base(archive_bytes, compressed_read);
                let meta = tar_entry_metadata(&entry, compressed_hint, method)?;

                if !seen_paths.insert(meta.path.clone()) {
                    writer_handle.flush_barrier()?;
                }

                match &meta.kind {
                    EntryKind::Directory => {
                        session.create_directory(&meta)?;
                        dirs_created = dirs_created.saturating_add(1);
                    }
                    EntryKind::File => {
                        writer_handle.submit_reader_entry(meta, &mut entry, &mut stream_scratch)?;
                    }
                    EntryKind::Symlink { target } => {
                        session.validate_entry(&meta)?;
                        return Err(AnvilZipError::SymlinkBlocked {
                            path: meta.path.as_str().to_owned(),
                            target: target.clone(),
                        });
                    }
                    EntryKind::Hardlink { target } => {
                        session.validate_entry(&meta)?;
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

pub(crate) fn extract_many_from_tar_stream<R: Read>(
    stream: R,
    compressed_read: &Cell<u64>,
    method: CompressionMethod,
    targets: &[SafeRelativePath],
    format_label: &str,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }

    let mut remaining: BTreeSet<&SafeRelativePath> = targets.iter().collect();
    let mut archive = tar::Archive::new(stream);
    let mut report = ExtractReport::default();
    let policy = guard.policy().clone();
    let archive_bytes = guard.archive_bytes();
    let base_entries_seen = guard.entries_seen();
    let mut entries_scanned = 0u64;
    let mut skipped_bytes = 0u64;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        entries_scanned = entries_scanned.saturating_add(1);
        let observed_entries = base_entries_seen.saturating_add(entries_scanned);
        if let Some(max_entries) = policy.max_entries
            && observed_entries > max_entries
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryCount,
                limit: max_entries,
                observed: observed_entries,
            });
        }

        let compressed_hint = ratio_base(archive_bytes, compressed_read);
        let meta = tar_entry_metadata(&entry, compressed_hint, method)?;
        if remaining.remove(&meta.path) {
            if matches!(meta.kind, EntryKind::File)
                && let Some(limit) = policy.max_total_bytes
            {
                let observed = guard
                    .total_bytes_written()
                    .saturating_add(skipped_bytes)
                    .saturating_add(meta.uncompressed_size);
                if observed > limit {
                    return Err(AnvilZipError::QuotaExceeded {
                        kind: QuotaKind::TotalBytes,
                        limit,
                        observed,
                    });
                }
            }
            extract_tar_entry_with_meta(&mut entry, &meta, guard, &mut report)?;
            if let Some(limit) = policy.max_total_bytes {
                let observed = guard.total_bytes_written().saturating_add(skipped_bytes);
                if observed > limit {
                    return Err(AnvilZipError::QuotaExceeded {
                        kind: QuotaKind::TotalBytes,
                        limit,
                        observed,
                    });
                }
            }
            if remaining.is_empty() {
                return Ok(report);
            }
            continue;
        }

        let current_written = guard.total_bytes_written();
        let max_total_remaining = policy
            .max_total_bytes
            .map(|limit| limit.saturating_sub(current_written));
        skip_reader_with_quota(
            &mut entry,
            &policy,
            archive_bytes,
            current_written,
            max_total_remaining,
            &mut skipped_bytes,
            || compressed_read.get().max(1),
        )?;
    }

    if let Some(missing) = remaining.iter().next() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{missing}` not found in {format_label} archive"),
        )));
    }

    Ok(report)
}

pub(crate) fn tar_entry_metadata<R: Read>(
    entry: &tar::Entry<'_, R>,
    compressed_hint: u64,
    method: CompressionMethod,
) -> Result<EntryMetadata> {
    let raw_path = entry.path()?;
    let path_str = raw_path
        .to_str()
        .ok_or_else(|| AnvilZipError::CorruptArchive {
            context: "non-UTF-8 path in tar archive".to_owned(),
        })?;
    let path = SafeRelativePath::parse(path_str)?;

    let header = entry.header();
    let kind = match header.entry_type() {
        tar::EntryType::Regular | tar::EntryType::Continuous => EntryKind::File,
        tar::EntryType::Directory => EntryKind::Directory,
        tar::EntryType::Symlink => {
            let target = entry
                .link_name()?
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            EntryKind::Symlink { target }
        }
        tar::EntryType::Link => {
            let target = entry
                .link_name()?
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            EntryKind::Hardlink { target }
        }
        other => {
            return Err(AnvilZipError::UnsupportedFormat(format!(
                "unsupported tar entry type: {other:?}"
            )));
        }
    };

    Ok(EntryMetadata {
        path,
        kind,
        uncompressed_size: header.size()?,
        compressed_size: compressed_hint,
        method,
        modified_unix_secs: header.mtime().ok().and_then(|v| i64::try_from(v).ok()),
        unix_mode: header.mode().ok(),
        encrypted: false,
    })
}

pub(crate) fn extract_tar_entry_with_meta<R: Read>(
    entry: &mut tar::Entry<'_, R>,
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
            let written = copy_to_guarded(entry, guarded)?;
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
