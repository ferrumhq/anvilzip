use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, CompressionMethod, EntryMetadata, Result, SafeRelativePath};

use crate::common::{
    ARCHIVE_WRITE_BUF_CAPACITY, CachedInputMeta, ExtractReport, InputEntry, PackReport,
    collect_directory, is_reparse_point,
};
use crate::tar_common::{
    SharedCountReader, extract_many_from_tar_stream, extract_tar_stream, list_tar_stream,
};

const LIST_BUF_CAPACITY: usize = 64 * 1024;

/// Lists all entries in an uncompressed `.tar` stream, validating every path.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`], decoding, or I/O errors.
pub fn list_reader<R: Read>(reader: R) -> Result<Vec<EntryMetadata>> {
    list_tar_stream(reader, CompressionMethod::Store)
}

/// Lists all entries in an uncompressed `.tar` file on disk.
///
/// # Errors
///
/// Returns validation, decoding, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    list_reader(BufReader::with_capacity(
        LIST_BUF_CAPACITY,
        File::open(archive_path)?,
    ))
}

/// Extracts all entries from an uncompressed `.tar` stream through `guard`, enforcing path
/// safety, symlink/hardlink blocking, streaming quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read>(reader: R, guard: &mut GuardContext) -> Result<ExtractReport> {
    let (counting, bytes_read) = SharedCountReader::new(reader);
    extract_tar_stream(counting, &bytes_read, CompressionMethod::Store, guard)
}

/// Extracts an uncompressed `.tar` file from disk into `dest_root`, automatically inheriting
/// any Windows Mark-of-the-Web (`Zone.Identifier`) from `archive_path`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, decoding, or filesystem I/O errors.
pub fn extract_file(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    extract_reader(File::open(archive_path)?, &mut guard)
}

/// Extracts the selected `targets` from an uncompressed `.tar` stream in a single pass.
///
/// # Errors
///
/// Returns `NotFound` if any target is absent, or security policy, quota, decoding, or I/O errors.
pub fn extract_many_from_reader<R: Read>(
    reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }
    let (counting, bytes_read) = SharedCountReader::new(reader);
    extract_many_from_tar_stream(
        counting,
        &bytes_read,
        CompressionMethod::Store,
        targets,
        "tar",
        guard,
    )
}

/// Extracts a single entry matching `target` from an uncompressed `.tar` stream.
///
/// # Errors
///
/// Returns `NotFound` if `target` is absent, or security policy, quota, decoding, or I/O errors.
pub fn extract_one_from_reader<R: Read>(
    reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_many_from_reader(reader, std::slice::from_ref(target), guard).map(|r| r.bytes_written)
}

/// Extracts a single entry matching `target` from an uncompressed `.tar` file on disk,
/// inheriting any Windows Mark-of-the-Web tag from `archive_path`.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, decoding, or filesystem I/O errors.
pub fn extract_one_from_file(
    archive_path: &Path,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    extract_one_from_reader(File::open(archive_path)?, target, &mut guard)
}

/// Packs `entries` into a deterministic uncompressed `.tar` stream, rejecting symlinks
/// and reparse points and honoring `cancel` throughout writing.
///
/// # Errors
///
/// Returns validation, filesystem I/O, or cancellation (`Interrupted`) errors.
pub fn pack_entries_to_writer<W: Write>(
    entries: &[InputEntry],
    writer: W,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64),
) -> Result<PackReport> {
    if cancel.load(Ordering::SeqCst) {
        return Err(cancelled_error());
    }

    let progress_writer = TarProgressWriter {
        inner: writer,
        cancel,
        bytes_written: 0,
        on_progress,
    };
    let mut builder = tar::Builder::new(progress_writer);
    let mut report = PackReport::default();

    for entry in entries {
        if cancel.load(Ordering::SeqCst) {
            return Err(cancelled_error());
        }
        let step = if entry.is_dir {
            append_dir_entry(&mut builder, entry, &mut report)
        } else {
            append_file_entry(&mut builder, entry, &mut report)
        };
        if let Err(err) = step {
            if cancel.load(Ordering::SeqCst) {
                return Err(cancelled_error());
            }
            return Err(err);
        }
    }

    if cancel.load(Ordering::SeqCst) {
        return Err(cancelled_error());
    }
    let mut out = match builder.into_inner() {
        Ok(inner) => inner,
        Err(_) if cancel.load(Ordering::SeqCst) => return Err(cancelled_error()),
        Err(err) => return Err(AnvilZipError::Io(err)),
    };
    if let Err(err) = out.flush() {
        if cancel.load(Ordering::SeqCst) {
            return Err(cancelled_error());
        }
        return Err(AnvilZipError::Io(err));
    }
    Ok(report)
}

/// Collects `source_dir` contents and writes a deterministic uncompressed `.tar` archive.
///
/// # Errors
///
/// Returns validation or filesystem I/O errors.
pub fn pack_directory(source_dir: &Path, archive_path: &Path) -> Result<PackReport> {
    let entries = collect_directory(source_dir, false)?;
    let mut out = BufWriter::with_capacity(ARCHIVE_WRITE_BUF_CAPACITY, File::create(archive_path)?);
    let cancel = AtomicBool::new(false);
    let mut noop = |_| {};
    let report = pack_entries_to_writer(&entries, &mut out, &cancel, &mut noop)?;
    out.flush()?;
    Ok(report)
}

/// Re-labels a `.tar` report for a stream that goes through a compressor.
pub(crate) fn as_compressed_report(mut report: PackReport) -> PackReport {
    report.files_compressed = report.files_compressed.saturating_add(report.files_stored);
    report.files_stored = 0;
    report
}

fn append_dir_entry<W: Write>(
    builder: &mut tar::Builder<W>,
    entry: &InputEntry,
    report: &mut PackReport,
) -> Result<()> {
    let cached = resolve_input_meta(entry, true)?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(cached.unix_mode.unwrap_or(0o755));
    header.set_uid(0);
    header.set_gid(0);
    if let Some(secs) = cached
        .modified_unix_secs
        .and_then(|s| u64::try_from(s).ok())
    {
        header.set_mtime(secs);
    }
    header.set_cksum();

    builder.append_data(&mut header, entry.archive_path.as_str(), io::empty())?;
    report.entries_packed = report.entries_packed.saturating_add(1);
    Ok(())
}

fn append_file_entry<W: Write>(
    builder: &mut tar::Builder<W>,
    entry: &InputEntry,
    report: &mut PackReport,
) -> Result<()> {
    let cached = resolve_input_meta(entry, false)?;
    let file_size = cached.size;

    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(file_size);
    header.set_mode(cached.unix_mode.unwrap_or(0o644));
    header.set_uid(0);
    header.set_gid(0);
    if let Some(secs) = cached
        .modified_unix_secs
        .and_then(|s| u64::try_from(s).ok())
    {
        header.set_mtime(secs);
    }
    header.set_cksum();

    if file_size == 0 {
        builder.append_data(&mut header, entry.archive_path.as_str(), io::empty())?;
    } else {
        let file = File::open(&entry.source_path)?;
        builder.append_data(
            &mut header,
            entry.archive_path.as_str(),
            file.take(file_size),
        )?;
    }

    report.entries_packed = report.entries_packed.saturating_add(1);
    report.files_stored = report.files_stored.saturating_add(1);
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(file_size);
    Ok(())
}

fn resolve_input_meta(entry: &InputEntry, expect_dir: bool) -> Result<CachedInputMeta> {
    if let Some(meta) = entry.cached_meta {
        return Ok(meta);
    }
    let meta = fs::symlink_metadata(&entry.source_path)?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to pack symlink or reparse point `{}`",
                entry.source_path.display()
            ),
        )));
    }
    if expect_dir && !meta.is_dir() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected directory at `{}`", entry.source_path.display()),
        )));
    }
    if !expect_dir && !meta.is_file() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected regular file at `{}`", entry.source_path.display()),
        )));
    }
    Ok(CachedInputMeta::from_metadata(&meta, &entry.source_path))
}

struct TarProgressWriter<'a, W> {
    inner: W,
    cancel: &'a AtomicBool,
    bytes_written: u64,
    on_progress: &'a mut dyn FnMut(u64),
}

impl<W: Write> Write for TarProgressWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::SeqCst) {
            // Avoid `ErrorKind::Interrupted` inside `Write::write` because `Write::write_all`
            // retries `Interrupted` indefinitely.
            return Err(io::Error::other("operation cancelled"));
        }
        let n = self.inner.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        (self.on_progress)(self.bytes_written);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(io::Error::other("operation cancelled"));
        }
        self.inner.flush()
    }
}

fn cancelled_error() -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::ErrorKind::Interrupted,
        "operation cancelled",
    ))
}
