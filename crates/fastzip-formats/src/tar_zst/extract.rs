use std::cell::Cell;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::rc::Rc;

use fastzip_guard::{ExtractionPolicy, GuardContext, extract_fastzip_error};
use fastzip_types::{
    CompressionMethod, EntryKind, EntryMetadata, FastZipError, Result, SafeRelativePath,
};

use crate::common::{ExtractReport, copy_to_guarded};
use crate::tar_zst::toc::{TarZstToc, TocEntry, TocEntryKind, corrupt, read_toc_from_reader};

/// Lists all entries in a `.tar.zst` archive.
///
/// Uses the trailing FastZip TOC skippable frame for O(1) listing when present, and
/// falls back to sequential streaming for standard `.tar.zst` archives.
///
/// # Errors
///
/// Returns [`FastZipError::InvalidPath`], [`FastZipError::CorruptArchive`], or I/O errors.
pub fn list_reader<R: Read + Seek>(mut reader: R) -> Result<Vec<EntryMetadata>> {
    if let Some(toc) = read_toc_from_reader(&mut reader)? {
        return Ok(toc.entries.iter().map(TocEntry::to_metadata).collect());
    }

    reader.seek(SeekFrom::Start(0))?;
    let decoder = zstd::stream::read::Decoder::new(reader)?;
    let mut archive = tar::Archive::new(decoder);
    let mut entries = Vec::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        entries.push(tar_entry_metadata(&entry, 0)?);
    }
    Ok(entries)
}

/// Lists all entries in a `.tar.zst` file on disk.
///
/// # Errors
///
/// Returns validation, decoding, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    let file = File::open(archive_path)?;
    list_reader(file)
}

/// Extracts all entries from a `.tar.zst` stream through `guard`, enforcing path safety,
/// symlink/hardlink blocking, streaming quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read>(reader: R, guard: &mut GuardContext) -> Result<ExtractReport> {
    let compressed_read = Rc::new(Cell::new(0u64));
    let counting = SharedCountReader {
        inner: reader,
        bytes_read: Rc::clone(&compressed_read),
    };
    let decoder = zstd::stream::read::Decoder::new(counting)?;
    let mut archive = tar::Archive::new(decoder);
    let mut report = ExtractReport::default();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let compressed_hint = compressed_read.get().max(1);
        extract_tar_entry(&mut entry, compressed_hint, guard, &mut report)?;
    }

    Ok(report)
}

/// Extracts a `.tar.zst` file from disk into `dest_root`, automatically inheriting any
/// Windows Mark-of-the-Web (`Zone.Identifier`) from `archive_path`.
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
    let file = File::open(archive_path)?;
    extract_reader(file, &mut guard)
}

/// Extracts a single entry matching `target` from a `.tar.zst` archive.
///
/// When a FastZip TOC skippable frame is present, seeks directly to only the Zstandard
/// frame(s) overlapping `target` without decompressing unrelated frames. Falls back to
/// sequential scanning for standard `.tar.zst` archives.
///
/// # Errors
///
/// Returns `NotFound` if `target` is absent, or security policy, quota, decoding, or I/O errors.
pub fn extract_one_from_reader<R: Read + Seek>(
    mut reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    if let Some(toc) = read_toc_from_reader(&mut reader)? {
        return extract_one_via_toc(&mut reader, &toc, target, guard);
    }

    reader.seek(SeekFrom::Start(0))?;
    let compressed_read = Rc::new(Cell::new(0u64));
    let counting = SharedCountReader {
        inner: reader,
        bytes_read: Rc::clone(&compressed_read),
    };
    let decoder = zstd::stream::read::Decoder::new(counting)?;
    let mut archive = tar::Archive::new(decoder);
    let mut report = ExtractReport::default();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let compressed_hint = compressed_read.get().max(1);
        let meta = tar_entry_metadata(&entry, compressed_hint)?;
        if &meta.path == target {
            extract_tar_entry_with_meta(&mut entry, &meta, guard, &mut report)?;
            return Ok(report.bytes_written);
        }
    }

    Err(FastZipError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        format!("entry `{target}` not found in tar.zst archive"),
    )))
}

/// Extracts a single entry matching `target` from a `.tar.zst` file on disk,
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
    let file = File::open(archive_path)?;
    extract_one_from_reader(file, target, &mut guard)
}

fn extract_one_via_toc<R: Read + Seek>(
    reader: &mut R,
    toc: &TarZstToc,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    let entry = toc
        .entries
        .iter()
        .find(|e| &e.path == target)
        .ok_or_else(|| {
            FastZipError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("entry `{target}` not found in tar.zst archive"),
            ))
        })?;

    if entry.kind == TocEntryKind::Directory {
        guard.create_directory(&entry.to_metadata())?;
        return Ok(0);
    }

    let range_end = entry
        .data_offset
        .checked_add(entry.uncompressed_size)
        .ok_or_else(|| corrupt("tar.zst entry offset overflow"))?;
    let covering_frames = find_covering_frames(&toc.frames, entry.data_offset, range_end)?;

    let mut meta = entry.to_metadata();
    meta.compressed_size = covering_frames.iter().fold(0u64, |acc, f| {
        acc.saturating_add(u64::from(f.compressed_size))
    });

    let mut guarded = guard.create_file(&meta)?;
    let mut cursor = entry.data_offset;
    let mut remaining = entry.uncompressed_size;
    let mut scratch = [0u8; 16 * 1024];

    for frame in covering_frames {
        if remaining == 0 {
            break;
        }
        reader.seek(SeekFrom::Start(frame.compressed_offset))?;
        let bounded = reader.by_ref().take(u64::from(frame.compressed_size));
        let mut decoder = zstd::stream::read::Decoder::new(bounded)?;

        let mut to_skip = cursor
            .checked_sub(frame.decompressed_offset)
            .ok_or_else(|| corrupt("tar.zst frame range gap"))?;
        while to_skip > 0 {
            let step = usize::try_from(to_skip)
                .unwrap_or(scratch.len())
                .min(scratch.len());
            let n = decoder.read(&mut scratch[..step])?;
            if n == 0 {
                return Err(corrupt("unexpected EOF while skipping within zstd frame"));
            }
            to_skip -= n as u64;
        }

        let frame_avail = u64::from(frame.decompressed_size)
            .checked_sub(cursor - frame.decompressed_offset)
            .ok_or_else(|| corrupt("tar.zst frame size underflow"))?;
        let mut to_copy = remaining.min(frame_avail);
        while to_copy > 0 {
            let step = usize::try_from(to_copy)
                .unwrap_or(scratch.len())
                .min(scratch.len());
            let n = decoder.read(&mut scratch[..step])?;
            if n == 0 {
                return Err(corrupt(
                    "unexpected EOF while reading entry from zstd frame",
                ));
            }
            guarded
                .write_all(&scratch[..n])
                .map_err(extract_fastzip_error)?;
            cursor = cursor.saturating_add(n as u64);
            remaining -= n as u64;
            to_copy -= n as u64;
        }
    }

    if remaining != 0 {
        return Err(corrupt(
            "tar.zst TOC frame table did not cover full entry payload",
        ));
    }

    guarded.finish()
}

fn find_covering_frames(
    frames: &[crate::tar_zst::toc::FrameIndexEntry],
    start: u64,
    end: u64,
) -> Result<&[crate::tar_zst::toc::FrameIndexEntry]> {
    if start == end {
        return Ok(&[]);
    }
    let first = frames.partition_point(|f| {
        f.decompressed_offset
            .saturating_add(u64::from(f.decompressed_size))
            <= start
    });
    if first >= frames.len() {
        return Err(corrupt("tar.zst entry offset outside frame index"));
    }
    let mut last = first;
    while last < frames.len() && frames[last].decompressed_offset < end {
        last += 1;
    }
    Ok(&frames[first..last])
}

fn tar_entry_metadata<R: Read>(
    entry: &tar::Entry<'_, R>,
    compressed_hint: u64,
) -> Result<EntryMetadata> {
    let raw_path = entry.path()?;
    let path_str = raw_path
        .to_str()
        .ok_or_else(|| corrupt("non-UTF-8 path in tar archive"))?;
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
            return Err(FastZipError::UnsupportedFormat(format!(
                "unsupported tar entry type: {other:?}"
            )));
        }
    };

    Ok(EntryMetadata {
        path,
        kind,
        uncompressed_size: header.size()?,
        compressed_size: compressed_hint,
        method: CompressionMethod::Zstd,
        modified_unix_secs: header.mtime().ok().and_then(|v| i64::try_from(v).ok()),
        unix_mode: header.mode().ok(),
        encrypted: false,
    })
}

fn extract_tar_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    compressed_hint: u64,
    guard: &mut GuardContext,
    report: &mut ExtractReport,
) -> Result<()> {
    let meta = tar_entry_metadata(entry, compressed_hint)?;
    extract_tar_entry_with_meta(entry, &meta, guard, report)
}

fn extract_tar_entry_with_meta<R: Read>(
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
            return Err(FastZipError::SymlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
        EntryKind::Hardlink { target } => {
            guard.validate_entry(meta)?;
            return Err(FastZipError::HardlinkBlocked {
                path: meta.path.as_str().to_owned(),
                target: target.clone(),
            });
        }
    }
    Ok(())
}

struct SharedCountReader<R> {
    inner: R,
    bytes_read: Rc<Cell<u64>>,
}

impl<R: Read> Read for SharedCountReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read
            .set(self.bytes_read.get().saturating_add(n as u64));
        Ok(n)
    }
}
