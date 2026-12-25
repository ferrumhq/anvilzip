use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;
use std::rc::Rc;

use anvilzip_guard::{ExtractionPolicy, GuardContext, extract_anvilzip_error};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};

use crate::common::{ExtractReport, check_decompressed_quota};
use crate::offset_reader::SharedOffsetFile;
use crate::tar_common::{
    SharedCountReader, extract_many_from_tar_stream, extract_tar_stream, list_tar_stream,
};
use crate::tar_zst::extract_parallel::extract_shared_file;
use crate::tar_zst::toc::{
    FrameIndexEntry, TarZstToc, TocEntry, TocEntryKind, corrupt, read_toc_from_reader,
};

/// Lists all entries in a `.tar.zst` archive.
///
/// Uses the trailing AnvilZip TOC skippable frame for O(1) listing when present, and
/// falls back to sequential streaming for standard `.tar.zst` archives.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`], [`AnvilZipError::CorruptArchive`], or I/O errors.
pub fn list_reader<R: Read + Seek>(mut reader: R) -> Result<Vec<EntryMetadata>> {
    if let Some(toc) = read_toc_from_reader(&mut reader)? {
        return Ok(toc
            .entries
            .into_iter()
            .map(TocEntry::into_metadata)
            .collect());
    }

    reader.seek(SeekFrom::Start(0))?;
    let decoder = zstd::stream::read::Decoder::new(reader)?;
    list_tar_stream(decoder, CompressionMethod::Zstd)
}

/// Lists all entries in a `.tar.zst` file on disk.
///
/// # Errors
///
/// Returns validation, decoding, or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    let file = BufReader::with_capacity(64 * 1024, File::open(archive_path)?);
    list_reader(file)
}

/// Extracts all entries from a `.tar.zst` stream through `guard`, enforcing path safety,
/// symlink/hardlink blocking, streaming quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read>(reader: R, guard: &mut GuardContext) -> Result<ExtractReport> {
    let (counting, compressed_read) = SharedCountReader::new(reader);
    let decoder = zstd::stream::read::Decoder::new(counting)?;
    extract_tar_stream(decoder, &compressed_read, CompressionMethod::Zstd, guard)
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
    let shared = SharedOffsetFile::new(file, 0)?;
    extract_shared_file(shared, &mut guard)
}

/// Extracts the selected `targets` from a `.tar.zst` archive.
///
/// When an AnvilZip TOC skippable frame is present, extracts directories first, sorts
/// target files by stream offset, and reuses the active Zstandard frame decoder across
/// files sharing a frame. Falls back to a single streaming tar pass without a TOC.
///
/// # Errors
///
/// Returns `NotFound` if any target is absent, or security policy, quota, decoding, or I/O errors.
pub fn extract_many_from_reader<R: Read + Seek>(
    mut reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }

    if let Some(toc) = read_toc_from_reader(&mut reader)? {
        return extract_many_via_toc(&mut reader, &toc, targets, guard);
    }

    reader.seek(SeekFrom::Start(0))?;
    let (counting, compressed_read) = SharedCountReader::new(reader);
    let decoder = zstd::stream::read::Decoder::new(counting)?;
    extract_many_from_tar_stream(
        decoder,
        &compressed_read,
        CompressionMethod::Zstd,
        targets,
        "tar.zst",
        guard,
    )
}

/// Extracts a single entry matching `target` from a `.tar.zst` archive.
///
/// When an AnvilZip TOC skippable frame is present, seeks directly to only the Zstandard
/// frame(s) overlapping `target` without decompressing unrelated frames. Falls back to
/// sequential scanning for standard `.tar.zst` archives.
///
/// # Errors
///
/// Returns `NotFound` if `target` is absent, or security policy, quota, decoding, or I/O errors.
pub fn extract_one_from_reader<R: Read + Seek>(
    reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_many_from_reader(reader, std::slice::from_ref(target), guard).map(|r| r.bytes_written)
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

fn extract_many_via_toc<R: Read + Seek>(
    reader: &mut R,
    toc: &TarZstToc,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let policy = guard.policy().clone();
    let (dirs, mut files) = select_toc_targets(toc, targets, guard.entries_seen(), &policy)?;

    let mut report = ExtractReport::default();
    for dir in dirs {
        guard.create_directory(&dir.to_metadata())?;
        report.dirs_created += 1;
    }

    if files.is_empty() {
        return Ok(report);
    }

    files.sort_unstable_by_key(|entry| entry.data_offset);

    let base_total_bytes = guard.total_bytes_written();
    let quota = TocQuota {
        policy: &policy,
        archive_bytes: guard.archive_bytes(),
        base_total_bytes,
        max_total_remaining: policy
            .max_total_bytes
            .map(|limit| limit.saturating_sub(base_total_bytes)),
    };
    let mut frames = FrameCursor::new(reader);

    for entry in files {
        let range_end = entry
            .data_offset
            .checked_add(entry.uncompressed_size)
            .ok_or_else(|| corrupt("tar.zst entry offset overflow"))?;
        let frame_range = find_covering_frame_range(&toc.frames, entry.data_offset, range_end)?;

        let mut meta = entry.to_metadata();
        meta.compressed_size = toc.frames[frame_range.clone()].iter().fold(0u64, |acc, f| {
            acc.saturating_add(u64::from(f.compressed_size))
        });

        let mut guarded = guard.create_file(&meta)?;
        let mut cursor = entry.data_offset;
        let mut remaining = entry.uncompressed_size;

        for frame_idx in frame_range {
            if remaining == 0 {
                break;
            }
            let frame = &toc.frames[frame_idx];
            frames.ensure_frame(frame_idx, frame, cursor)?;
            let to_skip = cursor
                .checked_sub(frames.current_pos()?)
                .ok_or_else(|| corrupt("tar.zst frame range gap"))?;
            frames.advance(
                to_skip,
                None,
                &quota,
                "unexpected EOF while skipping within zstd frame",
            )?;

            let offset_in_frame = cursor
                .checked_sub(frame.decompressed_offset)
                .ok_or_else(|| corrupt("tar.zst frame range gap"))?;
            let frame_avail = u64::from(frame.decompressed_size)
                .checked_sub(offset_in_frame)
                .ok_or_else(|| corrupt("tar.zst frame size underflow"))?;
            let to_copy = remaining.min(frame_avail);
            frames.advance(
                to_copy,
                Some(&mut guarded),
                &quota,
                "unexpected EOF while reading entry from zstd frame",
            )?;
            cursor = cursor.saturating_add(to_copy);
            remaining -= to_copy;
        }

        if remaining != 0 {
            return Err(corrupt(
                "tar.zst TOC frame table did not cover full entry payload",
            ));
        }

        let written = guarded.finish()?;
        report.files_extracted += 1;
        report.bytes_written = report.bytes_written.saturating_add(written);
    }

    Ok(report)
}

pub(super) fn select_toc_targets<'a>(
    toc: &'a TarZstToc,
    targets: &[SafeRelativePath],
    base_entries_seen: u64,
    policy: &ExtractionPolicy,
) -> Result<(Vec<&'a TocEntry>, Vec<&'a TocEntry>)> {
    let mut remaining: BTreeSet<&SafeRelativePath> = targets.iter().collect();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut entries_scanned = 0u64;

    for entry in &toc.entries {
        entries_scanned = entries_scanned.saturating_add(1);
        let observed = base_entries_seen.saturating_add(entries_scanned);
        if let Some(limit) = policy.max_entries
            && observed > limit
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryCount,
                limit,
                observed,
            });
        }
        if remaining.remove(&entry.path) {
            if entry.kind == TocEntryKind::Directory {
                dirs.push(entry);
            } else {
                files.push(entry);
            }
            if remaining.is_empty() {
                break;
            }
        }
    }

    if let Some(missing) = remaining.iter().next() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("entry `{missing}` not found in tar.zst archive"),
        )));
    }

    Ok((dirs, files))
}

struct TocQuota<'a> {
    policy: &'a ExtractionPolicy,
    archive_bytes: Option<u64>,
    base_total_bytes: u64,
    max_total_remaining: Option<u64>,
}

enum FrameState<S: Read + Seek> {
    Idle(S),
    Active {
        frame_idx: usize,
        pos: u64,
        decoder: zstd::stream::read::Decoder<'static, BufReader<CountingTakeReader<io::Take<S>>>>,
    },
}

struct FrameCursor<S: Read + Seek> {
    state: Option<FrameState<S>>,
    compressed_read: Rc<Cell<u64>>,
    total_decompressed: u64,
    scratch: [u8; 16 * 1024],
}

impl<S: Read + Seek> FrameCursor<S> {
    fn new(reader: S) -> Self {
        Self {
            state: Some(FrameState::Idle(reader)),
            compressed_read: Rc::new(Cell::new(0u64)),
            total_decompressed: 0,
            scratch: [0u8; 16 * 1024],
        }
    }

    fn ensure_frame(
        &mut self,
        frame_idx: usize,
        frame: &FrameIndexEntry,
        target_pos: u64,
    ) -> Result<()> {
        if matches!(
            &self.state,
            Some(FrameState::Active { frame_idx: cur, pos, .. })
                if *cur == frame_idx && *pos <= target_pos
        ) {
            return Ok(());
        }

        let mut reader = match self.state.take() {
            Some(FrameState::Idle(r)) => r,
            Some(FrameState::Active { decoder, .. }) => {
                decoder.finish().into_inner().inner.into_inner()
            }
            None => return Err(corrupt("tar.zst frame decoder state lost")),
        };
        reader.seek(SeekFrom::Start(frame.compressed_offset))?;
        let bounded = CountingTakeReader {
            inner: reader.take(u64::from(frame.compressed_size)),
            counter: Rc::clone(&self.compressed_read),
        };
        let decoder = zstd::stream::read::Decoder::new(bounded)?;
        self.state = Some(FrameState::Active {
            frame_idx,
            pos: frame.decompressed_offset,
            decoder,
        });
        Ok(())
    }

    fn current_pos(&self) -> Result<u64> {
        match &self.state {
            Some(FrameState::Active { pos, .. }) => Ok(*pos),
            _ => Err(corrupt("tar.zst frame decoder not active")),
        }
    }

    fn advance(
        &mut self,
        bytes: u64,
        out: Option<&mut anvilzip_guard::GuardedFile<'_>>,
        quota: &TocQuota<'_>,
        eof_context: &str,
    ) -> Result<()> {
        let Some(FrameState::Active { pos, decoder, .. }) = self.state.as_mut() else {
            return Err(corrupt("tar.zst frame decoder not active"));
        };
        let mut left = bytes;
        copy_or_skip_frame_bytes(
            decoder,
            &mut self.scratch,
            &mut left,
            out,
            quota,
            &mut self.total_decompressed,
            &self.compressed_read,
            eof_context,
        )?;
        *pos = pos.saturating_add(bytes);
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_or_skip_frame_bytes<R: Read>(
    decoder: &mut R,
    scratch: &mut [u8],
    bytes_left: &mut u64,
    mut out: Option<&mut anvilzip_guard::GuardedFile<'_>>,
    quota: &TocQuota<'_>,
    total_decompressed: &mut u64,
    compressed_read: &Cell<u64>,
    eof_context: &str,
) -> Result<()> {
    while *bytes_left > 0 {
        let step = usize::try_from(*bytes_left)
            .unwrap_or(scratch.len())
            .min(scratch.len());
        let n = decoder.read(&mut scratch[..step])?;
        if n == 0 {
            return Err(corrupt(eof_context));
        }
        *total_decompressed = total_decompressed.saturating_add(n as u64);
        check_decompressed_quota(
            quota.policy,
            quota.archive_bytes,
            quota.base_total_bytes,
            quota.max_total_remaining,
            *total_decompressed,
            compressed_read.get(),
        )?;
        if let Some(writer) = out.as_deref_mut() {
            writer
                .write_all(&scratch[..n])
                .map_err(extract_anvilzip_error)?;
        }
        *bytes_left -= n as u64;
    }
    Ok(())
}

pub(super) fn find_covering_frame_range(
    frames: &[FrameIndexEntry],
    start: u64,
    end: u64,
) -> Result<Range<usize>> {
    if start == end {
        return Ok(0..0);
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
    Ok(first..last)
}

struct CountingTakeReader<R> {
    inner: R,
    counter: Rc<Cell<u64>>,
}

impl<R: Read> Read for CountingTakeReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.counter
            .set(self.counter.get().saturating_add(n as u64));
        Ok(n)
    }
}
