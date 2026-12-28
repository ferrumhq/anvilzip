use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{CompressionMethod, EntryMetadata, Result, SafeRelativePath};
use lzma_rust2::{XzOptions, XzReader, XzWriter};

use crate::common::{ExtractReport, InputEntry, PackReport};
use crate::tar_common::{
    SharedCountReader, extract_many_from_tar_stream, extract_tar_stream, list_tar_stream,
};
use crate::tar_raw;

const LIST_BUF_CAPACITY: usize = 64 * 1024;

/// Caps per-block XZ/LZMA2 decoder dictionary allocation (256 MiB) against OOM bombs.
pub const DEFAULT_XZ_MEM_LIMIT_KB: u32 = 256 * 1024;

/// Packs `entries` into a `.tar.xz` stream at preset `level` (`0..=9`) and finishes the stream.
///
/// # Errors
///
/// Returns validation, encoding, filesystem I/O, or cancellation errors.
pub fn pack_entries_to_writer<W: Write>(
    entries: &[InputEntry],
    writer: W,
    level: u32,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64),
) -> Result<PackReport> {
    let mut encoder = XzWriter::new(writer, XzOptions::with_preset(level))?;
    let report = tar_raw::pack_entries_to_writer(entries, &mut encoder, cancel, on_progress)?;
    encoder.finish()?.flush()?;
    Ok(tar_raw::as_compressed_report(report))
}

/// Lists all entries in a `.tar.xz` / `.txz` stream, validating every path.
///
/// # Errors
///
/// Returns [`anvilzip_types::AnvilZipError::InvalidPath`], decoding, or I/O errors.
pub fn list_reader<R: Read>(reader: R) -> Result<Vec<EntryMetadata>> {
    let decoder = XzReader::new_mem_limit(reader, true, DEFAULT_XZ_MEM_LIMIT_KB);
    list_tar_stream(decoder, CompressionMethod::Lzma2)
}

/// Lists all entries in a `.tar.xz` / `.txz` file on disk.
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

/// Extracts all entries from a `.tar.xz` / `.txz` stream through `guard`, enforcing path
/// safety, symlink/hardlink blocking, streaming quotas, and MoTW propagation.
///
/// # Errors
///
/// Returns security policy, quota, decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read>(reader: R, guard: &mut GuardContext) -> Result<ExtractReport> {
    let (counting, compressed_read) = SharedCountReader::new(reader);
    let decoder = XzReader::new_mem_limit(counting, true, DEFAULT_XZ_MEM_LIMIT_KB);
    extract_tar_stream(decoder, &compressed_read, CompressionMethod::Lzma2, guard)
}

/// Extracts a `.tar.xz` / `.txz` file from disk into `dest_root`, automatically inheriting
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

/// Extracts the selected `targets` from a `.tar.xz` / `.txz` stream in a single pass.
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
    let (counting, compressed_read) = SharedCountReader::new(reader);
    let decoder = XzReader::new_mem_limit(counting, true, DEFAULT_XZ_MEM_LIMIT_KB);
    extract_many_from_tar_stream(
        decoder,
        &compressed_read,
        CompressionMethod::Lzma2,
        targets,
        "tar.xz",
        guard,
    )
}

/// Extracts a single entry matching `target` from a `.tar.xz` / `.txz` stream.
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

/// Extracts a single entry matching `target` from a `.tar.xz` / `.txz` file on disk,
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
