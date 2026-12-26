use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use anvilzip_guard::{ExtractionPolicy, GuardContext, QuotaConfig, QuotaReader};
use anvilzip_types::{
    AnvilZipError, ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata, Result,
    SafeRelativePath, strip_archive_suffix,
};
use bzip2::read::MultiBzDecoder;
use flate2::read::{GzDecoder, MultiGzDecoder};
use lzma_rust2::XzReader;

use crate::common::{ExtractReport, copy_to_guarded, read_prefix};
use crate::tar_xz::DEFAULT_XZ_MEM_LIMIT_KB;

const LIST_BUF_CAPACITY: usize = 64 * 1024;
const DEFAULT_ENTRY_NAME: &str = "decompressed.bin";
const LIST_PROBE_MAX_BYTES: u64 = 16 * 1024 * 1024;
const LIST_PROBE_MAX_RATIO: u64 = 100;
const LIST_PROBE_RATIO_MIN_BYTES: u64 = 64 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamCodec {
    Gz,
    Bz2,
    Xz,
    Zst,
}

impl StreamCodec {
    #[must_use]
    pub const fn compression_method(self) -> CompressionMethod {
        match self {
            Self::Gz => CompressionMethod::Deflate,
            Self::Bz2 => CompressionMethod::Bzip2,
            Self::Xz => CompressionMethod::Lzma2,
            Self::Zst => CompressionMethod::Zstd,
        }
    }

    #[must_use]
    pub const fn from_archive_format(format: ArchiveFormat) -> Option<Self> {
        match format {
            ArchiveFormat::Gz => Some(Self::Gz),
            ArchiveFormat::Bz2 => Some(Self::Bz2),
            ArchiveFormat::Xz => Some(Self::Xz),
            ArchiveFormat::Zst => Some(Self::Zst),
            _ => None,
        }
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Gz => "gz",
            Self::Bz2 => "bz2",
            Self::Xz => "xz",
            Self::Zst => "zst",
        }
    }
}

/// Lists the single decompressed file entry represented by a standalone compressed stream
/// (`.gz`, `.bz2`, `.xz`, `.zst`), validating its synthesized [`SafeRelativePath`].
///
/// # Errors
///
/// Returns corrupt archive or I/O errors if the stream cannot be read or seeks fail.
pub fn list_reader<R: Read + Seek>(
    mut reader: R,
    codec: StreamCodec,
    archive_file_name: Option<&str>,
) -> Result<Vec<EntryMetadata>> {
    let compressed_size = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;

    let (path, modified_unix_secs) = resolve_entry_meta(&mut reader, codec, archive_file_name)?;
    let uncompressed_size = probe_uncompressed_size(&mut reader, codec, compressed_size)?;

    Ok(vec![EntryMetadata {
        path,
        kind: EntryKind::File,
        uncompressed_size,
        compressed_size,
        method: codec.compression_method(),
        modified_unix_secs,
        unix_mode: None,
        encrypted: false,
    }])
}

/// Lists the single entry represented by a standalone compressed file on disk.
///
/// # Errors
///
/// Returns corrupt archive or filesystem I/O errors.
pub fn list_file(archive_path: &Path, codec: StreamCodec) -> Result<Vec<EntryMetadata>> {
    let name = archive_path.file_name().and_then(|n| n.to_str());
    list_reader(
        BufReader::with_capacity(LIST_BUF_CAPACITY, File::open(archive_path)?),
        codec,
        name,
    )
}

/// Extracts a standalone compressed stream through `guard`, enforcing path safety,
/// streaming byte/ratio quotas via [`QuotaReader`] + [`anvilzip_guard::GuardedFile`], and MoTW.
///
/// # Errors
///
/// Returns security policy, quota, decoding, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek>(
    reader: R,
    codec: StreamCodec,
    archive_file_name: Option<&str>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_inner(reader, codec, archive_file_name, &[], guard)
}

/// Extracts a standalone compressed file from disk into `dest_root`, inheriting any
/// Windows Mark-of-the-Web (`Zone.Identifier`) from `archive_path`.
///
/// # Errors
///
/// Returns security policy, quota, MoTW, decoding, or filesystem I/O errors.
pub fn extract_file(
    archive_path: &Path,
    codec: StreamCodec,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let name = archive_path.file_name().and_then(|n| n.to_str());
    extract_reader(File::open(archive_path)?, codec, name, &mut guard)
}

/// Extracts the selected `targets` from a standalone compressed stream through `guard`.
///
/// # Errors
///
/// Returns `NotFound` if any requested target does not match the stream's synthesized entry
/// path, or security policy, quota, decoding, or I/O errors.
pub fn extract_many_from_reader<R: Read + Seek>(
    reader: R,
    codec: StreamCodec,
    archive_file_name: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }
    extract_inner(reader, codec, archive_file_name, targets, guard)
}

/// Extracts a single entry matching `target` from a standalone compressed stream.
///
/// # Errors
///
/// Returns `NotFound` if `target` does not match the synthesized entry path, or quota/I/O errors.
pub fn extract_one_from_reader<R: Read + Seek>(
    reader: R,
    codec: StreamCodec,
    archive_file_name: Option<&str>,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    extract_many_from_reader(
        reader,
        codec,
        archive_file_name,
        std::slice::from_ref(target),
        guard,
    )
    .map(|r| r.bytes_written)
}

/// Extracts a single entry matching `target` from a standalone compressed file on disk.
///
/// # Errors
///
/// Returns `NotFound`, security policy, quota, MoTW, decoding, or filesystem I/O errors.
pub fn extract_one_from_file(
    archive_path: &Path,
    codec: StreamCodec,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    let name = archive_path.file_name().and_then(|n| n.to_str());
    extract_one_from_reader(File::open(archive_path)?, codec, name, target, &mut guard)
}

fn extract_inner<R: Read + Seek>(
    mut reader: R,
    codec: StreamCodec,
    archive_file_name: Option<&str>,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let compressed_size = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;

    let (path, modified_unix_secs) = resolve_entry_meta(&mut reader, codec, archive_file_name)?;
    if let Some(missing) = targets.iter().find(|t| **t != path) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "entry `{missing}` not found in {} stream",
                codec.extension()
            ),
        )));
    }

    let compressed_hint = compressed_size.max(1);
    let meta = EntryMetadata {
        path,
        kind: EntryKind::File,
        uncompressed_size: 0,
        compressed_size: compressed_hint,
        method: codec.compression_method(),
        modified_unix_secs,
        unix_mode: None,
        encrypted: false,
    };

    let policy = guard.policy();
    let prior_total = guard.total_bytes_written();
    let quota_cfg = QuotaConfig {
        max_entry_bytes: policy.max_entry_bytes,
        max_total_remaining: policy
            .max_total_bytes
            .map(|limit| limit.saturating_sub(prior_total)),
        compressed_bytes_hint: Some(compressed_hint),
        max_compression_ratio: policy.max_compression_ratio,
        ratio_check_min_bytes: policy.ratio_check_min_bytes,
        archive_bytes: guard.archive_bytes().or(Some(compressed_hint)),
        prior_total_bytes: prior_total,
        global_ratio_min_bytes: policy.global_ratio_min_bytes(),
    };

    let guarded = guard.create_file(&meta)?;
    let written = decode_stream_into_guarded(reader, codec, quota_cfg, guarded)?;
    Ok(ExtractReport {
        files_extracted: 1,
        dirs_created: 0,
        bytes_written: written,
    })
}

fn decode_stream_into_guarded<R: Read>(
    reader: R,
    codec: StreamCodec,
    quota_cfg: QuotaConfig,
    guarded: anvilzip_guard::GuardedFile<'_>,
) -> Result<u64> {
    match codec {
        StreamCodec::Gz => {
            let mut qr = QuotaReader::new(MultiGzDecoder::new(reader), quota_cfg);
            copy_to_guarded(&mut qr, guarded)
        }
        StreamCodec::Bz2 => {
            let mut qr = QuotaReader::new(MultiBzDecoder::new(reader), quota_cfg);
            copy_to_guarded(&mut qr, guarded)
        }
        StreamCodec::Xz => {
            let decoder = XzReader::new_mem_limit(reader, true, DEFAULT_XZ_MEM_LIMIT_KB);
            let mut qr = QuotaReader::new(decoder, quota_cfg);
            copy_to_guarded(&mut qr, guarded)
        }
        StreamCodec::Zst => {
            let decoder = zstd::Decoder::new(reader)?;
            let mut qr = QuotaReader::new(decoder, quota_cfg);
            copy_to_guarded(&mut qr, guarded)
        }
    }
}

fn resolve_entry_meta<R: Read + Seek>(
    reader: &mut R,
    codec: StreamCodec,
    archive_file_name: Option<&str>,
) -> Result<(SafeRelativePath, Option<i64>)> {
    let (gz_name, mtime) = if codec == StreamCodec::Gz {
        read_gzip_header_meta(reader)?
    } else {
        (None, None)
    };

    if let Some(candidate) = gz_name.as_deref().and_then(validate_single_segment_name) {
        return Ok((candidate, mtime));
    }

    if let Some(raw_name) = archive_file_name {
        let stripped = strip_archive_suffix(raw_name);
        let is_bare_codec_dotfile = raw_name.starts_with('.')
            && stripped == raw_name
            && raw_name[1..].eq_ignore_ascii_case(codec.extension());
        if !is_bare_codec_dotfile && let Some(candidate) = validate_single_segment_name(stripped) {
            return Ok((candidate, mtime));
        }
    }

    Ok((SafeRelativePath::parse(DEFAULT_ENTRY_NAME)?, mtime))
}

fn read_gzip_header_meta<R: Read + Seek>(reader: &mut R) -> Result<(Option<String>, Option<i64>)> {
    reader.seek(SeekFrom::Start(0))?;
    let decoder = GzDecoder::new(&mut *reader);
    let (fname, mtime) = match decoder.header() {
        Some(hdr) => {
            let fname = hdr
                .filename()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .map(str::to_owned);
            let mtime = (hdr.mtime() != 0).then(|| i64::from(hdr.mtime()));
            (fname, mtime)
        }
        None => (None, None),
    };
    drop(decoder);
    reader.seek(SeekFrom::Start(0))?;
    Ok((fname, mtime))
}

fn validate_single_segment_name(raw: &str) -> Option<SafeRelativePath> {
    if raw.is_empty() || raw.contains(['/', '\\', ':', '\0']) {
        return None;
    }
    let parsed = SafeRelativePath::parse(raw).ok()?;
    (parsed.components().count() == 1).then_some(parsed)
}

fn probe_uncompressed_size<R: Read + Seek>(
    reader: &mut R,
    codec: StreamCodec,
    compressed_size: u64,
) -> Result<u64> {
    match codec {
        StreamCodec::Gz => {
            if compressed_size < 18 {
                return Err(AnvilZipError::CorruptArchive {
                    context: "truncated gzip stream".to_owned(),
                });
            }
            reader.seek(SeekFrom::End(-4))?;
            let mut isize_bytes = [0u8; 4];
            reader.read_exact(&mut isize_bytes)?;
            reader.seek(SeekFrom::Start(0))?;
            Ok(u64::from(u32::from_le_bytes(isize_bytes)))
        }
        StreamCodec::Zst => {
            reader.seek(SeekFrom::Start(0))?;
            let mut head = [0u8; 18];
            let n = read_prefix(reader, &mut head)?;
            reader.seek(SeekFrom::Start(0))?;
            if let Some(fcs) = parse_zstd_frame_content_size(&head[..n]) {
                return Ok(fcs);
            }
            probe_stream_len_bounded(reader, codec, compressed_size)
        }
        StreamCodec::Bz2 | StreamCodec::Xz => {
            probe_stream_len_bounded(reader, codec, compressed_size)
        }
    }
}

fn parse_zstd_frame_content_size(head: &[u8]) -> Option<u64> {
    if head.len() < 5 || !head.starts_with(&ZSTD_MAGIC) {
        return None;
    }
    let fhd = head[4];
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd & 0x20) != 0;
    let did_size = match fhd & 0x03 {
        1 => 1usize,
        2 => 2,
        3 => 4,
        _ => 0,
    };
    let offset = 5 + usize::from(!single_segment) + did_size;
    match (fcs_flag, single_segment) {
        (0, true) => head.get(offset).map(|&b| u64::from(b)),
        (1, _) => {
            let b: [u8; 2] = head.get(offset..offset + 2)?.try_into().ok()?;
            Some(u64::from(u16::from_le_bytes(b)) + 256)
        }
        (2, _) => {
            let b: [u8; 4] = head.get(offset..offset + 4)?.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(b)))
        }
        (3, _) => {
            let b: [u8; 8] = head.get(offset..offset + 8)?.try_into().ok()?;
            Some(u64::from_le_bytes(b))
        }
        _ => None,
    }
}

fn probe_stream_len_bounded<R: Read + Seek>(
    reader: &mut R,
    codec: StreamCodec,
    compressed_size: u64,
) -> Result<u64> {
    reader.seek(SeekFrom::Start(0))?;
    let res = match codec {
        StreamCodec::Gz => count_bounded(&mut MultiGzDecoder::new(&mut *reader), compressed_size),
        StreamCodec::Bz2 => count_bounded(&mut MultiBzDecoder::new(&mut *reader), compressed_size),
        StreamCodec::Xz => {
            let mut dec = XzReader::new_mem_limit(&mut *reader, true, DEFAULT_XZ_MEM_LIMIT_KB);
            count_bounded(&mut dec, compressed_size)
        }
        StreamCodec::Zst => {
            let mut dec = zstd::Decoder::new(&mut *reader)?;
            count_bounded(&mut dec, compressed_size)
        }
    };
    reader.seek(SeekFrom::Start(0))?;
    res
}

fn count_bounded<R: Read>(decoder: &mut R, compressed_size: u64) -> Result<u64> {
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    let denom = compressed_size.max(1);
    loop {
        let n = match decoder.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AnvilZipError::Io(err)),
        };
        total = total.saturating_add(n as u64);
        if total > LIST_PROBE_MAX_BYTES
            || (total >= LIST_PROBE_RATIO_MIN_BYTES && (total / denom) > LIST_PROBE_MAX_RATIO)
        {
            return Ok(0);
        }
    }
}
