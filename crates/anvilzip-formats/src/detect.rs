use std::io::{self, Read, Seek, SeekFrom};

use anvilzip_types::{AnvilZipError, ArchiveFormat, Result};
use bzip2::read::MultiBzDecoder;
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;

use crate::common::read_prefix;
use crate::iso;
use crate::offset_reader::OffsetReader;
use crate::pe::{self, PeBounds};
use crate::tar_xz::DEFAULT_XZ_MEM_LIMIT_KB;

const SEVEN_Z_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const RAR4_MAGIC: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
const RAR5_MAGIC: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const GZIP_MAGIC: [u8; 3] = [0x1F, 0x8B, 0x08];
const CAB_MAGIC: [u8; 4] = *b"MSCF";
/// Resource path of the payload `IExpress` puts into its self-extracting executables.
const IEXPRESS_RESOURCE_PREFIX: &str = ".rsrc/RCDATA/CABINET/";
const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const ZIP_LOCAL_MAGIC: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_EOCD_MAGIC: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZSTD_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAX: u32 = 0x184D_2A5F;
const TAR_BLOCK_LEN: usize = 512;

const SFX_SCAN_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const SFX_SCAN_CHUNK_BYTES: usize = 64 * 1024;
const SFX_SCAN_OVERLAP_BYTES: usize = 8;
const SEVEN_Z_START_HEADER_LEN: u64 = 32;
const MAX_SFX_RAR_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedContainer {
    pub format: ArchiveFormat,
    pub offset: u64,
}

/// Probes `reader` by magic signatures and container structure to identify its archive or
/// PE format and byte offset, restoring the stream cursor to `0` before returning.
///
/// For `MZ`/PE files, embedded self-extracting archives (`ZIP`, `7z`, `RAR`, `CAB`) take
/// precedence over raw [`ArchiveFormat::Pe`].
///
/// # Errors
///
/// Returns [`AnvilZipError::UnsupportedFormat`] when no supported archive or PE container
/// is recognized, or propagates underlying I/O errors.
pub fn probe_reader<R: Read + Seek>(reader: &mut R) -> Result<DetectedContainer> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;

    let mut head = [0u8; 16];
    let n = read_prefix(reader, &mut head)?;
    let prefix = &head[..n];

    if let Some(format) = detect_container_magic(prefix) {
        reader.seek(SeekFrom::Start(0))?;
        return Ok(DetectedContainer { format, offset: 0 });
    }

    if let Some(compressed) = detect_compressed_stream_magic(prefix) {
        let is_tar = peek_compressed_is_tar(reader, compressed)?;
        reader.seek(SeekFrom::Start(0))?;
        let format = compressed.into_archive_format(is_tar);
        return Ok(DetectedContainer { format, offset: 0 });
    }

    let is_executable = prefix.starts_with(b"MZ");
    if !is_executable && file_len >= TAR_BLOCK_LEN as u64 && is_raw_tar_at_zero(reader)? {
        reader.seek(SeekFrom::Start(0))?;
        return Ok(DetectedContainer {
            format: ArchiveFormat::Tar,
            offset: 0,
        });
    }

    // Before the `MZ` and ZIP fallbacks: a ZIP stored inside an image must not win.
    if is_iso_image(reader, file_len)? {
        reader.seek(SeekFrom::Start(0))?;
        return Ok(DetectedContainer {
            format: ArchiveFormat::Iso,
            offset: 0,
        });
    }

    if is_executable {
        reader.seek(SeekFrom::Start(0))?;
        let pe_bounds = pe::inspect_pe_bounds(reader)?;

        if is_valid_zip_stream(reader)? {
            reader.seek(SeekFrom::Start(0))?;
            return Ok(DetectedContainer {
                format: ArchiveFormat::Zip,
                offset: 0,
            });
        }

        if let Some(sfx) = find_embedded_7z_or_rar_sfx(reader, file_len, pe_bounds)? {
            reader.seek(SeekFrom::Start(0))?;
            return Ok(sfx);
        }

        if let Some(bounds) = pe_bounds
            && let Some(offset) = find_embedded_cab(reader, file_len, bounds)?
        {
            reader.seek(SeekFrom::Start(0))?;
            return Ok(DetectedContainer {
                format: ArchiveFormat::Cab,
                offset,
            });
        }

        if pe_bounds.is_some() {
            reader.seek(SeekFrom::Start(0))?;
            return Ok(DetectedContainer {
                format: ArchiveFormat::Pe,
                offset: 0,
            });
        }
    } else if is_valid_zip_stream(reader)? {
        reader.seek(SeekFrom::Start(0))?;
        return Ok(DetectedContainer {
            format: ArchiveFormat::Zip,
            offset: 0,
        });
    }

    reader.seek(SeekFrom::Start(0))?;
    Err(AnvilZipError::UnsupportedFormat(
        "unrecognized archive or executable container".to_owned(),
    ))
}

/// Probes `reader` and returns the detected container along with an [`OffsetReader`]
/// anchored at the detected byte offset.
///
/// # Errors
///
/// Returns [`AnvilZipError::UnsupportedFormat`] or I/O errors if probing or seeking fails.
pub fn open_detected<R: Read + Seek>(
    mut reader: R,
) -> Result<(DetectedContainer, OffsetReader<R>)> {
    let detected = probe_reader(&mut reader)?;
    let stream = OffsetReader::new(reader, detected.offset)?;
    Ok((detected, stream))
}

#[derive(Clone, Copy)]
enum CompressedMagic {
    Gz,
    Bz2,
    Xz,
    Zst,
}

impl CompressedMagic {
    const fn into_archive_format(self, is_tar: bool) -> ArchiveFormat {
        match (self, is_tar) {
            (Self::Gz, true) => ArchiveFormat::TarGz,
            (Self::Gz, false) => ArchiveFormat::Gz,
            (Self::Bz2, true) => ArchiveFormat::TarBz2,
            (Self::Bz2, false) => ArchiveFormat::Bz2,
            (Self::Xz, true) => ArchiveFormat::TarXz,
            (Self::Xz, false) => ArchiveFormat::Xz,
            (Self::Zst, true) => ArchiveFormat::TarZst,
            (Self::Zst, false) => ArchiveFormat::Zst,
        }
    }
}

/// Checks for the `ISO 9660` identifier of the first volume descriptor.
fn is_iso_image<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<bool> {
    let at = iso::FIRST_DESCRIPTOR_SECTOR * iso::SECTOR + 1;
    if file_len < at + 5 {
        return Ok(false);
    }
    reader.seek(SeekFrom::Start(at))?;
    let mut identifier = [0u8; 5];
    reader.read_exact(&mut identifier)?;
    Ok(&identifier == b"CD001")
}

/// Looks for a cabinet at the start of the PE overlay, then in the `IExpress` resource.
fn find_embedded_cab<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    bounds: PeBounds,
) -> Result<Option<u64>> {
    let overlay = [bounds.sections_end, bounds.image_end]
        .into_iter()
        .flat_map(|end| [Some(end), align_up(end, 512), align_up(end, 4096)])
        .flatten();
    for offset in overlay {
        if offset < file_len && is_cab_header_at(reader, offset)? {
            return Ok(Some(offset));
        }
    }

    let entries = match pe::collect_pe_entries(reader) {
        Ok(entries) => entries,
        // A damaged resource tree only means there is no cabinet to find.
        Err(AnvilZipError::CorruptArchive { .. } | AnvilZipError::InvalidPath(_)) => {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    for entry in entries {
        if entry
            .metadata
            .path
            .as_str()
            .starts_with(IEXPRESS_RESOURCE_PREFIX)
            && is_cab_header_at(reader, entry.file_offset)?
        {
            return Ok(Some(entry.file_offset));
        }
    }
    Ok(None)
}

/// Checks the signature, the zeroed reserved field and the version, so stray bytes do not match.
fn is_cab_header_at<R: Read + Seek>(reader: &mut R, offset: u64) -> Result<bool> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut header = [0u8; 26];
    let n = read_prefix(reader, &mut header)?;
    Ok(n == header.len() && header[..4] == CAB_MAGIC && header[4..8] == [0; 4] && header[25] == 1)
}

fn detect_container_magic(prefix: &[u8]) -> Option<ArchiveFormat> {
    if prefix.starts_with(&CAB_MAGIC) {
        return Some(ArchiveFormat::Cab);
    }
    if prefix.starts_with(&SEVEN_Z_MAGIC) {
        return Some(ArchiveFormat::SevenZ);
    }
    if prefix.starts_with(&RAR5_MAGIC) || prefix.starts_with(&RAR4_MAGIC) {
        return Some(ArchiveFormat::Rar);
    }
    if prefix.starts_with(&ZIP_LOCAL_MAGIC) || prefix.starts_with(&ZIP_EOCD_MAGIC) {
        return Some(ArchiveFormat::Zip);
    }
    None
}

fn detect_compressed_stream_magic(prefix: &[u8]) -> Option<CompressedMagic> {
    if prefix.starts_with(&GZIP_MAGIC) {
        return Some(CompressedMagic::Gz);
    }
    if prefix.len() >= 4 && &prefix[..3] == b"BZh" && (b'1'..=b'9').contains(&prefix[3]) {
        return Some(CompressedMagic::Bz2);
    }
    if prefix.starts_with(&XZ_MAGIC) {
        return Some(CompressedMagic::Xz);
    }
    if prefix.len() >= 4 {
        if prefix.starts_with(&ZSTD_MAGIC) {
            return Some(CompressedMagic::Zst);
        }
        let magic_le = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        if (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic_le) {
            return Some(CompressedMagic::Zst);
        }
    }
    None
}

fn peek_compressed_is_tar<R: Read + Seek>(reader: &mut R, magic: CompressedMagic) -> Result<bool> {
    reader.seek(SeekFrom::Start(0))?;
    let is_tar = match magic {
        CompressedMagic::Gz => peek_decoder_is_tar(&mut MultiGzDecoder::new(&mut *reader)),
        CompressedMagic::Bz2 => peek_decoder_is_tar(&mut MultiBzDecoder::new(&mut *reader)),
        CompressedMagic::Xz => {
            let mut dec = XzReader::new_mem_limit(&mut *reader, true, DEFAULT_XZ_MEM_LIMIT_KB);
            peek_decoder_is_tar(&mut dec)
        }
        CompressedMagic::Zst => match zstd::Decoder::new(&mut *reader) {
            Ok(mut dec) => peek_decoder_is_tar(&mut dec),
            Err(_) => false,
        },
    };
    Ok(is_tar)
}

fn peek_decoder_is_tar<R: Read>(decoder: &mut R) -> bool {
    let mut first = [0u8; TAR_BLOCK_LEN];
    let Ok(n) = read_prefix(decoder, &mut first) else {
        return false;
    };
    if n < TAR_BLOCK_LEN {
        return false;
    }
    if is_tar_header_block(&first) {
        return true;
    }
    if first.iter().all(|&b| b == 0) {
        let mut rest = [0u8; TAR_BLOCK_LEN + 1];
        if let Ok(n2) = read_prefix(decoder, &mut rest) {
            return n2 == TAR_BLOCK_LEN && rest[..TAR_BLOCK_LEN].iter().all(|&b| b == 0);
        }
    }
    false
}

fn is_raw_tar_at_zero<R: Read + Seek>(reader: &mut R) -> Result<bool> {
    reader.seek(SeekFrom::Start(0))?;
    let mut block = [0u8; TAR_BLOCK_LEN];
    let n = read_prefix(reader, &mut block)?;
    Ok(n == TAR_BLOCK_LEN && is_tar_header_block(&block))
}

fn is_tar_header_block(block: &[u8; TAR_BLOCK_LEN]) -> bool {
    if block[0] == 0 {
        return false;
    }
    let Some(expected) = parse_tar_octal(&block[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &byte) in block.iter().enumerate() {
        let b = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += u64::from(b);
        signed_sum += i64::from(i8::from_ne_bytes([b]));
    }
    let checksum_ok =
        expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum.cast_unsigned());
    if !checksum_ok {
        return false;
    }
    if &block[257..263] == b"ustar\0" || &block[257..265] == b"ustar  \0" {
        return true;
    }
    // Legacy V7 tar without ustar magic: require valid name, typeflag, and size field.
    let name_end = block[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name_bytes = &block[..name_end];
    if name_bytes.is_empty()
        || name_bytes.iter().any(|&b| b < 0x20 || b == 0x7F)
        || std::str::from_utf8(name_bytes).is_err()
    {
        return false;
    }
    let valid_type = matches!(block[156], 0 | b'0'..=b'7');
    let valid_size = (block[124] & 0x80) != 0 || parse_tar_octal(&block[124..136]).is_some();
    valid_type && valid_size
}

fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let start = field.iter().position(|&b| b != b' ')?;
    let mut end = field.len();
    while end > start && matches!(field[end - 1], 0 | b' ') {
        end -= 1;
    }
    let digits = &field[start..end];
    if digits.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &b in digits {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        value = value.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(value)
}

fn is_valid_zip_stream<R: Read + Seek>(reader: &mut R) -> Result<bool> {
    reader.seek(SeekFrom::Start(0))?;
    match ::zip::ZipArchive::new(&mut *reader) {
        Ok(_) => Ok(true),
        Err(::zip::result::ZipError::Io(err)) => Err(AnvilZipError::Io(err)),
        Err(_) => Ok(false),
    }
}

fn align_up(offset: u64, alignment: u64) -> Option<u64> {
    let rem = offset % alignment;
    if rem == 0 {
        Some(offset)
    } else {
        offset.checked_add(alignment - rem)
    }
}

fn find_embedded_7z_or_rar_sfx<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    pe_bounds: Option<PeBounds>,
) -> Result<Option<DetectedContainer>> {
    if let Some(bounds) = pe_bounds {
        let mut candidates = [0u64; 6];
        let mut count = 0usize;
        for maybe_offset in [
            Some(bounds.sections_end),
            align_up(bounds.sections_end, 512),
            align_up(bounds.sections_end, 4096),
            Some(bounds.image_end),
            align_up(bounds.image_end, 512),
            align_up(bounds.image_end, 4096),
        ] {
            let Some(offset) = maybe_offset else {
                continue;
            };
            if offset < file_len && !candidates[..count].contains(&offset) {
                candidates[count] = offset;
                count += 1;
            }
        }
        for &offset in &candidates[..count] {
            if let Some(detected) = probe_sfx_at_offset(reader, offset, file_len)? {
                return Ok(Some(detected));
            }
        }
    }

    let scan_limit = file_len.min(SFX_SCAN_LIMIT_BYTES);
    let mut buf = vec![0u8; SFX_SCAN_CHUNK_BYTES];
    let mut chunk_start = 0u64;

    while chunk_start < scan_limit {
        let to_read = usize::try_from(scan_limit - chunk_start)
            .unwrap_or(SFX_SCAN_CHUNK_BYTES)
            .min(SFX_SCAN_CHUNK_BYTES);
        reader.seek(SeekFrom::Start(chunk_start))?;
        let read_len = read_prefix(reader, &mut buf[..to_read])?;
        if read_len == 0 {
            break;
        }
        let window = &buf[..read_len];
        for i in 0..window.len() {
            let b = window[i];
            if b != SEVEN_Z_MAGIC[0] && b != RAR4_MAGIC[0] {
                continue;
            }
            let tail = &window[i..];
            let candidate = chunk_start.saturating_add(i as u64);
            if tail.starts_with(&SEVEN_Z_MAGIC)
                && validate_7z_start_header(reader, candidate, file_len)?
            {
                return Ok(Some(DetectedContainer {
                    format: ArchiveFormat::SevenZ,
                    offset: candidate,
                }));
            }
            if (tail.starts_with(&RAR5_MAGIC) || tail.starts_with(&RAR4_MAGIC))
                && validate_rar_sfx_header(reader, candidate, file_len)?
            {
                return Ok(Some(DetectedContainer {
                    format: ArchiveFormat::Rar,
                    offset: candidate,
                }));
            }
        }

        if read_len < to_read || chunk_start.saturating_add(read_len as u64) >= scan_limit {
            break;
        }
        let step = read_len.saturating_sub(SFX_SCAN_OVERLAP_BYTES).max(1);
        chunk_start = chunk_start.saturating_add(step as u64);
    }

    Ok(None)
}

fn probe_sfx_at_offset<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_len: u64,
) -> Result<Option<DetectedContainer>> {
    if validate_7z_start_header(reader, offset, file_len)? {
        return Ok(Some(DetectedContainer {
            format: ArchiveFormat::SevenZ,
            offset,
        }));
    }
    if validate_rar_sfx_header(reader, offset, file_len)? {
        return Ok(Some(DetectedContainer {
            format: ArchiveFormat::Rar,
            offset,
        }));
    }
    Ok(None)
}

fn validate_7z_start_header<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_len: u64,
) -> Result<bool> {
    let Some(hdr_end) = offset.checked_add(SEVEN_Z_START_HEADER_LEN) else {
        return Ok(false);
    };
    if hdr_end > file_len {
        return Ok(false);
    }

    let mut hdr = [0u8; 32];
    if !read_exact_at_opt(reader, offset, &mut hdr)? {
        return Ok(false);
    }
    if hdr[..6] != SEVEN_Z_MAGIC || hdr[6] != 0 {
        return Ok(false);
    }

    let expected_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if ieee_crc32(&hdr[12..32]) != expected_crc {
        return Ok(false);
    }

    let next_offset = u64::from_le_bytes([
        hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17], hdr[18], hdr[19],
    ]);
    let next_size = u64::from_le_bytes([
        hdr[20], hdr[21], hdr[22], hdr[23], hdr[24], hdr[25], hdr[26], hdr[27],
    ]);
    let Some(next_end) = hdr_end
        .checked_add(next_offset)
        .and_then(|pos| pos.checked_add(next_size))
    else {
        return Ok(false);
    };
    Ok(next_end <= file_len)
}

fn validate_rar_sfx_header<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    file_len: u64,
) -> Result<bool> {
    let mut magic = [0u8; 8];
    let avail = file_len.saturating_sub(offset);
    if avail < RAR4_MAGIC.len() as u64 {
        return Ok(false);
    }
    reader.seek(SeekFrom::Start(offset))?;
    let n = read_prefix(reader, &mut magic)?;
    let prefix = &magic[..n];

    if prefix.starts_with(&RAR5_MAGIC) {
        return validate_rar5_main_header(reader, offset + RAR5_MAGIC.len() as u64, file_len);
    }
    if prefix.starts_with(&RAR4_MAGIC) {
        return validate_rar4_main_header(reader, offset + RAR4_MAGIC.len() as u64, file_len);
    }
    Ok(false)
}

fn validate_rar4_main_header<R: Read + Seek>(
    reader: &mut R,
    hdr_offset: u64,
    file_len: u64,
) -> Result<bool> {
    let mut fixed = [0u8; 7];
    if !read_exact_at_opt(reader, hdr_offset, &mut fixed)? {
        return Ok(false);
    }
    let expected_crc = u16::from_le_bytes([fixed[0], fixed[1]]);
    let head_type = fixed[2];
    let head_size = usize::from(u16::from_le_bytes([fixed[5], fixed[6]]));
    if head_type != 0x73 || !(13..=MAX_SFX_RAR_HEADER_BYTES).contains(&head_size) {
        return Ok(false);
    }
    let Some(end) = hdr_offset.checked_add(head_size as u64) else {
        return Ok(false);
    };
    if end > file_len {
        return Ok(false);
    }
    let mut hdr = vec![0u8; head_size];
    if !read_exact_at_opt(reader, hdr_offset, &mut hdr)? {
        return Ok(false);
    }
    let computed_crc = (ieee_crc32(&hdr[2..]) & 0xFFFF) as u16;
    Ok(computed_crc == expected_crc)
}

fn validate_rar5_main_header<R: Read + Seek>(
    reader: &mut R,
    hdr_offset: u64,
    file_len: u64,
) -> Result<bool> {
    let mut probe = [0u8; 16];
    let avail = file_len.saturating_sub(hdr_offset);
    if avail < 6 {
        return Ok(false);
    }
    reader.seek(SeekFrom::Start(hdr_offset))?;
    let n = read_prefix(reader, &mut probe)?;
    if n < 6 {
        return Ok(false);
    }
    let expected_crc = u32::from_le_bytes([probe[0], probe[1], probe[2], probe[3]]);
    let Some((head_size_u64, vint_len)) = decode_rar5_vint(&probe[4..n]) else {
        return Ok(false);
    };
    let Ok(head_size) = usize::try_from(head_size_u64) else {
        return Ok(false);
    };
    if !(1..=MAX_SFX_RAR_HEADER_BYTES).contains(&head_size) {
        return Ok(false);
    }
    let Some(total_len) = 4usize
        .checked_add(vint_len)
        .and_then(|v| v.checked_add(head_size))
    else {
        return Ok(false);
    };
    let Some(end) = hdr_offset.checked_add(total_len as u64) else {
        return Ok(false);
    };
    if end > file_len {
        return Ok(false);
    }
    let mut block = vec![0u8; total_len];
    if !read_exact_at_opt(reader, hdr_offset, &mut block)? {
        return Ok(false);
    }
    if ieee_crc32(&block[4..]) != expected_crc {
        return Ok(false);
    }
    let body = &block[4 + vint_len..];
    let Some((head_type, _)) = decode_rar5_vint(body) else {
        return Ok(false);
    };
    // RAR5 main archive header (1) or archive encryption header (4).
    Ok(head_type == 1 || head_type == 4)
}

fn decode_rar5_vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (idx, &byte) in bytes.iter().take(10).enumerate() {
        let shift = idx * 7;
        if shift >= 64 {
            return None;
        }
        value |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Some((value, idx + 1));
        }
    }
    None
}

fn read_exact_at_opt<R: Read + Seek>(reader: &mut R, offset: u64, buf: &mut [u8]) -> Result<bool> {
    reader.seek(SeekFrom::Start(offset))?;
    match reader.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
