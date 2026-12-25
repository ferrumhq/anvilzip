use std::io::{self, Read, Seek, SeekFrom};

use anvilzip_types::{AnvilZipError, ArchiveFormat, Result};

use crate::common::read_prefix;
use crate::offset_reader::OffsetReader;
use crate::pe::{self, PeBounds};

const SEVEN_Z_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const RAR4_MAGIC: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
const RAR5_MAGIC: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const GZIP_MAGIC: [u8; 3] = [0x1F, 0x8B, 0x08];
const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const ZIP_LOCAL_MAGIC: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_EOCD_MAGIC: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZSTD_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAX: u32 = 0x184D_2A5F;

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
/// For `MZ`/PE files, embedded self-extracting archives (`ZIP`, `7z`, `RAR`) take precedence
/// over raw [`ArchiveFormat::Pe`].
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

    if let Some(format) = detect_offset_zero_magic(prefix) {
        reader.seek(SeekFrom::Start(0))?;
        return Ok(DetectedContainer { format, offset: 0 });
    }

    if prefix.len() >= 2 && &prefix[..2] == b"MZ" {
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

fn detect_offset_zero_magic(prefix: &[u8]) -> Option<ArchiveFormat> {
    if prefix.starts_with(&SEVEN_Z_MAGIC) {
        return Some(ArchiveFormat::SevenZ);
    }
    if prefix.starts_with(&RAR5_MAGIC) || prefix.starts_with(&RAR4_MAGIC) {
        return Some(ArchiveFormat::Rar);
    }
    if prefix.len() >= 4 {
        if prefix.starts_with(&ZSTD_MAGIC) {
            return Some(ArchiveFormat::TarZst);
        }
        let magic_le = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        if (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic_le) {
            return Some(ArchiveFormat::TarZst);
        }
    }
    if prefix.starts_with(&GZIP_MAGIC) {
        return Some(ArchiveFormat::TarGz);
    }
    if prefix.starts_with(&XZ_MAGIC) {
        return Some(ArchiveFormat::TarXz);
    }
    if prefix.starts_with(&ZIP_LOCAL_MAGIC) || prefix.starts_with(&ZIP_EOCD_MAGIC) {
        return Some(ArchiveFormat::Zip);
    }
    None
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
