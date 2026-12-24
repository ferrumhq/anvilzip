use std::io::{self, Read};

use anvilzip_sandbox::CancelHandle;
use anvilzip_types::{AnvilZipError, Result};
use sha2::{Digest, Sha256};

use super::magic::detect_magic_format;

pub const MAX_INLINE_TEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_HEX_DUMP_BYTES: usize = 64 * 1024;
pub const PROBE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalCategory {
    Video,
    Audio,
    Pdf,
    Office,
    Image,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewKind {
    Text,
    Binary {
        format_label: &'static str,
    },
    ExternalCard {
        category: ExternalCategory,
        format_label: &'static str,
        note: Option<String>,
    },
}

#[must_use]
pub fn file_extension(name: &str) -> Option<&str> {
    name.rsplit_once('.')
        .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
        .map(|(_, ext)| ext)
}

pub(super) fn ext_in(ext: Option<&str>, candidates: &[&str]) -> bool {
    ext.is_some_and(|e| candidates.iter().any(|c| e.eq_ignore_ascii_case(c)))
}

#[must_use]
pub fn classify_preview_kind(file_name: &str, total_bytes: u64, prefix: &[u8]) -> PreviewKind {
    let ext = file_extension(file_name);
    let magic = detect_magic_format(prefix, file_name);

    if let Some(office_label) = classify_office_ext(ext) {
        return PreviewKind::ExternalCard {
            category: ExternalCategory::Office,
            format_label: office_label,
            note: None,
        };
    }

    if ext_in(
        ext,
        &[
            "exe", "dll", "msi", "msp", "so", "elf", "dylib", "sys", "drv", "ocx", "cpl", "scr",
            "com", "wasm", "class", "o", "obj", "lib", "a",
        ],
    ) {
        return PreviewKind::Binary {
            format_label: magic.unwrap_or("Executable / Binary"),
        };
    }

    if ext_in(ext, &["pdf"]) || magic == Some("PDF Document") {
        return PreviewKind::ExternalCard {
            category: ExternalCategory::Pdf,
            format_label: "PDF Document",
            note: None,
        };
    }

    if ext_in(
        ext,
        &[
            "mp4", "mkv", "mov", "webm", "avi", "wmv", "flv", "m4v", "mpg", "mpeg", "3gp",
        ],
    ) || matches!(
        magic,
        Some("MP4 / QuickTime Video" | "Matroska / WebM Video" | "AVI Video")
    ) {
        return PreviewKind::ExternalCard {
            category: ExternalCategory::Video,
            format_label: magic.unwrap_or("Video File"),
            note: None,
        };
    }

    if ext_in(
        ext,
        &[
            "mp3", "flac", "wav", "ogg", "opus", "m4a", "aac", "wma", "aiff",
        ],
    ) || matches!(
        magic,
        Some("FLAC Audio" | "Ogg Audio" | "MP3 Audio" | "WAV Audio")
    ) {
        return PreviewKind::ExternalCard {
            category: ExternalCategory::Audio,
            format_label: magic.unwrap_or("Audio File"),
            note: None,
        };
    }

    if let Some(img) = classify_image(ext, magic, prefix, total_bytes) {
        return img;
    }

    if let Some(label) = magic {
        return PreviewKind::Binary {
            format_label: label,
        };
    }

    if decode_utf8_prefix(prefix, total_bytes).is_some() {
        PreviewKind::Text
    } else {
        PreviewKind::Binary {
            format_label: "Unknown binary format",
        }
    }
}

fn classify_office_ext(ext: Option<&str>) -> Option<&'static str> {
    if ext_in(ext, &["docx", "doc", "odt", "rtf"]) {
        Some("Office Document")
    } else if ext_in(ext, &["xlsx", "xls", "ods"]) {
        Some("Office Spreadsheet")
    } else if ext_in(ext, &["pptx", "ppt", "odp"]) {
        Some("Office Presentation")
    } else if ext_in(ext, &["epub"]) {
        Some("EPUB Document")
    } else {
        None
    }
}

fn classify_image(
    ext: Option<&str>,
    magic: Option<&'static str>,
    prefix: &[u8],
    total_bytes: u64,
) -> Option<PreviewKind> {
    if ext_in(ext, &["svg"]) {
        return Some(if decode_utf8_prefix(prefix, total_bytes).is_some() {
            PreviewKind::Text
        } else {
            PreviewKind::Binary {
                format_label: "SVG Image",
            }
        });
    }

    let format_label = if let Some(label) = magic.filter(|m| {
        matches!(
            *m,
            "PNG Image"
                | "JPEG Image"
                | "GIF Image"
                | "WebP Image"
                | "BMP Image"
                | "Windows Icon (ICO)"
        )
    }) {
        label
    } else if ext_in(ext, &["png", "jpg", "jpeg", "webp", "gif", "bmp", "ico"]) {
        "Image"
    } else {
        return None;
    };

    Some(PreviewKind::ExternalCard {
        category: ExternalCategory::Image,
        format_label,
        note: Some(
            "Images are not decoded inside the main GUI process for security; open externally to view."
                .to_owned(),
        ),
    })
}

#[must_use]
pub fn decode_utf8_prefix(bytes: &[u8], total_bytes: u64) -> Option<(String, bool, usize)> {
    if bytes.contains(&0) {
        return None;
    }
    let truncated = total_bytes > bytes.len() as u64;
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            let clean = text.strip_prefix('\u{FEFF}').unwrap_or(text);
            Some((clean.to_owned(), truncated, bytes.len()))
        }
        Err(err) if truncated && err.error_len().is_none() => {
            let valid = &bytes[..err.valid_up_to()];
            let text = std::str::from_utf8(valid).ok()?;
            let clean = text.strip_prefix('\u{FEFF}').unwrap_or(text);
            Some((clean.to_owned(), true, valid.len()))
        }
        Err(_) => None,
    }
}

#[must_use]
pub fn compute_sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    encode_hex_lower(&hasher.finalize())
}

/// Computes the SHA-256 digest of `reader` in streaming 64 KiB chunks.
///
/// # Errors
///
/// Returns an `Interrupted` I/O error if `cancel` is triggered or any underlying read error.
pub fn compute_sha256_reader<R: Read>(
    reader: &mut R,
    cancel: Option<&CancelHandle>,
) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.is_some_and(CancelHandle::is_cancelled) {
            return Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            )));
        }
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(encode_hex_lower(&hasher.finalize()))
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(byte & 0x0F)]));
    }
    out
}

fn push_hex_u32(out: &mut String, value: usize) {
    for shift in (0..8).rev() {
        let nibble = (value >> (shift * 4)) & 0x0F;
        out.push(char::from(HEX_UPPER[nibble]));
    }
}

pub const HEX_DUMP_HEADER: &str =
    "Offset    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  |ASCII           |";

#[must_use]
pub fn format_hex_dump_row(offset: usize, chunk: &[u8]) -> String {
    let mut line = String::with_capacity(78);
    push_hex_u32(&mut line, offset);
    line.push_str("  ");
    for idx in 0..16 {
        if idx == 8 {
            line.push(' ');
        }
        if let Some(&b) = chunk.get(idx) {
            line.push(char::from(HEX_UPPER[usize::from(b >> 4)]));
            line.push(char::from(HEX_UPPER[usize::from(b & 0x0F)]));
            line.push(' ');
        } else {
            line.push_str("   ");
        }
    }
    line.push_str(" |");
    for &b in chunk {
        if b.is_ascii_graphic() || b == b' ' {
            line.push(char::from(b));
        } else {
            line.push('.');
        }
    }
    for _ in chunk.len()..16 {
        line.push(' ');
    }
    line.push('|');
    line
}

#[must_use]
pub fn format_hex_dump_lines(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .chunks(16)
        .enumerate()
        .map(|(row, chunk)| format_hex_dump_row(row * 16, chunk))
        .collect()
}
