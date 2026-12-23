#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KnownFormat {
    Jpeg,
    Png,
    Gif,
    Webp,
    Avif,
    Heic,
    JpegXl,
    Mp4,
    MkvWebm,
    Ogg,
    Flac,
    Mp3,
    Aac,
    Woff,
    Woff2,
    Zip,
    SevenZ,
    Zstd,
    Gzip,
    Xz,
    Bzip2,
    Lz4,
    Rar,
}

/// Identifies already-compressed formats from leading magic bytes without trusting file extensions.
#[must_use]
pub fn detect_incompressible_magic(sample: &[u8]) -> Option<KnownFormat> {
    if let Some(format) = detect_container_magic(sample) {
        return Some(format);
    }
    detect_media_magic(sample)
}

fn detect_container_magic(sample: &[u8]) -> Option<KnownFormat> {
    match sample {
        [b'P', b'K', 0x03, 0x04, ..] | [b'P', b'K', 0x05, 0x06, ..] => Some(KnownFormat::Zip),
        [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, ..] => Some(KnownFormat::SevenZ),
        [0x28, 0xB5, 0x2F, 0xFD, ..] => Some(KnownFormat::Zstd),
        [0x1F, 0x8B, 0x08, ..] => Some(KnownFormat::Gzip),
        [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, ..] => Some(KnownFormat::Xz),
        [b'B', b'Z', b'h', b'1'..=b'9', ..] => Some(KnownFormat::Bzip2),
        [0x04, 0x22, 0x4D, 0x18, ..] => Some(KnownFormat::Lz4),
        [b'R', b'a', b'r', b'!', 0x1A, 0x07, 0x00, ..]
        | [b'R', b'a', b'r', b'!', 0x1A, 0x07, 0x01, 0x00, ..] => Some(KnownFormat::Rar),
        _ => None,
    }
}

fn detect_media_magic(sample: &[u8]) -> Option<KnownFormat> {
    if let Some(format) = detect_isobmff(sample) {
        return Some(format);
    }

    match sample {
        [0xFF, 0xD8, 0xFF, ..] => Some(KnownFormat::Jpeg),
        [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, ..] => Some(KnownFormat::Png),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some(KnownFormat::Gif),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some(KnownFormat::Webp),
        [
            0x00,
            0x00,
            0x00,
            0x0C,
            b'J',
            b'X',
            b'L',
            b' ',
            0x0D,
            0x0A,
            0x87,
            0x0A,
            ..,
        ] => Some(KnownFormat::JpegXl),
        [0x1A, 0x45, 0xDF, 0xA3, ..] => Some(KnownFormat::MkvWebm),
        [b'O', b'g', b'g', b'S', ..] => Some(KnownFormat::Ogg),
        [b'f', b'L', b'a', b'C', ..] => Some(KnownFormat::Flac),
        [b'w', b'O', b'F', b'F', ..] => Some(KnownFormat::Woff),
        [b'w', b'O', b'F', b'2', ..] => Some(KnownFormat::Woff2),
        [b'I', b'D', b'3', ver_major, ver_minor, ..] if *ver_major < 0xFF && *ver_minor < 0xFF => {
            Some(KnownFormat::Mp3)
        }
        // Validate MPEG Layer III bitrate (not 0xF) and sample-rate (not 0x3) bits.
        [0xFF, 0xFB | 0xF3 | 0xF2, hdr, ..] if (*hdr & 0xF0) != 0xF0 && (*hdr & 0x0C) != 0x0C => {
            Some(KnownFormat::Mp3)
        }
        // Validate ADTS sampling frequency index (< 13 per ISO/IEC 13818-7).
        [0xFF, 0xF1 | 0xF9, hdr, ..] if ((*hdr >> 2) & 0x0F) < 13 => Some(KnownFormat::Aac),
        _ => None,
    }
}

fn detect_isobmff(sample: &[u8]) -> Option<KnownFormat> {
    if sample.len() < 12 || &sample[4..8] != b"ftyp" {
        return None;
    }

    match &sample[8..12] {
        b"avif" | b"avis" => Some(KnownFormat::Avif),
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" => Some(KnownFormat::Heic),
        b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"M4V " | b"M4A " | b"qt  " | b"3gp4"
        | b"3gp5" | b"3gp6" | b"dash" => Some(KnownFormat::Mp4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{KnownFormat, detect_incompressible_magic};

    #[test]
    fn detects_compressed_archives() {
        let cases: &[(&[u8], KnownFormat)] = &[
            (b"PK\x03\x04\x14\x00", KnownFormat::Zip),
            (b"PK\x05\x06\x00\x00", KnownFormat::Zip),
            (b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04", KnownFormat::SevenZ),
            (b"\x28\xB5\x2F\xFD\x00\x58", KnownFormat::Zstd),
            (b"\x1F\x8B\x08\x00\x00\x00", KnownFormat::Gzip),
            (b"\xFD\x37\x7A\x58\x5A\x00\x00", KnownFormat::Xz),
            (b"BZh91AY&SY", KnownFormat::Bzip2),
            (b"\x04\x22\x4D\x18\x64\x40", KnownFormat::Lz4),
            (b"Rar!\x1A\x07\x00\xCF", KnownFormat::Rar),
            (b"Rar!\x1A\x07\x01\x00\x00", KnownFormat::Rar),
        ];

        for &(bytes, expected) in cases {
            assert_eq!(detect_incompressible_magic(bytes), Some(expected));
        }
    }

    #[test]
    fn detects_compressed_media_and_fonts() {
        let cases: &[(&[u8], KnownFormat)] = &[
            (b"\xFF\xD8\xFF\xE0\x00\x10JFIF", KnownFormat::Jpeg),
            (b"\x89PNG\r\n\x1A\n\x00\x00", KnownFormat::Png),
            (b"GIF89a\x01\x00", KnownFormat::Gif),
            (b"RIFF\x24\x00\x00\x00WEBPVP8 ", KnownFormat::Webp),
            (b"\x00\x00\x00\x1Cftypavif\x00\x00", KnownFormat::Avif),
            (b"\x00\x00\x00\x18ftypheic\x00\x00", KnownFormat::Heic),
            (b"\x00\x00\x00\x20ftypisom\x00\x00", KnownFormat::Mp4),
            (b"\x00\x00\x00\x0CJXL \r\n\x87\n\x00", KnownFormat::JpegXl),
            (b"\x1A\x45\xDF\xA3\x9F\x42", KnownFormat::MkvWebm),
            (b"OggS\x00\x02\x00\x00", KnownFormat::Ogg),
            (b"fLaC\x00\x00\x00\x22", KnownFormat::Flac),
            (b"ID3\x03\x00\x00\x00", KnownFormat::Mp3),
            (b"\xFF\xFB\x90\x64\x00", KnownFormat::Mp3),
            (b"\xFF\xF1\x50\x80\x00", KnownFormat::Aac),
            (b"wOFF\x00\x01\x00\x00", KnownFormat::Woff),
            (b"wOF2\x00\x01\x00\x00", KnownFormat::Woff2),
        ];

        for &(bytes, expected) in cases {
            assert_eq!(detect_incompressible_magic(bytes), Some(expected));
        }
    }

    #[test]
    fn ignores_uncompressed_and_short_inputs() {
        let negative_cases: &[&[u8]] = &[
            b"",
            b"PK",
            b"{\"key\": \"value\", \"count\": 42}",
            b"RIFF\x24\x00\x00\x00WAVEfmt ",
            b"BM\x36\x00\x0C\x00\x00\x00",
            b"%PDF-1.7\n1 0 obj",
            b"BZh0invalid",
            b"\xFF\xFB\xFC\x00",
            b"\xFF\xF1\x3C\x00",
            b"\x00\x00\x00\x18ftypunkn\x00\x00",
        ];

        for &bytes in negative_cases {
            assert_eq!(
                detect_incompressible_magic(bytes),
                None,
                "unexpected match for {bytes:?}"
            );
        }
    }
}
