use anvilzip_sandbox::SecureTempDir;
use anvilzip_types::SafeRelativePath;

use super::classify::format_hex_dump_row;
use super::magic::detect_magic_format;
use super::text_model::{build_wrapped_rows, find_line_matches, split_line_ranges};
use super::*;

fn make_pe_header(opt_magic: u16, is_dll: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 160];
    buf[0..2].copy_from_slice(b"MZ");
    let pe_offset: u32 = 0x80;
    buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());
    let off = pe_offset as usize;
    buf[off..off + 4].copy_from_slice(b"PE\0\0");
    let characteristics: u16 = if is_dll { 0x2002 } else { 0x0002 };
    buf[off + 22..off + 24].copy_from_slice(&characteristics.to_le_bytes());
    buf[off + 24..off + 26].copy_from_slice(&opt_magic.to_le_bytes());
    buf
}

fn make_elf_header(class: u8, e_type: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 32];
    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = class;
    buf[5] = 1; // little-endian
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf
}

#[test]
fn classifies_text_and_handles_bom_and_rejects_nul_or_invalid_utf8() {
    let (plain, truncated, shown) =
        decode_text_prefix(b"hello\nworld\n", 12).expect("valid UTF-8 text");
    assert_eq!(plain, "hello\nworld\n");
    assert!(!truncated);
    assert_eq!(shown, 12);

    let bom_bytes = b"\xEF\xBB\xBFfn main() {}";
    let (clean, truncated, _) =
        decode_text_prefix(bom_bytes, bom_bytes.len() as u64).expect("BOM UTF-8");
    assert_eq!(clean, "fn main() {}");
    assert!(!truncated);

    assert!(decode_text_prefix(b"abc\0def", 7).is_none());
    assert!(decode_text_prefix(&[0xFF, 0xFE, 0xFD], 3).is_none());
}

#[test]
fn truncates_utf8_text_above_2mib_without_splitting_multibyte_chars() {
    // 4-byte UTF-8 emoji straddling the 2 MiB cut boundary.
    let mut prefix = vec![b'a'; MAX_INLINE_TEXT_BYTES - 2];
    let emoji = "🔥".as_bytes();
    assert_eq!(emoji.len(), 4);
    prefix.extend_from_slice(&emoji[..2]);
    assert_eq!(prefix.len(), MAX_INLINE_TEXT_BYTES);

    let total = (MAX_INLINE_TEXT_BYTES + 1024) as u64;
    let (text, truncated, shown) = decode_text_prefix(&prefix, total)
        .expect("truncated UTF-8 must trim trailing partial char");
    assert!(truncated);
    assert_eq!(shown, MAX_INLINE_TEXT_BYTES - 2);
    assert_eq!(text.len(), MAX_INLINE_TEXT_BYTES - 2);
}

fn utf16_bytes(text: &str, big_endian: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in std::iter::once(0xFEFF).chain(text.encode_utf16()) {
        bytes.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    bytes
}

#[test]
fn decodes_utf16_with_either_byte_order_mark() {
    for big_endian in [false, true] {
        let bytes = utf16_bytes("Привет 🔥\r\n", big_endian);
        let total = bytes.len() as u64;
        let (text, truncated, shown) =
            decode_text_prefix(&bytes, total).expect("UTF-16 with a byte order mark");
        assert_eq!(text, "Привет 🔥\r\n");
        assert!(!truncated);
        assert_eq!(shown, bytes.len());
    }
}

#[test]
fn trims_a_cut_utf16_prefix_to_whole_characters() {
    let bytes = utf16_bytes("ab🔥", false);
    // Cut in the middle of the low surrogate: the odd byte and the lone high one are dropped.
    let prefix = &bytes[..bytes.len() - 1];
    let (text, truncated, shown) =
        decode_text_prefix(prefix, bytes.len() as u64).expect("truncated UTF-16");
    assert_eq!(text, "ab");
    assert!(truncated);
    assert_eq!(shown, 6);
    assert!(decode_text_prefix(prefix, prefix.len() as u64).is_none());
}

#[test]
fn rejects_unpaired_surrogates_nul_and_utf32() {
    let cases: [&[u8]; 5] = [
        &[0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00],
        &[0xFF, 0xFE, 0x00, 0xDC],
        &[0xFF, 0xFE, 0x41, 0x00, 0x00, 0x00],
        &[0xFF, 0xFE, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00],
        &[0x00, 0x00, 0xFE, 0xFF, 0x00, 0x00, 0x00, 0x41],
    ];
    for bytes in cases {
        assert!(
            decode_text_prefix(bytes, bytes.len() as u64).is_none(),
            "{bytes:02X?}"
        );
    }
}

#[test]
fn classifies_a_utf16_ini_file_as_text() {
    let bytes = [
        0xFF, 0xFE, 0x0D, 0x00, 0x0A, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20,
        0x00, 0x0D, 0x00, 0x0A, 0x00,
    ];
    assert_eq!(
        classify_preview_kind("ntuser.ini", 20, &bytes),
        PreviewKind::Text
    );
}

#[test]
fn detects_pe_elf_macho_png_pdf_and_archive_magic_bytes() {
    assert_eq!(
        detect_magic_format(&make_pe_header(0x010B, false), "app.exe"),
        Some("Windows PE32 Executable")
    );
    assert_eq!(
        detect_magic_format(&make_pe_header(0x020B, false), "app.exe"),
        Some("Windows PE64 Executable")
    );
    assert_eq!(
        detect_magic_format(&make_pe_header(0x020B, true), "core.dll"),
        Some("Windows PE64 DLL")
    );
    assert_eq!(
        detect_magic_format(&make_elf_header(2, 2), "tool"),
        Some("Linux ELF 64-bit Executable")
    );
    assert_eq!(
        detect_magic_format(&make_elf_header(2, 3), "libfoo.so"),
        Some("Linux ELF 64-bit Shared Object")
    );
    assert_eq!(
        detect_magic_format(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0], "app"),
        Some("Mach-O 64-bit")
    );
    assert_eq!(
        detect_magic_format(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], "x.png"),
        Some("PNG Image")
    );
    assert_eq!(
        detect_magic_format(b"%PDF-1.7\n", "doc.pdf"),
        Some("PDF Document")
    );
    assert_eq!(
        detect_magic_format(&[b'P', b'K', 0x03, 0x04, 0x14, 0x00], "a.zip"),
        Some("ZIP Archive")
    );
    assert_eq!(
        detect_magic_format(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], "a.7z"),
        Some("7-Zip Archive")
    );
    assert_eq!(
        detect_magic_format(&[0x28, 0xB5, 0x2F, 0xFD, 0x00], "a.zst"),
        Some("Zstandard Archive")
    );
}

#[test]
fn classifies_executables_media_pdf_office_images_and_svg() {
    assert_eq!(
        classify_preview_kind("setup.exe", 2048, &make_pe_header(0x020B, false)),
        PreviewKind::Binary {
            format_label: "Windows PE64 Executable",
        }
    );
    // Even if an .exe contains plain ASCII text, View must classify it as Binary Inspector.
    assert_eq!(
        classify_preview_kind("disguised.exe", 12, b"echo hello\n"),
        PreviewKind::Binary {
            format_label: "Executable / Binary",
        }
    );
    assert_eq!(
        classify_preview_kind("report.pdf", 4096, b"%PDF-1.7\n1 0 obj\n"),
        PreviewKind::ExternalCard {
            category: ExternalCategory::Pdf,
            format_label: "PDF Document",
            note: None,
        }
    );
    // Office OOXML files start with ZIP magic but must classify as Office cards.
    assert_eq!(
        classify_preview_kind("budget.xlsx", 8192, &[b'P', b'K', 0x03, 0x04, 0x14, 0x00]),
        PreviewKind::ExternalCard {
            category: ExternalCategory::Office,
            format_label: "Office Spreadsheet",
            note: None,
        }
    );
    assert_eq!(
        classify_preview_kind("clip.mp4", 1_000_000, b"\x00\x00\x00\x18ftypisom"),
        PreviewKind::ExternalCard {
            category: ExternalCategory::Video,
            format_label: "MP4 / QuickTime Video",
            note: None,
        }
    );
    assert_eq!(
        classify_preview_kind("song.flac", 500_000, b"fLaC\x00\x00\x00\x22"),
        PreviewKind::ExternalCard {
            category: ExternalCategory::Audio,
            format_label: "FLAC Audio",
            note: None,
        }
    );
    assert_eq!(
        classify_preview_kind(
            "photo.png",
            1024,
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        ),
        PreviewKind::Image {
            format_label: "PNG Image",
        }
    );
    assert_eq!(
        classify_preview_kind("photo.webp", 256, b"not-a-valid-header"),
        PreviewKind::Image {
            format_label: "Image",
        }
    );
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="12"></svg>"#;
    assert_eq!(
        classify_preview_kind("icon.svg", svg.len() as u64, svg),
        PreviewKind::Text
    );
    let corrupt_svg = b"<svg>\0</svg>";
    assert_eq!(
        classify_preview_kind("corrupt.svg", corrupt_svg.len() as u64, corrupt_svg),
        PreviewKind::Binary {
            format_label: "SVG Image",
        }
    );
    assert_eq!(
        classify_preview_kind("main.rs", 25, b"fn main() { println!(); }"),
        PreviewKind::Text
    );
}

#[test]
fn formats_hex_and_ascii_dump_rows_cleanly() {
    let sample = b"MZ\x90\x00\x03\x00\x00\x00Hello!\x7F\n";
    let row = format_hex_dump_row(0, sample);
    assert_eq!(
        row,
        "00000000  4D 5A 90 00 03 00 00 00  48 65 6C 6C 6F 21 7F 0A  |MZ......Hello!..|"
    );

    let short = format_hex_dump_row(0x10, b"ABC");
    assert_eq!(
        short,
        "00000010  41 42 43                                          |ABC             |"
    );
    assert_eq!(format_hex_dump_lines(&[]).len(), 0);
    assert_eq!(format_hex_dump_lines(&[0u8; 33]).len(), 3);
}

#[test]
fn hex_dump_header_matches_row_column_positions() {
    let row = format_hex_dump_row(0x0010, b"0123456789ABCDEF");
    assert_eq!(HEX_DUMP_HEADER.len(), row.len());
    assert!(HEX_DUMP_HEADER.starts_with("Offset    "));
    assert_eq!(&row[8..10], "  ");

    for col in 0..16usize {
        let label = format!("{col:02X}");
        let start = 10 + col * 3 + usize::from(col >= 8);
        assert_eq!(&HEX_DUMP_HEADER[start..start + 2], label);
        assert_eq!(row.as_bytes()[start + 2], b' ');
    }
    assert_eq!(HEX_DUMP_HEADER.find('|'), row.find('|'));
    assert_eq!(HEX_DUMP_HEADER.rfind('|'), row.rfind('|'));
}

#[test]
fn shreds_secure_temp_file_immediately_after_reading_preview_into_memory() {
    let temp_dir = SecureTempDir::new().expect("secure temp dir");
    let rel = SafeRelativePath::parse("secret/payload.exe").expect("rel");
    let pe_bytes = make_pe_header(0x020B, false);
    let secure_file = temp_dir.write_file(&rel, &pe_bytes).expect("write pe");
    let temp_path = secure_file.path().to_path_buf();
    drop(temp_dir);

    assert!(temp_path.exists());
    let spec = ViewJobSpec {
        source: ViewSource::Local {
            path: temp_path.clone(),
        },
        display_name: "payload.exe".to_owned(),
        expected_bytes: Some(pe_bytes.len() as u64),
        mode: ViewMode::AlwaysPreview,
    };
    let preview = load_preview_from_secure_file(secure_file, spec, None).expect("load");
    assert!(
        !temp_path.exists(),
        "temporary preview file must be shredded and removed immediately"
    );
    match preview.payload {
        PreviewPayload::Binary(bin) => {
            assert_eq!(bin.format_label, "Windows PE64 Executable");
            assert_eq!(bin.hex_bytes, pe_bytes);
            assert!(!bin.hex_truncated);
        }
        _ => panic!("expected Binary payload"),
    }
}

#[test]
fn text_model_splits_wraps_and_finds_case_insensitive_matches() {
    let content = "Alpha beta\r\nGAMMA alpha\n";
    let ranges = split_line_ranges(content);
    assert_eq!(ranges.len(), 3);
    assert_eq!(&content[ranges[0].0..ranges[0].1], "Alpha beta");
    assert_eq!(&content[ranges[1].0..ranges[1].1], "GAMMA alpha");
    assert_eq!(&content[ranges[2].0..ranges[2].1], "");

    let mut matches = Vec::new();
    for (idx, &(s, e)) in ranges.iter().enumerate() {
        find_line_matches(&content[s..e], "ALPHA", s, idx, &mut matches);
    }
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].line_idx, 0);
    assert_eq!(&content[matches[0].start..matches[0].end], "Alpha");
    assert_eq!(matches[1].line_idx, 1);
    assert_eq!(&content[matches[1].start..matches[1].end], "alpha");

    let long_line = "x".repeat(45);
    let long_ranges = split_line_ranges(&long_line);
    let mut wrapped = Vec::new();
    build_wrapped_rows(&long_line, &long_ranges, 20, &mut wrapped);
    assert_eq!(wrapped.len(), 3);
    assert_eq!(wrapped[0].line_no, Some(1));
    assert_eq!(wrapped[1].line_no, None);
    assert_eq!(wrapped[2].line_no, None);
}
