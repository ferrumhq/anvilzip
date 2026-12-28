//! Cabinet engine tests. The `.cab` fixtures were produced by Windows `makecab`.
#![allow(clippy::expect_used)]

use std::fmt::Write as _;
use std::fs;
use std::io::Cursor;

use anvilzip_formats::{cab, probe_reader};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, ArchiveFormat, CompressionMethod, SafeRelativePath};
use tempfile::TempDir;

const MSZIP: &[u8] = include_bytes!("fixtures/mszip.cab");
const LZX: &[u8] = include_bytes!("fixtures/lzx.cab");

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixture_files() -> [(&'static str, Vec<u8>); 4] {
    let mut text = String::new();
    for i in 0..4000 {
        writeln!(text, "line {i:05} of the cabinet fixture").expect("write to string");
    }
    let code = b"\xE8\x34\x12\x00\x00call \x90".repeat(4000);
    let mut state = 0xD1B5_4A32_D192_ED03_u64;
    let noise = (0..3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_be_bytes()[0]
        })
        .collect();
    [
        ("text.txt", text.into_bytes()),
        ("sub/code.bin", code),
        ("empty.txt", Vec::new()),
        ("sub/deep/noise.bin", noise),
    ]
}

fn le32(value: usize) -> [u8; 4] {
    u32::try_from(value).expect("test size fits").to_le_bytes()
}

fn le16(value: usize) -> [u8; 2] {
    u16::try_from(value).expect("test size fits").to_le_bytes()
}

/// Builds a one-folder stored cabinet; `files` are `(name bytes, attribs, offset, size)`.
fn stored_cabinet(data: &[u8], files: &[(&[u8], u16, u32, u32)]) -> Vec<u8> {
    let files_offset = 36 + 8;
    let table_len: usize = files.iter().map(|f| 16 + f.0.len() + 1).sum();
    let data_offset = files_offset + table_len;
    let total = data_offset + 8 + data.len();

    let mut cab = b"MSCF".to_vec();
    cab.extend([0; 4]);
    cab.extend(le32(total));
    cab.extend([0; 4]);
    cab.extend(le32(files_offset));
    cab.extend([0; 4]);
    cab.extend([3, 1]);
    cab.extend(1u16.to_le_bytes());
    cab.extend(le16(files.len()));
    cab.extend([0; 6]);
    cab.extend(le32(data_offset));
    cab.extend(1u16.to_le_bytes());
    cab.extend(0u16.to_le_bytes());
    for &(name, attribs, offset, size) in files {
        cab.extend(size.to_le_bytes());
        cab.extend(offset.to_le_bytes());
        cab.extend(0u16.to_le_bytes());
        cab.extend([0x21, 0x58, 0x00, 0x60]);
        cab.extend(attribs.to_le_bytes());
        cab.extend(name);
        cab.push(0);
    }
    cab.extend([0; 4]);
    cab.extend(le16(data.len()));
    cab.extend(le16(data.len()));
    cab.extend(data);
    cab
}

fn extract(bytes: &[u8], dest: &std::path::Path) -> Result<(), AnvilZipError> {
    let mut guard = GuardContext::new(dest, ExtractionPolicy::default())?;
    cab::extract_reader(Cursor::new(bytes), &mut guard)?;
    Ok(())
}

#[test]
fn mszip_and_lzx_fixtures_list_and_extract_exactly() -> TestResult {
    for (bytes, method) in [
        (MSZIP, CompressionMethod::Deflate),
        (LZX, CompressionMethod::Other),
    ] {
        let listed = cab::list_reader(Cursor::new(bytes))?;
        assert_eq!(listed.len(), 4);
        assert!(listed.iter().all(|e| e.method == method));
        assert!(listed[0].modified_unix_secs.is_some());

        let temp = TempDir::new()?;
        extract(bytes, temp.path())?;
        for (name, content) in fixture_files() {
            assert_eq!(fs::read(temp.path().join(name))?, content, "{name}");
        }
    }
    Ok(())
}

#[test]
fn selected_extraction_skips_earlier_files() -> TestResult {
    let temp = TempDir::new()?;
    let target = SafeRelativePath::parse("sub/deep/noise.bin")?;
    let mut guard = GuardContext::new(temp.path(), ExtractionPolicy::default())?;
    let report = cab::extract_many_reader(Cursor::new(LZX), &[target], &mut guard)?;
    assert_eq!(report.files_extracted, 1);
    assert_eq!(report.bytes_written, 3000);
    assert!(!temp.path().join("text.txt").exists());
    assert_eq!(
        fs::read(temp.path().join("sub/deep/noise.bin"))?,
        fixture_files()[3].1
    );

    let missing = SafeRelativePath::parse("nope.txt")?;
    let mut guard = GuardContext::new(temp.path(), ExtractionPolicy::default())?;
    assert!(cab::extract_many_reader(Cursor::new(LZX), &[missing], &mut guard).is_err());
    Ok(())
}

#[test]
fn names_decode_as_utf8_or_latin1_and_use_forward_slashes() -> TestResult {
    let cab = stored_cabinet(
        b"abcd",
        &[
            ("dir\\Привет.txt".as_bytes(), 0x80, 0, 2),
            (b"caf\xe9.txt", 0, 2, 2),
        ],
    );
    let names: Vec<String> = cab::list_reader(Cursor::new(cab))?
        .into_iter()
        .map(|e| e.path.as_str().to_owned())
        .collect();
    assert_eq!(names, ["dir/Привет.txt", "café.txt"]);
    Ok(())
}

#[test]
fn hostile_cabinets_are_rejected_before_writing() {
    let traversal = stored_cabinet(b"abcd", &[(b"..\\evil.txt", 0, 0, 4)]);
    assert!(matches!(
        cab::list_reader(Cursor::new(traversal)),
        Err(AnvilZipError::InvalidPath(_))
    ));

    let overlapping = stored_cabinet(b"abcd", &[(b"a", 0, 0, 4), (b"b", 0, 2, 2)]);
    let past_end = stored_cabinet(b"abcd", &[(b"a", 0, 2, 4)]);
    let mut truncated = stored_cabinet(b"abcd", &[(b"a", 0, 0, 4)]);
    truncated.truncate(truncated.len() - 1);
    let mut bad_table = stored_cabinet(b"abcd", &[(b"a", 0, 0, 4)]);
    bad_table[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    for hostile in [overlapping, past_end, truncated, bad_table] {
        assert!(matches!(
            cab::list_reader(Cursor::new(hostile)),
            Err(AnvilZipError::CorruptArchive { .. })
        ));
    }

    let mut multi = stored_cabinet(b"abcd", &[(b"a", 0, 0, 4)]);
    multi[30] = 2;
    let mut quantum = stored_cabinet(b"abcd", &[(b"a", 0, 0, 4)]);
    quantum[42] = 2;
    for unsupported in [multi, quantum] {
        assert!(matches!(
            cab::list_reader(Cursor::new(unsupported)),
            Err(AnvilZipError::UnsupportedFormat(_))
        ));
    }
}

#[test]
fn damaged_compressed_data_is_reported_not_silently_written() -> TestResult {
    for bytes in [MSZIP, LZX] {
        let mut damaged = bytes.to_vec();
        let last = damaged.len() - 5;
        damaged[last] ^= 0xFF;
        let temp = TempDir::new()?;
        assert!(matches!(
            extract(&damaged, temp.path()),
            Err(AnvilZipError::CorruptArchive { .. })
        ));
    }
    Ok(())
}

/// A minimal PE32 image with one section, followed by `overlay`.
fn pe_with_overlay(overlay: &[u8]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
    pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
    pe[0xD4..0xD8].copy_from_slice(&0x200u32.to_le_bytes());
    pe[0xF4..0xF8].copy_from_slice(&16u32.to_le_bytes());
    let section = 0x98 + 0xE0;
    pe[section..section + 5].copy_from_slice(b".text");
    pe[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe.extend_from_slice(overlay);
    pe
}

/// The same image whose only section is a resource tree holding `RCDATA/CABINET`.
fn pe_with_iexpress_resource(payload: &[u8]) -> Vec<u8> {
    const RVA: u32 = 0x1000;
    let dir = |named: u16, ids: u16| {
        let mut d = vec![0u8; 12];
        d.extend(named.to_le_bytes());
        d.extend(ids.to_le_bytes());
        d
    };
    let entry = |name: u32, target: u32| {
        let mut e = name.to_le_bytes().to_vec();
        e.extend(target.to_le_bytes());
        e
    };
    let mut rsrc = [dir(0, 1), entry(10, 0x8000_0000 | 0x18)].concat();
    rsrc.extend([dir(1, 0), entry(0x8000_0000 | 0x58, 0x8000_0000 | 0x30)].concat());
    rsrc.extend([dir(0, 1), entry(1033, 72)].concat());
    rsrc.extend((RVA + 104).to_le_bytes());
    rsrc.extend(le32(payload.len()));
    rsrc.extend([0; 8]);
    rsrc.extend(7u16.to_le_bytes());
    rsrc.extend("CABINET".encode_utf16().flat_map(u16::to_le_bytes));
    assert_eq!(rsrc.len(), 104);
    rsrc.extend_from_slice(payload);
    let raw_len = u32::try_from(rsrc.len().next_multiple_of(0x200)).unwrap_or(u32::MAX);
    rsrc.resize(raw_len as usize, 0);

    let mut pe = pe_with_overlay(&[]);
    pe.truncate(0x200);
    let resource_dir = 0x98 + 96 + 2 * 8;
    pe[resource_dir..resource_dir + 4].copy_from_slice(&RVA.to_le_bytes());
    pe[resource_dir + 4..resource_dir + 8].copy_from_slice(&raw_len.to_le_bytes());
    let section = 0x98 + 0xE0;
    pe[section..section + 8].copy_from_slice(b".rsrc\0\0\0");
    pe[section + 8..section + 12].copy_from_slice(&raw_len.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&raw_len.to_le_bytes());
    pe.extend(rsrc);
    pe
}

#[test]
fn plain_cabinets_and_both_self_extractor_kinds_are_detected() -> TestResult {
    let plain = probe_reader(&mut Cursor::new(MSZIP))?;
    assert_eq!((plain.format, plain.offset), (ArchiveFormat::Cab, 0));

    let overlay = probe_reader(&mut Cursor::new(pe_with_overlay(LZX)))?;
    assert_eq!(
        (overlay.format, overlay.offset),
        (ArchiveFormat::Cab, 0x400)
    );

    let iexpress = pe_with_iexpress_resource(MSZIP);
    let found = probe_reader(&mut Cursor::new(&iexpress))?;
    assert_eq!(
        (found.format, found.offset),
        (ArchiveFormat::Cab, 0x200 + 104)
    );

    let bare = probe_reader(&mut Cursor::new(pe_with_overlay(b"MSCF is just text here")))?;
    assert_eq!(bare.format, ArchiveFormat::Pe);
    Ok(())
}
