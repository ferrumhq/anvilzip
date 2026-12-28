//! `ISO 9660` / `Joliet` engine tests on images assembled in memory.
#![allow(clippy::expect_used)]

use std::fs;
use std::io::Cursor;

use anvilzip_formats::{iso, probe_reader};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryKind, SafeRelativePath};
use tempfile::TempDir;

const SECTOR: usize = 2048;
const BLOCK: u32 = 2048;
const PRIMARY_ROOT: u32 = 20;
const JOLIET_ROOT: u32 = 21;
const JOLIET_SUB: u32 = 22;
const DATA: u32 = 23;
const DIR: u8 = 2;

fn both_endian(value: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&value.to_le_bytes());
    out[4..].copy_from_slice(&value.to_be_bytes());
    out
}

fn record(name: &[u8], lba: u32, len: u32, flags: u8) -> Vec<u8> {
    let size = (33 + name.len()).next_multiple_of(2);
    let mut out = vec![0u8; size];
    out[0] = u8::try_from(size).expect("short record");
    out[2..10].copy_from_slice(&both_endian(lba));
    out[10..18].copy_from_slice(&both_endian(len));
    // 2024-03-05 12:00:00 at UTC+01:00
    out[18..25].copy_from_slice(&[124, 3, 5, 12, 0, 0, 4]);
    out[25] = flags;
    out[32] = u8::try_from(name.len()).expect("short name");
    out[33..33 + name.len()].copy_from_slice(name);
    out
}

fn ucs2(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

fn directory(own: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = record(&[0], own, BLOCK, DIR);
    out.extend(record(&[1], PRIMARY_ROOT, BLOCK, DIR));
    for r in records {
        out.extend_from_slice(r);
    }
    assert!(out.len() <= SECTOR);
    out.resize(SECTOR, 0);
    out
}

fn descriptor(kind: u8, id: [u8; 5], root: u32) -> Vec<u8> {
    let mut out = vec![0u8; SECTOR];
    out[0] = kind;
    out[1..6].copy_from_slice(&id);
    out[6] = 1;
    out[128..132].copy_from_slice(&[0x00, 0x08, 0x08, 0x00]);
    if kind == 1 || kind == 2 {
        out[156..190].copy_from_slice(&record(&[0], root, BLOCK, DIR));
    }
    if kind == 2 {
        out[88..91].copy_from_slice(b"%/E");
    }
    out
}

/// An image with a primary and a `Joliet` tree; `extra` records join the `Joliet` root.
fn image(extra: &[Vec<u8>], trailing_descriptors: &[[u8; 5]]) -> Vec<u8> {
    let mut img = vec![0u8; 16 * SECTOR];
    img.extend(descriptor(1, *b"CD001", PRIMARY_ROOT));
    img.extend(descriptor(2, *b"CD001", JOLIET_ROOT));
    img.extend(descriptor(255, *b"CD001", 0));
    let mut tail = trailing_descriptors.to_vec();
    tail.resize(1, [0; 5]);
    img.extend(descriptor(0, tail[0], 0));
    img.extend(directory(
        PRIMARY_ROOT,
        &[record(b"README.TXT;1", DATA, 5, 0)],
    ));
    let mut joliet = vec![
        record(&ucs2("Read me.txt;1"), DATA, 5, 0),
        record(&ucs2("Папка"), JOLIET_SUB, BLOCK, DIR),
        record(&ucs2("empty."), 9_999_999, 0, 0),
    ];
    joliet.extend_from_slice(extra);
    img.extend(directory(JOLIET_ROOT, &joliet));
    img.extend(directory(
        JOLIET_SUB,
        &[record(&ucs2("Файл.bin;1"), DATA, 3, 0)],
    ));
    let mut data = b"hello".to_vec();
    data.resize(SECTOR, 0);
    img.extend(data);
    img
}

#[test]
fn joliet_names_win_and_extract() -> Result<(), Box<dyn std::error::Error>> {
    let img = image(&[], &[]);
    let listed = iso::list_reader(Cursor::new(&img))?;
    let mut names: Vec<&str> = listed.iter().map(|e| e.path.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Read me.txt", "empty", "Папка", "Папка/Файл.bin"]);
    assert_eq!(listed[0].modified_unix_secs, Some(1_709_636_400));
    assert!(listed.iter().any(|e| e.kind == EntryKind::Directory));

    let temp = TempDir::new()?;
    let mut guard = GuardContext::new(temp.path(), ExtractionPolicy::default())?;
    let report = iso::extract_reader(Cursor::new(&img), &mut guard)?;
    assert_eq!((report.files_extracted, report.bytes_written), (3, 8));
    assert_eq!(fs::read(temp.path().join("Read me.txt"))?, b"hello");
    assert_eq!(fs::read(temp.path().join("Папка/Файл.bin"))?, b"hel");
    assert_eq!(fs::read(temp.path().join("empty"))?, b"");

    let one = TempDir::new()?;
    let mut guard = GuardContext::new(one.path(), ExtractionPolicy::default())?;
    let target = SafeRelativePath::parse("Папка/Файл.bin")?;
    iso::extract_many_reader(Cursor::new(&img), &[target], &mut guard)?;
    assert!(!one.path().join("Read me.txt").exists());
    Ok(())
}

#[test]
fn hostile_trees_are_rejected() {
    let cycle = image(&[record(&ucs2("loop"), JOLIET_ROOT, BLOCK, DIR)], &[]);
    let past_end = image(&[record(&ucs2("big"), DATA, 1 << 30, 0)], &[]);
    for hostile in [cycle, past_end] {
        assert!(matches!(
            iso::list_reader(Cursor::new(hostile)),
            Err(AnvilZipError::CorruptArchive { .. })
        ));
    }
    for name in ["..", "../evil", "a/b", "CON"] {
        let img = image(&[record(&ucs2(name), DATA, 1, 0)], &[]);
        assert!(
            matches!(
                iso::list_reader(Cursor::new(img)),
                Err(AnvilZipError::InvalidPath(_))
            ),
            "{name}"
        );
    }
}

#[test]
fn udf_and_multi_extent_images_are_unsupported() {
    let mut udf = image(&[], &[*b"BEA01"]);
    udf[19 * SECTOR + 1..19 * SECTOR + 6].copy_from_slice(b"NSR02");
    let multi = image(&[record(&ucs2("part"), DATA, 5, 0x80)], &[]);
    for img in [udf, multi] {
        assert!(matches!(
            iso::list_reader(Cursor::new(img)),
            Err(AnvilZipError::UnsupportedFormat(_))
        ));
    }
}

#[test]
fn detection_prefers_the_image_over_an_mz_prefix_and_an_inner_zip()
-> Result<(), Box<dyn std::error::Error>> {
    let mut img = image(&[], &[]);
    assert_eq!(
        probe_reader(&mut Cursor::new(&img))?.format,
        ArchiveFormat::Iso
    );
    img[..2].copy_from_slice(b"MZ");
    let empty_zip = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    img.extend_from_slice(empty_zip);
    let found = probe_reader(&mut Cursor::new(&img))?;
    assert_eq!((found.format, found.offset), (ArchiveFormat::Iso, 0));
    Ok(())
}
