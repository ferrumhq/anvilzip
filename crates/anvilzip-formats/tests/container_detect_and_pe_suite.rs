#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use anvilzip_formats::detect::{DetectedContainer, open_detected, probe_reader};
use anvilzip_formats::offset_reader::OffsetReader;
use anvilzip_formats::pe;
use anvilzip_formats::seven_z::{self, SevenZPackOptions};
use anvilzip_formats::zip::{self as az_zip, ZipPackOptions};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, ArchiveFormat, QuotaKind, SafeRelativePath};
use bzip2::Compression as BzCompression;
use bzip2::write::BzEncoder;
use flate2::Compression as GzCompression;
use flate2::write::GzEncoder;
use lzma_rust2::{XzOptions, XzWriter};
use std::io::Write;
use tempfile::TempDir;

struct SyntheticPeOptions<'a> {
    pe32_plus: bool,
    timestamp: u32,
    text_bytes: &'a [u8],
    manifest_xml: Option<&'a [u8]>,
    named_rcdata: Option<(&'a str, &'a [u8])>,
    certificate: Option<&'a [u8]>,
    overlay: Option<&'a [u8]>,
}

fn to_u16(v: usize) -> u16 {
    u16::try_from(v).unwrap()
}

fn to_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap()
}

fn build_synthetic_pe(opts: &SyntheticPeOptions<'_>) -> Vec<u8> {
    let mut img = vec![0u8; 0x200];
    img[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    img[0x3C..0x40].copy_from_slice(&to_u32(pe_off).to_le_bytes());

    let has_rsrc = opts.manifest_xml.is_some() || opts.named_rcdata.is_some();
    let num_sections: u16 = if has_rsrc { 2 } else { 1 };
    let opt_size: u16 = if opts.pe32_plus { 240 } else { 224 };
    let dd_rel: usize = if opts.pe32_plus { 112 } else { 96 };

    img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    img[coff..coff + 2]
        .copy_from_slice(&(if opts.pe32_plus { 0x8664u16 } else { 0x014Cu16 }).to_le_bytes());
    img[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
    img[coff + 4..coff + 8].copy_from_slice(&opts.timestamp.to_le_bytes());
    img[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());

    let opt = pe_off + 24;
    let magic: u16 = if opts.pe32_plus { 0x020B } else { 0x010B };
    img[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    img[opt + dd_rel - 4..opt + dd_rel].copy_from_slice(&16u32.to_le_bytes());

    let sec_table = opt + usize::from(opt_size);
    let text_raw_off: usize = 0x400;
    if img.len() < text_raw_off {
        img.resize(text_raw_off, 0);
    }

    let text_len = to_u32(opts.text_bytes.len());
    write_section_hdr(
        &mut img[sec_table..sec_table + 40],
        *b".text\0\0\0",
        text_len,
        0x1000,
        text_len,
        to_u32(text_raw_off),
    );
    img.extend_from_slice(opts.text_bytes);

    if has_rsrc {
        while !img.len().is_multiple_of(0x200) {
            img.push(0);
        }
        let rsrc_raw_off = to_u32(img.len());
        let rsrc_rva: u32 = 0x2000;
        let rsrc_bytes = build_rsrc_section(rsrc_rva, opts.manifest_xml, opts.named_rcdata);
        let rsrc_len = to_u32(rsrc_bytes.len());
        write_section_hdr(
            &mut img[sec_table + 40..sec_table + 80],
            *b".rsrc\0\0\0",
            rsrc_len,
            rsrc_rva,
            rsrc_len,
            rsrc_raw_off,
        );
        let dd_rsrc = opt + dd_rel + 2 * 8;
        img[dd_rsrc..dd_rsrc + 4].copy_from_slice(&rsrc_rva.to_le_bytes());
        img[dd_rsrc + 4..dd_rsrc + 8].copy_from_slice(&rsrc_len.to_le_bytes());
        img.extend_from_slice(&rsrc_bytes);
    }

    if let Some(cert) = opts.certificate {
        let cert_off = to_u32(img.len());
        let dd_sec = opt + dd_rel + 4 * 8;
        img[dd_sec..dd_sec + 4].copy_from_slice(&cert_off.to_le_bytes());
        img[dd_sec + 4..dd_sec + 8].copy_from_slice(&to_u32(cert.len()).to_le_bytes());
        img.extend_from_slice(cert);
    }

    if let Some(overlay) = opts.overlay {
        img.extend_from_slice(overlay);
    }
    img
}

fn write_section_hdr(dst: &mut [u8], name: [u8; 8], vsize: u32, va: u32, rsize: u32, rptr: u32) {
    dst[0..8].copy_from_slice(&name);
    dst[8..12].copy_from_slice(&vsize.to_le_bytes());
    dst[12..16].copy_from_slice(&va.to_le_bytes());
    dst[16..20].copy_from_slice(&rsize.to_le_bytes());
    dst[20..24].copy_from_slice(&rptr.to_le_bytes());
}

fn write_rsrc_dir(buf: &mut Vec<u8>, named: u16, ids: u16) -> usize {
    let start = buf.len();
    buf.extend_from_slice(&[0u8; 16]);
    buf[start + 12..start + 14].copy_from_slice(&named.to_le_bytes());
    buf[start + 14..start + 16].copy_from_slice(&ids.to_le_bytes());
    start
}

fn build_rsrc_section(
    rsrc_rva: u32,
    manifest_xml: Option<&[u8]>,
    named_rcdata: Option<(&str, &[u8])>,
) -> Vec<u8> {
    let mut rsrc = Vec::new();
    let type_count = u16::from(manifest_xml.is_some()) + u16::from(named_rcdata.is_some());
    write_rsrc_dir(&mut rsrc, 0, type_count);

    let mut type_slots = Vec::new();
    if let Some(xml) = manifest_xml {
        let slot = rsrc.len();
        rsrc.extend_from_slice(&24u32.to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());
        type_slots.push((slot, false, None::<&str>, xml));
    }
    if let Some((name, payload)) = named_rcdata {
        let slot = rsrc.len();
        rsrc.extend_from_slice(&10u32.to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());
        type_slots.push((slot, true, Some(name), payload));
    }

    for (type_slot, is_named, opt_name, payload) in type_slots {
        let name_dir_off = to_u32(rsrc.len());
        rsrc[type_slot + 4..type_slot + 8]
            .copy_from_slice(&(name_dir_off | 0x8000_0000).to_le_bytes());
        write_rsrc_dir(&mut rsrc, u16::from(is_named), u16::from(!is_named));
        let name_entry_slot = rsrc.len();
        rsrc.extend_from_slice(&1u32.to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());

        if let Some(name) = opt_name {
            let str_off = to_u32(rsrc.len());
            rsrc[name_entry_slot..name_entry_slot + 4]
                .copy_from_slice(&(str_off | 0x8000_0000).to_le_bytes());
            let utf16: Vec<u16> = name.encode_utf16().collect();
            rsrc.extend_from_slice(&to_u16(utf16.len()).to_le_bytes());
            for cu in utf16 {
                rsrc.extend_from_slice(&cu.to_le_bytes());
            }
        }

        let lang_dir_off = to_u32(rsrc.len());
        rsrc[name_entry_slot + 4..name_entry_slot + 8]
            .copy_from_slice(&(lang_dir_off | 0x8000_0000).to_le_bytes());
        write_rsrc_dir(&mut rsrc, 0, 1);
        let lang_entry_slot = rsrc.len();
        rsrc.extend_from_slice(&1033u32.to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());

        let data_entry_off = to_u32(rsrc.len());
        rsrc[lang_entry_slot + 4..lang_entry_slot + 8]
            .copy_from_slice(&data_entry_off.to_le_bytes());
        let data_rva = rsrc_rva + data_entry_off + 16;
        rsrc.extend_from_slice(&data_rva.to_le_bytes());
        rsrc.extend_from_slice(&to_u32(payload.len()).to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());
        rsrc.extend_from_slice(&0u32.to_le_bytes());
        rsrc.extend_from_slice(payload);
    }
    rsrc
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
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

fn build_stored_rar4(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"Rar!\x1A\x07\x00");
    let mut main_hdr = vec![0u8; 13];
    main_hdr[2] = 0x73;
    main_hdr[5..7].copy_from_slice(&13u16.to_le_bytes());
    let main_crc = (ieee_crc32(&main_hdr[2..]) & 0xFFFF) as u16;
    main_hdr[0..2].copy_from_slice(&main_crc.to_le_bytes());
    buf.extend_from_slice(&main_hdr);

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let head_size = to_u16(32 + name_bytes.len());
        let data_len = to_u32(data.len());
        let mut hdr = vec![0u8; usize::from(head_size)];
        hdr[2] = 0x74;
        hdr[3..5].copy_from_slice(&0x8000u16.to_le_bytes());
        hdr[5..7].copy_from_slice(&head_size.to_le_bytes());
        hdr[7..11].copy_from_slice(&data_len.to_le_bytes());
        hdr[11..15].copy_from_slice(&data_len.to_le_bytes());
        hdr[15] = 3;
        hdr[16..20].copy_from_slice(&ieee_crc32(data).to_le_bytes());
        hdr[24] = 20;
        hdr[25] = 0x30;
        hdr[26..28].copy_from_slice(&to_u16(name_bytes.len()).to_le_bytes());
        hdr[28..32].copy_from_slice(&0o100_644u32.to_le_bytes());
        hdr[32..].copy_from_slice(name_bytes);
        let hdr_crc = (ieee_crc32(&hdr[2..]) & 0xFFFF) as u16;
        hdr[0..2].copy_from_slice(&hdr_crc.to_le_bytes());
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(data);
    }

    let mut end_hdr = vec![0u8; 7];
    end_hdr[2] = 0x7B;
    end_hdr[3..5].copy_from_slice(&0x4000u16.to_le_bytes());
    end_hdr[5..7].copy_from_slice(&7u16.to_le_bytes());
    let end_crc = (ieee_crc32(&end_hdr[2..]) & 0xFFFF) as u16;
    end_hdr[0..2].copy_from_slice(&end_crc.to_le_bytes());
    buf.extend_from_slice(&end_hdr);
    buf
}

#[test]
fn offset_reader_tracks_logical_bounds_and_rejects_underflow() {
    let data = b"HEADER_PREFIX_PAYLOAD_0123456789".to_vec();
    let mut reader = OffsetReader::new(Cursor::new(data.clone()), 14).unwrap();
    assert_eq!(reader.base_offset(), 14);
    assert_eq!(reader.logical_len(), (data.len() - 14) as u64);

    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"PAYLOAD_0123456789");

    assert_eq!(reader.seek(SeekFrom::End(-4)).unwrap(), 14);
    let mut tail = [0u8; 4];
    reader.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"6789");

    assert_eq!(reader.seek(SeekFrom::Start(0)).unwrap(), 0);
    assert_eq!(reader.seek(SeekFrom::Current(8)).unwrap(), 8);
    let underflow = reader.seek(SeekFrom::Current(-9)).unwrap_err();
    assert_eq!(underflow.kind(), io::ErrorKind::InvalidInput);
    let end_underflow = reader.seek(SeekFrom::End(-100)).unwrap_err();
    assert_eq!(end_underflow.kind(), io::ErrorKind::InvalidInput);

    let bad = OffsetReader::new(Cursor::new(data), 999).unwrap_err();
    assert!(matches!(
        bad,
        AnvilZipError::Io(ref err) if err.kind() == io::ErrorKind::InvalidInput
    ));
}

#[test]
fn probe_reader_detects_offset_zero_magic_and_prefixed_zip() {
    let cases: &[(&[u8], ArchiveFormat)] = &[
        (b"7z\xBC\xAF\x27\x1C\x00\x04rest", ArchiveFormat::SevenZ),
        (b"Rar!\x1A\x07\x00rest", ArchiveFormat::Rar),
        (b"Rar!\x1A\x07\x01\x00rest", ArchiveFormat::Rar),
        (b"\x28\xB5\x2F\xFDrest", ArchiveFormat::Zst),
        (&0x184D_2A55u32.to_le_bytes(), ArchiveFormat::Zst),
        (b"\x1F\x8B\x08rest", ArchiveFormat::Gz),
        (b"BZh9rest", ArchiveFormat::Bz2),
        (b"\xFD7zXZ\x00rest", ArchiveFormat::Xz),
        (b"PK\x03\x04rest", ArchiveFormat::Zip),
        (b"PK\x05\x06rest", ArchiveFormat::Zip),
    ];
    for (bytes, expected) in cases {
        let mut cursor = Cursor::new(*bytes);
        let detected = probe_reader(&mut cursor).unwrap();
        assert_eq!(
            detected,
            DetectedContainer {
                format: *expected,
                offset: 0,
            }
        );
        assert_eq!(cursor.position(), 0);
    }

    let mut unknown = Cursor::new(b"plain text file without archive magic".to_vec());
    assert!(matches!(
        probe_reader(&mut unknown),
        Err(AnvilZipError::UnsupportedFormat(_))
    ));

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("pyz_src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("__main__.py"), b"print('ok')\n").unwrap();
    let raw_zip = dir.path().join("raw.zip");
    az_zip::pack_directory(&src, &raw_zip, &ZipPackOptions::default()).unwrap();

    let mut pyz = b"#!/usr/bin/env python3\n".to_vec();
    pyz.extend_from_slice(&fs::read(&raw_zip).unwrap());
    let mut cursor = Cursor::new(pyz);
    assert_eq!(
        probe_reader(&mut cursor).unwrap(),
        DetectedContainer {
            format: ArchiveFormat::Zip,
            offset: 0,
        }
    );
}

#[test]
fn pe_parser_lists_and_extracts_pe32_and_pe32_plus_sections_rsrc_cert_and_overlay() {
    let manifest = b"<assembly manifestVersion=\"1.0\"/>";
    let rcdata = b"custom-rcdata-payload";
    let cert = b"FAKE-AUTHENTICODE-BLOB";
    let overlay = b"TRAILING-OVERLAY-DATA";
    let text = b"\x90\x90\xC3\x90code-section-bytes";

    for (pe32_plus, label) in [(false, "pe32"), (true, "pe32plus")] {
        let pe_bytes = build_synthetic_pe(&SyntheticPeOptions {
            pe32_plus,
            timestamp: 1_700_000_000,
            text_bytes: text,
            manifest_xml: Some(manifest),
            named_rcdata: Some(("CFG/DATA:1", rcdata)),
            certificate: Some(cert),
            overlay: Some(overlay),
        });

        let mut cursor = Cursor::new(pe_bytes.clone());
        assert_eq!(
            probe_reader(&mut cursor).unwrap(),
            DetectedContainer {
                format: ArchiveFormat::Pe,
                offset: 0,
            },
            "{label}: expected Pe"
        );

        let entries = pe::list_reader(Cursor::new(&pe_bytes)).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert!(names.contains(&".text"), "{label}: {names:?}");
        assert!(
            !names.contains(&".rsrc"),
            "{label}: raw .rsrc should be replaced"
        );
        assert!(
            names.contains(&".rsrc/MANIFEST/1/1033"),
            "{label}: {names:?}"
        );
        assert!(
            names.contains(&".rsrc/RCDATA/CFG_DATA_1/1033"),
            "{label}: {names:?}"
        );
        assert!(names.contains(&"CERTIFICATE"), "{label}: {names:?}");
        assert!(names.contains(&"OVERLAY"), "{label}: {names:?}");
        assert!(
            entries
                .iter()
                .all(|e| e.modified_unix_secs == Some(1_700_000_000) && !e.encrypted)
        );

        let dir = TempDir::new().unwrap();
        let pe_path = dir.path().join(format!("{label}.exe"));
        fs::write(&pe_path, &pe_bytes).unwrap();
        let out_all = dir.path().join("out_all");
        let report = pe::extract_file(&pe_path, &out_all, ExtractionPolicy::default()).unwrap();
        assert_eq!(report.files_extracted, 5);
        assert_eq!(fs::read(out_all.join(".text")).unwrap(), text);
        assert_eq!(
            fs::read(out_all.join(".rsrc/MANIFEST/1/1033")).unwrap(),
            manifest
        );
        assert_eq!(
            fs::read(out_all.join(".rsrc/RCDATA/CFG_DATA_1/1033")).unwrap(),
            rcdata
        );
        assert_eq!(fs::read(out_all.join("CERTIFICATE")).unwrap(), cert);
        assert_eq!(fs::read(out_all.join("OVERLAY")).unwrap(), overlay);

        let target = SafeRelativePath::parse(".rsrc/MANIFEST/1/1033").unwrap();
        let out_one = dir.path().join("out_one");
        let written =
            pe::extract_one_file(&pe_path, &target, &out_one, ExtractionPolicy::default()).unwrap();
        assert_eq!(written, manifest.len() as u64);
        assert_eq!(
            fs::read(out_one.join(".rsrc/MANIFEST/1/1033")).unwrap(),
            manifest
        );
        assert!(!out_one.join(".text").exists());

        let quota_out = dir.path().join("out_quota");
        let quota_policy = ExtractionPolicy {
            max_total_bytes: Some(16),
            ..ExtractionPolicy::default()
        };
        let err = pe::extract_file(&pe_path, &quota_out, quota_policy).unwrap_err();
        assert!(matches!(
            err,
            AnvilZipError::QuotaExceeded {
                kind: QuotaKind::TotalBytes,
                ..
            }
        ));
    }
}

#[test]
fn detect_prioritizes_zip_7z_and_rar_sfx_over_raw_pe_and_ignores_decoy_magic() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("hello.txt"), b"inside sfx payload\n").unwrap();

    // Put decoy 7z and RAR signatures inside `.text` to ensure CRC validation rejects them.
    let mut decoy_text = b"CODE_STUB_".to_vec();
    decoy_text.extend_from_slice(b"7z\xBC\xAF\x27\x1C\x00\x04BAD_CRC_0000000000000000000000");
    decoy_text.extend_from_slice(b"Rar!\x1A\x07\x00\xDE\xAD\x73\x00\x00\x0D\x00");
    let pe_stub = build_synthetic_pe(&SyntheticPeOptions {
        pe32_plus: true,
        timestamp: 0,
        text_bytes: &decoy_text,
        manifest_xml: None,
        named_rcdata: None,
        certificate: None,
        overlay: None,
    });

    // Without SFX overlay, decoy signatures must NOT trigger false 7z/RAR detection.
    let mut plain_stub = Cursor::new(pe_stub.clone());
    assert_eq!(
        probe_reader(&mut plain_stub).unwrap(),
        DetectedContainer {
            format: ArchiveFormat::Pe,
            offset: 0,
        }
    );

    // 1. PE stub + 7z SFX
    let seven_z_path = dir.path().join("payload.7z");
    seven_z::pack_directory(&src, &seven_z_path, &SevenZPackOptions::default()).unwrap();
    let mut sfx_7z = pe_stub.clone();
    let expected_7z_off = sfx_7z.len() as u64;
    sfx_7z.extend_from_slice(&fs::read(&seven_z_path).unwrap());

    let (det_7z, stream_7z) = open_detected(Cursor::new(sfx_7z.clone())).unwrap();
    assert_eq!(
        det_7z,
        DetectedContainer {
            format: ArchiveFormat::SevenZ,
            offset: expected_7z_off,
        }
    );
    let entries_7z = seven_z::list_reader(stream_7z).unwrap();
    assert!(entries_7z.iter().any(|e| e.path.as_str() == "hello.txt"));

    let out_7z = dir.path().join("out_7z_sfx");
    let mut guard = GuardContext::new(&out_7z, ExtractionPolicy::default()).unwrap();
    let (_, stream_7z_ext) = open_detected(Cursor::new(sfx_7z)).unwrap();
    seven_z::extract_reader(stream_7z_ext, &mut guard).unwrap();
    assert_eq!(
        fs::read(out_7z.join("hello.txt")).unwrap(),
        b"inside sfx payload\n"
    );

    // 2. PE stub + ZIP SFX
    let zip_path = dir.path().join("payload.zip");
    az_zip::pack_directory(&src, &zip_path, &ZipPackOptions::default()).unwrap();
    let mut sfx_zip = pe_stub.clone();
    sfx_zip.extend_from_slice(&fs::read(&zip_path).unwrap());
    let (det_zip, stream_zip) = open_detected(Cursor::new(sfx_zip)).unwrap();
    assert_eq!(
        det_zip,
        DetectedContainer {
            format: ArchiveFormat::Zip,
            offset: 0,
        }
    );
    let entries_zip = az_zip::list_reader(stream_zip).unwrap();
    assert!(entries_zip.iter().any(|e| e.path.as_str() == "hello.txt"));

    // 3. PE stub + RAR4 SFX
    let rar_bytes = build_stored_rar4(&[("hello.txt", b"inside rar sfx")]);
    let mut sfx_rar = pe_stub;
    let expected_rar_off = sfx_rar.len() as u64;
    sfx_rar.extend_from_slice(&rar_bytes);
    let (det_rar, stream_rar) = open_detected(Cursor::new(sfx_rar)).unwrap();
    assert_eq!(
        det_rar,
        DetectedContainer {
            format: ArchiveFormat::Rar,
            offset: expected_rar_off,
        }
    );
    #[cfg(feature = "rar")]
    {
        let rar_entries = anvilzip_formats::rar::list_reader(stream_rar).unwrap();
        assert!(rar_entries.iter().any(|e| e.path.as_str() == "hello.txt"));
    }
    #[cfg(not(feature = "rar"))]
    {
        drop(stream_rar);
    }
}

#[test]
fn pe_parser_rejects_corrupt_headers_cyclic_rsrc_deep_nesting_and_section_bombs() {
    assert!(matches!(
        pe::list_reader(Cursor::new(b"MZshort".to_vec())),
        Err(AnvilZipError::CorruptArchive { .. })
    ));

    // Section count > 192
    let mut too_many_sec = build_synthetic_pe(&SyntheticPeOptions {
        pe32_plus: true,
        timestamp: 0,
        text_bytes: b"ok",
        manifest_xml: None,
        named_rcdata: None,
        certificate: None,
        overlay: None,
    });
    too_many_sec[0x86..0x88].copy_from_slice(&193u16.to_le_bytes());
    assert!(matches!(
        pe::list_reader(Cursor::new(too_many_sec)),
        Err(AnvilZipError::CorruptArchive { .. })
    ));

    // Cyclic .rsrc directory (root subdir entry points back to offset 0)
    let mut cyclic = build_synthetic_pe(&SyntheticPeOptions {
        pe32_plus: true,
        timestamp: 0,
        text_bytes: b"code",
        manifest_xml: Some(b"<m/>"),
        named_rcdata: None,
        certificate: None,
        overlay: None,
    });
    let rsrc_raw_off = 0x600usize;
    cyclic[rsrc_raw_off + 12..rsrc_raw_off + 16].copy_from_slice(&[0, 0, 1, 0]);
    cyclic[rsrc_raw_off + 16..rsrc_raw_off + 20].copy_from_slice(&1u32.to_le_bytes());
    cyclic[rsrc_raw_off + 20..rsrc_raw_off + 24].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    assert!(matches!(
        pe::list_reader(Cursor::new(cyclic)),
        Err(AnvilZipError::CorruptArchive { .. })
    ));

    // Excessive .rsrc entry count bomb (claims 65000 entries -> rejected before allocation)
    let mut bomb = build_synthetic_pe(&SyntheticPeOptions {
        pe32_plus: true,
        timestamp: 0,
        text_bytes: b"code",
        manifest_xml: Some(b"<m/>"),
        named_rcdata: None,
        certificate: None,
        overlay: None,
    });
    bomb[rsrc_raw_off + 12..rsrc_raw_off + 14].copy_from_slice(&32_500u16.to_le_bytes());
    bomb[rsrc_raw_off + 14..rsrc_raw_off + 16].copy_from_slice(&32_500u16.to_le_bytes());
    assert!(matches!(
        pe::list_reader(Cursor::new(bomb)),
        Err(AnvilZipError::CorruptArchive { .. })
    ));
}

#[cfg(windows)]
#[test]
fn detects_and_lists_real_current_pe_executable_and_propagates_motw() {
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

    let exe = std::env::current_exe().unwrap();
    let mut file = fs::File::open(&exe).unwrap();
    let detected = probe_reader(&mut file).unwrap();
    assert_eq!(
        detected,
        DetectedContainer {
            format: ArchiveFormat::Pe,
            offset: 0,
        },
        "real test runner binary must detect as Pe without false 7z/RAR SFX hits"
    );
    let entries = pe::list_file(&exe).unwrap();
    assert!(
        entries.iter().any(|e| e.path.as_str() == ".text"),
        "expected .text section in current_exe()"
    );

    let dir = TempDir::new().unwrap();
    let pe_path = dir.path().join("downloaded.exe");
    let pe_bytes = build_synthetic_pe(&SyntheticPeOptions {
        pe32_plus: true,
        timestamp: 1_700_000_000,
        text_bytes: b"payload",
        manifest_xml: Some(b"<assembly/>"),
        named_rcdata: None,
        certificate: None,
        overlay: Some(b"tail"),
    });
    fs::write(&pe_path, &pe_bytes).unwrap();
    write_motw(&pe_path, &MotwTag::internet()).unwrap();

    let out = dir.path().join("out_motw");
    pe::extract_file(&pe_path, &out, ExtractionPolicy::default()).unwrap();
    let tag = read_motw(&out.join(".rsrc/MANIFEST/1/1033")).unwrap();
    assert!(
        tag.as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3"))
    );
}

fn build_minimal_tar(name: &str, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, name, Cursor::new(data))
            .unwrap();
        builder.finish().unwrap();
    }
    buf
}

#[test]
fn probe_reader_distinguishes_raw_tar_inner_tar_streams_and_single_streams() {
    let raw_tar = build_minimal_tar("docs/hello.txt", b"hello inner tar");
    let plain_payload = b"SELECT * FROM accounts;\n".repeat(64);

    // Raw uncompressed .tar is detected; plain 1024 zero bytes are NOT misclassified as Tar.
    let mut tar_cur = Cursor::new(raw_tar.clone());
    assert_eq!(
        probe_reader(&mut tar_cur).unwrap(),
        DetectedContainer {
            format: ArchiveFormat::Tar,
            offset: 0,
        }
    );
    assert_eq!(tar_cur.position(), 0);

    let mut raw_zeros = Cursor::new(vec![0u8; 2048]);
    assert!(matches!(
        probe_reader(&mut raw_zeros),
        Err(AnvilZipError::UnsupportedFormat(_))
    ));

    // Compressed tar streams vs single compressed streams across Gz / Bz2 / Xz / Zst.
    let gz_tar = {
        let mut e = GzEncoder::new(Vec::new(), GzCompression::default());
        e.write_all(&raw_tar).unwrap();
        e.finish().unwrap()
    };
    let gz_single = {
        let mut e = GzEncoder::new(Vec::new(), GzCompression::default());
        e.write_all(&plain_payload).unwrap();
        e.finish().unwrap()
    };
    let bz2_tar = {
        let mut e = BzEncoder::new(Vec::new(), BzCompression::default());
        e.write_all(&raw_tar).unwrap();
        e.finish().unwrap()
    };
    let bz2_single = {
        let mut e = BzEncoder::new(Vec::new(), BzCompression::default());
        e.write_all(&plain_payload).unwrap();
        e.finish().unwrap()
    };
    let xz_tar = {
        let mut e = XzWriter::new(Vec::new(), XzOptions::with_preset(3)).unwrap();
        e.write_all(&raw_tar).unwrap();
        e.finish().unwrap()
    };
    let xz_single = {
        let mut e = XzWriter::new(Vec::new(), XzOptions::with_preset(3)).unwrap();
        e.write_all(&plain_payload).unwrap();
        e.finish().unwrap()
    };
    let zst_tar = zstd::encode_all(Cursor::new(&raw_tar), 3).unwrap();
    let zst_single = zstd::encode_all(Cursor::new(&plain_payload), 3).unwrap();

    // Empty tar (1024 zero bytes) inside gzip -> TarGz; 4 MiB zero bomb -> Gz (bounded peek).
    let gz_empty_tar = {
        let mut e = GzEncoder::new(Vec::new(), GzCompression::default());
        e.write_all(&[0u8; 1024]).unwrap();
        e.finish().unwrap()
    };
    let gz_zero_bomb = {
        let mut e = GzEncoder::new(Vec::new(), GzCompression::default());
        e.write_all(&vec![0u8; 4 * 1024 * 1024]).unwrap();
        e.finish().unwrap()
    };

    for (bytes, expected, label) in [
        (&gz_tar, ArchiveFormat::TarGz, "gz_tar"),
        (&gz_single, ArchiveFormat::Gz, "gz_single"),
        (&bz2_tar, ArchiveFormat::TarBz2, "bz2_tar"),
        (&bz2_single, ArchiveFormat::Bz2, "bz2_single"),
        (&xz_tar, ArchiveFormat::TarXz, "xz_tar"),
        (&xz_single, ArchiveFormat::Xz, "xz_single"),
        (&zst_tar, ArchiveFormat::TarZst, "zst_tar"),
        (&zst_single, ArchiveFormat::Zst, "zst_single"),
        (&gz_empty_tar, ArchiveFormat::TarGz, "gz_empty_tar"),
        (&gz_zero_bomb, ArchiveFormat::Gz, "gz_zero_bomb"),
    ] {
        let mut cur = Cursor::new(bytes.as_slice());
        assert_eq!(
            probe_reader(&mut cur).unwrap(),
            DetectedContainer {
                format: expected,
                offset: 0,
            },
            "failed detection for {label}"
        );
        assert_eq!(cur.position(), 0, "cursor not rewound for {label}");
    }
}

/// PE32 whose `.rsrc/<250 chars>/<250 chars>` directory holds `count` entries with one language id.
fn build_pe_with_duplicate_resources(count: u16) -> Vec<u8> {
    const HIGH: u32 = 0x8000_0000;
    const RSRC_RVA: u32 = 0x2000;
    let mut img = build_synthetic_pe(&SyntheticPeOptions {
        pe32_plus: false,
        timestamp: 0,
        text_bytes: b"code",
        manifest_xml: None,
        named_rcdata: None,
        certificate: None,
        overlay: None,
    });

    let mut rsrc = Vec::new();
    let mut slots = Vec::new();
    for _ in 0..2 {
        let dir = write_rsrc_dir(&mut rsrc, 1, 0);
        if let Some(&parent) = slots.last() {
            let link = to_u32(dir) | HIGH;
            let parent: usize = parent;
            rsrc[parent + 4..parent + 8].copy_from_slice(&link.to_le_bytes());
        }
        slots.push(rsrc.len());
        rsrc.extend_from_slice(&[0u8; 8]);
    }
    let lang_dir = write_rsrc_dir(&mut rsrc, 0, count);
    let last = slots[1];
    rsrc[last + 4..last + 8].copy_from_slice(&(to_u32(lang_dir) | HIGH).to_le_bytes());

    let data_entry = to_u32(rsrc.len() + usize::from(count) * 8);
    for _ in 0..count {
        rsrc.extend_from_slice(&1033u32.to_le_bytes());
        rsrc.extend_from_slice(&data_entry.to_le_bytes());
    }
    for field in [RSRC_RVA + data_entry + 16, 4, 0, 0] {
        rsrc.extend_from_slice(&field.to_le_bytes());
    }
    rsrc.extend_from_slice(b"data");

    let name = to_u32(rsrc.len()) | HIGH;
    rsrc.extend_from_slice(&250u16.to_le_bytes());
    rsrc.extend_from_slice(&[b'a', 0].repeat(250));
    for slot in slots {
        rsrc[slot..slot + 4].copy_from_slice(&name.to_le_bytes());
    }

    while !img.len().is_multiple_of(0x200) {
        img.push(0);
    }
    let (raw_off, raw_len) = (to_u32(img.len()), to_u32(rsrc.len()));
    write_section_hdr(
        &mut img[0x1A0..0x1C8],
        *b".rsrc\0\0\0",
        raw_len,
        RSRC_RVA,
        raw_len,
        raw_off,
    );
    img[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    img[0x108..0x10C].copy_from_slice(&RSRC_RVA.to_le_bytes());
    img[0x10C..0x110].copy_from_slice(&raw_len.to_le_bytes());
    img.extend_from_slice(&rsrc);
    img
}

#[test]
fn pe_list_names_thousands_of_duplicate_resources_quickly_and_uniquely() {
    let image = build_pe_with_duplicate_resources(4000);

    let started = std::time::Instant::now();
    let entries = pe::list_reader(Cursor::new(image)).unwrap();
    let elapsed = started.elapsed();

    let names: std::collections::BTreeSet<&str> =
        entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(names.len(), entries.len());
    let base = format!(".rsrc/{0}/{0}/1033", "a".repeat(250));
    for suffix in ["", "_1", "_2", "_3999"] {
        assert!(names.contains(format!("{base}{suffix}").as_str()));
    }
    assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
}
