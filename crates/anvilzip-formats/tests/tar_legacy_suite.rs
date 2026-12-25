use std::fs;
use std::io::{self, Cursor, Write};

use anvilzip_formats::{tar_gz, tar_xz};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, CompressionMethod, QuotaKind, SafeRelativePath};
use flate2::Compression;
use flate2::write::GzEncoder;
use lzma_rust2::{XzOptions, XzWriter};
use tempfile::TempDir;

fn build_tar_bytes(entries: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for &(name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, Cursor::new(data))?;
        }
        builder.finish()?;
    }
    Ok(tar_buf)
}

fn encode_gz(tar_bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(tar_bytes)?;
    enc.finish()
}

fn encode_xz(tar_bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut enc = XzWriter::new(Vec::new(), XzOptions::with_preset(3))?;
    enc.write_all(tar_bytes)?;
    enc.finish()
}

fn build_malicious_tar_symlink() -> io::Result<Vec<u8>> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder.append_link(&mut header, "evil_link", "../../../etc/passwd")?;
        builder.finish()?;
    }
    Ok(tar_buf)
}

fn build_malicious_tar_hardlink() -> io::Result<Vec<u8>> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        builder.append_link(&mut header, "hard_link", "target.txt")?;
        builder.finish()?;
    }
    Ok(tar_buf)
}

fn build_malicious_tar_traversal() -> io::Result<Vec<u8>> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let payload = b"escaped";
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        if let Some(raw) = header.as_gnu_mut() {
            let name = b"../escape.txt";
            raw.name[..name.len()].copy_from_slice(name);
        }
        header.set_cksum();
        builder.append(&header, Cursor::new(payload))?;
        builder.finish()?;
    }
    Ok(tar_buf)
}

#[test]
fn tar_gz_list_extract_and_extract_one_roundtrip() {
    let raw_tar = build_tar_bytes(&[
        ("docs/readme.txt", b"hello tar.gz"),
        ("src/main.rs", b"fn main() {}\n"),
    ])
    .unwrap();
    let gz_bytes = encode_gz(&raw_tar).unwrap();

    let listed = tar_gz::list_reader(Cursor::new(&gz_bytes)).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].path.as_str(), "docs/readme.txt");
    assert_eq!(listed[0].method, CompressionMethod::Deflate);

    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("sample.tar.gz");
    fs::write(&archive_path, &gz_bytes).unwrap();

    let dest_all = dir.path().join("out_all");
    let report =
        tar_gz::extract_file(&archive_path, &dest_all, ExtractionPolicy::default()).unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read_to_string(dest_all.join("docs/readme.txt")).unwrap(),
        "hello tar.gz"
    );
    assert_eq!(
        fs::read_to_string(dest_all.join("src/main.rs")).unwrap(),
        "fn main() {}\n"
    );

    let dest_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("src/main.rs").unwrap();
    let written = tar_gz::extract_one_from_file(
        &archive_path,
        &target,
        &dest_one,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(written, 13);
    assert!(dest_one.join("src/main.rs").exists());
    assert!(!dest_one.join("docs/readme.txt").exists());
}

#[test]
fn tar_xz_list_extract_and_extract_one_roundtrip() {
    let raw_tar = build_tar_bytes(&[
        ("notes/info.txt", b"hello tar.xz"),
        ("bin/data.txt", b"0123456789abcdef"),
    ])
    .unwrap();
    let xz_bytes = encode_xz(&raw_tar).unwrap();

    let listed = tar_xz::list_reader(Cursor::new(&xz_bytes)).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].path.as_str(), "notes/info.txt");
    assert_eq!(listed[0].method, CompressionMethod::Lzma2);

    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("sample.tar.xz");
    fs::write(&archive_path, &xz_bytes).unwrap();

    let dest_all = dir.path().join("out_all");
    let report =
        tar_xz::extract_file(&archive_path, &dest_all, ExtractionPolicy::default()).unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read_to_string(dest_all.join("notes/info.txt")).unwrap(),
        "hello tar.xz"
    );
    assert_eq!(
        fs::read_to_string(dest_all.join("bin/data.txt")).unwrap(),
        "0123456789abcdef"
    );

    let dest_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("bin/data.txt").unwrap();
    let written = tar_xz::extract_one_from_file(
        &archive_path,
        &target,
        &dest_one,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(written, 16);
    assert!(dest_one.join("bin/data.txt").exists());
    assert!(!dest_one.join("notes/info.txt").exists());

    let missing = SafeRelativePath::parse("does/not/exist").unwrap();
    let err = tar_xz::extract_one_from_file(
        &archive_path,
        &missing,
        &dest_one,
        ExtractionPolicy::default(),
    )
    .unwrap_err();
    assert!(matches!(err, AnvilZipError::Io(ref e) if e.kind() == io::ErrorKind::NotFound));
}

#[test]
fn tar_gz_and_tar_xz_block_traversal_symlinks_hardlinks_and_zip_bombs() {
    let dir = TempDir::new().unwrap();

    // Path traversal blocked in both tar.gz and tar.xz.
    let trav_tar = build_malicious_tar_traversal().unwrap();
    assert!(matches!(
        tar_gz::list_reader(Cursor::new(encode_gz(&trav_tar).unwrap())),
        Err(AnvilZipError::InvalidPath(_))
    ));
    assert!(matches!(
        tar_xz::list_reader(Cursor::new(encode_xz(&trav_tar).unwrap())),
        Err(AnvilZipError::InvalidPath(_))
    ));

    // Symlinks blocked in both tar.gz and tar.xz.
    let sym_tar = build_malicious_tar_symlink().unwrap();
    let mut g1 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        tar_gz::extract_reader(Cursor::new(encode_gz(&sym_tar).unwrap()), &mut g1),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));
    let mut g2 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        tar_xz::extract_reader(Cursor::new(encode_xz(&sym_tar).unwrap()), &mut g2),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));

    // Hardlinks blocked in both tar.gz and tar.xz.
    let hard_tar = build_malicious_tar_hardlink().unwrap();
    let mut g3 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        tar_gz::extract_reader(Cursor::new(encode_gz(&hard_tar).unwrap()), &mut g3),
        Err(AnvilZipError::HardlinkBlocked { .. })
    ));
    let mut g4 = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        tar_xz::extract_reader(Cursor::new(encode_xz(&hard_tar).unwrap()), &mut g4),
        Err(AnvilZipError::HardlinkBlocked { .. })
    ));

    // Zip-bomb ratio aborted and partial file cleaned up in both tar.gz and tar.xz.
    let bomb_payload = vec![0u8; 4 * 1024 * 1024];
    let bomb_tar = build_tar_bytes(&[("bomb.bin", &bomb_payload)]).unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };

    let mut g5 = GuardContext::new(dir.path(), policy.clone()).unwrap();
    let gzip_err =
        tar_gz::extract_reader(Cursor::new(encode_gz(&bomb_tar).unwrap()), &mut g5).unwrap_err();
    assert!(matches!(
        gzip_err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));
    assert!(!dir.path().join("bomb.bin").exists());

    let mut g6 = GuardContext::new(dir.path(), policy).unwrap();
    let xz_err =
        tar_xz::extract_reader(Cursor::new(encode_xz(&bomb_tar).unwrap()), &mut g6).unwrap_err();
    assert!(matches!(
        xz_err,
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        }
    ));
    assert!(!dir.path().join("bomb.bin").exists());
}

#[test]
fn extract_one_tar_streams_enforce_skip_bytes_ratio_and_entry_quotas() {
    let dir = TempDir::new().unwrap();
    let target = SafeRelativePath::parse("target.txt").unwrap();

    let bomb_payload = vec![0u8; 4 * 1024 * 1024];
    let bomb_tar =
        build_tar_bytes(&[("a_bomb.bin", &bomb_payload), ("target.txt", b"ok")]).unwrap();
    let gz_bomb = encode_gz(&bomb_tar).unwrap();
    let xz_bomb = encode_xz(&bomb_tar).unwrap();

    let ratio_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut gzip_ratio_guard =
        GuardContext::new(&dir.path().join("gz_r"), ratio_policy.clone()).unwrap();
    assert!(matches!(
        tar_gz::extract_one_from_reader(Cursor::new(&gz_bomb), &target, &mut gzip_ratio_guard),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        })
    ));

    let mut xz_ratio_guard = GuardContext::new(&dir.path().join("xz_r"), ratio_policy).unwrap();
    assert!(matches!(
        tar_xz::extract_one_from_reader(Cursor::new(&xz_bomb), &target, &mut xz_ratio_guard),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        })
    ));

    let total_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(128 * 1024),
        max_compression_ratio: None,
        ..ExtractionPolicy::default()
    };
    let mut gzip_total_guard = GuardContext::new(&dir.path().join("gz_t"), total_policy).unwrap();
    assert!(matches!(
        tar_gz::extract_one_from_reader(Cursor::new(&gz_bomb), &target, &mut gzip_total_guard),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit: 131_072,
            ..
        })
    ));

    let many_tar = build_tar_bytes(&[
        ("f0.txt", b"0"),
        ("f1.txt", b"1"),
        ("f2.txt", b"2"),
        ("f3.txt", b"3"),
        ("target.txt", b"hit"),
    ])
    .unwrap();
    let many_gz = encode_gz(&many_tar).unwrap();
    let count_policy = ExtractionPolicy {
        max_entries: Some(3),
        ..ExtractionPolicy::default()
    };
    let mut g_count = GuardContext::new(&dir.path().join("gz_c"), count_policy).unwrap();
    assert!(matches!(
        tar_gz::extract_one_from_reader(Cursor::new(&many_gz), &target, &mut g_count),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryCount,
            limit: 3,
            observed: 4,
        })
    ));
    assert!(!dir.path().join("gz_c/target.txt").exists());
}

#[cfg(windows)]
#[test]
fn propagates_windows_motw_for_tar_gz_and_tar_xz() {
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

    let dir = TempDir::new().unwrap();
    let raw_tar = build_tar_bytes(&[("setup.exe", b"MZ\x90\x00test")]).unwrap();
    let tag = MotwTag::internet();

    let gz_path = dir.path().join("pkg.tar.gz");
    fs::write(&gz_path, encode_gz(&raw_tar).unwrap()).unwrap();
    write_motw(&gz_path, &tag).unwrap();
    let gzip_dest = dir.path().join("out_gz");
    tar_gz::extract_file(&gz_path, &gzip_dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(
        read_motw(&gzip_dest.join("setup.exe")).unwrap(),
        Some(tag.clone())
    );

    let xz_path = dir.path().join("pkg.tar.xz");
    fs::write(&xz_path, encode_xz(&raw_tar).unwrap()).unwrap();
    write_motw(&xz_path, &tag).unwrap();
    let xz_dest = dir.path().join("out_xz");
    tar_xz::extract_file(&xz_path, &xz_dest, ExtractionPolicy::default()).unwrap();
    assert_eq!(read_motw(&xz_dest.join("setup.exe")).unwrap(), Some(tag));
}

#[test]
fn pipelined_tar_restores_mtime_and_preserves_conflict_policy_on_duplicate_paths() {
    use std::time::UNIX_EPOCH;

    use anvilzip_guard::ConflictPolicy;

    let target_mtime: u64 = 1_700_000_120;
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for i in 0..24usize {
            let name = format!("dir{}/f_{i:02}.txt", i % 6);
            let body = format!("pipelined-tar-entry-{i:02}");
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(target_mtime);
            header.set_cksum();
            builder
                .append_data(&mut header, &name, Cursor::new(body.as_bytes()))
                .unwrap();
        }
        for payload in [b"first-version".as_slice(), b"second-version".as_slice()] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(target_mtime);
            header.set_cksum();
            builder
                .append_data(&mut header, "dup/item.txt", Cursor::new(payload))
                .unwrap();
        }
        builder.finish().unwrap();
    }

    let gz_bytes = encode_gz(&tar_buf).unwrap();
    let dir = TempDir::new().unwrap();

    let mut fail_guard = GuardContext::new(
        &dir.path().join("fail"),
        ExtractionPolicy {
            conflict_policy: ConflictPolicy::Fail,
            ..ExtractionPolicy::default()
        },
    )
    .unwrap();
    assert!(matches!(
        tar_gz::extract_reader(Cursor::new(&gz_bytes), &mut fail_guard),
        Err(AnvilZipError::FileAlreadyExists { .. })
    ));

    let skip_dir = dir.path().join("skip");
    let mut skip_guard = GuardContext::new(
        &skip_dir,
        ExtractionPolicy {
            conflict_policy: ConflictPolicy::Skip,
            ..ExtractionPolicy::default()
        },
    )
    .unwrap();
    tar_gz::extract_reader(Cursor::new(&gz_bytes), &mut skip_guard).unwrap();
    assert_eq!(
        fs::read(skip_dir.join("dup/item.txt")).unwrap(),
        b"first-version"
    );

    let overwrite_dir = dir.path().join("overwrite");
    let mut overwrite_guard = GuardContext::new(
        &overwrite_dir,
        ExtractionPolicy {
            conflict_policy: ConflictPolicy::Overwrite,
            ..ExtractionPolicy::default()
        },
    )
    .unwrap();
    tar_gz::extract_reader(Cursor::new(&gz_bytes), &mut overwrite_guard).unwrap();
    assert_eq!(
        fs::read(overwrite_dir.join("dup/item.txt")).unwrap(),
        b"second-version"
    );
    let mtime = fs::metadata(overwrite_dir.join("dir0/f_00.txt"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(mtime, target_mtime);
}
