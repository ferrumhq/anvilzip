use std::fs;
use std::io::{self, Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_formats::pack::{
    PackMethod, PackOptions, ZipEncryption, pack_entries_to_writer, pack_inputs_to_file,
    validate_pack_options,
};
use anvilzip_formats::single_stream::{self, StreamCodec};
use anvilzip_formats::{tar_bz2, tar_gz, tar_raw, tar_xz, tar_zst, zip as az_zip};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, CompressionMethod, QuotaKind, SafeRelativePath};
use bzip2::Compression as BzCompression;
use bzip2::write::BzEncoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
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

fn encode_bz2(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut enc = BzEncoder::new(Vec::new(), BzCompression::default());
    enc.write_all(bytes)?;
    enc.finish()
}

fn encode_zst(bytes: &[u8]) -> io::Result<Vec<u8>> {
    zstd::encode_all(Cursor::new(bytes), 3)
}

#[test]
fn tar_raw_pack_list_extract_cancel_and_security() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("hello.txt"), b"raw tar content").unwrap();
    fs::write(src.join("nested/empty.bin"), b"").unwrap();

    let archive = dir.path().join("bundle.tar");
    let pack_report = tar_raw::pack_directory(&src, &archive).unwrap();
    assert_eq!(pack_report.files_stored, 2);
    assert_eq!(pack_report.files_compressed, 0);
    assert_eq!(pack_report.uncompressed_bytes, 15);

    let listed = tar_raw::list_file(&archive).unwrap();
    assert!(
        listed
            .iter()
            .any(|e| e.path.as_str() == "hello.txt" && e.method == CompressionMethod::Store)
    );
    assert!(listed.iter().any(|e| e.path.as_str() == "nested/empty.bin"));

    let out_all = dir.path().join("out_all");
    let ext = tar_raw::extract_file(&archive, &out_all, ExtractionPolicy::default()).unwrap();
    assert_eq!(ext.files_extracted, 2);
    assert_eq!(
        fs::read_to_string(out_all.join("hello.txt")).unwrap(),
        "raw tar content"
    );
    assert_eq!(fs::read(out_all.join("nested/empty.bin")).unwrap(), b"");

    let out_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("hello.txt").unwrap();
    let written =
        tar_raw::extract_one_from_file(&archive, &target, &out_one, ExtractionPolicy::default())
            .unwrap();
    assert_eq!(written, 15);
    assert!(!out_one.join("nested/empty.bin").exists());

    // Cancelled packing aborts cleanly.
    let entries = anvilzip_formats::collect_directory(&src, false).unwrap();
    let cancel = AtomicBool::new(true);
    let mut noop = |_| {};
    let err =
        tar_raw::pack_entries_to_writer(&entries, Vec::new(), &cancel, &mut noop).unwrap_err();
    assert!(matches!(err, AnvilZipError::Io(ref e) if e.kind() == io::ErrorKind::Interrupted));

    // Security checks on raw tar.
    let trav = build_malicious_tar_traversal().unwrap();
    assert!(matches!(
        tar_raw::list_reader(Cursor::new(trav)),
        Err(AnvilZipError::InvalidPath(_))
    ));
    let mut g = GuardContext::new(&dir.path().join("sec"), ExtractionPolicy::default()).unwrap();
    assert!(matches!(
        tar_raw::extract_reader(Cursor::new(build_malicious_tar_symlink().unwrap()), &mut g),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));
}

#[test]
fn tar_bz2_and_zip_bzip2_roundtrip_and_security() {
    let raw_tar = build_tar_bytes(&[
        ("docs/readme.txt", b"hello tar.bz2"),
        ("src/lib.rs", b"pub fn answer() -> u32 { 42 }\n"),
    ])
    .unwrap();
    let bz2_bytes = encode_bz2(&raw_tar).unwrap();

    let listed = tar_bz2::list_reader(Cursor::new(&bz2_bytes)).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].method, CompressionMethod::Bzip2);

    let dir = TempDir::new().unwrap();
    let tbz_path = dir.path().join("sample.tbz2");
    fs::write(&tbz_path, &bz2_bytes).unwrap();
    let out = dir.path().join("out_tbz");
    let report = tar_bz2::extract_file(&tbz_path, &out, ExtractionPolicy::default()).unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read_to_string(out.join("docs/readme.txt")).unwrap(),
        "hello tar.bz2"
    );

    // Bomb protection in tar.bz2.
    let bomb_tar = build_tar_bytes(&[("bomb.bin", &vec![0u8; 4 * 1024 * 1024])]).unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let mut bomb_guard = GuardContext::new(&dir.path().join("bomb_bz2"), policy).unwrap();
    assert!(matches!(
        tar_bz2::extract_reader(Cursor::new(encode_bz2(&bomb_tar).unwrap()), &mut bomb_guard),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            ..
        })
    ));

    // ZIP archive compressed with BZip2 (method 12).
    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Bzip2);
        writer.start_file("notes/bzip2.txt", opts).unwrap();
        writer
            .write_all(b"bzip2 inside zip payload\n".repeat(32).as_slice())
            .unwrap();
        writer.finish().unwrap();
    }
    let zip_bytes = zip_buf.into_inner();
    let zip_entries = az_zip::list_reader(Cursor::new(&zip_bytes)).unwrap();
    assert_eq!(zip_entries.len(), 1);
    assert_eq!(zip_entries[0].method, CompressionMethod::Bzip2);

    let zip_out = dir.path().join("out_zip_bz2");
    let mut zg = GuardContext::new(&zip_out, ExtractionPolicy::default()).unwrap();
    az_zip::extract_reader(Cursor::new(&zip_bytes), &mut zg).unwrap();
    assert_eq!(
        fs::read(zip_out.join("notes/bzip2.txt")).unwrap(),
        b"bzip2 inside zip payload\n".repeat(32)
    );
}

#[test]
fn single_stream_list_extract_and_gzip_fname_guard() {
    let dir = TempDir::new().unwrap();
    let payload = b"CREATE TABLE users (id INT PRIMARY KEY, name TEXT);\n".repeat(16);

    let cases: &[(StreamCodec, &str, &str, Vec<u8>, CompressionMethod)] = &[
        (
            StreamCodec::Gz,
            "dump.sql.gz",
            "dump.sql",
            encode_gz(&payload).unwrap(),
            CompressionMethod::Deflate,
        ),
        (
            StreamCodec::Bz2,
            "app.log.bz2",
            "app.log",
            encode_bz2(&payload).unwrap(),
            CompressionMethod::Bzip2,
        ),
        (
            StreamCodec::Xz,
            "kernel.bin.xz",
            "kernel.bin",
            encode_xz(&payload).unwrap(),
            CompressionMethod::Lzma2,
        ),
        (
            StreamCodec::Zst,
            "metrics.json.zst",
            "metrics.json",
            encode_zst(&payload).unwrap(),
            CompressionMethod::Zstd,
        ),
    ];

    for (codec, archive_name, expected_entry, bytes, expected_method) in cases {
        let archive_path = dir.path().join(archive_name);
        fs::write(&archive_path, bytes).unwrap();

        let entries = single_stream::list_file(&archive_path, *codec).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path.as_str(), *expected_entry);
        assert_eq!(entries[0].uncompressed_size, payload.len() as u64);
        assert_eq!(entries[0].method, *expected_method);

        let dest = dir.path().join(format!("out_{}", codec.extension()));
        let report =
            single_stream::extract_file(&archive_path, *codec, &dest, ExtractionPolicy::default())
                .unwrap();
        assert_eq!(report.files_extracted, 1);
        assert_eq!(report.bytes_written, payload.len() as u64);
        assert_eq!(fs::read(dest.join(expected_entry)).unwrap(), payload);

        let wrong = SafeRelativePath::parse("not_present.txt").unwrap();
        let mut g_miss =
            GuardContext::new(&dir.path().join("miss"), ExtractionPolicy::default()).unwrap();
        let err = single_stream::extract_many_from_reader(
            Cursor::new(bytes.as_slice()),
            *codec,
            Some(archive_name),
            &[wrong],
            &mut g_miss,
        )
        .unwrap_err();
        assert!(matches!(err, AnvilZipError::Io(ref e) if e.kind() == io::ErrorKind::NotFound));
    }

    let mut safe_gz = GzBuilder::new()
        .filename("inner.sql")
        .mtime(1_700_000_500)
        .write(Vec::new(), Compression::default());
    safe_gz.write_all(&payload).unwrap();
    let safe_gz_bytes = safe_gz.finish().unwrap();
    let safe_list =
        single_stream::list_reader(Cursor::new(&safe_gz_bytes), StreamCodec::Gz, Some("x.gz"))
            .unwrap();
    assert_eq!(safe_list[0].path.as_str(), "inner.sql");
    assert_eq!(safe_list[0].modified_unix_secs, Some(1_700_000_500));

    for evil_name in ["../pwn.exe", "sub/evil.exe", "CON", "a.txt:evil"] {
        let mut evil_gz = GzBuilder::new()
            .filename(evil_name)
            .write(Vec::new(), Compression::default());
        evil_gz.write_all(b"harmless").unwrap();
        let evil_bytes = evil_gz.finish().unwrap();

        let listed = single_stream::list_reader(
            Cursor::new(&evil_bytes),
            StreamCodec::Gz,
            Some("safe_report.txt.gz"),
        )
        .unwrap();
        assert_eq!(
            listed[0].path.as_str(),
            "safe_report.txt",
            "evil FNAME `{evil_name}` must fall back to archive stem"
        );
    }
}

#[test]
fn single_stream_aborts_decompression_bombs() {
    let dir = TempDir::new().unwrap();
    let bomb = vec![0u8; 4 * 1024 * 1024];
    let bomb_policy = ExtractionPolicy {
        max_entry_bytes: Some(16 * 1024 * 1024),
        max_total_bytes: Some(16 * 1024 * 1024),
        max_compression_ratio: Some(100),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    for (codec, encoded) in [
        (StreamCodec::Gz, encode_gz(&bomb).unwrap()),
        (StreamCodec::Bz2, encode_bz2(&bomb).unwrap()),
        (StreamCodec::Xz, encode_xz(&bomb).unwrap()),
        (StreamCodec::Zst, encode_zst(&bomb).unwrap()),
    ] {
        let bomb_dir = dir.path().join(format!("bomb_{}", codec.extension()));
        let mut guard = GuardContext::new(&bomb_dir, bomb_policy.clone()).unwrap();
        let err = single_stream::extract_reader(
            Cursor::new(encoded),
            codec,
            Some("bomb.bin.gz"),
            &mut guard,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::CompressionRatio,
                    ..
                }
            ),
            "expected CompressionRatio bomb error for {codec:?}, got {err:?}"
        );
        assert!(!bomb_dir.join("bomb.bin").exists());
    }
}

fn compressed_tar_methods() -> [(&'static str, PackMethod); 3] {
    [
        ("out.tar.gz", PackMethod::TarGz { level: Some(1) }),
        ("out.tar.xz", PackMethod::TarXz { level: Some(1) }),
        ("out.tar.bz2", PackMethod::TarBz2 { level: Some(1) }),
    ]
}

fn pack_opts(method: PackMethod) -> PackOptions {
    PackOptions {
        method,
        threads: None,
        include_root: false,
        password: None,
        zip_encryption: ZipEncryption::Aes256,
        comment: None,
    }
}

#[test]
fn compressed_tar_creation_roundtrips_nested_folders() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("sub/deeper"))?;
    fs::write(source.join("top.txt"), b"top")?;
    fs::write(source.join("sub/deeper/leaf.txt"), "leaf ".repeat(4096))?;

    for (name, method) in compressed_tar_methods() {
        let archive = temp.path().join(name);
        let outcome = pack_inputs_to_file(
            std::slice::from_ref(&source),
            &archive,
            &pack_opts(method),
            &AtomicBool::new(false),
            |_| {},
        )?;
        assert_eq!(outcome.report.files_compressed, 2, "{name}");

        let dest = temp.path().join(format!("{name}.out"));
        let policy = ExtractionPolicy::default();
        match method {
            PackMethod::TarGz { .. } => tar_gz::extract_file(&archive, &dest, policy)?,
            PackMethod::TarXz { .. } => tar_xz::extract_file(&archive, &dest, policy)?,
            _ => tar_bz2::extract_file(&archive, &dest, policy)?,
        };
        assert_eq!(fs::read(dest.join("top.txt"))?, b"top");
        assert_eq!(
            fs::read_to_string(dest.join("sub/deeper/leaf.txt"))?,
            "leaf ".repeat(4096)
        );
    }
    Ok(())
}

#[test]
fn compressed_tar_creation_handles_empty_sets_and_bad_levels()
-> Result<(), Box<dyn std::error::Error>> {
    for (name, method) in compressed_tar_methods() {
        let mut out = Cursor::new(Vec::new());
        pack_entries_to_writer(&mut out, &[], &pack_opts(method))?;
        let bytes = out.into_inner();
        let listed = match method {
            PackMethod::TarGz { .. } => tar_gz::list_reader(Cursor::new(bytes))?,
            PackMethod::TarXz { .. } => tar_xz::list_reader(Cursor::new(bytes))?,
            _ => tar_bz2::list_reader(Cursor::new(bytes))?,
        };
        assert!(listed.is_empty(), "{name}");
    }
    for method in [
        PackMethod::TarGz { level: Some(10) },
        PackMethod::TarXz { level: Some(-1) },
        PackMethod::TarBz2 { level: Some(0) },
    ] {
        assert!(
            validate_pack_options(&pack_opts(method)).is_err(),
            "{method:?}"
        );
    }
    Ok(())
}

#[test]
fn cancelled_compressed_tar_leaves_no_file() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new()?;
    let input = temp.path().join("input.bin");
    fs::write(&input, vec![7u8; 2 * 1024 * 1024])?;

    for (name, method) in compressed_tar_methods() {
        let archive = temp.path().join(name);
        let cancel = AtomicBool::new(false);
        let result = pack_inputs_to_file(
            std::slice::from_ref(&input),
            &archive,
            &pack_opts(method),
            &cancel,
            |_| cancel.store(true, Ordering::SeqCst),
        );
        assert!(result.is_err(), "{name}");
        assert!(!archive.exists(), "{name}");
    }
    let leftovers = fs::read_dir(temp.path())?.count();
    assert_eq!(leftovers, 1, "only the input file may remain");
    Ok(())
}

#[test]
fn a_large_first_entry_is_not_mistaken_for_a_bomb() {
    type Extract = fn(
        &std::path::Path,
        &std::path::Path,
        ExtractionPolicy,
    ) -> anvilzip_types::Result<anvilzip_formats::ExtractReport>;
    // Noise does not compress, so the honest ratio of each of these archives is about 1.
    let mut state = 0x9E37_79B9_u32;
    let noise: Vec<u8> = std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()[0]
    })
    .take(4 * 1024 * 1024)
    .collect();
    let tar = build_tar_bytes(&[("big.bin", &noise)]).unwrap();
    let policy = ExtractionPolicy {
        max_compression_ratio: Some(20),
        ratio_check_min_bytes: 64 * 1024,
        ..ExtractionPolicy::default()
    };
    let target = SafeRelativePath::parse("big.bin").unwrap();

    let cases: [(&str, Vec<u8>, Extract); 5] = [
        ("tar", tar.clone(), tar_raw::extract_file),
        ("tar.gz", encode_gz(&tar).unwrap(), tar_gz::extract_file),
        ("tar.xz", encode_xz(&tar).unwrap(), tar_xz::extract_file),
        ("tar.bz2", encode_bz2(&tar).unwrap(), tar_bz2::extract_file),
        // No seek table, as other programs write it.
        ("tar.zst", encode_zst(&tar).unwrap(), tar_zst::extract_file),
    ];
    for (name, bytes, extract) in cases {
        let dir = TempDir::new().unwrap();
        let archive = dir.path().join(name);
        fs::write(&archive, bytes).unwrap();
        let out = dir.path().join("out");
        let result = extract(&archive, &out, policy.clone());
        assert!(result.is_ok(), "{name}: {result:?}");
        assert_eq!(fs::read(out.join("big.bin")).unwrap(), noise, "{name}");
    }

    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("one.tar");
    fs::write(&archive, &tar).unwrap();
    let out = dir.path().join("out");
    let written = tar_raw::extract_one_from_file(&archive, &target, &out, policy).unwrap();
    assert_eq!(written, noise.len() as u64);
}
