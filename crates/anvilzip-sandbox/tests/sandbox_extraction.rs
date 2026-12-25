#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use anvilzip_formats::seven_z::{SevenZPackOptions, pack_directory as pack_7z};
use anvilzip_formats::tar_zst::{TarZstPackOptions, pack_directory as pack_tar_zst};
use anvilzip_formats::zip::{ZipPackOptions, pack_directory as pack_zip};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{
    AnvilZipError, ArchiveFormat, PathValidationError, QuotaKind, SafeRelativePath,
};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(feature = "rar")]
mod rar_fixture;

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
}

fn seed_sample_tree(root: &Path) {
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(
        root.join("docs/readme.txt"),
        b"AnvilZip sandbox test payload\n",
    )
    .unwrap();
    fs::write(root.join("bin/data.bin"), vec![0x5A_u8; 4096]).unwrap();
}

#[test]
fn broker_worker_roundtrip_zip_7z_and_tar_zst() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    seed_sample_tree(&src);

    let zip_path = dir.path().join("sample.zip");
    pack_zip(&src, &zip_path, &ZipPackOptions::default()).unwrap();

    let seven_z_path = dir.path().join("sample.7z");
    pack_7z(&src, &seven_z_path, &SevenZPackOptions::default()).unwrap();

    let tar_zst_path = dir.path().join("sample.tar.zst");
    pack_tar_zst(&src, &tar_zst_path, &TarZstPackOptions::default()).unwrap();

    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    let target = SafeRelativePath::parse("docs/readme.txt").unwrap();

    for (archive, format, label) in [
        (&zip_path, ArchiveFormat::Zip, "zip"),
        (&seven_z_path, ArchiveFormat::SevenZ, "7z"),
        (&tar_zst_path, ArchiveFormat::TarZst, "tar_zst"),
    ] {
        let entries = broker.list(archive, format, None).unwrap();
        assert!(
            entries.iter().any(|e| e.path.as_str() == "docs/readme.txt"),
            "{label}: missing docs/readme.txt in list"
        );
        assert!(
            entries.iter().any(|e| e.path.as_str() == "bin/data.bin"),
            "{label}: missing bin/data.bin in list"
        );

        let out_full = dir.path().join(format!("out_full_{label}"));
        let report = broker
            .extract(archive, format, &out_full, &policy, None)
            .unwrap();
        assert!(report.files_extracted >= 2, "{label}: expected >= 2 files");
        assert_eq!(
            fs::read(out_full.join("docs/readme.txt")).unwrap(),
            b"AnvilZip sandbox test payload\n"
        );
        assert_eq!(
            fs::read(out_full.join("bin/data.bin")).unwrap(),
            vec![0x5A_u8; 4096]
        );

        let out_one = dir.path().join(format!("out_one_{label}"));
        let bytes = broker
            .extract_one(archive, format, &target, &out_one, &policy, None)
            .unwrap();
        assert_eq!(bytes, b"AnvilZip sandbox test payload\n".len() as u64);
        assert_eq!(
            fs::read(out_one.join("docs/readme.txt")).unwrap(),
            b"AnvilZip sandbox test payload\n"
        );
        assert!(
            !out_one.join("bin/data.bin").exists(),
            "{label}: extract_one must not extract unrelated entries"
        );
    }
}

#[test]
fn broker_worker_blocks_zip_slip_and_symlink() {
    let dir = TempDir::new().unwrap();
    let broker = test_broker();

    let slip_zip = dir.path().join("zipslip.zip");
    {
        let file = File::create(&slip_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file("../escaped.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"evil").unwrap();
        zw.finish().unwrap();
    }

    let out_slip = dir.path().join("out_slip");
    let slip_err = broker
        .extract(
            &slip_zip,
            ArchiveFormat::Zip,
            &out_slip,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(
        matches!(
            slip_err,
            AnvilZipError::InvalidPath(PathValidationError::ParentTraversal)
        ),
        "expected InvalidPath(ParentTraversal) for zip-slip, got {slip_err:?}"
    );
    assert!(!dir.path().join("escaped.txt").exists());

    let sym_zip = dir.path().join("symlink.zip");
    {
        let file = File::create(&sym_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.add_symlink("link.txt", "/etc/passwd", SimpleFileOptions::default())
            .unwrap();
        zw.finish().unwrap();
    }

    let out_sym = dir.path().join("out_sym");
    let sym_err = broker
        .extract(
            &sym_zip,
            ArchiveFormat::Zip,
            &out_sym,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(
        matches!(sym_err, AnvilZipError::SymlinkBlocked { .. }),
        "expected SymlinkBlocked, got {sym_err:?}"
    );
    assert!(!out_sym.join("link.txt").exists());
}

#[test]
fn broker_worker_blocks_zip_bomb_quota() {
    let dir = TempDir::new().unwrap();
    let bomb_zip = dir.path().join("bomb.zip");
    {
        let file = File::create(&bomb_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("zeros.bin", opts).unwrap();
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..32 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }

    let policy = ExtractionPolicy {
        max_entry_bytes: Some(256 * 1024),
        max_total_bytes: Some(256 * 1024),
        ..ExtractionPolicy::default()
    };
    let out = dir.path().join("out_bomb");
    let err = test_broker()
        .extract(&bomb_zip, ArchiveFormat::Zip, &out, &policy, None)
        .unwrap_err();
    assert!(
        matches!(
            err,
            AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes | QuotaKind::TotalBytes | QuotaKind::CompressionRatio,
                ..
            }
        ),
        "expected QuotaExceeded, got {err:?}"
    );
    assert!(!out.join("zeros.bin").exists());
}

#[cfg(windows)]
#[test]
fn broker_worker_propagates_windows_motw() {
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("payload.exe"), b"MZ-test-payload").unwrap();
    fs::write(src.join("notes.txt"), b"untrusted notes").unwrap();

    let zip_path = dir.path().join("downloaded.zip");
    pack_zip(&src, &zip_path, &ZipPackOptions::default()).unwrap();
    write_motw(&zip_path, &MotwTag::internet()).unwrap();

    let out = dir.path().join("out_motw");
    test_broker()
        .extract(
            &zip_path,
            ArchiveFormat::Zip,
            &out,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap();

    let exe_tag = read_motw(&out.join("payload.exe")).unwrap();
    let txt_tag = read_motw(&out.join("notes.txt")).unwrap();
    assert!(
        exe_tag
            .as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3")),
        "payload.exe missing ZoneId=3 MoTW: {exe_tag:?}"
    );
    assert!(
        txt_tag
            .as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3")),
        "notes.txt missing ZoneId=3 MoTW: {txt_tag:?}"
    );
}

#[cfg(feature = "rar")]
#[test]
fn broker_worker_roundtrip_rar() {
    let dir = TempDir::new().unwrap();
    rar_fixture::assert_broker_rar_roundtrip(&test_broker(), dir.path());
}

#[cfg(not(feature = "rar"))]
#[test]
fn broker_worker_rejects_rar_without_feature() {
    let dir = TempDir::new().unwrap();
    let rar_path = dir.path().join("stub.rar");
    fs::write(&rar_path, b"Rar!\x1A\x07\x01\x00").unwrap();
    let broker = test_broker();
    assert!(matches!(
        broker
            .list(&rar_path, ArchiveFormat::Rar, None)
            .unwrap_err(),
        AnvilZipError::UnsupportedFormat(_)
    ));
    assert!(matches!(
        broker
            .extract(
                &rar_path,
                ArchiveFormat::Rar,
                &dir.path().join("out_rar"),
                &ExtractionPolicy::default(),
                None,
            )
            .unwrap_err(),
        AnvilZipError::UnsupportedFormat(_)
    ));
}

#[test]
fn broker_worker_streams_large_zip_list_and_enforces_entry_limit() {
    let dir = TempDir::new().unwrap();
    let empty_zip = dir.path().join("empty.zip");
    {
        let zw = ZipWriter::new(File::create(&empty_zip).unwrap());
        zw.finish().unwrap();
    }
    let broker = test_broker();
    assert_eq!(
        broker
            .list(&empty_zip, ArchiveFormat::Zip, None)
            .unwrap()
            .len(),
        0
    );

    let entry_count = 2_500usize;
    let large_zip = dir.path().join("large_list.zip");
    {
        let file = File::create(&large_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for i in 0..entry_count {
            zw.start_file(format!("dir_{:02}/file_{i:04}.txt", i / 100), opts)
                .unwrap();
        }
        zw.finish().unwrap();
    }

    let entries = broker.list(&large_zip, ArchiveFormat::Zip, None).unwrap();
    assert_eq!(entries.len(), entry_count);
    assert_eq!(entries[0].path.as_str(), "dir_00/file_0000.txt");
    assert_eq!(
        entries[entry_count - 1].path.as_str(),
        "dir_24/file_2499.txt"
    );

    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    let strict_broker = Broker::new(SandboxConfig {
        max_list_entries: 1_500,
        ..SandboxConfig::with_worker_binary(worker_bin)
    });
    let err = strict_broker
        .list(&large_zip, ArchiveFormat::Zip, None)
        .unwrap_err();
    assert!(
        matches!(err, AnvilZipError::CorruptArchive { .. }),
        "expected CorruptArchive when exceeding max_list_entries, got {err:?}"
    );
}

fn create_aes_zip(path: &Path, password: &str) {
    let file = File::create(path).unwrap();
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .with_aes_encryption(zip::AesMode::Aes256, password);
    zw.start_file("docs/secret.txt", opts).unwrap();
    zw.write_all(b"sandbox decrypted secret").unwrap();
    zw.start_file("other.txt", opts).unwrap();
    zw.write_all(b"second encrypted entry").unwrap();
    zw.finish().unwrap();
}

#[test]
fn broker_worker_decrypts_aes_zip_and_rejects_bad_or_missing_password() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("aes.zip");
    create_aes_zip(&archive, "sandbox-zip-secret");

    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    let target = SafeRelativePath::parse("docs/secret.txt").unwrap();

    let entries = broker.list(&archive, ArchiveFormat::Zip, None).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|e| e.encrypted));

    assert!(matches!(
        broker.extract(
            &archive,
            ArchiveFormat::Zip,
            &dir.path().join("fail_all_none"),
            &policy,
            None,
        ),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        broker.extract(
            &archive,
            ArchiveFormat::Zip,
            &dir.path().join("fail_all_wrong"),
            &policy,
            Some("wrong".to_owned().into()),
        ),
        Err(AnvilZipError::InvalidPassword)
    ));
    assert!(matches!(
        broker.extract_one(
            &archive,
            ArchiveFormat::Zip,
            &target,
            &dir.path().join("fail_one_none"),
            &policy,
            None,
        ),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        broker.extract_one(
            &archive,
            ArchiveFormat::Zip,
            &target,
            &dir.path().join("fail_one_wrong"),
            &policy,
            Some("wrong".to_owned().into()),
        ),
        Err(AnvilZipError::InvalidPassword)
    ));

    let out_all = dir.path().join("out_all");
    let report = broker
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &out_all,
            &policy,
            Some("sandbox-zip-secret".to_owned().into()),
        )
        .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read(out_all.join("docs/secret.txt")).unwrap(),
        b"sandbox decrypted secret"
    );
    assert_eq!(
        fs::read(out_all.join("other.txt")).unwrap(),
        b"second encrypted entry"
    );

    let out_one = dir.path().join("out_one");
    let written = broker
        .extract_one(
            &archive,
            ArchiveFormat::Zip,
            &target,
            &out_one,
            &policy,
            Some("sandbox-zip-secret".to_owned().into()),
        )
        .unwrap();
    assert_eq!(written, b"sandbox decrypted secret".len() as u64);
    assert_eq!(
        fs::read(out_one.join("docs/secret.txt")).unwrap(),
        b"sandbox decrypted secret"
    );
    assert!(!out_one.join("other.txt").exists());
}

#[test]
fn broker_terminates_worker_without_hanging_on_protocol_error() {
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("many_entries.zip");
    {
        let file = File::create(&archive).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        // Enough entries to span many IPC chunks and exceed OS stdout pipe buffers.
        for i in 0..8_000usize {
            zw.start_file(format!("bucket_{:03}/entry_{i:05}.txt", i / 100), opts)
                .unwrap();
        }
        zw.finish().unwrap();
    }

    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    let strict_broker = Broker::new(SandboxConfig {
        max_list_entries: 100,
        ..SandboxConfig::with_worker_binary(worker_bin)
    });

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = strict_broker.list(&archive, ArchiveFormat::Zip, None);
        tx.send(res).unwrap();
    });

    let result = rx.recv_timeout(Duration::from_secs(15)).unwrap();
    let err = result.unwrap_err();
    assert!(
        matches!(err, AnvilZipError::CorruptArchive { .. }),
        "expected CorruptArchive on max_list_entries protocol error, got {err:?}"
    );
}

#[test]
fn broker_extract_with_progress_and_cancel_handle() {
    use anvilzip_sandbox::{CancelHandle, ExtractSummary};

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    for i in 0..8 {
        fs::write(
            src.join(format!("chunk_{i}.bin")),
            vec![b'A' + i; 64 * 1024],
        )
        .unwrap();
    }
    let archive = dir.path().join("progress.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    let out = dir.path().join("out");
    let cancel = CancelHandle::new();
    let mut updates: Vec<ExtractSummary> = Vec::new();
    let report = broker
        .extract_with_progress(
            &archive,
            ArchiveFormat::Zip,
            &out,
            &policy,
            None,
            Some(&cancel),
            |summary| updates.push(summary),
        )
        .unwrap();
    assert_eq!(report.files_extracted, 8);
    assert!(
        !updates.is_empty(),
        "expected at least one IPC progress frame during extraction"
    );

    let pre_cancelled = CancelHandle::new();
    pre_cancelled.cancel();
    let out_cancel = dir.path().join("out_cancelled");
    let err = broker
        .extract_with_progress(
            &archive,
            ArchiveFormat::Zip,
            &out_cancel,
            &policy,
            None,
            Some(&pre_cancelled),
            |_| {},
        )
        .unwrap_err();
    assert!(matches!(
        err,
        AnvilZipError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::Interrupted
    ));
    assert!(!out_cancel.exists());
}

#[test]
fn broker_extract_many_subset_zip_solid_7z_and_tar_zst() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::create_dir_all(src.join("bin")).unwrap();
    let payload_a = b"alpha solid entry payload ".repeat(64);
    let payload_b = b"beta skipped entry payload ".repeat(64);
    let payload_c = b"gamma solid entry payload ".repeat(64);
    fs::write(src.join("docs/a.txt"), &payload_a).unwrap();
    fs::write(src.join("docs/b.txt"), &payload_b).unwrap();
    fs::write(src.join("docs/c.txt"), &payload_c).unwrap();
    fs::write(src.join("bin/skip.bin"), vec![0xAB_u8; 4096]).unwrap();

    let zip_path = dir.path().join("batch.zip");
    pack_zip(&src, &zip_path, &ZipPackOptions::default()).unwrap();
    let seven_z_path = dir.path().join("batch.7z");
    pack_7z(&src, &seven_z_path, &SevenZPackOptions::default()).unwrap();
    let tar_zst_path = dir.path().join("batch.tar.zst");
    pack_tar_zst(&src, &tar_zst_path, &TarZstPackOptions::default()).unwrap();

    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    let targets = vec![
        SafeRelativePath::parse("docs/a.txt").unwrap(),
        SafeRelativePath::parse("docs/c.txt").unwrap(),
        SafeRelativePath::parse("docs/a.txt").unwrap(),
    ];
    let expected_bytes = (payload_a.len() + payload_c.len()) as u64;

    for (archive, format, label) in [
        (&zip_path, ArchiveFormat::Zip, "zip"),
        (&seven_z_path, ArchiveFormat::SevenZ, "7z"),
        (&tar_zst_path, ArchiveFormat::TarZst, "tar_zst"),
    ] {
        let out = dir.path().join(format!("out_many_{label}"));
        let report = broker
            .extract_many(archive, format, &targets, &out, &policy, None)
            .unwrap();
        assert_eq!(report.files_extracted, 2, "{label}: files_extracted");
        assert_eq!(report.bytes_written, expected_bytes, "{label}: bytes");
        assert_eq!(fs::read(out.join("docs/a.txt")).unwrap(), payload_a);
        assert_eq!(fs::read(out.join("docs/c.txt")).unwrap(), payload_c);
        assert!(
            !out.join("docs/b.txt").exists(),
            "{label}: unselected docs/b.txt must not be extracted"
        );
        assert!(
            !out.join("bin/skip.bin").exists(),
            "{label}: unselected bin/skip.bin must not be extracted"
        );
    }
}

fn make_pseudorandom_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed.to_le_bytes()[4]
        })
        .collect()
}

#[test]
fn broker_extract_many_shared_total_quota_enforced() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();

    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let f1 = make_pseudorandom_bytes(&mut state, 30 * 1024);
    let f2 = make_pseudorandom_bytes(&mut state, 30 * 1024);
    fs::write(src.join("f1.bin"), &f1).unwrap();
    fs::write(src.join("f2.bin"), &f2).unwrap();

    let zip_path = dir.path().join("quota.zip");
    pack_zip(&src, &zip_path, &ZipPackOptions::default()).unwrap();
    let seven_z_path = dir.path().join("quota.7z");
    pack_7z(&src, &seven_z_path, &SevenZPackOptions::default()).unwrap();
    let tar_zst_path = dir.path().join("quota.tar.zst");
    pack_tar_zst(&src, &tar_zst_path, &TarZstPackOptions::default()).unwrap();

    let broker = test_broker();
    let p1 = SafeRelativePath::parse("f1.bin").unwrap();
    let p2 = SafeRelativePath::parse("f2.bin").unwrap();
    let quota_policy = ExtractionPolicy {
        max_total_bytes: Some(45 * 1024),
        ..ExtractionPolicy::default()
    };

    for (archive, format, label) in [
        (&zip_path, ArchiveFormat::Zip, "zip"),
        (&seven_z_path, ArchiveFormat::SevenZ, "7z"),
        (&tar_zst_path, ArchiveFormat::TarZst, "tar_zst"),
    ] {
        let single_out = dir.path().join(format!("quota_single_{label}"));
        let single = broker
            .extract_many(
                archive,
                format,
                std::slice::from_ref(&p1),
                &single_out,
                &quota_policy,
                None,
            )
            .unwrap();
        assert_eq!(single.bytes_written, f1.len() as u64);

        let batch_out = dir.path().join(format!("quota_batch_{label}"));
        let err = broker
            .extract_many(
                archive,
                format,
                &[p1.clone(), p2.clone()],
                &batch_out,
                &quota_policy,
                None,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::TotalBytes,
                    ..
                }
            ),
            "{label}: expected TotalBytes QuotaExceeded across batch, got {err:?}"
        );
        assert!(!batch_out.join("f1.bin").exists());
        assert!(!batch_out.join("f2.bin").exists());
    }
}

#[test]
fn broker_extract_many_empty_and_missing_target() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    seed_sample_tree(&src);

    let zip_path = dir.path().join("empty_missing.zip");
    pack_zip(&src, &zip_path, &ZipPackOptions::default()).unwrap();
    let seven_z_path = dir.path().join("empty_missing.7z");
    pack_7z(&src, &seven_z_path, &SevenZPackOptions::default()).unwrap();
    let tar_zst_path = dir.path().join("empty_missing.tar.zst");
    pack_tar_zst(&src, &tar_zst_path, &TarZstPackOptions::default()).unwrap();

    let broker = test_broker();
    let empty_out = dir.path().join("empty_targets_unused");
    let empty_report = broker
        .extract_many(
            &zip_path,
            ArchiveFormat::Zip,
            &[],
            &empty_out,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap();
    assert_eq!(empty_report.files_extracted, 0);
    assert_eq!(empty_report.dirs_created, 0);
    assert_eq!(empty_report.bytes_written, 0);
    assert!(!empty_out.exists());

    let present = SafeRelativePath::parse("docs/readme.txt").unwrap();
    let missing = SafeRelativePath::parse("docs/missing.txt").unwrap();
    for (archive, format, label) in [
        (&zip_path, ArchiveFormat::Zip, "zip"),
        (&seven_z_path, ArchiveFormat::SevenZ, "7z"),
        (&tar_zst_path, ArchiveFormat::TarZst, "tar_zst"),
    ] {
        let missing_err = broker
            .extract_many(
                archive,
                format,
                &[present.clone(), missing.clone()],
                &dir.path().join(format!("missing_{label}")),
                &ExtractionPolicy::default(),
                None,
            )
            .unwrap_err();
        assert!(
            matches!(
                missing_err,
                AnvilZipError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
            ),
            "{label}: expected NotFound, got {missing_err:?}"
        );
    }
}

#[cfg(feature = "rar")]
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

#[cfg(feature = "rar")]
fn write_stored_rar4(path: &Path, entries: &[(&str, &[u8])]) {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"Rar!\x1A\x07\x00");

    let mut main_hdr = vec![0u8; 13];
    main_hdr[2] = 0x73;
    main_hdr[5..7].copy_from_slice(&13u16.to_le_bytes());
    let main_crc = u16::try_from(ieee_crc32(&main_hdr[2..]) & 0xFFFF).unwrap();
    main_hdr[0..2].copy_from_slice(&main_crc.to_le_bytes());
    buf.extend_from_slice(&main_hdr);

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();
        let head_size = 32u16 + name_len;
        let data_len = u32::try_from(data.len()).unwrap();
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
        hdr[26..28].copy_from_slice(&name_len.to_le_bytes());
        hdr[28..32].copy_from_slice(&0o100_644u32.to_le_bytes());
        hdr[32..].copy_from_slice(name_bytes);
        let hdr_crc = u16::try_from(ieee_crc32(&hdr[2..]) & 0xFFFF).unwrap();
        hdr[0..2].copy_from_slice(&hdr_crc.to_le_bytes());
        buf.extend_from_slice(&hdr);
        buf.extend_from_slice(data);
    }

    let mut end_hdr = vec![0u8; 7];
    end_hdr[2] = 0x7B;
    end_hdr[3..5].copy_from_slice(&0x4000u16.to_le_bytes());
    end_hdr[5..7].copy_from_slice(&7u16.to_le_bytes());
    let end_crc = u16::try_from(ieee_crc32(&end_hdr[2..]) & 0xFFFF).unwrap();
    end_hdr[0..2].copy_from_slice(&end_crc.to_le_bytes());
    buf.extend_from_slice(&end_hdr);

    fs::write(path, buf).unwrap();
}

#[cfg(feature = "rar")]
#[test]
fn broker_extract_many_subset_rar() {
    let dir = TempDir::new().unwrap();
    let rar_path = dir.path().join("batch.rar");
    let payload_a = b"rar entry alpha";
    let payload_b = b"rar entry beta";
    write_stored_rar4(
        &rar_path,
        &[
            ("docs/a.txt", payload_a),
            ("docs/skip.txt", b"do not extract"),
            ("docs/b.txt", payload_b),
        ],
    );

    let broker = test_broker();
    let out = dir.path().join("out_rar_many");
    let targets = vec![
        SafeRelativePath::parse("docs/a.txt").unwrap(),
        SafeRelativePath::parse("docs/b.txt").unwrap(),
    ];
    let report = broker
        .extract_many(
            &rar_path,
            ArchiveFormat::Rar,
            &targets,
            &out,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        report.bytes_written,
        (payload_a.len() + payload_b.len()) as u64
    );
    assert_eq!(fs::read(out.join("docs/a.txt")).unwrap(), payload_a);
    assert_eq!(fs::read(out.join("docs/b.txt")).unwrap(), payload_b);
    assert!(!out.join("docs/skip.txt").exists());

    let missing_err = broker
        .extract_many(
            &rar_path,
            ArchiveFormat::Rar,
            &[SafeRelativePath::parse("docs/nope.txt").unwrap()],
            &dir.path().join("out_rar_missing"),
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(matches!(
        missing_err,
        AnvilZipError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
    ));
}

fn to_u32(v: usize) -> u32 {
    u32::try_from(v).unwrap()
}

fn build_minimal_pe64(
    text_bytes: &[u8],
    manifest: Option<&[u8]>,
    overlay: Option<&[u8]>,
) -> Vec<u8> {
    let mut img = vec![0u8; 0x400];
    img[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    img[0x3C..0x40].copy_from_slice(&to_u32(pe_off).to_le_bytes());

    let num_sections: u16 = if manifest.is_some() { 2 } else { 1 };
    let opt_size: u16 = 240;
    img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    img[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    img[pe_off + 6..pe_off + 8].copy_from_slice(&num_sections.to_le_bytes());
    img[pe_off + 20..pe_off + 22].copy_from_slice(&opt_size.to_le_bytes());

    let opt = pe_off + 24;
    img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let sec = opt + usize::from(opt_size);
    let text_off = to_u32(img.len());
    let text_len = to_u32(text_bytes.len());
    img[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    img[sec + 8..sec + 12].copy_from_slice(&text_len.to_le_bytes());
    img[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    img[sec + 16..sec + 20].copy_from_slice(&text_len.to_le_bytes());
    img[sec + 20..sec + 24].copy_from_slice(&text_off.to_le_bytes());
    img.extend_from_slice(text_bytes);

    if let Some(xml) = manifest {
        while !img.len().is_multiple_of(0x200) {
            img.push(0);
        }
        let rsrc_off = to_u32(img.len());
        let rsrc_rva = 0x2000u32;
        let mut rsrc = Vec::new();
        // Root dir (24 = MANIFEST) -> Name dir (1) -> Lang dir (1033) -> Data entry -> xml
        for (id, child_off) in [
            (24u32, 0x0018_u32 | 0x8000_0000),
            (1, 0x0030 | 0x8000_0000),
            (1033, 72),
        ] {
            let dir_start = rsrc.len();
            rsrc.extend_from_slice(&[0u8; 16]);
            rsrc[dir_start + 14..dir_start + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc.extend_from_slice(&id.to_le_bytes());
            rsrc.extend_from_slice(&child_off.to_le_bytes());
        }
        rsrc.extend_from_slice(&(rsrc_rva + 88).to_le_bytes());
        rsrc.extend_from_slice(&to_u32(xml.len()).to_le_bytes());
        rsrc.extend_from_slice(&[0u8; 8]);
        rsrc.extend_from_slice(xml);

        let rsrc_sec = sec + 40;
        let rlen = to_u32(rsrc.len());
        img[rsrc_sec..rsrc_sec + 8].copy_from_slice(b".rsrc\0\0\0");
        img[rsrc_sec + 8..rsrc_sec + 12].copy_from_slice(&rlen.to_le_bytes());
        img[rsrc_sec + 12..rsrc_sec + 16].copy_from_slice(&rsrc_rva.to_le_bytes());
        img[rsrc_sec + 16..rsrc_sec + 20].copy_from_slice(&rlen.to_le_bytes());
        img[rsrc_sec + 20..rsrc_sec + 24].copy_from_slice(&rsrc_off.to_le_bytes());
        img[opt + 112 + 16..opt + 112 + 20].copy_from_slice(&rsrc_rva.to_le_bytes());
        img[opt + 112 + 20..opt + 112 + 24].copy_from_slice(&rlen.to_le_bytes());
        img.extend_from_slice(&rsrc);
    }

    if let Some(tail) = overlay {
        img.extend_from_slice(tail);
    }
    img
}

#[test]
fn broker_auto_opens_and_extracts_synthetic_pe_and_sfx_containers() {
    let dir = TempDir::new().unwrap();
    let broker = test_broker();
    let policy = ExtractionPolicy::default();

    // 1. Raw PE32+ image with .text, .rsrc/MANIFEST/1/1033, and OVERLAY
    let manifest = b"<assembly manifestVersion=\"1.0\"/>";
    let overlay = b"PE-OVERLAY-TAIL";
    let pe_path = dir.path().join("sample.exe");
    fs::write(
        &pe_path,
        build_minimal_pe64(b"CODE", Some(manifest), Some(overlay)),
    )
    .unwrap();

    let (pe_fmt, pe_entries) = broker.list_auto(&pe_path, None, None).unwrap();
    assert_eq!(pe_fmt, ArchiveFormat::Pe);
    let pe_names: Vec<&str> = pe_entries.iter().map(|e| e.path.as_str()).collect();
    assert!(pe_names.contains(&".text"));
    assert!(pe_names.contains(&".rsrc/MANIFEST/1/1033"));
    assert!(pe_names.contains(&"OVERLAY"));

    let out_pe = dir.path().join("out_pe");
    let mut progress_seen = 0usize;
    let pe_report = broker
        .extract_auto_with_progress(
            &pe_path,
            None,
            &out_pe,
            &policy,
            None,
            Vec::new(),
            None,
            |_| {
                progress_seen += 1;
            },
        )
        .unwrap();
    assert_eq!(pe_report.files_extracted, 3);
    assert!(progress_seen >= 1);
    assert_eq!(
        fs::read(out_pe.join(".rsrc/MANIFEST/1/1033")).unwrap(),
        manifest
    );
    assert_eq!(fs::read(out_pe.join("OVERLAY")).unwrap(), overlay);

    let out_pe_one = dir.path().join("out_pe_one");
    broker
        .extract_auto_with_progress(
            &pe_path,
            None,
            &out_pe_one,
            &policy,
            None,
            vec![SafeRelativePath::parse("OVERLAY").unwrap()],
            None,
            |_| {},
        )
        .unwrap();
    assert_eq!(fs::read(out_pe_one.join("OVERLAY")).unwrap(), overlay);
    assert!(!out_pe_one.join(".text").exists());
}

#[test]
fn broker_auto_opens_and_extracts_synthetic_sfx_and_extensionless_archives() {
    let dir = TempDir::new().unwrap();
    let broker = test_broker();
    let policy = ExtractionPolicy::default();

    // Synthetic SFX executables: PE stub + 7z and PE stub + ZIP
    let src = dir.path().join("sfx_src");
    seed_sample_tree(&src);
    let stub = build_minimal_pe64(b"SFX_STUB_CODE", None, None);

    let raw_7z = dir.path().join("inner.7z");
    pack_7z(&src, &raw_7z, &SevenZPackOptions::default()).unwrap();
    let sfx_7z_path = dir.path().join("installer_7z.exe");
    let mut sfx_7z_bytes = stub.clone();
    sfx_7z_bytes.extend_from_slice(&fs::read(&raw_7z).unwrap());
    fs::write(&sfx_7z_path, &sfx_7z_bytes).unwrap();

    let (fmt_7z, entries_7z) = broker.list_auto(&sfx_7z_path, None, None).unwrap();
    assert_eq!(fmt_7z, ArchiveFormat::SevenZ);
    assert!(
        entries_7z
            .iter()
            .any(|e| e.path.as_str() == "docs/readme.txt")
    );
    let (hinted_7z, _) = broker
        .list_auto(&sfx_7z_path, Some(ArchiveFormat::SevenZ), None)
        .unwrap();
    assert_eq!(hinted_7z, ArchiveFormat::SevenZ);

    let out_7z = dir.path().join("out_sfx_7z");
    broker
        .extract_auto_with_progress(
            &sfx_7z_path,
            None,
            &out_7z,
            &policy,
            None,
            Vec::new(),
            None,
            |_| {},
        )
        .unwrap();
    assert_eq!(
        fs::read(out_7z.join("docs/readme.txt")).unwrap(),
        b"AnvilZip sandbox test payload\n"
    );

    let raw_zip = dir.path().join("inner.zip");
    pack_zip(&src, &raw_zip, &ZipPackOptions::default()).unwrap();
    let sfx_zip_path = dir.path().join("installer_zip.exe");
    let mut sfx_zip_bytes = stub;
    sfx_zip_bytes.extend_from_slice(&fs::read(&raw_zip).unwrap());
    fs::write(&sfx_zip_path, &sfx_zip_bytes).unwrap();

    let (fmt_zip, entries_zip) = broker.list_auto(&sfx_zip_path, None, None).unwrap();
    assert_eq!(fmt_zip, ArchiveFormat::Zip);
    assert!(
        entries_zip
            .iter()
            .any(|e| e.path.as_str() == "docs/readme.txt")
    );
    let out_zip = dir.path().join("out_sfx_zip");
    broker
        .extract_auto_with_progress(
            &sfx_zip_path,
            None,
            &out_zip,
            &policy,
            None,
            Vec::new(),
            None,
            |_| {},
        )
        .unwrap();
    assert_eq!(
        fs::read(out_zip.join("docs/readme.txt")).unwrap(),
        b"AnvilZip sandbox test payload\n"
    );

    // 3. Extensionless archive and unsupported plain file
    let no_ext = dir.path().join("payload_without_ext");
    pack_tar_zst(&src, &no_ext, &TarZstPackOptions::default()).unwrap();
    let (fmt_tzst, _) = broker.list_auto(&no_ext, None, None).unwrap();
    assert_eq!(fmt_tzst, ArchiveFormat::TarZst);

    let junk = dir.path().join("notes.txt");
    fs::write(&junk, b"plain text, not an archive").unwrap();
    assert!(matches!(
        broker.list_auto(&junk, None, None),
        Err(AnvilZipError::UnsupportedFormat(_))
    ));
}

#[cfg(windows)]
#[test]
fn broker_auto_lists_real_current_pe_binary_in_sandbox() {
    let dir = TempDir::new().unwrap();
    let exe_copy = dir.path().join("runner_copy.exe");
    fs::copy(std::env::current_exe().unwrap(), &exe_copy).unwrap();

    let (fmt, entries) = test_broker().list_auto(&exe_copy, None, None).unwrap();
    assert_eq!(fmt, ArchiveFormat::Pe);
    assert!(
        entries.iter().any(|e| e.path.as_str() == ".text"),
        "expected .text section from sandboxed real PE binary"
    );
}

#[test]
fn broker_worker_parallel_multiframe_tar_zst_and_multiblock_7z_full_and_selective() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("multi_src");
    fs::create_dir_all(src.join("empty_dir")).unwrap();
    fs::create_dir_all(src.join("nested")).unwrap();

    let mut state: u64 = 0x517C_C1B7_2722_0A95;
    let mut make_bytes = |len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state >> 56) as u8);
        }
        out
    };

    let mut expected = Vec::new();
    for i in 0..6usize {
        let rel = format!("nested/text_{i:02}.log");
        let body = format!("sandbox-dag-text-{i:02}\n")
            .repeat(1200)
            .into_bytes();
        fs::write(src.join(&rel), &body).unwrap();
        expected.push((rel, body));
    }
    for i in 0..4usize {
        let rel = format!("blob_{i:02}.bin");
        let body = make_bytes(80 * 1024);
        fs::write(src.join(&rel), &body).unwrap();
        expected.push((rel, body));
    }
    let spanning = make_bytes(200 * 1024);
    fs::write(src.join("spanning_big.bin"), &spanning).unwrap();
    expected.push(("spanning_big.bin".to_owned(), spanning));
    fs::write(src.join("zero.txt"), b"").unwrap();
    expected.push(("zero.txt".to_owned(), Vec::new()));

    let tz_path = dir.path().join("multi.tar.zst");
    pack_tar_zst(
        &src,
        &tz_path,
        &TarZstPackOptions {
            frame_size: 64 * 1024,
            compression_level: 1,
            threads: 4,
            ..TarZstPackOptions::default()
        },
    )
    .unwrap();

    let sz_path = dir.path().join("multi.7z");
    pack_7z(
        &src,
        &sz_path,
        &SevenZPackOptions::default()
            .with_solid_block_size(64 * 1024)
            .with_compression_level(1),
    )
    .unwrap();

    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    let targets = vec![
        SafeRelativePath::parse("nested/text_01.log").unwrap(),
        SafeRelativePath::parse("blob_02.bin").unwrap(),
        SafeRelativePath::parse("spanning_big.bin").unwrap(),
        SafeRelativePath::parse("zero.txt").unwrap(),
    ];

    for (archive, format, label) in [
        (&tz_path, ArchiveFormat::TarZst, "tar_zst"),
        (&sz_path, ArchiveFormat::SevenZ, "7z"),
    ] {
        let out_full = dir.path().join(format!("out_full_{label}"));
        let full_rep = broker
            .extract(archive, format, &out_full, &policy, None)
            .unwrap();
        assert_eq!(full_rep.files_extracted, expected.len() as u64, "{label}");
        assert!(out_full.join("empty_dir").is_dir(), "{label}");
        for (rel, body) in &expected {
            assert_eq!(
                fs::read(out_full.join(rel)).unwrap(),
                *body,
                "{label}:{rel}"
            );
        }

        let out_many = dir.path().join(format!("out_many_{label}"));
        let many_rep = broker
            .extract_many(archive, format, &targets, &out_many, &policy, None)
            .unwrap();
        assert_eq!(many_rep.files_extracted, targets.len() as u64, "{label}");
        assert!(!out_many.join("blob_00.bin").exists(), "{label}");
        for target in &targets {
            let (_, body) = expected.iter().find(|(r, _)| r == target.as_str()).unwrap();
            assert_eq!(
                fs::read(out_many.join(target.as_str())).unwrap(),
                *body,
                "{label}:{target}"
            );
        }
    }
}
