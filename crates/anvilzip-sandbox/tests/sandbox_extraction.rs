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
            Some("wrong".to_owned()),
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
            Some("wrong".to_owned()),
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
            Some("sandbox-zip-secret".to_owned()),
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
            Some("sandbox-zip-secret".to_owned()),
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
