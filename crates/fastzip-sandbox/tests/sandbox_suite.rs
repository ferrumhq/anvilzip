#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fastzip_formats::seven_z::{SevenZPackOptions, pack_directory as pack_7z};
use fastzip_formats::tar_zst::{TarZstPackOptions, pack_directory as pack_tar_zst};
use fastzip_formats::zip::{ZipPackOptions, pack_directory as pack_zip};
use fastzip_guard::ExtractionPolicy;
use fastzip_sandbox::{Broker, SandboxConfig, SecureTempDir};
use fastzip_types::{ArchiveFormat, FastZipError, QuotaKind, SafeRelativePath};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(feature = "rar")]
mod rar_fixture;

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_fastzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
}

fn seed_sample_tree(root: &Path) {
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(
        root.join("docs/readme.txt"),
        b"FastZip sandbox test payload\n",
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
            b"FastZip sandbox test payload\n"
        );
        assert_eq!(
            fs::read(out_full.join("bin/data.bin")).unwrap(),
            vec![0x5A_u8; 4096]
        );

        let out_one = dir.path().join(format!("out_one_{label}"));
        let bytes = broker
            .extract_one(archive, format, &target, &out_one, &policy, None)
            .unwrap();
        assert_eq!(bytes, b"FastZip sandbox test payload\n".len() as u64);
        assert_eq!(
            fs::read(out_one.join("docs/readme.txt")).unwrap(),
            b"FastZip sandbox test payload\n"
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
            FastZipError::CorruptArchive { .. } | FastZipError::InvalidPath(_)
        ),
        "unexpected error for zip-slip: {slip_err:?}"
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
        matches!(sym_err, FastZipError::SymlinkBlocked { .. }),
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
        max_entry_bytes: 256 * 1024,
        max_total_bytes: 256 * 1024,
        ..ExtractionPolicy::default()
    };
    let out = dir.path().join("out_bomb");
    let err = test_broker()
        .extract(&bomb_zip, ArchiveFormat::Zip, &out, &policy, None)
        .unwrap_err();
    assert!(
        matches!(
            err,
            FastZipError::QuotaExceeded {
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
    use fastzip_guard::{MotwTag, read_motw, write_motw};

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

#[test]
fn broker_worker_self_test_enforces_os_isolation() {
    let dir = TempDir::new().unwrap();
    let secret = dir.path().join("secret.txt");
    fs::write(&secret, b"top-secret-outside-sandbox").unwrap();

    let report = test_broker().self_test(Some(&secret)).unwrap();
    assert!(
        report.child_process_blocked,
        "sandbox worker must not be able to spawn child processes: {report:?}"
    );
    assert!(
        report.network_socket_blocked,
        "sandbox worker must not be able to open network sockets: {report:?}"
    );
    assert_eq!(
        report.forbidden_read_blocked,
        Some(true),
        "sandbox worker must not be able to read forbidden path outside sandbox: {report:?}"
    );

    #[cfg(windows)]
    {
        assert_eq!(report.status.platform, "windows");
        assert!(report.status.job_object_active);
        assert!(report.status.app_container_active);
        assert!(report.status.restricted_token_active);
        assert!(report.status.low_integrity_active);
    }

    #[cfg(target_os = "linux")]
    {
        assert_eq!(report.status.platform, "linux");
        assert!(
            report.status.seccomp_active,
            "expected seccomp-bpf to be active on Linux: {report:?}"
        );
        assert!(
            report.status.landlock_active,
            "expected Landlock to be active on Linux: {report:?}"
        );
    }
}

#[test]
fn broker_worker_extract_mode_blocks_sibling_directory_access() {
    let dir = TempDir::new().unwrap();
    let dest_root = dir.path().join("extract_target");
    let sibling_dir = dir.path().join("sibling_private");
    fs::create_dir_all(&dest_root).unwrap();
    fs::create_dir_all(&sibling_dir).unwrap();
    let sibling_secret = sibling_dir.join("private.txt");
    fs::write(&sibling_secret, b"must-stay-unreachable-during-extract").unwrap();

    let report = test_broker()
        .self_test_extract_isolation(&dest_root, &sibling_secret)
        .unwrap();
    assert_eq!(
        report.allowed_write_succeeded,
        Some(true),
        "worker must be able to write inside allowed dest_root: {report:?}"
    );
    assert!(
        report.child_process_blocked,
        "extract worker must not spawn child processes: {report:?}"
    );
    assert!(
        report.network_socket_blocked,
        "extract worker must not open network sockets: {report:?}"
    );
    assert_eq!(
        report.forbidden_read_blocked,
        Some(true),
        "extract worker must not read sibling folder outside dest_root: {report:?}"
    );
}

#[test]
fn secure_temp_zeroizes_and_removes_on_shred_drop_and_child_exit() {
    let sec_dir = SecureTempDir::new().unwrap();
    let secret_bytes = b"confidential-decrypted-archive-entry-bytes-0123456789";

    let name_a = SafeRelativePath::parse("a/shred.txt").unwrap();
    let file_a = sec_dir.write_file(&name_a, secret_bytes).unwrap();
    let path_a = file_a.path().to_path_buf();
    assert_eq!(fs::read(&path_a).unwrap(), secret_bytes);
    #[cfg(unix)]
    let open_reader = File::open(&path_a).unwrap();
    file_a.shred_and_remove().unwrap();
    assert!(!path_a.exists());
    #[cfg(unix)]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut r = open_reader;
        r.seek(SeekFrom::Start(0)).unwrap();
        let mut leftover = Vec::new();
        r.read_to_end(&mut leftover).unwrap();
        assert!(
            leftover.iter().all(|&b| b == 0),
            "expected unlinked inode to be zeroized/truncated, got {leftover:?}"
        );
    }

    let path_b = {
        let name_b = SafeRelativePath::parse("drop_me.txt").unwrap();
        let file_b = sec_dir.write_file(&name_b, secret_bytes).unwrap();
        let p = file_b.path().to_path_buf();
        assert!(p.exists());
        p
    };
    assert!(!path_b.exists());

    let name_c = SafeRelativePath::parse("viewer.txt").unwrap();
    let file_c = sec_dir.write_file(&name_c, secret_bytes).unwrap();
    let path_c = file_c.path().to_path_buf();
    #[cfg(windows)]
    let child = Command::new("cmd.exe")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    #[cfg(not(windows))]
    let child = Command::new("/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let status = file_c.watch_and_shred(child).unwrap();
    assert!(status.success());
    assert!(!path_c.exists());

    let dir_path = sec_dir.path().to_path_buf();
    drop(sec_dir);
    assert!(!dir_path.exists());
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
        FastZipError::UnsupportedFormat(_)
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
        FastZipError::UnsupportedFormat(_)
    ));
}
