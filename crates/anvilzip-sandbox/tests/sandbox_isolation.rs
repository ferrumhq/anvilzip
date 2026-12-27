#![allow(clippy::unwrap_used)]

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::Duration;

use anvilzip_formats::zip::{ZipPackOptions, pack_directory as pack_zip};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{AnvilZipError, ArchiveFormat};
use tempfile::TempDir;

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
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
fn broker_bounds_wait_for_worker_that_lingers_after_reply() {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    let mut config = SandboxConfig::with_worker_binary(worker_bin);
    config.worker_args = vec!["--linger-after-reply".to_owned()];

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || tx.send(Broker::new(config).self_test(None)).unwrap());
    let result = rx
        .recv_timeout(Duration::from_secs(45))
        .expect("broker must not wait forever for a worker that already replied");

    assert!(
        matches!(&result, Err(AnvilZipError::Io(e)) if e.kind() == io::ErrorKind::TimedOut),
        "expected a TimedOut I/O error, got {result:?}"
    );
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
fn broker_worker_parallel_extract_isolates_distinct_dest_roots() {
    let dir = TempDir::new().unwrap();
    let dest_a = dir.path().join("dest_a");
    let dest_b = dir.path().join("dest_b");
    fs::create_dir_all(&dest_a).unwrap();
    fs::create_dir_all(&dest_b).unwrap();
    let secret_a = dest_a.join("secret_a.txt");
    let secret_b = dest_b.join("secret_b.txt");
    fs::write(&secret_a, b"worker-a-only").unwrap();
    fs::write(&secret_b, b"worker-b-only").unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let da = dest_a.clone();
    let sb = secret_b.clone();
    let t1 = thread::spawn(move || {
        b1.wait();
        test_broker().self_test_extract_isolation(&da, &sb).unwrap()
    });

    let b2 = Arc::clone(&barrier);
    let db = dest_b.clone();
    let sa = secret_a.clone();
    let t2 = thread::spawn(move || {
        b2.wait();
        test_broker().self_test_extract_isolation(&db, &sa).unwrap()
    });

    for report in [t1.join().unwrap(), t2.join().unwrap()] {
        assert_eq!(report.allowed_write_succeeded, Some(true), "{report:?}");
        assert_eq!(report.forbidden_read_blocked, Some(true), "{report:?}");
        assert!(report.child_process_blocked, "{report:?}");
        assert!(report.network_socket_blocked, "{report:?}");
    }
}

#[test]
fn broker_worker_parallel_extract_same_and_distinct_dirs() {
    let dir = TempDir::new().unwrap();
    let src_a = dir.path().join("src_a");
    let src_b = dir.path().join("src_b");
    fs::create_dir_all(src_a.join("alpha")).unwrap();
    fs::create_dir_all(src_b.join("beta")).unwrap();
    fs::write(src_a.join("alpha/a.txt"), b"alpha-payload").unwrap();
    fs::write(src_a.join("alpha/blob.bin"), vec![0x11_u8; 32 * 1024]).unwrap();
    fs::write(src_b.join("beta/b.txt"), b"beta-payload").unwrap();
    fs::write(src_b.join("beta/blob.bin"), vec![0x22_u8; 32 * 1024]).unwrap();

    let zip_a = dir.path().join("alpha.zip");
    let zip_b = dir.path().join("beta.zip");
    pack_zip(&src_a, &zip_a, &ZipPackOptions::default()).unwrap();
    pack_zip(&src_b, &zip_b, &ZipPackOptions::default()).unwrap();

    // Two parallel extractions into the same destination directory must not revoke each other's ACL.
    for round in 0..2 {
        let shared_out = dir.path().join(format!("shared_out_{round}"));
        fs::create_dir_all(&shared_out).unwrap();
        let barrier = Arc::new(Barrier::new(2));

        let b1 = Arc::clone(&barrier);
        let za = zip_a.clone();
        let out1 = shared_out.clone();
        let t1 = thread::spawn(move || {
            b1.wait();
            test_broker()
                .extract(
                    &za,
                    ArchiveFormat::Zip,
                    &out1,
                    &ExtractionPolicy::default(),
                    None,
                )
                .unwrap()
        });

        let b2 = Arc::clone(&barrier);
        let zb = zip_b.clone();
        let out2 = shared_out.clone();
        let t2 = thread::spawn(move || {
            b2.wait();
            test_broker()
                .extract(
                    &zb,
                    ArchiveFormat::Zip,
                    &out2,
                    &ExtractionPolicy::default(),
                    None,
                )
                .unwrap()
        });

        assert!(t1.join().unwrap().files_extracted >= 2);
        assert!(t2.join().unwrap().files_extracted >= 2);
        assert_eq!(
            fs::read(shared_out.join("alpha/a.txt")).unwrap(),
            b"alpha-payload"
        );
        assert_eq!(
            fs::read(shared_out.join("beta/b.txt")).unwrap(),
            b"beta-payload"
        );
    }

    // Two parallel extractions into distinct destination directories must both succeed cleanly.
    let out_a = dir.path().join("distinct_a");
    let out_b = dir.path().join("distinct_b");
    let barrier = Arc::new(Barrier::new(2));

    let b1 = Arc::clone(&barrier);
    let za = zip_a.clone();
    let oa = out_a.clone();
    let t1 = thread::spawn(move || {
        b1.wait();
        test_broker()
            .extract(
                &za,
                ArchiveFormat::Zip,
                &oa,
                &ExtractionPolicy::default(),
                None,
            )
            .unwrap()
    });

    let b2 = Arc::clone(&barrier);
    let zb = zip_b.clone();
    let ob = out_b.clone();
    let t2 = thread::spawn(move || {
        b2.wait();
        test_broker()
            .extract(
                &zb,
                ArchiveFormat::Zip,
                &ob,
                &ExtractionPolicy::default(),
                None,
            )
            .unwrap()
    });

    assert!(t1.join().unwrap().files_extracted >= 2);
    assert!(t2.join().unwrap().files_extracted >= 2);
    assert_eq!(
        fs::read(out_a.join("alpha/a.txt")).unwrap(),
        b"alpha-payload"
    );
    assert_eq!(fs::read(out_b.join("beta/b.txt")).unwrap(), b"beta-payload");
    assert!(!out_a.join("beta/b.txt").exists());
    assert!(!out_b.join("alpha/a.txt").exists());
}
