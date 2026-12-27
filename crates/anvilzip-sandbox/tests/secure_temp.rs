#![allow(clippy::unwrap_used)]

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anvilzip_sandbox::{SecureTempDir, ViewerWatchOptions};
use anvilzip_types::SafeRelativePath;

fn spawn_fast_exit_child() -> Child {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd.exe");
        c.args(["/C", "exit", "0"]);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = Command::new("/bin/true");

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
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
    let mut file_c = sec_dir.write_file(&name_c, secret_bytes).unwrap();
    let path_c = file_c.path().to_path_buf();
    let fast_opts = ViewerWatchOptions::default().with_handoff_grace(Duration::ZERO);
    let status = file_c
        .watch_and_shred_with_options(spawn_fast_exit_child(), &fast_opts)
        .unwrap();
    assert!(status.success());
    assert!(file_c.is_shredded());
    assert!(!path_c.exists());

    let dir_path = sec_dir.path().to_path_buf();
    drop(sec_dir);
    assert!(!dir_path.exists());
}

#[test]
fn secure_temp_respects_handoff_grace_window() {
    use std::time::Instant;

    let sec_dir = SecureTempDir::new().unwrap();
    let name = SafeRelativePath::parse("grace.txt").unwrap();
    let mut file = sec_dir.write_file(&name, b"handoff-grace-payload").unwrap();
    let path = file.path().to_path_buf();

    let opts = ViewerWatchOptions::default()
        .with_handoff_grace(Duration::from_millis(120))
        .with_poll_interval(Duration::from_millis(15));
    let started = Instant::now();
    let status = file
        .watch_and_shred_with_options(spawn_fast_exit_child(), &opts)
        .unwrap();
    assert!(status.success());
    assert!(file.is_shredded());
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "expected handoff grace wait before shred, elapsed {:?}",
        started.elapsed()
    );
    assert!(!path.exists());
}

#[cfg(windows)]
#[test]
fn secure_temp_waits_for_handoff_and_exclusive_release() {
    use std::fs::File;
    use std::thread;
    use std::time::Instant;

    let sec_dir = SecureTempDir::new().unwrap();
    let secret = b"single-instance-viewer-payload-0123456789";
    let name = SafeRelativePath::parse("handoff.txt").unwrap();
    let mut file = sec_dir.write_file(&name, secret).unwrap();
    let path = file.path().to_path_buf();

    let viewer_path = path.clone();
    let viewer = thread::spawn(move || {
        // Simulate a single-instance host opening the file after the launcher exits.
        thread::sleep(Duration::from_millis(60));
        let open_handle = File::open(&viewer_path).unwrap();
        thread::sleep(Duration::from_millis(220));
        assert_eq!(fs::read(&viewer_path).unwrap(), secret);
        drop(open_handle);
    });

    let opts = ViewerWatchOptions::default()
        .with_handoff_grace(Duration::from_millis(180))
        .with_poll_interval(Duration::from_millis(20));
    let started = Instant::now();
    let status = file
        .watch_and_shred_with_options(spawn_fast_exit_child(), &opts)
        .unwrap();
    viewer.join().unwrap();

    assert!(status.success());
    assert!(file.is_shredded());
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "expected watch to wait until handoff viewer released file, elapsed {:?}",
        started.elapsed()
    );
    assert!(!path.exists());
}

#[cfg(windows)]
#[test]
fn secure_temp_cancel_and_timeout_preserve_locked_file() {
    use std::fs::File;
    use std::io::ErrorKind;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use anvilzip_sandbox::secure_temp::zeroize_and_remove_file;
    use anvilzip_types::AnvilZipError;

    let sec_dir = SecureTempDir::new().unwrap();
    let secret = b"must-not-be-shredded-while-viewer-holds-handle";

    // Explicit max_wait expires without shredding the open file; caller keeps SecureTempFile.
    let mut file_timeout = sec_dir
        .write_file(&SafeRelativePath::parse("timeout.txt").unwrap(), secret)
        .unwrap();
    let path_timeout = file_timeout.path().to_path_buf();
    let lock_timeout = File::open(&path_timeout).unwrap();
    let timeout_opts = ViewerWatchOptions::default()
        .with_handoff_grace(Duration::ZERO)
        .with_poll_interval(Duration::from_millis(15))
        .with_max_wait(Some(Duration::from_millis(60)));
    let err = file_timeout
        .watch_and_shred_with_options(spawn_fast_exit_child(), &timeout_opts)
        .unwrap_err();
    assert!(
        matches!(&err, AnvilZipError::Io(io_err) if io_err.kind() == ErrorKind::TimedOut),
        "expected TimedOut, got {err:?}"
    );
    assert!(!file_timeout.is_shredded());
    // Exclusive share_mode(0) must refuse to overwrite while the viewer handle is still open.
    let share_err = zeroize_and_remove_file(&path_timeout).unwrap_err();
    assert!(
        matches!(&share_err, AnvilZipError::Io(io_err) if io_err.raw_os_error() == Some(32)),
        "expected ERROR_SHARING_VIOLATION (32), got {share_err:?}"
    );
    assert_eq!(fs::read(&path_timeout).unwrap(), secret);
    drop(lock_timeout);
    file_timeout.shred_and_remove().unwrap();
    assert!(!path_timeout.exists());

    // Cooperative cancel aborts waiting without shredding; same SecureTempFile shreds after close.
    let mut file_cancel = sec_dir
        .write_file(&SafeRelativePath::parse("cancel.txt").unwrap(), secret)
        .unwrap();
    let path_cancel = file_cancel.path().to_path_buf();
    let lock_cancel = File::open(&path_cancel).unwrap();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&cancel_flag);
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        trigger.store(true, Ordering::Relaxed);
    });
    let cancel_opts = ViewerWatchOptions::default()
        .with_handoff_grace(Duration::ZERO)
        .with_poll_interval(Duration::from_millis(15))
        .with_cancel(cancel_flag);
    let err = file_cancel
        .watch_and_shred_with_options(spawn_fast_exit_child(), &cancel_opts)
        .unwrap_err();
    canceller.join().unwrap();
    assert!(
        matches!(&err, AnvilZipError::Io(io_err) if io_err.kind() == ErrorKind::Interrupted),
        "expected Interrupted, got {err:?}"
    );
    assert!(!file_cancel.is_shredded());
    assert_eq!(fs::read(&path_cancel).unwrap(), secret);
    drop(lock_cancel);
    file_cancel.shred_and_remove().unwrap();
    assert!(!path_cancel.exists());
}

#[test]
fn secure_temp_dir_survives_drop_until_all_files_shredded() {
    let sec_dir = SecureTempDir::new().unwrap();
    let dir_path = sec_dir.path().to_path_buf();
    let secret = b"sensitive-payload-must-survive-until-file-drop-0123456789";

    let file_a = sec_dir
        .write_file(&SafeRelativePath::parse("nested/a.txt").unwrap(), secret)
        .unwrap();
    let file_b = sec_dir
        .write_file(&SafeRelativePath::parse("b.txt").unwrap(), secret)
        .unwrap();
    let path_a = file_a.path().to_path_buf();
    let path_b = file_b.path().to_path_buf();

    // Simulate a stray file left inside the directory by an external viewer.
    let leftover_path = dir_path.join("viewer_sidecar.tmp");
    fs::write(&leftover_path, secret).unwrap();

    // Dropping SecureTempDir first must keep both the directory and files intact.
    drop(sec_dir);
    assert!(dir_path.exists());
    assert_eq!(fs::read(&path_a).unwrap(), secret);
    assert_eq!(fs::read(&path_b).unwrap(), secret);

    file_a.shred_and_remove().unwrap();
    assert!(!path_a.exists());
    assert!(dir_path.exists());
    assert_eq!(fs::read(&path_b).unwrap(), secret);

    #[cfg(unix)]
    let (open_b, open_leftover) = (
        File::open(&path_b).unwrap(),
        File::open(&leftover_path).unwrap(),
    );

    drop(file_b);
    assert!(!path_b.exists());
    assert!(!leftover_path.exists());
    assert!(!dir_path.exists());

    #[cfg(unix)]
    {
        use std::io::{Read, Seek, SeekFrom};
        for mut reader in [open_b, open_leftover] {
            reader.seek(SeekFrom::Start(0)).unwrap();
            let mut remaining = Vec::new();
            reader.read_to_end(&mut remaining).unwrap();
            assert!(
                remaining.iter().all(|&b| b == 0),
                "expected file to be zeroized before dir removal, got {remaining:?}"
            );
        }
    }
}

#[test]
fn track_existing_file_wraps_extracted_file_and_shreds_on_drop() {
    use std::io::ErrorKind;

    use anvilzip_types::AnvilZipError;

    let sec_dir = SecureTempDir::new().unwrap();
    let dir_path = sec_dir.path().to_path_buf();
    let rel = SafeRelativePath::parse("nested/extracted.txt").unwrap();
    let expected_path = rel.join_onto(&dir_path);

    let missing = sec_dir.track_existing_file(&rel).unwrap_err();
    assert!(
        matches!(&missing, AnvilZipError::Io(err) if err.kind() == ErrorKind::NotFound),
        "expected NotFound for missing file, got {missing:?}"
    );

    fs::create_dir_all(expected_path.parent().unwrap()).unwrap();
    let dir_err = sec_dir
        .track_existing_file(&SafeRelativePath::parse("nested").unwrap())
        .unwrap_err();
    assert!(
        matches!(&dir_err, AnvilZipError::Io(err) if err.kind() == ErrorKind::InvalidInput),
        "expected InvalidInput for directory target, got {dir_err:?}"
    );

    let secret = b"worker-extracted-sensitive-viewer-payload";
    fs::write(&expected_path, secret).unwrap();

    let tracked = sec_dir.track_existing_file(&rel).unwrap();
    assert_eq!(tracked.path(), expected_path.as_path());

    drop(sec_dir);
    assert!(dir_path.exists());
    assert_eq!(fs::read(tracked.path()).unwrap(), secret);

    drop(tracked);
    assert!(!expected_path.exists());
    assert!(!dir_path.exists());
}

#[test]
fn disarm_for_handoff_and_adopt_existing_transfer_cleanup_ownership() {
    use anvilzip_sandbox::SecureTempFile;
    use anvilzip_types::AnvilZipError;

    let sec_dir = SecureTempDir::new().unwrap();
    let secret = b"handed-off-viewer-secret-payload-0123456789";
    let name = SafeRelativePath::parse("nested/handoff.txt").unwrap();
    let file = sec_dir.write_file(&name, secret).unwrap();

    let (handed_file, handed_dir) = file.disarm_for_handoff();
    let dir_path = handed_dir.clone().expect("expected owning temp dir");
    drop(sec_dir);

    assert!(handed_file.exists());
    assert!(dir_path.exists());
    assert_eq!(fs::read(&handed_file).unwrap(), secret);

    let outside_dir = tempfile::TempDir::new().unwrap();
    let outside_file = outside_dir.path().join("escape.txt");
    fs::write(&outside_file, b"outside").unwrap();
    let escape_err =
        SecureTempFile::adopt_existing(outside_file, Some(dir_path.clone())).unwrap_err();
    assert!(
        matches!(escape_err, AnvilZipError::RootEscape { .. }),
        "expected RootEscape for file outside dir_path, got {escape_err:?}"
    );
    assert!(handed_file.exists());
    assert!(dir_path.exists());

    let adopted = SecureTempFile::adopt_existing(handed_file.clone(), handed_dir).unwrap();
    assert_eq!(adopted.path(), handed_file.as_path());
    assert_eq!(adopted.dir_path(), Some(dir_path.as_path()));
    adopted.shred_and_remove().unwrap();

    assert!(!handed_file.exists());
    assert!(!dir_path.exists());
}

#[cfg(windows)]
#[test]
fn wipe_with_retries_outlasts_a_reader_holding_the_file() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;

    let dir = SecureTempDir::new().expect("secure temp dir");
    let root = dir.path().to_path_buf();
    let file = root.join("secret.bin");
    std::fs::write(&file, b"secret").expect("write secret");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&file)
        .expect("hold the file");

    let wipe = std::thread::spawn(move || dir.wipe_with_retries());
    std::thread::sleep(std::time::Duration::from_millis(300));
    drop(holder);
    wipe.join().expect("wipe thread");

    assert!(!file.exists());
    assert!(!root.exists());
}
