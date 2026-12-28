use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_formats::{seven_z, tar_zst, zip};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::CancelHandle;
use anvilzip_types::{AnvilZipError, ArchiveFormat, CompressionMethod};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::{
    PackJobSpec, SevenZMode, ZipEncryption, ZipMode, default_pack_threads, run_pack_job,
    run_pack_job_with_verifier,
};

fn sample_dir() -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("temp dir");
    let src = dir.path().join("project");
    fs::create_dir_all(src.join("sub")).expect("create sub");
    fs::write(src.join("readme.txt"), "hello anvilzip ".repeat(128)).expect("write readme");
    fs::write(
        src.join("sub/data.txt"),
        "compressible payload ".repeat(256),
    )
    .expect("write data");
    (dir, src)
}

fn base_spec(inputs: Vec<PathBuf>, output_path: PathBuf, format: ArchiveFormat) -> PackJobSpec {
    PackJobSpec {
        inputs,
        output_path,
        format,
        zip_mode: ZipMode::Deflate,
        seven_z_mode: SevenZMode::Lzma2,
        compression_level: 6,
        solid_block_mib: 16,
        password: None,
        zip_encryption: ZipEncryption::Aes256,
        comment: None,
        threads: 2,
        include_root: true,
        test_after_creation: false,
        delete_sources_after_creation: false,
    }
}

#[test]
fn packs_zip_store_deflate_and_zstd() {
    let (dir, src) = sample_dir();
    let cancel = CancelHandle::new();
    let flag = Arc::new(AtomicBool::new(false));

    for (name, mode, level, expected_method) in [
        ("store.zip", ZipMode::Store, 0, CompressionMethod::Store),
        (
            "deflate.zip",
            ZipMode::Deflate,
            6,
            CompressionMethod::Deflate,
        ),
        ("zstd.zip", ZipMode::Zstd, 3, CompressionMethod::Zstd),
    ] {
        let out = dir.path().join(name);
        let mut spec = base_spec(vec![src.clone()], out.clone(), ArchiveFormat::Zip);
        spec.zip_mode = mode;
        spec.compression_level = level;

        let outcome = run_pack_job(&spec, &cancel, &flag, |_| {}).expect("pack zip");
        assert!(outcome.entries_packed >= 2);
        assert!(outcome.archive_bytes > 0);
        assert!(!outcome.tested);

        let entries = zip::list_file(&out).expect("list zip");
        let readme = entries
            .iter()
            .find(|e| e.path.as_str() == "project/readme.txt")
            .expect("readme entry");
        assert_eq!(readme.method, expected_method);

        let dest = dir.path().join(format!("out-{name}"));
        fs::create_dir_all(&dest).expect("dest");
        zip::extract_file(&out, &dest, ExtractionPolicy::default()).expect("extract zip");
        assert_eq!(
            fs::read(dest.join("project/readme.txt")).expect("read"),
            fs::read(src.join("readme.txt")).expect("orig")
        );
    }
}

#[test]
fn packs_encrypted_7z_lzma2() {
    let (dir, src) = sample_dir();
    let out = dir.path().join("secret.7z");
    let cancel = CancelHandle::new();
    let flag = Arc::new(AtomicBool::new(false));

    let mut spec = base_spec(vec![src.clone()], out.clone(), ArchiveFormat::SevenZ);
    spec.seven_z_mode = SevenZMode::Lzma2;
    spec.compression_level = 5;
    spec.password = Some(Zeroizing::new("hunter2!".to_owned()));

    let outcome = run_pack_job(&spec, &cancel, &flag, |_| {}).expect("pack 7z");
    assert!(outcome.entries_packed >= 2);

    let dest = dir.path().join("extract-7z");
    fs::create_dir_all(&dest).expect("dest");
    let err = seven_z::extract_file(&out, &dest, ExtractionPolicy::default())
        .expect_err("encrypted 7z must reject missing password");
    assert!(matches!(err, AnvilZipError::PasswordRequired));

    seven_z::extract_file_with_password(&out, Some("hunter2!"), &dest, ExtractionPolicy::default())
        .expect("extract encrypted 7z");
    assert_eq!(
        fs::read(dest.join("project/sub/data.txt")).expect("read"),
        fs::read(src.join("sub/data.txt")).expect("orig")
    );
}

#[test]
fn packs_tar_zst_single_pass() {
    let (dir, src) = sample_dir();
    let out = dir.path().join("bundle.tar.zst");
    let cancel = CancelHandle::new();
    let flag = Arc::new(AtomicBool::new(false));

    let mut spec = base_spec(vec![src.clone()], out.clone(), ArchiveFormat::TarZst);
    spec.compression_level = 3;

    let outcome = run_pack_job(&spec, &cancel, &flag, |_| {}).expect("pack tar.zst");
    assert!(outcome.entries_packed >= 2);
    assert!(outcome.archive_bytes > 0);

    let dest = dir.path().join("extract-tzst");
    fs::create_dir_all(&dest).expect("dest");
    tar_zst::extract_file(&out, &dest, ExtractionPolicy::default()).expect("extract tar.zst");
    assert_eq!(
        fs::read(dest.join("project/readme.txt")).expect("read"),
        fs::read(src.join("readme.txt")).expect("orig")
    );
}

#[test]
fn cancellation_leaves_no_partial_archive() {
    let (dir, src) = sample_dir();
    let out = dir.path().join("cancelled.zip");
    let cancel = CancelHandle::new();
    let flag = Arc::new(AtomicBool::new(true));

    let spec = base_spec(vec![src], out.clone(), ArchiveFormat::Zip);
    let err = run_pack_job(&spec, &cancel, &flag, |_| {}).expect_err("must cancel");
    assert!(matches!(err, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::Interrupted));
    assert!(!out.exists(), "cancelled pack must not persist output file");

    // Also test mid-write cancellation triggered inside CancelProgressWriter.
    let mid_out = dir.path().join("mid-cancel.zip");
    let mid_src = dir.path().join("big.bin");
    fs::write(&mid_src, vec![b'A'; 512 * 1024]).expect("write big file");
    let mid_flag = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&mid_flag);
    let mut mid_spec = base_spec(vec![mid_src], mid_out.clone(), ArchiveFormat::Zip);
    mid_spec.zip_mode = ZipMode::Store;

    let err = run_pack_job(&mid_spec, &cancel, &mid_flag, |_| {
        trigger.store(true, Ordering::SeqCst);
    })
    .expect_err("must cancel mid-write");
    assert!(matches!(err, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::Interrupted));
    assert!(
        !mid_out.exists(),
        "mid-write cancelled pack must not persist output file"
    );
}

#[test]
fn test_after_creation_verifies_archive_and_marks_outcome() {
    let (dir, src) = sample_dir();
    let out = dir.path().join("verified.zip");
    let flag = Arc::new(AtomicBool::new(false));

    let mut spec = base_spec(vec![src.clone()], out.clone(), ArchiveFormat::Zip);
    spec.test_after_creation = true;

    let mut verified_path = None;
    let outcome = run_pack_job_with_verifier(
        &spec,
        &flag,
        |_| {},
        |path, format, password, _expected_bytes, _total_files, _progress| {
            verified_path = Some((path.to_path_buf(), format, password));
            let verify_dir = TempDir::new()?;
            zip::extract_file(path, verify_dir.path(), ExtractionPolicy::default())?;
            Ok(())
        },
    )
    .expect("pack and verify");

    assert!(outcome.tested);
    assert_eq!(verified_path, Some((out, ArchiveFormat::Zip, None)));
}

#[test]
fn test_after_creation_receives_the_tar_password() {
    let (dir, src) = sample_dir();
    let out = dir.path().join("sealed.tar.gz.age");
    let flag = Arc::new(AtomicBool::new(false));

    let mut spec = base_spec(vec![src], out.clone(), ArchiveFormat::TarGz);
    spec.password = Some(Zeroizing::new("hunter2!".to_owned()));
    spec.test_after_creation = true;

    let mut verified_password = None;
    run_pack_job_with_verifier(
        &spec,
        &flag,
        |_| {},
        |_path, _format, password, _expected_bytes, _total_files, _progress| {
            verified_password = password;
            Ok(())
        },
    )
    .expect("pack encrypted tar");

    assert_eq!(
        verified_password,
        Some(Zeroizing::new("hunter2!".to_owned()))
    );
    let written = fs::read(out).expect("read archive");
    assert!(written.starts_with(b"age-encryption.org/v1\n"));
}

#[test]
fn default_pack_threads_reserves_one_thread_for_gui() {
    let expected =
        std::thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(1).clamp(1, 64));
    assert_eq!(default_pack_threads(), expected);
}
