#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anvilzip_formats::zip::{
    ZipPackOptions, extract_file as extract_zip_file, pack_directory as pack_zip,
};
use anvilzip_guard::{ConflictPolicy, DiskReservePolicy, ExtractionPolicy};
use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{AnvilZipError, ArchiveFormat, QuotaKind, SafeRelativePath};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod as ZipMethod, ZipWriter};

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
}

fn has_staging_leftover(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".anvilzip-staging-")
    })
}

#[cfg(windows)]
fn read_dacl_ace_count(path: &Path) -> u32 {
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
        GetAclInformation, PSECURITY_DESCRIPTOR,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut dacl, mut sd): (*mut ACL, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
    // SAFETY: `wide` is NUL-terminated; `sd` is freed via `LocalFree` below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    assert_eq!(rc, ERROR_SUCCESS);
    // SAFETY: `ACL_SIZE_INFORMATION` is a POD struct populated by `GetAclInformation`.
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    let size = u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap();
    // SAFETY: `dacl` stays valid until `LocalFree(sd)` below.
    let ok = unsafe { GetAclInformation(dacl, (&raw mut info).cast(), size, AclSizeInformation) };
    // SAFETY: `sd` was allocated by `GetNamedSecurityInfoW`.
    unsafe {
        LocalFree(sd);
    }
    assert_ne!(ok, 0);
    info.AceCount
}

#[test]
fn staging_subdir_worker_cannot_read_existing_files_in_parent_dest_root() {
    let dir = TempDir::new().unwrap();
    let dest_root = dir.path().join("downloads");
    let staging = dest_root.join(".anvilzip-staging-probe");
    fs::create_dir_all(&staging).unwrap();
    let existing_file = dest_root.join("private_existing.txt");
    fs::write(&existing_file, b"must-not-be-readable-from-staging-worker").unwrap();

    let report = test_broker()
        .self_test_extract_isolation(&staging, &existing_file)
        .unwrap();
    assert_eq!(report.allowed_write_succeeded, Some(true), "{report:?}");
    assert_eq!(
        report.forbidden_read_blocked,
        Some(true),
        "worker granted only a staging subdir must not read existing files in parent dest_root: {report:?}"
    );
    assert!(
        !staging.join(".anvilzip-sandbox-probe").exists(),
        "self_test_extract_isolation must clean up its probe file inside container-only grant"
    );
}

#[test]
fn broker_extract_here_into_non_empty_dest_preserves_existing_files_motw_and_cleans_staging() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("shared")).unwrap();
    fs::write(src.join("shared/replace_me.txt"), b"updated-from-archive").unwrap();
    fs::write(src.join("shared/added.txt"), b"fresh-from-archive").unwrap();

    let archive = dir.path().join("payload.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", archive.display());
        fs::write(&ads_path, b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    }

    let dest_root = dir.path().join("downloads");
    fs::create_dir_all(dest_root.join("shared")).unwrap();
    let untouched = dest_root.join("untouched.txt");
    let existing_replace = dest_root.join("shared/replace_me.txt");
    fs::write(&untouched, b"existing-unrelated-user-file").unwrap();
    fs::write(&existing_replace, b"old-file-contents").unwrap();

    #[cfg(windows)]
    let (dest_aces_before, untouched_aces_before) = (
        read_dacl_ace_count(&dest_root),
        read_dacl_ace_count(&untouched),
    );

    let overwrite_policy = ExtractionPolicy {
        conflict_policy: ConflictPolicy::Overwrite,
        ..ExtractionPolicy::default()
    };

    let report = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &dest_root,
            &overwrite_policy,
            None,
        )
        .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read(&untouched).unwrap(),
        b"existing-unrelated-user-file"
    );
    assert_eq!(
        fs::read(&existing_replace).unwrap(),
        b"updated-from-archive"
    );
    assert_eq!(
        fs::read(dest_root.join("shared/added.txt")).unwrap(),
        b"fresh-from-archive"
    );
    assert!(
        !has_staging_leftover(&dest_root),
        "staging directory must be removed after successful extract"
    );

    #[cfg(windows)]
    {
        for dir_p in [&dest_root, &dest_root.join("shared")] {
            assert_eq!(read_dacl_ace_count(dir_p), dest_aces_before);
        }
        for file_p in [
            &untouched,
            &existing_replace,
            &dest_root.join("shared/added.txt"),
        ] {
            assert_eq!(read_dacl_ace_count(file_p), untouched_aces_before);
        }
        assert!(
            anvilzip_guard::read_motw(&existing_replace)
                .unwrap()
                .is_some()
        );
        assert!(
            anvilzip_guard::read_motw(&dest_root.join("shared/added.txt"))
                .unwrap()
                .is_some()
        );
        assert!(anvilzip_guard::read_motw(&untouched).unwrap().is_none());
    }

    // Verify extract_one also overwrites safely through staging with zero leftovers.
    fs::write(&existing_replace, b"reset-before-extract-one").unwrap();
    let target = SafeRelativePath::parse("shared/replace_me.txt").unwrap();
    let written = test_broker()
        .extract_one(
            &archive,
            ArchiveFormat::Zip,
            &target,
            &dest_root,
            &overwrite_policy,
            None,
        )
        .unwrap();
    assert_eq!(written, b"updated-from-archive".len() as u64);
    assert_eq!(
        fs::read(&existing_replace).unwrap(),
        b"updated-from-archive"
    );
    assert!(!has_staging_leftover(&dest_root));
}

#[test]
fn broker_extract_failure_cleans_up_staging_dir_completely() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("bomb_src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("big.bin"), vec![0u8; 512 * 1024]).unwrap();

    let bomb_zip = dir.path().join("bomb.zip");
    pack_zip(&src, &bomb_zip, &ZipPackOptions::default()).unwrap();

    let dest_root = dir.path().join("dest");
    fs::create_dir_all(&dest_root).unwrap();
    let untouched = dest_root.join("keep.txt");
    fs::write(&untouched, b"must-remain-untouched").unwrap();

    let strict_policy = ExtractionPolicy {
        max_total_bytes: Some(4096),
        ..ExtractionPolicy::default()
    };
    let err = test_broker()
        .extract(
            &bomb_zip,
            ArchiveFormat::Zip,
            &dest_root,
            &strict_policy,
            None,
        )
        .unwrap_err();
    assert!(
        !has_staging_leftover(&dest_root),
        "staging directory must be removed after failed extract ({err:?})"
    );
    assert_eq!(fs::read(&untouched).unwrap(), b"must-remain-untouched");
    assert!(!dest_root.join("big.bin").exists());
}

#[test]
fn broker_extract_default_fail_conflict_is_atomic_and_cleans_staging() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("shared")).unwrap();
    fs::write(src.join("aaa_new.txt"), b"must-not-appear").unwrap();
    fs::write(src.join("shared/conflict.txt"), b"incoming").unwrap();
    fs::write(src.join("zzz_new.txt"), b"must-not-appear-either").unwrap();

    let archive = dir.path().join("conflict.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    let dest_root = dir.path().join("dest");
    fs::create_dir_all(dest_root.join("shared")).unwrap();
    let existing = dest_root.join("shared/conflict.txt");
    fs::write(&existing, b"original-untouched").unwrap();

    let err = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &dest_root,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, AnvilZipError::FileAlreadyExists { .. }),
        "expected FileAlreadyExists, got {err:?}"
    );
    assert_eq!(fs::read(&existing).unwrap(), b"original-untouched");
    assert!(!dest_root.join("aaa_new.txt").exists());
    assert!(!dest_root.join("zzz_new.txt").exists());
    assert!(!has_staging_leftover(&dest_root));

    // File-vs-directory conflict also fails atomically under default Fail policy.
    let dir_conflict_dest = dir.path().join("dest_file_vs_dir");
    fs::create_dir_all(&dir_conflict_dest).unwrap();
    fs::write(dir_conflict_dest.join("shared"), b"existing-regular-file").unwrap();
    let err = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &dir_conflict_dest,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, AnvilZipError::FileAlreadyExists { .. }),
        "expected FileAlreadyExists for file/dir clash, got {err:?}"
    );
    assert_eq!(
        fs::read(dir_conflict_dest.join("shared")).unwrap(),
        b"existing-regular-file"
    );
    assert!(!dir_conflict_dest.join("aaa_new.txt").exists());
    assert!(!has_staging_leftover(&dir_conflict_dest));
}

#[test]
fn broker_extract_skip_preserves_existing_and_extracts_new_files() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("shared")).unwrap();
    fs::write(src.join("shared/conflict.txt"), b"incoming").unwrap();
    fs::write(src.join("shared/added.txt"), b"fresh").unwrap();

    let archive = dir.path().join("skip.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    let dest_root = dir.path().join("dest");
    fs::create_dir_all(dest_root.join("shared")).unwrap();
    fs::write(dest_root.join("shared/conflict.txt"), b"keep-existing").unwrap();

    let skip_policy = ExtractionPolicy {
        conflict_policy: ConflictPolicy::Skip,
        ..ExtractionPolicy::default()
    };
    test_broker()
        .extract(&archive, ArchiveFormat::Zip, &dest_root, &skip_policy, None)
        .unwrap();

    assert_eq!(
        fs::read(dest_root.join("shared/conflict.txt")).unwrap(),
        b"keep-existing"
    );
    assert_eq!(
        fs::read(dest_root.join("shared/added.txt")).unwrap(),
        b"fresh"
    );
    assert!(!has_staging_leftover(&dest_root));
}

#[test]
fn broker_extract_duplicate_entry_in_single_zip_respects_conflict_policy() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("duplicate.zip");
    {
        let mut zw = ZipWriter::new(fs::File::create(&archive).unwrap());
        let opts = SimpleFileOptions::default().compression_method(ZipMethod::Stored);
        zw.start_file("dup/file.txt", opts).unwrap();
        zw.write_all(b"first-entry").unwrap();
        // Distinct raw ZIP name that normalizes to the same `SafeRelativePath` ("dup/file.txt").
        zw.start_file("dup/./file.txt", opts).unwrap();
        zw.write_all(b"second-entry-longer").unwrap();
        zw.start_file("other.txt", opts).unwrap();
        zw.write_all(b"other-content").unwrap();
        zw.finish().unwrap();
    }

    // Fail (default): worker rejects duplicate entry and nothing is committed.
    let fail_dest = dir.path().join("fail_dest");
    let err = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &fail_dest,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, AnvilZipError::FileAlreadyExists { .. }),
        "expected FileAlreadyExists for duplicate zip entry, got {err:?}"
    );
    assert!(!fail_dest.join("dup/file.txt").exists());
    assert!(!fail_dest.join("other.txt").exists());
    assert!(!has_staging_leftover(&fail_dest));

    // Skip: first entry wins, duplicate is drained through quota sink without overwriting.
    let skip_dest = dir.path().join("skip_dest");
    let skip_policy = ExtractionPolicy {
        conflict_policy: ConflictPolicy::Skip,
        ..ExtractionPolicy::default()
    };
    test_broker()
        .extract(&archive, ArchiveFormat::Zip, &skip_dest, &skip_policy, None)
        .unwrap();
    assert_eq!(
        fs::read(skip_dest.join("dup/file.txt")).unwrap(),
        b"first-entry"
    );
    assert_eq!(
        fs::read(skip_dest.join("other.txt")).unwrap(),
        b"other-content"
    );
    assert!(!has_staging_leftover(&skip_dest));

    // Overwrite: later entry replaces earlier entry.
    let overwrite_dest = dir.path().join("overwrite_dest");
    let overwrite_policy = ExtractionPolicy {
        conflict_policy: ConflictPolicy::Overwrite,
        ..ExtractionPolicy::default()
    };
    test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &overwrite_dest,
            &overwrite_policy,
            None,
        )
        .unwrap();
    assert_eq!(
        fs::read(overwrite_dest.join("dup/file.txt")).unwrap(),
        b"second-entry-longer"
    );
    assert_eq!(
        fs::read(overwrite_dest.join("other.txt")).unwrap(),
        b"other-content"
    );
    assert!(!has_staging_leftover(&overwrite_dest));
}

#[test]
fn global_ratio_blocks_multi_small_entry_zip_bomb_directly_and_in_sandbox() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("many_small_zeros.zip");
    {
        let mut zw = ZipWriter::new(fs::File::create(&archive).unwrap());
        let opts = SimpleFileOptions::default().compression_method(ZipMethod::Deflated);
        let zeros = vec![0u8; 512 * 1024];
        // 40 entries * 512 KiB = 20 MiB (> 16 MiB global threshold), each < 1 MiB per-entry threshold.
        for i in 0..40 {
            zw.start_file(format!("zero_{i:02}.bin"), opts).unwrap();
            zw.write_all(&zeros).unwrap();
        }
        zw.finish().unwrap();
    }

    // Direct extraction via GuardContext::for_archive.
    let direct_dest = dir.path().join("direct_dest");
    let direct_err =
        extract_zip_file(&archive, &direct_dest, ExtractionPolicy::default()).unwrap_err();
    assert!(
        matches!(
            direct_err,
            AnvilZipError::QuotaExceeded {
                kind: QuotaKind::CompressionRatio,
                limit: 200,
                ..
            }
        ),
        "expected CompressionRatio from direct extract_file, got {direct_err:?}"
    );

    // Sandboxed extraction via Broker -> worker.
    let broker_dest = dir.path().join("broker_dest");
    let broker_err = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &broker_dest,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap_err();
    assert!(
        matches!(
            broker_err,
            AnvilZipError::QuotaExceeded {
                kind: QuotaKind::CompressionRatio,
                limit: 200,
                ..
            }
        ),
        "expected CompressionRatio from broker extract, got {broker_err:?}"
    );
    assert!(!has_staging_leftover(&broker_dest));
}

#[test]
fn broker_enforces_disk_space_reserve_inside_sandbox_and_cleans_staging() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("hello.txt"), b"reserve-check-payload").unwrap();

    let archive = dir.path().join("reserve.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    let dest_root = dir.path().join("dest");
    let impossible_reserve = u64::MAX / 2;
    let policy = ExtractionPolicy {
        disk_reserve: DiskReservePolicy::FixedBytes(impossible_reserve),
        ..ExtractionPolicy::default()
    };

    let err = test_broker()
        .extract(&archive, ArchiveFormat::Zip, &dest_root, &policy, None)
        .unwrap_err();
    match err {
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::DiskSpaceReserve,
            limit,
            observed,
        } => {
            assert_eq!(limit, impossible_reserve);
            assert!(observed > 0, "expected real volume free space > 0");
            assert!(observed < limit);
        }
        other => panic!("expected QuotaExceeded(DiskSpaceReserve), got {other:?}"),
    }
    assert!(!dest_root.join("hello.txt").exists());
    assert!(!has_staging_leftover(&dest_root));
}

#[test]
fn broker_extract_into_new_dir_fast_commits_preserves_motw_and_cleans_parent_on_error() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("nested/deep")).unwrap();
    fs::write(src.join("nested/deep/app.exe"), b"MZ\x90\x00binary").unwrap();
    fs::write(src.join("readme.txt"), b"fast-commit-ok").unwrap();

    let archive = dir.path().join("fresh.zip");
    pack_zip(&src, &archive, &ZipPackOptions::default()).unwrap();

    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", archive.display());
        fs::write(&ads_path, b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    }

    // Target directory does not exist yet -> broker uses sibling StagingDir + O(1) commit_as_new_dir.
    let new_dest = dir.path().join("brand_new_target");
    assert!(!new_dest.exists());

    let report = test_broker()
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &new_dest,
            &ExtractionPolicy::default(),
            None,
        )
        .unwrap();
    assert_eq!(report.files_extracted, 2);
    assert_eq!(
        fs::read(new_dest.join("nested/deep/app.exe")).unwrap(),
        b"MZ\x90\x00binary"
    );
    assert_eq!(
        fs::read(new_dest.join("readme.txt")).unwrap(),
        b"fast-commit-ok"
    );
    assert!(!has_staging_leftover(dir.path()));
    assert!(!has_staging_leftover(&new_dest));

    #[cfg(windows)]
    {
        let baseline_dir = dir.path().join("baseline_dir");
        fs::create_dir(&baseline_dir).unwrap();
        let baseline_file = baseline_dir.join("baseline.txt");
        fs::write(&baseline_file, b"x").unwrap();
        let expected_dir_aces = read_dacl_ace_count(&baseline_dir);
        let expected_file_aces = read_dacl_ace_count(&baseline_file);

        assert_eq!(read_dacl_ace_count(&new_dest), expected_dir_aces);
        assert_eq!(
            read_dacl_ace_count(&new_dest.join("nested")),
            expected_dir_aces
        );
        assert_eq!(
            read_dacl_ace_count(&new_dest.join("nested/deep")),
            expected_dir_aces
        );
        assert_eq!(
            read_dacl_ace_count(&new_dest.join("readme.txt")),
            expected_file_aces
        );
        assert_eq!(
            read_dacl_ace_count(&new_dest.join("nested/deep/app.exe")),
            expected_file_aces
        );
        assert!(
            anvilzip_guard::read_motw(&new_dest.join("nested/deep/app.exe"))
                .unwrap()
                .is_some(),
            "MoTW must be preserved across O(1) fast-commit"
        );
    }

    // Worker failure on a brand-new target must clean up the sibling staging dir and leave no empty target.
    let failed_dest = dir.path().join("should_not_exist");
    let strict = ExtractionPolicy {
        max_total_bytes: Some(4),
        ..ExtractionPolicy::default()
    };
    let err = test_broker()
        .extract(&archive, ArchiveFormat::Zip, &failed_dest, &strict, None)
        .unwrap_err();
    assert!(matches!(err, AnvilZipError::QuotaExceeded { .. }));
    assert!(!failed_dest.exists());
    assert!(!has_staging_leftover(dir.path()));
}

#[cfg(windows)]
#[test]
fn broker_handles_case_colliding_parallel_zip_paths_under_all_conflict_policies() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("case_dups.zip");
    {
        let f = fs::File::create(&archive).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(ZipMethod::Stored);
        // Distinct SafeRelativePaths so parallel ZIP extraction (`ParallelGuard`) handles them;
        // on Windows NTFS they collide on the same directory entry inside container-only AppContainer.
        zw.start_file("dup/File.txt", opts).unwrap();
        zw.write_all(b"v1-initial").unwrap();
        zw.start_file("dup/file.txt", opts).unwrap();
        zw.write_all(b"v2-updated").unwrap();
        zw.finish().unwrap();
    }

    let broker = test_broker();

    let out_fail = dir.path().join("out_fail");
    let err = broker
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &out_fail,
            &ExtractionPolicy {
                conflict_policy: ConflictPolicy::Fail,
                ..ExtractionPolicy::default()
            },
            None,
        )
        .unwrap_err();
    assert!(
        matches!(err, AnvilZipError::FileAlreadyExists { .. }),
        "expected FileAlreadyExists on case-colliding path under Fail, got {err:?}"
    );
    assert!(!out_fail.exists());

    let out_skip = dir.path().join("out_skip");
    broker
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &out_skip,
            &ExtractionPolicy {
                conflict_policy: ConflictPolicy::Skip,
                ..ExtractionPolicy::default()
            },
            None,
        )
        .unwrap();
    let skip_content = fs::read(out_skip.join("dup/file.txt")).unwrap();
    assert!(
        skip_content == b"v1-initial" || skip_content == b"v2-updated",
        "Skip must preserve first-arriving entry cleanly"
    );

    let out_overwrite = dir.path().join("out_overwrite");
    broker
        .extract(
            &archive,
            ArchiveFormat::Zip,
            &out_overwrite,
            &ExtractionPolicy {
                conflict_policy: ConflictPolicy::Overwrite,
                ..ExtractionPolicy::default()
            },
            None,
        )
        .unwrap();
    let overwrite_content = fs::read(out_overwrite.join("dup/file.txt")).unwrap();
    assert!(
        overwrite_content == b"v1-initial" || overwrite_content == b"v2-updated",
        "Overwrite must succeed cleanly via FILE_DELETE_CHILD unlink+recreate"
    );
}

#[test]
fn broker_motw_preserves_archive_mtime_across_fast_and_merge_commit() {
    use std::time::{Duration, UNIX_EPOCH};
    use zip::DateTime;

    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("timed_motw.zip");
    // 2021-06-15 12:34:56 UTC -> 1_623_760_496
    let fixed_dt = DateTime::from_date_and_time(2021, 6, 15, 12, 34, 56).unwrap();
    let expected_unix: u64 = 1_623_760_496;
    {
        let f = fs::File::create(&archive).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default()
            .compression_method(ZipMethod::Stored)
            .last_modified_time(fixed_dt);
        zw.start_file("notes.txt", opts).unwrap();
        zw.write_all(b"timed-note").unwrap();
        zw.start_file("nested/script.ps1", opts).unwrap();
        zw.write_all(b"Write-Host ok\n").unwrap();
        zw.finish().unwrap();
    }

    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", archive.display());
        fs::write(&ads_path, b"[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    }

    let broker = test_broker();
    let policy = ExtractionPolicy::default();

    // 1. Brand-new target (`commit_as_new_dir` -> `verify_clean_staging_tree`).
    let new_dest = dir.path().join("fresh_timed");
    broker
        .extract(&archive, ArchiveFormat::Zip, &new_dest, &policy, None)
        .unwrap();

    // 2. Existing target (`commit_to` -> `move_dir_contents` + `merge_or_create_dir`).
    let existing_dest = dir.path().join("existing_timed");
    fs::create_dir_all(existing_dest.join("nested")).unwrap();
    fs::write(existing_dest.join("keep.txt"), b"keep").unwrap();
    broker
        .extract(&archive, ArchiveFormat::Zip, &existing_dest, &policy, None)
        .unwrap();

    for root in [&new_dest, &existing_dest] {
        for rel in ["notes.txt", "nested/script.ps1"] {
            let file_path = root.join(rel);
            let mtime = fs::metadata(&file_path)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap();
            let diff = mtime.abs_diff(Duration::from_secs(expected_unix));
            // DOS timestamps lack timezone; allow up to 24h for UTC offset while still catching
            // any drift to current wall-clock time (years later).
            assert!(
                diff < Duration::from_hours(24),
                "mtime drifted for {}: got {:?}s vs expected {}s",
                file_path.display(),
                mtime.as_secs(),
                expected_unix
            );
            #[cfg(windows)]
            assert!(
                anvilzip_guard::read_motw(&file_path).unwrap().is_some(),
                "broker MoTW missing on {}",
                file_path.display()
            );
        }
    }
}
