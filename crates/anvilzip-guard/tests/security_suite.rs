use std::io::{Cursor, Read, Write};

use anvilzip_guard::{
    ConflictPolicy, DiskReservePolicy, ExtractionPolicy, GuardContext, QuotaConfig, QuotaReader,
    compute_adaptive_reserve, extract_anvilzip_error, is_dangerous_extension,
};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, QuotaKind, SafeRelativePath,
};
use tempfile::TempDir;

fn file_entry(
    raw_path: &str,
    uncompressed: u64,
    compressed: u64,
) -> anvilzip_types::Result<EntryMetadata> {
    Ok(EntryMetadata {
        path: SafeRelativePath::parse(raw_path)?,
        kind: EntryKind::File,
        uncompressed_size: uncompressed,
        compressed_size: compressed,
        method: CompressionMethod::Deflate,
        modified_unix_secs: None,
        unix_mode: None,
        encrypted: false,
    })
}

#[test]
fn blocks_symlink_and_hardlink_entries_by_default() {
    let dir = TempDir::new().unwrap();
    let mut ctx = GuardContext::new(dir.path(), ExtractionPolicy::default()).unwrap();

    let symlink_entry = EntryMetadata {
        path: SafeRelativePath::parse("links/escape").unwrap(),
        kind: EntryKind::Symlink {
            target: "../../../../etc/passwd".to_owned(),
        },
        uncompressed_size: 0,
        compressed_size: 0,
        method: CompressionMethod::Store,
        modified_unix_secs: None,
        unix_mode: None,
        encrypted: false,
    };
    assert!(matches!(
        ctx.validate_entry(&symlink_entry),
        Err(AnvilZipError::SymlinkBlocked { .. })
    ));

    let hardlink_entry = EntryMetadata {
        path: SafeRelativePath::parse("links/hard").unwrap(),
        kind: EntryKind::Hardlink {
            target: "../secret.key".to_owned(),
        },
        uncompressed_size: 0,
        compressed_size: 0,
        method: CompressionMethod::Store,
        modified_unix_secs: None,
        unix_mode: None,
        encrypted: false,
    };
    assert!(matches!(
        ctx.validate_entry(&hardlink_entry),
        Err(AnvilZipError::HardlinkBlocked { .. })
    ));
}

#[test]
fn enforces_streaming_entry_quota_and_cleans_up_partial_file() {
    let dir = TempDir::new().unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(128),
        max_total_bytes: Some(1024),
        ..ExtractionPolicy::default()
    };
    let mut ctx = GuardContext::new(dir.path(), policy).unwrap();

    // Header lies about size (claims 10 bytes) while actual stream emits 256 bytes.
    let lying_entry = file_entry("bomb/payload.bin", 10, 10).unwrap();
    let mut file = ctx.create_file(&lying_entry).unwrap();
    let target_path = file.path().to_path_buf();

    file.write_all(&[0xAB; 64]).unwrap();
    let err = file.write_all(&[0xCD; 128]).unwrap_err();
    assert!(matches!(
        extract_anvilzip_error(err),
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryBytes,
            limit: 128,
            ..
        }
    ));

    drop(file);
    assert!(
        !target_path.exists(),
        "uncommitted partial file must be removed on drop"
    );
    assert_eq!(ctx.total_bytes_written(), 0);
}

#[test]
fn enforces_total_bytes_and_entry_count_quotas() {
    let dir = TempDir::new().unwrap();
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(512),
        max_total_bytes: Some(200),
        max_entries: Some(2),
        ..ExtractionPolicy::default()
    };
    let mut ctx = GuardContext::new(dir.path(), policy).unwrap();

    let e1 = file_entry("a.txt", 120, 120).unwrap();
    let mut f1 = ctx.create_file(&e1).unwrap();
    f1.write_all(&[b'a'; 120]).unwrap();
    assert_eq!(f1.finish().unwrap(), 120);

    let e2 = file_entry("b.txt", 50, 50).unwrap();
    let mut f2 = ctx.create_file(&e2).unwrap();
    let err = f2.write_all(&[b'b'; 90]).unwrap_err();
    assert!(matches!(
        extract_anvilzip_error(err),
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            ..
        }
    ));
    drop(f2);

    let e3 = file_entry("c.txt", 10, 10).unwrap();
    assert!(matches!(
        ctx.validate_entry(&e3),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryCount,
            limit: 2,
            observed: 3,
        })
    ));
}

#[test]
fn quota_reader_aborts_high_compression_ratio_zip_bomb() {
    let payload = vec![0u8; 64 * 1024];
    let mut reader = QuotaReader::new(
        Cursor::new(payload),
        QuotaConfig {
            max_entry_bytes: Some(1024 * 1024),
            max_total_remaining: Some(1024 * 1024),
            compressed_bytes_hint: Some(32),
            max_compression_ratio: Some(200),
            ratio_check_min_bytes: 4096,
            archive_bytes: None,
            prior_total_bytes: 0,
            global_ratio_min_bytes: 16 * 1024 * 1024,
        },
    );

    let mut out = Vec::new();
    let err = reader.read_to_end(&mut out).unwrap_err();
    assert!(matches!(
        extract_anvilzip_error(err),
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::CompressionRatio,
            limit: 200,
            ..
        }
    ));
}

#[test]
fn detects_dangerous_extensions_case_insensitively() {
    for raw in [
        "setup.EXE",
        "dir/script.ps1",
        "nested/inner.zip",
        "dropper.HTA",
        "archive.tar.zst",
        "addin.XLL",
        "disk.vhdx",
        "app.msix",
        "report.docm",
        "backup.tar.bz2",
        "link.url",
    ] {
        let p = SafeRelativePath::parse(raw).unwrap();
        assert!(is_dangerous_extension(&p), "expected dangerous for {raw}");
    }
    for raw in [
        "readme.md",
        "photo.png",
        "data.json",
        ".gitignore",
        "report.docx",
        "table.xlsx",
        "manual.pdf",
    ] {
        let p = SafeRelativePath::parse(raw).unwrap();
        assert!(!is_dangerous_extension(&p), "expected benign for {raw}");
    }
}

#[cfg(unix)]
#[test]
fn blocks_existing_symlink_escape_in_destination_tree() {
    use std::os::unix::fs::symlink;

    let root = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    symlink(outside.path(), root.path().join("escaped")).unwrap();

    let mut ctx = GuardContext::new(root.path(), ExtractionPolicy::default()).unwrap();
    let entry = file_entry("escaped/pwn.txt", 16, 16).unwrap();
    assert!(matches!(
        ctx.create_file(&entry),
        Err(AnvilZipError::RootEscape { .. })
    ));
    assert!(!outside.path().join("pwn.txt").exists());
}

#[cfg(windows)]
#[test]
fn propagates_motw_recursively_through_nested_archives() {
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

    let dir = TempDir::new().unwrap();
    let outer_archive = dir.path().join("outer.zip");
    std::fs::write(&outer_archive, b"outer archive bytes").unwrap();

    let internet_tag = MotwTag::internet();
    write_motw(&outer_archive, &internet_tag).unwrap();
    assert_eq!(
        read_motw(&outer_archive).unwrap(),
        Some(internet_tag.clone())
    );

    let stage1 = dir.path().join("stage1");
    let mut outer_ctx =
        GuardContext::for_archive(&stage1, &outer_archive, ExtractionPolicy::default()).unwrap();
    let inner_entry = file_entry("nested/inner.zip", 19, 19).unwrap();
    let mut inner_file = outer_ctx.create_file(&inner_entry).unwrap();
    inner_file.write_all(b"inner archive bytes").unwrap();
    let inner_path = inner_file.path().to_path_buf();
    inner_file.finish().unwrap();

    assert_eq!(read_motw(&inner_path).unwrap(), Some(internet_tag.clone()));

    let stage2 = dir.path().join("stage2");
    let mut inner_ctx =
        GuardContext::for_archive(&stage2, &inner_path, ExtractionPolicy::default()).unwrap();
    let exe_entry = file_entry("bin/payload.exe", 4, 4).unwrap();
    let mut exe_file = inner_ctx.create_file(&exe_entry).unwrap();
    exe_file.write_all(b"MZ\x90\x00").unwrap();
    let exe_path = exe_file.path().to_path_buf();
    exe_file.finish().unwrap();

    assert_eq!(read_motw(&exe_path).unwrap(), Some(internet_tag));
}

#[test]
fn conflict_policy_fail_skip_and_overwrite_on_guard_context() {
    let dir = TempDir::new().unwrap();
    let entry = file_entry("docs/note.txt", 16, 16).unwrap();

    // Default policy is Fail: second creation fails and preserves original content.
    let fail_root = dir.path().join("fail");
    let mut fail_ctx = GuardContext::new(&fail_root, ExtractionPolicy::default()).unwrap();
    assert_eq!(fail_ctx.policy().conflict_policy, ConflictPolicy::Fail);
    let mut first = fail_ctx.create_file(&entry).unwrap();
    first.write_all(b"original").unwrap();
    assert_eq!(first.finish().unwrap(), 8);

    assert!(matches!(
        fail_ctx.create_file(&entry),
        Err(AnvilZipError::FileAlreadyExists { .. })
    ));
    assert_eq!(
        std::fs::read(fail_root.join("docs/note.txt")).unwrap(),
        b"original"
    );

    // Skip preserves existing file, returns 0 bytes on finish, never removes it on drop,
    // and still enforces streaming zip-bomb quotas against the sink writer.
    let skip_root = dir.path().join("skip");
    let skip_policy = ExtractionPolicy {
        max_entry_bytes: Some(32),
        max_total_bytes: Some(48),
        conflict_policy: ConflictPolicy::Skip,
        ..ExtractionPolicy::default()
    };
    let mut skip_ctx = GuardContext::new(&skip_root, skip_policy).unwrap();
    let mut initial = skip_ctx.create_file(&entry).unwrap();
    initial.write_all(b"keep-me").unwrap();
    assert_eq!(initial.finish().unwrap(), 7);

    let mut dup = skip_ctx.create_file(&entry).unwrap();
    dup.write_all(b"ignored-duplicate").unwrap();
    assert_eq!(dup.finish().unwrap(), 0);
    assert_eq!(skip_ctx.total_bytes_written(), 7);
    assert_eq!(
        std::fs::read(skip_root.join("docs/note.txt")).unwrap(),
        b"keep-me"
    );

    let bomb_entry = file_entry("docs/note.txt", 10, 10).unwrap();
    let mut skipped_bomb = skip_ctx.create_file(&bomb_entry).unwrap();
    let err = skipped_bomb.write_all(&[b'X'; 40]).unwrap_err();
    assert!(matches!(
        extract_anvilzip_error(err),
        AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes | QuotaKind::EntryBytes,
            ..
        }
    ));
    drop(skipped_bomb);
    assert_eq!(
        std::fs::read(skip_root.join("docs/note.txt")).unwrap(),
        b"keep-me",
        "dropping an uncommitted skipped file must not delete the existing file"
    );

    // Overwrite truncates and replaces existing contents.
    let ow_root = dir.path().join("overwrite");
    let ow_policy = ExtractionPolicy {
        conflict_policy: ConflictPolicy::Overwrite,
        ..ExtractionPolicy::default()
    };
    let mut ow_ctx = GuardContext::new(&ow_root, ow_policy).unwrap();
    let mut f1 = ow_ctx.create_file(&entry).unwrap();
    f1.write_all(b"old-content").unwrap();
    f1.finish().unwrap();

    let mut f2 = ow_ctx.create_file(&entry).unwrap();
    f2.write_all(b"new").unwrap();
    assert_eq!(f2.finish().unwrap(), 3);
    assert_eq!(
        std::fs::read(ow_root.join("docs/note.txt")).unwrap(),
        b"new"
    );
}

#[test]
fn compute_adaptive_reserve_scales_across_volume_sizes() {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * GIB;

    assert_eq!(compute_adaptive_reserve(0), 0);
    // Small volume (512 MiB): capped at 10% instead of 256 MiB floor.
    assert_eq!(compute_adaptive_reserve(512 * MIB), (512 * MIB) / 10);
    // Boundary (2560 MiB = 2.5 GiB): 10% equals 256 MiB floor.
    assert_eq!(compute_adaptive_reserve(2560 * MIB), 256 * MIB);
    // Flash drive (4 GiB): 1% is 40.96 MiB -> clamped up to 256 MiB.
    assert_eq!(compute_adaptive_reserve(4 * GIB), 256 * MIB);
    // SSD (256 GiB): 1% is ~2.56 GiB, inside [256 MiB, 4 GiB].
    assert_eq!(compute_adaptive_reserve(256 * GIB), (256 * GIB) / 100);
    // SSD (1 TiB): 1% is ~10.24 GiB -> clamped down to 4 GiB.
    assert_eq!(compute_adaptive_reserve(TIB), 4 * GIB);
    // HDD (4 TiB): clamped down to 4 GiB.
    assert_eq!(compute_adaptive_reserve(4 * TIB), 4 * GIB);
}

#[test]
fn default_policy_allows_large_entry_headers_without_artificial_ceilings() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let dir = TempDir::new().unwrap();
    let policy = ExtractionPolicy::default();
    assert_eq!(policy.max_entry_bytes, None);
    assert_eq!(policy.max_total_bytes, None);
    assert_eq!(policy.max_entries, Some(1_000_000));
    assert_eq!(policy.max_compression_ratio, Some(200));
    assert_eq!(policy.disk_reserve, DiskReservePolicy::Auto);

    let mut ctx = GuardContext::new(dir.path(), policy).unwrap();
    let large_entry = file_entry("images/disk.iso", 10 * GIB, 8 * GIB).unwrap();
    assert!(ctx.validate_entry(&large_entry).is_ok());

    let huge_entry = file_entry("backups/archive.tar", 80 * GIB, 70 * GIB).unwrap();
    assert!(ctx.validate_entry(&huge_entry).is_ok());

    // Strict preset still rejects oversized headers.
    let mut strict_ctx = GuardContext::new(dir.path(), ExtractionPolicy::strict()).unwrap();
    assert!(matches!(
        strict_ctx.validate_entry(&large_entry),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryBytes,
            limit,
            ..
        }) if limit == 128 * 1024 * 1024
    ));
}

#[test]
fn guard_context_enforces_global_ratio_across_many_small_entries() {
    let dir = TempDir::new().unwrap();
    let mut ctx = GuardContext::new(dir.path(), ExtractionPolicy::default())
        .unwrap()
        .with_archive_size(Some(16 * 1024));

    let chunk = vec![0u8; 512 * 1024];
    let mut hit_ratio = false;
    for i in 0..40 {
        let entry = file_entry(&format!("part_{i:02}.bin"), 512 * 1024, 512).unwrap();
        let mut f = ctx.create_file(&entry).unwrap();
        if let Err(err) = f.write_all(&chunk) {
            assert!(matches!(
                extract_anvilzip_error(err),
                AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::CompressionRatio,
                    limit: 200,
                    ..
                }
            ));
            hit_ratio = true;
            break;
        }
        f.finish().unwrap();
    }
    assert!(
        hit_ratio,
        "expected global ratio limit to trip around 16 MiB"
    );
}

#[test]
fn guard_context_free_space_check_initial_and_periodic() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let dir = TempDir::new().unwrap();
    let available = Arc::new(AtomicU64::new(1024));
    let calls = Arc::new(AtomicUsize::new(0));

    let avail_clone = Arc::clone(&available);
    let calls_clone = Arc::clone(&calls);
    let mut ctx = GuardContext::new(dir.path(), ExtractionPolicy::default())
        .unwrap()
        .with_free_space_check(4096, move || {
            calls_clone.fetch_add(1, Ordering::Relaxed);
            Ok(avail_clone.load(Ordering::Relaxed))
        });

    let entry = file_entry("a.bin", 16, 16).unwrap();
    assert!(matches!(
        ctx.create_file(&entry),
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::DiskSpaceReserve,
            limit: 4096,
            observed: 1024,
        })
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // Periodic check triggers after 16 MiB written when available space drops below reserve.
    let stream_free = Arc::new(AtomicU64::new(100 * 1024 * 1024));
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let probe_free = Arc::clone(&stream_free);
    let probe_counter = Arc::clone(&probe_hits);
    let mut ctx2 = GuardContext::new(&dir.path().join("periodic"), ExtractionPolicy::default())
        .unwrap()
        .with_free_space_check(10 * 1024 * 1024, move || {
            probe_counter.fetch_add(1, Ordering::Relaxed);
            Ok(probe_free.load(Ordering::Relaxed))
        });

    let big_entry = file_entry("stream.bin", 20 * 1024 * 1024, 20 * 1024 * 1024).unwrap();
    let mut file = ctx2.create_file(&big_entry).unwrap();
    let path = file.path().to_path_buf();
    assert_eq!(probe_hits.load(Ordering::Relaxed), 1);

    // Drop available space below reserve before the 16 MiB periodic stride fires.
    stream_free.store(2 * 1024 * 1024, Ordering::Relaxed);
    let block = vec![0x5Au8; 1024 * 1024];
    let mut failed = false;
    for _ in 0..17 {
        if let Err(err) = file.write_all(&block) {
            assert!(matches!(
                extract_anvilzip_error(err),
                AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::DiskSpaceReserve,
                    limit,
                    observed,
                } if limit == 10 * 1024 * 1024 && observed == 2 * 1024 * 1024
            ));
            failed = true;
            break;
        }
    }
    assert!(failed, "expected periodic free-space check to abort write");
    assert_eq!(probe_hits.load(Ordering::Relaxed), 2);
    drop(file);
    assert!(!path.exists());
}

#[test]
fn verified_dir_cache_allows_nested_trees_and_blocks_child_links() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("extract");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let mut ctx = GuardContext::new(&root, ExtractionPolicy::default()).unwrap();

    let dir_entry = EntryMetadata {
        path: SafeRelativePath::parse("a/b/c").unwrap(),
        kind: EntryKind::Directory,
        uncompressed_size: 0,
        compressed_size: 0,
        method: CompressionMethod::Store,
        modified_unix_secs: None,
        unix_mode: None,
        encrypted: false,
    };
    ctx.create_directory(&dir_entry).unwrap();

    for i in 0..5 {
        let entry = file_entry(&format!("a/b/c/file_{i}.txt"), 12, 12).unwrap();
        let mut f = ctx.create_file(&entry).unwrap();
        f.write_all(b"nested-bytes").unwrap();
        assert_eq!(f.finish().unwrap(), 12);
    }

    // Plant a symlink/junction inside the already-cached parent `a/b`.
    let planted_link = root.join("a").join("b").join("escape");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &planted_link).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&planted_link)
            .arg(&outside)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed: {status}");
    }

    let evil_file = file_entry("a/b/escape/pwn.txt", 4, 4).unwrap();
    assert!(matches!(
        ctx.create_file(&evil_file),
        Err(AnvilZipError::RootEscape { .. })
    ));
    assert!(!outside.join("pwn.txt").exists());

    let evil_dir = EntryMetadata {
        path: SafeRelativePath::parse("a/b/escape").unwrap(),
        kind: EntryKind::Directory,
        uncompressed_size: 0,
        compressed_size: 0,
        method: CompressionMethod::Store,
        modified_unix_secs: None,
        unix_mode: None,
        encrypted: false,
    };
    assert!(matches!(
        ctx.create_directory(&evil_dir),
        Err(AnvilZipError::RootEscape { .. })
    ));
}

#[test]
fn parallel_guard_precreates_dirs_enforces_atomic_total_quota_and_reconciles() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = TempDir::new().unwrap();
    let root = dir.path().join("par_out");
    let policy = ExtractionPolicy {
        max_total_bytes: Some(500),
        max_entries: Some(100),
        ..ExtractionPolicy::default()
    };
    let mut ctx = GuardContext::new(&root, policy).unwrap();

    let paths: Vec<SafeRelativePath> = (0..10)
        .map(|i| SafeRelativePath::parse(&format!("a/b{}/f_{i}.bin", i % 3)).unwrap())
        .collect();
    ctx.precreate_parent_dirs(paths.iter()).unwrap();
    for i in 0..3 {
        assert!(root.join(format!("a/b{i}")).is_dir());
    }

    // 10 threads each try to write 100 bytes; limit is 500 bytes -> at most 5 succeed, zero overshoot.
    let successes = AtomicUsize::new(0);
    let quota_hits = AtomicUsize::new(0);
    let res = ctx.with_parallel_session(|session| {
        std::thread::scope(|scope| {
            for p in &paths {
                scope.spawn(|| {
                    let entry = EntryMetadata {
                        path: p.clone(),
                        kind: EntryKind::File,
                        uncompressed_size: 100,
                        compressed_size: 100,
                        method: CompressionMethod::Store,
                        modified_unix_secs: None,
                        unix_mode: None,
                        encrypted: false,
                    };
                    match session.write_ready_file(&entry, &[0x42u8; 100]) {
                        Ok(written) => {
                            assert_eq!(written, 100);
                            successes.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(AnvilZipError::QuotaExceeded {
                            kind: QuotaKind::TotalBytes,
                            ..
                        }) => {
                            quota_hits.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => panic!("unexpected error: {other:?}"),
                    }
                });
            }
        });
        Err::<(), _>(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit: 500,
            observed: 600,
        })
    });
    assert!(matches!(
        res,
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            ..
        })
    ));
    let ok_count = successes.load(Ordering::Relaxed);
    assert_eq!(ok_count, 5);
    assert_eq!(quota_hits.load(Ordering::Relaxed), 5);
    // Counters must be reconciled back into GuardContext even when the session returned Err.
    assert_eq!(ctx.total_bytes_written(), 500);
    assert_eq!(ctx.entries_seen(), 10);
}

#[test]
fn parallel_guard_streaming_large_file_cleans_up_on_drop_and_propagates_motw() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("par_stream");
    #[cfg(windows)]
    let tag = anvilzip_guard::MotwTag::internet();

    let mut ctx = GuardContext::new(&root, ExtractionPolicy::default()).unwrap();
    #[cfg(windows)]
    {
        ctx = ctx.with_motw(Some(tag.clone()));
    }

    let ok_entry = file_entry("deep/ok.exe", 64 * 1024, 32 * 1024).unwrap();
    let abort_entry = file_entry("deep/aborted.bin", 64 * 1024, 32 * 1024).unwrap();
    ctx.precreate_parent_dirs([&ok_entry.path, &abort_entry.path])
        .unwrap();

    ctx.with_parallel_session(|session| {
        let mut f_ok = session.create_file(&ok_entry)?;
        f_ok.write_all(&vec![0xAAu8; 64 * 1024])
            .map_err(extract_anvilzip_error)?;
        assert_eq!(f_ok.finish()?, 64 * 1024);

        let mut f_abort = session.create_file(&abort_entry)?;
        f_abort
            .write_all(&[0xBBu8; 4096])
            .map_err(extract_anvilzip_error)?;
        drop(f_abort);
        Ok(())
    })
    .unwrap();

    assert_eq!(ctx.total_bytes_written(), 64 * 1024);
    assert!(root.join("deep/ok.exe").is_file());
    assert!(!root.join("deep/aborted.bin").exists());
    #[cfg(windows)]
    assert_eq!(
        anvilzip_guard::read_motw(&root.join("deep/ok.exe")).unwrap(),
        Some(tag)
    );
}

#[test]
fn parallel_guard_try_clone_from_enforces_quotas_and_rolls_back_on_fallback() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("clone_out");
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(2048),
        max_total_bytes: Some(3000),
        ..ExtractionPolicy::default()
    };
    let mut ctx = GuardContext::new(&root, policy).unwrap();

    let fallback_entry = file_entry("fallback.bin", 1024, 1024).unwrap();
    let cloned_entry = file_entry("cloned.bin", 1024, 1024).unwrap();
    // Declare a small header size so `create_file` succeeds and `try_clone_from` enforces total quota.
    let over_entry = file_entry("over.bin", 512, 512).unwrap();

    ctx.with_parallel_session(|session| {
        // 1. When clone_fn returns false, reserved total bytes must roll back so fallback write succeeds.
        let mut f1 = session.create_file(&fallback_entry)?;
        assert!(!f1.try_clone_from(1024, |_| false)?);
        f1.write_all(&[0x11u8; 1024])
            .map_err(extract_anvilzip_error)?;
        assert_eq!(f1.finish()?, 1024);

        // 2. When clone_fn returns true, bytes are recorded directly on finish without Write calls.
        let mut f2 = session.create_file(&cloned_entry)?;
        let did_clone = f2.try_clone_from(1024, |raw_file| raw_file.set_len(1024).is_ok())?;
        assert!(did_clone);
        assert_eq!(f2.finish()?, 1024);

        // 3. Exceeding max_total_bytes (2048 + 1024 > 3000) must fail with QuotaExceeded.
        let mut f3 = session.create_file(&over_entry)?;
        let err = f3.try_clone_from(1024, |_| true).unwrap_err();
        assert!(matches!(
            err,
            AnvilZipError::QuotaExceeded {
                kind: QuotaKind::TotalBytes,
                ..
            }
        ));
        Ok(())
    })
    .unwrap();

    assert_eq!(ctx.total_bytes_written(), 2048);
    assert_eq!(
        std::fs::metadata(root.join("fallback.bin")).unwrap().len(),
        1024
    );
    assert_eq!(
        std::fs::metadata(root.join("cloned.bin")).unwrap().len(),
        1024
    );
    assert!(!root.join("over.bin").exists());
}
