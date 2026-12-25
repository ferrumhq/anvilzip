#![cfg(feature = "rar")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;

use anvilzip_formats::rar;
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, PathValidationError, QuotaKind, SafeRelativePath,
};
use tempfile::TempDir;

#[path = "common/rar5.rs"]
mod rar5;

use rar5::Rar5Builder;

#[test]
fn rar_list_extract_and_extract_one_roundtrip() {
    let mut builder = Rar5Builder::new();
    builder.add_dir("docs");
    builder.add_file_with_mtime("docs/hello.txt", b"hello rar5\n", Some(1_700_000_000));
    builder.add_file("bin/payload.bin", &[0xAB_u8; 2048]);
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("sample.rar");
    fs::write(&archive_path, &bytes).unwrap();

    let entries = rar::list_file(&archive_path).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].path.as_str(), "docs");
    assert_eq!(entries[0].kind, EntryKind::Directory);
    assert_eq!(entries[1].path.as_str(), "docs/hello.txt");
    assert_eq!(entries[1].kind, EntryKind::File);
    assert_eq!(entries[1].method, CompressionMethod::Store);
    assert_eq!(entries[1].uncompressed_size, 11);
    assert_eq!(entries[1].modified_unix_secs, Some(1_700_000_000));
    assert_eq!(entries[1].unix_mode, Some(0o100_644));

    let out_full = dir.path().join("out_full");
    let report = rar::extract_file(&archive_path, &out_full, ExtractionPolicy::default()).unwrap();
    assert_eq!(report.dirs_created, 1);
    assert_eq!(report.files_extracted, 2);
    assert_eq!(report.bytes_written, 11 + 2048);
    assert_eq!(
        fs::read(out_full.join("docs/hello.txt")).unwrap(),
        b"hello rar5\n"
    );
    assert_eq!(
        fs::read(out_full.join("bin/payload.bin")).unwrap(),
        vec![0xAB_u8; 2048]
    );

    let out_one = dir.path().join("out_one");
    let target = SafeRelativePath::parse("docs/hello.txt").unwrap();
    let written = rar::extract_one_from_file(
        &archive_path,
        &target,
        &out_one,
        ExtractionPolicy::default(),
    )
    .unwrap();
    assert_eq!(written, 11);
    assert_eq!(
        fs::read(out_one.join("docs/hello.txt")).unwrap(),
        b"hello rar5\n"
    );
    assert!(!out_one.join("bin/payload.bin").exists());

    let missing = SafeRelativePath::parse("docs/missing.txt").unwrap();
    let err = rar::extract_one_from_reader(
        Cursor::new(bytes),
        &missing,
        &mut GuardContext::new(&out_one, ExtractionPolicy::default()).unwrap(),
    )
    .unwrap_err();
    assert!(matches!(err, AnvilZipError::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound));
}

#[test]
fn rar_blocks_path_traversal() {
    let mut builder = Rar5Builder::new();
    builder.add_file("../escape.txt", b"evil");
    let bytes = builder.finish();

    let list_err = rar::list_reader(Cursor::new(bytes.clone())).unwrap_err();
    assert!(matches!(
        list_err,
        AnvilZipError::InvalidPath(PathValidationError::ParentTraversal)
    ));

    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    let mut guard = GuardContext::new(&out, ExtractionPolicy::default()).unwrap();
    let extract_err = rar::extract_reader(Cursor::new(bytes), &mut guard).unwrap_err();
    assert!(matches!(
        extract_err,
        AnvilZipError::InvalidPath(PathValidationError::ParentTraversal)
    ));
    assert!(!dir.path().join("escape.txt").exists());
}

#[test]
fn rar_blocks_symlink_and_hardlink() {
    let dir = TempDir::new().unwrap();

    let mut sym_builder = Rar5Builder::new();
    sym_builder.add_symlink("link.txt", "/etc/passwd");
    let sym_bytes = sym_builder.finish();
    let out_sym = dir.path().join("out_sym");
    let mut guard = GuardContext::new(&out_sym, ExtractionPolicy::default()).unwrap();
    let sym_err = rar::extract_reader(Cursor::new(sym_bytes), &mut guard).unwrap_err();
    assert!(
        matches!(sym_err, AnvilZipError::SymlinkBlocked { .. }),
        "expected SymlinkBlocked, got {sym_err:?}"
    );
    assert!(!out_sym.join("link.txt").exists());

    let mut hard_builder = Rar5Builder::new();
    hard_builder.add_file("real.txt", b"real");
    hard_builder.add_hardlink("hard.txt", "real.txt");
    let hard_bytes = hard_builder.finish();
    let out_hard = dir.path().join("out_hard");
    let mut guard = GuardContext::new(&out_hard, ExtractionPolicy::default()).unwrap();
    let hard_err = rar::extract_reader(Cursor::new(hard_bytes), &mut guard).unwrap_err();
    assert!(
        matches!(hard_err, AnvilZipError::HardlinkBlocked { .. }),
        "expected HardlinkBlocked, got {hard_err:?}"
    );
    assert!(!out_hard.join("hard.txt").exists());
}

#[test]
fn rar_enforces_guard_quotas_and_cleans_partial_file() {
    let mut builder = Rar5Builder::new();
    builder.add_file("large.bin", &vec![0x42_u8; 64 * 1024]);
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out_quota");
    let policy = ExtractionPolicy {
        max_entry_bytes: Some(4096),
        max_total_bytes: Some(4096),
        ..ExtractionPolicy::default()
    };
    let mut guard = GuardContext::new(&out, policy).unwrap();
    let err = rar::extract_reader(Cursor::new(bytes), &mut guard).unwrap_err();
    assert!(
        matches!(
            err,
            AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes | QuotaKind::TotalBytes,
                ..
            }
        ),
        "expected QuotaExceeded, got {err:?}"
    );
    assert!(!out.join("large.bin").exists());
}

#[cfg(windows)]
#[test]
fn rar_propagates_windows_motw() {
    use anvilzip_guard::{MotwTag, read_motw, write_motw};

    let mut builder = Rar5Builder::new();
    builder.add_file("payload.exe", b"MZ-rar-test");
    builder.add_file("notes.txt", b"untrusted rar notes");
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let archive_path = dir.path().join("downloaded.rar");
    fs::write(&archive_path, &bytes).unwrap();
    write_motw(&archive_path, &MotwTag::internet()).unwrap();

    let out = dir.path().join("out_motw");
    rar::extract_file(&archive_path, &out, ExtractionPolicy::default()).unwrap();

    let exe_tag = read_motw(&out.join("payload.exe")).unwrap();
    let txt_tag = read_motw(&out.join("notes.txt")).unwrap();
    assert!(
        exe_tag
            .as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3"))
    );
    assert!(
        txt_tag
            .as_ref()
            .is_some_and(|t| t.as_str().contains("ZoneId=3"))
    );
}

#[test]
fn pipelined_rar_extracts_multi_dir_restores_mtime_and_honors_conflict_policy() {
    use std::time::UNIX_EPOCH;

    use anvilzip_guard::ConflictPolicy;

    let target_mtime: u32 = 1_700_000_000;
    let mut builder = Rar5Builder::new();
    let mut expected = Vec::new();
    for i in 0..32usize {
        let name = format!("g{}/s{}/file_{i:02}.txt", i % 8, (i / 8) % 2);
        let body = format!("pipelined-rar-payload-{i:02}\n")
            .repeat(64)
            .into_bytes();
        builder.add_file_with_mtime(&name, &body, Some(target_mtime));
        expected.push((name, body));
    }
    let large_body = vec![0x5Au8; 2 * 1024 * 1024 + 4096];
    builder.add_file_with_mtime("big/over_threshold.bin", &large_body, Some(target_mtime));
    let bytes = builder.finish();

    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    let mut guard = GuardContext::new(&out, ExtractionPolicy::default()).unwrap();
    let report = rar::extract_reader(Cursor::new(bytes), &mut guard).unwrap();
    assert_eq!(report.files_extracted, expected.len() as u64 + 1);
    for (name, body) in &expected {
        let p = out.join(name);
        assert_eq!(fs::read(&p).unwrap(), *body);
        let mtime = fs::metadata(&p)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(mtime, u64::from(target_mtime));
    }
    assert_eq!(
        fs::read(out.join("big/over_threshold.bin")).unwrap(),
        large_body
    );

    // Duplicate path ordering across ConflictPolicy::Fail / Skip / Overwrite via flush_barrier.
    let mut dup = Rar5Builder::new();
    dup.add_file("a/keep.txt", b"ok");
    dup.add_file("dup/same.txt", b"v1");
    dup.add_file("dup/same.txt", b"v2");
    let dup_bytes = dup.finish();

    let mut fail_guard = GuardContext::new(
        &dir.path().join("dup_fail"),
        ExtractionPolicy {
            conflict_policy: ConflictPolicy::Fail,
            ..ExtractionPolicy::default()
        },
    )
    .unwrap();
    assert!(matches!(
        rar::extract_reader(Cursor::new(dup_bytes.clone()), &mut fail_guard),
        Err(AnvilZipError::FileAlreadyExists { .. })
    ));

    let skip_dir = dir.path().join("dup_skip");
    let mut skip_guard = GuardContext::new(
        &skip_dir,
        ExtractionPolicy {
            conflict_policy: ConflictPolicy::Skip,
            ..ExtractionPolicy::default()
        },
    )
    .unwrap();
    rar::extract_reader(Cursor::new(dup_bytes.clone()), &mut skip_guard).unwrap();
    assert_eq!(fs::read(skip_dir.join("dup/same.txt")).unwrap(), b"v1");

    let ow_dir = dir.path().join("dup_ow");
    let mut ow_guard = GuardContext::new(
        &ow_dir,
        ExtractionPolicy {
            conflict_policy: ConflictPolicy::Overwrite,
            ..ExtractionPolicy::default()
        },
    )
    .unwrap();
    rar::extract_reader(Cursor::new(dup_bytes), &mut ow_guard).unwrap();
    assert_eq!(fs::read(ow_dir.join("dup/same.txt")).unwrap(), b"v2");
}
