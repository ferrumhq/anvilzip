use std::io::{Cursor, Read, Write};

use anvilzip_guard::{
    ConflictPolicy, ExtractionPolicy, GuardContext, QuotaConfig, QuotaReader,
    extract_anvilzip_error, is_dangerous_extension,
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
        max_entry_bytes: 128,
        max_total_bytes: 1024,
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
        max_entry_bytes: 512,
        max_total_bytes: 200,
        max_entries: 2,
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
            max_entry_bytes: 1024 * 1024,
            max_total_remaining: 1024 * 1024,
            compressed_bytes_hint: Some(32),
            max_compression_ratio: Some(200),
            ratio_check_min_bytes: 4096,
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
    ] {
        let p = SafeRelativePath::parse(raw).unwrap();
        assert!(is_dangerous_extension(&p), "expected dangerous for {raw}");
    }
    for raw in ["readme.md", "photo.png", "data.json", ".gitignore"] {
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
        max_entry_bytes: 32,
        max_total_bytes: 48,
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
