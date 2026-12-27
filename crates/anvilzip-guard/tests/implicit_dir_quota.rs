#![allow(clippy::unwrap_used, clippy::panic)]

use std::fmt::Debug;

use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, QuotaKind, SafeRelativePath,
};
use tempfile::TempDir;

const DEEP_FILE: &str = "a/b/c/d/e.txt";
const DEEP_DIR: &str = "a/b/c/d/e";

fn entry(raw_path: &str, kind: EntryKind) -> EntryMetadata {
    EntryMetadata {
        path: SafeRelativePath::parse(raw_path).unwrap(),
        kind,
        uncompressed_size: 0,
        compressed_size: 0,
        method: CompressionMethod::Store,
        modified_unix_secs: None,
        unix_mode: None,
        encrypted: false,
    }
}

fn file(raw_path: &str) -> EntryMetadata {
    entry(raw_path, EntryKind::File)
}

fn dir(raw_path: &str) -> EntryMetadata {
    entry(raw_path, EntryKind::Directory)
}

fn guard(max_entries: u64) -> (TempDir, GuardContext) {
    let dest = TempDir::new().unwrap();
    let policy = ExtractionPolicy {
        max_entries: Some(max_entries),
        ..ExtractionPolicy::default()
    };
    let ctx = GuardContext::new(dest.path(), policy).unwrap();
    (dest, ctx)
}

fn assert_entry_quota<T: Debug>(result: anvilzip_types::Result<T>, limit: u64, observed: u64) {
    match result {
        Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryCount,
            limit: actual_limit,
            observed: actual_observed,
        }) => assert_eq!((actual_limit, actual_observed), (limit, observed)),
        other => panic!("expected entry-count quota error, got {other:?}"),
    }
}

fn write_file(ctx: &mut GuardContext, raw_path: &str) {
    ctx.create_file(&file(raw_path)).unwrap().finish().unwrap();
}

#[test]
fn sequential_create_file_charges_implicit_parents() {
    let (dest, mut ctx) = guard(4);
    assert_entry_quota(ctx.create_file(&file(DEEP_FILE)).map(|_| ()), 4, 5);
    assert!(!dest.path().join(DEEP_FILE).exists());
}

#[test]
fn sequential_create_directory_charges_implicit_parents() {
    let (dest, mut ctx) = guard(4);
    assert_entry_quota(ctx.create_directory(&dir(DEEP_DIR)), 4, 5);
    assert!(!dest.path().join(DEEP_DIR).exists());
}

#[test]
fn precreate_charges_implicit_parents() {
    let (dest, mut ctx) = guard(4);
    let path = SafeRelativePath::parse("a/b/c/d/e/f.txt").unwrap();
    assert_entry_quota(ctx.precreate_parent_dirs([&path]), 4, 5);
    assert!(!dest.path().join(path.as_str()).exists());
}

#[test]
fn parallel_write_ready_file_charges_implicit_parents() {
    let (dest, mut ctx) = guard(4);
    let result =
        ctx.with_parallel_session(|session| session.write_ready_file(&file(DEEP_FILE), b""));
    assert_entry_quota(result, 4, 5);
    assert!(!dest.path().join(DEEP_FILE).exists());
}

#[test]
fn parallel_create_file_charges_implicit_parents() {
    let (dest, mut ctx) = guard(4);
    let result =
        ctx.with_parallel_session(|session| session.create_file(&file(DEEP_FILE)).map(|_| ()));
    assert_entry_quota(result, 4, 5);
    assert!(!dest.path().join(DEEP_FILE).exists());
}

#[test]
fn parallel_create_directory_charges_implicit_parents() {
    let (dest, mut ctx) = guard(4);
    let result = ctx.with_parallel_session(|session| session.create_directory(&dir(DEEP_DIR)));
    assert_entry_quota(result, 4, 5);
    assert!(!dest.path().join(DEEP_DIR).exists());
}

#[test]
fn precreated_dirs_count_inside_later_parallel_session() {
    let (dest, mut ctx) = guard(2);
    let path = SafeRelativePath::parse("x/y/f").unwrap();
    ctx.precreate_parent_dirs([&path]).unwrap();

    let result = ctx.with_parallel_session(|session| session.write_ready_file(&file("z"), b""));
    assert_entry_quota(result, 2, 3);
    assert!(!dest.path().join("z").exists());
}

#[test]
fn session_dirs_count_in_later_sequential_calls() {
    let (dest, mut ctx) = guard(3);
    ctx.with_parallel_session(|session| session.write_ready_file(&file("x/y/f"), b""))
        .unwrap();

    assert_entry_quota(ctx.create_file(&file("z")).map(|_| ()), 3, 4);
    assert!(!dest.path().join("z").exists());
}

#[test]
fn session_dirs_survive_a_failed_session() {
    let (_dest, mut ctx) = guard(3);
    let failed: anvilzip_types::Result<()> = ctx.with_parallel_session(|session| {
        session.write_ready_file(&file("x/y/f"), b"")?;
        Err(AnvilZipError::Io(std::io::Error::other("abort session")))
    });
    assert!(matches!(failed, Err(AnvilZipError::Io(_))));

    assert_entry_quota(ctx.create_file(&file("z")).map(|_| ()), 3, 4);
}

#[test]
fn explicit_directory_after_precreate_is_not_counted_twice() {
    let (_dest, mut ctx) = guard(3);
    let paths = ["d/1", "d/2"].map(|p| SafeRelativePath::parse(p).unwrap());
    ctx.precreate_parent_dirs(&paths).unwrap();
    ctx.create_directory(&dir("d")).unwrap();
    write_file(&mut ctx, "d/1");
    write_file(&mut ctx, "d/2");
}

#[test]
fn explicit_directory_before_precreate_fits_the_limit() {
    let (_dest, mut ctx) = guard(3);
    ctx.create_directory(&dir("d")).unwrap();
    let paths = ["d/1", "d/2"].map(|p| SafeRelativePath::parse(p).unwrap());
    ctx.precreate_parent_dirs(&paths).unwrap();
    write_file(&mut ctx, "d/1");
    write_file(&mut ctx, "d/2");
}

#[test]
fn explicit_directory_after_files_is_not_counted_twice() {
    let (_dest, mut ctx) = guard(3);
    write_file(&mut ctx, "d/1");
    write_file(&mut ctx, "d/2");
    ctx.create_directory(&dir("d")).unwrap();
}

#[test]
fn parallel_explicit_directory_after_file_is_not_counted_twice() {
    let (_dest, mut ctx) = guard(3);
    ctx.with_parallel_session(|session| {
        session.write_ready_file(&file("d/1"), b"")?;
        session.create_directory(&dir("d"))?;
        session.write_ready_file(&file("d/2"), b"")
    })
    .unwrap();
}

#[test]
fn existing_destination_tree_is_not_charged() {
    let (dest, mut ctx) = guard(1);
    std::fs::create_dir_all(dest.path().join("a/b/c")).unwrap();
    write_file(&mut ctx, "a/b/c/f.txt");
    assert!(dest.path().join("a/b/c/f.txt").is_file());
}
