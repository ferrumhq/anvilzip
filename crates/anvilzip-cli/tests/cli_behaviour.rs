#![allow(clippy::unwrap_used)]

//! Command names, exit codes and help text.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use tempfile::TempDir;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvilzip-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn text(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

/// A `.zip` holding `docs/a.txt`, `docs/b.txt` and `other.txt`.
fn sample(dir: &TempDir) -> PathBuf {
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs/a.txt"), "alpha").unwrap();
    fs::write(src.join("docs/b.txt"), "beta").unwrap();
    fs::write(src.join("other.txt"), "other").unwrap();
    let archive = dir.path().join("sample.zip");
    let out = run(&["a", text(&archive), text(&src), "-l", "1", "-t", "2", "-q"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    archive
}

#[test]
fn short_aliases_extract_a_folder_entry_and_nothing_else() {
    let dir = TempDir::new().unwrap();
    let archive = sample(&dir);

    let listed = run(&["l", text(&archive)]);
    assert_eq!(listed.status.code(), Some(0));

    let out_dir = dir.path().join("out");
    let out = run(&["x", text(&archive), "docs/", "-o", text(&out_dir), "-q"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out_dir.join("docs/a.txt").is_file());
    assert!(out_dir.join("docs/b.txt").is_file());
    assert!(!out_dir.join("other.txt").exists());

    let missing = run(&["x", text(&archive), "nope", "-o", text(&out_dir)]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("not in the archive"));
}

#[test]
fn add_replaces_an_existing_archive_only_with_y() {
    let dir = TempDir::new().unwrap();
    let archive = sample(&dir);
    let extra = dir.path().join("extra.txt");
    fs::write(&extra, "extra").unwrap();
    let before = fs::read(&archive).unwrap();

    let refused = run(&["add", text(&archive), text(&extra)]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(stderr(&refused).contains("-y"), "{}", stderr(&refused));
    assert_eq!(fs::read(&archive).unwrap(), before);

    let replaced = run(&["add", text(&archive), text(&extra), "-y", "-q"]);
    assert_eq!(replaced.status.code(), Some(0), "{}", stderr(&replaced));
    assert_ne!(fs::read(&archive).unwrap(), before);
}

#[test]
fn test_accepts_a_good_archive_and_rejects_a_damaged_one() {
    let dir = TempDir::new().unwrap();
    let archive = sample(&dir);

    let good = run(&["t", text(&archive)]);
    assert_eq!(good.status.code(), Some(0), "{}", stderr(&good));
    assert!(String::from_utf8_lossy(&good.stdout).starts_with("OK: 3 files"));

    let damaged = dir.path().join("damaged.zip");
    let bytes = fs::read(&archive).unwrap();
    fs::write(&damaged, &bytes[..bytes.len() / 2]).unwrap();
    let bad = run(&["test", text(&damaged)]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        stderr(&bad).trim_end().lines().count(),
        1,
        "{}",
        stderr(&bad)
    );
}

#[test]
fn wrong_arguments_exit_with_2() {
    let dir = TempDir::new().unwrap();
    let archive = sample(&dir);
    let unknown = dir.path().join("out.unknown");

    for args in [
        vec!["add", text(&unknown), text(&archive)],
        vec!["x", text(&archive), "../escape"],
        vec!["x", text(&archive), "--no-motw"],
        vec!["l", text(&archive), "-e"],
        vec!["l", text(&archive), "-e", "-p", "secret"],
        vec!["pack", text(&archive)],
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    }
}

#[test]
fn help_shows_advanced_options_only_in_long_form() {
    let short = run(&["x", "-h"]);
    let long = run(&["x", "--help"]);
    let short = String::from_utf8_lossy(&short.stdout);
    let long = String::from_utf8_lossy(&long.stdout);
    assert!(!short.contains("--max-ratio"), "{short}");
    assert!(
        long.contains("Advanced") && long.contains("--max-ratio"),
        "{long}"
    );

    let root = run(&["--help"]);
    let root = String::from_utf8_lossy(&root.stdout);
    assert!(
        root.contains("Examples:") && root.contains("130  cancelled"),
        "{root}"
    );
    assert!(root.contains("anvilzip-cli add backup.tar.zst"), "{root}");
    assert!(!root.contains("verify-security"), "{root}");
    assert!(!root.contains("--extract-here"), "{root}");
}
