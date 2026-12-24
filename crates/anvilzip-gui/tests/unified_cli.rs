#![allow(clippy::unwrap_used)]

use std::fs;
use std::process::{Command, Output};

use anvilzip_types::EntryMetadata;
use tempfile::TempDir;

fn anvilzip(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvilzip"))
        .args(args)
        .output()
        .unwrap()
}

fn assert_ok(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn version_and_help_succeed_headless() {
    let version = anvilzip(&["--version"]);
    assert_ok(&version, "anvilzip --version");
    let version_stdout = String::from_utf8_lossy(&version.stdout);
    assert!(
        version_stdout.contains("anvilzip"),
        "unexpected --version output: {version_stdout}"
    );

    let help = anvilzip(&["--help"]);
    assert_ok(&help, "anvilzip --help");
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    for expected in [
        "anvilzip",
        "pack",
        "unpack",
        "list",
        "extract-one",
        "verify-security",
        "--open",
        "--extract-here",
        "--extract-to",
        "--add",
    ] {
        assert!(
            help_stdout.contains(expected),
            "missing `{expected}` in --help output:\n{help_stdout}"
        );
    }
}

#[test]
fn unified_binary_pack_list_unpack_roundtrip() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("payload");
    fs::create_dir_all(src.join("nested")).unwrap();
    let expected_bytes = b"AnvilZip unified binary roundtrip test payload\n".repeat(32);
    fs::write(src.join("nested/hello.txt"), &expected_bytes).unwrap();

    let archive = dir.path().join("bundle.zip");
    let archive_s = archive.to_str().unwrap();

    let pack_out = anvilzip(&["pack", archive_s, src.to_str().unwrap(), "--quiet"]);
    assert_ok(&pack_out, "unified pack");
    assert!(archive.is_file());

    let list_out = anvilzip(&["list", archive_s, "--json"]);
    assert_ok(&list_out, "unified list --json");
    let entries: Vec<EntryMetadata> = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.path.as_str() == "nested/hello.txt"),
        "expected nested/hello.txt in {entries:?}"
    );

    let dest = dir.path().join("extracted");
    let unpack_out = anvilzip(&["unpack", archive_s, "-o", dest.to_str().unwrap(), "--quiet"]);
    assert_ok(&unpack_out, "unified unpack");
    assert_eq!(
        fs::read(dest.join("nested/hello.txt")).unwrap(),
        expected_bytes
    );
}

#[test]
fn unknown_and_malformed_flags_fail_without_launching_gui() {
    let unknown = anvilzip(&["--does-not-exist"]);
    assert!(!unknown.status.success());
    let unknown_err = String::from_utf8_lossy(&unknown.stderr);
    assert!(
        unknown_err.contains("--does-not-exist"),
        "expected unknown flag diagnostic, got: {unknown_err}"
    );

    let missing_extract = anvilzip(&["--extract-here"]);
    assert!(!missing_extract.status.success());
    let missing_err = String::from_utf8_lossy(&missing_extract.stderr);
    assert!(
        missing_err.contains("--extract-here"),
        "expected missing path diagnostic, got: {missing_err}"
    );

    let missing_add = anvilzip(&["--add"]);
    assert!(!missing_add.status.success());
}

#[test]
fn verify_security_passes_for_unified_binary() {
    let out = anvilzip(&["verify-security", "--json"]);
    assert_ok(&out, "unified verify-security --json");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["passed"], serde_json::Value::Bool(true));
}
