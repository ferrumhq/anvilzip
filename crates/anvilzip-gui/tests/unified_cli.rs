#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{ArchiveFormat, EntryMetadata};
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
        "--open <PATH>...",
        "--extract-here",
        "--extract-to-subdir",
        "--extract-each",
        "--extract-to",
        "--add",
        "--quick-zip",
        "--test",
        "--args-file",
        "--setup-integration",
        "--apply-integration",
        "--remove-integration",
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

    for flag in [
        "--open",
        "--extract-each",
        "--quick-zip",
        "--test",
        "--args-file",
    ] {
        let out = anvilzip(&[flag]);
        assert!(
            !out.status.success(),
            "expected `{flag}` without paths to fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(flag),
            "expected `{flag}` in stderr, got: {stderr}"
        );
    }

    let extra_args_file = anvilzip(&["--args-file", "first.bin", "second.bin"]);
    assert!(!extra_args_file.status.success());

    let dir = TempDir::new().unwrap();
    let missing_file = dir.path().join("does-not-exist.args");
    let missing_out = anvilzip(&["--args-file", missing_file.to_str().unwrap()]);
    assert!(!missing_out.status.success());

    let precious = dir.path().join("not-an-args-file.txt");
    fs::write(&precious, b"important user payload").unwrap();
    let bad_header = anvilzip(&["--args-file", precious.to_str().unwrap()]);
    assert!(!bad_header.status.success());
    let bad_header_err = String::from_utf8_lossy(&bad_header.stderr);
    assert!(
        bad_header_err.contains("invalid args file header"),
        "expected header error, got: {bad_header_err}"
    );
    assert!(
        precious.is_file(),
        "file without ANVILZIP-ARGS-V1 header must not be deleted"
    );
    assert_eq!(fs::read(&precious).unwrap(), b"important user payload");

    for flag in ["--setup-integration", "--remove-integration"] {
        let out = anvilzip(&[flag, "extra"]);
        assert!(!out.status.success(), "expected `{flag} extra` to fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(flag),
            "expected `{flag}` in stderr, got: {stderr}"
        );

        let disallowed = dir.path().join("disallowed_integration.args");
        let mut payload = b"ANVILZIP-ARGS-V1\0".to_vec();
        payload.extend_from_slice(flag.as_bytes());
        payload.push(0);
        fs::write(&disallowed, payload).unwrap();
        let disallowed_out = anvilzip(&["--args-file", disallowed.to_str().unwrap()]);
        assert!(
            !disallowed_out.status.success(),
            "expected `{flag}` inside --args-file to fail"
        );
        let disallowed_err = String::from_utf8_lossy(&disallowed_out.stderr);
        assert!(
            disallowed_err.contains("disallowed action"),
            "expected disallowed action error for `{flag}`, got: {disallowed_err}"
        );
        assert!(
            !disallowed.exists(),
            "consumed args file with valid magic header should be unlinked"
        );
    }

    let disallowed = dir.path().join("disallowed.args");
    let mut payload = b"ANVILZIP-ARGS-V1\0".to_vec();
    payload.extend_from_slice(b"--internal-sandbox-worker\0");
    fs::write(&disallowed, payload).unwrap();
    let disallowed_out = anvilzip(&["--args-file", disallowed.to_str().unwrap()]);
    assert!(!disallowed_out.status.success());
    assert!(
        !disallowed.exists(),
        "consumed args file with valid magic header should be unlinked"
    );
}

#[test]
fn open_flag_requires_paths_in_cli_and_args_file() {
    let cli_out = anvilzip(&["--open"]);
    assert!(!cli_out.status.success());
    let cli_err = String::from_utf8_lossy(&cli_out.stderr);
    assert!(
        cli_err.contains("--open"),
        "expected `--open` error in stderr, got: {cli_err}"
    );

    let dir = TempDir::new().unwrap();
    let empty_open_args = dir.path().join("empty_open.args");
    let mut payload = b"ANVILZIP-ARGS-V1\0".to_vec();
    payload.extend_from_slice(b"--open\0");
    fs::write(&empty_open_args, payload).unwrap();

    let args_out = anvilzip(&["--args-file", empty_open_args.to_str().unwrap()]);
    assert!(!args_out.status.success());
    let args_err = String::from_utf8_lossy(&args_out.stderr);
    assert!(
        args_err.contains("--open"),
        "expected `--open` error for empty args-file, got: {args_err}"
    );
    assert!(!empty_open_args.exists());
}

#[test]
fn apply_integration_validates_flags_without_touching_registry() {
    for (args, expected_snippet) in [
        (&["--apply-integration"][..], "--apply-integration"),
        (
            &["--apply-integration", "--defaults", "--desktop-shortcut"][..],
            "--defaults",
        ),
        (
            &["--apply-integration", "--formats", "unknown_fmt"][..],
            "unknown_fmt",
        ),
        (
            &["--apply-integration", "--context-menu", "bad_item"][..],
            "bad_item",
        ),
        (&["--apply-integration", "--formats"][..], "--formats"),
        (
            &["--apply-integration", "--unknown-opt"][..],
            "--unknown-opt",
        ),
    ] {
        let out = anvilzip(args);
        assert!(
            !out.status.success(),
            "expected `{args:?}` to fail without touching registry"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_snippet),
            "expected `{expected_snippet}` in stderr for `{args:?}`, got: {stderr}"
        );
    }

    let dir = TempDir::new().unwrap();
    let args_file = dir.path().join("disallowed_apply.args");
    let mut payload = b"ANVILZIP-ARGS-V1\0".to_vec();
    payload.extend_from_slice(b"--apply-integration\0--defaults\0");
    fs::write(&args_file, payload).unwrap();
    let out = anvilzip(&["--args-file", args_file.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("disallowed action"),
        "expected disallowed action for --apply-integration in args-file, got: {stderr}"
    );
    assert!(
        !args_file.exists(),
        "consumed args file with valid magic header should be unlinked"
    );
}

#[test]
fn empty_22_byte_zip_eocd_lists_cleanly_as_zip() {
    let dir = TempDir::new().unwrap();
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&[0x50, 0x4B, 0x05, 0x06]);

    let empty_zip = dir.path().join("New AnvilZip Archive.zip");
    fs::write(&empty_zip, eocd).unwrap();

    let list_out = anvilzip(&["list", empty_zip.to_str().unwrap(), "--json"]);
    assert_ok(&list_out, "unified list --json empty 22-byte zip");
    let entries: Vec<EntryMetadata> = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(entries.is_empty(), "expected 0 entries, got {entries:?}");

    let broker = Broker::new(SandboxConfig::with_worker_binary(PathBuf::from(env!(
        "CARGO_BIN_EXE_anvilzip"
    ))));
    let (format, listed) = broker.list_auto(&empty_zip, None, None).unwrap();
    assert_eq!(format, ArchiveFormat::Zip);
    assert!(listed.is_empty(), "expected 0 entries, got {listed:?}");
}

#[test]
fn verify_security_passes_for_unified_binary() {
    let out = anvilzip(&["verify-security", "--json"]);
    assert_ok(&out, "unified verify-security --json");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["passed"], serde_json::Value::Bool(true));
}

fn synthetic_pe32_plus() -> Vec<u8> {
    let mut img = vec![0u8; 0x400];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    img[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    img[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    img[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    img[0xD4..0xD8].copy_from_slice(&0x200u32.to_le_bytes());
    img[0x104..0x108].copy_from_slice(&16u32.to_le_bytes());
    img[0x188..0x18D].copy_from_slice(b".text");
    img[0x190..0x194].copy_from_slice(&16u32.to_le_bytes());
    img[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
    img[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes());
    img[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes());
    img[0x1AC..0x1B0].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    img[0x200..0x210].copy_from_slice(b"unified-pe-bytes");
    img
}

#[test]
fn unified_binary_auto_detects_extensionless_sfx_and_pe() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("hello.txt"), b"auto-detect-unified").unwrap();

    let zip_path = dir.path().join("seed.zip");
    assert_ok(
        &anvilzip(&[
            "pack",
            zip_path.to_str().unwrap(),
            src.to_str().unwrap(),
            "--quiet",
        ]),
        "unified pack seed.zip",
    );
    let zip_bytes = fs::read(&zip_path).unwrap();

    // Extensionless archive
    let no_ext = dir.path().join("no_ext_bundle");
    fs::write(&no_ext, &zip_bytes).unwrap();
    let list_no_ext = anvilzip(&["list", no_ext.to_str().unwrap(), "--json"]);
    assert_ok(&list_no_ext, "unified list extensionless");
    let entries: Vec<EntryMetadata> = serde_json::from_slice(&list_no_ext.stdout).unwrap();
    assert!(entries.iter().any(|e| e.path.as_str() == "hello.txt"));

    // SFX .exe
    let pe_stub = synthetic_pe32_plus();
    let sfx = dir.path().join("setup.exe");
    let mut sfx_bytes = pe_stub.clone();
    sfx_bytes.extend_from_slice(&zip_bytes);
    fs::write(&sfx, &sfx_bytes).unwrap();
    let sfx_out = dir.path().join("sfx_extracted");
    assert_ok(
        &anvilzip(&[
            "unpack",
            sfx.to_str().unwrap(),
            "-o",
            sfx_out.to_str().unwrap(),
            "--quiet",
        ]),
        "unified unpack SFX exe",
    );
    assert_eq!(
        fs::read(sfx_out.join("hello.txt")).unwrap(),
        b"auto-detect-unified"
    );

    // Raw PE binary
    let pe = dir.path().join("app.exe");
    fs::write(&pe, &pe_stub).unwrap();
    let pe_list = anvilzip(&["list", pe.to_str().unwrap(), "--json"]);
    assert_ok(&pe_list, "unified list PE exe");
    let pe_entries: Vec<EntryMetadata> = serde_json::from_slice(&pe_list.stdout).unwrap();
    assert!(pe_entries.iter().any(|e| e.path.as_str() == ".text"));
}
