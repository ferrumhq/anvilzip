#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};

use anvilzip_types::{CompressionMethod, EntryMetadata};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod as ZipMethod, ZipWriter};

fn anvilzip(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anvilzip-cli"))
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

fn seed_sample_dir(root: &Path) {
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(
        root.join("docs/readme.txt"),
        "AnvilZip CLI integration test payload\n".repeat(128),
    )
    .unwrap();
    let mut blob = Vec::with_capacity(16 * 1024);
    let mut state: u64 = 0x517C_C1B7_2722_0A95;
    for _ in 0..(16 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        blob.push((state >> 56) as u8);
    }
    fs::write(root.join("bin/random.bin"), &blob).unwrap();
}

#[test]
fn pack_list_extract_one_and_unpack_roundtrip_all_formats() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("project");
    seed_sample_dir(&src);
    let expected_doc = fs::read(src.join("docs/readme.txt")).unwrap();
    let expected_bin = fs::read(src.join("bin/random.bin")).unwrap();

    for ext in ["zip", "7z", "tar.zst", "tar"] {
        let archive = dir.path().join(format!("sample.{ext}"));
        let archive_s = archive.to_str().unwrap();
        let src_s = src.to_str().unwrap();

        let pack_out = anvilzip(&["pack", archive_s, src_s, "--quiet"]);
        assert_ok(&pack_out, &format!("pack {ext}"));
        assert!(archive.is_file(), "{ext}: output archive missing");

        let list_tbl = anvilzip(&["list", archive_s]);
        assert_ok(&list_tbl, &format!("list table {ext}"));
        let tbl_stdout = String::from_utf8_lossy(&list_tbl.stdout);
        assert!(
            tbl_stdout.contains("docs/readme.txt"),
            "{ext}: {tbl_stdout}"
        );
        assert!(tbl_stdout.contains("bin/random.bin"), "{ext}: {tbl_stdout}");

        let list_json = anvilzip(&["list", archive_s, "--json"]);
        assert_ok(&list_json, &format!("list json {ext}"));
        let entries: Vec<EntryMetadata> = serde_json::from_slice(&list_json.stdout).unwrap();
        assert!(entries.iter().any(|e| e.path.as_str() == "docs/readme.txt"));
        assert!(entries.iter().any(|e| e.path.as_str() == "bin/random.bin"));

        let out_one = dir.path().join(format!("one_{ext}"));
        let ext_one = anvilzip(&[
            "extract-one",
            archive_s,
            "docs/readme.txt",
            "-o",
            out_one.to_str().unwrap(),
            "--quiet",
        ]);
        assert_ok(&ext_one, &format!("extract-one {ext}"));
        assert_eq!(
            fs::read(out_one.join("docs/readme.txt")).unwrap(),
            expected_doc
        );
        assert!(!out_one.join("bin/random.bin").exists());

        let out_all = dir.path().join(format!("all_{ext}"));
        let unpack_out = anvilzip(&[
            "unpack",
            archive_s,
            "-o",
            out_all.to_str().unwrap(),
            "--quiet",
        ]);
        assert_ok(&unpack_out, &format!("unpack {ext}"));
        assert_eq!(
            fs::read(out_all.join("docs/readme.txt")).unwrap(),
            expected_doc
        );
        assert_eq!(
            fs::read(out_all.join("bin/random.bin")).unwrap(),
            expected_bin
        );
    }
}

#[test]
fn pack_flags_include_root_store_zip_zstd_and_validation() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("myroot");
    seed_sample_dir(&src);
    let src_s = src.to_str().unwrap();

    // --include-root preserves top-level folder prefix.
    let inc_zip = dir.path().join("with_root.zip");
    let out = anvilzip(&[
        "pack",
        inc_zip.to_str().unwrap(),
        src_s,
        "--include-root",
        "--quiet",
    ]);
    assert_ok(&out, "pack --include-root");
    let listed: Vec<EntryMetadata> =
        serde_json::from_slice(&anvilzip(&["list", inc_zip.to_str().unwrap(), "--json"]).stdout)
            .unwrap();
    assert!(
        listed
            .iter()
            .any(|e| e.path.as_str() == "myroot/docs/readme.txt")
    );

    // --store forces Store on .zip and .7z.
    for ext in ["zip", "7z"] {
        let store_arc = dir.path().join(format!("stored.{ext}"));
        let res = anvilzip(&[
            "pack",
            store_arc.to_str().unwrap(),
            src_s,
            "--store",
            "--quiet",
        ]);
        assert_ok(&res, &format!("pack --store {ext}"));
        let listed: Vec<EntryMetadata> = serde_json::from_slice(
            &anvilzip(&["list", store_arc.to_str().unwrap(), "--json"]).stdout,
        )
        .unwrap();
        let doc = listed
            .iter()
            .find(|e| e.path.as_str() == "docs/readme.txt")
            .unwrap();
        assert_eq!(doc.method, CompressionMethod::Store, "{ext} --store");
    }

    // --zip-zstd uses method 93 and prints Explorer incompatibility warning on stderr.
    let zstd_zip = dir.path().join("zstd.zip");
    let zstd_out = anvilzip(&[
        "pack",
        zstd_zip.to_str().unwrap(),
        src_s,
        "--zip-zstd",
        "--quiet",
    ]);
    assert_ok(&zstd_out, "pack --zip-zstd");
    let zstd_stderr = String::from_utf8_lossy(&zstd_out.stderr);
    assert!(
        zstd_stderr.contains("zipfldr.dll"),
        "expected Explorer warning on stderr, got: {zstd_stderr}"
    );
    let zstd_entries: Vec<EntryMetadata> =
        serde_json::from_slice(&anvilzip(&["list", zstd_zip.to_str().unwrap(), "--json"]).stdout)
            .unwrap();
    let doc = zstd_entries
        .iter()
        .find(|e| e.path.as_str() == "docs/readme.txt")
        .unwrap();
    assert_eq!(doc.method, CompressionMethod::Zstd);

    // Invalid flag combinations fail cleanly without leaving output files.
    let bad_tzst = dir.path().join("bad.tar.zst");
    let bad_store = anvilzip(&["pack", bad_tzst.to_str().unwrap(), src_s, "--store"]);
    assert!(!bad_store.status.success());
    assert!(!bad_tzst.exists());

    let bad_tar_lvl = dir.path().join("bad_lvl.tar");
    let bad_lvl = anvilzip(&["pack", bad_tar_lvl.to_str().unwrap(), src_s, "--level", "3"]);
    assert!(!bad_lvl.status.success());
    assert!(!bad_tar_lvl.exists());
}

#[test]
fn pack_zip_password_flags() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("note.txt"), b"payload").unwrap();
    let src_s = src.to_str().unwrap();

    let bad_tar_pw = dir.path().join("bad_pw.tar.gz");
    let bad_pw = anvilzip(&["pack", bad_tar_pw.to_str().unwrap(), src_s, "-p", "pw"]);
    assert!(!bad_pw.status.success());
    assert!(!bad_tar_pw.exists());

    let bare_crypto = dir.path().join("bare.zip");
    let no_password = anvilzip(&["pack", bare_crypto.to_str().unwrap(), src_s, "--zip-crypto"]);
    assert!(!no_password.status.success());
    assert!(!bare_crypto.exists());

    for (name, flags, warning) in [
        ("aes.zip", &["-p", "pw"][..], "cannot open AES"),
        (
            "legacy.zip",
            &["-p", "pw", "--zip-crypto"][..],
            "ZipCrypto is weak",
        ),
    ] {
        let zip = dir.path().join(name);
        let mut args = vec!["pack", zip.to_str().unwrap(), src_s];
        args.extend_from_slice(flags);
        let packed = anvilzip(&args);
        assert_ok(&packed, name);
        assert!(String::from_utf8_lossy(&packed.stderr).contains(warning));
        let out = dir.path().join(format!("{name}.out"));
        let zip_s = zip.to_str().unwrap();
        let unpacked = anvilzip(&["unpack", zip_s, "-o", out.to_str().unwrap(), "-p", "pw"]);
        assert_ok(&unpacked, name);
    }
}

#[test]
fn encrypted_7z_password_flow() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("secret_src");
    fs::create_dir_all(src.join("vault")).unwrap();
    fs::write(src.join("vault/note.txt"), b"top-secret-cli-payload").unwrap();
    fs::write(src.join("vault/other.txt"), b"second-secret-entry").unwrap();

    let enc_7z = dir.path().join("vault.7z");
    let enc_7z_s = enc_7z.to_str().unwrap();
    assert_ok(
        &anvilzip(&[
            "pack",
            enc_7z_s,
            src.to_str().unwrap(),
            "-p",
            "cli-secret-7z",
            "--quiet",
        ]),
        "pack encrypted 7z",
    );

    let list_no_pw = anvilzip(&["list", enc_7z_s]);
    assert!(!list_no_pw.status.success());
    let list_no_pw_err = String::from_utf8_lossy(&list_no_pw.stderr);
    assert!(
        list_no_pw_err.contains("requires a password"),
        "expected PasswordRequired hint, got: {list_no_pw_err}"
    );

    let list_bad_pw = anvilzip(&["list", enc_7z_s, "-p", "wrong-pass"]);
    assert!(!list_bad_pw.status.success());
    let list_bad_pw_err = String::from_utf8_lossy(&list_bad_pw.stderr);
    assert!(
        list_bad_pw_err.contains("incorrect password"),
        "expected InvalidPassword hint, got: {list_bad_pw_err}"
    );

    let list_ok_7z = anvilzip(&["list", enc_7z_s, "-p", "cli-secret-7z", "--json"]);
    assert_ok(&list_ok_7z, "list encrypted 7z with password");
    let entries_7z: Vec<EntryMetadata> = serde_json::from_slice(&list_ok_7z.stdout).unwrap();
    assert_eq!(entries_7z.len(), 3);

    let out_7z_one = dir.path().join("out_7z_one");
    assert_ok(
        &anvilzip(&[
            "extract-one",
            enc_7z_s,
            "vault/note.txt",
            "-o",
            out_7z_one.to_str().unwrap(),
            "-p",
            "cli-secret-7z",
            "--quiet",
        ]),
        "extract-one encrypted 7z",
    );
    assert_eq!(
        fs::read(out_7z_one.join("vault/note.txt")).unwrap(),
        b"top-secret-cli-payload"
    );

    let out_7z_all = dir.path().join("out_7z_all");
    assert_ok(
        &anvilzip(&[
            "unpack",
            enc_7z_s,
            "-o",
            out_7z_all.to_str().unwrap(),
            "-p",
            "cli-secret-7z",
            "--quiet",
        ]),
        "unpack encrypted 7z",
    );
    assert_eq!(
        fs::read(out_7z_all.join("vault/other.txt")).unwrap(),
        b"second-secret-entry"
    );
}

#[test]
fn encrypted_zip_password_flow() {
    let dir = TempDir::new().unwrap();
    let enc_zip = dir.path().join("vault.zip");
    let enc_zip_s = enc_zip.to_str().unwrap();
    {
        let mut zw = ZipWriter::new(File::create(&enc_zip).unwrap());
        let opts = SimpleFileOptions::default()
            .compression_method(ZipMethod::Deflated)
            .with_aes_encryption(AesMode::Aes256, "cli-secret-zip");
        zw.start_file("vault/note.txt", opts).unwrap();
        zw.write_all(b"zip-secret-payload").unwrap();
        zw.finish().unwrap();
    }

    let zip_list = anvilzip(&["list", enc_zip_s, "--json"]);
    assert_ok(&zip_list, "list encrypted zip");
    let zip_entries: Vec<EntryMetadata> = serde_json::from_slice(&zip_list.stdout).unwrap();
    assert_eq!(zip_entries.len(), 1);
    assert!(zip_entries[0].encrypted);

    let zip_no_pw = anvilzip(&[
        "unpack",
        enc_zip_s,
        "-o",
        dir.path().join("zip_fail_none").to_str().unwrap(),
    ]);
    assert!(!zip_no_pw.status.success());
    assert!(
        String::from_utf8_lossy(&zip_no_pw.stderr).contains("requires a password"),
        "expected PasswordRequired for zip, got: {}",
        String::from_utf8_lossy(&zip_no_pw.stderr)
    );

    let zip_bad_pw = anvilzip(&[
        "unpack",
        enc_zip_s,
        "-o",
        dir.path().join("zip_fail_bad").to_str().unwrap(),
        "-p",
        "wrong",
    ]);
    assert!(!zip_bad_pw.status.success());
    assert!(
        String::from_utf8_lossy(&zip_bad_pw.stderr).contains("incorrect password"),
        "expected InvalidPassword for zip, got: {}",
        String::from_utf8_lossy(&zip_bad_pw.stderr)
    );

    let zip_ok_one = dir.path().join("zip_ok_one");
    assert_ok(
        &anvilzip(&[
            "extract-one",
            enc_zip_s,
            "vault/note.txt",
            "-o",
            zip_ok_one.to_str().unwrap(),
            "-p",
            "cli-secret-zip",
            "--quiet",
        ]),
        "extract-one encrypted zip",
    );
    assert_eq!(
        fs::read(zip_ok_one.join("vault/note.txt")).unwrap(),
        b"zip-secret-payload"
    );

    let zip_ok_all = dir.path().join("zip_ok_all");
    assert_ok(
        &anvilzip(&[
            "unpack",
            enc_zip_s,
            "-o",
            zip_ok_all.to_str().unwrap(),
            "-p",
            "cli-secret-zip",
            "--quiet",
        ]),
        "unpack encrypted zip",
    );
    assert_eq!(
        fs::read(zip_ok_all.join("vault/note.txt")).unwrap(),
        b"zip-secret-payload"
    );
}

#[test]
fn verify_security_plain_and_json_pass() {
    let plain = anvilzip(&["verify-security"]);
    assert_ok(&plain, "verify-security plain");
    let stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(stdout.contains("Overall: PASS"), "stdout:\n{stdout}");

    let json_out = anvilzip(&["verify-security", "--json"]);
    assert_ok(&json_out, "verify-security --json");
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["passed"], serde_json::Value::Bool(true));
    assert!(parsed["checks"].as_array().is_some_and(|a| !a.is_empty()));
}

#[test]
fn allow_degraded_sandbox_flag_accepted_by_list_unpack_and_extract_one() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    seed_sample_dir(&src);
    let archive = dir.path().join("sample.zip");
    let archive_s = archive.to_str().unwrap();

    assert_ok(
        &anvilzip(&["pack", archive_s, src.to_str().unwrap(), "--quiet"]),
        "pack sample.zip",
    );

    let list_out = anvilzip(&["list", archive_s, "--allow-degraded-sandbox", "--json"]);
    assert_ok(&list_out, "list --allow-degraded-sandbox");
    let entries: Vec<EntryMetadata> = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(entries.iter().any(|e| e.path.as_str() == "docs/readme.txt"));

    let out_one = dir.path().join("out_one");
    assert_ok(
        &anvilzip(&[
            "extract-one",
            archive_s,
            "docs/readme.txt",
            "-o",
            out_one.to_str().unwrap(),
            "--allow-degraded-sandbox",
            "--quiet",
        ]),
        "extract-one --allow-degraded-sandbox",
    );
    assert!(out_one.join("docs/readme.txt").is_file());

    let out_all = dir.path().join("out_all");
    assert_ok(
        &anvilzip(&[
            "unpack",
            archive_s,
            "-o",
            out_all.to_str().unwrap(),
            "--allow-degraded-sandbox",
            "--quiet",
        ]),
        "unpack --allow-degraded-sandbox",
    );
    assert!(out_all.join("bin/random.bin").is_file());
}

fn pack_conflict_fixtures(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let src_v1 = dir.join("src_v1");
    fs::create_dir_all(src_v1.join("sub")).unwrap();
    fs::write(src_v1.join("sub/shared.txt"), b"v1-original").unwrap();
    fs::write(src_v1.join("only_v1.txt"), b"keep-v1").unwrap();

    let src_v2 = dir.join("src_v2");
    fs::create_dir_all(src_v2.join("sub")).unwrap();
    fs::write(src_v2.join("sub/shared.txt"), b"v2-updated").unwrap();
    fs::write(src_v2.join("only_v2.txt"), b"from-v2").unwrap();

    let zip_v1 = dir.join("v1.zip");
    let zip_v2 = dir.join("v2.zip");
    assert_ok(
        &anvilzip(&[
            "pack",
            zip_v1.to_str().unwrap(),
            src_v1.to_str().unwrap(),
            "--quiet",
        ]),
        "pack v1",
    );
    assert_ok(
        &anvilzip(&[
            "pack",
            zip_v2.to_str().unwrap(),
            src_v2.to_str().unwrap(),
            "--quiet",
        ]),
        "pack v2",
    );
    (zip_v1, zip_v2)
}

#[test]
fn unpack_conflict_policy_flags_fail_skip_and_overwrite() {
    let dir = TempDir::new().unwrap();
    let (zip_v1, zip_v2) = pack_conflict_fixtures(dir.path());
    let dest = dir.path().join("dest");
    let dest_s = dest.to_str().unwrap();
    let zip_v2_s = zip_v2.to_str().unwrap();

    assert_ok(
        &anvilzip(&["unpack", zip_v1.to_str().unwrap(), "-o", dest_s, "--quiet"]),
        "initial unpack v1",
    );

    // Default policy (fail) aborts without modifying existing files or committing partial files.
    let fail_out = anvilzip(&["unpack", zip_v2_s, "-o", dest_s, "--quiet"]);
    assert!(!fail_out.status.success());
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        fail_stderr.contains("already exists"),
        "expected FileAlreadyExists message, got: {fail_stderr}"
    );
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v1-original"
    );
    assert!(!dest.join("only_v2.txt").exists());

    // --on-conflict skip preserves existing files and extracts new ones.
    assert_ok(
        &anvilzip(&[
            "unpack",
            zip_v2_s,
            "-o",
            dest_s,
            "--on-conflict",
            "skip",
            "--quiet",
        ]),
        "unpack --on-conflict skip",
    );
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v1-original"
    );
    assert_eq!(fs::read(dest.join("only_v2.txt")).unwrap(), b"from-v2");

    // --overwrite and --on-conflict overwrite replace existing files.
    assert_ok(
        &anvilzip(&["unpack", zip_v2_s, "-o", dest_s, "--overwrite", "--quiet"]),
        "unpack --overwrite",
    );
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v2-updated"
    );

    fs::write(dest.join("sub/shared.txt"), b"custom").unwrap();
    assert_ok(
        &anvilzip(&[
            "unpack",
            zip_v2_s,
            "-o",
            dest_s,
            "--on-conflict",
            "overwrite",
            "--quiet",
        ]),
        "unpack --on-conflict overwrite",
    );
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v2-updated"
    );

    // --overwrite conflicts with --on-conflict.
    let bad_combo = anvilzip(&[
        "unpack",
        zip_v2_s,
        "-o",
        dest_s,
        "--overwrite",
        "--on-conflict",
        "skip",
    ]);
    assert!(!bad_combo.status.success());
}

#[test]
fn extract_one_conflict_policy_flags() {
    let dir = TempDir::new().unwrap();
    let (zip_v1, zip_v2) = pack_conflict_fixtures(dir.path());
    let dest = dir.path().join("dest");
    let dest_s = dest.to_str().unwrap();
    let zip_v2_s = zip_v2.to_str().unwrap();

    assert_ok(
        &anvilzip(&["unpack", zip_v1.to_str().unwrap(), "-o", dest_s, "--quiet"]),
        "initial unpack v1",
    );

    let one_fail = anvilzip(&[
        "extract-one",
        zip_v2_s,
        "sub/shared.txt",
        "-o",
        dest_s,
        "--quiet",
    ]);
    assert!(!one_fail.status.success());
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v1-original"
    );

    assert_ok(
        &anvilzip(&[
            "extract-one",
            zip_v2_s,
            "sub/shared.txt",
            "-o",
            dest_s,
            "--on-conflict",
            "skip",
            "--quiet",
        ]),
        "extract-one --on-conflict skip",
    );
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v1-original"
    );

    assert_ok(
        &anvilzip(&[
            "extract-one",
            zip_v2_s,
            "sub/shared.txt",
            "-o",
            dest_s,
            "--overwrite",
            "--quiet",
        ]),
        "extract-one --overwrite",
    );
    assert_eq!(
        fs::read(dest.join("sub/shared.txt")).unwrap(),
        b"v2-updated"
    );
}

#[test]
fn unpack_strict_and_zero_disable_quota_flags() {
    let dir = TempDir::new().unwrap();
    let ratio_zip = dir.path().join("ratio80x.zip");
    {
        // 2 MiB file: 24 KiB pseudo-random prefix + remaining zeroes -> ~80x ratio.
        // Passes default (200x), rejected by --strict (50x), allowed by --strict --max-ratio 100.
        let mut payload = vec![0u8; 2 * 1024 * 1024];
        let mut state: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
        for byte in payload.iter_mut().take(24 * 1024) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 56) as u8;
        }
        let mut zw = ZipWriter::new(File::create(&ratio_zip).unwrap());
        let opts = SimpleFileOptions::default().compression_method(ZipMethod::Deflated);
        zw.start_file("data.bin", opts).unwrap();
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }
    let ratio_zip_s = ratio_zip.to_str().unwrap();

    let default_out = dir.path().join("default_ok");
    assert_ok(
        &anvilzip(&[
            "unpack",
            ratio_zip_s,
            "-o",
            default_out.to_str().unwrap(),
            "--quiet",
        ]),
        "default unpack allows ~80x ratio",
    );
    assert!(default_out.join("data.bin").is_file());

    let strict_out = dir.path().join("strict_fail");
    let strict_res = anvilzip(&[
        "unpack",
        ratio_zip_s,
        "-o",
        strict_out.to_str().unwrap(),
        "--strict",
        "--quiet",
    ]);
    assert!(!strict_res.status.success());
    let strict_stderr = String::from_utf8_lossy(&strict_res.stderr);
    assert!(
        strict_stderr.contains("CompressionRatio"),
        "expected CompressionRatio under --strict, got: {strict_stderr}"
    );
    assert!(!strict_out.join("data.bin").exists());

    // Explicit flags override --strict, and 0 disables individual limits.
    let override_out = dir.path().join("strict_override");
    assert_ok(
        &anvilzip(&[
            "unpack",
            ratio_zip_s,
            "-o",
            override_out.to_str().unwrap(),
            "--strict",
            "--max-ratio",
            "120",
            "--max-entries",
            "0",
            "--max-entry-mib",
            "0",
            "--max-total-mib",
            "0",
            "--min-free-mib",
            "0",
            "--quiet",
        ]),
        "unpack --strict with explicit overrides and zero-disabled limits",
    );
    assert!(override_out.join("data.bin").is_file());

    // Huge --min-free-mib fails with DiskSpaceReserve.
    let reserve_out = dir.path().join("reserve_fail");
    let reserve_res = anvilzip(&[
        "unpack",
        ratio_zip_s,
        "-o",
        reserve_out.to_str().unwrap(),
        "--min-free-mib",
        "1000000000",
        "--quiet",
    ]);
    assert!(!reserve_res.status.success());
    let reserve_stderr = String::from_utf8_lossy(&reserve_res.stderr);
    assert!(
        reserve_stderr.contains("DiskSpaceReserve"),
        "expected DiskSpaceReserve error, got: {reserve_stderr}"
    );
    assert!(!reserve_out.join("data.bin").exists());
}

fn build_synthetic_pe32_plus(text_payload: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 0x400];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    // COFF header: AMD64, 1 section, 240-byte optional header, EXECUTABLE_IMAGE.
    img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    img[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    img[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());

    // PE32+ optional header.
    img[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
    img[0xD4..0xD8].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    img[0x104..0x108].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Section 1: .text at file offset 0x200, size 0x200.
    img[0x188..0x18D].copy_from_slice(b".text");
    let copy_len = text_payload.len().min(0x200);
    let virtual_size = u32::try_from(copy_len).unwrap();
    img[0x190..0x194].copy_from_slice(&virtual_size.to_le_bytes());
    img[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
    img[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes());
    img[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes());
    img[0x1AC..0x1B0].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    img[0x200..0x200 + copy_len].copy_from_slice(&text_payload[..copy_len]);
    img
}

#[test]
fn auto_detect_handles_extensionless_archive_sfx_exe_and_pe_binary() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("src");
    seed_sample_dir(&src);
    let expected_doc = fs::read(src.join("docs/readme.txt")).unwrap();

    // 1. Extensionless archive (ZIP bytes without any file extension).
    let zip_path = dir.path().join("seed.zip");
    assert_ok(
        &anvilzip(&[
            "pack",
            zip_path.to_str().unwrap(),
            src.to_str().unwrap(),
            "--quiet",
        ]),
        "pack seed.zip",
    );
    let zip_bytes = fs::read(&zip_path).unwrap();
    let no_ext = dir.path().join("archive_without_ext");
    fs::write(&no_ext, &zip_bytes).unwrap();
    let no_ext_s = no_ext.to_str().unwrap();

    let no_ext_list = anvilzip(&["list", no_ext_s, "--json"]);
    assert_ok(&no_ext_list, "list extensionless archive");
    let entries: Vec<EntryMetadata> = serde_json::from_slice(&no_ext_list.stdout).unwrap();
    assert!(entries.iter().any(|e| e.path.as_str() == "docs/readme.txt"));

    let no_ext_one = dir.path().join("no_ext_one");
    assert_ok(
        &anvilzip(&[
            "extract-one",
            no_ext_s,
            "docs/readme.txt",
            "-o",
            no_ext_one.to_str().unwrap(),
            "--quiet",
        ]),
        "extract-one extensionless archive",
    );
    assert_eq!(
        fs::read(no_ext_one.join("docs/readme.txt")).unwrap(),
        expected_doc
    );

    let no_ext_all = dir.path().join("no_ext_all");
    assert_ok(
        &anvilzip(&[
            "unpack",
            no_ext_s,
            "-o",
            no_ext_all.to_str().unwrap(),
            "--quiet",
        ]),
        "unpack extensionless archive",
    );
    assert!(no_ext_all.join("bin/random.bin").is_file());

    // 2. SFX .exe (PE32+ stub followed by a ZIP archive).
    let pe_stub = build_synthetic_pe32_plus(b"synthetic-pe-code-section");
    let sfx_exe = dir.path().join("installer.exe");
    let mut sfx_bytes = pe_stub.clone();
    sfx_bytes.extend_from_slice(&zip_bytes);
    fs::write(&sfx_exe, &sfx_bytes).unwrap();
    let sfx_s = sfx_exe.to_str().unwrap();

    let sfx_list = anvilzip(&["list", sfx_s, "--json"]);
    assert_ok(&sfx_list, "list SFX exe");
    let sfx_entries: Vec<EntryMetadata> = serde_json::from_slice(&sfx_list.stdout).unwrap();
    assert!(
        sfx_entries
            .iter()
            .any(|e| e.path.as_str() == "docs/readme.txt"),
        "expected ZIP entry inside SFX, got: {sfx_entries:?}"
    );

    let sfx_out = dir.path().join("sfx_out");
    assert_ok(
        &anvilzip(&["unpack", sfx_s, "-o", sfx_out.to_str().unwrap(), "--quiet"]),
        "unpack SFX exe",
    );
    assert_eq!(
        fs::read(sfx_out.join("docs/readme.txt")).unwrap(),
        expected_doc
    );

    // 3. Raw PE32+ executable without embedded archive.
    let pe_exe = dir.path().join("plain_tool.exe");
    fs::write(&pe_exe, &pe_stub).unwrap();
    let pe_s = pe_exe.to_str().unwrap();

    let pe_list = anvilzip(&["list", pe_s, "--json"]);
    assert_ok(&pe_list, "list PE binary");
    let pe_entries: Vec<EntryMetadata> = serde_json::from_slice(&pe_list.stdout).unwrap();
    assert!(
        pe_entries.iter().any(|e| e.path.as_str() == ".text"),
        "expected .text PE section, got: {pe_entries:?}"
    );

    let pe_out = dir.path().join("pe_out");
    assert_ok(
        &anvilzip(&["unpack", pe_s, "-o", pe_out.to_str().unwrap(), "--quiet"]),
        "unpack PE binary",
    );
    let extracted_text = fs::read(pe_out.join(".text")).unwrap();
    assert!(extracted_text.starts_with(b"synthetic-pe-code-section"));
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn encode_stored_gzip(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 28);
    // RFC 1952 header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL=0, OS=255.
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF]);
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = u8::from(idx + 1 == chunks.len());
        let len = u16::try_from(chunk.len()).unwrap();
        out.push(is_final);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    let isize_val = u32::try_from(payload.len()).unwrap();
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

#[test]
fn cli_handles_single_stream_gz_renamed_tar_gz_and_bzip2_zip() {
    let dir = TempDir::new().unwrap();

    // 1. Standalone single-stream `.gz` (`dump.sql.gz` -> `dump.sql`).
    let sql = b"SELECT 42 AS answer;\n";
    let sql_gz = dir.path().join("dump.sql.gz");
    fs::write(&sql_gz, encode_stored_gzip(sql)).unwrap();

    let list_sql = anvilzip(&["list", sql_gz.to_str().unwrap(), "--json"]);
    assert_ok(&list_sql, "list dump.sql.gz");
    let sql_entries: Vec<EntryMetadata> = serde_json::from_slice(&list_sql.stdout).unwrap();
    assert_eq!(sql_entries.len(), 1);
    assert_eq!(sql_entries[0].path.as_str(), "dump.sql");

    let out_sql = dir.path().join("out_sql");
    let unpack_sql = anvilzip(&[
        "unpack",
        sql_gz.to_str().unwrap(),
        "-o",
        out_sql.to_str().unwrap(),
        "--quiet",
    ]);
    assert_ok(&unpack_sql, "unpack dump.sql.gz");
    assert_eq!(fs::read(out_sql.join("dump.sql")).unwrap(), sql);

    // 2. Renamed `.tar.gz` -> `archive.gz`: worker must detect TarGz, not single-stream Gz.
    let src = dir.path().join("tar_src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("inside.txt"), b"from renamed tar.gz").unwrap();
    let raw_tar = dir.path().join("raw.tar");
    let pack_tar = anvilzip(&[
        "pack",
        raw_tar.to_str().unwrap(),
        src.to_str().unwrap(),
        "--quiet",
    ]);
    assert_ok(&pack_tar, "pack raw.tar");

    let renamed_gz = dir.path().join("archive.gz");
    fs::write(
        &renamed_gz,
        encode_stored_gzip(&fs::read(&raw_tar).unwrap()),
    )
    .unwrap();

    let list_renamed = anvilzip(&["list", renamed_gz.to_str().unwrap(), "--json"]);
    assert_ok(&list_renamed, "list renamed archive.gz");
    let renamed_entries: Vec<EntryMetadata> = serde_json::from_slice(&list_renamed.stdout).unwrap();
    assert!(
        renamed_entries
            .iter()
            .any(|e| e.path.as_str() == "inside.txt")
    );

    let out_renamed = dir.path().join("out_renamed");
    let unpack_renamed = anvilzip(&[
        "unpack",
        renamed_gz.to_str().unwrap(),
        "-o",
        out_renamed.to_str().unwrap(),
        "--quiet",
    ]);
    assert_ok(&unpack_renamed, "unpack renamed archive.gz");
    assert_eq!(
        fs::read_to_string(out_renamed.join("inside.txt")).unwrap(),
        "from renamed tar.gz"
    );

    // 3. ZIP compressed with BZip2 (method 12) lists CompressionMethod::Bzip2 and unpacks.
    let bz_zip = dir.path().join("bzip2_method.zip");
    {
        let f = File::create(&bz_zip).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(ZipMethod::Bzip2);
        zw.start_file("doc.txt", opts).unwrap();
        zw.write_all(b"zip bzip2 cli test").unwrap();
        zw.finish().unwrap();
    }
    let list_bz = anvilzip(&["list", bz_zip.to_str().unwrap(), "--json"]);
    assert_ok(&list_bz, "list bzip2 zip");
    let bz_entries: Vec<EntryMetadata> = serde_json::from_slice(&list_bz.stdout).unwrap();
    assert_eq!(bz_entries[0].method, CompressionMethod::Bzip2);

    let out_bz = dir.path().join("out_bz_zip");
    let unpack_bz = anvilzip(&[
        "unpack",
        bz_zip.to_str().unwrap(),
        "-o",
        out_bz.to_str().unwrap(),
        "--quiet",
    ]);
    assert_ok(&unpack_bz, "unpack bzip2 zip");
    assert_eq!(
        fs::read_to_string(out_bz.join("doc.txt")).unwrap(),
        "zip bzip2 cli test"
    );
}

#[test]
fn encrypted_tar_password_flow() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("secret_src");
    fs::create_dir_all(src.join("vault")).unwrap();
    fs::write(src.join("vault/note.txt"), b"top-secret-cli-payload").unwrap();
    let src_s = src.to_str().unwrap();

    for name in ["vault.tar.gz.age", "vault.tar.zst.age"] {
        let archive = dir.path().join(name);
        let archive_s = archive.to_str().unwrap();
        assert_ok(
            &anvilzip(&["pack", archive_s, src_s, "-p", "tar-secret", "--quiet"]),
            "pack encrypted tar",
        );

        for (args, expected) in [
            (vec!["list", archive_s], "requires a password"),
            (
                vec!["list", archive_s, "-p", "wrong-pass"],
                "incorrect password",
            ),
        ] {
            let out = anvilzip(&args);
            assert!(!out.status.success(), "{name}");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains(expected), "{name}: {err}");
        }
        let listed = anvilzip(&["list", archive_s, "-p", "tar-secret"]);
        assert_ok(&listed, "list encrypted tar");
        assert!(String::from_utf8_lossy(&listed.stdout).contains("vault/note.txt"));

        let all = dir.path().join(format!("{name}.all"));
        assert_ok(
            &anvilzip(&[
                "unpack",
                archive_s,
                "-o",
                all.to_str().unwrap(),
                "-p",
                "tar-secret",
                "--quiet",
            ]),
            "unpack encrypted tar",
        );
        let one = dir.path().join(format!("{name}.one"));
        assert_ok(
            &anvilzip(&[
                "extract-one",
                archive_s,
                "vault/note.txt",
                "-o",
                one.to_str().unwrap(),
                "-p",
                "tar-secret",
                "--quiet",
            ]),
            "extract-one encrypted tar",
        );
        for out in [all, one] {
            assert_eq!(
                fs::read(out.join("vault/note.txt")).unwrap(),
                b"top-secret-cli-payload"
            );
        }
    }
}

#[test]
fn encrypted_tar_requires_the_age_name() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("note.txt");
    fs::write(&src, b"data").unwrap();
    let src_s = src.to_str().unwrap();

    for (name, password, hint) in [
        ("plain.tar.gz", Some("secret"), "plain.tar.gz.age"),
        ("short.tgz", Some("secret"), "short.tar.gz.age"),
        ("sealed.tar.zst.age", None, "sealed.tar.zst`"),
    ] {
        let archive = dir.path().join(name);
        let mut args = vec!["pack", archive.to_str().unwrap(), src_s];
        if let Some(password) = password {
            args.extend(["-p", password]);
        }
        let out = anvilzip(&args);
        assert!(!out.status.success(), "{name}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(hint), "{name}: {err}");
        assert!(!archive.exists(), "{name}");
    }
}
