#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use anvilzip_formats::pack::{PackMethod, PackOptions, ZipEncryption, pack_inputs_to_file};
use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::{AnvilZipError, ArchiveFormat, SafeRelativePath};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse";

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
}

#[allow(clippy::unnecessary_wraps)]
fn secret() -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(PASSWORD.to_owned()))
}

/// Incompressible, so a damaged offset in the archive lands inside this file.
fn noise() -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    (0..600_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn seal(dir: &Path, method: PackMethod, name: &str) -> PathBuf {
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), b"alpha").unwrap();
    fs::write(src.join("z.bin"), noise()).unwrap();
    let opts = PackOptions {
        method,
        threads: Some(2),
        include_root: true,
        password: secret(),
        zip_encryption: ZipEncryption::Aes256,
        comment: None,
    };
    let out = dir.join(name);
    pack_inputs_to_file(&[src], &out, &opts, &AtomicBool::new(false), |_| {}).unwrap();
    out
}

fn assert_no_files(dest: &Path) {
    let leftover: Vec<_> = fs::read_dir(dest)
        .map(|dir| dir.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    assert!(leftover.is_empty(), "{leftover:?}");
}

fn formats() -> [(PackMethod, &'static str, ArchiveFormat); 5] {
    [
        (PackMethod::Tar, "x.tar.age", ArchiveFormat::Tar),
        (
            PackMethod::TarZst { level: None },
            "x.tar.zst.age",
            ArchiveFormat::TarZst,
        ),
        (
            PackMethod::TarGz { level: None },
            "x.tar.gz.age",
            ArchiveFormat::TarGz,
        ),
        (
            PackMethod::TarXz { level: None },
            "x.tar.xz.age",
            ArchiveFormat::TarXz,
        ),
        (
            PackMethod::TarBz2 { level: None },
            "x.tar.bz2.age",
            ArchiveFormat::TarBz2,
        ),
    ]
}

#[test]
fn lists_and_extracts_every_encrypted_tar_format() {
    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    for (method, name, format) in formats() {
        let dir = TempDir::new().unwrap();
        let archive = seal(dir.path(), method, name);

        let (found, entries) = broker.list_auto(&archive, None, secret()).unwrap();
        assert_eq!(found, format, "{name}");
        assert_eq!(entries.len(), 3, "{name}");
        assert!(entries.iter().all(|e| e.encrypted), "{name}");

        let out = dir.path().join("all");
        broker
            .extract(&archive, format, &out, &policy, secret())
            .unwrap();
        assert_eq!(fs::read(out.join("src/z.bin")).unwrap(), noise(), "{name}");

        let one = dir.path().join("one");
        let target = SafeRelativePath::parse("src/a.txt").unwrap();
        broker
            .extract_one(&archive, format, &target, &one, &policy, secret())
            .unwrap();
        assert_eq!(fs::read(one.join("src/a.txt")).unwrap(), b"alpha");
        assert!(!one.join("src/z.bin").exists(), "{name}");
    }
}

#[test]
fn missing_or_wrong_password_is_refused() {
    let dir = TempDir::new().unwrap();
    let archive = seal(dir.path(), PackMethod::Tar, "x.tar.age");
    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    let out = dir.path().join("out");

    assert!(matches!(
        broker.list(&archive, ArchiveFormat::Tar, None),
        Err(AnvilZipError::PasswordRequired)
    ));
    assert!(matches!(
        broker.extract(&archive, ArchiveFormat::Tar, &out, &policy, None),
        Err(AnvilZipError::PasswordRequired)
    ));
    let wrong = Some(Zeroizing::new("wrong".to_owned()));
    assert!(matches!(
        broker.extract(&archive, ArchiveFormat::Tar, &out, &policy, wrong),
        Err(AnvilZipError::InvalidPassword)
    ));
    assert_no_files(&out);
}

#[test]
fn truncated_or_modified_archives_leave_nothing_behind() {
    let broker = test_broker();
    let policy = ExtractionPolicy::default();
    for (method, name, format) in formats() {
        let dir = TempDir::new().unwrap();
        let archive = seal(dir.path(), method, name);
        let good = fs::read(&archive).unwrap();

        fs::write(&archive, &good[..good.len() - 100]).unwrap();
        let listed = broker.list(&archive, format, secret());
        assert!(
            matches!(listed, Err(AnvilZipError::CorruptArchive { .. })),
            "{name}: {listed:?}"
        );
        let out = dir.path().join("truncated");
        assert!(
            broker
                .extract(&archive, format, &out, &policy, secret())
                .is_err()
        );
        assert_no_files(&out);

        let mut modified = good;
        let middle = modified.len() / 2;
        modified[middle] ^= 1;
        fs::write(&archive, &modified).unwrap();
        let out = dir.path().join("modified");
        let extracted = broker.extract(&archive, format, &out, &policy, secret());
        assert!(extracted.is_err(), "{name}");
        assert_no_files(&out);
    }
}

#[test]
fn only_tar_is_opened_from_an_envelope() {
    let dir = TempDir::new().unwrap();
    let archive = dir.path().join("x.tar.age");
    let mut writer = anvilzip_formats::age_envelope::encrypt_writer(Vec::new(), PASSWORD).unwrap();
    std::io::Write::write_all(&mut writer, b"PK\x03\x04 not a tar").unwrap();
    fs::write(&archive, writer.finish().unwrap()).unwrap();

    let listed = test_broker().list_auto(&archive, None, secret());
    assert!(
        matches!(listed, Err(AnvilZipError::UnsupportedFormat(_))),
        "{listed:?}"
    );
}
