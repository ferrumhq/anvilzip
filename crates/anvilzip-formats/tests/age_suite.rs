#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_formats::age_envelope::{decrypt_reader, encrypt_writer, is_age_stream};
use anvilzip_formats::pack::{PackMethod, PackOptions, ZipEncryption, pack_inputs_to_file};
use anvilzip_formats::{tar_bz2, tar_gz, tar_raw, tar_xz, tar_zst};
use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{AnvilZipError, SafeRelativePath};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse";

fn sealed(plain: &[u8]) -> Vec<u8> {
    let mut writer = encrypt_writer(Vec::new(), PASSWORD).unwrap();
    writer.write_all(plain).unwrap();
    writer.finish().unwrap()
}

fn payload() -> Vec<u8> {
    (0..200_000u32).map(|i| (i % 251) as u8).collect()
}

fn open_error(bytes: Vec<u8>, password: &str) -> AnvilZipError {
    decrypt_reader(Cursor::new(bytes), password)
        .map(drop)
        .expect_err("must not open")
}

#[test]
fn detects_the_header_and_rewinds() {
    let mut age = Cursor::new(sealed(b"data"));
    age.set_position(7);
    assert!(is_age_stream(&mut age).unwrap());
    assert_eq!(age.position(), 0);

    for other in [&b""[..], b"age-encryption.org/v2\n", b"PK\x03\x04"] {
        let mut cursor = Cursor::new(other);
        assert!(!is_age_stream(&mut cursor).unwrap());
        assert_eq!(cursor.position(), 0);
    }
}

#[test]
fn roundtrips_and_seeks() {
    let plain = payload();
    let mut reader = decrypt_reader(Cursor::new(sealed(&plain)), PASSWORD).unwrap();
    assert_eq!(reader.seek(SeekFrom::End(0)).unwrap(), plain.len() as u64);
    reader.seek(SeekFrom::Start(150_000)).unwrap();
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, plain[150_000..]);
}

#[test]
fn wrong_password_is_reported_as_such() {
    let err = open_error(sealed(b"data"), "wrong horse");
    assert!(matches!(err, AnvilZipError::InvalidPassword), "{err:?}");
}

#[test]
fn damaged_header_is_corrupt() {
    let mut bytes = sealed(b"data");
    let mac = bytes.windows(4).position(|w| w == b"--- ").unwrap() + 4;
    bytes[mac] = if bytes[mac] == b'A' { b'B' } else { b'A' };
    let err = open_error(bytes, PASSWORD);
    assert!(
        matches!(err, AnvilZipError::CorruptArchive { .. }),
        "{err:?}"
    );

    let err = open_error(b"age-encryption.org/v1\ngarbage".to_vec(), PASSWORD);
    assert!(
        matches!(err, AnvilZipError::CorruptArchive { .. }),
        "{err:?}"
    );
}

#[test]
fn work_factor_above_the_limit_is_refused_before_deriving() {
    let mut bytes = sealed(b"data");
    let at = bytes.windows(4).position(|w| w == b" 18\n").unwrap() + 1;
    bytes[at..at + 2].copy_from_slice(b"20");
    let err = open_error(bytes, PASSWORD);
    assert!(
        matches!(&err, AnvilZipError::UnsupportedFormat(msg) if msg.contains("work factor 20")),
        "{err:?}"
    );
}

#[test]
fn truncated_stream_cannot_be_measured() {
    let full = sealed(&payload());
    // A cut inside a chunk, and one that drops the final chunk whole.
    let header = full.len() - payload().len() - 4 * 16;
    for len in [full.len() - 1, header + 3 * (65_536 + 16)] {
        let mut reader = decrypt_reader(Cursor::new(full[..len].to_vec()), PASSWORD).unwrap();
        assert!(reader.seek(SeekFrom::End(0)).is_err(), "cut at {len}");
    }
}

#[test]
fn modified_byte_fails_authentication() {
    let mut bytes = sealed(&payload());
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    let mut reader = decrypt_reader(Cursor::new(bytes), PASSWORD).unwrap();
    assert!(reader.read_to_end(&mut Vec::new()).is_err());
}

fn options(method: PackMethod) -> PackOptions {
    PackOptions {
        method,
        threads: Some(2),
        include_root: true,
        password: Some(Zeroizing::new(PASSWORD.to_owned())),
        zip_encryption: ZipEncryption::Aes256,
        comment: None,
    }
}

fn sample_folder(dir: &TempDir) -> PathBuf {
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("a.txt"), b"alpha").unwrap();
    fs::write(src.join("b.bin"), payload()).unwrap();
    src
}

#[test]
fn every_tar_format_packs_into_the_envelope() {
    let dir = TempDir::new().unwrap();
    let inputs = [sample_folder(&dir)];
    let formats = [
        (PackMethod::Tar, "x.tar.age"),
        (PackMethod::TarZst { level: None }, "x.tar.zst.age"),
        (PackMethod::TarGz { level: None }, "x.tar.gz.age"),
        (PackMethod::TarXz { level: None }, "x.tar.xz.age"),
        (PackMethod::TarBz2 { level: None }, "x.tar.bz2.age"),
    ];
    for (method, name) in formats {
        let out = dir.path().join(name);
        let cancel = AtomicBool::new(false);
        pack_inputs_to_file(&inputs, &out, &options(method), &cancel, |_| {}).unwrap();

        let mut file = BufReader::new(File::open(&out).unwrap());
        assert!(is_age_stream(&mut file).unwrap(), "{name}");
        let reader = decrypt_reader(file, PASSWORD).unwrap();
        let entries = match method {
            PackMethod::Tar => tar_raw::list_reader(reader),
            PackMethod::TarZst { .. } => tar_zst::list_reader(reader),
            PackMethod::TarGz { .. } => tar_gz::list_reader(reader),
            PackMethod::TarXz { .. } => tar_xz::list_reader(reader),
            _ => tar_bz2::list_reader(reader),
        }
        .unwrap();
        assert_eq!(entries.len(), 3, "{name}");
    }
}

#[test]
fn selective_extraction_uses_the_index_through_the_envelope() {
    let dir = TempDir::new().unwrap();
    let inputs = [sample_folder(&dir)];
    let out = dir.path().join("x.tar.zst.age");
    let opts = options(PackMethod::TarZst { level: None });
    pack_inputs_to_file(&inputs, &out, &opts, &AtomicBool::new(false), |_| {}).unwrap();

    let dest = dir.path().join("dest");
    let mut guard = GuardContext::new(&dest, ExtractionPolicy::default()).unwrap();
    let reader = decrypt_reader(BufReader::new(File::open(&out).unwrap()), PASSWORD).unwrap();
    let target = SafeRelativePath::parse("src/b.bin").unwrap();
    tar_zst::extract_many_from_reader(reader, &[target], &mut guard).unwrap();

    assert_eq!(fs::read(dest.join("src/b.bin")).unwrap(), payload());
    assert!(!dest.join("src/a.txt").exists());
}

#[test]
fn cancelled_encrypted_pack_leaves_no_file() {
    let dir = TempDir::new().unwrap();
    let inputs = [sample_folder(&dir)];
    let out_dir = dir.path().join("out");
    let cancel = AtomicBool::new(false);
    let opts = options(PackMethod::TarGz { level: None });
    let res = pack_inputs_to_file(
        &inputs,
        &out_dir.join("x.tar.gz.age"),
        &opts,
        &cancel,
        |_| {
            cancel.store(true, Ordering::SeqCst);
        },
    );
    assert!(res.is_err());
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
}
