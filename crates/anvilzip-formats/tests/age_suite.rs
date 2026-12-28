#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use anvilzip_formats::age_envelope::{decrypt_reader, encrypt_writer, is_age_stream};
use anvilzip_types::AnvilZipError;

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
