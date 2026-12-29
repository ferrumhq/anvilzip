#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use anvilzip_sandbox::{AudioPreview, Broker, SandboxConfig};
use anvilzip_types::{AnvilZipError, Result};
use image::{ImageFormat, Rgba, RgbaImage};
use tempfile::TempDir;

fn read(dir: &TempDir, name: &str, bytes: &[u8]) -> Result<AudioPreview> {
    let path = dir.path().join(name);
    fs::write(&path, bytes).unwrap();
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin)).read_audio_preview(&path, 1024, None)
}

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = Cursor::new(Vec::new());
    RgbaImage::from_pixel(width, height, Rgba([10, 20, 30, 255]))
        .write_to(&mut bytes, ImageFormat::Png)
        .unwrap();
    bytes.into_inner()
}

/// A FLAC stream made of an empty `STREAMINFO` block followed by `blocks`.
fn flac(blocks: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut all = vec![(0u8, vec![0u8; 34])];
    all.extend_from_slice(blocks);
    let mut out = b"fLaC".to_vec();
    for (index, (kind, body)) in all.iter().enumerate() {
        let last = if index + 1 == all.len() { 0x80 } else { 0 };
        out.push(kind | last);
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        out.extend_from_slice(body);
    }
    out
}

fn vorbis_comments(items: &[&str]) -> (u8, Vec<u8>) {
    let mut body = 0u32.to_le_bytes().to_vec();
    body.extend_from_slice(&u32::try_from(items.len()).unwrap().to_le_bytes());
    for item in items {
        body.extend_from_slice(&u32::try_from(item.len()).unwrap().to_le_bytes());
        body.extend_from_slice(item.as_bytes());
    }
    (4, body)
}

fn flac_picture(data: &[u8]) -> (u8, Vec<u8>) {
    let mut body = Vec::new();
    for field in [&3u32.to_be_bytes()[..], &9u32.to_be_bytes(), b"image/png"] {
        body.extend_from_slice(field);
    }
    body.extend_from_slice(&[0u8; 20]);
    body.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    body.extend_from_slice(data);
    (6, body)
}

fn synchsafe(value: usize) -> [u8; 4] {
    let value = u32::try_from(value).unwrap();
    [21, 14, 7, 0].map(|shift| ((value >> shift) & 0x7F) as u8)
}

fn id3_frame(id: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut frame = id.to_vec();
    frame.extend_from_slice(&synchsafe(body.len()));
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(body);
    frame
}

/// An `ID3v2.4` tag followed by two silent 128 kbit/s MPEG-1 Layer III frames.
fn mp3(frames: &[Vec<u8>]) -> Vec<u8> {
    let body = frames.concat();
    let mut out = b"ID3\x04\x00\x00".to_vec();
    out.extend_from_slice(&synchsafe(body.len()));
    out.extend_from_slice(&body);
    for _ in 0..2 {
        let mut audio = vec![0u8; 417];
        audio[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        out.extend_from_slice(&audio);
    }
    out
}

fn utf8_text(id: [u8; 4], text: &str) -> Vec<u8> {
    let mut body = vec![3u8];
    body.extend_from_slice(text.as_bytes());
    id3_frame(id, &body)
}

#[test]
fn reads_flac_tags_and_downscaled_cover() {
    let dir = tempfile::tempdir().unwrap();
    let file = flac(&[
        vorbis_comments(&["TITLE=Anvil Song", "ARTIST=The Smiths"]),
        flac_picture(&png(2048, 1024)),
    ]);
    let preview = read(&dir, "song.flac", &file).unwrap();
    assert_eq!(preview.title.as_deref(), Some("Anvil Song"));
    assert_eq!(preview.artist.as_deref(), Some("The Smiths"));
    let cover = preview.cover.unwrap();
    assert_eq!((cover.width, cover.height), (1024, 512));
    assert_eq!((cover.source_width, cover.source_height), (2048, 1024));
    assert_eq!(cover.rgba.len(), 1024 * 512 * 4);
}

#[test]
fn reads_cyrillic_id3v2_title_from_mp3() {
    let dir = tempfile::tempdir().unwrap();
    let file = mp3(&[utf8_text(*b"TIT2", "Наковальня")]);
    // The extension is wrong on purpose: the type comes from the content.
    let preview = read(&dir, "song.bin", &file).unwrap();
    assert_eq!(preview.title.as_deref(), Some("Наковальня"));
    assert_eq!(preview.artist, None);
    assert!(preview.cover.is_none());
}

#[test]
fn a_file_without_tags_yields_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let preview = read(&dir, "bare.flac", &flac(&[])).unwrap();
    assert_eq!((preview.title, preview.artist), (None, None));
    assert!(preview.cover.is_none());
}

#[test]
fn a_damaged_or_oversized_cover_keeps_the_title() {
    let dir = tempfile::tempdir().unwrap();
    let damaged = flac(&[
        vorbis_comments(&["TITLE=Kept"]),
        flac_picture(b"\x89PNG\r\n\x1a\nnot really a png"),
    ]);
    let preview = read(&dir, "damaged.flac", &damaged).unwrap();
    assert_eq!(preview.title.as_deref(), Some("Kept"));
    assert!(preview.cover.is_none());

    let mut picture = b"\x00image/png\x00\x03\x00".to_vec();
    picture.resize(17 * 1024 * 1024, 0);
    let oversized = mp3(&[utf8_text(*b"TIT2", "Kept"), id3_frame(*b"APIC", &picture)]);
    let preview = read(&dir, "oversized.mp3", &oversized).unwrap();
    assert_eq!(preview.title.as_deref(), Some("Kept"));
    assert!(preview.cover.is_none());
}

#[test]
fn rejects_unsupported_and_damaged_files() {
    let dir = tempfile::tempdir().unwrap();

    let mut wma = vec![0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11];
    wma.extend_from_slice(&[0xFF; 64]);
    for (name, bytes) in [
        ("note.mp3", b"plain text pretending to be audio".to_vec()),
        ("track.wma", wma),
    ] {
        let err = read(&dir, name, &bytes).unwrap_err();
        assert!(
            matches!(err, AnvilZipError::UnsupportedFormat(_)),
            "{name}: {err:?}"
        );
    }

    let cut = read(&dir, "cut.flac", b"fLaC\x00\x00\x00\x22short").unwrap_err();
    assert!(
        matches!(cut, AnvilZipError::CorruptArchive { .. }),
        "{cut:?}"
    );
}
