#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use anvilzip_sandbox::{Broker, SandboxConfig};
use anvilzip_types::AnvilZipError;
use image::{Rgba, RgbaImage};

fn test_broker() -> Broker {
    let worker_bin = PathBuf::from(env!("CARGO_BIN_EXE_anvilzip-worker"));
    Broker::new(SandboxConfig::with_worker_binary(worker_bin))
}

fn write_png(path: &Path, width: u32, height: u32) {
    RgbaImage::from_pixel(width, height, Rgba([10, 20, 30, 255]))
        .save(path)
        .unwrap();
}

#[test]
fn decodes_png_and_downscales_to_the_requested_edge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("small.png");
    write_png(&path, 3, 2);
    let small = test_broker()
        .decode_image_preview(&path, 2048, None)
        .unwrap();
    assert_eq!((small.width, small.height), (3, 2));
    assert_eq!((small.source_width, small.source_height), (3, 2));
    assert_eq!(small.rgba, [10, 20, 30, 255].repeat(6));

    let path = dir.path().join("wide.png");
    write_png(&path, 400, 100);
    let scaled = test_broker()
        .decode_image_preview(&path, 100, None)
        .unwrap();
    assert_eq!((scaled.width, scaled.height), (100, 25));
    assert_eq!((scaled.source_width, scaled.source_height), (400, 100));
    assert_eq!(scaled.rgba.len(), 100 * 25 * 4);
}

#[test]
fn rejects_damaged_oversized_and_non_image_files() {
    let dir = tempfile::tempdir().unwrap();
    let decode = |name: &str, bytes: &[u8]| {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        test_broker()
            .decode_image_preview(&path, 2048, None)
            .unwrap_err()
    };

    let broken = decode("broken.png", b"\x89PNG\r\n\x1a\nnot really a png");
    assert!(
        matches!(broken, AnvilZipError::CorruptArchive { .. }),
        "{broken:?}"
    );

    // BMP header declaring 20000x20000 pixels with no pixel data behind it.
    let mut bmp = b"BM".to_vec();
    for field in [54u32, 0, 54, 40, 20_000, 20_000] {
        bmp.extend_from_slice(&field.to_le_bytes());
    }
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&[0u8; 24]);
    let huge = decode("huge.bmp", &bmp);
    assert!(
        matches!(
            huge,
            AnvilZipError::CorruptArchive { .. } | AnvilZipError::UnsupportedFormat(_)
        ),
        "{huge:?}"
    );

    let text = decode("note.png", b"plain text pretending to be an image");
    assert!(
        matches!(text, AnvilZipError::UnsupportedFormat(_)),
        "{text:?}"
    );
}
