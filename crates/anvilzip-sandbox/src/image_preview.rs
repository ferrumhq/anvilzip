//! Raster decoding for the viewer. Runs only inside the sandboxed worker process.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{BufRead, BufReader, Seek};

use anvilzip_types::{AnvilZipError, Result};
use image::metadata::Orientation;
use image::{DynamicImage, ImageDecoder, ImageError, ImageFormat, ImageReader, Limits};
use tracing::warn;

/// Longest side of the RGBA preview that may cross the IPC boundary.
pub(crate) const MAX_PREVIEW_EDGE: u32 = 2048;
const MAX_SOURCE_EDGE: u32 = 16_384;
const MAX_DECODE_ALLOC_BYTES: u64 = 256 * 1024 * 1024;
const MAX_INPUT_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) struct DecodedPreview {
    pub width: u32,
    pub height: u32,
    pub source_width: u32,
    pub source_height: u32,
    pub rgba: Vec<u8>,
}

/// Decodes an image file, refusing inputs over the preview size limit.
///
/// # Errors
///
/// Returns `UnsupportedFormat` for an oversized file, otherwise as [`decode_reader`].
pub(crate) fn decode_preview(file: File, max_edge: u32) -> Result<DecodedPreview> {
    if file.metadata()?.len() > MAX_INPUT_FILE_BYTES {
        return Err(AnvilZipError::UnsupportedFormat(
            "image file is larger than the 64 MiB preview limit".to_owned(),
        ));
    }
    decode_reader(BufReader::new(file), max_edge)
}

/// Decodes the first frame of a raster image and bounds it to `max_edge` pixels per side.
///
/// # Errors
///
/// Returns `UnsupportedFormat` for anything but PNG, JPEG, GIF, WebP, BMP and ICO,
/// `CorruptArchive` for damaged or over-limit images, and I/O errors.
pub(crate) fn decode_reader<R: BufRead + Seek>(reader: R, max_edge: u32) -> Result<DecodedPreview> {
    let mut reader = ImageReader::new(reader).with_guessed_format()?;
    if !matches!(
        reader.format(),
        Some(
            ImageFormat::Png
                | ImageFormat::Jpeg
                | ImageFormat::Gif
                | ImageFormat::WebP
                | ImageFormat::Bmp
                | ImageFormat::Ico
        )
    ) {
        return Err(AnvilZipError::UnsupportedFormat(
            "content is not a supported image format".to_owned(),
        ));
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_EDGE);
    limits.max_image_height = Some(MAX_SOURCE_EDGE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);
    reader.limits(limits.clone());

    let mut decoder = reader.into_decoder().map_err(decode_error)?;
    // `into_decoder` checks dimensions only; the output buffer has to be charged separately.
    limits
        .reserve(decoder.total_bytes())
        .map_err(decode_error)?;
    decoder.set_limits(limits).map_err(decode_error)?;

    let orientation = decoder.orientation().unwrap_or_else(|err| {
        warn!(error = %err, "ignoring unreadable EXIF orientation");
        Orientation::NoTransforms
    });
    let (mut source_width, mut source_height) = decoder.dimensions();
    if matches!(
        orientation,
        Orientation::Rotate90
            | Orientation::Rotate270
            | Orientation::Rotate90FlipH
            | Orientation::Rotate270FlipH
    ) {
        std::mem::swap(&mut source_width, &mut source_height);
    }

    let mut image = DynamicImage::from_decoder(decoder).map_err(decode_error)?;
    let edge = max_edge.clamp(1, MAX_PREVIEW_EDGE);
    if image.width() > edge || image.height() > edge {
        image = image.thumbnail(edge, edge);
    }
    image.apply_orientation(orientation);

    let rgba = image.into_rgba8();
    Ok(DecodedPreview {
        width: rgba.width(),
        height: rgba.height(),
        source_width,
        source_height,
        rgba: rgba.into_raw(),
    })
}

fn decode_error(err: ImageError) -> AnvilZipError {
    match err {
        ImageError::IoError(source) => AnvilZipError::Io(source),
        ImageError::Unsupported(detail) => AnvilZipError::UnsupportedFormat(detail.to_string()),
        other => AnvilZipError::CorruptArchive {
            context: format!("image decoding failed: {other}"),
        },
    }
}
