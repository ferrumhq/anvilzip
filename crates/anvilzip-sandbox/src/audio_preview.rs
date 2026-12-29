//! Audio tag and cover art reading for the viewer. Runs only inside the sandboxed worker process.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{BufRead, BufReader, Cursor, Read, Seek};

use anvilzip_types::{AnvilZipError, Result, sanitize_comment};
use lofty::config::{GlobalOptions, ParseOptions, apply_global_options};
use lofty::file::{TaggedFile, TaggedFileExt};
use lofty::picture::PictureType;
use lofty::probe::Probe;
use lofty::tag::{Accessor, Tag};
use tracing::warn;

use crate::image_preview::{self, DecodedPreview};

/// Longest title or artist, in characters, that is carried to the viewer.
pub(crate) const MAX_TAG_CHARS: usize = 256;
const MAX_COVER_BYTES: usize = 16 * 1024 * 1024;
/// Start of the ASF header (`.wma`), which is unsupported but can pass for MPEG audio.
const ASF_MAGIC: [u8; 4] = [0x30, 0x26, 0xB2, 0x75];

pub(crate) struct DecodedAudio {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub cover: Option<DecodedPreview>,
}

/// Reads the title, artist and front cover; a file without tags yields all `None`.
///
/// # Errors
///
/// Returns `UnsupportedFormat` when the content is not a supported audio format,
/// `CorruptArchive` when it is damaged, and I/O errors.
pub(crate) fn read_audio(file: File, max_edge: u32) -> Result<DecodedAudio> {
    apply_global_options(GlobalOptions::new().allocation_limit(MAX_COVER_BYTES));
    let mut reader = BufReader::new(file);
    if reader.fill_buf()?.starts_with(&ASF_MAGIC) {
        return Err(unsupported());
    }
    let tagged = read_tagged(reader)?;
    let tag = tagged.primary_tag().or_else(|| tagged.first_tag());
    Ok(DecodedAudio {
        title: tag
            .and_then(Accessor::title)
            .and_then(|raw| clean_tag(&raw)),
        artist: tag
            .and_then(Accessor::artist)
            .and_then(|raw| clean_tag(&raw)),
        cover: tag.and_then(|tag| read_cover(tag, max_edge)),
    })
}

/// Makes an untrusted tag value a single bounded line; `None` when nothing is left.
pub(crate) fn clean_tag(raw: &str) -> Option<String> {
    let line: String = sanitize_comment(raw.as_bytes())
        .chars()
        .map(|c| match c {
            '\n' | '\t' | '\u{2028}' | '\u{2029}' => ' ',
            other => other,
        })
        .collect();
    let bounded: String = line.trim().chars().take(MAX_TAG_CHARS).collect();
    let value = bounded.trim_end();
    (!value.is_empty()).then(|| value.to_owned())
}

fn read_tagged<R: Read + Seek>(reader: R) -> Result<TaggedFile> {
    let options = ParseOptions::new()
        .read_properties(false)
        .read_cover_art(true);
    Probe::new(reader)
        .options(options)
        .guess_file_type()?
        .read()
        .map_err(|err| {
            if err.is_unknown_format() {
                unsupported()
            } else {
                AnvilZipError::CorruptArchive {
                    context: format!("audio tags could not be read: {err}"),
                }
            }
        })
}

fn unsupported() -> AnvilZipError {
    AnvilZipError::UnsupportedFormat("content is not a supported audio format".to_owned())
}

fn read_cover(tag: &Tag, max_edge: u32) -> Option<DecodedPreview> {
    let picture = tag
        .get_picture_type(PictureType::CoverFront)
        .or_else(|| tag.pictures().first())?;
    let data = picture.data();
    if data.len() > MAX_COVER_BYTES {
        warn!(bytes = data.len(), "ignoring oversized cover art");
        return None;
    }
    image_preview::decode_reader(Cursor::new(data), max_edge)
        .inspect_err(|err| warn!(error = %err, "ignoring unreadable cover art"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::{MAX_TAG_CHARS, clean_tag};

    #[test]
    fn keeps_a_tag_to_one_bounded_line() {
        assert_eq!(
            clean_tag("  One\r\nTwo\t\u{202E}three\u{7} ").as_deref(),
            Some("One Two three")
        );
        assert_eq!(clean_tag(" \n\u{200F}\t "), None);
        let long = clean_tag(&"я".repeat(MAX_TAG_CHARS + 40)).unwrap_or_default();
        assert_eq!(long.chars().count(), MAX_TAG_CHARS);
    }
}
