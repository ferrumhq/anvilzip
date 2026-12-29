use std::fs;
use std::io;
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result};

use super::Broker;
use super::image::{ImagePreviewPixels, checked_pixel_len};
use super::stream::{WorkerOutcome, unexpected_response};
use crate::audio_preview::clean_tag;
use crate::cancel::CancelHandle;
use crate::image_preview::MAX_PREVIEW_EDGE;
use crate::ipc::{SandboxPolicy, WorkerEnvelope, WorkerRequest, WorkerResponse, read_frame};

/// Tags of an audio file as read by the sandboxed worker. The text is untrusted: show it only.
#[derive(Debug, Clone)]
pub struct AudioPreview {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub cover: Option<ImagePreviewPixels>,
}

impl Broker {
    /// Reads the title, artist and cover art inside an isolated read-only worker process.
    ///
    /// # Errors
    ///
    /// Returns format, sandbox, cancellation (`Interrupted`), IPC, or I/O errors.
    pub fn read_audio_preview(
        &self,
        audio_path: &Path,
        max_edge: u32,
        cancel: Option<&CancelHandle>,
    ) -> Result<AudioPreview> {
        let canonical_audio = fs::canonicalize(audio_path)?;
        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_audio.clone()],
                write_paths: Vec::new(),
                allow_network: false,
                allow_degraded_sandbox: self.config.allow_degraded_sandbox,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::ReadAudio {
                audio_path: canonical_audio,
                max_edge: max_edge.clamp(1, MAX_PREVIEW_EDGE),
            },
        };
        self.execute_with(&mut envelope, cancel, |stdout| read_audio_stream(stdout))
    }
}

/// The worker is untrusted: the cover header is validated before its buffer is allocated,
/// and the strings are cleaned again.
fn read_audio_stream<R: io::Read>(mut reader: R) -> Result<WorkerOutcome<AudioPreview>> {
    match read_frame::<_, WorkerResponse>(&mut reader)? {
        WorkerResponse::Audio {
            title,
            artist,
            cover,
        } => {
            let cover = match cover {
                Some(header) => {
                    let Some(len) = checked_pixel_len(header.width, header.height, header.byte_len)
                    else {
                        return Ok(WorkerOutcome::ProtocolError(
                            AnvilZipError::CorruptArchive {
                                context: format!(
                                    "sandbox worker sent an invalid cover header ({header:?})"
                                ),
                            },
                        ));
                    };
                    let mut rgba = vec![0u8; len];
                    reader.read_exact(&mut rgba)?;
                    Some(ImagePreviewPixels {
                        width: header.width,
                        height: header.height,
                        source_width: header.source_width,
                        source_height: header.source_height,
                        rgba,
                    })
                }
                None => None,
            };
            Ok(WorkerOutcome::Ok(AudioPreview {
                title: title.as_deref().and_then(clean_tag),
                artist: artist.as_deref().and_then(clean_tag),
                cover,
            }))
        }
        WorkerResponse::Error { kind, message } => Ok(WorkerOutcome::WorkerError { kind, message }),
        other => Ok(WorkerOutcome::ProtocolError(unexpected_response(
            "Audio", &other,
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio_preview::MAX_TAG_CHARS;
    use crate::ipc::{CoverHeader, write_frame};

    fn outcome(
        title: Option<String>,
        artist: Option<String>,
        cover: Option<(u32, u32, u64)>,
    ) -> WorkerOutcome<AudioPreview> {
        let cover = cover.map(|(width, height, byte_len)| CoverHeader {
            width,
            height,
            source_width: width,
            source_height: height,
            byte_len,
        });
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &WorkerResponse::Audio {
                title,
                artist,
                cover,
            },
        )
        .expect("write header");
        buf.extend_from_slice(&[7u8; 16]);
        read_audio_stream(buf.as_slice()).expect("read audio stream")
    }

    #[test]
    fn rejects_cover_headers_that_disagree_with_the_pixel_length() {
        assert!(matches!(
            outcome(None, None, Some((2, 2, 16))),
            WorkerOutcome::Ok(p) if p.cover.as_ref().is_some_and(|c| c.rgba == [7u8; 16])
        ));
        for header in [
            (2, 2, 15),
            (0, 2, 0),
            (MAX_PREVIEW_EDGE + 1, 1, u64::from(MAX_PREVIEW_EDGE + 1) * 4),
            (u32::MAX, u32::MAX, u64::MAX),
        ] {
            assert!(matches!(
                outcome(None, None, Some(header)),
                WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
            ));
        }
    }

    #[test]
    fn cleans_long_and_dirty_strings_again() {
        let long = "a".repeat(MAX_TAG_CHARS * 4);
        let dirty = "\u{202E}Band\nName\u{1b}".to_owned();
        let WorkerOutcome::Ok(preview) = outcome(Some(long), Some(dirty), None) else {
            panic!("expected a preview");
        };
        assert_eq!(preview.title.map(|t| t.len()), Some(MAX_TAG_CHARS));
        assert_eq!(preview.artist.as_deref(), Some("Band Name"));
        assert!(preview.cover.is_none());
    }
}
