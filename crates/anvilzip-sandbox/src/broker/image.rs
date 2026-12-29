use std::fs;
use std::io;
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result};

use super::Broker;
use super::stream::{WorkerOutcome, unexpected_response};
use crate::cancel::CancelHandle;
use crate::image_preview::MAX_PREVIEW_EDGE;
use crate::ipc::{SandboxPolicy, WorkerEnvelope, WorkerRequest, WorkerResponse, read_frame};

/// Downscaled RGBA8 pixels produced by the sandboxed decoder.
#[derive(Debug, Clone)]
pub struct ImagePreviewPixels {
    pub width: u32,
    pub height: u32,
    pub source_width: u32,
    pub source_height: u32,
    /// Exactly `width * height * 4` bytes, straight (unmultiplied) alpha.
    pub rgba: Vec<u8>,
}

impl Broker {
    /// Decodes a raster image inside an isolated read-only worker process.
    ///
    /// # Errors
    ///
    /// Returns format, sandbox, cancellation (`Interrupted`), IPC, or I/O errors.
    pub fn decode_image_preview(
        &self,
        image_path: &Path,
        max_edge: u32,
        cancel: Option<&CancelHandle>,
    ) -> Result<ImagePreviewPixels> {
        let canonical_image = fs::canonicalize(image_path)?;
        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_image.clone()],
                write_paths: Vec::new(),
                allow_network: false,
                allow_degraded_sandbox: self.config.allow_degraded_sandbox,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::DecodeImage {
                image_path: canonical_image,
                max_edge: max_edge.clamp(1, MAX_PREVIEW_EDGE),
            },
        };
        self.execute_with(&mut envelope, cancel, |stdout| read_image_stream(stdout))
    }
}

/// The worker is untrusted: dimensions are validated before the pixel buffer is allocated.
fn read_image_stream<R: io::Read>(mut reader: R) -> Result<WorkerOutcome<ImagePreviewPixels>> {
    match read_frame::<_, WorkerResponse>(&mut reader)? {
        WorkerResponse::Image {
            width,
            height,
            source_width,
            source_height,
            byte_len,
        } => {
            let Some(len) = checked_pixel_len(width, height, byte_len) else {
                return Ok(WorkerOutcome::ProtocolError(
                    AnvilZipError::CorruptArchive {
                        context: format!(
                            "sandbox worker sent an invalid image header ({width}x{height}, {byte_len} bytes)"
                        ),
                    },
                ));
            };
            let mut rgba = vec![0u8; len];
            reader.read_exact(&mut rgba)?;
            Ok(WorkerOutcome::Ok(ImagePreviewPixels {
                width,
                height,
                source_width,
                source_height,
                rgba,
            }))
        }
        WorkerResponse::Error { kind, message } => Ok(WorkerOutcome::WorkerError { kind, message }),
        other => Ok(WorkerOutcome::ProtocolError(unexpected_response(
            "Image", &other,
        ))),
    }
}

pub(super) fn checked_pixel_len(width: u32, height: u32, byte_len: u64) -> Option<usize> {
    let side = 1..=MAX_PREVIEW_EDGE;
    if !side.contains(&width) || !side.contains(&height) {
        return None;
    }
    let expected = u64::from(width)
        .checked_mul(u64::from(height))?
        .checked_mul(4)?;
    (expected == byte_len)
        .then(|| usize::try_from(expected).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::write_frame;

    fn outcome(width: u32, height: u32, byte_len: u64) -> WorkerOutcome<ImagePreviewPixels> {
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &WorkerResponse::Image {
                width,
                height,
                source_width: width,
                source_height: height,
                byte_len,
            },
        )
        .expect("write header");
        buf.extend_from_slice(&[7u8; 16]);
        read_image_stream(buf.as_slice()).expect("read image stream")
    }

    #[test]
    fn rejects_headers_that_disagree_with_the_pixel_length() {
        assert!(matches!(outcome(2, 2, 16), WorkerOutcome::Ok(p) if p.rgba == [7u8; 16]));
        for (width, height, byte_len) in [
            (2, 2, 15),
            (0, 2, 0),
            (MAX_PREVIEW_EDGE + 1, 1, u64::from(MAX_PREVIEW_EDGE + 1) * 4),
            (u32::MAX, u32::MAX, u64::MAX),
        ] {
            assert!(matches!(
                outcome(width, height, byte_len),
                WorkerOutcome::ProtocolError(AnvilZipError::CorruptArchive { .. })
            ));
        }
    }
}
