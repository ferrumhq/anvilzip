use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anvilzip_guard::{ExtractionPolicy, is_dangerous_extension};
use anvilzip_sandbox::{
    Broker, CancelHandle, ImagePreviewPixels, SandboxConfig, SecureTempDir, SecureTempFile,
};
use anvilzip_types::{ArchiveFormat, Result, SafeRelativePath};
use tracing::warn;
use zeroize::Zeroizing;

use crate::jobs::JobProgress;

pub mod classify;
mod external;
pub mod magic;
#[cfg(test)]
mod tests;
pub mod text_model;

const IMAGE_PREVIEW_MAX_EDGE: u32 = 2048;
const AUDIO_COVER_MAX_EDGE: u32 = 1024;

pub use classify::{
    ExternalCategory, HEX_DUMP_HEADER, MAX_HEX_DUMP_BYTES, MAX_INLINE_TEXT_BYTES, PROBE_BYTES,
    PreviewKind, classify_preview_kind, decode_text_prefix, format_hex_dump_lines,
};
pub use external::{VIEWER_WATCH_FLAG, run_viewer_watch_stdio};
use external::{launch_external_and_watch, shred_on_error};

#[derive(Clone)]
pub enum ViewSource {
    Local {
        path: PathBuf,
    },
    Archive {
        archive_path: PathBuf,
        format: ArchiveFormat,
        entry_path: SafeRelativePath,
        password: Option<Zeroizing<String>>,
    },
}

impl ViewSource {
    #[must_use]
    pub fn display_location(&self) -> String {
        match self {
            Self::Local { path } => path.display().to_string(),
            Self::Archive { entry_path, .. } => entry_path.as_str().to_owned(),
        }
    }

    #[must_use]
    pub const fn is_from_archive(&self) -> bool {
        matches!(self, Self::Archive { .. })
    }

    #[must_use]
    pub fn is_dangerous_archive_entry(&self) -> bool {
        match self {
            Self::Archive { entry_path, .. } => is_dangerous_extension(entry_path),
            Self::Local { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    AlwaysPreview,
    OpenDefault,
    ForceExternal,
}

#[derive(Clone)]
pub struct ViewJobSpec {
    pub source: ViewSource,
    pub display_name: String,
    pub expected_bytes: Option<u64>,
    pub mode: ViewMode,
}

impl ViewJobSpec {
    #[must_use]
    pub fn with_force_external(&self) -> Self {
        let mut next = self.clone();
        next.mode = ViewMode::ForceExternal;
        next
    }
}

pub struct TextPreview {
    pub content: String,
    pub truncated: bool,
    pub line_count: usize,
}

pub struct BinaryPreview {
    pub format_label: &'static str,
    pub hex_bytes: Vec<u8>,
    pub hex_truncated: bool,
}

pub struct ExternalCardPreview {
    pub format_label: &'static str,
    pub note: Option<String>,
}

pub struct ImagePreview {
    pub format_label: &'static str,
    pub pixels: ImagePreviewPixels,
}

/// A music file: whatever tags the sandboxed worker could read. They are untrusted text.
pub struct AudioCardPreview {
    pub format_label: &'static str,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub cover: Option<ImagePreviewPixels>,
}

pub enum PreviewPayload {
    Text(TextPreview),
    Binary(BinaryPreview),
    Image(ImagePreview),
    ExternalCard(ExternalCardPreview),
    Audio(AudioCardPreview),
}

pub struct PreviewData {
    pub spec: Box<ViewJobSpec>,
    pub total_bytes: u64,
    pub payload: PreviewPayload,
}

pub enum ViewOutcome {
    Preview(Box<PreviewData>),
    ExternalLaunched {
        entry_name: String,
        from_archive: bool,
    },
}

/// Executes a preview or external-open job for either a local file or an archive entry.
///
/// For archive previews, the extracted temporary file is read into memory and immediately
/// shredded before returning [`ViewOutcome::Preview`].
///
/// # Errors
///
/// Returns sandbox, extraction, or I/O errors encountered while reading or launching the file.
pub fn run_view_job<F>(
    spec: ViewJobSpec,
    cancel: &CancelHandle,
    mut on_progress: F,
) -> Result<ViewOutcome>
where
    F: FnMut(JobProgress),
{
    match &spec.source {
        ViewSource::Local { path } => {
            let path = path.clone();
            if spec.mode == ViewMode::ForceExternal {
                open::that_detached(&path)?;
                return Ok(ViewOutcome::ExternalLaunched {
                    entry_name: spec.display_name,
                    from_archive: false,
                });
            }
            let data = load_preview_from_path(&path, spec, Some(cancel))?;
            Ok(ViewOutcome::Preview(Box::new(data)))
        }
        ViewSource::Archive {
            archive_path,
            format,
            entry_path,
            password,
        } => {
            let archive_path = archive_path.clone();
            let format = *format;
            let entry_path = entry_path.clone();
            let password = password.clone();
            let expected = spec.expected_bytes;
            let item_name = entry_path.as_str().to_owned();

            let temp_dir = SecureTempDir::new()?;
            let broker = Broker::new(SandboxConfig::default());
            let policy = ExtractionPolicy::default();
            broker.extract_one_with_progress(
                &archive_path,
                format,
                &entry_path,
                temp_dir.path(),
                &policy,
                password,
                Some(cancel),
                |summary| {
                    on_progress(JobProgress {
                        bytes_done: summary.bytes_written,
                        bytes_total: expected,
                        files_done: summary.files_extracted,
                        files_total: Some(1),
                        current_item: Some(item_name.clone()),
                    });
                },
            )?;

            let secure_file = temp_dir.track_existing_file(&entry_path)?;
            // Keep the parent directory alive solely via SecureTempFile until shredded.
            drop(temp_dir);

            if spec.mode == ViewMode::ForceExternal {
                return launch_external_and_watch(secure_file, &spec.display_name);
            }

            if spec.mode == ViewMode::OpenDefault
                && !should_inline_on_open_default(secure_file.path(), &spec)?
            {
                return launch_external_and_watch(secure_file, &spec.display_name);
            }

            let data = load_preview_from_secure_file(secure_file, spec, Some(cancel))?;
            Ok(ViewOutcome::Preview(Box::new(data)))
        }
    }
}

/// Reads preview data from a tracked temporary file into memory and immediately shreds
/// and deletes the temporary file before returning.
///
/// # Errors
///
/// Returns any I/O, cancellation, or shred error. If reading fails, best-effort shredding
/// still runs before propagating the error.
pub fn load_preview_from_secure_file(
    secure_file: SecureTempFile,
    spec: ViewJobSpec,
    cancel: Option<&CancelHandle>,
) -> Result<PreviewData> {
    let preview_res = load_preview_from_path(secure_file.path(), spec, cancel);
    match preview_res {
        Ok(data) => {
            secure_file.shred_and_remove()?;
            Ok(data)
        }
        Err(err) => {
            shred_on_error(secure_file, "preview load error");
            Err(err)
        }
    }
}

fn should_inline_on_open_default(path: &Path, spec: &ViewJobSpec) -> Result<bool> {
    if spec.source.is_dangerous_archive_entry() {
        return Ok(true);
    }
    let total_bytes = fs::metadata(path)?.len();
    let probe = read_up_to(path, PROBE_BYTES)?;
    Ok(matches!(
        classify_preview_kind(&spec.display_name, total_bytes, &probe),
        PreviewKind::Text
    ))
}

pub(crate) fn load_preview_from_path(
    path: &Path,
    spec: ViewJobSpec,
    cancel: Option<&CancelHandle>,
) -> Result<PreviewData> {
    let total_bytes = fs::metadata(path)?.len();
    let probe = read_up_to(path, PROBE_BYTES)?;
    let kind = classify_preview_kind(&spec.display_name, total_bytes, &probe);
    if cancel.is_some_and(CancelHandle::is_cancelled) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "operation cancelled").into());
    }

    let payload = match kind {
        PreviewKind::Text => {
            let text_bytes = read_up_to(path, MAX_INLINE_TEXT_BYTES)?;
            if let Some((content, truncated, _)) = decode_text_prefix(&text_bytes, total_bytes) {
                let line_count = count_lines(&content);
                PreviewPayload::Text(TextPreview {
                    content,
                    truncated,
                    line_count,
                })
            } else {
                build_binary_preview(&probe, total_bytes, "Unknown binary format")
            }
        }
        PreviewKind::Binary { format_label } => {
            build_binary_preview(&probe, total_bytes, format_label)
        }
        PreviewKind::Image { format_label } => build_image_preview(path, format_label, cancel)?,
        PreviewKind::ExternalCard {
            category: ExternalCategory::Audio,
            format_label,
            ..
        } => build_audio_preview(path, format_label, cancel)?,
        PreviewKind::ExternalCard {
            category: _,
            format_label,
            note,
        } => PreviewPayload::ExternalCard(ExternalCardPreview { format_label, note }),
    };

    Ok(PreviewData {
        spec: Box::new(spec),
        total_bytes,
        payload,
    })
}

fn build_binary_preview(
    probe: &[u8],
    total_bytes: u64,
    format_label: &'static str,
) -> PreviewPayload {
    let hex_len = probe.len().min(MAX_HEX_DUMP_BYTES);
    PreviewPayload::Binary(BinaryPreview {
        format_label,
        hex_bytes: probe[..hex_len].to_vec(),
        hex_truncated: total_bytes > hex_len as u64,
    })
}

/// A decoder or sandbox failure degrades to the external-open card; nothing is decoded here.
fn build_image_preview(
    path: &Path,
    format_label: &'static str,
    cancel: Option<&CancelHandle>,
) -> Result<PreviewPayload> {
    let broker = Broker::new(SandboxConfig::default());
    match broker.decode_image_preview(path, IMAGE_PREVIEW_MAX_EDGE, cancel) {
        Ok(pixels) => Ok(PreviewPayload::Image(ImagePreview {
            format_label,
            pixels,
        })),
        Err(err) if cancel.is_some_and(CancelHandle::is_cancelled) => Err(err),
        Err(err) => {
            warn!(error = %err, "sandboxed image preview failed");
            Ok(PreviewPayload::ExternalCard(ExternalCardPreview {
                format_label,
                note: Some(format!(
                    "Preview unavailable: {err}. Open the file externally to view it."
                )),
            }))
        }
    }
}

/// A sandbox or tag reader failure leaves the card without tags; nothing is parsed here.
fn build_audio_preview(
    path: &Path,
    format_label: &'static str,
    cancel: Option<&CancelHandle>,
) -> Result<PreviewPayload> {
    let broker = Broker::new(SandboxConfig::default());
    let (title, artist, cover) = match broker.read_audio_preview(path, AUDIO_COVER_MAX_EDGE, cancel)
    {
        Ok(audio) => (audio.title, audio.artist, audio.cover),
        Err(err) if cancel.is_some_and(CancelHandle::is_cancelled) => return Err(err),
        Err(err) => {
            warn!(error = %err, "sandboxed audio tag read failed");
            (None, None, None)
        }
    };
    Ok(PreviewPayload::Audio(AudioCardPreview {
        format_label,
        title,
        artist,
        cover,
    }))
}

fn read_up_to(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.bytes().filter(|&b| b == b'\n').count() + 1
    }
}
