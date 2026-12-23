use std::io::{self, Read, Write};
use std::path::PathBuf;

use fastzip_formats::ExtractReport;
use fastzip_guard::ExtractionPolicy;
use fastzip_types::{
    ArchiveFormat, EntryMetadata, FastZipError, PathValidationError, QuotaKind, Result,
    SafeRelativePath,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Hard upper bound on a single IPC JSON frame (16 MiB) to stop OOM attacks from a
/// compromised worker process.
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub memory_limit_bytes: u64,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub allow_network: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionPolicyDto {
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_entries: u64,
    pub max_compression_ratio: Option<u64>,
    pub ratio_check_min_bytes: u64,
    pub allow_symlinks: bool,
    pub allow_hardlinks: bool,
    pub propagate_motw: bool,
}

impl From<&ExtractionPolicy> for ExtractionPolicyDto {
    fn from(policy: &ExtractionPolicy) -> Self {
        Self {
            max_entry_bytes: policy.max_entry_bytes,
            max_total_bytes: policy.max_total_bytes,
            max_entries: policy.max_entries,
            max_compression_ratio: policy.max_compression_ratio,
            ratio_check_min_bytes: policy.ratio_check_min_bytes,
            allow_symlinks: policy.allow_symlinks,
            allow_hardlinks: policy.allow_hardlinks,
            propagate_motw: policy.propagate_motw,
        }
    }
}

impl From<ExtractionPolicyDto> for ExtractionPolicy {
    fn from(dto: ExtractionPolicyDto) -> Self {
        Self {
            max_entry_bytes: dto.max_entry_bytes,
            max_total_bytes: dto.max_total_bytes,
            max_entries: dto.max_entries,
            max_compression_ratio: dto.max_compression_ratio,
            ratio_check_min_bytes: dto.ratio_check_min_bytes,
            allow_symlinks: dto.allow_symlinks,
            allow_hardlinks: dto.allow_hardlinks,
            propagate_motw: dto.propagate_motw,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractSummary {
    pub files_extracted: u64,
    pub dirs_created: u64,
    pub bytes_written: u64,
}

impl From<ExtractReport> for ExtractSummary {
    fn from(r: ExtractReport) -> Self {
        Self {
            files_extracted: r.files_extracted,
            dirs_created: r.dirs_created,
            bytes_written: r.bytes_written,
        }
    }
}

impl From<ExtractSummary> for ExtractReport {
    fn from(s: ExtractSummary) -> Self {
        Self {
            files_extracted: s.files_extracted,
            dirs_created: s.dirs_created,
            bytes_written: s.bytes_written,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub platform: String,
    pub job_object_active: bool,
    pub app_container_active: bool,
    pub restricted_token_active: bool,
    pub low_integrity_active: bool,
    pub landlock_active: bool,
    pub seccomp_active: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSelfTestReport {
    pub status: SandboxStatus,
    pub child_process_blocked: bool,
    pub network_socket_blocked: bool,
    pub forbidden_read_blocked: Option<bool>,
    pub allowed_write_succeeded: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerEnvelope {
    pub sandbox: SandboxPolicy,
    #[serde(default)]
    pub inherited_handles: Vec<(PathBuf, u64)>,
    pub request: WorkerRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerRequest {
    List {
        archive_path: PathBuf,
        format: ArchiveFormat,
        password: Option<String>,
    },
    Extract {
        archive_path: PathBuf,
        format: ArchiveFormat,
        dest_root: PathBuf,
        policy: ExtractionPolicyDto,
        password: Option<String>,
        target: Option<SafeRelativePath>,
        source_motw_raw: Option<String>,
    },
    SelfTest {
        forbidden_path: Option<PathBuf>,
        #[serde(default)]
        allowed_write_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerErrorKind {
    InvalidPath(PathValidationError),
    SymlinkBlocked {
        path: String,
        target: String,
    },
    HardlinkBlocked {
        path: String,
        target: String,
    },
    QuotaExceeded {
        kind: QuotaKind,
        limit: u64,
        observed: u64,
    },
    RootEscape {
        root: PathBuf,
        path: PathBuf,
    },
    MotwPropagationFailed {
        path: PathBuf,
        message: String,
    },
    UnsupportedFormat,
    CorruptArchive,
    Io,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerResponse {
    Entries(Vec<EntryMetadata>),
    Extracted(ExtractSummary),
    SelfTest(SandboxSelfTestReport),
    Error {
        kind: WorkerErrorKind,
        message: String,
    },
}

impl WorkerResponse {
    #[must_use]
    pub fn from_error(err: &FastZipError) -> Self {
        let kind = match err {
            FastZipError::InvalidPath(path_err) => WorkerErrorKind::InvalidPath(path_err.clone()),
            FastZipError::SymlinkBlocked { path, target } => WorkerErrorKind::SymlinkBlocked {
                path: path.clone(),
                target: target.clone(),
            },
            FastZipError::HardlinkBlocked { path, target } => WorkerErrorKind::HardlinkBlocked {
                path: path.clone(),
                target: target.clone(),
            },
            FastZipError::QuotaExceeded {
                kind,
                limit,
                observed,
            } => WorkerErrorKind::QuotaExceeded {
                kind: *kind,
                limit: *limit,
                observed: *observed,
            },
            FastZipError::RootEscape { root, path } => WorkerErrorKind::RootEscape {
                root: root.clone(),
                path: path.clone(),
            },
            FastZipError::MotwPropagationFailed { path, source } => {
                WorkerErrorKind::MotwPropagationFailed {
                    path: path.clone(),
                    message: source.to_string(),
                }
            }
            FastZipError::UnsupportedFormat(_) => WorkerErrorKind::UnsupportedFormat,
            FastZipError::CorruptArchive { .. } => WorkerErrorKind::CorruptArchive,
            FastZipError::Io(_) => WorkerErrorKind::Io,
        };
        Self::Error {
            kind,
            message: err.to_string(),
        }
    }

    #[must_use]
    pub fn into_fastzip_error(kind: WorkerErrorKind, message: String) -> FastZipError {
        match kind {
            WorkerErrorKind::InvalidPath(path_err) => FastZipError::InvalidPath(path_err),
            WorkerErrorKind::SymlinkBlocked { path, target } => {
                FastZipError::SymlinkBlocked { path, target }
            }
            WorkerErrorKind::HardlinkBlocked { path, target } => {
                FastZipError::HardlinkBlocked { path, target }
            }
            WorkerErrorKind::QuotaExceeded {
                kind,
                limit,
                observed,
            } => FastZipError::QuotaExceeded {
                kind,
                limit,
                observed,
            },
            WorkerErrorKind::RootEscape { root, path } => FastZipError::RootEscape { root, path },
            WorkerErrorKind::MotwPropagationFailed {
                path,
                message: source_msg,
            } => FastZipError::MotwPropagationFailed {
                path,
                source: io::Error::other(source_msg),
            },
            WorkerErrorKind::UnsupportedFormat => FastZipError::UnsupportedFormat(message),
            WorkerErrorKind::CorruptArchive => FastZipError::CorruptArchive { context: message },
            WorkerErrorKind::Io => FastZipError::Io(io::Error::other(message)),
        }
    }
}

/// Writes a length-prefixed JSON IPC frame to `writer`.
///
/// # Errors
///
/// Returns an error if serialization fails, the payload exceeds [`MAX_IPC_FRAME_BYTES`],
/// or writing to `writer` fails.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    let payload = serde_json::to_vec(value).map_err(|err| {
        FastZipError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC serialize error: {err}"),
        ))
    })?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(FastZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("IPC frame too large: {} bytes", payload.len()),
        )));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        FastZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame length exceeds u32",
        ))
    })?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a bounded length-prefixed JSON IPC frame from `reader`.
///
/// # Errors
///
/// Returns an error on EOF, oversized frames, I/O errors, or invalid JSON.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(FastZipError::CorruptArchive {
            context: format!("invalid IPC frame length: {len}"),
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|err| FastZipError::CorruptArchive {
        context: format!("invalid IPC JSON frame: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn roundtrip_error(err: &FastZipError) -> FastZipError {
        let resp = WorkerResponse::from_error(err);
        let mut buf = Vec::new();
        write_frame(&mut buf, &resp).expect("serialize error frame");
        let mut cursor = Cursor::new(buf);
        let decoded: WorkerResponse = read_frame(&mut cursor).expect("deserialize error frame");
        match decoded {
            WorkerResponse::Error { kind, message } => {
                WorkerResponse::into_fastzip_error(kind, message)
            }
            other => panic!("expected WorkerResponse::Error, got {other:?}"),
        }
    }

    #[test]
    fn roundtrip_preserves_invalid_path_variants() {
        let cases = [
            PathValidationError::ParentTraversal,
            PathValidationError::AlternateDataStream,
            PathValidationError::ReservedWindowsName {
                component: "CON.txt".to_owned(),
            },
            PathValidationError::UnicodeSpoofing { code_point: 0x202E },
        ];
        for expected in cases {
            let err = FastZipError::InvalidPath(expected.clone());
            match roundtrip_error(&err) {
                FastZipError::InvalidPath(actual) => assert_eq!(actual, expected),
                other => panic!("expected InvalidPath({expected:?}), got {other:?}"),
            }
        }
    }

    #[test]
    fn roundtrip_preserves_motw_propagation_failed() {
        let target = PathBuf::from("payload.exe");
        let err = FastZipError::MotwPropagationFailed {
            path: target.clone(),
            source: io::Error::new(io::ErrorKind::PermissionDenied, "ADS write blocked"),
        };
        match roundtrip_error(&err) {
            FastZipError::MotwPropagationFailed { path, source } => {
                assert_eq!(path, target);
                assert!(source.to_string().contains("ADS write blocked"));
            }
            other => panic!("expected MotwPropagationFailed, got {other:?}"),
        }
    }
}
