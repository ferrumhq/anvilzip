use std::io::{self, Read, Write};
use std::path::PathBuf;

use anvilzip_formats::ExtractReport;
use anvilzip_guard::{ConflictPolicy, DiskReservePolicy, ExtractionPolicy};
use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryMetadata, Result, SafeRelativePath};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

mod error;
pub use error::{IpcIoErrorKind, WorkerErrorKind};

/// Hard upper bound on a single IPC JSON frame (16 MiB) to stop OOM attacks from a
/// compromised worker process.
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of entries packed into a single streaming `EntriesChunk` frame.
pub const MAX_LIST_CHUNK_ENTRIES: usize = 1024;

/// Default upper bound on total entries accepted by the broker across all streaming list chunks.
pub const MAX_IPC_LIST_ENTRIES: usize = 2_000_000;

/// Soft byte ceiling per serialized `EntriesChunk` frame before splitting into smaller chunks.
const MAX_LIST_CHUNK_FRAME_BYTES: usize = MAX_IPC_FRAME_BYTES / 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub memory_limit_bytes: u64,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub allow_network: bool,
    #[serde(default)]
    pub allow_degraded_sandbox: bool,
}

impl SandboxPolicy {
    /// Resolves an unavailable OS sandbox mechanism according to `allow_degraded_sandbox`.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::SandboxUnavailable`] when `allow_degraded_sandbox` is `false`.
    pub fn handle_unavailable(&self, reason: String) -> Result<Option<String>> {
        if self.allow_degraded_sandbox {
            Ok(Some(reason))
        } else {
            Err(AnvilZipError::SandboxUnavailable { reason })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractionPolicyDto {
    pub max_entry_bytes: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub max_entries: Option<u64>,
    pub max_compression_ratio: Option<u64>,
    pub ratio_check_min_bytes: u64,
    #[serde(default)]
    pub disk_reserve: DiskReservePolicy,
    pub allow_symlinks: bool,
    pub allow_hardlinks: bool,
    pub propagate_motw: bool,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
}

impl From<&ExtractionPolicy> for ExtractionPolicyDto {
    fn from(policy: &ExtractionPolicy) -> Self {
        Self {
            max_entry_bytes: policy.max_entry_bytes,
            max_total_bytes: policy.max_total_bytes,
            max_entries: policy.max_entries,
            max_compression_ratio: policy.max_compression_ratio,
            ratio_check_min_bytes: policy.ratio_check_min_bytes,
            disk_reserve: policy.disk_reserve,
            allow_symlinks: policy.allow_symlinks,
            allow_hardlinks: policy.allow_hardlinks,
            propagate_motw: policy.propagate_motw,
            conflict_policy: policy.conflict_policy,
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
            disk_reserve: dto.disk_reserve,
            allow_symlinks: dto.allow_symlinks,
            allow_hardlinks: dto.allow_hardlinks,
            propagate_motw: dto.propagate_motw,
            conflict_policy: dto.conflict_policy,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp_detail: Option<String>,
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
        #[serde(default)]
        min_free_bytes: Option<u64>,
        #[serde(default)]
        report_progress: bool,
    },
    SelfTest {
        forbidden_path: Option<PathBuf>,
        #[serde(default)]
        allowed_write_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerResponse {
    EntriesChunk {
        entries: Vec<EntryMetadata>,
        done: bool,
    },
    Progress(ExtractSummary),
    Extracted(ExtractSummary),
    SelfTest(SandboxSelfTestReport),
    Error {
        kind: WorkerErrorKind,
        message: String,
    },
}

impl WorkerResponse {
    #[must_use]
    pub fn from_error(err: &AnvilZipError) -> Self {
        Self::Error {
            kind: WorkerErrorKind::from_anvilzip_error(err),
            message: err.to_string(),
        }
    }

    #[must_use]
    pub fn into_anvilzip_error(kind: WorkerErrorKind, message: String) -> AnvilZipError {
        kind.into_anvilzip_error(message)
    }
}

#[derive(Serialize)]
enum EntriesChunkRef<'a> {
    EntriesChunk {
        entries: &'a [EntryMetadata],
        done: bool,
    },
}

fn serialize_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|err| {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC serialize error: {err}"),
        ))
    })
}

fn write_raw_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("IPC frame too large: {} bytes", payload.len()),
        )));
    }
    let len = u32::try_from(payload.len()).map_err(|_| {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame length exceeds u32",
        ))
    })?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Writes a length-prefixed JSON IPC frame to `writer`.
///
/// # Errors
///
/// Returns an error if serialization fails, the payload exceeds [`MAX_IPC_FRAME_BYTES`],
/// or writing to `writer` fails.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    let payload = serialize_frame(value)?;
    write_raw_frame(writer, &payload)
}

/// Streams `entries` as one or more [`WorkerResponse::EntriesChunk`] frames, dynamically
/// shrinking chunks so serialized frames stay well below [`MAX_IPC_FRAME_BYTES`].
///
/// # Errors
///
/// Returns an error if serialization fails, a single entry exceeds [`MAX_IPC_FRAME_BYTES`],
/// or writing to `writer` fails.
pub fn write_entries_chunks<W: Write>(writer: &mut W, entries: &[EntryMetadata]) -> Result<()> {
    write_entries_chunks_with_limits(
        writer,
        entries,
        MAX_LIST_CHUNK_ENTRIES,
        MAX_LIST_CHUNK_FRAME_BYTES,
    )
}

pub(crate) fn write_entries_chunks_with_limits<W: Write>(
    writer: &mut W,
    entries: &[EntryMetadata],
    max_chunk_entries: usize,
    target_frame_bytes: usize,
) -> Result<()> {
    let max_chunk_entries = max_chunk_entries.max(1);
    if entries.is_empty() {
        return write_frame(
            writer,
            &EntriesChunkRef::EntriesChunk {
                entries: &[],
                done: true,
            },
        );
    }

    let mut offset = 0;
    while offset < entries.len() {
        let mut count = (entries.len() - offset).min(max_chunk_entries);
        loop {
            let done = offset + count == entries.len();
            let payload = serialize_frame(&EntriesChunkRef::EntriesChunk {
                entries: &entries[offset..offset + count],
                done,
            })?;
            if payload.len() <= target_frame_bytes || count == 1 {
                write_raw_frame(writer, &payload)?;
                offset += count;
                break;
            }
            count /= 2;
        }
    }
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
        return Err(AnvilZipError::CorruptArchive {
            context: format!("invalid IPC frame length: {len}"),
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|err| AnvilZipError::CorruptArchive {
        context: format!("invalid IPC JSON frame: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use anvilzip_types::PathValidationError;

    use super::*;

    fn roundtrip_error(err: &AnvilZipError) -> AnvilZipError {
        let resp = WorkerResponse::from_error(err);
        let mut buf = Vec::new();
        write_frame(&mut buf, &resp).expect("serialize error frame");
        let mut cursor = Cursor::new(buf);
        let decoded: WorkerResponse = read_frame(&mut cursor).expect("deserialize error frame");
        match decoded {
            WorkerResponse::Error { kind, message } => {
                WorkerResponse::into_anvilzip_error(kind, message)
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
            let err = AnvilZipError::InvalidPath(expected.clone());
            match roundtrip_error(&err) {
                AnvilZipError::InvalidPath(actual) => assert_eq!(actual, expected),
                other => panic!("expected InvalidPath({expected:?}), got {other:?}"),
            }
        }
    }

    #[test]
    fn roundtrip_preserves_motw_propagation_failed() {
        let target = PathBuf::from("payload.exe");
        let err = AnvilZipError::MotwPropagationFailed {
            path: target.clone(),
            source: io::Error::new(io::ErrorKind::PermissionDenied, "ADS write blocked"),
        };
        match roundtrip_error(&err) {
            AnvilZipError::MotwPropagationFailed { path, source } => {
                assert_eq!(path, target);
                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
                assert!(source.to_string().contains("ADS write blocked"));
            }
            other => panic!("expected MotwPropagationFailed, got {other:?}"),
        }
    }

    #[test]
    fn roundtrip_preserves_password_and_io_errors() {
        use io::ErrorKind as K;
        assert!(matches!(
            roundtrip_error(&AnvilZipError::PasswordRequired),
            AnvilZipError::PasswordRequired
        ));
        assert!(matches!(
            roundtrip_error(&AnvilZipError::InvalidPassword),
            AnvilZipError::InvalidPassword
        ));
        for expected in [
            K::NotFound,
            K::PermissionDenied,
            K::AlreadyExists,
            K::InvalidInput,
            K::InvalidData,
            K::TimedOut,
            K::Interrupted,
            K::UnexpectedEof,
            K::Other,
        ] {
            let err = AnvilZipError::Io(io::Error::new(expected, "worker io failure"));
            match roundtrip_error(&err) {
                AnvilZipError::Io(actual) => {
                    assert_eq!(actual.kind(), expected);
                    assert!(actual.to_string().contains("worker io failure"));
                }
                other => panic!("expected Io({expected:?}), got {other:?}"),
            }
        }
        let unmapped = AnvilZipError::Io(io::Error::new(K::BrokenPipe, "pipe closed"));
        assert!(matches!(roundtrip_error(&unmapped), AnvilZipError::Io(a) if a.kind() == K::Other));
    }

    #[test]
    fn roundtrip_preserves_sandbox_unavailable() {
        let reason =
            "Landlock LSM unavailable (EOPNOTSUPP, errno 95: Operation not supported)".to_owned();
        let err = AnvilZipError::SandboxUnavailable {
            reason: reason.clone(),
        };
        match roundtrip_error(&err) {
            AnvilZipError::SandboxUnavailable { reason: actual } => assert_eq!(actual, reason),
            other => panic!("expected SandboxUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn roundtrip_preserves_file_already_exists_and_conflict_policy() {
        let target = PathBuf::from("docs/report.txt");
        let err = AnvilZipError::FileAlreadyExists {
            path: target.clone(),
        };
        match roundtrip_error(&err) {
            AnvilZipError::FileAlreadyExists { path } => assert_eq!(path, target),
            other => panic!("expected FileAlreadyExists, got {other:?}"),
        }

        for policy_kind in [
            ConflictPolicy::Fail,
            ConflictPolicy::Skip,
            ConflictPolicy::Overwrite,
        ] {
            let policy = ExtractionPolicy {
                conflict_policy: policy_kind,
                ..ExtractionPolicy::default()
            };
            let dto = ExtractionPolicyDto::from(&policy);
            let encoded = serde_json::to_vec(&dto).expect("serialize policy dto");
            let decoded: ExtractionPolicyDto =
                serde_json::from_slice(&encoded).expect("deserialize policy dto");
            assert_eq!(ExtractionPolicy::from(decoded), policy);
        }

        let disk_err = AnvilZipError::QuotaExceeded {
            kind: anvilzip_types::QuotaKind::DiskSpaceReserve,
            limit: 1024 * 1024 * 1024,
            observed: 512 * 1024,
        };
        assert!(matches!(
            roundtrip_error(&disk_err),
            AnvilZipError::QuotaExceeded {
                kind: anvilzip_types::QuotaKind::DiskSpaceReserve,
                limit: 1_073_741_824,
                observed: 524_288,
            }
        ));
    }

    #[test]
    fn sandbox_policy_unavailable_fails_closed_unless_degraded_allowed() {
        let strict = SandboxPolicy {
            memory_limit_bytes: 0,
            read_paths: Vec::new(),
            write_paths: Vec::new(),
            allow_network: false,
            allow_degraded_sandbox: false,
        };
        let reason = "seccomp-bpf unavailable (EINVAL, errno 22: Invalid argument)".to_owned();
        match strict.handle_unavailable(reason.clone()) {
            Err(AnvilZipError::SandboxUnavailable { reason: actual }) => {
                assert_eq!(actual, reason);
            }
            other => panic!("expected fail-closed SandboxUnavailable, got {other:?}"),
        }

        let degraded = SandboxPolicy {
            allow_degraded_sandbox: true,
            ..strict
        };
        assert_eq!(
            degraded
                .handle_unavailable(reason.clone())
                .expect("degraded mode allows fallback"),
            Some(reason)
        );

        let legacy_json =
            r#"{"memory_limit_bytes":0,"read_paths":[],"write_paths":[],"allow_network":false}"#;
        let parsed: SandboxPolicy =
            serde_json::from_str(legacy_json).expect("deserialize legacy SandboxPolicy");
        assert!(!parsed.allow_degraded_sandbox);
    }

    #[test]
    fn sandbox_status_roundtrips_diagnostic_details() {
        let minimal = SandboxStatus {
            platform: "linux".to_owned(),
            landlock_active: true,
            seccomp_active: true,
            ..SandboxStatus::default()
        };
        let minimal_json = serde_json::to_string(&minimal).expect("serialize minimal status");
        assert!(!minimal_json.contains("landlock_detail"));
        assert!(!minimal_json.contains("seccomp_detail"));

        let degraded = SandboxStatus {
            platform: "linux".to_owned(),
            landlock_active: false,
            seccomp_active: false,
            landlock_detail: Some("Landlock LSM unavailable (ENOSYS, errno 38)".to_owned()),
            seccomp_detail: Some("seccomp-bpf unavailable (EINVAL, errno 22)".to_owned()),
            ..SandboxStatus::default()
        };
        let resp = WorkerResponse::SelfTest(SandboxSelfTestReport {
            status: degraded.clone(),
            ..SandboxSelfTestReport::default()
        });
        let mut buf = Vec::new();
        write_frame(&mut buf, &resp).expect("serialize self-test response");
        let mut cursor = Cursor::new(buf);
        let decoded: WorkerResponse = read_frame(&mut cursor).expect("deserialize self-test");
        match decoded {
            WorkerResponse::SelfTest(report) => assert_eq!(report.status, degraded),
            other => panic!("expected SelfTest response, got {other:?}"),
        }
    }
}
