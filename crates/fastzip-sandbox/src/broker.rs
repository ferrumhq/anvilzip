use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fastzip_formats::ExtractReport;
use fastzip_guard::{ExtractionPolicy, read_motw};
use fastzip_types::{ArchiveFormat, EntryMetadata, FastZipError, Result, SafeRelativePath};
use tracing::warn;

use crate::WORKER_FLAG;
use crate::ipc::{
    ExtractionPolicyDto, MAX_IPC_LIST_ENTRIES, SandboxPolicy, SandboxSelfTestReport,
    WorkerEnvelope, WorkerErrorKind, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use crate::platform::spawn_sandboxed_worker;

/// Default per-worker memory ceiling (1 GiB) enforced by the OS sandbox where supported.
pub const DEFAULT_WORKER_MEMORY_LIMIT_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub worker_executable: Option<PathBuf>,
    pub worker_args: Vec<String>,
    pub memory_limit_bytes: u64,
    pub max_list_entries: usize,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            worker_executable: None,
            worker_args: vec![WORKER_FLAG.to_owned()],
            memory_limit_bytes: DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
            max_list_entries: MAX_IPC_LIST_ENTRIES,
        }
    }
}

impl SandboxConfig {
    #[must_use]
    pub fn with_worker_binary(executable: PathBuf) -> Self {
        Self {
            worker_executable: Some(executable),
            ..Self::default()
        }
    }
}

/// Host-side coordinator that spawns an isolated OS-sandboxed worker process for every
/// untrusted archive operation and communicates with it over bounded length-prefixed JSON IPC.
#[derive(Debug, Clone, Default)]
pub struct Broker {
    config: SandboxConfig,
}

impl Broker {
    #[must_use]
    pub const fn new(config: SandboxConfig) -> Self {
        Self { config }
    }

    /// Lists entries in `archive_path` inside an isolated read-only worker process.
    ///
    /// # Errors
    ///
    /// Returns validation, format, sandbox, IPC, or I/O errors.
    pub fn list(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        password: Option<String>,
    ) -> Result<Vec<EntryMetadata>> {
        let canonical_archive = fs::canonicalize(archive_path)?;
        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_archive.clone()],
                write_paths: Vec::new(),
                allow_network: false,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::List {
                archive_path: canonical_archive,
                format,
                password,
            },
        };

        let max_entries = self.config.max_list_entries;
        self.execute_with(&mut envelope, |stdout| {
            read_list_stream(stdout, max_entries)
        })
    }

    /// Extracts all entries from `archive_path` into `dest_root` inside an isolated worker,
    /// forwarding Windows Mark-of-the-Web metadata from the broker when enabled in `policy`.
    ///
    /// # Errors
    ///
    /// Returns security policy, quota, MoTW, format, sandbox, IPC, or I/O errors.
    pub fn extract(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<String>,
    ) -> Result<ExtractReport> {
        let canonical_archive = fs::canonicalize(archive_path)?;
        fs::create_dir_all(dest_root)?;
        let canonical_dest = fs::canonicalize(dest_root)?;

        let source_motw_raw = if policy.propagate_motw {
            read_motw(&canonical_archive)?.map(|tag| tag.as_str().to_owned())
        } else {
            None
        };

        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_archive.clone()],
                write_paths: vec![canonical_dest.clone()],
                allow_network: false,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::Extract {
                archive_path: canonical_archive,
                format,
                dest_root: canonical_dest,
                policy: ExtractionPolicyDto::from(policy),
                password,
                target: None,
                source_motw_raw,
            },
        };

        match self.execute(&mut envelope)? {
            WorkerResponse::Extracted(summary) => Ok(ExtractReport::from(summary)),
            other => Err(unexpected_response("Extracted", &other)),
        }
    }

    /// Extracts a single entry `target` from `archive_path` into `dest_root` inside an
    /// isolated worker, returning the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, security policy, quota, MoTW, format, sandbox, IPC, or I/O errors.
    pub fn extract_one(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        target: &SafeRelativePath,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<String>,
    ) -> Result<u64> {
        let canonical_archive = fs::canonicalize(archive_path)?;
        fs::create_dir_all(dest_root)?;
        let canonical_dest = fs::canonicalize(dest_root)?;

        let source_motw_raw = if policy.propagate_motw {
            read_motw(&canonical_archive)?.map(|tag| tag.as_str().to_owned())
        } else {
            None
        };

        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_archive.clone()],
                write_paths: vec![canonical_dest.clone()],
                allow_network: false,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::Extract {
                archive_path: canonical_archive,
                format,
                dest_root: canonical_dest,
                policy: ExtractionPolicyDto::from(policy),
                password,
                target: Some(target.clone()),
                source_motw_raw,
            },
        };

        match self.execute(&mut envelope)? {
            WorkerResponse::Extracted(summary) => Ok(summary.bytes_written),
            other => Err(unexpected_response("Extracted", &other)),
        }
    }

    /// Spawns a locked-down worker with no allowed filesystem paths and no network access
    /// to verify that OS-level isolation primitives are actively enforced.
    ///
    /// # Errors
    ///
    /// Returns sandbox, IPC, or I/O errors if the worker cannot be spawned or fails to reply.
    pub fn self_test(&self, forbidden_path: Option<&Path>) -> Result<SandboxSelfTestReport> {
        let forbidden = forbidden_path.map(fs::canonicalize).transpose()?;
        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: Vec::new(),
                write_paths: Vec::new(),
                allow_network: false,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::SelfTest {
                forbidden_path: forbidden,
                allowed_write_dir: None,
            },
        };

        match self.execute(&mut envelope)? {
            WorkerResponse::SelfTest(report) => Ok(report),
            other => Err(unexpected_response("SelfTest", &other)),
        }
    }

    /// Spawns a worker configured with write access to `dest_root` (matching extraction mode)
    /// and verifies it can write inside `dest_root` while remaining blocked from reading
    /// `forbidden_path` outside `dest_root`, spawning processes, or opening network sockets.
    ///
    /// # Errors
    ///
    /// Returns sandbox, IPC, or I/O errors if the paths cannot be canonicalized or the worker fails.
    pub fn self_test_extract_isolation(
        &self,
        dest_root: &Path,
        forbidden_path: &Path,
    ) -> Result<SandboxSelfTestReport> {
        fs::create_dir_all(dest_root)?;
        let canonical_dest = fs::canonicalize(dest_root)?;
        let canonical_forbidden = fs::canonicalize(forbidden_path)?;
        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: Vec::new(),
                write_paths: vec![canonical_dest.clone()],
                allow_network: false,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::SelfTest {
                forbidden_path: Some(canonical_forbidden),
                allowed_write_dir: Some(canonical_dest),
            },
        };

        match self.execute(&mut envelope)? {
            WorkerResponse::SelfTest(report) => Ok(report),
            other => Err(unexpected_response("SelfTest", &other)),
        }
    }

    fn execute(&self, envelope: &mut WorkerEnvelope) -> Result<WorkerResponse> {
        self.execute_with(envelope, |mut stdout| {
            match read_frame::<_, WorkerResponse>(&mut stdout)? {
                WorkerResponse::Error { kind, message } => {
                    Ok(WorkerOutcome::WorkerError { kind, message })
                }
                other => Ok(WorkerOutcome::Ok(other)),
            }
        })
    }

    fn execute_with<T, F>(&self, envelope: &mut WorkerEnvelope, read_response: F) -> Result<T>
    where
        F: FnOnce(&mut dyn io::Read) -> Result<WorkerOutcome<T>>,
    {
        let executable = match &self.config.worker_executable {
            Some(path) => path.clone(),
            None => std::env::current_exe()?,
        };

        let mut worker =
            spawn_sandboxed_worker(&executable, &self.config.worker_args, &envelope.sandbox)?;
        envelope.inherited_handles = std::mem::take(&mut worker.inherited_handles);

        if let Err(err) = write_frame(&mut worker.stdin, envelope) {
            if let Err(wait_err) = worker.wait() {
                warn!(error = %wait_err, "failed to reap worker after IPC write failure");
            }
            return Err(err);
        }

        let response_res = read_response(&mut worker.stdout);
        let exit_res = worker.wait();

        match response_res {
            Ok(WorkerOutcome::WorkerError { kind, message }) => {
                if let Err(wait_err) = exit_res {
                    warn!(error = %wait_err, "failed to reap worker after error response");
                }
                Err(WorkerResponse::into_fastzip_error(kind, message))
            }
            Ok(WorkerOutcome::ProtocolError(err)) => {
                if let Err(wait_err) = exit_res {
                    warn!(error = %wait_err, "failed to reap worker after IPC protocol error");
                }
                Err(err)
            }
            Ok(WorkerOutcome::Ok(value)) => {
                let exit_code = exit_res?;
                if exit_code != 0 {
                    return Err(FastZipError::Io(io::Error::other(format!(
                        "sandbox worker exited with status {exit_code}"
                    ))));
                }
                Ok(value)
            }
            Err(read_err) => match exit_res {
                Ok(exit_code) if exit_code != 0 => Err(FastZipError::Io(io::Error::other(
                    format!("sandbox worker terminated abnormally (exit {exit_code}): {read_err}"),
                ))),
                Ok(_) => Err(read_err),
                Err(wait_err) => {
                    warn!(error = %wait_err, "failed to reap worker after IPC read failure");
                    Err(read_err)
                }
            },
        }
    }
}

pub(crate) enum WorkerOutcome<T> {
    Ok(T),
    WorkerError {
        kind: WorkerErrorKind,
        message: String,
    },
    ProtocolError(FastZipError),
}

pub(crate) fn read_list_stream<R: io::Read>(
    mut reader: R,
    max_entries: usize,
) -> Result<WorkerOutcome<Vec<EntryMetadata>>> {
    let mut entries = Vec::new();
    loop {
        match read_frame::<_, WorkerResponse>(&mut reader)? {
            WorkerResponse::EntriesChunk {
                entries: chunk,
                done,
            } => {
                if chunk.is_empty() && !done {
                    return Ok(WorkerOutcome::ProtocolError(FastZipError::CorruptArchive {
                        context: "sandbox worker sent empty non-final list chunk".to_owned(),
                    }));
                }
                let new_total = entries.len().saturating_add(chunk.len());
                if new_total > max_entries {
                    return Ok(WorkerOutcome::ProtocolError(FastZipError::CorruptArchive {
                        context: format!(
                            "sandbox worker exceeded IPC list entry limit ({new_total} > {max_entries})"
                        ),
                    }));
                }
                entries.extend(chunk);
                if done {
                    return Ok(WorkerOutcome::Ok(entries));
                }
            }
            WorkerResponse::Error { kind, message } => {
                return Ok(WorkerOutcome::WorkerError { kind, message });
            }
            other => {
                return Ok(WorkerOutcome::ProtocolError(unexpected_response(
                    "EntriesChunk",
                    &other,
                )));
            }
        }
    }
}

fn unexpected_response(expected: &str, actual: &WorkerResponse) -> FastZipError {
    FastZipError::CorruptArchive {
        context: format!("unexpected sandbox worker response: expected {expected}, got {actual:?}"),
    }
}
