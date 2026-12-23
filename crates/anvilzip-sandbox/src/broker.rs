use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_formats::ExtractReport;
use anvilzip_guard::{DiskReservePolicy, ExtractionPolicy, compute_adaptive_reserve, read_motw};
use anvilzip_types::{ArchiveFormat, EntryMetadata, Result, SafeRelativePath};
use tracing::warn;

use crate::WORKER_FLAG;
use crate::cancel::{CancelHandle, cancelled_error};
use crate::ipc::{
    ExtractSummary, ExtractionPolicyDto, MAX_IPC_LIST_ENTRIES, SandboxPolicy,
    SandboxSelfTestReport, WorkerEnvelope, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use crate::platform::{query_volume_space, spawn_sandboxed_worker};

mod staging;
mod stream;
use self::staging::StagingDir;
use crate::broker::stream::{
    WorkerOutcome, finalize_worker_outcome, read_extract_stream, read_list_stream,
    unexpected_response,
};

/// Default per-worker memory ceiling (1 GiB) enforced by the OS sandbox where supported.
pub const DEFAULT_WORKER_MEMORY_LIMIT_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub worker_executable: Option<PathBuf>,
    pub worker_args: Vec<String>,
    pub memory_limit_bytes: u64,
    pub max_list_entries: usize,
    pub allow_degraded_sandbox: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            worker_executable: None,
            worker_args: vec![WORKER_FLAG.to_owned()],
            memory_limit_bytes: DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
            max_list_entries: MAX_IPC_LIST_ENTRIES,
            allow_degraded_sandbox: false,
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
        self.list_with_cancel(archive_path, format, password, None)
    }

    /// Lists entries in `archive_path` inside an isolated read-only worker process,
    /// supporting immediate termination via `cancel`.
    ///
    /// # Errors
    ///
    /// Returns validation, format, sandbox, cancellation (`Interrupted`), IPC, or I/O errors.
    pub fn list_with_cancel(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        password: Option<String>,
        cancel: Option<&CancelHandle>,
    ) -> Result<Vec<EntryMetadata>> {
        let canonical_archive = fs::canonicalize(archive_path)?;
        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_archive.clone()],
                write_paths: Vec::new(),
                allow_network: false,
                allow_degraded_sandbox: self.config.allow_degraded_sandbox,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::List {
                archive_path: canonical_archive,
                format,
                password,
            },
        };

        let max_entries = self.config.max_list_entries;
        self.execute_with(&mut envelope, cancel, |stdout| {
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
        let (report, _) = self.extract_staged(
            archive_path,
            format,
            dest_root,
            policy,
            password,
            None,
            None,
            None,
        )?;
        Ok(report)
    }

    /// Extracts all entries from `archive_path` into `dest_root`, streaming throttled
    /// progress updates to `on_progress` and supporting immediate cancellation via `cancel`.
    ///
    /// # Errors
    ///
    /// Returns security policy, quota, MoTW, format, cancellation (`Interrupted`), sandbox,
    /// IPC, or I/O errors.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_with_progress<F>(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<String>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<ExtractReport>
    where
        F: FnMut(ExtractSummary),
    {
        let (report, _) = self.extract_staged(
            archive_path,
            format,
            dest_root,
            policy,
            password,
            None,
            cancel,
            Some(&mut on_progress),
        )?;
        Ok(report)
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
        let (_, bytes_written) = self.extract_staged(
            archive_path,
            format,
            dest_root,
            policy,
            password,
            Some(target.clone()),
            None,
            None,
        )?;
        Ok(bytes_written)
    }

    /// Extracts a single entry `target` from `archive_path` into `dest_root`, streaming
    /// throttled progress updates to `on_progress` and supporting cancellation via `cancel`.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, security policy, quota, MoTW, format, cancellation (`Interrupted`),
    /// sandbox, IPC, or I/O errors.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_one_with_progress<F>(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        target: &SafeRelativePath,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<String>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(ExtractSummary),
    {
        let (_, bytes_written) = self.extract_staged(
            archive_path,
            format,
            dest_root,
            policy,
            password,
            Some(target.clone()),
            cancel,
            Some(&mut on_progress),
        )?;
        Ok(bytes_written)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_staged(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<String>,
        target: Option<SafeRelativePath>,
        cancel: Option<&CancelHandle>,
        on_progress: Option<&mut dyn FnMut(ExtractSummary)>,
    ) -> Result<(ExtractReport, u64)> {
        if cancel.is_some_and(CancelHandle::is_cancelled) {
            return Err(cancelled_error());
        }
        let canonical_archive = fs::canonicalize(archive_path)?;
        fs::create_dir_all(dest_root)?;
        let canonical_dest = fs::canonicalize(dest_root)?;

        let source_motw_raw = if policy.propagate_motw {
            read_motw(&canonical_archive)?.map(|tag| tag.as_str().to_owned())
        } else {
            None
        };

        let staging = StagingDir::create_in(&canonical_dest)?;
        let staging_path = staging.path().to_path_buf();
        let min_free_bytes = resolve_min_free_bytes(policy.disk_reserve, &canonical_dest);
        let report_progress = on_progress.is_some();

        let mut envelope = WorkerEnvelope {
            sandbox: SandboxPolicy {
                memory_limit_bytes: self.config.memory_limit_bytes,
                read_paths: vec![canonical_archive.clone()],
                write_paths: vec![staging_path.clone()],
                allow_network: false,
                allow_degraded_sandbox: self.config.allow_degraded_sandbox,
            },
            inherited_handles: Vec::new(),
            request: WorkerRequest::Extract {
                archive_path: canonical_archive,
                format,
                dest_root: staging_path,
                policy: ExtractionPolicyDto::from(policy),
                password,
                target,
                source_motw_raw,
                min_free_bytes,
                report_progress,
            },
        };

        let summary = self.execute_with(&mut envelope, cancel, |stdout| {
            read_extract_stream(stdout, on_progress)
        })?;
        let bytes = summary.bytes_written;
        let result = (ExtractReport::from(summary), bytes);

        // Worker has already exited and its temporary ACL grant has been revoked;
        // commit validated staging entries into `canonical_dest`.
        staging.commit_to(&canonical_dest, policy.conflict_policy)?;
        Ok(result)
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
                allow_degraded_sandbox: true,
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
                allow_degraded_sandbox: true,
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
        self.execute_with(envelope, None, |mut stdout| {
            match read_frame::<_, WorkerResponse>(&mut stdout)? {
                WorkerResponse::Error { kind, message } => {
                    Ok(WorkerOutcome::WorkerError { kind, message })
                }
                other => Ok(WorkerOutcome::Ok(other)),
            }
        })
    }

    fn execute_with<T, F>(
        &self,
        envelope: &mut WorkerEnvelope,
        cancel: Option<&CancelHandle>,
        read_response: F,
    ) -> Result<T>
    where
        F: FnOnce(&mut dyn io::Read) -> Result<WorkerOutcome<T>>,
    {
        if cancel.is_some_and(CancelHandle::is_cancelled) {
            return Err(cancelled_error());
        }

        let executable = match &self.config.worker_executable {
            Some(path) => path.clone(),
            None => std::env::current_exe()?,
        };

        let mut worker =
            spawn_sandboxed_worker(&executable, &self.config.worker_args, &envelope.sandbox)?;
        envelope.inherited_handles = std::mem::take(&mut worker.inherited_handles);

        let cancel_guard = cancel.and_then(|c| worker.killer().map(|k| c.register(k)));

        if let Err(err) = write_frame(&mut worker.stdin, envelope) {
            drop(cancel_guard);
            if let Err(wait_err) = worker.terminate_and_wait() {
                warn!(error = %wait_err, "failed to terminate worker after IPC write failure");
            }
            if cancel.is_some_and(CancelHandle::is_cancelled) {
                return Err(cancelled_error());
            }
            return Err(err);
        }

        let response_res = read_response(&mut worker.stdout);
        // Clear the active killer before waiting or closing OS handles.
        drop(cancel_guard);
        let was_cancelled = cancel.is_some_and(CancelHandle::is_cancelled);
        finalize_worker_outcome(worker, response_res, was_cancelled)
    }
}

fn resolve_min_free_bytes(reserve: DiskReservePolicy, dest_dir: &Path) -> Option<u64> {
    match reserve {
        DiskReservePolicy::Disabled | DiskReservePolicy::FixedBytes(0) => None,
        DiskReservePolicy::FixedBytes(bytes) => Some(bytes),
        DiskReservePolicy::Auto => match query_volume_space(dest_dir) {
            Ok(space) => {
                let reserve_bytes = compute_adaptive_reserve(space.total_bytes);
                (reserve_bytes > 0).then_some(reserve_bytes)
            }
            Err(err) => {
                warn!(
                    path = %dest_dir.display(),
                    error = %err,
                    "failed to query volume size for adaptive disk reserve; skipping check"
                );
                None
            }
        },
    }
}
