use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use anvilzip_formats::ExtractReport;
use anvilzip_guard::{DiskReservePolicy, ExtractionPolicy, compute_adaptive_reserve, read_motw};
use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryMetadata, Result, SafeRelativePath};
use tracing::warn;
use zeroize::Zeroizing;

use crate::WORKER_FLAG;
use crate::cancel::{CancelHandle, cancelled_error};
use crate::ipc::{
    ExtractSummary, ExtractionPolicyDto, MAX_IPC_LIST_ENTRIES, SandboxPolicy,
    SandboxSelfTestReport, WorkerEnvelope, WorkerRequest, WorkerResponse, read_frame, write_frame,
};
use crate::platform::{query_volume_space, spawn_sandboxed_worker};

mod audio;
mod image;
pub(crate) mod staging;
mod staging_names;
mod stream;
pub use self::audio::AudioPreview;
pub use self::image::ImagePreviewPixels;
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

/// What the worker reports about an archive: its container, entries and raw comment bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveListing {
    pub format: ArchiveFormat,
    pub entries: Vec<EntryMetadata>,
    pub comment: Option<Vec<u8>>,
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
        password: Option<Zeroizing<String>>,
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
        password: Option<Zeroizing<String>>,
        cancel: Option<&CancelHandle>,
    ) -> Result<Vec<EntryMetadata>> {
        self.list_auto_with_cancel(archive_path, Some(format), password, cancel)
            .map(|(_, entries)| entries)
    }

    /// Detects the container format inside an isolated read-only worker process and lists
    /// its entries, returning both the resolved [`ArchiveFormat`] and metadata list.
    ///
    /// # Errors
    ///
    /// Returns validation, format, sandbox, IPC, or I/O errors.
    pub fn list_auto(
        &self,
        archive_path: &Path,
        format_hint: Option<ArchiveFormat>,
        password: Option<Zeroizing<String>>,
    ) -> Result<(ArchiveFormat, Vec<EntryMetadata>)> {
        self.list_auto_with_cancel(archive_path, format_hint, password, None)
    }

    /// Detects the container format inside an isolated read-only worker process and lists
    /// its entries, supporting immediate termination via `cancel`.
    ///
    /// # Errors
    ///
    /// Returns validation, format, sandbox, cancellation (`Interrupted`), IPC, or I/O errors.
    pub fn list_auto_with_cancel(
        &self,
        archive_path: &Path,
        format_hint: Option<ArchiveFormat>,
        password: Option<Zeroizing<String>>,
        cancel: Option<&CancelHandle>,
    ) -> Result<(ArchiveFormat, Vec<EntryMetadata>)> {
        self.list_listing_with_cancel(archive_path, format_hint, password, cancel)
            .map(|listing| (listing.format, listing.entries))
    }

    /// Like [`Broker::list_auto_with_cancel`], also returning the archive comment.
    ///
    /// # Errors
    ///
    /// Returns validation, format, sandbox, cancellation (`Interrupted`), IPC, or I/O errors.
    pub fn list_listing_with_cancel(
        &self,
        archive_path: &Path,
        format_hint: Option<ArchiveFormat>,
        password: Option<Zeroizing<String>>,
        cancel: Option<&CancelHandle>,
    ) -> Result<ArchiveListing> {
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
                format: format_hint,
                password,
            },
        };

        let max_entries = self.config.max_list_entries;
        let reply = self.execute_with(&mut envelope, cancel, |stdout| {
            read_list_stream(stdout, max_entries)
        })?;
        let format = reply
            .format
            .or(format_hint)
            .ok_or_else(|| AnvilZipError::CorruptArchive {
                context: "sandbox worker did not report resolved archive format".to_owned(),
            })?;
        Ok(ArchiveListing {
            format,
            entries: reply.entries,
            comment: reply.comment,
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
        password: Option<Zeroizing<String>>,
    ) -> Result<ExtractReport> {
        self.extract_staged(
            archive_path,
            Some(format),
            dest_root,
            policy,
            password,
            Vec::new(),
            None,
            None,
        )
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
        password: Option<Zeroizing<String>>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<ExtractReport>
    where
        F: FnMut(ExtractSummary),
    {
        self.extract_staged(
            archive_path,
            Some(format),
            dest_root,
            policy,
            password,
            Vec::new(),
            cancel,
            Some(&mut on_progress),
        )
    }

    /// Extracts the selected `targets` from `archive_path` into `dest_root` inside a single
    /// isolated worker process with shared quota accounting.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, security policy, quota, MoTW, format, sandbox, IPC, or I/O errors.
    pub fn extract_many(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        targets: &[SafeRelativePath],
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<Zeroizing<String>>,
    ) -> Result<ExtractReport> {
        if targets.is_empty() {
            return Ok(ExtractReport::default());
        }
        self.extract_staged(
            archive_path,
            Some(format),
            dest_root,
            policy,
            password,
            targets.to_vec(),
            None,
            None,
        )
    }

    /// Extracts the selected `targets` from `archive_path` into `dest_root` inside a single
    /// isolated worker process, streaming throttled progress updates to `on_progress`.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, security policy, quota, MoTW, format, cancellation (`Interrupted`),
    /// sandbox, IPC, or I/O errors.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_many_with_progress<F>(
        &self,
        archive_path: &Path,
        format: ArchiveFormat,
        targets: &[SafeRelativePath],
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<Zeroizing<String>>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<ExtractReport>
    where
        F: FnMut(ExtractSummary),
    {
        if targets.is_empty() {
            return Ok(ExtractReport::default());
        }
        self.extract_staged(
            archive_path,
            Some(format),
            dest_root,
            policy,
            password,
            targets.to_vec(),
            cancel,
            Some(&mut on_progress),
        )
    }

    /// Detects the container format inside an isolated worker and extracts all entries
    /// (when `targets` is empty) or the selected `targets` into `dest_root`, streaming
    /// throttled progress updates to `on_progress`.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, security policy, quota, MoTW, format, cancellation (`Interrupted`),
    /// sandbox, IPC, or I/O errors.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_auto_with_progress<F>(
        &self,
        archive_path: &Path,
        format_hint: Option<ArchiveFormat>,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<Zeroizing<String>>,
        targets: Vec<SafeRelativePath>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<ExtractReport>
    where
        F: FnMut(ExtractSummary),
    {
        self.extract_staged(
            archive_path,
            format_hint,
            dest_root,
            policy,
            password,
            targets,
            cancel,
            Some(&mut on_progress),
        )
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
        password: Option<Zeroizing<String>>,
    ) -> Result<u64> {
        self.extract_staged(
            archive_path,
            Some(format),
            dest_root,
            policy,
            password,
            vec![target.clone()],
            None,
            None,
        )
        .map(|report| report.bytes_written)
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
        password: Option<Zeroizing<String>>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(ExtractSummary),
    {
        self.extract_staged(
            archive_path,
            Some(format),
            dest_root,
            policy,
            password,
            vec![target.clone()],
            cancel,
            Some(&mut on_progress),
        )
        .map(|report| report.bytes_written)
    }

    /// Same as [`Broker::extract_auto_with_progress`], also returning how many files were left
    /// out of `dest_root` because something was already there.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Broker::extract_auto_with_progress`].
    #[allow(clippy::too_many_arguments)]
    pub fn extract_auto_counting_skipped<F>(
        &self,
        archive_path: &Path,
        format_hint: Option<ArchiveFormat>,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<Zeroizing<String>>,
        targets: Vec<SafeRelativePath>,
        cancel: Option<&CancelHandle>,
        mut on_progress: F,
    ) -> Result<(ExtractReport, u64)>
    where
        F: FnMut(ExtractSummary),
    {
        self.extract_staged_counting(
            archive_path,
            format_hint,
            dest_root,
            policy,
            password,
            targets,
            cancel,
            Some(&mut on_progress),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_staged(
        &self,
        archive_path: &Path,
        format: Option<ArchiveFormat>,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<Zeroizing<String>>,
        targets: Vec<SafeRelativePath>,
        cancel: Option<&CancelHandle>,
        on_progress: Option<&mut dyn FnMut(ExtractSummary)>,
    ) -> Result<ExtractReport> {
        self.extract_staged_counting(
            archive_path,
            format,
            dest_root,
            policy,
            password,
            targets,
            cancel,
            on_progress,
        )
        .map(|(report, _)| report)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_staged_counting(
        &self,
        archive_path: &Path,
        format: Option<ArchiveFormat>,
        dest_root: &Path,
        policy: &ExtractionPolicy,
        password: Option<Zeroizing<String>>,
        targets: Vec<SafeRelativePath>,
        cancel: Option<&CancelHandle>,
        on_progress: Option<&mut dyn FnMut(ExtractSummary)>,
    ) -> Result<(ExtractReport, u64)> {
        if cancel.is_some_and(CancelHandle::is_cancelled) {
            return Err(cancelled_error());
        }
        let canonical_archive = fs::canonicalize(archive_path)?;

        let commit_target = prepare_staging_target(dest_root)?;

        let source_motw = if policy.propagate_motw {
            read_motw(&canonical_archive)?
        } else {
            None
        };
        #[cfg(windows)]
        let source_motw_raw = None;
        #[cfg(not(windows))]
        let source_motw_raw = source_motw.as_ref().map(|tag| tag.as_str().to_owned());

        let (staging, reserve_dir) = match &commit_target {
            StagingCommitTarget::NewDir {
                canonical_parent, ..
            } => (StagingDir::create_in(canonical_parent)?, canonical_parent),
            StagingCommitTarget::ExistingDir(canonical_dest) => {
                (StagingDir::create_in(canonical_dest)?, canonical_dest)
            }
        };
        let staging_path = staging.path().to_path_buf();
        let min_free_bytes = resolve_min_free_bytes(policy.disk_reserve, reserve_dir);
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
                targets,
                source_motw_raw,
                min_free_bytes,
                report_progress,
            },
        };

        let summary = self.execute_with(&mut envelope, cancel, |stdout| {
            read_extract_stream(stdout, on_progress)
        })?;
        let report = ExtractReport::from(summary);

        // Worker has already exited and its temporary ACL grant has been revoked;
        // commit validated staging entries (applying trusted broker-side MoTW) into the target.
        let (left, skipped) = match commit_target {
            StagingCommitTarget::NewDir {
                canonical_parent,
                leaf,
            } => staging.commit_as_new_dir(
                &canonical_parent,
                &leaf,
                policy.conflict_policy,
                source_motw.as_ref(),
            )?,
            StagingCommitTarget::ExistingDir(canonical_dest) => staging.commit_to(
                &canonical_dest,
                policy.conflict_policy,
                source_motw.as_ref(),
            )?,
        };
        let report = ExtractReport {
            files_extracted: report.files_extracted.saturating_sub(left.files),
            bytes_written: report.bytes_written.saturating_sub(left.bytes),
            ..report
        };
        Ok((report, skipped))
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
                // Diagnostic self-test must report degraded primitives rather than failing early at spawn.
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
                // Diagnostic self-test must report degraded primitives rather than failing early at spawn.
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
            None => resolve_default_worker_executable()?,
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

enum StagingCommitTarget {
    NewDir {
        canonical_parent: PathBuf,
        leaf: OsString,
    },
    ExistingDir(PathBuf),
}

fn prepare_staging_target(dest_root: &Path) -> Result<StagingCommitTarget> {
    if let Some((parent_dir, leaf)) = split_new_dir_leaf(dest_root) {
        fs::create_dir_all(&parent_dir)?;
        let canonical_parent = fs::canonicalize(&parent_dir)?;
        match fs::symlink_metadata(canonical_parent.join(&leaf)) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(StagingCommitTarget::NewDir {
                    canonical_parent,
                    leaf,
                });
            }
            Ok(_) => {}
            Err(err) => return Err(AnvilZipError::Io(err)),
        }
    }
    fs::create_dir_all(dest_root)?;
    let canonical_dest = fs::canonicalize(dest_root)?;
    Ok(StagingCommitTarget::ExistingDir(canonical_dest))
}

fn split_new_dir_leaf(dest_root: &Path) -> Option<(PathBuf, OsString)> {
    match fs::symlink_metadata(dest_root) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => return None,
    }
    let mut comps = dest_root.components();
    let leaf = match comps.next_back()? {
        Component::Normal(name) => name.to_os_string(),
        _ => return None,
    };
    let parent = comps.as_path();
    let parent_dir = if parent.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        parent.to_path_buf()
    };
    Some((parent_dir, leaf))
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

fn resolve_default_worker_executable() -> io::Result<PathBuf> {
    std::env::current_exe()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_worker_executable_is_current_exe() {
        let resolved = resolve_default_worker_executable().unwrap();
        let current = std::env::current_exe().unwrap();
        assert_eq!(resolved, current);
    }
}
