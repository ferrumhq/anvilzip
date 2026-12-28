use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anvilzip_guard::ExtractionPolicy;
use anvilzip_sandbox::{Broker, CancelHandle, SandboxConfig, SecureTempDir};
use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryKind, EntryMetadata, SafeRelativePath};
use egui::Context;
use tracing::warn;
use zeroize::Zeroizing;

use crate::fs_model::{archive_stem, format_size};
use crate::mutate::{
    ArchiveMutationJobSpec, ArchiveMutationOp, ArchiveMutationOutcome, run_archive_mutation_job,
};
use crate::pack::{PackJobSpec, PackOutcome, run_pack_job};
use crate::viewer::{ViewJobSpec, ViewMode, ViewOutcome, ViewSource, run_view_job};

pub const TOAST_DURATION: Duration = Duration::from_secs(5);

#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExtractJobSpec {
    pub archive_path: PathBuf,
    pub format: Option<ArchiveFormat>,
    pub destination: PathBuf,
    pub smart_subdir: bool,
    pub entries: Vec<SafeRelativePath>,
    pub expected_bytes: Option<u64>,
    pub policy: ExtractionPolicy,
    pub allow_degraded_sandbox: bool,
    pub password: Option<Zeroizing<String>>,
    pub open_destination: bool,
    /// Move the archive to the trash once everything in it has landed.
    pub delete_archive: bool,
}

#[derive(Clone)]
pub struct TestJobSpec {
    pub archive_path: PathBuf,
    pub format: Option<ArchiveFormat>,
    pub expected_bytes: Option<u64>,
    pub password: Option<Zeroizing<String>>,
    pub allow_degraded_sandbox: bool,
}

#[derive(Clone)]
pub struct CopyArchiveJobSpec {
    pub archive_path: PathBuf,
    pub format: ArchiveFormat,
    pub entries: Vec<SafeRelativePath>,
    pub selected_roots: Vec<String>,
    pub expected_bytes: Option<u64>,
    pub policy: ExtractionPolicy,
    pub allow_degraded_sandbox: bool,
}

#[derive(Clone)]
pub enum JobSpec {
    Extract(ExtractJobSpec),
    CopyFromArchive(CopyArchiveJobSpec),
    Test(TestJobSpec),
    Pack(Box<PackJobSpec>),
    Mutate(Box<ArchiveMutationJobSpec>),
    View(Box<ViewJobSpec>),
}

impl JobSpec {
    #[must_use]
    pub fn with_password(mut self, password: Zeroizing<String>) -> Self {
        match &mut self {
            Self::Extract(spec) => spec.password = Some(password),
            Self::CopyFromArchive(_) => {}
            Self::Test(spec) => spec.password = Some(password),
            Self::Pack(spec) => spec.password = Some(password),
            Self::Mutate(spec) => {
                if spec.format == ArchiveFormat::SevenZ {
                    spec.password = Some(password);
                }
            }
            Self::View(spec) => {
                if let ViewSource::Archive {
                    password: entry_pwd,
                    ..
                } = &mut spec.source
                {
                    *entry_pwd = Some(password);
                }
            }
        }
        self
    }

    #[must_use]
    pub fn archive_display_name(&self) -> String {
        let path = match self {
            Self::Extract(spec) => &spec.archive_path,
            Self::CopyFromArchive(spec) => &spec.archive_path,
            Self::Test(spec) => &spec.archive_path,
            Self::Pack(spec) => &spec.output_path,
            Self::Mutate(spec) => &spec.archive_path,
            Self::View(spec) => match &spec.source {
                ViewSource::Local { path } => path,
                ViewSource::Archive { archive_path, .. } => archive_path,
            },
        };
        file_name_string(path)
    }

    fn title_and_subtitle(&self) -> (String, String) {
        match self {
            Self::Extract(spec) => {
                let name = file_name_string(&spec.archive_path);
                let title = if spec.entries.is_empty() {
                    format!("Extracting {name}")
                } else {
                    format!("Extracting {} item(s) from {name}", spec.entries.len())
                };
                (title, spec.destination.display().to_string())
            }
            Self::CopyFromArchive(spec) => {
                let name = file_name_string(&spec.archive_path);
                (
                    format!(
                        "Copying {} item(s) from {name}",
                        spec.selected_roots.len().max(1)
                    ),
                    "Staging files in secure temp directory for OS clipboard".to_owned(),
                )
            }
            Self::Test(spec) => {
                let name = file_name_string(&spec.archive_path);
                (
                    format!("Testing {name}"),
                    "Checking integrity and extraction security policies".to_owned(),
                )
            }
            Self::Pack(spec) => {
                let name = file_name_string(&spec.output_path);
                let dir = spec
                    .output_path
                    .parent()
                    .map_or_else(String::new, |p| p.display().to_string());
                (format!("Creating {name}"), dir)
            }
            Self::Mutate(spec) => {
                let name = file_name_string(&spec.archive_path);
                let title = match &spec.op {
                    ArchiveMutationOp::AddInputs { .. } => format!("Updating {name}"),
                    ArchiveMutationOp::DeleteEntries { .. } => format!("Deleting from {name}"),
                    ArchiveMutationOp::RenameEntry { .. } => format!("Renaming in {name}"),
                    ArchiveMutationOp::CreateFolder { .. } => format!("Creating folder in {name}"),
                };
                (
                    title,
                    "Rebuilding and verifying archive in sandbox".to_owned(),
                )
            }
            Self::View(spec) => match (&spec.source, spec.mode) {
                (ViewSource::Local { .. }, ViewMode::AlwaysPreview) => (
                    format!("Previewing {}", spec.display_name),
                    "Loading file for read-only preview".to_owned(),
                ),
                (ViewSource::Archive { .. }, ViewMode::AlwaysPreview) => (
                    format!("Previewing {}", spec.display_name),
                    "Extracting entry into private secure temp folder".to_owned(),
                ),
                (ViewSource::Local { .. }, _) => (
                    format!("Opening {}", spec.display_name),
                    "Launching default external application".to_owned(),
                ),
                (ViewSource::Archive { .. }, _) => (
                    format!("Opening {}", spec.display_name),
                    "Extracting entry into private secure temp folder".to_owned(),
                ),
            },
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct JobProgress {
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
    pub files_done: u64,
    pub files_total: Option<u64>,
    pub current_item: Option<String>,
}

pub enum JobSuccess {
    Extracted {
        destination: PathBuf,
        files: u64,
        dirs: u64,
        bytes: u64,
        open_destination: bool,
        cleanup: ArchiveCleanup,
    },
    CopiedFromArchive {
        staging_dir: SecureTempDir,
        staged_paths: Vec<PathBuf>,
    },
    Tested {
        archive_name: String,
        files: u64,
        dirs: u64,
        bytes: u64,
    },
    Packed(PackOutcome),
    Mutated(ArchiveMutationOutcome),
    Viewed(ViewOutcome),
}

/// What happened to the source archive of a finished extraction.
#[derive(Debug, PartialEq, Eq)]
pub enum ArchiveCleanup {
    /// Removal was not requested or the job did not qualify for it.
    Untouched,
    Trashed(PathBuf),
    KeptSkipped(u64),
    Failed(String),
}

/// Taken before extraction: an archive rewritten meanwhile must not be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArchiveStamp {
    len: u64,
    modified: SystemTime,
}

fn archive_stamp(path: &Path) -> Option<ArchiveStamp> {
    let stamp = fs::metadata(path).and_then(|meta| {
        Ok(ArchiveStamp {
            len: meta.len(),
            modified: meta.modified()?,
        })
    });
    match stamp {
        Ok(stamp) => Some(stamp),
        Err(err) => {
            warn!(path = %path.display(), error = %err, "cannot stamp archive; it will be kept");
            None
        }
    }
}

#[derive(Clone, Copy)]
struct FinishedExtraction<'a> {
    archive_path: &'a Path,
    whole_archive: bool,
    cancelled: bool,
    skipped: u64,
    stamp_before: Option<ArchiveStamp>,
}

fn remove_extracted_archive(
    done: &FinishedExtraction<'_>,
    remove: impl FnOnce(&Path) -> Result<(), String>,
) -> ArchiveCleanup {
    if !done.whole_archive || done.cancelled {
        return ArchiveCleanup::Untouched;
    }
    if done.skipped > 0 {
        return ArchiveCleanup::KeptSkipped(done.skipped);
    }
    if done.stamp_before.is_none() || done.stamp_before != archive_stamp(done.archive_path) {
        warn!(path = %done.archive_path.display(), "archive changed during extraction; keeping it");
        return ArchiveCleanup::Untouched;
    }
    match remove(done.archive_path) {
        Ok(()) => ArchiveCleanup::Trashed(done.archive_path.to_path_buf()),
        Err(err) => ArchiveCleanup::Failed(err),
    }
}

enum JobUpdate {
    Progress(JobProgress),
    Finished(anvilzip_types::Result<JobSuccess>),
}

pub struct ActiveJob {
    pub title: String,
    pub subtitle: String,
    pub spec: JobSpec,
    cancel: CancelHandle,
    cancel_flag: Arc<AtomicBool>,
    pub started_at: Instant,
    pub progress: JobProgress,
    pub backgrounded: bool,
    pub cancelling: bool,
    rx: Receiver<JobUpdate>,
}

impl ActiveJob {
    #[must_use]
    pub fn spawn(spec: JobSpec, ctx: &Context) -> Self {
        let (title, subtitle) = spec.title_and_subtitle();
        let cancel = CancelHandle::new();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();

        let worker_spec = spec.clone();
        let worker_cancel = cancel.clone();
        let worker_flag = Arc::clone(&cancel_flag);
        let repaint = ctx.clone();

        thread::spawn(move || {
            let outcome = match worker_spec {
                JobSpec::Extract(s) => run_extract_job(s, &worker_cancel, &tx, &repaint),
                JobSpec::CopyFromArchive(s) => {
                    run_copy_archive_job(&s, &worker_cancel, &tx, &repaint)
                }
                JobSpec::Test(s) => run_test_job(&s, &worker_cancel, &tx, &repaint),
                JobSpec::Pack(s) => run_pack_job(&s, &worker_cancel, &worker_flag, |progress| {
                    send_progress(&tx, &repaint, progress);
                })
                .map(JobSuccess::Packed),
                JobSpec::Mutate(s) => {
                    run_archive_mutation_job(&s, &worker_cancel, &worker_flag, |progress| {
                        send_progress(&tx, &repaint, progress);
                    })
                    .map(JobSuccess::Mutated)
                }
                JobSpec::View(s) => run_view_job(*s, &worker_cancel, |progress| {
                    send_progress(&tx, &repaint, progress);
                })
                .map(JobSuccess::Viewed),
            };
            if tx.send(JobUpdate::Finished(outcome)).is_err() {
                warn!("dropped background job result because GUI receiver closed");
            }
            repaint.request_repaint();
        });

        Self {
            title,
            subtitle,
            spec,
            cancel,
            cancel_flag,
            started_at: Instant::now(),
            progress: JobProgress::default(),
            backgrounded: false,
            cancelling: false,
            rx,
        }
    }

    pub fn cancel(&mut self) {
        self.cancelling = true;
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.cancel.cancel();
    }

    pub fn poll(&mut self) -> Option<anvilzip_types::Result<JobSuccess>> {
        loop {
            match self.rx.try_recv() {
                Ok(JobUpdate::Progress(progress)) => {
                    self.progress = progress;
                }
                Ok(JobUpdate::Finished(outcome)) => return Some(outcome),
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    return Some(Err(AnvilZipError::Io(io::Error::other(
                        "background job worker channel disconnected unexpectedly",
                    ))));
                }
            }
        }
    }

    #[must_use]
    pub fn fraction(&self) -> Option<f32> {
        let total = self.progress.bytes_total.filter(|&t| t > 0)?;
        #[allow(clippy::cast_precision_loss)]
        let ratio = (self.progress.bytes_done as f64 / total as f64).clamp(0.0, 1.0);
        #[allow(clippy::cast_possible_truncation)]
        Some(ratio as f32)
    }

    #[must_use]
    pub fn status_summary(&self) -> String {
        if self.cancelling {
            return format!("Cancelling {}...", self.title);
        }
        if let Some(frac) = self.fraction() {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let pct = (frac * 100.0).round().clamp(0.0, 100.0) as u32;
            format!("{} ({pct}%)", self.title)
        } else if self.progress.bytes_done > 0 {
            format!("{} ({})", self.title, format_size(self.progress.bytes_done))
        } else {
            format!("{}...", self.title)
        }
    }
}

pub struct Toast {
    pub message: String,
    pub expires_at: Instant,
}

impl Toast {
    #[must_use]
    pub fn info(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            expires_at: Instant::now() + TOAST_DURATION,
        }
    }
}

fn send_progress(tx: &Sender<JobUpdate>, ctx: &Context, progress: JobProgress) {
    if tx.send(JobUpdate::Progress(progress)).is_err() {
        warn!("dropped job progress update because GUI receiver closed");
    }
    ctx.request_repaint();
}

fn build_broker(allow_degraded_sandbox: bool) -> Broker {
    Broker::new(SandboxConfig {
        allow_degraded_sandbox,
        ..SandboxConfig::default()
    })
}

/// Chooses the final extraction directory when smart subfolder mode is enabled.
///
/// If the archive already contains a single top-level directory and no root-level files or links,
/// returns `base_dir` to avoid double nesting (`foo/foo/`); otherwise returns `base_dir/<stem>`.
#[must_use]
pub fn resolve_smart_extract_destination(
    base_dir: &Path,
    archive_path: &Path,
    entries: &[EntryMetadata],
) -> PathBuf {
    if entries.is_empty() {
        return base_dir.join(archive_stem(archive_path));
    }

    let mut common_root: Option<&str> = None;
    for entry in entries {
        let raw = entry.path.as_str();
        let mut segments = raw.split('/');
        let Some(first) = segments.next().filter(|s| !s.is_empty()) else {
            return base_dir.join(archive_stem(archive_path));
        };
        let has_nested_segment = segments.next().is_some();
        if !has_nested_segment && entry.kind != EntryKind::Directory {
            return base_dir.join(archive_stem(archive_path));
        }
        match common_root {
            None => common_root = Some(first),
            Some(prev) if prev != first => {
                return base_dir.join(archive_stem(archive_path));
            }
            Some(_) => {}
        }
    }

    if common_root.is_some() {
        base_dir.to_path_buf()
    } else {
        base_dir.join(archive_stem(archive_path))
    }
}

fn run_extract_job(
    spec: ExtractJobSpec,
    cancel: &CancelHandle,
    tx: &Sender<JobUpdate>,
    ctx: &Context,
) -> anvilzip_types::Result<JobSuccess> {
    let broker = build_broker(spec.allow_degraded_sandbox);
    let stamp_before = spec
        .delete_archive
        .then(|| archive_stamp(&spec.archive_path))
        .flatten();
    let whole_archive = spec.entries.is_empty();
    let (destination, format, bytes_total) = if spec.smart_subdir && spec.entries.is_empty() {
        let (resolved_format, entries) = broker.list_auto_with_cancel(
            &spec.archive_path,
            spec.format,
            spec.password.clone(),
            Some(cancel),
        )?;
        let resolved_dest =
            resolve_smart_extract_destination(&spec.destination, &spec.archive_path, &entries);
        let listed_bytes: u64 = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size));
        (
            resolved_dest,
            Some(resolved_format),
            spec.expected_bytes.or(Some(listed_bytes)),
        )
    } else {
        (spec.destination, spec.format, spec.expected_bytes)
    };
    let files_total = (!spec.entries.is_empty()).then_some(spec.entries.len() as u64);

    let on_progress = |summary: anvilzip_sandbox::ExtractSummary| {
        send_progress(
            tx,
            ctx,
            JobProgress {
                bytes_done: summary.bytes_written,
                bytes_total,
                files_done: summary.files_extracted,
                files_total,
                current_item: None,
            },
        );
    };

    let (report, skipped) = broker.extract_auto_counting_skipped(
        &spec.archive_path,
        format,
        &destination,
        &spec.policy,
        spec.password,
        spec.entries,
        Some(cancel),
        on_progress,
    )?;

    let cleanup = if spec.delete_archive {
        let done = FinishedExtraction {
            archive_path: &spec.archive_path,
            whole_archive,
            cancelled: cancel.is_cancelled(),
            skipped,
            stamp_before,
        };
        remove_extracted_archive(&done, |path| {
            trash::delete(path).map_err(|err| err.to_string())
        })
    } else {
        ArchiveCleanup::Untouched
    };

    Ok(JobSuccess::Extracted {
        destination,
        files: report.files_extracted,
        dirs: report.dirs_created,
        bytes: report.bytes_written,
        open_destination: spec.open_destination,
        cleanup,
    })
}

fn run_copy_archive_job(
    spec: &CopyArchiveJobSpec,
    cancel: &CancelHandle,
    tx: &Sender<JobUpdate>,
    ctx: &Context,
) -> anvilzip_types::Result<JobSuccess> {
    let staging_dir = SecureTempDir::new()?;
    let broker = build_broker(spec.allow_degraded_sandbox);
    let total_entries = spec.entries.len() as u64;
    let bytes_total = spec.expected_bytes;

    broker.extract_many_with_progress(
        &spec.archive_path,
        spec.format,
        &spec.entries,
        staging_dir.path(),
        &spec.policy,
        None,
        Some(cancel),
        |summary| {
            send_progress(
                tx,
                ctx,
                JobProgress {
                    bytes_done: summary.bytes_written,
                    bytes_total,
                    files_done: summary.files_extracted,
                    files_total: Some(total_entries),
                    current_item: None,
                },
            );
        },
    )?;

    let mut staged_paths = Vec::new();
    for root in &spec.selected_roots {
        match SafeRelativePath::parse(root) {
            Ok(rel) => {
                let candidate = rel.join_onto(staging_dir.path());
                if candidate.exists() {
                    staged_paths.push(candidate);
                }
            }
            Err(err) => {
                warn!(
                    root = %root,
                    error = %err,
                    "ignoring invalid archive root while staging clipboard copy"
                );
            }
        }
    }
    if staged_paths.is_empty() {
        for entry in &spec.entries {
            let candidate = entry.join_onto(staging_dir.path());
            if candidate.exists() {
                staged_paths.push(candidate);
            }
        }
    }

    Ok(JobSuccess::CopiedFromArchive {
        staging_dir,
        staged_paths,
    })
}

fn run_test_job(
    spec: &TestJobSpec,
    cancel: &CancelHandle,
    tx: &Sender<JobUpdate>,
    ctx: &Context,
) -> anvilzip_types::Result<JobSuccess> {
    let temp_dir = SecureTempDir::new()?;
    let broker = build_broker(spec.allow_degraded_sandbox);
    let policy = ExtractionPolicy::default();
    let bytes_total = spec.expected_bytes;

    let report = broker.extract_auto_with_progress(
        &spec.archive_path,
        spec.format,
        temp_dir.path(),
        &policy,
        spec.password.clone(),
        Vec::new(),
        Some(cancel),
        |summary| {
            send_progress(
                tx,
                ctx,
                JobProgress {
                    bytes_done: summary.bytes_written,
                    bytes_total,
                    files_done: summary.files_extracted,
                    files_total: None,
                    current_item: None,
                },
            );
        },
    )?;

    drop(temp_dir);
    Ok(JobSuccess::Tested {
        archive_name: file_name_string(&spec.archive_path),
        files: report.files_extracted,
        dirs: report.dirs_created,
        bytes: report.bytes_written,
    })
}

#[must_use]
pub fn file_name_string(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use anvilzip_types::CompressionMethod;

    use super::*;

    fn meta(path: &str, kind: EntryKind) -> EntryMetadata {
        EntryMetadata {
            path: SafeRelativePath::parse(path).expect("valid path"),
            kind,
            uncompressed_size: 10,
            compressed_size: 10,
            method: CompressionMethod::Store,
            modified_unix_secs: None,
            encrypted: false,
            unix_mode: None,
        }
    }

    #[test]
    fn archive_is_removed_only_after_a_complete_untouched_extraction() {
        let dir = tempfile::tempdir().expect("temp dir");
        let archive = dir.path().join("a.zip");
        fs::write(&archive, b"archive").expect("write archive");
        let complete = FinishedExtraction {
            archive_path: &archive,
            whole_archive: true,
            cancelled: false,
            skipped: 0,
            stamp_before: archive_stamp(&archive),
        };
        let refuse = |_: &Path| -> Result<(), String> { panic!("must keep the archive") };

        assert_eq!(
            remove_extracted_archive(&complete, |_| Ok(())),
            ArchiveCleanup::Trashed(archive.clone())
        );
        assert_eq!(
            remove_extracted_archive(&complete, |_| Err("no bin".to_owned())),
            ArchiveCleanup::Failed("no bin".to_owned())
        );

        let partial = FinishedExtraction {
            whole_archive: false,
            ..complete
        };
        let cancelled = FinishedExtraction {
            cancelled: true,
            ..complete
        };
        let unstamped = FinishedExtraction {
            stamp_before: None,
            ..complete
        };
        for done in [&partial, &cancelled, &unstamped] {
            assert_eq!(
                remove_extracted_archive(done, refuse),
                ArchiveCleanup::Untouched
            );
        }

        let skipped = FinishedExtraction {
            skipped: 2,
            ..complete
        };
        assert_eq!(
            remove_extracted_archive(&skipped, refuse),
            ArchiveCleanup::KeptSkipped(2)
        );

        fs::write(&archive, b"rewritten by its own content").expect("rewrite");
        assert_eq!(
            remove_extracted_archive(&complete, refuse),
            ArchiveCleanup::Untouched
        );
    }

    #[test]
    fn smart_extract_avoids_double_nesting_for_single_root_folder() {
        let base = Path::new("/extract");
        let archive = Path::new("/downloads/project.tar.zst");

        let single_root = vec![
            meta("project", EntryKind::Directory),
            meta("project/src/lib.rs", EntryKind::File),
            meta("project/Cargo.toml", EntryKind::File),
        ];
        assert_eq!(
            resolve_smart_extract_destination(base, archive, &single_root),
            PathBuf::from("/extract")
        );

        let implicit_single_root = vec![
            meta("app/bin/run", EntryKind::File),
            meta("app/README.md", EntryKind::File),
        ];
        assert_eq!(
            resolve_smart_extract_destination(base, archive, &implicit_single_root),
            PathBuf::from("/extract")
        );
    }

    #[test]
    fn smart_extract_creates_stem_subdir_for_mixed_multi_root_or_empty_archives() {
        let base = Path::new("/extract");
        let archive = Path::new("/downloads/release.tar.zst");
        let expected = PathBuf::from("/extract").join("release");

        let root_file = vec![meta("readme.txt", EntryKind::File)];
        assert_eq!(
            resolve_smart_extract_destination(base, archive, &root_file),
            expected
        );

        let folder_and_file = vec![
            meta("release/a.txt", EntryKind::File),
            meta("notes.txt", EntryKind::File),
        ];
        assert_eq!(
            resolve_smart_extract_destination(base, archive, &folder_and_file),
            expected
        );

        let two_folders = vec![
            meta("one/a.txt", EntryKind::File),
            meta("two/b.txt", EntryKind::File),
        ];
        assert_eq!(
            resolve_smart_extract_destination(base, archive, &two_folders),
            expected
        );

        assert_eq!(
            resolve_smart_extract_destination(base, archive, &[]),
            expected
        );
    }
}
