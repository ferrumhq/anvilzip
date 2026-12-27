use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use anvilzip_sandbox::{
    Broker, DragOutEffects, DragOutOutcome, DragOutSource, SandboxConfig, SecureTempDir,
    start_os_file_drag,
};
use anvilzip_types::{AnvilZipError, ArchiveFormat, SafeRelativePath};
use egui::{Align2, Area, Context, CornerRadius, Frame, Id, Margin, Order, RichText, Stroke};
use tracing::warn;
use zeroize::Zeroizing;

use super::worker::PendingPasswordTarget;
use super::{AnvilZipApp, Location};
use crate::clipboard;
use crate::dialogs::extract::KnownArchiveRoot;
use crate::dialogs::{AddDialogState, ExtractDialogState, PasswordDialogState, ViewerState};
use crate::file_ops;
use crate::fs_model::{RowKind, detect_openable_archive, format_size, strip_verbatim_prefix};
use crate::jobs::{
    ActiveJob, ExtractJobSpec, JobSpec, JobSuccess, TestJobSpec, Toast, file_name_string,
};
use crate::mutate::{
    ArchiveMutationJobSpec, ArchiveMutationOp, ArchiveMutationOutcome, check_archive_mutable,
};
use crate::pack::{SevenZMode, ZipMode, default_pack_threads};
use crate::theme::Theme;
use crate::ui::table_dnd::InternalDropTarget;
use crate::viewer::ViewOutcome;

const SELF_DROP_SUPPRESS_WINDOW: Duration = Duration::from_secs(1);
const DRAG_OUT_UNSUPPORTED_MSG: &str = "Dragging files outside the window is not supported on this platform \u{2014} use Ctrl+C / Paste or Extract";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BatchJobKind {
    Extract,
    Test,
}

pub(super) struct BatchJobQueue {
    pub kind: BatchJobKind,
    pub remaining: VecDeque<JobSpec>,
    pub total: usize,
    pub succeeded: usize,
    pub failed: Vec<(String, String)>,
    pub refresh_dir: Option<PathBuf>,
}

pub(super) struct ExtractTarget {
    pub archive_path: PathBuf,
    pub format: Option<ArchiveFormat>,
    pub entries: Vec<SafeRelativePath>,
    pub expected_bytes: Option<u64>,
    pub password: Option<Zeroizing<String>>,
    pub known_single_root: KnownArchiveRoot,
}

pub(super) struct TestTarget {
    pub archive_path: PathBuf,
    pub format: Option<ArchiveFormat>,
    pub expected_bytes: Option<u64>,
    pub password: Option<Zeroizing<String>>,
}

impl AnvilZipApp {
    pub(super) fn has_modal_open(&self) -> bool {
        self.password_dialog.is_some()
            || self.settings_dialog.open
            || self.add_dialog.is_some()
            || self.extract_dialog.is_some()
            || self.new_folder_dialog.is_some()
            || self.delete_confirm.is_some()
            || self.viewer.is_some()
            || self.info_dialog.is_some()
            || self.active_job.as_ref().is_some_and(|j| !j.backgrounded)
    }

    pub(super) fn is_busy(&self) -> bool {
        self.active_job.is_some() || self.pending_list.is_some() || self.batch_queue.is_some()
    }

    pub(super) fn cancel_active_job(&mut self) {
        self.batch_queue = None;
        if let Some(job) = &mut self.active_job {
            job.cancel();
        }
    }

    pub(super) fn selected_archives(&self) -> Vec<(PathBuf, ArchiveFormat)> {
        if !matches!(self.location, Location::LocalDir(_)) || self.selected.is_empty() {
            return Vec::new();
        }
        let mut archives = Vec::new();
        let mut matched_any = false;
        for row in &self.visible_rows {
            if !self.selected.contains(&row.key) {
                continue;
            }
            matched_any = true;
            if let RowKind::Archive(format) = row.kind
                && let Some(path) = &row.local_path
            {
                archives.push((path.clone(), format));
            } else {
                return Vec::new();
            }
        }
        if matched_any { archives } else { Vec::new() }
    }

    pub(super) fn can_extract_current(&self) -> bool {
        if self.open_archive.is_some() {
            if self.selected.is_empty() {
                return true;
            }
            return self
                .visible_rows
                .iter()
                .any(|r| self.selected.contains(&r.key));
        }
        !self.selected_archives().is_empty()
    }

    pub(super) fn can_test_current(&self) -> bool {
        self.open_archive.is_some() || !self.selected_archives().is_empty()
    }

    pub(super) fn resolve_extract_target(&self) -> Option<ExtractTarget> {
        if let Some(oa) = &self.open_archive {
            let single_root = match oa.tree.single_top_level_dir() {
                Some(dir) => KnownArchiveRoot::SingleDir(dir.to_owned()),
                None => KnownArchiveRoot::FlatOrMultiRoot,
            };
            if self.selected.is_empty() {
                return Some(ExtractTarget {
                    archive_path: oa.archive_path.clone(),
                    format: Some(oa.format),
                    entries: Vec::new(),
                    expected_bytes: Some(oa.tree.total_uncompressed_bytes()),
                    password: oa.password.clone(),
                    known_single_root: single_root,
                });
            }
            let selected_rows: Vec<_> = self
                .visible_rows
                .iter()
                .filter(|r| self.selected.contains(&r.key))
                .collect();
            let (entries, bytes) = oa.tree.collect_entries_for_selection(&selected_rows);
            if entries.is_empty() {
                return None;
            }
            return Some(ExtractTarget {
                archive_path: oa.archive_path.clone(),
                format: Some(oa.format),
                entries,
                expected_bytes: Some(bytes),
                password: oa.password.clone(),
                known_single_root: single_root,
            });
        }

        let (archive_path, format) = self.selected_single_archive()?;
        Some(ExtractTarget {
            archive_path,
            format: Some(format),
            entries: Vec::new(),
            expected_bytes: None,
            password: None,
            known_single_root: KnownArchiveRoot::Unknown,
        })
    }

    pub(super) fn resolve_test_target(&self) -> Option<TestTarget> {
        if let Some(oa) = &self.open_archive {
            return Some(TestTarget {
                archive_path: oa.archive_path.clone(),
                format: Some(oa.format),
                expected_bytes: Some(oa.tree.total_uncompressed_bytes()),
                password: oa.password.clone(),
            });
        }
        let (archive_path, format) = self.selected_single_archive()?;
        Some(TestTarget {
            archive_path,
            format: Some(format),
            expected_bytes: None,
            password: None,
        })
    }

    pub(super) fn open_archive_mutability(&self) -> Option<std::result::Result<(), &'static str>> {
        if !self.location.is_in_archive() {
            return None;
        }
        let oa = self.open_archive.as_ref()?;
        let is_encrypted = oa.password.is_some() || oa.tree.stats().encrypted_entries > 0;
        Some(check_archive_mutable(
            &oa.archive_path,
            oa.format,
            is_encrypted,
        ))
    }

    pub(super) fn can_mutate_open_archive(&self) -> bool {
        matches!(self.open_archive_mutability(), Some(Ok(())))
    }

    pub(super) fn start_archive_mutation(&mut self, op: ArchiveMutationOp, ctx: &Context) {
        let Some(oa) = &self.open_archive else {
            return;
        };
        let archive_path = oa.archive_path.clone();
        let format = oa.format;
        let is_encrypted = oa.password.is_some() || oa.tree.stats().encrypted_entries > 0;
        let password = oa.password.clone();
        self.start_archive_mutation_for(archive_path, format, is_encrypted, password, op, ctx);
    }

    pub(super) fn start_archive_mutation_for(
        &mut self,
        archive_path: PathBuf,
        format: ArchiveFormat,
        is_encrypted: bool,
        password: Option<Zeroizing<String>>,
        op: ArchiveMutationOp,
        ctx: &Context,
    ) {
        if self.is_busy() {
            return;
        }
        if let Err(reason) = check_archive_mutable(&archive_path, format, is_encrypted) {
            self.toast = Some(Toast::info(reason));
            return;
        }
        let threads = if self.settings.default_threads == 0 {
            default_pack_threads()
        } else {
            self.settings.default_threads
        };
        let compression_level = match format {
            ArchiveFormat::Zip => 6,
            ArchiveFormat::SevenZ => 5,
            ArchiveFormat::TarZst => 3,
            _ => 0,
        };
        let spec = ArchiveMutationJobSpec {
            archive_path,
            format,
            is_encrypted,
            op,
            policy: self.extraction_policy_from_settings(),
            allow_degraded_sandbox: self.settings.allow_degraded_sandbox,
            password,
            threads,
            zip_mode: ZipMode::Deflate,
            seven_z_mode: SevenZMode::Lzma2,
            compression_level,
            solid_block_mib: 16,
        };
        self.start_job(JobSpec::Mutate(Box::new(spec)), ctx);
    }

    pub(super) fn open_add_dialog(&mut self, ctx: &Context) {
        if self.is_busy() {
            return;
        }
        match &self.location {
            Location::Computer => {}
            Location::Archive { inner_dir, .. } => match self.open_archive_mutability() {
                Some(Ok(())) => {
                    let target_dir = inner_dir.clone();
                    if let Some(picked) = rfd::FileDialog::new()
                        .set_title("Select files to add to archive")
                        .pick_files()
                        && !picked.is_empty()
                    {
                        self.start_archive_mutation(
                            ArchiveMutationOp::AddInputs {
                                target_dir,
                                sources: picked,
                            },
                            ctx,
                        );
                    }
                }
                Some(Err(reason)) => {
                    self.toast = Some(Toast::info(reason));
                }
                None => {}
            },
            Location::LocalDir(dir) => {
                let default_dir = dir.clone();
                let selected_paths: Vec<PathBuf> = self
                    .visible_rows
                    .iter()
                    .filter(|r| self.selected.contains(&r.key))
                    .filter_map(|r| r.local_path.clone())
                    .collect();
                if !selected_paths.is_empty() {
                    self.add_dialog = Some(AddDialogState::new(
                        selected_paths,
                        &default_dir,
                        &self.settings,
                    ));
                    return;
                }
                let mut picker = rfd::FileDialog::new().set_title("Select files to archive");
                if default_dir.is_dir() {
                    picker = picker.set_directory(&default_dir);
                }
                if let Some(picked) = picker.pick_files()
                    && !picked.is_empty()
                {
                    self.open_add_dialog_with_inputs(picked);
                }
            }
        }
    }

    pub(super) fn open_add_dialog_with_inputs(&mut self, inputs: Vec<PathBuf>) {
        if self.active_job.is_some() || inputs.is_empty() {
            return;
        }
        let default_dir = match &self.location {
            Location::LocalDir(dir) => dir.clone(),
            Location::Computer | Location::Archive { .. } => inputs
                .first()
                .and_then(|p| p.parent())
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
        };
        self.add_dialog = Some(AddDialogState::new(inputs, &default_dir, &self.settings));
    }

    pub(super) fn open_extract_dialog(&mut self, ctx: &Context) {
        if self.is_busy() {
            return;
        }
        if self.open_archive.is_none() && self.selected_archives().len() > 1 {
            self.start_extract_to_subdir(ctx);
            return;
        }
        let Some(target) = self.resolve_extract_target() else {
            return;
        };
        self.open_extract_dialog_for(target);
    }

    pub(super) fn open_extract_dialog_for(&mut self, target: ExtractTarget) {
        if self.active_job.is_some() {
            return;
        }
        self.extract_dialog = Some(ExtractDialogState::new(
            target.archive_path,
            target.format,
            target.entries,
            target.expected_bytes,
            target.password,
            target.known_single_root,
            &self.settings.extract_history,
            &self.settings,
        ));
    }

    pub(super) fn start_extract_here(&mut self, ctx: &Context) {
        self.start_extract_immediate(false, ctx);
    }

    pub(super) fn start_extract_to_subdir(&mut self, ctx: &Context) {
        self.start_extract_immediate(true, ctx);
    }

    fn start_extract_immediate(&mut self, smart_subdir: bool, ctx: &Context) {
        if self.is_busy() {
            return;
        }
        if self.open_archive.is_none()
            && let Location::LocalDir(dir) = self.location.clone()
        {
            let archives = self.selected_archives();
            if archives.len() > 1 {
                let policy = self.extraction_policy_from_settings();
                let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;
                let specs: Vec<JobSpec> = archives
                    .into_iter()
                    .map(|(archive_path, format)| {
                        let destination = archive_path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map_or_else(|| dir.clone(), Path::to_path_buf);
                        JobSpec::Extract(ExtractJobSpec {
                            archive_path,
                            format: Some(format),
                            destination,
                            smart_subdir,
                            entries: Vec::new(),
                            expected_bytes: None,
                            policy: policy.clone(),
                            allow_degraded_sandbox,
                            password: None,
                            open_destination: false,
                        })
                    })
                    .collect();
                self.start_batch_jobs(BatchJobKind::Extract, specs, Some(dir), ctx);
                return;
            }
        }
        let Some(target) = self.resolve_extract_target() else {
            return;
        };
        let destination = target
            .archive_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let spec = ExtractJobSpec {
            archive_path: target.archive_path,
            format: target.format,
            destination,
            smart_subdir,
            entries: target.entries,
            expected_bytes: target.expected_bytes,
            policy: self.extraction_policy_from_settings(),
            allow_degraded_sandbox: self.settings.allow_degraded_sandbox,
            password: target.password,
            open_destination: self.settings.open_destination_after_extract,
        };
        self.start_job(JobSpec::Extract(spec), ctx);
    }

    pub(super) fn start_test_archive(&mut self, ctx: &Context) {
        if self.is_busy() {
            return;
        }
        if self.open_archive.is_none() {
            let archives = self.selected_archives();
            if archives.len() > 1 {
                let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;
                let specs: Vec<JobSpec> = archives
                    .into_iter()
                    .map(|(archive_path, format)| {
                        JobSpec::Test(TestJobSpec {
                            archive_path,
                            format: Some(format),
                            expected_bytes: None,
                            password: None,
                            allow_degraded_sandbox,
                        })
                    })
                    .collect();
                self.start_batch_jobs(BatchJobKind::Test, specs, None, ctx);
                return;
            }
        }
        let Some(target) = self.resolve_test_target() else {
            return;
        };
        let spec = TestJobSpec {
            archive_path: target.archive_path,
            format: target.format,
            expected_bytes: target.expected_bytes,
            password: target.password,
            allow_degraded_sandbox: self.settings.allow_degraded_sandbox,
        };
        self.start_job(JobSpec::Test(spec), ctx);
    }

    pub(super) fn start_batch_jobs(
        &mut self,
        kind: BatchJobKind,
        specs: Vec<JobSpec>,
        refresh_dir: Option<PathBuf>,
        ctx: &Context,
    ) {
        let mut iter = specs.into_iter();
        let Some(first) = iter.next() else {
            return;
        };
        let remaining: VecDeque<JobSpec> = iter.collect();
        if remaining.is_empty() {
            self.start_job(first, ctx);
            return;
        }
        let total = 1 + remaining.len();
        self.batch_queue = Some(BatchJobQueue {
            kind,
            remaining,
            total,
            succeeded: 0,
            failed: Vec::new(),
            refresh_dir,
        });
        self.start_job(first, ctx);
    }

    pub(super) fn spawn_queued_job(&mut self, spec: JobSpec, ctx: &Context) {
        self.active_job = Some(ActiveJob::spawn(spec, ctx));
    }

    pub(super) fn advance_batch_queue(&mut self, ctx: &Context) {
        let next_spec = self
            .batch_queue
            .as_mut()
            .and_then(|batch| batch.remaining.pop_front());
        if let Some(spec) = next_spec {
            self.spawn_queued_job(spec, ctx);
            return;
        }

        let Some(batch) = self.batch_queue.take() else {
            return;
        };
        if !self.standalone_shell
            && let Some(dir) = &batch.refresh_dir
        {
            self.refresh_local_dir_if_related(dir, ctx);
        }
        self.toast = Some(Toast::info(format_batch_summary(&batch)));
        if !batch.failed.is_empty() {
            let details = format_batch_failures(&batch.failed);
            self.banner_error = Some(match self.banner_error.take() {
                Some(existing) => format!("{existing} {details}"),
                None => details,
            });
        } else if self.standalone_shell && self.banner_error.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    pub(super) fn start_job(&mut self, spec: JobSpec, ctx: &Context) {
        self.banner_error = None;
        self.active_job = Some(ActiveJob::spawn(spec, ctx));
    }
}

impl AnvilZipApp {
    pub(super) fn poll_active_job(&mut self, ctx: &Context) {
        let outcome = {
            let Some(job) = self.active_job.as_mut() else {
                return;
            };
            let Some(outcome) = job.poll() else {
                return;
            };
            outcome
        };
        let Some(finished) = self.active_job.take() else {
            return;
        };

        match outcome {
            Ok(success) => {
                if let Some(batch) = self.batch_queue.as_mut() {
                    batch.succeeded += 1;
                    if finished.cancelling {
                        self.batch_queue = None;
                        if self.standalone_shell {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        } else {
                            self.toast = Some(Toast::info("Operation cancelled"));
                        }
                    } else {
                        self.advance_batch_queue(ctx);
                    }
                } else {
                    self.handle_job_success(success, ctx);
                    if self.standalone_shell && (finished.cancelling || self.banner_error.is_none())
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
            Err(AnvilZipError::PasswordRequired | AnvilZipError::InvalidPassword)
                if matches!(finished.spec, JobSpec::CopyFromArchive(_)) =>
            {
                self.toast = Some(Toast::info(
                    super::file_actions::ENCRYPTED_CLIPBOARD_DISABLED_MSG,
                ));
            }
            Err(AnvilZipError::PasswordRequired) => {
                let name = finished.spec.archive_display_name();
                self.pending_password = Some(PendingPasswordTarget::Job(finished.spec));
                self.password_dialog = Some(PasswordDialogState::new(name, false));
            }
            Err(AnvilZipError::InvalidPassword) => {
                let name = finished.spec.archive_display_name();
                self.pending_password = Some(PendingPasswordTarget::Job(finished.spec));
                self.password_dialog = Some(PasswordDialogState::new(name, true));
            }
            Err(AnvilZipError::Io(err)) if err.kind() == io::ErrorKind::Interrupted => {
                self.batch_queue = None;
                if self.standalone_shell {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                } else {
                    self.toast = Some(Toast::info("Operation cancelled"));
                }
            }
            Err(err) => {
                if let Some(batch) = self.batch_queue.as_mut() {
                    batch
                        .failed
                        .push((finished.spec.archive_display_name(), err.to_string()));
                    if finished.cancelling {
                        self.batch_queue = None;
                        if self.standalone_shell {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        } else {
                            self.toast = Some(Toast::info("Operation cancelled"));
                        }
                    } else {
                        self.advance_batch_queue(ctx);
                    }
                } else if self.standalone_shell && finished.cancelling {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                } else {
                    self.banner_error = Some(format!("{} failed: {err}", finished.title));
                }
            }
        }
    }

    fn handle_job_success(&mut self, success: JobSuccess, ctx: &Context) {
        match success {
            JobSuccess::Extracted {
                destination,
                files,
                dirs,
                bytes,
                open_destination,
            } => {
                let summary = if dirs > 0 {
                    format!(
                        "Extracted {files} file(s), {dirs} folder(s) ({})",
                        format_size(bytes)
                    )
                } else {
                    format!("Extracted {files} file(s) ({})", format_size(bytes))
                };
                self.toast = Some(Toast::info(summary));
                self.refresh_local_dir_if_related(&destination, ctx);
                if open_destination && let Err(err) = open::that_detached(&destination) {
                    warn!(path = %destination.display(), error = %err, "failed to open destination folder");
                    self.banner_error =
                        Some(format!("Extracted, but failed to open folder: {err}"));
                }
            }
            JobSuccess::CopiedFromArchive {
                staging_dir,
                staged_paths,
            } => {
                self.clipboard_staging = Some(staging_dir);
                match clipboard::copy_files_to_clipboard(&staged_paths) {
                    Ok(()) => {
                        self.toast = Some(Toast::info(format!(
                            "Copied {} item(s) to clipboard",
                            staged_paths.len()
                        )));
                    }
                    Err(err) => {
                        self.banner_error = Some(err);
                    }
                }
            }
            JobSuccess::Tested {
                archive_name,
                files,
                dirs,
                bytes,
            } => {
                let detail = if dirs > 0 {
                    format!("{files} file(s), {dirs} folder(s), {}", format_size(bytes))
                } else {
                    format!("{files} file(s), {}", format_size(bytes))
                };
                self.toast = Some(Toast::info(format!(
                    "Test passed: {archive_name} ({detail})"
                )));
            }
            JobSuccess::Packed(outcome) => {
                let name = file_name_string(&outcome.output_path);
                let suffix = if outcome.tested { " — verified" } else { "" };
                self.toast = Some(Toast::info(format!(
                    "Created {name} ({} entries, {}){suffix}",
                    outcome.entries_packed,
                    format_size(outcome.archive_bytes)
                )));
                self.refresh_local_dir_if_related(&outcome.output_path, ctx);
            }
            JobSuccess::Mutated(outcome) => self.handle_mutation_success(outcome, ctx),
            JobSuccess::Viewed(ViewOutcome::Preview(data)) => {
                self.viewer = Some(ViewerState::new(*data));
            }
            JobSuccess::Viewed(ViewOutcome::ExternalLaunched {
                entry_name,
                from_archive,
            }) => {
                let msg = if from_archive {
                    format!("Opened {entry_name} externally (temporary file shreds on close)")
                } else {
                    format!("Opened {entry_name} externally")
                };
                self.toast = Some(Toast::info(msg));
            }
        }
    }

    fn handle_mutation_success(&mut self, outcome: ArchiveMutationOutcome, ctx: &Context) {
        self.archive_list_cache
            .invalidate_path(&outcome.archive_path);
        self.toast = Some(Toast::info(outcome.summary));
        if let Some(focus) = outcome.focus_name.as_deref() {
            tracing::debug!(
                archive = %outcome.archive_path.display(),
                focus,
                "archive mutation completed"
            );
        }
        if let Location::Archive {
            archive_path,
            format,
            inner_dir,
        } = self.location.clone()
            && archive_path == outcome.archive_path
        {
            let password = self
                .open_archive
                .as_ref()
                .filter(|oa| oa.archive_path == archive_path && oa.format == format)
                .and_then(|oa| oa.password.clone());
            let next_dir = outcome.next_inner_dir.unwrap_or(inner_dir);
            self.start_archive_list(archive_path, outcome.format, next_dir, password, false, ctx);
        } else {
            self.refresh_local_dir_if_related(&outcome.archive_path, ctx);
        }
    }

    pub(super) fn refresh_local_dir_if_related(&mut self, changed_path: &Path, ctx: &Context) {
        if self.standalone_shell {
            return;
        }
        let Location::LocalDir(current) = &self.location else {
            return;
        };
        let should_refresh =
            current == changed_path || changed_path.parent().is_some_and(|p| p == current);
        if should_refresh {
            let dir = current.clone();
            self.load_local_dir(&dir, None, ctx);
        }
    }

    pub(super) fn handle_drag_and_drop(&mut self, ctx: &Context, theme: &Theme) {
        if self.has_modal_open() {
            return;
        }
        let (hovering, dropped) = ctx.input(|i| {
            let paths: Vec<PathBuf> = i
                .raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect();
            (!i.raw.hovered_files.is_empty(), paths)
        });

        let editable_archive_dir = match &self.location {
            Location::Archive {
                archive_path,
                inner_dir,
                ..
            } if self.can_mutate_open_archive() => {
                let archive_name = file_name_string(archive_path);
                let label = if inner_dir.is_empty() {
                    archive_name
                } else {
                    format!("{archive_name}/{}", inner_dir.join("/"))
                };
                Some((inner_dir.clone(), label))
            }
            _ => None,
        };

        if hovering && !self.table_drag.is_active() {
            let prompt = if let Some((_, label)) = &editable_archive_dir {
                format!("Drop files or folders to add to {label}")
            } else if self.location.is_in_archive() {
                "Drop an archive or folder to open".to_owned()
            } else {
                "Drop archive, folder, or files".to_owned()
            };
            Area::new(Id::unique("anvilzip_drop_overlay"))
                .order(Order::Foreground)
                .anchor(Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ctx, |ui| {
                    Frame::NONE
                        .fill(theme.flyout)
                        .stroke(Stroke::new(2.0, theme.accent))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(28, 18))
                        .show(ui, |ui| {
                            ui.label(RichText::new(prompt).size(16.0).strong().color(theme.text));
                        });
                });
        }

        if dropped.is_empty() || self.is_self_drop(&dropped) {
            return;
        }

        if let Some((target_dir, _)) = editable_archive_dir {
            self.start_archive_mutation(
                ArchiveMutationOp::AddInputs {
                    target_dir,
                    sources: dropped,
                },
                ctx,
            );
            return;
        }

        if dropped.len() == 1 {
            let first = &dropped[0];
            if first.is_dir() {
                self.navigate_to(Location::LocalDir(first.clone()), None, true, ctx);
                return;
            }
            if first.is_file()
                && let Some(format) = detect_openable_archive(first)
            {
                self.start_archive_list(first.clone(), Some(format), Vec::new(), None, true, ctx);
                return;
            }
        }
        if self.location.is_in_archive() {
            let reason = match self.open_archive_mutability() {
                Some(Err(msg)) => msg,
                _ => "This archive is read-only",
            };
            self.toast = Some(Toast::info(reason));
        } else {
            self.open_add_dialog_with_inputs(dropped);
        }
    }
}

impl AnvilZipApp {
    pub(super) fn handle_internal_drop(
        &mut self,
        keys: &[String],
        target: InternalDropTarget,
        copy: bool,
        ctx: &Context,
    ) {
        if self.is_busy() || keys.is_empty() {
            return;
        }
        let Location::LocalDir(current_dir) = self.location.clone() else {
            return;
        };
        let sources: Vec<PathBuf> = self
            .visible_rows
            .iter()
            .filter(|r| keys.iter().any(|k| k == &r.key))
            .filter_map(|r| r.local_path.clone())
            .collect();
        if sources.is_empty() {
            return;
        }

        match target {
            InternalDropTarget::UpRow => {
                if let Some(dest_dir) = current_dir.parent().map(Path::to_path_buf) {
                    self.apply_local_drop_transfer(&sources, &dest_dir, &current_dir, copy, ctx);
                }
            }
            InternalDropTarget::FolderRow(idx) => {
                if let Some(dest_dir) = self
                    .visible_rows
                    .get(idx)
                    .and_then(|row| row.local_path.clone())
                {
                    self.apply_local_drop_transfer(&sources, &dest_dir, &current_dir, copy, ctx);
                }
            }
            InternalDropTarget::ArchiveRow(idx) => {
                let Some(row) = self.visible_rows.get(idx) else {
                    return;
                };
                let RowKind::Archive(format) = row.kind else {
                    return;
                };
                let Some(archive_path) = row.local_path.clone() else {
                    return;
                };
                if sources.iter().any(|src| src == &archive_path) {
                    self.toast = Some(Toast::info("Cannot add an archive into itself"));
                    return;
                }
                self.start_archive_mutation_for(
                    archive_path,
                    format,
                    false,
                    None,
                    ArchiveMutationOp::AddInputs {
                        target_dir: Vec::new(),
                        sources,
                    },
                    ctx,
                );
            }
        }
    }

    fn apply_local_drop_transfer(
        &mut self,
        sources: &[PathBuf],
        dest_dir: &Path,
        current_dir: &Path,
        copy: bool,
        ctx: &Context,
    ) {
        let result = if copy {
            file_ops::paste_local_items(sources, dest_dir)
        } else {
            file_ops::move_local_items(sources, dest_dir)
        };
        match result {
            Ok(transferred) => {
                for path in sources.iter().chain(transferred.iter()) {
                    self.archive_list_cache.invalidate_path(path);
                    self.folder_size_cache.invalidate_path(path);
                }
                self.folder_size_cache.invalidate_path(dest_dir);
                self.folder_size_cache.invalidate_path(current_dir);
                self.load_local_dir(current_dir, None, ctx);
                if !transferred.is_empty() {
                    let verb = if copy { "Copied" } else { "Moved" };
                    let folder_name = file_name_string(dest_dir);
                    self.toast = Some(Toast::info(format!(
                        "{verb} {} item(s) to {folder_name}",
                        transferred.len()
                    )));
                }
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }

    fn is_self_drop(&self, dropped: &[PathBuf]) -> bool {
        self.last_outbound_drag
            .as_ref()
            .is_some_and(|(recent_paths, timestamp)| {
                timestamp.elapsed() <= SELF_DROP_SUPPRESS_WINDOW
                    && !recent_paths.is_empty()
                    && dropped.iter().all(|path| {
                        let norm = normalize_compare_path(path);
                        recent_paths
                            .iter()
                            .any(|recent| normalize_compare_path(recent) == norm)
                    })
            })
    }
}

impl AnvilZipApp {
    pub(super) fn handle_outbound_drag(&mut self, keys: &[String], ctx: &Context) {
        self.table_drag.reset();
        self.table_marquee.reset();
        if self.is_busy() || keys.is_empty() {
            return;
        }
        match self.location.clone() {
            Location::Computer => {}
            Location::LocalDir(current_dir) => {
                let paths: Vec<PathBuf> = self
                    .visible_rows
                    .iter()
                    .filter(|r| keys.iter().any(|k| k == &r.key))
                    .filter_map(|r| r.local_path.clone())
                    .collect();
                if paths.is_empty() {
                    return;
                }
                let result =
                    start_os_file_drag(DragOutSource::Paths(&paths), DragOutEffects::CopyOrMove);
                self.last_outbound_drag = Some((paths.clone(), Instant::now()));
                match result {
                    Ok(DragOutOutcome::Moved) => {
                        for path in &paths {
                            self.archive_list_cache.invalidate_path(path);
                            self.folder_size_cache.invalidate_path(path);
                        }
                        self.folder_size_cache.invalidate_path(&current_dir);
                        self.refresh_current_dir(ctx);
                    }
                    Ok(DragOutOutcome::Copied | DragOutOutcome::Cancelled) => {}
                    Ok(DragOutOutcome::Unsupported) => {
                        self.toast = Some(Toast::info(DRAG_OUT_UNSUPPORTED_MSG));
                    }
                    Err(err) => {
                        self.banner_error = Some(format!("Drag-and-drop failed: {err}"));
                    }
                }
            }
            Location::Archive { .. } => {
                self.handle_archive_outbound_drag(keys);
            }
        }
    }

    fn handle_archive_outbound_drag(&mut self, keys: &[String]) {
        let Some(oa) = &self.open_archive else {
            return;
        };
        let selected_rows: Vec<_> = self
            .visible_rows
            .iter()
            .filter(|r| keys.iter().any(|k| k == &r.key))
            .collect();
        if selected_rows.is_empty() {
            return;
        }
        if selected_rows.iter().any(|r| r.encrypted) && oa.password.is_none() {
            self.toast = Some(Toast::info(
                "Encrypted items require a password \u{2014} use Extract instead",
            ));
            return;
        }
        let (entries, _) = oa.tree.collect_entries_for_selection(&selected_rows);
        let selected_roots: Vec<String> = selected_rows
            .iter()
            .filter_map(|r| r.archive_entry_path.clone())
            .collect();
        if entries.is_empty() || selected_roots.is_empty() {
            return;
        }

        let archive_path = oa.archive_path.clone();
        let format = oa.format;
        let password = oa.password.clone();
        let policy = self.extraction_policy_from_settings();
        let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;

        let staging_slot: Rc<RefCell<Option<SecureTempDir>>> = Rc::new(RefCell::new(None));
        let paths_slot: Rc<RefCell<Vec<PathBuf>>> = Rc::new(RefCell::new(Vec::new()));
        let staging_out = Rc::clone(&staging_slot);
        let paths_out = Rc::clone(&paths_slot);

        let lazy_source = DragOutSource::Lazy(Box::new(move || {
            let staging_dir = SecureTempDir::new()?;
            let broker = Broker::new(SandboxConfig {
                allow_degraded_sandbox,
                ..SandboxConfig::default()
            });
            broker.extract_many(
                &archive_path,
                format,
                &entries,
                staging_dir.path(),
                &policy,
                password,
            )?;
            let mut staged_paths = Vec::with_capacity(selected_roots.len());
            for root in &selected_roots {
                let rel = SafeRelativePath::parse(root)?;
                let candidate = rel.join_onto(staging_dir.path());
                if candidate.exists() {
                    staged_paths.push(candidate);
                }
            }
            (*paths_out.borrow_mut()).clone_from(&staged_paths);
            *staging_out.borrow_mut() = Some(staging_dir);
            Ok(staged_paths)
        }));

        let outcome = start_os_file_drag(lazy_source, DragOutEffects::CopyOnly);
        if let Some(staging_dir) = staging_slot.borrow_mut().take() {
            // Zeroizing large files takes long enough to freeze the UI. If the spawn fails,
            // the dropped closure wipes the directory on this thread instead.
            let wipe = std::thread::Builder::new().name("anvilzip-drag-wipe".to_owned());
            if let Err(err) = wipe.spawn(move || drop(staging_dir)) {
                warn!(error = %err, "failed to spawn drag-out wipe thread");
            }
            let staged = std::mem::take(&mut *paths_slot.borrow_mut());
            if !staged.is_empty() {
                self.last_outbound_drag = Some((staged, Instant::now()));
            }
        }

        match outcome {
            Ok(DragOutOutcome::Copied | DragOutOutcome::Moved | DragOutOutcome::Cancelled) => {}
            Ok(DragOutOutcome::Unsupported) => {
                self.toast = Some(Toast::info(DRAG_OUT_UNSUPPORTED_MSG));
            }
            Err(err) => {
                self.banner_error = Some(format!("Drag-out extraction failed: {err}"));
            }
        }
    }
}

fn format_batch_summary(batch: &BatchJobQueue) -> String {
    let verb = match batch.kind {
        BatchJobKind::Extract => "Extracted",
        BatchJobKind::Test => "Tested",
    };
    if batch.failed.is_empty() {
        match batch.kind {
            BatchJobKind::Extract => {
                format!("{verb} {}/{} archive(s)", batch.succeeded, batch.total)
            }
            BatchJobKind::Test => format!(
                "{verb} {}/{} archive(s) \u{2014} all passed",
                batch.succeeded, batch.total
            ),
        }
    } else {
        format!(
            "{verb} {}/{} archive(s) ({} failed)",
            batch.succeeded,
            batch.total,
            batch.failed.len()
        )
    }
}

fn format_batch_failures(failed: &[(String, String)]) -> String {
    const MAX_SHOWN: usize = 3;
    let shown: Vec<String> = failed
        .iter()
        .take(MAX_SHOWN)
        .map(|(name, err)| format!("{name}: {err}"))
        .collect();
    let rest = failed.len().saturating_sub(MAX_SHOWN);
    if rest > 0 {
        format!(
            "Failed ({}): {}; and {rest} more.",
            failed.len(),
            shown.join("; ")
        )
    } else {
        format!("Failed ({}): {}.", failed.len(), shown.join("; "))
    }
}

fn normalize_compare_path(path: &Path) -> PathBuf {
    strip_verbatim_prefix(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
}
