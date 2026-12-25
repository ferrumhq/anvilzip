use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{AnvilZipError, ArchiveFormat, SafeRelativePath};
use egui::{Align2, Area, Context, CornerRadius, Frame, Id, Margin, Order, RichText, Stroke};
use tracing::warn;
use zeroize::Zeroizing;

use super::worker::PendingPasswordTarget;
use super::{AnvilZipApp, Location};
use crate::clipboard;
use crate::dialogs::{AddDialogState, ExtractDialogState, PasswordDialogState, ViewerState};
use crate::fs_model::{detect_openable_archive, format_size};
use crate::jobs::{
    ActiveJob, ExtractJobSpec, JobSpec, JobSuccess, TestJobSpec, Toast, file_name_string,
};
use crate::theme::Theme;
use crate::viewer::ViewOutcome;

pub(super) struct ExtractTarget {
    pub archive_path: PathBuf,
    pub format: Option<ArchiveFormat>,
    pub entries: Vec<SafeRelativePath>,
    pub expected_bytes: Option<u64>,
    pub password: Option<Zeroizing<String>>,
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
        self.active_job.is_some() || self.pending_list.is_some()
    }

    pub(super) fn cancel_active_job(&mut self) {
        if let Some(job) = &mut self.active_job {
            job.cancel();
        }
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
        if self.location.is_in_archive() || self.selected.len() != 1 {
            return false;
        }
        let Some(key) = self.selected.iter().next() else {
            return false;
        };
        self.visible_rows
            .iter()
            .find(|r| &r.key == key)
            .is_some_and(|r| matches!(r.kind, crate::fs_model::RowKind::Archive(_)))
    }

    pub(super) fn resolve_extract_target(&self) -> Option<ExtractTarget> {
        if let Some(oa) = &self.open_archive {
            if self.selected.is_empty() {
                return Some(ExtractTarget {
                    archive_path: oa.archive_path.clone(),
                    format: Some(oa.format),
                    entries: Vec::new(),
                    expected_bytes: Some(oa.tree.total_uncompressed_bytes()),
                    password: oa.password.clone(),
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
            });
        }

        let (archive_path, format) = self.selected_single_archive()?;
        Some(ExtractTarget {
            archive_path,
            format: Some(format),
            entries: Vec::new(),
            expected_bytes: None,
            password: None,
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

    pub(super) fn open_add_dialog(&mut self) {
        if self.active_job.is_some() || self.location.is_in_archive() {
            return;
        }
        let default_dir = match &self.location {
            Location::LocalDir(dir) => dir.clone(),
            Location::Archive { .. } => return,
        };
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

    pub(super) fn open_add_dialog_with_inputs(&mut self, inputs: Vec<PathBuf>) {
        if self.active_job.is_some() || inputs.is_empty() {
            return;
        }
        let default_dir = match &self.location {
            Location::LocalDir(dir) => dir.clone(),
            Location::Archive { .. } => inputs
                .first()
                .and_then(|p| p.parent())
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
        };
        self.add_dialog = Some(AddDialogState::new(inputs, &default_dir, &self.settings));
    }

    pub(super) fn open_extract_dialog(&mut self) {
        if self.active_job.is_some() {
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
            &self.settings,
        ));
    }

    pub(super) fn start_extract_here(&mut self, ctx: &Context) {
        if self.active_job.is_some() {
            return;
        }
        let Some(target) = self.resolve_extract_target() else {
            return;
        };
        self.start_extract_here_target(target, ctx);
    }

    pub(super) fn start_extract_here_target(&mut self, target: ExtractTarget, ctx: &Context) {
        if self.active_job.is_some() {
            return;
        }
        let destination = target
            .archive_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let spec = ExtractJobSpec {
            archive_path: target.archive_path,
            format: target.format,
            destination,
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
        if self.active_job.is_some() {
            return;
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
            Ok(success) => self.handle_job_success(success, ctx),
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
                self.toast = Some(Toast::info("Operation cancelled"));
            }
            Err(err) => {
                self.banner_error = Some(format!("{} failed: {err}", finished.title));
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

    pub(super) fn refresh_local_dir_if_related(&mut self, changed_path: &Path, ctx: &Context) {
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

        if hovering {
            let prompt = if self.location.is_in_archive() {
                "Drop an archive or folder to open"
            } else {
                "Drop archive, folder, or files"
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
        if !dropped.is_empty() {
            if self.location.is_in_archive() {
                self.toast = Some(Toast::info(
                    "Adding files directly into an open archive is not supported yet",
                ));
            } else {
                self.open_add_dialog_with_inputs(dropped);
            }
        }
    }
}
