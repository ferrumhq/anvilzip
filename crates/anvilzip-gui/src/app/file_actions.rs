use std::path::{Path, PathBuf};

use anvilzip_guard::ExtractionPolicy;
use egui::Context;

use super::{AnvilZipApp, Location};
use crate::clipboard;
use crate::dialogs::{DeleteConfirmState, NewFolderDialogState};
use crate::file_ops;
use crate::fs_model::RowKind;
use crate::jobs::{CopyArchiveJobSpec, JobSpec, Toast};
use crate::ui::table::InlineRenameState;

pub(super) const ENCRYPTED_CLIPBOARD_DISABLED_MSG: &str = "Copying files from encrypted archives to the clipboard is disabled for security. Use Extract instead.";

impl AnvilZipApp {
    pub(super) fn extraction_policy_from_settings(&self) -> ExtractionPolicy {
        let mut policy = if self.settings.strict_extract_quotas {
            ExtractionPolicy::strict()
        } else {
            ExtractionPolicy::default()
        };
        policy.conflict_policy = self.settings.default_conflict_policy.to_guard_policy();
        policy.propagate_motw = self.settings.propagate_motw;
        policy
    }

    pub(super) fn start_inline_rename(&mut self) {
        if self.is_busy() || self.location.is_in_archive() || self.selected.len() != 1 {
            return;
        }
        let Some(key) = self.selected.iter().next() else {
            return;
        };
        let Some(row) = self.visible_rows.iter().find(|r| &r.key == key) else {
            return;
        };
        if row.local_path.is_none() {
            return;
        }
        self.inline_rename = Some(InlineRenameState::new(
            row.key.clone(),
            row.name.clone(),
            matches!(row.kind, RowKind::Folder),
        ));
    }

    pub(super) fn commit_inline_rename(&mut self, key: &str, new_name: &str, ctx: &Context) {
        self.inline_rename = None;
        let Some(row) = self.visible_rows.iter().find(|r| r.key == key) else {
            return;
        };
        let Some(source) = row.local_path.as_deref() else {
            return;
        };
        if new_name.trim() == row.name {
            return;
        }
        match file_ops::rename_local_item(source, new_name) {
            Ok(target) => {
                self.archive_list_cache.invalidate_path(source);
                self.archive_list_cache.invalidate_path(&target);
                self.folder_size_cache.invalidate_path(source);
                self.folder_size_cache.invalidate_path(&target);
                let target_name = target.file_name().map(|n| n.to_string_lossy().into_owned());
                if let Location::LocalDir(dir) = &self.location {
                    let dir = dir.clone();
                    self.load_local_dir(&dir, target_name.as_deref(), ctx);
                }
                self.toast = Some(Toast::info(format!(
                    "Renamed to \"{}\"",
                    target_name.as_deref().unwrap_or(new_name.trim())
                )));
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }

    pub(super) fn open_new_folder_dialog(&mut self) {
        if self.is_busy() {
            return;
        }
        if let Location::LocalDir(dir) = &self.location {
            self.new_folder_dialog = Some(NewFolderDialogState::new(dir.clone()));
        }
    }

    pub(super) fn create_new_folder(
        &mut self,
        parent: &Path,
        name: &str,
        ctx: &Context,
    ) -> Result<(), String> {
        let created = file_ops::create_local_folder(parent, name)?;
        self.folder_size_cache.invalidate_path(&created);
        let created_name = created
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        if let Location::LocalDir(dir) = &self.location {
            let dir = dir.clone();
            self.load_local_dir(&dir, created_name.as_deref(), ctx);
        }
        self.toast = Some(Toast::info(format!(
            "Created folder \"{}\"",
            created_name.as_deref().unwrap_or(name.trim())
        )));
        Ok(())
    }

    pub(super) fn request_delete_selected(&mut self, force_permanent: bool, ctx: &Context) {
        if self.is_busy() || self.location.is_in_archive() || self.selected.is_empty() {
            return;
        }
        let mut paths = Vec::new();
        let mut names = Vec::new();
        for row in &self.visible_rows {
            if self.selected.contains(&row.key)
                && let Some(path) = &row.local_path
            {
                paths.push(path.clone());
                names.push(row.name.clone());
            }
        }
        if paths.is_empty() {
            return;
        }
        let permanent = force_permanent || !self.settings.delete_to_trash;
        if self.settings.confirm_delete || permanent {
            self.delete_confirm = Some(DeleteConfirmState {
                paths,
                names,
                permanent,
            });
        } else {
            self.execute_delete(&paths, false, ctx);
        }
    }

    pub(super) fn execute_delete(&mut self, paths: &[PathBuf], permanent: bool, ctx: &Context) {
        match file_ops::delete_local_items(paths, permanent) {
            Ok(count) => {
                for path in paths {
                    self.archive_list_cache.invalidate_path(path);
                    self.folder_size_cache.invalidate_path(path);
                }
                if let Location::LocalDir(dir) = &self.location {
                    let dir = dir.clone();
                    self.load_local_dir(&dir, None, ctx);
                }
                let action = if permanent {
                    "Permanently deleted"
                } else {
                    "Moved to Recycle Bin / Trash:"
                };
                self.toast = Some(Toast::info(format!("{action} {count} item(s)")));
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }
}

impl AnvilZipApp {
    pub(super) fn select_all_visible(&mut self) {
        self.selected = self.visible_rows.iter().map(|r| r.key.clone()).collect();
    }

    pub(super) fn refresh_current_dir(&mut self, ctx: &Context) {
        match self.location.clone() {
            Location::LocalDir(dir) => {
                self.archive_list_cache.invalidate_dir(&dir);
                self.folder_size_cache.invalidate_dir(&dir);
                self.load_local_dir(&dir, None, ctx);
            }
            Location::Archive {
                archive_path,
                format,
                inner_dir,
            } => {
                self.archive_list_cache.invalidate_path(&archive_path);
                let password = self
                    .open_archive
                    .as_ref()
                    .filter(|oa| oa.archive_path == archive_path && oa.format == format)
                    .and_then(|oa| oa.password.clone());
                self.start_archive_list(archive_path, format, inner_dir, password, false, ctx);
            }
        }
    }

    pub(super) fn copy_selected_files(&mut self, ctx: &Context) {
        if self.is_busy() || self.selected.is_empty() {
            return;
        }
        if let Some(oa) = &self.open_archive {
            let selected_rows: Vec<_> = self
                .visible_rows
                .iter()
                .filter(|r| self.selected.contains(&r.key))
                .collect();
            if oa.password.is_some()
                || oa.tree.stats().encrypted_entries > 0
                || selected_rows.iter().any(|r| r.encrypted)
            {
                self.toast = Some(Toast::info(ENCRYPTED_CLIPBOARD_DISABLED_MSG));
                return;
            }
            let (entries, bytes) = oa.tree.collect_entries_for_selection(&selected_rows);
            if entries.is_empty() {
                return;
            }
            let selected_roots: Vec<String> = selected_rows
                .iter()
                .filter_map(|r| r.archive_entry_path.clone())
                .collect();
            let spec = CopyArchiveJobSpec {
                archive_path: oa.archive_path.clone(),
                format: oa.format,
                entries,
                selected_roots,
                expected_bytes: Some(bytes),
                policy: self.extraction_policy_from_settings(),
                allow_degraded_sandbox: self.settings.allow_degraded_sandbox,
            };
            self.start_job(JobSpec::CopyFromArchive(spec), ctx);
            return;
        }

        let paths: Vec<PathBuf> = self
            .visible_rows
            .iter()
            .filter(|r| self.selected.contains(&r.key))
            .filter_map(|r| r.local_path.clone())
            .collect();
        if paths.is_empty() {
            return;
        }
        match clipboard::copy_files_to_clipboard(&paths) {
            Ok(()) => {
                self.toast = Some(Toast::info(format!(
                    "Copied {} item(s) to clipboard",
                    paths.len()
                )));
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }

    pub(super) fn copy_selected_paths(&mut self) {
        let lines: Vec<String> = if let Some(oa) = &self.open_archive {
            let sep = std::path::MAIN_SEPARATOR;
            self.visible_rows
                .iter()
                .filter(|r| self.selected.contains(&r.key))
                .filter_map(|r| {
                    r.archive_entry_path
                        .as_deref()
                        .map(|entry| format!("{}{sep}{entry}", oa.archive_path.display()))
                })
                .collect()
        } else {
            self.visible_rows
                .iter()
                .filter(|r| self.selected.contains(&r.key))
                .filter_map(|r| r.local_path.as_ref().map(|p| p.display().to_string()))
                .collect()
        };
        if lines.is_empty() {
            return;
        }
        let joined = lines.join("\n");
        match clipboard::copy_text_to_clipboard(&joined) {
            Ok(()) => {
                self.toast = Some(Toast::info(format!(
                    "Copied {} path(s) to clipboard",
                    lines.len()
                )));
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }

    pub(super) fn paste_clipboard_files(&mut self, ctx: &Context) {
        if self.is_busy() {
            return;
        }
        let Location::LocalDir(dest_dir) = &self.location else {
            return;
        };
        let dest_dir = dest_dir.clone();
        let sources = match clipboard::read_files_from_clipboard() {
            Ok(paths) if !paths.is_empty() => paths,
            Ok(_) => {
                self.toast = Some(Toast::info("No files on clipboard"));
                return;
            }
            Err(err) => {
                self.toast = Some(Toast::info(err));
                return;
            }
        };
        match file_ops::paste_local_items(&sources, &dest_dir) {
            Ok(created) => {
                for item in &created {
                    self.folder_size_cache.invalidate_path(item);
                }
                let first_name = created
                    .first()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned());
                self.load_local_dir(&dest_dir, first_name.as_deref(), ctx);
                self.toast = Some(Toast::info(format!("Pasted {} item(s)", created.len())));
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }
}
