use std::fs;
use std::path::PathBuf;

use anvilzip_types::SafeRelativePath;
use egui::Context;
use tracing::warn;

use super::{AnvilZipApp, Location};
use crate::dialogs::{InfoDialogState, InfoTarget};
use crate::fs_model::{BrowserRow, RowKind};
use crate::jobs::JobSpec;
use crate::security::inspect_motw;
use crate::viewer::{ViewJobSpec, ViewMode, ViewSource};

impl AnvilZipApp {
    pub(super) fn selected_single_file(&self) -> Option<&BrowserRow> {
        if self.selected.len() != 1 {
            return None;
        }
        let key = self.selected.iter().next()?;
        let row = self.visible_rows.iter().find(|r| &r.key == key)?;
        matches!(row.kind, RowKind::File).then_some(row)
    }

    pub(super) fn can_view_selected(&self) -> bool {
        !self.is_busy() && self.selected_single_file().is_some()
    }

    pub(super) fn ensure_context_selection(&mut self, key: &str) {
        if !self.selected.contains(key) {
            self.selected.clear();
            self.selected.insert(key.to_owned());
            self.anchor = Some(key.to_owned());
            self.cursor = Some(key.to_owned());
        }
    }

    pub(super) fn start_view_selected(&mut self, ctx: &Context) {
        if self.active_job.is_some() {
            return;
        }
        let Some(row) = self.selected_single_file().cloned() else {
            return;
        };
        self.preview_file_row(&row, ctx);
    }

    pub(super) fn open_file_row(&mut self, row: &BrowserRow, ctx: &Context) {
        if self.active_job.is_some() {
            return;
        }
        if let Some(path) = &row.local_path {
            if let Err(err) = open::that_detached(path) {
                warn!(path = %path.display(), error = %err, "failed to open local file");
                self.banner_error = Some(format!("Could not open `{}`: {err}", path.display()));
            }
            return;
        }
        self.start_archive_view_job(row, ViewMode::OpenDefault, ctx);
    }

    pub(super) fn preview_file_row(&mut self, row: &BrowserRow, ctx: &Context) {
        if self.active_job.is_some() {
            return;
        }
        if let Some(path) = &row.local_path {
            let spec = ViewJobSpec {
                source: ViewSource::Local { path: path.clone() },
                display_name: row.name.clone(),
                expected_bytes: row.size_known.then_some(row.size),
                mode: ViewMode::AlwaysPreview,
            };
            self.start_job(JobSpec::View(Box::new(spec)), ctx);
            return;
        }
        self.start_archive_view_job(row, ViewMode::AlwaysPreview, ctx);
    }

    fn start_archive_view_job(&mut self, row: &BrowserRow, mode: ViewMode, ctx: &Context) {
        let (Some(oa), Some(entry_str)) = (&self.open_archive, row.archive_entry_path.as_deref())
        else {
            return;
        };
        let entry_path = match SafeRelativePath::parse(entry_str) {
            Ok(p) => p,
            Err(err) => {
                self.banner_error = Some(format!("Refused to view unsafe archive path: {err}"));
                return;
            }
        };
        let spec = ViewJobSpec {
            source: ViewSource::Archive {
                archive_path: oa.archive_path.clone(),
                format: oa.format,
                entry_path,
                password: oa.password.clone(),
            },
            display_name: row.name.clone(),
            expected_bytes: Some(row.size),
            mode,
        };
        self.start_job(JobSpec::View(Box::new(spec)), ctx);
    }

    pub(super) fn open_info_dialog(&mut self, _ctx: &Context) {
        let target = match self.selected.len() {
            0 => self.info_target_for_location(),
            1 => {
                let key = self.selected.iter().next().cloned().unwrap_or_default();
                if let Some(row) = self.visible_rows.iter().find(|r| r.key == key) {
                    self.info_target_for_row(row)
                } else {
                    self.info_target_for_location()
                }
            }
            count => {
                let total_bytes: u64 = self
                    .visible_rows
                    .iter()
                    .filter(|r| self.selected.contains(&r.key) && r.size_known)
                    .map(|r| r.size)
                    .sum();
                let motw = self
                    .open_archive
                    .as_ref()
                    .map(|oa| inspect_motw(&oa.archive_path));
                InfoTarget::SelectionSummary {
                    count,
                    total_bytes,
                    in_archive: self.location.is_in_archive(),
                    motw,
                }
            }
        };
        let cached = match &target {
            InfoTarget::LocalItem {
                path,
                kind: RowKind::Folder,
                modified_unix_secs,
                ..
            } => self.folder_size_cache.get_fresh(path, *modified_unix_secs),
            _ => None,
        };
        self.info_dialog = Some(InfoDialogState::new(
            target,
            cached,
            &mut self.folder_size_engine,
        ));
    }

    fn info_target_for_row(&self, row: &BrowserRow) -> InfoTarget {
        if let Some(oa) = &self.open_archive {
            return InfoTarget::ArchiveEntry {
                archive_path: oa.archive_path.clone(),
                format: oa.format,
                entry_path: row
                    .archive_entry_path
                    .clone()
                    .unwrap_or_else(|| row.name.clone()),
                kind: row.kind,
                size: row.size,
                packed: row.packed,
                method: row.method,
                encrypted: row.encrypted,
                modified_unix_secs: row.modified_unix_secs,
                archive_motw: inspect_motw(&oa.archive_path),
            };
        }
        let path = row
            .local_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(&row.name));
        let motw = inspect_motw(&path);
        InfoTarget::LocalItem {
            path,
            kind: row.kind,
            size: row.size,
            modified_unix_secs: row.modified_unix_secs,
            motw,
        }
    }

    fn info_target_for_location(&self) -> InfoTarget {
        if let Some(oa) = &self.open_archive {
            let archive_bytes = fs::metadata(&oa.archive_path).map_or(0, |m| m.len());
            return InfoTarget::OpenArchive {
                path: oa.archive_path.clone(),
                format: oa.format,
                archive_bytes,
                stats: oa.tree.stats().clone(),
                comment: oa.tree.comment().map(str::to_owned),
                motw: inspect_motw(&oa.archive_path),
            };
        }
        let dir = match &self.location {
            Location::Computer => {
                return InfoTarget::ComputerRoot {
                    volume_count: self.visible_rows.len(),
                };
            }
            Location::LocalDir(d) => d.clone(),
            Location::Archive { archive_path, .. } => archive_path.clone(),
        };
        let motw = inspect_motw(&dir);
        InfoTarget::LocalItem {
            path: dir,
            kind: RowKind::Folder,
            size: 0,
            modified_unix_secs: None,
            motw,
        }
    }
}
