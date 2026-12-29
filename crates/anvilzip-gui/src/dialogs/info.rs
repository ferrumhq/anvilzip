use std::path::PathBuf;

use anvilzip_types::{ArchiveFormat, CompressionMethod};
use egui::Context;

use super::info_props::render_properties_section;
use super::layout::{FooterNote, dialog_title, show_modal};
use crate::folder_size::{FolderSizeEngine, FolderSizeHandle, FolderSizePoll, FolderSizeStats};
use crate::fs_model::{ArchiveStats, RowKind};
use crate::icons::Icon;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::Theme;
use crate::ui::controls::secondary_button;

pub enum InfoTarget {
    OpenArchive {
        path: PathBuf,
        format: ArchiveFormat,
        archive_bytes: u64,
        stats: ArchiveStats,
        /// Already sanitized for display.
        comment: Option<String>,
    },
    ArchiveEntry {
        archive_path: PathBuf,
        format: ArchiveFormat,
        entry_path: String,
        kind: RowKind,
        size: u64,
        packed: Option<u64>,
        method: Option<CompressionMethod>,
        encrypted: bool,
        modified_unix_secs: Option<i64>,
    },
    LocalItem {
        path: PathBuf,
        kind: RowKind,
        size: u64,
        modified_unix_secs: Option<i64>,
    },
    SelectionSummary {
        count: usize,
        total_bytes: u64,
        in_archive: bool,
    },
    ComputerRoot {
        volume_count: usize,
    },
}

pub enum LocalFolderSizeState {
    NotApplicable,
    Calculating(FolderSizeHandle),
    Done(FolderSizeStats),
}

pub struct InfoDialogState {
    pub target: InfoTarget,
    pub folder_size: LocalFolderSizeState,
}

impl InfoDialogState {
    #[must_use]
    pub fn new(
        target: InfoTarget,
        cached_folder_stats: Option<FolderSizeStats>,
        engine: &mut FolderSizeEngine,
    ) -> Self {
        let folder_size = match &target {
            InfoTarget::LocalItem {
                path,
                kind: RowKind::Folder,
                ..
            } => {
                if let Some(stats) = cached_folder_stats {
                    LocalFolderSizeState::Done(stats)
                } else {
                    LocalFolderSizeState::Calculating(engine.enqueue_priority(path.clone()))
                }
            }
            _ => LocalFolderSizeState::NotApplicable,
        };
        Self {
            target,
            folder_size,
        }
    }

    pub fn poll(&mut self) -> Option<(PathBuf, FolderSizeStats)> {
        let outcome = match &self.folder_size {
            LocalFolderSizeState::Calculating(pending) => pending.poll(),
            _ => FolderSizePoll::Pending,
        };
        match outcome {
            FolderSizePoll::Pending => None,
            FolderSizePoll::Cancelled => {
                self.folder_size = LocalFolderSizeState::NotApplicable;
                None
            }
            FolderSizePoll::Ready(stats) => {
                self.folder_size = LocalFolderSizeState::Done(stats);
                if let InfoTarget::LocalItem { path, .. } = &self.target {
                    Some((path.clone(), stats))
                } else {
                    None
                }
            }
        }
    }
}

impl Drop for InfoDialogState {
    fn drop(&mut self) {
        if let LocalFolderSizeState::Calculating(handle) = &self.folder_size {
            handle.cancel();
        }
    }
}

pub fn show_info_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &InfoDialogState,
    icons: &mut SystemIconCache,
) -> bool {
    let mut close = false;
    let dismissed = show_modal(ctx, theme, "info_properties_dialog", 500.0, |ui, layout| {
        dialog_title(
            ui,
            |ui| {
                if let Some(icon_key) = IconKey::for_info_target(&state.target) {
                    icons.paint_icon(ui, &icon_key, 20.0);
                } else {
                    ui.add(Icon::Info.image(20.0, theme.accent));
                }
            },
            "Properties",
            |_| {},
        );

        layout.body(ui, |ui| {
            render_properties_section(ui, theme, &state.target, &state.folder_size);
        });

        layout.buttons(ui, theme, FooterNote::None, |ui| {
            close = secondary_button(ui, theme, "Close", None).clicked();
        });
    });
    close || dismissed
}
