use std::path::PathBuf;

use anvilzip_types::{ArchiveFormat, CompressionMethod};
use egui::{Context, CornerRadius, Frame, Id, Margin, Modal, RichText, ScrollArea, Stroke, Ui};

use super::info_props::render_properties_section;
use super::misc::{modal_footer_right, modal_frame};
use crate::folder_size::{FolderSizeEngine, FolderSizeHandle, FolderSizePoll, FolderSizeStats};
use crate::fs_model::{ArchiveStats, RowKind};
use crate::icons::Icon;
use crate::security::MotwSummary;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::Theme;

pub enum InfoTarget {
    OpenArchive {
        path: PathBuf,
        format: ArchiveFormat,
        archive_bytes: u64,
        stats: ArchiveStats,
        /// Already sanitized for display.
        comment: Option<String>,
        motw: MotwSummary,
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
        archive_motw: MotwSummary,
    },
    LocalItem {
        path: PathBuf,
        kind: RowKind,
        size: u64,
        modified_unix_secs: Option<i64>,
        motw: MotwSummary,
    },
    SelectionSummary {
        count: usize,
        total_bytes: u64,
        in_archive: bool,
        motw: Option<MotwSummary>,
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
    let modal = Modal::new(Id::unique("info_properties_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(500.0);
        ui.horizontal(|ui| {
            if let Some(icon_key) = IconKey::for_info_target(&state.target) {
                icons.paint_icon(ui, &icon_key, 20.0);
            } else {
                ui.add(Icon::Info.image(20.0, theme.accent));
            }
            ui.label(RichText::new("Properties").size(18.0).strong());
        });
        ui.add_space(10.0);

        ScrollArea::vertical()
            .max_height(420.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                render_properties_section(ui, theme, &state.target, &state.folder_size);
                if let Some(zone_label) = present_motw_zone(&state.target) {
                    ui.add_space(10.0);
                    render_motw_banner(ui, theme, zone_label);
                }
            });

        ui.add_space(12.0);
        modal_footer_right(ui, |ui| {
            if ui.button("Close").clicked() {
                close = true;
            }
        });
    });

    if resp.should_close() {
        close = true;
    }
    close
}

fn present_motw_zone(target: &InfoTarget) -> Option<&str> {
    let motw = match target {
        InfoTarget::OpenArchive { motw, .. } | InfoTarget::LocalItem { motw, .. } => Some(motw),
        InfoTarget::ArchiveEntry { archive_motw, .. } => Some(archive_motw),
        InfoTarget::SelectionSummary { motw, .. } => motw.as_ref(),
        InfoTarget::ComputerRoot { .. } => None,
    };
    match motw {
        Some(MotwSummary::Present { zone_label }) => Some(zone_label.as_str()),
        Some(MotwSummary::Absent | MotwSummary::Unsupported) | None => None,
    }
}

fn render_motw_banner(ui: &mut Ui, theme: &Theme, zone_label: &str) {
    let message = if zone_label.starts_with("Internet") {
        "Downloaded from Internet — Mark-of-the-Web preserved on extract".to_owned()
    } else {
        format!("{zone_label} — Mark-of-the-Web preserved on extract")
    };
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.danger))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Icon::Warning.image(15.0, theme.danger));
                ui.add(
                    egui::Label::new(RichText::new(message).size(12.5).color(theme.danger)).wrap(),
                );
            });
        });
}
