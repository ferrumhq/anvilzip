use std::path::Path;

use anvilzip_types::{ArchiveFormat, CompressionMethod};
use egui::{CornerRadius, Frame, Grid, Margin, RichText, ScrollArea, Stroke, Ui};

use super::info::{InfoTarget, LocalFolderSizeState};
use crate::fs_model::{ArchiveStats, Location, RowKind, format_size, format_timestamp};
use crate::theme::Theme;
use crate::ui::throttled_spinner;

pub(super) fn render_properties_section(
    ui: &mut Ui,
    theme: &Theme,
    target: &InfoTarget,
    folder_size: &LocalFolderSizeState,
) {
    ui.scope(|ui| {
        ui.style_mut().interaction.selectable_labels = true;
        section_frame(ui, theme, "Properties", |ui| {
            Grid::new("info_props_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| match target {
                    InfoTarget::OpenArchive {
                        path,
                        format,
                        archive_bytes,
                        stats,
                        ..
                    } => render_open_archive_props(ui, theme, path, *format, *archive_bytes, stats),
                    InfoTarget::ArchiveEntry {
                        archive_path,
                        format,
                        entry_path,
                        kind,
                        size,
                        packed,
                        method,
                        encrypted,
                        modified_unix_secs,
                        ..
                    } => {
                        prop_row(ui, theme, "Archive", &archive_path.display().to_string());
                        prop_row(ui, theme, "Entry", entry_path);
                        prop_row(ui, theme, "Type", &format!("{kind:?} (.{format})"));
                        prop_row(ui, theme, "Size", &format_size(*size));
                        if let Some(p) = packed {
                            prop_row(ui, theme, "Packed", &format_size(*p));
                            prop_row(ui, theme, "Ratio", &format_ratio(*p, *size));
                        }
                        if let Some(m) = method {
                            prop_row(ui, theme, "Method", method_label(*m));
                        }
                        prop_row(
                            ui,
                            theme,
                            "Encrypted",
                            if *encrypted { "Yes" } else { "No" },
                        );
                        prop_row(
                            ui,
                            theme,
                            "Modified",
                            &format_timestamp(*modified_unix_secs),
                        );
                    }
                    InfoTarget::LocalItem {
                        path,
                        kind,
                        size,
                        modified_unix_secs,
                        ..
                    } => render_local_item_props(
                        ui,
                        theme,
                        path,
                        *kind,
                        *size,
                        *modified_unix_secs,
                        folder_size,
                    ),
                    InfoTarget::SelectionSummary {
                        count,
                        total_bytes,
                        in_archive,
                        ..
                    } => {
                        prop_row(ui, theme, "Selected items", &count.to_string());
                        prop_row(ui, theme, "Total size", &format_size(*total_bytes));
                        prop_row(
                            ui,
                            theme,
                            "Location",
                            if *in_archive {
                                "Inside archive"
                            } else {
                                "Local filesystem"
                            },
                        );
                    }
                    InfoTarget::ComputerRoot { volume_count } => {
                        prop_row(ui, theme, "Location", Location::computer_label());
                        prop_row(ui, theme, "Volumes", &volume_count.to_string());
                    }
                });
        });
        if let InfoTarget::OpenArchive {
            comment: Some(comment),
            ..
        } = target
        {
            render_comment(ui, theme, comment);
        }
    });
}

/// Untrusted text: a plain, selectable label with no links or markup.
fn render_comment(ui: &mut Ui, theme: &Theme, comment: &str) {
    ui.add_space(10.0);
    section_frame(ui, theme, "Comment", |ui| {
        ScrollArea::vertical()
            .id_salt("info_archive_comment")
            .max_height(140.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(comment).color(theme.text)).wrap());
            });
    });
}

fn render_local_item_props(
    ui: &mut Ui,
    theme: &Theme,
    path: &Path,
    kind: RowKind,
    size: u64,
    modified_unix_secs: Option<i64>,
    folder_size: &LocalFolderSizeState,
) {
    prop_row(ui, theme, "Path", &path.display().to_string());
    let kind_label = match kind {
        RowKind::Folder => "Folder".to_owned(),
        RowKind::Archive(ArchiveFormat::Pe) => "PE executable (read-only)".to_owned(),
        RowKind::Archive(fmt) => format!("Archive (.{fmt})"),
        RowKind::File => "File".to_owned(),
        RowKind::Link => "Link".to_owned(),
    };
    prop_row(ui, theme, "Type", &kind_label);
    if matches!(kind, RowKind::Folder) {
        match folder_size {
            LocalFolderSizeState::Calculating(pending) => {
                let live = pending.snapshot();
                ui.label(RichText::new("Size").color(theme.text_2));
                ui.horizontal(|ui| {
                    throttled_spinner(ui);
                    let text = if live.bytes > 0 || live.files > 0 {
                        format!(
                            "{} ({} file(s), {} folder(s))...",
                            format_size(live.bytes),
                            live.files,
                            live.dirs
                        )
                    } else {
                        "Scanning...".to_owned()
                    };
                    ui.label(RichText::new(text).color(theme.text_2));
                });
                ui.end_row();
            }
            LocalFolderSizeState::Done(stats) => {
                prop_row(ui, theme, "Size", &format_size(stats.bytes));
                prop_row(
                    ui,
                    theme,
                    "Contents",
                    &format!("{} file(s), {} folder(s)", stats.files, stats.dirs),
                );
            }
            LocalFolderSizeState::NotApplicable => {}
        }
    } else {
        prop_row(ui, theme, "Size", &format_size(size));
    }
    prop_row(ui, theme, "Modified", &format_timestamp(modified_unix_secs));
}

fn render_open_archive_props(
    ui: &mut Ui,
    theme: &Theme,
    path: &Path,
    format: ArchiveFormat,
    archive_bytes: u64,
    stats: &ArchiveStats,
) {
    prop_row(ui, theme, "Archive", &path.display().to_string());
    let format_label = match format {
        ArchiveFormat::Pe => "PE executable (read-only)".to_owned(),
        other => format!(".{other}"),
    };
    prop_row(ui, theme, "Format", &format_label);
    prop_row(
        ui,
        theme,
        "Contents",
        &format!(
            "{} file(s), {} folder(s)",
            stats.file_count, stats.dir_count
        ),
    );
    prop_row(
        ui,
        theme,
        "Uncompressed",
        &format_size(stats.uncompressed_bytes),
    );
    let packed = if stats.compressed_bytes > 0 {
        stats.compressed_bytes
    } else {
        archive_bytes
    };
    prop_row(ui, theme, "Compressed", &format_size(packed));
    prop_row(
        ui,
        theme,
        "Ratio",
        &format_ratio(packed, stats.uncompressed_bytes),
    );
    if stats.uncompressed_bytes > 0 {
        render_ratio_bar(ui, theme, packed, stats.uncompressed_bytes);
    }
    prop_row(ui, theme, "Methods", &format_methods(&stats.methods));
    let enc = if stats.encrypted_entries > 0 {
        format!("Yes ({} encrypted entries)", stats.encrypted_entries)
    } else {
        "None".to_owned()
    };
    prop_row(ui, theme, "Encryption", &enc);
}

pub(super) fn section_frame(ui: &mut Ui, theme: &Theme, title: &str, body: impl FnOnce(&mut Ui)) {
    ui.label(RichText::new(title).strong().color(theme.text));
    ui.add_space(4.0);
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            body(ui);
        });
}

fn prop_row(ui: &mut Ui, theme: &Theme, label: &str, value: &str) {
    ui.label(RichText::new(label).color(theme.text_2));
    ui.add(egui::Label::new(RichText::new(value).color(theme.text)).wrap());
    ui.end_row();
}

fn render_ratio_bar(ui: &mut Ui, theme: &Theme, packed: u64, uncompressed: u64) {
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    let frac = (packed as f64 / uncompressed as f64).clamp(0.0, 1.0) as f32;
    let saved_pct = ((1.0 - frac) * 100.0).max(0.0);
    ui.label(RichText::new("Compression").color(theme.text_2));
    ui.horizontal(|ui| {
        let bar_size = egui::Vec2::new(180.0, 10.0);
        let (rect, _) = ui.allocate_exact_size(bar_size, egui::Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(4), theme.control);
        let filled = egui::Rect::from_min_size(
            rect.min,
            egui::Vec2::new((rect.width() * frac).max(3.0), rect.height()),
        );
        ui.painter()
            .rect_filled(filled, CornerRadius::same(4), theme.accent);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(4),
            Stroke::new(1.0, theme.line),
            egui::StrokeKind::Inside,
        );
        ui.label(
            RichText::new(format!("saved {saved_pct:.0}%"))
                .size(11.5)
                .color(theme.text_2),
        );
    });
    ui.end_row();
}

fn format_ratio(packed: u64, uncompressed: u64) -> String {
    if uncompressed == 0 {
        return "-".to_owned();
    }
    #[allow(clippy::cast_precision_loss)]
    let pct = (packed as f64 / uncompressed as f64) * 100.0;
    format!("{pct:.1}%")
}

fn format_methods(methods: &[CompressionMethod]) -> String {
    if methods.is_empty() {
        return "-".to_owned();
    }
    methods
        .iter()
        .map(|m| method_label(*m))
        .collect::<Vec<_>>()
        .join(", ")
}

const fn method_label(method: CompressionMethod) -> &'static str {
    match method {
        CompressionMethod::Store => "Store",
        CompressionMethod::Deflate => "Deflate",
        CompressionMethod::Bzip2 => "BZip2",
        CompressionMethod::Zstd => "Zstandard",
        CompressionMethod::Lzma2 => "LZMA2",
        CompressionMethod::Other => "Other",
    }
}
