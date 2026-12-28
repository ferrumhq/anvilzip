use egui::{Color32, CornerRadius, FontId, Frame, Margin, RichText, ScrollArea, Stroke, Ui};

use crate::fs_model::format_size;
use crate::icons::Icon;
use crate::security::MotwSummary;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::Theme;
use crate::viewer::{BinaryPreview, ExternalCardPreview, HEX_DUMP_HEADER, format_hex_dump_lines};

pub struct BinaryUiState {
    hex_lines: Vec<String>,
    show_hex: bool,
}

impl BinaryUiState {
    #[must_use]
    pub fn new(preview: &BinaryPreview) -> Self {
        Self {
            hex_lines: format_hex_dump_lines(&preview.hex_bytes),
            show_hex: true,
        }
    }
}

pub fn show_binary_panel(
    ui: &mut Ui,
    theme: &Theme,
    bin: &BinaryPreview,
    total_bytes: u64,
    motw: &MotwSummary,
    state: &mut BinaryUiState,
) {
    Frame::NONE
        .fill(theme.footer)
        .stroke(Stroke::new(1.0, theme.line_strong))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Icon::Lock.image(14.0, theme.accent));
                ui.label(
                    RichText::new(
                        "Read-only Binary Inspector — executables and binaries are never launched automatically.",
                    )
                    .size(12.0)
                    .color(theme.text),
                );
            });
        });

    if let MotwSummary::Present { zone_label } = motw {
        ui.add_space(6.0);
        render_motw_warning(ui, theme, zone_label);
    }

    ui.add_space(8.0);
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::Grid::new("binary_inspector_meta")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Detected format")
                            .size(12.5)
                            .color(theme.text_2),
                    );
                    ui.label(RichText::new(bin.format_label).size(12.5).strong());
                    ui.end_row();

                    ui.label(RichText::new("File size").size(12.5).color(theme.text_2));
                    ui.label(
                        RichText::new(format!(
                            "{} ({total_bytes} bytes)",
                            format_size(total_bytes)
                        ))
                        .size(12.5),
                    );
                    ui.end_row();

                    ui.label(
                        RichText::new("Mark-of-the-Web")
                            .size(12.5)
                            .color(theme.text_2),
                    );
                    let (motw_text, motw_color) = motw_status_line(motw, theme);
                    ui.label(RichText::new(motw_text).size(12.5).color(motw_color));
                    ui.end_row();
                });
        });

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.checkbox(&mut state.show_hex, "Hex + ASCII dump");
        let dump_note = if bin.hex_truncated {
            format!("First 64 KiB of {}", format_size(total_bytes))
        } else {
            format!("{} bytes", bin.hex_bytes.len())
        };
        ui.label(RichText::new(dump_note).size(12.0).color(theme.text_2));
    });

    if state.show_hex {
        ui.add_space(4.0);
        render_hex_dump(ui, theme, &state.hex_lines);
    }
}

fn render_hex_dump(ui: &mut Ui, theme: &Theme, hex_lines: &[String]) {
    let mono = FontId::monospace(11.5);
    let row_height = ui.fonts_mut(|f| f.row_height(&mono));
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if hex_lines.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(HEX_DUMP_HEADER)
                            .font(mono)
                            .color(theme.text_2),
                    )
                    .extend(),
                );
                ui.separator();
                ui.label(RichText::new("(empty file)").color(theme.text_2));
                return;
            }

            ScrollArea::horizontal()
                .id_salt("viewer_hex_hscroll")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    // Set zero row spacing before show_rows so vertical height matches exact line count.
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let header_resp = ui.add(
                        egui::Label::new(
                            RichText::new(HEX_DUMP_HEADER)
                                .font(mono.clone())
                                .color(theme.text_2),
                        )
                        .extend(),
                    );
                    ui.painter().hline(
                        header_resp.rect.x_range(),
                        header_resp.rect.bottom() + 2.0,
                        Stroke::new(1.0, theme.line),
                    );
                    ui.add_space(5.0);

                    ScrollArea::vertical()
                        .id_salt("viewer_hex_vscroll")
                        .max_height(240.0)
                        .auto_shrink([false, true])
                        .show_rows(ui, row_height, hex_lines.len(), |ui, range| {
                            for idx in range {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&hex_lines[idx])
                                            .font(mono.clone())
                                            .color(theme.text),
                                    )
                                    .selectable(true)
                                    .extend(),
                                );
                            }
                        });
                });
        });
}

pub fn show_external_card_panel(
    ui: &mut Ui,
    theme: &Theme,
    card: &ExternalCardPreview,
    total_bytes: u64,
    motw: &MotwSummary,
    icons: &mut SystemIconCache,
    icon_key: &IconKey,
) {
    if let MotwSummary::Present { zone_label } = motw {
        render_motw_warning(ui, theme, zone_label);
        ui.add_space(8.0);
    }

    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::Grid::new("external_inspector_meta")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Format").size(12.5).color(theme.text_2));
                    ui.horizontal(|ui| {
                        icons.paint_icon(ui, icon_key, 15.0);
                        ui.label(RichText::new(card.format_label).size(12.5).strong());
                    });
                    ui.end_row();

                    ui.label(RichText::new("File size").size(12.5).color(theme.text_2));
                    ui.label(
                        RichText::new(format!(
                            "{} ({total_bytes} bytes)",
                            format_size(total_bytes)
                        ))
                        .size(12.5),
                    );
                    ui.end_row();

                    ui.label(
                        RichText::new("Mark-of-the-Web")
                            .size(12.5)
                            .color(theme.text_2),
                    );
                    let (motw_text, motw_color) = motw_status_line(motw, theme);
                    ui.label(RichText::new(motw_text).size(12.5).color(motw_color));
                    ui.end_row();
                });

            if let Some(note) = &card.note {
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(note).size(12.0).color(theme.text_2)).wrap());
            }
        });
}

pub fn render_motw_warning(ui: &mut Ui, theme: &Theme, zone_label: &str) {
    let message = if zone_label.starts_with("Internet") {
        "Mark-of-the-Web: Downloaded from the Internet — exercise caution before running or opening externally."
            .to_owned()
    } else {
        format!("Mark-of-the-Web present ({zone_label}).")
    };
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.danger))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Icon::Warning.image(15.0, theme.danger));
                ui.add(
                    egui::Label::new(RichText::new(message).size(12.0).color(theme.danger)).wrap(),
                );
            });
        });
}

fn motw_status_line(motw: &MotwSummary, theme: &Theme) -> (String, Color32) {
    match motw {
        MotwSummary::Present { zone_label } => (format!("Present — {zone_label}"), theme.danger),
        MotwSummary::Absent => ("Not present".to_owned(), theme.text_2),
        MotwSummary::Unsupported => ("Not applicable on this OS".to_owned(), theme.text_2),
    }
}
