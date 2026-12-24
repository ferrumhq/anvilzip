use std::time::{Duration, Instant};

use egui::{
    Color32, Context, CornerRadius, FontId, Frame, Margin, RichText, ScrollArea, Stroke, Ui,
};

use crate::fs_model::format_size;
use crate::icons::Icon;
use crate::security::MotwSummary;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::Theme;
use crate::ui::throttled_spinner;
use crate::viewer::{
    BinaryPreview, ExternalCardPreview, HEX_DUMP_HEADER, HashPoll, PendingHash, ViewSource,
    format_hex_dump_lines,
};

const COPY_FEEDBACK: Duration = Duration::from_secs(2);

pub struct BinaryUiState {
    hex_lines: Vec<String>,
    show_hex: bool,
    copied_hash_until: Option<Instant>,
}

impl BinaryUiState {
    #[must_use]
    pub fn new(preview: &BinaryPreview) -> Self {
        Self {
            hex_lines: format_hex_dump_lines(&preview.hex_bytes),
            show_hex: true,
            copied_hash_until: None,
        }
    }
}

pub enum CardHashState {
    Idle,
    Computing(PendingHash),
    Ready(String),
    Error(String),
}

pub struct ExternalCardUiState {
    pub hash: CardHashState,
    copied_hash_until: Option<Instant>,
}

impl Default for ExternalCardUiState {
    fn default() -> Self {
        Self {
            hash: CardHashState::Idle,
            copied_hash_until: None,
        }
    }
}

impl ExternalCardUiState {
    pub fn poll(&mut self) {
        let next = match &self.hash {
            CardHashState::Computing(pending) => match pending.poll() {
                HashPoll::Pending => None,
                HashPoll::Ready(hex) => Some(CardHashState::Ready(hex)),
                HashPoll::Failed(msg) => Some(CardHashState::Error(msg)),
                HashPoll::Cancelled => Some(CardHashState::Idle),
            },
            _ => None,
        };
        if let Some(state) = next {
            self.hash = state;
        }
    }
}

pub fn show_binary_panel(
    ui: &mut Ui,
    ctx: &Context,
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

                    ui.label(RichText::new("SHA-256").size(12.5).color(theme.text_2));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&bin.sha256_hex)
                                    .font(FontId::monospace(11.5))
                                    .color(theme.text),
                            )
                            .selectable(true),
                        );
                        let copied = state
                            .copied_hash_until
                            .is_some_and(|until| Instant::now() < until);
                        if copied {
                            ctx.request_repaint_after(Duration::from_millis(250));
                        }
                        if ui
                            .small_button(if copied { "Copied" } else { "Copy" })
                            .clicked()
                        {
                            ctx.copy_text(bin.sha256_hex.clone());
                            state.copied_hash_until = Some(Instant::now() + COPY_FEEDBACK);
                        }
                    });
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

#[allow(clippy::too_many_arguments)]
pub fn show_external_card_panel(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    card: &ExternalCardPreview,
    source: &ViewSource,
    total_bytes: u64,
    motw: &MotwSummary,
    state: &mut ExternalCardUiState,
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

                    ui.label(RichText::new("SHA-256").size(12.5).color(theme.text_2));
                    show_card_hash_section(ui, ctx, theme, source, state);
                    ui.end_row();
                });

            if let Some(note) = &card.note {
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(note).size(12.0).color(theme.text_2)).wrap());
            }
        });
}

fn show_card_hash_section(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    source: &ViewSource,
    state: &mut ExternalCardUiState,
) {
    match &state.hash {
        CardHashState::Idle => {
            if ui.small_button("Compute SHA-256").clicked() {
                state.hash =
                    CardHashState::Computing(PendingHash::spawn(source.clone(), ctx.clone()));
            }
        }
        CardHashState::Computing(_) => {
            ui.horizontal(|ui| {
                throttled_spinner(ui);
                ui.label(RichText::new("Computing...").size(12.0).color(theme.text_2));
                if ui.small_button("Cancel").clicked() {
                    state.hash = CardHashState::Idle;
                }
            });
        }
        CardHashState::Ready(hex) => {
            let hex_copy = hex.clone();
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(&hex_copy)
                            .font(FontId::monospace(11.0))
                            .color(theme.text),
                    )
                    .selectable(true)
                    .wrap(),
                );
                let copied = state
                    .copied_hash_until
                    .is_some_and(|until| Instant::now() < until);
                if copied {
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
                if ui
                    .small_button(if copied { "Copied" } else { "Copy" })
                    .clicked()
                {
                    ctx.copy_text(hex_copy);
                    state.copied_hash_until = Some(Instant::now() + COPY_FEEDBACK);
                }
            });
        }
        CardHashState::Error(msg) => {
            let err_text = format!("Failed: {msg}");
            let mut retry = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new(err_text).size(12.0).color(theme.danger));
                if ui.small_button("Retry").clicked() {
                    retry = true;
                }
            });
            if retry {
                state.hash =
                    CardHashState::Computing(PendingHash::spawn(source.clone(), ctx.clone()));
            }
        }
    }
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
