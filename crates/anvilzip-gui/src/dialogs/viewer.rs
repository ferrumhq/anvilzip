use std::path::{Path, PathBuf};

use anvilzip_guard::is_dangerous_extension;
use anvilzip_types::SafeRelativePath;
use egui::{
    Align, Button, Context, CornerRadius, Frame, Id, Layout, Margin, Modal, RichText, Stroke,
};

use super::layout::{DialogLayout, modal_max_height};
use super::misc::{modal_footer_right, modal_frame};
use super::viewer_panels::{
    BinaryUiState, ImageUiState, show_binary_panel, show_external_card_panel, show_image_panel,
};
use super::viewer_text::{TextUiState, show_text_panel};
use crate::fs_model::format_size;
use crate::icons::Icon;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::Theme;
use crate::viewer::{PreviewData, PreviewPayload, ViewJobSpec, ViewSource};

enum ViewerUiState {
    Text(TextUiState),
    Binary(BinaryUiState),
    Image(ImageUiState),
    ExternalCard,
}

pub struct ViewerState {
    data: PreviewData,
    ui_state: ViewerUiState,
    confirm_dangerous_open: bool,
}

impl ViewerState {
    #[must_use]
    pub fn new(mut data: PreviewData) -> Self {
        let ui_state = match &mut data.payload {
            PreviewPayload::Text(t) => ViewerUiState::Text(TextUiState::new(&t.content)),
            PreviewPayload::Binary(b) => ViewerUiState::Binary(BinaryUiState::new(b)),
            PreviewPayload::Image(i) => ViewerUiState::Image(ImageUiState::new(i)),
            PreviewPayload::ExternalCard(_) => ViewerUiState::ExternalCard,
        };
        Self {
            data,
            ui_state,
            confirm_dangerous_open: false,
        }
    }

    fn requires_external_confirmation(&self) -> bool {
        if self.data.spec.source.is_dangerous_archive_entry() {
            return true;
        }
        if matches!(self.data.payload, PreviewPayload::Binary(_))
            && let Ok(rel) = SafeRelativePath::parse(&self.data.spec.display_name)
            && is_dangerous_extension(&rel)
        {
            return true;
        }
        false
    }
}

pub enum ViewerAction {
    OpenExternal(Box<ViewJobSpec>),
    /// Browse a local executable's embedded archive or sections.
    OpenAsArchive(PathBuf),
    Close,
}

/// The local executable shown in the card, if this preview is one. Files inside an archive
/// are excluded: opening them would mean writing them to disk first.
fn local_executable(data: &PreviewData) -> Option<&Path> {
    let ViewSource::Local { path } = &data.spec.source else {
        return None;
    };
    let is_executable = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ["exe", "dll", "sys", "ocx", "cpl", "scr", "drv", "efi"]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        });
    (is_executable && matches!(data.payload, PreviewPayload::Binary(_))).then_some(path)
}

pub fn show_viewer(
    ctx: &Context,
    theme: &Theme,
    state: &mut ViewerState,
    icons: &mut SystemIconCache,
) -> Option<ViewerAction> {
    let mut action = None;
    let mut open_requested = false;
    let modal_width = if matches!(state.data.payload, PreviewPayload::ExternalCard(_)) {
        (ctx.content_rect().width() - 96.0).clamp(440.0, 520.0)
    } else {
        (ctx.content_rect().width() - 96.0).clamp(640.0, 920.0)
    };

    let modal = Modal::new(Id::unique("builtin_file_viewer"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(modal_width);
        let mut layout = DialogLayout::begin(ui, modal_max_height(ui.ctx()));
        let icon_key =
            IconKey::for_view_source(&state.data.spec.display_name, &state.data.spec.source);
        show_viewer_header(ui, theme, &state.data, icons, &icon_key);
        ui.add_space(10.0);

        layout.body(ui, |ui| match (&state.data.payload, &mut state.ui_state) {
            (PreviewPayload::Text(text), ViewerUiState::Text(text_ui)) => {
                show_text_panel(ui, ctx, theme, text, state.data.total_bytes, text_ui);
            }
            (PreviewPayload::Binary(bin), ViewerUiState::Binary(bin_ui)) => {
                show_binary_panel(
                    ui,
                    theme,
                    bin,
                    state.data.total_bytes,
                    &state.data.motw,
                    bin_ui,
                );
            }
            (PreviewPayload::Image(image), ViewerUiState::Image(image_ui)) => {
                show_image_panel(ui, theme, image, &state.data.motw, image_ui);
            }
            (PreviewPayload::ExternalCard(card), ViewerUiState::ExternalCard) => {
                show_external_card_panel(
                    ui,
                    theme,
                    card,
                    state.data.total_bytes,
                    &state.data.motw,
                    icons,
                    &icon_key,
                );
            }
            _ => {}
        });

        layout.footer(ui, |ui| {
            if state.confirm_dangerous_open {
                show_dangerous_open_confirm(ui, theme, state, &mut action);
            } else {
                show_viewer_footer(ui, theme, state, &mut action, &mut open_requested);
            }
        });
    });

    if open_requested {
        if state.requires_external_confirmation() {
            state.confirm_dangerous_open = true;
        } else {
            action = Some(ViewerAction::OpenExternal(Box::new(
                state.data.spec.with_force_external(),
            )));
        }
    }

    if resp.should_close() && action.is_none() {
        if state.confirm_dangerous_open {
            state.confirm_dangerous_open = false;
        } else if let ViewerUiState::Text(text_ui) = &mut state.ui_state
            && text_ui.is_search_open()
        {
            text_ui.close_search();
        } else {
            action = Some(ViewerAction::Close);
        }
    }

    action
}

fn show_viewer_footer(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &ViewerState,
    action: &mut Option<ViewerAction>,
    open_requested: &mut bool,
) {
    let is_external_card = matches!(state.data.payload, PreviewPayload::ExternalCard(_));
    modal_footer_right(ui, |ui| {
        if ui.button("Close").clicked() {
            *action = Some(ViewerAction::Close);
        }
        let open_ext = if is_external_card {
            Button::new(RichText::new("Open in external app").color(theme.on_accent))
                .fill(theme.accent)
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(4))
        } else {
            Button::new(RichText::new("Open in external app").color(theme.text))
                .fill(theme.control)
                .stroke(Stroke::new(1.0, theme.line))
                .corner_radius(CornerRadius::same(4))
        };
        if ui.add(open_ext).clicked() {
            *open_requested = true;
        }
        if let Some(path) = local_executable(&state.data) {
            let browse = Button::new(RichText::new("Open as archive").color(theme.text))
                .fill(theme.control)
                .stroke(Stroke::new(1.0, theme.line))
                .corner_radius(CornerRadius::same(4));
            if ui.add(browse).clicked() {
                *action = Some(ViewerAction::OpenAsArchive(path.to_path_buf()));
            }
        }
    });
}

fn show_dangerous_open_confirm(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut ViewerState,
    action: &mut Option<ViewerAction>,
) {
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.danger))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Icon::Warning.image(16.0, theme.danger));
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "Security warning: \"{}\" has a potentially executable or dangerous extension. Opening it externally will pass it to your operating system outside the sandbox.",
                            state.data.spec.display_name
                        ))
                        .size(12.5)
                        .color(theme.danger),
                    )
                    .wrap(),
                );
            });
            ui.add_space(8.0);
            modal_footer_right(ui, |ui| {
                if ui.button("Cancel").clicked() {
                    state.confirm_dangerous_open = false;
                }
                let confirm_btn = Button::new(RichText::new("Open anyway").color(theme.danger))
                    .fill(theme.control)
                    .stroke(Stroke::new(1.0, theme.danger))
                    .corner_radius(CornerRadius::same(4));
                if ui.add(confirm_btn).clicked() {
                    *action = Some(ViewerAction::OpenExternal(Box::new(
                        state.data.spec.with_force_external(),
                    )));
                }
            });
        });
}

fn show_viewer_header(
    ui: &mut egui::Ui,
    theme: &Theme,
    data: &PreviewData,
    icons: &mut SystemIconCache,
    icon_key: &IconKey,
) {
    ui.horizontal(|ui| {
        icons.paint_icon(ui, icon_key, 20.0);
        // The badge claims its width first; the name gets what is left and is elided with a tooltip.
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let source_badge = if data.spec.source.is_from_archive() {
                "Archive  •  Read-only preview"
            } else {
                "Read-only preview"
            };
            ui.label(
                RichText::new(format!(
                    "{}  •  {source_badge}",
                    format_size(data.total_bytes)
                ))
                .size(12.0)
                .color(theme.text_2),
            );
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let name = RichText::new(&data.spec.display_name).size(18.0).strong();
                ui.add(egui::Label::new(name).truncate());
            });
        });
    });
    ui.add_space(4.0);
    ui.add(
        egui::Label::new(
            RichText::new(data.spec.source.display_location())
                .size(12.0)
                .color(theme.text_2),
        )
        .truncate(),
    );
}
