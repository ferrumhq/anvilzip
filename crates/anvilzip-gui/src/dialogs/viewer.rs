use std::path::{Path, PathBuf};

use anvilzip_guard::is_dangerous_extension;
use anvilzip_types::SafeRelativePath;
use egui::{Context, CornerRadius, Frame, Margin, RichText, Stroke};

use super::layout::{FooterNote, dialog_title, modal_footer_right, show_modal};
use super::viewer_audio::{AudioUiState, show_audio_panel};
use super::viewer_panels::{
    BinaryUiState, ImageUiState, show_binary_panel, show_external_card_panel, show_image_panel,
};
use super::viewer_text::{TextUiState, show_text_panel};
use crate::fs_model::format_size;
use crate::icons::Icon;
use crate::system_icons::{IconKey, SystemIconCache};
use crate::theme::Theme;
use crate::ui::controls::{danger_outline_button, primary_button, secondary_button};
use crate::viewer::{PreviewData, PreviewPayload, ViewJobSpec, ViewSource};

enum ViewerUiState {
    Text(TextUiState),
    Binary(BinaryUiState),
    Image(ImageUiState),
    ExternalCard,
    Audio(AudioUiState),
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
            PreviewPayload::Audio(a) => ViewerUiState::Audio(AudioUiState::new(a)),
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

/// A narrow card whose main action is the external application.
const fn is_card(payload: &PreviewPayload) -> bool {
    matches!(
        payload,
        PreviewPayload::ExternalCard(_) | PreviewPayload::Audio(_)
    )
}

pub fn show_viewer(
    ctx: &Context,
    theme: &Theme,
    state: &mut ViewerState,
    icons: &mut SystemIconCache,
) -> Option<ViewerAction> {
    let mut action = None;
    let mut open_requested = false;
    let modal_width = if is_card(&state.data.payload) {
        (ctx.content_rect().width() - 96.0).clamp(440.0, 520.0)
    } else {
        (ctx.content_rect().width() - 96.0).clamp(640.0, 920.0)
    };

    let close = show_modal(
        ctx,
        theme,
        "builtin_file_viewer",
        modal_width,
        |ui, layout| {
            let icon_key =
                IconKey::for_view_source(&state.data.spec.display_name, &state.data.spec.source);
            show_viewer_header(ui, theme, &state.data, icons, &icon_key);
            ui.add_space(10.0);

            layout.body(ui, |ui| match (&state.data.payload, &mut state.ui_state) {
                (PreviewPayload::Text(text), ViewerUiState::Text(text_ui)) => {
                    show_text_panel(ui, ctx, theme, text, state.data.total_bytes, text_ui);
                }
                (PreviewPayload::Binary(bin), ViewerUiState::Binary(bin_ui)) => {
                    show_binary_panel(ui, theme, bin, state.data.total_bytes, bin_ui);
                }
                (PreviewPayload::Image(image), ViewerUiState::Image(image_ui)) => {
                    show_image_panel(ui, theme, image, image_ui);
                }
                (PreviewPayload::ExternalCard(card), ViewerUiState::ExternalCard) => {
                    show_external_card_panel(
                        ui,
                        theme,
                        card,
                        state.data.total_bytes,
                        icons,
                        &icon_key,
                    );
                }
                (PreviewPayload::Audio(card), ViewerUiState::Audio(audio_ui)) => {
                    show_audio_panel(ui, theme, card, &state.data.spec.display_name, audio_ui);
                }
                _ => {}
            });

            if state.confirm_dangerous_open {
                layout.footer(ui, |ui| {
                    show_dangerous_open_confirm(ui, theme, state, &mut action);
                });
            } else {
                layout.buttons(ui, theme, FooterNote::None, |ui| {
                    show_viewer_footer(ui, theme, state, &mut action, &mut open_requested);
                });
            }
        },
    );

    if open_requested {
        if state.requires_external_confirmation() {
            state.confirm_dangerous_open = true;
        } else {
            action = Some(ViewerAction::OpenExternal(Box::new(
                state.data.spec.with_force_external(),
            )));
        }
    }

    if close && action.is_none() {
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
    if secondary_button(ui, theme, "Close", None).clicked() {
        *action = Some(ViewerAction::Close);
    }
    let label = "Open in external app";
    let open = if is_card(&state.data.payload) {
        primary_button(ui, theme, label, true)
    } else {
        secondary_button(ui, theme, label, None)
    };
    if open.clicked() {
        *open_requested = true;
    }
    if let Some(path) = local_executable(&state.data)
        && secondary_button(ui, theme, "Open as archive", None).clicked()
    {
        *action = Some(ViewerAction::OpenAsArchive(path.to_path_buf()));
    }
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
                if secondary_button(ui, theme, "Cancel", None).clicked() {
                    state.confirm_dangerous_open = false;
                }
                if danger_outline_button(ui, theme, "Open anyway").clicked() {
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
    let source_badge = if data.spec.source.is_from_archive() {
        "Archive  •  Read-only preview"
    } else {
        "Read-only preview"
    };
    let badge = format!("{}  •  {source_badge}", format_size(data.total_bytes));
    dialog_title(
        ui,
        |ui| {
            icons.paint_icon(ui, icon_key, 20.0);
        },
        &data.spec.display_name,
        |ui| {
            ui.label(RichText::new(badge).size(12.0).color(theme.text_2));
        },
    );
    ui.add(
        egui::Label::new(
            RichText::new(data.spec.source.display_location())
                .size(12.0)
                .color(theme.text_2),
        )
        .truncate(),
    );
}
