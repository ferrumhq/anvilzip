//! File associations: the common formats in a grid, the containers in a popup.

use anvilzip_sandbox::{
    FORMAT_ASSOC_GROUPS, FormatAssocGroup, IntegrationConfig, format_supported,
};
use egui::{Grid, Key, Label, Modifiers, Popup, PopupCloseBehavior, RichText, Ui};

use super::settings_group::{group, row};
use super::settings_integration::{APPLYING, integration_checkbox};
use crate::theme::{Theme, size};
use crate::ui::controls::compact_button;

const COLUMNS: usize = 3;
const COLUMN_GAP: f32 = 6.0;
const SCOPE_NOTE: &str = if cfg!(windows) {
    "Applies per-user in HKCU without admin rights."
} else {
    "Sets your default applications. No admin rights needed."
};

/// The groups this system can associate, either the common ones or the containers.
fn offered(extra: bool) -> impl Iterator<Item = &'static FormatAssocGroup> {
    FORMAT_ASSOC_GROUPS
        .iter()
        .filter(move |format| format.extra == extra && format_supported(format))
}

pub(super) fn formats_group(
    ui: &mut Ui,
    theme: &Theme,
    draft: &mut IntegrationConfig,
    others_open: &mut bool,
    applying: bool,
) {
    group(ui, theme, Some("Associate AnvilZip with"), |ui| {
        row(ui, |ui| {
            ui.add_enabled_ui(!applying, |ui| {
                let select = compact_button(ui, theme, "Select All");
                if select.on_disabled_hover_text(APPLYING).clicked() {
                    draft.select_all_formats();
                }
                let clear = compact_button(ui, theme, "Clear All");
                if clear.on_disabled_hover_text(APPLYING).clicked() {
                    draft.clear_all_formats();
                }
            });
        });

        format_grid(ui, theme, "integration_format_grid", draft, false, applying);
        row(ui, |ui| {
            other_formats_button(ui, theme, draft, others_open, applying);
        });

        let note = RichText::new(SCOPE_NOTE).size(11.5).color(theme.text_2);
        ui.add(Label::new(note).wrap());
    });
}

fn other_formats_button(
    ui: &mut Ui,
    theme: &Theme,
    draft: &mut IntegrationConfig,
    open: &mut bool,
    applying: bool,
) {
    let total = offered(true).count();
    let selected = offered(true)
        .filter(|format| draft.associated_formats.contains(format.id))
        .count();
    let label = format!("Other formats ({selected} of {total})...");
    let button = ui
        .add_enabled_ui(!applying, |ui| compact_button(ui, theme, &label))
        .inner
        .on_disabled_hover_text(APPLYING);
    if button.clicked() {
        *open = !*open;
    }

    let shown = Popup::from_response(&button)
        .open_bool(open)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            format_grid(
                ui,
                theme,
                "integration_other_formats",
                draft,
                true,
                applying,
            );
        });
    // The popup has already closed itself; `Settings` must not see the same key press.
    if shown.is_some() && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
        *open = false;
    }
}

fn format_grid(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    draft: &mut IntegrationConfig,
    extra: bool,
    applying: bool,
) {
    let formats: Vec<&FormatAssocGroup> = offered(extra).collect();
    Grid::new(id)
        .num_columns(COLUMNS)
        .min_row_height(size::ROW_H)
        .spacing([COLUMN_GAP, 0.0])
        .show(ui, |ui| {
            for line in formats.chunks(COLUMNS) {
                for format in line {
                    format_checkbox(ui, theme, draft, format, applying);
                }
                ui.end_row();
            }
        });
}

fn format_checkbox(
    ui: &mut Ui,
    theme: &Theme,
    draft: &mut IntegrationConfig,
    format: &FormatAssocGroup,
    applying: bool,
) {
    let mut checked = draft.associated_formats.contains(format.id);
    let label = format.label.split(" / ").next().unwrap_or(format.label);
    let tooltip = format!("{} ({})", format.description, format.extensions.join(", "));
    let response =
        integration_checkbox(ui, theme, !applying, &mut checked, label).on_hover_text(tooltip);
    if response.changed() {
        if checked {
            draft.associated_formats.insert(format.id.to_owned());
        } else {
            draft.associated_formats.remove(format.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use egui::{Context, Event, Pos2, RawInput, Rect, vec2};

    use super::*;
    use crate::dialogs::layout::show_modal;
    use crate::theme::LIGHT;

    #[test]
    fn escape_closes_the_popup_before_the_dialog() {
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut draft = IntegrationConfig::recommended_defaults();
        let mut open = true;
        let mut frame = |events: Vec<Event>, open: &mut bool| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 700.0))),
                events,
                ..RawInput::default()
            };
            let mut dialog_closes = false;
            let mut output = ctx.run_ui(input, |ui| {
                dialog_closes = show_modal(ui.ctx(), &LIGHT, "formats_test", 320.0, |ui, _| {
                    formats_group(ui, &LIGHT, &mut draft, open, false);
                });
            });
            output.textures_delta.clear();
            dialog_closes
        };
        let escape = || Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };

        for _ in 0..3 {
            assert!(!frame(Vec::new(), &mut open));
        }
        assert!(open);
        assert!(!frame(vec![escape()], &mut open), "the dialog must stay");
        assert!(!open);
        assert!(frame(vec![escape()], &mut open), "now the dialog closes");
    }
}
