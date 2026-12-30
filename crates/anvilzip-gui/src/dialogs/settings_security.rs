//! The `Security` section.

use egui::{Label, RichText, Ui};

use super::settings_group::{check_row, control_row, group};
use crate::settings::GuiSettings;
use crate::theme::Theme;
use crate::ui::controls::compact_button;
use crate::update;

const GROUP_GAP: f32 = 12.0;

/// What the update rows show and ask for; the app owns the updater itself.
#[derive(Default)]
pub struct UpdatesView {
    pub summary: String,
    pub check_requested: bool,
}

pub(super) fn render_security_group(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
    updates: &mut UpdatesView,
) -> bool {
    let title = update::supported().then_some("Sandbox");
    let mut changed = group(ui, theme, title, |ui| {
        let mut changed = false;
        for (on, label) in [
            (
                &mut settings.strict_extract_quotas,
                "Use strict zip-bomb quotas (128 MiB/file, 512 MiB total, 50x ratio)",
            ),
            (
                &mut settings.allow_degraded_sandbox,
                "Allow degraded OS sandbox if strict isolation is unavailable",
            ),
        ] {
            changed |= check_row(ui, theme, on, label).changed();
        }
        if settings.allow_degraded_sandbox {
            let text = "Warning: enables fallback when full OS sandboxing cannot initialize.";
            ui.add(Label::new(RichText::new(text).size(11.5).color(theme.danger)).wrap());
        }
        changed
    });
    if update::supported() {
        ui.add_space(GROUP_GAP);
        changed |= render_updates(ui, theme, settings, updates);
    }
    changed
}

fn render_updates(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
    updates: &mut UpdatesView,
) -> bool {
    group(ui, theme, Some("Updates"), |ui| {
        let mut on = settings
            .check_updates
            .unwrap_or_else(update::enabled_by_default);
        let toggled = check_row(ui, theme, &mut on, "Check for updates once a day").changed();
        if toggled {
            settings.check_updates = Some(on);
        }
        control_row(ui, |ui| {
            if compact_button(ui, theme, "Check now").clicked() {
                updates.check_requested = true;
            }
            let summary = RichText::new(&updates.summary).color(theme.text_2);
            ui.add(Label::new(summary).truncate());
        });
        toggled
    })
}
