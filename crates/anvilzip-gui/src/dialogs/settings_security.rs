//! The `Security` group.

use egui::{Label, RichText, Ui};

use super::settings_group::group;
use crate::settings::GuiSettings;
use crate::theme::Theme;
use crate::ui::controls::checkbox;

pub(super) fn render_security_group(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
) -> bool {
    group(ui, theme, "Security", |ui| {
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
            changed |= checkbox(ui, theme, on, label).changed();
        }
        if settings.allow_degraded_sandbox {
            let text = "Warning: enables fallback when full OS sandboxing cannot initialize.";
            ui.add(Label::new(RichText::new(text).size(11.5).color(theme.danger)).wrap());
        }
        changed
    })
}
