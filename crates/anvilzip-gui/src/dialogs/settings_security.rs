//! The `Security` group and the popup holding the `verify-security` result.

use egui::{
    Align, Context, Label, Layout, Popup, PopupCloseBehavior, RectAlign, RichText, ScrollArea, Ui,
    vec2,
};

use super::settings::{SecurityCheckState, SettingsDialogState};
use super::settings_group::group;
use crate::icons::Icon;
use crate::security::{SecurityVerifyReport, platform_sandbox_summary};
use crate::settings::GuiSettings;
use crate::theme::Theme;
use crate::ui::controls::{checkbox, compact_button};
use crate::ui::throttled_spinner;

const SPLIT_GAP: f32 = 16.0;
/// Share of the width taken by the checkboxes; the sandbox status gets the rest.
const TOGGLES_SHARE: f32 = 0.6;
const POPUP_W: f32 = 380.0;
const CHECKS_MAX_H: f32 = 150.0;

pub(super) fn render_security_group(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    settings: &mut GuiSettings,
    state: &mut SettingsDialogState,
) -> bool {
    group(ui, theme, "Security", |ui| {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = SPLIT_GAP;
            let room = ui.available_width() - SPLIT_GAP;
            let left = (room * TOGGLES_SHARE).floor();
            let changed = column(ui, left, |ui| protection_toggles(ui, theme, settings));
            column(ui, room - left, |ui| {
                sandbox_status(ui, ctx, theme, settings.allow_degraded_sandbox, state);
            });
            changed
        })
        .inner
    })
}

fn column<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        add(ui)
    })
    .inner
}

fn protection_toggles(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = false;
    for (on, label) in [
        (
            &mut settings.propagate_motw,
            "Propagate Mark-of-the-Web (Zone.Identifier)",
        ),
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
    changed
}

fn sandbox_status(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    degraded: bool,
    state: &mut SettingsDialogState,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.add(Icon::Lock.image(15.0, theme.accent));
        let summary = RichText::new(platform_sandbox_summary()).color(theme.text);
        ui.add(Label::new(summary).wrap());
    });
    let running = matches!(state.security(), SecurityCheckState::Running(_));
    let verify = ui.add_enabled_ui(!running, |ui| {
        compact_button(ui, theme, "Run verify-security")
    });
    let verify = verify
        .inner
        .on_disabled_hover_text("A check is already running.");

    let mut open = state.verify_open;
    let was_open = open;
    Popup::from_response(&verify)
        .open_bool(&mut open)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .align(RectAlign::TOP_END)
        .show(|ui| {
            ui.set_width(POPUP_W);
            render_security_outcome(ui, theme, state.security());
        });
    // `Esc` belongs to the popup while it is open, or it would close Settings as well.
    if was_open && !open {
        ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    }
    if verify.clicked() {
        state.start_verify(ctx);
        open = true;
        ctx.request_repaint();
    }
    state.verify_open = open;

    if degraded {
        let text = "Warning: enables fallback when full OS sandboxing cannot initialize.";
        ui.add(Label::new(RichText::new(text).size(11.5).color(theme.danger)).wrap());
    }
}

fn render_security_outcome(ui: &mut Ui, theme: &Theme, security: &SecurityCheckState) {
    match security {
        SecurityCheckState::Idle => {}
        SecurityCheckState::Running(_) => {
            ui.horizontal_wrapped(|ui| {
                throttled_spinner(ui);
                ui.label(
                    RichText::new("Running sandbox self-tests (locked + extract isolation)...")
                        .color(theme.text_2),
                );
            });
        }
        SecurityCheckState::Failed(err) => {
            ui.horizontal_wrapped(|ui| {
                ui.add(Icon::Warning.image(15.0, theme.danger));
                ui.label(RichText::new(format!("Verification failed: {err}")).color(theme.danger));
            });
        }
        SecurityCheckState::Done(report) => render_report(ui, theme, report),
    }
}

fn render_report(ui: &mut Ui, theme: &Theme, report: &SecurityVerifyReport) {
    let (icon, color, heading) = if report.passed {
        (Icon::Done, theme.ok, "All sandbox isolation checks passed")
    } else {
        (
            Icon::Warning,
            theme.danger,
            "Some sandbox isolation checks failed",
        )
    };
    ui.horizontal_wrapped(|ui| {
        ui.add(icon.image(15.0, color));
        ui.label(
            RichText::new(format!("{heading} ({})", report.status.platform))
                .strong()
                .color(color),
        );
    });
    ui.add_space(6.0);
    ScrollArea::vertical()
        .max_height(CHECKS_MAX_H)
        // The popup keeps its spinner-sized area for a frame; this lets the list grow past it.
        .min_scrolled_height(CHECKS_MAX_H)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for check in &report.checks {
                ui.horizontal_wrapped(|ui| {
                    let (icon, color) = if check.passed {
                        (Icon::Check, theme.ok)
                    } else {
                        (Icon::Close, theme.danger)
                    };
                    ui.add(icon.image(13.0, color));
                    ui.label(
                        RichText::new(check.name)
                            .monospace()
                            .size(11.5)
                            .color(theme.text),
                    );
                    ui.label(RichText::new(&check.detail).size(12.0).color(theme.text_2));
                });
            }
        });
}
