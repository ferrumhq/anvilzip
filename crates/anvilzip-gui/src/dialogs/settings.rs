use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use anvilzip_sandbox::integration_supported;
use egui::{Align, Color32, Context, Layout, vec2};
use tracing::warn;

use super::layout::{FooterNote, dialog_title, show_modal};
use super::settings_integration::{
    IntegrationTabState, TAB_HEIGHT, render_footer_actions, render_integration_tab,
};
use super::settings_tabs::render_general_tab;
use crate::security::{SecurityVerifyReport, run_security_self_test};
use crate::settings::GuiSettings;
use crate::theme::Theme;
use crate::ui::controls::{secondary_button, segmented};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SettingsTab {
    #[default]
    General,
    Integration,
}

pub(super) enum SecurityCheckState {
    Idle,
    Running(Receiver<anvilzip_types::Result<SecurityVerifyReport>>),
    Done(SecurityVerifyReport),
    Failed(String),
}

pub struct SettingsDialogState {
    pub open: bool,
    tab: SettingsTab,
    security: SecurityCheckState,
    integration: IntegrationTabState,
}

impl Default for SettingsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            tab: SettingsTab::General,
            security: SecurityCheckState::Idle,
            integration: IntegrationTabState::default(),
        }
    }
}

impl SettingsDialogState {
    pub fn open_integration_setup(&mut self) {
        self.open = true;
        self.tab = SettingsTab::Integration;
        self.integration.open_setup_mode();
    }

    pub fn poll_integration(&mut self) {
        self.integration.poll();
    }

    pub(super) const fn security(&self) -> &SecurityCheckState {
        &self.security
    }

    pub fn poll_security(&mut self) {
        let outcome = match &self.security {
            SecurityCheckState::Running(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    self.security = SecurityCheckState::Failed(
                        "security self-test thread disconnected unexpectedly".to_owned(),
                    );
                    None
                }
            },
            _ => None,
        };
        if let Some(result) = outcome {
            self.security = match result {
                Ok(report) => SecurityCheckState::Done(report),
                Err(err) => SecurityCheckState::Failed(err.to_string()),
            };
        }
    }

    pub(super) fn start_verify(&mut self, ctx: &Context) {
        if matches!(self.security, SecurityCheckState::Running(_)) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        thread::spawn(move || {
            let result = run_security_self_test();
            if tx.send(result).is_err() {
                warn!("dropped verify-security result because Settings dialog closed");
            }
            repaint.request_repaint();
        });
        self.security = SecurityCheckState::Running(rx);
    }
}

pub fn show_settings_dialog(
    ctx: &Context,
    theme: &Theme,
    settings: &mut GuiSettings,
    system_accent: Option<Color32>,
    state: &mut SettingsDialogState,
) -> bool {
    if !state.open {
        return false;
    }
    state.poll_security();
    state.poll_integration();

    let mut changed = false;
    let close = show_modal(ctx, theme, "settings_dialog", 520.0, |ui, layout| {
        dialog_title(ui, |_| {}, "Settings", |_| {});
        let tabs = [
            (SettingsTab::General, "General"),
            (SettingsTab::Integration, "Integration"),
        ];
        if let Some(tab) = segmented(ui, theme, state.tab, &tabs) {
            state.tab = tab;
        }
        ui.add_space(6.0);

        layout.body(ui, |ui| {
            // Both tabs take the same height, so switching does not resize the window.
            let size = vec2(ui.available_width(), ui.available_height().min(TAB_HEIGHT));
            ui.allocate_ui_with_layout(size, Layout::top_down(Align::Min), |ui| {
                ui.set_min_size(size);
                match state.tab {
                    SettingsTab::General => {
                        changed |=
                            render_general_tab(ui, ctx, theme, settings, system_accent, state);
                    }
                    SettingsTab::Integration => {
                        render_integration_tab(ui, theme, &mut state.integration);
                    }
                }
            });
        });

        layout.buttons(ui, theme, FooterNote::None, |ui| {
            if secondary_button(ui, theme, "Close", None).clicked() {
                state.open = false;
                state.integration.on_dialog_closed();
            }
            if state.tab == SettingsTab::Integration && integration_supported() {
                render_footer_actions(ui, ctx, theme, &mut state.integration);
            }
        });
    });

    if close {
        state.open = false;
        state.integration.on_dialog_closed();
    }
    changed
}

#[cfg(test)]
mod tests {
    use egui::{CentralPanel, Pos2, RawInput, Rect};

    use super::*;
    use crate::theme::LIGHT;

    #[test]
    fn general_list_fits_the_settings_window() {
        const WIDTH: f32 = 520.0;
        let mut state = SettingsDialogState::default();
        let mut settings = GuiSettings {
            allow_degraded_sandbox: true,
            default_extract_dir: Some("a".repeat(200).into()),
            ..GuiSettings::default()
        };
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut width = 0.0;
        for _ in 0..3 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 900.0))),
                ..RawInput::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                CentralPanel::default().show(ui, |ui| {
                    ui.allocate_ui(vec2(WIDTH, 800.0), |ui| {
                        ui.set_width(WIDTH);
                        render_general_tab(ui, &ctx, &LIGHT, &mut settings, None, &mut state);
                        width = ui.min_rect().width();
                    });
                });
            });
            output.textures_delta.clear();
        }
        assert!(width <= WIDTH + 0.5, "{width}");
    }
}
