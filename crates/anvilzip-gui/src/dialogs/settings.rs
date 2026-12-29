use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use anvilzip_sandbox::integration_supported;
use egui::{Align, Color32, Context, Layout, Ui, vec2};
use tracing::warn;

use super::layout::{DIALOG_MARGIN, FooterNote, dialog_title, show_modal};
use super::settings_integration::{
    IntegrationTabState, render_footer_actions, render_integration_tab,
};
use super::settings_tabs::render_general_tab;
use crate::security::{SecurityVerifyReport, run_security_self_test};
use crate::settings::GuiSettings;
use crate::theme::{Theme, size};
use crate::ui::controls::{secondary_button, segmented};

/// Widest the window grows; a narrower main window gets a narrower dialog.
const MAX_WINDOW_W: f32 = 800.0;
const WINDOW_CLEARANCE: f32 = 8.0;
/// Both tabs take at least this height, so switching does not resize the window.
const TAB_HEIGHT: f32 = 410.0;

/// Content width inside the modal's margin and border.
fn content_width(ctx: &Context) -> f32 {
    let frame = 2.0 * (f32::from(DIALOG_MARGIN) + size::STROKE);
    MAX_WINDOW_W.min(ctx.content_rect().width() - WINDOW_CLEARANCE) - frame
}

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
    pub(super) verify_open: bool,
    integration: IntegrationTabState,
}

impl Default for SettingsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            tab: SettingsTab::General,
            security: SecurityCheckState::Idle,
            verify_open: false,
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

    fn close(&mut self) {
        self.open = false;
        self.verify_open = false;
        self.integration.on_dialog_closed();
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
    let width = content_width(ctx);
    let close = show_modal(ctx, theme, "settings_dialog", width, |ui, layout| {
        let tabs = [
            (SettingsTab::General, "General"),
            (SettingsTab::Integration, "Integration"),
        ];
        let tab_strip = |ui: &mut Ui| {
            if let Some(tab) = segmented(ui, theme, state.tab, &tabs) {
                state.tab = tab;
                state.verify_open = false;
            }
        };
        dialog_title(ui, |_| {}, "Settings", tab_strip);

        layout.body(ui, |ui| {
            let size = vec2(ui.available_width(), TAB_HEIGHT);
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
                state.close();
            }
            if state.tab == SettingsTab::Integration && integration_supported() {
                render_footer_actions(ui, ctx, theme, &mut state.integration);
            }
        });
    });

    if close {
        state.close();
    }
    changed
}

#[cfg(test)]
mod tests {
    use egui::{CentralPanel, Event, Id, Key, Modifiers, Pos2, RawInput, Rect, Vec2};

    use super::*;
    use crate::theme::LIGHT;

    /// Content widths over a 1120 px and a 720 px main window.
    const WIDTHS: [f32; 2] = [758.0, 670.0];

    fn worst_case_settings() -> GuiSettings {
        GuiSettings {
            allow_degraded_sandbox: true,
            default_extract_dir: Some("a".repeat(200).into()),
            ..GuiSettings::default()
        }
    }

    fn frame(ctx: &Context, screen: Vec2, events: Vec<Event>, run: impl FnMut(&mut Ui)) {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, screen)),
            events,
            ..RawInput::default()
        };
        let mut output = ctx.run_ui(input, run);
        output.textures_delta.clear();
    }

    fn dialog_frame(
        ctx: &Context,
        screen: Vec2,
        events: Vec<Event>,
        settings: &mut GuiSettings,
        state: &mut SettingsDialogState,
    ) {
        frame(ctx, screen, events, |ui| {
            show_settings_dialog(ui.ctx(), &LIGHT, settings, None, state);
        });
    }

    fn window_size(screen: Vec2, state: &mut SettingsDialogState) -> Vec2 {
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut settings = worst_case_settings();
        for _ in 0..4 {
            dialog_frame(&ctx, screen, Vec::new(), &mut settings, state);
        }
        ctx.memory(|m| m.area_rect(Id::unique("settings_dialog")))
            .map_or(Vec2::ZERO, |rect| rect.size())
    }

    #[test]
    fn general_tab_fits_both_widths() {
        for limit in WIDTHS {
            let mut state = SettingsDialogState::default();
            let mut settings = worst_case_settings();
            let ctx = Context::default();
            LIGHT.apply_to_ctx(&ctx, false);
            let mut width = 0.0;
            for _ in 0..3 {
                frame(&ctx, vec2(900.0, 900.0), Vec::new(), |ui| {
                    CentralPanel::default().show(ui, |ui| {
                        ui.allocate_ui(vec2(limit, 800.0), |ui| {
                            ui.set_width(limit);
                            render_general_tab(ui, &ctx, &LIGHT, &mut settings, None, &mut state);
                            width = ui.min_rect().width();
                        });
                    });
                });
            }
            assert!(width <= limit + 0.5, "{width} > {limit}");
        }
    }

    #[test]
    fn both_tabs_share_a_window_that_fits_the_main_window() {
        for (screen, max) in [
            (vec2(1120.0, 720.0), vec2(800.0, 560.0)),
            (vec2(720.0, 460.0), vec2(720.0, 460.0)),
        ] {
            let mut general = SettingsDialogState {
                open: true,
                ..SettingsDialogState::default()
            };
            let mut integration = SettingsDialogState::default();
            integration.open_integration_setup();
            let sizes = [&mut general, &mut integration].map(|state| window_size(screen, state));
            for size in sizes {
                assert!(size.x > 0.0 && size.x <= max.x, "{size:?} over {max:?}");
                assert!(size.y <= max.y, "{size:?} over {max:?}");
                // Content wider than the modal would stretch its frame past this.
                let expected = MAX_WINDOW_W.min(screen.x - WINDOW_CLEARANCE);
                assert!(size.x <= expected + 0.5, "overflow: {size:?}");
            }
            assert!((sizes[0].y - sizes[1].y).abs() < 0.5, "{sizes:?}");
        }
    }

    #[test]
    fn escape_closes_the_verify_popup_before_the_dialog() {
        let screen = vec2(1120.0, 720.0);
        let escape = || {
            vec![Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }]
        };
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut settings = GuiSettings::default();
        let mut state = SettingsDialogState {
            open: true,
            security: SecurityCheckState::Failed("probe failed".to_owned()),
            verify_open: true,
            ..SettingsDialogState::default()
        };
        for _ in 0..3 {
            dialog_frame(&ctx, screen, Vec::new(), &mut settings, &mut state);
        }
        dialog_frame(&ctx, screen, escape(), &mut settings, &mut state);
        assert!(state.open && !state.verify_open);
        dialog_frame(&ctx, screen, Vec::new(), &mut settings, &mut state);
        dialog_frame(&ctx, screen, escape(), &mut settings, &mut state);
        assert!(!state.open);
    }
}
