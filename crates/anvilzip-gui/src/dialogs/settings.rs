use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use egui::{
    Align, Button, Color32, Context, CornerRadius, Id, Layout, Modal, RichText, Stroke, Ui, Vec2,
};
use tracing::warn;

use super::layout::{DialogLayout, modal_max_height};
use super::misc::{modal_footer_right, modal_frame};
use super::settings_integration::{IntegrationTabState, render_integration_tab};
use super::settings_tabs::{
    render_archiving_tab, render_behavior_tab, render_interface_tab, render_security_tab,
};
use crate::security::{SecurityVerifyReport, run_security_self_test};
use crate::settings::GuiSettings;
use crate::theme::Theme;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SettingsTab {
    #[default]
    Interface,
    Behavior,
    Archiving,
    Security,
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
            tab: SettingsTab::Interface,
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
    let modal = Modal::new(Id::unique("settings_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        ui.set_width(680.0);
        let mut layout = DialogLayout::begin(ui, modal_max_height(ui.ctx()));
        ui.label(RichText::new("Settings").size(18.0).strong());
        ui.add_space(10.0);

        layout.body(ui, |ui| {
            ui.horizontal_top(|ui| {
                let sidebar_rect = render_sidebar(ui, theme, &mut state.tab);
                ui.add_space(10.0);
                let content_rect = ui
                    .vertical(|ui| {
                        ui.set_width(510.0);
                        ui.set_min_height(350.0_f32.min(ui.available_height()));
                        match state.tab {
                            SettingsTab::Interface => {
                                changed |= render_interface_tab(ui, theme, settings, system_accent);
                            }
                            SettingsTab::Behavior => {
                                changed |= render_behavior_tab(ui, theme, settings);
                            }
                            SettingsTab::Archiving => {
                                changed |= render_archiving_tab(ui, theme, settings);
                            }
                            SettingsTab::Security => {
                                changed |= render_security_tab(ui, ctx, theme, settings, state);
                            }
                            SettingsTab::Integration => {
                                render_integration_tab(ui, ctx, theme, &mut state.integration);
                            }
                        }
                    })
                    .response
                    .rect;
                // Paint divider with measured pane height; ui.separator() expands to viewport height inside Modal.
                let sep_x = f32::midpoint(sidebar_rect.max.x, content_rect.min.x);
                let y_range = sidebar_rect.top().min(content_rect.top())
                    ..=sidebar_rect.bottom().max(content_rect.bottom());
                ui.painter()
                    .vline(sep_x, y_range, Stroke::new(1.0, theme.line));
            });
        });

        layout.footer(ui, |ui| {
            let footer_sep = ui.available_rect_before_wrap();
            ui.painter().hline(
                footer_sep.x_range(),
                footer_sep.top(),
                Stroke::new(1.0, theme.line),
            );
            ui.add_space(10.0);
            modal_footer_right(ui, |ui| {
                if ui.button("Close").clicked() {
                    state.open = false;
                    state.integration.on_dialog_closed();
                }
            });
        });
    });

    if resp.should_close() {
        state.open = false;
        state.integration.on_dialog_closed();
    }
    changed
}

fn render_sidebar(ui: &mut Ui, theme: &Theme, active: &mut SettingsTab) -> egui::Rect {
    ui.vertical(|ui| {
        ui.set_width(148.0);
        for (tab, label) in [
            (SettingsTab::Interface, "Interface"),
            (SettingsTab::Behavior, "Files & Behavior"),
            (SettingsTab::Archiving, "Archiving"),
            (SettingsTab::Security, "Security & Sandbox"),
            (SettingsTab::Integration, "Integration"),
        ] {
            let selected = *active == tab;
            let fill = if selected {
                theme.selected
            } else {
                Color32::TRANSPARENT
            };
            let stroke = if selected {
                Stroke::new(1.0, theme.accent)
            } else {
                Stroke::NONE
            };
            let fg = if selected { theme.text } else { theme.text_2 };
            let btn = Button::new(RichText::new(label).color(fg))
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(4))
                .min_size(Vec2::new(144.0, 28.0));
            ui.with_layout(Layout::top_down_justified(Align::LEFT), |ui| {
                if ui.add(btn).clicked() {
                    *active = tab;
                }
            });
        }
    })
    .response
    .rect
}
