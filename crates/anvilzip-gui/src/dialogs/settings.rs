use anvilzip_sandbox::integration_supported;
use egui::{Align, Color32, Context, Layout, Ui, vec2};

use super::layout::{DIALOG_MARGIN, FooterNote, dialog_title, show_modal};
use super::settings_integration::{
    IntegrationTabState, render_footer_actions, render_integration_tab,
};
use super::settings_nav::{SettingsSection, section_list};
use super::settings_security::{UpdatesView, render_security_group};
use super::settings_tabs::{render_appearance, render_archives, render_files};
use crate::settings::GuiSettings;
use crate::theme::{Theme, size};
use crate::ui::controls::secondary_button;

/// Widest the window grows; a narrower main window gets a narrower dialog.
const MAX_WINDOW_W: f32 = 800.0;
const WINDOW_CLEARANCE: f32 = 8.0;
/// Every section takes this height, so switching does not resize the window.
const TAB_HEIGHT: f32 = 410.0;
const NAV_W: f32 = 150.0;
const NAV_GAP: f32 = 16.0;

/// Content width inside the modal's margin and border.
fn content_width(ctx: &Context) -> f32 {
    let frame = 2.0 * (f32::from(DIALOG_MARGIN) + size::STROKE);
    MAX_WINDOW_W.min(ctx.content_rect().width() - WINDOW_CLEARANCE) - frame
}

pub struct SettingsDialogState {
    pub open: bool,
    section: SettingsSection,
    integration: IntegrationTabState,
    pub updates: UpdatesView,
}

impl Default for SettingsDialogState {
    fn default() -> Self {
        Self {
            open: false,
            section: SettingsSection::Appearance,
            integration: IntegrationTabState::default(),
            updates: UpdatesView::default(),
        }
    }
}

impl SettingsDialogState {
    pub fn open_integration_setup(&mut self) {
        self.open = true;
        self.section = SettingsSection::Integration;
        self.integration.open_setup_mode();
    }

    fn close(&mut self) {
        self.open = false;
        self.integration.on_dialog_closed();
    }

    pub fn poll_integration(&mut self) {
        self.integration.poll();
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
    state.poll_integration();

    let mut changed = false;
    let width = content_width(ctx);
    let close = show_modal(ctx, theme, "settings_dialog", width, |ui, layout| {
        dialog_title(ui, |_| {}, "Settings", |_| {});

        layout.body(ui, |ui| {
            let size = vec2(ui.available_width(), TAB_HEIGHT);
            ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Min), |ui| {
                ui.set_min_size(size);
                let spacing = ui.spacing().item_spacing.x;
                ui.spacing_mut().item_spacing.x = NAV_GAP;
                column(ui, NAV_W, |ui| {
                    section_list(ui, theme, &mut state.section);
                });
                column(ui, size.x - NAV_W - NAV_GAP, |ui| {
                    ui.spacing_mut().item_spacing = vec2(spacing, 0.0);
                    changed |= render_section(ui, theme, settings, system_accent, state);
                });
            });
        });

        layout.buttons(ui, theme, FooterNote::None, |ui| {
            if secondary_button(ui, theme, "Close", None).clicked() {
                state.close();
            }
            if state.section == SettingsSection::Integration && integration_supported() {
                render_footer_actions(ui, ctx, theme, &mut state.integration);
            }
        });
    });

    if close {
        state.close();
    }
    changed
}

fn column(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        vec2(width, TAB_HEIGHT),
        Layout::top_down(Align::Min),
        |ui| {
            ui.set_width(width);
            add(ui);
        },
    );
}

fn render_section(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
    system_accent: Option<Color32>,
    state: &mut SettingsDialogState,
) -> bool {
    match state.section {
        SettingsSection::Appearance => render_appearance(ui, theme, settings, system_accent),
        SettingsSection::Files => render_files(ui, theme, settings),
        SettingsSection::Archives => render_archives(ui, theme, settings),
        SettingsSection::Security => render_security_group(ui, theme, settings, &mut state.updates),
        SettingsSection::Integration => {
            render_integration_tab(ui, theme, &mut state.integration);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use egui::{CentralPanel, Event, Id, Key, Modifiers, Pos2, RawInput, Rect, Vec2};

    use super::*;
    use crate::theme::LIGHT;

    /// Section widths over a 1120 px and a 720 px main window.
    const WIDTHS: [f32; 2] = [592.0, 504.0];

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
    fn every_section_fits_both_widths() {
        for (section, label) in SettingsSection::ALL {
            for limit in WIDTHS {
                let mut state = SettingsDialogState {
                    section,
                    ..SettingsDialogState::default()
                };
                let mut settings = worst_case_settings();
                let ctx = Context::default();
                LIGHT.apply_to_ctx(&ctx, false);
                let mut used = Vec2::ZERO;
                for _ in 0..3 {
                    frame(&ctx, vec2(900.0, 900.0), Vec::new(), |ui| {
                        CentralPanel::default().show(ui, |ui| {
                            column(ui, limit, |ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                render_section(ui, &LIGHT, &mut settings, None, &mut state);
                                used = ui.min_rect().size();
                            });
                        });
                    });
                }
                assert!(
                    used.x <= limit + 0.5,
                    "{label}: {used:?} wider than {limit}"
                );
                assert!(used.y <= TAB_HEIGHT + 0.5, "{label}: {used:?} too tall");
            }
        }
    }

    #[test]
    fn sections_share_a_window_that_fits_the_main_window() {
        for (screen, max) in [
            (vec2(1120.0, 720.0), vec2(800.0, 560.0)),
            (vec2(720.0, 460.0), vec2(720.0, 460.0)),
        ] {
            let sizes = SettingsSection::ALL.map(|(section, _)| {
                let mut state = SettingsDialogState {
                    open: true,
                    section,
                    ..SettingsDialogState::default()
                };
                window_size(screen, &mut state)
            });
            for size in sizes {
                assert!(size.x > 0.0 && size.x <= max.x, "{size:?} over {max:?}");
                assert!(size.y <= max.y, "{size:?} over {max:?}");
                // Content wider than the modal would stretch its frame past this.
                let expected = MAX_WINDOW_W.min(screen.x - WINDOW_CLEARANCE);
                assert!(size.x <= expected + 0.5, "overflow: {size:?}");
                assert!((size.y - sizes[0].y).abs() < 0.5, "{sizes:?}");
            }
        }
    }

    #[test]
    fn integration_setup_opens_the_integration_section() {
        let mut state = SettingsDialogState::default();
        assert_eq!(state.section, SettingsSection::Appearance);
        state.open_integration_setup();
        assert!(state.open);
        assert_eq!(state.section, SettingsSection::Integration);
    }

    #[test]
    fn escape_closes_the_dialog() {
        let screen = vec2(1120.0, 720.0);
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut settings = GuiSettings::default();
        let mut state = SettingsDialogState {
            open: true,
            ..SettingsDialogState::default()
        };
        for _ in 0..3 {
            dialog_frame(&ctx, screen, Vec::new(), &mut settings, &mut state);
        }
        let escape = Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        dialog_frame(&ctx, screen, vec![escape], &mut settings, &mut state);
        assert!(!state.open);
    }
}
