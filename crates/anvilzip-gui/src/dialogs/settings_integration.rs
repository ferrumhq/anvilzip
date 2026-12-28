use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use anvilzip_sandbox::{
    CONTEXT_MENU_ITEMS, FORMAT_ASSOC_GROUPS, FormatAssocGroup, IntegrationConfig,
    apply_integration, integration_supported, query_integration_state, remove_all_integration,
};
use egui::{
    Align, Context, CornerRadius, Frame, Grid, Label, Layout, Margin, Response, RichText,
    ScrollArea, Stroke, TextWrapMode, Ui, vec2,
};
use tracing::warn;

use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::controls::{primary_button, secondary_button};
use crate::ui::throttled_spinner;

/// Tallest the tab grows; shorter windows scroll the body above the action bar.
pub(super) const TAB_HEIGHT: f32 = 400.0;
const APPLYING: &str = "Applying changes...";

struct IntegrationApplyOutcome {
    applied_config: IntegrationConfig,
    message: String,
}

enum IntegrationOpState {
    Idle,
    Applying(Receiver<std::result::Result<IntegrationApplyOutcome, String>>),
    Applied(String),
    Failed(String),
}

pub(super) struct IntegrationTabState {
    loaded: bool,
    setup_mode: bool,
    live: IntegrationConfig,
    draft: IntegrationConfig,
    op: IntegrationOpState,
    load_error: Option<String>,
}

impl Default for IntegrationTabState {
    fn default() -> Self {
        Self {
            loaded: false,
            setup_mode: false,
            live: IntegrationConfig::empty(),
            draft: IntegrationConfig::empty(),
            op: IntegrationOpState::Idle,
            load_error: None,
        }
    }
}

impl IntegrationTabState {
    pub(super) fn open_setup_mode(&mut self) {
        self.setup_mode = true;
        self.loaded = false;
        self.op = IntegrationOpState::Idle;
        self.ensure_loaded();
        if self.load_error.is_none() && !self.live.is_any_enabled() {
            self.draft = IntegrationConfig::recommended_defaults();
        }
    }

    pub(super) fn on_dialog_closed(&mut self) {
        self.setup_mode = false;
        if !matches!(self.op, IntegrationOpState::Applying(_)) {
            self.loaded = false;
            self.op = IntegrationOpState::Idle;
        }
    }

    pub(super) fn ensure_loaded(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        self.load_error = None;
        if !integration_supported() {
            return;
        }
        match std::env::current_exe().and_then(|exe| {
            query_integration_state(&exe).map_err(|err| std::io::Error::other(err.to_string()))
        }) {
            Ok(config) => {
                self.live = config.clone();
                self.draft = config;
            }
            Err(err) => {
                warn!(error = %err, "failed to query Windows integration state");
                self.load_error = Some(format!("Could not read current integration state: {err}"));
            }
        }
    }

    pub(super) fn poll(&mut self) {
        let outcome = match &self.op {
            IntegrationOpState::Applying(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    self.op = IntegrationOpState::Failed(
                        "integration worker thread disconnected unexpectedly".to_owned(),
                    );
                    None
                }
            },
            _ => None,
        };
        if let Some(result) = outcome {
            match result {
                Ok(done) => {
                    self.live = done.applied_config.clone();
                    self.draft = done.applied_config;
                    self.setup_mode = false;
                    self.load_error = None;
                    self.op = IntegrationOpState::Applied(done.message);
                }
                Err(err) => {
                    self.op = IntegrationOpState::Failed(err);
                }
            }
        }
    }

    fn start_apply(&mut self, ctx: &Context, config: IntegrationConfig, remove_all: bool) {
        if matches!(self.op, IntegrationOpState::Applying(_)) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        thread::spawn(move || {
            let result = std::env::current_exe()
                .map_err(|err| format!("failed to resolve executable path: {err}"))
                .and_then(|exe| {
                    if remove_all {
                        remove_all_integration(&exe)
                            .map_err(|err| err.to_string())
                            .map(|()| IntegrationApplyOutcome {
                                applied_config: IntegrationConfig::empty(),
                                message: "Removed Windows integration".to_owned(),
                            })
                    } else {
                        apply_integration(&exe, &config)
                            .map_err(|err| err.to_string())
                            .map(|_report| {
                                let mut normalized = config;
                                if normalized.context_menu_items.is_empty() {
                                    normalized.context_menu_enabled = false;
                                }
                                IntegrationApplyOutcome {
                                    applied_config: normalized,
                                    message: "Applied to Windows Explorer".to_owned(),
                                }
                            })
                    }
                });
            if tx.send(result).is_err() {
                warn!("dropped integration apply result because Settings dialog closed");
            }
            repaint.request_repaint();
        });
        self.op = IntegrationOpState::Applying(rx);
    }
}

pub(super) fn render_integration_tab(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    state: &mut IntegrationTabState,
) {
    if !integration_supported() {
        render_linux_notice(ui, theme);
        return;
    }

    state.ensure_loaded();
    let applying = matches!(state.op, IntegrationOpState::Applying(_));
    let size = vec2(ui.available_width(), ui.available_height().min(TAB_HEIGHT));

    // Bottom-up first, so the action bar keeps its place and the body gets what is left.
    ui.allocate_ui_with_layout(size, Layout::bottom_up(Align::Min), |ui| {
        render_action_bar(ui, ctx, theme, state, applying);
        ui.add_space(8.0);
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ScrollArea::vertical()
                .id_salt("integration_tab_body")
                .auto_shrink([false, false])
                .show(ui, |ui| render_integration_body(ui, theme, state, applying));
        });
    });
}

fn render_integration_body(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut IntegrationTabState,
    applying: bool,
) {
    if state.setup_mode {
        ui.label(
            RichText::new(
                "Choose file associations, shortcuts, and Explorer context menu items, then click Apply.",
            )
            .size(12.5)
            .color(theme.text_2),
        );
        ui.add_space(8.0);
    }

    if let Some(err) = &state.load_error {
        ui.horizontal_top(|ui| {
            ui.add(Icon::Warning.image(14.0, theme.danger));
            ui.add(Label::new(RichText::new(err).size(12.0).color(theme.danger)).wrap());
        });
        ui.add_space(6.0);
    }

    ui.columns(2, |columns| {
        render_formats_column(&mut columns[0], theme, &mut state.draft, applying);
        render_shell_column(&mut columns[1], theme, &mut state.draft, applying);
    });
}

fn render_linux_notice(ui: &mut Ui, theme: &Theme) {
    ui.label(
        RichText::new("Desktop & Shell Integration")
            .strong()
            .color(theme.text),
    );
    ui.add_space(8.0);
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.add(Icon::Info.image(16.0, theme.accent));
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(
                            "Interactive HKCU file associations and Windows Explorer context menu settings are available on Windows.",
                        )
                        .color(theme.text),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "On Linux, desktop entries and MIME associations are managed by the system package (.deb / AppImage and anvilzip.desktop).",
                        )
                        .size(12.0)
                        .color(theme.text_2),
                    );
                });
            });
        });
}

fn render_formats_column(
    ui: &mut Ui,
    theme: &Theme,
    draft: &mut IntegrationConfig,
    applying: bool,
) {
    ui.label(
        RichText::new("Associate AnvilZip with")
            .strong()
            .color(theme.text),
    );
    ui.add_space(6.0);

    ui.horizontal(|ui| {
        ui.add_enabled_ui(!applying, |ui| {
            let select = secondary_button(ui, theme, "Select All", None);
            if select.on_disabled_hover_text(APPLYING).clicked() {
                draft.select_all_formats();
            }
            let clear = secondary_button(ui, theme, "Clear All", None);
            if clear.on_disabled_hover_text(APPLYING).clicked() {
                draft.clear_all_formats();
            }
        });
    });
    ui.add_space(6.0);

    let (pairs, tail) = FORMAT_ASSOC_GROUPS.as_chunks::<2>();
    Grid::new("integration_format_grid")
        .num_columns(2)
        .spacing([20.0, 6.0])
        .show(ui, |ui| {
            for [left, right] in pairs {
                render_format_checkbox(ui, theme, draft, left, true, applying);
                render_format_checkbox(ui, theme, draft, right, true, applying);
                ui.end_row();
            }
        });

    if !tail.is_empty() {
        ui.add_space(6.0);
        for group in tail {
            render_format_checkbox(ui, theme, draft, group, false, applying);
        }
    }

    ui.add_space(10.0);
    let note = RichText::new("Applies per-user in HKCU without admin rights.")
        .size(11.5)
        .color(theme.text_2);
    ui.add(Label::new(note).wrap());
}

fn render_format_checkbox(
    ui: &mut Ui,
    theme: &Theme,
    draft: &mut IntegrationConfig,
    group: &FormatAssocGroup,
    compact: bool,
    applying: bool,
) {
    let mut checked = draft.associated_formats.contains(group.id);
    let label = if compact {
        group.label.split(" / ").next().unwrap_or(group.label)
    } else {
        group.label
    };
    let tooltip = format!("{} ({})", group.description, group.extensions.join(", "));
    let resp =
        integration_checkbox(ui, theme, !applying, &mut checked, label).on_hover_text(tooltip);
    if resp.changed() {
        if checked {
            draft.associated_formats.insert(group.id.to_owned());
        } else {
            draft.associated_formats.remove(group.id);
        }
    }
}

fn render_shell_column(ui: &mut Ui, theme: &Theme, draft: &mut IntegrationConfig, applying: bool) {
    ui.label(RichText::new("Shortcuts & CLI").strong().color(theme.text));
    ui.add_space(6.0);
    integration_checkbox(
        ui,
        theme,
        !applying,
        &mut draft.start_menu_shortcut,
        "Start Menu shortcut",
    );
    integration_checkbox(
        ui,
        theme,
        !applying,
        &mut draft.desktop_shortcut,
        "Desktop shortcut",
    );
    integration_checkbox(
        ui,
        theme,
        !applying,
        &mut draft.add_to_path,
        "Add AnvilZip to user PATH",
    );

    ui.add_space(10.0);
    ui.label(
        RichText::new("Shell integration")
            .strong()
            .color(theme.text),
    );
    ui.add_space(4.0);
    integration_checkbox(
        ui,
        theme,
        !applying,
        &mut draft.context_menu_enabled,
        "Integrate into context menu",
    );
    ui.add_space(2.0);
    ui.indent("integration_context_menu_items", |ui| {
        let items_enabled = !applying && draft.context_menu_enabled;
        for item in CONTEXT_MENU_ITEMS {
            let mut checked = draft.context_menu_items.contains(item.id);
            if integration_checkbox(ui, theme, items_enabled, &mut checked, item.label).changed() {
                if checked {
                    draft.context_menu_items.insert(item.id.to_owned());
                } else {
                    draft.context_menu_items.remove(item.id);
                }
            }
        }
    });
}

fn render_action_bar(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    state: &mut IntegrationTabState,
    applying: bool,
) {
    let dirty = state.draft != state.live;
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                // Buttons claim their width first; a long status is elided with a tooltip.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    render_action_buttons(ui, ctx, theme, state, applying, dirty);
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        render_action_status(ui, theme, &state.op, dirty);
                    });
                });
            });
        });
}

fn render_action_status(ui: &mut Ui, theme: &Theme, op: &IntegrationOpState, dirty: bool) {
    let (icon, text, color) = match op {
        IntegrationOpState::Applying(_) => {
            throttled_spinner(ui);
            (None, "Applying...", theme.text_2)
        }
        IntegrationOpState::Applied(msg) if !dirty => (Some(Icon::Check), msg.as_str(), theme.ok),
        IntegrationOpState::Failed(err) => (Some(Icon::Warning), err.as_str(), theme.danger),
        _ if dirty => (None, "Unsaved changes", theme.text_2),
        _ => return,
    };
    if let Some(icon) = icon {
        ui.add(icon.image(14.0, color));
    }
    let status = RichText::new(text).size(12.0).color(color);
    ui.add(Label::new(status).truncate()).on_hover_text(text);
}

/// Laid out right to left, so the first button ends up rightmost.
fn render_action_buttons(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    state: &mut IntegrationTabState,
    applying: bool,
    dirty: bool,
) {
    let can_apply = !applying && (dirty || state.setup_mode);
    let apply = primary_button(ui, theme, "Apply", can_apply);
    if can_apply && apply.clicked() {
        let config = state.draft.clone();
        state.start_apply(ctx, config, false);
    } else if !can_apply {
        apply.on_hover_text(if applying {
            APPLYING
        } else {
            "No changes to apply."
        });
    }

    ui.add_enabled_ui(!applying, |ui| {
        if state.live.is_any_enabled() {
            let remove = secondary_button(ui, theme, "Remove all", None);
            if remove.on_disabled_hover_text(APPLYING).clicked() {
                state.start_apply(ctx, IntegrationConfig::empty(), true);
            }
        }
        if dirty {
            let revert = secondary_button(ui, theme, "Revert", None);
            if revert.on_disabled_hover_text(APPLYING).clicked() {
                state.draft = state.live.clone();
                if matches!(state.op, IntegrationOpState::Failed(_)) {
                    state.op = IntegrationOpState::Idle;
                }
            }
        }
    });
}

fn integration_checkbox(
    ui: &mut Ui,
    theme: &Theme,
    enabled: bool,
    checked: &mut bool,
    label: &str,
) -> Response {
    let label_color = if enabled { theme.text } else { theme.text_off };
    ui.scope(|ui| {
        ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
        let widgets = &mut ui.visuals_mut().widgets;
        if *checked {
            widgets.inactive.bg_fill = theme.accent;
            widgets.inactive.bg_stroke = Stroke::new(1.0, theme.accent);
            widgets.inactive.fg_stroke = Stroke::new(2.0, theme.on_accent);
            widgets.hovered.bg_fill = theme.accent_hover;
            widgets.hovered.bg_stroke = Stroke::new(1.0, theme.accent_hover);
            widgets.hovered.fg_stroke = Stroke::new(2.0, theme.on_accent);
            widgets.active.bg_fill = theme.accent_press;
            widgets.active.bg_stroke = Stroke::new(1.0, theme.accent_press);
            widgets.active.fg_stroke = Stroke::new(2.0, theme.on_accent);
            let muted = theme.accent.gamma_multiply(0.45);
            widgets.noninteractive.bg_fill = muted;
            widgets.noninteractive.bg_stroke = Stroke::new(1.0, muted);
            widgets.noninteractive.fg_stroke = Stroke::new(2.0, theme.on_accent);
        } else {
            let border = theme.text_2.gamma_multiply(0.7);
            widgets.inactive.bg_fill = theme.control;
            widgets.inactive.bg_stroke = Stroke::new(1.0, border);
            widgets.hovered.bg_stroke = Stroke::new(1.0, theme.accent);
            widgets.noninteractive.bg_fill = theme.control;
            widgets.noninteractive.bg_stroke = Stroke::new(1.0, theme.line_strong);
        }
        ui.add_enabled(
            enabled,
            egui::Checkbox::new(checked, RichText::new(label).color(label_color)),
        )
    })
    .inner
}

#[cfg(test)]
mod tests {
    use egui::{CentralPanel, Context, Pos2, RawInput, Rect, vec2};

    use super::*;
    use crate::theme::LIGHT;

    #[test]
    fn integration_tab_fits_the_settings_window() {
        const WIDTH: f32 = 520.0;
        let mut state = IntegrationTabState {
            draft: IntegrationConfig::recommended_defaults(),
            setup_mode: true,
            ..IntegrationTabState::default()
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
                        render_integration_body(ui, &LIGHT, &mut state, false);
                        render_action_bar(ui, &ctx, &LIGHT, &mut state, false);
                        width = ui.min_rect().width();
                    });
                });
            });
            output.textures_delta.clear();
        }
        assert!(width <= WIDTH + 0.5, "{width}");
    }
}
