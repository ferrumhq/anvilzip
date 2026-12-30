use std::path::Path;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use anvilzip_sandbox::{
    CONTEXT_MENU_ITEMS, IntegrationConfig, apply_integration, integration_supported,
    menus_come_with_package, query_integration_state, remove_all_integration,
};
use egui::{Align, Context, Frame, Label, Layout, Margin, Response, RichText, TextWrapMode, Ui};
use tracing::warn;

use super::settings_group::{GROUP_GAP, group, row, two_columns};
use super::settings_integration_formats::formats_group;
use crate::icons::Icon;
use crate::theme::Theme;
use crate::ui::controls::{checkbox, primary_button, secondary_button};
use crate::ui::throttled_spinner;

const MENU_INDENT: i8 = 22;
pub(super) const APPLYING: &str = "Applying changes...";

const APPLIED: &str = if cfg!(windows) {
    "Applied to Windows Explorer"
} else {
    "Applied to your desktop"
};
const REMOVED: &str = if cfg!(windows) {
    "Removed Windows integration"
} else {
    "Removed desktop integration"
};
const SETUP_HINT: &str = if cfg!(windows) {
    "Choose file associations, shortcuts, and Explorer context menu items, then click Apply."
} else {
    "Choose the file types AnvilZip opens and the menu items, then click Apply."
};
const MENU_TOGGLE: &str = if cfg!(windows) {
    "Integrate into context menu"
} else {
    "Add to file manager menus"
};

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

#[allow(clippy::struct_excessive_bools)]
pub(super) struct IntegrationTabState {
    loaded: bool,
    setup_mode: bool,
    live: IntegrationConfig,
    draft: IntegrationConfig,
    op: IntegrationOpState,
    load_error: Option<String>,
    other_formats_open: bool,
    packaged_menus: bool,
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
            other_formats_open: false,
            packaged_menus: false,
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
        self.other_formats_open = false;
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
            self.packaged_menus = menus_come_with_package(&exe);
            query_integration_state(&exe).map_err(|err| std::io::Error::other(err.to_string()))
        }) {
            Ok(config) => {
                self.live = config.clone();
                self.draft = config;
            }
            Err(err) => {
                warn!(error = %err, "failed to query system integration state");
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
                                message: REMOVED.to_owned(),
                            })
                    } else {
                        apply_integration(&exe, &config)
                            .and_then(|_report| applied_state(&exe, config))
                            .map_err(|err| err.to_string())
                            .map(|applied_config| IntegrationApplyOutcome {
                                applied_config,
                                message: APPLIED.to_owned(),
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

/// What the dialog shows after applying `config`. On Linux some choices have nowhere to be
/// stored, so the state is read back.
fn applied_state(
    exe: &Path,
    mut config: IntegrationConfig,
) -> anvilzip_types::Result<IntegrationConfig> {
    if cfg!(target_os = "linux") {
        return query_integration_state(exe);
    }
    if config.context_menu_items.is_empty() {
        config.context_menu_enabled = false;
    }
    Ok(config)
}

pub(super) fn render_integration_tab(ui: &mut Ui, theme: &Theme, state: &mut IntegrationTabState) {
    if !integration_supported() {
        let text = "Desktop integration is not available on this system.";
        ui.label(RichText::new(text).color(theme.text_2));
        return;
    }

    state.ensure_loaded();
    let applying = matches!(state.op, IntegrationOpState::Applying(_));
    render_integration_body(ui, theme, state, applying);
}

fn render_integration_body(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut IntegrationTabState,
    applying: bool,
) {
    if state.setup_mode {
        ui.label(RichText::new(SETUP_HINT).size(12.5).color(theme.text_2));
    }

    if let Some(err) = &state.load_error {
        ui.horizontal_top(|ui| {
            ui.add(Icon::Warning.image(14.0, theme.danger));
            ui.add(Label::new(RichText::new(err).size(12.0).color(theme.danger)).wrap());
        });
    }

    let draft = &mut state.draft;
    let others_open = &mut state.other_formats_open;
    let packaged_menus = state.packaged_menus;
    two_columns(ui, |left, right| {
        formats_group(left, theme, draft, others_open, applying);
        if cfg!(windows) {
            left.add_space(GROUP_GAP);
            shortcuts_group(left, theme, draft, applying);
        }
        if packaged_menus {
            packaged_menus_group(right, theme);
        } else {
            shell_group(right, theme, draft, applying);
        }
    });
}

fn packaged_menus_group(ui: &mut Ui, theme: &Theme) {
    group(ui, theme, Some("Shell integration"), |ui| {
        let note = "The package adds AnvilZip to the menus of your file manager. \
                    To turn entries off, use the file manager's own settings.";
        ui.add(Label::new(RichText::new(note).size(12.0).color(theme.text_2)).wrap());
    });
}

fn shortcuts_group(ui: &mut Ui, theme: &Theme, draft: &mut IntegrationConfig, applying: bool) {
    group(ui, theme, Some("Shortcuts & CLI"), |ui| {
        for (checked, label) in [
            (&mut draft.start_menu_shortcut, "Start Menu shortcut"),
            (&mut draft.desktop_shortcut, "Desktop shortcut"),
            (&mut draft.add_to_path, "Add AnvilZip to user PATH"),
        ] {
            integration_row(ui, theme, !applying, checked, label);
        }
    });
}

fn shell_group(ui: &mut Ui, theme: &Theme, draft: &mut IntegrationConfig, applying: bool) {
    group(ui, theme, Some("Shell integration"), |ui| {
        integration_row(
            ui,
            theme,
            !applying,
            &mut draft.context_menu_enabled,
            MENU_TOGGLE,
        );
        let items_enabled = !applying && draft.context_menu_enabled;
        let indent = Margin {
            left: MENU_INDENT,
            ..Margin::ZERO
        };
        Frame::NONE.inner_margin(indent).show(ui, |ui| {
            for item in CONTEXT_MENU_ITEMS {
                let mut checked = draft.context_menu_items.contains(item.id);
                let response = integration_row(ui, theme, items_enabled, &mut checked, item.label);
                if response.changed() {
                    if checked {
                        draft.context_menu_items.insert(item.id.to_owned());
                    } else {
                        draft.context_menu_items.remove(item.id);
                    }
                }
            }
        });
    });
}

/// The tab's part of the window footer, drawn right to left after `Close`: `Apply` stays beside
/// it, while `Remove all`, `Revert` and the status line start at the left edge.
pub(super) fn render_footer_actions(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    state: &mut IntegrationTabState,
) {
    let applying = matches!(state.op, IntegrationOpState::Applying(_));
    let dirty = state.draft != state.live;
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

    // Buttons claim their width first; a long status is elided with a tooltip.
    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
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
        render_action_status(ui, theme, &state.op, dirty);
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

/// A checkbox on a line of its own; a long label wraps.
fn integration_row(
    ui: &mut Ui,
    theme: &Theme,
    enabled: bool,
    checked: &mut bool,
    label: &str,
) -> Response {
    row(ui, |ui| {
        ui.style_mut().wrap_mode = Some(TextWrapMode::Wrap);
        integration_checkbox(ui, theme, enabled, checked, label)
    })
}

pub(super) fn integration_checkbox(
    ui: &mut Ui,
    theme: &Theme,
    enabled: bool,
    checked: &mut bool,
    label: &str,
) -> Response {
    ui.add_enabled(enabled, |ui: &mut Ui| checkbox(ui, theme, checked, label))
}

#[cfg(test)]
mod tests {
    use egui::{CentralPanel, Context, Pos2, RawInput, Rect, vec2};

    use super::*;
    use crate::dialogs::layout::modal_footer_right;
    use crate::theme::LIGHT;

    #[test]
    fn integration_section_fits_both_widths() {
        // Section widths over a 1120 px and a 720 px main window.
        for width in [592.0, 504.0] {
            assert_fits(width);
        }
    }

    fn assert_fits(limit: f32) {
        let mut state = IntegrationTabState {
            live: IntegrationConfig::recommended_defaults(),
            op: IntegrationOpState::Failed("registry access denied ".repeat(20)),
            setup_mode: true,
            ..IntegrationTabState::default()
        };
        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut width = 0.0;
        let mut height = 0.0;
        for _ in 0..3 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 900.0))),
                ..RawInput::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                CentralPanel::default().show(ui, |ui| {
                    ui.allocate_ui(vec2(limit, 800.0), |ui| {
                        ui.set_width(limit);
                        render_integration_body(ui, &LIGHT, &mut state, false);
                        height = ui.min_rect().height();
                        modal_footer_right(ui, |ui| {
                            secondary_button(ui, &LIGHT, "Close", None);
                            render_footer_actions(ui, &ctx, &LIGHT, &mut state);
                        });
                        width = ui.min_rect().width();
                    });
                });
            });
            output.textures_delta.clear();
        }
        assert!(width <= limit + 0.5, "{width} > {limit}");
        // The height every `Settings` section has.
        assert!(height <= 410.0, "{height} too tall at {limit}");
    }
}
