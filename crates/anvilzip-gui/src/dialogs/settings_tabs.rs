//! The `General` list of the Settings window.

use egui::{
    Align, Color32, Context, CornerRadius, DragValue, Frame, Label, Layout, Margin, RichText, Role,
    ScrollArea, Slider, Stroke, Ui, Vec2, WidgetInfo, vec2,
};

use super::add_fields::field_note;
use super::settings::{SecurityCheckState, SettingsDialogState};
use crate::fs_model::display_clean_path;
use crate::icons::Icon;
use crate::pack::max_pack_threads;
use crate::security::platform_sandbox_summary;
use crate::settings::{
    DefaultArchiveFormat, DefaultCompressionLevel, DefaultConflictPolicy, GuiSettings, TRASH_NAME,
    ThemeMode, ToolbarStyle,
};
use crate::theme::{Theme, size};
use crate::ui::controls::{dropdown, option_row, secondary_button, toggle};
use crate::ui::throttled_spinner;

const ROW_HEIGHT: f32 = 36.0;
const CONTROL_WIDTH: f32 = 200.0;
/// Keeps the floating scroll bar off the right-aligned controls.
const SCROLL_BAR_ROOM: f32 = 12.0;

pub(super) fn render_general_tab(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    settings: &mut GuiSettings,
    system_accent: Option<Color32>,
    state: &mut SettingsDialogState,
) -> bool {
    ScrollArea::vertical()
        .id_salt("settings_general")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_width(ui.available_width() - SCROLL_BAR_ROOM);
            let mut changed = appearance_group(ui, theme, settings, system_accent);
            ui.separator();
            changed |= files_group(ui, theme, settings);
            ui.separator();
            changed |= archiving_group(ui, theme, settings);
            ui.separator();
            changed |= extraction_group(ui, theme, settings);
            ui.separator();
            changed |= security_group(ui, ctx, theme, settings, state);
            changed
        })
        .inner
}

/// A label on the left and its control on the right.
fn setting_row<R>(ui: &mut Ui, theme: &Theme, label: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.set_min_height(ROW_HEIGHT);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let out = add(ui);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(Label::new(RichText::new(label).color(theme.text)).wrap());
            });
            out
        })
        .inner
    })
    .inner
}

fn toggle_row(ui: &mut Ui, theme: &Theme, label: &str, on: &mut bool) -> bool {
    setting_row(ui, theme, label, |ui| {
        let response = toggle(ui, theme, on, "");
        let checked = *on;
        response.widget_info(|| WidgetInfo::selected(Role::CheckBox, true, checked, label));
        response.changed()
    })
}

fn choice_row<T: Copy + PartialEq>(
    ui: &mut Ui,
    theme: &Theme,
    label: &str,
    current: &mut T,
    choices: &[(T, &str)],
) -> bool {
    setting_row(ui, theme, label, |ui| {
        let selected = choices
            .iter()
            .find(|(value, _)| value == current)
            .map_or("", |&(_, text)| text);
        let mut changed = false;
        dropdown(ui, theme, label, selected, CONTROL_WIDTH, |ui| {
            for &(value, text) in choices {
                if option_row(ui, theme, text, *current == value) && *current != value {
                    *current = value;
                    changed = true;
                }
            }
        });
        changed
    })
}

fn appearance_group(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
    system_accent: Option<Color32>,
) -> bool {
    let mut changed = choice_row(
        ui,
        theme,
        "Theme",
        &mut settings.theme_mode,
        &[
            (ThemeMode::System, "System"),
            (ThemeMode::Light, "Light"),
            (ThemeMode::Dark, "Dark"),
        ],
    );
    changed |= setting_row(ui, theme, "Use system accent color", |ui| {
        let on = &mut settings.use_system_accent;
        let response = toggle(ui, theme, on, "");
        let checked = *on;
        response.widget_info(|| {
            WidgetInfo::selected(Role::CheckBox, true, checked, "Use system accent color")
        });
        if let Some(swatch) = system_accent {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
            ui.painter().rect_filled(rect, 3.0, swatch);
        } else {
            let note = RichText::new("(using default)").size(12.0);
            ui.label(note.color(theme.text_2));
        }
        response.changed()
    });
    changed |= choice_row(
        ui,
        theme,
        "Toolbar labels",
        &mut settings.toolbar_style,
        &[
            (ToolbarStyle::LabelsBelow, "Below"),
            (ToolbarStyle::LabelsBeside, "Beside"),
            (ToolbarStyle::IconsOnly, "Hidden"),
        ],
    );
    changed |= toggle_row(ui, theme, "Compact list rows", &mut settings.compact_rows);
    changed |= setting_row(ui, theme, "Scroll speed", |ui| {
        let size = vec2(CONTROL_WIDTH, size::CONTROL_H);
        // A slider mirrors itself in the right-to-left row without a layout of its own.
        ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| {
            // The default rail takes the control fill, which vanishes into a light window.
            // These visuals stay inside this child ui.
            let visuals = ui.visuals_mut();
            visuals.widgets.inactive.bg_fill = theme.text_off;
            visuals.widgets.inactive.fg_stroke = Stroke::new(size::STROKE, theme.text_2);
            visuals.selection.bg_fill = theme.accent;
            let slider = Slider::new(&mut settings.scroll_speed, 1..=8)
                .suffix("x")
                .trailing_fill(true);
            ui.add(slider).changed()
        })
        .inner
    });
    changed
}

fn files_group(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = toggle_row(
        ui,
        theme,
        "Show hidden files and folders",
        &mut settings.show_hidden_files,
    );
    changed |= toggle_row(
        ui,
        theme,
        "Automatically calculate folder sizes in background",
        &mut settings.auto_folder_sizes,
    );
    changed |= toggle_row(
        ui,
        theme,
        "Move deleted files to Recycle Bin / Trash",
        &mut settings.delete_to_trash,
    );
    changed |= toggle_row(
        ui,
        theme,
        "Confirm before deleting files",
        &mut settings.confirm_delete,
    );
    field_note(
        ui,
        theme,
        "Tip: hold Shift+Del to permanently delete even when Trash is enabled.",
    );
    changed
}

fn archiving_group(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = choice_row(
        ui,
        theme,
        "Default archive format",
        &mut settings.default_archive_format,
        &[
            (DefaultArchiveFormat::Zip, ".zip"),
            (DefaultArchiveFormat::SevenZ, ".7z"),
            (DefaultArchiveFormat::TarZst, ".tar.zst"),
            (DefaultArchiveFormat::Tar, ".tar"),
        ],
    );
    changed |= choice_row(
        ui,
        theme,
        "Default compression level",
        &mut settings.default_compression_level,
        &[
            (DefaultCompressionLevel::Store, "Store"),
            (DefaultCompressionLevel::Fast, "Fast"),
            (DefaultCompressionLevel::Normal, "Normal"),
            (DefaultCompressionLevel::Maximum, "Maximum"),
        ],
    );
    changed |= setting_row(ui, theme, "Worker threads (0 = Auto)", |ui| {
        let threads = DragValue::new(&mut settings.default_threads).range(0..=max_pack_threads());
        ui.add(threads).changed()
    });
    changed |= toggle_row(
        ui,
        theme,
        "Test archive integrity after creation by default",
        &mut settings.default_test_after_pack,
    );
    changed
}

fn extraction_group(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = default_folder_rows(ui, theme, settings);
    changed |= toggle_row(
        ui,
        theme,
        &format!("Move the archive to the {TRASH_NAME} after extracting"),
        &mut settings.delete_archive_after_extract,
    );
    changed |= choice_row(
        ui,
        theme,
        "If a file already exists",
        &mut settings.default_conflict_policy,
        &[
            (DefaultConflictPolicy::Ask, "Ask"),
            (DefaultConflictPolicy::Skip, "Skip existing"),
            (DefaultConflictPolicy::Overwrite, "Overwrite"),
        ],
    );
    changed |= toggle_row(
        ui,
        theme,
        "Open destination folder after extraction",
        &mut settings.open_destination_after_extract,
    );
    changed
}

fn default_folder_rows(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let changed = setting_row(ui, theme, "Default destination folder", |ui| {
        let mut changed = false;
        let has_dir = settings.default_extract_dir.is_some();
        let clear = ui.add_enabled_ui(has_dir, |ui| secondary_button(ui, theme, "Clear", None));
        let clear = clear
            .inner
            .on_disabled_hover_text("No default folder is set.");
        if clear.clicked() {
            settings.default_extract_dir = None;
            changed = true;
        }
        if secondary_button(ui, theme, "Choose...", None).clicked() {
            let mut picker = rfd::FileDialog::new().set_title("Default extraction folder");
            if let Some(dir) = settings.default_extract_dir.as_deref() {
                picker = picker.set_directory(dir);
            }
            if let Some(dir) = picker.pick_folder() {
                settings.default_extract_dir = Some(dir);
                changed = true;
            }
        }
        changed
    });
    let shown = settings
        .default_extract_dir
        .as_deref()
        .map_or_else(|| "Next to the archive".to_owned(), display_clean_path);
    let shown = RichText::new(shown).size(12.0).color(theme.text_2);
    ui.add(Label::new(shown).truncate());
    changed
}

fn security_group(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    settings: &mut GuiSettings,
    state: &mut SettingsDialogState,
) -> bool {
    let mut changed = toggle_row(
        ui,
        theme,
        "Propagate Mark-of-the-Web (Zone.Identifier)",
        &mut settings.propagate_motw,
    );
    changed |= toggle_row(
        ui,
        theme,
        "Use strict zip-bomb quotas (128 MiB/file, 512 MiB total, 50x ratio)",
        &mut settings.strict_extract_quotas,
    );
    changed |= toggle_row(
        ui,
        theme,
        "Allow degraded OS sandbox if strict isolation is unavailable",
        &mut settings.allow_degraded_sandbox,
    );
    if settings.allow_degraded_sandbox {
        let text = "Warning: enables fallback when full OS sandboxing cannot initialize.";
        ui.add(Label::new(RichText::new(text).size(11.5).color(theme.danger)).wrap());
    }

    ui.add_space(6.0);
    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(Icon::Lock.image(15.0, theme.accent));
                ui.label(RichText::new(platform_sandbox_summary()).color(theme.text));
            });
            ui.add_space(6.0);
            let running = matches!(state.security(), SecurityCheckState::Running(_));
            let verify = ui.add_enabled_ui(!running, |ui| {
                secondary_button(ui, theme, "Run verify-security", None)
            });
            let verify = verify
                .inner
                .on_disabled_hover_text("A check is already running.");
            if verify.clicked() {
                state.start_verify(ctx);
            }
            render_security_outcome(ui, theme, state.security());
        });
    changed
}

fn render_security_outcome(ui: &mut Ui, theme: &Theme, security: &SecurityCheckState) {
    match security {
        SecurityCheckState::Idle => {}
        SecurityCheckState::Running(_) => {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                throttled_spinner(ui);
                ui.label(
                    RichText::new("Running sandbox self-tests (locked + extract isolation)...")
                        .color(theme.text_2),
                );
            });
        }
        SecurityCheckState::Failed(err) => {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(Icon::Warning.image(15.0, theme.danger));
                ui.label(RichText::new(format!("Verification failed: {err}")).color(theme.danger));
            });
        }
        SecurityCheckState::Done(report) => {
            ui.add_space(8.0);
            let (icon, color, heading) = if report.passed {
                (Icon::Done, theme.ok, "All sandbox isolation checks passed")
            } else {
                (
                    Icon::Warning,
                    theme.danger,
                    "Some sandbox isolation checks failed",
                )
            };
            ui.horizontal(|ui| {
                ui.add(icon.image(15.0, color));
                ui.label(
                    RichText::new(format!("{heading} ({})", report.status.platform))
                        .strong()
                        .color(color),
                );
            });
            ui.add_space(6.0);
            ScrollArea::vertical()
                .max_height(150.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for check in &report.checks {
                        ui.horizontal(|ui| {
                            let (c_icon, c_color) = if check.passed {
                                (Icon::Check, theme.ok)
                            } else {
                                (Icon::Close, theme.danger)
                            };
                            ui.add(c_icon.image(13.0, c_color));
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
    }
}
