//! The `Appearance`, `Files` and `Archives` sections.

use egui::{
    Align, Color32, DragValue, Label, Layout, RichText, Sense, Slider, Stroke, TextStyle, Ui, Vec2,
    vec2,
};

use super::add_fields::field_note;
use super::settings_group::{CONTROL_ROW_H, GROUP_GAP, check_row, control_row, group, row};
use crate::fs_model::display_clean_path;
use crate::pack::max_pack_threads;
use crate::settings::{
    DefaultArchiveFormat, DefaultCompressionLevel, DefaultConflictPolicy, GuiSettings, TRASH_NAME,
    ThemeMode, ToolbarStyle,
};
use crate::theme::{Theme, size};
use crate::ui::controls::{checkbox, compact_button, dropdown, option_row};

/// Width of a label column, so the lists under one another line up.
const LABEL_W: f32 = 170.0;
const CHOICE_W: f32 = 140.0;
const SWATCH: f32 = 14.0;
const SLIDER_W: f32 = 120.0;

pub(super) fn render_archives(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = archiving_group(ui, theme, settings);
    ui.add_space(GROUP_GAP);
    changed |= extraction_group(ui, theme, settings);
    changed
}

/// A label in a fixed column with its control right after it.
fn labeled<R>(ui: &mut Ui, theme: &Theme, label: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    control_row(ui, |ui| {
        let column = vec2(LABEL_W, CONTROL_ROW_H);
        ui.allocate_ui_with_layout(column, Layout::left_to_right(Align::Center), |ui| {
            ui.set_min_width(LABEL_W);
            ui.add(Label::new(RichText::new(label).color(theme.text)).truncate());
        });
        add(ui)
    })
}

fn choice<T: Copy + PartialEq>(
    ui: &mut Ui,
    theme: &Theme,
    id: &str,
    width: f32,
    current: &mut T,
    choices: &[(T, &str)],
) -> bool {
    let selected = choices
        .iter()
        .find(|(value, _)| value == current)
        .map_or("", |&(_, text)| text);
    let mut changed = false;
    dropdown(ui, theme, id, selected, width, |ui| {
        for &(value, text) in choices {
            if option_row(ui, theme, text, *current == value) && *current != value {
                *current = value;
                changed = true;
            }
        }
    });
    changed
}

/// The accent checkbox with the color it would use.
fn accent_row(ui: &mut Ui, theme: &Theme, on: &mut bool, accent: Option<Color32>) -> bool {
    row(ui, |ui| {
        let changed = checkbox(ui, theme, on, "Use system accent color").changed();
        if let Some(color) = accent {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(SWATCH), Sense::hover());
            ui.painter().rect_filled(rect, 3.0, color);
        } else {
            let note = RichText::new("(using default)")
                .text_style(TextStyle::Small)
                .color(theme.text_2);
            ui.add(Label::new(note).extend());
        }
        changed
    })
}

fn scroll_speed_slider(ui: &mut Ui, theme: &Theme, speed: &mut u8) -> bool {
    // The default rail takes the control fill, which vanishes into a light window.
    // These visuals stay inside this child ui.
    ui.scope(|ui| {
        ui.spacing_mut().slider_width = SLIDER_W;
        let visuals = ui.visuals_mut();
        visuals.widgets.inactive.bg_fill = theme.text_off;
        visuals.widgets.inactive.fg_stroke = Stroke::new(size::STROKE, theme.text_2);
        visuals.selection.bg_fill = theme.accent;
        let slider = Slider::new(speed, 1..=8).suffix("x").trailing_fill(true);
        ui.add(slider).changed()
    })
    .inner
}

pub(super) fn render_appearance(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
    system_accent: Option<Color32>,
) -> bool {
    group(ui, theme, None, |ui| {
        let mut changed = labeled(ui, theme, "Theme", |ui| {
            choice(
                ui,
                theme,
                "Theme",
                CHOICE_W,
                &mut settings.theme_mode,
                &[
                    (ThemeMode::System, "System"),
                    (ThemeMode::Light, "Light"),
                    (ThemeMode::Dark, "Dark"),
                ],
            )
        });
        changed |= accent_row(ui, theme, &mut settings.use_system_accent, system_accent);
        changed |= labeled(ui, theme, "Toolbar labels", |ui| {
            choice(
                ui,
                theme,
                "Toolbar labels",
                CHOICE_W,
                &mut settings.toolbar_style,
                &[
                    (ToolbarStyle::LabelsBelow, "Below"),
                    (ToolbarStyle::LabelsBeside, "Beside"),
                    (ToolbarStyle::IconsOnly, "Hidden"),
                ],
            )
        });
        let compact_rows = &mut settings.compact_rows;
        changed |= check_row(ui, theme, compact_rows, "Compact list rows").changed();
        changed |= labeled(ui, theme, "Scroll speed", |ui| {
            scroll_speed_slider(ui, theme, &mut settings.scroll_speed)
        });
        changed
    })
}

pub(super) fn render_files(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    group(ui, theme, None, |ui| {
        let mut changed = false;
        for (on, label) in [
            (
                &mut settings.show_hidden_files,
                "Show hidden files and folders",
            ),
            (
                &mut settings.auto_folder_sizes,
                "Automatically calculate folder sizes in background",
            ),
            (
                &mut settings.delete_to_trash,
                "Move deleted files to Recycle Bin / Trash",
            ),
            (
                &mut settings.confirm_delete,
                "Confirm before deleting files",
            ),
        ] {
            changed |= check_row(ui, theme, on, label).changed();
        }
        field_note(
            ui,
            theme,
            "Tip: hold Shift+Del to permanently delete even when Trash is enabled.",
        );
        changed
    })
}

fn archiving_group(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    group(ui, theme, Some("Archiving"), |ui| {
        let mut changed = labeled(ui, theme, "Default archive format", |ui| {
            choice(
                ui,
                theme,
                "Default archive format",
                CHOICE_W,
                &mut settings.default_archive_format,
                &[
                    (DefaultArchiveFormat::Zip, ".zip"),
                    (DefaultArchiveFormat::SevenZ, ".7z"),
                    (DefaultArchiveFormat::TarZst, ".tar.zst"),
                    (DefaultArchiveFormat::Tar, ".tar"),
                ],
            )
        });
        changed |= labeled(ui, theme, "Default compression level", |ui| {
            choice(
                ui,
                theme,
                "Default compression level",
                CHOICE_W,
                &mut settings.default_compression_level,
                &[
                    (DefaultCompressionLevel::Store, "Store"),
                    (DefaultCompressionLevel::Fast, "Fast"),
                    (DefaultCompressionLevel::Normal, "Normal"),
                    (DefaultCompressionLevel::Maximum, "Maximum"),
                ],
            )
        });
        changed |= labeled(ui, theme, "Worker threads (0 = Auto)", |ui| {
            let threads =
                DragValue::new(&mut settings.default_threads).range(0..=max_pack_threads());
            ui.add(threads).changed()
        });
        let test = &mut settings.default_test_after_pack;
        let label = "Test archive integrity after creation by default";
        changed |= check_row(ui, theme, test, label).changed();
        changed
    })
}

fn extraction_group(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    group(ui, theme, Some("Extraction"), |ui| {
        row(ui, |ui| {
            ui.label(RichText::new("Default destination folder").color(theme.text));
        });
        let mut changed = default_folder_row(ui, theme, settings);
        changed |= labeled(ui, theme, "If a file already exists", |ui| {
            choice(
                ui,
                theme,
                "If a file already exists",
                CHOICE_W,
                &mut settings.default_conflict_policy,
                &[
                    (DefaultConflictPolicy::Ask, "Ask"),
                    (DefaultConflictPolicy::Skip, "Skip existing"),
                    (DefaultConflictPolicy::Overwrite, "Overwrite"),
                ],
            )
        });
        let delete = &mut settings.delete_archive_after_extract;
        let label = format!("Move the archive to the {TRASH_NAME} after extracting");
        changed |= check_row(ui, theme, delete, &label).changed();
        let open = &mut settings.open_destination_after_extract;
        let label = "Open destination folder after extraction";
        changed |= check_row(ui, theme, open, label).changed();
        changed
    })
}

fn default_folder_row(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    control_row(ui, |ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let mut changed = false;
            let has_dir = settings.default_extract_dir.is_some();
            let clear = ui.add_enabled_ui(has_dir, |ui| compact_button(ui, theme, "Clear"));
            let clear = clear
                .inner
                .on_disabled_hover_text("No default folder is set.");
            if clear.clicked() {
                settings.default_extract_dir = None;
                changed = true;
            }
            if compact_button(ui, theme, "Choose...").clicked() {
                let mut picker = rfd::FileDialog::new().set_title("Default extraction folder");
                if let Some(dir) = settings.default_extract_dir.as_deref() {
                    picker = picker.set_directory(dir);
                }
                if let Some(dir) = picker.pick_folder() {
                    settings.default_extract_dir = Some(dir);
                    changed = true;
                }
            }
            let shown = settings
                .default_extract_dir
                .as_deref()
                .map_or_else(|| "Next to the archive".to_owned(), display_clean_path);
            // A cut label shows its full text in a tooltip.
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(Label::new(RichText::new(shown).color(theme.text_2)).truncate());
            });
            changed
        })
        .inner
    })
}
