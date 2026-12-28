use egui::{
    Button, Color32, Context, CornerRadius, DragValue, Frame, Margin, RichText, ScrollArea, Slider,
    Stroke, Ui, Vec2,
};

use super::settings::{SecurityCheckState, SettingsDialogState};
use crate::fs_model::display_clean_path;
use crate::icons::Icon;
use crate::pack::max_pack_threads;
use crate::security::platform_sandbox_summary;
use crate::settings::{
    DefaultArchiveFormat, DefaultCompressionLevel, DefaultConflictPolicy, GuiSettings, TRASH_NAME,
    ThemeMode, ToolbarStyle,
};
use crate::theme::Theme;
use crate::ui::controls::secondary_button;
use crate::ui::throttled_spinner;

pub(super) fn render_interface_tab(
    ui: &mut Ui,
    theme: &Theme,
    settings: &mut GuiSettings,
    system_accent: Option<Color32>,
) -> bool {
    let mut changed = false;
    ui.label(RichText::new("Theme").color(theme.text_2));
    ui.add_space(4.0);
    changed |= segmented_row(
        ui,
        theme,
        &mut settings.theme_mode,
        &[
            (ThemeMode::System, "System"),
            (ThemeMode::Light, "Light"),
            (ThemeMode::Dark, "Dark"),
        ],
    );
    ui.add_space(10.0);

    ui.horizontal(|ui| {
        changed |= ui
            .checkbox(&mut settings.use_system_accent, "Use system accent color")
            .changed();
        if let Some(swatch) = system_accent {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
            ui.painter().rect_filled(rect, 3.0, swatch);
        } else {
            ui.label(
                RichText::new("(using default)")
                    .size(12.0)
                    .color(theme.text_2),
            );
        }
    });
    ui.add_space(10.0);

    ui.label(RichText::new("Toolbar labels").color(theme.text_2));
    ui.add_space(4.0);
    changed |= segmented_row(
        ui,
        theme,
        &mut settings.toolbar_style,
        &[
            (ToolbarStyle::LabelsBelow, "Below"),
            (ToolbarStyle::LabelsBeside, "Beside"),
            (ToolbarStyle::IconsOnly, "Hidden"),
        ],
    );
    ui.add_space(10.0);

    changed |= ui
        .checkbox(&mut settings.compact_rows, "Compact list rows")
        .changed();
    ui.add_space(10.0);

    ui.horizontal(|ui| {
        ui.label(RichText::new("Scroll speed").color(theme.text_2));
        changed |= ui
            .add(Slider::new(&mut settings.scroll_speed, 1..=8).suffix("x"))
            .changed();
    });
    changed
}

pub(super) fn render_behavior_tab(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = false;
    ui.label(RichText::new("File browser").strong().color(theme.text));
    ui.add_space(6.0);
    changed |= ui
        .checkbox(
            &mut settings.show_hidden_files,
            "Show hidden files and folders",
        )
        .changed();
    ui.add_space(4.0);
    changed |= ui
        .checkbox(
            &mut settings.auto_folder_sizes,
            "Automatically calculate folder sizes in background",
        )
        .changed();
    ui.add_space(12.0);

    ui.label(RichText::new("Deletion").strong().color(theme.text));
    ui.add_space(6.0);
    changed |= ui
        .checkbox(
            &mut settings.delete_to_trash,
            "Move deleted files to Recycle Bin / Trash",
        )
        .changed();
    ui.add_space(4.0);
    changed |= ui
        .checkbox(
            &mut settings.confirm_delete,
            "Confirm before deleting files",
        )
        .changed();
    ui.add_space(4.0);
    ui.label(
        RichText::new("Tip: hold Shift+Del to permanently delete even when Trash is enabled.")
            .size(11.5)
            .color(theme.text_2),
    );
    ui.add_space(12.0);

    ui.label(RichText::new("Extraction").strong().color(theme.text));
    ui.add_space(6.0);
    changed |= render_default_extract_dir(ui, theme, settings);
    ui.add_space(6.0);
    changed |= ui
        .checkbox(
            &mut settings.delete_archive_after_extract,
            format!("Move the archive to the {TRASH_NAME} after extracting"),
        )
        .changed();
    changed
}

fn render_default_extract_dir(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = false;
    ui.label(RichText::new("Default destination folder").color(theme.text_2));
    let shown = settings
        .default_extract_dir
        .as_deref()
        .map_or_else(|| "Next to the archive".to_owned(), display_clean_path);
    ui.add(egui::Label::new(RichText::new(&shown).color(theme.text)).truncate())
        .on_hover_text(&shown);
    ui.horizontal(|ui| {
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
        let has_dir = settings.default_extract_dir.is_some();
        let clear = ui.add_enabled_ui(has_dir, |ui| secondary_button(ui, theme, "Clear", None));
        let clear = clear
            .inner
            .on_disabled_hover_text("No default folder is set.");
        if clear.clicked() {
            settings.default_extract_dir = None;
            changed = true;
        }
    });
    changed
}

pub(super) fn render_archiving_tab(ui: &mut Ui, theme: &Theme, settings: &mut GuiSettings) -> bool {
    let mut changed = false;
    ui.label(
        RichText::new("Creation defaults")
            .strong()
            .color(theme.text),
    );
    ui.add_space(6.0);
    ui.label(RichText::new("Default archive format").color(theme.text_2));
    ui.add_space(4.0);
    changed |= segmented_row(
        ui,
        theme,
        &mut settings.default_archive_format,
        &[
            (DefaultArchiveFormat::Zip, ".zip"),
            (DefaultArchiveFormat::SevenZ, ".7z"),
            (DefaultArchiveFormat::TarZst, ".tar.zst"),
            (DefaultArchiveFormat::Tar, ".tar"),
        ],
    );
    ui.add_space(8.0);
    ui.label(RichText::new("Default compression level").color(theme.text_2));
    ui.add_space(4.0);
    changed |= segmented_row(
        ui,
        theme,
        &mut settings.default_compression_level,
        &[
            (DefaultCompressionLevel::Store, "Store"),
            (DefaultCompressionLevel::Fast, "Fast"),
            (DefaultCompressionLevel::Normal, "Normal"),
            (DefaultCompressionLevel::Maximum, "Maximum"),
        ],
    );
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Worker threads (0 = Auto)").color(theme.text_2));
        changed |= ui
            .add(DragValue::new(&mut settings.default_threads).range(0..=max_pack_threads()))
            .changed();
    });
    ui.add_space(6.0);
    changed |= ui
        .checkbox(
            &mut settings.default_test_after_pack,
            "Test archive integrity after creation by default",
        )
        .changed();

    ui.add_space(12.0);
    ui.label(
        RichText::new("Extraction defaults")
            .strong()
            .color(theme.text),
    );
    ui.add_space(6.0);
    ui.label(RichText::new("If a file already exists").color(theme.text_2));
    ui.add_space(4.0);
    changed |= segmented_row(
        ui,
        theme,
        &mut settings.default_conflict_policy,
        &[
            (DefaultConflictPolicy::Ask, "Ask"),
            (DefaultConflictPolicy::Skip, "Skip existing"),
            (DefaultConflictPolicy::Overwrite, "Overwrite"),
        ],
    );
    ui.add_space(8.0);
    changed |= ui
        .checkbox(
            &mut settings.open_destination_after_extract,
            "Open destination folder after extraction",
        )
        .changed();
    changed
}

pub(super) fn render_security_tab(
    ui: &mut Ui,
    ctx: &Context,
    theme: &Theme,
    settings: &mut GuiSettings,
    state: &mut SettingsDialogState,
) -> bool {
    let mut changed = false;
    ui.label(
        RichText::new("Extraction security")
            .strong()
            .color(theme.text),
    );
    ui.add_space(6.0);
    changed |= ui
        .checkbox(
            &mut settings.propagate_motw,
            "Propagate Mark-of-the-Web (Zone.Identifier)",
        )
        .changed();
    changed |= ui
        .checkbox(
            &mut settings.strict_extract_quotas,
            "Use strict zip-bomb quotas (128 MiB/file, 512 MiB total, 50x ratio)",
        )
        .changed();
    changed |= ui
        .checkbox(
            &mut settings.allow_degraded_sandbox,
            "Allow degraded OS sandbox if strict isolation is unavailable",
        )
        .changed();
    if settings.allow_degraded_sandbox {
        ui.label(
            RichText::new("Warning: enables fallback when full OS sandboxing cannot initialize.")
                .size(11.5)
                .color(theme.danger),
        );
    }

    ui.add_space(10.0);
    ui.label(RichText::new("OS Sandbox").strong().color(theme.text));
    ui.add_space(4.0);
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

fn segmented_row<T: Copy + PartialEq>(
    ui: &mut Ui,
    theme: &Theme,
    current: &mut T,
    options: &[(T, &str)],
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        for &(value, label) in options {
            let selected = *current == value;
            let fill = if selected {
                theme.accent
            } else {
                theme.control
            };
            let text_color = if selected {
                theme.on_accent
            } else {
                theme.text
            };
            let btn = Button::new(RichText::new(label).color(text_color))
                .fill(fill)
                .stroke(Stroke::new(1.0, theme.line_strong))
                .corner_radius(CornerRadius::same(4));
            if ui.add(btn).clicked() && !selected {
                *current = value;
                changed = true;
            }
        }
    });
    changed
}
