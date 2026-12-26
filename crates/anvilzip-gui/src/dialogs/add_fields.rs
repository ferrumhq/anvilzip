use std::path::{Path, PathBuf};

use anvilzip_types::ArchiveFormat;
use egui::{
    Button, CollapsingHeader, CornerRadius, DragValue, RichText, Slider, Stroke, TextEdit, Ui, Vec2,
};

use super::add::{AddDialogState, CompressionPreset};
use crate::icons::Icon;
use crate::pack::{MAX_7Z_SOLID_BLOCK_MIB, SevenZMode, ZipMode, max_pack_threads};
use crate::theme::Theme;

pub(super) fn render_format_options(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    match state.format {
        ArchiveFormat::Zip => render_zip_options(ui, theme, state),
        ArchiveFormat::SevenZ => render_seven_z_options(ui, theme, state),
        ArchiveFormat::TarZst => {
            render_preset_row(ui, theme, state);
            ui.add_space(6.0);
            state.compression_level = state.compression_level.clamp(1, 22);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Zstd level").color(theme.text_2));
                ui.add(Slider::new(&mut state.compression_level, 1..=22));
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("Single-pass seekable .tar.zst (4 MiB frames).")
                    .size(12.0)
                    .color(theme.text_2),
            );
        }
        ArchiveFormat::Tar => {
            render_preset_row(ui, theme, state);
            ui.add_space(6.0);
            ui.label(
                RichText::new("Uncompressed POSIX/GNU tar container.")
                    .size(12.0)
                    .color(theme.text_2),
            );
        }
        _ => {}
    }
}

fn render_preset_row(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let active = state.active_preset();
    ui.label(RichText::new("Compression preset").color(theme.text_2));
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        for (preset, label) in [
            (CompressionPreset::Store, "Store"),
            (CompressionPreset::Fast, "Fast"),
            (CompressionPreset::Normal, "Normal"),
            (CompressionPreset::Ultra, "Ultra"),
        ] {
            let disabled_tip = match (state.format, preset) {
                (ArchiveFormat::TarZst, CompressionPreset::Store) => {
                    Some("Use .tar for uncompressed archives")
                }
                (ArchiveFormat::Tar, p) if p != CompressionPreset::Store => {
                    Some("Tar containers are uncompressed")
                }
                _ => None,
            };
            let enabled = disabled_tip.is_none();
            let selected = active == Some(preset);
            let fill = if selected {
                theme.selected
            } else {
                theme.control
            };
            let stroke = if selected {
                Stroke::new(1.0, theme.accent)
            } else {
                Stroke::new(1.0, theme.line)
            };
            let fg = if enabled { theme.text } else { theme.text_off };
            let btn = Button::new(RichText::new(label).color(fg))
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(4));
            let resp = ui.add_enabled(enabled, btn);
            if let Some(tip) = disabled_tip {
                resp.on_disabled_hover_text(tip);
            } else if resp.clicked() {
                state.apply_preset(preset);
            }
        }
    });
}

fn render_zip_options(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    ui.label(RichText::new("Compression method").color(theme.text_2));
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        for (mode, label) in [
            (ZipMode::Deflate, "Deflate"),
            (ZipMode::Store, "Store"),
            (ZipMode::Zstd, "Zstd (method 93)"),
        ] {
            if choice_button(ui, theme, label, state.zip_mode == mode) {
                state.set_zip_mode(mode);
            }
        }
    });
    ui.add_space(6.0);
    render_preset_row(ui, theme, state);
    ui.add_space(6.0);
    match state.zip_mode {
        ZipMode::Deflate => {
            state.compression_level = state.compression_level.clamp(1, 9);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Level").color(theme.text_2));
                ui.add(Slider::new(&mut state.compression_level, 1..=9));
            });
        }
        ZipMode::Store => {
            ui.label(
                RichText::new("Uncompressed (fastest, 100% compatible with Windows Explorer).")
                    .size(12.0)
                    .color(theme.text_2),
            );
        }
        ZipMode::Zstd => {
            state.compression_level = state.compression_level.clamp(1, 22);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Level").color(theme.text_2));
                ui.add(Slider::new(&mut state.compression_level, 1..=22));
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(Icon::Warning.image(14.0, theme.danger));
                ui.label(
                    RichText::new(
                        "ZIP Zstandard (method 93) is not supported by Windows 11 Explorer (zipfldr.dll).",
                    )
                    .size(12.0)
                    .color(theme.danger),
                );
            });
        }
    }
}

fn render_seven_z_options(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    ui.label(RichText::new("Compression method").color(theme.text_2));
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        for (mode, label) in [(SevenZMode::Lzma2, "LZMA2"), (SevenZMode::Store, "Store")] {
            if choice_button(ui, theme, label, state.seven_z_mode == mode) {
                state.seven_z_mode = mode;
                state.error = None;
            }
        }
    });
    ui.add_space(6.0);
    render_preset_row(ui, theme, state);
    ui.add_space(6.0);
    match state.seven_z_mode {
        SevenZMode::Lzma2 => {
            state.compression_level = state.compression_level.clamp(0, 9);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Level").color(theme.text_2));
                ui.add(Slider::new(&mut state.compression_level, 0..=9));
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Solid block size").color(theme.text_2));
                ui.add(
                    DragValue::new(&mut state.solid_block_mib)
                        .range(1..=MAX_7Z_SOLID_BLOCK_MIB)
                        .suffix(" MiB"),
                );
            });
        }
        SevenZMode::Store => {
            ui.label(
                RichText::new("Uncompressed copy mode.")
                    .size(12.0)
                    .color(theme.text_2),
            );
        }
    }
}

pub(super) fn render_password_section(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    if state.format != ArchiveFormat::SevenZ {
        ui.label(
            RichText::new("Password encryption is available for .7z archives (AES-256).")
                .size(12.0)
                .color(theme.text_2),
        );
        return;
    }
    ui.label(RichText::new("Encryption (optional, AES-256)").color(theme.text_2));
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let edit = ui.add(
            TextEdit::singleline(&mut *state.password)
                .password(!state.reveal_password)
                .desired_width(436.0)
                .hint_text("Leave blank for unencrypted archive"),
        );
        if edit.changed() {
            state.error = None;
        }
        let eye = if state.reveal_password {
            Icon::EyeOff
        } else {
            Icon::Eye
        };
        let toggle = Button::image(eye.image(16.0, theme.text_2))
            .fill(theme.control)
            .stroke(Stroke::new(1.0, theme.line))
            .min_size(Vec2::splat(26.0));
        if ui.add(toggle).on_hover_text("Toggle visibility").clicked() {
            state.reveal_password = !state.reveal_password;
        }
    });
    if !state.password.is_empty() {
        ui.add_space(6.0);
        let confirm = ui.add(
            TextEdit::singleline(&mut *state.confirm_password)
                .password(!state.reveal_password)
                .desired_width(436.0)
                .hint_text("Confirm password"),
        );
        if confirm.changed() {
            state.error = None;
        }
    }
}

pub(super) fn render_more_options(ui: &mut Ui, state: &mut AddDialogState) {
    let single_dir = state.inputs.len() == 1 && state.inputs[0].is_dir();
    CollapsingHeader::new("More options")
        .default_open(false)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Threads:");
                ui.add(DragValue::new(&mut state.threads).range(1..=max_pack_threads()));
            });
            ui.add_enabled(
                single_dir,
                egui::Checkbox::new(&mut state.include_root, "Include root folder"),
            );
            ui.checkbox(
                &mut state.test_after_creation,
                "Test archive integrity after creation",
            );
        });
}

pub(super) fn choice_button(ui: &mut Ui, theme: &Theme, label: &str, selected: bool) -> bool {
    let fill = if selected {
        theme.accent
    } else {
        theme.control
    };
    let fg = if selected {
        theme.on_accent
    } else {
        theme.text
    };
    let btn = Button::new(RichText::new(label).color(fg))
        .fill(fill)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(4));
    ui.add(btn).clicked()
}

pub(super) fn suggest_output_path(
    inputs: &[PathBuf],
    default_dir: &Path,
    format: ArchiveFormat,
) -> PathBuf {
    let stem = if inputs.len() == 1 {
        let single = &inputs[0];
        let raw = if single.is_dir() {
            single.file_name()
        } else {
            single.file_stem().or_else(|| single.file_name())
        };
        raw.map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "archive".to_owned())
    } else {
        default_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "archive".to_owned())
    };
    default_dir.join(format!("{stem}.{}", format_extension(format)))
}

pub(super) fn swap_archive_extension(raw: &str, next: ArchiveFormat) -> String {
    let ext = format_extension(next);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return format!("archive.{ext}");
    }
    let path = Path::new(trimmed);
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return format!("{trimmed}.{ext}");
    };
    let stripped = if ArchiveFormat::from_path(Path::new(file_name)).is_some() {
        anvilzip_types::strip_archive_suffix(file_name)
    } else {
        file_name
    };

    let new_name = format!("{stripped}.{ext}");
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(new_name).display().to_string(),
        None => new_name,
    }
}

const fn format_extension(format: ArchiveFormat) -> &'static str {
    format.extension()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swaps_single_and_compound_archive_extensions() {
        assert_eq!(
            swap_archive_extension("report.zip", ArchiveFormat::SevenZ),
            "report.7z"
        );
        assert_eq!(
            swap_archive_extension("report.7z", ArchiveFormat::TarZst),
            "report.tar.zst"
        );
        assert_eq!(
            swap_archive_extension("report.tar.zst", ArchiveFormat::Zip),
            "report.zip"
        );
        assert_eq!(
            swap_archive_extension("release-v1.2.3.zip", ArchiveFormat::TarZst),
            "release-v1.2.3.tar.zst"
        );
        assert_eq!(
            swap_archive_extension("plain_name", ArchiveFormat::SevenZ),
            "plain_name.7z"
        );
        assert_eq!(
            swap_archive_extension("BACKUP.TAR.ZST", ArchiveFormat::Zip),
            "BACKUP.zip"
        );
        assert_eq!(
            swap_archive_extension("bundle.tar", ArchiveFormat::TarZst),
            "bundle.tar.zst"
        );
        assert_eq!(
            swap_archive_extension("bundle.tar.bz2", ArchiveFormat::Tar),
            "bundle.tar"
        );
        assert_eq!(
            swap_archive_extension("release-v1.2.3", ArchiveFormat::Tar),
            "release-v1.2.3.tar"
        );
    }

    #[test]
    fn preserves_parent_directory_when_swapping_extension() {
        let input = PathBuf::from("dir").join("sub").join("bundle.tar.zst");
        let expected = PathBuf::from("dir").join("sub").join("bundle.7z");
        assert_eq!(
            swap_archive_extension(&input.display().to_string(), ArchiveFormat::SevenZ),
            expected.display().to_string()
        );
    }
}
