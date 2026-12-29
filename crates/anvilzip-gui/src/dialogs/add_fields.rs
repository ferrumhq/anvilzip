use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::ArchiveFormat;
use egui::{Align, Layout, RichText, TextEdit, Ui, vec2};

use super::add::{AddDialogState, CompressionPreset, is_tar_family};
use super::add_options::{render_codec, render_switches};
use super::settings_group::two_columns;
use crate::file_ops::unique_archive_output_path;
use crate::fs_model::display_clean_path;
use crate::theme::{Theme, size};
use crate::ui::controls::{dropdown, option_row, password_row, segmented, text_field};

/// Shared by the captions of a column, so that their fields line up.
const LABEL_WIDTH: f32 = 100.0;

/// The caption above a field.
pub(super) fn field_label(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).color(theme.text_2));
}

/// A wrapped quiet note under a field.
pub(super) fn field_note(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).size(12.0).color(theme.text_2)).wrap());
}

/// A field with its caption to the left, on the same line.
pub(super) fn labeled_row<R>(
    ui: &mut Ui,
    theme: &Theme,
    label: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    ui.horizontal(|ui| {
        let cell = vec2(LABEL_WIDTH, size::CONTROL_H);
        ui.allocate_ui_with_layout(cell, Layout::left_to_right(Align::Center), |ui| {
            ui.set_min_size(cell);
            ui.label(RichText::new(label).color(theme.text_2));
        });
        add(ui)
    })
    .inner
}

/// The format across the full width, then the codec fields beside the switches.
pub(super) fn render_main_fields(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    render_format(ui, theme, state);
    ui.add_space(12.0);
    two_columns(ui, |left, right| {
        render_level(left, theme, state);
        render_codec(left, theme, state);
        render_password(left, theme, state);
        render_switches(right, theme, state);
    });
}

fn render_format(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    field_label(ui, theme, "Format");
    let formats = [
        (ArchiveFormat::Zip, "ZIP"),
        (ArchiveFormat::SevenZ, "7Z"),
        (ArchiveFormat::TarZst, "TAR.ZST"),
        (ArchiveFormat::Tar, "TAR"),
        (ArchiveFormat::TarGz, "TAR.GZ"),
        (ArchiveFormat::TarXz, "TAR.XZ"),
        (ArchiveFormat::TarBz2, "TAR.BZ2"),
    ];
    if let Some(format) = segmented(ui, theme, state.format, &formats) {
        state.set_format(format);
    }
}

fn render_level(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let level_enabled = state.format != ArchiveFormat::Tar;
    let level = labeled_row(ui, theme, "Level", |ui| {
        ui.add_enabled_ui(level_enabled, |ui| {
            let choices: &[CompressionPreset] = match state.format {
                ArchiveFormat::Tar => &[CompressionPreset::Store],
                ArchiveFormat::TarZst
                | ArchiveFormat::TarGz
                | ArchiveFormat::TarXz
                | ArchiveFormat::TarBz2 => &[
                    CompressionPreset::Fast,
                    CompressionPreset::Normal,
                    CompressionPreset::Maximum,
                ],
                _ => &[
                    CompressionPreset::Store,
                    CompressionPreset::Fast,
                    CompressionPreset::Normal,
                    CompressionPreset::Maximum,
                ],
            };
            let current = state.preset.label();
            let salt = "add_compression_level";
            let width = ui.available_width();
            dropdown(ui, theme, salt, current, width, |ui| {
                for &preset in choices {
                    if option_row(ui, theme, preset.label(), state.preset == preset) {
                        state.set_preset(preset);
                    }
                }
            })
        })
    });
    if !level_enabled {
        level
            .inner
            .on_disabled_hover_text("Plain .tar is uncompressed");
    }
}

fn render_password(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let reveal = &mut state.reveal_password;
    let field = labeled_row(ui, theme, "Password", |ui| {
        password_row(ui, theme, &mut state.password, reveal, "Optional")
    });
    if field.changed() {
        state.error = None;
    }
    if state.password.is_empty() {
        return;
    }
    let confirm = TextEdit::singleline(&mut *state.confirm_password)
        .password(!state.reveal_password)
        .desired_width(field.rect.width())
        .hint_text("Confirm password");
    let confirmed = labeled_row(ui, theme, "", |ui| text_field(ui, theme, confirm));
    if confirmed.response.changed() {
        state.error = None;
    }
    render_envelope_note(ui, theme, state);
}

fn render_envelope_note(ui: &mut Ui, theme: &Theme, state: &AddDialogState) {
    if !is_tar_family(state.format) {
        return;
    }
    let Ok(path) = state.resolve_output_path() else {
        return;
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    let note = format!("Saved as \"{name}\". Only AnvilZip and age-compatible tools can open it.");
    field_note(ui, theme, &note);
}

pub(super) fn suggest_archive_name(
    inputs: &[PathBuf],
    default_dir: &Path,
    format: ArchiveFormat,
) -> String {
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
    free_archive_name(default_dir, &stem, format_extension(format))
}

fn free_archive_name(dir: &Path, stem: &str, ext: &str) -> String {
    match unique_archive_output_path(dir, stem, ext) {
        Ok(path) => path.file_name().map_or_else(
            || format!("{stem}.{ext}"),
            |name| name.to_string_lossy().into_owned(),
        ),
        Err(err) => {
            tracing::warn!(dir = %dir.display(), error = %err, "no free archive name found");
            format!("{stem}.{ext}")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutputState {
    Free,
    Exists,
}

pub(super) fn inspect_output(inputs: &[PathBuf], output: &Path) -> Result<OutputState, String> {
    let describe =
        |path: &Path, err: io::Error| format!("Cannot access {}: {err}", display_clean_path(path));
    let meta = match fs::metadata(output) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(OutputState::Free),
        Err(err) => return Err(describe(output, err)),
    };
    if meta.is_dir() {
        return Err("A folder with this name already exists.".to_owned());
    }
    let canonical = fs::canonicalize(output).map_err(|err| describe(output, err))?;
    for input in inputs {
        if fs::canonicalize(input).map_err(|err| describe(input, err))? == canonical {
            return Err("The archive cannot replace a file that is being added.".to_owned());
        }
    }
    Ok(OutputState::Exists)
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
    let file_name = match file_name.rsplit_once('.') {
        Some((stem, last)) if !stem.is_empty() && last.eq_ignore_ascii_case("age") => stem,
        _ => file_name,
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
    fn swapping_the_format_drops_the_age_suffix() {
        for (input, next, expected) in [
            ("a.tar.gz.age", ArchiveFormat::Zip, "a.zip"),
            ("a.tar.age", ArchiveFormat::TarZst, "a.tar.zst"),
            ("a.tar.AGE", ArchiveFormat::SevenZ, "a.7z"),
        ] {
            assert_eq!(swap_archive_extension(input, next), expected);
        }
    }

    #[test]
    fn suggests_pure_filename_without_parent_path() {
        assert_eq!(
            suggest_archive_name(
                &[PathBuf::from("/tmp/Screenshots/photo.png")],
                Path::new("/tmp/Screenshots"),
                ArchiveFormat::Zip
            ),
            "photo.zip"
        );
        assert_eq!(
            suggest_archive_name(
                &[
                    PathBuf::from("/tmp/Screenshots/a.png"),
                    PathBuf::from("/tmp/Screenshots/b.png"),
                ],
                Path::new("/tmp/Screenshots"),
                ArchiveFormat::TarZst
            ),
            "Screenshots.tar.zst"
        );
    }

    #[test]
    fn suggests_the_next_free_name_without_splitting_compound_extensions() {
        let dir = tempfile::TempDir::new().unwrap();
        let input = dir.path().join("notes.txt");
        for taken in ["notes.zip", "notes.tar.zst", "notes (2).tar.zst"] {
            fs::write(dir.path().join(taken), b"x").unwrap();
        }
        let suggest =
            |format| suggest_archive_name(std::slice::from_ref(&input), dir.path(), format);
        assert_eq!(suggest(ArchiveFormat::Zip), "notes (2).zip");
        assert_eq!(suggest(ArchiveFormat::TarZst), "notes (3).tar.zst");
        assert_eq!(suggest(ArchiveFormat::SevenZ), "notes.7z");
    }

    #[test]
    fn output_check_separates_free_existing_input_and_folder_targets() {
        let dir = tempfile::TempDir::new().unwrap();
        let source = dir.path().join("photos.zip");
        let other = dir.path().join("other.zip");
        fs::write(&source, b"x").unwrap();
        fs::write(&other, b"y").unwrap();
        let inputs = [source.clone()];

        let free = dir.path().join("new.zip");
        assert_eq!(inspect_output(&inputs, &free), Ok(OutputState::Free));
        assert_eq!(inspect_output(&inputs, &other), Ok(OutputState::Exists));
        let same = dir.path().join(".").join("photos.zip");
        assert!(
            inspect_output(&inputs, &same)
                .unwrap_err()
                .contains("being added")
        );
        assert!(
            inspect_output(&inputs, dir.path())
                .unwrap_err()
                .contains("folder")
        );
    }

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
