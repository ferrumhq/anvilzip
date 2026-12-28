use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::ArchiveFormat;
use egui::{
    Button, ComboBox, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, TextEdit, Ui, Vec2,
};

use super::add::{AddDialogState, CompressionPreset, is_tar_family};
use crate::file_ops::unique_archive_output_path;
use crate::fs_model::display_clean_path;
use crate::icons::Icon;
use crate::pack::{MAX_7Z_SOLID_BLOCK_MIB, ZipEncryption, ZipMode};
use crate::theme::Theme;

const SOLID_BLOCK_CHOICES_MIB: &[u64] = &[16, 32, 64, 128, 256];

pub(super) fn render_two_columns(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    const COL_GAP: f32 = 16.0;
    let total_w = ui.available_width();
    let left_w = ((total_w - COL_GAP) * 0.49).clamp(180.0, 270.0);
    let right_w = (total_w - COL_GAP - left_w).max(180.0);

    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(left_w);
            render_left_column(ui, theme, state, left_w);
        });
        ui.add_space(COL_GAP);
        ui.vertical(|ui| {
            ui.set_width(right_w);
            render_right_column(ui, theme, state, right_w);
        });
    });
    if state.format == ArchiveFormat::Zip {
        render_comment_field(ui, theme, state);
    }
}

fn render_comment_field(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    ui.add_space(10.0);
    ui.label(RichText::new("Comment").color(theme.text_2));
    ui.add_space(4.0);
    ScrollArea::vertical()
        .id_salt("add_comment")
        .max_height(72.0)
        .show(ui, |ui| {
            let edit = ui.add(
                TextEdit::multiline(&mut state.comment)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
            if edit.changed() {
                state.error = None;
            }
        });
}

fn render_left_column(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState, col_w: f32) {
    ui.label(RichText::new("Archive format").color(theme.text_2));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for (fmt, label) in [
            (ArchiveFormat::Zip, "ZIP"),
            (ArchiveFormat::SevenZ, "7Z"),
            (ArchiveFormat::TarZst, "TAR.ZST"),
            (ArchiveFormat::Tar, "TAR"),
            (ArchiveFormat::TarGz, "TAR.GZ"),
            (ArchiveFormat::TarXz, "TAR.XZ"),
            (ArchiveFormat::TarBz2, "TAR.BZ2"),
        ] {
            if choice_button(ui, theme, label, state.format == fmt) {
                state.set_format(fmt);
            }
        }
    });

    ui.add_space(10.0);
    ui.label(RichText::new("Compression level").color(theme.text_2));
    ui.add_space(4.0);
    let level_enabled = state.format != ArchiveFormat::Tar;
    let level_resp = ui.add_enabled_ui(level_enabled, |ui| {
        ComboBox::from_id_salt("add_compression_level")
            .width(col_w)
            .selected_text(state.preset.label())
            .show_ui(ui, |ui| {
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
                for &preset in choices {
                    if ui
                        .selectable_label(state.preset == preset, preset.label())
                        .clicked()
                    {
                        state.set_preset(preset);
                    }
                }
            });
    });
    if !level_enabled {
        level_resp
            .response
            .on_disabled_hover_text("Plain .tar is uncompressed");
    }

    ui.add_space(10.0);
    render_secondary_format_control(ui, theme, state, col_w);
}

fn render_secondary_format_control(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddDialogState,
    col_w: f32,
) {
    match state.format {
        ArchiveFormat::Zip => render_zip_codec_control(ui, theme, state, col_w),
        ArchiveFormat::SevenZ => render_seven_z_solid_control(ui, theme, state, col_w),
        ArchiveFormat::TarZst => {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Single-pass seekable .tar.zst (4 MiB frames). Use .tar for uncompressed archives.",
                    )
                    .size(12.0)
                    .color(theme.text_2),
                )
                .wrap(),
            );
        }
        ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarBz2 => {
            ui.add(
                egui::Label::new(
                    RichText::new("Compressed tarball. It can be created but not edited later.")
                        .size(12.0)
                        .color(theme.text_2),
                )
                .wrap(),
            );
        }
        ArchiveFormat::Tar => {
            ui.add(
                egui::Label::new(
                    RichText::new("Uncompressed POSIX/GNU tar container.")
                        .size(12.0)
                        .color(theme.text_2),
                )
                .wrap(),
            );
        }
        _ => {}
    }
}

fn render_zip_codec_control(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState, col_w: f32) {
    ui.label(RichText::new("Compression method").color(theme.text_2));
    ui.add_space(4.0);
    let enabled = state.preset != CompressionPreset::Store;
    let selected_label = zip_codec_label(state.zip_codec);
    ui.add_enabled_ui(enabled, |ui| {
        ComboBox::from_id_salt("add_zip_codec")
            .width(col_w)
            .selected_text(selected_label)
            .show_ui(ui, |ui| {
                for codec in [ZipMode::Deflate, ZipMode::Zstd] {
                    if ui
                        .selectable_label(state.zip_codec == codec, zip_codec_label(codec))
                        .clicked()
                    {
                        state.set_zip_codec(codec);
                    }
                }
            });
    });
    if !enabled {
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new("Uncompressed (Windows Explorer compatible).")
                    .size(12.0)
                    .color(theme.text_2),
            )
            .wrap(),
        );
    } else if state.zip_codec == ZipMode::Zstd {
        ui.add_space(6.0);
        ui.horizontal_top(|ui| {
            ui.add(Icon::Warning.image(14.0, theme.danger));
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "ZIP Zstandard (method 93) is not supported by Windows 11 Explorer (zipfldr.dll).",
                    )
                    .size(12.0)
                    .color(theme.danger),
                )
                .wrap(),
            );
        });
    }
}

fn render_seven_z_solid_control(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddDialogState,
    col_w: f32,
) {
    ui.label(RichText::new("Solid block size").color(theme.text_2));
    ui.add_space(4.0);
    let enabled = state.preset != CompressionPreset::Store;
    let current_label = format!("{} MiB", state.solid_block_mib);
    ui.add_enabled_ui(enabled, |ui| {
        ComboBox::from_id_salt("add_7z_solid_block")
            .width(col_w)
            .selected_text(current_label)
            .show_ui(ui, |ui| {
                for &mib in SOLID_BLOCK_CHOICES_MIB {
                    if mib > MAX_7Z_SOLID_BLOCK_MIB {
                        continue;
                    }
                    if ui
                        .selectable_label(state.solid_block_mib == mib, format!("{mib} MiB"))
                        .clicked()
                    {
                        state.solid_block_mib = mib;
                        state.error = None;
                    }
                }
            });
    });
    if !enabled {
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new("Uncompressed copy mode.")
                    .size(12.0)
                    .color(theme.text_2),
            )
            .wrap(),
        );
    }
}

const fn zip_codec_label(codec: ZipMode) -> &'static str {
    match codec {
        ZipMode::Zstd => "Zstandard (method 93)",
        ZipMode::Deflate | ZipMode::Store => "Deflate (Windows Explorer)",
    }
}

fn render_right_column(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState, col_w: f32) {
    let single_dir = state.inputs.len() == 1 && state.inputs[0].is_dir();

    Frame::NONE
        .fill(theme.panel)
        .stroke(Stroke::new(1.0, theme.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width((col_w - 20.0).max(120.0));
            ui.label(
                RichText::new("Archiving options")
                    .size(12.5)
                    .strong()
                    .color(theme.text_2),
            );
            ui.add_space(6.0);
            ui.checkbox(
                &mut state.delete_sources_after_creation,
                "Delete files after archiving",
            )
            .on_hover_text(
                "Moves archived source files to Recycle Bin / Trash after successful creation",
            );
            ui.add_space(2.0);
            ui.checkbox(&mut state.test_after_creation, "Test archived files");
            ui.add_space(2.0);
            let root_cb = ui.add_enabled(
                single_dir,
                egui::Checkbox::new(&mut state.include_root, "Include root folder"),
            );
            if !single_dir {
                root_cb.on_disabled_hover_text("Applies when archiving a single folder");
            }
        });

    ui.add_space(10.0);
    render_password_controls(ui, theme, state, col_w);
}

fn render_password_controls(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState, col_w: f32) {
    let has_password = !state.password.is_empty();
    let pwd_label = if !has_password {
        "Set password..."
    } else if is_tar_family(state.format) {
        "Password set (age)"
    } else if state.zip_encryption() == ZipEncryption::ZipCrypto {
        "Password set (ZipCrypto)"
    } else {
        "Password set (AES-256)"
    };
    let pwd_btn = Button::new(RichText::new(pwd_label).color(theme.text))
        .fill(theme.control)
        .stroke(Stroke::new(
            1.0,
            if has_password {
                theme.accent
            } else {
                theme.line
            },
        ))
        .corner_radius(CornerRadius::same(4));
    if ui.add(pwd_btn).clicked() {
        state.password_expanded = !state.password_expanded;
    }

    if state.password_expanded {
        ui.add_space(6.0);
        let field_w = (col_w - 34.0).max(110.0);
        ui.horizontal(|ui| {
            let edit = ui.add(
                TextEdit::singleline(&mut *state.password)
                    .password(!state.reveal_password)
                    .desired_width(field_w)
                    .hint_text("Password"),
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
            if ui
                .add(toggle)
                .on_hover_text(if state.reveal_password {
                    "Hide password"
                } else {
                    "Show password"
                })
                .clicked()
            {
                state.reveal_password = !state.reveal_password;
            }
        });
        ui.add_space(4.0);
        let confirm = ui.add(
            TextEdit::singleline(&mut *state.confirm_password)
                .password(!state.reveal_password)
                .desired_width(field_w)
                .hint_text("Confirm password"),
        );
        if confirm.changed() {
            state.error = None;
        }
        if state.format == ArchiveFormat::Zip {
            render_zip_cipher_choice(ui, theme, state);
        }
        render_envelope_note(ui, theme, state);
    }
}

fn render_envelope_note(ui: &mut Ui, theme: &Theme, state: &AddDialogState) {
    if !is_tar_family(state.format) || state.password.is_empty() {
        return;
    }
    let Ok(path) = state.resolve_output_path() else {
        return;
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    ui.add_space(4.0);
    let note = format!("Saved as \"{name}\". Only AnvilZip and age-compatible tools can open it.");
    ui.add(egui::Label::new(RichText::new(note).size(12.0).color(theme.text_2)).wrap());
}

fn render_zip_cipher_choice(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    ui.add_space(4.0);
    let allowed = state.zip_codec != ZipMode::Zstd;
    ui.add_enabled(
        allowed,
        egui::Checkbox::new(&mut state.zip_legacy, "ZIP legacy (ZipCrypto)"),
    )
    .on_disabled_hover_text("ZipCrypto cannot be combined with Zstandard");
    let note = if state.zip_legacy && allowed {
        "ZipCrypto is weak and can be broken. Use it only for Explorer compatibility."
    } else {
        "Windows Explorer cannot open AES-encrypted ZIP files."
    };
    ui.add(egui::Label::new(RichText::new(note).size(12.0).color(theme.text_2)).wrap());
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
