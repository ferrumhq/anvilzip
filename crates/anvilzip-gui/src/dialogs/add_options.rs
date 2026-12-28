//! Everything in `Add` below the `More options` line.

use anvilzip_types::ArchiveFormat;
use egui::{RichText, ScrollArea, TextEdit, Ui};

use super::add::{AddDialogState, CompressionPreset};
use super::add_fields::{field_label, field_note};
use crate::icons::Icon;
use crate::pack::{MAX_7Z_SOLID_BLOCK_MIB, ZipMode};
use crate::theme::Theme;
use crate::ui::controls::{disclosure, dropdown, option_row, toggle};

const SOLID_BLOCK_CHOICES_MIB: &[u64] = &[16, 32, 64, 128, 256];
const METHOD_WIDTH: f32 = 300.0;
const SOLID_BLOCK_WIDTH: f32 = 240.0;
const COMMENT_HEIGHT: f32 = 52.0;

const ZSTD_WARNING: &str =
    "ZIP Zstandard (method 93) is not supported by Windows 11 Explorer (zipfldr.dll).";
const ZIPCRYPTO_WARNING: &str =
    "ZipCrypto is weak and can be broken. Use it only for Explorer compatibility.";

pub(super) fn render_more_options(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    ui.add_space(6.0);
    disclosure(ui, theme, &mut state.more_open, "More options");
    if !state.more_open {
        // A risky choice stays visible after the section is folded away.
        if uses_zstd(state) {
            warning(ui, theme, ZSTD_WARNING);
        }
        if uses_zipcrypto(state) {
            warning(ui, theme, ZIPCRYPTO_WARNING);
        }
        return;
    }
    match state.format {
        ArchiveFormat::Zip => {
            render_zip_codec(ui, theme, state);
            render_zip_cipher(ui, theme, state);
        }
        ArchiveFormat::SevenZ => render_solid_block(ui, theme, state),
        ArchiveFormat::TarZst => field_note(
            ui,
            theme,
            "Single-pass seekable .tar.zst (4 MiB frames). Use .tar for uncompressed archives.",
        ),
        ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarBz2 => field_note(
            ui,
            theme,
            "Compressed tarball. It can be created but not edited later.",
        ),
        ArchiveFormat::Tar => field_note(ui, theme, "Uncompressed POSIX/GNU tar container."),
        _ => {}
    }
    render_toggles(ui, theme, state);
    if state.format == ArchiveFormat::Zip {
        render_comment(ui, theme, state);
    }
}

fn uses_zstd(state: &AddDialogState) -> bool {
    state.format == ArchiveFormat::Zip
        && state.zip_codec == ZipMode::Zstd
        && state.preset != CompressionPreset::Store
}

fn uses_zipcrypto(state: &AddDialogState) -> bool {
    state.format == ArchiveFormat::Zip && state.zip_legacy && state.zip_codec != ZipMode::Zstd
}

fn warning(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.horizontal_top(|ui| {
        ui.add(Icon::Warning.image(14.0, theme.danger));
        ui.add(egui::Label::new(RichText::new(text).size(12.0).color(theme.danger)).wrap());
    });
}

fn render_zip_codec(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    field_label(ui, theme, "Compression method");
    let enabled = state.preset != CompressionPreset::Store;
    let selected_label = zip_codec_label(state.zip_codec);
    let method = ui.add_enabled_ui(enabled, |ui| {
        let salt = "add_zip_codec";
        dropdown(ui, theme, salt, selected_label, METHOD_WIDTH, |ui| {
            for codec in [ZipMode::Deflate, ZipMode::Zstd] {
                let selected = state.zip_codec == codec;
                if option_row(ui, theme, zip_codec_label(codec), selected) {
                    state.set_zip_codec(codec);
                }
            }
        })
    });
    if !enabled {
        let note = "Uncompressed (Windows Explorer compatible).";
        method.inner.on_disabled_hover_text(note);
        field_note(ui, theme, note);
    } else if uses_zstd(state) {
        warning(ui, theme, ZSTD_WARNING);
    }
}

fn render_zip_cipher(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let allowed = state.zip_codec != ZipMode::Zstd;
    let legacy = ui.add_enabled_ui(allowed, |ui| {
        toggle(ui, theme, &mut state.zip_legacy, "ZIP legacy (ZipCrypto)")
    });
    legacy
        .inner
        .on_disabled_hover_text("ZipCrypto cannot be combined with Zstandard");
    if uses_zipcrypto(state) {
        warning(ui, theme, ZIPCRYPTO_WARNING);
    } else {
        field_note(
            ui,
            theme,
            "Windows Explorer cannot open AES-encrypted ZIP files.",
        );
    }
}

fn render_solid_block(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    field_label(ui, theme, "Solid block size");
    let enabled = state.preset != CompressionPreset::Store;
    let current = format!("{} MiB", state.solid_block_mib);
    let block = ui.add_enabled_ui(enabled, |ui| {
        let salt = "add_7z_solid_block";
        dropdown(ui, theme, salt, &current, SOLID_BLOCK_WIDTH, |ui| {
            for &mib in SOLID_BLOCK_CHOICES_MIB {
                if mib > MAX_7Z_SOLID_BLOCK_MIB {
                    continue;
                }
                let selected = state.solid_block_mib == mib;
                if option_row(ui, theme, &format!("{mib} MiB"), selected) {
                    state.solid_block_mib = mib;
                    state.error = None;
                }
            }
        })
    });
    if !enabled {
        let note = "Uncompressed copy mode.";
        block.inner.on_disabled_hover_text(note);
        field_note(ui, theme, note);
    }
}

fn render_toggles(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let single_dir = state.inputs.len() == 1 && state.inputs[0].is_dir();
    ui.add_space(6.0);
    let delete = &mut state.delete_sources_after_creation;
    toggle(ui, theme, delete, "Delete files after archiving").on_hover_text(
        "Moves archived source files to Recycle Bin / Trash after successful creation",
    );
    toggle(
        ui,
        theme,
        &mut state.test_after_creation,
        "Test archived files",
    );
    let root = ui.add_enabled_ui(single_dir, |ui| {
        toggle(ui, theme, &mut state.include_root, "Include root folder")
    });
    root.inner
        .on_disabled_hover_text("Applies when archiving a single folder");
}

fn render_comment(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    field_label(ui, theme, "Comment");
    ScrollArea::vertical()
        .id_salt("add_comment")
        .max_height(COMMENT_HEIGHT)
        .show(ui, |ui| {
            let edit = ui.add(
                TextEdit::multiline(&mut state.comment)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .min_size(egui::vec2(0.0, COMMENT_HEIGHT)),
            );
            if edit.changed() {
                state.error = None;
            }
        });
}

const fn zip_codec_label(codec: ZipMode) -> &'static str {
    match codec {
        ZipMode::Zstd => "Zstandard (method 93)",
        ZipMode::Deflate | ZipMode::Store => "Deflate (Windows Explorer)",
    }
}
