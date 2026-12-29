use std::path::{Path, PathBuf};

use anvilzip_types::{ArchiveFormat, MAX_COMMENT_BYTES, strip_archive_suffix};
use egui::text::{CCursor, CCursorRange};
use egui::{Context, Key, RichText, TextEdit, Ui};
use zeroize::Zeroizing;

use super::add_comment::show_comment_editor;
use super::add_fields::{
    OutputState, field_label, inspect_output, render_main_fields, suggest_archive_name,
    swap_archive_extension,
};
use super::layout::{DialogLayout, FooterNote, dialog_title, modal_width, show_modal};
use crate::fs_model::display_clean_path;
use crate::icons::Icon;
use crate::pack::{
    MAX_7Z_SOLID_BLOCK_MIB, PackJobSpec, SevenZMode, ZipEncryption, ZipMode, default_pack_threads,
};
use crate::settings::{DefaultCompressionLevel, GuiSettings};
use crate::theme::Theme;
use crate::ui::controls::{primary_button, secondary_button, text_field};

const WINDOW_WIDTH: f32 = 760.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionPreset {
    Store,
    Fast,
    Normal,
    Maximum,
}

impl CompressionPreset {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Store => "Store",
            Self::Fast => "Fast",
            Self::Normal => "Normal",
            Self::Maximum => "Maximum",
        }
    }
}

impl From<DefaultCompressionLevel> for CompressionPreset {
    fn from(level: DefaultCompressionLevel) -> Self {
        match level {
            DefaultCompressionLevel::Store => Self::Store,
            DefaultCompressionLevel::Fast => Self::Fast,
            DefaultCompressionLevel::Normal => Self::Normal,
            DefaultCompressionLevel::Maximum => Self::Maximum,
        }
    }
}

/// Maps a preset to the codec modes and numeric level of each container.
#[must_use]
pub const fn resolve_compression(
    format: ArchiveFormat,
    preset: CompressionPreset,
    zip_codec: ZipMode,
) -> (ZipMode, SevenZMode, i32) {
    let zip_codec = match zip_codec {
        ZipMode::Zstd => ZipMode::Zstd,
        ZipMode::Deflate | ZipMode::Store => ZipMode::Deflate,
    };
    match format {
        ArchiveFormat::Zip => match preset {
            CompressionPreset::Store => (ZipMode::Store, SevenZMode::Lzma2, 0),
            CompressionPreset::Fast => (zip_codec, SevenZMode::Lzma2, 1),
            CompressionPreset::Normal => (
                zip_codec,
                SevenZMode::Lzma2,
                if matches!(zip_codec, ZipMode::Zstd) {
                    3
                } else {
                    6
                },
            ),
            CompressionPreset::Maximum => (
                zip_codec,
                SevenZMode::Lzma2,
                if matches!(zip_codec, ZipMode::Zstd) {
                    19
                } else {
                    9
                },
            ),
        },
        ArchiveFormat::SevenZ => match preset {
            CompressionPreset::Store => (zip_codec, SevenZMode::Store, 0),
            CompressionPreset::Fast => (zip_codec, SevenZMode::Lzma2, 1),
            CompressionPreset::Normal => (zip_codec, SevenZMode::Lzma2, 5),
            CompressionPreset::Maximum => (zip_codec, SevenZMode::Lzma2, 9),
        },
        ArchiveFormat::TarZst => {
            let level = match preset {
                CompressionPreset::Fast => 1,
                CompressionPreset::Store | CompressionPreset::Normal => 3,
                CompressionPreset::Maximum => 19,
            };
            (zip_codec, SevenZMode::Lzma2, level)
        }
        ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarBz2 => {
            let level = match preset {
                CompressionPreset::Store | CompressionPreset::Fast => 1,
                CompressionPreset::Normal => 6,
                CompressionPreset::Maximum => 9,
            };
            (zip_codec, SevenZMode::Lzma2, level)
        }
        _ => (zip_codec, SevenZMode::Store, 0),
    }
}

/// The level actually applied: `.tar` cannot compress, compressed tarballs cannot store.
const fn preset_for(format: ArchiveFormat, chosen: CompressionPreset) -> CompressionPreset {
    match (format, chosen) {
        (ArchiveFormat::Tar, _) => CompressionPreset::Store,
        (ArchiveFormat::TarZst, CompressionPreset::Store) => CompressionPreset::Normal,
        (
            ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarBz2,
            CompressionPreset::Store,
        ) => CompressionPreset::Fast,
        _ => chosen,
    }
}

/// Tar formats take a password as an outer `age` envelope, saved as `*.tar.*.age`.
pub(super) const fn is_tar_family(format: ArchiveFormat) -> bool {
    matches!(
        format,
        ArchiveFormat::Tar
            | ArchiveFormat::TarZst
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarBz2
    )
}

#[allow(clippy::struct_excessive_bools)]
pub struct AddDialogState {
    pub inputs: Vec<PathBuf>,
    pub base_dir: PathBuf,
    pub archive_name: String,
    pub format: ArchiveFormat,
    pub preset: CompressionPreset,
    /// Survives format switches that force a different effective `preset`.
    chosen_preset: CompressionPreset,
    pub zip_codec: ZipMode,
    pub solid_block_mib: u64,
    pub password: Zeroizing<String>,
    pub confirm_password: Zeroizing<String>,
    /// Opt-in `ZipCrypto` for `.zip`, so that Windows Explorer can open it.
    pub zip_legacy: bool,
    /// Archive comment, used for `.zip` only.
    pub comment: String,
    /// Text in the open comment editor; `None` while it is closed.
    pub(super) comment_draft: Option<String>,
    pub(super) comment_needs_focus: bool,
    pub reveal_password: bool,
    pub threads: usize,
    pub include_root: bool,
    pub test_after_creation: bool,
    pub delete_sources_after_creation: bool,
    pub needs_initial_focus: bool,
    /// Output path whose replacement the system save dialog has already confirmed.
    pub replace_confirmed: Option<PathBuf>,
    pub error: Option<String>,
}

impl AddDialogState {
    #[must_use]
    pub fn new(inputs: Vec<PathBuf>, default_dir: &Path, settings: &GuiSettings) -> Self {
        let format = settings.default_archive_format.to_archive_format();
        let archive_name = suggest_archive_name(&inputs, default_dir, format);
        let chosen_preset = CompressionPreset::from(settings.default_compression_level);
        let threads = if settings.default_threads == 0 {
            default_pack_threads()
        } else {
            settings.default_threads
        };
        Self {
            inputs,
            base_dir: default_dir.to_path_buf(),
            archive_name,
            format,
            preset: preset_for(format, chosen_preset),
            chosen_preset,
            zip_codec: ZipMode::Deflate,
            solid_block_mib: 16,
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            zip_legacy: false,
            comment: String::new(),
            comment_draft: None,
            comment_needs_focus: false,
            reveal_password: false,
            threads,
            include_root: true,
            test_after_creation: settings.default_test_after_pack,
            delete_sources_after_creation: false,
            needs_initial_focus: true,
            replace_confirmed: None,
            error: None,
        }
    }

    pub(super) fn set_format(&mut self, next: ArchiveFormat) {
        let prev = self.format;
        if prev == next {
            return;
        }
        self.format = next;
        self.archive_name = swap_archive_extension(&self.archive_name, next);
        self.preset = preset_for(next, self.chosen_preset);
        if is_tar_family(next) {
            self.zip_legacy = false;
        }
        self.error = None;
    }

    /// The cipher a `.zip` would get; Zstandard entries have no `ZipCrypto` form.
    #[must_use]
    pub(super) fn zip_encryption(&self) -> ZipEncryption {
        if self.zip_legacy
            && self.format == ArchiveFormat::Zip
            && self.zip_codec != ZipMode::Zstd
            && !self.password.is_empty()
        {
            ZipEncryption::ZipCrypto
        } else {
            ZipEncryption::Aes256
        }
    }

    pub(super) fn set_zip_codec(&mut self, codec: ZipMode) {
        self.zip_codec = match codec {
            ZipMode::Zstd => ZipMode::Zstd,
            ZipMode::Deflate | ZipMode::Store => ZipMode::Deflate,
        };
        self.error = None;
    }

    pub(super) fn set_preset(&mut self, preset: CompressionPreset) {
        match self.format {
            ArchiveFormat::Tar => self.preset = CompressionPreset::Store,
            ArchiveFormat::TarZst
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarBz2
                if preset == CompressionPreset::Store =>
            {
                return;
            }
            _ => {
                self.preset = preset;
                self.chosen_preset = preset;
            }
        }
        self.error = None;
    }

    #[must_use]
    pub const fn resolved_compression(&self) -> (ZipMode, SevenZMode, i32) {
        resolve_compression(self.format, self.preset, self.zip_codec)
    }

    pub(super) fn resolve_output_path(&self) -> Result<PathBuf, String> {
        let trimmed = self.archive_name.trim();
        if trimmed.is_empty() {
            return Err("Archive name cannot be empty.".to_owned());
        }
        let raw_path = Path::new(trimmed);
        let mut output_path = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            self.base_dir.join(raw_path)
        };
        if ArchiveFormat::from_path(&output_path) != Some(self.format) {
            output_path = PathBuf::from(swap_archive_extension(
                &output_path.display().to_string(),
                self.format,
            ));
        }
        // The name has to say whether the content is encrypted.
        let sealed = is_tar_family(self.format) && !self.password.is_empty();
        let named_sealed = output_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("age"));
        if sealed && !named_sealed {
            output_path.as_mut_os_string().push(".age");
        } else if !sealed && named_sealed {
            output_path.set_extension("");
        }
        Ok(output_path)
    }

    fn to_job_spec(&self) -> Result<PackJobSpec, String> {
        if self.inputs.is_empty() {
            return Err("Select at least one file or folder to archive.".to_owned());
        }
        let output_path = self.resolve_output_path()?;

        let password = if self.password.is_empty() {
            None
        } else if *self.password != *self.confirm_password {
            return Err("Passwords do not match.".to_owned());
        } else {
            Some(self.password.clone())
        };

        let comment = (self.format == ArchiveFormat::Zip && !self.comment.trim().is_empty())
            .then(|| self.comment.trim_end().as_bytes().to_vec());
        if comment
            .as_ref()
            .is_some_and(|c| c.len() > MAX_COMMENT_BYTES)
        {
            return Err("The comment is longer than 65535 bytes.".to_owned());
        }

        let (zip_mode, seven_z_mode, compression_level) = self.resolved_compression();

        Ok(PackJobSpec {
            inputs: self.inputs.clone(),
            output_path,
            format: self.format,
            zip_mode,
            seven_z_mode,
            compression_level,
            solid_block_mib: self.solid_block_mib.clamp(1, MAX_7Z_SOLID_BLOCK_MIB),
            password,
            zip_encryption: self.zip_encryption(),
            comment,
            threads: self.threads.max(1),
            include_root: self.include_root,
            test_after_creation: self.test_after_creation,
            delete_sources_after_creation: self.delete_sources_after_creation,
        })
    }
}

pub enum AddDialogAction {
    Start(Box<PackJobSpec>),
    Cancel,
}

pub fn show_add_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &mut AddDialogState,
) -> Option<AddDialogAction> {
    let mut action = None;
    let width = modal_width(ctx, WINDOW_WIDTH);
    let close = show_modal(ctx, theme, "add_dialog", width, |ui, layout| {
        action = show_add_content(ui, theme, state, layout);
    });

    if close && action.is_none() {
        action = Some(AddDialogAction::Cancel);
    }
    action
}

pub fn show_add_content(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddDialogState,
    layout: &mut DialogLayout,
) -> Option<AddDialogAction> {
    let mut action = None;

    render_header(ui, theme, state);
    let submitted_enter = layout.body(ui, |ui| {
        let submitted = render_archive_name_row(ui, theme, state);
        render_main_fields(ui, theme, state);
        submitted
    });

    let can_create = !state.inputs.is_empty() && !state.archive_name.trim().is_empty();
    let error = state.error.clone();
    let note = match &error {
        _ if state.inputs.is_empty() => FooterNote::Reason("Choose files to archive."),
        _ if !can_create => FooterNote::Reason("Enter a name for the archive."),
        Some(err) => FooterNote::Error(err),
        None => FooterNote::None,
    };
    layout.buttons(ui, theme, note, |ui| {
        if secondary_button(ui, theme, "Cancel", None).clicked() {
            action = Some(AddDialogAction::Cancel);
        }
        let create = primary_button(ui, theme, "Create", can_create);
        if (create.clicked() || submitted_enter) && can_create {
            match confirmed_job_spec(state) {
                Ok(Some(spec)) => action = Some(AddDialogAction::Start(Box::new(spec))),
                Ok(None) => {}
                Err(msg) => state.error = Some(msg),
            }
        }
    });
    show_comment_editor(ui.ctx(), theme, state);
    action
}

/// `Ok(None)` when the user declined to replace an existing archive.
fn confirmed_job_spec(state: &AddDialogState) -> Result<Option<PackJobSpec>, String> {
    let spec = state.to_job_spec()?;
    let proceed = match inspect_output(&spec.inputs, &spec.output_path)? {
        OutputState::Free => true,
        OutputState::Exists => {
            state.replace_confirmed.as_deref() == Some(spec.output_path.as_path())
                || ask_replace(&spec.output_path)
        }
    };
    Ok(proceed.then_some(spec))
}

fn ask_replace(output: &Path) -> bool {
    let name = output.file_name().map_or_else(
        || display_clean_path(output),
        |n| n.to_string_lossy().into_owned(),
    );
    let answer = rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Warning)
        .set_title("Replace file")
        .set_description(format!("Replace \"{name}\"?"))
        .set_buttons(rfd::MessageButtons::YesNo)
        .show();
    answer == rfd::MessageDialogResult::Yes
}

fn render_header(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let summary = match state.inputs.as_slice() {
        [] => "No files selected".to_owned(),
        [single] => single.file_name().map_or_else(
            || single.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        ),
        many => format!("{} items selected", many.len()),
    };
    dialog_title(
        ui,
        |ui| {
            ui.add(Icon::Add.image(20.0, theme.accent));
        },
        "Add to archive",
        |ui| {
            if secondary_button(ui, theme, "Choose files...", None).clicked() {
                let mut picker = rfd::FileDialog::new().set_title("Select files to archive");
                if let Some(parent) = state.inputs.first().and_then(|p| p.parent())
                    && parent.is_dir()
                {
                    picker = picker.set_directory(parent);
                }
                if let Some(picked) = picker.pick_files()
                    && !picked.is_empty()
                {
                    let base_dir = picked[0]
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    state.inputs = picked;
                    state.base_dir = base_dir;
                    state.archive_name =
                        suggest_archive_name(&state.inputs, &state.base_dir, state.format);
                    state.needs_initial_focus = true;
                    state.replace_confirmed = None;
                    state.error = None;
                }
            }
            // A long file name must not push the title out of the row.
            ui.scope(|ui| {
                ui.set_max_width(ui.available_width() * 0.45);
                ui.add(egui::Label::new(RichText::new(summary).color(theme.text_2)).truncate());
            });
        },
    );
}

fn render_archive_name_row(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) -> bool {
    field_label(ui, theme, "Archive name");
    let mut submitted_enter = false;
    let input_w = (ui.available_width() - 94.0).max(180.0);

    ui.horizontal(|ui| {
        let field = TextEdit::singleline(&mut state.archive_name)
            .desired_width(input_w)
            .hint_text("Archive name");
        let mut output = text_field(ui, theme, field);
        let edit = output.response;
        if state.needs_initial_focus {
            edit.request_focus();
            let stem_chars = strip_archive_suffix(&state.archive_name).chars().count();
            output.state.cursor.set_char_range(Some(CCursorRange::two(
                CCursor::new(0),
                CCursor::new(stem_chars),
            )));
            output.state.store(ui.ctx(), edit.id);
            state.needs_initial_focus = false;
        }
        if edit.changed() {
            state.replace_confirmed = None;
            state.error = None;
        }
        if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submitted_enter = true;
        }
        if secondary_button(ui, theme, "Browse...", None).clicked() {
            let current = state
                .resolve_output_path()
                .unwrap_or_else(|_| state.base_dir.clone());
            let mut picker = rfd::FileDialog::new().set_title("Save archive as");
            if let Some(parent) = current.parent()
                && parent.is_dir()
            {
                picker = picker.set_directory(parent);
            } else if state.base_dir.is_dir() {
                picker = picker.set_directory(&state.base_dir);
            }
            if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
                picker = picker.set_file_name(name);
            }
            if let Some(picked) = picker.save_file() {
                apply_browsed_path(state, &picked);
            }
        }
    });

    if !Path::new(state.archive_name.trim()).is_absolute() {
        let folder = format!("Folder: {}", display_clean_path(&state.base_dir));
        ui.add(egui::Label::new(RichText::new(folder).size(12.0).color(theme.text_2)).truncate());
    }
    submitted_enter
}

fn apply_browsed_path(state: &mut AddDialogState, picked: &Path) {
    let cleaned = display_clean_path(picked);
    let normalized = PathBuf::from(swap_archive_extension(&cleaned, state.format));
    if normalized
        .parent()
        .is_some_and(|parent| same_dir(parent, &state.base_dir))
        && let Some(name) = normalized.file_name().and_then(|n| n.to_str())
    {
        name.clone_into(&mut state.archive_name);
    } else {
        state.archive_name = display_clean_path(&normalized);
    }
    // The system dialog only confirmed the path it returned, not one with a corrected extension.
    state.replace_confirmed = state
        .resolve_output_path()
        .ok()
        .filter(|resolved| resolved.file_name() == Path::new(&cleaned).file_name());
    state.error = None;
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let a_clean = display_clean_path(a);
    let b_clean = display_clean_path(b);
    let a_trim = a_clean.trim_end_matches(['\\', '/']);
    let b_trim = b_clean.trim_end_matches(['\\', '/']);
    #[cfg(windows)]
    {
        a_trim.eq_ignore_ascii_case(b_trim)
    }
    #[cfg(not(windows))]
    {
        a_trim == b_trim
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialogs::layout::DIALOG_MARGIN;

    fn new_state() -> AddDialogState {
        AddDialogState::new(
            vec![PathBuf::from("/tmp/work/sample.txt")],
            Path::new("/tmp/work"),
            &GuiSettings::default(),
        )
    }

    #[test]
    fn initial_state_uses_pure_filename_and_preserves_zip_codec_across_store() {
        let mut state = new_state();
        assert_eq!(state.base_dir, PathBuf::from("/tmp/work"));
        assert_eq!(state.archive_name, "sample.zip");
        assert!(state.needs_initial_focus);
        assert_eq!(state.format, ArchiveFormat::Zip);
        assert_eq!(state.preset, CompressionPreset::Normal);
        assert_eq!(state.zip_codec, ZipMode::Deflate);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Lzma2, 6)
        );

        state.set_preset(CompressionPreset::Store);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Store, SevenZMode::Lzma2, 0)
        );
        state.set_preset(CompressionPreset::Fast);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Lzma2, 1)
        );
        state.set_preset(CompressionPreset::Maximum);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Lzma2, 9)
        );

        state.set_zip_codec(ZipMode::Zstd);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Zstd, SevenZMode::Lzma2, 19)
        );
        state.set_preset(CompressionPreset::Store);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Store, SevenZMode::Lzma2, 0)
        );
        state.set_preset(CompressionPreset::Normal);
        assert_eq!(state.zip_codec, ZipMode::Zstd);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Zstd, SevenZMode::Lzma2, 3)
        );
        state.set_preset(CompressionPreset::Fast);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Zstd, SevenZMode::Lzma2, 1)
        );
    }

    #[test]
    fn seven_z_tar_zst_and_tar_presets_and_password_reset_work() {
        let mut state = new_state();

        state.set_format(ArchiveFormat::SevenZ);
        assert_eq!(state.archive_name, "sample.7z");
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Lzma2, 5)
        );
        state.set_preset(CompressionPreset::Store);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Store, 0)
        );
        state.set_preset(CompressionPreset::Fast);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Lzma2, 1)
        );
        state.set_preset(CompressionPreset::Maximum);
        assert_eq!(
            state.resolved_compression(),
            (ZipMode::Deflate, SevenZMode::Lzma2, 9)
        );

        state.password = Zeroizing::new("secret".to_owned());
        state.confirm_password = Zeroizing::new("secret".to_owned());

        state.set_format(ArchiveFormat::TarZst);
        assert_eq!(state.archive_name, "sample.tar.zst");
        assert_eq!(*state.password, "secret");
        assert_eq!(*state.confirm_password, "secret");
        assert_eq!(state.resolved_compression().2, 19);
        state.set_preset(CompressionPreset::Store);
        assert_eq!(state.preset, CompressionPreset::Maximum);
        state.set_preset(CompressionPreset::Normal);
        assert_eq!(state.resolved_compression().2, 3);
        state.set_preset(CompressionPreset::Fast);
        assert_eq!(state.resolved_compression().2, 1);

        state.set_format(ArchiveFormat::Tar);
        assert_eq!(state.archive_name, "sample.tar");
        assert_eq!(state.preset, CompressionPreset::Store);
        assert_eq!(state.resolved_compression().2, 0);
        state.set_preset(CompressionPreset::Maximum);
        assert_eq!(state.preset, CompressionPreset::Store);

        // The chosen level survives the formats that cannot honour it.
        state.set_format(ArchiveFormat::Zip);
        assert_eq!(state.preset, CompressionPreset::Fast);
        state.set_preset(CompressionPreset::Store);
        state.set_format(ArchiveFormat::TarZst);
        assert_eq!(state.preset, CompressionPreset::Normal);
        state.set_format(ArchiveFormat::Zip);
        assert_eq!(state.preset, CompressionPreset::Store);
    }

    #[test]
    fn to_job_spec_resolves_relative_absolute_and_browsed_paths() {
        let mut state = new_state();
        let spec = state.to_job_spec().expect("relative job spec");
        assert_eq!(
            spec.output_path,
            PathBuf::from("/tmp/work").join("sample.zip")
        );

        state.archive_name = "custom_no_ext".to_owned();
        let spec = state.to_job_spec().expect("missing extension normalized");
        assert_eq!(
            spec.output_path,
            PathBuf::from("/tmp/work").join("custom_no_ext.zip")
        );

        apply_browsed_path(&mut state, Path::new("/tmp/work/renamed.7z"));
        assert_eq!(state.archive_name, "renamed.zip");

        let other_abs = if cfg!(windows) {
            PathBuf::from(r"C:\other\out.tar")
        } else {
            PathBuf::from("/other/out.tar")
        };
        apply_browsed_path(&mut state, &other_abs);
        assert!(Path::new(&state.archive_name).is_absolute());
        assert_eq!(
            ArchiveFormat::from_path(Path::new(&state.archive_name)),
            Some(ArchiveFormat::Zip)
        );
        let spec = state.to_job_spec().expect("absolute job spec");
        assert_eq!(spec.output_path, PathBuf::from(&state.archive_name));
    }

    #[test]
    fn password_protected_tar_is_saved_with_the_age_suffix() {
        let mut state = new_state();
        state.set_format(ArchiveFormat::TarGz);
        state.password = Zeroizing::new("secret".to_owned());
        state.confirm_password = Zeroizing::new("secret".to_owned());
        let name = |state: &AddDialogState| {
            let path = state.resolve_output_path().unwrap();
            path.file_name().unwrap().to_string_lossy().into_owned()
        };

        assert_eq!(name(&state), "sample.tar.gz.age");
        state.archive_name = "sample.tar.gz.AGE".to_owned();
        assert_eq!(name(&state), "sample.tar.gz.AGE");
        state.set_format(ArchiveFormat::Tar);
        assert_eq!(state.archive_name, "sample.tar");
        assert_eq!(name(&state), "sample.tar.age");
        assert!(state.to_job_spec().unwrap().password.is_some());

        state.set_format(ArchiveFormat::SevenZ);
        assert_eq!(name(&state), "sample.7z");

        state.set_format(ArchiveFormat::Tar);
        state.password = Zeroizing::new(String::new());
        state.archive_name = "typed.tar.age".to_owned();
        assert_eq!(name(&state), "typed.tar");
    }

    /// Lays `Add` out at `window` wide and returns the content width and natural height.
    fn measure(state: &mut AddDialogState, window: f32) -> (f32, f32) {
        use crate::theme::LIGHT;
        use egui::{CentralPanel, Pos2, RawInput, Rect, vec2};

        let ctx = Context::default();
        LIGHT.apply_to_ctx(&ctx, false);
        let mut measured = (0.0, 0.0);
        for _ in 0..3 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 900.0))),
                ..RawInput::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                CentralPanel::default().show(ui, |ui| {
                    ui.allocate_ui(vec2(window, 800.0), |ui| {
                        ui.set_width(window);
                        let mut layout = DialogLayout::begin(ui, 800.0);
                        show_add_content(ui, &LIGHT, state, &mut layout);
                        measured = (ui.min_rect().width(), layout.natural_height());
                    });
                });
            });
            output.textures_delta.clear();
        }
        measured
    }

    #[test]
    fn content_fits_the_window_width_in_every_format() {
        // `fit_standalone_window` allows this much on 1366x768 at 125 %.
        const MAX_WINDOW_HEIGHT: f32 = 518.0;
        let cases = [
            (ArchiveFormat::Zip, ZipMode::Deflate, false),
            (ArchiveFormat::Zip, ZipMode::Deflate, true),
            (ArchiveFormat::Zip, ZipMode::Zstd, false),
            (ArchiveFormat::SevenZ, ZipMode::Deflate, false),
            (ArchiveFormat::TarZst, ZipMode::Deflate, false),
            (ArchiveFormat::Tar, ZipMode::Deflate, false),
            (ArchiveFormat::TarGz, ZipMode::Deflate, false),
            (ArchiveFormat::TarXz, ZipMode::Deflate, false),
            (ArchiveFormat::TarBz2, ZipMode::Deflate, false),
        ];
        // The second width is what is left over a 720 wide main window.
        for window in [WINDOW_WIDTH, 672.0] {
            for (format, codec, legacy) in cases {
                let mut state = new_state();
                state.set_format(format);
                state.set_zip_codec(codec);
                state.password = Zeroizing::new("secret".to_owned());
                state.confirm_password = Zeroizing::new("secret".to_owned());
                state.zip_legacy = legacy;
                state.comment = "line\n".repeat(20);
                state.error = Some("Passwords do not match.".to_owned());
                state.inputs = vec![PathBuf::from("a".repeat(200))];

                let (width, natural) = measure(&mut state, window);
                let case = format!("{format} {codec:?} legacy={legacy} at {window}");
                assert!(width <= window + 0.5, "{case}: width {width}");
                let height = natural + 2.0 * f32::from(DIALOG_MARGIN);
                assert!(height <= MAX_WINDOW_HEIGHT, "{case}: height {height}");
            }
        }
    }
}
