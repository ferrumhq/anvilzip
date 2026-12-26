use std::path::{Path, PathBuf};

use anvilzip_types::ArchiveFormat;
use egui::{
    Align, Button, Context, CornerRadius, Id, Key, Layout, Modal, RichText, Stroke, TextEdit, Ui,
};
use zeroize::Zeroizing;

use super::add_fields::{
    choice_button, render_format_options, render_more_options, render_password_section,
    suggest_output_path, swap_archive_extension,
};
use super::misc::{modal_footer_right, modal_frame};
use crate::icons::Icon;
use crate::pack::{MAX_7Z_SOLID_BLOCK_MIB, PackJobSpec, SevenZMode, ZipMode, default_pack_threads};
use crate::settings::GuiSettings;
use crate::theme::Theme;

#[allow(clippy::struct_excessive_bools)]
pub struct AddDialogState {
    pub inputs: Vec<PathBuf>,
    pub output_path: String,
    pub format: ArchiveFormat,
    pub zip_mode: ZipMode,
    pub seven_z_mode: SevenZMode,
    pub compression_level: i32,
    pub solid_block_mib: u64,
    pub password: Zeroizing<String>,
    pub confirm_password: Zeroizing<String>,
    pub reveal_password: bool,
    pub threads: usize,
    pub include_root: bool,
    pub test_after_creation: bool,
    pub delete_sources_after_creation: bool,
    pub error: Option<String>,
}

impl AddDialogState {
    #[must_use]
    pub fn new(inputs: Vec<PathBuf>, default_dir: &Path, settings: &GuiSettings) -> Self {
        let format = settings.default_archive_format.to_archive_format();
        let output = suggest_output_path(&inputs, default_dir, format);
        let compression_level = match format {
            ArchiveFormat::Zip => 6,
            ArchiveFormat::SevenZ => 5,
            ArchiveFormat::Tar => 0,
            _ => 3,
        };
        let threads = if settings.default_threads == 0 {
            default_pack_threads()
        } else {
            settings.default_threads
        };
        Self {
            inputs,
            output_path: output.display().to_string(),
            format,
            zip_mode: ZipMode::Deflate,
            seven_z_mode: SevenZMode::Lzma2,
            compression_level,
            solid_block_mib: 16,
            password: Zeroizing::new(String::new()),
            confirm_password: Zeroizing::new(String::new()),
            reveal_password: false,
            threads,
            include_root: true,
            test_after_creation: settings.default_test_after_pack,
            delete_sources_after_creation: false,
            error: None,
        }
    }

    fn set_format(&mut self, next: ArchiveFormat) {
        if self.format == next {
            return;
        }
        self.format = next;
        self.output_path = swap_archive_extension(&self.output_path, next);
        self.compression_level = match next {
            ArchiveFormat::Zip => match self.zip_mode {
                ZipMode::Deflate => 6,
                ZipMode::Store => 0,
                ZipMode::Zstd => 3,
            },
            ArchiveFormat::SevenZ => 5,
            ArchiveFormat::Tar => 0,
            _ => 3,
        };
        if next != ArchiveFormat::SevenZ {
            self.password = Zeroizing::new(String::new());
            self.confirm_password = Zeroizing::new(String::new());
        }
        self.error = None;
    }

    pub(super) fn set_zip_mode(&mut self, mode: ZipMode) {
        if self.zip_mode == mode {
            return;
        }
        self.zip_mode = mode;
        self.compression_level = match mode {
            ZipMode::Deflate => 6,
            ZipMode::Store => 0,
            ZipMode::Zstd => 3,
        };
        self.error = None;
    }

    fn to_job_spec(&self) -> Result<PackJobSpec, String> {
        if self.inputs.is_empty() {
            return Err("Select at least one file or folder to archive.".to_owned());
        }
        let trimmed = self.output_path.trim();
        if trimmed.is_empty() {
            return Err("Output archive path cannot be empty.".to_owned());
        }
        let mut output_path = PathBuf::from(trimmed);
        if ArchiveFormat::from_path(&output_path) != Some(self.format) {
            output_path = PathBuf::from(swap_archive_extension(trimmed, self.format));
        }

        let password = if self.format == ArchiveFormat::SevenZ && !self.password.is_empty() {
            if *self.password != *self.confirm_password {
                return Err("Passwords do not match.".to_owned());
            }
            Some(self.password.clone())
        } else {
            None
        };

        Ok(PackJobSpec {
            inputs: self.inputs.clone(),
            output_path,
            format: self.format,
            zip_mode: self.zip_mode,
            seven_z_mode: self.seven_z_mode,
            compression_level: self.compression_level,
            solid_block_mib: self.solid_block_mib.clamp(1, MAX_7Z_SOLID_BLOCK_MIB),
            password,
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
    let modal = Modal::new(Id::unique("add_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        action = render_add_body(ui, theme, state);
    });

    if resp.should_close() && action.is_none() {
        action = Some(AddDialogAction::Cancel);
    }
    action
}

fn render_add_body(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut AddDialogState,
) -> Option<AddDialogAction> {
    let mut action = None;
    ui.set_width(500.0);

    ui.horizontal(|ui| {
        ui.add(Icon::Add.image(20.0, theme.accent));
        ui.label(RichText::new("Add to archive").size(18.0).strong());
    });
    ui.add_space(4.0);
    render_inputs_header(ui, theme, state);
    ui.add_space(12.0);

    let submitted_enter = render_output_path(ui, theme, state);
    ui.add_space(12.0);

    ui.label(RichText::new("Archive format").color(theme.text_2));
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        for (fmt, label) in [
            (ArchiveFormat::Zip, ".zip"),
            (ArchiveFormat::SevenZ, ".7z"),
            (ArchiveFormat::TarZst, ".tar.zst"),
            (ArchiveFormat::Tar, ".tar"),
        ] {
            if choice_button(ui, theme, label, state.format == fmt) {
                state.set_format(fmt);
            }
        }
    });

    ui.add_space(12.0);
    render_format_options(ui, theme, state);
    ui.add_space(10.0);
    render_password_section(ui, theme, state);
    ui.add_space(8.0);
    render_more_options(ui, state);

    if let Some(err) = &state.error {
        ui.add_space(8.0);
        ui.label(RichText::new(err).color(theme.danger));
    }

    ui.add_space(14.0);
    modal_footer_right(ui, |ui| {
        let can_create = !state.inputs.is_empty() && !state.output_path.trim().is_empty();
        let create_btn = Button::new(RichText::new("Create").color(theme.on_accent))
            .fill(if can_create {
                theme.accent
            } else {
                theme.control
            })
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(4));
        if (ui.add_enabled(can_create, create_btn).clicked() || submitted_enter) && can_create {
            match state.to_job_spec() {
                Ok(spec) => action = Some(AddDialogAction::Start(Box::new(spec))),
                Err(msg) => state.error = Some(msg),
            }
        }
        if ui.button("Cancel").clicked() {
            action = Some(AddDialogAction::Cancel);
        }
    });
    action
}

fn render_inputs_header(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) {
    let summary = match state.inputs.as_slice() {
        [] => "No files selected".to_owned(),
        [single] => single.file_name().map_or_else(
            || single.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        ),
        many => format!("{} items selected", many.len()),
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new(summary).color(theme.text_2));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.small_button("Choose files...").clicked() {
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
                    state.output_path = suggest_output_path(&state.inputs, &base_dir, state.format)
                        .display()
                        .to_string();
                    state.error = None;
                }
            }
        });
    });
}

fn render_output_path(ui: &mut Ui, theme: &Theme, state: &mut AddDialogState) -> bool {
    ui.label(RichText::new("Archive path").color(theme.text_2));
    ui.add_space(4.0);
    let mut submitted_enter = false;
    ui.horizontal(|ui| {
        let edit = ui.add(
            TextEdit::singleline(&mut state.output_path)
                .desired_width(396.0)
                .hint_text("Output archive file"),
        );
        if edit.changed() {
            state.error = None;
        }
        if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submitted_enter = true;
        }
        if ui.button("Browse...").clicked() {
            let current = PathBuf::from(state.output_path.trim());
            let mut picker = rfd::FileDialog::new().set_title("Save archive as");
            if let Some(parent) = current.parent()
                && parent.is_dir()
            {
                picker = picker.set_directory(parent);
            }
            if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
                picker = picker.set_file_name(name);
            }
            if let Some(path) = picker.save_file() {
                state.output_path =
                    swap_archive_extension(&path.display().to_string(), state.format);
                state.error = None;
            }
        }
    });
    submitted_enter
}
