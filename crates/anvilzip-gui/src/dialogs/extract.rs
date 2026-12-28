use std::path::{Path, PathBuf};

use anvilzip_guard::{ConflictPolicy, ExtractionPolicy};
use anvilzip_types::{ArchiveFormat, SafeRelativePath};
use egui::{Context, Key, Label, RichText, TextEdit, Ui};
use tracing::warn;
use zeroize::Zeroizing;

use super::add_fields::field_label;
use super::layout::{DialogLayout, FooterNote, dialog_title, show_modal};
use crate::fs_model::{archive_stem, display_clean_path};
use crate::icons::Icon;
use crate::jobs::ExtractJobSpec;
use crate::settings::GuiSettings;
use crate::theme::{Theme, size};
use crate::ui::controls::{
    disclosure, menu_row, menu_separator, path_row, primary_button, secondary_button, segmented,
    text_field, toggle,
};

pub struct ExtractSecurityOptions {
    pub strict_quotas: bool,
    pub propagate_motw: bool,
    pub allow_degraded_sandbox: bool,
}

impl Default for ExtractSecurityOptions {
    fn default() -> Self {
        Self {
            strict_quotas: false,
            propagate_motw: true,
            allow_degraded_sandbox: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownArchiveRoot {
    Unknown,
    FlatOrMultiRoot,
    SingleDir(String),
}

#[allow(clippy::struct_excessive_bools)]
pub struct ExtractDialogState {
    pub archive_path: PathBuf,
    pub format: Option<ArchiveFormat>,
    pub entries: Vec<SafeRelativePath>,
    pub expected_bytes: Option<u64>,
    pub password: Option<Zeroizing<String>>,
    pub known_single_root: KnownArchiveRoot,
    pub history: Vec<String>,
    quick_places: Vec<(&'static str, PathBuf)>,
    pub destination: String,
    pub create_archive_subdir: bool,
    pub conflict_policy: ConflictPolicy,
    pub open_destination: bool,
    delete_archive: bool,
    pub more_open: bool,
    pub security: ExtractSecurityOptions,
    pub error: Option<String>,
}

impl ExtractDialogState {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        archive_path: PathBuf,
        format: Option<ArchiveFormat>,
        entries: Vec<SafeRelativePath>,
        expected_bytes: Option<u64>,
        password: Option<Zeroizing<String>>,
        known_single_root: KnownArchiveRoot,
        history: &[String],
        settings: &GuiSettings,
    ) -> Self {
        let parent = archive_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let create_archive_subdir = entries.is_empty();
        let mut quick_places: Vec<(&'static str, PathBuf)> = Vec::new();
        for (label, maybe_dir) in [
            ("Archive folder", Some(parent.clone())),
            ("Desktop", dirs::desktop_dir()),
            ("Downloads", dirs::download_dir()),
        ] {
            if let Some(dir) = maybe_dir.filter(|p| p.is_dir())
                && !quick_places.iter().any(|(_, known)| *known == dir)
            {
                quick_places.push((label, dir));
            }
        }

        let offered_dir = match &settings.default_extract_dir {
            Some(dir) if dir.is_dir() => dir.clone(),
            Some(dir) => {
                warn!(path = %dir.display(), "default extraction folder is missing; ignoring it");
                parent
            }
            None => parent,
        };

        Self {
            archive_path,
            format,
            entries,
            expected_bytes,
            password,
            known_single_root,
            history: history.to_vec(),
            quick_places,
            destination: display_clean_path(&offered_dir),
            create_archive_subdir,
            conflict_policy: settings.default_conflict_policy.to_guard_policy(),
            open_destination: settings.open_destination_after_extract,
            delete_archive: settings.delete_archive_after_extract,
            more_open: false,
            security: ExtractSecurityOptions {
                strict_quotas: settings.strict_extract_quotas,
                propagate_motw: settings.propagate_motw,
                allow_degraded_sandbox: settings.allow_degraded_sandbox,
            },
            error: None,
        }
    }

    fn parent_dir(&self) -> PathBuf {
        self.archive_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    }

    #[must_use]
    pub fn base_destination_path(&self) -> Option<PathBuf> {
        let trimmed = self.destination.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    }

    #[must_use]
    pub fn effective_destination_preview(&self) -> (PathBuf, Option<String>) {
        let base = self
            .base_destination_path()
            .unwrap_or_else(|| self.parent_dir());
        if self.create_archive_subdir && self.entries.is_empty() {
            match &self.known_single_root {
                KnownArchiveRoot::SingleDir(_) => {
                    (base, Some("archive already has one root folder".to_owned()))
                }
                KnownArchiveRoot::FlatOrMultiRoot => {
                    (base.join(archive_stem(&self.archive_path)), None)
                }
                KnownArchiveRoot::Unknown => {
                    let stem = archive_stem(&self.archive_path);
                    let sep = std::path::MAIN_SEPARATOR;
                    let note =
                        format!("\"{stem}{sep}\" is added if the archive has several root items");
                    (base, Some(note))
                }
            }
        } else {
            (base, None)
        }
    }

    fn to_job_spec(&self) -> Result<ExtractJobSpec, String> {
        let Some(base_dir) = self.base_destination_path() else {
            return Err("Destination folder cannot be empty.".to_owned());
        };
        let mut policy = if self.security.strict_quotas {
            ExtractionPolicy::strict()
        } else {
            ExtractionPolicy::default()
        };
        policy.conflict_policy = self.conflict_policy;
        policy.propagate_motw = self.security.propagate_motw;

        let (destination, smart_subdir) = if self.create_archive_subdir && self.entries.is_empty() {
            match &self.known_single_root {
                KnownArchiveRoot::SingleDir(_) => (base_dir, false),
                KnownArchiveRoot::FlatOrMultiRoot => {
                    (base_dir.join(archive_stem(&self.archive_path)), false)
                }
                KnownArchiveRoot::Unknown => (base_dir, true),
            }
        } else {
            (base_dir, false)
        };

        Ok(ExtractJobSpec {
            archive_path: self.archive_path.clone(),
            format: self.format,
            destination,
            smart_subdir,
            entries: self.entries.clone(),
            expected_bytes: self.expected_bytes,
            policy,
            allow_degraded_sandbox: self.security.allow_degraded_sandbox,
            password: self.password.clone(),
            open_destination: self.open_destination,
            delete_archive: self.delete_archive,
        })
    }
}

pub enum ExtractDialogAction {
    Start(Box<ExtractJobSpec>),
    Cancel,
}

pub fn show_extract_dialog(
    ctx: &Context,
    theme: &Theme,
    state: &mut ExtractDialogState,
) -> Option<ExtractDialogAction> {
    let mut action = None;
    let close = show_modal(ctx, theme, "extract_dialog", 500.0, |ui, layout| {
        action = show_extract_content(ui, theme, state, layout);
    });

    if close && action.is_none() {
        action = Some(ExtractDialogAction::Cancel);
    }
    action
}

pub fn show_extract_content(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut ExtractDialogState,
    layout: &mut DialogLayout,
) -> Option<ExtractDialogAction> {
    let mut action = None;
    dialog_title(
        ui,
        |ui| {
            ui.add(Icon::Extract.image(20.0, theme.accent));
        },
        "Extract",
        |_| {},
    );

    let name = state.archive_path.file_name().map_or_else(
        || state.archive_path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let scope = if state.entries.is_empty() {
        "All files".to_owned()
    } else if state.entries.len() == 1 {
        format!("1 selected item ({})", state.entries[0])
    } else {
        format!("{} selected items", state.entries.len())
    };
    let subject = RichText::new(format!("{name}  •  {scope}")).color(theme.text_2);
    ui.add(Label::new(subject).truncate());
    ui.add_space(6.0);

    let submitted_enter = layout.body(ui, |ui| {
        let submitted = render_destination_picker(ui, theme, state);
        render_subfolder_choice(ui, theme, state);

        field_label(ui, theme, "If a file already exists");
        conflict_selector(ui, theme, &mut state.conflict_policy);
        ui.add_space(6.0);
        toggle(
            ui,
            theme,
            &mut state.open_destination,
            "Open destination when done",
        );
        render_more_options(ui, theme, state);
        submitted
    });

    let can_extract = state.base_destination_path().is_some();
    let error = state.error.clone();
    let note = match &error {
        _ if !can_extract => FooterNote::Reason("Choose a destination folder."),
        Some(err) => FooterNote::Error(err),
        None => FooterNote::None,
    };
    layout.buttons(ui, theme, note, |ui| {
        if secondary_button(ui, theme, "Cancel", None).clicked() {
            action = Some(ExtractDialogAction::Cancel);
        }
        let extract = primary_button(ui, theme, "Extract", can_extract);
        if (extract.clicked() || submitted_enter) && can_extract {
            match state.to_job_spec() {
                Ok(spec) => action = Some(ExtractDialogAction::Start(Box::new(spec))),
                Err(msg) => state.error = Some(msg),
            }
        }
    });
    action
}

fn render_destination_picker(ui: &mut Ui, theme: &Theme, state: &mut ExtractDialogState) -> bool {
    /// Room kept beside the field for `Browse...` and `Recent`.
    const BUTTONS_WIDTH: f32 = 186.0;

    field_label(ui, theme, "Destination folder");
    let mut submitted_enter = false;
    let input_w = (ui.available_width() - BUTTONS_WIDTH).max(160.0);

    ui.horizontal(|ui| {
        let field = TextEdit::singleline(&mut state.destination)
            .desired_width(input_w)
            .hint_text("Choose output folder");
        let edit = text_field(ui, theme, field).response;
        if edit.changed() {
            state.error = None;
        }
        if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submitted_enter = true;
        }
        if secondary_button(ui, theme, "Browse...", None).clicked() {
            browse_destination(state);
        }
        render_recent_menu(ui, theme, state);
    });
    submitted_enter
}

fn browse_destination(state: &mut ExtractDialogState) {
    let mut picker = rfd::FileDialog::new().set_title("Extract destination");
    let cur = PathBuf::from(state.destination.trim());
    if cur.is_dir() {
        picker = picker.set_directory(&cur);
    } else {
        let parent = state.parent_dir();
        if parent.is_dir() {
            picker = picker.set_directory(&parent);
        }
    }
    if let Some(dir) = picker.pick_folder() {
        state.destination = display_clean_path(&dir);
        state.error = None;
    }
}

fn render_recent_menu(ui: &mut Ui, theme: &Theme, state: &mut ExtractDialogState) {
    let recent = secondary_button(ui, theme, "Recent", Some(Icon::ChevronDown));
    egui::Popup::menu(&recent)
        .gap(f32::from(size::MENU_PAD))
        .show(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let mut picked = None;
            for (label, dir) in &state.quick_places {
                if menu_row(ui, theme, None, label, "", true) {
                    picked = Some(display_clean_path(dir));
                    ui.close();
                }
            }
            if !state.history.is_empty() {
                menu_separator(ui);
                for entry in &state.history {
                    if path_row(ui, theme, entry) {
                        picked = Some(entry.clone());
                        ui.close();
                    }
                }
            }
            if let Some(path) = picked {
                state.destination = path;
                state.error = None;
            }
        });
}

/// The smart subfolder switch and the single line saying where the files will land.
fn render_subfolder_choice(ui: &mut Ui, theme: &Theme, state: &mut ExtractDialogState) {
    let stem = archive_stem(&state.archive_path);
    let sep = std::path::MAIN_SEPARATOR;
    let label = format!("Create a subfolder \"{stem}{sep}\"");
    let subfolder = ui.add_enabled_ui(state.entries.is_empty(), |ui| {
        toggle(ui, theme, &mut state.create_archive_subdir, &label)
    });
    subfolder
        .inner
        .on_disabled_hover_text("Smart subfolder applies when extracting the full archive");

    let (path, note) = state.effective_destination_preview();
    let mut line = format!("Output: {}", display_clean_path(&path));
    if let Some(note) = note {
        line = format!("{line}  •  {note}");
    }
    let line = RichText::new(line).size(12.0).color(theme.text_2);
    ui.add(Label::new(line).truncate());
}

fn render_more_options(ui: &mut Ui, theme: &Theme, state: &mut ExtractDialogState) {
    ui.add_space(6.0);
    disclosure(ui, theme, &mut state.more_open, "More options");
    if !state.more_open {
        return;
    }
    let security = &mut state.security;
    toggle(ui, theme, &mut security.strict_quotas, "Strict quotas")
        .on_hover_text("128 MiB/file, 512 MiB total, 10,000 entries, 50x ratio");
    toggle(
        ui,
        theme,
        &mut security.propagate_motw,
        "Propagate Mark-of-the-Web",
    );
    toggle(
        ui,
        theme,
        &mut security.allow_degraded_sandbox,
        "Allow degraded OS sandbox",
    );
    if security.allow_degraded_sandbox {
        let text = "Warning: enables fallback when full OS sandboxing cannot initialize.";
        ui.add(Label::new(RichText::new(text).size(12.0).color(theme.danger)).wrap());
    }
}

fn conflict_selector(ui: &mut Ui, theme: &Theme, policy: &mut ConflictPolicy) {
    let choices = [
        (ConflictPolicy::Ask, "Ask"),
        (ConflictPolicy::Skip, "Skip existing"),
        (ConflictPolicy::Overwrite, "Overwrite"),
    ];
    if let Some(picked) = segmented(ui, theme, *policy, &choices) {
        *policy = picked;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dialog(
        entries: Vec<SafeRelativePath>,
        known_single_root: KnownArchiveRoot,
    ) -> ExtractDialogState {
        ExtractDialogState::new(
            PathBuf::from("/tmp/bundle.tar.zst"),
            Some(ArchiveFormat::TarZst),
            entries,
            None,
            None,
            known_single_root,
            &["/prev/out".to_owned()],
            &GuiSettings::default(),
        )
    }

    #[test]
    fn default_folder_is_offered_only_while_it_exists() {
        let dir = tempfile::tempdir().expect("temp dir");
        let open = |folder: PathBuf| {
            ExtractDialogState::new(
                PathBuf::from("/tmp/bundle.tar.zst"),
                Some(ArchiveFormat::TarZst),
                Vec::new(),
                None,
                None,
                KnownArchiveRoot::Unknown,
                &[],
                &GuiSettings {
                    default_extract_dir: Some(folder),
                    ..GuiSettings::default()
                },
            )
        };
        assert_eq!(
            open(dir.path().to_path_buf()).destination,
            display_clean_path(dir.path())
        );
        assert_eq!(
            open(dir.path().join("gone")).destination,
            display_clean_path(Path::new("/tmp"))
        );
    }

    #[test]
    fn smart_subdir_preview_and_job_spec_cover_all_root_states() {
        let with_single_root =
            make_dialog(Vec::new(), KnownArchiveRoot::SingleDir("bundle".to_owned()));
        let (preview, note) = with_single_root.effective_destination_preview();
        assert_eq!(preview, PathBuf::from("/tmp"));
        assert_eq!(note.as_deref(), Some("archive already has one root folder"));
        let spec = with_single_root.to_job_spec().expect("job spec");
        assert_eq!(spec.destination, PathBuf::from("/tmp"));
        assert!(!spec.smart_subdir);

        let with_flat_root = make_dialog(Vec::new(), KnownArchiveRoot::FlatOrMultiRoot);
        let (preview, note) = with_flat_root.effective_destination_preview();
        assert_eq!(preview, PathBuf::from("/tmp").join("bundle"));
        assert!(note.is_none());
        let spec = with_flat_root.to_job_spec().expect("job spec");
        assert_eq!(spec.destination, PathBuf::from("/tmp").join("bundle"));
        assert!(!spec.smart_subdir);

        let unknown_root = make_dialog(Vec::new(), KnownArchiveRoot::Unknown);
        let (preview, note) = unknown_root.effective_destination_preview();
        assert_eq!(preview, PathBuf::from("/tmp"));
        let sep = std::path::MAIN_SEPARATOR;
        let expected = format!("\"bundle{sep}\" is added if the archive has several root items");
        assert_eq!(note, Some(expected));
        let spec = unknown_root.to_job_spec().expect("job spec");
        assert_eq!(spec.destination, PathBuf::from("/tmp"));
        assert!(spec.smart_subdir);

        let mut flat_mode = make_dialog(Vec::new(), KnownArchiveRoot::Unknown);
        flat_mode.create_archive_subdir = false;
        let spec = flat_mode.to_job_spec().expect("job spec");
        assert_eq!(spec.destination, PathBuf::from("/tmp"));
        assert!(!spec.smart_subdir);

        let partial = make_dialog(
            vec![SafeRelativePath::parse("a.txt").expect("valid entry")],
            KnownArchiveRoot::FlatOrMultiRoot,
        );
        assert!(!partial.create_archive_subdir);
        let spec = partial.to_job_spec().expect("job spec");
        assert_eq!(spec.destination, PathBuf::from("/tmp"));
        assert!(!spec.smart_subdir);
    }
}
