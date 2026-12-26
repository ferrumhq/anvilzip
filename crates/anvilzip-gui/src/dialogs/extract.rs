use std::path::{Path, PathBuf};

use anvilzip_guard::{ConflictPolicy, ExtractionPolicy};
use anvilzip_types::{ArchiveFormat, SafeRelativePath};
use egui::{
    Button, CollapsingHeader, Context, CornerRadius, Id, Key, Modal, RichText, Stroke, TextEdit, Ui,
};
use zeroize::Zeroizing;

use super::misc::{modal_footer_right, modal_frame};

use crate::fs_model::{archive_stem, display_clean_path};
use crate::icons::Icon;
use crate::jobs::ExtractJobSpec;
use crate::settings::GuiSettings;
use crate::theme::Theme;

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
        let mut quick_places = Vec::new();
        for (label, maybe_dir) in [
            ("Desktop", dirs::desktop_dir()),
            ("Downloads", dirs::download_dir()),
        ] {
            if let Some(dir) = maybe_dir.filter(|p| p.is_dir())
                && dir != parent
            {
                quick_places.push((label, dir));
            }
        }

        Self {
            archive_path,
            format,
            entries,
            expected_bytes,
            password,
            known_single_root,
            history: history.to_vec(),
            quick_places,
            destination: display_clean_path(&parent),
            create_archive_subdir,
            conflict_policy: settings.default_conflict_policy.to_guard_policy(),
            open_destination: settings.open_destination_after_extract,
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
                KnownArchiveRoot::SingleDir(root) => (
                    base,
                    Some(format!(
                        "Archive already contains a single root folder \"{root}/\""
                    )),
                ),
                KnownArchiveRoot::FlatOrMultiRoot => {
                    (base.join(archive_stem(&self.archive_path)), None)
                }
                KnownArchiveRoot::Unknown => (
                    base.join(archive_stem(&self.archive_path)),
                    Some(
                        "Checked automatically in sandbox to avoid duplicate root folders"
                            .to_owned(),
                    ),
                ),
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
    let modal = Modal::new(Id::unique("extract_dialog"))
        .backdrop_color(theme.scrim)
        .frame(modal_frame(theme));

    let resp = modal.show(ctx, |ui| {
        action = render_extract_body(ui, theme, state);
    });

    if resp.should_close() && action.is_none() {
        action = Some(ExtractDialogAction::Cancel);
    }
    action
}

fn render_extract_body(
    ui: &mut Ui,
    theme: &Theme,
    state: &mut ExtractDialogState,
) -> Option<ExtractDialogAction> {
    let mut action = None;
    ui.set_width(500.0);
    ui.horizontal(|ui| {
        ui.add(Icon::Extract.image(20.0, theme.accent));
        ui.label(RichText::new("Extract").size(18.0).strong());
    });
    ui.add_space(4.0);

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
    ui.label(RichText::new(format!("{name}  •  {scope}")).color(theme.text_2));
    ui.add_space(12.0);

    let submitted_enter = render_destination_picker(ui, theme, state);

    ui.add_space(12.0);
    ui.label(RichText::new("If a file already exists").color(theme.text_2));
    ui.add_space(4.0);
    conflict_selector(ui, theme, &mut state.conflict_policy);

    ui.add_space(10.0);
    ui.checkbox(&mut state.open_destination, "Open destination when done");

    ui.add_space(8.0);
    CollapsingHeader::new("More options")
        .default_open(false)
        .show(ui, |ui| {
            ui.checkbox(
                &mut state.security.strict_quotas,
                "Strict quotas (128 MiB/file, 512 MiB total, 10,000 entries, 50x ratio)",
            );
            ui.checkbox(
                &mut state.security.propagate_motw,
                "Propagate Mark-of-the-Web (Zone.Identifier)",
            );
            ui.checkbox(
                &mut state.security.allow_degraded_sandbox,
                "Allow degraded OS sandbox if strict isolation is unavailable",
            );
            if state.security.allow_degraded_sandbox {
                ui.label(
                    RichText::new(
                        "Warning: enables fallback when full OS sandboxing cannot initialize.",
                    )
                    .size(12.0)
                    .color(theme.danger),
                );
            }
        });

    if let Some(err) = &state.error {
        ui.add_space(8.0);
        ui.label(RichText::new(err).color(theme.danger));
    }

    ui.add_space(14.0);
    modal_footer_right(ui, |ui| {
        let extract_btn = Button::new(RichText::new("Extract").color(theme.on_accent))
            .fill(theme.accent)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(4));
        if ui.add(extract_btn).clicked() || submitted_enter {
            match state.to_job_spec() {
                Ok(spec) => action = Some(ExtractDialogAction::Start(Box::new(spec))),
                Err(msg) => state.error = Some(msg),
            }
        }
        if ui.button("Cancel").clicked() {
            action = Some(ExtractDialogAction::Cancel);
        }
    });
    action
}

fn render_destination_picker(ui: &mut Ui, theme: &Theme, state: &mut ExtractDialogState) -> bool {
    ui.label(RichText::new("Destination folder").color(theme.text_2));
    ui.add_space(4.0);
    let mut submitted_enter = false;
    let has_history = !state.history.is_empty();
    let input_w = if has_history { 318.0 } else { 396.0 };

    ui.horizontal(|ui| {
        let edit = ui.add(
            TextEdit::singleline(&mut state.destination)
                .desired_width(input_w)
                .hint_text("Choose output folder"),
        );
        if edit.changed() {
            state.error = None;
        }
        if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submitted_enter = true;
        }
        if ui.button("Browse...").clicked() {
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
        if has_history {
            let recent_resp = ui.button("Recent ▾");
            egui::Popup::from_toggle_button_response(&recent_resp).show(|ui| {
                ui.set_max_width(420.0);
                let mut picked = None;
                for entry in &state.history {
                    if ui.button(entry).clicked() {
                        picked = Some(entry.clone());
                        ui.close();
                    }
                }
                if let Some(path) = picked {
                    state.destination = path;
                    state.error = None;
                }
            });
        }
    });

    ui.add_space(6.0);
    render_destination_quick_rows(ui, theme, state);
    submitted_enter
}

fn render_destination_quick_rows(ui: &mut Ui, theme: &Theme, state: &mut ExtractDialogState) {
    let full_archive = state.entries.is_empty();
    let stem = archive_stem(&state.archive_path);
    let sep = std::path::MAIN_SEPARATOR;
    let subdir_label = format!("Extract to \"{stem}{sep}\" (smart — avoids duplicate root folder)");
    let checkbox = ui.add_enabled(
        full_archive,
        egui::Checkbox::new(&mut state.create_archive_subdir, subdir_label),
    );
    if !full_archive {
        checkbox.on_disabled_hover_text("Smart subfolder applies when extracting the full archive");
    }

    let (preview_path, preview_note) = state.effective_destination_preview();
    ui.add_space(3.0);
    ui.label(
        RichText::new(format!("Output: {}", display_clean_path(&preview_path)))
            .size(12.0)
            .color(theme.text_2),
    );
    if let Some(note) = preview_note {
        ui.label(RichText::new(note).size(12.0).color(theme.text_2));
    }

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Mode:").size(12.0).color(theme.text_2));
        if mode_chip(
            ui,
            theme,
            "Smart subfolder",
            full_archive && state.create_archive_subdir,
            full_archive,
        ) {
            state.create_archive_subdir = true;
            state.error = None;
        }
        if mode_chip(
            ui,
            theme,
            "Extract here (flat)",
            !full_archive || !state.create_archive_subdir,
            full_archive,
        ) {
            state.create_archive_subdir = false;
            state.error = None;
        }
    });

    ui.add_space(6.0);
    let parent_dir = state.parent_dir();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Quick places:")
                .size(12.0)
                .color(theme.text_2),
        );
        if quick_chip(ui, theme, "Archive folder", &state.destination, &parent_dir) {
            state.destination = display_clean_path(&parent_dir);
            state.error = None;
        }
        for (label, dir) in &state.quick_places {
            if quick_chip(ui, theme, label, &state.destination, dir) {
                state.destination = display_clean_path(dir);
                state.error = None;
            }
        }
    });
}

fn mode_chip(ui: &mut Ui, theme: &Theme, label: &str, active: bool, enabled: bool) -> bool {
    let fill = if active {
        theme.selected
    } else {
        theme.control
    };
    let stroke = if active {
        Stroke::new(1.0, theme.accent)
    } else {
        Stroke::new(1.0, theme.line)
    };
    let text_color = if enabled { theme.text } else { theme.text_off };
    let btn = Button::new(RichText::new(label).size(12.0).color(text_color))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(4));
    ui.add_enabled(enabled, btn).clicked()
}

fn quick_chip(ui: &mut Ui, theme: &Theme, label: &str, current_dest: &str, target: &Path) -> bool {
    let active = Path::new(current_dest.trim()) == target;
    let fill = if active {
        theme.selected
    } else {
        theme.control
    };
    let stroke = if active {
        Stroke::new(1.0, theme.accent)
    } else {
        Stroke::new(1.0, theme.line)
    };
    let btn = Button::new(RichText::new(label).size(12.0).color(theme.text))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(4));
    ui.add(btn).clicked()
}

fn conflict_selector(ui: &mut Ui, theme: &Theme, policy: &mut ConflictPolicy) {
    ui.horizontal(|ui| {
        for (value, label) in [
            (ConflictPolicy::Fail, "Fail"),
            (ConflictPolicy::Skip, "Skip existing"),
            (ConflictPolicy::Overwrite, "Overwrite"),
        ] {
            let selected = *policy == value;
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
            if ui.add(btn).clicked() {
                *policy = value;
            }
        }
    });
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
    fn smart_subdir_preview_and_job_spec_cover_all_root_states() {
        let with_single_root =
            make_dialog(Vec::new(), KnownArchiveRoot::SingleDir("bundle".to_owned()));
        let (preview, note) = with_single_root.effective_destination_preview();
        assert_eq!(preview, PathBuf::from("/tmp"));
        assert!(note.as_deref().is_some_and(|n| n.contains("bundle/")));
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
        assert_eq!(preview, PathBuf::from("/tmp").join("bundle"));
        assert!(note.is_some());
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
