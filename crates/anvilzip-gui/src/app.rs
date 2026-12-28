use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use anvilzip_sandbox::{SecureTempDir, SystemVolume, list_system_volumes, spawn_stale_temp_sweep};
use anvilzip_types::ArchiveFormat;
use egui::Context;
use zeroize::Zeroizing;

use self::ops::{BatchJobKind, BatchJobQueue, ExtractTarget};
use self::worker::{ArchiveListCache, PendingList, PendingPasswordTarget};
use crate::dialogs::extract::KnownArchiveRoot;
use crate::dialogs::{
    AddDialogState, DeleteConfirmState, ExtractDialogState, InfoDialogState, NewFolderDialogState,
    PasswordDialogState, SettingsDialogState, ViewerState,
};
use crate::file_ops;
use crate::folder_size::{
    FolderSizeCache, FolderSizeEngine, FolderSizeHandle, FolderSizePoll, FolderSizeStats,
};
use crate::fs_model::{
    ArchiveTree, BrowserRow, Location, ResolvedAddress, RowKind, SortKey, SortSpec,
    build_computer_rows, detect_openable_archive, display_clean_path, filter_local_rows,
    read_local_dir_with_hidden, resolve_address_input, sort_rows, strip_verbatim_prefix,
};
use crate::jobs::{ActiveJob, ExtractJobSpec, JobSpec, TestJobSpec, Toast};
use crate::launch::GuiLaunchAction;
use crate::pack::{PackJobSpec, SevenZMode, ZipMode, default_pack_threads};
use crate::settings::GuiSettings;
use crate::system_icons::SystemIconCache;
use crate::theme::{SystemThemeObserver, Theme};
use crate::ui::table::InlineRenameState;
use crate::ui::table_dnd::TableDragState;
use crate::ui::table_marquee::TableMarqueeState;

struct OpenArchive {
    archive_path: PathBuf,
    format: ArchiveFormat,
    tree: Arc<ArchiveTree>,
    password: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StandalonePhase {
    Add,
    Extract,
    Progress,
    Password,
    Error,
}

impl StandalonePhase {
    pub(super) const fn inner_size(self) -> [f32; 2] {
        match self {
            Self::Add => [600.0, 440.0],
            Self::Extract => [560.0, 420.0],
            Self::Progress => [480.0, 220.0],
            Self::Password => [420.0, 225.0],
            Self::Error => [460.0, 210.0],
        }
    }
}

const fn initial_standalone_phase(launch: &GuiLaunchAction) -> Option<StandalonePhase> {
    match launch {
        GuiLaunchAction::AddInputs(_) => Some(StandalonePhase::Add),
        GuiLaunchAction::ExtractTo(_) => Some(StandalonePhase::Extract),
        GuiLaunchAction::ExtractHere(_)
        | GuiLaunchAction::ExtractToSubdir(_)
        | GuiLaunchAction::QuickZip(_)
        | GuiLaunchAction::TestArchives(_) => Some(StandalonePhase::Progress),
        GuiLaunchAction::Default
        | GuiLaunchAction::SetupIntegration
        | GuiLaunchAction::OpenPaths(_) => None,
    }
}

pub struct AnvilZipApp {
    standalone_shell: bool,
    standalone_phase: Option<StandalonePhase>,
    settings: GuiSettings,
    theme_observer: SystemThemeObserver,
    last_theme: Option<(Theme, bool)>,
    system_icons: SystemIconCache,
    location: Location,
    history: Vec<Location>,
    history_index: usize,
    local_rows: Vec<BrowserRow>,
    system_volumes: Vec<SystemVolume>,
    folder_size_engine: FolderSizeEngine,
    folder_size_cache: FolderSizeCache,
    folder_size_jobs: HashMap<PathBuf, FolderSizeHandle>,
    open_archive: Option<OpenArchive>,
    archive_list_cache: ArchiveListCache,
    visible_rows: Vec<BrowserRow>,
    selected: HashSet<String>,
    anchor: Option<String>,
    cursor: Option<String>,
    inline_rename: Option<InlineRenameState>,
    table_marquee: TableMarqueeState,
    table_drag: TableDragState,
    sort: SortSpec,
    search_query: String,
    focus_search: bool,
    path_input: String,
    editing_path: bool,
    path_error: Option<String>,
    pending_list: Option<PendingList>,
    pending_password: Option<PendingPasswordTarget>,
    password_dialog: Option<PasswordDialogState>,
    add_dialog: Option<AddDialogState>,
    extract_dialog: Option<ExtractDialogState>,
    new_folder_dialog: Option<NewFolderDialogState>,
    delete_confirm: Option<DeleteConfirmState>,
    viewer: Option<ViewerState>,
    info_dialog: Option<InfoDialogState>,
    active_job: Option<ActiveJob>,
    batch_queue: Option<BatchJobQueue>,
    clipboard_staging: Option<SecureTempDir>,
    /// Extracted drag-out files: a receiver may open a dropped path long after the drag ended.
    drag_staging: Vec<SecureTempDir>,
    toast: Option<Toast>,
    settings_dialog: SettingsDialogState,
    banner_error: Option<String>,
    last_window_title: String,
}

impl AnvilZipApp {
    #[must_use]
    pub fn new(cc: &eframe::CreationContext<'_>, launch: GuiLaunchAction) -> Self {
        crate::fs_model::init_local_utc_offset();
        spawn_stale_temp_sweep();
        egui_extras::install_image_loaders(&cc.egui_ctx);
        crate::fonts::install_system_fonts(&cc.egui_ctx);
        let settings = GuiSettings::load();
        let theme_observer = SystemThemeObserver::new(cc.egui_ctx.clone());
        let system_icons = SystemIconCache::new(&cc.egui_ctx);
        let fallback_dir = dirs::home_dir()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let standalone_shell = launch.is_standalone_shell();
        let initial_title = launch.initial_window_title().to_owned();
        let initial_phase = initial_standalone_phase(&launch);

        let mut app = Self {
            standalone_shell,
            standalone_phase: initial_phase,
            settings,
            theme_observer,
            last_theme: None,
            system_icons,
            location: Location::LocalDir(fallback_dir.clone()),
            history: vec![Location::LocalDir(fallback_dir.clone())],
            history_index: 0,
            local_rows: Vec::new(),
            system_volumes: if standalone_shell {
                Vec::new()
            } else {
                list_system_volumes()
            },
            folder_size_engine: FolderSizeEngine::new(cc.egui_ctx.clone()),
            folder_size_cache: FolderSizeCache::default(),
            folder_size_jobs: HashMap::new(),
            open_archive: None,
            archive_list_cache: ArchiveListCache::default(),
            visible_rows: Vec::new(),
            selected: HashSet::new(),
            anchor: None,
            cursor: None,
            inline_rename: None,
            table_marquee: TableMarqueeState::default(),
            table_drag: TableDragState::default(),
            sort: SortSpec::default(),
            search_query: String::new(),
            focus_search: false,
            path_input: display_clean_path(&fallback_dir),
            editing_path: false,
            path_error: None,
            pending_list: None,
            pending_password: None,
            password_dialog: None,
            add_dialog: None,
            extract_dialog: None,
            new_folder_dialog: None,
            delete_confirm: None,
            viewer: None,
            info_dialog: None,
            active_job: None,
            batch_queue: None,
            clipboard_staging: None,
            drag_staging: Vec::new(),
            toast: None,
            settings_dialog: SettingsDialogState::default(),
            banner_error: None,
            last_window_title: initial_title,
        };

        app.resolve_theme(&cc.egui_ctx);
        app.apply_launch_action(launch, &fallback_dir, &cc.egui_ctx);
        app.sync_window_title(&cc.egui_ctx);
        app
    }

    fn apply_launch_action(&mut self, action: GuiLaunchAction, fallback_dir: &Path, ctx: &Context) {
        match action {
            GuiLaunchAction::Default => self.load_local_dir(fallback_dir, None, ctx),
            GuiLaunchAction::SetupIntegration => {
                self.load_local_dir(fallback_dir, None, ctx);
                self.settings_dialog.open_integration_setup();
            }
            GuiLaunchAction::OpenPaths(targets) => {
                self.open_initial_paths(targets, fallback_dir, ctx);
            }
            GuiLaunchAction::ExtractHere(archives) => {
                self.launch_batch_extract_action(archives, false, fallback_dir, ctx);
            }
            GuiLaunchAction::ExtractToSubdir(archives) => {
                self.launch_batch_extract_action(archives, true, fallback_dir, ctx);
            }
            GuiLaunchAction::ExtractTo(archive) => {
                self.launch_extract_dialog_action(&archive, fallback_dir, ctx);
            }
            GuiLaunchAction::AddInputs(paths) => {
                self.launch_add_action(paths, fallback_dir, ctx);
            }
            GuiLaunchAction::QuickZip(paths) => {
                self.launch_quick_zip_action(paths, fallback_dir, ctx);
            }
            GuiLaunchAction::TestArchives(archives) => {
                self.launch_test_archives_action(archives, fallback_dir, ctx);
            }
        }
    }

    fn set_initial_local_dir(&mut self, dir: &Path, ctx: &Context) {
        let dir_buf = dir.to_path_buf();
        self.history = vec![Location::LocalDir(dir_buf.clone())];
        self.history_index = 0;
        self.location = Location::LocalDir(dir_buf);
        if !self.standalone_shell {
            self.load_local_dir(dir, None, ctx);
        }
    }

    fn launch_extract_dialog_action(&mut self, archive: &Path, fallback_dir: &Path, ctx: &Context) {
        if !archive.is_file() {
            let dir = archive
                .parent()
                .filter(|p| p.is_dir())
                .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
            self.set_initial_local_dir(&dir, ctx);
            self.banner_error = Some(format!(
                "Could not extract `{}`: file does not exist.",
                archive.display()
            ));
            return;
        }

        let archive_path = strip_verbatim_prefix(
            std::fs::canonicalize(archive).unwrap_or_else(|_| archive.to_path_buf()),
        );
        let parent_dir = archive_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
        self.set_initial_local_dir(&parent_dir, ctx);

        let target = ExtractTarget {
            archive_path,
            format: None,
            entries: Vec::new(),
            expected_bytes: None,
            password: None,
            known_single_root: KnownArchiveRoot::Unknown,
        };
        self.open_extract_dialog_for(target);
    }

    fn launch_batch_extract_action(
        &mut self,
        archives: Vec<PathBuf>,
        smart_subdir: bool,
        fallback_dir: &Path,
        ctx: &Context,
    ) {
        let (canonical, fallback_hint, missing) = partition_existing_paths(archives, true);
        let Some(first) = canonical.first() else {
            let dir = fallback_hint
                .and_then(|p| p.parent().filter(|d| d.is_dir()).map(Path::to_path_buf))
                .unwrap_or_else(|| fallback_dir.to_path_buf());
            self.set_initial_local_dir(&dir, ctx);
            self.banner_error =
                Some("Could not extract: none of the specified archive files exist.".to_owned());
            return;
        };

        let parent_dir = first
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
        self.set_initial_local_dir(&parent_dir, ctx);

        let single = canonical.len() == 1;
        let open_destination = single && self.settings.open_destination_after_extract;
        let policy = self.extraction_policy_from_settings();
        let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;
        let specs: Vec<JobSpec> = canonical
            .into_iter()
            .map(|archive_path| {
                let destination = archive_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
                JobSpec::Extract(ExtractJobSpec {
                    archive_path,
                    format: None,
                    destination,
                    smart_subdir,
                    entries: Vec::new(),
                    expected_bytes: None,
                    policy: policy.clone(),
                    allow_degraded_sandbox,
                    password: None,
                    open_destination,
                })
            })
            .collect();

        self.start_batch_jobs(BatchJobKind::Extract, specs, Some(parent_dir), ctx);
        if missing > 0 {
            self.banner_error = Some(format!("Skipped {missing} missing or non-file path(s)."));
        }
    }

    fn launch_test_archives_action(
        &mut self,
        archives: Vec<PathBuf>,
        fallback_dir: &Path,
        ctx: &Context,
    ) {
        let (canonical, fallback_hint, missing) = partition_existing_paths(archives, true);
        let Some(first) = canonical.first() else {
            let dir = fallback_hint
                .and_then(|p| p.parent().filter(|d| d.is_dir()).map(Path::to_path_buf))
                .unwrap_or_else(|| fallback_dir.to_path_buf());
            self.set_initial_local_dir(&dir, ctx);
            self.banner_error =
                Some("Could not test: none of the specified archive files exist.".to_owned());
            return;
        };

        let parent_dir = first
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
        self.set_initial_local_dir(&parent_dir, ctx);

        let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;
        let specs: Vec<JobSpec> = canonical
            .into_iter()
            .map(|archive_path| {
                JobSpec::Test(TestJobSpec {
                    archive_path,
                    format: None,
                    expected_bytes: None,
                    password: None,
                    allow_degraded_sandbox,
                })
            })
            .collect();

        self.start_batch_jobs(BatchJobKind::Test, specs, None, ctx);
        if missing > 0 {
            self.banner_error = Some(format!("Skipped {missing} missing or non-file path(s)."));
        }
    }

    fn launch_quick_zip_action(&mut self, paths: Vec<PathBuf>, fallback_dir: &Path, ctx: &Context) {
        let (canonical_paths, fallback_hint, missing) = partition_existing_paths(paths, false);
        if canonical_paths.is_empty() {
            let dir = fallback_hint
                .and_then(|p| p.parent().filter(|d| d.is_dir()).map(Path::to_path_buf))
                .unwrap_or_else(|| fallback_dir.to_path_buf());
            self.set_initial_local_dir(&dir, ctx);
            self.banner_error =
                Some("Could not create archive: none of the specified paths exist.".to_owned());
            return;
        }

        let (parent_dir, output_path, include_root) =
            match file_ops::suggest_quick_zip_destination(&canonical_paths) {
                Ok(dest) => dest,
                Err(err) => {
                    let dir = canonical_paths[0]
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
                    self.set_initial_local_dir(&dir, ctx);
                    self.banner_error = Some(err);
                    return;
                }
            };

        self.set_initial_local_dir(&parent_dir, ctx);
        let threads = if self.settings.default_threads == 0 {
            default_pack_threads()
        } else {
            self.settings.default_threads
        };
        let spec = PackJobSpec {
            inputs: canonical_paths,
            output_path,
            format: ArchiveFormat::Zip,
            zip_mode: ZipMode::Deflate,
            seven_z_mode: SevenZMode::Lzma2,
            compression_level: 6,
            solid_block_mib: 16,
            password: None,
            threads,
            include_root,
            test_after_creation: false,
            delete_sources_after_creation: false,
        };
        self.start_job(JobSpec::Pack(Box::new(spec)), ctx);
        if missing > 0 {
            self.banner_error = Some(format!("Skipped {missing} missing path(s)."));
        }
    }

    fn launch_add_action(&mut self, paths: Vec<PathBuf>, fallback_dir: &Path, ctx: &Context) {
        let canonical_paths: Vec<PathBuf> = paths
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| strip_verbatim_prefix(std::fs::canonicalize(&p).unwrap_or(p)))
            .collect();
        let Some(first) = canonical_paths.first() else {
            self.set_initial_local_dir(fallback_dir, ctx);
            self.banner_error = Some(
                "Could not open Create Archive dialog: none of the specified paths exist."
                    .to_owned(),
            );
            return;
        };
        let parent_dir = first
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
        self.set_initial_local_dir(&parent_dir, ctx);
        self.open_add_dialog_with_inputs(canonical_paths);
    }

    fn open_initial_paths(&mut self, targets: Vec<PathBuf>, fallback_dir: &Path, ctx: &Context) {
        let first_requested = targets.first().cloned();
        let existing: Vec<PathBuf> = targets
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| strip_verbatim_prefix(std::fs::canonicalize(&p).unwrap_or(p)))
            .collect();

        if existing.is_empty() {
            let dir = first_requested
                .as_deref()
                .and_then(|p| p.parent().filter(|d| d.is_dir()).map(Path::to_path_buf))
                .unwrap_or_else(|| fallback_dir.to_path_buf());
            self.set_initial_local_dir(&dir, ctx);
            self.banner_error = Some(match first_requested {
                Some(path) => format!("Could not open `{}`: path does not exist.", path.display()),
                None => "Could not open: none of the specified paths exist.".to_owned(),
            });
            return;
        }

        if existing.len() == 1 {
            let target = &existing[0];
            if target.is_dir() {
                self.set_initial_local_dir(target, ctx);
                return;
            }
            if target.is_file() {
                let parent = target
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
                self.set_initial_local_dir(&parent, ctx);
                let file_name = target.file_name().map(|n| n.to_string_lossy().into_owned());
                self.select_by_name_or_path(file_name.as_deref());
                if should_probe_initial_file_as_archive(target) {
                    self.start_archive_list_with_fallback(
                        target.clone(),
                        None::<ArchiveFormat>,
                        Vec::new(),
                        None,
                        true,
                        true,
                        ctx,
                    );
                }
                return;
            }
        }

        let parent_dir = existing[0]
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| fallback_dir.to_path_buf(), Path::to_path_buf);
        self.set_initial_local_dir(&parent_dir, ctx);
        self.select_local_paths(&existing);
    }

    pub(super) fn sync_window_title(&mut self, ctx: &Context) {
        let title = if self.standalone_shell {
            self.standalone_window_title()
        } else {
            window_title_for_location(&self.location)
        };
        if self.last_window_title != title {
            self.last_window_title.clone_from(&title);
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title));
        }
    }

    fn standalone_window_title(&self) -> String {
        if self.add_dialog.is_some() {
            "Add to archive \u{2014} AnvilZip".to_owned()
        } else if self.extract_dialog.is_some() {
            "Extract \u{2014} AnvilZip".to_owned()
        } else if self.password_dialog.is_some() {
            "Enter password \u{2014} AnvilZip".to_owned()
        } else if let Some(job) = &self.active_job {
            format!("{} \u{2014} AnvilZip", job.title)
        } else if self.banner_error.is_some() {
            "Operation failed \u{2014} AnvilZip".to_owned()
        } else {
            "AnvilZip".to_owned()
        }
    }

    fn resolve_theme(&mut self, ctx: &Context) -> (Theme, bool) {
        let mut sys = self.theme_observer.current();
        if sys.color_scheme.is_none() {
            sys.color_scheme = ctx.system_theme().map(|t| t == egui::Theme::Dark);
        }
        let resolved = Theme::resolve(
            self.settings.theme_mode,
            self.settings.use_system_accent,
            sys,
        );
        if self.last_theme != Some(resolved) {
            resolved.0.apply_to_ctx(ctx, resolved.1);
            self.last_theme = Some(resolved);
        }
        resolved
    }

    pub(super) fn load_computer_root(&mut self, select_child: Option<&str>, _ctx: &Context) {
        self.system_volumes = list_system_volumes();
        self.cancel_pending_list();
        self.cancel_folder_size_jobs();
        self.inline_rename = None;
        self.table_marquee.reset();
        self.table_drag.reset();
        // Leaving any open archive drops and zeroizes its session password immediately.
        self.open_archive = None;
        self.search_query.clear();
        self.path_error = None;
        self.editing_path = false;
        self.location = Location::Computer;
        self.path_input = self.location.display_path();
        self.banner_error = None;
        self.local_rows = build_computer_rows(&self.system_volumes);
        if matches!(self.sort.key, SortKey::Packed) {
            self.sort.key = SortKey::Name;
        }
        self.rebuild_visible_rows();
        self.select_by_name_or_path(select_child);
    }

    pub(super) fn load_local_dir(
        &mut self,
        dir: &Path,
        select_child_name: Option<&str>,
        ctx: &Context,
    ) {
        self.cancel_pending_list();
        self.cancel_folder_size_jobs();
        self.inline_rename = None;
        self.table_marquee.reset();
        self.table_drag.reset();
        // Leaving any open archive drops and zeroizes its session password immediately.
        self.open_archive = None;
        self.search_query.clear();
        self.path_error = None;
        self.editing_path = false;
        self.location = Location::LocalDir(dir.to_path_buf());
        self.path_input = self.location.display_path();

        match read_local_dir_with_hidden(dir, self.settings.show_hidden_files) {
            Ok(mut rows) => {
                for row in &mut rows {
                    if matches!(row.kind, RowKind::Folder)
                        && let Some(path) = row.local_path.as_deref()
                        && let Some(stats) = self
                            .folder_size_cache
                            .get_fresh(path, row.modified_unix_secs)
                    {
                        row.set_size(stats.bytes);
                    }
                }
                self.local_rows = rows;
                self.banner_error = None;
            }
            Err(err) => {
                self.local_rows.clear();
                self.banner_error = Some(format!("Cannot open `{}`: {err}", dir.display()));
            }
        }
        if matches!(self.sort.key, SortKey::Packed) {
            self.sort.key = SortKey::Name;
        }
        self.rebuild_visible_rows();
        self.select_by_name_or_path(select_child_name);
        if self.settings.auto_folder_sizes {
            self.enqueue_all_local_folder_sizes(ctx);
        }
    }

    fn navigate_to(
        &mut self,
        target: Location,
        select_child_name: Option<&str>,
        record_history: bool,
        ctx: &Context,
    ) {
        match target {
            Location::Computer => {
                if record_history && self.location != Location::Computer {
                    self.push_history(Location::Computer);
                }
                self.load_computer_root(select_child_name, ctx);
            }
            Location::LocalDir(dir) => {
                if record_history && self.location != Location::LocalDir(dir.clone()) {
                    self.push_history(Location::LocalDir(dir.clone()));
                }
                self.load_local_dir(&dir, select_child_name, ctx);
            }
            Location::Archive {
                archive_path,
                format,
                inner_dir,
            } => {
                let already_open = self
                    .open_archive
                    .as_ref()
                    .is_some_and(|oa| oa.archive_path == archive_path && oa.format == format);
                if already_open {
                    let next_loc = Location::Archive {
                        archive_path,
                        format,
                        inner_dir,
                    };
                    if record_history && self.location != next_loc {
                        self.push_history(next_loc.clone());
                    }
                    self.location = next_loc;
                    self.path_input = self.location.display_path();
                    self.editing_path = false;
                    self.path_error = None;
                    self.search_query.clear();
                    self.table_marquee.reset();
                    self.table_drag.reset();
                    self.rebuild_visible_rows();
                    self.select_by_name_or_path(select_child_name);
                } else {
                    self.start_archive_list(
                        archive_path,
                        Some(format),
                        inner_dir,
                        None,
                        record_history,
                        ctx,
                    );
                }
            }
        }
    }

    fn push_history(&mut self, next: Location) {
        self.history.truncate(self.history_index + 1);
        self.history.push(next);
        self.history_index = self.history.len() - 1;
    }

    fn rebuild_visible_rows(&mut self) {
        let query = self.search_query.trim();
        let mut rows = match &self.location {
            Location::Computer | Location::LocalDir(_) => {
                filter_local_rows(&self.local_rows, query)
            }
            Location::Archive { inner_dir, .. } => {
                if let Some(archive) = &self.open_archive {
                    if query.is_empty() {
                        archive.tree.rows_in_dir(inner_dir)
                    } else {
                        archive.tree.search(query)
                    }
                } else {
                    Vec::new()
                }
            }
        };
        sort_rows(&mut rows, self.sort);
        let valid_keys: HashSet<&str> = rows.iter().map(|r| r.key.as_str()).collect();
        self.selected.retain(|k| valid_keys.contains(k.as_str()));
        self.visible_rows = rows;
    }

    fn select_by_name_or_path(&mut self, target_name: Option<&str>) {
        self.clear_selection();
        let Some(target) = target_name.filter(|n| !n.is_empty()) else {
            return;
        };
        if let Some(row) = self.visible_rows.iter().find(|r| {
            r.name == target
                || r.name.eq_ignore_ascii_case(target)
                || r.local_path.as_deref().is_some_and(|path| {
                    let clean = display_clean_path(path);
                    clean == target || clean.eq_ignore_ascii_case(target)
                })
        }) {
            self.selected.insert(row.key.clone());
            self.anchor = Some(row.key.clone());
            self.cursor = Some(row.key.clone());
        }
    }

    fn select_local_paths(&mut self, targets: &[PathBuf]) {
        self.clear_selection();
        let target_clean: Vec<String> = targets.iter().map(|p| display_clean_path(p)).collect();
        let mut first_key: Option<String> = None;
        for row in &self.visible_rows {
            let Some(row_path) = row.local_path.as_deref() else {
                continue;
            };
            let row_clean = display_clean_path(row_path);
            let matched = target_clean.iter().any(|t| {
                if cfg!(windows) {
                    t.eq_ignore_ascii_case(&row_clean)
                } else {
                    t == &row_clean
                }
            });
            if matched {
                if first_key.is_none() {
                    first_key = Some(row.key.clone());
                }
                self.selected.insert(row.key.clone());
            }
        }
        if let Some(key) = first_key {
            self.anchor = Some(key.clone());
            self.cursor = Some(key);
        }
    }

    fn clear_selection(&mut self) {
        self.selected.clear();
        self.anchor = None;
        self.cursor = None;
    }

    pub(super) fn cancel_folder_size_jobs(&mut self) {
        self.folder_size_engine.cancel_epoch();
        self.folder_size_jobs.clear();
    }

    pub(super) fn enqueue_all_local_folder_sizes(&mut self, _ctx: &Context) {
        if !matches!(self.location, Location::LocalDir(_)) {
            return;
        }
        // Push in reverse visual order so LIFO auto_stack scans top rows first.
        let paths: Vec<PathBuf> = self
            .visible_rows
            .iter()
            .rev()
            .filter(|row| matches!(row.kind, RowKind::Folder) && !row.size_known)
            .filter_map(|row| row.local_path.clone())
            .collect();
        for path in paths {
            if !self.folder_size_jobs.contains_key(&path) {
                let handle = self.folder_size_engine.enqueue_auto(path.clone());
                self.folder_size_jobs.insert(path, handle);
            }
        }
    }

    pub(super) fn request_folder_size(&mut self, path: PathBuf, _ctx: &Context) {
        if !matches!(self.location, Location::LocalDir(_)) {
            return;
        }
        if self
            .local_rows
            .iter()
            .any(|r| r.local_path.as_deref() == Some(path.as_path()) && r.size_known)
        {
            return;
        }
        if let Some(existing) = self.folder_size_jobs.get(&path) {
            if existing.is_priority() {
                return;
            }
            existing.cancel();
        }
        let handle = self.folder_size_engine.enqueue_priority(path.clone());
        self.folder_size_jobs.insert(path, handle);
    }

    pub(super) fn request_selected_folder_sizes(&mut self, ctx: &Context) {
        if !matches!(self.location, Location::LocalDir(_)) {
            return;
        }
        let paths: Vec<PathBuf> = self
            .visible_rows
            .iter()
            .filter(|r| self.selected.contains(&r.key) && matches!(r.kind, RowKind::Folder))
            .filter_map(|r| r.local_path.clone())
            .collect();
        for path in paths {
            self.request_folder_size(path, ctx);
        }
    }

    pub(super) fn apply_folder_size_stats(&mut self, path: &Path, stats: FolderSizeStats) {
        let mut row_modified = None;
        let mut updated_local = false;
        for row in &mut self.local_rows {
            if row.local_path.as_deref() == Some(path) {
                row.set_size(stats.bytes);
                row_modified = row.modified_unix_secs;
                updated_local = true;
            }
        }
        let modified = if updated_local {
            row_modified
        } else {
            dir_modified_unix_secs(path)
        };
        self.folder_size_cache
            .insert(path.to_path_buf(), stats, modified);

        let mut updated_visible = false;
        for row in &mut self.visible_rows {
            if row.local_path.as_deref() == Some(path) {
                row.set_size(stats.bytes);
                updated_visible = true;
            }
        }
        if (updated_local || updated_visible) && self.sort.key == SortKey::Size {
            sort_rows(&mut self.visible_rows, self.sort);
        }
    }

    pub(super) fn poll_folder_size_jobs(&mut self, _ctx: &Context) {
        let completed = self.folder_size_engine.poll_completed();
        for (path, stats) in completed {
            self.folder_size_jobs.remove(&path);
            self.apply_folder_size_stats(&path, stats);
        }
        if !self.folder_size_jobs.is_empty() {
            self.folder_size_jobs
                .retain(|_, handle| !matches!(handle.poll(), FolderSizePoll::Cancelled));
        }
    }
}

fn partition_existing_paths(
    paths: Vec<PathBuf>,
    files_only: bool,
) -> (Vec<PathBuf>, Option<PathBuf>, usize) {
    let fallback_hint = paths.first().cloned();
    let mut existing = Vec::with_capacity(paths.len());
    let mut missing = 0usize;
    for path in paths {
        let ok = if files_only {
            path.is_file()
        } else {
            path.exists()
        };
        if ok {
            let canon = strip_verbatim_prefix(std::fs::canonicalize(&path).unwrap_or(path));
            existing.push(canon);
        } else {
            missing += 1;
        }
    }
    (existing, fallback_hint, missing)
}

fn dir_modified_unix_secs(path: &Path) -> Option<i64> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to read folder mtime for size cache");
            return None;
        }
    };
    let modified = match meta.modified() {
        Ok(modified) => modified,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to query folder mtime");
            return None;
        }
    };
    match modified.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_secs()).ok(),
        Err(err) => i64::try_from(err.duration().as_secs()).ok().map(|s| -s),
    }
}

const NON_ARCHIVE_FILENAMES: &[&str] = &["desktop.ini", "thumbs.db"];

const NON_ARCHIVE_EXTENSIONS: &[&str] = &[
    "txt", "md", "ini", "cfg", "conf", "log", "json", "toml", "yaml", "yml", "xml", "csv", "html",
    "htm", "css", "js", "ts", "rs", "py", "c", "h", "cpp", "png", "jpg", "jpeg", "gif", "bmp",
    "webp", "ico", "svg", "mp3", "wav", "flac", "ogg", "mp4", "mkv", "avi", "mov", "pdf", "lnk",
    "url", "bat", "cmd", "ps1", "sh", "sys", "reg", "rtf",
];

fn should_probe_initial_file_as_archive(path: &Path) -> bool {
    if detect_openable_archive(path).is_some() {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && NON_ARCHIVE_FILENAMES
            .iter()
            .any(|skip| name.eq_ignore_ascii_case(skip))
    {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("dll") {
            return true;
        }
        if NON_ARCHIVE_EXTENSIONS
            .iter()
            .any(|skip| ext.eq_ignore_ascii_case(skip))
        {
            return false;
        }
    }
    true
}

fn window_title_for_location(location: &Location) -> String {
    match location {
        Location::Computer => format!("{} \u{2014} AnvilZip", Location::computer_label()),
        Location::LocalDir(dir) => {
            let label = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| display_clean_path(dir));
            format!("{label} \u{2014} AnvilZip")
        }
        Location::Archive { archive_path, .. } => {
            let label = archive_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| display_clean_path(archive_path));
            format!("{label} \u{2014} AnvilZip")
        }
    }
}

mod drag;
mod file_actions;
mod inspect;
mod modals;
mod ops;
mod shortcuts;
mod view;
mod worker;

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use anvilzip_types::ArchiveFormat;

    use super::{
        StandalonePhase, initial_standalone_phase, should_probe_initial_file_as_archive,
        window_title_for_location,
    };
    use crate::fs_model::Location;
    use crate::launch::GuiLaunchAction;

    #[test]
    fn standalone_phase_sizes_and_initial_mapping_match_spec() {
        assert_eq!(StandalonePhase::Add.inner_size(), [600.0, 440.0]);
        assert_eq!(StandalonePhase::Extract.inner_size(), [560.0, 420.0]);
        assert_eq!(StandalonePhase::Progress.inner_size(), [480.0, 220.0]);
        assert_eq!(StandalonePhase::Password.inner_size(), [420.0, 225.0]);
        assert_eq!(StandalonePhase::Error.inner_size(), [460.0, 210.0]);

        assert_eq!(initial_standalone_phase(&GuiLaunchAction::Default), None);
        assert_eq!(
            initial_standalone_phase(&GuiLaunchAction::AddInputs(vec![PathBuf::from("a.txt")])),
            Some(StandalonePhase::Add)
        );
        assert_eq!(
            initial_standalone_phase(&GuiLaunchAction::ExtractTo(PathBuf::from("a.zip"))),
            Some(StandalonePhase::Extract)
        );
        assert_eq!(
            initial_standalone_phase(&GuiLaunchAction::QuickZip(vec![PathBuf::from("a.txt")])),
            Some(StandalonePhase::Progress)
        );
    }

    #[test]
    fn initial_file_probe_skips_plain_and_system_files_but_keeps_containers() {
        assert!(should_probe_initial_file_as_archive(Path::new(
            "bundle.zip"
        )));
        assert!(should_probe_initial_file_as_archive(Path::new("setup.exe")));
        assert!(should_probe_initial_file_as_archive(Path::new(
            "library.dll"
        )));
        assert!(should_probe_initial_file_as_archive(Path::new(
            "extensionless_payload"
        )));
        assert!(should_probe_initial_file_as_archive(Path::new("data.bin")));

        assert!(!should_probe_initial_file_as_archive(Path::new(
            "desktop.ini"
        )));
        assert!(!should_probe_initial_file_as_archive(Path::new(
            "Desktop.INI"
        )));
        assert!(!should_probe_initial_file_as_archive(Path::new(
            "photo.png"
        )));
        assert!(!should_probe_initial_file_as_archive(Path::new(
            "notes.txt"
        )));
    }

    #[test]
    fn window_title_formats_computer_local_dir_and_archive() {
        assert_eq!(
            window_title_for_location(&Location::Computer),
            format!("{} \u{2014} AnvilZip", Location::computer_label())
        );
        assert_eq!(
            window_title_for_location(&Location::LocalDir(PathBuf::from("/home/alice/Pictures"))),
            "Pictures \u{2014} AnvilZip"
        );
        #[cfg(windows)]
        assert_eq!(
            window_title_for_location(&Location::LocalDir(PathBuf::from(r"C:\"))),
            "C:\\ \u{2014} AnvilZip"
        );
        assert_eq!(
            window_title_for_location(&Location::Archive {
                archive_path: PathBuf::from("/tmp/release.tar.zst"),
                format: ArchiveFormat::TarZst,
                inner_dir: vec!["src".to_owned()],
            }),
            "release.tar.zst \u{2014} AnvilZip"
        );
    }
}
