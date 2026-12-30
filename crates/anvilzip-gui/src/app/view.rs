use std::collections::HashSet;
use std::path::PathBuf;

use anvilzip_types::ArchiveFormat;
use egui::{Color32, Context, Frame, Margin, RichText, Stroke};

use super::{AnvilZipApp, Location, ResolvedAddress, RowKind, SortKey, resolve_address_input};
use crate::icons::Icon;
use crate::theme::{Theme, size};
use crate::ui::NavCaps;
use crate::ui::address::{AddressAction, AddressState, show_address_bar};
use crate::ui::status::{StatusAction, StatusView, show_status_bar};
use crate::ui::table::{RowContextCommand, TableAction, TableFlags, TableView, show_file_table};
use crate::ui::toolbar::{
    AccentCommand, CommandCaps, ToolbarAction, ToolbarState, show_command_bar,
};

impl AnvilZipApp {
    fn nav_caps(&self) -> NavCaps {
        NavCaps {
            can_back: self.history_index > 0,
            can_forward: self.history_index + 1 < self.history.len(),
            can_up: self.location.parent().is_some(),
        }
    }

    pub(super) fn go_back(&mut self, ctx: &Context) {
        if self.history_index > 0 {
            self.history_index -= 1;
            let target = self.history[self.history_index].clone();
            self.navigate_to(target, None, false, ctx);
        }
    }

    pub(super) fn go_forward(&mut self, ctx: &Context) {
        if self.history_index + 1 < self.history.len() {
            self.history_index += 1;
            let target = self.history[self.history_index].clone();
            self.navigate_to(target, None, false, ctx);
        }
    }

    pub(super) fn go_up(&mut self, ctx: &Context) {
        if let Some((parent, exited_name)) = self.location.parent() {
            self.navigate_to(parent, Some(&exited_name), true, ctx);
        }
    }

    pub(super) fn selected_single_archive(
        &self,
    ) -> Option<(PathBuf, anvilzip_types::ArchiveFormat)> {
        if !matches!(self.location, Location::LocalDir(_)) || self.selected.len() != 1 {
            return None;
        }
        let key = self.selected.iter().next()?;
        let row = self.visible_rows.iter().find(|r| &r.key == key)?;
        if let RowKind::Archive(format) = row.kind {
            row.local_path.clone().map(|p| (p, format))
        } else {
            None
        }
    }

    pub(super) fn selected_single_local_file(&self) -> Option<PathBuf> {
        if !matches!(self.location, Location::LocalDir(_)) || self.selected.len() != 1 {
            return None;
        }
        let key = self.selected.iter().next()?;
        let row = self.visible_rows.iter().find(|r| &r.key == key)?;
        if matches!(row.kind, RowKind::File | RowKind::Archive(_)) {
            row.local_path.clone()
        } else {
            None
        }
    }

    pub(super) fn open_selected_as_archive(&mut self, ctx: &Context) {
        if !matches!(self.location, Location::LocalDir(_)) {
            return;
        }
        let path = self
            .active_row_index()
            .and_then(|idx| self.visible_rows.get(idx))
            .filter(|row| matches!(row.kind, RowKind::File | RowKind::Archive(_)))
            .and_then(|row| row.local_path.clone())
            .or_else(|| self.selected_single_local_file());
        if let Some(path) = path {
            self.start_archive_list(path, None::<ArchiveFormat>, Vec::new(), None, true, ctx);
        }
    }

    pub(super) fn open_archive_picker(&mut self, ctx: &Context) {
        let mut dialog = rfd::FileDialog::new().set_title("Open Archive or Container");
        #[cfg(feature = "rar")]
        let exts: &[&str] = &[
            "zip", "zipx", "7z", "cb7", "tar", "zst", "tzst", "gz", "tgz", "taz", "xz", "txz",
            "bz2", "tbz2", "tbz", "tz2", "rar", "cbr", "r00", "exe", "dll", "jar", "war", "ear",
            "apk", "aab", "ipa", "whl", "nupkg", "vsix", "xpi", "crx", "docx", "xlsx", "pptx",
            "odt", "ods", "odp", "epub", "cbz", "love", "pk3", "pk4", "cab", "iso", "age",
        ];
        #[cfg(not(feature = "rar"))]
        let exts: &[&str] = &[
            "zip", "zipx", "7z", "cb7", "tar", "zst", "tzst", "gz", "tgz", "taz", "xz", "txz",
            "bz2", "tbz2", "tbz", "tz2", "exe", "dll", "jar", "war", "ear", "apk", "aab", "ipa",
            "whl", "nupkg", "vsix", "xpi", "crx", "docx", "xlsx", "pptx", "odt", "ods", "odp",
            "epub", "cbz", "love", "pk3", "pk4", "cab", "iso", "age",
        ];
        dialog = dialog
            .add_filter("Archives & Executables", exts)
            .add_filter("All files (*.*)", &["*"]);
        if let Location::LocalDir(dir) = &self.location {
            dialog = dialog.set_directory(dir);
        }
        if let Some(path) = dialog.pick_file() {
            self.start_archive_list(path, None::<ArchiveFormat>, Vec::new(), None, true, ctx);
        }
    }

    pub(super) fn activate_row(&mut self, idx: usize, ctx: &Context) {
        let Some(row) = self.visible_rows.get(idx).cloned() else {
            return;
        };
        match row.kind {
            RowKind::Folder => self.activate_folder_row(row, ctx),
            RowKind::Archive(_) => {
                if let Some(path) = row.local_path {
                    self.start_archive_list(
                        path,
                        None::<ArchiveFormat>,
                        Vec::new(),
                        None,
                        true,
                        ctx,
                    );
                }
            }
            RowKind::File => {
                self.open_file_row(&row, ctx);
            }
            RowKind::Link => {}
        }
    }

    fn activate_folder_row(&mut self, row: crate::fs_model::BrowserRow, ctx: &Context) {
        match &self.location {
            Location::Computer | Location::LocalDir(_) => {
                if let Some(path) = row.local_path {
                    self.navigate_to(Location::LocalDir(path), None, true, ctx);
                }
            }
            Location::Archive {
                archive_path,
                format,
                inner_dir,
            } => {
                let next_inner = if let Some(entry_path) = row.archive_entry_path {
                    entry_path.split('/').map(str::to_owned).collect()
                } else {
                    let mut v = inner_dir.clone();
                    v.push(row.name);
                    v
                };
                let target = Location::Archive {
                    archive_path: archive_path.clone(),
                    format: *format,
                    inner_dir: next_inner,
                };
                self.navigate_to(target, None, true, ctx);
            }
        }
    }
}

impl AnvilZipApp {
    fn handle_toolbar_action(&mut self, action: ToolbarAction, ctx: &Context) {
        match action {
            ToolbarAction::AddArchive => self.open_add_dialog(ctx),
            ToolbarAction::OpenArchive => {
                if let Some((path, _)) = self.selected_single_archive() {
                    self.start_archive_list(
                        path,
                        None::<ArchiveFormat>,
                        Vec::new(),
                        None,
                        true,
                        ctx,
                    );
                } else {
                    self.open_archive_picker(ctx);
                }
            }
            ToolbarAction::ExtractDialog => self.open_extract_dialog(ctx),
            ToolbarAction::ExtractHere => self.start_extract_here(ctx),
            ToolbarAction::ExtractToSubdir => self.start_extract_to_subdir(ctx),
            ToolbarAction::TestArchive => self.start_test_archive(ctx),
            ToolbarAction::DeleteSelected => self.request_delete_selected(false, ctx),
            ToolbarAction::ViewFile => self.start_view_selected(ctx),
            ToolbarAction::OpenInfo => self.open_info_dialog(ctx),
            ToolbarAction::FocusFind => self.focus_search = true,
            ToolbarAction::OpenSettings => self.settings_dialog.open = true,
        }
    }

    fn set_drag_selection(&mut self, keys: HashSet<String>, cursor: Option<String>) {
        self.selected = keys;
        self.anchor.clone_from(&cursor);
        self.cursor = cursor;
    }

    fn handle_table_action(&mut self, action: TableAction, accent: Color32, ctx: &Context) {
        match action {
            TableAction::ClickRow { key, ctrl, shift } => {
                self.handle_click_row(key, ctrl, shift);
            }
            TableAction::ClickUpRow | TableAction::ClearSelection => self.clear_selection(),
            TableAction::MarqueeSelect { keys, cursor }
            | TableAction::DragSelect { keys, cursor } => {
                self.set_drag_selection(keys, cursor);
            }
            TableAction::InternalDrop { keys, target, copy } => {
                self.handle_internal_drop(&keys, target, copy, ctx);
            }
            TableAction::StartOutboundDrag {
                keys,
                zones,
                select,
            } => {
                if let Some((selected, cursor)) = select {
                    self.set_drag_selection(selected, cursor);
                }
                self.handle_outbound_drag(&keys, &zones, accent, ctx);
            }
            TableAction::ActivateRow(idx) => self.activate_row(idx, ctx),
            TableAction::ActivateUp => self.go_up(ctx),
            TableAction::ToggleSort(key) => {
                if self.sort.key == key {
                    self.sort.asc = !self.sort.asc;
                } else {
                    self.sort.key = key;
                    self.sort.asc = matches!(key, SortKey::Name | SortKey::Type);
                }
                self.rebuild_visible_rows();
            }
            TableAction::ContextSelect(key) => self.ensure_context_selection(&key),
            TableAction::ContextCommand {
                key,
                data_idx,
                command,
            } => {
                self.ensure_context_selection(&key);
                self.dispatch_context_command(command, Some(data_idx), ctx);
            }
            TableAction::BackgroundCommand(command) => {
                self.dispatch_context_command(command, None, ctx);
            }
            TableAction::CommitRename { key, new_name } => {
                self.commit_inline_rename(&key, &new_name, ctx);
            }
            TableAction::CancelRename => {
                self.inline_rename = None;
            }
        }
    }

    fn dispatch_context_command(
        &mut self,
        command: RowContextCommand,
        data_idx: Option<usize>,
        ctx: &Context,
    ) {
        match command {
            RowContextCommand::Open => {
                if let Some(idx) = data_idx {
                    self.activate_row(idx, ctx);
                }
            }
            RowContextCommand::OpenAsArchive => {
                if let Some(idx) = data_idx
                    && let Some(row) = self.visible_rows.get(idx)
                    && matches!(row.kind, RowKind::File | RowKind::Archive(_))
                    && let Some(path) = row.local_path.clone()
                {
                    self.start_archive_list(
                        path,
                        None::<ArchiveFormat>,
                        Vec::new(),
                        None,
                        true,
                        ctx,
                    );
                } else {
                    self.open_selected_as_archive(ctx);
                }
            }
            RowContextCommand::View => self.start_view_selected(ctx),
            RowContextCommand::CopyFiles => self.copy_selected_files(ctx),
            RowContextCommand::CopyPaths => self.copy_selected_paths(),
            RowContextCommand::PasteFiles => self.paste_clipboard_files(ctx),
            RowContextCommand::AddArchive => self.open_add_dialog(ctx),
            RowContextCommand::ExtractDialog => self.open_extract_dialog(ctx),
            RowContextCommand::ExtractHere => self.start_extract_here(ctx),
            RowContextCommand::ExtractToSubdir => self.start_extract_to_subdir(ctx),
            RowContextCommand::TestArchive => self.start_test_archive(ctx),
            RowContextCommand::Rename => self.start_inline_rename(),
            RowContextCommand::Delete => self.request_delete_selected(false, ctx),
            RowContextCommand::NewFolder => self.open_new_folder_dialog(),
            RowContextCommand::SelectAll => self.select_all_visible(),
            RowContextCommand::Refresh => self.refresh_current_dir(ctx),
            RowContextCommand::Info => self.open_info_dialog(ctx),
        }
    }

    fn show_top_chrome(&mut self, ui: &mut egui::Ui, ctx: &Context, theme: &Theme) {
        let busy = self.is_busy();
        let in_archive = self.location.is_in_archive();
        let is_computer = self.location.is_computer();
        let can_add = !busy && !is_computer && (!in_archive || self.can_mutate_open_archive());
        let can_extract = !busy && self.can_extract_current();
        let can_test = !busy && self.can_test_current();
        let can_delete = !busy
            && !is_computer
            && !self.selected.is_empty()
            && (!in_archive || self.can_mutate_open_archive());
        let can_view = self.can_view_selected();
        let accent = if busy {
            None
        } else if can_extract {
            Some(AccentCommand::Extract)
        } else if can_add && !in_archive && !self.selected.is_empty() {
            Some(AccentCommand::Add)
        } else {
            None
        };
        let toolbar_state = ToolbarState {
            can_view,
            commands: CommandCaps {
                can_add,
                can_extract,
                can_test,
                can_delete,
            },
            accent,
        };

        if let Some(action) = show_command_bar(ui, theme, &toolbar_state, &self.settings) {
            self.handle_toolbar_action(action, ctx);
        }

        let display_path = self.location.display_path();
        let mut addr_state = AddressState {
            nav: self.nav_caps(),
            display_path: &display_path,
            path_input: &mut self.path_input,
            editing_path: &mut self.editing_path,
            path_error: &mut self.path_error,
            search_query: &mut self.search_query,
            focus_search: &mut self.focus_search,
            in_archive: self.location.is_in_archive(),
        };
        if let Some(addr_action) = show_address_bar(ui, theme, &mut addr_state) {
            match addr_action {
                AddressAction::Back => self.go_back(ctx),
                AddressAction::Forward => self.go_forward(ctx),
                AddressAction::Up => self.go_up(ctx),
                AddressAction::QueryChanged => self.rebuild_visible_rows(),
                AddressAction::SubmitPath(raw) => match resolve_address_input(&raw) {
                    Some(ResolvedAddress::Computer) => {
                        self.path_error = None;
                        self.navigate_to(Location::Computer, None, true, ctx);
                    }
                    Some(ResolvedAddress::LocalDir(dir)) => {
                        self.path_error = None;
                        self.navigate_to(Location::LocalDir(dir), None, true, ctx);
                    }
                    Some(ResolvedAddress::Container {
                        archive_path,
                        inner_dir,
                    }) => {
                        self.path_error = None;
                        let open_format = self
                            .open_archive
                            .as_ref()
                            .filter(|oa| oa.archive_path == archive_path)
                            .map(|oa| oa.format);
                        if let Some(format) = open_format {
                            self.navigate_to(
                                Location::Archive {
                                    archive_path,
                                    format,
                                    inner_dir,
                                },
                                None,
                                true,
                                ctx,
                            );
                        } else {
                            self.start_archive_list(
                                archive_path,
                                None::<ArchiveFormat>,
                                inner_dir,
                                None,
                                true,
                                ctx,
                            );
                        }
                    }
                    None => {
                        self.path_error = Some(format!("Path not found: {raw}"));
                    }
                },
            }
        }
    }
}

impl AnvilZipApp {
    fn show_status(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let loading_label = self.pending_list.as_ref().map(|pending| {
            let name = pending.archive_path.file_name().map_or_else(
                || pending.archive_path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            format!("Opening {name}...")
        });
        let bg_job_label = self
            .active_job
            .as_ref()
            .filter(|j| j.backgrounded)
            .map(crate::jobs::ActiveJob::status_summary);
        let bg_job_cancelling = self.active_job.as_ref().is_some_and(|j| j.cancelling);
        let selected_bytes: u64 = if self.selected.is_empty() {
            0
        } else {
            self.visible_rows
                .iter()
                .filter(|r| self.selected.contains(&r.key) && r.size_known)
                .map(|r| r.size)
                .sum()
        };
        let notice = self.updater.notice();
        let status_view = StatusView {
            total_items: self.visible_rows.len(),
            selected_count: self.selected.len(),
            selected_bytes,
            searching: !self.search_query.trim().is_empty(),
            loading_label: loading_label.as_deref(),
            background_job_label: bg_job_label.as_deref(),
            background_job_cancelling: bg_job_cancelling,
            update: notice.as_ref(),
        };
        match show_status_bar(ui, theme, &status_view) {
            Some(StatusAction::CancelLoading) => self.cancel_pending_list(),
            Some(StatusAction::ShowJobProgress) => {
                if let Some(job) = &mut self.active_job {
                    job.backgrounded = false;
                }
            }
            Some(StatusAction::CancelJob) => self.cancel_active_job(),
            Some(StatusAction::Update) => self.start_update(ui.ctx()),
            None => {}
        }
    }

    fn show_central(&mut self, ui: &mut egui::Ui, ctx: &Context, theme: &Theme) {
        let central_frame = Frame::NONE.fill(theme.panel);
        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ui, |ui| {
                self.show_error_banner(ui, theme);

                let searching = !self.search_query.trim().is_empty();
                let row_height = if self.settings.compact_rows {
                    size::ROW_H_COMPACT
                } else {
                    size::ROW_H
                };
                let loading_message = self
                    .pending_list
                    .as_ref()
                    .map(|_| "Opening archive in sandbox...");
                let modal_open = self.has_modal_open();
                if modal_open || self.inline_rename.is_some() {
                    self.table_marquee.reset();
                    self.table_drag.reset();
                }
                let scroll_multiplier =
                    1.0 + f32::from(self.settings.scroll_speed.saturating_sub(1)) * 0.7;
                let is_computer = self.location.is_computer();
                let table_view = TableView {
                    rows: &self.visible_rows,
                    selected: &self.selected,
                    folder_size_jobs: &self.folder_size_jobs,
                    sort: self.sort,
                    flags: TableFlags {
                        in_archive: self.location.is_in_archive(),
                        is_computer,
                        can_mutate_archive: self.can_mutate_open_archive(),
                        searching,
                        has_up_row: self.nav_caps().can_up && !searching,
                    },
                    row_height,
                    scroll_multiplier,
                    loading_message,
                    busy: self.is_busy(),
                };
                let pointer_enabled = !modal_open && self.inline_rename.is_none();
                let marquee = pointer_enabled.then_some(&mut self.table_marquee);
                let drag = (pointer_enabled && !is_computer).then_some(&mut self.table_drag);
                if let Some(table_action) = show_file_table(
                    ui,
                    theme,
                    &table_view,
                    marquee,
                    drag,
                    self.inline_rename.as_mut(),
                    &mut self.system_icons,
                ) {
                    self.handle_table_action(table_action, theme.accent, ctx);
                }
            });
    }

    fn show_error_banner(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let Some(msg) = self
            .path_error
            .as_deref()
            .or(self.banner_error.as_deref())
            .map(str::to_owned)
        else {
            return;
        };
        let mut dismiss = false;
        Frame::NONE
            .fill(theme.flyout)
            .stroke(Stroke::new(1.0, theme.danger))
            .corner_radius(egui::CornerRadius::same(size::RADIUS_CONTROL))
            .outer_margin(Margin::symmetric(10, 6))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(Icon::Warning.image(16.0, theme.danger));
                    ui.label(RichText::new(msg).color(theme.danger));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Dismiss").clicked() {
                            dismiss = true;
                        }
                    });
                });
            });
        if dismiss {
            self.banner_error = None;
            self.path_error = None;
        }
    }
    fn cleanup_on_exit(&mut self) {
        self.cancel_pending_list();
        self.cancel_folder_size_jobs();
        self.cancel_active_job();
        self.clipboard_staging = None;
        self.drag_staging.clear();
    }
}

impl eframe::App for AnvilZipApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_active_job(&ctx);
        self.sync_window_title(&ctx);
        let (theme, dark) = self.resolve_theme(&ctx);
        self.apply_frame_theme_after_change(&ctx);
        if self.standalone_shell {
            self.show_standalone_surface(ui, &ctx, &theme);
            return;
        }
        self.poll_updater(&ctx);
        self.poll_pending_list();
        self.poll_folder_size_jobs(&ctx);
        self.system_icons.sync_environment(&ctx, dark);
        self.system_icons.poll(&ctx);
        self.handle_shortcuts(&ctx);
        self.handle_drag_and_drop(&ctx, &theme);

        self.show_top_chrome(ui, &ctx, &theme);
        self.show_status(ui, &theme);
        self.show_central(ui, &ctx, &theme);
        self.show_dialogs(&ctx, &theme);
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    #[cfg(windows)]
    fn on_exit(&mut self) {
        self.cleanup_on_exit();
    }

    #[cfg(not(windows))]
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.cleanup_on_exit();
    }
}
