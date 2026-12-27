use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

use anvilzip_sandbox::{
    Broker, DragOutEffects, DragOutOutcome, DragOutSource, SandboxConfig, SecureTempDir,
    start_os_file_drag,
};
use anvilzip_types::SafeRelativePath;
use egui::Context;
use tracing::warn;

use super::{AnvilZipApp, Location};
use crate::file_ops;
use crate::fs_model::RowKind;
use crate::jobs::{Toast, file_name_string};
use crate::mutate::ArchiveMutationOp;
use crate::ui::table_dnd::InternalDropTarget;

const DRAG_OUT_UNSUPPORTED_MSG: &str = "Dragging files outside the window is not supported on this platform \u{2014} use Ctrl+C / Paste or Extract";

impl AnvilZipApp {
    pub(super) fn handle_internal_drop(
        &mut self,
        keys: &[String],
        target: InternalDropTarget,
        copy: bool,
        ctx: &Context,
    ) {
        if self.is_busy() || keys.is_empty() {
            return;
        }
        let Location::LocalDir(current_dir) = self.location.clone() else {
            return;
        };
        let sources: Vec<PathBuf> = self
            .visible_rows
            .iter()
            .filter(|r| keys.iter().any(|k| k == &r.key))
            .filter_map(|r| r.local_path.clone())
            .collect();
        if sources.is_empty() {
            return;
        }

        match target {
            InternalDropTarget::UpRow => {
                if let Some(dest_dir) = current_dir.parent().map(Path::to_path_buf) {
                    self.apply_local_drop_transfer(&sources, &dest_dir, &current_dir, copy, ctx);
                }
            }
            InternalDropTarget::FolderRow(idx) => {
                if let Some(dest_dir) = self
                    .visible_rows
                    .get(idx)
                    .and_then(|row| row.local_path.clone())
                {
                    self.apply_local_drop_transfer(&sources, &dest_dir, &current_dir, copy, ctx);
                }
            }
            InternalDropTarget::ArchiveRow(idx) => {
                let Some(row) = self.visible_rows.get(idx) else {
                    return;
                };
                let RowKind::Archive(format) = row.kind else {
                    return;
                };
                let Some(archive_path) = row.local_path.clone() else {
                    return;
                };
                if sources.iter().any(|src| src == &archive_path) {
                    self.toast = Some(Toast::info("Cannot add an archive into itself"));
                    return;
                }
                self.start_archive_mutation_for(
                    archive_path,
                    format,
                    false,
                    None,
                    ArchiveMutationOp::AddInputs {
                        target_dir: Vec::new(),
                        sources,
                    },
                    ctx,
                );
            }
        }
    }

    fn apply_local_drop_transfer(
        &mut self,
        sources: &[PathBuf],
        dest_dir: &Path,
        current_dir: &Path,
        copy: bool,
        ctx: &Context,
    ) {
        let result = if copy {
            file_ops::paste_local_items(sources, dest_dir)
        } else {
            file_ops::move_local_items(sources, dest_dir)
        };
        match result {
            Ok(transferred) => {
                for path in sources.iter().chain(transferred.iter()) {
                    self.archive_list_cache.invalidate_path(path);
                    self.folder_size_cache.invalidate_path(path);
                }
                self.folder_size_cache.invalidate_path(dest_dir);
                self.folder_size_cache.invalidate_path(current_dir);
                self.load_local_dir(current_dir, None, ctx);
                if !transferred.is_empty() {
                    let verb = if copy { "Copied" } else { "Moved" };
                    let folder_name = file_name_string(dest_dir);
                    self.toast = Some(Toast::info(format!(
                        "{verb} {} item(s) to {folder_name}",
                        transferred.len()
                    )));
                }
            }
            Err(err) => {
                self.banner_error = Some(err);
            }
        }
    }

    pub(super) fn handle_outbound_drag(&mut self, keys: &[String], ctx: &Context) {
        self.table_drag.reset();
        self.table_marquee.reset();
        if self.is_busy() || keys.is_empty() {
            return;
        }
        match self.location.clone() {
            Location::Computer => {}
            Location::LocalDir(current_dir) => {
                let paths: Vec<PathBuf> = self
                    .visible_rows
                    .iter()
                    .filter(|r| keys.iter().any(|k| k == &r.key))
                    .filter_map(|r| r.local_path.clone())
                    .collect();
                if paths.is_empty() {
                    return;
                }
                let result =
                    start_os_file_drag(DragOutSource::Paths(&paths), DragOutEffects::CopyOrMove);
                self.last_outbound_drag = Some((paths.clone(), Instant::now()));
                match result {
                    Ok(DragOutOutcome::Moved) => {
                        for path in &paths {
                            self.archive_list_cache.invalidate_path(path);
                            self.folder_size_cache.invalidate_path(path);
                        }
                        self.folder_size_cache.invalidate_path(&current_dir);
                        self.refresh_current_dir(ctx);
                    }
                    Ok(DragOutOutcome::Copied | DragOutOutcome::Cancelled) => {}
                    Ok(DragOutOutcome::Unsupported) => {
                        self.toast = Some(Toast::info(DRAG_OUT_UNSUPPORTED_MSG));
                    }
                    Err(err) => {
                        self.banner_error = Some(format!("Drag-and-drop failed: {err}"));
                    }
                }
            }
            Location::Archive { .. } => {
                self.handle_archive_outbound_drag(keys);
            }
        }
    }

    fn handle_archive_outbound_drag(&mut self, keys: &[String]) {
        let Some(oa) = &self.open_archive else {
            return;
        };
        let selected_rows: Vec<_> = self
            .visible_rows
            .iter()
            .filter(|r| keys.iter().any(|k| k == &r.key))
            .collect();
        if selected_rows.is_empty() {
            return;
        }
        if selected_rows.iter().any(|r| r.encrypted) && oa.password.is_none() {
            self.toast = Some(Toast::info(
                "Encrypted items require a password \u{2014} use Extract instead",
            ));
            return;
        }
        let (entries, _) = oa.tree.collect_entries_for_selection(&selected_rows);
        let selected_roots: Vec<String> = selected_rows
            .iter()
            .filter_map(|r| r.archive_entry_path.clone())
            .collect();
        if entries.is_empty() || selected_roots.is_empty() {
            return;
        }

        let archive_path = oa.archive_path.clone();
        let format = oa.format;
        let password = oa.password.clone();
        let policy = self.extraction_policy_from_settings();
        let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;

        let staging_slot: Rc<RefCell<Option<SecureTempDir>>> = Rc::new(RefCell::new(None));
        let paths_slot: Rc<RefCell<Vec<PathBuf>>> = Rc::new(RefCell::new(Vec::new()));
        let staging_out = Rc::clone(&staging_slot);
        let paths_out = Rc::clone(&paths_slot);

        let lazy_source = DragOutSource::Lazy(Box::new(move || {
            let staging_dir = SecureTempDir::new()?;
            let broker = Broker::new(SandboxConfig {
                allow_degraded_sandbox,
                ..SandboxConfig::default()
            });
            broker.extract_many(
                &archive_path,
                format,
                &entries,
                staging_dir.path(),
                &policy,
                password,
            )?;
            let mut staged_paths = Vec::with_capacity(selected_roots.len());
            for root in &selected_roots {
                let rel = SafeRelativePath::parse(root)?;
                let candidate = rel.join_onto(staging_dir.path());
                if candidate.exists() {
                    staged_paths.push(candidate);
                }
            }
            (*paths_out.borrow_mut()).clone_from(&staged_paths);
            *staging_out.borrow_mut() = Some(staging_dir);
            Ok(staged_paths)
        }));

        let outcome = start_os_file_drag(lazy_source, DragOutEffects::CopyOnly);
        if let Some(staging_dir) = staging_slot.borrow_mut().take() {
            // Zeroizing large files takes long enough to freeze the UI. If the spawn fails,
            // the dropped closure wipes the directory on this thread instead.
            let wipe = std::thread::Builder::new().name("anvilzip-drag-wipe".to_owned());
            if let Err(err) = wipe.spawn(move || drop(staging_dir)) {
                warn!(error = %err, "failed to spawn drag-out wipe thread");
            }
            let staged = std::mem::take(&mut *paths_slot.borrow_mut());
            if !staged.is_empty() {
                self.last_outbound_drag = Some((staged, Instant::now()));
            }
        }

        match outcome {
            Ok(DragOutOutcome::Copied | DragOutOutcome::Moved | DragOutOutcome::Cancelled) => {}
            Ok(DragOutOutcome::Unsupported) => {
                self.toast = Some(Toast::info(DRAG_OUT_UNSUPPORTED_MSG));
            }
            Err(err) => {
                self.banner_error = Some(format!("Drag-out extraction failed: {err}"));
            }
        }
    }
}
