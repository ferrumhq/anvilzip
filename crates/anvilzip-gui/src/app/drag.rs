use std::io;
use std::path::{Path, PathBuf};

use anvilzip_sandbox::{
    Broker, DragOutEffects, DragOutOutcome, DragRequest, DragZone, DragZoneAction, SandboxConfig,
    SecureTempDir, start_os_file_drag,
};
use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};
use egui::{Color32, Context, Rect};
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

    /// Describes a table drop target to the OS drag, in physical pixels.
    fn drag_zone(&self, target: InternalDropTarget, rect: Rect, scale: f32) -> Option<DragZone> {
        let (name, action) = match target {
            InternalDropTarget::UpRow => {
                let Location::LocalDir(current_dir) = &self.location else {
                    return None;
                };
                (
                    file_name_string(current_dir.parent()?),
                    DragZoneAction::MoveOrCopy,
                )
            }
            InternalDropTarget::FolderRow(idx) => (
                self.visible_rows.get(idx)?.name.clone(),
                DragZoneAction::MoveOrCopy,
            ),
            InternalDropTarget::ArchiveRow(idx) => (
                self.visible_rows.get(idx)?.name.clone(),
                DragZoneAction::Add,
            ),
        };
        #[allow(clippy::cast_possible_truncation)]
        let physical = |points: f32| (points * scale).round() as i32;
        Some(DragZone {
            left: physical(rect.min.x),
            top: physical(rect.min.y),
            right: physical(rect.max.x),
            bottom: physical(rect.max.y),
            name,
            action,
        })
    }

    pub(super) fn handle_outbound_drag(
        &mut self,
        keys: &[String],
        zones: &[(InternalDropTarget, Rect)],
        accent: Color32,
        ctx: &Context,
    ) {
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
                let scale = ctx.pixels_per_point();
                let (targets, zones): (Vec<_>, Vec<_>) = zones
                    .iter()
                    .filter_map(|&(target, rect)| {
                        Some((target, self.drag_zone(target, rect, scale)?))
                    })
                    .unzip();
                let [red, green, blue, _] = accent.to_array();
                let result = start_os_file_drag(DragRequest {
                    first_is_dir: paths[0].is_dir(),
                    paths: paths.clone(),
                    effects: DragOutEffects::CopyOrMove,
                    zones,
                    highlight_rgb: [red, green, blue],
                    materialize: None,
                });
                match result {
                    Ok(DragOutOutcome::Moved) => {
                        for path in &paths {
                            self.archive_list_cache.invalidate_path(path);
                            self.folder_size_cache.invalidate_path(path);
                        }
                        self.folder_size_cache.invalidate_path(&current_dir);
                        self.refresh_current_dir(ctx);
                    }
                    Ok(DragOutOutcome::ReleasedOnSelf { zone, copy }) => {
                        if let Some(&target) = zone.and_then(|idx| targets.get(idx)) {
                            self.handle_internal_drop(keys, target, copy, ctx);
                        }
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
        let roots: Vec<(&str, bool)> = selected_rows
            .iter()
            .filter_map(|r| {
                let path = r.archive_entry_path.as_deref()?;
                Some((path, r.kind == RowKind::Folder))
            })
            .collect();
        let Some(&(_, first_is_dir)) = roots.first() else {
            return;
        };
        if entries.is_empty() {
            return;
        }

        let archive_path = oa.archive_path.clone();
        let format = oa.format;
        let password = oa.password.clone();
        let policy = self.extraction_policy_from_settings();
        let allow_degraded_sandbox = self.settings.allow_degraded_sandbox;

        let planned = SecureTempDir::new().and_then(|staging_dir| {
            let paths = roots
                .iter()
                .map(|(root, _)| Ok(SafeRelativePath::parse(root)?.join_onto(staging_dir.path())))
                .collect::<Result<Vec<PathBuf>>>()?;
            Ok((staging_dir, paths))
        });
        let (staging_dir, paths) = match planned {
            Ok(planned) => planned,
            Err(err) => {
                self.banner_error = Some(format!("Drag-out extraction failed: {err}"));
                return;
            }
        };

        let staging_path = staging_dir.path().to_path_buf();
        let expected = paths.clone();
        let materialize = move || {
            let broker = Broker::new(SandboxConfig {
                allow_degraded_sandbox,
                ..SandboxConfig::default()
            });
            broker.extract_many(
                &archive_path,
                format,
                &entries,
                &staging_path,
                &policy,
                password,
            )?;
            if let Some(missing) = expected.iter().find(|path| !path.exists()) {
                return Err(AnvilZipError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} was not extracted", file_name_string(missing)),
                )));
            }
            Ok(())
        };

        let outcome = start_os_file_drag(DragRequest {
            paths,
            first_is_dir,
            effects: DragOutEffects::CopyOnly,
            zones: Vec::new(),
            highlight_rgb: [0; 3],
            materialize: Some(Box::new(materialize)),
        });
        // Zeroizing large files takes long enough to freeze the UI. If the spawn fails,
        // the dropped closure wipes the directory on this thread instead.
        let wipe = std::thread::Builder::new().name("anvilzip-drag-wipe".to_owned());
        if let Err(err) = wipe.spawn(move || staging_dir.wipe_with_retries()) {
            warn!(error = %err, "failed to spawn drag-out wipe thread");
        }

        match outcome {
            Ok(
                DragOutOutcome::Copied
                | DragOutOutcome::Moved
                | DragOutOutcome::Cancelled
                | DragOutOutcome::ReleasedOnSelf { .. },
            ) => {}
            Ok(DragOutOutcome::Unsupported) => {
                self.toast = Some(Toast::info(DRAG_OUT_UNSUPPORTED_MSG));
            }
            Err(err) => {
                self.banner_error = Some(format!("Drag-out extraction failed: {err}"));
            }
        }
    }
}
