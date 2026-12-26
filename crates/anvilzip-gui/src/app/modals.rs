use egui::Context;

use super::AnvilZipApp;
use super::worker::PendingPasswordTarget;
use crate::dialogs::{
    AddDialogAction, DeleteConfirmAction, ExtractDialogAction, NewFolderAction, PasswordAction,
    ViewerAction, show_add_dialog, show_delete_confirm_dialog, show_extract_dialog,
    show_info_dialog, show_new_folder_dialog, show_password_dialog, show_progress_dialog,
    show_settings_dialog, show_toast, show_viewer,
};
use crate::jobs::JobSpec;
use crate::theme::Theme;

impl AnvilZipApp {
    pub(super) fn show_dialogs(&mut self, ctx: &Context, theme: &Theme) {
        if let Some(mut dialog) = self.add_dialog.take() {
            match show_add_dialog(ctx, theme, &mut dialog) {
                Some(AddDialogAction::Start(spec)) => {
                    self.start_job(JobSpec::Pack(spec), ctx);
                }
                Some(AddDialogAction::Cancel) => {}
                None => {
                    self.add_dialog = Some(dialog);
                }
            }
        }

        if let Some(mut dialog) = self.extract_dialog.take() {
            match show_extract_dialog(ctx, theme, &mut dialog) {
                Some(ExtractDialogAction::Start(spec)) => {
                    if let Some(base) = dialog.base_destination_path() {
                        self.settings.record_extract_destination(&base);
                        self.settings.save();
                    }
                    self.start_job(JobSpec::Extract(*spec), ctx);
                }
                Some(ExtractDialogAction::Cancel) => {}
                None => {
                    self.extract_dialog = Some(dialog);
                }
            }
        }

        if let Some(job) = &mut self.active_job {
            show_progress_dialog(ctx, theme, job);
            if job.cancelling {
                self.batch_queue = None;
            }
        }

        if let Some(mut dialog) = self.password_dialog.take() {
            match show_password_dialog(ctx, theme, &mut dialog) {
                Some(PasswordAction::Submit(password)) => match self.pending_password.take() {
                    Some(PendingPasswordTarget::List {
                        archive_path,
                        format,
                        inner_dir,
                        record_history,
                    }) => {
                        self.start_archive_list(
                            archive_path,
                            format,
                            inner_dir,
                            Some(password),
                            record_history,
                            ctx,
                        );
                    }
                    Some(PendingPasswordTarget::Job(spec)) => {
                        if self.batch_queue.is_some() {
                            self.spawn_queued_job(spec.with_password(password), ctx);
                        } else {
                            self.start_job(spec.with_password(password), ctx);
                        }
                    }
                    None => {}
                },
                Some(PasswordAction::Cancel) => {
                    let cancelled_name = match self.pending_password.take() {
                        Some(PendingPasswordTarget::Job(spec)) => Some(spec.archive_display_name()),
                        _ => None,
                    };
                    if let Some(batch) = self.batch_queue.as_mut() {
                        let name = cancelled_name.unwrap_or_else(|| "archive".to_owned());
                        batch
                            .failed
                            .push((name, "Password prompt cancelled".to_owned()));
                        self.advance_batch_queue(ctx);
                    }
                }
                None => {
                    self.password_dialog = Some(dialog);
                }
            }
        }

        if let Some(mut viewer) = self.viewer.take() {
            viewer.poll();
            match show_viewer(ctx, theme, &mut viewer, &mut self.system_icons) {
                Some(ViewerAction::OpenExternal(spec)) => {
                    self.start_job(JobSpec::View(spec), ctx);
                }
                Some(ViewerAction::Close) => {}
                None => {
                    self.viewer = Some(viewer);
                }
            }
        }

        if let Some(mut info) = self.info_dialog.take() {
            if let Some((path, stats)) = info.poll() {
                self.apply_folder_size_stats(&path, stats);
            }
            if !show_info_dialog(ctx, theme, &info, &mut self.system_icons) {
                self.info_dialog = Some(info);
            }
        }

        self.show_file_action_dialogs(ctx, theme);
        self.show_settings_and_toast(ctx, theme);
    }

    fn show_settings_and_toast(&mut self, ctx: &Context, theme: &Theme) {
        let prev_hidden = self.settings.show_hidden_files;
        let prev_auto_sizes = self.settings.auto_folder_sizes;
        let sys_accent = self.theme_observer.current().accent;
        if show_settings_dialog(
            ctx,
            theme,
            &mut self.settings,
            sys_accent,
            &mut self.settings_dialog,
        ) {
            self.settings.save();
            if self.settings.show_hidden_files != prev_hidden {
                self.refresh_current_dir(ctx);
            } else if self.settings.auto_folder_sizes && !prev_auto_sizes {
                self.enqueue_all_local_folder_sizes(ctx);
            } else if !self.settings.auto_folder_sizes && prev_auto_sizes {
                self.cancel_folder_size_jobs();
            }
        }

        if let Some(toast) = &self.toast
            && show_toast(ctx, theme, toast)
        {
            self.toast = None;
        }
    }

    fn show_file_action_dialogs(&mut self, ctx: &Context, theme: &Theme) {
        if let Some(mut dialog) = self.new_folder_dialog.take() {
            match show_new_folder_dialog(ctx, theme, &mut dialog) {
                Some(NewFolderAction::Create { target, name }) => {
                    if let Err(err) = self.create_new_folder(&target, &name, ctx) {
                        dialog.error = Some(err);
                        self.new_folder_dialog = Some(dialog);
                    }
                }
                Some(NewFolderAction::Cancel) => {}
                None => {
                    self.new_folder_dialog = Some(dialog);
                }
            }
        }

        if let Some(dialog) = self.delete_confirm.take() {
            match show_delete_confirm_dialog(ctx, theme, &dialog) {
                Some(DeleteConfirmAction::Confirm) => {
                    self.execute_delete_target(dialog.target, ctx);
                }
                Some(DeleteConfirmAction::Cancel) => {}
                None => {
                    self.delete_confirm = Some(dialog);
                }
            }
        }
    }
}
