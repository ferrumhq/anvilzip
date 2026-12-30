use anvilzip_types::ArchiveFormat;
use egui::{Context, Frame, Key, Margin, RichText, ViewportCommand};
use zeroize::Zeroizing;

use super::AnvilZipApp;
use super::worker::PendingPasswordTarget;
use crate::dialogs::layout::{DIALOG_MARGIN, DialogLayout, FooterNote, dialog_title};
use crate::dialogs::{
    AddDialogAction, DeleteConfirmAction, ExtractDialogAction, NewFolderAction, PasswordAction,
    ViewerAction, show_add_content, show_add_dialog, show_delete_confirm_dialog,
    show_extract_content, show_extract_dialog, show_info_dialog, show_new_folder_dialog,
    show_password_content, show_password_dialog, show_progress_content, show_progress_dialog,
    show_settings_dialog, show_toast, show_viewer,
};
use crate::icons::Icon;
use crate::jobs::JobSpec;
use crate::launch::StandalonePhase;
use crate::theme::Theme;
use crate::ui::controls::primary_button;

const TASKBAR_AND_TITLE_RESERVE: f32 = 96.0;
const MIN_STANDALONE_HEIGHT: f32 = 180.0;

impl AnvilZipApp {
    pub(super) fn show_standalone_surface(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &Context,
        theme: &Theme,
    ) {
        let phase = self.current_standalone_phase();
        if phase.is_none() && self.batch_queue.is_none() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let escape_pressed =
            ctx.input(|i| i.key_pressed(Key::Escape)) && !egui::Popup::is_any_open(ctx);

        let mut natural_height = 0.0;
        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(theme.flyout)
                    .inner_margin(Margin::same(DIALOG_MARGIN)),
            )
            .show(ui, |ui| {
                let mut layout = DialogLayout::begin(ui, ui.available_height());
                self.render_standalone_panel_body(ui, ctx, theme, escape_pressed, &mut layout);
                natural_height = layout.natural_height();
            });

        if let Some(phase) = phase
            && natural_height > 0.0
        {
            self.fit_standalone_window(ctx, phase, natural_height);
        }
    }

    /// Sizes the window from the measured content, never from the panel it is stretched to.
    fn fit_standalone_window(&mut self, ctx: &Context, phase: StandalonePhase, natural: f32) {
        // egui reports the monitor, not its work area; leave room for the taskbar and title bar.
        let max_height = ctx
            .input(|i| i.viewport().monitor_size)
            .map_or(f32::INFINITY, |m| m.y - TASKBAR_AND_TITLE_RESERVE);
        let height = (natural + 2.0 * f32::from(DIALOG_MARGIN))
            .ceil()
            .min(max_height)
            .max(MIN_STANDALONE_HEIGHT);
        let wanted = egui::vec2(phase.inner_size()[0], height);
        let differs = |a: egui::Vec2, b: egui::Vec2| (a - b).abs().max_elem() > 2.0;
        // A request is repeated only when the content changes, so a size the system clamped
        // is not asked for on every frame.
        if self
            .standalone_request
            .is_none_or(|last| differs(last, wanted))
        {
            if differs(ctx.content_rect().size(), wanted) {
                // Wayland pins a fixed window to its old size limits, so they move with it.
                if cfg!(not(windows)) {
                    ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(wanted));
                    ctx.send_viewport_cmd(ViewportCommand::MaxInnerSize(wanted));
                }
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(wanted));
            }
            self.standalone_request = Some(wanted);
        }
    }

    const fn current_standalone_phase(&self) -> Option<StandalonePhase> {
        if self.add_dialog.is_some() {
            Some(StandalonePhase::Add)
        } else if self.extract_dialog.is_some() {
            Some(StandalonePhase::Extract)
        } else if self.password_dialog.is_some() {
            Some(StandalonePhase::Password)
        } else if self.active_job.is_some() {
            Some(StandalonePhase::Progress)
        } else if self.banner_error.is_some() {
            Some(StandalonePhase::Error)
        } else {
            None
        }
    }

    fn render_standalone_panel_body(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &Context,
        theme: &Theme,
        escape_pressed: bool,
        layout: &mut DialogLayout,
    ) {
        if let Some(mut dialog) = self.add_dialog.take() {
            // The comment editor takes `Esc` only while drawn, after the window has read it.
            let editing_comment = dialog.is_editing_comment();
            match show_add_content(ui, theme, &mut dialog, layout) {
                Some(AddDialogAction::Start(spec)) => {
                    self.start_job(JobSpec::Pack(spec), ctx);
                    ctx.request_repaint();
                }
                Some(AddDialogAction::Cancel) => {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                None if escape_pressed && !editing_comment => {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                None => {
                    self.add_dialog = Some(dialog);
                }
            }
        } else if let Some(mut dialog) = self.extract_dialog.take() {
            match show_extract_content(ui, theme, &mut dialog, layout) {
                Some(ExtractDialogAction::Start(spec)) => {
                    self.start_job(JobSpec::Extract(*spec), ctx);
                    ctx.request_repaint();
                }
                Some(ExtractDialogAction::Cancel) => {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                None if escape_pressed => {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                None => {
                    self.extract_dialog = Some(dialog);
                }
            }
        } else if let Some(mut dialog) = self.password_dialog.take() {
            match show_password_content(ui, theme, &mut dialog, layout) {
                Some(PasswordAction::Submit(password)) => {
                    self.handle_password_submit(password, ctx);
                    ctx.request_repaint();
                }
                Some(PasswordAction::Cancel) => {
                    self.handle_standalone_password_cancel(ctx);
                }
                None if escape_pressed => {
                    self.handle_standalone_password_cancel(ctx);
                }
                None => {
                    self.password_dialog = Some(dialog);
                }
            }
        } else if let Some(job) = &mut self.active_job {
            job.backgrounded = false;
            show_progress_content(ui, theme, job, false, layout);
            if job.cancelling {
                self.batch_queue = None;
            }
        } else if let Some(err) = self.banner_error.clone()
            && show_standalone_error_card(ui, theme, &err, escape_pressed, layout)
        {
            self.banner_error = None;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn handle_standalone_password_cancel(&mut self, ctx: &Context) {
        self.handle_password_cancel(ctx);
        if self.active_job.is_none() && self.batch_queue.is_none() && self.banner_error.is_none() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn handle_password_submit(&mut self, password: Zeroizing<String>, ctx: &Context) {
        match self.pending_password.take() {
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
        }
    }

    fn handle_password_cancel(&mut self, ctx: &Context) {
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
                Some(PasswordAction::Submit(password)) => {
                    self.handle_password_submit(password, ctx);
                }
                Some(PasswordAction::Cancel) => {
                    self.handle_password_cancel(ctx);
                }
                None => {
                    self.password_dialog = Some(dialog);
                }
            }
        }

        if let Some(mut viewer) = self.viewer.take() {
            match show_viewer(ctx, theme, &mut viewer, &mut self.system_icons) {
                Some(ViewerAction::OpenExternal(spec)) => {
                    self.start_job(JobSpec::View(spec), ctx);
                }
                Some(ViewerAction::OpenAsArchive(path)) => {
                    self.start_archive_list(
                        path,
                        None::<ArchiveFormat>,
                        Vec::new(),
                        None,
                        true,
                        ctx,
                    );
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
        if self.settings_dialog.open {
            self.settings_dialog.updates.summary = self.updater.summary();
        }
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

        if std::mem::take(&mut self.settings_dialog.updates.check_requested) {
            self.updater.check(ctx, true);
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

fn show_standalone_error_card(
    ui: &mut egui::Ui,
    theme: &Theme,
    err: &str,
    escape_pressed: bool,
    layout: &mut DialogLayout,
) -> bool {
    dialog_title(
        ui,
        |ui| {
            ui.add(Icon::Warning.image(20.0, theme.danger));
        },
        "Operation failed",
        |_| {},
    );
    layout.body(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(err).color(theme.text)).wrap());
    });

    let mut close = escape_pressed || ui.input(|i| i.key_pressed(Key::Enter));
    layout.buttons(ui, theme, FooterNote::None, |ui| {
        if primary_button(ui, theme, "OK", true).clicked() {
            close = true;
        }
    });
    close
}
