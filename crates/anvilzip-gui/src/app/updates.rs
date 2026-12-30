//! Connects the updater to the window.

use std::process::Command;

use egui::{Context, ViewportCommand};

use super::AnvilZipApp;
use crate::jobs::Toast;
use crate::update;

impl AnvilZipApp {
    /// At most one check a day, and none from the small windows Explorer commands open.
    pub(super) fn start_daily_update_check(&mut self, ctx: &Context) {
        if self.standalone_shell || !update::supported() {
            return;
        }
        let enabled = self
            .settings
            .check_updates
            .unwrap_or_else(update::enabled_by_default);
        let now = update::now_unix_secs();
        if enabled && update::is_due(self.settings.last_update_check, now) {
            self.settings.last_update_check = now;
            self.settings.save();
            self.updater.check(ctx, false);
        }
    }

    pub(super) fn start_update(&mut self, ctx: &Context) {
        if self.is_busy() {
            self.toast = Some(Toast::info("Finish the running task first"));
            return;
        }
        self.updater.update(ctx);
    }

    /// Runs the verified installer and closes, so Setup can replace the program.
    pub(super) fn poll_updater(&mut self, ctx: &Context) {
        let Some(installer) = self.updater.poll() else {
            return;
        };
        if self.is_busy() {
            let message = "a task is running; check again when it has finished".to_owned();
            self.updater.fail(message, true);
            return;
        }
        #[allow(clippy::zombie_processes, reason = "this process exits right after")]
        match Command::new(&installer).arg("/SILENT").spawn() {
            Ok(_child) => ctx.send_viewport_cmd(ViewportCommand::Close),
            Err(err) => self
                .updater
                .fail(format!("cannot start Setup: {err}"), true),
        }
    }
}
