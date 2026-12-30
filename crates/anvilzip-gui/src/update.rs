//! Update checks for the Windows desktop app. Nothing is downloaded or run until the user
//! presses `Update`; on Linux the package manager does this job.

#![cfg_attr(
    not(windows),
    allow(
        dead_code,
        unused_variables,
        reason = "only Windows builds reach the network"
    )
)]

mod manifest;
#[cfg(windows)]
mod net;

use std::path::PathBuf;
#[cfg(windows)]
use std::sync::mpsc::channel;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{SystemTime, UNIX_EPOCH};

use egui::Context;
use tracing::warn;

pub use manifest::Release;

const RELEASES_PAGE: &str = "https://github.com/ferrumhq/anvilzip/releases/latest";
/// Public half of the key `release.yml` signs `update.json` with.
const PUBLIC_KEY: [u8; 32] = [
    27, 154, 161, 189, 183, 62, 248, 30, 128, 115, 147, 168, 146, 90, 157, 62, 227, 69, 237, 193,
    148, 177, 169, 122, 82, 49, 109, 230, 95, 20, 8, 58,
];
/// Setup leaves this file beside the program when its update checkbox is cleared.
const DISABLED_MARKER: &str = "no-update-check";
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

pub const fn supported() -> bool {
    cfg!(windows)
}

fn beside_exe(name: &str) -> Option<PathBuf> {
    match std::env::current_exe() {
        Ok(exe) => exe.parent().map(|dir| dir.join(name)),
        Err(err) => {
            warn!(error = %err, "cannot locate the program folder");
            None
        }
    }
}

/// The setting while the user has not touched the switch in `Settings`.
pub fn enabled_by_default() -> bool {
    !beside_exe(DISABLED_MARKER).is_some_and(|marker| marker.exists())
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A clock moved backwards counts as due, so it cannot silence the check for good.
pub const fn is_due(last_check: u64, now: u64) -> bool {
    now < last_check || now - last_check >= CHECK_INTERVAL_SECS
}

/// An installed copy has Inno Setup's uninstaller beside it; the portable one does not.
fn is_installed() -> bool {
    beside_exe("unins000.exe").is_some_and(|uninstaller| uninstaller.exists())
}

#[derive(Debug, Default)]
pub enum Status {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Downloading,
    /// `by_user` is false for the daily check, whose failures stay out of the status bar.
    Failed {
        message: String,
        by_user: bool,
    },
}

enum Done {
    Checked(Result<Option<Release>, String>),
    Downloaded(Result<PathBuf, String>),
}

/// The line the status bar shows, with its button if there is one.
pub struct Notice {
    pub text: String,
    pub button: Option<&'static str>,
}

#[derive(Default)]
pub struct Updater {
    status: Status,
    pending: Option<Receiver<Done>>,
    by_user: bool,
}

impl Updater {
    pub const fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn check(&mut self, ctx: &Context, by_user: bool) {
        if self.busy() || !supported() {
            return;
        }
        self.by_user = by_user;
        self.status = Status::Checking;
        #[cfg(windows)]
        self.spawn(ctx, || {
            Done::Checked(net::check(&PUBLIC_KEY, env!("CARGO_PKG_VERSION")))
        });
    }

    /// Starts the download, or opens the releases page for a portable copy.
    pub fn update(&mut self, ctx: &Context) {
        let Status::Available(release) = &self.status else {
            return;
        };
        if self.busy() {
            return;
        }
        if !is_installed() {
            if let Err(err) = open::that_detached(RELEASES_PAGE) {
                self.fail(format!("cannot open the releases page: {err}"), true);
            }
            return;
        }
        let release = release.clone();
        self.by_user = true;
        self.status = Status::Downloading;
        #[cfg(windows)]
        self.spawn(ctx, move || Done::Downloaded(net::download(&release)));
    }

    #[cfg(windows)]
    fn spawn(&mut self, ctx: &Context, work: impl FnOnce() -> Done + Send + 'static) {
        let (sender, receiver) = channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("anvilzip-update".to_owned())
            .spawn(move || {
                if sender.send(work()).is_err() {
                    warn!("the update result was dropped: the window is closing");
                }
                ctx.request_repaint();
            });
        match spawned {
            Ok(_) => self.pending = Some(receiver),
            Err(err) => self.fail(format!("cannot start the update: {err}"), self.by_user),
        }
    }

    /// Takes a finished result. Returns the verified installer once it is ready to run.
    pub fn poll(&mut self) -> Option<PathBuf> {
        let done = match self.pending.as_ref()?.try_recv() {
            Ok(done) => done,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                self.pending = None;
                self.fail("the update stopped unexpectedly".to_owned(), self.by_user);
                return None;
            }
        };
        self.pending = None;
        match done {
            Done::Checked(Ok(Some(release))) => self.status = Status::Available(release),
            Done::Checked(Ok(None)) => self.status = Status::UpToDate,
            Done::Checked(Err(message)) | Done::Downloaded(Err(message)) => {
                self.fail(message, self.by_user);
            }
            Done::Downloaded(Ok(installer)) => {
                self.status = Status::Idle;
                return Some(installer);
            }
        }
        None
    }

    pub fn fail(&mut self, message: String, by_user: bool) {
        warn!(error = %message, "update failed");
        self.status = Status::Failed { message, by_user };
    }

    pub fn notice(&self) -> Option<Notice> {
        match &self.status {
            Status::Available(release) => Some(Notice {
                text: format!("Version {} is available", release.version),
                button: Some("Update"),
            }),
            Status::Downloading => Some(Notice {
                text: "Downloading the update...".to_owned(),
                button: None,
            }),
            Status::Failed {
                message,
                by_user: true,
            } => Some(Notice {
                text: format!("Update failed: {message}"),
                button: None,
            }),
            _ => None,
        }
    }

    /// The line under `Check now` in `Settings`.
    pub fn summary(&self) -> String {
        match &self.status {
            Status::Idle => String::new(),
            Status::Checking => "Checking...".to_owned(),
            Status::UpToDate => "You have the latest version.".to_owned(),
            Status::Available(release) => format!("Version {} is available.", release.version),
            Status::Downloading => "Downloading the update...".to_owned(),
            Status::Failed { message, .. } => format!("Failed: {message}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CHECK_INTERVAL_SECS, is_due};

    #[test]
    fn the_daily_check_waits_a_day_and_survives_a_clock_set_back() {
        assert!(is_due(0, 1_000_000));
        assert!(!is_due(1000, 1000 + CHECK_INTERVAL_SECS - 1));
        assert!(is_due(1000, 1000 + CHECK_INTERVAL_SECS));
        assert!(is_due(5000, 1000));
    }
}
