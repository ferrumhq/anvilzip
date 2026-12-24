use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;

use anvilzip_sandbox::ipc::{read_frame, write_frame};
use anvilzip_sandbox::{SecureTempFile, ViewerWatchOptions};
use anvilzip_types::{AnvilZipError, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::ViewOutcome;

/// Internal CLI flag for the detached process that launches an external viewer and shreds
/// its temporary file after the viewer closes, even if the parent GUI exits earlier.
pub const VIEWER_WATCH_FLAG: &str = "--internal-viewer-watch";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ViewerWatchRequest {
    file_path: PathBuf,
    dir_path: Option<PathBuf>,
}

pub(super) fn launch_external_and_watch(
    secure_file: SecureTempFile,
    entry_name: &str,
) -> Result<ViewOutcome> {
    let req = ViewerWatchRequest {
        file_path: secure_file.path().to_path_buf(),
        dir_path: secure_file.dir_path().map(Path::to_path_buf),
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            shred_on_error(secure_file, "resolve current executable");
            return Err(AnvilZipError::Io(err));
        }
    };

    let mut cmd = Command::new(exe);
    cmd.arg(VIEWER_WATCH_FLAG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut watcher = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            shred_on_error(secure_file, "detached viewer watcher spawn error");
            return Err(AnvilZipError::Io(err));
        }
    };

    if let Err(err) = handshake_with_watcher(&mut watcher, &req) {
        if let Err(kill_err) = watcher.kill()
            && kill_err.kind() != io::ErrorKind::InvalidInput
        {
            warn!(error = %kill_err, "failed to kill viewer watcher after handshake failure");
        }
        if let Err(wait_err) = watcher.wait() {
            warn!(error = %wait_err, "failed to wait on viewer watcher after handshake failure");
        }
        shred_on_error(secure_file, "detached viewer watcher handshake error");
        return Err(err);
    }

    // Ownership transferred only after the watcher adopted the file and spawned the viewer.
    drop(secure_file.disarm_for_handoff());

    if let Err(err) = thread::Builder::new()
        .name("anvilzip-viewer-reap".to_owned())
        .spawn(move || {
            if let Err(wait_err) = watcher.wait() {
                warn!(error = %wait_err, "failed to reap detached viewer watcher process");
            }
        })
    {
        warn!(error = %err, "failed to spawn viewer watcher reaper thread");
    }

    Ok(ViewOutcome::ExternalLaunched {
        entry_name: entry_name.to_owned(),
        from_archive: true,
    })
}

/// Entry point executed inside the detached `--internal-viewer-watch` helper process.
///
/// Reads the handed-off temporary file path from `stdin`, adopts ownership via
/// [`SecureTempFile::adopt_existing`], launches the OS external viewer, writes `"ok"` or
/// `"err:<detail>"` to `stdout`, and waits for the viewer to close before shredding both
/// the file and its private directory even if the parent GUI exits earlier.
///
/// # Errors
///
/// Returns IPC, path validation, viewer launch, or shred errors.
pub fn run_viewer_watch_stdio() -> Result<()> {
    let req: ViewerWatchRequest = {
        let stdin = io::stdin();
        let mut reader = stdin.lock();
        match read_frame(&mut reader) {
            Ok(req) => req,
            Err(err) => {
                send_watch_ack(&format!("err:{err}"));
                return Err(err);
            }
        }
    };

    let mut secure_file = match SecureTempFile::adopt_existing(req.file_path, req.dir_path) {
        Ok(file) => file,
        Err(err) => {
            send_watch_ack(&format!("err:{err}"));
            return Err(err);
        }
    };

    let child = match spawn_external_viewer(secure_file.path()) {
        Ok(child) => child,
        Err(err) => {
            // Leave cleanup solely to the parent so both processes do not race on shred.
            drop(secure_file.disarm_for_handoff());
            let wrapped = AnvilZipError::Io(err);
            send_watch_ack(&format!("err:{wrapped}"));
            return Err(wrapped);
        }
    };

    if let Err(err) = write_watch_ack("ok") {
        warn!(
            path = %secure_file.path().display(),
            error = %err,
            "failed to write viewer watcher acknowledgement; continuing to watch and shred"
        );
    }

    if let Err(err) =
        secure_file.watch_and_shred_with_options(child, &ViewerWatchOptions::default())
    {
        warn!(
            path = %secure_file.path().display(),
            error = %err,
            "viewer watch did not complete cleanly; falling back to drop shred"
        );
        return Err(err);
    }
    Ok(())
}

fn handshake_with_watcher(watcher: &mut Child, req: &ViewerWatchRequest) -> Result<()> {
    let mut stdin = watcher
        .stdin
        .take()
        .ok_or_else(|| AnvilZipError::Io(io::Error::other("viewer watcher stdin unavailable")))?;
    let mut stdout = watcher
        .stdout
        .take()
        .ok_or_else(|| AnvilZipError::Io(io::Error::other("viewer watcher stdout unavailable")))?;

    write_frame(&mut stdin, req)?;
    drop(stdin);

    let ack: String = read_frame(&mut stdout)?;
    drop(stdout);
    parse_watch_ack(&ack)
}

fn parse_watch_ack(ack: &str) -> Result<()> {
    if ack == "ok" {
        return Ok(());
    }
    if let Some(detail) = ack.strip_prefix("err:") {
        return Err(AnvilZipError::Io(io::Error::other(detail.to_owned())));
    }
    Err(AnvilZipError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unexpected viewer watcher response: {ack}"),
    )))
}

fn write_watch_ack(status: &str) -> Result<()> {
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    write_frame(&mut writer, &status)
}

fn send_watch_ack(status: &str) {
    if let Err(err) = write_watch_ack(status) {
        warn!(error = %err, "failed to send viewer watcher error acknowledgement");
    }
}

pub(super) fn shred_on_error(secure_file: SecureTempFile, context: &str) {
    let temp_path = secure_file.path().to_path_buf();
    if let Err(shred_err) = secure_file.shred_and_remove() {
        warn!(
            path = %temp_path.display(),
            context,
            error = %shred_err,
            "failed to shred temporary preview file"
        );
    }
}

fn spawn_external_viewer(path: &Path) -> io::Result<Child> {
    let commands = open::commands(path);
    let mut last_err = None;
    for mut cmd in commands {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no OS command available to open file",
        )
    }))
}

pub enum HashPoll {
    Pending,
    Ready(String),
    Failed(String),
    Cancelled,
}

pub struct PendingHash {
    cancel: anvilzip_sandbox::CancelHandle,
    rx: std::sync::mpsc::Receiver<anvilzip_types::Result<String>>,
}

impl PendingHash {
    #[must_use]
    pub fn spawn(source: super::ViewSource, ctx: egui::Context) -> Self {
        let cancel = anvilzip_sandbox::CancelHandle::new();
        let worker_cancel = cancel.clone();
        let (tx, rx) = std::sync::mpsc::channel();

        let spawn_res = thread::Builder::new()
            .name("anvilzip-viewer-hash".to_owned())
            .spawn(move || {
                let res = compute_source_sha256(&source, &worker_cancel);
                if tx.send(res).is_err() {
                    warn!("dropped on-demand SHA-256 result because viewer closed");
                }
                ctx.request_repaint();
            });
        if let Err(err) = spawn_res {
            warn!(error = %err, "failed to spawn SHA-256 worker thread");
        }

        Self { cancel, rx }
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    #[must_use]
    pub fn poll(&self) -> HashPoll {
        match self.rx.try_recv() {
            Ok(Ok(hex)) => HashPoll::Ready(hex),
            Ok(Err(AnvilZipError::Io(err))) if err.kind() == io::ErrorKind::Interrupted => {
                HashPoll::Cancelled
            }
            Ok(Err(err)) => HashPoll::Failed(err.to_string()),
            Err(std::sync::mpsc::TryRecvError::Empty) => HashPoll::Pending,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                HashPoll::Failed("SHA-256 worker stopped unexpectedly".to_owned())
            }
        }
    }
}

impl Drop for PendingHash {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn compute_source_sha256(
    source: &super::ViewSource,
    cancel: &anvilzip_sandbox::CancelHandle,
) -> Result<String> {
    match source {
        super::ViewSource::Local { path } => {
            let mut file = std::fs::File::open(path)?;
            super::compute_sha256_reader(&mut file, Some(cancel))
        }
        super::ViewSource::Archive {
            archive_path,
            format,
            entry_path,
            password,
        } => {
            let temp_dir = anvilzip_sandbox::SecureTempDir::new()?;
            let broker = anvilzip_sandbox::Broker::new(anvilzip_sandbox::SandboxConfig::default());
            let policy = anvilzip_guard::ExtractionPolicy::default();
            broker.extract_one_with_progress(
                archive_path,
                *format,
                entry_path,
                temp_dir.path(),
                &policy,
                password.clone(),
                Some(cancel),
                |_| {},
            )?;
            let secure_file = temp_dir.track_existing_file(entry_path)?;
            drop(temp_dir);

            let hash_res = std::fs::File::open(secure_file.path())
                .map_err(AnvilZipError::Io)
                .and_then(|mut f| super::compute_sha256_reader(&mut f, Some(cancel)));
            match hash_res {
                Ok(hex) => {
                    secure_file.shred_and_remove()?;
                    Ok(hex)
                }
                Err(err) => {
                    shred_on_error(secure_file, "on-demand SHA-256 error");
                    Err(err)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn viewer_watch_request_and_ack_roundtrip() {
        let req = ViewerWatchRequest {
            file_path: PathBuf::from("secret_dir/report.pdf"),
            dir_path: Some(PathBuf::from("secret_dir")),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).expect("write request frame");
        let mut cursor = Cursor::new(buf);
        let decoded: ViewerWatchRequest = read_frame(&mut cursor).expect("read request frame");
        assert_eq!(decoded, req);

        assert!(parse_watch_ack("ok").is_ok());
        let err = parse_watch_ack("err:viewer failed").expect_err("err prefix must fail");
        assert!(err.to_string().contains("viewer failed"));
        let bad = parse_watch_ack("unexpected").expect_err("unknown ack must fail");
        assert!(matches!(bad, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::InvalidData));
    }
}
