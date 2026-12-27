use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};
use tracing::warn;

mod sweep;
mod wipe;
pub use self::sweep::spawn_stale_temp_sweep;
pub use self::wipe::zeroize_and_remove_file;
use self::wipe::{create_private_dir, create_private_file, is_reparse_point, zeroize_dir_files};

pub const DEFAULT_HANDOFF_GRACE: Duration = Duration::from_millis(1000);
pub const DEFAULT_EXCLUSIVE_POLL_INTERVAL: Duration = Duration::from_millis(50);
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Controls how [`SecureTempFile::watch_and_shred_with_options`] waits for a viewer process
/// and any single-instance handoff host before zeroizing and deleting the file.
#[derive(Debug, Clone)]
pub struct ViewerWatchOptions {
    pub handoff_grace: Duration,
    pub poll_interval: Duration,
    pub max_wait: Option<Duration>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for ViewerWatchOptions {
    fn default() -> Self {
        Self {
            handoff_grace: DEFAULT_HANDOFF_GRACE,
            poll_interval: DEFAULT_EXCLUSIVE_POLL_INTERVAL,
            max_wait: None,
            cancel: None,
        }
    }
}

impl ViewerWatchOptions {
    #[must_use]
    pub const fn with_handoff_grace(mut self, grace: Duration) -> Self {
        self.handoff_grace = grace;
        self
    }

    #[must_use]
    pub const fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    #[must_use]
    pub const fn with_max_wait(mut self, max_wait: Option<Duration>) -> Self {
        self.max_wait = max_wait;
        self
    }

    #[must_use]
    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

#[derive(Debug)]
struct SecureTempDirInner {
    path: PathBuf,
    disarmed: AtomicBool,
}

impl Drop for SecureTempDirInner {
    fn drop(&mut self) {
        if self.disarmed.load(Ordering::SeqCst) {
            return;
        }
        if !zeroize_dir_files(&self.path) {
            warn!(path = %self.path.display(), "secure temp directory was not fully zeroized");
        }
        if let Err(err) = fs::remove_dir_all(&self.path)
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(
                path = %self.path.display(),
                error = %err,
                "failed to remove secure temp directory"
            );
        }
    }
}

/// Private temporary directory for viewing sensitive files from encrypted archives.
///
/// Created with owner-only permissions (Unix `0o700`, Windows protected owner-only DACL).
/// The directory remains alive until both [`SecureTempDir`] and every [`SecureTempFile`]
/// created inside it have been dropped, ensuring files are zeroized before directory removal.
#[derive(Debug)]
pub struct SecureTempDir {
    inner: Arc<SecureTempDirInner>,
}

impl SecureTempDir {
    /// Creates a unique private directory inside the OS temporary directory.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if the directory cannot be created.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        for _ in 0..32 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("anvilzip-sec-{pid}-{nanos:x}-{seq}"));
            match create_private_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        inner: Arc::new(SecureTempDirInner {
                            path: candidate,
                            disarmed: AtomicBool::new(false),
                        }),
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
        }

        Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique secure temp directory",
        )))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Zeroizes the contents, retrying for about 30 seconds while another process still
    /// holds a file, then drops the directory. Blocks; call it off the UI thread.
    ///
    /// Retries never remove the directory tree: a file opened with delete sharing would
    /// disappear without having been overwritten.
    pub fn wipe_with_retries(self) {
        let mut delay = Duration::from_millis(250);
        while !self.inner.disarmed.load(Ordering::SeqCst)
            && !zeroize_dir_files(&self.inner.path)
            && delay <= Duration::from_secs(16)
        {
            std::thread::sleep(delay);
            delay *= 2;
        }
    }

    /// Creates a [`SecureTempFile`] at a validated relative path inside this directory
    /// and writes `contents` to it.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if parent directories or the file cannot be written.
    pub fn write_file(&self, name: &SafeRelativePath, contents: &[u8]) -> Result<SecureTempFile> {
        let dest = name.join_onto(&self.inner.path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut file = create_private_file(&dest)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        Ok(SecureTempFile {
            path: dest,
            shredded: false,
            dir: Some(Arc::clone(&self.inner)),
        })
    }

    /// Wraps a regular file already extracted inside this directory (for example by a
    /// sandboxed worker) so it is zeroized and removed on drop or viewer exit.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::RootEscape`] if canonical resolution escapes `self.path()`,
    /// or [`AnvilZipError::Io`] if `name` does not exist or is not a regular file.
    pub fn track_existing_file(&self, name: &SafeRelativePath) -> Result<SecureTempFile> {
        let dest = name.join_onto(&self.inner.path);
        ensure_regular_file(&dest)?;
        ensure_within_root(&self.inner.path, &dest)?;

        Ok(SecureTempFile {
            path: dest,
            shredded: false,
            dir: Some(Arc::clone(&self.inner)),
        })
    }
}

/// Tracked temporary file whose on-disk contents are overwritten with zeroes (`zeroize`)
/// and removed immediately when [`SecureTempFile::shred_and_remove`] or `Drop` runs.
///
/// Holds a shared reference to its parent [`SecureTempDir`] until the file is shredded so
/// the directory is never removed before this file has been zeroized and unlinked.
#[derive(Debug)]
pub struct SecureTempFile {
    path: PathBuf,
    shredded: bool,
    dir: Option<Arc<SecureTempDirInner>>,
}

impl SecureTempFile {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn dir_path(&self) -> Option<&Path> {
        self.dir.as_deref().map(|d| d.path.as_path())
    }

    #[must_use]
    pub const fn is_shredded(&self) -> bool {
        self.shredded
    }

    /// Disarms automatic shredding and directory cleanup so ownership can be handed off
    /// to another process that has already adopted the file via [`SecureTempFile::adopt_existing`].
    #[must_use]
    pub fn disarm_for_handoff(mut self) -> (PathBuf, Option<PathBuf>) {
        self.shredded = true;
        let dir_path = self.dir.take().map(|dir| {
            dir.disarmed.store(true, Ordering::SeqCst);
            dir.path.clone()
        });
        let file_path = std::mem::take(&mut self.path);
        (file_path, dir_path)
    }

    /// Adopts an existing regular file (and optional owning secure temp directory) handed off
    /// from another process so it is zeroized and removed when the returned handle finishes.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::RootEscape`] if `dir_path` is provided and `file_path`
    /// canonically resolves outside `dir_path`, or [`AnvilZipError::Io`] if `file_path`
    /// does not exist or is not a regular file (or `dir_path` is not a regular directory).
    pub fn adopt_existing(file_path: PathBuf, dir_path: Option<PathBuf>) -> Result<Self> {
        ensure_regular_file(&file_path)?;
        let dir = match dir_path {
            Some(dir_path) => {
                let dir_meta = fs::symlink_metadata(&dir_path)?;
                if dir_meta.file_type().is_symlink()
                    || is_reparse_point(&dir_meta)
                    || !dir_meta.is_dir()
                {
                    return Err(AnvilZipError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "secure temp directory `{}` is not a regular directory",
                            dir_path.display()
                        ),
                    )));
                }
                ensure_within_root(&dir_path, &file_path)?;
                Some(Arc::new(SecureTempDirInner {
                    path: dir_path,
                    disarmed: AtomicBool::new(false),
                }))
            }
            None => None,
        };
        Ok(Self {
            path: file_path,
            shredded: false,
            dir,
        })
    }

    /// Waits for an external viewer `child` process (and on Windows its entire Job Object
    /// process tree plus any single-instance handoff handle) to finish with the file using
    /// [`ViewerWatchOptions::default`], then overwrites the file with zeroes and deletes it.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if waiting on `child` or shredding the file fails.
    pub fn watch_and_shred(&mut self, child: Child) -> Result<std::process::ExitStatus> {
        self.watch_and_shred_with_options(child, &ViewerWatchOptions::default())
    }

    /// Waits for `child` according to `options`, then overwrites the temporary file with
    /// zeroes and deletes it once it is safe to shred.
    ///
    /// On Windows, after `child` and its Job Object process tree exit and `options.handoff_grace`
    /// elapses, this polls until exclusive file access (`wait_for_exclusive_file_access`) is
    /// available before shredding. On Unix, exclusive handle polling is not enforced by the OS,
    /// so retention during single-instance viewer handoff is controlled by `options.handoff_grace`.
    ///
    /// If waiting is cancelled or reaches `options.max_wait` while an external viewer still
    /// holds the file open, this returns an error without shredding the file; the caller
    /// retains ownership of [`SecureTempFile`] and can later call
    /// [`SecureTempFile::shred_and_remove`] once the viewer closes it.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if waiting is interrupted/timed out, waiting on `child`
    /// fails, or shredding fails.
    pub fn watch_and_shred_with_options(
        &mut self,
        mut child: Child,
        options: &ViewerWatchOptions,
    ) -> Result<std::process::ExitStatus> {
        let started_at = Instant::now();

        #[cfg(windows)]
        let tracker = {
            use std::os::windows::io::AsRawHandle;
            match crate::platform::windows::job::ProcessTreeTracker::track_process(
                child.as_raw_handle().cast(),
            ) {
                Ok(t) => Some(t),
                Err(err) => {
                    warn!(
                        error = %err,
                        "failed to attach viewer process to Job Object tracker; falling back to direct wait"
                    );
                    None
                }
            }
        };

        let status_res = child.wait();

        #[cfg(windows)]
        if let Some(tracker) = tracker
            && let Err(err) = tracker.wait_until_empty()
        {
            warn!(
                error = %err,
                "failed waiting for viewer Job Object process tree to exit"
            );
        }

        let remaining_grace = options.handoff_grace.saturating_sub(started_at.elapsed());
        if !remaining_grace.is_zero()
            && let Err(err) = sleep_interruptible(
                remaining_grace,
                options.poll_interval,
                options.cancel.as_deref(),
            )
        {
            warn!(
                path = %self.path.display(),
                error = %err,
                "aborted viewer watch during handoff grace; file remains intact for caller"
            );
            return Err(AnvilZipError::Io(err));
        }

        #[cfg(windows)]
        if let Err(err) = crate::platform::windows::job::wait_for_exclusive_file_access(
            &self.path,
            options.poll_interval,
            options.max_wait,
            options.cancel.as_deref(),
        ) {
            warn!(
                path = %self.path.display(),
                error = %err,
                "external viewer still holds temp file; leaving file intact for caller"
            );
            return Err(AnvilZipError::Io(err));
        }

        let shred_res = self.shred_inner();
        let status = status_res?;
        shred_res?;
        Ok(status)
    }

    /// Overwrites every byte of the file on disk with zeroes, flushes, truncates, and removes it.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if overwriting or removing the file fails.
    pub fn shred_and_remove(mut self) -> Result<()> {
        self.shred_inner()
    }

    fn shred_inner(&mut self) -> Result<()> {
        if self.shredded {
            return Ok(());
        }
        zeroize_and_remove_file(&self.path)?;
        self.shredded = true;
        // Release parent directory ownership now that this file is gone; if `SecureTempDir`
        // and all sibling files have already been dropped, this removes the directory.
        drop(self.dir.take());
        Ok(())
    }
}

impl Drop for SecureTempFile {
    fn drop(&mut self) {
        if !self.shredded
            && let Err(err) = self.shred_inner()
        {
            warn!(
                path = %self.path.display(),
                error = %err,
                "failed to zeroize and remove secure temp file on drop"
            );
        }
    }
}

fn ensure_regular_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "secure temp target `{}` is not a regular file",
                path.display()
            ),
        )));
    }
    Ok(())
}

fn ensure_within_root(root: &Path, path: &Path) -> Result<()> {
    let canonical_root = fs::canonicalize(root)?;
    let canonical_path = fs::canonicalize(path)?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(AnvilZipError::RootEscape {
            root: canonical_root,
            path: canonical_path,
        });
    }
    Ok(())
}

fn sleep_interruptible(
    duration: Duration,
    poll_interval: Duration,
    cancel: Option<&AtomicBool>,
) -> io::Result<()> {
    let deadline = Instant::now() + duration;
    let step = poll_interval.max(Duration::from_millis(1));
    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "cancelled during viewer handoff grace period",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        std::thread::sleep((deadline - now).min(step));
    }
}
