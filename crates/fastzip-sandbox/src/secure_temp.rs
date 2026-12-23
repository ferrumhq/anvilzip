use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fastzip_types::{FastZipError, Result, SafeRelativePath};
use tracing::warn;
use zeroize::{Zeroize, Zeroizing};

const WIPE_CHUNK_SIZE: usize = 64 * 1024;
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

/// Private temporary directory for viewing sensitive files from encrypted archives.
///
/// Created with owner-only permissions on Unix (`0o700`) and automatically removed on drop.
#[derive(Debug)]
pub struct SecureTempDir {
    path: PathBuf,
}

impl SecureTempDir {
    /// Creates a unique private directory inside the OS temporary directory.
    ///
    /// # Errors
    ///
    /// Returns [`FastZipError::Io`] if the directory cannot be created.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        for _ in 0..32 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("fastzip-sec-{pid}-{nanos:x}-{seq}"));
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(FastZipError::Io(err)),
            }
        }

        Err(FastZipError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique secure temp directory",
        )))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates a [`SecureTempFile`] at a validated relative path inside this directory
    /// and writes `contents` to it.
    ///
    /// # Errors
    ///
    /// Returns [`FastZipError::Io`] if parent directories or the file cannot be written.
    pub fn write_file(&self, name: &SafeRelativePath, contents: &[u8]) -> Result<SecureTempFile> {
        let dest = name.join_onto(&self.path);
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
        })
    }
}

impl Drop for SecureTempDir {
    fn drop(&mut self) {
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

/// Tracked temporary file whose on-disk contents are overwritten with zeroes (`zeroize`)
/// and removed immediately when [`SecureTempFile::shred_and_remove`] or `Drop` runs.
#[derive(Debug)]
pub struct SecureTempFile {
    path: PathBuf,
    shredded: bool,
}

impl SecureTempFile {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn is_shredded(&self) -> bool {
        self.shredded
    }

    /// Waits for an external viewer `child` process (and on Windows its entire Job Object
    /// process tree plus any single-instance handoff handle) to finish with the file using
    /// [`ViewerWatchOptions::default`], then overwrites the file with zeroes and deletes it.
    ///
    /// # Errors
    ///
    /// Returns [`FastZipError::Io`] if waiting on `child` or shredding the file fails.
    pub fn watch_and_shred(&mut self, child: Child) -> Result<std::process::ExitStatus> {
        self.watch_and_shred_with_options(child, &ViewerWatchOptions::default())
    }

    /// Waits for `child` according to `options`, then overwrites the temporary file with
    /// zeroes and deletes it once exclusive access is available.
    ///
    /// If waiting is cancelled or reaches `options.max_wait` while an external viewer still
    /// holds the file open, this returns an error without shredding the file; the caller
    /// retains ownership of [`SecureTempFile`] and can later call
    /// [`SecureTempFile::shred_and_remove`] once the viewer closes it.
    ///
    /// # Errors
    ///
    /// Returns [`FastZipError::Io`] if waiting is interrupted/timed out, waiting on `child`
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
            return Err(FastZipError::Io(err));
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
            return Err(FastZipError::Io(err));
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
    /// Returns [`FastZipError::Io`] if overwriting or removing the file fails.
    pub fn shred_and_remove(mut self) -> Result<()> {
        self.shred_inner()
    }

    fn shred_inner(&mut self) -> Result<()> {
        if self.shredded {
            return Ok(());
        }
        zeroize_and_remove_file(&self.path)?;
        self.shredded = true;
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

/// Overwrites all bytes of `path` with zeroes, syncs, truncates to zero, and deletes `path`.
///
/// # Errors
///
/// Returns [`FastZipError::Io`] if opening, overwriting, or deleting `path` fails.
pub fn zeroize_and_remove_file(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(FastZipError::Io(err)),
    };

    if meta.is_file() {
        let len = meta.len();
        if len > 0 {
            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // Require exclusive access so an external viewer holding the file open
                // fails with ERROR_SHARING_VIOLATION rather than having data overwritten.
                opts.share_mode(0);
            }
            let mut file = opts.open(path)?;
            file.seek(SeekFrom::Start(0))?;

            let mut zeros = Zeroizing::new(vec![0u8; WIPE_CHUNK_SIZE]);
            zeros.as_mut_slice().zeroize();

            let mut remaining = len;
            while remaining > 0 {
                let chunk = usize::try_from(remaining)
                    .unwrap_or(WIPE_CHUNK_SIZE)
                    .min(WIPE_CHUNK_SIZE);
                file.write_all(&zeros[..chunk])?;
                remaining -= chunk as u64;
            }
            file.sync_all()?;
            file.set_len(0)?;
            file.sync_all()?;
        }
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(FastZipError::Io(err)),
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        crate::platform::windows::acl::create_owner_only_dir(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(path)
    }
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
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
