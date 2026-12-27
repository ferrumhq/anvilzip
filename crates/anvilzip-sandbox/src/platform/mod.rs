#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(windows)]
pub(crate) mod windows;

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anvilzip_types::Result;

use crate::ipc::{SandboxPolicy, SandboxStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeSpace {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Queries total and caller-available free space on the volume containing `path`.
///
/// # Errors
///
/// Returns [`io::Error`] if the OS volume query fails or `path` is inaccessible.
pub fn query_volume_space(path: &Path) -> io::Result<VolumeSpace> {
    #[cfg(windows)]
    {
        windows::query_volume_space(path)
    }
    #[cfg(target_os = "linux")]
    {
        linux::query_volume_space(path)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        drop(path);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume space query is supported on Windows and Linux",
        ))
    }
}

pub struct SpawnedWorker {
    pub stdin: File,
    pub stdout: File,
    pub inherited_handles: Vec<(PathBuf, u64)>,
    pub status: SandboxStatus,
    inner: PlatformWorker,
}

impl SpawnedWorker {
    pub(crate) fn killer(&self) -> Option<WorkerKiller> {
        self.inner.killer()
    }

    /// Closes the IPC pipes, waits up to `grace` for the worker to exit and returns its exit code.
    ///
    /// # Errors
    ///
    /// Returns [`anvilzip_types::AnvilZipError::Io`] if waiting on the process fails, or with
    /// [`io::ErrorKind::TimedOut`] after killing and reaping a worker that outlived `grace`.
    pub fn wait_timeout(self, grace: Duration) -> Result<i32> {
        drop(self.stdin);
        drop(self.stdout);
        self.inner.wait_timeout(grace)
    }

    /// Forcefully terminates the sandboxed worker process and waits for it to exit,
    /// closing IPC pipes beforehand so a blocked worker cannot deadlock the broker.
    ///
    /// # Errors
    ///
    /// Returns [`anvilzip_types::AnvilZipError::Io`] if waiting on the process fails.
    pub fn terminate_and_wait(self) -> Result<i32> {
        drop(self.stdin);
        drop(self.stdout);
        self.inner.terminate_and_wait()
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn worker_exit_timeout_error(grace: Duration) -> anvilzip_types::AnvilZipError {
    anvilzip_types::AnvilZipError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("sandbox worker did not exit within {grace:?} after replying and was killed"),
    ))
}

/// Spawns `executable` with `args` under OS-level process isolation configured by `policy`.
///
/// # Errors
///
/// Returns [`anvilzip_types::AnvilZipError::Io`] if creating sandbox primitives or spawning
/// the child process fails.
pub fn spawn_sandboxed_worker(
    executable: &Path,
    args: &[String],
    policy: &SandboxPolicy,
) -> Result<SpawnedWorker> {
    #[cfg(windows)]
    {
        windows::spawn_sandboxed_worker(executable, args, policy)
    }
    #[cfg(target_os = "linux")]
    {
        linux::spawn_sandboxed_worker(executable, args, policy)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        drop((executable, args, policy));
        Err(anvilzip_types::AnvilZipError::UnsupportedFormat(
            "OS sandbox is supported on Windows and Linux".to_owned(),
        ))
    }
}

/// Applies in-process sandbox restrictions inside the worker process before any archive
/// bytes are opened or parsed, and returns the active kernel enforcement status.
///
/// # Errors
///
/// Returns [`anvilzip_types::AnvilZipError::Io`] if applying required OS restrictions fails.
pub fn apply_worker_sandbox(policy: &SandboxPolicy) -> Result<SandboxStatus> {
    #[cfg(windows)]
    {
        Ok(windows::apply_worker_sandbox(policy))
    }
    #[cfg(target_os = "linux")]
    {
        linux::apply_worker_sandbox(policy)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        drop(policy);
        Err(anvilzip_types::AnvilZipError::UnsupportedFormat(
            "OS sandbox is supported on Windows and Linux".to_owned(),
        ))
    }
}

#[cfg(windows)]
type PlatformWorker = windows::WindowsWorkerHandle;
#[cfg(windows)]
pub(crate) use windows::WorkerKiller;

#[cfg(target_os = "linux")]
type PlatformWorker = linux::LinuxWorkerHandle;
#[cfg(target_os = "linux")]
pub(crate) use linux::WorkerKiller;

#[cfg(not(any(windows, target_os = "linux")))]
struct PlatformWorker;

#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) struct WorkerKiller;

#[cfg(not(any(windows, target_os = "linux")))]
impl WorkerKiller {
    pub(crate) fn kill(&self) {}
}

#[cfg(not(any(windows, target_os = "linux")))]
impl PlatformWorker {
    fn killer(&self) -> Option<WorkerKiller> {
        None
    }

    fn wait_timeout(self, _grace: Duration) -> Result<i32> {
        Ok(0)
    }

    fn terminate_and_wait(self) -> Result<i32> {
        Ok(0)
    }
}
