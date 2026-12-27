mod landlock;
mod seccomp;

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;

use crate::ipc::{SandboxPolicy, SandboxStatus};
use crate::platform::SpawnedWorker;

/// Virtual address space headroom for ELF mappings, thread stacks, and glibc arenas
/// so multithreaded decoders work within `RLIMIT_AS` without false OOM failures.
const LINUX_VAS_HEADROOM_BYTES: u64 = 512 * 1024 * 1024;

pub struct LinuxWorkerHandle {
    child: Option<Child>,
}

impl LinuxWorkerHandle {
    pub(crate) fn killer(&self) -> Option<WorkerKiller> {
        self.child
            .as_ref()
            .and_then(|child| libc::pid_t::try_from(child.id()).ok())
            .filter(|&pid| pid > 0)
            .map(|pid| WorkerKiller { pid })
    }

    pub fn wait_timeout(mut self, grace: Duration) -> Result<i32> {
        // The child stays in `self.child` until reaped so that `Drop` covers every error path.
        let Some(child) = self.child.as_mut() else {
            return Ok(0);
        };
        let started = Instant::now();
        let mut pause = Duration::from_millis(1);
        loop {
            if let Some(status) = child.try_wait()? {
                self.child = None;
                return Ok(status.code().unwrap_or(-1));
            }
            let remaining = grace.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            thread::sleep(pause.min(remaining));
            pause = (pause * 2).min(Duration::from_millis(50));
        }
        if let Err(err) = child.kill()
            && err.kind() != io::ErrorKind::InvalidInput
        {
            warn!(error = %err, "failed to terminate sandbox worker that did not exit");
        }
        child.wait()?;
        self.child = None;
        Err(super::worker_exit_timeout_error(grace))
    }

    pub fn terminate_and_wait(mut self) -> Result<i32> {
        let Some(mut child) = self.child.take() else {
            return Ok(0);
        };
        if let Err(err) = child.kill()
            && err.kind() != io::ErrorKind::InvalidInput
        {
            warn!(error = %err, "failed to terminate sandbox worker");
        }
        let status = child.wait()?;
        Ok(status.code().unwrap_or(-1))
    }
}

pub(crate) struct WorkerKiller {
    pid: libc::pid_t,
}

impl WorkerKiller {
    pub(crate) fn kill(&self) {
        if self.pid <= 0 {
            return;
        }
        // SAFETY: `self.pid` is a live unreaped child PID because `CancelHandle` clears
        // `WorkerKiller` before `child.wait()` runs.
        let rc = unsafe { libc::kill(self.pid, libc::SIGKILL) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                warn!(error = %err, pid = self.pid, "SIGKILL failed on cancelled sandbox worker");
            }
        }
    }
}

impl Drop for LinuxWorkerHandle {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Err(err) = child.kill()
                && err.kind() != io::ErrorKind::InvalidInput
            {
                warn!(error = %err, "failed to terminate abandoned sandbox worker");
            }
            if let Err(err) = child.wait() {
                warn!(error = %err, "failed to reap abandoned sandbox worker");
            }
        }
    }
}

pub fn spawn_sandboxed_worker(
    executable: &Path,
    args: &[String],
    _policy: &SandboxPolicy,
) -> Result<SpawnedWorker> {
    let mut child = Command::new(executable)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| AnvilZipError::Io(io::Error::other("missing worker stdin pipe")))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| AnvilZipError::Io(io::Error::other("missing worker stdout pipe")))?;

    let stdin = File::from(OwnedFd::from(child_stdin));
    let stdout = File::from(OwnedFd::from(child_stdout));

    Ok(SpawnedWorker {
        stdin,
        stdout,
        inherited_handles: Vec::new(),
        status: SandboxStatus {
            platform: "linux".to_owned(),
            job_object_active: false,
            app_container_active: false,
            restricted_token_active: false,
            low_integrity_active: false,
            landlock_active: false,
            seccomp_active: false,
            landlock_detail: None,
            seccomp_detail: None,
        },
        inner: LinuxWorkerHandle { child: Some(child) },
    })
}

pub fn apply_worker_sandbox(policy: &SandboxPolicy) -> Result<SandboxStatus> {
    disable_core_dumps()?;
    apply_address_space_limit(policy.memory_limit_bytes)?;
    set_no_new_privs()?;
    let (landlock_active, landlock_detail) = landlock::apply_landlock(policy)?;
    let (seccomp_active, seccomp_detail) = seccomp::apply_seccomp(policy)?;

    Ok(SandboxStatus {
        platform: "linux".to_owned(),
        job_object_active: false,
        app_container_active: false,
        restricted_token_active: false,
        low_integrity_active: false,
        landlock_active,
        seccomp_active,
        landlock_detail,
        seccomp_detail,
    })
}

fn disable_core_dumps() -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid initialized `libc::rlimit` struct for `RLIMIT_CORE`.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) };
    if rc != 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn apply_address_space_limit(memory_limit_bytes: u64) -> Result<()> {
    if memory_limit_bytes == 0 {
        return Ok(());
    }
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `current` is a valid out-pointer for `getrlimit(RLIMIT_AS)`.
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, &raw mut current) } != 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }

    let desired = memory_limit_bytes.saturating_add(LINUX_VAS_HEADROOM_BYTES);
    let capped = if current.rlim_max == libc::RLIM_INFINITY {
        desired
    } else {
        desired.min(current.rlim_max)
    };
    let limit = libc::rlimit {
        rlim_cur: capped,
        rlim_max: capped,
    };
    // SAFETY: `limit` is initialized and never raises `rlim_max` above its existing hard cap.
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &raw const limit) } != 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn set_no_new_privs() -> Result<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments (1, 0, 0, 0) with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Queries total and unprivileged-available free space on the filesystem containing `path`.
pub fn query_volume_space(path: &Path) -> io::Result<crate::platform::VolumeSpace> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "volume path contains interior NUL byte",
        )
    })?;
    // SAFETY: `libc::statvfs` is a C POD struct zero-initialized before `libc::statvfs` populates it.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is NUL-terminated and `stat` is a valid out-pointer.
    if unsafe { libc::statvfs(c_path.as_ptr(), &raw mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let total_bytes = (stat.f_blocks as u64).saturating_mul(block_size);
    #[allow(clippy::unnecessary_cast)]
    let available_bytes = (stat.f_bavail as u64).saturating_mul(block_size);
    Ok(crate::platform::VolumeSpace {
        total_bytes,
        available_bytes,
    })
}

const RENAME_NOREPLACE: libc::c_uint = 1;

/// Atomically moves `src` to `dst` without overwriting an existing destination.
///
/// Uses Linux `renameat2(RENAME_NOREPLACE)` and falls back to `hard_link` + `remove_file`
/// when the underlying filesystem does not support `RENAME_NOREPLACE`.
pub fn rename_file_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "source path contains interior NUL byte",
        )
    })?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination path contains interior NUL byte",
        )
    })?;

    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_src.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }

    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
    ) {
        std::fs::hard_link(src, dst)?;
        std::fs::remove_file(src)?;
        return Ok(());
    }
    Err(err)
}
