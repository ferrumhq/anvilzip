pub mod acl;
pub mod appcontainer;
pub mod job;
pub mod spawn;

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::ptr::null_mut;
use std::rc::Rc;
use std::time::Duration;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_READONLY, GetDiskFreeSpaceExW, MOVEFILE_REPLACE_EXISTING, MoveFileExW,
    SetFileAttributesW,
};
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, INFINITE, TerminateProcess, WaitForSingleObject,
};

use self::acl::TempAclGrant;
use self::appcontainer::{
    AppContainerIdentity, query_current_token_low_integrity, query_is_app_container,
};
pub use self::spawn::spawn_sandboxed_worker;
use crate::ipc::{SandboxPolicy, SandboxStatus};

/// RAII wrapper around a Win32 kernel `HANDLE` that always closes on drop.
pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    pub const fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is a valid, exclusively owned Win32 handle not yet closed.
            let ok = unsafe { CloseHandle(self.0) };
            if ok == 0 {
                warn!(
                    error = %io::Error::last_os_error(),
                    "CloseHandle failed on sandbox handle"
                );
            }
        }
    }
}

/// Keeps the Job Object, worker process, temporary directory ACL grants, and per-worker
/// `AppContainer` identity alive until wait/drop. Field order ensures the Job Object and
/// process close before revoking temporary ACLs, and the identity is released last.
pub struct WindowsWorkerHandle {
    pub(crate) _job: OwnedHandle,
    pub(crate) process: OwnedHandle,
    pub(crate) _acl_grants: Vec<TempAclGrant>,
    pub(crate) _identity: Rc<AppContainerIdentity>,
}

impl WindowsWorkerHandle {
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) const fn killer(&self) -> Option<WorkerKiller> {
        Some(WorkerKiller {
            process: self.process.raw(),
        })
    }

    pub fn wait_timeout(self, grace: Duration) -> Result<i32> {
        // `INFINITE` is `u32::MAX`, so the grace period is clamped below it.
        let millis = u32::try_from(grace.as_millis())
            .unwrap_or(u32::MAX)
            .min(INFINITE - 1);
        // SAFETY: `self.process` is a valid Win32 process handle owned by `self`.
        match unsafe { WaitForSingleObject(self.process.raw(), millis) } {
            WAIT_OBJECT_0 => self.exit_code(),
            WAIT_TIMEOUT => {
                if let Err(err) = self.terminate_and_wait() {
                    warn!(error = %err, "failed to reap sandbox worker that did not exit");
                }
                Err(super::worker_exit_timeout_error(grace))
            }
            _ => Err(AnvilZipError::Io(io::Error::last_os_error())),
        }
    }

    fn exit_code(&self) -> Result<i32> {
        let mut exit_code: u32 = 0;
        // SAFETY: `exit_code` is a valid out-pointer and `self.process` is valid.
        let ok = unsafe { GetExitCodeProcess(self.process.raw(), &raw mut exit_code) };
        if ok == 0 {
            return Err(AnvilZipError::Io(io::Error::last_os_error()));
        }
        Ok(i32::from_ne_bytes(exit_code.to_ne_bytes()))
    }

    pub fn terminate_and_wait(self) -> Result<i32> {
        // SAFETY: `self.process` is a valid Win32 process handle owned by `self`.
        let terminated = unsafe { TerminateProcess(self.process.raw(), 1) };
        if terminated == 0 {
            let err = io::Error::last_os_error();
            // `TerminateProcess` returns `ERROR_ACCESS_DENIED` if the worker already exited.
            if err.raw_os_error() != Some(i32::try_from(ERROR_ACCESS_DENIED).unwrap_or(5)) {
                warn!(error = %err, "TerminateProcess failed on sandbox worker");
            }
        }
        // SAFETY: `self.process` is a valid Win32 process handle owned by `self`.
        let wait_res = unsafe { WaitForSingleObject(self.process.raw(), INFINITE) };
        if wait_res != WAIT_OBJECT_0 {
            return Err(AnvilZipError::Io(io::Error::last_os_error()));
        }
        self.exit_code()
    }
}

pub(crate) struct WorkerKiller {
    process: HANDLE,
}

// SAFETY: Win32 process handles are process-global kernel objects valid across threads,
// and `CancelHandle` clears `WorkerKiller` before `WindowsWorkerHandle` closes the handle.
unsafe impl Send for WorkerKiller {}

impl WorkerKiller {
    pub(crate) fn kill(&self) {
        // SAFETY: `self.process` remains valid and unclosed while held under `CancelHandle`'s mutex.
        let terminated = unsafe { TerminateProcess(self.process, 1) };
        if terminated == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(i32::try_from(ERROR_ACCESS_DENIED).unwrap_or(5)) {
                warn!(error = %err, "TerminateProcess failed on cancelled sandbox worker");
            }
        }
    }
}

pub fn apply_worker_sandbox(_policy: &SandboxPolicy) -> SandboxStatus {
    let mut in_job: i32 = 0;
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `in_job` is a valid out-pointer.
    let job_ok = unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &raw mut in_job) };
    let job_object_active = job_ok != 0 && in_job != 0;

    let app_container_active = query_is_app_container();
    let low_integrity_active = query_current_token_low_integrity();

    SandboxStatus {
        platform: "windows".to_owned(),
        job_object_active,
        app_container_active,
        restricted_token_active: app_container_active,
        low_integrity_active,
        landlock_active: false,
        seccomp_active: false,
        landlock_detail: None,
        seccomp_detail: None,
    }
}

/// Converts an inherited read-only Win32 file handle value passed over IPC into a [`File`].
pub fn file_from_inherited_handle(raw: u64) -> Result<File> {
    let handle = usize::try_from(raw)
        .map_err(|_| AnvilZipError::Io(io::Error::new(io::ErrorKind::InvalidInput, "bad handle")))?
        as HANDLE;
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid inherited archive handle",
        )));
    }
    // SAFETY: `handle` was explicitly inherited into this worker via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
    // and is claimed exactly once per request.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub fn to_wide_null(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

/// Atomically moves `src` to `dst` on the same volume without overwriting an existing destination,
/// preserving NTFS alternate data streams (including `Zone.Identifier`) on `src`.
pub fn rename_file_noreplace(src: &std::path::Path, dst: &std::path::Path) -> io::Result<()> {
    let src_wide = to_wide_null(src.as_os_str());
    let dst_wide = to_wide_null(dst.as_os_str());
    // SAFETY: Both paths are NUL-terminated UTF-16 buffers valid for the duration of the call.
    let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replaces `dst` with `src` on the same volume via `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`,
/// preserving NTFS alternate data streams (including `Zone.Identifier`) on `src`.
pub fn replace_file_atomic(src: &std::path::Path, dst: &std::path::Path) -> io::Result<()> {
    let src_wide = to_wide_null(src.as_os_str());
    let dst_wide = to_wide_null(dst.as_os_str());
    // SAFETY: Both paths are NUL-terminated UTF-16 buffers valid for the duration of the call.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clears `FILE_ATTRIBUTE_READONLY` on `path` given its current Win32 file attributes.
pub fn clear_readonly_attribute(path: &std::path::Path, current_attrs: u32) -> io::Result<()> {
    let wide = to_wide_null(path.as_os_str());
    let new_attrs = current_attrs & !FILE_ATTRIBUTE_READONLY;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path valid for the duration of the call.
    if unsafe { SetFileAttributesW(wide.as_ptr(), new_attrs) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries total and caller-available free space on the volume containing `path`.
pub fn query_volume_space(path: &std::path::Path) -> io::Result<crate::platform::VolumeSpace> {
    let wide = to_wide_null(path.as_os_str());
    let mut available_bytes: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free_bytes: u64 = 0;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path valid for the duration of the call,
    // and all three out-pointers reference initialized local `u64` variables.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut available_bytes,
            &raw mut total_bytes,
            &raw mut total_free_bytes,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(crate::platform::VolumeSpace {
        total_bytes,
        available_bytes,
    })
}
