use std::io;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anvilzip_types::{AnvilZipError, Result};
use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::SystemServices::JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO;
use windows_sys::Win32::System::Threading::INFINITE;

use super::{OwnedHandle, to_wide_null};

const JOB_OBJECT_UILIMIT_ALL_FLAGS: u32 = JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;

pub fn create_sandbox_job(memory_limit_bytes: u64) -> Result<OwnedHandle> {
    // SAFETY: Creating an anonymous Job Object with default security descriptor.
    let job = OwnedHandle::new(unsafe { CreateJobObjectW(null(), null()) })?;

    // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C POD struct.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;

    if memory_limit_bytes > 0 {
        let mem_limit = usize::try_from(memory_limit_bytes).unwrap_or(usize::MAX);
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.ProcessMemoryLimit = mem_limit;
    }

    let limits_size = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0);
    // SAFETY: `job` is valid and `limits` matches `JobObjectExtendedLimitInformation`.
    if unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            limits_size,
        )
    } == 0
    {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }

    let ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL_FLAGS,
    };
    let ui_size = u32::try_from(size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>()).unwrap_or(0);
    // SAFETY: `job` is valid and `ui_limits` matches `JobObjectBasicUIRestrictions`.
    if unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectBasicUIRestrictions,
            (&raw const ui_limits).cast(),
            ui_size,
        )
    } == 0
    {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(job)
}

/// Tracks an external viewer process tree inside a dedicated Job Object using an IOCP
/// until every process in the job exits (`JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`).
pub struct ProcessTreeTracker {
    job: OwnedHandle,
    iocp: OwnedHandle,
}

impl ProcessTreeTracker {
    pub fn track_process(process_handle: HANDLE) -> io::Result<Self> {
        // SAFETY: Creating an anonymous Job Object with default security descriptor.
        let job = OwnedHandle::new(unsafe { CreateJobObjectW(null(), null()) })?;
        // SAFETY: Creating a standalone I/O completion port with `INVALID_HANDLE_VALUE`.
        let iocp = OwnedHandle::new(unsafe {
            CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1)
        })?;
        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: job.raw(),
            CompletionPort: iocp.raw(),
        };
        let assoc_size =
            u32::try_from(size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>()).unwrap_or(0);
        // SAFETY: `job` and `iocp` are valid handles; `assoc` matches the info class.
        if unsafe {
            SetInformationJobObject(
                job.raw(),
                JobObjectAssociateCompletionPortInformation,
                (&raw const assoc).cast(),
                assoc_size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `job` and `process_handle` are valid kernel handles.
        if unsafe { AssignProcessToJobObject(job.raw(), process_handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { job, iocp })
    }

    pub fn wait_until_empty(&self) -> io::Result<()> {
        let expected_key = self.job.raw() as usize;
        loop {
            let mut msg_id: u32 = 0;
            let mut completion_key: usize = 0;
            let mut overlapped = null_mut();
            // SAFETY: `self.iocp` is a valid completion port and all out-pointers are valid.
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    self.iocp.raw(),
                    &raw mut msg_id,
                    &raw mut completion_key,
                    &raw mut overlapped,
                    INFINITE,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if completion_key == expected_key && msg_id == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO {
                return Ok(());
            }
        }
    }
}

/// Waits until no external process holds an open handle to `path`.
///
/// While `ERROR_SHARING_VIOLATION` persists, this waits indefinitely unless `max_wait`
/// expires or `cancel` becomes `true`, so a viewer reading a file for longer than a fixed
/// timeout never has the file shredded underneath it.
pub fn wait_for_exclusive_file_access(
    path: &Path,
    poll_interval: Duration,
    max_wait: Option<Duration>,
    cancel: Option<&AtomicBool>,
) -> io::Result<()> {
    let wide = to_wide_null(path.as_os_str());
    let poll = poll_interval.max(Duration::from_millis(1));
    let deadline = max_wait.map(|limit| Instant::now() + limit);
    loop {
        // SAFETY: `wide` is NUL-terminated; `dwShareMode = 0` probes exclusive access.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            drop(OwnedHandle::new(handle)?);
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        if err.raw_os_error() != Some(ERROR_SHARING_VIOLATION.cast_signed()) {
            return Err(err);
        }
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "cancelled while waiting for external viewer to release temp file",
            ));
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for external viewer to release temp file",
            ));
        }
        std::thread::sleep(poll);
    }
}
