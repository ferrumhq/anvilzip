use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use fastzip_types::{FastZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, FreeSid, GetLengthSid,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, PSID, SECURITY_ATTRIBUTES,
    SECURITY_MANDATORY_LABEL_AUTHORITY, SID_AND_ATTRIBUTES, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemServices::{SE_GROUP_INTEGRITY, SECURITY_MANDATORY_LOW_RID};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, OpenProcessToken, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

use crate::ipc::{SandboxPolicy, SandboxStatus};
use crate::platform::SpawnedWorker;

const JOB_OBJECT_UILIMIT_ALL_FLAGS: u32 = JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;

/// RAII wrapper around a Win32 kernel `HANDLE` that always closes on drop.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    const fn raw(&self) -> HANDLE {
        self.0
    }

    fn into_raw(self) -> HANDLE {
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

/// Keeps the worker process handle and its Job Object handle alive until wait/drop.
/// Dropping the Job Object immediately kills the worker via `KILL_ON_JOB_CLOSE`.
pub struct WindowsWorkerHandle {
    process: OwnedHandle,
    _job: OwnedHandle,
}

impl WindowsWorkerHandle {
    pub fn wait(self) -> Result<i32> {
        // SAFETY: `self.process` is a valid Win32 process handle owned by `self`.
        let wait_res = unsafe { WaitForSingleObject(self.process.raw(), INFINITE) };
        if wait_res != 0 {
            return Err(FastZipError::Io(io::Error::last_os_error()));
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `exit_code` is a valid out-pointer and `self.process` is valid.
        let ok = unsafe { GetExitCodeProcess(self.process.raw(), &raw mut exit_code) };
        if ok == 0 {
            return Err(FastZipError::Io(io::Error::last_os_error()));
        }
        Ok(i32::from_ne_bytes(exit_code.to_ne_bytes()))
    }
}

pub fn spawn_sandboxed_worker(
    executable: &Path,
    args: &[String],
    policy: &SandboxPolicy,
) -> Result<SpawnedWorker> {
    let job = create_sandbox_job(policy.memory_limit_bytes)?;
    let lower_integrity = policy.write_paths.is_empty();
    let (token, low_integrity_applied) = create_restricted_token(lower_integrity)?;

    let (stdin_read, stdin_write) = create_inheritable_pipe(true)?;
    let (stdout_read, stdout_write) = create_inheritable_pipe(false)?;

    let app_wide = to_wide_null(executable.as_os_str());
    let mut cmd_wide = build_command_line(executable, args);

    // SAFETY: `STARTUPINFOW` and `PROCESS_INFORMATION` are plain C POD structs safe to zero-init.
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = stdin_read.raw();
    startup.hStdOutput = stdout_write.raw();
    startup.hStdError = null_mut();

    // SAFETY: `PROCESS_INFORMATION` is a plain C POD struct initialized by `CreateProcessAsUserW`.
    let mut proc_info: PROCESS_INFORMATION = unsafe { zeroed() };

    let creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    // SAFETY: `token`, `app_wide`, `cmd_wide`, `startup`, and `proc_info` are valid for the call;
    // `cmd_wide` is NUL-terminated and mutable as required by `CreateProcessAsUserW`.
    let created = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            app_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            1,
            creation_flags,
            null(),
            null(),
            &raw const startup,
            &raw mut proc_info,
        )
    };
    if created == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }

    let process = OwnedHandle::new(proc_info.hProcess)?;
    let thread = OwnedHandle::new(proc_info.hThread)?;

    // Child ends of the pipes are no longer needed in the broker once inherited.
    drop(stdin_read);
    drop(stdout_write);

    // SAFETY: `job` and `process` are valid handles; the process is still suspended so no
    // worker code can run before Job Object limits take effect.
    let assigned = unsafe { AssignProcessToJobObject(job.raw(), process.raw()) };
    if assigned == 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `process` is a valid suspended process handle owned by this function.
        if unsafe { TerminateProcess(process.raw(), 1) } == 0 {
            warn!(
                error = %io::Error::last_os_error(),
                "TerminateProcess failed while cleaning up suspended worker"
            );
        }
        return Err(FastZipError::Io(err));
    }

    // SAFETY: `thread` is the valid primary thread handle returned by `CreateProcessAsUserW`.
    let prev_suspend = unsafe { ResumeThread(thread.raw()) };
    if prev_suspend == u32::MAX {
        let err = io::Error::last_os_error();
        // SAFETY: `process` is a valid process handle owned by this function.
        if unsafe { TerminateProcess(process.raw(), 1) } == 0 {
            warn!(
                error = %io::Error::last_os_error(),
                "TerminateProcess failed after ResumeThread failure"
            );
        }
        return Err(FastZipError::Io(err));
    }
    drop(thread);

    // SAFETY: `stdin_write` and `stdout_read` are exclusively owned, valid Win32 pipe handles.
    let stdin = unsafe { File::from_raw_handle(stdin_write.into_raw()) };
    // SAFETY: `stdout_read` is an exclusively owned, valid Win32 pipe handle.
    let stdout = unsafe { File::from_raw_handle(stdout_read.into_raw()) };

    Ok(SpawnedWorker {
        stdin,
        stdout,
        status: SandboxStatus {
            platform: "windows".to_owned(),
            job_object_active: true,
            restricted_token_active: true,
            low_integrity_active: low_integrity_applied,
            landlock_active: false,
            seccomp_active: false,
        },
        inner: WindowsWorkerHandle { process, _job: job },
    })
}

pub fn apply_worker_sandbox(_policy: &SandboxPolicy) -> SandboxStatus {
    let mut in_job: i32 = 0;
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `in_job` is a valid out-pointer.
    let job_ok = unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &raw mut in_job) };
    let job_object_active = job_ok != 0 && in_job != 0;

    let low_integrity_active = query_current_token_low_integrity();

    SandboxStatus {
        platform: "windows".to_owned(),
        job_object_active,
        restricted_token_active: job_object_active,
        low_integrity_active,
        landlock_active: false,
        seccomp_active: false,
    }
}

fn create_sandbox_job(memory_limit_bytes: u64) -> Result<OwnedHandle> {
    // SAFETY: Creating an anonymous Job Object with default security descriptor.
    let job = OwnedHandle::new(unsafe { CreateJobObjectW(null(), null()) })?;

    // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C POD struct safe to zero-init.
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
    // SAFETY: `job` is valid and `limits` matches `JobObjectExtendedLimitInformation` and size.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            limits_size,
        )
    };
    if ok == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }

    let ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL_FLAGS,
    };
    let ui_size = u32::try_from(size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>()).unwrap_or(0);
    // SAFETY: `job` is valid and `ui_limits` matches `JobObjectBasicUIRestrictions` and size.
    let ui_ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectBasicUIRestrictions,
            (&raw const ui_limits).cast(),
            ui_size,
        )
    };
    if ui_ok == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }

    Ok(job)
}

fn create_restricted_token(lower_integrity: bool) -> Result<(OwnedHandle, bool)> {
    let mut current_token: HANDLE = null_mut();
    let access = TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle; `current_token` is valid.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &raw mut current_token) };
    if ok == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    let current_token = OwnedHandle::new(current_token)?;

    let mut restricted: HANDLE = null_mut();
    // SAFETY: `current_token` has `TOKEN_DUPLICATE`; passing `DISABLE_MAX_PRIVILEGE` strips
    // all privileges from the new primary token.
    let ok = unsafe {
        CreateRestrictedToken(
            current_token.raw(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &raw mut restricted,
        )
    };
    if ok == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    let restricted = OwnedHandle::new(restricted)?;

    let low_applied = if lower_integrity {
        apply_low_integrity(restricted.raw())?
    } else {
        false
    };
    Ok((restricted, low_applied))
}

fn apply_low_integrity(token: HANDLE) -> Result<bool> {
    let mut sid: PSID = null_mut();
    let authority = SECURITY_MANDATORY_LABEL_AUTHORITY;
    let low_rid = u32::try_from(SECURITY_MANDATORY_LOW_RID).unwrap_or(0x1000);
    // SAFETY: `AllocateAndInitializeSid` allocates a SID freed via `FreeSid` below.
    let ok = unsafe {
        AllocateAndInitializeSid(
            &raw const authority,
            1,
            low_rid,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &raw mut sid,
        )
    };
    if ok == 0 || sid.is_null() {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }

    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: u32::try_from(SE_GROUP_INTEGRITY).unwrap_or(0x20),
        },
    };
    // SAFETY: `sid` was allocated by `AllocateAndInitializeSid` and is non-null.
    let sid_len = unsafe { GetLengthSid(sid) };
    let info_len = u32::try_from(size_of::<TOKEN_MANDATORY_LABEL>())
        .unwrap_or(0)
        .saturating_add(sid_len);

    // SAFETY: `token` has `TOKEN_ADJUST_DEFAULT`, and `label` points to a valid SID for the call.
    let set_ok = unsafe {
        SetTokenInformation(
            token,
            TokenIntegrityLevel,
            (&raw const label).cast(),
            info_len,
        )
    };
    let err = if set_ok == 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };

    // SAFETY: `sid` was allocated by `AllocateAndInitializeSid` and is freed exactly once here.
    unsafe {
        FreeSid(sid);
    }

    if let Some(err) = err {
        return Err(FastZipError::Io(err));
    }
    Ok(true)
}

fn query_current_token_low_integrity() -> bool {
    let mut token: HANDLE = null_mut();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle; `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return false;
    }
    let Ok(token) = OwnedHandle::new(token) else {
        return false;
    };

    let mut needed: u32 = 0;
    // SAFETY: Querying required buffer length with null buffer is documented Win32 usage.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenIntegrityLevel,
            null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 || needed > 4096 {
        return false;
    }

    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is allocated with `needed` bytes and valid for `GetTokenInformation`.
    if unsafe {
        GetTokenInformation(
            token.raw(),
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return false;
    }

    if buf.len() < size_of::<TOKEN_MANDATORY_LABEL>() {
        return false;
    }
    // SAFETY: `GetTokenInformation(TokenIntegrityLevel)` populated `buf` with `TOKEN_MANDATORY_LABEL`.
    let label = unsafe {
        buf.as_ptr()
            .cast::<TOKEN_MANDATORY_LABEL>()
            .read_unaligned()
    };
    if label.Label.Sid.is_null() {
        return false;
    }
    // SAFETY: `label.Label.Sid` points into `buf` and is a valid SID returned by the OS.
    let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
    if count == 0 {
        return false;
    }
    // SAFETY: `count - 1` is a valid sub-authority index for `label.Label.Sid`.
    let rid = unsafe { *GetSidSubAuthority(label.Label.Sid, u32::from(count - 1)) };
    rid <= u32::try_from(SECURITY_MANDATORY_LOW_RID).unwrap_or(0x1000)
}

fn create_inheritable_pipe(child_reads: bool) -> Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let mut read_h: HANDLE = null_mut();
    let mut write_h: HANDLE = null_mut();
    // SAFETY: `read_h`, `write_h`, and `sa` are valid pointers for `CreatePipe`.
    if unsafe { CreatePipe(&raw mut read_h, &raw mut write_h, &raw const sa, 0) } == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    let read_h = OwnedHandle::new(read_h)?;
    let write_h = OwnedHandle::new(write_h)?;

    let broker_end = if child_reads {
        write_h.raw()
    } else {
        read_h.raw()
    };
    // SAFETY: `broker_end` is a valid pipe handle owned by this function.
    if unsafe { SetHandleInformation(broker_end, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    Ok((read_h, write_h))
}

fn to_wide_null(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn build_command_line(executable: &Path, args: &[String]) -> Vec<u16> {
    let mut cmd = String::new();
    push_quoted_arg(&mut cmd, &executable.to_string_lossy());
    for arg in args {
        cmd.push(' ');
        push_quoted_arg(&mut cmd, arg);
    }
    to_wide_null(OsStr::new(&cmd))
}

fn push_quoted_arg(out: &mut String, arg: &str) {
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..=(backslashes * 2) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}
