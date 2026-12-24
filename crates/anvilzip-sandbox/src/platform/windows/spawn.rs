use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::rc::Rc;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::{SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW,
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute,
};

use super::acl::{TempAclGrant, ensure_executable_ace};
use super::appcontainer::AppContainerIdentity;
use super::job::create_sandbox_job;
use super::{OwnedHandle, WindowsWorkerHandle, to_wide_null};
use crate::ipc::{SandboxPolicy, SandboxStatus};
use crate::platform::SpawnedWorker;

struct ProcThreadAttrList {
    buf: Vec<u8>,
    initialized: bool,
}

impl ProcThreadAttrList {
    fn new(attribute_count: u32) -> io::Result<Self> {
        let mut size: usize = 0;
        // SAFETY: Querying required byte size for `InitializeProcThreadAttributeList`.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &raw mut size);
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; size];
        // SAFETY: `buf` is sized to `size` bytes as requested by the OS.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buf.as_mut_ptr().cast(),
                attribute_count,
                0,
                &raw mut size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            buf,
            initialized: true,
        })
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    fn update(
        &mut self,
        attribute: usize,
        value: *const core::ffi::c_void,
        size: usize,
    ) -> io::Result<()> {
        // SAFETY: `self.buf` holds an initialized attribute list; caller keeps `value` alive
        // until `CreateProcessW` returns.
        let ok = unsafe {
            UpdateProcThreadAttribute(self.as_ptr(), 0, attribute, value, size, null_mut(), null())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `self.buf` was initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.as_ptr());
            }
        }
    }
}

pub fn spawn_sandboxed_worker(
    executable: &Path,
    args: &[String],
    policy: &SandboxPolicy,
) -> Result<SpawnedWorker> {
    let identity = Rc::new(AppContainerIdentity::create_for_worker()?);
    ensure_executable_ace(executable)?;

    let mut acl_grants = Vec::with_capacity(policy.write_paths.len());
    for write_dir in &policy.write_paths {
        acl_grants.push(TempAclGrant::grant_directory(
            write_dir,
            Rc::clone(&identity),
        )?);
    }

    let job = create_sandbox_job(policy.memory_limit_bytes)?;
    let (stdin_read, stdin_write) = create_inheritable_pipe(true)?;
    let (stdout_read, stdout_write) = create_inheritable_pipe(false)?;

    let mut opened_read_files: Vec<(PathBuf, OwnedHandle)> =
        Vec::with_capacity(policy.read_paths.len());
    for path in &policy.read_paths {
        opened_read_files.push((path.clone(), open_inheritable_readonly(path)?));
    }

    let mut handle_list: Vec<HANDLE> = Vec::with_capacity(2 + opened_read_files.len());
    handle_list.push(stdin_read.raw());
    handle_list.push(stdout_write.raw());
    let mut inherited_handles = Vec::with_capacity(opened_read_files.len());
    for (path, handle) in &opened_read_files {
        handle_list.push(handle.raw());
        inherited_handles.push((path.clone(), handle.raw() as usize as u64));
    }

    let proc_info = launch_suspended_appcontainer(
        executable,
        args,
        &identity,
        stdin_read.raw(),
        stdout_write.raw(),
        &handle_list,
    )?;

    let process = OwnedHandle::new(proc_info.hProcess)?;
    let thread = OwnedHandle::new(proc_info.hThread)?;

    // Drop child-inherited handles in the broker once duplicated into the child.
    drop(stdin_read);
    drop(stdout_write);
    drop(opened_read_files);

    // SAFETY: `job` and `process` are valid; process is suspended so Job limits apply before code runs.
    if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0 {
        let err = io::Error::last_os_error();
        terminate_on_error(process.raw());
        return Err(AnvilZipError::Io(err));
    }

    // SAFETY: `thread` is the valid primary thread handle returned by `CreateProcessW`.
    if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
        let err = io::Error::last_os_error();
        terminate_on_error(process.raw());
        return Err(AnvilZipError::Io(err));
    }
    drop(thread);

    // SAFETY: `stdin_write` and `stdout_read` are exclusively owned valid Win32 pipe handles.
    let stdin = unsafe { File::from_raw_handle(stdin_write.into_raw()) };
    // SAFETY: `stdout_read` is an exclusively owned valid Win32 pipe handle.
    let stdout = unsafe { File::from_raw_handle(stdout_read.into_raw()) };

    Ok(SpawnedWorker {
        stdin,
        stdout,
        inherited_handles,
        status: SandboxStatus {
            platform: "windows".to_owned(),
            job_object_active: true,
            app_container_active: true,
            restricted_token_active: true,
            low_integrity_active: true,
            landlock_active: false,
            seccomp_active: false,
            landlock_detail: None,
            seccomp_detail: None,
        },
        inner: WindowsWorkerHandle {
            _job: job,
            process,
            _acl_grants: acl_grants,
            _identity: identity,
        },
    })
}

fn launch_suspended_appcontainer(
    executable: &Path,
    args: &[String],
    identity: &AppContainerIdentity,
    stdin_read: HANDLE,
    stdout_write: HANDLE,
    handle_list: &[HANDLE],
) -> Result<PROCESS_INFORMATION> {
    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: identity.as_psid(),
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };

    let ac_token = identity.token();
    let mut attr_list = ProcThreadAttrList::new(if ac_token.is_some() { 1 } else { 2 })?;
    if ac_token.is_none() {
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw mut sec_caps).cast(),
            size_of::<SECURITY_CAPABILITIES>(),
        )?;
    }
    attr_list.update(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        handle_list.as_ptr().cast(),
        std::mem::size_of_val(handle_list),
    )?;

    let app_wide = to_wide_null(executable.as_os_str());
    let mut cmd_wide = build_command_line(executable, args);

    // SAFETY: `STARTUPINFOEXW` and `PROCESS_INFORMATION` are plain C POD structs.
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stdin_read;
    startup.StartupInfo.hStdOutput = stdout_write;
    startup.StartupInfo.hStdError = null_mut();
    startup.lpAttributeList = attr_list.as_ptr();

    // SAFETY: `PROCESS_INFORMATION` is initialized by `CreateProcess*W`.
    let mut proc_info: PROCESS_INFORMATION = unsafe { zeroed() };
    let creation_flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | EXTENDED_STARTUPINFO_PRESENT
        | BELOW_NORMAL_PRIORITY_CLASS;

    let created = if let Some(token) = ac_token {
        // SAFETY: `token` is a valid primary AppContainer token; `app_wide`, `cmd_wide`,
        // `startup`, `attr_list`, and `handle_list` all remain live during the call.
        unsafe {
            CreateProcessAsUserW(
                token,
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                1,
                creation_flags,
                null(),
                null(),
                &raw const startup.StartupInfo,
                &raw mut proc_info,
            )
        }
    } else {
        // SAFETY: `app_wide`, `cmd_wide`, `startup`, `attr_list`, `sec_caps`, `identity`, and
        // `handle_list` all remain live for the duration of `CreateProcessW`.
        unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                1,
                creation_flags,
                null(),
                null(),
                &raw const startup.StartupInfo,
                &raw mut proc_info,
            )
        }
    };
    if created == 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(proc_info)
}

fn terminate_on_error(process: HANDLE) {
    // SAFETY: `process` is a valid process handle owned by the caller.
    if unsafe { TerminateProcess(process, 1) } == 0 {
        warn!(
            error = %io::Error::last_os_error(),
            "TerminateProcess failed while cleaning up worker"
        );
    }
}

fn open_inheritable_readonly(path: &Path) -> Result<OwnedHandle> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let wide = to_wide_null(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated and `sa` requests an inheritable read-only handle.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &raw const sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(OwnedHandle::new(handle)?)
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
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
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
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok((read_h, write_h))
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
