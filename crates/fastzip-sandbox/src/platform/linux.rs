use std::ffi::{CString, c_void};
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use fastzip_types::{FastZipError, Result};
use tracing::warn;

use crate::ipc::{SandboxPolicy, SandboxStatus};
use crate::platform::SpawnedWorker;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_ABI_V1_HANDLED: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_CURRENT: Option<u32> = Some(0xC000_003E);
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_CURRENT: Option<u32> = Some(0xC000_00B7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUDIT_ARCH_CURRENT: Option<u32> = None;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

pub struct LinuxWorkerHandle {
    child: Option<Child>,
}

impl LinuxWorkerHandle {
    pub fn wait(mut self) -> Result<i32> {
        let Some(mut child) = self.child.take() else {
            return Ok(0);
        };
        let status = child.wait()?;
        Ok(status.code().unwrap_or(-1))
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
        .ok_or_else(|| FastZipError::Io(io::Error::other("missing worker stdin pipe")))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| FastZipError::Io(io::Error::other("missing worker stdout pipe")))?;

    let stdin = File::from(OwnedFd::from(child_stdin));
    let stdout = File::from(OwnedFd::from(child_stdout));

    Ok(SpawnedWorker {
        stdin,
        stdout,
        status: SandboxStatus {
            platform: "linux".to_owned(),
            job_object_active: false,
            restricted_token_active: false,
            low_integrity_active: false,
            landlock_active: false,
            seccomp_active: false,
        },
        inner: LinuxWorkerHandle { child: Some(child) },
    })
}

pub fn apply_worker_sandbox(policy: &SandboxPolicy) -> Result<SandboxStatus> {
    disable_core_dumps()?;
    set_no_new_privs()?;
    let landlock_active = apply_landlock(policy)?;
    let seccomp_active = apply_seccomp(policy)?;

    Ok(SandboxStatus {
        platform: "linux".to_owned(),
        job_object_active: false,
        restricted_token_active: false,
        low_integrity_active: false,
        landlock_active,
        seccomp_active,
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
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn set_no_new_privs() -> Result<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments (1, 0, 0, 0) with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn apply_landlock(policy: &SandboxPolicy) -> Result<bool> {
    // SAFETY: Querying Landlock ABI version with NULL attr, size 0, and VERSION flag is
    // documented Linux Landlock UAPI behavior.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
            warn!(error = %err, "Landlock LSM unavailable in running kernel");
            return Ok(false);
        }
        return Err(FastZipError::Io(err));
    }

    let mut handled = LANDLOCK_ABI_V1_HANDLED;
    if abi >= 2 {
        handled |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    // SAFETY: `attr` is a valid `LandlockRulesetAttr` whose size matches the third argument.
    let ruleset_raw = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_raw < 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    let ruleset_fd_num = i32::try_from(ruleset_raw)
        .map_err(|_| FastZipError::Io(io::Error::other("invalid Landlock ruleset fd")))?;
    // SAFETY: `ruleset_fd_num` is a freshly created, exclusively owned Landlock ruleset fd.
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset_fd_num) };

    for path in &policy.read_paths {
        add_landlock_path_rule(&ruleset, path, false, abi)?;
    }
    for path in &policy.write_paths {
        add_landlock_path_rule(&ruleset, path, true, abi)?;
    }

    // SAFETY: `ruleset` is a valid Landlock ruleset fd and `PR_SET_NO_NEW_PRIVS` is already set.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            std::os::fd::AsRawFd::as_raw_fd(&ruleset),
            0u32,
        )
    };
    if rc != 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    Ok(true)
}

fn add_landlock_path_rule(
    ruleset: &OwnedFd,
    path: &Path,
    writable: bool,
    abi: libc::c_long,
) -> Result<()> {
    let is_dir = std::fs::metadata(path)?.is_dir();
    let mut allowed = if is_dir {
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
    } else {
        LANDLOCK_ACCESS_FS_READ_FILE
    };
    if writable {
        allowed |= LANDLOCK_ACCESS_FS_WRITE_FILE;
        if is_dir {
            allowed |= LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_FILE
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG;
        }
        if abi >= 3 {
            allowed |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
    }

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        FastZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Landlock path contains interior NUL byte",
        ))
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated C string opened only as an `O_PATH` reference.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_fd` is a freshly opened, exclusively owned file descriptor.
    let parent_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let path_beneath = LandlockPathBeneathAttr {
        allowed_access: allowed,
        parent_fd: std::os::fd::AsRawFd::as_raw_fd(&parent_fd),
    };
    // SAFETY: `ruleset` and `path_beneath.parent_fd` are valid open fds for this call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            std::os::fd::AsRawFd::as_raw_fd(ruleset),
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const path_beneath,
            0u32,
        )
    };
    if rc != 0 {
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn apply_seccomp(policy: &SandboxPolicy) -> Result<bool> {
    let Some(audit_arch) = AUDIT_ARCH_CURRENT else {
        warn!("seccomp-bpf syscall table is not configured for this CPU architecture");
        return Ok(false);
    };

    let blocked = blocked_syscalls(policy.allow_network);
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);

    let mut filter = Vec::with_capacity(blocked.len() + 6);
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_ARCH_OFFSET,
    });
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: audit_arch,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_NR_OFFSET,
    });

    let total = blocked.len();
    for (idx, nr) in blocked.into_iter().enumerate() {
        let jump_to_deny = u8::try_from(total - idx).map_err(|_| {
            FastZipError::Io(io::Error::other("seccomp filter exceeds BPF jump range"))
        })?;
        filter.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_to_deny,
            jf: 0,
            k: nr,
        });
    }

    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | eperm,
    });

    let prog_len = u16::try_from(filter.len())
        .map_err(|_| FastZipError::Io(io::Error::other("seccomp program too large")))?;
    let prog = SockFprog {
        len: prog_len,
        filter: filter.as_ptr(),
    };

    // SAFETY: `PR_SET_NO_NEW_PRIVS` is enabled and `prog` points to `filter` which stays live
    // for the entire `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)` call.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
            warn!(error = %err, "seccomp-bpf unavailable in running kernel");
            return Ok(false);
        }
        return Err(FastZipError::Io(err));
    }
    Ok(true)
}

fn blocked_syscalls(allow_network: bool) -> Vec<u32> {
    let mut raw: Vec<libc::c_long> = vec![
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        raw.push(libc::SYS_fork);
        raw.push(libc::SYS_vfork);
    }
    if !allow_network {
        raw.extend_from_slice(&[
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_socketpair,
        ]);
    }
    raw.into_iter()
        .filter_map(|nr| u32::try_from(nr).ok())
        .collect()
}
