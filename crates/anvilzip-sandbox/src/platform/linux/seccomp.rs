use std::io;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;

use crate::ipc::SandboxPolicy;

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

pub fn apply_seccomp(policy: &SandboxPolicy) -> Result<(bool, Option<String>)> {
    let Some(audit_arch) = AUDIT_ARCH_CURRENT else {
        let reason = format!(
            "seccomp-bpf syscall table is not configured for CPU architecture `{}`",
            std::env::consts::ARCH
        );
        let detail = policy.handle_unavailable(reason)?;
        warn!(
            arch = std::env::consts::ARCH,
            "seccomp-bpf unavailable; continuing in degraded sandbox mode"
        );
        return Ok((false, detail));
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
            AnvilZipError::Io(io::Error::other("seccomp filter exceeds BPF jump range"))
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
        .map_err(|_| AnvilZipError::Io(io::Error::other("seccomp program too large")))?;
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
        if let Some(code) = err.raw_os_error()
            && matches!(code, libc::ENOSYS | libc::EINVAL)
        {
            let errno_name = if code == libc::ENOSYS {
                "ENOSYS"
            } else {
                "EINVAL"
            };
            let reason = format!("seccomp-bpf unavailable ({errno_name}, errno {code}: {err})");
            let detail = policy.handle_unavailable(reason)?;
            warn!(
                error = %err,
                errno = code,
                "seccomp-bpf unavailable; continuing in degraded sandbox mode"
            );
            return Ok((false, detail));
        }
        return Err(AnvilZipError::Io(err));
    }
    Ok((true, None))
}

fn blocked_syscalls(allow_network: bool) -> Vec<u32> {
    // Keep `clone`/`clone3` allowed so multithreaded decoders (`sevenz-rust2`) can spawn threads;
    // block `execve`/`execveat` (+ `fork`/`vfork` on x86_64) to forbid external child processes.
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
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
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
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_socketpair,
        ]);
    }
    raw.into_iter()
        .filter_map(|nr| u32::try_from(nr).ok())
        .collect()
}
