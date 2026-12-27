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
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
#[cfg(target_arch = "x86_64")]
const BPF_JGE: u16 = 0x30;

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
// Low word of `args[0]`; both supported architectures are little-endian.
const SECCOMP_DATA_ARG0_OFFSET: u32 = 16;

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
    let filter = build_filter(audit_arch, std::process::id(), &blocked)?;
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

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(test: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter {
        code: BPF_JMP | test | BPF_K,
        jt,
        jf,
        k,
    }
}

fn build_filter(audit_arch: u32, pid: u32, blocked: &[u32]) -> Result<Vec<SockFilter>> {
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);
    let enosys = u32::try_from(libc::ENOSYS).unwrap_or(38);
    let clone3 = syscall_number(libc::SYS_clone3)?;
    let clone = syscall_number(libc::SYS_clone)?;
    let clone_thread = syscall_number(libc::c_long::from(libc::CLONE_THREAD))?;
    let tgkill = syscall_number(libc::SYS_tgkill)?;
    let load = BPF_LD | BPF_W | BPF_ABS;
    let ret = BPF_RET | BPF_K;

    let mut filter = vec![
        stmt(load, SECCOMP_DATA_ARCH_OFFSET),
        jump(BPF_JEQ, audit_arch, 1, 0),
        stmt(ret, SECCOMP_RET_KILL_PROCESS),
        stmt(load, SECCOMP_DATA_NR_OFFSET),
    ];

    // x32 calls report AUDIT_ARCH_X86_64, so the denylist numbers below would never match them.
    #[cfg(target_arch = "x86_64")]
    filter.extend([
        jump(BPF_JGE, X32_SYSCALL_BIT, 0, 1),
        stmt(ret, SECCOMP_RET_KILL_PROCESS),
    ]);

    filter.extend([
        // `clone3` flags live in user memory; `ENOSYS` makes libc fall back to `clone`.
        jump(BPF_JEQ, clone3, 0, 1),
        stmt(ret, SECCOMP_RET_ERRNO | enosys),
        // Only threads: a child process would outlive the worker and keep its staging access.
        jump(BPF_JEQ, clone, 0, 4),
        stmt(load, SECCOMP_DATA_ARG0_OFFSET),
        jump(BPF_JSET, clone_thread, 0, 1),
        stmt(ret, SECCOMP_RET_ALLOW),
        stmt(ret, SECCOMP_RET_ERRNO | eperm),
        // `abort` and `raise` need `tgkill`, so it stays usable on the worker's own threads.
        jump(BPF_JEQ, tgkill, 0, 4),
        stmt(load, SECCOMP_DATA_ARG0_OFFSET),
        jump(BPF_JEQ, pid, 0, 1),
        stmt(ret, SECCOMP_RET_ALLOW),
        stmt(ret, SECCOMP_RET_ERRNO | eperm),
    ]);

    for (idx, &nr) in blocked.iter().enumerate() {
        let jump_to_deny = u8::try_from(blocked.len() - idx).map_err(|_| {
            AnvilZipError::Io(io::Error::other("seccomp filter exceeds BPF jump range"))
        })?;
        filter.push(jump(BPF_JEQ, nr, jump_to_deny, 0));
    }

    filter.push(stmt(ret, SECCOMP_RET_ALLOW));
    filter.push(stmt(ret, SECCOMP_RET_ERRNO | eperm));
    Ok(filter)
}

fn syscall_number(value: libc::c_long) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| AnvilZipError::Io(io::Error::other("seccomp operand does not fit in 32 bits")))
}

fn blocked_syscalls(allow_network: bool) -> Vec<u32> {
    // `clone`/`clone3` are gated by argument in `build_filter`; `fork`/`vfork` exist only on x86_64.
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
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_pidfd_send_signal,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "x86_64"))]
    const BPF_JGE: u16 = 0x30;
    const ARCH: u32 = AUDIT_ARCH_CURRENT.expect("tests run on a supported architecture");

    fn run(filter: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&nr.to_le_bytes());
        data.extend_from_slice(&arch.to_le_bytes());
        data.extend_from_slice(&0_u64.to_le_bytes());
        data.extend(args.iter().flat_map(|arg| arg.to_le_bytes()));

        let mut acc = 0_u32;
        let mut pc = 0_usize;
        loop {
            let insn = &filter[pc];
            pc += 1;
            let taken = match insn.code {
                code if code == BPF_LD | BPF_W | BPF_ABS => {
                    let at = insn.k as usize;
                    acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                    continue;
                }
                code if code == BPF_RET | BPF_K => return insn.k,
                code if code == BPF_JMP | BPF_JEQ | BPF_K => acc == insn.k,
                code if code == BPF_JMP | BPF_JGE | BPF_K => acc >= insn.k,
                code if code == BPF_JMP | BPF_JSET | BPF_K => acc & insn.k != 0,
                code => panic!("unsupported BPF opcode {code:#x}"),
            };
            pc += usize::from(if taken { insn.jt } else { insn.jf });
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_syscall_numbers_kill_the_process() {
        let filter = build_filter(ARCH, std::process::id(), &blocked_syscalls(false)).unwrap();
        let socket = u32::try_from(libc::SYS_socket).unwrap();
        let read = u32::try_from(libc::SYS_read).unwrap();
        let denied = SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).unwrap();

        assert_eq!(run(&filter, ARCH, read, [0; 6]), SECCOMP_RET_ALLOW);
        assert_eq!(run(&filter, ARCH, socket, [0; 6]), denied);
        assert_eq!(
            run(&filter, ARCH, 0x4000_0000 | socket, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    /// Filters only a fresh thread and its descendants, leaving the test harness unrestricted.
    fn under_filter(probe: impl FnOnce() + Send + 'static) {
        std::thread::spawn(move || {
            super::super::set_no_new_privs().unwrap();
            let policy = SandboxPolicy {
                memory_limit_bytes: 0,
                read_paths: Vec::new(),
                write_paths: Vec::new(),
                allow_network: false,
                allow_degraded_sandbox: false,
            };
            assert!(apply_seccomp(&policy).unwrap().0);
            probe();
        })
        .join()
        .unwrap();
    }

    fn errno_of(rc: libc::c_long) -> Option<i32> {
        (rc == -1)
            .then(io::Error::last_os_error)
            .and_then(|err| err.raw_os_error())
    }

    #[test]
    fn clone_cannot_create_processes_but_threads_still_start() {
        under_filter(|| {
            let zero: libc::c_long = 0;
            let flags = libc::c_long::from(libc::SIGCHLD);
            // SAFETY: a null stack without `CLONE_VM` gives a child its own stack copy, like `fork`.
            let pid = unsafe { libc::syscall(libc::SYS_clone, flags, zero, zero, zero, zero) };
            if pid == 0 {
                // SAFETY: `_exit` is async-signal-safe and never returns into the copied harness.
                unsafe { libc::_exit(0) };
            }
            let clone_errno = errno_of(pid);
            if pid > 0 {
                let child = libc::pid_t::try_from(pid).unwrap();
                // SAFETY: `child` is our own child and a null status pointer is allowed.
                unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
            }
            assert_eq!(clone_errno, Some(libc::EPERM));

            let null = std::ptr::null::<libc::c_void>();
            // SAFETY: the kernel rejects a null `clone_args` of size 0 without creating anything.
            let rc = unsafe { libc::syscall(libc::SYS_clone3, null, zero) };
            assert_eq!(errno_of(rc), Some(libc::ENOSYS));

            assert_eq!(std::thread::spawn(|| 7).join().unwrap(), 7);
        });
    }

    #[test]
    fn signals_cannot_reach_other_processes() {
        under_filter(|| {
            // SAFETY: these getters take no arguments and cannot fail.
            let (pid, parent, tid) = unsafe { (libc::getpid(), libc::getppid(), libc::gettid()) };
            for target in [parent, pid] {
                // SAFETY: signal 0 only checks permission and delivers nothing.
                let rc = unsafe { libc::kill(target, 0) };
                assert_eq!(errno_of(rc.into()), Some(libc::EPERM), "kill({target})");
            }

            let tgkill = |group: libc::pid_t, thread: libc::pid_t| {
                let (group, thread) = (libc::c_long::from(group), libc::c_long::from(thread));
                let signal: libc::c_long = 0;
                // SAFETY: signal 0 only checks permission and delivers nothing.
                unsafe { libc::syscall(libc::SYS_tgkill, group, thread, signal) }
            };
            assert_eq!(tgkill(pid, tid), 0);
            assert_eq!(errno_of(tgkill(parent, parent)), Some(libc::EPERM));
        });
    }
}
