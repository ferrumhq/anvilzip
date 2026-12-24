use std::ffi::{CString, c_void};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;

use crate::ipc::SandboxPolicy;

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

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

pub fn apply_landlock(policy: &SandboxPolicy) -> Result<(bool, Option<String>)> {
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
        return handle_probe_error(io::Error::last_os_error(), policy);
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
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    let ruleset_fd_num = i32::try_from(ruleset_raw)
        .map_err(|_| AnvilZipError::Io(io::Error::other("invalid Landlock ruleset fd")))?;
    // SAFETY: `ruleset_fd_num` is a freshly created, exclusively owned Landlock ruleset fd.
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset_fd_num) };

    for path in &policy.read_paths {
        add_landlock_path_rule(&ruleset, path, false, abi)?;
    }
    for path in &policy.write_paths {
        add_landlock_path_rule(&ruleset, path, true, abi)?;
    }

    // SAFETY: `ruleset` is a valid Landlock ruleset fd and `PR_SET_NO_NEW_PRIVS` is already set.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok((true, None))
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
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Landlock path contains interior NUL byte",
        ))
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated C string opened only as an `O_PATH` reference.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `raw_fd` is a freshly opened, exclusively owned file descriptor.
    let parent_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let path_beneath = LandlockPathBeneathAttr {
        allowed_access: allowed,
        parent_fd: parent_fd.as_raw_fd(),
    };
    // SAFETY: `ruleset` and `path_beneath.parent_fd` are valid open fds for this call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const path_beneath,
            0u32,
        )
    };
    if rc != 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn handle_probe_error(err: io::Error, policy: &SandboxPolicy) -> Result<(bool, Option<String>)> {
    // Querying the Landlock ABI version requires no privileges in Linux; `EPERM` only arises
    // when an outer seccomp filter (such as older container profiles) blocks the syscall.
    if let Some(code) = err.raw_os_error()
        && let Some((errno_name, prefix)) = match code {
            libc::ENOSYS => Some(("ENOSYS", "Landlock LSM unavailable")),
            libc::EOPNOTSUPP => Some(("EOPNOTSUPP", "Landlock LSM unavailable")),
            libc::EPERM => Some(("EPERM", "Landlock LSM blocked by external seccomp policy")),
            _ => None,
        }
    {
        let reason = format!("{prefix} ({errno_name}, errno {code}: {err})");
        let detail = policy.handle_unavailable(reason)?;
        warn!(
            error = %err,
            errno = code,
            "Landlock LSM unavailable; continuing in degraded sandbox mode"
        );
        return Ok((false, detail));
    }
    Err(AnvilZipError::Io(err))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(allow_degraded: bool) -> SandboxPolicy {
        SandboxPolicy {
            memory_limit_bytes: 0,
            read_paths: Vec::new(),
            write_paths: Vec::new(),
            allow_network: false,
            allow_degraded_sandbox: allow_degraded,
        }
    }

    #[test]
    fn probe_unavailable_errnos_fail_closed_and_allow_degraded() {
        for (code, expected_name) in [
            (libc::ENOSYS, "ENOSYS"),
            (libc::EOPNOTSUPP, "EOPNOTSUPP"),
            (libc::EPERM, "EPERM"),
        ] {
            let strict_err =
                handle_probe_error(io::Error::from_raw_os_error(code), &test_policy(false))
                    .unwrap_err();
            assert!(
                matches!(
                    &strict_err,
                    AnvilZipError::SandboxUnavailable { reason } if reason.contains(expected_name)
                ),
                "expected SandboxUnavailable containing {expected_name}, got {strict_err:?}"
            );

            let (active, detail) =
                handle_probe_error(io::Error::from_raw_os_error(code), &test_policy(true))
                    .expect("degraded mode should allow unavailable Landlock");
            assert!(!active);
            let detail = detail.expect("degraded mode should report detail");
            assert!(detail.contains(expected_name), "{detail}");
        }
    }

    #[test]
    fn probe_unexpected_errno_remains_io_error() {
        let err = handle_probe_error(
            io::Error::from_raw_os_error(libc::EINVAL),
            &test_policy(true),
        )
        .unwrap_err();
        assert!(matches!(err, AnvilZipError::Io(_)), "{err:?}");
    }
}
