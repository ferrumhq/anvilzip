use std::collections::HashSet;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::{LazyLock, Mutex};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SetEntriesInAclW, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CONTAINER_INHERIT_ACE, CreateWellKnownSid, GetTokenInformation,
    InitializeSecurityDescriptor, NO_INHERITANCE, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WinBuiltinAnyPackageSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::appcontainer::AppContainerIdentity;
use super::{OwnedHandle, to_wide_null};
use crate::qos::{DirEntryKind, visit_dir_entries};

mod dacl;
use dacl::{
    LocalMem, NamedDaclLock, apply_path_ace, dacl_grants_rights, dacl_mentions_sid,
    grant_dir_ace_no_propagate, read_path_dacl, revoke_dir_ace_no_propagate,
    set_path_dacl_no_propagate,
};

const EXEC_RIGHTS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
const WRITE_DIR_RIGHTS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;

static GRANTED_EXECUTABLES: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AceEnsureOutcome {
    AlreadyPresent,
    Granted,
    AccessDeniedIgnored,
}

/// Ensures `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) has Read+Execute on `executable`.
/// Skips modifying the DACL when the ACE is already present (e.g. under `Program Files`)
/// and degrades gracefully on `ERROR_ACCESS_DENIED` so `CreateProcessW` decides access.
pub fn ensure_executable_ace(executable: &Path) -> Result<()> {
    let mut cache = GRANTED_EXECUTABLES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.contains(executable) {
        return Ok(());
    }
    let outcome = ensure_executable_ace_uncached(executable)?;
    if matches!(
        outcome,
        AceEnsureOutcome::AlreadyPresent | AceEnsureOutcome::Granted
    ) {
        cache.insert(executable.to_path_buf());
    }
    Ok(())
}

fn ensure_executable_ace_uncached(executable: &Path) -> Result<AceEnsureOutcome> {
    ensure_executable_ace_with(executable, |wide, old_dacl, sid| {
        apply_path_ace(wide, old_dacl, sid, EXEC_RIGHTS, NO_INHERITANCE, true)
    })
}

fn ensure_executable_ace_with(
    executable: &Path,
    apply_fn: impl FnOnce(&mut [u16], *mut ACL, PSID) -> std::result::Result<(), u32>,
) -> Result<AceEnsureOutcome> {
    let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let sid = all_application_packages_sid(&mut sid_buf)?;
    let mut wide = to_wide_null(executable.as_os_str());
    // Fast read-only check avoids creating/acquiring the inter-process mutex when the ACE
    // is already present (e.g. repeated runs or binaries under `Program Files`).
    {
        let (old_dacl, _sd_guard) = read_path_dacl(wide.as_ptr())?;
        if dacl_grants_rights(old_dacl, sid, EXEC_RIGHTS)? {
            return Ok(AceEnsureOutcome::AlreadyPresent);
        }
    }
    let _dacl_lock = NamedDaclLock::acquire()?;
    let (old_dacl, _sd_guard) = read_path_dacl(wide.as_ptr())?;
    if dacl_grants_rights(old_dacl, sid, EXEC_RIGHTS)? {
        return Ok(AceEnsureOutcome::AlreadyPresent);
    }
    match apply_fn(&mut wide, old_dacl, sid) {
        Ok(()) => Ok(AceEnsureOutcome::Granted),
        Err(rc) if rc == ERROR_ACCESS_DENIED => {
            warn!(
                path = %executable.display(),
                "cannot modify executable DACL (ERROR_ACCESS_DENIED); continuing worker launch"
            );
            Ok(AceEnsureOutcome::AccessDeniedIgnored)
        }
        Err(rc) => Err(AnvilZipError::Io(io::Error::from_raw_os_error(
            rc.cast_signed(),
        ))),
    }
}

fn all_application_packages_sid(buf: &mut [u8; SECURITY_MAX_SID_SIZE as usize]) -> Result<PSID> {
    let mut size = u32::try_from(buf.len()).unwrap_or(SECURITY_MAX_SID_SIZE);
    // SAFETY: `buf` is sized to `SECURITY_MAX_SID_SIZE`, the maximum Win32 SID length.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAnyPackageSid,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }
    Ok(buf.as_mut_ptr().cast())
}

/// Temporarily grants a worker's `AppContainer` SID container-only write/delete access
/// (`CONTAINER_INHERIT_ACE` without `OBJECT_INHERIT_ACE`) to a directory and restores
/// only directory DACLs in `O(D)` when dropped so regular files never inherit the worker SID.
pub struct TempAclGrant {
    path: PathBuf,
    identity: Rc<AppContainerIdentity>,
    original_sd: LocalMem,
    was_empty_on_grant: bool,
}

impl TempAclGrant {
    pub fn grant_directory(dir: &Path, identity: Rc<AppContainerIdentity>) -> Result<Self> {
        let mut was_empty_on_grant = true;
        visit_dir_entries(dir, |_| {
            was_empty_on_grant = false;
            Ok(false)
        })?;

        let wide = to_wide_null(dir.as_os_str());
        let (old_dacl, original_sd) = read_path_dacl(wide.as_ptr())?;
        grant_dir_ace_no_propagate(
            dir,
            old_dacl,
            identity.as_psid(),
            WRITE_DIR_RIGHTS,
            CONTAINER_INHERIT_ACE,
        )?;
        Ok(Self {
            path: dir.to_path_buf(),
            identity,
            original_sd,
            was_empty_on_grant,
        })
    }
}

impl Drop for TempAclGrant {
    fn drop(&mut self) {
        if let Err(err) = set_path_dacl_no_propagate(&self.path, self.original_sd.0) {
            warn!(
                path = %self.path.display(),
                error = %err,
                "failed to restore original DACL on extraction directory"
            );
        }

        let mut stack = vec![self.path.clone()];
        while let Some(dir) = stack.pop() {
            let mut subdirs = Vec::new();
            if let Err(err) = visit_dir_entries(&dir, |entry| {
                if entry.kind == DirEntryKind::Dir {
                    subdirs.push(dir.join(entry.name));
                }
                Ok(true)
            }) {
                warn!(
                    path = %dir.display(),
                    error = %err,
                    "failed to enumerate subdirectories while cleaning temporary AppContainer ACEs"
                );
                continue;
            }

            for subdir in subdirs {
                if self.was_empty_on_grant {
                    if let Err(err) = set_path_dacl_no_propagate(&subdir, self.original_sd.0) {
                        warn!(
                            path = %subdir.display(),
                            error = %err,
                            "failed to restore original DACL on staged subdirectory"
                        );
                    }
                } else {
                    let wide = to_wide_null(subdir.as_os_str());
                    match read_path_dacl(wide.as_ptr()) {
                        Ok((sub_dacl, _sub_sd)) => {
                            match dacl_mentions_sid(sub_dacl, self.identity.as_psid()) {
                                Ok(true) => {
                                    if let Err(err) = revoke_dir_ace_no_propagate(
                                        &subdir,
                                        sub_dacl,
                                        self.identity.as_psid(),
                                        CONTAINER_INHERIT_ACE,
                                    ) {
                                        warn!(
                                            path = %subdir.display(),
                                            error = %err,
                                            "failed to revoke AppContainer ACE from subdirectory"
                                        );
                                    }
                                }
                                Ok(false) => {}
                                Err(err) => {
                                    warn!(
                                        path = %subdir.display(),
                                        error = %err,
                                        "failed to inspect subdirectory DACL for worker SID"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            warn!(
                                path = %subdir.display(),
                                error = %err,
                                "failed to read subdirectory DACL during cleanup"
                            );
                        }
                    }
                }
                stack.push(subdir);
            }
        }
    }
}

/// Creates a directory with a protected owner-only DACL (no inherited ACEs from parent).
pub fn create_owner_only_dir(path: &Path) -> io::Result<()> {
    let mut token = null_mut();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle::new(token)?;

    let mut needed: u32 = 0;
    // SAFETY: Querying required buffer length for `TokenUser`.
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, null_mut(), 0, &raw mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut user_buf = vec![0u8; needed as usize];
    // SAFETY: `user_buf` is allocated with `needed` bytes and remains live until directory creation.
    if unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            user_buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetTokenInformation(TokenUser)` populated `TOKEN_USER` at start of `user_buf`.
    let token_user = unsafe { user_buf.as_ptr().cast::<TOKEN_USER>().read_unaligned() };

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: token_user.User.Sid.cast(),
        },
    };
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: Passing `null()` as `oldacl` creates a fresh DACL containing only the owner ACE.
    let rc = unsafe { SetEntriesInAclW(1, &raw const ea, null(), &raw mut dacl) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let _dacl_guard = LocalMem(dacl.cast());

    // SAFETY: `SECURITY_DESCRIPTOR` is initialized immediately via `InitializeSecurityDescriptor`.
    let mut sd: SECURITY_DESCRIPTOR = unsafe { zeroed() };
    let sd_ptr = (&raw mut sd).cast();
    // SAFETY: `sd_ptr` points to a valid `SECURITY_DESCRIPTOR`.
    if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0
        || unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, dacl, 0) } == 0
        || unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
            == 0
    {
        return Err(io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };
    let wide = to_wide_null(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated and `sa` points to `sd` and `dacl` which remain live.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const sa) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::ptr::null;
    use std::thread;

    use tempfile::TempDir;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{CreateMutexW, INFINITE, WaitForSingleObject};

    use super::*;

    #[test]
    fn ensure_executable_ace_handles_existing_ace_and_access_denied() {
        let dir = TempDir::new().unwrap();
        let worker = dir.path().join("worker.exe");
        fs::write(&worker, b"stub").unwrap();

        let denied = ensure_executable_ace_with(&worker, |_, _, _| Err(ERROR_ACCESS_DENIED))
            .expect("ERROR_ACCESS_DENIED should degrade gracefully");
        assert_eq!(denied, AceEnsureOutcome::AccessDeniedIgnored);

        let granted = ensure_executable_ace_uncached(&worker).expect("grant ACE on temp file");
        assert_eq!(granted, AceEnsureOutcome::Granted);

        let present = ensure_executable_ace_with(&worker, |_, _, _| {
            panic!("must not mutate DACL when ALL APPLICATION PACKAGES already has EXEC_RIGHTS");
        })
        .expect("check existing ACE");
        assert_eq!(present, AceEnsureOutcome::AlreadyPresent);

        let sys_bin = Path::new(r"C:\Windows\System32\cmd.exe");
        if sys_bin.exists() {
            assert_eq!(
                ensure_executable_ace_uncached(sys_bin).expect("inspect protected system binary"),
                AceEnsureOutcome::AlreadyPresent
            );
            ensure_executable_ace(sys_bin).expect("cache protected system binary");
        }
    }

    #[test]
    fn named_dacl_lock_recovers_from_abandoned_mutex() {
        let name = format!(r"Local\AnvilZip.AclLockTest.{}", std::process::id());
        let wide = to_wide_null(OsStr::new(&name));
        // Keep a handle open in the main thread so the kernel mutex survives helper thread exit.
        // SAFETY: `wide` is NUL-terminated for `CreateMutexW`.
        let _keepalive = OwnedHandle::new(unsafe { CreateMutexW(null(), 0, wide.as_ptr()) })
            .expect("create test mutex");

        let helper_name = name.clone();
        thread::spawn(move || {
            let w = to_wide_null(OsStr::new(&helper_name));
            // SAFETY: `w` is NUL-terminated for `CreateMutexW`.
            let h = OwnedHandle::new(unsafe { CreateMutexW(null(), 0, w.as_ptr()) })
                .expect("open test mutex in helper");
            // SAFETY: `h` is a valid mutex handle owned by this thread.
            let rc = unsafe { WaitForSingleObject(h.raw(), INFINITE) };
            assert_eq!(rc, WAIT_OBJECT_0);
            // Exit without calling ReleaseMutex to trigger WAIT_ABANDONED.
        })
        .join()
        .expect("helper thread join");

        let recovered = NamedDaclLock::acquire_named(&name).expect("recover abandoned mutex");
        drop(recovered);
        let reacquired = NamedDaclLock::acquire_named(&name).expect("reacquire after release");
        drop(reacquired);
    }

    #[test]
    fn temp_acl_grant_is_container_only_and_leaves_zero_worker_sid_after_drop() {
        let dir = TempDir::new().expect("tempdir");
        let staging = dir.path().join("staging");
        fs::create_dir(&staging).expect("mkdir staging");

        let identity =
            Rc::new(AppContainerIdentity::create_for_worker().expect("create worker identity"));
        let worker_sid = identity.as_psid();

        let grant =
            TempAclGrant::grant_directory(&staging, Rc::clone(&identity)).expect("grant staging");

        let nested = staging.join("a/b/c");
        fs::create_dir_all(&nested).expect("mkdir nested");
        let root_file = staging.join("root.txt");
        let deep_file = nested.join("deep.txt");
        fs::write(&root_file, b"root").expect("write root");
        fs::write(&deep_file, b"deep").expect("write deep");

        let has_sid = |p: &Path| -> bool {
            let wide = to_wide_null(p.as_os_str());
            let (dacl, _sd) = read_path_dacl(wide.as_ptr()).expect("read dacl");
            dacl_mentions_sid(dacl, worker_sid).expect("check sid")
        };

        assert!(has_sid(&staging), "root staging dir must have worker SID");
        assert!(
            has_sid(&staging.join("a")),
            "nested subdir must inherit worker SID via CONTAINER_INHERIT_ACE"
        );
        assert!(has_sid(&nested), "deep subdir must inherit worker SID");
        assert!(
            !has_sid(&root_file),
            "regular file at root must NOT inherit worker SID"
        );
        assert!(
            !has_sid(&deep_file),
            "regular file in nested dir must NOT inherit worker SID"
        );

        drop(grant);

        assert!(
            !has_sid(&staging),
            "root staging dir must have zero worker SID after drop"
        );
        assert!(
            !has_sid(&staging.join("a")),
            "subdir a must have zero worker SID after drop"
        );
        assert!(
            !has_sid(&staging.join("a/b")),
            "subdir a/b must have zero worker SID after drop"
        );
        assert!(
            !has_sid(&nested),
            "deep subdir must have zero worker SID after drop"
        );
        assert!(!has_sid(&root_file));
        assert!(!has_sid(&deep_file));
    }
}
