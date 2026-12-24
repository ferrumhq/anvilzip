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
    ACL, CreateWellKnownSid, GetTokenInformation, InitializeSecurityDescriptor, NO_INHERITANCE,
    PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAnyPackageSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::appcontainer::AppContainerIdentity;
use super::{OwnedHandle, to_wide_null};

mod dacl;
use dacl::{
    LocalMem, NamedDaclLock, apply_path_ace, dacl_grants_rights, modify_path_ace, read_path_dacl,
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

/// Temporarily grants a worker's `AppContainer` SID write/delete access to a
/// directory and revokes that SID's ACE automatically when dropped.
pub struct TempAclGrant {
    path: PathBuf,
    identity: Rc<AppContainerIdentity>,
}

impl TempAclGrant {
    pub fn grant_directory(dir: &Path, identity: Rc<AppContainerIdentity>) -> Result<Self> {
        modify_path_ace(
            dir,
            identity.as_psid(),
            WRITE_DIR_RIGHTS,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            true,
        )?;
        Ok(Self {
            path: dir.to_path_buf(),
            identity,
        })
    }
}

impl Drop for TempAclGrant {
    fn drop(&mut self) {
        if let Err(err) = modify_path_ace(
            &self.path,
            self.identity.as_psid(),
            0,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            false,
        ) {
            warn!(
                path = %self.path.display(),
                error = %err,
                "failed to revoke temporary AppContainer ACE from extraction directory"
            );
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
}
