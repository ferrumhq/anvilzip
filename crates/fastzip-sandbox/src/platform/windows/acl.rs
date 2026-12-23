use std::collections::HashSet;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::{LazyLock, Mutex};

use fastzip_types::{FastZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
    SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACE_FLAGS, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetTokenInformation,
    InitializeSecurityDescriptor, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAnyPackageSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::appcontainer::AppContainerProfile;
use super::{OwnedHandle, to_wide_null};

const EXEC_RIGHTS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
const WRITE_DIR_RIGHTS: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;

static GRANTED_EXECUTABLES: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static DACL_MUTEX: Mutex<()> = Mutex::new(());

struct LocalMem(HLOCAL);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 security API requiring `LocalFree`.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Grants Read+Execute on `executable` to `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) once
/// so ephemeral per-session `AppContainer` profiles can launch the worker without mutating
/// the binary DACL on every invocation.
pub fn ensure_executable_ace(executable: &Path) -> Result<()> {
    let mut cache = GRANTED_EXECUTABLES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.contains(executable) {
        return Ok(());
    }
    let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let sid = all_application_packages_sid(&mut sid_buf)?;
    modify_path_ace(executable, sid, EXEC_RIGHTS, NO_INHERITANCE, true)?;
    cache.insert(executable.to_path_buf());
    Ok(())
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
        return Err(FastZipError::Io(io::Error::last_os_error()));
    }
    Ok(buf.as_mut_ptr().cast())
}

/// Temporarily grants a worker's ephemeral `AppContainer` SID write/delete access to a
/// directory and revokes that SID's ACE automatically when dropped.
pub struct TempAclGrant {
    path: PathBuf,
    profile: Rc<AppContainerProfile>,
}

impl TempAclGrant {
    pub fn grant_directory(dir: &Path, profile: Rc<AppContainerProfile>) -> Result<Self> {
        modify_path_ace(
            dir,
            profile.as_psid(),
            WRITE_DIR_RIGHTS,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            true,
        )?;
        Ok(Self {
            path: dir.to_path_buf(),
            profile,
        })
    }
}

impl Drop for TempAclGrant {
    fn drop(&mut self) {
        if let Err(err) = modify_path_ace(
            &self.path,
            self.profile.as_psid(),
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

fn modify_path_ace(
    path: &Path,
    sid: PSID,
    rights: u32,
    inheritance: ACE_FLAGS,
    grant: bool,
) -> Result<()> {
    // Serialize DACL read-modify-write sequences so concurrent workers targeting the same
    // directory do not clobber each other's ACEs.
    let _dacl_lock = DACL_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut wide = to_wide_null(path.as_os_str());
    let mut old_dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();

    // SAFETY: `wide` is NUL-terminated; `sd` is freed via `LocalMem` below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut old_dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(FastZipError::Io(io::Error::from_raw_os_error(
            rc.cast_signed(),
        )));
    }
    let _sd_guard = LocalMem(sd);

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: if grant { GRANT_ACCESS } else { REVOKE_ACCESS },
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    };

    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: `ea` points to a valid SID and `old_dacl` belongs to `sd` which stays live.
    let acl_rc = unsafe { SetEntriesInAclW(1, &raw const ea, old_dacl, &raw mut new_dacl) };
    if acl_rc != ERROR_SUCCESS {
        return Err(FastZipError::Io(io::Error::from_raw_os_error(
            acl_rc.cast_signed(),
        )));
    }
    let _dacl_guard = LocalMem(new_dacl.cast());

    // SAFETY: `wide` is NUL-terminated and `new_dacl` is a valid ACL owned by `_dacl_guard`.
    let set_rc = unsafe {
        SetNamedSecurityInfoW(
            wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if set_rc != ERROR_SUCCESS {
        return Err(FastZipError::Io(io::Error::from_raw_os_error(
            set_rc.cast_signed(),
        )));
    }
    Ok(())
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
