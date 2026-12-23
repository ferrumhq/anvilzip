use std::ffi::OsStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HLOCAL, LocalFree,
    WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
    SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_FLAGS, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
    AclSizeInformation, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
    INHERIT_ONLY_ACE, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
};

use super::super::{OwnedHandle, to_wide_null};

const DACL_MUTEX_NAME: &str = r"Local\AnvilZip.AclLock";

pub(super) struct LocalMem(pub(super) HLOCAL);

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

pub(super) struct NamedDaclLock {
    handle: OwnedHandle,
}

impl NamedDaclLock {
    pub(super) fn acquire() -> Result<Self> {
        Self::acquire_named(DACL_MUTEX_NAME)
    }

    pub(super) fn acquire_named(name: &str) -> Result<Self> {
        let wide = to_wide_null(OsStr::new(name));
        // SAFETY: `wide` is NUL-terminated; `Local\` scopes the mutex to this logon session.
        let handle = OwnedHandle::new(unsafe { CreateMutexW(null(), 0, wide.as_ptr()) })?;
        // SAFETY: `handle` is a valid mutex handle owned by this function.
        match unsafe { WaitForSingleObject(handle.raw(), INFINITE) } {
            WAIT_OBJECT_0 => Ok(Self { handle }),
            WAIT_ABANDONED => {
                warn!(
                    mutex = name,
                    "acquired abandoned inter-process DACL mutex after previous owner crashed"
                );
                Ok(Self { handle })
            }
            _ => Err(AnvilZipError::Io(io::Error::last_os_error())),
        }
    }
}

impl Drop for NamedDaclLock {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is owned by the current thread after `WaitForSingleObject`.
        if unsafe { ReleaseMutex(self.handle.raw()) } == 0 {
            warn!(
                error = %io::Error::last_os_error(),
                "failed to release inter-process DACL mutex"
            );
        }
    }
}

pub(super) fn modify_path_ace(
    path: &Path,
    sid: PSID,
    rights: u32,
    inheritance: ACE_FLAGS,
    grant: bool,
) -> Result<()> {
    let _dacl_lock = NamedDaclLock::acquire()?;
    let mut wide = to_wide_null(path.as_os_str());
    let (old_dacl, _sd_guard) = read_path_dacl(wide.as_ptr())?;
    apply_path_ace(&mut wide, old_dacl, sid, rights, inheritance, grant)
        .map_err(|rc| AnvilZipError::Io(io::Error::from_raw_os_error(rc.cast_signed())))
}

pub(super) fn read_path_dacl(wide: *const u16) -> Result<(*mut ACL, LocalMem)> {
    let mut old_dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `wide` is NUL-terminated; `sd` is returned wrapped in `LocalMem` for `LocalFree`.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide,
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
        return Err(AnvilZipError::Io(io::Error::from_raw_os_error(
            rc.cast_signed(),
        )));
    }
    Ok((old_dacl, LocalMem(sd)))
}

pub(super) fn apply_path_ace(
    wide: &mut [u16],
    old_dacl: *mut ACL,
    sid: PSID,
    rights: u32,
    inheritance: ACE_FLAGS,
    grant: bool,
) -> std::result::Result<(), u32> {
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
    // SAFETY: `ea` points to a valid SID and `old_dacl` stays live via caller's `LocalMem`.
    let acl_rc = unsafe { SetEntriesInAclW(1, &raw const ea, old_dacl, &raw mut new_dacl) };
    if acl_rc != ERROR_SUCCESS {
        return Err(acl_rc);
    }
    let _dacl_guard = LocalMem(new_dacl.cast());

    // SAFETY: `wide` is NUL-terminated and `new_dacl` is owned by `_dacl_guard`.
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
        return Err(set_rc);
    }
    Ok(())
}

fn expand_generic_file_rights(mask: u32) -> u32 {
    let mut out = mask;
    if (mask & GENERIC_ALL) != 0 {
        out |= FILE_ALL_ACCESS;
    }
    if (mask & GENERIC_READ) != 0 {
        out |= FILE_GENERIC_READ;
    }
    if (mask & GENERIC_WRITE) != 0 {
        out |= FILE_GENERIC_WRITE;
    }
    if (mask & GENERIC_EXECUTE) != 0 {
        out |= FILE_GENERIC_EXECUTE;
    }
    out
}

pub(super) fn dacl_grants_rights(dacl: *const ACL, sid: PSID, required: u32) -> Result<bool> {
    if dacl.is_null() {
        return Ok(true);
    }
    // SAFETY: `ACL_SIZE_INFORMATION` is a plain C POD struct populated by `GetAclInformation`.
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    let info_size = u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0);
    // SAFETY: `dacl` is a valid ACL owned by the caller's security descriptor.
    if unsafe { GetAclInformation(dacl, (&raw mut info).cast(), info_size, AclSizeInformation) }
        == 0
    {
        return Err(AnvilZipError::Io(io::Error::last_os_error()));
    }

    let mut granted = 0u32;
    let mut denied = 0u32;
    for idx in 0..info.AceCount {
        let mut ace_ptr = null_mut();
        // SAFETY: `idx < info.AceCount` and `dacl` is valid.
        if unsafe { GetAce(dacl, idx, &raw mut ace_ptr) } == 0 {
            return Err(AnvilZipError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `GetAce` returns a pointer to an `ACE_HEADER` within `dacl`.
        let header = unsafe { ace_ptr.cast::<ACE_HEADER>().read_unaligned() };
        if (u32::from(header.AceFlags) & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        let ace_type = u32::from(header.AceType);
        if ace_type == ACCESS_ALLOWED_ACE_TYPE
            && usize::from(header.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>()
        {
            // SAFETY: `header.AceType` and `header.AceSize` validate `ACCESS_ALLOWED_ACE`.
            let (mask, ace_sid) = unsafe {
                let ace = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
                ((*ace).Mask, (&raw const (*ace).SidStart).cast_mut().cast())
            };
            // SAFETY: Both SIDs are valid pointers (`ace_sid` inside `dacl`, `sid` from caller).
            if unsafe { EqualSid(ace_sid, sid) } != 0 {
                granted |= expand_generic_file_rights(mask) & !denied;
            }
        } else if ace_type == ACCESS_DENIED_ACE_TYPE
            && usize::from(header.AceSize) >= size_of::<ACCESS_DENIED_ACE>()
        {
            // SAFETY: `header.AceType` and `header.AceSize` validate `ACCESS_DENIED_ACE`.
            let (mask, ace_sid) = unsafe {
                let ace = ace_ptr.cast::<ACCESS_DENIED_ACE>();
                ((*ace).Mask, (&raw const (*ace).SidStart).cast_mut().cast())
            };
            // SAFETY: Both SIDs are valid pointers (`ace_sid` inside `dacl`, `sid` from caller).
            if unsafe { EqualSid(ace_sid, sid) } != 0 {
                denied |= expand_generic_file_rights(mask);
            }
        }
    }
    Ok((granted & required) == required)
}
