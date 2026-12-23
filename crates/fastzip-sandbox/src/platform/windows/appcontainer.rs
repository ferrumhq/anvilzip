use std::ffi::OsStr;
use std::io;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use fastzip_types::{FastZipError, Result};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, PSID,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel, TokenIsAppContainer,
};
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_LOW_RID;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{OwnedHandle, to_wide_null};

const APPCONTAINER_NAME: &str = "FerrumHQ.FastZip.Worker";
const APPCONTAINER_DISPLAY: &str = "FastZip Sandbox Worker";
const APPCONTAINER_DESC: &str = "Isolated unprivileged archive parser and extractor";
const HRESULT_ALREADY_EXISTS: i32 = -2_147_024_713; // 0x8007_00B7

static PROFILE_LOCK: Mutex<()> = Mutex::new(());

pub struct AppContainerSid(PSID);

impl AppContainerSid {
    pub fn ensure_profile() -> Result<Self> {
        let _guard = PROFILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let name = to_wide_null(OsStr::new(APPCONTAINER_NAME));
        let display = to_wide_null(OsStr::new(APPCONTAINER_DISPLAY));
        let desc = to_wide_null(OsStr::new(APPCONTAINER_DESC));
        let mut sid: PSID = null_mut();

        // SAFETY: All wide strings are NUL-terminated; `sid` is a valid out-pointer.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                desc.as_ptr(),
                null(),
                0,
                &raw mut sid,
            )
        };
        if hr >= 0 && !sid.is_null() {
            return Ok(Self(sid));
        }
        if hr != HRESULT_ALREADY_EXISTS {
            return Err(FastZipError::Io(io::Error::from_raw_os_error(hr)));
        }

        // SAFETY: `name` is NUL-terminated; `sid` receives a freshly allocated SID freed via `FreeSid`.
        let derive_hr =
            unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid) };
        if derive_hr < 0 || sid.is_null() {
            return Err(FastZipError::Io(io::Error::from_raw_os_error(derive_hr)));
        }
        Ok(Self(sid))
    }

    pub const fn as_psid(&self) -> PSID {
        self.0
    }
}

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName` and is freed once here.
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

pub fn query_is_app_container() -> bool {
    let Some(token) = open_current_token_query() else {
        return false;
    };
    let mut is_ac: u32 = 0;
    let mut returned: u32 = 0;
    let size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `token` has `TOKEN_QUERY`; `is_ac` matches `TokenIsAppContainer` (`DWORD`).
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenIsAppContainer,
            (&raw mut is_ac).cast(),
            size,
            &raw mut returned,
        )
    };
    ok != 0 && is_ac != 0
}

pub fn query_current_token_low_integrity() -> bool {
    let Some(token) = open_current_token_query() else {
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
    // SAFETY: `buf` has `needed` bytes and stays live during `GetTokenInformation`.
    if unsafe {
        GetTokenInformation(
            token.raw(),
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    } == 0
        || buf.len() < size_of::<TOKEN_MANDATORY_LABEL>()
    {
        return false;
    }
    // SAFETY: `GetTokenInformation(TokenIntegrityLevel)` populated `TOKEN_MANDATORY_LABEL`.
    let label = unsafe {
        buf.as_ptr()
            .cast::<TOKEN_MANDATORY_LABEL>()
            .read_unaligned()
    };
    if label.Label.Sid.is_null() {
        return false;
    }
    // SAFETY: `label.Label.Sid` is a valid SID returned by the OS inside `buf`.
    let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
    if count == 0 {
        return false;
    }
    // SAFETY: `count - 1` is a valid sub-authority index.
    let rid = unsafe { *GetSidSubAuthority(label.Label.Sid, u32::from(count - 1)) };
    rid <= u32::try_from(SECURITY_MANDATORY_LOW_RID).unwrap_or(0x1000)
}

fn open_current_token_query() -> Option<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return None;
    }
    OwnedHandle::new(token).ok()
}
