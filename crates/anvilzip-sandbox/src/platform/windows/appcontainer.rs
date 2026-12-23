use std::ffi::OsStr;
use std::io;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    FreeSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, PSID,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel, TokenIsAppContainer,
};
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_LOW_RID;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{OwnedHandle, to_wide_null};

mod sweep;
pub(crate) use self::sweep::sweep_orphaned_profiles;

pub(super) const APPCONTAINER_PREFIX: &str = "FerrumHQ.AnvilZip.S";
const APPCONTAINER_DISPLAY: &str = "AnvilZip Sandbox Worker";
const APPCONTAINER_DESC: &str = "Isolated unprivileged archive parser and extractor";
const HRESULT_ALREADY_EXISTS: i32 = -2_147_024_713; // 0x8007_00B7

pub(super) static PROFILE_LOCK: Mutex<()> = Mutex::new(());
static PROFILE_COUNTER: AtomicU64 = AtomicU64::new(0);
static ORPHAN_SWEEP_ONCE: Once = Once::new();

/// Ephemeral per-worker `AppContainer` profile isolated from all concurrent workers
/// and deleted automatically on drop.
pub struct AppContainerProfile {
    name_wide: Vec<u16>,
    sid: PSID,
}

impl AppContainerProfile {
    pub fn create_ephemeral() -> Result<Self> {
        ORPHAN_SWEEP_ONCE.call_once(sweep_orphaned_profiles);

        let _guard = PROFILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pid = std::process::id();
        let tag = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u32, |d| {
                u32::try_from(d.as_millis() & 0xFFFF_FFFF).unwrap_or(0)
            });
        let display = to_wide_null(OsStr::new(APPCONTAINER_DISPLAY));
        let desc = to_wide_null(OsStr::new(APPCONTAINER_DESC));

        for _ in 0..16 {
            let seq = PROFILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!("{APPCONTAINER_PREFIX}.{pid:x}.{tag:x}.{seq:x}");
            let name_wide = to_wide_null(OsStr::new(&name));
            let mut sid: PSID = null_mut();

            // SAFETY: All wide strings are NUL-terminated; `sid` is a valid out-pointer.
            let hr = unsafe {
                CreateAppContainerProfile(
                    name_wide.as_ptr(),
                    display.as_ptr(),
                    desc.as_ptr(),
                    null(),
                    0,
                    &raw mut sid,
                )
            };
            if hr >= 0 && !sid.is_null() {
                return Ok(Self { name_wide, sid });
            }
            if hr != HRESULT_ALREADY_EXISTS {
                return Err(AnvilZipError::Io(io::Error::from_raw_os_error(hr)));
            }
        }

        Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique ephemeral AppContainer profile",
        )))
    }

    pub const fn as_psid(&self) -> PSID {
        self.sid
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        {
            let _guard = PROFILE_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // SAFETY: `self.name_wide` is NUL-terminated.
            let hr = unsafe { DeleteAppContainerProfile(self.name_wide.as_ptr()) };
            if hr < 0 {
                warn!(
                    hresult = format_args!("0x{:08X}", hr.cast_unsigned()),
                    "DeleteAppContainerProfile failed for ephemeral worker profile"
                );
            }
        }
        if !self.sid.is_null() {
            // SAFETY: `self.sid` was allocated by `CreateAppContainerProfile` and is freed once here.
            unsafe {
                FreeSid(self.sid);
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
