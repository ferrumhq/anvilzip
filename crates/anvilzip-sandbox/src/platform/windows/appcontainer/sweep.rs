use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::ptr::{null, null_mut};

use tracing::warn;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::Isolation::DeleteAppContainerProfile;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::super::{OwnedHandle, to_wide_null};
use super::{APPCONTAINER_PREFIX, PROFILE_LOCK};

const MAPPINGS_SUBKEY: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
const STILL_ACTIVE: u32 = 259;

struct OwnedHkey(HKEY);

impl OwnedHkey {
    fn open(parent: HKEY, subkey: &OsStr) -> std::result::Result<Self, u32> {
        let wide = to_wide_null(subkey);
        let mut hkey: HKEY = null_mut();
        // SAFETY: `parent` is a valid open/predefined HKEY and `wide` is NUL-terminated.
        let rc = unsafe { RegOpenKeyExW(parent, wide.as_ptr(), 0, KEY_READ, &raw mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(rc);
        }
        Ok(Self(hkey))
    }

    const fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW` and is closed once here.
            let rc = unsafe { RegCloseKey(self.0) };
            if rc != ERROR_SUCCESS {
                warn!(
                    rc,
                    "RegCloseKey failed while sweeping AppContainer profiles"
                );
            }
        }
    }
}

/// Deletes ephemeral `AppContainer` profiles left behind by crashed AnvilZip broker processes.
///
/// Profiles belonging to live processes or processes that return `ERROR_ACCESS_DENIED` on
/// `OpenProcess` are never touched. Any registry or deletion error is logged and ignored so
/// worker launch is never blocked.
pub(crate) fn sweep_orphaned_profiles() {
    // Enumerate before deleting so removing subkeys cannot shift `RegEnumKeyExW` indices.
    let candidates = collect_anvilzip_monikers();
    for (moniker, pid) in candidates {
        if !is_process_dead(pid) {
            continue;
        }
        let wide = to_wide_null(OsStr::new(&moniker));
        let _guard = PROFILE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: `wide` is NUL-terminated UTF-16 for `DeleteAppContainerProfile`.
        let hr = unsafe { DeleteAppContainerProfile(wide.as_ptr()) };
        if hr < 0 {
            warn!(
                moniker = %moniker,
                pid,
                hresult = format_args!("0x{:08X}", hr.cast_unsigned()),
                "DeleteAppContainerProfile failed for orphaned worker profile"
            );
        }
    }
}

fn collect_anvilzip_monikers() -> Vec<(String, u32)> {
    let mappings = match OwnedHkey::open(HKEY_CURRENT_USER, OsStr::new(MAPPINGS_SUBKEY)) {
        Ok(k) => k,
        Err(rc) if rc == ERROR_FILE_NOT_FOUND => return Vec::new(),
        Err(rc) => {
            warn!(rc, "failed to open AppContainer Mappings registry key");
            return Vec::new();
        }
    };

    let mut found = Vec::new();
    let mut index: u32 = 0;
    let mut name_buf = [0u16; 260];

    loop {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
        // SAFETY: `mappings` is valid; `name_buf` holds `name_len` UTF-16 code units.
        let rc = unsafe {
            RegEnumKeyExW(
                mappings.raw(),
                index,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS {
            warn!(rc, index, "RegEnumKeyExW failed during AppContainer sweep");
            break;
        }
        index = index.saturating_add(1);

        let subkey_name = OsString::from_wide(&name_buf[..name_len as usize]);
        let subkey = match OwnedHkey::open(mappings.raw(), &subkey_name) {
            Ok(k) => k,
            Err(open_rc) if open_rc == ERROR_FILE_NOT_FOUND => continue,
            Err(open_rc) => {
                warn!(rc = open_rc, "failed to open AppContainer mapping subkey");
                continue;
            }
        };

        if let Some(moniker) = read_reg_sz_value(subkey.raw(), "Moniker")
            && let Some(pid) = parse_ephemeral_moniker_pid(&moniker)
        {
            found.push((moniker, pid));
        }
    }

    found
}

fn read_reg_sz_value(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = to_wide_null(OsStr::new(value_name));
    let mut reg_type: u32 = 0;
    let mut byte_len: u32 = 0;
    // SAFETY: Querying value size with a null output buffer is documented Win32 usage.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            null(),
            &raw mut reg_type,
            null_mut(),
            &raw mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
        return None;
    }
    if reg_type != REG_SZ || !(2..=4096).contains(&byte_len) {
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let mut actual_bytes = u32::try_from(buf.len() * 2).unwrap_or(byte_len);
    // SAFETY: `buf` is allocated with `actual_bytes` bytes for `RegQueryValueExW`.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            null(),
            &raw mut reg_type,
            buf.as_mut_ptr().cast(),
            &raw mut actual_bytes,
        )
    };
    if rc != ERROR_SUCCESS || reg_type != REG_SZ {
        return None;
    }

    let units = (actual_bytes as usize) / 2;
    let slice = &buf[..units.min(buf.len())];
    let trimmed = slice
        .iter()
        .rposition(|&c| c != 0)
        .map_or(&[][..], |end| &slice[..=end]);
    String::from_utf16(trimmed).ok()
}

/// Parses the owner PID from an ephemeral AnvilZip profile moniker
/// (`FerrumHQ.AnvilZip.S.<pid_hex>.<tag_hex>.<seq_hex>`), matching the prefix
/// case-insensitively because Windows may normalize stored monikers to lowercase.
fn parse_ephemeral_moniker_pid(moniker: &str) -> Option<u32> {
    let prefix_len = APPCONTAINER_PREFIX.len();
    let prefix = moniker.get(..prefix_len)?;
    if !prefix.eq_ignore_ascii_case(APPCONTAINER_PREFIX) {
        return None;
    }
    let rest = moniker.get(prefix_len..)?.strip_prefix('.')?;
    let mut parts = rest.split('.');
    let pid_hex = parts.next()?;
    let tag_hex = parts.next()?;
    let seq_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let pid = u32::from_str_radix(pid_hex, 16).ok()?;
    let _tag = u32::from_str_radix(tag_hex, 16).ok()?;
    let _seq = u64::from_str_radix(seq_hex, 16).ok()?;
    if pid == 0 {
        return None;
    }
    Some(pid)
}

pub(crate) fn is_process_dead(pid: u32) -> bool {
    if pid == std::process::id() {
        return false;
    }

    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is safe for any PID.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        let err = io::Error::last_os_error();
        let code = err.raw_os_error().map(i32::cast_unsigned);
        return match code {
            Some(c) if c == ERROR_INVALID_PARAMETER => true,
            Some(c) if c == ERROR_ACCESS_DENIED => false,
            _ => {
                warn!(pid, error = %err, "OpenProcess failed unexpectedly during orphan sweep");
                false
            }
        };
    }

    let Ok(handle) = OwnedHandle::new(raw) else {
        return false;
    };
    let mut exit_code: u32 = 0;
    // SAFETY: `handle` is a valid process handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
    if unsafe { GetExitCodeProcess(handle.raw(), &raw mut exit_code) } == 0 {
        warn!(
            pid,
            error = %io::Error::last_os_error(),
            "GetExitCodeProcess failed during orphan sweep"
        );
        return false;
    }
    exit_code != STILL_ACTIVE
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Isolation::CreateAppContainerProfile;
    use windows_sys::Win32::Security::{FreeSid, PSID};

    use super::super::AppContainerProfile;
    use super::*;

    struct ProfileCleanupGuard(Vec<u16>);

    impl Drop for ProfileCleanupGuard {
        fn drop(&mut self) {
            let _guard = PROFILE_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // SAFETY: `self.0` is a NUL-terminated UTF-16 profile moniker.
            let hr = unsafe { DeleteAppContainerProfile(self.0.as_ptr()) };
            if hr < 0 && hr != -2_147_024_894 {
                warn!(
                    hresult = format_args!("0x{:08X}", hr.cast_unsigned()),
                    "test profile cleanup failed"
                );
            }
        }
    }

    #[test]
    fn parse_ephemeral_moniker_pid_validates_format_and_case() {
        assert_eq!(
            parse_ephemeral_moniker_pid("FerrumHQ.AnvilZip.S.1a2b.deadbeef.0"),
            Some(0x1a2b)
        );
        assert_eq!(
            parse_ephemeral_moniker_pid("ferrumhq.anvilzip.s.abcd.1234.ff"),
            Some(0xabcd)
        );
        assert_eq!(
            parse_ephemeral_moniker_pid("FerrumHQ.AnvilZip.S.0.1.0"),
            None
        );
        assert_eq!(
            parse_ephemeral_moniker_pid("FerrumHQ.AnvilZip.S.1a.2b"),
            None
        );
        assert_eq!(
            parse_ephemeral_moniker_pid("FerrumHQ.AnvilZip.S.1a.2b.3c.extra"),
            None
        );
        assert_eq!(
            parse_ephemeral_moniker_pid("FerrumHQ.AnvilZip.S.zzzz.1.0"),
            None
        );
        assert_eq!(
            parse_ephemeral_moniker_pid("Microsoft.Edge.1a2b.deadbeef.0"),
            None
        );
        // Non-ASCII boundary right at prefix length must return None without panicking.
        assert_eq!(parse_ephemeral_moniker_pid("🔥".repeat(10).as_str()), None);
    }

    #[test]
    fn sweep_orphaned_profiles_deletes_dead_pid_and_preserves_live_pid() {
        // Create a live profile first so the one-shot sweep in `create_ephemeral` finishes
        // before we inject a synthetic orphaned profile for assertion.
        let live_profile = AppContainerProfile::create_ephemeral().expect("create live profile");
        let current_pid = std::process::id();

        let dead_pid = [0x00FE_FFFC_u32, 0x00FD_FFFC, 0x00FC_FFFC, 0x7FFF_FFFC]
            .into_iter()
            .find(|&pid| is_process_dead(pid))
            .expect("find dead PID for orphan profile sweep test");

        let orphan_name = format!("{APPCONTAINER_PREFIX}.{dead_pid:x}.deadbeef.0");
        let orphan_wide = to_wide_null(OsStr::new(&orphan_name));
        let display = to_wide_null(OsStr::new("AnvilZip Orphan Sweep Test"));
        let desc = to_wide_null(OsStr::new("Synthetic orphaned profile for unit test"));
        let mut sid: PSID = null_mut();
        {
            let _guard = PROFILE_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // SAFETY: All wide strings are NUL-terminated; `sid` is a valid out-pointer.
            let hr = unsafe {
                CreateAppContainerProfile(
                    orphan_wide.as_ptr(),
                    display.as_ptr(),
                    desc.as_ptr(),
                    null(),
                    0,
                    &raw mut sid,
                )
            };
            assert!(
                hr >= 0,
                "CreateAppContainerProfile failed: 0x{:08X}",
                hr.cast_unsigned()
            );
        }
        if !sid.is_null() {
            // SAFETY: `sid` was allocated by `CreateAppContainerProfile`.
            unsafe {
                FreeSid(sid);
            }
        }
        let _orphan_cleanup = ProfileCleanupGuard(orphan_wide);

        let before = collect_anvilzip_monikers();
        assert!(
            before
                .iter()
                .any(|(m, p)| *p == dead_pid && m.eq_ignore_ascii_case(&orphan_name)),
            "expected synthetic orphan profile in mappings before sweep: {before:?}"
        );
        assert!(
            before.iter().any(|(_, p)| *p == current_pid),
            "expected live profile in mappings before sweep: {before:?}"
        );

        sweep_orphaned_profiles();

        let after = collect_anvilzip_monikers();
        assert!(
            !after
                .iter()
                .any(|(m, p)| *p == dead_pid && m.eq_ignore_ascii_case(&orphan_name)),
            "expected orphaned dead-PID profile to be removed by sweep: {after:?}"
        );
        assert!(
            after.iter().any(|(_, p)| *p == current_pid),
            "expected live current-PID profile to remain intact after sweep: {after:?}"
        );

        drop(live_profile);
    }
}
