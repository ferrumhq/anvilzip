//! Who opens an extension today, as the Windows shell resolves it.

use std::collections::BTreeSet;
use std::ptr;

use tracing::warn;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{HKEY_CLASSES_ROOT, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::UI::Shell::{
    ASSOCF_INIT_IGNOREUNKNOWN, ASSOCSTR, ASSOCSTR_COMMAND, ASSOCSTR_FRIENDLYAPPNAME,
    ASSOCSTR_PROGID, AssocQueryStringW,
};
use windows_sys::core::HRESULT;

use super::super::{FORMAT_ASSOC_GROUPS, UnownedExtension};
use super::to_wide;

/// `HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)`.
const NO_ASSOCIATION: HRESULT = 0x8007_0483_u32.cast_signed();
/// What Windows records when the user browses to the executable in "Open with".
const OWN_EXE_PROG_ID: &str = r"Applications\anvilzip.exe";
const BUFFER_LEN: u32 = 512;

pub fn unowned_extensions(formats: &BTreeSet<String>) -> Vec<UnownedExtension> {
    FORMAT_ASSOC_GROUPS
        .iter()
        .filter(|group| formats.contains(group.id))
        .flat_map(|group| group.extensions)
        .filter_map(|&extension| {
            let holder = match assoc_string(ASSOCSTR_PROGID, extension) {
                Some(prog_id) if is_own_prog_id(&prog_id) => return None,
                Some(prog_id) => {
                    Some(assoc_string(ASSOCSTR_FRIENDLYAPPNAME, extension).unwrap_or(prog_id))
                }
                None => registered_holder(extension),
            };
            Some(UnownedExtension { extension, holder })
        })
        .collect()
}

/// The app named by the extension's class registration. Windows can report no default for such a
/// type (it asks on the next open), yet claiming the type still overwrites this registration.
fn registered_holder(extension: &str) -> Option<String> {
    let prog_id = class_default(extension)?;
    if is_own_prog_id(&prog_id) {
        return None;
    }
    // A `ProgID` without a command is what an uninstalled app leaves behind.
    assoc_string(ASSOCSTR_COMMAND, &prog_id)?;
    Some(assoc_string(ASSOCSTR_FRIENDLYAPPNAME, &prog_id).unwrap_or(prog_id))
}

fn is_own_prog_id(prog_id: &str) -> bool {
    prog_id.eq_ignore_ascii_case(OWN_EXE_PROG_ID)
        || FORMAT_ASSOC_GROUPS
            .iter()
            .any(|group| prog_id.eq_ignore_ascii_case(group.prog_id))
}

/// `assoc` is an extension or a `ProgID`.
fn assoc_string(what: ASSOCSTR, assoc: &str) -> Option<String> {
    let wide_assoc = to_wide(assoc);
    let mut buffer = [0u16; BUFFER_LEN as usize];
    let mut len = BUFFER_LEN;
    // SAFETY: `wide_assoc` is NUL-terminated, `buffer` holds `len` elements and both outlive the call.
    let status = unsafe {
        AssocQueryStringW(
            ASSOCF_INIT_IGNOREUNKNOWN,
            what,
            wide_assoc.as_ptr(),
            ptr::null(),
            buffer.as_mut_ptr(),
            &raw mut len,
        )
    };
    if status < 0 {
        if status != NO_ASSOCIATION {
            warn!(assoc, what, status, "AssocQueryStringW failed");
        }
        return None;
    }
    utf16_value(&buffer)
}

/// Default value of `HKEY_CLASSES_ROOT\<extension>`, the per-user and per-machine classes merged.
fn class_default(extension: &str) -> Option<String> {
    let subkey = to_wide(extension);
    let mut buffer = [0u16; BUFFER_LEN as usize];
    let mut bytes = BUFFER_LEN * 2;
    // SAFETY: `subkey` is NUL-terminated and `buffer` is writable for `bytes` bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_CLASSES_ROOT,
            subkey.as_ptr(),
            ptr::null(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        if status != ERROR_FILE_NOT_FOUND {
            warn!(extension, status, "cannot read the class registration");
        }
        return None;
    }
    utf16_value(&buffer)
}

fn utf16_value(buffer: &[u16]) -> Option<String> {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..end])).filter(|value| !value.is_empty())
}
