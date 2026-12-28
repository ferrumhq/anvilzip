//! `IFileOperation::MoveItem`, which brings up Explorer's own `Replace or Skip Files` dialog.

use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use anvilzip_types::Result;
use tracing::warn;
use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HWND, RPC_E_CHANGED_MODE};
use windows_sys::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::Shell::{
    COPYENGINE_E_USER_CANCELLED, FOF_NOCONFIRMMKDIR, FileOperation, SHCreateItemFromParsingName,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
use windows_sys::core::{GUID, HRESULT, PCWSTR};

use super::ShellMoveOutcome;
use crate::drag_out::windows::{ComPtr, UnknownVtbl, check_hr};

const IID_IFILEOPERATION: GUID = GUID::from_u128(0x947a_ab5f_0a5c_4c13_b4d6_4bf7_836f_c9f8);
const IID_ISHELLITEM: GUID = GUID::from_u128(0x4382_6d1e_e718_42ee_bc55_a1e2_61c3_7bfe);
/// `MAX_PATH`, terminating NUL included.
const MAX_SHELL_PATH_UNITS: usize = 260;

/// `IFileOperation` up to `PerformOperations`, in `shobjidl_core.h` order.
#[repr(C)]
struct FileOperationVtbl {
    unknown: UnknownVtbl,
    _advise_unadvise: [*const c_void; 2],
    set_operation_flags: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    _progress_and_properties: [*const c_void; 3],
    set_owner_window: unsafe extern "system" fn(*mut c_void, HWND) -> HRESULT,
    _apply_properties_and_rename: [*const c_void; 4],
    move_item: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        PCWSTR,
        *mut c_void,
    ) -> HRESULT,
    _move_items_to_new_item: [*const c_void; 6],
    perform_operations: unsafe extern "system" fn(*mut c_void) -> HRESULT,
}

struct ComApartment;

impl ComApartment {
    /// `None` when this thread already belongs to a multithreaded apartment.
    fn enter() -> Result<Option<Self>> {
        // SAFETY: The reserved pointer is null and the flag is a documented apartment model.
        let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        if hr == RPC_E_CHANGED_MODE {
            return Ok(None);
        }
        check_hr(hr, "CoInitializeEx").map(|()| Some(Self))
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        // SAFETY: Paired with the successful `CoInitializeEx` on this thread.
        unsafe { CoUninitialize() };
    }
}

pub(super) fn move_with_shell_prompt(
    items: &[PathBuf],
    dest_dir: &Path,
) -> Result<ShellMoveOutcome> {
    if !fits_shell_path_limit(items, dest_dir)? {
        warn!(dest = %dest_dir.display(), "paths are too long for the replace dialog");
        return Ok(ShellMoveOutcome::Unavailable);
    }
    let Some(_apartment) = ComApartment::enter()? else {
        warn!("replace dialog needs a single-threaded COM apartment");
        return Ok(ShellMoveOutcome::Unavailable);
    };
    // Nothing moves until `PerformOperations`, so a failed setup can still fall back.
    match queue_moves(items, dest_dir) {
        Ok(operation) => perform(&operation),
        Err(err) => {
            warn!(error = %err, "replace dialog unavailable");
            Ok(ShellMoveOutcome::Unavailable)
        }
    }
}

fn queue_moves(items: &[PathBuf], dest_dir: &Path) -> Result<ComPtr> {
    let mut raw = ptr::null_mut();
    // SAFETY: Both GUIDs are valid for the call and `raw` receives the interface pointer.
    let hr = unsafe {
        CoCreateInstance(
            &FileOperation,
            ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IFILEOPERATION,
            &raw mut raw,
        )
    };
    // SAFETY: On success `raw` is an owned reference to the requested interface.
    let operation = unsafe { ComPtr::from_created(hr, raw, "CoCreateInstance(FileOperation)") }?;
    let this = operation.as_ptr();
    // SAFETY: `operation` was created for `IID_IFILEOPERATION`, whose vtable this describes.
    let vtbl: &FileOperationVtbl = unsafe { operation.vtbl() };

    // SAFETY: `this` is a live `IFileOperation`.
    let hr = unsafe { (vtbl.set_operation_flags)(this, FOF_NOCONFIRMMKDIR) };
    check_hr(hr, "SetOperationFlags")?;
    let owner = own_foreground_window();
    if !owner.is_null() {
        // SAFETY: `this` is live and `owner` is a window of this process.
        let hr = unsafe { (vtbl.set_owner_window)(this, owner) };
        check_hr(hr, "SetOwnerWindow")?;
    }

    let destination = shell_item(dest_dir)?;
    for item in items {
        let source = shell_item(item)?;
        // SAFETY: All three interfaces are live; a null name keeps the source name and a
        // null sink is allowed. The operation takes its own references to the items.
        let hr = unsafe {
            (vtbl.move_item)(
                this,
                source.as_ptr(),
                destination.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
            )
        };
        check_hr(hr, "MoveItem")?;
    }
    Ok(operation)
}

fn perform(operation: &ComPtr) -> Result<ShellMoveOutcome> {
    // SAFETY: `operation` is a live `IFileOperation`, described by this vtable.
    let hr =
        unsafe { (operation.vtbl::<FileOperationVtbl>().perform_operations)(operation.as_ptr()) };
    let win32_cancelled = (0x8007_0000 | ERROR_CANCELLED).cast_signed();
    if hr == COPYENGINE_E_USER_CANCELLED || hr == win32_cancelled {
        return Ok(ShellMoveOutcome::Cancelled);
    }
    check_hr(hr, "PerformOperations")?;
    Ok(ShellMoveOutcome::Completed)
}

fn shell_item(path: &Path) -> Result<ComPtr> {
    let wide = shell_path(path);
    let mut raw = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated, no bind context is passed and `raw` receives the item.
    let hr = unsafe {
        SHCreateItemFromParsingName(
            wide.as_ptr(),
            ptr::null_mut(),
            &IID_ISHELLITEM,
            &raw mut raw,
        )
    };
    // SAFETY: On success `raw` is an owned `IShellItem`.
    unsafe { ComPtr::from_created(hr, raw, "SHCreateItemFromParsingName") }
}

fn own_foreground_window() -> HWND {
    // SAFETY: Takes no arguments and returns a window handle or null.
    let window = unsafe { GetForegroundWindow() };
    let mut process_id = 0;
    if !window.is_null() {
        // SAFETY: `process_id` is a valid out pointer; a stale handle leaves it zero.
        unsafe { GetWindowThreadProcessId(window, &raw mut process_id) };
    }
    // SAFETY: Takes no arguments.
    if process_id == unsafe { GetCurrentProcessId() } {
        window
    } else {
        ptr::null_mut()
    }
}

/// NUL-terminated UTF-16 without the verbatim prefix, which the shell parser rejects.
fn shell_path(path: &Path) -> Vec<u16> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
    let verbatim_unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    let mut out = if let Some(share) = wide.strip_prefix(verbatim_unc.as_slice()) {
        let mut unc: Vec<u16> = r"\\".encode_utf16().collect();
        unc.extend_from_slice(share);
        unc
    } else {
        match wide.strip_prefix(verbatim.as_slice()) {
            Some(rest) if rest.get(1) == Some(&u16::from(b':')) => rest.to_vec(),
            _ => wide,
        }
    };
    out.push(0);
    out
}

/// Whether every staged path and the path it would get in `dest_dir` stay below `MAX_PATH`.
fn fits_shell_path_limit(items: &[PathBuf], dest_dir: &Path) -> Result<bool> {
    let dest_len = shell_path(dest_dir).len() - 1;
    let target_len = |parent: usize, path: &Path| {
        parent + 1 + path.file_name().map_or(0, |n| n.encode_wide().count())
    };
    let mut pending: Vec<(PathBuf, usize)> = items
        .iter()
        .map(|item| (item.clone(), target_len(dest_len, item)))
        .collect();
    while let Some((source, target)) = pending.pop() {
        if shell_path(&source).len() > MAX_SHELL_PATH_UNITS || target >= MAX_SHELL_PATH_UNITS {
            return Ok(false);
        }
        if fs::symlink_metadata(&source)?.is_dir() {
            for entry in fs::read_dir(&source)? {
                let path = entry?.path();
                let child = target_len(target, &path);
                pending.push((path, child));
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn decoded(path: &str) -> String {
        let wide = shell_path(Path::new(path));
        String::from_utf16(&wide[..wide.len() - 1]).unwrap()
    }

    #[test]
    fn shell_paths_lose_only_the_verbatim_prefix() {
        assert_eq!(decoded(r"\\?\C:\data\a.txt"), r"C:\data\a.txt");
        assert_eq!(decoded(r"\\?\UNC\server\share\a"), r"\\server\share\a");
        assert_eq!(decoded(r"C:\data"), r"C:\data");
        assert_eq!(decoded(r"\\?\Volume{0}\a"), r"\\?\Volume{0}\a");
    }

    #[test]
    fn long_source_or_future_target_is_refused() {
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let staged = root.join("staged");
        fs::create_dir(&staged).unwrap();
        fs::write(staged.join("a.txt"), b"a").unwrap();
        let items = [staged];

        assert!(fits_shell_path_limit(&items, &root).unwrap());
        let deep = root.join("d".repeat(260));
        assert!(!fits_shell_path_limit(&items, &deep).unwrap());
    }

    /// Exercises the vtable layout without `PerformOperations`, so no window can appear.
    #[test]
    fn moves_can_be_queued_on_the_system_file_operation() {
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::write(root.join("a.txt"), b"a").unwrap();
        fs::create_dir(root.join("out")).unwrap();

        let _apartment = ComApartment::enter().unwrap().unwrap();
        queue_moves(&[root.join("a.txt")], &root.join("out")).unwrap();
        assert!(root.join("a.txt").exists());
    }
}
