use std::ffi::{OsStr, c_void};
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, RPC_E_CHANGED_MODE,
    S_FALSE, S_OK,
};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Programs, KF_FLAG_DEFAULT, SHCNE_ASSOCCHANGED, SHCNF_IDLIST,
    SHChangeNotify, SHGetKnownFolderPath,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR, PWSTR};

mod defaults;

pub use defaults::unowned_extensions;

use super::{
    CONTEXT_MENU_ITEMS, FORMAT_ASSOC_GROUPS, IntegrationApplyReport, IntegrationConfig,
    add_dir_to_path_value, archive_applies_to_aqs, path_contains_dir, remove_dir_from_path_value,
    validate_exe_path_for_registry,
};

static CLSID_SHELL_LINK: GUID = GUID::from_u128(0x0002_1401_0000_0000_C000_0000_0000_0046);
static IID_ISHELL_LINK_W: GUID = GUID::from_u128(0x0002_14F9_0000_0000_C000_0000_0000_0046);
static IID_IPERSIST_FILE: GUID = GUID::from_u128(0x0000_010B_0000_0000_C000_0000_0000_0046);

const APP_CAPABILITIES_SUBKEY: &str = r"Software\AnvilZip\Capabilities";
const APP_ROOT_SUBKEY: &str = r"Software\AnvilZip";
const REGISTERED_APPS_SUBKEY: &str = r"Software\RegisteredApplications";
const FILES_SHELL_SUBKEY: &str = r"Software\Classes\*\shell\AnvilZip";
const DIRS_SHELL_SUBKEY: &str = r"Software\Classes\Directory\shell\AnvilZip";
const ENVIRONMENT_SUBKEY: &str = "Environment";
const PREVIOUS_PROG_ID_VALUE: &str = "AnvilZipPreviousProgId";

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open HKEY acquired from RegCreateKeyExW or RegOpenKeyExW.
            let status = unsafe { RegCloseKey(self.0) };
            if status != ERROR_SUCCESS {
                warn!(status, "RegCloseKey returned non-zero status");
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn path_to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn scoped_key(base_subkey: &str, relative: &str) -> String {
    if base_subkey.is_empty() {
        relative.to_owned()
    } else if relative.is_empty() {
        base_subkey.to_owned()
    } else {
        format!("{base_subkey}\\{relative}")
    }
}

fn win32_err(action: &str, code: u32) -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::Error::from_raw_os_error(code.cast_signed()).kind(),
        format!("{action} failed with Win32 error {code}"),
    ))
}

fn create_key(subkey: &str) -> Result<RegKey> {
    let wide = to_wide(subkey);
    let mut handle: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is a valid out-pointer.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_READ,
            ptr::null(),
            &raw mut handle,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_err(&format!("RegCreateKeyExW({subkey})"), status));
    }
    Ok(RegKey(handle))
}

fn open_key(subkey: &str, access: u32) -> Result<Option<RegKey>> {
    let wide = to_wide(subkey);
    let mut handle: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is a valid out-pointer.
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, access, &raw mut handle) };
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(win32_err(&format!("RegOpenKeyExW({subkey})"), status));
    }
    Ok(Some(RegKey(handle)))
}

fn set_string_value(
    key: &RegKey,
    name: Option<&str>,
    value: &str,
    reg_type: REG_VALUE_TYPE,
) -> Result<()> {
    let wide_name = name.map(to_wide);
    let name_ptr = wide_name.as_ref().map_or(ptr::null(), Vec::as_ptr);
    let wide_val = to_wide(value);
    let byte_len = u32::try_from(wide_val.len().saturating_mul(2)).map_err(|_| {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "registry value exceeds u32 byte limit",
        ))
    })?;
    // SAFETY: `key.0` is an open HKEY, `name_ptr` is null or NUL-terminated UTF-16,
    // and `wide_val` holds `byte_len` bytes of NUL-terminated UTF-16 data.
    let status = unsafe {
        RegSetValueExW(
            key.0,
            name_ptr,
            0,
            reg_type,
            wide_val.as_ptr().cast::<u8>(),
            byte_len,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_err("RegSetValueExW", status));
    }
    Ok(())
}

fn query_string_value(key: &RegKey, name: Option<&str>) -> Result<Option<String>> {
    let wide_name = name.map(to_wide);
    let name_ptr = wide_name.as_ref().map_or(ptr::null(), Vec::as_ptr);
    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut byte_len: u32 = 0;
    // SAFETY: `key.0` is open; probing size with a null data buffer is documented Win32 usage.
    let probe = unsafe {
        RegQueryValueExW(
            key.0,
            name_ptr,
            ptr::null_mut(),
            &raw mut reg_type,
            ptr::null_mut(),
            &raw mut byte_len,
        )
    };
    if probe == ERROR_FILE_NOT_FOUND || probe == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if probe != ERROR_SUCCESS && probe != ERROR_MORE_DATA {
        return Err(win32_err("RegQueryValueExW(size)", probe));
    }
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return Ok(None);
    }
    let words = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; words.max(1)];
    let mut actual_bytes = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(u32::MAX);
    // SAFETY: `buf` has at least `actual_bytes` writable bytes and `key.0` is open.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            name_ptr,
            ptr::null_mut(),
            &raw mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &raw mut actual_bytes,
        )
    };
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(win32_err("RegQueryValueExW(data)", status));
    }
    let used_words = ((actual_bytes as usize) / 2).min(buf.len());
    let slice = &buf[..used_words];
    let trimmed = slice
        .iter()
        .position(|&c| c == 0)
        .map_or(slice, |nul| &slice[..nul]);
    Ok(Some(String::from_utf16_lossy(trimmed)))
}

fn delete_value_if_present(subkey: &str, name: Option<&str>) -> Result<()> {
    let Some(key) = open_key(subkey, KEY_SET_VALUE)? else {
        return Ok(());
    };
    let wide_name = name.map(to_wide);
    let name_ptr = wide_name.as_ref().map_or(ptr::null(), Vec::as_ptr);
    // SAFETY: `key.0` is open with KEY_SET_VALUE and `name_ptr` is null or NUL-terminated UTF-16.
    let status = unsafe { RegDeleteValueW(key.0, name_ptr) };
    if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND {
        return Err(win32_err(&format!("RegDeleteValueW({subkey})"), status));
    }
    Ok(())
}

fn delete_tree_if_present(subkey: &str) -> Result<()> {
    let wide = to_wide(subkey);
    // SAFETY: `HKEY_CURRENT_USER` is a predefined root handle and `wide` is NUL-terminated UTF-16.
    let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
    if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND {
        return Err(win32_err(&format!("RegDeleteTreeW({subkey})"), status));
    }
    Ok(())
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn acquire() -> Result<Self> {
        let flags = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32;
        // SAFETY: CoInitializeEx takes null reserved pointer and standard STA flags.
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), flags) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(AnvilZipError::Io(io::Error::other(format!(
                "CoInitializeEx failed with HRESULT 0x{hr:08X}"
            ))))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Paired with S_OK or S_FALSE from CoInitializeEx on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

#[repr(C)]
struct UnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    _add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct ShellLinkWVtbl {
    base: UnknownVtbl,
    _get_path: *const c_void,
    _get_id_list: *const c_void,
    _set_id_list: *const c_void,
    _get_description: *const c_void,
    set_description: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
    _get_working_directory: *const c_void,
    set_working_directory: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
    _get_arguments: *const c_void,
    _set_arguments: *const c_void,
    _get_hotkey: *const c_void,
    _set_hotkey: *const c_void,
    _get_show_cmd: *const c_void,
    _set_show_cmd: *const c_void,
    _get_icon_location: *const c_void,
    set_icon_location: unsafe extern "system" fn(*mut c_void, PCWSTR, i32) -> HRESULT,
    _set_relative_path: *const c_void,
    _resolve: *const c_void,
    set_path: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
}

#[repr(C)]
struct PersistFileVtbl {
    base: UnknownVtbl,
    _get_class_id: *const c_void,
    _is_dirty: *const c_void,
    _load: *const c_void,
    save: unsafe extern "system" fn(*mut c_void, PCWSTR, BOOL) -> HRESULT,
    _save_completed: *const c_void,
    _get_cur_file: *const c_void,
}

struct ComPtr(*mut c_void);

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid non-null COM interface pointer with an IUnknown vtable.
            unsafe {
                let vtbl = *self.0.cast::<*const UnknownVtbl>();
                ((*vtbl).release)(self.0);
            }
        }
    }
}

fn check_hr(action: &str, hr: HRESULT) -> Result<()> {
    if hr >= 0 {
        Ok(())
    } else {
        Err(AnvilZipError::Io(io::Error::other(format!(
            "{action} failed with HRESULT 0x{hr:08X}"
        ))))
    }
}

fn create_shortcut(lnk_path: &Path, exe_path_str: &str, working_dir: &str) -> Result<()> {
    if let Some(parent) = lnk_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _com = ComGuard::acquire()?;
    let mut raw_link: *mut c_void = ptr::null_mut();
    // SAFETY: COM is initialized via `_com`; requesting IShellLinkW from CLSID_ShellLink.
    let hr = unsafe {
        CoCreateInstance(
            &raw const CLSID_SHELL_LINK,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &raw const IID_ISHELL_LINK_W,
            &raw mut raw_link,
        )
    };
    check_hr("CoCreateInstance(CLSID_ShellLink)", hr)?;
    let link = ComPtr(raw_link);

    let wide_exe = to_wide(exe_path_str);
    let wide_desc = to_wide("AnvilZip — Security-first sandboxed archive manager");
    let wide_work = to_wide(working_dir);
    let wide_lnk = path_to_wide(lnk_path);

    // SAFETY: `link.0` is a live IShellLinkW pointer and all string buffers are NUL-terminated UTF-16.
    unsafe {
        let vtbl = *link.0.cast::<*const ShellLinkWVtbl>();
        check_hr(
            "IShellLinkW::SetPath",
            ((*vtbl).set_path)(link.0, wide_exe.as_ptr()),
        )?;
        check_hr(
            "IShellLinkW::SetIconLocation",
            ((*vtbl).set_icon_location)(link.0, wide_exe.as_ptr(), 0),
        )?;
        check_hr(
            "IShellLinkW::SetDescription",
            ((*vtbl).set_description)(link.0, wide_desc.as_ptr()),
        )?;
        if !working_dir.is_empty() {
            check_hr(
                "IShellLinkW::SetWorkingDirectory",
                ((*vtbl).set_working_directory)(link.0, wide_work.as_ptr()),
            )?;
        }
    }

    let mut raw_persist: *mut c_void = ptr::null_mut();
    // SAFETY: `link.0` is a live COM object; querying its IPersistFile interface.
    let qi_hr = unsafe {
        let vtbl = *link.0.cast::<*const UnknownVtbl>();
        ((*vtbl).query_interface)(link.0, &raw const IID_IPERSIST_FILE, &raw mut raw_persist)
    };
    check_hr("QueryInterface(IPersistFile)", qi_hr)?;
    let persist = ComPtr(raw_persist);

    // SAFETY: `persist.0` is a live IPersistFile pointer and `wide_lnk` is NUL-terminated UTF-16.
    let save_hr = unsafe {
        let vtbl = *persist.0.cast::<*const PersistFileVtbl>();
        ((*vtbl).save)(persist.0, wide_lnk.as_ptr(), 1)
    };
    check_hr("IPersistFile::Save", save_hr)
}

fn remove_file_ignore_not_found(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

fn known_folder_path(folder_id: &GUID) -> Result<PathBuf> {
    let mut raw: PWSTR = ptr::null_mut();
    // SAFETY: `folder_id` is a valid KNOWNFOLDERID GUID and `raw` is a valid PWSTR out-pointer.
    let hr = unsafe {
        SHGetKnownFolderPath(
            folder_id,
            KF_FLAG_DEFAULT as u32,
            ptr::null_mut(),
            &raw mut raw,
        )
    };
    check_hr("SHGetKnownFolderPath", hr)?;
    if raw.is_null() {
        return Err(AnvilZipError::Io(io::Error::other(
            "SHGetKnownFolderPath returned a null pointer",
        )));
    }
    // SAFETY: `raw` is a NUL-terminated UTF-16 string allocated by COM task allocator.
    let path = unsafe {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(raw, len);
        let os = <std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(slice);
        CoTaskMemFree(raw.cast::<c_void>());
        PathBuf::from(os)
    };
    Ok(path)
}

#[derive(Debug, Clone)]
struct ShortcutPaths {
    desktop_lnk: PathBuf,
    start_menu_dir: PathBuf,
    start_menu_lnk: PathBuf,
}

impl ShortcutPaths {
    fn resolve() -> Result<Self> {
        let desktop = known_folder_path(&FOLDERID_Desktop)?;
        let programs = known_folder_path(&FOLDERID_Programs)?;
        let start_menu_dir = programs.join("AnvilZip");
        Ok(Self {
            desktop_lnk: desktop.join("AnvilZip.lnk"),
            start_menu_lnk: start_menu_dir.join("AnvilZip.lnk"),
            start_menu_dir,
        })
    }
}

fn broadcast_environment_change() {
    let wide_env = to_wide("Environment");
    let mut result: usize = 0;
    // SAFETY: Broadcasting WM_SETTINGCHANGE with a valid NUL-terminated UTF-16 lParam string.
    let sent = unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            wide_env.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &raw mut result,
        )
    };
    if sent == 0 {
        warn!("SendMessageTimeoutW(WM_SETTINGCHANGE) timed out or failed");
    }
}

fn notify_shell_associations_changed() {
    // SAFETY: SHCNE_ASSOCCHANGED with SHCNF_IDLIST and null item pointers is standard Win32 usage.
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED.cast_signed(),
            SHCNF_IDLIST,
            ptr::null(),
            ptr::null(),
        );
    }
}

pub fn query_integration_state(exe_path: &Path) -> Result<IntegrationConfig> {
    let shortcuts = ShortcutPaths::resolve()?;
    query_integration_state_in("", &shortcuts, exe_path)
}

pub fn apply_integration(
    exe_path: &Path,
    config: &IntegrationConfig,
) -> Result<IntegrationApplyReport> {
    let shortcuts = ShortcutPaths::resolve()?;
    apply_integration_in("", &shortcuts, exe_path, config, true)
}

pub fn remove_all_integration(exe_path: &Path) -> Result<()> {
    let shortcuts = ShortcutPaths::resolve()?;
    let _report =
        apply_integration_in("", &shortcuts, exe_path, &IntegrationConfig::empty(), true)?;
    Ok(())
}

fn exe_parent_dir(exe_clean: &str) -> String {
    Path::new(exe_clean)
        .parent()
        .and_then(Path::to_str)
        .unwrap_or("")
        .to_owned()
}

fn query_integration_state_in(
    base_subkey: &str,
    shortcuts: &ShortcutPaths,
    exe_path: &Path,
) -> Result<IntegrationConfig> {
    let exe_clean = validate_exe_path_for_registry(exe_path)?;
    let exe_dir = exe_parent_dir(&exe_clean);
    let mut cfg = IntegrationConfig::empty();

    for group in FORMAT_ASSOC_GROUPS {
        let prog_key_path =
            scoped_key(base_subkey, &format!(r"Software\Classes\{}", group.prog_id));
        if open_key(&prog_key_path, KEY_READ)?.is_none() {
            continue;
        }
        let primary_ext = group.extensions[0];
        let ext_key_path = scoped_key(base_subkey, &format!(r"Software\Classes\{primary_ext}"));
        if let Some(ext_key) = open_key(&ext_key_path, KEY_QUERY_VALUE)?
            && query_string_value(&ext_key, None)?
                .is_some_and(|val| val.eq_ignore_ascii_case(group.prog_id))
        {
            cfg.associated_formats.insert(group.id.to_owned());
        }
    }

    cfg.desktop_shortcut = shortcuts.desktop_lnk.is_file();
    cfg.start_menu_shortcut = shortcuts.start_menu_lnk.is_file();

    let env_key_path = scoped_key(base_subkey, ENVIRONMENT_SUBKEY);
    if let Some(env_key) = open_key(&env_key_path, KEY_QUERY_VALUE)?
        && let Some(path_val) = query_string_value(&env_key, Some("Path"))?
    {
        cfg.add_to_path = path_contains_dir(&path_val, &exe_dir);
    }

    for item in CONTEXT_MENU_ITEMS {
        let file_present = item.for_files
            && open_key(
                &scoped_key(
                    base_subkey,
                    &format!(r"{FILES_SHELL_SUBKEY}\shell\{}", item.subkey),
                ),
                KEY_READ,
            )?
            .is_some();
        let dir_present = item.for_dirs
            && open_key(
                &scoped_key(
                    base_subkey,
                    &format!(r"{DIRS_SHELL_SUBKEY}\shell\{}", item.subkey),
                ),
                KEY_READ,
            )?
            .is_some();
        if file_present || dir_present {
            cfg.context_menu_items.insert(item.id.to_owned());
        }
    }
    cfg.context_menu_enabled = !cfg.context_menu_items.is_empty();
    Ok(cfg)
}

fn apply_integration_in(
    base_subkey: &str,
    shortcuts: &ShortcutPaths,
    exe_path: &Path,
    config: &IntegrationConfig,
    notify: bool,
) -> Result<IntegrationApplyReport> {
    let exe_clean = validate_exe_path_for_registry(exe_path)?;
    let exe_dir = exe_parent_dir(&exe_clean);
    let icon_val = format!("\"{exe_clean}\",0");

    let associated_count = apply_file_associations(base_subkey, &exe_clean, &icon_val, config)?;
    let context_menu_count = apply_context_menu(base_subkey, &exe_clean, &icon_val, config)?;
    apply_shortcuts(shortcuts, &exe_clean, &exe_dir, config)?;
    let path_changed = apply_user_path(base_subkey, &exe_dir, config.add_to_path)?;

    if notify {
        if path_changed {
            broadcast_environment_change();
        }
        notify_shell_associations_changed();
    }

    Ok(IntegrationApplyReport {
        associated_count,
        context_menu_count,
        path_changed,
    })
}

fn apply_file_associations(
    base_subkey: &str,
    exe_clean: &str,
    icon_val: &str,
    config: &IntegrationConfig,
) -> Result<usize> {
    let mut associated_count = 0usize;
    let open_cmd = format!("\"{exe_clean}\" --open \"%1\"");
    let cap_assoc_path = scoped_key(
        base_subkey,
        &format!(r"{APP_CAPABILITIES_SUBKEY}\FileAssociations"),
    );

    for group in FORMAT_ASSOC_GROUPS {
        let enabled = config.associated_formats.contains(group.id);
        let prog_path = scoped_key(base_subkey, &format!(r"Software\Classes\{}", group.prog_id));

        if enabled {
            associated_count += 1;
            let prog_key = create_key(&prog_path)?;
            set_string_value(&prog_key, None, group.description, REG_SZ)?;
            let icon_key = create_key(&format!(r"{prog_path}\DefaultIcon"))?;
            set_string_value(&icon_key, None, icon_val, REG_SZ)?;
            let cmd_key = create_key(&format!(r"{prog_path}\shell\open\command"))?;
            set_string_value(&cmd_key, None, &open_cmd, REG_SZ)?;

            let cap_assoc_key = create_key(&cap_assoc_path)?;
            for ext in group.extensions {
                let ext_path = scoped_key(base_subkey, &format!(r"Software\Classes\{ext}"));
                let ext_key = create_key(&ext_path)?;
                if !config.kept_extensions.contains(ext) {
                    claim_extension(&ext_key, group.prog_id)?;
                }

                let owp_key = create_key(&format!(r"{ext_path}\OpenWithProgids"))?;
                set_string_value(&owp_key, Some(group.prog_id), "", REG_SZ)?;

                set_string_value(&cap_assoc_key, Some(ext), group.prog_id, REG_SZ)?;
            }
        } else {
            let prog_id_in_use = FORMAT_ASSOC_GROUPS.iter().any(|other| {
                other.prog_id == group.prog_id && config.associated_formats.contains(other.id)
            });
            if !prog_id_in_use {
                delete_tree_if_present(&prog_path)?;
            }
            for ext in group.extensions {
                let ext_path = scoped_key(base_subkey, &format!(r"Software\Classes\{ext}"));
                delete_value_if_present(
                    &format!(r"{ext_path}\OpenWithProgids"),
                    Some(group.prog_id),
                )?;
                delete_value_if_present(&cap_assoc_path, Some(ext))?;
                release_extension(&ext_path, group.prog_id)?;
            }
        }
    }

    let app_root_path = scoped_key(base_subkey, APP_ROOT_SUBKEY);
    let cap_path = scoped_key(base_subkey, APP_CAPABILITIES_SUBKEY);
    let reg_apps_path = scoped_key(base_subkey, REGISTERED_APPS_SUBKEY);
    if associated_count > 0 {
        let cap_key = create_key(&cap_path)?;
        set_string_value(&cap_key, Some("ApplicationName"), "AnvilZip", REG_SZ)?;
        set_string_value(
            &cap_key,
            Some("ApplicationDescription"),
            "Security-first sandboxed archive manager",
            REG_SZ,
        )?;
        let reg_apps_key = create_key(&reg_apps_path)?;
        set_string_value(
            &reg_apps_key,
            Some("AnvilZip"),
            APP_CAPABILITIES_SUBKEY,
            REG_SZ,
        )?;
    } else {
        delete_value_if_present(&reg_apps_path, Some("AnvilZip"))?;
        delete_tree_if_present(&app_root_path)?;
    }

    Ok(associated_count)
}

/// Makes `prog_id` the extension default, remembering a foreign one for [`release_extension`].
fn claim_extension(ext_key: &RegKey, prog_id: &str) -> Result<()> {
    if let Some(current) = query_string_value(ext_key, None)?
        && !current.is_empty()
        && !FORMAT_ASSOC_GROUPS
            .iter()
            .any(|group| current.eq_ignore_ascii_case(group.prog_id))
    {
        set_string_value(ext_key, Some(PREVIOUS_PROG_ID_VALUE), &current, REG_SZ)?;
    }
    set_string_value(ext_key, None, prog_id, REG_SZ)
}

/// Restores the remembered default, unless another application has taken the extension since.
fn release_extension(ext_path: &str, prog_id: &str) -> Result<()> {
    let Some(ext_key) = open_key(ext_path, KEY_QUERY_VALUE | KEY_SET_VALUE)? else {
        return Ok(());
    };
    if query_string_value(&ext_key, None)?.is_some_and(|val| val.eq_ignore_ascii_case(prog_id)) {
        match query_string_value(&ext_key, Some(PREVIOUS_PROG_ID_VALUE))? {
            Some(previous) => set_string_value(&ext_key, None, &previous, REG_SZ)?,
            None => delete_value_if_present(ext_path, None)?,
        }
    }
    delete_value_if_present(ext_path, Some(PREVIOUS_PROG_ID_VALUE))
}

fn apply_context_menu(
    base_subkey: &str,
    exe_clean: &str,
    icon_val: &str,
    config: &IntegrationConfig,
) -> Result<usize> {
    let files_root = scoped_key(base_subkey, FILES_SHELL_SUBKEY);
    let dirs_root = scoped_key(base_subkey, DIRS_SHELL_SUBKEY);
    delete_tree_if_present(&files_root)?;
    delete_tree_if_present(&dirs_root)?;

    if !config.context_menu_enabled {
        return Ok(0);
    }

    let enabled_items: Vec<_> = CONTEXT_MENU_ITEMS
        .iter()
        .filter(|item| config.context_menu_items.contains(item.id))
        .collect();
    if enabled_items.is_empty() {
        return Ok(0);
    }

    let has_files = enabled_items.iter().any(|i| i.for_files);
    let has_dirs = enabled_items.iter().any(|i| i.for_dirs);
    if has_files {
        write_menu_root(&files_root, icon_val)?;
    }
    if has_dirs {
        write_menu_root(&dirs_root, icon_val)?;
    }

    let archive_applies_to = archive_applies_to_aqs();
    for item in &enabled_items {
        let cmd = format!("\"{exe_clean}\" {} \"%1\"", item.flag);
        if item.for_files {
            let applies_to = item.archive_only.then_some(archive_applies_to.as_str());
            write_menu_item(
                &files_root,
                item.subkey,
                item.label,
                icon_val,
                &cmd,
                applies_to,
            )?;
        }
        if item.for_dirs {
            write_menu_item(&dirs_root, item.subkey, item.label, icon_val, &cmd, None)?;
        }
    }

    Ok(enabled_items.len())
}

fn write_menu_root(root_path: &str, icon_val: &str) -> Result<()> {
    let key = create_key(root_path)?;
    set_string_value(&key, Some("MUIVerb"), "AnvilZip", REG_SZ)?;
    set_string_value(&key, Some("Icon"), icon_val, REG_SZ)?;
    set_string_value(&key, Some("SubCommands"), "", REG_SZ)?;
    Ok(())
}

fn write_menu_item(
    root_path: &str,
    subkey: &str,
    label: &str,
    icon_val: &str,
    command: &str,
    applies_to: Option<&str>,
) -> Result<()> {
    let item_path = format!(r"{root_path}\shell\{subkey}");
    let item_key = create_key(&item_path)?;
    set_string_value(&item_key, Some("MUIVerb"), label, REG_SZ)?;
    set_string_value(&item_key, Some("Icon"), icon_val, REG_SZ)?;
    if let Some(expr) = applies_to {
        set_string_value(&item_key, Some("AppliesTo"), expr, REG_SZ)?;
    }
    let cmd_key = create_key(&format!(r"{item_path}\command"))?;
    set_string_value(&cmd_key, None, command, REG_SZ)?;
    Ok(())
}

fn apply_shortcuts(
    shortcuts: &ShortcutPaths,
    exe_clean: &str,
    exe_dir: &str,
    config: &IntegrationConfig,
) -> Result<()> {
    if config.desktop_shortcut {
        create_shortcut(&shortcuts.desktop_lnk, exe_clean, exe_dir)?;
    } else {
        remove_file_ignore_not_found(&shortcuts.desktop_lnk)?;
    }

    if config.start_menu_shortcut {
        create_shortcut(&shortcuts.start_menu_lnk, exe_clean, exe_dir)?;
    } else {
        remove_file_ignore_not_found(&shortcuts.start_menu_lnk)?;
        if let Err(err) = fs::remove_dir(&shortcuts.start_menu_dir)
            && err.kind() != io::ErrorKind::NotFound
            && err.kind() != io::ErrorKind::DirectoryNotEmpty
        {
            warn!(
                path = %shortcuts.start_menu_dir.display(),
                error = %err,
                "failed to remove Start Menu folder"
            );
        }
    }
    Ok(())
}

fn apply_user_path(base_subkey: &str, exe_dir: &str, desired: bool) -> Result<bool> {
    if exe_dir.is_empty() {
        return Ok(false);
    }
    let env_path = scoped_key(base_subkey, ENVIRONMENT_SUBKEY);
    let current = match open_key(&env_path, KEY_QUERY_VALUE)? {
        Some(key) => query_string_value(&key, Some("Path"))?.unwrap_or_default(),
        None => String::new(),
    };

    let (updated, changed) = if desired {
        add_dir_to_path_value(&current, exe_dir)
    } else {
        remove_dir_from_path_value(&current, exe_dir)
    };

    if changed {
        let key = create_key(&env_path)?;
        set_string_value(&key, Some("Path"), &updated, REG_EXPAND_SZ)?;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

    struct ScopedTestReg {
        base_subkey: String,
    }

    impl ScopedTestReg {
        fn new() -> Self {
            let pid = std::process::id();
            let nonce = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
            let base_subkey = format!(r"Software\AnvilZipTest\{pid}_{nonce}");
            let _ = delete_tree_if_present(&base_subkey);
            Self { base_subkey }
        }
    }

    impl Drop for ScopedTestReg {
        fn drop(&mut self) {
            let _ = delete_tree_if_present(&self.base_subkey);
        }
    }

    fn temp_shortcuts(root: &Path) -> ShortcutPaths {
        let start_menu_dir = root.join("Programs").join("AnvilZip");
        ShortcutPaths {
            desktop_lnk: root.join("Desktop").join("AnvilZip.lnk"),
            start_menu_lnk: start_menu_dir.join("AnvilZip.lnk"),
            start_menu_dir,
        }
    }

    #[test]
    fn windows_hkcu_integration_roundtrip_and_foreign_assoc_preservation() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_dir = temp.path().join("bin");
        fs::create_dir_all(&exe_dir).expect("create bin dir");
        let exe_path = exe_dir.join("anvilzip.exe");
        fs::write(&exe_path, b"stub").expect("write stub exe");

        // Seed a foreign association on .cbz (one of the extra formats) to verify we never clobber it.
        let foreign_key = create_key(&scoped_key(&reg.base_subkey, r"Software\Classes\.cbz"))
            .expect("create foreign .cbz key");
        set_string_value(&foreign_key, None, "OtherComicReader.cbz", REG_SZ)
            .expect("set foreign progid");

        let mut desired = IntegrationConfig::recommended_defaults();
        desired.desktop_shortcut = true;
        desired.add_to_path = true;

        let report = apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, &desired, false)
            .expect("apply recommended defaults");
        assert_eq!(report.associated_count, 8);
        assert_eq!(report.context_menu_count, 6);
        assert!(report.path_changed);

        // Verify .lnk files exist and begin with valid ShellLinkHeader (0x4C).
        let desktop_bytes = fs::read(&shortcuts.desktop_lnk).expect("read desktop lnk");
        assert!(desktop_bytes.len() > 0x4C && desktop_bytes[0] == 0x4C);
        let start_bytes = fs::read(&shortcuts.start_menu_lnk).expect("read start menu lnk");
        assert!(start_bytes.len() > 0x4C && start_bytes[0] == 0x4C);

        // Query must roundtrip the exact applied configuration.
        let queried = query_integration_state_in(&reg.base_subkey, &shortcuts, &exe_path)
            .expect("query state");
        assert_eq!(queried, desired);

        // Foreign .cbz association must remain intact.
        let cbz_key = open_key(
            &scoped_key(&reg.base_subkey, r"Software\Classes\.cbz"),
            KEY_QUERY_VALUE,
        )
        .expect("open .cbz")
        .expect(".cbz key exists");
        assert_eq!(
            query_string_value(&cbz_key, None)
                .expect("query .cbz")
                .as_deref(),
            Some("OtherComicReader.cbz")
        );

        // Partial disable: drop .zip, desktop shortcut, PATH, and keep only `open` + `test`.
        let mut partial = desired.clone();
        partial.associated_formats.remove("zip");
        partial.desktop_shortcut = false;
        partial.add_to_path = false;
        partial.context_menu_items.clear();
        partial.context_menu_items.insert("open".to_owned());
        partial.context_menu_items.insert("test".to_owned());

        let report2 =
            apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, &partial, false)
                .expect("apply partial");
        assert_eq!(report2.associated_count, 7);
        assert_eq!(report2.context_menu_count, 2);
        assert!(report2.path_changed);
        assert!(!shortcuts.desktop_lnk.exists());
        assert!(shortcuts.start_menu_lnk.exists());

        let queried2 = query_integration_state_in(&reg.base_subkey, &shortcuts, &exe_path)
            .expect("query partial");
        assert_eq!(queried2, partial);

        // Full removal leaves an empty state and deletes shortcuts, while still preserving foreign .cbz.
        let _ = apply_integration_in(
            &reg.base_subkey,
            &shortcuts,
            &exe_path,
            &IntegrationConfig::empty(),
            false,
        )
        .expect("remove all");
        let queried3 = query_integration_state_in(&reg.base_subkey, &shortcuts, &exe_path)
            .expect("query empty");
        assert_eq!(queried3, IntegrationConfig::empty());
        assert!(!shortcuts.start_menu_lnk.exists());
        assert!(!shortcuts.start_menu_dir.exists());
        assert_eq!(
            query_string_value(&cbz_key, None)
                .expect("query .cbz after remove")
                .as_deref(),
            Some("OtherComicReader.cbz")
        );
    }

    #[test]
    fn windows_prog_id_matching_is_case_insensitive() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_dir = temp.path().join("bin");
        fs::create_dir_all(&exe_dir).expect("create bin dir");
        let exe_path = exe_dir.join("anvilzip.exe");
        fs::write(&exe_path, b"stub").expect("write stub exe");

        let mut desired = IntegrationConfig::empty();
        desired.associated_formats.insert("zip".to_owned());
        apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, &desired, false)
            .expect("apply zip association");

        let zip_ext_path = scoped_key(&reg.base_subkey, r"Software\Classes\.zip");
        let zip_ext_key = create_key(&zip_ext_path).expect("open .zip key");
        set_string_value(&zip_ext_key, None, "ANVILZIP.ZIP", REG_SZ)
            .expect("write uppercase ProgID");
        drop(zip_ext_key);

        let queried = query_integration_state_in(&reg.base_subkey, &shortcuts, &exe_path)
            .expect("query mixed-case ProgID");
        assert!(
            queried.associated_formats.contains("zip"),
            "query should recognize uppercase ProgID"
        );

        apply_integration_in(
            &reg.base_subkey,
            &shortcuts,
            &exe_path,
            &IntegrationConfig::empty(),
            false,
        )
        .expect("remove zip association");

        let zip_ext_after = open_key(&zip_ext_path, KEY_QUERY_VALUE)
            .expect("open .zip after removal")
            .expect(".zip key remains");
        assert_eq!(
            query_string_value(&zip_ext_after, None).expect("query .zip default after removal"),
            None
        );
    }

    #[test]
    fn windows_context_menu_writes_applies_to_only_for_archive_file_items() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_dir = temp.path().join("bin");
        fs::create_dir_all(&exe_dir).expect("create bin dir");
        let exe_path = exe_dir.join("anvilzip.exe");
        fs::write(&exe_path, b"stub").expect("write stub exe");

        let mut desired = IntegrationConfig::empty();
        desired.context_menu_enabled = true;
        for item in CONTEXT_MENU_ITEMS {
            desired.context_menu_items.insert(item.id.to_owned());
        }

        let report = apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, &desired, false)
            .expect("apply all context menu items");
        assert_eq!(report.context_menu_count, CONTEXT_MENU_ITEMS.len());

        let expected_aqs = archive_applies_to_aqs();
        for subkey in ["02extracthere", "03extractsubdir", "04extractto", "07test"] {
            let key_path = scoped_key(
                &reg.base_subkey,
                &format!(r"{FILES_SHELL_SUBKEY}\shell\{subkey}"),
            );
            let key = open_key(&key_path, KEY_QUERY_VALUE)
                .expect("open archive file menu key")
                .expect("archive file menu key exists");
            assert_eq!(
                query_string_value(&key, Some("AppliesTo"))
                    .expect("query AppliesTo")
                    .as_deref(),
                Some(expected_aqs.as_str()),
                "expected AppliesTo on file subkey {subkey}"
            );
        }

        for subkey in ["01open", "05add", "06quickzip"] {
            let file_path = scoped_key(
                &reg.base_subkey,
                &format!(r"{FILES_SHELL_SUBKEY}\shell\{subkey}"),
            );
            let file_key = open_key(&file_path, KEY_QUERY_VALUE)
                .expect("open generic file menu key")
                .expect("generic file menu key exists");
            assert_eq!(
                query_string_value(&file_key, Some("AppliesTo")).expect("query file AppliesTo"),
                None,
                "unexpected AppliesTo on generic file subkey {subkey}"
            );

            let dir_path = scoped_key(
                &reg.base_subkey,
                &format!(r"{DIRS_SHELL_SUBKEY}\shell\{subkey}"),
            );
            let dir_key = open_key(&dir_path, KEY_QUERY_VALUE)
                .expect("open dir menu key")
                .expect("dir menu key exists");
            assert_eq!(
                query_string_value(&dir_key, Some("AppliesTo")).expect("query dir AppliesTo"),
                None,
                "unexpected AppliesTo on dir subkey {subkey}"
            );
        }
    }

    #[test]
    fn windows_disabling_an_association_restores_the_previous_prog_id() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_path = temp.path().join("anvilzip.exe");
        fs::write(&exe_path, b"stub").expect("write stub exe");
        let zip_ext_path = scoped_key(&reg.base_subkey, r"Software\Classes\.zip");
        let zip_key = create_key(&zip_ext_path).expect("create .zip key");
        let apply = |config: &IntegrationConfig| {
            apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, config, false)
                .expect("apply");
        };
        let read = |name: Option<&str>| query_string_value(&zip_key, name).expect("query .zip");
        let mut zip_only = IntegrationConfig::empty();
        zip_only.associated_formats.insert("zip".to_owned());

        set_string_value(&zip_key, None, "7-Zip.zip", REG_SZ).expect("seed progid");
        apply(&zip_only);
        apply(&zip_only);
        apply(&IntegrationConfig::empty());
        assert_eq!(read(None).as_deref(), Some("7-Zip.zip"));
        assert_eq!(read(Some("AnvilZipPreviousProgId")), None);

        apply(&zip_only);
        set_string_value(&zip_key, None, "Later.zip", REG_SZ).expect("third party takes over");
        apply(&IntegrationConfig::empty());
        assert_eq!(read(None).as_deref(), Some("Later.zip"));
        assert_eq!(read(Some("AnvilZipPreviousProgId")), None);
    }

    #[test]
    fn windows_kept_extensions_are_registered_without_taking_the_default() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_path = temp.path().join("anvilzip.exe");
        let mut config = IntegrationConfig::empty();
        config.associated_formats.insert("zip".to_owned());
        config.kept_extensions.insert(".zip");

        apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, &config, false)
            .expect("apply");

        let default_of = |ext: &str| {
            let path = scoped_key(&reg.base_subkey, &format!(r"Software\Classes\{ext}"));
            let key = open_key(&path, KEY_QUERY_VALUE)
                .expect("open")
                .expect("extension key");
            query_string_value(&key, None).expect("query")
        };
        assert_eq!(default_of(".zip"), None);
        assert_eq!(default_of(".zipx").as_deref(), Some("AnvilZip.zip"));
        let open_with = scoped_key(&reg.base_subkey, r"Software\Classes\.zip\OpenWithProgids");
        assert!(open_key(&open_with, KEY_READ).expect("open").is_some());
    }

    #[test]
    fn windows_containers_are_selected_one_by_one_and_share_a_prog_id() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_path = temp.path().join("anvilzip.exe");
        fs::write(&exe_path, b"stub").expect("write stub exe");
        let apply = |ids: &[&str]| {
            let mut config = IntegrationConfig::empty();
            config.associated_formats = ids.iter().map(|id| (*id).to_owned()).collect();
            apply_integration_in(&reg.base_subkey, &shortcuts, &exe_path, &config, false)
                .expect("apply");
            let queried =
                query_integration_state_in(&reg.base_subkey, &shortcuts, &exe_path).expect("query");
            assert_eq!(queried.associated_formats, config.associated_formats);
        };
        let exists = |name: &str| {
            let path = scoped_key(&reg.base_subkey, &format!(r"Software\Classes\{name}"));
            open_key(&path, KEY_READ).expect("open key").is_some()
        };

        apply(&["jar"]);
        assert!(exists(".jar") && exists("AnvilZip.container"));
        assert!(!exists(".apk"));

        // A switched-off neighbour before or after the enabled one must keep the shared key.
        apply(&["apk"]);
        assert!(exists("AnvilZip.container"));
        apply(&["jar"]);
        assert!(exists("AnvilZip.container"));

        apply(&[]);
        assert!(!exists("AnvilZip.container"));
    }

    #[test]
    fn windows_containers_registered_by_beta_1_read_back_one_by_one() {
        let reg = ScopedTestReg::new();
        let temp = tempfile::TempDir::new().expect("temp dir");
        let shortcuts = temp_shortcuts(temp.path());
        let exe_path = temp.path().join("anvilzip.exe");
        fs::write(&exe_path, b"stub").expect("write stub exe");
        let class = |name: &str| {
            let path = scoped_key(&reg.base_subkey, &format!(r"Software\Classes\{name}"));
            create_key(&path).expect("create class key")
        };

        let _prog_key = class("AnvilZip.container");
        for ext in [
            ".jar", ".war", ".ear", ".apk", ".aab", ".ipa", ".xpi", ".crx", ".whl", ".nupkg",
            ".vsix", ".cbz", ".cb7", ".cbr", ".pk3", ".pk4", ".love",
        ] {
            set_string_value(&class(ext), None, "AnvilZip.container", REG_SZ).expect("seed ext");
        }

        let queried = query_integration_state_in(&reg.base_subkey, &shortcuts, &exe_path)
            .expect("query beta.1 state");
        let containers: std::collections::BTreeSet<String> = FORMAT_ASSOC_GROUPS
            .iter()
            .filter(|group| group.extra)
            .map(|group| group.id.to_owned())
            .collect();
        assert_eq!(containers.len(), 17);
        assert_eq!(queried.associated_formats, containers);
    }
}
