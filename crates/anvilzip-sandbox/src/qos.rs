use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirEntryKind {
    File,
    Dir,
    ReparseOrSymlink,
    #[cfg_attr(windows, allow(dead_code))]
    Other,
}

pub(crate) struct RawDirEntry<'a> {
    pub name: &'a OsStr,
    pub kind: DirEntryKind,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub size: u64,
}

/// Lowers the current thread to OS efficiency-class background scheduling for long-running
/// metadata scans without restricting working-set memory.
pub fn enter_eco_background_qos() {
    #[cfg(windows)]
    windows_impl::enter_eco_background_qos();
    #[cfg(target_os = "linux")]
    linux_impl::set_thread_nice(10);
}

/// Keeps the current archive worker thread at normal scheduling priority so hybrid CPUs
/// (such as Intel Thread Director) schedule active compression and extraction on P-cores.
pub fn enter_worker_qos() {
    #[cfg(windows)]
    windows_impl::enter_worker_qos();
    #[cfg(target_os = "linux")]
    linux_impl::set_thread_nice(0);
}

/// Returns `Ok(true)` if `path` is not a regular traversable directory (non-directory, symlink,
/// or Windows reparse point / junction) and must not be traversed.
///
/// # Errors
///
/// Returns an I/O error if querying non-following metadata for `path` fails.
pub fn is_unfollowed_dir_entry(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    let is_reparse = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    };
    #[cfg(not(windows))]
    let is_reparse = false;
    Ok(meta.file_type().is_symlink() || !meta.is_dir() || is_reparse)
}

/// Visits immediate entries of `dir` using a single OS batch enumeration pass
/// (`FindFirstFileExW(FindExInfoBasic | FIND_FIRST_EX_LARGE_FETCH)` on Windows,
/// `d_type`-first `read_dir` on Unix). Returning `Ok(false)` from `visitor` stops
/// enumeration early.
///
/// # Errors
///
/// Returns an I/O error if opening or enumerating `dir` fails, or propagates any
/// I/O error returned by `visitor`.
pub(crate) fn visit_dir_entries<F>(dir: &Path, visitor: F) -> io::Result<()>
where
    F: FnMut(RawDirEntry<'_>) -> io::Result<bool>,
{
    #[cfg(windows)]
    {
        windows_impl::visit_dir_entries(dir, visitor)
    }
    #[cfg(not(windows))]
    {
        unix_impl::visit_dir_entries(dir, visitor)
    }
}

/// Scans the immediate children of `dir` in a single OS batch pass, appending traversable
/// non-reparse subdirectories to `subdirs_out` and returning `(regular_file_bytes,
/// regular_file_count, subdir_count)`. A directory on a Linux kernel filesystem such as `/proc`
/// holds no data and counts as empty.
///
/// # Errors
///
/// Returns an I/O error if opening or enumerating `dir` fails (other than empty-directory
/// termination).
pub fn scan_dir_immediate(
    dir: &Path,
    subdirs_out: &mut Vec<PathBuf>,
) -> io::Result<(u64, u64, u64)> {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut dirs = 0u64;

    #[cfg(target_os = "linux")]
    if crate::volumes::is_kernel_filesystem(dir) {
        return Ok((bytes, files, dirs));
    }

    visit_dir_entries(dir, |entry| {
        match entry.kind {
            DirEntryKind::Dir => {
                subdirs_out.push(dir.join(entry.name));
                dirs = dirs.saturating_add(1);
            }
            DirEntryKind::File => {
                #[cfg(windows)]
                {
                    bytes = bytes.saturating_add(entry.size);
                    files = files.saturating_add(1);
                }
                #[cfg(not(windows))]
                {
                    let path = dir.join(entry.name);
                    match fs::symlink_metadata(&path) {
                        Ok(meta) => {
                            bytes = bytes.saturating_add(meta.len());
                            files = files.saturating_add(1);
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %path.display(),
                                error = %err,
                                "failed to read file metadata"
                            );
                        }
                    }
                }
            }
            DirEntryKind::ReparseOrSymlink | DirEntryKind::Other => {}
        }
        Ok(true)
    })?;

    Ok((bytes, files, dirs))
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsString;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::Path;
    use std::ptr::null;

    use super::{DirEntryKind, RawDirEntry};

    use tracing::{debug, warn};
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        WIN32_FIND_DATAW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadInformation, SetThreadPriority, SetThreadPriorityBoost,
        THREAD_POWER_THROTTLING_CURRENT_VERSION, THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        THREAD_POWER_THROTTLING_STATE, THREAD_PRIORITY_IDLE, THREAD_PRIORITY_NORMAL,
        ThreadPowerThrottling,
    };

    const EXTENDED_PATH_THRESHOLD: usize = 240;

    struct FindHandleGuard(HANDLE);

    impl Drop for FindHandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid search handle returned by `FindFirstFileExW`.
            if unsafe { FindClose(self.0) } == 0 {
                warn!(error = %io::Error::last_os_error(), "FindClose failed");
            }
        }
    }

    pub(super) fn enter_eco_background_qos() {
        // SAFETY: `GetCurrentThread` returns the current thread pseudo-handle;
        // avoid `THREAD_MODE_BACKGROUND_BEGIN` to prevent heap lock priority inversion,
        // and disable dynamic I/O boost so background metadata scans never preempt GUI/DWM.
        if unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE) } == 0 {
            warn!(
                error = %io::Error::last_os_error(),
                "SetThreadPriority(THREAD_PRIORITY_IDLE) failed"
            );
        }
        // SAFETY: `GetCurrentThread` is valid; `1` disables dynamic priority boosts on this thread.
        if unsafe { SetThreadPriorityBoost(GetCurrentThread(), 1) } == 0 {
            debug!(
                error = %io::Error::last_os_error(),
                "SetThreadPriorityBoost(disable) failed"
            );
        }

        let state = THREAD_POWER_THROTTLING_STATE {
            Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        };
        let size = u32::try_from(size_of::<THREAD_POWER_THROTTLING_STATE>()).unwrap_or(0);
        // SAFETY: `GetCurrentThread` is valid and `state` matches `size` for `ThreadPowerThrottling`.
        let ok = unsafe {
            SetThreadInformation(
                GetCurrentThread(),
                ThreadPowerThrottling,
                (&raw const state).cast(),
                size,
            )
        };
        if ok == 0 {
            debug!(
                error = %io::Error::last_os_error(),
                "EcoQoS ThreadPowerThrottling unavailable; keeping THREAD_PRIORITY_LOWEST"
            );
        }
    }

    pub(super) fn enter_worker_qos() {
        // SAFETY: `GetCurrentThread` returns the current thread pseudo-handle.
        if unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL) } == 0 {
            warn!(
                error = %io::Error::last_os_error(),
                "SetThreadPriority(THREAD_PRIORITY_NORMAL) failed"
            );
        }
    }

    pub(super) fn build_find_pattern_wide(dir: &Path) -> Vec<u16> {
        const BS: u16 = b'\\' as u16;
        const SL: u16 = b'/' as u16;
        const STAR: u16 = b'*' as u16;
        const Q: u16 = b'?' as u16;
        const DOT: u16 = b'.' as u16;

        let raw: Vec<u16> = dir.as_os_str().encode_wide().collect();
        let has_device_prefix = raw.len() >= 4
            && raw[0] == BS
            && raw[1] == BS
            && (raw[2] == Q || raw[2] == DOT)
            && raw[3] == BS;

        let mut pattern =
            if raw.len() >= EXTENDED_PATH_THRESHOLD && !has_device_prefix && dir.is_absolute() {
                let is_unc = raw.len() >= 2 && raw[0] == BS && raw[1] == BS;
                let (prefix, tail): (&[u16], &[u16]) = if is_unc {
                    (
                        &[
                            BS,
                            BS,
                            Q,
                            BS,
                            u16::from(b'U'),
                            u16::from(b'N'),
                            u16::from(b'C'),
                            BS,
                        ],
                        &raw[2..],
                    )
                } else {
                    (&[BS, BS, Q, BS], &raw)
                };
                let mut out = Vec::with_capacity(prefix.len() + tail.len() + 3);
                out.extend_from_slice(prefix);
                out.extend(tail.iter().map(|&c| if c == SL { BS } else { c }));
                out
            } else {
                let mut out = Vec::with_capacity(raw.len() + 3);
                out.extend_from_slice(&raw);
                out
            };

        if !matches!(pattern.last(), Some(&(BS | SL))) {
            pattern.push(BS);
        }
        pattern.push(STAR);
        pattern.push(0);
        pattern
    }

    pub(super) fn visit_dir_entries<F>(dir: &Path, mut visitor: F) -> io::Result<()>
    where
        F: FnMut(RawDirEntry<'_>) -> io::Result<bool>,
    {
        let pattern = build_find_pattern_wide(dir);
        // SAFETY: `WIN32_FIND_DATAW` is a plain C POD struct initialized by `FindFirstFileExW`.
        let mut find_data: WIN32_FIND_DATAW = unsafe { zeroed() };
        // SAFETY: `pattern` is NUL-terminated UTF-16 and `find_data` is a valid out-pointer.
        let handle = unsafe {
            FindFirstFileExW(
                pattern.as_ptr(),
                FindExInfoBasic,
                (&raw mut find_data).cast(),
                FindExSearchNameMatch,
                null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(i32::try_from(ERROR_FILE_NOT_FOUND).unwrap_or(2)) {
                return Ok(());
            }
            return Err(err);
        }
        let _guard = FindHandleGuard(handle);

        loop {
            let name = &find_data.cFileName;
            let is_dot = name[0] == u16::from(b'.') && name[1] == 0;
            let is_dotdot =
                name[0] == u16::from(b'.') && name[1] == u16::from(b'.') && name[2] == 0;
            if name[0] != 0 && !is_dot && !is_dotdot {
                let attrs = find_data.dwFileAttributes;
                let kind = if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    DirEntryKind::ReparseOrSymlink
                } else if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    DirEntryKind::Dir
                } else {
                    DirEntryKind::File
                };
                let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                let entry_name = OsString::from_wide(&name[..len]);
                let size =
                    (u64::from(find_data.nFileSizeHigh) << 32) | u64::from(find_data.nFileSizeLow);
                let keep_going = visitor(RawDirEntry {
                    name: entry_name.as_os_str(),
                    kind,
                    size,
                })?;
                if !keep_going {
                    return Ok(());
                }
            }

            // SAFETY: `handle` is valid and guarded by `_guard`; `find_data` is writable.
            if unsafe { FindNextFileW(handle, &raw mut find_data) } == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(i32::try_from(ERROR_NO_MORE_FILES).unwrap_or(18)) {
                    return Err(err);
                }
                break;
            }
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::io;

    use tracing::debug;

    pub(super) fn set_thread_nice(nice: i32) {
        // SAFETY: `PRIO_PROCESS` with `who = 0` targets the calling Linux thread (TID).
        if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) } != 0 {
            debug!(
                nice,
                error = %io::Error::last_os_error(),
                "setpriority failed for current thread"
            );
        }
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use std::fs;
    use std::io;
    use std::path::Path;

    use super::{DirEntryKind, RawDirEntry};

    pub(super) fn visit_dir_entries<F>(dir: &Path, mut visitor: F) -> io::Result<()>
    where
        F: FnMut(RawDirEntry<'_>) -> io::Result<bool>,
    {
        for entry_res in fs::read_dir(dir)? {
            let entry = entry_res?;
            let ft = entry.file_type()?;
            let kind = if ft.is_symlink() {
                DirEntryKind::ReparseOrSymlink
            } else if ft.is_dir() {
                DirEntryKind::Dir
            } else if ft.is_file() {
                DirEntryKind::File
            } else {
                DirEntryKind::Other
            };
            let name = entry.file_name();
            let keep_going = visitor(RawDirEntry {
                name: name.as_os_str(),
                kind,
                size: 0,
            })?;
            if !keep_going {
                return Ok(());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::thread;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn qos_helpers_run_cleanly_on_background_threads() {
        let t1 = thread::spawn(enter_eco_background_qos);
        let t2 = thread::spawn(enter_worker_qos);
        t1.join().expect("eco thread");
        t2.join().expect("worker thread");
    }

    #[test]
    fn scans_empty_and_populated_directories() {
        let tmp = TempDir::new().expect("temp dir");
        let mut subdirs = Vec::new();
        assert_eq!(
            scan_dir_immediate(tmp.path(), &mut subdirs).expect("empty scan"),
            (0, 0, 0)
        );
        assert_eq!(subdirs, Vec::<PathBuf>::new());

        fs::write(tmp.path().join("a.bin"), vec![1u8; 128]).expect("write a");
        fs::write(tmp.path().join("b.bin"), vec![2u8; 64]).expect("write b");
        fs::create_dir(tmp.path().join("sub")).expect("mkdir sub");
        fs::write(tmp.path().join("sub/c.bin"), vec![3u8; 512]).expect("write c");

        let (bytes, files, dirs) = scan_dir_immediate(tmp.path(), &mut subdirs).expect("scan root");
        assert_eq!((bytes, files, dirs), (192, 2, 1));
        assert_eq!(subdirs, vec![tmp.path().join("sub")]);
        assert!(!is_unfollowed_dir_entry(tmp.path()).expect("root check"));
        assert!(is_unfollowed_dir_entry(&tmp.path().join("a.bin")).expect("file check"));

        let mut nested = Vec::new();
        let (nested_bytes, nested_files, nested_dir_count) =
            scan_dir_immediate(&subdirs[0], &mut nested).expect("scan sub");
        assert_eq!((nested_bytes, nested_files, nested_dir_count), (512, 1, 0));
        assert_eq!(nested, Vec::<PathBuf>::new());
    }

    #[test]
    fn visit_dir_entries_classifies_kinds_and_supports_early_stop() {
        let tmp = TempDir::new().expect("temp dir");
        let outside = TempDir::new().expect("outside dir");
        fs::write(tmp.path().join("alpha.txt"), b"hello").expect("write alpha");
        fs::write(tmp.path().join("beta.txt"), b"world!").expect("write beta");
        fs::create_dir(tmp.path().join("child_dir")).expect("mkdir child_dir");

        let link = tmp.path().join("link_out");
        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(outside.path(), &link).is_ok();
        #[cfg(windows)]
        let link_created = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(outside.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());

        let mut seen = Vec::new();
        visit_dir_entries(tmp.path(), |entry| {
            seen.push((entry.name.to_string_lossy().into_owned(), entry.kind));
            Ok(true)
        })
        .expect("visit all");

        assert!(seen.contains(&("alpha.txt".to_owned(), DirEntryKind::File)));
        assert!(seen.contains(&("beta.txt".to_owned(), DirEntryKind::File)));
        assert!(seen.contains(&("child_dir".to_owned(), DirEntryKind::Dir)));
        if link_created {
            assert!(seen.contains(&("link_out".to_owned(), DirEntryKind::ReparseOrSymlink)));
        }

        let mut count = 0usize;
        visit_dir_entries(tmp.path(), |_| {
            count += 1;
            Ok(false)
        })
        .expect("early stop");
        assert_eq!(count, 1, "returning Ok(false) must stop enumeration early");
    }

    #[test]
    fn skips_symlinked_directories() {
        let tmp = TempDir::new().expect("temp dir");
        let outside = TempDir::new().expect("outside dir");
        fs::write(outside.path().join("big.bin"), vec![9u8; 4096]).expect("write outside");
        fs::write(tmp.path().join("inside.bin"), vec![1u8; 32]).expect("write inside");

        let link = tmp.path().join("linked");
        #[cfg(unix)]
        let link_res = std::os::unix::fs::symlink(outside.path(), &link);
        #[cfg(windows)]
        let link_res = std::os::windows::fs::symlink_dir(outside.path(), &link);
        if link_res.is_err() {
            return;
        }

        assert!(is_unfollowed_dir_entry(&link).expect("symlink root check"));
        let mut subdirs: Vec<PathBuf> = Vec::new();
        let stats = scan_dir_immediate(tmp.path(), &mut subdirs).expect("scan with symlink");
        assert_eq!(stats, (32, 1, 0));
        assert_eq!(subdirs, Vec::<PathBuf>::new());
    }

    #[cfg(windows)]
    #[test]
    fn long_windows_paths_get_extended_length_prefix() {
        let long_drive = format!(r"C:\{}", "segment\\".repeat(32));
        let wide = windows_impl::build_find_pattern_wide(Path::new(&long_drive));
        let rendered = String::from_utf16_lossy(&wide[..wide.len() - 1]);
        assert!(rendered.starts_with(r"\\?\C:\"));
        assert!(rendered.ends_with(r"\*"));

        let long_unc = format!(r"\\server\share\{}", "segment\\".repeat(32));
        let wide_unc = windows_impl::build_find_pattern_wide(Path::new(&long_unc));
        let rendered_unc = String::from_utf16_lossy(&wide_unc[..wide_unc.len() - 1]);
        assert!(rendered_unc.starts_with(r"\\?\UNC\server\share\"));
        assert!(rendered_unc.ends_with(r"\*"));
    }
}
