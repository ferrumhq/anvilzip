#[cfg(any(windows, test))]
use std::borrow::Cow;
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;

use anvilzip_types::Result;

use crate::cancel::CancelHandle;
use crate::ipc::ExtractSummary;

#[cfg(windows)]
pub(crate) mod windows;

#[cfg(any(windows, test))]
const WINDOWS_SHORT_PATH_LIMIT: usize = 248;
#[cfg(any(windows, test))]
const DROPFILES_HEADER_BYTES: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragOutEffects {
    CopyOnly,
    CopyOrMove,
}

/// What releasing the drag over a [`DragZone`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragZoneAction {
    MoveOrCopy,
    Add,
}

/// Drop target inside the source window, in physical pixels of its client area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DragZone {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub name: String,
    pub action: DragZoneAction,
}

pub struct DragRequest<'a> {
    /// For archive entries these are the planned staging paths, created by `materialize`.
    pub paths: Vec<PathBuf>,
    /// Picks the drag image: the paths may not exist yet.
    pub first_is_dir: bool,
    pub effects: DragOutEffects,
    pub zones: Vec<DragZone>,
    pub highlight_rgb: [u8; 3],
    /// Runs at most once, after the button is released over a foreign window that accepts
    /// the drop. Never runs for a release over the source window.
    pub materialize: Option<Box<dyn FnOnce() -> Result<()> + 'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragOutOutcome {
    Copied,
    Moved,
    Cancelled,
    /// Released over the source window; `zone` indexes [`DragRequest::zones`].
    ReleasedOnSelf {
        zone: Option<usize>,
        copy: bool,
    },
    Unsupported,
}

/// Starts a native OS file drag-and-drop operation and blocks until it ends.
///
/// Must only be invoked from the GUI main thread (never inside `--internal-sandbox-worker`),
/// while the left mouse button is held over the source window.
/// On non-Windows platforms, returns [`DragOutOutcome::Unsupported`].
///
/// # Errors
///
/// Returns an error if OLE or the data object cannot be set up, if the thread has no window
/// to drag from, or if [`DragRequest::materialize`] fails.
pub fn start_os_file_drag(request: DragRequest<'_>) -> Result<DragOutOutcome> {
    #[cfg(windows)]
    {
        windows::start_os_file_drag(request)
    }
    #[cfg(not(windows))]
    {
        drop(request);
        Ok(DragOutOutcome::Unsupported)
    }
}

/// Runs `work` for [`DragRequest::materialize`] without freezing the window that started the
/// drag.
///
/// On Windows `work` runs on another thread while the caller waits; after half a second a system
/// progress dialog appears, and its `Cancel` button or Escape triggers `cancel`. `work` reports
/// progress through its argument; `total_bytes` of `None` shows an indeterminate bar. Elsewhere
/// `work` is called directly.
///
/// # Errors
///
/// Returns the error of `work`, `Interrupted` if `cancel` was triggered, or an I/O error if the
/// thread cannot be started or panics.
pub fn run_with_drag_progress<T, F>(
    title: &str,
    total_bytes: Option<u64>,
    cancel: &CancelHandle,
    work: F,
) -> Result<T>
where
    T: Send,
    F: FnOnce(&mut dyn FnMut(ExtractSummary)) -> Result<T> + Send,
{
    #[cfg(windows)]
    {
        windows::progress::run(title, total_bytes, cancel, work)
    }
    #[cfg(not(windows))]
    {
        // Only the Windows wait has something to show or cancel.
        tracing::debug!(
            title,
            ?total_bytes,
            ?cancel,
            "running without a progress dialog"
        );
        work(&mut |_| {})
    }
}

#[cfg(any(windows, test))]
pub(crate) fn hit_zone(zones: &[DragZone], x: i32, y: i32) -> Option<usize> {
    zones
        .iter()
        .position(|z| x >= z.left && x < z.right && y >= z.top && y < z.bottom)
}

#[cfg(any(windows, test))]
pub(crate) fn encode_dropfiles_payload(paths: &[PathBuf]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(DROPFILES_HEADER_BYTES as usize + paths.len() * 64 + 4);
    // Win32 DROPFILES header: pFiles (20), pt.x (0), pt.y (0), fNC (0), fWide (1).
    payload.extend_from_slice(&DROPFILES_HEADER_BYTES.to_le_bytes());
    payload.extend_from_slice(&0i32.to_le_bytes());
    payload.extend_from_slice(&0i32.to_le_bytes());
    payload.extend_from_slice(&0i32.to_le_bytes());
    payload.extend_from_slice(&1i32.to_le_bytes());

    if paths.is_empty() {
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        return payload;
    }

    for path in paths {
        encode_path_utf16le(path, &mut payload);
        payload.extend_from_slice(&0u16.to_le_bytes());
    }
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload
}

#[cfg(any(windows, test))]
fn encode_path_utf16le(path: &Path, out: &mut Vec<u8>) {
    if let Some(raw) = path.to_str() {
        let normalized = normalize_drop_path_str(raw);
        for unit in normalized.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        for unit in path.as_os_str().encode_wide() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    #[cfg(not(windows))]
    {
        let lossy = path.to_string_lossy();
        let normalized = normalize_drop_path_str(&lossy);
        for unit in normalized.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
}

#[cfg(any(windows, test))]
fn normalize_drop_path_str(raw: &str) -> Cow<'_, str> {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        let cleaned = format!(r"\\{unc}");
        if cleaned.encode_utf16().count() < WINDOWS_SHORT_PATH_LIMIT {
            return Cow::Owned(cleaned);
        }
        return Cow::Borrowed(raw);
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && rest.encode_utf16().count() < WINDOWS_SHORT_PATH_LIMIT
        {
            return Cow::Borrowed(rest);
        }
    }
    Cow::Borrowed(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_utf16le_units(bytes: &[u8]) -> Vec<u16> {
        assert_eq!(bytes.len() % 2, 0);
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect()
    }

    #[test]
    fn drag_progress_returns_the_result_of_the_work() {
        let cancel = CancelHandle::new();
        let value = run_with_drag_progress("test", Some(10), &cancel, |progress| {
            progress(ExtractSummary {
                files_extracted: 1,
                dirs_created: 0,
                bytes_written: 10,
            });
            Ok(7)
        })
        .unwrap();
        assert_eq!(value, 7);
    }

    #[cfg(windows)]
    #[test]
    fn drag_progress_discards_the_result_after_cancellation() {
        let cancel = CancelHandle::new();
        let result = run_with_drag_progress("test", None, &cancel, |_| {
            cancel.cancel();
            Ok(())
        });
        assert!(matches!(
            result,
            Err(anvilzip_types::AnvilZipError::Io(err))
                if err.kind() == std::io::ErrorKind::Interrupted
        ));
    }

    #[cfg(windows)]
    #[test]
    fn drag_progress_turns_a_panic_into_an_error() {
        let cancel = CancelHandle::new();
        let result: Result<()> =
            run_with_drag_progress("test", None, &cancel, |_| panic!("worker failure"));
        assert!(result.is_err());
    }

    #[test]
    fn encode_dropfiles_writes_valid_header_and_double_nul_paths() {
        let paths = vec![
            PathBuf::from(r"C:\Users\Alice\report.txt"),
            PathBuf::from(r"D:\Data\тест.zip"),
        ];
        let payload = encode_dropfiles_payload(&paths);

        assert!(payload.len() >= 20);
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 20);
        assert_eq!(i32::from_le_bytes(payload[4..8].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(payload[8..12].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(payload[12..16].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(payload[16..20].try_into().unwrap()), 1);

        let units = decode_utf16le_units(&payload[20..]);
        let mut expected: Vec<u16> = r"C:\Users\Alice\report.txt".encode_utf16().collect();
        expected.push(0);
        expected.extend(r"D:\Data\тест.zip".encode_utf16());
        expected.push(0);
        expected.push(0);
        assert_eq!(units, expected);
    }

    #[test]
    fn encode_dropfiles_strips_short_verbatim_and_unc_prefixes_but_keeps_long_paths() {
        let short_drive = PathBuf::from(r"\\?\C:\Temp\file.txt");
        let short_unc = PathBuf::from(r"\\?\UNC\server\share\doc.pdf");
        let long_segment = "a".repeat(250);
        let long_verbatim = format!(r"\\?\C:\{long_segment}\deep.txt");
        let paths = vec![short_drive, short_unc, PathBuf::from(&long_verbatim)];

        let payload = encode_dropfiles_payload(&paths);
        let units = decode_utf16le_units(&payload[20..]);
        let decoded = String::from_utf16(&units).unwrap();
        let parts: Vec<&str> = decoded.split('\0').collect();
        assert_eq!(
            parts,
            vec![
                r"C:\Temp\file.txt",
                r"\\server\share\doc.pdf",
                long_verbatim.as_str(),
                "",
                "",
            ]
        );
    }

    #[test]
    fn encode_dropfiles_handles_empty_path_list() {
        let payload = encode_dropfiles_payload(&[]);
        assert_eq!(payload.len(), 24);
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 20);
        assert_eq!(i32::from_le_bytes(payload[16..20].try_into().unwrap()), 1);
        assert_eq!(&payload[20..24], &[0, 0, 0, 0]);
    }

    #[test]
    fn hit_zone_excludes_right_and_bottom_edges() {
        let zone = |top, bottom| DragZone {
            left: 10,
            top,
            right: 100,
            bottom,
            name: String::new(),
            action: DragZoneAction::Add,
        };
        let zones = [zone(20, 50), zone(50, 80)];

        assert_eq!(hit_zone(&zones, 10, 20), Some(0));
        assert_eq!(hit_zone(&zones, 99, 49), Some(0));
        assert_eq!(hit_zone(&zones, 10, 50), Some(1));
        assert_eq!(hit_zone(&zones, 100, 30), None);
        assert_eq!(hit_zone(&zones, 9, 30), None);
        assert_eq!(hit_zone(&zones, 50, 80), None);
        assert_eq!(hit_zone(&[], 50, 30), None);
    }
}
