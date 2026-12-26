#[cfg(any(windows, test))]
use std::borrow::Cow;
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;

use anvilzip_types::Result;

#[cfg(windows)]
mod windows;

#[cfg(any(windows, test))]
const WINDOWS_SHORT_PATH_LIMIT: usize = 248;
#[cfg(any(windows, test))]
const DROPFILES_HEADER_BYTES: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragOutEffects {
    CopyOnly,
    CopyOrMove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragOutOutcome {
    Copied,
    Moved,
    Cancelled,
    Unsupported,
}

pub enum DragOutSource<'a> {
    Paths(&'a [PathBuf]),
    Lazy(Box<dyn FnOnce() -> Result<Vec<PathBuf>> + 'a>),
}

/// Starts a native OS file drag-and-drop operation for `source`.
///
/// Must only be invoked from the GUI main thread (never inside `--internal-sandbox-worker`).
/// On Windows, runs OLE `DoDragDrop` with `CF_HDROP` (and `Preferred DropEffect` for `CopyOnly`),
/// evaluating [`DragOutSource::Lazy`] at most once when the drop target requests file paths.
/// On non-Windows platforms, returns [`DragOutOutcome::Unsupported`].
///
/// # Errors
///
/// Returns an error if OLE initialization fails or if evaluating [`DragOutSource::Lazy`] fails.
pub fn start_os_file_drag(
    source: DragOutSource<'_>,
    effects: DragOutEffects,
) -> Result<DragOutOutcome> {
    #[cfg(windows)]
    {
        windows::start_os_file_drag(source, effects)
    }
    #[cfg(not(windows))]
    {
        drop((source, effects));
        Ok(DragOutOutcome::Unsupported)
    }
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
}
