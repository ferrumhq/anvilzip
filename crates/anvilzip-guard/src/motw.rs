#[cfg(windows)]
use std::fs::{File, OpenOptions};
#[cfg(windows)]
use std::io::{Read, Write};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

#[cfg(windows)]
use anvilzip_types::AnvilZipError;
use anvilzip_types::{Result, SafeRelativePath};
use tracing::warn;

#[cfg(windows)]
const FILE_WRITE_DATA: u32 = 0x0000_0002;
#[cfg(windows)]
const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
#[cfg(windows)]
const MAX_ZONE_IDENTIFIER_BYTES: u64 = 64 * 1024;

const DANGEROUS_EXTENSIONS: &[&str] = &[
    "7z",
    "appimage",
    "appinstaller",
    "application",
    "appref-ms",
    "appx",
    "appxbundle",
    "bat",
    "bz2",
    "cab",
    "chm",
    "cmd",
    "com",
    "cpl",
    "deb",
    "desktop",
    "diagcab",
    "dll",
    "docm",
    "dotm",
    "exe",
    "gadget",
    "gz",
    "hta",
    "img",
    "inf",
    "iso",
    "jar",
    "jnlp",
    "js",
    "jse",
    "library-ms",
    "lnk",
    "msc",
    "msi",
    "msix",
    "msixbundle",
    "msp",
    "mst",
    "ocx",
    "pif",
    "potm",
    "ppam",
    "ppsm",
    "pptm",
    "ps1",
    "ps1xml",
    "psd1",
    "psm1",
    "py",
    "pyw",
    "pyz",
    "rar",
    "reg",
    "rpm",
    "run",
    "scf",
    "scr",
    "sct",
    "search-ms",
    "searchconnector-ms",
    "settingcontent-ms",
    "sh",
    "sldm",
    "tar",
    "tbz",
    "tbz2",
    "tgz",
    "txz",
    "tzst",
    "url",
    "vb",
    "vbe",
    "vbs",
    "vhd",
    "vhdx",
    "website",
    "wim",
    "wsc",
    "wsf",
    "wsh",
    "xla",
    "xlam",
    "xll",
    "xlsb",
    "xlsm",
    "xltm",
    "xz",
    "zip",
    "zst",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotwTag {
    raw_zone_transfer: String,
}

impl MotwTag {
    #[must_use]
    pub fn internet() -> Self {
        Self {
            raw_zone_transfer: "[ZoneTransfer]\r\nZoneId=3\r\n".to_owned(),
        }
    }

    #[must_use]
    pub fn from_raw(content: String) -> Option<Self> {
        if content.trim().is_empty() {
            return None;
        }
        Some(Self {
            raw_zone_transfer: content,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw_zone_transfer
    }
}

#[must_use]
pub fn is_dangerous_extension(path: &SafeRelativePath) -> bool {
    let Some(ext) = path.extension() else {
        return false;
    };
    DANGEROUS_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

#[cfg(windows)]
fn zone_identifier_path(path: &Path) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(":Zone.Identifier");
    std::path::PathBuf::from(os)
}

#[cfg(windows)]
fn is_unsupported_ads_fs_error(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(1 | 50 | 87 | 123))
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn is_unsupported_ads_fs_error(_err: &std::io::Error) -> bool {
    false
}

/// Reads the Windows `Zone.Identifier` NTFS Alternate Data Stream if present.
///
/// A stream that is oversized or not valid UTF-8 still proves the file was tagged, so it
/// is reported as [`MotwTag::internet`] rather than as a missing tag.
///
/// # Errors
///
/// Returns an I/O error if reading the stream fails for a reason other than the
/// stream being absent or unsupported by the underlying filesystem.
#[cfg(windows)]
pub fn read_motw(path: &Path) -> Result<Option<MotwTag>> {
    let ads_path = zone_identifier_path(path);
    let mut raw = Vec::new();
    let outcome = File::open(&ads_path).and_then(|stream| {
        stream
            .take(MAX_ZONE_IDENTIFIER_BYTES + 1)
            .read_to_end(&mut raw)
    });
    match outcome {
        Ok(len) if len as u64 > MAX_ZONE_IDENTIFIER_BYTES => {
            warn!(
                path = %path.display(),
                limit = MAX_ZONE_IDENTIFIER_BYTES,
                "Zone.Identifier exceeds the size limit; treating file as internet-sourced"
            );
            Ok(Some(MotwTag::internet()))
        }
        Ok(_) => match String::from_utf8(raw) {
            Ok(content) => Ok(MotwTag::from_raw(content)),
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "Zone.Identifier is not valid UTF-8; treating file as internet-sourced"
                );
                Ok(Some(MotwTag::internet()))
            }
        },
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound || is_unsupported_ads_fs_error(&err) =>
        {
            Ok(None)
        }
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

/// Returns `Ok(None)` on non-Windows platforms where NTFS `Zone.Identifier` does not exist.
///
/// # Errors
///
/// Never returns an error on non-Windows platforms.
#[cfg(not(windows))]
pub fn read_motw(_path: &Path) -> Result<Option<MotwTag>> {
    Ok(None)
}

/// Writes `tag` into the target file's Windows `Zone.Identifier` Alternate Data Stream
/// using minimal `FILE_WRITE_DATA` access with full sharing so it can execute while the
/// primary file handle is still open.
///
/// # Errors
///
/// Returns [`AnvilZipError::MotwPropagationFailed`] if the stream cannot be written.
#[cfg(windows)]
pub fn write_motw(target: &Path, tag: &MotwTag) -> Result<()> {
    let ads_path = zone_identifier_path(target);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .access_mode(FILE_WRITE_DATA)
        .share_mode(FILE_SHARE_ALL)
        .open(&ads_path)
        .map_err(|source| AnvilZipError::MotwPropagationFailed {
            path: target.to_path_buf(),
            source,
        })?;
    file.write_all(tag.as_str().as_bytes())
        .map_err(|source| AnvilZipError::MotwPropagationFailed {
            path: target.to_path_buf(),
            source,
        })
}

/// No-op on non-Windows platforms.
///
/// # Errors
///
/// Never returns an error on non-Windows platforms.
#[cfg(not(windows))]
pub fn write_motw(_target: &Path, _tag: &MotwTag) -> Result<()> {
    Ok(())
}

/// Propagates `tag` onto an extracted file. If writing MoTW fails for an executable,
/// script, or nested archive, the extracted file is removed before returning `Err`.
/// For non-executable files on filesystems that do not support NTFS ADS (FAT32/exFAT),
/// logs a warning instead of aborting extraction.
///
/// # Errors
///
/// Returns [`AnvilZipError::MotwPropagationFailed`] if the stream cannot be written on an
/// ADS-capable filesystem or for any dangerous extension on an unsupported filesystem.
pub fn propagate_motw(target: &Path, tag: &MotwTag, entry_path: &SafeRelativePath) -> Result<()> {
    apply_motw_before_close_with(target, tag, entry_path, write_motw, || {})
}

/// Writes `Zone.Identifier` while the primary file handle is still open so Windows
/// receives a single final cleanup event with MoTW already present. Always invokes
/// `close_primary` before removing `target` on failure to avoid `ERROR_SHARING_VIOLATION`.
pub(crate) fn apply_motw_before_close<F>(
    target: &Path,
    tag: &MotwTag,
    entry_path: &SafeRelativePath,
    close_primary: F,
) -> Result<()>
where
    F: FnOnce(),
{
    apply_motw_before_close_with(target, tag, entry_path, write_motw, close_primary)
}

fn apply_motw_before_close_with<W, F>(
    target: &Path,
    tag: &MotwTag,
    entry_path: &SafeRelativePath,
    writer: W,
    close_primary: F,
) -> Result<()>
where
    W: FnOnce(&Path, &MotwTag) -> Result<()>,
    F: FnOnce(),
{
    match writer(target, tag) {
        Ok(()) => {
            close_primary();
            Ok(())
        }
        Err(err) => {
            let dangerous = is_dangerous_extension(entry_path);
            let unsupported_fs = matches!(
                &err,
                anvilzip_types::AnvilZipError::MotwPropagationFailed { source, .. }
                    if is_unsupported_ads_fs_error(source)
            );
            close_primary();
            if !dangerous && unsupported_fs {
                warn!(
                    path = %target.display(),
                    error = %err,
                    "target filesystem does not support Zone.Identifier ADS for non-executable file"
                );
                return Ok(());
            }
            if dangerous && let Err(remove_err) = std::fs::remove_file(target) {
                warn!(
                    path = %target.display(),
                    error = %remove_err,
                    "failed to remove file after MoTW propagation failure"
                );
            }
            Err(err)
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn unsupported_fs_allows_safe_file_and_blocks_dangerous_file() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let tag = MotwTag::internet();

        let safe_file = dir.path().join("readme.txt");
        std::fs::write(&safe_file, b"hello").expect("write safe");
        let safe_rel = SafeRelativePath::parse("readme.txt").expect("rel");
        let res = apply_motw_before_close_with(
            &safe_file,
            &tag,
            &safe_rel,
            |p, _| {
                Err(AnvilZipError::MotwPropagationFailed {
                    path: p.to_path_buf(),
                    source: std::io::Error::from_raw_os_error(50),
                })
            },
            || {},
        );
        assert!(res.is_ok(), "non-executable on FAT32/exFAT should succeed");
        assert!(safe_file.exists());

        let exe_file = dir.path().join("setup.exe");
        std::fs::write(&exe_file, b"MZ").expect("write exe");
        let exe_rel = SafeRelativePath::parse("setup.exe").expect("rel");
        let err = apply_motw_before_close_with(
            &exe_file,
            &tag,
            &exe_rel,
            |p, _| {
                Err(AnvilZipError::MotwPropagationFailed {
                    path: p.to_path_buf(),
                    source: std::io::Error::from_raw_os_error(50),
                })
            },
            || {},
        );
        assert!(matches!(
            err,
            Err(AnvilZipError::MotwPropagationFailed { .. })
        ));
        assert!(!exe_file.exists(), "dangerous file must be removed");
    }

    #[test]
    fn apply_motw_before_close_succeeds_while_primary_open_and_closes_before_remove_on_error() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let tag = MotwTag::internet();

        let ok_path = dir.path().join("ok.exe");
        let mut ok_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&ok_path)
            .expect("open ok");
        ok_file.write_all(b"MZ\x90\x00").expect("write ok");
        ok_file.flush().expect("flush ok");
        let ok_rel = SafeRelativePath::parse("ok.exe").expect("rel");
        apply_motw_before_close(&ok_path, &tag, &ok_rel, || drop(ok_file))
            .expect("write_motw while primary handle is open");
        assert_eq!(read_motw(&ok_path).expect("read motw"), Some(tag.clone()));

        let fail_path = dir.path().join("blocked.exe");
        let mut fail_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&fail_path)
            .expect("open fail");
        fail_file.write_all(b"MZ\x90\x00").expect("write fail");
        fail_file.flush().expect("flush fail");
        let fail_rel = SafeRelativePath::parse("blocked.exe").expect("rel");
        let err = apply_motw_before_close_with(
            &fail_path,
            &tag,
            &fail_rel,
            |p, _| {
                Err(AnvilZipError::MotwPropagationFailed {
                    path: p.to_path_buf(),
                    source: std::io::Error::from_raw_os_error(5),
                })
            },
            || drop(fail_file),
        );
        assert!(matches!(
            err,
            Err(AnvilZipError::MotwPropagationFailed { .. })
        ));
        assert!(
            !fail_path.exists(),
            "primary handle must be closed before removing dangerous file"
        );
    }

    fn file_with_zone_stream(
        dir: &tempfile::TempDir,
        stream: Option<&[u8]>,
    ) -> std::io::Result<std::path::PathBuf> {
        let path = dir.path().join("download.zip");
        std::fs::write(&path, b"PK")?;
        if let Some(bytes) = stream {
            std::fs::write(zone_identifier_path(&path), bytes)?;
        }
        Ok(path)
    }

    #[test]
    fn read_motw_preserves_valid_tags_and_reports_missing_or_empty_streams_as_none() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let raw = "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/a.zip\r\n";
        let path = file_with_zone_stream(&dir, Some(raw.as_bytes())).expect("fixture");
        let tag = read_motw(&path).expect("read tag").expect("tag present");
        assert_eq!(tag.as_str(), raw);

        let at_limit = "a".repeat(64 * 1024);
        let path = file_with_zone_stream(&dir, Some(at_limit.as_bytes())).expect("fixture");
        let tag = read_motw(&path).expect("read tag").expect("tag present");
        assert_eq!(tag.as_str(), at_limit);

        let path = file_with_zone_stream(&dir, Some(b"")).expect("fixture");
        assert_eq!(read_motw(&path).expect("read empty stream"), None);

        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = file_with_zone_stream(&dir, None).expect("fixture");
        assert_eq!(read_motw(&path).expect("read missing stream"), None);
    }

    #[test]
    fn read_motw_treats_non_utf8_stream_as_internet() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = file_with_zone_stream(&dir, Some(b"[ZoneTransfer]\r\nZoneId=3\r\n\xFF\xFE"))
            .expect("fixture");
        assert_eq!(
            read_motw(&path).expect("malformed tag must not fail"),
            Some(MotwTag::internet())
        );
    }

    #[test]
    fn read_motw_treats_oversized_stream_as_internet() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = file_with_zone_stream(&dir, Some(&vec![b'a'; 64 * 1024 + 1])).expect("fixture");
        assert_eq!(
            read_motw(&path).expect("oversized tag must not fail"),
            Some(MotwTag::internet())
        );
    }
}
