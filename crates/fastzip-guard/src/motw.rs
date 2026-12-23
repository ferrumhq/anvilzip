use std::path::Path;

#[cfg(windows)]
use fastzip_types::FastZipError;
use fastzip_types::{Result, SafeRelativePath};
use tracing::warn;

const DANGEROUS_EXTENSIONS: &[&str] = &[
    "7z", "bat", "cab", "chm", "cmd", "com", "cpl", "dll", "exe", "gz", "hta", "img", "inf", "iso",
    "jar", "js", "jse", "lnk", "msc", "msi", "msp", "ocx", "pif", "ps1", "py", "rar", "reg", "scr",
    "sh", "tar", "tgz", "txz", "tzst", "vb", "vbe", "vbs", "wsf", "wsh", "xz", "zip", "zst",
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

/// Reads the Windows `Zone.Identifier` NTFS Alternate Data Stream if present.
///
/// # Errors
///
/// Returns an I/O error if reading the stream fails for a reason other than the
/// stream being absent or unsupported by the underlying filesystem.
#[cfg(windows)]
pub fn read_motw(path: &Path) -> Result<Option<MotwTag>> {
    let ads_path = zone_identifier_path(path);
    match std::fs::read_to_string(&ads_path) {
        Ok(content) => Ok(MotwTag::from_raw(content)),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                || matches!(err.raw_os_error(), Some(1 | 50 | 87 | 123)) =>
        {
            Ok(None)
        }
        Err(err) => Err(FastZipError::Io(err)),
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

/// Writes `tag` into the target file's Windows `Zone.Identifier` Alternate Data Stream.
///
/// # Errors
///
/// Returns [`FastZipError::MotwPropagationFailed`] if the stream cannot be written.
#[cfg(windows)]
pub fn write_motw(target: &Path, tag: &MotwTag) -> Result<()> {
    let ads_path = zone_identifier_path(target);
    std::fs::write(&ads_path, tag.as_str().as_bytes()).map_err(|source| {
        FastZipError::MotwPropagationFailed {
            path: target.to_path_buf(),
            source,
        }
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
///
/// # Errors
///
/// Returns [`FastZipError::MotwPropagationFailed`] if the stream cannot be written.
pub fn propagate_motw(target: &Path, tag: &MotwTag, entry_path: &SafeRelativePath) -> Result<()> {
    if let Err(err) = write_motw(target, tag) {
        if is_dangerous_extension(entry_path)
            && let Err(remove_err) = std::fs::remove_file(target)
        {
            warn!(
                path = %target.display(),
                error = %remove_err,
                "failed to remove file after MoTW propagation failure"
            );
        }
        return Err(err);
    }
    Ok(())
}
