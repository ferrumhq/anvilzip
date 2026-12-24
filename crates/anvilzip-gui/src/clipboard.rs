use std::path::{Path, PathBuf};

use clipboard_rs::{Clipboard, ClipboardContext};

/// Copies local file or directory paths onto the OS file clipboard (`CF_HDROP` on Windows,
/// URI list on Linux) so the user can paste them directly into Explorer, Nautilus, or chat apps.
///
/// # Errors
///
/// Returns a human-readable error string if the OS clipboard cannot be opened or updated.
pub fn copy_files_to_clipboard(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("No files selected to copy.".to_owned());
    }
    let ctx = ClipboardContext::new().map_err(|err| format!("Clipboard unavailable: {err}"))?;
    let items: Vec<String> = paths
        .iter()
        .map(|p| {
            let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            strip_win_verbatim_prefix(&abs)
        })
        .collect();
    ctx.set_files(items)
        .map_err(|err| format!("Failed to copy files to clipboard: {err}"))
}

/// Reads file paths currently stored on the OS file clipboard, if any.
///
/// # Errors
///
/// Returns an error string if the OS clipboard cannot be accessed.
pub fn read_files_from_clipboard() -> Result<Vec<PathBuf>, String> {
    let ctx = ClipboardContext::new().map_err(|err| {
        tracing::warn!(%err, "failed to open OS clipboard");
        "Clipboard unavailable".to_owned()
    })?;
    let raw = match ctx.get_files() {
        Ok(files) => files,
        Err(err) => {
            tracing::debug!(%err, "clipboard does not contain file entries");
            return Ok(Vec::new());
        }
    };
    let paths: Vec<PathBuf> = raw
        .into_iter()
        .filter_map(|entry| normalize_clipboard_path(&entry))
        .filter(|p| p.exists())
        .collect();
    Ok(paths)
}

/// Copies plain text onto the OS clipboard.
///
/// # Errors
///
/// Returns an error string if the OS clipboard cannot be opened or updated.
pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    let ctx = ClipboardContext::new().map_err(|err| format!("Clipboard unavailable: {err}"))?;
    ctx.set_text(text.to_owned())
        .map_err(|err| format!("Failed to copy text to clipboard: {err}"))
}

fn strip_win_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{stripped}");
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_owned();
        }
    }
    raw.into_owned()
}

fn normalize_clipboard_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(uri_path) = trimmed.strip_prefix("file://") {
        #[cfg(windows)]
        let cleaned = uri_path.trim_start_matches('/');
        #[cfg(not(windows))]
        let cleaned = uri_path;
        return Some(PathBuf::from(percent_decode(cleaned)));
    }
    Some(PathBuf::from(trimmed))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
