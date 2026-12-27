use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{PathValidationError, SafeRelativePath};
use tracing::warn;

fn parse_single_name(name: &str) -> Result<SafeRelativePath, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("Name cannot be empty.".to_owned());
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err("Name cannot contain path separators.".to_owned());
    }

    let safe = SafeRelativePath::parse(trimmed).map_err(|err| match err {
        PathValidationError::Empty => {
            if trimmed == "." {
                "Name cannot be '.' or '..'.".to_owned()
            } else {
                "Name cannot be empty.".to_owned()
            }
        }
        PathValidationError::TooLong { max, .. } => {
            format!("Name exceeds maximum length of {max} bytes.")
        }
        PathValidationError::TooDeep { .. } => "Name cannot contain path separators.".to_owned(),
        PathValidationError::AbsoluteOrPrefixed => {
            "Name cannot be an absolute or drive-prefixed path.".to_owned()
        }
        PathValidationError::ParentTraversal => "Name cannot be '.' or '..'.".to_owned(),
        PathValidationError::ControlCharacter { .. } => {
            "Name cannot contain control characters.".to_owned()
        }
        PathValidationError::AlternateDataStream => {
            "Name cannot contain ':' (alternate data stream separator).".to_owned()
        }
        PathValidationError::ForbiddenCharacter { character } => {
            format!("Name contains forbidden character `{character}`.")
        }
        PathValidationError::ReservedWindowsName { component } => {
            format!("Name `{component}` is a reserved Windows device name.")
        }
        PathValidationError::TrailingDotOrSpace { .. } => {
            "Name cannot end with a space or period.".to_owned()
        }
        PathValidationError::UnicodeSpoofing { .. } => {
            "Name contains forbidden Unicode spoofing or non-ASCII whitespace characters."
                .to_owned()
        }
        PathValidationError::SuspiciousWhitespacePadding { .. } => {
            "Name contains suspicious consecutive whitespace padding.".to_owned()
        }
    })?;

    if safe.as_str().contains('/') {
        return Err("Name cannot contain path separators.".to_owned());
    }
    Ok(safe)
}

/// Validates a single filename or folder name entered by the user (no path separators or traversal).
///
/// # Errors
///
/// Returns a user-facing validation error if the name is empty, contains separators, or is reserved.
#[allow(dead_code)]
pub fn validate_single_name(name: &str) -> Result<&str, String> {
    parse_single_name(name).map(|_| name.trim())
}

/// Renames a local file or folder within its parent directory.
///
/// # Errors
///
/// Returns an error if validation fails, the destination already exists, or the OS rename fails.
pub fn rename_local_item(source: &Path, new_name: &str) -> Result<PathBuf, String> {
    let safe = parse_single_name(new_name)?;
    let clean = safe.as_str();
    let parent = source
        .parent()
        .ok_or_else(|| "Cannot rename a root directory.".to_owned())?;
    let target = safe.join_onto(parent);
    if target == source {
        return Ok(target);
    }
    let same_case_insensitive = source
        .file_name()
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(clean));
    if !(is_path_free(&target)? || same_case_insensitive && is_same_entry(source, &target)?) {
        return Err(format!("An item named \"{clean}\" already exists."));
    }
    fs::rename(source, &target).map_err(|err| format!("Could not rename: {err}"))?;
    Ok(target)
}

/// Tells a case-only rename apart from a second item whose name differs only in case.
fn is_same_entry(source: &Path, target: &Path) -> Result<bool, String> {
    let fail = |err: io::Error| {
        format!(
            "Cannot compare `{}` with `{}`: {err}",
            source.display(),
            target.display()
        )
    };
    let first = fs::symlink_metadata(source).map_err(fail)?;
    let second = fs::symlink_metadata(target).map_err(fail)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(first.dev() == second.dev() && first.ino() == second.ino())
    }
    #[cfg(not(unix))]
    {
        // `canonicalize` follows links, so a link and its own destination must not match.
        Ok(
            first.file_type().is_symlink() == second.file_type().is_symlink()
                && fs::canonicalize(source).map_err(fail)?
                    == fs::canonicalize(target).map_err(fail)?,
        )
    }
}

/// Creates a new subdirectory inside `parent_dir`.
///
/// # Errors
///
/// Returns an error if validation fails, the folder already exists, or `create_dir` fails.
pub fn create_local_folder(parent_dir: &Path, name: &str) -> Result<PathBuf, String> {
    let safe = parse_single_name(name)?;
    let clean = safe.as_str();
    let target = safe.join_onto(parent_dir);
    if target.exists() {
        return Err(format!("An item named \"{clean}\" already exists."));
    }
    fs::create_dir(&target).map_err(|err| format!("Could not create folder: {err}"))?;
    Ok(target)
}

/// Deletes local paths either to the OS Recycle Bin / Trash or permanently.
///
/// # Errors
///
/// Returns an error if any target fails to be deleted.
pub fn delete_local_items(paths: &[PathBuf], permanent: bool) -> Result<usize, String> {
    if paths.is_empty() {
        return Ok(0);
    }
    if !permanent {
        trash::delete_all(paths)
            .map_err(|err| format!("Failed to move items to Recycle Bin / Trash: {err}"))?;
        return Ok(paths.len());
    }
    for path in paths {
        let meta = fs::symlink_metadata(path)
            .map_err(|err| format!("Failed to inspect `{}`: {err}", path.display()))?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(path)
                .map_err(|err| format!("Failed to delete `{}`: {err}", path.display()))?;
        } else {
            fs::remove_file(path)
                .map_err(|err| format!("Failed to delete `{}`: {err}", path.display()))?;
        }
    }
    Ok(paths.len())
}

/// Copies `sources` into `dest_dir`, generating `"name - Copy"` suffixes when a collision occurs.
///
/// # Errors
///
/// Returns an error if copying any source fails or if a directory would be copied into itself.
pub fn paste_local_items(sources: &[PathBuf], dest_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut created = Vec::new();
    for src in sources {
        let Some(name) = src.file_name() else {
            continue;
        };
        let target = unique_destination_path(dest_dir, &name.to_string_lossy())?;
        let meta = fs::symlink_metadata(src)
            .map_err(|err| format!("Cannot access `{}`: {err}", src.display()))?;
        if meta.is_dir() {
            let src_canon = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
            let dst_canon = fs::canonicalize(dest_dir).unwrap_or_else(|_| dest_dir.to_path_buf());
            if dst_canon.starts_with(&src_canon) {
                return Err(format!(
                    "Cannot copy folder `{}` into itself.",
                    src.display()
                ));
            }
            copy_dir_recursive(src, &target)
                .map_err(|err| format!("Failed to copy folder `{}`: {err}", src.display()))?;
        } else {
            fs::copy(src, &target)
                .map_err(|err| format!("Failed to copy `{}`: {err}", src.display()))?;
        }
        created.push(target);
    }
    Ok(created)
}

/// Moves `sources` into `dest_dir`, using fast `fs::rename` with a safe copy-then-remove
/// fallback across volumes, cycle detection, symlink refusal, and non-overwriting names.
///
/// # Errors
///
/// Returns an error if moving fails, a source is a symlink/reparse point, or a folder would
/// be moved into itself or a descendant.
pub fn move_local_items(sources: &[PathBuf], dest_dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dest_dir.is_dir() {
        return Err(format!(
            "Destination `{}` is not a folder.",
            dest_dir.display()
        ));
    }
    let dst_canon = fs::canonicalize(dest_dir).unwrap_or_else(|_| dest_dir.to_path_buf());
    let mut moved = Vec::new();
    for src in sources {
        let Some(name) = src.file_name() else {
            continue;
        };
        if src.parent().is_some_and(|parent| {
            parent == dest_dir || fs::canonicalize(parent).is_ok_and(|canon| canon == dst_canon)
        }) {
            continue;
        }
        let meta = fs::symlink_metadata(src)
            .map_err(|err| format!("Cannot access `{}`: {err}", src.display()))?;
        if is_unfollowed_link(&meta) {
            return Err(format!("Cannot move symbolic link `{}`.", src.display()));
        }
        if meta.is_dir() {
            let src_canon = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
            if dst_canon.starts_with(&src_canon) {
                return Err(format!(
                    "Cannot move folder `{}` into itself.",
                    src.display()
                ));
            }
        }
        let target = unique_destination_path(dest_dir, &name.to_string_lossy())?;
        match fs::rename(src, &target) {
            Ok(()) => moved.push(target),
            Err(err) if is_cross_device_error(&err) => {
                copy_then_remove(src, &target, meta.is_dir())?;
                moved.push(target);
            }
            Err(err) => {
                return Err(format!("Failed to move `{}`: {err}", src.display()));
            }
        }
    }
    Ok(moved)
}

fn is_cross_device_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    if err.raw_os_error() == Some(17) {
        return true;
    }
    err.kind() == io::ErrorKind::CrossesDevices
}

fn is_unfollowed_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn copy_then_remove(src: &Path, target: &Path, is_dir: bool) -> Result<(), String> {
    if is_dir {
        match copy_dir_recursive(src, target) {
            Ok(None) => {}
            Ok(Some(skipped)) => {
                remove_partial_copy(target);
                return Err(format!(
                    "Cannot move folder `{}`: `{}` is a link or special file that cannot be copied to another drive.",
                    src.display(),
                    skipped.display()
                ));
            }
            Err(err) => {
                remove_partial_copy(target);
                return Err(format!("Failed to copy folder `{}`: {err}", src.display()));
            }
        }
        fs::remove_dir_all(src).map_err(|err| {
            format!(
                "Copied folder `{}` but failed to remove source: {err}",
                src.display()
            )
        })
    } else {
        fs::copy(src, target)
            .map_err(|err| format!("Failed to copy `{}`: {err}", src.display()))?;
        fs::remove_file(src).map_err(|err| {
            format!(
                "Copied `{}` but failed to remove source: {err}",
                src.display()
            )
        })
    }
}

fn remove_partial_copy(target: &Path) {
    if let Err(err) = fs::remove_dir_all(target)
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!(
            path = %target.display(),
            error = %err,
            "failed to remove partial target directory after cross-device copy error"
        );
    }
}

const MAX_UNIQUE_ARCHIVE_ATTEMPTS: u32 = 10_000;

/// Builds a non-overwriting archive path `<dir>/<stem>.<ext>` (falling back to `<stem> (2).<ext>`,
/// `<stem> (3).<ext>`, ...) validated via [`SafeRelativePath::parse`] and [`SafeRelativePath::join_onto`].
///
/// # Errors
///
/// Returns an error if `ext` is empty/invalid, filesystem metadata cannot be inspected, or all
/// candidate names up to the attempt ceiling are already taken.
pub fn unique_archive_output_path(
    dir: &Path,
    base_stem: &str,
    ext: &str,
) -> Result<PathBuf, String> {
    let clean_ext = ext.trim().trim_start_matches('.');
    if clean_ext.is_empty() {
        return Err("Archive extension cannot be empty.".to_owned());
    }
    let stem = sanitize_archive_stem(base_stem, clean_ext);
    for attempt in 1u32..=MAX_UNIQUE_ARCHIVE_ATTEMPTS {
        let file_name = if attempt == 1 {
            format!("{stem}.{clean_ext}")
        } else {
            format!("{stem} ({attempt}).{clean_ext}")
        };
        let safe = parse_single_name(&file_name)?;
        let candidate = safe.join_onto(dir);
        if is_path_free(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(format!(
        "Could not find an available archive name for `{stem}.{clean_ext}` after {MAX_UNIQUE_ARCHIVE_ATTEMPTS} attempts."
    ))
}

/// Computes `(parent_dir, output_zip_path, include_root)` for an immediate `--quick-zip` launch.
///
/// # Errors
///
/// Returns an error if `inputs` is empty or no unique `.zip` path can be allocated in `parent_dir`.
pub fn suggest_quick_zip_destination(
    inputs: &[PathBuf],
) -> Result<(PathBuf, PathBuf, bool), String> {
    let Some(first) = inputs.first() else {
        return Err("No input paths specified for quick archive.".to_owned());
    };
    let parent_dir = first
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let (stem, include_root) = if inputs.len() == 1 {
        let name = first
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if first.is_dir() {
            (name, true)
        } else {
            (
                anvilzip_types::strip_archive_suffix(&name).to_owned(),
                false,
            )
        }
    } else {
        let name = parent_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        (name, false)
    };
    let output_zip_path = unique_archive_output_path(&parent_dir, &stem, "zip")?;
    Ok((parent_dir, output_zip_path, include_root))
}

fn sanitize_archive_stem<'a>(base_stem: &'a str, clean_ext: &str) -> &'a str {
    let trimmed = base_stem.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return "archive";
    }
    let probe = format!("{trimmed}.{clean_ext}");
    if parse_single_name(&probe).is_ok() {
        trimmed
    } else {
        "archive"
    }
}

fn is_path_free(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(!path.exists()),
        Err(err) => Err(format!("Cannot inspect `{}`: {err}", path.display())),
    }
}

/// Returns the character count of the filename stem to highlight on F2 rename (matching Explorer:
/// selects up to the last `.` for regular files, or the entire name for folders and dotfiles).
#[must_use]
pub fn rename_selection_chars(name: &str, is_dir: bool) -> usize {
    if is_dir {
        return name.chars().count();
    }
    if let Some(dot_byte) = name.rfind('.')
        && dot_byte > 0
    {
        return name[..dot_byte].chars().count();
    }
    name.chars().count()
}

const MAX_COPY_SUFFIX: u32 = 9999;

fn unique_destination_path(dest_dir: &Path, name: &str) -> Result<PathBuf, String> {
    unique_destination_within(dest_dir, name, MAX_COPY_SUFFIX)
}

fn unique_destination_within(
    dest_dir: &Path,
    name: &str,
    max_suffix: u32,
) -> Result<PathBuf, String> {
    let candidate = dest_dir.join(name);
    if is_path_free(&candidate)? {
        return Ok(candidate);
    }
    let path = Path::new(name);
    let stem = path
        .file_stem()
        .map_or(name, |s| s.to_str().unwrap_or(name));
    let ext = path.extension().and_then(|e| e.to_str());
    for n in 1..=max_suffix {
        let suffix = if n == 1 {
            " - Copy".to_owned()
        } else {
            format!(" - Copy ({n})")
        };
        let next_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem}{suffix}.{e}"),
            _ => format!("{stem}{suffix}"),
        };
        let next = dest_dir.join(next_name);
        if is_path_free(&next)? {
            return Ok(next);
        }
    }
    Err(format!(
        "No free name is left for `{name}` in `{}`.",
        dest_dir.display()
    ))
}

/// Returns the first entry left out because it is a link or not a regular file.
fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<Option<PathBuf>> {
    fs::create_dir_all(dst)?;
    let mut skipped = None;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let target = dst.join(entry.file_name());
        if !is_unfollowed_link(&meta) && meta.is_dir() {
            let nested = copy_dir_recursive(&path, &target)?;
            skipped = skipped.or(nested);
        } else if !is_unfollowed_link(&meta) && meta.is_file() {
            fs::copy(&path, target)?;
        } else {
            warn!(path = %path.display(), "skipped a link or special file while copying");
            skipped.get_or_insert(path);
        }
    }
    Ok(skipped)
}

#[cfg(test)]
#[path = "file_ops_tests.rs"]
mod tests;
