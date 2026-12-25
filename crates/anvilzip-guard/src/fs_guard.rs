use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};

#[cfg(windows)]
pub(crate) fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Verifies that `candidate` (if it exists) is neither a symlink nor a Windows reparse
/// point, and lies within `canonical_root`. Returns `Ok(true)` when `candidate` is an
/// existing non-link directory.
pub(crate) fn ensure_contained_and_no_link(
    candidate: &Path,
    canonical_root: &Path,
    canonicalize_restricted: &mut bool,
) -> Result<bool> {
    let is_dir = match fs::symlink_metadata(candidate) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(AnvilZipError::Io(err)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(AnvilZipError::RootEscape {
                    root: canonical_root.to_path_buf(),
                    path: candidate.to_path_buf(),
                });
            }
            meta.is_dir()
        }
    };

    if !*canonicalize_restricted {
        match fs::canonicalize(candidate) {
            Ok(canonical) => {
                if !canonical.starts_with(canonical_root) {
                    return Err(AnvilZipError::RootEscape {
                        root: canonical_root.to_path_buf(),
                        path: candidate.to_path_buf(),
                    });
                }
            }
            // Inside Windows AppContainer, `GetFinalPathNameByHandleW` returns `PermissionDenied`
            // when ancestor directories above `canonical_root` are inaccessible. Reparse points
            // and symlinks were already rejected on every path component above via `symlink_metadata`.
            #[cfg(windows)]
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                *canonicalize_restricted = true;
            }
            Err(err) => return Err(AnvilZipError::Io(err)),
        }
    }
    Ok(is_dir)
}

pub(crate) fn resolve_within_root_with_hint(
    canonical_root: &Path,
    rel: &SafeRelativePath,
    canonicalize_restricted: &mut bool,
) -> Result<PathBuf> {
    let mut current = canonical_root.to_path_buf();
    for component in rel.components() {
        current.push(component);
        ensure_contained_and_no_link(&current, canonical_root, canonicalize_restricted)?;
    }
    Ok(current)
}

/// Resolves `rel` beneath `canonical_root`, verifying that no existing path component
/// is a symlink or reparse point escaping `canonical_root`.
///
/// # Errors
///
/// Returns [`AnvilZipError::RootEscape`] if any existing prefix is a symlink or resolves
/// outside `canonical_root`, or [`AnvilZipError::Io`] on filesystem metadata failures.
pub fn resolve_within_root(canonical_root: &Path, rel: &SafeRelativePath) -> Result<PathBuf> {
    let mut restricted = false;
    resolve_within_root_with_hint(canonical_root, rel, &mut restricted)
}

/// Creates missing parent directories for `rel` beneath `canonical_root`, skipping
/// filesystem checks for ancestor directories already verified in `verified_dirs`, and
/// returns the destination path including the final component (which the caller validates).
pub(crate) fn ensure_parent_dirs_cached(
    canonical_root: &Path,
    rel: &SafeRelativePath,
    verified_dirs: &mut HashSet<PathBuf>,
    canonicalize_restricted: &mut bool,
) -> Result<PathBuf> {
    let components: Vec<&str> = rel.components().collect();
    let mut current = canonical_root.to_path_buf();

    if let Some((final_component, parents)) = components.split_last() {
        for dir_name in parents {
            current.push(dir_name);
            if verified_dirs.contains(&current) {
                continue;
            }
            match fs::create_dir(&current) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
            let is_dir =
                ensure_contained_and_no_link(&current, canonical_root, canonicalize_restricted)?;
            if is_dir {
                verified_dirs.insert(current.clone());
            }
        }
        current.push(final_component);
    }

    Ok(current)
}

/// Creates any missing parent directories for `rel` beneath `canonical_root` while
/// verifying every directory component and the final target against symlink escapes.
///
/// # Errors
///
/// Returns [`AnvilZipError::RootEscape`] if any existing component escapes `canonical_root`,
/// or [`AnvilZipError::Io`] if directory creation fails.
pub fn ensure_parent_dirs(canonical_root: &Path, rel: &SafeRelativePath) -> Result<PathBuf> {
    let mut verified_dirs = HashSet::new();
    let mut restricted = false;
    let target =
        ensure_parent_dirs_cached(canonical_root, rel, &mut verified_dirs, &mut restricted)?;
    ensure_contained_and_no_link(&target, canonical_root, &mut restricted)?;
    Ok(target)
}
