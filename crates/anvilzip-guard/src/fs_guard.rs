use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn ensure_contained_and_no_link(candidate: &Path, canonical_root: &Path) -> Result<()> {
    match fs::symlink_metadata(candidate) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(AnvilZipError::Io(err)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(AnvilZipError::RootEscape {
                    root: canonical_root.to_path_buf(),
                    path: candidate.to_path_buf(),
                });
            }
        }
    }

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
        // when ancestor directories above `canonical_root` are inaccessible. Reparse points and
        // symlinks were already rejected on every path component above via `symlink_metadata`.
        #[cfg(windows)]
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {}
        Err(err) => return Err(AnvilZipError::Io(err)),
    }
    Ok(())
}

/// Resolves `rel` beneath `canonical_root`, verifying that no existing path component
/// is a symlink or reparse point escaping `canonical_root`.
///
/// # Errors
///
/// Returns [`AnvilZipError::RootEscape`] if any existing prefix is a symlink or resolves
/// outside `canonical_root`, or [`AnvilZipError::Io`] on filesystem metadata failures.
pub fn resolve_within_root(canonical_root: &Path, rel: &SafeRelativePath) -> Result<PathBuf> {
    let mut current = canonical_root.to_path_buf();
    for component in rel.components() {
        current.push(component);
        ensure_contained_and_no_link(&current, canonical_root)?;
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
    let components: Vec<&str> = rel.components().collect();
    let mut current = canonical_root.to_path_buf();

    if let Some((final_component, parents)) = components.split_last() {
        for dir_name in parents {
            current.push(dir_name);
            match fs::create_dir(&current) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
            ensure_contained_and_no_link(&current, canonical_root)?;
        }
        current.push(final_component);
        ensure_contained_and_no_link(&current, canonical_root)?;
    }

    Ok(current)
}
