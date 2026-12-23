use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fastzip_types::{FastZipError, Result, SafeRelativePath};

fn ensure_contained_and_no_link(candidate: &Path, canonical_root: &Path) -> Result<()> {
    match fs::symlink_metadata(candidate) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(FastZipError::Io(err)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(FastZipError::RootEscape {
                    root: canonical_root.to_path_buf(),
                    path: candidate.to_path_buf(),
                });
            }
        }
    }

    // Canonicalization also resolves NTFS directory junctions that `is_symlink()`
    // may not classify as symlinks on all Windows configurations.
    let canonical = fs::canonicalize(candidate)?;
    if !canonical.starts_with(canonical_root) {
        return Err(FastZipError::RootEscape {
            root: canonical_root.to_path_buf(),
            path: candidate.to_path_buf(),
        });
    }
    Ok(())
}

/// Resolves `rel` beneath `canonical_root`, verifying that no existing path component
/// is a symlink or reparse point escaping `canonical_root`.
///
/// # Errors
///
/// Returns [`FastZipError::RootEscape`] if any existing prefix is a symlink or resolves
/// outside `canonical_root`, or [`FastZipError::Io`] on filesystem metadata failures.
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
/// Returns [`FastZipError::RootEscape`] if any existing component escapes `canonical_root`,
/// or [`FastZipError::Io`] if directory creation fails.
pub fn ensure_parent_dirs(canonical_root: &Path, rel: &SafeRelativePath) -> Result<PathBuf> {
    let components: Vec<&str> = rel.components().collect();
    let mut current = canonical_root.to_path_buf();

    if let Some((final_component, parents)) = components.split_last() {
        for dir_name in parents {
            current.push(dir_name);
            match fs::create_dir(&current) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(FastZipError::Io(err)),
            }
            ensure_contained_and_no_link(&current, canonical_root)?;
        }
        current.push(final_component);
        ensure_contained_and_no_link(&current, canonical_root)?;
    }

    Ok(current)
}
