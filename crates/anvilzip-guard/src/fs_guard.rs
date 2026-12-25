use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};

use crate::policy::ConflictPolicy;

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

/// Validates `candidate` via its parent directory's enumeration metadata without opening
/// `candidate` directly. Inside a container-only Windows `AppContainer` grant (without
/// `OBJECT_INHERIT_ACE`), `DirEntry::metadata()` reads `WIN32_FIND_DATAW` from the parent
/// directory handle, rejecting symlinks and reparse points as [`AnvilZipError::RootEscape`].
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn verify_non_reparse_via_parent(
    candidate: &Path,
    canonical_root: &Path,
) -> Result<bool> {
    let (Some(parent), Some(target_name)) = (candidate.parent(), candidate.file_name()) else {
        return Err(AnvilZipError::RootEscape {
            root: canonical_root.to_path_buf(),
            path: candidate.to_path_buf(),
        });
    };

    #[cfg(windows)]
    let target_lower = target_name.to_string_lossy().to_lowercase();

    for entry_res in fs::read_dir(parent)? {
        let entry = entry_res?;
        let name = entry.file_name();
        let matched = name == target_name || {
            #[cfg(windows)]
            {
                name.to_string_lossy().to_lowercase() == target_lower
            }
            #[cfg(not(windows))]
            {
                false
            }
        };
        if !matched {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(AnvilZipError::RootEscape {
                root: canonical_root.to_path_buf(),
                path: candidate.to_path_buf(),
            });
        }
        let meta = entry.metadata()?;
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
            return Err(AnvilZipError::RootEscape {
                root: canonical_root.to_path_buf(),
                path: candidate.to_path_buf(),
            });
        }
        return Ok(meta.is_dir());
    }
    Ok(false)
}

pub(crate) fn ensure_contained_or_via_parent(
    candidate: &Path,
    canonical_root: &Path,
    canonicalize_restricted: &mut bool,
) -> Result<bool> {
    match ensure_contained_and_no_link(candidate, canonical_root, canonicalize_restricted) {
        Ok(is_dir) => Ok(is_dir),
        #[cfg(windows)]
        Err(AnvilZipError::Io(ref err)) if err.kind() == io::ErrorKind::PermissionDenied => {
            verify_non_reparse_via_parent(candidate, canonical_root)
        }
        Err(err) => Err(err),
    }
}

/// Opens `dest_path` for writing under `conflict_policy`, attempting an atomic `create_new`
/// fast-path first (saving a metadata syscall on non-conflicting files) and validating any
/// pre-existing target against symlinks/reparse points.
pub(crate) fn open_guarded_dest_file(
    dest_path: &Path,
    canonical_root: &Path,
    conflict_policy: ConflictPolicy,
    canonicalize_restricted: &mut bool,
) -> Result<Option<fs::File>> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest_path)
    {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let is_dir =
                ensure_contained_or_via_parent(dest_path, canonical_root, canonicalize_restricted)?;
            match conflict_policy {
                ConflictPolicy::Fail => Err(AnvilZipError::FileAlreadyExists {
                    path: dest_path.to_path_buf(),
                }),
                ConflictPolicy::Skip => Ok(None),
                ConflictPolicy::Overwrite => {
                    if is_dir {
                        return Err(AnvilZipError::Io(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "cannot overwrite directory with file: {}",
                                dest_path.display()
                            ),
                        )));
                    }
                    match OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(dest_path)
                    {
                        Ok(file) => Ok(Some(file)),
                        #[cfg(windows)]
                        Err(open_err) if open_err.kind() == io::ErrorKind::PermissionDenied => {
                            // Inside a container-only AppContainer grant, regular files do not
                            // inherit the worker SID; parent `FILE_DELETE_CHILD` allows unlink + recreate.
                            fs::remove_file(dest_path)?;
                            let file = OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(dest_path)?;
                            Ok(Some(file))
                        }
                        Err(open_err) => Err(AnvilZipError::Io(open_err)),
                    }
                }
            }
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                ensure_contained_or_via_parent(dest_path, canonical_root, canonicalize_restricted)?;
            }
            Err(AnvilZipError::Io(err))
        }
    }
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
