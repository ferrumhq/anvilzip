use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvilzip_guard::ConflictPolicy;
use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Per-extraction empty staging subdirectory created inside the canonical destination root.
///
/// Isolates the worker's write grant from pre-existing files in `dest_root` and automatically
/// deletes the staging tree on drop if commit did not complete.
pub(super) struct StagingDir {
    path: PathBuf,
    cleaned: bool,
}

impl StagingDir {
    pub(super) fn create_in(canonical_dest: &Path) -> Result<Self> {
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = canonical_dest.join(format!(".anvilzip-staging-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        cleaned: false,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
        }
        Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique extraction staging directory",
        )))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Moves all validated entries from the staging directory into `canonical_dest`
    /// according to `conflict_policy` and removes the empty staging directory.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::FileAlreadyExists`] when `conflict_policy` is
    /// [`ConflictPolicy::Fail`] and a destination path already exists,
    /// [`AnvilZipError::RootEscape`] if any source or existing destination path is
    /// a symlink/reparse point, or [`AnvilZipError::Io`] on filesystem errors.
    pub(super) fn commit_to(
        mut self,
        canonical_dest: &Path,
        conflict_policy: ConflictPolicy,
    ) -> Result<()> {
        let src_meta = ensure_not_symlink_or_reparse(&self.path, canonical_dest)?;
        if !src_meta.is_dir() {
            return Err(AnvilZipError::RootEscape {
                path: self.path.clone(),
                root: canonical_dest.to_path_buf(),
            });
        }
        let dst_meta = ensure_not_symlink_or_reparse(canonical_dest, canonical_dest)?;
        if !dst_meta.is_dir() {
            return Err(AnvilZipError::RootEscape {
                path: canonical_dest.to_path_buf(),
                root: canonical_dest.to_path_buf(),
            });
        }

        if conflict_policy == ConflictPolicy::Fail {
            prescan_conflicts(&self.path, canonical_dest, &self.path, canonical_dest)?;
        }

        move_dir_contents(
            &self.path,
            canonical_dest,
            &self.path,
            canonical_dest,
            conflict_policy,
        )?;

        match fs::remove_dir(&self.path) {
            Ok(()) => {
                self.cleaned = true;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.cleaned = true;
                Ok(())
            }
            Err(err) => Err(AnvilZipError::Io(err)),
        }
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.cleaned {
            cleanup_staging_dir(&self.path);
        }
    }
}

fn prescan_conflicts(
    src_dir: &Path,
    dst_dir: &Path,
    staging_root: &Path,
    dest_root: &Path,
) -> Result<()> {
    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let file_name = entry.file_name();
        let src_path = src_dir.join(&file_name);
        ensure_single_normal_component(&file_name, &src_path, dest_root)?;

        let dst_path = dst_dir.join(&file_name);
        if dst_path == staging_root {
            return Err(AnvilZipError::RootEscape {
                path: dst_path,
                root: dest_root.to_path_buf(),
            });
        }

        let src_meta = ensure_not_symlink_or_reparse(&src_path, dest_root)?;
        if src_meta.is_dir() {
            match fs::symlink_metadata(&dst_path) {
                Ok(dst_meta) => {
                    reject_symlink_or_reparse(&dst_path, &dst_meta, dest_root)?;
                    if !dst_meta.is_dir() {
                        return Err(AnvilZipError::FileAlreadyExists { path: dst_path });
                    }
                    prescan_conflicts(&src_path, &dst_path, staging_root, dest_root)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
        } else if src_meta.is_file() {
            match fs::symlink_metadata(&dst_path) {
                Ok(dst_meta) => {
                    reject_symlink_or_reparse(&dst_path, &dst_meta, dest_root)?;
                    return Err(AnvilZipError::FileAlreadyExists { path: dst_path });
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
        } else {
            return Err(AnvilZipError::RootEscape {
                path: src_path,
                root: dest_root.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn move_dir_contents(
    src_dir: &Path,
    dst_dir: &Path,
    staging_root: &Path,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let file_name = entry.file_name();
        let src_path = src_dir.join(&file_name);
        ensure_single_normal_component(&file_name, &src_path, dest_root)?;

        let dst_path = dst_dir.join(&file_name);
        if dst_path == staging_root {
            return Err(AnvilZipError::RootEscape {
                path: dst_path,
                root: dest_root.to_path_buf(),
            });
        }

        let src_meta = ensure_not_symlink_or_reparse(&src_path, dest_root)?;
        if src_meta.is_dir() {
            merge_or_create_dir(
                &src_path,
                &dst_path,
                staging_root,
                dest_root,
                conflict_policy,
            )?;
        } else if src_meta.is_file() {
            move_regular_file(&src_path, &dst_path, dest_root, conflict_policy)?;
        } else {
            return Err(AnvilZipError::RootEscape {
                path: src_path,
                root: dest_root.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn merge_or_create_dir(
    src_dir: &Path,
    dst_dir: &Path,
    staging_root: &Path,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    match fs::symlink_metadata(dst_dir) {
        Ok(dst_meta) => {
            reject_symlink_or_reparse(dst_dir, &dst_meta, dest_root)?;
            if !dst_meta.is_dir() {
                if conflict_policy == ConflictPolicy::Fail {
                    return Err(AnvilZipError::FileAlreadyExists {
                        path: dst_dir.to_path_buf(),
                    });
                }
                return Err(AnvilZipError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "cannot replace non-directory with directory: {}",
                        dst_dir.display()
                    ),
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => match fs::create_dir(dst_dir) {
            Ok(()) => {}
            Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                let dst_meta = ensure_not_symlink_or_reparse(dst_dir, dest_root)?;
                if !dst_meta.is_dir() {
                    if conflict_policy == ConflictPolicy::Fail {
                        return Err(AnvilZipError::FileAlreadyExists {
                            path: dst_dir.to_path_buf(),
                        });
                    }
                    return Err(AnvilZipError::Io(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "cannot replace non-directory with directory: {}",
                            dst_dir.display()
                        ),
                    )));
                }
            }
            Err(create_err) => return Err(AnvilZipError::Io(create_err)),
        },
        Err(err) => return Err(AnvilZipError::Io(err)),
    }

    move_dir_contents(src_dir, dst_dir, staging_root, dest_root, conflict_policy)?;
    fs::remove_dir(src_dir)?;
    Ok(())
}

fn move_regular_file(
    src_file: &Path,
    dst_file: &Path,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    match fs::symlink_metadata(dst_file) {
        Ok(dst_meta) => {
            if let Some(res) = handle_existing_file_target(
                src_file,
                dst_file,
                &dst_meta,
                dest_root,
                conflict_policy,
            ) {
                return res;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(AnvilZipError::Io(err)),
    }

    if matches!(conflict_policy, ConflictPolicy::Fail | ConflictPolicy::Skip) {
        return match move_file_noreplace(src_file, dst_file) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                resolve_noreplace_race(src_file, dst_file, dest_root, conflict_policy)
            }
            Err(err) => Err(AnvilZipError::Io(err)),
        };
    }

    match fs::rename(src_file, dst_file) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
            ) =>
        {
            ensure_target_is_absent_or_regular_file(dst_file, dest_root)?;
            crate::platform::windows::replace_file_atomic(src_file, dst_file)?;
            Ok(())
        }
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

fn handle_existing_file_target(
    src_file: &Path,
    dst_file: &Path,
    dst_meta: &fs::Metadata,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
) -> Option<Result<()>> {
    if let Err(err) = reject_symlink_or_reparse(dst_file, dst_meta, dest_root) {
        return Some(Err(err));
    }
    match conflict_policy {
        ConflictPolicy::Fail => Some(Err(AnvilZipError::FileAlreadyExists {
            path: dst_file.to_path_buf(),
        })),
        ConflictPolicy::Skip if dst_meta.is_file() => Some(remove_staged_file(src_file)),
        ConflictPolicy::Skip | ConflictPolicy::Overwrite if !dst_meta.is_file() => {
            Some(Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "cannot overwrite non-regular file with regular file: {}",
                    dst_file.display()
                ),
            ))))
        }
        ConflictPolicy::Skip | ConflictPolicy::Overwrite => None,
    }
}

fn resolve_noreplace_race(
    src_file: &Path,
    dst_file: &Path,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<()> {
    match fs::symlink_metadata(dst_file) {
        Ok(dst_meta) => {
            handle_existing_file_target(src_file, dst_file, &dst_meta, dest_root, conflict_policy)
                .unwrap_or_else(|| {
                    Err(AnvilZipError::FileAlreadyExists {
                        path: dst_file.to_path_buf(),
                    })
                })
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Err(AnvilZipError::FileAlreadyExists {
                path: dst_file.to_path_buf(),
            })
        }
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

fn move_file_noreplace(src_file: &Path, dst_file: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::rename_file_noreplace(src_file, dst_file)
    }
    #[cfg(windows)]
    {
        crate::platform::windows::rename_file_noreplace(src_file, dst_file)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        fs::hard_link(src_file, dst_file)?;
        fs::remove_file(src_file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::rename(src_file, dst_file)
    }
}

fn remove_staged_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let meta = fs::symlink_metadata(path)?;
            make_owner_writable(path, &meta)?;
            fs::remove_file(path)?;
            Ok(())
        }
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

#[cfg(windows)]
fn ensure_target_is_absent_or_regular_file(dst_file: &Path, dest_root: &Path) -> Result<()> {
    match fs::symlink_metadata(dst_file) {
        Ok(dst_meta) => {
            reject_symlink_or_reparse(dst_file, &dst_meta, dest_root)?;
            if !dst_meta.is_file() {
                return Err(AnvilZipError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "cannot overwrite non-regular file with regular file: {}",
                        dst_file.display()
                    ),
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

fn ensure_not_symlink_or_reparse(path: &Path, dest_root: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    reject_symlink_or_reparse(path, &meta, dest_root)?;
    Ok(meta)
}

fn reject_symlink_or_reparse(path: &Path, meta: &fs::Metadata, dest_root: &Path) -> Result<()> {
    if meta.file_type().is_symlink() || is_reparse_point(meta) {
        return Err(AnvilZipError::RootEscape {
            path: path.to_path_buf(),
            root: dest_root.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_single_normal_component(name: &OsStr, full_path: &Path, dest_root: &Path) -> Result<()> {
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(AnvilZipError::RootEscape {
            path: full_path.to_path_buf(),
            root: dest_root.to_path_buf(),
        }),
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn cleanup_staging_dir(path: &Path) {
    match fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            clear_readonly_recursive(path);
            if let Err(retry_err) = fs::remove_dir_all(path)
                && retry_err.kind() != io::ErrorKind::NotFound
            {
                warn!(
                    path = %path.display(),
                    error = %retry_err,
                    "failed to remove extraction staging directory after clearing read-only flags"
                );
            }
        }
        Err(err) => {
            warn!(
                path = %path.display(),
                error = %err,
                "failed to remove extraction staging directory"
            );
        }
    }
}

fn clear_readonly_recursive(dir: &Path) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) => {
            warn!(path = %dir.display(), error = %err, "failed to read staging directory during cleanup");
            return;
        }
    };
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warn!(path = %dir.display(), error = %err, "failed to read staging entry during cleanup");
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to stat staging entry during cleanup");
                continue;
            }
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            continue;
        }
        if meta.permissions().readonly()
            && let Err(err) = make_owner_writable(&path, &meta)
        {
            warn!(path = %path.display(), error = %err, "failed to clear readonly flag in staging");
        }
        if meta.is_dir() {
            clear_readonly_recursive(&path);
        }
    }
}

#[cfg(unix)]
fn make_owner_writable(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = meta.permissions();
    let bit = if meta.is_dir() { 0o700 } else { 0o600 };
    perms.set_mode(perms.mode() | bit);
    fs::set_permissions(path, perms)
}

#[cfg(windows)]
fn make_owner_writable(path: &Path, meta: &fs::Metadata) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    crate::platform::windows::clear_readonly_attribute(path, meta.file_attributes())
}

#[cfg(not(any(unix, windows)))]
fn make_owner_writable(_path: &Path, _meta: &fs::Metadata) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn create_dir_link(link: &Path, target: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).expect("create unix dir symlink");

        #[cfg(windows)]
        {
            // NTFS directory junctions require no elevated privileges and set
            // FILE_ATTRIBUTE_REPARSE_POINT.
            let status = std::process::Command::new("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("run mklink /J");
            assert!(status.success(), "mklink /J failed: {status}");
        }
    }

    #[test]
    fn commit_rejects_reparse_point_or_symlink_in_staging_and_dest() {
        let dir = TempDir::new().expect("tempdir");
        let outside = dir.path().join("outside");
        let dest = dir.path().join("dest");
        fs::create_dir_all(&outside).expect("create outside");
        fs::create_dir_all(&dest).expect("create dest");
        let canonical_dest = fs::canonicalize(&dest).expect("canonicalize dest");

        // 1. Symlink/junction created inside staging must fail with RootEscape and clean up.
        let staging_src = StagingDir::create_in(&canonical_dest).expect("create staging");
        let staging_src_path = staging_src.path().to_path_buf();
        create_dir_link(&staging_src_path.join("escape"), &outside);
        let err = staging_src
            .commit_to(&canonical_dest, ConflictPolicy::Fail)
            .unwrap_err();
        assert!(matches!(err, AnvilZipError::RootEscape { .. }), "{err:?}");
        assert!(!staging_src_path.exists());

        // 2. Pre-existing symlink/junction in dest must fail with RootEscape without writing outside.
        let dest_link = canonical_dest.join("link_dir");
        create_dir_link(&dest_link, &outside);
        let staging_dst = StagingDir::create_in(&canonical_dest).expect("create staging");
        let staging_dst_path = staging_dst.path().to_path_buf();
        fs::create_dir_all(staging_dst_path.join("link_dir")).expect("create staged subdir");
        fs::write(staging_dst_path.join("link_dir/pwn.txt"), b"nope").expect("write staged file");
        let err = staging_dst
            .commit_to(&canonical_dest, ConflictPolicy::Fail)
            .unwrap_err();
        assert!(matches!(err, AnvilZipError::RootEscape { .. }), "{err:?}");
        assert!(!outside.join("pwn.txt").exists());
        assert!(!staging_dst_path.exists());
    }

    #[test]
    fn move_file_noreplace_never_overwrites_existing_destination() {
        let dir = TempDir::new().expect("tempdir");
        let src = dir.path().join("staged.txt");
        let dst = dir.path().join("existing.txt");
        fs::write(&src, b"new-from-archive").expect("write src");
        fs::write(&dst, b"original-on-disk").expect("write dst");

        let err = move_file_noreplace(&src, &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err:?}");
        assert_eq!(fs::read(&dst).expect("read dst"), b"original-on-disk");
        assert_eq!(fs::read(&src).expect("read src"), b"new-from-archive");

        let fresh_dst = dir.path().join("fresh.txt");
        move_file_noreplace(&src, &fresh_dst).expect("move into absent path");
        assert!(!src.exists());
        assert_eq!(
            fs::read(&fresh_dst).expect("read fresh"),
            b"new-from-archive"
        );
    }

    #[test]
    fn resolve_noreplace_race_honors_conflict_policy_and_rejects_links() {
        let dir = TempDir::new().expect("tempdir");
        let dest = dir.path().join("dest");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&dest).expect("create dest");
        fs::create_dir_all(&outside).expect("create outside");
        let canonical_dest = fs::canonicalize(&dest).expect("canonicalize dest");

        let src_fail = dir.path().join("staged-fail.txt");
        let dst_file = canonical_dest.join("raced.txt");
        fs::write(&src_fail, b"staged").expect("write src_fail");
        fs::write(&dst_file, b"raced-existing").expect("write dst_file");
        let err =
            resolve_noreplace_race(&src_fail, &dst_file, &canonical_dest, ConflictPolicy::Fail)
                .unwrap_err();
        assert!(
            matches!(err, AnvilZipError::FileAlreadyExists { .. }),
            "{err:?}"
        );
        assert_eq!(fs::read(&dst_file).expect("read dst"), b"raced-existing");

        let src_skip = dir.path().join("staged-skip.txt");
        fs::write(&src_skip, b"staged").expect("write src_skip");
        resolve_noreplace_race(&src_skip, &dst_file, &canonical_dest, ConflictPolicy::Skip)
            .expect("skip should discard staged file on race");
        assert!(!src_skip.exists());
        assert_eq!(fs::read(&dst_file).expect("read dst"), b"raced-existing");

        let src_link = dir.path().join("staged-link.txt");
        let dst_link = canonical_dest.join("raced-link");
        fs::write(&src_link, b"staged").expect("write src_link");
        create_dir_link(&dst_link, &outside);
        let err =
            resolve_noreplace_race(&src_link, &dst_link, &canonical_dest, ConflictPolicy::Skip)
                .unwrap_err();
        assert!(matches!(err, AnvilZipError::RootEscape { .. }), "{err:?}");
    }
}
