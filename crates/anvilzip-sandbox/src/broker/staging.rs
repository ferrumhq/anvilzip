use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anvilzip_guard::{ConflictPolicy, MotwTag};
use anvilzip_types::{AnvilZipError, Result};

use crate::broker::staging_names::ensure_staged_name_safe;
use crate::qos::{DirEntryKind, visit_dir_entries};
use crate::shell_replace::{LeftBehind, ShellMover, merge_with_prompt, move_with_shell_prompt};

#[path = "staging_fs.rs"]
mod staging_fs;

#[cfg(windows)]
use staging_fs::apply_broker_motw_preserving_mtime;
use staging_fs::{
    cleanup_staging_dir, ensure_not_symlink_or_reparse, ensure_single_normal_component,
    remove_staged_file,
};
pub(crate) use staging_fs::{reject_symlink_or_reparse, verify_clean_staging_tree};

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

    /// Atomically promotes this staging directory to `canonical_parent.join(target_name)`
    /// via a single same-volume `O(1)` rename after verifying the entire staging tree is
    /// free of symlinks and reparse points.
    ///
    /// If another process creates `dest_dir` concurrently, verifies `dest_dir` is a normal
    /// directory and falls back to [`StagingDir::commit_to`].
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::RootEscape`], [`AnvilZipError::FileAlreadyExists`], or
    /// [`AnvilZipError::Io`].
    pub(super) fn commit_as_new_dir(
        mut self,
        canonical_parent: &Path,
        target_name: &OsStr,
        conflict_policy: ConflictPolicy,
        source_motw: Option<&MotwTag>,
    ) -> Result<(LeftBehind, u64)> {
        let src_meta = ensure_not_symlink_or_reparse(&self.path, canonical_parent)?;
        if !src_meta.is_dir() {
            return Err(AnvilZipError::RootEscape {
                path: self.path.clone(),
                root: canonical_parent.to_path_buf(),
            });
        }
        let dest_dir = canonical_parent.join(target_name);
        ensure_single_normal_component(target_name, &dest_dir, canonical_parent)?;
        verify_clean_staging_tree(&self.path, canonical_parent, source_motw)?;

        match rename_dir_noreplace(&self.path, &dest_dir) {
            Ok(()) => {
                self.cleaned = true;
                Ok((LeftBehind::default(), 0))
            }
            Err(rename_err)
                if matches!(
                    rename_err.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                ) =>
            {
                match fs::symlink_metadata(&dest_dir) {
                    Ok(dst_meta) => {
                        reject_symlink_or_reparse(&dest_dir, &dst_meta, canonical_parent)?;
                        if !dst_meta.is_dir() {
                            return Err(non_dir_conflict_error(&dest_dir, conflict_policy));
                        }
                        let canonical_dest = fs::canonicalize(&dest_dir)?;
                        // `verify_clean_staging_tree` already applied `source_motw` to every staged file.
                        self.commit_to(&canonical_dest, conflict_policy, None)
                    }
                    Err(_) => Err(AnvilZipError::Io(rename_err)),
                }
            }
            Err(rename_err) => Err(AnvilZipError::Io(rename_err)),
        }
    }

    /// Moves all validated entries from the staging directory into `canonical_dest`
    /// according to `conflict_policy` and removes the empty staging directory.
    ///
    /// Also returns how many staged files were discarded instead of reaching the destination.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::FileAlreadyExists`] when `conflict_policy` is
    /// [`ConflictPolicy::Fail`] (or [`ConflictPolicy::Ask`] with no way to ask) and a
    /// destination path already exists, [`AnvilZipError::RootEscape`] if any source or
    /// existing destination path is a symlink/reparse point, or [`AnvilZipError::Io`] on
    /// filesystem errors and user cancellation.
    pub(super) fn commit_to(
        self,
        canonical_dest: &Path,
        conflict_policy: ConflictPolicy,
        source_motw: Option<&MotwTag>,
    ) -> Result<(LeftBehind, u64)> {
        self.commit_to_with(
            canonical_dest,
            conflict_policy,
            source_motw,
            &move_with_shell_prompt,
        )
    }

    fn commit_to_with(
        mut self,
        canonical_dest: &Path,
        conflict_policy: ConflictPolicy,
        source_motw: Option<&MotwTag>,
        mover: ShellMover<'_>,
    ) -> Result<(LeftBehind, u64)> {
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

        // Reject the whole tree before the first entry reaches the destination.
        verify_clean_staging_tree(&self.path, canonical_dest, None)?;

        if matches!(conflict_policy, ConflictPolicy::Fail | ConflictPolicy::Ask) {
            match prescan_conflicts(&self.path, canonical_dest, &self.path, canonical_dest) {
                Err(conflict @ AnvilZipError::FileAlreadyExists { .. })
                    if conflict_policy == ConflictPolicy::Ask =>
                {
                    // Dropping `self` removes whatever stays in staging.
                    let left = merge_with_prompt(
                        &self.path,
                        canonical_dest,
                        source_motw,
                        conflict,
                        mover,
                    )?;
                    let skipped = left.files;
                    return Ok((left, skipped));
                }
                scanned => scanned?,
            }
        }

        let skipped = move_dir_contents(
            &self.path,
            canonical_dest,
            &self.path,
            canonical_dest,
            conflict_policy,
            source_motw,
        )?;

        match fs::remove_dir(&self.path) {
            Ok(()) => {
                self.cleaned = true;
                Ok((LeftBehind::default(), skipped))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.cleaned = true;
                Ok((LeftBehind::default(), skipped))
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
    let mut entries: Vec<(OsString, DirEntryKind)> = Vec::new();
    visit_dir_entries(src_dir, |entry| {
        entries.push((entry.name.to_os_string(), entry.kind));
        Ok(true)
    })?;

    for (file_name, kind) in entries {
        let src_path = src_dir.join(&file_name);
        ensure_staged_name_safe(&file_name, &src_path, dest_root)?;

        let dst_path = dst_dir.join(&file_name);
        if dst_path == staging_root {
            return Err(AnvilZipError::RootEscape {
                path: dst_path,
                root: dest_root.to_path_buf(),
            });
        }

        match kind {
            DirEntryKind::Dir => match fs::symlink_metadata(&dst_path) {
                Ok(dst_meta) => {
                    reject_symlink_or_reparse(&dst_path, &dst_meta, dest_root)?;
                    if !dst_meta.is_dir() {
                        return Err(AnvilZipError::FileAlreadyExists { path: dst_path });
                    }
                    prescan_conflicts(&src_path, &dst_path, staging_root, dest_root)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            },
            DirEntryKind::File => match fs::symlink_metadata(&dst_path) {
                Ok(dst_meta) => {
                    reject_symlink_or_reparse(&dst_path, &dst_meta, dest_root)?;
                    return Err(AnvilZipError::FileAlreadyExists { path: dst_path });
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            },
            DirEntryKind::ReparseOrSymlink | DirEntryKind::Other => {
                return Err(AnvilZipError::RootEscape {
                    path: src_path,
                    root: dest_root.to_path_buf(),
                });
            }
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
    source_motw: Option<&MotwTag>,
) -> Result<u64> {
    let mut skipped = 0u64;
    let mut entries: Vec<(OsString, DirEntryKind)> = Vec::new();
    visit_dir_entries(src_dir, |entry| {
        entries.push((entry.name.to_os_string(), entry.kind));
        Ok(true)
    })?;

    for (file_name, kind) in entries {
        let src_path = src_dir.join(&file_name);
        ensure_staged_name_safe(&file_name, &src_path, dest_root)?;

        let dst_path = dst_dir.join(&file_name);
        if dst_path == staging_root {
            return Err(AnvilZipError::RootEscape {
                path: dst_path,
                root: dest_root.to_path_buf(),
            });
        }

        match kind {
            DirEntryKind::Dir => {
                skipped += merge_or_create_dir(
                    &src_path,
                    &dst_path,
                    staging_root,
                    dest_root,
                    conflict_policy,
                    source_motw,
                )?;
            }
            DirEntryKind::File => {
                #[cfg(windows)]
                if let Some(tag) = source_motw {
                    apply_broker_motw_preserving_mtime(&src_path, tag, &file_name)?;
                }
                skipped += move_regular_file(&src_path, &dst_path, dest_root, conflict_policy)?;
            }
            DirEntryKind::ReparseOrSymlink | DirEntryKind::Other => {
                return Err(AnvilZipError::RootEscape {
                    path: src_path,
                    root: dest_root.to_path_buf(),
                });
            }
        }
    }
    Ok(skipped)
}

fn merge_or_create_dir(
    src_dir: &Path,
    dst_dir: &Path,
    staging_root: &Path,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
    source_motw: Option<&MotwTag>,
) -> Result<u64> {
    let mut motw_for_merge = source_motw;
    match fs::symlink_metadata(dst_dir) {
        Ok(dst_meta) => {
            reject_symlink_or_reparse(dst_dir, &dst_meta, dest_root)?;
            if !dst_meta.is_dir() {
                return Err(non_dir_conflict_error(dst_dir, conflict_policy));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            verify_clean_staging_tree(src_dir, dest_root, source_motw)?;
            motw_for_merge = None;
            match rename_dir_noreplace(src_dir, dst_dir) {
                Ok(()) => return Ok(0),
                Err(rename_err) if rename_err.kind() == io::ErrorKind::AlreadyExists => {
                    let dst_meta = ensure_not_symlink_or_reparse(dst_dir, dest_root)?;
                    if !dst_meta.is_dir() {
                        return Err(non_dir_conflict_error(dst_dir, conflict_policy));
                    }
                }
                Err(rename_err) if rename_err.kind() == io::ErrorKind::PermissionDenied => {
                    match fs::symlink_metadata(dst_dir) {
                        Ok(dst_meta) => {
                            reject_symlink_or_reparse(dst_dir, &dst_meta, dest_root)?;
                            if !dst_meta.is_dir() {
                                return Err(non_dir_conflict_error(dst_dir, conflict_policy));
                            }
                        }
                        Err(_) => return Err(AnvilZipError::Io(rename_err)),
                    }
                }
                Err(rename_err) => return Err(AnvilZipError::Io(rename_err)),
            }
        }
        Err(err) => return Err(AnvilZipError::Io(err)),
    }

    let skipped = move_dir_contents(
        src_dir,
        dst_dir,
        staging_root,
        dest_root,
        conflict_policy,
        motw_for_merge,
    )?;
    fs::remove_dir(src_dir)?;
    Ok(skipped)
}

fn non_dir_conflict_error(dst_dir: &Path, conflict_policy: ConflictPolicy) -> AnvilZipError {
    if matches!(conflict_policy, ConflictPolicy::Fail | ConflictPolicy::Ask) {
        AnvilZipError::FileAlreadyExists {
            path: dst_dir.to_path_buf(),
        }
    } else {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "cannot replace non-directory with directory: {}",
                dst_dir.display()
            ),
        ))
    }
}

fn rename_dir_noreplace(src_dir: &Path, dst_dir: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::platform::linux::rename_file_noreplace(src_dir, dst_dir)
    }
    #[cfg(windows)]
    {
        crate::platform::windows::rename_file_noreplace(src_dir, dst_dir)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        fs::rename(src_dir, dst_dir)
    }
}

fn move_regular_file(
    src_file: &Path,
    dst_file: &Path,
    dest_root: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<u64> {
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

    if matches!(
        conflict_policy,
        ConflictPolicy::Fail | ConflictPolicy::Ask | ConflictPolicy::Skip
    ) {
        return match move_file_noreplace(src_file, dst_file) {
            Ok(()) => Ok(0),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                resolve_noreplace_race(src_file, dst_file, dest_root, conflict_policy)
            }
            Err(err) => Err(AnvilZipError::Io(err)),
        };
    }

    match fs::rename(src_file, dst_file) {
        Ok(()) => Ok(0),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
            ) =>
        {
            staging_fs::ensure_target_is_absent_or_regular_file(dst_file, dest_root)?;
            crate::platform::windows::replace_file_atomic(src_file, dst_file)?;
            Ok(0)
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
) -> Option<Result<u64>> {
    if let Err(err) = reject_symlink_or_reparse(dst_file, dst_meta, dest_root) {
        return Some(Err(err));
    }
    match conflict_policy {
        ConflictPolicy::Fail | ConflictPolicy::Ask => Some(Err(AnvilZipError::FileAlreadyExists {
            path: dst_file.to_path_buf(),
        })),
        ConflictPolicy::Skip if dst_meta.is_file() => {
            Some(remove_staged_file(src_file).map(|()| 1))
        }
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
) -> Result<u64> {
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

#[cfg(test)]
mod fast_commit_tests {
    use std::ffi::OsStr;
    use tempfile::TempDir;

    use super::*;
    use crate::shell_replace::ShellMoveOutcome;

    #[test]
    fn commit_as_new_dir_renames_cleanly_and_falls_back_on_race() {
        let dir = TempDir::new().unwrap();
        let canonical_parent = fs::canonicalize(dir.path()).unwrap();

        // 1. Brand-new target: single O(1) rename.
        let staging = StagingDir::create_in(&canonical_parent).unwrap();
        let staging_path = staging.path().to_path_buf();
        fs::create_dir_all(staging_path.join("a/b")).unwrap();
        fs::write(staging_path.join("a/b/file.txt"), b"fast-commit").unwrap();
        staging
            .commit_as_new_dir(
                &canonical_parent,
                OsStr::new("fresh"),
                ConflictPolicy::Fail,
                None,
            )
            .unwrap();
        assert!(!staging_path.exists());
        assert_eq!(
            fs::read(canonical_parent.join("fresh/a/b/file.txt")).unwrap(),
            b"fast-commit"
        );

        // 2. Concurrent race where `raced` already exists as a directory: falls back to commit_to.
        let raced_dir = canonical_parent.join("raced");
        fs::create_dir_all(&raced_dir).unwrap();
        fs::write(raced_dir.join("existing.txt"), b"keep").unwrap();

        let staging_race = StagingDir::create_in(&canonical_parent).unwrap();
        let staging_race_path = staging_race.path().to_path_buf();
        fs::write(staging_race_path.join("added.txt"), b"new").unwrap();
        staging_race
            .commit_as_new_dir(
                &canonical_parent,
                OsStr::new("raced"),
                ConflictPolicy::Fail,
                None,
            )
            .unwrap();
        assert!(!staging_race_path.exists());
        assert_eq!(fs::read(raced_dir.join("existing.txt")).unwrap(), b"keep");
        assert_eq!(fs::read(raced_dir.join("added.txt")).unwrap(), b"new");

        // 3. Concurrent race where `raced_file` is a regular file -> conflict error + cleanup.
        let raced_file = canonical_parent.join("raced_file");
        fs::write(&raced_file, b"regular").unwrap();
        let staging_conflict = StagingDir::create_in(&canonical_parent).unwrap();
        let staging_conflict_path = staging_conflict.path().to_path_buf();
        fs::write(staging_conflict_path.join("x.txt"), b"x").unwrap();
        let err = staging_conflict
            .commit_as_new_dir(
                &canonical_parent,
                OsStr::new("raced_file"),
                ConflictPolicy::Fail,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, AnvilZipError::FileAlreadyExists { .. }));
        assert!(!staging_conflict_path.exists());
        assert_eq!(fs::read(&raced_file).unwrap(), b"regular");
    }

    fn staged(dest: &Path) -> StagingDir {
        let staging = StagingDir::create_in(dest).unwrap();
        fs::write(staging.path().join("a.txt"), b"incoming").unwrap();
        staging
    }

    #[test]
    fn ask_without_collisions_never_prompts() {
        let dir = TempDir::new().unwrap();
        let dest = fs::canonicalize(dir.path()).unwrap();
        let no_prompt = |_: &[PathBuf], _: &Path| panic!("nothing to ask about");
        let committed = staged(&dest)
            .commit_to_with(&dest, ConflictPolicy::Ask, None, &no_prompt)
            .unwrap();
        assert_eq!(committed, (LeftBehind::default(), 0));
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"incoming");
    }

    #[test]
    fn ask_prompts_on_collision_and_removes_skipped_files() {
        let dir = TempDir::new().unwrap();
        let dest = fs::canonicalize(dir.path()).unwrap();
        fs::write(dest.join("a.txt"), b"existing").unwrap();
        let staging = staged(&dest);
        let staging_path = staging.path().to_path_buf();
        let skip_all = |_: &[PathBuf], _: &Path| Ok(ShellMoveOutcome::Completed);
        let committed = staging
            .commit_to_with(&dest, ConflictPolicy::Ask, None, &skip_all)
            .unwrap();
        assert_eq!(committed, (LeftBehind { files: 1, bytes: 8 }, 1));
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"existing");
        assert!(!staging_path.exists());
    }

    #[test]
    fn skip_policy_counts_every_discarded_file() {
        let dir = TempDir::new().unwrap();
        let dest = fs::canonicalize(dir.path()).unwrap();
        fs::write(dest.join("a.txt"), b"existing").unwrap();
        fs::create_dir(dest.join("sub")).unwrap();
        fs::write(dest.join("sub/b.txt"), b"existing").unwrap();

        let staging = staged(&dest);
        fs::create_dir(staging.path().join("sub")).unwrap();
        fs::write(staging.path().join("sub/b.txt"), b"incoming").unwrap();
        fs::write(staging.path().join("sub/c.txt"), b"incoming").unwrap();

        let (_, skipped) = staging
            .commit_to(&dest, ConflictPolicy::Skip, None)
            .unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(fs::read(dest.join("sub/c.txt")).unwrap(), b"incoming");
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"existing");
    }
}
