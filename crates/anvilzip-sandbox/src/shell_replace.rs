//! Merges a staged tree over existing files through the system's replace-or-skip dialog.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_guard::MotwTag;
use anvilzip_types::{AnvilZipError, Result};

use crate::broker::staging::{reject_symlink_or_reparse, verify_clean_staging_tree};
use crate::cancel::cancelled_error;
use crate::qos::{DirEntryKind, visit_dir_entries};

#[cfg(windows)]
mod windows;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum ShellMoveOutcome {
    Completed,
    Cancelled,
    Unavailable,
}

pub(crate) type ShellMover<'a> = &'a dyn Fn(&[PathBuf], &Path) -> Result<ShellMoveOutcome>;

/// Staged files that never reached the destination because the user skipped them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LeftBehind {
    pub files: u64,
    pub bytes: u64,
}

/// Moves `items` into `dest_dir`, letting the system ask about every name collision.
///
/// # Errors
///
/// Returns [`AnvilZipError::Io`] when the shell operation itself fails.
#[cfg_attr(not(windows), allow(unused_variables, clippy::unnecessary_wraps))]
pub(crate) fn move_with_shell_prompt(
    items: &[PathBuf],
    dest_dir: &Path,
) -> Result<ShellMoveOutcome> {
    #[cfg(windows)]
    {
        windows::move_with_shell_prompt(items, dest_dir)
    }
    #[cfg(not(windows))]
    {
        Ok(ShellMoveOutcome::Unavailable)
    }
}

/// Hands the staged tree to `mover` after ruling out everything the user must not be asked
/// about. `conflict` is returned unchanged, with `dest` untouched, when no dialog can be shown.
///
/// # Errors
///
/// [`AnvilZipError::RootEscape`] for a link in the destination,
/// [`AnvilZipError::FileAlreadyExists`] for a file/folder collision, a Mark-of-the-Web
/// failure, or an `Interrupted` I/O error when the user cancels.
pub(crate) fn merge_with_prompt(
    staging: &Path,
    dest: &Path,
    source_motw: Option<&MotwTag>,
    conflict: AnvilZipError,
    mover: ShellMover<'_>,
) -> Result<LeftBehind> {
    ensure_mergeable(staging, dest, staging, dest)?;
    // Same-volume moves keep `Zone.Identifier`, so every file is marked before any leaves.
    verify_clean_staging_tree(staging, dest, source_motw)?;
    let items: Vec<PathBuf> = read_entries(staging)?
        .into_iter()
        .map(|(name, _)| staging.join(name))
        .collect();
    match mover(&items, dest)? {
        ShellMoveOutcome::Completed => measure_left_behind(staging),
        ShellMoveOutcome::Cancelled => Err(cancelled_error()),
        ShellMoveOutcome::Unavailable => Err(conflict),
    }
}

fn read_entries(dir: &Path) -> Result<Vec<(OsString, DirEntryKind)>> {
    let mut entries = Vec::new();
    visit_dir_entries(dir, |entry| {
        entries.push((entry.name.to_os_string(), entry.kind));
        Ok(true)
    })?;
    Ok(entries)
}

/// Checks the whole tree: the conflict prescan stops at the first collision it meets.
fn ensure_mergeable(src_dir: &Path, dst_dir: &Path, staging: &Path, dest: &Path) -> Result<()> {
    for (name, kind) in read_entries(src_dir)? {
        let dst_path = dst_dir.join(&name);
        if dst_path == staging {
            return Err(AnvilZipError::RootEscape {
                path: dst_path,
                root: dest.to_path_buf(),
            });
        }
        let meta = match fs::symlink_metadata(&dst_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(AnvilZipError::Io(err)),
        };
        reject_symlink_or_reparse(&dst_path, &meta, dest)?;
        let is_dir = kind == DirEntryKind::Dir;
        if is_dir != meta.is_dir() {
            return Err(AnvilZipError::FileAlreadyExists { path: dst_path });
        }
        if is_dir {
            ensure_mergeable(&src_dir.join(&name), &dst_path, staging, dest)?;
        }
    }
    Ok(())
}

fn measure_left_behind(staging: &Path) -> Result<LeftBehind> {
    let mut left = LeftBehind::default();
    let mut pending = vec![staging.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for (name, kind) in read_entries(&dir)? {
            let path = dir.join(name);
            if kind == DirEntryKind::Dir {
                pending.push(path);
            } else {
                left.files += 1;
                left.bytes += fs::symlink_metadata(&path)?.len();
            }
        }
    }
    Ok(left)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use tempfile::TempDir;

    use super::*;

    struct Fixture {
        _root: TempDir,
        dest: PathBuf,
        staging: PathBuf,
    }

    fn fixture() -> Fixture {
        let root = TempDir::new().unwrap();
        let dest = fs::canonicalize(root.path()).unwrap();
        let staging = dest.join(".anvilzip-staging-test");
        fs::create_dir_all(staging.join("sub")).unwrap();
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(staging.join("sub/kept.txt"), b"new").unwrap();
        fs::write(staging.join("fresh.txt"), b"fresh").unwrap();
        fs::write(dest.join("sub/kept.txt"), b"old").unwrap();
        Fixture {
            _root: root,
            dest,
            staging,
        }
    }

    fn conflict() -> AnvilZipError {
        AnvilZipError::FileAlreadyExists {
            path: PathBuf::from("sub/kept.txt"),
        }
    }

    fn merge(fx: &Fixture, mover: ShellMover<'_>) -> Result<LeftBehind> {
        merge_with_prompt(&fx.staging, &fx.dest, None, conflict(), mover)
    }

    #[test]
    fn completed_move_reports_what_the_user_skipped() {
        let fx = fixture();
        let skip_existing = |items: &[PathBuf], dest: &Path| {
            assert_eq!(items.len(), 2);
            fs::rename(fx.staging.join("fresh.txt"), dest.join("fresh.txt")).unwrap();
            Ok(ShellMoveOutcome::Completed)
        };
        let left = merge(&fx, &skip_existing).unwrap();
        assert_eq!(left, LeftBehind { files: 1, bytes: 3 });
        assert_eq!(fs::read(fx.dest.join("sub/kept.txt")).unwrap(), b"old");
        assert_eq!(fs::read(fx.dest.join("fresh.txt")).unwrap(), b"fresh");
    }

    #[test]
    fn cancel_and_unavailable_leave_the_destination_alone() {
        let fx = fixture();
        let cancel = |_: &[PathBuf], _: &Path| Ok(ShellMoveOutcome::Cancelled);
        let err = merge(&fx, &cancel).unwrap_err();
        assert!(matches!(err, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::Interrupted));

        let unavailable = |_: &[PathBuf], _: &Path| Ok(ShellMoveOutcome::Unavailable);
        let err = merge(&fx, &unavailable).unwrap_err();
        assert!(matches!(err, AnvilZipError::FileAlreadyExists { .. }));
        assert_eq!(fs::read(fx.dest.join("sub/kept.txt")).unwrap(), b"old");
        assert!(!fx.dest.join("fresh.txt").exists());
    }

    #[test]
    fn file_folder_collision_is_rejected_before_any_dialog() {
        let fx = fixture();
        fs::create_dir(fx.dest.join("fresh.txt")).unwrap();
        let asked = Cell::new(false);
        let mover = |_: &[PathBuf], _: &Path| {
            asked.set(true);
            Ok(ShellMoveOutcome::Completed)
        };
        let err = merge(&fx, &mover).unwrap_err();
        assert!(matches!(err, AnvilZipError::FileAlreadyExists { .. }));
        assert!(!asked.get());
    }

    #[cfg(unix)]
    #[test]
    fn link_in_the_destination_is_rejected_before_any_dialog() {
        let fx = fixture();
        std::os::unix::fs::symlink(fx.dest.join("sub"), fx.dest.join("fresh.txt")).unwrap();
        let mover = |_: &[PathBuf], _: &Path| Ok(ShellMoveOutcome::Completed);
        let err = merge(&fx, &mover).unwrap_err();
        assert!(matches!(err, AnvilZipError::RootEscape { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn link_in_the_destination_is_rejected_before_any_dialog() {
        let fx = fixture();
        fs::remove_dir_all(fx.dest.join("sub")).unwrap();
        let target = TempDir::new().unwrap();
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(
                fx.dest
                    .join("sub")
                    .to_string_lossy()
                    .trim_start_matches(r"\\?\"),
            )
            .arg(target.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());

        let mover = |_: &[PathBuf], _: &Path| Ok(ShellMoveOutcome::Completed);
        let err = merge(&fx, &mover).unwrap_err();
        assert!(matches!(err, AnvilZipError::RootEscape { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn every_staged_file_is_marked_before_the_dialog() {
        let fx = fixture();
        let tag = MotwTag::internet();
        let mover = |_: &[PathBuf], _: &Path| {
            for staged in ["fresh.txt", "sub/kept.txt"] {
                let ads = format!("{}:Zone.Identifier", fx.staging.join(staged).display());
                assert!(fs::read(ads).is_ok(), "{staged} is unmarked");
            }
            Ok(ShellMoveOutcome::Cancelled)
        };
        merge_with_prompt(&fx.staging, &fx.dest, Some(&tag), conflict(), &mover).unwrap_err();
    }
}
