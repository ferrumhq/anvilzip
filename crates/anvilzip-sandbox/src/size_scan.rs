//! Adding up the size of a folder on disk.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::qos::{DirEntryKind, RawDirEntry, is_unfollowed_dir_entry, visit_dir_entries};

/// State shared by all directories of one size calculation: what it has already counted and,
/// on Linux, what it must not walk into.
#[derive(Debug, Default)]
pub struct SizeScan {
    #[cfg(target_os = "linux")]
    network_mounts: std::sync::OnceLock<std::collections::HashSet<PathBuf>>,
    #[cfg(unix)]
    linked_files: std::sync::Mutex<std::collections::HashSet<(u64, u64)>>,
}

/// The directory to walk when the size of `path` is asked for: a link to a directory stands for
/// its target. `Ok(None)` when `path` is not a directory.
///
/// # Errors
///
/// Returns an I/O error if `path` or the target of the link cannot be queried.
pub fn resolve_scan_root(path: &Path) -> io::Result<Option<PathBuf>> {
    if !is_unfollowed_dir_entry(path)? {
        return Ok(Some(path.to_path_buf()));
    }
    if !fs::metadata(path)?.is_dir() {
        return Ok(None);
    }
    fs::canonicalize(path).map(Some)
}

impl SizeScan {
    /// Scans the immediate children of `dir`, appending the subdirectories to walk next to
    /// `subdirs_out` and returning `(file_bytes, file_count, subdir_count)`. Links are not
    /// followed. On Linux a kernel filesystem such as `/proc` counts as empty, a network share
    /// mounted below the scanned folder is not entered, and a file with several hard links adds
    /// its bytes once.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if opening or enumerating `dir` fails.
    pub fn scan_dir(
        &self,
        dir: &Path,
        subdirs_out: &mut Vec<PathBuf>,
    ) -> io::Result<(u64, u64, u64)> {
        let mut bytes = 0u64;
        let mut files = 0u64;
        let mut dirs = 0u64;

        #[cfg(target_os = "linux")]
        if crate::volumes::is_kernel_filesystem(dir) {
            return Ok((bytes, files, dirs));
        }

        visit_dir_entries(dir, |entry| {
            match entry.kind {
                DirEntryKind::Dir => {
                    let subdir = dir.join(entry.name);
                    if self.may_enter(&subdir) {
                        subdirs_out.push(subdir);
                    }
                    dirs = dirs.saturating_add(1);
                }
                DirEntryKind::File => {
                    if let Some(size) = self.file_bytes(&entry) {
                        bytes = bytes.saturating_add(size);
                        files = files.saturating_add(1);
                    }
                }
                DirEntryKind::ReparseOrSymlink | DirEntryKind::Other => {}
            }
            Ok(true)
        })?;

        Ok((bytes, files, dirs))
    }

    #[cfg(target_os = "linux")]
    fn may_enter(&self, subdir: &Path) -> bool {
        !self
            .network_mounts
            .get_or_init(crate::volumes::network_mount_points)
            .contains(subdir)
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)]
    fn may_enter(&self, _subdir: &Path) -> bool {
        true
    }

    #[cfg(windows)]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn file_bytes(&self, entry: &RawDirEntry<'_>) -> Option<u64> {
        Some(entry.size)
    }

    // `DirEntry::metadata` asks relative to the open directory, without resolving the full path
    // again for every file.
    #[cfg(unix)]
    fn file_bytes(&self, entry: &RawDirEntry<'_>) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;

        let meta = match entry.source.metadata() {
            Ok(meta) => meta,
            Err(err) => {
                tracing::warn!(
                    path = %entry.source.path().display(),
                    error = %err,
                    "failed to read file metadata"
                );
                return None;
            }
        };
        if meta.nlink() > 1 {
            let first = self
                .linked_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((meta.dev(), meta.ino()));
            if !first {
                return Some(0);
            }
        }
        Some(meta.len())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn scans_empty_and_populated_directories() {
        let tmp = TempDir::new().expect("temp dir");
        let scan = SizeScan::default();
        let mut subdirs = Vec::new();
        assert_eq!(
            scan.scan_dir(tmp.path(), &mut subdirs).expect("empty scan"),
            (0, 0, 0)
        );

        fs::write(tmp.path().join("a.bin"), vec![1u8; 100]).expect("write a");
        fs::create_dir(tmp.path().join("sub")).expect("mkdir");
        fs::write(tmp.path().join("sub/b.bin"), vec![2u8; 30]).expect("write b");

        assert_eq!(
            scan.scan_dir(tmp.path(), &mut subdirs).expect("scan root"),
            (100, 1, 1)
        );
        let mut nested = Vec::new();
        assert_eq!(
            scan.scan_dir(&subdirs[0], &mut nested).expect("scan sub"),
            (30, 1, 0)
        );
    }

    #[test]
    fn a_link_to_a_directory_stands_for_its_target() {
        let tmp = TempDir::new().expect("temp dir");
        let target = tmp.path().join("target");
        let link = tmp.path().join("link");
        fs::create_dir(&target).expect("mkdir");
        fs::write(tmp.path().join("plain.bin"), b"x").expect("write");

        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link);
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&target, &link);

        assert_eq!(
            resolve_scan_root(&target).expect("directory"),
            Some(target.clone())
        );
        assert_eq!(
            resolve_scan_root(&tmp.path().join("plain.bin")).expect("file"),
            None
        );
        // Creating a link needs a privilege some Windows accounts lack.
        if linked.is_ok() {
            assert_eq!(
                resolve_scan_root(&link).expect("link"),
                Some(fs::canonicalize(&target).expect("canonical target"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_files_add_their_bytes_once() {
        let tmp = TempDir::new().expect("temp dir");
        fs::write(tmp.path().join("one.bin"), vec![1u8; 500]).expect("write");
        fs::hard_link(tmp.path().join("one.bin"), tmp.path().join("two.bin")).expect("link");

        let stats = SizeScan::default()
            .scan_dir(tmp.path(), &mut Vec::new())
            .expect("scan");
        assert_eq!(stats, (500, 2, 0));
    }
}
