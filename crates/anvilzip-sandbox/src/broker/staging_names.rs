use std::ffi::OsStr;
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result, SafeRelativePath};

/// Rejects a worker-written directory entry whose name an archive path could never carry.
///
/// # Errors
///
/// Returns [`AnvilZipError::InvalidPath`] when `name` breaks a [`SafeRelativePath`] rule, or
/// [`AnvilZipError::RootEscape`] when it is not UTF-8 or normalization would change it.
pub(super) fn ensure_staged_name_safe(
    name: &OsStr,
    full_path: &Path,
    dest_root: &Path,
) -> Result<()> {
    let escape = || AnvilZipError::RootEscape {
        path: full_path.to_path_buf(),
        root: dest_root.to_path_buf(),
    };
    let utf8 = name.to_str().ok_or_else(escape)?;
    if SafeRelativePath::parse(utf8)?.as_str() != utf8 {
        return Err(escape());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use anvilzip_guard::ConflictPolicy;
    use tempfile::TempDir;

    use super::super::staging::StagingDir;
    use super::*;

    const SPOOFED_NAME: &str = "evil\u{202E}txt.exe";

    fn staged(names: &[&str]) -> (TempDir, PathBuf, StagingDir) {
        let dir = TempDir::new().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let staging = StagingDir::create_in(&root).expect("create staging");
        for name in names {
            let path = staging.path().join(name);
            let parent = path.parent().expect("staged file has a parent");
            fs::create_dir_all(parent).expect("create staged parent");
            fs::write(&path, b"data").expect("write staged file");
        }
        (dir, root, staging)
    }

    #[test]
    fn commit_to_rejects_spoofed_name_before_moving_anything() {
        let nested = format!("nested/{SPOOFED_NAME}");
        let (_dir, root, staging) = staged(&["good.txt", &nested]);

        let result = staging.commit_to(&root, ConflictPolicy::Fail, None);

        assert!(
            matches!(result, Err(AnvilZipError::InvalidPath(_))),
            "{result:?}"
        );
        assert_eq!(fs::read_dir(&root).expect("read dest").count(), 0);
    }

    #[test]
    fn commit_as_new_dir_rejects_spoofed_name_without_creating_target() {
        let (_dir, root, staging) = staged(&["good.txt", SPOOFED_NAME]);

        let result =
            staging.commit_as_new_dir(&root, OsStr::new("fresh"), ConflictPolicy::Fail, None);

        assert!(
            matches!(result, Err(AnvilZipError::InvalidPath(_))),
            "{result:?}"
        );
        assert!(!root.join("fresh").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn commit_to_rejects_backslash_traversal_name() {
        let (_dir, root, staging) = staged(&[r"a\..\b"]);

        let result = staging.commit_to(&root, ConflictPolicy::Fail, None);

        assert!(
            matches!(result, Err(AnvilZipError::InvalidPath(_))),
            "{result:?}"
        );
        assert_eq!(fs::read_dir(&root).expect("read dest").count(), 0);
    }

    #[test]
    fn commit_to_keeps_unusual_but_legitimate_names() {
        let names = [".hidden", "New folder/file.txt", "\u{2764}\u{FE0F}.txt"];
        let (_dir, root, staging) = staged(&names);

        staging
            .commit_to(&root, ConflictPolicy::Fail, None)
            .expect("commit legitimate names");

        for name in names {
            assert!(root.join(name).is_file(), "{name}");
        }
    }
}
