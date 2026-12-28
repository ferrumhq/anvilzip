use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path};

use anvilzip_guard::MotwTag;
use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;

use crate::broker::staging_names::ensure_staged_name_safe;
use crate::qos::{DirEntryKind, visit_dir_entries};

pub(super) fn remove_staged_file(path: &Path) -> Result<()> {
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
pub(super) fn ensure_target_is_absent_or_regular_file(
    dst_file: &Path,
    dest_root: &Path,
) -> Result<()> {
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

pub(super) fn ensure_not_symlink_or_reparse(path: &Path, dest_root: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    reject_symlink_or_reparse(path, &meta, dest_root)?;
    Ok(meta)
}

pub(crate) fn reject_symlink_or_reparse(
    path: &Path,
    meta: &fs::Metadata,
    dest_root: &Path,
) -> Result<()> {
    if meta.file_type().is_symlink() || is_reparse_point(meta) {
        return Err(AnvilZipError::RootEscape {
            path: path.to_path_buf(),
            root: dest_root.to_path_buf(),
        });
    }
    Ok(())
}

pub(super) fn ensure_single_normal_component(
    name: &OsStr,
    full_path: &Path,
    dest_root: &Path,
) -> Result<()> {
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(AnvilZipError::RootEscape {
            path: full_path.to_path_buf(),
            root: dest_root.to_path_buf(),
        }),
    }
}

/// Walks a staged subdirectory using batch kernel enumeration to verify that every
/// descendant is a regular file or normal directory (no symlinks, reparse points, or
/// special nodes) before moving the subtree into `dest_root`. When `source_motw` is set
/// on Windows, applies `:Zone.Identifier` to every file in the same pass while preserving
/// each file's modification timestamp.
#[cfg_attr(not(windows), allow(unused_variables))]
pub(crate) fn verify_clean_staging_tree(
    src_dir: &Path,
    dest_root: &Path,
    source_motw: Option<&MotwTag>,
) -> Result<()> {
    let mut stack = vec![src_dir.to_path_buf()];
    #[cfg(windows)]
    let mut motw_files: Vec<(std::path::PathBuf, std::ffi::OsString)> = Vec::new();

    while let Some(dir) = stack.pop() {
        let mut validation_err: Option<AnvilZipError> = None;
        visit_dir_entries(&dir, |entry| {
            let path = dir.join(entry.name);
            if let Err(err) = ensure_staged_name_safe(entry.name, &path, dest_root) {
                validation_err = Some(err);
                return Ok(false);
            }
            match entry.kind {
                DirEntryKind::Dir => {
                    stack.push(path);
                }
                DirEntryKind::File =>
                {
                    #[cfg(windows)]
                    if source_motw.is_some() {
                        motw_files.push((path, entry.name.to_os_string()));
                    }
                }
                DirEntryKind::ReparseOrSymlink | DirEntryKind::Other => {
                    validation_err = Some(AnvilZipError::RootEscape {
                        path,
                        root: dest_root.to_path_buf(),
                    });
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if let Some(err) = validation_err {
            return Err(err);
        }
    }

    #[cfg(windows)]
    if let Some(tag) = source_motw {
        apply_broker_motw_batch(&motw_files, tag)?;
    }
    Ok(())
}

#[cfg(windows)]
fn apply_broker_motw_batch(
    files: &[(std::path::PathBuf, std::ffi::OsString)],
    tag: &MotwTag,
) -> Result<()> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    if files.len() < 8 {
        for (path, name) in files {
            apply_broker_motw_preserving_mtime(path, tag, name)?;
        }
        return Ok(());
    }

    let threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(8)
        .min(files.len());
    let next_idx = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let first_err: Mutex<Option<AnvilZipError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while !aborted.load(Ordering::Acquire) {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((path, name)) = files.get(idx) else {
                        break;
                    };
                    if let Err(err) = apply_broker_motw_preserving_mtime(path, tag, name) {
                        aborted.store(true, Ordering::Release);
                        let mut slot = first_err
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if slot.is_none() {
                            *slot = Some(err);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn apply_broker_motw_preserving_mtime(
    target: &Path,
    tag: &MotwTag,
    file_name: &OsStr,
) -> Result<()> {
    match write_motw_ads_preserving_mtime(target, tag) {
        Ok(()) => Ok(()),
        Err(source) => {
            let dangerous = file_name
                .to_str()
                .and_then(|name| anvilzip_types::SafeRelativePath::parse(name).ok())
                .is_none_or(|rel| anvilzip_guard::is_dangerous_extension(&rel));
            let unsupported_fs = matches!(source.raw_os_error(), Some(1 | 50 | 87 | 123));
            if !dangerous && unsupported_fs {
                warn!(
                    path = %target.display(),
                    error = %source,
                    "target filesystem does not support Zone.Identifier ADS for non-executable file"
                );
                return Ok(());
            }
            Err(AnvilZipError::MotwPropagationFailed {
                path: target.to_path_buf(),
                source,
            })
        }
    }
}

#[cfg(windows)]
fn write_motw_ads_preserving_mtime(target: &Path, tag: &MotwTag) -> io::Result<()> {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, SetFileTime, WriteFile,
    };

    use crate::platform::windows::{OwnedHandle, to_wide_null};

    let mut ads_os = target.as_os_str().to_os_string();
    ads_os.push(":Zone.Identifier");
    let wide = to_wide_null(&ads_os);

    // SAFETY: `wide` is NUL-terminated UTF-16; opening the `:Zone.Identifier` stream directly
    // with `FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES` allows suppressing LastWriteTime drift.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let handle = OwnedHandle::new(raw)?;

    // Setting LastWriteTime to `-1` (`u32::MAX`, `u32::MAX`) instructs NTFS not to update
    // the file's modification timestamp on writes or close of this ADS handle.
    let suppress_mtime = FILETIME {
        dwLowDateTime: u32::MAX,
        dwHighDateTime: u32::MAX,
    };
    // SAFETY: `handle` has `FILE_WRITE_ATTRIBUTES` and `suppress_mtime` is a valid `FILETIME`.
    if unsafe { SetFileTime(handle.raw(), null(), null(), &raw const suppress_mtime) } == 0 {
        warn!(
            path = %target.display(),
            error = %io::Error::last_os_error(),
            "SetFileTime(-1) on Zone.Identifier ADS failed"
        );
    }

    let mut remaining = tag.as_str().as_bytes();
    while !remaining.is_empty() {
        let chunk_len = u32::try_from(remaining.len()).unwrap_or(u32::MAX);
        let mut written: u32 = 0;
        // SAFETY: `handle` is valid and `remaining[..chunk_len]` is readable for the call.
        if unsafe {
            WriteFile(
                handle.raw(),
                remaining.as_ptr(),
                chunk_len,
                &raw mut written,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to Zone.Identifier ADS",
            ));
        }
        remaining = &remaining[written as usize..];
    }
    Ok(())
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

pub(super) fn cleanup_staging_dir(path: &Path) {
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

    use super::super::*;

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
            .commit_to(&canonical_dest, ConflictPolicy::Fail, None)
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
            .commit_to(&canonical_dest, ConflictPolicy::Fail, None)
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

    #[test]
    fn fast_subtree_commit_moves_clean_trees_and_rejects_nested_links() {
        let dir = TempDir::new().expect("tempdir");
        let outside = dir.path().join("outside");
        let dest = dir.path().join("dest");
        fs::create_dir_all(&outside).expect("create outside");
        fs::create_dir_all(&dest).expect("create dest");
        let canonical_dest = fs::canonicalize(&dest).expect("canonicalize dest");

        // Clean nested subtree commits in one rename and removes the staging root.
        let staging_ok = StagingDir::create_in(&canonical_dest).expect("create staging");
        let staging_ok_path = staging_ok.path().to_path_buf();
        fs::create_dir_all(staging_ok_path.join("project/src/core")).expect("mkdir tree");
        fs::write(
            staging_ok_path.join("project/src/core/lib.rs"),
            b"pub fn ok() {}",
        )
        .expect("write file");
        staging_ok
            .commit_to(&canonical_dest, ConflictPolicy::Fail, None)
            .expect("commit clean subtree");
        assert!(!staging_ok_path.exists());
        assert_eq!(
            fs::read(canonical_dest.join("project/src/core/lib.rs")).expect("read committed"),
            b"pub fn ok() {}"
        );

        // A symlink/junction buried inside a brand-new subtree must fail before rename.
        let staging_bad = StagingDir::create_in(&canonical_dest).expect("create staging");
        let staging_bad_path = staging_bad.path().to_path_buf();
        fs::create_dir_all(staging_bad_path.join("fresh/inner")).expect("mkdir fresh");
        create_dir_link(&staging_bad_path.join("fresh/inner/escape"), &outside);
        let err = staging_bad
            .commit_to(&canonical_dest, ConflictPolicy::Fail, None)
            .unwrap_err();
        assert!(matches!(err, AnvilZipError::RootEscape { .. }), "{err:?}");
        assert!(!canonical_dest.join("fresh").exists());
        assert!(!staging_bad_path.exists());
    }
}
