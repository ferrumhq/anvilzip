use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use zeroize::{Zeroize, Zeroizing};

const WIPE_CHUNK_SIZE: usize = 64 * 1024;

/// Overwrites all bytes of `path` with zeroes, syncs, truncates to zero, and deletes `path`.
///
/// # Errors
///
/// Returns [`AnvilZipError::Io`] if opening, overwriting, or deleting `path` fails.
pub fn zeroize_and_remove_file(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(AnvilZipError::Io(err)),
    };

    if meta.is_file() {
        let len = meta.len();
        if len > 0 {
            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // Require exclusive access so an external viewer holding the file open
                // fails with ERROR_SHARING_VIOLATION rather than having data overwritten.
                opts.share_mode(0);
            }
            let mut file = opts.open(path)?;
            file.seek(SeekFrom::Start(0))?;

            let mut zeros = Zeroizing::new(vec![0u8; WIPE_CHUNK_SIZE]);
            zeros.as_mut_slice().zeroize();

            let mut remaining = len;
            while remaining > 0 {
                let chunk = usize::try_from(remaining)
                    .unwrap_or(WIPE_CHUNK_SIZE)
                    .min(WIPE_CHUNK_SIZE);
                file.write_all(&zeros[..chunk])?;
                remaining -= chunk as u64;
            }
            file.sync_all()?;
            file.set_len(0)?;
            file.sync_all()?;
        }
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AnvilZipError::Io(err)),
    }
}

/// Returns `false` if any file under `dir` may still hold its contents.
pub(super) fn zeroize_dir_files(dir: &Path) -> bool {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return true,
        Err(err) => {
            warn!(
                path = %dir.display(),
                error = %err,
                "failed to enumerate secure temp directory before removal"
            );
            return false;
        }
    };

    let mut wiped = true;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warn!(
                    path = %dir.display(),
                    error = %err,
                    "failed to read secure temp directory entry before removal"
                );
                wiped = false;
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to inspect secure temp entry before removal"
                );
                wiped = false;
                continue;
            }
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            continue;
        }
        if meta.is_dir() {
            wiped &= zeroize_dir_files(&path);
        } else if meta.is_file()
            && let Err(err) = zeroize_and_remove_file(&path)
        {
            warn!(
                path = %path.display(),
                error = %err,
                "failed to zeroize leftover file in secure temp directory"
            );
            wiped = false;
        }
    }
    wiped
}

#[cfg(windows)]
pub(super) fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(super) fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

pub(super) fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        crate::platform::windows::acl::create_owner_only_dir(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(path)
    }
}

pub(super) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}
