use std::fs::File;

use anvilzip_formats::offset_reader::ExtentCloneOutcome;

/// Attempts an OS-level Copy-on-Write block extent clone from `src[src_offset..src_offset + len]`
/// into `dst[dst_offset..dst_offset + len]` (`FSCTL_DUPLICATE_EXTENTS_TO_FILE` on Windows ReFS/Dev
/// Drive, `FICLONERANGE` on Linux Btrfs/XFS).
///
/// Always rolls back `dst` length on Windows failure so callers can transparently fall back to
/// regular streaming writes without corrupting the destination file.
#[must_use]
pub fn try_clone_file_extent(
    src: &File,
    src_offset: u64,
    dst: &File,
    dst_offset: u64,
    len: u64,
) -> ExtentCloneOutcome {
    if len == 0 {
        return ExtentCloneOutcome::NotApplicable;
    }

    #[cfg(windows)]
    {
        windows_impl::try_clone_file_extent(src, src_offset, dst, dst_offset, len)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::try_clone_file_extent(src, src_offset, dst, dst_offset, len)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (src, src_offset, dst, dst_offset);
        ExtentCloneOutcome::UnsupportedForFilesystem
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::fs::File;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    use anvilzip_formats::offset_reader::ExtentCloneOutcome;
    use tracing::warn;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FSCTL_DUPLICATE_EXTENTS_TO_FILE: u32 = 0x0009_8344;

    #[repr(C)]
    struct DuplicateExtentsData {
        file_handle: HANDLE,
        source_file_offset: i64,
        target_file_offset: i64,
        byte_count: i64,
    }

    pub(super) fn try_clone_file_extent(
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> ExtentCloneOutcome {
        let (Ok(src_off), Ok(dst_off), Ok(byte_count), Some(dst_end)) = (
            i64::try_from(src_offset),
            i64::try_from(dst_offset),
            i64::try_from(len),
            dst_offset.checked_add(len),
        ) else {
            return ExtentCloneOutcome::NotApplicable;
        };

        if dst.set_len(dst_end).is_err() {
            return ExtentCloneOutcome::NotApplicable;
        }

        let req = DuplicateExtentsData {
            file_handle: src.as_raw_handle().cast(),
            source_file_offset: src_off,
            target_file_offset: dst_off,
            byte_count,
        };
        let req_len = u32::try_from(size_of::<DuplicateExtentsData>()).unwrap_or(0);
        let mut bytes_returned: u32 = 0;

        // SAFETY: `dst` and `src` are valid open file handles for the duration of the call,
        // and `req` has the exact Win32 `DUPLICATE_EXTENTS_DATA` C layout.
        let ok = unsafe {
            DeviceIoControl(
                dst.as_raw_handle().cast(),
                FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                (&raw const req).cast(),
                req_len,
                null_mut(),
                0,
                &raw mut bytes_returned,
                null_mut(),
            )
        };
        if ok != 0 {
            return ExtentCloneOutcome::Cloned;
        }

        let err = io::Error::last_os_error();
        if let Err(rollback_err) = dst.set_len(dst_offset) {
            warn!(
                error = %rollback_err,
                dst_offset,
                "failed to roll back destination length after FSCTL_DUPLICATE_EXTENTS_TO_FILE error"
            );
        }

        match err.raw_os_error().map(i32::cast_unsigned) {
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_NOT_SAME_DEVICE) => {
                ExtentCloneOutcome::UnsupportedForFilesystem
            }
            // Includes `ERROR_INVALID_PARAMETER` (unaligned offset/length) and transient errors.
            _ => ExtentCloneOutcome::NotApplicable,
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    use anvilzip_formats::offset_reader::ExtentCloneOutcome;

    const FICLONERANGE: libc::Ioctl = 0x4020_940D as libc::Ioctl;

    #[repr(C)]
    struct FileCloneRange {
        src_fd: i64,
        src_offset: u64,
        src_length: u64,
        dest_offset: u64,
    }

    pub(super) fn try_clone_file_extent(
        src: &File,
        src_offset: u64,
        dst: &File,
        dst_offset: u64,
        len: u64,
    ) -> ExtentCloneOutcome {
        let range = FileCloneRange {
            src_fd: i64::from(src.as_raw_fd()),
            src_offset,
            src_length: len,
            dest_offset: dst_offset,
        };
        // SAFETY: `dst` and `src` are valid open file descriptors and `range` matches the
        // Linux kernel `struct file_clone_range` ABI for `FICLONERANGE`.
        let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONERANGE, &raw const range) };
        if rc == 0 {
            return ExtentCloneOutcome::Cloned;
        }

        match io::Error::last_os_error().raw_os_error() {
            // On Linux `ENOTSUP` is an alias for `EOPNOTSUPP`.
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::ENOSYS | libc::EPERM) => {
                ExtentCloneOutcome::UnsupportedForFilesystem
            }
            // Includes `EINVAL` (unaligned offset/length) and transient per-extent errors.
            _ => ExtentCloneOutcome::NotApplicable,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File, OpenOptions};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anvilzip_formats::offset_reader::{
        ExtentCloneOutcome, REFLINK_MIN_BYTES, SharedOffsetFile,
    };
    use tempfile::TempDir;

    use super::try_clone_file_extent;

    #[test]
    fn try_clone_file_extent_clones_or_rolls_back_cleanly() {
        let dir = TempDir::new().expect("tempdir");
        let src_path = dir.path().join("src.bin");
        let dst_path = dir.path().join("dst.bin");
        let len = usize::try_from(REFLINK_MIN_BYTES).expect("fits usize");
        let payload: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
            .collect();
        fs::write(&src_path, &payload).expect("write src");

        let src = File::open(&src_path).expect("open src");
        let dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst_path)
            .expect("create dst");

        let outcome = try_clone_file_extent(&src, 0, &dst, 0, len as u64);
        drop(dst);
        match outcome {
            ExtentCloneOutcome::Cloned => {
                assert_eq!(fs::read(&dst_path).expect("read cloned"), payload);
            }
            ExtentCloneOutcome::UnsupportedForFilesystem | ExtentCloneOutcome::NotApplicable => {
                assert_eq!(
                    fs::metadata(&dst_path).expect("dst meta").len(),
                    0,
                    "failed extent clone must roll back dst length to 0"
                );
            }
        }
    }

    #[test]
    fn shared_offset_file_latches_reflink_disabled_on_unsupported_fs() {
        let dir = TempDir::new().expect("tempdir");
        let src_path = dir.path().join("archive.bin");
        let dst_path = dir.path().join("out.bin");
        let total = usize::try_from(REFLINK_MIN_BYTES + 4096).expect("fits usize");
        fs::write(&src_path, vec![0x5Au8; total]).expect("write archive");
        let dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dst_path)
            .expect("create dst");

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let shared = SharedOffsetFile::new(File::open(&src_path).expect("open"), 4096)
            .expect("shared")
            .with_extent_cloner(Arc::new(move |_, raw_off, _, _, len| {
                assert_eq!(raw_off, 4096);
                assert_eq!(len, REFLINK_MIN_BYTES);
                let n = calls_clone.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    ExtentCloneOutcome::NotApplicable
                } else {
                    ExtentCloneOutcome::UnsupportedForFilesystem
                }
            }));

        assert_eq!(
            shared.try_clone_extent(0, &dst, 0, REFLINK_MIN_BYTES - 1),
            ExtentCloneOutcome::NotApplicable
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!shared.is_reflink_disabled());

        assert_eq!(
            shared.try_clone_extent(0, &dst, 0, REFLINK_MIN_BYTES),
            ExtentCloneOutcome::NotApplicable
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!shared.is_reflink_disabled());

        assert_eq!(
            shared.try_clone_extent(0, &dst, 0, REFLINK_MIN_BYTES),
            ExtentCloneOutcome::UnsupportedForFilesystem
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(shared.is_reflink_disabled());

        // Subsequent calls must short-circuit without invoking the cloner again.
        assert_eq!(
            shared.try_clone_extent(0, &dst, 0, REFLINK_MIN_BYTES),
            ExtentCloneOutcome::UnsupportedForFilesystem
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
