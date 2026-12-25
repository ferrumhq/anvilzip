use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anvilzip_guard::{ExtractionPolicy, GuardedFile, extract_anvilzip_error};
use anvilzip_types::{AnvilZipError, QuotaKind, Result, SafeRelativePath};
use tracing::warn;

/// Output write buffer capacity (4 MiB) used to coalesce archive metadata and frame writes.
pub const ARCHIVE_WRITE_BUF_CAPACITY: usize = 4 * 1024 * 1024;

/// Thread-safe reusable byte-buffer pool scoped to a single pack operation.
///
/// Reuses slab allocations across worker threads and the sequential writer to avoid
/// repeated OS virtual memory allocations in the hot compression loop, releasing
/// all memory when the pool is dropped.
#[allow(dead_code)]
pub(crate) struct SlabPool {
    buffers: Mutex<Vec<Vec<u8>>>,
    max_cached: usize,
    max_buf_cap: usize,
}

#[allow(dead_code)]
impl SlabPool {
    #[must_use]
    pub(crate) fn new(max_cached: usize, max_buf_cap: usize) -> Self {
        Self {
            buffers: Mutex::new(Vec::with_capacity(max_cached)),
            max_cached,
            max_buf_cap,
        }
    }

    #[must_use]
    pub(crate) fn acquire(&self, min_capacity: usize) -> Vec<u8> {
        let maybe_buf = {
            let mut guard = match self.buffers.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    warn!("slab pool mutex was poisoned during acquire; recovering");
                    poisoned.into_inner()
                }
            };
            guard.pop()
        };

        match maybe_buf {
            Some(mut buf) => {
                buf.clear();
                if buf.capacity() < min_capacity {
                    buf.reserve(min_capacity);
                }
                buf
            }
            None => Vec::with_capacity(min_capacity),
        }
    }

    pub(crate) fn release(&self, mut buf: Vec<u8>) {
        buf.clear();
        let cap = buf.capacity();
        if cap == 0 || cap > self.max_buf_cap || self.max_cached == 0 {
            return;
        }
        let mut guard = match self.buffers.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                warn!("slab pool mutex was poisoned during release; recovering");
                poisoned.into_inner()
            }
        };
        if guard.len() < self.max_cached {
            guard.push(buf);
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackReport {
    pub entries_packed: u64,
    pub files_stored: u64,
    pub files_compressed: u64,
    pub uncompressed_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractReport {
    pub files_extracted: u64,
    pub dirs_created: u64,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedInputMeta {
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub modified_unix_secs: Option<i64>,
    pub unix_mode: Option<u32>,
}

impl CachedInputMeta {
    #[must_use]
    pub fn from_metadata(meta: &fs::Metadata, path: &Path) -> Self {
        let modified = read_modified_time(meta, path);
        let modified_unix_secs = modified.and_then(|ts| system_time_to_unix_secs(ts, path));
        Self {
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified,
            modified_unix_secs,
            unix_mode: read_unix_mode(meta),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEntry {
    pub archive_path: SafeRelativePath,
    pub source_path: PathBuf,
    pub is_dir: bool,
    pub cached_meta: Option<CachedInputMeta>,
}

impl InputEntry {
    #[must_use]
    pub fn file(source_path: impl Into<PathBuf>, archive_path: SafeRelativePath) -> Self {
        Self {
            archive_path,
            source_path: source_path.into(),
            is_dir: false,
            cached_meta: None,
        }
    }

    #[must_use]
    pub fn directory(source_path: impl Into<PathBuf>, archive_path: SafeRelativePath) -> Self {
        Self {
            archive_path,
            source_path: source_path.into(),
            is_dir: true,
            cached_meta: None,
        }
    }

    #[must_use]
    pub fn file_with_meta(
        source_path: impl Into<PathBuf>,
        archive_path: SafeRelativePath,
        cached_meta: CachedInputMeta,
    ) -> Self {
        Self {
            archive_path,
            source_path: source_path.into(),
            is_dir: false,
            cached_meta: Some(cached_meta),
        }
    }

    #[must_use]
    pub fn directory_with_meta(
        source_path: impl Into<PathBuf>,
        archive_path: SafeRelativePath,
        cached_meta: CachedInputMeta,
    ) -> Self {
        Self {
            archive_path,
            source_path: source_path.into(),
            is_dir: true,
            cached_meta: Some(cached_meta),
        }
    }
}

/// Walks `root` recursively and returns deterministically sorted entries validated
/// through [`SafeRelativePath`]. Symlinks are skipped to avoid directory cycles and
/// accidental inclusion of external files.
///
/// # Errors
///
/// Returns [`AnvilZipError::Io`] if `root` cannot be read or [`AnvilZipError::InvalidPath`]
/// if a discovered path cannot be represented as a [`SafeRelativePath`].
pub fn collect_directory(root: &Path, include_root_name: bool) -> Result<Vec<InputEntry>> {
    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() || is_reparse_point(&root_meta) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to pack symlink or reparse point `{}`",
                root.display()
            ),
        )));
    }
    if !root_meta.is_dir() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected directory at `{}`", root.display()),
        )));
    }

    let mut entries = Vec::new();
    let prefix = if include_root_name {
        let name = root.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("directory `{}` has no valid UTF-8 name", root.display()),
            ))
        })?;
        let rel = SafeRelativePath::parse(name)?;
        entries.push(InputEntry::directory_with_meta(
            root,
            rel.clone(),
            CachedInputMeta::from_metadata(&root_meta, root),
        ));
        Some(rel.as_str().to_owned())
    } else {
        None
    };

    walk_dir(root, prefix.as_deref(), &mut entries)?;
    entries.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    Ok(entries)
}

fn walk_dir(dir: &Path, prefix: Option<&str>, out: &mut Vec<InputEntry>) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let file_type = item.file_type()?;

        if file_type.is_symlink() {
            warn!(path = %path.display(), "skipping symlink while collecting archive inputs");
            continue;
        }

        // `DirEntry::metadata` does not follow symlinks and reads cached `WIN32_FIND_DATAW` on Windows.
        let meta = item.metadata()?;
        if is_reparse_point(&meta) {
            warn!(path = %path.display(), "skipping reparse point while collecting archive inputs");
            continue;
        }

        let name = item.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-UTF-8 path component at `{}`", path.display()),
            ))
        })?;

        let raw_rel = match prefix {
            Some(base) => format!("{base}/{name_str}"),
            None => name_str.to_owned(),
        };
        let archive_path = SafeRelativePath::parse(&raw_rel)?;
        let cached = CachedInputMeta::from_metadata(&meta, &path);

        if file_type.is_dir() {
            out.push(InputEntry::directory_with_meta(
                &path,
                archive_path.clone(),
                cached,
            ));
            walk_dir(&path, Some(archive_path.as_str()), out)?;
        } else if file_type.is_file() {
            out.push(InputEntry::file_with_meta(path, archive_path, cached));
        }
    }
    Ok(())
}

/// Streams `reader` into a [`GuardedFile`], unwrapping any embedded [`AnvilZipError`]
/// (such as [`AnvilZipError::QuotaExceeded`]) and finalizing MoTW propagation on success.
///
/// # Errors
///
/// Returns quota, MoTW, or I/O errors; on failure the partial file is removed on drop.
pub fn copy_to_guarded<R: Read>(reader: &mut R, mut guarded: GuardedFile<'_>) -> Result<u64> {
    io::copy(reader, &mut guarded).map_err(extract_anvilzip_error)?;
    guarded.finish()
}

pub(crate) fn check_decompressed_quota(
    policy: &ExtractionPolicy,
    archive_bytes: Option<u64>,
    base_total_bytes: u64,
    max_total_remaining: Option<u64>,
    decompressed: u64,
    compressed: u64,
) -> Result<()> {
    if let (Some(limit), Some(remaining)) = (policy.max_total_bytes, max_total_remaining)
        && decompressed > remaining
    {
        return Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit,
            observed: base_total_bytes.saturating_add(decompressed),
        });
    }
    if let Some(max_ratio) = policy.max_compression_ratio {
        if decompressed >= policy.ratio_check_min_bytes {
            let ratio = decompressed / compressed.max(1);
            if ratio > max_ratio {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::CompressionRatio,
                    limit: max_ratio,
                    observed: ratio,
                });
            }
        }
        if let Some(archive_size) = archive_bytes {
            let cumulative = base_total_bytes.saturating_add(decompressed);
            if cumulative >= policy.global_ratio_min_bytes() {
                let ratio = cumulative / archive_size.max(1);
                if ratio > max_ratio {
                    return Err(AnvilZipError::QuotaExceeded {
                        kind: QuotaKind::CompressionRatio,
                        limit: max_ratio,
                        observed: ratio,
                    });
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn skip_reader_with_quota<R: Read + ?Sized>(
    reader: &mut R,
    policy: &ExtractionPolicy,
    archive_bytes: Option<u64>,
    base_total_bytes: u64,
    max_total_remaining: Option<u64>,
    decompressed: &mut u64,
    compressed_bytes: impl Fn() -> u64,
) -> Result<()> {
    let mut scratch = [0u8; 16 * 1024];
    loop {
        let n = match reader.read(&mut scratch) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AnvilZipError::Io(err)),
        };
        *decompressed = decompressed.saturating_add(n as u64);
        check_decompressed_quota(
            policy,
            archive_bytes,
            base_total_bytes,
            max_total_remaining,
            *decompressed,
            compressed_bytes(),
        )?;
    }
}

/// Reads at most `buf.len()` bytes from `reader`, retrying on `Interrupted`.
///
/// # Errors
///
/// Returns [`io::Error`] if `reader` fails with a non-interrupted error.
pub fn read_prefix<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        total += n;
    }
    Ok(total)
}

/// Returns the default number of parallel compression worker threads capped at 64.
#[must_use]
pub fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(64)
}

/// Reads a filesystem modification timestamp, ignoring `Unsupported` and logging unexpected errors.
#[must_use]
pub fn read_modified_time(meta: &fs::Metadata, path: &Path) -> Option<SystemTime> {
    match meta.modified() {
        Ok(ts) => Some(ts),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => None,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to read file modification time");
            None
        }
    }
}

/// Reads a modification timestamp as Unix seconds since 1970-01-01, logging unexpected errors.
#[must_use]
pub fn read_modified_unix_secs(meta: &fs::Metadata, path: &Path) -> Option<i64> {
    let ts = read_modified_time(meta, path)?;
    system_time_to_unix_secs(ts, path)
}

fn system_time_to_unix_secs(ts: SystemTime, path: &Path) -> Option<i64> {
    match ts.duration_since(UNIX_EPOCH) {
        Ok(d) => match i64::try_from(d.as_secs()) {
            Ok(secs) => Some(secs),
            Err(err) => {
                warn!(path = %path.display(), error = %err, "modification timestamp exceeds i64");
                None
            }
        },
        Err(err) => {
            warn!(path = %path.display(), error = %err, "modification timestamp precedes UNIX_EPOCH");
            None
        }
    }
}

#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
#[cfg_attr(not(unix), allow(unused_variables))]
pub(crate) fn read_unix_mode(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(windows)]
pub(crate) fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub(crate) const fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{SlabPool, collect_directory};

    #[test]
    fn slab_pool_reuses_buffers_and_enforces_limits() {
        let pool = SlabPool::new(2, 4096);
        let mut a = pool.acquire(1024);
        a.extend_from_slice(&[1u8; 512]);
        let ptr_a = a.as_ptr();
        let cap_a = a.capacity();
        pool.release(a);

        let b = pool.acquire(512);
        assert_eq!(b.len(), 0);
        assert_eq!(b.as_ptr(), ptr_a);
        assert_eq!(b.capacity(), cap_a);

        let oversized = Vec::with_capacity(8192);
        pool.release(oversized);
        pool.release(b);
        pool.release(Vec::with_capacity(256));
        pool.release(Vec::with_capacity(256));

        let cached = pool.buffers.lock().expect("lock").len();
        assert_eq!(cached, 2);
    }

    #[test]
    fn collects_sorted_entries_with_and_without_root_name() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path().join("bundle");
        fs::create_dir_all(root.join("sub")).expect("mkdir");
        fs::write(root.join("z.txt"), b"zeta").expect("write z");
        fs::write(root.join("sub/a.txt"), b"alpha").expect("write a");

        let without_root = collect_directory(&root, false).expect("collect without root");
        let paths: Vec<&str> = without_root
            .iter()
            .map(|e| e.archive_path.as_str())
            .collect();
        assert_eq!(paths, vec!["sub", "sub/a.txt", "z.txt"]);

        let with_root = collect_directory(&root, true).expect("collect with root");
        let paths: Vec<&str> = with_root.iter().map(|e| e.archive_path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["bundle", "bundle/sub", "bundle/sub/a.txt", "bundle/z.txt"]
        );

        for entry in &with_root {
            let meta = entry
                .cached_meta
                .expect("collect_directory must populate cached_meta");
            if entry.is_dir {
                assert_eq!(meta.size, 0);
            } else if entry.archive_path.as_str().ends_with("z.txt") {
                assert_eq!(meta.size, 4);
            } else {
                assert_eq!(meta.size, 5);
            }
            assert!(meta.modified.is_some());
            assert!(meta.modified_unix_secs.is_some());
            #[cfg(unix)]
            assert!(meta.unix_mode.is_some());
        }
    }

    #[test]
    fn skips_symlinks_and_reparse_points_during_collection() {
        let dir = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside");
        fs::write(outside.path().join("secret.txt"), b"external").expect("write outside");

        let root = dir.path().join("src");
        fs::create_dir_all(&root).expect("mkdir src");
        fs::write(root.join("keep.txt"), b"inside").expect("write inside");

        let dir_link = root.join("linked_dir");
        #[cfg(unix)]
        let symlink_ok = std::os::unix::fs::symlink(outside.path(), &dir_link).is_ok()
            && std::os::unix::fs::symlink(
                outside.path().join("secret.txt"),
                root.join("linked_file.txt"),
            )
            .is_ok();
        #[cfg(windows)]
        let symlink_ok = std::os::windows::fs::symlink_dir(outside.path(), &dir_link).is_ok()
            && std::os::windows::fs::symlink_file(
                outside.path().join("secret.txt"),
                root.join("linked_file.txt"),
            )
            .is_ok();

        #[cfg(windows)]
        let junction_path = {
            let junc = root.join("junction_dir");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&junc)
                .arg(outside.path())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            status.is_ok_and(|s| s.success()).then_some(junc)
        };

        let collected = collect_directory(&root, false).expect("collect");
        let names: Vec<&str> = collected.iter().map(|e| e.archive_path.as_str()).collect();
        assert_eq!(names, vec!["keep.txt"]);
        assert_eq!(collected[0].cached_meta.expect("meta").size, 6);

        if symlink_ok {
            assert!(collect_directory(&dir_link, false).is_err());
        }

        #[cfg(windows)]
        if let Some(junc) = junction_path {
            assert!(collect_directory(&junc, false).is_err());
            fs::remove_dir(&junc).expect("remove junction");
        }
    }
}
