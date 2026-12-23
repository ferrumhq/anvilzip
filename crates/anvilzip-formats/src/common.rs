use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anvilzip_guard::{ExtractionPolicy, GuardedFile, extract_anvilzip_error};
use anvilzip_types::{AnvilZipError, QuotaKind, Result, SafeRelativePath};
use tracing::warn;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEntry {
    pub archive_path: SafeRelativePath,
    pub source_path: PathBuf,
    pub is_dir: bool,
}

impl InputEntry {
    #[must_use]
    pub fn file(source_path: impl Into<PathBuf>, archive_path: SafeRelativePath) -> Self {
        Self {
            archive_path,
            source_path: source_path.into(),
            is_dir: false,
        }
    }

    #[must_use]
    pub fn directory(source_path: impl Into<PathBuf>, archive_path: SafeRelativePath) -> Self {
        Self {
            archive_path,
            source_path: source_path.into(),
            is_dir: true,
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
        entries.push(InputEntry::directory(root, rel.clone()));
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
        let meta = fs::symlink_metadata(&path)?;
        let file_type = meta.file_type();

        if file_type.is_symlink() {
            warn!(path = %path.display(), "skipping symlink while collecting archive inputs");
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

        if file_type.is_dir() {
            out.push(InputEntry::directory(&path, archive_path.clone()));
            walk_dir(&path, Some(archive_path.as_str()), out)?;
        } else if file_type.is_file() {
            out.push(InputEntry::file(path, archive_path));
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

/// Returns the default number of parallel compression worker threads capped at 16.
#[must_use]
pub fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(16)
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

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::collect_directory;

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
    }
}
