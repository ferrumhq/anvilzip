use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{
    AnvilZipError, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use serde::{Deserialize, Serialize};

#[cfg(windows)]
use crate::fs_guard::is_windows_reparse_point;
use crate::fs_guard::{
    ensure_contained_and_no_link, ensure_parent_dirs_cached, resolve_within_root_with_hint,
};
use crate::motw::{MotwTag, read_motw};
use crate::quota::{QuotaConfig, QuotaWriter};

#[path = "guarded_file.rs"]
mod guarded_file;

pub use guarded_file::GuardedFile;
pub(crate) use guarded_file::{GuardedWriter, PROGRESS_WRITE_STRIDE_BYTES, apply_modified_time};

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const GLOBAL_RATIO_MIN_BYTES: u64 = 16 * MIB;
const MIN_ADAPTIVE_RESERVE_BYTES: u64 = 256 * MIB;
const MAX_ADAPTIVE_RESERVE_BYTES: u64 = 4 * GIB;
pub(crate) const DISK_SPACE_CHECK_STRIDE_BYTES: u64 = 16 * MIB;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProgressSnapshot {
    pub files_extracted: u64,
    pub dirs_created: u64,
    pub bytes_written: u64,
}

pub(crate) type ProgressCallback = Box<dyn FnMut(ProgressSnapshot) + Send + 'static>;
type FreeSpaceProbe = Box<dyn Fn() -> io::Result<u64> + Send + 'static>;

pub(crate) struct FreeSpaceGuard {
    pub(crate) min_free_bytes: u64,
    pub(crate) probe: FreeSpaceProbe,
    pub(crate) checked_initial: bool,
    pub(crate) bytes_since_check: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    #[default]
    Fail,
    Skip,
    Overwrite,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskReservePolicy {
    #[default]
    Auto,
    FixedBytes(u64),
    Disabled,
}

/// Computes the adaptive minimum free space reserve for a volume of `total_volume_bytes`:
/// 1% of the volume clamped to `[256 MiB, 4 GiB]`, capped at 10% for small volumes.
#[must_use]
pub const fn compute_adaptive_reserve(total_volume_bytes: u64) -> u64 {
    let one_percent = total_volume_bytes / 100;
    let clamped = if one_percent < MIN_ADAPTIVE_RESERVE_BYTES {
        MIN_ADAPTIVE_RESERVE_BYTES
    } else if one_percent > MAX_ADAPTIVE_RESERVE_BYTES {
        MAX_ADAPTIVE_RESERVE_BYTES
    } else {
        one_percent
    };
    let ten_percent = total_volume_bytes / 10;
    if clamped < ten_percent {
        clamped
    } else {
        ten_percent
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionPolicy {
    pub max_entry_bytes: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub max_entries: Option<u64>,
    pub max_compression_ratio: Option<u64>,
    pub ratio_check_min_bytes: u64,
    pub disk_reserve: DiskReservePolicy,
    pub allow_symlinks: bool,
    pub allow_hardlinks: bool,
    pub propagate_motw: bool,
    pub conflict_policy: ConflictPolicy,
}

impl Default for ExtractionPolicy {
    fn default() -> Self {
        Self {
            max_entry_bytes: None,
            max_total_bytes: None,
            max_entries: Some(1_000_000),
            max_compression_ratio: Some(200),
            ratio_check_min_bytes: MIB,
            disk_reserve: DiskReservePolicy::Auto,
            allow_symlinks: false,
            allow_hardlinks: false,
            propagate_motw: true,
            conflict_policy: ConflictPolicy::Fail,
        }
    }
}

impl ExtractionPolicy {
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            max_entry_bytes: Some(128 * MIB),
            max_total_bytes: Some(512 * MIB),
            max_entries: Some(10_000),
            max_compression_ratio: Some(50),
            ratio_check_min_bytes: MIB,
            disk_reserve: DiskReservePolicy::Auto,
            allow_symlinks: false,
            allow_hardlinks: false,
            propagate_motw: true,
            conflict_policy: ConflictPolicy::Fail,
        }
    }

    #[must_use]
    pub const fn global_ratio_min_bytes(&self) -> u64 {
        if self.ratio_check_min_bytes > GLOBAL_RATIO_MIN_BYTES {
            self.ratio_check_min_bytes
        } else {
            GLOBAL_RATIO_MIN_BYTES
        }
    }
}

/// Stateful extraction guard enforcing entry policy, root containment, streaming quotas,
/// and Mark-of-the-Web propagation across a single extraction session.
pub struct GuardContext {
    pub(crate) canonical_root: PathBuf,
    pub(crate) verified_dirs: HashSet<PathBuf>,
    pub(crate) canonicalize_restricted: bool,
    pub(crate) policy: ExtractionPolicy,
    pub(crate) entries_seen: u64,
    pub(crate) files_extracted: u64,
    pub(crate) dirs_created: u64,
    pub(crate) total_bytes_written: u64,
    pub(crate) total_bytes_processed: u64,
    pub(crate) archive_bytes: Option<u64>,
    pub(crate) source_motw: Option<MotwTag>,
    pub(crate) progress_cb: Option<ProgressCallback>,
    pub(crate) free_space: Option<FreeSpaceGuard>,
}

impl fmt::Debug for GuardContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardContext")
            .field("canonical_root", &self.canonical_root)
            .field("verified_dirs_count", &self.verified_dirs.len())
            .field("canonicalize_restricted", &self.canonicalize_restricted)
            .field("policy", &self.policy)
            .field("entries_seen", &self.entries_seen)
            .field("files_extracted", &self.files_extracted)
            .field("dirs_created", &self.dirs_created)
            .field("total_bytes_written", &self.total_bytes_written)
            .field("total_bytes_processed", &self.total_bytes_processed)
            .field("archive_bytes", &self.archive_bytes)
            .field("source_motw", &self.source_motw)
            .field("progress_cb", &self.progress_cb.as_ref().map(|_| ".."))
            .field(
                "free_space_min_bytes",
                &self.free_space.as_ref().map(|g| g.min_free_bytes),
            )
            .finish()
    }
}

impl GuardContext {
    /// Initializes a guard rooted at `dest_root`, creating the directory if needed.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if `dest_root` cannot be created or canonicalized.
    pub fn new(dest_root: &Path, policy: ExtractionPolicy) -> Result<Self> {
        if !dest_root.is_dir() {
            fs::create_dir_all(dest_root)?;
        }
        let (canonical_root, canonicalize_restricted) = match fs::canonicalize(dest_root) {
            Ok(p) => (p, false),
            // Inside Windows AppContainer, `GetFinalPathNameByHandleW` fails with
            // `PermissionDenied` when parent directories above `dest_root` are unreadable;
            // accept an already-absolute, non-reparse-point directory provided by the broker.
            #[cfg(windows)]
            Err(err)
                if err.kind() == io::ErrorKind::PermissionDenied && dest_root.is_absolute() =>
            {
                let meta = fs::symlink_metadata(dest_root)?;
                if !meta.is_dir()
                    || meta.file_type().is_symlink()
                    || is_windows_reparse_point(&meta)
                {
                    return Err(AnvilZipError::Io(err));
                }
                (dest_root.to_path_buf(), true)
            }
            Err(err) => return Err(AnvilZipError::Io(err)),
        };
        Ok(Self {
            canonical_root,
            verified_dirs: HashSet::new(),
            canonicalize_restricted,
            policy,
            entries_seen: 0,
            files_extracted: 0,
            dirs_created: 0,
            total_bytes_written: 0,
            total_bytes_processed: 0,
            archive_bytes: None,
            source_motw: None,
            progress_cb: None,
            free_space: None,
        })
    }

    /// Initializes a guard and captures archive size and any Mark-of-the-Web tag from `source_archive`.
    ///
    /// # Errors
    ///
    /// Returns an error if `dest_root` cannot be prepared or reading `source_archive` metadata/MoTW fails.
    pub fn for_archive(
        dest_root: &Path,
        source_archive: &Path,
        policy: ExtractionPolicy,
    ) -> Result<Self> {
        let mut ctx = Self::new(dest_root, policy)?;
        ctx.archive_bytes = Some(fs::metadata(source_archive)?.len());
        if ctx.policy.propagate_motw {
            ctx.source_motw = read_motw(source_archive)?;
        }
        Ok(ctx)
    }

    #[must_use]
    pub const fn with_archive_size(mut self, archive_bytes: Option<u64>) -> Self {
        self.archive_bytes = archive_bytes;
        self
    }

    #[must_use]
    pub fn with_free_space_check<F>(mut self, min_free_bytes: u64, probe: F) -> Self
    where
        F: Fn() -> io::Result<u64> + Send + 'static,
    {
        self.free_space = (min_free_bytes > 0).then(|| FreeSpaceGuard {
            min_free_bytes,
            probe: Box::new(probe),
            checked_initial: false,
            bytes_since_check: 0,
        });
        self
    }

    #[must_use]
    pub fn with_motw(mut self, tag: Option<MotwTag>) -> Self {
        self.source_motw = tag;
        self
    }

    #[must_use]
    pub fn with_progress<F>(mut self, callback: F) -> Self
    where
        F: FnMut(ProgressSnapshot) + Send + 'static,
    {
        self.progress_cb = Some(Box::new(callback));
        self
    }

    pub(super) fn notify_progress(&mut self, in_flight_bytes: u64) {
        if let Some(cb) = self.progress_cb.as_mut() {
            cb(ProgressSnapshot {
                files_extracted: self.files_extracted,
                dirs_created: self.dirs_created,
                bytes_written: self.total_bytes_written.saturating_add(in_flight_bytes),
            });
        }
    }

    #[must_use]
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    #[must_use]
    pub fn source_motw(&self) -> Option<&MotwTag> {
        self.source_motw.as_ref()
    }

    #[must_use]
    pub const fn policy(&self) -> &ExtractionPolicy {
        &self.policy
    }

    #[must_use]
    pub const fn total_bytes_written(&self) -> u64 {
        self.total_bytes_written
    }

    #[must_use]
    pub const fn entries_seen(&self) -> u64 {
        self.entries_seen
    }

    #[must_use]
    pub const fn archive_bytes(&self) -> Option<u64> {
        self.archive_bytes
    }

    pub(super) fn check_free_space(
        &mut self,
        newly_written: u64,
        force_initial: bool,
    ) -> Result<()> {
        let Some(guard) = self.free_space.as_mut() else {
            return Ok(());
        };
        guard.bytes_since_check = guard.bytes_since_check.saturating_add(newly_written);
        let should_check = (force_initial && !guard.checked_initial)
            || guard.bytes_since_check >= DISK_SPACE_CHECK_STRIDE_BYTES;
        if !should_check {
            return Ok(());
        }
        guard.checked_initial = true;
        guard.bytes_since_check = 0;

        let available = (guard.probe)()?;
        if available < guard.min_free_bytes {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::DiskSpaceReserve,
                limit: guard.min_free_bytes,
                observed: available,
            });
        }
        Ok(())
    }

    fn validate_entry_policy(&mut self, entry: &EntryMetadata) -> Result<()> {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if let Some(max_entries) = self.policy.max_entries
            && self.entries_seen > max_entries
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryCount,
                limit: max_entries,
                observed: self.entries_seen,
            });
        }

        match &entry.kind {
            EntryKind::Symlink { target } if !self.policy.allow_symlinks => {
                return Err(AnvilZipError::SymlinkBlocked {
                    path: entry.path.as_str().to_owned(),
                    target: target.clone(),
                });
            }
            EntryKind::Hardlink { target } if !self.policy.allow_hardlinks => {
                return Err(AnvilZipError::HardlinkBlocked {
                    path: entry.path.as_str().to_owned(),
                    target: target.clone(),
                });
            }
            _ => {}
        }

        if let Some(max_entry_bytes) = self.policy.max_entry_bytes
            && entry.uncompressed_size > max_entry_bytes
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes,
                limit: max_entry_bytes,
                observed: entry.uncompressed_size,
            });
        }

        if let Some(max_total_bytes) = self.policy.max_total_bytes {
            let remaining = max_total_bytes.saturating_sub(self.total_bytes_processed);
            if entry.uncompressed_size > remaining {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::TotalBytes,
                    limit: max_total_bytes,
                    observed: self
                        .total_bytes_processed
                        .saturating_add(entry.uncompressed_size),
                });
            }
        }

        Ok(())
    }

    /// Validates an entry's kind, link policy, declared size quotas, and destination path.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::SymlinkBlocked`], [`AnvilZipError::HardlinkBlocked`],
    /// [`AnvilZipError::QuotaExceeded`], [`AnvilZipError::RootEscape`], or [`AnvilZipError::Io`].
    pub fn validate_entry(&mut self, entry: &EntryMetadata) -> Result<PathBuf> {
        self.validate_entry_policy(entry)?;
        resolve_within_root_with_hint(
            &self.canonical_root,
            &entry.path,
            &mut self.canonicalize_restricted,
        )
    }
}

impl GuardContext {
    /// Pre-creates and verifies all unique parent directories required by `paths`
    /// from shallowest to deepest, populating the verified directory cache so a
    /// subsequent parallel extraction can validate parents lock-free.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::RootEscape`] if any directory component is a symlink or
    /// reparse point, or [`AnvilZipError::Io`] on filesystem errors.
    pub fn precreate_parent_dirs<'a>(
        &mut self,
        paths: impl IntoIterator<Item = &'a SafeRelativePath>,
    ) -> Result<()> {
        let mut unique_parents: HashSet<&str> = HashSet::new();
        for path in paths {
            if let Some((parent, _)) = path.as_str().rsplit_once('/') {
                unique_parents.insert(parent);
            }
        }
        let mut sorted: Vec<&str> = unique_parents.into_iter().collect();
        sorted.sort_unstable_by(|a, b| {
            let depth_a = a.bytes().filter(|&c| c == b'/').count();
            let depth_b = b.bytes().filter(|&c| c == b'/').count();
            depth_a.cmp(&depth_b).then_with(|| a.cmp(b))
        });

        let mut current = PathBuf::new();
        for parent in sorted {
            current.clear();
            current.push(&self.canonical_root);
            for component in parent.split('/') {
                current.push(component);
                if self.verified_dirs.contains(&current) {
                    continue;
                }
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(AnvilZipError::Io(err)),
                }
                let is_dir = ensure_contained_and_no_link(
                    &current,
                    &self.canonical_root,
                    &mut self.canonicalize_restricted,
                )?;
                if is_dir {
                    self.verified_dirs.insert(current.clone());
                }
            }
        }
        Ok(())
    }

    /// Validates and creates a directory entry within the extraction root.
    ///
    /// # Errors
    ///
    /// Returns policy, root-escape, or filesystem I/O errors.
    pub fn create_directory(&mut self, entry: &EntryMetadata) -> Result<PathBuf> {
        self.validate_entry_policy(entry)?;
        let target = ensure_parent_dirs_cached(
            &self.canonical_root,
            &entry.path,
            &mut self.verified_dirs,
            &mut self.canonicalize_restricted,
        )?;
        if !self.verified_dirs.contains(&target) {
            match fs::create_dir(&target) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(AnvilZipError::Io(err)),
            }
            let is_dir = ensure_contained_and_no_link(
                &target,
                &self.canonical_root,
                &mut self.canonicalize_restricted,
            )?;
            if is_dir {
                self.verified_dirs.insert(target.clone());
            }
        }
        self.dirs_created = self.dirs_created.saturating_add(1);
        self.notify_progress(0);
        Ok(target)
    }

    fn open_guarded_writer(
        &mut self,
        dest_path: &Path,
        expected_size: u64,
    ) -> Result<(GuardedWriter, bool)> {
        match self.policy.conflict_policy {
            ConflictPolicy::Fail | ConflictPolicy::Skip => {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dest_path)
                {
                    Ok(file) => Ok((GuardedWriter::buffered_file(file, expected_size), false)),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        ensure_contained_and_no_link(
                            dest_path,
                            &self.canonical_root,
                            &mut self.canonicalize_restricted,
                        )?;
                        if self.policy.conflict_policy == ConflictPolicy::Fail {
                            Err(AnvilZipError::FileAlreadyExists {
                                path: dest_path.to_path_buf(),
                            })
                        } else {
                            Ok((GuardedWriter::Sink(io::sink()), true))
                        }
                    }
                    Err(err) => {
                        if err.kind() == io::ErrorKind::PermissionDenied {
                            ensure_contained_and_no_link(
                                dest_path,
                                &self.canonical_root,
                                &mut self.canonicalize_restricted,
                            )?;
                        }
                        Err(AnvilZipError::Io(err))
                    }
                }
            }
            ConflictPolicy::Overwrite => {
                ensure_contained_and_no_link(
                    dest_path,
                    &self.canonical_root,
                    &mut self.canonicalize_restricted,
                )?;
                let file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(dest_path)?;
                Ok((GuardedWriter::buffered_file(file, expected_size), false))
            }
        }
    }

    /// Validates `entry`, prepares parent directories without following symlinks, and
    /// returns a quota-enforced [`GuardedFile`] writer.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::FileAlreadyExists`] under [`ConflictPolicy::Fail`], or
    /// policy, quota, root-escape, or filesystem I/O errors.
    pub fn create_file(&mut self, entry: &EntryMetadata) -> Result<GuardedFile<'_>> {
        self.validate_entry_policy(entry)?;
        self.check_free_space(0, true)?;
        let dest_path = ensure_parent_dirs_cached(
            &self.canonical_root,
            &entry.path,
            &mut self.verified_dirs,
            &mut self.canonicalize_restricted,
        )?;
        let (target_writer, skipped) =
            self.open_guarded_writer(&dest_path, entry.uncompressed_size)?;

        let quota = QuotaConfig {
            max_entry_bytes: self.policy.max_entry_bytes,
            max_total_remaining: self
                .policy
                .max_total_bytes
                .map(|limit| limit.saturating_sub(self.total_bytes_processed)),
            compressed_bytes_hint: (entry.compressed_size > 0).then_some(entry.compressed_size),
            max_compression_ratio: self.policy.max_compression_ratio,
            ratio_check_min_bytes: self.policy.ratio_check_min_bytes,
            archive_bytes: self.archive_bytes,
            prior_total_bytes: self.total_bytes_processed,
            global_ratio_min_bytes: self.policy.global_ratio_min_bytes(),
        };

        Ok(GuardedFile {
            ctx: self,
            entry_path: entry.path.clone(),
            dest_path,
            modified_unix_secs: entry.modified_unix_secs,
            writer: Some(QuotaWriter::new(target_writer, quota)),
            last_reported_bytes: 0,
            skipped,
            committed: false,
        })
    }
}
