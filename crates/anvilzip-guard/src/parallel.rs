use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use anvilzip_types::{
    AnvilZipError, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use tracing::warn;

use crate::dir_budget::{SessionDirs, check_entry_count, create_verified_dir};
use crate::fs_guard::open_guarded_dest_file;
use crate::motw::{MotwTag, apply_motw_before_close};
use crate::policy::{
    DISK_SPACE_CHECK_STRIDE_BYTES, ExtractionPolicy, FreeSpaceGuard, GuardContext, GuardedWriter,
    PROGRESS_WRITE_STRIDE_BYTES, ProgressCallback, ProgressSnapshot, apply_modified_time,
};
use crate::quota::{QuotaConfig, QuotaWriter, extract_anvilzip_error};

/// Thread-safe (`Sync`) extraction guard scoped to a parallel extraction session.
///
/// Pre-verified parent directories are checked lock-free against `preverified_dirs`,
/// quota limits (`max_entries`, `max_total_bytes`, compression ratios) are enforced
/// atomically across worker threads, and all counters and newly verified directories
/// are reconciled back into the owning [`GuardContext`] when the session ends.
pub struct ParallelGuard<'a> {
    canonical_root: &'a Path,
    preverified_dirs: &'a HashSet<PathBuf>,
    session_dirs: Mutex<SessionDirs>,
    /// Lock-free mirror of `session_dirs.implicit.len()`, written only under that mutex.
    implicit_count: AtomicU64,
    canonicalize_restricted: AtomicBool,
    policy: &'a ExtractionPolicy,
    source_motw: Option<&'a MotwTag>,
    archive_bytes: Option<u64>,
    entries_seen: AtomicU64,
    files_extracted: AtomicU64,
    dirs_created: AtomicU64,
    total_bytes_written: AtomicU64,
    total_bytes_processed: AtomicU64,
    free_space: Option<Mutex<FreeSpaceGuard>>,
    free_space_checked_initial: AtomicBool,
    free_space_bytes_since_check: AtomicU64,
    progress_cb: Option<Mutex<ProgressCallback>>,
}

const _: fn() = || {
    fn assert_sync<T: Sync>() {}
    assert_sync::<ParallelGuard<'_>>();
};

impl GuardContext {
    /// Runs `f` with a thread-safe [`ParallelGuard`] borrowing this guard context.
    ///
    /// Counters, newly verified directories, free-space probe state, and progress
    /// callbacks are always reconciled back into `self` even if `f` returns `Err`.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `f`.
    pub fn with_parallel_session<T, F>(&mut self, f: F) -> Result<T>
    where
        F: FnOnce(&ParallelGuard<'_>) -> Result<T>,
    {
        let free_space_guard = self.free_space.take();
        let (fs_checked, fs_bytes) = free_space_guard
            .as_ref()
            .map_or((true, 0), |g| (g.checked_initial, g.bytes_since_check));
        let progress_cb = self.progress_cb.take();
        let implicit = std::mem::take(&mut self.implicit_dirs);

        let session = ParallelGuard {
            canonical_root: &self.canonical_root,
            preverified_dirs: &self.verified_dirs,
            implicit_count: AtomicU64::new(implicit.len() as u64),
            session_dirs: Mutex::new(SessionDirs {
                verified: HashSet::new(),
                implicit,
            }),
            canonicalize_restricted: AtomicBool::new(self.canonicalize_restricted),
            policy: &self.policy,
            source_motw: self.source_motw.as_ref(),
            archive_bytes: self.archive_bytes,
            entries_seen: AtomicU64::new(self.entries_seen),
            files_extracted: AtomicU64::new(self.files_extracted),
            dirs_created: AtomicU64::new(self.dirs_created),
            total_bytes_written: AtomicU64::new(self.total_bytes_written),
            total_bytes_processed: AtomicU64::new(self.total_bytes_processed),
            free_space: free_space_guard.map(Mutex::new),
            free_space_checked_initial: AtomicBool::new(fs_checked),
            free_space_bytes_since_check: AtomicU64::new(fs_bytes),
            progress_cb: progress_cb.map(Mutex::new),
        };

        let result = f(&session);

        self.entries_seen = session.entries_seen.load(Ordering::Relaxed);
        self.files_extracted = session.files_extracted.load(Ordering::Relaxed);
        self.dirs_created = session.dirs_created.load(Ordering::Relaxed);
        self.total_bytes_written = session.total_bytes_written.load(Ordering::Relaxed);
        self.total_bytes_processed = session.total_bytes_processed.load(Ordering::Relaxed);
        self.canonicalize_restricted = session.canonicalize_restricted.load(Ordering::Relaxed);

        if let Some(m) = session.free_space {
            let mut fs_guard = into_inner_or_recover(m, "free_space");
            fs_guard.checked_initial = session.free_space_checked_initial.load(Ordering::Relaxed);
            fs_guard.bytes_since_check =
                session.free_space_bytes_since_check.load(Ordering::Relaxed);
            self.free_space = Some(fs_guard);
        }
        if let Some(m) = session.progress_cb {
            self.progress_cb = Some(into_inner_or_recover(m, "progress_cb"));
        }
        let dirs = into_inner_or_recover(session.session_dirs, "session_dirs");
        self.implicit_dirs = dirs.implicit;
        self.verified_dirs.extend(dirs.verified);

        result
    }
}

impl ParallelGuard<'_> {
    #[must_use]
    pub const fn policy(&self) -> &ExtractionPolicy {
        self.policy
    }

    #[must_use]
    pub const fn archive_bytes(&self) -> Option<u64> {
        self.archive_bytes
    }

    #[must_use]
    pub fn total_bytes_processed(&self) -> u64 {
        self.total_bytes_processed.load(Ordering::Acquire)
    }

    /// Validates entry policy, link restrictions, and declared entry-size quotas.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::SymlinkBlocked`], [`AnvilZipError::HardlinkBlocked`],
    /// or [`AnvilZipError::QuotaExceeded`].
    pub fn validate_entry(&self, entry: &EntryMetadata) -> Result<()> {
        self.validate_entry_common(entry, None)
    }

    /// Validates and creates a directory entry within the extraction root without
    /// following symlinks or reparse points, caching newly verified segments.
    ///
    /// # Errors
    ///
    /// Returns policy, root-escape, or filesystem I/O errors.
    pub fn create_directory(&self, entry: &EntryMetadata) -> Result<()> {
        let target = entry.path.join_onto(self.canonical_root);
        {
            // Held for the whole operation so a writer thread cannot charge this
            // directory between the credit and its creation.
            let mut dirs = lock_or_recover(&self.session_dirs, "session_dirs");
            if dirs.implicit.remove(&target) {
                self.implicit_count
                    .store(dirs.implicit.len() as u64, Ordering::SeqCst);
            }
            self.validate_entry_common(entry, None)?;
            if !matches!(entry.kind, EntryKind::Directory) {
                return Err(AnvilZipError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expected directory entry for `{}`", entry.path),
                )));
            }
            if !self.preverified_dirs.contains(&target) && !dirs.verified.contains(&target) {
                let parents = entry.path.components().count().saturating_sub(1);
                self.create_session_dirs(&mut dirs, entry.path.components(), parents)?;
            }
        }

        self.dirs_created.fetch_add(1, Ordering::Relaxed);
        self.notify_progress(0);
        Ok(())
    }

    /// Validates quotas, checks parent safety, writes `data` directly to disk without
    /// an intermediate `BufWriter`, restores modification time on the open handle, and
    /// applies single-pass Mark-of-the-Web before closing the file handle.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::FileAlreadyExists`], quota, link-policy, root-escape,
    /// MoTW, or filesystem I/O errors.
    pub fn write_ready_file(&self, entry: &EntryMetadata, data: &[u8]) -> Result<u64> {
        let actual_len = data.len() as u64;
        self.validate_entry_common(entry, Some(actual_len))?;
        self.check_per_entry_ratio(entry, actual_len)?;
        self.reserve_processed_bytes(actual_len)?;
        self.check_free_space(actual_len, true)?;

        let dest_path = self.ensure_parent_ready(&entry.path)?;
        let Some(mut file) = self.open_raw_file(&dest_path)? else {
            return Ok(0);
        };

        if let Err(err) = file.write_all(data) {
            drop(file);
            remove_uncommitted(&dest_path);
            return Err(AnvilZipError::Io(err));
        }

        apply_modified_time(&file, entry.modified_unix_secs);

        if self.policy.propagate_motw
            && let Some(motw) = self.source_motw
        {
            if let Err(err) = apply_motw_before_close(&dest_path, motw, &entry.path, || drop(file))
            {
                remove_uncommitted(&dest_path);
                return Err(err);
            }
        } else {
            drop(file);
        }

        self.total_bytes_written
            .fetch_add(actual_len, Ordering::Relaxed);
        self.files_extracted.fetch_add(1, Ordering::Relaxed);
        self.notify_progress(0);
        Ok(actual_len)
    }

    /// Opens a streaming, quota-enforced [`ParallelGuardedFile`] for large entries.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::FileAlreadyExists`], quota, link-policy, root-escape,
    /// or filesystem I/O errors.
    pub fn create_file(&self, entry: &EntryMetadata) -> Result<ParallelGuardedFile<'_>> {
        self.validate_entry_common(entry, None)?;
        self.check_declared_total_bytes(entry.uncompressed_size)?;
        self.check_free_space(0, true)?;

        let dest_path = self.ensure_parent_ready(&entry.path)?;
        let (target_writer, skipped) = match self.open_raw_file(&dest_path)? {
            Some(file) => (
                GuardedWriter::buffered_file(file, entry.uncompressed_size),
                false,
            ),
            None => (GuardedWriter::Sink(io::sink()), true),
        };

        let prior = self.total_bytes_processed.load(Ordering::Acquire);
        let quota = QuotaConfig {
            max_entry_bytes: self.policy.max_entry_bytes,
            max_total_remaining: self
                .policy
                .max_total_bytes
                .map(|limit| limit.saturating_sub(prior)),
            compressed_bytes_hint: (entry.compressed_size > 0).then_some(entry.compressed_size),
            max_compression_ratio: self.policy.max_compression_ratio,
            ratio_check_min_bytes: self.policy.ratio_check_min_bytes,
            archive_bytes: self.archive_bytes,
            prior_total_bytes: prior,
            global_ratio_min_bytes: self.policy.global_ratio_min_bytes(),
        };

        Ok(ParallelGuardedFile {
            guard: self,
            entry_path: entry.path.clone(),
            dest_path,
            modified_unix_secs: entry.modified_unix_secs,
            writer: Some(QuotaWriter::new(target_writer, quota)),
            last_reported_bytes: 0,
            skipped,
            committed: false,
        })
    }

    fn validate_entry_common(&self, entry: &EntryMetadata, actual_len: Option<u64>) -> Result<()> {
        // SeqCst pairs with `create_session_dirs`: of two racing updates to the shared
        // budget, at least one observes both.
        let seen = self.entries_seen.fetch_add(1, Ordering::SeqCst) + 1;
        let implicit = self.implicit_count.load(Ordering::SeqCst);
        check_entry_count(self.policy.max_entries, seen, implicit)?;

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

        if let Some(max_entry_bytes) = self.policy.max_entry_bytes {
            let observed = actual_len.map_or(entry.uncompressed_size, |len| {
                len.max(entry.uncompressed_size)
            });
            if observed > max_entry_bytes {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::EntryBytes,
                    limit: max_entry_bytes,
                    observed,
                });
            }
        }
        Ok(())
    }

    fn check_per_entry_ratio(&self, entry: &EntryMetadata, actual_len: u64) -> Result<()> {
        if let Some(max_ratio) = self.policy.max_compression_ratio
            && entry.compressed_size > 0
            && actual_len >= self.policy.ratio_check_min_bytes
        {
            let ratio = actual_len / entry.compressed_size.max(1);
            if ratio > max_ratio {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::CompressionRatio,
                    limit: max_ratio,
                    observed: ratio,
                });
            }
        }
        Ok(())
    }

    fn check_declared_total_bytes(&self, declared: u64) -> Result<()> {
        if let Some(limit) = self.policy.max_total_bytes {
            let cur = self.total_bytes_processed.load(Ordering::Acquire);
            let remaining = limit.saturating_sub(cur);
            if declared > remaining {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::TotalBytes,
                    limit,
                    observed: cur.saturating_add(declared),
                });
            }
        }
        Ok(())
    }

    fn reserve_processed_bytes(&self, add: u64) -> Result<u64> {
        let mut cur = self.total_bytes_processed.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(add);
            if let Some(limit) = self.policy.max_total_bytes
                && next > limit
            {
                return Err(AnvilZipError::QuotaExceeded {
                    kind: QuotaKind::TotalBytes,
                    limit,
                    observed: next,
                });
            }
            if let Some(max_ratio) = self.policy.max_compression_ratio
                && let Some(archive_bytes) = self.archive_bytes
                && next >= self.policy.global_ratio_min_bytes()
            {
                let ratio = next / archive_bytes.max(1);
                if ratio > max_ratio {
                    return Err(AnvilZipError::QuotaExceeded {
                        kind: QuotaKind::CompressionRatio,
                        limit: max_ratio,
                        observed: ratio,
                    });
                }
            }
            match self.total_bytes_processed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => cur = observed,
            }
        }
    }

    fn release_processed_bytes(&self, sub: u64) {
        if sub > 0 {
            self.total_bytes_processed.fetch_sub(sub, Ordering::AcqRel);
        }
    }

    fn check_free_space(&self, newly_written: u64, force_initial: bool) -> Result<()> {
        let Some(guard_mutex) = &self.free_space else {
            return Ok(());
        };
        let accum = self
            .free_space_bytes_since_check
            .fetch_add(newly_written, Ordering::Relaxed)
            .saturating_add(newly_written);
        let needs_initial =
            force_initial && !self.free_space_checked_initial.load(Ordering::Acquire);
        if !needs_initial && accum < DISK_SPACE_CHECK_STRIDE_BYTES {
            return Ok(());
        }

        let mut guard = lock_or_recover(guard_mutex, "free_space");
        let still_initial =
            force_initial && !self.free_space_checked_initial.load(Ordering::Acquire);
        let cur_accum = self.free_space_bytes_since_check.load(Ordering::Relaxed);
        if !still_initial && cur_accum < DISK_SPACE_CHECK_STRIDE_BYTES {
            return Ok(());
        }
        guard.checked_initial = true;
        guard.bytes_since_check = 0;
        self.free_space_checked_initial
            .store(true, Ordering::Release);
        self.free_space_bytes_since_check
            .store(0, Ordering::Relaxed);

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

    fn ensure_parent_ready(&self, rel: &SafeRelativePath) -> Result<PathBuf> {
        let dest_path = rel.join_onto(self.canonical_root);
        let Some(parent) = dest_path.parent() else {
            return Ok(dest_path);
        };
        if parent == self.canonical_root || self.preverified_dirs.contains(parent) {
            return Ok(dest_path);
        }

        let mut dirs = lock_or_recover(&self.session_dirs, "session_dirs");
        if dirs.verified.contains(parent) {
            return Ok(dest_path);
        }

        let components: Vec<&str> = rel.components().collect();
        if let Some((_, parents)) = components.split_last() {
            self.create_session_dirs(&mut dirs, parents.iter().copied(), parents.len())?;
        }
        Ok(dest_path)
    }

    /// Walks `components` below the root; newly created ones among the first `charged`
    /// count against the entry quota.
    fn create_session_dirs<'c>(
        &self,
        dirs: &mut SessionDirs,
        components: impl Iterator<Item = &'c str>,
        charged: usize,
    ) -> Result<()> {
        let mut restricted = self.canonicalize_restricted.load(Ordering::Relaxed);
        let mut current = self.canonical_root.to_path_buf();
        for (index, component) in components.enumerate() {
            current.push(component);
            if self.preverified_dirs.contains(&current) || dirs.verified.contains(&current) {
                continue;
            }
            let state = create_verified_dir(&current, self.canonical_root, &mut restricted)?;
            if state.is_dir {
                dirs.verified.insert(current.clone());
            }
            if state.created && index < charged {
                dirs.implicit.insert(current.clone());
                let implicit = dirs.implicit.len() as u64;
                self.implicit_count.store(implicit, Ordering::SeqCst);
                let seen = self.entries_seen.load(Ordering::SeqCst);
                check_entry_count(self.policy.max_entries, seen, implicit)?;
            }
        }
        if restricted {
            self.canonicalize_restricted.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    fn open_raw_file(&self, dest_path: &Path) -> Result<Option<fs::File>> {
        let mut restricted = self.canonicalize_restricted.load(Ordering::Relaxed);
        let res = open_guarded_dest_file(
            dest_path,
            self.canonical_root,
            self.policy.conflict_policy,
            &mut restricted,
        );
        if restricted {
            self.canonicalize_restricted.store(true, Ordering::Relaxed);
        }
        res
    }

    fn notify_progress(&self, in_flight_bytes: u64) {
        if let Some(cb_mutex) = &self.progress_cb {
            let mut cb = lock_or_recover(cb_mutex, "progress_cb");
            cb(ProgressSnapshot {
                files_extracted: self.files_extracted.load(Ordering::Relaxed),
                dirs_created: self.dirs_created.load(Ordering::Relaxed),
                bytes_written: self
                    .total_bytes_written
                    .load(Ordering::Relaxed)
                    .saturating_add(in_flight_bytes),
            });
        }
    }
}

/// Streaming quota-checked output handle created by [`ParallelGuard::create_file`].
///
/// Removes the partial file on drop unless [`ParallelGuardedFile::finish`] completes
/// successfully or the entry was skipped.
pub struct ParallelGuardedFile<'a> {
    guard: &'a ParallelGuard<'a>,
    entry_path: SafeRelativePath,
    dest_path: PathBuf,
    modified_unix_secs: Option<i64>,
    writer: Option<QuotaWriter<GuardedWriter>>,
    last_reported_bytes: u64,
    skipped: bool,
    committed: bool,
}

impl ParallelGuardedFile<'_> {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dest_path
    }

    /// Attempts to populate this file directly via an OS-level extent clone callback
    /// when no bytes have been written yet and the entry is not skipped.
    ///
    /// Enforces per-entry, global total, compression-ratio, and free-space quotas before
    /// invoking `clone_fn`. Rolls back reserved global quotas when `clone_fn` returns
    /// `false` so callers can fall back to streaming writes without double-counting.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::QuotaExceeded`] or filesystem I/O errors if quota or
    /// free-space checks fail.
    pub fn try_clone_from<F>(&mut self, expected_len: u64, clone_fn: F) -> Result<bool>
    where
        F: FnOnce(&fs::File) -> bool,
    {
        if self.skipped || self.committed || expected_len == 0 {
            return Ok(false);
        }
        let Some(writer) = self.writer.as_mut() else {
            return Ok(false);
        };
        if writer.bytes_written() != 0 {
            return Ok(false);
        }
        if let Some(limit) = self.guard.policy.max_entry_bytes
            && expected_len > limit
        {
            return Err(AnvilZipError::QuotaExceeded {
                kind: QuotaKind::EntryBytes,
                limit,
                observed: expected_len,
            });
        }
        writer.check_projected_bytes(expected_len)?;
        self.guard.reserve_processed_bytes(expected_len)?;
        if let Err(err) = self.guard.check_free_space(expected_len, false) {
            self.guard.release_processed_bytes(expected_len);
            return Err(err);
        }

        let Some(file) = writer.inner_ref().raw_file_if_unbuffered() else {
            self.guard.release_processed_bytes(expected_len);
            return Ok(false);
        };

        if !clone_fn(file) {
            self.guard.release_processed_bytes(expected_len);
            return Ok(false);
        }

        if let Err(err) = writer.record_direct_bytes(expected_len) {
            self.guard.release_processed_bytes(expected_len);
            return Err(err);
        }
        self.last_reported_bytes = expected_len;
        self.guard.notify_progress(expected_len);
        Ok(true)
    }

    /// Flushes the file, restores its modification timestamp on the open handle,
    /// applies single-pass MoTW before closing the handle, and commits extracted
    /// byte and file counters to the owning [`ParallelGuard`].
    ///
    /// # Errors
    ///
    /// Returns quota, MoTW, or filesystem I/O errors.
    pub fn finish(mut self) -> Result<u64> {
        let (written, raw_writer) = match self.writer.take() {
            Some(mut w) => {
                w.flush().map_err(extract_anvilzip_error)?;
                let written = w.bytes_written();
                (written, Some(w.into_inner()))
            }
            None => (0, None),
        };

        if self.skipped {
            drop(raw_writer);
            self.committed = true;
            return Ok(0);
        }

        if let Some(ref rw) = raw_writer {
            rw.apply_mtime(self.modified_unix_secs);
        }

        if self.guard.policy.propagate_motw
            && let Some(motw) = self.guard.source_motw
        {
            apply_motw_before_close(&self.dest_path, motw, &self.entry_path, || {
                drop(raw_writer);
            })?;
        } else {
            drop(raw_writer);
        }

        self.guard
            .total_bytes_written
            .fetch_add(written, Ordering::Relaxed);
        self.guard.files_extracted.fetch_add(1, Ordering::Relaxed);
        self.committed = true;
        self.guard.notify_progress(0);
        Ok(written)
    }
}

impl Write for ParallelGuardedFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len() as u64;
        if len > 0 {
            self.guard
                .reserve_processed_bytes(len)
                .map_err(io::Error::other)?;
        }

        let res = match self.writer.as_mut() {
            Some(writer) => writer.write(buf),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "parallel guarded file already finalized",
            )),
        };

        let written = match res {
            Ok(n) => {
                if (n as u64) < len {
                    self.guard.release_processed_bytes(len - n as u64);
                }
                n
            }
            Err(err) => {
                self.guard.release_processed_bytes(len);
                return Err(err);
            }
        };

        if !self.skipped {
            self.guard
                .check_free_space(written as u64, false)
                .map_err(io::Error::other)?;
            if let Some(writer) = self.writer.as_ref() {
                let current = writer.bytes_written();
                if current.saturating_sub(self.last_reported_bytes) >= PROGRESS_WRITE_STRIDE_BYTES {
                    self.last_reported_bytes = current;
                    self.guard.notify_progress(current);
                }
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.writer.as_mut() {
            Some(writer) => writer.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for ParallelGuardedFile<'_> {
    fn drop(&mut self) {
        if !self.committed && !self.skipped {
            drop(self.writer.take());
            remove_uncommitted(&self.dest_path);
        }
    }
}

fn remove_uncommitted(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!(
            path = %path.display(),
            error = %err,
            "failed to remove uncommitted parallel guarded file"
        );
    }
}

fn lock_or_recover<'a, T>(mutex: &'a Mutex<T>, label: &str) -> MutexGuard<'a, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            warn!(mutex = label, "parallel guard mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}

fn into_inner_or_recover<T>(mutex: Mutex<T>, label: &str) -> T {
    match mutex.into_inner() {
        Ok(inner) => inner,
        Err(poisoned) => {
            warn!(mutex = label, "parallel guard mutex poisoned; recovering");
            poisoned.into_inner()
        }
    }
}
