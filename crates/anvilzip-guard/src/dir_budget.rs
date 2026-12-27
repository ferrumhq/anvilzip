//! Shared `max_entries` budget for archive entries and the parent directories they imply.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_types::{AnvilZipError, QuotaKind, Result, SafeRelativePath};

use crate::fs_guard::{ensure_contained_and_no_link, ensure_parent_dirs_cached};
use crate::policy::GuardContext;

pub(crate) struct DirState {
    pub(crate) created: bool,
    pub(crate) is_dir: bool,
}

#[derive(Default)]
pub(crate) struct SessionDirs {
    pub(crate) verified: HashSet<PathBuf>,
    /// Charged to the quota and not yet claimed by an explicit directory entry.
    pub(crate) implicit: HashSet<PathBuf>,
}

pub(crate) fn check_entry_count(
    max_entries: Option<u64>,
    entries_seen: u64,
    implicit_dirs: u64,
) -> Result<()> {
    let observed = entries_seen.saturating_add(implicit_dirs);
    match max_entries {
        Some(limit) if observed > limit => Err(AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryCount,
            limit,
            observed,
        }),
        _ => Ok(()),
    }
}

fn charge_implicit_dir(
    implicit: &mut HashSet<PathBuf>,
    dir: &Path,
    max_entries: Option<u64>,
    entries_seen: u64,
) -> Result<()> {
    implicit.insert(dir.to_path_buf());
    check_entry_count(max_entries, entries_seen, implicit.len() as u64)
}

/// Creates `dir` unless it already exists, then verifies it is not a link and stays
/// inside `canonical_root`.
pub(crate) fn create_verified_dir(
    dir: &Path,
    canonical_root: &Path,
    restricted: &mut bool,
) -> Result<DirState> {
    let created = match fs::create_dir(dir) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
        Err(err) => return Err(AnvilZipError::Io(err)),
    };
    let is_dir = ensure_contained_and_no_link(dir, canonical_root, restricted)?;
    Ok(DirState { created, is_dir })
}

impl GuardContext {
    pub(crate) fn charge_dir(&mut self, dir: &Path) -> Result<()> {
        charge_implicit_dir(
            &mut self.implicit_dirs,
            dir,
            self.policy.max_entries,
            self.entries_seen,
        )
    }

    /// Creates the missing parents of `rel`, charging each new one to the entry quota.
    pub(crate) fn ensure_parents(&mut self, rel: &SafeRelativePath) -> Result<PathBuf> {
        let implicit = &mut self.implicit_dirs;
        let (max_entries, entries_seen) = (self.policy.max_entries, self.entries_seen);
        ensure_parent_dirs_cached(
            &self.canonical_root,
            rel,
            &mut self.verified_dirs,
            &mut self.canonicalize_restricted,
            &mut |dir| charge_implicit_dir(implicit, dir, max_entries, entries_seen),
        )
    }
}
