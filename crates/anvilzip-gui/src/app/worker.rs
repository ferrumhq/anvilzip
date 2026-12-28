use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::SystemTime;

use anvilzip_sandbox::{ArchiveListing, Broker, CancelHandle};
use anvilzip_types::{AnvilZipError, ArchiveFormat};
use egui::Context;
use tracing::warn;
use zeroize::Zeroizing;

use super::{AnvilZipApp, OpenArchive};
use crate::dialogs::PasswordDialogState;
use crate::fs_model::{ArchiveTree, Location};
use crate::jobs::JobSpec;

const ARCHIVE_LIST_CACHE_CAPACITY: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ArchiveCacheKey {
    canonical_path: PathBuf,
    file_size: u64,
    modified_time: SystemTime,
}

impl ArchiveCacheKey {
    pub(super) fn from_path(path: &Path) -> Option<Self> {
        let canonical_path = fs::canonicalize(path).ok()?;
        let meta = fs::metadata(&canonical_path).ok()?;
        let modified_time = meta.modified().ok()?;
        Some(Self {
            canonical_path,
            file_size: meta.len(),
            modified_time,
        })
    }
}

pub(super) struct ArchiveListCache {
    capacity: usize,
    entries: VecDeque<(ArchiveCacheKey, ArchiveFormat, Arc<ArchiveTree>)>,
}

impl Default for ArchiveListCache {
    fn default() -> Self {
        Self::new(ARCHIVE_LIST_CACHE_CAPACITY)
    }
}

impl ArchiveListCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: VecDeque::with_capacity(capacity),
        }
    }

    pub(super) fn get(
        &mut self,
        key: &ArchiveCacheKey,
    ) -> Option<(ArchiveFormat, Arc<ArchiveTree>)> {
        let idx = self.entries.iter().position(|(k, _, _)| k == key)?;
        let (k, format, tree) = self.entries.remove(idx)?;
        let hit = (format, Arc::clone(&tree));
        self.entries.push_back((k, format, tree));
        Some(hit)
    }

    /// Caches an unencrypted archive tree. Trees with encrypted entries are never retained.
    pub(super) fn insert(
        &mut self,
        key: ArchiveCacheKey,
        format: ArchiveFormat,
        tree: Arc<ArchiveTree>,
    ) {
        if self.capacity == 0 || tree.stats().encrypted_entries > 0 {
            return;
        }
        self.entries
            .retain(|(existing, _, _)| existing.canonical_path != key.canonical_path);
        while self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((key, format, tree));
    }

    pub(super) fn invalidate_path(&mut self, path: &Path) {
        let canonical = fs::canonicalize(path).ok();
        self.entries.retain(|(k, _, _)| {
            k.canonical_path != path && canonical.as_deref() != Some(k.canonical_path.as_path())
        });
    }

    pub(super) fn invalidate_dir(&mut self, dir: &Path) {
        let canonical = fs::canonicalize(dir).ok();
        self.entries.retain(|(k, _, _)| {
            !k.canonical_path.starts_with(dir)
                && !canonical
                    .as_deref()
                    .is_some_and(|c| k.canonical_path.starts_with(c))
        });
    }
}

pub(super) struct PendingList {
    pub archive_path: PathBuf,
    pub format_hint: Option<ArchiveFormat>,
    pub inner_dir: Vec<String>,
    pub password_used: Option<Zeroizing<String>>,
    pub cache_key: Option<ArchiveCacheKey>,
    pub record_history: bool,
    pub fallback_select_on_unsupported: bool,
    pub cancel: CancelHandle,
    pub rx: Receiver<anvilzip_types::Result<ArchiveListing>>,
}

pub(super) enum PendingPasswordTarget {
    List {
        archive_path: PathBuf,
        format: Option<ArchiveFormat>,
        inner_dir: Vec<String>,
        record_history: bool,
    },
    Job(JobSpec),
}

impl AnvilZipApp {
    pub(super) fn cancel_pending_list(&mut self) {
        if let Some(pending) = self.pending_list.take() {
            pending.cancel.cancel();
        }
    }

    pub(super) fn start_archive_list(
        &mut self,
        archive_path: PathBuf,
        format_hint: impl Into<Option<ArchiveFormat>>,
        inner_dir: Vec<String>,
        password: Option<Zeroizing<String>>,
        record_history: bool,
        ctx: &Context,
    ) {
        self.start_archive_list_with_fallback(
            archive_path,
            format_hint,
            inner_dir,
            password,
            record_history,
            false,
            ctx,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_archive_list_with_fallback(
        &mut self,
        archive_path: PathBuf,
        format_hint: impl Into<Option<ArchiveFormat>>,
        inner_dir: Vec<String>,
        password: Option<Zeroizing<String>>,
        record_history: bool,
        fallback_select_on_unsupported: bool,
        ctx: &Context,
    ) {
        let format_hint = format_hint.into();
        self.cancel_pending_list();
        self.cancel_folder_size_jobs();
        self.banner_error = None;

        let cache_key = password
            .is_none()
            .then(|| ArchiveCacheKey::from_path(&archive_path))
            .flatten();
        if let Some(key) = cache_key.as_ref()
            && let Some((resolved_format, tree)) = self.archive_list_cache.get(key)
        {
            self.activate_open_archive(
                archive_path,
                resolved_format,
                inner_dir,
                tree,
                None,
                record_history,
            );
            return;
        }

        let cancel = CancelHandle::new();
        let worker_cancel = cancel.clone();
        let worker_path = archive_path.clone();
        let worker_pwd = password.clone();
        let repaint_ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            let result = Broker::default().list_listing_with_cancel(
                &worker_path,
                format_hint,
                worker_pwd,
                Some(&worker_cancel),
            );
            if tx.send(result).is_err() {
                warn!("dropped archive listing result because GUI receiver closed");
            }
            repaint_ctx.request_repaint();
        });

        self.pending_list = Some(PendingList {
            archive_path,
            format_hint,
            inner_dir,
            password_used: password,
            cache_key,
            record_history,
            fallback_select_on_unsupported,
            cancel,
            rx,
        });
    }

    pub(super) fn poll_pending_list(&mut self) {
        let Some(pending) = &self.pending_list else {
            return;
        };
        let outcome = match pending.rx.try_recv() {
            Ok(res) => res,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err(AnvilZipError::Io(io::Error::other(
                "sandbox worker channel disconnected unexpectedly",
            ))),
        };
        let Some(finished) = self.pending_list.take() else {
            return;
        };

        match outcome {
            Ok(listing) => {
                let resolved_format = listing.format;
                let tree = Arc::new(
                    ArchiveTree::from_entries(&listing.entries)
                        .with_comment(listing.comment.as_deref()),
                );
                if finished.password_used.is_none()
                    && tree.stats().encrypted_entries == 0
                    && let Some(cache_key) = finished.cache_key
                {
                    self.archive_list_cache
                        .insert(cache_key, resolved_format, Arc::clone(&tree));
                }
                self.activate_open_archive(
                    finished.archive_path,
                    resolved_format,
                    finished.inner_dir,
                    tree,
                    finished.password_used,
                    finished.record_history,
                );
            }
            Err(AnvilZipError::PasswordRequired) => {
                self.open_password_prompt(finished, false);
            }
            Err(AnvilZipError::InvalidPassword) => {
                self.open_password_prompt(finished, true);
            }
            Err(AnvilZipError::Io(err)) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(AnvilZipError::UnsupportedFormat(_)) if finished.fallback_select_on_unsupported => {
            }
            Err(err) => {
                self.banner_error = Some(format!(
                    "Failed to open `{}`: {err}",
                    finished.archive_path.display()
                ));
            }
        }
    }

    fn activate_open_archive(
        &mut self,
        archive_path: PathBuf,
        format: ArchiveFormat,
        inner_dir: Vec<String>,
        tree: Arc<ArchiveTree>,
        password: Option<Zeroizing<String>>,
        record_history: bool,
    ) {
        let next_loc = Location::Archive {
            archive_path: archive_path.clone(),
            format,
            inner_dir,
        };
        self.open_archive = Some(OpenArchive {
            archive_path,
            format,
            tree,
            password,
        });
        if record_history && self.location != next_loc {
            self.push_history(next_loc.clone());
        }
        self.location = next_loc;
        self.path_input = self.location.display_path();
        self.editing_path = false;
        self.path_error = None;
        self.search_query.clear();
        self.banner_error = None;
        self.cancel_folder_size_jobs();
        self.table_marquee.reset();
        self.rebuild_visible_rows();
        self.clear_selection();
    }

    fn open_password_prompt(&mut self, finished: PendingList, invalid_attempt: bool) {
        let name = finished.archive_path.file_name().map_or_else(
            || finished.archive_path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        self.pending_password = Some(PendingPasswordTarget::List {
            archive_path: finished.archive_path,
            format: finished.format_hint,
            inner_dir: finished.inner_dir,
            record_history: finished.record_history,
        });
        self.password_dialog = Some(PasswordDialogState::new(name, invalid_attempt));
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use anvilzip_types::{
        ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata, SafeRelativePath,
    };
    use tempfile::TempDir;

    use super::{ArchiveCacheKey, ArchiveListCache};
    use crate::fs_model::ArchiveTree;

    fn sample_tree(name: &str, encrypted: bool) -> Arc<ArchiveTree> {
        let entry = EntryMetadata {
            path: SafeRelativePath::parse(name).expect("valid relative path"),
            kind: EntryKind::File,
            uncompressed_size: 42,
            compressed_size: 20,
            method: CompressionMethod::Deflate,
            modified_unix_secs: None,
            unix_mode: None,
            encrypted,
        };
        Arc::new(ArchiveTree::from_entries(&[entry]))
    }

    fn synthetic_key(name: &str, size: u64, secs: u64) -> ArchiveCacheKey {
        ArchiveCacheKey {
            canonical_path: std::path::PathBuf::from(name),
            file_size: size,
            modified_time: UNIX_EPOCH + Duration::from_secs(secs),
        }
    }

    #[test]
    fn cache_hit_and_miss_on_metadata_change() {
        let dir = TempDir::new().expect("temp dir");
        let file = dir.path().join("sample.exe");
        fs::write(&file, b"initial").expect("write initial");

        let key1 = ArchiveCacheKey::from_path(&file).expect("key1");
        let tree = sample_tree(".text", false);
        let mut cache = ArchiveListCache::default();
        cache.insert(key1.clone(), ArchiveFormat::Pe, Arc::clone(&tree));

        let (fmt, hit) = cache.get(&key1).expect("expected cache hit");
        assert_eq!(fmt, ArchiveFormat::Pe);
        assert!(Arc::ptr_eq(&hit, &tree));

        fs::write(&file, b"modified payload").expect("rewrite file");
        let key2 = ArchiveCacheKey::from_path(&file).expect("key2");
        assert_ne!(key1, key2);
        assert!(cache.get(&key2).is_none());
    }

    #[test]
    fn cache_skips_encrypted_archives() {
        let mut cache = ArchiveListCache::default();
        let key = synthetic_key("secret.zip", 100, 1);
        let encrypted_tree = sample_tree("secret.txt", true);
        cache.insert(key.clone(), ArchiveFormat::Zip, encrypted_tree);
        assert!(cache.get(&key).is_none());
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn cache_evicts_least_recently_used() {
        let mut cache = ArchiveListCache::new(2);
        let k1 = synthetic_key("a.zip", 10, 1);
        let k2 = synthetic_key("b.zip", 20, 2);
        let k3 = synthetic_key("c.zip", 30, 3);

        let t1 = sample_tree("a.txt", false);
        let t2 = sample_tree("b.txt", false);
        let t3 = sample_tree("c.txt", false);

        cache.insert(k1.clone(), ArchiveFormat::Zip, Arc::clone(&t1));
        cache.insert(k2.clone(), ArchiveFormat::SevenZ, Arc::clone(&t2));
        // Touch k1 so k2 becomes the least recently used entry.
        assert!(cache.get(&k1).is_some());

        cache.insert(k3.clone(), ArchiveFormat::TarZst, Arc::clone(&t3));
        assert!(cache.get(&k2).is_none(), "LRU entry k2 should be evicted");
        assert!(cache.get(&k1).is_some(), "MRU entry k1 should stay cached");
        assert!(cache.get(&k3).is_some(), "new entry k3 should stay cached");
    }

    #[test]
    fn cache_invalidation_by_path_and_dir() {
        let dir = TempDir::new().expect("temp dir");
        let sub_a = dir.path().join("a");
        let sub_b = dir.path().join("b");
        fs::create_dir_all(&sub_a).expect("mkdir a");
        fs::create_dir_all(&sub_b).expect("mkdir b");

        let f1 = sub_a.join("one.zip");
        let f2 = sub_a.join("two.zip");
        let f3 = sub_b.join("three.zip");
        fs::write(&f1, b"1").expect("write f1");
        fs::write(&f2, b"22").expect("write f2");
        fs::write(&f3, b"333").expect("write f3");

        let k1 = ArchiveCacheKey::from_path(&f1).expect("k1");
        let k2 = ArchiveCacheKey::from_path(&f2).expect("k2");
        let k3 = ArchiveCacheKey::from_path(&f3).expect("k3");

        let mut cache = ArchiveListCache::default();
        cache.insert(k1.clone(), ArchiveFormat::Zip, sample_tree("1.txt", false));
        cache.insert(k2.clone(), ArchiveFormat::Zip, sample_tree("2.txt", false));
        cache.insert(k3.clone(), ArchiveFormat::Zip, sample_tree("3.txt", false));

        cache.invalidate_path(&f1);
        assert!(cache.get(&k1).is_none());
        assert!(cache.get(&k2).is_some());
        assert!(cache.get(&k3).is_some());

        cache.invalidate_dir(&sub_a);
        assert!(cache.get(&k2).is_none());
        assert!(cache.get(&k3).is_some());
    }
}
