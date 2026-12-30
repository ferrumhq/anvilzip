use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use anvilzip_sandbox::qos::enter_eco_background_qos;
use anvilzip_sandbox::size_scan::{SizeScan, resolve_scan_root};
use egui::Context;
use tracing::warn;

const REPAINT_COALESCE_MS: u64 = 180;
const FOLDER_SIZE_CACHE_CAPACITY: usize = 2048;
const MIN_FOLDER_SIZE_WORKERS: usize = 2;
const MAX_LINUX_FOLDER_SIZE_WORKERS: usize = 4;
const MAX_AUTO_SCAN_WORKERS: usize = 1;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FolderSizeStats {
    pub bytes: u64,
    pub files: u64,
    pub dirs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderSizePoll {
    Pending,
    Ready(FolderSizeStats),
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedFolderSize {
    stats: FolderSizeStats,
    modified_unix_secs: Option<i64>,
    tick: u64,
}

#[derive(Debug, Default)]
pub struct FolderSizeCache {
    entries: HashMap<PathBuf, CachedFolderSize>,
    tick: u64,
}

impl FolderSizeCache {
    #[must_use]
    pub fn get_fresh(
        &mut self,
        path: &Path,
        modified_unix_secs: Option<i64>,
    ) -> Option<FolderSizeStats> {
        let entry = self.entries.get_mut(path)?;
        if entry.modified_unix_secs != modified_unix_secs {
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        entry.tick = self.tick;
        Some(entry.stats)
    }

    pub fn insert(
        &mut self,
        path: PathBuf,
        stats: FolderSizeStats,
        modified_unix_secs: Option<i64>,
    ) {
        self.tick = self.tick.wrapping_add(1);
        if !self.entries.contains_key(&path) && self.entries.len() >= FOLDER_SIZE_CACHE_CAPACITY {
            self.evict_lru();
        }
        self.entries.insert(
            path,
            CachedFolderSize {
                stats,
                modified_unix_secs,
                tick: self.tick,
            },
        );
    }

    pub fn invalidate_path(&mut self, path: &Path) {
        let parent = path.parent();
        self.entries
            .retain(|k, _| !k.starts_with(path) && parent.is_none_or(|p| k.as_path() != p));
    }

    pub fn invalidate_dir(&mut self, dir: &Path) {
        self.entries.retain(|k, _| !k.starts_with(dir));
    }

    fn evict_lru(&mut self) {
        if let Some(oldest) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.tick)
            .map(|(path, _)| path.clone())
        {
            self.entries.remove(&oldest);
        }
    }
}

struct FolderScanTask {
    root: PathBuf,
    epoch: u64,
    priority: bool,
    scan: SizeScan,
    cancel: AtomicBool,
    bytes: AtomicU64,
    files: AtomicU64,
    dirs: AtomicU64,
    pending_dirs: AtomicUsize,
    done: AtomicBool,
}

impl FolderScanTask {
    fn new(root: PathBuf, epoch: u64, priority: bool) -> Self {
        Self {
            root,
            epoch,
            priority,
            scan: SizeScan::default(),
            cancel: AtomicBool::new(false),
            bytes: AtomicU64::new(0),
            files: AtomicU64::new(0),
            dirs: AtomicU64::new(0),
            pending_dirs: AtomicUsize::new(1),
            done: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> FolderSizeStats {
        FolderSizeStats {
            bytes: self.bytes.load(Ordering::Relaxed),
            files: self.files.load(Ordering::Relaxed),
            dirs: self.dirs.load(Ordering::Relaxed),
        }
    }

    fn add(&self, bytes: u64, files: u64, dirs: u64) {
        if bytes > 0 {
            self.bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        if files > 0 {
            self.files.fetch_add(files, Ordering::Relaxed);
        }
        if dirs > 0 {
            self.dirs.fetch_add(dirs, Ordering::Relaxed);
        }
    }
}

pub struct FolderSizeHandle {
    task: Arc<FolderScanTask>,
}

impl FolderSizeHandle {
    pub fn cancel(&self) {
        self.task.cancel.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_priority(&self) -> bool {
        self.task.priority
    }

    #[must_use]
    pub fn snapshot(&self) -> FolderSizeStats {
        self.task.snapshot()
    }

    #[must_use]
    pub fn poll(&self) -> FolderSizePoll {
        if self.task.cancel.load(Ordering::Acquire) {
            return FolderSizePoll::Cancelled;
        }
        if self.task.done.load(Ordering::Acquire) {
            return FolderSizePoll::Ready(self.task.snapshot());
        }
        FolderSizePoll::Pending
    }
}

struct WorkItem {
    task: Arc<FolderScanTask>,
    dir: PathBuf,
    is_root: bool,
}

#[derive(Default)]
struct EngineQueue {
    epoch: u64,
    active_tasks: Vec<Arc<FolderScanTask>>,
    priority_stack: VecDeque<WorkItem>,
    auto_stack: Vec<WorkItem>,
    active_auto_workers: usize,
    completed: Vec<(u64, PathBuf, FolderSizeStats)>,
    shutdown: bool,
}

struct EngineShared {
    queue: Mutex<EngineQueue>,
    cvar: Condvar,
    ctx: Context,
    started_at: Instant,
    last_repaint_ms: AtomicU64,
}

impl EngineShared {
    fn maybe_request_repaint(&self) {
        let now_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut prev = self.last_repaint_ms.load(Ordering::Relaxed);
        loop {
            if now_ms.saturating_sub(prev) < REPAINT_COALESCE_MS {
                return;
            }
            match self.last_repaint_ms.compare_exchange_weak(
                prev,
                now_ms,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.ctx.request_repaint();
                    return;
                }
                Err(observed) => prev = observed,
            }
        }
    }

    fn force_request_repaint(&self) {
        let now_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_repaint_ms.store(now_ms, Ordering::Relaxed);
        self.ctx.request_repaint();
    }
}

pub struct FolderSizeEngine {
    shared: Arc<EngineShared>,
    workers: Vec<JoinHandle<()>>,
}

impl FolderSizeEngine {
    #[must_use]
    pub fn new(ctx: Context) -> Self {
        let thread_count = worker_count();
        let shared = Arc::new(EngineShared {
            queue: Mutex::new(EngineQueue::default()),
            cvar: Condvar::new(),
            ctx,
            started_at: Instant::now(),
            last_repaint_ms: AtomicU64::new(0),
        });

        let mut workers = Vec::with_capacity(thread_count);
        for idx in 0..thread_count {
            let worker_shared = Arc::clone(&shared);
            match thread::Builder::new()
                .name(format!("anvilzip-fsize-{idx}"))
                .spawn(move || worker_loop(&worker_shared))
            {
                Ok(handle) => workers.push(handle),
                Err(err) => warn!(idx, error = %err, "failed to spawn folder size worker thread"),
            }
        }

        Self { shared, workers }
    }

    pub fn cancel_epoch(&mut self) {
        let mut queue = lock_unpoisoned(&self.shared.queue);
        queue.epoch = queue.epoch.wrapping_add(1);
        for task in queue.active_tasks.drain(..) {
            task.cancel.store(true, Ordering::Release);
        }
        queue.auto_stack.clear();
        let current_epoch = queue.epoch;
        queue
            .priority_stack
            .retain(|item| item.task.epoch == current_epoch);
        queue
            .completed
            .retain(|(epoch, _, _)| *epoch == current_epoch);
    }

    #[must_use]
    pub fn enqueue_auto(&mut self, root: PathBuf) -> FolderSizeHandle {
        self.enqueue(root, false)
    }

    #[must_use]
    pub fn enqueue_priority(&mut self, root: PathBuf) -> FolderSizeHandle {
        self.enqueue(root, true)
    }

    fn enqueue(&mut self, root: PathBuf, priority: bool) -> FolderSizeHandle {
        let task = {
            let mut queue = lock_unpoisoned(&self.shared.queue);
            if queue.active_tasks.len() >= 64 {
                queue.active_tasks.retain(|t| {
                    !t.done.load(Ordering::Relaxed) && !t.cancel.load(Ordering::Relaxed)
                });
            }
            let task = Arc::new(FolderScanTask::new(root.clone(), queue.epoch, priority));
            queue.active_tasks.push(Arc::clone(&task));
            let item = WorkItem {
                task: Arc::clone(&task),
                dir: root,
                is_root: true,
            };
            if priority {
                queue.priority_stack.push_front(item);
            } else {
                queue.auto_stack.push(item);
            }
            task
        };
        self.shared.cvar.notify_one();
        FolderSizeHandle { task }
    }

    #[must_use]
    pub fn poll_completed(&self) -> Vec<(PathBuf, FolderSizeStats)> {
        let mut queue = lock_unpoisoned(&self.shared.queue);
        let current_epoch = queue.epoch;
        queue
            .completed
            .drain(..)
            .filter_map(|(epoch, path, stats)| (epoch == current_epoch).then_some((path, stats)))
            .collect()
    }
}

impl Drop for FolderSizeEngine {
    fn drop(&mut self) {
        {
            let mut queue = lock_unpoisoned(&self.shared.queue);
            queue.shutdown = true;
            for task in queue.active_tasks.drain(..) {
                task.cancel.store(true, Ordering::Release);
            }
            queue.auto_stack.clear();
            queue.priority_stack.clear();
        }
        self.shared.cvar.notify_all();
        for handle in self.workers.drain(..) {
            if let Err(err) = handle.join() {
                warn!(?err, "folder size worker thread panicked during shutdown");
            }
        }
    }
}

/// Linux reads file metadata well in parallel, so a folder the user asked for gets more threads
/// there. Automatic scans stay at [`MAX_AUTO_SCAN_WORKERS`].
fn worker_count() -> usize {
    if !cfg!(target_os = "linux") {
        return MIN_FOLDER_SIZE_WORKERS;
    }
    thread::available_parallelism().map_or(MIN_FOLDER_SIZE_WORKERS, |cores| {
        cores
            .get()
            .clamp(MIN_FOLDER_SIZE_WORKERS, MAX_LINUX_FOLDER_SIZE_WORKERS)
    })
}

fn worker_loop(shared: &EngineShared) {
    enter_eco_background_qos();
    let mut local_subdirs: Vec<PathBuf> = Vec::new();

    loop {
        let (item, is_auto) = {
            let mut queue = lock_unpoisoned(&shared.queue);
            loop {
                if queue.shutdown {
                    return;
                }
                if let Some(item) = queue.priority_stack.pop_front() {
                    break (item, false);
                }
                if queue.active_auto_workers < MAX_AUTO_SCAN_WORKERS
                    && let Some(item) = queue.auto_stack.pop()
                {
                    queue.active_auto_workers += 1;
                    break (item, true);
                }
                queue = wait_unpoisoned(&shared.cvar, queue);
            }
        };

        process_work_item(shared, &item, &mut local_subdirs);

        if is_auto {
            release_auto_slot(shared);
        }
    }
}

fn process_work_item(shared: &EngineShared, item: &WorkItem, local_subdirs: &mut Vec<PathBuf>) {
    if item.task.cancel.load(Ordering::Relaxed) {
        item.task.pending_dirs.fetch_sub(1, Ordering::AcqRel);
        return;
    }

    local_subdirs.clear();
    let dir = if item.is_root {
        match resolve_scan_root(&item.dir) {
            Ok(dir) => dir.map(Cow::Owned),
            Err(err) => {
                warn!(path = %item.dir.display(), error = %err, "failed to inspect directory metadata");
                None
            }
        }
    } else {
        Some(Cow::Borrowed(item.dir.as_path()))
    };

    if let Some(dir) = dir {
        match item.task.scan.scan_dir(&dir, local_subdirs) {
            Ok((bytes, files, dirs)) => {
                if bytes > 0 || files > 0 || dirs > 0 {
                    item.task.add(bytes, files, dirs);
                    shared.maybe_request_repaint();
                }
            }
            Err(err) => {
                warn!(path = %dir.display(), error = %err, "skipped unreadable directory during size scan");
            }
        }
    }

    if !local_subdirs.is_empty() && !item.task.cancel.load(Ordering::Relaxed) {
        let added = local_subdirs.len();
        item.task.pending_dirs.fetch_add(added, Ordering::AcqRel);
        let pushed = {
            let mut queue = lock_unpoisoned(&shared.queue);
            if queue.shutdown || item.task.cancel.load(Ordering::Relaxed) {
                item.task.pending_dirs.fetch_sub(added, Ordering::AcqRel);
                0
            } else {
                for subdir in local_subdirs.drain(..) {
                    let work = WorkItem {
                        task: Arc::clone(&item.task),
                        dir: subdir,
                        is_root: false,
                    };
                    if item.task.priority {
                        queue.priority_stack.push_front(work);
                    } else {
                        queue.auto_stack.push(work);
                    }
                }
                added
            }
        };
        if item.task.priority && pushed > 1 {
            shared.cvar.notify_all();
        } else if item.task.priority && pushed >= 1 {
            shared.cvar.notify_one();
        }
    }

    if item.task.pending_dirs.fetch_sub(1, Ordering::AcqRel) == 1
        && !item.task.cancel.load(Ordering::Acquire)
    {
        let stats = item.task.snapshot();
        let completed = {
            let mut queue = lock_unpoisoned(&shared.queue);
            if !queue.shutdown && !item.task.cancel.load(Ordering::Acquire) {
                item.task.done.store(true, Ordering::Release);
                if item.task.epoch == queue.epoch {
                    queue
                        .completed
                        .push((item.task.epoch, item.task.root.clone(), stats));
                }
                true
            } else {
                false
            }
        };
        if completed {
            shared.force_request_repaint();
        }
    }
}

fn release_auto_slot(shared: &EngineShared) {
    let mut queue = lock_unpoisoned(&shared.queue);
    queue.active_auto_workers = queue.active_auto_workers.saturating_sub(1);
    if !queue.auto_stack.is_empty() && queue.active_auto_workers < MAX_AUTO_SCAN_WORKERS {
        shared.cvar.notify_one();
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            warn!("recovering from poisoned folder size engine mutex");
            poisoned.into_inner()
        }
    }
}

fn wait_unpoisoned<'a, T>(cvar: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    match cvar.wait(guard) {
        Ok(guard) => guard,
        Err(poisoned) => {
            warn!("recovering from poisoned folder size engine condvar");
            poisoned.into_inner()
        }
    }
}

#[cfg(test)]
#[must_use]
pub fn calculate_dir_size(root: &Path, cancel: &AtomicBool) -> Option<FolderSizeStats> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let Ok(Some(root)) = resolve_scan_root(root) else {
        return Some(FolderSizeStats::default());
    };

    let scan = SizeScan::default();
    let mut stack = vec![root];
    let mut totals = FolderSizeStats::default();
    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        if let Ok((bytes, files, dirs)) = scan.scan_dir(&dir, &mut stack) {
            totals.bytes = totals.bytes.saturating_add(bytes);
            totals.files = totals.files.saturating_add(files);
            totals.dirs = totals.dirs.saturating_add(dirs);
        }
    }
    (!cancel.load(Ordering::Relaxed)).then_some(totals)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn calculates_nested_directory_bytes_and_counts() {
        let tmp = TempDir::new().expect("temp dir");
        fs::write(tmp.path().join("root.bin"), vec![1u8; 100]).expect("write root");
        fs::create_dir_all(tmp.path().join("a/b")).expect("mkdir");
        fs::write(tmp.path().join("a/one.txt"), vec![2u8; 250]).expect("write a");
        fs::write(tmp.path().join("a/b/two.txt"), vec![3u8; 50]).expect("write b");

        let cancel = AtomicBool::new(false);
        let stats = calculate_dir_size(tmp.path(), &cancel).expect("completed");
        assert_eq!(
            stats,
            FolderSizeStats {
                bytes: 400,
                files: 3,
                dirs: 2,
            }
        );
    }

    #[test]
    fn cancellation_stops_immediately() {
        let tmp = TempDir::new().expect("temp dir");
        fs::write(tmp.path().join("file.bin"), b"hello").expect("write");

        let cancel = AtomicBool::new(true);
        assert_eq!(calculate_dir_size(tmp.path(), &cancel), None);
    }

    #[test]
    fn does_not_follow_symlinked_directories() {
        let tmp = TempDir::new().expect("temp dir");
        let outside = TempDir::new().expect("outside temp dir");
        fs::write(outside.path().join("secret.bin"), vec![9u8; 4096]).expect("write outside");
        fs::write(tmp.path().join("inside.bin"), vec![1u8; 64]).expect("write inside");

        let link_path = tmp.path().join("linked_dir");
        #[cfg(unix)]
        let link_res = std::os::unix::fs::symlink(outside.path(), &link_path);
        #[cfg(windows)]
        let link_res = std::os::windows::fs::symlink_dir(outside.path(), &link_path);

        if link_res.is_err() {
            return;
        }

        let cancel = AtomicBool::new(false);
        let stats = calculate_dir_size(tmp.path(), &cancel).expect("completed");
        assert_eq!(
            stats,
            FolderSizeStats {
                bytes: 64,
                files: 1,
                dirs: 0,
            }
        );
    }

    #[test]
    fn a_symlinked_root_reports_the_size_of_its_target() {
        let tmp = TempDir::new().expect("temp dir");
        let target = tmp.path().join("usr_bin");
        fs::create_dir(&target).expect("mkdir");
        fs::write(target.join("tool"), vec![1u8; 700]).expect("write");

        let link = tmp.path().join("bin");
        #[cfg(unix)]
        let link_res = std::os::unix::fs::symlink(&target, &link);
        #[cfg(windows)]
        let link_res = std::os::windows::fs::symlink_dir(&target, &link);
        if link_res.is_err() {
            return;
        }

        let cancel = AtomicBool::new(false);
        let stats = calculate_dir_size(&link, &cancel).expect("completed");
        assert_eq!((stats.bytes, stats.files), (700, 1));
    }

    #[test]
    fn engine_scans_multiple_folders_in_parallel_and_handles_priority() {
        let tmp = TempDir::new().expect("temp dir");
        let dir_a = tmp.path().join("alpha");
        let dir_b = tmp.path().join("beta");
        let dir_p = tmp.path().join("priority");
        fs::create_dir_all(dir_a.join("sub")).expect("mkdir a");
        fs::create_dir_all(dir_b.join("sub")).expect("mkdir b");
        fs::create_dir_all(&dir_p).expect("mkdir p");
        fs::write(dir_a.join("sub/1.bin"), vec![1u8; 120]).expect("write a");
        fs::write(dir_b.join("2.bin"), vec![2u8; 300]).expect("write b");
        fs::write(dir_b.join("sub/3.bin"), vec![3u8; 50]).expect("write b2");
        fs::write(dir_p.join("p.bin"), vec![4u8; 77]).expect("write p");

        let mut engine = FolderSizeEngine::new(Context::default());
        let handle_a = engine.enqueue_auto(dir_a.clone());
        let handle_b = engine.enqueue_auto(dir_b.clone());
        let handle_p = engine.enqueue_priority(dir_p.clone());

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut results: HashMap<PathBuf, FolderSizeStats> = HashMap::new();
        while results.len() < 3 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for folder size engine"
            );
            for (path, stats) in engine.poll_completed() {
                results.insert(path, stats);
            }
            thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(
            handle_a.poll(),
            FolderSizePoll::Ready(FolderSizeStats {
                bytes: 120,
                files: 1,
                dirs: 1,
            })
        );
        assert_eq!(
            handle_b.poll(),
            FolderSizePoll::Ready(FolderSizeStats {
                bytes: 350,
                files: 2,
                dirs: 1,
            })
        );
        assert_eq!(
            handle_p.poll(),
            FolderSizePoll::Ready(FolderSizeStats {
                bytes: 77,
                files: 1,
                dirs: 0,
            })
        );
        assert_eq!(results.get(&dir_a).copied().map(|s| s.bytes), Some(120));
        assert_eq!(results.get(&dir_b).copied().map(|s| s.bytes), Some(350));
        assert_eq!(results.get(&dir_p).copied().map(|s| s.bytes), Some(77));
    }

    #[test]
    fn cancel_epoch_discards_previous_epoch_tasks_and_keeps_pool_alive() {
        let tmp = TempDir::new().expect("temp dir");
        let old_dir = tmp.path().join("old");
        let new_dir = tmp.path().join("new");
        fs::create_dir_all(&old_dir).expect("mkdir old");
        fs::create_dir_all(&new_dir).expect("mkdir new");
        for i in 0..20 {
            let sub = old_dir.join(format!("d{i}"));
            fs::create_dir_all(&sub).expect("mkdir sub");
            fs::write(sub.join("f.bin"), vec![1u8; 32]).expect("write");
        }
        fs::write(new_dir.join("fresh.bin"), vec![5u8; 99]).expect("write new");

        let mut engine = FolderSizeEngine::new(Context::default());
        let old_handle = engine.enqueue_auto(old_dir.clone());
        engine.cancel_epoch();
        assert_eq!(old_handle.poll(), FolderSizePoll::Cancelled);

        let new_handle = engine.enqueue_auto(new_dir.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut completed = Vec::new();
        while completed.is_empty() {
            assert!(Instant::now() < deadline, "timed out waiting for new epoch");
            completed.extend(engine.poll_completed());
            thread::sleep(Duration::from_millis(5));
        }

        assert!(completed.iter().all(|(p, _)| p == &new_dir));
        assert_eq!(
            new_handle.poll(),
            FolderSizePoll::Ready(FolderSizeStats {
                bytes: 99,
                files: 1,
                dirs: 0,
            })
        );
    }

    #[test]
    fn lru_cache_validates_mtime_invalidates_dirs_and_evicts_oldest() {
        let mut cache = FolderSizeCache::default();
        let stats = FolderSizeStats {
            bytes: 1024,
            files: 4,
            dirs: 1,
        };
        let root = PathBuf::from("/workspace");
        let child = root.join("sub");
        let other = PathBuf::from("/other");
        cache.insert(child.clone(), stats, Some(100));
        cache.insert(other.clone(), stats, Some(200));

        assert_eq!(cache.get_fresh(&child, Some(100)), Some(stats));
        assert_eq!(cache.get_fresh(&child, Some(101)), None);

        cache.invalidate_dir(&root);
        assert_eq!(cache.get_fresh(&child, Some(100)), None);
        assert_eq!(cache.get_fresh(&other, Some(200)), Some(stats));

        for i in 0..=(FOLDER_SIZE_CACHE_CAPACITY + 4) {
            cache.insert(PathBuf::from(format!("/cap/{i}")), stats, Some(1));
        }
        assert_eq!(cache.entries.len(), FOLDER_SIZE_CACHE_CAPACITY);
    }
}
