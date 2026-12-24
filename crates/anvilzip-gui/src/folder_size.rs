use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use egui::Context;
use tracing::warn;

const REPAINT_INTERVAL: Duration = Duration::from_millis(250);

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

#[derive(Default)]
struct LiveCounters {
    bytes: AtomicU64,
    files: AtomicU64,
    dirs: AtomicU64,
}

impl LiveCounters {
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

pub struct PendingFolderSize {
    cancel: Arc<AtomicBool>,
    live: Arc<LiveCounters>,
    rx: Receiver<Option<FolderSizeStats>>,
}

impl PendingFolderSize {
    #[must_use]
    pub fn spawn(path: PathBuf, ctx: &Context) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let live = Arc::new(LiveCounters::default());
        let worker_cancel = Arc::clone(&cancel);
        let worker_live = Arc::clone(&live);
        let repaint = ctx.clone();
        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            let outcome =
                calculate_dir_size_live(&path, &worker_cancel, &worker_live, Some(&repaint));
            if tx.send(outcome).is_err() {
                warn!("dropped folder size result because GUI receiver closed");
            }
            repaint.request_repaint();
        });

        Self { cancel, live, rx }
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> FolderSizeStats {
        self.live.snapshot()
    }

    #[must_use]
    pub fn poll(&self) -> FolderSizePoll {
        match self.rx.try_recv() {
            Ok(Some(stats)) => FolderSizePoll::Ready(stats),
            Ok(None) | Err(TryRecvError::Disconnected) => FolderSizePoll::Cancelled,
            Err(TryRecvError::Empty) => FolderSizePoll::Pending,
        }
    }
}

impl Drop for PendingFolderSize {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
#[must_use]
pub fn calculate_dir_size(root: &Path, cancel: &AtomicBool) -> Option<FolderSizeStats> {
    let live = LiveCounters::default();
    calculate_dir_size_live(root, cancel, &live, None)
}

fn calculate_dir_size_live(
    root: &Path,
    cancel: &AtomicBool,
    live: &LiveCounters,
    repaint: Option<&Context>,
) -> Option<FolderSizeStats> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) => {
            warn!(path = %root.display(), error = %err, "failed to inspect directory metadata");
            return Some(FolderSizeStats::default());
        }
    };
    if is_unfollowed_link(&root_meta) || !root_meta.is_dir() {
        return Some(FolderSizeStats::default());
    }

    // Single-threaded LIFO DFS keeps pending path memory bounded to tree depth and avoids
    // saturating OS I/O or antivirus filters when scanning large user profiles.
    let mut stack = vec![root.to_path_buf()];
    let mut last_repaint = Instant::now();

    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let mut local_bytes = 0u64;
        let mut local_files = 0u64;
        let mut local_dirs = 0u64;

        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry_res in entries {
                    if cancel.load(Ordering::Relaxed) {
                        return None;
                    }
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    if is_unfollowed_link(&meta) {
                        continue;
                    }
                    if meta.is_dir() {
                        local_dirs = local_dirs.saturating_add(1);
                        stack.push(entry.path());
                    } else if meta.is_file() {
                        local_files = local_files.saturating_add(1);
                        local_bytes = local_bytes.saturating_add(meta.len());
                    }
                }
            }
            Err(err) => {
                warn!(path = %dir.display(), error = %err, "skipped unreadable directory during size scan");
            }
        }

        if local_bytes > 0 || local_files > 0 || local_dirs > 0 {
            live.add(local_bytes, local_files, local_dirs);
            if let Some(ctx) = repaint
                && last_repaint.elapsed() >= REPAINT_INTERVAL
            {
                last_repaint = Instant::now();
                ctx.request_repaint();
            }
        }
    }

    if cancel.load(Ordering::Relaxed) {
        None
    } else {
        Some(live.snapshot())
    }
}

fn is_unfollowed_link(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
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
}
