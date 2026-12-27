use std::collections::HashSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing::warn;

use crate::launch::{GuiLaunchAction, is_unfollowed_link};

const COALESCE_ITEM_MAGIC: &[u8] = b"AZCOALESCE1\0";
const MAX_COALESCE_ITEM_BYTES: u64 = 32 * 1024;
const MAX_ELECTION_ATTEMPTS: usize = 5;
const MAX_SEAL_RETRIES: usize = 10;
const SEAL_RETRY_DELAY: Duration = Duration::from_millis(10);
const ELECTION_RETRY_DELAY: Duration = Duration::from_millis(5);
const DRAINING_STALE_AGE: Duration = Duration::from_secs(30);

static ITEM_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoalesceOutcome {
    Proceed(GuiLaunchAction),
    DelegatedToLeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoalesceTiming {
    pub initial_wait: Duration,
    pub quiet_extend: Duration,
    pub max_wait: Duration,
    pub poll_interval: Duration,
    pub stale_age: Duration,
}

impl Default for CoalesceTiming {
    fn default() -> Self {
        Self {
            initial_wait: Duration::from_millis(120),
            quiet_extend: Duration::from_millis(60),
            max_wait: Duration::from_millis(400),
            poll_interval: Duration::from_millis(15),
            stale_age: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoalesceBucket {
    Open,
    Add,
    QuickZip,
    ExtractHere,
    ExtractToSubdir,
    Test,
}

impl CoalesceBucket {
    const fn dir_prefix(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Add => "add",
            Self::QuickZip => "quick-zip",
            Self::ExtractHere => "extract-here",
            Self::ExtractToSubdir => "extract-to-subdir",
            Self::Test => "test",
        }
    }

    fn into_action(self, paths: Vec<PathBuf>) -> GuiLaunchAction {
        match self {
            Self::Open => GuiLaunchAction::OpenPaths(paths),
            Self::Add => GuiLaunchAction::AddInputs(paths),
            Self::QuickZip => GuiLaunchAction::QuickZip(paths),
            Self::ExtractHere => GuiLaunchAction::ExtractHere(paths),
            Self::ExtractToSubdir => GuiLaunchAction::ExtractToSubdir(paths),
            Self::Test => GuiLaunchAction::TestArchives(paths),
        }
    }
}

fn classify_single_path(action: &GuiLaunchAction) -> Option<(CoalesceBucket, &Path)> {
    let (bucket, paths) = match action {
        GuiLaunchAction::OpenPaths(paths) => (CoalesceBucket::Open, paths.as_slice()),
        GuiLaunchAction::AddInputs(paths) => (CoalesceBucket::Add, paths.as_slice()),
        GuiLaunchAction::QuickZip(paths) => (CoalesceBucket::QuickZip, paths.as_slice()),
        GuiLaunchAction::ExtractHere(paths) => (CoalesceBucket::ExtractHere, paths.as_slice()),
        GuiLaunchAction::ExtractToSubdir(paths) => {
            (CoalesceBucket::ExtractToSubdir, paths.as_slice())
        }
        GuiLaunchAction::TestArchives(paths) => (CoalesceBucket::Test, paths.as_slice()),
        GuiLaunchAction::Default
        | GuiLaunchAction::SetupIntegration
        | GuiLaunchAction::ExtractTo(_) => return None,
    };
    if paths.len() == 1 {
        Some((bucket, paths[0].as_path()))
    } else {
        None
    }
}

fn per_user_coalesce_dir() -> Option<PathBuf> {
    dirs::cache_dir()
        .or_else(dirs::data_local_dir)
        .map(|base| base.join("anvilzip").join("shell-coalesce"))
}

pub fn coalesce_launch_action(action: GuiLaunchAction) -> CoalesceOutcome {
    if classify_single_path(&action).is_none() {
        return CoalesceOutcome::Proceed(action);
    }
    let Some(dir) = per_user_coalesce_dir() else {
        warn!("failed to resolve per-user cache directory for shell coalescing");
        return CoalesceOutcome::Proceed(action);
    };
    coalesce_in_dir(action, &dir, CoalesceTiming::default())
}

/// Coalesces rapid single-path Explorer shell invocations for the same action within `coalesce_dir`.
///
/// Fails open by returning `CoalesceOutcome::Proceed(original_action)` on any filesystem error or
/// symlink/reparse anomaly so user files are never silently dropped.
pub fn coalesce_in_dir(
    action: GuiLaunchAction,
    coalesce_dir: &Path,
    timing: CoalesceTiming,
) -> CoalesceOutcome {
    let Some((bucket, own_path)) = classify_single_path(&action) else {
        return CoalesceOutcome::Proceed(action);
    };
    let Some(own_utf8) = own_path.to_str() else {
        warn!(path = %own_path.display(), "skipping shell coalesce for non-UTF-8 path");
        return CoalesceOutcome::Proceed(action);
    };
    if (COALESCE_ITEM_MAGIC.len() + own_utf8.len()) as u64 > MAX_COALESCE_ITEM_BYTES {
        warn!(
            path = %own_path.display(),
            "skipping shell coalesce: path exceeds item size limit"
        );
        return CoalesceOutcome::Proceed(action);
    }

    let own_path_buf = own_path.to_path_buf();
    let payload = encode_item_payload(own_utf8);

    if let Err(err) = ensure_safe_coalesce_dir(coalesce_dir) {
        warn!(
            dir = %coalesce_dir.display(),
            error = %err,
            "skipping shell coalesce: coalesce directory is unavailable or unsafe"
        );
        return CoalesceOutcome::Proceed(action);
    }

    let active_dir = coalesce_dir.join(format!("{}.active", bucket.dir_prefix()));

    for _attempt in 0..MAX_ELECTION_ATTEMPTS {
        match fs::create_dir(&active_dir) {
            Ok(()) => {
                return run_leader(bucket, own_path_buf, coalesce_dir, &active_dir, timing);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                match inspect_active_dir(&active_dir, timing.stale_age) {
                    ActiveDirState::Ready => {}
                    ActiveDirState::Missing => continue,
                    ActiveDirState::Stale => {
                        if reclaim_stale_active_dir(&active_dir, coalesce_dir, bucket) {
                            continue;
                        }
                    }
                    ActiveDirState::Unsafe => {
                        return CoalesceOutcome::Proceed(action);
                    }
                }

                match write_follower_item(coalesce_dir, &active_dir, bucket, &payload) {
                    FollowerWrite::Delegated => return CoalesceOutcome::DelegatedToLeader,
                    FollowerWrite::RetryElection => {}
                    FollowerWrite::FailOpen => return CoalesceOutcome::Proceed(action),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                thread::sleep(ELECTION_RETRY_DELAY);
            }
            Err(err) => {
                warn!(
                    dir = %active_dir.display(),
                    error = %err,
                    "failed to create shell coalesce active directory"
                );
                return CoalesceOutcome::Proceed(action);
            }
        }
    }

    warn!(
        bucket = bucket.dir_prefix(),
        "shell coalesce election attempts exhausted; proceeding directly"
    );
    CoalesceOutcome::Proceed(action)
}

fn run_leader(
    bucket: CoalesceBucket,
    own_path: PathBuf,
    coalesce_dir: &Path,
    active_dir: &Path,
    timing: CoalesceTiming,
) -> CoalesceOutcome {
    let started = Instant::now();
    let hard_deadline = started + timing.max_wait;
    let mut deadline = started + timing.initial_wait;
    let mut last_count = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let sleep_for = timing
            .poll_interval
            .min(deadline.saturating_duration_since(now));
        if !sleep_for.is_zero() {
            thread::sleep(sleep_for);
        }
        let current_count = count_dir_entries(active_dir);
        if current_count > last_count {
            last_count = current_count;
            deadline = (Instant::now() + timing.quiet_extend).min(hard_deadline);
        }
    }

    let drain_dir = seal_active_dir(coalesce_dir, active_dir, bucket);
    let collected = read_items_from_dir(&drain_dir);
    remove_safe_dir_all(&drain_dir);
    sweep_stale_draining_dirs(coalesce_dir);

    let merged = merge_unique_paths(own_path, collected);
    CoalesceOutcome::Proceed(bucket.into_action(merged))
}

enum ActiveDirState {
    Ready,
    Missing,
    Stale,
    Unsafe,
}

enum FollowerWrite {
    Delegated,
    RetryElection,
    FailOpen,
}

fn next_unique_suffix() -> String {
    let pid = std::process::id();
    let nonce = ITEM_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{pid}_{nanos}_{nonce}")
}

fn encode_item_payload(path: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(COALESCE_ITEM_MAGIC.len() + path.len());
    buf.extend_from_slice(COALESCE_ITEM_MAGIC);
    buf.extend_from_slice(path.as_bytes());
    buf
}

fn ensure_safe_coalesce_dir(coalesce_dir: &Path) -> io::Result<()> {
    if let Some(parent) = coalesce_dir.parent()
        && let Ok(meta) = fs::symlink_metadata(parent)
        && (is_unfollowed_link(&meta) || !meta.is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "coalesce parent path is a symlink or not a directory",
        ));
    }

    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(coalesce_dir)?;

    if let Some(parent) = coalesce_dir.parent() {
        let parent_meta = fs::symlink_metadata(parent)?;
        if is_unfollowed_link(&parent_meta) || !parent_meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "coalesce parent path is a symlink or not a directory",
            ));
        }
    }

    let dir_meta = fs::symlink_metadata(coalesce_dir)?;
    if is_unfollowed_link(&dir_meta) || !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "coalesce directory is a symlink or not a directory",
        ));
    }
    Ok(())
}

fn inspect_active_dir(active_dir: &Path, stale_age: Duration) -> ActiveDirState {
    match fs::symlink_metadata(active_dir) {
        Ok(meta) => {
            if is_unfollowed_link(&meta) || !meta.is_dir() {
                warn!(
                    dir = %active_dir.display(),
                    "refusing to use shell coalesce active path: symlink or non-directory"
                );
                return ActiveDirState::Unsafe;
            }
            if is_older_than(&meta, stale_age) {
                ActiveDirState::Stale
            } else {
                ActiveDirState::Ready
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => ActiveDirState::Missing,
        Err(err) => {
            warn!(
                dir = %active_dir.display(),
                error = %err,
                "failed to inspect shell coalesce active directory"
            );
            ActiveDirState::Unsafe
        }
    }
}

fn reclaim_stale_active_dir(
    active_dir: &Path,
    coalesce_dir: &Path,
    bucket: CoalesceBucket,
) -> bool {
    let stale_target = coalesce_dir.join(format!(
        "{}.stale_{}",
        bucket.dir_prefix(),
        next_unique_suffix()
    ));
    match fs::rename(active_dir, &stale_target) {
        Ok(()) => {
            remove_safe_dir_all(&stale_target);
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(err) => {
            warn!(
                dir = %active_dir.display(),
                error = %err,
                "failed to reclaim stale shell coalesce active directory"
            );
            false
        }
    }
}

fn write_follower_item(
    coalesce_dir: &Path,
    active_dir: &Path,
    bucket: CoalesceBucket,
    payload: &[u8],
) -> FollowerWrite {
    let suffix = next_unique_suffix();
    let tmp_path = coalesce_dir.join(format!("tmp_{}_{suffix}", bucket.dir_prefix()));
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(payload)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        warn!(
            path = %tmp_path.display(),
            error = %err,
            "failed to stage shell coalesce follower payload"
        );
        remove_file_best_effort(&tmp_path);
        return FollowerWrite::FailOpen;
    }

    let item_path = active_dir.join(format!("item_{suffix}"));
    match fs::rename(&tmp_path, &item_path) {
        Ok(()) => FollowerWrite::Delegated,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            remove_file_best_effort(&tmp_path);
            FollowerWrite::RetryElection
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            remove_file_best_effort(&tmp_path);
            thread::sleep(ELECTION_RETRY_DELAY);
            FollowerWrite::RetryElection
        }
        Err(err) => {
            warn!(
                from = %tmp_path.display(),
                to = %item_path.display(),
                error = %err,
                "failed to move shell coalesce payload into active directory"
            );
            remove_file_best_effort(&tmp_path);
            FollowerWrite::FailOpen
        }
    }
}

fn seal_active_dir(coalesce_dir: &Path, active_dir: &Path, bucket: CoalesceBucket) -> PathBuf {
    let draining_dir = coalesce_dir.join(format!(
        "{}.draining_{}",
        bucket.dir_prefix(),
        next_unique_suffix()
    ));
    for attempt in 0..MAX_SEAL_RETRIES {
        match fs::rename(active_dir, &draining_dir) {
            Ok(()) => return draining_dir,
            Err(err)
                if err.kind() == io::ErrorKind::PermissionDenied
                    && attempt + 1 < MAX_SEAL_RETRIES =>
            {
                thread::sleep(SEAL_RETRY_DELAY);
            }
            Err(err) => {
                warn!(
                    from = %active_dir.display(),
                    to = %draining_dir.display(),
                    error = %err,
                    "failed to rename shell coalesce active directory; draining in place"
                );
                return active_dir.to_path_buf();
            }
        }
    }
    active_dir.to_path_buf()
}

fn count_dir_entries(dir: &Path) -> usize {
    match fs::read_dir(dir) {
        Ok(entries) => entries.filter_map(Result::ok).count(),
        Err(err) => {
            warn!(
                dir = %dir.display(),
                error = %err,
                "failed to count shell coalesce directory entries"
            );
            0
        }
    }
}

fn read_items_from_dir(dir: &Path) -> Vec<PathBuf> {
    let entries = match fs::read_dir(dir) {
        Ok(read) => read,
        Err(err) => {
            warn!(
                dir = %dir.display(),
                error = %err,
                "failed to read drained shell coalesce directory"
            );
            return Vec::new();
        }
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(|res| match res {
            Ok(entry) => Some(entry.path()),
            Err(err) => {
                warn!(
                    dir = %dir.display(),
                    error = %err,
                    "failed to read entry in drained shell coalesce directory"
                );
                None
            }
        })
        .collect();
    paths.sort();

    let mut collected = Vec::new();
    for path in paths {
        match read_single_item(&path) {
            Ok(Some(item_path)) => collected.push(item_path),
            Ok(None) => {}
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "ignoring invalid shell coalesce item file"
                );
            }
        }
    }
    collected
}

fn read_single_item(path: &Path) -> io::Result<Option<PathBuf>> {
    let meta = fs::symlink_metadata(path)?;
    if is_unfollowed_link(&meta) || !meta.is_file() {
        warn!(
            path = %path.display(),
            "ignoring non-regular or symlink shell coalesce entry"
        );
        return Ok(None);
    }

    let mut buf = Vec::new();
    let file = fs::File::open(path)?;
    file.take(MAX_COALESCE_ITEM_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_COALESCE_ITEM_BYTES {
        warn!(
            path = %path.display(),
            "ignoring oversized shell coalesce item"
        );
        return Ok(None);
    }
    let Some(raw_path) = buf.strip_prefix(COALESCE_ITEM_MAGIC) else {
        warn!(
            path = %path.display(),
            "ignoring shell coalesce item without magic header"
        );
        return Ok(None);
    };
    if raw_path.is_empty() {
        return Ok(None);
    }
    let Ok(path_str) = std::str::from_utf8(raw_path) else {
        warn!(
            path = %path.display(),
            "ignoring shell coalesce item with invalid UTF-8"
        );
        return Ok(None);
    };
    Ok(Some(PathBuf::from(path_str)))
}

fn merge_unique_paths(own_path: PathBuf, followers: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut merged = Vec::with_capacity(1 + followers.len());
    for path in std::iter::once(own_path).chain(followers) {
        let key = dedup_key(&path);
        if seen.insert(key) {
            merged.push(path);
        }
    }
    merged
}

#[cfg(windows)]
fn dedup_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

#[cfg(not(windows))]
fn dedup_key(path: &Path) -> std::ffi::OsString {
    path.as_os_str().to_os_string()
}

fn is_older_than(meta: &fs::Metadata, max_age: Duration) -> bool {
    meta.modified()
        .ok()
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .is_some_and(|age| age >= max_age)
}

fn remove_safe_dir_all(dir: &Path) {
    match fs::symlink_metadata(dir) {
        Ok(meta) if !is_unfollowed_link(&meta) && meta.is_dir() => {
            if let Err(err) = fs::remove_dir_all(dir)
                && err.kind() != io::ErrorKind::NotFound
            {
                warn!(
                    dir = %dir.display(),
                    error = %err,
                    "failed to remove shell coalesce directory"
                );
            }
        }
        Ok(_) => {
            warn!(
                dir = %dir.display(),
                "refusing to recursively delete non-directory or symlink coalesce path"
            );
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            warn!(
                dir = %dir.display(),
                error = %err,
                "failed to inspect shell coalesce directory before cleanup"
            );
        }
    }
}

fn remove_file_best_effort(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!(
            path = %path.display(),
            error = %err,
            "failed to remove temporary shell coalesce file"
        );
    }
}

fn sweep_stale_draining_dirs(coalesce_dir: &Path) {
    let Ok(entries) = fs::read_dir(coalesce_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.contains(".draining_") && !name_str.contains(".stale_") {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !is_unfollowed_link(&meta)
            && meta.is_dir()
            && is_older_than(&meta, DRAINING_STALE_AGE)
        {
            remove_safe_dir_all(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn fast_timing() -> CoalesceTiming {
        CoalesceTiming {
            initial_wait: Duration::from_millis(180),
            quiet_extend: Duration::from_millis(80),
            max_wait: Duration::from_millis(600),
            poll_interval: Duration::from_millis(15),
            stale_age: Duration::from_secs(5),
        }
    }

    #[test]
    fn six_parallel_add_invocations_coalesce_into_single_leader_and_clean_up() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let coalesce_dir = temp.path().join("coalesce");
        let barrier = Arc::new(Barrier::new(6));
        let timing = fast_timing();

        let expected: HashSet<PathBuf> = (0..6)
            .map(|idx| temp.path().join(format!("file_{idx}.txt")))
            .collect();

        let mut handles = Vec::new();
        for path in &expected {
            let dir = coalesce_dir.clone();
            let b = Arc::clone(&barrier);
            let p = path.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                coalesce_in_dir(GuiLaunchAction::AddInputs(vec![p]), &dir, timing)
            }));
        }

        let mut leaders = Vec::new();
        let mut delegated = 0usize;
        for handle in handles {
            match handle.join().expect("thread join") {
                CoalesceOutcome::Proceed(action) => leaders.push(action),
                CoalesceOutcome::DelegatedToLeader => delegated += 1,
            }
        }

        assert_eq!(leaders.len(), 1, "expected exactly one leader");
        assert_eq!(delegated, 5, "expected five followers");
        let GuiLaunchAction::AddInputs(merged) = &leaders[0] else {
            panic!("expected AddInputs action, got {:?}", leaders[0]);
        };
        let actual: HashSet<PathBuf> = merged.iter().cloned().collect();
        assert_eq!(actual, expected);
        assert_eq!(merged.len(), 6);

        let leftover: Vec<_> = fs::read_dir(&coalesce_dir)
            .expect("read coalesce dir")
            .collect();
        assert!(
            leftover.is_empty(),
            "coalesce directory must be clean after drain: {leftover:?}"
        );
    }

    #[test]
    fn different_buckets_coalesce_independently_without_mixing() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let coalesce_dir = temp.path().join("coalesce");
        let barrier = Arc::new(Barrier::new(6));
        let timing = fast_timing();

        let add_paths: HashSet<PathBuf> = (0..3)
            .map(|i| temp.path().join(format!("add_{i}.txt")))
            .collect();
        let extract_paths: HashSet<PathBuf> = (0..3)
            .map(|i| temp.path().join(format!("arc_{i}.zip")))
            .collect();

        let mut handles = Vec::new();
        for p in &add_paths {
            let dir = coalesce_dir.clone();
            let b = Arc::clone(&barrier);
            let path = p.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                coalesce_in_dir(GuiLaunchAction::AddInputs(vec![path]), &dir, timing)
            }));
        }
        for p in &extract_paths {
            let dir = coalesce_dir.clone();
            let b = Arc::clone(&barrier);
            let path = p.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                coalesce_in_dir(GuiLaunchAction::ExtractHere(vec![path]), &dir, timing)
            }));
        }

        let mut add_leaders = Vec::new();
        let mut extract_leaders = Vec::new();
        let mut delegated = 0usize;
        for handle in handles {
            match handle.join().expect("thread join") {
                CoalesceOutcome::Proceed(GuiLaunchAction::AddInputs(paths)) => {
                    add_leaders.push(paths);
                }
                CoalesceOutcome::Proceed(GuiLaunchAction::ExtractHere(paths)) => {
                    extract_leaders.push(paths);
                }
                CoalesceOutcome::Proceed(other) => panic!("unexpected action {other:?}"),
                CoalesceOutcome::DelegatedToLeader => delegated += 1,
            }
        }

        assert_eq!(add_leaders.len(), 1);
        assert_eq!(extract_leaders.len(), 1);
        assert_eq!(delegated, 4);
        assert_eq!(
            add_leaders[0].iter().cloned().collect::<HashSet<_>>(),
            add_paths
        );
        assert_eq!(
            extract_leaders[0].iter().cloned().collect::<HashSet<_>>(),
            extract_paths
        );
    }

    #[test]
    fn non_coalescable_and_multi_path_actions_bypass_immediately() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let missing_dir = temp.path().join("must_not_be_created");
        let timing = fast_timing();

        let cases = [
            GuiLaunchAction::Default,
            GuiLaunchAction::SetupIntegration,
            GuiLaunchAction::ExtractTo(PathBuf::from("archive.zip")),
            GuiLaunchAction::AddInputs(vec![PathBuf::from("a.txt"), PathBuf::from("b.txt")]),
            GuiLaunchAction::OpenPaths(vec![PathBuf::from("a.zip"), PathBuf::from("b.zip")]),
        ];

        for action in cases {
            let outcome = coalesce_in_dir(action.clone(), &missing_dir, timing);
            assert_eq!(outcome, CoalesceOutcome::Proceed(action));
            assert!(
                !missing_dir.exists(),
                "non-coalescable action must not touch coalesce directory"
            );
        }
    }

    #[test]
    fn recovers_from_stale_active_dir_and_rejects_items_without_magic() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let coalesce_dir = temp.path().join("coalesce");
        let stale_active = coalesce_dir.join("add.active");
        fs::create_dir_all(&stale_active).expect("create stale active dir");
        fs::write(stale_active.join("rogue_item"), b"not-a-valid-header").expect("write rogue");

        let stale_timing = CoalesceTiming {
            initial_wait: Duration::from_millis(30),
            quiet_extend: Duration::from_millis(20),
            max_wait: Duration::from_millis(120),
            poll_interval: Duration::from_millis(10),
            stale_age: Duration::from_millis(25),
        };
        thread::sleep(Duration::from_millis(60));

        let own = temp.path().join("fresh.txt");
        let outcome = coalesce_in_dir(
            GuiLaunchAction::AddInputs(vec![own.clone()]),
            &coalesce_dir,
            stale_timing,
        );
        assert_eq!(
            outcome,
            CoalesceOutcome::Proceed(GuiLaunchAction::AddInputs(vec![own]))
        );
        assert!(!stale_active.exists());

        // Directly verify that items lacking COALESCE_ITEM_MAGIC are ignored during drain.
        let drain_test = temp.path().join("drain_test");
        fs::create_dir_all(&drain_test).expect("create drain test dir");
        fs::write(drain_test.join("bad_magic"), b"WRONG\0C:\\evil.txt").expect("write bad");
        fs::write(
            drain_test.join("good_magic"),
            encode_item_payload("good.txt"),
        )
        .expect("write good");
        let parsed = read_items_from_dir(&drain_test);
        assert_eq!(parsed, vec![PathBuf::from("good.txt")]);
    }
}
