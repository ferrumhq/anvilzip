use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::warn;

use super::SecureTempDirInner;
use super::wipe::is_reparse_point;

const TEMP_DIR_PREFIX: &str = "anvilzip-sec-";
const STALE_MIN_AGE: Duration = Duration::from_hours(1);

/// Wipes, on a background thread, the secure temp directories that dead processes left behind.
pub fn spawn_stale_temp_sweep() {
    let spawned = std::thread::Builder::new()
        .name("anvilzip-temp-sweep".to_owned())
        .spawn(|| sweep_stale_temp_dirs(&std::env::temp_dir(), STALE_MIN_AGE));
    if let Err(err) = spawned {
        warn!(error = %err, "failed to start stale secure temp sweep");
    }
}

fn sweep_stale_temp_dirs(base: &Path, min_age: Duration) {
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(err) => {
            warn!(path = %base.display(), error = %err, "failed to enumerate temp directory");
            return;
        }
    };

    for entry in entries {
        match entry {
            Ok(entry) => {
                if is_stale(&entry, min_age) {
                    drop(SecureTempDirInner {
                        path: entry.path(),
                        disarmed: AtomicBool::new(false),
                    });
                }
            }
            Err(err) => {
                warn!(path = %base.display(), error = %err, "failed to read temp directory entry");
            }
        }
    }
}

fn is_stale(entry: &fs::DirEntry, min_age: Duration) -> bool {
    let Some((pid, created_nanos)) = entry.file_name().to_str().and_then(parse_temp_dir_name)
    else {
        return false;
    };
    let path = entry.path();
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to inspect stale temp candidate");
            return false;
        }
    };
    meta.is_dir()
        && !meta.file_type().is_symlink()
        && !is_reparse_point(&meta)
        && is_older_than(created_nanos, min_age)
        && is_owner_dead(pid)
        && is_private_to_current_user(&meta)
}

/// Accepts exactly the `anvilzip-sec-{pid}-{nanos:x}-{seq}` names made by `SecureTempDir::new`.
fn parse_temp_dir_name(name: &str) -> Option<(u32, u128)> {
    let mut parts = name.strip_prefix(TEMP_DIR_PREFIX)?.split('-');
    let (pid, nanos, seq) = (parts.next()?, parts.next()?, parts.next()?);
    // `from_str` alone would also accept a leading `+`.
    let is_decimal = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let is_lower_hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if parts.next().is_some() || !is_decimal(pid) || !is_lower_hex(nanos) || !is_decimal(seq) {
        return None;
    }
    seq.parse::<u64>().ok()?;
    let pid = pid.parse::<u32>().ok().filter(|&pid| pid != 0)?;
    Some((pid, u128::from_str_radix(nanos, 16).ok()?))
}

fn is_older_than(created_nanos: u128, min_age: Duration) -> bool {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| now.as_nanos().checked_sub(created_nanos))
        .is_some_and(|age| age >= min_age.as_nanos())
}

#[cfg(windows)]
fn is_owner_dead(pid: u32) -> bool {
    crate::platform::windows::appcontainer::is_process_dead(pid)
}

#[cfg(target_os = "linux")]
fn is_owner_dead(pid: u32) -> bool {
    if pid == std::process::id() {
        return false;
    }
    match Path::new("/proc").join(pid.to_string()).try_exists() {
        Ok(exists) => !exists,
        Err(err) => {
            warn!(pid, error = %err, "failed to probe temp directory owner process");
            false
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn is_owner_dead(_pid: u32) -> bool {
    false
}

/// A shared `/tmp` lets other users plant look-alike directories whose contents they can swap
/// for links while the wipe runs, so only owner-private directories of this user qualify.
#[cfg(unix)]
fn is_private_to_current_user(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    match fs::metadata("/proc/self") {
        Ok(own) => {
            let group_and_other = meta.mode() & 0o077;
            meta.uid() == own.uid() && group_and_other == 0
        }
        Err(err) => {
            warn!(error = %err, "failed to resolve current user for stale temp sweep");
            false
        }
    }
}

#[cfg(not(unix))]
fn is_private_to_current_user(_meta: &fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    use tempfile::TempDir;

    use super::super::wipe::create_private_dir;
    use super::*;

    const HOUR: Duration = Duration::from_hours(1);

    /// A child that stays alive until its stdin is closed.
    fn waiting_child() -> Child {
        Command::new(if cfg!(windows) { "cmd" } else { "cat" })
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn child process")
    }

    fn finish(child: &mut Child) {
        drop(child.stdin.take());
        child.wait().expect("wait for child process");
    }

    fn temp_name(pid: u32, age: Duration) -> String {
        let created = SystemTime::now() - age;
        let nanos = created.duration_since(UNIX_EPOCH).unwrap().as_nanos();
        format!("anvilzip-sec-{pid}-{nanos:x}-0")
    }

    fn populated_dir(base: &Path, name: &str) -> PathBuf {
        let dir = base.join(name);
        create_private_dir(&dir).unwrap();
        fs::create_dir(dir.join("nested")).unwrap();
        fs::write(dir.join("nested").join("secret.txt"), b"plaintext").unwrap();
        dir
    }

    fn assert_untouched(dir: &Path) {
        let secret = dir.join("nested").join("secret.txt");
        assert_eq!(fs::read(secret).unwrap(), b"plaintext", "{}", dir.display());
    }

    #[test]
    fn removes_old_directory_of_dead_process_with_nested_files() {
        let base = TempDir::new().unwrap();
        // The `Child` handle is kept so Windows cannot hand the PID to another process.
        let mut child = waiting_child();
        finish(&mut child);
        let dir = populated_dir(base.path(), &temp_name(child.id(), 2 * HOUR));

        sweep_stale_temp_dirs(base.path(), HOUR);

        assert!(!dir.exists());
    }

    #[test]
    fn keeps_young_live_foreign_and_non_directory_entries() {
        let base = TempDir::new().unwrap();
        let mut dead = waiting_child();
        finish(&mut dead);
        let mut live = waiting_child();

        let kept = [
            temp_name(dead.id(), Duration::ZERO),
            temp_name(live.id(), 2 * HOUR),
            temp_name(std::process::id(), 2 * HOUR),
            format!("anvilzip-sec-{}-{:x}-0", dead.id(), u128::MAX),
            format!("anvilzip-sec-+{}-1-0", dead.id()),
            "anvilzip-sec-abc".to_owned(),
            "other-1-0-0".to_owned(),
        ]
        .map(|name| populated_dir(base.path(), &name));
        let file = base.path().join(temp_name(dead.id(), 3 * HOUR));
        fs::write(&file, b"plaintext").unwrap();

        sweep_stale_temp_dirs(base.path(), HOUR);
        finish(&mut live);

        for dir in &kept {
            assert_untouched(dir);
        }
        assert_eq!(fs::read(file).unwrap(), b"plaintext");
    }

    #[cfg(unix)]
    #[test]
    fn keeps_shared_mode_directory_and_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = TempDir::new().unwrap();
        let mut dead = waiting_child();
        finish(&mut dead);
        let shared = populated_dir(base.path(), &temp_name(dead.id(), 2 * HOUR));
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        let target = populated_dir(base.path(), "victim");
        let link = base.path().join(temp_name(dead.id(), 3 * HOUR));
        symlink(&target, &link).unwrap();

        sweep_stale_temp_dirs(base.path(), HOUR);

        assert_untouched(&shared);
        assert_untouched(&target);
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    }
}
