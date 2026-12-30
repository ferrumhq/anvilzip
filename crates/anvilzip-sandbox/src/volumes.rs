use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    Fixed,
    Removable,
    Network,
    Optical,
    RamDisk,
    Root,
    Mount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemVolume {
    pub label: String,
    pub path: PathBuf,
    pub kind: VolumeKind,
}

/// Enumerates mounted drives or user-visible mount points without probing
/// removable or network media for filesystem contents.
#[must_use]
pub fn list_system_volumes() -> Vec<SystemVolume> {
    #[cfg(windows)]
    {
        list_windows_volumes()
    }
    #[cfg(target_os = "linux")]
    {
        list_linux_volumes()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        vec![SystemVolume {
            label: "/".to_owned(),
            path: PathBuf::from("/"),
            kind: VolumeKind::Root,
        }]
    }
}

#[cfg(windows)]
fn list_windows_volumes() -> Vec<SystemVolume> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;

    // SAFETY: GetLogicalDrives takes no parameters and returns a bitmask of logical drives.
    let mask = unsafe { GetLogicalDrives() };
    let mut volumes = Vec::new();

    for bit in 0u8..26 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = b'A' + bit;
        let root_utf16: [u16; 4] = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
        // SAFETY: root_utf16 is a stack-allocated NUL-terminated UTF-16 drive root ("X:\\\0").
        let drive_type = unsafe { GetDriveTypeW(root_utf16.as_ptr()) };
        let kind = match drive_type {
            DRIVE_REMOVABLE => VolumeKind::Removable,
            DRIVE_FIXED => VolumeKind::Fixed,
            DRIVE_REMOTE => VolumeKind::Network,
            DRIVE_CDROM => VolumeKind::Optical,
            DRIVE_RAMDISK => VolumeKind::RamDisk,
            // Skips DRIVE_UNKNOWN (0), DRIVE_NO_ROOT_DIR (1), and any future unknown codes.
            _ => continue,
        };
        let ch = char::from(letter);
        volumes.push(SystemVolume {
            label: format!("{ch}:"),
            path: PathBuf::from(format!("{ch}:\\")),
            kind,
        });
    }

    volumes
}

#[cfg(target_os = "linux")]
fn list_linux_volumes() -> Vec<SystemVolume> {
    match std::fs::read_to_string("/proc/mounts") {
        Ok(raw) => parse_proc_mounts(&raw),
        Err(err) => {
            tracing::warn!(error = %err, "failed to read /proc/mounts for system volumes");
            vec![SystemVolume {
                label: "/".to_owned(),
                path: PathBuf::from("/"),
                kind: VolumeKind::Root,
            }]
        }
    }
}

/// Filesystems whose files the kernel generates, so their sizes are not data on a disk:
/// `/proc/kcore` alone reports 128 TiB.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_kernel_fs(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "tracefs"
            | "debugfs"
            | "securityfs"
            | "pstore"
            | "mqueue"
            | "hugetlbfs"
            | "fusectl"
            | "autofs"
            | "nsfs"
            | "efivarfs"
            | "bpf"
            | "binfmt_misc"
            | "rpc_pipefs"
            | "configfs"
            | "selinuxfs"
    )
}

/// Mounts that are never listed as volumes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_pseudo_fs(fs_type: &str) -> bool {
    is_kernel_fs(fs_type) || matches!(fs_type, "tmpfs" | "ramfs" | "overlay" | "squashfs")
}

/// Each mount point of `/proc/mounts`, marked when it is a kernel filesystem.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_mount_kinds(raw: &str) -> Vec<(PathBuf, bool)> {
    raw.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let mount = PathBuf::from(unescape_mount_path(fields.next()?));
            Some((mount, is_kernel_fs(fields.next()?)))
        })
        .collect()
}

/// The mount holding `path` is the one with the longest matching mount point; of two mounts on
/// the same point, the later one covers the earlier.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lies_on_kernel_fs(mounts: &[(PathBuf, bool)], path: &Path) -> bool {
    mounts
        .iter()
        .filter(|(mount, _)| path.starts_with(mount))
        .max_by_key(|(mount, _)| mount.as_os_str().len())
        .is_some_and(|&(_, kernel)| kernel)
}

/// Whether `path` is on a kernel filesystem. The mount table is read once: kernel filesystems
/// are mounted at boot.
#[cfg(target_os = "linux")]
pub(crate) fn is_kernel_filesystem(path: &Path) -> bool {
    static MOUNTS: std::sync::OnceLock<Vec<(PathBuf, bool)>> = std::sync::OnceLock::new();
    let mounts = MOUNTS.get_or_init(|| match std::fs::read_to_string("/proc/mounts") {
        Ok(raw) => parse_mount_kinds(&raw),
        Err(err) => {
            tracing::warn!(error = %err, "failed to read /proc/mounts");
            Vec::new()
        }
    });
    lies_on_kernel_fs(mounts, path)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_network_fs(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "cifs" | "smb3" | "nfs" | "nfs4" | "fuse.sshfs" | "fuse.rclone" | "fuse.gvfsd-fuse"
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_network_mount_points(raw: &str) -> HashSet<PathBuf> {
    raw.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let mount = fields.next()?;
            is_network_fs(fields.next()?).then(|| PathBuf::from(unescape_mount_path(mount)))
        })
        .collect()
}

/// Where network filesystems are mounted now. Unlike kernel filesystems they come and go, so
/// the mount table is read on every call.
#[cfg(target_os = "linux")]
pub(crate) fn network_mount_points() -> HashSet<PathBuf> {
    match std::fs::read_to_string("/proc/mounts") {
        Ok(raw) => parse_network_mount_points(&raw),
        Err(err) => {
            tracing::warn!(error = %err, "failed to read /proc/mounts");
            HashSet::new()
        }
    }
}

/// Bytes in use on a mounted Linux volume, as `df` counts them. `None` for a network volume,
/// whose server may not answer, and on other systems.
#[must_use]
pub fn volume_used_bytes(volume: &SystemVolume) -> Option<u64> {
    if volume.kind == VolumeKind::Network {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        linux_used_bytes(&volume.path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn linux_used_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
        Ok(c_path) => c_path,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "invalid mount path");
            return None;
        }
    };
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is NUL-terminated and `stat` points to writable memory of the right type.
    if unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        tracing::warn!(
            path = %path.display(),
            error = %std::io::Error::last_os_error(),
            "statvfs failed"
        );
        return None;
    }
    // SAFETY: statvfs returned 0, so it filled the whole structure.
    let stat = unsafe { stat.assume_init() };
    Some(
        stat.f_blocks
            .saturating_sub(stat.f_bfree)
            .saturating_mul(stat.f_frsize),
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_mounts(raw: &str) -> Vec<SystemVolume> {
    let mut seen = HashSet::new();
    let mut volumes = Vec::new();

    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        let Some(_device) = fields.next() else {
            continue;
        };
        let Some(raw_mount) = fields.next() else {
            continue;
        };
        let Some(fs_type) = fields.next() else {
            continue;
        };
        if is_pseudo_fs(fs_type) {
            continue;
        }

        let unescaped = unescape_mount_path(raw_mount);
        let normalized = if unescaped == "/" {
            "/".to_owned()
        } else {
            unescaped.trim_end_matches('/').to_owned()
        };

        let Some((label, kind)) = classify_linux_mount(&normalized, fs_type) else {
            continue;
        };

        let path = PathBuf::from(&normalized);
        if seen.insert(path.clone()) {
            volumes.push(SystemVolume { label, path, kind });
        }
    }

    volumes
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn classify_linux_mount(mount_point: &str, fs_type: &str) -> Option<(String, VolumeKind)> {
    if mount_point == "/" {
        return Some(("/".to_owned(), VolumeKind::Root));
    }
    let user_mount = mount_point == "/home"
        || mount_point
            .strip_prefix("/mnt/")
            .is_some_and(|rest| !rest.is_empty())
        || mount_point
            .strip_prefix("/media/")
            .is_some_and(|rest| !rest.is_empty())
        || mount_point
            .strip_prefix("/run/media/")
            .is_some_and(|rest| !rest.is_empty());
    if !user_mount {
        return None;
    }
    let label = mount_point
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(mount_point)
        .to_owned();
    let kind = if is_network_fs(fs_type) {
        VolumeKind::Network
    } else {
        VolumeKind::Mount
    };
    Some((label, kind))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unescape_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            match &bytes[i + 1..i + 4] {
                b"040" => {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                b"011" => {
                    out.push('\t');
                    i += 4;
                    continue;
                }
                b"012" => {
                    out.push('\n');
                    i += 4;
                    continue;
                }
                b"134" => {
                    out.push('\\');
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_network_mount_points_only() {
        let sample = "\
/dev/sda1 / ext4 rw 0 0
//nas/share /mnt/nas\\040share cifs rw 0 0
gvfsd-fuse /run/user/1000/gvfs fuse.gvfsd-fuse rw 0 0
proc /proc proc rw 0 0
";
        assert_eq!(
            parse_network_mount_points(sample),
            HashSet::from([
                PathBuf::from("/mnt/nas share"),
                PathBuf::from("/run/user/1000/gvfs"),
            ])
        );
    }

    #[test]
    fn parses_proc_mounts_with_unescaping_filtering_and_dedup() {
        let sample = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /mnt/ram tmpfs rw,relatime 0 0
overlay /var/lib/docker/overlay2 overlay rw 0 0
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p3 /home btrfs rw,relatime 0 0
/dev/sda1 /mnt/Backup\\040Drive ntfs3 rw 0 0
/dev/sda1 /mnt/Backup\\040Drive ntfs3 rw 0 0
/dev/sdb1 /media/user/USB\\011Key exfat rw 0 0
/dev/sdc1 /run/media/user/Data\\134Set ext4 rw 0 0
//nas/share /mnt/nas cifs rw 0 0
/dev/loop0 /snap/core/1 squashfs ro 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
";
        let vols = parse_proc_mounts(sample);
        assert_eq!(
            vols,
            vec![
                SystemVolume {
                    label: "/".to_owned(),
                    path: PathBuf::from("/"),
                    kind: VolumeKind::Root,
                },
                SystemVolume {
                    label: "home".to_owned(),
                    path: PathBuf::from("/home"),
                    kind: VolumeKind::Mount,
                },
                SystemVolume {
                    label: "Backup Drive".to_owned(),
                    path: PathBuf::from("/mnt/Backup Drive"),
                    kind: VolumeKind::Mount,
                },
                SystemVolume {
                    label: "USB\tKey".to_owned(),
                    path: PathBuf::from("/media/user/USB\tKey"),
                    kind: VolumeKind::Mount,
                },
                SystemVolume {
                    label: "Data\\Set".to_owned(),
                    path: PathBuf::from("/run/media/user/Data\\Set"),
                    kind: VolumeKind::Mount,
                },
                SystemVolume {
                    label: "nas".to_owned(),
                    path: PathBuf::from("/mnt/nas"),
                    kind: VolumeKind::Network,
                },
            ]
        );
    }

    #[test]
    fn only_paths_held_by_a_kernel_mount_are_marked() {
        let mounts = parse_mount_kinds(
            "/dev/sda1 / ext4 rw 0 0\n\
             proc /proc proc rw 0 0\n\
             udev /dev devtmpfs rw 0 0\n\
             tmpfs /dev/shm tmpfs rw 0 0\n\
             systemd-1 /mnt/auto autofs rw 0 0\n\
             /dev/sdb1 /mnt/auto ext4 rw 0 0\n",
        );
        let kernel = |path: &str| lies_on_kernel_fs(&mounts, Path::new(path));

        assert!(kernel("/proc"));
        assert!(kernel("/proc/self/task"));
        assert!(kernel("/dev/input"));
        assert!(!kernel("/dev/shm/cache"));
        assert!(!kernel("/procedures"));
        assert!(!kernel("/home/user"));
        assert!(!kernel("/mnt/auto/photos"));
    }

    #[test]
    fn unescape_mount_path_does_not_double_unescape_backslash() {
        assert_eq!(unescape_mount_path(r"/mnt/a\134040b"), r"/mnt/a\040b");
        assert_eq!(
            unescape_mount_path(r"/mnt/line\012break"),
            "/mnt/line\nbreak"
        );
    }

    #[test]
    fn list_system_volumes_smoke_test() {
        let vols = list_system_volumes();
        assert!(!vols.is_empty(), "expected at least one mounted volume");
        #[cfg(windows)]
        {
            let c_drive = vols.iter().find(|v| v.label.eq_ignore_ascii_case("C:"));
            assert!(c_drive.is_some(), "expected C: drive in {vols:?}");
            assert_eq!(c_drive.unwrap().kind, VolumeKind::Fixed);
            assert_eq!(c_drive.unwrap().path, PathBuf::from(r"C:\"));
        }
    }
}
