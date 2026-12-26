use std::collections::HashSet;
use std::path::PathBuf;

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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const PSEUDO_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "overlay",
    "squashfs",
    "tracefs",
    "debugfs",
    "securityfs",
    "pstore",
    "mqueue",
    "hugetlbfs",
    "fusectl",
    "autofs",
    "nsfs",
    "efivarfs",
    "bpf",
    "binfmt_misc",
    "ramfs",
    "rpc_pipefs",
    "configfs",
    "selinuxfs",
];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_network_fs(fs_type: &str) -> bool {
    matches!(fs_type, "cifs" | "smb3" | "nfs" | "nfs4" | "fuse.sshfs")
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
        if PSEUDO_FS_TYPES.contains(&fs_type) {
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
