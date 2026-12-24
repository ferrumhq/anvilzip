use std::path::{Path, PathBuf};

use anvilzip_types::ArchiveFormat;
use egui::Context;

use super::*;
use crate::fs_model::{BrowserRow, RowFields, RowKind};

fn sample_row(
    name: &str,
    kind: RowKind,
    local_path: Option<&str>,
    custom_icon: bool,
) -> BrowserRow {
    BrowserRow::with_display_fields(RowFields {
        key: name.to_owned(),
        name: name.to_owned(),
        location_hint: None,
        kind,
        size: 0,
        size_known: true,
        packed: None,
        method: None,
        modified_unix_secs: None,
        encrypted: false,
        has_custom_icon: custom_icon,
        local_path: local_path.map(PathBuf::from),
        archive_entry_path: None,
    })
}

#[test]
fn per_path_extensions_use_local_path_only_for_local_files() {
    for name in ["app.exe", "shortcut.LNK", "icon.Ico", "site.url"] {
        let local = Path::new("/tmp").join(name);
        assert_eq!(
            IconKey::for_file(name, Some(&local)),
            IconKey::LocalPath(local.clone()),
            "expected LocalPath for local {name}"
        );
        let expected_ext = name.rsplit_once('.').expect("ext").1.to_ascii_lowercase();
        assert_eq!(
            IconKey::for_file(name, None),
            IconKey::Extension(expected_ext),
            "expected Extension for archive entry {name}"
        );
    }
}

#[test]
fn regular_files_and_archives_normalize_extension_case() {
    let local_txt = Path::new("/tmp/NOTES.TXT");
    assert_eq!(
        IconKey::for_file("NOTES.TXT", Some(local_txt)),
        IconKey::Extension("txt".to_owned())
    );
    assert_eq!(
        IconKey::for_file("release.ZIP", Some(Path::new("/tmp/release.ZIP"))),
        IconKey::Extension("zip".to_owned())
    );
    assert_eq!(
        IconKey::for_file("backup.TAR.ZST", None),
        IconKey::Extension("tar.zst".to_owned())
    );
    assert_eq!(
        IconKey::for_file("archive.7Z", None),
        IconKey::Extension("7z".to_owned())
    );
    assert_eq!(IconKey::for_file("README", None), IconKey::GenericFile);
    assert_eq!(IconKey::for_file(".gitignore", None), IconKey::GenericFile);
}

#[test]
fn browser_row_keys_distinguish_folders_custom_folders_and_archives() {
    let plain_dir = sample_row("src", RowKind::Folder, Some("/tmp/src"), false);
    assert_eq!(plain_dir.icon_key, IconKey::Folder);
    assert_eq!(IconKey::for_browser_row(&plain_dir), IconKey::Folder);

    let custom_dir = sample_row("Downloads", RowKind::Folder, Some("/tmp/Downloads"), true);
    let expected_custom = IconKey::LocalPath(PathBuf::from("/tmp/Downloads"));
    assert_eq!(custom_dir.icon_key, expected_custom);
    assert_eq!(IconKey::for_browser_row(&custom_dir), expected_custom);

    let archive_row = sample_row(
        "bundle.7z",
        RowKind::Archive(ArchiveFormat::SevenZ),
        Some("/tmp/bundle.7z"),
        false,
    );
    let expected_archive = IconKey::Extension("7z".to_owned());
    assert_eq!(archive_row.icon_key, expected_archive);
    assert_eq!(IconKey::for_browser_row(&archive_row), expected_archive);
}

#[test]
fn local_path_cache_evicts_lru_without_evicting_shared_keys() {
    let ctx = Context::default();
    let mut cache = SystemIconCache::with_max_local_paths(&ctx, 2);

    cache.insert_entry(IconKey::Folder, CachedEntry::Unavailable);
    cache.insert_entry(
        IconKey::Extension("zip".to_owned()),
        CachedEntry::Unavailable,
    );

    let p1 = IconKey::LocalPath(PathBuf::from("/apps/a.exe"));
    let p2 = IconKey::LocalPath(PathBuf::from("/apps/b.exe"));
    let p3 = IconKey::LocalPath(PathBuf::from("/apps/c.exe"));

    cache.insert_entry(p1.clone(), CachedEntry::Unavailable);
    cache.insert_entry(p2.clone(), CachedEntry::Unavailable);
    // Touch p1 so p2 becomes the least-recently-used local path.
    cache.touch_if_local(&p1);
    cache.insert_entry(p3.clone(), CachedEntry::Unavailable);

    assert_eq!(cache.local_path_lru.len(), 2);
    assert!(cache.entries.contains_key(&IconKey::Folder));
    assert!(
        cache
            .entries
            .contains_key(&IconKey::Extension("zip".to_owned()))
    );
    assert!(cache.entries.contains_key(&p1));
    assert!(!cache.entries.contains_key(&p2));
    assert!(cache.entries.contains_key(&p3));
}

#[test]
fn dpi_scale_selects_expected_icon_resolution() {
    assert_eq!(target_icon_px(1.0), 32);
    assert_eq!(target_icon_px(1.25), 32);
    assert_eq!(target_icon_px(1.5), 48);
    assert_eq!(target_icon_px(2.0), 48);
    assert_eq!(target_icon_px(2.5), 64);
}

#[cfg(any(windows, target_os = "linux"))]
fn assert_valid_rgba_icon(icon: &RgbaIcon, label: &str) {
    assert!(icon.width > 0, "{label}: width must be > 0");
    assert!(icon.height > 0, "{label}: height must be > 0");
    assert_eq!(
        icon.rgba.len(),
        (icon.width as usize) * (icon.height as usize) * 4,
        "{label}: RGBA buffer length mismatch"
    );
    let has_visible_alpha = icon.rgba.as_chunks::<4>().0.iter().any(|px| px[3] > 0);
    assert!(
        has_visible_alpha,
        "{label}: icon has all-zero alpha channel"
    );
}

#[cfg(windows)]
#[test]
fn extracts_real_os_icons_for_folder_txt_zip_and_exe() {
    let folder = extract_icon_sync_for_test(&IconKey::Folder, 32, false)
        .expect("Windows folder icon should resolve");
    assert_valid_rgba_icon(&folder, "folder");

    let txt = extract_icon_sync_for_test(&IconKey::Extension("txt".to_owned()), 32, false)
        .expect("Windows .txt icon should resolve");
    assert_valid_rgba_icon(&txt, ".txt");

    let zip = extract_icon_sync_for_test(&IconKey::Extension("zip".to_owned()), 32, false)
        .expect("Windows .zip icon should resolve");
    assert_valid_rgba_icon(&zip, ".zip");

    let seven_z = extract_icon_sync_for_test(&IconKey::Extension("7z".to_owned()), 32, false)
        .expect("Windows .7z icon should resolve");
    assert_valid_rgba_icon(&seven_z, ".7z");

    let tar_zst = extract_icon_sync_for_test(&IconKey::Extension("tar.zst".to_owned()), 32, false)
        .expect("Windows .tar.zst icon should resolve");
    assert_valid_rgba_icon(&tar_zst, ".tar.zst");

    let archive_exe = extract_icon_sync_for_test(&IconKey::Extension("exe".to_owned()), 32, false)
        .expect("Windows .exe extension icon should resolve");
    assert_valid_rgba_icon(&archive_exe, ".exe extension");

    let generic = extract_icon_sync_for_test(&IconKey::GenericFile, 32, false)
        .expect("Windows generic file icon should resolve");
    assert_valid_rgba_icon(&generic, "generic file");

    let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    if cmd_exe.is_file() {
        let exe_icon = extract_icon_sync_for_test(&IconKey::LocalPath(cmd_exe), 48, false)
            .expect("Windows cmd.exe icon should resolve");
        assert_valid_rgba_icon(&exe_icon, "cmd.exe");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn extracts_real_os_icons_when_theme_is_installed() {
    let has_system_icons = Path::new("/usr/share/icons").is_dir();
    if !has_system_icons {
        return;
    }
    if let Some(folder) = extract_icon_sync_for_test(&IconKey::Folder, 32, false) {
        assert_valid_rgba_icon(&folder, "linux folder");
    }
    if let Some(txt) = extract_icon_sync_for_test(&IconKey::Extension("txt".to_owned()), 32, false)
    {
        assert_valid_rgba_icon(&txt, "linux .txt");
    }
    if let Some(zip) = extract_icon_sync_for_test(&IconKey::Extension("zip".to_owned()), 32, false)
    {
        assert_valid_rgba_icon(&zip, "linux .zip");
    }
}
