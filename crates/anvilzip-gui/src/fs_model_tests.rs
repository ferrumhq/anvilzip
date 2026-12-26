use std::fs;
use std::path::PathBuf;

use anvilzip_types::{
    ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata, SafeRelativePath,
};
use tempfile::TempDir;

use super::*;

fn sample_file(
    path: &str,
    size: u64,
    packed: u64,
    modified: Option<i64>,
    encrypted: bool,
) -> EntryMetadata {
    EntryMetadata {
        path: SafeRelativePath::parse(path).expect("valid safe path"),
        kind: EntryKind::File,
        uncompressed_size: size,
        compressed_size: packed,
        method: CompressionMethod::Deflate,
        modified_unix_secs: modified,
        unix_mode: None,
        encrypted,
    }
}

fn sample_dir(path: &str, modified: Option<i64>) -> EntryMetadata {
    EntryMetadata {
        path: SafeRelativePath::parse(path).expect("valid safe path"),
        kind: EntryKind::Directory,
        uncompressed_size: 0,
        compressed_size: 0,
        method: CompressionMethod::Store,
        modified_unix_secs: modified,
        unix_mode: None,
        encrypted: false,
    }
}

#[test]
fn archive_tree_builds_implicit_and_explicit_folders_and_searches() {
    let entries = vec![
        sample_dir("docs", Some(1_700_000_000)),
        sample_file("docs/guide.md", 1200, 500, Some(1_700_000_100), false),
        sample_file("src/ui/table.rs", 4096, 1024, Some(1_700_000_200), true),
        sample_file("README.txt", 300, 200, Some(1_700_000_050), false),
    ];

    let tree = ArchiveTree::from_entries(&entries);
    let mut root_rows = tree.rows_in_dir(&[]);
    sort_rows(&mut root_rows, SortSpec::default());
    let root_names: Vec<&str> = root_rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(root_names, vec!["docs", "src", "README.txt"]);
    assert_eq!(root_rows[0].kind, RowKind::Folder);
    assert_eq!(root_rows[1].kind, RowKind::Folder);
    assert_eq!(root_rows[2].packed, Some(200));

    let ui_rows = tree.rows_in_dir(&["src".to_owned(), "ui".to_owned()]);
    assert_eq!(ui_rows.len(), 1);
    assert_eq!(ui_rows[0].name, "table.rs");
    assert!(ui_rows[0].encrypted);

    let matches = tree.search("table");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].name, "table.rs");
    assert_eq!(matches[0].location_hint.as_deref(), Some("src/ui"));
}

#[test]
fn sorting_keeps_folders_first_and_orders_columns() {
    let entries = vec![
        sample_file("item10.txt", 100, 90, Some(200), false),
        sample_file("item2.txt", 500, 50, Some(100), false),
        sample_file("alpha.pdf", 250, 240, Some(300), false),
        sample_dir("z_folder", Some(50)),
    ];
    let tree = ArchiveTree::from_entries(&entries);

    let mut by_name = tree.rows_in_dir(&[]);
    sort_rows(
        &mut by_name,
        SortSpec {
            key: SortKey::Name,
            asc: true,
        },
    );
    let names: Vec<&str> = by_name.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["z_folder", "alpha.pdf", "item2.txt", "item10.txt"]
    );

    let mut by_size_desc = tree.rows_in_dir(&[]);
    sort_rows(
        &mut by_size_desc,
        SortSpec {
            key: SortKey::Size,
            asc: false,
        },
    );
    let size_names: Vec<&str> = by_size_desc.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        size_names,
        vec!["z_folder", "item2.txt", "alpha.pdf", "item10.txt"]
    );

    let mut by_packed_asc = tree.rows_in_dir(&[]);
    sort_rows(
        &mut by_packed_asc,
        SortSpec {
            key: SortKey::Packed,
            asc: true,
        },
    );
    let packed_names: Vec<&str> = by_packed_asc.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        packed_names,
        vec!["z_folder", "item2.txt", "item10.txt", "alpha.pdf"]
    );
}

#[test]
fn local_dir_read_filter_and_location_parent_work() {
    let tmp = TempDir::new().expect("temp dir");
    fs::create_dir(tmp.path().join("sub")).expect("mkdir");
    fs::write(tmp.path().join("bundle.tar.zst"), b"stub").expect("write archive");
    fs::write(tmp.path().join("notes.txt"), b"hello").expect("write file");

    let mut rows = read_local_dir(tmp.path()).expect("read dir");
    sort_rows(&mut rows, SortSpec::default());
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].kind, RowKind::Folder);
    assert_eq!(rows[1].kind, RowKind::Archive(ArchiveFormat::TarZst));
    assert_eq!(rows[2].kind, RowKind::File);

    let filtered = filter_local_rows(&rows, "NOTE");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "notes.txt");

    let in_archive = Location::Archive {
        archive_path: PathBuf::from("/tmp/bundle.zip"),
        format: ArchiveFormat::Zip,
        inner_dir: vec!["a".to_owned(), "b".to_owned()],
    };
    let (up1, child1) = in_archive.parent().expect("parent inside archive");
    assert_eq!(child1, "b");
    let (up2, child2) = up1.parent().expect("root of archive");
    assert_eq!(child2, "a");
    let (up3, child3) = up2.parent().expect("local folder containing archive");
    assert_eq!(child3, "bundle.zip");
    assert_eq!(up3, Location::LocalDir(PathBuf::from("/tmp")));
}

#[test]
fn archive_stem_strips_compound_and_single_extensions() {
    assert_eq!(archive_stem(Path::new("/tmp/release.zip")), "release");
    assert_eq!(archive_stem(Path::new("/tmp/backup.tar.zst")), "backup");
    assert_eq!(archive_stem(Path::new("/tmp/LOGS.TAR.GZ")), "LOGS");
    assert_eq!(archive_stem(Path::new("/tmp/pkg.TAR.BZ2")), "pkg");
    assert_eq!(archive_stem(Path::new("/tmp/dump.sql.gz")), "dump.sql");
    assert_eq!(archive_stem(Path::new("/tmp/pkg.tzst")), "pkg");
    assert_eq!(archive_stem(Path::new("/tmp/archive.7z")), "archive");
    assert_eq!(archive_stem(Path::new("/tmp/bundle.tar")), "bundle");
}

#[test]
fn collect_entries_for_selection_expands_folders_and_deduplicates() {
    let entries = vec![
        sample_dir("src", None),
        sample_file("src/a.rs", 100, 50, None, false),
        sample_file("src/sub/b.rs", 250, 90, None, false),
        sample_file("README.md", 40, 20, None, false),
    ];
    let tree = ArchiveTree::from_entries(&entries);
    assert_eq!(tree.total_uncompressed_bytes(), 390);

    let root_rows = tree.rows_in_dir(&[]);
    let src_row = root_rows.iter().find(|r| r.name == "src").expect("src row");
    let readme = root_rows
        .iter()
        .find(|r| r.name == "README.md")
        .expect("readme row");
    let sub_rows = tree.rows_in_dir(&["src".to_owned()]);
    let a_row = sub_rows.iter().find(|r| r.name == "a.rs").expect("a.rs");

    let (targets, bytes) = tree.collect_entries_for_selection(&[src_row, a_row, readme]);
    let names: Vec<&str> = targets.iter().map(SafeRelativePath::as_str).collect();
    assert_eq!(names, vec!["src/a.rs", "src/sub/b.rs", "README.md"]);
    assert_eq!(bytes, 390);
}

#[test]
fn archive_tree_aggregates_folder_sizes_and_sorts_folders_above_files() {
    let entries = vec![
        sample_dir("empty", None),
        sample_file("small/a.txt", 100, 80, None, false),
        sample_file("big/sub/x.bin", 2000, 600, None, false),
        sample_file("big/y.bin", 500, 300, None, false),
        sample_file("huge_file.bin", 9000, 4000, None, false),
    ];
    let tree = ArchiveTree::from_entries(&entries);
    let mut root_rows = tree.rows_in_dir(&[]);

    let empty = root_rows.iter().find(|r| r.name == "empty").expect("empty");
    assert_eq!(empty.size, 0);
    assert_eq!(empty.packed, Some(0));
    assert!(empty.size_known);

    let small = root_rows.iter().find(|r| r.name == "small").expect("small");
    assert_eq!(small.size, 100);
    assert_eq!(small.packed, Some(80));

    let big = root_rows.iter().find(|r| r.name == "big").expect("big");
    assert_eq!(big.size, 2500);
    assert_eq!(big.packed, Some(900));

    let search_big = tree.search("big");
    assert_eq!(search_big.len(), 1);
    assert_eq!(search_big[0].size, 2500);
    assert_eq!(search_big[0].packed, Some(900));

    sort_rows(
        &mut root_rows,
        SortSpec {
            key: SortKey::Size,
            asc: false,
        },
    );
    let by_size_desc: Vec<&str> = root_rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(by_size_desc, vec!["big", "small", "empty", "huge_file.bin"]);

    sort_rows(
        &mut root_rows,
        SortSpec {
            key: SortKey::Packed,
            asc: true,
        },
    );
    let by_packed_asc: Vec<&str> = root_rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        by_packed_asc,
        vec!["empty", "small", "big", "huge_file.bin"]
    );
}

#[test]
fn browser_row_precomputes_display_fields_and_set_size_keeps_text_synced() {
    let entries = vec![
        sample_file("report.pdf", 2048, 1024, Some(1_700_000_000), false),
        sample_dir("docs", Some(1_700_000_000)),
    ];
    let tree = ArchiveTree::from_entries(&entries);
    let rows = tree.rows_in_dir(&[]);

    let file = rows
        .iter()
        .find(|r| r.name == "report.pdf")
        .expect("report.pdf");
    assert_eq!(file.size_text, format_size(2048));
    assert_eq!(file.packed_text, format_size(1024));
    assert_eq!(file.modified_text, format_timestamp(Some(1_700_000_000)));
    assert_eq!(file.type_text, "PDF document");
    assert_eq!(file.icon_key, IconKey::Extension("pdf".to_owned()));

    let dir = rows.iter().find(|r| r.name == "docs").expect("docs");
    assert_eq!(dir.type_text, "Folder");
    assert_eq!(dir.icon_key, IconKey::Folder);

    let tmp = TempDir::new().expect("temp dir");
    fs::create_dir(tmp.path().join("folder")).expect("mkdir");
    let mut local_rows = read_local_dir(tmp.path()).expect("read dir");
    let local_dir = local_rows
        .iter_mut()
        .find(|r| r.name == "folder")
        .expect("folder");
    assert!(!local_dir.size_known);
    assert_eq!(local_dir.size_text, "");

    local_dir.set_size(4096);
    assert!(local_dir.size_known);
    assert_eq!(local_dir.size, 4096);
    assert_eq!(local_dir.size_text, format_size(4096));
}

#[test]
fn natural_cmp_handles_leading_zeros_case_and_unicode() {
    use std::cmp::Ordering;

    assert_eq!(
        format::natural_cmp("item2.txt", "item10.txt"),
        Ordering::Less
    );
    assert_eq!(
        format::natural_cmp("Item2.txt", "item2.txt"),
        Ordering::Equal
    );
    assert_eq!(format::natural_cmp("a1", "a01"), Ordering::Less);
    assert_eq!(format::natural_cmp("a002", "a02"), Ordering::Greater);
    assert_eq!(format::natural_cmp("000", "0"), Ordering::Greater);
    assert_eq!(format::natural_cmp("Äpfel2", "äpfel10"), Ordering::Less);
    assert_eq!(format::natural_cmp("ФАЙЛ2", "файл10"), Ordering::Less);
    assert_eq!(format::natural_cmp("a", "ab"), Ordering::Less);
}

#[test]
fn read_local_dir_with_hidden_filters_dotfiles_and_sorts_by_type() {
    let tmp = TempDir::new().expect("temp dir");
    fs::write(tmp.path().join(".hidden"), b"secret").expect("write dotfile");
    fs::write(tmp.path().join("alpha.txt"), b"text").expect("write txt");
    fs::write(tmp.path().join("beta.rs"), b"fn main() {}").expect("write rs");
    fs::create_dir(tmp.path().join("sub")).expect("mkdir");

    let visible_only = read_local_dir_with_hidden(tmp.path(), false).expect("read visible");
    assert!(visible_only.iter().all(|r| r.name != ".hidden"));
    assert_eq!(visible_only.len(), 3);

    let mut all_rows = read_local_dir_with_hidden(tmp.path(), true).expect("read all");
    assert!(all_rows.iter().any(|r| r.name == ".hidden"));
    assert_eq!(all_rows.len(), 4);

    sort_rows(
        &mut all_rows,
        SortSpec {
            key: SortKey::Type,
            asc: true,
        },
    );
    let types: Vec<&str> = all_rows.iter().map(|r| r.type_text.as_str()).collect();
    assert_eq!(types, vec!["Folder", "File", "Rust source", "Text file"]);
}

#[test]
fn resolve_address_input_accepts_any_file_and_virtual_inner_paths() {
    let tmp = TempDir::new().expect("temp dir");
    let sub = tmp.path().join("folder");
    fs::create_dir(&sub).expect("mkdir");
    let exe = tmp.path().join("setup.exe");
    fs::write(&exe, b"MZ").expect("write exe");
    let no_ext = tmp.path().join("payload");
    fs::write(&no_ext, b"PK").expect("write extensionless");

    assert_eq!(
        resolve_address_input(&sub.display().to_string()),
        Some(ResolvedAddress::LocalDir(sub))
    );
    assert_eq!(
        resolve_address_input(&exe.display().to_string()),
        Some(ResolvedAddress::Container {
            archive_path: exe.clone(),
            inner_dir: Vec::new(),
        })
    );
    assert_eq!(
        resolve_address_input(&no_ext.display().to_string()),
        Some(ResolvedAddress::Container {
            archive_path: no_ext,
            inner_dir: Vec::new(),
        })
    );

    let nested = exe.join(".rsrc").join("ICON");
    assert_eq!(
        resolve_address_input(&nested.display().to_string()),
        Some(ResolvedAddress::Container {
            archive_path: exe,
            inner_dir: vec![".rsrc".to_owned(), "ICON".to_owned()],
        })
    );
    assert_eq!(
        resolve_address_input(&tmp.path().join("missing.bin").display().to_string()),
        None
    );
}

#[test]
fn type_label_formats_pe_executable_distinctly() {
    assert_eq!(
        type_label_for(RowKind::Archive(ArchiveFormat::Pe), "app.exe"),
        "PE executable"
    );
    assert_eq!(
        type_label_for(RowKind::Archive(ArchiveFormat::Zip), "bundle.apk"),
        "ZIP archive"
    );
}

#[test]
fn verbatim_prefix_stripping_handles_drive_unc_and_long_paths() {
    assert_eq!(
        strip_windows_verbatim_str(r"\\?\C:\Users\Alice\bundle.zip", Some(248)).as_deref(),
        Some(r"C:\Users\Alice\bundle.zip")
    );
    assert_eq!(
        strip_windows_verbatim_str(r"\\?\UNC\fileserver\share\archive.7z", Some(248)).as_deref(),
        Some(r"\\fileserver\share\archive.7z")
    );
    assert_eq!(
        strip_windows_verbatim_str(r"\\?\Volume{1234}\file.bin", Some(248)),
        None
    );

    let long_tail = "a".repeat(250);
    let long_verbatim = format!(r"\\?\C:\{long_tail}");
    assert_eq!(
        strip_windows_verbatim_str(&long_verbatim, Some(248)),
        None,
        "paths >= 248 UTF-16 units must preserve verbatim prefix for Win32 long-path APIs"
    );
    assert_eq!(
        strip_windows_verbatim_str(&long_verbatim, None).as_deref(),
        Some(format!(r"C:\{long_tail}").as_str()),
        "display helper always removes verbatim prefix"
    );

    #[cfg(windows)]
    {
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\Alice\bundle.zip")),
            PathBuf::from(r"C:\Users\Alice\bundle.zip")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\srv\share\doc.zip")),
            PathBuf::from(r"\\srv\share\doc.zip")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(&long_verbatim)),
            PathBuf::from(&long_verbatim)
        );
        assert_eq!(
            display_clean_path(Path::new(&long_verbatim)),
            format!(r"C:\{long_tail}")
        );

        let loc = Location::Archive {
            archive_path: PathBuf::from(r"\\?\C:\Users\Alice\bundle.zip"),
            format: ArchiveFormat::Zip,
            inner_dir: vec!["src".to_owned(), "lib.rs".to_owned()],
        };
        assert_eq!(loc.display_path(), r"C:\Users\Alice\bundle.zip\src\lib.rs");
    }
}

#[test]
fn computer_location_parent_and_rows_work() {
    assert!(Location::Computer.is_computer());
    assert!(!Location::Computer.is_in_archive());
    assert_eq!(Location::Computer.parent(), None);
    assert_eq!(
        Location::Computer.display_path(),
        Location::computer_label()
    );

    #[cfg(windows)]
    {
        let root = Location::LocalDir(PathBuf::from(r"C:\"));
        assert_eq!(root.parent(), Some((Location::Computer, r"C:\".to_owned())));
    }
    #[cfg(not(windows))]
    {
        let root = Location::LocalDir(PathBuf::from("/"));
        assert_eq!(root.parent(), Some((Location::Computer, "/".to_owned())));
    }

    let volumes = vec![
        SystemVolume {
            label: "C:".to_owned(),
            path: PathBuf::from(r"C:\"),
            kind: VolumeKind::Fixed,
        },
        SystemVolume {
            label: "E:".to_owned(),
            path: PathBuf::from(r"E:\"),
            kind: VolumeKind::Removable,
        },
        SystemVolume {
            label: "Z:".to_owned(),
            path: PathBuf::from(r"Z:\"),
            kind: VolumeKind::Network,
        },
        SystemVolume {
            label: "D:".to_owned(),
            path: PathBuf::from(r"D:\"),
            kind: VolumeKind::Optical,
        },
        SystemVolume {
            label: "R:".to_owned(),
            path: PathBuf::from(r"R:\"),
            kind: VolumeKind::RamDisk,
        },
        SystemVolume {
            label: "/".to_owned(),
            path: PathBuf::from("/"),
            kind: VolumeKind::Root,
        },
        SystemVolume {
            label: "Backup".to_owned(),
            path: PathBuf::from("/mnt/Backup"),
            kind: VolumeKind::Mount,
        },
    ];
    let rows = build_computer_rows(&volumes);
    assert_eq!(rows.len(), volumes.len());
    assert_eq!(rows[0].name, "Local Disk (C:)");
    assert_eq!(rows[0].type_text, "Local Disk");
    assert_eq!(rows[0].kind, RowKind::Folder);
    assert!(rows[0].has_custom_icon);
    assert!(!rows[0].size_known);
    assert_eq!(rows[0].icon_key, IconKey::LocalPath(PathBuf::from(r"C:\")));
    assert_eq!(rows[1].name, "Removable Drive (E:)");
    assert_eq!(rows[2].name, "Network Drive (Z:)");
    assert_eq!(rows[3].name, "Optical Drive (D:)");
    assert_eq!(rows[4].name, "RAM Disk (R:)");
    assert_eq!(rows[5].name, "/ (Root)");
    assert_eq!(rows[5].type_text, "Root Filesystem");
    assert_eq!(rows[6].name, "Backup (/mnt/Backup)");
    assert_eq!(rows[6].type_text, "Mounted Volume");
}

#[test]
fn resolve_address_input_handles_computer_and_bare_windows_drives() {
    assert_eq!(
        resolve_address_input("This PC"),
        Some(ResolvedAddress::Computer)
    );
    assert_eq!(
        resolve_address_input("  computer  "),
        Some(ResolvedAddress::Computer)
    );
    assert_eq!(normalize_bare_windows_drive("C:").as_deref(), Some(r"C:\"));
    assert_eq!(normalize_bare_windows_drive("C:\\"), None);
    assert_eq!(normalize_bare_windows_drive("/"), None);

    #[cfg(windows)]
    assert_eq!(
        resolve_address_input("C:"),
        Some(ResolvedAddress::LocalDir(PathBuf::from(r"C:\")))
    );
}
