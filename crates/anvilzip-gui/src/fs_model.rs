use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anvilzip_sandbox::{SystemVolume, VolumeKind, volume_used_bytes};
use anvilzip_types::{
    ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata, SafeRelativePath, sanitize_comment,
};
use tracing::warn;

use crate::system_icons::IconKey;

mod format;
pub use format::{
    SortKey, SortSpec, filter_local_rows, format_size, format_timestamp, init_local_utc_offset,
    sort_rows, type_label_for,
};

#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_SHORT_PATH_LIMIT: usize = 248;

#[cfg_attr(not(windows), allow(dead_code))]
fn strip_windows_verbatim_str(raw: &str, max_utf16_len: Option<usize>) -> Option<String> {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        let cleaned = format!(r"\\{unc}");
        if max_utf16_len.is_none_or(|limit| cleaned.encode_utf16().count() < limit) {
            return Some(cleaned);
        }
        return None;
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && max_utf16_len.is_none_or(|limit| rest.encode_utf16().count() < limit)
        {
            return Some(rest.to_owned());
        }
    }
    None
}

/// Strips the Windows `\\?\` / `\\?\UNC\` verbatim prefix when the resulting path stays
/// safely below `MAX_PATH` (`< 248` UTF-16 code units), preserving long-path support.
#[must_use]
pub fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str()
            && let Some(clean) = strip_windows_verbatim_str(raw, Some(WINDOWS_SHORT_PATH_LIMIT))
        {
            return PathBuf::from(clean);
        }
    }
    path
}

/// Formats `path` for user display, stripping any Windows `\\?\` or `\\?\UNC\` prefix.
#[must_use]
pub fn display_clean_path(path: &Path) -> String {
    let rendered = path.display().to_string();
    #[cfg(windows)]
    if let Some(clean) = strip_windows_verbatim_str(&rendered, None) {
        return clean;
    }
    rendered
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Computer,
    LocalDir(PathBuf),
    Archive {
        archive_path: PathBuf,
        format: ArchiveFormat,
        inner_dir: Vec<String>,
    },
}

impl Location {
    #[must_use]
    pub const fn is_in_archive(&self) -> bool {
        matches!(self, Self::Archive { .. })
    }

    #[must_use]
    pub const fn is_computer(&self) -> bool {
        matches!(self, Self::Computer)
    }

    #[must_use]
    pub const fn computer_label() -> &'static str {
        if cfg!(windows) { "This PC" } else { "Computer" }
    }

    #[must_use]
    pub fn display_path(&self) -> String {
        match self {
            Self::Computer => Self::computer_label().to_owned(),
            Self::LocalDir(path) => display_clean_path(path),
            Self::Archive {
                archive_path,
                inner_dir,
                ..
            } => {
                let base = display_clean_path(archive_path);
                if inner_dir.is_empty() {
                    base
                } else {
                    let sep = std::path::MAIN_SEPARATOR;
                    format!("{base}{sep}{}", inner_dir.join(&sep.to_string()))
                }
            }
        }
    }

    #[must_use]
    pub fn parent(&self) -> Option<(Self, String)> {
        match self {
            Self::Computer => None,
            Self::LocalDir(path) => match path.parent() {
                Some(parent) if parent != path => {
                    let child = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    Some((Self::LocalDir(parent.to_path_buf()), child))
                }
                _ => Some((Self::Computer, display_clean_path(path))),
            },
            Self::Archive {
                archive_path,
                format,
                inner_dir,
            } => {
                if let Some((last, rest)) = inner_dir.split_last() {
                    Some((
                        Self::Archive {
                            archive_path: archive_path.clone(),
                            format: *format,
                            inner_dir: rest.to_vec(),
                        },
                        last.clone(),
                    ))
                } else {
                    let parent = archive_path.parent()?;
                    let child = archive_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    Some((Self::LocalDir(parent.to_path_buf()), child))
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKind {
    Folder,
    Archive(ArchiveFormat),
    File,
    Link,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRow {
    pub key: String,
    pub name: String,
    pub location_hint: Option<String>,
    pub kind: RowKind,
    pub size: u64,
    pub size_known: bool,
    pub size_text: String,
    pub packed: Option<u64>,
    pub packed_text: String,
    pub method: Option<CompressionMethod>,
    pub modified_unix_secs: Option<i64>,
    pub modified_text: String,
    pub type_text: String,
    pub encrypted: bool,
    pub has_custom_icon: bool,
    pub local_path: Option<PathBuf>,
    pub archive_entry_path: Option<String>,
    pub icon_key: IconKey,
}

pub(crate) struct RowFields {
    pub key: String,
    pub name: String,
    pub location_hint: Option<String>,
    pub kind: RowKind,
    pub size: u64,
    pub size_known: bool,
    pub packed: Option<u64>,
    pub method: Option<CompressionMethod>,
    pub modified_unix_secs: Option<i64>,
    pub encrypted: bool,
    pub has_custom_icon: bool,
    pub local_path: Option<PathBuf>,
    pub archive_entry_path: Option<String>,
}

impl BrowserRow {
    #[must_use]
    pub(crate) fn with_display_fields(fields: RowFields) -> Self {
        let size_text = if fields.size_known {
            format_size(fields.size)
        } else {
            String::new()
        };
        let packed_text = fields.packed.map_or_else(String::new, format_size);
        let modified_text = format_timestamp(fields.modified_unix_secs);
        let type_text = type_label_for(fields.kind, &fields.name);
        let icon_key = IconKey::for_row_parts(
            fields.kind,
            &fields.name,
            fields.local_path.as_deref(),
            fields.has_custom_icon,
        );
        Self {
            key: fields.key,
            name: fields.name,
            location_hint: fields.location_hint,
            kind: fields.kind,
            size: fields.size,
            size_known: fields.size_known,
            size_text,
            packed: fields.packed,
            packed_text,
            method: fields.method,
            modified_unix_secs: fields.modified_unix_secs,
            modified_text,
            type_text,
            encrypted: fields.encrypted,
            has_custom_icon: fields.has_custom_icon,
            local_path: fields.local_path,
            archive_entry_path: fields.archive_entry_path,
            icon_key,
        }
    }

    pub fn set_size(&mut self, bytes: u64) {
        self.size = bytes;
        self.size_known = true;
        self.size_text = format_size(bytes);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveStats {
    pub file_count: u64,
    pub dir_count: u64,
    pub link_count: u64,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    pub encrypted_entries: u64,
    pub methods: Vec<CompressionMethod>,
}

#[derive(Debug, Default)]
struct DirNode {
    subdirs: BTreeMap<String, DirNode>,
    modified_unix_secs: Option<i64>,
    encrypted: bool,
    total_size: u64,
    total_packed: u64,
    entries: Vec<BrowserRow>,
}

#[derive(Debug, Default)]
pub struct ArchiveTree {
    root: DirNode,
    all_entries: Vec<BrowserRow>,
    stats: ArchiveStats,
    comment: Option<String>,
}

impl ArchiveTree {
    /// Attaches the archive comment, keeping only its safe-to-display text.
    #[must_use]
    pub fn with_comment(mut self, raw: Option<&[u8]>) -> Self {
        self.comment = raw
            .map(sanitize_comment)
            .filter(|text| !text.trim().is_empty());
        self
    }

    #[must_use]
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    #[must_use]
    pub fn from_entries(entries: &[EntryMetadata]) -> Self {
        let mut tree = Self::default();
        for entry in entries {
            let full = entry.path.as_str();
            let parts: Vec<&str> = entry.path.components().collect();
            let Some((&name, parents)) = parts.split_last() else {
                continue;
            };

            let mut dir = &mut tree.root;
            for &segment in parents {
                dir = dir.subdirs.entry(segment.to_owned()).or_default();
            }

            if entry.encrypted {
                tree.stats.encrypted_entries = tree.stats.encrypted_entries.saturating_add(1);
            }

            match entry.kind {
                EntryKind::Directory => {
                    tree.stats.dir_count = tree.stats.dir_count.saturating_add(1);
                    let sub = dir.subdirs.entry(name.to_owned()).or_default();
                    sub.modified_unix_secs = entry.modified_unix_secs.or(sub.modified_unix_secs);
                    sub.encrypted |= entry.encrypted;
                }
                EntryKind::File | EntryKind::Symlink { .. } | EntryKind::Hardlink { .. } => {
                    let kind = match entry.kind {
                        EntryKind::File => {
                            tree.stats.file_count = tree.stats.file_count.saturating_add(1);
                            if !tree.stats.methods.contains(&entry.method) {
                                tree.stats.methods.push(entry.method);
                            }
                            RowKind::File
                        }
                        EntryKind::Symlink { .. } | EntryKind::Hardlink { .. } => {
                            tree.stats.link_count = tree.stats.link_count.saturating_add(1);
                            RowKind::Link
                        }
                        EntryKind::Directory => RowKind::Folder,
                    };
                    tree.stats.uncompressed_bytes = tree
                        .stats
                        .uncompressed_bytes
                        .saturating_add(entry.uncompressed_size);
                    tree.stats.compressed_bytes = tree
                        .stats
                        .compressed_bytes
                        .saturating_add(entry.compressed_size);
                    let parent_hint = if parents.is_empty() {
                        None
                    } else {
                        Some(parents.join("/"))
                    };
                    let row = BrowserRow::with_display_fields(RowFields {
                        key: full.to_owned(),
                        name: name.to_owned(),
                        location_hint: None,
                        kind,
                        size: entry.uncompressed_size,
                        size_known: true,
                        packed: Some(entry.compressed_size),
                        method: Some(entry.method),
                        modified_unix_secs: entry.modified_unix_secs,
                        encrypted: entry.encrypted,
                        has_custom_icon: false,
                        local_path: None,
                        archive_entry_path: Some(full.to_owned()),
                    });
                    dir.entries.push(row.clone());

                    let mut search_row = row;
                    search_row.location_hint = parent_hint;
                    tree.all_entries.push(search_row);
                }
            }
        }
        aggregate_dir_sizes(&mut tree.root);
        tree.index_directories(&[], &tree.root.subdirs.keys().cloned().collect::<Vec<_>>());
        tree
    }

    fn index_directories(&mut self, prefix: &[String], child_names: &[String]) {
        for name in child_names {
            let mut next_prefix = prefix.to_vec();
            next_prefix.push(name.clone());
            let (modified, encrypted, total_size, total_packed, grandchildren) = {
                let Some(node) = self.dir_at(&next_prefix) else {
                    continue;
                };
                (
                    node.modified_unix_secs,
                    node.encrypted,
                    node.total_size,
                    node.total_packed,
                    node.subdirs.keys().cloned().collect::<Vec<_>>(),
                )
            };
            let full = next_prefix.join("/");
            let parent_hint = if prefix.is_empty() {
                None
            } else {
                Some(prefix.join("/"))
            };
            self.all_entries
                .push(BrowserRow::with_display_fields(RowFields {
                    key: format!("dir:{full}"),
                    name: name.clone(),
                    location_hint: parent_hint,
                    kind: RowKind::Folder,
                    size: total_size,
                    size_known: true,
                    packed: Some(total_packed),
                    method: None,
                    modified_unix_secs: modified,
                    encrypted,
                    has_custom_icon: false,
                    local_path: None,
                    archive_entry_path: Some(full),
                }));
            self.index_directories(&next_prefix, &grandchildren);
        }
    }

    fn dir_at(&self, inner_dir: &[String]) -> Option<&DirNode> {
        let mut node = &self.root;
        for segment in inner_dir {
            node = node.subdirs.get(segment)?;
        }
        Some(node)
    }

    #[must_use]
    pub fn rows_in_dir(&self, inner_dir: &[String]) -> Vec<BrowserRow> {
        let Some(node) = self.dir_at(inner_dir) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(node.subdirs.len() + node.entries.len());
        for (name, sub) in &node.subdirs {
            let full = if inner_dir.is_empty() {
                name.clone()
            } else {
                format!("{}/{name}", inner_dir.join("/"))
            };
            out.push(BrowserRow::with_display_fields(RowFields {
                key: format!("dir:{full}"),
                name: name.clone(),
                location_hint: None,
                kind: RowKind::Folder,
                size: sub.total_size,
                size_known: true,
                packed: Some(sub.total_packed),
                method: None,
                modified_unix_secs: sub.modified_unix_secs,
                encrypted: sub.encrypted,
                has_custom_icon: false,
                local_path: None,
                archive_entry_path: Some(full),
            }));
        }
        out.extend(node.entries.iter().cloned());
        out
    }

    #[must_use]
    pub fn search(&self, query: &str) -> Vec<BrowserRow> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }
        self.all_entries
            .iter()
            .filter(|row| row.name.to_lowercase().contains(&needle))
            .cloned()
            .collect()
    }

    #[must_use]
    pub const fn stats(&self) -> &ArchiveStats {
        &self.stats
    }

    #[must_use]
    pub fn total_uncompressed_bytes(&self) -> u64 {
        self.stats.uncompressed_bytes
    }

    #[must_use]
    pub fn single_top_level_dir(&self) -> Option<&str> {
        if self.root.entries.is_empty() && self.root.subdirs.len() == 1 {
            self.root.subdirs.keys().next().map(String::as_str)
        } else {
            None
        }
    }

    #[must_use]
    pub fn collect_entries_for_selection(
        &self,
        selected_rows: &[&BrowserRow],
    ) -> (Vec<SafeRelativePath>, u64) {
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        let mut total_bytes = 0u64;

        for row in selected_rows {
            let Some(entry_path) = row.archive_entry_path.as_deref() else {
                continue;
            };
            match row.kind {
                RowKind::Folder => {
                    let segments: Vec<String> = entry_path.split('/').map(str::to_owned).collect();
                    if let Some(node) = self.dir_at(&segments) {
                        collect_dir_files(node, &mut seen, &mut targets, &mut total_bytes);
                    }
                }
                RowKind::File | RowKind::Link | RowKind::Archive(_) => {
                    if let Ok(rel) = SafeRelativePath::parse(entry_path)
                        && seen.insert(rel.as_str().to_owned())
                    {
                        total_bytes = total_bytes.saturating_add(row.size);
                        targets.push(rel);
                    }
                }
            }
        }
        (targets, total_bytes)
    }
}

fn aggregate_dir_sizes(node: &mut DirNode) -> (u64, u64) {
    let mut total_size = 0u64;
    let mut total_packed = 0u64;
    for entry in &node.entries {
        total_size = total_size.saturating_add(entry.size);
        total_packed = total_packed.saturating_add(entry.packed.unwrap_or(0));
    }
    for sub in node.subdirs.values_mut() {
        let (sub_size, sub_packed) = aggregate_dir_sizes(sub);
        total_size = total_size.saturating_add(sub_size);
        total_packed = total_packed.saturating_add(sub_packed);
    }
    node.total_size = total_size;
    node.total_packed = total_packed;
    (total_size, total_packed)
}

fn collect_dir_files(
    node: &DirNode,
    seen: &mut HashSet<String>,
    targets: &mut Vec<SafeRelativePath>,
    total_bytes: &mut u64,
) {
    for entry in &node.entries {
        if let Some(entry_path) = entry.archive_entry_path.as_deref()
            && let Ok(rel) = SafeRelativePath::parse(entry_path)
            && seen.insert(rel.as_str().to_owned())
        {
            *total_bytes = total_bytes.saturating_add(entry.size);
            targets.push(rel);
        }
    }
    for sub in node.subdirs.values() {
        collect_dir_files(sub, seen, targets, total_bytes);
    }
}

#[must_use]
pub fn archive_stem(path: &Path) -> String {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return "extracted".to_owned();
    };
    let stem = anvilzip_types::strip_archive_suffix(&name);
    if stem.is_empty() {
        "extracted".to_owned()
    } else {
        stem.to_owned()
    }
}

#[must_use]
pub fn detect_openable_archive(path: &Path) -> Option<ArchiveFormat> {
    let format = ArchiveFormat::from_path(path)?;
    if matches!(format, ArchiveFormat::Rar) && !cfg!(feature = "rar") {
        return None;
    }
    Some(format)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedAddress {
    Computer,
    LocalDir(PathBuf),
    Container {
        archive_path: PathBuf,
        inner_dir: Vec<String>,
    },
}

const fn volume_type_label(kind: VolumeKind) -> &'static str {
    match kind {
        VolumeKind::Fixed => "Local Disk",
        VolumeKind::Removable => "Removable Drive",
        VolumeKind::Network => "Network Drive",
        VolumeKind::Optical => "Optical Drive",
        VolumeKind::RamDisk => "RAM Disk",
        VolumeKind::Root => "Root Filesystem",
        VolumeKind::Mount => "Mounted Volume",
    }
}

fn is_windows_drive_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

#[must_use]
pub fn build_computer_rows(volumes: &[SystemVolume]) -> Vec<BrowserRow> {
    volumes
        .iter()
        .map(|vol| {
            let type_text = volume_type_label(vol.kind);
            let name = if is_windows_drive_label(&vol.label) {
                format!("{type_text} ({})", vol.label)
            } else if vol.kind == VolumeKind::Root && vol.label == "/" {
                "/ (Root)".to_owned()
            } else {
                format!("{} ({})", vol.label, display_clean_path(&vol.path))
            };
            let mut row = BrowserRow::with_display_fields(RowFields {
                key: vol.path.to_string_lossy().into_owned(),
                name,
                location_hint: None,
                kind: RowKind::Folder,
                size: 0,
                size_known: false,
                packed: None,
                method: None,
                modified_unix_secs: None,
                encrypted: false,
                has_custom_icon: true,
                local_path: Some(vol.path.clone()),
                archive_entry_path: None,
            });
            type_text.clone_into(&mut row.type_text);
            if let Some(used) = volume_used_bytes(vol) {
                row.set_size(used);
            }
            row
        })
        .collect()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_bare_windows_drive(raw: &str) -> Option<String> {
    is_windows_drive_label(raw).then(|| format!("{raw}\\"))
}

#[must_use]
pub fn resolve_address_input(raw: &str) -> Option<ResolvedAddress> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("This PC") || trimmed.eq_ignore_ascii_case("Computer") {
        return Some(ResolvedAddress::Computer);
    }
    #[cfg(windows)]
    let normalized = normalize_bare_windows_drive(trimmed);
    #[cfg(windows)]
    let direct = PathBuf::from(normalized.as_deref().unwrap_or(trimmed));
    #[cfg(not(windows))]
    let direct = PathBuf::from(trimmed);
    if direct.is_dir() {
        return Some(ResolvedAddress::LocalDir(direct));
    }
    if direct.is_file() {
        return Some(ResolvedAddress::Container {
            archive_path: direct,
            inner_dir: Vec::new(),
        });
    }

    // Check if the path points to a virtual subdirectory inside a container file on disk.
    let mut candidate = direct.as_path();
    let mut inner = Vec::new();
    while let Some(parent) = candidate.parent() {
        if let Some(name) = candidate.file_name() {
            inner.push(name.to_string_lossy().into_owned());
        }
        if parent.is_file() {
            inner.reverse();
            return Some(ResolvedAddress::Container {
                archive_path: parent.to_path_buf(),
                inner_dir: inner,
            });
        }
        if parent == candidate {
            break;
        }
        candidate = parent;
    }
    None
}

#[cfg(test)]
pub fn read_local_dir(dir: &Path) -> io::Result<Vec<BrowserRow>> {
    read_local_dir_with_hidden(dir, true)
}

/// Reads immediate entries of a local directory, optionally excluding OS-hidden files and folders.
///
/// # Errors
///
/// Returns an I/O error if `dir` cannot be opened for directory iteration.
pub fn read_local_dir_with_hidden(dir: &Path, show_hidden: bool) -> io::Result<Vec<BrowserRow>> {
    let mut rows = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warn!(dir = %dir.display(), error = %err, "failed to read directory entry");
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !show_hidden && name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let is_symlink = match entry.file_type() {
            Ok(ft) => ft.is_symlink(),
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to read entry file type");
                false
            }
        };
        let meta_res = if is_symlink {
            fs::metadata(&path).or_else(|_| entry.metadata())
        } else {
            entry.metadata()
        };
        let meta = match meta_res {
            Ok(m) => m,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to read entry metadata");
                continue;
            }
        };
        if !show_hidden && is_hidden_entry(&name, &meta) {
            continue;
        }
        let kind = if meta.is_dir() {
            RowKind::Folder
        } else if let Some(format) = detect_openable_archive(&path) {
            RowKind::Archive(format)
        } else {
            RowKind::File
        };
        let modified_unix_secs = meta.modified().ok().and_then(|t| {
            t.duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())
        });
        let has_custom_icon = meta.is_dir() && dir_has_custom_icon(&path, &meta);
        rows.push(BrowserRow::with_display_fields(RowFields {
            key: path.to_string_lossy().into_owned(),
            name,
            location_hint: None,
            kind,
            size: if meta.is_dir() { 0 } else { meta.len() },
            size_known: !meta.is_dir(),
            packed: None,
            method: None,
            modified_unix_secs,
            encrypted: false,
            has_custom_icon,
            local_path: Some(path),
            archive_entry_path: None,
        }));
    }
    Ok(rows)
}

#[cfg(windows)]
fn dir_has_custom_icon(_path: &Path, meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
    // Windows Explorer only honors desktop.ini custom folder icons when READONLY or SYSTEM is set.
    (meta.file_attributes() & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM)) != 0
}

#[cfg(target_os = "linux")]
fn dir_has_custom_icon(path: &Path, _meta: &fs::Metadata) -> bool {
    path.join(".directory").is_file()
}

#[cfg(not(any(windows, target_os = "linux")))]
fn dir_has_custom_icon(_path: &Path, _meta: &fs::Metadata) -> bool {
    false
}

#[cfg_attr(not(windows), allow(unused_variables))]
fn is_hidden_entry(name: &str, meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    let win_hidden = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0
    };
    #[cfg(not(windows))]
    let win_hidden = false;
    name.starts_with('.') || win_hidden
}

#[cfg(test)]
#[path = "fs_model_tests.rs"]
mod tests;

#[cfg(test)]
mod single_root_tests {
    use anvilzip_types::{CompressionMethod, EntryKind, EntryMetadata, SafeRelativePath};

    use super::ArchiveTree;

    fn make_entry(path: &str, kind: EntryKind) -> EntryMetadata {
        EntryMetadata {
            path: SafeRelativePath::parse(path).expect("valid path"),
            kind,
            uncompressed_size: 16,
            compressed_size: 16,
            method: CompressionMethod::Store,
            modified_unix_secs: None,
            encrypted: false,
            unix_mode: None,
        }
    }

    #[test]
    fn single_top_level_dir_detects_only_clean_single_folder_roots() {
        let one_folder = ArchiveTree::from_entries(&[
            make_entry("project", EntryKind::Directory),
            make_entry("project/src/main.rs", EntryKind::File),
            make_entry("project/README.md", EntryKind::File),
        ]);
        assert_eq!(one_folder.single_top_level_dir(), Some("project"));

        let implicit_folder =
            ArchiveTree::from_entries(&[make_entry("bundle/a.txt", EntryKind::File)]);
        assert_eq!(implicit_folder.single_top_level_dir(), Some("bundle"));

        let folder_plus_file = ArchiveTree::from_entries(&[
            make_entry("project/main.rs", EntryKind::File),
            make_entry("LICENSE", EntryKind::File),
        ]);
        assert_eq!(folder_plus_file.single_top_level_dir(), None);

        let two_folders = ArchiveTree::from_entries(&[
            make_entry("alpha/a.txt", EntryKind::File),
            make_entry("beta/b.txt", EntryKind::File),
        ]);
        assert_eq!(two_folders.single_top_level_dir(), None);

        let one_file = ArchiveTree::from_entries(&[make_entry("notes.txt", EntryKind::File)]);
        assert_eq!(one_file.single_top_level_dir(), None);

        let empty = ArchiveTree::from_entries(&[]);
        assert_eq!(empty.single_top_level_dir(), None);
    }
}
