use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use anvilzip_types::{AnvilZipError, Result};

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod linux;
mod linux_files;
#[cfg(windows)]
mod windows;

pub use linux_files::{LinuxFile, mime_types, package_files};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatAssocGroup {
    pub id: &'static str,
    pub label: &'static str,
    pub prog_id: &'static str,
    pub description: &'static str,
    pub extensions: &'static [&'static str],
    /// Listed under "Other formats" instead of in the main grid.
    pub extra: bool,
    pub default_selected: bool,
}

pub const FORMAT_ASSOC_GROUPS: &[FormatAssocGroup] = &[
    FormatAssocGroup {
        id: "zip",
        label: ".zip",
        prog_id: "AnvilZip.zip",
        description: "AnvilZip ZIP Archive",
        extensions: &[".zip", ".zipx"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "7z",
        label: ".7z",
        prog_id: "AnvilZip.7z",
        description: "AnvilZip 7Z Archive",
        extensions: &[".7z"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "rar",
        label: ".rar",
        prog_id: "AnvilZip.rar",
        description: "RAR Archive",
        extensions: &[".rar"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "tar_zst",
        label: ".tar.zst / .tzst / .zst",
        prog_id: "AnvilZip.tarzst",
        description: "AnvilZip Zstandard Archive",
        extensions: &[".tzst", ".zst"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "tar_gz",
        label: ".tar.gz / .tgz / .gz",
        prog_id: "AnvilZip.targz",
        description: "AnvilZip Gzip Archive",
        extensions: &[".tgz", ".gz"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "tar_xz",
        label: ".tar.xz / .txz / .xz",
        prog_id: "AnvilZip.tarxz",
        description: "AnvilZip XZ Archive",
        extensions: &[".txz", ".xz"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "tar_bz2",
        label: ".tar.bz2 / .tbz2 / .bz2",
        prog_id: "AnvilZip.tarbz2",
        description: "AnvilZip BZip2 Archive",
        extensions: &[".tbz2", ".tbz", ".bz2", ".tz2"],
        extra: false,
        default_selected: true,
    },
    FormatAssocGroup {
        id: "tar",
        label: ".tar",
        prog_id: "AnvilZip.tar",
        description: "AnvilZip TAR Archive",
        extensions: &[".tar"],
        extra: false,
        default_selected: true,
    },
    container("jar", ".jar", &[".jar"]),
    container("war", ".war", &[".war"]),
    container("ear", ".ear", &[".ear"]),
    container("apk", ".apk", &[".apk"]),
    container("aab", ".aab", &[".aab"]),
    container("ipa", ".ipa", &[".ipa"]),
    container("xpi", ".xpi", &[".xpi"]),
    container("crx", ".crx", &[".crx"]),
    container("whl", ".whl", &[".whl"]),
    container("nupkg", ".nupkg", &[".nupkg"]),
    container("vsix", ".vsix", &[".vsix"]),
    container("cbz", ".cbz", &[".cbz"]),
    container("cb7", ".cb7", &[".cb7"]),
    container("cbr", ".cbr", &[".cbr"]),
    container("pk3", ".pk3", &[".pk3"]),
    container("pk4", ".pk4", &[".pk4"]),
    container("love", ".love", &[".love"]),
];

/// Id that selected every container at once in `v0.1.0-beta.1`; `--formats` still accepts it.
pub const LEGACY_CONTAINERS_ID: &str = "containers";

/// The containers share one `ProgID`, so an association made by `v0.1.0-beta.1` reads back as is.
const fn container(
    id: &'static str,
    label: &'static str,
    extensions: &'static [&'static str],
) -> FormatAssocGroup {
    FormatAssocGroup {
        id,
        label,
        prog_id: "AnvilZip.container",
        description: "AnvilZip Container Archive",
        extensions,
        extra: true,
        default_selected: false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ContextMenuItemSpec {
    pub id: &'static str,
    pub subkey: &'static str,
    pub label: &'static str,
    pub flag: &'static str,
    pub for_files: bool,
    pub for_dirs: bool,
    pub archive_only: bool,
    pub default_enabled: bool,
}

pub const CONTEXT_MENU_ITEMS: &[ContextMenuItemSpec] = &[
    ContextMenuItemSpec {
        id: "open",
        subkey: "01open",
        label: "Open in AnvilZip",
        flag: "--open",
        for_files: true,
        for_dirs: true,
        archive_only: false,
        default_enabled: true,
    },
    ContextMenuItemSpec {
        id: "extract_here",
        subkey: "02extracthere",
        label: "Extract Here",
        flag: "--extract-here",
        for_files: true,
        for_dirs: false,
        archive_only: true,
        default_enabled: true,
    },
    ContextMenuItemSpec {
        id: "extract_to_subdir",
        subkey: "03extractsubdir",
        label: "Extract to subfolder",
        flag: "--extract-to-subdir",
        for_files: true,
        for_dirs: false,
        archive_only: true,
        default_enabled: true,
    },
    ContextMenuItemSpec {
        id: "extract_to",
        subkey: "04extractto",
        label: "Extract to...",
        flag: "--extract-to",
        for_files: true,
        for_dirs: false,
        archive_only: true,
        default_enabled: true,
    },
    ContextMenuItemSpec {
        id: "add",
        subkey: "05add",
        label: "Add to archive...",
        flag: "--add",
        for_files: true,
        for_dirs: true,
        archive_only: false,
        default_enabled: true,
    },
    ContextMenuItemSpec {
        id: "quick_zip",
        subkey: "06quickzip",
        label: "Quick ZIP archive",
        flag: "--quick-zip",
        for_files: true,
        for_dirs: true,
        archive_only: false,
        default_enabled: true,
    },
    ContextMenuItemSpec {
        id: "test",
        subkey: "07test",
        label: "Test archive",
        flag: "--test",
        for_files: true,
        for_dirs: false,
        archive_only: true,
        default_enabled: false,
    },
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct IntegrationConfig {
    pub associated_formats: BTreeSet<String>,
    pub desktop_shortcut: bool,
    pub start_menu_shortcut: bool,
    pub add_to_path: bool,
    pub context_menu_enabled: bool,
    pub context_menu_items: BTreeSet<String>,
    /// Extensions of the selected formats whose current registration is left alone. `AnvilZip`
    /// is still registered for them, so it stays available under "Open with".
    pub kept_extensions: BTreeSet<&'static str>,
}

/// An extension that `AnvilZip` does not open by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnownedExtension {
    pub extension: &'static str,
    /// The other app set up for it, if there is one.
    pub holder: Option<String>,
}

/// Lists the extensions of `formats` that `AnvilZip` does not open by default.
#[must_use]
#[cfg_attr(not(windows), allow(unused_variables))]
pub fn unowned_extensions(formats: &BTreeSet<String>) -> Vec<UnownedExtension> {
    #[cfg(windows)]
    {
        windows::unowned_extensions(formats)
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

impl IntegrationConfig {
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn recommended_defaults() -> Self {
        Self {
            associated_formats: FORMAT_ASSOC_GROUPS
                .iter()
                .filter(|g| g.default_selected)
                .map(|g| g.id.to_owned())
                .collect(),
            desktop_shortcut: false,
            start_menu_shortcut: true,
            add_to_path: false,
            context_menu_enabled: true,
            context_menu_items: CONTEXT_MENU_ITEMS
                .iter()
                .filter(|item| item.default_enabled)
                .map(|item| item.id.to_owned())
                .collect(),
            kept_extensions: BTreeSet::new(),
        }
    }

    pub fn select_all_formats(&mut self) {
        self.associated_formats = FORMAT_ASSOC_GROUPS
            .iter()
            .filter(|g| format_supported(g))
            .map(|g| g.id.to_owned())
            .collect();
    }

    pub fn clear_all_formats(&mut self) {
        self.associated_formats.clear();
    }

    #[must_use]
    pub fn is_any_enabled(&self) -> bool {
        !self.associated_formats.is_empty()
            || self.desktop_shortcut
            || self.start_menu_shortcut
            || self.add_to_path
            || (self.context_menu_enabled && !self.context_menu_items.is_empty())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrationApplyReport {
    pub associated_count: usize,
    pub context_menu_count: usize,
    pub path_changed: bool,
}

#[must_use]
pub const fn integration_supported() -> bool {
    cfg!(any(windows, target_os = "linux"))
}

/// Whether this system has a way to make `AnvilZip` the default for `group`. Linux does it by
/// MIME type, which not every extension has.
#[must_use]
pub fn format_supported(group: &FormatAssocGroup) -> bool {
    !cfg!(target_os = "linux") || !mime_types(group.id).is_empty()
}

/// Whether the file manager menus belong to an installed package, so they are not a per-user
/// setting of this program.
#[must_use]
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn menus_come_with_package(exe_path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        match linux::Session::from_env(exe_path) {
            Ok(session) => session.packaged,
            Err(err) => {
                tracing::warn!(error = %err, "failed to inspect the Linux session");
                false
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Writes what a Linux package installs besides the programs and the icon below `prefix`, for
/// programs installed at `exec`.
///
/// # Errors
///
/// Returns an error if a file cannot be written.
pub fn write_package_files(prefix: &Path, exec: &str) -> Result<()> {
    for file in package_files(exec) {
        linux::write_replacing(
            &prefix.join(&file.relative_path),
            file.contents.as_bytes(),
            file.executable,
        )?;
    }
    Ok(())
}

/// Containers that can be opened and extracted but are never offered as default associations.
const BROWSE_ONLY_EXTENSIONS: &[&str] = &[".cab", ".iso", ".age"];

/// Builds a Windows Shell AQS `AppliesTo` expression matching every extension in
/// [`FORMAT_ASSOC_GROUPS`] plus the browse-only containers.
#[must_use]
pub fn archive_applies_to_aqs() -> String {
    let mut expr = String::new();
    let associated = FORMAT_ASSOC_GROUPS.iter().flat_map(|g| g.extensions);
    for ext in associated.chain(BROWSE_ONLY_EXTENSIONS) {
        if !expr.is_empty() {
            expr.push_str(" OR ");
        }
        // Quote each extension so AQS does not tokenize `.7z` as `.7` + `z`.
        expr.push_str("System.FileExtension:=\"");
        expr.push_str(ext);
        expr.push('"');
    }
    expr
}

/// Queries the current per-user OS integration state for `exe_path`.
///
/// # Errors
///
/// Returns an error if `exe_path` is invalid or reading OS integration state fails.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(unused_variables))]
pub fn query_integration_state(exe_path: &Path) -> Result<IntegrationConfig> {
    #[cfg(windows)]
    {
        windows::query_integration_state(exe_path)
    }
    #[cfg(target_os = "linux")]
    {
        linux::Session::from_env(exe_path)?.query()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(IntegrationConfig::empty())
    }
}

/// Applies the desired per-user OS integration state for `exe_path`.
///
/// # Errors
///
/// Returns an error if `exe_path` fails validation, OS integration is unsupported on this platform,
/// or updating registry keys / shortcuts / `PATH` fails.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(unused_variables))]
pub fn apply_integration(
    exe_path: &Path,
    config: &IntegrationConfig,
) -> Result<IntegrationApplyReport> {
    #[cfg(windows)]
    {
        windows::apply_integration(exe_path, config)
    }
    #[cfg(target_os = "linux")]
    {
        linux::Session::from_env(exe_path)?.apply(config)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "system integration is not supported on this platform",
        )))
    }
}

/// Removes all per-user AnvilZip file associations, shortcuts, context menu items, and `PATH` entries.
///
/// # Errors
///
/// Returns an error if `exe_path` fails validation, OS integration is unsupported on this platform,
/// or cleanup fails.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(unused_variables))]
pub fn remove_all_integration(exe_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows::remove_all_integration(exe_path)
    }
    #[cfg(target_os = "linux")]
    {
        linux::Session::from_env(exe_path)?.remove_all()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "system integration is not supported on this platform",
        )))
    }
}

/// Validates and normalizes `exe_path` before embedding it in Windows registry commands.
///
/// Strips `\\?\` / `\\?\UNC\` verbatim prefixes and rejects empty paths or command-injection
/// characters (`"`, `\0`, `\r`, `\n`).
///
/// # Errors
///
/// Returns `AnvilZipError::Io(InvalidInput)` if the path is non-UTF-8, empty, or contains forbidden characters.
pub fn validate_exe_path_for_registry(exe_path: &Path) -> Result<String> {
    let raw = exe_path.to_str().ok_or_else(|| {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path must be valid UTF-8",
        ))
    })?;
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    };
    if stripped.trim().is_empty() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path must not be empty",
        )));
    }
    if stripped
        .bytes()
        .any(|b| matches!(b, b'"' | 0 | b'\r' | b'\n'))
    {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path contains forbidden registry command characters",
        )));
    }
    Ok(stripped)
}

#[must_use]
pub fn normalize_path_segment(segment: &str) -> &str {
    let mut s = segment.trim();
    while s.len() > 1 && (s.ends_with('\\') || s.ends_with('/')) {
        if s.len() == 3 && s.as_bytes()[1] == b':' && s.as_bytes()[0].is_ascii_alphabetic() {
            break;
        }
        s = &s[..s.len() - 1];
    }
    s
}

#[must_use]
pub fn path_contains_dir(path_value: &str, dir: &str) -> bool {
    let norm = normalize_path_segment(dir);
    if norm.is_empty() {
        return false;
    }
    path_value
        .split(';')
        .any(|seg| normalize_path_segment(seg).eq_ignore_ascii_case(norm))
}

#[must_use]
pub fn add_dir_to_path_value(path_value: &str, dir: &str) -> (String, bool) {
    let norm = normalize_path_segment(dir);
    if norm.is_empty() || path_contains_dir(path_value, norm) {
        return (path_value.to_owned(), false);
    }
    if path_value.is_empty() {
        (norm.to_owned(), true)
    } else if path_value.ends_with(';') {
        (format!("{path_value}{norm};"), true)
    } else {
        (format!("{path_value};{norm}"), true)
    }
}

#[must_use]
pub fn remove_dir_from_path_value(path_value: &str, dir: &str) -> (String, bool) {
    let norm = normalize_path_segment(dir);
    if norm.is_empty() {
        return (path_value.to_owned(), false);
    }
    let has_trailing_sep = path_value.ends_with(';');
    let body = path_value.strip_suffix(';').unwrap_or(path_value);
    if body.is_empty() {
        return (path_value.to_owned(), false);
    }
    let mut kept = Vec::new();
    let mut changed = false;
    for seg in body.split(';') {
        if normalize_path_segment(seg).eq_ignore_ascii_case(norm) {
            changed = true;
        } else {
            kept.push(seg);
        }
    }
    if !changed {
        return (path_value.to_owned(), false);
    }
    let mut updated = kept.join(";");
    if has_trailing_sep && !updated.is_empty() {
        updated.push(';');
    }
    (updated, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn static_tables_have_unique_ids_and_valid_defaults() {
        let mut group_ids = HashSet::new();
        let mut prog_ids = HashSet::new();
        let mut exts = HashSet::new();
        for g in FORMAT_ASSOC_GROUPS {
            assert!(group_ids.insert(g.id), "duplicate group id {}", g.id);
            if !g.extra {
                assert!(
                    prog_ids.insert(g.prog_id),
                    "duplicate prog_id {}",
                    g.prog_id
                );
            }
            assert!(!g.extensions.is_empty(), "empty extensions for {}", g.id);
            for ext in g.extensions {
                assert!(ext.starts_with('.'), "extension must start with dot: {ext}");
                assert!(exts.insert(*ext), "duplicate extension {ext}");
            }
        }
        assert_eq!(FORMAT_ASSOC_GROUPS.len(), 25);

        let containers: Vec<&FormatAssocGroup> =
            FORMAT_ASSOC_GROUPS.iter().filter(|g| g.extra).collect();
        assert_eq!(
            containers
                .iter()
                .flat_map(|g| g.extensions.iter().copied())
                .collect::<Vec<_>>(),
            [
                ".jar", ".war", ".ear", ".apk", ".aab", ".ipa", ".xpi", ".crx", ".whl", ".nupkg",
                ".vsix", ".cbz", ".cb7", ".cbr", ".pk3", ".pk4", ".love",
            ]
        );
        for g in containers {
            assert_eq!(g.extensions, [format!(".{}", g.id)]);
            assert_eq!(g.label, g.extensions[0]);
            assert_eq!(g.prog_id, "AnvilZip.container");
            assert_eq!(g.description, "AnvilZip Container Archive");
            assert!(!g.default_selected);
        }
        assert!(!prog_ids.contains("AnvilZip.container"));

        let mut menu_ids = HashSet::new();
        let mut subkeys = HashSet::new();
        for item in CONTEXT_MENU_ITEMS {
            assert!(menu_ids.insert(item.id), "duplicate menu id {}", item.id);
            assert!(
                subkeys.insert(item.subkey),
                "duplicate subkey {}",
                item.subkey
            );
            assert!(item.flag.starts_with("--"));
            assert!(item.for_files || item.for_dirs);
        }
        assert_eq!(CONTEXT_MENU_ITEMS.len(), 7);
    }

    #[test]
    fn config_helpers_work_as_expected() {
        let empty = IntegrationConfig::empty();
        assert!(!empty.is_any_enabled());

        let mut cfg = IntegrationConfig::recommended_defaults();
        assert!(cfg.is_any_enabled());
        assert!(cfg.associated_formats.contains("zip"));
        assert!(!cfg.associated_formats.contains("jar"));
        assert!(cfg.context_menu_enabled);
        assert!(cfg.context_menu_items.contains("open"));
        assert!(!cfg.context_menu_items.contains("test"));

        cfg.select_all_formats();
        let supported = FORMAT_ASSOC_GROUPS.iter().filter(|g| format_supported(g));
        assert_eq!(cfg.associated_formats.len(), supported.count());
        cfg.clear_all_formats();
        assert!(cfg.associated_formats.is_empty());
    }

    #[test]
    fn validate_exe_path_strips_verbatim_and_rejects_injection_chars() {
        assert_eq!(
            validate_exe_path_for_registry(Path::new(
                r"\\?\C:\Program Files\AnvilZip\anvilzip.exe"
            ))
            .expect("valid verbatim path"),
            r"C:\Program Files\AnvilZip\anvilzip.exe"
        );
        assert_eq!(
            validate_exe_path_for_registry(Path::new(r"\\?\UNC\server\share\anvilzip.exe"))
                .expect("valid UNC verbatim path"),
            r"\\server\share\anvilzip.exe"
        );
        for bad in [
            "",
            "   ",
            r#"C:\evil" --flag\anvilzip.exe"#,
            "C:\\bad\npath\\anvilzip.exe",
            "C:\\bad\rpath\\anvilzip.exe",
            "C:\\bad\0path\\anvilzip.exe",
        ] {
            assert!(
                validate_exe_path_for_registry(Path::new(bad)).is_err(),
                "expected `{bad:?}` to be rejected"
            );
        }
    }

    #[test]
    fn path_helpers_handle_case_trailing_semicolons_duplicates_and_last_segment() {
        assert_eq!(normalize_path_segment(r" C:\AnvilZip\ "), r"C:\AnvilZip");
        assert_eq!(normalize_path_segment(r"C:\"), r"C:\");
        assert_eq!(normalize_path_segment(r"C:\\\"), r"C:\");

        assert!(path_contains_dir(
            r"C:\Windows;C:\AnvilZip\",
            r"c:\anvilzip"
        ));
        assert!(!path_contains_dir(
            r"C:\Windows;C:\AnvilZipExtra",
            r"C:\AnvilZip"
        ));
        assert!(!path_contains_dir("", r"C:\AnvilZip"));

        assert_eq!(
            add_dir_to_path_value("", r"C:\AnvilZip\"),
            (r"C:\AnvilZip".to_owned(), true)
        );
        assert_eq!(
            add_dir_to_path_value(r"C:\Tools;", r"C:\AnvilZip"),
            (r"C:\Tools;C:\AnvilZip;".to_owned(), true)
        );
        assert_eq!(
            add_dir_to_path_value(r"C:\Tools;c:\anvilzip\", r"C:\AnvilZip"),
            (r"C:\Tools;c:\anvilzip\".to_owned(), false)
        );

        assert_eq!(
            remove_dir_from_path_value(r"C:\Tools;C:\AnvilZip;c:\anvilzip\;", r"C:\AnvilZip"),
            (r"C:\Tools;".to_owned(), true)
        );
        assert_eq!(
            remove_dir_from_path_value(r"C:\AnvilZip;", r"C:\AnvilZip"),
            (String::new(), true)
        );
        assert_eq!(
            remove_dir_from_path_value(r"C:\AnvilZip", r"C:\AnvilZip"),
            (String::new(), true)
        );
        assert_eq!(
            remove_dir_from_path_value(r"C:\Tools;C:\Other", r"C:\AnvilZip"),
            (r"C:\Tools;C:\Other".to_owned(), false)
        );
    }

    #[test]
    fn archive_only_flags_and_aqs_expression_cover_all_associated_extensions() {
        let archive_only_ids: HashSet<&str> = CONTEXT_MENU_ITEMS
            .iter()
            .filter(|item| item.archive_only)
            .map(|item| item.id)
            .collect();
        let expected_archive_only: HashSet<&str> =
            ["extract_here", "extract_to_subdir", "extract_to", "test"]
                .into_iter()
                .collect();
        assert_eq!(archive_only_ids, expected_archive_only);
        for item in CONTEXT_MENU_ITEMS {
            if item.archive_only {
                assert!(item.for_files && !item.for_dirs);
            }
        }

        let aqs = archive_applies_to_aqs();
        let tokens: Vec<&str> = aqs.split(" OR ").collect();
        let expected_count: usize = FORMAT_ASSOC_GROUPS
            .iter()
            .map(|group| group.extensions.len())
            .sum();
        assert_eq!(tokens.len(), expected_count + BROWSE_ONLY_EXTENSIONS.len());

        let mut seen = HashSet::new();
        for token in &tokens {
            assert_ne!(*token, "");
            assert!(
                token.starts_with("System.FileExtension:=\".") && token.ends_with('"'),
                "unexpected AQS token: {token}"
            );
            assert!(seen.insert(*token), "duplicate AQS token: {token}");
        }
        assert!(seen.contains("System.FileExtension:=\".7z\""));
        assert!(seen.contains("System.FileExtension:=\".cab\""));
        assert!(seen.contains("System.FileExtension:=\".iso\""));
        assert!(seen.contains("System.FileExtension:=\".age\""));
        let associated = FORMAT_ASSOC_GROUPS.iter().flat_map(|g| g.extensions);
        assert!(
            associated
                .into_iter()
                .all(|ext| !BROWSE_ONLY_EXTENSIONS.contains(ext))
        );
        assert!(seen.contains("System.FileExtension:=\".zip\""));
        for group in FORMAT_ASSOC_GROUPS {
            for ext in group.extensions {
                let expected = format!("System.FileExtension:=\"{ext}\"");
                assert!(
                    seen.contains(expected.as_str()),
                    "missing extension {ext} in AQS"
                );
            }
        }
    }
}
