use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_guard::ConflictPolicy;
use anvilzip_types::ArchiveFormat;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::fs_model::display_clean_path;

pub const MAX_EXTRACT_HISTORY: usize = 10;

/// What the OS calls the place deleted files go to.
pub const TRASH_NAME: &str = if cfg!(windows) {
    "Recycle Bin"
} else {
    "Trash"
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolbarStyle {
    #[default]
    LabelsBelow,
    LabelsBeside,
    IconsOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultArchiveFormat {
    #[default]
    Zip,
    SevenZ,
    TarZst,
    Tar,
}

impl DefaultArchiveFormat {
    #[must_use]
    pub const fn to_archive_format(self) -> ArchiveFormat {
        match self {
            Self::Zip => ArchiveFormat::Zip,
            Self::SevenZ => ArchiveFormat::SevenZ,
            Self::TarZst => ArchiveFormat::TarZst,
            Self::Tar => ArchiveFormat::Tar,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultConflictPolicy {
    #[default]
    #[serde(alias = "fail")]
    Ask,
    Skip,
    Overwrite,
}

impl DefaultConflictPolicy {
    #[must_use]
    pub const fn to_guard_policy(self) -> ConflictPolicy {
        match self {
            Self::Ask => ConflictPolicy::Ask,
            Self::Skip => ConflictPolicy::Skip,
            Self::Overwrite => ConflictPolicy::Overwrite,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultCompressionLevel {
    Store,
    Fast,
    #[default]
    Normal,
    Maximum,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct GuiSettings {
    pub theme_mode: ThemeMode,
    pub use_system_accent: bool,
    pub toolbar_style: ToolbarStyle,
    pub compact_rows: bool,
    pub scroll_speed: u8,
    pub show_hidden_files: bool,
    pub auto_folder_sizes: bool,
    pub confirm_delete: bool,
    pub delete_to_trash: bool,
    pub default_archive_format: DefaultArchiveFormat,
    pub default_compression_level: DefaultCompressionLevel,
    pub default_threads: usize,
    pub default_test_after_pack: bool,
    pub default_conflict_policy: DefaultConflictPolicy,
    pub open_destination_after_extract: bool,
    /// Pre-filled in the Extract dialog only; `None` offers the folder of the archive.
    pub default_extract_dir: Option<PathBuf>,
    pub delete_archive_after_extract: bool,
    pub strict_extract_quotas: bool,
    pub propagate_motw: bool,
    pub allow_degraded_sandbox: bool,
    pub extract_history: Vec<String>,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            use_system_accent: true,
            toolbar_style: ToolbarStyle::LabelsBelow,
            compact_rows: false,
            scroll_speed: 3,
            show_hidden_files: true,
            auto_folder_sizes: false,
            confirm_delete: true,
            delete_to_trash: true,
            default_archive_format: DefaultArchiveFormat::Zip,
            default_compression_level: DefaultCompressionLevel::Normal,
            default_threads: 0,
            default_test_after_pack: false,
            default_conflict_policy: DefaultConflictPolicy::Ask,
            open_destination_after_extract: false,
            default_extract_dir: None,
            delete_archive_after_extract: false,
            strict_extract_quotas: false,
            propagate_motw: true,
            allow_degraded_sandbox: false,
            extract_history: Vec::new(),
        }
    }
}

impl GuiSettings {
    #[must_use]
    pub fn config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|dir| dir.join("anvilzip").join("gui.json"))
    }

    #[must_use]
    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            warn!("could not resolve OS config directory; using default GUI settings");
            return Self::default();
        };
        Self::load_from(&path)
    }

    #[must_use]
    pub fn load_from(path: &Path) -> Self {
        let raw = match fs::read_to_string(path) {
            Ok(data) => data,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to read GUI settings; using defaults");
                return Self::default();
            }
        };

        let json = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        match serde_json::from_str(json) {
            Ok(settings) => settings,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to parse GUI settings; using defaults");
                Self::default()
            }
        }
    }

    pub fn record_extract_destination(&mut self, dir: &Path) {
        let cleaned = normalize_history_entry(&display_clean_path(dir));
        if cleaned.is_empty() {
            return;
        }
        self.extract_history.retain(|existing| {
            let norm = normalize_history_entry(existing);
            #[cfg(windows)]
            {
                !norm.eq_ignore_ascii_case(&cleaned)
            }
            #[cfg(not(windows))]
            {
                norm != cleaned
            }
        });
        self.extract_history.insert(0, cleaned);
        self.extract_history.truncate(MAX_EXTRACT_HISTORY);
    }

    pub fn save(&self) {
        let Some(path) = Self::config_path() else {
            warn!("could not resolve OS config directory; skipping GUI settings save");
            return;
        };
        if let Err(err) = self.save_to(&path) {
            warn!(path = %path.display(), error = %err, "failed to save GUI settings");
        }
    }

    /// Serializes settings as pretty JSON and writes them to `path`, creating parent directories.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating parent directories, serializing, or writing fails.
    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        fs::write(path, json)
    }
}

fn normalize_history_entry(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "/" {
        return "/".to_owned();
    }
    #[cfg(windows)]
    {
        let bytes = trimmed.as_bytes();
        if bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return format!("{}:\\", char::from(bytes[0]));
        }
    }
    trimmed.trim_end_matches(['\\', '/']).to_owned()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn roundtrip_and_missing_file_defaults() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("anvilzip").join("gui.json");

        assert_eq!(GuiSettings::load_from(&path), GuiSettings::default());

        let custom = GuiSettings {
            theme_mode: ThemeMode::Dark,
            use_system_accent: false,
            toolbar_style: ToolbarStyle::IconsOnly,
            compact_rows: true,
            scroll_speed: 6,
            show_hidden_files: false,
            auto_folder_sizes: false,
            confirm_delete: false,
            delete_to_trash: false,
            default_archive_format: DefaultArchiveFormat::SevenZ,
            default_compression_level: DefaultCompressionLevel::Maximum,
            default_threads: 4,
            default_test_after_pack: true,
            default_conflict_policy: DefaultConflictPolicy::Overwrite,
            open_destination_after_extract: true,
            default_extract_dir: Some(PathBuf::from("/tmp/default")),
            delete_archive_after_extract: true,
            strict_extract_quotas: true,
            propagate_motw: false,
            allow_degraded_sandbox: true,
            extract_history: vec!["/tmp/out".to_owned()],
        };
        custom.save_to(&path).expect("save settings");
        assert_eq!(GuiSettings::load_from(&path), custom);

        fs::write(&path, "{not valid json").expect("write invalid json");
        assert_eq!(GuiSettings::load_from(&path), GuiSettings::default());

        let with_bom = format!(
            "\u{FEFF}{}",
            serde_json::to_string_pretty(&custom).expect("serialize custom")
        );
        fs::write(&path, with_bom).expect("write bom json");
        assert_eq!(GuiSettings::load_from(&path), custom);

        // Legacy gui.json without extract_history must deserialize cleanly.
        let legacy_json = r#"{"theme_mode":"dark","compact_rows":true}"#;
        fs::write(&path, legacy_json).expect("write legacy json");
        let loaded = GuiSettings::load_from(&path);
        assert_eq!(loaded.theme_mode, ThemeMode::Dark);
        assert!(loaded.compact_rows);
        assert_eq!(loaded.extract_history, Vec::<String>::new());
        assert_eq!(
            loaded.default_compression_level,
            DefaultCompressionLevel::Normal
        );
        assert_eq!(loaded.default_extract_dir, None);
        assert!(!loaded.delete_archive_after_extract);

        fs::write(&path, r#"{"default_conflict_policy":"fail"}"#).expect("write legacy policy");
        assert_eq!(
            GuiSettings::load_from(&path).default_conflict_policy,
            DefaultConflictPolicy::Ask
        );

        let tar_json = serde_json::to_string(&DefaultArchiveFormat::Tar).expect("serialize tar");
        assert_eq!(tar_json, "\"tar\"");
        let parsed_tar: DefaultArchiveFormat =
            serde_json::from_str(&tar_json).expect("deserialize tar");
        assert_eq!(parsed_tar, DefaultArchiveFormat::Tar);
        assert_eq!(parsed_tar.to_archive_format(), ArchiveFormat::Tar);
    }

    #[test]
    fn extract_history_keeps_mru_order_deduplicates_and_caps_at_ten() {
        let mut settings = GuiSettings::default();
        for i in 0..15 {
            settings.record_extract_destination(&PathBuf::from(format!("/out/dir_{i}")));
        }
        assert_eq!(settings.extract_history.len(), MAX_EXTRACT_HISTORY);
        assert_eq!(settings.extract_history[0], "/out/dir_14");
        assert_eq!(settings.extract_history[9], "/out/dir_5");

        settings.record_extract_destination(Path::new("/out/dir_7/"));
        assert_eq!(settings.extract_history.len(), MAX_EXTRACT_HISTORY);
        assert_eq!(settings.extract_history[0], "/out/dir_7");
        assert_eq!(
            settings
                .extract_history
                .iter()
                .filter(|p| p.as_str() == "/out/dir_7")
                .count(),
            1
        );

        #[cfg(windows)]
        {
            settings.record_extract_destination(Path::new(r"C:\Extract\Target"));
            settings.record_extract_destination(Path::new(r"c:\extract\target\"));
            assert_eq!(settings.extract_history[0], r"c:\extract\target");
            assert_eq!(
                settings
                    .extract_history
                    .iter()
                    .filter(|p| p.eq_ignore_ascii_case(r"C:\Extract\Target"))
                    .count(),
                1
            );
        }
    }
}
