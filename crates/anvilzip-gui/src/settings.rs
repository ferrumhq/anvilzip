use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anvilzip_guard::ConflictPolicy;
use anvilzip_types::ArchiveFormat;
use serde::{Deserialize, Serialize};
use tracing::warn;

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
    pub allow_degraded_sandbox: bool,
    /// `None` until the switch in `Settings` is touched; Setup's choice applies meanwhile.
    pub check_updates: Option<bool>,
    pub last_update_check: u64,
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
            allow_degraded_sandbox: false,
            check_updates: None,
            last_update_check: 0,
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
            allow_degraded_sandbox: true,
            check_updates: Some(false),
            last_update_check: 42,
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

        // A partial gui.json from an older build must deserialize cleanly.
        let legacy_json = r#"{"theme_mode":"dark","compact_rows":true}"#;
        fs::write(&path, legacy_json).expect("write legacy json");
        let loaded = GuiSettings::load_from(&path);
        assert_eq!(loaded.theme_mode, ThemeMode::Dark);
        assert!(loaded.compact_rows);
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
    fn retired_keys_in_an_old_file_keep_the_other_settings() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("gui.json");
        let old = r#"{
            "theme_mode": "dark",
            "scroll_speed": 6,
            "strict_extract_quotas": true,
            "propagate_motw": false,
            "extract_history": ["/tmp/out"]
        }"#;
        fs::write(&path, old).expect("write old settings");

        assert_eq!(
            GuiSettings::load_from(&path),
            GuiSettings {
                theme_mode: ThemeMode::Dark,
                scroll_speed: 6,
                strict_extract_quotas: true,
                ..GuiSettings::default()
            }
        );
    }
}
