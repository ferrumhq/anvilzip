use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::path::SafeRelativePath;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    TarZst,
    TarGz,
    TarXz,
    Rar,
    Pe,
}

const ZIP_CONTAINER_EXTENSIONS: &[&str] = &[
    "zip", "jar", "war", "ear", "apk", "aab", "ipa", "whl", "nupkg", "vsix", "xpi", "crx", "epub",
    "docx", "xlsx", "pptx", "odt", "ods", "odp", "cbz",
];

const RAR_CONTAINER_EXTENSIONS: &[&str] = &["rar", "cbr"];

impl ArchiveFormat {
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;

        if ext.eq_ignore_ascii_case("tzst") {
            return Some(Self::TarZst);
        }
        if ext.eq_ignore_ascii_case("tgz") {
            return Some(Self::TarGz);
        }
        if ext.eq_ignore_ascii_case("txz") {
            return Some(Self::TarXz);
        }
        if ext.eq_ignore_ascii_case("7z") {
            return Some(Self::SevenZ);
        }
        if ZIP_CONTAINER_EXTENSIONS
            .iter()
            .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        {
            return Some(Self::Zip);
        }
        if RAR_CONTAINER_EXTENSIONS
            .iter()
            .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        {
            return Some(Self::Rar);
        }

        let is_tar = path
            .file_stem()
            .and_then(|stem| Path::new(stem).extension())
            .and_then(|stem_ext| stem_ext.to_str())
            .is_some_and(|stem_ext| stem_ext.eq_ignore_ascii_case("tar"));

        if is_tar {
            if ext.eq_ignore_ascii_case("zst") {
                return Some(Self::TarZst);
            }
            if ext.eq_ignore_ascii_case("gz") {
                return Some(Self::TarGz);
            }
            if ext.eq_ignore_ascii_case("xz") {
                return Some(Self::TarXz);
            }
        }

        None
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::TarZst => "tar.zst",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::Rar => "rar",
            Self::Pe => "exe",
        }
    }

    #[must_use]
    pub const fn supports_creation(self) -> bool {
        matches!(self, Self::Zip | Self::SevenZ | Self::TarZst)
    }
}

impl fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.extension())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionMethod {
    Store,
    Deflate,
    Zstd,
    Lzma2,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    Symlink { target: String },
    Hardlink { target: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMetadata {
    pub path: SafeRelativePath,
    pub kind: EntryKind,
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub method: CompressionMethod,
    pub modified_unix_secs: Option<i64>,
    pub unix_mode: Option<u32>,
    pub encrypted: bool,
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::ArchiveFormat;

    #[test]
    fn from_path_recognizes_zip_and_rar_container_aliases() {
        for ext in [
            "zip", "ZIP", "jar", "war", "ear", "apk", "APK", "aab", "ipa", "whl", "nupkg", "vsix",
            "xpi", "crx", "epub", "docx", "Docx", "xlsx", "pptx", "odt", "ods", "odp", "cbz",
        ] {
            let name = format!("package.{ext}");
            assert_eq!(
                ArchiveFormat::from_path(Path::new(&name)),
                Some(ArchiveFormat::Zip),
                "expected Zip for {name}"
            );
        }

        for ext in ["rar", "RAR", "cbr", "CBR"] {
            let name = format!("comic.{ext}");
            assert_eq!(
                ArchiveFormat::from_path(Path::new(&name)),
                Some(ArchiveFormat::Rar),
                "expected Rar for {name}"
            );
        }
    }

    #[test]
    fn from_path_preserves_existing_formats_and_excludes_pe_binaries() {
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.7z")),
            Some(ArchiveFormat::SevenZ)
        );
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.tar.zst")),
            Some(ArchiveFormat::TarZst)
        );
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.tzst")),
            Some(ArchiveFormat::TarZst)
        );
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.tar.gz")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.tgz")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.tar.xz")),
            Some(ArchiveFormat::TarXz)
        );
        assert_eq!(
            ArchiveFormat::from_path(Path::new("a.txz")),
            Some(ArchiveFormat::TarXz)
        );

        for binary in ["app.exe", "APP.EXE", "lib.dll", "driver.sys", "plugin.ocx"] {
            assert_eq!(
                ArchiveFormat::from_path(Path::new(binary)),
                None,
                "expected None for {binary}"
            );
        }
    }

    #[test]
    fn pe_format_metadata_is_read_only() {
        assert_eq!(ArchiveFormat::Pe.extension(), "exe");
        assert!(!ArchiveFormat::Pe.supports_creation());
        assert_eq!(ArchiveFormat::Pe.to_string(), "exe");
    }
}
