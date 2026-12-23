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
}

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
        if ext.eq_ignore_ascii_case("zip") {
            return Some(Self::Zip);
        }
        if ext.eq_ignore_ascii_case("7z") {
            return Some(Self::SevenZ);
        }
        if ext.eq_ignore_ascii_case("rar") {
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
