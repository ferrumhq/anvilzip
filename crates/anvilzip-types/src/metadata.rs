use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::path::SafeRelativePath;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    Tar,
    TarZst,
    TarGz,
    TarXz,
    TarBz2,
    Zst,
    Gz,
    Xz,
    Bz2,
    Rar,
    Cab,
    Iso,
    Pe,
}

const ZIP_CONTAINER_EXTENSIONS: &[&str] = &[
    "zip", "zipx", "jar", "war", "ear", "apk", "aab", "ipa", "whl", "nupkg", "vsix", "xpi", "crx",
    "epub", "docx", "xlsx", "pptx", "odt", "ods", "odp", "cbz", "love", "pk3", "pk4",
];

const SEVEN_Z_CONTAINER_EXTENSIONS: &[&str] = &["7z", "cb7"];

const RAR_CONTAINER_EXTENSIONS: &[&str] = &["rar", "cbr", "r00"];

const COMPOUND_TAR_SUFFIXES: &[&str] = &[".tar.zst", ".tar.gz", ".tar.xz", ".tar.bz2"];

/// Password-protected tar archives: the tar stream inside an `age` envelope.
const ENCRYPTED_TAR_SUFFIXES: &[(&str, ArchiveFormat)] = &[
    (".tar.age", ArchiveFormat::Tar),
    (".tar.zst.age", ArchiveFormat::TarZst),
    (".tar.gz.age", ArchiveFormat::TarGz),
    (".tar.xz.age", ArchiveFormat::TarXz),
    (".tar.bz2.age", ArchiveFormat::TarBz2),
];

/// Removes `suffix` ignoring ASCII case, only if something is left.
fn strip_suffix_ignore_case<'a>(file_name: &'a str, suffix: &str) -> Option<&'a str> {
    let prefix_len = file_name.len().checked_sub(suffix.len())?;
    (prefix_len > 0
        && file_name.is_char_boundary(prefix_len)
        && file_name[prefix_len..].eq_ignore_ascii_case(suffix))
    .then(|| &file_name[..prefix_len])
}

/// Strips a compound tar archive suffix (`.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, each
/// optionally followed by `.age`, or `.tar.age`) or a single trailing extension from
/// `file_name` without allocating.
#[must_use]
pub fn strip_archive_suffix(file_name: &str) -> &str {
    let suffixes = ENCRYPTED_TAR_SUFFIXES
        .iter()
        .map(|&(suffix, _)| suffix)
        .chain(COMPOUND_TAR_SUFFIXES.iter().copied());
    for suffix in suffixes {
        if let Some(stem) = strip_suffix_ignore_case(file_name, suffix) {
            return stem;
        }
    }
    if let Some((stem, ext)) = file_name.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
    {
        return stem;
    }
    file_name
}

impl ArchiveFormat {
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;

        if ext.eq_ignore_ascii_case("age") {
            let name = path.file_name()?.to_str()?;
            return ENCRYPTED_TAR_SUFFIXES
                .iter()
                .find(|(suffix, _)| strip_suffix_ignore_case(name, suffix).is_some())
                .map(|&(_, format)| format);
        }
        if ext.eq_ignore_ascii_case("tzst") {
            return Some(Self::TarZst);
        }
        if ext.eq_ignore_ascii_case("tgz") || ext.eq_ignore_ascii_case("taz") {
            return Some(Self::TarGz);
        }
        if ext.eq_ignore_ascii_case("txz") {
            return Some(Self::TarXz);
        }
        if ext.eq_ignore_ascii_case("tbz2")
            || ext.eq_ignore_ascii_case("tbz")
            || ext.eq_ignore_ascii_case("tz2")
        {
            return Some(Self::TarBz2);
        }
        if ext.eq_ignore_ascii_case("tar") {
            return Some(Self::Tar);
        }
        if ext.eq_ignore_ascii_case("cab") {
            return Some(Self::Cab);
        }
        if ext.eq_ignore_ascii_case("iso") {
            return Some(Self::Iso);
        }
        if SEVEN_Z_CONTAINER_EXTENSIONS
            .iter()
            .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        {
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

        if ext.eq_ignore_ascii_case("zst") {
            return Some(if is_tar { Self::TarZst } else { Self::Zst });
        }
        if ext.eq_ignore_ascii_case("gz") {
            return Some(if is_tar { Self::TarGz } else { Self::Gz });
        }
        if ext.eq_ignore_ascii_case("xz") {
            return Some(if is_tar { Self::TarXz } else { Self::Xz });
        }
        if ext.eq_ignore_ascii_case("bz2") {
            return Some(if is_tar { Self::TarBz2 } else { Self::Bz2 });
        }

        None
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Tar => "tar",
            Self::TarZst => "tar.zst",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::TarBz2 => "tar.bz2",
            Self::Zst => "zst",
            Self::Gz => "gz",
            Self::Xz => "xz",
            Self::Bz2 => "bz2",
            Self::Rar => "rar",
            Self::Cab => "cab",
            Self::Iso => "iso",
            Self::Pe => "exe",
        }
    }

    #[must_use]
    pub const fn supports_creation(self) -> bool {
        matches!(
            self,
            Self::Zip
                | Self::SevenZ
                | Self::Tar
                | Self::TarZst
                | Self::TarGz
                | Self::TarXz
                | Self::TarBz2
        )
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
    Bzip2,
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

    use super::{ArchiveFormat, strip_archive_suffix};

    #[test]
    fn from_path_recognizes_container_aliases_and_single_streams() {
        for ext in [
            "zip", "ZIP", "zipx", "jar", "war", "ear", "apk", "APK", "aab", "ipa", "whl", "nupkg",
            "vsix", "xpi", "crx", "epub", "docx", "Docx", "xlsx", "pptx", "odt", "ods", "odp",
            "cbz", "love", "pk3", "pk4",
        ] {
            let name = format!("package.{ext}");
            assert_eq!(
                ArchiveFormat::from_path(Path::new(&name)),
                Some(ArchiveFormat::Zip),
                "expected Zip for {name}"
            );
        }

        for ext in ["7z", "7Z", "cb7", "CB7"] {
            let name = format!("archive.{ext}");
            assert_eq!(
                ArchiveFormat::from_path(Path::new(&name)),
                Some(ArchiveFormat::SevenZ),
                "expected SevenZ for {name}"
            );
        }

        for ext in ["rar", "RAR", "cbr", "CBR", "r00", "R00"] {
            let name = format!("comic.{ext}");
            assert_eq!(
                ArchiveFormat::from_path(Path::new(&name)),
                Some(ArchiveFormat::Rar),
                "expected Rar for {name}"
            );
        }

        for (name, expected) in [
            ("a.tar", ArchiveFormat::Tar),
            ("a.TAR", ArchiveFormat::Tar),
            ("a.tar.zst", ArchiveFormat::TarZst),
            ("a.tzst", ArchiveFormat::TarZst),
            ("a.tar.gz", ArchiveFormat::TarGz),
            ("a.tgz", ArchiveFormat::TarGz),
            ("a.taz", ArchiveFormat::TarGz),
            ("a.tar.xz", ArchiveFormat::TarXz),
            ("a.txz", ArchiveFormat::TarXz),
            ("a.tar.bz2", ArchiveFormat::TarBz2),
            ("a.tbz2", ArchiveFormat::TarBz2),
            ("a.tbz", ArchiveFormat::TarBz2),
            ("a.tz2", ArchiveFormat::TarBz2),
            ("dump.sql.gz", ArchiveFormat::Gz),
            ("log.bz2", ArchiveFormat::Bz2),
            ("image.xz", ArchiveFormat::Xz),
            ("blob.zst", ArchiveFormat::Zst),
        ] {
            assert_eq!(
                ArchiveFormat::from_path(Path::new(name)),
                Some(expected),
                "expected {expected:?} for {name}"
            );
        }

        for binary in ["app.exe", "APP.EXE", "lib.dll", "driver.sys", "plugin.ocx"] {
            assert_eq!(
                ArchiveFormat::from_path(Path::new(binary)),
                None,
                "expected None for {binary}"
            );
        }
    }

    #[test]
    fn password_protected_tar_names_resolve_to_the_inner_format() {
        for (name, expected) in [
            ("a.tar.age", Some(ArchiveFormat::Tar)),
            ("a.tar.zst.age", Some(ArchiveFormat::TarZst)),
            ("a.TAR.GZ.AGE", Some(ArchiveFormat::TarGz)),
            ("a.tar.xz.age", Some(ArchiveFormat::TarXz)),
            ("a.tar.bz2.age", Some(ArchiveFormat::TarBz2)),
            ("secret.age", None),
            ("a.zip.age", None),
            (".tar.age", None),
        ] {
            assert_eq!(
                ArchiveFormat::from_path(Path::new(name)),
                expected,
                "{name}"
            );
        }
        assert_eq!(strip_archive_suffix("backup.tar.gz.age"), "backup");
        assert_eq!(strip_archive_suffix("backup.TAR.AGE"), "backup");
    }

    #[test]
    fn strip_archive_suffix_handles_compound_single_and_edge_cases() {
        assert_eq!(strip_archive_suffix("backup.tar.zst"), "backup");
        assert_eq!(strip_archive_suffix("LOGS.TAR.GZ"), "LOGS");
        assert_eq!(strip_archive_suffix("data.tar.xz"), "data");
        assert_eq!(strip_archive_suffix("pkg.TAR.BZ2"), "pkg");
        assert_eq!(strip_archive_suffix("dump.sql.gz"), "dump.sql");
        assert_eq!(strip_archive_suffix("release.zip"), "release");
        assert_eq!(strip_archive_suffix("plain"), "plain");
        assert_eq!(strip_archive_suffix(".gz"), ".gz");
        assert_eq!(strip_archive_suffix(".tar.gz"), ".tar");
    }

    #[test]
    fn format_creation_support_and_extensions() {
        assert!(ArchiveFormat::Zip.supports_creation());
        assert!(ArchiveFormat::SevenZ.supports_creation());
        assert!(ArchiveFormat::TarZst.supports_creation());
        assert!(ArchiveFormat::Tar.supports_creation());
        assert!(ArchiveFormat::TarGz.supports_creation());
        assert!(ArchiveFormat::TarXz.supports_creation());
        assert!(ArchiveFormat::TarBz2.supports_creation());
        assert!(!ArchiveFormat::Gz.supports_creation());
        assert!(!ArchiveFormat::Bz2.supports_creation());
        assert!(!ArchiveFormat::Xz.supports_creation());
        assert!(!ArchiveFormat::Zst.supports_creation());
        assert!(!ArchiveFormat::Rar.supports_creation());
        assert!(!ArchiveFormat::Pe.supports_creation());
        assert_eq!(ArchiveFormat::Tar.extension(), "tar");
        assert_eq!(ArchiveFormat::TarBz2.extension(), "tar.bz2");
        assert_eq!(ArchiveFormat::Pe.extension(), "exe");
        assert_eq!(ArchiveFormat::Pe.to_string(), "exe");
    }
}
