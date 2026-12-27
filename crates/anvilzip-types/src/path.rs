use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_PATH_DEPTH: usize = 128;
const MAX_CONSECUTIVE_ASCII_SPACES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum PathValidationError {
    #[error("path is empty")]
    Empty,

    #[error("path length {len} exceeds maximum of {max} bytes")]
    TooLong { len: usize, max: usize },

    #[error("path depth {depth} exceeds maximum of {max} components")]
    TooDeep { depth: usize, max: usize },

    #[error("absolute, UNC, or drive-prefixed paths are forbidden")]
    AbsoluteOrPrefixed,

    #[error("parent directory traversal (`..`) is forbidden")]
    ParentTraversal,

    #[error("control character U+{code_point:04X} is forbidden in archive paths")]
    ControlCharacter { code_point: u32 },

    #[error("NTFS Alternate Data Stream separator (`:`) is forbidden")]
    AlternateDataStream,

    #[error("forbidden filename character `{character}`")]
    ForbiddenCharacter { character: char },

    #[error("reserved Windows device name `{component}` is forbidden")]
    ReservedWindowsName { component: String },

    #[error("component `{component}` ends with a trailing dot or space")]
    TrailingDotOrSpace { component: String },

    #[error("Unicode spoofing character U+{code_point:04X} is forbidden")]
    UnicodeSpoofing { code_point: u32 },

    #[error("component `{component}` contains suspicious whitespace padding")]
    SuspiciousWhitespacePadding { component: String },
}

/// Validated, slash-normalized relative path guaranteed free of traversal,
/// platform device names, ADS separators, and Unicode spoofing characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeRelativePath(String);

impl SafeRelativePath {
    /// Parses and validates an untrusted archive entry path.
    ///
    /// Both `/` and `\` are treated as path separators so archives created on
    /// Windows and Unix are normalized deterministically.
    ///
    /// # Errors
    ///
    /// Returns a [`PathValidationError`] if the path violates any traversal,
    /// platform device-name, NTFS ADS, control-character, or Unicode-spoofing rule.
    pub fn parse(raw: &str) -> Result<Self, PathValidationError> {
        if raw.is_empty() {
            return Err(PathValidationError::Empty);
        }
        if raw.len() > MAX_PATH_BYTES {
            return Err(PathValidationError::TooLong {
                len: raw.len(),
                max: MAX_PATH_BYTES,
            });
        }

        if let Some(ch) = raw.chars().find(|c| c.is_control()) {
            return Err(PathValidationError::ControlCharacter {
                code_point: u32::from(ch),
            });
        }

        if has_absolute_or_drive_prefix(raw) {
            return Err(PathValidationError::AbsoluteOrPrefixed);
        }

        let mut normalized = Vec::new();
        for segment in raw.split(['/', '\\']) {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".." {
                return Err(PathValidationError::ParentTraversal);
            }
            validate_component(segment)?;
            normalized.push(segment);
            if normalized.len() > MAX_PATH_DEPTH {
                return Err(PathValidationError::TooDeep {
                    depth: normalized.len(),
                    max: MAX_PATH_DEPTH,
                });
            }
        }

        if normalized.is_empty() {
            return Err(PathValidationError::Empty);
        }

        Ok(Self(normalized.join("/")))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        let name = self.file_name();
        let (stem, ext) = name.rsplit_once('.')?;
        if stem.is_empty() || ext.is_empty() {
            return None;
        }
        Some(ext)
    }

    #[must_use]
    pub fn join_onto(&self, root: &Path) -> PathBuf {
        let mut out = root.to_path_buf();
        for component in self.components() {
            out.push(component);
        }
        out
    }
}

impl AsRef<str> for SafeRelativePath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for SafeRelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for SafeRelativePath {
    type Err = PathValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for SafeRelativePath {
    type Error = PathValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for SafeRelativePath {
    type Error = PathValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for SafeRelativePath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SafeRelativePath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn has_absolute_or_drive_prefix(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_component(component: &str) -> Result<(), PathValidationError> {
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(PathValidationError::TrailingDotOrSpace {
            component: component.to_owned(),
        });
    }

    let mut consecutive_spaces: usize = 0;
    for ch in component.chars() {
        if ch == ':' {
            return Err(PathValidationError::AlternateDataStream);
        }
        if matches!(ch, '<' | '>' | '"' | '|' | '?' | '*') {
            return Err(PathValidationError::ForbiddenCharacter { character: ch });
        }
        if is_unicode_spoofing_char(ch) {
            return Err(PathValidationError::UnicodeSpoofing {
                code_point: u32::from(ch),
            });
        }
        if ch == ' ' {
            consecutive_spaces += 1;
            if consecutive_spaces > MAX_CONSECUTIVE_ASCII_SPACES {
                return Err(PathValidationError::SuspiciousWhitespacePadding {
                    component: component.to_owned(),
                });
            }
        } else {
            consecutive_spaces = 0;
        }
    }

    if is_reserved_windows_name(component) {
        return Err(PathValidationError::ReservedWindowsName {
            component: component.to_owned(),
        });
    }

    Ok(())
}

fn is_unicode_spoofing_char(ch: char) -> bool {
    if ch.is_whitespace() && ch != ' ' {
        return true;
    }
    matches!(
        ch,
        '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
    )
}

fn is_reserved_windows_name(component: &str) -> bool {
    // Windows strips everything from the first dot onward (and trailing spaces before it)
    // when resolving legacy DOS device names.
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');

    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }

    // COM1..COM9, LPT1..LPT9 plus superscript digits 1/2/3 recognized by Win32.
    let rest = if let Some(s) = upper.strip_prefix("COM") {
        s
    } else if let Some(s) = upper.strip_prefix("LPT") {
        s
    } else {
        return false;
    };

    let mut chars = rest.chars();
    match (chars.next(), chars.next()) {
        (Some(digit), None) => {
            matches!(digit, '1'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}')
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "path_tests.rs"]
mod tests;
