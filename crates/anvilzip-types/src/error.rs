use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::path::PathValidationError;

pub type Result<T> = std::result::Result<T, AnvilZipError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuotaKind {
    EntryBytes,
    TotalBytes,
    EntryCount,
    CompressionRatio,
    DiskSpaceReserve,
}

fn format_quota_exceeded(kind: QuotaKind, limit: u64, observed: u64) -> String {
    match kind {
        QuotaKind::DiskSpaceReserve => format!(
            "insufficient free disk space ({kind:?}): available {observed} bytes is below reserve {limit} bytes"
        ),
        _ => format!(
            "extraction quota exceeded ({kind:?}): observed {observed} exceeds limit {limit}"
        ),
    }
}

#[derive(Debug, Error)]
pub enum AnvilZipError {
    #[error("unsafe archive path: {0}")]
    InvalidPath(#[from] PathValidationError),

    #[error("blocked symlink entry `{path}` targeting `{target}`")]
    SymlinkBlocked { path: String, target: String },

    #[error("blocked hardlink entry `{path}` targeting `{target}`")]
    HardlinkBlocked { path: String, target: String },

    #[error("{}", format_quota_exceeded(*.kind, *.limit, *.observed))]
    QuotaExceeded {
        kind: QuotaKind,
        limit: u64,
        observed: u64,
    },

    #[error("destination path `{path}` escaped extraction root `{root}`")]
    RootEscape { root: PathBuf, path: PathBuf },

    #[error("destination file already exists: `{path}`")]
    FileAlreadyExists { path: PathBuf },

    #[error("failed to propagate Mark-of-the-Web onto `{path}`: {source}")]
    MotwPropagationFailed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("unsupported archive format: {0}")]
    UnsupportedFormat(String),

    #[error("corrupt archive: {context}")]
    CorruptArchive { context: String },

    #[error("archive is encrypted and requires a password")]
    PasswordRequired,

    #[error("invalid password for encrypted archive")]
    InvalidPassword,

    #[error("OS sandbox unavailable: {reason}")]
    SandboxUnavailable { reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}
