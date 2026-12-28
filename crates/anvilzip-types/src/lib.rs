#![forbid(unsafe_code)]

pub mod comment;
pub mod error;
pub mod metadata;
pub mod path;

pub use comment::{MAX_COMMENT_BYTES, sanitize_comment};
pub use error::{AnvilZipError, QuotaKind, Result};
pub use metadata::{
    ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata, strip_archive_suffix,
};
pub use path::{PathValidationError, SafeRelativePath};
