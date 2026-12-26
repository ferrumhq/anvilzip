#![forbid(unsafe_code)]

pub mod error;
pub mod metadata;
pub mod path;

pub use error::{AnvilZipError, QuotaKind, Result};
pub use metadata::{
    ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata, strip_archive_suffix,
};
pub use path::{PathValidationError, SafeRelativePath};
