#![forbid(unsafe_code)]

pub mod error;
pub mod metadata;
pub mod path;

pub use error::{FastZipError, QuotaKind, Result};
pub use metadata::{ArchiveFormat, CompressionMethod, EntryKind, EntryMetadata};
pub use path::{PathValidationError, SafeRelativePath};
