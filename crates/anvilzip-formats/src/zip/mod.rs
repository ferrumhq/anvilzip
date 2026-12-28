mod datetime;
mod extract;
mod extract_coalesce;
mod extract_parallel;
mod pack;

use std::io;

use ::zip::CompressionMethod as ZipMethod;
use ::zip::result::ZipError;
use anvilzip_entropy::ClassifierConfig;
use anvilzip_types::{AnvilZipError, CompressionMethod};

use crate::common::default_worker_threads;

pub use extract::{
    extract_file, extract_file_with_password, extract_many_from_reader,
    extract_many_from_reader_with_password, extract_one_from_file,
    extract_one_from_file_with_password, extract_one_from_reader,
    extract_one_from_reader_with_password, extract_reader, extract_reader_with_password, list_file,
    list_reader, list_reader_with_comment,
};
pub use extract_parallel::{
    extract_many_from_shared_file, extract_many_from_shared_file_with_password,
    extract_shared_file, extract_shared_file_with_password,
};
pub use pack::{
    pack_directory, pack_entries_encrypted, pack_entries_to_writer, pack_entries_with_comment,
};

/// Cipher applied when a `.zip` archive is created with a password.
///
/// Only [`ZipEncryption::ZipCrypto`] opens in Windows Explorer, and it is weak.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ZipEncryption {
    #[default]
    Aes256,
    ZipCrypto,
}

/// Compression policy for creating `.zip` archives.
///
/// [`ZipCompression::Auto`] is the default and uses only `Store` + SIMD `Deflate`
/// (`zlib-rs`) so archives open natively in Windows 11 Explorer (`zipfldr.dll`).
/// [`ZipCompression::Zstd`] writes ZIP method 93 (Zstandard), which requires a
/// modern archiver and is not opened by Windows 11 Explorer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ZipCompression {
    #[default]
    Auto,
    Store,
    Deflate,
    Zstd,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ZipPackOptions {
    pub compression: ZipCompression,
    pub compression_level: Option<i64>,
    pub threads: usize,
    pub entropy: ClassifierConfig,
}

impl Default for ZipPackOptions {
    fn default() -> Self {
        Self::compatible()
    }
}

impl ZipPackOptions {
    /// Returns the default Windows Explorer-compatible profile (`Store` + SIMD `Deflate`).
    #[must_use]
    pub fn compatible() -> Self {
        Self {
            compression: ZipCompression::Auto,
            compression_level: None,
            threads: default_worker_threads(),
            entropy: ClassifierConfig::default(),
        }
    }

    /// Enables opt-in Zstandard (ZIP method 93) with entropy-based `Store` routing.
    ///
    /// Archives produced with this option are not readable by Windows 11 Explorer (`zipfldr.dll`).
    #[must_use]
    pub fn with_zstd() -> Self {
        Self {
            compression: ZipCompression::Zstd,
            compression_level: None,
            threads: default_worker_threads(),
            entropy: ClassifierConfig::default(),
        }
    }
}

pub(super) fn map_zip_error(err: ZipError) -> AnvilZipError {
    match err {
        ZipError::Io(io_err) => AnvilZipError::Io(io_err),
        ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED) => {
            AnvilZipError::PasswordRequired
        }
        ZipError::UnsupportedArchive(msg) => AnvilZipError::UnsupportedFormat(msg.to_string()),
        ZipError::InvalidArchive(msg) => AnvilZipError::CorruptArchive {
            context: msg.to_string(),
        },
        ZipError::FileNotFound => AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "entry not found in zip archive",
        )),
        ZipError::InvalidPassword => AnvilZipError::InvalidPassword,
        other => AnvilZipError::CorruptArchive {
            context: other.to_string(),
        },
    }
}

pub(super) fn map_compression_method(method: ZipMethod) -> CompressionMethod {
    match method {
        ZipMethod::Stored => CompressionMethod::Store,
        ZipMethod::Deflated => CompressionMethod::Deflate,
        ZipMethod::Bzip2 => CompressionMethod::Bzip2,
        ZipMethod::Zstd => CompressionMethod::Zstd,
        _ => CompressionMethod::Other,
    }
}
