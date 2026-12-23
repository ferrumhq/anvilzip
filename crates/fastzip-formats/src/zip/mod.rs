mod extract;
mod pack;

use std::io;

use ::zip::CompressionMethod as ZipMethod;
use ::zip::result::ZipError;
use fastzip_types::{CompressionMethod, FastZipError};

pub use extract::{
    extract_file, extract_one_from_file, extract_one_from_reader, extract_reader, list_file,
    list_reader,
};
pub use pack::{ZipCompression, ZipPackOptions, pack_directory, pack_entries_to_writer};

pub(super) fn map_zip_error(err: ZipError) -> FastZipError {
    match err {
        ZipError::Io(io_err) => FastZipError::Io(io_err),
        ZipError::UnsupportedArchive(msg) => FastZipError::UnsupportedFormat(msg.to_string()),
        ZipError::InvalidArchive(msg) => FastZipError::CorruptArchive {
            context: msg.to_string(),
        },
        ZipError::FileNotFound => FastZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "entry not found in zip archive",
        )),
        other => FastZipError::CorruptArchive {
            context: other.to_string(),
        },
    }
}

pub(super) fn map_compression_method(method: ZipMethod) -> CompressionMethod {
    match method {
        ZipMethod::Stored => CompressionMethod::Store,
        ZipMethod::Deflated => CompressionMethod::Deflate,
        ZipMethod::Zstd => CompressionMethod::Zstd,
        _ => CompressionMethod::Other,
    }
}
