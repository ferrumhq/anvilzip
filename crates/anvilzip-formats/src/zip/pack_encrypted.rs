//! Password-protected `.zip` output through `zip::ZipWriter`, which owns the cryptography.
//!
//! Entry names and sizes stay readable: the ZIP format encrypts file data only.

use std::fs::File;
use std::io::{self, Read, Seek, Write};

use ::zip::unstable::write::FileOptionsExt;
use ::zip::write::{ExtendedFileOptions, FileOptions};
use ::zip::{AesMode, CompressionMethod, ZipWriter};
use anvilzip_entropy::EntropyClassifier;
use anvilzip_types::{AnvilZipError, Result};

use super::raw_writer::RawZipMethod;
use super::{
    DIRECT_IO_BUF_LEN, QueuedZipFile, classify_and_open, resolve_deflate_level,
    resolve_queued_file, resolve_zstd_level,
};
use crate::common::{InputEntry, PackReport};
use crate::zip::datetime::{
    EXTENDED_TIMESTAMP_HEADER_ID, extended_timestamp_extra_payload, unix_secs_to_dos_local_datetime,
};
use crate::zip::{ZipCompression, ZipEncryption, ZipPackOptions, map_zip_error};

/// Sizes from here on get ZIP64 fields; the margin covers the growth of incompressible data.
const ZIP64_FILE_THRESHOLD: u64 = 0xF000_0000;

struct EncryptedPacker<'a, W: Write + Seek> {
    zip: ZipWriter<W>,
    options: &'a ZipPackOptions,
    encryption: ZipEncryption,
    password: &'a str,
    classifier: EntropyClassifier,
    deflate_level: i64,
    zstd_level: i64,
    prefix_buf: Vec<u8>,
    read_buf: Vec<u8>,
    report: PackReport,
}

/// Packs `entries` into a `.zip` whose file data is encrypted with `password`.
///
/// # Errors
///
/// Returns option, input I/O, or ZIP encoding errors, and `InvalidInput` for an empty password.
pub fn pack_entries_encrypted<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &ZipPackOptions,
    encryption: ZipEncryption,
    password: &str,
    comment: &[u8],
) -> Result<PackReport> {
    if password.is_empty() {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "password must not be empty",
        )));
    }
    let mut packer = EncryptedPacker {
        zip: ZipWriter::new(writer),
        options,
        encryption,
        password,
        classifier: EntropyClassifier::new(options.entropy),
        deflate_level: i64::from(resolve_deflate_level(options)?.level()),
        zstd_level: i64::from(resolve_zstd_level(options)?),
        prefix_buf: Vec::new(),
        read_buf: vec![0; DIRECT_IO_BUF_LEN],
        report: PackReport::default(),
    };

    for entry in entries.iter().filter(|e| e.is_dir) {
        packer.add_directory(entry)?;
    }
    for entry in entries.iter().filter(|e| !e.is_dir) {
        packer.add_file(&resolve_queued_file(entry)?)?;
    }
    let report = packer.report;
    packer
        .zip
        .set_raw_comment(comment.into())
        .map_err(map_zip_error)?;
    packer.zip.finish().map_err(map_zip_error)?;
    Ok(report)
}

impl<W: Write + Seek> EncryptedPacker<'_, W> {
    fn add_directory(&mut self, entry: &InputEntry) -> Result<()> {
        let modified = entry.cached_meta.and_then(|m| m.modified_unix_secs);
        let mut options = FileOptions::<ExtendedFileOptions>::default();
        if let Some(secs) = modified {
            options = options.last_modified_time(unix_secs_to_dos_local_datetime(secs));
        }
        self.zip
            .add_directory(format!("{}/", entry.archive_path.as_str()), options)
            .map_err(map_zip_error)?;
        self.report.entries_packed += 1;
        Ok(())
    }

    fn add_file(&mut self, queued: &QueuedZipFile<'_>) -> Result<()> {
        let (file, method, prefix_len) = if queued.file_len == 0 {
            (None, RawZipMethod::Store, 0)
        } else {
            let (file, method, prefix_len, _) =
                classify_and_open(queued, self.options, &self.classifier, &mut self.prefix_buf)?;
            (Some(file), method, prefix_len)
        };
        let (method, level) = self.resolve_method(method);

        let mut options = FileOptions::<ExtendedFileOptions>::default()
            .compression_method(method)
            .compression_level(level)
            .large_file(queued.file_len >= ZIP64_FILE_THRESHOLD);
        if let Some(mode) = queued.unix_mode {
            options = options.unix_permissions(mode);
        }
        if let Some(secs) = queued.modified_unix_secs {
            options = options.last_modified_time(unix_secs_to_dos_local_datetime(secs));
            if let Some(payload) = extended_timestamp_extra_payload(secs) {
                options
                    .add_extra_field(EXTENDED_TIMESTAMP_HEADER_ID, payload, false)
                    .map_err(map_zip_error)?;
            }
        }

        let name = queued.entry.archive_path.as_str();
        let written = match self.encryption {
            ZipEncryption::Aes256 => {
                let options = options.with_aes_encryption(AesMode::Aes256, self.password);
                self.zip.start_file(name, options).map_err(map_zip_error)?;
                self.copy_data(file, prefix_len)?
            }
            ZipEncryption::ZipCrypto => {
                let options = options
                    .with_deprecated_encryption(self.password.as_bytes())
                    .map_err(map_zip_error)?;
                self.zip.start_file(name, options).map_err(map_zip_error)?;
                self.copy_data(file, prefix_len)?
            }
        };

        self.report.entries_packed += 1;
        self.report.uncompressed_bytes = self.report.uncompressed_bytes.saturating_add(written);
        if method == CompressionMethod::Stored {
            self.report.files_stored += 1;
        } else {
            self.report.files_compressed += 1;
        }
        Ok(())
    }

    /// `zip` rejects Deflate level 0, which means the same as storing.
    fn resolve_method(&self, method: RawZipMethod) -> (CompressionMethod, Option<i64>) {
        match method {
            RawZipMethod::Deflate if self.deflate_level > 0 => {
                (CompressionMethod::Deflated, Some(self.deflate_level))
            }
            RawZipMethod::Zstd if matches!(self.options.compression, ZipCompression::Zstd) => {
                (CompressionMethod::Zstd, Some(self.zstd_level))
            }
            _ => (CompressionMethod::Stored, None),
        }
    }

    fn copy_data(&mut self, file: Option<File>, prefix_len: usize) -> Result<u64> {
        let Some(mut file) = file else {
            return Ok(0);
        };
        self.zip.write_all(&self.prefix_buf[..prefix_len])?;
        let mut total = prefix_len as u64;
        loop {
            let n = match file.read(&mut self.read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnvilZipError::Io(err)),
            };
            self.zip.write_all(&self.read_buf[..n])?;
            total = total.saturating_add(n as u64);
        }
        Ok(total)
    }
}
