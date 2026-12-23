use std::fs::File;
use std::io::{self, Seek, Write};
use std::path::Path;

use ::zip::write::SimpleFileOptions;
use ::zip::{CompressionMethod as ZipMethod, ZipWriter};
use fastzip_entropy::{ClassifierConfig, DEFAULT_SAMPLE_SIZE, EntropyClassifier};
use fastzip_types::Result;

use crate::common::{InputEntry, PackReport, collect_directory, read_prefix};
use crate::zip::map_zip_error;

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
            entropy: ClassifierConfig::default(),
        }
    }
}

/// Packs `entries` into a `.zip` archive written to `writer`.
///
/// # Errors
///
/// Returns [`fastzip_types::FastZipError::Io`] or ZIP encoding errors if reading inputs
/// or writing the archive fails.
pub fn pack_entries_to_writer<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &ZipPackOptions,
) -> Result<PackReport> {
    let classifier = EntropyClassifier::new(options.entropy);
    let mut zip = ZipWriter::new(writer);
    let mut report = PackReport::default();

    for entry in entries {
        if entry.is_dir {
            let dir_name = format!("{}/", entry.archive_path.as_str());
            zip.add_directory(dir_name, SimpleFileOptions::default())
                .map_err(map_zip_error)?;
            report.entries_packed += 1;
            continue;
        }

        pack_single_file(&mut zip, entry, options, &classifier, &mut report)?;
    }

    zip.finish().map_err(map_zip_error)?;
    Ok(report)
}

/// Collects `source_dir` contents and packs them into a `.zip` file at `archive_path`.
///
/// # Errors
///
/// Returns validation, filesystem I/O, or ZIP encoding errors.
pub fn pack_directory(
    source_dir: &Path,
    archive_path: &Path,
    options: &ZipPackOptions,
) -> Result<PackReport> {
    let entries = collect_directory(source_dir, false)?;
    let out = File::create(archive_path)?;
    pack_entries_to_writer(out, &entries, options)
}

fn pack_single_file<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    entry: &InputEntry,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    report: &mut PackReport,
) -> Result<()> {
    let mut file = File::open(&entry.source_path)?;
    let meta = file.metadata()?;
    let file_len = meta.len();

    let mut stack_buf = [0u8; DEFAULT_SAMPLE_SIZE];
    let mut heap_buf;
    let prefix: &[u8] = if options.entropy.sample_size <= DEFAULT_SAMPLE_SIZE {
        let cap = options.entropy.sample_size;
        let n = read_prefix(&mut file, &mut stack_buf[..cap])?;
        &stack_buf[..n]
    } else {
        heap_buf = vec![0u8; options.entropy.sample_size];
        let n = read_prefix(&mut file, &mut heap_buf)?;
        &heap_buf[..n]
    };

    let method = select_method(options.compression, classifier, prefix);
    let mut file_opts = SimpleFileOptions::default()
        .compression_method(method)
        .large_file(file_len >= u64::from(u32::MAX));

    if method != ZipMethod::Stored
        && let Some(level) = options.compression_level
    {
        file_opts = file_opts.compression_level(Some(level));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file_opts = file_opts.unix_permissions(meta.permissions().mode() & 0o777);
    }

    zip.start_file(entry.archive_path.as_str(), file_opts)
        .map_err(map_zip_error)?;
    zip.write_all(prefix)?;
    let rest = io::copy(&mut file, zip)?;
    let written = (prefix.len() as u64).saturating_add(rest);

    report.entries_packed += 1;
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(written);
    if method == ZipMethod::Stored {
        report.files_stored += 1;
    } else {
        report.files_compressed += 1;
    }

    Ok(())
}

fn select_method(
    policy: ZipCompression,
    classifier: &EntropyClassifier,
    prefix: &[u8],
) -> ZipMethod {
    match policy {
        ZipCompression::Store => ZipMethod::Stored,
        ZipCompression::Deflate => ZipMethod::Deflated,
        ZipCompression::Auto => {
            if classifier.classify_bytes(prefix).should_store() {
                ZipMethod::Stored
            } else {
                ZipMethod::Deflated
            }
        }
        ZipCompression::Zstd => {
            if classifier.classify_bytes(prefix).should_store() {
                ZipMethod::Stored
            } else {
                ZipMethod::Zstd
            }
        }
    }
}
