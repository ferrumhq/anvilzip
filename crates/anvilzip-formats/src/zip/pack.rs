#[path = "pack_batch.rs"]
mod pack_batch;

use std::fs::File;
use std::io::{self, Cursor, Read, Seek, Write};
use std::path::Path;

use ::zip::write::{FullFileOptions, SimpleFileOptions};
use ::zip::{CompressionMethod as ZipMethod, ZipWriter};
use anvilzip_entropy::EntropyClassifier;
use anvilzip_types::Result;

use self::pack_batch::ParallelBatch;
use crate::common::{
    ARCHIVE_WRITE_BUF_CAPACITY, CachedInputMeta, InputEntry, PackReport, collect_directory,
    read_modified_unix_secs, read_prefix,
};
use crate::zip::datetime::{
    EXTENDED_TIMESTAMP_HEADER_ID, extended_timestamp_extra_payload, unix_secs_to_dos_local_datetime,
};
use crate::zip::{ZipCompression, ZipPackOptions, map_zip_error};

const MAX_PARALLEL_BATCH_FILES: usize = 2048;
const MAX_PARALLEL_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SCALED_PARALLEL_BATCH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_IN_MEMORY_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub(super) struct QueuedZipFile<'a> {
    pub(super) entry: &'a InputEntry,
    pub(super) file_len: u64,
    pub(super) modified_unix_secs: Option<i64>,
    #[cfg(unix)]
    pub(super) unix_mode: u32,
}

/// Packs `entries` into a `.zip` archive written to `writer`.
///
/// # Errors
///
/// Returns [`AnvilZipError::Io`] or ZIP encoding errors if reading inputs or writing fails.
pub fn pack_entries_to_writer<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &ZipPackOptions,
) -> Result<PackReport> {
    pack_entries_with_memory_limit(writer, entries, options, MAX_IN_MEMORY_FILE_BYTES)
}

fn pack_entries_with_memory_limit<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &ZipPackOptions,
    max_in_memory_file_bytes: u64,
) -> Result<PackReport> {
    let classifier = EntropyClassifier::new(options.entropy);
    let mut zip = ZipWriter::new(writer);
    let mut report = PackReport::default();
    let threads = options.threads.max(1);
    let batch_byte_cap = MAX_PARALLEL_BATCH_BYTES
        .max((threads as u64).saturating_mul(4 * 1024 * 1024))
        .min(MAX_SCALED_PARALLEL_BATCH_BYTES);
    let mut batch = ParallelBatch::default();
    let mut direct_prefix_buf = Vec::new();

    // Write directories up front so they never fragment the parallel file batch while
    // keeping identical entry ordering across single-threaded and multi-threaded runs.
    for entry in entries.iter().filter(|e| e.is_dir) {
        add_directory_entry(&mut zip, entry, &mut report)?;
    }

    for entry in entries.iter().filter(|e| !e.is_dir) {
        let queued = resolve_queued_file(entry)?;
        // Stream single-threaded and oversized files directly to avoid extra buffering.
        if threads <= 1 || queued.file_len > max_in_memory_file_bytes {
            batch.flush(
                &mut zip,
                options,
                &classifier,
                threads,
                &mut direct_prefix_buf,
                &mut report,
            )?;
            stream_file_direct(
                &mut zip,
                &queued,
                options,
                &classifier,
                &mut direct_prefix_buf,
                &mut report,
            )?;
            continue;
        }

        if !batch.items.is_empty()
            && (batch.items.len() >= MAX_PARALLEL_BATCH_FILES
                || batch.bytes.saturating_add(queued.file_len) > batch_byte_cap)
        {
            batch.flush(
                &mut zip,
                options,
                &classifier,
                threads,
                &mut direct_prefix_buf,
                &mut report,
            )?;
        }
        batch.bytes = batch.bytes.saturating_add(queued.file_len);
        batch.items.push(queued);
    }

    batch.flush(
        &mut zip,
        options,
        &classifier,
        threads,
        &mut direct_prefix_buf,
        &mut report,
    )?;
    zip.finish().map_err(map_zip_error)?;
    Ok(report)
}

/// Collects `source_dir` contents and writes a `.zip` archive to `archive_path`.
///
/// # Errors
///
/// Returns filesystem, path validation, or ZIP encoding errors.
pub fn pack_directory(
    source_dir: &Path,
    archive_path: &Path,
    options: &ZipPackOptions,
) -> Result<PackReport> {
    let entries = collect_directory(source_dir, false)?;
    let mut out =
        io::BufWriter::with_capacity(ARCHIVE_WRITE_BUF_CAPACITY, File::create(archive_path)?);
    let report = pack_entries_to_writer(&mut out, &entries, options)?;
    out.flush()?;
    Ok(report)
}

fn apply_timestamps(
    mut opts: FullFileOptions<'static, 'static>,
    modified_unix_secs: Option<i64>,
) -> Result<FullFileOptions<'static, 'static>> {
    if let Some(secs) = modified_unix_secs {
        opts = opts.last_modified_time(unix_secs_to_dos_local_datetime(secs));
        if let Some(payload) = extended_timestamp_extra_payload(secs) {
            opts.add_extra_field(EXTENDED_TIMESTAMP_HEADER_ID, payload, false)
                .map_err(map_zip_error)?;
        }
    }
    Ok(opts)
}

fn add_directory_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    entry: &InputEntry,
    report: &mut PackReport,
) -> Result<()> {
    let dir_name = format!("{}/", entry.archive_path.as_str());
    let modified_unix_secs = match entry.cached_meta {
        Some(meta) => meta.modified_unix_secs,
        None => match std::fs::symlink_metadata(&entry.source_path) {
            Ok(meta) => read_modified_unix_secs(&meta, &entry.source_path),
            Err(err) => {
                tracing::warn!(
                    path = %entry.source_path.display(),
                    error = %err,
                    "failed to read directory metadata for zip mtime"
                );
                None
            }
        },
    };
    let opts = apply_timestamps(
        SimpleFileOptions::default()
            .compression_method(ZipMethod::Stored)
            .into_full_options(),
        modified_unix_secs,
    )?;
    zip.add_directory(dir_name, opts).map_err(map_zip_error)?;
    report.entries_packed += 1;
    Ok(())
}

fn build_file_options(
    queued: &QueuedZipFile<'_>,
    method: ZipMethod,
    options: &ZipPackOptions,
) -> Result<FullFileOptions<'static, 'static>> {
    let mut file_opts = SimpleFileOptions::default()
        .compression_method(method)
        .large_file(queued.file_len >= u64::from(u32::MAX));

    if method != ZipMethod::Stored
        && let Some(level) = options.compression_level
    {
        file_opts = file_opts.compression_level(Some(level));
    }

    #[cfg(unix)]
    {
        file_opts = file_opts.unix_permissions(queued.unix_mode);
    }

    apply_timestamps(file_opts.into_full_options(), queued.modified_unix_secs)
}

fn resolve_queued_file(entry: &InputEntry) -> Result<QueuedZipFile<'_>> {
    let cached = if let Some(meta) = entry.cached_meta {
        meta
    } else {
        let meta = std::fs::symlink_metadata(&entry.source_path)?;
        CachedInputMeta::from_metadata(&meta, &entry.source_path)
    };
    Ok(QueuedZipFile {
        entry,
        file_len: cached.size,
        modified_unix_secs: cached.modified_unix_secs,
        #[cfg(unix)]
        unix_mode: cached.unix_mode.unwrap_or(0o644),
    })
}

pub(super) fn write_queued_file<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    queued: &QueuedZipFile<'_>,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    prefix_buf: &mut Vec<u8>,
) -> Result<(ZipMethod, u64)> {
    if queued.file_len == 0 {
        let file_opts = build_file_options(queued, ZipMethod::Stored, options)?;
        zip.start_file(queued.entry.archive_path.as_str(), file_opts)
            .map_err(map_zip_error)?;
        return Ok((ZipMethod::Stored, 0));
    }

    let fixed_method = match options.compression {
        ZipCompression::Store => Some(ZipMethod::Stored),
        ZipCompression::Deflate => Some(ZipMethod::Deflated),
        ZipCompression::Auto | ZipCompression::Zstd => None,
    };

    let mut file = File::open(&queued.entry.source_path)?;
    if let Some(method) = fixed_method {
        zip.start_file(
            queued.entry.archive_path.as_str(),
            build_file_options(queued, method, options)?,
        )
        .map_err(map_zip_error)?;
        let written = io::copy(&mut file, zip)?;
        return Ok((method, written));
    }

    let sample_cap = options.entropy.sample_size.max(1);
    if prefix_buf.len() < sample_cap {
        prefix_buf.resize(sample_cap, 0);
    }
    let n = read_prefix(&mut file, &mut prefix_buf[..sample_cap])?;
    let method = if n == 0 || classifier.classify_bytes(&prefix_buf[..n]).should_store() {
        ZipMethod::Stored
    } else if matches!(options.compression, ZipCompression::Zstd) {
        ZipMethod::Zstd
    } else {
        ZipMethod::Deflated
    };

    zip.start_file(
        queued.entry.archive_path.as_str(),
        build_file_options(queued, method, options)?,
    )
    .map_err(map_zip_error)?;

    let written = if n < sample_cap {
        zip.write_all(&prefix_buf[..n])?;
        n as u64
    } else {
        let mut chained = Cursor::new(&prefix_buf[..n]).chain(file);
        io::copy(&mut chained, zip)?
    };
    Ok((method, written))
}

pub(super) fn stream_file_direct<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    queued: &QueuedZipFile<'_>,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    prefix_buf: &mut Vec<u8>,
    report: &mut PackReport,
) -> Result<()> {
    let (method, written) = write_queued_file(zip, queued, options, classifier, prefix_buf)?;
    report.entries_packed += 1;
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(written);
    if method == ZipMethod::Stored {
        report.files_stored += 1;
    } else {
        report.files_compressed += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::{extract_reader, list_reader};
    use anvilzip_guard::{ExtractionPolicy, GuardContext};
    use anvilzip_types::CompressionMethod;
    use tempfile::TempDir;

    #[test]
    fn parallel_mixed_small_and_over_limit_files_preserve_order_and_methods() {
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).unwrap();

        let small = b"small batched payload\n".repeat(64);
        let over_limit = b"oversized direct-streamed payload\n".repeat(512);
        let fixtures = [
            ("01_a.txt", small.as_slice()),
            ("02_b.txt", small.as_slice()),
            ("03_over.txt", over_limit.as_slice()),
            ("04_c.txt", small.as_slice()),
            ("05_d.txt", small.as_slice()),
        ];
        for (name, data) in fixtures {
            std::fs::write(src.join(name), data).unwrap();
        }

        let entries = collect_directory(&src, false).unwrap();
        let opts = ZipPackOptions {
            threads: 4,
            ..ZipPackOptions::compatible()
        };
        let mut out = Cursor::new(Vec::new());
        let report = pack_entries_with_memory_limit(&mut out, &entries, &opts, 2048).unwrap();
        assert_eq!((report.files_compressed, report.files_stored), (5, 0));

        let listed = list_reader(Cursor::new(out.get_ref())).unwrap();
        let names: Vec<&str> = listed.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            names,
            [
                "01_a.txt",
                "02_b.txt",
                "03_over.txt",
                "04_c.txt",
                "05_d.txt"
            ]
        );
        assert!(
            listed
                .iter()
                .all(|e| e.method == CompressionMethod::Deflate)
        );

        let dest = dir.path().join("out");
        let mut guard = GuardContext::new(&dest, ExtractionPolicy::default()).unwrap();
        extract_reader(Cursor::new(out.get_ref()), &mut guard).unwrap();
        for (name, data) in fixtures {
            assert_eq!(std::fs::read(dest.join(name)).unwrap(), data);
        }
    }
}
