use std::fs::File;
use std::io::{self, Cursor, Seek, Write};
use std::path::Path;

use ::zip::write::SimpleFileOptions;
use ::zip::{CompressionMethod as ZipMethod, ZipArchive, ZipWriter};
use fastzip_entropy::{DEFAULT_SAMPLE_SIZE, EntropyClassifier};
use fastzip_types::{FastZipError, Result};

use crate::common::{InputEntry, PackReport, collect_directory, read_prefix};
use crate::zip::{ZipCompression, ZipPackOptions, map_zip_error};

const MAX_PARALLEL_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_IN_MEMORY_FILE_BYTES: u64 = 16 * 1024 * 1024;

struct PlannedZipFile<'a> {
    entry: &'a InputEntry,
    file_len: u64,
    method: ZipMethod,
    #[cfg(unix)]
    unix_mode: u32,
}

struct CompressedResult {
    buf: Vec<u8>,
    uncompressed_bytes: u64,
}

/// Packs `entries` into a `.zip` archive written to `writer`.
///
/// # Errors
///
/// Returns [`FastZipError::Io`] or ZIP encoding errors if reading inputs or writing fails.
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

    if threads <= 1 {
        for entry in entries {
            if entry.is_dir {
                add_directory_entry(&mut zip, entry, &mut report)?;
            } else {
                pack_single_file(&mut zip, entry, options, &classifier, &mut report)?;
            }
        }
        zip.finish().map_err(map_zip_error)?;
        return Ok(report);
    }

    let mut batch: Vec<PlannedZipFile<'_>> = Vec::new();
    let mut batch_bytes: u64 = 0;

    for entry in entries {
        if entry.is_dir {
            flush_parallel_batch(&mut zip, &mut batch, options, threads, &mut report)?;
            batch_bytes = 0;
            add_directory_entry(&mut zip, entry, &mut report)?;
            continue;
        }

        let planned = plan_file(entry, options, &classifier)?;
        // Stream stored entries and oversized files directly to avoid temp-disk double writes.
        if planned.method == ZipMethod::Stored || planned.file_len > max_in_memory_file_bytes {
            flush_parallel_batch(&mut zip, &mut batch, options, threads, &mut report)?;
            batch_bytes = 0;
            stream_file_direct(&mut zip, &planned, options, &mut report)?;
            continue;
        }

        if !batch.is_empty()
            && (batch.len() >= threads * 2
                || batch_bytes.saturating_add(planned.file_len) > MAX_PARALLEL_BATCH_BYTES)
        {
            flush_parallel_batch(&mut zip, &mut batch, options, threads, &mut report)?;
            batch_bytes = 0;
        }
        batch_bytes = batch_bytes.saturating_add(planned.file_len);
        batch.push(planned);
    }

    flush_parallel_batch(&mut zip, &mut batch, options, threads, &mut report)?;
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
    let out = File::create(archive_path)?;
    pack_entries_to_writer(out, &entries, options)
}

fn add_directory_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    entry: &InputEntry,
    report: &mut PackReport,
) -> Result<()> {
    let dir_name = format!("{}/", entry.archive_path.as_str());
    let opts = SimpleFileOptions::default().compression_method(ZipMethod::Stored);
    zip.add_directory(dir_name, opts).map_err(map_zip_error)?;
    report.entries_packed += 1;
    Ok(())
}

fn build_file_options(
    method: ZipMethod,
    file_len: u64,
    options: &ZipPackOptions,
    #[cfg(unix)] unix_mode: u32,
) -> SimpleFileOptions {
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
        file_opts = file_opts.unix_permissions(unix_mode);
    }

    file_opts
}

fn plan_file<'a>(
    entry: &'a InputEntry,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
) -> Result<PlannedZipFile<'a>> {
    let mut file = File::open(&entry.source_path)?;
    let meta = file.metadata()?;
    let file_len = meta.len();

    let method = if matches!(options.compression, ZipCompression::Store) || file_len == 0 {
        ZipMethod::Stored
    } else if matches!(options.compression, ZipCompression::Deflate) {
        ZipMethod::Deflated
    } else {
        let mut stack_buf = [0u8; DEFAULT_SAMPLE_SIZE];
        let mut heap_buf;
        let prefix: &[u8] = if options.entropy.sample_size <= DEFAULT_SAMPLE_SIZE {
            let n = read_prefix(&mut file, &mut stack_buf[..options.entropy.sample_size])?;
            &stack_buf[..n]
        } else {
            heap_buf = vec![0u8; options.entropy.sample_size];
            let n = read_prefix(&mut file, &mut heap_buf)?;
            &heap_buf[..n]
        };
        select_method(options.compression, classifier, prefix)
    };

    #[cfg(unix)]
    let unix_mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    };

    Ok(PlannedZipFile {
        entry,
        file_len,
        method,
        #[cfg(unix)]
        unix_mode,
    })
}

fn stream_file_direct<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    planned: &PlannedZipFile<'_>,
    options: &ZipPackOptions,
    report: &mut PackReport,
) -> Result<()> {
    let mut file = File::open(&planned.entry.source_path)?;
    let file_opts = build_file_options(
        planned.method,
        planned.file_len,
        options,
        #[cfg(unix)]
        planned.unix_mode,
    );
    zip.start_file(planned.entry.archive_path.as_str(), file_opts)
        .map_err(map_zip_error)?;
    let written = io::copy(&mut file, zip)?;

    report.entries_packed += 1;
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(written);
    if planned.method == ZipMethod::Stored {
        report.files_stored += 1;
    } else {
        report.files_compressed += 1;
    }
    Ok(())
}

fn pack_single_file<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    entry: &InputEntry,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    report: &mut PackReport,
) -> Result<()> {
    let planned = plan_file(entry, options, classifier)?;
    stream_file_direct(zip, &planned, options, report)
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

fn flush_parallel_batch<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    batch: &mut Vec<PlannedZipFile<'_>>,
    options: &ZipPackOptions,
    threads: usize,
    report: &mut PackReport,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    if batch.len() == 1 {
        let single = &batch[0];
        let res = stream_file_direct(zip, single, options, report);
        batch.clear();
        return res;
    }

    let items = std::mem::take(batch);
    for wave in items.chunks(threads) {
        let results: Vec<Result<CompressedResult>> = std::thread::scope(|scope| {
            let handles: Vec<_> = wave
                .iter()
                .map(|planned| scope.spawn(move || compress_planned_file(planned, options)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(FastZipError::Io(io::Error::other(
                            "zip compression worker thread panicked",
                        )))
                    })
                })
                .collect()
        });

        for result in results {
            let compressed = result?;
            let archive = ZipArchive::new(Cursor::new(compressed.buf)).map_err(map_zip_error)?;
            zip.merge_archive(archive).map_err(map_zip_error)?;
            report.entries_packed += 1;
            report.files_compressed += 1;
            report.uncompressed_bytes = report
                .uncompressed_bytes
                .saturating_add(compressed.uncompressed_bytes);
        }
    }

    Ok(())
}

fn compress_planned_file(
    planned: &PlannedZipFile<'_>,
    options: &ZipPackOptions,
) -> Result<CompressedResult> {
    let mut file = File::open(&planned.entry.source_path)?;
    let file_opts = build_file_options(
        planned.method,
        planned.file_len,
        options,
        #[cfg(unix)]
        planned.unix_mode,
    );

    let cap = usize::try_from(planned.file_len)
        .unwrap_or(0)
        .min(1024 * 1024);
    let mut cursor = Cursor::new(Vec::with_capacity(cap));
    let mut part_zip = ZipWriter::new(&mut cursor);
    part_zip
        .start_file(planned.entry.archive_path.as_str(), file_opts)
        .map_err(map_zip_error)?;
    let written = io::copy(&mut file, &mut part_zip)?;
    part_zip.finish().map_err(map_zip_error)?;
    Ok(CompressedResult {
        buf: cursor.into_inner(),
        uncompressed_bytes: written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::{extract_reader, list_reader};
    use fastzip_guard::{ExtractionPolicy, GuardContext};
    use fastzip_types::CompressionMethod;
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
        assert_eq!(report.files_compressed, 5);
        assert_eq!(report.files_stored, 0);

        let listed = list_reader(Cursor::new(out.get_ref())).unwrap();
        let names: Vec<&str> = listed.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            names,
            vec![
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
