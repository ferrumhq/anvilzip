#[path = "pack_batch.rs"]
mod pack_batch;
#[path = "pack_encrypted.rs"]
mod pack_encrypted;
#[path = "pigz.rs"]
mod pigz;
#[path = "raw_writer.rs"]
mod raw_writer;

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::Path;

use anvilzip_entropy::EntropyClassifier;
use anvilzip_types::{AnvilZipError, Result};
use flate2::{Compress, Compression, Crc, FlushCompress, Status};

use self::pack_batch::ParallelBatch;
use self::pigz::PIGZ_MIN_SINGLE_FILE_BYTES;
use self::raw_writer::{RawEntryHandle, RawZipMethod, RawZipWriter, ZipEntryHeader};
use crate::common::{
    ARCHIVE_WRITE_BUF_CAPACITY, CachedInputMeta, InputEntry, PackReport, SlabPool,
    collect_directory, read_modified_unix_secs, read_prefix,
};
use crate::zip::{ZipCompression, ZipPackOptions};

pub use self::pack_encrypted::pack_entries_encrypted;

const MAX_PARALLEL_BATCH_FILES: usize = 2048;
const MAX_PARALLEL_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SCALED_PARALLEL_BATCH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_IN_MEMORY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const DIRECT_IO_BUF_LEN: usize = 256 * 1024;
const SLAB_MAX_BUF_CAP: usize = 8 * 1024 * 1024;

pub(super) struct QueuedZipFile<'a> {
    pub(super) entry: &'a InputEntry,
    pub(super) file_len: u64,
    pub(super) modified_unix_secs: Option<i64>,
    pub(super) unix_mode: Option<u32>,
}

pub(super) struct DirectStreamCtx<'a> {
    pub(super) options: &'a ZipPackOptions,
    pub(super) classifier: &'a EntropyClassifier,
    pub(super) deflate_level: Compression,
    pub(super) zstd_level: i32,
    pub(super) threads: usize,
    pub(super) pool: &'a SlabPool,
    pub(super) prefix_buf: Vec<u8>,
    pub(super) read_buf: Vec<u8>,
    pub(super) compressor: Compress,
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
    pack_entries_with_comment(writer, entries, options, &[])
}

/// Packs like [`pack_entries_to_writer`] and stores `comment` as the archive comment.
///
/// # Errors
///
/// Returns [`AnvilZipError::Io`] or ZIP encoding errors, including an oversized comment.
pub fn pack_entries_with_comment<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &ZipPackOptions,
    comment: &[u8],
) -> Result<PackReport> {
    pack_entries_with_memory_limit(writer, entries, options, comment, MAX_IN_MEMORY_FILE_BYTES)
}

fn pack_entries_with_memory_limit<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &ZipPackOptions,
    comment: &[u8],
    max_in_memory_file_bytes: u64,
) -> Result<PackReport> {
    let deflate_level = resolve_deflate_level(options)?;
    let zstd_level = resolve_zstd_level(options)?;

    let classifier = EntropyClassifier::new(options.entropy);
    let mut zip = RawZipWriter::new(writer)?;
    let mut report = PackReport::default();
    let threads = options.threads.max(1);
    let pool = SlabPool::new(threads.saturating_mul(8).clamp(16, 128), SLAB_MAX_BUF_CAP);
    let batch_byte_cap = MAX_PARALLEL_BATCH_BYTES
        .max((threads as u64).saturating_mul(4 * 1024 * 1024))
        .min(MAX_SCALED_PARALLEL_BATCH_BYTES);
    let mut batch = ParallelBatch::default();
    let mut ctx = DirectStreamCtx {
        options,
        classifier: &classifier,
        deflate_level,
        zstd_level,
        threads,
        pool: &pool,
        prefix_buf: Vec::new(),
        read_buf: Vec::new(),
        compressor: Compress::new(deflate_level, false),
    };

    // Write directories up front so they never fragment the parallel file batch while
    // keeping identical entry ordering across single-threaded and multi-threaded runs.
    for entry in entries.iter().filter(|e| e.is_dir) {
        add_directory_entry(&mut zip, entry, &mut report)?;
    }

    for entry in entries.iter().filter(|e| !e.is_dir) {
        let queued = resolve_queued_file(entry)?;
        // Stream single-threaded and oversized files directly to avoid extra buffering.
        if threads <= 1 || queued.file_len > max_in_memory_file_bytes {
            batch.flush(&mut zip, &mut ctx, &mut report)?;
            stream_file_direct(&mut zip, &queued, &mut ctx, &mut report)?;
            continue;
        }

        if !batch.items.is_empty()
            && (batch.items.len() >= MAX_PARALLEL_BATCH_FILES
                || batch.bytes.saturating_add(queued.file_len) > batch_byte_cap)
        {
            batch.flush(&mut zip, &mut ctx, &mut report)?;
        }
        batch.bytes = batch.bytes.saturating_add(queued.file_len);
        batch.items.push(queued);
    }

    batch.flush(&mut zip, &mut ctx, &mut report)?;
    zip.finish(comment)?;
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

fn resolve_deflate_level(options: &ZipPackOptions) -> Result<Compression> {
    if matches!(
        options.compression,
        ZipCompression::Store | ZipCompression::Zstd
    ) {
        return Ok(Compression::default());
    }
    match options.compression_level {
        None => Ok(Compression::default()),
        Some(lvl) if (0..=9).contains(&lvl) => {
            let level_u32 = u32::try_from(lvl).unwrap_or(6);
            Ok(Compression::new(level_u32))
        }
        Some(lvl) => Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid compression level {lvl} for .zip deflate (expected 0..=9)"),
        ))),
    }
}

fn resolve_zstd_level(options: &ZipPackOptions) -> Result<i32> {
    if !matches!(options.compression, ZipCompression::Zstd) {
        return Ok(zstd::DEFAULT_COMPRESSION_LEVEL);
    }
    match options.compression_level {
        None => Ok(zstd::DEFAULT_COMPRESSION_LEVEL),
        Some(lvl) => {
            let range = zstd::compression_level_range();
            let valid = i32::try_from(lvl).ok().filter(|v| range.contains(v));
            valid.ok_or_else(|| {
                AnvilZipError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "invalid compression level {lvl} for .zip zstd (expected {}..={})",
                        range.start(),
                        range.end()
                    ),
                ))
            })
        }
    }
}

fn add_directory_entry<W: Write + Seek>(
    zip: &mut RawZipWriter<W>,
    entry: &InputEntry,
    report: &mut PackReport,
) -> Result<()> {
    let dir_name = format!("{}/", entry.archive_path.as_str());
    let (modified_unix_secs, unix_mode) = match entry.cached_meta {
        Some(meta) => (meta.modified_unix_secs, meta.unix_mode),
        None => match std::fs::symlink_metadata(&entry.source_path) {
            Ok(meta) => (
                read_modified_unix_secs(&meta, &entry.source_path),
                crate::common::read_unix_mode(&meta),
            ),
            Err(err) => {
                tracing::warn!(
                    path = %entry.source_path.display(),
                    error = %err,
                    "failed to read directory metadata for zip mtime"
                );
                (None, None)
            }
        },
    };
    zip.add_directory(&dir_name, modified_unix_secs, unix_mode)?;
    report.entries_packed += 1;
    Ok(())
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
        unix_mode: cached.unix_mode,
    })
}

fn entry_header<'a>(queued: &'a QueuedZipFile<'a>, method: RawZipMethod) -> ZipEntryHeader<'a> {
    ZipEntryHeader {
        name: queued.entry.archive_path.as_str(),
        method,
        modified_unix_secs: queued.modified_unix_secs,
        unix_mode: queued.unix_mode,
        is_dir: false,
    }
}

fn classify_and_open(
    queued: &QueuedZipFile<'_>,
    options: &ZipPackOptions,
    classifier: &EntropyClassifier,
    prefix_buf: &mut Vec<u8>,
) -> Result<(File, RawZipMethod, usize, bool)> {
    let fixed_method = match options.compression {
        ZipCompression::Store => Some(RawZipMethod::Store),
        ZipCompression::Deflate => Some(RawZipMethod::Deflate),
        ZipCompression::Auto | ZipCompression::Zstd => None,
    };

    let mut file = File::open(&queued.entry.source_path)?;
    if let Some(method) = fixed_method {
        return Ok((file, method, 0, false));
    }

    let sample_cap = options.entropy.sample_size.max(1);
    if prefix_buf.len() < sample_cap {
        prefix_buf.resize(sample_cap, 0);
    }
    let n = read_prefix(&mut file, &mut prefix_buf[..sample_cap])?;
    let reached_eof = n < sample_cap;
    let method = if n == 0 || classifier.classify_bytes(&prefix_buf[..n]).should_store() {
        RawZipMethod::Store
    } else if matches!(options.compression, ZipCompression::Zstd) {
        RawZipMethod::Zstd
    } else {
        RawZipMethod::Deflate
    };
    Ok((file, method, n, reached_eof))
}

fn stream_file_direct<W: Write + Seek>(
    zip: &mut RawZipWriter<W>,
    queued: &QueuedZipFile<'_>,
    ctx: &mut DirectStreamCtx<'_>,
    report: &mut PackReport,
) -> Result<()> {
    if queued.file_len == 0 {
        let header = entry_header(queued, RawZipMethod::Store);
        zip.write_prepared_entry(&header, 0, 0, &[])?;
        report.entries_packed += 1;
        report.files_stored += 1;
        return Ok(());
    }

    let (mut file, method, prefix_len, reached_eof) =
        classify_and_open(queued, ctx.options, ctx.classifier, &mut ctx.prefix_buf)?;

    if reached_eof && method == RawZipMethod::Store {
        let prefix = &ctx.prefix_buf[..prefix_len];
        let mut crc = Crc::new();
        crc.update(prefix);
        let header = entry_header(queued, RawZipMethod::Store);
        zip.write_prepared_entry(&header, crc.sum(), prefix.len() as u64, prefix)?;
        report.entries_packed += 1;
        report.files_stored += 1;
        report.uncompressed_bytes = report
            .uncompressed_bytes
            .saturating_add(prefix.len() as u64);
        return Ok(());
    }

    if ctx.read_buf.len() < DIRECT_IO_BUF_LEN {
        ctx.read_buf.resize(DIRECT_IO_BUF_LEN, 0);
    }

    let header = entry_header(queued, method);
    let mut handle = zip.begin_raw_entry(&header, queued.file_len)?;
    let prefix = &ctx.prefix_buf[..prefix_len];

    let (crc32, written) = match method {
        RawZipMethod::Deflate
            if ctx.threads > 1 && queued.file_len >= PIGZ_MIN_SINGLE_FILE_BYTES && !reached_eof =>
        {
            pigz::compress_deflate_parallel_to_writer(
                zip,
                &mut handle,
                prefix,
                &mut file,
                queued.file_len,
                ctx.deflate_level,
                ctx.threads,
                ctx.pool,
            )?
        }
        RawZipMethod::Deflate => stream_deflate_single(
            zip,
            &mut handle,
            prefix,
            reached_eof,
            &mut file,
            &mut ctx.compressor,
            &mut ctx.read_buf,
            ctx.pool,
        )?,
        RawZipMethod::Store => stream_store_direct(
            zip,
            &mut handle,
            prefix,
            reached_eof,
            &mut file,
            &mut ctx.read_buf,
        )?,
        RawZipMethod::Zstd => stream_zstd_direct(
            zip,
            &mut handle,
            prefix,
            reached_eof,
            &mut file,
            ctx.zstd_level,
            &mut ctx.read_buf,
        )?,
    };

    zip.finish_raw_entry(handle, crc32, written)?;
    report.entries_packed += 1;
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(written);
    if method == RawZipMethod::Store {
        report.files_stored += 1;
    } else {
        report.files_compressed += 1;
    }
    Ok(())
}

fn stream_store_direct<W: Write + Seek, R: Read>(
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
    prefix: &[u8],
    reached_eof: bool,
    reader: &mut R,
    read_buf: &mut [u8],
) -> Result<(u32, u64)> {
    let mut crc = Crc::new();
    let mut total = 0u64;
    if !prefix.is_empty() {
        crc.update(prefix);
        total = total.saturating_add(prefix.len() as u64);
        zip.write_raw_chunk(handle, prefix)?;
    }
    if !reached_eof {
        loop {
            let n = match reader.read(read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnvilZipError::Io(err)),
            };
            crc.update(&read_buf[..n]);
            total = total.saturating_add(n as u64);
            zip.write_raw_chunk(handle, &read_buf[..n])?;
        }
    }
    Ok((crc.sum(), total))
}

#[allow(clippy::too_many_arguments)]
fn stream_deflate_single<W: Write + Seek, R: Read>(
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
    prefix: &[u8],
    reached_eof: bool,
    reader: &mut R,
    compressor: &mut Compress,
    read_buf: &mut [u8],
    pool: &SlabPool,
) -> Result<(u32, u64)> {
    compressor.reset();
    let mut crc = Crc::new();
    let mut total = 0u64;
    let mut out = pool.acquire(DIRECT_IO_BUF_LEN);

    let res = (|| -> Result<()> {
        if !prefix.is_empty() {
            crc.update(prefix);
            total = total.saturating_add(prefix.len() as u64);
            pump_deflate_to_writer(
                compressor,
                prefix,
                FlushCompress::None,
                &mut out,
                zip,
                handle,
            )?;
        }
        if !reached_eof {
            loop {
                let n = match reader.read(read_buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(AnvilZipError::Io(err)),
                };
                crc.update(&read_buf[..n]);
                total = total.saturating_add(n as u64);
                pump_deflate_to_writer(
                    compressor,
                    &read_buf[..n],
                    FlushCompress::None,
                    &mut out,
                    zip,
                    handle,
                )?;
            }
        }
        pump_deflate_to_writer(
            compressor,
            &[],
            FlushCompress::Finish,
            &mut out,
            zip,
            handle,
        )?;
        Ok(())
    })();

    pool.release(out);
    res?;
    Ok((crc.sum(), total))
}

fn pump_deflate_to_writer<W: Write + Seek>(
    compressor: &mut Compress,
    input: &[u8],
    flush: FlushCompress,
    out: &mut Vec<u8>,
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
) -> Result<()> {
    let mut offset = 0usize;
    loop {
        out.clear();
        if out.capacity() < DIRECT_IO_BUF_LEN {
            out.reserve(DIRECT_IO_BUF_LEN);
        }
        let before_in = compressor.total_in();
        let status = compressor
            .compress_vec(&input[offset..], out, flush)
            .map_err(|err| {
                AnvilZipError::Io(io::Error::other(format!("deflate stream failed: {err}")))
            })?;
        let consumed =
            usize::try_from(compressor.total_in().saturating_sub(before_in)).unwrap_or(usize::MAX);
        offset = offset.saturating_add(consumed);
        if !out.is_empty() {
            zip.write_raw_chunk(handle, out)?;
        }
        match flush {
            FlushCompress::Finish => {
                if matches!(status, Status::StreamEnd) {
                    break;
                }
            }
            _ => {
                if offset >= input.len() && out.len() < out.capacity() {
                    break;
                }
            }
        }
    }
    Ok(())
}

struct RawChunkSink<'a, W: Write + Seek> {
    zip: &'a mut RawZipWriter<W>,
    handle: &'a mut RawEntryHandle,
}

impl<W: Write + Seek> Write for RawChunkSink<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.zip
            .write_raw_chunk(self.handle, buf)
            .map_err(|err| match err {
                AnvilZipError::Io(io_err) => io_err,
                other => io::Error::other(other.to_string()),
            })?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn stream_zstd_direct<W: Write + Seek, R: Read>(
    zip: &mut RawZipWriter<W>,
    handle: &mut RawEntryHandle,
    prefix: &[u8],
    reached_eof: bool,
    reader: &mut R,
    zstd_level: i32,
    read_buf: &mut [u8],
) -> Result<(u32, u64)> {
    let mut crc = Crc::new();
    let mut total = 0u64;
    let sink = RawChunkSink { zip, handle };
    let mut encoder = zstd::stream::write::Encoder::new(sink, zstd_level)?;

    if !prefix.is_empty() {
        crc.update(prefix);
        total = total.saturating_add(prefix.len() as u64);
        encoder.write_all(prefix)?;
    }
    if !reached_eof {
        loop {
            let n = match reader.read(read_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(AnvilZipError::Io(err)),
            };
            crc.update(&read_buf[..n]);
            total = total.saturating_add(n as u64);
            encoder.write_all(&read_buf[..n])?;
        }
    }
    encoder.finish()?;
    Ok((crc.sum(), total))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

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
        let report = pack_entries_with_memory_limit(&mut out, &entries, &opts, &[], 2048).unwrap();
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
