#[path = "pack_parallel.rs"]
mod pack_parallel;

use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anvilzip_entropy::{ClassifierConfig, EntropyClassifier};
use anvilzip_types::{AnvilZipError, Result};
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password};
use sevenz_rust2::{NtTime, SourceReader};

use crate::common::{
    ARCHIVE_WRITE_BUF_CAPACITY, CachedInputMeta, InputEntry, PackReport, collect_directory,
    read_prefix,
};
use crate::seven_z::{LazyFileReader, default_threads, map_7z_error};
use tracing::warn;

/// Default solid block cap (16 MiB) balancing LZMA2 ratio against fast random access.
pub const DEFAULT_SOLID_BLOCK_SIZE: u64 = 16 * 1024 * 1024;
const MAX_SOLID_BLOCK_SIZE: u64 = 512 * 1024 * 1024;
const MIN_LZMA2_MT_CHUNK_SIZE: u64 = 4 * 1024 * 1024;
const PARALLEL_CLASSIFY_MIN_FILES: usize = 32;
const STORE_READ_BUF_CAPACITY: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SevenZPackOptions {
    pub solid_block_size: u64,
    pub compression_level: u32,
    pub threads: u32,
    pub adaptive_entropy: bool,
    pub store_only: bool,
    pub entropy: ClassifierConfig,
    pub password: Option<String>,
    pub encrypt_header: bool,
}

impl Default for SevenZPackOptions {
    fn default() -> Self {
        Self {
            solid_block_size: DEFAULT_SOLID_BLOCK_SIZE,
            compression_level: 5,
            threads: default_threads(),
            adaptive_entropy: true,
            store_only: false,
            entropy: ClassifierConfig::default(),
            password: None,
            encrypt_header: true,
        }
    }
}

impl SevenZPackOptions {
    #[must_use]
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    #[must_use]
    pub const fn with_solid_block_size(mut self, bytes: u64) -> Self {
        self.solid_block_size = bytes;
        self
    }

    #[must_use]
    pub const fn with_compression_level(mut self, level: u32) -> Self {
        self.compression_level = level;
        self
    }
}

struct PlannedFile<'a> {
    entry: &'a InputEntry,
    size: u64,
    ext_key: String,
    archive_entry: ArchiveEntry,
}

/// Packs `entries` into a `.7z` archive using Chunked Solid layout:
///
/// - Directories and empty files are recorded without data streams.
/// - Incompressible files (detected via [`EntropyClassifier`]) are written as individual
///   `COPY` blocks with zero compression CPU overhead and O(1) random access.
/// - Compressible files are grouped by extension and partitioned into independent `LZMA2`
///   solid blocks capped at [`SevenZPackOptions::solid_block_size`].
///
/// # Errors
///
/// Returns validation, filesystem I/O, or 7z encoding errors.
pub fn pack_entries_to_writer<W: Write + Seek>(
    writer: W,
    entries: &[InputEntry],
    options: &SevenZPackOptions,
) -> Result<PackReport> {
    if options.solid_block_size == 0 || options.solid_block_size > MAX_SOLID_BLOCK_SIZE {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid 7z solid block size: {}", options.solid_block_size),
        )));
    }

    let classifier = EntropyClassifier::new(options.entropy);
    let mut empty_entries = Vec::new();
    let mut store_files = Vec::new();
    let mut compress_files = Vec::new();
    let mut entropy_candidates = Vec::new();

    for entry in entries {
        if entry.is_dir {
            empty_entries.push(build_archive_entry(entry, true)?);
            continue;
        }
        let cached = resolve_cached_meta(entry)?;
        let archive_entry = build_archive_entry_from_meta(entry, false, cached);
        if cached.size == 0 {
            empty_entries.push(archive_entry);
            continue;
        }
        let planned = PlannedFile {
            entry,
            size: cached.size,
            ext_key: extension_group_key(entry.archive_path.as_str()),
            archive_entry,
        };
        if options.store_only {
            store_files.push(planned);
        } else if !options.adaptive_entropy {
            compress_files.push(planned);
        } else {
            entropy_candidates.push(planned);
        }
    }

    classify_entropy_candidates(
        entropy_candidates,
        options,
        &classifier,
        &mut store_files,
        &mut compress_files,
    )?;

    // Group compressible files by extension first so LZMA2 shares dictionary context
    // across similar file types inside each solid chunk.
    compress_files.sort_by(|a, b| {
        a.ext_key
            .cmp(&b.ext_key)
            .then_with(|| a.entry.archive_path.cmp(&b.entry.archive_path))
    });
    store_files.sort_by(|a, b| a.entry.archive_path.cmp(&b.entry.archive_path));

    let mut archive = ArchiveWriter::new(writer).map_err(map_7z_error)?;
    archive.set_encrypt_header(options.encrypt_header);

    let mut report = PackReport::default();

    for empty in empty_entries {
        let is_file = !empty.is_directory;
        archive
            .push_archive_entry(empty, None::<io::Empty>)
            .map_err(map_7z_error)?;
        report.entries_packed += 1;
        if is_file {
            report.files_stored += 1;
        }
    }

    write_store_files(&mut archive, store_files, options, &mut report)?;
    write_solid_chunks(&mut archive, compress_files, options, &mut report)?;

    // Ensure content methods retain AES options if encryption was enabled and no
    // compress blocks ran after empty entries.
    if let Some(pw) = options.password.as_deref() {
        archive.set_content_methods(build_lzma2_methods(options, Some(pw)));
    }

    archive.finish()?;
    Ok(report)
}

/// Collects `source_dir` contents and writes a Chunked Solid `.7z` archive at `archive_path`.
///
/// # Errors
///
/// Returns validation, filesystem I/O, or 7z encoding errors.
pub fn pack_directory(
    source_dir: &Path,
    archive_path: &Path,
    options: &SevenZPackOptions,
) -> Result<PackReport> {
    let entries = collect_directory(source_dir, false)?;
    let mut out =
        io::BufWriter::with_capacity(ARCHIVE_WRITE_BUF_CAPACITY, File::create(archive_path)?);
    let report = pack_entries_to_writer(&mut out, &entries, options)?;
    out.flush()?;
    Ok(report)
}

type IndexedFlagResult = (usize, Result<bool>);

fn classify_entropy_candidates<'a>(
    candidates: Vec<PlannedFile<'a>>,
    options: &SevenZPackOptions,
    classifier: &EntropyClassifier,
    store_files: &mut Vec<PlannedFile<'a>>,
    compress_files: &mut Vec<PlannedFile<'a>>,
) -> Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }

    let sample_size = options.entropy.sample_size.max(1);
    let threads = usize::try_from(options.threads).unwrap_or(1).max(1);
    if threads <= 1 || candidates.len() < PARALLEL_CLASSIFY_MIN_FILES {
        let mut buf = vec![0u8; sample_size];
        for planned in candidates {
            if classify_file_prefix(&planned.entry.source_path, classifier, &mut buf)? {
                store_files.push(planned);
            } else {
                compress_files.push(planned);
            }
        }
        return Ok(());
    }

    let worker_count = threads.min(candidates.len());
    let next_idx = AtomicUsize::new(0);
    let abort_on_err = AtomicBool::new(false);

    let worker_outputs: Vec<Result<Vec<IndexedFlagResult>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| {
                let items = &candidates;
                let next_ref = &next_idx;
                let abort_ref = &abort_on_err;
                scope.spawn(move || {
                    let mut local = Vec::new();
                    let mut buf = vec![0u8; sample_size];
                    loop {
                        if abort_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= items.len() {
                            break;
                        }
                        let res = classify_file_prefix(
                            &items[idx].entry.source_path,
                            classifier,
                            &mut buf,
                        );
                        let failed = res.is_err();
                        local.push((idx, res));
                        if failed {
                            abort_ref.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    local
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| {
                h.join().map_err(|_| {
                    AnvilZipError::Io(io::Error::other(
                        "7z entropy classification worker thread panicked",
                    ))
                })
            })
            .collect()
    });

    let mut flags = vec![false; candidates.len()];
    for worker_res in worker_outputs {
        for (idx, flag_res) in worker_res? {
            flags[idx] = flag_res?;
        }
    }

    for (planned, should_store) in candidates.into_iter().zip(flags) {
        if should_store {
            store_files.push(planned);
        } else {
            compress_files.push(planned);
        }
    }
    Ok(())
}

fn classify_file_prefix(
    path: &Path,
    classifier: &EntropyClassifier,
    buf: &mut [u8],
) -> Result<bool> {
    let mut file = File::open(path)?;
    let n = read_prefix(&mut file, buf)?;
    Ok(n == 0 || classifier.classify_bytes(&buf[..n]).should_store())
}

fn write_store_files<W: Write + Seek>(
    archive: &mut ArchiveWriter<W>,
    store_files: Vec<PlannedFile<'_>>,
    options: &SevenZPackOptions,
    report: &mut PackReport,
) -> Result<()> {
    if store_files.is_empty() {
        return Ok(());
    }

    let pw = options.password.as_deref();
    for item in store_files {
        archive.set_content_methods(build_copy_methods(pw));
        let file = io::BufReader::with_capacity(
            STORE_READ_BUF_CAPACITY,
            File::open(&item.entry.source_path)?,
        );
        let written = archive
            .push_archive_entry(item.archive_entry, Some(file))
            .map_err(map_7z_error)?
            .size();
        report.entries_packed += 1;
        report.files_stored += 1;
        report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(written);
    }
    Ok(())
}

fn write_solid_chunks<W: Write + Seek>(
    archive: &mut ArchiveWriter<W>,
    compress_files: Vec<PlannedFile<'_>>,
    options: &SevenZPackOptions,
    report: &mut PackReport,
) -> Result<()> {
    if compress_files.is_empty() {
        return Ok(());
    }

    let pw = options.password.as_deref();
    let mut chunks: Vec<Vec<PlannedFile<'_>>> = Vec::new();
    let mut current: Vec<PlannedFile<'_>> = Vec::new();
    let mut chunk_bytes: u64 = 0;

    for item in compress_files {
        if !current.is_empty() && chunk_bytes.saturating_add(item.size) > options.solid_block_size {
            chunks.push(std::mem::take(&mut current));
            chunk_bytes = 0;
        }
        chunk_bytes = chunk_bytes.saturating_add(item.size);
        current.push(item);
    }
    if !current.is_empty() {
        chunks.push(current);
    }

    if chunks.len() <= 1 || options.threads <= 1 {
        for mut chunk in chunks {
            flush_solid_chunk(archive, &mut chunk, options, pw, report)?;
        }
        return Ok(());
    }

    pack_parallel::write_solid_chunks_parallel(archive, chunks, options, pw, report)
}

fn flush_solid_chunk<W: Write + Seek>(
    archive: &mut ArchiveWriter<W>,
    chunk: &mut Vec<PlannedFile<'_>>,
    options: &SevenZPackOptions,
    password: Option<&str>,
    report: &mut PackReport,
) -> Result<()> {
    archive.set_content_methods(build_lzma2_methods(options, password));

    let items: Vec<PlannedFile<'_>> = std::mem::take(chunk);
    let mut entries = Vec::with_capacity(items.len());
    let mut readers = Vec::with_capacity(items.len());
    let mut expected_bytes = 0u64;

    for item in items {
        expected_bytes = expected_bytes.saturating_add(item.size);
        entries.push(item.archive_entry);
        readers.push(SourceReader::new(LazyFileReader::new(
            item.entry.source_path.clone(),
        )));
    }

    let count = entries.len() as u64;
    archive
        .push_archive_entries(entries, readers)
        .map_err(map_7z_error)?;

    report.entries_packed += count;
    report.files_compressed += count;
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(expected_bytes);
    Ok(())
}

fn build_copy_methods(password: Option<&str>) -> Vec<EncoderConfiguration> {
    let mut methods = Vec::with_capacity(2);
    if let Some(pw) = password {
        methods.push(AesEncoderOptions::new(Password::from(pw)).into());
    }
    methods.push(EncoderConfiguration::new(EncoderMethod::COPY));
    methods
}

fn build_lzma2_methods(
    options: &SevenZPackOptions,
    password: Option<&str>,
) -> Vec<EncoderConfiguration> {
    build_lzma2_methods_with_threads(options, options.threads, password)
}

fn build_lzma2_methods_with_threads(
    options: &SevenZPackOptions,
    threads: u32,
    password: Option<&str>,
) -> Vec<EncoderConfiguration> {
    let level = options.compression_level.min(9);
    let lzma2 = if threads > 1 {
        Lzma2Options::from_level_mt(level, threads, MIN_LZMA2_MT_CHUNK_SIZE)
    } else {
        Lzma2Options::from_level(level)
    };

    let mut methods = Vec::with_capacity(2);
    if let Some(pw) = password {
        methods.push(AesEncoderOptions::new(Password::from(pw)).into());
    }
    methods.push(lzma2.into());
    methods
}

fn resolve_cached_meta(input: &InputEntry) -> Result<CachedInputMeta> {
    if let Some(meta) = input.cached_meta {
        Ok(meta)
    } else {
        let meta = fs::symlink_metadata(&input.source_path)?;
        Ok(CachedInputMeta::from_metadata(&meta, &input.source_path))
    }
}

fn build_archive_entry(input: &InputEntry, is_dir: bool) -> Result<ArchiveEntry> {
    let cached = resolve_cached_meta(input)?;
    Ok(build_archive_entry_from_meta(input, is_dir, cached))
}

fn build_archive_entry_from_meta(
    input: &InputEntry,
    is_dir: bool,
    cached: CachedInputMeta,
) -> ArchiveEntry {
    let mut entry = if is_dir {
        ArchiveEntry::new_directory(input.archive_path.as_str())
    } else {
        ArchiveEntry::new_file(input.archive_path.as_str())
    };

    if let Some(modified) = cached.modified {
        match NtTime::try_from(modified) {
            Ok(nt) if u64::from(nt) > 0 => {
                entry.last_modified_date = nt;
                entry.has_last_modified_date = true;
            }
            Ok(_) => {}
            Err(err) => {
                warn!(
                    path = %input.source_path.display(),
                    error = ?err,
                    "failed to convert modification time to 7z NtTime"
                );
            }
        }
    }

    #[cfg(unix)]
    {
        let mode = cached
            .unix_mode
            .unwrap_or(if is_dir { 0o755 } else { 0o644 });
        let file_type = if is_dir { 0o040_000 } else { 0o100_000 };
        let win_dir_flag = if is_dir { 0x10 } else { 0x20 };
        entry.windows_attributes = ((file_type | mode) << 16) | 0x8000 | win_dir_flag;
        entry.has_windows_attributes = true;
    }

    entry
}

fn extension_group_key(archive_path: &str) -> String {
    Path::new(archive_path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}
