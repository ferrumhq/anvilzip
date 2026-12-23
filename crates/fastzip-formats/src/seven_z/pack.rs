use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::Path;

use fastzip_entropy::{ClassifierConfig, DEFAULT_SAMPLE_SIZE, EntropyClassifier};
use fastzip_types::{FastZipError, Result};
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password};
use sevenz_rust2::{NtTime, SourceReader};

use crate::common::{InputEntry, PackReport, collect_directory, read_prefix};
use crate::seven_z::{default_threads, map_7z_error};

/// Default solid block cap (16 MiB) balancing LZMA2 ratio against fast random access.
pub const DEFAULT_SOLID_BLOCK_SIZE: u64 = 16 * 1024 * 1024;
const MAX_SOLID_BLOCK_SIZE: u64 = 512 * 1024 * 1024;
const MIN_LZMA2_MT_CHUNK_SIZE: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct SevenZPackOptions {
    pub solid_block_size: u64,
    pub compression_level: u32,
    pub threads: u32,
    pub adaptive_entropy: bool,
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
        return Err(FastZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid 7z solid block size: {}", options.solid_block_size),
        )));
    }

    let classifier = EntropyClassifier::new(options.entropy);
    let mut empty_entries = Vec::new();
    let mut store_files = Vec::new();
    let mut compress_files = Vec::new();

    for entry in entries {
        if entry.is_dir {
            empty_entries.push(build_archive_entry(entry, true)?);
            continue;
        }
        classify_file_entry(
            entry,
            options,
            &classifier,
            &mut empty_entries,
            &mut store_files,
            &mut compress_files,
        )?;
    }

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
    let out = File::create(archive_path)?;
    pack_entries_to_writer(out, &entries, options)
}

fn classify_file_entry<'a>(
    entry: &'a InputEntry,
    options: &SevenZPackOptions,
    classifier: &EntropyClassifier,
    empty_entries: &mut Vec<ArchiveEntry>,
    store_files: &mut Vec<PlannedFile<'a>>,
    compress_files: &mut Vec<PlannedFile<'a>>,
) -> Result<()> {
    let mut file = File::open(&entry.source_path)?;
    let size = file.metadata()?.len();
    let archive_entry = build_archive_entry(entry, false)?;

    if size == 0 {
        empty_entries.push(archive_entry);
        return Ok(());
    }

    let should_store = if options.adaptive_entropy {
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
        classifier.classify_bytes(prefix).should_store()
    } else {
        false
    };

    let planned = PlannedFile {
        entry,
        size,
        ext_key: extension_group_key(entry.archive_path.as_str()),
        archive_entry,
    };

    if should_store {
        store_files.push(planned);
    } else {
        compress_files.push(planned);
    }
    Ok(())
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
        let file = File::open(&item.entry.source_path)?;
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
    let mut chunk: Vec<PlannedFile<'_>> = Vec::new();
    let mut chunk_bytes: u64 = 0;

    for item in compress_files {
        if !chunk.is_empty() && chunk_bytes.saturating_add(item.size) > options.solid_block_size {
            flush_solid_chunk(archive, &mut chunk, options, pw, report)?;
            chunk_bytes = 0;
        }
        chunk_bytes = chunk_bytes.saturating_add(item.size);
        chunk.push(item);
    }

    if !chunk.is_empty() {
        flush_solid_chunk(archive, &mut chunk, options, pw, report)?;
    }

    Ok(())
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
    let level = options.compression_level.min(9);
    let lzma2 = if options.threads > 1 {
        Lzma2Options::from_level_mt(level, options.threads, MIN_LZMA2_MT_CHUNK_SIZE)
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

fn build_archive_entry(input: &InputEntry, is_dir: bool) -> Result<ArchiveEntry> {
    let mut entry = if is_dir {
        ArchiveEntry::new_directory(input.archive_path.as_str())
    } else {
        ArchiveEntry::new_file(input.archive_path.as_str())
    };

    let meta = fs::symlink_metadata(&input.source_path)?;
    if let Ok(modified) = meta.modified()
        && let Ok(nt) = NtTime::try_from(modified)
        && u64::from(nt) > 0
    {
        entry.last_modified_date = nt;
        entry.has_last_modified_date = true;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        let file_type = if is_dir { 0o040_000 } else { 0o100_000 };
        let win_dir_flag = if is_dir { 0x10 } else { 0x20 };
        entry.windows_attributes = ((file_type | mode) << 16) | 0x8000 | win_dir_flag;
        entry.has_windows_attributes = true;
    }

    Ok(entry)
}

fn extension_group_key(archive_path: &str) -> String {
    Path::new(archive_path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

/// Defers opening each source file until the solid encoder begins reading it,
/// bounding open file descriptors to 1 per solid block regardless of entry count.
struct LazyFileReader {
    path: std::path::PathBuf,
    file: Option<File>,
    finished: bool,
}

impl LazyFileReader {
    const fn new(path: std::path::PathBuf) -> Self {
        Self {
            path,
            file: None,
            finished: false,
        }
    }
}

impl Read for LazyFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished {
            return Ok(0);
        }
        let file = match self.file.as_mut() {
            Some(f) => f,
            None => self.file.insert(File::open(&self.path)?),
        };
        let n = file.read(buf)?;
        if n == 0 {
            self.file = None;
            self.finished = true;
        }
        Ok(n)
    }
}
