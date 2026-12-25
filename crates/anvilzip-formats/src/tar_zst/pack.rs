use std::cell::Cell;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::Path;
use std::rc::Rc;

use anvilzip_entropy::{ClassifierConfig, EntropyClassifier};
use anvilzip_types::{AnvilZipError, Result};

use crate::common::{
    ARCHIVE_WRITE_BUF_CAPACITY, CachedInputMeta, InputEntry, PackReport, collect_directory,
    default_worker_threads, read_prefix,
};
use crate::tar_zst::frame_writer::{FramedZstdWriter, PayloadTag, TaggingReader};
use crate::tar_zst::toc::{
    DEFAULT_FRAME_SIZE, MAX_FRAME_SIZE, TarZstToc, TocEntry, TocEntryKind, corrupt,
    write_toc_frame, write_zstd_seek_table,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TarZstPackOptions {
    pub frame_size: usize,
    pub compression_level: i32,
    pub threads: usize,
    pub adaptive_entropy: bool,
    pub entropy: ClassifierConfig,
}

impl Default for TarZstPackOptions {
    fn default() -> Self {
        Self {
            frame_size: DEFAULT_FRAME_SIZE,
            compression_level: 3,
            threads: default_worker_threads(),
            adaptive_entropy: true,
            entropy: ClassifierConfig::default(),
        }
    }
}

/// Packs `entries` in a single pass into a seekable `.tar.zst` archive consisting of
/// independent Zstandard frames followed by an RFC 8878 Zstandard seek table and
/// AnvilZip TOC skippable frame.
///
/// # Errors
///
/// Returns validation, filesystem I/O, or compression errors.
pub fn pack_entries_to_writer<W: Write>(
    writer: W,
    entries: &[InputEntry],
    options: &TarZstPackOptions,
) -> Result<PackReport> {
    if options.frame_size == 0 || options.frame_size > MAX_FRAME_SIZE {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid tar.zst frame size: {}", options.frame_size),
        )));
    }

    let classifier = EntropyClassifier::new(options.entropy);
    let payload_tag = Rc::new(Cell::new(PayloadTag::HeaderOrPadding));
    let zstd_writer = FramedZstdWriter::new(
        writer,
        options.frame_size,
        options.compression_level,
        options.threads,
        options.adaptive_entropy,
        Rc::clone(&payload_tag),
    );
    let mut builder = tar::Builder::new(zstd_writer);
    let mut toc_entries = Vec::with_capacity(entries.len());
    let mut report = PackReport::default();
    let mut sample_buf = Vec::new();

    for entry in entries {
        if entry.is_dir {
            append_dir_entry(&mut builder, entry, &mut toc_entries, &mut report)?;
            continue;
        }
        append_file_entry(
            &mut builder,
            entry,
            options,
            &classifier,
            &payload_tag,
            &mut sample_buf,
            &mut toc_entries,
            &mut report,
        )?;
    }

    payload_tag.set(PayloadTag::HeaderOrPadding);
    let zstd_writer = builder.into_inner()?;
    let (mut inner, frames) = zstd_writer.finish()?;
    write_zstd_seek_table(&mut inner, &frames)?;
    let toc = TarZstToc {
        frames,
        entries: toc_entries,
    };
    write_toc_frame(&mut inner, &toc, options.compression_level)?;
    inner.flush()?;

    Ok(report)
}

/// Collects `source_dir` contents and writes a single-pass seekable `.tar.zst` archive.
///
/// # Errors
///
/// Returns validation, filesystem I/O, or compression errors.
pub fn pack_directory(
    source_dir: &Path,
    archive_path: &Path,
    options: &TarZstPackOptions,
) -> Result<PackReport> {
    let entries = collect_directory(source_dir, false)?;
    let mut out =
        io::BufWriter::with_capacity(ARCHIVE_WRITE_BUF_CAPACITY, File::create(archive_path)?);
    let report = pack_entries_to_writer(&mut out, &entries, options)?;
    out.flush()?;
    Ok(report)
}

fn append_dir_entry<W: Write>(
    builder: &mut tar::Builder<FramedZstdWriter<W>>,
    entry: &InputEntry,
    toc_entries: &mut Vec<TocEntry>,
    report: &mut PackReport,
) -> Result<()> {
    let cached = if let Some(meta) = entry.cached_meta {
        meta
    } else {
        let meta = fs::symlink_metadata(&entry.source_path)?;
        CachedInputMeta::from_metadata(&meta, &entry.source_path)
    };
    let modified_unix_secs = cached.modified_unix_secs;
    let unix_mode = cached.unix_mode;

    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(unix_mode.unwrap_or(0o755));
    if let Some(secs) = modified_unix_secs.and_then(|s| u64::try_from(s).ok()) {
        header.set_mtime(secs);
    }
    header.set_cksum();

    builder.append_data(&mut header, entry.archive_path.as_str(), io::empty())?;
    toc_entries.push(TocEntry {
        path: entry.archive_path.clone(),
        kind: TocEntryKind::Directory,
        uncompressed_size: 0,
        data_offset: 0,
        unix_mode,
        modified_unix_secs,
    });
    report.entries_packed += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_file_entry<W: Write>(
    builder: &mut tar::Builder<FramedZstdWriter<W>>,
    entry: &InputEntry,
    options: &TarZstPackOptions,
    classifier: &EntropyClassifier,
    payload_tag: &Rc<Cell<PayloadTag>>,
    sample_buf: &mut Vec<u8>,
    toc_entries: &mut Vec<TocEntry>,
    report: &mut PackReport,
) -> Result<()> {
    let (cached, mut opened_file) = if let Some(meta) = entry.cached_meta {
        (meta, None)
    } else {
        let file = File::open(&entry.source_path)?;
        let meta = file.metadata()?;
        (
            CachedInputMeta::from_metadata(&meta, &entry.source_path),
            Some(file),
        )
    };
    let file_size = cached.size;
    let modified_unix_secs = cached.modified_unix_secs;
    let unix_mode = cached.unix_mode;

    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(file_size);
    header.set_mode(unix_mode.unwrap_or(0o644));
    if let Some(secs) = modified_unix_secs.and_then(|s| u64::try_from(s).ok()) {
        header.set_mtime(secs);
    }
    header.set_cksum();

    let incompressible = if file_size == 0 {
        let reader = TaggingReader {
            inner: io::empty(),
            tag: Rc::clone(payload_tag),
            incompressible: false,
        };
        builder.append_data(&mut header, entry.archive_path.as_str(), reader)?;
        false
    } else {
        let mut file = match opened_file.take() {
            Some(f) => f,
            None => File::open(&entry.source_path)?,
        };
        if options.adaptive_entropy {
            let cap = usize::try_from(file_size)
                .unwrap_or(usize::MAX)
                .min(options.entropy.sample_size.max(1));
            if sample_buf.len() < cap {
                sample_buf.resize(cap, 0);
            }
            let read = read_prefix(&mut file, &mut sample_buf[..cap])?;
            let incompressible = classifier
                .classify_bytes(&sample_buf[..read])
                .should_store();
            let chained = Cursor::new(&sample_buf[..read]).chain(file).take(file_size);
            let reader = TaggingReader {
                inner: chained,
                tag: Rc::clone(payload_tag),
                incompressible,
            };
            builder.append_data(&mut header, entry.archive_path.as_str(), reader)?;
            incompressible
        } else {
            let reader = TaggingReader {
                inner: file.take(file_size),
                tag: Rc::clone(payload_tag),
                incompressible: false,
            };
            builder.append_data(&mut header, entry.archive_path.as_str(), reader)?;
            false
        }
    };

    let pos_after = builder.get_ref().total_uncompressed_bytes();
    let padded_size = file_size.next_multiple_of(512);
    let data_offset = pos_after
        .checked_sub(padded_size)
        .ok_or_else(|| corrupt("tar payload offset underflow"))?;

    toc_entries.push(TocEntry {
        path: entry.archive_path.clone(),
        kind: TocEntryKind::File,
        uncompressed_size: file_size,
        data_offset,
        unix_mode,
        modified_unix_secs,
    });

    report.entries_packed += 1;
    report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(file_size);
    if incompressible || file_size == 0 {
        report.files_stored += 1;
    } else {
        report.files_compressed += 1;
    }
    Ok(())
}
