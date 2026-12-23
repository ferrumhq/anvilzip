use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::time::UNIX_EPOCH;

use fastzip_entropy::{ClassifierConfig, EntropyClassifier};
use fastzip_types::{FastZipError, Result};

use crate::common::{InputEntry, PackReport, collect_directory};
use crate::tar_zst::toc::{
    DEFAULT_FRAME_SIZE, FrameIndexEntry, TarZstToc, TocEntry, TocEntryKind, corrupt,
    write_toc_frame, write_zstd_seek_table,
};

const INCOMPRESSIBLE_ZSTD_LEVEL: i32 = -5;
const MAX_FRAME_SIZE: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TarZstPackOptions {
    pub frame_size: usize,
    pub compression_level: i32,
    pub adaptive_entropy: bool,
    pub entropy: ClassifierConfig,
}

impl Default for TarZstPackOptions {
    fn default() -> Self {
        Self {
            frame_size: DEFAULT_FRAME_SIZE,
            compression_level: 3,
            adaptive_entropy: true,
            entropy: ClassifierConfig::default(),
        }
    }
}

/// Packs `entries` in a single pass into a seekable `.tar.zst` archive consisting of
/// independent Zstandard frames followed by an RFC 8878 Zstandard seek table and
/// FastZip TOC skippable frame.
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
        return Err(FastZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid tar.zst frame size: {}", options.frame_size),
        )));
    }

    let zstd_writer = FramedZstdWriter::new(writer, options);
    let mut builder = tar::Builder::new(zstd_writer);
    let mut toc_entries = Vec::with_capacity(entries.len());
    let mut report = PackReport::default();

    for entry in entries {
        if entry.is_dir {
            let meta = fs::symlink_metadata(&entry.source_path)?;
            let (unix_mode, mtime) = extract_fs_attrs(&meta, 0o755);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(unix_mode);
            if let Some(secs) = mtime.and_then(|s| u64::try_from(s).ok()) {
                header.set_mtime(secs);
            }
            builder.append_data(&mut header, entry.archive_path.as_str(), io::empty())?;

            toc_entries.push(TocEntry {
                path: entry.archive_path.clone(),
                kind: TocEntryKind::Directory,
                uncompressed_size: 0,
                data_offset: 0,
                unix_mode: Some(unix_mode),
                modified_unix_secs: mtime,
            });
            report.entries_packed += 1;
            continue;
        }

        let mut file = File::open(&entry.source_path)?;
        let meta = file.metadata()?;
        let file_len = meta.len();
        let (unix_mode, mtime) = extract_fs_attrs(&meta, 0o644);

        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(file_len);
        header.set_mode(unix_mode);
        if let Some(secs) = mtime.and_then(|s| u64::try_from(s).ok()) {
            header.set_mtime(secs);
        }
        builder.append_data(&mut header, entry.archive_path.as_str(), &mut file)?;

        // TAR pads each entry payload to a 512-byte boundary right after the payload ends.
        let end_offset = builder.get_ref().uncompressed_written();
        let padded_size = file_len
            .checked_add(511)
            .map(|v| (v / 512) * 512)
            .ok_or_else(|| corrupt("tar entry padded size overflow"))?;
        let data_offset = end_offset
            .checked_sub(padded_size)
            .ok_or_else(|| corrupt("tar entry data offset underflow"))?;

        toc_entries.push(TocEntry {
            path: entry.archive_path.clone(),
            kind: TocEntryKind::File,
            uncompressed_size: file_len,
            data_offset,
            unix_mode: Some(unix_mode),
            modified_unix_secs: mtime,
        });
        report.entries_packed += 1;
        report.files_compressed += 1;
        report.uncompressed_bytes = report.uncompressed_bytes.saturating_add(file_len);
    }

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
    let out = File::create(archive_path)?;
    pack_entries_to_writer(out, &entries, options)
}

#[cfg_attr(unix, allow(unused_variables))]
fn extract_fs_attrs(meta: &fs::Metadata, default_mode: u32) -> (u32, Option<i64>) {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = default_mode;

    let mtime = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok());

    (mode, mtime)
}

struct FramedZstdWriter<W> {
    inner: W,
    buf: Vec<u8>,
    frame_size: usize,
    compression_level: i32,
    adaptive_entropy: bool,
    classifier: EntropyClassifier,
    compressed_offset: u64,
    decompressed_offset: u64,
    frames: Vec<FrameIndexEntry>,
}

impl<W: Write> FramedZstdWriter<W> {
    fn new(inner: W, options: &TarZstPackOptions) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(options.frame_size.min(DEFAULT_FRAME_SIZE)),
            frame_size: options.frame_size,
            compression_level: options.compression_level,
            adaptive_entropy: options.adaptive_entropy,
            classifier: EntropyClassifier::new(options.entropy),
            compressed_offset: 0,
            decompressed_offset: 0,
            frames: Vec::new(),
        }
    }

    const fn uncompressed_written(&self) -> u64 {
        self.decompressed_offset
            .saturating_add(self.buf.len() as u64)
    }

    fn flush_frame(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }

        let level =
            if self.adaptive_entropy && self.classifier.classify_bytes(&self.buf).should_store() {
                INCOMPRESSIBLE_ZSTD_LEVEL
            } else {
                self.compression_level
            };

        let compressed = zstd::bulk::compress(&self.buf, level)?;
        let compressed_size = u32::try_from(compressed.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "compressed zstd frame exceeds u32 size",
            )
        })?;
        let decompressed_size = u32::try_from(self.buf.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "uncompressed zstd frame exceeds u32 size",
            )
        })?;

        self.inner.write_all(&compressed)?;
        self.frames.push(FrameIndexEntry {
            compressed_offset: self.compressed_offset,
            compressed_size,
            decompressed_offset: self.decompressed_offset,
            decompressed_size,
        });

        self.compressed_offset = self
            .compressed_offset
            .saturating_add(u64::from(compressed_size));
        self.decompressed_offset = self
            .decompressed_offset
            .saturating_add(u64::from(decompressed_size));
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<(W, Vec<FrameIndexEntry>)> {
        self.flush_frame()?;
        Ok((self.inner, self.frames))
    }
}

impl<W: Write> Write for FramedZstdWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            let space = self.frame_size - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == self.frame_size {
                self.flush_frame()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
