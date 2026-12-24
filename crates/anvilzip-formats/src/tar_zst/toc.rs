use std::io::{self, Read, Seek, SeekFrom, Write};

use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, Result, SafeRelativePath,
};

pub const DEFAULT_FRAME_SIZE: usize = 4 * 1024 * 1024;
const MAX_FRAME_SIZE_U32: u32 = 128 * 1024 * 1024;
pub const MAX_FRAME_SIZE: usize = MAX_FRAME_SIZE_U32 as usize;
pub const ZSTD_SEEK_TABLE_SKIPPABLE_MAGIC: u32 = 0x184D_2A5E;
pub const ZSTD_SEEK_TABLE_FOOTER_MAGIC: u32 = 0x8F92_EAB1;
pub const ANVILZIP_TOC_SKIPPABLE_MAGIC: u32 = 0x184D_2A5F;
pub const ANVILZIP_TOC_FOOTER_MAGIC: &[u8; 8] = b"AZTOC001";

const TOC_FOOTER_LEN: u64 = 16;
const SKIPPABLE_HEADER_LEN: u64 = 8;
const MAX_TOC_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const MAX_PREALLOC_ITEMS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameIndexEntry {
    pub compressed_offset: u64,
    pub compressed_size: u32,
    pub decompressed_offset: u64,
    pub decompressed_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TocEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TocEntry {
    pub path: SafeRelativePath,
    pub kind: TocEntryKind,
    pub uncompressed_size: u64,
    pub data_offset: u64,
    pub unix_mode: Option<u32>,
    pub modified_unix_secs: Option<i64>,
}

impl TocEntry {
    #[must_use]
    pub fn into_metadata(self) -> EntryMetadata {
        EntryMetadata {
            path: self.path,
            kind: match self.kind {
                TocEntryKind::File => EntryKind::File,
                TocEntryKind::Directory => EntryKind::Directory,
            },
            uncompressed_size: self.uncompressed_size,
            compressed_size: 0,
            method: CompressionMethod::Zstd,
            modified_unix_secs: self.modified_unix_secs,
            unix_mode: self.unix_mode,
            encrypted: false,
        }
    }

    #[must_use]
    pub fn to_metadata(&self) -> EntryMetadata {
        EntryMetadata {
            path: self.path.clone(),
            kind: match self.kind {
                TocEntryKind::File => EntryKind::File,
                TocEntryKind::Directory => EntryKind::Directory,
            },
            uncompressed_size: self.uncompressed_size,
            compressed_size: 0,
            method: CompressionMethod::Zstd,
            modified_unix_secs: self.modified_unix_secs,
            unix_mode: self.unix_mode,
            encrypted: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TarZstToc {
    pub frames: Vec<FrameIndexEntry>,
    pub entries: Vec<TocEntry>,
}

impl TarZstToc {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let frame_count =
            u32::try_from(self.frames.len()).map_err(|_| corrupt("too many frames"))?;
        let entry_count =
            u32::try_from(self.entries.len()).map_err(|_| corrupt("too many TOC entries"))?;

        let mut out = Vec::new();
        out.extend_from_slice(&frame_count.to_le_bytes());
        for frame in &self.frames {
            out.extend_from_slice(&frame.compressed_offset.to_le_bytes());
            out.extend_from_slice(&frame.compressed_size.to_le_bytes());
            out.extend_from_slice(&frame.decompressed_offset.to_le_bytes());
            out.extend_from_slice(&frame.decompressed_size.to_le_bytes());
        }

        out.extend_from_slice(&entry_count.to_le_bytes());
        for entry in &self.entries {
            let path_bytes = entry.path.as_str().as_bytes();
            let path_len =
                u32::try_from(path_bytes.len()).map_err(|_| corrupt("entry path too long"))?;
            let kind_byte = match entry.kind {
                TocEntryKind::File => 0u8,
                TocEntryKind::Directory => 1u8,
            };
            let flags = u8::from(entry.unix_mode.is_some())
                | (u8::from(entry.modified_unix_secs.is_some()) << 1);

            out.push(kind_byte);
            out.push(flags);
            out.extend_from_slice(&path_len.to_le_bytes());
            out.extend_from_slice(path_bytes);
            out.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
            out.extend_from_slice(&entry.data_offset.to_le_bytes());
            if let Some(mode) = entry.unix_mode {
                out.extend_from_slice(&mode.to_le_bytes());
            }
            if let Some(mtime) = entry.modified_unix_secs {
                out.extend_from_slice(&mtime.to_le_bytes());
            }
        }

        Ok(out)
    }
}

impl TarZstToc {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut cur = SliceCursor::new(bytes);

        let frame_count = cur.read_u32()? as usize;
        let mut frames = Vec::with_capacity(frame_count.min(MAX_PREALLOC_ITEMS));
        let mut prev_comp_end = 0u64;
        let mut prev_decomp_end = 0u64;
        for _ in 0..frame_count {
            let compressed_offset = cur.read_u64()?;
            let compressed_size = cur.read_u32()?;
            let decompressed_offset = cur.read_u64()?;
            let decompressed_size = cur.read_u32()?;

            if compressed_size == 0 {
                return Err(corrupt("empty compressed frame in tar.zst TOC"));
            }
            if decompressed_size == 0 || decompressed_size > MAX_FRAME_SIZE_U32 {
                return Err(corrupt("invalid frame decompressed size in tar.zst TOC"));
            }
            if compressed_offset < prev_comp_end {
                return Err(corrupt(
                    "non-monotonic compressed frame offsets in tar.zst TOC",
                ));
            }
            prev_comp_end = compressed_offset
                .checked_add(u64::from(compressed_size))
                .ok_or_else(|| corrupt("frame compressed offset overflow"))?;
            if decompressed_offset < prev_decomp_end {
                return Err(corrupt("non-monotonic frame offsets in tar.zst TOC"));
            }
            prev_decomp_end = decompressed_offset
                .checked_add(u64::from(decompressed_size))
                .ok_or_else(|| corrupt("frame decompressed offset overflow"))?;

            frames.push(FrameIndexEntry {
                compressed_offset,
                compressed_size,
                decompressed_offset,
                decompressed_size,
            });
        }

        let entry_count = cur.read_u32()? as usize;
        let mut entries = Vec::with_capacity(entry_count.min(MAX_PREALLOC_ITEMS));
        for _ in 0..entry_count {
            let kind = match cur.read_u8()? {
                0 => TocEntryKind::File,
                1 => TocEntryKind::Directory,
                _ => return Err(corrupt("invalid entry kind in tar.zst TOC")),
            };
            let flags = cur.read_u8()?;
            let path_len = cur.read_u32()? as usize;
            let raw_path = std::str::from_utf8(cur.read_bytes(path_len)?)
                .map_err(|_| corrupt("non-UTF-8 entry path in tar.zst TOC"))?;
            let path = SafeRelativePath::parse(raw_path)?;
            let uncompressed_size = cur.read_u64()?;
            let data_offset = cur.read_u64()?;
            let unix_mode = if (flags & 1) != 0 {
                Some(cur.read_u32()?)
            } else {
                None
            };
            let modified_unix_secs = if (flags & 2) != 0 {
                Some(cur.read_i64()?)
            } else {
                None
            };

            entries.push(TocEntry {
                path,
                kind,
                uncompressed_size,
                data_offset,
                unix_mode,
                modified_unix_secs,
            });
        }

        if !cur.is_empty() {
            return Err(corrupt("trailing bytes in tar.zst TOC payload"));
        }

        Ok(Self { frames, entries })
    }
}

/// Writes an official Zstandard Seekable Format seek table as an RFC 8878 skippable frame.
pub(crate) fn write_zstd_seek_table<W: Write>(
    writer: &mut W,
    frames: &[FrameIndexEntry],
) -> Result<()> {
    let num_frames = u32::try_from(frames.len()).map_err(|_| corrupt("too many zstd frames"))?;
    let payload_len = u32::try_from(frames.len() * 8 + 9)
        .map_err(|_| corrupt("zstd seek table exceeds u32 frame size"))?;

    writer.write_all(&ZSTD_SEEK_TABLE_SKIPPABLE_MAGIC.to_le_bytes())?;
    writer.write_all(&payload_len.to_le_bytes())?;
    for frame in frames {
        writer.write_all(&frame.compressed_size.to_le_bytes())?;
        writer.write_all(&frame.decompressed_size.to_le_bytes())?;
    }
    writer.write_all(&num_frames.to_le_bytes())?;
    writer.write_all(&[0u8])?;
    writer.write_all(&ZSTD_SEEK_TABLE_FOOTER_MAGIC.to_le_bytes())?;
    Ok(())
}

/// Writes the compressed AnvilZip TOC as an RFC 8878 skippable frame at EOF.
pub(crate) fn write_toc_frame<W: Write>(
    writer: &mut W,
    toc: &TarZstToc,
    compression_level: i32,
) -> Result<()> {
    let raw = toc.encode()?;
    let uncompressed_len =
        u32::try_from(raw.len()).map_err(|_| corrupt("TOC exceeds u32 length"))?;
    let compressed = zstd::bulk::compress(&raw, compression_level)?;
    let compressed_len =
        u32::try_from(compressed.len()).map_err(|_| corrupt("compressed TOC exceeds u32"))?;
    let frame_payload_len = compressed_len
        .checked_add(16)
        .ok_or_else(|| corrupt("TOC frame length overflow"))?;

    writer.write_all(&ANVILZIP_TOC_SKIPPABLE_MAGIC.to_le_bytes())?;
    writer.write_all(&frame_payload_len.to_le_bytes())?;
    writer.write_all(&compressed)?;
    writer.write_all(&compressed_len.to_le_bytes())?;
    writer.write_all(&uncompressed_len.to_le_bytes())?;
    writer.write_all(ANVILZIP_TOC_FOOTER_MAGIC)?;
    Ok(())
}

/// Reads and validates the trailing AnvilZip TOC skippable frame if present.
///
/// Returns `Ok(None)` for standard `.tar.zst` archives that do not contain a AnvilZip TOC.
pub(crate) fn read_toc_from_reader<R: Read + Seek>(reader: &mut R) -> Result<Option<TarZstToc>> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < SKIPPABLE_HEADER_LEN + TOC_FOOTER_LEN {
        return Ok(None);
    }

    reader.seek(SeekFrom::Start(file_len - TOC_FOOTER_LEN))?;
    let mut footer = [0u8; 16];
    reader.read_exact(&mut footer)?;
    if &footer[8..16] != ANVILZIP_TOC_FOOTER_MAGIC {
        return Ok(None);
    }

    let compressed_len = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
    let uncompressed_len = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    if uncompressed_len as usize > MAX_TOC_UNCOMPRESSED_BYTES {
        return Err(corrupt("tar.zst TOC exceeds maximum allowed size"));
    }

    let total_frame_len = SKIPPABLE_HEADER_LEN
        .checked_add(u64::from(compressed_len))
        .and_then(|v| v.checked_add(TOC_FOOTER_LEN))
        .ok_or_else(|| corrupt("tar.zst TOC frame length overflow"))?;
    if total_frame_len > file_len {
        return Err(corrupt("tar.zst TOC frame length exceeds archive size"));
    }

    let toc_start = file_len - total_frame_len;
    reader.seek(SeekFrom::Start(toc_start))?;
    let mut header = [0u8; 8];
    reader.read_exact(&mut header)?;
    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let payload_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let expected_payload_len = compressed_len
        .checked_add(16)
        .ok_or_else(|| corrupt("tar.zst TOC header payload overflow"))?;
    if magic != ANVILZIP_TOC_SKIPPABLE_MAGIC || payload_len != expected_payload_len {
        return Err(corrupt("invalid AnvilZip TOC skippable frame header"));
    }

    let mut compressed = vec![0u8; compressed_len as usize];
    reader.read_exact(&mut compressed)?;

    let mut decoder = zstd::stream::read::Decoder::new(io::Cursor::new(&compressed))?;
    let mut raw = Vec::with_capacity((uncompressed_len as usize).min(MAX_PREALLOC_ITEMS * 64));
    let mut limited = decoder.by_ref().take(u64::from(uncompressed_len) + 1);
    limited.read_to_end(&mut raw)?;
    if raw.len() != uncompressed_len as usize {
        return Err(corrupt("decompressed tar.zst TOC size mismatch"));
    }

    let toc = TarZstToc::decode(&raw)?;
    for frame in &toc.frames {
        let frame_end = frame
            .compressed_offset
            .checked_add(u64::from(frame.compressed_size))
            .ok_or_else(|| corrupt("frame compressed offset overflow"))?;
        if frame_end > toc_start {
            return Err(corrupt("tar.zst TOC frame range extends past TOC start"));
        }
    }

    Ok(Some(toc))
}

struct SliceCursor<'a> {
    data: &'a [u8],
}

impl<'a> SliceCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.data.len() < len {
            return Err(corrupt("unexpected EOF while decoding tar.zst TOC"));
        }
        let (head, tail) = self.data.split_at(len);
        self.data = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

pub(crate) fn corrupt(context: impl Into<String>) -> AnvilZipError {
    AnvilZipError::CorruptArchive {
        context: context.into(),
    }
}
