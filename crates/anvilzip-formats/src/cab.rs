//! Read-only Microsoft Cabinet engine: stored, `MSZIP` and `LZX` folders.
//!
//! Each folder is one compressed stream and is decoded once, front to back. `Quantum` and
//! multi-cabinet sets are rejected.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use anvilzip_guard::{ExtractionPolicy, GuardContext, extract_anvilzip_error};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, Result, SafeRelativePath,
};
use flate2::{Decompress, FlushDecompress, Status};
use lzxd::{Lzxd, WindowSize};

use crate::common::{ExtractReport, copy_to_guarded};

const HEADER_LEN: usize = 36;
const FOLDER_LEN: usize = 8;
const FILE_LEN: usize = 16;
const BLOCK_HEADER_LEN: usize = 8;
const MAX_BLOCK_OUTPUT: usize = 32 * 1024;
const MAX_NAME_BYTES: u64 = 1024;
const FLAG_PREV_CABINET: u16 = 0x0001;
const FLAG_NEXT_CABINET: u16 = 0x0002;
const FLAG_RESERVE: u16 = 0x0004;
const ATTRIB_UTF8_NAME: u16 = 0x0080;
/// `iFolder` values from here on mark files continued from or into another cabinet.
const FIRST_CONTINUED_FOLDER: u16 = 0xFFFD;

#[derive(Clone, Copy)]
enum Method {
    Stored,
    MsZip,
    Lzx(WindowSize),
}

struct Folder {
    data_offset: u64,
    blocks: u16,
    method: Method,
    packed_len: u64,
    unpacked_len: u64,
}

struct CabFile {
    metadata: EntryMetadata,
    folder: usize,
    start: u64,
}

struct Cabinet {
    folders: Vec<Folder>,
    files: Vec<CabFile>,
    data_reserve: u8,
}

/// Lists the files of a cabinet, validating every path and data range.
///
/// # Errors
///
/// Returns [`AnvilZipError::CorruptArchive`] for hostile structures,
/// [`AnvilZipError::UnsupportedFormat`] for `Quantum` or multi-cabinet sets, or I/O errors.
pub fn list_reader<R: Read + Seek>(mut reader: R) -> Result<Vec<EntryMetadata>> {
    let cabinet = read_cabinet(&mut reader)?;
    Ok(cabinet.files.into_iter().map(|f| f.metadata).collect())
}

/// Lists the files of a `.cab` file on disk.
///
/// # Errors
///
/// Returns the errors of [`list_reader`].
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    list_reader(File::open(archive_path)?)
}

/// Extracts every file through `guard`.
///
/// # Errors
///
/// Returns parsing, decoding, policy, quota, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek>(
    mut reader: R,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let cabinet = read_cabinet(&mut reader)?;
    extract_selected(&mut reader, &cabinet, None, guard)
}

/// Extracts a `.cab` file into `dest_root`, inheriting its Mark-of-the-Web.
///
/// # Errors
///
/// Returns the errors of [`extract_reader`].
pub fn extract_file(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    let mut guard = GuardContext::for_archive(dest_root, archive_path, policy)?;
    extract_reader(File::open(archive_path)?, &mut guard)
}

/// Extracts the requested `targets` through `guard`.
///
/// # Errors
///
/// Returns `NotFound` when a target is absent, or the errors of [`extract_reader`].
pub fn extract_many_reader<R: Read + Seek>(
    mut reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }
    let cabinet = read_cabinet(&mut reader)?;
    let wanted: BTreeSet<&str> = targets.iter().map(SafeRelativePath::as_str).collect();
    let present: BTreeSet<&str> = cabinet
        .files
        .iter()
        .map(|f| f.metadata.path.as_str())
        .collect();
    if let Some(missing) = wanted.iter().find(|path| !present.contains(*path)) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("cabinet entry `{missing}` not found"),
        )));
    }
    extract_selected(&mut reader, &cabinet, Some(&wanted), guard)
}

fn extract_selected<R: Read + Seek>(
    reader: &mut R,
    cabinet: &Cabinet,
    wanted: Option<&BTreeSet<&str>>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let mut selected: Vec<&CabFile> = cabinet
        .files
        .iter()
        .filter(|f| wanted.is_none_or(|set| set.contains(f.metadata.path.as_str())))
        .collect();
    selected.sort_by_key(|f| (f.folder, f.start));

    let mut report = ExtractReport::default();
    for group in selected.chunk_by(|a, b| a.folder == b.folder) {
        let folder = &cabinet.folders[group[0].folder];
        let mut stream = FolderStream::new(reader, folder, cabinet.data_reserve);
        for file in group {
            let size = file.metadata.uncompressed_size;
            // Empty files own no data and may share an offset with their neighbours.
            if size > 0 {
                let gap = file.start.saturating_sub(stream.consumed);
                io::copy(&mut (&mut stream).take(gap), &mut io::sink())
                    .map_err(extract_anvilzip_error)?;
            }
            let guarded = guard.create_file(&file.metadata)?;
            let written = copy_to_guarded(&mut (&mut stream).take(size), guarded)?;
            if size > 0 && stream.consumed != file.start + size {
                return Err(corrupt("cabinet folder ends before its last file"));
            }
            report.files_extracted = report.files_extracted.saturating_add(1);
            report.bytes_written = report.bytes_written.saturating_add(written);
        }
    }
    Ok(report)
}

/// The decompressed bytes of one folder, produced block by block.
struct FolderStream<'a, R> {
    reader: &'a mut R,
    decoder: Decoder,
    data_reserve: u8,
    next_block: u64,
    blocks_left: u16,
    output: Vec<u8>,
    position: usize,
    consumed: u64,
}

enum Decoder {
    Stored,
    MsZip(Box<Decompress>),
    Lzx(Box<Lzxd>),
}

impl<'a, R: Read + Seek> FolderStream<'a, R> {
    fn new(reader: &'a mut R, folder: &Folder, data_reserve: u8) -> Self {
        let decoder = match folder.method {
            Method::Stored => Decoder::Stored,
            Method::MsZip => Decoder::MsZip(Box::new(Decompress::new(false))),
            Method::Lzx(window) => Decoder::Lzx(Box::new(Lzxd::new(window))),
        };
        Self {
            reader,
            decoder,
            data_reserve,
            next_block: folder.data_offset,
            blocks_left: folder.blocks,
            output: Vec::new(),
            position: 0,
            consumed: 0,
        }
    }

    fn decode_next_block(&mut self) -> Result<()> {
        self.reader.seek(SeekFrom::Start(self.next_block))?;
        let mut header = [0u8; BLOCK_HEADER_LEN];
        self.reader.read_exact(&mut header)?;
        let stored_sum = le_u32(&header, 0);
        let packed = usize::from(le_u16(&header, 4));
        let unpacked = usize::from(le_u16(&header, 6));
        if unpacked == 0 || unpacked > MAX_BLOCK_OUTPUT {
            return Err(corrupt("cabinet data block has an invalid size"));
        }
        // The reserve area and the data are covered by the checksum together with the sizes.
        let mut body = vec![0u8; usize::from(self.data_reserve) + packed];
        self.reader.read_exact(&mut body)?;
        let data = &body[usize::from(self.data_reserve)..];
        if stored_sum != 0 {
            let mut sum_input = header[4..].to_vec();
            sum_input.extend_from_slice(&body[..usize::from(self.data_reserve)]);
            if checksum(&sum_input, checksum(data, 0)) != stored_sum {
                return Err(corrupt("cabinet data block checksum mismatch"));
            }
        }
        match &mut self.decoder {
            Decoder::Stored => {
                if data.len() != unpacked {
                    return Err(corrupt("stored cabinet block sizes disagree"));
                }
                self.output.clear();
                self.output.extend_from_slice(data);
            }
            Decoder::MsZip(inflate) => {
                self.output = inflate_mszip(inflate, &self.output, data, unpacked)?;
            }
            Decoder::Lzx(lzx) => {
                // The decoder asserts on some malformed input; report that as corruption.
                let decoded = catch_unwind(AssertUnwindSafe(|| {
                    lzx.decompress_next(data, unpacked).map(<[u8]>::to_vec)
                }))
                .map_err(|_| corrupt("invalid LZX data"))?
                .map_err(|err| corrupt(format!("invalid LZX data: {err}")))?;
                self.output = decoded;
            }
        }
        self.position = 0;
        self.blocks_left -= 1;
        self.next_block = self
            .next_block
            .saturating_add((BLOCK_HEADER_LEN + body.len()) as u64);
        Ok(())
    }
}

impl<R: Read + Seek> Read for FolderStream<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.position == self.output.len() {
            if self.blocks_left == 0 {
                return Ok(0);
            }
            self.decode_next_block().map_err(io::Error::other)?;
        }
        let ready = &self.output[self.position..];
        let n = ready.len().min(buf.len());
        buf[..n].copy_from_slice(&ready[..n]);
        self.position += n;
        self.consumed += n as u64;
        Ok(n)
    }
}

/// Every `MSZIP` block is its own Deflate stream that may refer to the previous block's output.
fn inflate_mszip(
    inflate: &mut Decompress,
    history: &[u8],
    data: &[u8],
    unpacked: usize,
) -> Result<Vec<u8>> {
    let Some(deflate) = data.strip_prefix(b"CK") else {
        return Err(corrupt("MSZIP block without its signature"));
    };
    inflate.reset(false);
    if !history.is_empty() {
        inflate
            .set_dictionary(history)
            .map_err(|err| corrupt(format!("invalid MSZIP history: {err}")))?;
    }
    let mut output = Vec::with_capacity(unpacked);
    let status = inflate
        .decompress_vec(deflate, &mut output, FlushDecompress::Finish)
        .map_err(|err| corrupt(format!("invalid MSZIP data: {err}")))?;
    if status != Status::StreamEnd || output.len() != unpacked {
        return Err(corrupt("MSZIP block does not match its declared size"));
    }
    Ok(output)
}

fn read_cabinet<R: Read + Seek>(reader: &mut R) -> Result<Cabinet> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    let mut input = BufReader::new(reader);

    let header: [u8; HEADER_LEN] = read_array(&mut input)?;
    if &header[..4] != b"MSCF" || header[25] != 1 {
        return Err(corrupt("not a version 1 cabinet"));
    }
    let files_offset = u64::from(le_u32(&header, 16));
    let folder_count = usize::from(le_u16(&header, 26));
    let file_count = usize::from(le_u16(&header, 28));
    let flags = le_u16(&header, 30);
    if flags & (FLAG_PREV_CABINET | FLAG_NEXT_CABINET) != 0 {
        return Err(unsupported("multi-cabinet sets are not supported"));
    }
    let (mut folder_reserve, mut data_reserve) = (0u8, 0u8);
    if flags & FLAG_RESERVE != 0 {
        let sizes: [u8; 4] = read_array(&mut input)?;
        folder_reserve = sizes[2];
        data_reserve = sizes[3];
        input.seek_relative(i64::from(le_u16(&sizes, 0)))?;
    }

    let mut folders = Vec::new();
    for _ in 0..folder_count {
        let raw: [u8; FOLDER_LEN] = read_array(&mut input)?;
        input.seek_relative(i64::from(folder_reserve))?;
        folders.push(Folder {
            data_offset: u64::from(le_u32(&raw, 0)),
            blocks: le_u16(&raw, 4),
            method: parse_method(le_u16(&raw, 6))?,
            packed_len: 0,
            unpacked_len: 0,
        });
    }
    measure_folders(&mut input, &mut folders, data_reserve, file_len)?;

    if files_offset >= file_len && file_count > 0 {
        return Err(corrupt("cabinet file table starts past the end"));
    }
    input.seek(SeekFrom::Start(files_offset))?;
    let mut files = Vec::new();
    for _ in 0..file_count {
        files.push(read_file_record(&mut input, &folders)?);
    }
    reject_overlaps(&files)?;
    Ok(Cabinet {
        folders,
        files,
        data_reserve,
    })
}

const fn parse_method_window(bits: u16) -> Option<WindowSize> {
    Some(match bits {
        15 => WindowSize::KB32,
        16 => WindowSize::KB64,
        17 => WindowSize::KB128,
        18 => WindowSize::KB256,
        19 => WindowSize::KB512,
        20 => WindowSize::MB1,
        21 => WindowSize::MB2,
        _ => return None,
    })
}

fn parse_method(raw: u16) -> Result<Method> {
    match raw & 0x000F {
        0 => Ok(Method::Stored),
        1 => Ok(Method::MsZip),
        2 => Err(unsupported("Quantum-compressed cabinets are not supported")),
        3 => parse_method_window((raw >> 8) & 0x1F)
            .map(Method::Lzx)
            .ok_or_else(|| corrupt("invalid LZX window size")),
        _ => Err(unsupported("unknown cabinet compression method")),
    }
}

/// Walks the block headers to size each folder. All blocks together must fit in the file, so
/// folders cannot share data to multiply the work.
fn measure_folders<R: Read + Seek>(
    input: &mut BufReader<R>,
    folders: &mut [Folder],
    data_reserve: u8,
    file_len: u64,
) -> Result<()> {
    let mut used = 0u64;
    for folder in folders {
        let mut offset = folder.data_offset;
        input.seek(SeekFrom::Start(offset))?;
        for _ in 0..folder.blocks {
            let header: [u8; BLOCK_HEADER_LEN] = read_array(input)?;
            let packed = le_u16(&header, 4);
            let unpacked = le_u16(&header, 6);
            if unpacked == 0 {
                return Err(unsupported("multi-cabinet sets are not supported"));
            }
            if usize::from(unpacked) > MAX_BLOCK_OUTPUT {
                return Err(corrupt("cabinet data block is larger than 32 KiB"));
            }
            let body = u64::from(data_reserve) + u64::from(packed);
            let total = BLOCK_HEADER_LEN as u64 + body;
            offset = offset.saturating_add(total);
            used = used.saturating_add(total);
            if offset > file_len || used > file_len {
                return Err(corrupt("cabinet data blocks exceed the file"));
            }
            input.seek_relative(i64::try_from(body).unwrap_or(i64::MAX))?;
            folder.packed_len += u64::from(packed);
            folder.unpacked_len += u64::from(unpacked);
        }
    }
    Ok(())
}

fn read_file_record<R: Read>(input: &mut BufReader<R>, folders: &[Folder]) -> Result<CabFile> {
    let raw: [u8; FILE_LEN] = read_array(input)?;
    let size = u64::from(le_u32(&raw, 0));
    let start = u64::from(le_u32(&raw, 4));
    let folder_index = le_u16(&raw, 8);
    let attribs = le_u16(&raw, 14);

    let mut name = Vec::new();
    input.take(MAX_NAME_BYTES + 1).read_until(0, &mut name)?;
    if name.pop() != Some(0) {
        return Err(corrupt("unterminated cabinet file name"));
    }
    if folder_index >= FIRST_CONTINUED_FOLDER {
        return Err(unsupported("multi-cabinet sets are not supported"));
    }
    let folder = folders
        .get(usize::from(folder_index))
        .ok_or_else(|| corrupt("cabinet file refers to a missing folder"))?;
    if start.saturating_add(size) > folder.unpacked_len {
        return Err(corrupt("cabinet file extends past its folder"));
    }

    let name = if attribs & ATTRIB_UTF8_NAME != 0 {
        String::from_utf8(name).map_err(|_| corrupt("cabinet file name is not valid UTF-8"))?
    } else {
        name.into_iter().map(char::from).collect()
    };
    let packed = if folder.unpacked_len == 0 {
        0
    } else {
        let share = u128::from(folder.packed_len) * u128::from(size);
        u64::try_from(share / u128::from(folder.unpacked_len))
            .unwrap_or(u64::MAX)
            .max(u64::from(size > 0))
    };

    Ok(CabFile {
        metadata: EntryMetadata {
            path: SafeRelativePath::parse(&name.replace('\\', "/"))?,
            kind: EntryKind::File,
            uncompressed_size: size,
            compressed_size: packed,
            method: match folder.method {
                Method::Stored => CompressionMethod::Store,
                Method::MsZip => CompressionMethod::Deflate,
                Method::Lzx(_) => CompressionMethod::Other,
            },
            modified_unix_secs: dos_to_unix_secs(le_u16(&raw, 10), le_u16(&raw, 12)),
            unix_mode: None,
            encrypted: false,
        },
        folder: usize::from(folder_index),
        start,
    })
}

/// Overlapping ranges would let a tiny cabinet expand into any number of large files.
fn reject_overlaps(files: &[CabFile]) -> Result<()> {
    let mut ranges: Vec<(usize, u64, u64)> = files
        .iter()
        .filter(|f| f.metadata.uncompressed_size > 0)
        .map(|f| (f.folder, f.start, f.start + f.metadata.uncompressed_size))
        .collect();
    ranges.sort_unstable();
    if ranges
        .windows(2)
        .any(|w| w[0].0 == w[1].0 && w[1].1 < w[0].2)
    {
        return Err(corrupt("cabinet files overlap inside their folder"));
    }
    Ok(())
}

/// The `CFDATA` checksum: little-endian words xored, the tail bytes taken big-endian.
fn checksum(data: &[u8], seed: u32) -> u32 {
    let (words, tail) = data.as_chunks::<4>();
    let sum = words
        .iter()
        .fold(seed, |sum, &word| sum ^ u32::from_le_bytes(word));
    sum ^ tail
        .iter()
        .fold(0u32, |acc, &byte| (acc << 8) | u32::from(byte))
}

/// MS-DOS date and time, read as UTC like the `.zip` listing does.
fn dos_to_unix_secs(date: u16, time: u16) -> Option<i64> {
    let seconds = i64::from(time >> 11) * 3600
        + i64::from((time >> 5) & 0x3F) * 60
        + i64::from(time & 0x1F) * 2;
    civil_to_unix_secs(
        1980 + i64::from(date >> 9),
        i64::from((date >> 5) & 0x0F),
        i64::from(date & 0x1F),
        seconds,
    )
}

/// Seconds since the Unix epoch of a proleptic Gregorian date plus `seconds` into the day.
pub(crate) fn civil_to_unix_secs(year: i64, month: i64, day: i64, seconds: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let year = year - i64::from(month <= 2);
    let (era, year_of_era) = (year / 400, year % 400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + seconds)
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    reader.read_exact(&mut buf).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("cabinet is truncated")
        } else {
            AnvilZipError::Io(err)
        }
    })?;
    Ok(buf)
}

fn le_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}

fn le_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

fn corrupt(context: impl Into<String>) -> AnvilZipError {
    AnvilZipError::CorruptArchive {
        context: context.into(),
    }
}

fn unsupported(reason: &str) -> AnvilZipError {
    AnvilZipError::UnsupportedFormat(reason.to_owned())
}
