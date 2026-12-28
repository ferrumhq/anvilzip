//! Read-only `ISO 9660` engine with `Joliet` names; `Rock Ridge` is ignored.
//!
//! `UDF` images are rejected: on Windows installation discs the `ISO 9660` side is only a stub,
//! so extracting it would look complete while losing the real content.

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use anvilzip_guard::{ExtractionPolicy, GuardContext};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, PathValidationError, Result,
    SafeRelativePath,
};

use crate::cab::civil_to_unix_secs;
use crate::common::{ExtractReport, copy_to_guarded};

pub(crate) const SECTOR: u64 = 2048;
const SECTOR_LEN: usize = 2048;
/// Volume descriptors start here; the identifier follows the type byte.
pub(crate) const FIRST_DESCRIPTOR_SECTOR: u64 = 16;
const MAX_DESCRIPTORS: u64 = 64;
const MAX_DEPTH: usize = 64;
const MAX_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 1_000_000;
const RECORD_MIN_LEN: usize = 34;
const FLAG_DIRECTORY: u8 = 0x02;
const FLAG_MULTI_EXTENT: u8 = 0x80;

struct IsoEntry {
    metadata: EntryMetadata,
    offset: u64,
}

#[derive(Clone, Copy)]
struct Extent {
    offset: u64,
    len: u64,
}

struct Volume {
    root: Extent,
    joliet: bool,
}

/// Lists all files and folders of an image, validating every path and extent.
///
/// # Errors
///
/// Returns [`AnvilZipError::CorruptArchive`] for hostile structures,
/// [`AnvilZipError::UnsupportedFormat`] for `UDF` or multi-extent images, or I/O errors.
pub fn list_reader<R: Read + Seek>(mut reader: R) -> Result<Vec<EntryMetadata>> {
    Ok(read_entries(&mut reader)?
        .into_iter()
        .map(|entry| entry.metadata)
        .collect())
}

/// Lists an `.iso` file on disk.
///
/// # Errors
///
/// Returns the errors of [`list_reader`].
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    list_reader(File::open(archive_path)?)
}

/// Extracts the whole image through `guard`.
///
/// # Errors
///
/// Returns parsing, policy, quota, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek>(
    mut reader: R,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let entries = read_entries(&mut reader)?;
    extract_entries(&mut reader, entries.iter(), guard)
}

/// Extracts an `.iso` file into `dest_root`, inheriting its Mark-of-the-Web.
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
    let entries = read_entries(&mut reader)?;
    let wanted: BTreeSet<&str> = targets.iter().map(SafeRelativePath::as_str).collect();
    let present: HashSet<&str> = entries.iter().map(|e| e.metadata.path.as_str()).collect();
    if let Some(missing) = wanted.iter().find(|path| !present.contains(*path)) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("image entry `{missing}` not found"),
        )));
    }
    let selected = entries
        .iter()
        .filter(|e| wanted.contains(e.metadata.path.as_str()));
    extract_entries(&mut reader, selected, guard)
}

fn extract_entries<'a, R: Read + Seek>(
    reader: &mut R,
    entries: impl Iterator<Item = &'a IsoEntry>,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let mut report = ExtractReport::default();
    for entry in entries {
        if entry.metadata.kind == EntryKind::Directory {
            guard.create_directory(&entry.metadata)?;
            report.dirs_created = report.dirs_created.saturating_add(1);
            continue;
        }
        reader.seek(SeekFrom::Start(entry.offset))?;
        let size = entry.metadata.uncompressed_size;
        let guarded = guard.create_file(&entry.metadata)?;
        let written = copy_to_guarded(&mut reader.by_ref().take(size), guarded)?;
        report.files_extracted = report.files_extracted.saturating_add(1);
        report.bytes_written = report.bytes_written.saturating_add(written);
    }
    Ok(report)
}

/// Picks the `Joliet` tree when present, else the primary one, and refuses `UDF`.
fn read_volume<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<Volume> {
    let mut primary = None;
    let mut joliet = None;
    let mut sector = [0u8; SECTOR_LEN];
    for index in FIRST_DESCRIPTOR_SECTOR..FIRST_DESCRIPTOR_SECTOR + MAX_DESCRIPTORS {
        if (index + 1) * SECTOR > file_len {
            break;
        }
        reader.seek(SeekFrom::Start(index * SECTOR))?;
        reader.read_exact(&mut sector)?;
        match &sector[1..6] {
            b"NSR02" | b"NSR03" => {
                return Err(unsupported("UDF disc images are not supported yet"));
            }
            b"CD001" => match sector[0] {
                1 if primary.is_none() => primary = Some(root_extent(&sector, file_len)?),
                2 if matches!(&sector[88..91], b"%/@" | b"%/C" | b"%/E") => {
                    joliet = Some(root_extent(&sector, file_len)?);
                }
                _ => {}
            },
            b"BEA01" | b"BOOT2" | b"TEA01" | b"CDW02" => {}
            _ => break,
        }
    }
    match (joliet, primary) {
        (Some(root), _) => Ok(Volume { root, joliet: true }),
        (None, Some(root)) => Ok(Volume {
            root,
            joliet: false,
        }),
        (None, None) => Err(corrupt("ISO image has no volume descriptor")),
    }
}

fn root_extent(descriptor: &[u8], file_len: u64) -> Result<Extent> {
    if u16::from_le_bytes([descriptor[128], descriptor[129]]) != 2048 {
        return Err(unsupported("only 2048-byte ISO blocks are supported"));
    }
    extent_of(&descriptor[156..156 + RECORD_MIN_LEN], file_len)
}

/// The data range of a directory record, checked against the image length.
fn extent_of(record: &[u8], file_len: u64) -> Result<Extent> {
    let block = u64::from(le_u32(record, 2)) + u64::from(record[1]);
    let len = u64::from(le_u32(record, 10));
    let offset = block * SECTOR;
    if len == 0 {
        return Ok(Extent { offset: 0, len });
    }
    if offset.saturating_add(len) > file_len {
        return Err(corrupt("ISO extent reaches past the end of the image"));
    }
    Ok(Extent { offset, len })
}

fn read_entries<R: Read + Seek>(reader: &mut R) -> Result<Vec<IsoEntry>> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    let volume = read_volume(reader, file_len)?;

    let mut entries = Vec::new();
    let mut visited = HashSet::new();
    let mut directory_bytes = 0u64;
    let mut pending = vec![(volume.root, String::new(), 0usize)];
    while let Some((extent, prefix, depth)) = pending.pop() {
        if !visited.insert(extent.offset) {
            return Err(corrupt("ISO directory tree contains a cycle"));
        }
        if depth > MAX_DEPTH {
            return Err(corrupt("ISO directory tree is too deep"));
        }
        // Distinct directories cannot together be larger than the image that holds them.
        directory_bytes = directory_bytes.saturating_add(extent.len);
        if extent.len > MAX_DIRECTORY_BYTES || directory_bytes > file_len {
            return Err(corrupt("ISO directory is too large"));
        }
        let mut data = vec![0u8; usize::try_from(extent.len).unwrap_or(0)];
        reader.seek(SeekFrom::Start(extent.offset))?;
        reader.read_exact(&mut data)?;

        let mut children = Vec::new();
        for record in records(&data) {
            let record = record?;
            let name_bytes = &record[33..33 + usize::from(record[32])];
            // The two one-byte names stand for the directory itself and its parent.
            if matches!(name_bytes, [0 | 1]) {
                continue;
            }
            if record[25] & FLAG_MULTI_EXTENT != 0 {
                return Err(unsupported("multi-extent ISO files are not supported"));
            }
            if record[26] != 0 || record[27] != 0 {
                return Err(unsupported("interleaved ISO files are not supported"));
            }
            let is_dir = record[25] & FLAG_DIRECTORY != 0;
            let name = decode_name(name_bytes, volume.joliet)?;
            let full = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let extent = extent_of(record, file_len)?;
            if entries.len() >= MAX_ENTRIES {
                return Err(corrupt("ISO image has too many entries"));
            }
            let size = if is_dir { 0 } else { extent.len };
            entries.push(IsoEntry {
                metadata: EntryMetadata {
                    path: SafeRelativePath::parse(&full)?,
                    kind: if is_dir {
                        EntryKind::Directory
                    } else {
                        EntryKind::File
                    },
                    uncompressed_size: size,
                    compressed_size: size,
                    method: CompressionMethod::Store,
                    modified_unix_secs: record_time(&record[18..25]),
                    unix_mode: None,
                    encrypted: false,
                },
                offset: extent.offset,
            });
            if is_dir && extent.len > 0 {
                children.push((extent, full, depth + 1));
            }
        }
        pending.extend(children.into_iter().rev());
    }
    Ok(entries)
}

/// Iterates directory records; a zero length byte pads to the next sector.
fn records(data: &[u8]) -> impl Iterator<Item = Result<&[u8]>> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        while at < data.len() {
            let len = usize::from(data[at]);
            if len == 0 {
                at = (at / SECTOR_LEN + 1) * SECTOR_LEN;
                continue;
            }
            let record = data.get(at..at + len);
            at += len;
            return Some(match record {
                Some(r) if len >= RECORD_MIN_LEN && 33 + usize::from(r[32]) <= len => Ok(r),
                _ => Err(corrupt("invalid ISO directory record")),
            });
        }
        None
    })
}

/// Drops the `;1` version suffix and the dot `ISO 9660` adds to extensionless names.
fn decode_name(raw: &[u8], joliet: bool) -> Result<String> {
    let mut name = if joliet {
        let (pairs, odd) = raw.as_chunks::<2>();
        if !odd.is_empty() {
            return Err(corrupt("odd-length Joliet name"));
        }
        let units: Vec<u16> = pairs.iter().map(|&p| u16::from_be_bytes(p)).collect();
        String::from_utf16(&units).map_err(|_| corrupt("invalid Joliet name"))?
    } else {
        raw.iter().copied().map(char::from).collect()
    };
    if let Some((stem, version)) = name.rsplit_once(';')
        && !version.is_empty()
        && version.bytes().all(|b| b.is_ascii_digit())
    {
        name.truncate(stem.len());
    }
    if name.len() > 1 && name.ends_with('.') && !name.ends_with("..") {
        name.pop();
    }
    // A separator inside one name would silently add a directory level.
    if name.contains(['/', '\\']) {
        return Err(AnvilZipError::InvalidPath(
            PathValidationError::ForbiddenCharacter { character: '/' },
        ));
    }
    Ok(name)
}

/// Seven bytes: years since 1900, month, day, time, and the zone in quarter hours.
fn record_time(raw: &[u8]) -> Option<i64> {
    let local = civil_to_unix_secs(
        1900 + i64::from(raw[0]),
        i64::from(raw[1]),
        i64::from(raw[2]),
        i64::from(raw[3]) * 3600 + i64::from(raw[4]) * 60 + i64::from(raw[5]),
    )?;
    Some(local - i64::from(i8::from_ne_bytes([raw[6]])) * 900)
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
