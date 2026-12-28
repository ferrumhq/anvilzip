use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use anvilzip_guard::{ExtractionPolicy, GuardContext, read_motw};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, Result, SafeRelativePath,
};

use crate::common::{ExtractReport, copy_to_guarded};
use crate::pe_rsrc::parse_resource_tree;

const DOS_HEADER_LEN: u64 = 64;
const PE_SIGNATURE_AND_COFF_LEN: u64 = 24;
const SECTION_HEADER_LEN: u64 = 40;
const MAX_PE_SECTIONS: usize = 192;
const MAX_DATA_DIRECTORIES: usize = 16;
const PE32_MAGIC: u16 = 0x010B;
const PE32_PLUS_MAGIC: u16 = 0x020B;
const PE32_DATA_DIR_OFFSET: u64 = 96;
const PE32_PLUS_DATA_DIR_OFFSET: u64 = 112;
const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
const LIST_BUF_CAPACITY: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeBounds {
    pub sections_end: u64,
    pub image_end: u64,
    pub file_len: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct PeSection {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub pointer_to_raw_data: u64,
    pub raw_slice_len: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct PeSliceEntry {
    pub metadata: EntryMetadata,
    pub file_offset: u64,
    pub slice_len: u64,
}

struct ParsedPe {
    bounds: PeBounds,
    modified_unix_secs: Option<i64>,
    sections: Vec<PeSection>,
    rsrc_dir: (u32, u32),
    security_dir: (u32, u32),
}

pub(crate) fn corrupt(msg: impl Into<String>) -> AnvilZipError {
    AnvilZipError::CorruptArchive {
        context: msg.into(),
    }
}

pub(crate) fn read_exact_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    buf: &mut [u8],
) -> Result<()> {
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(buf).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("unexpected EOF while reading PE structure")
        } else {
            AnvilZipError::Io(err)
        }
    })
}

pub(crate) fn le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

pub(crate) fn le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn locate_rva(sections: &[PeSection], rva: u32) -> Option<(usize, u64)> {
    let rva_u64 = u64::from(rva);
    sections.iter().enumerate().find_map(|(idx, sec)| {
        if sec.raw_slice_len == 0 {
            return None;
        }
        let start = u64::from(sec.virtual_address);
        let span = u64::from(sec.virtual_size).max(sec.raw_slice_len);
        let end = start.checked_add(span)?;
        if rva_u64 >= start && rva_u64 < end {
            let delta = rva_u64 - start;
            if delta < sec.raw_slice_len {
                return sec
                    .pointer_to_raw_data
                    .checked_add(delta)
                    .map(|off| (idx, off));
            }
        }
        None
    })
}

pub(crate) fn rva_to_file_offset(sections: &[PeSection], rva: u32) -> Option<u64> {
    locate_rva(sections, rva).map(|(_, offset)| offset)
}

fn find_section_for_rva(sections: &[PeSection], rva: u32) -> Option<usize> {
    locate_rva(sections, rva).map(|(idx, _)| idx)
}

pub(crate) fn sanitize_component(raw: &str, fallback: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }
    let trimmed = cleaned.trim_end_matches('.');
    if !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && SafeRelativePath::parse(trimmed).is_ok()
    {
        return trimmed.to_owned();
    }
    let prefixed = format!("_{trimmed}");
    if !trimmed.is_empty() && SafeRelativePath::parse(&prefixed).is_ok() {
        return prefixed;
    }
    fallback.to_owned()
}

/// Virtual paths already handed out, with the next suffix to try for each repeated name.
#[derive(Default)]
pub(crate) struct UsedPaths {
    taken: BTreeSet<String>,
    next_suffix: BTreeMap<String, u32>,
}

pub(crate) fn unique_safe_path(
    candidate: &str,
    used_paths: &mut UsedPaths,
) -> Result<SafeRelativePath> {
    let base = SafeRelativePath::parse(candidate)?;
    if used_paths.taken.insert(base.as_str().to_owned()) {
        return Ok(base);
    }
    // Names are never released, so suffixes below the remembered one stay unavailable.
    let next = used_paths
        .next_suffix
        .entry(base.as_str().to_owned())
        .or_insert(1);
    for suffix in *next..=10_000 {
        let alt = format!("{}_{suffix}", base.as_str());
        if let Ok(parsed) = SafeRelativePath::parse(&alt)
            && used_paths.taken.insert(parsed.as_str().to_owned())
        {
            *next = suffix + 1;
            return Ok(parsed);
        }
    }
    Err(corrupt("excessive duplicate entry names in PE image"))
}

fn parse_pe_headers<R: Read + Seek>(reader: &mut R) -> Result<ParsedPe> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < DOS_HEADER_LEN {
        return Err(corrupt("file is smaller than DOS header"));
    }

    let mut dos = [0u8; 64];
    read_exact_at(reader, 0, &mut dos)?;
    if &dos[0..2] != b"MZ" {
        return Err(corrupt("missing MZ signature in PE image"));
    }

    let pe_offset = u64::from(le_u32(&dos, 60));
    let opt_offset = pe_offset
        .checked_add(PE_SIGNATURE_AND_COFF_LEN)
        .ok_or_else(|| corrupt("PE header offset overflow"))?;
    if opt_offset > file_len {
        return Err(corrupt("PE header extends past end of file"));
    }

    let mut sig_coff = [0u8; 24];
    read_exact_at(reader, pe_offset, &mut sig_coff)?;
    if &sig_coff[0..4] != b"PE\0\0" {
        return Err(corrupt("missing PE\\0\\0 signature"));
    }

    let num_sections = usize::from(le_u16(&sig_coff, 6));
    if num_sections > MAX_PE_SECTIONS {
        return Err(corrupt(format!(
            "PE section count ({num_sections}) exceeds safety limit ({MAX_PE_SECTIONS})"
        )));
    }
    let timestamp = le_u32(&sig_coff, 8);
    let modified_unix_secs = (timestamp > 0).then(|| i64::from(timestamp));
    let opt_header_size = u64::from(le_u16(&sig_coff, 20));

    let sec_table_offset = opt_offset
        .checked_add(opt_header_size)
        .ok_or_else(|| corrupt("PE optional header end overflow"))?;
    if sec_table_offset > file_len || opt_header_size < 2 {
        return Err(corrupt("PE optional header extends past end of file"));
    }

    let mut magic_buf = [0u8; 2];
    read_exact_at(reader, opt_offset, &mut magic_buf)?;
    let dd_start = match u16::from_le_bytes(magic_buf) {
        PE32_MAGIC => PE32_DATA_DIR_OFFSET,
        PE32_PLUS_MAGIC => PE32_PLUS_DATA_DIR_OFFSET,
        other => {
            return Err(corrupt(format!(
                "unsupported PE optional header magic 0x{other:04x}"
            )));
        }
    };
    if opt_header_size < dd_start {
        return Err(corrupt("PE optional header too small for data directories"));
    }

    let num_rva_offset = opt_offset
        .checked_add(dd_start - 4)
        .ok_or_else(|| corrupt("PE NumberOfRvaAndSizes offset overflow"))?;
    let mut num_rva_buf = [0u8; 4];
    read_exact_at(reader, num_rva_offset, &mut num_rva_buf)?;
    let declared_dirs = u64::from(u32::from_le_bytes(num_rva_buf));
    let fit_dirs = (opt_header_size - dd_start) / 8;
    let dir_count = usize::try_from(declared_dirs.min(fit_dirs).min(MAX_DATA_DIRECTORIES as u64))
        .map_err(|_| corrupt("invalid PE data directory count"))?;

    let mut raw_dirs = [0u8; MAX_DATA_DIRECTORIES * 8];
    if dir_count > 0 {
        let dd_file_offset = opt_offset
            .checked_add(dd_start)
            .ok_or_else(|| corrupt("PE data directory table offset overflow"))?;
        read_exact_at(reader, dd_file_offset, &mut raw_dirs[..dir_count * 8])?;
    }
    let read_dir = |index: usize| -> (u32, u32) {
        if index >= dir_count {
            (0, 0)
        } else {
            (
                le_u32(&raw_dirs, index * 8),
                le_u32(&raw_dirs, index * 8 + 4),
            )
        }
    };
    let rsrc_dir = read_dir(IMAGE_DIRECTORY_ENTRY_RESOURCE);
    let security_dir = read_dir(IMAGE_DIRECTORY_ENTRY_SECURITY);

    let (sections, sections_end) =
        parse_pe_sections(reader, sec_table_offset, num_sections, file_len)?;

    // Security DataDirectory[4] stores a raw file offset, not an RVA.
    let mut image_end = sections_end;
    if security_dir.0 > 0 && security_dir.1 > 0 {
        let cert_end = u64::from(security_dir.0)
            .checked_add(u64::from(security_dir.1))
            .ok_or_else(|| corrupt("PE certificate table range overflow"))?;
        if cert_end <= file_len {
            image_end = image_end.max(cert_end);
        }
    }

    Ok(ParsedPe {
        bounds: PeBounds {
            sections_end,
            image_end,
            file_len,
        },
        modified_unix_secs,
        sections,
        rsrc_dir,
        security_dir,
    })
}

fn parse_pe_sections<R: Read + Seek>(
    reader: &mut R,
    sec_table_offset: u64,
    num_sections: usize,
    file_len: u64,
) -> Result<(Vec<PeSection>, u64)> {
    let sec_table_bytes = u64::try_from(num_sections)
        .ok()
        .and_then(|count| count.checked_mul(SECTION_HEADER_LEN))
        .ok_or_else(|| corrupt("PE section table size overflow"))?;
    let headers_end = sec_table_offset
        .checked_add(sec_table_bytes)
        .ok_or_else(|| corrupt("PE section table end overflow"))?;
    if headers_end > file_len {
        return Err(corrupt("PE section table extends past end of file"));
    }

    let mut raw_sections = vec![
        0u8;
        usize::try_from(sec_table_bytes)
            .map_err(|_| corrupt("PE section table too large"))?
    ];
    if !raw_sections.is_empty() {
        read_exact_at(reader, sec_table_offset, &mut raw_sections)?;
    }

    let mut sections = Vec::with_capacity(num_sections);
    let mut sections_end = headers_end;
    for chunk in raw_sections.as_chunks::<40>().0 {
        let mut name = [0u8; 8];
        name.copy_from_slice(&chunk[0..8]);
        let virtual_size = le_u32(chunk, 8);
        let virtual_address = le_u32(chunk, 12);
        let size_of_raw_data = u64::from(le_u32(chunk, 16));
        let pointer_to_raw_data = u64::from(le_u32(chunk, 20));

        let raw_slice_len = if size_of_raw_data > 0 && pointer_to_raw_data > 0 {
            if pointer_to_raw_data > file_len {
                return Err(corrupt("PE section PointerToRawData exceeds file length"));
            }
            let avail = file_len - pointer_to_raw_data;
            let slice_len = size_of_raw_data.min(avail);
            let sec_end = pointer_to_raw_data
                .checked_add(slice_len)
                .ok_or_else(|| corrupt("PE section end offset overflow"))?;
            sections_end = sections_end.max(sec_end);
            slice_len
        } else {
            0
        };

        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            pointer_to_raw_data,
            raw_slice_len,
        });
    }
    Ok((sections, sections_end))
}

/// Inspects `reader` for valid PE32/PE32+ headers and returns section/image boundaries.
///
/// Returns `Ok(None)` when the stream is not a valid PE image (for example, a plain DOS stub).
///
/// # Errors
///
/// Propagates underlying I/O errors.
pub fn inspect_pe_bounds<R: Read + Seek>(reader: &mut R) -> Result<Option<PeBounds>> {
    match parse_pe_headers(reader) {
        Ok(parsed) => Ok(Some(parsed.bounds)),
        Err(AnvilZipError::CorruptArchive { .. }) => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) fn collect_pe_entries<R: Read + Seek>(reader: &mut R) -> Result<Vec<PeSliceEntry>> {
    let parsed = parse_pe_headers(reader)?;
    let mut used_paths = UsedPaths::default();

    let rsrc_entries = parse_resource_tree(
        reader,
        &parsed.sections,
        parsed.rsrc_dir.0,
        parsed.rsrc_dir.1,
        parsed.bounds.file_len,
        parsed.modified_unix_secs,
        &mut used_paths,
    )?;
    let rsrc_section_idx = if rsrc_entries.is_empty() {
        None
    } else {
        find_section_for_rva(&parsed.sections, parsed.rsrc_dir.0)
    };

    let mut entries = Vec::with_capacity(parsed.sections.len() + rsrc_entries.len() + 2);
    for (idx, sec) in parsed.sections.iter().enumerate() {
        if sec.raw_slice_len == 0 || Some(idx) == rsrc_section_idx {
            continue;
        }
        let end = sec
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(sec.name.len());
        let raw_name = String::from_utf8_lossy(&sec.name[..end]);
        let clean = sanitize_component(&raw_name, &format!("section_{idx}"));
        let path = unique_safe_path(&clean, &mut used_paths)?;
        entries.push(make_slice_entry(
            path,
            sec.pointer_to_raw_data,
            sec.raw_slice_len,
            parsed.modified_unix_secs,
        ));
    }

    entries.extend(rsrc_entries);

    if parsed.security_dir.0 > 0 && parsed.security_dir.1 > 0 {
        let cert_offset = u64::from(parsed.security_dir.0);
        let cert_size = u64::from(parsed.security_dir.1);
        let cert_end = cert_offset
            .checked_add(cert_size)
            .ok_or_else(|| corrupt("PE certificate range overflow"))?;
        if cert_end <= parsed.bounds.file_len {
            let path = unique_safe_path("CERTIFICATE", &mut used_paths)?;
            entries.push(make_slice_entry(
                path,
                cert_offset,
                cert_size,
                parsed.modified_unix_secs,
            ));
        }
    }

    if parsed.bounds.image_end < parsed.bounds.file_len {
        let overlay_offset = parsed.bounds.image_end;
        let overlay_len = parsed.bounds.file_len - overlay_offset;
        let path = unique_safe_path("OVERLAY", &mut used_paths)?;
        entries.push(make_slice_entry(
            path,
            overlay_offset,
            overlay_len,
            parsed.modified_unix_secs,
        ));
    }

    Ok(entries)
}

fn make_slice_entry(
    path: SafeRelativePath,
    file_offset: u64,
    slice_len: u64,
    modified_unix_secs: Option<i64>,
) -> PeSliceEntry {
    PeSliceEntry {
        metadata: EntryMetadata {
            path,
            kind: EntryKind::File,
            uncompressed_size: slice_len,
            compressed_size: slice_len,
            method: CompressionMethod::Store,
            modified_unix_secs,
            unix_mode: None,
            encrypted: false,
        },
        file_offset,
        slice_len,
    }
}

fn open_file_and_guard(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<(File, GuardContext)> {
    let file = File::open(archive_path)?;
    let archive_bytes = file.metadata()?.len();
    let motw = if policy.propagate_motw {
        read_motw(archive_path)?
    } else {
        None
    };
    let guard = GuardContext::new(dest_root, policy)?
        .with_motw(motw)
        .with_archive_size(Some(archive_bytes));
    Ok((file, guard))
}

/// Lists virtual sections, parsed `.rsrc` tree entries, `CERTIFICATE`, and `OVERLAY`
/// from a PE32/PE32+ stream.
///
/// # Errors
///
/// Returns [`AnvilZipError::CorruptArchive`] on invalid or hostile PE structures, or I/O errors.
pub fn list_reader<R: Read + Seek>(mut reader: R) -> Result<Vec<EntryMetadata>> {
    Ok(collect_pe_entries(&mut reader)?
        .into_iter()
        .map(|entry| entry.metadata)
        .collect())
}

/// Lists virtual PE entries from a file on disk.
///
/// # Errors
///
/// Returns PE parsing or filesystem I/O errors.
pub fn list_file(archive_path: &Path) -> Result<Vec<EntryMetadata>> {
    let file = BufReader::with_capacity(LIST_BUF_CAPACITY, File::open(archive_path)?);
    list_reader(file)
}

/// Extracts all virtual PE entries from `reader` through `guard`, enforcing streaming quotas,
/// path safety, conflict policies, and Mark-of-the-Web propagation.
///
/// # Errors
///
/// Returns PE parsing, quota, MoTW, or filesystem I/O errors.
pub fn extract_reader<R: Read + Seek>(
    mut reader: R,
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    let entries = collect_pe_entries(&mut reader)?;
    extract_slices(&mut reader, &entries, guard, |_| {})
}

/// Extracts all virtual PE entries from `archive_path` into `dest_root`.
///
/// # Errors
///
/// Returns PE parsing, quota, MoTW, or filesystem I/O errors.
pub fn extract_file(
    archive_path: &Path,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<ExtractReport> {
    let (file, mut guard) = open_file_and_guard(archive_path, dest_root, policy)?;
    extract_reader(file, &mut guard)
}

/// Extracts the requested `targets` from a PE stream through `guard`.
///
/// # Errors
///
/// Returns `NotFound` if any requested target is absent, or PE/quota/I/O errors.
pub fn extract_many_reader<R: Read + Seek>(
    reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
) -> Result<ExtractReport> {
    extract_many_reader_with_progress(reader, targets, guard, |_| {})
}

/// Extracts the requested `targets` from a PE stream through `guard`, invoking `on_progress`
/// after each extracted entry.
///
/// # Errors
///
/// Returns `NotFound` if any requested target is absent, or PE/quota/I/O errors.
pub fn extract_many_reader_with_progress<R: Read + Seek, F>(
    mut reader: R,
    targets: &[SafeRelativePath],
    guard: &mut GuardContext,
    on_progress: F,
) -> Result<ExtractReport>
where
    F: FnMut(ExtractReport),
{
    if targets.is_empty() {
        return Ok(ExtractReport::default());
    }
    let entries = collect_pe_entries(&mut reader)?;
    let wanted: BTreeSet<&str> = targets.iter().map(SafeRelativePath::as_str).collect();
    let selected: Vec<PeSliceEntry> = entries
        .into_iter()
        .filter(|entry| wanted.contains(entry.metadata.path.as_str()))
        .collect();
    if selected.len() < wanted.len() {
        let present: BTreeSet<&str> = selected
            .iter()
            .map(|entry| entry.metadata.path.as_str())
            .collect();
        let missing = wanted
            .into_iter()
            .find(|path| !present.contains(path))
            .unwrap_or("<unknown>");
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("PE entry `{missing}` not found"),
        )));
    }
    extract_slices(&mut reader, &selected, guard, on_progress)
}

/// Extracts a single virtual PE entry `target` from `reader` through `guard`.
///
/// # Errors
///
/// Returns `NotFound` if `target` is absent, or PE/quota/I/O errors.
pub fn extract_one_reader<R: Read + Seek>(
    reader: R,
    target: &SafeRelativePath,
    guard: &mut GuardContext,
) -> Result<u64> {
    let report = extract_many_reader(reader, std::slice::from_ref(target), guard)?;
    Ok(report.bytes_written)
}

/// Extracts a single virtual PE entry `target` from `archive_path` into `dest_root`.
///
/// # Errors
///
/// Returns `NotFound` if `target` is absent, or PE/quota/MoTW/I/O errors.
pub fn extract_one_file(
    archive_path: &Path,
    target: &SafeRelativePath,
    dest_root: &Path,
    policy: ExtractionPolicy,
) -> Result<u64> {
    let (file, mut guard) = open_file_and_guard(archive_path, dest_root, policy)?;
    extract_one_reader(file, target, &mut guard)
}

fn extract_slices<R: Read + Seek, F>(
    reader: &mut R,
    entries: &[PeSliceEntry],
    guard: &mut GuardContext,
    mut on_progress: F,
) -> Result<ExtractReport>
where
    F: FnMut(ExtractReport),
{
    let mut report = ExtractReport::default();
    for entry in entries {
        reader.seek(SeekFrom::Start(entry.file_offset))?;
        let guarded = guard.create_file(&entry.metadata)?;
        let mut limited = reader.by_ref().take(entry.slice_len);
        let written = copy_to_guarded(&mut limited, guarded)?;
        report.files_extracted = report.files_extracted.saturating_add(1);
        report.bytes_written = report.bytes_written.saturating_add(written);
        on_progress(report);
    }
    Ok(report)
}
