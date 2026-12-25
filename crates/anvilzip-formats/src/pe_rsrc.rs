use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::{Read, Seek};

use anvilzip_types::{CompressionMethod, EntryKind, EntryMetadata, Result, SafeRelativePath};

use crate::pe::{
    PeSection, PeSliceEntry, corrupt, read_exact_at, rva_to_file_offset, sanitize_component,
    unique_safe_path,
};

const MAX_RSRC_DEPTH: usize = 8;
const MAX_RSRC_VISITED: usize = 4096;
const MAX_RSRC_NAME_CHARS: usize = 256;
const IMAGE_RESOURCE_DIRECTORY_SIZE: u64 = 16;
const IMAGE_RESOURCE_ENTRY_SIZE: u64 = 8;
const IMAGE_RESOURCE_DATA_ENTRY_SIZE: u64 = 16;
const HIGH_BIT: u32 = 0x8000_0000;

struct RsrcWalker<'a> {
    sections: &'a [PeSection],
    rsrc_base_offset: u64,
    file_len: u64,
    modified_unix_secs: Option<i64>,
    visited: usize,
    active_dirs: Vec<u32>,
    path_parts: Vec<String>,
    entries: Vec<PeSliceEntry>,
    used_paths: &'a mut BTreeSet<String>,
}

pub(crate) fn parse_resource_tree<R: Read + Seek>(
    reader: &mut R,
    sections: &[PeSection],
    rsrc_rva: u32,
    rsrc_size: u32,
    file_len: u64,
    modified_unix_secs: Option<i64>,
    used_paths: &mut BTreeSet<String>,
) -> Result<Vec<PeSliceEntry>> {
    if rsrc_rva == 0 || rsrc_size == 0 {
        return Ok(Vec::new());
    }
    let rsrc_base_offset = rva_to_file_offset(sections, rsrc_rva)
        .ok_or_else(|| corrupt("PE resource directory RVA does not map to any raw section"))?;

    let mut walker = RsrcWalker {
        sections,
        rsrc_base_offset,
        file_len,
        modified_unix_secs,
        visited: 0,
        active_dirs: Vec::with_capacity(MAX_RSRC_DEPTH),
        path_parts: Vec::with_capacity(MAX_RSRC_DEPTH),
        entries: Vec::new(),
        used_paths,
    };
    walker.walk_directory(reader, 0, 0)?;
    Ok(walker.entries)
}

impl RsrcWalker<'_> {
    fn walk_directory<R: Read + Seek>(
        &mut self,
        reader: &mut R,
        dir_rel_offset: u32,
        depth: usize,
    ) -> Result<()> {
        if depth >= MAX_RSRC_DEPTH {
            return Err(corrupt(
                "PE resource directory nesting exceeds maximum depth",
            ));
        }
        if self.active_dirs.contains(&dir_rel_offset) {
            return Err(corrupt("cycle detected in PE resource directory tree"));
        }
        self.record_visit(1)?;
        self.active_dirs.push(dir_rel_offset);

        let dir_offset = self
            .rsrc_base_offset
            .checked_add(u64::from(dir_rel_offset))
            .ok_or_else(|| corrupt("PE resource directory offset overflow"))?;
        let entries_offset = dir_offset
            .checked_add(IMAGE_RESOURCE_DIRECTORY_SIZE)
            .ok_or_else(|| corrupt("PE resource directory end overflow"))?;
        if entries_offset > self.file_len {
            return Err(corrupt("PE resource directory extends past end of file"));
        }

        let mut dir_hdr = [0u8; 16];
        read_exact_at(reader, dir_offset, &mut dir_hdr)?;
        let named_count = usize::from(u16::from_le_bytes([dir_hdr[12], dir_hdr[13]]));
        let id_count = usize::from(u16::from_le_bytes([dir_hdr[14], dir_hdr[15]]));
        let total_count = named_count
            .checked_add(id_count)
            .ok_or_else(|| corrupt("PE resource entry count overflow"))?;

        let projected_visits = self
            .visited
            .checked_add(total_count)
            .ok_or_else(|| corrupt("PE resource traversal node limit exceeded"))?;
        if projected_visits > MAX_RSRC_VISITED {
            return Err(corrupt(
                "PE resource directory exceeds maximum visited node limit",
            ));
        }

        let entries_bytes = u64::try_from(total_count)
            .ok()
            .and_then(|count| count.checked_mul(IMAGE_RESOURCE_ENTRY_SIZE))
            .ok_or_else(|| corrupt("PE resource entries table size overflow"))?;
        let entries_end = entries_offset
            .checked_add(entries_bytes)
            .ok_or_else(|| corrupt("PE resource entries table end overflow"))?;
        if entries_end > self.file_len {
            return Err(corrupt(
                "PE resource entries table extends past end of file",
            ));
        }

        let mut raw_entries = vec![
            0u8;
            usize::try_from(entries_bytes)
                .map_err(|_| corrupt("PE resource table too large"))?
        ];
        if !raw_entries.is_empty() {
            read_exact_at(reader, entries_offset, &mut raw_entries)?;
        }

        for (idx, chunk) in raw_entries.as_chunks::<8>().0.iter().enumerate() {
            self.record_visit(1)?;
            let name_or_id = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let data_or_subdir = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);

            let component = self.resolve_entry_name(reader, name_or_id, depth, idx)?;
            self.path_parts.push(component);

            if (data_or_subdir & HIGH_BIT) != 0 {
                let subdir_rel = data_or_subdir & !HIGH_BIT;
                self.walk_directory(reader, subdir_rel, depth + 1)?;
            } else {
                self.record_data_entry(reader, data_or_subdir)?;
            }

            self.path_parts.pop();
        }

        self.active_dirs.pop();
        Ok(())
    }

    fn record_visit(&mut self, delta: usize) -> Result<()> {
        self.visited = self
            .visited
            .checked_add(delta)
            .ok_or_else(|| corrupt("PE resource visited node counter overflow"))?;
        if self.visited > MAX_RSRC_VISITED {
            return Err(corrupt(
                "PE resource directory exceeds maximum visited node limit",
            ));
        }
        Ok(())
    }

    fn resolve_entry_name<R: Read + Seek>(
        &self,
        reader: &mut R,
        name_or_id: u32,
        depth: usize,
        idx: usize,
    ) -> Result<String> {
        if (name_or_id & HIGH_BIT) == 0 {
            return Ok(if depth == 0 {
                map_resource_type_id(name_or_id).into_owned()
            } else {
                name_or_id.to_string()
            });
        }

        let name_rel = name_or_id & !HIGH_BIT;
        let name_offset = self
            .rsrc_base_offset
            .checked_add(u64::from(name_rel))
            .ok_or_else(|| corrupt("PE resource name offset overflow"))?;
        let str_start = name_offset
            .checked_add(2)
            .ok_or_else(|| corrupt("PE resource name string overflow"))?;
        if str_start > self.file_len {
            return Err(corrupt("PE resource name header extends past end of file"));
        }

        let mut len_buf = [0u8; 2];
        read_exact_at(reader, name_offset, &mut len_buf)?;
        let char_count = usize::from(u16::from_le_bytes(len_buf)).min(MAX_RSRC_NAME_CHARS);
        let byte_len = char_count
            .checked_mul(2)
            .ok_or_else(|| corrupt("PE resource name byte length overflow"))?;
        let str_end = str_start
            .checked_add(u64::try_from(byte_len).map_err(|_| corrupt("PE resource name too long"))?)
            .ok_or_else(|| corrupt("PE resource name end overflow"))?;
        if str_end > self.file_len {
            return Err(corrupt("PE resource UTF-16 name extends past end of file"));
        }

        let mut raw_utf16 = vec![0u8; byte_len];
        if !raw_utf16.is_empty() {
            read_exact_at(reader, str_start, &mut raw_utf16)?;
        }
        let code_units: Vec<u16> = raw_utf16
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let decoded = String::from_utf16_lossy(&code_units);
        Ok(sanitize_component(&decoded, &format!("res_{idx}")))
    }

    fn record_data_entry<R: Read + Seek>(&mut self, reader: &mut R, data_rel: u32) -> Result<()> {
        let entry_offset = self
            .rsrc_base_offset
            .checked_add(u64::from(data_rel))
            .ok_or_else(|| corrupt("PE resource data entry offset overflow"))?;
        let entry_end = entry_offset
            .checked_add(IMAGE_RESOURCE_DATA_ENTRY_SIZE)
            .ok_or_else(|| corrupt("PE resource data entry end overflow"))?;
        if entry_end > self.file_len {
            return Err(corrupt("PE resource data entry extends past end of file"));
        }

        let mut raw = [0u8; 16];
        read_exact_at(reader, entry_offset, &mut raw)?;
        let data_rva = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let data_size = u64::from(u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]));

        let file_offset = if data_size == 0 && data_rva == 0 {
            0
        } else {
            let offset = rva_to_file_offset(self.sections, data_rva)
                .ok_or_else(|| corrupt("PE resource data RVA does not map to any raw section"))?;
            let data_end = offset
                .checked_add(data_size)
                .ok_or_else(|| corrupt("PE resource data range overflow"))?;
            if data_end > self.file_len {
                return Err(corrupt("PE resource data extends past end of file"));
            }
            offset
        };

        let raw_path = format!(".rsrc/{}", self.path_parts.join("/"));
        let path: SafeRelativePath = unique_safe_path(&raw_path, self.used_paths)?;
        self.entries.push(PeSliceEntry {
            metadata: EntryMetadata {
                path,
                kind: EntryKind::File,
                uncompressed_size: data_size,
                compressed_size: data_size,
                method: CompressionMethod::Store,
                modified_unix_secs: self.modified_unix_secs,
                unix_mode: None,
                encrypted: false,
            },
            file_offset,
            slice_len: data_size,
        });
        Ok(())
    }
}

fn map_resource_type_id(id: u32) -> Cow<'static, str> {
    match id {
        1 => Cow::Borrowed("CURSOR"),
        2 => Cow::Borrowed("BITMAP"),
        3 => Cow::Borrowed("ICON"),
        4 => Cow::Borrowed("MENU"),
        5 => Cow::Borrowed("DIALOG"),
        6 => Cow::Borrowed("STRING"),
        10 => Cow::Borrowed("RCDATA"),
        12 => Cow::Borrowed("GROUP_CURSOR"),
        14 => Cow::Borrowed("GROUP_ICON"),
        16 => Cow::Borrowed("VERSION"),
        24 => Cow::Borrowed("MANIFEST"),
        other => Cow::Owned(format!("TYPE_{other}")),
    }
}
