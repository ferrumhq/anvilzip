use std::io::{self, Seek, SeekFrom, Write};

use anvilzip_types::{AnvilZipError, Result};

use crate::zip::datetime::{
    EXTENDED_TIMESTAMP_HEADER_ID, extended_timestamp_extra_payload, unix_secs_to_dos_local_datetime,
};

const LFH_SIGNATURE: u32 = 0x0403_4b50;
const CDH_SIGNATURE: u32 = 0x0201_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;

const ZIP64_EXTRA_ID: u16 = 0x0001;
const UTF8_FLAG: u16 = 0x0800;

const ZIP64_LIMIT_U32: u64 = u32::MAX as u64;
const ZIP64_LIMIT_U16: u64 = u16::MAX as u64;
const ZIP64_RESERVE_THRESHOLD: u64 = (u32::MAX as u64) - 64 * 1024 * 1024;

const VERSION_DEFLATE: u16 = 20;
const VERSION_ZIP64: u16 = 45;
const VERSION_ZSTD: u16 = 63;

const DOS_ATTR_DIRECTORY: u32 = 0x10;
const LFH_FIXED_SIZE: usize = 30;
const CDH_FIXED_SIZE: usize = 46;
const LFH_ZIP64_EXTRA_LEN: usize = 20;
const LFH_ZIP64_EXTRA_LEN_U16: u16 = 20;
const EXT_TS_EXTRA_LEN: usize = 9;
const EXT_TS_EXTRA_LEN_U16: u16 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RawZipMethod {
    Store,
    Deflate,
    Zstd,
}

impl RawZipMethod {
    pub(super) const fn code(self) -> u16 {
        match self {
            Self::Store => 0,
            Self::Deflate => 8,
            Self::Zstd => 93,
        }
    }

    const fn min_version_needed(self) -> u16 {
        match self {
            Self::Store | Self::Deflate => VERSION_DEFLATE,
            Self::Zstd => VERSION_ZSTD,
        }
    }
}

pub(super) struct ZipEntryHeader<'a> {
    pub(super) name: &'a str,
    pub(super) method: RawZipMethod,
    pub(super) modified_unix_secs: Option<i64>,
    pub(super) unix_mode: Option<u32>,
    pub(super) is_dir: bool,
}

pub(super) struct RawEntryHandle {
    name: String,
    method: RawZipMethod,
    flags: u16,
    dos_time: u16,
    dos_date: u16,
    ext_ts: Option<[u8; 5]>,
    external_attrs: u32,
    local_header_offset: u64,
    crc_offset: u64,
    zip64_sizes_offset: Option<u64>,
    compressed_size: u64,
}

struct CentralDirRecord {
    name: String,
    method: RawZipMethod,
    flags: u16,
    dos_time: u16,
    dos_date: u16,
    ext_ts: Option<[u8; 5]>,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    external_attrs: u32,
    local_header_offset: u64,
    lfh_used_zip64: bool,
}

/// Direct APPNOTE 6.3.10 and Windows 11 Explorer (`zipfldr.dll`) compatible streaming ZIP writer.
///
/// Tracks `position` in memory after a single initial `stream_position()` call so sequential
/// writes (`add_directory`, `write_prepared_entry`) never trigger premature `BufWriter` flushes
/// or seeks. Never sets general purpose bit 3 (Data Descriptor).
pub(super) struct RawZipWriter<W: Write + Seek> {
    writer: W,
    position: u64,
    entries: Vec<CentralDirRecord>,
}

impl<W: Write + Seek> RawZipWriter<W> {
    pub(super) fn new(mut writer: W) -> Result<Self> {
        let position = writer.stream_position()?;
        Ok(Self {
            writer,
            position,
            entries: Vec::new(),
        })
    }

    pub(super) fn add_directory(
        &mut self,
        name: &str,
        modified_unix_secs: Option<i64>,
        unix_mode: Option<u32>,
    ) -> Result<()> {
        let header = ZipEntryHeader {
            name,
            method: RawZipMethod::Store,
            modified_unix_secs,
            unix_mode,
            is_dir: true,
        };
        self.write_prepared_entry(&header, 0, 0, &[])
    }

    pub(super) fn write_prepared_entry(
        &mut self,
        meta: &ZipEntryHeader<'_>,
        crc32: u32,
        uncompressed_size: u64,
        compressed_data: &[u8],
    ) -> Result<()> {
        let name_len = validate_name_len(meta.name)?;
        let compressed_size = compressed_data.len() as u64;
        let needs_lfh_zip64 =
            uncompressed_size >= ZIP64_LIMIT_U32 || compressed_size >= ZIP64_LIMIT_U32;
        let (dos_time, dos_date, ext_ts) = encode_timestamps(meta.modified_unix_secs);
        let flags = if meta.name.is_ascii() { 0 } else { UTF8_FLAG };
        let external_attrs = encode_external_attrs(meta.is_dir, meta.unix_mode);
        let local_header_offset = self.position;

        let version_needed = if needs_lfh_zip64 {
            meta.method.min_version_needed().max(VERSION_ZIP64)
        } else {
            meta.method.min_version_needed()
        };
        let extra_len: u16 = (if needs_lfh_zip64 {
            LFH_ZIP64_EXTRA_LEN_U16
        } else {
            0
        }) + (if ext_ts.is_some() {
            EXT_TS_EXTRA_LEN_U16
        } else {
            0
        });
        let comp32 = u32::try_from(compressed_size).unwrap_or(u32::MAX);
        let uncomp32 = u32::try_from(uncompressed_size).unwrap_or(u32::MAX);

        let lfh = encode_lfh(
            version_needed,
            flags,
            meta.method.code(),
            dos_time,
            dos_date,
            crc32,
            comp32,
            uncomp32,
            name_len,
            extra_len,
        );
        let name_bytes = meta.name.as_bytes();
        let header_total = LFH_FIXED_SIZE + name_bytes.len() + usize::from(extra_len);
        if header_total <= 512 {
            let mut hdr = [0u8; 512];
            let mut pos = LFH_FIXED_SIZE;
            hdr[..pos].copy_from_slice(&lfh);
            hdr[pos..pos + name_bytes.len()].copy_from_slice(name_bytes);
            pos += name_bytes.len();
            if needs_lfh_zip64 {
                let z64 = encode_lfh_zip64_extra(uncompressed_size, compressed_size);
                hdr[pos..pos + LFH_ZIP64_EXTRA_LEN].copy_from_slice(&z64);
                pos += LFH_ZIP64_EXTRA_LEN;
            }
            if let Some(payload) = ext_ts {
                let extra = encode_ext_ts_extra(payload);
                hdr[pos..pos + EXT_TS_EXTRA_LEN].copy_from_slice(&extra);
                pos += EXT_TS_EXTRA_LEN;
            }
            self.write_all_tracked(&hdr[..pos])?;
        } else {
            self.write_all_tracked(&lfh)?;
            self.write_all_tracked(name_bytes)?;
            if needs_lfh_zip64 {
                let z64 = encode_lfh_zip64_extra(uncompressed_size, compressed_size);
                self.write_all_tracked(&z64)?;
            }
            if let Some(payload) = ext_ts {
                let extra = encode_ext_ts_extra(payload);
                self.write_all_tracked(&extra)?;
            }
        }
        if !compressed_data.is_empty() {
            self.write_all_tracked(compressed_data)?;
        }

        self.entries.push(CentralDirRecord {
            name: meta.name.to_owned(),
            method: meta.method,
            flags,
            dos_time,
            dos_date,
            ext_ts,
            crc32,
            compressed_size,
            uncompressed_size,
            external_attrs,
            local_header_offset,
            lfh_used_zip64: needs_lfh_zip64,
        });
        Ok(())
    }

    pub(super) fn begin_raw_entry(
        &mut self,
        meta: &ZipEntryHeader<'_>,
        expected_uncompressed_size: u64,
    ) -> Result<RawEntryHandle> {
        let name_len = validate_name_len(meta.name)?;
        let reserve_zip64 = expected_uncompressed_size >= ZIP64_RESERVE_THRESHOLD;
        let (dos_time, dos_date, ext_ts) = encode_timestamps(meta.modified_unix_secs);
        let flags = if meta.name.is_ascii() { 0 } else { UTF8_FLAG };
        let external_attrs = encode_external_attrs(meta.is_dir, meta.unix_mode);
        let local_header_offset = self.position;

        let version_needed = if reserve_zip64 {
            meta.method.min_version_needed().max(VERSION_ZIP64)
        } else {
            meta.method.min_version_needed()
        };
        let extra_len: u16 = (if reserve_zip64 {
            LFH_ZIP64_EXTRA_LEN_U16
        } else {
            0
        }) + (if ext_ts.is_some() {
            EXT_TS_EXTRA_LEN_U16
        } else {
            0
        });
        let placeholder_size = if reserve_zip64 { u32::MAX } else { 0 };

        let lfh = encode_lfh(
            version_needed,
            flags,
            meta.method.code(),
            dos_time,
            dos_date,
            0,
            placeholder_size,
            placeholder_size,
            name_len,
            extra_len,
        );
        self.write_all_tracked(&lfh)?;
        self.write_all_tracked(meta.name.as_bytes())?;
        let zip64_sizes_offset = if reserve_zip64 {
            let offset = self.position + 4;
            let z64 = encode_lfh_zip64_extra(0, 0);
            self.write_all_tracked(&z64)?;
            Some(offset)
        } else {
            None
        };
        if let Some(payload) = ext_ts {
            let extra = encode_ext_ts_extra(payload);
            self.write_all_tracked(&extra)?;
        }

        Ok(RawEntryHandle {
            name: meta.name.to_owned(),
            method: meta.method,
            flags,
            dos_time,
            dos_date,
            ext_ts,
            external_attrs,
            local_header_offset,
            crc_offset: local_header_offset + 14,
            zip64_sizes_offset,
            compressed_size: 0,
        })
    }

    pub(super) fn write_raw_chunk(
        &mut self,
        handle: &mut RawEntryHandle,
        chunk: &[u8],
    ) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.write_all_tracked(chunk)?;
        handle.compressed_size = handle
            .compressed_size
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| AnvilZipError::Io(io::Error::other("zip entry size overflow")))?;
        Ok(())
    }

    pub(super) fn finish_raw_entry(
        &mut self,
        handle: RawEntryHandle,
        crc32: u32,
        uncompressed_size: u64,
    ) -> Result<()> {
        let compressed_size = handle.compressed_size;
        let has_zip64 = handle.zip64_sizes_offset.is_some();
        if !has_zip64
            && (uncompressed_size >= ZIP64_LIMIT_U32 || compressed_size >= ZIP64_LIMIT_U32)
        {
            return Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "zip entry exceeded 4 GiB without a reserved ZIP64 local header",
            )));
        }

        if let Some(z64_off) = handle.zip64_sizes_offset {
            self.writer.seek(SeekFrom::Start(handle.crc_offset))?;
            self.writer.write_all(&crc32.to_le_bytes())?;
            self.writer.seek(SeekFrom::Start(z64_off))?;
            let mut sizes = [0u8; 16];
            sizes[0..8].copy_from_slice(&uncompressed_size.to_le_bytes());
            sizes[8..16].copy_from_slice(&compressed_size.to_le_bytes());
            self.writer.write_all(&sizes)?;
        } else {
            self.writer.seek(SeekFrom::Start(handle.crc_offset))?;
            let comp32 = u32::try_from(compressed_size).unwrap_or(u32::MAX);
            let uncomp32 = u32::try_from(uncompressed_size).unwrap_or(u32::MAX);
            let mut patch = [0u8; 12];
            patch[0..4].copy_from_slice(&crc32.to_le_bytes());
            patch[4..8].copy_from_slice(&comp32.to_le_bytes());
            patch[8..12].copy_from_slice(&uncomp32.to_le_bytes());
            self.writer.write_all(&patch)?;
        }
        self.writer.seek(SeekFrom::Start(self.position))?;

        self.entries.push(CentralDirRecord {
            name: handle.name,
            method: handle.method,
            flags: handle.flags,
            dos_time: handle.dos_time,
            dos_date: handle.dos_date,
            ext_ts: handle.ext_ts,
            crc32,
            compressed_size,
            uncompressed_size,
            external_attrs: handle.external_attrs,
            local_header_offset: handle.local_header_offset,
            lfh_used_zip64: has_zip64,
        });
        Ok(())
    }

    /// Writes the central directory and end record; `comment` becomes the archive comment.
    pub(super) fn finish(mut self, comment: &[u8]) -> Result<W> {
        let comment_len = u16::try_from(comment.len()).map_err(|_| {
            AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the .zip comment is longer than 65535 bytes",
            ))
        })?;
        let cd_offset = self.position;
        let entries = std::mem::take(&mut self.entries);
        let entry_count = entries.len() as u64;

        for rec in &entries {
            self.write_central_dir_record(rec)?;
        }

        let cd_size = self.position.saturating_sub(cd_offset);
        let needs_zip64_eocd = entry_count >= ZIP64_LIMIT_U16
            || cd_size >= ZIP64_LIMIT_U32
            || cd_offset >= ZIP64_LIMIT_U32;

        if needs_zip64_eocd {
            let zip64_eocd_offset = self.position;
            let mut z64_eocd = [0u8; 56];
            z64_eocd[0..4].copy_from_slice(&ZIP64_EOCD_SIGNATURE.to_le_bytes());
            z64_eocd[4..12].copy_from_slice(&44u64.to_le_bytes());
            z64_eocd[12..14].copy_from_slice(&version_made_by(VERSION_ZIP64).to_le_bytes());
            z64_eocd[14..16].copy_from_slice(&VERSION_ZIP64.to_le_bytes());
            // disk_number (16..20) = 0, cd_start_disk (20..24) = 0
            z64_eocd[24..32].copy_from_slice(&entry_count.to_le_bytes());
            z64_eocd[32..40].copy_from_slice(&entry_count.to_le_bytes());
            z64_eocd[40..48].copy_from_slice(&cd_size.to_le_bytes());
            z64_eocd[48..56].copy_from_slice(&cd_offset.to_le_bytes());
            self.write_all_tracked(&z64_eocd)?;

            let mut locator = [0u8; 20];
            locator[0..4].copy_from_slice(&ZIP64_LOCATOR_SIGNATURE.to_le_bytes());
            // zip64_eocd_disk (4..8) = 0
            locator[8..16].copy_from_slice(&zip64_eocd_offset.to_le_bytes());
            locator[16..20].copy_from_slice(&1u32.to_le_bytes());
            self.write_all_tracked(&locator)?;
        }

        let eocd_entries = u16::try_from(entry_count).unwrap_or(u16::MAX);
        let eocd_cd_size = u32::try_from(cd_size).unwrap_or(u32::MAX);
        let eocd_cd_offset = u32::try_from(cd_offset).unwrap_or(u32::MAX);
        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&EOCD_SIGNATURE.to_le_bytes());
        eocd[8..10].copy_from_slice(&eocd_entries.to_le_bytes());
        eocd[10..12].copy_from_slice(&eocd_entries.to_le_bytes());
        eocd[12..16].copy_from_slice(&eocd_cd_size.to_le_bytes());
        eocd[16..20].copy_from_slice(&eocd_cd_offset.to_le_bytes());
        eocd[20..22].copy_from_slice(&comment_len.to_le_bytes());
        self.write_all_tracked(&eocd)?;
        self.write_all_tracked(comment)?;

        Ok(self.writer)
    }

    fn write_central_dir_record(&mut self, rec: &CentralDirRecord) -> Result<()> {
        let name_len = validate_name_len(&rec.name)?;
        let z64_uncomp = rec.uncompressed_size >= ZIP64_LIMIT_U32;
        let z64_comp = rec.compressed_size >= ZIP64_LIMIT_U32;
        let z64_offset = rec.local_header_offset >= ZIP64_LIMIT_U32;
        let has_cd_zip64 = z64_uncomp || z64_comp || z64_offset;

        let mut z64_buf = [0u8; 4 + 24];
        let mut z64_len = 0usize;
        if has_cd_zip64 {
            let mut payload_len = 0usize;
            if z64_uncomp {
                z64_buf[4 + payload_len..4 + payload_len + 8]
                    .copy_from_slice(&rec.uncompressed_size.to_le_bytes());
                payload_len += 8;
            }
            if z64_comp {
                z64_buf[4 + payload_len..4 + payload_len + 8]
                    .copy_from_slice(&rec.compressed_size.to_le_bytes());
                payload_len += 8;
            }
            if z64_offset {
                z64_buf[4 + payload_len..4 + payload_len + 8]
                    .copy_from_slice(&rec.local_header_offset.to_le_bytes());
                payload_len += 8;
            }
            z64_buf[0..2].copy_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
            z64_buf[2..4]
                .copy_from_slice(&u16::try_from(payload_len).unwrap_or(u16::MAX).to_le_bytes());
            z64_len = 4 + payload_len;
        }

        let extra_len = u16::try_from(
            z64_len
                + if rec.ext_ts.is_some() {
                    EXT_TS_EXTRA_LEN
                } else {
                    0
                },
        )
        .unwrap_or(u16::MAX);
        let version_needed = if rec.lfh_used_zip64 || has_cd_zip64 {
            rec.method.min_version_needed().max(VERSION_ZIP64)
        } else {
            rec.method.min_version_needed()
        };

        let comp32 = u32::try_from(rec.compressed_size).unwrap_or(u32::MAX);
        let uncomp32 = u32::try_from(rec.uncompressed_size).unwrap_or(u32::MAX);
        let offset32 = u32::try_from(rec.local_header_offset).unwrap_or(u32::MAX);

        let mut cdh = [0u8; CDH_FIXED_SIZE];
        cdh[0..4].copy_from_slice(&CDH_SIGNATURE.to_le_bytes());
        cdh[4..6].copy_from_slice(&version_made_by(version_needed).to_le_bytes());
        cdh[6..8].copy_from_slice(&version_needed.to_le_bytes());
        cdh[8..10].copy_from_slice(&rec.flags.to_le_bytes());
        cdh[10..12].copy_from_slice(&rec.method.code().to_le_bytes());
        cdh[12..14].copy_from_slice(&rec.dos_time.to_le_bytes());
        cdh[14..16].copy_from_slice(&rec.dos_date.to_le_bytes());
        cdh[16..20].copy_from_slice(&rec.crc32.to_le_bytes());
        cdh[20..24].copy_from_slice(&comp32.to_le_bytes());
        cdh[24..28].copy_from_slice(&uncomp32.to_le_bytes());
        cdh[28..30].copy_from_slice(&name_len.to_le_bytes());
        cdh[30..32].copy_from_slice(&extra_len.to_le_bytes());
        // comment_len (32..34), disk_start (34..36), internal_attrs (36..38) = 0
        cdh[38..42].copy_from_slice(&rec.external_attrs.to_le_bytes());
        cdh[42..46].copy_from_slice(&offset32.to_le_bytes());

        self.write_all_tracked(&cdh)?;
        self.write_all_tracked(rec.name.as_bytes())?;
        if z64_len > 0 {
            self.write_all_tracked(&z64_buf[..z64_len])?;
        }
        if let Some(payload) = rec.ext_ts {
            let extra = encode_ext_ts_extra(payload);
            self.write_all_tracked(&extra)?;
        }
        Ok(())
    }

    fn write_all_tracked(&mut self, data: &[u8]) -> Result<()> {
        self.writer.write_all(data)?;
        self.position = self
            .position
            .checked_add(data.len() as u64)
            .ok_or_else(|| AnvilZipError::Io(io::Error::other("zip archive position overflow")))?;
        Ok(())
    }
}

fn validate_name_len(name: &str) -> Result<u16> {
    u16::try_from(name.len()).map_err(|_| {
        AnvilZipError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zip entry name exceeds 65535 bytes",
        ))
    })
}

fn encode_timestamps(modified_unix_secs: Option<i64>) -> (u16, u16, Option<[u8; 5]>) {
    if let Some(secs) = modified_unix_secs {
        let dt = unix_secs_to_dos_local_datetime(secs);
        (
            dt.timepart(),
            dt.datepart(),
            extended_timestamp_extra_payload(secs),
        )
    } else {
        let dt = ::zip::DateTime::default();
        (dt.timepart(), dt.datepart(), None)
    }
}

#[cfg(unix)]
const fn version_made_by(version_needed: u16) -> u16 {
    (3u16 << 8) | version_needed
}

#[cfg(not(unix))]
const fn version_made_by(version_needed: u16) -> u16 {
    version_needed
}

#[cfg(unix)]
const fn encode_external_attrs(is_dir: bool, unix_mode: Option<u32>) -> u32 {
    let dos_dir_bit = if is_dir { DOS_ATTR_DIRECTORY } else { 0 };
    let default_mode = if is_dir { 0o755 } else { 0o644 };
    let mode = match unix_mode {
        Some(m) => m,
        None => default_mode,
    };
    let file_type = if is_dir { 0o040_000 } else { 0o100_000 };
    let full_mode = if (mode & 0o170_000) == 0 {
        file_type | (mode & 0o7777)
    } else {
        mode
    };
    (full_mode << 16) | dos_dir_bit
}

#[cfg(not(unix))]
const fn encode_external_attrs(is_dir: bool, _unix_mode: Option<u32>) -> u32 {
    if is_dir { DOS_ATTR_DIRECTORY } else { 0 }
}

#[allow(clippy::too_many_arguments)]
fn encode_lfh(
    version_needed: u16,
    flags: u16,
    method_code: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    name_len: u16,
    extra_len: u16,
) -> [u8; LFH_FIXED_SIZE] {
    let mut lfh = [0u8; LFH_FIXED_SIZE];
    lfh[0..4].copy_from_slice(&LFH_SIGNATURE.to_le_bytes());
    lfh[4..6].copy_from_slice(&version_needed.to_le_bytes());
    lfh[6..8].copy_from_slice(&flags.to_le_bytes());
    lfh[8..10].copy_from_slice(&method_code.to_le_bytes());
    lfh[10..12].copy_from_slice(&dos_time.to_le_bytes());
    lfh[12..14].copy_from_slice(&dos_date.to_le_bytes());
    lfh[14..18].copy_from_slice(&crc32.to_le_bytes());
    lfh[18..22].copy_from_slice(&compressed_size.to_le_bytes());
    lfh[22..26].copy_from_slice(&uncompressed_size.to_le_bytes());
    lfh[26..28].copy_from_slice(&name_len.to_le_bytes());
    lfh[28..30].copy_from_slice(&extra_len.to_le_bytes());
    lfh
}

fn encode_lfh_zip64_extra(
    uncompressed_size: u64,
    compressed_size: u64,
) -> [u8; LFH_ZIP64_EXTRA_LEN] {
    let mut buf = [0u8; LFH_ZIP64_EXTRA_LEN];
    buf[0..2].copy_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
    buf[2..4].copy_from_slice(&16u16.to_le_bytes());
    buf[4..12].copy_from_slice(&uncompressed_size.to_le_bytes());
    buf[12..20].copy_from_slice(&compressed_size.to_le_bytes());
    buf
}

fn encode_ext_ts_extra(payload: [u8; 5]) -> [u8; EXT_TS_EXTRA_LEN] {
    let mut buf = [0u8; EXT_TS_EXTRA_LEN];
    buf[0..2].copy_from_slice(&EXTENDED_TIMESTAMP_HEADER_ID.to_le_bytes());
    buf[2..4].copy_from_slice(&5u16.to_le_bytes());
    buf[4..9].copy_from_slice(&payload);
    buf
}
