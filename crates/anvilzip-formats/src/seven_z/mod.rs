mod extract;
mod extract_parallel;
mod pack;

use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, QuotaKind, Result, SafeRelativePath,
};
use sevenz_rust2::{Archive, ArchiveEntry, Block, EncoderMethod, Error as SevenZError, NtTime};

pub use extract::{
    extract_file, extract_file_with_password, extract_many_from_reader,
    extract_many_from_reader_with_password, extract_one_from_file,
    extract_one_from_file_with_password, extract_one_from_reader,
    extract_one_from_reader_with_password, extract_reader, extract_reader_with_password, list_file,
    list_file_with_password, list_reader, list_reader_with_password,
};
pub use extract_parallel::{
    extract_many_from_shared_file, extract_many_from_shared_file_with_password,
    extract_shared_file, extract_shared_file_with_password,
};
pub use pack::{
    DEFAULT_SOLID_BLOCK_SIZE, SevenZPackOptions, pack_directory, pack_entries_to_writer,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x8000;
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;
const UNIX_SYMLINK_TYPE: u32 = 0o120_000;
const LAZY_READER_BUF_CAPACITY: usize = 64 * 1024;

pub(super) fn map_7z_error(err: SevenZError) -> AnvilZipError {
    match err {
        SevenZError::Io(io_err, _) | SevenZError::FileOpen(io_err, _) => {
            anvilzip_guard::extract_anvilzip_error(io_err)
        }
        SevenZError::PasswordRequired => AnvilZipError::PasswordRequired,
        SevenZError::MaybeBadPassword(_) => AnvilZipError::InvalidPassword,
        SevenZError::FileNotFound => AnvilZipError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "entry not found in 7z archive",
        )),
        SevenZError::UnsupportedVersion { major, minor } => {
            AnvilZipError::UnsupportedFormat(format!("unsupported 7z version {major}.{minor}"))
        }
        SevenZError::UnsupportedCompressionMethod(method) => {
            AnvilZipError::UnsupportedFormat(format!("unsupported 7z codec: {method}"))
        }
        SevenZError::Unsupported(msg) => AnvilZipError::UnsupportedFormat(msg.into_owned()),
        SevenZError::ExternalUnsupported => AnvilZipError::UnsupportedFormat(
            "external 7z header streams are unsupported".to_owned(),
        ),
        SevenZError::EntryLimitExceeded { max, actual } => AnvilZipError::QuotaExceeded {
            kind: QuotaKind::EntryCount,
            limit: max as u64,
            observed: actual as u64,
        },
        SevenZError::TotalSizeLimitExceeded { max, actual } => AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit: max,
            observed: actual,
        },
        SevenZError::MaxMemLimited { max_kb, actaul_kb } => AnvilZipError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit: (max_kb as u64).saturating_mul(1024),
            observed: (actaul_kb as u64).saturating_mul(1024),
        },
        other => AnvilZipError::CorruptArchive {
            context: other.to_string(),
        },
    }
}

pub(super) fn map_7z_open_error(err: SevenZError, has_password: bool) -> AnvilZipError {
    match map_7z_error(err) {
        AnvilZipError::PasswordRequired if has_password => AnvilZipError::InvalidPassword,
        other => other,
    }
}

pub(super) fn map_7z_block_error(
    err: SevenZError,
    block_encrypted: bool,
    has_password: bool,
) -> AnvilZipError {
    match err {
        SevenZError::PasswordRequired if has_password => AnvilZipError::InvalidPassword,
        SevenZError::ChecksumVerificationFailed if block_encrypted && has_password => {
            AnvilZipError::InvalidPassword
        }
        other => map_encrypted_decode_error(map_7z_error(other), block_encrypted, has_password),
    }
}

pub(super) fn map_encrypted_decode_error(
    err: AnvilZipError,
    encrypted: bool,
    has_password: bool,
) -> AnvilZipError {
    if !encrypted {
        return err;
    }
    match err {
        AnvilZipError::PasswordRequired if has_password => AnvilZipError::InvalidPassword,
        AnvilZipError::Io(ref io_err)
            if has_password
                && (matches!(
                    io_err.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ) || (io_err.kind() == io::ErrorKind::InvalidInput
                    && io_err.raw_os_error().is_none())
                    || io_err
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<SevenZError>())
                        .is_some_and(|e| {
                            matches!(
                                e,
                                SevenZError::ChecksumVerificationFailed
                                    | SevenZError::MaybeBadPassword(_)
                                    | SevenZError::PasswordRequired
                            )
                        })) =>
        {
            AnvilZipError::InvalidPassword
        }
        other => other,
    }
}

pub(super) fn map_block_method(block: &Block) -> (CompressionMethod, bool) {
    let mut method = CompressionMethod::Other;
    let mut encrypted = false;

    for coder in &block.coders {
        let id = coder.encoder_method_id();
        if id == EncoderMethod::ID_AES256_SHA256 {
            encrypted = true;
            continue;
        }
        if id == EncoderMethod::ID_LZMA2 {
            method = CompressionMethod::Lzma2;
        } else if id == EncoderMethod::ID_COPY && method == CompressionMethod::Other {
            method = CompressionMethod::Store;
        } else if id == EncoderMethod::ID_DEFLATE {
            method = CompressionMethod::Deflate;
        } else if id == EncoderMethod::ID_BZIP2 {
            method = CompressionMethod::Bzip2;
        } else if id == EncoderMethod::ID_ZSTD {
            method = CompressionMethod::Zstd;
        }
    }

    (method, encrypted)
}

pub(super) fn entry_unix_mode(entry: &ArchiveEntry) -> Option<u32> {
    if !entry.has_windows_attributes {
        return None;
    }
    let upper = entry.windows_attributes >> 16;
    if (entry.windows_attributes & FILE_ATTRIBUTE_UNIX_EXTENSION) != 0 || upper != 0 {
        Some(upper)
    } else {
        None
    }
}

pub(super) fn is_7z_symlink(entry: &ArchiveEntry) -> bool {
    if !entry.has_windows_attributes {
        return false;
    }
    if (entry.windows_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return true;
    }
    let upper = entry.windows_attributes >> 16;
    (upper & UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_TYPE
}

pub(super) fn nt_time_to_unix_secs(nt: NtTime) -> Option<i64> {
    let raw: u64 = nt.into();
    if raw == 0 {
        return None;
    }
    let st = SystemTime::from(nt);
    st.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

pub(super) fn default_threads() -> u32 {
    std::thread::available_parallelism().map_or(1, |n| u32::try_from(n.get()).unwrap_or(1).min(64))
}

pub(super) fn collect_metadata(archive: &Archive) -> Result<Vec<EntryMetadata>> {
    let mut out = Vec::with_capacity(archive.files.len());
    for idx in 0..archive.files.len() {
        out.push(entry_metadata(archive, idx)?);
    }
    Ok(out)
}

pub(super) fn entry_metadata(archive: &Archive, idx: usize) -> Result<EntryMetadata> {
    let entry: &ArchiveEntry = &archive.files[idx];
    if entry.is_anti_item() {
        return Err(AnvilZipError::UnsupportedFormat(format!(
            "7z anti-item `{}` is not supported",
            entry.name()
        )));
    }

    let path = SafeRelativePath::parse(entry.name())?;
    let kind = if is_7z_symlink(entry) {
        EntryKind::Symlink {
            target: String::new(),
        }
    } else if entry.is_directory() {
        EntryKind::Directory
    } else {
        EntryKind::File
    };

    let block_idx = archive
        .stream_map
        .file_block_index
        .get(idx)
        .copied()
        .flatten();
    let (method, encrypted, compressed_size) = match block_idx {
        Some(bidx) => {
            let block = &archive.blocks[bidx];
            let (m, enc) = map_block_method(block);
            (m, enc, block_packed_size(archive, bidx))
        }
        None => (CompressionMethod::Store, false, 0),
    };

    Ok(EntryMetadata {
        path,
        kind,
        uncompressed_size: entry.size(),
        compressed_size,
        method,
        modified_unix_secs: if entry.has_last_modified_date {
            nt_time_to_unix_secs(entry.last_modified_date())
        } else {
            None
        },
        unix_mode: entry_unix_mode(entry),
        encrypted,
    })
}

pub(super) fn block_packed_size(archive: &Archive, block_index: usize) -> u64 {
    let starts = archive.stream_map.block_first_pack_stream_index();
    let pack_sizes = archive.pack_sizes();
    let Some(&start) = starts.get(block_index) else {
        return 0;
    };
    let end = starts
        .get(block_index + 1)
        .copied()
        .unwrap_or(pack_sizes.len())
        .min(pack_sizes.len());
    pack_sizes
        .get(start..end)
        .unwrap_or(&[])
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add)
}

/// Defers opening each source file until the solid encoder begins reading it,
/// bounding open file descriptors to 1 per solid block regardless of entry count.
pub(super) struct LazyFileReader {
    path: PathBuf,
    file: Option<io::BufReader<File>>,
    finished: bool,
}

impl LazyFileReader {
    pub(super) const fn new(path: PathBuf) -> Self {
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
            None => self.file.insert(io::BufReader::with_capacity(
                LAZY_READER_BUF_CAPACITY,
                File::open(&self.path)?,
            )),
        };
        let n = file.read(buf)?;
        if n == 0 {
            self.file = None;
            self.finished = true;
        }
        Ok(n)
    }
}
