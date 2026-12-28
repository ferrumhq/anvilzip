//! Password-protected tar archives (`.tar.*.age`) inside the isolated worker.
//!
//! The plaintext exists only in memory: the tar readers consume the decrypting stream.

use std::fs::File;
use std::io::{self, BufReader};

use anvilzip_formats::age_envelope::{StreamReader, decrypt_reader};
use anvilzip_formats::{tar_bz2, tar_gz, tar_raw, tar_xz, tar_zst};
use anvilzip_types::{AnvilZipError, ArchiveFormat, EntryMetadata, Result};

use crate::worker::resolve_container;

const CIPHERTEXT_BUF_CAPACITY: usize = 256 * 1024;

pub(crate) type SealedReader = StreamReader<BufReader<File>>;

/// Decrypts `file` and identifies the tar format inside.
///
/// Identifying seeks to the end, which authenticates the final chunk, so a truncated file
/// is refused before anything is listed or written.
pub(crate) fn open(
    file: File,
    format_hint: Option<ArchiveFormat>,
    password: Option<&str>,
) -> Result<(ArchiveFormat, SealedReader)> {
    let password = password.ok_or(AnvilZipError::PasswordRequired)?;
    let ciphertext = BufReader::with_capacity(CIPHERTEXT_BUF_CAPACITY, file);
    let mut reader = decrypt_reader(ciphertext, password)?;
    let detected = resolve_container(&mut reader, format_hint).map_err(damaged_payload)?;
    match detected.format {
        ArchiveFormat::Tar
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarBz2
            if detected.offset == 0 =>
        {
            Ok((detected.format, reader))
        }
        other => Err(AnvilZipError::UnsupportedFormat(format!(
            "only tar archives are opened from .age files, found {other}"
        ))),
    }
}

/// Lists the archive, marking every entry as encrypted.
pub(crate) fn list(
    file: File,
    format_hint: Option<ArchiveFormat>,
    password: Option<&str>,
) -> Result<(ArchiveFormat, Vec<EntryMetadata>)> {
    let (format, reader) = open(file, format_hint, password)?;
    let mut entries = match format {
        ArchiveFormat::Tar => tar_raw::list_reader(reader),
        ArchiveFormat::TarZst => tar_zst::list_reader(reader),
        ArchiveFormat::TarGz => tar_gz::list_reader(reader),
        ArchiveFormat::TarXz => tar_xz::list_reader(reader),
        ArchiveFormat::TarBz2 => tar_bz2::list_reader(reader),
        other => Err(AnvilZipError::UnsupportedFormat(format!(
            "not a tar format: {other}"
        ))),
    }
    .map_err(damaged_payload)?;
    for entry in &mut entries {
        entry.encrypted = true;
    }
    Ok((format, entries))
}

/// Past the header, a failed read means the ciphertext was cut short or modified.
pub(crate) fn damaged_payload(err: AnvilZipError) -> AnvilZipError {
    match err {
        AnvilZipError::Io(io_err)
            if matches!(
                io_err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            AnvilZipError::CorruptArchive {
                context: io_err.to_string(),
            }
        }
        other => other,
    }
}
