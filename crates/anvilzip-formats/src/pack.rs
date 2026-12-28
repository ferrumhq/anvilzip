use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anvilzip_types::{AnvilZipError, MAX_COMMENT_BYTES, Result, SafeRelativePath};
use tempfile::{Builder, NamedTempFile};
use zeroize::{Zeroize, Zeroizing};

use crate::age_envelope;
use crate::common::{
    ARCHIVE_WRITE_BUF_CAPACITY, CachedInputMeta, InputEntry, PackReport, collect_directory,
    is_reparse_point,
};
use crate::seven_z::{self, SevenZPackOptions};
use crate::tar_zst::{self, TarZstPackOptions};
pub use crate::zip::ZipEncryption;
use crate::zip::{self, ZipCompression, ZipPackOptions};
use crate::{tar_bz2, tar_gz, tar_raw, tar_xz};

pub const MAX_7Z_SOLID_BLOCK_MIB: u64 = 512;
const MIB: u64 = 1024 * 1024;
const PROGRESS_STRIDE_BYTES: u64 = 256 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipMode {
    Deflate,
    Store,
    Zstd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevenZMode {
    Lzma2,
    Store,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackMethod {
    Zip {
        mode: ZipMode,
        level: Option<i32>,
    },
    SevenZ {
        mode: SevenZMode,
        level: Option<i32>,
        solid_block_mib: Option<u64>,
    },
    TarZst {
        level: Option<i32>,
    },
    Tar,
    TarGz {
        level: Option<i32>,
    },
    TarXz {
        level: Option<i32>,
    },
    TarBz2 {
        level: Option<i32>,
    },
}

#[derive(Clone)]
pub struct PackOptions {
    pub method: PackMethod,
    pub threads: Option<usize>,
    pub include_root: bool,
    pub password: Option<Zeroizing<String>>,
    /// Applies to `.zip` only; `.7z` always uses AES-256.
    pub zip_encryption: ZipEncryption,
    /// Raw archive comment, written to `.zip` only and never re-encoded.
    pub comment: Option<Vec<u8>>,
}

impl fmt::Debug for PackOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackOptions")
            .field("method", &self.method)
            .field("threads", &self.threads)
            .field("include_root", &self.include_root)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("zip_encryption", &self.zip_encryption)
            .field("comment_bytes", &self.comment.as_ref().map(Vec::len))
            .finish()
    }
}

#[derive(Debug)]
pub struct CollectedInputs {
    pub entries: Vec<InputEntry>,
    pub total_input_bytes: u64,
    pub total_files: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackProgress {
    pub bytes_written: u64,
    pub total_input_bytes: u64,
    pub total_files: u64,
}

#[derive(Debug, Clone)]
pub struct PackFileOutcome {
    pub report: PackReport,
    pub archive_bytes: u64,
    pub total_files: u64,
}

#[derive(Debug)]
pub struct PendingArchiveFile {
    temp: NamedTempFile,
}

impl PendingArchiveFile {
    #[must_use]
    pub fn path(&self) -> &Path {
        self.temp.path()
    }

    /// Atomically persists the temporary archive onto `target`, replacing any existing file.
    ///
    /// # Errors
    ///
    /// Returns [`AnvilZipError::Io`] if renaming or replacing `target` fails.
    pub fn persist(self, target: &Path) -> Result<()> {
        self.temp
            .persist(target)
            .map(|_| ())
            .map_err(|err| AnvilZipError::Io(err.error))
    }
}

/// Validates packing parameters before any input scanning or archive output begins.
///
/// # Errors
///
/// Returns `InvalidInput` when thread count, compression level, solid block size,
/// or password settings are invalid or incompatible with the selected format.
pub fn validate_pack_options(opts: &PackOptions) -> Result<()> {
    if opts.threads == Some(0) {
        return Err(invalid_input("thread count must be >= 1"));
    }

    match opts.method {
        PackMethod::Zip { mode, level } => match mode {
            ZipMode::Store => {
                if level.is_some() {
                    return Err(invalid_input(
                        "compression level cannot be set for store mode",
                    ));
                }
            }
            ZipMode::Deflate => {
                if let Some(lvl) = level
                    && !(0..=9).contains(&lvl)
                {
                    return Err(invalid_input(&format!(
                        "invalid compression level {lvl} for .zip deflate (expected 0..=9)"
                    )));
                }
            }
            ZipMode::Zstd => {
                if let Some(lvl) = level
                    && !(1..=22).contains(&lvl)
                {
                    return Err(invalid_input(&format!(
                        "invalid compression level {lvl} for .zip zstd (expected 1..=22)"
                    )));
                }
            }
        },
        PackMethod::SevenZ {
            mode,
            level,
            solid_block_mib,
        } => {
            if mode == SevenZMode::Store && level.is_some() {
                return Err(invalid_input(
                    "compression level cannot be set for store mode",
                ));
            }
            if mode == SevenZMode::Lzma2
                && let Some(lvl) = level
                && !(0..=9).contains(&lvl)
            {
                return Err(invalid_input(&format!(
                    "invalid compression level {lvl} for .7z (expected 0..=9)"
                )));
            }
            if let Some(mib) = solid_block_mib
                && (mib == 0 || mib > MAX_7Z_SOLID_BLOCK_MIB)
            {
                return Err(invalid_input(&format!(
                    "solid block size must be in 1..={MAX_7Z_SOLID_BLOCK_MIB} MiB"
                )));
            }
        }
        PackMethod::TarZst { level } => {
            if let Some(lvl) = level
                && !(1..=22).contains(&lvl)
            {
                return Err(invalid_input(&format!(
                    "invalid compression level {lvl} for .tar.zst (expected 1..=22)"
                )));
            }
        }
        PackMethod::Tar => {}
        PackMethod::TarGz { level } => check_level(level, 0, ".tar.gz")?,
        PackMethod::TarXz { level } => check_level(level, 0, ".tar.xz")?,
        PackMethod::TarBz2 { level } => check_level(level, 1, ".tar.bz2")?,
    }

    validate_comment(opts)?;
    validate_encryption(opts)
}

fn validate_comment(opts: &PackOptions) -> Result<()> {
    let Some(comment) = opts.comment.as_deref() else {
        return Ok(());
    };
    if !matches!(opts.method, PackMethod::Zip { .. }) {
        return Err(invalid_input(
            "comments are only supported in .zip archives",
        ));
    }
    if comment.len() > MAX_COMMENT_BYTES {
        return Err(invalid_input("the .zip comment is longer than 65535 bytes"));
    }
    // Readers search backwards for this signature, so it would hide the real end record.
    if comment.windows(4).any(|w| w == b"PK\x05\x06") {
        return Err(invalid_input(
            "the .zip comment must not contain an end-of-archive signature",
        ));
    }
    Ok(())
}

fn validate_encryption(opts: &PackOptions) -> Result<()> {
    if opts.zip_encryption == ZipEncryption::ZipCrypto {
        match opts.method {
            PackMethod::Zip {
                mode: ZipMode::Zstd,
                ..
            } => return Err(invalid_input("ZipCrypto cannot be combined with Zstandard")),
            PackMethod::Zip { .. } if opts.password.is_some() => {}
            PackMethod::Zip { .. } => return Err(invalid_input("ZipCrypto requires a password")),
            _ => return Err(invalid_input("ZipCrypto applies only to .zip archives")),
        }
    }
    if opts.password.as_deref().is_some_and(String::is_empty) {
        return Err(invalid_input("password must not be empty"));
    }
    Ok(())
}

fn check_level(level: Option<i32>, min: i32, format: &str) -> Result<()> {
    match level {
        Some(lvl) if !(min..=9).contains(&lvl) => Err(invalid_input(&format!(
            "invalid compression level {lvl} for {format} (expected {min}..=9)"
        ))),
        _ => Ok(()),
    }
}

/// Recursively collects input files and directories into sorted, deduplicated archive entries.
///
/// # Errors
///
/// Returns an error if `inputs` is empty, contains symlinks or unsupported entries,
/// has non-UTF-8 or unsafe names, or produces duplicate archive paths.
pub fn collect_inputs(inputs: &[PathBuf], include_root: bool) -> Result<CollectedInputs> {
    if inputs.is_empty() {
        return Err(invalid_input(
            "at least one input file or folder is required",
        ));
    }

    let mut entries = if inputs.len() == 1 {
        let meta = fs::symlink_metadata(&inputs[0])?;
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(invalid_input(&format!(
                "refusing to pack symlink or reparse point `{}`",
                inputs[0].display()
            )));
        }
        if meta.is_dir() {
            collect_directory(&inputs[0], include_root)?
        } else if meta.is_file() {
            let name = inputs[0]
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    invalid_input(&format!(
                        "input file `{}` has no valid UTF-8 name",
                        inputs[0].display()
                    ))
                })?;
            let rel = SafeRelativePath::parse(name)?;
            vec![InputEntry::file_with_meta(
                &inputs[0],
                rel,
                CachedInputMeta::from_metadata(&meta, &inputs[0]),
            )]
        } else {
            return Err(invalid_input(&format!(
                "unsupported input entry `{}`",
                inputs[0].display()
            )));
        }
    } else {
        let mut all = Vec::new();
        for input in inputs {
            let meta = fs::symlink_metadata(input)?;
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                return Err(invalid_input(&format!(
                    "refusing to pack symlink or reparse point `{}`",
                    input.display()
                )));
            }
            if meta.is_dir() {
                all.extend(collect_directory(input, true)?);
            } else if meta.is_file() {
                let name = input.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                    invalid_input(&format!(
                        "input file `{}` has no valid UTF-8 name",
                        input.display()
                    ))
                })?;
                let rel = SafeRelativePath::parse(name)?;
                all.push(InputEntry::file_with_meta(
                    input,
                    rel,
                    CachedInputMeta::from_metadata(&meta, input),
                ));
            } else {
                return Err(invalid_input(&format!(
                    "unsupported input entry `{}`",
                    input.display()
                )));
            }
        }
        all
    };

    let mut seen = HashSet::with_capacity(entries.len());
    for entry in &entries {
        if !seen.insert(entry.archive_path.clone()) {
            return Err(invalid_input(&format!(
                "duplicate archive path `{}` across inputs",
                entry.archive_path
            )));
        }
    }

    entries.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));

    let mut total_input_bytes = 0u64;
    let mut total_files = 0u64;
    for entry in &entries {
        if !entry.is_dir {
            let len = match entry.cached_meta {
                Some(meta) => meta.size,
                None => fs::symlink_metadata(&entry.source_path)?.len(),
            };
            total_input_bytes = total_input_bytes.saturating_add(len);
            total_files = total_files.saturating_add(1);
        }
    }

    Ok(CollectedInputs {
        entries,
        total_input_bytes,
        total_files,
    })
}

/// Packs pre-collected entries into `writer` according to `opts`.
///
/// # Errors
///
/// Returns validation, I/O, or format encoder errors.
pub fn pack_entries_to_writer<W: Write + Seek>(
    writer: &mut W,
    entries: &[InputEntry],
    opts: &PackOptions,
) -> Result<PackReport> {
    write_entries(writer, entries, opts, &AtomicBool::new(false))
}

fn write_entries<W: Write + Seek>(
    writer: &mut W,
    entries: &[InputEntry],
    opts: &PackOptions,
    cancel: &AtomicBool,
) -> Result<PackReport> {
    validate_pack_options(opts)?;

    match opts.method {
        PackMethod::Zip { mode, level } => {
            let mut zip_opts = match mode {
                ZipMode::Deflate => ZipPackOptions::compatible(),
                ZipMode::Store => ZipPackOptions {
                    compression: ZipCompression::Store,
                    ..ZipPackOptions::compatible()
                },
                ZipMode::Zstd => ZipPackOptions::with_zstd(),
            };
            if let Some(lvl) = level {
                zip_opts.compression_level = Some(i64::from(lvl));
            }
            if let Some(threads) = opts.threads {
                zip_opts.threads = threads;
            }
            let comment = opts.comment.as_deref().unwrap_or_default();
            match opts.password.as_deref() {
                Some(password) => zip::pack_entries_encrypted(
                    writer,
                    entries,
                    &zip_opts,
                    opts.zip_encryption,
                    password,
                    comment,
                ),
                None => zip::pack_entries_with_comment(writer, entries, &zip_opts, comment),
            }
        }
        PackMethod::SevenZ {
            mode,
            level,
            solid_block_mib,
        } => {
            let mut sz_opts = SevenZPackOptions {
                store_only: mode == SevenZMode::Store,
                ..SevenZPackOptions::default()
            };
            if let Some(lvl) = level {
                sz_opts.compression_level = u32::try_from(lvl)
                    .map_err(|_| invalid_input("invalid compression level for .7z archive"))?;
            }
            if let Some(threads) = opts.threads {
                sz_opts.threads = u32::try_from(threads).unwrap_or(u32::MAX);
            }
            if let Some(mib) = solid_block_mib {
                sz_opts.solid_block_size = mib
                    .checked_mul(MIB)
                    .ok_or_else(|| invalid_input("solid block size overflow"))?;
            }
            if let Some(pw) = &opts.password {
                sz_opts.password = Some((**pw).clone());
            }
            let res = seven_z::pack_entries_to_writer(writer, entries, &sz_opts);
            if let Some(pw) = &mut sz_opts.password {
                pw.zeroize();
            }
            res
        }
        PackMethod::TarZst { .. }
        | PackMethod::Tar
        | PackMethod::TarGz { .. }
        | PackMethod::TarXz { .. }
        | PackMethod::TarBz2 { .. } => match opts.password.as_deref() {
            Some(password) => {
                let mut sealed = age_envelope::encrypt_writer(&mut *writer, password)?;
                let report = write_tar_family(&mut sealed, entries, opts, cancel)?;
                sealed.finish()?;
                Ok(report)
            }
            None => write_tar_family(writer, entries, opts, cancel),
        },
    }
}

fn write_tar_family<W: Write>(
    writer: &mut W,
    entries: &[InputEntry],
    opts: &PackOptions,
    cancel: &AtomicBool,
) -> Result<PackReport> {
    let mut noop = |_| {};

    match opts.method {
        PackMethod::TarZst { level } => {
            let mut tz_opts = TarZstPackOptions::default();
            if let Some(lvl) = level {
                tz_opts.compression_level = lvl;
            }
            if let Some(threads) = opts.threads {
                tz_opts.threads = threads;
            }
            tar_zst::pack_entries_to_writer(writer, entries, &tz_opts)
        }
        PackMethod::Tar => tar_raw::pack_entries_to_writer(entries, writer, cancel, &mut noop),
        PackMethod::TarGz { level } => {
            tar_gz::pack_entries_to_writer(entries, writer, tar_level(level)?, cancel, &mut noop)
        }
        PackMethod::TarXz { level } => {
            tar_xz::pack_entries_to_writer(entries, writer, tar_level(level)?, cancel, &mut noop)
        }
        PackMethod::TarBz2 { level } => {
            tar_bz2::pack_entries_to_writer(entries, writer, tar_level(level)?, cancel, &mut noop)
        }
        PackMethod::Zip { .. } | PackMethod::SevenZ { .. } => {
            Err(invalid_input("not a tar-family archive format"))
        }
    }
}

/// Validates options and writes pre-collected `entries` (including an empty slice) into a
/// sibling temporary file next to `target_path` while reporting throttled progress and
/// honoring `cancel_flag`. The returned [`PendingArchiveFile`] is removed automatically on
/// drop unless committed via [`PendingArchiveFile::persist`].
///
/// # Errors
///
/// Returns validation, I/O, format encoding, or cancellation (`Interrupted`) errors.
pub fn pack_entries_to_temp_file<F: FnMut(PackProgress)>(
    entries: &[InputEntry],
    target_path: &Path,
    opts: &PackOptions,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<(PendingArchiveFile, PackFileOutcome)> {
    validate_pack_options(opts)?;
    if cancel_flag.load(Ordering::SeqCst) {
        return Err(cancelled_error());
    }

    let mut total_input_bytes = 0u64;
    let mut total_files = 0u64;
    for entry in entries {
        if !entry.is_dir {
            let len = match entry.cached_meta {
                Some(meta) => meta.size,
                None => fs::symlink_metadata(&entry.source_path)?.len(),
            };
            total_input_bytes = total_input_bytes.saturating_add(len);
            total_files = total_files.saturating_add(1);
        }
    }

    let parent_dir = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir)?;

    let mut temp = Builder::new()
        .prefix(".anvilzip-pack-")
        .suffix(".tmp")
        .tempfile_in(parent_dir)?;

    on_progress(PackProgress {
        bytes_written: 0,
        total_input_bytes,
        total_files,
    });

    let report_res = {
        let buffered = io::BufWriter::with_capacity(ARCHIVE_WRITE_BUF_CAPACITY, temp.as_file_mut());
        let mut writer = CancelProgressWriter::new(
            buffered,
            cancel_flag,
            total_input_bytes,
            total_files,
            &mut on_progress,
        );
        write_entries(&mut writer, entries, opts, cancel_flag)
            .and_then(|report| writer.flush().map(|()| report).map_err(AnvilZipError::Io))
    };

    if cancel_flag.load(Ordering::SeqCst) {
        return Err(cancelled_error());
    }
    let report = report_res?;
    let archive_bytes = temp.as_file().metadata().map_or(0, |m| m.len());

    Ok((
        PendingArchiveFile { temp },
        PackFileOutcome {
            report,
            archive_bytes,
            total_files,
        },
    ))
}

/// Validates options, collects inputs, and atomically writes an archive to `output_path`
/// via a temporary sibling file while reporting throttled progress and honoring `cancel_flag`.
///
/// # Errors
///
/// Returns validation, I/O, format encoding, or cancellation (`Interrupted`) errors, and
/// `InvalidInput` when `output_path` names one of the `inputs`.
/// On cancellation or failure, no partial archive or temporary file is left behind.
pub fn pack_inputs_to_file<F: FnMut(PackProgress)>(
    inputs: &[PathBuf],
    output_path: &Path,
    opts: &PackOptions,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<PackFileOutcome> {
    validate_pack_options(opts)?;
    ensure_output_is_not_an_input(inputs, output_path)?;
    let collected = collect_inputs(inputs, opts.include_root)?;
    let (pending, outcome) = pack_entries_to_temp_file(
        &collected.entries,
        output_path,
        opts,
        cancel_flag,
        on_progress,
    )?;
    pending.persist(output_path)?;
    Ok(outcome)
}

fn ensure_output_is_not_an_input(inputs: &[PathBuf], output_path: &Path) -> Result<()> {
    let output = match fs::canonicalize(output_path) {
        Ok(path) => path,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(AnvilZipError::Io(err)),
    };
    for input in inputs {
        if fs::canonicalize(input)? == output {
            return Err(invalid_input(
                "the archive cannot replace a file that is being added",
            ));
        }
    }
    Ok(())
}

struct CancelProgressWriter<'a, W, F> {
    inner: W,
    cancel_flag: &'a AtomicBool,
    bytes_written: u64,
    total_input_bytes: u64,
    total_files: u64,
    last_reported_bytes: u64,
    last_report: Instant,
    on_progress: &'a mut F,
}

impl<'a, W, F: FnMut(PackProgress)> CancelProgressWriter<'a, W, F> {
    fn new(
        inner: W,
        cancel_flag: &'a AtomicBool,
        total_input_bytes: u64,
        total_files: u64,
        on_progress: &'a mut F,
    ) -> Self {
        Self {
            inner,
            cancel_flag,
            bytes_written: 0,
            total_input_bytes,
            total_files,
            last_reported_bytes: 0,
            last_report: Instant::now(),
            on_progress,
        }
    }

    fn check_cancelled(&self) -> io::Result<()> {
        if self.cancel_flag.load(Ordering::SeqCst) {
            return Err(io::Error::other("operation cancelled"));
        }
        Ok(())
    }

    fn maybe_report(&mut self) {
        let delta = self.bytes_written.saturating_sub(self.last_reported_bytes);
        if delta < PROGRESS_STRIDE_BYTES && self.last_report.elapsed() < PROGRESS_INTERVAL {
            return;
        }
        self.last_reported_bytes = self.bytes_written;
        self.last_report = Instant::now();
        (self.on_progress)(PackProgress {
            bytes_written: self.bytes_written,
            total_input_bytes: self.total_input_bytes,
            total_files: self.total_files,
        });
    }
}

impl<W: Write, F: FnMut(PackProgress)> Write for CancelProgressWriter<'_, W, F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_cancelled()?;
        let n = self.inner.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        self.maybe_report();
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_cancelled()?;
        self.inner.flush()
    }
}

impl<W: Seek, F: FnMut(PackProgress)> Seek for CancelProgressWriter<'_, W, F> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.check_cancelled()?;
        self.inner.seek(pos)
    }
}

fn tar_level(level: Option<i32>) -> Result<u32> {
    u32::try_from(level.unwrap_or(6)).map_err(|_| invalid_input("invalid compression level"))
}

fn cancelled_error() -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(
        io::ErrorKind::Interrupted,
        "operation cancelled",
    ))
}

fn invalid_input(msg: &str) -> AnvilZipError {
    AnvilZipError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn base_opts(method: PackMethod) -> PackOptions {
        PackOptions {
            method,
            threads: Some(2),
            include_root: true,
            password: None,
            zip_encryption: ZipEncryption::Aes256,
            comment: None,
        }
    }

    #[test]
    fn validates_option_bounds_and_combinations() {
        let mut opts = base_opts(PackMethod::Zip {
            mode: ZipMode::Deflate,
            level: Some(6),
        });
        assert!(validate_pack_options(&opts).is_ok());

        opts.threads = Some(0);
        assert!(validate_pack_options(&opts).is_err());

        opts.threads = Some(1);
        opts.method = PackMethod::Zip {
            mode: ZipMode::Deflate,
            level: Some(10),
        };
        assert!(validate_pack_options(&opts).is_err());

        opts.method = PackMethod::Zip {
            mode: ZipMode::Store,
            level: Some(0),
        };
        assert!(validate_pack_options(&opts).is_err());

        opts.method = PackMethod::Zip {
            mode: ZipMode::Zstd,
            level: Some(0),
        };
        assert!(validate_pack_options(&opts).is_err());

        opts.method = PackMethod::TarZst { level: Some(23) };
        assert!(validate_pack_options(&opts).is_err());

        opts.method = PackMethod::SevenZ {
            mode: SevenZMode::Store,
            level: Some(5),
            solid_block_mib: Some(16),
        };
        assert!(validate_pack_options(&opts).is_err());

        opts.method = PackMethod::SevenZ {
            mode: SevenZMode::Lzma2,
            level: Some(5),
            solid_block_mib: Some(MAX_7Z_SOLID_BLOCK_MIB + 1),
        };
        assert!(validate_pack_options(&opts).is_err());

        opts.method = PackMethod::SevenZ {
            mode: SevenZMode::Lzma2,
            level: Some(5),
            solid_block_mib: Some(0),
        };
        assert!(validate_pack_options(&opts).is_err());

        let mut pw_zip = base_opts(PackMethod::Zip {
            mode: ZipMode::Deflate,
            level: None,
        });
        pw_zip.zip_encryption = ZipEncryption::ZipCrypto;
        assert!(
            validate_pack_options(&pw_zip).is_err(),
            "cipher without password"
        );
        pw_zip.password = Some(Zeroizing::new("secret".to_owned()));
        assert!(validate_pack_options(&pw_zip).is_ok());
        pw_zip.method = PackMethod::Zip {
            mode: ZipMode::Zstd,
            level: None,
        };
        assert!(validate_pack_options(&pw_zip).is_err());
        pw_zip.method = PackMethod::Tar;
        assert!(validate_pack_options(&pw_zip).is_err());
        pw_zip.zip_encryption = ZipEncryption::Aes256;
        assert!(validate_pack_options(&pw_zip).is_ok());

        let mut empty_pw = base_opts(PackMethod::SevenZ {
            mode: SevenZMode::Lzma2,
            level: None,
            solid_block_mib: None,
        });
        empty_pw.password = Some(Zeroizing::new(String::new()));
        assert!(validate_pack_options(&empty_pw).is_err());

        empty_pw.password = Some(Zeroizing::new("hunter2!".to_owned()));
        assert!(validate_pack_options(&empty_pw).is_ok());
    }

    #[test]
    fn rejects_empty_and_duplicate_inputs() {
        assert!(collect_inputs(&[], true).is_err());

        let dir = TempDir::new().expect("temp dir");
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::create_dir_all(&a).expect("mkdir a");
        fs::create_dir_all(&b).expect("mkdir b");
        let f1 = a.join("same.txt");
        let f2 = b.join("same.txt");
        fs::write(&f1, b"one").expect("write f1");
        fs::write(&f2, b"two").expect("write f2");

        let err = collect_inputs(&[f1, f2], true).expect_err("duplicate archive path must fail");
        assert!(err.to_string().contains("duplicate archive path"));
    }

    #[test]
    fn debug_redacts_password() {
        let mut opts = base_opts(PackMethod::SevenZ {
            mode: SevenZMode::Lzma2,
            level: Some(5),
            solid_block_mib: Some(16),
        });
        opts.password = Some(Zeroizing::new("super-secret-value".to_owned()));
        let rendered = format!("{opts:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("super-secret-value"));
    }

    #[test]
    fn refuses_to_replace_an_input_with_the_archive() {
        let dir = TempDir::new().expect("temp dir");
        let source = dir.path().join("photos.zip");
        fs::write(&source, b"original bytes").expect("write source");
        let same_file = dir.path().join(".").join("photos.zip");

        let opts = base_opts(PackMethod::Zip {
            mode: ZipMode::Store,
            level: None,
        });
        let flag = AtomicBool::new(false);
        let err = pack_inputs_to_file(
            std::slice::from_ref(&source),
            &same_file,
            &opts,
            &flag,
            |_| {},
        )
        .expect_err("output equal to an input must fail");

        assert!(matches!(err, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::InvalidInput));
        assert_eq!(fs::read(&source).expect("read source"), b"original bytes");
    }

    #[test]
    fn cancel_flag_aborts_without_leaving_temp_or_output() {
        let dir = TempDir::new().expect("temp dir");
        let src = dir.path().join("payload.bin");
        fs::write(&src, vec![b'X'; 512 * 1024]).expect("write payload");
        let out_dir = dir.path().join("out");
        let out = out_dir.join("archive.zip");

        let opts = base_opts(PackMethod::Zip {
            mode: ZipMode::Store,
            level: None,
        });
        let flag = AtomicBool::new(false);
        let err = pack_inputs_to_file(&[src], &out, &opts, &flag, |_| {
            flag.store(true, Ordering::SeqCst);
        })
        .expect_err("must cancel");
        assert!(matches!(err, AnvilZipError::Io(e) if e.kind() == io::ErrorKind::Interrupted));
        assert!(!out.exists(), "output file must not exist after cancel");

        let leftover: Vec<_> = fs::read_dir(&out_dir)
            .expect("read out_dir")
            .filter_map(std::result::Result::ok)
            .collect();
        assert!(
            leftover.is_empty(),
            "no .tmp files may remain after cancel: {leftover:?}"
        );
    }

    #[test]
    fn pack_entries_to_temp_file_supports_empty_archives_and_drops_unpersisted() {
        let dir = TempDir::new().expect("temp dir");
        let empty_dir = dir.path().join("empty_sub");
        fs::create_dir_all(&empty_dir).expect("mkdir empty_sub");
        let dir_entry = InputEntry::directory(
            &empty_dir,
            SafeRelativePath::parse("empty_sub").expect("rel"),
        );
        let flag = AtomicBool::new(false);

        let methods = [
            (
                "empty.zip",
                PackMethod::Zip {
                    mode: ZipMode::Deflate,
                    level: Some(6),
                },
            ),
            (
                "empty.7z",
                PackMethod::SevenZ {
                    mode: SevenZMode::Lzma2,
                    level: Some(5),
                    solid_block_mib: Some(16),
                },
            ),
            ("empty.tar.zst", PackMethod::TarZst { level: Some(3) }),
            ("empty.tar", PackMethod::Tar),
        ];

        for (name, method) in methods {
            let target = dir.path().join(name);
            let opts = base_opts(method);

            let (pending_empty, outcome_empty) =
                pack_entries_to_temp_file(&[], &target, &opts, &flag, |_| {})
                    .unwrap_or_else(|e| panic!("pack empty {name} failed: {e}"));
            let tmp_path = pending_empty.path().to_path_buf();
            assert!(tmp_path.is_file());
            assert_eq!(outcome_empty.total_files, 0);
            drop(pending_empty);
            assert!(
                !tmp_path.exists(),
                "unpersisted temp file must be removed on drop"
            );

            let (pending_dir, _) = pack_entries_to_temp_file(
                std::slice::from_ref(&dir_entry),
                &target,
                &opts,
                &flag,
                |_| {},
            )
            .unwrap_or_else(|e| panic!("pack empty dir {name} failed: {e}"));
            pending_dir.persist(&target).expect("persist");
            assert!(target.is_file());
        }
    }
}
