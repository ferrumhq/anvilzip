use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anvilzip_formats::seven_z::{self, SevenZPackOptions};
use anvilzip_formats::tar_zst::{self, TarZstPackOptions};
use anvilzip_formats::zip::{self, ZipCompression, ZipPackOptions};
use anvilzip_formats::{InputEntry, PackReport, collect_directory};
use anvilzip_types::{AnvilZipError, ArchiveFormat, Result, SafeRelativePath};
use tempfile::Builder;

use crate::cli::{PackArgs, detect_format, invalid_input, mib_to_bytes};
use crate::progress::{ProgressCancelWriter, format_bytes, install_atomic_cancel, make_pack_bar};

const MAX_7Z_SOLID_BLOCK_MIB: u64 = 512;

pub fn run(args: &PackArgs) -> Result<()> {
    let format = detect_format(&args.output)?;
    if !format.supports_creation() {
        return Err(AnvilZipError::UnsupportedFormat(format!(
            "creating `.{format}` archives is not supported (use .zip, .7z, or .tar.zst)"
        )));
    }
    validate_pack_args(args, format)?;

    if format == ArchiveFormat::Zip && args.zip_zstd {
        eprintln!(
            "warning: ZIP Zstandard (method 93) archives cannot be opened by Windows 11 Explorer (zipfldr.dll)"
        );
    }

    let (entries, total_input_bytes) = collect_inputs(&args.inputs, args.include_root)?;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    install_atomic_cancel(&cancel_flag);

    let parent_dir = args
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir)?;

    let mut temp = Builder::new()
        .prefix(".anvilzip-pack-")
        .suffix(".tmp")
        .tempfile_in(parent_dir)?;

    let bar = make_pack_bar(total_input_bytes, args.quiet);
    let report = {
        let mut writer = ProgressCancelWriter::new(
            temp.as_file_mut(),
            Arc::clone(&cancel_flag),
            bar,
            total_input_bytes,
        );
        let res = pack_by_format(&mut writer, &entries, format, args);
        writer.finish_progress();
        let report = res?;
        writer.flush()?;
        report
    };

    if cancel_flag.load(Ordering::SeqCst) {
        return Err(AnvilZipError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "operation cancelled",
        )));
    }

    temp.persist(&args.output)
        .map_err(|err| AnvilZipError::Io(err.error))?;

    if !args.quiet {
        print_pack_summary(&args.output, report);
    }
    Ok(())
}

fn print_pack_summary(output: &Path, report: PackReport) {
    let archive_size = fs::metadata(output).map_or(0, |m| m.len());
    println!(
        "Packed {} entries ({} compressed, {} stored, {} -> {}) -> {}",
        report.entries_packed,
        report.files_compressed,
        report.files_stored,
        format_bytes(report.uncompressed_bytes),
        format_bytes(archive_size),
        output.display()
    );
}

fn validate_pack_args(args: &PackArgs, format: ArchiveFormat) -> Result<()> {
    if args.threads == Some(0) {
        return Err(invalid_input("--threads must be >= 1"));
    }
    if args.zip_zstd && format != ArchiveFormat::Zip {
        return Err(invalid_input("--zip-zstd is only valid for .zip archives"));
    }
    if let Some(mib) = args.solid_block_mib {
        if format != ArchiveFormat::SevenZ {
            return Err(invalid_input(
                "--solid-block-mib is only valid for .7z archives",
            ));
        }
        if mib == 0 || mib > MAX_7Z_SOLID_BLOCK_MIB {
            return Err(invalid_input(&format!(
                "--solid-block-mib must be in 1..={MAX_7Z_SOLID_BLOCK_MIB}"
            )));
        }
    }
    if let Some(pw) = args.password.as_deref() {
        if format != ArchiveFormat::SevenZ {
            return Err(invalid_input(
                "--password during packing is only supported for .7z archives",
            ));
        }
        if pw.is_empty() {
            return Err(invalid_input("--password must not be empty"));
        }
    }
    if args.store {
        if format == ArchiveFormat::TarZst {
            return Err(invalid_input(
                "--store is not supported for .tar.zst archives",
            ));
        }
        if args.zip_zstd {
            return Err(invalid_input("--store cannot be combined with --zip-zstd"));
        }
        if args.level.is_some() {
            return Err(invalid_input("--store cannot be combined with --level"));
        }
    }
    if let Some(level) = args.level {
        let valid = match format {
            ArchiveFormat::Zip if args.zip_zstd => (1..=22).contains(&level),
            ArchiveFormat::Zip | ArchiveFormat::SevenZ => (0..=9).contains(&level),
            ArchiveFormat::TarZst => (1..=22).contains(&level),
            _ => false,
        };
        if !valid {
            return Err(invalid_input(&format!(
                "invalid --level {level} for .{format} archive"
            )));
        }
    }
    Ok(())
}

fn pack_by_format<W: Write + io::Seek>(
    writer: &mut W,
    entries: &[InputEntry],
    format: ArchiveFormat,
    args: &PackArgs,
) -> Result<PackReport> {
    match format {
        ArchiveFormat::Zip => {
            let mut opts = if args.zip_zstd {
                ZipPackOptions::with_zstd()
            } else {
                ZipPackOptions::compatible()
            };
            if args.store {
                opts.compression = ZipCompression::Store;
            }
            if let Some(level) = args.level {
                opts.compression_level = Some(i64::from(level));
            }
            if let Some(threads) = args.threads {
                opts.threads = threads;
            }
            zip::pack_entries_to_writer(writer, entries, &opts)
        }
        ArchiveFormat::SevenZ => {
            let mut opts = SevenZPackOptions {
                store_only: args.store,
                ..SevenZPackOptions::default()
            };
            if let Some(level) = args.level {
                opts.compression_level = u32::try_from(level)
                    .map_err(|_| invalid_input("invalid --level for .7z archive"))?;
            }
            if let Some(threads) = args.threads {
                opts.threads = u32::try_from(threads).unwrap_or(u32::MAX);
            }
            if let Some(mib) = args.solid_block_mib {
                opts.solid_block_size = mib_to_bytes(mib, "--solid-block-mib")?;
            }
            if let Some(pw) = &args.password {
                opts.password = Some(pw.clone());
            }
            seven_z::pack_entries_to_writer(writer, entries, &opts)
        }
        ArchiveFormat::TarZst => {
            let mut opts = TarZstPackOptions::default();
            if let Some(level) = args.level {
                opts.compression_level = level;
            }
            if let Some(threads) = args.threads {
                opts.threads = threads;
            }
            tar_zst::pack_entries_to_writer(writer, entries, &opts)
        }
        other => Err(AnvilZipError::UnsupportedFormat(format!(
            "creating `.{other}` archives is not supported"
        ))),
    }
}

fn collect_inputs(
    inputs: &[std::path::PathBuf],
    include_root: bool,
) -> Result<(Vec<InputEntry>, u64)> {
    let mut entries = if inputs.len() == 1 && fs::symlink_metadata(&inputs[0])?.is_dir() {
        collect_directory(&inputs[0], include_root)?
    } else {
        let mut all = Vec::new();
        for input in inputs {
            let meta = fs::symlink_metadata(input)?;
            if meta.file_type().is_symlink() {
                return Err(invalid_input(&format!(
                    "refusing to pack symlink input `{}`",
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
                all.push(InputEntry::file(input, rel));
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

    let mut total_bytes = 0u64;
    for entry in &entries {
        if !entry.is_dir {
            let len = fs::symlink_metadata(&entry.source_path)?.len();
            total_bytes = total_bytes.saturating_add(len);
        }
    }
    Ok((entries, total_bytes))
}
