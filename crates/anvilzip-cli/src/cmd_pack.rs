use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anvilzip_formats::PackReport;
use anvilzip_formats::pack::{
    PackMethod, PackOptions, SevenZMode, ZipEncryption, ZipMode, pack_inputs_to_file,
    validate_pack_options,
};
use anvilzip_types::{AnvilZipError, ArchiveFormat, Result, strip_archive_suffix};
use zeroize::Zeroizing;

use crate::cli::{PackArgs, detect_format, invalid_input};
use crate::progress::{format_bytes, install_atomic_cancel, make_pack_bar};

pub fn run(args: &PackArgs) -> Result<()> {
    let format = detect_format(&args.output)?;
    if !format.supports_creation() {
        return Err(AnvilZipError::UnsupportedFormat(format!(
            "creating `.{format}` archives is not supported (use .zip, .7z, .tar, .tar.zst, .tar.gz, .tar.xz, or .tar.bz2)"
        )));
    }
    check_envelope_name(args, format)?;
    let opts = build_pack_options(args, format)?;
    validate_pack_options(&opts)?;

    if format == ArchiveFormat::Zip && args.zip_zstd {
        eprintln!(
            "warning: ZIP Zstandard (method 93) archives cannot be opened by Windows 11 Explorer (zipfldr.dll)"
        );
    }

    if format == ArchiveFormat::Zip && args.password.is_some() {
        eprintln!(
            "warning: {}",
            if args.zip_crypto {
                "ZipCrypto is weak and can be broken. Use it only for Explorer compatibility."
            } else {
                "Windows Explorer cannot open AES-encrypted ZIP files."
            }
        );
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    install_atomic_cancel(&cancel_flag);

    let mut bar = None;
    let res = pack_inputs_to_file(&args.inputs, &args.output, &opts, &cancel_flag, |p| {
        let pb = bar.get_or_insert_with(|| make_pack_bar(p.total_input_bytes, args.quiet));
        if let Some(pb) = pb {
            let pos = if p.total_input_bytes > 0 {
                p.bytes_written.min(p.total_input_bytes)
            } else {
                p.bytes_written
            };
            pb.set_position(pos);
        }
    });
    if let Some(Some(pb)) = bar {
        pb.finish_and_clear();
    }
    let outcome = res?;

    if !args.quiet {
        print_pack_summary(&args.output, outcome.report, outcome.archive_bytes);
    }
    Ok(())
}

/// Requires `.age` on the name of a password-protected tar archive, and only there.
fn check_envelope_name(args: &PackArgs, format: ArchiveFormat) -> Result<()> {
    let sealed_name = args
        .output
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("age"));
    let tar_family = matches!(
        format,
        ArchiveFormat::Tar
            | ArchiveFormat::TarZst
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarBz2
    );
    if !tar_family || args.password.is_some() == sealed_name {
        return Ok(());
    }

    let name = args
        .output
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    Err(invalid_input(&if sealed_name {
        format!(
            "`{name}` names a password-protected archive: add --password, or name it `{}`",
            name.get(..name.len().saturating_sub(4)).unwrap_or(name)
        )
    } else {
        format!(
            "a password-protected .{format} archive must be named `{}.{}.age`",
            strip_archive_suffix(name),
            format.extension()
        )
    }))
}

fn build_pack_options(args: &PackArgs, format: ArchiveFormat) -> Result<PackOptions> {
    if args.zip_zstd && format != ArchiveFormat::Zip {
        return Err(invalid_input("--zip-zstd is only valid for .zip archives"));
    }
    if args.zip_crypto && format != ArchiveFormat::Zip {
        return Err(invalid_input(
            "--zip-crypto is only valid for .zip archives",
        ));
    }
    if args.solid_block_mib.is_some() && format != ArchiveFormat::SevenZ {
        return Err(invalid_input(
            "--solid-block-mib is only valid for .7z archives",
        ));
    }
    if args.level.is_some() && format == ArchiveFormat::Tar {
        return Err(invalid_input("--level is not supported for .tar archives"));
    }
    if args.store {
        if matches!(
            format,
            ArchiveFormat::TarZst
                | ArchiveFormat::TarGz
                | ArchiveFormat::TarXz
                | ArchiveFormat::TarBz2
        ) {
            return Err(invalid_input(&format!(
                "--store is not supported for .{format} archives"
            )));
        }
        if args.zip_zstd {
            return Err(invalid_input("--store cannot be combined with --zip-zstd"));
        }
    }

    let method = match format {
        ArchiveFormat::Zip => PackMethod::Zip {
            mode: if args.store {
                ZipMode::Store
            } else if args.zip_zstd {
                ZipMode::Zstd
            } else {
                ZipMode::Deflate
            },
            level: args.level,
        },
        ArchiveFormat::SevenZ => PackMethod::SevenZ {
            mode: if args.store {
                SevenZMode::Store
            } else {
                SevenZMode::Lzma2
            },
            level: args.level,
            solid_block_mib: args.solid_block_mib,
        },
        ArchiveFormat::TarZst => PackMethod::TarZst { level: args.level },
        ArchiveFormat::Tar => PackMethod::Tar,
        ArchiveFormat::TarGz => PackMethod::TarGz { level: args.level },
        ArchiveFormat::TarXz => PackMethod::TarXz { level: args.level },
        ArchiveFormat::TarBz2 => PackMethod::TarBz2 { level: args.level },
        other => {
            return Err(AnvilZipError::UnsupportedFormat(format!(
                "creating `.{other}` archives is not supported"
            )));
        }
    };

    Ok(PackOptions {
        method,
        threads: args.threads,
        include_root: args.include_root,
        password: args
            .password
            .as_deref()
            .map(|pw| Zeroizing::new(pw.to_owned())),
        zip_encryption: if args.zip_crypto {
            ZipEncryption::ZipCrypto
        } else {
            ZipEncryption::Aes256
        },
        comment: args.comment.as_ref().map(|text| text.as_bytes().to_vec()),
    })
}

fn print_pack_summary(output: &Path, report: PackReport, archive_size: u64) {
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
