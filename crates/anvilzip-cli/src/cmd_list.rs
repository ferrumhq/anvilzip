use std::io;

use anvilzip_sandbox::{Broker, CancelHandle, SandboxConfig};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, Result, sanitize_comment,
};
use zeroize::Zeroizing;

use crate::cli::{ListArgs, mib_to_bytes};
use crate::progress::{format_bytes, install_broker_cancel};

pub fn run(args: &ListArgs) -> Result<()> {
    let mut config = SandboxConfig::default();
    if let Some(max_entries) = args.max_entries {
        if max_entries == 0 {
            return Err(AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--max-entries must be >= 1",
            )));
        }
        config.max_list_entries = max_entries;
    }
    if let Some(mib) = args.memory_limit_mib {
        config.memory_limit_bytes = mib_to_bytes(mib, "--memory-limit-mib")?;
    }
    config.allow_degraded_sandbox = args.allow_degraded_sandbox;

    let cancel = CancelHandle::new();
    install_broker_cancel(&cancel);
    let broker = Broker::new(config);
    let listing = broker.list_listing_with_cancel(
        &args.archive,
        None,
        args.password.clone().map(Zeroizing::new),
        Some(&cancel),
    )?;
    let entries = listing.entries;

    // The JSON root is an array of entries, so the comment is printed in text mode only.
    if args.json {
        let json = serde_json::to_string_pretty(&entries).map_err(|err| {
            AnvilZipError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("JSON serialize error: {err}"),
            ))
        })?;
        println!("{json}");
        return Ok(());
    }

    if let Some(comment) = listing.comment.as_deref() {
        print_comment(comment);
    }
    print_table(&entries);
    Ok(())
}

fn print_comment(raw: &[u8]) {
    println!("Comment:");
    for line in sanitize_comment(raw).lines() {
        println!("  {line}");
    }
    println!();
}

fn print_table(entries: &[EntryMetadata]) {
    println!(
        "{:>12}  {:>12}  {:>8}  {:>5}  PATH",
        "SIZE", "COMPRESSED", "METHOD", "FLAGS"
    );
    let mut total_uncompressed = 0u64;
    for entry in entries {
        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed_size);
        let kind_flag = match &entry.kind {
            EntryKind::File => '-',
            EntryKind::Directory => 'd',
            EntryKind::Symlink { .. } => 'l',
            EntryKind::Hardlink { .. } => 'h',
        };
        let enc_flag = if entry.encrypted { 'E' } else { '-' };
        let method = method_label(entry.method);
        println!(
            "{:>12}  {:>12}  {:>8}   {kind_flag}{enc_flag}   {}",
            entry.uncompressed_size, entry.compressed_size, method, entry.path
        );
    }
    println!(
        "\n{} entries, {} uncompressed",
        entries.len(),
        format_bytes(total_uncompressed)
    );
}

const fn method_label(method: CompressionMethod) -> &'static str {
    match method {
        CompressionMethod::Store => "Store",
        CompressionMethod::Deflate => "Deflate",
        CompressionMethod::Bzip2 => "BZip2",
        CompressionMethod::Zstd => "Zstd",
        CompressionMethod::Lzma2 => "LZMA2",
        CompressionMethod::Other => "Other",
    }
}
