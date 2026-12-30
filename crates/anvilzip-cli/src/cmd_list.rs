use std::io;

use anvilzip_sandbox::{Broker, CancelHandle};
use anvilzip_types::{
    AnvilZipError, CompressionMethod, EntryKind, EntryMetadata, Result, sanitize_comment,
};

use crate::args::usage_error;
use crate::cli::ListArgs;
use crate::password;
use crate::progress::{format_bytes, install_broker_cancel};

pub fn run(args: &ListArgs) -> Result<()> {
    let mut config = args.sandbox.config()?;
    if let Some(max_entries) = args.max_entries {
        if max_entries == 0 {
            return Err(usage_error("--max-entries must be at least 1"));
        }
        config.max_list_entries = max_entries;
    }

    let initial = password::requested(&args.password)?;
    let cancel = CancelHandle::new();
    install_broker_cancel(&cancel);
    let broker = Broker::new(config);
    let listing = password::with_password(initial, &cancel, |password| {
        broker.list_listing_with_cancel(&args.archive, None, password, Some(&cancel))
    })?;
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
    println!("{}", table_row("SIZE", "PACKED", "METHOD", "FLAGS", "PATH"));
    let mut total = 0u64;
    for entry in entries {
        total = total.saturating_add(entry.uncompressed_size);
        let kind = match &entry.kind {
            EntryKind::File => '-',
            EntryKind::Directory => 'd',
            EntryKind::Symlink { .. } => 'l',
            EntryKind::Hardlink { .. } => 'h',
        };
        let encrypted = if entry.encrypted { 'E' } else { '-' };
        println!(
            "{}",
            table_row(
                &entry.uncompressed_size.to_string(),
                &entry.compressed_size.to_string(),
                method_label(entry.method),
                &format!("{kind}{encrypted}"),
                entry.path.as_str(),
            )
        );
    }
    println!("\n{} entries, {}", entries.len(), format_bytes(total));
}

fn table_row(size: &str, packed: &str, method: &str, flags: &str, path: &str) -> String {
    format!("{size:>12}  {packed:>12}  {method:<7}  {flags:<5}  {path}")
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

#[cfg(test)]
mod tests {
    use super::table_row;

    #[test]
    fn header_and_rows_share_column_offsets() {
        let header = table_row("SIZE", "PACKED", "METHOD", "FLAGS", "PATH");
        let row = table_row("123456789012", "7", "Deflate", "-E", "a/b.txt");
        assert_eq!(header.find("PATH"), row.find("a/b.txt"));
        assert_eq!(header.find("METHOD"), row.find("Deflate"));
    }
}
