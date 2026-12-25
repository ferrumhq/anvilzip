use std::cmp::Ordering;
use std::sync::OnceLock;

use anvilzip_types::ArchiveFormat;
use time::{OffsetDateTime, UtcOffset};

use super::{BrowserRow, RowKind};

static LOCAL_UTC_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

pub fn init_local_utc_offset() {
    LOCAL_UTC_OFFSET.get_or_init(resolve_local_utc_offset);
}

fn cached_local_offset() -> UtcOffset {
    *LOCAL_UTC_OFFSET.get_or_init(resolve_local_utc_offset)
}

fn resolve_local_utc_offset() -> UtcOffset {
    UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Size,
    Packed,
    Type,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortSpec {
    pub key: SortKey,
    pub asc: bool,
}

impl Default for SortSpec {
    fn default() -> Self {
        Self {
            key: SortKey::Name,
            asc: true,
        }
    }
}

#[must_use]
pub fn filter_local_rows(rows: &[BrowserRow], query: &str) -> Vec<BrowserRow> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|row| row.name.to_lowercase().contains(&needle))
        .cloned()
        .collect()
}

pub fn sort_rows(rows: &mut [BrowserRow], sort: SortSpec) {
    rows.sort_by(|a, b| {
        let rank_a = u8::from(!matches!(a.kind, RowKind::Folder));
        let rank_b = u8::from(!matches!(b.kind, RowKind::Folder));
        let group = rank_a.cmp(&rank_b);
        if group != Ordering::Equal {
            return group;
        }
        let primary = match sort.key {
            SortKey::Name => natural_cmp(&a.name, &b.name),
            SortKey::Size => a.size.cmp(&b.size),
            SortKey::Packed => a.packed.unwrap_or(0).cmp(&b.packed.unwrap_or(0)),
            SortKey::Type => natural_cmp(&a.type_text, &b.type_text),
            SortKey::Modified => a
                .modified_unix_secs
                .unwrap_or(i64::MIN)
                .cmp(&b.modified_unix_secs.unwrap_or(i64::MIN)),
        };
        let ordered = if sort.asc { primary } else { primary.reverse() };
        ordered.then_with(|| natural_cmp(&a.name, &b.name))
    });
}

pub(super) fn natural_cmp(mut a: &str, mut b: &str) -> Ordering {
    loop {
        let (Some(&ab), Some(&bb)) = (a.as_bytes().first(), b.as_bytes().first()) else {
            return a.len().cmp(&b.len());
        };
        if ab.is_ascii_digit() && bb.is_ascii_digit() {
            let a_len = a.bytes().take_while(u8::is_ascii_digit).count();
            let b_len = b.bytes().take_while(u8::is_ascii_digit).count();
            let (an, a_rest) = a.split_at(a_len);
            let (bn, b_rest) = b.split_at(b_len);
            a = a_rest;
            b = b_rest;
            let at = an.trim_start_matches('0');
            let bt = bn.trim_start_matches('0');
            let num_ord = at
                .len()
                .cmp(&bt.len())
                .then_with(|| at.cmp(bt))
                .then_with(|| an.len().cmp(&bn.len()));
            if num_ord != Ordering::Equal {
                return num_ord;
            }
            continue;
        }
        if ab.is_ascii() && bb.is_ascii() {
            let ord = ab.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
            if ord != Ordering::Equal {
                return ord;
            }
            a = &a[1..];
            b = &b[1..];
            continue;
        }
        let mut acs = a.chars();
        let mut bcs = b.chars();
        let (Some(ac), Some(bc)) = (acs.next(), bcs.next()) else {
            return a.len().cmp(&b.len());
        };
        a = acs.as_str();
        b = bcs.as_str();
        let ord = ac.to_lowercase().cmp(bc.to_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
}

#[must_use]
pub fn type_label_for(kind: RowKind, name: &str) -> String {
    match kind {
        RowKind::Folder => "Folder".to_owned(),
        RowKind::Link => "Link".to_owned(),
        RowKind::Archive(ArchiveFormat::Pe) => "PE executable".to_owned(),
        RowKind::Archive(fmt) => format!("{} archive", fmt.extension().to_ascii_uppercase()),
        RowKind::File => match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
                match ext.to_ascii_lowercase().as_str() {
                    "txt" => "Text file".to_owned(),
                    "md" => "Markdown".to_owned(),
                    "pdf" => "PDF document".to_owned(),
                    "exe" | "msi" => "Application".to_owned(),
                    "rs" => "Rust source".to_owned(),
                    "toml" => "TOML file".to_owned(),
                    "json" => "JSON data".to_owned(),
                    "png" => "PNG image".to_owned(),
                    "jpg" | "jpeg" => "JPEG image".to_owned(),
                    "mp4" => "MP4 video".to_owned(),
                    "mp3" => "MP3 audio".to_owned(),
                    other => format!("{} file", other.to_ascii_uppercase()),
                }
            }
            _ => "File".to_owned(),
        },
    }
}

#[must_use]
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[must_use]
pub fn format_timestamp(unix_secs: Option<i64>) -> String {
    let Some(secs) = unix_secs else {
        return String::new();
    };
    let Ok(utc) = OffsetDateTime::from_unix_timestamp(secs) else {
        return String::new();
    };
    let dt = utc.to_offset(cached_local_offset());
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}
