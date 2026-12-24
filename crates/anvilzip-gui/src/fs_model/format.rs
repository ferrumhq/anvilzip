use std::cmp::Ordering;

use time::{OffsetDateTime, UtcOffset};

use super::{BrowserRow, RowKind};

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
            SortKey::Type => natural_cmp(&type_label(a), &type_label(b)),
            SortKey::Modified => a
                .modified_unix_secs
                .unwrap_or(i64::MIN)
                .cmp(&b.modified_unix_secs.unwrap_or(i64::MIN)),
        };
        let ordered = if sort.asc { primary } else { primary.reverse() };
        ordered.then_with(|| natural_cmp(&a.name, &b.name))
    });
}

fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut ai = a.chars().peekable();
    let mut bi = b.chars().peekable();
    loop {
        match (ai.peek().copied(), bi.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ac), Some(bc)) if ac.is_ascii_digit() && bc.is_ascii_digit() => {
                let mut an = String::new();
                while ai.peek().is_some_and(char::is_ascii_digit) {
                    if let Some(ch) = ai.next() {
                        an.push(ch);
                    }
                }
                let mut bn = String::new();
                while bi.peek().is_some_and(char::is_ascii_digit) {
                    if let Some(ch) = bi.next() {
                        bn.push(ch);
                    }
                }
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
            }
            (Some(ac), Some(bc)) => {
                ai.next();
                bi.next();
                let ord = ac.to_lowercase().cmp(bc.to_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

#[must_use]
pub fn type_label(row: &BrowserRow) -> String {
    match row.kind {
        RowKind::Folder => "Folder".to_owned(),
        RowKind::Link => "Link".to_owned(),
        RowKind::Archive(fmt) => format!("{} archive", fmt.extension().to_ascii_uppercase()),
        RowKind::File => match row.name.rsplit_once('.') {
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
    let offset = UtcOffset::local_offset_at(utc).unwrap_or(UtcOffset::UTC);
    let dt = utc.to_offset(offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}
