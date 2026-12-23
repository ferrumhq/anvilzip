const DOS_MIN_UNIX_SECS: i64 = 315_532_800; // 1980-01-01 00:00:00 UTC
const DOS_MAX_UNIX_SECS: i64 = 4_354_819_198; // 2107-12-31 23:59:58 UTC
pub(super) const EXTENDED_TIMESTAMP_HEADER_ID: u16 = 0x5455;
const EXTENDED_TIMESTAMP_MTIME_FLAG: u8 = 0x01;

pub(super) fn extended_timestamp_extra_payload(unix_secs: i64) -> Option<[u8; 5]> {
    let ts = u32::try_from(unix_secs).ok()?;
    let bytes = ts.to_le_bytes();
    Some([
        EXTENDED_TIMESTAMP_MTIME_FLAG,
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
    ])
}

pub(super) fn unix_secs_to_dos_local_datetime(unix_secs: i64) -> ::zip::DateTime {
    let offset = local_utc_offset_secs(unix_secs);
    unix_secs_to_zip_datetime(unix_secs.saturating_add(offset))
}

pub(super) fn zip_datetime_to_unix_secs(dt: ::zip::DateTime) -> Option<i64> {
    civil_datetime_to_unix_secs(
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

pub(super) fn unix_secs_to_zip_datetime(unix_secs: i64) -> ::zip::DateTime {
    let clamped = unix_secs.clamp(DOS_MIN_UNIX_SECS, DOS_MAX_UNIX_SECS);
    let days = clamped.div_euclid(86_400);
    let secs_of_day = clamped.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = u8::try_from(secs_of_day / 3_600).unwrap_or(0);
    let minute = u8::try_from((secs_of_day % 3_600) / 60).unwrap_or(0);
    let second = u8::try_from(secs_of_day % 60).unwrap_or(0);

    u16::try_from(year)
        .ok()
        .and_then(|y| ::zip::DateTime::from_date_and_time(y, month, day, hour, minute, second).ok())
        .unwrap_or_default()
}

fn civil_datetime_to_unix_secs(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<i64> {
    if year == 0 || !(1..=12).contains(&month) || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }

    let days = days_from_civil(i64::from(year), month, day);
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))
}

fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        year,
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

#[cfg(windows)]
fn local_utc_offset_secs(unix_secs: i64) -> i64 {
    time::OffsetDateTime::from_unix_timestamp(unix_secs)
        .ok()
        .and_then(|dt| time::UtcOffset::local_offset_at(dt).ok())
        .map_or(0, |offset| i64::from(offset.whole_seconds()))
}

#[cfg(unix)]
fn local_utc_offset_secs(unix_secs: i64) -> i64 {
    use std::sync::OnceLock;

    static LOCALTIME: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    let bytes = LOCALTIME.get_or_init(|| std::fs::read("/etc/localtime").ok());
    bytes
        .as_deref()
        .and_then(|data| tzif_utc_offset_secs(data, unix_secs))
        .unwrap_or(0)
}

#[cfg(not(any(windows, unix)))]
fn local_utc_offset_secs(_unix_secs: i64) -> i64 {
    0
}

#[cfg(any(unix, test))]
struct TzifHeader {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

#[cfg(any(unix, test))]
impl TzifHeader {
    fn v1_data_len(&self) -> Option<usize> {
        self.timecnt
            .checked_mul(5)?
            .checked_add(self.typecnt.checked_mul(6)?)?
            .checked_add(self.charcnt)?
            .checked_add(self.leapcnt.checked_mul(8)?)?
            .checked_add(self.isstdcnt)?
            .checked_add(self.isutcnt)
    }
}

#[cfg(any(unix, test))]
fn parse_tzif_header(data: &[u8]) -> Option<TzifHeader> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let read_u32 = |pos: usize| -> Option<usize> {
        let raw = u32::from_be_bytes(data.get(pos..pos + 4)?.try_into().ok()?);
        usize::try_from(raw).ok()
    };
    Some(TzifHeader {
        version: data[4],
        isutcnt: read_u32(20)?,
        isstdcnt: read_u32(24)?,
        leapcnt: read_u32(28)?,
        timecnt: read_u32(32)?,
        typecnt: read_u32(36)?,
        charcnt: read_u32(40)?,
    })
}

#[cfg(any(unix, test))]
fn tzif_utc_offset_secs(data: &[u8], unix_secs: i64) -> Option<i64> {
    let header = parse_tzif_header(data)?;
    let (block, hdr, time_width) = if header.version >= b'2' {
        let v2_start = 44usize.checked_add(header.v1_data_len()?)?;
        let v2_hdr = parse_tzif_header(data.get(v2_start..)?)?;
        (data.get(v2_start + 44..)?, v2_hdr, 8usize)
    } else {
        (data.get(44..)?, header, 4usize)
    };
    if hdr.typecnt == 0 {
        return None;
    }

    let times_bytes = hdr.timecnt.checked_mul(time_width)?;
    let types_end = times_bytes.checked_add(hdr.timecnt)?;
    let ttinfo_end = types_end.checked_add(hdr.typecnt.checked_mul(6)?)?;
    if block.len() < ttinfo_end {
        return None;
    }

    let times_slice = &block[..times_bytes];
    let indices_slice = &block[times_bytes..types_end];
    let ttinfo_slice = &block[types_end..ttinfo_end];

    let mut lo = 0usize;
    let mut hi = hdr.timecnt;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * time_width;
        let t = if time_width == 8 {
            i64::from_be_bytes(times_slice[off..off + 8].try_into().ok()?)
        } else {
            i64::from(i32::from_be_bytes(
                times_slice[off..off + 4].try_into().ok()?,
            ))
        };
        if t <= unix_secs {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let type_idx = if lo == 0 {
        (0..hdr.typecnt)
            .find(|&i| ttinfo_slice[i * 6 + 4] == 0)
            .unwrap_or(0)
    } else {
        usize::from(indices_slice[lo - 1])
    };
    let utoff_start = type_idx.checked_mul(6)?;
    let utoff = i32::from_be_bytes(
        ttinfo_slice
            .get(utoff_start..utoff_start + 4)?
            .try_into()
            .ok()?,
    );
    Some(i64::from(utoff))
}

#[cfg(test)]
mod tests {
    use super::{
        DOS_MAX_UNIX_SECS, DOS_MIN_UNIX_SECS, civil_datetime_to_unix_secs,
        unix_secs_to_zip_datetime, zip_datetime_to_unix_secs,
    };

    #[test]
    fn converts_valid_zip_datetimes_and_rejects_invalid_ones() {
        let dos_epoch = ::zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(zip_datetime_to_unix_secs(dos_epoch), Some(315_532_800));

        let leap_day = ::zip::DateTime::from_date_and_time(2024, 2, 29, 23, 59, 58).unwrap();
        assert_eq!(zip_datetime_to_unix_secs(leap_day), Some(1_709_251_198));
        assert_eq!(
            civil_datetime_to_unix_secs(2024, 2, 29, 23, 59, 59),
            Some(1_709_251_199)
        );

        assert_eq!(civil_datetime_to_unix_secs(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_datetime_to_unix_secs(2023, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 4, 31, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 13, 1, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 0, 0, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 1, 24, 0, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 1, 0, 60, 0), None);
        assert_eq!(civil_datetime_to_unix_secs(2024, 1, 1, 0, 0, 60), None);
        assert_eq!(civil_datetime_to_unix_secs(0, 1, 1, 0, 0, 0), None);
    }

    #[test]
    fn converts_unix_secs_to_zip_datetime_with_dos_clamping() {
        let pre_dos = unix_secs_to_zip_datetime(0);
        assert_eq!(zip_datetime_to_unix_secs(pre_dos), Some(DOS_MIN_UNIX_SECS));

        let negative = unix_secs_to_zip_datetime(-86_400);
        assert_eq!(zip_datetime_to_unix_secs(negative), Some(DOS_MIN_UNIX_SECS));

        let post_dos = unix_secs_to_zip_datetime(i64::MAX);
        assert_eq!(zip_datetime_to_unix_secs(post_dos), Some(DOS_MAX_UNIX_SECS));

        let leap_day = unix_secs_to_zip_datetime(1_709_251_198);
        assert_eq!(
            (
                leap_day.year(),
                leap_day.month(),
                leap_day.day(),
                leap_day.hour(),
                leap_day.minute(),
                leap_day.second()
            ),
            (2024, 2, 29, 23, 59, 58)
        );
        assert_eq!(zip_datetime_to_unix_secs(leap_day), Some(1_709_251_198));

        let non_leap_2100 = unix_secs_to_zip_datetime(4_107_542_400);
        assert_eq!(
            (
                non_leap_2100.year(),
                non_leap_2100.month(),
                non_leap_2100.day()
            ),
            (2100, 3, 1)
        );
    }

    #[test]
    fn parses_tzif_v2_transitions_for_local_offset() {
        let mut tzif = Vec::new();
        // Minimal v1 header (0 transitions, 1 type, 4-byte abbrev) + v1 data.
        tzif.extend_from_slice(b"TZif2");
        tzif.extend_from_slice(&[0u8; 15]);
        for v in [0u32, 0, 0, 0, 1, 4] {
            tzif.extend_from_slice(&v.to_be_bytes());
        }
        tzif.extend_from_slice(&0i32.to_be_bytes());
        tzif.extend_from_slice(&[0, 0]);
        tzif.extend_from_slice(b"UTC\0");

        // v2 header: 2 transitions, 2 types (UTC+2 std, UTC+3 dst), 8-byte abbrev.
        tzif.extend_from_slice(b"TZif2");
        tzif.extend_from_slice(&[0u8; 15]);
        for v in [0u32, 0, 0, 2, 2, 8] {
            tzif.extend_from_slice(&v.to_be_bytes());
        }
        tzif.extend_from_slice(&1_700_000_000i64.to_be_bytes());
        tzif.extend_from_slice(&1_710_000_000i64.to_be_bytes());
        tzif.extend_from_slice(&[1, 0]);
        tzif.extend_from_slice(&7_200i32.to_be_bytes());
        tzif.extend_from_slice(&[0, 0]);
        tzif.extend_from_slice(&10_800i32.to_be_bytes());
        tzif.extend_from_slice(&[1, 4]);
        tzif.extend_from_slice(b"STD\0DST\0");

        assert_eq!(
            super::tzif_utc_offset_secs(&tzif, 1_600_000_000),
            Some(7_200)
        );
        assert_eq!(
            super::tzif_utc_offset_secs(&tzif, 1_705_000_000),
            Some(10_800)
        );
        assert_eq!(
            super::tzif_utc_offset_secs(&tzif, 1_720_000_000),
            Some(7_200)
        );
    }
}
