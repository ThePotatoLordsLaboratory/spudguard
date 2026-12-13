//! `datetime.fromisoformat(s).timestamp()` as CPython 3.14's C implementation
//! (`_datetimemodule.c`) parses it, for the date forms our producers use.
//!
//! Supported: `YYYY-MM-DD` / `YYYYMMDD`, any single-byte separator, the C
//! time grammar `HH[:?MM[:?SS[{.,}f+]]]`, and offsets `Z` / `±HH[:?MM[:?SS[.f+]]]`.
//! Pre-registered divergences (both rejections, never acceptances): ISO week
//! and ordinal dates (`YYYY-Www`, `YYYY-DDD`), and any string containing NUL.

/// Result of parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoDateTime {
    /// Timezone-aware: microseconds since the Unix epoch (UTC).
    Aware(i128),
    /// No offset given (Python returns a naive datetime).
    Naive,
}

impl IsoDateTime {
    /// Python `dt.timestamp()` for an aware value (`None` for naive).
    pub fn timestamp(self) -> Option<f64> {
        match self {
            // |us| < 2^53 for every year 1..=9999? No (up to ~2.5e17), but
            // values beyond 2^53 us are far outside every accepted range.
            IsoDateTime::Aware(us) => Some(us as f64 / 1_000_000.0),
            IsoDateTime::Naive => None,
        }
    }
}

fn at(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

fn parse_digits(b: &[u8], p: &mut usize, n: usize) -> Option<i64> {
    let mut v: i64 = 0;
    for _ in 0..n {
        let d = at(b, *p).wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        v = v * 10 + i64::from(d);
        *p += 1;
    }
    Some(v)
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days from 1970-01-01 to y-m-d (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

struct Hms {
    h: i64,
    m: i64,
    s: i64,
    us: i64,
}

/// Port of C `parse_hh_mm_ss_ff`. `b` is the whole remaining string (bytes past
/// `end` are still readable, exactly as the C code reads past `p_end`).
/// Returns `Err(())` for a negative C return code, else `Ok((rv, fields))`.
fn parse_hh_mm_ss_ff(b: &[u8], start: usize, end: usize) -> Result<(bool, Hms), ()> {
    let mut vals = [0i64; 3];
    let mut p = start;
    let mut has_separator = true;
    let mut completed_early: Option<bool> = None;
    let mut i = 0usize;
    while i < 3 {
        let v = parse_digits(b, &mut p, 2).ok_or(())?;
        if let Some(slot) = vals.get_mut(i) {
            *slot = v;
        }
        let c = at(b, p);
        p += 1;
        if i == 0 {
            has_separator = c == b':';
        }
        if p >= end {
            completed_early = Some(c != 0);
            break;
        } else if has_separator && c == b':' {
            if i == 2 {
                return Err(());
            }
            i += 1;
            continue;
        } else if c == b'.' || c == b',' {
            if i < 2 {
                return Err(());
            }
            break;
        } else if !has_separator {
            p -= 1;
        } else {
            return Err(());
        }
        i += 1;
    }
    let [h, m, s] = vals;
    if let Some(rv) = completed_early {
        return Ok((rv, Hms { h, m, s, us: 0 }));
    }
    let remains = end.saturating_sub(p);
    let to_parse = remains.min(6);
    let mut us = parse_digits(b, &mut p, to_parse).ok_or(())?;
    const CORRECTION: [i64; 5] = [100_000, 10_000, 1_000, 100, 10];
    if to_parse < 6 {
        let factor = to_parse.checked_sub(1).and_then(|k| CORRECTION.get(k)).copied().unwrap_or(1);
        us *= factor;
    }
    while at(b, p).is_ascii_digit() {
        p += 1;
    }
    Ok((at(b, p) != 0, Hms { h, m, s, us }))
}

struct TimeResult {
    hms: Hms,
    /// `Some((offset_seconds, offset_us))` when an offset was given.
    tz: Option<(i64, i64)>,
}

/// Port of C `parse_isoformat_time` over the bytes after the separator.
fn parse_isoformat_time(b: &[u8]) -> Result<TimeResult, ()> {
    let end = b.len();
    let mut tz_pos = 0usize;
    loop {
        let c = at(b, tz_pos);
        if c == b'Z' || c == b'+' || c == b'-' {
            break;
        }
        tz_pos += 1;
        if tz_pos >= end {
            break;
        }
    }
    let (rv, hms) = parse_hh_mm_ss_ff(b, 0, tz_pos)?;
    if tz_pos == end {
        return if rv { Err(()) } else { Ok(TimeResult { hms, tz: None }) };
    }
    let marker = at(b, tz_pos);
    tz_pos += 1;
    if marker == b'Z' {
        return if at(b, tz_pos) != 0 { Err(()) } else { Ok(TimeResult { hms, tz: Some((0, 0)) }) };
    }
    let sign = if marker == b'-' { -1 } else { 1 };
    if tz_pos >= end {
        return Err(());
    }
    let (rv, tz) = parse_hh_mm_ss_ff(b, tz_pos, end)?;
    if !(0..=23).contains(&tz.h)
        || !(0..=59).contains(&tz.m)
        || !(0..=59).contains(&tz.s)
        || !(0..=999_999).contains(&tz.us)
    {
        return Err(());
    }
    if rv {
        return Err(());
    }
    Ok(TimeResult { hms, tz: Some((sign * (tz.h * 3600 + tz.m * 60 + tz.s), sign * tz.us)) })
}

/// Python `datetime.fromisoformat(s)` (C implementation), as epoch
/// microseconds when aware. `None` where Python raises `ValueError`.
pub fn fromisoformat(s: &str) -> Option<IsoDateTime> {
    let b = s.as_bytes();
    if b.contains(&0) || s.chars().count() < 7 {
        return None;
    }
    // _find_isoformat_datetime_separator, restricted to calendar dates.
    let sep = if b.len() == 7 {
        return None; // YYYY-MM is not a datetime; YYYYWww/YYYYDDD unsupported
    } else if at(b, 4) == b'-' {
        if at(b, 5) == b'W' {
            return None;
        }
        10
    } else {
        if at(b, 4) == b'W' {
            return None;
        }
        8
    };
    // parse_isoformat_date (reads exactly the YYYY-MM-DD / YYYYMMDD form).
    let mut p = 0usize;
    let year = parse_digits(b, &mut p, 4)?;
    let uses_sep = at(b, p) == b'-';
    if uses_sep {
        p += 1;
    }
    if at(b, p) == b'W' {
        return None;
    }
    let mut month = parse_digits(b, &mut p, 2)?;
    if uses_sep {
        if at(b, p) != b'-' {
            return None;
        }
        p += 1;
    }
    let mut day = parse_digits(b, &mut p, 2)?;
    // An 8-character date that was really YYYY-DDD (ordinal) would have hit
    // the '-' branch; for YYYYMMDD `p == 8 == sep` here.
    let _ = p;
    let mut year = year;
    let (mut hour, mut minute, mut second, mut us, mut tz) = (0i64, 0i64, 0i64, 0i64, None);
    if b.len() > sep {
        let rest = b.get(sep + 1..).unwrap_or(&[]);
        let t = parse_isoformat_time(rest).ok()?;
        hour = t.hms.h;
        minute = t.hms.m;
        second = t.hms.s;
        us = t.hms.us;
        tz = t.tz;
    }
    if hour == 24 && month <= 12 {
        let dim = days_in_month(year, month);
        if day <= dim {
            if minute == 0 && second == 0 && us == 0 {
                hour = 0;
                day += 1;
                if day > dim {
                    day = 1;
                    month += 1;
                    if month > 12 {
                        month = 1;
                        year += 1;
                    }
                }
            } else {
                return None;
            }
        }
    }
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || !(0..=999_999).contains(&us)
    {
        return None;
    }
    let Some((off_s, off_us)) = tz else { return Some(IsoDateTime::Naive) };
    let days = days_from_civil(year, month, day);
    let local_secs = i128::from(days) * 86_400 + i128::from(hour * 3600 + minute * 60 + second);
    let total = (local_secs - i128::from(off_s)) * 1_000_000 + i128::from(us) - i128::from(off_us);
    Some(IsoDateTime::Aware(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Option<f64> {
        fromisoformat(s).and_then(IsoDateTime::timestamp)
    }

    #[test]
    fn common_forms() {
        assert_eq!(ts("2026-10-31T06:00:00.000+0000"), Some(1_793_426_400.0));
        assert_eq!(ts("2026-10-31T12:00:00+00:00"), Some(1_793_448_000.0));
        assert_eq!(ts("1970-01-01T00:01:30+00:00"), Some(90.0));
        assert_eq!(fromisoformat("2026-10-31T12:00:00"), Some(IsoDateTime::Naive));
        assert_eq!(fromisoformat("2026-10-31"), Some(IsoDateTime::Naive));
        assert_eq!(ts("2026-10-31 12:00:00Z"), Some(1_793_448_000.0));
        assert_eq!(ts("2026-10-31T12:00:00-01:30"), Some(1_793_448_000.0 + 5400.0));
        assert_eq!(ts("2026-10-31T24:00:00+00:00"), Some(1_793_491_200.0));
        assert_eq!(fromisoformat("2026-02-30T00:00:00Z"), None);
        assert_eq!(fromisoformat("2026-10-31T"), None);
        assert_eq!(fromisoformat("2026-W44-1T00:00Z"), None);
    }
}
