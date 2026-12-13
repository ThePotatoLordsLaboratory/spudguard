//! Injected clocks and the trusted-time check (Q&R §5.5 step 4, §6.3 "Clocks").
//!
//! Leases keep wall, monotonic and boot-ID deadlines and expire when **any**
//! of them says so. The monotonic clock is `CLOCK_BOOTTIME` (system-wide since
//! boot, counts suspend), which expires no later than `CLOCK_MONOTONIC`.
//! Admission needs trusted time; release never does.

use crate::privfile;
use spud_proto::Rejected;
use spud_proto::strict::{self, Limits};
use std::path::{Path, PathBuf};

/// A clock (milliseconds).
pub trait Clock {
    /// Wall-clock Unix time in ms.
    fn wall_ms(&self) -> i64;
    /// Monotonic (boot-time) clock in ms.
    fn monotonic_ms(&self) -> i64;
}

/// The real clocks.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn wall_ms(&self) -> i64 {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            // A clock before 1970 cannot be trusted for anything; expire everything.
            Err(_) => i64::MAX,
        }
    }

    fn monotonic_ms(&self) -> i64 {
        match nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME) {
            Ok(ts) => ts.tv_sec().saturating_mul(1000).saturating_add(ts.tv_nsec() / 1_000_000),
            // Unreadable monotonic clock: report "far future" so leases expire (fail open).
            Err(_) => i64::MAX,
        }
    }
}

/// Read the kernel boot ID (36 chars).
pub fn read_boot_id(path: &Path) -> Result<String, Rejected> {
    let raw = privfile::read_world_readable_bounded(path, 64).map_err(|_| Rejected::new("boot_id_unavailable"))?;
    let text = std::str::from_utf8(&raw).map_err(|_| Rejected::new("boot_id_unavailable"))?.trim();
    if text.len() != 36 || !text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(Rejected::new("boot_id_unavailable"));
    }
    Ok(text.to_owned())
}

/// Read the node name.
pub fn read_hostname(path: &Path) -> Result<String, Rejected> {
    let raw = privfile::read_world_readable_bounded(path, 128).map_err(|_| Rejected::new("hostname_unavailable"))?;
    let text = std::str::from_utf8(&raw).map_err(|_| Rejected::new("hostname_unavailable"))?.trim();
    spud_proto::types::text::token(text, 63).map_err(|_| Rejected::new("hostname_unavailable"))?;
    Ok(text.to_owned())
}

/// Whether wall time is trustworthy for admission.
pub trait TimeTrust {
    /// `Ok` when trusted at `now_ms`; otherwise a stable code.
    fn check(&self, now_ms: i64) -> Result<(), Rejected>;
}

/// Maximum marker age (Q&R §5.5: synced within the last 24 h).
pub const MAX_SYNC_AGE_MS: i64 = 24 * 3600 * 1000;
/// Maximum reported error (Q&R §5.5: below 1 s).
pub const MAX_ERROR_US: i64 = 1_000_000;

/// Marker written by the time-sync check unit:
/// `{"schema":"spudguard.timesync.v1","source":"lan"|"wan","synced_at_ms":<int>,"max_error_us":<int>}`.
///
/// `sg-guardian --lan-time` is the explicit pinned-source mode; `--time-sync` observes chrony or timesyncd health. Source units are
/// supplied but installation/custody remains unqualified. A missing/untrusted
/// marker refuses activation and never blocks release.
#[derive(Clone, Debug)]
pub struct TimesyncMarker {
    path: PathBuf,
    allow_wan: bool,
}

impl TimesyncMarker {
    /// Marker at `path`. `allow_wan` accepts any synchronized source (the production default).
    pub fn new(path: impl Into<PathBuf>, allow_wan: bool) -> Self {
        TimesyncMarker { path: path.into(), allow_wan }
    }

    /// Evaluate a marker body (separated for tests).
    pub fn evaluate(&self, raw: &[u8], now_ms: i64) -> Result<(), Rejected> {
        let limits = Limits { max_bytes: 4096, max_depth: 2, max_string_bytes: 64, ..Limits::MANIFEST };
        let v = strict::parse(raw, &limits).map_err(|_| Rejected::new("time_untrusted"))?;
        let obj = v.as_object().ok_or(Rejected::new("time_untrusted"))?;
        let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        if keys != ["max_error_us", "schema", "source", "synced_at_ms"] {
            return Err(Rejected::new("time_untrusted"));
        }
        if obj.get("schema").and_then(|s| s.as_str()) != Some("spudguard.timesync.v1") {
            return Err(Rejected::new("time_untrusted"));
        }
        match obj.get("source").and_then(|s| s.as_str()) {
            Some("lan") => {}
            Some("wan") if self.allow_wan => {}
            _ => return Err(Rejected::new("time_untrusted")),
        }
        let synced = obj.get("synced_at_ms").and_then(|n| n.as_i64()).ok_or(Rejected::new("time_untrusted"))?;
        let err = obj.get("max_error_us").and_then(|n| n.as_i64()).ok_or(Rejected::new("time_untrusted"))?;
        let age = now_ms.checked_sub(synced).ok_or(Rejected::new("time_untrusted"))?;
        if !(-5_000..=MAX_SYNC_AGE_MS).contains(&age) || !(0..MAX_ERROR_US).contains(&err) {
            return Err(Rejected::new("time_untrusted"));
        }
        Ok(())
    }
}

impl TimeTrust for TimesyncMarker {
    fn check(&self, now_ms: i64) -> Result<(), Rejected> {
        let (raw, _) = privfile::read_trusted_config(&self.path, 4096).map_err(|_| Rejected::new("time_untrusted"))?;
        self.evaluate(&raw, now_ms)
    }
}

/// Fresh kernel clocks with executor-local synchronized-time custody at every effect boundary.
pub struct LocalAuthorityClock {
    pub time_trust: TimesyncMarker,
}
impl spud_response::deadline::AuthorityClock for LocalAuthorityClock {
    fn read_trusted(&self) -> Result<spud_response::deadline::TimePoint, Rejected> {
        let c = SystemClock;
        let wall_ms = c.wall_ms();
        self.time_trust.check(wall_ms)?;
        let boot_ms = c.monotonic_ms();
        if wall_ms == i64::MAX || boot_ms == i64::MAX || boot_ms < 0 {
            return Err(Rejected::new("effect_clock_invalid"));
        }
        Ok(spud_response::deadline::TimePoint {
            wall_ms,
            boot_ms,
            boot_id: read_boot_id(Path::new(crate::paths::BOOT_ID))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timesync_marker_rules() {
        spud_response::denylist::enable_test_site();
        let m = TimesyncMarker::new("/nonexistent", false);
        let body = |src: &str, at: i64, err: i64| {
            format!(r#"{{"max_error_us":{err},"schema":"spudguard.timesync.v1","source":"{src}","synced_at_ms":{at}}}"#)
        };
        let now = 1_800_000_000_000i64;
        m.evaluate(body("lan", now - 1000, 500).as_bytes(), now).unwrap();
        assert!(m.evaluate(body("wan", now - 1000, 500).as_bytes(), now).is_err());
        TimesyncMarker::new("/x", true).evaluate(body("wan", now - 1000, 500).as_bytes(), now).unwrap();
        assert!(m.evaluate(body("lan", now - MAX_SYNC_AGE_MS - 1, 500).as_bytes(), now).is_err());
        assert!(m.evaluate(body("lan", now + 10_000, 500).as_bytes(), now).is_err());
        assert!(m.evaluate(body("lan", now, 1_000_000).as_bytes(), now).is_err());
        assert!(m.evaluate(b"{}", now).is_err());
        assert!(m.evaluate(b"not json", now).is_err());
        assert_eq!(m.check(now).unwrap_err().code(), "time_untrusted");
    }

    #[test]
    fn system_clock_is_sane() {
        spud_response::denylist::enable_test_site();
        let c = SystemClock;
        assert!(c.wall_ms() > 1_700_000_000_000);
        let a = c.monotonic_ms();
        let b = c.monotonic_ms();
        assert!(b >= a && a > 0);
    }
}
