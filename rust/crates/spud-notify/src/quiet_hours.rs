//! Quiet hours: a daily window, in UTC minutes, in which a routine notification waits for the
//! brief instead of waking somebody.
//!
//! Rules:
//! - **A critical alert is never held.** A configuration that asks for it is refused
//!   ([`CANNOT_SILENCE_CRITICAL`]), and [`evaluate_quiet_hours`] delivers it whatever the
//!   configuration says.
//! - Neither is an urgent alert about SpudGuard itself (a blinded sensor, a degraded manager):
//!   silence then would look like calm.
//! - In doubt, deliver: without a configuration, or with one that does not validate, nothing is
//!   held.
//! - Pure: no clock, file or network. Holding the message until `release_at_utc_secs` is the
//!   caller's work, and nothing here drops one.

use crate::error::{NotifyError, Result};
use serde::{Deserialize, Serialize};
use spud_proto::types::Severity;

/// Minutes in a day; a window boundary is below this.
pub const MINUTES_PER_DAY: u16 = 1_440;
/// The refusal of a configuration that would hold critical alerts.
pub const CANNOT_SILENCE_CRITICAL: &str = "quiet_hours_cannot_silence_critical";

const DAY_SECS: i64 = 86_400;

fn yes() -> bool {
    true
}

/// `[quiet_hours]` of the notify configuration. The window runs from `start_utc_minute` up to but
/// not including `end_utc_minute`; a start after the end runs over midnight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuietHoursConfig {
    /// Off keeps the window in the file and holds nothing.
    pub enabled: bool,
    /// First quiet minute of the UTC day, `0..1440`.
    pub start_utc_minute: u16,
    /// First minute after the window, `0..1440`.
    pub end_utc_minute: u16,
    /// Deliver high alerts inside the window too.
    #[serde(default = "yes")]
    pub wake_on_high: bool,
    /// Always true: see [`CANNOT_SILENCE_CRITICAL`].
    #[serde(default = "yes")]
    pub wake_on_critical: bool,
}

impl QuietHoursConfig {
    /// Check every field, whether or not the window is enabled.
    pub fn validate(&self) -> Result<()> {
        if !self.wake_on_critical {
            return Err(NotifyError::Config(CANNOT_SILENCE_CRITICAL));
        }
        if self.start_utc_minute >= MINUTES_PER_DAY || self.end_utc_minute >= MINUTES_PER_DAY {
            return Err(NotifyError::Config("quiet_hours_minute_range"));
        }
        if self.enabled && self.start_utc_minute == self.end_utc_minute {
            return Err(NotifyError::Config("quiet_hours_empty_window"));
        }
        Ok(())
    }

    /// Whether the window covers this minute of the UTC day.
    fn covers(&self, minute: i64) -> bool {
        let (start, end) = (i64::from(self.start_utc_minute), i64::from(self.end_utc_minute));
        if start < end { (start..end).contains(&minute) } else { minute >= start || minute < end }
    }
}

/// What to do with one notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietDecision {
    /// Send it.
    DeliverNow,
    /// Keep it until the window ends.
    HoldForBrief {
        /// The second the window ends: the first at which [`evaluate_quiet_hours`] delivers.
        release_at_utc_secs: i64,
    },
}

/// Decide about one notification at `now_utc_secs` (unix seconds). `is_urgent_system_alert` is an
/// alert about SpudGuard itself that must not wait.
pub fn evaluate_quiet_hours(
    cfg: Option<&QuietHoursConfig>,
    now_utc_secs: i64,
    severity: Severity,
    is_urgent_system_alert: bool,
) -> QuietDecision {
    if severity == Severity::Critical || is_urgent_system_alert {
        return QuietDecision::DeliverNow;
    }
    let Some(cfg) = cfg.filter(|c| c.enabled && c.validate().is_ok()) else {
        return QuietDecision::DeliverNow;
    };
    let second = now_utc_secs.rem_euclid(DAY_SECS);
    if (severity == Severity::High && cfg.wake_on_high) || !cfg.covers(second / 60) {
        return QuietDecision::DeliverNow;
    }
    // Later today, or tomorrow when the window runs over midnight and that is still ahead.
    let wait = (i64::from(cfg.end_utc_minute) * 60 - second).rem_euclid(DAY_SECS);
    // A clock at the end of time has no release to name: then deliver.
    match now_utc_secs.checked_add(wait) {
        Some(release_at_utc_secs) => QuietDecision::HoldForBrief { release_at_utc_secs },
        None => QuietDecision::DeliverNow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NotifyConfig;
    use QuietDecision::DeliverNow;
    use proptest::prelude::*;

    /// 2027-01-15 00:00:00 UTC.
    const MIDNIGHT: i64 = 1_799_971_200;

    fn window(start: u16, end: u16) -> QuietHoursConfig {
        QuietHoursConfig {
            enabled: true,
            start_utc_minute: start,
            end_utc_minute: end,
            wake_on_high: true,
            wake_on_critical: true,
        }
    }

    fn at(hour: i64, minute: i64, second: i64) -> i64 {
        MIDNIGHT + hour * 3_600 + minute * 60 + second
    }

    fn medium(cfg: &QuietHoursConfig, now: i64) -> QuietDecision {
        evaluate_quiet_hours(Some(cfg), now, Severity::Medium, false)
    }

    fn held(until: i64) -> QuietDecision {
        QuietDecision::HoldForBrief { release_at_utc_secs: until }
    }

    #[test]
    fn a_window_inside_one_day() {
        assert_eq!(MIDNIGHT % DAY_SECS, 0);
        let cfg = window(60, 360);
        assert_eq!(medium(&cfg, at(0, 59, 59)), DeliverNow);
        assert_eq!(medium(&cfg, at(1, 0, 0)), held(at(6, 0, 0)));
        assert_eq!(medium(&cfg, at(5, 59, 59)), held(at(6, 0, 0)));
        assert_eq!(medium(&cfg, at(6, 0, 0)), DeliverNow);
        assert_eq!(medium(&cfg, at(23, 0, 0)), DeliverNow);
    }

    #[test]
    fn a_window_over_midnight() {
        let cfg = window(22 * 60, 7 * 60);
        assert_eq!(medium(&cfg, at(21, 59, 59)), DeliverNow);
        assert_eq!(medium(&cfg, at(22, 0, 0)), held(at(24 + 7, 0, 0)));
        assert_eq!(medium(&cfg, at(23, 59, 59)), held(at(24 + 7, 0, 0)));
        assert_eq!(medium(&cfg, at(0, 0, 0)), held(at(7, 0, 0)));
        assert_eq!(medium(&cfg, at(6, 59, 59)), held(at(7, 0, 0)));
        assert_eq!(medium(&cfg, at(7, 0, 0)), DeliverNow);
        // One that ends exactly at midnight.
        let cfg = window(22 * 60, 0);
        assert_eq!(medium(&cfg, at(23, 59, 59)), held(at(24, 0, 0)));
        assert_eq!(medium(&cfg, at(24, 0, 0)), DeliverNow);
    }

    #[test]
    fn utc_window_ignores_local_clock_changes_and_handles_unrepresentable_release() {
        let cfg = QuietHoursConfig { wake_on_high: false, ..window(22 * 60, 9 * 60) };
        // 2027-03-14 and 2027-11-07. The UTC release never moves with local daylight saving.
        for midnight in [1_804_982_400, 1_825_545_600, 0] {
            let release = midnight + 9 * 3600;
            for now in [midnight - 1, midnight, midnight + 7 * 3600, midnight + 8 * 3600, release - 1] {
                let decide = |level, urgent| evaluate_quiet_hours(Some(&cfg), now, level, urgent);
                assert_eq!(decide(Severity::High, false), held(release));
                assert_eq!(decide(Severity::High, true), DeliverNow);
                assert_eq!(decide(Severity::Critical, false), DeliverNow);
            }
            assert_eq!(medium(&cfg, release), DeliverNow);
        }
        assert_eq!(medium(&cfg, -2 * 3600 - 1), DeliverNow);
        assert_eq!(medium(&window(60, 90), -DAY_SECS + 3600), held(-DAY_SECS + 5400));
        assert_eq!(medium(&cfg, i64::MIN), held(i64::MIN + 1_808));
        // i64::MAX falls at 15:30:07 UTC, inside this window.
        let last = window(15 * 60, 16 * 60);
        assert_eq!(medium(&last, i64::MAX), DeliverNow);
        assert_eq!(medium(&last, i64::MAX - 1_807), DeliverNow);
    }

    #[test]
    fn what_wakes_somebody() {
        let mut cfg = window(60, 360);
        let now = at(2, 0, 0);
        let decide = |cfg: &QuietHoursConfig, severity, urgent| evaluate_quiet_hours(Some(cfg), now, severity, urgent);
        for severity in [Severity::Low, Severity::Medium] {
            assert_eq!(decide(&cfg, severity, false), held(at(6, 0, 0)));
            assert_eq!(decide(&cfg, severity, true), DeliverNow);
        }
        assert_eq!(decide(&cfg, Severity::High, false), DeliverNow);
        cfg.wake_on_high = false;
        assert_eq!(decide(&cfg, Severity::High, false), held(at(6, 0, 0)));
        assert_eq!(decide(&cfg, Severity::High, true), DeliverNow);
        assert_eq!(decide(&cfg, Severity::Critical, false), DeliverNow);
        // Even a configuration that skipped validation cannot silence a critical alert.
        cfg.wake_on_critical = false;
        assert_eq!(decide(&cfg, Severity::Critical, false), DeliverNow);
    }

    #[test]
    fn in_doubt_it_delivers() {
        let now = at(2, 0, 0);
        assert_eq!(evaluate_quiet_hours(None, now, Severity::Low, false), DeliverNow);
        let off = QuietHoursConfig { enabled: false, ..window(60, 360) };
        assert_eq!(medium(&off, now), DeliverNow);
        for broken in [
            window(120, 120),
            window(60, MINUTES_PER_DAY),
            QuietHoursConfig { wake_on_critical: false, ..window(60, 360) },
        ] {
            assert!(broken.validate().is_err());
            assert_eq!(medium(&broken, now), DeliverNow);
        }
    }

    #[test]
    fn quiet_hours_cannot_silence_critical() {
        for enabled in [true, false] {
            let cfg = QuietHoursConfig { enabled, wake_on_critical: false, ..window(60, 360) };
            assert_eq!(cfg.validate().unwrap_err().code(), "quiet_hours_cannot_silence_critical");
        }
        let doc = b"topic_file = \"/t\"\n[quiet_hours]\nenabled = true\nstart_utc_minute = 60\nend_utc_minute = 360\nwake_on_critical = false\n";
        assert_eq!(NotifyConfig::from_toml(doc).unwrap_err().code(), "quiet_hours_cannot_silence_critical");
        let doc = br#"{"topic_file":"/t","quiet_hours":{"enabled":false,"start_utc_minute":60,"end_utc_minute":360,"wake_on_critical":false}}"#;
        assert_eq!(NotifyConfig::from_json(doc).unwrap_err().code(), "quiet_hours_cannot_silence_critical");
    }

    #[test]
    fn validation() {
        assert!(window(0, 1_439).validate().is_ok());
        for (start, end) in [(MINUTES_PER_DAY, 0), (0, MINUTES_PER_DAY), (u16::MAX, u16::MAX)] {
            assert_eq!(window(start, end).validate().unwrap_err().code(), "quiet_hours_minute_range");
        }
        assert_eq!(window(60, 60).validate().unwrap_err().code(), "quiet_hours_empty_window");
        assert!(QuietHoursConfig { enabled: false, ..window(60, 60) }.validate().is_ok());
    }

    #[test]
    fn the_configuration_stays_backward_compatible_and_strict() {
        assert_eq!(NotifyConfig::from_toml(b"topic_file = \"/t\"\n").unwrap().quiet_hours, None);
        assert_eq!(NotifyConfig::from_json(br#"{"topic_file":"/t"}"#).unwrap().quiet_hours, None);
        assert_eq!(NotifyConfig::with_topic_file("/t").quiet_hours, None);
        let table =
            "topic_file = \"/t\"\n[quiet_hours]\nenabled = true\nstart_utc_minute = 1320\nend_utc_minute = 420\n";
        let cfg = NotifyConfig::from_toml(table.as_bytes()).unwrap().quiet_hours;
        assert_eq!(cfg, Some(window(1_320, 420)), "both wake settings default to true");
        for extra in ["snooze = 1\n", "wake_on_high = \"yes\"\n"] {
            let doc = format!("{table}{extra}");
            assert_eq!(NotifyConfig::from_toml(doc.as_bytes()).unwrap_err().code(), "notify_config_format");
        }
        let doc = table.replace("1320", "420");
        assert_eq!(NotifyConfig::from_toml(doc.as_bytes()).unwrap_err().code(), "quiet_hours_empty_window");
    }

    proptest! {
        /// A held message is released within a day, at a second outside the window, and every second
        /// before that is inside it.
        #[test]
        fn a_release_is_the_first_second_outside(
            now in any::<i64>(), start in 0u16..MINUTES_PER_DAY, end in 0u16..MINUTES_PER_DAY, part in 0.0f64..1.0,
        ) {
            let cfg = window(start, end);
            if let QuietDecision::HoldForBrief { release_at_utc_secs: until } = medium(&cfg, now) {
                prop_assert!(until > now && until - now <= DAY_SECS);
                prop_assert_eq!(until.rem_euclid(DAY_SECS), i64::from(end) * 60);
                prop_assert_eq!(medium(&cfg, until), DeliverNow);
                let between = now + ((until - now - 1) as f64 * part) as i64;
                prop_assert_eq!(medium(&cfg, between), held(until));
            }
        }

        #[test]
        fn critical_and_urgent_always_deliver(
            now in any::<i64>(), start in any::<u16>(), end in any::<u16>(), bits in 0u8..8,
        ) {
            let cfg = QuietHoursConfig {
                enabled: bits & 1 != 0,
                start_utc_minute: start,
                end_utc_minute: end,
                wake_on_high: bits & 2 != 0,
                wake_on_critical: bits & 4 != 0,
            };
            prop_assert_eq!(evaluate_quiet_hours(Some(&cfg), now, Severity::Critical, false), DeliverNow);
            prop_assert_eq!(evaluate_quiet_hours(Some(&cfg), now, Severity::Low, true), DeliverNow);
        }
    }
}
