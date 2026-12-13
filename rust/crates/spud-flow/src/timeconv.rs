//! Exporter timestamp conversion with checked integer arithmetic only (no floating point).
//!
//! Detector windows never use these values; they are metadata. Implausible values fall back to the
//! export time and are flagged.

use crate::template::TimeEnc;

const NS_PER_S: u128 = 1_000_000_000;
/// Seconds between 1900-01-01 and 1970-01-01.
const NTP_UNIX_OFFSET: i128 = 2_208_988_800;

/// Header facts needed for conversion.
#[derive(Clone, Copy, Debug)]
pub struct TimeCtx {
    /// Export time from the header, Unix seconds.
    pub export_secs: u32,
    /// v9 header uptime in milliseconds.
    pub uptime_ms: Option<u32>,
    /// Longest plausible flow age / clock skew, in seconds.
    pub max_age_secs: u64,
}

impl TimeCtx {
    /// Export time as Unix nanoseconds.
    pub fn export_ns(&self) -> u64 {
        u64::from(self.export_secs).saturating_mul(1_000_000_000)
    }
}

/// NTP 64-bit value to Unix nanoseconds, choosing the NTP era nearest the export time.
/// `None` for a pre-1970 or implausible result.
pub fn ntp_to_unix_ns(raw: u64, micro_precision: bool, ctx: &TimeCtx) -> Option<u64> {
    let secs = (raw >> 32) as u32;
    let mut frac = (raw & 0xffff_ffff) as u32;
    if micro_precision {
        // RFC 7011 §6.1.10: the low 11 bits of a microsecond-precision fraction are meaningless.
        frac &= !0x7ff;
    }
    let frac_ns = (u128::from(frac) * NS_PER_S) >> 32;
    let export = i128::from(ctx.export_secs);
    let mut best: Option<i128> = None;
    for era in 0..=2i128 {
        let unix_secs = i128::from(secs) + era * (1i128 << 32) - NTP_UNIX_OFFSET;
        let better = match best {
            None => true,
            Some(b) => (unix_secs - export).abs() < (b - export).abs(),
        };
        if better {
            best = Some(unix_secs);
        }
    }
    let unix_secs = best?;
    if unix_secs < 0 {
        return None;
    }
    if (unix_secs - export).unsigned_abs() > u128::from(ctx.max_age_secs) {
        return None;
    }
    let total = (unix_secs as u128).checked_mul(NS_PER_S)?.checked_add(frac_ns)?;
    u64::try_from(total).ok()
}

/// Convert one timestamp field to Unix nanoseconds. `None` means implausible/unconvertible.
pub fn convert(enc: TimeEnc, value: u64, ctx: &TimeCtx) -> Option<u64> {
    let max_ns = u128::from(ctx.max_age_secs).checked_mul(NS_PER_S)?;
    match enc {
        TimeEnc::V9Switched => {
            let uptime = ctx.uptime_ms?;
            let switched = u32::try_from(value).ok()?;
            // Modular elapsed time handles uptime wrap; implausible ages are rejected.
            let elapsed_ms = u64::from(uptime.wrapping_sub(switched));
            let elapsed_ns = u128::from(elapsed_ms) * 1_000_000;
            if elapsed_ns > max_ns {
                return None;
            }
            ctx.export_ns().checked_sub(u64::try_from(elapsed_ns).ok()?)
        }
        TimeEnc::Secs => {
            let diff = i128::from(value) - i128::from(ctx.export_secs);
            if diff.unsigned_abs() > u128::from(ctx.max_age_secs) {
                return None;
            }
            value.checked_mul(1_000_000_000)
        }
        TimeEnc::Millis => {
            let secs = value / 1000;
            let diff = i128::from(secs) - i128::from(ctx.export_secs);
            if diff.unsigned_abs() > u128::from(ctx.max_age_secs) {
                return None;
            }
            value.checked_mul(1_000_000)
        }
        TimeEnc::NtpMicros => ntp_to_unix_ns(value, true, ctx),
        TimeEnc::NtpNanos => ntp_to_unix_ns(value, false, ctx),
        TimeEnc::DeltaMicros => {
            let delta_ns = u128::from(value) * 1000;
            if delta_ns > max_ns {
                return None;
            }
            ctx.export_ns().checked_sub(u64::try_from(delta_ns).ok()?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> TimeCtx {
        TimeCtx { export_secs: 1_793_580_000, uptime_ms: Some(10_000), max_age_secs: 86_400 }
    }

    #[test]
    fn v9_uptime_relative() {
        let c = ctx();
        assert_eq!(convert(TimeEnc::V9Switched, 4_000, &c), Some(c.export_ns() - 6_000_000_000));
    }

    #[test]
    fn v9_uptime_wrap_uses_modular_elapsed() {
        let c = TimeCtx { uptime_ms: Some(5), ..ctx() };
        // switched just before the 32-bit wrap: elapsed is 10 ms, not ~49 days
        let r = convert(TimeEnc::V9Switched, u64::from(u32::MAX) - 4, &c).unwrap();
        assert_eq!(r, c.export_ns() - 10_000_000);
    }

    #[test]
    fn v9_implausible_age_rejected() {
        let c = TimeCtx { uptime_ms: Some(2_000_000_000), ..ctx() };
        assert_eq!(convert(TimeEnc::V9Switched, 1, &c), None);
        let c = TimeCtx { uptime_ms: None, ..ctx() };
        assert_eq!(convert(TimeEnc::V9Switched, 1, &c), None);
    }

    #[test]
    fn unix_seconds_and_millis() {
        let c = ctx();
        let s = u64::from(c.export_secs) - 30;
        assert_eq!(convert(TimeEnc::Secs, s, &c), Some(s * 1_000_000_000));
        assert_eq!(convert(TimeEnc::Millis, s * 1000 + 7, &c), Some((s * 1000 + 7) * 1_000_000));
        assert_eq!(convert(TimeEnc::Secs, 5, &c), None, "pre-plausible");
        assert_eq!(convert(TimeEnc::Millis, u64::MAX, &c), None);
    }

    #[test]
    fn ntp_epoch_and_fraction_boundaries() {
        let c = ctx();
        let unix = u64::from(c.export_secs) - 10;
        let ntp_secs = (unix as i128 + NTP_UNIX_OFFSET) as u64;
        // half a second exactly
        let raw = (ntp_secs << 32) | 0x8000_0000;
        assert_eq!(convert(TimeEnc::NtpNanos, raw, &c), Some(unix * 1_000_000_000 + 500_000_000));
        // microsecond precision masks the low 11 bits
        let noisy = (ntp_secs << 32) | 0x7ff;
        assert_eq!(convert(TimeEnc::NtpMicros, noisy, &c), Some(unix * 1_000_000_000));
        // maximum fraction floors below one second
        let max = (ntp_secs << 32) | 0xffff_ffff;
        assert_eq!(convert(TimeEnc::NtpNanos, max, &c), Some(unix * 1_000_000_000 + 999_999_999));
    }

    #[test]
    fn ntp_era_rollover_picks_nearest_era() {
        // An export time after the 2036 rollover: NTP seconds are small numbers in era 1.
        let c = TimeCtx { export_secs: 2_100_000_000, uptime_ms: None, max_age_secs: 86_400 };
        let unix = 2_099_999_990u64;
        let ntp_secs = ((unix as i128 + NTP_UNIX_OFFSET) as u64) & 0xffff_ffff;
        let raw = ntp_secs << 32;
        assert_eq!(convert(TimeEnc::NtpNanos, raw, &c), Some(unix * 1_000_000_000));
    }

    #[test]
    fn ntp_pre_unix_and_far_values_rejected() {
        let c = ctx();
        assert_eq!(convert(TimeEnc::NtpNanos, 0, &c), None);
        assert_eq!(convert(TimeEnc::NtpNanos, u64::MAX, &c), None);
    }

    #[test]
    fn delta_micros_subtract_from_export() {
        let c = ctx();
        assert_eq!(convert(TimeEnc::DeltaMicros, 1_500_000, &c), Some(c.export_ns() - 1_500_000_000));
        assert_eq!(convert(TimeEnc::DeltaMicros, u64::from(u32::MAX), &TimeCtx { max_age_secs: 10, ..c }), None);
    }
}
