//! Randomized anytime/adaptive sampling quality monitor (`BernoulliAuditMonitor`).
//!
//! Audits an independent `p_audit` fraction of events (for example Line 1 auto-cleared cases
//! or high-volume flow records) against exact ground truth or deeper Line 2 review, yielding:
//!
//! 1. The Horvitz-Thompson unbiased error-rate estimate `audited_error_sum / (p_audit * T)`.
//! 2. An adaptive Azuma-Hoeffding `(1 - delta)` upper confidence bound on true missed-error rate.
//! 3. A ~10x tighter exact zero-failure supermartingale upper bound `ln(1 / delta) / (p_audit * T)`
//!    whenever zero audited errors have been observed.
//!
//! ## Hard rules
//!
//! - **Secondary QA bound only (`Authority::None`).** Sampling never replaces deterministic
//!   rule checks, never weakens fail-closed admission, and never grants containment authority.
//! - **Fail closed when empty.** Before any step is recorded (`T == 0`), the upper confidence
//!   bound is `1.0` and `zero_failure_martingale_ucb` is `None`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Schema version for serialized [`BernoulliAuditMonitor`] snapshots.
pub const AUDIT_MONITOR_SCHEMA: &str = "spudguard.ai.bernoulli_audit.v1";

/// Default per-step audit sampling probability (`5%`).
pub const DEFAULT_P_AUDIT: f64 = 0.05;

/// Default failure probability `delta` (`1%`, i.e. 99% confidence).
pub const DEFAULT_DELTA: f64 = 0.01;

/// Errors returned by [`BernoulliAuditMonitor`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditSampleError {
    /// `p_audit` must be finite and in `(0.0, 1.0]`.
    #[error("invalid_p_audit")]
    InvalidPAudit,
    /// `delta` must be finite and in `(0.0, 1.0)`.
    #[error("invalid_delta")]
    InvalidDelta,
    /// Audited error score must be finite and in `[0.0, 1.0]`.
    #[error("invalid_error_value")]
    InvalidErrorValue,
    /// Failed to read OS randomness for an entropy-seeded monitor.
    #[error("os_entropy_unavailable")]
    EntropyUnavailable,
    /// Persisted snapshot failed schema or invariant validation.
    #[error("invalid_snapshot: {0}")]
    InvalidSnapshot(&'static str),
}

impl AuditSampleError {
    /// Stable, log-safe rejection code.
    pub const fn code(&self) -> &'static str {
        match self {
            AuditSampleError::InvalidPAudit => "invalid_p_audit",
            AuditSampleError::InvalidDelta => "invalid_delta",
            AuditSampleError::InvalidErrorValue => "invalid_error_value",
            AuditSampleError::EntropyUnavailable => "os_entropy_unavailable",
            AuditSampleError::InvalidSnapshot(_) => "invalid_snapshot",
        }
    }
}

/// Summary statistics and statistical upper confidence bounds produced by [`BernoulliAuditMonitor`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditSummary {
    /// Total observed steps `T`.
    pub total_steps: u64,
    /// Steps selected for exact audit.
    pub audited_steps: u64,
    /// Per-step Bernoulli sampling probability `p_audit`.
    pub p_audit: f64,
    /// Tail failure probability `delta` (confidence level is `1 - delta`).
    pub delta: f64,
    /// Sum of observed error values over audited steps.
    pub audited_error_sum: f64,
    /// Horvitz-Thompson unbiased error-rate estimator (`0.0` when `T == 0`).
    pub ht_error_rate_est: f64,
    /// Adaptive Azuma-Hoeffding `(1 - delta)` upper confidence bound in `[0.0, 1.0]`.
    pub azuma_hoeffding_ucb: f64,
    /// Exact zero-failure supermartingale `(1 - delta)` UCB when `T > 0` and `audited_error_sum == 0.0`.
    pub zero_failure_martingale_ucb: Option<f64>,
    /// Always `"none"`: statistical audit bounds carry no execution authority.
    pub authority: &'static str,
}

impl AuditSummary {
    /// Statistical audit summaries never authorize containment or rule suppression.
    pub const fn grants_authority(&self) -> bool {
        false
    }
}

/// Serializable state snapshot for [`BernoulliAuditMonitor`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditMonitorSnapshot {
    /// Must equal [`AUDIT_MONITOR_SCHEMA`].
    pub schema: String,
    /// Sampling probability in `(0.0, 1.0]`.
    pub p_audit: f64,
    /// Confidence tail probability in `(0.0, 1.0)`.
    pub delta: f64,
    /// Internal splitmix64 PRNG state.
    pub rng_state: u64,
    /// Total steps recorded.
    pub total_steps: u64,
    /// Steps audited.
    pub audited_steps: u64,
    /// Cumulative audited error sum.
    pub audited_error_sum: f64,
}

/// Randomized exact-audit online quality monitor (`I_t^aud ~ Bern(p_audit)`).
#[derive(Debug, Clone)]
pub struct BernoulliAuditMonitor {
    p_audit: f64,
    delta: f64,
    rng_state: u64,
    total_steps: u64,
    audited_steps: u64,
    audited_error_sum: f64,
}

impl BernoulliAuditMonitor {
    /// Construct a deterministic monitor with an explicit seed (useful for reproducible audits/tests).
    pub fn new(p_audit: f64, delta: f64, seed: u64) -> Result<Self, AuditSampleError> {
        validate_params(p_audit, delta)?;
        Ok(Self {
            p_audit,
            delta,
            rng_state: seed,
            total_steps: 0,
            audited_steps: 0,
            audited_error_sum: 0.0,
        })
    }

    /// Construct a monitor seeded from OS CSPRNG entropy (`getrandom`).
    pub fn from_os_entropy(p_audit: f64, delta: f64) -> Result<Self, AuditSampleError> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf).map_err(|_| AuditSampleError::EntropyUnavailable)?;
        Self::new(p_audit, delta, u64::from_le_bytes(buf))
    }

    /// Draw the next independent Bernoulli(`p_audit`) audit decision.
    pub fn next_should_audit(&mut self) -> bool {
        if self.p_audit >= 1.0 {
            return true;
        }
        self.next_unit_f64() < self.p_audit
    }

    /// Record one step. When `audited` is `false`, `error` must still be finite in `[0.0, 1.0]`
    /// (typically `0.0`) and is not added to `audited_error_sum`.
    pub fn record_step(&mut self, audited: bool, error: f64) -> Result<(), AuditSampleError> {
        if !error.is_finite() || !(0.0..=1.0).contains(&error) {
            return Err(AuditSampleError::InvalidErrorValue);
        }
        self.total_steps = self.total_steps.saturating_add(1);
        if audited {
            self.audited_steps = self.audited_steps.saturating_add(1);
            self.audited_error_sum += error;
        }
        Ok(())
    }

    /// Compute current unbiased error-rate estimate and statistical upper confidence bounds.
    pub fn summary(&self) -> AuditSummary {
        let t = self.total_steps;
        if t == 0 {
            return AuditSummary {
                total_steps: 0,
                audited_steps: 0,
                p_audit: self.p_audit,
                delta: self.delta,
                audited_error_sum: 0.0,
                ht_error_rate_est: 0.0,
                azuma_hoeffding_ucb: 1.0,
                zero_failure_martingale_ucb: None,
                authority: "none",
            };
        }
        let tf = t as f64;
        let ln_inv_delta = (1.0 / self.delta).ln();
        let ht_est = self.audited_error_sum / (self.p_audit * tf);
        let hoeffding_rad = (ln_inv_delta / (2.0 * tf)).sqrt() / self.p_audit;
        let azuma_ucb = (ht_est + hoeffding_rad).clamp(0.0, 1.0);
        let zero_ucb = if self.audited_error_sum == 0.0 {
            Some((ln_inv_delta / (self.p_audit * tf)).clamp(0.0, 1.0))
        } else {
            None
        };
        AuditSummary {
            total_steps: t,
            audited_steps: self.audited_steps,
            p_audit: self.p_audit,
            delta: self.delta,
            audited_error_sum: self.audited_error_sum,
            ht_error_rate_est: ht_est,
            azuma_hoeffding_ucb: azuma_ucb,
            zero_failure_martingale_ucb: zero_ucb,
            authority: "none",
        }
    }

    /// Export a serializable snapshot of monitor counters and PRNG state.
    pub fn snapshot(&self) -> AuditMonitorSnapshot {
        AuditMonitorSnapshot {
            schema: AUDIT_MONITOR_SCHEMA.to_owned(),
            p_audit: self.p_audit,
            delta: self.delta,
            rng_state: self.rng_state,
            total_steps: self.total_steps,
            audited_steps: self.audited_steps,
            audited_error_sum: self.audited_error_sum,
        }
    }

    /// Restore a monitor from a validated snapshot.
    pub fn from_snapshot(snap: AuditMonitorSnapshot) -> Result<Self, AuditSampleError> {
        if snap.schema != AUDIT_MONITOR_SCHEMA {
            return Err(AuditSampleError::InvalidSnapshot("schema"));
        }
        validate_params(snap.p_audit, snap.delta)?;
        if snap.audited_steps > snap.total_steps {
            return Err(AuditSampleError::InvalidSnapshot("audited_exceeds_total"));
        }
        if !snap.audited_error_sum.is_finite()
            || snap.audited_error_sum < 0.0
            || snap.audited_error_sum > (snap.audited_steps as f64)
        {
            return Err(AuditSampleError::InvalidSnapshot("audited_error_sum"));
        }
        Ok(Self {
            p_audit: snap.p_audit,
            delta: snap.delta,
            rng_state: snap.rng_state,
            total_steps: snap.total_steps,
            audited_steps: snap.audited_steps,
            audited_error_sum: snap.audited_error_sum,
        })
    }

    fn next_unit_f64(&mut self) -> f64 {
        // SplitMix64 step -> top 53 bits mapped uniformly into [0.0, 1.0).
        self.rng_state = self.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        ((z >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

fn validate_params(p_audit: f64, delta: f64) -> Result<(), AuditSampleError> {
    if !p_audit.is_finite() || p_audit <= 0.0 || p_audit > 1.0 {
        return Err(AuditSampleError::InvalidPAudit);
    }
    if !delta.is_finite() || delta <= 0.0 || delta >= 1.0 {
        return Err(AuditSampleError::InvalidDelta);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_monitor_fails_closed_at_ucb_one() {
        let mon = BernoulliAuditMonitor::new(DEFAULT_P_AUDIT, DEFAULT_DELTA, 42).unwrap();
        let s = mon.summary();
        assert_eq!(s.total_steps, 0);
        assert_eq!(s.audited_steps, 0);
        assert_eq!(s.azuma_hoeffding_ucb, 1.0);
        assert_eq!(s.zero_failure_martingale_ucb, None);
        assert!(!s.grants_authority());
        assert_eq!(s.authority, "none");
    }

    #[test]
    fn zero_failure_supermartingale_ucb_is_under_one_percent_at_10k_steps() {
        let mut mon = BernoulliAuditMonitor::new(0.05, 0.01, 20_261_226).unwrap();
        for _ in 0..10_000 {
            let audit = mon.next_should_audit();
            mon.record_step(audit, 0.0).unwrap();
        }
        let s = mon.summary();
        assert_eq!(s.total_steps, 10_000);
        assert!((400..=600).contains(&s.audited_steps), "expected ~500 audits, got {}", s.audited_steps);
        assert_eq!(s.ht_error_rate_est, 0.0);
        let zero_ucb = s.zero_failure_martingale_ucb.expect("zero-failure UCB present");
        let expected_zero = (100.0_f64).ln() / 500.0;
        assert!((zero_ucb - expected_zero).abs() < 1e-12);
        assert!(zero_ucb < 0.01, "expected <1% UCB at 99% confidence, got {zero_ucb}");
        assert!(zero_ucb * 10.0 < s.azuma_hoeffding_ucb, "supermartingale UCB should be >10x tighter");
    }

    #[test]
    fn nonzero_error_clears_zero_failure_bound_and_bounds_true_rate() {
        let mut mon = BernoulliAuditMonitor::new(0.10, 0.01, 99).unwrap();
        let true_rate = 0.04;
        for i in 0..5_000u64 {
            let audit = mon.next_should_audit();
            let err = if i % 25 == 0 { 1.0 } else { 0.0 };
            mon.record_step(audit, if audit { err } else { 0.0 }).unwrap();
        }
        let s = mon.summary();
        assert!(s.audited_error_sum > 0.0);
        assert_eq!(s.zero_failure_martingale_ucb, None);
        assert!(s.azuma_hoeffding_ucb >= true_rate);
        assert!(s.azuma_hoeffding_ucb <= 1.0);
    }

    #[test]
    fn rejects_invalid_inputs_and_snapshots() {
        assert_eq!(BernoulliAuditMonitor::new(0.0, 0.01, 1).unwrap_err(), AuditSampleError::InvalidPAudit);
        assert_eq!(BernoulliAuditMonitor::new(1.1, 0.01, 1).unwrap_err(), AuditSampleError::InvalidPAudit);
        assert_eq!(BernoulliAuditMonitor::new(f64::NAN, 0.01, 1).unwrap_err(), AuditSampleError::InvalidPAudit);
        assert_eq!(BernoulliAuditMonitor::new(0.05, 0.0, 1).unwrap_err(), AuditSampleError::InvalidDelta);
        assert_eq!(BernoulliAuditMonitor::new(0.05, 1.0, 1).unwrap_err(), AuditSampleError::InvalidDelta);

        let mut mon = BernoulliAuditMonitor::from_os_entropy(0.1, 0.05).unwrap();
        assert_eq!(mon.record_step(true, -0.1).unwrap_err(), AuditSampleError::InvalidErrorValue);
        assert_eq!(mon.record_step(true, 1.2).unwrap_err(), AuditSampleError::InvalidErrorValue);
        assert_eq!(mon.record_step(true, f64::INFINITY).unwrap_err(), AuditSampleError::InvalidErrorValue);
        mon.record_step(true, 0.25).unwrap();

        let snap = mon.snapshot();
        let restored = BernoulliAuditMonitor::from_snapshot(snap.clone()).unwrap();
        assert_eq!(restored.summary(), mon.summary());

        let mut bad = snap;
        bad.audited_steps = 5;
        assert!(BernoulliAuditMonitor::from_snapshot(bad).is_err());
    }
}
