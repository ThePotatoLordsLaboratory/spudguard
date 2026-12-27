//! Two-sided Page-Hinkley / CUSUM regime-shift detector over momentum-smoothed residuals.
//!
//! Designed for central baseline-drift tracking (per-device flow/DNS behavior, alert-rate
//! regime shifts, and alert-fatigue prioritization) without touching endpoint sensors.
//!
//! ## Hard rules
//!
//! - **Central & bounded.** Channels are capped by [`ShiftConfig::max_channels`] (default
//!   [`DEFAULT_MAX_CHANNELS`]). Attempting to track more channels fails closed with
//!   [`ShiftError::ChannelCapExceeded`].
//! - **Advice only (`Authority::None`).** Every [`ShiftReading`] is context for triage and
//!   prioritization; [`ShiftReading::grants_authority`] is always `false`. Never use a
//!   regime-shift reading to silently drop high-severity detections or authorize containment.
//! - **Strict inputs.** Non-finite values (`NaN`, `±Inf`), out-of-range rewards, and invalid
//!   channel identifiers are rejected rather than clamped silently.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Schema version for serialized regime-shift detector snapshots.
pub const SHIFT_DETECTOR_SCHEMA: &str = "spudguard.flow.regime_shift.v1";

/// Default maximum number of independent channels tracked by one detector instance.
pub const DEFAULT_MAX_CHANNELS: usize = 512;

/// Maximum length in bytes of a channel identifier.
pub const MAX_CHANNEL_ID_BYTES: usize = 128;

/// Errors returned when configuring, updating, or restoring a [`RegimeShiftDetector`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ShiftError {
    /// Configuration parameter is non-finite or outside its valid mathematical domain.
    #[error("invalid_shift_config: {0}")]
    InvalidConfig(&'static str),
    /// Channel identifier is empty, overlong, or contains unsafe characters.
    #[error("invalid_channel_id")]
    InvalidChannelId,
    /// Observation value is non-finite or outside `[-1.0, 1.0]`.
    #[error("invalid_observation")]
    InvalidObservation,
    /// Prior probability override is non-finite or outside `[0.0, 1.0]`.
    #[error("invalid_prior")]
    InvalidPrior,
    /// Maximum tracked channel count reached; new channels refused fail-closed.
    #[error("channel_cap_exceeded")]
    ChannelCapExceeded,
    /// Serialized snapshot schema or internal state failed validation.
    #[error("invalid_snapshot: {0}")]
    InvalidSnapshot(&'static str),
}

impl ShiftError {
    /// Stable, log-safe rejection code.
    pub const fn code(&self) -> &'static str {
        match self {
            ShiftError::InvalidConfig(_) => "invalid_shift_config",
            ShiftError::InvalidChannelId => "invalid_channel_id",
            ShiftError::InvalidObservation => "invalid_observation",
            ShiftError::InvalidPrior => "invalid_prior",
            ShiftError::ChannelCapExceeded => "channel_cap_exceeded",
            ShiftError::InvalidSnapshot(_) => "invalid_snapshot",
        }
    }
}

/// Direction of a detected regime shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftDirection {
    /// No shift crossed threshold on this step.
    None,
    /// Sustained positive residual shift above baseline.
    Upward,
    /// Sustained negative residual shift below baseline.
    Downward,
}

/// Tunable parameters for [`RegimeShiftDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftConfig {
    /// Momentum retention factor `eta` in `[0.0, 1.0)` (dampens single-step noise).
    pub eta: f64,
    /// Page-Hinkley drift allowance `delta_ph` in `(0.0, 1.0]`.
    pub delta_ph: f64,
    /// Page-Hinkley firing threshold `theta_shift > 0.0`.
    pub theta_shift: f64,
    /// Minimum steps inside the current regime before Page-Hinkley accumulates.
    pub warmup_steps: u64,
    /// Initial conjugate baseline probability `prior_p` in `[0.0, 1.0]`.
    pub prior_p: f64,
    /// Conjugate pseudo-count weight `prior_strength > 0.0`.
    pub prior_strength: f64,
    /// Fast exponential moving average factor in `(0.0, 1.0]`.
    pub lp_fast_alpha: f64,
    /// Slow exponential moving average factor in `(0.0, 1.0]` (`< lp_fast_alpha`).
    pub lp_slow_alpha: f64,
    /// Hard upper bound on distinct tracked channels (`>= 1`).
    pub max_channels: usize,
}

impl Default for ShiftConfig {
    fn default() -> Self {
        Self {
            eta: 0.70,
            delta_ph: 0.18,
            theta_shift: 6.0,
            warmup_steps: 15,
            prior_p: 0.50,
            prior_strength: 4.0,
            lp_fast_alpha: 0.20,
            lp_slow_alpha: 0.04,
            max_channels: DEFAULT_MAX_CHANNELS,
        }
    }
}

impl ShiftConfig {
    /// Validate all configuration parameters strictly.
    pub fn validate(&self) -> Result<(), ShiftError> {
        if !self.eta.is_finite() || !(0.0..1.0).contains(&self.eta) {
            return Err(ShiftError::InvalidConfig("eta"));
        }
        if !self.delta_ph.is_finite() || self.delta_ph <= 0.0 || self.delta_ph > 1.0 {
            return Err(ShiftError::InvalidConfig("delta_ph"));
        }
        if !self.theta_shift.is_finite() || self.theta_shift <= 0.0 {
            return Err(ShiftError::InvalidConfig("theta_shift"));
        }
        if !self.prior_p.is_finite() || !(0.0..=1.0).contains(&self.prior_p) {
            return Err(ShiftError::InvalidConfig("prior_p"));
        }
        if !self.prior_strength.is_finite() || self.prior_strength <= 0.0 {
            return Err(ShiftError::InvalidConfig("prior_strength"));
        }
        if !self.lp_fast_alpha.is_finite() || self.lp_fast_alpha <= 0.0 || self.lp_fast_alpha > 1.0 {
            return Err(ShiftError::InvalidConfig("lp_fast_alpha"));
        }
        if !self.lp_slow_alpha.is_finite()
            || self.lp_slow_alpha <= 0.0
            || self.lp_slow_alpha >= self.lp_fast_alpha
        {
            return Err(ShiftError::InvalidConfig("lp_slow_alpha"));
        }
        if self.max_channels == 0 {
            return Err(ShiftError::InvalidConfig("max_channels"));
        }
        Ok(())
    }
}

/// Persisted per-channel state inside [`RegimeShiftDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelShiftState {
    /// Channel identifier (e.g. device ID, subnet label, or rule class).
    pub channel: String,
    /// Total observations ingested for this channel.
    pub total_steps: u64,
    /// Observations ingested since the last regime anchor.
    pub regime_steps: u64,
    /// Sum of `[0, 1]`-clamped observations since the last regime anchor.
    pub regime_sum: f64,
    /// Conjugate baseline anchor for the current regime.
    pub base_prior: f64,
    /// Momentum-smoothed prediction residual.
    pub momentum: f64,
    /// Positive-side Page-Hinkley / CUSUM statistic.
    pub ph_pos: f64,
    /// Negative-side Page-Hinkley / CUSUM statistic.
    pub ph_neg: f64,
    /// Fast EMA of `[0, 1]`-clamped observations.
    pub ema_fast: f64,
    /// Slow EMA of `[0, 1]`-clamped observations.
    pub ema_slow: f64,
    /// Cumulative number of regime shifts detected on this channel.
    pub shift_count: u64,
}

impl ChannelShiftState {
    fn new(channel: String, prior_p: f64) -> Self {
        Self {
            channel,
            total_steps: 0,
            regime_steps: 0,
            regime_sum: 0.0,
            base_prior: prior_p,
            momentum: 0.0,
            ph_pos: 0.0,
            ph_neg: 0.0,
            ema_fast: prior_p,
            ema_slow: prior_p,
            shift_count: 0,
        }
    }

    fn validate(&self, expected_key: &str) -> Result<(), ShiftError> {
        validate_channel_id(&self.channel)?;
        if self.channel != expected_key {
            return Err(ShiftError::InvalidSnapshot("channel_key_mismatch"));
        }
        if !self.regime_sum.is_finite() || self.regime_sum < 0.0 {
            return Err(ShiftError::InvalidSnapshot("regime_sum"));
        }
        if !self.base_prior.is_finite() || !(0.0..=1.0).contains(&self.base_prior) {
            return Err(ShiftError::InvalidSnapshot("base_prior"));
        }
        if !self.momentum.is_finite() {
            return Err(ShiftError::InvalidSnapshot("momentum"));
        }
        if !self.ph_pos.is_finite() || self.ph_pos < 0.0 {
            return Err(ShiftError::InvalidSnapshot("ph_pos"));
        }
        if !self.ph_neg.is_finite() || self.ph_neg < 0.0 {
            return Err(ShiftError::InvalidSnapshot("ph_neg"));
        }
        if !self.ema_fast.is_finite() || !(0.0..=1.0).contains(&self.ema_fast) {
            return Err(ShiftError::InvalidSnapshot("ema_fast"));
        }
        if !self.ema_slow.is_finite() || !(0.0..=1.0).contains(&self.ema_slow) {
            return Err(ShiftError::InvalidSnapshot("ema_slow"));
        }
        Ok(())
    }
}

/// Advisory cues produced alongside each [`ShiftReading`]. Never grants action authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryShiftHints {
    /// True when a regime shift fired and baseline assumptions should be re-checked.
    pub rebaseline_suggested: bool,
    /// True when heightened triage review is suggested after a shift.
    pub elevate_review_priority: bool,
    /// True when a downward shift indicates potential degradation or blinding.
    pub tighten_dry_run_checks: bool,
}

/// Per-observation output from [`RegimeShiftDetector::update`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShiftReading {
    /// Channel identifier.
    pub channel: String,
    /// Total observation count for this channel (after this update).
    pub step: u64,
    /// Steps in the active regime after this update (`0` right after re-anchoring).
    pub regime_step: u64,
    /// Observed value supplied by the caller.
    pub observation: f64,
    /// Conjugate expected rate `p_hat` prior to ingesting this observation.
    pub expected_rate: f64,
    /// Raw residual `observation - expected_rate`.
    pub residual: f64,
    /// Momentum-smoothed residual `m_t`.
    pub momentum: f64,
    /// Positive-side Page-Hinkley accumulator before any re-anchor reset.
    pub ph_pos: f64,
    /// Negative-side Page-Hinkley accumulator before any re-anchor reset.
    pub ph_neg: f64,
    /// Normalized shift score `max(ph_pos, ph_neg) / theta_shift`.
    pub shift_score: f64,
    /// Stationary Bernoulli uncertainty `4 * p_hat * (1 - p_hat)` in `[0, 1]`.
    pub stationary_uncertainty: f64,
    /// Short-vs-long trend slope `ema_fast - ema_slow`.
    pub trend_slope: f64,
    /// True if either Page-Hinkley side exceeded `theta_shift`.
    pub regime_shift: bool,
    /// Direction of shift (`none`, `upward`, or `downward`).
    pub shift_direction: ShiftDirection,
    /// Non-binding operator/triage hints.
    pub advisory_hints: AdvisoryShiftHints,
    /// Always `"none"`: statistical drift context never grants action authority.
    pub authority: &'static str,
}

impl ShiftReading {
    /// Regime-shift readings carry no action authority.
    pub const fn grants_authority(&self) -> bool {
        false
    }
}

/// Serializable snapshot of a [`RegimeShiftDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShiftDetectorSnapshot {
    /// Must equal [`SHIFT_DETECTOR_SCHEMA`].
    pub schema: String,
    /// Detector configuration.
    pub config: ShiftConfig,
    /// Tracked channels keyed by channel identifier.
    pub channels: BTreeMap<String, ChannelShiftState>,
}

/// Bounded two-sided Page-Hinkley / CUSUM regime-shift detector over momentum-smoothed residuals.
#[derive(Debug, Clone)]
pub struct RegimeShiftDetector {
    config: ShiftConfig,
    channels: BTreeMap<String, ChannelShiftState>,
}

impl RegimeShiftDetector {
    /// Construct a new detector after strictly validating `config`.
    pub fn new(config: ShiftConfig) -> Result<Self, ShiftError> {
        config.validate()?;
        Ok(Self { config, channels: BTreeMap::new() })
    }

    /// Construct a detector with [`ShiftConfig::default`].
    pub fn with_defaults() -> Self {
        Self { config: ShiftConfig::default(), channels: BTreeMap::new() }
    }

    /// Current validated configuration.
    pub fn config(&self) -> &ShiftConfig {
        &self.config
    }

    /// Number of tracked channels.
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Read-only view of one tracked channel's state, if present.
    pub fn channel_state(&self, channel: &str) -> Option<&ChannelShiftState> {
        self.channels.get(channel)
    }

    /// Current conjugate expected rate `p_hat` in `[0, 1]` for `channel` (or `prior_p` if unseen).
    pub fn expected_rate(&self, channel: &str) -> f64 {
        match self.channels.get(channel) {
            Some(st) => expected_rate_for(st, &self.config),
            None => self.config.prior_p,
        }
    }

    /// Stationary Bernoulli uncertainty `4 * p_hat * (1 - p_hat)` in `[0, 1]`.
    pub fn stationary_uncertainty(&self, channel: &str) -> f64 {
        let p = self.expected_rate(channel);
        (4.0 * p * (1.0 - p)).clamp(0.0, 1.0)
    }

    /// Trend slope `ema_fast - ema_slow` for `channel` (`0.0` if unseen).
    pub fn trend_slope(&self, channel: &str) -> f64 {
        self.channels.get(channel).map_or(0.0, |st| st.ema_fast - st.ema_slow)
    }

    /// Manually re-anchor a channel's regime baseline (preserving `total_steps`, `shift_count`, and EMAs).
    pub fn reset_channel(&mut self, channel: &str, new_prior_p: Option<f64>) -> Result<(), ShiftError> {
        validate_channel_id(channel)?;
        let prior = match new_prior_p {
            Some(p) if p.is_finite() && (0.0..=1.0).contains(&p) => p,
            Some(_) => return Err(ShiftError::InvalidPrior),
            None => self.config.prior_p,
        };
        let st = self.get_or_insert_channel(channel)?;
        st.regime_steps = 0;
        st.regime_sum = 0.0;
        st.base_prior = prior;
        st.momentum = 0.0;
        st.ph_pos = 0.0;
        st.ph_neg = 0.0;
        Ok(())
    }

    /// Ingest one verified observation in `[-1.0, 1.0]` for `channel` and evaluate regime shift.
    pub fn update(&mut self, channel: &str, observation: f64) -> Result<ShiftReading, ShiftError> {
        validate_channel_id(channel)?;
        if !observation.is_finite() || !(-1.0..=1.0).contains(&observation) {
            return Err(ShiftError::InvalidObservation);
        }
        let obs_unit = observation.clamp(0.0, 1.0);
        let cfg = self.config.clone();
        let st = self.get_or_insert_channel(channel)?;

        let p_hat = expected_rate_for(st, &cfg);
        let residual = observation - p_hat;
        let momentum = cfg.eta * st.momentum + (1.0 - cfg.eta) * residual;

        st.total_steps = st.total_steps.saturating_add(1);
        st.regime_steps = st.regime_steps.saturating_add(1);
        st.regime_sum += obs_unit;
        st.momentum = momentum;

        st.ema_fast = ((1.0 - cfg.lp_fast_alpha) * st.ema_fast + cfg.lp_fast_alpha * obs_unit).clamp(0.0, 1.0);
        st.ema_slow = ((1.0 - cfg.lp_slow_alpha) * st.ema_slow + cfg.lp_slow_alpha * obs_unit).clamp(0.0, 1.0);

        let mut regime_shift = false;
        let mut direction = ShiftDirection::None;
        let mut ph_pos = st.ph_pos;
        let mut ph_neg = st.ph_neg;

        if st.regime_steps > cfg.warmup_steps {
            ph_pos = (ph_pos + momentum - cfg.delta_ph).max(0.0);
            ph_neg = (ph_neg - momentum - cfg.delta_ph).max(0.0);
            st.ph_pos = ph_pos;
            st.ph_neg = ph_neg;

            if ph_pos > cfg.theta_shift || ph_neg > cfg.theta_shift {
                regime_shift = true;
                direction = if ph_pos >= ph_neg {
                    ShiftDirection::Upward
                } else {
                    ShiftDirection::Downward
                };
                st.shift_count = st.shift_count.saturating_add(1);
                st.base_prior = (p_hat + momentum).clamp(0.0, 1.0);
                st.regime_steps = 0;
                st.regime_sum = 0.0;
                st.momentum = 0.0;
                st.ph_pos = 0.0;
                st.ph_neg = 0.0;
            }
        }

        let shift_score = ph_pos.max(ph_neg) / cfg.theta_shift;
        let stationary_uncertainty = (4.0 * p_hat * (1.0 - p_hat)).clamp(0.0, 1.0);
        let trend_slope = st.ema_fast - st.ema_slow;

        Ok(ShiftReading {
            channel: st.channel.clone(),
            step: st.total_steps,
            regime_step: st.regime_steps,
            observation,
            expected_rate: p_hat,
            residual,
            momentum,
            ph_pos,
            ph_neg,
            shift_score,
            stationary_uncertainty,
            trend_slope,
            regime_shift,
            shift_direction: direction,
            advisory_hints: AdvisoryShiftHints {
                rebaseline_suggested: regime_shift,
                elevate_review_priority: regime_shift,
                tighten_dry_run_checks: regime_shift && direction == ShiftDirection::Downward,
            },
            authority: "none",
        })
    }

    /// Export a serializable snapshot of the detector state.
    pub fn snapshot(&self) -> ShiftDetectorSnapshot {
        ShiftDetectorSnapshot {
            schema: SHIFT_DETECTOR_SCHEMA.to_owned(),
            config: self.config.clone(),
            channels: self.channels.clone(),
        }
    }

    /// Restore a detector from a validated snapshot, failing closed on any bad field.
    pub fn from_snapshot(snap: ShiftDetectorSnapshot) -> Result<Self, ShiftError> {
        if snap.schema != SHIFT_DETECTOR_SCHEMA {
            return Err(ShiftError::InvalidSnapshot("schema"));
        }
        snap.config.validate()?;
        if snap.channels.len() > snap.config.max_channels {
            return Err(ShiftError::InvalidSnapshot("channel_cap_exceeded"));
        }
        for (key, st) in &snap.channels {
            st.validate(key)?;
        }
        Ok(Self { config: snap.config, channels: snap.channels })
    }

    fn get_or_insert_channel(&mut self, channel: &str) -> Result<&mut ChannelShiftState, ShiftError> {
        if !self.channels.contains_key(channel) {
            if self.channels.len() >= self.config.max_channels {
                return Err(ShiftError::ChannelCapExceeded);
            }
            let st = ChannelShiftState::new(channel.to_owned(), self.config.prior_p);
            self.channels.insert(channel.to_owned(), st);
        }
        self.channels.get_mut(channel).ok_or(ShiftError::ChannelCapExceeded)
    }
}

fn expected_rate_for(st: &ChannelShiftState, cfg: &ShiftConfig) -> f64 {
    let k = cfg.prior_strength;
    let denom = k + (st.regime_steps as f64);
    ((k * st.base_prior + st.regime_sum) / denom).clamp(0.0, 1.0)
}

fn validate_channel_id(id: &str) -> Result<(), ShiftError> {
    if id.is_empty() || id.len() > MAX_CHANNEL_ID_BYTES {
        return Err(ShiftError::InvalidChannelId);
    }
    if !id.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return Err(ShiftError::InvalidChannelId);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stationary_noise_produces_zero_false_alarms() {
        let mut det = RegimeShiftDetector::with_defaults();
        // Stationary alternating pattern around 0.50 (high-variance Bernoulli noise).
        let pattern = [1.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0];
        for i in 0..320usize {
            let obs = pattern[i % pattern.len()];
            let r = det.update("subnet-dmz", obs).unwrap();
            assert!(!r.regime_shift, "unexpected false shift at step {i}: {r:?}");
            assert_eq!(r.shift_direction, ShiftDirection::None);
            assert!(!r.grants_authority());
            assert_eq!(r.authority, "none");
        }
        assert_eq!(det.channel_state("subnet-dmz").unwrap().shift_count, 0);
    }

    #[test]
    fn detects_downward_and_upward_regime_shifts_and_reanchors() {
        let mut det = RegimeShiftDetector::with_defaults();
        // Establish high baseline (~0.95) for 40 steps.
        for _ in 0..40 {
            let r = det.update("device-01", 0.95).unwrap();
            assert!(!r.regime_shift);
        }
        // Drop abruptly to 0.05 -> must fire Downward promptly.
        let mut fired_down = false;
        for _ in 0..40 {
            let r = det.update("device-01", 0.05).unwrap();
            if r.regime_shift {
                assert_eq!(r.shift_direction, ShiftDirection::Downward);
                assert!(r.advisory_hints.tighten_dry_run_checks);
                assert_eq!(r.regime_step, 0, "re-anchors regime counter on shift");
                fired_down = true;
                break;
            }
        }
        assert!(fired_down, "downward shift must be detected");

        // Stabilize at low regime (0.05) for 35 steps.
        for _ in 0..35 {
            let _ = det.update("device-01", 0.05).unwrap();
        }
        // Surge back up to 0.95 -> must fire Upward promptly.
        let mut fired_up = false;
        for _ in 0..40 {
            let r = det.update("device-01", 0.95).unwrap();
            if r.regime_shift {
                assert_eq!(r.shift_direction, ShiftDirection::Upward);
                assert!(!r.advisory_hints.tighten_dry_run_checks);
                assert!(r.advisory_hints.elevate_review_priority);
                fired_up = true;
                break;
            }
        }
        assert!(fired_up, "upward shift must be detected");
        assert!(det.channel_state("device-01").unwrap().shift_count >= 2);
    }

    #[test]
    fn respects_warmup_and_channel_cap_and_rejects_bad_inputs() {
        let cfg = ShiftConfig {
            warmup_steps: 10,
            theta_shift: 0.5,
            delta_ph: 0.05,
            max_channels: 2,
            ..ShiftConfig::default()
        };
        let mut det = RegimeShiftDetector::new(cfg).unwrap();
        // Even extreme observations cannot fire during warmup_steps.
        for _ in 0..10 {
            let r = det.update("ch-a", 1.0).unwrap();
            assert!(!r.regime_shift);
        }
        det.update("ch-b", 0.5).unwrap();
        assert_eq!(det.update("ch-c", 0.5).unwrap_err(), ShiftError::ChannelCapExceeded);

        assert_eq!(det.update("", 0.5).unwrap_err(), ShiftError::InvalidChannelId);
        assert_eq!(det.update("bad id", 0.5).unwrap_err(), ShiftError::InvalidChannelId);
        assert_eq!(det.update("ch-a", f64::NAN).unwrap_err(), ShiftError::InvalidObservation);
        assert_eq!(det.update("ch-a", 1.5).unwrap_err(), ShiftError::InvalidObservation);
        assert_eq!(det.reset_channel("ch-a", Some(1.2)).unwrap_err(), ShiftError::InvalidPrior);
    }

    #[test]
    fn snapshot_round_trip_and_tamper_rejection() {
        let mut det = RegimeShiftDetector::with_defaults();
        for _ in 0..20 {
            det.update("dns-rate", 0.8).unwrap();
        }
        let snap = det.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let parsed: ShiftDetectorSnapshot = serde_json::from_str(&json).unwrap();
        let restored = RegimeShiftDetector::from_snapshot(parsed).unwrap();
        assert_eq!(restored.channel_count(), 1);
        assert!((restored.expected_rate("dns-rate") - det.expected_rate("dns-rate")).abs() < 1e-12);

        let mut bad = det.snapshot();
        bad.schema = "wrong.schema".into();
        assert!(RegimeShiftDetector::from_snapshot(bad).is_err());

        let mut bad_state = det.snapshot();
        bad_state.channels.get_mut("dns-rate").unwrap().ph_pos = -1.0;
        assert!(RegimeShiftDetector::from_snapshot(bad_state).is_err());
    }
}
