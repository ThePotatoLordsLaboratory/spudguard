//! Three guards around line 1, the small screening model (`docs/MODEL-LINES.md`, sections 2 and
//! 4), and the one gate that asks all three ([`evaluate_line1_gate`]).
//!
//! 1. **The pre-filter** ([`pre_screen_for_line1`]): fixed rules that say, before any model is
//!    asked, whether line 1 may see the case at all. Severe cases, never-excused signals and
//!    cases with evidence missing go straight to line 2.
//! 2. **The shadow cross-check** ([`StructuredFeatures`]): a second, fixed opinion on a case line
//!    1 would clear. It is made only of numbers and closed lists, so nothing an attacker writes
//!    (a name, a path, a command, an address) can reach it or steer it.
//! 3. **The calibration-drift guard** ([`CalibrationGuard`]): compares what line 1 would have
//!    cleared with what the case turned out to be, and withdraws trust in its clears when they
//!    are wrong. Trust comes back only after a new qualification.
//!
//! **Nothing here grants authority.** The guards can only take a clear away from line 1; none
//! closes a case, proposes an action or runs anything ([`EXECUTION_AUTHORITY`]). Nothing here
//! calls a model, reads a clock or touches a store. The drift guard lives in memory: a manager
//! saves [`CalibrationGuard::snapshot`] after every change, and starts with
//! [`CalibrationGuard::restore`]. A snapshot that is missing or cannot be read gives a guard that
//! is already tripped.

use crate::error::{AiError, AiResult, ensure};
use crate::util::{exact_keys, is_lower_hex, obj, str_array};
use spud_proto::Value;
use spud_proto::types::Severity;

pub use crate::playbook_action::EXECUTION_AUTHORITY;

// ---------------------------------------------------------------------------------------------
// The pre-filter.
// ---------------------------------------------------------------------------------------------

/// What the fixed rules never excuse, whatever any model says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NeverExcuseSignal {
    /// `canary_or_secret_decoy`: a canary, a decoy or a watched secret was touched.
    CanaryOrSecretDecoy,
    /// `root_shell`
    RootShell,
    /// `trust_or_account_tamper`: keys, login modules, trust settings or accounts changed.
    TrustOrAccountTamper,
    /// `defense_tool_tamper`: a defense tool was stopped or its settings changed.
    DefenseToolTamper,
    /// `cross_source_chain`: steps that follow one another, seen by different sources.
    CrossSourceChain,
    /// `agentic_burst`: many different steps at machine speed.
    AgenticBurst,
    /// `lateral_sweep`: one inside device trying many others.
    LateralSweep,
    /// `ransomware_or_backup_tamper`: snapshots, backups or storage deleted or lapsing.
    RansomwareOrBackupTamper,
    /// `service_or_cron_persistence`: a service, scheduled task or listener added.
    ServiceOrCronPersistence,
    /// `c2_or_exfiltration`: contact with a listed address, or data that may be leaving.
    C2OrExfiltration,
    /// `other_never_excused`: anything else the manager's own playbooks never excuse.
    OtherNeverExcused,
}

impl NeverExcuseSignal {
    /// Every signal.
    pub const ALL: [NeverExcuseSignal; 11] = [
        NeverExcuseSignal::CanaryOrSecretDecoy,
        NeverExcuseSignal::RootShell,
        NeverExcuseSignal::TrustOrAccountTamper,
        NeverExcuseSignal::DefenseToolTamper,
        NeverExcuseSignal::CrossSourceChain,
        NeverExcuseSignal::AgenticBurst,
        NeverExcuseSignal::LateralSweep,
        NeverExcuseSignal::RansomwareOrBackupTamper,
        NeverExcuseSignal::ServiceOrCronPersistence,
        NeverExcuseSignal::C2OrExfiltration,
        NeverExcuseSignal::OtherNeverExcused,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            NeverExcuseSignal::CanaryOrSecretDecoy => "canary_or_secret_decoy",
            NeverExcuseSignal::RootShell => "root_shell",
            NeverExcuseSignal::TrustOrAccountTamper => "trust_or_account_tamper",
            NeverExcuseSignal::DefenseToolTamper => "defense_tool_tamper",
            NeverExcuseSignal::CrossSourceChain => "cross_source_chain",
            NeverExcuseSignal::AgenticBurst => "agentic_burst",
            NeverExcuseSignal::LateralSweep => "lateral_sweep",
            NeverExcuseSignal::RansomwareOrBackupTamper => "ransomware_or_backup_tamper",
            NeverExcuseSignal::ServiceOrCronPersistence => "service_or_cron_persistence",
            NeverExcuseSignal::C2OrExfiltration => "c2_or_exfiltration",
            NeverExcuseSignal::OtherNeverExcused => "other_never_excused",
        }
    }

    /// The signal a detector's exact rule, family or signal code stands for: every code that
    /// leads to a scenario playbook (the response rules' catalogue), but for those of password
    /// guessing without success, which line 1 may screen. `None` for any other code, which says
    /// nothing either way: severity, evidence and score still count.
    pub fn from_trigger_code(code: &str) -> Option<Self> {
        Some(match code {
            "100743" | "80721" | "sg-seq-priv-fail-success-file-change-v1" => NeverExcuseSignal::RootShell,
            "100766" | "sg-service-persistence-v1" | "sg-net-listener-new-v1" => {
                NeverExcuseSignal::ServiceOrCronPersistence
            }
            "sg-trust-change-v1" | "sg-account-change-v1" | "80718" | "80720" => {
                NeverExcuseSignal::TrustOrAccountTamper
            }
            "sg-internal-canary-v1"
            | "sg-secret-decoy-read-v1"
            | "sg-secret-path-touch-v1"
            | "sg-secret-path-unresolved-v1"
            | "sg-uid-change-v1" => NeverExcuseSignal::CanaryOrSecretDecoy,
            "sg-agentic-credential-chain-v1" => NeverExcuseSignal::AgenticBurst,
            "internal_peer_fanout"
            | "management_port_sweep"
            | "internal_sweep_on_management_ports"
            | "cross_subnet_lateral"
            | "admin_sweep"
            | "horizontal_scan"
            | "vertical_scan"
            | "new_admin_path"
            | "100701"
            | "100702"
            | "100705"
            | "100708"
            | "sg-net-scan-burst-v1"
            | "sg-net-watch-port-v1"
            | "sg-management-auth-v1"
            | "sg-agentic-recon-burst-v1"
            | "sg-agentic-control-plane-probe-v1" => NeverExcuseSignal::LateralSweep,
            "threat_intel_contact"
            | "100709"
            | "gateway_malware_list"
            | "gateway_reputation"
            | "suspicious_outbound_port"
            | "untrusted_outbound_port"
            | "100710"
            | "100711"
            | "dns_nxdomain_dga"
            | "large_upload"
            | "100706"
            | "upload_ratio_exfil"
            | "bytes_out_spike"
            | "dns_tunnel_entropy"
            | "dns_volume_spike"
            | "dns_doh_bypass"
            | "dns-client-outlier" => NeverExcuseSignal::C2OrExfiltration,
            "sg-defender-failure-v1"
            | "sg-source-loss-v1"
            | "sg-unreadable-line-v1"
            | "sg-blackbox-loss-v1"
            | "sg-blackbox-local-clear-v1"
            | "80702"
            | "80704"
            | "80705"
            | "506"
            | "gw-ips-mode-change" => NeverExcuseSignal::DefenseToolTamper,
            "nas-delete"
            | "nas-snapshot-task-gone"
            | "nas-snapshot-stale"
            | "nas-free-space-jump"
            | "nas-admin-change" => NeverExcuseSignal::RansomwareOrBackupTamper,
            // A login that worked after guessing; an exploit attempt; an unknown device; a known
            // hole or a new exposure.
            "40112"
            | "40101"
            | "80722"
            | "gateway_exploit"
            | "gateway_response"
            | "100742"
            | "100763"
            | "31106"
            | "31168"
            | "31169"
            | "new_device"
            | "new_device_sensitive"
            | "untrusted_admin_attempt"
            | "100703"
            | "100704"
            | "100707"
            | "100721"
            | "100722"
            | "gw-forward-change"
            | "gw-upnp-change"
            | "gw-wan-ipv6-change"
            | "gw-remote-management-change" => NeverExcuseSignal::OtherNeverExcused,
            // Every chain, listed or new.
            _ if code.starts_with("sg-chain-") => NeverExcuseSignal::CrossSourceChain,
            _ => return None,
        })
    }
}

/// What the manager knows about a case before any model is asked. Filled from the manager's own
/// checks, never from evidence text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreScreenInput {
    /// The case's severity; `None` when it is not known (missing evidence).
    pub severity: Option<Severity>,
    /// Every never-excused signal of the case: [`NeverExcuseSignal::from_trigger_code`] of each
    /// of its codes, and what else the manager knows.
    pub never_excuse: Vec<NeverExcuseSignal>,
    /// The case carries a defense signal (`rules_context.signals`).
    pub has_defense_signal: bool,
    /// The evidence document could be built whole.
    pub evidence_complete: bool,
    /// How many layers of evidence are missing.
    pub missing_layer_count: u32,
    /// The machine is one of the protected ones.
    pub is_protected_asset: bool,
    /// The change was announced, and the SHA-256 of what was found is exactly the announced one.
    /// The manager's own comparison of digests; never a model's or an event's word for it.
    pub announced_change_verified: bool,
}

/// Why line 1 is not asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BypassReason {
    /// High or critical severity.
    HighSeverity,
    /// A never-excused signal.
    NeverExcused(NeverExcuseSignal),
    /// A defense signal.
    DefenseSignal,
    /// The severity is unknown, the document is incomplete, or a layer is missing.
    MissingEvidence,
    /// A protected machine.
    ProtectedAsset,
}

impl BypassReason {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            BypassReason::HighSeverity => "high_severity",
            BypassReason::NeverExcused(signal) => signal.code(),
            BypassReason::DefenseSignal => "defense_signal",
            BypassReason::MissingEvidence => "missing_evidence",
            BypassReason::ProtectedAsset => "protected_asset",
        }
    }
}

/// What the pre-filter says. None of these closes a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreScreenDecision {
    /// Line 1 must not be asked: line 2 takes the case.
    MustBypassToLine2 {
        /// The first reason met.
        reason: BypassReason,
    },
    /// A low-severity change that was announced and matches exactly: the fixed rules explain it
    /// and no model is needed. The manager's closing rules still decide whether it closes.
    DeterministicAnnouncedRoutine,
    /// Line 1 may be asked.
    EligibleForLine1Screen,
}

impl PreScreenDecision {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            PreScreenDecision::MustBypassToLine2 { .. } => "must_bypass_to_line2",
            PreScreenDecision::DeterministicAnnouncedRoutine => "deterministic_announced_routine",
            PreScreenDecision::EligibleForLine1Screen => "eligible_for_line1_screen",
        }
    }

    /// Always `none`.
    pub fn execution_authority(self) -> &'static str {
        EXECUTION_AUTHORITY
    }

    /// The record: codes only.
    pub fn to_value(self) -> Value {
        let reason = match self {
            PreScreenDecision::MustBypassToLine2 { reason } => Value::from(reason.code()),
            _ => Value::Null,
        };
        obj([
            ("decision", Value::from(self.code())),
            ("reason", reason),
            ("execution_authority", Value::from(self.execution_authority())),
        ])
    }
}

/// Decide whether line 1 may be asked. Every reason to bypass is looked at before the announced
/// change, so an announcement never excuses a severe, never-excused or incomplete case, or one on a
/// protected machine.
pub fn pre_screen_for_line1(input: &PreScreenInput) -> PreScreenDecision {
    let bypass = |reason| PreScreenDecision::MustBypassToLine2 { reason };
    if input.severity.is_some_and(Severity::is_urgent) {
        return bypass(BypassReason::HighSeverity);
    }
    if let Some(signal) = input.never_excuse.first() {
        return bypass(BypassReason::NeverExcused(*signal));
    }
    if input.has_defense_signal {
        return bypass(BypassReason::DefenseSignal);
    }
    if input.severity.is_none() || !input.evidence_complete || input.missing_layer_count > 0 {
        return bypass(BypassReason::MissingEvidence);
    }
    if input.is_protected_asset {
        return bypass(BypassReason::ProtectedAsset);
    }
    // Low is the lowest severity there is: it holds what other systems call informational.
    if input.announced_change_verified && input.severity == Some(Severity::Low) {
        return PreScreenDecision::DeterministicAnnouncedRoutine;
    }
    PreScreenDecision::EligibleForLine1Screen
}

// ---------------------------------------------------------------------------------------------
// The shadow cross-check.
// ---------------------------------------------------------------------------------------------

/// What kind of source raised the case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// Not known: scored as the riskiest.
    Unknown = 0,
    /// The sensor on a machine.
    Agent = 1,
    /// The alert file.
    AlertFile = 2,
    /// Network flow records or DNS counters.
    Flow = 3,
    /// The gateway: its events or its settings.
    Gateway = 4,
    /// A storage server: its audit or its inventory.
    Storage = 5,
}

/// Where the case's two ends are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ZoneCode {
    /// Not known: scored as the riskiest.
    Unknown = 0,
    /// Both ends inside the site.
    Internal = 1,
    /// From outside to the site.
    Inbound = 2,
    /// From the site to outside.
    Outbound = 3,
}

/// A count, as a size class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CountBucket {
    /// 0
    Zero = 0,
    /// 1
    One = 1,
    /// 2 to 9
    Few = 2,
    /// 10 or more
    Many = 3,
}

impl CountBucket {
    /// The class of `count`.
    pub fn of(count: u64) -> Self {
        match count {
            0 => CountBucket::Zero,
            1 => CountBucket::One,
            2..=9 => CountBucket::Few,
            _ => CountBucket::Many,
        }
    }
}

/// The rank of a severity: 0 (low) to 3 (critical).
pub fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Low => 0,
        Severity::Medium => 1,
        Severity::High => 2,
        Severity::Critical => 3,
    }
}

/// A case as numbers and closed lists. No text of any kind is in it, on purpose: there is no
/// field an attacker's words could be put in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StructuredFeatures {
    /// [`severity_rank`]; anything above 3 is read as 3.
    pub severity_rank: u8,
    /// The source.
    pub source_kind_code: SourceKind,
    /// The zone.
    pub zone_code: ZoneCode,
    /// Other items of evidence that point the same way.
    pub corroborating_item_count: u32,
    /// Layers of evidence that are missing.
    pub missing_layer_count: u32,
    /// How often the baseline has seen this before.
    pub baseline_seen_bucket: CountBucket,
    /// How often it repeated inside this case.
    pub repeat_count_bucket: CountBucket,
    /// The owner is away.
    pub owner_away: bool,
    /// The first time this was ever seen.
    pub first_appearance: bool,
    /// The machine is one of the protected ones.
    pub is_protected_asset: bool,
}

/// How many numbers [`StructuredFeatures::vector`] has.
pub const FEATURE_COUNT: usize = 10;
/// The score from which a case counts as high risk.
pub const HIGH_RISK_SCORE: u8 = 50;
/// The whole scale, in basis points.
const FULL_BPS: u32 = 10_000;

impl StructuredFeatures {
    /// The features as plain numbers, in field order.
    pub fn vector(&self) -> [u32; FEATURE_COUNT] {
        [
            u32::from(self.severity_rank.min(3)),
            self.source_kind_code as u32,
            self.zone_code as u32,
            self.corroborating_item_count,
            self.missing_layer_count,
            self.baseline_seen_bucket as u32,
            self.repeat_count_bucket as u32,
            u32::from(self.owner_away),
            u32::from(self.first_appearance),
            u32::from(self.is_protected_asset),
        ]
    }

    /// The shadow risk score, 0 to 100: a fixed sum of weights in basis points. Whole numbers
    /// only, so it cannot overflow, round differently or be "not a number". The weights are
    /// chosen by hand, not fitted; the score checks line 1 and never decides a case.
    pub fn shadow_risk_score(&self) -> u8 {
        let flag = |on: bool, bps: u32| if on { bps } else { 0 };
        let severity = match self.severity_rank {
            0 => 0,
            1 => 1_500,
            2 => 5_000,
            _ => 7_000,
        };
        let source = match self.source_kind_code {
            SourceKind::Agent | SourceKind::AlertFile => 300,
            SourceKind::Flow | SourceKind::Gateway => 500,
            // What a storage server reports is what ransomware destroys first: a medium case it
            // raises for the first time is high risk, wherever its ends are.
            SourceKind::Storage | SourceKind::Unknown => 1_000,
        };
        let zone = match self.zone_code {
            ZoneCode::Internal | ZoneCode::Inbound => 500,
            ZoneCode::Outbound | ZoneCode::Unknown => 1_000,
        };
        let baseline = match self.baseline_seen_bucket {
            CountBucket::Zero => 1_500,
            CountBucket::One => 1_000,
            CountBucket::Few => 500,
            CountBucket::Many => 0,
        };
        let repeat = match self.repeat_count_bucket {
            CountBucket::Zero | CountBucket::One => 0,
            CountBucket::Few => 300,
            CountBucket::Many => 800,
        };
        // Every part is capped, so the sum is far below the type's limit.
        let sum: u32 = severity
            + source
            + zone
            + self.corroborating_item_count.min(4) * 700
            + self.missing_layer_count.min(3) * 700
            + baseline
            + repeat
            + flag(self.owner_away, 800)
            + flag(self.first_appearance, 1_200)
            + flag(self.is_protected_asset, 1_500);
        u8::try_from(sum.min(FULL_BPS) / 100).unwrap_or(100)
    }

    /// Hold line 1's wish to clear against the score.
    pub fn cross_check(&self, neural_would_clear: bool) -> ShadowCheck {
        let score = self.shadow_risk_score();
        match (neural_would_clear, score >= HIGH_RISK_SCORE) {
            (false, _) => ShadowCheck::NoNeuralClear,
            (true, false) => ShadowCheck::Agrees,
            (true, true) => ShadowCheck::DisagreementWithNeuralClear { score },
        }
    }
}

/// What the cross-check says of line 1's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowCheck {
    /// Line 1 would not clear: there is nothing to check.
    NoNeuralClear,
    /// Line 1 would clear, and the features are not high risk.
    Agrees,
    /// Line 1 would clear a case whose features are high risk: do not trust the clear.
    DisagreementWithNeuralClear {
        /// The score.
        score: u8,
    },
}

impl ShadowCheck {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            ShadowCheck::NoNeuralClear => "no_neural_clear",
            ShadowCheck::Agrees => "agrees",
            ShadowCheck::DisagreementWithNeuralClear { .. } => "disagreement_with_neural_clear",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The calibration-drift guard.
// ---------------------------------------------------------------------------------------------

/// Most samples kept; a new one then takes the oldest one's place.
pub const MAX_SAMPLES: usize = 256;
/// The fewest samples a rate is worked out over. While there are fewer, the missing ones count as
/// right: a guard that has just started can trip at once, and not on one small disagreement.
pub const MIN_EVALUATED: u32 = 20;
/// Most of line 1's clears that may be wrong, in basis points (2%).
pub const MAX_FALSE_CLEAR_BPS: u32 = 200;
/// Most of line 1's clears the shadow check may disagree with, in basis points (5%).
pub const MAX_DISAGREEMENT_BPS: u32 = 500;
/// The largest calibration error, in basis points (0.10: `docs/MODEL-LINES.md`, section 4).
pub const MAX_CALIBRATION_ERROR_BPS: u32 = 1_000;
/// How many used receipts of qualifications are remembered; a new one then takes the oldest
/// one's place.
pub const MAX_USED_RECEIPTS: usize = 16;
/// `schema` of [`CalibrationGuard::snapshot`].
pub const SNAPSHOT_SCHEMA: &str = "spudguard.line1-calibration-guard.v1";
/// Bins of the calibration error.
const BINS: usize = 10;
/// The members of a snapshot, every one required.
const SNAPSHOT_KEYS: [&str; 6] = ["schema", "state", "reason", "total_trips", "used_receipts", "samples"];
/// The codes of [`Line1TrustState`].
const ACTIVE: &str = "active";
const SHADOW_FALLBACK_REQUIRED: &str = "shadow_fallback_required";

/// What a case truly was, as line 2 verified it or the owner said.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GroundTruth {
    /// Nothing wrong.
    Routine,
    /// Something wrong.
    Suspicious {
        /// Of high or critical severity.
        high_or_critical: bool,
    },
}

/// One case line 1 answered and whose truth is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibrationSample {
    would_clear: bool,
    expected_bps: u16,
    shadow_disagreed: bool,
    truth: GroundTruth,
}

impl CalibrationSample {
    /// A sample. `expected_probability` is the probability line 1 gave "expected activity", and
    /// `shadow` the cross-check of the same answer.
    pub fn new(
        would_clear: bool,
        expected_probability: f64,
        shadow: ShadowCheck,
        truth: GroundTruth,
    ) -> AiResult<Self> {
        ensure((0.0..=1.0).contains(&expected_probability), "line1_sample_probability")?;
        ensure(would_clear != (shadow == ShadowCheck::NoNeuralClear), "line1_sample_shadow_inconsistent")?;
        Ok(CalibrationSample {
            would_clear,
            // In range and a number: checked above.
            expected_bps: (expected_probability * f64::from(FULL_BPS)).round() as u16,
            shadow_disagreed: matches!(shadow, ShadowCheck::DisagreementWithNeuralClear { .. }),
            truth,
        })
    }

    fn false_clear(&self) -> bool {
        self.would_clear && matches!(self.truth, GroundTruth::Suspicious { .. })
    }

    /// As one number of a snapshot: the probability in the low 14 bits, then the clear, the
    /// disagreement and the truth.
    fn pack(&self) -> i64 {
        let truth = match self.truth {
            GroundTruth::Routine => 0,
            GroundTruth::Suspicious { high_or_critical } => 1 + i64::from(high_or_critical),
        };
        i64::from(self.expected_bps)
            | i64::from(self.would_clear) << 14
            | i64::from(self.shadow_disagreed) << 15
            | truth << 16
    }

    /// From [`CalibrationSample::pack`]; `None` for a number it never gives.
    fn unpack(packed: i64) -> Option<Self> {
        let sample = CalibrationSample {
            would_clear: packed >> 14 & 1 == 1,
            expected_bps: u16::try_from(packed & 0x3fff).ok()?,
            shadow_disagreed: packed >> 15 & 1 == 1,
            truth: match packed >> 16 {
                0 => GroundTruth::Routine,
                1 => GroundTruth::Suspicious { high_or_critical: false },
                2 => GroundTruth::Suspicious { high_or_critical: true },
                _ => return None,
            },
        };
        let possible = u32::from(sample.expected_bps) <= FULL_BPS && (sample.would_clear || !sample.shadow_disagreed);
        possible.then_some(sample)
    }
}

/// Why trust in line 1 was withdrawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DriftReason {
    /// Line 1 would have cleared a suspicious case of high or critical severity. One is enough.
    HighOrCriticalFalseClear,
    /// More of its clears are wrong than [`MAX_FALSE_CLEAR_BPS`].
    FalseClearRate,
    /// The shadow check disagrees with more of its clears than [`MAX_DISAGREEMENT_BPS`].
    ShadowDisagreementRate,
    /// Its probabilities are further from what happened than [`MAX_CALIBRATION_ERROR_BPS`].
    CalibrationError,
    /// After a restart the guard's saved state was missing or could not be read.
    SavedStateUnreadable,
}

impl DriftReason {
    /// Every reason.
    pub const ALL: [DriftReason; 5] = [
        DriftReason::HighOrCriticalFalseClear,
        DriftReason::FalseClearRate,
        DriftReason::ShadowDisagreementRate,
        DriftReason::CalibrationError,
        DriftReason::SavedStateUnreadable,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            DriftReason::HighOrCriticalFalseClear => "high_or_critical_false_clear",
            DriftReason::FalseClearRate => "false_clear_rate",
            DriftReason::ShadowDisagreementRate => "shadow_disagreement_rate",
            DriftReason::CalibrationError => "calibration_error",
            DriftReason::SavedStateUnreadable => "saved_state_unreadable",
        }
    }

    /// From the code.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == s)
    }
}

/// Whether line 1's clears may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Line1TrustState {
    /// They may, by whatever power line 1 has otherwise earned.
    Active,
    /// They may not: line 1 answers for the record only and every case goes on to line 2.
    ShadowFallbackRequired {
        /// What tripped the guard first.
        reason: DriftReason,
    },
}

/// Watches line 1 over its last [`MAX_SAMPLES`] cases with a known truth.
#[derive(Clone, Debug)]
pub struct CalibrationGuard {
    samples: [Option<CalibrationSample>; MAX_SAMPLES],
    /// Where the next sample goes; always below [`MAX_SAMPLES`].
    next: usize,
    state: Line1TrustState,
    total_trips: u32,
    /// The receipts of the last [`MAX_USED_RECEIPTS`] resets.
    used_receipts: [Option<[u8; 32]>; MAX_USED_RECEIPTS],
    /// Where the next receipt goes; always below [`MAX_USED_RECEIPTS`].
    next_receipt: usize,
}

// The whole guard is of fixed size: no sample can make it grow.
const _: () = assert!(std::mem::size_of::<CalibrationGuard>() <= 4_096);

impl Default for CalibrationGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl CalibrationGuard {
    /// An empty guard for a line 1 that was just qualified for the first time. After a restart
    /// use [`CalibrationGuard::restore`]: a new guard is active and remembers nothing.
    pub fn new() -> Self {
        CalibrationGuard {
            samples: [None; MAX_SAMPLES],
            next: 0,
            state: Line1TrustState::Active,
            total_trips: 0,
            used_receipts: [None; MAX_USED_RECEIPTS],
            next_receipt: 0,
        }
    }

    /// What to save: everything the guard holds, as codes, numbers and digests.
    pub fn snapshot(&self) -> Value {
        let (state, reason) = self.state_codes();
        // Oldest first: what comes next overwrites the oldest.
        let (newer, older) = self.samples.split_at(self.next.min(MAX_SAMPLES));
        let samples = older.iter().chain(newer).flatten().map(|s| Value::from(s.pack())).collect();
        let (newer, older) = self.used_receipts.split_at(self.next_receipt.min(MAX_USED_RECEIPTS));
        let receipts = older.iter().chain(newer).flatten().map(hex::encode);
        obj([
            ("schema", Value::from(SNAPSHOT_SCHEMA)),
            ("state", Value::from(state)),
            ("reason", reason),
            ("total_trips", Value::from(i64::from(self.total_trips))),
            ("used_receipts", str_array(receipts)),
            ("samples", Value::Array(samples)),
        ])
    }

    /// The guard as it was when `saved` was made. Fails closed: with nothing saved, or anything
    /// in it that cannot be read, the guard is tripped ([`DriftReason::SavedStateUnreadable`]) and
    /// only a new qualification restores trust. A saved guard that says it is active is judged
    /// again on its samples.
    pub fn restore(saved: Option<&Value>) -> Self {
        let mut guard = match saved.map(Self::read_snapshot) {
            Some(Ok(guard)) => guard,
            _ => {
                let mut guard = Self::new();
                guard.trip(DriftReason::SavedStateUnreadable);
                return guard;
            }
        };
        guard.judge();
        guard
    }

    fn read_snapshot(saved: &Value) -> AiResult<Self> {
        const BAD: &str = "line1_snapshot_invalid";
        let m = exact_keys(saved, &SNAPSHOT_KEYS)?;
        let text = |key| m.get(key).and_then(Value::as_str);
        let list =
            |key, max| m.get(key).and_then(Value::as_array).filter(|l| l.len() <= max).ok_or(AiError::rejected(BAD));
        ensure(text("schema") == Some(SNAPSHOT_SCHEMA), BAD)?;
        let mut guard = Self::new();
        guard.state = match (text("state"), m.get("reason"), text("reason").and_then(DriftReason::parse)) {
            (Some(ACTIVE), Some(Value::Null), _) => Line1TrustState::Active,
            (Some(SHADOW_FALLBACK_REQUIRED), _, Some(reason)) => Line1TrustState::ShadowFallbackRequired { reason },
            _ => return Err(AiError::rejected(BAD)),
        };
        let trips = m.get("total_trips").and_then(Value::as_i64).and_then(|n| u32::try_from(n).ok());
        guard.total_trips = trips.ok_or(AiError::rejected(BAD))?;
        for receipt in list("used_receipts", MAX_USED_RECEIPTS)? {
            let receipt = receipt.as_str().and_then(read_receipt).ok_or(AiError::rejected(BAD))?;
            guard.remember_receipt(receipt);
        }
        for sample in list("samples", MAX_SAMPLES)? {
            let sample = sample.as_i64().and_then(CalibrationSample::unpack).ok_or(AiError::rejected(BAD))?;
            guard.keep(sample);
        }
        Ok(guard)
    }

    /// Add a case and judge again. A tripped guard keeps counting but never recovers by itself,
    /// not even when the case that tripped it has left the window.
    pub fn record(&mut self, sample: CalibrationSample) -> Line1TrustState {
        self.keep(sample);
        self.judge();
        self.state
    }

    fn keep(&mut self, sample: CalibrationSample) {
        if let Some(slot) = self.samples.get_mut(self.next) {
            *slot = Some(sample);
        }
        self.next = (self.next + 1) % MAX_SAMPLES;
    }

    fn remember_receipt(&mut self, receipt: [u8; 32]) {
        if let Some(slot) = self.used_receipts.get_mut(self.next_receipt) {
            *slot = Some(receipt);
        }
        self.next_receipt = (self.next_receipt + 1) % MAX_USED_RECEIPTS;
    }

    /// Trip an active guard whose samples say so.
    fn judge(&mut self) {
        if self.state == Line1TrustState::Active
            && let Some(reason) = self.drift()
        {
            self.trip(reason);
        }
    }

    fn trip(&mut self, reason: DriftReason) {
        self.state = Line1TrustState::ShadowFallbackRequired { reason };
        self.total_trips = self.total_trips.saturating_add(1);
    }

    fn state_codes(&self) -> (&'static str, Value) {
        match self.state {
            Line1TrustState::Active => (ACTIVE, Value::Null),
            Line1TrustState::ShadowFallbackRequired { reason } => {
                (SHADOW_FALLBACK_REQUIRED, Value::from(reason.code()))
            }
        }
    }

    /// Whether line 1's clears may be used.
    pub fn state(&self) -> Line1TrustState {
        self.state
    }

    /// How often the guard has tripped. A reset does not lower it.
    pub fn total_trips(&self) -> u32 {
        self.total_trips
    }

    /// How many samples are kept.
    pub fn sample_count(&self) -> usize {
        self.samples.iter().flatten().count()
    }

    /// Trust line 1 again after a new qualification, the only way back. `receipt_sha256` is the
    /// digest of the new qualification's receipt, which the caller has checked; one that any of
    /// the last [`MAX_USED_RECEIPTS`] resets used is refused. The samples start afresh: they were
    /// of the model as it was.
    pub fn reset_after_requalification(&mut self, receipt_sha256: &str) -> AiResult<()> {
        ensure(self.state != Line1TrustState::Active, "line1_guard_not_tripped")?;
        let receipt = read_receipt(receipt_sha256).ok_or(AiError::rejected("line1_receipt_invalid"))?;
        ensure(!self.used_receipts.contains(&Some(receipt)), "line1_receipt_reused")?;
        *self = CalibrationGuard {
            total_trips: self.total_trips,
            used_receipts: self.used_receipts,
            next_receipt: self.next_receipt,
            ..CalibrationGuard::new()
        };
        self.remember_receipt(receipt);
        Ok(())
    }

    /// The record for health: codes and numbers only.
    pub fn to_value(&self) -> Value {
        let (state, reason) = self.state_codes();
        obj([
            ("state", Value::from(state)),
            ("reason", reason),
            ("samples", Value::from(i64::try_from(self.sample_count()).unwrap_or(i64::MAX))),
            ("total_trips", Value::from(i64::from(self.total_trips))),
            ("execution_authority", Value::from(EXECUTION_AUTHORITY)),
        ])
    }

    /// The reason to withdraw trust now, if there is one.
    fn drift(&self) -> Option<DriftReason> {
        let severe = GroundTruth::Suspicious { high_or_critical: true };
        if self.samples.iter().flatten().any(|s| s.would_clear && s.truth == severe) {
            return Some(DriftReason::HighOrCriticalFalseClear);
        }
        let (mut all, mut clears, mut wrong, mut disagreed) = (0u32, 0u32, 0u32, 0u32);
        // Per bin of line 1's probability: the sum of what it said, and of what was true.
        let mut bins = [(0u32, 0u32); BINS];
        for s in self.samples.iter().flatten() {
            all += 1;
            clears += u32::from(s.would_clear);
            wrong += u32::from(s.false_clear());
            disagreed += u32::from(s.shadow_disagreed);
            if let Some((said, true_)) = bins.get_mut((usize::from(s.expected_bps) / 1_000).min(BINS - 1)) {
                *said += u32::from(s.expected_bps);
                *true_ += if s.truth == GroundTruth::Routine { FULL_BPS } else { 0 };
            }
        }
        // `count` of `of` is more than `bps` allows, with the cases missing from the fewest taken
        // as right ones. At most 256 * 10_000: no overflow.
        let over = |count: u32, of: u32, bps: u32| count * FULL_BPS > of.max(MIN_EVALUATED) * bps;
        if over(wrong, clears, MAX_FALSE_CLEAR_BPS) {
            return Some(DriftReason::FalseClearRate);
        }
        if over(disagreed, clears, MAX_DISAGREEMENT_BPS) {
            return Some(DriftReason::ShadowDisagreementRate);
        }
        let error: u32 = bins.iter().map(|(said, true_)| said.abs_diff(*true_)).sum();
        (error > all.max(MIN_EVALUATED) * MAX_CALIBRATION_ERROR_BPS).then_some(DriftReason::CalibrationError)
    }
}

/// A receipt's digest: 64 lower-case hex digits.
fn read_receipt(sha256: &str) -> Option<[u8; 32]> {
    let mut receipt = [0u8; 32];
    (is_lower_hex(sha256, 64) && hex::decode_to_slice(sha256, &mut receipt).is_ok()).then_some(receipt)
}

// ---------------------------------------------------------------------------------------------
// The gate.
// ---------------------------------------------------------------------------------------------

/// Why a case goes on to line 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Line1GateReason {
    /// The pre-filter: line 1 may not be asked.
    Bypass(BypassReason),
    /// The features are not of the case the pre-filter saw.
    FeaturesOfAnotherCase,
    /// The drift guard has tripped.
    GuardTripped(DriftReason),
    /// Line 1 gave no valid answer.
    NoAnswer,
    /// Line 1 would not clear the case.
    NotCleared,
    /// Line 1 would clear it, and the shadow check disagrees.
    ShadowDisagreement {
        /// The score.
        score: u8,
    },
}

impl Line1GateReason {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Line1GateReason::Bypass(reason) => reason.code(),
            Line1GateReason::FeaturesOfAnotherCase => "features_of_another_case",
            Line1GateReason::GuardTripped(reason) => reason.code(),
            Line1GateReason::NoAnswer => "no_answer",
            Line1GateReason::NotCleared => "not_cleared",
            Line1GateReason::ShadowDisagreement { .. } => "shadow_disagreement",
        }
    }
}

/// What all three guards say together. None of these closes a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Line1Gate {
    /// The case goes on to line 2.
    GoToLine2 {
        /// The first reason met.
        reason: Line1GateReason,
    },
    /// [`PreScreenDecision::DeterministicAnnouncedRoutine`].
    DeterministicAnnouncedRoutine,
    /// Line 1's clear stands, by whatever power line 1 has earned.
    ClearStands,
}

impl Line1Gate {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Line1Gate::GoToLine2 { .. } => "go_to_line2",
            Line1Gate::DeterministicAnnouncedRoutine => "deterministic_announced_routine",
            Line1Gate::ClearStands => "clear_stands",
        }
    }

    /// Always `none`.
    pub fn execution_authority(self) -> &'static str {
        EXECUTION_AUTHORITY
    }

    /// The record: codes only.
    pub fn to_value(self) -> Value {
        let reason = match self {
            Line1Gate::GoToLine2 { reason } => Value::from(reason.code()),
            _ => Value::Null,
        };
        obj([
            ("decision", Value::from(self.code())),
            ("reason", reason),
            ("execution_authority", Value::from(self.execution_authority())),
        ])
    }
}

/// Ask all three guards about one case: the pre-filter, the drift guard and the shadow check.
/// `neural_would_clear` is line 1's answer, `None` when it gave no valid one. A clear stands only
/// when nothing at all speaks against it; everything else goes on to line 2.
pub fn evaluate_line1_gate(
    input: &PreScreenInput,
    guard: &CalibrationGuard,
    features: &StructuredFeatures,
    neural_would_clear: Option<bool>,
) -> Line1Gate {
    let line2 = |reason| Line1Gate::GoToLine2 { reason };
    let screen = pre_screen_for_line1(input);
    if let PreScreenDecision::MustBypassToLine2 { reason } = screen {
        return line2(Line1GateReason::Bypass(reason));
    }
    let same_case = input.severity.map(severity_rank) == Some(features.severity_rank)
        && input.missing_layer_count == features.missing_layer_count
        && input.is_protected_asset == features.is_protected_asset;
    if !same_case {
        return line2(Line1GateReason::FeaturesOfAnotherCase);
    }
    if screen == PreScreenDecision::DeterministicAnnouncedRoutine {
        return Line1Gate::DeterministicAnnouncedRoutine;
    }
    if let Line1TrustState::ShadowFallbackRequired { reason } = guard.state() {
        return line2(Line1GateReason::GuardTripped(reason));
    }
    match neural_would_clear.map(|clear| features.cross_check(clear)) {
        None => line2(Line1GateReason::NoAnswer),
        Some(ShadowCheck::NoNeuralClear) => line2(Line1GateReason::NotCleared),
        Some(ShadowCheck::DisagreementWithNeuralClear { score }) => {
            line2(Line1GateReason::ShadowDisagreement { score })
        }
        Some(ShadowCheck::Agrees) => Line1Gate::ClearStands,
    }
}

#[cfg(test)]
mod tests;
