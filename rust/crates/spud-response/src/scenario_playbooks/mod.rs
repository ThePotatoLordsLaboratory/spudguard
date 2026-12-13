//! Scenario action playbooks: for each kind of incident, what model lines 2, 3 and 4 may propose
//! or do, as typed and versioned data, and one check of a proposal against it.
//!
//! | Line | May |
//! |---|---|
//! | [`ResponseLine::Line2Investigator`] | read evidence and propose at most one listed action; never acts |
//! | [`ResponseLine::Line3ActionReviewer`] | judge the same evidence again; a listed action runs only where the scenario's [`YoloMode`] says so |
//! | [`ResponseLine::Line4AutonomousYolo`] | the same, and only when the owner armed it. It is never looser than line 3 |
//!
//! # What a permit means
//!
//! **Nothing here acts, and no verdict carries authority.** [`evaluate_proposal`] is pure: no
//! I/O, no clock, no signature. [`ProposalVerdict::PermittedForExecution`] means only "the
//! scenario does not stop this, and the owner's window is over". On neither line does it hide a
//! wait that is still running. The decision ([`crate::auto::decide`]), the class modes, the
//! readiness gate, the protected list, the caps, the standing switch and executor admission all
//! still apply, so a permit today ends in a shadow record. Line 4 does not exist yet; `spudd`
//! evaluates this module only in default-off shadow mode
//! (`[ai_layers] enable_scenario_playbooks_shadow`).
//!
//! # Never looser than what is compiled
//!
//! The catalogue can only narrow [`ActionClass::rules`]. [`evaluate_proposal`] applies the
//! class's own limits whatever the catalogue says, for every line:
//!
//! - the class's longest and shortest effect, and that a class with no timed effect names none;
//! - its agreeing models: restricting or isolating a guest, and every fix, need two on line 3 and
//!   on line 4 alike. An address block needs none: its failure threshold stands in for them;
//! - its wait for the owner, on line 3 and on line 4 alike ([`ScenarioPlaybook::owner_wait_secs`]);
//! - isolating a guest and every fix always need the owner ([`may_run_without_owner`]): the
//!   executor takes the automatic key for restrict-level leases only, and fixes are shadow only;
//! - evidence is collected only under an active lease.
//!
//! What lines 3 and 4 share is one path in the code, checked in this order: agreement, then
//! whether the owner must approve or may still answer. So an action two models do not agree on is
//! refused, and not put to the owner, even where the owner would have had to approve it.
//!
//! Every fact is a [`Fact`], and one that is not supplied counts as the unsafe answer.
//!
//! A site's own pack of overrides ([`custom`]) can narrow an entry further, and nothing else.
//!
//! # The hard stops
//!
//! All of [`HardStop`] hold in every scenario for every line. Two need no check, because there is
//! no way to say them: [`ActionClass`] has no class that deletes evidence or makes a change that
//! cannot be undone.

use crate::auto::decide::OwnerAnswer;
use crate::auto::{ActionClass, Fact};
use spud_proto::types::Severity;
use spud_proto::{Value, canonical, map_of};

mod catalogue;
pub mod custom;
#[cfg(test)]
mod tests;

/// Schema of a projection.
pub const SCHEMA: &str = "spudguard.scenario-action-playbooks.v1";
/// Version of the catalogue. Raise it with any change to an entry.
pub const CATALOGUE_VERSION: u32 = 2;
/// Largest projection for a model.
pub const MAX_PROJECTION_BYTES: usize = 4096;
/// Longest sentence or code in an entry.
pub const MAX_TEXT_LEN: usize = 160;
/// Most signals of one scenario.
pub const MAX_SIGNALS: usize = 24;
/// Most items of any other list of one entry.
pub const MAX_ITEMS: usize = 8;

/// Who is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResponseLine {
    /// Line 2: advice, bounded evidence and at most one proposed action. Never acts.
    Line2Investigator,
    /// Line 3: an independent second opinion on the same evidence.
    Line3ActionReviewer,
    /// Line 4: the opt-in autonomous line.
    Line4AutonomousYolo,
}

impl ResponseLine {
    /// Every line.
    pub const ALL: [ResponseLine; 3] =
        [ResponseLine::Line2Investigator, ResponseLine::Line3ActionReviewer, ResponseLine::Line4AutonomousYolo];

    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            ResponseLine::Line2Investigator => "line2_investigator",
            ResponseLine::Line3ActionReviewer => "line3_action_reviewer",
            ResponseLine::Line4AutonomousYolo => "line4_autonomous_yolo",
        }
    }
}

/// How far an armed line 4 may go in one scenario. It also bounds line 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum YoloMode {
    /// It may take the listed short, self-ending action without the owner's click, once the
    /// class's wait for the owner is over.
    AutonomousReversible,
    /// It may stage an action, which needs the owner, and collect evidence where a lease is
    /// already active.
    AutonomousCollectAndStage,
    /// Everything needs the owner.
    HumanApprovalRequired,
}

impl YoloMode {
    /// Every mode, most autonomous first.
    pub const ALL: [YoloMode; 3] =
        [YoloMode::AutonomousReversible, YoloMode::AutonomousCollectAndStage, YoloMode::HumanApprovalRequired];

    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            YoloMode::AutonomousReversible => "autonomous_reversible",
            YoloMode::AutonomousCollectAndStage => "autonomous_collect_and_stage",
            YoloMode::HumanApprovalRequired => "human_approval_required",
        }
    }

    /// Whether this mode ever lets `class` run without the owner.
    const fn lets_run(self, class: ActionClass) -> bool {
        match self {
            YoloMode::AutonomousReversible => may_run_without_owner(class),
            YoloMode::AutonomousCollectAndStage => matches!(class, ActionClass::CollectEvidence),
            YoloMode::HumanApprovalRequired => false,
        }
    }
}

/// What no line may ever cross, armed or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardStop {
    /// The target is protected: hypervisor, gateway, backup, the defence manager or its console,
    /// name service, sign-in or secrets.
    ProtectedDenylistTarget,
    /// The only evidence is an unauthenticated network sighting.
    SingleUnauthenticatedFlowOnly,
    /// The readiness gate ([`crate::readiness`]) held or refused.
    ReadinessGateNotAllowed,
    /// The line did not judge the case's current evidence.
    EvidenceDigestMismatch,
    /// The action would not end by itself and has no tested undo.
    MissingExactUndoOrAutoExpiry,
    /// Logs, black-box records or off-host copies would be deleted.
    EvidenceDestructionOrLogDeletion,
    /// Accounts, keys, units or files would be deleted for good.
    IrreversibleStateChange,
}

impl HardStop {
    /// Every one.
    pub const ALL: [HardStop; 7] = [
        HardStop::ProtectedDenylistTarget,
        HardStop::SingleUnauthenticatedFlowOnly,
        HardStop::ReadinessGateNotAllowed,
        HardStop::EvidenceDigestMismatch,
        HardStop::MissingExactUndoOrAutoExpiry,
        HardStop::EvidenceDestructionOrLogDeletion,
        HardStop::IrreversibleStateChange,
    ];

    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            HardStop::ProtectedDenylistTarget => "protected_denylist_target",
            HardStop::SingleUnauthenticatedFlowOnly => "single_unauthenticated_flow_only",
            HardStop::ReadinessGateNotAllowed => "readiness_gate_not_allowed",
            HardStop::EvidenceDigestMismatch => "evidence_digest_mismatch",
            HardStop::MissingExactUndoOrAutoExpiry => "missing_exact_undo_or_auto_expiry",
            HardStop::EvidenceDestructionOrLogDeletion => "evidence_destruction_or_log_deletion",
            HardStop::IrreversibleStateChange => "irreversible_state_change",
        }
    }
}

/// The scenarios. Each one has exactly one playbook, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScenarioId {
    /// An outside address guessing passwords, with no success.
    ExternalBruteForceNoSuccess,
    /// A login that worked after failures, or on an account that should not be used.
    BruteForceThenLoginSuccess,
    /// A root shell or a gain of privilege nothing explains.
    UnauthorizedRootShellOrPrivEsc,
    /// A service, scheduled task or listener added to come back later.
    ServiceOrCronPersistence,
    /// A login key, sign-in setting or account changed.
    TrustOrAccountTampering,
    /// A watched secret was read or a planted decoy touched.
    SecretOrCanaryDecoyAccess,
    /// Work faster and wider than a person's.
    AgenticAutomatedAttackerBurst,
    /// Several intrusion steps on one machine, from different records.
    CrossSourceIntrusionChain,
    /// One inside device trying many others.
    InternalLanLateralSweep,
    /// Contact with a listed or control-server address.
    OutboundC2OrThreatIntelContact,
    /// A large or odd upload, or data leaving through name lookups.
    SuspectedDataExfiltrationOrDnsTunnel,
    /// An exploit attempt against a service reachable from outside.
    GatewayExploitAgainstExposedService,
    /// A defence tool stopped, changed or went blind.
    DefenseToolTamperingOrSensorBlinded,
    /// Snapshots, backups or storage deleted or lapsing.
    StorageOrBackupTamperingRansomware,
    /// A device not seen before, or an untrusted one reaching for admin services.
    RogueOrUnexpectedLanDevice,
    /// A service with a serious known hole, or newly exposed to the internet.
    KevExploitedServiceExposure,
}

impl ScenarioId {
    /// Every scenario, in catalogue order.
    pub const ALL: [ScenarioId; 16] = [
        ScenarioId::ExternalBruteForceNoSuccess,
        ScenarioId::BruteForceThenLoginSuccess,
        ScenarioId::UnauthorizedRootShellOrPrivEsc,
        ScenarioId::ServiceOrCronPersistence,
        ScenarioId::TrustOrAccountTampering,
        ScenarioId::SecretOrCanaryDecoyAccess,
        ScenarioId::AgenticAutomatedAttackerBurst,
        ScenarioId::CrossSourceIntrusionChain,
        ScenarioId::InternalLanLateralSweep,
        ScenarioId::OutboundC2OrThreatIntelContact,
        ScenarioId::SuspectedDataExfiltrationOrDnsTunnel,
        ScenarioId::GatewayExploitAgainstExposedService,
        ScenarioId::DefenseToolTamperingOrSensorBlinded,
        ScenarioId::StorageOrBackupTamperingRansomware,
        ScenarioId::RogueOrUnexpectedLanDevice,
        ScenarioId::KevExploitedServiceExposure,
    ];

    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            ScenarioId::ExternalBruteForceNoSuccess => "external_brute_force_no_success",
            ScenarioId::BruteForceThenLoginSuccess => "brute_force_then_login_success",
            ScenarioId::UnauthorizedRootShellOrPrivEsc => "unauthorized_root_shell_or_priv_esc",
            ScenarioId::ServiceOrCronPersistence => "service_or_cron_persistence",
            ScenarioId::TrustOrAccountTampering => "trust_or_account_tampering",
            ScenarioId::SecretOrCanaryDecoyAccess => "secret_or_canary_decoy_access",
            ScenarioId::AgenticAutomatedAttackerBurst => "agentic_automated_attacker_burst",
            ScenarioId::CrossSourceIntrusionChain => "cross_source_intrusion_chain",
            ScenarioId::InternalLanLateralSweep => "internal_lan_lateral_sweep",
            ScenarioId::OutboundC2OrThreatIntelContact => "outbound_c2_or_threat_intel_contact",
            ScenarioId::SuspectedDataExfiltrationOrDnsTunnel => "suspected_data_exfiltration_or_dns_tunnel",
            ScenarioId::GatewayExploitAgainstExposedService => "gateway_exploit_against_exposed_service",
            ScenarioId::DefenseToolTamperingOrSensorBlinded => "defense_tool_tampering_or_sensor_blinded",
            ScenarioId::StorageOrBackupTamperingRansomware => "storage_or_backup_tampering_ransomware",
            ScenarioId::RogueOrUnexpectedLanDevice => "rogue_or_unexpected_lan_device",
            ScenarioId::KevExploitedServiceExposure => "kev_exploited_service_exposure",
        }
    }
}

/// What line 2 does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line2Guidance {
    /// What to look at, in the records the manager already holds.
    pub checks: &'static [&'static str],
    /// What its answer must cite.
    pub required_citations: &'static [&'static str],
    /// The classes it may name. It may name one. Holds every class line 3 or 4 may pass here: a
    /// model that could not name a class could never be the second one to agree on it.
    pub may_propose: &'static [ActionClass],
    /// Always false. [`evaluate_proposal`] does not read it: line 2 never acts whatever it says.
    pub can_execute: bool,
}

/// What line 3 does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line3Guidance {
    /// What to check again, on the same evidence digest.
    pub checks: &'static [&'static str],
    /// The classes it may pass.
    pub permitted: &'static [ActionClass],
    /// Longest effect. The class's own limit still applies.
    pub max_lease_secs: u32,
    /// How long the owner has to answer first, where the class waits at all. It lengthens the
    /// class's own wait and never shortens it ([`ScenarioPlaybook::owner_wait_secs`]). Zero where
    /// no listed class waits.
    pub owner_window_secs: u32,
    /// The undo must be verified before and read back after.
    pub requires_rollback_verification: bool,
}

/// What an armed line 4 does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line4YoloGuidance {
    /// How far it may go.
    pub mode: YoloMode,
    /// Always true.
    pub requires_owner_arming: bool,
    /// Always true.
    pub requires_readiness_gate: bool,
    /// What it does, in order.
    pub ordered_steps: &'static [PlaybookStep],
    /// The classes it may take or stage. Empty only where everything needs the owner and no class
    /// fits.
    pub permitted: &'static [ActionClass],
    /// Longest effect. The class's own limit still applies.
    pub max_lease_secs: u32,
    /// What it may never cross.
    pub hard_stops: &'static [HardStop],
    /// What recovery owes afterwards, as [`recovery_item`] codes.
    pub post_action_recovery: &'static [&'static str],
}

/// The kind of a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StepPhase {
    /// Take a short, self-ending action.
    Contain,
    /// Collect evidence under an active lease.
    Collect,
    /// Prepare an action for the owner to approve.
    Stage,
    /// Read back and compare.
    Verify,
    /// Let it expire, or release early.
    ExpireOrRelease,
    /// Hand over to the recovery checklist.
    Recover,
}

impl StepPhase {
    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            StepPhase::Contain => "contain",
            StepPhase::Collect => "collect",
            StepPhase::Stage => "stage",
            StepPhase::Verify => "verify",
            StepPhase::ExpireOrRelease => "expire_or_release",
            StepPhase::Recover => "recover",
        }
    }
}

/// One step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaybookStep {
    /// Its kind.
    pub phase: StepPhase,
    /// The class it takes or stages, if any.
    pub action: Option<ActionClass>,
    /// One plain sentence.
    pub says: &'static str,
}

/// One scenario's playbook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioPlaybook {
    /// Which scenario.
    pub id: ScenarioId,
    /// [`ScenarioId::code`].
    pub code: &'static str,
    /// Plain name.
    pub title: &'static str,
    /// Version of this entry.
    pub version: u32,
    /// Below this, or when the severity is not known, nothing is proposed or done.
    pub severity_floor: Severity,
    /// The rule, family and signal codes that lead here. A code leads to one scenario only.
    pub trigger_signals: &'static [&'static str],
    /// What must also be true.
    pub required_corroboration: &'static [&'static str],
    /// Harmless things that look the same and must be ruled out.
    pub lookalike_disqualifiers: &'static [&'static str],
    /// Line 2.
    pub line2: Line2Guidance,
    /// Line 3.
    pub line3: Line3Guidance,
    /// Line 4.
    pub line4_yolo: Line4YoloGuidance,
}

/// Every playbook, in [`ScenarioId::ALL`] order.
pub fn catalogue() -> &'static [ScenarioPlaybook] {
    &catalogue::CATALOGUE
}

/// The playbook of a scenario.
pub fn by_id(id: ScenarioId) -> Option<&'static ScenarioPlaybook> {
    catalogue().iter().find(|p| p.id == id)
}

/// The playbook with this exact code.
pub fn by_code(code: &str) -> Option<&'static ScenarioPlaybook> {
    catalogue().iter().find(|p| p.code == code)
}

/// The playbooks this exact signal code leads to, in catalogue order. Empty for a code no
/// scenario names.
pub fn match_signal(signal_code: &str) -> Vec<&'static ScenarioPlaybook> {
    catalogue().iter().filter(|p| p.trigger_signals.contains(&signal_code)).collect()
}

/// The item of the recovery checklist (`spud_remediate::recovery`, which this crate cannot name)
/// that a post-action recovery code belongs to. `None` for a code that is not one.
pub fn recovery_item(code: &str) -> Option<&'static str> {
    Some(match code {
        "confirm_containment_released" => "containment_release",
        "confirm_service_health" => "service_health",
        "restore_or_compare_baseline" | "verify_persistence_removed" => "baseline_restore",
        "confirm_sensor_reporting" => "sensor_acknowledgement",
        "rotate_credentials_before_trust" => "credential_rotation",
        "confirm_fix_applied" => "fix_applied",
        "verify_independent_backup_before_restore" | "owner_confirms_device_identity" => "blocking_tasks",
        _ => return None,
    })
}

/// Whether a class may ever run without the owner's signature. Isolating a guest may not: the
/// executor takes the automatic key for restrict-level leases only ([`crate::admission`]). Nor
/// may a fix: that class is shadow only ([`crate::auto::EXACT_UNDO_FIX`]).
pub const fn may_run_without_owner(class: ActionClass) -> bool {
    match class {
        ActionClass::BlockAddress | ActionClass::RestrictGuest | ActionClass::CollectEvidence => true,
        ActionClass::IsolateGuest | ActionClass::ExactUndoFix => false,
    }
}

impl ScenarioPlaybook {
    /// The classes this line may name, pass or take here.
    pub fn permitted(&self, line: ResponseLine) -> &'static [ActionClass] {
        match line {
            ResponseLine::Line2Investigator => self.line2.may_propose,
            ResponseLine::Line3ActionReviewer => self.line3.permitted,
            ResponseLine::Line4AutonomousYolo => self.line4_yolo.permitted,
        }
    }

    /// The longest effect this line may ask of this class here: the scenario's limit or the
    /// class's own, whichever is shorter. Line 2 has no limit of its own and uses line 3's. Zero
    /// for a class with no timed effect, which may ask for none.
    pub fn lease_cap_secs(&self, line: ResponseLine, class: ActionClass) -> u32 {
        let scenario = match line {
            ResponseLine::Line2Investigator | ResponseLine::Line3ActionReviewer => self.line3.max_lease_secs,
            ResponseLine::Line4AutonomousYolo => self.line4_yolo.max_lease_secs,
        };
        scenario.min(class.rules().max_seconds)
    }

    /// How long the owner has to answer before lines 3 and 4 may take this class here: the
    /// class's own wait or the scenario's window, whichever is longer. Zero for a class that does
    /// not wait.
    pub fn owner_wait_secs(&self, class: ActionClass) -> u32 {
        match class.rules().wait_secs {
            0 => 0,
            wait => u32::try_from(wait).unwrap_or(u32::MAX).max(self.line3.owner_window_secs),
        }
    }

    /// What this line is told about this scenario: canonical JSON of compiled text only, at most
    /// [`MAX_PROJECTION_BYTES`]. It names no machine, address or account and no other line's limits.
    pub fn project_for_model(&self, line: ResponseLine) -> String {
        let codes = |list: &[&'static str]| Value::Array(list.iter().map(|s| Value::from(*s)).collect());
        let actions = self
            .permitted(line)
            .iter()
            .map(|class| {
                let rules = class.rules();
                let timed = rules.max_seconds > 0;
                Value::Object(map_of([
                    ("action", Value::from(class.code())),
                    ("agreeing_models", Value::from(u32::from(rules.agreeing_models))),
                    ("critical_only", Value::from(rules.needs_critical)),
                    ("max_seconds", if timed { self.lease_cap_secs(line, *class).into() } else { Value::Null }),
                    ("min_seconds", if timed { rules.min_seconds.into() } else { Value::Null }),
                    ("owner_click", Value::from(self.owner_click(line, *class))),
                    ("owner_wait_seconds", Value::from(self.owner_wait_secs(*class))),
                ]))
            })
            .collect();
        let mut m = map_of([
            ("schema", Value::from(SCHEMA)),
            ("catalogue_version", Value::from(CATALOGUE_VERSION)),
            ("scenario", Value::from(self.code)),
            ("scenario_version", Value::from(self.version)),
            ("line", Value::from(line.code())),
            ("grants_authority", Value::from(false)),
            ("severity_floor", Value::from(self.severity_floor.as_str())),
            ("actions", Value::Array(actions)),
            ("required_corroboration", codes(self.required_corroboration)),
            ("rule_out_first", codes(self.lookalike_disqualifiers)),
            ("hard_stops", Value::Array(self.line4_yolo.hard_stops.iter().map(|h| Value::from(h.code())).collect())),
        ]);
        match line {
            ResponseLine::Line2Investigator => m.extend(map_of([
                ("checks", codes(self.line2.checks)),
                ("must_cite", codes(self.line2.required_citations)),
                ("propose_at_most", Value::from(1_u32)),
            ])),
            ResponseLine::Line3ActionReviewer => m.extend(map_of([
                ("checks", codes(self.line3.checks)),
                ("owner_window_seconds", Value::from(self.line3.owner_window_secs)),
                ("verify_rollback", Value::from(self.line3.requires_rollback_verification)),
            ])),
            ResponseLine::Line4AutonomousYolo => m.extend(map_of([
                ("mode", Value::from(self.line4_yolo.mode.code())),
                ("needs_owner_arming", Value::from(self.line4_yolo.requires_owner_arming)),
                ("needs_readiness_gate", Value::from(self.line4_yolo.requires_readiness_gate)),
                (
                    "steps",
                    Value::Array(
                        self.line4_yolo
                            .ordered_steps
                            .iter()
                            .map(|s| {
                                Value::Object(map_of([
                                    ("phase", Value::from(s.phase.code())),
                                    ("action", s.action.map_or(Value::Null, |a| Value::from(a.code()))),
                                    ("says", Value::from(s.says)),
                                ]))
                            })
                            .collect(),
                    ),
                ),
                ("recovery", codes(self.line4_yolo.post_action_recovery)),
            ])),
        }
        canonical::to_string(&Value::Object(m))
    }

    /// Whether this line could ever run this class here without the owner.
    fn may_execute(&self, line: ResponseLine, class: ActionClass) -> bool {
        line != ResponseLine::Line2Investigator && self.line4_yolo.mode.lets_run(class)
    }

    /// Whether the owner must click before this line runs this class here, in words.
    fn owner_click(&self, line: ResponseLine, class: ActionClass) -> String {
        if line == ResponseLine::Line2Investigator {
            return "proposal only".into();
        }
        if !self.may_execute(line, class) {
            return "click needed".into();
        }
        match self.owner_wait_secs(class) {
            0 => "no click needed".into(),
            wait => format!("no click needed after the {}-minute owner window", wait.div_ceil(60)),
        }
    }
}

/// One proposal to check. Every fact comes from the manager's own records, never from model text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionProposalCheck {
    /// The scenario.
    pub scenario: ScenarioId,
    /// Who proposes.
    pub line: ResponseLine,
    /// What.
    pub action: ActionClass,
    /// The case's severity.
    pub severity: Option<Severity>,
    /// Seconds of effect asked for. Required for a block or a lease; a class with no timed effect
    /// takes `None` and is refused with anything else. Zero would be permanent and is always
    /// refused.
    pub lease_secs: Option<u32>,
    /// The target is on the protected list. Anything but a known no refuses.
    pub target_protected: Fact,
    /// The target is on the site's list for this class.
    pub target_eligible: Fact,
    /// [`crate::readiness::ReadinessReport::is_current`] for this very proposal.
    pub readiness_gate_passed: Fact,
    /// The line judged the case's current evidence digest.
    pub evidence_digest_matches: Fact,
    /// Everything in [`ScenarioPlaybook::required_corroboration`] holds.
    pub corroboration_met: Fact,
    /// Everything in [`ScenarioPlaybook::lookalike_disqualifiers`] was ruled out.
    pub lookalikes_ruled_out: Fact,
    /// The only evidence is an unauthenticated network sighting. Anything but a known no refuses.
    pub single_unauthenticated_flow_only: Fact,
    /// Two different models agree on this class, on this evidence.
    pub two_models_agree: Fact,
    /// The target is under an active lease (needed to collect evidence).
    pub under_active_lease: Fact,
    /// The fix's undo has been tested on this target (needed for a fix).
    pub undo_tested: Fact,
    /// The owner armed line 4.
    pub yolo_armed_by_owner: Fact,
    /// The owner's answer. A no refuses everything; a yes ends the wait and nothing more.
    pub owner: OwnerAnswer,
    /// The owner's window ([`ScenarioPlaybook::owner_wait_secs`]) has passed, on line 3 or 4.
    pub owner_window_elapsed: Fact,
}

/// Why a proposal was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefusalReason {
    /// The catalogue has no such scenario.
    UnknownScenario,
    /// The owner said no.
    OwnerDenied,
    /// The target is protected, or that is not known.
    ProtectedTarget,
    /// The line did not judge the current evidence.
    EvidenceDigestMismatch,
    /// This line may not name this action here.
    ActionNotPermitted,
    /// The severity is below the floor, or not known.
    SeverityBelowFloor,
    /// It would not end by itself, or its undo is not tested.
    MissingExpiryOrUndo,
    /// It would last less than the class's shortest effect.
    LeaseTooShort,
    /// It would last longer than the scenario or the class allows.
    LeaseTooLong,
    /// Nothing but an unauthenticated network sighting supports it.
    SingleUnauthenticatedFlow,
    /// The readiness gate did not pass.
    ReadinessGateNotPassed,
    /// There is no active lease to collect evidence under.
    NoActiveLease,
    /// The target is not on the site's list.
    TargetNotEligible,
    /// The corroboration is missing.
    CorroborationMissing,
    /// A harmless lookalike was not ruled out.
    LookalikeNotRuledOut,
    /// Two models do not agree.
    NoTwoModelAgreement,
    /// The site switched this scenario off ([`custom`]). [`evaluate_proposal`] never says so.
    ScenarioDisabledByOverride,
}

impl RefusalReason {
    /// Stable code.
    pub const fn code(self) -> &'static str {
        match self {
            RefusalReason::UnknownScenario => "unknown_scenario",
            RefusalReason::OwnerDenied => "owner_denied",
            RefusalReason::ProtectedTarget => "protected_target",
            RefusalReason::EvidenceDigestMismatch => "evidence_digest_mismatch",
            RefusalReason::ActionNotPermitted => "action_not_permitted",
            RefusalReason::SeverityBelowFloor => "severity_below_floor",
            RefusalReason::MissingExpiryOrUndo => "missing_expiry_or_undo",
            RefusalReason::LeaseTooShort => "lease_too_short",
            RefusalReason::LeaseTooLong => "lease_too_long",
            RefusalReason::SingleUnauthenticatedFlow => "single_unauthenticated_flow",
            RefusalReason::ReadinessGateNotPassed => "readiness_gate_not_passed",
            RefusalReason::NoActiveLease => "no_active_lease",
            RefusalReason::TargetNotEligible => "target_not_eligible",
            RefusalReason::CorroborationMissing => "corroboration_missing",
            RefusalReason::LookalikeNotRuledOut => "lookalike_not_ruled_out",
            RefusalReason::NoTwoModelAgreement => "no_two_model_agreement",
            RefusalReason::ScenarioDisabledByOverride => "scenario_disabled_by_override",
        }
    }
}

/// The answer. None of them is an approval ([module documentation](self)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProposalVerdict {
    /// The scenario does not stop it and no wait for the owner is left: it may run now. Every
    /// later gate still applies.
    PermittedForExecution,
    /// It may be shown as a proposal. The proposer may not act.
    PermittedForProposalOnly,
    /// It needs the owner: to approve it through the ordinary path or, where it may run without
    /// them, to answer or let the window pass.
    RequiresHumanApproval,
    /// No.
    Refused {
        /// Why.
        reason: RefusalReason,
    },
}

/// Check one proposal against its scenario. Pure, and refuses on anything not known.
///
/// The order is fixed: what stops every line, then line 2's answer, then what stops acting, then
/// what lines 3 and 4 may do, which is the same but for arming. The first reason found is the one
/// given.
pub fn evaluate_proposal(req: &ActionProposalCheck) -> ProposalVerdict {
    match refusal(req) {
        Err(reason) => ProposalVerdict::Refused { reason },
        Ok(verdict) => verdict,
    }
}

fn refusal(req: &ActionProposalCheck) -> Result<ProposalVerdict, RefusalReason> {
    use RefusalReason as R;
    let need = |holds: bool, reason: R| if holds { Ok(()) } else { Err(reason) };
    let class = req.action;
    let rules = class.rules();
    let changes_target = class != ActionClass::CollectEvidence;
    let playbook = by_id(req.scenario).ok_or(R::UnknownScenario)?;

    // What stops every line.
    need(req.owner != OwnerAnswer::Deny, R::OwnerDenied)?;
    need(req.target_protected.is_no(), R::ProtectedTarget)?;
    need(req.evidence_digest_matches.is_yes(), R::EvidenceDigestMismatch)?;
    need(playbook.permitted(req.line).contains(&class), R::ActionNotPermitted)?;
    let severe = req.severity.is_some_and(|s| s >= playbook.severity_floor);
    need(severe && (!rules.needs_critical || req.severity == Some(Severity::Critical)), R::SeverityBelowFloor)?;
    match req.lease_secs {
        Some(0) => return Err(R::MissingExpiryOrUndo),
        None if rules.max_seconds > 0 => return Err(R::MissingExpiryOrUndo),
        None => {}
        // The cap of a class with no timed effect is zero, so any time asked of it is too long.
        Some(secs) => {
            need(secs <= playbook.lease_cap_secs(req.line, class), R::LeaseTooLong)?;
            need(secs >= rules.min_seconds, R::LeaseTooShort)?;
        }
    }
    need(class != ActionClass::ExactUndoFix || req.undo_tested.is_yes(), R::MissingExpiryOrUndo)?;
    need(!changes_target || req.single_unauthenticated_flow_only.is_no(), R::SingleUnauthenticatedFlow)?;

    // Line 2 never acts, so it needs nothing that only acting needs.
    if req.line == ResponseLine::Line2Investigator {
        return Ok(ProposalVerdict::PermittedForProposalOnly);
    }

    // What stops acting, and asking the owner to.
    need(req.readiness_gate_passed.is_yes(), R::ReadinessGateNotPassed)?;
    need(req.target_eligible.is_yes(), R::TargetNotEligible)?;
    need(changes_target || req.under_active_lease.is_yes(), R::NoActiveLease)?;
    if changes_target {
        need(req.corroboration_met.is_yes(), R::CorroborationMissing)?;
        need(req.lookalikes_ruled_out.is_yes(), R::LookalikeNotRuledOut)?;
    }

    // Lines 3 and 4 alike, so that line 4 is never the looser one. Arming line 4 replaces neither
    // the second model nor the owner's window.
    need(rules.agreeing_models < 2 || req.two_models_agree.is_yes(), R::NoTwoModelAgreement)?;
    let waited =
        playbook.owner_wait_secs(class) == 0 || req.owner == OwnerAnswer::Approve || req.owner_window_elapsed.is_yes();
    let armed = req.line != ResponseLine::Line4AutonomousYolo || req.yolo_armed_by_owner.is_yes();
    Ok(if playbook.may_execute(req.line, class) && waited && armed {
        ProposalVerdict::PermittedForExecution
    } else {
        ProposalVerdict::RequiresHumanApproval
    })
}
