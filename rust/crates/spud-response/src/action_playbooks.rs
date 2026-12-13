//! Deterministic action playbooks (`spudguard.action-playbooks.v1`) and the bounded Line 3 tool
//! verbs usable on a quarantined machine.
//!
//! [`evaluate_action_playbook`] is pure: no I/O, no clock of its own, no signature. It turns a
//! playbook, the evidence for one case and the site's configuration into a
//! [`PlaybookDecision`]. The checks run in a fixed order and every one can only narrow:
//!
//! 1. the owner ruled the case safe;
//! 2. the playbook is disabled or malformed;
//! 3. the site is in `Trial`;
//! 4. the emergency stop is on;
//! 5. the evidence is not positive enough;
//! 6. the case's host is protected infrastructure;
//! 7. the host is not allowlisted (or the configuration does not validate);
//! 8. the allowlisted entry's own address or guest is protected;
//! 9. a quarantine has no permitted, enabled network host that keeps the manager reachable;
//! 10. steps and Line 3 verbs are cut to what the host's entry allows (never raised);
//! 11. the circuit breaker is full;
//! 12. `Learning` only simulates;
//! 13. `Live` executes.
//!
//! A decision to execute still goes through the response engine, its admission, leases and
//! receipts; this module grants no authority of its own.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use spud_proto::types::Severity;

use crate::allowlist::{
    ActionCircuitBreaker, AllowedActionHost, HostActionAllowlist, HostActionPermission, ProtectedInfrastructure,
    SiteOperatingMode, is_special_ip,
};
use crate::network_host::{
    DEFAULT_QUARANTINE_LEASE_SECS, MAX_QUARANTINE_LEASE_SECS, MIN_QUARANTINE_LEASE_SECS, NetworkHostConfig,
    NetworkHostKind, NetworkHostsConfig, is_display_text, is_id_slug,
};

/// Schema tag of a playbook pack.
pub const ACTION_PLAYBOOKS_SCHEMA: &str = "spudguard.action-playbooks.v1";

/// Longest tool-verb argument.
const MAX_TARGET_ARG_LEN: usize = 256;
/// Characters never allowed in a tool-verb argument.
const FORBIDDEN_ARG_CHARS: [char; 22] = [
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\n', '\r', '\0', '\\', '\'', '"', '*', '?', '[', ']', '{', '}', '~',
];
/// Paths no file verb may name (the path itself or anything under it).
const PROTECTED_PATHS: [&str; 8] = [
    "/boot",
    "/etc/ssh",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/spudguard",
    "/usr/local/libexec/spudguard",
    "/var/lib/spudguard",
];
/// Pseudo-filesystems no file may be moved out of.
const PSEUDO_FS_PATHS: [&str; 4] = ["/proc", "/sys", "/dev", "/run"];
/// Unit suffixes a repair may stop. Anything else (targets, mounts, slices…) is refused.
const STOPPABLE_UNIT_SUFFIXES: [&str; 4] = [".service", ".timer", ".socket", ".path"];
/// Every unit suffix systemd knows, for read-only inspection.
const ALL_UNIT_SUFFIXES: [&str; 11] = [
    ".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount", ".swap", ".slice", ".scope", ".device",
];
/// Highest Linux pid.
const MAX_PID: u32 = 4_194_304;

/// A bounded tool Line 3 may run on a machine. Read-only verbs inspect; repair verbs change the
/// machine, only inside an active quarantine and only after an exact-undo snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineToolVerb {
    /// List listening sockets. Argument: `all` or a port.
    InspectListeningPorts,
    /// Show systemd units. Argument: `all` or a unit name.
    InspectSystemdUnits,
    /// List recent changes under a directory. Argument: an absolute path.
    InspectRecentFileChanges,
    /// Hash one file. Argument: an absolute path.
    CheckFileSha256,
    /// List active connections. Argument: `all` or an address.
    InspectActiveConnections,
    /// Show the process tree. Argument: `all` or a pid.
    InspectProcessTree,
    /// Read the end of the journal. Argument: `system` or a unit name.
    ReadJournalTail,
    /// Stop and disable one unit. Argument: a unit name that is not protected.
    StopAndDisableUnit,
    /// Move one file into quarantine, keeping a backup. Argument: an absolute path, not protected.
    QuarantineFileWithBackup,
    /// Block one external address on the machine. Argument: a public address.
    BlockRemoteIp,
    /// Restore an earlier repair from its exact-undo snapshot. Argument: the snapshot id.
    ExactUndoRepair,
}

impl QuarantineToolVerb {
    /// Every verb, read-only first.
    pub const ALL: [QuarantineToolVerb; 11] = [
        QuarantineToolVerb::InspectListeningPorts,
        QuarantineToolVerb::InspectSystemdUnits,
        QuarantineToolVerb::InspectRecentFileChanges,
        QuarantineToolVerb::CheckFileSha256,
        QuarantineToolVerb::InspectActiveConnections,
        QuarantineToolVerb::InspectProcessTree,
        QuarantineToolVerb::ReadJournalTail,
        QuarantineToolVerb::StopAndDisableUnit,
        QuarantineToolVerb::QuarantineFileWithBackup,
        QuarantineToolVerb::BlockRemoteIp,
        QuarantineToolVerb::ExactUndoRepair,
    ];

    /// The read-only verbs.
    pub const READ_ONLY: [QuarantineToolVerb; 7] = [
        QuarantineToolVerb::InspectListeningPorts,
        QuarantineToolVerb::InspectSystemdUnits,
        QuarantineToolVerb::InspectRecentFileChanges,
        QuarantineToolVerb::CheckFileSha256,
        QuarantineToolVerb::InspectActiveConnections,
        QuarantineToolVerb::InspectProcessTree,
        QuarantineToolVerb::ReadJournalTail,
    ];

    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            QuarantineToolVerb::InspectListeningPorts => "inspect_listening_ports",
            QuarantineToolVerb::InspectSystemdUnits => "inspect_systemd_units",
            QuarantineToolVerb::InspectRecentFileChanges => "inspect_recent_file_changes",
            QuarantineToolVerb::CheckFileSha256 => "check_file_sha256",
            QuarantineToolVerb::InspectActiveConnections => "inspect_active_connections",
            QuarantineToolVerb::InspectProcessTree => "inspect_process_tree",
            QuarantineToolVerb::ReadJournalTail => "read_journal_tail",
            QuarantineToolVerb::StopAndDisableUnit => "stop_and_disable_unit",
            QuarantineToolVerb::QuarantineFileWithBackup => "quarantine_file_with_backup",
            QuarantineToolVerb::BlockRemoteIp => "block_remote_ip",
            QuarantineToolVerb::ExactUndoRepair => "exact_undo_repair",
        }
    }

    /// Human label.
    pub fn label(self) -> &'static str {
        match self {
            QuarantineToolVerb::InspectListeningPorts => "Inspect listening ports",
            QuarantineToolVerb::InspectSystemdUnits => "Inspect systemd units",
            QuarantineToolVerb::InspectRecentFileChanges => "Inspect recent file changes",
            QuarantineToolVerb::CheckFileSha256 => "Check a file's SHA-256",
            QuarantineToolVerb::InspectActiveConnections => "Inspect active connections",
            QuarantineToolVerb::InspectProcessTree => "Inspect the process tree",
            QuarantineToolVerb::ReadJournalTail => "Read the journal tail",
            QuarantineToolVerb::StopAndDisableUnit => "Stop and disable a unit",
            QuarantineToolVerb::QuarantineFileWithBackup => "Quarantine a file (with backup)",
            QuarantineToolVerb::BlockRemoteIp => "Block a remote address",
            QuarantineToolVerb::ExactUndoRepair => "Undo a repair exactly",
        }
    }

    /// Parse a [`code`](Self::code). Exact match only.
    pub fn parse(code: &str) -> Option<QuarantineToolVerb> {
        QuarantineToolVerb::ALL.into_iter().find(|v| v.code() == code)
    }

    /// Whether the verb only reads.
    pub fn is_read_only(self) -> bool {
        QuarantineToolVerb::READ_ONLY.contains(&self)
    }

    /// Whether the verb may run only inside an active quarantine (every repair verb).
    pub fn requires_quarantine(self) -> bool {
        !self.is_read_only()
    }

    /// Whether an exact-undo snapshot must be taken before the verb runs (every repair verb,
    /// the undo included, so an undo can itself be undone).
    pub fn requires_undo_snapshot(self) -> bool {
        !self.is_read_only()
    }

    /// The Line 3 permission this verb falls under.
    pub fn required_permission(self) -> HostActionPermission {
        if self.is_read_only() {
            HostActionPermission::Line3QuarantineInspect
        } else {
            HostActionPermission::Line3QuarantineRepair
        }
    }

    /// Whether a host entry's permissions allow this verb. [`QuarantineToolVerb::BlockRemoteIp`]
    /// needs [`HostActionPermission::BlockRemoteIp`] as well as the repair permission.
    pub fn permitted_by(self, permissions: &[HostActionPermission]) -> bool {
        permissions.contains(&self.required_permission())
            && (self != QuarantineToolVerb::BlockRemoteIp || permissions.contains(&HostActionPermission::BlockRemoteIp))
    }

    /// Check the verb's one argument. Fails closed with a stable reason code.
    pub fn validate_target_arg(self, arg: &str) -> Result<(), &'static str> {
        if arg.is_empty() {
            return Err("target_arg_empty");
        }
        if arg.len() > MAX_TARGET_ARG_LEN {
            return Err("target_arg_too_long");
        }
        if arg.chars().any(|c| c.is_control() || FORBIDDEN_ARG_CHARS.contains(&c)) {
            return Err("target_arg_forbidden_char");
        }
        if arg.chars().any(char::is_whitespace) {
            return Err("target_arg_forbidden_char");
        }
        if arg.starts_with('-') {
            return Err("target_arg_option_like");
        }
        match self {
            QuarantineToolVerb::InspectListeningPorts => {
                if arg == "all" || (arg.parse::<u16>().is_ok_and(|p| p != 0) && !arg.starts_with('+')) {
                    Ok(())
                } else {
                    Err("port_invalid")
                }
            }
            QuarantineToolVerb::InspectProcessTree => {
                if arg == "all" || (arg.parse::<u32>().is_ok_and(|p| (1..=MAX_PID).contains(&p)) && !arg.starts_with('+')) {
                    Ok(())
                } else {
                    Err("pid_invalid")
                }
            }
            QuarantineToolVerb::InspectActiveConnections => {
                if arg == "all" || arg.parse::<IpAddr>().is_ok() { Ok(()) } else { Err("ip_invalid") }
            }
            QuarantineToolVerb::InspectSystemdUnits => {
                if arg == "all" {
                    return Ok(());
                }
                check_unit_name(arg, &ALL_UNIT_SUFFIXES)
            }
            QuarantineToolVerb::ReadJournalTail => {
                if arg == "system" {
                    return Ok(());
                }
                check_unit_name(arg, &ALL_UNIT_SUFFIXES)
            }
            QuarantineToolVerb::StopAndDisableUnit => {
                check_unit_name(arg, &STOPPABLE_UNIT_SUFFIXES)?;
                if is_protected_unit(arg) {
                    return Err("protected_unit");
                }
                Ok(())
            }
            QuarantineToolVerb::InspectRecentFileChanges | QuarantineToolVerb::CheckFileSha256 => check_path(arg),
            QuarantineToolVerb::QuarantineFileWithBackup => {
                check_path(arg)?;
                if under_any(arg, &PSEUDO_FS_PATHS) {
                    return Err("protected_path");
                }
                // A file, never a top-level directory such as `/usr` or `/etc`.
                if arg.matches('/').count() < 2 || arg.ends_with('/') {
                    return Err("path_too_broad");
                }
                Ok(())
            }
            QuarantineToolVerb::BlockRemoteIp => {
                let ip: IpAddr = arg.parse().map_err(|_| "ip_invalid")?;
                if is_special_ip(ip) {
                    return Err("ip_loopback_or_special");
                }
                if is_private_or_infrastructure_ip(ip) {
                    return Err("ip_private_or_infrastructure");
                }
                Ok(())
            }
            QuarantineToolVerb::ExactUndoRepair => {
                if is_id_slug(arg) { Ok(()) } else { Err("undo_snapshot_id_invalid") }
            }
        }
    }
}

/// One step of a playbook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookStepKind {
    /// Isolate the machine through its bound network host.
    QuarantineViaNetworkHost,
    /// Pull a bounded black-box forensic snapshot.
    CaptureBlackboxForensics,
    /// Block the remote attacker's address.
    BlockRemoteAttackerIp,
    /// Line 3 read-only inspection.
    Line3QuarantineInspect,
    /// Line 3 bounded reversible repair, exact-undo snapshot first.
    Line3QuarantineRepair,
    /// Hold until the owner releases or the lease ends.
    AwaitOwnerOrTtlRelease,
}

impl PlaybookStepKind {
    /// The host permission this step needs. `AwaitOwnerOrTtlRelease` needs none of its own: it is
    /// kept only beside a quarantine.
    pub fn required_permission(self) -> Option<HostActionPermission> {
        match self {
            PlaybookStepKind::QuarantineViaNetworkHost => Some(HostActionPermission::Quarantine),
            PlaybookStepKind::CaptureBlackboxForensics => Some(HostActionPermission::CollectEvidence),
            PlaybookStepKind::BlockRemoteAttackerIp => Some(HostActionPermission::BlockRemoteIp),
            PlaybookStepKind::Line3QuarantineInspect => Some(HostActionPermission::Line3QuarantineInspect),
            PlaybookStepKind::Line3QuarantineRepair => Some(HostActionPermission::Line3QuarantineRepair),
            PlaybookStepKind::AwaitOwnerOrTtlRelease => None,
        }
    }
}

/// One deterministic playbook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionPlaybook {
    /// Slug id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// One-line description.
    pub summary: String,
    /// Whether the playbook may be used.
    pub enabled: bool,
    /// Lowest severity acted on.
    pub min_severity: Severity,
    /// Fewest corroborating signals (at least 1).
    pub min_corroborated_signals: u8,
    /// When `true`, a model must have confirmed the attack or the sensor must be high-confidence.
    #[serde(default = "default_true")]
    pub require_ai_or_high_confidence: bool,
    /// When non-empty, at least one must be among the case's positive tags.
    #[serde(default)]
    pub trigger_tags: Vec<String>,
    /// The steps, in order.
    pub steps: Vec<PlaybookStepKind>,
    /// The Line 3 verbs the playbook offers.
    #[serde(default)]
    pub allowed_line3_verbs: Vec<QuarantineToolVerb>,
    /// Lease, `MIN_QUARANTINE_LEASE_SECS..=MAX_QUARANTINE_LEASE_SECS`.
    pub default_lease_secs: u32,
}

fn default_true() -> bool {
    true
}

impl ActionPlaybook {
    /// Whether the playbook quarantines.
    pub fn quarantines(&self) -> bool {
        self.steps.contains(&PlaybookStepKind::QuarantineViaNetworkHost)
    }

    /// Whether the playbook isolates a host or lets Line 3 change it: such a playbook needs at
    /// least two corroborated signals, named trigger tags, and an AI-confirmed or
    /// high-confidence finding, and never acts on a case without a positive attack tag.
    pub fn isolates_or_repairs(&self) -> bool {
        self.quarantines() || self.steps.contains(&PlaybookStepKind::Line3QuarantineRepair)
    }

    /// Check the playbook's own coherence.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_id_slug(&self.id) {
            return Err("playbook_id_invalid");
        }
        if !is_display_text(&self.name, 1, 64) || !is_display_text(&self.summary, 0, 240) {
            return Err("playbook_text_invalid");
        }
        if self.min_corroborated_signals == 0 {
            return Err("min_signals_zero");
        }
        if self.trigger_tags.len() > 16 || !self.trigger_tags.iter().all(|t| is_id_slug(t)) {
            return Err("trigger_tags_invalid");
        }
        if self.steps.is_empty() {
            return Err("steps_empty");
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self.steps.iter().all(|s| seen.insert(*s)) {
            return Err("duplicate_step");
        }
        let mut seen_verbs = std::collections::BTreeSet::new();
        if !self.allowed_line3_verbs.iter().all(|v| seen_verbs.insert(*v)) {
            return Err("duplicate_verb");
        }
        let quarantines = self.quarantines();
        let has = |s: PlaybookStepKind| self.steps.contains(&s);
        if has(PlaybookStepKind::Line3QuarantineRepair) && !quarantines {
            return Err("repair_requires_quarantine");
        }
        if has(PlaybookStepKind::AwaitOwnerOrTtlRelease) != quarantines {
            return Err("release_step_mismatch");
        }
        for verb in &self.allowed_line3_verbs {
            let step = if verb.is_read_only() {
                PlaybookStepKind::Line3QuarantineInspect
            } else {
                PlaybookStepKind::Line3QuarantineRepair
            };
            if !has(step) {
                return Err("verb_without_step");
            }
        }
        if self.isolates_or_repairs() {
            if self.min_corroborated_signals < 2 {
                return Err("quarantine_min_signals_too_low");
            }
            if self.trigger_tags.is_empty() {
                return Err("quarantine_trigger_tags_required");
            }
            if !self.require_ai_or_high_confidence {
                return Err("quarantine_requires_ai_or_high_confidence");
            }
        }
        if !(MIN_QUARANTINE_LEASE_SECS..=MAX_QUARANTINE_LEASE_SECS).contains(&self.default_lease_secs) {
            return Err("lease_out_of_range");
        }
        Ok(())
    }
}

/// The four built-in playbooks.
pub fn builtin_action_playbooks() -> Vec<ActionPlaybook> {
    use PlaybookStepKind as S;
    use QuarantineToolVerb as V;
    let tags = |t: &[&str]| t.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    vec![
        ActionPlaybook {
            id: "quarantine_and_line3_inspect".to_owned(),
            name: "Quarantine and inspect".to_owned(),
            summary: "Isolate the host, capture black-box evidence, let Line 3 inspect read-only, then release by owner or lease."
                .to_owned(),
            enabled: true,
            min_severity: Severity::High,
            min_corroborated_signals: 2,
            require_ai_or_high_confidence: true,
            trigger_tags: tags(&["malware_exec", "c2_beacon", "credential_access", "privilege_escalation"]),
            steps: vec![
                S::QuarantineViaNetworkHost,
                S::CaptureBlackboxForensics,
                S::Line3QuarantineInspect,
                S::AwaitOwnerOrTtlRelease,
            ],
            allowed_line3_verbs: QuarantineToolVerb::READ_ONLY.to_vec(),
            default_lease_secs: DEFAULT_QUARANTINE_LEASE_SECS,
        },
        ActionPlaybook {
            id: "persistence_quarantine_and_repair".to_owned(),
            name: "Quarantine and repair persistence".to_owned(),
            summary: "Isolate the host, capture evidence, let Line 3 inspect and make bounded reversible repairs with exact undo."
                .to_owned(),
            enabled: true,
            min_severity: Severity::High,
            min_corroborated_signals: 2,
            require_ai_or_high_confidence: true,
            trigger_tags: tags(&["persistence", "malware_exec"]),
            steps: vec![
                S::QuarantineViaNetworkHost,
                S::CaptureBlackboxForensics,
                S::Line3QuarantineInspect,
                S::Line3QuarantineRepair,
                S::AwaitOwnerOrTtlRelease,
            ],
            allowed_line3_verbs: vec![
                V::InspectListeningPorts,
                V::InspectSystemdUnits,
                V::InspectRecentFileChanges,
                V::CheckFileSha256,
                V::InspectActiveConnections,
                V::InspectProcessTree,
                V::ReadJournalTail,
                V::StopAndDisableUnit,
                V::QuarantineFileWithBackup,
                V::ExactUndoRepair,
            ],
            default_lease_secs: DEFAULT_QUARANTINE_LEASE_SECS,
        },
        ActionPlaybook {
            id: "lateral_movement_quarantine".to_owned(),
            name: "Quarantine lateral movement".to_owned(),
            summary: "Isolate the host, capture evidence, block the remote attacker address, let Line 3 inspect read-only."
                .to_owned(),
            enabled: true,
            min_severity: Severity::High,
            min_corroborated_signals: 2,
            require_ai_or_high_confidence: true,
            trigger_tags: tags(&["lateral_movement", "c2_beacon"]),
            steps: vec![
                S::QuarantineViaNetworkHost,
                S::CaptureBlackboxForensics,
                S::BlockRemoteAttackerIp,
                S::Line3QuarantineInspect,
                S::AwaitOwnerOrTtlRelease,
            ],
            allowed_line3_verbs: QuarantineToolVerb::READ_ONLY.to_vec(),
            default_lease_secs: DEFAULT_QUARANTINE_LEASE_SECS,
        },
        ActionPlaybook {
            id: "forensic_capture_only".to_owned(),
            name: "Forensic capture only".to_owned(),
            summary: "Capture black-box evidence and let Line 3 inspect read-only. No quarantine.".to_owned(),
            enabled: true,
            min_severity: Severity::Medium,
            min_corroborated_signals: 1,
            require_ai_or_high_confidence: true,
            trigger_tags: Vec::new(),
            steps: vec![S::CaptureBlackboxForensics, S::Line3QuarantineInspect],
            allowed_line3_verbs: QuarantineToolVerb::READ_ONLY.to_vec(),
            default_lease_secs: DEFAULT_QUARANTINE_LEASE_SECS,
        },
    ]
}

/// What is known about one case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttackEvidence {
    /// The case.
    pub case_id: String,
    /// The sensor host the case is about.
    pub host_id: String,
    /// The case's severity.
    pub severity: Severity,
    /// Independent signals that agree.
    pub corroborated_signals: u8,
    /// Positive attack tags.
    pub positive_tags: Vec<String>,
    /// Line 2 or Line 3 confirmed suspicious or attack. Never `true` for a case ruled safe or routine.
    pub ai_confirmed_attack: bool,
    /// The sensor's own signal is high-confidence.
    pub high_confidence_sensor: bool,
    /// The owner ruled the case safe. Always suppresses.
    pub owner_ruled_safe: bool,
    /// The remote attacker's address, if known.
    pub remote_attacker_ip: Option<IpAddr>,
}

/// What a playbook would do on one host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedAction {
    /// The playbook.
    pub playbook_id: String,
    /// The host acted on.
    pub host_id: String,
    /// The network host that isolates it (empty when the plan does not quarantine).
    pub network_host_id: String,
    /// The lease: the smallest of the playbook's, the host's and the network host's, or 0 when the
    /// plan does not quarantine.
    pub lease_secs: u32,
    /// Steps left after the host's permissions.
    pub steps: Vec<PlaybookStepKind>,
    /// Line 3 verbs left after the host's permissions.
    pub allowed_line3_verbs: Vec<QuarantineToolVerb>,
    /// The address to block, when the block step survived.
    pub remote_attacker_ip: Option<IpAddr>,
    /// Whether the quarantine waits for the owner rather than ending with its lease.
    pub require_owner_release: bool,
}

impl PlannedAction {
    /// Whether the plan quarantines.
    pub fn quarantines(&self) -> bool {
        self.steps.contains(&PlaybookStepKind::QuarantineViaNetworkHost)
    }
}

/// The outcome of [`evaluate_action_playbook`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaybookDecision {
    /// Nothing happens, for this reason.
    Suppressed {
        /// Stable reason code.
        reason: &'static str,
    },
    /// `Learning`: what would have run. Never executed.
    DryRunWouldAct(PlannedAction),
    /// `Live`: hand to the response engine.
    Execute(PlannedAction),
}

impl PlaybookDecision {
    fn suppressed(reason: &'static str) -> Self {
        PlaybookDecision::Suppressed { reason }
    }
}

/// Decide what one playbook does for one case. Pure; the checks run in the order the module
/// documentation lists, and each can only narrow.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_action_playbook(
    mode: SiteOperatingMode,
    allowlist: &HostActionAllowlist,
    network_hosts: &NetworkHostsConfig,
    protected: &ProtectedInfrastructure,
    breaker: &ActionCircuitBreaker,
    now_secs: i64,
    playbook: &ActionPlaybook,
    evidence: &AttackEvidence,
) -> PlaybookDecision {
    // 1–4: the owner, the playbook, the mode, the emergency stop.
    if evidence.owner_ruled_safe {
        return PlaybookDecision::suppressed("owner_ruled_safe");
    }
    if !playbook.enabled {
        return PlaybookDecision::suppressed("playbook_disabled");
    }
    if playbook.validate().is_err() {
        return PlaybookDecision::suppressed("playbook_invalid");
    }
    if !mode.allows_dry_run_simulation() {
        return PlaybookDecision::suppressed("mode_trial");
    }
    if allowlist.emergency_stop {
        return PlaybookDecision::suppressed("emergency_stop_active");
    }

    // 5: positive attack evidence.
    if !evidence_meets(playbook, evidence) {
        return PlaybookDecision::suppressed("insufficient_attack_evidence");
    }

    // 6: the case's host, before the allowlist is even read.
    if let Some(reason) = protected.is_protected(&evidence.host_id, None, None) {
        return PlaybookDecision::suppressed(reason);
    }

    // 7: the allowlist entry (configuration that does not validate allows nothing).
    if allowlist.validate().is_err() {
        return PlaybookDecision::suppressed("allowlist_invalid");
    }
    if network_hosts.validate().is_err() {
        return PlaybookDecision::suppressed("network_hosts_invalid");
    }
    let Some(host) = allowlist.find_enabled(&evidence.host_id) else {
        return PlaybookDecision::suppressed("host_not_allowlisted");
    };

    // 8: the entry's own identities.
    if let Some(reason) = protected.is_protected(&host.host_id, host.parsed_ip(), host.proxmox_vmid) {
        return PlaybookDecision::suppressed(reason);
    }

    // 9: the quarantine's network host.
    let quarantines = playbook.quarantines();
    let mut network_host: Option<&NetworkHostConfig> = None;
    if quarantines {
        if !host.allows(HostActionPermission::Quarantine) {
            return PlaybookDecision::suppressed("host_quarantine_not_permitted");
        }
        let Some(nh) = network_hosts.find(&host.network_host_id) else {
            return PlaybookDecision::suppressed("network_host_missing");
        };
        if !nh.enabled {
            return PlaybookDecision::suppressed("network_host_disabled");
        }
        if !nh.keep_manager_access {
            return PlaybookDecision::suppressed("manager_escape_hatch_required");
        }
        if !has_target_for(nh.kind, host) {
            return PlaybookDecision::suppressed("quarantine_target_missing");
        }
        network_host = Some(nh);
    }

    // 10: cut steps and verbs to the host's permissions; never raise them.
    let remote_ip = evidence.remote_attacker_ip.filter(|ip| {
        QuarantineToolVerb::BlockRemoteIp.validate_target_arg(&ip.to_string()).is_ok()
            && protected.is_protected("", Some(*ip), None).is_none()
    });
    let steps: Vec<PlaybookStepKind> = playbook
        .steps
        .iter()
        .copied()
        .filter(|step| match step.required_permission() {
            Some(p) => host.allows(p),
            None => quarantines,
        })
        .filter(|step| *step != PlaybookStepKind::BlockRemoteAttackerIp || remote_ip.is_some())
        .collect();
    let has_step = |s: PlaybookStepKind| steps.contains(&s);
    let verbs: Vec<QuarantineToolVerb> = playbook
        .allowed_line3_verbs
        .iter()
        .copied()
        .filter(|v| v.permitted_by(&host.allowed_permissions))
        .filter(|v| {
            if v.is_read_only() {
                has_step(PlaybookStepKind::Line3QuarantineInspect)
            } else {
                has_step(PlaybookStepKind::Line3QuarantineRepair) && has_step(PlaybookStepKind::QuarantineViaNetworkHost)
            }
        })
        .collect();
    if !steps.iter().any(|s| *s != PlaybookStepKind::AwaitOwnerOrTtlRelease) {
        return PlaybookDecision::suppressed("no_permitted_steps");
    }

    // 11: the circuit breaker.
    if quarantines && !breaker.can_open(now_secs, allowlist.max_quarantines_per_hour) {
        return PlaybookDecision::suppressed("circuit_breaker_open");
    }

    let lease_secs = match network_host {
        Some(nh) => playbook
            .default_lease_secs
            .min(host.max_lease_secs)
            .min(nh.default_lease_secs)
            .clamp(MIN_QUARANTINE_LEASE_SECS, MAX_QUARANTINE_LEASE_SECS),
        None => 0,
    };
    let plan = PlannedAction {
        playbook_id: playbook.id.clone(),
        host_id: host.host_id.clone(),
        network_host_id: network_host.map(|nh| nh.id.clone()).unwrap_or_default(),
        lease_secs,
        remote_attacker_ip: if has_step(PlaybookStepKind::BlockRemoteAttackerIp) { remote_ip } else { None },
        require_owner_release: quarantines && host.require_owner_release,
        steps,
        allowed_line3_verbs: verbs,
    };

    // 12–13.
    match mode {
        SiteOperatingMode::Live => PlaybookDecision::Execute(plan),
        SiteOperatingMode::Learning => PlaybookDecision::DryRunWouldAct(plan),
        SiteOperatingMode::Trial => PlaybookDecision::suppressed("mode_trial"),
    }
}

fn evidence_meets(playbook: &ActionPlaybook, evidence: &AttackEvidence) -> bool {
    // A quarantine or repair never acts on a case without a positive attack tag.
    if playbook.isolates_or_repairs() && !evidence.positive_tags.iter().any(|t| !t.trim().is_empty()) {
        return false;
    }
    if evidence.severity < playbook.min_severity
        || evidence.corroborated_signals < playbook.min_corroborated_signals.max(1)
    {
        return false;
    }
    if !playbook.trigger_tags.is_empty()
        && !playbook
            .trigger_tags
            .iter()
            .any(|t| evidence.positive_tags.iter().any(|e| e.trim().eq_ignore_ascii_case(t)))
    {
        return false;
    }
    !playbook.require_ai_or_high_confidence || evidence.ai_confirmed_attack || evidence.high_confidence_sensor
}

/// Whether the entry names what this kind of network host needs to isolate the machine.
fn has_target_for(kind: NetworkHostKind, host: &AllowedActionHost) -> bool {
    match kind {
        NetworkHostKind::Proxmox => host.proxmox_vmid.is_some(),
        NetworkHostKind::Unifi => host.target_mac.is_some() || host.parsed_ip().is_some(),
        NetworkHostKind::Webhook => {
            host.target_mac.is_some() || host.parsed_ip().is_some() || host.proxmox_vmid.is_some()
        }
        NetworkHostKind::Opnsense
        | NetworkHostKind::Pfsense
        | NetworkHostKind::Mikrotik
        | NetworkHostKind::Openwrt
        | NetworkHostKind::LinuxNftables => host.parsed_ip().is_some(),
    }
}

/// An absolute path with no `.`/`..` or empty components, not under a protected path.
fn check_path(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("path_not_absolute");
    }
    let body = path.strip_suffix('/').unwrap_or(path);
    if !body.is_empty() && body.split('/').skip(1).any(|c| c.is_empty() || c == "." || c == "..") {
        return Err("path_traversal");
    }
    if path.contains("..") {
        return Err("path_traversal");
    }
    if under_any(path, &PROTECTED_PATHS) {
        return Err("protected_path");
    }
    Ok(())
}

fn under_any(path: &str, roots: &[&str]) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    roots
        .iter()
        .any(|root| path == *root || path.strip_prefix(root).is_some_and(|rest| rest.starts_with('/')))
}

/// A systemd unit name with one of `suffixes` or none (meaning `.service`).
fn check_unit_name(name: &str, suffixes: &[&str]) -> Result<(), &'static str> {
    if name.len() > MAX_TARGET_ARG_LEN
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-'))
        || name.starts_with(['.', '@'])
        || name.contains("..")
    {
        return Err("unit_name_invalid");
    }
    match name.rfind('.') {
        None => Ok(()),
        Some(i) => {
            let suffix = name.get(i..).unwrap_or_default();
            if suffixes.contains(&suffix) && i > 0 { Ok(()) } else { Err("unit_name_invalid") }
        }
    }
}

/// `ssh`, `sshd`, `systemd*`, `network*`, `spud*`, `nftables`, `pve*`, `dbus`, `init` and their
/// template instances.
fn is_protected_unit(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = lower.split(['@', '.']).next().unwrap_or_default();
    matches!(base, "ssh" | "sshd" | "nftables" | "dbus" | "init" | "")
        || base.starts_with("systemd")
        || base.starts_with("network")
        || base.starts_with("spud")
        || base.starts_with("pve")
}

/// Private, link-local, shared (CGNAT), reserved and benchmark ranges: never a remote attacker
/// address SpudGuard may block, since blocking them can cut the site's own infrastructure.
fn is_private_or_infrastructure_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments().first().copied().unwrap_or_default();
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests;
