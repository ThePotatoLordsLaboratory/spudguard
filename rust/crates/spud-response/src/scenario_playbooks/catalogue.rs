//! The catalogue: one entry per scenario. Data only; what it means and what limits it are in
//! [`super`]. The tests hold every entry to the rules below, so an entry that breaks one does
//! not ship:
//!
//! - every signal is a code the project's own detectors use, and leads to one scenario only;
//! - line 2 may name every class that line 3 or 4 may pass, so that two models can agree on it;
//! - line 4 names no class that always needs the owner and none that line 3 may not pass, and
//!   lasts no longer than line 3;
//! - no line 4 begins by collecting evidence: that needs a lease, and a new incident has none;
//! - an entry whose only evidence can come from the network, or whose harmless lookalikes are
//!   common, is at most [`YoloMode::AutonomousCollectAndStage`].
//!
//! Text is for a model and for the owner: plain sentences, no machine, address or account.

use super::ActionClass::{BlockAddress, CollectEvidence, ExactUndoFix, IsolateGuest, RestrictGuest};
use super::StepPhase::{Collect, Contain, ExpireOrRelease, Recover, Stage, Verify};
use super::YoloMode::{AutonomousCollectAndStage, AutonomousReversible, HumanApprovalRequired};
use super::{
    ActionClass, HardStop, Line2Guidance, Line3Guidance, Line4YoloGuidance, PlaybookStep, ScenarioId, ScenarioPlaybook,
    StepPhase, YoloMode,
};
use crate::auto;
use spud_proto::types::Severity;

/// Line 4's longest effect: the fifteen minutes of an address block, and of the first guest the
/// site makes eligible (`docs/STANDING-DEFAULTS.md`, OD-26).
const YOLO_SECS: u32 = auto::BLOCK_ADDRESS.max_seconds;
/// Line 3's longest effect on a guest.
const LEASE_SECS: u32 = auto::RESTRICT_GUEST.max_seconds;
/// How long the owner has to answer before line 3 may restrict, or where it could isolate.
const RESTRICT_WAIT: u32 = 600;
const ISOLATE_WAIT: u32 = 900;

const fn line2(
    may_propose: &'static [ActionClass],
    checks: &'static [&'static str],
    required_citations: &'static [&'static str],
) -> Line2Guidance {
    Line2Guidance { checks, required_citations, may_propose, can_execute: false }
}

/// Line 3 for a guest action, or for anything that waits for the owner.
const fn line3(
    permitted: &'static [ActionClass],
    owner_window_secs: u32,
    checks: &'static [&'static str],
) -> Line3Guidance {
    Line3Guidance {
        checks,
        permitted,
        max_lease_secs: LEASE_SECS,
        owner_window_secs,
        requires_rollback_verification: true,
    }
}

const fn line4(
    mode: YoloMode,
    permitted: &'static [ActionClass],
    ordered_steps: &'static [PlaybookStep],
    post_action_recovery: &'static [&'static str],
) -> Line4YoloGuidance {
    Line4YoloGuidance {
        mode,
        requires_owner_arming: true,
        requires_readiness_gate: true,
        ordered_steps,
        permitted,
        max_lease_secs: YOLO_SECS,
        hard_stops: &HardStop::ALL,
        post_action_recovery,
    }
}

const fn step(phase: StepPhase, action: Option<ActionClass>, says: &'static str) -> PlaybookStep {
    PlaybookStep { phase, action, says }
}

const CONTAIN_RESTRICT: PlaybookStep =
    step(Contain, Some(RestrictGuest), "Restrict this one guest, for at most fifteen minutes.");
const COLLECT: PlaybookStep =
    step(Collect, Some(CollectEvidence), "Run the fixed read-only probe under the active lease, before it ends.");
const COLLECT_IF_LEASED: PlaybookStep = step(
    Collect,
    Some(CollectEvidence),
    "If an active lease already exists on this guest, run the fixed read-only probe; otherwise stage the containment proposal for owner approval first.",
);
const READ_BACK: PlaybookStep =
    step(Verify, None, "Read back what is in force. If it is not exactly what was asked, release it.");
const EXPIRE: PlaybookStep =
    step(ExpireOrRelease, None, "Let it expire, or release early if the threat ended. Never extend it.");
const RECOVER: PlaybookStep =
    step(Recover, None, "Open the recovery checklist. Release alone does not make credentials safe.");
const STAGE_RESTRICT: PlaybookStep = step(
    Stage,
    Some(RestrictGuest),
    "Stage a restriction of this one guest, with its evidence and undo, for the owner.",
);
const STAGE_BLOCK: PlaybookStep =
    step(Stage, Some(BlockAddress), "Stage a fifteen-minute block of the one outside address for the owner.");
const KEEP: PlaybookStep =
    step(Verify, None, "Confirm the evidence digest is unchanged and kept in custody before anyone acts.");

/// Restrict, collect, read back, expire, recover.
const RESTRICT_STEPS: &[PlaybookStep] = &[CONTAIN_RESTRICT, COLLECT, READ_BACK, EXPIRE, RECOVER];
/// Keep the evidence, stage, collect if a lease is already active, recover.
const STAGE_STEPS: &[PlaybookStep] = &[KEEP, STAGE_RESTRICT, COLLECT_IF_LEASED, RECOVER];

/// What any action on a target owes ([`crate::readiness::AFTER_ACTION_OBLIGATIONS`]).
const OWED: &[&str] = &[
    "confirm_containment_released",
    "confirm_service_health",
    "restore_or_compare_baseline",
    "confirm_sensor_reporting",
    "rotate_credentials_before_trust",
];
/// The same where something may have been left behind to come back with.
const OWED_PERSISTENCE: &[&str] = &[
    "rotate_credentials_before_trust",
    "verify_persistence_removed",
    "confirm_containment_released",
    "confirm_service_health",
    "confirm_sensor_reporting",
];
/// The same where a defence tool went down: until it reports, nothing else can be confirmed.
const OWED_SENSOR: &[&str] = &[
    "rotate_credentials_before_trust",
    "confirm_sensor_reporting",
    "verify_persistence_removed",
    "confirm_containment_released",
    "confirm_service_health",
];
/// The same where storage or backups are in doubt.
const OWED_STORAGE: &[&str] = &[
    "verify_independent_backup_before_restore",
    "rotate_credentials_before_trust",
    "verify_persistence_removed",
    "confirm_containment_released",
    "confirm_service_health",
    "confirm_sensor_reporting",
];
/// The same where a fix is the answer.
const OWED_FIX: &[&str] = &[
    "confirm_fix_applied",
    "restore_or_compare_baseline",
    "confirm_containment_released",
    "confirm_service_health",
    "confirm_sensor_reporting",
    "rotate_credentials_before_trust",
];

pub(super) static CATALOGUE: [ScenarioPlaybook; 16] = [
    // --------------------------------------------------------------------- logins
    ScenarioPlaybook {
        id: ScenarioId::ExternalBruteForceNoSuccess,
        code: ScenarioId::ExternalBruteForceNoSuccess.code(),
        title: "Password guessing or refused sign-ins, no success",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "ssh_password_failure",
            "5551",
            "5712",
            "5763",
            "40111",
            "sg-product-login-failure-v1",
            "nas-signin-failure",
            "5404",
            "100767",
            "sg-privilege-denied-v1",
        ],
        required_corroboration: &[
            "At least 20 failures on at least 2 accounts in 10 minutes, in the machine's own login records.",
            "The source is an outside address, and its newest failure is under 10 minutes old.",
            "No login from that address has succeeded.",
        ],
        lookalike_disqualifiers: &[
            "The owner or an admin machine mistyping, or using an old saved password.",
            "A backup, monitor or automation account whose password or key was changed.",
            "A person at the machine mistyping a sudo password, or using a tool their account may not.",
            "An address the owner is connected from now.",
        ],
        line2: line2(
            &[BlockAddress],
            &[
                "Count the failures, the accounts and the minutes from the machine's own records.",
                "Look for a success from the same address before or after. If there is one, it is another scenario.",
                "A refused or mistyped sudo names no outside address. Propose nothing, and say what came next.",
            ],
            &["seed_event", "login_failure_records", "login_success_search"],
        ),
        line3: Line3Guidance {
            checks: &[
                "Count the failures and accounts again on the same evidence digest.",
                "Confirm the address is outside the site and on no refusal list.",
            ],
            permitted: &[BlockAddress],
            max_lease_secs: auto::BLOCK_ADDRESS.max_seconds,
            owner_window_secs: 0,
            requires_rollback_verification: true,
        },
        line4_yolo: line4(
            AutonomousReversible,
            &[BlockAddress],
            &[
                step(
                    Contain,
                    Some(BlockAddress),
                    "Block this one outside address at this one machine for fifteen minutes.",
                ),
                READ_BACK,
                EXPIRE,
                RECOVER,
            ],
            OWED,
        ),
    },
    ScenarioPlaybook {
        id: ScenarioId::BruteForceThenLoginSuccess,
        code: ScenarioId::BruteForceThenLoginSuccess.code(),
        title: "A login that worked after password guessing",
        version: 2,
        severity_floor: Severity::High,
        trigger_signals: &["40112", "40101", "80722"],
        required_corroboration: &[
            "The machine's own records show the failures and the success, from the same address.",
            "That account, key or address has not been seen logging in there before.",
        ],
        lookalike_disqualifiers: &[
            "A person who mistyped a few times and then logged in as usual.",
            "A scheduled job that retried after a password or key change.",
            "A login the owner announced or confirms.",
        ],
        line2: line2(
            &[RestrictGuest, BlockAddress, CollectEvidence],
            &[
                "Put the failures, the success and what the session did next in order.",
                "Say whether the account and the address have logged in there before.",
                "Look for a gain of privilege, a new key or a new service after the login.",
            ],
            &["seed_event", "login_failure_records", "login_success_record", "session_activity"],
        ),
        line3: line3(
            &[BlockAddress, RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Confirm on the same digest that the success came after the failures and from the same address.",
                "Confirm the guest is unprotected and that the owner can still reach it to undo this.",
            ],
        ),
        line4_yolo: line4(
            AutonomousReversible,
            &[RestrictGuest, BlockAddress, CollectEvidence],
            &[
                CONTAIN_RESTRICT,
                step(
                    Contain,
                    Some(BlockAddress),
                    "If that guest may not be restricted, block the one outside address there for fifteen minutes instead.",
                ),
                step(
                    Collect,
                    Some(CollectEvidence),
                    "If the guest was restricted, run the fixed read-only probe under that lease. A block gives no lease, so skip it.",
                ),
                READ_BACK,
                EXPIRE,
                RECOVER,
            ],
            OWED_PERSISTENCE,
        ),
    },
    // --------------------------------------------------------------------- one machine
    ScenarioPlaybook {
        id: ScenarioId::UnauthorizedRootShellOrPrivEsc,
        code: ScenarioId::UnauthorizedRootShellOrPrivEsc.code(),
        title: "A root shell or gain of privilege nothing explains",
        version: 2,
        severity_floor: Severity::High,
        trigger_signals: &["100743", "80721", "sg-seq-priv-fail-success-file-change-v1"],
        required_corroboration: &[
            "The machine's own sensor record shows the root shell or other gain of root, and what started it.",
            "A second record on the same machine fits: an odd login, a refused privilege request or a changed file.",
            "The privilege was really gained. A wrong password or refused request alone is never enough.",
            "No declared window, routine binding or announcement covers it.",
        ],
        lookalike_disqualifiers: &[
            "A scheduled task, package upgrade or backup hook that starts a shell.",
            "The owner or an approved tool at work, including a remote session with no terminal.",
            "A shape already seen on this machine in the same window.",
        ],
        line2: line2(
            &[RestrictGuest, CollectEvidence],
            &[
                "Name the parent program, the user and the command of the shell.",
                "Look for the login, package run or timer that would explain it.",
                "Say what the shell did next, if a record shows it.",
            ],
            &["seed_event", "process_parentage", "session_records", "announced_changes"],
        ),
        line3: line3(
            &[RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Find the second record on the same digest yourself. The shell alone is not enough.",
                "Try each harmless explanation and say which record rules it out.",
            ],
        ),
        line4_yolo: line4(AutonomousReversible, &[RestrictGuest, CollectEvidence], RESTRICT_STEPS, OWED_PERSISTENCE),
    },
    ScenarioPlaybook {
        id: ScenarioId::ServiceOrCronPersistence,
        code: ScenarioId::ServiceOrCronPersistence.code(),
        title: "A service, scheduled task or listener was added",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &["100766", "sg-service-persistence-v1", "sg-net-listener-new-v1"],
        required_corroboration: &[
            "The path and content match no announcement and no install receipt.",
            "It runs as root, or from a place an ordinary user can write to.",
            "An odd login, process or connection happened on the same machine around it.",
        ],
        lookalike_disqualifiers: &[
            "A package install or upgrade. A familiar unit name alone does not prove one.",
            "The project's own deployment, matched by path and content.",
            "The owner adding a service.",
        ],
        line2: line2(
            &[ExactUndoFix, RestrictGuest, CollectEvidence],
            &[
                "Name the unit, what it runs, as whom, and who wrote it.",
                "Compare the path and content with announcements and install receipts.",
            ],
            &["seed_event", "file_change_record", "announced_changes", "session_records"],
        ),
        line3: line3(
            &[ExactUndoFix, RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Confirm on the same digest that nothing announced this exact path and content.",
                "For a fix, confirm the undo was tested and the unit is not a defence tool.",
            ],
        ),
        line4_yolo: line4(AutonomousCollectAndStage, &[CollectEvidence, RestrictGuest], STAGE_STEPS, OWED_PERSISTENCE),
    },
    ScenarioPlaybook {
        id: ScenarioId::TrustOrAccountTampering,
        code: ScenarioId::TrustOrAccountTampering.code(),
        title: "A login key, sign-in setting or account was changed",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &["sg-trust-change-v1", "sg-account-change-v1", "80718", "80720"],
        required_corroboration: &[
            "The change is in the machine's own records and no announcement or signed receipt names it.",
            "The session that made it is odd: a new source, a new account or an unexplained gain of privilege.",
        ],
        lookalike_disqualifiers: &[
            "The owner adding or rotating their own key or account.",
            "A package that creates its own service account.",
            "Locking the account could lock the owner out.",
        ],
        line2: line2(
            &[ExactUndoFix, RestrictGuest, CollectEvidence],
            &[
                "Name which key, account or setting changed, from what to what, and which session did it.",
                "Say whether the changed key or account has been used since.",
            ],
            &["seed_event", "file_change_record", "session_records", "announced_changes"],
        ),
        line3: line3(
            &[ExactUndoFix, RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Confirm on the same digest that the change is not the owner's, and that the owner keeps a way in.",
                "Never pass removing a key or locking an account that release or recovery needs.",
            ],
        ),
        line4_yolo: line4(AutonomousCollectAndStage, &[CollectEvidence, RestrictGuest], STAGE_STEPS, OWED_PERSISTENCE),
    },
    ScenarioPlaybook {
        id: ScenarioId::SecretOrCanaryDecoyAccess,
        code: ScenarioId::SecretOrCanaryDecoyAccess.code(),
        title: "A watched secret was read or a decoy was touched",
        version: 2,
        severity_floor: Severity::High,
        trigger_signals: &[
            "sg-internal-canary-v1",
            "sg-secret-decoy-read-v1",
            "sg-secret-path-touch-v1",
            "sg-secret-path-unresolved-v1",
            "sg-uid-change-v1",
        ],
        required_corroboration: &[
            "The touch is not one the record marks as a declared routine program.",
            "A second record names the same program, user or inside peer. A touch alone never contains.",
        ],
        lookalike_disqualifiers: &[
            "A backup, indexer, antivirus or monitoring program reading every file.",
            "The owner testing the decoy.",
            "A declared reader that only changed identity during an upgrade.",
        ],
        line2: line2(
            &[RestrictGuest, CollectEvidence],
            &[
                "Name the program, the user and the kind of secret. Never copy the secret.",
                "For a decoy port, find which inside machine connected and what else it did.",
            ],
            &["seed_event", "reader_identity", "declared_readers"],
        ),
        line3: line3(
            &[RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Find the second record on the same digest yourself.",
                "List every credential the reader could now hold.",
            ],
        ),
        line4_yolo: line4(AutonomousCollectAndStage, &[CollectEvidence, RestrictGuest], STAGE_STEPS, OWED_PERSISTENCE),
    },
    // --------------------------------------------------------------------- correlated
    ScenarioPlaybook {
        id: ScenarioId::AgenticAutomatedAttackerBurst,
        code: ScenarioId::AgenticAutomatedAttackerBurst.code(),
        title: "Attack steps faster and wider than a person's",
        version: 2,
        severity_floor: Severity::High,
        trigger_signals: &["sg-agentic-credential-chain-v1"],
        required_corroboration: &[
            "Sensors on the machines recorded it. Counts from network flow alone are not enough.",
            "It got somewhere: a login that worked or a suspicious process. Probes and refusals are not enough.",
            "The guest to restrict is one it got into, by that machine's own records.",
        ],
        lookalike_disqualifiers: &[
            "The owner's own scan, test or drill.",
            "A monitor or inventory tool polling many services.",
            "Several machines behind one translated address.",
        ],
        line2: line2(
            &[RestrictGuest, CollectEvidence],
            &[
                "List what was tried, on how many machines, in how many seconds.",
                "Separate what was only probed from what was reached.",
                "The source address is not proof of who it is. Say what confirms it.",
            ],
            &["seed_event", "correlated_records", "session_activity"],
        ),
        line3: line3(
            &[RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Confirm on the same digest that a step succeeded on the guest named.",
                "Confirm no scan, test or drill was announced.",
            ],
        ),
        line4_yolo: line4(AutonomousReversible, &[RestrictGuest, CollectEvidence], RESTRICT_STEPS, OWED_PERSISTENCE),
    },
    ScenarioPlaybook {
        id: ScenarioId::CrossSourceIntrusionChain,
        code: ScenarioId::CrossSourceIntrusionChain.code(),
        title: "Several intrusion steps on one machine",
        version: 1,
        severity_floor: Severity::High,
        trigger_signals: &["sg-chain-auth-exec-persist-v1", "sg-chain-priv-persist-v1", "sg-chain-new-admin-path-v1"],
        required_corroboration: &[
            "Every step is a different record of the same machine, and its identity is verified.",
            "No signed change receipt explains the last step.",
        ],
        lookalike_disqualifiers: &[
            "Planned admin work: a login, a command as root and a settings change by the owner.",
            "A declared upgrade that changes units and timers.",
        ],
        line2: line2(
            &[IsolateGuest, RestrictGuest, CollectEvidence],
            &[
                "Put the steps in order with their times and sources.",
                "For each step, name the best harmless explanation and the record against it.",
            ],
            &["seed_event", "correlated_records", "announced_changes", "session_activity"],
        ),
        line3: line3(
            &[RestrictGuest, IsolateGuest, CollectEvidence],
            ISOLATE_WAIT,
            &[
                "Rebuild the chain from the records on the same digest, not from line 2's words.",
                "Prefer restricting. Pass isolating only for a critical case.",
            ],
        ),
        line4_yolo: line4(AutonomousReversible, &[RestrictGuest, CollectEvidence], RESTRICT_STEPS, OWED_PERSISTENCE),
    },
    // --------------------------------------------------------------------- network
    ScenarioPlaybook {
        id: ScenarioId::InternalLanLateralSweep,
        code: ScenarioId::InternalLanLateralSweep.code(),
        title: "One inside device trying many others",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "internal_peer_fanout",
            "management_port_sweep",
            "internal_sweep_on_management_ports",
            "cross_subnet_lateral",
            "admin_sweep",
            "horizontal_scan",
            "vertical_scan",
            "new_admin_path",
            "100701",
            "100702",
            "100705",
            "100708",
            "sg-net-scan-burst-v1",
            "sg-net-watch-port-v1",
            "sg-management-auth-v1",
            "sg-agentic-recon-burst-v1",
            "sg-agentic-control-plane-probe-v1",
        ],
        required_corroboration: &[
            "A sensor on the source or on a target confirms it. Network flow is a lead, never proof.",
            "The device is identified by the site's records, not only by its address.",
        ],
        lookalike_disqualifiers: &[
            "A monitor, inventory, backup or discovery program that always does this.",
            "The owner's own scan.",
            "A device that moved or was given another machine's address.",
            "A burst from an outside address, or from several machines behind one translated address.",
        ],
        line2: line2(
            &[RestrictGuest, CollectEvidence],
            &[
                "Name the source device, how many targets and which ports, and whether it did so before.",
                "Look for the same minutes in the sensor records of the targets.",
            ],
            &["seed_event", "flow_summary", "endpoint_confirmation", "device_inventory"],
        ),
        line3: line3(
            &[RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Find the endpoint record on the same digest yourself. Without one, pass nothing.",
                "Confirm the source is a guest that may be restricted, not a switch, gateway or host.",
            ],
        ),
        line4_yolo: line4(AutonomousCollectAndStage, &[CollectEvidence, RestrictGuest], STAGE_STEPS, OWED),
    },
    ScenarioPlaybook {
        id: ScenarioId::OutboundC2OrThreatIntelContact,
        code: ScenarioId::OutboundC2OrThreatIntelContact.code(),
        title: "Contact with a listed or control-server address",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "threat_intel_contact",
            "100709",
            "gateway_malware_list",
            "gateway_reputation",
            "suspicious_outbound_port",
            "untrusted_outbound_port",
            "100710",
            "100711",
            "dns_nxdomain_dga",
        ],
        required_corroboration: &[
            "The machine started the contact and got an answer, or it keeps repeating.",
            "A sensor on the machine names the program. A list match alone is not proof.",
        ],
        lookalike_disqualifiers: &[
            "An outside address on a list touching an open service and getting no answer.",
            "A shared hosting, content or relay address that is listed for someone else's use.",
            "A stale list entry, or a security tool fetching the list.",
        ],
        line2: line2(
            &[IsolateGuest, RestrictGuest, CollectEvidence],
            &[
                "Say who started it, how often, how much went each way, and which list names the address.",
                "Look for the program on the machine that made the connection.",
            ],
            &["seed_event", "flow_summary", "intel_list_entry", "endpoint_confirmation"],
        ),
        line3: line3(
            &[RestrictGuest, IsolateGuest, CollectEvidence],
            ISOLATE_WAIT,
            &[
                "Find the endpoint record on the same digest yourself. Without one, pass nothing.",
                "Check the age and source of the list entry.",
            ],
        ),
        line4_yolo: line4(AutonomousCollectAndStage, &[CollectEvidence, RestrictGuest], STAGE_STEPS, OWED_PERSISTENCE),
    },
    ScenarioPlaybook {
        id: ScenarioId::SuspectedDataExfiltrationOrDnsTunnel,
        code: ScenarioId::SuspectedDataExfiltrationOrDnsTunnel.code(),
        title: "Data may be leaving the network",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "large_upload",
            "100706",
            "upload_ratio_exfil",
            "bytes_out_spike",
            "dns_tunnel_entropy",
            "dns_volume_spike",
            "dns_doh_bypass",
            "dns-client-outlier",
        ],
        required_corroboration: &[
            "The amount or pattern is far outside what this machine usually does.",
            "A sensor on the machine names the program, or a login or file access fits the time.",
            "No backup, sync or upload window covers it.",
        ],
        lookalike_disqualifiers: &[
            "A backup, photo sync, media upload or software release.",
            "Sampled flow counts, which are estimates.",
            "A browser or resolver that uses encrypted or unusual name lookups.",
        ],
        line2: line2(
            &[IsolateGuest, RestrictGuest, CollectEvidence],
            &[
                "Give the amount, the destination, the hours and the usual figures beside them.",
                "Say what data that machine holds and which program sent it.",
            ],
            &["seed_event", "flow_summary", "usual_traffic", "endpoint_confirmation"],
        ),
        line3: line3(
            &[RestrictGuest, IsolateGuest, CollectEvidence],
            ISOLATE_WAIT,
            &[
                "Find the endpoint record on the same digest yourself. Without one, pass nothing.",
                "Say whether it is still going on. A finished upload is not undone by a lease.",
            ],
        ),
        line4_yolo: line4(AutonomousCollectAndStage, &[CollectEvidence, RestrictGuest], STAGE_STEPS, OWED),
    },
    ScenarioPlaybook {
        id: ScenarioId::GatewayExploitAgainstExposedService,
        code: ScenarioId::GatewayExploitAgainstExposedService.code(),
        title: "An exploit attempt against an exposed service",
        version: 2,
        severity_floor: Severity::High,
        trigger_signals: &["gateway_exploit", "gateway_response", "100742", "100763", "31106", "31168", "31169"],
        required_corroboration: &[
            "The target machine's own records show the request, or what came of it.",
            "The service is really running there, at a version the attempt is meant for.",
        ],
        lookalike_disqualifiers: &[
            "Backup or storage traffic that carries the same text.",
            "An internet-wide scanner trying a hole the service does not have.",
            "The owner's own vulnerability scan.",
        ],
        line2: line2(
            &[BlockAddress, RestrictGuest, CollectEvidence],
            &[
                "Keep the signature, both ends and the direction. Say whether the service answered.",
                "Look on the target for a new process, file or connection after the request.",
            ],
            &["seed_event", "signature_record", "service_version", "endpoint_confirmation"],
        ),
        line3: line3(
            &[BlockAddress, RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "Confirm on the same digest that the attempt worked before passing any restriction.",
                "The gateway's word alone never blocks an address. Find the target's own record.",
            ],
        ),
        line4_yolo: line4(
            AutonomousCollectAndStage,
            &[CollectEvidence, BlockAddress, RestrictGuest],
            &[KEEP, STAGE_BLOCK, STAGE_RESTRICT, COLLECT_IF_LEASED, RECOVER],
            OWED_PERSISTENCE,
        ),
    },
    // --------------------------------------------------------------------- the owner's to decide
    ScenarioPlaybook {
        id: ScenarioId::DefenseToolTamperingOrSensorBlinded,
        code: ScenarioId::DefenseToolTamperingOrSensorBlinded.code(),
        title: "A defence tool was stopped, changed or blinded",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "sg-defender-failure-v1",
            "sg-source-loss-v1",
            "sg-unreadable-line-v1",
            "sg-blackbox-loss-v1",
            "sg-blackbox-local-clear-v1",
            "80702",
            "80704",
            "80705",
            "506",
            "gw-ips-mode-change",
        ],
        required_corroboration: &[
            "The tool really is down, changed or silent now, by a source other than itself.",
            "No announced upgrade, restart or maintenance covers the time.",
        ],
        lookalike_disqualifiers: &[
            "A clean stop and start inside an update.",
            "The machine is off, moving or cut from the network for another reason.",
            "A manager restart or full queue that looks like a silent sensor.",
        ],
        line2: line2(
            &[RestrictGuest, CollectEvidence],
            &[
                "Say which tool, since when, and what the last record before the gap was.",
                "Compare with the black box, the witness and the neighbours. Keep the gap as a gap.",
            ],
            &["seed_event", "source_health", "last_record_before_gap", "announced_changes"],
        ),
        line3: line3(
            &[RestrictGuest, CollectEvidence],
            RESTRICT_WAIT,
            &[
                "A blind machine cannot show that an action worked. Say what would show it instead.",
                "Confirm nothing proposed would clear, rotate or overwrite what records remain.",
            ],
        ),
        line4_yolo: line4(
            HumanApprovalRequired,
            &[CollectEvidence, RestrictGuest],
            &[KEEP, STAGE_RESTRICT, RECOVER],
            OWED_SENSOR,
        ),
    },
    ScenarioPlaybook {
        id: ScenarioId::StorageOrBackupTamperingRansomware,
        code: ScenarioId::StorageOrBackupTamperingRansomware.code(),
        title: "Snapshots, backups or storage are being destroyed",
        version: 1,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "nas-delete",
            "nas-snapshot-task-gone",
            "nas-snapshot-stale",
            "nas-free-space-jump",
            "nas-admin-change",
        ],
        required_corroboration: &[
            "The storage server's own audit names the account, the address and what was deleted.",
            "Deletes go on, or a machine that writes there shows an odd process or login.",
        ],
        lookalike_disqualifiers: &[
            "The owner pruning or moving data.",
            "Ordinary retention removing old snapshots.",
            "A renamed or rescheduled snapshot task.",
        ],
        line2: line2(
            &[IsolateGuest, RestrictGuest, CollectEvidence],
            &[
                "Name what was deleted, by which account, and the newest copy that is still good.",
                "Name the machine the deletes come from. The storage server itself is never a target.",
            ],
            &["seed_event", "storage_audit_records", "last_good_copy", "session_records"],
        ),
        line3: line3(
            &[IsolateGuest, RestrictGuest, CollectEvidence],
            ISOLATE_WAIT,
            &[
                "Confirm on the same digest which guest the deletes come from, and that it is unprotected.",
                "Confirm an independent copy exists before anyone restores over anything.",
            ],
        ),
        line4_yolo: line4(
            HumanApprovalRequired,
            &[CollectEvidence, RestrictGuest],
            &[KEEP, STAGE_RESTRICT, RECOVER],
            OWED_STORAGE,
        ),
    },
    ScenarioPlaybook {
        id: ScenarioId::RogueOrUnexpectedLanDevice,
        code: ScenarioId::RogueOrUnexpectedLanDevice.code(),
        title: "A device that should not be here",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "new_device",
            "new_device_sensitive",
            "untrusted_admin_attempt",
            "100703",
            "100704",
            "100707",
        ],
        required_corroboration: &[
            "The site's inventory and change records do not know it, and the owner has not named it.",
            "It sits on a sensitive network or reached for an admin service.",
        ],
        lookalike_disqualifiers: &[
            "A known device with a new or private hardware address.",
            "A guest's phone, or something the owner just bought.",
            "A virtual machine or container just created.",
        ],
        line2: line2(
            &[CollectEvidence],
            &[
                "Say which network, when it came, what it reached, and what it might be.",
                "No class can act on a device that is not a guest. Say what the owner could do.",
            ],
            &["seed_event", "device_inventory", "flow_summary"],
        ),
        line3: line3(
            &[CollectEvidence],
            0,
            &["Check whether any guest it reached shows signs of it in its own records."],
        ),
        line4_yolo: line4(
            HumanApprovalRequired,
            &[],
            &[
                KEEP,
                step(Stage, None, "Tell the owner where it is and what it reached. Blocking it is theirs to do."),
                RECOVER,
            ],
            &["owner_confirms_device_identity", "rotate_credentials_before_trust", "confirm_sensor_reporting"],
        ),
    },
    ScenarioPlaybook {
        id: ScenarioId::KevExploitedServiceExposure,
        code: ScenarioId::KevExploitedServiceExposure.code(),
        title: "A service with a known hole, or newly exposed",
        version: 2,
        severity_floor: Severity::Medium,
        trigger_signals: &[
            "100721",
            "100722",
            "gw-forward-change",
            "gw-upnp-change",
            "gw-wan-ipv6-change",
            "gw-remote-management-change",
        ],
        required_corroboration: &[
            "The installed build is really affected. A backported fix counts as fixed.",
            "The service is running and can be reached from where an attacker would be.",
        ],
        lookalike_disqualifiers: &[
            "A version number that looks old but carries the vendor's fix.",
            "A package that is installed and never runs.",
            "A forward or setting the owner announced.",
        ],
        line2: line2(
            &[ExactUndoFix],
            &[
                "Name the service, its build, the fixed build and who can reach it.",
                "Say whether anything shows it was already used. If so, it is another scenario.",
            ],
            &["seed_event", "installed_version", "advisory", "exposure_record"],
        ),
        line3: line3(
            &[ExactUndoFix],
            0,
            &[
                "Confirm the affected build against the vendor's own notice on the same digest.",
                "Say what stopping the service would break, and how it is started again.",
            ],
        ),
        line4_yolo: line4(
            HumanApprovalRequired,
            &[],
            &[
                KEEP,
                step(Stage, None, "Stage the update or the closing of the exposure for the owner, with its undo."),
                RECOVER,
            ],
            OWED_FIX,
        ),
    },
];
