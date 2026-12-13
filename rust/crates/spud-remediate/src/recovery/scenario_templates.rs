//! What each attack scenario owes before its incident counts as recovered.
//!
//! An automatic containment ends by itself: a block or a lease runs out after fifteen or thirty
//! minutes. Nothing has been repaired by then. [`SCENARIO_RECOVERY_TEMPLATES`] says, for each
//! of the sixteen scenario codes, what still has to be shown, and [`evaluate_scenario`] holds
//! the ordinary checklist ([`super::evaluate`]) to it.
//!
//! [`build_initial_checklist_for_scenario`] starts one with nothing verified but, if its receipt
//! is good, the release. With a plan, a verified release then reads
//! `containment_released_credentials_pending`. With no plan there is nothing to bind the release
//! receipt to, so it reads `incomplete`. Neither is `fully_recovered`.
//!
//! # How a requirement blocks
//!
//! A template adds to the ordinary checklist and takes nothing from it:
//!
//! - Its [incident classes](ScenarioRecoveryTemplate::incident_classes) join the record's, and
//!   the strictest wins. Where rotation is required, they accept no receipt that excuses it.
//! - Each [mandatory check](ScenarioRecoveryTemplate::mandatory_checks) wants a receipt of its
//!   own: [`ReceiptKind::BlockingTasksAttested`] whose subject is the check's code, made no
//!   earlier than the fix. Checks count under [`Item::BlockingTasks`], so a filed checklist
//!   keeps its schema and its readers; [`RecoveryChecklist::scenario_checks`] has them one by
//!   one.
//!
//! - Some things must be done in order. A receipt from before the one it should follow is
//!   [`Problem::ReceiptTooEarly`], and the step has to be done again:
//!   - with [`CHECK_BACKUP`], the backup is verified before the host is restored or rolled back;
//!   - with [`CHECK_SENSOR`], credentials are rotated before the sensor is attested again or
//!     acknowledges, and the sensor is attested before the persistence audit that relies on it.
//!
//! An unknown code is an error, never an empty template. A case that matches several scenarios
//! owes all they ask ([`ScenarioRecord::add_scenario`]).

use super::{
    CredentialRotation, HostContainment, IncidentClass, ItemState, Problem, ReceiptEvidence, RecoveryChecklist,
    RecoveryRecord,
};
#[cfg(doc)]
use super::{Item, ReceiptKind};
use crate::error::RemediateError;
use spud_proto::Rejected;
use spud_proto::types::CaseId;
use std::collections::{BTreeMap, BTreeSet};

/// Most checks one template may name.
pub const MAX_MANDATORY_CHECKS: usize = 8;
/// The credential owed when rotation is required and nobody has named one yet.
pub const UNNAMED_CREDENTIAL: &str = "incident-credential-review";

/// Every credential the intruder could reach is on the list.
pub const CHECK_CREDENTIAL_INVENTORY: &str = "credential_inventory_complete";
/// Services, timers, cron, keys, accounts and start-up files hold nothing of the intruder's.
pub const CHECK_PERSISTENCE: &str = "persistence_audit_clean";
/// A backup from before the incident was test-restored from somewhere the host cannot write.
pub const CHECK_BACKUP: &str = "backup_independently_verified";
/// The sensor's program, settings and key are the ones installed, shown from outside the host.
pub const CHECK_SENSOR: &str = "sensor_reattested";
/// The service is patched, or no longer reachable from where it was attacked.
pub const CHECK_SERVICE: &str = "service_patched_or_exposure_closed";
/// The device, its port and its network were checked by hand or at the switch.
pub const CHECK_PHYSICAL: &str = "physical_or_vlan_verified";

const ATTACK_SUCCESS_RULED_OUT: &str = "attack_success_ruled_out";
const INTRUDER_SESSIONS_ENDED: &str = "intruder_sessions_ended";

/// What one scenario owes. Only the catalogue's own are ever used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioRecoveryTemplate {
    /// The scenario's code.
    pub scenario_code: &'static str,
    /// Added to the record's classes.
    pub incident_classes: &'static [IncidentClass],
    /// Credentials must be rotated. When false they may be excused with a receipt, never ignored.
    pub requires_credential_rotation: bool,
    /// [`CHECK_PERSISTENCE`] is owed.
    pub requires_persistence_audit: bool,
    /// [`CHECK_BACKUP`] is owed.
    pub requires_independent_backup_verification: bool,
    /// [`CHECK_SENSOR`] is owed, beyond the acknowledgement every checklist wants.
    pub requires_sensor_reattestation: bool,
    /// [`CHECK_SERVICE`] is owed.
    pub requires_service_patch_or_exposure_review: bool,
    /// [`CHECK_PHYSICAL`] is owed.
    pub requires_physical_or_vlan_verification: bool,
    /// Every check owed, those above among them.
    pub mandatory_checks: &'static [&'static str],
}

/// Requires nothing yet; every entry below builds on it.
const BASE: ScenarioRecoveryTemplate = ScenarioRecoveryTemplate {
    scenario_code: "",
    incident_classes: &[IncidentClass::HostQuarantine],
    requires_credential_rotation: false,
    requires_persistence_audit: false,
    requires_independent_backup_verification: false,
    requires_sensor_reattestation: false,
    requires_service_patch_or_exposure_review: false,
    requires_physical_or_vlan_verification: false,
    mandatory_checks: &[],
};

/// The sixteen scenarios.
pub static SCENARIO_RECOVERY_TEMPLATES: [ScenarioRecoveryTemplate; 16] = [
    ScenarioRecoveryTemplate {
        scenario_code: "external_brute_force_no_success",
        mandatory_checks: &[ATTACK_SUCCESS_RULED_OUT],
        ..BASE
    },
    // Whoever guessed the password was inside, so what they left behind is looked for too.
    ScenarioRecoveryTemplate {
        scenario_code: "brute_force_then_login_success",
        incident_classes: &[IncidentClass::CredentialAccess],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, INTRUDER_SESSIONS_ENDED],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "unauthorized_root_shell_or_priv_esc",
        incident_classes: &[IncidentClass::PrivilegeEscalation],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        requires_independent_backup_verification: true,
        requires_sensor_reattestation: true,
        mandatory_checks: &[
            CHECK_CREDENTIAL_INVENTORY,
            CHECK_PERSISTENCE,
            CHECK_BACKUP,
            CHECK_SENSOR,
            "privilege_path_closed",
        ],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "service_or_cron_persistence",
        incident_classes: &[IncidentClass::PrivilegeEscalation],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        requires_independent_backup_verification: true,
        mandatory_checks: &[
            CHECK_CREDENTIAL_INVENTORY,
            CHECK_PERSISTENCE,
            CHECK_BACKUP,
            "persistence_author_identified",
        ],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "trust_or_account_tampering",
        incident_classes: &[IncidentClass::CredentialAccess],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, "accounts_and_trust_reconciled"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "secret_or_canary_decoy_access",
        incident_classes: &[IncidentClass::CredentialAccess, IncidentClass::CanaryTrigger],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, "reader_identified", "decoys_replaced"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "agentic_automated_attacker_burst",
        incident_classes: &[IncidentClass::CredentialAccess],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, INTRUDER_SESSIONS_ENDED],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "cross_source_intrusion_chain",
        incident_classes: &[IncidentClass::CredentialAccess, IncidentClass::PrivilegeEscalation],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        requires_sensor_reattestation: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, CHECK_SENSOR, "every_chain_host_reviewed"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "internal_lan_lateral_sweep",
        requires_physical_or_vlan_verification: true,
        mandatory_checks: &[CHECK_PHYSICAL, "sweep_source_explained", "swept_hosts_reviewed"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "outbound_c2_or_threat_intel_contact",
        incident_classes: &[IncidentClass::CredentialAccess, IncidentClass::HostQuarantine],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        mandatory_checks: &[
            CHECK_CREDENTIAL_INVENTORY,
            CHECK_PERSISTENCE,
            "contacting_process_identified",
            "contact_stopped",
        ],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "suspected_data_exfiltration_or_dns_tunnel",
        mandatory_checks: &["data_loss_scoped", "secrets_in_lost_data_reviewed", "exfiltration_path_closed"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "gateway_exploit_against_exposed_service",
        incident_classes: &[IncidentClass::CredentialAccess, IncidentClass::HostQuarantine],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        requires_service_patch_or_exposure_review: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, CHECK_SERVICE, ATTACK_SUCCESS_RULED_OUT],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "defense_tool_tampering_or_sensor_blinded",
        incident_classes: &[IncidentClass::PrivilegeEscalation],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        requires_independent_backup_verification: true,
        requires_sensor_reattestation: true,
        mandatory_checks: &[
            CHECK_CREDENTIAL_INVENTORY,
            CHECK_PERSISTENCE,
            CHECK_BACKUP,
            CHECK_SENSOR,
            "blind_interval_reviewed",
        ],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "storage_or_backup_tampering_ransomware",
        incident_classes: &[IncidentClass::PrivilegeEscalation],
        requires_credential_rotation: true,
        requires_persistence_audit: true,
        requires_independent_backup_verification: true,
        mandatory_checks: &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, CHECK_BACKUP, "storage_integrity_verified"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "rogue_or_unexpected_lan_device",
        requires_physical_or_vlan_verification: true,
        mandatory_checks: &[CHECK_PHYSICAL, "device_identified_or_removed"],
        ..BASE
    },
    ScenarioRecoveryTemplate {
        scenario_code: "kev_exploited_service_exposure",
        requires_service_patch_or_exposure_review: true,
        mandatory_checks: &[CHECK_SERVICE, ATTACK_SUCCESS_RULED_OUT],
        ..BASE
    },
];

/// The template for exactly this code, or `recovery_scenario_unknown`.
pub fn scenario_recovery_template(scenario_code: &str) -> Result<&'static ScenarioRecoveryTemplate, Rejected> {
    SCENARIO_RECOVERY_TEMPLATES
        .iter()
        .find(|t| t.scenario_code == scenario_code)
        .ok_or(Rejected::new("recovery_scenario_unknown"))
}

/// Where one mandatory check stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioCheck {
    /// Its code.
    pub check: &'static str,
    /// Where it stands.
    pub state: ItemState,
    /// Why it is not settled.
    pub problem: Option<Problem>,
}

/// What has been recorded about the recovery of a case whose scenario is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioRecord {
    templates: Vec<&'static ScenarioRecoveryTemplate>,
    /// Credentials named at the start, or in `record` when a scenario was added. One left out of
    /// `record` later is unknown, not forgotten.
    owed: BTreeSet<String>,
    /// Everything the ordinary checklist wants.
    pub record: RecoveryRecord,
    /// The receipt for each mandatory check, by its code. A missing one leaves the check unknown.
    pub checks: BTreeMap<String, ReceiptEvidence>,
}

impl ScenarioRecord {
    /// A record with nothing in it yet but the credentials to be dealt with, all pending. When
    /// rotation is required and none is named, [`UNNAMED_CREDENTIAL`] is.
    pub fn new(scenario_code: &str, contained_since: i64, credentials: &[&str]) -> Result<Self, Rejected> {
        let template = scenario_recovery_template(scenario_code)?;
        let mut new = ScenarioRecord {
            templates: Vec::new(),
            owed: BTreeSet::new(),
            record: RecoveryRecord::new(IncidentClass::Unclassified, contained_since),
            checks: BTreeMap::new(),
        };
        new.record.classes = template.incident_classes.iter().copied().collect();
        for reference in credentials {
            new.owe(reference);
        }
        new.add_scenario(scenario_code)?;
        new.record.validate()?;
        Ok(new)
    }

    /// The case matches this scenario as well. Its classes join the record's now, and every
    /// credential the record names is owed from here on, whoever put it there.
    pub fn add_scenario(&mut self, scenario_code: &str) -> Result<(), Rejected> {
        let template = scenario_recovery_template(scenario_code)?;
        if !self.templates.contains(&template) {
            self.templates.push(template);
        }
        self.record.classes.extend(template.incident_classes);
        // Only the obligation is taken on: where each credential stands is left as it is.
        self.owed.extend(self.record.credentials.keys().cloned());
        if template.requires_credential_rotation && self.owed.is_empty() {
            self.owe(UNNAMED_CREDENTIAL);
        }
        Ok(())
    }

    /// Every check owed.
    pub fn required_checks(&self) -> BTreeSet<&'static str> {
        self.templates.iter().flat_map(|t| t.mandatory_checks).copied().collect()
    }

    fn owe(&mut self, reference: &str) {
        self.owed.insert(reference.to_owned());
        self.record.credentials.insert(reference.to_owned(), CredentialRotation::Pending);
    }

    /// The record as the scenarios make it: never laxer than what the caller left in it.
    fn strictest(&self) -> RecoveryRecord {
        let mut record = self.record.clone();
        record.classes.extend(self.templates.iter().flat_map(|t| t.incident_classes));
        for reference in &self.owed {
            record.credentials.entry(reference.clone()).or_default();
        }
        record
    }
}

/// [`super::evaluate`], with what the scenarios owe. A receipt for a check they do not owe is an
/// error (`recovery_scenario_check_unknown`): a misspelt code must not look done.
pub fn evaluate_scenario(
    selected_case: &CaseId,
    proposal_bytes: Option<&[u8]>,
    scenario: &ScenarioRecord,
    now: Option<i64>,
) -> Result<RecoveryChecklist, RemediateError> {
    let required = scenario.required_checks();
    if !scenario.checks.keys().all(|check| required.contains(check.as_str())) {
        return Err(Rejected::new("recovery_scenario_check_unknown").into());
    }
    let checks: Vec<_> = required.into_iter().map(|check| (check, scenario.checks.get(check))).collect();
    super::evaluate_with(selected_case, proposal_bytes, &scenario.strictest(), &checks, now)
}

/// Start the recovery of a contained, or just released, case: the record to fill in, and how it
/// reads now. Every credential named starts pending and every check unknown.
pub fn build_initial_checklist_for_scenario(
    scenario_code: &str,
    selected_case: &CaseId,
    proposal_bytes: Option<&[u8]>,
    contained_since: i64,
    containment: HostContainment,
    credentials: &[&str],
    now: Option<i64>,
) -> Result<(ScenarioRecord, RecoveryChecklist), RemediateError> {
    let mut scenario = ScenarioRecord::new(scenario_code, contained_since, credentials)?;
    scenario.record.containment = containment;
    let checklist = evaluate_scenario(selected_case, proposal_bytes, &scenario, now)?;
    Ok((scenario, checklist))
}
