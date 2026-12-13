//! `recovery-check`: is this incident actually over ([`spud_remediate::recovery`])?
//!
//! Releasing a host and making stolen credentials useless are different jobs, so a released
//! host with unsettled credentials has an answer and an exit code of its own.
//!
//! With `--scenario`, the JSON answer is the checklist and three members more: the `scenario` asked
//! for, the `scenarios` that came to, and each of their `scenario_checks`. The snapshot is the
//! checklist alone, whose readers know no others.

use super::{Answer, SNAPSHOT_NOTE, read_input, when, write_snapshot};
use crate::error::{Result, ensure, rej};
use crate::ops_cli::parse;
use serde::Deserialize;
use spud_proto::strict::Limits;
use spud_proto::types::CaseId;
use spud_proto::{Sha256Hex, Value, canonical, map_of};
use spud_remediate::recovery::{
    self, CredentialRotation, HostContainment, IncidentClass, Item, NotRequiredReason, ReceiptEvidence,
    RecoveryChecklist, RecoveryReceipt, RecoveryRecord, RecoveryStatus,
    scenario_templates::{ScenarioRecord, evaluate_scenario, scenario_recovery_template},
};
use spud_response::deadline::AuthorityClock;
use spud_response::scenario_playbooks;
use std::collections::BTreeMap;

pub(super) const SCHEMA: &str = "spudguard.recovery-input.v1";
/// Room for one proposal (`spud_remediate::proposal::PROPOSAL_LIMITS`) and its receipts.
pub(super) const LIMITS: Limits = Limits {
    max_bytes: 512 * 1024,
    max_depth: 18,
    max_string_bytes: 8192,
    max_container_items: 256,
    max_total_values: 70_000,
    allow_floats: false,
};

words!(Class => IncidentClass {
    CredentialAccess, PrivilegeEscalation, CanaryTrigger, HoneyfileTrigger, HostQuarantine, Unclassified,
});
words!(Reason => NotRequiredReason { ConfirmedAuthorizedTest, NoCredentialExposure });

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    case_id: CaseId,
    proposal: Option<Value>,
    incident_classes: Vec<Class>,
    contained_since: i64,
    containment: Containment,
    fix_applied: Option<Evidence>,
    service_health: Option<Evidence>,
    baseline: Option<Evidence>,
    sensor_ack: Option<Evidence>,
    blocking_tasks: Option<Evidence>,
    credentials: BTreeMap<String, Credential>,
    /// The receipt for each check a scenario owes, by the check's code. Only with `--scenario`.
    scenario_checks: Option<BTreeMap<String, Evidence>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    receipt: RecoveryReceipt,
    recorded_digest: Option<Sha256Hex>,
}
// Braces on the empty variants: a unit variant would let unknown members pass.
#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Containment {
    Unknown {},
    Contained {},
    Released { evidence: Box<Evidence> },
}
#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Credential {
    Unknown {},
    Pending {},
    Verified { evidence: Evidence },
    NotRequired { reason: Reason, evidence: Evidence },
}

impl From<Evidence> for ReceiptEvidence {
    fn from(e: Evidence) -> Self {
        Self { receipt: e.receipt, recorded_digest: e.recorded_digest }
    }
}
impl From<Credential> for CredentialRotation {
    fn from(c: Credential) -> Self {
        match c {
            Credential::Unknown {} => Self::Unknown,
            Credential::Pending {} => Self::Pending,
            Credential::Verified { evidence } => Self::Verified(evidence.into()),
            Credential::NotRequired { reason, evidence } => {
                Self::NotRequired { reason: reason.into(), evidence: evidence.into() }
            }
        }
    }
}

/// The plain words for a refusal about `--scenario`.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "recovery_scenario_unknown" => {
            "--scenario takes auto or one of the sixteen scenario codes. OPERATOR-CHECKS.md says where they are."
        }
        "recovery_scenario_not_found" => {
            "No rule of the proposal's playbook leads to a known scenario. Name one, or leave --scenario out."
        }
        "recovery_scenario_required" => "The input has scenario_checks, which count only with --scenario.",
        "recovery_scenario_check_unknown" => "scenario_checks has a check that the scenario does not ask for.",
        _ => return None,
    })
}

/// The scenarios `--scenario` asks for: the one it names, or, with `auto`, each that a rule of the
/// proposal's playbook leads to. Never none: an incident nobody recognised owes no less than one
/// somebody did, and must not look as if it had been looked up.
fn scenarios(wanted: &str, proposal: Option<&Value>) -> Result<Vec<&'static str>> {
    if wanted != "auto" {
        let template = scenario_recovery_template(wanted).map_err(|e| rej(e.code()))?;
        return Ok(vec![template.scenario_code]);
    }
    // The evaluation itself holds the proposal to its digest.
    let rules = proposal.and_then(|p| p.get("playbook")).and_then(|p| p.get("trigger_rules"));
    let rules = rules.and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let leads = |signals: &[&str]| rules.iter().filter_map(Value::as_str).any(|rule| signals.contains(&rule));
    let found: Vec<&'static str> =
        scenario_playbooks::catalogue().iter().filter(|p| leads(p.trigger_signals)).map(|p| p.code).collect();
    ensure(!found.is_empty(), "recovery_scenario_not_found")?;
    Ok(found)
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let o = parse(args, &["input", "output-snapshot", "scenario"], &["json"])?;
    let input: Input = read_input(&o.path("input")?, &LIMITS)?;
    ensure(input.schema == SCHEMA, "input_schema")?;
    let proposal = input.proposal.as_ref().map(canonical::to_vec);
    let record = RecoveryRecord {
        classes: input.incident_classes.into_iter().map(Into::into).collect(),
        contained_since: input.contained_since,
        containment: match input.containment {
            Containment::Unknown {} => HostContainment::Unknown,
            Containment::Contained {} => HostContainment::Contained,
            Containment::Released { evidence } => HostContainment::Released(Box::new((*evidence).into())),
        },
        fix_applied: input.fix_applied.map(Into::into),
        service_health: input.service_health.map(Into::into),
        baseline: input.baseline.map(Into::into),
        sensor_ack: input.sensor_ack.map(Into::into),
        blocking_tasks: input.blocking_tasks.map(Into::into),
        credentials: input.credentials.into_iter().map(|(k, v)| (k, v.into())).collect(),
    };
    let now = clock.read_trusted().ok().map(|t| t.wall_ms.div_euclid(1000));
    let checks = input.scenario_checks;
    let wanted = o.opt("scenario");
    let (found, checklist) = match wanted {
        None => {
            ensure(checks.is_none(), "recovery_scenario_required")?;
            (Vec::new(), recovery::evaluate(&input.case_id, proposal.as_deref(), &record, now))
        }
        Some(wanted) => {
            let found = scenarios(wanted, input.proposal.as_ref())?;
            // A scenario adds its classes; it does not stand in for the ones left out.
            ensure(!record.classes.is_empty(), "recovery_class_missing")?;
            let scenario = scenario(&found, record, checks.unwrap_or_default())?;
            (found, evaluate_scenario(&input.case_id, proposal.as_deref(), &scenario, now))
        }
    };
    let checklist = checklist.map_err(|e| rej(e.code()))?;
    // The whole answer first: what cannot be answered is refused before anything is written.
    let json = match wanted {
        Some(wanted) => canonical::to_string(&with_scenario(&checklist, wanted, &found)?),
        None => {
            String::from_utf8(checklist.canonical_bytes().to_vec()).map_err(|_| rej("recovery_receipt_encoding"))?
        }
    };
    let mut text = describe(&checklist, &input.case_id, now, &found);
    if write_snapshot(&o, checklist.canonical_bytes())? {
        text.push_str(SNAPSHOT_NOTE);
    }
    text.push_str("Offline check: nothing was released, rotated, closed, signed or executed.");
    let code = match checklist.status() {
        RecoveryStatus::FullyRecovered => 0,
        RecoveryStatus::ContainmentReleasedCredentialsPending => 4,
        RecoveryStatus::ContainmentActive | RecoveryStatus::Incomplete => 3,
    };
    Ok(Answer { code, json, text })
}

/// The checklist, and what `--scenario` found of it.
fn with_scenario(checklist: &RecoveryChecklist, wanted: &str, found: &[&str]) -> Result<Value> {
    let mut all = checklist.as_value().as_object().ok_or_else(|| rej("recovery_receipt_encoding"))?.clone();
    let checks = checklist.scenario_checks().iter().map(|k| {
        Value::Object(map_of([
            ("check", Value::from(k.check)),
            ("state", Value::from(k.state.code())),
            ("problem", k.problem.map_or(Value::Null, |p| Value::from(p.code()))),
        ]))
    });
    for (key, value) in [
        ("scenario", Value::from(wanted)),
        ("scenarios", Value::Array(found.iter().map(|code| Value::from(*code)).collect())),
        ("scenario_checks", Value::Array(checks.collect())),
    ] {
        // Never over something the checklist says itself.
        ensure(all.insert(key.to_owned(), value).is_none(), "recovery_receipt_encoding")?;
    }
    Ok(Value::Object(all))
}

/// What these scenarios owe beside `record`, with the receipts for their checks.
fn scenario(
    codes: &[&str],
    record: RecoveryRecord,
    checks: BTreeMap<String, Evidence>,
) -> Result<ScenarioRecord> {
    let (first, others) = codes.split_first().ok_or_else(|| rej("recovery_scenario_not_found"))?;
    // The credentials first: a scenario that wants one rotated names its own only if there is none.
    let credentials: Vec<&str> = record.credentials.keys().map(String::as_str).collect();
    let mut new =
        ScenarioRecord::new(first, record.contained_since, &credentials).map_err(|e| rej(e.code()))?;
    new.record = record;
    for code in others {
        new.add_scenario(code).map_err(|e| rej(e.code()))?;
    }
    new.checks = checks.into_iter().map(|(check, evidence)| (check, evidence.into())).collect();
    Ok(new)
}

fn describe(c: &RecoveryChecklist, case: &CaseId, now: Option<i64>, scenarios: &[&str]) -> String {
    let mut out = String::from(match c.status() {
        RecoveryStatus::FullyRecovered => "RECOVERY: FULLY RECOVERED\nEvery item is verified, credentials included.\n",
        RecoveryStatus::ContainmentReleasedCredentialsPending => {
            "RECOVERY: NOT RECOVERED - CONTAINMENT RELEASED, CREDENTIALS PENDING\n\
             WARNING: the host is back on the network, and stolen credentials may still work.\n\
             Releasing the host settled none of them. This incident is not over.\n"
        }
        RecoveryStatus::ContainmentActive => {
            "RECOVERY: NOT RECOVERED - CONTAINMENT ACTIVE\nThe host is still contained.\n"
        }
        RecoveryStatus::Incomplete => {
            "RECOVERY: NOT RECOVERED - INCOMPLETE\nSomething is missing, unknown, failed or tampered with.\n"
        }
    });
    out.push_str(&format!("Status: {}\nCase: {case}\n", c.status().code()));
    out.push_str(&match now {
        Some(at) => format!("Evaluated: {}\n", when(at)),
        None => "Evaluated: without a trusted clock on this host, so no dated receipt could be verified.\n".to_owned(),
    });
    out.push_str("Items:\n");
    let because = |p: Option<recovery::Problem>| p.map(|p| format!(" ({})", p.code())).unwrap_or_default();
    for i in c.items() {
        let mark = if i.state.is_settled() { "ok  " } else { "OPEN" };
        out.push_str(&format!("  {mark} {}: {}{}\n", i.item.code(), i.state.code(), because(i.problem)));
    }
    if !scenarios.is_empty() {
        out.push_str(&format!("Scenario: {}\n", scenarios.join(", ")));
        for k in c.scenario_checks() {
            let mark = if k.state.is_settled() { "ok  " } else { "OPEN" };
            out.push_str(&format!("  {mark} {}: {}{}\n", k.check, k.state.code(), because(k.problem)));
        }
    }
    out.push_str("Credentials:\n");
    for k in c.credentials() {
        let mark = if k.state.is_settled() { "ok  " } else { "OPEN" };
        let excused = k.not_required_reason.map(|r| format!(" [{}]", r.code())).unwrap_or_default();
        out.push_str(&format!("  {mark} {}: {}{excused}{}\n", k.reference, k.state.code(), because(k.problem)));
    }
    if c.credentials().is_empty() {
        out.push_str("  OPEN none named. That is not the same as none exposed.\n");
    } else if c.items().iter().any(|i| i.item == Item::CredentialRotation && !i.state.is_settled()) {
        out.push_str("  Credential rotation is NOT settled.\n");
    }
    out.push_str("Receipt digests are compared with those in the input, not with the receipt store.\n");
    out
}
