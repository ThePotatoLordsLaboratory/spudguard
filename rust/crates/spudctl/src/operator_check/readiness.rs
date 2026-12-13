//! `readiness-check`: may this proposal be shown to the owner for approval
//! ([`spud_response::readiness`])?
//!
//! The input says what was observed. It cannot say what time it is, which machines are
//! protected, or how fresh is fresh enough: those come from this host and from the build.

use super::{Answer, SNAPSHOT_NOTE, input_options, read_input, when, write_snapshot};
use crate::error::{Result, ensure, rej};
use serde::Deserialize;
use spud_proto::strict::Limits;
use spud_proto::types::{CaseId, Protection};
use spud_proto::{Sha256Hex, Value};
use spud_response::auto::{ActionClass, Fact, NeverAutomatic};
use spud_response::deadline::AuthorityClock;
use spud_response::denylist::Denylist;
use spud_response::preflight::{self, InventoryState, Relation, RequestedAction, ServiceRole, Status};
use spud_response::readiness::{
    ActionReadinessGate, ClockReading, ProposalRef, ReadinessPolicy, ReadinessReport, ReadinessVerdict,
};
use std::net::Ipv4Addr;

pub(super) const SCHEMA: &str = "spudguard.readiness-input.v1";
pub(super) const LIMITS: Limits = Limits {
    max_bytes: 256 * 1024,
    max_depth: 8,
    max_string_bytes: 1024,
    max_container_items: 128,
    max_total_values: 8192,
    allow_floats: false,
};

words!(YesNo => Fact { Yes, No, NotSupplied });
words!(Known => Status { Verified, Stale, Missing, Unknown, Unqualified, Degraded, Conflicted });
words!(Listed => InventoryState { Complete, Partial, Unknown, Stale });
words!(Relates => Relation { HostedOnTarget, DependsOnTarget });
words!(Role => ServiceRole {
    Dns, Gateway, AuthOrVault, Firewall, Hypervisor, Backup, Witness, Monitoring, Management, Ordinary,
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    proposal: Proposal,
    action: String,
    target: Target,
    management: Management,
    telemetry: Telemetry,
    recovery: Recovery,
    protected: Protected,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    case_id: CaseId,
    digest: Sha256Hex,
    created_at_secs: i64,
    not_after_secs: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    name: String,
    ipv4: Vec<Ipv4Addr>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    id: String,
    digest: String,
    observed_at_secs: i64,
    source: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    status: Known,
    evidence: Option<Evidence>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathTo {
    health: Observation,
    shares_fate_with_target: YesNo,
    independence: Observation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Management {
    console: PathTo,
    break_glass: PathTo,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Telemetry {
    manager: Observation,
    sensor: Observation,
    witness: Observation,
    time_sync: Observation,
    clock_offset_secs: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Safeguard {
    present: YesNo,
    observation: Observation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    rollback: Safeguard,
    lease_expiry: Safeguard,
    qualification: Observation,
    evidence_custody: Observation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dependent {
    name: String,
    ipv4: Vec<Ipv4Addr>,
    relation: Relates,
    role: Role,
    protection: Protection,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    state: Listed,
    evidence: Option<Evidence>,
    dependents: Vec<Dependent>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoResidency {
    coupled_to_protected_coresident: YesNo,
    coupled_to_host_service: YesNo,
    observation: Observation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Protected {
    target_protected: YesNo,
    inventory: Inventory,
    co_residency: CoResidency,
}

impl From<Evidence> for preflight::EvidenceRef {
    fn from(e: Evidence) -> Self {
        Self { id: e.id, digest: e.digest, observed_at_secs: e.observed_at_secs, source: e.source }
    }
}
impl From<Observation> for preflight::Observation {
    fn from(o: Observation) -> Self {
        Self { status: o.status.into(), evidence: o.evidence.map(Into::into) }
    }
}
impl From<PathTo> for preflight::PathDependency {
    fn from(p: PathTo) -> Self {
        Self {
            health: p.health.into(),
            shares_fate_with_target: p.shares_fate_with_target.into(),
            independence: p.independence.into(),
        }
    }
}
impl From<Safeguard> for preflight::Safeguard {
    fn from(s: Safeguard) -> Self {
        Self { present: s.present.into(), observation: s.observation.into() }
    }
}
impl From<Dependent> for preflight::Dependent {
    fn from(d: Dependent) -> Self {
        Self { name: d.name, ipv4: d.ipv4, relation: d.relation.into(), role: d.role.into(), protection: d.protection }
    }
}

/// A class, or one of the things that are never automatic (which the gate always refuses).
fn action(code: &str) -> Result<RequestedAction> {
    use NeverAutomatic::{Extend, Hold, ListChange, NoTestedUndo, Other, ProtectedMachine, Sever};
    if let Ok(class) = ActionClass::parse(code) {
        return Ok(RequestedAction::Class(class));
    }
    [Hold, Sever, ProtectedMachine, NoTestedUndo, ListChange, Extend, Other]
        .into_iter()
        .find(|n| n.code() == code)
        .map(RequestedAction::Never)
        .ok_or_else(|| rej("unknown_action_class"))
}

impl Input {
    fn split(self) -> Result<(ProposalRef, preflight::PreflightRequest)> {
        ensure(self.schema == SCHEMA, "input_schema")?;
        let p = self.proposal;
        let proposal = ProposalRef {
            case_id: p.case_id,
            digest: p.digest,
            created_at_secs: p.created_at_secs,
            not_after_secs: p.not_after_secs,
        };
        let (t, r, s) = (self.telemetry, self.recovery, self.protected);
        let request = preflight::PreflightRequest {
            action: action(&self.action)?,
            target: preflight::PreflightTarget { name: self.target.name, ipv4: self.target.ipv4 },
            management: preflight::ManagementDeps {
                console: self.management.console.into(),
                break_glass: self.management.break_glass.into(),
            },
            telemetry: preflight::TelemetryDeps {
                manager: t.manager.into(),
                sensor: t.sensor.into(),
                witness: t.witness.into(),
                time_sync: t.time_sync.into(),
                clock_offset_secs: t.clock_offset_secs,
            },
            recovery: preflight::RecoveryDeps {
                rollback: r.rollback.into(),
                lease_expiry: r.lease_expiry.into(),
                qualification: r.qualification.into(),
                evidence_custody: r.evidence_custody.into(),
            },
            protected: preflight::ProtectedServiceDeps {
                target_protected: s.target_protected.into(),
                inventory: preflight::DependencyInventory {
                    state: s.inventory.state.into(),
                    evidence: s.inventory.evidence.map(Into::into),
                    dependents: s.inventory.dependents.into_iter().map(Into::into).collect(),
                },
                co_residency: preflight::CoResidency {
                    coupled_to_protected_coresident: s.co_residency.coupled_to_protected_coresident.into(),
                    coupled_to_host_service: s.co_residency.coupled_to_host_service.into(),
                    observation: s.co_residency.observation.into(),
                },
            },
        };
        Ok((proposal, request))
    }
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let o = input_options(args)?;
    let (proposal, request) = read_input::<Input>(&o.path("input")?, &LIMITS)?.split()?;
    let denylist = Denylist::compiled();
    let gate = ActionReadinessGate::new(ReadinessPolicy::compiled(), &denylist).map_err(|e| rej(e.code()))?;
    let report = gate.evaluate(&proposal, &request, &ClockReading::from_clock(clock)).map_err(|e| rej(e.code()))?;
    let bytes = report.canonical_bytes().map_err(|e| rej(e.code()))?;
    let mut text = describe(&report, &bytes, denylist.to_value() == Denylist::default().to_value())?;
    if write_snapshot(&o, &bytes)? {
        text.push_str(SNAPSHOT_NOTE);
    }
    text.push_str("Offline check: nothing was signed, approved or executed.");
    let code = match report.verdict() {
        ReadinessVerdict::AllowForApproval => 0,
        ReadinessVerdict::Hold => 3,
        ReadinessVerdict::Refuse => 4,
    };
    Ok(Answer { code, json: String::from_utf8(bytes).map_err(|_| rej("readiness_encoding"))?, text })
}

fn describe(r: &ReadinessReport, bytes: &[u8], no_protected_list: bool) -> Result<String> {
    let v = spud_proto::strict_json(bytes, &Limits::MANIFEST)?;
    let word = |key| v.get(key).and_then(Value::as_str).unwrap_or("unknown");
    let mut out = String::from(match r.verdict() {
        ReadinessVerdict::AllowForApproval => {
            "READINESS: ALLOW FOR APPROVAL\nEvery dependency is verified. The proposal may be shown to the owner; this is not an approval.\n"
        }
        ReadinessVerdict::Hold => {
            "READINESS: HOLD\nDo not ask the owner yet: wait until everything listed below is verified.\n"
        }
        ReadinessVerdict::Refuse => "READINESS: REFUSE\nDo not propose this.\n",
    });
    let signature = if r.requires_owner_signature() { "required" } else { "unknown" };
    out.push_str(&format!(
        "Owner signature: {signature} (requires_owner_signature: {})\n",
        r.requires_owner_signature()
    ));
    out.push_str(&format!("Action: {}\nCase: {}\n", word("action"), word("case_id")));
    out.push_str(&match v.get("evaluated_at_secs").and_then(Value::as_i64) {
        Some(at) => format!("Evaluated: {}\n", when(at)),
        None => "Evaluated: no. This host has no trusted clock, so no dependency could be judged.\n".to_owned(),
    });
    out.push_str(&match r.valid_before_secs() {
        Some(until) => format!("Expires: {}. Check again after that.\n", when(until)),
        None => "Expires: not applicable; only an allow has an expiry.\n".to_owned(),
    });
    out.push_str(&format!("Blockers: {}\n", r.blockers().len() + r.omitted_blockers() as usize));
    for b in r.blockers() {
        let subject = b.subject.as_deref().map(|s| format!(" [{s}]")).unwrap_or_default();
        out.push_str(&format!(
            "  {} {}/{}{subject}: {}. {}\n",
            b.effect.to_uppercase(),
            b.domain,
            b.check,
            b.problem,
            b.reason
        ));
    }
    if r.omitted_blockers() > 0 {
        out.push_str(&format!("  and {} more, not listed\n", r.omitted_blockers()));
    }
    if no_protected_list {
        out.push_str("  The protected list is not available on this host, so every target counts as protected.\n");
    }
    out.push_str("Recovery obligations:\n");
    for x in r.recovery_obligations() {
        out.push_str(&format!("  {} {}: {}\n", x.phase, x.obligation, x.state));
    }
    let gates: Vec<&str> =
        v.get("remaining_gates").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    out.push_str(&format!("Still to pass, whatever this says: {}\n", gates.join(", ")));
    out.push_str("The input's observations are taken as given: their receipts were not looked up.\n");
    Ok(out)
}
