//! Tests of the readiness card. The verdicts are made by the gate itself.

use super::*;
use crate::notification_backlog::tests::members;
use serde_json::{Value, json};
use spud_proto::types::{EventId, Protection};
use spud_response::auto::Fact;
use spud_response::deadline::TimePoint;
use spud_response::denylist::{Denylist, enable_test_site};
use spud_response::preflight::{
    CoResidency, DependencyInventory, Dependent, EvidenceRef, InventoryState, ManagementDeps, Observation, PathDependency,
    PreflightRequest, PreflightTarget, ProtectedServiceDeps, RecoveryDeps, Relation, RequestedAction, Safeguard, ServiceRole, TelemetryDeps,
};
use spud_response::readiness::{ActionReadinessGate, ClockReading, ProposalRef, ReadinessPolicy};

const NOW: i64 = 1_800_000_000;
const ACTING: [ActionClass; 4] =
    [ActionClass::BlockAddress, ActionClass::RestrictGuest, ActionClass::IsolateGuest, ActionClass::CollectEvidence];

/// Everything verified at `now`.
fn request(action: RequestedAction, now: i64) -> PreflightRequest {
    let seen = |id: &str| EvidenceRef {
        id: id.into(),
        digest: spud_proto::digest::sha256_hex(id.as_bytes()).as_str().to_owned(),
        observed_at_secs: now - 10,
        source: "spudd".into(),
    };
    let ok = |id: &str| Observation::verified(seen(id));
    let path = |id: &str| PathDependency { health: ok(id), shares_fate_with_target: Fact::No, independence: ok(id) };
    let guard = |id: &str| Safeguard { present: Fact::Yes, observation: ok(id) };
    PreflightRequest {
        action,
        target: PreflightTarget { name: "example-guest".into(), ipv4: Vec::new() },
        management: ManagementDeps { console: path("console"), break_glass: path("break-glass") },
        telemetry: TelemetryDeps { manager: ok("manager"), sensor: ok("sensor"), witness: ok("witness"), time_sync: ok("time"), clock_offset_secs: Some(0) },
        recovery: RecoveryDeps { rollback: guard("rollback"), lease_expiry: guard("lease"), qualification: ok("qualified"), evidence_custody: ok("custody") },
        protected: ProtectedServiceDeps {
            target_protected: Fact::No,
            inventory: DependencyInventory { state: InventoryState::Complete, evidence: Some(seen("inventory")), dependents: Vec::new() },
            co_residency: CoResidency { coupled_to_protected_coresident: Fact::No, coupled_to_host_service: Fact::No, observation: ok("co-residency") },
        },
    }
}

fn proposal(now: i64) -> ProposalRef {
    ProposalRef {
        case_id: CaseId::from_event(&EventId::parse(&format!("evt-{}", "a".repeat(64))).unwrap()),
        digest: spud_proto::digest::sha256_hex(b"proposal"),
        created_at_secs: now - 60,
        not_after_secs: Some(now + 540),
    }
}

fn at(secs: i64) -> ClockReading {
    ClockReading::Trusted(TimePoint { wall_ms: secs * 1000, boot_ms: 1, boot_id: "boot-a".into() })
}

fn gate(p: &ProposalRef, r: &PreflightRequest, clock: &ClockReading) -> Vec<u8> {
    enable_test_site();
    let list = Denylist::compiled();
    ActionReadinessGate::new(ReadinessPolicy::compiled(), &list).unwrap().evaluate(p, r, clock).unwrap().canonical_bytes().unwrap()
}

fn class(c: ActionClass) -> RequestedAction {
    RequestedAction::Class(c)
}

/// "Ready", made at `now` and good for nine minutes.
pub(crate) fn allow(now: i64) -> Value {
    serde_json::from_slice(&gate(&proposal(now), &request(class(ActionClass::IsolateGuest), now), &at(now))).unwrap()
}

/// "Refused" at `now`, over a dependent named `name`.
pub(crate) fn refuse(now: i64, name: &str) -> Value {
    let mut r = request(class(ActionClass::IsolateGuest), now);
    r.protected.inventory.dependents = vec![Dependent {
        name: name.into(), ipv4: Vec::new(), relation: Relation::DependsOnTarget, role: ServiceRole::Dns, protection: Protection::DailyUse,
    }];
    serde_json::from_slice(&gate(&proposal(now), &r, &at(now))).unwrap()
}

/// "On hold" at `now`: two dependencies are not known.
fn hold(now: i64) -> Value {
    let mut r = request(class(ActionClass::IsolateGuest), now);
    r.telemetry.witness = Observation::unknown();
    r.recovery.rollback.observation = Observation::unknown();
    serde_json::from_slice(&gate(&proposal(now), &r, &at(now))).unwrap()
}

fn read(v: &Value) -> Result<ActionReadiness> {
    parse(&serde_json::to_vec(v).unwrap())
}

fn page(v: &Value, now: f64) -> String {
    render(&read(v).unwrap(), now).into_string()
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    v
}

// ------------------------------------------------------------------ what the gate writes is read

#[test]
fn every_acting_class_can_be_ready_and_none_is_ever_approved() {
    for c in ACTING {
        let v: Value = serde_json::from_slice(&gate(&proposal(NOW), &request(class(c), NOW), &at(NOW))).unwrap();
        let html = page(&v, NOW as f64);
        for want in ["Ready to be put to you.", "This is not an approval.", SIGNATURE, c.plain(), "owner signature", "Nothing, when it was evaluated.", "Ready until"] {
            assert!(html.contains(want), "{c:?}: {want}");
        }
        assert!(!html.contains("tone-ok") && !html.contains("not verified"), "{c:?}");
        // Collecting evidence owes nothing afterwards; the rest owe a rotation among others.
        assert_eq!(html.contains("credential rotation"), c != ActionClass::CollectEvidence, "{c:?}");
    }
}

#[test]
fn a_hold_and_a_refusal_list_what_blocks_them() {
    let html = page(&hold(NOW), NOW as f64);
    for want in ["On hold.", "witness", "rollback", "Nothing verified is known about this dependency.", "holds", "not verified", SIGNATURE] {
        assert!(html.contains(want), "{want}");
    }
    assert!(!html.contains("Ready to be put to you.") && !html.contains("Ready until"));
    let html = page(&refuse(NOW, "resolver-a"), NOW as f64);
    for want in ["Refused.", "Do not propose this action.", "resolver-a", "Critical infrastructure depends on or runs on the target.", "refuses", SIGNATURE] {
        assert!(html.contains(want), "{want}");
    }
    for never in NEVER {
        let v: Value = serde_json::from_slice(&gate(&proposal(NOW), &request(RequestedAction::Never(never), NOW), &at(NOW))).unwrap();
        assert!(page(&v, NOW as f64).contains("This action is never automatic."), "{never:?}");
    }
}

/// The gate's own nine timing findings, as it writes them.
#[test]
fn every_timing_refusal_of_the_gate_is_read() {
    let r = request(class(ActionClass::BlockAddress), NOW);
    let mut unqualified = r.clone();
    unqualified.telemetry.clock_offset_secs = None;
    let made = |created: i64, end: Option<i64>| ProposalRef { created_at_secs: created, not_after_secs: end, ..proposal(NOW) };
    let bad = ClockReading::Trusted(TimePoint { wall_ms: NOW * 1000, boot_ms: -1, boot_id: "boot-a".into() });
    for ((_, _, problem, reason), p, r, clock) in [
        (TIMING[0], proposal(NOW), &r, ClockReading::Unknown),
        (TIMING[1], proposal(NOW), &r, bad),
        (TIMING[2], proposal(NOW), &unqualified, at(NOW)),
        (TIMING[3], made(NOW - 60, None), &r, at(NOW)),
        (TIMING[4], made(NOW - 60, Some(NOW - 60)), &r, at(NOW)),
        (TIMING[5], made(NOW - 60, Some(NOW + 90_000)), &r, at(NOW)),
        (TIMING[6], made(NOW - 60, Some(NOW)), &r, at(NOW)),
        (TIMING[7], made(NOW - 30_000, Some(NOW + 60)), &r, at(NOW)),
        (TIMING[8], made(NOW + 60, Some(NOW + 120)), &r, at(NOW)),
    ] {
        let v: Value = serde_json::from_slice(&gate(&p, r, &clock)).unwrap();
        let html = page(&v, NOW as f64);
        assert!(html.contains(problem) && html.contains(reason) && html.contains("Refused."), "{problem}");
    }
}

#[test]
fn a_ready_that_has_lapsed_or_cannot_be_placed_in_time_is_not_ready() {
    let v = allow(NOW);
    let end = v["valid_before_secs"].as_i64().unwrap();
    for (now, title) in [
        (NOW as f64, "Ready to be put to you."),
        ((end - 1) as f64, "Ready to be put to you."),
        (end as f64, "No longer ready: it has lapsed."),
        (1e15, "No longer ready: it has lapsed."),
        ((NOW - 1) as f64, "Not ready: dated in the future."),
        (f64::NAN, "Not known whether it is still ready."),
        (-1.0, "Not known whether it is still ready."),
    ] {
        let html = page(&v, now);
        for other in ["Ready to be put to you.", "No longer ready: it has lapsed.", "Not ready: dated in the future.", "Not known whether it is still ready."] {
            assert_eq!(html.contains(other), other == title, "{now}: {other}");
        }
    }
}

#[test]
fn a_dependents_name_is_redacted_and_escaped() {
    let html = page(&refuse(NOW, "box.lan"), NOW as f64);
    assert!(html.contains("[redacted-host]") && !html.contains("box.lan"));
    assert_eq!(read(&with(refuse(NOW, "x"), "/blockers/0/subject", json!("<b>x</b>"))).unwrap_err(), FORMAT);
}

// ------------------------------------------------------------------ what it refuses

#[test]
fn a_file_that_claims_authority_or_waives_the_signature_is_refused() {
    let mut fewer = allow(NOW);
    fewer["remaining_gates"].as_array_mut().unwrap().retain(|g| g != "owner_signature");
    assert_eq!(read(&fewer).unwrap_err(), AUTHORITY);
    for (pointer, value, code) in [
        ("/read_only", json!(false), AUTHORITY),
        ("/execution_available", json!(true), AUTHORITY),
        ("/grants_authority", json!(true), AUTHORITY),
        ("/requires_owner_signature", json!(false), AUTHORITY),
        ("/schema", json!("spudguard.action-readiness.v2"), UNSUPPORTED),
        ("/privacy", json!("public"), UNSUPPORTED),
        ("/verdict", json!("approved"), UNSUPPORTED),
        ("/action", json!("sever_everything"), UNSUPPORTED),
        ("/case_id", json!("case-1"), FORMAT),
        ("/proposal_digest", json!("0".repeat(64)), FORMAT),
        ("/target_digest", json!("box.lan"), FORMAT),
        ("/evaluated_at_secs", json!(0), FORMAT),
    ] {
        assert_eq!(read(&with(allow(NOW), pointer, value)).unwrap_err(), code, "{pointer}");
    }
}

#[test]
fn a_verdict_its_own_blockers_contradict_is_refused() {
    let (allow, hold, refuse) = (allow(NOW), hold(NOW), refuse(NOW, "resolver-a"));
    for (what, v) in [
        ("a hold called ready", with(hold.clone(), "/verdict", json!("allow_for_approval"))),
        ("a refusal called a hold", with(refuse.clone(), "/verdict", json!("hold"))),
        ("a refusal with its blockers gone", with(refuse.clone(), "/blockers", json!([]))),
        ("a ready that blocks", with(allow.clone(), "/verdict", json!("refuse"))),
        ("a ready with no end", with(allow.clone(), "/valid_before_secs", Value::Null)),
        ("a ready that never was", with(allow.clone(), "/valid_before_secs", json!(NOW))),
        ("a ready for ever", with(allow.clone(), "/valid_before_secs", json!(i64::MAX))),
        ("a hold with an end", with(hold.clone(), "/valid_before_secs", json!(NOW + 60))),
        ("a ready with no time", with(allow.clone(), "/evaluated_at_secs", Value::Null)),
        ("a ready nothing was checked for", with(allow.clone(), "/dependencies_evaluated", json!(false))),
        ("a ready with blockers left off", with(allow.clone(), "/omitted_blockers", json!(1))),
        ("a ready that is never automatic", with(allow.clone(), "/action", json!("never_automatic_sever"))),
        ("a ready of a class that is shadow only", with(allow.clone(), "/action", json!("exact_undo_fix"))),
        ("a ready with an undo not verified", with(allow.clone(), "/recovery_obligations/0/state", json!("unverified"))),
        ("a debt said to be paid", with(allow.clone(), "/recovery_obligations/7/state", json!("verified"))),
        ("a debt left out", with(allow.clone(), "/recovery_obligations", json!([]))),
        ("a refusal that only holds", with(refuse.clone(), "/blockers/0/effect", json!("hold"))),
        ("a hold about a dependent nobody named", with(hold.clone(), "/blockers/0/subject", json!("resolver-a"))),
    ] {
        assert_eq!(read(&v).unwrap_err(), CONTRADICTION, "{what}");
    }
    // A reason, check or problem in other words than the gate's.
    for (pointer, value) in [
        ("/blockers/0/reason", json!("See https://example.org/x?token=abcdef")),
        ("/blockers/0/check", json!("box.lan")),
        ("/blockers/0/domain", json!("clock")),
        ("/blockers/0/problem", json!("fine")),
    ] {
        assert_eq!(read(&with(hold.clone(), pointer, value)).unwrap_err(), UNSUPPORTED, "{pointer}");
    }
}

#[test]
fn every_member_must_be_there_no_other_may_and_the_bytes_are_the_gates() {
    let v = refuse(NOW, "resolver-a");
    for (at, member) in members(&v) {
        let mut cut = v.clone();
        cut.pointer_mut(&at).unwrap().as_object_mut().unwrap().remove(&member);
        assert_eq!(read(&cut).unwrap_err(), FORMAT, "{at}/{member}");
    }
    for at in ["", "/blockers/0", "/recovery_obligations/0"] {
        let mut more = v.clone();
        more.pointer_mut(at).unwrap().as_object_mut().unwrap().insert("note".into(), json!("x"));
        assert_eq!(read(&more).unwrap_err(), FORMAT, "{at}");
    }
    for bad in [b"".to_vec(), b"{}".to_vec(), serde_json::to_vec_pretty(&v).unwrap(), vec![b' '; MAX_READINESS_BYTES + 1]] {
        assert_eq!(parse(&bad).unwrap_err(), FORMAT);
    }
}

#[test]
fn the_longest_list_is_read_and_stays_small() {
    let mut r = request(class(ActionClass::IsolateGuest), NOW);
    r.protected.inventory.dependents = (0..64)
        .map(|i| Dependent { name: format!("{i:0>128}"), ipv4: Vec::new(), relation: Relation::DependsOnTarget, role: ServiceRole::Dns, protection: Protection::Protected })
        .collect();
    let v: Value = serde_json::from_slice(&gate(&proposal(NOW), &r, &at(NOW))).unwrap();
    let html = page(&v, NOW as f64);
    assert!(html.contains("64 more are not listed.") && html.len() < 64 * 1024, "{}", html.len());
}
