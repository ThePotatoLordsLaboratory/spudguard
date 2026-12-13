//! Tests of the recovery card. The checklists are made by the evaluator itself, over the crate's
//! synthetic proposal.

use super::*;
use crate::notification_backlog::tests::members;
use serde_json::{Value, json};
use spud_proto::types::EventId;
use spud_remediate::RemediationProposal;
use spud_remediate::proposal::PolicyResultTag;
use spud_remediate::recovery::{
    CredentialRotation, HostContainment, RECEIPT_SCHEMA, ReceiptEvidence, ReceiptKind, ReceiptOutcome, RecoveryReceipt, RecoveryRecord, evaluate,
};
use std::os::unix::fs::PermissionsExt;

const PENDING: &str = "containment_released_credentials_pending";
const CREDENTIAL: &str = "example-credential";

/// One incident, everything but its credentials verified.
struct Incident {
    plan: RemediationProposal,
    case: CaseId,
    now: i64,
}

impl Incident {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let event = EventId::parse(&format!("evt-{}", "a".repeat(64))).unwrap();
        crate::synthetic::save_proposal_for(dir.path(), &event).unwrap();
        let file = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
        let case = CaseId::from_event(&event);
        let mut plan = RemediationProposal::parse_for_case(&case, &std::fs::read(file).unwrap()).unwrap();
        plan.policy.result = PolicyResultTag::Valid;
        let plan = plan.seal().unwrap();
        Incident { now: plan.created_at + 10_000, plan, case }
    }

    fn receipt(&self, kind: ReceiptKind, observed_at: i64, subject: Option<&str>) -> ReceiptEvidence {
        let receipt = RecoveryReceipt {
            schema: RECEIPT_SCHEMA.into(),
            receipt_id: format!("receipt-{observed_at}"),
            kind,
            case_id: self.case.clone(),
            target_digest: spud_proto::digest::digest_value(&spud_proto::Value::from(self.plan.target.target_id.as_str())),
            proposal_digest: self.plan.digest.clone(),
            subject: subject.map(str::to_owned),
            outcome: ReceiptOutcome::Passed,
            observed_at,
            digest: Sha256Hex::zero(),
        }
        .seal()
        .unwrap();
        ReceiptEvidence { recorded_digest: Some(receipt.digest.clone()), receipt }
    }

    fn released(&self) -> RecoveryRecord {
        let (now, made) = (self.now, self.plan.created_at);
        let mut r = RecoveryRecord::new(IncidentClass::HostQuarantine, made - 200);
        r.containment = HostContainment::Released(Box::new(self.receipt(ReceiptKind::ContainmentReleased, now - 200, None)));
        r.fix_applied = Some(self.receipt(ReceiptKind::FixApplied, made + 600, None));
        r.service_health = Some(self.receipt(ReceiptKind::ServiceHealth, now - 100, None));
        r.baseline = Some(self.receipt(ReceiptKind::BaselineRestored, made + 610, None));
        r.sensor_ack = Some(self.receipt(ReceiptKind::SensorAcknowledged, now - 50, None));
        r.blocking_tasks = Some(self.receipt(ReceiptKind::BlockingTasksAttested, made + 620, None));
        r
    }

    /// `rotation` for every credential the plan names and one more.
    fn credentials(&self, mut r: RecoveryRecord, rotation: impl Fn(&Self, &str) -> CredentialRotation) -> RecoveryRecord {
        let named = self.plan.human_tasks.iter().map(|t| t.reference.as_str());
        r.credentials = named.chain([CREDENTIAL]).map(|name| (name.to_owned(), rotation(self, name))).collect();
        r
    }

    fn rotated(&self, name: &str) -> CredentialRotation {
        CredentialRotation::Verified(self.receipt(ReceiptKind::CredentialRotated, self.plan.created_at + 605, Some(name)))
    }

    fn run(&self, r: &RecoveryRecord, plan: bool, clock: bool) -> Vec<u8> {
        let plan = plan.then(|| self.plan.canonical_bytes().unwrap());
        evaluate(&self.case, plan.as_deref(), r, clock.then_some(self.now)).unwrap().canonical_bytes().to_vec()
    }

    fn value(&self, r: &RecoveryRecord) -> Value {
        serde_json::from_slice(&self.run(r, true, true)).unwrap()
    }
}

/// Released, with the credential `name` still pending, as evaluated at `made`.
pub(crate) fn pending(made: i64, name: &str) -> Value {
    let i = Incident::new();
    let mut r = i.released();
    r.credentials.insert(name.into(), CredentialRotation::Pending);
    with(i.value(&r), "/evaluated_at", json!(made))
}

/// Everything verified, as evaluated at `made`.
pub(crate) fn recovered(made: i64) -> Value {
    let i = Incident::new();
    with(i.value(&i.credentials(i.released(), Incident::rotated)), "/evaluated_at", json!(made))
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    *v.pointer_mut(pointer).unwrap_or_else(|| panic!("{pointer}")) = new;
    v
}

fn read(v: &Value) -> Result<Checklist> {
    parse(&serde_json::to_vec(v).unwrap())
}

fn page(v: &Value, now: f64) -> String {
    render(&read(v).unwrap(), now).into_string()
}

/// No words that could be taken for "it is over".
pub(crate) fn never_reads_as_recovered(html: &str, what: &str) {
    let text = html.to_lowercase();
    for forbidden in ["fully recovered", "fully_recovered", "fully-recovered", "every item was verified"] {
        assert!(!text.contains(forbidden), "{what}: {forbidden}");
    }
}

// ------------------------------------------------------------------ released is not recovered

#[test]
fn a_released_machine_with_credentials_not_settled_is_never_shown_as_recovered() {
    let i = Incident::new();
    let with_all = |rotation: fn(&Incident, &str) -> CredentialRotation| i.credentials(i.released(), rotation);
    let mut one_left = with_all(Incident::rotated);
    one_left.credentials.insert(CREDENTIAL.into(), CredentialRotation::Unknown);
    for (what, record) in [
        ("nobody said anything", i.released()),
        ("pending", with_all(|_, _| CredentialRotation::Pending)),
        ("unknown", with_all(|_, _| CredentialRotation::Unknown)),
        ("all but one rotated", one_left),
        ("another credential's receipt", with_all(|i, _| i.rotated("another"))),
        ("a release offered as a rotation", with_all(|i, name| CredentialRotation::Verified(i.receipt(ReceiptKind::ContainmentReleased, i.now - 200, Some(name))))),
    ] {
        let v = i.value(&record);
        assert_eq!(v["status"], PENDING, "{what}");
        // However old or new the reading is.
        for now in [i.now as f64, i.now as f64 + 1e9, 0.0, f64::NAN] {
            let html = page(&v, now);
            never_reads_as_recovered(&html, what);
            assert!(html.contains("role=\"alert\"") && html.contains(CREDENTIALS_PENDING) && html.contains("This incident is not over."), "{what}");
            assert!(html.contains(PENDING) && html.contains("notice tone-bad"), "{what}");
            // The alert is the first thing on the card.
            assert!(html.find("class=\"notice").unwrap() == html.find("class=\"notice tone-bad").unwrap(), "{what}");
        }
    }
}

#[test]
fn a_file_that_calls_it_recovered_while_credentials_are_pending_is_refused() {
    let v = pending(NOW, CREDENTIAL);
    let said = with(with(v.clone(), "/status", json!("fully_recovered")), "/fully_recovered", json!(true));
    for (what, v) in [
        ("the status", with(v.clone(), "/status", json!("fully_recovered"))),
        ("the flag", with(v.clone(), "/fully_recovered", json!(true))),
        ("both", said.clone()),
        ("both, and the item", with(with(said.clone(), "/items/7/state", json!("verified")), "/items/7/problem", Value::Null)),
        ("both, and the state", with(said, "/credentials/state", json!("verified"))),
        ("incomplete only", with(v, "/status", json!("incomplete"))),
    ] {
        assert_eq!(read(&v).unwrap_err(), CONTRADICTION, "{what}");
    }
}

const NOW: i64 = 1_800_000_000;

#[test]
fn recovered_holds_only_as_long_as_the_readings_behind_it() {
    let v = recovered(NOW);
    assert_eq!(v["status"], "fully_recovered");
    for (now, fresh) in [
        (NOW as f64, true),
        ((NOW + SENSOR_ACK_MAX_AGE_S) as f64, true),
        ((NOW + SENSOR_ACK_MAX_AGE_S + 1) as f64, false),
        ((NOW - MAX_FUTURE_SKEW_S) as f64, true),
        ((NOW - MAX_FUTURE_SKEW_S - 1) as f64, false),
        (f64::NAN, false),
        (f64::INFINITY, false),
    ] {
        let html = page(&v, now);
        assert_eq!(html.contains("Fully recovered when it was evaluated."), fresh, "{now}");
        assert_eq!(html.contains("not known now."), !fresh, "{now}");
        assert_eq!(html.contains("notice tone-ok"), fresh, "{now}");
    }
}

#[test]
fn still_contained_or_incomplete_says_so_and_that_credentials_are_open() {
    let i = Incident::new();
    let mut held = i.released();
    held.containment = HostContainment::Contained;
    let html = page(&i.value(&held), i.now as f64);
    assert!(html.contains("the machine is still contained.") && html.contains("Credentials are not settled.") && html.contains("containment_active"));
    never_reads_as_recovered(&html, "contained");
    // Released, but on a receipt nobody can check: not the status above, and still said.
    let mut unproved = i.released();
    unproved.containment = HostContainment::Unknown;
    let html = page(&i.value(&unproved), i.now as f64);
    assert!(html.contains("incomplete") && html.contains("Credentials are not settled.") && html.contains("whether the machine is contained is not known"));
    never_reads_as_recovered(&html, "unknown");
    // No plan, and no clock.
    for (plan, clock) in [(false, true), (true, false), (false, false)] {
        let r = i.credentials(i.released(), Incident::rotated);
        let c = parse(&i.run(&r, plan, clock)).unwrap();
        let html = render(&c, i.now as f64).into_string();
        assert_eq!((c.status, c.evaluated_at().is_some()), (RecoveryStatus::Incomplete, clock));
        assert!(html.contains("Not recovered") && (clock || html.contains("no trusted clock")));
        never_reads_as_recovered(&html, "no plan or clock");
    }
}

#[test]
fn a_reference_is_redacted() {
    let html = page(&pending(NOW, "192.0.2.7"), NOW as f64);
    assert!(html.contains("[redacted-ip]") && !html.contains("192.0.2.7"));
    assert_eq!(read(&with(pending(NOW, CREDENTIAL), "/credentials/references/0/reference", json!("<b>x</b>"))).unwrap_err(), FORMAT);
}

// ------------------------------------------------------------------ what it refuses

#[test]
fn claims_and_contradictions_are_refused() {
    for (pointer, value, code) in [
        ("/read_only", json!(false), AUTHORITY),
        ("/execution_available", json!(true), AUTHORITY),
        ("/can_release", json!(true), AUTHORITY),
        ("/closes_case", json!(true), AUTHORITY),
        ("/host_containment/establishes_credential_safety", json!(true), AUTHORITY),
        ("/credentials/closed_by_host_release", json!(true), AUTHORITY),
        ("/schema", json!("spudguard.recovery-checklist.v2"), UNSUPPORTED),
        ("/privacy", json!("public"), UNSUPPORTED),
        ("/status", json!("done"), UNSUPPORTED),
        ("/limitations", json!([]), UNSUPPORTED),
        ("/items", json!([]), UNSUPPORTED),
        ("/items/0/item", json!("credential_rotation"), UNSUPPORTED),
        ("/items/0/state", json!("fine"), UNSUPPORTED),
        ("/incident_classes", json!(["prank"]), UNSUPPORTED),
        ("/credentials/indicated_by", json!(["a guess"]), UNSUPPORTED),
        ("/case_id", json!("case-1"), FORMAT),
        ("/target_digest", json!("box.lan"), FORMAT),
        ("/evaluated_at", json!(0), FORMAT),
        ("/incident_classes", json!([]), CONTRADICTION),
        ("/incident_classes", json!(["host_quarantine", "host_quarantine"]), CONTRADICTION),
        ("/evaluated_at", Value::Null, CONTRADICTION),
        ("/proposal_digest", Value::Null, CONTRADICTION),
        ("/credentials/indicated_by", Value::Null, CONTRADICTION),
        ("/credentials/references", json!([]), CONTRADICTION),
        ("/host_containment/release", json!("pending"), CONTRADICTION),
        ("/items/3/state", json!("failed"), CONTRADICTION),
        ("/items/3/state", json!("not_required"), CONTRADICTION),
        ("/items/7/state", json!("pending"), CONTRADICTION),
    ] {
        assert_eq!(read(&with(recovered(NOW), pointer, value)).unwrap_err(), code, "{pointer}");
    }
    // "Not required" needs a reason this incident accepts.
    let mut v = recovered(NOW);
    for r in v["credentials"]["references"].as_array_mut().unwrap() {
        r["state"] = json!("not_required");
        r["not_required_reason"] = json!("no_credential_exposure");
    }
    v["credentials"]["state"] = json!("not_required");
    v["items"][7]["state"] = json!("not_required");
    v["credentials"]["indicated_by"] = json!([]);
    assert!(page(&v, NOW as f64).contains("not required: not exposed"));
    for (pointer, value) in [
        ("/incident_classes", json!(["credential_access"])),
        ("/incident_classes", json!(["canary_trigger"])),
        ("/credentials/indicated_by", json!(["credential_action"])),
        ("/credentials/references/0/not_required_reason", Value::Null),
    ] {
        assert_eq!(read(&with(v.clone(), pointer, value)).unwrap_err(), CONTRADICTION, "{pointer}");
    }
}

#[test]
fn every_member_must_be_there_no_other_may_and_the_bytes_are_the_evaluators() {
    let v = pending(NOW, CREDENTIAL);
    for (at, member) in members(&v) {
        let mut cut = v.clone();
        cut.pointer_mut(&at).unwrap().as_object_mut().unwrap().remove(&member);
        assert_eq!(read(&cut).unwrap_err(), FORMAT, "{at}/{member}");
    }
    for at in ["", "/items/0", "/host_containment", "/credentials", "/credentials/references/0"] {
        let mut more = v.clone();
        more.pointer_mut(at).unwrap().as_object_mut().unwrap().insert("note".into(), json!("x"));
        assert_eq!(read(&more).unwrap_err(), FORMAT, "{at}");
    }
    for bad in [b"".to_vec(), b"{}".to_vec(), serde_json::to_vec_pretty(&v).unwrap(), vec![b' '; MAX_CHECKLIST_BYTES + 1]] {
        assert_eq!(parse(&bad).unwrap_err(), FORMAT);
    }
}

#[test]
fn the_longest_list_is_read_and_stays_small() {
    let i = Incident::new();
    let mut r = i.released();
    for n in 0..MAX_CREDENTIALS {
        r.credentials.insert(format!("{n:0>64}"), CredentialRotation::Pending);
    }
    let html = page(&i.value(&r), i.now as f64);
    assert!(html.contains(&format!("{:0>64}", 15)) && html.len() < 32 * 1024, "{}", html.len());
}
