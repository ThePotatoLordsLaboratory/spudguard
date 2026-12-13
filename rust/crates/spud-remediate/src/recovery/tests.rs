//! Tests of the post-recovery checklist.

use super::*;
use crate::facts::{Account, Assurance, Fact, FactAlias, FactBody, ShellClass};
use crate::policy::tests::{fixture, key_proposal};
use crate::proposal::{EvidenceRef, HumanTask};
use spud_proto::types::EventId;
use std::cell::RefCell;

mod scenarios;

pub(super) const CREDENTIAL: &str = "incident-credential-review";

/// One incident: contained, fixed, released, then checked.
pub(super) struct Incident {
    plan: RemediationProposal,
    pub(super) case: CaseId,
    pub(super) now: i64,
    /// Receipts handed out, so each has its own identifier.
    made: RefCell<u32>,
}

impl Incident {
    fn new(mut plan: RemediationProposal, event: &EventId) -> Self {
        let case = CaseId::from_event(event);
        plan.case_ids = vec![case.clone()];
        plan.policy.result = PolicyResultTag::Valid;
        let plan = plan.seal().unwrap();
        let now = plan.created_at + 10_000;
        Incident { plan, case, now, made: RefCell::new(0) }
    }

    /// A plan that says nothing about credentials.
    pub(super) fn plain() -> Self {
        let (p, event) = fixture();
        Incident::new(p, &event)
    }

    /// A plan with these owner tasks.
    pub(super) fn with_tasks(tasks: &[(HumanTaskKind, &str, bool)]) -> Self {
        let (mut p, event) = fixture();
        for (kind, reference, blocks_release) in tasks {
            p.human_tasks.push(HumanTask {
                kind: *kind,
                reference: (*reference).into(),
                blocks_release: *blocks_release,
                evidence: vec![EvidenceRef::Event(event.clone())],
            });
        }
        Incident::new(p, &event)
    }

    fn contained(&self) -> i64 {
        self.plan.created_at - 200
    }
    fn fixed(&self) -> i64 {
        self.plan.created_at + 600
    }
    fn released(&self) -> i64 {
        self.now - 200
    }

    fn receipt(&self, kind: ReceiptKind, observed_at: i64) -> RecoveryReceipt {
        *self.made.borrow_mut() += 1;
        RecoveryReceipt {
            schema: RECEIPT_SCHEMA.into(),
            receipt_id: format!("receipt-{}", self.made.borrow()),
            kind,
            case_id: self.case.clone(),
            target_digest: crate::decision_card::target_id_digest(&self.plan),
            proposal_digest: self.plan.digest.clone(),
            subject: None,
            outcome: ReceiptOutcome::Passed,
            observed_at,
            digest: Sha256Hex::zero(),
        }
    }

    fn evidence(&self, kind: ReceiptKind, observed_at: i64) -> ReceiptEvidence {
        recorded(self.receipt(kind, observed_at))
    }

    fn credential(&self, kind: ReceiptKind, reference: &str) -> ReceiptEvidence {
        recorded(RecoveryReceipt { subject: Some(reference.into()), ..self.receipt(kind, self.fixed() + 5) })
    }

    fn rotated(&self, reference: &str) -> CredentialRotation {
        CredentialRotation::Verified(self.credential(ReceiptKind::CredentialRotated, reference))
    }

    pub(super) fn excused(&self, reason: NotRequiredReason) -> CredentialRotation {
        CredentialRotation::NotRequired { reason, evidence: self.credential(reason.receipt_kind(), CREDENTIAL) }
    }

    /// Everything verified.
    pub(super) fn complete(&self, class: IncidentClass) -> RecoveryRecord {
        let mut r = RecoveryRecord::new(class, self.contained());
        r.containment =
            HostContainment::Released(Box::new(self.evidence(ReceiptKind::ContainmentReleased, self.released())));
        r.fix_applied = Some(self.evidence(ReceiptKind::FixApplied, self.fixed()));
        r.service_health = Some(self.evidence(ReceiptKind::ServiceHealth, self.now - 100));
        r.baseline = Some(self.evidence(ReceiptKind::BaselineRestored, self.fixed() + 10));
        r.sensor_ack = Some(self.evidence(ReceiptKind::SensorAcknowledged, self.now - 50));
        r.credentials.insert(CREDENTIAL.into(), self.rotated(CREDENTIAL));
        r
    }

    pub(super) fn run(&self, record: &RecoveryRecord) -> RecoveryChecklist {
        self.run_at(record, Some(self.now))
    }

    pub(super) fn run_at(&self, record: &RecoveryRecord, now: Option<i64>) -> RecoveryChecklist {
        let c = evaluate(&self.case, Some(&self.plan.canonical_bytes().unwrap()), record, now).unwrap();
        assert_invariants(&c);
        c
    }
}

fn recorded(r: RecoveryReceipt) -> ReceiptEvidence {
    let receipt = r.seal().unwrap();
    ReceiptEvidence { recorded_digest: Some(receipt.digest.clone()), receipt }
}

fn at<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(v, |v, k| v.get(k).unwrap_or_else(|| panic!("missing {k}")))
}

/// What is true of every checklist, whatever the input.
fn assert_invariants(c: &RecoveryChecklist) {
    let v = c.as_value();
    assert!(c.canonical_bytes().len() <= MAX_CHECKLIST_BYTES);
    assert_eq!(at(v, &["read_only"]), &Value::from(true));
    for flag in ["execution_available", "can_release", "closes_case"] {
        assert_eq!(at(v, &[flag]), &Value::from(false), "{flag}");
    }
    assert_eq!(at(v, &["host_containment", "establishes_credential_safety"]), &Value::from(false));
    assert_eq!(at(v, &["credentials", "closed_by_host_release"]), &Value::from(false));
    assert_eq!(at(v, &["status"]), &Value::from(c.status().code()));
    assert_eq!(at(v, &["fully_recovered"]), &Value::from(c.is_fully_recovered()));
    // Eight items, each once, each settled or explained.
    let order: Vec<_> = c.items().iter().map(|i| i.item).collect();
    assert_eq!(order.len(), 8);
    assert!(order.windows(2).all(|w| w[0] < w[1]));
    for i in c.items() {
        assert_eq!(i.state.is_settled(), i.problem.is_none(), "{i:?}");
    }
    // The one rule that matters most.
    assert_eq!(c.is_fully_recovered(), c.items().iter().all(|i| i.state.is_settled()));
}

fn problem(c: &RecoveryChecklist, item: Item) -> Option<Problem> {
    c.items().iter().find(|i| i.item == item).unwrap().problem
}

fn state(c: &RecoveryChecklist, item: Item) -> ItemState {
    c.items().iter().find(|i| i.item == item).unwrap().state
}

fn err(case: &CaseId, plan: Option<&[u8]>, record: &RecoveryRecord, now: Option<i64>) -> &'static str {
    evaluate(case, plan, record, now).unwrap_err().code()
}

pub(super) const CLASSES: [IncidentClass; 6] = [
    IncidentClass::CredentialAccess,
    IncidentClass::PrivilegeEscalation,
    IncidentClass::CanaryTrigger,
    IncidentClass::HoneyfileTrigger,
    IncidentClass::HostQuarantine,
    IncidentClass::Unclassified,
];

type Slot = fn(&mut RecoveryRecord) -> &mut ReceiptEvidence;

/// Every receipt of a complete record, with the item it settles.
fn slots() -> [(Item, Slot); 6] {
    [
        (Item::FixApplied, |r| r.fix_applied.as_mut().unwrap()),
        (Item::ContainmentRelease, |r| match &mut r.containment {
            HostContainment::Released(e) => e,
            _ => panic!("not released"),
        }),
        (Item::ServiceHealth, |r| r.service_health.as_mut().unwrap()),
        (Item::BaselineRestore, |r| r.baseline.as_mut().unwrap()),
        (Item::SensorAcknowledgement, |r| r.sensor_ack.as_mut().unwrap()),
        (Item::CredentialRotation, |r| match r.credentials.get_mut(CREDENTIAL) {
            Some(CredentialRotation::Verified(e)) => e,
            _ => panic!("not verified"),
        }),
    ]
}

// ---- Fully recovered ----

#[test]
fn a_complete_record_is_fully_recovered_for_every_class() {
    let i = Incident::plain();
    for class in CLASSES {
        let c = i.run(&i.complete(class));
        assert_eq!(c.status(), RecoveryStatus::FullyRecovered, "{class:?}: {:?}", c.items());
        assert!(c.is_fully_recovered());
        assert_eq!(at(c.as_value(), &["incident_classes"]), &Value::Array(vec![Value::from(class.code())]));
    }
    // A rollback to before the incident stands in for the baseline restore.
    let mut r = i.complete(IncidentClass::CredentialAccess);
    r.baseline = Some(i.evidence(ReceiptKind::RolledBackToPreIncident, i.fixed() + 10));
    assert!(i.run(&r).is_fully_recovered());
}

#[test]
fn the_checklist_is_deterministic_and_names_no_target() {
    let i = Incident::plain();
    let r = i.complete(IncidentClass::CredentialAccess);
    let (a, b) = (i.run(&r), i.run(&r));
    assert_eq!(a.canonical_bytes(), b.canonical_bytes());
    let text = String::from_utf8(a.canonical_bytes().to_vec()).unwrap();
    assert!(!text.contains(&i.plan.target.target_id));
    assert_eq!(at(a.as_value(), &["proposal_digest"]), &Value::from(i.plan.digest.as_str()));
    let parsed = spud_proto::strict_json(a.canonical_bytes(), &Limits::MANIFEST).unwrap();
    assert_eq!(&parsed, a.as_value());
}

// ---- Releasing the host is not rotating the credentials ----

#[test]
fn a_released_host_with_rotation_pending_is_not_recovered() {
    let i = Incident::plain();
    for class in CLASSES {
        for (rotation, why, at_state) in [
            (CredentialRotation::Pending, Problem::RotationPending, ItemState::Pending),
            (CredentialRotation::Unknown, Problem::RotationUnknown, ItemState::Unknown),
        ] {
            let mut r = i.complete(class);
            r.credentials.insert(CREDENTIAL.into(), rotation);
            let c = i.run(&r);
            assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending, "{class:?}");
            assert_eq!(c.status().code(), "containment_released_credentials_pending");
            assert!(!c.is_fully_recovered());
            // The release itself is verified, and settles nothing else.
            assert_eq!(state(&c, Item::ContainmentRelease), ItemState::Verified);
            assert_eq!(problem(&c, Item::CredentialRotation), Some(why));
            assert_eq!(state(&c, Item::CredentialRotation), at_state);
        }
        // Saying nothing about credentials is not saying they are safe.
        let mut r = i.complete(class);
        r.credentials.clear();
        let c = i.run(&r);
        assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending);
        assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::RotationUnknown));
    }
}

#[test]
fn credentials_stay_pending_even_when_other_items_also_fail() {
    let i = Incident::plain();
    let mut r = i.complete(IncidentClass::CredentialAccess);
    r.credentials.insert(CREDENTIAL.into(), CredentialRotation::Pending);
    r.baseline = None;
    let c = i.run(&r);
    assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending);
    assert_eq!(problem(&c, Item::BaselineRestore), Some(Problem::ReceiptMissing));
}

#[test]
fn rotated_credentials_do_not_release_the_host() {
    let i = Incident::plain();
    let mut r = i.complete(IncidentClass::CredentialAccess);
    r.containment = HostContainment::Contained;
    let c = i.run(&r);
    assert_eq!(c.status(), RecoveryStatus::ContainmentActive);
    assert_eq!(problem(&c, Item::ContainmentRelease), Some(Problem::StillContained));
    assert_eq!(state(&c, Item::CredentialRotation), ItemState::Verified);
    // Not knowing is not having been released.
    r.containment = HostContainment::Unknown;
    let c = i.run(&r);
    assert_eq!(c.status(), RecoveryStatus::Incomplete);
    assert_eq!(problem(&c, Item::ContainmentRelease), Some(Problem::ContainmentUnknown));
}

#[test]
fn a_host_receipt_never_counts_as_rotation() {
    let i = Incident::plain();
    for kind in [
        ReceiptKind::ContainmentReleased,
        ReceiptKind::BaselineRestored,
        ReceiptKind::ServiceHealth,
        ReceiptKind::NoCredentialExposure,
    ] {
        let mut r = i.complete(IncidentClass::CredentialAccess);
        r.credentials.insert(CREDENTIAL.into(), CredentialRotation::Verified(i.credential(kind, CREDENTIAL)));
        let c = i.run(&r);
        assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending, "{kind:?}");
        assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::ReceiptMismatch));
    }
}

#[test]
fn every_credential_the_plan_names_must_be_settled() {
    let i = Incident::with_tasks(&[
        (HumanTaskKind::RotateCredential, "key-a", true),
        // A plan that says the task need not block release still owes the rotation.
        (HumanTaskKind::RotateCredential, "key-b", false),
    ]);
    let mut r = i.complete(IncidentClass::HostQuarantine);
    r.credentials.clear();
    r.credentials.insert("key-a".into(), i.rotated("key-a"));
    let c = i.run(&r);
    assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending);
    let b = c.credentials().iter().find(|c| c.reference == "key-b").unwrap();
    assert_eq!(b.problem, Some(Problem::RotationUnknown));
    // One key's receipt does not cover the other.
    r.credentials.insert("key-b".into(), i.rotated("key-a"));
    let c = i.run(&r);
    assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::ReceiptMismatch));
    r.credentials.insert("key-b".into(), i.rotated("key-b"));
    assert!(i.run(&r).is_fully_recovered());
    // One rotated and one pending is pending.
    r.credentials.insert("key-a".into(), CredentialRotation::Pending);
    assert_eq!(state(&i.run(&r), Item::CredentialRotation), ItemState::Pending);
}

#[test]
fn rotation_before_containment_does_not_count() {
    let i = Incident::plain();
    for (when, ok) in [(i.contained(), true), (i.contained() - 1, false)] {
        let mut r = i.complete(IncidentClass::CredentialAccess);
        let receipt =
            RecoveryReceipt { subject: Some(CREDENTIAL.into()), ..i.receipt(ReceiptKind::CredentialRotated, when) };
        r.credentials.insert(CREDENTIAL.into(), CredentialRotation::Verified(recorded(receipt)));
        let c = i.run(&r);
        assert_eq!(c.is_fully_recovered(), ok);
        assert_eq!(problem(&c, Item::CredentialRotation), (!ok).then_some(Problem::ReceiptTooEarly));
    }
}

// ---- "Not required" ----

#[test]
fn not_required_is_accepted_only_where_nothing_says_otherwise() {
    use NotRequiredReason as R;
    let i = Incident::plain();
    for (class, test, unexposed) in [
        (IncidentClass::CredentialAccess, false, false),
        (IncidentClass::PrivilegeEscalation, false, false),
        (IncidentClass::CanaryTrigger, true, false),
        (IncidentClass::HoneyfileTrigger, true, false),
        (IncidentClass::HostQuarantine, true, true),
        (IncidentClass::Unclassified, false, false),
    ] {
        for (reason, accepted) in [(R::ConfirmedAuthorizedTest, test), (R::NoCredentialExposure, unexposed)] {
            let mut r = i.complete(class);
            r.credentials.insert(CREDENTIAL.into(), i.excused(reason));
            let c = i.run(&r);
            assert_eq!(c.is_fully_recovered(), accepted, "{class:?} {reason:?}");
            if accepted {
                assert_eq!(state(&c, Item::CredentialRotation), ItemState::NotRequired);
                assert_eq!(c.credentials()[0].not_required_reason, Some(reason));
            } else {
                assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending);
                assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::RotationMandatory));
            }
        }
    }
}

#[test]
fn the_strictest_class_decides() {
    let i = Incident::plain();
    let mut r = i.complete(IncidentClass::HostQuarantine);
    r.credentials.insert(CREDENTIAL.into(), i.excused(NotRequiredReason::NoCredentialExposure));
    assert!(i.run(&r).is_fully_recovered());
    r.classes.insert(IncidentClass::CanaryTrigger);
    assert_eq!(problem(&i.run(&r), Item::CredentialRotation), Some(Problem::RotationMandatory));
}

#[test]
fn a_plan_that_indicates_exposure_overrides_not_required() {
    let (p, event) = key_proposal("/home/example/.ssh/authorized_keys", "example", 'A', false);
    let key = Incident::new(p, &event);
    let named = Incident::with_tasks(&[(HumanTaskKind::RotateCredential, CREDENTIAL, true)]);
    let (mut p, event) = fixture();
    let account =
        Account { name: "example".into(), uid: 1001, shell_class: ShellClass::Login, admin: false, locked: false };
    let collected_at = p.facts[0].collected_at;
    let alias = FactAlias::new(2).unwrap();
    let body = FactBody::Account(account);
    p.facts.push(Fact::new(alias, "file_restore.b0", Assurance::OutOfGuest, collected_at, true, body).unwrap());
    let account = Incident::new(p, &event);
    let (mut p, event) = fixture();
    p.playbook.id = "pb.privilege.v1".into();
    let privilege = Incident::new(p, &event);
    for (i, sign) in [
        (key, "implicated_authorized_key_fact"),
        (named, "rotate_credential_task"),
        (account, "implicated_account_fact"),
        (privilege, "privilege_playbook"),
    ] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        assert!(i.run(&r).is_fully_recovered(), "{sign}");
        r.credentials.insert(CREDENTIAL.into(), i.excused(NotRequiredReason::NoCredentialExposure));
        let c = i.run(&r);
        assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::RotationMandatory), "{sign}");
        let by = at(c.as_value(), &["credentials", "indicated_by"]).as_array().unwrap();
        assert!(by.contains(&Value::from(sign)), "{sign}");
    }
}

#[test]
fn not_required_needs_a_receipt_for_that_reason_and_credential() {
    let i = Incident::plain();
    let reason = NotRequiredReason::NoCredentialExposure;
    for evidence in [
        // The other reason's receipt.
        i.credential(ReceiptKind::AuthorizedTestConfirmed, CREDENTIAL),
        // Another credential's receipt.
        i.credential(ReceiptKind::NoCredentialExposure, "other"),
        // A receipt that names no credential.
        i.evidence(ReceiptKind::NoCredentialExposure, i.fixed()),
    ] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.credentials.insert(CREDENTIAL.into(), CredentialRotation::NotRequired { reason, evidence });
        assert_eq!(problem(&i.run(&r), Item::CredentialRotation), Some(Problem::ReceiptMismatch));
    }
}

// ---- Receipts ----

#[test]
fn a_missing_receipt_leaves_the_incident_incomplete() {
    let i = Incident::plain();
    type Clear = fn(&mut RecoveryRecord);
    let clear: [(Item, Clear); 4] = [
        (Item::FixApplied, |r| r.fix_applied = None),
        (Item::ServiceHealth, |r| r.service_health = None),
        (Item::BaselineRestore, |r| r.baseline = None),
        (Item::SensorAcknowledgement, |r| r.sensor_ack = None),
    ];
    for (item, clear) in clear {
        let mut r = i.complete(IncidentClass::CanaryTrigger);
        clear(&mut r);
        let c = i.run(&r);
        assert_eq!(c.status(), RecoveryStatus::Incomplete, "{item:?}");
        assert_eq!(problem(&c, item), Some(Problem::ReceiptMissing));
        assert_eq!(state(&c, item), ItemState::Unknown);
    }
}

/// Damage each receipt in turn; the item it settles, and only that one, reports `want`.
fn each_receipt(i: &Incident, want: Problem, damage: impl Fn(&mut ReceiptEvidence)) {
    for (item, slot) in slots() {
        let mut r = i.complete(IncidentClass::HoneyfileTrigger);
        damage(slot(&mut r));
        let c = i.run(&r);
        assert!(!c.is_fully_recovered(), "{item:?} {want:?}");
        assert_eq!(problem(&c, item), Some(want), "{item:?}");
        let expected = if item == Item::CredentialRotation {
            RecoveryStatus::ContainmentReleasedCredentialsPending
        } else {
            RecoveryStatus::Incomplete
        };
        assert_eq!(c.status(), expected, "{item:?} {want:?}");
    }
}

#[test]
fn a_tampered_receipt_never_counts() {
    let i = Incident::plain();
    // Edited after it was sealed.
    each_receipt(&i, Problem::ReceiptTampered, |e| e.receipt.observed_at += 1);
    each_receipt(&i, Problem::ReceiptTampered, |e| e.receipt.receipt_id.push('x'));
    // A failure edited into a pass.
    each_receipt(&i, Problem::ReceiptTampered, |e| {
        let failed = RecoveryReceipt { outcome: ReceiptOutcome::Failed, ..e.receipt.clone() };
        *e = recorded(failed);
        e.receipt.outcome = ReceiptOutcome::Passed;
    });
    // Edited and sealed again: the record still knows.
    each_receipt(&i, Problem::ReceiptTampered, |e| {
        e.receipt.receipt_id.push('x');
        e.receipt = e.receipt.clone().seal().unwrap();
    });
    // The record's digest swapped instead.
    each_receipt(&i, Problem::ReceiptTampered, |e| e.recorded_digest = Some(Sha256Hex::zero()));
    // Not in the record at all.
    each_receipt(&i, Problem::ReceiptNotRecorded, |e| e.recorded_digest = None);
}

#[test]
fn a_receipt_about_something_else_never_counts() {
    let i = Incident::plain();
    let resealed = |f: fn(&mut RecoveryReceipt)| {
        move |e: &mut ReceiptEvidence| {
            let mut r = e.receipt.clone();
            f(&mut r);
            *e = recorded(r);
        }
    };
    each_receipt(&i, Problem::ReceiptMismatch, resealed(|r| r.case_id = CaseId::new_v4()));
    each_receipt(&i, Problem::ReceiptMismatch, resealed(|r| r.target_digest = Sha256Hex::zero()));
    each_receipt(&i, Problem::ReceiptMismatch, resealed(|r| r.proposal_digest = Sha256Hex::zero()));
    each_receipt(&i, Problem::ReceiptMismatch, resealed(|r| r.subject = Some("other".into())));
    each_receipt(&i, Problem::ReceiptMismatch, resealed(|r| r.kind = ReceiptKind::BlockingTasksAttested));
    each_receipt(&i, Problem::ReceiptFailed, resealed(|r| r.outcome = ReceiptOutcome::Failed));
    each_receipt(&i, Problem::ReceiptMalformed, resealed(|r| r.schema.push('2')));
    each_receipt(&i, Problem::ReceiptMalformed, resealed(|r| r.receipt_id.clear()));
    each_receipt(&i, Problem::ReceiptMalformed, resealed(|r| r.receipt_id = "x".repeat(MAX_RECEIPT_ID_LEN + 1)));
    each_receipt(&i, Problem::ReceiptFromFuture, resealed(|r| r.observed_at += 1_000_000));
    each_receipt(&i, Problem::ReceiptTooEarly, resealed(|r| r.observed_at = 1));
    each_receipt(&i, Problem::ReceiptTooEarly, resealed(|r| r.observed_at = i64::MIN));
}

#[test]
fn a_health_check_never_counts_as_the_baseline() {
    let i = Incident::plain();
    for kind in [ReceiptKind::ServiceHealth, ReceiptKind::FixApplied, ReceiptKind::SensorAcknowledged] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.baseline = Some(i.evidence(kind, i.fixed() + 10));
        assert_eq!(problem(&i.run(&r), Item::BaselineRestore), Some(Problem::ReceiptMismatch), "{kind:?}");
    }
}

// ---- Time ----

#[test]
fn the_sensor_must_have_reported_recently_and_since_the_release() {
    let i = Incident::plain();
    for (when, why) in [
        (i.now + MAX_FUTURE_SKEW_S, None),
        (i.now + MAX_FUTURE_SKEW_S + 1, Some(Problem::ReceiptFromFuture)),
        (i.released(), None),
        (i.released() - 1, Some(Problem::ReceiptTooEarly)),
    ] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.sensor_ack = Some(i.evidence(ReceiptKind::SensorAcknowledged, when));
        assert_eq!(problem(&i.run(&r), Item::SensorAcknowledgement), why, "{when}");
    }
    // Released long ago, so only the age of the acknowledgement decides.
    for (age, why) in [(SENSOR_ACK_MAX_AGE_S, None), (SENSOR_ACK_MAX_AGE_S + 1, Some(Problem::ReceiptStale))] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.containment = HostContainment::Released(Box::new(i.evidence(ReceiptKind::ContainmentReleased, i.now - 5000)));
        r.sensor_ack = Some(i.evidence(ReceiptKind::SensorAcknowledged, i.now - age));
        assert_eq!(problem(&i.run(&r), Item::SensorAcknowledgement), why, "{age}");
    }
}

#[test]
fn service_health_must_be_recent_and_since_the_release() {
    let i = Incident::plain();
    for (when, why) in [(i.released(), None), (i.released() - 1, Some(Problem::ReceiptTooEarly))] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.service_health = Some(i.evidence(ReceiptKind::ServiceHealth, when));
        assert_eq!(problem(&i.run(&r), Item::ServiceHealth), why, "{when}");
    }
    for (age, why) in [(SERVICE_HEALTH_MAX_AGE_S, None), (SERVICE_HEALTH_MAX_AGE_S + 1, Some(Problem::ReceiptStale))] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.containment = HostContainment::Released(Box::new(i.evidence(ReceiptKind::ContainmentReleased, i.now - 5000)));
        r.service_health = Some(i.evidence(ReceiptKind::ServiceHealth, i.now - age));
        assert_eq!(problem(&i.run(&r), Item::ServiceHealth), why, "{age}");
    }
}

#[test]
fn the_baseline_must_follow_the_fix() {
    let i = Incident::plain();
    for (when, why) in [(i.fixed(), None), (i.fixed() - 1, Some(Problem::ReceiptTooEarly))] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.baseline = Some(i.evidence(ReceiptKind::BaselineRestored, when));
        assert_eq!(problem(&i.run(&r), Item::BaselineRestore), why);
    }
}

#[test]
fn the_fix_must_fall_within_the_plans_life_and_before_the_release() {
    let i = Incident::plain();
    let created = i.plan.created_at;
    for (when, why) in [
        (created, None),
        (created - 1, Some(Problem::ReceiptTooEarly)),
        (i.released(), None),
        (i.released() + 1, Some(Problem::AppliedAfterRelease)),
    ] {
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.fix_applied = Some(i.evidence(ReceiptKind::FixApplied, when));
        assert_eq!(problem(&i.run(&r), Item::FixApplied), why, "{when}");
    }
    // Nor before containment, when a plan came first.
    let mut r = i.complete(IncidentClass::HostQuarantine);
    r.contained_since = i.fixed() + 1;
    assert_eq!(problem(&i.run(&r), Item::FixApplied), Some(Problem::ReceiptTooEarly));
    let mut late = Incident::plain();
    late.now = created + MAX_PROPOSAL_AGE_S + 10_000;
    for (when, why) in
        [(created + MAX_PROPOSAL_AGE_S, None), (created + MAX_PROPOSAL_AGE_S + 1, Some(Problem::AppliedAfterDeadline))]
    {
        let mut r = late.complete(IncidentClass::HostQuarantine);
        r.fix_applied = Some(late.evidence(ReceiptKind::FixApplied, when));
        assert_eq!(problem(&late.run(&r), Item::FixApplied), why, "{when}");
    }
}

#[test]
fn without_a_clock_nothing_dated_is_verified() {
    let i = Incident::plain();
    let c = i.run_at(&i.complete(IncidentClass::HostQuarantine), None);
    assert_eq!(c.status(), RecoveryStatus::Incomplete);
    for (item, _) in slots() {
        assert_eq!(problem(&c, item), Some(Problem::ClockUnknown), "{item:?}");
    }
    assert_eq!(at(c.as_value(), &["evaluated_at"]), &Value::Null);
}

// ---- The plan ----

#[test]
fn a_plan_policy_did_not_pass_recovers_nothing() {
    for (result, why) in
        [(PolicyResultTag::Pending, Problem::PlanNotValidated), (PolicyResultTag::Refused, Problem::PlanRefused)]
    {
        let mut i = Incident::plain();
        i.plan.policy.result = result;
        i.plan = i.plan.clone().seal().unwrap();
        let c = i.run(&i.complete(IncidentClass::HostQuarantine));
        assert_eq!(c.status(), RecoveryStatus::Incomplete);
        assert_eq!(problem(&c, Item::Plan), Some(why));
    }
}

#[test]
fn without_a_plan_nothing_is_verified() {
    let i = Incident::plain();
    let mut r = i.complete(IncidentClass::HostQuarantine);
    let c = evaluate(&i.case, None, &r, Some(i.now)).unwrap();
    assert_invariants(&c);
    assert_eq!(c.status(), RecoveryStatus::Incomplete);
    assert!(c.items().iter().all(|i| i.problem == Some(Problem::PlanMissing)));
    assert_eq!(c.credentials()[0].problem, Some(Problem::PlanMissing));
    assert_eq!(at(c.as_value(), &["proposal_digest"]), &Value::Null);
    r.containment = HostContainment::Contained;
    assert_eq!(evaluate(&i.case, None, &r, Some(i.now)).unwrap().status(), RecoveryStatus::ContainmentActive);
}

#[test]
fn release_blocking_tasks_must_be_attested() {
    for (blocks, why) in [(true, Some(Problem::ReceiptMissing)), (false, None)] {
        let i = Incident::with_tasks(&[(HumanTaskKind::PatchApplication, "patch-entry", blocks)]);
        let mut r = i.complete(IncidentClass::HostQuarantine);
        let c = i.run(&r);
        assert_eq!(problem(&c, Item::BlockingTasks), why);
        assert_eq!(c.is_fully_recovered(), !blocks);
        r.blocking_tasks = Some(i.evidence(ReceiptKind::BlockingTasksAttested, i.now));
        assert!(i.run(&r).is_fully_recovered());
    }
}

#[test]
fn a_plan_with_nothing_to_apply_needs_no_fix_receipt() {
    for verb in [None, Some(Verb::KeepQuarantined), Some(Verb::CollectEvidence), Some(Verb::DisableUnit)] {
        let (mut p, event) = fixture();
        match verb {
            None => p.actions.clear(),
            Some(verb) => {
                p.actions[0].verb = verb;
                p.actions[0].params.clear();
                p.actions[0].bindings.clear();
            }
        }
        let i = Incident::new(p, &event);
        let mut r = i.complete(IncidentClass::HostQuarantine);
        r.fix_applied = None;
        let needed = verb == Some(Verb::DisableUnit);
        let c = i.run(&r);
        assert_eq!(state(&c, Item::FixApplied) == ItemState::NotRequired, !needed, "{verb:?}");
        assert_eq!(c.is_fully_recovered(), !needed);
    }
}

// ---- Bounds and errors ----

#[test]
fn malformed_input_is_an_error_not_a_status() {
    let i = Incident::plain();
    let bytes = i.plan.canonical_bytes().unwrap();
    let plan = Some(bytes.as_slice());
    let now = Some(i.now);
    let good = || i.complete(IncidentClass::HostQuarantine);

    let mut r = good();
    r.classes.clear();
    assert_eq!(err(&i.case, plan, &r, now), "recovery_class_missing");
    for since in [0, -1] {
        let mut r = good();
        r.contained_since = since;
        assert_eq!(err(&i.case, plan, &r, now), "recovery_time_invalid");
    }
    assert_eq!(err(&i.case, plan, &good(), Some(i.contained() - 1)), "recovery_time_invalid");
    for reference in [String::new(), "has space".into(), "x".repeat(MAX_REFERENCE_LEN + 1)] {
        let mut r = good();
        r.credentials.insert(reference, CredentialRotation::Pending);
        assert_eq!(err(&i.case, plan, &r, now), "recovery_credential_reference");
    }
    for (count, ok) in [(MAX_CREDENTIALS, true), (MAX_CREDENTIALS + 1, false)] {
        let mut r = good();
        r.credentials = (0..count).map(|n| (format!("key-{n}"), CredentialRotation::Pending)).collect();
        match evaluate(&i.case, plan, &r, now) {
            Ok(c) => assert!(ok && c.credentials().len() == count),
            Err(e) => assert!(!ok && e.code() == "recovery_credential_budget"),
        }
    }
    // The selected case must be the plan's, and event-backed.
    let other = CaseId::from_event(&EventId::parse(&format!("evt-{}", "b".repeat(64))).unwrap());
    assert_eq!(err(&other, plan, &good(), now), "proposal_case_mismatch");
    for plan in [plan, None] {
        assert_eq!(err(&CaseId::new_v4(), plan, &good(), now), "unsupported_selected_case");
    }
    // An edited plan is refused outright.
    let edited = String::from_utf8(bytes.clone()).unwrap().replace("fixture-node", "fixture-nodf");
    assert_eq!(err(&i.case, Some(edited.as_bytes()), &good(), now), "proposal_digest");
}

#[test]
fn the_largest_checklist_stays_in_bounds() {
    let long = |n: usize| format!("{n:0>width$}", width = MAX_REFERENCE_LEN);
    let tasks: Vec<_> = (0..8).map(|n| (HumanTaskKind::RotateCredential, long(n), true)).collect();
    let tasks: Vec<_> = tasks.iter().map(|(k, r, b)| (*k, r.as_str(), *b)).collect();
    let i = Incident::with_tasks(&tasks);
    let mut r = i.complete(IncidentClass::HostQuarantine);
    r.classes = BTreeSet::from(CLASSES);
    let reason = NotRequiredReason::ConfirmedAuthorizedTest;
    let evidence = i.credential(ReceiptKind::AuthorizedTestConfirmed, CREDENTIAL);
    r.credentials = (100..100 + MAX_CREDENTIALS)
        .map(|n| (long(n), CredentialRotation::NotRequired { reason, evidence: evidence.clone() }))
        .collect();
    let c = i.run(&r);
    assert_eq!(c.credentials().len(), MAX_CREDENTIALS + 8);
    assert!(c.canonical_bytes().len() <= MAX_CHECKLIST_BYTES);
}

#[test]
fn a_receipt_round_trips_and_parses_strictly() {
    let i = Incident::plain();
    let r = i.receipt(ReceiptKind::BaselineRestored, i.now).seal().unwrap();
    let bytes = spud_proto::canonical::to_vec_serialize(&r).unwrap();
    assert_eq!(RecoveryReceipt::parse(&bytes).unwrap(), r);
    let text = String::from_utf8(bytes).unwrap();
    for bad in [
        text.replacen('{', "{\"extra\":1,", 1),
        text.replace("baseline_restored", "reverted_to_s1"),
        text.replace("\"passed\"", "\"maybe\""),
        text.replacen(&i.now.to_string(), "1.5", 1),
        format!("{text}{}", " ".repeat(RECEIPT_LIMITS.max_bytes)),
    ] {
        assert!(RecoveryReceipt::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

proptest::proptest! {
    /// Whatever else is recorded, an unsettled credential is never a full recovery, and
    /// neither is anything short of a complete record.
    #[test]
    fn only_a_complete_record_is_fully_recovered(
        parts in proptest::collection::vec(proptest::bool::ANY, 5), rotation in 0_usize..4,
        class in 0_usize..6, clock in proptest::bool::ANY,
    ) {
        let i = Incident::plain();
        let mut r = i.complete(CLASSES[class]);
        if parts[0] { r.fix_applied = None; }
        if parts[1] { r.service_health = None; }
        if parts[2] { r.baseline = None; }
        if parts[3] { r.sensor_ack = None; }
        if parts[4] { r.containment = HostContainment::Contained; }
        match rotation {
            0 => {}
            1 => { r.credentials.insert(CREDENTIAL.into(), CredentialRotation::Pending); }
            2 => { r.credentials.insert(CREDENTIAL.into(), CredentialRotation::Unknown); }
            _ => r.credentials.clear(),
        }
        let c = i.run_at(&r, clock.then_some(i.now));
        let complete = clock && rotation == 0 && parts.iter().all(|missing| !missing);
        proptest::prop_assert_eq!(c.is_fully_recovered(), complete);
    }
    #[test]
    fn the_receipt_parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY, 0..5000)) {
        let _ = RecoveryReceipt::parse(&raw);
    }
}
