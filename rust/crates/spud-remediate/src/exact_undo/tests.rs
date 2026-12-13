use super::*;
use crate::execution::Object;
use spud_proto::types::{ManifestId, RemediationBinding};

const NOW: i64 = 1_800_000_000;
const TARGET: &str = "/etc/example.conf";

fn fix() -> ReceiptEvidence {
    let receipt = recovery::RecoveryReceipt {
        schema: recovery::RECEIPT_SCHEMA.into(),
        receipt_id: "fix-7".into(),
        kind: ReceiptKind::FixApplied,
        case_id: CaseId::parse("12345678-1234-4234-9234-123456789abc").unwrap(),
        target_digest: spud_proto::digest::digest_value(&spud_proto::Value::from("fixture-guest")),
        proposal_digest: Sha256Hex::parse(&"c".repeat(64)).unwrap(),
        subject: None,
        outcome: ReceiptOutcome::Passed,
        observed_at: NOW - 60,
        digest: Sha256Hex::zero(),
    }
    .seal()
    .unwrap();
    ReceiptEvidence { recorded_digest: Some(receipt.digest.clone()), receipt }
}

fn prior() -> UndoEvidence {
    use crate::rehearsal::{RehearsalReceipt, RehearsalTier, VCheck};
    let fix = fix();
    let target_state_digest = sha256_hex(b"retained target state");
    let diff = sha256_hex(b"reviewed difference");
    let rehearsal = RehearsalReceipt {
        proposal_digest: fix.receipt.proposal_digest.clone(),
        target_state_digest: target_state_digest.clone(),
        tier: RehearsalTier::Rh0,
        checks: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
        expected_diff: diff.clone(),
        observed_diff: diff,
        finished_at: NOW - 120,
        clone_nicless: true,
        clone_never_started: true,
        seeded_known_good: false,
    };
    UndoEvidence { fix, rehearsal, target_state_digest }
}

fn request() -> Request {
    let hex = |digit: &str| Sha256Hex::parse(&digit.repeat(64)).unwrap();
    Request {
        case_id: CaseId::parse("12345678-1234-4234-9234-123456789abc").unwrap(),
        target_id: "fixture-guest".into(),
        containment_id: LeaseId::parse("22222222-2222-4222-9222-222222222222").unwrap(),
        expected_current_sha256: hex("a"),
        fix_receipt_id: "fix-7".into(),
        fix_receipt_digest: fix().receipt.digest,
        applied_journal_sha256: hex("b"),
        proposal_digest: hex("c"),
        rehearsal_receipt_digest: hex("d"),
        restore_sha256: hex("e"),
        target_path: TARGET.into(),
    }
}

fn manifest(r: &Request) -> ActionManifest {
    let mut m = ActionManifest {
        schema: MANIFEST_SCHEMA_V2.into(),
        kind: ManifestKind::RevertS1,
        manifest_id: ManifestId::new_v4(),
        case_id: r.case_id.clone(),
        target_id: r.target_id.clone(),
        containment_id: Some(r.containment_id),
        recommendation_id: "fixture".into(),
        plan_digest: r.plan_digest().unwrap(),
        evidence_digest: r.fix_receipt_digest.clone(),
        registry_serial: 3,
        registry_digest: sha256_hex(b"registry"),
        policy_digest: sha256_hex(b"policy"),
        level: QuarantineLevel::Q2,
        mode: LeaseMode::Hold,
        seconds: None,
        scope_nodes: vec!["node01".into()],
        layers: vec![Layer::BridgeNft],
        allowances_digest: sha256_hex(b"allowances"),
        preserve: Default::default(),
        remediation: Some(RemediationBinding {
            proposal_digest: r.proposal_digest.clone(),
            rehearsal_receipt_digest: r.rehearsal_receipt_digest.clone(),
            apply_mode: "offline_helper".into(),
            steps_digest: r.plan_digest().unwrap(),
            on_failure: "revert_S1_under_hold".into(),
        }),
        signed_at: NOW,
        not_after: NOW + 60,
        confirm_code: String::new(),
    };
    m.confirm_code = m.expected_confirm_code().unwrap();
    m
}

fn journal(before: Object, root_inode: u64) -> Journal {
    Journal {
        proposal: request().proposal_digest,
        root_device: before.device,
        root_inode,
        steps: vec![Step {
            path: TARGET.into(),
            verb: Some(Verb::DeployReviewedConfig),
            unit: None,
            before,
            after: Some(b"new\n".to_vec()),
        }],
        phase: Phase::Prepared,
        cursor: 0,
    }
}

fn applied_request(j: &Journal) -> Request {
    Request {
        applied_journal_sha256: applied_journal_digest(j).unwrap(),
        rehearsal_receipt_digest: prior().rehearsal.digest().unwrap(),
        expected_current_sha256: sha256_hex(b"new\n"),
        restore_sha256: sha256_hex(b"old\n"),
        ..request()
    }
}

#[test]
fn canonical_owner_plan_known_answer_and_scope() {
    let r = request();
    assert_eq!(r.fix_receipt_digest.as_str(), "bd22e17bddbf68c863e7af3d07c1c1363a3486fdbb1679d92acb79e928aa5b37");
    assert_eq!(r.plan_digest().unwrap().as_str(), "f17e318e048b47adc7e0c9e55e3e60b121432b205d1246cca3ce5cd89ca98667");
    for bad in [
        "/etc/../example.conf",
        "/etc//example.conf",
        "/etc/./example.conf",
        "etc/example.conf",
        "/etc/shadow",
        "/etc/ssh/fixture",
        "/etc/spudguard/fixture",
        "/var/tmp/example.conf",
    ] {
        assert!(Request { target_path: bad.into(), ..r.clone() }.plan_digest().is_err(), "{bad}");
    }
    assert!(Request { restore_sha256: r.expected_current_sha256.clone(), ..r.clone() }.plan_digest().is_err());
    for invalid in [String::new(), "fix/7".into(), "x".repeat(recovery::MAX_RECEIPT_ID_LEN + 1)] {
        assert!(Request { fix_receipt_id: invalid, ..r.clone() }.plan_digest().is_err());
    }
    assert!(Request { fix_receipt_digest: Sha256Hex::zero(), ..r.clone() }.plan_digest().is_err());
    assert!(Request { applied_journal_sha256: Sha256Hex::zero(), ..r }.plan_digest().is_err());
}

#[test]
fn plan_binds_each_pin_and_manifest_requires_same_instance_and_open_window() {
    let r = request();
    let m = manifest(&r);
    r.check_manifest(&m, NOW).unwrap();
    r.check_manifest(&m, NOW + 59).unwrap();
    for t in [NOW - 1, NOW + 60] {
        assert_eq!(r.check_manifest(&m, t).unwrap_err().code(), "approval_expired_or_changed");
    }
    for changed in [
        Request { case_id: CaseId::new_v4(), ..r.clone() },
        Request { containment_id: LeaseId::new_v4(), ..r.clone() },
        Request { target_id: "other".into(), ..r.clone() },
        Request { target_path: "/etc/other.conf".into(), ..r.clone() },
        Request { restore_sha256: sha256_hex(b"different"), ..r.clone() },
        Request { expected_current_sha256: sha256_hex(b"different"), ..r.clone() },
        Request { fix_receipt_id: "fix-8".into(), ..r.clone() },
        Request { fix_receipt_digest: sha256_hex(b"different"), ..r.clone() },
        Request { applied_journal_sha256: sha256_hex(b"different"), ..r.clone() },
        Request { proposal_digest: sha256_hex(b"different"), ..r.clone() },
        Request { rehearsal_receipt_digest: sha256_hex(b"different"), ..r.clone() },
    ] {
        assert_ne!(changed.plan_digest().unwrap(), m.plan_digest);
        assert!(changed.check_manifest(&m, NOW).is_err());
    }
    let changes: &[fn(&mut ActionManifest)] = &[
        |m| m.kind = ManifestKind::RemediateApply,
        |m| m.case_id = CaseId::new_v4(),
        |m| m.containment_id = Some(LeaseId::new_v4()),
        |m| m.target_id.push('x'),
        |m| m.level = QuarantineLevel::Q1,
        |m| {
            m.mode = LeaseMode::Lease;
            m.seconds = Some(60);
        },
        |m| m.layers.push(Layer::Unifi),
        |m| m.scope_nodes.push("node02".into()),
        |m| {
            m.preserve.insert("extra".into(), spud_proto::Value::Null);
        },
        |m| m.plan_digest = sha256_hex(b"other plan"),
        |m| m.evidence_digest = sha256_hex(b"other fix"),
        |m| m.remediation.as_mut().unwrap().steps_digest = sha256_hex(b"other step"),
        |m| m.remediation.as_mut().unwrap().apply_mode = "guest_agent".into(),
        |m| m.remediation.as_mut().unwrap().proposal_digest = sha256_hex(b"other proposal"),
        |m| m.remediation.as_mut().unwrap().rehearsal_receipt_digest = sha256_hex(b"other rehearsal"),
    ];
    for change in changes {
        let mut edited = m.clone();
        change(&mut edited);
        edited.confirm_code = edited.expected_confirm_code().unwrap();
        edited.validate_shape().unwrap();
        assert_eq!(r.check_manifest(&edited, NOW).unwrap_err().code(), "undo_manifest_mismatch");
    }
}

#[test]
fn fix_receipt_requires_exact_recorded_success_even_when_resealed() {
    let r = request();
    r.check_fix_receipt(&fix()).unwrap();
    let mut unrecorded = fix();
    unrecorded.recorded_digest = None;
    assert!(r.check_fix_receipt(&unrecorded).is_err());
    unrecorded.recorded_digest = Some(sha256_hex(b"other"));
    assert!(r.check_fix_receipt(&unrecorded).is_err());
    let mut edited = fix();
    edited.receipt.observed_at += 1;
    assert!(r.check_fix_receipt(&edited).is_err());
    let changes: &[fn(&mut recovery::RecoveryReceipt)] = &[
        |f| f.schema.push('x'),
        |f| f.receipt_id.push('x'),
        |f| f.kind = ReceiptKind::ServiceHealth,
        |f| f.case_id = CaseId::new_v4(),
        |f| f.target_digest = sha256_hex(b"other"),
        |f| f.proposal_digest = sha256_hex(b"other"),
        |f| f.subject = Some("extra".into()),
        |f| f.outcome = ReceiptOutcome::Failed,
        |f| f.observed_at = -1,
    ];
    for change in changes {
        let mut changed = fix();
        change(&mut changed.receipt);
        changed.receipt = changed.receipt.seal().unwrap();
        let digest = changed.receipt.digest.clone();
        changed.recorded_digest = Some(digest.clone());
        let bound = Request { fix_receipt_digest: digest, ..r.clone() };
        assert_eq!(bound.check_fix_receipt(&changed).unwrap_err().code(), "undo_fix_receipt_mismatch");
    }
}

#[test]
fn rehearsal_requires_the_signed_diff_fresh_checks_and_independent_target_state() {
    let proof = prior();
    let r = Request { rehearsal_receipt_digest: proof.rehearsal.digest().unwrap(), ..request() };
    proof.check_rehearsal(&r, NOW).unwrap();
    assert!(proof.check_rehearsal(&request(), NOW).is_err());
    assert_eq!(proof.check_rehearsal(&r, proof.rehearsal.finished_at + 21601).unwrap_err().code(), "rehearsal_stale");
    let changes: &[fn(&mut UndoEvidence)] = &[
        |p| p.target_state_digest = sha256_hex(b"another target state"),
        |p| p.rehearsal.proposal_digest = sha256_hex(b"other proposal"),
        |p| p.rehearsal.observed_diff = sha256_hex(b"unexpected change"),
        |p| p.rehearsal.clone_nicless = false,
        |p| p.rehearsal.clone_never_started = false,
        |p| p.rehearsal.checks.clear(),
        |p| p.rehearsal.finished_at = NOW + 1,
    ];
    for change in changes {
        let mut changed = proof.clone();
        change(&mut changed);
        let bound = Request { rehearsal_receipt_digest: changed.rehearsal.digest().unwrap(), ..r.clone() };
        assert!(changed.check_rehearsal(&bound, NOW).is_err());
    }
}

#[test]
fn fix_identity_covers_full_applied_record_and_refuses_unsupported_inverses() {
    let original = Object { device: 8, inode: 9, mode: 0o100640, uid: 0, gid: 0, bytes: b"old\n".to_vec() };
    let mut j = journal(original, 1);
    assert!(applied_journal_digest(&j).is_err());
    j.cursor = 1;
    j.phase = Phase::Applied;
    let r = applied_request(&j);
    r.check_applied(&j).unwrap();
    let changes: &[fn(&mut Journal)] = &[
        |j| j.cursor = 0,
        |j| j.phase = Phase::RolledBack,
        |j| j.proposal = Sha256Hex::zero(),
        |j| j.root_device += 1,
        |j| j.steps.clear(),
        |j| j.steps.push(j.steps[0].clone()),
        |j| j.steps[0].verb = Some(Verb::LockLocalAccount),
        |j| j.steps[0].verb = None,
        |j| j.steps[0].path = "/etc/shadow".into(),
        |j| j.steps[0].before.mode = 0o100666,
        |j| j.steps[0].before.mode = 0o120600,
        |j| j.steps[0].before.bytes.resize(MAX_FILE + 1, 0),
        |j| j.steps[0].after = None,
        |j| j.steps[0].after = Some(vec![0; MAX_FILE + 1]),
        |j| j.steps[0].after = Some(b"old\n".to_vec()),
    ];
    for change in changes {
        let mut altered = j.clone();
        change(&mut altered);
        assert!(applied_journal_digest(&altered).is_err());
    }
    let edits: &[fn(&mut Journal)] = &[
        |j| j.root_inode += 1,
        |j| j.steps[0].before.inode += 1,
        |j| j.steps[0].before.uid += 1,
        |j| j.steps[0].before.gid += 1,
        |j| j.steps[0].before.mode = 0o100600,
        |j| j.steps[0].before.bytes.push(0),
        |j| j.steps[0].after = Some(b"another replacement".to_vec()),
        |j| j.steps[0].path = "/etc/other.conf".into(),
    ];
    for edit in edits {
        let mut altered = j.clone();
        edit(&mut altered);
        assert_ne!(applied_journal_digest(&altered).unwrap(), r.applied_journal_sha256);
        assert!(r.check_applied(&altered).is_err());
    }
    for wrong in [
        Request { proposal_digest: sha256_hex(b"other"), ..r.clone() },
        Request { expected_current_sha256: sha256_hex(b"other"), ..r.clone() },
        Request { restore_sha256: sha256_hex(b"other"), ..r.clone() },
        Request { target_path: "/etc/other.conf".into(), ..r },
    ] {
        assert!(wrong.check_applied(&j).is_err());
    }
}

#[cfg(feature = "store")]
#[path = "offline_tests.rs"]
mod offline;
