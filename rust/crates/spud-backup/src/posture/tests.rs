//! Offline tests: made-up digests and times; no job, vault or archive is touched.

use super::*;
use proptest::prelude::*;
use serde_json::json;

const DAY: i64 = 86_400;
const NOW: i64 = 1_800_000_000;
const AGES: MaxAges = MaxAges { backup: 2 * DAY, verification: 14 * DAY, restore: 90 * DAY };

/// One change that spoils good evidence.
type Change<T> = fn(&mut T);

fn digest(n: u64) -> Sha256Hex {
    Sha256Hex::parse(&format!("{n:064x}")).unwrap()
}

/// Wide enough to look like the real thing: no leading zeros.
fn wide(n: u64) -> Sha256Hex {
    Sha256Hex::parse(&format!("f{n:063x}")).unwrap()
}

const OWN: u64 = 0xa1;
const OFFSITE: u64 = 0xa2;
const ODD: u64 = 0xa3;

fn vault(n: u64, writable: Answer, key: Answer, custody: Answer) -> VaultEvidence {
    VaultEvidence { vault: digest(n), writable_by_target: writable, shares_root_key: key, distinct_custody: custody }
}

/// One vault the target's root can write, one it cannot, one nobody described.
fn vaults() -> Vec<VaultEvidence> {
    vec![
        vault(OWN, Answer::Yes, Answer::Yes, Answer::No),
        vault(OFFSITE, Answer::No, Answer::No, Answer::Yes),
        vault(ODD, Answer::Unknown, Answer::Unknown, Answer::Unknown),
    ]
}

/// A job that ran `age` seconds ago and wrote archive `n`. Nothing else is recorded.
fn written(n: u64, age: i64) -> PointEvidence {
    PointEvidence {
        vault: digest(OFFSITE),
        archive: Some(digest(n)),
        outcome: Outcome::Passed,
        written_at: Some(NOW - age),
        hold: Hold::None,
        verification: None,
        restore: None,
    }
}

fn verified(n: u64, age: i64) -> PointEvidence {
    let mut p = written(n, age);
    p.verification = Some(VerificationEvidence {
        archive: digest(n),
        independent: Answer::Yes,
        outcome: Outcome::Passed,
        at: Some(NOW - age),
    });
    p
}

fn restored(n: u64, age: i64) -> PointEvidence {
    let mut p = verified(n, age);
    p.restore = Some(RestoreEvidence {
        archive: digest(n),
        disposable: Answer::Yes,
        integrity: Outcome::Passed,
        application: Outcome::Passed,
        at: Some(NOW - age),
    });
    p
}

fn failed(age: i64) -> PointEvidence {
    PointEvidence { archive: None, outcome: Outcome::Failed, ..written(0xff, age) }
}

fn evidence(points: Vec<PointEvidence>) -> BackupEvidence {
    BackupEvidence {
        schema: EVIDENCE_SCHEMA.into(),
        targets: vec![TargetEvidence { target: digest(1), vaults: vaults(), points }],
    }
}

fn judge(e: &BackupEvidence) -> BackupPosture {
    evaluate(e, AGES, EvaluationClock::Qualified(NOW)).unwrap()
}

fn target(points: Vec<PointEvidence>) -> TargetPosture {
    judge(&evidence(points)).targets()[0].clone()
}

fn point(p: PointEvidence) -> PointPosture {
    target(vec![p]).points[0].clone()
}

fn archive(r: &Option<PointReference>) -> Option<Sha256Hex> {
    r.as_ref().and_then(|r| r.archive.clone())
}

fn refused(e: &BackupEvidence) -> &'static str {
    evaluate(e, AGES, EvaluationClock::Qualified(NOW)).unwrap_err().code()
}

fn parse_code(json: &str) -> &'static str {
    BackupPosture::parse(json.as_bytes()).unwrap_err().code()
}

// ----------------------------------------------------------- the rungs

#[test]
fn a_job_that_ran_is_only_written() {
    let t = target(vec![written(10, 60)]);
    assert_eq!((t.points[0].assurance, t.latest_status), (Assurance::BackupWritten, PostureState::BackupWritten));
    assert_eq!(t.points[0].integrity.state, CheckState::Missing);
    assert_eq!(t.points[0].restore.state, CheckState::Missing);
    assert_eq!(t.last_verified_recovery_point, None);
    assert_eq!(t.last_restore_proven_recovery_point, None);
    assert!(t.findings.contains(&Finding::NoVerifiedRecoveryPoint));
    assert!(t.findings.contains(&Finding::NoRestoreProvenRecoveryPoint));
}

#[test]
fn each_rung_is_its_own_statement() {
    for (p, assurance, status) in [
        (failed(60), Assurance::None, PostureState::Failed),
        (written(10, 60), Assurance::BackupWritten, PostureState::BackupWritten),
        (verified(10, 60), Assurance::IntegrityVerified, PostureState::IntegrityVerified),
        (restored(10, 60), Assurance::DisposableRestoreProven, PostureState::DisposableRestoreProven),
    ] {
        let got = point(p);
        assert_eq!((got.assurance, got.status), (assurance, status));
    }
}

#[test]
fn a_verification_must_be_independent_about_this_archive_and_after_it_was_written() {
    let cases: [(Change<VerificationEvidence>, Reason); 6] = [
        (|v| v.archive = digest(99), Reason::ArchiveDigestMismatch),
        (|v| v.independent = Answer::No, Reason::VerifierNotIndependent),
        (|v| v.independent = Answer::Unknown, Reason::VerifierNotIndependent),
        (|v| v.outcome = Outcome::Unknown, Reason::OutcomeUnknown),
        (|v| v.at = None, Reason::TimeUnknown),
        (|v| v.at = Some(NOW - 61), Reason::CheckPrecedesBackup),
    ];
    for (change, reason) in cases {
        let mut p = restored(10, 60);
        change(p.verification.as_mut().unwrap());
        let t = target(vec![p]);
        let got = &t.points[0];
        assert_eq!((got.integrity.state, got.integrity.reason), (CheckState::Unknown, reason));
        assert_eq!((got.assurance, got.status), (Assurance::BackupWritten, PostureState::Unknown), "{reason:?}");
        assert_eq!(t.last_verified_recovery_point, None);
        assert_eq!(t.findings.contains(&Finding::ArchiveDigestMismatch), reason == Reason::ArchiveDigestMismatch);
        assert!(t.findings.contains(&Finding::RestoreWithoutIntegrityVerification));
    }
}

#[test]
fn a_restore_must_be_disposable_complete_and_about_this_archive() {
    let cases: [(Change<RestoreEvidence>, Reason); 7] = [
        (|r| r.archive = digest(99), Reason::ArchiveDigestMismatch),
        (|r| r.disposable = Answer::No, Reason::RestoreTargetNotDisposable),
        (|r| r.disposable = Answer::Unknown, Reason::RestoreTargetNotDisposable),
        (|r| r.integrity = Outcome::Unknown, Reason::RestoreIntegrityUnproven),
        (|r| r.application = Outcome::Unknown, Reason::RestoreApplicationUnproven),
        (|r| r.at = None, Reason::TimeUnknown),
        (|r| r.at = Some(NOW - 61), Reason::CheckPrecedesBackup),
    ];
    for (change, reason) in cases {
        let mut p = restored(10, 60);
        change(p.restore.as_mut().unwrap());
        let t = target(vec![p]);
        assert_eq!(t.points[0].restore, Check { state: CheckState::Unknown, reason });
        assert_eq!(t.points[0].assurance, Assurance::IntegrityVerified);
        assert_eq!(t.latest_status, PostureState::Unknown);
        assert_eq!(t.last_restore_proven_recovery_point, None);
    }
}

#[test]
fn a_restore_without_a_verification_proves_neither() {
    let mut p = restored(10, 60);
    p.verification = None;
    let t = target(vec![p]);
    assert_eq!((t.points[0].assurance, t.latest_status), (Assurance::BackupWritten, PostureState::BackupWritten));
    assert!(t.findings.contains(&Finding::RestoreWithoutIntegrityVerification));
    assert_eq!(t.last_restore_proven_recovery_point, None);
}

#[test]
fn an_archive_without_a_digest_supports_nothing() {
    let got = point(PointEvidence { archive: None, ..restored(10, 60) });
    for c in [got.written, got.integrity, got.restore] {
        assert_eq!(c.reason, Reason::ArchiveDigestMissing);
    }
    assert_eq!((got.assurance, got.status), (Assurance::None, PostureState::Unknown));
    let got = point(PointEvidence { outcome: Outcome::Unknown, ..restored(10, 60) });
    assert_eq!((got.assurance, got.status), (Assurance::None, PostureState::Unknown));
}

// ------------------------------------------------------------- custody

#[test]
fn custody_is_independent_only_when_every_answer_says_so() {
    let answers = [Answer::Yes, Answer::No, Answer::Unknown];
    for w in answers {
        for k in answers {
            for c in answers {
                let want = if w == Answer::Yes || k == Answer::Yes || c == Answer::No {
                    TrustDomain::SameRootKeyDomain
                } else if (w, k, c) == (Answer::No, Answer::No, Answer::Yes) {
                    TrustDomain::IndependentCustody
                } else {
                    TrustDomain::Unknown
                };
                assert_eq!(vault(1, w, k, c).trust_domain(), want, "{w:?} {k:?} {c:?}");
            }
        }
    }
}

#[test]
fn the_best_evidence_in_a_same_root_vault_is_not_independent() {
    let mut e = evidence(vec![PointEvidence { vault: digest(OWN), ..restored(10, 60) }]);
    e.targets[0].vaults.truncate(1);
    let b = judge(&e);
    assert_eq!(b.overall_state(), PostureState::DisposableRestoreProven);
    assert_eq!(b.overall_trust_domain(), TrustDomain::SameRootKeyDomain);
    let t = &b.targets()[0];
    assert_eq!(t.last_independent_recovery_point, None);
    assert_eq!(t.last_verified_recovery_point.as_ref().unwrap().trust_domain, TrustDomain::SameRootKeyDomain);
    let json = b.to_canonical_json().unwrap();
    for code in ["not_independent_trust_domain", "no_independent_recovery_point", "same_root_key_domain"] {
        assert!(json.contains(code), "{code}");
    }
}

#[test]
fn an_independent_vault_counts_only_through_a_verified_point_in_it() {
    // The offsite copy is there but nobody verified it: the verified one is in reach of root.
    let t = target(vec![PointEvidence { vault: digest(OWN), ..verified(10, 60) }, written(11, 60)]);
    assert_eq!(t.trust_domain, TrustDomain::SameRootKeyDomain);
    assert!(t.findings.contains(&Finding::NoIndependentRecoveryPoint));

    let t = target(vec![PointEvidence { vault: digest(OWN), ..verified(10, 60) }, verified(11, 90)]);
    assert_eq!(t.trust_domain, TrustDomain::IndependentCustody);
    assert_eq!(archive(&t.last_verified_recovery_point), Some(digest(10)));
    assert_eq!(archive(&t.last_independent_recovery_point), Some(digest(11)));
    // The same-root vault stays flagged, and so does the one nobody described.
    assert!(t.findings.contains(&Finding::NotIndependentTrustDomain));
    assert!(t.findings.contains(&Finding::TrustDomainUnknown));
}

#[test]
fn unknown_custody_is_not_independent() {
    let mut e = evidence(vec![PointEvidence { vault: digest(ODD), ..restored(10, 60) }]);
    e.targets[0].vaults.drain(..2);
    let b = judge(&e);
    assert_eq!(b.overall_trust_domain(), TrustDomain::Unknown);
    assert!(b.findings().contains(&Finding::TrustDomainUnknown));
    assert!(b.findings().contains(&Finding::NoIndependentRecoveryPoint));
}

// ------------------------------------------------------- time and clock

#[test]
fn age_limits_are_exact() {
    let with = |written: i64, checked: i64, tested: i64| {
        let mut p = restored(10, 0);
        p.written_at = Some(NOW - written);
        p.verification.as_mut().unwrap().at = Some(NOW - checked);
        p.restore.as_mut().unwrap().at = Some(NOW - tested);
        point(p)
    };
    let long = MaxAges { backup: 100 * DAY, ..AGES };
    let p = |tested| {
        let mut p = restored(10, 0);
        p.written_at = Some(NOW - 100 * DAY);
        p.restore.as_mut().unwrap().at = Some(NOW - tested);
        evaluate(&evidence(vec![p]), long, EvaluationClock::Qualified(NOW)).unwrap().overall_state()
    };
    assert_eq!(p(AGES.restore), PostureState::DisposableRestoreProven);
    assert_eq!(p(AGES.restore + 1), PostureState::Stale);
    assert_eq!(with(AGES.backup, 0, 0).status, PostureState::DisposableRestoreProven);
    let old = with(AGES.backup + 1, 0, 0);
    assert_eq!((old.status, old.written.reason), (PostureState::Stale, Reason::PastMaxAge));
    // Age says nothing about what was shown.
    assert_eq!(old.assurance, Assurance::DisposableRestoreProven);

    let mut p = verified(10, 20 * DAY);
    p.verification.as_mut().unwrap().at = Some(NOW - AGES.verification - 1);
    let t = target(vec![p]);
    assert_eq!((t.points[0].integrity.state, t.latest_status), (CheckState::Stale, PostureState::Stale));
    let kept = t.last_verified_recovery_point.unwrap();
    assert_eq!((kept.archive, kept.status), (Some(digest(10)), PostureState::Stale));
}

#[test]
fn a_record_from_the_future_is_unknown() {
    assert_eq!(point(restored(10, -MAX_FUTURE_SKEW_S)).status, PostureState::DisposableRestoreProven);
    let got = point(restored(10, -MAX_FUTURE_SKEW_S - 1));
    for c in [got.written, got.integrity, got.restore] {
        assert_eq!(c, Check { state: CheckState::Unknown, reason: Reason::TimeInFuture });
    }
    assert_eq!((got.assurance, got.status), (Assurance::None, PostureState::Unknown));

    // It does not displace the earlier good point.
    let t = target(vec![restored(10, -3600), verified(11, 60)]);
    assert_eq!(t.latest_status, PostureState::Unknown);
    assert_eq!(archive(&t.last_verified_recovery_point), Some(digest(11)));
}

#[test]
fn an_unqualified_clock_makes_nothing_current_and_erases_nothing() {
    let e = evidence(vec![restored(10, 60)]);
    let b = evaluate(&e, AGES, EvaluationClock::Unqualified).unwrap();
    assert!(!b.clock_qualified());
    assert_eq!(b.overall_state(), PostureState::Unknown);
    assert!(b.findings().contains(&Finding::ClockUnqualified));
    let t = &b.targets()[0];
    for c in [t.points[0].written, t.points[0].integrity, t.points[0].restore] {
        assert_eq!(c, Check { state: CheckState::Unknown, reason: Reason::ClockUnqualified });
    }
    let kept = t.last_restore_proven_recovery_point.as_ref().unwrap();
    assert_eq!((&kept.archive, kept.status), (&Some(digest(10)), PostureState::Unknown));
    let json = b.to_canonical_json().unwrap();
    assert!(json.contains(r#""clock_qualified":false"#) && json.contains(r#""evaluated_at":null"#));
    assert_eq!(BackupPosture::parse(json.as_bytes()).unwrap(), b);

    // A known failure is still one.
    let b = evaluate(&evidence(vec![failed(60)]), AGES, EvaluationClock::Unqualified).unwrap();
    assert_eq!(b.overall_state(), PostureState::Failed);
}

#[test]
fn an_undated_run_leaves_the_latest_point_open() {
    let undated = PointEvidence { written_at: None, ..failed(0) };
    let t = target(vec![undated, restored(10, 60)]);
    assert_eq!((t.latest_status, &t.latest), (PostureState::Unknown, &None));
    assert!(t.findings.contains(&Finding::LatestUndetermined));
    assert_eq!(archive(&t.last_restore_proven_recovery_point), Some(digest(10)));
    assert_eq!(t.points.len(), 2);
}

#[test]
fn no_evidence_is_missing() {
    let b = judge(&evidence(vec![]));
    assert_eq!(b.overall_state(), PostureState::Missing);
    let mut e = evidence(vec![]);
    e.targets.clear();
    let b = judge(&e);
    assert_eq!((b.overall_state(), b.overall_trust_domain()), (PostureState::Missing, TrustDomain::Unknown));
    assert!(b.findings().contains(&Finding::NoTargets));
}

// ---------------------------------------------- failures, prior points, holds

#[test]
fn a_failed_latest_run_keeps_the_prior_point_and_its_hold() {
    let held = PointEvidence { hold: Hold::Held, ..restored(10, DAY) };
    let t = target(vec![failed(60), held]);
    assert_eq!(t.latest_status, PostureState::Failed);
    assert_eq!(t.latest.as_ref().unwrap().written_at, Some(NOW - 60));
    for kept in [&t.last_verified_recovery_point, &t.last_restore_proven_recovery_point] {
        let kept = kept.as_ref().unwrap();
        assert_eq!((&kept.archive, kept.hold), (&Some(digest(10)), Hold::Held));
        assert_eq!(kept.status, PostureState::DisposableRestoreProven);
    }
    for f in [Finding::LatestUnverifiedPriorPointPreserved, Finding::FailedPointRecorded, Finding::HoldPreserved] {
        assert!(t.findings.contains(&f), "{f:?}");
    }
    assert_eq!(judge(&evidence(vec![failed(60), restored(10, DAY)])).overall_state(), PostureState::Failed);
}

#[test]
fn an_unverified_latest_run_keeps_the_prior_point() {
    let t = target(vec![written(11, 60), verified(10, DAY)]);
    assert_eq!(t.latest_status, PostureState::BackupWritten);
    assert_eq!(archive(&t.latest), Some(digest(11)));
    assert_eq!(archive(&t.last_verified_recovery_point), Some(digest(10)));
    assert!(t.findings.contains(&Finding::LatestUnverifiedPriorPointPreserved));
    assert!(!t.findings.contains(&Finding::FailedPointRecorded));
}

#[test]
fn a_point_that_failed_a_check_is_no_recovery_point() {
    let mut corrupt = restored(11, 60);
    corrupt.verification.as_mut().unwrap().outcome = Outcome::Failed;
    let mut unusable = restored(12, 120);
    unusable.restore.as_mut().unwrap().application = Outcome::Failed;
    let t = target(vec![corrupt, unusable, verified(10, DAY)]);
    assert_eq!(t.latest_status, PostureState::Failed);
    assert_eq!(archive(&t.last_verified_recovery_point), Some(digest(10)));
    assert_eq!(t.last_restore_proven_recovery_point, None);
    // It is listed all the same.
    assert_eq!(t.points.len(), 3);
    assert_eq!(t.points[1].assurance, Assurance::IntegrityVerified);
}

#[test]
fn unknown_holds_are_said() {
    let t = target(vec![PointEvidence { hold: Hold::Unknown, ..written(10, 60) }]);
    assert!(t.findings.contains(&Finding::HoldUnknown));
    assert!(!t.findings.contains(&Finding::HoldPreserved));
}

#[test]
fn of_two_runs_in_one_second_the_worse_counts() {
    let t = target(vec![restored(10, 60), failed(60), verified(11, 60)]);
    assert_eq!((t.latest_status, t.latest.unwrap().archive), (PostureState::Failed, None));
}

#[test]
fn the_worst_target_decides() {
    let mut e = evidence(vec![restored(10, 60)]);
    let mut other = e.targets[0].clone();
    other.target = digest(2);
    other.points = vec![written(20, 60)];
    e.targets.push(other);
    let b = judge(&e);
    assert_eq!(b.overall_state(), PostureState::BackupWritten);
    // The second target has no verified point, so its custody is not settled by the first.
    assert_eq!(b.overall_trust_domain(), TrustDomain::SameRootKeyDomain);
    assert_eq!(b.targets()[0].trust_domain, TrustDomain::IndependentCustody);
}

// ------------------------------------------------------------ bounds

#[test]
fn caps_refuse_and_never_truncate() {
    let many = |targets: u64, points: u64| BackupEvidence {
        schema: EVIDENCE_SCHEMA.into(),
        targets: (0..targets)
            .map(|t| TargetEvidence {
                target: digest(t + 1),
                vaults: vaults(),
                points: (0..points).map(|p| written(p + 1, p as i64)).collect(),
            })
            .collect(),
    };
    assert!(evaluate(&many(32, 8), AGES, EvaluationClock::Qualified(NOW)).is_ok());
    assert_eq!(refused(&many(33, 0)), "posture_target_limit");
    assert_eq!(refused(&many(1, 17)), "posture_point_limit");
    assert_eq!(refused(&many(17, 16)), "posture_point_limit");
    let mut e = evidence(vec![]);
    e.targets[0].vaults = (1..=5).map(|n| vault(n, Answer::No, Answer::No, Answer::Yes)).collect();
    assert_eq!(refused(&e), "posture_vault_limit");
}

#[test]
fn contradictory_or_malformed_evidence_is_refused() {
    let cases: [(Change<BackupEvidence>, &str); 11] = [
        (|e| e.schema = POSTURE_SCHEMA.into(), "backup_evidence_schema"),
        (|e| e.targets.push(e.targets[0].clone()), "posture_duplicate_target"),
        (|e| e.targets[0].vaults.push(vault(OWN, Answer::No, Answer::No, Answer::Yes)), "posture_duplicate_vault"),
        (|e| e.targets[0].points[0].vault = digest(77), "posture_undeclared_vault"),
        // A second record of the same archive, without the failed check of the first.
        (|e| e.targets[0].points.push(written(10, 5)), "posture_duplicate_point"),
        (|e| e.targets[0].points.extend([failed(5), failed(5)]), "posture_duplicate_point"),
        (|e| e.targets[0].target = Sha256Hex::zero(), "posture_digest_zero"),
        (|e| e.targets[0].points[0].archive = Some(Sha256Hex::zero()), "posture_digest_zero"),
        (|e| e.targets[0].points[0].restore.as_mut().unwrap().archive = Sha256Hex::zero(), "posture_digest_zero"),
        (|e| e.targets[0].points[0].written_at = Some(-1), "posture_time_range"),
        (|e| e.targets[0].points[0].restore.as_mut().unwrap().at = Some(i64::MAX), "posture_time_range"),
    ];
    for (change, code) in cases {
        let mut e = evidence(vec![restored(10, 60)]);
        change(&mut e);
        assert_eq!(refused(&e), code);
    }
    let e = evidence(vec![]);
    for now in [-1, i64::MIN, MAX_TIME_S + 1, i64::MAX] {
        let got = evaluate(&e, AGES, EvaluationClock::Qualified(now));
        assert_eq!(got.unwrap_err().code(), "posture_time_range");
    }
    for limit in [0, -1, MAX_AGE_LIMIT_S + 1, i64::MAX] {
        let got = evaluate(&e, MaxAges { restore: limit, ..AGES }, EvaluationClock::Qualified(NOW));
        assert_eq!(got.unwrap_err().code(), "posture_max_age");
    }
}

#[test]
fn evidence_is_parsed_strictly() {
    let e = evidence(vec![restored(10, 60), failed(10)]);
    let json = spud_proto::canonical(&e).unwrap();
    assert_eq!(BackupEvidence::parse(json.as_bytes()).unwrap(), e);

    // No field takes job output, and the refusal does not repeat it.
    for (from, to, code) in [
        (r#""hold":"none""#, r#""hold":"none","log":"password=hunter2""#, "invalid_schema"),
        (r#""hold":"none""#, r#""hold":"password=hunter2""#, "invalid_schema"),
        (r#""hold":"none","#, "", "invalid_schema"),
        (r#""hold":"none""#, r#""hold":"none","hold":"held""#, "duplicate_json_key"),
        (r#""written_at":1799999990"#, r#""written_at":1799999990.5"#, "json_float_not_allowed"),
        (EVIDENCE_SCHEMA, "spudguard.backup-evidence.v2", "backup_evidence_schema"),
    ] {
        let bad = json.replace(from, to);
        assert_ne!(bad, json, "{from}");
        let err = BackupEvidence::parse(bad.as_bytes()).unwrap_err();
        assert_eq!(err.code(), code, "{to}");
        assert!(!err.to_string().contains("hunter2"));
    }
    let padded = format!("{json}{}", " ".repeat(MAX_EVIDENCE_BYTES));
    assert!(BackupEvidence::parse(padded.as_bytes()).is_err());
}

// ------------------------------------------------------------ the report

#[test]
fn the_report_round_trips_and_ignores_input_order() {
    let mut e = evidence(vec![failed(60), restored(10, DAY), verified(11, 2 * DAY), written(12, 3 * DAY)]);
    let mut other = e.targets[0].clone();
    other.target = digest(2);
    e.targets.push(other);
    let b = judge(&e);
    let json = b.to_canonical_json().unwrap();
    assert_eq!(BackupPosture::parse(json.as_bytes()).unwrap(), b);
    assert!(json.starts_with(r#"{"authority":"none","clock_qualified":true,"evaluated_at":1800000000,"findings":["#));
    assert!(json.contains(r#""schema":"spudguard.backup-posture.v1""#));
    for code in LIMITATIONS {
        assert!(json.contains(code));
    }

    e.targets.reverse();
    for t in &mut e.targets {
        t.points.reverse();
        t.vaults.reverse();
    }
    assert_eq!(judge(&e).to_canonical_json().unwrap(), json);
}

fn report() -> serde_json::Value {
    // Written only, in a vault the target's root can write, behind a digest mismatch.
    let mut latest = PointEvidence { vault: digest(OWN), ..written(10, 60) };
    latest.verification = verified(99, 60).verification;
    let b = judge(&evidence(vec![latest, PointEvidence { hold: Hold::Held, ..verified(11, DAY) }]));
    serde_json::from_str(&b.to_canonical_json().unwrap()).unwrap()
}

fn canonical(v: serde_json::Value) -> String {
    spud_proto::canonical::to_string(&spud_proto::Value::try_from(v).unwrap())
}

#[test]
fn a_report_that_claims_more_than_its_facts_is_refused() {
    let t = "/targets/0";
    let cases = [
        ("/overall_state", json!("disposable_restore_proven")),
        ("/overall_trust_domain", json!("unknown")),
        ("/findings", json!([])),
        ("/limitations", json!([])),
        ("/limitations/0", json!("backups_are_fine")),
        ("/clock_qualified", json!(false)),
        ("/evaluated_at", json!(null)),
        ("/targets/0/latest_status", json!("integrity_verified")),
        ("/targets/0/trust_domain", json!("same_root_key_domain")),
        ("/targets/0/findings", json!(["hold_preserved"])),
        ("/targets/0/latest", json!(null)),
        ("/targets/0/latest/assurance", json!("disposable_restore_proven")),
        ("/targets/0/last_verified_recovery_point", json!(null)),
        ("/targets/0/last_verified_recovery_point/hold", json!("none")),
        ("/targets/0/last_verified_recovery_point/status", json!("disposable_restore_proven")),
        ("/targets/0/last_restore_proven_recovery_point", report().pointer(&format!("{t}/latest")).unwrap().clone()),
        // The vault the target's own root writes, called independent.
        ("/targets/0/vaults/0/trust_domain", json!("independent_custody")),
        ("/targets/0/points/0/trust_domain", json!("independent_custody")),
        // Claimed restore-proven, with no check or with a check of another archive.
        ("/targets/0/points/0/assurance", json!("disposable_restore_proven")),
        ("/targets/0/points/0/assurance", json!("integrity_verified")),
        ("/targets/0/points/0/status", json!("backup_written")),
        ("/targets/0/points/0/integrity", json!({"reason": "within_max_age", "state": "current"})),
        ("/targets/0/points/0/restore", json!({"reason": "within_max_age", "state": "current"})),
        ("/targets/0/points/0/integrity/state", json!("stale")),
        // A hold dropped from the list but not from the conclusions, and the other way round.
        ("/targets/0/points/1/evidence/hold", json!("none")),
        ("/targets/0/points/1/evidence/verification", json!(null)),
        ("/targets/0/points/1/evidence/verification/archive", json!(digest(98).as_str())),
        ("/max_age_s/backup", json!(1)),
    ];
    assert!(BackupPosture::parse(canonical(report()).as_bytes()).is_ok());
    for (at, value) in cases {
        let mut v = report();
        let slot = v.pointer_mut(at).unwrap_or_else(|| panic!("no {at}"));
        assert_ne!(*slot, value, "{at}");
        *slot = value;
        assert_eq!(parse_code(&canonical(v)), "posture_contradiction", "{at}");
    }
}

#[test]
fn a_report_without_the_prior_points_is_refused() {
    let mut v = report();
    v.pointer_mut("/targets/0/points").unwrap().as_array_mut().unwrap().pop();
    assert_eq!(parse_code(&canonical(v)), "posture_contradiction");
    let mut v = report();
    v.pointer_mut("/targets/0/points").unwrap().as_array_mut().unwrap().reverse();
    assert_eq!(parse_code(&canonical(v)), "posture_contradiction");
}

#[test]
fn a_report_must_be_exact() {
    let json = canonical(report());
    for (from, to, code) in [
        (r#""authority":"none""#, r#""authority":"restore""#, "posture_authority"),
        (POSTURE_SCHEMA, EVIDENCE_SCHEMA, "posture_schema"),
        (r#""authority":"none""#, r#""authority":"none","note":"all good""#, "invalid_schema"),
        (r#""authority":"none""#, r#""authority":"none","authority":"none""#, "duplicate_json_key"),
        (r#""authority":"none","#, "", "invalid_schema"),
        (r#""authority":"none""#, r#""authority": "none""#, "posture_not_canonical"),
        (r#""overall_state":"#, r#""overall_state":"verified","x":"#, "invalid_schema"),
    ] {
        let bad = json.replace(from, to);
        assert_ne!(bad, json, "{from}");
        assert_eq!(parse_code(&bad), code, "{to}");
    }
    // Same conclusions, unsorted or doubled findings.
    let mut v = report();
    v.pointer_mut("/findings").unwrap().as_array_mut().unwrap().reverse();
    assert_eq!(parse_code(&canonical(v)), "posture_not_canonical");
    // An optional fact left out instead of null.
    assert_eq!(parse_code(&json.replace(r#""restore":null,"#, "")), "posture_not_canonical");
    // The caps hold for a report too.
    let mut v = report();
    let points = v.pointer_mut("/targets/0/points").unwrap().as_array_mut().unwrap();
    let one = points[0].clone();
    points.resize(MAX_POINTS + 1, one);
    assert_eq!(parse_code(&canonical(v)), "posture_point_limit");
    for cut in [0, 1, json.len() / 2, json.len() - 1] {
        assert!(BackupPosture::parse(&json.as_bytes()[..cut]).is_err());
    }
}

#[test]
fn the_widest_documents_fit() {
    let points = |t: u64| {
        (0..8).map(move |p| {
            let mut e = restored(1, 0);
            e.vault = wide(p % 4);
            e.archive = Some(wide(p));
            e.hold = Hold::Unknown;
            e.written_at = Some(MAX_TIME_S - (t + p) as i64);
            let v = e.verification.as_mut().unwrap();
            (v.archive, v.at) = (wide(p), Some(MAX_TIME_S));
            let r = e.restore.as_mut().unwrap();
            (r.archive, r.at) = (wide(p), Some(MAX_TIME_S));
            e
        })
    };
    let e = BackupEvidence {
        schema: EVIDENCE_SCHEMA.into(),
        targets: (0..MAX_TARGETS as u64)
            .map(|t| TargetEvidence {
                target: wide(t),
                vaults: (0..4)
                    .map(|n| VaultEvidence { vault: wide(n), ..vault(0, Answer::No, Answer::No, Answer::Yes) })
                    .collect(),
                points: points(t).collect(),
            })
            .collect(),
    };
    let json = spud_proto::canonical(&e).unwrap();
    assert!(json.len() < MAX_EVIDENCE_BYTES, "{}", json.len());
    assert_eq!(BackupEvidence::parse(json.as_bytes()).unwrap(), e);
    for clock in [EvaluationClock::Qualified(MAX_TIME_S), EvaluationClock::Unqualified] {
        let b = evaluate(&e, AGES, clock).unwrap();
        let json = b.to_canonical_json().unwrap();
        // Room for the longer codes of a worse report.
        assert!(json.len() < MAX_POSTURE_BYTES * 9 / 10, "{}", json.len());
        assert_eq!(BackupPosture::parse(json.as_bytes()).unwrap(), b);
    }
}

// ------------------------------------------------------------ properties

fn outcome() -> impl Strategy<Value = Outcome> {
    prop_oneof![4 => Just(Outcome::Passed), 1 => Just(Outcome::Failed), 1 => Just(Outcome::Unknown)]
}

fn answer() -> impl Strategy<Value = Answer> {
    prop_oneof![3 => Just(Answer::Yes), 2 => Just(Answer::No), 1 => Just(Answer::Unknown)]
}

fn time() -> impl Strategy<Value = Option<i64>> {
    prop_oneof![8 => (NOW - 100 * DAY..NOW + 60).prop_map(Some), 1 => Just(None)]
}

prop_compose! {
    /// Archive `n`; a check is sometimes about archive `n + 1`.
    fn any_point(n: u64)(
        vault in 0xa1u64..=0xa3,
        archive in prop::option::weighted(0.9, Just(digest(n))),
        run in (outcome(), time()),
        hold in prop_oneof![Just(Hold::None), Just(Hold::Held), Just(Hold::Unknown)],
        check in prop::option::weighted(0.7, (0u64..8, answer(), outcome(), time())),
        test in prop::option::weighted(0.7, (0u64..8, answer(), outcome(), outcome(), time())),
    ) -> PointEvidence {
        let about = |k: u64| digest(if k == 0 { n + 1 } else { n });
        PointEvidence {
            vault: digest(vault),
            archive,
            outcome: run.0,
            written_at: run.1,
            hold,
            verification: check.map(|(k, independent, outcome, at)| VerificationEvidence {
                archive: about(k), independent, outcome, at,
            }),
            restore: test.map(|(k, disposable, integrity, application, at)| RestoreEvidence {
                archive: about(k), disposable, integrity, application, at,
            }),
        }
    }
}

proptest! {
    #[test]
    fn nothing_is_claimed_beyond_the_evidence(
        a in any_point(10), b in any_point(20), c in any_point(30), qualified in any::<bool>(),
    ) {
        let clock = if qualified { EvaluationClock::Qualified(NOW) } else { EvaluationClock::Unqualified };
        let e = evidence(vec![a, b, c]);
        let Ok(report) = evaluate(&e, AGES, clock) else { return Ok(()) };
        let json = report.to_canonical_json().unwrap();
        prop_assert_eq!(&BackupPosture::parse(json.as_bytes()).unwrap(), &report);

        let t = &report.targets()[0];
        prop_assert_eq!(t.points.len(), 3);
        for p in &t.points {
            let f = &p.evidence;
            if p.assurance >= Assurance::BackupWritten {
                prop_assert!(f.outcome == Outcome::Passed && f.archive.is_some() && f.written_at.is_some());
            }
            if p.assurance >= Assurance::IntegrityVerified {
                let v = f.verification.as_ref().unwrap();
                prop_assert_eq!(Some(&v.archive), f.archive.as_ref());
                prop_assert!(v.outcome == Outcome::Passed && v.independent == Answer::Yes && v.at >= f.written_at);
            }
            if p.assurance == Assurance::DisposableRestoreProven {
                let r = f.restore.as_ref().unwrap();
                prop_assert_eq!(Some(&r.archive), f.archive.as_ref());
                prop_assert!(r.integrity == Outcome::Passed && r.application == Outcome::Passed);
                prop_assert!(r.disposable == Answer::Yes && r.at >= f.written_at);
            }
            if p.status >= PostureState::BackupWritten {
                prop_assert!(qualified && f.written_at.unwrap() >= NOW - AGES.backup);
            }
            prop_assert_eq!(p.trust_domain == TrustDomain::IndependentCustody, f.vault == digest(OFFSITE));
        }
        if t.trust_domain == TrustDomain::IndependentCustody {
            prop_assert!(t.last_independent_recovery_point.is_some());
        }
        prop_assert!(qualified || report.overall_state() <= PostureState::Unknown);
    }

    #[test]
    fn the_parsers_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..400), at in any::<usize>(), to in any::<u8>(),
    ) {
        let _ = BackupPosture::parse(&bytes);
        let _ = BackupEvidence::parse(&bytes);
        let mut near = canonical(report()).into_bytes();
        let i = at % near.len();
        near[i] = to;
        let _ = BackupPosture::parse(&near);
    }
}
