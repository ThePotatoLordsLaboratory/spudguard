//! Tests of the scenario templates.

use super::*;
use crate::recovery::scenario_templates::{
    CHECK_BACKUP, CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, CHECK_PHYSICAL, CHECK_SENSOR, CHECK_SERVICE,
    MAX_MANDATORY_CHECKS, UNNAMED_CREDENTIAL,
};

/// What each scenario must demand, written out apart from the catalogue: rotation, persistence,
/// backup, sensor, service, physical.
const DEMANDS: [(&str, [bool; 6]); 16] = {
    const O: bool = false;
    const X: bool = true;
    [
        ("external_brute_force_no_success", [O, O, O, O, O, O]),
        ("brute_force_then_login_success", [X, X, O, O, O, O]),
        ("unauthorized_root_shell_or_priv_esc", [X, X, X, X, O, O]),
        ("service_or_cron_persistence", [X, X, X, O, O, O]),
        ("trust_or_account_tampering", [X, X, O, O, O, O]),
        ("secret_or_canary_decoy_access", [X, X, O, O, O, O]),
        ("agentic_automated_attacker_burst", [X, X, O, O, O, O]),
        ("cross_source_intrusion_chain", [X, X, O, X, O, O]),
        ("internal_lan_lateral_sweep", [O, O, O, O, O, X]),
        ("outbound_c2_or_threat_intel_contact", [X, X, O, O, O, O]),
        ("suspected_data_exfiltration_or_dns_tunnel", [O, O, O, O, O, O]),
        ("gateway_exploit_against_exposed_service", [X, X, O, O, X, O]),
        ("defense_tool_tampering_or_sensor_blinded", [X, X, X, X, O, O]),
        ("storage_or_backup_tampering_ransomware", [X, X, X, O, O, O]),
        ("rogue_or_unexpected_lan_device", [O, O, O, O, O, X]),
        ("kev_exploited_service_exposure", [O, O, O, O, X, O]),
    ]
};

const RELEASED_ONLY: RecoveryStatus = RecoveryStatus::ContainmentReleasedCredentialsPending;

fn codes() -> impl Iterator<Item = &'static str> {
    DEMANDS.into_iter().map(|(code, _)| code)
}

fn demands_rotation(code: &str) -> bool {
    scenario_recovery_template(code).unwrap().requires_credential_rotation
}

impl Incident {
    fn release(&self) -> HostContainment {
        HostContainment::Released(Box::new(self.evidence(ReceiptKind::ContainmentReleased, self.released())))
    }

    /// The containment ended a moment ago and nothing else has been done.
    fn just_released(&self, code: &str, credentials: &[&str]) -> (ScenarioRecord, RecoveryChecklist) {
        let bytes = self.plan.canonical_bytes().unwrap();
        build_initial_checklist_for_scenario(
            code,
            &self.case,
            Some(&bytes),
            self.contained(),
            self.release(),
            credentials,
            Some(self.now),
        )
        .unwrap()
    }

    fn check_receipt(&self, check: &str, at: i64) -> RecoveryReceipt {
        RecoveryReceipt { subject: Some(check.into()), ..self.receipt(ReceiptKind::BlockingTasksAttested, at) }
    }

    fn checked(&self, check: &str) -> ReceiptEvidence {
        recorded(self.check_receipt(check, self.fixed() + 20))
    }

    /// Everything the scenario asks for, done.
    fn settled(&self, code: &str) -> ScenarioRecord {
        let mut s = ScenarioRecord::new(code, self.contained(), &[CREDENTIAL]).unwrap();
        s.record = RecoveryRecord { classes: s.record.classes, ..self.complete(IncidentClass::HostQuarantine) };
        // Restored only once the checks, the backup's among them, had passed.
        s.record.baseline = Some(self.evidence(ReceiptKind::BaselineRestored, self.fixed() + 30));
        for check in s.required_checks() {
            s.checks.insert(check.into(), self.checked(check));
        }
        s
    }

    fn scenario(&self, s: &ScenarioRecord) -> RecoveryChecklist {
        let bytes = self.plan.canonical_bytes().unwrap();
        let c = evaluate_scenario(&self.case, Some(&bytes), s, Some(self.now)).unwrap();
        assert_invariants(&c);
        assert_eq!(c.scenario_checks().iter().map(|k| k.check).collect::<BTreeSet<_>>(), s.required_checks());
        // Nothing the scenario owes is open under a checklist that reads recovered.
        if c.is_fully_recovered() {
            assert!(c.scenario_checks().iter().all(|k| k.state == ItemState::Verified));
        }
        c
    }
}

fn check_problem(c: &RecoveryChecklist, check: &str) -> Option<Problem> {
    c.scenario_checks().iter().find(|k| k.check == check).unwrap().problem
}

// ---- The catalogue ----

#[test]
fn the_catalogue_is_the_sixteen_scenarios_and_what_they_must_demand() {
    let listed: Vec<_> = SCENARIO_RECOVERY_TEMPLATES.iter().map(|t| t.scenario_code).collect();
    assert_eq!(listed, codes().collect::<Vec<_>>());
    assert_eq!(listed.iter().collect::<BTreeSet<_>>().len(), 16);
    for (code, [rotation, persistence, backup, sensor, service, physical]) in DEMANDS {
        let t = scenario_recovery_template(code).unwrap();
        assert_eq!(t.scenario_code, code);
        assert_eq!(t.requires_credential_rotation, rotation, "{code}");
        assert_eq!(t.requires_persistence_audit, persistence, "{code}");
        assert_eq!(t.requires_independent_backup_verification, backup, "{code}");
        assert_eq!(t.requires_sensor_reattestation, sensor, "{code}");
        assert_eq!(t.requires_service_patch_or_exposure_review, service, "{code}");
        assert_eq!(t.requires_physical_or_vlan_verification, physical, "{code}");
    }
}

#[test]
fn every_flag_is_backed_by_the_check_or_the_class_that_enforces_it() {
    for t in &SCENARIO_RECOVERY_TEMPLATES {
        for (flag, check) in [
            (t.requires_credential_rotation, CHECK_CREDENTIAL_INVENTORY),
            (t.requires_persistence_audit, CHECK_PERSISTENCE),
            (t.requires_independent_backup_verification, CHECK_BACKUP),
            (t.requires_sensor_reattestation, CHECK_SENSOR),
            (t.requires_service_patch_or_exposure_review, CHECK_SERVICE),
            (t.requires_physical_or_vlan_verification, CHECK_PHYSICAL),
        ] {
            assert_eq!(flag, t.mandatory_checks.contains(&check), "{} {check}", t.scenario_code);
        }
        // Rotation is required exactly where, for either reason, some class refuses to excuse it.
        for reason in [NotRequiredReason::ConfirmedAuthorizedTest, NotRequiredReason::NoCredentialExposure] {
            let refused = t.incident_classes.iter().any(|c| !c.accepts_not_required(reason));
            assert_eq!(t.requires_credential_rotation, refused, "{} {reason:?}", t.scenario_code);
        }
        assert!((1..=MAX_MANDATORY_CHECKS).contains(&t.mandatory_checks.len()), "{}", t.scenario_code);
        assert_eq!(t.mandatory_checks.iter().collect::<BTreeSet<_>>().len(), t.mandatory_checks.len());
        for code in t.mandatory_checks.iter().chain([&t.scenario_code]) {
            assert!(token(code, MAX_REFERENCE_LEN).is_ok());
            assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()), "{code}");
        }
    }
    assert!(token(UNNAMED_CREDENTIAL, MAX_REFERENCE_LEN).is_ok());
}

#[test]
fn an_unknown_scenario_is_refused_everywhere() {
    let i = Incident::plain();
    let bytes = i.plan.canonical_bytes().unwrap();
    for code in [
        "",
        " ",
        "unknown",
        "kev_exploited_service_exposure ",
        " kev_exploited_service_exposure",
        "KEV_EXPLOITED_SERVICE_EXPOSURE",
        "kev_exploited_service",
        "kev-exploited-service-exposure",
        "internal_lan_lateral_sweep\0",
    ] {
        assert_eq!(scenario_recovery_template(code).unwrap_err().code(), "recovery_scenario_unknown", "{code:?}");
        assert!(ScenarioRecord::new(code, i.contained(), &[]).is_err());
        let e = build_initial_checklist_for_scenario(
            code,
            &i.case,
            Some(&bytes),
            i.contained(),
            i.release(),
            &[],
            Some(i.now),
        );
        assert_eq!(e.unwrap_err().code(), "recovery_scenario_unknown");
        // Nor does it take anything away from a scenario that is known.
        let mut s = i.settled("rogue_or_unexpected_lan_device");
        let before = s.clone();
        assert!(s.add_scenario(code).is_err());
        assert_eq!(s, before);
    }
}

// ---- Releasing containment is not recovery ----

#[test]
fn a_release_alone_recovers_no_scenario() {
    let i = Incident::plain();
    for code in codes() {
        for named in [&[][..], &["key-a"], &["key-a", "key-b"]] {
            let (s, c) = i.just_released(code, named);
            assert_invariants(&c);
            assert_eq!(c.status(), RELEASED_ONLY, "{code}");
            assert_eq!(c.status().code(), "containment_released_credentials_pending");
            assert!(!c.is_fully_recovered());
            assert_eq!(state(&c, Item::ContainmentRelease), ItemState::Verified);
            // Nothing else is settled but the plan, which policy passed before any of this.
            for item in c.items() {
                let done = matches!(item.item, Item::Plan | Item::ContainmentRelease);
                assert_eq!(item.state.is_settled(), done, "{code} {item:?}");
            }
            assert!(c.scenario_checks().iter().all(|k| !k.state.is_settled()), "{code}");
            assert_eq!(c.scenario_checks().len(), s.required_checks().len());
            // The credentials are waiting, by name where there is one.
            let pending = !named.is_empty() || demands_rotation(code);
            assert_eq!(
                problem(&c, Item::CredentialRotation),
                Some(if pending { Problem::RotationPending } else { Problem::RotationUnknown })
            );
            let listed: Vec<_> = c.credentials().iter().map(|k| k.reference.as_str()).collect();
            let unnamed = named.is_empty() && demands_rotation(code);
            assert_eq!(listed, if unnamed { &[UNNAMED_CREDENTIAL][..] } else { named }, "{code}");
        }
    }
}

#[test]
fn before_release_and_without_a_plan_or_a_clock_it_is_no_better() {
    let i = Incident::plain();
    let bytes = i.plan.canonical_bytes().unwrap();
    for code in codes() {
        let run = |plan, containment, now| {
            let (_, c) =
                build_initial_checklist_for_scenario(code, &i.case, plan, i.contained(), containment, &[], now)
                    .unwrap();
            assert_invariants(&c);
            c.status()
        };
        let plan = Some(bytes.as_slice());
        assert_eq!(run(plan, HostContainment::Contained, Some(i.now)), RecoveryStatus::ContainmentActive);
        assert_eq!(run(plan, HostContainment::Unknown, Some(i.now)), RecoveryStatus::Incomplete);
        // A lease that ran out with no plan: the release itself cannot be verified.
        assert_eq!(run(None, i.release(), Some(i.now)), RecoveryStatus::Incomplete);
        assert_eq!(run(plan, i.release(), None), RecoveryStatus::Incomplete);
    }
    // Every check is unknown for want of a plan, and stays so whatever is filed for it.
    let mut s = i.settled("storage_or_backup_tampering_ransomware");
    s.record.containment = i.release();
    let c = evaluate_scenario(&i.case, None, &s, Some(i.now)).unwrap();
    assert!(c.scenario_checks().iter().all(|k| k.problem == Some(Problem::PlanMissing)));
    assert_eq!(c.scenario_checks().len(), s.required_checks().len());
}

#[test]
fn everything_but_the_rotation_still_reads_credentials_pending() {
    let i = Incident::plain();
    for code in codes().filter(|c| demands_rotation(c)) {
        let mut s = i.settled(code);
        s.record.credentials.insert(CREDENTIAL.into(), CredentialRotation::Pending);
        assert_eq!(i.scenario(&s).status(), RELEASED_ONLY, "{code}");
        // Taking the credential off the list does not settle it, even with another rotated.
        s.record.credentials.clear();
        assert_eq!(i.scenario(&s).status(), RELEASED_ONLY, "{code}");
        s.record.credentials.insert("key-b".into(), i.rotated("key-b"));
        let c = i.scenario(&s);
        assert_eq!(c.status(), RELEASED_ONLY, "{code}");
        assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::RotationUnknown));
    }
}

#[test]
fn rotation_cannot_be_excused_where_a_scenario_requires_it() {
    let i = Incident::plain();
    for code in codes() {
        for reason in [NotRequiredReason::ConfirmedAuthorizedTest, NotRequiredReason::NoCredentialExposure] {
            let mut s = i.settled(code);
            s.record.credentials.insert(CREDENTIAL.into(), i.excused(reason));
            // Calling the incident something milder does not help.
            s.record.classes = BTreeSet::from([IncidentClass::HostQuarantine]);
            let c = i.scenario(&s);
            let required = demands_rotation(code);
            assert_eq!(c.is_fully_recovered(), !required, "{code} {reason:?}");
            assert_eq!(problem(&c, Item::CredentialRotation), required.then_some(Problem::RotationMandatory));
        }
    }
}

// ---- Completing it ----

#[test]
fn completing_every_item_recovers_every_scenario() {
    let i = Incident::plain();
    for code in codes() {
        let c = i.scenario(&i.settled(code));
        assert_eq!(c.status(), RecoveryStatus::FullyRecovered, "{code}: {:?}", c.items());
        assert_eq!(state(&c, Item::BlockingTasks), ItemState::Verified);
        assert_eq!(c.canonical_bytes(), i.scenario(&i.settled(code)).canonical_bytes());
    }
}

#[test]
fn each_missing_check_alone_keeps_a_scenario_open() {
    let i = Incident::plain();
    let host: [fn(&mut RecoveryRecord); 5] = [
        |r| r.fix_applied = None,
        |r| r.service_health = None,
        |r| r.baseline = None,
        |r| r.sensor_ack = None,
        |r| r.containment = HostContainment::Unknown,
    ];
    for code in codes() {
        let whole = i.settled(code);
        for check in whole.required_checks() {
            let mut s = whole.clone();
            s.checks.remove(check);
            let c = i.scenario(&s);
            assert_eq!(c.status(), RecoveryStatus::Incomplete, "{code} {check}");
            assert_eq!(problem(&c, Item::BlockingTasks), Some(Problem::ReceiptMissing));
            assert_eq!(check_problem(&c, check), Some(Problem::ReceiptMissing));
            // The others are still seen to be done.
            assert_eq!(c.scenario_checks().iter().filter(|k| !k.state.is_settled()).count(), 1);
        }
        for undo in host {
            let mut s = whole.clone();
            undo(&mut s.record);
            assert_eq!(i.scenario(&s).status(), RecoveryStatus::Incomplete, "{code}");
        }
    }
}

#[test]
fn a_failed_or_doubtful_check_blocks() {
    let i = Incident::plain();
    let code = "defense_tool_tampering_or_sensor_blinded";
    let good = || i.check_receipt(CHECK_BACKUP, i.fixed() + 20);
    let host = i.evidence(ReceiptKind::BlockingTasksAttested, i.fixed() + 20);
    let cases: [(ReceiptEvidence, Option<Problem>); 11] = [
        (recorded(good()), None),
        (recorded(RecoveryReceipt { observed_at: i.fixed(), ..good() }), None),
        (recorded(RecoveryReceipt { observed_at: i.fixed() - 1, ..good() }), Some(Problem::ReceiptTooEarly)),
        (recorded(RecoveryReceipt { observed_at: i.now + 3600, ..good() }), Some(Problem::ReceiptFromFuture)),
        (recorded(RecoveryReceipt { outcome: ReceiptOutcome::Failed, ..good() }), Some(Problem::ReceiptFailed)),
        (recorded(RecoveryReceipt { case_id: CaseId::new_v4(), ..good() }), Some(Problem::ReceiptMismatch)),
        (recorded(RecoveryReceipt { kind: ReceiptKind::ServiceHealth, ..good() }), Some(Problem::ReceiptMismatch)),
        // One check's receipt, or the plan's own, is not another check's.
        (i.checked(CHECK_SENSOR), Some(Problem::ReceiptMismatch)),
        (host, Some(Problem::ReceiptMismatch)),
        (ReceiptEvidence { recorded_digest: None, ..i.checked(CHECK_BACKUP) }, Some(Problem::ReceiptNotRecorded)),
        (
            ReceiptEvidence { recorded_digest: Some(Sha256Hex::zero()), ..i.checked(CHECK_BACKUP) },
            Some(Problem::ReceiptTampered),
        ),
    ];
    for (evidence, why) in cases {
        let mut s = i.settled(code);
        s.checks.insert(CHECK_BACKUP.into(), evidence);
        let c = i.scenario(&s);
        assert_eq!(check_problem(&c, CHECK_BACKUP), why);
        assert_eq!(problem(&c, Item::BlockingTasks), why);
        assert_eq!(c.is_fully_recovered(), why.is_none(), "{why:?}");
    }
    // The worst of them is what shows.
    let mut s = i.settled(code);
    s.checks.remove(CHECK_PERSISTENCE);
    s.checks.insert(
        CHECK_BACKUP.into(),
        recorded(RecoveryReceipt { outcome: ReceiptOutcome::Failed, ..i.check_receipt(CHECK_BACKUP, i.now) }),
    );
    assert_eq!(state(&i.scenario(&s), Item::BlockingTasks), ItemState::Failed);
}

#[test]
fn a_receipt_for_a_check_that_is_not_owed_is_an_error() {
    let i = Incident::plain();
    let bytes = i.plan.canonical_bytes().unwrap();
    for wrong in [CHECK_BACKUP, "physical_or_vlan_verifed", ""] {
        let mut s = i.settled("rogue_or_unexpected_lan_device");
        s.checks.insert(wrong.into(), i.checked("x"));
        let e = evaluate_scenario(&i.case, Some(&bytes), &s, Some(i.now)).unwrap_err();
        assert_eq!(e.code(), "recovery_scenario_check_unknown");
    }
}

#[test]
fn the_plans_own_tasks_are_still_owed() {
    let i = Incident::with_tasks(&[(HumanTaskKind::PatchApplication, "entry-path", true)]);
    let mut s = i.settled("kev_exploited_service_exposure");
    let c = i.scenario(&s);
    assert_eq!(problem(&c, Item::BlockingTasks), Some(Problem::ReceiptMissing));
    // Neither the checks' receipts nor one of them stands in for it.
    assert!(c.scenario_checks().iter().all(|k| k.state == ItemState::Verified));
    s.record.blocking_tasks = Some(i.checked(CHECK_SERVICE));
    assert_eq!(problem(&i.scenario(&s), Item::BlockingTasks), Some(Problem::ReceiptMismatch));
    s.record.blocking_tasks = Some(i.evidence(ReceiptKind::BlockingTasksAttested, i.fixed() + 20));
    assert!(i.scenario(&s).is_fully_recovered());
}

// ---- What may have been stolen or left behind ----

#[test]
fn a_decoy_a_control_server_and_an_exploit_owe_the_audit_and_the_rotation() {
    let i = Incident::plain();
    for (code, checks) in [
        (
            "secret_or_canary_decoy_access",
            &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, "reader_identified", "decoys_replaced"][..],
        ),
        (
            "outbound_c2_or_threat_intel_contact",
            &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, "contacting_process_identified", "contact_stopped"],
        ),
        (
            "gateway_exploit_against_exposed_service",
            &[CHECK_CREDENTIAL_INVENTORY, CHECK_PERSISTENCE, CHECK_SERVICE, "attack_success_ruled_out"],
        ),
    ] {
        let whole = i.settled(code);
        assert!(whole.record.classes.contains(&IncidentClass::CredentialAccess), "{code}");
        assert_eq!(whole.required_checks(), checks.iter().copied().collect(), "{code}");
        assert!(i.scenario(&whole).is_fully_recovered(), "{code}");
        for check in checks {
            let mut s = whole.clone();
            s.checks.remove(*check);
            let c = i.scenario(&s);
            assert_eq!(c.status(), RecoveryStatus::Incomplete, "{code} {check}");
            assert_eq!(check_problem(&c, check), Some(Problem::ReceiptMissing));
        }
        for (rotation, why) in [
            (CredentialRotation::Unknown, Problem::RotationUnknown),
            (CredentialRotation::Pending, Problem::RotationPending),
            (i.excused(NotRequiredReason::NoCredentialExposure), Problem::RotationMandatory),
            (i.excused(NotRequiredReason::ConfirmedAuthorizedTest), Problem::RotationMandatory),
        ] {
            let mut s = whole.clone();
            s.record.credentials.insert(CREDENTIAL.into(), rotation);
            let c = i.scenario(&s);
            assert_eq!(c.status(), RELEASED_ONLY, "{code}");
            assert_eq!(problem(&c, Item::CredentialRotation), Some(why), "{code}");
        }
        // Naming no credential at all does not avoid the rotation.
        let mut s = ScenarioRecord::new(code, i.contained(), &[]).unwrap();
        s.record = RecoveryRecord { credentials: BTreeMap::new(), ..whole.record.clone() };
        s.checks = whole.checks.clone();
        assert_eq!(i.scenario(&s).status(), RELEASED_ONLY, "{code}");
    }
}

// ---- In the right order ----

const BACKUP_SCENARIOS: [&str; 4] = [
    "unauthorized_root_shell_or_priv_esc",
    "service_or_cron_persistence",
    "defense_tool_tampering_or_sensor_blinded",
    "storage_or_backup_tampering_ransomware",
];
const SENSOR_SCENARIOS: [&str; 3] =
    ["unauthorized_root_shell_or_priv_esc", "cross_source_intrusion_chain", "defense_tool_tampering_or_sensor_blinded"];

#[test]
fn nothing_is_restored_before_the_backup_is_verified() {
    let i = Incident::plain();
    for code in BACKUP_SCENARIOS {
        for kind in [ReceiptKind::BaselineRestored, ReceiptKind::RolledBackToPreIncident] {
            for (verified, restored, ok) in [(40, 41, true), (40, 40, true), (40, 39, false), (9000, 10, false)] {
                let mut s = i.settled(code);
                s.checks.insert(CHECK_BACKUP.into(), recorded(i.check_receipt(CHECK_BACKUP, i.fixed() + verified)));
                s.record.baseline = Some(i.evidence(kind, i.fixed() + restored));
                let c = i.scenario(&s);
                assert_eq!(c.is_fully_recovered(), ok, "{code} {verified} {restored}");
                let why = (!ok).then_some(Problem::ReceiptTooEarly);
                assert_eq!(problem(&c, Item::BaselineRestore), why, "{code}");
                // The verification itself is sound: it is the restore that came too early.
                assert_eq!(check_problem(&c, CHECK_BACKUP), None);
            }
        }
        // With no sound verification there is nothing to restore from at all.
        let mut s = i.settled(code);
        s.checks.remove(CHECK_BACKUP);
        assert_eq!(i.scenario(&s).status(), RecoveryStatus::Incomplete);
    }
    // Where no backup is in doubt, the restore only follows the fix.
    let mut s = i.settled("trust_or_account_tampering");
    s.record.baseline = Some(i.evidence(ReceiptKind::BaselineRestored, i.fixed()));
    assert!(i.scenario(&s).is_fully_recovered());
    // A second scenario that doubts the backup brings the order with it.
    s.add_scenario("storage_or_backup_tampering_ransomware").unwrap();
    for check in s.required_checks() {
        s.checks.insert(check.into(), i.checked(check));
    }
    let c = i.scenario(&s);
    assert_eq!(problem(&c, Item::BaselineRestore), Some(Problem::ReceiptTooEarly));
    assert_eq!(c.status(), RecoveryStatus::Incomplete);
}

#[test]
fn a_doubted_sensor_is_attested_after_the_rotation_and_before_the_audit() {
    let i = Incident::plain();
    let early = Some(Problem::ReceiptTooEarly);
    for code in SENSOR_SCENARIOS {
        let run = |rotated: i64, sensor: i64, audit: i64| {
            let mut s = i.settled(code);
            let rotation = RecoveryReceipt {
                subject: Some(CREDENTIAL.into()),
                ..i.receipt(ReceiptKind::CredentialRotated, i.fixed() + rotated)
            };
            s.record.credentials.insert(CREDENTIAL.into(), CredentialRotation::Verified(recorded(rotation)));
            s.checks.insert(CHECK_SENSOR.into(), recorded(i.check_receipt(CHECK_SENSOR, i.fixed() + sensor)));
            s.checks.insert(CHECK_PERSISTENCE.into(), recorded(i.check_receipt(CHECK_PERSISTENCE, i.fixed() + audit)));
            let c = i.scenario(&s);
            (c.is_fully_recovered(), check_problem(&c, CHECK_SENSOR), check_problem(&c, CHECK_PERSISTENCE))
        };
        for (rotated, sensor, audit) in [(10, 20, 30), (10, 10, 10), (10, 10, 11), (10, 11, 11), (-1, 0, 0)] {
            assert_eq!(run(rotated, sensor, audit), (true, None, None), "{code} {rotated} {sensor} {audit}");
        }
        assert_eq!(run(21, 20, 30), (false, early, None), "{code}");
        assert_eq!(run(10, 20, 19), (false, None, early), "{code}");
        assert_eq!(run(30, 20, 10), (false, early, early), "{code}");
        // An audit from before the rotation is too early even where the attestation is as well.
        assert_eq!(run(30, 10, 20), (false, early, early), "{code}");
    }
}

#[test]
fn the_last_rotation_is_the_one_a_doubted_sensor_waits_for() {
    let i = Incident::plain();
    let code = "defense_tool_tampering_or_sensor_blinded";
    let rotated = |reference: &str, at| {
        CredentialRotation::Verified(recorded(RecoveryReceipt {
            subject: Some(reference.into()),
            ..i.receipt(ReceiptKind::CredentialRotated, at)
        }))
    };
    let mut s = i.settled(code);
    assert!(i.scenario(&s).is_fully_recovered());
    s.record.credentials.insert("key-b".into(), rotated("key-b", i.fixed() + 25));
    let c = i.scenario(&s);
    assert!(!c.is_fully_recovered());
    assert_eq!(check_problem(&c, CHECK_SENSOR), Some(Problem::ReceiptTooEarly));
    // Attesting it again, and auditing again after that, settles it.
    for check in [CHECK_SENSOR, CHECK_PERSISTENCE] {
        s.checks.insert(check.into(), recorded(i.check_receipt(check, i.fixed() + 25)));
    }
    assert!(i.scenario(&s).is_fully_recovered());

    // The sensor's acknowledgement waits for the rotation too.
    for (ack, ok) in [(-60, true), (-61, false)] {
        s.record.sensor_ack = Some(i.evidence(ReceiptKind::SensorAcknowledged, i.now + ack));
        s.record.credentials.insert("key-b".into(), rotated("key-b", i.now - 60));
        for check in [CHECK_SENSOR, CHECK_PERSISTENCE] {
            s.checks.insert(check.into(), recorded(i.check_receipt(check, i.now - 60)));
        }
        let c = i.scenario(&s);
        assert_eq!(c.is_fully_recovered(), ok);
        assert_eq!(problem(&c, Item::SensorAcknowledgement), (!ok).then_some(Problem::ReceiptTooEarly));
    }

    // Where the sensor is not in doubt, none of this is asked.
    let mut s = i.settled("trust_or_account_tampering");
    s.record.credentials.insert(CREDENTIAL.into(), rotated(CREDENTIAL, i.now - 10));
    assert!(i.scenario(&s).is_fully_recovered());
}

// ---- Several scenarios, and the filed checklist ----

#[test]
fn adding_a_scenario_shows_its_classes_at_once() {
    for first in codes() {
        for second in codes() {
            let mut s = ScenarioRecord::new(first, 1, &[]).unwrap();
            let classes = |code| scenario_recovery_template(code).unwrap().incident_classes.iter().copied();
            assert_eq!(s.record.classes, classes(first).collect());
            s.add_scenario(second).unwrap();
            assert_eq!(s.record.classes, classes(first).chain(classes(second)).collect(), "{first} {second}");
            // Whichever came first, a rotation that is owed has a credential to its name.
            let owed = demands_rotation(first) || demands_rotation(second);
            assert_eq!(s.record.credentials.contains_key(UNNAMED_CREDENTIAL), owed, "{first} {second}");
        }
    }
}

#[test]
fn a_credential_put_in_by_hand_is_owed_like_any_other() {
    let i = Incident::plain();
    for named in [&[][..], &["key-a"]] {
        let mut s = ScenarioRecord::new("external_brute_force_no_success", i.contained(), named).unwrap();
        s.record.credentials.insert("key-x".into(), i.rotated("key-x"));
        s.add_scenario("brute_force_then_login_success").unwrap();
        // It keeps what was recorded for it, and needs no placeholder beside it.
        assert!(matches!(s.record.credentials["key-x"], CredentialRotation::Verified(_)));
        assert!(!s.record.credentials.contains_key(UNNAMED_CREDENTIAL));
        // Swapping it for another afterwards does not settle it.
        let complete = i.complete(IncidentClass::HostQuarantine);
        s.record = RecoveryRecord { classes: s.record.classes, ..complete };
        for reference in named {
            s.record.credentials.insert((*reference).into(), i.rotated(reference));
        }
        for check in s.required_checks() {
            s.checks.insert(check.into(), i.checked(check));
        }
        let c = i.scenario(&s);
        assert_eq!(c.status(), RELEASED_ONLY);
        let x = c.credentials().iter().find(|c| c.reference == "key-x").unwrap();
        assert_eq!(x.problem, Some(Problem::RotationUnknown));
        s.record.credentials.insert("key-x".into(), i.rotated("key-x"));
        assert!(i.scenario(&s).is_fully_recovered());
    }
}

#[test]
fn a_case_that_turns_out_worse_owes_both_scenarios() {
    let i = Incident::plain();
    let mut s = i.settled("external_brute_force_no_success");
    s.record.credentials.insert(CREDENTIAL.into(), i.excused(NotRequiredReason::NoCredentialExposure));
    assert!(i.scenario(&s).is_fully_recovered());
    s.add_scenario("brute_force_then_login_success").unwrap();
    assert_eq!(s.required_checks().len(), 4);
    let c = i.scenario(&s);
    assert_eq!(c.status(), RELEASED_ONLY);
    assert_eq!(problem(&c, Item::CredentialRotation), Some(Problem::RotationMandatory));
    // Saying it again changes nothing.
    let before = s.clone();
    s.add_scenario("external_brute_force_no_success").unwrap();
    assert_eq!(s, before);
    // All sixteen at once can still be recovered from, and only by doing all of it.
    for code in codes() {
        s.add_scenario(code).unwrap();
    }
    s.record.credentials.insert(CREDENTIAL.into(), i.rotated(CREDENTIAL));
    assert!(!i.scenario(&s).is_fully_recovered());
    for check in s.required_checks() {
        s.checks.insert(check.into(), i.checked(check));
    }
    assert!(i.scenario(&s).is_fully_recovered());
}

#[test]
fn a_scenario_checklist_files_and_reads_back_as_any_other() {
    use std::os::unix::fs::PermissionsExt;
    let folder = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = folder.path().canonicalize().unwrap().join("snapshot.json");
    let i = Incident::plain();
    for code in codes() {
        for checklist in [i.just_released(code, &[]).1, i.scenario(&i.settled(code))] {
            write_recovery_snapshot_atomic(&path, &checklist).unwrap();
            let read = read_recovery_snapshot_bounded(&path).unwrap();
            assert_eq!(read.recorded_status(), checklist.status(), "{code}");
            assert_eq!(read.items(), checklist.items());
        }
    }
}

#[test]
fn bad_input_is_refused() {
    let i = Incident::plain();
    let code = "kev_exploited_service_exposure";
    let many: Vec<String> = (0..=MAX_CREDENTIALS).map(|n| format!("key-{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for (since, credentials, why) in [
        (0, &[][..], "recovery_time_invalid"),
        (1, &["not a token"], "recovery_credential_reference"),
        (1, &many, "recovery_credential_budget"),
    ] {
        assert_eq!(ScenarioRecord::new(code, since, credentials).unwrap_err().code(), why);
    }
    let mut s = i.settled(code);
    s.record.classes.clear();
    // The template's classes stand even if the record's were emptied.
    assert!(i.scenario(&s).is_fully_recovered());
}
