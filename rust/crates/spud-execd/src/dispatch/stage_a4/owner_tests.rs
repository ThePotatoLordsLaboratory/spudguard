//! Synthetic identities and decisions. The caps and nonce journals use the
//! production private-file implementation in an isolated temporary directory.
use super::{
    super::tests::{T, fixture, with_context},
    *,
};
use spud_response::auto::{
    Fact,
    address::SiteAddresses,
    decide::{CapCounts, CaseFacts, Decision, Evidence, Input, OwnerAnswer, Proposal, decide},
    policy::{ClassBoard, Policy},
};
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn charged_signatures_and_consumed_nonces_survive_reopen_for_both_profiles() {
    for mode in [LeaseMode::Lease, LeaseMode::Hold] {
        let (obs, _, m) = fixture(mode);
        let temp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let caps = temp.path().join("caps");
        let dir = temp.path().join("nonces");
        for path in [&caps, &dir] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let digest = m.digest().unwrap();
        assert!(prior_evidence(&dir, &m, &digest).is_err());
        for attempt in 0..2 {
            let lock = WriterLock::acquire(&temp.path().join("writer.lock")).unwrap();
            let mut log = CapsJournal::open(&caps, &lock).unwrap();
            assert_eq!(log.state().recent_signed(T), attempt);
            let mut nonces = NonceJournal::open(&dir).unwrap();
            with_context(&m, Some(&obs.current), &mut nonces, 5, |raw, a, ctx| {
                assert_eq!(
                    crate::durable::admit(raw, a, ctx, &mut log, &lock).err().unwrap().code(),
                    "bridge_profile_unsupported"
                );
                let result = crate::durable::admit_offline(raw, a, ctx, &mut log, &lock);
                if attempt == 0 {
                    assert_eq!(result.unwrap().digest(), &digest);
                } else {
                    assert_eq!(result.err().unwrap().code(), "manifest_replayed");
                }
            });
            assert_eq!(log.state().recent_signed(T), attempt + 1);
            assert_eq!(prior_evidence(&dir, &m, &digest).is_ok(), m.kind == ManifestKind::Preserve);
            assert!(prior_evidence(&dir, &m, &sha256_hex(b"different")).is_err());
        }
        let nonce = dir.join(format!("{}.nonce", m.manifest_id));
        assert_eq!(fs::read(&nonce).unwrap(), digest.as_str().as_bytes());
        fs::write(nonce, sha256_hex(b"different").as_str()).unwrap();
        assert!(prior_evidence(&dir, &m, &digest).is_err());
    }
}

struct Local(Observation, Vec<u8>);
impl LocalState for Local {
    fn observe(&self, instance: LeaseId, class: ActionClass) -> Result<Observation, Rejected> {
        assert_eq!(instance, self.0.current.lease_id);
        assert_eq!(class, ActionClass::CollectEvidence);
        Ok(self.0.clone())
    }
    fn drill_receipt(&self) -> Result<Vec<u8>, Rejected> {
        Ok(self.1.clone())
    }
}

#[test]
fn independent_drill_pin_and_explicit_budget_provider_are_required() {
    let (obs, request, m) = fixture(LeaseMode::Lease);
    let mut local = Local(obs.clone(), b"reviewed drills".to_vec());
    let class = ActionClass::CollectEvidence;
    assert_eq!(observe(&local, &m, class).unwrap(), obs);
    assert_eq!(
        local.reserve_evidence(&request, &m.digest().unwrap(), T).unwrap_err().code(),
        "evidence_reservation_required"
    );
    assert_eq!(local.evidence_anchor(&m.digest().unwrap(), None).unwrap_err().code(), "evidence_anchor_required");
    local.1.push(b'x');
    assert_eq!(observe(&local, &m, class).unwrap_err().code(), "offline_drill_mismatch");
    for invalid in [Vec::new(), vec![0; 65537]] {
        local.0.stage_a3_receipt_digest = sha256_hex(&invalid);
        local.1 = invalid;
        assert_eq!(observe(&local, &m, class).unwrap_err().code(), "offline_drill_mismatch");
    }
}

#[test]
fn current_live_decision_must_match_this_exact_evidence_reservation() {
    let (_, r, m) = fixture(LeaseMode::Lease);
    let lease_id = r.containment_id.to_string();
    let case = CaseFacts {
        case_id: r.case_id.to_string(),
        severity: Some(Severity::Critical),
        machine: r.target_id.clone(),
        protected: Fact::No,
        eligible: Fact::Yes,
        threat_ongoing: Fact::Yes,
        reopened_before: Fact::No,
        contained: Fact::Yes,
        active_lease: Some(lease_id.clone()),
        evidence_digest: m.evidence_digest.clone(),
    };
    let decision = decide(&Input {
        now: T,
        case: &case,
        proposal: &Proposal::CollectEvidence { target: r.target_id.clone(), probe: r.probe_id.clone(), lease_id },
        verdicts: &[],
        evidence: &Evidence::default(),
        addresses: &SiteAddresses::empty_supplied(),
        board: &ClassBoard::start(),
        policy: &Policy::compiled(),
        counts: &CapCounts { active_on_target: Some(0), today_on_target: Some(0), today_lab: Some(0), leases: None },
        asked_at: None,
        owner: OwnerAnswer::None,
    });
    let Decision::ActNow(plan) = decision else { panic!("expected evidence decision, got {decision:?}") };
    check_reservation(&plan, &r, &m, T).unwrap();
    for other in [
        Request { target_id: "elsewhere".into(), ..r.clone() },
        Request { probe_id: "units".into(), ..r.clone() },
        Request { containment_id: LeaseId::new_v4(), ..r.clone() },
        Request { case_id: CaseId::new_v4(), ..r.clone() },
    ] {
        assert_eq!(check_reservation(&plan, &other, &m, T).unwrap_err().code(), "evidence_reservation_mismatch");
    }
    assert!(check_reservation(&plan, &r, &m, T + 1).is_err());
    let other = ActionManifest { evidence_digest: sha256_hex(b"other evidence"), ..m };
    assert!(check_reservation(&plan, &r, &other, T).is_err());
}

// Production PreflightRequest values are assembled by the trusted local adapter.
// These disposable observations make the existing manager run its full gate.
fn evidence_review(m: &ActionManifest, target: &RegistryTarget) -> EvidenceReview {
    use spud_response::{
        preflight::{
            CoResidency, DependencyInventory, EvidenceRef, InventoryState, ManagementDeps, Observation as Reading,
            PathDependency, PreflightRequest, PreflightTarget, ProtectedServiceDeps, RecoveryDeps, RequestedAction,
            Safeguard, TelemetryDeps,
        },
        readiness::{ProposalRef, ReadinessPolicy},
        scenario_playbooks::{ActionProposalCheck, ResponseLine, ScenarioId},
    };
    let evidence = |id: &str| EvidenceRef {
        id: id.into(),
        digest: sha256_hex(id.as_bytes()).to_string(),
        observed_at_secs: T - 5,
        source: "fixture".into(),
    };
    let reading = |id: &str| Reading::verified(evidence(id));
    let path = |id: &str| PathDependency {
        health: reading(id),
        shares_fate_with_target: Fact::No,
        independence: reading(&format!("{id}-independence")),
    };
    let safeguard = |id: &str| Safeguard { present: Fact::Yes, observation: reading(id) };
    let class = ActionClass::CollectEvidence;
    EvidenceReview {
        policy: ReadinessPolicy::compiled(),
        proposal: ProposalRef {
            case_id: m.case_id.clone(),
            digest: m.plan_digest.clone(),
            created_at_secs: T - 15,
            not_after_secs: Some(T + 10),
        },
        dependencies: PreflightRequest {
            action: RequestedAction::Class(class),
            target: PreflightTarget { name: target.name.clone(), ipv4: target.ipv4.clone() },
            management: ManagementDeps { console: path("console"), break_glass: path("emergency") },
            telemetry: TelemetryDeps {
                manager: reading("manager"),
                sensor: reading("sensor"),
                witness: reading("witness"),
                time_sync: reading("time"),
                clock_offset_secs: Some(0),
            },
            recovery: RecoveryDeps {
                rollback: safeguard("rollback"),
                lease_expiry: safeguard("expiry"),
                qualification: reading("qualification"),
                evidence_custody: reading("custody"),
            },
            protected: ProtectedServiceDeps {
                target_protected: Fact::No,
                inventory: DependencyInventory {
                    state: InventoryState::Complete,
                    evidence: Some(evidence("inventory")),
                    dependents: Vec::new(),
                },
                co_residency: CoResidency {
                    coupled_to_protected_coresident: Fact::No,
                    coupled_to_host_service: Fact::No,
                    observation: reading("co-location"),
                },
            },
        },
        scenario: ActionProposalCheck {
            scenario: ScenarioId::BruteForceThenLoginSuccess,
            line: ResponseLine::Line3ActionReviewer,
            action: class,
            severity: Some(Severity::High),
            lease_secs: None,
            target_protected: Fact::No,
            target_eligible: Fact::Yes,
            readiness_gate_passed: Fact::Yes,
            evidence_digest_matches: Fact::Yes,
            corroboration_met: Fact::Yes,
            lookalikes_ruled_out: Fact::Yes,
            single_unauthenticated_flow_only: Fact::No,
            two_models_agree: Fact::NotSupplied,
            under_active_lease: Fact::Yes,
            undo_tested: Fact::NotSupplied,
            yolo_armed_by_owner: Fact::No,
            owner: OwnerAnswer::None,
            owner_window_elapsed: Fact::No,
        },
    }
}

#[test]
fn evidence_requires_current_dependencies_and_a_scenario_that_can_act() {
    use spud_response::{
        preflight::{RequestedAction, Status},
        scenario_playbooks::ResponseLine,
    };
    let (obs, _, m) = fixture(LeaseMode::Lease);
    let local = Local(obs, b"reviewed drills".to_vec());
    assert!(EvidenceReview::obtain(&local, &m).is_err());
    let (_, _, undo) = fixture(LeaseMode::Hold);
    assert!(EvidenceReview::obtain(&local, &undo).unwrap().is_none());
    let target = super::super::super::test::target();
    let review = evidence_review(&m, &target);
    let point = super::super::tests::point;
    assert_eq!(review.check(&m, &target, &point(0)).unwrap(), T + 10);
    assert!(review.check(&m, &target, &point(10)).is_err());
    let changes: &[fn(&mut EvidenceReview)] = &[
        |r| r.proposal.case_id = CaseId::new_v4(),
        |r| r.proposal.digest = sha256_hex(b"other"),
        |r| r.proposal.not_after_secs = None,
        |r| r.dependencies.action = RequestedAction::Class(ActionClass::ExactUndoFix),
        |r| r.dependencies.target.name.push('x'),
        |r| r.dependencies.target.ipv4.clear(),
        |r| r.dependencies.recovery.qualification.status = Status::Stale,
        |r| r.dependencies.recovery.evidence_custody.status = Status::Missing,
        |r| r.dependencies.protected.target_protected = Fact::Yes,
        |r| r.scenario.action = ActionClass::RestrictGuest,
        |r| r.scenario.under_active_lease = Fact::NotSupplied,
        |r| r.scenario.owner = OwnerAnswer::Deny,
        |r| r.scenario.line = ResponseLine::Line2Investigator,
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut bad = review.clone();
        change(&mut bad);
        assert!(bad.check(&m, &target, &point(0)).is_err(), "case {index}");
    }
}
