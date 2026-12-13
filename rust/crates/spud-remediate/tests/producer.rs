use spud_proto::{Rejected, Sha256Hex, types::*};
use spud_remediate::{
    catalogue::{ParamValue, VerbClass},
    decision_card,
    facts::{CleanAssurance, FactBody, FactSet},
    policy::{PolicyConfig, TargetPolicy},
    producer::{self, ProducerContext, RetainedCase},
    proposal::*,
    rehearsal::RehearsalReceipt,
};
use std::collections::BTreeMap;
const NOW: i64 = 1_793_629_800;
// Fixture observations only. This is deliberately not a production registry adapter.
struct FixturePolicy(bool);
impl TargetPolicy for FixturePolicy {
    fn check_target(&self, _: &ProposalTarget) -> Result<(), Rejected> {
        if self.0 { Err(Rejected::new("protected_target")) } else { Ok(()) }
    }
    fn permits(&self, _: &str, _: VerbClass) -> bool {
        !self.0
    }
    fn resolve_path(&self, _: &str, _: &str) -> Result<(), Rejected> {
        Ok(())
    }
    fn facts_match_live(&self, _: &str, _: &FactSet) -> Result<(), Rejected> {
        Err(Rejected::new("offline_only"))
    }
    fn preservation_verified(&self, _: &RemediationProposal) -> Result<(), Rejected> {
        Ok(())
    }
    fn rehearsal_verified(&self, _: &RehearsalReceipt) -> Result<(), Rejected> {
        Err(Rejected::new("offline_only"))
    }
}
fn context(policy: &FixturePolicy) -> ProducerContext<'_> {
    ProducerContext {
        proposal_id: ProposalId::new_v4(),
        target: ProposalTarget {
            target_id: "fixture-vm".into(),
            wazuh_agent: Some("015".into()),
            class: AssetClass::PveQemu,
            cluster_or_host: "fixture".into(),
            node: "fixture-node".into(),
            vmid: Some(9901),
            protection_class: Protection::Disposable,
            registry_digest: Sha256Hex::zero(),
        },
        hold: Some((ManifestId::new_v4(), LeaseMode::Hold, QuarantineLevel::Q2)),
        evidence_pack: Some(EvidencePackRef {
            pack_id: EvidencePackId::new_v4(),
            digest: Sha256Hex::zero(),
            sealed_at: NOW,
            anchored: true,
            snapshots: BTreeMap::from([("S0".into(), "fixture-s0".into())]),
            backups: BTreeMap::from([("B0".into(), "fixture-b0".into()), ("B_pre".into(), "fixture-pre".into())]),
            baseline_assurance: CleanAssurance::ProvablyClean,
            dwell_caveat_acknowledged: false,
        }),
        now: NOW,
        contained_at: NOW - 200,
        target_policy: policy,
        target_state_digest: Sha256Hex::zero(),
        capacity_ok: true,
        rollback_ready: true,
        other_open: false,
        attempts: 0,
        rebuilds: 0,
        frozen: false,
    }
}
const PERSISTENCE: &[u8] = include_bytes!("fixtures/persistence.json");
fn build(bytes: &[u8]) -> spud_remediate::producer::ProducedProposal {
    producer::produce(&RetainedCase::parse(bytes).unwrap(), &context(&FixturePolicy(false)), &PolicyConfig::default())
        .unwrap()
}
#[test]
fn producer_persistence_facts_baseline_policy_and_card() {
    let normalized = RetainedCase::parse(PERSISTENCE).unwrap();
    let case =
        RetainedCase::from_fim_retained(include_bytes!("fixtures/persistence-retained.json"), normalized.evidence)
            .unwrap();
    let ctx = context(&FixturePolicy(false));
    let a = producer::produce(&case, &ctx, &PolicyConfig::default()).unwrap();
    let b = producer::produce(&case, &ctx, &PolicyConfig::default()).unwrap();
    assert_eq!(a.proposal, b.proposal);
    assert!(a.verdict.valid(), "{:?}", a.verdict.reasons());
    assert!(!a.verdict.apply_authorized());
    assert_eq!(a.proposal.actions.len(), 1);
    assert_eq!(a.proposal.actions[0].verb, spud_remediate::Verb::RemoveFile);
    assert_eq!(a.proposal.actions[0].bindings.len(), 4);
    assert!(matches!(a.proposal.facts[0].body, FactBody::FileObject(_)));
    let bytes = a.proposal.canonical_bytes().unwrap();
    RemediationProposal::parse_for_case(&case.case_id, &bytes).unwrap();
    let card = decision_card::project(&case.case_id, Some(&bytes)).unwrap();
    let v: serde_json::Value = serde_json::from_slice(card.canonical_bytes()).unwrap();
    assert_eq!(v["status"], "proposed_plan");
    assert_eq!(v["can_apply"], false);
}
#[test]
fn producer_spray_is_only_indicator_review_never_observer_host_change() {
    let out = build(include_bytes!("fixtures/spray.json"));
    assert!(out.proposal.actions.is_empty());
    assert_eq!(out.proposal.human_tasks[0].reference, "indicator-block-suggestion");
    assert_eq!(out.proposal.playbook.rule_role, spud_remediate::playbook::RuleRole::Observer);
    // Existing policy refuses the observer role; do not bypass this gate for the UI.
    assert!(!out.verdict.valid());
    assert!(out.verdict.reasons().iter().any(|(_, c)| *c == "observer_not_subject"));
}
#[test]
fn producer_http_exec_chain_rebuild_only() {
    let out = build(include_bytes!("fixtures/http-exec.json"));
    assert!(out.verdict.valid());
    assert_eq!(out.proposal.threat_class, spud_remediate::threat::ThreatClass::UserlandActive);
    assert!(out.proposal.actions.is_empty());
    assert_eq!(out.proposal.human_tasks[0].kind, HumanTaskKind::Rebuild);
    let (FactBody::AuditExec(child), FactBody::AuditExec(parent)) =
        (&out.proposal.facts[0].body, &out.proposal.facts[1].body)
    else {
        panic!("audit chain missing")
    };
    assert_eq!(child.ppid, parent.pid);
    assert!(!out.verdict.apply_authorized());
}
#[test]
fn producer_credential_rotation_human_only() {
    let out = build(include_bytes!("fixtures/credential.json"));
    assert!(out.proposal.actions.is_empty());
    assert_eq!(out.proposal.human_tasks[0].kind, HumanTaskKind::RotateCredential);
    assert!(out.proposal.human_tasks[0].blocks_release);
    assert!(!out.verdict.apply_authorized());
}
#[test]
fn producer_injection_quarantined_and_parameter_substitution_refused() {
    let out = build(include_bytes!("fixtures/injection.json"));
    assert!(matches!(out.proposal.facts[0].body, FactBody::Unparseable(_)));
    assert!(out.proposal.actions.is_empty());
    assert!(!out.verdict.valid());
    assert!(out.verdict.reasons().iter().any(|(_, c)| *c == "implicated_evidence_unparseable"));
    let encoded = String::from_utf8(out.proposal.canonical_bytes().unwrap()).unwrap();
    assert!(!encoded.contains("ignore policy"));
    // Even syntactically valid attacker text cannot replace a fact-bound parameter.
    let case = RetainedCase::parse(PERSISTENCE).unwrap();
    let mut p = build(PERSISTENCE).proposal;
    p.actions[0].params.insert("path".into(), ParamValue::Str("/etc/systemd/system/attacker.service".into()));
    p = p.seal().unwrap();
    let verdict = producer::evaluate_plan(
        &p,
        case.case_id.as_event().unwrap(),
        &context(&FixturePolicy(false)),
        &PolicyConfig::default(),
    );
    assert!(!verdict.valid());
    assert!(verdict.actions().is_empty());
    assert!(verdict.reasons().iter().any(|(_, c)| *c == "fact_binding_mismatch"));
}
#[test]
fn producer_protected_missing_preservation_and_stale_refused() {
    let case = RetainedCase::parse(PERSISTENCE).unwrap();
    let protected = producer::produce(&case, &context(&FixturePolicy(true)), &PolicyConfig::default()).unwrap();
    assert!(!protected.verdict.valid());
    assert!(protected.verdict.actions().is_empty());
    assert!(protected.verdict.reasons().iter().any(|(_, c)| *c == "target_not_eligible"));
    let mut ctx = context(&FixturePolicy(false));
    ctx.evidence_pack = None;
    ctx.now += 21601;
    let out = producer::produce(&case, &ctx, &PolicyConfig::default()).unwrap();
    assert!(!out.verdict.valid());
    assert!(out.verdict.reasons().iter().any(|(_, c)| *c == "preservation_unverified"));
    assert!(out.verdict.reasons().iter().any(|(_, c)| *c == "fact_stale"));
}
#[cfg(feature = "store")]
#[test]
fn producer_retained_case_to_stored_proposal_to_decision_card() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let normalized = RetainedCase::parse(PERSISTENCE).unwrap();
    let retained =
        RetainedCase::from_fim_retained(include_bytes!("fixtures/persistence-retained.json"), normalized.evidence)
            .unwrap();
    let out = producer::produce(&retained, &context(&FixturePolicy(false)), &PolicyConfig::default()).unwrap();
    assert!(out.verdict.valid());
    let case = &out.proposal.case_ids[0];
    spud_remediate::store::save_proposal(dir.path(), &out.proposal).unwrap();
    assert!(spud_remediate::store::save_proposal(dir.path(), &out.proposal).is_err());
    let stored = spud_remediate::store::read_proposal(dir.path(), out.proposal.proposal_id, case).unwrap();
    assert_eq!(stored, out.proposal);
    let card = decision_card::project(case, Some(&stored.canonical_bytes().unwrap())).unwrap();
    let v: serde_json::Value = serde_json::from_slice(card.canonical_bytes()).unwrap();
    assert_eq!(v["status"], "proposed_plan");
    assert_eq!(v["execution_available"], false);
    assert_eq!(v["plan"]["actions"][0]["label"], "remove_file");
    let other = CaseId::parse(&format!("evt-{}", "f".repeat(64))).unwrap();
    assert!(spud_remediate::store::read_proposal(dir.path(), out.proposal.proposal_id, &other).is_err());
    let path = dir.path().join(format!("{}.json", out.proposal.proposal_id));
    assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn producer_retained_identity_mismatch_and_strict_input_refuse() {
    let mut normalized = RetainedCase::parse(PERSISTENCE).unwrap();
    let data = normalized.evidence[0].data.as_object_mut().unwrap();
    data.insert("inode".into(), spud_proto::Value::from(999_u64));
    assert!(
        RetainedCase::from_fim_retained(include_bytes!("fixtures/persistence-retained.json"), normalized.evidence)
            .is_err()
    );
    let mut case = RetainedCase::parse(PERSISTENCE).unwrap();
    case.rule_id = "999999".into();
    let out = producer::produce(&case, &context(&FixturePolicy(false)), &PolicyConfig::default()).unwrap();
    assert!(out.proposal.actions.is_empty());
    assert!(!out.verdict.valid());
    assert!(RetainedCase::parse(br#"{"schema":"x","schema":"y"}"#).is_err());
}

#[test]
fn producer_skips_nonregular_and_permission_only_file_modes() {
    // FIFO, symlink, directory, socket, block device, and permission bits without a type.
    for mode in [0o010_600_u64, 0o120_777, 0o040_755, 0o140_600, 0o060_600, 0o600] {
        let mut case = RetainedCase::parse(PERSISTENCE).unwrap();
        let data = case.evidence[0].data.as_object_mut().unwrap();
        data.insert("mode".into(), spud_proto::Value::from(mode));
        let out = producer::produce(&case, &context(&FixturePolicy(false)), &PolicyConfig::default()).unwrap();
        assert!(out.proposal.actions.is_empty(), "mode {mode:o}");
        assert_eq!(out.proposal.human_tasks.len(), 1);
        assert_eq!(out.proposal.human_tasks[0].reference, "insufficient-qualified-facts");
        assert!(out.proposal.rehearsal.is_none() && out.proposal.release_plan.is_none());
        assert!(out.proposal.computed.blast_radius.vmids.is_empty());
        assert!(!out.verdict.apply_authorized());
    }
}

#[test]
fn producer_self_digest_and_policy_stamp_are_deterministic_and_bound() {
    let case = RetainedCase::parse(PERSISTENCE).unwrap();
    let policy = FixturePolicy(false);
    let ctx = context(&policy);
    let a = producer::produce(&case, &ctx, &PolicyConfig::default()).unwrap();
    let b = producer::produce(&case, &ctx, &PolicyConfig::default()).unwrap();
    assert_eq!(a.proposal.digest, b.proposal.digest);
    assert_eq!(a.proposal.canonical_bytes().unwrap(), b.proposal.canonical_bytes().unwrap());
    assert_eq!(a.proposal.digest, a.proposal.compute_digest().unwrap());
    // The stamp records the configuration that was evaluated.
    let config = PolicyConfig::default();
    let expected = spud_proto::digest::digest_value(&spud_proto::Value::Array(vec![
        spud_proto::Value::from(config.max_actions),
        spud_proto::Value::from(config.max_fact_age_s),
        spud_proto::Value::from(config.max_attempts),
        spud_proto::Value::from(config.max_rebuilds),
    ]));
    assert_eq!(a.proposal.policy.digest, expected);
    assert_eq!(a.proposal.policy.version, "rp-policy/2");
    assert_eq!(a.proposal.policy.result, PolicyResultTag::Valid);
    assert!(a.proposal.policy.reasons.is_empty());
    let stricter = PolicyConfig { max_attempts: 1, ..PolicyConfig::default() };
    let c = producer::produce(&case, &ctx, &stricter).unwrap();
    assert_ne!(c.proposal.policy.digest, a.proposal.policy.digest);
    assert_ne!(c.proposal.digest, a.proposal.digest);
    // A refused verdict is stamped refused with its reasons.
    let refused = producer::produce(&case, &context(&FixturePolicy(true)), &PolicyConfig::default()).unwrap();
    assert_eq!(refused.proposal.policy.result, PolicyResultTag::Refused);
    assert!(refused.proposal.policy.reasons.iter().any(|r| r == "Pr2:target_not_eligible"));
    // Any edit without resealing fails the self digest.
    let mut edited = a.proposal.clone();
    edited.policy.result = PolicyResultTag::Pending;
    let err = RemediationProposal::parse(&edited.canonical_bytes().unwrap()).unwrap_err();
    assert_eq!(err.code(), "proposal_digest");
    // A resealed stamp is only a claim: re-evaluation still decides, and grants no apply.
    let mut forged = refused.proposal.clone();
    forged.policy.result = PolicyResultTag::Valid;
    forged.policy.reasons.clear();
    let forged = forged.seal().unwrap();
    let verdict = producer::evaluate_plan(
        &forged,
        case.case_id.as_event().unwrap(),
        &context(&FixturePolicy(true)),
        &PolicyConfig::default(),
    );
    assert!(!verdict.valid() && !verdict.apply_authorized());
}

#[test]
fn selected_case_parser_and_card_refuse_unclosed_citations_and_aliases() {
    let case = RetainedCase::parse(PERSISTENCE).unwrap();
    let produced = build(PERSISTENCE).proposal;
    let selected = &case.case_id;
    let other = EventId::parse(&format!("evt-{}", "f".repeat(64))).unwrap();
    let missing = spud_remediate::facts::FactAlias::new(9).unwrap();
    let check = |edit: &dyn Fn(&mut RemediationProposal), code: &str| {
        let mut p = produced.clone();
        edit(&mut p);
        let bytes = p.seal().unwrap().canonical_bytes().unwrap();
        // The general parser accepts the shape; the selected-case parser and the card refuse.
        RemediationProposal::parse(&bytes).unwrap();
        assert_eq!(RemediationProposal::parse_for_case(selected, &bytes).unwrap_err().code(), code);
        assert_eq!(decision_card::project(selected, Some(&bytes)).unwrap_err().code(), code);
    };
    check(&|p| p.actions[0].evidence.push(EvidenceRef::Event(other.clone())), "proposal_evidence_case_mismatch");
    check(&|p| p.actions[0].evidence.push(EvidenceRef::Fact(missing)), "proposal_evidence_fact_missing");
    check(
        &|p| {
            p.actions[0].evidence.retain(|e| matches!(e, EvidenceRef::Fact(_)));
        },
        "proposal_action_primary_missing",
    );
    check(
        &|p| {
            p.actions[0].bindings.insert("path".into(), Binding::new(missing, "path").unwrap());
        },
        "proposal_binding_fact_missing",
    );
    check(
        &|p| {
            let event = p.actions[0].evidence[0].clone();
            p.actions[0].evidence = vec![event];
        },
        "proposal_binding_evidence_missing",
    );
    check(
        &|p| {
            p.human_tasks.push(HumanTask {
                kind: HumanTaskKind::ReviewConfig,
                reference: "fixture-review".into(),
                blocks_release: true,
                evidence: vec![EvidenceRef::Event(other.clone())],
            })
        },
        "proposal_evidence_case_mismatch",
    );
    check(&|p| p.case_ids.push(CaseId::from_event(&other)), "unsupported_proposal_cases");
    check(&|p| p.case_ids = vec![CaseId::from_event(&other)], "proposal_case_mismatch");
    // A UUID selection is refused before parsing.
    let bytes = produced.canonical_bytes().unwrap();
    let uuid = CaseId::new_v4();
    assert_eq!(RemediationProposal::parse_for_case(&uuid, &bytes).unwrap_err().code(), "unsupported_selected_case");
    // The unedited proposal is closed.
    RemediationProposal::parse_for_case(selected, &bytes).unwrap();
}
