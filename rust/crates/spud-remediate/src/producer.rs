//! Offline case-to-proposal pipeline. Inputs are observations supplied by the caller,
//! not authenticated by this library. No model text, host effects or authority.
use crate::{
    RemediateError,
    catalogue::{ApplyMode, DataLoss, Reversibility, Scope},
    facts::{Assurance, Fact, FactAlias, FactSet, FactType},
    playbook::{self, RuleFamily, RuleRole},
    policy::{self, PolicyConfig, PolicyInput, PolicyOutcome, Stage, TargetPolicy},
    proposal::*,
    rehearsal::{RehearsalTier, VCheck},
};
use serde::Deserialize;
use spud_proto::{
    Rejected, Sha256Hex, Value,
    types::{CaseId, EventId, LeaseMode, ManifestId, ProposalId, QuarantineLevel},
};

/// Retained evidence uses fixed typed fields; raw log text is deliberately absent.
/// Assurance/source/implication must be independently admitted by the caller.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedEvidence {
    pub source: String,
    pub assurance: Assurance,
    pub collected_at: i64,
    pub implicated: bool,
    #[serde(rename = "type")]
    pub fact_type: FactType,
    pub data: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedCase {
    pub schema: String,
    pub case_id: CaseId,
    pub rule_id: String,
    pub evidence: Vec<RetainedEvidence>,
}
impl RetainedCase {
    /// Bounded, strict JSON. This is content validation, not source admission.
    pub fn parse(bytes: &[u8]) -> Result<Self, RemediateError> {
        let c: Self = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::EVENT)?;
        c.validate()?;
        Ok(c)
    }
    /// Narrow adapter for the retained systemd drill report. Extracts only fixed
    /// case/rule/FIM identity fields; summaries and other log text are ignored.
    /// Supplemental facts must come from an independent collector, not this report.
    /// This preserves permission-only source mode bits without claiming file type.
    pub fn from_fim_retained(bytes: &[u8], observations: Vec<RetainedEvidence>) -> Result<Self, RemediateError> {
        let raw =
            spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::EVENT).map_err(spud_proto::Error::from)?;
        let missing = || Rejected::new("retained_fim_shape");
        let object = raw.as_object().ok_or_else(missing)?;
        let case = object.get("case").and_then(Value::as_object).ok_or_else(missing)?;
        let alert = object.get("alert").and_then(Value::as_object).ok_or_else(missing)?;
        let attack = object.get("attack").and_then(Value::as_object).ok_or_else(missing)?;
        let id = case.get("id").and_then(Value::as_str).ok_or_else(missing)?;
        let rule = alert.get("rule_id").and_then(Value::as_str).ok_or_else(missing)?;
        let path = alert.get("syscheck_path").and_then(Value::as_str).ok_or_else(missing)?;
        crate::text::canonical_abs_path(path)?;
        if rule != "100766" || attack.get("path").and_then(Value::as_str) != Some(path) {
            return Err(Rejected::new("retained_fim_mismatch").into());
        }
        // Admit no supplemented implicated file with a different nominal identity.
        // This comparison establishes content agreement only, never authenticity.
        let mut matched = false;
        for e in &observations {
            if e.implicated && e.fact_type == FactType::FileObject {
                let data = e.data.as_object().ok_or_else(missing)?;
                for field in ["path", "sha256", "device", "inode"] {
                    if data.get(field).is_none() || data.get(field) != attack.get(field) {
                        return Err(Rejected::new("retained_fim_mismatch").into());
                    }
                }
                matched = true;
            }
        }
        if !matched {
            return Err(Rejected::new("retained_fim_observation_required").into());
        }
        let c = Self {
            schema: "spudguard.retained-remediation-case.v1".into(),
            case_id: CaseId::parse(id)?,
            rule_id: rule.into(),
            evidence: observations,
        };
        c.validate()?;
        Ok(c)
    }
    fn validate(&self) -> Result<(), Rejected> {
        if self.schema != "spudguard.retained-remediation-case.v1" || self.case_id.as_event().is_none() {
            return Err(Rejected::new("retained_case_shape"));
        }
        if self.evidence.is_empty() || self.evidence.len() > crate::facts::MAX_FACTS {
            return Err(Rejected::new("retained_evidence_budget"));
        }
        crate::text::rule_id(&self.rule_id).map(|_| ())
    }
}
/// Explicit independent inputs. None of these are inferred from alert or AI text.
/// Missing preservation stays missing and policy refuses host changes.
pub struct ProducerContext<'a> {
    pub proposal_id: ProposalId,
    pub target: ProposalTarget,
    pub hold: Option<(ManifestId, LeaseMode, QuarantineLevel)>,
    pub evidence_pack: Option<EvidencePackRef>,
    pub now: i64,
    pub contained_at: i64,
    pub target_policy: &'a dyn TargetPolicy,
    pub target_state_digest: Sha256Hex,
    pub capacity_ok: bool,
    pub rollback_ready: bool,
    pub other_open: bool,
    pub attempts: u32,
    pub rebuilds: u32,
    pub frozen: bool,
}
/// Plan result only: even a valid verdict cannot authorize apply.
pub struct ProducedProposal {
    pub proposal: RemediationProposal,
    pub verdict: PolicyOutcome,
}
/// Fixed mapping: unknown rules never acquire a host recipe or subject role.
fn recipe(rule: &str) -> (RuleFamily, RuleRole, &'static str) {
    match rule {
        "100766" => (RuleFamily::Persistence, RuleRole::Subject, "pb.persistence.v1"),
        "100740" | "100741" | "100742" | "100743" | "100744" => (RuleFamily::Exec, RuleRole::Subject, "pb.exec.v1"),
        "100760" | "100761" | "100762" | "100763" | "100764" | "100765" => {
            (RuleFamily::Network, RuleRole::Observer, "pb.network.v1")
        }
        _ => (RuleFamily::Unknown, RuleRole::Unknown, "pb.review.v1"),
    }
}
/// Produce deterministic candidates, evaluate Stage::Plan, stamp and seal.
/// The caller must supply an integrity-checked retained case and admitted context.
/// This function does not substitute for those still-missing production adapters.
pub fn produce(
    case: &RetainedCase,
    ctx: &ProducerContext<'_>,
    cfg: &PolicyConfig,
) -> Result<ProducedProposal, RemediateError> {
    case.validate()?;
    let event = case.case_id.as_event().ok_or(Rejected::new("unsupported_selected_case"))?;
    let facts = FactSet::new(
        case.evidence
            .iter()
            .enumerate()
            .map(|(i, e)| {
                Fact::from_untrusted(
                    FactAlias::new((i + 1) as u16)?,
                    &e.source,
                    e.assurance,
                    e.collected_at,
                    e.implicated,
                    e.fact_type,
                    e.data.clone(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let (family, role, id) = recipe(&case.rule_id);
    let credential = facts.iter().any(|f| f.implicated && matches!(f.body, crate::facts::FactBody::AuthorizedKey(_)));
    let actions = if !credential && role == RuleRole::Subject {
        playbook::candidates(family, role, &facts, event.clone())?
    } else {
        Vec::new()
    };
    let mut human_tasks = Vec::new();
    let evidence = || {
        std::iter::once(EvidenceRef::Event(event.clone()))
            .chain(facts.iter().filter(|f| f.implicated).take(15).map(|f| EvidenceRef::Fact(f.alias)))
            .collect()
    };
    // No block action: external-address/critical-dependency qualification is absent.
    // Fixed reference is a suggestion, never a command or a resolved target.
    let task = if credential {
        Some((HumanTaskKind::RotateCredential, "incident-credential-review"))
    } else if family == RuleFamily::Network {
        Some((HumanTaskKind::ReviewConfig, "indicator-block-suggestion"))
    } else if family == RuleFamily::Exec {
        Some((HumanTaskKind::Rebuild, "fix-entry-path-and-rebuild"))
    } else if actions.is_empty() {
        Some((HumanTaskKind::ReviewConfig, "insufficient-qualified-facts"))
    } else {
        None
    };
    if let Some((kind, reference)) = task {
        human_tasks.push(HumanTask { kind, reference: reference.into(), blocks_release: true, evidence: evidence() });
    }
    let host_change = actions.iter().any(|a| matches!(a.verb.spec().scope, Scope::InPlace | Scope::Rebuild));
    let playbook_digest = spud_proto::digest::digest_value(&Value::from(id));
    let config_value = Value::Array(vec![
        Value::from(cfg.max_actions),
        Value::from(cfg.max_fact_age_s),
        Value::from(cfg.max_attempts),
        Value::from(cfg.max_rebuilds),
    ]);
    let mut p = RemediationProposal {
        schema: spud_proto::types::remediation::PROPOSAL_SCHEMA_V2.into(),
        proposal_id: ctx.proposal_id,
        case_ids: vec![case.case_id.clone()],
        hold_id: ctx.hold.map(|(id, _, _)| id),
        created_at: ctx.now,
        target: ctx.target.clone(),
        evidence_pack: ctx.evidence_pack.clone(),
        facts: facts.as_slice().to_vec(),
        playbook: PlaybookRef {
            id: id.into(),
            trigger_rules: vec![case.rule_id.clone()],
            rule_role: role,
            digest: playbook_digest,
        },
        threat_class: crate::threat::classify(family, &facts),
        verdict_advisory: None,
        apply_mode: ApplyMode::OfflineHelper,
        computed: Computed {
            blast_radius: BlastRadius {
                vmids: if host_change { ctx.target.vmid.into_iter().collect() } else { vec![] },
                services_affected: vec![],
                data_loss: actions.iter().map(|a| a.verb.spec().data_loss).max().unwrap_or(DataLoss::None),
            },
            downtime: if host_change { Downtime::UntilVerified } else { Downtime::None },
            reversibility: actions.iter().map(|a| a.verb.spec().reversibility).max().unwrap_or(Reversibility::Full),
            on_apply_failure: ON_APPLY_FAILURE.into(),
        },
        actions,
        human_tasks,
        not_recommended: vec![],
        rehearsal: host_change.then(|| RehearsalRef { tier: RehearsalTier::Rh0, proves: REHEARSAL_PROVES.into() }),
        verification_plan: vec![VCheck::V1, VCheck::V2, VCheck::V6, VCheck::V7, VCheck::V8],
        release_plan: host_change.then(|| ReleasePlan {
            post_verify_tier: "Q1-hold".into(),
            observe_hours: if family == RuleFamily::Exec { 72 } else { 24 },
            stages: vec!["Q1-hold".into(), "Q0".into()],
            each_stage_signed: true,
        }),
        ai: AiSummary::unavailable(),
        policy: PolicyStamp {
            version: "rp-policy/2".into(),
            digest: spud_proto::digest::digest_value(&config_value),
            result: PolicyResultTag::Pending,
            reasons: vec![],
        },
        digest: Sha256Hex::zero(),
    }
    .seal()?;
    let verdict = evaluate_plan(&p, event, ctx, cfg);
    p.policy.result = if verdict.valid() { PolicyResultTag::Valid } else { PolicyResultTag::Refused };
    p.policy.reasons = verdict.reasons().iter().map(|(rule, code)| format!("{rule:?}:{code}")).collect();
    // A bounded reason list is enough; never weaken the actual PolicyOutcome.
    p.policy.reasons.truncate(64);
    p = p.seal()?;
    RemediationProposal::parse_for_case(&case.case_id, &p.canonical_bytes()?)?;
    Ok(ProducedProposal { proposal: p, verdict })
}
/// Public for explicit re-evaluation of edited proposals, including injection tests.
pub fn evaluate_plan(
    p: &RemediationProposal,
    event: &EventId,
    ctx: &ProducerContext<'_>,
    cfg: &PolicyConfig,
) -> PolicyOutcome {
    policy::evaluate(
        cfg,
        &PolicyInput {
            proposal: p,
            stage: Stage::Plan,
            now: ctx.now,
            contained_at: ctx.contained_at,
            hold: ctx.hold,
            target_policy: ctx.target_policy,
            primary_events: std::slice::from_ref(event),
            target_state_digest: &ctx.target_state_digest,
            rehearsal: None,
            capacity_ok: ctx.capacity_ok,
            rollback_ready: ctx.rollback_ready,
            other_open: ctx.other_open,
            attempts: ctx.attempts,
            rebuilds: ctx.rebuilds,
            authority_verified: false,
            approver_device_implicated: false,
            frozen: ctx.frozen,
        },
    )
}

/// Attach independently collected exact preconditions before sealing/signing.
/// This does not authenticate the collector or bypass any policy decision.
pub fn bind_file_actions(
    mut proposal: RemediationProposal,
    collected: &std::collections::BTreeMap<ActionId, spud_proto::types::remediation::FileBinding>,
) -> Result<RemediationProposal, Rejected> {
    if collected.len() > 5 || collected.keys().any(|id| !proposal.actions.iter().any(|a| &a.id == id)) {
        return Err(Rejected::new("file_binding_action_missing"));
    }
    let facts = proposal.fact_set()?;
    for action in &mut proposal.actions {
        action.file_binding = collected.get(&action.id).cloned();
        crate::file_binding::check(action, &facts)?;
    }
    proposal.policy.result = PolicyResultTag::Pending;
    proposal.policy.reasons.clear();
    proposal.seal()
}

/// Produce an exact key-removal candidate from an independently collected key fact
/// and whole-file precondition. No fingerprint, line or account is inferred.
/// The caller must evaluate policy and obtain a fresh signature after inserting it.
pub fn bound_key_candidate(
    id: ActionId,
    primary: EventId,
    facts: &FactSet,
    binding: spud_proto::types::remediation::FileBinding,
) -> Result<Action, Rejected> {
    let spud_proto::types::remediation::FileBinding::RemoveAuthorizedKey { path, line, .. } = &binding else {
        return Err(Rejected::new("file_binding_mismatch"));
    };
    let mut matching = facts.iter().filter(|f| {
        f.implicated
            && f.assurance.is_outside_guest()
            && matches!(&f.body, crate::facts::FactBody::AuthorizedKey(k) if k.path == *path && k.line_sha256 == *line)
    });
    let fact = matching.next().ok_or(Rejected::new("file_binding_fact_missing"))?;
    if matching.next().is_some() {
        return Err(Rejected::new("file_binding_fact_ambiguous"));
    }
    let verb = crate::Verb::RemoveAuthorizedKey;
    let mut action = Action {
        id,
        verb,
        required: true,
        params: Default::default(),
        bindings: Default::default(),
        evidence: vec![EvidenceRef::Event(primary), EvidenceRef::Fact(fact.alias)],
        file_binding: Some(binding),
        rehearsable: verb.spec().rehearsable,
        postcondition: verb.spec().postcondition.into(),
    };
    for name in ["path", "fingerprint"] {
        action.params.insert(name.into(), fact.field(name).ok_or(Rejected::new("fact_field_missing"))?);
        action.bindings.insert(name.into(), Binding::new(fact.alias, name)?);
    }
    crate::file_binding::check(&action, facts)?;
    Ok(action)
}

/// Build config/unit/account candidates from uniquely matching collected facts.
/// Missing or ambiguous sources refuse rather than guessing a parameter.
pub fn bound_candidate(
    id: ActionId,
    primary: EventId,
    facts: &FactSet,
    verb: crate::Verb,
    binding: spud_proto::types::remediation::FileBinding,
) -> Result<Action, Rejected> {
    use crate::{
        catalogue::{ParamKind, ParamValue},
        facts::FactBody,
    };
    use spud_proto::types::remediation::FileBinding;
    let (path, account, content) = match (&binding, verb) {
        (
            FileBinding::Config { path, content, .. },
            crate::Verb::DeployReviewedConfig | crate::Verb::RevertConfigFromBaseline,
        ) => (Some(path.as_str()), None, Some(content)),
        (FileBinding::DisableUnit { path, .. }, crate::Verb::DisableUnit) => (Some(path.as_str()), None, None),
        (FileBinding::LockLocalAccount { account, .. }, crate::Verb::LockLocalAccount) => {
            (None, Some(account.as_str()), None)
        }
        _ => return Err(Rejected::new("file_binding_mismatch")),
    };
    let mut action = Action {
        id,
        verb,
        required: true,
        params: Default::default(),
        bindings: Default::default(),
        evidence: vec![EvidenceRef::Event(primary)],
        file_binding: None,
        rehearsable: verb.spec().rehearsable,
        postcondition: verb.spec().postcondition.into(),
    };
    for param in verb.spec().params {
        match param.kind {
            ParamKind::Bound(sources) => {
                let mut matches = facts.iter().filter(|f| {
                    f.assurance.is_outside_guest()
                        && sources.iter().any(|(t, _)| *t == f.fact_type())
                        && match &f.body {
                            FactBody::FileObject(o) => f.implicated && Some(o.path.as_str()) == path,
                            FactBody::UnitObject(o) => f.implicated && Some(o.path.as_str()) == path,
                            FactBody::BaselineRef(b) => b.path.as_deref() == path && b.sha256.as_ref() == content,
                            FactBody::Account(a) => f.implicated && Some(a.name.as_str()) == account,
                            _ => false,
                        }
                });
                let f = matches.next().ok_or(Rejected::new("file_binding_fact_missing"))?;
                if matches.next().is_some() {
                    return Err(Rejected::new("file_binding_fact_ambiguous"));
                }
                let field = sources
                    .iter()
                    .find(|(t, _)| *t == f.fact_type())
                    .map(|(_, field)| *field)
                    .ok_or(Rejected::new("fact_field_missing"))?;
                action.params.insert(param.name.into(), f.field(field).ok_or(Rejected::new("fact_field_missing"))?);
                action.bindings.insert(param.name.into(), Binding::new(f.alias, field)?);
                let evidence = EvidenceRef::Fact(f.alias);
                if !action.evidence.contains(&evidence) {
                    action.evidence.push(evidence);
                }
            }
            ParamKind::Enum(_) if param.name == "mode" => {
                action.params.insert(
                    "mode".into(),
                    ParamValue::Str(
                        if path.is_some_and(|p| p.starts_with("/etc/")) { "quarantine_file" } else { "mask_vendor" }
                            .into(),
                    ),
                );
            }
            _ => return Err(Rejected::new("candidate_parameter_unqualified")),
        }
    }
    action.file_binding = Some(binding);
    crate::file_binding::check(&action, facts)?;
    crate::catalogue::TypedAction::from_params(verb, &action.params)?;
    Ok(action)
}

#[cfg(test)]
mod bound_tests {
    use super::*;
    use crate::{catalogue::Verb, facts::*};
    use spud_proto::types::remediation::{AccountEntry, FileBinding};
    fn fact(alias: u16, body: FactBody) -> Fact {
        Fact::new(FactAlias::new(alias).unwrap(), "fixture.b0", Assurance::OutOfGuest, 1000, true, body).unwrap()
    }
    #[test]
    fn bound_config_unit_and_account_candidates_require_unique_collected_sources() {
        let sha = spud_proto::digest::sha256_hex(b"fixture");
        let path = "/etc/fixture.conf";
        let file = |path: &str| {
            FactBody::FileObject(FileObject {
                path: path.into(),
                device: 1,
                inode: 2,
                mode: 0o100600,
                uid: 0,
                size: 7,
                sha256: sha.clone(),
                view: FileView::B0,
            })
        };
        let baseline = fact(
            2,
            FactBody::BaselineRef(BaselineRef {
                source: BaselineSource::OwnerSignedRepo,
                reference: "fixture-baseline".into(),
                path: Some(path.into()),
                sha256: Some(sha.clone()),
                clean_assurance: CleanAssurance::ProvablyClean,
            }),
        );
        let facts = FactSet::new(vec![fact(1, file(path)), baseline]).unwrap();
        let event = EventId::parse(&format!("evt-{}", "b".repeat(64))).unwrap();
        let config = FileBinding::Config {
            path: path.into(),
            before: sha.clone(),
            content: sha.clone(),
            length: 7,
            uid: 0,
            gid: 0,
            mode: 0o600,
        };
        for verb in [Verb::DeployReviewedConfig, Verb::RevertConfigFromBaseline] {
            let a = bound_candidate(ActionId::new(1).unwrap(), event.clone(), &facts, verb, config.clone()).unwrap();
            assert_eq!(a.file_binding, Some(config.clone()));
            assert!(
                bound_candidate(
                    ActionId::new(1).unwrap(),
                    event.clone(),
                    &FactSet::new(vec![]).unwrap(),
                    verb,
                    config.clone()
                )
                .is_err()
            );
        }
        let unit_path = "/usr/lib/systemd/system/fixture.service";
        let unit = fact(
            2,
            FactBody::UnitObject(UnitObject {
                name: "fixture.service".into(),
                path: unit_path.into(),
                sha256: sha.clone(),
                active_state: UnitActiveState::Inactive,
                enabled_state: UnitEnabledState::Enabled,
                wants: vec![],
                wanted_by: vec![],
                transient: false,
            }),
        );
        let facts = FactSet::new(vec![fact(1, file(unit_path)), unit]).unwrap();
        let b = FileBinding::DisableUnit { path: unit_path.into(), before: sha.clone(), links: vec![] };
        assert!(bound_candidate(ActionId::new(1).unwrap(), event.clone(), &facts, Verb::DisableUnit, b).is_ok());
        let facts = FactSet::new(vec![fact(
            1,
            FactBody::Account(Account {
                name: "fixture".into(),
                uid: 1001,
                shell_class: ShellClass::Login,
                admin: false,
                locked: false,
            }),
        )])
        .unwrap();
        let b = FileBinding::LockLocalAccount {
            account: "fixture".into(),
            entries: vec![
                AccountEntry { path: "/etc/passwd".into(), file_sha256: sha.clone(), entry_sha256: sha.clone() },
                AccountEntry { path: "/etc/shadow".into(), file_sha256: sha.clone(), entry_sha256: sha },
            ],
        };
        assert!(bound_candidate(ActionId::new(1).unwrap(), event, &facts, Verb::LockLocalAccount, b).is_ok());
    }
}
