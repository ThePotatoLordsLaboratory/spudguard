//! Owner-private, pure proposal projection. No admission, I/O, clock or effects.
//!
//! The caller must obtain its selection through an integrity-checked case read.
//! This function cannot authenticate that caller, resolve a target, corroborate
//! evidence, or establish current observations. A proposal digest establishes
//! self consistency only. This is not a sanitized sharing/export boundary.

use crate::catalogue::{Reversibility, Verb};
use crate::facts::FactBody;
use crate::proposal::{EvidenceRef, HumanTaskKind, PolicyResultTag, RemediationProposal};
use crate::rehearsal::{RehearsalTier, VCheck};
use spud_proto::types::CaseId;
use spud_proto::Value;
use std::collections::BTreeSet;

/// Maximum canonical encoded size, including all safety and provenance fields.
pub const MAX_CARD_BYTES: usize = 16 * 1024;
/// Maximum distinct evidence IDs emitted anywhere in a card.
pub const MAX_CARD_EVIDENCE_REFS: usize = 32;
/// Version of this private projection, not an execution or observation protocol.
pub const CARD_SCHEMA: &str = "spudguard.decision-card.v1";

/// An immutable, size-checked projection. There is no public unchecked constructor
/// or deserializer; callers cannot mutate fields through this API.
#[derive(Clone, Debug, PartialEq)]
pub struct DecisionCard {
    value: Value,
    canonical: Vec<u8>,
}

impl DecisionCard {
    /// Complete projection for a later explicit read-only renderer. Treat IDs as
    /// inert text; do not derive links, commands, target resolution or authority.
    pub fn as_value(&self) -> &Value {
        &self.value
    }

    /// Canonical encoding of the complete card, always at most MAX_CARD_BYTES.
    /// Owner-private data: this method does not authorize sharing or persistence.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    fn finish(value: Value) -> Result<Self, DecisionCardError> {
        let canonical = spud_proto::canonical::to_vec(&value);
        if canonical.len() > MAX_CARD_BYTES {
            return Err(DecisionCardError { code: "card_size_limit" });
        }
        Ok(Self { value, canonical })
    }
}

/// Only a fixed code is retained: no parser offsets, messages, nested error,
/// input fragments, target label, parameters or proposal body can escape here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct DecisionCardError {
    code: &'static str,
}

impl DecisionCardError {
    /// A fixed card refusal code or the existing strict parser's stable code.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

/// Project one event-backed selected case and its sole, exactly equal proposal
/// case. `None` means proposal unavailable, never healthy/clear. Any invalid
/// supplied proposal refuses the entire card before a plan can be returned.
///
/// UUID selections, multi-case proposals and case substitution refuse. The
/// comparison authenticates neither the selection nor the proposal. Policy
/// stamps remain proposal claims, including a visible declined state for Refused.
/// This function does not call policy evaluation, a state machine or an observer.
pub fn project(
    selected_case: &CaseId,
    proposal_bytes: Option<&[u8]>,
) -> Result<DecisionCard, DecisionCardError> {
    if selected_case.as_event().is_none() {
        return Err(DecisionCardError { code: "unsupported_selected_case" });
    }
    let proposal = match proposal_bytes {
        Some(bytes) => {
            // The selected-case parser also closes every Event/Fact citation
            // and binding alias, so the card never lists another case's event
            // or a fact the proposal does not carry. Closure is not authenticity.
            let p = RemediationProposal::parse_for_case(selected_case, bytes)
                .map_err(|e| DecisionCardError { code: e.code() })?;
            if p.case_ids.len() != 1 {
                return Err(DecisionCardError { code: "unsupported_proposal_cases" });
            }
            if p.case_ids.first() != Some(selected_case) {
                return Err(DecisionCardError { code: "proposal_case_mismatch" });
            }
            Some(p)
        }
        None => None,
    };

    let (status, identity, provenance, policy, plan, evidence) = match proposal.as_ref() {
        Some(p) => {
            let refs = EvidenceIndex::new(p);
            let status = if p.policy.result == PolicyResultTag::Refused {
                "proposal_declined"
            } else {
                "proposed_plan"
            };
            // target_id is only label-validated upstream. Never echo that
            // arbitrary string (it can contain a path, address or URL). This
            // fingerprint references ONLY that field, not a registry or host.
            let target_id_digest = target_id_digest(p);
            (
                status,
                object([
                    ("selected_case_id", Value::from(selected_case.to_string())),
                    ("selected_case_authenticity", Value::from("unverified")),
                    ("proposal_id", Value::from(p.proposal_id.to_string())),
                    ("proposal_digest", Value::from(p.digest.as_str())),
                    ("case_binding", Value::from("exact_single_case_comparison")),
                    ("target_reference", object([
                        ("kind", Value::from("proposal_target_id_digest")),
                        ("encoding", Value::from("sha256_of_canonical_target_id_string")),
                        ("digest", Value::from(target_id_digest.as_str())),
                        ("provenance", Value::from("proposal_claim")),
                    ])),
                    ("target_resolution", Value::from("unverified")),
                ]),
                "strictly_parsed_self_consistent_proposal",
                object([
                    ("result", Value::from(policy_label(p.policy.result))),
                    ("provenance", Value::from("proposal_claim")),
                    ("executor_admission", Value::from("unavailable")),
                    ("meaning", Value::from("No stamp authorizes execution; refused means declined.")),
                ]),
                plan_value(p, &refs),
                refs.value(),
            )
        }
        None => (
            "proposal_unavailable",
            object([
                ("selected_case_id", Value::from(selected_case.to_string())),
                ("selected_case_authenticity", Value::from("unverified")),
                ("proposal_id", Value::Null),
                ("proposal_digest", Value::Null),
                ("case_binding", Value::from("not_performed")),
                ("target_reference", Value::Null),
                ("target_resolution", Value::from("unverified")),
            ]),
            "proposal_unavailable",
            object([
                ("result", Value::from("unavailable")),
                ("provenance", Value::from("unavailable")),
                ("executor_admission", Value::from("unavailable")),
                ("meaning", Value::from("No supplied proposal; this does not mean healthy or clear.")),
            ]),
            Value::Null,
            EvidenceIndex { retained: Vec::new(), omitted_unique: 0 }.value(),
        ),
    };

    // Always include the complete safety/provenance envelope, even without a
    // proposal and when clipped. No size fallback may remove required fields.
    DecisionCard::finish(object([
        ("schema", Value::from(CARD_SCHEMA)),
        ("mode", Value::from("offline_snapshot")),
        ("privacy", Value::from("owner_private_not_share_export")),
        ("read_only", Value::from(true)),
        ("execution_available", Value::from(false)),
        ("can_apply", Value::from(false)),
        ("can_release", Value::from(false)),
        ("production_automatic_response", Value::from(false)),
        ("status", Value::from(status)),
        ("identity", identity),
        ("provenance", object([
            ("source", Value::from(provenance)),
            ("independently_verified", Value::from(false)),
            ("digest_meaning", Value::from("Self consistency only when supplied; no authenticity or authority.")),
            ("input_authenticity", Value::from("unverified")),
            ("source_freshness", Value::from("not_evaluated")),
        ])),
        ("policy", policy),
        ("plan", plan),
        ("evidence", evidence),
        ("credential_follow_up", credential_follow_up(proposal.as_ref())),
        ("observations", object([
            ("containment", Value::from("unavailable")),
            ("approval", Value::from("unavailable")),
            ("rehearsal_result", Value::from("unavailable")),
            ("verification_result", Value::from("unavailable")),
            ("rollback_readiness", Value::from("unavailable")),
            ("recovery_result", Value::from("unavailable")),
            ("credential_task_completion", Value::from("unavailable")),
            ("source_freshness", Value::from("not_evaluated")),
            ("current_target_identity", Value::from("unverified")),
        ])),
        ("limitations", Value::Array(vec![
            Value::from("Keep evidence protected. A proposed plan does not confirm containment or recovery."),
            Value::from("Rehearsal does not prove the host is clean."),
            Value::from("Credential rotation/revocation remains a separate owner task; host release does not establish credential safety."),
            Value::from("Each relaxation needs a fresh signature. A planned interval is not elapsed time or permission to release."),
            Value::from("Selection comparison, target reference and unresolved evidence IDs establish neither authenticity nor authority."),
            Value::from("Rollback is an obligation under hold and the same admission, not proof of preservation, readiness or success."),
        ])),
    ]))
}

fn plan_value(p: &RemediationProposal, refs: &EvidenceIndex) -> Value {
    let actions = p.actions.iter().map(|a| {
        let spec = a.verb.spec();
        object([
            ("action_id", Value::from(a.id.to_string())),
            ("label", Value::from(spec.name)),
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim")),
            ("required", Value::from(a.required)),
            ("catalogue", object([
                ("provenance", Value::from("fixed_catalogue_not_readiness")),
                ("destructive", Value::from(spec.destructive)),
                ("rehearsable", Value::from(spec.rehearsable)),
                ("reversibility", Value::from(reversibility_label(spec.reversibility))),
                ("planned_postcondition", Value::from(spec.postcondition)),
            ])),
            ("evidence", refs.row(&a.evidence)),
        ])
    }).collect();
    let tasks = p.human_tasks.iter().map(|h| {
        let mut row = object([
            ("kind", Value::from(task_label(h.kind))),
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim")),
            ("blocks_release", Value::from(h.blocks_release)),
            ("completion", Value::from("unavailable")),
            ("evidence", refs.row(&h.evidence)),
        ]);
        // A credential task is never closed by releasing or rebuilding the host,
        // whatever the proposal claims about blocks_release.
        if h.kind == HumanTaskKind::RotateCredential
            && let Value::Object(fields) = &mut row
        {
            fields.insert("follow_up".to_owned(), Value::from(CREDENTIAL_FOLLOW_UP_KIND));
            fields.insert("closed_by_host_release".to_owned(), Value::from(false));
        }
        row
    }).collect();
    let checks = p.verification_plan.iter().map(|v| Value::from(check_label(*v))).collect();
    let rehearsal = p.rehearsal.as_ref().map(|r| object([
        ("state", Value::from("proposed")),
        ("provenance", Value::from("proposal_claim")),
        ("tier", Value::from(match r.tier {
            RehearsalTier::Rh0 => "RH-0",
            RehearsalTier::Rh1 => "RH-1",
        })),
        ("claim", Value::from("fix_breaks_nothing_offline")),
        ("result", Value::from("unavailable")),
        ("limitation", Value::from("Rehearsal does not prove the host is clean.")),
    ])).unwrap_or(Value::Null);
    let release = p.release_plan.as_ref().map(|r| object([
        ("state", Value::from("proposed")),
        ("provenance", Value::from("proposal_claim")),
        ("post_verify_tier", Value::from("Q1-hold")),
        ("observe_hours_obligation", Value::from(r.observe_hours)),
        ("fresh_signature_each_stage", Value::from(true)),
        ("stages", Value::Array(vec![
            release_stage("Q1-hold"),
            release_stage("Q0"),
        ])),
    ])).unwrap_or(Value::Null);
    object([
        ("state", Value::from("proposed")),
        ("provenance", Value::from("proposal_claim")),
        ("independently_verified", Value::from(false)),
        ("actions", Value::Array(actions)),
        ("human_tasks", Value::Array(tasks)),
        ("verification", object([
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim")),
            ("planned_check_ids", Value::Array(checks)),
            ("result", Value::from("unavailable")),
        ])),
        ("rehearsal", rehearsal),
        ("release", release),
        ("on_apply_failure", object([
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim")),
            ("obligation", Value::from("Revert to S1 under hold with the same admission; preserve protected evidence and backups.")),
            ("rollback_readiness", Value::from("unavailable")),
        ])),
        ("runbook", Value::from(crate::runbook::render(p))),
        ("deadline", object([
            ("kind", Value::from("plan_freshness_limit")),
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim_and_fixed_policy_limit")),
            ("created_at", Value::from(p.created_at)),
            ("max_age_seconds", Value::from(crate::policy::MAX_PROPOSAL_AGE_S)),
            ("not_after", Value::from(p.created_at.saturating_add(crate::policy::MAX_PROPOSAL_AGE_S))),
            ("clock_evaluated", Value::from(false)),
            ("meaning", Value::from("After not_after the policy refuses this plan as stale. Before it nothing is authorized; an approval carries its own shorter expiry.")),
        ])),
    ])
}

/// Fixed kind for the credential obligation: revoke or rotate, separately from the host.
const CREDENTIAL_FOLLOW_UP_KIND: &str = "separate_revocation_rotation";

const ROTATE_CREDENTIAL_TASK: &str = "rotate_credential_task";

/// Digest of exactly the proposal's target label: a claim, not a resolved host.
pub(crate) fn target_id_digest(p: &RemediationProposal) -> spud_proto::Sha256Hex {
    spud_proto::digest::digest_value(&Value::from(p.target.target_id.as_str()))
}

/// What in the proposal says credentials were exposed, as fixed codes in a fixed order.
pub(crate) fn credential_indications(p: &RemediationProposal) -> Vec<&'static str> {
    let mut by = Vec::new();
    if p.human_tasks.iter().any(|h| h.kind == HumanTaskKind::RotateCredential) {
        by.push(ROTATE_CREDENTIAL_TASK);
    }
    if p.facts.iter().any(|f| f.implicated && matches!(f.body, FactBody::AuthorizedKey(_))) {
        by.push("implicated_authorized_key_fact");
    }
    if p.facts.iter().any(|f| f.implicated && matches!(f.body, FactBody::Account(_))) {
        by.push("implicated_account_fact");
    }
    if p.actions.iter().any(|a| {
        matches!(a.verb, Verb::RemoveAuthorizedKey | Verb::LockLocalAccount | Verb::RotateCredential)
    }) {
        by.push("credential_action");
    }
    by
}

/// Credential compromise is a separate owner obligation. Releasing, rebuilding or
/// verifying the host never closes it, and this projection never reports it done.
/// Indications are proposal claims; their absence does not show credentials are safe.
fn credential_follow_up(p: Option<&RemediationProposal>) -> Value {
    let (indicated, indicated_by, task_in_proposal, provenance) = match p {
        Some(p) => {
            let by = credential_indications(p);
            let task = by.contains(&ROTATE_CREDENTIAL_TASK);
            let indicated = Value::from(!by.is_empty());
            (indicated, Value::Array(by.into_iter().map(Value::from).collect()), Value::from(task), "proposal_claim")
        }
        None => (Value::Null, Value::Array(Vec::new()), Value::Null, "unavailable"),
    };
    object([
        ("kind", Value::from(CREDENTIAL_FOLLOW_UP_KIND)),
        ("provenance", Value::from(provenance)),
        ("indicated", indicated),
        ("indicated_by", indicated_by),
        ("task_in_proposal", task_in_proposal),
        ("completion", Value::from("unavailable")),
        ("closed_by_host_release", Value::from(false)),
        ("host_release_establishes_credential_safety", Value::from(false)),
        ("meaning", Value::from("Revoke or rotate exposed credentials as a separate owner task. Releasing or rebuilding the host does not make stolen credentials safe.")),
    ])
}

fn release_stage(tier: &'static str) -> Value {
    object([
        ("tier", Value::from(tier)),
        ("state", Value::from("proposed")),
        ("provenance", Value::from("proposal_claim")),
        ("fresh_signature_required", Value::from(true)),
        ("execution_available", Value::from(false)),
    ])
}

/// All source citations total <= (8 actions + 8 tasks) * 16 = 256.
/// Retain first occurrence in action order then task order. The seen set includes
/// dropped IDs too, so repeated dropped citations count only once globally.
struct EvidenceIndex {
    retained: Vec<EvidenceRef>,
    omitted_unique: usize,
}

impl EvidenceIndex {
    fn new(p: &RemediationProposal) -> Self {
        let mut seen = BTreeSet::new();
        let mut retained = Vec::new();
        for r in p.actions.iter().flat_map(|a| &a.evidence)
            .chain(p.human_tasks.iter().flat_map(|h| &h.evidence))
        {
            if seen.insert(r.clone()) && retained.len() < MAX_CARD_EVIDENCE_REFS {
                retained.push(r.clone());
            }
        }
        let omitted_unique = seen.len() - retained.len();
        Self { retained, omitted_unique }
    }

    fn row(&self, refs: &[EvidenceRef]) -> Value {
        let slots: Vec<Value> = refs.iter().filter_map(|r| {
            self.retained.iter().position(|v| v == r).map(Value::from)
        }).collect();
        let omitted = refs.len() - slots.len();
        object([
            ("ref_slots", Value::Array(slots)),
            ("omitted_ref_count", Value::from(omitted)),
            ("incomplete", Value::from(omitted != 0)),
        ])
    }

    fn value(&self) -> Value {
        object([
            ("reference_ids", Value::Array(self.retained.iter().map(|r| Value::from(r.to_string())).collect())),
            ("slot_meaning", Value::from("zero_based_index_into_reference_ids")),
            ("status", Value::from("unresolved_uncorroborated")),
            ("provenance", Value::from("proposal_claim")),
            ("completeness", Value::from("not_established")),
            ("omitted_ref_count", Value::from(self.omitted_unique)),
            ("incomplete", Value::from(self.omitted_unique != 0)),
        ])
    }
}

fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn policy_label(result: PolicyResultTag) -> &'static str {
    match result {
        PolicyResultTag::Pending => "pending",
        PolicyResultTag::Valid => "valid",
        PolicyResultTag::Refused => "refused",
    }
}

fn task_label(kind: HumanTaskKind) -> &'static str {
    match kind {
        HumanTaskKind::RotateCredential => "rotate_credential",
        HumanTaskKind::PatchApplication => "patch_application",
        HumanTaskKind::ReviewConfig => "review_config",
        HumanTaskKind::ConfirmAuthorizedTest => "confirm_authorized_test",
        HumanTaskKind::Rebuild => "rebuild",
    }
}

fn check_label(check: VCheck) -> &'static str {
    match check {
        VCheck::V1 => "V1",
        VCheck::V2 => "V2",
        VCheck::V3 => "V3",
        VCheck::V4 => "V4",
        VCheck::V5 => "V5",
        VCheck::V6 => "V6",
        VCheck::V7 => "V7",
        VCheck::V8 => "V8",
    }
}

fn reversibility_label(value: Reversibility) -> &'static str {
    match value {
        Reversibility::Full => "full",
        Reversibility::SnapshotOnly => "snapshot_only",
        Reversibility::None => "none",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{Account, Assurance, Fact, FactAlias, ShellClass};
    use crate::policy::tests::{fixture, key_proposal};
    use crate::proposal::HumanTask;
    use spud_proto::types::EventId;

    /// Rebind a policy fixture to its event-backed case and reseal.
    fn for_event(mut p: RemediationProposal, event: &EventId) -> (RemediationProposal, CaseId) {
        let case = CaseId::from_event(event);
        p.case_ids = vec![case.clone()];
        (p.seal().unwrap(), case)
    }
    fn card(p: &RemediationProposal, case: &CaseId) -> Value {
        let card = project(case, Some(&p.canonical_bytes().unwrap())).unwrap();
        assert!(card.canonical_bytes().len() <= MAX_CARD_BYTES);
        card.as_value().clone()
    }
    fn at<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
        path.iter().fold(v, |v, k| v.get(k).unwrap_or_else(|| panic!("missing {k}")))
    }
    fn assert_no_authority(v: &Value) {
        assert_eq!(at(v, &["read_only"]), &Value::from(true));
        for flag in ["execution_available", "can_apply", "can_release", "production_automatic_response"] {
            assert_eq!(at(v, &[flag]), &Value::from(false), "{flag}");
        }
        assert_eq!(at(v, &["policy", "executor_admission"]), &Value::from("unavailable"));
        for key in ["containment", "approval", "verification_result", "rollback_readiness", "credential_task_completion"] {
            assert_eq!(at(v, &["observations", key]), &Value::from("unavailable"), "{key}");
        }
        let follow = at(v, &["credential_follow_up"]);
        assert_eq!(at(follow, &["closed_by_host_release"]), &Value::from(false));
        assert_eq!(at(follow, &["host_release_establishes_credential_safety"]), &Value::from(false));
        assert_eq!(at(follow, &["completion"]), &Value::from("unavailable"));
    }

    #[test]
    fn rendering_grants_no_authority_for_any_policy_stamp_or_without_a_proposal() {
        let (p, event) = fixture();
        let (p, case) = for_event(p, &event);
        for (tag, status) in [
            (PolicyResultTag::Pending, "proposed_plan"),
            (PolicyResultTag::Valid, "proposed_plan"),
            (PolicyResultTag::Refused, "proposal_declined"),
        ] {
            let mut stamped = p.clone();
            stamped.policy.result = tag;
            let v = card(&stamped.seal().unwrap(), &case);
            assert_eq!(at(&v, &["status"]), &Value::from(status));
            assert_no_authority(&v);
            for action in at(&v, &["plan", "actions"]).as_array().unwrap() {
                assert_eq!(at(action, &["state"]), &Value::from("proposed"));
                assert_eq!(at(action, &["provenance"]), &Value::from("proposal_claim"));
            }
        }
        let none = project(&case, None).unwrap();
        let v = none.as_value();
        assert_eq!(at(v, &["status"]), &Value::from("proposal_unavailable"));
        assert_no_authority(v);
        assert_eq!(at(v, &["credential_follow_up", "indicated"]), &Value::Null);
        assert_eq!(at(v, &["credential_follow_up", "provenance"]), &Value::from("unavailable"));
        // A UUID selection is refused rather than projected.
        assert_eq!(project(&CaseId::new_v4(), None).unwrap_err().code(), "unsupported_selected_case");
    }

    #[test]
    fn card_shows_target_containment_evidence_action_deadline_verification_and_rollback() {
        let (p, event) = fixture();
        let (p, case) = for_event(p, &event);
        let v = card(&p, &case);
        let bytes = String::from_utf8(spud_proto::canonical::to_vec(&v)).unwrap();
        // Exact target: a digest of exactly the proposal's target_id, never the raw label.
        let digest = spud_proto::digest::digest_value(&Value::from(p.target.target_id.as_str()));
        assert_eq!(at(&v, &["identity", "target_reference", "digest"]), &Value::from(digest.as_str()));
        assert_eq!(at(&v, &["identity", "target_resolution"]), &Value::from("unverified"));
        assert!(!bytes.contains(&p.target.target_id));
        assert_eq!(at(&v, &["identity", "proposal_digest"]), &Value::from(p.digest.as_str()));
        // Current containment is never asserted by the card.
        assert_eq!(at(&v, &["observations", "containment"]), &Value::from("unavailable"));
        // Evidence: the selected event and the bound fact, unresolved.
        let refs: Vec<_> = at(&v, &["evidence", "reference_ids"]).as_array().unwrap().iter().collect();
        assert_eq!(refs, vec![&Value::from(event.as_str()), &Value::from("F1")]);
        assert_eq!(at(&v, &["evidence", "status"]), &Value::from("unresolved_uncorroborated"));
        // The proposed action.
        let action = &at(&v, &["plan", "actions"]).as_array().unwrap()[0];
        assert_eq!(at(action, &["label"]), &Value::from("remove_file"));
        assert_eq!(at(action, &["evidence", "ref_slots"]), &Value::Array(vec![Value::from(0_usize), Value::from(1_usize)]));
        // Deadline: the fixed PR5 freshness limit from the proposal's creation time.
        let deadline = at(&v, &["plan", "deadline"]);
        assert_eq!(at(deadline, &["created_at"]), &Value::from(p.created_at));
        assert_eq!(at(deadline, &["not_after"]), &Value::from(p.created_at + crate::policy::MAX_PROPOSAL_AGE_S));
        assert_eq!(at(deadline, &["clock_evaluated"]), &Value::from(false));
        // Verification, release and rollback obligations.
        let checks = at(&v, &["plan", "verification", "planned_check_ids"]).as_array().unwrap();
        assert_eq!(checks.len(), p.verification_plan.len());
        assert_eq!(at(&v, &["plan", "verification", "result"]), &Value::from("unavailable"));
        assert_eq!(at(&v, &["plan", "release", "fresh_signature_each_stage"]), &Value::from(true));
        assert_eq!(at(&v, &["plan", "release", "observe_hours_obligation"]), &Value::from(24_u32));
        let failure = at(&v, &["plan", "on_apply_failure"]);
        assert!(at(failure, &["obligation"]).as_str().unwrap().starts_with("Revert to S1 under hold"));
        assert_eq!(at(failure, &["rollback_readiness"]), &Value::from("unavailable"));
        // No credential signal in this plan, and still no claim of credential safety.
        assert_eq!(at(&v, &["credential_follow_up", "indicated"]), &Value::from(false));
    }

    #[test]
    fn credential_follow_up_survives_host_release_and_is_never_closed_by_it() {
        let (p, event) = key_proposal("/home/example/.ssh/authorized_keys", "example", 'A', false);
        let (mut p, case) = for_event(p, &event);
        // The proposal claims the task does not block release; the card still never
        // lets host release close it.
        p.human_tasks.push(HumanTask {
            kind: HumanTaskKind::RotateCredential,
            reference: "incident-credential-review".into(),
            blocks_release: false,
            evidence: vec![EvidenceRef::Event(event.clone())],
        });
        let p = p.seal().unwrap();
        assert!(p.release_plan.is_some());
        let v = card(&p, &case);
        assert_no_authority(&v);
        let follow = at(&v, &["credential_follow_up"]);
        assert_eq!(at(follow, &["indicated"]), &Value::from(true));
        assert_eq!(at(follow, &["task_in_proposal"]), &Value::from(true));
        assert_eq!(at(follow, &["kind"]), &Value::from("separate_revocation_rotation"));
        let by = at(follow, &["indicated_by"]).as_array().unwrap();
        for signal in ["rotate_credential_task", "implicated_authorized_key_fact", "credential_action"] {
            assert!(by.contains(&Value::from(signal)), "{signal}");
        }
        let task = &at(&v, &["plan", "human_tasks"]).as_array().unwrap()[0];
        assert_eq!(at(task, &["kind"]), &Value::from("rotate_credential"));
        assert_eq!(at(task, &["blocks_release"]), &Value::from(false));
        assert_eq!(at(task, &["closed_by_host_release"]), &Value::from(false));
        assert_eq!(at(task, &["follow_up"]), &Value::from("separate_revocation_rotation"));
        assert_eq!(at(task, &["completion"]), &Value::from("unavailable"));
        let limitations = at(&v, &["limitations"]).as_array().unwrap();
        assert!(limitations.iter().any(|l| l.as_str().unwrap().contains("host release does not establish credential safety")));
        // The release stages remain proposals needing fresh signatures; none closes the task.
        for stage in at(&v, &["plan", "release", "stages"]).as_array().unwrap() {
            assert_eq!(at(stage, &["execution_available"]), &Value::from(false));
            assert_eq!(at(stage, &["fresh_signature_required"]), &Value::from(true));
        }

        // A credential signal without a rotation task is surfaced as indicated but missing.
        let (p, event) = fixture();
        let (mut p, case) = for_event(p, &event);
        let account = Fact::new(
            FactAlias::new(2).unwrap(),
            "file_restore.b0",
            Assurance::OutOfGuest,
            p.facts[0].collected_at,
            true,
            FactBody::Account(Account {
                name: "example".into(),
                uid: 1001,
                shell_class: ShellClass::Login,
                admin: false,
                locked: false,
            }),
        )
        .unwrap();
        p.facts.push(account);
        let v = card(&p.seal().unwrap(), &case);
        let follow = at(&v, &["credential_follow_up"]);
        assert_eq!(at(follow, &["indicated"]), &Value::from(true));
        assert_eq!(at(follow, &["task_in_proposal"]), &Value::from(false));
        assert_eq!(at(follow, &["indicated_by"]), &Value::Array(vec![Value::from("implicated_account_fact")]));
        assert_eq!(at(follow, &["closed_by_host_release"]), &Value::from(false));
    }

    #[test]
    fn largest_card_stays_within_its_size_limit() {
        // Eight actions and eight credential tasks, each with sixteen distinct citations.
        let (mut p, event) = fixture();
        let template = p.facts[0].clone();
        let mut facts = vec![template.clone()];
        for n in 2..=15_u16 {
            let mut body = template.body.clone();
            if let FactBody::FileObject(f) = &mut body {
                f.path = format!("/etc/cron.d/fixture-{n}");
            }
            facts.push(Fact::new(FactAlias::new(n).unwrap(), &template.source, template.assurance, template.collected_at, true, body).unwrap());
        }
        let citations: Vec<_> = std::iter::once(EvidenceRef::Event(event.clone()))
            .chain(facts.iter().map(|f| EvidenceRef::Fact(f.alias)))
            .collect();
        assert_eq!(citations.len(), crate::proposal::MAX_EVIDENCE_REFS);
        p.facts = facts;
        let base = p.actions[0].clone();
        p.actions = (1..=8_u16)
            .map(|n| {
                let mut a = base.clone();
                a.id = crate::proposal::ActionId::new(n).unwrap();
                a.evidence = citations.clone();
                a
            })
            .collect();
        p.human_tasks = (0..8)
            .map(|_| HumanTask {
                kind: HumanTaskKind::RotateCredential,
                reference: "incident-credential-review".into(),
                blocks_release: true,
                evidence: citations.clone(),
            })
            .collect();
        let (p, case) = for_event(p, &event);
        let v = card(&p, &case);
        assert_eq!(at(&v, &["evidence", "omitted_ref_count"]), &Value::from(0_usize));
    }
}
