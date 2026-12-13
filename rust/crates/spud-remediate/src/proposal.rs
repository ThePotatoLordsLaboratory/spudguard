//! `spudguard.remediation_proposal/v2` (Q&R §8.3): typed, versioned, exact keys,
//! integers only, with a self digest `sha256(canonical(all fields except digest))`.
//!
//! Differences from the §8.3 sketch, all fail-closed and documented here:
//! - `facts` (typed F1..Fn, PLAN §3.5) travel inside the proposal so the executor can
//!   re-run PR4 against exactly the facts the desk used.
//! - `rehearsal` carries only the tier: the rehearsal receipt binds the proposal
//!   digest, so the receipt digest is bound in the manifest
//!   (`RemediationBinding.rehearsal_receipt_digest`) instead (no circular digest).
//! - `evidence_pack.dwell_caveat_acknowledged` records the PR18 acknowledgement; the
//!   manifest binds the proposal digest, so the acknowledgement is signed.
//! - `evidence_pack`, `rehearsal` and `release_plan` are `null` only on the
//!   network-only path (no hold, Q&R §11.3); the policy engine enforces that.
//!
//! The proposal travels inside spud-proto's [`RemediationProposalEnvelope`]
//! (see [`RemediationProposal::to_envelope`] / [`RemediationProposal::from_envelope`]).

use crate::ai::ConcernCode;
use crate::catalogue::{DataLoss, Params, Reversibility, Verb};
use crate::error::{RemediateError, reject};
use crate::facts::{CleanAssurance, Fact, FactAlias, FactSet};
use crate::playbook::RuleRole;
use crate::rehearsal::{RehearsalTier, VCheck};
use crate::text;
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use spud_proto::types::remediation::{MAX_PROPOSAL_PAYLOAD_BYTES, PROPOSAL_SCHEMA_V2, RemediationProposalEnvelope};
use spud_proto::types::{AssetClass, CaseId, EventId, EvidencePackId, ManifestId, ProposalId, Protection, Timestamp};
use spud_proto::{Rejected, Sha256Hex, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Strict parse budget for a proposal: 256 KiB, depth 16, integers only.
pub const PROPOSAL_LIMITS: Limits = Limits {
    max_bytes: MAX_PROPOSAL_PAYLOAD_BYTES,
    max_depth: 16,
    max_string_bytes: 8192,
    max_container_items: 256,
    max_total_values: 65_536,
    allow_floats: false,
};

/// Maximum actions (candidates) in one proposal (PR9 limits executable ones to 5).
pub const MAX_ACTIONS: usize = 8;
/// Maximum human tasks.
pub const MAX_HUMAN_TASKS: usize = 8;
/// Maximum evidence references per action or task.
pub const MAX_EVIDENCE_REFS: usize = 16;
/// Maximum narrative length in characters (Q&R §8.1).
pub const MAX_NARRATIVE_CHARS: usize = 400;
/// `computed.on_apply_failure`.
pub const ON_APPLY_FAILURE: &str = "revert_S1_same_admission";
/// `rehearsal.proves`.
pub const REHEARSAL_PROVES: &str = "fix_breaks_nothing_offline";

macro_rules! ordinal_id {
    ($(#[$m:meta])* $name:ident, $prefix:literal, $max:expr, $code:literal) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u16);

        impl $name {
            /// From the ordinal (1-based).
            pub fn new(n: u16) -> Result<Self, Rejected> {
                if (1..=$max as u16).contains(&n) { Ok($name(n)) } else { reject($code) }
            }
            /// The ordinal.
            pub fn number(self) -> u16 {
                self.0
            }
            /// Parse the text form (no leading zeros).
            pub fn parse(s: &str) -> Result<Self, Rejected> {
                let d = s.strip_prefix($prefix).ok_or(Rejected::new($code))?;
                if d.is_empty() || d.len() > 2 || d.starts_with('0') || !d.bytes().all(|b| b.is_ascii_digit()) {
                    return reject($code);
                }
                $name::new(d.parse().map_err(|_| Rejected::new($code))?)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", $prefix, self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                $name::parse(&s).map_err(|_| serde::de::Error::custom($code))
            }
        }
    };
}

ordinal_id!(
    /// Action ID `A1..A8`.
    ActionId, "A", MAX_ACTIONS, "invalid_action_id"
);
ordinal_id!(
    /// Candidate alias `C1..C8`.
    CandidateAlias, "C", MAX_ACTIONS, "invalid_candidate_alias"
);

/// A parameter binding `F<n>.<field>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Binding {
    /// Fact alias.
    pub alias: FactAlias,
    /// Field name (`[a-z0-9_]{1,32}`).
    pub field: String,
}

impl Binding {
    /// Build.
    pub fn new(alias: FactAlias, field: &str) -> Result<Binding, Rejected> {
        let ok = (1..=32).contains(&field.len())
            && field.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !ok {
            return reject("invalid_binding");
        }
        Ok(Binding { alias, field: field.to_owned() })
    }

    /// Parse `F<n>.<field>`.
    pub fn parse(s: &str) -> Result<Binding, Rejected> {
        let (a, f) = s.split_once('.').ok_or(Rejected::new("invalid_binding"))?;
        Binding::new(FactAlias::parse(a).map_err(|_| Rejected::new("invalid_binding"))?, f)
    }
}

impl fmt::Display for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.alias, self.field)
    }
}

impl Serialize for Binding {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Binding {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Binding::parse(&s).map_err(|_| serde::de::Error::custom("invalid_binding"))
    }
}

/// A citation: a case event (`evt-…`) or a fact alias (`F<n>`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceRef {
    /// Case event.
    Event(EventId),
    /// Fact.
    Fact(FactAlias),
}

impl EvidenceRef {
    /// Parse either form.
    pub fn parse(s: &str) -> Result<EvidenceRef, Rejected> {
        if s.starts_with(EventId::PREFIX) {
            EventId::parse(s).map(EvidenceRef::Event)
        } else {
            FactAlias::parse(s).map(EvidenceRef::Fact)
        }
        .map_err(|_| Rejected::new("invalid_evidence_ref"))
    }
}

impl fmt::Display for EvidenceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvidenceRef::Event(e) => f.write_str(e.as_str()),
            EvidenceRef::Fact(a) => write!(f, "{a}"),
        }
    }
}

impl Serialize for EvidenceRef {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for EvidenceRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        EvidenceRef::parse(&s).map_err(|_| serde::de::Error::custom("invalid_evidence_ref"))
    }
}

/// Target as cited by the proposal (must equal the signed registry, PR2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalTarget {
    /// Registry target.
    pub target_id: String,
    /// Authenticated Wazuh agent (code-resolved, never model text).
    pub wazuh_agent: Option<String>,
    /// Class.
    pub class: AssetClass,
    /// Cluster or standalone host.
    pub cluster_or_host: String,
    /// Node.
    pub node: String,
    /// VMID.
    pub vmid: Option<u32>,
    /// Protection (`range|disposable|daily_use`).
    pub protection_class: Protection,
    /// Signed registry digest.
    pub registry_digest: Sha256Hex,
}

/// Sealed evidence pack reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidencePackRef {
    /// `ep-<uuid>`.
    pub pack_id: EvidencePackId,
    /// Pack digest.
    pub digest: Sha256Hex,
    /// Sealed at (Unix seconds).
    pub sealed_at: i64,
    /// Digest anchored off-host.
    pub anchored: bool,
    /// Snapshots by slot (`S0`, `S1`).
    pub snapshots: BTreeMap<String, String>,
    /// Backups by slot (`B0`, `B_pre`, `B1`).
    pub backups: BTreeMap<String, String>,
    /// Baseline assurance.
    pub baseline_assurance: CleanAssurance,
    /// PR18: the owner acknowledged the dwell caveat.
    pub dwell_caveat_acknowledged: bool,
}

/// Playbook used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookRef {
    /// `pb.<family>.v<N>`.
    pub id: String,
    /// Trigger rules from the case.
    pub trigger_rules: Vec<String>,
    /// Typed subject role (Q&R §7.1).
    pub rule_role: RuleRole,
    /// Playbook digest.
    pub digest: Sha256Hex,
}

/// Advisory verdict disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryDisposition {
    /// suspicious
    Suspicious,
    /// needs_review
    NeedsReview,
    /// insufficient_evidence
    InsufficientEvidence,
}

/// Advisory verdict (never authority).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictAdvisory {
    /// Disposition.
    pub disposition: AdvisoryDisposition,
    /// Abstained.
    pub abstain: bool,
}

/// One action (a selected playbook candidate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// `A<n>`.
    pub id: ActionId,
    /// Verb.
    pub verb: Verb,
    /// Required by the playbook baseline.
    pub required: bool,
    /// Parameters.
    pub params: Params,
    /// Parameter → fact field bindings.
    pub bindings: BTreeMap<String, Binding>,
    /// Citations.
    pub evidence: Vec<EvidenceRef>,
    /// Exact file preconditions included in the signed step. Omitted by legacy proposals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_binding: Option<spud_proto::types::remediation::FileBinding>,
    /// Rehearsable (must equal the catalogue).
    pub rehearsable: bool,
    /// Postcondition probe ID (must equal the catalogue).
    pub postcondition: String,
}

/// Human task kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanTaskKind {
    /// Rotate a credential (never executed by SpudGuard).
    RotateCredential,
    /// Patch the application / entry path.
    PatchApplication,
    /// Review a configuration.
    ReviewConfig,
    /// Confirm an authorized test.
    ConfirmAuthorizedTest,
    /// Rebuild (when no template candidate exists).
    Rebuild,
}

/// A human task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanTask {
    /// Kind.
    pub kind: HumanTaskKind,
    /// Registry reference token.
    #[serde(rename = "ref")]
    pub reference: String,
    /// Must be attested before `release_hold`.
    pub blocks_release: bool,
    /// Citations.
    pub evidence: Vec<EvidenceRef>,
}

/// Why a verb is not recommended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotRecommendedReason {
    /// Cross-view consistent and userland_inert: rebuild unnecessary.
    CrossviewConsistentUserlandInert,
    /// In-place refused for userland_active.
    InPlaceRefusedUserlandActive,
    /// Superseded by stopping the VM (offline mode).
    SupersededByStop,
    /// Refused by the policy engine (optional candidate dropped with reasons).
    PolicyRefused,
    /// Package verbs are human tasks until the apt cache exists.
    HumanTaskUntilAptCache,
}

/// A verb the playbook or policy did not recommend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotRecommended {
    /// Verb.
    pub verb: Verb,
    /// Reason.
    pub reason: NotRecommendedReason,
}

/// Blast radius (computed by the policy engine, PR11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlastRadius {
    /// VMIDs affected.
    pub vmids: Vec<u32>,
    /// Services affected (registry service tokens and reverse-dependency units).
    pub services_affected: Vec<String>,
    /// Data loss.
    pub data_loss: DataLoss,
}

/// Downtime class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Downtime {
    /// None.
    None,
    /// Until verification passes.
    UntilVerified,
}

/// Engine-computed consequences (must equal the engine's own computation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Computed {
    /// Blast radius.
    pub blast_radius: BlastRadius,
    /// Downtime.
    pub downtime: Downtime,
    /// Worst reversibility over all actions.
    pub reversibility: Reversibility,
    /// Always [`ON_APPLY_FAILURE`].
    pub on_apply_failure: String,
}

/// Planned rehearsal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RehearsalRef {
    /// Tier.
    pub tier: RehearsalTier,
    /// Always [`REHEARSAL_PROVES`] (a rehearsal never proves the host is clean).
    pub proves: String,
}

/// Staged release plan (every stage needs a fresh signature).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePlan {
    /// Always `Q1-hold`.
    pub post_verify_tier: String,
    /// 24 (persistence) or 72 (exec/RCE).
    pub observe_hours: u32,
    /// Always `["Q1-hold", "Q0"]`.
    pub stages: Vec<String>,
    /// Always true: nothing is pre-signed.
    pub each_stage_signed: bool,
}

/// AI involvement (advisory only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiSummary {
    /// Whether a model was consulted.
    pub used: bool,
    /// Model label.
    pub model: Option<String>,
    /// Selected candidate aliases.
    pub selected: Vec<CandidateAlias>,
    /// Concern codes.
    pub concerns: Vec<ConcernCode>,
    /// Untrusted narrative (≤400 characters; shown collapsed and labelled).
    pub narrative_untrusted: String,
    /// Prompt tokens.
    pub prompt_tokens: u32,
    /// Completion tokens.
    pub completion_tokens: u32,
}

impl AiSummary {
    /// "AI: unavailable" (baseline used).
    pub fn unavailable() -> AiSummary {
        AiSummary {
            used: false,
            model: None,
            selected: Vec::new(),
            concerns: Vec::new(),
            narrative_untrusted: String::new(),
            prompt_tokens: 0,
            completion_tokens: 0,
        }
    }
}

/// Policy result tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyResultTag {
    /// Not yet evaluated.
    Pending,
    /// Every rule passed.
    Valid,
    /// At least one rule refused.
    Refused,
}

/// Policy stamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyStamp {
    /// `rp-policy/2`.
    pub version: String,
    /// Policy configuration digest.
    pub digest: Sha256Hex,
    /// Result.
    pub result: PolicyResultTag,
    /// Refusal codes (`PRn:code` or `PRn:code:A<n>`).
    pub reasons: Vec<String>,
}

/// The proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationProposal {
    /// [`PROPOSAL_SCHEMA_V2`].
    pub schema: String,
    /// `rp-<uuid>`.
    pub proposal_id: ProposalId,
    /// Cases (usually `evt-…`).
    pub case_ids: Vec<CaseId>,
    /// Manifest ID of the active hold (`null` only on the network-only path).
    pub hold_id: Option<ManifestId>,
    /// Created (Unix seconds).
    pub created_at: i64,
    /// Target.
    pub target: ProposalTarget,
    /// Evidence pack (`null` only on the network-only path).
    pub evidence_pack: Option<EvidencePackRef>,
    /// Typed facts F1..Fn.
    pub facts: Vec<Fact>,
    /// Playbook.
    pub playbook: PlaybookRef,
    /// Deterministic threat class.
    pub threat_class: crate::threat::ThreatClass,
    /// Advisory verdict.
    pub verdict_advisory: Option<VerdictAdvisory>,
    /// Apply mode.
    pub apply_mode: crate::catalogue::ApplyMode,
    /// Actions.
    pub actions: Vec<Action>,
    /// Human tasks.
    pub human_tasks: Vec<HumanTask>,
    /// Not recommended.
    pub not_recommended: Vec<NotRecommended>,
    /// Engine-computed consequences.
    pub computed: Computed,
    /// Planned rehearsal (`null` only without in-place actions).
    pub rehearsal: Option<RehearsalRef>,
    /// Verification checks.
    pub verification_plan: Vec<VCheck>,
    /// Release plan (`null` only on the network-only path).
    pub release_plan: Option<ReleasePlan>,
    /// AI involvement.
    pub ai: AiSummary,
    /// Policy stamp.
    pub policy: PolicyStamp,
    /// Self digest.
    pub digest: Sha256Hex,
}

fn unique<T: Ord>(items: &[T]) -> bool {
    let set: BTreeSet<&T> = items.iter().collect();
    set.len() == items.len()
}

impl RemediationProposal {
    /// Strict parse (PR1): bounded, duplicate keys and floats refused, exact keys,
    /// then shape and self-digest checks.
    pub fn parse(bytes: &[u8]) -> Result<RemediationProposal, RemediateError> {
        let p: RemediationProposal = spud_proto::from_slice(bytes, &PROPOSAL_LIMITS)?;
        p.validate_shape()?;
        Ok(p)
    }

    /// Strictly parse supplied content for one selected event-backed case.
    ///
    /// Closes supplied Event/Fact citations and action binding aliases locally.
    /// This does not authenticate the source or selection, prove case evidence,
    /// fact/target validity or provenance, replace policy, or grant authority.
    pub fn parse_for_case(selected_case: &CaseId, bytes: &[u8]) -> Result<RemediationProposal, RemediateError> {
        let selected_event = selected_case.as_event().ok_or(Rejected::new("unsupported_selected_case"))?;
        let p = Self::parse(bytes)?;
        if p.case_ids.len() != 1 {
            return Err(Rejected::new("unsupported_proposal_cases").into());
        }
        if p.case_ids.first() != Some(selected_case) {
            return Err(Rejected::new("proposal_case_mismatch").into());
        }

        let check_evidence = |evidence: &[EvidenceRef]| -> Result<bool, Rejected> {
            let mut selected_event_cited = false;
            for reference in evidence {
                match reference {
                    EvidenceRef::Event(event) => {
                        if event != selected_event {
                            return reject("proposal_evidence_case_mismatch");
                        }
                        selected_event_cited = true;
                    }
                    EvidenceRef::Fact(alias) => {
                        if !p.facts.iter().any(|fact| fact.alias == *alias) {
                            return reject("proposal_evidence_fact_missing");
                        }
                    }
                }
            }
            Ok(selected_event_cited)
        };

        for action in &p.actions {
            if !check_evidence(&action.evidence)? {
                return Err(Rejected::new("proposal_action_primary_missing").into());
            }
            for binding in action.bindings.values() {
                if !p.facts.iter().any(|fact| fact.alias == binding.alias) {
                    return Err(Rejected::new("proposal_binding_fact_missing").into());
                }
                if !action
                    .evidence
                    .iter()
                    .any(|reference| matches!(reference, EvidenceRef::Fact(alias) if *alias == binding.alias))
                {
                    return Err(Rejected::new("proposal_binding_evidence_missing").into());
                }
            }
        }
        for task in &p.human_tasks {
            check_evidence(&task.evidence)?;
        }
        Ok(p)
    }

    /// Digest of every field except `digest`.
    pub fn compute_digest(&self) -> Result<Sha256Hex, Rejected> {
        match spud_proto::to_value(self).map_err(|_| Rejected::new("proposal_encoding"))? {
            Value::Object(m) => Ok(spud_proto::digest::digest_excluding(&m, "digest")),
            _ => reject("proposal_encoding"),
        }
    }

    /// Recompute `digest` and check shape.
    pub fn seal(mut self) -> Result<RemediationProposal, Rejected> {
        self.digest = self.compute_digest()?;
        self.validate_shape()?;
        Ok(self)
    }

    /// The facts as a validated set.
    pub fn fact_set(&self) -> Result<FactSet, Rejected> {
        FactSet::new(self.facts.clone())
    }

    /// Canonical bytes (what is stored and digested).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Rejected> {
        spud_proto::canonical::to_vec_serialize(self).map_err(|_| Rejected::new("proposal_encoding"))
    }

    /// PR1 shape rules (exact keys and enums are enforced by the typed decode).
    pub fn validate_shape(&self) -> Result<(), Rejected> {
        if self.schema != PROPOSAL_SCHEMA_V2 {
            return reject("proposal_schema");
        }
        if self.case_ids.is_empty() || self.case_ids.len() > 16 || !unique(&self.case_ids) {
            return reject("proposal_case_ids");
        }
        Timestamp::from_secs(self.created_at)?;
        let t = &self.target;
        spud_proto::types::text::label(&t.target_id, 120)?;
        text::token(&t.cluster_or_host, 64)?;
        text::token(&t.node, 64)?;
        if let Some(a) = &t.wazuh_agent {
            text::wazuh_agent_id(a)?;
        }
        if let Some(pack) = &self.evidence_pack {
            Timestamp::from_secs(pack.sealed_at)?;
            if pack.snapshots.keys().any(|k| !matches!(k.as_str(), "S0" | "S1"))
                || pack.backups.keys().any(|k| !matches!(k.as_str(), "B0" | "B_pre" | "B1"))
            {
                return reject("evidence_pack_slots");
            }
            for v in pack.snapshots.values().chain(pack.backups.values()) {
                text::storage_ref(v)?;
            }
        }
        self.fact_set()?;
        let pb = &self.playbook;
        if text::token(&pb.id, 64).is_err() || !pb.id.starts_with("pb.") {
            return reject("invalid_playbook_id");
        }
        if pb.trigger_rules.is_empty() || pb.trigger_rules.len() > 16 || !unique(&pb.trigger_rules) {
            return reject("invalid_trigger_rules");
        }
        for r in &pb.trigger_rules {
            text::rule_id(r)?;
        }
        if self.actions.len() > MAX_ACTIONS {
            return reject("action_budget");
        }
        let ids: Vec<_> = self.actions.iter().map(|a| a.id).collect();
        if !unique(&ids) {
            return reject("duplicate_action_id");
        }
        for a in &self.actions {
            if a.bindings.len() > a.params.len() || a.params.len() > 8 {
                return reject("action_shape");
            }
            if a.evidence.is_empty() || a.evidence.len() > MAX_EVIDENCE_REFS || !unique(&a.evidence) {
                return reject("action_evidence_shape");
            }
            if a.postcondition.is_empty() || a.postcondition.len() > 64 {
                return reject("action_shape");
            }
        }
        if self.human_tasks.len() > MAX_HUMAN_TASKS {
            return reject("human_task_budget");
        }
        for h in &self.human_tasks {
            text::token(&h.reference, 64)?;
            if h.evidence.len() > MAX_EVIDENCE_REFS || !unique(&h.evidence) {
                return reject("human_task_shape");
            }
        }
        if self.not_recommended.len() > 16 {
            return reject("not_recommended_budget");
        }
        let br = &self.computed.blast_radius;
        if br.vmids.len() > 8 || br.services_affected.len() > 16 || !unique(&br.services_affected) {
            return reject("computed_shape");
        }
        for s in &br.services_affected {
            text::token(s, 120)?;
        }
        if self.computed.on_apply_failure != ON_APPLY_FAILURE {
            return reject("computed_shape");
        }
        if let Some(r) = &self.rehearsal
            && r.proves != REHEARSAL_PROVES
        {
            return reject("rehearsal_shape");
        }
        if self.verification_plan.len() > 8 || !unique(&self.verification_plan) {
            return reject("verification_plan_shape");
        }
        if let Some(rp) = &self.release_plan {
            let stages_ok = rp.stages.len() == 2
                && rp.stages.first().map(String::as_str) == Some("Q1-hold")
                && rp.stages.get(1).map(String::as_str) == Some("Q0");
            if rp.post_verify_tier != "Q1-hold" || !matches!(rp.observe_hours, 24 | 72) || !stages_ok {
                return reject("release_plan_shape");
            }
            if !rp.each_stage_signed {
                return reject("presigned_relaxation_refused");
            }
        }
        let ai = &self.ai;
        if ai.narrative_untrusted.chars().count() > MAX_NARRATIVE_CHARS {
            return reject("narrative_budget");
        }
        if ai.selected.len() > MAX_ACTIONS || !unique(&ai.selected) || ai.concerns.len() > 8 || !unique(&ai.concerns) {
            return reject("ai_shape");
        }
        if let Some(m) = &ai.model {
            text::token(m, 64)?;
        }
        if !ai.used && (ai.model.is_some() || !ai.selected.is_empty() || !ai.narrative_untrusted.is_empty()) {
            return reject("ai_shape");
        }
        if self.policy.version != "rp-policy/2" || self.policy.reasons.len() > 64 {
            return reject("policy_stamp_shape");
        }
        if self.policy.reasons.iter().any(|r| r.len() > 96) {
            return reject("policy_stamp_shape");
        }
        if self.compute_digest()? != self.digest {
            return reject("proposal_digest");
        }
        Ok(())
    }

    /// Wrap in spud-proto's versioned envelope.
    pub fn to_envelope(&self) -> Result<RemediationProposalEnvelope, Rejected> {
        let payload = spud_proto::to_value(self).map_err(|_| Rejected::new("proposal_encoding"))?;
        RemediationProposalEnvelope::seal(
            PROPOSAL_SCHEMA_V2,
            self.proposal_id,
            self.case_ids.clone(),
            self.hold_id,
            &self.target.target_id,
            Timestamp::from_secs(self.created_at)?,
            payload,
        )
    }

    /// Unwrap from the envelope: envelope digest, schema, typed payload, payload
    /// digest, and equality of every duplicated field.
    pub fn from_envelope(env: &RemediationProposalEnvelope) -> Result<RemediationProposal, RemediateError> {
        env.validate()?;
        if env.schema != PROPOSAL_SCHEMA_V2 {
            return Err(Rejected::new("proposal_schema").into());
        }
        let p: RemediationProposal = spud_proto::from_value(env.payload.clone())?;
        p.validate_shape()?;
        let created = Timestamp::from_secs(p.created_at)?;
        if env.proposal_id != p.proposal_id
            || env.case_ids != p.case_ids
            || env.hold_id != p.hold_id
            || env.target_id != p.target.target_id
            || env.created_at != created
            || !env.created_at.is_int_form()
        {
            return Err(Rejected::new("envelope_payload_mismatch").into());
        }
        Ok(p)
    }

    /// Facts cited by an action's bindings.
    pub fn bound_aliases(action: &Action) -> BTreeSet<FactAlias> {
        action.bindings.values().map(|b| b.alias).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_bindings_and_refs() {
        assert_eq!(ActionId::parse("A1").unwrap().number(), 1);
        assert!(ActionId::parse("A9").is_err());
        assert!(ActionId::parse("A01").is_err());
        assert!(CandidateAlias::parse("C8").is_ok());
        let b = Binding::parse("F1.path").unwrap();
        assert_eq!(b.to_string(), "F1.path");
        assert!(Binding::parse("F1.Path").is_err());
        assert!(Binding::parse("F1").is_err());
        assert!(Binding::parse("X1.path").is_err());
        assert!(matches!(EvidenceRef::parse("F3"), Ok(EvidenceRef::Fact(_))));
        assert!(matches!(EvidenceRef::parse(&format!("evt-{}", "a".repeat(64))), Ok(EvidenceRef::Event(_))));
        assert!(EvidenceRef::parse("evt-001").is_err());
        assert!(EvidenceRef::parse("invented").is_err());
    }
}
