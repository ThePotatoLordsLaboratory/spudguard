//! AI verdict (SPUDGUARD-PLAN.md 3.5). Advisory only: a verdict never grants authority.

use crate::digest::Sha256Hex;
use crate::reject::Rejected;
use crate::types::ids::{CaseId, VerdictId};
use crate::types::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema tag.
pub const VERDICT_SCHEMA_V1: &str = "spudguard.verdict.v1";
/// Maximum characters in `summary_untrusted`.
pub const MAX_SUMMARY_CHARS: usize = 400;

/// Verdict disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// expected_activity
    ExpectedActivity,
    /// needs_review
    NeedsReview,
    /// suspicious
    Suspicious,
    /// insufficient_evidence
    InsufficientEvidence,
}

/// Confidence band.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceBand {
    /// low
    Low,
    /// medium
    Medium,
    /// high
    High,
}

/// Token usage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsage {
    /// Prompt tokens.
    pub prompt: u32,
    /// Completion tokens.
    pub completion: u32,
}

/// A recorded verdict.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    /// [`VERDICT_SCHEMA_V1`].
    pub schema: String,
    /// Identifier.
    pub verdict_id: VerdictId,
    /// Case.
    pub case_id: CaseId,
    /// Model label.
    pub model: String,
    /// Digest of the exact prompt bytes.
    pub prompt_sha256: Sha256Hex,
    /// Disposition.
    pub disposition: Disposition,
    /// Confidence band.
    pub confidence_band: ConfidenceBand,
    /// Model abstained.
    pub abstain: bool,
    /// Evidence IDs the verdict rests on (must be in the case's scope).
    pub primary_evidence: Vec<String>,
    /// Context evidence IDs.
    pub context_evidence: Vec<String>,
    /// Stated uncertainties.
    pub uncertainty: Vec<String>,
    /// Model-written summary (untrusted, <= 400 characters).
    pub summary_untrusted: String,
    /// Token usage.
    pub tokens: TokenUsage,
    /// Named timings in milliseconds.
    pub timings_ms: BTreeMap<String, u64>,
    /// When recorded.
    pub created_at: Timestamp,
}

impl Verdict {
    /// Shape checks.
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema != VERDICT_SCHEMA_V1 {
            return Err(Rejected::new("verdict_schema"));
        }
        shape(
            &self.model,
            &self.summary_untrusted,
            [&self.primary_evidence, &self.context_evidence, &self.uncertainty],
            &self.timings_ms,
        )
    }
}

/// The size checks shared by both record versions.
fn shape(
    model: &str,
    summary: &str,
    lists: [&Vec<String>; 3],
    timings_ms: &BTreeMap<String, u64>,
) -> Result<(), Rejected> {
    crate::types::text::label(model, 200)?;
    if summary.chars().count() > MAX_SUMMARY_CHARS {
        return Err(Rejected::new("verdict_summary_budget"));
    }
    for list in lists {
        if list.len() > 16 || list.iter().any(|s| s.is_empty() || s.chars().count() > 300) {
            return Err(Rejected::new("verdict_list_budget"));
        }
    }
    if timings_ms.len() > 16 {
        return Err(Rejected::new("verdict_timings_budget"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Verdict contract version 2 (docs/VERDICT-CONTRACT-V2.md).
//
// Version 1 above stays valid and means the same. Version 2 adds two required members:
// `rule_assessment` and `proposed_action`. A version 2 verdict is never read as version 1:
// version 1 readers refuse unknown members, so they refuse a version 2 verdict.
// ---------------------------------------------------------------------------------------------

/// Schema tag of a version 2 record.
pub const VERDICT_SCHEMA_V2: &str = "spudguard.verdict.v2";

/// The verdict contract a request asks for and a verdict answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContractVersion {
    /// Version 1: disposition, confidence, abstention, citations, uncertainty, summary.
    V1,
    /// Version 2: version 1 plus `rule_assessment` and `proposed_action`.
    V2,
}

impl ContractVersion {
    /// The number written on the wire (`contract_version`).
    pub fn number(self) -> u8 {
        match self {
            ContractVersion::V1 => 1,
            ContractVersion::V2 => 2,
        }
    }
    /// From the wire number. Anything else is not a known version.
    pub fn from_number(n: i64) -> Option<Self> {
        match n {
            1 => Some(ContractVersion::V1),
            2 => Some(ContractVersion::V2),
            _ => None,
        }
    }
}

/// Whether the model thinks the rule named the right event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAssessment {
    /// The evidence shows what the rule says it shows.
    Consistent,
    /// The evidence shows something else than the rule says.
    Inconsistent,
    /// The model could not tell.
    NotAssessed,
}

impl RuleAssessment {
    /// Every value, in wire order.
    pub const ALL: [RuleAssessment; 3] =
        [RuleAssessment::Consistent, RuleAssessment::Inconsistent, RuleAssessment::NotAssessed];
    /// Wire name.
    pub fn code(self) -> &'static str {
        match self {
            RuleAssessment::Consistent => "consistent",
            RuleAssessment::Inconsistent => "inconsistent",
            RuleAssessment::NotAssessed => "not_assessed",
        }
    }
    /// From the wire name. Anything else is refused.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        RuleAssessment::ALL.into_iter().find(|v| v.code() == s).ok_or(Rejected::new("invalid_rule_assessment"))
    }
}

/// The closed list of action classes a model may name. It is a copy of the codes of
/// `spud_response::auto::ActionClass` (this crate cannot depend on that one). A test beside that
/// list must pin the two together. A name says only which kind of response fits: never a
/// target, a duration or anything else. The manager decides those, and whether to act at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionClassCode {
    /// `block_address`
    BlockAddress,
    /// `restrict_guest`
    RestrictGuest,
    /// `isolate_guest`
    IsolateGuest,
    /// `collect_evidence`
    CollectEvidence,
    /// `exact_undo_fix`
    ExactUndoFix,
}

impl ActionClassCode {
    /// Every class, in the order of the response crate's list (smallest reach first).
    pub const ALL: [ActionClassCode; 5] = [
        ActionClassCode::BlockAddress,
        ActionClassCode::RestrictGuest,
        ActionClassCode::IsolateGuest,
        ActionClassCode::CollectEvidence,
        ActionClassCode::ExactUndoFix,
    ];
    /// Stable code (the same as the response crate's).
    pub fn code(self) -> &'static str {
        match self {
            ActionClassCode::BlockAddress => "block_address",
            ActionClassCode::RestrictGuest => "restrict_guest",
            ActionClassCode::IsolateGuest => "isolate_guest",
            ActionClassCode::CollectEvidence => "collect_evidence",
            ActionClassCode::ExactUndoFix => "exact_undo_fix",
        }
    }
    /// From a code. Anything else is refused: there is no other class.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        ActionClassCode::ALL.into_iter().find(|c| c.code() == s).ok_or(Rejected::new("unknown_action_class"))
    }
    /// One plain line, as the model is told it.
    pub fn plain(self) -> &'static str {
        match self {
            ActionClassCode::BlockAddress => "block one outside address at one machine's own firewall for fifteen minutes",
            ActionClassCode::RestrictGuest => "restrict one guest's network for at most thirty minutes",
            ActionClassCode::IsolateGuest => "isolate one guest for at most thirty minutes",
            ActionClassCode::CollectEvidence => "collect read-only evidence from a guest that is already under a lease",
            ActionClassCode::ExactUndoFix => "a fix with an exact undo, such as stopping a service (recorded only, never done)",
        }
    }
}

/// The action a version 2 verdict proposes: nothing, or exactly one class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProposedAction {
    /// `none`: the normal answer.
    None,
    /// One class from [`ActionClassCode`].
    Class(ActionClassCode),
}

impl ProposedAction {
    /// Wire name: `none` or the class code.
    pub fn code(self) -> &'static str {
        match self {
            ProposedAction::None => "none",
            ProposedAction::Class(c) => c.code(),
        }
    }
    /// From the wire name. Anything else is refused.
    pub fn parse(s: &str) -> Result<Self, Rejected> {
        if s == "none" {
            return Ok(ProposedAction::None);
        }
        ActionClassCode::parse(s).map(ProposedAction::Class)
    }
    /// The class, if one is proposed.
    pub fn class(self) -> Option<ActionClassCode> {
        match self {
            ProposedAction::None => None,
            ProposedAction::Class(c) => Some(c),
        }
    }
}

impl Serialize for ProposedAction {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for ProposedAction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        ProposedAction::parse(&text).map_err(|_| serde::de::Error::custom("unknown_action_class"))
    }
}

/// The valid combinations of disposition, abstention and proposal. `none` is always valid.
/// A class may be proposed only when the disposition is `suspicious` and the model does not
/// abstain: only a verdict that says the activity is likely harmful could justify acting.
/// Every other combination with a class is refused at validation. Confidence is not part of
/// the rule: the response rules already need high confidence before a proposal counts.
pub fn proposal_allowed(disposition: Disposition, abstain: bool, proposal: ProposedAction) -> bool {
    match proposal {
        ProposedAction::None => true,
        ProposedAction::Class(_) => disposition == Disposition::Suspicious && !abstain,
    }
}

/// A recorded version 2 verdict. The same members as [`Verdict`], with the same meaning,
/// plus [`RuleAssessment`] and [`ProposedAction`]. Advisory only, like version 1.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictV2 {
    /// [`VERDICT_SCHEMA_V2`].
    pub schema: String,
    /// Identifier.
    pub verdict_id: VerdictId,
    /// Case.
    pub case_id: CaseId,
    /// Model label.
    pub model: String,
    /// Digest of the exact prompt bytes.
    pub prompt_sha256: Sha256Hex,
    /// Disposition.
    pub disposition: Disposition,
    /// Confidence band.
    pub confidence_band: ConfidenceBand,
    /// Model abstained.
    pub abstain: bool,
    /// Whether the evidence shows what the rule says.
    pub rule_assessment: RuleAssessment,
    /// The kind of response the model proposes, or none.
    pub proposed_action: ProposedAction,
    /// Evidence IDs the verdict rests on (must be in the case's scope).
    pub primary_evidence: Vec<String>,
    /// Context evidence IDs.
    pub context_evidence: Vec<String>,
    /// Stated uncertainties.
    pub uncertainty: Vec<String>,
    /// Model-written summary (untrusted, <= 400 characters).
    pub summary_untrusted: String,
    /// Token usage.
    pub tokens: TokenUsage,
    /// Named timings in milliseconds.
    pub timings_ms: BTreeMap<String, u64>,
    /// When recorded.
    pub created_at: Timestamp,
}

impl VerdictV2 {
    /// Shape checks: those of version 1, then the proposal rule ([`proposal_allowed`]).
    pub fn validate(&self) -> Result<(), Rejected> {
        if self.schema != VERDICT_SCHEMA_V2 {
            return Err(Rejected::new("verdict_schema"));
        }
        shape(
            &self.model,
            &self.summary_untrusted,
            [&self.primary_evidence, &self.context_evidence, &self.uncertainty],
            &self.timings_ms,
        )?;
        if !proposal_allowed(self.disposition, self.abstain, self.proposed_action) {
            return Err(Rejected::new("verdict_proposal_inconsistent"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_nothing_else_parses() {
        for c in ActionClassCode::ALL {
            assert_eq!(ActionClassCode::parse(c.code()).unwrap(), c);
            assert_eq!(ProposedAction::parse(c.code()).unwrap(), ProposedAction::Class(c));
        }
        assert_eq!(ProposedAction::parse("none").unwrap(), ProposedAction::None);
        for bad in ["", "None", "hold", "sever", "block_address ", "isolate"] {
            assert!(ProposedAction::parse(bad).is_err(), "{bad}");
        }
        for r in RuleAssessment::ALL {
            assert_eq!(RuleAssessment::parse(r.code()).unwrap(), r);
        }
        assert!(RuleAssessment::parse("unknown").is_err());
        assert_eq!(ContractVersion::from_number(2), Some(ContractVersion::V2));
        assert_eq!(ContractVersion::from_number(3), None);
        assert_eq!(ContractVersion::V1.number(), 1);
    }

    fn record() -> VerdictV2 {
        VerdictV2 {
            schema: VERDICT_SCHEMA_V2.into(),
            verdict_id: VerdictId::new_v4(),
            case_id: CaseId::parse("evt-0000000000000000000000000000000000000000000000000000000000000001").unwrap(),
            model: "defense-security".into(),
            prompt_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            disposition: Disposition::Suspicious,
            confidence_band: ConfidenceBand::High,
            abstain: false,
            rule_assessment: RuleAssessment::Inconsistent,
            proposed_action: ProposedAction::Class(ActionClassCode::IsolateGuest),
            primary_evidence: vec!["evt-1".into()],
            context_evidence: vec![],
            uncertainty: vec![],
            summary_untrusted: "x".into(),
            tokens: TokenUsage::default(),
            timings_ms: BTreeMap::new(),
            created_at: Timestamp::from_secs(1_800_000_000).unwrap(),
        }
    }

    #[test]
    fn a_version_2_record_round_trips_and_a_version_1_reader_refuses_it() {
        let r = record();
        r.validate().unwrap();
        let bytes = crate::canonical::to_vec_serialize(&r).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(r#""proposed_action":"isolate_guest""#), "{text}");
        assert!(text.contains(r#""rule_assessment":"inconsistent""#), "{text}");
        let back: VerdictV2 = crate::from_slice(&bytes, &crate::strict::Limits::default()).unwrap();
        assert_eq!(back, r);
        // Old code reads records as version 1, which refuses unknown members.
        assert!(crate::from_slice::<Verdict>(&bytes, &crate::strict::Limits::default()).is_err());
        let mut bad = r.clone();
        bad.abstain = true;
        assert_eq!(bad.validate().unwrap_err().code(), "verdict_proposal_inconsistent");
        let mut bad = r.clone();
        bad.schema = VERDICT_SCHEMA_V1.into();
        assert_eq!(bad.validate().unwrap_err().code(), "verdict_schema");
        let unknown = text.replace("isolate_guest", "hold");
        assert!(crate::from_slice::<VerdictV2>(unknown.as_bytes(), &crate::strict::Limits::default()).is_err());
    }

    #[test]
    fn only_a_suspicious_verdict_that_does_not_abstain_may_propose() {
        use Disposition::*;
        let class = ProposedAction::Class(ActionClassCode::RestrictGuest);
        for d in [ExpectedActivity, NeedsReview, Suspicious, InsufficientEvidence] {
            for abstain in [false, true] {
                assert!(proposal_allowed(d, abstain, ProposedAction::None));
                assert_eq!(proposal_allowed(d, abstain, class), d == Suspicious && !abstain);
            }
        }
    }
}
