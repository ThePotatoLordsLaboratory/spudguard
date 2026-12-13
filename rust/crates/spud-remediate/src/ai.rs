//! Advisory selection accepts aliases only; it cannot author commands or parameters.
use crate::proposal::CandidateAlias;
use serde::{Deserialize, Serialize};
use spud_proto::Rejected;
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcernCode {
    RequiredDisagreement,
    InsufficientEvidence,
    CrossviewMismatch,
    BaselineUncertain,
    RebuildRecommended,
    HumanReview,
    Unrehearsable,
    Other,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub selected: Vec<CandidateAlias>,
    pub concerns: Vec<ConcernCode>,
    pub narrative_untrusted: String,
}
impl Selection {
    pub fn parse(raw: &[u8], valid: &[CandidateAlias], required: &[CandidateAlias]) -> Result<Self, Rejected> {
        let limits = spud_proto::strict::Limits {
            max_bytes: 4096,
            max_depth: 4,
            max_string_bytes: 1600,
            ..spud_proto::strict::Limits::MANIFEST
        };
        let s: Self = spud_proto::from_slice(raw, &limits).map_err(|_| Rejected::new("ai_selection_shape"))?;
        if s.selected.len() > 8
            || s.concerns.len() > 8
            || s.narrative_untrusted.chars().count() > 400
            || s.selected.iter().collect::<BTreeSet<_>>().len() != s.selected.len()
            || s.concerns.iter().collect::<BTreeSet<_>>().len() != s.concerns.len()
            || s.selected.iter().any(|a| !valid.contains(a))
        {
            return Err(Rejected::new("ai_selection_shape"));
        }
        if required.iter().any(|a| !s.selected.contains(a)) && !s.concerns.contains(&ConcernCode::RequiredDisagreement)
        {
            return Err(Rejected::new("required_disagreement_missing"));
        }
        Ok(s)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn injected_commands_and_required_omission_refused() {
        let a = CandidateAlias::new(1).unwrap();
        assert!(
            Selection::parse(br#"{"selected":["rm -rf /"],"concerns":[],"narrative_untrusted":""}"#, &[a], &[a])
                .is_err()
        );
        assert!(Selection::parse(br#"{"selected":[],"concerns":[],"narrative_untrusted":""}"#, &[a], &[a]).is_err());
        assert!(
            Selection::parse(
                br#"{"selected":[],"concerns":["required_disagreement"],"narrative_untrusted":""}"#,
                &[a],
                &[a]
            )
            .is_ok()
        );
    }
}
