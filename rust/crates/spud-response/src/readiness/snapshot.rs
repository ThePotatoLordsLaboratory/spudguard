//! The readiness snapshot: one [`ReadinessReport`] filed for the owner to read.
//!
//! [`write_readiness_snapshot_atomic`] puts a report's canonical `spudguard.action-readiness.v1`
//! bytes in one `0600` file in an owner-only folder; the console's `/readiness` page is what
//! reads it. [`read_readiness_snapshot_bounded`] reads one back.
//!
//! Filing a report is not approving it. Nothing here evaluates, approves or runs anything, and
//! what is read back is a [`ReadinessSnapshot`]: what a file says, and never a
//! [`ReadinessReport`], so no file can stand in for the gate.
//!
//! Both directions hold the bytes to the same rules, which are the console's own: canonical
//! JSON within [`SNAPSHOT_LIMITS`], the gate's closed codes, no claim of authority, the owner's
//! signature still required, and a verdict that agrees with its blockers. So a snapshot the
//! console would refuse is never written, and the previous one stays.

use super::{
    ActionClass, Blocker, Check, MAX_BLOCKERS, MAX_PROPOSAL_AGE_SECS, MAX_READINESS_BYTES, PreflightFinding,
    Problem as Timing, READINESS_SCHEMA, REMAINING_GATES, ReadinessReport, ReadinessVerdict, RequestedAction, bad,
    obligations,
};
use crate::ResponseError;
use crate::auto::NeverAutomatic;
use crate::preflight::{self, valid_id};
use serde::{Deserialize, Deserializer};
use spud_proto::Sha256Hex;
use spud_proto::strict::{self, Limits};
use spud_proto::types::CaseId;
use std::path::Path;

mod file;
#[cfg(test)]
mod tests;

/// Largest snapshot: the report's own bound.
pub const MAX_SNAPSHOT_BYTES: usize = MAX_READINESS_BYTES;
/// Strict parse budget, the same as the console's.
pub const SNAPSHOT_LIMITS: Limits = Limits {
    max_bytes: MAX_SNAPSHOT_BYTES,
    max_depth: 3,
    max_string_bytes: 256,
    max_container_items: MAX_BLOCKERS,
    max_total_values: 1024,
    allow_floats: false,
};

/// Not this schema's shape, or over a bound.
const FORMAT: &str = "readiness_snapshot_format";
/// Another schema, or a code the gate does not have.
const UNSUPPORTED: &str = "readiness_snapshot_unsupported";
/// It claims authority, or that the owner's signature is not needed.
const AUTHORITY: &str = "readiness_snapshot_claims_authority";
/// It contradicts itself.
const CONTRADICTION: &str = "readiness_snapshot_contradiction";

/// Every finding about the clock or the proposal.
const TIMING: [Timing; 9] = [
    Timing::ClockUnknown,
    Timing::ClockInvalid,
    Timing::ClockNotQualified,
    Timing::DeadlineMissing,
    Timing::DeadlineInvalid,
    Timing::DeadlineTooFar,
    Timing::DeadlineExpired,
    Timing::ProposalStale,
    Timing::ProposalFromFuture,
];

/// What a snapshot file says. A record, not a verdict: it approves nothing, and an allow in it
/// may have lapsed. To act on readiness, evaluate again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessSnapshot {
    verdict: ReadinessVerdict,
    case_id: CaseId,
    evaluated_at_secs: Option<i64>,
    valid_before_secs: Option<i64>,
    bytes: Vec<u8>,
}

impl ReadinessSnapshot {
    /// The verdict it records.
    pub fn recorded_verdict(&self) -> ReadinessVerdict {
        self.verdict
    }
    /// Its case.
    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }
    /// When the gate made it (unix seconds). `None`: the gate had no trusted clock.
    pub fn evaluated_at_secs(&self) -> Option<i64> {
        self.evaluated_at_secs
    }
    /// When the allow it records lapses (unix seconds, exclusive). `None` for any other verdict.
    pub fn valid_before_secs(&self) -> Option<i64> {
        self.valid_before_secs
    }
    /// The file's bytes: canonical JSON. Owner-private.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn parse(bytes: Vec<u8>) -> Result<Self, &'static str> {
        let value = strict::parse(&bytes, &SNAPSHOT_LIMITS).map_err(|_| FORMAT)?;
        if spud_proto::canonical::to_vec(&value) != bytes {
            return Err(FORMAT);
        }
        let raw: Raw = spud_proto::from_value(value).map_err(|_| FORMAT)?;
        let verdict = raw.check()?;
        Ok(ReadinessSnapshot {
            verdict,
            case_id: CaseId::parse(&raw.case_id).map_err(|_| FORMAT)?,
            evaluated_at_secs: raw.evaluated_at_secs,
            valid_before_secs: raw.valid_before_secs,
            bytes,
        })
    }
}

/// File `report` at `path`, replacing what is there, and return its size. All or nothing: on an
/// error before the rename, `path` is as it was. Grants and runs nothing.
///
/// `path` must be absolute, free of `..` and links, in an existing folder of the owner's that
/// is closed to everyone else (`0700`). Codes: `readiness_snapshot_path`, `_parent`,
/// `_destination`, `_io`; and for a report that does not hold together, `_format`,
/// `_unsupported`, `_claims_authority`, `_contradiction`, or `readiness_too_large`.
pub fn write_readiness_snapshot_atomic(path: &Path, report: &ReadinessReport) -> Result<usize, ResponseError> {
    let snapshot = ReadinessSnapshot::parse(report.canonical_bytes()?).map_err(bad)?;
    let said = (snapshot.verdict, &snapshot.case_id, snapshot.evaluated_at_secs, snapshot.valid_before_secs);
    if said != (report.verdict, &report.case_id, report.evaluated_at_secs, report.valid_before_secs) {
        return Err(bad(CONTRADICTION));
    }
    file::write_atomic(path, &snapshot.bytes).map_err(refused)?;
    Ok(snapshot.bytes.len())
}

/// Read the snapshot at `path`: an ordinary `0600` file under the same folder rules, at most
/// [`MAX_SNAPSHOT_BYTES`]. Further codes: `readiness_snapshot_missing`, `_custody`, `_too_large`.
pub fn read_readiness_snapshot_bounded(path: &Path) -> Result<ReadinessSnapshot, ResponseError> {
    let bytes = file::read_bounded(path, MAX_SNAPSHOT_BYTES).map_err(refused)?;
    ReadinessSnapshot::parse(bytes).map_err(bad)
}

fn refused(fault: file::Fault) -> ResponseError {
    bad(match fault {
        file::Fault::Path => "readiness_snapshot_path",
        file::Fault::Parent => "readiness_snapshot_parent",
        file::Fault::Destination => "readiness_snapshot_destination",
        file::Fault::Missing => "readiness_snapshot_missing",
        file::Fault::Custody => "readiness_snapshot_custody",
        file::Fault::TooLarge => "readiness_snapshot_too_large",
        file::Fault::Io => "readiness_snapshot_io",
    })
}

/// A member that may be null but must be there.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    privacy: String,
    read_only: bool,
    execution_available: bool,
    grants_authority: bool,
    requires_owner_signature: bool,
    verdict: String,
    action: String,
    case_id: String,
    proposal_digest: String,
    target_digest: String,
    #[serde(deserialize_with = "nullable")]
    evaluated_at_secs: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    valid_before_secs: Option<i64>,
    dependencies_evaluated: bool,
    blockers: Vec<RawBlocker>,
    omitted_blockers: u32,
    recovery_obligations: Vec<RawObligation>,
    remaining_gates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlocker {
    domain: String,
    check: String,
    problem: String,
    effect: String,
    #[serde(deserialize_with = "nullable")]
    subject: Option<String>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObligation {
    obligation: String,
    phase: String,
    state: String,
}

impl RawBlocker {
    /// The blocker the gate would write for the same finding, if this is exactly it.
    fn known(&self) -> Result<Blocker, &'static str> {
        let finding = || {
            let check = Check::ALL.into_iter().find(|c| c.code() == self.check)?;
            let problem = preflight::Problem::ALL.into_iter().find(|p| p.code() == self.problem)?;
            Some(Blocker::from(&PreflightFinding { check, problem, subject: self.subject.clone() }))
        };
        let known = TIMING
            .into_iter()
            .map(Timing::blocker)
            .chain(finding())
            .find(|b| {
                (b.domain, b.check, b.problem, b.effect, b.reason)
                    == (&*self.domain, &*self.check, &*self.problem, &*self.effect, &*self.reason)
            })
            .ok_or(UNSUPPORTED)?;
        // Only a dependent is named, and by a valid name.
        if self.subject.is_some() != (known.check == Check::Dependents.code()) {
            return Err(CONTRADICTION);
        }
        if !self.subject.as_deref().is_none_or(valid_id) {
            return Err(FORMAT);
        }
        Ok(known)
    }
}

impl Raw {
    fn check(&self) -> Result<ReadinessVerdict, &'static str> {
        if self.schema != READINESS_SCHEMA || self.privacy != "owner_private_not_share_export" {
            return Err(UNSUPPORTED);
        }
        if !self.read_only
            || self.execution_available
            || self.grants_authority
            || !self.requires_owner_signature
            || self.remaining_gates != REMAINING_GATES
        {
            return Err(AUTHORITY);
        }
        use ReadinessVerdict::{AllowForApproval, Hold, Refuse};
        let verdict =
            [AllowForApproval, Hold, Refuse].into_iter().find(|v| v.code() == self.verdict).ok_or(UNSUPPORTED)?;
        let (action, may_act) = match ActionClass::parse(&self.action) {
            Ok(class) => (RequestedAction::Class(class), class.rules().may_act),
            Err(_) => {
                let never = NeverAutomatic::ALL.into_iter().find(|n| n.code() == self.action).ok_or(UNSUPPORTED)?;
                (RequestedAction::Never(never), false)
            }
        };
        let digests = [&self.proposal_digest, &self.target_digest];
        if !digests.into_iter().all(|d| Sha256Hex::parse(d).is_ok_and(|d| !d.is_zero()))
            || self.blockers.len() > MAX_BLOCKERS
            || self.evaluated_at_secs.is_some_and(|at| at <= 0)
        {
            return Err(FORMAT);
        }
        let blockers = self.blockers.iter().map(RawBlocker::known).collect::<Result<Vec<_>, _>>()?;
        let verified = self.verified_before(action)?;

        // Refusals come first, so a cut list still holds one.
        let derived = match blockers.first() {
            None => AllowForApproval,
            Some(b) if b.refuses() => Refuse,
            Some(_) => Hold,
        };
        let evaluated = self.dependencies_evaluated;
        let consistent = verdict == derived
            && blockers.is_sorted_by_key(|b| !b.refuses())
            && (self.omitted_blockers == 0 || blockers.len() == MAX_BLOCKERS)
            && (may_act || verdict == Refuse)
            && evaluated == self.evaluated_at_secs.is_some()
            && evaluated != blockers.iter().any(|b| b.check == "trusted_clock")
            && (evaluated || verified.iter().all(|v| !v))
            && match (verdict, self.evaluated_at_secs, self.valid_before_secs) {
                (AllowForApproval, Some(at), Some(end)) => {
                    end > at && end <= at.saturating_add(MAX_PROPOSAL_AGE_SECS + 1) && verified.iter().all(|v| *v)
                }
                (AllowForApproval, _, _) => false,
                (_, _, end) => end.is_none(),
            };
        if consistent { Ok(verdict) } else { Err(CONTRADICTION) }
    }

    /// Whether each obligation before the action is verified, if the list is exactly the one the
    /// action carries.
    fn verified_before(&self, action: RequestedAction) -> Result<Vec<bool>, &'static str> {
        let listed = &self.recovery_obligations;
        let carried = obligations(action, None);
        let same = listed.len() == carried.len()
            && listed.iter().zip(&carried).all(|(l, c)| {
                (l.obligation.as_str(), l.phase.as_str()) == (c.obligation, c.phase)
                    && (l.state == c.state || (c.phase == "before_action" && l.state == "verified"))
            });
        if !same {
            return Err(CONTRADICTION);
        }
        Ok(listed.iter().filter(|o| o.phase == "before_action").map(|o| o.state == "verified").collect())
    }
}
