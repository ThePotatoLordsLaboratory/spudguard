//! Backup posture: what the recorded evidence supports about each backup, and no more.
//!
//! "The job ran", "the archive is intact", "the archive can be restored" and "an attacker with
//! our root key cannot rewrite it" are four different statements. [`evaluate`] keeps them apart:
//!
//! | Statement | Where | What it takes |
//! |---|---|---|
//! | written | [`Assurance::BackupWritten`] | a job succeeded and named an archive digest |
//! | intact | [`Assurance::IntegrityVerified`] | and a check by something other than the job passed on that exact digest |
//! | restorable | [`Assurance::DisposableRestoreProven`] | and that digest was restored into a disposable target, where the integrity and the application checks passed |
//! | independent | [`TrustDomain`] | nothing about the archive: who can write to the vault |
//!
//! Rules:
//! - Pure: no file, network, database or clock access. The caller passes evidence that jobs already
//!   recorded; nothing is verified, restored, scheduled, deleted or changed here.
//! - Evidence that is missing, old, dated in the future, undated or about another archive is
//!   `missing`, `stale` or `unknown`. Without a qualified clock nothing is current.
//! - A failure never erases an earlier good recovery point or a hold: every point is listed, and
//!   the latest point and the last verified one are reported side by side.
//! - Trust is never inferred from archive evidence: a restore-proven archive in a vault the target's
//!   own root can write is still [`Finding::NotIndependentTrustDomain`].
//! - Evidence and report have no free-text field: digests, times, numbers and fixed codes only.
//!   Targets and vaults are named by digest.
//! - Over a cap, evidence is refused, never cut short.
//!
//! The report carries the facts next to the conclusions, so [`BackupPosture::parse`] draws the
//! conclusions again and refuses a report that claims anything else. That finds contradictions; it
//! does not authenticate the facts ([`LIMITATIONS`]).

use crate::error::{BackupError, Result, ensure};
use serde::{Deserialize, Serialize};
use spud_proto::Sha256Hex;
use spud_proto::strict::Limits;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

/// The `schema` of the evidence.
pub const EVIDENCE_SCHEMA: &str = "spudguard.backup-evidence.v1";
/// The `schema` of the report.
pub const POSTURE_SCHEMA: &str = "spudguard.backup-posture.v1";
/// What the report lets anyone do.
pub const AUTHORITY: &str = "none";
/// Most targets in one evaluation.
pub const MAX_TARGETS: usize = 32;
/// Most vaults per target.
pub const MAX_VAULTS: usize = 4;
/// Most recovery points per target (each has at most one verification and one restore test).
pub const MAX_POINTS: usize = 16;
/// Most recovery points in one evaluation.
pub const MAX_TOTAL_POINTS: usize = 256;
/// Largest evidence document.
pub const MAX_EVIDENCE_BYTES: usize = 256 * 1024;
/// Largest report (the tests check the widest possible one).
pub const MAX_POSTURE_BYTES: usize = 512 * 1024;
/// How far ahead of the evaluation clock a record may be.
pub const MAX_FUTURE_SKEW_S: i64 = 30;
/// Largest age limit a caller may set.
pub const MAX_AGE_LIMIT_S: i64 = 366 * 86_400;
/// Latest time accepted (the last second of year 9999).
pub const MAX_TIME_S: i64 = 253_402_300_799;

/// Fixed statements every report carries.
pub const LIMITATIONS: [&str; 8] = [
    "backup_written_is_not_verified_or_restorable",
    "integrity_verified_is_not_restore_proven",
    "restore_proof_covers_only_the_named_archive",
    "local_hashes_are_not_proof_after_privileged_compromise",
    "evidence_and_custody_are_declared_not_authenticated",
    "unreported_records_are_not_detected",
    "references_are_linkable_pseudonyms",
    "no_restore_retention_or_response_authority",
];

const fn limits(max_bytes: usize) -> Limits {
    Limits {
        max_bytes,
        max_depth: 8,
        max_string_bytes: 128,
        max_container_items: 256,
        max_total_values: 16_384,
        allow_floats: false,
    }
}

// ----------------------------------------------------------------- evidence

/// An answer somebody recorded. Saying nothing is `Unknown`, never `No`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Yes,
    No,
    Unknown,
}

/// How a recorded run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    Unknown,
}

/// Whether a recovery point is under an explicit hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hold {
    None,
    Held,
    Unknown,
}

/// One vault and who controls it, as seen from the target it protects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEvidence {
    /// Digest of the vault's name.
    pub vault: Sha256Hex,
    /// The target itself can write to or delete from the vault.
    pub writable_by_target: Answer,
    /// The same root key or credential administers both.
    pub shares_root_key: Answer,
    /// Somebody else holds custody of the vault.
    pub distinct_custody: Answer,
}

impl VaultEvidence {
    /// Independent only when all three answers say so; one bad answer settles the opposite.
    fn trust_domain(&self) -> TrustDomain {
        match (self.writable_by_target, self.shares_root_key, self.distinct_custody) {
            (Answer::Yes, _, _) | (_, Answer::Yes, _) | (_, _, Answer::No) => TrustDomain::SameRootKeyDomain,
            (Answer::No, Answer::No, Answer::Yes) => TrustDomain::IndependentCustody,
            _ => TrustDomain::Unknown,
        }
    }
}

/// The most recent integrity check recorded for one recovery point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationEvidence {
    /// The archive it read.
    pub archive: Sha256Hex,
    /// Done by something other than the job that wrote the archive.
    pub independent: Answer,
    pub outcome: Outcome,
    /// When (unix seconds); null when the time is not trusted.
    pub at: Option<i64>,
}

/// The most recent restore test recorded for one recovery point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreEvidence {
    /// The archive it restored.
    pub archive: Sha256Hex,
    /// Restored into a disposable target.
    pub disposable: Answer,
    /// Integrity checks on the restored data.
    pub integrity: Outcome,
    /// The application's own checks on the restored data.
    pub application: Outcome,
    /// When (unix seconds); null when the time is not trusted.
    pub at: Option<i64>,
}

/// One backup run and what is recorded about its archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointEvidence {
    /// One of the target's vaults.
    pub vault: Sha256Hex,
    /// Digest of the archive; null when the run produced none or did not say.
    pub archive: Option<Sha256Hex>,
    pub outcome: Outcome,
    /// When the run ended (unix seconds); null when the time is not trusted.
    pub written_at: Option<i64>,
    pub hold: Hold,
    pub verification: Option<VerificationEvidence>,
    pub restore: Option<RestoreEvidence>,
}

/// Everything recorded about the backups of one target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetEvidence {
    /// Digest of the target's name.
    pub target: Sha256Hex,
    pub vaults: Vec<VaultEvidence>,
    pub points: Vec<PointEvidence>,
}

/// The evidence for one evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupEvidence {
    /// [`EVIDENCE_SCHEMA`].
    pub schema: String,
    pub targets: Vec<TargetEvidence>,
}

impl BackupEvidence {
    /// Strict, bounded parse.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let evidence: Self =
            spud_proto::from_slice(bytes, &limits(MAX_EVIDENCE_BYTES)).map_err(|e| BackupError::rejected(e.code()))?;
        evidence.check()?;
        Ok(evidence)
    }

    fn check(&self) -> Result<()> {
        ensure(self.schema == EVIDENCE_SCHEMA, "backup_evidence_schema")?;
        ensure(self.targets.len() <= MAX_TARGETS, "posture_target_limit")?;
        let total: usize = self.targets.iter().map(|t| t.points.len()).sum();
        ensure(total <= MAX_TOTAL_POINTS, "posture_point_limit")?;
        let mut targets = BTreeSet::new();
        for t in &self.targets {
            digest_ok(&t.target)?;
            ensure(targets.insert(&t.target), "posture_duplicate_target")?;
            t.check()?;
        }
        Ok(())
    }
}

impl TargetEvidence {
    fn check(&self) -> Result<()> {
        ensure(self.vaults.len() <= MAX_VAULTS, "posture_vault_limit")?;
        ensure(self.points.len() <= MAX_POINTS, "posture_point_limit")?;
        let mut vaults = BTreeSet::new();
        for v in &self.vaults {
            digest_ok(&v.vault)?;
            ensure(vaults.insert(&v.vault), "posture_duplicate_vault")?;
        }
        let mut points = BTreeSet::new();
        for p in &self.points {
            ensure(vaults.contains(&p.vault), "posture_undeclared_vault")?;
            // One archive in one vault is one point: a second record could hide a failed check.
            let undated_run = if p.archive.is_none() { p.written_at } else { None };
            ensure(points.insert((&p.vault, &p.archive, undated_run)), "posture_duplicate_point")?;
            time_ok(p.written_at)?;
            if let Some(archive) = &p.archive {
                digest_ok(archive)?;
            }
            if let Some(v) = &p.verification {
                digest_ok(&v.archive)?;
                time_ok(v.at)?;
            }
            if let Some(r) = &p.restore {
                digest_ok(&r.archive)?;
                time_ok(r.at)?;
            }
        }
        Ok(())
    }
}

/// The zero digest is a placeholder: two placeholders must not match each other.
fn digest_ok(digest: &Sha256Hex) -> Result<()> {
    ensure(!digest.is_zero(), "posture_digest_zero")
}

fn time_ok(at: Option<i64>) -> Result<()> {
    ensure(at.is_none_or(|t| (0..=MAX_TIME_S).contains(&t)), "posture_time_range")
}

/// The clock ages are measured with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvaluationClock {
    /// Unix seconds from a clock known to be right.
    Qualified(i64),
    /// No such clock: no age is known and nothing is current.
    Unqualified,
}

/// Oldest evidence that still counts as current, in seconds. The owner's policy; no default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxAges {
    pub backup: i64,
    pub verification: i64,
    pub restore: i64,
}

// -------------------------------------------------------------- conclusions

/// The highest rung the evidence of one recovery point reaches. Each rung needs all below it.
/// It says what was shown, not how long ago: see [`PointPosture::status`] for that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assurance {
    /// Not even a written archive.
    None,
    /// A job ran and produced an archive. **Not** verified, **not** restorable.
    BackupWritten,
    /// An independent check passed on that archive. **Not** restorable.
    IntegrityVerified,
    /// That archive was restored into a disposable target and checked there.
    DisposableRestoreProven,
}

/// Whether the vault would survive a compromise of the target's own root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDomain {
    /// The target or its root key controls the vault: its hashes prove nothing after a compromise.
    SameRootKeyDomain,
    /// Nobody recorded enough to say.
    Unknown,
    /// Out of reach of the target and its root key, and held by somebody else.
    IndependentCustody,
}

/// What one kind of evidence amounts to now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// It passed, recently enough.
    Current,
    /// It passed, too long ago.
    Stale,
    Failed,
    /// Something is recorded and it does not settle the question.
    Unknown,
    /// Nothing is recorded.
    Missing,
}

/// Why a check is in its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    WithinMaxAge,
    PastMaxAge,
    /// It passed; the evaluation clock cannot say how long ago.
    ClockUnqualified,
    TimeInFuture,
    TimeUnknown,
    RunFailed,
    OutcomeUnknown,
    ArchiveDigestMissing,
    ArchiveDigestMismatch,
    VerifierNotIndependent,
    CheckPrecedesBackup,
    RestoreTargetNotDisposable,
    RestoreIntegrityUnproven,
    RestoreApplicationUnproven,
    NotRecorded,
}

impl Reason {
    fn state(self) -> CheckState {
        match self {
            Reason::WithinMaxAge => CheckState::Current,
            Reason::PastMaxAge => CheckState::Stale,
            Reason::RunFailed => CheckState::Failed,
            Reason::NotRecorded => CheckState::Missing,
            Reason::ClockUnqualified
            | Reason::TimeInFuture
            | Reason::TimeUnknown
            | Reason::OutcomeUnknown
            | Reason::ArchiveDigestMissing
            | Reason::ArchiveDigestMismatch
            | Reason::VerifierNotIndependent
            | Reason::CheckPrecedesBackup
            | Reason::RestoreTargetNotDisposable
            | Reason::RestoreIntegrityUnproven
            | Reason::RestoreApplicationUnproven => CheckState::Unknown,
        }
    }

    /// The step did pass, whatever its age. Age alone does not un-prove a recovery point.
    fn passed(self) -> bool {
        matches!(self, Reason::WithinMaxAge | Reason::PastMaxAge | Reason::ClockUnqualified)
    }
}

/// One kind of evidence, judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub state: CheckState,
    pub reason: Reason,
}

impl From<Reason> for Check {
    fn from(reason: Reason) -> Self {
        Check { state: reason.state(), reason }
    }
}

/// What can be said now, worst first. The last three are the rungs of [`Assurance`], current.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureState {
    /// No recovery point is recorded.
    Missing,
    /// A run, check or restore test failed.
    Failed,
    /// The evidence does not settle it.
    Unknown,
    /// The evidence is too old.
    Stale,
    /// Written only.
    BackupWritten,
    IntegrityVerified,
    DisposableRestoreProven,
}

/// Something a reader must not miss. A closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finding {
    /// No qualified clock: nothing is current.
    ClockUnqualified,
    /// The evidence names no target.
    NoTargets,
    /// A vault is inside the target's own trust domain.
    NotIndependentTrustDomain,
    /// A vault's custody is not known, or there is no vault.
    TrustDomainUnknown,
    NoVerifiedRecoveryPoint,
    NoRestoreProvenRecoveryPoint,
    /// No verified recovery point lies in a vault of independent custody.
    NoIndependentRecoveryPoint,
    /// A run without a trusted time is recorded, so the newest one is not known.
    LatestUndetermined,
    /// The latest point is not verified; an earlier verified one is still listed.
    LatestUnverifiedPriorPointPreserved,
    /// A listed point has a failed run, check or restore test.
    FailedPointRecorded,
    /// A check or restore test was about another archive.
    ArchiveDigestMismatch,
    /// A restore test passed on an archive no independent check passed on.
    RestoreWithoutIntegrityVerification,
    /// A point is under an explicit hold.
    HoldPreserved,
    HoldUnknown,
}

/// One vault: the facts and the conclusion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPosture {
    pub evidence: VaultEvidence,
    pub trust_domain: TrustDomain,
}

/// One recovery point: the facts and the conclusions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointPosture {
    pub evidence: PointEvidence,
    pub written: Check,
    pub integrity: Check,
    pub restore: Check,
    /// What was shown, ever.
    pub assurance: Assurance,
    /// What can be said now.
    pub status: PostureState,
    /// Of its vault.
    pub trust_domain: TrustDomain,
}

impl PointPosture {
    /// Good to recover from, as far as the evidence goes: verified, and nothing failed since.
    fn verified(&self) -> bool {
        self.assurance >= Assurance::IntegrityVerified && self.status != PostureState::Failed
    }

    fn reference(&self) -> PointReference {
        PointReference {
            vault: self.evidence.vault.clone(),
            archive: self.evidence.archive.clone(),
            written_at: self.evidence.written_at,
            hold: self.evidence.hold,
            assurance: self.assurance,
            status: self.status,
            trust_domain: self.trust_domain,
        }
    }
}

/// Names one listed point, with the conclusions a reader must see beside it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointReference {
    pub vault: Sha256Hex,
    pub archive: Option<Sha256Hex>,
    pub written_at: Option<i64>,
    pub hold: Hold,
    pub assurance: Assurance,
    pub status: PostureState,
    pub trust_domain: TrustDomain,
}

/// One target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPosture {
    pub target: Sha256Hex,
    /// Of the latest point, whatever earlier points show.
    pub latest_status: PostureState,
    /// Custody of the verified points: independent only if one lies in an independent vault.
    pub trust_domain: TrustDomain,
    pub findings: BTreeSet<Finding>,
    /// The newest run, good or bad; null if there is none or it cannot be determined.
    pub latest: Option<PointReference>,
    /// The newest verified point. Its `status` may be `stale` or `unknown`.
    pub last_verified_recovery_point: Option<PointReference>,
    /// The newest restore-proven point. As above.
    pub last_restore_proven_recovery_point: Option<PointReference>,
    /// The newest verified point in a vault of independent custody. As above.
    pub last_independent_recovery_point: Option<PointReference>,
    pub vaults: Vec<VaultPosture>,
    /// Every point, newest first; undated last.
    pub points: Vec<PointPosture>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    authority: String,
    clock_qualified: bool,
    evaluated_at: Option<i64>,
    max_age_s: MaxAges,
    overall_state: PostureState,
    overall_trust_domain: TrustDomain,
    findings: BTreeSet<Finding>,
    targets: Vec<TargetPosture>,
    limitations: Vec<String>,
}

/// A report whose conclusions follow from its facts: only [`evaluate`] and
/// [`BackupPosture::parse`] make one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupPosture(Document);

impl BackupPosture {
    /// The worst [`TargetPosture::latest_status`]. Says nothing about custody: read
    /// [`BackupPosture::overall_trust_domain`] with it.
    pub fn overall_state(&self) -> PostureState {
        self.0.overall_state
    }

    /// The worst [`TargetPosture::trust_domain`].
    pub fn overall_trust_domain(&self) -> TrustDomain {
        self.0.overall_trust_domain
    }

    /// Whether ages could be measured at all.
    pub fn clock_qualified(&self) -> bool {
        self.0.clock_qualified
    }

    /// Findings of every target, and of the evaluation itself.
    pub fn findings(&self) -> &BTreeSet<Finding> {
        &self.0.findings
    }

    /// The targets, by digest.
    pub fn targets(&self) -> &[TargetPosture] {
        &self.0.targets
    }

    /// Canonical JSON: the same evidence, in any order, gives the same bytes.
    pub fn to_canonical_json(&self) -> Result<String> {
        spud_proto::canonical(&self.0).map_err(|e| BackupError::rejected(e.code()))
    }

    /// Strict, bounded parse. Refuses a report that is not canonical or whose conclusions are not
    /// exactly the ones its own facts support.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let document: Document =
            spud_proto::from_slice(bytes, &limits(MAX_POSTURE_BYTES)).map_err(|e| BackupError::rejected(e.code()))?;
        ensure(document.schema == POSTURE_SCHEMA, "posture_schema")?;
        ensure(document.authority == AUTHORITY, "posture_authority")?;
        let clock = match (document.clock_qualified, document.evaluated_at) {
            (true, Some(now)) => EvaluationClock::Qualified(now),
            (false, None) => EvaluationClock::Unqualified,
            _ => return Err(BackupError::rejected("posture_contradiction")),
        };
        let targets = document.targets.iter().map(|t| TargetEvidence {
            target: t.target.clone(),
            vaults: t.vaults.iter().map(|v| v.evidence.clone()).collect(),
            points: t.points.iter().map(|p| p.evidence.clone()).collect(),
        });
        let evidence = BackupEvidence { schema: EVIDENCE_SCHEMA.to_owned(), targets: targets.collect() };
        let derived = evaluate(&evidence, document.max_age_s, clock)?;
        ensure(derived.0 == document, "posture_contradiction")?;
        ensure(derived.to_canonical_json()?.as_bytes() == bytes, "posture_not_canonical")?;
        Ok(derived)
    }
}

// --------------------------------------------------------------- evaluation

struct Judge {
    clock: EvaluationClock,
    max_age: MaxAges,
}

impl Judge {
    /// Something passed at `at`: does that still count?
    fn age(&self, at: Option<i64>, max_age: i64) -> Reason {
        let Some(at) = at else { return Reason::TimeUnknown };
        // Both times lie in 0..=MAX_TIME_S, so nothing here overflows.
        match self.clock {
            EvaluationClock::Unqualified => Reason::ClockUnqualified,
            EvaluationClock::Qualified(now) if at > now + MAX_FUTURE_SKEW_S => Reason::TimeInFuture,
            EvaluationClock::Qualified(now) if now - at > max_age => Reason::PastMaxAge,
            EvaluationClock::Qualified(_) => Reason::WithinMaxAge,
        }
    }

    fn written(&self, p: &PointEvidence) -> Reason {
        match (p.outcome, &p.archive) {
            (Outcome::Failed, _) => Reason::RunFailed,
            (Outcome::Unknown, _) => Reason::OutcomeUnknown,
            (Outcome::Passed, None) => Reason::ArchiveDigestMissing,
            (Outcome::Passed, Some(_)) => self.age(p.written_at, self.max_age.backup),
        }
    }

    fn integrity(&self, p: &PointEvidence) -> Reason {
        let Some(v) = &p.verification else { return Reason::NotRecorded };
        if let Some(refusal) = other_archive(p, &v.archive) {
            return refusal;
        }
        match v.outcome {
            Outcome::Failed => Reason::RunFailed,
            Outcome::Unknown => Reason::OutcomeUnknown,
            Outcome::Passed if v.independent != Answer::Yes => Reason::VerifierNotIndependent,
            Outcome::Passed if precedes(v.at, p.written_at) => Reason::CheckPrecedesBackup,
            Outcome::Passed => self.age(v.at, self.max_age.verification),
        }
    }

    fn restore(&self, p: &PointEvidence) -> Reason {
        let Some(r) = &p.restore else { return Reason::NotRecorded };
        if let Some(refusal) = other_archive(p, &r.archive) {
            return refusal;
        }
        match (r.integrity, r.application) {
            (Outcome::Failed, _) | (_, Outcome::Failed) => Reason::RunFailed,
            (Outcome::Unknown, _) => Reason::RestoreIntegrityUnproven,
            (_, Outcome::Unknown) => Reason::RestoreApplicationUnproven,
            (Outcome::Passed, Outcome::Passed) if r.disposable != Answer::Yes => Reason::RestoreTargetNotDisposable,
            (Outcome::Passed, Outcome::Passed) if precedes(r.at, p.written_at) => Reason::CheckPrecedesBackup,
            (Outcome::Passed, Outcome::Passed) => self.age(r.at, self.max_age.restore),
        }
    }

    fn point(&self, evidence: &PointEvidence, trust_domain: TrustDomain) -> PointPosture {
        let (written, integrity, restore) = (self.written(evidence), self.integrity(evidence), self.restore(evidence));
        let assurance = match (written.passed(), integrity.passed(), restore.passed()) {
            (false, _, _) => Assurance::None,
            (true, false, _) => Assurance::BackupWritten,
            (true, true, false) => Assurance::IntegrityVerified,
            (true, true, true) => Assurance::DisposableRestoreProven,
        };
        let any = |state| [written, integrity, restore].iter().any(|r| r.state() == state);
        let status = if any(CheckState::Failed) {
            PostureState::Failed
        } else if any(CheckState::Unknown) {
            PostureState::Unknown
        } else if any(CheckState::Stale) {
            PostureState::Stale
        } else {
            match assurance {
                Assurance::None => PostureState::Unknown,
                Assurance::BackupWritten => PostureState::BackupWritten,
                Assurance::IntegrityVerified => PostureState::IntegrityVerified,
                Assurance::DisposableRestoreProven => PostureState::DisposableRestoreProven,
            }
        };
        PointPosture {
            evidence: evidence.clone(),
            written: written.into(),
            integrity: integrity.into(),
            restore: restore.into(),
            assurance,
            status,
            trust_domain,
        }
    }

    fn target(&self, evidence: &TargetEvidence) -> TargetPosture {
        let mut vaults: Vec<VaultPosture> = evidence
            .vaults
            .iter()
            .map(|v| VaultPosture { evidence: v.clone(), trust_domain: v.trust_domain() })
            .collect();
        vaults.sort_by(|a, b| a.evidence.vault.cmp(&b.evidence.vault));
        let domains: BTreeMap<&Sha256Hex, TrustDomain> =
            vaults.iter().map(|v| (&v.evidence.vault, v.trust_domain)).collect();
        let mut points: Vec<PointPosture> = evidence
            .points
            .iter()
            .map(|p| self.point(p, domains.get(&p.vault).copied().unwrap_or(TrustDomain::Unknown)))
            .collect();
        points.sort_by(|a, b| order(&a.evidence).cmp(&order(&b.evidence)));

        let undetermined = points.iter().any(|p| p.evidence.written_at.is_none());
        let newest_time = points.first().and_then(|p| p.evidence.written_at);
        // Two runs of the same second: the worse one counts.
        let latest =
            points.iter().filter(|p| !undetermined && p.evidence.written_at == newest_time).min_by_key(|p| p.status);
        let latest_status = match latest {
            Some(p) => p.status,
            None if undetermined => PostureState::Unknown,
            None => PostureState::Missing,
        };
        let newest = |wanted: &dyn Fn(&PointPosture) -> bool| points.iter().find(|p| p.verified() && wanted(p));
        let verified = newest(&|_| true);
        let proven = newest(&|p| p.assurance == Assurance::DisposableRestoreProven);
        let independent = newest(&|p| p.trust_domain == TrustDomain::IndependentCustody);

        let any_vault = |domain| vaults.iter().any(|v| v.trust_domain == domain);
        let trust_domain = if independent.is_some() {
            TrustDomain::IndependentCustody
        } else if any_vault(TrustDomain::SameRootKeyDomain) {
            TrustDomain::SameRootKeyDomain
        } else {
            TrustDomain::Unknown
        };

        let any_point = |test: &dyn Fn(&PointPosture) -> bool| points.iter().any(test);
        let findings = [
            (Finding::NotIndependentTrustDomain, any_vault(TrustDomain::SameRootKeyDomain)),
            (Finding::TrustDomainUnknown, vaults.is_empty() || any_vault(TrustDomain::Unknown)),
            (Finding::NoVerifiedRecoveryPoint, verified.is_none()),
            (Finding::NoRestoreProvenRecoveryPoint, proven.is_none()),
            (Finding::NoIndependentRecoveryPoint, independent.is_none()),
            (Finding::LatestUndetermined, undetermined),
            (Finding::LatestUnverifiedPriorPointPreserved, verified.is_some() && latest.is_some_and(|p| !p.verified())),
            (Finding::FailedPointRecorded, any_point(&|p| p.status == PostureState::Failed)),
            (
                Finding::ArchiveDigestMismatch,
                any_point(&|p| [p.integrity, p.restore].iter().any(|c| c.reason == Reason::ArchiveDigestMismatch)),
            ),
            (
                Finding::RestoreWithoutIntegrityVerification,
                any_point(&|p| p.restore.reason.passed() && !p.integrity.reason.passed()),
            ),
            (Finding::HoldPreserved, any_point(&|p| p.evidence.hold == Hold::Held)),
            (Finding::HoldUnknown, any_point(&|p| p.evidence.hold == Hold::Unknown)),
        ];
        TargetPosture {
            target: evidence.target.clone(),
            latest_status,
            trust_domain,
            findings: findings.into_iter().filter_map(|(f, holds)| holds.then_some(f)).collect(),
            latest: latest.map(PointPosture::reference),
            last_verified_recovery_point: verified.map(PointPosture::reference),
            last_restore_proven_recovery_point: proven.map(PointPosture::reference),
            last_independent_recovery_point: independent.map(PointPosture::reference),
            vaults,
            points,
        }
    }
}

/// Newest first, undated last, then by vault and archive.
type PointOrder<'a> = (Reverse<Option<i64>>, &'a Sha256Hex, Option<&'a Sha256Hex>);

fn order(p: &PointEvidence) -> PointOrder<'_> {
    (Reverse(p.written_at), &p.vault, p.archive.as_ref())
}

fn other_archive(p: &PointEvidence, checked: &Sha256Hex) -> Option<Reason> {
    match &p.archive {
        None => Some(Reason::ArchiveDigestMissing),
        Some(archive) if archive != checked => Some(Reason::ArchiveDigestMismatch),
        Some(_) => None,
    }
}

/// A check dated before the archive existed was not about this archive.
fn precedes(check: Option<i64>, written: Option<i64>) -> bool {
    check.zip(written).is_some_and(|(check, written)| check < written)
}

/// Judge the evidence. `max_age` and `clock` come from the caller, never from the evidence.
pub fn evaluate(evidence: &BackupEvidence, max_age: MaxAges, clock: EvaluationClock) -> Result<BackupPosture> {
    evidence.check()?;
    for limit in [max_age.backup, max_age.verification, max_age.restore] {
        ensure((1..=MAX_AGE_LIMIT_S).contains(&limit), "posture_max_age")?;
    }
    let evaluated_at = match clock {
        EvaluationClock::Qualified(now) => Some(now),
        EvaluationClock::Unqualified => None,
    };
    time_ok(evaluated_at)?;

    let judge = Judge { clock, max_age };
    let mut targets: Vec<TargetPosture> = evidence.targets.iter().map(|t| judge.target(t)).collect();
    targets.sort_by(|a, b| a.target.cmp(&b.target));
    let mut findings: BTreeSet<Finding> = targets.iter().flat_map(|t| t.findings.iter().copied()).collect();
    if evaluated_at.is_none() {
        findings.insert(Finding::ClockUnqualified);
    }
    if targets.is_empty() {
        findings.insert(Finding::NoTargets);
    }
    Ok(BackupPosture(Document {
        schema: POSTURE_SCHEMA.to_owned(),
        authority: AUTHORITY.to_owned(),
        clock_qualified: evaluated_at.is_some(),
        evaluated_at,
        max_age_s: max_age,
        overall_state: targets.iter().map(|t| t.latest_status).min().unwrap_or(PostureState::Missing),
        overall_trust_domain: targets.iter().map(|t| t.trust_domain).min().unwrap_or(TrustDomain::Unknown),
        findings,
        targets,
        limitations: LIMITATIONS.map(str::to_owned).to_vec(),
    }))
}
