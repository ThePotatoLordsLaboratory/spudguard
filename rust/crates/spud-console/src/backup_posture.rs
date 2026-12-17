//! The backup posture page: a read-only view of one report of `spud-backup`'s posture evaluation
//! (`spudguard.backup-posture.v1`).
//!
//! "The job ran", "the archive is intact", "the archive can be restored" and "an attacker with our
//! root key cannot rewrite it" are four statements, and the page keeps them apart: three columns
//! per recovery point, and the vault's custody beside every one of them.
//!
//! **A good backup in a vault the machine's own root can write is not an independent backup.**
//! Whenever the report finds one, the page opens with an alert, whatever the rest says.
//!
//! Rules:
//! - Pure: bytes and the time in, markup out. No I/O; nothing here runs, verifies, restores,
//!   holds or deletes a backup.
//! - This crate does not depend on `spud-backup`, so its schema and its evaluation are written out
//!   again here. No conclusion is taken on trust: all of them are drawn again from the facts the
//!   report carries, and a report that concludes anything else is refused whole. That finds
//!   contradictions; it does not show who wrote the report.
//! - Fail closed: canonical bytes only, unknown or absent members refused, every bound the writer's.
//! - Nothing in the file is drawn as text but times and shortened digests: every word on the page
//!   is fixed here.
//! - Green is for one thing: the newest recovery point, proven by a restore, in a vault of
//!   independent custody, in a recent report.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use maud::{Markup, html};
use serde::Deserialize;
use spud_proto::Sha256Hex;
use spud_proto::strict::Limits;

use crate::bounded_json::{nullable, parse_canonical};
use crate::logic::{Tone, format_time};
use crate::views::{badge, card, kv, notice};

/// The schema the report names.
pub const POSTURE_SCHEMA: &str = "spudguard.backup-posture.v1";
/// Largest report read, in bytes (the writer's own bound).
pub const MAX_POSTURE_JSON_BYTES: usize = 512 * 1024;
/// Strict JSON limits for the report (the writer's own).
pub const POSTURE_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_POSTURE_JSON_BYTES,
    max_depth: 8,
    max_string_bytes: 128,
    max_container_items: 256,
    max_total_values: 16_384,
    allow_floats: false,
};
/// Most targets in one report.
pub const MAX_TARGETS: usize = 32;
/// Most recovery points in one report.
pub const MAX_TOTAL_POINTS: usize = 256;
const MAX_VAULTS: usize = 4;
const MAX_POINTS: usize = 16;
const MAX_FUTURE_SKEW_S: i64 = 30;
const MAX_AGE_LIMIT_S: i64 = 366 * 86_400;
const MAX_TIME_S: i64 = 253_402_300_799;

/// The page's title where the report cannot be shown.
pub const TITLE: &str = "Backup posture";
/// The alert a page with a vault inside the machine's own trust domain opens with.
pub const NOT_INDEPENDENT: &str = "Not an independent backup.";

/// The statements the report always carries, with what each says.
pub const LIMITATIONS: [(&str, &str); 8] = [
    ("backup_written_is_not_verified_or_restorable", "That a backup was written does not mean it is intact or can be restored."),
    ("integrity_verified_is_not_restore_proven", "That an archive is intact does not mean it can be restored."),
    ("restore_proof_covers_only_the_named_archive", "A restore test says something about the one archive it restored."),
    ("local_hashes_are_not_proof_after_privileged_compromise", "Whoever has the machine's root can make its own hashes agree."),
    ("evidence_and_custody_are_declared_not_authenticated", "The evidence, and who holds each vault, are what somebody declared."),
    ("unreported_records_are_not_detected", "A run nobody recorded is not missed by anyone here."),
    ("references_are_linkable_pseudonyms", "The shortened digests are names, and the same name is always the same thing."),
    ("no_restore_retention_or_response_authority", "Nothing here says what may be restored, kept, deleted or done."),
];

/// Not canonical JSON of this schema's shape, or over a bound.
const FORMAT: &str = "backup_posture_format";
/// Another schema or version, or other limitations.
const UNSUPPORTED: &str = "backup_posture_unsupported";
/// It claims authority.
const AUTHORITY: &str = "backup_posture_claims_authority";
/// It concludes what its own facts do not support.
const CONTRADICTION: &str = "backup_posture_contradiction";

type Result<T> = std::result::Result<T, &'static str>;

// ------------------------------------------------------------------ codes

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Yes,
    No,
    Unknown,
}

impl Answer {
    const fn words(self) -> &'static str {
        match self {
            Answer::Yes => "yes",
            Answer::No => "no",
            Answer::Unknown => "not known",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Passed,
    Failed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Hold {
    None,
    Held,
    Unknown,
}

/// The highest rung one recovery point reached, ever. Each needs all below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Assurance {
    None,
    BackupWritten,
    IntegrityVerified,
    DisposableRestoreProven,
}

impl Assurance {
    const fn words(self) -> &'static str {
        match self {
            Assurance::None => "Nothing",
            Assurance::BackupWritten => "Backup written, no more",
            Assurance::IntegrityVerified => "Integrity verified, not restored",
            Assurance::DisposableRestoreProven => "Disposable restore proven",
        }
    }
}

/// Who can write to a vault, worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TrustDomain {
    SameRootKeyDomain,
    Unknown,
    IndependentCustody,
}

impl TrustDomain {
    /// Independent custody is information, never a success: it is declared, not shown.
    fn badge(self) -> Markup {
        match self {
            TrustDomain::SameRootKeyDomain => badge(Tone::Bad, "Not independent"),
            TrustDomain::Unknown => badge(Tone::Unknown, "Custody not known"),
            TrustDomain::IndependentCustody => badge(Tone::Info, "Independent custody"),
        }
    }

    /// Of a machine's verified backups together. `weaker`: whether an independent copy shows less
    /// than the newest backup ([`Target::independent_copy_weaker`]).
    fn verdict(self, weaker: bool) -> Markup {
        let (badge, words) = match self {
            TrustDomain::IndependentCustody if weaker => (
                badge(Tone::Warn, "Independent copy is weaker"),
                "A verified backup lies out of the machine's reach, as somebody declared, but it does not show as much as the newest one does.",
            ),
            TrustDomain::SameRootKeyDomain => (self.badge(), "A vault is inside the machine's own trust domain, and no verified backup is known to lie outside it."),
            TrustDomain::Unknown => (badge(Tone::Unknown, "Not shown to be independent"), "No verified backup is known to lie out of the machine's reach."),
            TrustDomain::IndependentCustody => (self.badge(), "A verified backup lies out of the machine's reach, as somebody declared."),
        };
        html! { (badge) " · " (words) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckState {
    Current,
    Stale,
    Failed,
    Unknown,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    WithinMaxAge,
    PastMaxAge,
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
    const fn state(self) -> CheckState {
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

    /// The step did pass, whatever its age.
    const fn passed(self) -> bool {
        matches!(self, Reason::WithinMaxAge | Reason::PastMaxAge | Reason::ClockUnqualified)
    }

    const fn words(self) -> &'static str {
        match self {
            Reason::WithinMaxAge => "recent enough",
            Reason::PastMaxAge => "too long ago",
            Reason::ClockUnqualified => "how long ago is not known",
            Reason::TimeInFuture => "dated in the future",
            Reason::TimeUnknown => "no trusted time",
            Reason::RunFailed => "it failed",
            Reason::OutcomeUnknown => "how it ended is not known",
            Reason::ArchiveDigestMissing => "the run named no archive",
            Reason::ArchiveDigestMismatch => "it was about another archive",
            Reason::VerifierNotIndependent => "checked by nothing independent",
            Reason::CheckPrecedesBackup => "dated before the backup",
            Reason::RestoreTargetNotDisposable => "not restored into a disposable target",
            Reason::RestoreIntegrityUnproven => "the restored data was not checked",
            Reason::RestoreApplicationUnproven => "the application was not checked",
            Reason::NotRecorded => "nothing recorded",
        }
    }
}

/// What can be said of a backup now, worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PostureState {
    Missing,
    Failed,
    Unknown,
    Stale,
    BackupWritten,
    IntegrityVerified,
    DisposableRestoreProven,
}

impl PostureState {
    /// Its name, its colour and what it means. `good`: whether a restore-proven one may be green.
    const fn words(self, good: bool) -> (&'static str, Tone, &'static str) {
        match self {
            PostureState::Missing => ("No backup", Tone::Bad, "No recovery point is recorded."),
            PostureState::Failed => ("Failed", Tone::Bad, "A run, a check or a restore test failed."),
            PostureState::Unknown => ("Not known", Tone::Unknown, "The evidence does not settle it."),
            PostureState::Stale => ("Too old", Tone::Warn, "The evidence is older than you allow."),
            PostureState::BackupWritten => ("Backup written", Tone::Warn, "Not verified, and not shown to restore."),
            PostureState::IntegrityVerified => ("Integrity verified", Tone::Info, "Intact, and not shown to restore."),
            PostureState::DisposableRestoreProven => (
                "Disposable restore proven",
                if good { Tone::Ok } else { Tone::Info },
                "Restored into a disposable target and checked there.",
            ),
        }
    }

    fn badge(self, good: bool) -> Markup {
        let (name, tone, _) = self.words(good);
        badge(tone, name)
    }
}

/// In the writer's own order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Finding {
    ClockUnqualified,
    NoTargets,
    NotIndependentTrustDomain,
    TrustDomainUnknown,
    NoVerifiedRecoveryPoint,
    NoRestoreProvenRecoveryPoint,
    NoIndependentRecoveryPoint,
    LatestUndetermined,
    LatestUnverifiedPriorPointPreserved,
    FailedPointRecorded,
    ArchiveDigestMismatch,
    RestoreWithoutIntegrityVerification,
    HoldPreserved,
    HoldUnknown,
}

impl Finding {
    const fn words(self) -> (&'static str, &'static str) {
        match self {
            Finding::ClockUnqualified => ("clock_unqualified", "There was no trusted clock, so nothing counts as current."),
            Finding::NoTargets => ("no_targets", "The report names no machine at all."),
            Finding::NotIndependentTrustDomain => ("not_independent_trust_domain", "A vault is inside the protected machine's own trust domain."),
            Finding::TrustDomainUnknown => ("trust_domain_unknown", "Who controls a vault is not known, or there is no vault."),
            Finding::NoVerifiedRecoveryPoint => ("no_verified_recovery_point", "No recovery point is verified."),
            Finding::NoRestoreProvenRecoveryPoint => ("no_restore_proven_recovery_point", "No recovery point is proven by a restore."),
            Finding::NoIndependentRecoveryPoint => ("no_independent_recovery_point", "No verified recovery point lies in independent custody."),
            Finding::LatestUndetermined => ("latest_undetermined", "A run has no trusted time, so which one is newest is not known."),
            Finding::LatestUnverifiedPriorPointPreserved => {
                ("latest_unverified_prior_point_preserved", "The newest run is not verified; an earlier verified one is still recorded.")
            }
            Finding::FailedPointRecorded => ("failed_point_recorded", "A run, a check or a restore test failed."),
            Finding::ArchiveDigestMismatch => ("archive_digest_mismatch", "A check or a restore test was about another archive."),
            Finding::RestoreWithoutIntegrityVerification => {
                ("restore_without_integrity_verification", "A restore test passed on an archive no independent check passed on.")
            }
            Finding::HoldPreserved => ("hold_preserved", "A recovery point is under a hold."),
            Finding::HoldUnknown => ("hold_unknown", "Whether a recovery point is under a hold is not known."),
        }
    }
}

// ------------------------------------------------------------------ schema

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultEvidence {
    vault: Sha256Hex,
    writable_by_target: Answer,
    shares_root_key: Answer,
    distinct_custody: Answer,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationEvidence {
    archive: Sha256Hex,
    independent: Answer,
    outcome: Outcome,
    #[serde(deserialize_with = "nullable")]
    at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreEvidence {
    archive: Sha256Hex,
    disposable: Answer,
    integrity: Outcome,
    application: Outcome,
    #[serde(deserialize_with = "nullable")]
    at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PointEvidence {
    vault: Sha256Hex,
    #[serde(deserialize_with = "nullable")]
    archive: Option<Sha256Hex>,
    outcome: Outcome,
    #[serde(deserialize_with = "nullable")]
    written_at: Option<i64>,
    hold: Hold,
    #[serde(deserialize_with = "nullable")]
    verification: Option<VerificationEvidence>,
    #[serde(deserialize_with = "nullable")]
    restore: Option<RestoreEvidence>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct MaxAges {
    backup: i64,
    verification: i64,
    restore: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    state: CheckState,
    reason: Reason,
}

impl From<Reason> for Check {
    fn from(reason: Reason) -> Self {
        Check { state: reason.state(), reason }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
    evidence: VaultEvidence,
    trust_domain: TrustDomain,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Point {
    evidence: PointEvidence,
    written: Check,
    integrity: Check,
    restore: Check,
    assurance: Assurance,
    status: PostureState,
    trust_domain: TrustDomain,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PointReference {
    vault: Sha256Hex,
    #[serde(deserialize_with = "nullable")]
    archive: Option<Sha256Hex>,
    #[serde(deserialize_with = "nullable")]
    written_at: Option<i64>,
    hold: Hold,
    assurance: Assurance,
    status: PostureState,
    trust_domain: TrustDomain,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    target: Sha256Hex,
    latest_status: PostureState,
    trust_domain: TrustDomain,
    /// A list, not a set: a repeated or reordered finding must not pass for the writer's own.
    findings: Vec<Finding>,
    #[serde(deserialize_with = "nullable")]
    latest: Option<PointReference>,
    #[serde(deserialize_with = "nullable")]
    last_verified_recovery_point: Option<PointReference>,
    #[serde(deserialize_with = "nullable")]
    last_restore_proven_recovery_point: Option<PointReference>,
    #[serde(deserialize_with = "nullable")]
    last_independent_recovery_point: Option<PointReference>,
    vaults: Vec<Vault>,
    points: Vec<Point>,
}

/// The report. Unknown members are refused, and one that is absent is refused too.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupPosture {
    schema: String,
    authority: String,
    clock_qualified: bool,
    #[serde(deserialize_with = "nullable")]
    evaluated_at: Option<i64>,
    max_age_s: MaxAges,
    overall_state: PostureState,
    overall_trust_domain: TrustDomain,
    findings: Vec<Finding>,
    targets: Vec<Target>,
    limitations: Vec<String>,
}

// ------------------------------------------------------------------ the conclusions, drawn again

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

impl PointEvidence {
    /// Why evidence about `checked` says nothing about this point.
    fn other_archive(&self, checked: &Sha256Hex) -> Option<Reason> {
        match &self.archive {
            None => Some(Reason::ArchiveDigestMissing),
            Some(archive) if archive != checked => Some(Reason::ArchiveDigestMismatch),
            Some(_) => None,
        }
    }

    /// A check dated before the archive existed was not about this archive.
    fn precedes(&self, check: Option<i64>) -> bool {
        check.zip(self.written_at).is_some_and(|(check, written)| check < written)
    }
}

impl Point {
    /// Good to recover from, as far as the evidence goes.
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

/// The evaluation, with the clock it is made at; `None` when there is no trusted one.
struct Judge {
    now: Option<i64>,
    max_age: MaxAges,
}

impl Judge {
    /// Something passed at `at`: does that still count? Both times are within bounds, so nothing
    /// here overflows.
    fn age(&self, at: Option<i64>, max_age: i64) -> Reason {
        match (at, self.now) {
            (None, _) => Reason::TimeUnknown,
            (Some(_), None) => Reason::ClockUnqualified,
            (Some(at), Some(now)) if at > now + MAX_FUTURE_SKEW_S => Reason::TimeInFuture,
            (Some(at), Some(now)) if now - at > max_age => Reason::PastMaxAge,
            (Some(_), Some(_)) => Reason::WithinMaxAge,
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
        if let Some(why) = p.other_archive(&v.archive) {
            return why;
        }
        match v.outcome {
            Outcome::Failed => Reason::RunFailed,
            Outcome::Unknown => Reason::OutcomeUnknown,
            Outcome::Passed if v.independent != Answer::Yes => Reason::VerifierNotIndependent,
            Outcome::Passed if p.precedes(v.at) => Reason::CheckPrecedesBackup,
            Outcome::Passed => self.age(v.at, self.max_age.verification),
        }
    }

    fn restore(&self, p: &PointEvidence) -> Reason {
        let Some(r) = &p.restore else { return Reason::NotRecorded };
        if let Some(why) = p.other_archive(&r.archive) {
            return why;
        }
        match (r.integrity, r.application) {
            (Outcome::Failed, _) | (_, Outcome::Failed) => Reason::RunFailed,
            (Outcome::Unknown, _) => Reason::RestoreIntegrityUnproven,
            (_, Outcome::Unknown) => Reason::RestoreApplicationUnproven,
            (Outcome::Passed, Outcome::Passed) if r.disposable != Answer::Yes => Reason::RestoreTargetNotDisposable,
            (Outcome::Passed, Outcome::Passed) if p.precedes(r.at) => Reason::CheckPrecedesBackup,
            (Outcome::Passed, Outcome::Passed) => self.age(r.at, self.max_age.restore),
        }
    }

    fn point(&self, evidence: &PointEvidence, trust_domain: TrustDomain) -> Point {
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
        Point {
            evidence: evidence.clone(),
            written: written.into(),
            integrity: integrity.into(),
            restore: restore.into(),
            assurance,
            status,
            trust_domain,
        }
    }

    fn target(&self, t: &Target) -> Target {
        let mut vaults: Vec<Vault> =
            t.vaults.iter().map(|v| Vault { evidence: v.evidence.clone(), trust_domain: v.evidence.trust_domain() }).collect();
        vaults.sort_by(|a, b| a.evidence.vault.cmp(&b.evidence.vault));
        let domains: BTreeMap<&Sha256Hex, TrustDomain> = vaults.iter().map(|v| (&v.evidence.vault, v.trust_domain)).collect();
        let mut points: Vec<Point> = t
            .points
            .iter()
            .map(|p| self.point(&p.evidence, domains.get(&p.evidence.vault).copied().unwrap_or(TrustDomain::Unknown)))
            .collect();
        // Newest first, undated last, then by vault and archive.
        points.sort_by(|a, b| {
            let key = |p: &Point| Reverse(p.evidence.written_at);
            key(a)
                .cmp(&key(b))
                .then_with(|| a.evidence.vault.cmp(&b.evidence.vault))
                .then_with(|| a.evidence.archive.cmp(&b.evidence.archive))
        });

        let undetermined = points.iter().any(|p| p.evidence.written_at.is_none());
        let newest_time = points.first().and_then(|p| p.evidence.written_at);
        // Two runs of the same second: the worse one counts.
        let latest = points.iter().filter(|p| !undetermined && p.evidence.written_at == newest_time).min_by_key(|p| p.status);
        let latest_status = match latest {
            Some(p) => p.status,
            None if undetermined => PostureState::Unknown,
            None => PostureState::Missing,
        };
        let newest = |wanted: &dyn Fn(&Point) -> bool| points.iter().find(|p| p.verified() && wanted(p));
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

        let any_point = |test: &dyn Fn(&Point) -> bool| points.iter().any(test);
        let findings = [
            (Finding::NotIndependentTrustDomain, any_vault(TrustDomain::SameRootKeyDomain)),
            (Finding::TrustDomainUnknown, vaults.is_empty() || any_vault(TrustDomain::Unknown)),
            (Finding::NoVerifiedRecoveryPoint, verified.is_none()),
            (Finding::NoRestoreProvenRecoveryPoint, proven.is_none()),
            (Finding::NoIndependentRecoveryPoint, independent.is_none()),
            (Finding::LatestUndetermined, undetermined),
            (Finding::LatestUnverifiedPriorPointPreserved, verified.is_some() && latest.is_some_and(|p| !p.verified())),
            (Finding::FailedPointRecorded, any_point(&|p| p.status == PostureState::Failed)),
            (Finding::ArchiveDigestMismatch, any_point(&|p| [p.integrity, p.restore].iter().any(|c| c.reason == Reason::ArchiveDigestMismatch))),
            (Finding::RestoreWithoutIntegrityVerification, any_point(&|p| p.restore.reason.passed() && !p.integrity.reason.passed())),
            (Finding::HoldPreserved, any_point(&|p| p.evidence.hold == Hold::Held)),
            (Finding::HoldUnknown, any_point(&|p| p.evidence.hold == Hold::Unknown)),
        ];
        Target {
            target: t.target.clone(),
            latest_status,
            trust_domain,
            findings: findings.into_iter().filter_map(|(f, holds)| holds.then_some(f)).collect(),
            latest: latest.map(Point::reference),
            last_verified_recovery_point: verified.map(Point::reference),
            last_restore_proven_recovery_point: proven.map(Point::reference),
            last_independent_recovery_point: independent.map(Point::reference),
            vaults,
            points,
        }
    }
}

// ------------------------------------------------------------------ checks

fn ensure(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}

fn time_ok(at: Option<i64>) -> bool {
    at.is_none_or(|t| (0..=MAX_TIME_S).contains(&t))
}

impl Target {
    /// The writer's bounds on the facts. The zero digest is a placeholder: two placeholders must
    /// not match each other.
    fn facts_ok(&self) -> bool {
        let mut vaults = BTreeSet::new();
        let mut points = BTreeSet::new();
        !self.target.is_zero()
            && self.vaults.len() <= MAX_VAULTS
            && self.points.len() <= MAX_POINTS
            && self.vaults.iter().all(|v| !v.evidence.vault.is_zero() && vaults.insert(&v.evidence.vault))
            && self.points.iter().all(|p| {
                let p = &p.evidence;
                // One archive in one vault is one point: a second record could hide a failed check.
                let undated_run = if p.archive.is_none() { p.written_at } else { None };
                vaults.contains(&p.vault)
                    && points.insert((&p.vault, &p.archive, undated_run))
                    && time_ok(p.written_at)
                    && !p.archive.as_ref().is_some_and(Sha256Hex::is_zero)
                    && p.verification.as_ref().is_none_or(|v| !v.archive.is_zero() && time_ok(v.at))
                    && p.restore.as_ref().is_none_or(|r| !r.archive.is_zero() && time_ok(r.at))
            })
    }
}

impl BackupPosture {
    /// The targets as the facts have them at `now`.
    fn judged(&self, now: Option<i64>) -> Vec<Target> {
        let judge = Judge { now, max_age: self.max_age_s };
        let mut targets: Vec<Target> = self.targets.iter().map(|t| judge.target(t)).collect();
        targets.sort_by(|a, b| a.target.cmp(&b.target));
        targets
    }

    /// Every rule of the page, or the first refusal.
    fn check(&self) -> Result<()> {
        ensure(self.schema == POSTURE_SCHEMA, UNSUPPORTED)?;
        ensure(self.authority == "none", AUTHORITY)?;
        ensure(self.limitations.iter().map(String::as_str).eq(LIMITATIONS.iter().map(|(code, _)| *code)), UNSUPPORTED)?;
        let ages = [self.max_age_s.backup, self.max_age_s.verification, self.max_age_s.restore];
        let names: BTreeSet<&Sha256Hex> = self.targets.iter().map(|t| &t.target).collect();
        ensure(
            self.targets.len() <= MAX_TARGETS
                && self.targets.iter().map(|t| t.points.len()).sum::<usize>() <= MAX_TOTAL_POINTS
                && names.len() == self.targets.len()
                && self.targets.iter().all(Target::facts_ok)
                && ages.iter().all(|a| (1..=MAX_AGE_LIMIT_S).contains(a))
                && time_ok(self.evaluated_at),
            FORMAT,
        )?;
        ensure(self.clock_qualified == self.evaluated_at.is_some(), CONTRADICTION)?;
        let targets = self.judged(self.evaluated_at);
        let mut findings: BTreeSet<Finding> = targets.iter().flat_map(|t| t.findings.iter().copied()).collect();
        if self.evaluated_at.is_none() {
            findings.insert(Finding::ClockUnqualified);
        }
        if targets.is_empty() {
            findings.insert(Finding::NoTargets);
        }
        ensure(
            self.overall_state == targets.iter().map(|t| t.latest_status).min().unwrap_or(PostureState::Missing)
                && self.overall_trust_domain == targets.iter().map(|t| t.trust_domain).min().unwrap_or(TrustDomain::Unknown)
                && self.findings.iter().eq(&findings)
                && self.targets == targets,
            CONTRADICTION,
        )
    }

    /// When it was evaluated (Unix seconds); `None` when there was no trusted clock.
    pub fn evaluated_at(&self) -> Option<u64> {
        self.evaluated_at.and_then(|at| u64::try_from(at).ok())
    }

    /// Whether evidence that counted when the report was made is too old at `now` (Unix seconds).
    fn aged_by(&self, now: f64) -> bool {
        let Some(made) = self.evaluated_at.filter(|_| now.is_finite()) else { return false };
        let now = now.clamp(0.0, MAX_TIME_S as f64) as i64;
        let later = self.judged(Some(now));
        let checks = |targets: &[Target]| -> Vec<CheckState> {
            targets.iter().flat_map(|t| &t.points).flat_map(|p| [p.written, p.integrity, p.restore]).map(|c| c.state).collect()
        };
        now > made
            && checks(&self.targets).iter().zip(checks(&later)).any(|(then, now)| *then == CheckState::Current && now == CheckState::Stale)
    }
}

/// Strictly parse and check a report.
pub fn parse(bytes: &[u8]) -> Result<BackupPosture> {
    let value = parse_canonical(bytes, &POSTURE_JSON_LIMITS).ok_or(FORMAT)?;
    let posture = BackupPosture::deserialize(value).map_err(|_| FORMAT)?;
    posture.check()?;
    Ok(posture)
}

// ------------------------------------------------------------------ render

/// A digest, short enough to read. It is a name on this page, not evidence.
fn short(digest: &Sha256Hex) -> Markup {
    let text = digest.as_str();
    html! { code { (text.get(..12).unwrap_or_default()) "…" (text.get(60..).unwrap_or_default()) } }
}

fn when(at: Option<i64>) -> String {
    at.map_or_else(|| "time not known".to_owned(), |at| format_time(Some(at as f64)))
}

fn archive(archive: &Option<Sha256Hex>) -> Markup {
    html! { @match archive { Some(a) => (short(a)), None => "no archive" } }
}

fn hold(hold: Hold) -> Markup {
    match hold {
        Hold::None => html! { "No" },
        Hold::Held => badge(Tone::Info, "Held"),
        Hold::Unknown => badge(Tone::Unknown, "Not known"),
    }
}

/// Whether any vault is inside the trust domain of a machine it protects.
fn not_independent(findings: &[Finding]) -> bool {
    findings.contains(&Finding::NotIndependentTrustDomain)
}

impl Target {
    /// A verified copy lies in independent custody, and none there shows as much as the newest run
    /// does. The state is then of one copy and the custody of another: no copy has both.
    fn independent_copy_weaker(&self) -> bool {
        self.trust_domain == TrustDomain::IndependentCustody
            && !self.points.iter().any(|p| p.trust_domain == TrustDomain::IndependentCustody && p.status >= self.latest_status)
    }
}

/// The page, from a checked report, at `now` (Unix seconds). `recent`: whether the report is new
/// enough to be read as what is so (the caller says how old it is).
pub fn render(b: &BackupPosture, now: f64, recent: bool) -> Markup {
    let aged = b.aged_by(now);
    let standing = recent && !aged;
    html! {
        @if not_independent(&b.findings) {
            (notice(Tone::Bad, NOT_INDEPENDENT, "At least one vault is inside the trust domain of the machine it protects: its root, or a key it shares, can write or delete what is there, or nobody else holds it. Whoever takes that machine can take those backups too, and no check on this page shows otherwise."))
        }
        @if aged {
            (notice(Tone::Warn, "Some evidence is too old by now.", "It was within the ages you allow when the report was made, and no longer is."))
        }
        (glance_card(b, standing))
        @for t in &b.targets { (target_card(t, standing)) }
        (card("What this cannot tell", Some("The limits the report states"), html! {
            ul { @for (code, words) in LIMITATIONS { li { (words) " " code.wrap { (code) } } } }
            p.fine { "Read-only. The console does not authenticate who wrote the report, and nothing on this page runs, verifies, restores or deletes a backup." }
            details.fold id="backup-evidence-commands" {
                summary { "How to verify a backup and refresh this report" }
                div.fold-body {
                    p.fine { "Run these operator commands on the manager host (outside the console), then reload this page:" }
                    pre.cmd { code { "spudd verify-backup --snapshot /path/to/backups/snapshots/<snap-id> --full" } }
                    pre.cmd { code { "spudctl backup-evidence-record --backup-dir /path/to/backups --target-id <64-hex-or-label> --vault-id <64-hex-or-label> --writable-by-target yes --shares-root-key yes --distinct-custody no --verified yes --output /var/lib/spudguard-backup-evidence/live-backup.json" } }
                    pre.cmd { code { "spudctl backup-posture-refresh --evidence-dir /var/lib/spudguard-backup-evidence --max-backup-age-secs 93600 --max-verify-age-secs 691200 --max-restore-age-secs 3024000 --output /var/lib/spudguard-reports/backup-posture.json" } }
                    p.fine {
                        "Verifying a backup inside the machine's own key domain records " code { "same_root_key_domain" }
                        " honestly. Reaching stronger vault custody requires a separate vault outside this machine's trust domain plus a disposable restore drill ("
                        code { "spudctl backup-restore-drill" } ")."
                    }
                }
            }
        }))
    }
}

fn findings_list(findings: &[Finding]) -> Markup {
    html! {
        @if !findings.is_empty() {
            h3 { "Findings" }
            ul { @for f in findings { @let (code, words) = f.words(); li { (words) " " code.wrap { (code) } } } }
        }
    }
}

/// The state and the custody, always one under the other: neither alone says you can recover.
fn state_and_custody(state: PostureState, trust: TrustDomain, good: bool, weaker: bool) -> Vec<(&'static str, Markup)> {
    vec![
        ("Newest backup", html! { (state.badge(good)) " · " (state.words(good).2) }),
        ("Vault custody", trust.verdict(weaker)),
    ]
}

/// Whether the newest point may be drawn as good: proven, held independently, and current.
fn newest_good(t: &Target, standing: bool) -> bool {
    standing
        && t.latest.as_ref().is_some_and(|p| {
            p.status == PostureState::DisposableRestoreProven && p.trust_domain == TrustDomain::IndependentCustody
        })
}

fn glance_card(b: &BackupPosture, standing: bool) -> Markup {
    let good = !b.targets.is_empty() && b.targets.iter().all(|t| newest_good(t, standing));
    let days = |s: i64| format!("{} days", (s as f64 / 86_400.0 * 10.0).round() / 10.0);
    let weaker = b.targets.iter().any(Target::independent_copy_weaker);
    let mut rows = state_and_custody(b.overall_state, b.overall_trust_domain, good, weaker);
    rows.extend([
        ("Machines", html! { data.num value=(b.targets.len()) { (b.targets.len()) } }),
        ("Evaluated", match b.evaluated_at {
            Some(at) => html! { (when(Some(at))) },
            None => html! { (badge(Tone::Unknown, "not known")) " There was no trusted clock." },
        }),
        ("Oldest you allow", html! {
            "backup " (days(b.max_age_s.backup)) ", check " (days(b.max_age_s.verification)) ", restore test " (days(b.max_age_s.restore))
        }),
    ]);
    card(TITLE, Some("The worst of every machine. Read the first two lines together."), html! {
        (kv(rows))
        (findings_list(&b.findings))
    })
}

fn target_card(t: &Target, standing: bool) -> Markup {
    let good = newest_good(t, standing);
    let name = t.target.as_str();
    let title = format!("Machine {}…{}", name.get(..12).unwrap_or_default(), name.get(60..).unwrap_or_default());
    let elsewhere = t.trust_domain == TrustDomain::IndependentCustody
        && t.latest.as_ref().is_none_or(|p| p.trust_domain != TrustDomain::IndependentCustody);
    card(&title, None, html! {
        @if not_independent(&t.findings) {
            (notice(Tone::Bad, NOT_INDEPENDENT, "A vault below is inside this machine's own trust domain."))
        }
        (kv(state_and_custody(t.latest_status, t.trust_domain, good, t.independent_copy_weaker())))
        @if elsewhere {
            (notice(Tone::Warn, "The independent copy is not the newest.", "The state above is of the newest run, which is not in independent custody."))
        }
        @if t.findings.contains(&Finding::LatestUnverifiedPriorPointPreserved) {
            (notice(Tone::Warn, "The newest run is not verified.", "The earlier verified recovery point below is still recorded."))
        }
        h3 { "Side by side" }
        table.stack {
            thead { tr { th scope="col" { "Which" } th scope="col" { "Recovery point" } th scope="col" { "Ever shown" } th scope="col" { "When evaluated" } th scope="col" { "Custody" } th scope="col" { "Hold" } } }
            tbody {
                @for (which, point) in [
                    ("Newest run", &t.latest),
                    ("Last verified", &t.last_verified_recovery_point),
                    ("Last restore-proven", &t.last_restore_proven_recovery_point),
                    ("Last in independent custody", &t.last_independent_recovery_point),
                ] {
                    tr {
                        th scope="row" { (which) }
                        @match point {
                            Some(p) => {
                                td data-label="Recovery point" { (archive(&p.archive)) " · " (when(p.written_at)) }
                                td data-label="Ever shown" { (p.assurance.words()) }
                                td data-label="When evaluated" { (p.status.badge(good && t.latest.as_ref() == Some(p))) }
                                td data-label="Custody" { (p.trust_domain.badge()) }
                                td data-label="Hold" { (hold(p.hold)) }
                            }
                            None => { td colspan="5" data-label="Recovery point" {
                                @if t.findings.contains(&Finding::LatestUndetermined) && which == "Newest run" { (badge(Tone::Unknown, "Not known")) } @else { (badge(Tone::Warn, "None")) }
                            } }
                        }
                    }
                }
            }
        }
        @if !t.points.is_empty() {
            h3 { "Every recovery point" }
            table.stack {
                thead { tr { th scope="col" { "Archive, vault" } th scope="col" { "Backup written" } th scope="col" { "Integrity verified" } th scope="col" { "Disposable restore proven" } th scope="col" { "Custody" } th scope="col" { "Hold" } } }
                tbody { @for p in &t.points { (point_row(p, standing)) } }
            }
        }
        h3 { "Vaults" }
        @if t.vaults.is_empty() { p { (badge(Tone::Unknown, "None named")) } }
        ul { @for v in &t.vaults { li {
            (short(&v.evidence.vault)) " · " (v.trust_domain.badge()) ": the machine can write to it: " (v.evidence.writable_by_target.words())
            "; same root key: " (v.evidence.shares_root_key.words()) "; held by somebody else: " (v.evidence.distinct_custody.words())
        } } }
        (findings_list(&t.findings))
    })
}

fn point_row(p: &Point, standing: bool) -> Markup {
    let e = &p.evidence;
    let good = standing && p.trust_domain == TrustDomain::IndependentCustody && p.status == PostureState::DisposableRestoreProven;
    // Whether a step passed and every step before it did too.
    let cell = |check: Check, rung: Assurance, passed: &'static str, at: Option<i64>| {
        let (tone, label) = match check.state {
            _ if check.reason.passed() && p.assurance < rung => (Tone::Warn, "Passed, but not a step before it"),
            CheckState::Current if good && rung == Assurance::DisposableRestoreProven => (Tone::Ok, passed),
            CheckState::Current => (Tone::Info, passed),
            CheckState::Stale => (Tone::Warn, passed),
            CheckState::Unknown if check.reason.passed() => (Tone::Unknown, passed),
            CheckState::Unknown => (Tone::Unknown, "Not known"),
            CheckState::Failed => (Tone::Bad, "Failed"),
            CheckState::Missing => (Tone::Unknown, "No"),
        };
        html! { (badge(tone, label)) ": " (check.reason.words()) @if check.reason != Reason::NotRecorded { " · " (when(at)) } }
    };
    html! { tr {
        td data-label="Archive, vault" { (archive(&e.archive)) " in " (short(&e.vault)) }
        td data-label="Backup written" { (cell(p.written, Assurance::BackupWritten, "Written", e.written_at)) }
        td data-label="Integrity verified" { (cell(p.integrity, Assurance::IntegrityVerified, "Verified", e.verification.as_ref().and_then(|v| v.at))) }
        td data-label="Disposable restore proven" { (cell(p.restore, Assurance::DisposableRestoreProven, "Proven", e.restore.as_ref().and_then(|r| r.at))) }
        td data-label="Custody" { (p.trust_domain.badge()) }
        td data-label="Hold" { (hold(e.hold)) }
    } }
}

#[cfg(test)]
#[path = "backup_posture_tests.rs"]
pub(crate) mod tests;
