//! `backup-posture-check`: what does the recorded evidence support about the backups
//! ([`spud_backup::posture`])?
//!
//! The report has two overall answers, and neither implies the other. Its state is that of the
//! newest backups; its custody is that of any verified one. A restore-proven backup in a vault
//! the target's own root can rewrite, beside an old copy in an independent vault, therefore reads
//! `disposable_restore_proven` and `independent_custody` at once. [`verdict`] does not accept
//! that: exit 0 needs an independent copy that is itself restore-proven and current.

use super::{Answer, SNAPSHOT_NOTE, read_private, when, word, write_snapshot};
use crate::error::{Result, rej};
use crate::ops_cli::{Opts, parse};
use serde::Serialize;
use spud_backup::posture::{
    self, BackupEvidence, BackupPosture, EvaluationClock, Finding, LIMITATIONS, MAX_EVIDENCE_BYTES, MaxAges,
    PointReference, PostureState, TargetPosture, TrustDomain,
};
use spud_response::deadline::AuthorityClock;

/// One target, best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Verdict {
    /// The latest backup is restore-proven, and so is one in independent custody. All current.
    Good,
    /// The latest backup is verified or better, and nothing outside the target's own trust domain
    /// shows as much.
    NotIndependent,
    /// Anything else.
    NotProven,
}

impl Verdict {
    fn exit_code(self) -> u8 {
        match self {
            Verdict::Good => 0,
            Verdict::NotIndependent => 4,
            Verdict::NotProven => 3,
        }
    }

    fn words(self) -> &'static str {
        match self {
            Verdict::Good => "restore-proven, current, and independent",
            Verdict::NotIndependent => "NOT INDEPENDENT: good only inside the target's own trust domain",
            Verdict::NotProven => "NOT PROVEN",
        }
    }
}

/// Is there a copy in independent custody that shows at least this much now?
fn independent(t: &TargetPosture, rung: PostureState) -> bool {
    t.points.iter().any(|p| p.trust_domain == TrustDomain::IndependentCustody && p.status >= rung)
}

pub(super) fn verdict(t: &TargetPosture) -> Verdict {
    let Some(latest) = &t.latest else { return Verdict::NotProven };
    if t.latest_status < PostureState::IntegrityVerified {
        Verdict::NotProven
    } else if independent(t, t.latest_status) {
        if t.latest_status == PostureState::DisposableRestoreProven { Verdict::Good } else { Verdict::NotProven }
    } else if latest.trust_domain == TrustDomain::SameRootKeyDomain {
        Verdict::NotIndependent
    } else {
        Verdict::NotProven
    }
}

/// Whole seconds in plain digits. The range is the evaluation's to judge.
fn age(o: &Opts, name: &str) -> Result<i64> {
    let text = o.opt(name).ok_or_else(|| rej("invalid_arguments"))?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(rej("posture_max_age"));
    }
    text.parse().map_err(|_| rej("posture_max_age"))
}

/// The three limits: all required.
pub(super) fn max_ages(o: &Opts) -> Result<MaxAges> {
    Ok(MaxAges {
        backup: age(o, "max-backup-age-secs")?,
        verification: age(o, "max-verify-age-secs")?,
        restore: age(o, "max-restore-age-secs")?,
    })
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let values = ["input", "max-backup-age-secs", "max-verify-age-secs", "max-restore-age-secs", "output-snapshot"];
    let o = parse(args, &values, &["json"])?;
    let max_age = max_ages(&o)?;
    let bytes = read_private(&o.path("input")?, MAX_EVIDENCE_BYTES)?;
    let evidence = BackupEvidence::parse(&bytes).map_err(|e| rej(e.code()))?;
    let now = clock.read_trusted().ok().map(|t| t.wall_ms.div_euclid(1000));
    let evaluation = now.map_or(EvaluationClock::Unqualified, EvaluationClock::Qualified);
    let report = posture::evaluate(&evidence, max_age, evaluation).map_err(|e| rej(e.code()))?;
    let json = report.to_canonical_json().map_err(|e| rej(e.code()))?;
    // What a reader of the snapshot will do: no answer it would refuse leaves here.
    BackupPosture::parse(json.as_bytes()).map_err(|e| rej(e.code()))?;
    let worst = report.targets().iter().map(verdict).max().unwrap_or(Verdict::NotProven);
    let mut text = describe(&report, worst, max_age, now)?;
    if write_snapshot(&o, json.as_bytes())? {
        text.push_str(SNAPSHOT_NOTE);
    }
    text.push_str("Offline check: no backup was read, written, verified, restored or deleted.");
    Ok(Answer { code: worst.exit_code(), json, text })
}

pub(super) fn words(of: impl IntoIterator<Item = impl Serialize>) -> Result<String> {
    let all: Vec<String> = of.into_iter().map(word).collect::<Result<_>>()?;
    Ok(if all.is_empty() { "none".to_owned() } else { all.join(", ") })
}

fn headline(worst: Verdict, state: PostureState) -> &'static str {
    match (worst, state) {
        (Verdict::Good, _) => {
            "RESTORE-PROVEN AND INDEPENDENT\nEvery target's newest backup is restore-proven, and so is a copy its own root key cannot reach. All within the limits given.\n"
        }
        (Verdict::NotIndependent, _) => {
            "NOT INDEPENDENT\nThe newest backups pass, but at least one target has nothing as good outside its own trust domain.\n"
        }
        (_, PostureState::Missing) => "MISSING\nAt least one target has no backup on record, or no target is named.\n",
        (_, PostureState::Failed) => "FAILED\nAt least one target's newest backup, check or restore test failed.\n",
        (_, PostureState::Unknown) => {
            "UNKNOWN\nThe evidence does not settle what at least one target's newest backup is.\n"
        }
        (_, PostureState::Stale) => "STALE\nAt least one target's newest evidence is older than the limits given.\n",
        (_, PostureState::BackupWritten) => {
            "WRITTEN, NOT VERIFIED\nA job ran. Nothing shows that what it wrote is intact or can be restored.\n"
        }
        (_, PostureState::IntegrityVerified) => {
            "VERIFIED, NOT RESTORE-PROVEN\nThe archives are intact. Nothing shows that all of them can be restored.\n"
        }
        (_, PostureState::DisposableRestoreProven) => {
            "RESTORE-PROVEN, CUSTODY NOT SHOWN\nAt least one target's newest backup is in a vault whose custody is not known.\n"
        }
    }
}

fn describe(r: &BackupPosture, worst: Verdict, max_age: MaxAges, now: Option<i64>) -> Result<String> {
    let mut out = format!("BACKUP POSTURE: {}", headline(worst, r.overall_state()));
    out.push_str(&format!(
        "overall_state: {} | overall_trust_domain: {}\n",
        word(r.overall_state())?,
        word(r.overall_trust_domain())?
    ));
    if r.findings().contains(&Finding::NotIndependentTrustDomain) {
        out.push_str(
            "WARNING: not_independent_trust_domain\n  \
             A vault below is inside its target's own trust domain: whoever has that root key can rewrite the\n  \
             backups and their hashes. A restore test that passed does not change that.\n",
        );
    }
    if r.findings().contains(&Finding::TrustDomainUnknown) {
        out.push_str("WARNING: trust_domain_unknown\n  Unknown custody is not independent custody.\n");
    }
    out.push_str(&match now {
        Some(at) => format!("Evaluated: {}\n", when(at)),
        None => "Evaluated: without a trusted clock on this host, so nothing counts as current.\n".to_owned(),
    });
    out.push_str(&format!(
        "Oldest accepted, as given: backup {} s, verification {} s, restore test {} s\n",
        max_age.backup, max_age.verification, max_age.restore
    ));
    out.push_str(&format!("Findings: {}\nTargets: {}\n", words(r.findings())?, r.targets().len()));
    for t in r.targets() {
        out.push_str(&target(t)?);
    }
    out.push_str("Limitations:\n");
    for l in LIMITATIONS {
        out.push_str(&format!("  {l}\n"));
    }
    Ok(out)
}

fn target(t: &TargetPosture) -> Result<String> {
    let found = verdict(t);
    let mut out = format!("Target {}\n  {}\n", t.target, found.words());
    out.push_str(&format!("  latest_status: {} | trust_domain: {}\n", word(t.latest_status)?, word(t.trust_domain)?));
    if found == Verdict::NotIndependent && t.trust_domain == TrustDomain::IndependentCustody {
        out.push_str("  WARNING: there is an independent copy, but it does not show as much now as the latest one.\n");
    }
    let undetermined = t.findings.contains(&Finding::LatestUndetermined);
    let no_latest = if undetermined { "not known: a run without a trusted time is recorded" } else { "NONE" };
    for (name, at, absent) in [
        ("latest", &t.latest, no_latest),
        ("last verified", &t.last_verified_recovery_point, "NONE"),
        ("last restore-proven", &t.last_restore_proven_recovery_point, "NONE"),
        ("last independent", &t.last_independent_recovery_point, "NONE"),
    ] {
        out.push_str(&format!("  {name}: {}\n", at.as_ref().map_or_else(|| Ok(absent.to_owned()), point)?));
    }
    out.push_str(&format!("  findings: {}\n", words(&t.findings)?));
    Ok(out)
}

fn point(p: &PointReference) -> Result<String> {
    let written = p.written_at.map_or_else(|| "at a time not known".to_owned(), when);
    let archive = p.archive.as_ref().map_or_else(|| "not recorded".to_owned(), ToString::to_string);
    Ok(format!(
        "written {written}\n    status now: {} | shown: {} | trust_domain: {} | hold: {}\n    archive {archive}\n    vault   {}",
        word(p.status)?,
        word(p.assurance)?,
        word(p.trust_domain)?,
        word(p.hold)?,
        p.vault
    ))
}
