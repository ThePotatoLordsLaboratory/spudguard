//! `backup-posture-refresh`: judge the recorded evidence again, and replace the snapshot the
//! console's `/backups/posture` page shows ([`spud_backup::posture_writer`]). For a timer.
//!
//! The exit code answers another question than `backup-posture-check`'s. There, 4 is about
//! custody; here 3 is for what nobody should rely on, custody included, and 4 for what was good
//! and needs doing again.

use super::backup_posture::{Verdict, max_ages, verdict, words};
use super::{Answer, replaced_file, word};
use crate::error::{Result, ensure, rej};
use crate::ops_cli::parse;
use serde::Serialize;
use spud_backup::posture::{
    Assurance, BackupPosture, EvaluationClock, Finding, PostureState, TargetPosture, TrustDomain,
};
use spud_backup::posture_writer::{EvidenceSource, refresh_posture_snapshot};
use spud_proto::digest::sha256_hex;
use spud_proto::{Sha256Hex, canonical};
use spud_response::deadline::AuthorityClock;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// One target, or all of them, best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Standing {
    /// What `backup-posture-check` answers 0 to.
    Proven,
    /// A verified copy in independent custody, and something short of the above: too old, or not
    /// restore-proven.
    Degraded,
    /// Failed, missing or unknown, or nothing verified in independent custody.
    NotProven,
}

impl Standing {
    fn exit_code(self) -> u8 {
        match self {
            Standing::Proven => 0,
            Standing::Degraded => 4,
            Standing::NotProven => 3,
        }
    }

    fn headline(self) -> &'static str {
        match self {
            Standing::Proven => "RESTORE-PROVEN AND INDEPENDENT",
            Standing::Degraded => "STALE OR DEGRADED",
            Standing::NotProven => "NOT PROVEN, OR NOT INDEPENDENT",
        }
    }
}

/// Is there a copy in independent custody that was verified, and that nothing speaks against now?
fn independent_copy(t: &TargetPosture) -> bool {
    t.points.iter().any(|p| {
        p.trust_domain == TrustDomain::IndependentCustody
            && p.assurance >= Assurance::IntegrityVerified
            && p.status >= PostureState::Stale
    })
}

fn standing(t: &TargetPosture) -> Standing {
    if verdict(t) == Verdict::Good {
        Standing::Proven
    } else if t.latest_status >= PostureState::Stale && independent_copy(t) {
        Standing::Degraded
    } else {
        Standing::NotProven
    }
}

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "posture_output_is_evidence" => "--output must lie outside --evidence-dir.",
        "posture_evidence_name" => "--evidence-dir holds something that is not a .json file.",
        "posture_evidence_missing" => "--evidence-dir holds no evidence.",
        "posture_evidence_not_canonical" => "An evidence file was edited, or ends in a newline.",
        "posture_custody_conflict" => "Two evidence files disagree about who controls a vault.",
        "posture_directory" => "A directory is missing, not owner-only, or reached through a symbolic link.",
        _ => return None,
    })
}

/// The `--json` answer. The report itself is the snapshot.
#[derive(Serialize)]
struct Summary<'a> {
    status: &'static str,
    execution: &'static str,
    result: Standing,
    overall_state: PostureState,
    overall_trust_domain: TrustDomain,
    clock_qualified: bool,
    findings: &'a BTreeSet<Finding>,
    targets: usize,
    targets_not_proven: usize,
    targets_degraded: usize,
    snapshot_sha256: Sha256Hex,
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let values = ["evidence-dir", "max-backup-age-secs", "max-verify-age-secs", "max-restore-age-secs", "output"];
    let o = parse(args, &values, &["untrusted-clock", "json"])?;
    let max_age = max_ages(&o)?;
    // Without a trailing slash, which would make `lstat` follow a link.
    let evidence: PathBuf = o.path("evidence-dir")?.components().collect();
    let output = replaced_file(&o)?;
    // The writer refuses the directory itself. Below it is no better.
    ensure(!output.starts_with(&evidence), "posture_output_is_evidence")?;
    let now = if o.flag("untrusted-clock") { None } else { clock.read_trusted().ok() };
    let evaluation =
        now.map_or(EvaluationClock::Unqualified, |t| EvaluationClock::Qualified(t.wall_ms.div_euclid(1000)));
    let report = refresh_posture_snapshot(EvidenceSource::Directory(&evidence), &output, max_age, evaluation)
        .map_err(|e| rej(e.code()))?;

    let all: Vec<Standing> = report.targets().iter().map(standing).collect();
    let result = all.iter().copied().max().unwrap_or(Standing::NotProven);
    let summary = Summary {
        status: "refreshed",
        execution: "none",
        result,
        overall_state: report.overall_state(),
        overall_trust_domain: report.overall_trust_domain(),
        clock_qualified: report.clock_qualified(),
        findings: report.findings(),
        targets: all.len(),
        targets_not_proven: all.iter().filter(|s| **s == Standing::NotProven).count(),
        targets_degraded: all.iter().filter(|s| **s == Standing::Degraded).count(),
        snapshot_sha256: sha256_hex(report.to_canonical_json().map_err(|e| rej(e.code()))?.as_bytes()),
    };
    let json = canonical::to_string_serialize(&summary)?;
    Ok(Answer { code: result.exit_code(), json, text: describe(&report, &summary)? })
}

fn describe(r: &BackupPosture, s: &Summary<'_>) -> Result<String> {
    let mut out = format!("BACKUP POSTURE REFRESHED: {}\n", s.result.headline());
    out.push_str(&format!(
        "overall_state: {} | overall_trust_domain: {}\n",
        word(s.overall_state)?,
        word(s.overall_trust_domain)?
    ));
    if !s.clock_qualified {
        out.push_str("WARNING: evaluated without a trusted clock, so nothing counts as current.\n");
    }
    out.push_str(&format!("Findings: {}\n", words(s.findings)?));
    for t in r.targets() {
        out.push_str(&format!(
            "  {} {} (latest {}, custody {})\n",
            word(standing(t))?,
            t.target,
            word(t.latest_status)?,
            word(t.trust_domain)?
        ));
    }
    out.push_str(&format!("Snapshot replaced, sha256 {}\n", s.snapshot_sha256));
    out.push_str("Offline: evidence and custody are as declared, and no backup was read, restored or changed.");
    Ok(out)
}
