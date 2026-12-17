//! `posture-eval`: evaluate an owner `spudguard.posture-pack.declared.v1` pack against an observed
//! `spudguard.posture-pack.snapshot.v1` host snapshot ([`spud_intel::posture_pack`]), and replace
//! the canonical `0600` report the console's `/posture` page shows (`posture_pack_input`).
//!
//! By default the host's `/run/spudguard/timesync.json` marker is required (`time_untrusted`
//! refuses without writing). `--untrusted-clock` permits writing a report using the host clock
//! when no marker is present, and always exits `3` (degraded): it never makes a clock trusted.

use super::{Answer, read_private, when, word};
use crate::error::{CtlError, Result, ensure, rej};
use crate::ops_cli::{Opts, parse};
use serde::Serialize;
use spud_backup::posture::MAX_TIME_S;
use spud_backup::posture_writer::owner_only_member;
use spud_intel::limits::{MAX_PACK_BYTES, MAX_PACK_SNAPSHOT_BYTES};
use spud_intel::posture::Outcome;
use spud_intel::posture_pack::{EvidenceState, HostSnapshot, PosturePack, PostureReport, Sections};
use spud_proto::digest::sha256_hex;
use spud_proto::{Sha256Hex, canonical};
use spud_response::deadline::AuthorityClock;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, check_private_dir, check_private_file, write_private_file_atomic};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "time_untrusted" => {
            "No trusted clock (/run/spudguard/timesync.json). Pass --untrusted-clock only for a degraded (exit 3) evaluation."
        }
        "posture_output_is_input" => "--output must not overwrite --pack or --snapshot.",
        "bad_posture_pack" => "--pack is not a valid spudguard.posture-pack.declared.v1 document.",
        "bad_posture_snapshot" => "--snapshot is not a valid spudguard.posture-pack.snapshot.v1 document.",
        "posture_pack_host_mismatch" => "--pack and --snapshot name different hosts.",
        "secret_bearing_input" => "Input looks secret-bearing and was refused whole.",
        "posture_directory" | "snapshot_directory" => {
            "Every directory on the path must exist, belong to this account (0700), and contain no symbolic links."
        }
        _ => return None,
    })
}

fn plain_abs(o: &Opts, key: &str) -> Result<PathBuf> {
    let raw = o.path(key)?;
    ensure(!raw.components().any(|c| c == Component::ParentDir), "posture_path")?;
    Ok(raw.components().collect())
}

fn check_input_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("input_missing"),
        _ => rej("input_unreadable"),
    })?;
    ensure(!meta.file_type().is_symlink(), "symbolic_path_refused")?;
    owner_only_member(path).map(drop).map_err(|e| rej(e.code()))?;
    read_private(path, max_bytes)
}

fn check_output_target(output: &Path) -> Result<()> {
    let (dir, _) = output.parent().zip(output.file_name()).ok_or_else(|| rej("invalid_path"))?;
    let meta = std::fs::symlink_metadata(dir).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("snapshot_directory"),
        _ => rej("snapshot_directory"),
    })?;
    ensure(!meta.file_type().is_symlink(), "symbolic_path_refused")?;
    check_private_dir(dir).map(drop)?;
    owner_only_member(output).map(drop).map_err(|e| rej(e.code()))?;
    match check_private_file(output, ModeRule::OwnerOnly) {
        Ok(_) | Err(StoreError::Missing) => Ok(()),
        Err(e) => Err(CtlError::from(e)),
    }
}

#[derive(Serialize)]
struct Summary {
    status: &'static str,
    execution: &'static str,
    authority: &'static str,
    pack_id: String,
    host_id: String,
    evaluated_at: i64,
    clock_qualified: bool,
    evidence: EvidenceState,
    outcome: Outcome,
    sections: Sections,
    finding_count: usize,
    findings_omitted: u64,
    report_sha256: Sha256Hex,
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let o = parse(args, &["pack", "snapshot", "output"], &["untrusted-clock", "json"])?;
    let pack_path = plain_abs(&o, "pack")?;
    let snap_path = plain_abs(&o, "snapshot")?;
    let output = plain_abs(&o, "output")?;

    ensure(output != pack_path && output != snap_path, "posture_output_is_input")?;
    check_output_target(&output)?;

    let (now, clock_qualified) = if o.flag("untrusted-clock") {
        let wall = clock
            .read_trusted()
            .ok()
            .map(|t| t.wall_ms.div_euclid(1000))
            .unwrap_or_else(crate::pki::now_unix);
        (wall, false)
    } else {
        let tp = clock.read_trusted().map_err(|e| rej(e.code()))?;
        (tp.wall_ms.div_euclid(1000), true)
    };
    ensure((0..=MAX_TIME_S).contains(&now), "posture_time_range")?;

    let pack_bytes = check_input_file(&pack_path, MAX_PACK_BYTES)?;
    let snap_bytes = check_input_file(&snap_path, MAX_PACK_SNAPSHOT_BYTES)?;

    let pack = PosturePack::parse(&pack_bytes).map_err(|e| rej(e.code()))?;
    let snapshot = HostSnapshot::parse(&snap_bytes).map_err(|e| rej(e.code()))?;
    let report = pack.evaluate(&snapshot, now).map_err(|e| rej(e.code()))?;
    let report_bytes = report.to_canonical_json().map_err(|e| rej(e.code()))?;

    let parsed_back = PostureReport::parse(&report_bytes).map_err(|e| rej(e.code()))?;
    ensure(parsed_back == report, "bad_posture_pack_report")?;

    write_private_file_atomic(&output, &report_bytes)?;

    let clean = clock_qualified
        && report.outcome == Outcome::Pass
        && report.evidence == EvidenceState::Fresh
        && report.findings.is_empty()
        && report.findings_omitted == 0;
    let code = if clean { 0 } else { 3 };

    let summary = Summary {
        status: "evaluated",
        execution: "none",
        authority: "none",
        pack_id: report.pack_id.clone(),
        host_id: report.host_id.clone(),
        evaluated_at: report.evaluated_at,
        clock_qualified,
        evidence: report.evidence,
        outcome: report.outcome,
        sections: report.sections,
        finding_count: report.findings.len(),
        findings_omitted: report.findings_omitted,
        report_sha256: sha256_hex(&report_bytes),
    };
    let json = canonical::to_string_serialize(&summary)?;
    let text = describe(&report, &summary)?;
    Ok(Answer { code, json, text })
}

fn describe(r: &PostureReport, s: &Summary) -> Result<String> {
    let headline = match (s.clock_qualified, r.outcome) {
        (true, Outcome::Pass) => "PASS",
        (false, Outcome::Pass) => "DEGRADED (UNTRUSTED CLOCK)",
        (_, Outcome::Violation) => "VIOLATION",
        (_, Outcome::Unknown) => "UNKNOWN OR STALE",
    };
    let mut out = format!("POSTURE EVALUATED: {headline}\n");
    out.push_str(&format!(
        "host: {} | pack: {} | outcome: {} | evidence: {}\n",
        r.host_id,
        r.pack_id,
        word(r.outcome)?,
        word(r.evidence)?
    ));
    if !s.clock_qualified {
        out.push_str("WARNING: evaluated with --untrusted-clock; exit code is degraded (3).\n");
    }
    out.push_str(&format!("Evaluated: {}\n", when(r.evaluated_at)));
    out.push_str(&format!(
        "Sections: listeners={}, management_paths={}, configs={}, containers={}, backup={}\n",
        word(r.sections.listeners)?,
        word(r.sections.management_paths)?,
        word(r.sections.configs)?,
        word(r.sections.containers)?,
        word(r.sections.backup)?
    ));
    out.push_str(&format!("Findings: {} (omitted {})\n", r.findings.len(), r.findings_omitted));
    for f in &r.findings {
        out.push_str(&format!("  [{}] {} {}\n", word(f.severity)?, word(f.code)?, f.subject));
    }
    out.push_str(&format!("Report replaced, sha256 {}\n", s.report_sha256));
    out.push_str("Offline: advice only (authority none); nothing was probed, signed or changed.");
    Ok(out)
}
