//! `backup-evidence-record`: turn a real `spudd backup-live` output directory (`last-backup.json`
//! and `snapshots/<snapshot>/manifest.json`) into canonical `spudguard.backup-evidence.v1`
//! evidence for `backup-posture-refresh`, without mutating the backup.
//!
//! Custody is never assumed or defaulted: `--writable-by-target`, `--shares-root-key` and
//! `--distinct-custody` are all mandatory. Target and vault identities are distinct from
//! `backup-restore-drill`'s unstated placeholders so drill evidence and live-backup evidence can
//! either coexist cleanly in `--evidence-dir` or merge via `--restore-evidence`.

use super::restore_drill::{UNSTATED_TARGET, UNSTATED_VAULT};
use super::{Answer, read_private, when, word};
use crate::error::{CtlError, Result, ensure, rej};
use crate::ops_cli::{Opts, parse_bounded};
use serde::{Deserialize, Serialize};
use spud_backup::posture::{
    Answer as PostureAnswer, BackupEvidence, BackupPosture, EVIDENCE_SCHEMA, EvaluationClock, Hold,
    MAX_EVIDENCE_BYTES, MAX_TIME_S, MaxAges, Outcome, PointEvidence, RestoreEvidence, TargetEvidence, TrustDomain,
    VaultEvidence, VerificationEvidence,
};
use spud_backup::posture_writer::{EvidenceSource, collect_and_evaluate_posture, owner_only_dir, owner_only_member};
use spud_proto::digest::sha256_hex;
use spud_proto::strict::Limits;
use spud_proto::{Sha256Hex, canonical};
use spud_response::deadline::AuthorityClock;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, check_private_dir, check_private_file, read_private_file_bounded, write_private_file_atomic};
use spudd::live_backup::{Counts, LAST_BACKUP_FILE, LAST_BACKUP_SCHEMA, MANIFEST_FILE, SNAPSHOTS_DIR, read_manifest};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

const MAX_ARGS_TAIL: usize = 21;
const MAX_LAST_BACKUP_BYTES: u64 = 16 * 1024;
const VALIDATION_AGE_SECS: i64 = 86_400;

const LAST_LIMITS: Limits = Limits {
    max_bytes: 16 * 1024,
    max_depth: 6,
    max_string_bytes: 256,
    max_container_items: 64,
    max_total_values: 256,
    allow_floats: false,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictLastBackup {
    schema: String,
    snapshot: String,
    created: i64,
    written_at: i64,
    #[serde(rename = "counts")]
    _counts: Counts,
    #[serde(rename = "parts_copied")]
    _parts_copied: u64,
    #[serde(rename = "parts_reused")]
    _parts_reused: u64,
    #[serde(rename = "bytes_copied")]
    _bytes_copied: u64,
    #[serde(rename = "hold_ms")]
    _hold_ms: u64,
    #[serde(rename = "hold_attempts")]
    _hold_attempts: u64,
    #[serde(rename = "pre_copy_ms")]
    _pre_copy_ms: u64,
    #[serde(rename = "pre_copy_restarts")]
    _pre_copy_restarts: u64,
    #[serde(rename = "copied_in_hold")]
    _copied_in_hold: Vec<String>,
}

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "missing_custody_flags" => {
            "--writable-by-target, --shares-root-key and --distinct-custody are all required (yes|no|unknown)."
        }
        "invalid_custody_flag" => "Each custody flag must be yes, no or unknown.",
        "invalid_verification_flag" => {
            "--verified and --verified-independent take yes, no or unknown (--verified-independent yes requires verification)."
        }
        "backup_dir_missing" | "posture_directory" => {
            "--backup-dir and output parents must be existing owner-only (0700) directories without symbolic links."
        }
        "last_backup_missing" => "--backup-dir holds no last-backup.json marker.",
        "backup_snapshot_missing" => "The snapshot directory named in last-backup.json is missing.",
        "backup_manifest_missing" => "snapshots/<snapshot>/manifest.json is missing.",
        "backup_manifest_digest" => "snapshots/<snapshot>/manifest.json failed its digest check.",
        "backup_manifest_mismatch" => "last-backup.json and snapshots/<snapshot>/manifest.json do not agree.",
        "evidence_in_backup_directory" => "--output must lie outside --backup-dir.",
        "restore_evidence_archive_mismatch" => "--restore-evidence holds no restore record for this archive digest.",
        _ => return None,
    })
}

fn plain_abs(o: &Opts, key: &str) -> Result<PathBuf> {
    let raw = o.path(key)?;
    ensure(!raw.components().any(|c| c == Component::ParentDir), "posture_path")?;
    Ok(raw.components().collect())
}

fn valid_label(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn resolve_id(
    id_opt: Option<&str>,
    digest_opt: Option<&str>,
    unstated: &[u8],
    bad_id: &'static str,
    bad_digest: &'static str,
    unstated_code: &'static str,
) -> Result<Sha256Hex> {
    let resolved = match (id_opt, digest_opt) {
        (None, Some(hex_str)) => Sha256Hex::parse(hex_str).map_err(|_| rej(bad_digest))?,
        (Some(id_or_hex), None) => {
            if id_or_hex.len() == 64 && id_or_hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                Sha256Hex::parse(id_or_hex).map_err(|_| rej(bad_id))?
            } else {
                ensure(valid_label(id_or_hex), bad_id)?;
                ensure(id_or_hex.as_bytes() != unstated, unstated_code)?;
                sha256_hex(id_or_hex.as_bytes())
            }
        }
        (Some(_), Some(_)) | (None, None) => return Err(rej("invalid_arguments")),
    };
    ensure(!resolved.is_zero(), "posture_digest_zero")?;
    ensure(resolved != sha256_hex(unstated), unstated_code)?;
    Ok(resolved)
}

fn parse_answer(raw: &str, code: &'static str) -> Result<PostureAnswer> {
    match raw {
        "yes" => Ok(PostureAnswer::Yes),
        "no" => Ok(PostureAnswer::No),
        "unknown" => Ok(PostureAnswer::Unknown),
        _ => Err(rej(code)),
    }
}

fn plain_snapshot_name(name: &str) -> bool {
    name.starts_with("snap-")
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_private_subdir(path: &Path, missing_code: &'static str) -> Result<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej(missing_code),
        _ => rej("input_unreadable"),
    })?;
    ensure(!meta.file_type().is_symlink(), "symbolic_path_refused")?;
    owner_only_dir(path).map(drop).map_err(|e| rej(e.code()))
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

fn extract_unique_restore(
    path: &Path,
    output: &Path,
    archive: &Sha256Hex,
) -> Result<(Option<VerificationEvidence>, RestoreEvidence)> {
    ensure(path != output, "restore_evidence_is_output")?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("input_missing"),
        _ => rej("input_unreadable"),
    })?;
    ensure(!meta.file_type().is_symlink(), "symbolic_path_refused")?;
    owner_only_member(path).map(drop).map_err(|e| rej(e.code()))?;
    let bytes = read_private(path, MAX_EVIDENCE_BYTES)?;
    let doc = BackupEvidence::parse(&bytes).map_err(|e| rej(e.code()))?;
    ensure(canonical::to_string_serialize(&doc)?.as_bytes() == bytes.as_slice(), "posture_evidence_not_canonical")?;

    let mut matches: Vec<(Option<VerificationEvidence>, RestoreEvidence)> = Vec::new();
    for target in doc.targets {
        for point in target.points {
            if point.archive.as_ref() != Some(archive) {
                continue;
            }
            if let Some(restore) = point.restore
                && &restore.archive == archive
            {
                let verif = point.verification.filter(|v| &v.archive == archive);
                let pair = (verif, restore);
                if !matches.contains(&pair) {
                    matches.push(pair);
                }
            }
        }
    }
    ensure(!matches.is_empty(), "restore_evidence_archive_mismatch")?;
    ensure(matches.len() == 1, "restore_evidence_conflict")?;
    matches.into_iter().next().ok_or_else(|| rej("restore_evidence_archive_mismatch"))
}

#[derive(Serialize)]
struct Summary {
    status: &'static str,
    execution: &'static str,
    snapshot: String,
    archive: Sha256Hex,
    target: Sha256Hex,
    vault: Sha256Hex,
    trust_domain: TrustDomain,
    clock_qualified: bool,
    written_at: Option<i64>,
    verification: &'static str,
    restore_attested: bool,
    evidence_sha256: Sha256Hex,
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let values = [
        "backup-dir",
        "target-id",
        "target-digest",
        "vault-id",
        "vault-digest",
        "writable-by-target",
        "shares-root-key",
        "distinct-custody",
        "verified",
        "verified-independent",
        "restore-evidence",
        "output",
    ];
    let o = parse_bounded(args, &values, &["json"], MAX_ARGS_TAIL)?;
    let backup_dir = plain_abs(&o, "backup-dir")?;
    let output = plain_abs(&o, "output")?;
    let target = resolve_id(
        o.opt("target-id"),
        o.opt("target-digest"),
        UNSTATED_TARGET,
        "invalid_target_id",
        "invalid_target_digest",
        "posture_target_unstated",
    )?;
    let vault = resolve_id(
        o.opt("vault-id"),
        o.opt("vault-digest"),
        UNSTATED_VAULT,
        "invalid_vault_id",
        "invalid_vault_digest",
        "posture_vault_unstated",
    )?;

    let (Some(w_raw), Some(s_raw), Some(d_raw)) =
        (o.opt("writable-by-target"), o.opt("shares-root-key"), o.opt("distinct-custody"))
    else {
        return Err(rej("missing_custody_flags"));
    };
    let writable_by_target = parse_answer(w_raw, "invalid_custody_flag")?;
    let shares_root_key = parse_answer(s_raw, "invalid_custody_flag")?;
    let distinct_custody = parse_answer(d_raw, "invalid_custody_flag")?;

    let verified =
        o.opt("verified").map_or(Ok(PostureAnswer::Unknown), |s| parse_answer(s, "invalid_verification_flag"))?;
    let verified_independent = o
        .opt("verified-independent")
        .map_or(Ok(PostureAnswer::No), |s| parse_answer(s, "invalid_verification_flag"))?;

    check_private_subdir(&backup_dir, "backup_dir_missing")?;
    ensure(!output.starts_with(&backup_dir), "evidence_in_backup_directory")?;
    check_output_target(&output)?;

    let last_path = backup_dir.join(LAST_BACKUP_FILE);
    let last_bytes =
        read_private_file_bounded(&last_path, MAX_LAST_BACKUP_BYTES, ModeRule::OwnerOnly).map_err(|e| match e {
            StoreError::Missing => rej("last_backup_missing"),
            other => CtlError::from(other),
        })?;
    let last: StrictLastBackup = spud_proto::from_slice(&last_bytes, &LAST_LIMITS)?;
    ensure(last.schema == LAST_BACKUP_SCHEMA, "last_backup_schema")?;
    ensure(plain_snapshot_name(&last.snapshot), "backup_snapshot_name")?;
    ensure(
        (0..=MAX_TIME_S).contains(&last.created)
            && (0..=MAX_TIME_S).contains(&last.written_at)
            && last.created <= last.written_at,
        "posture_time_range",
    )?;

    let snapshots_dir = backup_dir.join(SNAPSHOTS_DIR);
    check_private_subdir(&snapshots_dir, "backup_snapshot_missing")?;
    let snapshot_dir = snapshots_dir.join(&last.snapshot);
    check_private_subdir(&snapshot_dir, "backup_snapshot_missing")?;

    let manifest_path = snapshot_dir.join(MANIFEST_FILE);
    let manifest_meta = std::fs::symlink_metadata(&manifest_path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("backup_manifest_missing"),
        _ => rej("input_unreadable"),
    })?;
    ensure(!manifest_meta.file_type().is_symlink(), "symbolic_path_refused")?;
    let manifest = read_manifest(&snapshot_dir).map_err(|e| rej(e.code()))?;
    let archive = Sha256Hex::parse(&manifest.digest).map_err(|_| rej("backup_manifest_digest"))?;
    ensure(!archive.is_zero(), "posture_digest_zero")?;
    ensure(last.created == manifest.created, "backup_manifest_mismatch")?;

    let now = clock.read_trusted().ok().map(|t| t.wall_ms.div_euclid(1000));
    if let Some(now_s) = now {
        ensure((0..=MAX_TIME_S).contains(&now_s), "posture_time_range")?;
        ensure(
            last.written_at <= now_s.saturating_add(spud_backup::posture::MAX_FUTURE_SKEW_S),
            "backup_time_in_future",
        )?;
    }
    let written_at = now.map(|_| last.written_at);

    let restore_pair = match o.opt("restore-evidence") {
        Some(_) => {
            let restore_path = plain_abs(&o, "restore-evidence")?;
            Some(extract_unique_restore(&restore_path, &output, &archive)?)
        }
        None => None,
    };
    let (drill_verif, restore) = match restore_pair {
        Some((v, r)) => (v, Some(r)),
        None => (None, None),
    };

    if verified == PostureAnswer::Unknown
        && drill_verif.is_none()
        && verified_independent == PostureAnswer::Yes
    {
        return Err(rej("invalid_verification_flag"));
    }

    let verify_at = now.map(|n| n.max(last.written_at));
    let (verification, verification_label) = match verified {
        PostureAnswer::Yes => (
            Some(VerificationEvidence {
                archive: archive.clone(),
                independent: verified_independent,
                outcome: Outcome::Passed,
                at: verify_at,
            }),
            if verified_independent == PostureAnswer::Yes { "passed_independent" } else { "passed_not_independent" },
        ),
        PostureAnswer::No => (
            Some(VerificationEvidence {
                archive: archive.clone(),
                independent: verified_independent,
                outcome: Outcome::Failed,
                at: verify_at,
            }),
            "failed",
        ),
        PostureAnswer::Unknown => match drill_verif {
            Some(mut dv) => {
                dv.independent = verified_independent;
                let label = match (dv.outcome, dv.independent) {
                    (Outcome::Passed, PostureAnswer::Yes) => "passed_independent",
                    (Outcome::Passed, _) => "passed_not_independent",
                    (Outcome::Failed, _) => "failed",
                    (Outcome::Unknown, _) => "unknown",
                };
                (Some(dv), label)
            }
            None => (None, "not_recorded"),
        },
    };

    let vault_evidence =
        VaultEvidence { vault: vault.clone(), writable_by_target, shares_root_key, distinct_custody };
    let point = PointEvidence {
        vault: vault.clone(),
        archive: Some(archive.clone()),
        outcome: Outcome::Passed,
        written_at,
        hold: Hold::None,
        verification,
        restore,
    };
    let evidence = BackupEvidence {
        schema: EVIDENCE_SCHEMA.to_owned(),
        targets: vec![TargetEvidence {
            target: target.clone(),
            vaults: vec![vault_evidence],
            points: vec![point],
        }],
    };
    let canonical_json = spud_proto::canonical(&evidence)?;
    let parsed_back = BackupEvidence::parse(canonical_json.as_bytes()).map_err(|e| rej(e.code()))?;
    ensure(parsed_back == evidence, "posture_contradiction")?;

    write_private_file_atomic(&output, canonical_json.as_bytes())?;

    let eval_clock = now.map_or(EvaluationClock::Unqualified, EvaluationClock::Qualified);
    let ages = MaxAges {
        backup: VALIDATION_AGE_SECS,
        verification: VALIDATION_AGE_SECS,
        restore: VALIDATION_AGE_SECS,
    };
    let posture = collect_and_evaluate_posture(EvidenceSource::Files(std::slice::from_ref(&output)), ages, eval_clock)
        .map_err(|e| rej(e.code()))?;
    let posture_bytes = posture.to_canonical_json().map_err(|e| rej(e.code()))?;
    BackupPosture::parse(posture_bytes.as_bytes()).map_err(|e| rej(e.code()))?;
    let trust_domain = posture
        .targets()
        .first()
        .and_then(|t| t.vaults.first())
        .map_or(TrustDomain::Unknown, |v| v.trust_domain);

    let summary = Summary {
        status: "recorded",
        execution: "none",
        snapshot: last.snapshot,
        archive,
        target,
        vault,
        trust_domain,
        clock_qualified: now.is_some(),
        written_at,
        verification: verification_label,
        restore_attested: evidence.targets.first().and_then(|t| t.points.first()).is_some_and(|p| {
            p.restore.as_ref().is_some_and(|r| {
                r.disposable == PostureAnswer::Yes
                    && r.integrity == Outcome::Passed
                    && r.application == Outcome::Passed
            })
        }),
        evidence_sha256: sha256_hex(canonical_json.as_bytes()),
    };
    let json = canonical::to_string_serialize(&summary)?;
    let text = describe(&summary)?;
    Ok(Answer { code: 0, json, text })
}

fn describe(s: &Summary) -> Result<String> {
    let mut out = format!("BACKUP EVIDENCE RECORDED: {}\n", s.snapshot);
    out.push_str(&format!("archive: {}\n", s.archive));
    out.push_str(&format!(
        "target: {} | vault: {} | trust_domain: {}\n",
        s.target,
        s.vault,
        word(s.trust_domain)?
    ));
    let written = s.written_at.map_or_else(|| "untrusted clock (null)".to_owned(), when);
    out.push_str(&format!(
        "written_at: {written} | verification: {} | restore_attested: {}\n",
        s.verification, s.restore_attested
    ));
    if !s.clock_qualified {
        out.push_str("WARNING: recorded without a trusted clock, so the evidence carries no written_at time.\n");
    }
    out.push_str(&format!("Evidence replaced, sha256 {}\n", s.evidence_sha256));
    out.push_str("Offline: backup directory was only read, and custody is as declared.");
    Ok(out)
}
