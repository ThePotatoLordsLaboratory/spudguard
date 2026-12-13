//! `backup-restore-drill`: does this archive really restore ([`spud_backup::restore_drill`])?
//!
//! The one check here that writes something besides its answer: it restores into the target
//! directory, and removes that again unless told to keep it. The archive is only read.
//!
//! The evidence it can record says what the drill saw and nothing more. A drill cannot know whose
//! archive this is, whether its job ended well, or who could rewrite it, so those members are
//! `unknown` and the two names are placeholders. `backup-posture-check` calls such evidence
//! `unknown` until a person has stated them.

use super::{Answer, EVIDENCE_NOTE, create_private, new_file, when, word};
use crate::error::{Result, ensure, rej};
use crate::ops_cli::{Opts, parse};
use spud_backup::posture::TrustDomain;
use spud_backup::restore_drill::{
    self, DrillReport, DrillRequest, DrillSource, RESTORED, RecordedRun, RecoveryPoint, Teardown,
};
use spud_backup::{BackupError, Budget, Clock, SystemClock, files};
use spud_proto::digest::sha256_hex;
use spud_proto::{Sha256Hex, Value, canonical, map_of};
use spud_response::deadline::AuthorityClock;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub(super) const SCHEMA: &str = "spudguard.restore-drill.v1";
/// The target and vault named in the evidence are the digests of these, until somebody names them.
pub(super) const UNSTATED_TARGET: &[u8] = b"spudguard.restore-drill.target-not-stated";
pub(super) const UNSTATED_VAULT: &[u8] = b"spudguard.restore-drill.vault-not-stated";
/// The largest archive is 400 MiB.
const TIME_LIMIT: Duration = Duration::from_secs(30 * 60);
/// The one conclusion reached before anything is restored.
const MISMATCH: &str = "drill_archive_mismatch";

/// Deadlines by the machine's monotonic clock; the date by the trusted one.
struct HostClock {
    wall: Duration,
}

impl Clock for HostClock {
    fn monotonic(&self) -> Duration {
        SystemClock.monotonic()
    }
    fn wall(&self) -> f64 {
        self.wall.as_secs_f64()
    }
}

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "segment_permissions" | "snapshot_permissions" => {
            "The archive must be this account's alone: files 0600 or 0400, and their directory 0700."
        }
        "snapshot_member" | "missing_bundle_member" => "That directory is not a received v1 backup snapshot.",
        "drill_target_missing"
        | "drill_target_permissions"
        | "drill_target_not_empty"
        | "drill_target_symlink"
        | "drill_target_path"
        | "drill_target_inside_source" => {
            "The target must be an existing, empty 0700 directory of this account, in another such directory, outside the source."
        }
        "drill_archive_digest" => "The digest must be 64 lowercase hex digits: the one the backup job recorded.",
        "drill_teardown" => "Something restored could not be removed. Look in the target directory.",
        "evidence_in_drill_directory" => "The evidence must not be written into the source or the target directory.",
        _ => return None,
    })
}

fn failed(e: BackupError) -> crate::error::CtlError {
    rej(e.code())
}

/// Without a trailing slash, which would make `lstat` follow a link.
fn plain(path: &Path) -> PathBuf {
    path.components().collect()
}

/// The source's path, and whether it is a snapshot directory.
fn source(o: &Opts) -> Result<(PathBuf, bool)> {
    let path = plain(&o.path("source")?);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("drill_source_missing"),
        _ => rej("drill_source_unreadable"),
    })?;
    ensure(!meta.is_symlink(), "symbolic_path_refused")?;
    ensure(meta.is_dir() || meta.is_file(), "drill_source_kind")?;
    Ok((path, meta.is_dir()))
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let values = ["source", "target-dir", "expected-digest", "output-evidence"];
    let o = parse(args, &values, &["keep-restored", "json"])?;
    let (source, is_dir) = source(&o)?;
    let target = plain(&o.path("target-dir")?);
    let expected = o.opt("expected-digest").ok_or_else(|| rej("invalid_arguments"))?;
    let expected = Sha256Hex::parse(expected).map_err(|_| rej("drill_archive_digest"))?;
    // The drill itself would make a directory that is absent: a mistyped path must not.
    ensure(std::fs::symlink_metadata(&target).is_ok(), "drill_target_missing")?;
    // Where the evidence goes is settled before anything is restored.
    let evidence_file = new_file(&o, "output-evidence")?;
    if let Some(dir) = evidence_file.as_deref().and_then(Path::parent) {
        let dir = std::fs::canonicalize(dir)?;
        for taken in [&source, &target] {
            ensure(!dir.starts_with(std::fs::canonicalize(taken)?), "evidence_in_drill_directory")?;
        }
    }
    let now = clock.read_trusted().ok().map(|t| t.wall_ms);
    let wall = Duration::from_millis(now.and_then(|ms| u64::try_from(ms).ok()).unwrap_or(0));
    let request = DrillRequest {
        clock_qualified: now.is_some(),
        teardown: if o.flag("keep-restored") { Teardown::KeepForInspection } else { Teardown::Dispose },
        ..DrillRequest::new(expected)
    };
    let archive = if is_dir { DrillSource::Snapshot(&source) } else { DrillSource::Bundle(&source) };
    let budget = Budget::after(Arc::new(HostClock { wall }), TIME_LIMIT);
    let report = restore_drill::run_disposable_restore_drill(archive, &target, &request, &budget).map_err(failed)?;

    let unstated = RecordedRun::unknown(sha256_hex(UNSTATED_TARGET), sha256_hex(UNSTATED_VAULT));
    let recorded = report.to_recovery_point(&unstated).map_err(failed).and_then(|point| {
        if let Some(path) = &evidence_file {
            create_private(path, point.to_canonical_json().as_bytes())?;
        }
        Ok(point)
    });
    let point = match recorded {
        Ok(point) => point,
        Err(e) => {
            // No answer, so nothing it restored may stay behind.
            if let Some(kept) = report.kept() {
                files::remove_tree(kept).map_err(|_| rej("drill_teardown"))?;
            }
            return Err(e);
        }
    };
    let passed = report.integrity_check_passed() && report.application_check_passed();
    let mut text = describe(&report, is_dir, passed);
    if evidence_file.is_some() {
        text.push_str(EVIDENCE_NOTE);
    }
    text.push_str("Offline drill: the archive was only read, and nothing was restored over anything.");
    Ok(Answer { code: if passed { 0 } else { 3 }, json: json(&report, &point, is_dir, passed)?, text })
}

/// `None` where it was not compared: the archive was not the one recorded, so nothing was restored.
fn source_unchanged(r: &DrillReport) -> Option<bool> {
    // The drill gives no report at all of a source that changed under it.
    (r.failure() != Some(MISMATCH)).then_some(true)
}

fn application(r: &DrillReport) -> &'static str {
    match (r.integrity_check_passed(), r.application_check_passed()) {
        (false, _) => "not_reached",
        (true, true) => "passed",
        (true, false) => "failed",
    }
}

fn integrity(r: &DrillReport) -> &'static str {
    if r.integrity_check_passed() { "passed" } else { "failed" }
}

fn kind(is_dir: bool) -> &'static str {
    if is_dir { "snapshot" } else { "bundle" }
}

fn restored(r: &DrillReport) -> &'static str {
    match (r.kept(), r.failure()) {
        (Some(_), _) => "kept",
        (None, Some(MISMATCH)) => "none",
        (None, _) => "removed",
    }
}

fn json(r: &DrillReport, point: &RecoveryPoint, is_dir: bool, passed: bool) -> Result<String> {
    let files = r.files().iter().map(|(name, fact)| (name.clone(), fact.to_value())).collect();
    let time = r.drilled_at().map_or(Value::Null, Value::from);
    let v = Value::Object(map_of([
        ("schema", Value::from(SCHEMA)),
        ("authority", Value::from("none")),
        ("status", Value::from(if passed { "passed" } else { "failed" })),
        ("failure", r.failure().map_or(Value::Null, Value::from)),
        ("archive", Value::from(r.archive().as_str())),
        ("source", Value::from(kind(is_dir))),
        ("source_unchanged", source_unchanged(r).map_or(Value::Null, Value::from)),
        ("archive_integrity", Value::from(integrity(r))),
        ("restored_databases", Value::from(application(r))),
        ("restored_files", Value::from(restored(r))),
        ("files", Value::Object(files)),
        ("clock_qualified", Value::from(r.drilled_at().is_some())),
        ("drilled_at", time),
        ("trust_domain", Value::from(word(TrustDomain::Unknown)?)),
        ("evidence", spud_proto::to_value(point.evidence())?),
    ]));
    Ok(canonical::to_string(&v))
}

fn describe(r: &DrillReport, is_dir: bool, passed: bool) -> String {
    let mut out = String::from(if passed {
        "RESTORE DRILL: PASSED\nThe archive is the one recorded, it restored, and the restored databases are sound.\n"
    } else {
        "RESTORE DRILL: FAILED\nThis archive is not shown to restore. Do not rely on it.\n"
    });
    if let Some(code) = r.failure() {
        out.push_str(&format!("Failure: {code}\n"));
    }
    out.push_str(&format!("Archive: {} ({})\n", r.archive(), kind(is_dir)));
    out.push_str(&match r.drilled_at() {
        Some(at) => format!("Drilled: {}\n", when(at)),
        None => "Drilled: without a trusted clock on this host, so the evidence carries no time.\n".to_owned(),
    });
    let mut line = |good: bool, name: &str, found: &str| {
        out.push_str(&format!("  {} {name}: {found}\n", if good { "ok  " } else { "BAD " }));
    };
    line(
        r.integrity_check_passed(),
        "archive integrity",
        if r.failure() == Some(MISMATCH) { "failed: this is not the archive that was recorded" } else { integrity(r) },
    );
    line(r.application_check_passed(), "restored databases", application(r));
    let unchanged = source_unchanged(r).is_some();
    line(unchanged, "source unchanged", if unchanged { "yes, read again after the drill" } else { "not_reached" });
    for (name, fact) in r.files() {
        out.push_str(&format!("  restored {name}: {} bytes, sha256 {}\n", fact.size, fact.sha256));
    }
    out.push_str(&match restored(r) {
        "kept" => format!("Restored files: KEPT, in {RESTORED} under the target directory. Remove them when done.\n"),
        "none" => "Restored files: none.\n".to_owned(),
        _ => "Restored files: removed. That is unlinking, not wiping.\n".to_owned(),
    });
    out.push_str(
        "CUSTODY NOT SHOWN: trust_domain is unknown\n  \
         A drill does not show who can rewrite the vault, when the backup was made or whether its job ended well.\n  \
         The evidence says unknown for each, and its target and vault are placeholders. State them in the input of\n  \
         backup-posture-check; until then it will not call this backup restore-proven or independent.\n",
    );
    out
}
