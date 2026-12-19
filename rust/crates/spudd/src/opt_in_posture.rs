//! Offline posture check the owner turns on: two more keys of `[intel]`, nothing unless set.
//!
//! ```toml
//! [intel]
//! posture_pack = "/srv/example/intel/posture-pack.json"          # what the host should look like
//! posture_snapshot = "/srv/example/intel/posture-snapshot.json"  # what an export saw it look like
//! ```
//!
//! **Off is as before.** Without the keys nothing is read. With them the running manager does
//! nothing either: this module is called by whoever wants the comparison, once, and reads the two
//! files then. Nothing is probed and nothing is fetched.
//!
//! **Advice only.** [`evaluate_offline`] gives back the library's [`PostureReport`], which carries
//! [`Authority::None`](spud_intel::context::Authority::None). It opens no store of the manager, and
//! no rule, verdict, case or action reads what it gives.
//!
//! **The files.** Both must be regular files of the manager's own account with no access for
//! anyone else (`0600`), not linked twice, in a directory of that account nobody else can enter
//! (`0700`), and are opened without following a link. One that fails custody, size or content is
//! refused and there is no report at all. A pack or snapshot that is merely old is not refused:
//! the report says `stale` or `expired`, and never `pass`.
//!
//! **Secrets.** A file that looks as if it carries one is refused whole
//! ([`IntelError::SecretBearing`]). An error here names the key and a fixed code, never a path and
//! never a word of a file.
//!
//! **The report on disk.** [`write_posture_snapshot_atomic`] writes the report's canonical
//! `spudguard.posture-pack.v1` JSON, `0600`, into a private directory that is already there.
use crate::opt_in_intel::{IntelSection, read};
use spud_intel::IntelError;
use spud_intel::limits::{MAX_PACK_BYTES, MAX_PACK_REPORT_BYTES, MAX_PACK_SNAPSHOT_BYTES};
use spud_intel::posture::Outcome;
use spud_intel::posture_pack::{EvidenceState, HostSnapshot, PosturePack, PostureReport};
use spud_proto::{Map, Value, digest::sha256_hex};
use spud_store::fs::write_private_file_atomic;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Default live posture evaluation cadence (seconds).
pub const DEFAULT_POSTURE_POLL_SECONDS: u64 = 300;
/// Minimum allowed `posture_poll_seconds`.
pub const MIN_POSTURE_POLL_SECONDS: u64 = 60;
/// Maximum allowed `posture_poll_seconds`.
pub const MAX_POSTURE_POLL_SECONDS: u64 = 86_400;
/// Decoder / location tag for live posture violation alerts.
pub const POSTURE_DECODER: &str = "spud-posture";

/// Which of the two files an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostureInput {
    /// `posture_pack`.
    Pack,
    /// `posture_snapshot`.
    Snapshot,
}

impl PostureInput {
    /// Its key in `[intel]`.
    pub const fn key(self) -> &'static str {
        match self {
            PostureInput::Pack => "posture_pack",
            PostureInput::Snapshot => "posture_snapshot",
        }
    }
}

impl fmt::Display for PostureInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// Why there is no report. Fixed words only: never a path, never a word of a file.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PostureError {
    /// One key is set and this one is not.
    #[error("intel.{0}: not_configured")]
    NotConfigured(PostureInput),
    /// The section itself is not valid (one that did not come from a site file).
    #[error("intel_section_invalid")]
    Section,
    /// The file could not be read as a private file.
    #[error("intel.{0}: {1}")]
    Custody(PostureInput, &'static str),
    /// The file was read and refused, for example as [`IntelError::SecretBearing`].
    #[error("intel.{0}: {1}")]
    Refused(PostureInput, IntelError),
    /// The two files cannot be compared, or the report cannot be written out.
    #[error("{0}")]
    Report(IntelError),
    /// The report could not be put where it was asked for.
    #[error("posture_output: {0}")]
    Output(&'static str),
}

impl PostureError {
    /// Stable, log-safe code, without the key.
    pub fn code(&self) -> &'static str {
        match self {
            PostureError::NotConfigured(_) => "not_configured",
            PostureError::Section => "intel_section_invalid",
            PostureError::Custody(_, code) | PostureError::Output(code) => code,
            PostureError::Refused(_, e) | PostureError::Report(e) => e.code(),
        }
    }
}

impl From<PostureError> for crate::Error {
    fn from(e: PostureError) -> Self {
        crate::Error::new(e.code())
    }
}

/// The owner's pack and the host snapshot it is compared with, held in memory.
#[derive(Debug)]
pub struct OfflinePosture {
    pack: PosturePack,
    snapshot: HostSnapshot,
}

impl OfflinePosture {
    /// Read both files the section names. `None`, and nothing read, when it names neither.
    pub fn open(section: &IntelSection) -> Result<Option<Self>, PostureError> {
        if !section.posture_configured() {
            return Ok(None);
        }
        // Checked again here: a section need not come from the site file.
        section.validate().map_err(|_| PostureError::Section)?;
        let named = |path: &Option<PathBuf>, input| path.clone().ok_or(PostureError::NotConfigured(input));
        let pack = named(&section.posture_pack, PostureInput::Pack)?;
        let snapshot = named(&section.posture_snapshot, PostureInput::Snapshot)?;
        Ok(Some(Self {
            pack: load(PostureInput::Pack, &pack, MAX_PACK_BYTES, PosturePack::parse)?,
            snapshot: load(PostureInput::Snapshot, &snapshot, MAX_PACK_SNAPSHOT_BYTES, HostSnapshot::parse)?,
        }))
    }

    /// Compare the two. `now` is seconds since the epoch; old evidence makes a report that says it
    /// is old, evidence dated in the future or of another host makes none.
    pub fn evaluate(&self, now: i64) -> Result<PostureReport, PostureError> {
        self.pack.evaluate(&self.snapshot, now).map_err(PostureError::Report)
    }
}

/// Read both files and compare them: the whole offline check. `None` when neither key is set.
pub fn evaluate_offline(section: &IntelSection, now: i64) -> Result<Option<PostureReport>, PostureError> {
    OfflinePosture::open(section)?.map(|posture| posture.evaluate(now)).transpose()
}

fn load<T>(
    input: PostureInput,
    path: &Path,
    max: usize,
    parse: fn(&[u8]) -> spud_intel::Result<T>,
) -> Result<T, PostureError> {
    let bytes = read(path, max).map_err(|code| PostureError::Custody(input, code))?;
    parse(&bytes).map_err(|e| PostureError::Refused(input, e))
}

/// Write `report` to `path` as canonical JSON, `0600`, replacing an older report in one step; a
/// reader sees the old one or the new one. The directory must be there and be private (`0700`).
/// A file already at `path` that is not itself such a report is left alone and refused, so that a
/// mistyped path can never cost the pack, the snapshot or the manager's own state.
pub fn write_posture_snapshot_atomic(path: &Path, report: &PostureReport) -> Result<(), PostureError> {
    path_form(path).map_err(PostureError::Output)?;
    let bytes = report.to_canonical_json().map_err(PostureError::Report)?;
    // What cannot be read back (a hand-made report that contradicts itself) is not written.
    PostureReport::parse(&bytes).map_err(PostureError::Report)?;
    match read(path, MAX_PACK_REPORT_BYTES) {
        Ok(old) if PostureReport::parse(&old).is_ok() => {}
        Ok(_) | Err("file_too_large") => return Err(PostureError::Output("posture_output_not_a_report")),
        Err(MISSING) => {}
        Err(code) => return Err(PostureError::Output(code)),
    }
    write_private_file_atomic(path, &bytes).map_err(|e| PostureError::Output(e.code()))
}

/// What [`read`] says of a file that is not there.
const MISSING: &str = "db_missing";

/// The form of a path: absolute, bounded, naming a file, nothing to climb out of.
pub(crate) fn path_form(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute() || path.as_os_str().len() > crate::opt_in_intel::MAX_PATH_BYTES {
        return Err("absolute_path_required");
    }
    if path.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) {
        return Err("parent_directory_refused");
    }
    if path.file_name().is_none() {
        return Err("file_name_required");
    }
    Ok(())
}

type FileSig = (u64, u64, u64, i64, i64);

fn file_sig(path: Option<&Path>) -> Option<FileSig> {
    let meta = std::fs::symlink_metadata(path?).ok()?;
    Some((meta.dev(), meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec()))
}

fn outcome_label(o: Outcome) -> &'static str {
    match o {
        Outcome::Pass => "pass",
        Outcome::Violation => "violation",
        Outcome::Unknown => "unknown",
    }
}

fn evidence_label(e: EvidenceState) -> &'static str {
    match e {
        EvidenceState::Fresh => "fresh",
        EvidenceState::Stale => "stale",
        EvidenceState::Expired => "expired",
    }
}

fn violation_state_digest(report: &PostureReport) -> String {
    let mut parts: Vec<String> =
        report.findings.iter().map(|f| format!("{:?}:{:?}:{}", f.code, f.severity, f.subject)).collect();
    parts.sort_unstable();
    let payload = format!("{}\n{}\n{}\n{}", report.pack_id, report.host_id, report.findings_omitted, parts.join("\n"));
    sha256_hex(payload.as_bytes()).to_string()
}

/// Periodic live posture evaluator (`[intel] posture_report_output`). Off unless configured.
#[derive(Debug)]
pub struct LivePosture {
    section: IntelSection,
    output: PathBuf,
    interval_secs: u64,
    last_eval_at: Option<i64>,
    last_sigs: Option<(Option<FileSig>, Option<FileSig>)>,
    evaluations: u64,
    written: u64,
    violations: u64,
    unknowns: u64,
    errors: u64,
    alert_errors: u64,
    last_outcome: Option<&'static str>,
    last_evidence: Option<&'static str>,
    last_findings: usize,
    last_error: Option<&'static str>,
    last_alert_error: Option<&'static str>,
    last_alerted_digest: Option<String>,
    pending_alert: Option<(String, Value)>,
}

impl LivePosture {
    /// Open the live posture poller when `posture_report_output` is configured and valid.
    pub fn open(section: &IntelSection) -> Option<Box<Self>> {
        let output = section.posture_report_output.clone()?;
        if section.validate().is_err() {
            return None;
        }
        let interval_secs = section.posture_poll_seconds.unwrap_or(DEFAULT_POSTURE_POLL_SECONDS);
        Some(Box::new(Self {
            section: section.clone(),
            output,
            interval_secs,
            last_eval_at: None,
            last_sigs: None,
            evaluations: 0,
            written: 0,
            violations: 0,
            unknowns: 0,
            errors: 0,
            alert_errors: 0,
            last_outcome: None,
            last_evidence: None,
            last_findings: 0,
            last_error: None,
            last_alert_error: None,
            last_alerted_digest: None,
            pending_alert: None,
        }))
    }

    /// Evaluate posture if inputs changed or the poll interval elapsed, write the `0600` report
    /// atomically, and return `(state_digest, alert)` when posture drifts and has not yet been
    /// confirmed admitted. Call [`Self::confirm_alerted`] only after admission succeeds.
    pub fn poll(&mut self, now: i64) -> Option<(String, Value)> {
        let sigs = (file_sig(self.section.posture_pack.as_deref()), file_sig(self.section.posture_snapshot.as_deref()));
        let changed = self.last_sigs.as_ref() != Some(&sigs);
        let due = match self.last_eval_at {
            None => true,
            Some(prev) => now < prev || now.saturating_sub(prev) >= self.interval_secs as i64,
        };
        if !changed && !due {
            return None;
        }
        self.last_eval_at = Some(now);
        self.last_sigs = Some(sigs);

        let report = match evaluate_offline(&self.section, now) {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                self.errors = self.errors.saturating_add(1);
                self.last_error = Some(e.code());
                return None;
            }
        };
        if let Err(e) = write_posture_snapshot_atomic(&self.output, &report) {
            self.errors = self.errors.saturating_add(1);
            self.last_error = Some(e.code());
            return None;
        }
        self.evaluations = self.evaluations.saturating_add(1);
        self.written = self.written.saturating_add(1);
        self.last_error = None;
        self.last_outcome = Some(outcome_label(report.outcome));
        self.last_evidence = Some(evidence_label(report.evidence));
        self.last_findings = report.findings.len();

        match report.outcome {
            Outcome::Pass => {
                self.last_alerted_digest = None;
                self.pending_alert = None;
                None
            }
            Outcome::Unknown => {
                self.unknowns = self.unknowns.saturating_add(1);
                None
            }
            Outcome::Violation => {
                self.violations = self.violations.saturating_add(1);
                let digest = violation_state_digest(&report);
                if self.last_alerted_digest.as_deref() == Some(digest.as_str()) {
                    return None;
                }
                if let Some((pending_digest, pending_val)) = &self.pending_alert
                    && pending_digest == &digest
                {
                    return Some((digest, pending_val.clone()));
                }
                let short = digest.get(..24).unwrap_or(digest.as_str());
                let mut data = Map::new();
                data.insert("pack_id".into(), Value::from(report.pack_id.as_str()));
                data.insert("host_id".into(), Value::from(report.host_id.as_str()));
                data.insert("evidence".into(), Value::from(evidence_label(report.evidence)));
                data.insert("findings_count".into(), Value::from(report.findings.len().to_string()));
                data.insert("findings_omitted".into(), Value::from(report.findings_omitted.to_string()));
                let mut rec = Map::new();
                rec.insert("id".into(), Value::from(format!("posture-{short}")));
                rec.insert("timestamp".into(), Value::from(now));
                rec.insert("location".into(), Value::from(POSTURE_DECODER));
                rec.insert(
                    "agent".into(),
                    Value::Object(crate::object([
                        ("id", Value::from("000")),
                        ("name", Value::from(report.host_id.as_str())),
                    ])),
                );
                rec.insert("decoder".into(), Value::Object(crate::object([("name", Value::from(POSTURE_DECODER))])));
                rec.insert("data".into(), Value::Object(data));
                rec.insert(
                    "rule".into(),
                    Value::Object(crate::object([
                        ("id", Value::from("posture_pack_violation")),
                        ("level", Value::from(8i64)),
                        (
                            "description",
                            Value::from("Host posture snapshot violates declared posture pack requirements"),
                        ),
                        ("groups", Value::Array(vec![Value::from("posture"), Value::from("compliance")])),
                    ])),
                );
                let alert = Value::Object(rec);
                self.pending_alert = Some((digest.clone(), alert.clone()));
                Some((digest, alert))
            }
        }
    }

    /// Mark a violation state digest as admitted so steady-state drift does not re-alert.
    pub fn confirm_alerted(&mut self, digest: String) {
        self.last_alerted_digest = Some(digest);
        self.pending_alert = None;
        self.last_alert_error = None;
    }

    /// Record a failed violation alert admission so health surfaces it and the next poll retries.
    pub fn record_alert_error(&mut self, code: &'static str) {
        self.alert_errors = self.alert_errors.saturating_add(1);
        self.last_alert_error = Some(code);
    }

    /// Health summary for `health.json` (only emitted when `posture_report_output` is configured).
    pub fn health(&self) -> serde_json::Value {
        serde_json::json!({
            "interval_seconds": self.interval_secs,
            "evaluations": self.evaluations,
            "written": self.written,
            "violations": self.violations,
            "unknowns": self.unknowns,
            "errors": self.errors,
            "alert_errors": self.alert_errors,
            "last_outcome": self.last_outcome,
            "last_evidence": self.last_evidence,
            "last_findings": self.last_findings,
            "last_eval_at": self.last_eval_at,
            "last_error": self.last_error,
            "last_alert_error": self.last_alert_error,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod live_posture_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    #[test]
    fn live_posture_polls_writes_atomic_report_and_deduplicates_violation_alerts() {
        use spud_intel::posture_pack::{PACK_SCHEMA, SNAPSHOT_SCHEMA};
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let now = 1_800_000_000i64;
        let day = 86_400i64;
        let hash_a = "a".repeat(64);
        let pack_json = serde_json::json!({
            "schema": PACK_SCHEMA,
            "pack_id": "baseline-linux",
            "host_id": "node-1",
            "authored_at": now - 10 * day,
            "expires_at": now + 100 * day,
            "max_snapshot_age_secs": day,
            "listeners": [{"proto": "tcp", "port": 22, "bind": "loopback", "management": true}],
            "configs": [{"id": "sshd", "class": "ssh", "path": "/etc/ssh/sshd_config", "sha256": hash_a}],
            "containers": []
        });
        let bad_snap = serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "host_id": "node-1",
            "retrieved_at": now - 60,
            "expires_at": now + day,
            "listeners_complete": true,
            "listeners": [{"proto": "tcp", "port": 22, "address": "0.0.0.0"}],
            "configs": [{"path": "/etc/ssh/sshd_config", "sha256": hash_a, "observed_at": now - 70}],
            "containers_complete": true,
            "containers": [],
            "backup": {"state": "unknown"}
        });
        let pack = write_private(dir.path(), "pack.json", &serde_json::to_vec(&pack_json).unwrap());
        let snap = write_private(dir.path(), "snap.json", &serde_json::to_vec(&bad_snap).unwrap());
        let report_out = dir.path().join("posture-report.json");

        // Off by default -> None.
        assert!(LivePosture::open(&IntelSection::default()).is_none());

        let section = IntelSection {
            posture_pack: Some(pack),
            posture_snapshot: Some(snap.clone()),
            posture_report_output: Some(report_out.clone()),
            posture_poll_seconds: Some(120),
            ..Default::default()
        };
        section.validate().unwrap();
        let mut live = LivePosture::open(&section).expect("live posture enabled");

        // First poll evaluates, writes atomic 0600 report, and emits violation alert.
        let (digest, alert) = live.poll(now).expect("violation alert emitted");
        assert_eq!(alert.get("rule").unwrap().get("id").and_then(Value::as_str), Some("posture_pack_violation"));
        assert!(report_out.exists());
        assert_eq!(std::fs::metadata(&report_out).unwrap().permissions().mode() & 0o777, 0o600);
        let parsed = PostureReport::parse(&std::fs::read(&report_out).unwrap()).unwrap();
        assert_eq!(parsed.outcome, Outcome::Violation);

        // Simulate failed admission: do NOT confirm_alerted yet.
        live.record_alert_error("queue_capacity_no_events_accepted");
        assert_eq!(live.health()["alert_errors"], 1);
        assert_eq!(live.health()["last_alert_error"], "queue_capacity_no_events_accepted");

        // Second poll before interval with unchanged files is a no-op.
        assert!(live.poll(now + 10).is_none());
        assert_eq!(live.health()["evaluations"], 1);

        // Poll after interval BEFORE confirmation MUST retry and re-emit the IDENTICAL pending alert
        // (same timestamp and body so an uncertain earlier admission deduplicates cleanly)!
        let (retry_digest, retry_alert) = live.poll(now + 125).expect("unconfirmed violation must retry");
        assert_eq!(retry_digest, digest);
        assert_eq!(retry_alert, alert, "retry must preserve original pending alert timestamp and identity");
        live.confirm_alerted(retry_digest);
        assert!(live.health()["last_alert_error"].is_null());

        // Poll after next interval with identical violation state re-evaluates & rewrites report,
        // and does NOT emit a duplicate alert once confirmed!
        assert!(live.poll(now + 250).is_none());
        assert_eq!(live.health()["evaluations"], 3);
        assert_eq!(live.health()["violations"], 3);

        // Fixing snapshot clears violation and updates report to pass.
        let good_snap = serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "host_id": "node-1",
            "retrieved_at": now + 260,
            "expires_at": now + day,
            "listeners_complete": true,
            "listeners": [{"proto": "tcp", "port": 22, "address": "127.0.0.1"}],
            "configs": [{"path": "/etc/ssh/sshd_config", "sha256": hash_a, "observed_at": now + 255}],
            "containers_complete": true,
            "containers": [],
            "backup": {"state": "unknown"}
        });
        std::fs::write(&snap, serde_json::to_vec(&good_snap).unwrap()).unwrap();
        assert!(live.poll(now + 261).is_none());
        assert_eq!(live.health()["last_outcome"], "pass");
        assert_eq!(live.health()["evaluations"], 4);
    }
}
