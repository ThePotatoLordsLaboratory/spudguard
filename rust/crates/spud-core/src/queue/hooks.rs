//! Boundary traits the queue calls inside its own transactions. `spudd` wires
//! the real implementations (spud-notify, the archive segment reader, the
//! authentication-group scheduler, the UniFi/TrueNAS validators); the defaults
//! here are Python-parity or fail closed.

use crate::error::{CoreError, CoreResult, reject};
use spud_proto::types::Timestamp;
use spud_proto::{Map, Value};
use spud_store::rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::Path;

/// Outbox admission inside the queue's admission transaction
/// (Python `notifications.initialize` / `notifications.admit`).
pub trait AdmissionHook: Send {
    /// Create the outbox tables (called once when the queue opens).
    fn initialize(&self, conn: &Connection) -> CoreResult<()>;
    /// Called inside the admission transaction for each newly inserted event.
    /// Must not commit; an error rolls the whole batch back.
    fn admit(&self, conn: &Connection, event: &Map, now: Timestamp) -> CoreResult<()>;
}

/// Sealed archive lookups (Python `WorkQueue.sealed_digests`, backed by
/// `archive_segments.SegmentReader.find_digests`).
pub trait SealedDigests: Send {
    /// `event_id -> body_digest` for the requested IDs found in sealed segments.
    fn find_digests(&self, segment_directory: &Path, event_ids: &[&str]) -> CoreResult<BTreeMap<String, String>>;
}

/// Scheduling hint for low-priority claims (Python `auth_groups.preferred_seed`).
/// Only a hint: the claim still verifies the chosen row's digest.
pub trait SeedSelector: Send {
    /// The event ID to claim instead of the default low-priority row, if any.
    fn preferred_seed(&self, conn: &Connection, max_attempts: u32, now: Timestamp) -> CoreResult<Option<String>>;
}

/// Format-specific admission validators (Python `unifi_events.validate`,
/// `nas_events.validate`), run before the admission transaction.
pub trait FormatValidator: Send {
    /// Validate one event of `source_format`.
    fn validate(&self, source_format: &str, event: &Map) -> CoreResult<()>;
}

/// The queue's boundary implementations.
pub struct QueueHooks {
    /// Outbox admission.
    pub admission: Box<dyn AdmissionHook>,
    /// Sealed archive lookups.
    pub sealed: Box<dyn SealedDigests>,
    /// Low-priority scheduling hint.
    pub seed: Box<dyn SeedSelector>,
    /// Format validators.
    pub formats: Box<dyn FormatValidator>,
}

impl std::fmt::Debug for QueueHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QueueHooks")
    }
}

impl Default for QueueHooks {
    /// Python-parity notifications; fail-closed archive lookups and format
    /// validators; no scheduling hint.
    fn default() -> Self {
        QueueHooks {
            admission: Box::new(PythonNotifications),
            sealed: Box::new(NoSealedSegments),
            seed: Box::new(NoSeedSelector),
            formats: Box::new(RejectDelegatedFormats),
        }
    }
}

/// Exact DDL of Python `notifications.initialize` (shared schema).
pub const NOTIFICATIONS_SQL: &str = "
      CREATE TABLE IF NOT EXISTS notifications(
        event_id TEXT PRIMARY KEY, severity TEXT NOT NULL, state TEXT NOT NULL,
        created REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt REAL NOT NULL, attempted REAL, lease_token TEXT, lease_until REAL,
        published REAL, last_error TEXT);
      CREATE TABLE IF NOT EXISTS notification_counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS notification_attempts(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL,attempted REAL NOT NULL);
    ";

/// Python `notifications.initialize` + `admit` (notifications.py sha256
/// recorded in the crate report). spud-notify owns claim/publish.
#[derive(Clone, Copy, Debug, Default)]
pub struct PythonNotifications;

fn number(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy)
}

impl AdmissionHook for PythonNotifications {
    fn initialize(&self, conn: &Connection) -> CoreResult<()> {
        conn.execute_batch(NOTIFICATIONS_SQL)?;
        let mut stmt = conn.prepare("PRAGMA table_info(notifications)")?;
        let has = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|c| c == "test_event");
        if !has {
            conn.execute_batch("ALTER TABLE notifications ADD COLUMN test_event INTEGER NOT NULL DEFAULT 0")?;
        }
        Ok(())
    }

    fn admit(&self, conn: &Connection, event: &Map, now: Timestamp) -> CoreResult<()> {
        let (Some(provenance), Some(severity)) = (event.get("provenance"), event.get("detector_severity")) else {
            return reject("invalid_queue_event");
        };
        let severity = severity.as_str();
        if provenance.as_str() != Some("verified_local_manager_file") || !matches!(severity, Some("high" | "critical"))
        {
            return Ok(());
        }
        let Some(observed) = number(event.get("observed_at")) else { return reject("invalid_queue_event") };
        let Some(event_id) = event.get("event_id").and_then(Value::as_str) else {
            return reject("invalid_queue_event");
        };
        let age = now.as_f64() - observed;
        let state = if (-60.0..=300.0).contains(&age) { "pending" } else { "held_stale" };
        let test_event = i64::from(event.get("test_event") == Some(&Value::Bool(true)));
        conn.execute(
            "INSERT OR IGNORE INTO notifications(event_id,severity,state,created,next_attempt,test_event) VALUES(?1,?2,?3,?4,?5,?6)",
            (event_id, severity, state, now.as_f64(), now.as_f64(), test_event),
        )?;
        Ok(())
    }
}

/// No outbox (tests and non-notifying tools).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAdmission;

impl AdmissionHook for NoAdmission {
    fn initialize(&self, _conn: &Connection) -> CoreResult<()> {
        Ok(())
    }
    fn admit(&self, _conn: &Connection, _event: &Map, _now: Timestamp) -> CoreResult<()> {
        Ok(())
    }
}

/// Python behaviour while no segment directory exists (`{}`); once
/// `archive-segments` exists, refuses (`archive_segments_reader_unavailable`)
/// rather than silently skipping the sealed-evidence integrity check.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSealedSegments;

impl SealedDigests for NoSealedSegments {
    fn find_digests(&self, segment_directory: &Path, _event_ids: &[&str]) -> CoreResult<BTreeMap<String, String>> {
        match std::fs::symlink_metadata(segment_directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(CoreError::from(e)),
            Ok(_) => reject("archive_segments_reader_unavailable"),
        }
    }
}

/// No scheduling hint (pure priority/FIFO order).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSeedSelector;

impl SeedSelector for NoSeedSelector {
    fn preferred_seed(&self, _conn: &Connection, _max_attempts: u32, _now: Timestamp) -> CoreResult<Option<String>> {
        Ok(None)
    }
}

/// Formats whose validators live in other crates.
pub const DELEGATED_FORMATS: [&str; 2] = ["unifi-cef-v1", "truenas-audit-v1"];

/// Refuses events of [`DELEGATED_FORMATS`] (their validators are not wired),
/// accepts everything else (`format_validator_unavailable`).
#[derive(Clone, Copy, Debug, Default)]
pub struct RejectDelegatedFormats;

impl FormatValidator for RejectDelegatedFormats {
    fn validate(&self, source_format: &str, _event: &Map) -> CoreResult<()> {
        if DELEGATED_FORMATS.contains(&source_format) { reject("format_validator_unavailable") } else { Ok(()) }
    }
}
