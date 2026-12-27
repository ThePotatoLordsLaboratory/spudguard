//! Optional projected JSON-lines inputs. No normalization, sockets or source writes. The flow
//! collector's alerts (`[feeds.flow]`) are the one input projected here, by
//! [`crate::flow_alerts`], from the collector's own line.
//! Admission history is committed by the queue hook in the event transaction;
//! positions and counters live in the existing, backed-up follow store.
//!
//! **Where a new file begins.** By default an input reads a file from its first byte. With
//! `new_path_start = "end"` an input whose path this input never opened before (the follow store
//! keeps the paths each input opened, [`crate::follow::PathHistory`]) begins at that file's
//! current end instead, and says so in its counters (`started_at_end`, `skipped_bytes_at_start`).
//! It never applies to a path the input opened before, so a rotated or replaced file at a known
//! path is read from its start as always; and a store an older build wrote, which has a position
//! but no recorded path, is read from the start too (counted as `start_at_end_not_applied`). The
//! use: pointing an input at a new file without admitting everything already in it.
use crate::{
    Error, Result,
    follow::{FollowStore, Follower, PathHistory, Start},
    runtime::Manager,
};
use serde::Deserialize;
use spud_core::{CoreResult, queue::hooks::FormatValidator};
use spud_ingest::native;
use spud_proto::{Map, Value, types::Timestamp};
use spud_store::rusqlite::{Connection, params};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Allow class-200 gateway detections and medium flow alerts into the urgent reserve
    /// and extend feed look-ahead from 200 to 1,000 lines.
    #[serde(default)]
    pub network_first: bool,
    /// Continue bounded look-ahead past a feed allowance or candidate byte refusal.
    #[serde(default)]
    pub look_ahead_after_refusal: bool,
    pub unifi: Option<Input>,
    pub truenas: Option<NasInput>,
    /// The flow collector's alert file (`spud-flowd`'s `alerts.jsonl`); see [`crate::flow_alerts`].
    /// An older build refuses a site file that has it.
    pub flow: Option<Input>,
    /// Agent records from the gateway's export, kept as retained evidence only.
    pub agents: Option<crate::agent_feed::AgentInput>,
    /// The network sensor's records, kept as context for one machine's cases (or alerts when
    /// `enable_alerts = true`); see [`crate::net_context`]. An older build refuses a site file that has it.
    pub netsensor: Option<crate::net_context::NetInput>,
    /// Additional multi-host network sensor feeds (`[[feeds.netsensors]]`, up to 16 hosts).
    #[serde(default)]
    pub netsensors: Vec<crate::net_context::NetInput>,
    /// The DNS server's summary snapshot, read as context for cases only; see
    /// [`crate::dns_context`]. An older build refuses a site file that has it.
    pub dns: Option<crate::dns_context::DnsInput>,
    /// The record files of `spud-feeds`' read-only additions, read in shadow only; see
    /// [`crate::record_feeds`]. An older build refuses a site file that has any of them.
    pub gateway_settings: Option<crate::record_feeds::RecordInput>,
    pub truenas_inventory: Option<crate::record_feeds::RecordInput>,
    pub truenas_middleware: Option<crate::record_feeds::RecordInput>,
    pub dns_counters: Option<crate::record_feeds::RecordInput>,
    /// The receiver's companion files: who did a storage audit event, and a gateway event's
    /// reply shape and title; read as context, shown only ([`crate::event_context`]). An older
    /// build refuses a site file that has either.
    pub truenas_audit_context: Option<crate::record_feeds::RecordInput>,
    pub gateway_context: Option<crate::record_feeds::RecordInput>,
    /// Optional `spud-feedsd` loopback OTLP agent telemetry log (`otlp.jsonl`); off when absent.
    #[serde(default)]
    pub otlp: Option<Input>,
    /// Optional `spud-flowd` conversation summary file (`conversations.jsonl`) for inbound
    /// reply and single-touch playbook verification; off when absent.
    #[serde(default)]
    pub flow_summary: Option<crate::flow_reply::FlowSummaryInput>,
}
/// Smallest and largest optional `stale_after_seconds` accepted on a projected file feed
/// (one minute to seven days).
pub const MIN_FEED_STALE_AFTER_SECONDS: u64 = 60;
pub const MAX_FEED_STALE_AFTER_SECONDS: u64 = 604_800;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub path: PathBuf,
    /// Optional freshness limit on the upstream file's modification time. When set and the
    /// follower is caught up (`bytes_behind == 0`) on a file older than this, health reports
    /// `state = "stale"` instead of `following`.
    #[serde(default)]
    pub stale_after_seconds: Option<u64>,
    /// Where a path this input never opened begins: `"beginning"` (the default) or `"end"`.
    #[serde(default)]
    pub new_path_start: Option<String>,
    /// Optional: the receiver's own health file (`spud-feeds`' `health.json`). With it, an input
    /// past `stale_after_seconds` whose receiver runs and heard a datagram within that limit is
    /// `quiet`, not `stale` ([`receiver_heard`]). Needs `stale_after_seconds`. An older build
    /// refuses a site file that has it.
    #[serde(default)]
    pub receiver_health: Option<PathBuf>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NasInput {
    pub path: PathBuf,
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Optional freshness limit on the upstream file's modification time (see [`Input`]).
    #[serde(default)]
    pub stale_after_seconds: Option<u64>,
    /// Where a path this input never opened begins (see [`Input`]).
    #[serde(default)]
    pub new_path_start: Option<String>,
    /// The receiver's own health file (see [`Input`]).
    #[serde(default)]
    pub receiver_health: Option<PathBuf>,
}
/// Refuse a `stale_after_seconds` outside [`MIN_FEED_STALE_AFTER_SECONDS`] to
/// [`MAX_FEED_STALE_AFTER_SECONDS`].
pub(crate) fn validate_stale_after(limit: Option<u64>) -> Result<()> {
    match limit {
        Some(secs) if !(MIN_FEED_STALE_AFTER_SECONDS..=MAX_FEED_STALE_AFTER_SECONDS).contains(&secs) => {
            Err(Error::new("feed_stale_after_invalid"))
        }
        _ => Ok(()),
    }
}

/// The receiver's health record is read only while it was written within this many seconds
/// (twice the receiver's longest health interval), and never older than the input's own limit.
pub const RECEIVER_HEALTH_MAX_AGE_SECONDS: u64 = 1_200;
/// Largest receiver health file read.
pub const MAX_RECEIVER_HEALTH_BYTES: u64 = 256 * 1024;
/// A time in the receiver's record at most this far ahead of the manager's clock is taken as now.
const RECEIVER_CLOCK_SLACK_SECONDS: f64 = 60.0;

/// The receiver's record schemas `receiver_heard` takes: the file the receiver publishes in its
/// output directory for other accounts, and its own private health record (an installation where
/// the manager and the receiver share one account). The members read have the same names in both.
pub const RECEIVER_HEALTH_SCHEMAS: [&str; 2] = ["spudguard.feeds-receiver-health", "spudguard.feeds-health"];

/// Read the receiver's published file as the manager reads the receiver's other published files
/// (`dns_context::read_examined`): no link followed, no wait on a FIFO, only a regular file that
/// is the one looked at, at most [`MAX_RECEIVER_HEALTH_BYTES`]. Its owner need not be the
/// manager's account (it is the receiver's; group-readable is expected): it is data, read only.
fn read_receiver_file(path: &Path) -> std::result::Result<Vec<u8>, &'static str> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    let examined = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("receiver_health_missing"),
        Err(_) => return Err("receiver_health_unreadable"),
    };
    if !examined.is_file() || examined.len() > MAX_RECEIVER_HEALTH_BYTES {
        return Err("receiver_health_unreadable");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK)
        .open(path)
        .map_err(|_| "receiver_health_unreadable")?;
    let opened = file.metadata().map_err(|_| "receiver_health_unreadable")?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (examined.dev(), examined.ino()) {
        return Err("receiver_health_unreadable");
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECEIVER_HEALTH_BYTES + 1).read_to_end(&mut bytes).map_err(|_| "receiver_health_unreadable")?;
    if bytes.len() as u64 > MAX_RECEIVER_HEALTH_BYTES {
        return Err("receiver_health_unreadable");
    }
    Ok(bytes)
}

/// What an input that names its receiver's health file (`receiver_health`) reads in it: the
/// seconds since the receiver's last datagram (`udp.last_datagram_at`, seconds since 1970, of a
/// datagram from an allowed source, whatever became of it), when the record is the receiver's
/// (`schema` one of [`RECEIVER_HEALTH_SCHEMAS`]), was written within `min(limit,`
/// [`RECEIVER_HEALTH_MAX_AGE_SECONDS`]`)` (`written_at_unix`) and says it is running (`state`).
/// Otherwise a fixed code: `receiver_health_missing`, `_unreadable` (not a regular file, a link,
/// too large, or cannot be opened by this account), `_invalid` (not that record, or a time of
/// another shape or ahead of now), `_old`, `receiver_not_running`, `receiver_no_datagram` (no
/// datagram input, or none since the receiver started). A time given as `null` is not said.
pub(crate) fn receiver_heard(path: &Path, now: Timestamp, limit: u64) -> std::result::Result<f64, &'static str> {
    let bytes = read_receiver_file(path)?;
    let record = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::IMPORT)
        .map_err(|_| "receiver_health_invalid")?;
    if !record.get("schema").and_then(Value::as_str).is_some_and(|s| RECEIVER_HEALTH_SCHEMAS.contains(&s)) {
        return Err("receiver_health_invalid");
    }
    let now = now.as_f64();
    let time = |value: Option<&Value>| -> std::result::Result<Option<f64>, &'static str> {
        match value {
            None | Some(Value::Null) => Ok(None),
            Some(v) => {
                let at = v.as_u64().ok_or("receiver_health_invalid")? as f64;
                if at > now + RECEIVER_CLOCK_SLACK_SECONDS { Err("receiver_health_invalid") } else { Ok(Some(at)) }
            }
        }
    };
    let written = time(record.get("written_at_unix"))?.ok_or("receiver_health_invalid")?;
    if now - written > limit.min(RECEIVER_HEALTH_MAX_AGE_SECONDS) as f64 {
        return Err("receiver_health_old");
    }
    match record.get("state") {
        Some(Value::String(state)) if state == "running" => {}
        Some(Value::String(_)) => return Err("receiver_not_running"),
        _ => return Err("receiver_health_invalid"),
    }
    let udp = match record.get("udp") {
        None | Some(Value::Null) => return Err("receiver_no_datagram"),
        Some(Value::Object(udp)) => udp,
        Some(_) => return Err("receiver_health_invalid"),
    };
    let last = time(udp.get("last_datagram_at"))?.ok_or("receiver_no_datagram")?;
    Ok((now - last).max(0.0))
}

/// The seconds since `path` was last modified at `now`, when it can be read. A time ahead of
/// `now` counts by how far ahead it is: a file dated ahead by a clock since corrected is not
/// taken for a fresh one until the clock gets there.
pub(crate) fn file_age(path: &Path, now: Timestamp) -> Option<f64> {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (now.as_f64() - d.as_secs_f64()).abs())
        .filter(|age| age.is_finite())
}

/// Add the freshness of an input that keeps its own reading state (the agents and network sensor
/// inputs) to its health entry, only when it has a limit: `stale_after_seconds`,
/// `file_age_seconds` and `stale`, true when it is following, caught up and its file is older than
/// the limit.
pub(crate) fn mark_staleness(
    entry: &mut serde_json::Value,
    path: &Path,
    limit: Option<u64>,
    state: &str,
    bytes_behind: Option<u64>,
    now: Timestamp,
) {
    let (Some(limit), Some(fields)) = (limit, entry.as_object_mut()) else { return };
    let age = file_age(path, now);
    let stale = state == "following" && bytes_behind == Some(0) && age.is_some_and(|a| a > limit as f64);
    fields.insert("stale_after_seconds".into(), limit.into());
    fields.insert("file_age_seconds".into(), age.map_or(serde_json::Value::Null, serde_json::Value::from));
    fields.insert("stale".into(), stale.into());
}

/// Whether a `new_path_start` setting asks for the end; anything but the two words is refused.
fn starts_at_end(setting: Option<&str>) -> Result<bool> {
    match setting {
        None | Some("beginning") => Ok(false),
        Some("end") => Ok(true),
        Some(_) => Err(Error::new("feed_new_path_start_invalid")),
    }
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        for (path, stale_after, start, receiver) in self
            .unifi
            .iter()
            .map(|i| (&i.path, i.stale_after_seconds, i.new_path_start.as_deref(), i.receiver_health.as_ref()))
            .chain(
                self.truenas
                    .iter()
                    .map(|i| (&i.path, i.stale_after_seconds, i.new_path_start.as_deref(), i.receiver_health.as_ref())),
            )
            .chain(
                self.flow
                    .iter()
                    .map(|i| (&i.path, i.stale_after_seconds, i.new_path_start.as_deref(), i.receiver_health.as_ref())),
            )
            .chain(
                self.otlp
                    .iter()
                    .map(|i| (&i.path, i.stale_after_seconds, i.new_path_start.as_deref(), i.receiver_health.as_ref())),
            )
        {
            starts_at_end(start)?;
            if !path.is_absolute() || path.as_os_str().len() > 4096 {
                return Err(Error::new("feed_absolute_path_required"));
            }
            validate_stale_after(stale_after)?;
            if let Some(receiver) = receiver {
                if !receiver.is_absolute() || receiver.as_os_str().len() > 4096 {
                    return Err(Error::new("feed_absolute_path_required"));
                }
                // Quiet is told from stale only against a limit.
                if stale_after.is_none() {
                    return Err(Error::new("feed_receiver_health_needs_stale_after"));
                }
            }
        }
        if let Some(otlp) = &self.otlp
            && otlp.receiver_health.is_some()
        {
            return Err(Error::new("feed_otlp_receiver_health_unsupported"));
        }
        if let Some(agents) = &self.agents {
            agents.validate()?;
        }
        if let Some(netsensor) = &self.netsensor {
            netsensor.validate(self.agents.as_ref())?;
        }
        if self.netsensors.len() > crate::net_context::MAX_EXTRA_NETSENSORS {
            return Err(Error::new("feed_netsensor_too_many"));
        }
        let mut seen_agents = std::collections::BTreeSet::new();
        let mut seen_paths = std::collections::BTreeSet::new();
        if let Some(primary) = &self.netsensor {
            seen_agents.insert(primary.agent_id.clone());
            seen_paths.insert(primary.path.clone());
            if let Some(ext) = &primary.extended_path {
                seen_paths.insert(ext.clone());
            }
        }
        for extra in &self.netsensors {
            extra.validate(self.agents.as_ref())?;
            if !seen_agents.insert(extra.agent_id.clone()) || !seen_paths.insert(extra.path.clone()) {
                return Err(Error::new("feed_netsensor_duplicate"));
            }
            if let Some(ext) = &extra.extended_path
                && !seen_paths.insert(ext.clone())
            {
                return Err(Error::new("feed_netsensor_duplicate"));
            }
        }
        if let Some(dns) = &self.dns {
            dns.validate()?;
        }
        for (_, input) in crate::record_feeds::inputs(self) {
            input.validate()?;
        }
        for (_, input) in crate::event_context::inputs(self) {
            input.validate()?;
        }
        if let Some(flow_summary) = &self.flow_summary {
            flow_summary.validate()?;
        }
        Ok(())
    }
}
pub(crate) fn is_native(event: &Map) -> bool {
    matches!(
        event.get("source_format").and_then(Value::as_str),
        Some("unifi-cef-v1" | "truenas-audit-v1" | crate::flow_alerts::FORMAT)
    )
}
pub(crate) fn initialize(conn: &Connection) -> CoreResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS manager_feed_admissions(
        id TEXT PRIMARY KEY, format TEXT NOT NULL, admitted REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS manager_feed_window ON manager_feed_admissions(format,admitted);
        CREATE TABLE IF NOT EXISTS manager_feed_urgent(id TEXT PRIMARY KEY, format TEXT NOT NULL, admitted REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS manager_feed_urgent_window ON manager_feed_urgent(format,admitted);
        CREATE TEMP TABLE IF NOT EXISTS agent_admitting(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            case_digest TEXT NOT NULL, named INTEGER, record_digest TEXT, facts TEXT, shape INTEGER,
            authenticated INTEGER NOT NULL CHECK(authenticated IN (0,1)), parts TEXT NOT NULL, details TEXT);",
    )?;
    for (column, kind) in [("named", "INTEGER"), ("record_digest", "BLOB")] {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('manager_feed_urgent') WHERE name=?1)",
            [column],
            |r| r.get(0),
        )?;
        if !exists {
            conn.execute_batch(&format!("ALTER TABLE manager_feed_urgent ADD COLUMN {column} {kind}"))?;
        }
    }
    Ok(())
}

/// New high and critical events of one native input admitted per window
/// ([`native::ADMISSION_WINDOW_SECONDS`]): their own allowance, apart from the
/// [`native::MAX_NEW_PER_WINDOW`] of lower ones.
pub const MAX_URGENT_PER_WINDOW: usize = 30;
/// Pending events of one native input a high or critical one may still join, beyond the
/// [`native::MAX_PENDING_PER_FORMAT`] that stops lower ones.
pub const URGENT_PENDING_EXTRA: usize = 50;
/// Lines read ahead of a waiting lower line to find urgent ones, at most, and how often.
pub const LOOKAHEAD_LINES: usize = 200;
const NETWORK_FIRST_LOOKAHEAD_LINES: usize = 1000;
pub const LOOKAHEAD_EVERY_SECONDS: f64 = 60.0;

/// An event's level: 0 low, 1 medium, 2 high, 3 critical (`detector_severity`); `None` otherwise.
pub(crate) fn event_rank(event: &Map) -> Option<u8> {
    match event.get("detector_severity").and_then(Value::as_str)? {
        "critical" => Some(3),
        "high" => Some(2),
        "medium" => Some(1),
        "low" => Some(0),
        _ => None,
    }
}

/// High and critical events qualify for the feed's urgent allowance, along with
/// UniFi class-200 IPS detections in network-first mode.
/// Medium flow alerts always use the lower feed allowance.
fn is_feed_urgent(event: &Map, network_first: bool) -> bool {
    event_rank(event).is_some_and(|r| r >= 2)
        || (network_first
            && event.get("source_format").and_then(Value::as_str) == Some("unifi-cef-v1")
            && event.get("signature_id").and_then(Value::as_str) == Some("200"))
}
/// Called only for new events, inside enqueue_many's immediate transaction, after
/// insertion. Counts include that insertion. Duplicates never invoke this hook.
pub(crate) fn admission(conn: &Connection, event: &Map, now: Timestamp, network_first: bool) -> CoreResult<()> {
    let format = event.get("source_format").and_then(Value::as_str).unwrap_or("");
    let id = event.get("event_id").and_then(Value::as_str).unwrap_or("");
    let reject = |code| spud_proto::Rejected::new(code);
    let score = if format == crate::flow_alerts::FORMAT {
        crate::flow_alerts::queue_priority(event)?
    } else {
        native::queue_priority(event)?
    };
    let actual = spud_core::queue::priority::priority(event, now)?.score;
    if i64::from(score) != i64::from(actual) {
        return Err(reject("feed_priority_integrity").into());
    }
    let urgent = is_feed_urgent(event, network_first);
    let pending: i64 = conn.query_row(
        "SELECT count(*) FROM events WHERE state IN ('pending','processing') AND json_extract(body,'$.source_format')=?1",
        [format], |r| r.get(0))?;
    let pending_limit = native::MAX_PENDING_PER_FORMAT + if urgent { URGENT_PENDING_EXTRA } else { 0 };
    if pending > pending_limit as i64 {
        return Err(reject("feed_pending_limit").into());
    }
    let (window_start, window_end) = admission_window(now);
    if urgent {
        let recent: i64 = conn.query_row(
            "SELECT count(*) FROM manager_feed_urgent WHERE admitted BETWEEN ?1 AND ?3 AND format=?2",
            params![window_start, format, window_end],
            |r| r.get(0),
        )?;
        if recent >= MAX_URGENT_PER_WINDOW as i64 {
            return Err(reject("feed_urgent_window_limit").into());
        }
        conn.execute(
            "INSERT OR IGNORE INTO manager_feed_urgent(id,format,admitted) VALUES(?1,?2,?3)",
            params![id, format, now.as_f64()],
        )?;
    } else {
        // The lower ones of the window: high and critical ones are not counted here.
        let recent: i64 = conn.query_row(
            "SELECT count(*) FROM (SELECT id FROM events WHERE created BETWEEN ?1 AND ?3 AND json_extract(body,'$.source_format')=?2
             UNION SELECT id FROM manager_feed_admissions WHERE admitted BETWEEN ?1 AND ?3 AND format=?2)
             WHERE id NOT IN (SELECT id FROM manager_feed_urgent WHERE format=?2 AND admitted BETWEEN ?1 AND ?3)",
            params![window_start, format, window_end],
            |r| r.get(0),
        )?;
        if recent > native::MAX_NEW_PER_WINDOW as i64 {
            return Err(reject("feed_window_limit").into());
        }
    }
    conn.execute("INSERT OR IGNORE INTO manager_feed_admissions VALUES(?1,?2,?3)", params![id, format, now.as_f64()])?;
    conn.execute(
        "DELETE FROM manager_feed_admissions WHERE admitted<?1",
        [now.as_f64() - native::ADMISSION_HISTORY_SECONDS as f64],
    )?;
    conn.execute(
        "DELETE FROM manager_feed_urgent WHERE admitted<?1",
        [now.as_f64() - native::ADMISSION_HISTORY_SECONDS as f64],
    )?;
    // These formats create a notification only for the live system ([`notify`]).
    Ok(())
}

/// The stamps counted against an input's allowance at `now`: those of the last
/// [`native::ADMISSION_WINDOW_SECONDS`], and as far ahead, so that a small step of the clock
/// back does not empty the count. What is dated further ahead was stamped by a clock since
/// corrected: counted, it would refuse the input's alerts, the high and critical ones
/// included, until the clock reached it again.
pub(crate) fn admission_window(now: Timestamp) -> (f64, f64) {
    let window = native::ADMISSION_WINDOW_SECONDS as f64;
    ((now.as_f64() - window).next_up(), now.as_f64() + window)
}

/// The live system's notification for a new case of a native feed (`[publication] role =
/// "live"`), in the admission's transaction: exactly the rules every other case has
/// (`spud_notify::outbox::admit`: high or critical only, fresh or held stale, once per case),
/// with the manager's own fixed severity, which the format's validator has already pinned to its
/// table (nothing in a line can raise it). The message carries only the case reference and the
/// severity, as every message does.
pub(crate) fn notify(conn: &Connection, event: &Map, now: Timestamp) -> CoreResult<()> {
    let reject = |code| spud_proto::Rejected::new(code);
    let id = event.get("event_id").and_then(Value::as_str).ok_or_else(|| reject("invalid_event"))?;
    let event_id = spud_proto::types::ids::EventId::parse(id)?;
    let severity = event
        .get("detector_severity")
        .and_then(Value::as_str)
        .and_then(spud_proto::types::severity::Severity::parse)
        .ok_or_else(|| reject("invalid_detector_severity"))?;
    let observed_at = event
        .get("observed_at")
        .and_then(Value::as_number)
        .and_then(spud_proto::Number::to_f64_lossy)
        .filter(|t| t.is_finite())
        .ok_or_else(|| reject("invalid_time"))?;
    let admission = spud_notify::outbox::Admission {
        event_id: &event_id,
        provenance: spud_notify::outbox::NOTIFY_PROVENANCE,
        severity,
        observed_at,
        test_event: false,
    };
    spud_notify::outbox::admit(conn, &admission, now.as_f64()).map_err(|e| reject(e.code()))?;
    Ok(())
}
pub(crate) struct Validator;
impl FormatValidator for Validator {
    fn validate(&self, format: &str, event: &Map) -> CoreResult<()> {
        let value = Value::Object(event.clone());
        match format {
            "unifi-cef-v1" => {
                native::validate_unifi(&value)?;
            }
            "truenas-audit-v1" => {
                // The site allowlist is enforced by Feed::poll before queue entry.
                // This second check protects canonical identity at the queue boundary.
                let endpoint = value
                    .get("source_occurrence")
                    .and_then(|v| v.get("endpoint"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                native::validate_nas(&value, &[endpoint])?;
            }
            crate::flow_alerts::FORMAT => crate::flow_alerts::validate_event(event)?,
            _ => {}
        }
        Ok(())
    }
}
struct Feed {
    path: PathBuf,
    format: &'static str,
    network_first: bool,
    look_ahead_after_refusal: bool,
    endpoints: Vec<String>,
    stale_after_seconds: Option<u64>,
    /// `receiver_health`: the receiver's own health file, read for `quiet`.
    receiver_health: Option<PathBuf>,
    /// `new_path_start = "end"`: a path this input never opened begins at its current end.
    new_path_at_end: bool,
    /// The site's `[flow]` networks, for naming a flow alert's networks (flow input only).
    networks: crate::flow_alerts::Networks,
    follower: Option<Follower>,
    store: FollowStore,
    state: &'static str,
    pause: Option<&'static str>,
    error: Option<&'static str>,
    /// Since when a line of this input waits for room or for its allowance, and the highest level
    /// seen waiting (Some(None): not known).
    wait_since: Option<f64>,
    wait_rank: Option<Option<u8>>,
    /// When lines were last read ahead of a waiting one.
    looked_ahead_at: f64,
}
pub(crate) struct Feeds(
    BTreeMap<&'static str, Feed>,
    Option<crate::agent_feed::AgentFeed>,
    Option<crate::net_context::NetFeed>,
    /// `[feeds.dns]`: its own state only; it never fails the loop or another input.
    Option<crate::dns_context::DnsSource>,
    /// The record files (`[feeds.gateway_settings]` and the three others), shadow only.
    Option<crate::record_feeds::RecordFeeds>,
    /// The receiver's companion context files, shown only; never fails the loop.
    Option<crate::event_context::EventContext>,
    /// Additional multi-host `[[feeds.netsensors]]` readers.
    Vec<crate::net_context::NetFeed>,
    /// Flow correlation events dropped when a single poll exceeded the dedicated capture cap.
    u64,
    /// Optional `spud-feedsd` loopback OTLP agent telemetry reader (`[feeds.otlp]`).
    Option<crate::otlp_feed::OtlpFeed>,
);
impl Feeds {
    pub fn open(config: &Config, flow: &spud_flow::site::FlowSite, state: &Path, now: Timestamp) -> Result<Self> {
        let mut feeds = BTreeMap::new();
        let inputs = [
            config.unifi.as_ref().map(|i| {
                (
                    "unifi",
                    "unifi-cef-v1",
                    &i.path,
                    Vec::new(),
                    i.stale_after_seconds,
                    i.new_path_start.as_deref(),
                    &i.receiver_health,
                )
            }),
            config.truenas.as_ref().map(|i| {
                (
                    "truenas",
                    "truenas-audit-v1",
                    &i.path,
                    i.endpoints.clone(),
                    i.stale_after_seconds,
                    i.new_path_start.as_deref(),
                    &i.receiver_health,
                )
            }),
            config.flow.as_ref().map(|i| {
                (
                    "flow",
                    crate::flow_alerts::FORMAT,
                    &i.path,
                    Vec::new(),
                    i.stale_after_seconds,
                    i.new_path_start.as_deref(),
                    &i.receiver_health,
                )
            }),
        ];
        for (name, format, path, endpoints, stale_after_seconds, start, receiver) in inputs.into_iter().flatten() {
            feeds.insert(
                name,
                Feed {
                    path: path.clone(),
                    format,
                    network_first: config.network_first,
                    look_ahead_after_refusal: config.look_ahead_after_refusal,
                    endpoints,
                    stale_after_seconds,
                    receiver_health: receiver.clone(),
                    new_path_at_end: starts_at_end(start)?,
                    networks: crate::flow_alerts::Networks::of(flow),
                    follower: None,
                    store: FollowStore::open(&state.join("follow.sqlite"), &format!("feed:{name}"), now.as_f64())?,
                    state: "waiting_for_file",
                    pause: None,
                    error: None,
                    wait_since: None,
                    wait_rank: None,
                    looked_ahead_at: f64::NEG_INFINITY,
                },
            );
        }
        let agents = config.agents.as_ref().map(|i| crate::agent_feed::AgentFeed::open(i, state, now)).transpose()?;
        // After the agents input, which opens (and creates) the evidence store it lives in.
        let net = match (&config.netsensor, &config.agents) {
            (Some(input), Some(agents)) => Some(crate::net_context::NetFeed::open(input, agents, state)?),
            (Some(_), None) => return Err(Error::new("feed_netsensor_agent_id")),
            _ => None,
        };
        let mut extra_nets = Vec::with_capacity(config.netsensors.len());
        if !config.netsensors.is_empty() {
            let Some(agents) = &config.agents else { return Err(Error::new("feed_netsensor_agent_id")) };
            for input in &config.netsensors {
                extra_nets.push(crate::net_context::NetFeed::open_multi(input, agents, state)?);
            }
        }
        let dns = config.dns.as_ref().map(|input| {
            let source = crate::dns_context::DnsSource::new(input);
            source.refresh();
            source
        });
        let records = crate::record_feeds::RecordFeeds::open(config, state, now)?;
        let context = crate::event_context::EventContext::open(config, state, now)?;
        let otlp = config.otlp.as_ref().map(|i| crate::otlp_feed::OtlpFeed::open(i, state, now)).transpose()?;
        Ok(Self(feeds, agents, net, dns, records, context, extra_nets, 0, otlp))
    }
    #[cfg(test)]
    pub fn poll(&mut self, manager: &mut Manager, now: Timestamp, headroom: u32) {
        let _ = self.poll_with_flow_capture(manager, now, headroom, false);
    }

    /// Poll all configured feeds, optionally capturing newly admitted flow/network events for
    /// cross-source intrusion chain correlation when `[detection] enable_cross_source_chains = true`.
    pub(crate) fn poll_with_flow_capture(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        headroom: u32,
        capture_flow: bool,
    ) -> Vec<Map> {
        let mut auto_pull = self.1.as_ref().is_some_and(|agents| agents.auto_pulls_enabled()).then(Vec::new);
        let mut flow_cap = capture_flow.then(FlowCapture::default);
        for feed in self.0.values_mut() {
            feed.pause = None;
            feed.error = None;
            if let Err(e) = feed.poll(manager, now, headroom, &mut auto_pull, &mut flow_cap) {
                feed.error = Some(e.code());
                feed.state = "error";
            }
        }
        // Agent records never reach the queue: this input has no manager handle at all.
        if let Some(agents) = &mut self.1 {
            agents.poll(now);
            if agents.auto_pulls_enabled() {
                for ev in auto_pull.as_deref().unwrap_or_default() {
                    agents.maybe_auto_pull(ev, now);
                }
            }
        }
        // Network sensor records: context by default, and opt-in alerts when `enable_alerts = true`.
        if let Some(net) = &mut self.2 {
            net.poll(now);
            let (mut admitted, mut refused, mut last_err) = (0u64, 0u64, None);
            for alert in net.take_alerts() {
                match crate::pipeline::admit_from(manager, "spud-netsensor", Some("netsensor"), alert, now) {
                    Ok(ack) if ack.accepted > 0 => admitted += 1,
                    Ok(_) => {}
                    Err(e) => {
                        refused += 1;
                        last_err = Some(e.code());
                    }
                }
            }
            if admitted > 0 || refused > 0 {
                net.record_alert_admission(admitted, refused, last_err);
            }
            net.poll_extended(manager, now);
        }
        for net in &mut self.6 {
            net.poll(now);
            let (mut admitted, mut refused, mut last_err) = (0u64, 0u64, None);
            for alert in net.take_alerts() {
                match crate::pipeline::admit_from(manager, "spud-netsensor", Some("netsensor"), alert, now) {
                    Ok(ack) if ack.accepted > 0 => admitted += 1,
                    Ok(_) => {}
                    Err(e) => {
                        refused += 1;
                        last_err = Some(e.code());
                    }
                }
            }
            if admitted > 0 || refused > 0 {
                net.record_alert_admission(admitted, refused, last_err);
            }
            net.poll_extended(manager, now);
        }
        // The record files: findings recorded by the playbook step in shadow, nothing queued.
        if let Some(records) = &mut self.4 {
            records.poll(manager, now);
        }
        // The context files: no manager handle; only their own store.
        if let Some(context) = &mut self.5 {
            context.poll(now);
        }
        // Optional OTLP agent telemetry feed (`[feeds.otlp]`).
        if let Some(otlp) = &mut self.8 {
            otlp.poll(manager, now);
        }
        if let Some(cap) = flow_cap {
            self.7 = self.7.saturating_add(cap.truncated);
            cap.events
        } else {
            Vec::new()
        }
    }
    pub fn health(&self, now: Timestamp) -> Result<serde_json::Value> {
        let mut out = serde_json::Map::new();
        for (name, feed) in &self.0 {
            let counts = feed.store.counters()?;
            let position = feed.store.position()?;
            let meta = std::fs::metadata(&feed.path).ok();
            let behind = position.as_ref().and_then(|p| {
                meta.as_ref().filter(|m| m.dev() == p.dev && m.ino() == p.ino).map(|m| m.len().saturating_sub(p.offset))
            });
            let file_age_seconds = meta.as_ref().and(file_age(&feed.path, now));
            let state = if feed.state == "following"
                && behind == Some(0)
                && feed.stale_after_seconds.is_some_and(|limit| file_age_seconds.is_some_and(|age| age > limit as f64))
            {
                "stale"
            } else {
                feed.state
            };
            // Quiet is not stopped (2026-11-28): with `receiver_health`, a stale input whose receiver
            // runs and heard a datagram within the limit is `quiet`. Anything the receiver's record
            // does not say leaves the state as it was.
            let receiver = feed
                .receiver_health
                .as_ref()
                .zip(feed.stale_after_seconds)
                .map(|(path, limit)| (receiver_heard(path, now, limit), limit));
            let state = match receiver {
                Some((Ok(heard), limit)) if state == "stale" && heard <= limit as f64 => "quiet",
                _ => state,
            };
            let rejected: BTreeMap<_, _> =
                counts.iter().filter_map(|(k, v)| k.strip_prefix("rejected_").map(|k| (k, *v))).collect();
            let mut entry = serde_json::json!({
                "path": feed.path, "state": state, "offset": position.map(|p| p.offset).unwrap_or(0),
                "bytes_behind": behind, "file_age_seconds": file_age_seconds,
                "lines_read": counts.get("lines").copied().unwrap_or(0),
                "admitted": counts.get("admitted").copied().unwrap_or(0),
                "duplicates": counts.get("duplicates").copied().unwrap_or(0), "rejected": rejected,
                "retention_only": counts.get("retention_only").copied().unwrap_or(0),
                "paused_polls": counts.get("paused_polls").copied().unwrap_or(0),
                "pause_reason": feed.pause, "last_error": feed.error,
                "gaps": counts.get("gaps").copied().unwrap_or(0),
            });
            if let (Some(limit), Some(fields)) = (feed.stale_after_seconds, entry.as_object_mut()) {
                fields.insert("stale_after_seconds".into(), limit.into());
            }
            // Only with `receiver_health`: what the receiver's record said (`ok` or why not), and
            // the seconds since its last datagram when known.
            if let (Some((read, _)), Some(fields)) = (receiver, entry.as_object_mut()) {
                match read {
                    Ok(heard) => {
                        fields.insert("receiver_health".into(), "ok".into());
                        fields.insert("receiver_heard_seconds".into(), (heard as u64).into());
                    }
                    Err(code) => {
                        fields.insert("receiver_health".into(), code.into());
                    }
                }
            }
            if let Some(fields) = entry.as_object_mut() {
                if feed.new_path_at_end {
                    fields.insert("new_path_start".into(), "end".into());
                }
                // Present once it happened: how a path began when it was not from its start.
                for name in ["started_at_end", "skipped_bytes_at_start", "start_at_end_not_applied"] {
                    if let Some(n) = counts.get(name) {
                        fields.insert(name.into(), (*n).into());
                    }
                }
                if *name == "flow" && self.7 > 0 {
                    fields.insert("flow_capture_truncated".into(), self.7.into());
                }
            }
            out.insert((*name).into(), entry);
        }
        if let Some(agents) = &self.1 {
            out.insert("agents".into(), agents.health(now)?);
        }
        if let Some(net) = &self.2 {
            out.insert("netsensor".into(), net.health(now)?);
        }
        for net in &self.6 {
            out.insert(format!("netsensor:{}", net.agent_id()), net.health(now)?);
        }
        if let Some(dns) = &self.3 {
            out.insert("dns".into(), dns.health(now.as_f64()));
        }
        if let Some(records) = &self.4 {
            records.health(now, &mut out)?;
        }
        if let Some(context) = &self.5 {
            context.health(now, &mut out)?;
        }
        if let Some(otlp) = &self.8 {
            out.insert("otlp".into(), otlp.health(now)?);
        }
        Ok(out.into())
    }
    /// One bounded ageing pass of the agents input's evidence store ([`crate::agent_age`]). Upkeep
    /// calls it outside the pressure pause. Its failures are its own and never fail upkeep.
    pub(crate) fn age_agents(&mut self, now: Timestamp) {
        if let Some(agents) = &mut self.1 {
            agents.age(now);
        }
        if let Some(net) = &mut self.2 {
            net.age(now);
        }
        for net in &mut self.6 {
            net.age(now);
        }
    }
    /// Wave 26C: the quiet-day spot audit's tick and the settled spot audits' case records.
    /// With `[feeds.agents.quiet_day_audit]` off (the default) no attack check is asked and no
    /// audit is started; alerts of audits started by hand are still taken. `had_attack` is asked
    /// only when the audit is on, with its severity floor. Never fails: an attack check that
    /// cannot be read blocks the automatic audit and returns a stable reason code.
    pub(crate) fn blackbox_audits(
        &mut self,
        manager: &str,
        had_attack: impl FnOnce(&str) -> Result<crate::blackbox_pull::audit::DayAttackCoverage>,
        now: Timestamp,
    ) -> (Vec<Value>, Option<&'static str>) {
        let Some(agents) = &mut self.1 else { return (Vec::new(), None) };
        use crate::blackbox_pull::audit::DayAttackCoverage;
        let mut error = None;
        if let Some(floor) = agents.quiet_day_attack_floor() {
            let coverage = had_attack(floor).unwrap_or_else(|e| DayAttackCoverage::Unknown { reason: e.code() });
            if let DayAttackCoverage::Unknown { reason } = coverage {
                error = Some(reason);
            }
            agents.quiet_day_audit_tick(coverage, now);
        }
        let records = agents.take_audit_alerts().iter().map(|a| agents.audit_alert_record(a, manager)).collect();
        (records, error)
    }
    /// Read the DNS summary snapshot again if it changed (`[feeds.dns]`; once per upkeep).
    /// Never fails: what went wrong is that input's own state.
    pub(crate) fn refresh_dns(&self) {
        if let Some(dns) = &self.3 {
            dns.refresh();
        }
    }

    /// The context files' store, for the health record (`event_context`); `null` without them.
    pub(crate) fn event_context_health(&self) -> serde_json::Value {
        self.5.as_ref().map(crate::event_context::EventContext::store_health).unwrap_or(serde_json::Value::Null)
    }

    /// What the record files' reader learned, for the health record; `null` without any of them.
    pub(crate) fn record_feeds_health(&self) -> serde_json::Value {
        self.4.as_ref().map(crate::record_feeds::RecordFeeds::learned_health).unwrap_or(serde_json::Value::Null)
    }
    /// Each native input that has a line waiting: since when, for how long, the highest level
    /// seen waiting, and how many high or critical lines were admitted ahead of waiting ones.
    pub(crate) fn waiting(&self, now: f64) -> Vec<(&'static str, serde_json::Value)> {
        self.0
            .iter()
            .map(|(name, feed)| {
                let ahead =
                    feed.store.counters().ok().and_then(|c| c.get("urgent_ahead_admitted").copied()).unwrap_or(0);
                let entry = serde_json::json!({
                    "waiting": feed.wait_since.is_some(),
                    "since": feed.wait_since,
                    "seconds": feed.wait_since.map(|s| (now - s).max(0.0).floor() as u64),
                    "highest_level": feed.wait_rank.map(crate::live::rank_words),
                    "urgent_ahead_admitted": ahead,
                });
                (*name, entry)
            })
            .collect()
    }
    /// Each device the agents input knows, for the health record; `null` without that input.
    pub(crate) fn agent_devices(&self, now: Timestamp) -> serde_json::Value {
        self.1.as_ref().map(|agents| agents.devices_health(now)).unwrap_or(serde_json::Value::Null)
    }
}
const MAX_FLOW_CAPTURE_EVENTS: usize = 256;

#[derive(Default)]
struct FlowCapture {
    events: Vec<Map>,
    truncated: u64,
}

fn record_auto_pull_candidate(admitted: &mut Option<Vec<Map>>, accepted: usize, event: Map) {
    if accepted > 0
        && let Some(events) = admitted
        && events.len() < 64
    {
        events.push(event);
    }
}

fn record_admitted_signals(
    auto_pull: &mut Option<Vec<Map>>,
    flow_cap: &mut Option<FlowCapture>,
    accepted: usize,
    event: Map,
) {
    if accepted == 0 {
        return;
    }
    if let Some(cap) = flow_cap
        && event.get("source_format").and_then(Value::as_str) == Some(crate::flow_alerts::FORMAT)
    {
        if cap.events.len() < MAX_FLOW_CAPTURE_EVENTS {
            cap.events.push(event.clone());
        } else {
            cap.truncated = cap.truncated.saturating_add(1);
        }
    }
    record_auto_pull_candidate(auto_pull, accepted, event);
}

fn feed_allowance_refused(code: &str) -> bool {
    matches!(code, "feed_window_limit" | "feed_urgent_window_limit" | "feed_pending_limit")
}

impl Feed {
    fn count(&mut self, key: &str, now: Timestamp) -> Result<()> {
        self.count_n(key, 1, now)
    }
    fn count_n(&mut self, key: &str, n: u64, now: Timestamp) -> Result<()> {
        if let Some(p) = self.store.position()? {
            self.store.commit_with(&p, &[], 0, 0, &[(key, n)], now.as_f64())?;
        }
        Ok(())
    }
    /// A line of this input waits; `rank` is its level when known (`Some(None)`: not known).
    fn wait(&mut self, now: Timestamp, rank: Option<Option<u8>>) {
        if self.wait_since.is_none() {
            self.wait_since = Some(now.as_f64());
        }
        let rank = rank.flatten();
        self.wait_rank = Some(match self.wait_rank {
            Some(Some(a)) => Some(rank.map_or(a, |r| r.max(a))),
            _ => rank,
        });
    }
    /// One line as an event of this input, or why not.
    fn parse(&self, line: &[u8], now: Timestamp) -> Result<Map> {
        if self.format == crate::flow_alerts::FORMAT {
            crate::flow_alerts::project(line, &self.networks, now.as_f64())
        } else {
            spud_proto::strict::parse(line, &spud_proto::strict::Limits::EVENT)
                .map_err(|e| Error::new(e.code()))
                .and_then(|v| {
                    native::validate_for_admission(
                        &v,
                        self.format,
                        &self.endpoints.iter().map(String::as_str).collect::<Vec<_>>(),
                        now.as_f64(),
                    )
                    .map_err(|e| Error::new(e.code()))
                })
        }
    }
    /// Read ahead of a waiting line without advancing the cursor. With only reserve
    /// slots available, candidates must qualify for the reserve. Otherwise urgent
    /// rows can jump a waiting lower row, or lower rows can use the ordinary room
    /// when the head itself exhausted the urgent allowance.
    fn look_ahead(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        mut ordinary_slots: i64,
        refused_urgent: Option<bool>,
        auto_pull: &mut Option<Vec<Map>>,
        flow_cap: &mut Option<FlowCapture>,
    ) -> Result<()> {
        // A last time ahead of `now` is a clock since set back: it holds nothing up.
        if (0.0..LOOKAHEAD_EVERY_SECONDS).contains(&(now.as_f64() - self.looked_ahead_at)) {
            return Ok(());
        }
        self.looked_ahead_at = now.as_f64();
        let Some(f) = self.follower.as_mut() else { return Ok(()) };
        let limit = if self.network_first { NETWORK_FIRST_LOOKAHEAD_LINES } else { LOOKAHEAD_LINES };
        let batch = f.poll_limited(limit)?;
        let mut admitted = 0u64;
        let mut urgent_spent = refused_urgent == Some(true);
        let mut lower_spent = refused_urgent == Some(false);
        for line in batch.lines.iter().skip(1) {
            let Ok(event) = self.parse(line, now) else { continue };
            let rank = event_rank(&event);
            let feed_urgent = is_feed_urgent(&event, self.network_first);
            let eligible = if ordinary_slots <= 0 {
                spud_core::queue::is_urgent_event(&event, self.network_first)
            } else {
                feed_urgent || refused_urgent == Some(true)
            };
            if !eligible || (feed_urgent && urgent_spent) || (!feed_urgent && lower_spent) {
                self.wait(now, Some(rank));
                continue;
            }
            let admission = if self.look_ahead_after_refusal {
                manager.queue.0.enqueue_for_look_ahead(&event, now)
            } else {
                manager.queue.0.enqueue_many(std::slice::from_ref(&event), now)
            };
            match admission {
                Ok(a) => {
                    admitted = admitted.saturating_add(a.accepted as u64);
                    ordinary_slots -= a.accepted as i64;
                    record_admitted_signals(auto_pull, flow_cap, a.accepted, event);
                }
                Err(e) if self.look_ahead_after_refusal && feed_allowance_refused(e.code()) => {
                    self.wait(now, Some(rank));
                    if feed_urgent {
                        urgent_spent = true;
                    } else {
                        lower_spent = true;
                    }
                    if urgent_spent && lower_spent {
                        break;
                    }
                }
                Err(e) if self.look_ahead_after_refusal && e.code() == "queue_ordinary_candidate_bytes" => {
                    self.wait(now, Some(rank));
                }
                Err(_) => {
                    self.wait(now, Some(rank));
                    break;
                }
            }
        }
        if admitted > 0 {
            self.count_n("urgent_ahead_admitted", admitted, now)?;
        }
        Ok(())
    }
    fn reject_key(&self, code: &str, pending: &[(String, u64)]) -> Result<String> {
        let counts = self.store.counters()?;
        let key = format!("rejected_{code}");
        // Include this batch's counters, not just previously committed codes.
        let names: std::collections::BTreeSet<_> = counts
            .keys()
            .chain(pending.iter().map(|(k, _)| k))
            .filter(|k| k.starts_with("rejected_") && k.as_str() != "rejected_other")
            .collect();
        Ok(if names.contains(&key) || names.len() < 15 { key } else { "rejected_other".into() })
    }

    fn poll(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        headroom: u32,
        auto_pull: &mut Option<Vec<Map>>,
        flow_cap: &mut Option<FlowCapture>,
    ) -> Result<()> {
        if self.follower.is_none() {
            match std::fs::symlink_metadata(&self.path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.state = "waiting_for_file";
                    return Ok(());
                }
                _ => {}
            }
            let history = self.store.path_history(&self.path)?;
            let at_end = self.new_path_at_end && history == PathHistory::NeverSeen;
            let (f, gaps) = if at_end {
                Follower::open(&self.path, None, Start::End)?
            } else {
                Follower::open(&self.path, self.store.position()?.as_ref(), Start::Beginning)?
            };
            let mut counts: Vec<(&str, u64)> = Vec::new();
            if at_end {
                counts.push(("started_at_end", 1));
                counts.push(("skipped_bytes_at_start", f.position().offset));
            } else if self.new_path_at_end && history == PathHistory::Unrecorded {
                counts.push(("start_at_end_not_applied", 1));
            }
            self.store.commit_opened(&self.path, &f.position(), &gaps, &counts, now.as_f64())?;
            self.follower = Some(f);
        }
        self.state = "following";
        for _ in 0..native::MAX_BATCH_EVENTS {
            let Some(f) = self.follower.as_mut() else { break };
            let batch = f.poll_limited(1)?;
            if batch.is_idle() {
                self.wait_since = None;
                self.wait_rank = None;
                break;
            }
            // Asked only when there is something to store: an idle feed costs no query. With no
            // room at all, nothing is read; with room only in the share held back for high and
            // critical alerts, only such a line goes on (and lower lines are read past for them).
            let hot: i64 = manager.hot_usage()?.0.values().sum();
            let queue = &manager.queue.0;
            let ordinary_slots = i64::from(queue.ordinary_capacity_events()) - hot.saturating_add(i64::from(headroom));
            if hot >= i64::from(queue.max_events) || queue.used_bytes()? >= queue.capacity_bytes() {
                self.wait(now, None);
                self.pause = Some("queue_capacity_no_events_accepted");
                self.count("paused_polls", now)?;
                break;
            }
            let mut counts = Vec::<(String, u64)>::new();
            if batch.oversize_lines > 0 {
                counts.push((self.reject_key("json_too_large", &counts)?, u64::from(batch.oversize_lines)));
            }
            for line in &batch.lines {
                let parsed = self.parse(line, now);
                // No room but the urgent share: ordinary lines wait, and lines behind are read
                // for network attack / high / critical alerts.
                let queue_urgent =
                    parsed.as_ref().is_ok_and(|event| spud_core::queue::is_urgent_event(event, self.network_first));
                if ordinary_slots <= 0 && !queue_urgent {
                    self.wait(now, Some(parsed.as_ref().ok().and_then(event_rank)));
                    self.pause = Some("queue_capacity_no_events_accepted");
                    self.count("paused_polls", now)?;
                    self.look_ahead(manager, now, 0, None, auto_pull, flow_cap)?;
                    return Ok(());
                }
                match parsed {
                    Err(e) if matches!(e.code(), "retention_only_event" | "nas_retention_only") => {
                        counts.push(("retention_only".into(), 1))
                    }
                    Err(e) => counts.push((self.reject_key(e.code(), &counts)?, 1)),
                    Ok(event) => {
                        let rank = event_rank(&event);
                        match manager.queue.0.enqueue_many(std::slice::from_ref(&event), now) {
                            Ok(a) => {
                                counts.push(("admitted".into(), a.accepted as u64));
                                counts.push(("duplicates".into(), a.duplicates as u64));
                                record_admitted_signals(auto_pull, flow_cap, a.accepted, event);
                            }
                            // No room on the disk: nothing behind this line fits either, so nothing is
                            // read ahead; and the count of it may not fit, which is no fault of the input's.
                            Err(e) if e.is_storage_full() => {
                                self.wait(now, Some(rank));
                                self.pause = Some(e.code());
                                let counted = self.count("paused_polls", now);
                                return counted
                                    .or_else(|e| if e.code() == "store_disk_full" { Ok(()) } else { Err(e) });
                            }
                            Err(e)
                                if feed_allowance_refused(e.code())
                                    || e.code() == "queue_capacity_no_events_accepted" =>
                            {
                                self.wait(now, Some(rank));
                                self.pause = Some(e.code());
                                self.count("paused_polls", now)?;
                                if self.look_ahead_after_refusal && feed_allowance_refused(e.code()) {
                                    let feed_urgent = is_feed_urgent(&event, self.network_first);
                                    self.look_ahead(
                                        manager,
                                        now,
                                        ordinary_slots,
                                        Some(feed_urgent),
                                        auto_pull,
                                        flow_cap,
                                    )?;
                                } else if !queue_urgent {
                                    self.look_ahead(manager, now, 0, None, auto_pull, flow_cap)?;
                                }
                                return Ok(());
                            }
                            Err(e)
                                if matches!(e.code(), "queue_evidence_integrity" | "archived_evidence_integrity") =>
                            {
                                counts.push((self.reject_key(e.code(), &counts)?, 1));
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
            }
            self.wait_since = None;
            self.wait_rank = None;
            let gaps = batch.gaps.clone();
            let lines = batch.lines.len() as u64;
            let oversize = u64::from(batch.oversize_lines);
            let Some(f) = self.follower.as_mut() else { break };
            let position = f.advance(batch)?;
            self.store.commit_with(
                &position,
                &gaps,
                lines,
                oversize,
                &counts.iter().map(|(k, v)| (k.as_str(), *v)).collect::<Vec<_>>(),
                now.as_f64(),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod auto_pull_candidate_tests {
    use super::*;

    #[test]
    fn maps_are_only_retained_with_an_active_collector() {
        let mut off = None;
        let mut on = Some(Vec::new());
        for n in 0..65 {
            record_auto_pull_candidate(&mut off, 1, spud_proto::map_of([("n", n)]));
            record_auto_pull_candidate(&mut on, 1, spud_proto::map_of([("n", n)]));
        }
        assert!(off.is_none());
        assert_eq!(on.as_ref().map(Vec::len), Some(64));
        let mut no_admission = Some(Vec::new());
        record_auto_pull_candidate(&mut no_admission, 0, Map::new());
        assert_eq!(no_admission.as_ref().map(Vec::capacity), Some(0));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod refused_head_tests {
    use super::*;
    use spud_store::rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::{
        io::Write,
        os::unix::fs::PermissionsExt,
        sync::{Arc, Mutex},
    };

    fn watch_sql(db: &mut Connection) -> Arc<Mutex<Vec<String>>> {
        db.set_prepared_statement_cache_capacity(0);
        let trace = Arc::new(Mutex::new(Vec::new()));
        let copy = trace.clone();
        db.authorizer(Some(move |ctx: AuthContext<'_>| {
            if matches!(
                ctx.action,
                AuthAction::Select
                    | AuthAction::Read { .. }
                    | AuthAction::Insert { .. }
                    | AuthAction::Update { .. }
                    | AuthAction::Delete { .. }
                    | AuthAction::Transaction { .. }
                    | AuthAction::Pragma { .. }
            ) {
                copy.lock().unwrap().push(format!("{:?}", ctx.action));
            }
            Authorization::Allow
        }))
        .unwrap();
        trace
    }

    fn run(opt_in: bool) -> (String, usize, usize, serde_json::Value) {
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = root.path().join("shadow-manager-fixture");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let feed_path = root.path().join("flow.jsonl");
        let setting = if opt_in {
            "[feeds]
look_ahead_after_refusal = true
"
        } else {
            ""
        };
        let site = crate::site::SiteConfig::from_toml_str(&format!(
            "schema=1
{setting}[feeds.flow]
path={feed_path:?}"
        ))
        .unwrap();
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
        crate::day_counts::start(manager.queue.0.db_mut(), crate::day_counts::Kind::Cases, now.as_f64()).unwrap();
        let mut feeds = Feeds::open(site.feeds(), site.flow(), &state, now).unwrap();
        let line = |n: u32, high: bool| {
            spud_flow::detector::Alert {
                bytes_last_hour: None,
                defense_flow_type: if high { "vertical_scan" } else { "new_admin_path" },
                distinct_hosts: None,
                distinct_ports: high.then_some(20),
                dst_network: Some("local".into()),
                dstip: Some("192.0.2.20".into()),
                dstport: (!high).then_some(22),
                list: None,
                mac: None,
                observed_at: now.as_f64() + f64::from(n) / 100.0,
                sampling_rate: None,
                src_network: "external".into(),
                srcip: "203.0.113.7".into(),
                bytes: None,
                direction: None,
                in_if: None,
                out_if: None,
                packets: None,
                proto: None,
                proto_num: None,
                srcport: None,
                tcp_flags: None,
            }
            .to_json_line()
            .unwrap()
        };
        let first: Vec<_> = (0..30).flat_map(|n| line(n, true)).collect();
        std::fs::write(&feed_path, &first).unwrap();
        for _ in 0..6 {
            feeds.poll(&mut manager, now, 0);
        }
        assert_eq!(feeds.health(now).unwrap()["flow"]["admitted"], 30);
        let head = line(30, true);
        let lower = line(31, false);
        let mut file = std::fs::OpenOptions::new().append(true).open(feed_path).unwrap();
        file.write_all(&head).unwrap();
        file.write_all(&lower).unwrap();
        let queue_sql = watch_sql(manager.queue.0.db_mut().conn_mut());
        let follow_sql = watch_sql(feeds.0.get_mut("flow").unwrap().store.connection_mut());
        feeds.poll(&mut manager, now, 0);

        let (queue_count, follow_count, digest) = {
            let queue = queue_sql.lock().unwrap();
            let follow = follow_sql.lock().unwrap();
            let identity = format!(
                "{}
-- follower --
{}",
                queue.join(
                    "
"
                ),
                follow.join(
                    "
"
                )
            );
            (queue.len(), follow.len(), spud_proto::digest::sha256_hex(identity.as_bytes()).to_string())
        };
        let health = feeds.health(now).unwrap();
        let waiting = feeds.waiting(now.as_f64());
        assert_eq!(health["flow"]["pause_reason"], "feed_urgent_window_limit");
        assert_eq!(health["flow"]["offset"], first.len());
        assert_eq!(health["flow"]["admitted"], 30);
        assert_eq!(waiting[0].1["urgent_ahead_admitted"], usize::from(opt_in));
        assert_eq!(manager.hot_usage().unwrap().0.values().sum::<i64>(), 30 + i64::from(opt_in));
        let projected =
            crate::flow_alerts::project(&lower, &crate::flow_alerts::Networks::of(site.flow()), now.as_f64()).unwrap();
        let id = projected["event_id"].as_str().unwrap();
        assert_eq!(manager.case(id).is_ok(), opt_in);
        (digest, queue_count, follow_count, waiting[0].1.clone())
    }

    #[test]
    fn urgent_head_refusal_matches_head_unless_look_ahead_is_enabled() {
        let default = run(false);
        eprintln!("high-head default SQL {:?}; health {}", (&default.0, default.1, default.2), default.3);
        // Taken with the same fixture in the 61be1c82 export.
        assert_eq!(default.0, "5bccdbf47f6701b4f9a2c3d26e25416247ada7d7226cd69a3259aaec47353864");
        assert_eq!((default.1, default.2), (51, 24));
        assert_eq!(
            default.3,
            serde_json::json!({
                "highest_level": "high", "seconds": 0, "since": 1_800_000_000.0,
                "urgent_ahead_admitted": 0, "waiting": true,
            })
        );
        let enabled = run(true);
        eprintln!("high-head opt-in SQL {:?}; health {}", (&enabled.0, enabled.1, enabled.2), enabled.3);
        assert!(enabled.1 > default.1);
        assert!(enabled.2 > default.2);
    }

    /// A flow feed whose file holds these high (`true`) and lower lines, polled by the caller.
    fn flow(levels: &[bool], now: Timestamp) -> (tempfile::TempDir, Manager, Feeds) {
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = root.path().join("shadow-manager-fixture");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let feed_path = root.path().join("flow.jsonl");
        let site =
            crate::site::SiteConfig::from_toml_str(&format!("schema=1\n[feeds.flow]\npath={feed_path:?}")).unwrap();
        std::fs::write(&feed_path, flow_lines(levels, now)).unwrap();
        let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
        crate::day_counts::start(manager.queue.0.db_mut(), crate::day_counts::Kind::Cases, now.as_f64()).unwrap();
        let feeds = Feeds::open(site.feeds(), site.flow(), &state, now).unwrap();
        (root, manager, feeds)
    }

    fn flow_lines(levels: &[bool], now: Timestamp) -> Vec<u8> {
        levels
            .iter()
            .enumerate()
            .flat_map(|(n, high)| {
                spud_flow::detector::Alert {
                    bytes_last_hour: None,
                    defense_flow_type: if *high { "vertical_scan" } else { "new_admin_path" },
                    distinct_hosts: None,
                    distinct_ports: high.then_some(20),
                    dst_network: Some("local".into()),
                    dstip: Some("192.0.2.20".into()),
                    dstport: (!high).then_some(22),
                    list: None,
                    mac: None,
                    observed_at: now.as_f64() + n as f64 / 100.0,
                    sampling_rate: None,
                    src_network: "external".into(),
                    srcip: "203.0.113.7".into(),
                    bytes: None,
                    direction: None,
                    in_if: None,
                    out_if: None,
                    packets: None,
                    proto: None,
                    proto_num: None,
                    srcport: None,
                    tcp_flags: None,
                }
                .to_json_line()
                .unwrap()
            })
            .collect()
    }

    /// Let a database grow no further, and use up the room left in the pages of `table`.
    fn fill(conn: &Connection, table: &str, insert: &str) {
        conn.execute_batch(table).unwrap();
        let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        conn.query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get::<_, i64>(0)).unwrap();
        let mut n = 0;
        while conn.execute(insert, [n]).is_ok() {
            n += 1;
        }
    }

    fn make_room(conn: &Connection) {
        conn.query_row("PRAGMA max_page_count=1073741823", [], |r| r.get::<_, i64>(0)).unwrap();
    }

    #[test]
    fn a_full_disk_pauses_the_feed_and_the_line_is_taken_when_there_is_room() {
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        for (levels, follower_too) in [([true; 10], true), ([true; 10], false), ([false; 10], false)] {
            let (root, mut manager, mut feeds) = flow(&[], now);
            feeds.poll(&mut manager, now, 0);
            let lines = flow_lines(&levels, now);
            std::fs::write(root.path().join("flow.jsonl"), &lines).unwrap();
            fill(manager.queue.0.db().conn(), "CREATE TABLE fill(x)", "INSERT INTO fill VALUES(zeroblob(2000+?1%2))");
            // The pages the queue has may hold some of them yet.
            for _ in 0..4 {
                feeds.poll(&mut manager, now, 0);
            }
            if follower_too {
                let conn = feeds.0.get_mut("flow").unwrap().store.connection_mut();
                conn.execute("UPDATE follow_counters SET name='x' WHERE name='paused_polls'", []).unwrap();
                fill(conn, "", "INSERT INTO follow_counters VALUES('x',?1,1)");
                feeds.poll(&mut manager, now, 0);
            }
            let health = feeds.health(now).unwrap();
            let flow = &health["flow"];
            assert_eq!(
                (&flow["state"], &flow["pause_reason"], &flow["last_error"]),
                (&"following".into(), &"store_disk_full".into(), &serde_json::Value::Null)
            );
            // Not advanced past, not refused: the line waits where it is, and shows as waiting.
            assert!(flow["offset"].as_u64().unwrap() < lines.len() as u64);
            assert!(flow["admitted"].as_u64().unwrap() < 10);
            assert_eq!(flow["rejected"], serde_json::json!({}));
            assert_eq!(flow["paused_polls"].as_u64().unwrap() > 0, !follower_too);
            assert_eq!(feeds.waiting(now.as_f64())[0].1["waiting"], true);
            // Nothing was read ahead: nothing behind it would fit either.
            assert_eq!(feeds.0["flow"].looked_ahead_at, f64::NEG_INFINITY);

            make_room(manager.queue.0.db().conn());
            make_room(feeds.0.get_mut("flow").unwrap().store.connection_mut());
            for _ in 0..4 {
                feeds.poll(&mut manager, now, 0);
            }
            let health = feeds.health(now).unwrap();
            assert_eq!(
                (&health["flow"]["pause_reason"], &health["flow"]["admitted"]),
                (&serde_json::Value::Null, &10.into())
            );
            assert_eq!(health["flow"]["offset"], lines.len());
        }
    }

    #[test]
    fn stamps_of_a_clock_since_set_back_use_no_allowance() {
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        for (ahead, taken) in [(86_400.0, true), (100.0, false)] {
            for high in [true, false] {
                let (_root, mut manager, mut feeds) = flow(&[high], now);
                let conn = manager.queue.0.db().conn();
                for n in 0..40 {
                    let table = if high { "manager_feed_urgent" } else { "manager_feed_admissions" };
                    conn.execute(
                        &format!("INSERT INTO {table}(id,format,admitted) VALUES(?1,?2,?3)"),
                        params![format!("future-{n}"), crate::flow_alerts::FORMAT, now.as_f64() + ahead],
                    )
                    .unwrap();
                }
                feeds.poll(&mut manager, now, 0);
                let health = feeds.health(now).unwrap();
                let refused = if high { "feed_urgent_window_limit" } else { "feed_window_limit" };
                let expected: serde_json::Value = if taken { serde_json::Value::Null } else { refused.into() };
                assert_eq!(health["flow"]["pause_reason"], expected);
                assert_eq!(health["flow"]["admitted"], u8::from(taken));
            }
        }
    }

    #[test]
    fn a_file_dated_ahead_of_now_is_as_old_as_it_is_far_ahead() {
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        for ahead in [-90.0, 0.0, 90.0, 86_400.0f64] {
            let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(now.as_f64() + ahead);
            file.as_file().set_modified(at).unwrap();
            assert_eq!(file_age(file.path(), now), Some(ahead.abs()));
        }
    }

    #[test]
    fn a_clock_set_back_does_not_stop_reading_ahead() {
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        let (_root, mut manager, mut feeds) = flow(&[true], now);
        let feed = feeds.0.get_mut("flow").unwrap();
        feed.poll(&mut manager, now, 0, &mut None, &mut None).unwrap();
        for (last, again) in [(now.as_f64() + 3600.0, true), (now.as_f64() - 59.0, false), (now.as_f64() - 60.0, true)]
        {
            feed.looked_ahead_at = last;
            feed.look_ahead(&mut manager, now, 0, None, &mut None, &mut None).unwrap();
            assert_eq!(feed.looked_ahead_at, if again { now.as_f64() } else { last });
        }
    }
}
