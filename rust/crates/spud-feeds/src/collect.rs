//! The storage-server collector: fetch audit rows over the management interface, turn the ones
//! the defence system wants into `truenas-audit-v1` events, and remember where each server and
//! service continues.
//!
//! **Same events as the older collector and receiver.** Each row has exactly the five fields
//! [`nas_api::FIELDS`] and is checked strictly (one bad row refuses the whole answer). Rows that are
//! identical in all five fields are numbered 0, 1, 2 … (`occurrence`); identical rows share their
//! message time, so the numbering depends only on the rows of that one second, and every second
//! is always read whole by one query. The event is [`nas::project`] of (server name, row,
//! occurrence), so its id is the one the older pair gives. Only failures of any kind and the
//! `SYSTEM` `ESCALATION` event become events; the rest are counted and never written.
//!
//! **Windows.** Whole seconds. A server and service that has never been read starts 70 seconds
//! back (counted as started without history). The first window of each poll re-reads the last
//! [`OVERLAP`] seconds (never before where collection started) and runs to the earlier of
//! now − 10 and the place + 120, as the older collector does. While behind, later windows of the
//! same poll continue from the place, up to [`MAX_WINDOW`] seconds each, until the query budget
//! is spent. A window that returns exactly [`LIMIT`] rows is split in two and asked again, down to
//! one second; a one-second window that still returns the limit keeps its rows and is recorded as
//! a gap (completeness unknown).
//!
//! **Two clocks.** Rows carry the server's time. When the connection gives the server's clock
//! (the `Date` of the WebSocket opening answer), "now" for the windows is the earlier of the two
//! clocks, so a server clock that runs behind ours never lets the place pass the rows it is still
//! writing. When the server's clock is behind the saved place, the first window re-reads the
//! last [`OVERLAP`] seconds by the server's clock, up to the place, without moving it (counted
//! `server_clock_behind_rereads`). The difference is shown in health (review F2).
//! A server that does not give its clock (RFC 9110 allows an answer without a `Date`; health says
//! `server_date_missing`) leaves ours unchecked: while ours is ahead, windows end at times the
//! server has not reached, and the place passes rows it has yet to write. So when our clock is
//! then found to have been set back by more than the overlap re-reads, each service starts again
//! from `max_catch_up_secs` back at once, recorded as a `clock_step` gap (Wave 19M). A smaller
//! step back is refused (`clock_backwards`) until the clock has caught up.
//!
//! **The place** (per server and service) is saved in `collector.json` in the private state
//! directory, written whole and atomically, and only after the window's events have been
//! appended and synced to the output. A crash before the save re-reads that window after restart
//! and writes the same events again, byte for byte with the same ids; the manager drops repeated
//! ids durably (spudd's native feeds keep every admitted id, hot, archived and sealed). A crash
//! never loses an event: nothing moves the place past rows whose events are not yet on disk.
//! The ids of rows read in the overlap are kept (bounded, [`RECENT_PER_SOURCE`]) and saved with
//! the place, so the normal overlap re-read writes nothing twice; a late row inside the overlap is
//! new and is written. A row is remembered only after its event was appended, so a part that
//! failed to write is read and written again by the next poll.
//!
//! **Gaps are recorded and counted**, never silent: a saturated second; a server whose oldest kept
//! row is later than the place when catching up after more than [`RETENTION_PROBE_LAG`] seconds
//! (one extra `audit.query` for the oldest row: if it is later than the place, the rows between
//! may have been removed by the server; an empty or quiet server cannot be told apart, so this is
//! "possible"); an outage longer than `max_catch_up_secs`, whose older part is skipped; a clock of
//! ours that was ahead and was set back (the span is also read again).
//!
//! **Bounds.** At most `query_budget` queries per server per poll, [`LIMIT`] rows per query, one
//! connection and one request at a time, a deadline per step and per poll, a growing back-off after
//! failures. One server failing does not stop the others, and one service of a server whose rows or
//! answers are refused does not stop the other: its own place stays, the poll is reported as
//! failed, and the server is asked again at the ordinary interval.

use crate::nas;
use crate::nas_api;
use crate::output::{Appender, write_snapshot};
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value, canonical, digest::digest_value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SERVICES: [&str; 2] = ["SYSTEM", "SUDO"];
/// Rows asked for per query (the older collector's limit).
pub const LIMIT: usize = 200;
/// Seconds re-read at the start of each poll.
pub const OVERLAP: i64 = 120;
/// Where a server and service with no history starts, seconds back.
pub const FIRST_LOOKBACK: i64 = 70;
/// The newest second asked for is now − this.
pub const SETTLE: i64 = 10;
/// How far the first window of a poll runs past the place.
pub const STEP: i64 = 120;
/// Longest window.
pub const MAX_WINDOW: i64 = 300;
/// How long unique-row counts are kept for the summary's record count.
pub const RETENTION_SECS: i64 = 7 * 86_400;
/// Remembered row ids per server and service (for the overlap).
pub const RECENT_PER_SOURCE: usize = 4096;
/// Behind by more than this, the first poll checks for rows the server no longer holds.
pub const RETENTION_PROBE_LAG: i64 = 3600;
/// A saved place or time more than this far ahead of our clock means our clock was set ahead and
/// then back: the server and service start again from `max_catch_up_secs` back (review F8).
pub const CLOCK_STEP_RESET: i64 = 3600;
/// Failed sign-ins in a row before the collector stops signing in (review F9).
pub const AUTH_FAILURES_BEFORE_HOLD: u32 = 3;
/// How long it then waits, unless the credential file changes first.
pub const AUTH_HOLD_SECS: i64 = 6 * 3600;
/// A difference between the server's clock and ours larger than this, either way, is shown in
/// health (`server_clock_skew_large`).
pub const SKEW_WARN_SECS: i64 = 60;
/// Recorded gaps kept per server (all are counted).
pub const KEPT_GAPS: usize = 16;
pub const MAX_SERVERS: usize = 2;
pub const STATE_FORMAT: &str = "spudguard.feeds-collector-state";
pub const STATE_VERSION: u32 = 1;
pub const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
const MIN_CLOCK: i64 = 180;
const MAX_CLOCK: i64 = 4_102_444_800;
const MAX_RECORDS: u64 = 100_000;

/// Refusal codes of this module (the transport's are in [`nas_api::CODES`], [`crate::ws::CODES`]
/// and [`crate::credential::CODES`]).
pub const CODES: &[&str] = &[
    "clock_invalid",
    "clock_backwards",
    "invalid_source_metadata",
    "event_projection_failed",
    "poll_deadline",
    "stopping",
    "output_write_failed",
    "output_sync_failed",
    "collector_state_invalid",
    "collector_state_save_failed",
    "collector_snapshot_failed",
    "collector_lock_failed",
    "auth_held",
];

fn default_interval() -> u64 {
    60
}
fn default_step() -> u64 {
    10
}
fn default_deadline() -> u64 {
    50
}
fn default_budget() -> u32 {
    12
}
fn default_backoff() -> u64 {
    900
}
fn default_catch_up() -> u64 {
    86_400
}
fn default_port() -> u16 {
    443
}

/// `truenas.collect` in the service configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectConfig {
    /// Seconds between polls of one server (30 to 3600).
    #[serde(default = "default_interval")]
    pub poll_interval_secs: u64,
    /// Longest wait for any one step: connect, handshake, one answer (2 to 20).
    #[serde(default = "default_step")]
    pub step_timeout_secs: u64,
    /// Longest whole poll of one server (at least two steps, less than the interval).
    #[serde(default = "default_deadline")]
    pub poll_deadline_secs: u64,
    /// Most queries to one server in one poll (2 to 32).
    #[serde(default = "default_budget")]
    pub query_budget: u32,
    /// Longest wait after repeated failures (the interval to 3600).
    #[serde(default = "default_backoff")]
    pub max_backoff_secs: u64,
    /// Longest outage caught up; anything older is skipped and recorded as a gap (600 to 604800).
    #[serde(default = "default_catch_up")]
    pub max_catch_up_secs: u64,
    /// The health summary file; by default `truenas.health_snapshot`.
    pub health_snapshot: Option<String>,
    pub servers: Vec<ServerConfig>,
    /// The hourly inventory ([`crate::nas_extra`]); off when absent.
    #[serde(default)]
    pub inventory: Option<crate::nas_extra::InventoryConfig>,
    /// The `MIDDLEWARE` audit ([`crate::nas_extra`]); off when absent.
    #[serde(default)]
    pub middleware: Option<crate::nas_extra::MiddlewareConfig>,
    /// Who and what for each written event ([`crate::audit_context`]); off when absent.
    #[serde(default)]
    pub context: Option<crate::audit_context::ContextConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The server's name: the `endpoint` of its events and of its credential file.
    pub name: String,
    pub address: IpAddr,
    #[serde(default = "default_port")]
    pub port: u16,
    /// The name or address the certificate must carry (with `ca_file`); by default `address`.
    pub tls_name: Option<String>,
    /// A certificate file used as the only trust anchor for this server.
    pub ca_file: Option<PathBuf>,
    /// SHA-256 of the server's certificate, 64 lowercase hex digits.
    pub sha256: Option<String>,
    pub credential_file: PathBuf,
    /// A local address to connect from.
    pub bind: Option<IpAddr>,
}

pub fn is_server_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl ServerConfig {
    pub fn tls_name(&self) -> String {
        self.tls_name.clone().unwrap_or_else(|| self.address.to_string())
    }
}

impl CollectConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        let abs = |p: &Path| p.is_absolute() && p.as_os_str().len() <= 4096;
        if !(30..=3600).contains(&self.poll_interval_secs)
            || !(2..=20).contains(&self.step_timeout_secs)
            || self.poll_deadline_secs < 2 * self.step_timeout_secs
            || self.poll_deadline_secs >= self.poll_interval_secs
            || !(self.poll_interval_secs..=3600).contains(&self.max_backoff_secs)
            || !(600..=604_800).contains(&self.max_catch_up_secs)
        {
            return Err("config_collect_interval_out_of_range");
        }
        if !(2..=32).contains(&self.query_budget) {
            return Err("config_collect_budget_out_of_range");
        }
        if let Some(i) = &self.inventory {
            i.validate()?;
        }
        if let Some(m) = &self.middleware {
            m.validate()?;
        }
        if self.servers.is_empty() || self.servers.len() > MAX_SERVERS {
            return Err("config_collect_servers_count");
        }
        let mut names: Vec<&str> = Vec::new();
        for s in &self.servers {
            if !is_server_name(&s.name) {
                return Err("config_server_name_invalid");
            }
            if names.contains(&s.name.as_str()) {
                return Err("config_server_name_repeated");
            }
            names.push(&s.name);
            if s.port == 0 {
                return Err("config_server_port_invalid");
            }
            if s.ca_file.is_none() && s.sha256.is_none() {
                return Err("config_server_trust_missing");
            }
            if let Some(pin) = &s.sha256
                && nas_api::parse_pin(pin).is_none()
            {
                return Err("config_server_pin_invalid");
            }
            if s.ca_file.as_deref().is_some_and(|p| !abs(p)) || !abs(&s.credential_file) {
                return Err("config_path_not_absolute");
            }
            if rustls::pki_types::ServerName::try_from(s.tls_name()).is_err() || s.tls_name().len() > 253 {
                return Err("config_server_tls_name_invalid");
            }
            if let Some(b) = s.bind
                && b.is_ipv4() != s.address.is_ipv4()
            {
                return Err("config_server_bind_family");
            }
        }
        Ok(())
    }
}

/// Where the output lines go. Lines are complete event lines with their newline.
pub trait Sink: Send {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str>;
    /// Make every appended line durable.
    fn sync(&mut self) -> Result<(), &'static str>;
}

impl Sink for Appender {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        Appender::append(self, line).map_err(|_| "output_write_failed")
    }
    fn sync(&mut self) -> Result<(), &'static str> {
        Appender::sync(self).map_err(|_| "output_sync_failed")
    }
}

/// The output shared with the service's other storage-server inputs.
pub struct SharedSink(pub Arc<Mutex<Appender>>);

impl Sink for SharedSink {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        self.0.lock().map_err(|_| "collector_lock_failed")?.append(line).map_err(|_| "output_write_failed")
    }
    fn sync(&mut self) -> Result<(), &'static str> {
        self.0.lock().map_err(|_| "collector_lock_failed")?.sync().map_err(|_| "output_sync_failed")
    }
}

/// Audit rows for one service and window `[start, end)`, in time order, at most `limit`.
pub trait AuditSource {
    fn query(&mut self, service: &str, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str>;
    fn close(&mut self) {}
    /// Whether the connection has ended, so that nothing more can be asked on it.
    fn is_closed(&self) -> bool {
        false
    }
    /// Server notices skipped so far on this connection.
    fn unsolicited(&self) -> u64 {
        0
    }
    /// The server's clock minus ours in seconds, when the connection told us its time.
    fn server_skew(&self) -> Option<i64> {
        None
    }
    /// The rows of `service` with these ids in `[start, end)`, with the context fields of
    /// `level` ([`crate::audit_context::fields`]), at most `limit`, unchecked.
    fn context(
        &mut self,
        _service: &str,
        _ids: &[&str],
        _start: i64,
        _end: i64,
        _level: usize,
        _limit: usize,
    ) -> Result<Vec<Value>, &'static str> {
        Err("context_not_supported")
    }
    /// Read a subset of the existing context fields. Older sources can still
    /// serve the original three projections without implementing this method.
    fn context_selected(
        &mut self,
        service: &str,
        ids: &[&str],
        start: i64,
        end: i64,
        projection: crate::audit_context::Projection,
        limit: usize,
    ) -> Result<Vec<Value>, &'static str> {
        let level = projection.legacy_level(service).ok_or("projection_not_supported")?;
        self.context(service, ids, start, end, level, limit)
    }
}

impl AuditSource for nas_api::Session {
    fn query(&mut self, service: &str, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        nas_api::Session::query(self, service, start, end, limit)
    }
    fn close(&mut self) {
        nas_api::Session::close(self);
    }
    fn is_closed(&self) -> bool {
        nas_api::Session::is_closed(self)
    }
    fn unsolicited(&self) -> u64 {
        self.unsolicited
    }
    fn server_skew(&self) -> Option<i64> {
        self.server_skew
    }
    fn context(
        &mut self,
        service: &str,
        ids: &[&str],
        start: i64,
        end: i64,
        level: usize,
        limit: usize,
    ) -> Result<Vec<Value>, &'static str> {
        let params = crate::audit_context::params(service, ids, start, end, level, limit);
        nas_api::Session::query_context(self, params, limit)
    }
    fn context_selected(
        &mut self,
        service: &str,
        ids: &[&str],
        start: i64,
        end: i64,
        projection: crate::audit_context::Projection,
        limit: usize,
    ) -> Result<Vec<Value>, &'static str> {
        let params = crate::audit_context::selected_params(service, ids, start, end, Some(projection), limit);
        nas_api::Session::query_context(self, params, limit)
    }
}

/// Opens an authenticated source for one server. Returns it and the credential's days left.
pub trait Connector: Send {
    fn open(&mut self, server: &str, now: i64, deadline: Instant) -> Result<(Box<dyn AuditSource>, i64), &'static str>;
}

/// The real connector: TLS, WebSocket, login.
pub struct NetworkConnector {
    targets: BTreeMap<String, nas_api::Target>,
    step: Duration,
}

impl NetworkConnector {
    pub fn new(cfg: &CollectConfig) -> Result<Self, &'static str> {
        Ok(NetworkConnector { targets: targets(cfg)?, step: Duration::from_secs(cfg.step_timeout_secs) })
    }
}

/// Each configured server's connection target (trust, address, credential file).
pub fn targets(cfg: &CollectConfig) -> Result<BTreeMap<String, nas_api::Target>, &'static str> {
    let mut targets = BTreeMap::new();
    for s in &cfg.servers {
        let anchors = s.ca_file.as_deref().map(nas_api::load_ca_file).transpose()?;
        let pin = s.sha256.as_deref().map(|p| nas_api::parse_pin(p).ok_or("config_server_pin_invalid")).transpose()?;
        let tls = nas_api::client_config(anchors.as_deref(), pin)?;
        let server_name =
            rustls::pki_types::ServerName::try_from(s.tls_name()).map_err(|_| "config_server_tls_name_invalid")?;
        targets.insert(
            s.name.clone(),
            nas_api::Target {
                name: s.name.clone(),
                addr: SocketAddr::new(s.address, s.port),
                bind: s.bind,
                server_name,
                host: nas_api::host_header(&s.tls_name(), s.port),
                tls,
                credential: s.credential_file.clone(),
            },
        );
    }
    Ok(targets)
}

impl Connector for NetworkConnector {
    fn open(&mut self, server: &str, now: i64, deadline: Instant) -> Result<(Box<dyn AuditSource>, i64), &'static str> {
        let target = self.targets.get(server).ok_or("config_server_name_invalid")?;
        let (session, days) = nas_api::open(target, now, self.step, deadline)?;
        Ok((Box::new(session), days))
    }
}

/// `--check` for the collector: each credential file's ownership, mode and form, and each
/// certificate file, without connecting. Returns the failing server's name and the code.
pub fn check(cfg: &CollectConfig, now: i64) -> Result<(), (String, &'static str)> {
    for s in &cfg.servers {
        crate::credential::check(&s.credential_file, &s.name, now).map_err(|c| (s.name.clone(), c))?;
        if let Some(p) = &s.ca_file {
            nas_api::load_ca_file(p).map_err(|c| (s.name.clone(), c))?;
        }
    }
    Ok(())
}

// --- rows -------------------------------------------------------------------------------------

fn is_event_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn is_audit_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// One row, exactly as the older collector checks it: the five members, the service asked for,
/// an integer time inside the window, a boolean outcome, the event name's pattern, the id's form.
pub fn check_row(row: &Value, service: &str, start: i64, end: i64) -> bool {
    let Some(m) = row.as_object() else { return false };
    if !nas::exact(m, &nas_api::FIELDS) {
        return false;
    }
    m.get("service").and_then(Value::as_str) == Some(service)
        && nas::int_in(m.get("message_timestamp"), start, end - 1).is_some()
        && m.get("success").and_then(Value::as_bool).is_some()
        && m.get("event").and_then(Value::as_str).is_some_and(is_event_name)
        && match m.get("audit_id") {
            Some(Value::Null) => true,
            Some(Value::String(s)) => is_audit_id(s),
            _ => false,
        }
}

fn selected(row: &Map) -> bool {
    let success = row.get("success").and_then(Value::as_bool).unwrap_or(true);
    let service = row.get("service").and_then(Value::as_str).unwrap_or("");
    let event = row.get("event").and_then(Value::as_str).unwrap_or("");
    !success || (service == "SYSTEM" && event == "ESCALATION")
}

// --- state ------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceState {
    /// Rows before this second have been handed on.
    pub place: i64,
    /// Where collection first started (no earlier second is ever asked for).
    pub started: i64,
    /// The clock at the last saved place.
    pub updated: i64,
    /// Source digests of rows already read, by message second, for seconds at or after
    /// `place − OVERLAP`.
    pub recent: BTreeMap<i64, Vec<String>>,
    /// Saturated seconds already recorded as gaps, at or after `place − OVERLAP` (a re-read in
    /// the overlap does not record the same second twice).
    #[serde(default)]
    pub saturated: std::collections::BTreeSet<i64>,
    /// Unique rows by day of message time, for the last week.
    pub days: BTreeMap<i64, u64>,
    /// The last poll spent its budget inside the overlap: start the next one at the place.
    pub skip_overlap: bool,
    /// The place at which the server's oldest row was checked in the current catch-up (cleared
    /// once caught up), so each outage is checked once.
    pub probed_at: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counters {
    pub polls: u64,
    pub poll_errors: u64,
    pub queries: u64,
    pub rows_read: u64,
    pub received_unique: u64,
    pub duplicates: u64,
    pub events_written: u64,
    pub ambiguous_occurrences: u64,
    pub incomplete_source_seconds: u64,
    pub retention_expired: u64,
    pub sources_started_without_historical_backfill: u64,
    pub budget_exhausted: u64,
    pub overlap_skipped: u64,
    pub outages_skipped: u64,
    pub outage_skipped_seconds: u64,
    pub retention_gaps_possible: u64,
    pub retention_gap_seconds: u64,
    pub recent_ids_evicted: u64,
    pub unsolicited_messages: u64,
    /// Polls of a service whose server clock was behind the saved place, so the seconds before
    /// the place were read again by the server's time without moving the place (review F2).
    #[serde(default)]
    pub server_clock_behind_rereads: u64,
    /// Services started again because our clock was set back: from far ahead (review F8), or
    /// from any step the overlap does not cover when the server gives no clock (Wave 19M).
    #[serde(default)]
    pub clock_resets: u64,
    /// Polls not made because sign-ins are held after repeated `auth_failed` (review F9).
    #[serde(default)]
    pub auth_held_polls: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub service: String,
    pub start: i64,
    pub end: i64,
    /// `saturated_second`, `outage_skipped`, `retention_gap_possible`, `clock_reset` (our clock
    /// was set back from far ahead) or `clock_step` (it was set back by less, and the server gave
    /// no clock to check it by). For the last two `[start, end)` is read again, as far back as
    /// collection started, so events may repeat.
    pub reason: String,
    pub recorded_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerState {
    pub sources: BTreeMap<String, SourceState>,
    pub counters: Counters,
    pub gaps: VecDeque<Gap>,
    pub last_success: Option<i64>,
    pub last_attempt: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorState {
    pub format: String,
    pub version: u32,
    pub servers: BTreeMap<String, ServerState>,
    /// The last time events or a place were made durable.
    pub last_output_success: Option<i64>,
    pub output_errors: u64,
}

impl CollectorState {
    pub fn fresh() -> Self {
        CollectorState { format: STATE_FORMAT.into(), version: STATE_VERSION, ..Default::default() }
    }

    /// Absent is fresh; anything unreadable stops the program (the operator decides).
    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let bytes = match spud_store::fs::read_private_file_bounded(path, MAX_STATE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return Ok(Self::fresh()),
            Err(_) => return Err("collector_state_invalid"),
        };
        let s: CollectorState = serde_json::from_slice(&bytes).map_err(|_| "collector_state_invalid")?;
        if s.format != STATE_FORMAT || s.version != STATE_VERSION || s.servers.len() > 16 {
            return Err("collector_state_invalid");
        }
        for server in s.servers.values() {
            if server.sources.keys().any(|k| !SERVICES.contains(&k.as_str())) || server.gaps.len() > KEPT_GAPS {
                return Err("collector_state_invalid");
            }
            for src in server.sources.values() {
                let ids: usize = src.recent.values().map(Vec::len).sum();
                if !(src.started <= src.place && src.place <= src.updated) || ids > RECENT_PER_SOURCE || src.days.len() > 9 {
                    return Err("collector_state_invalid");
                }
            }
        }
        Ok(s)
    }

    pub fn save(&self, path: &Path) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(self).map_err(|_| "collector_state_save_failed")?;
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "collector_state_save_failed")
    }
}

// --- health -----------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize)]
pub struct SourceHealth {
    pub place: i64,
    pub initial_collection_start: i64,
    pub updated: i64,
    pub lag_secs: i64,
}

/// One server in `health.json`. Nothing from the credential except the days left.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ServerHealth {
    /// `waiting` (not yet polled), `ok` or `backing_off`; `failed` when the collector's thread
    /// ended while the service runs (set by the service, review F12).
    pub state: &'static str,
    pub address: String,
    pub last_success_unix: Option<i64>,
    pub last_attempt_unix: Option<i64>,
    pub events_last_poll: u64,
    pub rows_last_poll: u64,
    pub queries_last_poll: u64,
    pub consecutive_failures: u32,
    pub backoff_secs: u64,
    pub last_error: Option<&'static str>,
    pub errors: BTreeMap<&'static str, u64>,
    /// The largest lag of its services, seconds behind now − 10.
    pub lag_secs: Option<i64>,
    pub credential_days_left: Option<i64>,
    /// The server's clock minus ours at the last connection, seconds (`null` when unknown).
    pub server_clock_skew_secs: Option<i64>,
    /// Whether that difference is more than [`SKEW_WARN_SECS`] either way.
    pub server_clock_skew_large: bool,
    /// The last connection did not give the server's clock (no `Date`): ours is unchecked.
    pub server_date_missing: bool,
    /// The services the last poll could not read, and why. Any service not listed was read, unless
    /// the connection or the poll ended before its turn (it then goes first in the next poll).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub service_errors: BTreeMap<&'static str, &'static str>,
    /// Sign-ins are held after repeated `auth_failed` until this time, or until the credential
    /// file changes (review F9).
    pub auth_hold_until_unix: Option<i64>,
    pub sources: BTreeMap<String, SourceHealth>,
    pub counters: Counters,
    pub gaps: Vec<Gap>,
    /// Who and what for the written events (`truenas.collect.context`); absent when off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<crate::audit_context::ContextHealth>,
}

/// What one poll of one server did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollStats {
    pub windows: u64,
    pub queries: u64,
    pub rows: u64,
    pub events: u64,
}

/// What [`Collector::poll_source`] did, whole or not.
#[derive(Default)]
struct Polled {
    stats: PollStats,
    /// The services that could not be read, and why.
    failing: BTreeMap<&'static str, &'static str>,
    /// The first of those failures.
    failed: Option<&'static str>,
    /// Those that could not be read last time and had no turn in this poll, and why then.
    waiting: BTreeMap<&'static str, &'static str>,
    /// The services that had a turn without a failure.
    ok: BTreeSet<&'static str>,
    /// A failure that is no one service's, and ended the poll.
    ended: Option<&'static str>,
    /// The connection ended while a service that had not failed still had rows to read.
    cut_off: bool,
}

impl Polled {
    /// The code the poll is reported with.
    fn error(&self) -> Option<&'static str> {
        self.ended
            .or(self.failed)
            .or(self.cut_off.then_some("ws_already_closed"))
            .or_else(|| self.waiting.values().next().copied())
    }

    /// Something was not read, and at least one service was read without failing. One that had no
    /// turn at all is not known to be readable.
    fn partial(&self) -> bool {
        self.ended.is_none() && self.error().is_some() && self.ok.iter().any(|s| !self.failing.contains_key(s))
    }
}

/// Failures that are no one service's: the poll ends there.
fn ends_the_poll(code: &str) -> bool {
    matches!(
        code,
        "stopping"
            | "poll_deadline"
            | "output_write_failed"
            | "output_sync_failed"
            | "collector_lock_failed"
            | "collector_state_save_failed"
    )
}

struct Runtime {
    /// Failed polls in a row, for health.
    failures: u32,
    /// Those since a service was last read: what the back-off grows by.
    backoff_failures: u32,
    next_due: Option<Instant>,
    backoff: u64,
    last_error: Option<&'static str>,
    errors: BTreeMap<&'static str, u64>,
    days_left: Option<i64>,
    last: PollStats,
    polled: bool,
    skew: Option<i64>,
    date_missing: bool,
    /// The places may have been reached by our clock alone: until a connection gives a server
    /// clock that has reached them (so also after a start), and again after one that gives none.
    own_clock: bool,
    /// When the last poll whose clock was accepted began, on a clock nobody sets.
    began: Option<Instant>,
    /// The services the last poll could not read.
    failing: BTreeMap<&'static str, &'static str>,
    /// The order the services take their turns in at the next poll, and why each could not be read
    /// when it last had one. Not changed by a poll that reaches no server.
    turns: [(&'static str, Option<&'static str>); SERVICES.len()],
    auth: AuthHold,
}

/// The credential file's identity, without reading it: inode, size, change and modification time.
type CredentialStamp = (u64, u64, i64, i64);

fn credential_stamp(path: &Path) -> Option<CredentialStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).ok()?;
    Some((m.ino(), m.size(), m.ctime(), m.mtime()))
}

/// Sign-ins held after repeated refusals, so a revoked or wrong key does not keep making failed
/// sign-in rows on the server (and perhaps lock its account): after
/// [`AUTH_FAILURES_BEFORE_HOLD`] `auth_failed` in a row, no sign-in is tried for
/// [`AUTH_HOLD_SECS`] or until the credential file changes (review F9).
#[derive(Clone, Debug, Default)]
pub struct AuthHold {
    failures: u32,
    until: Option<i64>,
    stamp: Option<CredentialStamp>,
}

impl AuthHold {
    /// Whether a sign-in may be tried at `now`. A changed credential file ends the hold.
    pub fn may_try(&mut self, now: i64, credential: &Path) -> bool {
        let Some(until) = self.until else { return true };
        let changed = credential_stamp(credential) != self.stamp;
        if changed {
            self.failures = 0;
        }
        if now < until && !changed {
            return false;
        }
        self.until = None;
        true
    }

    /// Note the outcome of opening a connection (`Ok` or its code).
    pub fn record(&mut self, outcome: Result<(), &str>, now: i64, credential: &Path) {
        match outcome {
            Err("auth_failed") => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= AUTH_FAILURES_BEFORE_HOLD {
                    self.until = Some(now.saturating_add(AUTH_HOLD_SECS));
                    self.stamp = credential_stamp(credential);
                }
            }
            Ok(()) => {
                self.failures = 0;
                self.until = None;
            }
            Err(_) => {}
        }
    }

    pub fn held_until(&self) -> Option<i64> {
        self.until
    }
}

/// The collector for all configured servers. Not thread-safe; run it on one thread.
pub struct Collector {
    cfg: CollectConfig,
    state_path: PathBuf,
    snapshot_path: PathBuf,
    state: CollectorState,
    sink: Box<dyn Sink>,
    connector: Box<dyn Connector>,
    runtime: BTreeMap<String, Runtime>,
    pub snapshot_errors: u64,
    /// The server's clock during the current poll, when the connection gave it.
    server_now: Option<i64>,
    /// The context writer, when `context` is configured and a sink was given.
    context: Option<crate::audit_context::Context>,
}

struct Window {
    start: i64,
    end: i64,
    /// Seconds before the place, read again because the server's clock is behind it.
    reread: bool,
}

impl Collector {
    /// Open with the collector state in `state_dir` and the health summary in `output_dir`.
    pub fn open(
        cfg: &CollectConfig,
        snapshot_name: &str,
        state_dir: &Path,
        output_dir: &Path,
        sink: Box<dyn Sink>,
        connector: Box<dyn Connector>,
    ) -> Result<Self, &'static str> {
        cfg.validate()?;
        let state_path = state_dir.join("collector.json");
        let state = CollectorState::load(&state_path)?;
        let runtime = cfg
            .servers
            .iter()
            .map(|s| {
                let r = Runtime {
                    failures: 0,
                    backoff_failures: 0,
                    next_due: None,
                    backoff: 0,
                    last_error: None,
                    errors: BTreeMap::new(),
                    days_left: None,
                    last: PollStats::default(),
                    polled: false,
                    skew: None,
                    date_missing: false,
                    own_clock: true,
                    began: None,
                    failing: BTreeMap::new(),
                    turns: SERVICES.map(|s| (s, None)),
                    auth: AuthHold::default(),
                };
                (s.name.clone(), r)
            })
            .collect();
        Ok(Collector {
            cfg: cfg.clone(),
            state_path,
            snapshot_path: output_dir.join(snapshot_name),
            state,
            sink,
            connector,
            runtime,
            snapshot_errors: 0,
            server_now: None,
            context: None,
        })
    }

    /// Write a context record for every event from now on ([`crate::audit_context`]).
    pub fn set_context_sink(&mut self, sink: Box<dyn Sink>) {
        self.context = Some(crate::audit_context::Context::new(sink));
    }

    pub fn state(&self) -> &CollectorState {
        &self.state
    }

    pub fn names(&self) -> Vec<String> {
        self.cfg.servers.iter().map(|s| s.name.clone()).collect()
    }

    fn save(&mut self) -> Result<(), &'static str> {
        self.state.save(&self.state_path)
    }

    /// Sync the output, then save the place: the place never runs ahead of the events on disk.
    fn commit(&mut self, now: i64) -> Result<(), &'static str> {
        if let Err(e) = self.sink.sync() {
            self.state.output_errors += 1;
            return Err(e);
        }
        self.save()?;
        self.state.last_output_success = Some(now);
        Ok(())
    }

    /// The newest second asked for: [`SETTLE`] before the earlier of our clock and the
    /// server's. Rows carry the server's time, so a server clock that is behind ours must not let
    /// the place run ahead of the rows it is still writing (review F2).
    fn newest(&self, now: i64) -> i64 {
        now.min(self.server_now.unwrap_or(now)) - SETTLE
    }

    fn server(&mut self, name: &str) -> &mut ServerState {
        self.state.servers.entry(name.to_owned()).or_default()
    }

    fn record_gap(&mut self, name: &str, service: &str, start: i64, end: i64, reason: &str, now: i64) {
        let s = self.server(name);
        if s.gaps.len() >= KEPT_GAPS {
            s.gaps.pop_front();
        }
        s.gaps.push_back(Gap { service: service.into(), start, end, reason: reason.into(), recorded_at: now });
    }

    /// The first window of a poll for one service, after any skip or retention check. `None` when
    /// there is no closed second to ask for.
    fn first_window(
        &mut self,
        name: &str,
        service: &str,
        source: &mut dyn AuditSource,
        now: i64,
        budget: &mut u32,
    ) -> Result<Option<Window>, &'static str> {
        let newest = self.newest(now);
        let max_catch_up = i64::try_from(self.cfg.max_catch_up_secs).unwrap_or(i64::MAX);
        let Some(mut src) = self.server(name).sources.get(service).cloned() else {
            let start = newest + SETTLE - FIRST_LOOKBACK;
            return Ok(Some(Window { start, end: newest.min(start + STEP), reread: false }));
        };
        if newest < src.place {
            // The server's clock is behind the place (it was set back, or it was behind when the
            // place was set by ours): the rows it writes now carry times before the place. Read
            // by its clock again, up to the place, without moving it: OVERLAP seconds and the time
            // since the place was last saved (so a long poll interval or a back-off loses nothing).
            self.server(name).counters.server_clock_behind_rereads += 1;
            let since = (now - src.updated).clamp(0, max_catch_up);
            let start = src.started.max(newest - OVERLAP - since);
            return Ok((start < src.place).then_some(Window { start, end: src.place, reread: true }));
        }
        let mut skipped = false;
        if newest - src.place > max_catch_up {
            skipped = true;
            let skip_to = newest - max_catch_up;
            self.record_gap(name, service, src.place, skip_to, "outage_skipped", now);
            let c = &mut self.server(name).counters;
            c.outages_skipped += 1;
            c.outage_skipped_seconds += u64::try_from(skip_to - src.place).unwrap_or(0);
            src.place = skip_to;
            src.updated = now;
            src.recent.clear();
            src.saturated.clear();
            src.skip_overlap = true;
            self.server(name).sources.insert(service.to_owned(), src.clone());
            self.commit(now)?;
        }
        let behind = newest - src.place > RETENTION_PROBE_LAG || skipped;
        if !behind && src.probed_at.is_some() {
            // Caught up: the next outage gets its own check.
            src.probed_at = None;
            self.server(name).sources.insert(service.to_owned(), src.clone());
        }
        if behind && src.probed_at.is_none() && *budget > 1 {
            *budget -= 1;
            self.server(name).counters.queries += 1;
            let rows = source.query(service, 0, newest, 1)?;
            if rows.len() > 1 || !rows.iter().all(|r| check_row(r, service, 0, newest)) {
                return Err("invalid_source_metadata");
            }
            let oldest = rows.first().and_then(|r| r.get("message_timestamp")).and_then(Value::as_i64);
            if let Some(oldest) = oldest
                && oldest > src.place
            {
                self.record_gap(name, service, src.place, oldest, "retention_gap_possible", now);
                let c = &mut self.server(name).counters;
                c.retention_gaps_possible += 1;
                c.retention_gap_seconds += u64::try_from(oldest - src.place).unwrap_or(0);
            }
            src.probed_at = Some(src.place);
            self.server(name).sources.insert(service.to_owned(), src.clone());
        }
        let start = if src.skip_overlap { src.place } else { src.started.max(src.place - OVERLAP) };
        if src.skip_overlap {
            self.server(name).counters.overlap_skipped += 1;
        }
        let end = newest.min(src.place + STEP);
        Ok((end > src.place).then_some(Window { start, end, reread: false }))
    }

    fn next_window(&mut self, name: &str, service: &str, now: i64) -> Option<Window> {
        let newest = self.newest(now);
        let src = self.server(name).sources.get(service)?;
        let end = newest.min(src.place + MAX_WINDOW);
        (end > src.place).then_some(Window { start: src.place, end, reread: false })
    }

    /// Number, de-duplicate and hand on the rows of one complete leaf (whole seconds).
    fn take_rows(
        &mut self,
        name: &str,
        src: &mut SourceState,
        rows: Vec<Value>,
        now: i64,
        stats: &mut PollStats,
        written: &mut Vec<crate::audit_context::Written>,
    ) -> Result<(), &'static str> {
        let mut groups: BTreeMap<Vec<u8>, (Map, u32)> = BTreeMap::new();
        for row in rows {
            let Value::Object(m) = row else { return Err("invalid_source_metadata") };
            let key = canonical::to_vec(&Value::Object(m.clone()));
            groups.entry(key).or_insert((m, 0)).1 += 1;
        }
        let endpoints = [name.to_owned()];
        let mut events: Vec<(i64, String, Vec<u8>, crate::audit_context::Written)> = Vec::new();
        let mut counts = Counters::default();
        // Rows of this part are remembered as seen (and counted by day) only after their events
        // are appended (review F3): a failed write must leave them to be read and written again.
        // Bounded by the part's rows (at most LIMIT).
        let mut seen_now: Vec<(i64, String)> = Vec::new();
        for (row, multiplicity) in groups.into_values() {
            let ts = row.get("message_timestamp").and_then(Value::as_i64).ok_or("invalid_source_metadata")?;
            let ambiguous = matches!(row.get("audit_id"), Some(Value::Null)) || multiplicity > 1;
            for occurrence in 0..multiplicity {
                let mut source = Map::new();
                source.insert("endpoint".into(), name.into());
                source.insert("metadata".into(), Value::Object(row.clone()));
                source.insert("occurrence".into(), Value::from(i64::from(occurrence)));
                let digest = digest_value(&Value::Object(source)).as_str().to_owned();
                if src.recent.get(&ts).is_some_and(|seen| seen.contains(&digest))
                    || seen_now.iter().any(|(t, d)| *t == ts && *d == digest)
                {
                    counts.duplicates += 1;
                    continue;
                }
                seen_now.push((ts, digest.clone()));
                counts.received_unique += 1;
                if ambiguous {
                    counts.ambiguous_occurrences += 1;
                }
                if !selected(&row) {
                    continue;
                }
                let event = nas::project(
                    &Value::from(name),
                    &Value::Object(row.clone()),
                    &Value::from(i64::from(occurrence)),
                    &endpoints,
                )
                .map_err(|_| "event_projection_failed")?;
                let as_value = Value::Object(event.clone());
                spud_ingest::native::validate_nas(&as_value, &[name]).map_err(|_| "event_projection_failed")?;
                if event.get("detector_severity").and_then(Value::as_str) != Some("medium") || ts > now + 5 {
                    return Err("event_projection_failed");
                }
                let line = crate::service::event_line(&event).map_err(|_| "event_projection_failed")?;
                let w = crate::audit_context::Written {
                    event_id: event.get("event_id").and_then(Value::as_str).unwrap_or("").to_owned(),
                    time: ts,
                    audit_id: row.get("audit_id").and_then(Value::as_str).map(str::to_owned),
                    success: row.get("success").and_then(Value::as_bool).unwrap_or(true),
                    repeated: multiplicity > 1,
                };
                events.push((ts, digest, line, w));
            }
        }
        // The older publisher's order: message time, then id.
        events.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        for (_, _, line, _) in &events {
            if let Err(e) = self.sink.append(line) {
                self.state.output_errors += 1;
                return Err(e);
            }
        }
        for (ts, digest) in seen_now {
            *src.days.entry(ts.div_euclid(86_400)).or_insert(0) += 1;
            src.recent.entry(ts).or_default().push(digest);
        }
        stats.events += events.len() as u64;
        let count = events.len() as u64;
        if self.context.is_some() {
            written.extend(events.into_iter().map(|e| e.3));
        }
        let c = &mut self.server(name).counters;
        c.duplicates += counts.duplicates;
        c.received_unique += counts.received_unique;
        c.ambiguous_occurrences += counts.ambiguous_occurrences;
        c.events_written += count;
        Ok(())
    }

    /// Fetch one window, splitting saturated parts, and save the place it reached. On an error
    /// the part already read is still saved, then the error is returned.
    #[allow(clippy::too_many_arguments)]
    fn run_window(
        &mut self,
        name: &str,
        service: &str,
        window: Window,
        source: &mut dyn AuditSource,
        now: i64,
        budget: &mut u32,
        deadline: Instant,
        stop: &AtomicBool,
        stats: &mut PollStats,
    ) -> Result<bool, &'static str> {
        let existing = self.server(name).sources.get(service).cloned();
        let fresh = existing.is_none();
        let mut src = existing.unwrap_or(SourceState {
            place: window.start,
            started: window.start,
            updated: now,
            ..SourceState::default()
        });
        let place_before = src.place;
        let mut done = window.start;
        let mut stack = vec![(window.start, window.end)];
        let mut result: Result<(), &'static str> = Ok(());
        let mut leaves = 0u64;
        let mut written = Vec::new();
        while let Some((s, e)) = stack.pop() {
            if stop.load(Ordering::Relaxed) {
                result = Err("stopping");
                break;
            }
            if Instant::now() >= deadline {
                result = Err("poll_deadline");
                break;
            }
            if *budget == 0 {
                self.server(name).counters.budget_exhausted += 1;
                break;
            }
            *budget -= 1;
            stats.queries += 1;
            self.server(name).counters.queries += 1;
            let rows = match source.query(service, s, e, LIMIT) {
                Ok(r) => r,
                Err(code) => {
                    result = Err(code);
                    break;
                }
            };
            if rows.len() > LIMIT || !rows.iter().all(|r| check_row(r, service, s, e)) {
                result = Err("invalid_source_metadata");
                break;
            }
            let saturated = rows.len() == LIMIT;
            if saturated && e - s > 1 {
                let middle = (s + e).div_euclid(2);
                stack.push((middle, e));
                stack.push((s, middle));
                continue;
            }
            stats.rows += rows.len() as u64;
            self.server(name).counters.rows_read += rows.len() as u64;
            if let Err(code) = self.take_rows(name, &mut src, rows, now, stats, &mut written) {
                result = Err(code);
                break;
            }
            if saturated && src.saturated.insert(s) {
                self.record_gap(name, service, s, e, "saturated_second", now);
                self.server(name).counters.incomplete_source_seconds += 1;
            }
            done = e;
            leaves += 1;
        }
        let progressed = done > place_before || (fresh && leaves > 0);
        if leaves > 0 || progressed {
            if fresh {
                self.server(name).counters.sources_started_without_historical_backfill += 1;
            }
            src.place = src.place.max(done);
            src.updated = now;
            src.skip_overlap = !progressed && result.is_ok() && !window.reread;
            let floor = if window.reread { window.start } else { i64::MAX };
            self.prune(name, &mut src, now, floor);
            self.server(name).sources.insert(service.to_owned(), src);
            self.commit(now)?;
            // The events and the place are on disk: now who and what, never holding either.
            if let Some(ctx) = self.context.as_mut() {
                ctx.write(name, service, &written, source, now, deadline, stop);
            }
        } else if !fresh && result.is_ok() {
            // The budget ran out before any second was read: begin at the place next time.
            if let Some(s) = self.server(name).sources.get_mut(service) {
                s.skip_overlap = true;
            }
        }
        result.map(|()| progressed)
    }

    fn prune(&mut self, name: &str, src: &mut SourceState, now: i64, floor: i64) {
        // Seconds the next poll may read again: by the place, or by the server's clock when it is
        // behind the place (then from the start of this re-read).
        let keep_from = (src.place.min(self.newest(now)) - OVERLAP).min(floor);
        src.recent = src.recent.split_off(&keep_from);
        src.saturated = src.saturated.split_off(&keep_from);
        let mut total: usize = src.recent.values().map(Vec::len).sum();
        let mut evicted = 0u64;
        while total > RECENT_PER_SOURCE {
            let Some((_, ids)) = src.recent.pop_first() else { break };
            total -= ids.len();
            evicted += ids.len() as u64;
        }
        let oldest_day = (now - RETENTION_SECS).div_euclid(86_400);
        let kept = src.days.split_off(&oldest_day);
        let expired: u64 = src.days.values().sum();
        src.days = kept;
        while src.days.len() > 9 {
            if let Some((_, n)) = src.days.pop_first() {
                self.server(name).counters.retention_expired += n;
            }
        }
        let c = &mut self.server(name).counters;
        c.recent_ids_evicted += evicted;
        c.retention_expired += expired;
    }

    /// One poll of one server through an open source. A service that fails is left where it is and
    /// the other goes on, unless the failure is of something they share. One that ends the
    /// connection ends the poll for both, so it must not come first each time: a service that failed
    /// waits until the others have nothing left to read, and one that had no turn is first in the
    /// next poll.
    fn poll_source(
        &mut self,
        name: &str,
        source: &mut dyn AuditSource,
        now: i64,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Polled {
        let mut polled = Polled::default();
        let mut budget = self.cfg.query_budget;
        let last = self.runtime.get(name).map_or(SERVICES.map(|s| (s, None)), |r| r.turns);
        let mut turns = last.map(|(s, failed)| (s, failed, true));
        'poll: loop {
            let mut ran = false;
            for (service, failed, first) in &mut turns {
                if budget == 0 {
                    break;
                }
                if polled.failing.contains_key(service) || (ran && *first && failed.is_some()) {
                    continue;
                }
                if source.is_closed() {
                    polled.cut_off |= *first || self.next_window(name, service, now).is_some();
                    continue;
                }
                let window = if std::mem::take(first) {
                    self.first_window(name, service, source, now, &mut budget)
                } else {
                    Ok(self.next_window(name, service, now))
                };
                let progressed = match window {
                    Ok(None) => {
                        polled.ok.insert(service);
                        continue;
                    }
                    Ok(Some(window)) => {
                        polled.stats.windows += 1;
                        let stats = &mut polled.stats;
                        self.run_window(name, service, window, source, now, &mut budget, deadline, stop, stats)
                    }
                    Err(code) => Err(code),
                };
                match progressed {
                    Ok(progressed) => {
                        ran |= progressed;
                        // Not one whose queries ran out before it had read anything.
                        if progressed || budget > 0 {
                            polled.ok.insert(service);
                        }
                    }
                    Err(code) if ends_the_poll(code) => {
                        polled.ended = Some(code);
                        break 'poll;
                    }
                    // The connection had ended before this service asked: not its failure.
                    Err("ws_already_closed") => {
                        polled.cut_off = true;
                        *first = true;
                        break 'poll;
                    }
                    Err(code) => {
                        polled.failing.insert(service, code);
                        polled.failed.get_or_insert(code);
                    }
                }
            }
            if !ran || budget == 0 {
                break;
            }
        }
        let untried = turns.iter().filter(|(_, _, first)| *first);
        polled.waiting = untried.filter_map(|(s, failed, _)| Some((*s, (*failed)?))).collect();
        turns.sort_by_key(|(s, _, first)| (polled.failing.contains_key(s), !*first));
        if let Some(r) = self.runtime.get_mut(name) {
            r.turns = turns.map(|(s, _, _)| (s, polled.failing.get(s).or(polled.waiting.get(s)).copied()));
        }
        polled
    }

    /// How far our clock has been set back since the last poll, in seconds: the time that has
    /// passed, less what the clock says has passed. Zero or less when it ran on or was set
    /// forward. [`i64::MAX`] when it is behind and how long has passed is not known (a restart).
    fn set_back(&self, name: &str, now: i64) -> i64 {
        let Some(s) = self.state.servers.get(name) else { return 0 };
        let Some(last) = s.sources.values().map(|src| src.updated).chain(s.last_attempt).max() else { return 0 };
        let behind = last.saturating_sub(now);
        let timed = self.runtime.get(name).and_then(|r| r.began.map(|began| (began, r.backoff)));
        let Some((began, backoff)) = timed else { return if behind > 0 { i64::MAX } else { 0 } };
        let passed = began.elapsed().as_secs();
        // At least the wait the last poll set has passed, or this poll would not be due.
        let passed = if behind > 0 { passed.max(backoff) } else { passed };
        behind.saturating_add(i64::try_from(passed).unwrap_or(i64::MAX))
    }

    /// Our clock was once set far ahead and then back: places and times saved in that while lie
    /// in the future, and every poll would refuse (`clock_backwards`) until real time caught up.
    /// Start each such service again from `max_catch_up_secs` back, recorded as a `clock_reset`
    /// gap and counted; rows of that span are read again (the manager drops repeated ids).
    ///
    /// A smaller step back is handled the same way, at once and as a `clock_step` gap, when no
    /// server clock has confirmed the places and the step is more than the overlap re-reads: the
    /// places may then have passed rows the server had yet to write, for as long as our clock was
    /// ahead, and once real time reached them those rows would never be asked for (Wave 19M).
    fn recover_clock_step(&mut self, name: &str, now: i64) -> Result<(), &'static str> {
        let newest = now - SETTLE;
        let max_catch_up = i64::try_from(self.cfg.max_catch_up_secs).unwrap_or(i64::MAX);
        let unconfirmed = self.runtime.get(name).is_none_or(|r| r.own_clock) && self.set_back(name, now) > OVERLAP;
        let s = self.server(name);
        let far = |t: i64, limit: i64| t > limit.saturating_add(CLOCK_STEP_RESET);
        let ahead = s.last_attempt.is_some_and(|t| far(t, now))
            || s.sources.values().any(|src| far(src.updated, now) || far(src.place, newest));
        if !ahead && !unconfirmed {
            return Ok(());
        }
        let reason = if ahead { "clock_reset" } else { "clock_step" };
        let restart = newest.saturating_sub(max_catch_up);
        let mut resets = Vec::new();
        for (service, src) in &mut s.sources {
            if !unconfirmed && src.place <= newest && src.updated <= now {
                continue;
            }
            // Never forward: a place further back than that is an outage, skipped (and recorded)
            // as one.
            let from = restart.min(src.place);
            resets.push((service.clone(), from, src.place));
            src.place = if src.started <= newest { from.max(src.started) } else { from };
            src.started = src.started.min(src.place);
            src.updated = now;
            src.recent.clear();
            src.saturated.clear();
            src.skip_overlap = false;
            src.probed_at = None;
        }
        if s.last_attempt.is_some_and(|t| t > now) {
            s.last_attempt = None;
        }
        s.counters.clock_resets += resets.len() as u64;
        for (service, start, end) in resets {
            self.record_gap(name, &service, start, end, reason, now);
        }
        self.commit(now)
    }

    fn check_clock(&mut self, name: &str, now: i64) -> Result<(), &'static str> {
        if !(MIN_CLOCK..=MAX_CLOCK).contains(&now) {
            return Err("clock_invalid");
        }
        let s = self.server(name);
        if s.last_attempt.is_some_and(|t| now < t)
            || s.sources.values().any(|src| now < src.updated || now - SETTLE < src.place)
        {
            // A step the overlap covers: so the overlap must be read when polling goes on.
            for src in s.sources.values_mut() {
                src.skip_overlap = false;
            }
            return Err("clock_backwards");
        }
        Ok(())
    }

    /// Poll one server now, whatever its schedule. `now` is seconds since the epoch.
    pub fn poll(&mut self, name: &str, now: i64, stop: &AtomicBool) -> Result<PollStats, &'static str> {
        let began = Instant::now();
        let deadline = began + Duration::from_secs(self.cfg.poll_deadline_secs);
        self.server_now = None;
        let credential = self.cfg.servers.iter().find(|s| s.name == name).map(|s| s.credential_file.clone()).unwrap_or_default();
        let clock = if (MIN_CLOCK..=MAX_CLOCK).contains(&now) { self.recover_clock_step(name, now) } else { Ok(()) };
        let may_sign_in = self.runtime.get_mut(name).is_none_or(|r| r.auth.may_try(now, &credential));
        if !may_sign_in {
            self.server(name).counters.auth_held_polls += 1;
        }
        let clock = clock.and_then(|()| self.check_clock(name, now));
        let mut polled = Polled::default();
        let result = match clock {
            Err(e) => Err(e),
            Ok(()) if !may_sign_in => Err("auth_held"),
            Ok(()) => match self.connector.open(name, now, deadline) {
                Err(code) => {
                    if let Some(r) = self.runtime.get_mut(name) {
                        if code == "credential_expired" {
                            r.days_left = Some(0);
                        }
                        r.auth.record(Err(code), now, &credential);
                    }
                    Err(code)
                }
                Ok((mut source, days)) => {
                    if let Some(r) = self.runtime.get_mut(name) {
                        r.auth.record(Ok(()), now, &credential);
                    }
                    let skew = source.server_skew();
                    self.server_now = skew.map(|k| now.saturating_add(k));
                    let newest = self.newest(now);
                    let reached = self.server(name).sources.values().all(|src| src.place <= newest);
                    if let Some(r) = self.runtime.get_mut(name) {
                        r.days_left = Some(days);
                        r.skew = skew;
                        r.date_missing = skew.is_none();
                        r.own_clock = skew.is_none() || (r.own_clock && !reached);
                    }
                    if let Some(ctx) = self.context.as_mut() {
                        ctx.start_poll();
                    }
                    polled = self.poll_source(name, &mut *source, now, deadline, stop);
                    let r = polled.error().map_or(Ok(polled.stats), Err);
                    if r.is_ok()
                        && let Some(ctx) = self.context.as_mut()
                    {
                        // What context budget the records left: look for wider field sets.
                        ctx.finish_poll(name, &mut *source, now, deadline, stop);
                    }
                    self.server(name).counters.unsolicited_messages += source.unsolicited();
                    source.close();
                    r
                }
            },
        };
        let interval = self.cfg.poll_interval_secs;
        let max_backoff = self.cfg.max_backoff_secs;
        let clock_ok = result != Err("clock_backwards") && result != Err("clock_invalid");
        {
            let s = self.server(name);
            s.counters.polls += 1;
            if clock_ok {
                // With `began` below: [`Self::set_back`] takes them to be of the same poll.
                s.last_attempt = Some(now);
            }
            match &result {
                Ok(_) => s.last_success = Some(now),
                Err(_) => s.counters.poll_errors += 1,
            }
        }
        let saved = self.save();
        if let Some(r) = self.runtime.get_mut(name) {
            r.polled = true;
            match &result {
                Ok(stats) => {
                    r.failures = 0;
                    r.backoff_failures = 0;
                    r.backoff = interval;
                    r.last = *stats;
                    r.last_error = None;
                }
                Err(code) => {
                    r.failures = r.failures.saturating_add(1);
                    // While one service is read, the server is asked as often as ever: backing off
                    // for the other would hold up its rows.
                    r.backoff_failures = if polled.partial() { 0 } else { r.backoff_failures.saturating_add(1) };
                    let doublings = r.backoff_failures.saturating_sub(1).min(10);
                    r.backoff = interval.saturating_mul(1u64 << doublings).min(max_backoff);
                    r.last = if polled.partial() { polled.stats } else { PollStats::default() };
                    r.last_error = Some(code);
                    *r.errors.entry(code).or_insert(0) += 1;
                }
            }
            if clock_ok {
                r.began = Some(began);
            }
            r.failing = polled.waiting;
            r.failing.append(&mut polled.failing);
            r.next_due = Some(Instant::now() + Duration::from_secs(r.backoff));
        }
        saved?;
        result
    }

    /// Poll every server that is due; one failing does not stop the others. Then rewrite the
    /// health summary. Returns how long until the next server is due.
    pub fn poll_due(&mut self, now: i64, stop: &AtomicBool) -> Duration {
        self.poll_due_with_clock(&|| now, stop)
    }

    /// The same, asking `clock` the time for each server: the one before may have taken long.
    fn poll_due_with_clock(&mut self, clock: &dyn Fn() -> i64, stop: &AtomicBool) -> Duration {
        for name in self.names() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let due = self.runtime.get(&name).is_none_or(|r| r.next_due.is_none_or(|t| Instant::now() >= t));
            if due {
                let now = clock();
                let _ = self.poll(&name, now, stop);
                let _ = self.write_summary(now);
            }
        }
        self.runtime
            .values()
            .filter_map(|r| r.next_due)
            .min()
            .map_or(Duration::ZERO, |t| t.saturating_duration_since(Instant::now()))
    }

    /// Run until `stop` is set, publishing health into `health` after each poll.
    pub fn run(&mut self, stop: &AtomicBool, health: &Mutex<BTreeMap<String, ServerHealth>>, clock: &dyn Fn() -> i64) {
        while !stop.load(Ordering::Relaxed) {
            let wait = self.poll_due_with_clock(clock, stop);
            if let Ok(mut h) = health.lock() {
                *h = self.health(clock());
            }
            let until = Instant::now() + wait.min(Duration::from_secs(3600));
            while !stop.load(Ordering::Relaxed) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200).min(until.saturating_duration_since(Instant::now())));
            }
        }
    }

    /// The health summary in the receiving side's form (`nas-health.json`), validated as it is.
    pub fn summary(&self, now: i64) -> Result<Vec<u8>, &'static str> {
        let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
        let mut sources = Vec::new();
        let mut records = 0u64;
        for (endpoint, s) in &self.state.servers {
            if !self.cfg.servers.iter().any(|c| &c.name == endpoint) {
                continue;
            }
            let c = &s.counters;
            for (k, v) in [
                ("poll_errors", c.poll_errors),
                ("incomplete_source_seconds", c.incomplete_source_seconds),
                ("ambiguous_occurrences", c.ambiguous_occurrences),
                ("expired_unadmitted", 0),
                ("received_unique", c.received_unique),
                ("duplicates", c.duplicates),
                ("retention_expired", c.retention_expired),
                ("capacity_evicted", 0),
                ("sources_started_without_historical_backfill", c.sources_started_without_historical_backfill),
            ] {
                *totals.entry(k).or_insert(0) += v;
            }
            // The older store's order: endpoint, then service.
            for (service, src) in &s.sources {
                records += src.days.values().sum::<u64>();
                let mut m = Map::new();
                m.insert("endpoint".into(), endpoint.as_str().into());
                m.insert("service".into(), service.as_str().into());
                m.insert("cursor".into(), Value::from(src.place));
                m.insert("initial_collection_start".into(), Value::from(src.started));
                m.insert("updated".into(), Value::from(src.updated));
                sources.push(Value::Object(m));
            }
        }
        let counters: Map = totals.into_iter().map(|(k, v)| (k.to_owned(), Value::from(v.min(9_007_199_254_740_991)))).collect();
        let mut admission = Map::new();
        let status = if self.state.last_output_success.is_some() { "current" } else { "unavailable" };
        admission.insert("status".into(), status.into());
        admission.insert("last_success".into(), self.state.last_output_success.map_or(Value::Null, Value::from));
        let events: u64 = self.state.servers.values().map(|s| s.counters.events_written).sum();
        admission.insert("accepted_events".into(), Value::from(events));
        admission.insert("errors".into(), Value::from(self.state.output_errors));
        let mut m = Map::new();
        m.insert("schema_version".into(), Value::from(1));
        m.insert("generated_at".into(), Value::from(now));
        m.insert("collection_generated_at".into(), Value::from(now));
        m.insert("records".into(), Value::from(records.min(MAX_RECORDS)));
        m.insert("pending_investigations".into(), Value::from(0));
        m.insert("counters".into(), Value::Object(counters));
        m.insert("sources".into(), Value::Array(sources));
        m.insert("admission".into(), Value::Object(admission));
        m.insert("response_enabled".into(), Value::Bool(false));
        nas::publish(&Value::Object(m), &self.names(), now as f64).map_err(|_| "collector_snapshot_failed")
    }

    /// Rewrite the health summary file (atomically). A failure is counted and returned.
    pub fn write_summary(&mut self, now: i64) -> Result<(), &'static str> {
        let written = self.summary(now).and_then(|b| write_snapshot(&self.snapshot_path, &b).map_err(|_| "collector_snapshot_failed"));
        if written.is_err() {
            self.snapshot_errors += 1;
        }
        written
    }

    /// The per-server part of `health.json`.
    pub fn health(&self, now: i64) -> BTreeMap<String, ServerHealth> {
        let mut out = BTreeMap::new();
        for cfg in &self.cfg.servers {
            let name = &cfg.name;
            let empty = ServerState::default();
            let s = self.state.servers.get(name).unwrap_or(&empty);
            let r = self.runtime.get(name);
            let sources: BTreeMap<String, SourceHealth> = s
                .sources
                .iter()
                .map(|(k, v)| {
                    let h = SourceHealth {
                        place: v.place,
                        initial_collection_start: v.started,
                        updated: v.updated,
                        lag_secs: (now - SETTLE - v.place).max(0),
                    };
                    (k.clone(), h)
                })
                .collect();
            let state = match r {
                Some(r) if r.failures > 0 => "backing_off",
                Some(r) if r.polled => "ok",
                _ => "waiting",
            };
            out.insert(
                name.clone(),
                ServerHealth {
                    state,
                    address: SocketAddr::new(cfg.address, cfg.port).to_string(),
                    last_success_unix: s.last_success,
                    last_attempt_unix: s.last_attempt,
                    events_last_poll: r.map_or(0, |r| r.last.events),
                    rows_last_poll: r.map_or(0, |r| r.last.rows),
                    queries_last_poll: r.map_or(0, |r| r.last.queries),
                    consecutive_failures: r.map_or(0, |r| r.failures),
                    backoff_secs: r.map_or(0, |r| if r.failures > 0 { r.backoff } else { 0 }),
                    last_error: r.and_then(|r| r.last_error),
                    errors: r.map(|r| r.errors.clone()).unwrap_or_default(),
                    lag_secs: sources.values().map(|v| v.lag_secs).max(),
                    credential_days_left: r.and_then(|r| r.days_left),
                    server_clock_skew_secs: r.and_then(|r| r.skew),
                    server_clock_skew_large: r.and_then(|r| r.skew).is_some_and(|k| k.abs() > SKEW_WARN_SECS),
                    server_date_missing: r.is_some_and(|r| r.date_missing),
                    service_errors: r.map(|r| r.failing.clone()).unwrap_or_default(),
                    auth_hold_until_unix: r.and_then(|r| r.auth.held_until()),
                    sources,
                    counters: s.counters.clone(),
                    gaps: s.gaps.iter().cloned().collect(),
                    context: self.context.as_ref().map(|c| c.health(name)),
                },
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review F9: the hold starts after three refusals and ends early when the credential file
    /// changes.
    #[test]
    fn a_sign_in_hold_ends_when_the_credential_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let cred = dir.path().join("store-a");
        std::fs::write(&cred, b"old").unwrap();
        let mut hold = AuthHold::default();
        for i in 0..AUTH_FAILURES_BEFORE_HOLD {
            assert!(hold.may_try(1000 + i64::from(i), &cred));
            hold.record(Err("auth_failed"), 1000 + i64::from(i), &cred);
        }
        assert_eq!(hold.held_until(), Some(1002 + AUTH_HOLD_SECS));
        assert!(!hold.may_try(2000, &cred));
        // Other failures neither start nor end a hold.
        hold.record(Err("connect_failed"), 2001, &cred);
        assert!(!hold.may_try(2002, &cred));
        std::fs::write(&cred, b"a new key").unwrap();
        assert!(hold.may_try(2003, &cred), "a changed file is tried at once");
        hold.record(Err("auth_failed"), 2003, &cred);
        assert!(hold.may_try(2004, &cred), "the count started again");
        hold.record(Ok(()), 2004, &cred);
        assert_eq!(hold.held_until(), None);
    }

    /// Wave 19M: a step back is known by the time that really passed, also when the next poll
    /// comes so late that the clock has passed the last one again.
    #[test]
    fn a_clock_set_back_between_polls_is_noticed_however_late_the_next_one_is() {
        struct Nobody;
        impl Connector for Nobody {
            fn open(&mut self, _: &str, _: i64, _: Instant) -> Result<(Box<dyn AuditSource>, i64), &'static str> {
                Err("connect_failed")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let cfg: CollectConfig = serde_json::from_str(&cfg_text("")).unwrap();
        let sink = Box::new(Appender::open(&dir.path().join("out.jsonl"), 1 << 20, 2).unwrap());
        let mut c = Collector::open(&cfg, "nas-health.json", dir.path(), dir.path(), sink, Box::new(Nobody)).unwrap();
        let t = 1_800_000_000;
        assert_eq!(c.set_back("store-a", t), 0, "nothing to compare with");
        let src = SourceState { place: t - 10, started: t - 70_000, updated: t, ..SourceState::default() };
        c.server("store-a").sources.insert("SYSTEM".into(), src);
        c.server("store-a").last_attempt = Some(t);
        // After a restart only a clock that is behind shows it.
        assert_eq!((c.set_back("store-a", t), c.set_back("store-a", t - 1)), (0, i64::MAX));
        // Two hundred seconds pass, of which the clock shows thirty.
        let runtime = c.runtime.get_mut("store-a").unwrap();
        runtime.began = Instant::now().checked_sub(Duration::from_secs(200));
        assert!(runtime.began.is_some());
        assert!((170..180).contains(&c.set_back("store-a", t + 30)));
        assert!(c.set_back("store-a", t + 200) < 10, "the clock that ran on");
        assert_eq!(c.poll("store-a", t + 30, &AtomicBool::new(false)), Err("connect_failed"));
        let s = &c.state().servers["store-a"];
        assert_eq!((s.sources["SYSTEM"].place, s.counters.clock_resets), (t - 70_000, 1));
        let gap = s.gaps.back().unwrap();
        assert_eq!((gap.reason.as_str(), gap.start, gap.end), ("clock_step", t + 20 - 86_400, t - 10));
    }

    /// What each query is answered: by server and service, and the start of its window.
    type Answers = Arc<Mutex<dyn FnMut(&str, &str, i64) -> Result<Vec<Value>, &'static str> + Send>>;
    struct Answering(Answers, String);
    impl AuditSource for Answering {
        fn query(&mut self, service: &str, start: i64, _: i64, _: usize) -> Result<Vec<Value>, &'static str> {
            (self.0.lock().unwrap())(&self.1, service, start)
        }
    }
    impl Connector for Answering {
        fn open(&mut self, server: &str, _: i64, _: Instant) -> Result<(Box<dyn AuditSource>, i64), &'static str> {
            Ok((Box::new(Answering(Arc::clone(&self.0), server.to_owned())), 30))
        }
    }
    /// Output that cannot be made durable while it is told so.
    struct Unsynced(Arc<AtomicBool>);
    impl Sink for Unsynced {
        fn append(&mut self, _: &[u8]) -> Result<(), &'static str> {
            Ok(())
        }
        fn sync(&mut self) -> Result<(), &'static str> {
            if self.0.load(Ordering::Relaxed) { Err("output_sync_failed") } else { Ok(()) }
        }
    }
    /// A collector of two servers that never give their clocks; its directory, and whether its
    /// output fails.
    fn answering(
        query_budget: u32,
        answers: impl FnMut(&str, &str, i64) -> Result<Vec<Value>, &'static str> + Send + 'static,
    ) -> (Collector, tempfile::TempDir, Arc<AtomicBool>) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut cfg: CollectConfig = serde_json::from_str(&cfg_text("")).unwrap();
        cfg.query_budget = query_budget;
        cfg.servers.push(cfg.servers[0].clone());
        cfg.servers[1].name = "store-b".into();
        let failing = Arc::new(AtomicBool::new(false));
        let sink = Box::new(Unsynced(Arc::clone(&failing)));
        let connector = Box::new(Answering(Arc::new(Mutex::new(answers)), String::new()));
        let c = Collector::open(&cfg, "nas-health.json", dir.path(), dir.path(), sink, connector).unwrap();
        (c, dir, failing)
    }
    /// As if the last poll had been `secs` earlier than it was.
    fn pass(c: &mut Collector, name: &str, secs: u64) {
        let r = c.runtime.get_mut(name).unwrap();
        r.began = Some(r.began.unwrap().checked_sub(Duration::from_secs(secs)).unwrap());
        r.next_due = None;
    }

    const T: i64 = 1_800_000_000;

    /// Wave 19M, pass 2: each service in turn spends every query and fails. The one that had no
    /// turn was not read, so the server is asked less and less often.
    #[test]
    fn two_services_that_each_spend_the_budget_and_fail_are_backed_off_from() {
        let mut asked = 0;
        let (mut c, _dir, _) = answering(3, move |_, service, start| {
            asked += 1;
            if asked % 3 == 0 { Err("rpc_error_efault") } else { Ok(vec![row(start, "X", true, service); LIMIT]) }
        });
        let stop = AtomicBool::new(false);
        for (poll, backoff) in [60, 120, 240, 480, 900, 900].into_iter().enumerate() {
            assert_eq!(c.poll("store-a", T, &stop), Err("rpc_error_efault"));
            let h = &c.health(T)["store-a"];
            assert_eq!((h.queries_last_poll, h.backoff_secs), (0, backoff), "{poll}");
            assert!(h.service_errors.values().all(|code| *code == "rpc_error_efault"));
        }
    }

    /// The same, with one query left for the other: a full answer it cannot use is not a read.
    #[test]
    fn a_service_left_too_few_queries_to_read_anything_does_not_count_as_read() {
        let mut asked = 0;
        let (mut c, _dir, _) = answering(3, move |_, service, start| {
            asked += 1;
            if asked % 3 == 2 { Err("rpc_error_efault") } else { Ok(vec![row(start, "X", true, service); LIMIT]) }
        });
        for backoff in [60, 120, 240, 480] {
            assert_eq!(c.poll("store-a", T, &AtomicBool::new(false)), Err("rpc_error_efault"));
            assert_eq!(c.health(T)["store-a"].backoff_secs, backoff);
        }
    }

    /// Wave 19M, pass 2: polls that read one service say they failed, but add nothing to the wait
    /// when later both fail.
    #[test]
    fn polls_that_read_one_service_do_not_lengthen_a_later_wait() {
        let both = Arc::new(AtomicBool::new(false));
        let fails = Arc::clone(&both);
        let (mut c, _dir, _) = answering(12, move |_, service, _| {
            if service == "SYSTEM" || fails.load(Ordering::Relaxed) { Err("rpc_error_efault") } else { Ok(Vec::new()) }
        });
        let stop = AtomicBool::new(false);
        let mut failures = 0u32;
        for _ in 0..2 {
            for (poll, backoff) in [60, 60, 60, 60, 60, 120, 240].into_iter().enumerate() {
                let fail = poll >= 4;
                both.store(fail, Ordering::Relaxed);
                failures += 1;
                let now = T + 60 * i64::from(failures);
                assert_eq!(c.poll("store-a", now, &stop), Err("rpc_error_efault"));
                let h = &c.health(now)["store-a"];
                assert_eq!((h.consecutive_failures, h.backoff_secs), (failures, backoff));
            }
        }
    }

    /// Wave 19M, pass 2: a step back that was handled, though the new places could not be saved at
    /// the time, is not taken for another one at the next poll.
    #[test]
    fn a_step_back_is_handled_once_when_the_save_fails() {
        let (mut c, _dir, failing) = answering(12, |_, _, _| Ok(Vec::new()));
        let stop = AtomicBool::new(false);
        let resets = |c: &Collector| c.state().servers["store-a"].counters.clock_resets;
        c.poll("store-a", T, &stop).unwrap();
        pass(&mut c, "store-a", 300);
        failing.store(true, Ordering::Relaxed);
        assert_eq!(c.poll("store-a", T - 200, &stop), Err("output_sync_failed"));
        assert_eq!(resets(&c), 2, "one for each service");
        failing.store(false, Ordering::Relaxed);
        for now in [T - 140, T - 80, T - 20] {
            pass(&mut c, "store-a", 60);
            c.poll("store-a", now, &stop).unwrap();
            assert_eq!(resets(&c), 2, "the clock ran on");
        }
    }

    /// Wave 19M, pass 2: one server that takes minutes to answer does not make our clock look set
    /// back to the one polled after it.
    #[test]
    fn a_slow_server_does_not_make_the_clock_look_set_back_to_the_next_one() {
        let time = Arc::new(Mutex::new((T, 0)));
        let passing = Arc::clone(&time);
        let (mut c, _dir, _) = answering(12, move |server, _, _| {
            if server == "store-a" {
                let mut t = passing.lock().unwrap();
                t.0 += std::mem::take(&mut t.1);
            }
            Ok(Vec::new())
        });
        let stop = AtomicBool::new(false);
        let clock = || time.lock().unwrap().0;
        c.poll_due_with_clock(&clock, &stop);
        // A minute on, the first one takes two hundred seconds.
        pass(&mut c, "store-a", 60);
        pass(&mut c, "store-b", 260);
        *time.lock().unwrap() = (T + 60, 200);
        c.poll_due_with_clock(&clock, &stop);
        for (name, at) in [("store-a", T + 60), ("store-b", T + 260)] {
            let s = &c.state().servers[name];
            assert_eq!((s.last_success, s.counters.clock_resets, s.gaps.len()), (Some(at), 0, 0), "{name}");
        }
    }

    fn row(ts: i64, event: &str, success: bool, service: &str) -> Value {
        let mut m = Map::new();
        m.insert("audit_id".into(), "0a-1".into());
        m.insert("message_timestamp".into(), Value::from(ts));
        m.insert("event".into(), event.into());
        m.insert("success".into(), Value::Bool(success));
        m.insert("service".into(), service.into());
        Value::Object(m)
    }

    #[test]
    fn rows_are_checked_like_the_older_collector() {
        assert!(check_row(&row(100, "AUTHENTICATION", true, "SYSTEM"), "SYSTEM", 100, 101));
        assert!(!check_row(&row(101, "AUTHENTICATION", true, "SYSTEM"), "SYSTEM", 100, 101), "end is exclusive");
        assert!(!check_row(&row(99, "AUTHENTICATION", true, "SYSTEM"), "SYSTEM", 100, 101));
        assert!(!check_row(&row(100, "AUTHENTICATION", true, "SUDO"), "SYSTEM", 100, 101));
        assert!(!check_row(&row(100, "<script>", true, "SYSTEM"), "SYSTEM", 100, 101));
        assert!(!check_row(&row(100, &"A".repeat(129), true, "SYSTEM"), "SYSTEM", 100, 101));
        let mut extra = row(100, "X", true, "SYSTEM");
        extra.as_object_mut().unwrap().insert("username".into(), "someone".into());
        assert!(!check_row(&extra, "SYSTEM", 100, 101));
        let mut float = row(100, "X", true, "SYSTEM");
        float.as_object_mut().unwrap().insert("message_timestamp".into(), Value::from_f64(100.0).unwrap());
        assert!(!check_row(&float, "SYSTEM", 100, 101));
        let mut bad_id = row(100, "X", true, "SYSTEM");
        bad_id.as_object_mut().unwrap().insert("audit_id".into(), "xyz".into());
        assert!(!check_row(&bad_id, "SYSTEM", 100, 101));
        let mut null_id = row(100, "X", true, "SYSTEM");
        null_id.as_object_mut().unwrap().insert("audit_id".into(), Value::Null);
        assert!(check_row(&null_id, "SYSTEM", 100, 101));
        let mut int_success = row(100, "X", true, "SYSTEM");
        int_success.as_object_mut().unwrap().insert("success".into(), Value::from(1));
        assert!(!check_row(&int_success, "SYSTEM", 100, 101));
    }

    #[test]
    fn selection_is_failures_and_system_escalation() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert!(selected(&m(row(1, "AUTHENTICATION", false, "SYSTEM"))));
        assert!(selected(&m(row(1, "ESCALATION", true, "SYSTEM"))));
        assert!(!selected(&m(row(1, "ESCALATION", true, "SUDO"))));
        assert!(!selected(&m(row(1, "ACCEPT", true, "SUDO"))));
        assert!(selected(&m(row(1, "REJECT", false, "SUDO"))));
    }

    fn cfg_text(extra: &str) -> String {
        format!(
            r#"{{"servers": [{{"name": "store-a", "address": "192.0.2.20", "sha256": "{}",
                "credential_file": "/var/lib/spud-feeds/credentials/store-a.json"{extra}}}]}}"#,
            "ab".repeat(32)
        )
    }

    #[test]
    fn configuration_is_bounded() {
        let ok: CollectConfig = serde_json::from_str(&cfg_text("")).unwrap();
        assert_eq!(ok.validate(), Ok(()));
        assert_eq!((ok.poll_interval_secs, ok.query_budget, ok.servers[0].port), (60, 12, 443));
        for (extra, code) in [
            (r#", "bind": "2001:db8::5""#, "config_server_bind_family"),
            (r#", "tls_name": "not a name""#, "config_server_tls_name_invalid"),
            (r#", "ca_file": "relative.pem""#, "config_path_not_absolute"),
            (r#", "port": 0"#, "config_server_port_invalid"),
        ] {
            let c: CollectConfig = serde_json::from_str(&cfg_text(extra)).unwrap();
            assert_eq!(c.validate(), Err(code), "{extra}");
        }
        let mut c = ok.clone();
        c.servers[0].sha256 = None;
        assert_eq!(c.validate(), Err("config_server_trust_missing"));
        let mut c = ok.clone();
        c.servers[0].sha256 = Some("AB".repeat(32));
        assert_eq!(c.validate(), Err("config_server_pin_invalid"));
        let mut c = ok.clone();
        c.poll_interval_secs = 10;
        assert_eq!(c.validate(), Err("config_collect_interval_out_of_range"));
        let mut c = ok.clone();
        c.poll_deadline_secs = 60;
        assert_eq!(c.validate(), Err("config_collect_interval_out_of_range"));
        let mut c = ok.clone();
        c.query_budget = 33;
        assert_eq!(c.validate(), Err("config_collect_budget_out_of_range"));
        let mut c = ok.clone();
        c.servers.push(c.servers[0].clone());
        assert_eq!(c.validate(), Err("config_server_name_repeated"));
        c.servers[1].name = "store-b".into();
        assert_eq!(c.validate(), Ok(()));
        c.servers.push(c.servers[0].clone());
        assert_eq!(c.validate(), Err("config_collect_servers_count"));
        let mut c = ok;
        c.servers[0].name = "store a".into();
        assert_eq!(c.validate(), Err("config_server_name_invalid"));
        assert!(serde_json::from_str::<CollectConfig>(&cfg_text(r#", "accept_any": true"#)).is_err());
    }
}
