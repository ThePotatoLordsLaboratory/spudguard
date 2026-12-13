//! Two additions to the storage-server collector, through the same pinned read-only key and
//! the same verified connection as [`crate::collect`]: an hourly **inventory** and the
//! **`MIDDLEWARE` audit** limited to sign-ins and a closed list of method names. Both are off
//! unless their block (`inventory`, `middleware`) is present in `truenas.collect`. Neither
//! changes anything on the server: the inventory makes only the read calls of
//! [`nas_api::ReadCall`], and the audit only `audit.query`.
//!
//! **Inventory** (`spudguard.truenas-inventory.v1`, one record per server per pass, by default
//! hourly, in its own output file): pools (name, state, healthy, size, free), current alerts
//! (class, level, dismissed: never the alert text), snapshots counted per dataset (count,
//! newest creation time, held count), the periodic snapshot tasks (dataset, recursive, enabled,
//! lifetime, schedule), iSCSI sessions (initiator, its address, target) and SMB sessions (user,
//! client address, dialect). Each part is read and checked on its own; a part that fails or
//! whose answer does not have the expected shape is `null` with its code in `parts`, never a
//! guess. Every list is capped and its cap is recorded (`truncated`).
//!
//! **`MIDDLEWARE` audit** (`spudguard.truenas-middleware.v1`, one record per kept row, its own
//! output file): `AUTHENTICATION` rows (success and failure) and `METHOD_CALL` rows whose method
//! is in [`WATCHED_METHODS`]. Kept: the row's id and time, event, outcome, method name, whether it
//! was authorised, the credential type, the account name and the caller's address. The credential type cannot be asked for on its own from TrueNAS
//! 25.10 (see [`nas_api::MIDDLEWARE_SELECT`]), so it is written as `null`. Call parameters and descriptions are never asked for. Other rows are
//! counted (`not_selected`) and dropped in memory. With `own_login` set (the key's account and
//! the collector's address), the collector's own successful sign-ins are counted (`own_logins`)
//! and dropped in memory too; failures, other accounts, the same account from another address,
//! rows missing either value and every `METHOD_CALL` row are kept as before. Windows are whole seconds after a saved place,
//! re-reading [`OVERLAP`] seconds with the ids already written remembered (so the re-read writes
//! nothing twice); a window that returns [`LIMIT`] rows is halved down to one second, and a full
//! one-second window is counted as a gap. The place is saved only after the window's records are
//! synced to disk, so a crash re-reads and rewrites identical records (same `id`). A window with a
//! row that cannot be checked is not written and holds the place (error `middleware_row_invalid`)
//! until it was refused on [`MAX_REFUSED_POLLS`] polls; then it is passed and the refused rows are
//! counted (`rows_skipped_unreadable`).
//!
//! **Readers.** Both outputs are new record types: today's `spud-ingest` and `spudd` do not read
//! them, and nothing that reads `truenas.jsonl` sees them. The pass status is written to
//! [`STATUS_FILE`] in the output directory.

use crate::collect::CollectConfig;
use crate::nas_api::{self, ReadCall, SNAPSHOT_PAGE};
use crate::output::{Appender, write_snapshot};
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value, canonical, strict};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const INVENTORY_SCHEMA: &str = "spudguard.truenas-inventory.v1";
pub const MIDDLEWARE_SCHEMA: &str = "spudguard.truenas-middleware.v1";
pub const STATUS_SCHEMA: &str = "spudguard.truenas-extras-status.v1";
pub const STATUS_FILE: &str = "truenas-extras.json";
pub const STATE_FILE: &str = "truenas-extras-state.json";
pub const STATE_FORMAT: &str = "spudguard.truenas-extras-state";
pub const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
/// Largest output line.
pub const MAX_LINE: usize = 256 * 1024;
/// Rows asked for per audit query.
pub const LIMIT: usize = 200;
/// Seconds re-read at the start of each audit poll.
pub const OVERLAP: i64 = 120;
/// A server with no history starts this far back.
pub const FIRST_LOOKBACK: i64 = 70;
/// The newest second asked for is now − this.
pub const SETTLE: i64 = 10;
/// Longest audit window.
pub const MAX_WINDOW: i64 = 3600;
/// Most audit queries per server per poll.
pub const QUERY_BUDGET: u32 = 24;
/// Remembered written row ids per server (for the overlap).
pub const RECENT_IDS: usize = 4096;
/// Polls on which a window with rows that cannot be checked holds the place (an error each time)
/// before it is passed, its readable rows written and the refused ones counted (review F6).
pub const MAX_REFUSED_POLLS: u32 = 3;
/// Caps on the inventory's lists.
pub const MAX_POOLS: usize = 16;
pub const MAX_ALERTS: usize = 64;
pub const MAX_DATASETS: usize = 256;
pub const MAX_TASKS: usize = 64;
pub const MAX_SESSIONS: usize = 64;

/// The `METHOD_CALL` method names kept: deletes of snapshots, holds, datasets and volumes,
/// pools, snapshot tasks, replication, iSCSI targets and extents, users and keys; and changes of
/// settings that weaken protection or open access. Closed: nothing else is ever written.
pub const WATCHED_METHODS: &[&str] = &[
    // Snapshots and their holds.
    "pool.snapshot.delete",
    "pool.snapshot.release",
    "pool.snapshot.rollback",
    "zfs.snapshot.delete",
    // Datasets and volumes (a volume is a dataset of type VOLUME), pools.
    "pool.dataset.delete",
    "pool.export",
    // Snapshot tasks and replication.
    "pool.snapshottask.delete",
    "pool.snapshottask.update",
    "replication.delete",
    "replication.update",
    // iSCSI.
    "iscsi.target.delete",
    "iscsi.extent.delete",
    // Users and keys.
    "user.delete",
    "user.create",
    "user.update",
    "group.delete",
    "api_key.create",
    "api_key.update",
    "api_key.delete",
    "keychaincredential.delete",
    // Settings changes.
    "system.general.update",
    "system.advanced.update",
    "ssh.update",
    "service.update",
    "smb.update",
    "nfs.update",
    "iscsi.global.update",
    "auth.twofactor.update",
    "audit.update",
    "network.configuration.update",
    "alertservice.update",
    "alertservice.delete",
];

pub const CODES: &[&str] = &[
    "extras_state_invalid",
    "extras_state_save_failed",
    "extras_output_failed",
    "extras_line_invalid",
    "inventory_answer_invalid",
    "middleware_row_invalid",
    "auth_held",
    "poll_deadline",
    "connection_lost",
    "stopping",
];

fn d_inventory_output() -> String {
    "truenas-inventory.jsonl".into()
}
fn d_inventory_interval() -> u64 {
    3600
}
fn d_snapshot_pages() -> usize {
    64
}
fn d_middleware_output() -> String {
    "truenas-middleware.jsonl".into()
}
fn d_middleware_interval() -> u64 {
    300
}
fn d_catch_up() -> u64 {
    86_400
}

/// `truenas.collect.inventory`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryConfig {
    #[serde(default = "d_inventory_output")]
    pub output: String,
    /// Seconds between passes of one server (900 to 86400).
    #[serde(default = "d_inventory_interval")]
    pub interval_secs: u64,
    /// Most pages of [`SNAPSHOT_PAGE`] snapshots read per pass (1 to 160).
    #[serde(default = "d_snapshot_pages")]
    pub max_snapshot_pages: usize,
}

/// `truenas.collect.middleware`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiddlewareConfig {
    #[serde(default = "d_middleware_output")]
    pub output: String,
    /// Seconds between polls of one server (60 to 3600).
    #[serde(default = "d_middleware_interval")]
    pub interval_secs: u64,
    /// Longest outage caught up; older seconds are skipped and counted (600 to 604800).
    #[serde(default = "d_catch_up")]
    pub max_catch_up_secs: u64,
    /// The collector's own sign-in, whose successful `AUTHENTICATION` rows are dropped.
    #[serde(default)]
    pub own_login: Option<OwnLogin>,
}

/// `truenas.collect.middleware.own_login`: the account and address this collector signs in
/// with. A row is its own only when it is a successful `AUTHENTICATION` row whose username is
/// exactly `username` and whose address, in canonical form, is `address` in canonical form.
/// Such rows are counted (`own_logins`) and dropped in memory; everything else is unchanged.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnLogin {
    /// The key's account name, as the audit rows give it (printable, at most 128 characters).
    pub username: String,
    /// The collector's address as the server sees it; `ADDR`, `ADDR:PORT` or `[ADDR]:PORT`.
    pub address: String,
}

impl OwnLogin {
    fn canonical(&self) -> Option<(String, String)> {
        // Configuration is refused rather than cleaned.
        let user = &self.username;
        if user.is_empty() || !crate::device_text::is_clean(user, 128) {
            return None;
        }
        Some((user.clone(), address(Some(&Value::from(self.address.as_str())))?))
    }
}

/// Whether a checked row is the collector's own successful sign-in.
pub fn own_login(row: &MiddlewareRow, own: &(String, String)) -> bool {
    row.event == "AUTHENTICATION"
        && row.success
        && row.username.as_deref() == Some(own.0.as_str())
        && row.address.as_deref() == Some(own.1.as_str())
}

impl InventoryConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(900..=86_400).contains(&self.interval_secs) || !(1..=160).contains(&self.max_snapshot_pages) {
            return Err("config_inventory_out_of_range");
        }
        Ok(())
    }
}

impl MiddlewareConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(60..=3600).contains(&self.interval_secs) || !(600..=604_800).contains(&self.max_catch_up_secs) {
            return Err("config_middleware_out_of_range");
        }
        if self.own_login.as_ref().is_some_and(|o| o.canonical().is_none()) {
            return Err("config_middleware_own_login_invalid");
        }
        Ok(())
    }

    /// The validated own sign-in (username, canonical address), if set.
    pub fn own(&self) -> Option<(String, String)> {
        self.own_login.as_ref().and_then(OwnLogin::canonical)
    }
}

// --- checks of answers ------------------------------------------------------------------------

/// Device-chosen text under the one rule of [`crate::device_text`] (bounded, invisible characters
/// replaced and counted); `None` when absent, not a string or empty.
fn text(v: Option<&Value>, max: usize) -> Option<String> {
    let s = v?.as_str()?;
    (!s.is_empty()).then(|| crate::device_text::clean(s, max))
}

fn ident(v: Option<&Value>, max: usize) -> Option<String> {
    let s = v?.as_str()?;
    (!s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)))
        .then(|| s.to_owned())
}

fn uint(v: Option<&Value>) -> Option<i64> {
    spud_ingest::py::int_in(v, 0, i64::MAX)
}

fn boolean(v: Option<&Value>) -> Value {
    v.and_then(Value::as_bool).map_or(Value::Null, Value::Bool)
}

fn opt(v: Option<String>) -> Value {
    v.map_or(Value::Null, Value::from)
}

fn opt_int(v: Option<i64>) -> Value {
    v.map_or(Value::Null, Value::from)
}

/// An address in canonical form; `ADDR:PORT` and `[ADDR]:PORT` are accepted and the port dropped.
/// An address as the server records it (`ADDR`, `ADDR:PORT`, `[ADDR]:PORT`), in canonical form.
pub(crate) fn address(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    if s.len() > 64 {
        return None;
    }
    let norm = spud_ingest::netaddr::normalize_ip;
    if let Some(a) = norm(s) {
        return Some(a);
    }
    if let Some(rest) = s.strip_prefix('[') {
        return norm(rest.split_once(']')?.0);
    }
    let (host, port) = s.rsplit_once(':')?;
    (port.bytes().all(|b| b.is_ascii_digit()) && !host.contains(':')).then(|| norm(host)).flatten()
}

fn list(v: &Value) -> Result<&Vec<Value>, &'static str> {
    v.as_array().ok_or("inventory_answer_invalid")
}

fn obj(v: &Value) -> Result<&Map, &'static str> {
    v.as_object().ok_or("inventory_answer_invalid")
}

fn capped(items: Vec<Value>, total: usize) -> Value {
    let mut m = Map::new();
    m.insert("count".into(), Value::from(total as i64));
    m.insert("truncated".into(), Value::Bool(total > items.len()));
    m.insert("items".into(), Value::Array(items));
    Value::Object(m)
}

/// `pool.query`.
pub fn pools(answer: &Value) -> Result<Value, &'static str> {
    let rows = list(answer)?;
    let mut items = Vec::new();
    for r in rows.iter().take(MAX_POOLS) {
        let r = obj(r)?;
        let mut m = Map::new();
        m.insert("name".into(), opt(text(r.get("name"), 256)));
        m.insert("status".into(), opt(ident(r.get("status"), 32)));
        m.insert("healthy".into(), boolean(r.get("healthy")));
        m.insert("size".into(), opt_int(uint(r.get("size"))));
        m.insert("free".into(), opt_int(uint(r.get("free"))));
        items.push(Value::Object(m));
    }
    Ok(capped(items, rows.len()))
}

/// `alert.list`: class, level and dismissed only.
pub fn alerts(answer: &Value) -> Result<Value, &'static str> {
    let rows = list(answer)?;
    let mut items = Vec::new();
    let mut active = 0i64;
    for r in rows {
        let r = obj(r)?;
        if r.get("dismissed").and_then(Value::as_bool) != Some(true) {
            active += 1;
        }
        if items.len() < MAX_ALERTS {
            let mut m = Map::new();
            m.insert("klass".into(), opt(ident(r.get("klass"), 64)));
            m.insert("level".into(), opt(ident(r.get("level"), 16)));
            m.insert("dismissed".into(), boolean(r.get("dismissed")));
            items.push(Value::Object(m));
        }
    }
    let mut v = capped(items, rows.len());
    if let Value::Object(m) = &mut v {
        m.insert("not_dismissed".into(), Value::from(active));
    }
    Ok(v)
}

/// A snapshot's creation time in Unix seconds, from `properties.creation`: its `rawvalue`
/// (ZFS's raw form, decimal Unix seconds; TrueNAS 25.10 builds `parsed` from it as
/// `utcfromtimestamp(int(rawvalue))`), else `parsed` as `{"$date": ms}` or seconds. Unknown
/// otherwise; the display `value` ("Fri Nov 20 16:45 2026"-style) is never parsed.
fn creation(snap: &Map) -> Option<i64> {
    let c = snap.get("properties")?.as_object()?.get("creation")?.as_object()?;
    if let Some(raw) = c.get("rawvalue").and_then(Value::as_str)
        && !raw.is_empty()
        && raw.len() <= 12
        && raw.bytes().all(|b| b.is_ascii_digit())
    {
        return raw.parse().ok();
    }
    match c.get("parsed")? {
        Value::Object(d) => uint(d.get("$date")).map(|ms| ms / 1000),
        v => uint(Some(v)),
    }
}

/// Snapshots counted per dataset, built from the pages of `pool.snapshot.query`.
#[derive(Clone, Debug, Default)]
pub struct SnapshotTally {
    datasets: BTreeMap<String, (i64, Option<i64>, i64, i64)>,
    pub total: i64,
    pub other_datasets: i64,
    pub truncated: bool,
}

impl SnapshotTally {
    /// Add one page. Returns whether it was full (another page may follow).
    pub fn add_page(&mut self, answer: &Value) -> Result<bool, &'static str> {
        let rows = list(answer)?;
        if rows.len() > SNAPSHOT_PAGE {
            return Err("inventory_answer_invalid");
        }
        for r in rows {
            let r = obj(r)?;
            let name = text(r.get("name"), 512).ok_or("inventory_answer_invalid")?;
            let (dataset, _) = name.split_once('@').ok_or("inventory_answer_invalid")?;
            self.total += 1;
            if !self.datasets.contains_key(dataset) && self.datasets.len() >= MAX_DATASETS {
                self.other_datasets += 1;
                continue;
            }
            let e = self.datasets.entry(dataset.to_owned()).or_insert((0, None, 0, 0));
            e.0 += 1;
            if let Some(t) = creation(r) {
                e.1 = Some(e.1.map_or(t, |n| n.max(t)));
            }
            match r.get("holds") {
                Some(Value::Object(h)) if !h.is_empty() => e.2 += 1,
                Some(Value::Object(_)) => {}
                _ => e.3 += 1,
            }
        }
        Ok(rows.len() == SNAPSHOT_PAGE)
    }

    pub fn value(&self) -> Value {
        let items = self
            .datasets
            .iter()
            .map(|(name, (count, newest, held, holds_unknown))| {
                let mut m = Map::new();
                m.insert("dataset".into(), name.as_str().into());
                m.insert("snapshots".into(), Value::from(*count));
                m.insert("newest".into(), opt_int(*newest));
                m.insert("held".into(), Value::from(*held));
                m.insert("holds_unknown".into(), Value::from(*holds_unknown));
                Value::Object(m)
            })
            .collect();
        let mut m = Map::new();
        m.insert("total".into(), Value::from(self.total));
        m.insert("pages_truncated".into(), Value::Bool(self.truncated));
        m.insert("datasets_truncated".into(), Value::from(self.other_datasets));
        m.insert("datasets".into(), Value::Array(items));
        Value::Object(m)
    }
}

/// `pool.snapshottask.query`.
pub fn snapshot_tasks(answer: &Value) -> Result<Value, &'static str> {
    let rows = list(answer)?;
    let mut items = Vec::new();
    for r in rows.iter().take(MAX_TASKS) {
        let r = obj(r)?;
        let mut m = Map::new();
        m.insert("id".into(), opt_int(uint(r.get("id"))));
        m.insert("dataset".into(), opt(text(r.get("dataset"), 256)));
        m.insert("recursive".into(), boolean(r.get("recursive")));
        m.insert("enabled".into(), boolean(r.get("enabled")));
        m.insert("lifetime_value".into(), opt_int(uint(r.get("lifetime_value"))));
        m.insert("lifetime_unit".into(), opt(ident(r.get("lifetime_unit"), 16)));
        let schedule = match r.get("schedule") {
            Some(Value::Object(s)) => {
                let mut o = Map::new();
                for k in ["minute", "hour", "dom", "month", "dow"] {
                    o.insert(k.into(), opt(text(s.get(k), 64)));
                }
                Value::Object(o)
            }
            _ => Value::Null,
        };
        m.insert("schedule".into(), schedule);
        items.push(Value::Object(m));
    }
    Ok(capped(items, rows.len()))
}

/// `iscsi.global.sessions`.
pub fn iscsi_sessions(answer: &Value) -> Result<Value, &'static str> {
    let rows = list(answer)?;
    let mut items = Vec::new();
    for r in rows.iter().take(MAX_SESSIONS) {
        let r = obj(r)?;
        let mut m = Map::new();
        m.insert("initiator".into(), opt(text(r.get("initiator"), 256)));
        m.insert("initiator_addr".into(), opt(address(r.get("initiator_addr"))));
        m.insert("target".into(), opt(text(r.get("target"), 256)));
        items.push(Value::Object(m));
    }
    Ok(capped(items, rows.len()))
}

/// `smb.status` `SESSIONS`.
pub fn smb_sessions(answer: &Value) -> Result<Value, &'static str> {
    let rows = list(answer)?;
    let mut items = Vec::new();
    for r in rows.iter().take(MAX_SESSIONS) {
        let r = obj(r)?;
        let mut m = Map::new();
        m.insert("username".into(), opt(text(r.get("username"), 128)));
        m.insert("remote_machine".into(), opt(address(r.get("remote_machine"))));
        m.insert("dialect".into(), opt(ident(r.get("session_dialect"), 32)));
        items.push(Value::Object(m));
    }
    Ok(capped(items, rows.len()))
}

/// Canonical bytes of a record, checked by parsing them back, with the newline.
pub fn record_line(record: &Map) -> Result<Vec<u8>, &'static str> {
    let mut bytes = canonical::to_vec(&Value::Object(record.clone()));
    if bytes.len() > MAX_LINE {
        return Err("extras_line_invalid");
    }
    let back = strict::parse(&bytes, &strict::Limits::with_max_bytes(MAX_LINE).max_depth(16))
        .map_err(|_| "extras_line_invalid")?;
    if canonical::to_vec(&back) != bytes {
        return Err("extras_line_invalid");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

fn record_id(kind: &str, parts: &[&str]) -> String {
    let mut b = kind.as_bytes().to_vec();
    for p in parts {
        b.push(0);
        b.extend_from_slice(p.as_bytes());
    }
    spud_proto::digest::sha256_hex(&b).as_str().to_owned()
}

/// What one inventory pass read: each part's checked value, or the code it failed with.
pub type Parts = BTreeMap<&'static str, Result<Value, &'static str>>;

/// The inventory record of one server.
pub fn inventory_record(server: &str, observed_at: i64, parts: &Parts) -> Map {
    let mut m = Map::new();
    m.insert("schema".into(), INVENTORY_SCHEMA.into());
    m.insert("id".into(), record_id(INVENTORY_SCHEMA, &[server, &observed_at.to_string()]).into());
    m.insert("server".into(), server.into());
    m.insert("observed_at".into(), Value::from(observed_at));
    let mut status = Map::new();
    for (name, part) in parts {
        let (v, s) = match part {
            Ok(v) => (v.clone(), "ok"),
            Err(code) => (Value::Null, *code),
        };
        m.insert((*name).into(), v);
        status.insert((*name).into(), s.into());
    }
    m.insert("parts".into(), Value::Object(status));
    m
}

type Check = fn(&Value) -> Result<Value, &'static str>;

/// Whether a read's failure code means the connection is gone. A server's error answer
/// (`rpc_error_*`, see [`nas_api::error_code`]) leaves it open, and the pass deadline ends the
/// pass anyway; every other transport code closes it.
fn connection_ended(code: &str) -> bool {
    !(code.starts_with("rpc_error_") || code == "poll_deadline")
}

/// The inventory's part names, in record order.
pub const PARTS: [&str; 6] = ["alerts", "iscsi_sessions", "pools", "smb_sessions", "snapshot_tasks", "snapshots"];

// --- MIDDLEWARE rows -------------------------------------------------------------------------

/// A checked `MIDDLEWARE` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiddlewareRow {
    pub audit_id: String,
    pub time: i64,
    pub event: &'static str,
    pub success: bool,
    pub method: Option<String>,
    pub authorized: Option<bool>,
    pub credential_type: Option<String>,
    pub username: Option<String>,
    pub address: Option<String>,
}

fn is_audit_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn is_method(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.".contains(&b))
}

/// Check one row: only the asked-for members, the service `MIDDLEWARE`, an integer time inside
/// `[start, end)`, one of the two events, a boolean outcome, the id's form. The two values from
/// `event_data` come back under their labels ([`nas_api::MIDDLEWARE_SELECT`]): `method` and
/// `authorized`; each may be absent or null. `credential_type` is not asked for and stays unknown.
pub fn check_middleware_row(row: &Value, start: i64, end: i64) -> Result<MiddlewareRow, &'static str> {
    const BAD: &str = "middleware_row_invalid";
    let m = row.as_object().ok_or(BAD)?;
    const ALLOWED: [&str; 9] =
        ["audit_id", "message_timestamp", "event", "success", "service", "address", "username", "method", "authorized"];
    if m.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
        return Err(BAD);
    }
    if m.get("service").and_then(Value::as_str) != Some("MIDDLEWARE") {
        return Err(BAD);
    }
    let time = spud_ingest::py::int_in(m.get("message_timestamp"), start, end - 1).ok_or(BAD)?;
    let event = match m.get("event").and_then(Value::as_str) {
        Some("AUTHENTICATION") => "AUTHENTICATION",
        Some("METHOD_CALL") => "METHOD_CALL",
        _ => return Err(BAD),
    };
    let success = m.get("success").and_then(Value::as_bool).ok_or(BAD)?;
    let audit_id = m.get("audit_id").and_then(Value::as_str).filter(|s| is_audit_id(s)).ok_or(BAD)?.to_owned();
    let method = match m.get("method") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_method(s) => Some(s.clone()),
        _ => return Err(BAD),
    };
    let authorized = m.get("authorized").and_then(Value::as_bool);
    // Not asked for (see `nas_api::MIDDLEWARE_SELECT`): unknown, never guessed.
    let credential_type = None;
    // The account name is whatever someone typed to sign in: cleaned, never a reason to refuse
    // the row (an empty name is unknown).
    let username = match m.get("username") {
        None | Some(Value::Null) => None,
        v @ Some(Value::String(_)) => text(v, 128),
        _ => return Err(BAD),
    };
    Ok(MiddlewareRow { audit_id, time, event, success, method, authorized, credential_type, username, address: address(m.get("address")) })
}

/// Whether a checked row is kept: every sign-in, and calls of a watched method.
pub fn selected(row: &MiddlewareRow) -> bool {
    match row.event {
        "AUTHENTICATION" => true,
        _ => row.method.as_deref().is_some_and(|m| WATCHED_METHODS.contains(&m)),
    }
}

pub fn middleware_record(server: &str, row: &MiddlewareRow) -> Map {
    let mut m = Map::new();
    m.insert("schema".into(), MIDDLEWARE_SCHEMA.into());
    m.insert("id".into(), record_id(MIDDLEWARE_SCHEMA, &[server, &row.audit_id]).into());
    m.insert("server".into(), server.into());
    m.insert("audit_id".into(), row.audit_id.as_str().into());
    m.insert("time".into(), Value::from(row.time));
    m.insert("event".into(), row.event.into());
    m.insert("success".into(), Value::Bool(row.success));
    m.insert("method".into(), opt(row.method.clone()));
    m.insert("authorized".into(), row.authorized.map_or(Value::Null, Value::Bool));
    m.insert("credential_type".into(), opt(row.credential_type.clone()));
    m.insert("username".into(), opt(row.username.clone()));
    m.insert("address".into(), opt(row.address.clone()));
    m
}

// --- sources ---------------------------------------------------------------------------------

/// The calls the runner makes on one authenticated connection.
pub trait ExtraSource {
    fn read(&mut self, call: ReadCall) -> Result<Value, &'static str>;
    fn middleware(&mut self, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str>;
    fn close(&mut self) {}
    /// The server's clock minus ours in seconds, when the connection told us its time.
    fn server_skew(&self) -> Option<i64> {
        None
    }
}

impl ExtraSource for nas_api::Session {
    fn read(&mut self, call: ReadCall) -> Result<Value, &'static str> {
        nas_api::Session::read(self, call)
    }
    fn middleware(&mut self, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        nas_api::Session::query_middleware(self, start, end, limit)
    }
    fn close(&mut self) {
        nas_api::Session::close(self);
    }
    fn server_skew(&self) -> Option<i64> {
        self.server_skew
    }
}

pub trait ExtraConnector: Send {
    fn open(&mut self, server: &str, now: i64, deadline: Instant) -> Result<Box<dyn ExtraSource>, &'static str>;
}

/// The real connector: the collector's own targets (TLS, WebSocket, login).
pub struct NetworkExtraConnector {
    targets: BTreeMap<String, nas_api::Target>,
    step: Duration,
}

impl NetworkExtraConnector {
    pub fn new(cfg: &CollectConfig) -> Result<Self, &'static str> {
        Ok(NetworkExtraConnector { targets: crate::collect::targets(cfg)?, step: Duration::from_secs(cfg.step_timeout_secs) })
    }
}

impl ExtraConnector for NetworkExtraConnector {
    fn open(&mut self, server: &str, now: i64, deadline: Instant) -> Result<Box<dyn ExtraSource>, &'static str> {
        let target = self.targets.get(server).ok_or("config_server_name_invalid")?;
        let (session, _days) = nas_api::open(target, now, self.step, deadline)?;
        Ok(Box::new(session))
    }
}

// --- state and status ------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiddlewareState {
    pub place: i64,
    pub started: i64,
    /// Ids written, by message second, for seconds at or after `place − OVERLAP`.
    pub recent: BTreeMap<i64, Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtrasCounters {
    pub inventory_passes: u64,
    pub inventory_failures: u64,
    pub inventory_parts_failed: u64,
    pub middleware_polls: u64,
    pub middleware_failures: u64,
    pub queries: u64,
    pub rows_read: u64,
    pub rows_refused: u64,
    pub not_selected: u64,
    /// The collector's own successful sign-ins (`middleware.own_login`), dropped in memory.
    #[serde(default)]
    pub own_logins: u64,
    pub duplicates: u64,
    pub records_written: u64,
    pub saturated_seconds: u64,
    pub outage_skipped_seconds: u64,
    pub budget_exhausted: u64,
    /// Fresh connections opened during inventory passes after a part's failure ended one.
    #[serde(default)]
    pub inventory_reopens: u64,
    /// Audit polls whose server clock was behind the saved place, so the seconds before it were
    /// read again by the server's time (review F2).
    #[serde(default)]
    pub server_clock_behind_rereads: u64,
    /// Rows that could not be checked and were passed once [`MAX_REFUSED_POLLS`] was reached.
    #[serde(default)]
    pub rows_skipped_unreadable: u64,
    /// Windows passed that way.
    #[serde(default)]
    pub windows_skipped_unreadable: u64,
    /// Characters of device-chosen text replaced, and texts cut ([`crate::device_text`]).
    #[serde(default)]
    pub text_replaced: u64,
    #[serde(default)]
    pub text_cut: u64,
    /// Connections not opened because sign-ins are held after repeated `auth_failed`.
    #[serde(default)]
    pub auth_held_polls: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerExtras {
    pub middleware: Option<MiddlewareState>,
    pub last_inventory: Option<i64>,
    pub last_middleware_poll: Option<i64>,
    pub last_error: Option<String>,
    pub counters: ExtrasCounters,
    /// The server's clock minus ours at the last connection, seconds (`null` when unknown).
    #[serde(default)]
    pub server_clock_skew_secs: Option<i64>,
    /// Sign-ins are held until this time (or a change of the credential file) after repeated
    /// `auth_failed` ([`crate::collect::AuthHold`], review F9).
    #[serde(default)]
    pub auth_hold_until: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtrasState {
    pub format: String,
    pub version: u32,
    pub servers: BTreeMap<String, ServerExtras>,
}

impl ExtrasState {
    pub fn fresh() -> Self {
        ExtrasState { format: STATE_FORMAT.into(), version: STATE_VERSION, servers: BTreeMap::new() }
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let bytes = match spud_store::fs::read_private_file_bounded(path, MAX_STATE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return Ok(Self::fresh()),
            Err(_) => return Err("extras_state_invalid"),
        };
        let s: ExtrasState = serde_json::from_slice(&bytes).map_err(|_| "extras_state_invalid")?;
        let bad = s.format != STATE_FORMAT
            || s.version != STATE_VERSION
            || s.servers.len() > 16
            || s.servers.values().any(|v| {
                v.middleware.as_ref().is_some_and(|m| {
                    m.started > m.place || m.recent.values().map(Vec::len).sum::<usize>() > RECENT_IDS
                })
            });
        if bad {
            return Err("extras_state_invalid");
        }
        Ok(s)
    }

    pub fn save(&self, path: &Path) -> Result<(), &'static str> {
        let bytes = serde_json::to_vec(self).map_err(|_| "extras_state_save_failed")?;
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "extras_state_save_failed")
    }
}

// --- the runner ------------------------------------------------------------------------------

/// The inventory and `MIDDLEWARE` audit for all configured servers. Run on its own thread.
pub struct Extras {
    servers: Vec<String>,
    inventory: Option<(InventoryConfig, Appender)>,
    middleware: Option<(MiddlewareConfig, Appender)>,
    poll_deadline: Duration,
    state_path: PathBuf,
    status_path: PathBuf,
    pub state: ExtrasState,
    connector: Box<dyn ExtraConnector>,
    /// Per server: the place at which a window was refused for unreadable rows, and on how many
    /// polls in a row. Not saved: a restart starts the count again (holding longer, never less).
    refused: BTreeMap<String, (i64, u32)>,
    /// Servers whose last poll ran out of queries or time inside the overlap, before any new
    /// second was read: the next one starts at the place. Not saved.
    skip_overlap: BTreeSet<String>,
    /// Each server's credential file (only its identity is looked at, for the sign-in hold).
    credentials: BTreeMap<String, PathBuf>,
    auth: BTreeMap<String, crate::collect::AuthHold>,
}

impl Extras {
    /// `None` when neither block is configured (nothing runs).
    pub fn open(
        cfg: &CollectConfig,
        state_dir: &Path,
        output_dir: &Path,
        max_file_bytes: u64,
        keep: usize,
        connector: Box<dyn ExtraConnector>,
    ) -> Result<Option<Self>, &'static str> {
        if cfg.inventory.is_none() && cfg.middleware.is_none() {
            return Ok(None);
        }
        cfg.validate()?;
        let open = |name: &str| Appender::open(&output_dir.join(name), max_file_bytes, keep);
        let inventory = match &cfg.inventory {
            Some(c) => Some((c.clone(), open(&c.output)?)),
            None => None,
        };
        let middleware = match &cfg.middleware {
            Some(c) => Some((c.clone(), open(&c.output)?)),
            None => None,
        };
        let state_path = state_dir.join(STATE_FILE);
        Ok(Some(Extras {
            servers: cfg.servers.iter().map(|s| s.name.clone()).collect(),
            inventory,
            middleware,
            poll_deadline: Duration::from_secs(cfg.poll_deadline_secs),
            state: ExtrasState::load(&state_path)?,
            state_path,
            status_path: output_dir.join(STATUS_FILE),
            connector,
            refused: BTreeMap::new(),
            skip_overlap: BTreeSet::new(),
            credentials: cfg.servers.iter().map(|s| (s.name.clone(), s.credential_file.clone())).collect(),
            auth: BTreeMap::new(),
        }))
    }

    fn server(&mut self, name: &str) -> &mut ServerExtras {
        self.state.servers.entry(name.to_owned()).or_default()
    }

    /// Open a connection, unless sign-ins are held after repeated `auth_failed` (review F9): this
    /// runner signs in on its own, so a revoked key would otherwise keep making failed sign-in
    /// rows on the server every few minutes.
    fn open_source(&mut self, name: &str, now: i64, deadline: Instant) -> Result<Box<dyn ExtraSource>, &'static str> {
        let credential = self.credentials.get(name).cloned().unwrap_or_default();
        let mut hold = self.auth.remove(name).unwrap_or_default();
        let opened = if hold.may_try(now, &credential) {
            let opened = self.connector.open(name, now, deadline);
            hold.record(opened.as_ref().map(|_| ()).map_err(|e| *e), now, &credential);
            opened
        } else {
            self.server(name).counters.auth_held_polls += 1;
            Err("auth_held")
        };
        self.server(name).auth_hold_until = hold.held_until();
        self.auth.insert(name.to_owned(), hold);
        opened
    }

    /// One inventory pass of one server: one record, whatever parts failed.
    pub fn inventory_pass(&mut self, name: &str, now: i64) -> Result<(), &'static str> {
        let Some((cfg, _)) = &self.inventory else { return Ok(()) };
        let pages = cfg.max_snapshot_pages;
        let deadline = Instant::now() + self.poll_deadline;
        self.server(name).last_inventory = Some(now);
        self.server(name).counters.inventory_passes += 1;
        let mut src = match self.open_source(name, now, deadline) {
            Ok(s) => s,
            Err(e) => {
                let s = self.server(name);
                s.counters.inventory_failures += 1;
                s.last_error = Some(e.to_owned());
                return Err(e);
            }
        };
        let mut parts: Parts = BTreeMap::new();
        let mut reopened = false;
        let _ = crate::device_text::take_counts();
        let mut lost = false;
        let calls: [(&'static str, ReadCall, Check); 5] = [
            ("pools", ReadCall::Pools, pools),
            ("alerts", ReadCall::Alerts, alerts),
            ("snapshot_tasks", ReadCall::SnapshotTasks, snapshot_tasks),
            ("iscsi_sessions", ReadCall::IscsiSessions, iscsi_sessions),
            ("smb_sessions", ReadCall::SmbSessions, smb_sessions),
        ];
        for (part, call, check) in calls {
            if lost && !self.reopen(name, now, deadline, &mut src, &mut reopened) {
                parts.insert(part, Err("connection_lost"));
                continue;
            }
            let got = if Instant::now() >= deadline { Err("poll_deadline") } else { src.read(call) };
            lost = got.as_ref().is_err_and(|e| connection_ended(e));
            parts.insert(part, got.and_then(|v| check(&v)));
        }
        let mut tally = SnapshotTally::default();
        let mut snaps = Ok(());
        if lost && !self.reopen(name, now, deadline, &mut src, &mut reopened) {
            snaps = Err("connection_lost");
        } else {
            for page in 0..pages {
                if Instant::now() >= deadline {
                    snaps = Err("poll_deadline");
                    break;
                }
                match src.read(ReadCall::Snapshots { offset: page * SNAPSHOT_PAGE }).and_then(|v| tally.add_page(&v)) {
                    Ok(true) if page + 1 == pages => tally.truncated = true,
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        snaps = Err(e);
                        break;
                    }
                }
            }
        }
        parts.insert("snapshots", snaps.map(|()| tally.value()));
        src.close();
        let failed = parts.values().filter(|p| p.is_err()).count() as u64;
        let written = record_line(&inventory_record(name, now, &parts)).and_then(|line| match &mut self.inventory {
            Some((_, out)) => out.append(&line).and_then(|()| out.sync()).map_err(|_| "extras_output_failed"),
            None => Ok(()),
        });
        if let Err(e) = written {
            let s = self.server(name);
            s.counters.inventory_failures += 1;
            s.last_error = Some(e.to_owned());
            return Err(e);
        }
        let (replaced, cut) = crate::device_text::take_counts();
        let s = self.server(name);
        s.counters.text_replaced += replaced;
        s.counters.text_cut += cut;
        s.counters.inventory_parts_failed += failed;
        s.counters.records_written += 1;
        s.last_error = None;
        Ok(())
    }

    /// Open a fresh connection once per pass after an earlier part's failure ended the last one.
    /// Returns whether a usable connection is now held.
    fn reopen(
        &mut self,
        name: &str,
        now: i64,
        deadline: Instant,
        src: &mut Box<dyn ExtraSource>,
        reopened: &mut bool,
    ) -> bool {
        if *reopened || Instant::now() >= deadline {
            return false;
        }
        *reopened = true;
        src.close();
        self.server(name).counters.inventory_reopens += 1;
        match self.open_source(name, now, deadline) {
            Ok(s) => {
                *src = s;
                true
            }
            Err(_) => false,
        }
    }

    /// One `MIDDLEWARE` poll of one server.
    pub fn middleware_poll(&mut self, name: &str, now: i64, stop: &AtomicBool) -> Result<(), &'static str> {
        let Some((cfg, _)) = &self.middleware else { return Ok(()) };
        let catch_up = cfg.max_catch_up_secs as i64;
        let deadline = Instant::now() + self.poll_deadline;
        let newest = now - SETTLE;
        // Seconds since the last poll: read again when the server's clock is behind the place.
        let since = self.server(name).last_middleware_poll.map_or(0, |t| (now - t).clamp(0, catch_up));
        {
            let s = self.server(name);
            s.last_middleware_poll = Some(now);
            s.counters.middleware_polls += 1;
            let st = s.middleware.get_or_insert_with(|| MiddlewareState {
                place: now - FIRST_LOOKBACK,
                started: now - FIRST_LOOKBACK,
                recent: BTreeMap::new(),
            });
            if st.place > newest.saturating_add(crate::collect::CLOCK_STEP_RESET) {
                // Our clock was far ahead and was set back (the place is never ahead of it
                // otherwise): start again, as the collector does. Ids of rows already read are
                // kept where their time can still come up, so most are not written twice.
                let restart = newest - catch_up;
                st.place = if st.started <= newest { restart.max(st.started) } else { restart };
                st.started = st.started.min(st.place);
                st.recent.retain(|t, _| *t <= now);
            }
            if st.place < newest - catch_up {
                let skipped = newest - catch_up - st.place;
                st.place = newest - catch_up;
                st.started = st.started.max(st.place - OVERLAP);
                s.counters.outage_skipped_seconds += skipped as u64;
            }
        }
        let mut src = match self.open_source(name, now, deadline) {
            Ok(s) => s,
            Err(e) => {
                let s = self.server(name);
                s.counters.middleware_failures += 1;
                s.last_error = Some(e.to_owned());
                return Err(e);
            }
        };
        // Rows carry the server's time: when its clock is behind ours, ask by its clock (review F2).
        let skew = src.server_skew();
        self.server(name).server_clock_skew_secs = skew;
        let newest = newest.min(now.saturating_add(skew.unwrap_or(0)).saturating_sub(SETTLE));
        if let Some(st) = self.server(name).middleware.as_mut()
            && st.started > newest
        {
            // The start was set by a clock ahead of the one the rows carry: nothing could be read
            // until that clock caught up.
            st.started = newest - FIRST_LOOKBACK;
        }
        let result = self.middleware_windows(name, src.as_mut(), newest, since, deadline, stop);
        src.close();
        let s = self.server(name);
        match result {
            Ok(()) => s.last_error = None,
            Err(e) => {
                s.counters.middleware_failures += 1;
                s.last_error = Some(e.to_owned());
            }
        }
        result
    }

    fn middleware_windows(
        &mut self,
        name: &str,
        src: &mut dyn ExtraSource,
        newest: i64,
        since: i64,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<(), &'static str> {
        let (place, started) = {
            let st = self.server(name).middleware.clone().unwrap_or_default();
            (st.place, st.started)
        };
        let mut budget = QUERY_BUDGET;
        let mut pending: Vec<(i64, i64)> = Vec::new();
        let back = if newest < place {
            self.server(name).counters.server_clock_behind_rereads += 1;
            OVERLAP + since
        } else {
            OVERLAP
        };
        let skip = self.skip_overlap.remove(name) && place < newest;
        let mut from = if skip { place } else { (place.min(newest) - back).max(started) };
        while from < newest {
            let to = (from + MAX_WINDOW).min(newest);
            pending.push((from, to));
            from = to;
        }
        pending.reverse();
        while let Some((start, end)) = pending.pop() {
            if stop.load(Ordering::Relaxed) {
                return Err("stopping");
            }
            if Instant::now() >= deadline {
                self.note_overlap(name, place, newest);
                return Err("poll_deadline");
            }
            if budget == 0 {
                self.note_overlap(name, place, newest);
                self.server(name).counters.budget_exhausted += 1;
                return Ok(());
            }
            budget -= 1;
            self.server(name).counters.queries += 1;
            let rows = match src.middleware(start, end, LIMIT) {
                Ok(rows) => rows,
                Err(e) => {
                    // A query cut off by the poll's deadline ends with its transport's own code.
                    if e == "poll_deadline" || Instant::now() >= deadline {
                        self.note_overlap(name, place, newest);
                    }
                    return Err(e);
                }
            };
            if rows.len() >= LIMIT && end - start > 1 {
                let mid = start + (end - start) / 2;
                pending.push((mid, end));
                pending.push((start, mid));
                continue;
            }
            if rows.len() >= LIMIT {
                self.server(name).counters.saturated_seconds += 1;
            }
            self.write_window(name, &rows, start, end, newest, back)?;
        }
        Ok(())
    }

    /// A poll that started at `place` ran out of queries or time. If it never got past the overlap
    /// (a burst of rows there can take every query), the next poll skips it: repeating it would
    /// read the same seconds again on every poll and nothing newer.
    fn note_overlap(&mut self, name: &str, place: i64, newest: i64) {
        let moved = self.server(name).middleware.as_ref().is_some_and(|st| st.place > place);
        if place < newest && !moved {
            self.skip_overlap.insert(name.to_owned());
        }
    }

    /// Write one window's kept rows, sync, then save the place. Ids are remembered for the
    /// seconds the next poll may read again: by the place, or by the server's clock (`newest`)
    /// when it is behind the place.
    fn write_window(
        &mut self,
        name: &str,
        rows: &[Value],
        start: i64,
        end: i64,
        newest: i64,
        back: i64,
    ) -> Result<(), &'static str> {
        let mut lines = Vec::new();
        let mut st = self.server(name).middleware.clone().unwrap_or_default();
        let mut c = self.server(name).counters.clone();
        let mut seen: BTreeSet<String> = st.recent.values().flatten().cloned().collect();
        let own = self.middleware.as_ref().and_then(|(c, _)| c.own());
        // A row that cannot be checked holds the place: nothing of the window is written and the
        // poll ends with an error, until the same place was refused on MAX_REFUSED_POLLS polls.
        // Then the window is passed and the refused rows are counted (review F6).
        let refused = rows.iter().filter(|r| check_middleware_row(r, start, end).is_err()).count() as u64;
        if refused > 0 {
            let polls = match self.refused.get(name) {
                Some((at, n)) if *at == st.place => n.saturating_add(1),
                _ => 1,
            };
            self.refused.insert(name.to_owned(), (st.place, polls));
            c.rows_read += rows.len() as u64;
            c.rows_refused += refused;
            if polls < MAX_REFUSED_POLLS {
                self.server(name).counters = c;
                self.state.save(&self.state_path)?;
                return Err("middleware_row_invalid");
            }
            c.rows_read -= rows.len() as u64;
            c.rows_skipped_unreadable += refused;
            c.windows_skipped_unreadable += 1;
        }
        self.refused.remove(name);
        // Replacements are counted for the rows written (an overlap re-read counts nothing twice).
        let mut text = (0u64, 0u64);
        for row in rows {
            c.rows_read += 1;
            let _ = crate::device_text::take_counts();
            let Ok(r) = check_middleware_row(row, start, end) else { continue };
            let row_text = crate::device_text::take_counts();
            if !seen.insert(r.audit_id.clone()) {
                c.duplicates += 1;
                continue;
            }
            if r.time >= st.place.min(newest) - back {
                st.recent.entry(r.time).or_default().push(r.audit_id.clone());
            }
            if !selected(&r) {
                c.not_selected += 1;
                continue;
            }
            if own.as_ref().is_some_and(|o| own_login(&r, o)) {
                c.own_logins += 1;
                continue;
            }
            lines.push(record_line(&middleware_record(name, &r))?);
            text = (text.0 + row_text.0, text.1 + row_text.1);
        }
        if let Some((_, out)) = &mut self.middleware {
            for l in &lines {
                out.append(l).map_err(|_| "extras_output_failed")?;
            }
            out.sync().map_err(|_| "extras_output_failed")?;
        }
        c.records_written += lines.len() as u64;
        c.text_replaced += text.0;
        c.text_cut += text.1;
        st.place = st.place.max(end);
        let keep_from = st.place.min(newest) - back;
        st.recent.retain(|t, _| *t >= keep_from);
        while st.recent.values().map(Vec::len).sum::<usize>() > RECENT_IDS {
            let Some(first) = st.recent.keys().next().copied() else { break };
            st.recent.remove(&first);
        }
        let s = self.server(name);
        s.middleware = Some(st);
        s.counters = c;
        self.state.save(&self.state_path)
    }

    /// Run what is due now. Returns how long until the next thing is due.
    pub fn poll_due(&mut self, now: i64, stop: &AtomicBool) -> Duration {
        let mut wait = i64::MAX;
        // A saved time in the future (our clock was set back) is no reason to wait for it.
        for name in self.servers.clone() {
            if let Some(every) = self.inventory.as_ref().map(|(c, _)| c.interval_secs as i64) {
                let due = self.server(&name).last_inventory.filter(|t| *t <= now).map_or(now, |t| t + every);
                if due <= now {
                    let _ = self.inventory_pass(&name, now);
                    wait = wait.min(every);
                } else {
                    wait = wait.min(due - now);
                }
            }
            if let Some(every) = self.middleware.as_ref().map(|(c, _)| c.interval_secs as i64) {
                let due = self.server(&name).last_middleware_poll.filter(|t| *t <= now).map_or(now, |t| t + every);
                if due <= now {
                    let _ = self.middleware_poll(&name, now, stop);
                    wait = wait.min(every);
                } else {
                    wait = wait.min(due - now);
                }
            }
        }
        let _ = self.state.save(&self.state_path);
        let _ = self.write_status(now);
        Duration::from_secs(wait.clamp(1, 3600) as u64)
    }

    pub fn write_status(&self, now: i64) -> Result<(), &'static str> {
        #[derive(Serialize)]
        struct Status<'a> {
            schema: &'static str,
            written_at: i64,
            servers: &'a BTreeMap<String, ServerExtras>,
        }
        let bytes = serde_json::to_vec(&Status { schema: STATUS_SCHEMA, written_at: now, servers: &self.state.servers })
            .map_err(|_| "extras_output_failed")?;
        write_snapshot(&self.status_path, &bytes)
    }

    pub fn run(&mut self, stop: &AtomicBool, clock: &dyn Fn() -> i64) {
        while !stop.load(Ordering::Relaxed) {
            let wait = self.poll_due(clock(), stop);
            let until = Instant::now() + wait;
            while !stop.load(Ordering::Relaxed) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200).min(until.saturating_duration_since(Instant::now())));
            }
        }
    }
}
