//! The four record files of `spud-feeds`' read-only additions, checked exactly as
//! their producers bound them, for the manager to read (`spudd` `[feeds.gateway_settings]`,
//! `[feeds.truenas_inventory]`, `[feeds.truenas_middleware]`, `[feeds.dns_counters]`):
//!
//! - `spudguard.gateway-settings.v1` (`spud-feeds` `gateway_settings`): a `settings` record per
//!   daily read and a `change` record when a known value differs;
//! - `spudguard.truenas-inventory.v1` (`spud-feeds` `nas_extra`): one record per server per
//!   pass, each part a checked value or `null` with its failure code in `parts`;
//! - `spudguard.truenas-middleware.v1` (`nas_extra`): one kept `MIDDLEWARE` audit row (every
//!   sign-in, and calls of the closed list of watched methods);
//! - `spudguard.dns-counters-record.v1` (`spud-feeds` `dns_fetch`): one counters document per
//!   finished hour, wrapped with the time it was received and the site id.
//!
//! **Exactly bounded.** Each check accepts exactly the members its producer writes, with the
//! producer's own bounds (lengths, character sets, list sizes, integer ranges) and nothing else;
//! one member too many, a bound exceeded or a value of the wrong kind refuses the whole line
//! with a fixed code. The ids the producers write are computed again and must be equal (a record
//! whose id does not match its contents is refused, `record_id_mismatch`), so a record's id is
//! its producer's id, never one the manager makes up. The counters record carries no id; its id
//! here is the digest of (schema, site id, hour) ([`counters_record_id`]).
//!
//! **Another version.** A line whose `schema` is a later version of one of these
//! (`spudguard.gateway-settings.v2`, ...) is refused as `schema_version_unknown`, a line of
//! another schema as `schema_unexpected`: the reader counts it and goes on. Nothing here
//! panics; every input is bounded before it is parsed.
//!
//! Pure functions, no I/O, no clock.
use crate::netaddr::normalize_ip;
use spud_proto::{Map, Rejected, Value, strict};
use std::collections::BTreeMap;

pub const GATEWAY_SETTINGS_SCHEMA: &str = "spudguard.gateway-settings.v1";
pub const TRUENAS_INVENTORY_SCHEMA: &str = "spudguard.truenas-inventory.v1";
pub const TRUENAS_MIDDLEWARE_SCHEMA: &str = "spudguard.truenas-middleware.v1";
pub const DNS_COUNTERS_RECORD_SCHEMA: &str = "spudguard.dns-counters-record.v1";
/// The counters document inside a counters record.
pub const DNS_COUNTERS_SCHEMA: &str = "spudguard.dns-counters.v1";

/// Largest line of each file: the producers' own limits (`gateway_settings::MAX_LINE`,
/// `nas_extra::MAX_LINE`) and, for the counters record, the export's largest answer
/// (`dns::MAX_DOCUMENT_BYTES`) with room for its wrapper.
pub const MAX_GATEWAY_LINE: usize = 128 * 1024;
pub const MAX_NAS_LINE: usize = 256 * 1024;
pub const MAX_COUNTERS_LINE: usize = 131_072 + 1_024;
/// Nesting depth every producer checks its lines against.
pub const MAX_DEPTH: usize = 16;
/// The latest time accepted anywhere (2100-01-01), as the counters check bounds its hour.
pub const MAX_TIME: i64 = 4_102_444_800;

/// The gateway settings' compared fields, in record order (`gateway_settings::FIELDS`).
pub const GATEWAY_FIELDS: [&str; 6] = ["forwards", "ips_mode", "remote_management", "upnp", "wan_ipv6", "wan_ipv6_modes"];
/// The fields a change can name: each compared field but `forwards`, whose changes are one
/// `forward_added` or `forward_removed` per forward.
pub const CHANGE_FIELDS: [&str; 7] =
    ["forward_added", "forward_removed", "ips_mode", "remote_management", "upnp", "wan_ipv6", "wan_ipv6_modes"];
/// Most forwards a settings record keeps (`gateway_settings::MAX_FORWARDS`).
pub const MAX_FORWARDS: usize = 128;
/// Most changes one change record can carry: every forward removed and as many added, and the
/// five other fields.
pub const MAX_CHANGES: usize = 2 * MAX_FORWARDS + 5;
/// Most WANs named in `wan_ipv6_modes` (the producer names each WAN of the controller; this is
/// a bound of the manager's, far above any gateway's WAN count).
pub const MAX_WANS: usize = 64;
/// The gateway settings read's three parts.
pub const GATEWAY_PARTS: [&str; 3] = ["networkconf", "portforward", "setting"];

/// The inventory's parts (`nas_extra::PARTS`).
pub const INVENTORY_PARTS: [&str; 6] = ["alerts", "iscsi_sessions", "pools", "smb_sessions", "snapshot_tasks", "snapshots"];
/// The inventory's list caps (`nas_extra::MAX_*`).
pub const MAX_POOLS: usize = 16;
pub const MAX_ALERTS: usize = 64;
pub const MAX_DATASETS: usize = 256;
pub const MAX_TASKS: usize = 64;
pub const MAX_SESSIONS: usize = 64;

/// The `METHOD_CALL` methods the storage collector keeps (`nas_extra::WATCHED_METHODS`).
pub const WATCHED_METHODS: [&str; 32] = [
    "pool.snapshot.delete",
    "pool.snapshot.release",
    "pool.snapshot.rollback",
    "zfs.snapshot.delete",
    "pool.dataset.delete",
    "pool.export",
    "pool.snapshottask.delete",
    "pool.snapshottask.update",
    "replication.delete",
    "replication.update",
    "iscsi.target.delete",
    "iscsi.extent.delete",
    "user.delete",
    "user.create",
    "user.update",
    "group.delete",
    "api_key.create",
    "api_key.update",
    "api_key.delete",
    "keychaincredential.delete",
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

/// The counters document's caps (`dns_counters::MAX_CLIENTS`, `MAX_LISTS`).
pub const MAX_CLIENTS: usize = 512;
pub const MAX_LISTS: usize = 16;

/// Every code a check refuses with.
pub const CODES: [&str; 6] = [
    "record_json_invalid",
    "record_too_large",
    "schema_unexpected",
    "schema_version_unknown",
    "record_shape",
    "record_id_mismatch",
];

/// Which of the four files a line comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordKind {
    GatewaySettings,
    TruenasInventory,
    TruenasMiddleware,
    DnsCounters,
}

impl RecordKind {
    pub const ALL: [RecordKind; 4] =
        [RecordKind::GatewaySettings, RecordKind::TruenasInventory, RecordKind::TruenasMiddleware, RecordKind::DnsCounters];
    pub fn schema(self) -> &'static str {
        match self {
            RecordKind::GatewaySettings => GATEWAY_SETTINGS_SCHEMA,
            RecordKind::TruenasInventory => TRUENAS_INVENTORY_SCHEMA,
            RecordKind::TruenasMiddleware => TRUENAS_MIDDLEWARE_SCHEMA,
            RecordKind::DnsCounters => DNS_COUNTERS_RECORD_SCHEMA,
        }
    }
    /// The input's name in the site file (`[feeds.<name>]`).
    pub fn input(self) -> &'static str {
        match self {
            RecordKind::GatewaySettings => "gateway_settings",
            RecordKind::TruenasInventory => "truenas_inventory",
            RecordKind::TruenasMiddleware => "truenas_middleware",
            RecordKind::DnsCounters => "dns_counters",
        }
    }
    pub fn max_line(self) -> usize {
        match self {
            RecordKind::GatewaySettings => MAX_GATEWAY_LINE,
            RecordKind::TruenasInventory | RecordKind::TruenasMiddleware => MAX_NAS_LINE,
            RecordKind::DnsCounters => MAX_COUNTERS_LINE,
        }
    }
    /// The schema name without its version (`spudguard.gateway-settings.`).
    fn family(self) -> &'static str {
        match self {
            RecordKind::GatewaySettings => "spudguard.gateway-settings.",
            RecordKind::TruenasInventory => "spudguard.truenas-inventory.",
            RecordKind::TruenasMiddleware => "spudguard.truenas-middleware.",
            RecordKind::DnsCounters => "spudguard.dns-counters-record.",
        }
    }
}

/// One checked line.
#[derive(Clone, Debug, PartialEq)]
pub enum Record {
    GatewaySettings(GatewaySettings),
    TruenasInventory(Inventory),
    TruenasMiddleware(Middleware),
    DnsCounters(Counters),
}

impl Record {
    /// The record's id: its producer's, or for a counters record [`counters_record_id`].
    pub fn id(&self) -> &str {
        match self {
            Record::GatewaySettings(r) => &r.id,
            Record::TruenasInventory(r) => &r.id,
            Record::TruenasMiddleware(r) => &r.id,
            Record::DnsCounters(r) => &r.id,
        }
    }
}

/// Check one line of the file of `kind`.
pub fn check_line(kind: RecordKind, line: &[u8]) -> Result<Record, Rejected> {
    if line.len() > kind.max_line() {
        return Err(Rejected::new("record_too_large"));
    }
    let limits = strict::Limits::with_max_bytes(kind.max_line()).max_depth(MAX_DEPTH);
    let value = strict::parse(line, &limits).map_err(|_| Rejected::new("record_json_invalid"))?;
    let m = value.as_object().ok_or(Rejected::new("record_shape"))?;
    match m.get("schema").and_then(Value::as_str) {
        Some(s) if s == kind.schema() => {}
        Some(s) if s.len() <= 64 && s.strip_prefix(kind.family()).is_some_and(|v| v.starts_with('v')) => {
            return Err(Rejected::new("schema_version_unknown"));
        }
        _ => return Err(Rejected::new("schema_unexpected")),
    }
    match kind {
        RecordKind::GatewaySettings => gateway_settings(m).map(Record::GatewaySettings),
        RecordKind::TruenasInventory => inventory(m).map(Record::TruenasInventory),
        RecordKind::TruenasMiddleware => middleware(m).map(Record::TruenasMiddleware),
        RecordKind::DnsCounters => counters(m).map(Record::DnsCounters),
    }
}

// ------------------------------------------------------------------------------ the pieces

const SHAPE: Rejected = Rejected::new("record_shape");

fn exact(m: &Map, keys: &[&str]) -> Result<(), Rejected> {
    if m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)) { Ok(()) } else { Err(SHAPE) }
}

fn obj(v: Option<&Value>) -> Result<&Map, Rejected> {
    v.and_then(Value::as_object).ok_or(SHAPE)
}

fn arr(v: Option<&Value>, max: usize) -> Result<&Vec<Value>, Rejected> {
    v.and_then(Value::as_array).filter(|a| a.len() <= max).ok_or(SHAPE)
}

/// An integer JSON number (never a float) in `[lo, hi]`.
fn int(v: Option<&Value>, lo: i64, hi: i64) -> Result<i64, Rejected> {
    crate::py::int_in(v, lo, hi).ok_or(SHAPE)
}

fn opt_int(v: Option<&Value>, lo: i64, hi: i64) -> Result<Option<i64>, Rejected> {
    match v {
        Some(Value::Null) => Ok(None),
        other => int(other, lo, hi).map(Some),
    }
}

fn boolean(v: Option<&Value>) -> Result<bool, Rejected> {
    v.and_then(Value::as_bool).ok_or(SHAPE)
}

fn opt_bool(v: Option<&Value>) -> Result<Option<bool>, Rejected> {
    match v {
        Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(SHAPE),
    }
}

/// `nas_extra::text`: non-empty, at most `max` characters, no control character.
fn nas_text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// `gateway_settings::text`: at most `max` characters, no control character (may be empty).
fn gw_text_ok(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// `nas_extra::ident`: non-empty, at most `max` bytes of `A-Z a-z 0-9 _ . : -`.
fn nas_ident_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// `gateway_settings::ident`: non-empty, at most `max` bytes of `A-Z a-z 0-9 _ . -`.
fn gw_ident_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// `null`, or a string `ok` accepts.
fn opt_str(v: Option<&Value>, ok: impl Fn(&str) -> bool) -> Result<Option<&str>, Rejected> {
    match v {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if ok(s) => Ok(Some(s.as_str())),
        _ => Err(SHAPE),
    }
}

fn string(v: Option<&Value>, ok: impl Fn(&str) -> bool) -> Result<&str, Rejected> {
    v.and_then(Value::as_str).filter(|s| ok(s)).ok_or(SHAPE)
}

/// An address in the canonical form the producers write (`netaddr::normalize_ip`).
fn canonical_ip(s: &str) -> bool {
    s.len() <= 64 && normalize_ip(s).as_deref() == Some(s)
}

/// A failure code or `ok`, as the producers write a part's status.
fn code_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn digest(parts: &[&str]) -> String {
    spud_proto::digest::sha256_hex(parts.join("\0").as_bytes()).as_str().to_owned()
}

fn check_id(m: &Map, expected: &str) -> Result<String, Rejected> {
    let id = string(m.get("id"), |s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))?;
    if id != expected {
        return Err(Rejected::new("record_id_mismatch"));
    }
    Ok(id.to_owned())
}

// --------------------------------------------------------------------- gateway settings

/// A checked gateway settings record.
#[derive(Clone, Debug, PartialEq)]
pub struct GatewaySettings {
    pub id: String,
    pub site_name: String,
    pub observed_at: i64,
    pub body: GatewayBody,
}

#[derive(Clone, Debug, PartialEq)]
pub enum GatewayBody {
    /// One read: each compared field (`null` = unknown) and each part's code.
    Settings { values: BTreeMap<String, Value>, parts: BTreeMap<String, String> },
    /// What changed since the last known values.
    Change { previous_observed_at: Option<i64>, changes: Vec<GatewayChange> },
}

#[derive(Clone, Debug, PartialEq)]
pub struct GatewayChange {
    pub field: String,
    pub old: Value,
    pub new: Value,
}

/// `controller::is_site_name`.
fn site_name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// `gateway_settings::ports`: digits, `,` and `-`, 1 to 64 bytes.
fn ports_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_digit() || b == b',' || b == b'-')
}

/// One forward as `gateway_settings::forward` writes it.
fn forward(v: &Value) -> Result<(), Rejected> {
    let m = v.as_object().ok_or(SHAPE)?;
    exact(m, &["enabled", "inside_address", "inside_port", "interface", "name", "outside_port", "protocol", "source"])?;
    opt_str(m.get("name"), |s| gw_text_ok(s, 128))?;
    opt_bool(m.get("enabled"))?;
    opt_str(m.get("protocol"), |s| gw_ident_ok(s, 16))?;
    opt_str(m.get("outside_port"), ports_ok)?;
    opt_str(m.get("inside_port"), ports_ok)?;
    opt_str(m.get("inside_address"), canonical_ip)?;
    opt_str(m.get("source"), |s| gw_text_ok(s, 64))?;
    opt_str(m.get("interface"), |s| gw_ident_ok(s, 16))?;
    Ok(())
}

/// One known value of a compared field (never `null`).
fn gateway_value(field: &str, v: &Value) -> Result<(), Rejected> {
    match field {
        "forwards" => arr(Some(v), MAX_FORWARDS)?.iter().try_for_each(forward),
        "upnp" | "remote_management" | "wan_ipv6" => boolean(Some(v)).map(|_| ()),
        "ips_mode" => string(Some(v), |s| gw_ident_ok(s, 32)).map(|_| ()),
        "wan_ipv6_modes" => {
            let modes = v.as_object().filter(|m| !m.is_empty() && m.len() <= MAX_WANS).ok_or(SHAPE)?;
            for (name, mode) in modes {
                if name.is_empty() || !gw_text_ok(name, 64) {
                    return Err(SHAPE);
                }
                opt_str(Some(mode), |s| gw_ident_ok(s, 32))?;
            }
            Ok(())
        }
        _ => Err(SHAPE),
    }
}

fn gateway_settings(m: &Map) -> Result<GatewaySettings, Rejected> {
    let kind = string(m.get("kind"), |s| matches!(s, "settings" | "change"))?;
    let site_name = string(m.get("site_name"), site_name_ok)?;
    let observed_at = int(m.get("observed_at"), 0, MAX_TIME)?;
    let body = if kind == "settings" {
        exact(
            m,
            &[
                "schema", "kind", "id", "site_name", "observed_at", "forwards", "ips_mode", "remote_management", "upnp",
                "wan_ipv6", "wan_ipv6_modes", "parts",
            ],
        )?;
        let mut values = BTreeMap::new();
        for field in GATEWAY_FIELDS {
            let v = m.get(field).ok_or(SHAPE)?;
            if !v.is_null() {
                gateway_value(field, v)?;
            }
            values.insert(field.to_owned(), v.clone());
        }
        let parts_map = obj(m.get("parts"))?;
        exact(parts_map, &GATEWAY_PARTS)?;
        let mut parts = BTreeMap::new();
        for (k, v) in parts_map {
            parts.insert(k.clone(), string(Some(v), code_ok)?.to_owned());
        }
        GatewayBody::Settings { values, parts }
    } else {
        exact(m, &["schema", "kind", "id", "site_name", "observed_at", "previous_observed_at", "changes"])?;
        let previous_observed_at = opt_int(m.get("previous_observed_at"), 0, MAX_TIME)?;
        let list = arr(m.get("changes"), MAX_CHANGES)?;
        if list.is_empty() {
            return Err(SHAPE);
        }
        let mut changes = Vec::with_capacity(list.len());
        for c in list {
            let c = c.as_object().ok_or(SHAPE)?;
            exact(c, &["field", "old", "new"])?;
            let field = string(c.get("field"), |s| CHANGE_FIELDS.contains(&s))?;
            let (old, new) = (c.get("old").ok_or(SHAPE)?, c.get("new").ok_or(SHAPE)?);
            match field {
                "forward_added" if old.is_null() => forward(new)?,
                "forward_removed" if new.is_null() => forward(old)?,
                "forward_added" | "forward_removed" => return Err(SHAPE),
                other => {
                    gateway_value(other, new)?;
                    // The old value is the stored baseline read back; the producer writes `null`
                    // only if its own state could not be read back.
                    if !old.is_null() {
                        gateway_value(other, old)?;
                    }
                }
            }
            changes.push(GatewayChange { field: field.to_owned(), old: old.clone(), new: new.clone() });
        }
        GatewayBody::Change { previous_observed_at, changes }
    };
    let id = check_id(m, &digest(&[GATEWAY_SETTINGS_SCHEMA, kind, site_name, &observed_at.to_string()]))?;
    Ok(GatewaySettings { id, site_name: site_name.to_owned(), observed_at, body })
}

// ---------------------------------------------------------------------------- inventory

/// `collect::is_server_name`.
fn server_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A checked inventory record. Only the parts the manager uses are kept typed; the others are
/// checked and their part codes kept.
#[derive(Clone, Debug, PartialEq)]
pub struct Inventory {
    pub id: String,
    pub server: String,
    pub observed_at: i64,
    /// Each part's code: `ok` or the code it failed with.
    pub parts: BTreeMap<String, String>,
    /// `None` when the part failed.
    pub pools: Option<Listed<Pool>>,
    pub snapshots: Option<Snapshots>,
    pub snapshot_tasks: Option<Listed<SnapshotTask>>,
}

/// A capped list: the items kept and the count read.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed<T> {
    pub count: i64,
    pub truncated: bool,
    pub items: Vec<T>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pool {
    pub name: Option<String>,
    pub status: Option<String>,
    pub healthy: Option<bool>,
    pub size: Option<i64>,
    pub free: Option<i64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshots {
    pub total: i64,
    pub pages_truncated: bool,
    pub datasets_truncated: i64,
    pub datasets: Vec<DatasetSnapshots>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DatasetSnapshots {
    pub dataset: String,
    pub snapshots: i64,
    pub newest: Option<i64>,
    pub held: i64,
    pub holds_unknown: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotTask {
    pub id: Option<i64>,
    pub dataset: Option<String>,
    pub recursive: Option<bool>,
    pub enabled: Option<bool>,
    pub lifetime_value: Option<i64>,
    pub lifetime_unit: Option<String>,
    /// `minute`, `hour`, `dom`, `month`, `dow`; `None` when the task carried no schedule.
    pub schedule: Option<[Option<String>; 5]>,
}

/// The schedule's fields, in [`SnapshotTask::schedule`] order.
pub const SCHEDULE_FIELDS: [&str; 5] = ["minute", "hour", "dom", "month", "dow"];

fn capped<T>(v: &Value, max: usize, item: impl Fn(&Map) -> Result<T, Rejected>, extra: &[&str]) -> Result<Listed<T>, Rejected> {
    let m = v.as_object().ok_or(SHAPE)?;
    let mut keys = vec!["count", "truncated", "items"];
    keys.extend_from_slice(extra);
    exact(m, &keys)?;
    let items = arr(m.get("items"), max)?;
    let count = int(m.get("count"), items.len() as i64, i64::MAX)?;
    let truncated = boolean(m.get("truncated"))?;
    if truncated != (count > items.len() as i64) {
        return Err(SHAPE);
    }
    let items = items.iter().map(|i| i.as_object().ok_or(SHAPE).and_then(&item)).collect::<Result<Vec<T>, Rejected>>()?;
    Ok(Listed { count, truncated, items })
}

fn owned(s: Option<&str>) -> Option<String> {
    s.map(str::to_owned)
}

fn pool(m: &Map) -> Result<Pool, Rejected> {
    exact(m, &["name", "status", "healthy", "size", "free"])?;
    Ok(Pool {
        name: owned(opt_str(m.get("name"), |s| nas_text_ok(s, 256))?),
        status: owned(opt_str(m.get("status"), |s| nas_ident_ok(s, 32))?),
        healthy: opt_bool(m.get("healthy"))?,
        size: opt_int(m.get("size"), 0, i64::MAX)?,
        free: opt_int(m.get("free"), 0, i64::MAX)?,
    })
}

fn alert(m: &Map) -> Result<(), Rejected> {
    exact(m, &["klass", "level", "dismissed"])?;
    opt_str(m.get("klass"), |s| nas_ident_ok(s, 64))?;
    opt_str(m.get("level"), |s| nas_ident_ok(s, 16))?;
    opt_bool(m.get("dismissed"))?;
    Ok(())
}

fn task(m: &Map) -> Result<SnapshotTask, Rejected> {
    exact(m, &["id", "dataset", "recursive", "enabled", "lifetime_value", "lifetime_unit", "schedule"])?;
    let schedule = match m.get("schedule") {
        Some(Value::Null) => None,
        Some(Value::Object(s)) => {
            exact(s, &SCHEDULE_FIELDS)?;
            let mut out: [Option<String>; 5] = Default::default();
            for (slot, k) in out.iter_mut().zip(SCHEDULE_FIELDS) {
                *slot = owned(opt_str(s.get(k), |v| nas_text_ok(v, 64))?);
            }
            Some(out)
        }
        _ => return Err(SHAPE),
    };
    Ok(SnapshotTask {
        id: opt_int(m.get("id"), 0, i64::MAX)?,
        dataset: owned(opt_str(m.get("dataset"), |s| nas_text_ok(s, 256))?),
        recursive: opt_bool(m.get("recursive"))?,
        enabled: opt_bool(m.get("enabled"))?,
        lifetime_value: opt_int(m.get("lifetime_value"), 0, i64::MAX)?,
        lifetime_unit: owned(opt_str(m.get("lifetime_unit"), |s| nas_ident_ok(s, 16))?),
        schedule,
    })
}

fn iscsi(m: &Map) -> Result<(), Rejected> {
    exact(m, &["initiator", "initiator_addr", "target"])?;
    opt_str(m.get("initiator"), |s| nas_text_ok(s, 256))?;
    opt_str(m.get("initiator_addr"), canonical_ip)?;
    opt_str(m.get("target"), |s| nas_text_ok(s, 256))?;
    Ok(())
}

fn smb(m: &Map) -> Result<(), Rejected> {
    exact(m, &["username", "remote_machine", "dialect"])?;
    opt_str(m.get("username"), |s| nas_text_ok(s, 128))?;
    opt_str(m.get("remote_machine"), canonical_ip)?;
    opt_str(m.get("dialect"), |s| nas_ident_ok(s, 32))?;
    Ok(())
}

fn snapshots(v: &Value) -> Result<Snapshots, Rejected> {
    let m = v.as_object().ok_or(SHAPE)?;
    exact(m, &["total", "pages_truncated", "datasets_truncated", "datasets"])?;
    let list = arr(m.get("datasets"), MAX_DATASETS)?;
    let mut datasets = Vec::with_capacity(list.len());
    let mut sum: i64 = 0;
    let mut previous: Option<&str> = None;
    for d in list {
        let d = d.as_object().ok_or(SHAPE)?;
        exact(d, &["dataset", "snapshots", "newest", "held", "holds_unknown"])?;
        // The part of a snapshot name (at most 512 characters) before its `@`.
        let name = string(d.get("dataset"), |s| s.chars().count() < 512 && !s.chars().any(char::is_control) && !s.contains('@'))?;
        // The producer writes datasets in name order, each once.
        if previous.is_some_and(|p| p >= name) {
            return Err(SHAPE);
        }
        previous = Some(name);
        let count = int(d.get("snapshots"), 1, i64::MAX)?;
        let held = int(d.get("held"), 0, count)?;
        let holds_unknown = int(d.get("holds_unknown"), 0, count - held)?;
        sum = sum.saturating_add(count);
        datasets.push(DatasetSnapshots {
            dataset: name.to_owned(),
            snapshots: count,
            newest: opt_int(d.get("newest"), 0, i64::MAX)?,
            held,
            holds_unknown,
        });
    }
    let datasets_truncated = int(m.get("datasets_truncated"), 0, i64::MAX)?;
    // Every snapshot read is counted once: in its dataset, or among those past the cap.
    let total = int(m.get("total"), 0, i64::MAX)?;
    if total != sum.saturating_add(datasets_truncated) {
        return Err(SHAPE);
    }
    Ok(Snapshots { total, pages_truncated: boolean(m.get("pages_truncated"))?, datasets_truncated, datasets })
}

fn inventory(m: &Map) -> Result<Inventory, Rejected> {
    let mut keys = vec!["schema", "id", "server", "observed_at", "parts"];
    keys.extend_from_slice(&INVENTORY_PARTS);
    exact(m, &keys)?;
    let server = string(m.get("server"), server_ok)?;
    let observed_at = int(m.get("observed_at"), 0, MAX_TIME)?;
    let parts_map = obj(m.get("parts"))?;
    exact(parts_map, &INVENTORY_PARTS)?;
    let mut parts = BTreeMap::new();
    for name in INVENTORY_PARTS {
        let code = string(parts_map.get(name), code_ok)?;
        // A part is its value when it was read, `null` with its code when it was not.
        let value = m.get(name).ok_or(SHAPE)?;
        if (code == "ok") == value.is_null() {
            return Err(SHAPE);
        }
        parts.insert(name.to_owned(), code.to_owned());
    }
    let part = |name: &str| m.get(name).filter(|v| !v.is_null());
    let pools = part("pools").map(|v| capped(v, MAX_POOLS, pool, &[])).transpose()?;
    if let Some(v) = part("alerts") {
        let listed = capped(v, MAX_ALERTS, alert, &["not_dismissed"])?;
        int(v.get("not_dismissed"), 0, listed.count)?;
    }
    let snapshots = part("snapshots").map(snapshots).transpose()?;
    let snapshot_tasks = part("snapshot_tasks").map(|v| capped(v, MAX_TASKS, task, &[])).transpose()?;
    if let Some(v) = part("iscsi_sessions") {
        capped(v, MAX_SESSIONS, iscsi, &[])?;
    }
    if let Some(v) = part("smb_sessions") {
        capped(v, MAX_SESSIONS, smb, &[])?;
    }
    let id = check_id(m, &digest(&[TRUENAS_INVENTORY_SCHEMA, server, &observed_at.to_string()]))?;
    Ok(Inventory { id, server: server.to_owned(), observed_at, parts, pools, snapshots, snapshot_tasks })
}

// ---------------------------------------------------------------------------- middleware

/// A checked `MIDDLEWARE` audit record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Middleware {
    pub id: String,
    pub server: String,
    pub audit_id: String,
    pub time: i64,
    /// `AUTHENTICATION` or `METHOD_CALL`.
    pub event: String,
    pub success: bool,
    /// One of [`WATCHED_METHODS`] for a call; `None` for a sign-in (or a sign-in row naming one).
    pub method: Option<String>,
    pub authorized: Option<bool>,
    pub credential_type: Option<String>,
    pub username: Option<String>,
    pub address: Option<String>,
}

fn audit_id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn method_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.".contains(&b))
}

fn middleware(m: &Map) -> Result<Middleware, Rejected> {
    exact(
        m,
        &[
            "schema", "id", "server", "audit_id", "time", "event", "success", "method", "authorized", "credential_type",
            "username", "address",
        ],
    )?;
    let server = string(m.get("server"), server_ok)?;
    let audit_id = string(m.get("audit_id"), audit_id_ok)?;
    let event = string(m.get("event"), |s| matches!(s, "AUTHENTICATION" | "METHOD_CALL"))?;
    let method = opt_str(m.get("method"), method_ok)?;
    // The collector keeps every sign-in and only calls of a watched method.
    if event == "METHOD_CALL" && !method.is_some_and(|x| WATCHED_METHODS.contains(&x)) {
        return Err(SHAPE);
    }
    let record = Middleware {
        id: check_id(m, &digest(&[TRUENAS_MIDDLEWARE_SCHEMA, server, audit_id]))?,
        server: server.to_owned(),
        audit_id: audit_id.to_owned(),
        time: int(m.get("time"), 0, MAX_TIME)?,
        event: event.to_owned(),
        success: boolean(m.get("success"))?,
        method: owned(method),
        authorized: opt_bool(m.get("authorized"))?,
        credential_type: owned(opt_str(m.get("credential_type"), |s| nas_ident_ok(s, 32))?),
        username: owned(opt_str(m.get("username"), |s| nas_text_ok(s, 128))?),
        address: owned(opt_str(m.get("address"), canonical_ip)?),
    };
    Ok(record)
}

// ------------------------------------------------------------------------- DNS counters

/// A checked counters record.
#[derive(Clone, Debug, PartialEq)]
pub struct Counters {
    /// [`counters_record_id`].
    pub id: String,
    pub site_id: String,
    pub received_at: f64,
    pub hour_start: i64,
    pub rows: i64,
    pub clients: Vec<ClientCounts>,
}

/// One client's counts in one hour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCounts {
    pub client: String,
    pub queries: i64,
    pub long_names: i64,
    pub parent_zones: i64,
    pub parent_zones_capped: bool,
    pub txt: i64,
    /// Matches per list id, each at least one.
    pub list_matches: BTreeMap<String, i64>,
}

/// The id the manager gives a counters record, which carries none: the digest of the schema,
/// the site id and the hour, so the same hour fetched twice is one record.
pub fn counters_record_id(site_id: &str, hour_start: i64) -> String {
    digest(&[DNS_COUNTERS_RECORD_SCHEMA, site_id, &hour_start.to_string()])
}

/// `service::is_label`: 1 to 128 printable ASCII bytes, no space.
fn label_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// `dns_counters::is_list_id`.
fn list_id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn count(v: Option<&Value>) -> Result<i64, Rejected> {
    int(v, 0, i64::MAX)
}

fn counters(m: &Map) -> Result<Counters, Rejected> {
    exact(m, &["schema", "received_at", "site_id", "counters"])?;
    let received_at = m
        .get("received_at")
        .and_then(Value::as_number)
        .and_then(spud_proto::Number::to_f64_lossy)
        .filter(|t| t.is_finite() && *t >= 0.0 && *t <= MAX_TIME as f64)
        .ok_or(SHAPE)?;
    let site_id = string(m.get("site_id"), label_ok)?;
    // `dns_counters::check_document`, exactly.
    let d = obj(m.get("counters"))?;
    exact(
        d,
        &[
            "schema", "hour_start", "long_name_threshold", "lists", "rows", "rows_refused", "rows_outside_hour",
            "rows_clients_dropped", "clients",
        ],
    )?;
    string(d.get("schema"), |s| s == DNS_COUNTERS_SCHEMA)?;
    let hour_start = int(d.get("hour_start"), 0, MAX_TIME)?;
    if hour_start % 3600 != 0 {
        return Err(SHAPE);
    }
    int(d.get("long_name_threshold"), 20, 253)?;
    let rows = count(d.get("rows"))?;
    for k in ["rows_refused", "rows_outside_hour", "rows_clients_dropped"] {
        count(d.get(k))?;
    }
    let lists = arr(d.get("lists"), MAX_LISTS)?;
    let mut ids: Vec<&str> = Vec::with_capacity(lists.len());
    for l in lists {
        let id = l.as_str().filter(|s| list_id_ok(s) && !ids.contains(s)).ok_or(SHAPE)?;
        ids.push(id);
    }
    let list = arr(d.get("clients"), MAX_CLIENTS)?;
    let mut clients = Vec::with_capacity(list.len());
    let mut seen = std::collections::BTreeSet::new();
    for c in list {
        let c = c.as_object().ok_or(SHAPE)?;
        exact(c, &["client", "queries", "long_names", "parent_zones", "parent_zones_capped", "txt", "list_matches"])?;
        let client = string(c.get("client"), canonical_ip)?;
        if !seen.insert(client) {
            return Err(SHAPE);
        }
        let mut list_matches = BTreeMap::new();
        for (id, n) in obj(c.get("list_matches"))? {
            if !ids.contains(&id.as_str()) {
                return Err(SHAPE);
            }
            list_matches.insert(id.clone(), int(Some(n), 1, i64::MAX)?);
        }
        clients.push(ClientCounts {
            client: client.to_owned(),
            queries: count(c.get("queries"))?,
            long_names: count(c.get("long_names"))?,
            parent_zones: count(c.get("parent_zones"))?,
            parent_zones_capped: boolean(c.get("parent_zones_capped"))?,
            txt: count(c.get("txt"))?,
            list_matches,
        });
    }
    Ok(Counters { id: counters_record_id(site_id, hour_start), site_id: site_id.to_owned(), received_at, hour_start, rows, clients })
}

#[cfg(test)]
mod tests;
