//! Wave 26A: each sensor's black-box storage as the manager last heard it, spot audits of a
//! sensor chosen at random (on demand, or once on a quiet day) and the read-only scan of what a
//! spot audit pulled.
//!
//! **Read-only towards the box.** Nothing here clears, removes or edits a black-box segment, a
//! pulled copy or any stored record, and nothing here starts a remediation. A spot audit is an
//! ordinary bounded pull ([`super::enqueue_pull`], one live pull per sensor, H5) plus one row in
//! `agent_blackbox_audits`, the only table this module writes. That table is made on first use
//! ([`ensure_audit_table`]); a site that never audits keeps exactly the schema it had.
//!
//! **Who is audited.** A sensor is eligible when its newest storage report is fresh, its box has
//! a size, it has no pull pending and it is outside the cooldown since its last pull or audit.
//! Among the eligible ones a sensor never audited is chosen first; otherwise one of the less
//! recently audited half. Either way the pick among them is uniform from the operating system's
//! random source (`/dev/urandom`, rejection sampled), so the next sensor cannot be predicted,
//! and no sensor waits forever.
//!
//! **Quiet day.** With `[feeds.agents.quiet_day_audit] enabled = true` (off by default), the
//! manager asks for at most one spot audit per UTC day, after the configured hour, and only on a
//! day without an alert at or above the configured severity ([`had_attack_on_utc_day`]). Any
//! audit already recorded that day (by hand or automatic) counts as the day's audit.
//!
//! **The scan.** When the pull of a pending audit has ended ([`reconcile_audits`]): a refused or
//! expired pull is an anomaly (the sensor did not answer its spot audit); a completed one has its
//! checkpoints checked ([`verify_audit_chain`]) and its pulled copies scanned twice: the native
//! typed-fact findings on records the sensor kept only in the box (layer A), and fixed
//! threat-hunt rules for stealth on those routine records (layer B). Findings carry rule names,
//! marker names, cut paths and ports only, never command lines, messages or secrets.
use super::{PullTicket, PULL_TICKET_SCHEMA, ensure_side_tables, enqueue_pull_with_hook, expire_pending, plain_abs_dir};
use crate::{Error, Result, agent_decide::DeviceName};
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use spud_wire::{
    ids::DeviceId,
    limits::{MAX_PULL_BYTES, MAX_PULL_RECORDS, MAX_PULL_SOURCES, MIN_PULL_BYTES, PULL_ALLOWED_SOURCES},
    msg::BlackboxPullRequest,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
};

/// The finding alert of a spot audit whose scan found something.
pub const FINDING_SIGNATURE: &str = "sg-blackbox-spot-audit-finding-v1";
/// The alert of a spot audit the sensor did not answer, or whose box record did not hold up.
pub const ANOMALY_SIGNATURE: &str = "sg-blackbox-audit-anomaly-v1";
/// Distinct findings kept per audit; more are counted as dropped.
pub const MAX_FINDINGS_PER_AUDIT: usize = 32;
/// The stored summary of one audit, at most.
pub const MAX_SUMMARY_BYTES: usize = 8 * 1024;
/// Audits settled per call of [`reconcile_audits`].
pub const MAX_AUDITS_PER_RECONCILE: i64 = 16;
/// Failed sign-ins in one pulled window that make an authentication burst.
pub const AUTH_BURST_THRESHOLD: u32 = 5;
/// Sensors the storage view shows (the agents input's device limit).
pub const MAX_STORAGE_ROWS: usize = 64;
/// Newest stored records the storage view looks back over for heartbeats before any checkpoint.
pub const HEALTH_FALLBACK_WINDOW: i64 = 4096;
/// Heartbeats decoded per sensor in that look-back, newest first (health records before the
/// control lane's own reports), until one carries a box value. Only heartbeats count toward it.
const FALLBACK_DECODES_PER_DEVICE: usize = 4;
/// Records decoded per sensor in that look-back at most, heartbeats or not.
const FALLBACK_READS_PER_DEVICE: usize = 32;
/// Sensors shown row by row in the health record (the fullest and those needing attention
/// first); the rest are counted in `blackbox_storage_summary`. Keeps the view under 8 KiB.
pub const MAX_HEALTH_STORAGE_ROWS: usize = 16;
/// The bytes of one finding's detail, at most.
pub const MAX_DETAIL_BYTES: usize = 96;
/// Text of one `BytesField` sent as base64 that is decoded, at most (whole groups of four).
const MAX_BASE64_TEXT: usize = 4 * MAX_HUNT_TEXT.div_ceil(3);
/// Record ids after an audit's anchor searched for its pulled copies.
const MAX_COPY_SCAN_IDS: i64 = 262_144;
/// Record ids searched for box losses and local clears since the checkpoint before a window.
const MAX_CHAIN_SCAN_IDS: i64 = 65_536;
/// Checkpoints compared per audit.
const MAX_CHAIN_CHECKPOINTS: i64 = 256;
/// Box reports read per audit for losses and local clears.
const MAX_CHAIN_REPORTS: i64 = 4096;
/// An audit whose pull row is gone is given up after a day.
const ORPHAN_AFTER_MS: i64 = 86_400_000;
/// Rows the day scan can classify. One further row signals incomplete coverage.
const MAX_DAY_EVENTS: i64 = 100_000;
/// Text of one record looked at by the hunt rules, at most.
const MAX_HUNT_TEXT: usize = 8 * 1024;
const MS_PER_DAY: i64 = 86_400_000;

/// Create `agent_blackbox_audits` (and its indexes) if absent. Called only when an audit is
/// asked for: reading never creates it.
pub fn ensure_audit_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_blackbox_audits(
            audit_id TEXT PRIMARY KEY,
            pull_id TEXT NOT NULL UNIQUE,
            device TEXT NOT NULL,
            trigger_kind TEXT NOT NULL,
            utc_day TEXT NOT NULL,
            status TEXT NOT NULL,
            records_scanned INTEGER NOT NULL DEFAULT 0,
            findings_count INTEGER NOT NULL DEFAULT 0,
            chain_ok INTEGER NOT NULL DEFAULT 1,
            reason TEXT,
            summary_json TEXT,
            created_ms INTEGER NOT NULL,
            completed_ms INTEGER
        );
        CREATE INDEX IF NOT EXISTS agent_blackbox_audits_day ON agent_blackbox_audits(utc_day, created_ms);
        CREATE INDEX IF NOT EXISTS agent_blackbox_audits_device ON agent_blackbox_audits(device, created_ms);",
    )?;
    Ok(())
}

fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)", [name], |r| r.get(0))?)
}

// ----- UTC days, without a date library -----

const MONTH_DAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
/// Days in any 400 consecutive Gregorian years.
const CYCLE_DAYS: i64 = 146_097;
/// 9999-12-31, in days since 1970-01-01.
const LAST_DAY: i64 = 2_932_896;

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_year(year: i64) -> i64 {
    if is_leap(year) { 366 } else { 365 }
}

fn days_in_month(year: i64, month: usize) -> i64 {
    let base = MONTH_DAYS.get(month).copied().unwrap_or(0);
    if month == 1 && is_leap(year) { base + 1 } else { base }
}

/// `(year, month 1..=12, day 1..=31)` of a day counted from 1970-01-01, for 1970 to 9999.
fn civil(day_number: i64) -> Option<(i64, usize, i64)> {
    if !(0..=LAST_DAY).contains(&day_number) {
        return None;
    }
    let cycles = day_number / CYCLE_DAYS;
    let mut year = 1970 + cycles * 400;
    let mut left = day_number - cycles * CYCLE_DAYS;
    while left >= days_in_year(year) {
        left -= days_in_year(year);
        year += 1;
    }
    for month in 0..12 {
        let len = days_in_month(year, month);
        if left < len {
            return Some((year, month + 1, left + 1));
        }
        left -= len;
    }
    None
}

/// Days from 1970-01-01 to a valid date, for 1970 to 9999.
fn day_number(year: i64, month: usize, day: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month - 1) {
        return None;
    }
    let cycles = (year - 1970) / 400;
    let mut n = cycles * CYCLE_DAYS;
    for y in (1970 + cycles * 400)..year {
        n += days_in_year(y);
    }
    for m in 0..(month - 1) {
        n += days_in_month(year, m);
    }
    Some(n + day - 1)
}

/// The UTC day of `ms` as `YYYY-MM-DD`.
pub fn utc_day(ms: i64) -> Result<String> {
    let (y, m, d) = civil(ms.div_euclid(MS_PER_DAY)).ok_or(Error::new("utc_day_range"))?;
    Ok(format!("{y:04}-{m:02}-{d:02}"))
}

/// The UTC hour (0 to 23) of `ms`.
pub fn utc_hour(ms: i64) -> u8 {
    u8::try_from(ms.div_euclid(3_600_000).rem_euclid(24)).unwrap_or(0)
}

/// `[start, end)` of a `YYYY-MM-DD` UTC day, in ms since the Unix epoch. Strict: anything else is
/// refused.
pub fn utc_day_bounds(day: &str) -> Result<(i64, i64)> {
    let bad = || Error::new("utc_day_invalid");
    let b = day.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return Err(bad());
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let part = day.get(from..to)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (Some(y), Some(m), Some(d)) = (num(0, 4), num(5, 7), num(8, 10)) else { return Err(bad()) };
    let n = day_number(y, usize::try_from(m).map_err(|_| bad())?, d).ok_or_else(bad)?;
    let start = n.checked_mul(MS_PER_DAY).ok_or_else(bad)?;
    Ok((start, start.saturating_add(MS_PER_DAY)))
}

// ----- 1. Storage view -----

/// One sensor's black box as the manager last heard it.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct BlackboxStorageRow {
    /// 64-hex device id.
    pub device: String,
    /// The site's name for the device, when it has one.
    pub label: Option<String>,
    pub used_mib: u64,
    pub cap_mib: u64,
    /// `used / cap` in whole percent, at most 100; 0 when the box has no size.
    pub fill_percent: u8,
    pub segments: u64,
    /// The box state the sensor reported (`recording`, `clear_wanted`, `full_waiting`,
    /// `paused_free_space`, ...).
    pub state: String,
    pub cause: Option<String>,
    /// `retain_until_clear`, `overwrite_oldest`, ...
    pub mode: String,
    pub box_epoch: String,
    pub seq: i64,
    pub newest_ms: Option<i64>,
    /// When the manager stored the report (its own clock).
    pub received_ms: i64,
    /// An operator hold is set on the device (`agent_blackbox_holds`).
    pub held: bool,
    /// A pull is pending for the device.
    pub pending_pull: bool,
    /// The newest audit of the device: when it ended (or, while pending, began).
    pub last_audit_ms: Option<i64>,
    pub last_audit_status: Option<String>,
    pub last_audit_findings: u32,
}

/// What one report said, before the side facts are added.
#[derive(Clone, Debug)]
struct Report {
    received_ms: i64,
    box_epoch: String,
    seq: i64,
    newest_ms: Option<i64>,
    used_mib: i64,
    cap_mib: i64,
    segments: i64,
    state: String,
    cause: Option<String>,
    mode: String,
}

impl Report {
    fn of(b: &super::HeartbeatBox<'_>, received_ms: i64) -> Self {
        Self {
            received_ms,
            box_epoch: b.epoch.to_owned(),
            seq: b.seq,
            newest_ms: b.newest_ms,
            used_mib: b.used_mib,
            cap_mib: b.cap_mib,
            segments: b.segments,
            state: b.state.to_owned(),
            cause: b.cause.map(str::to_owned),
            mode: b.mode.to_owned(),
        }
    }
}

/// Whole percent of `used` in `cap`, clamped to 0..=100; 0 when `cap` is 0.
pub fn fill_percent(used_mib: u64, cap_mib: u64) -> u8 {
    if cap_mib == 0 {
        return 0;
    }
    let pct = (u128::from(used_mib) * 100) / u128::from(cap_mib);
    u8::try_from(pct.min(100)).unwrap_or(100)
}

/// The devices the store knows of, plus the named ones, at most [`MAX_STORAGE_ROWS`] + 1.
fn known_devices(conn: &Connection, devices: &BTreeMap<String, DeviceName>) -> Result<BTreeSet<String>> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    if has_table(conn, "agent_devices")? {
        let mut st = conn.prepare("SELECT device FROM agent_devices ORDER BY device LIMIT 65")?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            out.insert(row?);
        }
    }
    for name in devices.keys().take(MAX_STORAGE_ROWS + 1) {
        out.insert(name.clone());
    }
    Ok(out)
}

/// The newest checkpoint of each device in `wanted` (indexed: one short lookup per device).
fn newest_checkpoints(conn: &Connection, wanted: &BTreeSet<String>) -> Result<BTreeMap<String, Report>> {
    let mut out = BTreeMap::new();
    if !has_table(conn, "agent_blackbox_checkpoints")? {
        return Ok(out);
    }
    let mut st = conn.prepare(
        "SELECT received_ms, box_epoch, seq, newest_ms, used_mib, cap_mib, segments, state, cause, mode \
         FROM agent_blackbox_checkpoints WHERE device=?1 ORDER BY received_ms DESC, id DESC LIMIT 1",
    )?;
    for device in wanted {
        let row = st
            .query_row([device], |r| {
                Ok(Report {
                    received_ms: r.get(0)?,
                    box_epoch: r.get(1)?,
                    seq: r.get(2)?,
                    newest_ms: r.get(3)?,
                    used_mib: r.get(4)?,
                    cap_mib: r.get(5)?,
                    segments: r.get(6)?,
                    state: r.get(7)?,
                    cause: r.get(8)?,
                    mode: r.get(9)?,
                })
            })
            .optional()?;
        if let Some(report) = row {
            out.insert(device.clone(), report);
        }
    }
    Ok(out)
}

/// Before any checkpoint (or after the newest one): the newest heartbeat with a box value of each
/// device among the newest [`HEALTH_FALLBACK_WINDOW`] stored records, read exactly as
/// [`super::reconcile_results`] reads it. Bounded by primary key.
fn heartbeat_reports(conn: &Connection) -> Result<BTreeMap<String, Report>> {
    if !has_table(conn, "agent_records")? {
        return Ok(BTreeMap::new());
    }
    let newest: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
    let window = newest.saturating_sub(HEALTH_FALLBACK_WINDOW).max(0);
    // Visit newest-first so split E4 blackbox_heartbeat records are never starved or shadowed by
    // older health rows; non-heartbeat control-lane records do not consume the decode budget.
    let headers: Vec<(i64, String)> = {
        let mut st = conn.prepare(
            "SELECT id, device FROM agent_records WHERE id>?1 AND id<=?2 AND source IN ('health','blackbox') \
             ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = st.query_map(params![window, newest, HEALTH_FALLBACK_WINDOW], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let mut per_device: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for (id, device) in headers {
        if !per_device.contains_key(&device) && per_device.len() >= MAX_STORAGE_ROWS {
            continue;
        }
        per_device.entry(device).or_default().push(id);
    }
    let mut out = BTreeMap::new();
    let mut st = conn.prepare("SELECT source, record, stored FROM agent_records WHERE id=?1")?;
    for (device, ids) in per_device {
        let mut heartbeats = 0usize;
        for id in ids.into_iter().take(FALLBACK_READS_PER_DEVICE) {
            if heartbeats >= FALLBACK_DECODES_PER_DEVICE {
                break;
            }
            let Some((source, blob, stored)) = st
                .query_row([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, f64>(2)?)))
                .optional()?
            else {
                continue;
            };
            let Ok(record) = crate::agent_feed::decode_record(&blob) else { continue };
            let Some(data) = record.body.get("data").and_then(Value::as_object) else { continue };
            let kind = data.get("kind").and_then(Value::as_str);
            if !(source == "health" || (source == "blackbox" && kind == Some("blackbox_heartbeat"))) {
                continue;
            }
            heartbeats += 1;
            if let Some(b) = super::heartbeat_box(data) {
                out.insert(device.clone(), Report::of(&b, (stored * 1000.0) as i64));
                break;
            }
        }
    }
    Ok(out)
}

fn device_set(conn: &Connection, table: &str, sql: &str) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    if has_table(conn, table)? {
        let mut st = conn.prepare(sql)?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            out.insert(row?);
        }
    }
    Ok(out)
}

/// The newest audit of `device`: `(when, status, findings)`.
fn last_audit(conn: &Connection, device: &str) -> Result<Option<(i64, String, u32)>> {
    Ok(conn
        .query_row(
            "SELECT coalesce(completed_ms, created_ms), status, findings_count FROM agent_blackbox_audits \
             WHERE device=?1 ORDER BY created_ms DESC LIMIT 1",
            [device],
            |r| Ok((r.get(0)?, r.get(1)?, u32::try_from(r.get::<_, i64>(2)?).unwrap_or(0))),
        )
        .optional()?)
}

/// Every sensor that has reported a black box, from its newest checkpoint or, before the first
/// pull ever ran (or when a heartbeat is newer), from its newest heartbeat. Reads only: works on a
/// read-write store and on a read-only one, and creates no table. Sorted by device, at most
/// [`MAX_STORAGE_ROWS`].
pub fn blackbox_storage_snapshot(
    conn: &Connection,
    devices: &BTreeMap<String, DeviceName>,
) -> Result<Vec<BlackboxStorageRow>> {
    let known = known_devices(conn, devices)?;
    let mut reports = newest_checkpoints(conn, &known)?;
    for (device, report) in heartbeat_reports(conn)? {
        match reports.get(&device) {
            Some(have) if have.received_ms >= report.received_ms => {}
            _ => {
                reports.insert(device, report);
            }
        }
    }
    let held = device_set(conn, "agent_blackbox_holds", "SELECT device FROM agent_blackbox_holds LIMIT 4096")?;
    let pending = device_set(
        conn,
        "agent_blackbox_pulls",
        "SELECT device FROM agent_blackbox_pulls WHERE state='pending' LIMIT 4096",
    )?;
    let audits = has_table(conn, "agent_blackbox_audits")?;
    let mut out = Vec::new();
    for (device, r) in reports.into_iter().take(MAX_STORAGE_ROWS) {
        let audit = if audits { last_audit(conn, &device)? } else { None };
        let used = u64::try_from(r.used_mib).unwrap_or(0);
        let cap = u64::try_from(r.cap_mib).unwrap_or(0);
        out.push(BlackboxStorageRow {
            label: devices.get(&device).map(|d| crate::agent_watch::display_name(&d.name, 64)),
            used_mib: used,
            cap_mib: cap,
            fill_percent: fill_percent(used, cap),
            segments: u64::try_from(r.segments).unwrap_or(0),
            state: crate::agent_watch::display_token(&r.state, 32),
            cause: r.cause.as_deref().map(|c| crate::agent_watch::display_token(c, 64)),
            mode: crate::agent_watch::display_token(&r.mode, 32),
            box_epoch: crate::agent_watch::display_token(&r.box_epoch, 80),
            seq: r.seq,
            newest_ms: r.newest_ms,
            received_ms: r.received_ms,
            held: held.contains(&device),
            pending_pull: pending.contains(&device),
            last_audit_ms: audit.as_ref().map(|a| a.0),
            last_audit_status: audit.as_ref().map(|a| a.1.clone()),
            last_audit_findings: audit.as_ref().map_or(0, |a| a.2),
            device,
        });
    }
    Ok(out)
}

/// The newest audit of any sensor, for the health record: `None` without audits.
pub fn last_audit_summary(conn: &Connection) -> Result<Option<serde_json::Value>> {
    if !has_table(conn, "agent_blackbox_audits")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT audit_id, device, trigger_kind, utc_day, status, findings_count, chain_ok, created_ms, completed_ms \
             FROM agent_blackbox_audits ORDER BY created_ms DESC LIMIT 1",
            [],
            |r| {
                Ok(serde_json::json!({
                    "audit_id": r.get::<_, String>(0)?, "device": r.get::<_, String>(1)?,
                    "trigger_kind": r.get::<_, String>(2)?, "utc_day": r.get::<_, String>(3)?,
                    "status": r.get::<_, String>(4)?, "findings": r.get::<_, i64>(5)?,
                    "chain_ok": r.get::<_, i64>(6)? != 0, "created_ms": r.get::<_, i64>(7)?,
                    "completed_ms": r.get::<_, Option<i64>>(8)?,
                }))
            },
        )
        .optional()?)
}

/// Whether a row needs the owner's eye: held, a pull pending, nearly full, or its newest audit
/// did not come back clean.
fn needs_attention(r: &BlackboxStorageRow) -> bool {
    r.held
        || r.pending_pull
        || r.fill_percent >= 90
        || r.last_audit_status.as_deref().is_some_and(|s| !matches!(s, "clean" | "pending"))
}

/// The compact, bounded form of the rows for the health record: at most
/// [`MAX_HEALTH_STORAGE_ROWS`], those needing attention first, then the fullest (ties by
/// device). No label (`agent_devices` names the device); see [`storage_health_summary`] for the
/// counts of all rows. At most about 6.5 KiB whatever the sensors report.
pub fn storage_health(rows: &[BlackboxStorageRow]) -> serde_json::Value {
    let mut order: Vec<&BlackboxStorageRow> = rows.iter().take(MAX_STORAGE_ROWS).collect();
    order.sort_by(|a, b| {
        needs_attention(b)
            .cmp(&needs_attention(a))
            .then_with(|| b.fill_percent.cmp(&a.fill_percent))
            .then_with(|| a.device.cmp(&b.device))
    });
    serde_json::Value::Array(
        order
            .into_iter()
            .take(MAX_HEALTH_STORAGE_ROWS)
            .map(|r| {
                serde_json::json!({
                    "device": crate::agent_watch::display_token(&r.device, 64), "used_mib": r.used_mib,
                    "cap_mib": r.cap_mib, "fill_percent": r.fill_percent, "segments": r.segments,
                    "state": r.state, "mode": r.mode, "received_ms": r.received_ms, "held": r.held,
                    "pending_pull": r.pending_pull, "last_audit_ms": r.last_audit_ms,
                    "last_audit_status": r.last_audit_status.as_deref().map(|s| crate::agent_watch::display_token(s, 16)),
                })
            })
            .collect(),
    )
}

/// Counts over every row of the storage view, for the health record beside [`storage_health`].
pub fn storage_health_summary(rows: &[BlackboxStorageRow]) -> serde_json::Value {
    let rows = rows.get(..rows.len().min(MAX_STORAGE_ROWS)).unwrap_or(&[]);
    let count = |f: &dyn Fn(&BlackboxStorageRow) -> bool| rows.iter().filter(|r| f(r)).count();
    let shown = rows.len().min(MAX_HEALTH_STORAGE_ROWS);
    serde_json::json!({
        "sensors": rows.len(), "shown": shown, "omitted": rows.len() - shown,
        "held": count(&|r| r.held), "pending_pull": count(&|r| r.pending_pull),
        "fill_90_percent": count(&|r| r.fill_percent >= 90),
        "needs_attention": count(&needs_attention),
    })
}

// ----- 2. Random choice -----

/// Eight bytes from the operating system's random source.
pub fn urandom_u64() -> Result<u64> {
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| Error::new("random_unavailable"))?;
    Ok(u64::from_le_bytes(bytes))
}

/// A uniform index below `len` from `next`, without modulo bias: values below `2^64 mod len`
/// are drawn again.
pub fn uniform_index(len: usize, next: &mut dyn FnMut() -> Result<u64>) -> Result<usize> {
    let n = u64::try_from(len).map_err(|_| Error::new("random_range"))?;
    if n == 0 {
        return Err(Error::new("random_empty"));
    }
    let reject_below = n.wrapping_neg() % n;
    for _ in 0..128 {
        let x = next()?;
        if x >= reject_below {
            return usize::try_from(x % n).map_err(|_| Error::new("random_range"));
        }
    }
    Err(Error::new("random_exhausted"))
}

/// A uniform index below `len` from `/dev/urandom`.
pub fn csprng_index(len: usize) -> Result<usize> {
    uniform_index(len, &mut urandom_u64)
}

/// The sensors a spot audit may pick now: a fresh storage report (`now - received` in
/// `0..=max_heartbeat_age_ms`) of a box with a size, no pending pull, and no pull or audit in the
/// last `cooldown_ms` (a time ahead of now starts no cooldown and hides no earlier one).
pub fn eligible_sensors(
    conn: &Connection,
    devices: &BTreeMap<String, DeviceName>,
    max_heartbeat_age_ms: i64,
    cooldown_ms: i64,
    now_ms: i64,
) -> Result<Vec<BlackboxStorageRow>> {
    let rows = blackbox_storage_snapshot(conn, devices)?;
    let pulls = has_table(conn, "agent_blackbox_pulls")?;
    let audits = has_table(conn, "agent_blackbox_audits")?;
    let mut out = Vec::new();
    for row in rows {
        let age = now_ms.saturating_sub(row.received_ms);
        if !(0..=max_heartbeat_age_ms).contains(&age) || row.cap_mib == 0 || row.pending_pull {
            continue;
        }
        let mut last: Option<i64> = None;
        if pulls {
            // Times ahead of now are left out one by one: a row a clock jump dated ahead
            // cannot hide an earlier real pull inside the cooldown.
            let t: Option<i64> = conn.query_row(
                "SELECT max(t) FROM (SELECT created_ms AS t FROM agent_blackbox_pulls WHERE device=?1 AND created_ms<=?2 \
                 UNION ALL SELECT updated_ms FROM agent_blackbox_pulls WHERE device=?1 AND updated_ms<=?2)",
                params![row.device, now_ms],
                |r| r.get(0),
            )?;
            last = last.max(t);
        }
        if audits {
            let t: Option<i64> = conn.query_row(
                "SELECT max(t) FROM (SELECT created_ms AS t FROM agent_blackbox_audits WHERE device=?1 AND created_ms<=?2 \
                 UNION ALL SELECT completed_ms FROM agent_blackbox_audits WHERE device=?1 AND completed_ms<=?2)",
                params![row.device, now_ms],
                |r| r.get(0),
            )?;
            last = last.max(t);
        }
        if let Some(at) = last
            && (0..cooldown_ms).contains(&now_ms.saturating_sub(at))
        {
            continue;
        }
        out.push(row);
    }
    Ok(out)
}

/// Pick one of `eligible`: uniformly among those never audited if there are any; otherwise
/// uniformly among the least recently audited half (`ceil(n/2)`, at least 2 when there are 2 or
/// more). `next` supplies the random words: [`urandom_u64`] in service, a seeded generator in tests.
pub fn select_sensor_with_rng(
    eligible: &[BlackboxStorageRow],
    next: &mut dyn FnMut() -> Result<u64>,
) -> Result<Option<BlackboxStorageRow>> {
    if eligible.is_empty() {
        return Ok(None);
    }
    let never: Vec<&BlackboxStorageRow> = eligible.iter().filter(|r| r.last_audit_ms.is_none()).collect();
    let pool: Vec<&BlackboxStorageRow> = if never.is_empty() {
        let mut by_age: Vec<&BlackboxStorageRow> = eligible.iter().collect();
        by_age.sort_by(|a, b| a.last_audit_ms.cmp(&b.last_audit_ms).then_with(|| a.device.cmp(&b.device)));
        let n = by_age.len();
        let half = n.div_ceil(2).max(n.min(2));
        by_age.truncate(half);
        by_age
    } else {
        never
    };
    let index = uniform_index(pool.len(), next)?;
    Ok(pool.get(index).map(|r| (*r).clone()))
}

/// [`eligible_sensors`], then [`select_sensor_with_rng`] with `/dev/urandom`.
pub fn select_random_blackbox_sensor(
    conn: &Connection,
    devices: &BTreeMap<String, DeviceName>,
    max_heartbeat_age_ms: i64,
    cooldown_ms: i64,
    now_ms: i64,
) -> Result<Option<BlackboxStorageRow>> {
    let eligible = eligible_sensors(conn, devices, max_heartbeat_age_ms, cooldown_ms, now_ms)?;
    select_sensor_with_rng(&eligible, &mut urandom_u64)
}

// ----- 3. Asking for spot audits -----

fn d_enabled() -> bool {
    false
}
fn d_hour() -> u8 {
    20
}
fn d_severity() -> String {
    "medium".into()
}
fn d_window() -> u64 {
    1800
}
fn d_ttl() -> u64 {
    1800
}
fn d_cooldown() -> u64 {
    3600
}
fn d_heartbeat_age() -> u64 {
    600
}

/// `[feeds.agents.quiet_day_audit]`: one random spot audit per quiet UTC day. Off by default.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuietDayAuditConfig {
    #[serde(default = "d_enabled")]
    pub enabled: bool,
    /// The gateway's pull inbox (absolute, outside the state directory).
    pub pull_inbox_dir: PathBuf,
    /// No audit before this UTC hour (0 to 23). Default 20.
    #[serde(default = "d_hour")]
    pub trigger_after_utc_hour: u8,
    /// An alert at or above this severity that day means no quiet-day audit (`medium`, `high`
    /// or `critical`). Default `medium`.
    #[serde(default = "d_severity")]
    pub attack_min_severity: String,
    /// The pulled window, ending now: 60 to 3600 seconds. Default 1800.
    #[serde(default = "d_window")]
    pub window_seconds: u64,
    #[serde(default = "super::d_records")]
    pub max_records: i64,
    #[serde(default = "super::d_bytes")]
    pub max_bytes: i64,
    #[serde(default = "super::d_sources")]
    pub sources: Vec<String>,
    /// How long the ticket waits for the sensor: 60 to 86400 seconds. Default 1800.
    #[serde(default = "d_ttl")]
    pub ttl_seconds: u64,
    /// No sensor is audited again within this many seconds of its last pull or audit: 60 to
    /// 604800. Default 3600.
    #[serde(default = "d_cooldown")]
    pub cooldown_seconds: u64,
    /// A sensor whose newest storage report is older than this is not chosen: 60 to 86400.
    /// Default 600.
    #[serde(default = "d_heartbeat_age")]
    pub max_heartbeat_age_seconds: u64,
}

impl QuietDayAuditConfig {
    /// The same path rules as `[feeds.agents.auto_pull]`, and every range.
    pub fn validate(&self, state_dir: Option<&Path>) -> Result<()> {
        if !plain_abs_dir(&self.pull_inbox_dir)
            || state_dir.is_some_and(|s| self.pull_inbox_dir.starts_with(s) || s.starts_with(&self.pull_inbox_dir))
            || self.trigger_after_utc_hour > 23
            || !matches!(self.attack_min_severity.as_str(), "medium" | "high" | "critical")
            || !(60..=3600).contains(&self.window_seconds)
            || !(1..=MAX_PULL_RECORDS).contains(&self.max_records)
            || !(MIN_PULL_BYTES..=MAX_PULL_BYTES).contains(&self.max_bytes)
            || !(60..=86_400).contains(&self.ttl_seconds)
            || !(60..=604_800).contains(&self.cooldown_seconds)
            || !(60..=86_400).contains(&self.max_heartbeat_age_seconds)
            || self.sources.is_empty()
            || self.sources.len() > MAX_PULL_SOURCES
        {
            return Err(Error::new("feed_agents_quiet_day_audit"));
        }
        let mut seen = BTreeSet::new();
        for src in &self.sources {
            if !PULL_ALLOWED_SOURCES.contains(&src.as_str()) || !seen.insert(src.as_str()) {
                return Err(Error::new("feed_agents_quiet_day_audit"));
            }
        }
        Ok(())
    }

    /// The request this configuration makes.
    pub fn request(&self) -> SpotAuditRequest {
        let ms = |s: u64| i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX);
        SpotAuditRequest {
            inbox_dir: self.pull_inbox_dir.clone(),
            window_ms: ms(self.window_seconds),
            max_records: self.max_records,
            max_bytes: self.max_bytes,
            sources: self.sources.clone(),
            ttl_ms: ms(self.ttl_seconds),
            max_heartbeat_age_ms: ms(self.max_heartbeat_age_seconds),
            cooldown_ms: ms(self.cooldown_seconds),
        }
    }
}

/// Which sensor a spot audit is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// One chosen by [`select_random_blackbox_sensor`].
    Random,
    /// This 64-hex device id.
    Device(String),
}

/// The bounds of one spot audit's pull.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotAuditRequest {
    pub inbox_dir: PathBuf,
    /// The window pulled, ending now.
    pub window_ms: i64,
    pub max_records: i64,
    pub max_bytes: i64,
    pub sources: Vec<String>,
    pub ttl_ms: i64,
    /// For [`Target::Random`]: how fresh a storage report must be.
    pub max_heartbeat_age_ms: i64,
    /// For [`Target::Random`]: the cooldown since a sensor's last pull or audit (0: none).
    pub cooldown_ms: i64,
}

impl Target {
    /// [`Target::Device`] only with a canonical lower-case 64-hex device id.
    pub fn validate(&self) -> Result<()> {
        if let Target::Device(raw) = self {
            let parsed = DeviceId::parse(raw).map_err(|e| Error::new(e.code()))?;
            if parsed.to_string() != *raw {
                return Err(Error::new("spot_audit_device"));
            }
        }
        Ok(())
    }
}

/// Whether `inbox` and `state` are apart: neither is inside the other, as written and (when
/// both resolve) as the file system resolves them.
fn apart(inbox: &Path, state: &Path) -> bool {
    let raw = !inbox.starts_with(state) && !state.starts_with(inbox);
    let resolved = match (std::fs::canonicalize(inbox), std::fs::canonicalize(state)) {
        (Ok(i), Ok(s)) => !i.starts_with(&s) && !s.starts_with(&i),
        _ => true,
    };
    raw && resolved
}

impl SpotAuditRequest {
    /// Every bound of a spot audit asked for by hand, checked before any store or file is
    /// touched: the inbox a plain absolute directory apart from `state`, the window 60 s to 1 h,
    /// the ticket's life 60 s to a day, records, bytes and sources as a pull's, the report age
    /// 60 s to a day and the cooldown at most a week.
    pub fn validate(&self, state: &Path) -> Result<()> {
        if !plain_abs_dir(&self.inbox_dir) {
            return Err(Error::new("pull_inbox_dir"));
        }
        if !apart(&self.inbox_dir, state) {
            return Err(Error::new("pull_inbox_in_state"));
        }
        if !(60_000..=3_600_000).contains(&self.window_ms)
            || !(60_000..=86_400_000).contains(&self.ttl_ms)
            || !(1..=MAX_PULL_RECORDS).contains(&self.max_records)
            || !(MIN_PULL_BYTES..=MAX_PULL_BYTES).contains(&self.max_bytes)
            || !(60_000..=86_400_000).contains(&self.max_heartbeat_age_ms)
            || !(0..=604_800_000).contains(&self.cooldown_ms)
            || self.sources.is_empty()
            || self.sources.len() > MAX_PULL_SOURCES
        {
            return Err(Error::new("spot_audit_bounds"));
        }
        let mut seen = BTreeSet::new();
        for src in &self.sources {
            if !PULL_ALLOWED_SOURCES.contains(&src.as_str()) || !seen.insert(src.as_str()) {
                return Err(Error::new("spot_audit_bounds"));
            }
        }
        Ok(())
    }
}

/// `spudd blackbox-audit`: check every argument ([`SpotAuditRequest::validate`],
/// [`Target::validate`]) before the store is opened or the inbox written; then open the
/// manager's existing evidence store read-write (never creating it), publish again any pending
/// ticket whose file is missing, and queue the audit.
pub fn cli_spot_audit(
    state: &Path,
    req: &SpotAuditRequest,
    target: &Target,
    devices: &BTreeMap<String, DeviceName>,
    now_ms: i64,
) -> Result<StartedAudit> {
    req.validate(state)?;
    target.validate()?;
    spud_store::fs::check_private_dir(state).map_err(|e| Error::new(e.code()))?;
    let db_path = state.join(crate::agent_feed::EVIDENCE_DB);
    if !db_path.try_exists()? {
        return Err(Error::new("agent_store_missing"));
    }
    let db = spud_store::open_rw(
        &spud_store::DbPath::new(&db_path).map_err(|e| Error::new(e.code()))?,
        &spud_store::OpenOptions::rust_owned(),
    )
    .map_err(|e| Error::new(e.code()))?;
    // H5: settle expired pending pulls first, so one never blocks the sensor for good.
    super::publish_pending(db.conn(), &req.inbox_dir, now_ms)?;
    let started = enqueue_spot_audit(db.conn(), req, target, devices, now_ms)?;
    db.close().map_err(|e| Error::new(e.code()))?;
    Ok(started)
}

/// What `spudd blackbox-storage` shows: the storage view and the newest audit, read together.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct StorageView {
    pub sensors: Vec<BlackboxStorageRow>,
    pub last_audit: Option<serde_json::Value>,
}

/// `spudd blackbox-storage`: open the evidence store of `state` read-only as the export does
/// (`agent_decide::open_evidence_ro`: through its side files while the manager has it open,
/// otherwise immutable, so a stopped store gains no `-wal` or `-shm` file and a read-only
/// directory works) and read the view and the newest audit in one read transaction.
pub fn read_storage_view(state: &Path, devices: &BTreeMap<String, DeviceName>) -> Result<StorageView> {
    let conn = crate::agent_decide::open_evidence_ro(state)?;
    conn.execute_batch("BEGIN DEFERRED")?;
    let read = (|| -> Result<StorageView> {
        Ok(StorageView { sensors: blackbox_storage_snapshot(&conn, devices)?, last_audit: last_audit_summary(&conn)? })
    })();
    let ended = conn.execute_batch("ROLLBACK");
    let view = read?;
    ended?;
    Ok(view)
}

/// The receipt of a spot audit asked for.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct StartedAudit {
    pub audit_id: String,
    pub pull_id: String,
    pub device: String,
    /// `quiet_day_auto`, `manual_random` or `manual_device`.
    pub trigger_kind: String,
    pub utc_day: String,
    pub from_ms: i64,
    pub to_ms: i64,
    pub expires_ms: i64,
    pub ticket_path: PathBuf,
    /// The site's name for the device, when it has one. Not part of the verb's printed receipt.
    #[serde(skip)]
    pub label: Option<String>,
    /// How many sensors a random pick was made from; 0 for a device named by hand. Not part of
    /// the verb's printed receipt.
    #[serde(skip)]
    pub eligible: usize,
}

/// Queue a spot audit by hand: [`Target::Random`] (`manual_random`) or [`Target::Device`]
/// (`manual_device`, no cooldown: the owner asked for it). One live pull per sensor still holds.
pub fn enqueue_spot_audit(
    conn: &Connection,
    req: &SpotAuditRequest,
    target: &Target,
    devices: &BTreeMap<String, DeviceName>,
    now_ms: i64,
) -> Result<StartedAudit> {
    let kind = if *target == Target::Random { "manual_random" } else { "manual_device" };
    start_audit(conn, req, target, devices, kind, now_ms, &mut urandom_u64)
}

/// [`enqueue_spot_audit`] with the random words from `next` (tests).
pub fn enqueue_spot_audit_with_rng(
    conn: &Connection,
    req: &SpotAuditRequest,
    target: &Target,
    devices: &BTreeMap<String, DeviceName>,
    now_ms: i64,
    next: &mut dyn FnMut() -> Result<u64>,
) -> Result<StartedAudit> {
    let kind = if *target == Target::Random { "manual_random" } else { "manual_device" };
    start_audit(conn, req, target, devices, kind, now_ms, next)
}

fn start_audit(
    conn: &Connection,
    req: &SpotAuditRequest,
    target: &Target,
    devices: &BTreeMap<String, DeviceName>,
    trigger_kind: &'static str,
    now_ms: i64,
    next: &mut dyn FnMut() -> Result<u64>,
) -> Result<StartedAudit> {
    if !(60_000..=3_600_000).contains(&req.window_ms) || !(60_000..=86_400_000).contains(&req.ttl_ms) || now_ms < 0 {
        return Err(Error::new("spot_audit_bounds"));
    }
    let day = utc_day(now_ms)?;
    // A pending pull past its expiry would otherwise keep its sensor busy (H5).
    expire_pending(conn, now_ms)?;
    let (device, label, eligible) = match target {
        Target::Random => {
            let eligible = eligible_sensors(conn, devices, req.max_heartbeat_age_ms, req.cooldown_ms, now_ms)?;
            let picked = select_sensor_with_rng(&eligible, next)?.ok_or(Error::new("spot_audit_no_eligible_sensor"))?;
            (picked.device, picked.label, eligible.len())
        }
        Target::Device(raw) => {
            target.validate()?;
            let label = devices.get(raw).map(|d| crate::agent_watch::display_name(&d.name, 64));
            (raw.clone(), label, 0)
        }
    };
    let audit_id = format!("audit-{:016x}", next()?);
    let digest = spud_proto::digest::sha256_hex(format!("{device}:{audit_id}").as_bytes());
    let pull_id = format!("pull-{}", digest.as_str().get(..16).unwrap_or("0"));
    let from_ms = now_ms.saturating_sub(req.window_ms).max(0);
    let expires_ms = now_ms.saturating_add(req.ttl_ms);
    let ticket = PullTicket {
        schema: PULL_TICKET_SCHEMA.to_owned(),
        device: device.clone(),
        request: BlackboxPullRequest {
            pull_id: pull_id.clone(),
            case_id: audit_id.clone(),
            from_ms,
            to_ms: now_ms,
            sources: req.sources.clone(),
            max_records: req.max_records,
            max_bytes: req.max_bytes,
            expires_ms: 0,
        },
        created_ms: now_ms,
        expires_ms,
        // The gateway's ticket check knows these two; the case id names the audit.
        origin: if trigger_kind == "quiet_day_auto" { "auto" } else { "manual" }.to_owned(),
    };
    ticket.validate()?;
    ensure_side_tables(conn)?;
    // Where the search for this pull's copies starts (record ids only grow).
    let anchor: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
    // H5: the pull row and the audit row commit together, in the pull's one transaction, before
    // the ticket is published; a busy sensor refuses here and nothing is written. Should the
    // ticket file then fail, both rows stand: `publish_pending` writes the ticket again, the
    // audit is settled and scanned as any other, and it counts as the day's audit.
    let summary = serde_json::json!({"anchor_record_id": anchor}).to_string();
    let ticket_path = enqueue_pull_with_hook(conn, &req.inbox_dir, &ticket, now_ms, &mut |tx| {
        ensure_audit_table(tx)?;
        tx.execute(
            "INSERT INTO agent_blackbox_audits(audit_id, pull_id, device, trigger_kind, utc_day, status, summary_json, created_ms) \
             VALUES(?1,?2,?3,?4,?5,'pending',?6,?7)",
            params![audit_id, pull_id, device, trigger_kind, day, summary, now_ms],
        )?;
        Ok(())
    })?;
    Ok(StartedAudit {
        audit_id,
        pull_id,
        device,
        trigger_kind: trigger_kind.to_owned(),
        utc_day: day,
        from_ms,
        to_ms: now_ms,
        expires_ms,
        ticket_path,
        label,
        eligible,
    })
}

/// Whether any audit (by hand or automatic) is recorded for `utc_day`. Reads only.
pub fn audit_recorded_on(conn: &Connection, utc_day: &str) -> Result<bool> {
    if !has_table(conn, "agent_blackbox_audits")? {
        return Ok(false);
    }
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM agent_blackbox_audits WHERE utc_day=?1)", [utc_day], |r| r.get(0))?)
}

/// The quiet-day trigger: `Ok(None)` when off, without confirmed quiet coverage, before the
/// configured UTC hour, when an audit is already recorded today, or when no sensor is eligible;
/// otherwise one `quiet_day_auto` spot audit of a sensor chosen at random.
pub fn maybe_quiet_day_audit(
    conn: &Connection,
    cfg: &QuietDayAuditConfig,
    devices: &BTreeMap<String, DeviceName>,
    coverage: DayAttackCoverage,
    now_ms: i64,
) -> Result<Option<StartedAudit>> {
    maybe_quiet_day_audit_with_rng(conn, cfg, devices, coverage, now_ms, &mut urandom_u64)
}

/// [`maybe_quiet_day_audit`] with the random words from `next` (tests).
pub fn maybe_quiet_day_audit_with_rng(
    conn: &Connection,
    cfg: &QuietDayAuditConfig,
    devices: &BTreeMap<String, DeviceName>,
    coverage: DayAttackCoverage,
    now_ms: i64,
    next: &mut dyn FnMut() -> Result<u64>,
) -> Result<Option<StartedAudit>> {
    if !cfg.enabled || coverage != DayAttackCoverage::Quiet || utc_hour(now_ms) < cfg.trigger_after_utc_hour {
        return Ok(None);
    }
    if audit_recorded_on(conn, &utc_day(now_ms)?)? {
        return Ok(None);
    }
    // A pending pull past its expiry would otherwise keep its sensor out of the choice (H5).
    expire_pending(conn, now_ms)?;
    let req = cfg.request();
    let eligible = eligible_sensors(conn, devices, req.max_heartbeat_age_ms, req.cooldown_ms, now_ms)?;
    let Some(chosen) = select_sensor_with_rng(&eligible, next)? else { return Ok(None) };
    match start_audit(conn, &req, &Target::Device(chosen.device), devices, "quiet_day_auto", now_ms, next) {
        Ok(started) => Ok(Some(started)),
        // H5: the sensor became busy between the look and the ask; the next tick tries again.
        Err(e) if e.code() == "pull_busy" => Ok(None),
        Err(e) => Err(e),
    }
}

fn severity_rank(s: &str) -> Option<u8> {
    match s {
        "low" => Some(0),
        "medium" => Some(1),
        "high" => Some(2),
        "critical" => Some(3),
        _ => None,
    }
}

/// A negative result is conclusive only after a complete, readable day scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayAttackCoverage {
    Quiet,
    AttackDetected,
    Unknown { reason: &'static str },
}

/// Classify real alerts created within the manager's UTC day. Read one extra row
/// to distinguish a full scan from a truncated one. No event text leaves this check.
pub fn had_attack_on_utc_day(events_conn: &Connection, utc_day: &str, min_severity: &str) -> Result<DayAttackCoverage> {
    use DayAttackCoverage::{AttackDetected, Quiet, Unknown};
    use spud_store::rusqlite::types::ValueRef;
    let floor = match min_severity {
        "medium" | "high" | "critical" => severity_rank(min_severity).unwrap_or(1),
        _ => return Err(Error::new("attack_min_severity")),
    };
    let (start_ms, end_ms) = utc_day_bounds(utc_day)?;
    if !has_table(events_conn, "events")? {
        return Err(Error::new("events_table_missing"));
    }
    let mut st = events_conn.prepare("SELECT body FROM events WHERE created>=?1 AND created<?2 LIMIT ?3")?;
    let mut rows = st.query(params![start_ms as f64 / 1000.0, end_ms as f64 / 1000.0, MAX_DAY_EVENTS + 1])?;
    let mut scanned = 0;
    let malformed = Unknown { reason: "malformed_event_body" };
    while let Some(row) = rows.next()? {
        if scanned == MAX_DAY_EVENTS {
            return Ok(Unknown { reason: "event_scan_limit_exceeded" });
        }
        scanned += 1;
        let ValueRef::Text(bytes) = row.get_ref(0)? else { return Ok(malformed) };
        let Ok(Value::Object(event)) = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::EVENT) else {
            return Ok(malformed);
        };
        match event.get("test_event") {
            Some(Value::Bool(true)) => continue,
            Some(Value::Bool(false)) | None => {}
            _ => return Ok(malformed),
        }
        let own = |key: &str| {
            event.get(key).and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("sg-blackbox-spot-audit-") || s.starts_with("sg-blackbox-audit-"))
        };
        if own("signature_id") || own("event_id") {
            continue;
        }
        // A queue item can be a non-alert. Never treat a broken alert as one.
        if !event.contains_key("detector_severity")
            && !["signature_id", "signature", "detector_severity_raw", "rule", "alert", "severity"]
                .iter().any(|key| event.contains_key(*key))
            && !["kind", "type", "event_type"].iter().any(|key| event.get(*key).and_then(Value::as_str) == Some("alert"))
        {
            if event.get("event_id").and_then(Value::as_str).is_some_and(|id| !id.is_empty()) {
                continue;
            }
            return Ok(malformed);
        }
        let Some(rank) = event.get("detector_severity").and_then(Value::as_str).and_then(severity_rank) else {
            return Ok(Unknown { reason: "unreadable_alert_severity" });
        };
        if rank >= floor {
            return Ok(AttackDetected);
        }
    }
    Ok(Quiet)
}

// ----- 4. Settling audits: the chain check and the scan -----

/// One finding of the scan, as stored and alerted on.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct AuditFinding {
    /// `bb_native_alert` (layer A) or one of the `bb_hunt_*` rules (layer B).
    pub rule: String,
    /// What matched, without secrets: a native code and port, a marker name, a cut path.
    pub detail: String,
    /// Records that matched it.
    pub hits: u32,
    /// The first matching record's original event id.
    pub event_id: String,
    pub observed_ms: i64,
    /// On the typed rules' 0 to 15 scale.
    pub level: u8,
}

/// The alert a settled audit raises when it found something or its record did not hold up.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct AuditFindingAlert {
    /// [`FINDING_SIGNATURE`] or [`ANOMALY_SIGNATURE`].
    pub signature_id: String,
    pub severity: String,
    pub level: u8,
    pub audit_id: String,
    pub pull_id: String,
    pub device: String,
    pub trigger_kind: String,
    /// `findings`, `anomaly`, `refused` or `expired`.
    pub status: String,
    pub chain_ok: bool,
    pub findings_count: u32,
    /// The distinct rules (and chain problems) behind it, sorted.
    pub rules: Vec<String>,
    pub reason: Option<String>,
    pub description: String,
    pub observed_ms: i64,
}

/// What [`verify_audit_chain`] is told about one pull.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullWindow {
    pub pull_id: String,
    pub device: String,
    pub from_ms: i64,
    pub to_ms: i64,
    /// When the pull ended (the manager's clock).
    pub settled_ms: i64,
    pub shipped_records: i64,
    /// Pulled copies found for this pull.
    pub copies_found: u64,
    /// Of those, copies whose sensor said it could not verify the original (`original_verified`
    /// false).
    pub copies_unverified: u64,
}

/// The outcome of the chain check.
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainCheck {
    pub ok: bool,
    /// `seq_regression`, `epoch_changed`, `checkpoints_truncated`, `blackbox_loss`,
    /// `blackbox_local_clear`, `copies_missing`, `copies_incomplete`, `copy_unverified`,
    /// `shipped_empty_with_activity`.
    pub problems: Vec<String>,
    /// Facts that are not anomalies (none at present; kept for the summary's shape).
    pub notes: Vec<String>,
    pub checkpoints: u32,
}

/// The box record around one pull. Problems (each makes `ok` false):
/// - among the checkpoints from the one before the window to the pull's end: a sequence step
///   back within one box epoch (`seq_regression`) or any change of epoch (`epoch_changed`: the
///   box was wiped or rebuilt between two checkpoints); more than [`MAX_CHAIN_CHECKPOINTS`] in
///   the window (`checkpoints_truncated`; the newest is compared all the same);
/// - a loss or local clear reported since the checkpoint before the window (or since the window
///   began, without one);
/// - copies: none found when the sensor said it shipped some (`copies_missing`), fewer than it
///   said (up to a pull's record bound, `copies_incomplete`), or one the sensor could not verify
///   (`copy_unverified`);
/// - nothing shipped while two checkpoints of one epoch show the box sequence advancing with its
///   newest record inside the window (`shipped_empty_with_activity`).
pub fn verify_audit_chain(conn: &Connection, window: &PullWindow) -> Result<ChainCheck> {
    let mut problems: BTreeSet<&'static str> = BTreeSet::new();
    let notes: BTreeSet<&'static str> = BTreeSet::new();
    let mut checkpoints = 0u32;
    let mut base_record: Option<i64> = None;
    let mut activity = false;
    let mut truncated = false;
    if has_table(conn, "agent_blackbox_checkpoints")? {
        type Point = (i64, String, i64, Option<i64>);
        let point = |r: &spud_store::rusqlite::Row<'_>| -> spud_store::rusqlite::Result<Point> {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        };
        let base: Option<Point> = conn
            .query_row(
                "SELECT record_id, box_epoch, seq, newest_ms FROM agent_blackbox_checkpoints WHERE device=?1 AND received_ms<=?2 \
                 ORDER BY received_ms DESC, id DESC LIMIT 1",
                params![window.device, window.from_ms],
                point,
            )
            .optional()?;
        let mut prev: Option<(String, i64, Option<i64>)> = None;
        if let Some((record_id, epoch, seq, newest)) = base {
            base_record = Some(record_id);
            prev = Some((epoch, seq, newest));
            checkpoints = 1;
        }
        let mut step = |prev: &mut Option<(String, i64, Option<i64>)>, epoch: String, seq: i64, newest: Option<i64>| {
            if let Some((pe, ps, _)) = prev.as_ref() {
                if *pe != epoch {
                    problems.insert("epoch_changed");
                } else if seq < *ps {
                    problems.insert("seq_regression");
                } else if seq > *ps && newest.is_some_and(|t| (window.from_ms..=window.to_ms).contains(&t)) {
                    activity = true;
                }
            }
            *prev = Some((epoch, seq, newest));
        };
        let mut in_window = 0i64;
        {
            let mut st = conn.prepare(
                "SELECT record_id, box_epoch, seq, newest_ms FROM agent_blackbox_checkpoints \
                 WHERE device=?1 AND received_ms>?2 AND received_ms<=?3 ORDER BY received_ms, id LIMIT ?4",
            )?;
            let rows = st.query_map(params![window.device, window.from_ms, window.settled_ms, MAX_CHAIN_CHECKPOINTS + 1], point)?;
            for row in rows {
                let (_, epoch, seq, newest) = row?;
                in_window += 1;
                if in_window > MAX_CHAIN_CHECKPOINTS {
                    break;
                }
                checkpoints = checkpoints.saturating_add(1);
                step(&mut prev, epoch, seq, newest);
            }
        }
        if in_window > MAX_CHAIN_CHECKPOINTS {
            // A flood of checkpoints must not hide a step back past the ones compared.
            truncated = true;
            let newest: Option<Point> = conn
                .query_row(
                    "SELECT record_id, box_epoch, seq, newest_ms FROM agent_blackbox_checkpoints \
                     WHERE device=?1 AND received_ms>?2 AND received_ms<=?3 ORDER BY received_ms DESC, id DESC LIMIT 1",
                    params![window.device, window.from_ms, window.settled_ms],
                    point,
                )
                .optional()?;
            if let Some((_, epoch, seq, newest_ms)) = newest {
                step(&mut prev, epoch, seq, newest_ms);
            }
        }
    }
    if truncated {
        problems.insert("checkpoints_truncated");
    }
    let newest: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
    let low = base_record.unwrap_or(0).max(newest.saturating_sub(MAX_CHAIN_SCAN_IDS));
    let since_s = if base_record.is_some() { f64::MIN } else { window.from_ms as f64 / 1000.0 };
    let mut st = conn.prepare(
        "SELECT record FROM agent_records WHERE id>?1 AND id<=?2 AND +device=?3 AND +source='blackbox' AND stored>=?4 \
         ORDER BY id LIMIT ?5",
    )?;
    let mut rows = st.query(params![low, newest, window.device, since_s, MAX_CHAIN_REPORTS])?;
    while let Some(row) = rows.next()? {
        let blob: Vec<u8> = row.get(0)?;
        let Ok(record) = crate::agent_feed::decode_record(&blob) else { continue };
        match record.body.get("data").and_then(|d| d.get("kind")).and_then(Value::as_str) {
            Some("blackbox_loss") => {
                problems.insert("blackbox_loss");
            }
            Some("blackbox_local_clear") => {
                problems.insert("blackbox_local_clear");
            }
            _ => {}
        }
    }
    let shipped = u64::try_from(window.shipped_records).unwrap_or(0);
    let expected = shipped.min(u64::try_from(MAX_PULL_RECORDS).unwrap_or(u64::MAX));
    if shipped > 0 && window.copies_found == 0 {
        problems.insert("copies_missing");
    } else if window.copies_found < expected {
        problems.insert("copies_incomplete");
    }
    if window.copies_unverified > 0 {
        problems.insert("copy_unverified");
    }
    if shipped == 0 && activity {
        problems.insert("shipped_empty_with_activity");
    }
    Ok(ChainCheck {
        ok: problems.is_empty(),
        problems: problems.into_iter().map(str::to_owned).collect(),
        notes: notes.into_iter().map(str::to_owned).collect(),
        checkpoints,
    })
}

/// One pulled copy, unwrapped.
#[derive(Clone, Debug)]
pub struct PulledCopy {
    pub source: String,
    pub event_id: String,
    pub observed_ms: i64,
    /// `alert` or `retain_only` (absent: `retain_only`). The sensor's own word: the box keeps
    /// only records it did not send as alerts, so this never spares a copy the hunt rules.
    pub route: String,
    /// Whether the sensor verified the original against its box segment (absent: `None`).
    pub original_verified: Option<bool>,
    pub original: Map,
}

/// The copy inside a stored `pull` record, or `None` for anything else. With `pull_id`, only a
/// copy of that pull. A copy whose original source is not one a pull may carry
/// ([`PULL_ALLOWED_SOURCES`]: the box keeps data-lane records only) is refused, and so counts as
/// not found.
pub fn unwrap_copy(blob: &[u8], pull_id: Option<&str>) -> Option<PulledCopy> {
    let record = crate::agent_feed::decode_record(blob).ok()?;
    let data = record.body.get("data")?.as_object()?;
    let text = |k: &str| data.get(k).and_then(Value::as_str);
    if text("kind") != Some("blackbox_pull_copy") {
        return None;
    }
    if let Some(want) = pull_id
        && text("pull_id") != Some(want)
    {
        return None;
    }
    let source = text("original_source").filter(|s| PULL_ALLOWED_SOURCES.contains(s))?;
    Some(PulledCopy {
        source: source.to_owned(),
        event_id: text("original_event_id")?.to_owned(),
        observed_ms: data.get("original_observed_ms").and_then(Value::as_i64)?,
        route: text("original_route").unwrap_or("retain_only").to_owned(),
        original_verified: data.get("original_verified").and_then(Value::as_bool),
        original: data.get("original")?.as_object()?.clone(),
    })
}

/// The pulled copies of `pull_id` from `device` only: those linked to it (B1), and those stored
/// after `anchor` (copies of originals an earlier pull already linked). At most
/// [`MAX_PULL_RECORDS`].
fn pulled_copies(conn: &Connection, pull_id: &str, device: &str, anchor: Option<i64>) -> Result<Vec<PulledCopy>> {
    let mut seen: BTreeSet<i64> = BTreeSet::new();
    let mut out = Vec::new();
    {
        let mut st = conn.prepare(
            "SELECT r.id, r.record FROM agent_blackbox_copies c JOIN agent_records r ON r.id = c.record_id \
             WHERE c.device = ?2 AND c.pull_id = ?1 AND r.device = ?2 ORDER BY r.id LIMIT ?3",
        )?;
        let mut rows = st.query(params![pull_id, device, MAX_PULL_RECORDS])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            if seen.insert(id)
                && let Some(copy) = unwrap_copy(&blob, None)
            {
                out.push(copy);
            }
        }
    }
    if let Some(low) = anchor {
        let newest: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
        let high = newest.min(low.saturating_add(MAX_COPY_SCAN_IDS));
        let mut st = conn.prepare(
            "SELECT id, record FROM agent_records WHERE id>?1 AND id<=?2 AND +device=?3 AND +source='pull' ORDER BY id LIMIT ?4",
        )?;
        let mut rows = st.query(params![low, high, device, MAX_PULL_RECORDS])?;
        while let Some(row) = rows.next()? {
            if out.len() >= usize::try_from(MAX_PULL_RECORDS).unwrap_or(8192) {
                break;
            }
            let id: i64 = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            if seen.insert(id)
                && let Some(copy) = unwrap_copy(&blob, Some(pull_id))
            {
                out.push(copy);
            }
        }
    }
    out.truncate(usize::try_from(MAX_PULL_RECORDS).unwrap_or(8192));
    Ok(out)
}

/// At most `max` bytes of `s`, cut at a character boundary.
fn prefix(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// A path as a finding may show it: `[A-Za-z0-9._/+-]` kept, anything else `_`, at most 96 bytes,
/// and nothing after a `=` (a path may carry a value someone typed).
fn shown_path(p: &str) -> String {
    let before = p.split('=').next().unwrap_or("");
    let cut = prefix(before, 96);
    cut.chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | '-') { c } else { '_' })
        .collect()
}

fn s<'a>(m: &'a Map, key: &str) -> Option<&'a str> {
    m.get(key).and_then(Value::as_str)
}

fn obj<'a>(m: &'a Map, key: &str) -> Option<&'a Map> {
    m.get(key).and_then(Value::as_object)
}

/// The program path an audit record names.
fn exec_path(o: &Map) -> Option<&str> {
    obj(o, "executable").and_then(|e| s(e, "path")).or_else(|| obj(o, "user_record").and_then(|u| s(u, "exe")))
}

/// One base64 character's value, or `None`.
fn base64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 (padded) to bytes, or `None` when it is not base64. Only whole groups of four
/// are read; `=` only at the end of the last one.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let (groups, rest) = bytes.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let count = groups.len();
    let mut out = Vec::with_capacity(count * 3);
    for (i, group) in groups.iter().enumerate() {
        let last = i + 1 == count;
        let pad = group.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut word = 0u32;
        for c in group.iter().take(4 - pad) {
            word = (word << 6) | base64_value(*c)?;
        }
        word <<= 6 * pad as u32;
        let three = [(word >> 16) as u8, (word >> 8) as u8, word as u8];
        out.extend_from_slice(three.get(..3 - pad)?);
    }
    Some(out)
}

/// Bytes as text, each run of bytes that are not UTF-8 as one U+FFFD (as the ingest side reads
/// a `BytesField` sent as base64).
fn lossy_text(raw: &[u8]) -> String {
    let mut text = String::new();
    let mut in_run = false;
    for chunk in raw.utf8_chunks() {
        if !chunk.valid().is_empty() {
            text.push_str(chunk.valid());
            in_run = false;
        }
        if !chunk.invalid().is_empty() && !in_run {
            text.push(char::REPLACEMENT_CHARACTER);
            in_run = true;
        }
    }
    text
}

/// The text of a field the sensor sends as a `BytesField` object (`{"value", "encoding",
/// "truncated", "bytes", "sha256"}`): `utf8` as it is, `base64` decoded with bad bytes as
/// U+FFFD, as `spud_ingest::agent_alert` reads it; a bare JSON string as it is. Bounded: at most
/// [`MAX_HUNT_TEXT`] bytes of text (base64 read as far as the matching whole groups of four).
/// `None` for anything else.
fn bytes_field_text(v: &Value) -> Option<Cow<'_, str>> {
    match v {
        Value::String(text) => Some(Cow::Borrowed(prefix(text, MAX_HUNT_TEXT))),
        Value::Object(field) => {
            let value = field.get("value").and_then(Value::as_str)?;
            match field.get("encoding").and_then(Value::as_str)? {
                "utf8" => Some(Cow::Borrowed(prefix(value, MAX_HUNT_TEXT))),
                "base64" => {
                    let part = prefix(value, MAX_BASE64_TEXT);
                    let text = lossy_text(&decode_base64(part)?);
                    Some(Cow::Owned(prefix(&text, MAX_HUNT_TEXT).to_owned()))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The record's command lines (`argv`, `proctitle_argv`, `user_cmd`), message or line, lower
/// case and bounded: what the hunt markers look at. Never stored or shown.
fn hunt_text(copy: &PulledCopy) -> String {
    let o = &copy.original;
    let mut text = String::new();
    let mut add = |part: &str| {
        if text.len() < MAX_HUNT_TEXT {
            text.push_str(prefix(part, MAX_HUNT_TEXT.saturating_sub(text.len())));
            text.push(' ');
        }
    };
    for key in ["argv", "proctitle_argv", "user_cmd"] {
        if let Some(args) = obj(o, key).and_then(|a| a.get("args")).and_then(Value::as_array) {
            for a in args.iter().filter_map(bytes_field_text) {
                add(&a);
            }
            add("\n");
        }
    }
    let message = obj(o, "claimed_fields").and_then(|c| c.get("MESSAGE")).or_else(|| o.get("MESSAGE"));
    if let Some(m) = message.and_then(bytes_field_text) {
        add(&m);
        add("\n");
    }
    if let Some(line) = o.get("line").and_then(bytes_field_text) {
        add(&line);
    }
    text.to_ascii_lowercase()
}

const TMP_DIRS: [&str; 3] = ["/tmp/", "/var/tmp/", "/dev/shm/"];
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "zsh", "ksh", "ash"];
const NETCATS: [&str; 5] = ["nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"];

/// The text cut into simple commands (at `|`, `;`, `&` and line ends), each as its words (runs
/// of anything but white space, quotes stripped), with whether the command came after a `|`.
fn commands(text: &str) -> Vec<(bool, Vec<&str>)> {
    let mut out = Vec::new();
    let mut piped = false;
    let mut rest = text;
    loop {
        let cut = rest.find(['|', ';', '&', '\n']);
        let (part, sep) = match cut {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..i + 1)),
            None => (rest, None),
        };
        let words: Vec<&str> = part
            .split_whitespace()
            .map(|w| w.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '(' | ')')))
            .filter(|w| !w.is_empty())
            .collect();
        if !words.is_empty() {
            out.push((piped, words));
        }
        match (cut, sep) {
            (Some(i), Some(sep)) => {
                // `||` is "or", not a pipe.
                let double = sep == "|" && rest.get(i + 1..i + 2) == Some("|");
                piped = sep == "|" && !double;
                rest = rest.get(i + if double { 2 } else { 1 }..).unwrap_or("");
            }
            _ => break,
        }
    }
    out
}

/// The program a word names (its last path part).
fn program(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The program a command runs and its words after it, past a leading `sudo`, `env`, `exec`,
/// `nohup` or `busybox` and a shell given `-c` (each with its own options).
fn invocation<'a, 'b>(words: &'b [&'a str]) -> (&'a str, &'b [&'a str]) {
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let p = program(w);
        let wrapper = matches!(p, "sudo" | "env" | "exec" | "nohup" | "busybox");
        let shell_c = SHELLS.contains(&p) && words.get(i + 1).is_some_and(|n| short_flag(n, 'c'));
        if wrapper || shell_c || (i > 0 && w.starts_with('-')) {
            i += 1;
        } else {
            break;
        }
    }
    (words.get(i).map_or("", |w| program(w)), words.get(i + 1..).unwrap_or(&[]))
}

/// A short option word (`-x`, `-abc`, not `--long`) that holds `flag`.
fn short_flag(word: &str, flag: char) -> bool {
    word.strip_prefix('-').is_some_and(|f| !f.starts_with('-') && f.chars().take_while(|c| c.is_ascii_alphabetic()).any(|c| c == flag))
}

/// A `chmod` mode that grants execute: symbolic with `+x`/`=x`, or octal with any odd digit.
fn grants_exec(mode: &str) -> bool {
    if (3..=4).contains(&mode.len()) && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return mode.bytes().rev().take(3).any(|b| (b - b'0') % 2 == 1);
    }
    mode.split(',').any(|clause| clause.split_once(['+', '=']).is_some_and(|(_, perms)| perms.contains('x')))
}

/// Command-line markers of download-and-run, reverse shells and encoded shells. White space,
/// quoting, full program paths and option order do not matter.
fn exec_marker(text: &str) -> Option<&'static str> {
    if text.contains("/dev/tcp/") || text.contains("/dev/udp/") {
        return Some("dev_tcp");
    }
    let cmds = commands(text);
    let fetch = cmds.iter().any(|(_, w)| matches!(invocation(w).0, "curl" | "wget"));
    // The piped command's program, past `sudo`, `env`, `exec` and their options, is a shell.
    let to_shell = |w: &[&str]| {
        w.iter()
            .find(|x| !x.starts_with('-') && !matches!(program(x), "sudo" | "env" | "exec" | "nohup" | "busybox"))
            .is_some_and(|x| SHELLS.contains(&program(x)))
    };
    if fetch && cmds.iter().any(|(piped, w)| *piped && to_shell(w)) {
        return Some("pipe_to_shell");
    }
    for (_, words) in &cmds {
        let (prog, args) = invocation(words);
        if NETCATS.contains(&prog)
            && args.iter().any(|a| short_flag(a, 'e') || short_flag(a, 'c') || matches!(*a, "--exec" | "--sh-exec" | "--lua-exec"))
        {
            return Some("netcat_exec");
        }
        if prog == "base64" && args.iter().any(|a| short_flag(a, 'd') || *a == "--decode") {
            return Some("base64_decode");
        }
        if prog == "mkfifo" {
            return Some("mkfifo");
        }
        if prog == "chmod"
            && args.iter().any(|a| grants_exec(a))
            && args.iter().any(|a| TMP_DIRS.iter().any(|d| a.starts_with(d)))
        {
            return Some("chmod_tmp");
        }
    }
    if text.contains("mkfifo") {
        return Some("mkfifo");
    }
    None
}

/// Markers of the defenses being stopped or blinded. White space, full program paths and
/// option order do not matter.
fn defense_marker(text: &str) -> Option<&'static str> {
    const MARKERS: [(&str, &str); 14] = [
        ("auditctl -e 0", "audit_disabled"),
        ("auditctl -d", "audit_rules_deleted"),
        ("setenforce 0", "selinux_permissive"),
        ("systemctl stop auditd", "auditd_stopped"),
        ("systemctl disable auditd", "auditd_disabled"),
        ("systemctl mask auditd", "auditd_masked"),
        ("systemctl stop spud", "sensor_stopped"),
        ("systemctl disable spud", "sensor_disabled"),
        ("systemctl mask spud", "sensor_masked"),
        ("pkill spud", "sensor_killed"),
        ("killall spud", "sensor_killed"),
        ("history -c", "history_cleared"),
        ("unset histfile", "history_disabled"),
        ("nft flush ruleset", "firewall_flushed"),
    ];
    for (_, words) in commands(text) {
        let (prog, args) = invocation(&words);
        // The command as one line of single spaces, from its program on.
        let line = std::iter::once(prog).chain(args.iter().copied()).collect::<Vec<_>>().join(" ");
        if let Some((_, name)) = MARKERS.iter().find(|(m, _)| line.starts_with(m)) {
            return Some(name);
        }
        if matches!(prog, "iptables" | "ip6tables" | "iptables-legacy" | "iptables-nft")
            && args.iter().any(|a| short_flag(a, 'f') || *a == "--flush")
        {
            return Some("firewall_flushed");
        }
        let logs = args.iter().any(|a| *a == "/var/log" || a.starts_with("/var/log/"));
        if logs && (prog == "shred" || (prog == "rm" && args.iter().any(|a| short_flag(a, 'r') || *a == "--recursive"))) {
            return Some("logs_removed");
        }
    }
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    MARKERS.iter().find(|(m, _)| flat.contains(m)).map(|(_, name)| *name)
}

/// The persistence target a path is, if any.
fn persistence_target(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or("");
    if name == "authorized_keys" || name == "authorized_keys2" {
        return Some("authorized_keys");
    }
    const TARGETS: [(&str, &str); 9] = [
        ("/etc/sudoers", "sudoers"),
        ("/etc/cron", "cron"),
        ("/var/spool/cron", "cron"),
        ("/etc/systemd/system/", "systemd_unit"),
        ("/etc/ld.so.preload", "ld_preload"),
        ("/etc/shadow", "shadow"),
        ("/etc/passwd", "passwd"),
        ("/root/.ssh/", "root_ssh"),
        ("/etc/rc.local", "rc_local"),
    ];
    TARGETS.iter().find(|(p, _)| path.starts_with(p)).map(|(_, n)| *n)
}

/// The full path of a file change: `root_path` joined with the relative `path` (a `BytesField`,
/// UTF-8 or base64 read with bad bytes as U+FFFD; `.` is the root itself). An empty or absolute
/// relative path is no path, as on the ingest side.
fn fim_path(o: &Map) -> Option<String> {
    if o.get("initial_baseline").and_then(Value::as_bool) != Some(false) || s(o, "change") == Some("baseline") {
        return None;
    }
    let root = s(o, "root_path").filter(|r| r.starts_with('/'))?;
    let rel = o.get("path").and_then(bytes_field_text)?;
    if rel == "." {
        return Some(root.to_owned());
    }
    if rel.is_empty() || rel.starts_with('/') {
        return None;
    }
    Some(format!("{}/{}", root.trim_end_matches('/'), rel))
}

/// Whether the record is one failed sign-in.
fn auth_failure(copy: &PulledCopy, text: &str) -> bool {
    const FAILED: [&str; 7] = [
        "failed password",
        "authentication failure",
        "invalid user",
        "failed su ",
        "incorrect password attempt",
        "maximum authentication attempts",
        "failed keyboard-interactive",
    ];
    let o = &copy.original;
    if FAILED.iter().any(|m| text.contains(m)) {
        return true;
    }
    if let Some(u) = obj(o, "user_record")
        && matches!(s(u, "res"), Some("failed" | "fail"))
    {
        let types: Vec<&str> = o.get("record_types").and_then(Value::as_array).map_or_else(Vec::new, |t| {
            t.iter().filter_map(Value::as_str).collect()
        });
        return types.iter().any(|t| matches!(*t, "USER_AUTH" | "USER_LOGIN" | "USER_ACCT" | "USER_ERR"));
    }
    s(o, "kind") == Some("product_login") && obj(o, "product_login").and_then(|p| s(p, "outcome")) == Some("failure")
}

/// Whether the record is a successful change to root by `su` or `sudo`.
fn root_success(text: &str) -> bool {
    text.contains("session opened for user root") || text.contains("user=root ; command=")
}

/// Layer B on one routine record: `(rule, detail, level)`.
fn hunt(copy: &PulledCopy, text: &str) -> Option<(&'static str, String, u8)> {
    let o = &copy.original;
    let kind = s(o, "kind");
    if copy.source == "defense" || matches!(kind, Some("blackbox_loss" | "blackbox_local_clear")) {
        let what = crate::agent_watch::display_token(kind.unwrap_or(copy.source.as_str()), 48);
        return Some(("bb_hunt_defense_signal", format!("report:{what}"), 10));
    }
    if let Some(marker) = defense_marker(text) {
        return Some(("bb_hunt_defense_signal", format!("marker:{marker}"), 10));
    }
    if let Some(exe) = exec_path(o)
        && TMP_DIRS.iter().any(|d| exe.starts_with(d))
    {
        return Some(("bb_hunt_suspicious_exec", format!("exec_from:{}", shown_path(exe)), 10));
    }
    if let Some(marker) = exec_marker(text) {
        return Some(("bb_hunt_suspicious_exec", format!("marker:{marker}"), 10));
    }
    if copy.source == "fim"
        && let Some(path) = fim_path(o)
        && let Some(target) = persistence_target(&path)
    {
        return Some(("bb_hunt_persistence_write", format!("{target}:{}", shown_path(&path)), 10));
    }
    if copy.source == "net" && kind == Some("net_listener_new") {
        let proto = s(o, "proto").map(|p| shown_path(prefix(p, 8))).unwrap_or_else(|| "?".into());
        let port = o.get("local_port").and_then(Value::as_i64).unwrap_or(-1);
        let wildcard = matches!(s(o, "local_ip"), Some("0.0.0.0" | "::"));
        return Some((
            "bb_hunt_unexpected_listener",
            format!("{proto}:{port}{}", if wildcard { ":any" } else { "" }),
            if wildcard { 10 } else { 5 },
        ));
    }
    None
}

/// Layer A: what the native typed-fact rules would have said, had the record been sent as an
/// alert. Only medium and above.
fn native(copy: &PulledCopy) -> Option<(&'static str, String, u8)> {
    use spud_ingest::agent_alert::{Asset, EVENT_SCHEMA, Projection, project};
    let doc = Value::Object(Map::from([
        ("schema".to_owned(), Value::from(EVENT_SCHEMA)),
        ("source".to_owned(), Value::from(copy.source.as_str())),
        ("event_id".to_owned(), Value::from(copy.event_id.as_str())),
        ("observed_ms".to_owned(), Value::from(copy.observed_ms)),
        ("route".to_owned(), Value::from("alert")),
        ("data".to_owned(), Value::Object(copy.original.clone())),
    ]));
    let asset = Asset { id: "000", name: "blackbox-spot-audit", manager: "spudd" };
    let Ok(Projection::Candidate(record)) = project(&asset, &doc) else { return None };
    let found = crate::agent_native::sensor_finding(&record)?;
    if found.level < 5 {
        return None;
    }
    let port = record
        .get("data")
        .and_then(|d| d.get("net"))
        .and_then(|n| n.get("remote_port").or_else(|| n.get("local_port")))
        .and_then(Value::as_i64);
    let detail = match port {
        Some(p) => format!("{}:{p}", found.code),
        None => found.code.to_owned(),
    };
    Some(("bb_native_alert", detail, found.level))
}

/// The scan of one audit's pulled copies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanOutcome {
    pub records_scanned: u64,
    pub findings: Vec<AuditFinding>,
    /// Findings noted past [`MAX_FINDINGS_PER_AUDIT`] (each note counted; not stored).
    pub dropped: u64,
    pub auth_failures: u32,
    pub alert_routed: u64,
}

/// Both layers over `copies`. The hunt rules (layer B) look at every copy: the box keeps only
/// records the sensor did not send as alerts, so a copy calling itself an alert is the sensor's
/// word alone and spares it nothing. The native rules (layer A) skip copies said to have been
/// sent as alerts (those are counted in `alert_routed`), and the sign-in count includes every
/// record of the window.
pub fn scan_copies(copies: &[PulledCopy]) -> ScanOutcome {
    let mut out = ScanOutcome::default();
    let mut found = Found::default();
    let mut root_ok = false;
    let mut first_failure: Option<(&str, i64)> = None;
    for copy in copies {
        out.records_scanned = out.records_scanned.saturating_add(1);
        let text = hunt_text(copy);
        if auth_failure(copy, &text) {
            out.auth_failures = out.auth_failures.saturating_add(1);
            first_failure.get_or_insert((copy.event_id.as_str(), copy.observed_ms));
        }
        root_ok |= root_success(&text);
        let alert = copy.route == "alert";
        if alert {
            out.alert_routed = out.alert_routed.saturating_add(1);
        }
        if let Some((rule, detail, level)) = hunt(copy, &text).or_else(|| if alert { None } else { native(copy) }) {
            found.note(rule, detail, level, &copy.event_id, copy.observed_ms, 1);
        }
    }
    if let Some((event_id, observed_ms)) = first_failure {
        if out.auth_failures >= AUTH_BURST_THRESHOLD {
            found.note("bb_hunt_auth_burst", "failed_auth".to_owned(), 10, event_id, observed_ms, out.auth_failures);
        }
        if root_ok && out.auth_failures >= 3 {
            found.note("bb_hunt_auth_burst", "root_after_failures".to_owned(), 10, event_id, observed_ms, 1);
        }
    }
    out.findings = found.kept.into_values().collect();
    out.dropped = found.dropped;
    out
}

/// A finding's detail as it may be stored and shown: `[A-Za-z0-9._/+:-]` kept, anything else
/// (controls, escapes, spaces, non-ASCII) `_`, at most [`MAX_DETAIL_BYTES`]; never empty.
fn clean_detail(detail: &str) -> String {
    let out: String = detail
        .chars()
        .take(MAX_DETAIL_BYTES)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | ':' | '-') { c } else { '_' })
        .collect();
    if out.is_empty() { "_".to_owned() } else { out }
}

/// Findings deduplicated by `(rule, detail)`, at most [`MAX_FINDINGS_PER_AUDIT`]; past that only a
/// count is kept, so memory stays bounded whatever a sensor sends.
#[derive(Default)]
struct Found {
    kept: BTreeMap<(&'static str, String), AuditFinding>,
    /// Notes of findings not kept (past the bound), counted, not stored.
    dropped: u64,
}

impl Found {
    fn note(&mut self, rule: &'static str, detail: String, level: u8, event_id: &str, observed_ms: i64, hits: u32) {
        let key = (rule, clean_detail(&detail));
        if let Some(f) = self.kept.get_mut(&key) {
            f.hits = f.hits.saturating_add(hits);
        } else if self.kept.len() < MAX_FINDINGS_PER_AUDIT {
            let finding = AuditFinding {
                rule: rule.to_owned(),
                detail: key.1.clone(),
                hits,
                event_id: shown_path(prefix(event_id, 128)),
                observed_ms,
                level,
            };
            self.kept.insert(key, finding);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

/// The stored summary: canonical JSON (sorted keys), at most [`MAX_SUMMARY_BYTES`]; findings are
/// left out from the end (and counted) until it fits.
fn summary_json(
    base: &serde_json::Map<String, serde_json::Value>,
    findings: &[AuditFinding],
) -> String {
    let mut kept = findings.len();
    loop {
        let mut m = base.clone();
        let shown = findings.get(..kept).unwrap_or(&[]);
        m.insert("findings".into(), serde_json::to_value(shown).unwrap_or(serde_json::Value::Null));
        m.insert("findings_not_shown".into(), serde_json::Value::from((findings.len() - kept) as u64));
        let text = serde_json::Value::Object(m).to_string();
        if text.len() <= MAX_SUMMARY_BYTES || kept == 0 {
            return if text.len() <= MAX_SUMMARY_BYTES {
                text
            } else {
                serde_json::json!({"schema": "spudguard.blackbox.audit_summary.v1", "summary_too_large": true}).to_string()
            };
        }
        kept -= 1;
    }
}

/// One pending audit whose pull has ended.
struct Settling {
    audit_id: String,
    pull_id: String,
    device: String,
    trigger_kind: String,
    anchor: Option<i64>,
    pull_state: Option<String>,
    pull_reason: Option<String>,
    shipped_records: i64,
    truncated: bool,
    from_ms: i64,
    to_ms: i64,
    settled_ms: i64,
}

/// [`reconcile_audits_in`] without a pull inbox.
pub fn reconcile_audits(conn: &Connection, now_ms: i64) -> Result<Vec<AuditFindingAlert>> {
    reconcile_audits_in(conn, None, now_ms)
}

/// Settle up to [`MAX_AUDITS_PER_RECONCILE`] pending audits whose pull has ended (`completed`,
/// `refused`, `expired`; or whose pull row is gone a day later), and return the alerts they
/// raise. With `inbox_dir`, the settled pull's ticket file is removed if still there (as
/// [`super::reconcile_results`] does for its own inbox). No-op without the audits table.
pub fn reconcile_audits_in(conn: &Connection, inbox_dir: Option<&Path>, now_ms: i64) -> Result<Vec<AuditFindingAlert>> {
    if !has_table(conn, "agent_blackbox_audits")? || !has_table(conn, "agent_blackbox_pulls")? {
        return Ok(Vec::new());
    }
    let due: Vec<Settling> = {
        let mut st = conn.prepare(
            "SELECT a.audit_id, a.pull_id, a.device, a.trigger_kind, a.summary_json, p.state, p.reason, \
                    coalesce(p.shipped_records,0), coalesce(p.truncated,0), coalesce(p.from_ms,0), coalesce(p.to_ms,0), \
                    coalesce(p.updated_ms, ?1) \
             FROM agent_blackbox_audits a LEFT JOIN agent_blackbox_pulls p ON p.pull_id = a.pull_id \
             WHERE a.status='pending' AND (p.state IN ('completed','refused','expired') \
                   OR (p.pull_id IS NULL AND a.created_ms < ?1 - ?2)) \
             ORDER BY a.created_ms LIMIT ?3",
        )?;
        let rows = st.query_map(params![now_ms, ORPHAN_AFTER_MS, MAX_AUDITS_PER_RECONCILE], |r| {
            let summary: Option<String> = r.get(4)?;
            let anchor = summary
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("anchor_record_id").and_then(serde_json::Value::as_i64));
            Ok(Settling {
                audit_id: r.get(0)?,
                pull_id: r.get(1)?,
                device: r.get(2)?,
                trigger_kind: r.get(3)?,
                anchor,
                pull_state: r.get(5)?,
                pull_reason: r.get(6)?,
                shipped_records: r.get(7)?,
                truncated: r.get::<_, i64>(8)? != 0,
                from_ms: r.get(9)?,
                to_ms: r.get(10)?,
                settled_ms: r.get(11)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let mut alerts = Vec::new();
    for a in due {
        let alert = match a.pull_state.as_deref() {
            Some("completed") => settle_completed(conn, &a, now_ms)?,
            state => settle_unanswered(conn, &a, state, now_ms)?,
        };
        if let Some(dir) = inbox_dir {
            super::remove_matching_ticket(dir, &a.device, &a.pull_id);
        }
        alerts.extend(alert);
    }
    Ok(alerts)
}

fn settle_unanswered(conn: &Connection, a: &Settling, state: Option<&str>, now_ms: i64) -> Result<Option<AuditFindingAlert>> {
    let status = if state == Some("refused") { "refused" } else { "expired" };
    let reason = match state {
        None => "pull_missing".to_owned(),
        Some(_) => a
            .pull_reason
            .as_deref()
            .map(|r| crate::agent_watch::display_token(r, 64))
            .unwrap_or_else(|| status.to_owned()),
    };
    let summary = serde_json::json!({
        "schema": "spudguard.blackbox.audit_summary.v1", "audit_id": a.audit_id, "pull_id": a.pull_id,
        "device": a.device, "status": status, "chain_ok": false, "reason": reason, "findings": [],
    })
    .to_string();
    let changed = conn.execute(
        "UPDATE agent_blackbox_audits SET status=?2, chain_ok=0, reason=?3, summary_json=?4, completed_ms=?5 \
         WHERE audit_id=?1 AND status='pending'",
        params![a.audit_id, status, reason, summary, now_ms],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    Ok(Some(AuditFindingAlert {
        signature_id: ANOMALY_SIGNATURE.to_owned(),
        severity: "high".to_owned(),
        level: 10,
        audit_id: a.audit_id.clone(),
        pull_id: a.pull_id.clone(),
        device: a.device.clone(),
        trigger_kind: a.trigger_kind.clone(),
        status: status.to_owned(),
        chain_ok: false,
        findings_count: 0,
        rules: vec![format!("pull_{status}")],
        reason: Some(reason),
        description: "The sensor did not answer its black-box spot audit.".to_owned(),
        observed_ms: now_ms,
    }))
}

fn settle_completed(conn: &Connection, a: &Settling, now_ms: i64) -> Result<Option<AuditFindingAlert>> {
    let copies = pulled_copies(conn, &a.pull_id, &a.device, a.anchor)?;
    let window = PullWindow {
        pull_id: a.pull_id.clone(),
        device: a.device.clone(),
        from_ms: a.from_ms,
        to_ms: a.to_ms,
        settled_ms: a.settled_ms,
        shipped_records: a.shipped_records,
        copies_found: copies.len() as u64,
        copies_unverified: copies.iter().filter(|c| c.original_verified == Some(false)).count() as u64,
    };
    let chain = verify_audit_chain(conn, &window)?;
    let scan = scan_copies(&copies);
    let findings_count = u32::try_from(scan.findings.len()).unwrap_or(u32::MAX);
    let status = if !chain.ok {
        "anomaly"
    } else if findings_count > 0 {
        "findings"
    } else {
        "clean"
    };
    let mut base = serde_json::Map::new();
    for (k, v) in [
        ("schema", serde_json::json!("spudguard.blackbox.audit_summary.v1")),
        ("audit_id", serde_json::json!(a.audit_id)),
        ("pull_id", serde_json::json!(a.pull_id)),
        ("device", serde_json::json!(a.device)),
        ("status", serde_json::json!(status)),
        ("chain_ok", serde_json::json!(chain.ok)),
        ("chain_problems", serde_json::json!(chain.problems)),
        ("chain_notes", serde_json::json!(chain.notes)),
        ("checkpoints", serde_json::json!(chain.checkpoints)),
        ("records_scanned", serde_json::json!(scan.records_scanned)),
        ("alert_routed", serde_json::json!(scan.alert_routed)),
        ("shipped_records", serde_json::json!(a.shipped_records)),
        ("copies_found", serde_json::json!(window.copies_found)),
        ("truncated", serde_json::json!(a.truncated)),
        ("auth_failures", serde_json::json!(scan.auth_failures)),
        ("findings_dropped", serde_json::json!(scan.dropped)),
    ] {
        base.insert(k.to_owned(), v);
    }
    let summary = summary_json(&base, &scan.findings);
    let reason = (!chain.ok).then(|| chain.problems.join(","));
    let changed = conn.execute(
        "UPDATE agent_blackbox_audits SET status=?2, records_scanned=?3, findings_count=?4, chain_ok=?5, reason=?6, \
         summary_json=?7, completed_ms=?8 WHERE audit_id=?1 AND status='pending'",
        params![
            a.audit_id,
            status,
            i64::try_from(scan.records_scanned).unwrap_or(i64::MAX),
            i64::from(findings_count),
            i64::from(chain.ok),
            reason,
            summary,
            now_ms
        ],
    )?;
    if changed == 0 || status == "clean" {
        return Ok(None);
    }
    let mut rules: BTreeSet<String> = scan.findings.iter().map(|f| f.rule.clone()).collect();
    rules.extend(chain.problems.iter().cloned());
    let (signature, description) = if chain.ok {
        (FINDING_SIGNATURE, "A black-box spot audit found signs of compromise kept only in the box.")
    } else {
        (ANOMALY_SIGNATURE, "A black-box spot audit found the box record did not hold up.")
    };
    Ok(Some(AuditFindingAlert {
        signature_id: signature.to_owned(),
        severity: "high".to_owned(),
        level: 10,
        audit_id: a.audit_id.clone(),
        pull_id: a.pull_id.clone(),
        device: a.device.clone(),
        trigger_kind: a.trigger_kind.clone(),
        status: status.to_owned(),
        chain_ok: chain.ok,
        findings_count,
        rules: rules.into_iter().collect(),
        reason,
        description: description.to_owned(),
        observed_ms: now_ms,
    }))
}

#[cfg(test)]
#[path = "blackbox_audit_tests.rs"]
mod tests;
