//! The daily brief: what happened on one UTC day, and what (if anything) needs a person.
//!
//! **It only reads.** Every number comes from what the manager already stores or counts: the
//! day counts of closing and actions, the action and closing ledgers, the agent evidence store
//! (records, decisions, routine matches, announcement marks, ageing days), the hot queue and the
//! archive (cases from the alert file), the case catalog, the current health record, and the
//! manager's own day log ([`crate::brief_days`]) for what no store keeps per day. It changes no
//! decision, closes nothing, acts on nothing, deletes no evidence and resets no counter.
//!
//! **How it reads.** Each store is opened read-only (never created, never migrated), one read
//! transaction at a time, held at most [`HOLD`] and waiting at most [`WAIT`] for a lock; a busy
//! store is tried again a few times, then that part of the brief says "not available". The
//! manager's own writer waits three seconds, so a read this short never makes it give up. The
//! agent evidence store is read as `spudd agent-decisions` reads it (no side file is created).
//!
//! **A number that cannot be read is `null` and listed in `not_available`**, never zero.
//!
//! **Day counts.** Records and decisions of a day, the gap records by reason, and the high and
//! critical cases with their machines come from the counts the manager keeps while things happen
//! ([`crate::day_counts`]): small tables, read in well under the hold whatever the stores' size,
//! and exact for the day even when part of it is already sealed. `day_counts` in the brief says how
//! they covered the day (`whole`, `part` from `counted_from`, or `none`). A day this manager did not
//! count whole (it was upgraded or started that day, or an older build ran) falls back to counting
//! the rows still in the stores, as before: when sealing has already reached into that day the
//! count is marked `partial` ("at least"), and a store too large to count within the hold gives
//! "not available". The text form says so in one plain line.
//!
//! **Text from machines.** A rule's plain name is ours (`spud_detect::rule_label` or the
//! built-in rule set's label); a machine's name comes from the site file and is reduced again.
//! An account, a path, a command, a source name or a rule description from an alert never
//! enters the brief: sources are mapped to fixed words, rules of the alert file are named by
//! our label or by their number only. The text form ([`render_text`]) holds only fixed words,
//! numbers, our codes and the site's names, in at most [`MAX_TEXT_LINES`] lines.
//!
//! **Sensors with a fault** (`sensor_faults`): from the current health record, one entry per named
//! sensor with a latched fault, at most [`MAX_FAULT_LINES`], then a count of the rest; the
//! condition is a fixed code shown in fixed words ([`condition_words`]). It is "now", like the
//! reviewer's state, and not counted under "needs a person". A sensor whose every latched
//! condition an announced restart explains ([`crate::announce_restart`], `fault_restart` in
//! health) is not among them: it is listed under `sensor_faults.restarted_as_announced`, with the
//! start of the announced window, and not counted in `count`.
//!
//! **The machines of the high and critical count** (`needs_a_person.high_cases.machines`): every
//! high or critical case or would-be case of the day counted by the machine it was on (the site's
//! name for it, "a machine the site does not name", or "no machine named" for an alert that names
//! none), most first, at most [`MAX_MACHINES`], then `machines_more` machines with
//! `machines_more_cases` between them. The text form says them on the count's own line. Absent
//! when the count itself could not be read.
//!
//! **Sensors held back on purpose** (`held_sensors`): machines the site file marks `held` with a
//! fixed-form reason (its sensor is stopped or not installed on purpose), from the day log and the
//! site file. They are not counted as silent or never delivered under "needs a person"; they are
//! listed on their own line, with whether one delivered that day anyway (then it is no longer held
//! in fact). Absent when no machine is held.
//!
//! **Sensor ids that do not match** (`sensor_ids`): from the current health record, counts only:
//! held ids that never delivered while sensors deliver under ids the site file does not name (an
//! id may be mistyped), and unnamed sensors silent past the limit. Absent when neither holds.
//!
//! **Rules not seeing everything** (`rules_not_seeing_everything`): from the current health
//! record, the rules either rule engine says are losing history keys (`history_key_losses`): a
//! rule that ran out of room for what it counts may miss a repeat. Each by number and plain name.
//! Absent when none is.
//!
//! **The network sensor** (`network_sensor`): from the current health record, when the network
//! sensor's own status record says `blind` or `faulted`, or is older than three of its intervals
//! (`dead`). Absent otherwise.
//!
//! **Gaps reported by sensors** (`what_happened.sensor_gaps`): the `gap` records stored that day
//! (a sensor's own word that it did not see something), per sensor named by the site file, by
//! reason. The reason is read from each stored record and shown only as one of the fixed words of
//! [`GAP_REASONS`] (the sensor's own fixed reason codes); anything else is "another reason". At
//! most [`MAX_GAP_SENSORS`] sensors with at most [`MAX_GAP_REASONS`] reasons each, then counts of
//! the rest; machines the site does not name are counted, never named. Read from the rows still
//! in the evidence store, like the day's records (`partial` when sealing reached into the day);
//! at most [`MAX_GAP_DECODES`] records are read for their reason, the rest of the day's are
//! counted as "reason not read". Nothing new is kept for it: the store already holds the records.
//!
//! **Written by itself** ([`Writer`]): once a day, after the UTC day has ended and outside the
//! pressure pause, upkeep starts one background thread that writes yesterday's brief to
//! `briefs/YYYY-MM-DD.json` and `.txt` (owner-only, atomically, the `.json` last). Reading
//! alerts never waits for it. Days missed while the manager was down are written when it comes
//! back, oldest first, for at most [`CATCH_UP_DAYS`] days and never before the day log began.
//! The newest [`KEEP_BRIEFS`] days are kept; older brief files are removed (only files whose
//! names are a date and `.json` or `.txt`). A failure is counted in health and tried again
//! after [`RETRY_SECONDS`].
//!
//! **Written again after an upgrade** (review of 2026-11-27). The daily phone message is made
//! from yesterday's stored brief, so a manager upgraded after midnight would send a message
//! computed by the old build. Each brief records the build that wrote it (`written_by`, the
//! running program's short digest; a brief of an older build has none, and then the last build
//! its day log saw start that day stands for it). When yesterday's stored brief was written by
//! another build than the one running, it is written again once, in the background: the earlier
//! files are kept beside it as `YYYY-MM-DD.by-<build>.json` and `.txt`, names every reader of
//! briefs ignores, pruned with their day. At most once per day per build; health says what was
//! done (`brief.writer.written_again`).
//!
//! **Never replaced by a less complete brief** (2026-11-28). Writing a day again builds the
//! candidate first and stores it only when it is at least as complete as the stored brief
//! ([`at_least_as_complete`] over [`brief_gaps`]); otherwise the stored brief stays and the
//! candidate is kept beside it under the running build's name (`brief.writer.rejected_rewrites`).
//! Yesterday's stored brief that could not count everything is built again at most
//! [`IMPROVE_TRIES`] times a day, [`IMPROVE_GAP_SECONDS`] apart, never while standing back, and
//! replaced only by one strictly more complete ([`more_complete`]; `brief.writer.improve`).
// Reading a JSON value by key (`value["key"]`) gives `null` for anything missing and never
// panics; every write goes through `put` or `insert`. The crate-wide indexing lint cannot tell
// the two apart, so it is allowed here for reads of `serde_json::Value` only.
#![allow(clippy::indexing_slicing)]
use crate::{
    Error, Result,
    brief_days::{self, DayLog, date, day_of},
    day_counts::{Cover, Kind},
    site::SiteConfig,
};
use serde_json::{Value as Json, json};
use spud_cases::deadline::{Deadline, install_progress};
use spud_store::{
    DbPath, OpenOptions, open_ro,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

/// The brief's schema name.
pub const SCHEMA: &str = "spudguard.daily-brief.v1";
/// Where briefs are written, in the state directory.
pub const BRIEFS_DIR: &str = "briefs";
/// Days of briefs kept.
pub const KEEP_BRIEFS: usize = 90;
/// Missed days written after the manager comes back.
pub const CATCH_UP_DAYS: i64 = 7;
/// Cases and rules listed by name.
pub const MAX_LISTED: usize = 10;
/// Lines of the text form.
pub const MAX_TEXT_LINES: usize = 60;
/// Rules named in the text form (the JSON names [`MAX_LISTED`]).
const TEXT_RULES: usize = 5;
/// Largest brief file read back (the day before, the digest).
pub const MAX_BRIEF_BYTES: u64 = 256 * 1024;
/// Seconds into a day after which yesterday's brief is written even while the manager stands
/// back for host pressure.
pub const LATE_SECONDS: f64 = 6.0 * 3_600.0;
/// Seconds before a brief that failed is tried again.
pub const RETRY_SECONDS: f64 = 300.0;
/// Longest a read transaction is held.
pub const HOLD: Duration = Duration::from_secs(1);
/// A shorter hold set by a test (0: [`HOLD`]). Never longer than [`HOLD`].
static TEST_HOLD_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// For tests only: hold each read at most `ms` milliseconds (never more than [`HOLD`]), so a test
/// can show with a store of test size what a store too large to count in [`HOLD`] gives.
#[doc(hidden)]
pub fn testing_shorter_hold(ms: u64) {
    TEST_HOLD_MS.store(ms, std::sync::atomic::Ordering::SeqCst);
}

fn hold() -> Duration {
    match TEST_HOLD_MS.load(std::sync::atomic::Ordering::SeqCst) {
        0 => HOLD,
        ms => Duration::from_millis(ms).min(HOLD),
    }
}
/// Longest wait for a lock.
pub const WAIT: Duration = Duration::from_millis(200);
const READ_ATTEMPTS: u32 = 5;
/// Rows of one day ever looked at by one query (a bound, far above a day's records).
const MAX_DAY_ROWS: i64 = 5_000_000;
/// How far a row's time may run against its key's order before a day's range misses it.
const ORDER_MARGIN: f64 = 3600.0;
/// Level from which a case is high (the alert file's mapping; 13 is critical).
const HIGH_LEVEL: i64 = 10;
const CRITICAL_LEVEL: i64 = 13;

const QUEUE: &str = "shadow-queue.sqlite";
const ARCHIVE: &str = "shadow-archive.sqlite";
const CATALOG: &str = "archive-segments/catalog.sqlite";
const HEALTH: &str = "health.json";

/// A store's fill (thousandths) from which it is near its limit, whatever its trend.
pub const STORE_NEAR_LIMIT_PERMILLE: u64 = 950;
/// How much a store past its mark must have risen over [`STORE_TREND_DAYS`] to be heading for its
/// limit (thousandths: two points).
pub const STORE_RISE_PERMILLE: u64 = 20;
/// Days before the brief's day its trend is read over.
pub const STORE_TREND_DAYS: i64 = 3;

/// Kinds of "needs a person", in the order they are shown, with their fixed words.
pub const NEED_KINDS: [(&str, &str); 8] = [
    ("high_cases", "High or critical cases nothing would close"),
    ("silent_devices", "Devices silent or never delivered"),
    ("failing_sources", "Devices with a failing source"),
    ("stores_filling", "Stores filling towards their limit"),
    ("steps_failing", "Housekeeping steps failing"),
    ("announcement_mismatches", "Announced changes that did not match"),
    ("lasting_errors", "Errors that lasted more than one check"),
    ("stall_messages", "Stall checker messages"),
];

/// Sensors with a latched fault listed by name, in the JSON and the text alike; the rest are counted.
pub const MAX_FAULT_LINES: usize = 8;
/// Health entries looked at for faults (the manager names at most 64 devices).
const MAX_FAULT_DEVICES: usize = 256;

/// A sensor's latched-condition code ([`crate::agent_watch::LATCH_CODES`]) in fixed plain words.
/// Anything else, whatever its text, is "another condition".
pub fn condition_words(code: &str) -> &'static str {
    match code {
        "audit_incomplete" => "audit records incomplete",
        "audit_retirement_incomplete" => "audit clean-up incomplete",
        "fim_loss" => "file-change records lost",
        "fim_reader" => "the root reader for protected folders stopped working",
        "health_incomplete" => "health reports incomplete",
        "journal_loss" => "journal records lost",
        "scheduling_clock_uncertain" => "clock uncertain",
        "source_incomplete" => "a source incomplete",
        "source_loss" => "a source lost records",
        "uplink_incomplete" => "sending to the manager incomplete",
        "unlisted" => "a condition not listed yet",
        _ => "another condition",
    }
}

/// The sensors with a latched fault in the current health record (`agent_devices`), as the brief
/// shows them: the machine's name from the site file, the condition's code (one of the sensor's
/// fixed codes, `other`, or `unlisted` when the sensor sent no list), since when (the condition's
/// first time on the sensor's clock, or else when this manager first saw the fault), and how often
/// it was seen. At most [`MAX_FAULT_LINES`] listed, the rest counted in `more`. Nothing from the
/// record other than these numbers and a code checked against the fixed list is kept. `None` when
/// the health record cannot be read.
fn sensor_faults(health: Option<&Json>, site: &SiteView, now: f64, day: i64) -> Option<Json> {
    let health = health?;
    let devices = &health["agent_devices"];
    if devices.is_null() {
        return Some(json!({"mode": "off"}));
    }
    let named = devices["named"].as_array()?;
    let mut listed = Vec::new();
    let mut count = 0u64;
    let mut restarted = Vec::new();
    let mut restarted_count = 0u64;
    // Sensors that lost file-change records and read the folders again, so nothing was missed:
    // from a sensor that says so (`fim_loss`, spud-agent e21b14e), a loss recovered since the
    // day began, and a flag whose every condition is `fim_loss` while the sensor counts no loss
    // it did not recover (the flag an older sensor build raised for every loss).
    let mut recovered = 0u64;
    let day_start_ms = day.saturating_mul(86_400_000);
    for device in named.iter().take(MAX_FAULT_DEVICES) {
        let h = &device["health"];
        let detail = &h["fault_detail"];
        let latched = h["fault_latched"] == true || detail["latched"].as_u64().is_some_and(|n| n > 0);
        let fim = &h["fim_loss"];
        let leftover = fim["latched_only_fim_loss"] == true && fim["unrecovered"].as_u64() == Some(0);
        let lately = fim["recovered_last_ms"].as_i64().is_some_and(|ms| ms >= day_start_ms);
        if (latched && leftover) || (lately && !latched) {
            recovered += 1;
        }
        if !latched || leftover {
            continue;
        }
        let machine =
            device["agent_id"].as_str().and_then(|id| site.name(id)).unwrap_or("a machine the site does not name");
        // Every latched condition explained by an announced restart: listed apart, not a fault.
        // A health record of an older build has no `fault_restart`: a fault, as before.
        let restart = &h["fault_restart"];
        let explained = restart["explained"].as_u64().filter(|n| (1..=256).contains(n));
        let announced_at =
            restart["announced_at"].as_f64().filter(|t| t.is_finite() && (0.0..=253_402_300_799.0).contains(t));
        if let (Some(explained), Some(0), Some(at)) = (explained, restart["not_explained"].as_u64(), announced_at) {
            restarted_count += 1;
            if restarted.len() < MAX_FAULT_LINES {
                restarted.push(json!({"machine": machine, "announced_at": at, "conditions": explained}));
            }
            continue;
        }
        count += 1;
        if listed.len() >= MAX_FAULT_LINES {
            continue;
        }
        let newest = detail["newest"].as_array().filter(|row| row.len() == 5);
        let code = newest
            .and_then(|row| row[0].as_str())
            .map(|c| crate::agent_watch::LATCH_CODES.iter().copied().find(|k| *k == c).unwrap_or("other"));
        let first_ms = newest.and_then(|row| row[1].as_i64()).filter(|ms| (0..=253_402_300_799_999).contains(ms));
        let seen = newest.and_then(|row| row[3].as_u64()).filter(|n| *n <= i64::MAX as u64);
        let manager_since =
            h["fault_latched_seconds"].as_u64().filter(|s| *s <= 100 * 365 * 86_400).map(|s| (now - s as f64).max(0.0));
        let (since, since_from) = match (first_ms, manager_since) {
            (Some(ms), _) => (Some(ms as f64 / 1000.0), Some("sensor")),
            (None, Some(at)) => (Some(at), Some("manager")),
            (None, None) => (None, None),
        };
        listed.push(json!({
            "machine": machine,
            "condition": code.unwrap_or("unlisted"),
            "since": since,
            "since_from": since_from,
            "times_seen": seen,
            "other_conditions": detail["more"].as_u64().filter(|n| *n <= 256).unwrap_or(0),
        }));
    }
    Some(json!({
        "count": count,
        "listed": listed,
        "more": count.saturating_sub(listed.len() as u64),
        "clears_after_quiet_seconds": crate::agent_watch::LATCH_RETIRE_QUIET_SECONDS,
        "recovered_file_change_losses": recovered,
        "restarted_as_announced": {
            "count": restarted_count,
            "listed": restarted,
            "more": restarted_count.saturating_sub(restarted.len() as u64),
        },
    }))
}

/// The reason codes a sensor records a gap with (`spud-agent`: its log reader, its system
/// journal reader and its file watch), each with the fixed words the brief shows for it.
pub const GAP_REASONS: [(&str, &str); 25] = [
    ("oversized_line_skipped", "an over-long log line skipped"),
    ("fim_reader_missing", "root reader for protected folders missing"),
    ("fim_reader_stale", "root reader's state too old"),
    ("fim_reader_refused", "root reader's state refused"),
    ("source_changed_or_truncated", "log file replaced or cut short"),
    ("checkpoint_bytes_changed", "log file rewritten under the reader"),
    ("rotated_files_skipped", "rotated log files skipped"),
    ("rotated_file_ended_in_partial_line", "rotated log file ended mid-line"),
    ("journal_vacuum", "system journal cleaned before it was read"),
    ("journal_cursor_missing", "place in the system journal lost"),
    ("journal_truncated", "system journal cut short"),
    ("journal_reader_restarted", "system journal reader restarted"),
    ("fim_watch_unresolvable", "watched folder could not be opened"),
    ("fim_watch_capacity", "too many folders to watch"),
    ("fim_watch_failed", "folder watch could not be set"),
    ("fim_watch_invalidated", "folder watch lost"),
    ("fim_dir_truncated", "folder too large to list"),
    ("fim_realtime_unavailable", "live file watching unavailable"),
    ("fim_path_too_long", "file path too long"),
    ("fim_dirty_overflow", "too many changes to check again"),
    ("fim_inotify_overflow", "file change queue overflowed"),
    ("fim_scan_truncated", "file scan stopped early"),
    ("fim_inventory_full", "file inventory full"),
    ("fim_inventory_evicted", "file inventory dropped entries"),
    ("fim_baseline_not_stored", "file baseline not kept"),
];
/// Sensors listed by name with their gaps; the rest are counted.
pub const MAX_GAP_SENSORS: usize = 8;
/// Reasons listed per sensor; the rest are counted.
pub const MAX_GAP_REASONS: usize = 8;
/// Gap records of one day read for their reason.
pub const MAX_GAP_DECODES: i64 = 20_000;

/// A gap reason code in fixed words: one of [`GAP_REASONS`], `not_read` (counted beyond
/// [`MAX_GAP_DECODES`]), or else "another reason", whatever the text.
pub fn gap_reason_words(code: &str) -> &'static str {
    match GAP_REASONS.iter().find(|(c, _)| *c == code) {
        Some((_, words)) => words,
        None if code == "not_read" => "reason not read",
        None => "another reason",
    }
}

/// The reason code of one stored gap record: one of [`GAP_REASONS`], or `other` for anything
/// else (an unknown reason, a record not of the sensor's shape). No text of the record is kept.
pub(crate) fn gap_code(bytes: &[u8]) -> &'static str {
    use spud_proto::Value;
    let Ok(record) = crate::agent_feed::decode_record(bytes) else { return "other" };
    if record.source != "gap" {
        return "other";
    }
    let reason = record
        .body
        .as_object()
        .filter(|body| body.get("source").and_then(Value::as_str) == Some("gap"))
        .and_then(|body| body.get("data")?.as_object()?.get("reason")?.as_str());
    reason.and_then(|r| GAP_REASONS.iter().find(|(c, _)| *c == r).map(|(c, _)| *c)).unwrap_or("other")
}

/// One sensor's gaps of a day: its name, its total, and its counts by reason code.
type SensorGaps = (String, u64, Vec<(&'static str, u64)>);

/// The day's gap records, per sensor and reason, from the evidence store (see the module notes).
fn gap_section(conn: &Connection, site: &SiteView, from: f64, to: f64) -> Result<Json> {
    let (lo, hi) = day_keys(conn, "agent_records", "id", "stored", from, to)?;
    let window = "id>=?1 AND id<?2 AND stored>=?3 AND stored<?4 AND source='gap'";
    // Each device's sensor key: the site's name, or `None` for a machine the site does not name.
    let sensor = |device: &str| site.devices.get(device).and_then(|id| site.name(id)).map(str::to_owned);
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut unnamed = 0u64;
    {
        let mut statement = conn
            .prepare(&format!("SELECT device,count(*) FROM agent_records WHERE {window} GROUP BY device LIMIT 8192"))?;
        let rows =
            statement.query_map(params![lo, hi, from, to], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (device, n) = row?;
            match sensor(&device) {
                Some(name) => *totals.entry(name).or_default() += to_u64(n),
                None => unnamed = unnamed.saturating_add(to_u64(n)),
            }
        }
    }
    let mut reasons: BTreeMap<String, BTreeMap<&'static str, u64>> = BTreeMap::new();
    {
        let mut statement =
            conn.prepare(&format!("SELECT device,record FROM agent_records WHERE {window} ORDER BY id LIMIT ?5"))?;
        let rows = statement.query_map(params![lo, hi, from, to, MAX_GAP_DECODES], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (device, bytes) = row?;
            if let Some(name) = sensor(&device) {
                *reasons.entry(name).or_default().entry(gap_code(&bytes)).or_default() += 1;
            }
        }
    }
    Ok(gaps_json(totals, reasons, unnamed))
}

/// The gap section from per-sensor totals and reason counts (the site's names as keys) and the
/// count of records from machines the site does not name.
fn gaps_json(
    totals: BTreeMap<String, u64>,
    mut reasons: BTreeMap<String, BTreeMap<&'static str, u64>>,
    unnamed: u64,
) -> Json {
    let mut sensors: Vec<SensorGaps> = totals
        .into_iter()
        .map(|(name, total)| {
            let mut by: Vec<(&'static str, u64)> = reasons.remove(&name).unwrap_or_default().into_iter().collect();
            let read: u64 = by.iter().map(|(_, n)| n).sum();
            if total > read {
                by.push(("not_read", total - read));
            }
            by.sort_by(|a, b| b.1.cmp(&a.1).then(gap_reason_words(a.0).cmp(gap_reason_words(b.0))));
            (name, total, by)
        })
        .collect();
    sensors.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let total = sensors.iter().map(|s| s.1).fold(unnamed, u64::saturating_add);
    let listed: Vec<Json> = sensors
        .iter()
        .take(MAX_GAP_SENSORS)
        .map(|(name, n, by)| {
            let shown: Vec<Json> = by
                .iter()
                .take(MAX_GAP_REASONS)
                .map(|(code, c)| json!({"code": code, "words": gap_reason_words(code), "count": c}))
                .collect();
            let rest = by.iter().skip(MAX_GAP_REASONS);
            json!({"machine": name, "total": n, "reasons": shown,
                   "more_reasons": rest.clone().count(), "more_reason_records": rest.map(|(_, c)| c).sum::<u64>()})
        })
        .collect();
    let rest = sensors.iter().skip(MAX_GAP_SENSORS);
    json!({
        "total": total,
        "sensors": listed,
        "more_sensors": rest.clone().count(),
        "more_sensor_records": rest.map(|s| s.1).sum::<u64>(),
        "unnamed_records": unnamed,
    })
}

/// What the brief needs from the site file, owned so a background thread can hold it.
#[derive(Clone, Debug, Default)]
pub struct SiteView {
    /// Agent id to the site's name for it, reduced for display.
    names: BTreeMap<String, String>,
    /// Device id to agent id.
    devices: BTreeMap<String, String>,
    /// Agent id to the reason the site file holds it back on purpose (`held`).
    held: BTreeMap<String, String>,
    actions: crate::actions::ActionSite,
    /// `[closing]`: the daily caps ([`crate::closing_caps`]).
    caps: crate::closing_caps::ClosingSection,
    /// `[checks]`: whose checks count ([`crate::checks`]).
    checks: crate::checks::ChecksSection,
}

impl SiteView {
    pub fn of(site: &SiteConfig) -> Self {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        let mut view = SiteView {
            actions: site.actions().clone(),
            caps: *site.closing(),
            checks: site.checks().clone(),
            ..Default::default()
        };
        if let Some(agents) = &site.feeds().agents {
            for (device, named) in &agents.devices {
                view.names.insert(named.agent_id.clone(), display_name(&named.name, MAX_NAME_CHARS));
                view.devices.insert(device.clone(), named.agent_id.clone());
                if let Some(reason) = named.held.as_ref().filter(|r| crate::agent_decide::held_reason_ok(r)) {
                    view.held.insert(named.agent_id.clone(), reason.clone());
                }
            }
        }
        view
    }

    fn name(&self, agent_id: &str) -> Option<&str> {
        self.names.get(agent_id).map(String::as_str)
    }
}

// ----------------------------------------------------------------------------- reading

/// Reads of one state directory, and the parts that could not be read.
struct Reads<'a> {
    state: &'a Path,
    missing: Vec<&'static str>,
}

fn retryable(code: &str) -> bool {
    matches!(code, "database_busy" | "manager_store_failure" | "sqlite_error")
}

impl Reads<'_> {
    /// `f` over the hot queue with the ledgers attached (each only if its file exists), in one
    /// read transaction. Retried while busy.
    fn queue<T>(&self, f: impl Fn(&Connection, bool, bool) -> Result<T>) -> Result<T> {
        let path = DbPath::new(self.state.join(QUEUE))?;
        let closings = self.state.join(crate::closing::LEDGER_FILE);
        let actions = self.state.join(crate::actions::ACTIONS_FILE);
        let mut attempt = 0;
        loop {
            let result = (|| -> Result<T> {
                let options = OpenOptions { busy_timeout: WAIT, cache_size_kib: Some(512), ..OpenOptions::read_only() };
                let mut db = open_ro(&path, &options)?;
                let has_closings = closings.try_exists()?;
                if has_closings {
                    db.attach(&DbPath::new(&closings)?, spud_cases::autoclose::ledger::LEDGER_ALIAS, &options)?;
                }
                let has_actions = actions.try_exists()?;
                if has_actions {
                    db.attach(&DbPath::new(&actions)?, spud_response::auto::ledger::ALIAS, &options)?;
                }
                install_progress(&mut db, &Deadline::after(hold()))?;
                db.execute_batch("BEGIN")?;
                let out = f(&db, has_closings, has_actions);
                let _ = db.execute_batch("ROLLBACK");
                out
            })();
            match result {
                Err(e) if retryable(e.code()) && attempt + 1 < READ_ATTEMPTS => {
                    attempt += 1;
                    std::thread::sleep(WAIT);
                }
                other => return other,
            }
        }
    }

    /// `f` over the hot queue with the archive attached as `archive` (when its file exists), in
    /// one read transaction: the second argument says whether the archive is there. Retried while
    /// busy.
    fn queue_and_archive<T>(&self, f: impl Fn(&Connection, bool) -> Result<T>) -> Result<T> {
        let path = DbPath::new(self.state.join(QUEUE))?;
        let archive = self.state.join(ARCHIVE);
        let mut attempt = 0;
        loop {
            let result = (|| -> Result<T> {
                let options = OpenOptions { busy_timeout: WAIT, cache_size_kib: Some(512), ..OpenOptions::read_only() };
                let mut db = open_ro(&path, &options)?;
                let has_archive = archive.try_exists()?;
                if has_archive {
                    db.attach(&DbPath::new(&archive)?, "archive", &options)?;
                }
                install_progress(&mut db, &Deadline::after(hold()))?;
                db.execute_batch("BEGIN")?;
                let out = f(&db, has_archive);
                let _ = db.execute_batch("ROLLBACK");
                out
            })();
            match result {
                Err(e) if retryable(e.code()) && attempt + 1 < READ_ATTEMPTS => {
                    attempt += 1;
                    std::thread::sleep(WAIT);
                }
                other => return other,
            }
        }
    }

    /// `f` over one plain database file of the state (`None` when the file does not exist).
    fn file<T>(&self, name: &str, f: impl Fn(&Connection) -> Result<T>) -> Result<Option<T>> {
        let file = self.state.join(name);
        if !file.try_exists()? {
            return Ok(None);
        }
        let path = DbPath::new(&file)?;
        let mut attempt = 0;
        loop {
            let result = (|| -> Result<T> {
                let options = OpenOptions { busy_timeout: WAIT, cache_size_kib: Some(512), ..OpenOptions::read_only() };
                let mut db = open_ro(&path, &options)?;
                install_progress(&mut db, &Deadline::after(hold()))?;
                db.execute_batch("BEGIN")?;
                let out = f(&db);
                let _ = db.execute_batch("ROLLBACK");
                out
            })();
            match result {
                Err(e) if retryable(e.code()) && attempt + 1 < READ_ATTEMPTS => {
                    attempt += 1;
                    std::thread::sleep(WAIT);
                }
                other => return other.map(Some),
            }
        }
    }

    /// `f` over the agent evidence store, read as `spudd agent-decisions` reads it. `None` when
    /// there is no store.
    fn evidence<T>(&self, f: impl Fn(&Connection) -> Result<T>) -> Result<Option<T>> {
        if !self.state.join(crate::agent_feed::EVIDENCE_DB).try_exists()? {
            return Ok(None);
        }
        let mut attempt = 0;
        loop {
            let result = (|| -> Result<T> {
                let mut reader = crate::agent_decide::open_evidence_ro(self.state)?;
                match &mut reader {
                    crate::agent_decide::Reader::Connected(db) => install_progress(db, &Deadline::after(hold()))?,
                    crate::agent_decide::Reader::Immutable(conn) => install_progress(conn, &Deadline::after(hold()))?,
                }
                reader.execute_batch("BEGIN")?;
                let out = f(&reader);
                let _ = reader.execute_batch("ROLLBACK");
                out
            })();
            match result {
                Err(e) if retryable(e.code()) && attempt + 1 < READ_ATTEMPTS => {
                    attempt += 1;
                    std::thread::sleep(WAIT);
                }
                other => return other.map(Some),
            }
        }
    }
}

/// Set `key` of a JSON object (nothing for anything else): never panics, unlike `value[key] = ..`.
fn put(value: &mut Json, key: &str, member: Json) {
    if let Some(object) = value.as_object_mut() {
        object.insert(key.to_owned(), member);
    }
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    let n: i64 =
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))?;
    Ok(n == 1)
}

/// The smallest key whose row's time is at or after `t`, assuming time grows with the key.
/// `table`, `key` and `time` are this module's own names.
fn first_key_at(conn: &Connection, table: &str, key: &str, time: &str, t: f64) -> Result<i64> {
    let bounds: (Option<i64>, Option<i64>) =
        conn.query_row(&format!("SELECT min({key}),max({key}) FROM {table}"), [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let (Some(lo), Some(hi)) = bounds else { return Ok(0) };
    let probe = format!("SELECT {key},{time} FROM {table} WHERE {key}>=?1 ORDER BY {key} LIMIT 1");
    let (mut l, mut h) = (lo, hi.saturating_add(1));
    while l < h {
        let mid = l + (h - l) / 2;
        let row: Option<(i64, f64)> = conn.query_row(&probe, [mid], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        match row {
            Some((k, at)) if at < t => l = k.saturating_add(1),
            _ => h = mid,
        }
    }
    Ok(l)
}

/// Keys that may hold rows of `[from, to)`: a margin either side for rows slightly out of order.
fn day_keys(conn: &Connection, table: &str, key: &str, time: &str, from: f64, to: f64) -> Result<(i64, i64)> {
    let lo = first_key_at(conn, table, key, time, from - ORDER_MARGIN)?;
    let hi = first_key_at(conn, table, key, time, to + ORDER_MARGIN)?;
    Ok((lo, hi.min(lo.saturating_add(MAX_DAY_ROWS))))
}

fn to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// Fixed words for a source of agent records; anything else is "other".
pub fn source_words(source: &str) -> &'static str {
    match source {
        "journal" => "journal",
        "fim" => "file changes",
        "audit" => "audit",
        "tail" => "tailed files",
        "health" => "agent health",
        "canary" => "canaries",
        "gap" => "loss marks",
        "quarantine" => "quarantine",
        "policy" => "policy",
        "inventory" => "inventory",
        _ => "other",
    }
}

/// Fixed words for a decision outcome.
pub fn outcome_words(outcome: &str) -> &'static str {
    match outcome {
        "evidence_only" => "evidence only",
        "no_match" => "no match",
        "routine" => "routine",
        "case" => "case",
        "would_be_case" => "would-be case",
        "unclassified" => "unclassified",
        _ => "other",
    }
}

/// The plain name of a rule as a case names it: a typed rule's number or a built-in rule's code.
pub(crate) fn rule_name(rule: &str) -> String {
    if let Ok(id) = rule.parse::<u32>() {
        return match spud_detect::rule_label(id) {
            Some(label) => label.description.to_owned(),
            None => format!("Rule {id} matched."),
        };
    }
    match crate::closing::coded_rule_description(rule) {
        Some(text) => text.to_owned(),
        None => "A built-in rule this build does not know.".to_owned(),
    }
}

/// For each listed high item from agent records whose typed rule a second opinion rated higher
/// (the case's level is the higher of the two, [`crate::agent_native::case_level`]), say why in
/// plain words (`why`, [`crate::agent_native::raised_why`]). One read per listed item, at most
/// twice [`crate::day_counts::MAX_LISTED_PER_LEVEL`]. A store without the columns says nothing.
fn add_why(conn: &Connection, listed: &mut [Json]) -> Result<()> {
    if listed.is_empty()
        || conn.prepare("SELECT named_by,native_code,native_level FROM agent_decisions LIMIT 0").is_err()
    {
        return Ok(());
    }
    let records = table_exists(conn, "agent_records")?;
    let sql = if records {
        "SELECT d.named_by,d.rule_level,d.native_code,d.native_level,r.record FROM agent_decisions d \
         LEFT JOIN agent_records r ON r.id=d.record WHERE d.record=?1"
    } else {
        "SELECT named_by,rule_level,native_code,native_level,NULL FROM agent_decisions WHERE record=?1"
    };
    let mut statement = conn.prepare(sql)?;
    type Row = (Option<String>, Option<i64>, Option<String>, Option<i64>, Option<Vec<u8>>);
    for item in listed.iter_mut() {
        let Some(record) = item["record"].as_i64() else { continue };
        let row: Option<Row> = statement
            .query_row([record], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .optional()?;
        let Some((Some(by), Some(rule), Some(code), Some(native), bytes)) = row else { continue };
        if by != "typed" || native <= rule {
            continue;
        }
        let stored = bytes.and_then(|b| crate::agent_feed::decode_record(&b).ok());
        let (source, data) = stored.as_ref().map_or(("", None), |s| (s.source.as_str(), s.body.get("data")));
        item["why"] = json!(crate::agent_native::raised_why(&code, None, source, data));
    }
    Ok(())
}

/// For each listed high item from agent records whose naming record is a file change with
/// package manager activity around it ([`crate::package_context`]), the brief's clause
/// (`package`: "a package update ran at the same time", or for a log others could write, the
/// words that say so). Shown only: the item stays listed, at its level, counted as before. One
/// bounded read per listed item.
fn add_packages(conn: &Connection, listed: &mut [Json]) -> Result<()> {
    if listed.is_empty() || !table_exists(conn, "agent_records")? {
        return Ok(());
    }
    for item in listed.iter_mut() {
        let Some(record) = item["record"].as_i64() else { continue };
        if let Some(clause) = crate::package_context::read(conn, record)?
            .as_ref()
            .and_then(crate::package_context::PackageContext::brief_clause)
        {
            item["package"] = json!(clause);
        }
    }
    Ok(())
}

/// " A package update ran at the same time." after a listed item that carries the clause.
fn package_words(case: &Json) -> String {
    case["package"].as_str().map_or_else(String::new, |clause| {
        let mut chars = clause.chars();
        chars.next().map_or_else(String::new, |first| format!(" {}{}.", first.to_ascii_uppercase(), chars.as_str()))
    })
}

/// A rule key that is safe to show: digits, or one of our codes.
pub(crate) fn rule_key(rule: Option<String>) -> Option<String> {
    let rule = rule?;
    let digits = !rule.is_empty() && rule.len() <= 10 && rule.bytes().all(|b| b.is_ascii_digit());
    let code = crate::closing::coded_rule_description(&rule).is_some();
    (digits || code).then_some(rule)
}

/// " Why high: ..." after a listed item a second opinion raised, or nothing.
fn why_words(case: &Json) -> String {
    case["why"].as_str().map_or_else(String::new, |why| {
        let word = if case["level"] == "critical" { "critical" } else { "high" };
        format!(" Why {word}: {why}")
    })
}

fn level_words(level: i64) -> &'static str {
    if level >= CRITICAL_LEVEL { "critical" } else { "high" }
}

fn clock(secs: f64) -> String {
    let s = (secs.max(0.0) as i64).rem_euclid(86_400);
    format!("{:02}:{:02}", s / 3600, (s % 3600) / 60)
}

// ----------------------------------------------------------------------------- sections

/// Machines named with the brief's high or critical counts, in the JSON and the text alike; the
/// rest are counted (`machines_more`, `machines_more_cases`).
pub const MAX_MACHINES: usize = 8;
/// A machine the site file does not name.
const UNNAMED_MACHINE: &str = "a machine the site does not name";
/// An alert that names no machine (a network alert).
const NO_MACHINE: &str = "no machine named";
/// Machines counted apart at most (the site names at most 64; the rest share one line).
const MAX_MACHINE_ROWS: usize = 256;

/// High or critical items by machine: the site's name for it (or one of the fixed words above),
/// how many, and how many of those critical.
#[derive(Clone, Debug, Default)]
struct Machines(BTreeMap<String, (u64, u64)>);

impl Machines {
    fn add(&mut self, machine: &str, count: u64, critical: u64) {
        let key =
            if self.0.contains_key(machine) || self.0.len() < MAX_MACHINE_ROWS { machine } else { UNNAMED_MACHINE };
        let entry = self.0.entry(key.to_owned()).or_default();
        entry.0 = entry.0.saturating_add(count);
        entry.1 = entry.1.saturating_add(critical.min(count));
    }

    /// Take `other`'s counts off (never below zero); a machine left with none goes.
    fn remove(&mut self, other: &Machines) {
        for (machine, (count, critical)) in &other.0 {
            if let Some(entry) = self.0.get_mut(machine) {
                entry.0 = entry.0.saturating_sub(*count);
                entry.1 = entry.1.saturating_sub(*critical).min(entry.0);
                if entry.0 == 0 {
                    self.0.remove(machine);
                }
            }
        }
    }

    fn merge(&mut self, other: &Machines) {
        for (machine, (count, critical)) in &other.0 {
            self.add(machine, *count, *critical);
        }
    }

    /// Most first, then by name.
    fn ordered(&self) -> Vec<(&String, u64, u64)> {
        let mut rows: Vec<(&String, u64, u64)> = self.0.iter().map(|(m, (n, c))| (m, *n, *c)).collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        rows
    }

    fn to_json(&self) -> Json {
        Json::Array(
            self.ordered().into_iter().map(|(m, n, c)| json!({"machine": m, "count": n, "critical": c})).collect(),
        )
    }

    fn from_json(value: &Json) -> Option<Machines> {
        let mut out = Machines::default();
        for row in value.as_array()? {
            out.add(row["machine"].as_str()?, row["count"].as_u64()?, row["critical"].as_u64()?);
        }
        Some(out)
    }

    /// At most `max` machines, and how many machines and items are left out.
    fn listed(&self, max: usize) -> (Json, u64, u64) {
        let rows = self.ordered();
        let shown = rows.iter().take(max).map(|(m, n, c)| json!({"machine": m, "count": n, "critical": c})).collect();
        let rest = rows.get(max..).unwrap_or_default();
        (Json::Array(shown), rest.len() as u64, rest.iter().map(|r| r.1).fold(0, u64::saturating_add))
    }
}

/// Agent records and decisions of the day, from the evidence store.
fn evidence_section(conn: &Connection, site: &SiteView, from: f64, to: f64) -> Result<Json> {
    // Records stored that day, per device and source.
    let (lo, hi) = day_keys(conn, "agent_records", "id", "stored", from, to)?;
    let mut by_device: BTreeMap<String, u64> = BTreeMap::new();
    let mut unnamed = 0u64;
    let mut by_source: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut stored = 0u64;
    {
        let mut statement = conn.prepare(
            "SELECT device,source,count(*) FROM agent_records WHERE id>=?1 AND id<?2 AND stored>=?3 AND stored<?4 \
             GROUP BY device,source LIMIT 8192",
        )?;
        let rows = statement.query_map(params![lo, hi, from, to], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (device, source, n) = row?;
            let n = to_u64(n);
            stored = stored.saturating_add(n);
            *by_source.entry(source_words(&source)).or_default() += n;
            match site.devices.get(&device).and_then(|id| site.name(id).map(|name| (id, name))) {
                Some((_, name)) => *by_device.entry(name.to_owned()).or_default() += n,
                None => unnamed = unnamed.saturating_add(n),
            }
        }
    }
    // Sealing reached into the day: some of its records may be in parts already.
    let partial = if table_exists(conn, "agent_parts")? {
        let n: i64 = conn.query_row(
            "SELECT count(*) FROM agent_parts WHERE phase IN ('sealed','expiring','expired') \
             AND last_stored>=?1 AND first_stored<?2",
            params![from, to],
            |r| r.get(0),
        )?;
        n > 0
    } else {
        false
    };
    let mut out = json!({
        "records": {
            "stored": stored,
            "partial": partial,
            "by_device": by_device,
            "unnamed_devices": unnamed,
            "by_source": by_source,
        },
    });
    if !table_exists(conn, "agent_decisions")? {
        put(&mut out, "decisions", json!({"mode": "off"}));
        return Ok(out);
    }
    let (lo, hi) = day_keys(conn, "agent_decisions", "record", "decided", from, to)?;
    let window = "record>=?1 AND record<?2 AND decided>=?3 AND decided<?4";
    let rule = "CASE WHEN named_by='native' THEN native_code ELSE CAST(rule_id AS TEXT) END";
    let level = crate::agent_native::level_sql("");
    let level = level.as_str();
    let mut by_outcome: BTreeMap<String, u64> = BTreeMap::new();
    let mut total = 0u64;
    {
        let mut statement =
            conn.prepare(&format!("SELECT outcome,count(*) FROM agent_decisions WHERE {window} GROUP BY outcome"))?;
        let rows =
            statement.query_map(params![lo, hi, from, to], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (outcome, n) = row?;
            let n = to_u64(n);
            total = total.saturating_add(n);
            let key = if outcome_words(&outcome) == "other" { "other".to_owned() } else { outcome };
            *by_outcome.entry(key).or_default() += n;
        }
    }
    let would_be = by_outcome.get("would_be_case").copied().unwrap_or(0) + by_outcome.get("case").copied().unwrap_or(0);
    // The rules that made the most would-be cases.
    let mut rules: Vec<(String, u64)> = Vec::new();
    {
        let mut statement = conn.prepare(&format!(
            "SELECT {rule},count(*) AS n FROM agent_decisions WHERE {window} AND outcome IN ('would_be_case','case') \
             GROUP BY 1 ORDER BY n DESC,1 LIMIT 64"
        ))?;
        let rows = statement
            .query_map(params![lo, hi, from, to], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (key, n) = row?;
            let key = rule_key(key).unwrap_or_else(|| "unknown".to_owned());
            match rules.iter_mut().find(|(k, _)| *k == key) {
                Some(entry) => entry.1 = entry.1.saturating_add(to_u64(n)),
                None => rules.push((key, to_u64(n))),
            }
        }
    }
    rules.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top: Vec<Json> = rules
        .iter()
        .take(MAX_LISTED)
        .map(|(key, n)| {
            let name = if key == "unknown" { "A rule this build cannot name.".to_owned() } else { rule_name(key) };
            json!({"rule": key, "name": name, "would_be_cases": n})
        })
        .collect();
    // High and critical would-be cases and cases: the never-list keeps every one open. A file
    // change that matched an announcement, and a removal an announced replacement completed, are
    // expected: they are counted in "what happened", not here.
    let expected = expected_changes(conn)?;
    let high_where = format!("{window} AND outcome IN ('would_be_case','case') AND {level}>=?5{expected}");
    let high: i64 = conn.query_row(
        &format!("SELECT count(*) FROM agent_decisions WHERE {high_where}"),
        params![lo, hi, from, to, HIGH_LEVEL],
        |r| r.get(0),
    )?;
    let mut listed = Vec::new();
    {
        let mut statement = conn.prepare(&format!(
            "SELECT device,decided,{rule},{level},outcome,record FROM agent_decisions WHERE {high_where} \
             ORDER BY {level} DESC,decided,record LIMIT ?6"
        ))?;
        // Read past the list's length: a high case done as announced is taken off it later.
        let rows = statement.query_map(
            params![lo, hi, from, to, HIGH_LEVEL, 2 * crate::day_counts::MAX_LISTED_PER_LEVEL],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )?;
        for row in rows {
            let (device, decided, rule, level, outcome, record) = row?;
            let rule = rule_key(rule);
            let machine = site.devices.get(&device).and_then(|id| site.name(id)).map(str::to_owned);
            listed.push(json!({
                "input": "agent_records",
                "rule": rule,
                "name": rule.as_deref().map_or_else(|| "A rule this build cannot name.".to_owned(), rule_name),
                "level": level_words(level),
                "machine": machine,
                "at": clock(decided),
                "outcome": if outcome == "case" { "case" } else { "would_be_case" },
                "record": record,
            }));
        }
    }
    // Every high or critical one by machine, not only those listed.
    let mut by_machine = Machines::default();
    {
        let mut statement = conn.prepare(&format!(
            "SELECT device,count(*),sum(CASE WHEN {level}>=?6 THEN 1 ELSE 0 END) FROM agent_decisions \
             WHERE {high_where} GROUP BY device LIMIT 4096"
        ))?;
        let rows = statement.query_map(params![lo, hi, from, to, HIGH_LEVEL, CRITICAL_LEVEL], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (device, n, critical) = row?;
            let machine = site.devices.get(&device).and_then(|id| site.name(id)).unwrap_or(UNNAMED_MACHINE);
            by_machine.add(machine, to_u64(n), to_u64(critical));
        }
    }
    let unreadable: i64 = conn.query_row(
        &format!("SELECT count(*) FROM agent_decisions WHERE {window} AND native_code=?5"),
        params![lo, hi, from, to, spud_detect::UNREADABLE_LINE_CODE],
        |r| r.get(0),
    )?;
    add_why(conn, &mut listed)?;
    add_packages(conn, &mut listed)?;
    let high = json!({"count": high, "listed": listed, "by_machine": by_machine.to_json()});
    let day = from.div_euclid(86_400.0) as i64;
    put(
        &mut out,
        "decisions",
        decisions_json(conn, day, total, by_outcome, would_be, top, high, to_u64(unreadable), partial)?,
    );
    Ok(out)
}

/// What the evidence store's day counts ([`crate::day_counts`]) give for a day: how records and
/// decisions were covered, and, when both were counted for the whole day, the records and
/// decisions sections exactly as [`evidence_section`] builds them from the rows, and the gaps
/// section as [`gap_section`] does. Small tables only: this read never counts a day's rows.
struct Counted {
    records: Cover,
    decisions: Cover,
    evidence: Option<Json>,
    gaps: Option<Json>,
}

fn evidence_counted(conn: &Connection, site: &SiteView, day: i64) -> Result<Counted> {
    let records = crate::day_counts::cover(conn, Kind::Records, day)?;
    let deciding = table_exists(conn, "agent_decisions")?;
    let decisions = if deciding { crate::day_counts::cover(conn, Kind::Decisions, day)? } else { Cover::Whole };
    if records != Cover::Whole || decisions != Cover::Whole {
        return Ok(Counted { records, decisions, evidence: None, gaps: None });
    }
    let name_of = |device: &str| site.devices.get(device).and_then(|id| site.name(id)).map(str::to_owned);
    // Records, and the gap records by reason.
    let mut by_device: BTreeMap<String, u64> = BTreeMap::new();
    let mut unnamed = 0u64;
    let mut by_source: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut stored = 0u64;
    let mut gap_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut gap_unnamed = 0u64;
    let mut gap_reasons: BTreeMap<String, BTreeMap<&'static str, u64>> = BTreeMap::new();
    for (device, source, n) in crate::day_counts::record_rows(conn, day)? {
        let name = name_of(&device);
        if let Some(code) = source.strip_prefix("gap:") {
            if let Some(name) = name {
                let code = GAP_REASONS.iter().find(|(c, _)| *c == code).map_or("other", |(c, _)| *c);
                *gap_reasons.entry(name).or_default().entry(code).or_default() += n;
            }
            continue;
        }
        stored = stored.saturating_add(n);
        *by_source.entry(source_words(&source)).or_default() += n;
        match &name {
            Some(name) => *by_device.entry(name.clone()).or_default() += n,
            None => unnamed = unnamed.saturating_add(n),
        }
        if source == "gap" {
            match name {
                Some(name) => *gap_totals.entry(name).or_default() += n,
                None => gap_unnamed = gap_unnamed.saturating_add(n),
            }
        }
    }
    let mut out = json!({
        "records": {
            "stored": stored,
            "partial": false,
            "by_device": by_device,
            "unnamed_devices": unnamed,
            "by_source": by_source,
        },
    });
    let gaps = gaps_json(gap_totals, gap_reasons, gap_unnamed);
    if !deciding {
        put(&mut out, "decisions", json!({"mode": "off"}));
        return Ok(Counted { records, decisions, evidence: Some(out), gaps: Some(gaps) });
    }
    let rows = crate::day_counts::decision_rows(conn, day)?;
    let mut by_outcome: BTreeMap<String, u64> = BTreeMap::new();
    let (mut total, mut high, mut unreadable) = (0u64, 0u64, 0u64);
    let mut rules: Vec<(String, u64)> = Vec::new();
    let mut by_machine = Machines::default();
    let mut per_device: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for ((device, name), n) in &rows {
        if device.is_empty() {
            if let Some(rule) = name.strip_prefix("rule:") {
                let key = rule_key(Some(rule.to_owned())).unwrap_or_else(|| "unknown".to_owned());
                match rules.iter_mut().find(|(k, _)| *k == key) {
                    Some(entry) => entry.1 = entry.1.saturating_add(*n),
                    None => rules.push((key, *n)),
                }
            }
            continue;
        }
        match name.as_str() {
            "total" => total = total.saturating_add(*n),
            "unreadable" => unreadable = unreadable.saturating_add(*n),
            "high" => {
                high = high.saturating_add(*n);
                per_device.entry(device).or_default().0 += n;
            }
            "critical" => per_device.entry(device).or_default().1 += n,
            other => {
                if let Some(outcome) = other.strip_prefix("outcome:") {
                    *by_outcome.entry(outcome.to_owned()).or_default() += n;
                }
            }
        }
    }
    by_outcome.retain(|_, n| *n > 0);
    for (device, (n, critical)) in per_device {
        if n > 0 {
            let machine = site.devices.get(device).and_then(|id| site.name(id)).unwrap_or(UNNAMED_MACHINE);
            by_machine.add(machine, n, critical);
        }
    }
    let would_be = by_outcome.get("would_be_case").copied().unwrap_or(0) + by_outcome.get("case").copied().unwrap_or(0);
    rules.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let top: Vec<Json> = rules
        .iter()
        .take(MAX_LISTED)
        .map(|(key, n)| {
            let name = if key == "unknown" { "A rule this build cannot name.".to_owned() } else { rule_name(key) };
            json!({"rule": key, "name": name, "would_be_cases": n})
        })
        .collect();
    // Read past the list's length: a high case done as announced is taken off it later.
    let mut listed: Vec<Json> =
        crate::day_counts::high_rows_keyed(conn, day, 2 * crate::day_counts::MAX_LISTED_PER_LEVEL as usize)?
            .into_iter()
            .map(|(record, (device, decided, rule, level, outcome))| {
                let rule = rule_key(rule);
                json!({
                    "input": "agent_records",
                    "rule": rule,
                    "name": rule.as_deref().map_or_else(|| "A rule this build cannot name.".to_owned(), rule_name),
                    "level": level_words(level),
                    "machine": site.devices.get(&device).and_then(|id| site.name(id)),
                    "at": clock(decided),
                    "outcome": if outcome == "case" { "case" } else { "would_be_case" },
                    "record": record,
                })
            })
            .collect();
    add_why(conn, &mut listed)?;
    add_packages(conn, &mut listed)?;
    put(
        &mut out,
        "decisions",
        decisions_json(
            conn,
            day,
            total,
            by_outcome,
            would_be,
            top,
            json!({
                "count": high, "listed": listed, "by_machine": by_machine.to_json()
            }),
            unreadable,
            false,
        )?,
    );
    Ok(Counted { records, decisions, evidence: Some(out), gaps: Some(gaps) })
}

/// The decisions section from its numbers (the folded cases read from the folding step's day
/// counts, as for the rows).
#[allow(clippy::too_many_arguments)]
fn decisions_json(
    conn: &Connection,
    day: i64,
    total: u64,
    by_outcome: BTreeMap<String, u64>,
    would_be: u64,
    top: Vec<Json>,
    high: Json,
    unreadable: u64,
    partial: bool,
) -> Result<Json> {
    // Cases made from those records: with folding ([`crate::fold`]) one case may hold several
    // records. Records decided while folding was off are one case each.
    let fold = crate::fold::day_counts(conn, day)?;
    let folded_records = fold.get("records").copied().unwrap_or(0).min(would_be);
    let fold_cases = fold.get("cases").copied().unwrap_or(0);
    let mut by_kind = serde_json::Map::new();
    for kind in crate::fold::KINDS {
        let records = fold.get(&format!("records_{kind}")).copied().unwrap_or(0);
        let made = fold.get(&format!("cases_{kind}")).copied().unwrap_or(0);
        if records > 0 || made > 0 {
            by_kind.insert(kind.to_owned(), json!({"records": records, "cases": made}));
        }
    }
    let cases = json!({
        "records": would_be,
        "cases": fold_cases.saturating_add(would_be - folded_records),
        "folded": !fold.is_empty(),
        "by_kind": by_kind,
        "repeat_records": fold.get("repeat_records").copied().unwrap_or(0),
        "late_members": fold.get("late_members").copied().unwrap_or(0),
        "forced_closes": fold.get("forced_closes").copied().unwrap_or(0),
    });
    Ok(json!({
        "total": total,
        "partial": partial,
        "by_outcome": by_outcome,
        "would_be_cases": would_be,
        "cases": cases,
        "top_rules": top,
        "high": high,
        "lines_too_long": unreadable,
    }))
}

/// The condition that leaves out of a query over `agent_decisions` the records an announcement
/// explains: a matched change, and a removal completed by an announced replacement. Empty when
/// the store has no announcement marks (an older build's store has no `completes` column).
fn expected_changes(conn: &Connection) -> Result<String> {
    if !table_exists(conn, "agent_announced")? {
        return Ok(String::new());
    }
    let completes = conn.prepare("SELECT completes FROM agent_announced LIMIT 0").is_ok();
    Ok(if completes {
        " AND NOT EXISTS (SELECT 1 FROM agent_announced x WHERE x.marker='announced' \
          AND (x.record=agent_decisions.record OR x.completes=agent_decisions.record))"
            .to_owned()
    } else {
        " AND NOT EXISTS (SELECT 1 FROM agent_announced x WHERE x.marker='announced' AND x.record=agent_decisions.record)"
            .to_owned()
    })
}

/// Routine matches, announcement marks and ageing for the day: the store's day tables.
fn evidence_days(conn: &Connection, day: i64) -> Result<Json> {
    let mut routine: BTreeMap<String, u64> = BTreeMap::new();
    if table_exists(conn, "agent_binding_days")? {
        let mut statement = conn.prepare(
            "SELECT kind,sum(count) FROM agent_binding_days WHERE day=?1 GROUP BY kind ORDER BY kind LIMIT 32",
        )?;
        let rows = statement.query_map([day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (kind, n) = row?;
            let kind = if kind.len() <= 24 && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                kind
            } else {
                "other".into()
            };
            *routine.entry(kind).or_default() += to_u64(n);
        }
    }
    let marks = announcement_day(conn, day)?;
    let ageing = if table_exists(conn, "agent_age_days")? {
        let row: Option<(i64, i64, i64)> = conn
            .query_row("SELECT sealed,parts,expired FROM agent_age_days WHERE day=?1", [day], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let (sealed, parts, expired) = row.unwrap_or((0, 0, 0));
        json!({"records_sealed": sealed, "parts": parts, "parts_expired": expired})
    } else {
        json!({"records_sealed": 0, "parts": 0, "parts_expired": 0})
    };
    Ok(json!({
        "routine_by_kind": routine,
        "announced": marks.announced,
        "completed_removals": marks.completed,
        "temporary_removals": marks.temporary,
        "not_compared": marks.not_comparable(),
        "not_compared_by_status": marks.not_compared,
        "mismatches": marks.unresolved(),
        "mismatch_by_reason": marks.mismatch,
        "ageing": ageing,
    }))
}

/// One UTC day's announcement marks as the daily brief and the health record both count them
/// (`agent_cases.announcements` in health, `what_happened` in the brief): one function decides,
/// so the two cannot disagree. Every mismatch mark of the day is in exactly one of `completed`
/// and `temporary` (a removal the announced change explains), `not_compared` (the sensor sent no
/// content for it, [`crate::announce::not_compared`]) and `mismatch` (nothing explains it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AnnouncementDay {
    pub announced: u64,
    /// Removals an announced replacement completed.
    pub completed: u64,
    /// Removed temporary files of an announced replacement ([`temporary_removals`]).
    pub temporary: u64,
    /// Could not be compared, by the sensor's hash status.
    pub not_compared: BTreeMap<&'static str, u64>,
    /// Not explained, by reason code ([`crate::announce::MISMATCH_CODES`], or `not_recorded`).
    pub mismatch: BTreeMap<&'static str, u64>,
}

impl AnnouncementDay {
    /// Mismatches nothing explains.
    pub fn unresolved(&self) -> u64 {
        self.mismatch.values().sum()
    }
    /// Announced changes the sensor sent no content for.
    pub fn not_comparable(&self) -> u64 {
        self.not_compared.values().sum()
    }
}

/// The sensor's `hash_status` values of a change that carries no content hash on purpose, so it
/// cannot be compared: a folder reported without content, a directory. Narrower than
/// [`crate::announce::NOT_COMPARED_STATUSES`], which the deciding step keeps as it is.
pub const NOT_COMPARABLE_STATUSES: [&str; 2] = ["metadata_only", "dir"];

/// Where one announcement mark falls ([`AnnouncementDay`]); a removed temporary file is told
/// apart afterwards, from its removal's hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MarkClass {
    Announced,
    /// A removal an announced replacement completed.
    Completed,
    /// No content to compare: the sensor's hash status.
    NotCompared(&'static str),
    /// Not explained: the reason code.
    Mismatch(&'static str),
}

/// Classify one mark: its marker, mismatch reason, hash status and whether an announced
/// replacement completed it.
pub(crate) fn mark_class(marker: &str, reason: Option<&str>, status: Option<&str>, completed: bool) -> MarkClass {
    if marker == "announced" {
        MarkClass::Announced
    } else if completed {
        MarkClass::Completed
    } else if let Some(status) =
        NOT_COMPARABLE_STATUSES.into_iter().find(|s| reason == Some("no_content_hash") && status == Some(*s))
    {
        // The sensor sends no content hash for that file on purpose (a folder it reports without
        // content, a directory): nothing to compare, not a mismatch (review 2026-11-27, C2). A file
        // it could not read or hash although its folder is hashed (`unreadable`, `unstable`,
        // `oversize`) is not explained: nothing shows it matched (2026-11-28 review, finding 3).
        MarkClass::NotCompared(status)
    } else {
        MarkClass::Mismatch(
            crate::announce::MISMATCH_CODES.iter().find(|c| reason == Some(**c)).copied().unwrap_or("not_recorded"),
        )
    }
}

/// The columns of `agent_announced` an older table may lack, as SQL: the mismatch reason, the
/// hash status, and whether an announced replacement completed the mark's record.
fn mark_columns(conn: &Connection) -> (&'static str, &'static str, &'static str) {
    let has_reason = conn.prepare("SELECT mismatch FROM agent_announced LIMIT 0").is_ok();
    let has_status = conn.prepare("SELECT hash_status FROM agent_announced LIMIT 0").is_ok();
    let has_completes = conn.prepare("SELECT completes FROM agent_announced LIMIT 0").is_ok();
    // A removal that an announced replacement completed is expected, not a mismatch.
    let done = if has_completes {
        "(marker='announcement_mismatch' AND record IN \
         (SELECT completes FROM agent_announced WHERE marker='announced' AND completes IS NOT NULL))"
    } else {
        "0"
    };
    (if has_reason { "mismatch" } else { "NULL" }, if has_status { "hash_status" } else { "NULL" }, done)
}

/// The announcement marks of `day` ([`AnnouncementDay`]), from the store's marker rows. Zero
/// throughout when the store has no marker table.
pub(crate) fn announcement_day(conn: &Connection, day: i64) -> Result<AnnouncementDay> {
    let mut out = AnnouncementDay::default();
    if !table_exists(conn, "agent_announced")? {
        return Ok(out);
    }
    let (reason, status, done) = mark_columns(conn);
    let sql =
        format!("SELECT marker,{reason},{status},{done},count(*) FROM agent_announced WHERE day=?1 GROUP BY 1,2,3,4");
    let mut statement = conn.prepare(&sql)?;
    let rows = statement.query_map([day], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, bool>(3)?,
            r.get::<_, i64>(4)?,
        ))
    })?;
    for row in rows {
        let (marker, reason, status, done, n) = row?;
        let n = to_u64(n);
        match mark_class(&marker, reason.as_deref(), status.as_deref(), done) {
            MarkClass::Announced => out.announced = out.announced.saturating_add(n),
            MarkClass::Completed => out.completed = out.completed.saturating_add(n),
            MarkClass::NotCompared(status) => *out.not_compared.entry(status).or_default() += n,
            MarkClass::Mismatch(code) => *out.mismatch.entry(code).or_default() += n,
        }
    }
    // A removed file that was a temporary step of an announced replacement: done as announced.
    if reason != "NULL" && out.mismatch.get("removed").copied().unwrap_or(0) > 0 {
        out.temporary = temporary_removals(conn, day)?.min(out.mismatch.get("removed").copied().unwrap_or(0));
        if let Some(removed) = out.mismatch.get_mut("removed") {
            *removed -= out.temporary;
            if *removed == 0 {
                out.mismatch.remove("removed");
            }
        }
    }
    Ok(out)
}

/// One mark of a day that nothing explains (`agent_cases.announcements.unresolved_list`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct UnresolvedMark {
    pub record: i64,
    pub device: String,
    /// The reason code, as [`AnnouncementDay::mismatch`] counts it.
    pub code: &'static str,
    /// When the manager decided it (its clock).
    pub decided: f64,
}

/// Marker rows read for [`unresolved_marks`], newest first.
const MAX_UNRESOLVED_READ: i64 = 256;

/// The newest marks of `day` that nothing explains, at most `max`, classified exactly as
/// [`announcement_day`] counts them (a removed temporary file is left out). At most
/// [`MAX_UNRESOLVED_READ`] marker rows are read; empty when the store has no marker table.
pub(crate) fn unresolved_marks(conn: &Connection, day: i64, max: usize) -> Result<Vec<UnresolvedMark>> {
    if max == 0 || !table_exists(conn, "agent_announced")? || !table_exists(conn, "agent_decisions")? {
        return Ok(Vec::new());
    }
    let (reason, status, done) = mark_columns(conn);
    let removals = table_exists(conn, "agent_announced_removals")?;
    let (removal_join, removal_sha) =
        if removals { ("LEFT JOIN agent_announced_removals r ON r.record=a.record", "r.sha256") } else { ("", "NULL") };
    let column = |c: &str| if c == "NULL" { "NULL".to_owned() } else { format!("a.{c}") };
    let done = done.replace("record IN", "a.record IN").replace("(marker=", "(a.marker=");
    let sql = format!(
        "SELECT a.record,d.device,d.decided,d.observed_ms,{},{},{done},{removal_sha} FROM agent_announced a \
         JOIN agent_decisions d ON d.record=a.record {removal_join} \
         WHERE a.day=?1 AND a.marker='announcement_mismatch' ORDER BY a.record DESC LIMIT ?2",
        column(reason),
        column(status),
    );
    type Row = (i64, String, f64, i64, Option<String>, Option<String>, bool, Option<String>);
    let rows: Vec<Row> = {
        let mut statement = conn.prepare(&sql)?;
        let found = statement.query_map(params![day, MAX_UNRESOLVED_READ], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
        })?;
        found.collect::<std::result::Result<_, _>>()?
    };
    let mut out = Vec::new();
    for (record, device, decided, observed_ms, reason, status, done, removed_sha) in rows {
        let MarkClass::Mismatch(code) = mark_class("announcement_mismatch", reason.as_deref(), status.as_deref(), done)
        else {
            continue;
        };
        if code == "removed"
            && let Some(sha) = removed_sha
            && is_temporary(conn, record, &device, observed_ms, &sha)?
        {
            continue;
        }
        out.push(UnresolvedMark { record, device, code, decided });
        if out.len() >= max {
            break;
        }
    }
    Ok(out)
}

/// Removals of announced paths on `day` (`removed` mismatches) whose removed file had exactly the
/// content of an announced change matched on the same sensor within the announcement window: a
/// temporary file of a replacement (written under another name, announced by its hash, then
/// renamed onto the real path). Read from the rows already written: the removal's old hash
/// (`agent_announced_removals`) against the new hash in each nearby matched record. At most
/// [`MAX_TEMPORARY_READ`] removals and as many records each are read.
fn temporary_removals(conn: &Connection, day: i64) -> Result<u64> {
    if !table_exists(conn, "agent_announced_removals")? {
        return Ok(0);
    }
    let removals: Vec<(i64, String, i64, String)> = {
        // A removal an announced replacement completed is counted as completed, never here too.
        let not_completed = if conn.prepare("SELECT completes FROM agent_announced LIMIT 0").is_ok() {
            " AND a.record NOT IN (SELECT completes FROM agent_announced WHERE marker='announced' AND completes IS NOT NULL)"
        } else {
            ""
        };
        let mut s = conn.prepare(&format!(
            "SELECT r.record,d.device,r.observed_ms,r.sha256 FROM agent_announced a JOIN agent_announced_removals r ON r.record=a.record \
             JOIN agent_decisions d ON d.record=a.record WHERE a.day=?1 AND a.marker='announcement_mismatch' AND a.mismatch='removed' \
             AND r.sha256 IS NOT NULL{not_completed} ORDER BY r.record LIMIT ?2",
        ))?;
        let rows =
            s.query_map(params![day, MAX_TEMPORARY_READ], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let mut found = 0u64;
    for (record, device, observed_ms, sha256) in removals {
        if is_temporary(conn, record, &device, observed_ms, &sha256)? {
            found += 1;
        }
    }
    Ok(found)
}

/// Whether the removal decided as `record` (of sensor `device`, observed at `observed_ms`, whose
/// removed file had the content `sha256`) was a temporary file of an announced replacement: a
/// matched announced change of the same sensor within the announcement window has that content.
fn is_temporary(conn: &Connection, record: i64, device: &str, observed_ms: i64, sha256: &str) -> Result<bool> {
    let window = i64::try_from(crate::announce::MAX_VALID_SECONDS).unwrap_or(900).saturating_mul(1000);
    let mut s = conn.prepare_cached(
        "SELECT rec.record FROM agent_announced a JOIN agent_decisions d ON d.record=a.record JOIN agent_records rec ON rec.id=a.record \
         WHERE a.marker='announced' AND d.device=?1 AND d.observed_ms BETWEEN ?2 AND ?3 AND a.record<>?4 ORDER BY a.record LIMIT ?5",
    )?;
    let rows = s.query_map(
        params![
            device,
            observed_ms.saturating_sub(window),
            observed_ms.saturating_add(window),
            record,
            MAX_TEMPORARY_READ
        ],
        |r| r.get::<_, Vec<u8>>(0),
    )?;
    for bytes in rows {
        let bytes = bytes?;
        let Ok(stored) = crate::agent_feed::decode_record(&bytes) else { continue };
        let new = stored
            .body
            .get("data")
            .and_then(|d| d.get("new"))
            .and_then(|n| n.get("sha256"))
            .and_then(spud_proto::Value::as_str);
        if new == Some(sha256) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A high or critical decision of the day whose change was done as announced although its
/// marker row says otherwise (review 2026-11-27, C7): the record, its sensor, its level and why.
struct DoneAsAnnounced {
    record: i64,
    device: String,
    level: i64,
    why: &'static str,
}

/// High and critical would-be cases and cases of `day` that are a change done as announced and
/// that the count does not leave out already (a matched change and a completed removal are left
/// out where they are counted): an announced change the sensor sent no content for (C2's "could
/// not be compared"), and a removed temporary file of an announced replacement. Every high case
/// is a case of its own (the folding step never folds a high record), so the case's one member is
/// its record. Read from the marker rows of the day (a few), never from the day's decisions. At
/// most [`MAX_DONE_READ`].
fn done_as_announced(conn: &Connection, day: i64) -> Result<Vec<DoneAsAnnounced>> {
    if !table_exists(conn, "agent_announced")?
        || conn.prepare("SELECT mismatch,hash_status FROM agent_announced LIMIT 0").is_err()
        || !table_exists(conn, "agent_decisions")?
    {
        return Ok(Vec::new());
    }
    let native = conn.prepare("SELECT named_by,native_level FROM agent_decisions LIMIT 0").is_ok();
    let level = if native { crate::agent_native::level_sql("d.") } else { "d.rule_level".to_owned() };
    type MarkerRow = (i64, String, i64, i64, Option<String>, Option<String>);
    let rows: Vec<MarkerRow> = {
        let mut s = conn.prepare(&format!(
            "SELECT a.record,d.device,{level},d.observed_ms,a.mismatch,a.hash_status FROM agent_announced a \
             JOIN agent_decisions d ON d.record=a.record WHERE a.day=?1 AND a.marker='announcement_mismatch' \
             AND d.outcome IN ('would_be_case','case') AND {level}>=?2 ORDER BY a.record LIMIT ?3"
        ))?;
        let found = s.query_map(params![day, HIGH_LEVEL, MAX_DONE_READ], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })?;
        found.collect::<std::result::Result<_, _>>()?
    };
    let mut out = Vec::new();
    for (record, device, level, observed_ms, mismatch, status) in rows {
        // As the day's marks are counted ([`mark_class`]): only what carries no content on purpose.
        let why = if matches!(
            mark_class("announcement_mismatch", mismatch.as_deref(), status.as_deref(), false),
            MarkClass::NotCompared(_)
        ) {
            Some("not_compared")
        } else if mismatch.as_deref() == Some("removed") {
            let old: Option<String> = if table_exists(conn, "agent_announced_removals")? {
                conn.query_row("SELECT sha256 FROM agent_announced_removals WHERE record=?1", [record], |r| r.get(0))
                    .optional()?
                    .flatten()
            } else {
                None
            };
            match old {
                Some(sha) if is_temporary(conn, record, &device, observed_ms, &sha)? => Some("temporary_file"),
                _ => None,
            }
        } else {
            None
        };
        if let Some(why) = why {
            out.push(DoneAsAnnounced { record, device, level, why });
        }
    }
    Ok(out)
}

/// Whether the named sensor `agent_id` delivers now, by the current health record: it has
/// delivered, and its silence is under the record's own limit.
fn delivering_now(health: Option<&Json>, agent_id: &str) -> bool {
    let Some(devices) = health.map(|h| &h["agent_devices"]) else { return false };
    let Some(limit) = devices["silent_after_seconds"].as_u64() else { return false };
    devices["named"].as_array().into_iter().flatten().any(|d| {
        d["agent_id"].as_str() == Some(agent_id)
            && d["delivered"].as_bool() == Some(true)
            && d["silent_seconds"].as_u64().is_some_and(|s| s < limit)
    })
}

/// Folders the sensors cannot watch for want of coverage, from the current health record
/// (`agent_devices.watch_holes`): how many sensors, and folders by reason. A standing lack, not a
/// fault that comes and goes. `None` when there is none, or an older health record.
fn watch_holes_section(health: Option<&Json>) -> Option<Json> {
    let holes = &health?["agent_devices"]["watch_holes"];
    let sensors = holes["sensors"].as_u64().filter(|n| *n > 0)?;
    let mut by: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (reason, n) in holes["folders_by_reason"].as_object().into_iter().flatten() {
        let Some((code, _)) = crate::agent_watch::HOLE_REASONS.iter().find(|(c, _)| *c == reason.as_str()) else {
            continue;
        };
        if crate::agent_watch::hole_is_lack(code)
            && let Some(n) = n.as_u64().filter(|n| *n > 0)
        {
            by.insert(code, n);
        }
    }
    let mut out = json!({"sensors": sensors, "folders_by_reason": by, "root_readers_not_working": holes["root_readers_not_working"]});
    if let Some(named) = named_holes(health?) {
        for (key, value) in named {
            put(&mut out, key, value);
        }
    }
    Some(out)
}

/// Review finding F11, from the current health record: storage audit calls the storage input
/// refused only because this build's list of watched methods does not know the method
/// (`feeds.truenas_middleware.methods_not_known`), and which (at most 8, names of the checked
/// form only). A standing fault of this build, not of the day. Absent when there is none.
fn methods_not_known_section(health: Option<&Json>) -> Option<Json> {
    let input = &health?["feeds"]["truenas_middleware"];
    let count = input["methods_not_known"].as_u64().filter(|n| *n > 0)?;
    let methods: Vec<&str> = input["methods_not_known_by_name"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| k.as_str())
        .filter(|m| {
            (1..=128).contains(&m.len())
                && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
        })
        .take(8)
        .collect();
    Some(json!({"count": count, "methods": methods}))
}

/// Groups of sensors said in the text form; the rest are counted on one line.
pub const MAX_HOLE_GROUPS: usize = 4;

/// The holes by name (sensors that send `fim_watch_hole_list`, spud-agent 2026-11-27), from the
/// health record: `groups`, the sensors that lack the same set of places, as the manager grouped
/// them (`watch_holes.groups`), each place in plain words ([`crate::agent_watch::root_words`]);
/// and `by_sensor`, each sensor whose holes the health record shows (the site's name, at most
/// [`crate::agent_watch::MAX_HOLE_DETAIL_DEVICES`]) with its holes by root id, the place and the
/// reason in words, and how many more. A folder below a root is never in the health record nor
/// the brief (it can hold an account's name). `None` when no sensor names its holes: the brief is
/// then exactly as before.
fn named_holes(health: &Json) -> Option<Vec<(&'static str, Json)>> {
    use crate::agent_watch::{HOLE_REASONS, MAX_NAME_CHARS, display_name, root_words};
    let holes = &health["agent_devices"]["watch_holes"];
    let sensors = holes["sensors_naming"].as_u64().filter(|n| *n > 0)?;
    let id = |root: &str| -> String {
        root.chars().take(24).filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).collect()
    };
    let groups: Vec<Json> = holes["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .take(crate::agent_watch::MAX_HOLE_GROUPS + 1)
        .map(|g| {
            let roots: Vec<&str> = g["roots"].as_array().into_iter().flatten().filter_map(Json::as_str).collect();
            let mut places: Vec<&'static str> = roots.iter().map(|r| root_words(r)).collect();
            places.dedup();
            json!({
                "sensors": g["sensors"].as_u64().unwrap_or(0),
                "roots": roots.iter().map(|r| id(r)).collect::<Vec<_>>(),
                "places": places,
                "places_more": g["roots_more"].as_u64().unwrap_or(0),
                "other_groups": g["other_groups"] == true,
            })
        })
        .collect();
    let mut by_sensor = Vec::new();
    for entry in health["agent_devices"]["named"].as_array().into_iter().flatten() {
        let h = &entry["health"];
        let Some(rows) = h["fim_hole_roots"].as_array() else { continue };
        let listed: Vec<Json> = rows
            .iter()
            .take(crate::agent_watch::MAX_HOLES_SHOWN)
            .filter_map(|row| {
                let root = row[0].as_str()?;
                let reason = row[1]
                    .as_str()
                    .and_then(|r| HOLE_REASONS.iter().find(|(c, _)| *c == r))
                    .map_or("another reason", |(_, w)| *w);
                Some(json!({"root": id(root), "place": root_words(root), "reason": reason}))
            })
            .collect();
        by_sensor.push(json!({
            "sensor": display_name(entry["name"].as_str().unwrap_or("?"), MAX_NAME_CHARS),
            "holes": listed,
            "more": h["fim_hole_roots_more"].as_u64().unwrap_or(0),
        }));
    }
    Some(vec![
        ("named_sensors", json!(sensors)),
        ("groups", Json::Array(groups)),
        ("by_sensor", Json::Array(by_sensor)),
        ("by_sensor_more", json!(holes["hole_detail_omitted"].as_u64().unwrap_or(0))),
    ])
}

/// "root's SSH keys", "root's SSH keys and the users' crontabs", "a, b and c".
fn and_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Marker rows read when looking for high cases done as announced.
const MAX_DONE_READ: i64 = 4096;

/// Take the high cases done as announced off the agent records' high count, its list and its
/// machines (in `evidence`), and say them on their own: how many, on how many machines, each
/// machine with its count, why, and the first ones. `None` when there are none.
fn done_section(evidence: &mut Json, done: &[DoneAsAnnounced], site: &SiteView) -> Option<Json> {
    if done.is_empty() || !evidence["decisions"]["high"].is_object() {
        return None;
    }
    let ids: std::collections::BTreeSet<i64> = done.iter().map(|d| d.record).collect();
    let high = &mut evidence["decisions"]["high"];
    let mut listed_done = Vec::new();
    if let Some(list) = high["listed"].as_array_mut() {
        list.retain(|item| {
            let gone = item["record"].as_i64().is_some_and(|r| ids.contains(&r));
            if gone {
                listed_done.push(item.clone());
            }
            !gone
        });
    }
    if let Some(n) = high["count"].as_u64() {
        high["count"] = json!(n.saturating_sub(done.len() as u64));
    }
    let mut machines = Machines::default();
    let mut by_why: BTreeMap<&'static str, u64> = BTreeMap::new();
    for d in done {
        let machine = site.devices.get(&d.device).and_then(|id| site.name(id)).unwrap_or(UNNAMED_MACHINE);
        machines.add(machine, 1, u64::from(d.level >= CRITICAL_LEVEL));
        *by_why.entry(d.why).or_default() += 1;
    }
    if let Some(mut all) = Machines::from_json(&high["by_machine"]) {
        all.remove(&machines);
        high["by_machine"] = all.to_json();
    }
    listed_done.truncate(MAX_LISTED);
    let (shown, more, more_cases) = machines.listed(MAX_MACHINES);
    Some(json!({
        "count": done.len(),
        "machines_count": machines.0.len(),
        "machines": shown,
        "machines_more": more,
        "machines_more_cases": more_cases,
        "by_why": by_why,
        "listed": listed_done,
    }))
}

/// Removals, and matched records for each, read when looking for temporary files.
const MAX_TEMPORARY_READ: i64 = 64;

/// High and critical alert-file cases of a day: how many, the first ones listed (with when), and
/// all of them by machine.
type AlertCases = (u64, Vec<(f64, Json)>, Machines);

/// High and critical cases from the alert file (and the other inputs that are not agent
/// records) created that day, in one store's `events`.
/// Over the `events` of the database `schema` (`main`, or the archive attached as `archive`).
fn alert_cases_in(conn: &Connection, schema: &str, site: &SiteView, from: f64, to: f64) -> Result<AlertCases> {
    let field = |path: &str| format!("(CASE WHEN json_valid(body) THEN json_extract(body,'{path}') END)");
    let filter = format!(
        "created>=?1 AND created<?2 AND {sev} IN ('high','critical') AND coalesce({input},'')<>'{agent}'",
        sev = field("$.detector_severity"),
        input = field("$.manager_input"),
        agent = crate::agent_decide::INPUT_NAME,
    );
    let n: i64 =
        conn.query_row(&format!("SELECT count(*) FROM {schema}.events WHERE {filter}"), params![from, to], |r| {
            r.get(0)
        })?;
    // Every one by machine (the agent the alert names), not only those listed.
    let mut machines = Machines::default();
    {
        let mut statement = conn.prepare(&format!(
            "SELECT {agent},count(*),sum(CASE WHEN {sev}='critical' THEN 1 ELSE 0 END) FROM {schema}.events WHERE {filter} \
             GROUP BY 1 LIMIT 4096",
            agent = field("$.source_metadata.agent_id_claim"),
            sev = field("$.detector_severity"),
        ))?;
        let rows = statement.query_map(params![from, to], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (agent, n, critical) = row?;
            let agent = agent.filter(|a| (3..=8).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_digit()));
            let machine = match agent {
                Some(a) => site.name(&a).unwrap_or(UNNAMED_MACHINE),
                None => NO_MACHINE,
            };
            machines.add(machine, to_u64(n), to_u64(critical));
        }
    }
    let mut statement = conn.prepare(&format!(
        "SELECT created,{sev},{sid},{agent},{format},id FROM {schema}.events WHERE {filter} ORDER BY created,id LIMIT ?3",
        sev = field("$.detector_severity"),
        sid = field("$.signature_id"),
        agent = field("$.source_metadata.agent_id_claim"),
        format = field("$.source_format"),
    ))?;
    let rows = statement.query_map(params![from, to, MAX_LISTED as i64], |r| {
        Ok((
            r.get::<_, f64>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut listed = Vec::new();
    for row in rows {
        let (created, severity, sid, agent, format, id) = row?;
        let mut item = alert_item(created, severity.as_deref(), sid, agent, format.as_deref(), site);
        with_event_id(&mut item, format.as_deref(), &id);
        listed.push((created, item));
    }
    Ok((to_u64(n), listed, machines))
}

/// A listed storage or gateway case carries its event id (`event_id`, the manager's own digest
/// form), so the receiver's context can be said beside it ([`add_event_context`]).
fn with_event_id(item: &mut Json, format: Option<&str>, id: &str) {
    let native = matches!(format, Some(crate::review_native::STORAGE_FORMAT | crate::review_native::GATEWAY_FORMAT));
    let shaped = id.len() <= 80 && id.starts_with("evt-") && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if native && shaped {
        put(item, "event_id", json!(id));
        put(
            item,
            "source",
            json!(if format == Some(crate::review_native::STORAGE_FORMAT) { "storage" } else { "gateway" }),
        );
    }
}

/// For each listed storage or gateway case, what the receiver's context files say
/// ([`crate::event_context::brief_words`]): `who` and `repeats` for a storage audit event,
/// `reply` and `title` for a gateway event. Shown only. Nothing without the store.
fn add_event_context(listed: &mut [Json], words: &[(String, Vec<(&'static str, String)>)]) {
    for item in listed.iter_mut() {
        let Some(id) = item["event_id"].as_str().map(str::to_owned) else { continue };
        for (key, text) in words.iter().filter(|(i, _)| *i == id).flat_map(|(_, w)| w) {
            put(item, key, json!(text));
        }
    }
}

/// The context words after a listed storage or gateway case, or nothing.
fn context_words(case: &Json) -> String {
    let mut out = String::new();
    for key in ["who", "repeats", "reply", "title"] {
        if let Some(words) = case[key].as_str() {
            let mut chars = words.chars();
            if let Some(first) = chars.next() {
                out.push_str(&format!(" {}{}.", first.to_ascii_uppercase(), chars.as_str()));
            }
        }
    }
    out
}

/// One high or critical case of the other inputs as the brief lists it.
fn alert_item(
    created: f64,
    severity: Option<&str>,
    sid: Option<String>,
    agent: Option<String>,
    format: Option<&str>,
    site: &SiteView,
) -> Json {
    {
        // A rule number or one of our built-in rule codes is looked up; anything else is not shown.
        let digits = sid.clone().filter(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()));
        let coded_desc = sid.as_deref().and_then(crate::closing::coded_rule_description);
        let rule = rule_key(sid.clone());
        let named = format == Some("wazuh-alert");
        // A flow alert's signature is its type: named by our fixed words, never passed through.
        let flow = format == Some(crate::flow_alerts::FORMAT);
        let flow_words = sid.as_deref().filter(|_| flow).and_then(crate::flow_alerts::type_words);
        let name = match (&digits, named, flow_words, coded_desc) {
            (_, _, Some(words), _) => format!("Flow alert: {words}."),
            (Some(id), true, None, _) => rule_name(id),
            (None, _, None, Some(desc)) => desc.to_owned(),
            (Some(id), false, None, _) => format!("Signature {id} of another input."),
            (None, _, None, None) => "A rule this build cannot name.".to_owned(),
        };
        let agent = agent.filter(|a| (3..=8).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_digit()));
        let machine = agent.as_deref().and_then(|a| site.name(a)).map(str::to_owned);
        let level = if severity == Some("critical") { "critical" } else { "high" };
        json!({"input": if flow { "flow_alerts" } else { "alert_file" }, "rule": rule, "name": name, "level": level, "machine": machine,
               "at": clock(created), "outcome": "case"})
    }
}

/// The high and critical cases of the other inputs from the hot queue's day counts
/// ([`crate::day_counts`]), when the day was counted whole; `Err` with how it was covered if not.
fn alert_cases_counted(conn: &Connection, site: &SiteView, day: i64) -> Result<std::result::Result<AlertCases, Cover>> {
    let cover = crate::day_counts::cover(conn, Kind::Cases, day)?;
    if cover != Cover::Whole {
        return Ok(Err(cover));
    }
    let mut machines = Machines::default();
    let mut n = 0u64;
    for (machine, high, critical) in crate::day_counts::case_rows(conn, day)? {
        let name = if machine.is_empty() { NO_MACHINE } else { site.name(&machine).unwrap_or(UNNAMED_MACHINE) };
        n = n.saturating_add(high);
        machines.add(name, high, critical);
    }
    let listed =
        crate::day_counts::case_high_rows_with_id(conn, day, 2 * crate::day_counts::MAX_LISTED_PER_LEVEL as usize)?
            .into_iter()
            .map(|((created, severity, sid, machine, format), id)| {
                let agent = (!machine.is_empty()).then_some(machine);
                let mut item = alert_item(created, Some(&severity), sid, agent, format.as_deref(), site);
                with_event_id(&mut item, format.as_deref(), &id);
                (created, item)
            })
            .collect();
    Ok(Ok((n, listed, machines)))
}

/// Everything the brief says about one day, as one JSON document. `previous` is the brief of the
/// day before, if one was written; without it the key numbers of that day are computed here.
pub fn build(
    state: &Path,
    site: &SiteView,
    day: i64,
    now: f64,
    log: Option<&DayLog>,
    checker: Option<&BTreeMap<String, u64>>,
) -> Json {
    let mut brief = build_one(state, site, day, now, log, checker);
    let previous =
        read_brief(state, day - 1).ok().flatten().unwrap_or_else(|| build_one(state, site, day - 1, now, log, None));
    let compared = compare(&brief, &previous);
    put(&mut brief, "compared_with_day_before", compared);
    brief
}

/// The key numbers: records, would-be cases, needs-a-person items.
pub fn key_numbers(brief: &Json) -> (Option<u64>, Option<u64>, Option<u64>) {
    let happened = &brief["what_happened"];
    let alerts = happened["alert_file"]["lines"].as_u64();
    let agents = happened["agent_records"]["stored"].as_u64();
    let records = match (alerts, agents, happened["agent_records"].is_null()) {
        (Some(a), Some(b), _) => Some(a.saturating_add(b)),
        (Some(a), None, true) => Some(a),
        _ => None,
    };
    let would_be = happened["decisions"]["would_be_cases"].as_u64();
    let needs = brief["needs_a_person"]["count"].as_u64();
    (records, would_be, needs)
}

fn compare(today: &Json, before: &Json) -> Json {
    let (a, b) = (key_numbers(today), key_numbers(before));
    let diff = |x: Option<u64>, y: Option<u64>| match (x, y) {
        (Some(x), Some(y)) => json!(i128::from(x) - i128::from(y)),
        _ => Json::Null,
    };
    json!({
        "day": before["day"].clone(),
        "records": diff(a.0, b.0),
        "would_be_cases": diff(a.1, b.1),
        "needs_a_person": diff(a.2, b.2),
    })
}

/// Inputs and status files not watched for over an hour that day, at most this many by name.
pub const MAX_NOT_WATCHED: usize = 16;

/// What was not watched that day and what is out of date now (`watching`): the inputs and status
/// files the day log saw stale, missing or failing for over [`crate::freshness::NOT_WATCHED_SECONDS`]
/// (fixed words for inputs, the site's names for status files), the time the manager itself was
/// not running when over an hour, and, from the current health record, the dated items in the
/// calendar's window, the overdue jobs and the old status files. `None` when there is nothing of
/// it, so a brief of a site without it is exactly as before.
fn watching_section(entry: Option<&brief_days::Day>, health: Option<&Json>, day: i64, today: i64) -> Option<Json> {
    let limit = crate::freshness::NOT_WATCHED_SECONDS;
    let mut not_watched: Vec<(&String, u64)> = entry
        .map(|e| e.unwatched.iter().filter(|(_, s)| **s > limit).map(|(k, s)| (k, *s)).collect())
        .unwrap_or_default();
    not_watched.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let more = not_watched.len().saturating_sub(MAX_NOT_WATCHED);
    let listed: Vec<Json> = not_watched
        .iter()
        .take(MAX_NOT_WATCHED)
        .map(|(key, seconds)| {
            let input = key.starts_with("feeds.");
            json!({"key": key, "words": crate::freshness::unwatched_words(key), "input": input, "minutes": seconds.div_ceil(60)})
        })
        .collect();
    let unrun = entry
        .filter(|_| day < today)
        .map(|e| 86_400u64.saturating_sub(e.observed_seconds))
        .filter(|s| *s > limit)
        .map(|s| s.div_ceil(60));
    let f = health.map(|h| &h["freshness"]).filter(|f| f.is_object());
    let names = |key: &str, states: &[&str]| -> Vec<Json> {
        f.and_then(|f| f[key].as_object())
            .map(|m| {
                m.iter()
                    .filter(|(n, v)| {
                        crate::freshness::name_ok(n) && v["state"].as_str().is_some_and(|s| states.contains(&s))
                    })
                    .take(crate::freshness::MAX_STATUS)
                    .map(|(n, v)| json!({"name": n, "state": v["state"]}))
                    .collect()
            })
            .unwrap_or_default()
    };
    let dates: Vec<Json> = f
        .and_then(|f| f["calendar"].as_array())
        .into_iter()
        .flatten()
        .filter(|i| i["level"].is_string())
        .take(crate::freshness::MAX_EXPIRY)
        .cloned()
        .collect();
    let jobs = names("jobs", &["overdue", "no_record"]);
    let status = names("status", &["old", "missing"]);
    if listed.is_empty() && unrun.is_none() && dates.is_empty() && jobs.is_empty() && status.is_empty() {
        return None;
    }
    Some(json!({
        "not_watched": listed,
        "not_watched_more": more,
        "not_watched_over_minutes": limit / 60,
        "manager_not_running_minutes": unrun,
        "dates_now": dates,
        "jobs_overdue_now": jobs,
        "status_files_old_now": status,
    }))
}

/// What reading the day's model reviews gave: its counts, nothing because no reviewer ever kept
/// any here, or nothing because they could not be read. The three stay apart through the brief:
/// an unreadable history is never drawn as 0 calls or as off (28E-M3).
#[derive(Clone, Debug, PartialEq)]
enum ReviewHistory {
    Kept(Json),
    NeverKept,
    Unreadable,
}

/// The brief's `review` section: the day's counts (or `null` with `"history": "not_available"`
/// when they could not be read), the would-closes the model class recorded, and, from the
/// current health record, what the reviewer is doing now, kept apart from the day.
fn review_section(history: &ReviewHistory, reviewer_now: Option<&Json>, closing: &Json) -> Json {
    let now_off = reviewer_now.is_none_or(|r| r["state"].as_str().is_none_or(|s| s == "off"));
    let mut review = match history {
        // Nothing ever kept, and nothing working now: off.
        ReviewHistory::NeverKept if now_off => return json!({"mode": "off"}),
        // A reviewer that never worked kept no counts: it asked nothing.
        ReviewHistory::NeverKept => json!({"calls": 0, "verdicts_by_disposition": {},
                                           "by_outcome": {"verdict": 0, "invalid_answer": 0, "timeout": 0, "transport_error": 0,
                                                          "contract_unsupported": 0}}),
        ReviewHistory::Kept(kept) => kept.clone(),
        // Not known: neither 0 nor off.
        ReviewHistory::Unreadable => {
            json!({"calls": null, "verdicts_by_disposition": null, "by_outcome": null, "history": "not_available"})
        }
    };
    put(&mut review, "would_close_by_model", closing["classes"]["model_expected"]["would_close_day"].clone());
    put(
        &mut review,
        "reviewer_now",
        json!({
            "state": reviewer_now.map(|r| r["state"].clone()),
            "fault": reviewer_now.map(|r| r["fault"].clone()),
            "permit": reviewer_now.map(|r| r["permit"]["state"].clone()),
            "standing_back_until": reviewer_now.map(|r| r["standing_back_until"].clone()),
            "verdict_version_asked": reviewer_now.map(|r| r["verdict_version"]["asked"].clone()),
            "verdict_version_now": reviewer_now.map(|r| r["verdict_version"]["now"].clone()),
            "call_seconds": reviewer_now.map(|r| r["call_seconds"].clone()),
        }),
    );
    // Advice mode (`[review] mode = "advice"`) now: only then, so any other brief is as before.
    // It says what the reviewer does now; the day's own counts say what that day asked.
    if reviewer_now.and_then(|r| r["mode"].as_str()) == Some("advice") {
        put(&mut review, "advice_now", json!(true));
    }
    review
}

fn build_one(
    state: &Path,
    site: &SiteView,
    day: i64,
    now: f64,
    log: Option<&DayLog>,
    checker: Option<&BTreeMap<String, u64>>,
) -> Json {
    let from = (day * 86_400) as f64;
    let to = from + 86_400.0;
    let today = day_of(now);
    let mut reads = Reads { state, missing: Vec::new() };
    let entry = log.and_then(|l| l.days.get(&day));
    let delta = |name: &str| log.and_then(|l| l.delta(day, name));

    // Agent records and decisions: from the day counts when the day was counted whole, else from
    // the rows the store still holds.
    let (cover_records, cover_decisions, counted_evidence, counted_gaps) =
        match reads.evidence(|c| evidence_counted(c, site, day)) {
            Ok(Some(c)) => (Some(c.records), Some(c.decisions), c.evidence, c.gaps),
            Ok(None) | Err(_) => (None, None, None, None),
        };
    let evidence = match counted_evidence {
        Some(counted) => Ok(Some(counted)),
        None => reads.evidence(|c| evidence_section(c, site, from, to)),
    };
    let mut evidence = match evidence {
        Ok(Some(v)) => v,
        Ok(None) => json!({"records": null, "decisions": {"mode": "off"}, "absent": true}),
        Err(_) => {
            reads.missing.push("agent_records");
            json!({"records": null, "decisions": null})
        }
    };
    let gaps = match counted_gaps {
        Some(counted) => Ok(Some(counted)),
        None => reads.evidence(|c| gap_section(c, site, from, to)),
    };
    let sensor_gaps = match gaps {
        Ok(Some(mut v)) => {
            put(&mut v, "partial", json!(evidence["records"]["partial"] == true));
            v
        }
        Ok(None) => Json::Null,
        Err(_) => {
            reads.missing.push("sensor_gaps");
            Json::Null
        }
    };
    let evidence_days = match reads.evidence(|c| evidence_days(c, day)) {
        Ok(Some(v)) => v,
        Ok(None) => {
            json!({"routine_by_kind": {}, "announced": 0, "completed_removals": 0, "temporary_removals": 0, "not_compared": 0,
                           "not_compared_by_status": {}, "mismatches": 0, "mismatch_by_reason": {},
                           "ageing": {"records_sealed": 0, "parts": 0, "parts_expired": 0}})
        }
        Err(_) => {
            reads.missing.push("agent_day_counts");
            Json::Null
        }
    };
    // Closing and actions, from the queue with the ledgers.
    let ledgers = reads.queue(|conn, closings, actions| {
        let closing = if closings { crate::closing::brief_section(conn, day, today)? } else { json!({"mode": "off"}) };
        let ts = spud_proto::types::Timestamp::from_secs_f64(now).map_err(|e| Error::new(e.code()))?;
        let actions =
            if actions { crate::actions::brief_section(conn, &site.actions, day, ts)? } else { json!({"mode": "off"}) };
        let reviews = crate::review_store::brief_counts(conn, day)?;
        Ok((closing, actions, reviews))
    });
    let (closing, actions, reviews) = match ledgers {
        Ok((closing, actions, Some(kept))) => (closing, actions, ReviewHistory::Kept(kept)),
        Ok((closing, actions, None)) => (closing, actions, ReviewHistory::NeverKept),
        Err(_) => {
            reads.missing.push("closing_and_actions");
            (Json::Null, Json::Null, ReviewHistory::Unreadable)
        }
    };
    // Cases from the alert file: the hot queue's day counts when the day was counted whole; else
    // the hot queue, then the archive.
    let (hot, archived, cover_cases) = match reads.queue(|conn, _, _| alert_cases_counted(conn, site, day)) {
        Ok(Ok(cases)) => (Ok(cases), Ok(None), Some(Cover::Whole)),
        // The hot queue and the archive in one read: a case moved from one to the other while
        // the brief reads is counted once (operations review F10). The queue takes no commit
        // while this read holds it, and the move commits both files at once.
        other => {
            let both = reads.queue_and_archive(|conn, archive| {
                let hot = alert_cases_in(conn, "main", site, from, to)?;
                let archived = if archive { Some(alert_cases_in(conn, "archive", site, from, to)?) } else { None };
                Ok((hot, archived))
            });
            let (hot, archived) = match both {
                Ok((hot, archived)) => (Ok(hot), Ok(archived)),
                Err(e) => (Err(Error::new(e.code())), Err(Error::new(e.code()))),
            };
            let cover = match other {
                Ok(Err(cover)) => Some(cover),
                _ => None,
            };
            (hot, archived, cover)
        }
    };
    let catalog = reads.file(CATALOG, |conn| {
        let row: (i64, i64) = conn.query_row(
            "SELECT count(*),coalesce(sum(records),0) FROM segments WHERE phase='sealed' AND sealed>=?1 AND sealed<?2",
            params![from, to],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let since: i64 =
            conn.query_row("SELECT count(*) FROM segments WHERE phase='sealed' AND sealed>=?1", [from], |r| r.get(0))?;
        Ok((to_u64(row.0), to_u64(row.1), since > 0))
    });
    let (cases_sealed, sealed_since) = match &catalog {
        Ok(Some((parts, records, since))) => (json!({"parts": parts, "records": records}), *since),
        Ok(None) => (json!({"parts": 0, "records": 0}), false),
        Err(_) => {
            reads.missing.push("case_catalog");
            (Json::Null, true)
        }
    };
    let (alert_high, alert_listed, alert_machines) = match (&hot, &archived) {
        (Ok(h), Ok(a)) => {
            let (an, al, am) = a.clone().unwrap_or_default();
            let mut listed: Vec<(f64, Json)> = h.1.iter().cloned().chain(al).collect();
            listed.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(std::cmp::Ordering::Equal));
            let mut machines = h.2.clone();
            machines.merge(&am);
            (Some(h.0.saturating_add(an)), listed, Some(machines))
        }
        _ => {
            reads.missing.push("alert_file_cases");
            (None, Vec::new(), None)
        }
    };
    let health = spud_store::fs::read_private_file_bounded(
        &state.join(HEALTH),
        1024 * 1024,
        spud_store::fs::ModeRule::OwnerOnly,
    )
    .ok()
    .and_then(|b| serde_json::from_slice::<Json>(&b).ok());

    // --- High cases done as announced (review 2026-11-27, C7): taken off the high count and its
    // list, shown on a line of their own. Nothing about the case changes.
    let done = match reads.evidence(|c| done_as_announced(c, day)) {
        Ok(found) => found.unwrap_or_default(),
        Err(_) => {
            reads.missing.push("done_as_announced");
            Vec::new()
        }
    };
    let done_section = done_section(&mut evidence, &done, site);

    // --- Needs a person.
    let mut needs: Vec<(&'static str, Json)> = Vec::new();
    let agent_high = evidence["decisions"]["high"]["count"].as_u64();
    let agents_on = evidence["decisions"].get("mode").is_none();
    let high_count = match (alert_high, agent_high, agents_on) {
        (Some(a), Some(b), true) => Some(a.saturating_add(b)),
        (Some(a), _, false) => Some(a),
        _ => None,
    };
    let mut listed: Vec<Json> = evidence["decisions"]["high"]["listed"].as_array().cloned().unwrap_or_default();
    listed.extend(alert_listed.into_iter().map(|(_, v)| v));
    listed.sort_by(|a, b| {
        let rank = |v: &Json| if v["level"] == "critical" { 0 } else { 1 };
        rank(a).cmp(&rank(b)).then(a["at"].as_str().cmp(&b["at"].as_str()))
    });
    listed.truncate(MAX_LISTED);
    // What the receiver's context files say beside listed storage and gateway cases, and the day's
    // count of blocks shaped like late replies (`[feeds.*_context]`; nothing without the store).
    let ids: Vec<String> = listed.iter().filter_map(|c| c["event_id"].as_str().map(str::to_owned)).collect();
    let context_day = match reads.file(crate::event_context::STORE, |conn| {
        let mut words = Vec::new();
        for id in &ids {
            words.push((id.clone(), crate::event_context::brief_words(conn, id)?));
        }
        Ok((words, crate::event_context::day_counts(conn, day)?))
    }) {
        Ok(Some((words, counts))) => {
            add_event_context(&mut listed, &words);
            counts
        }
        Ok(None) => None,
        Err(_) => {
            reads.missing.push("event_context");
            None
        }
    };
    // The machines they were on, all of them counted: only when the count itself is known.
    let machines = high_count.and_then(|_| {
        let mut all = alert_machines.clone()?;
        if agents_on {
            all.merge(&Machines::from_json(&evidence["decisions"]["high"]["by_machine"])?);
        }
        Some(all)
    });
    // Counted whole, cases sealed since are in the count: it is exact.
    let alert_partial = sealed_since && cover_cases != Some(Cover::Whole);
    let mut high_cases = json!({"count": high_count, "partial": alert_partial || evidence["decisions"]["partial"] == true, "listed": listed});
    if let (Some(machines), Some(object)) = (machines, high_cases.as_object_mut()) {
        let (shown, more, more_cases) = machines.listed(MAX_MACHINES);
        object.insert("machines".into(), shown);
        object.insert("machines_more".into(), json!(more));
        object.insert("machines_more_cases".into(), json!(more_cases));
    }
    needs.push(("high_cases", high_cases));
    let names = |ids: Vec<&String>| -> Vec<Json> {
        ids.into_iter().map(|id| json!(site.name(id).unwrap_or("a machine the site does not name"))).collect()
    };
    let held = held_section(entry, site);
    match entry {
        Some(e) => {
            // A machine held back on purpose (that day, or by the site file now) is not silent.
            let is_held = |id: &String| e.held.contains_key(id) || site.held.contains_key(id);
            // For a past day, a sensor that delivers again by the time the brief is written was
            // silent for part of the day only: said on a line of its own, not a thing that needs a
            // person (review 2026-11-27, C8). One still silent, or never delivered, stays.
            let again = |id: &String| day < today && delivering_now(health.as_ref(), id);
            let silent_ids: Vec<&String> = e.silent.iter().filter(|d| !is_held(d) && !again(d)).collect();
            let never_ids: Vec<&String> = e.never_delivered.iter().filter(|d| !is_held(d) && !again(d)).collect();
            let again_ids: Vec<&String> = e
                .silent
                .iter()
                .chain(e.never_delivered.iter().filter(|d| !e.silent.contains(*d)))
                .filter(|d| !is_held(d) && again(d))
                .collect();
            let silent: Vec<&String> = silent_ids
                .iter()
                .copied()
                .chain(never_ids.iter().copied().filter(|d| !e.silent.contains(*d)))
                .collect();
            needs.push((
                "silent_devices",
                json!({"count": silent.len(), "silent": names(silent_ids), "never_delivered": names(never_ids),
                       "delivering_again": names(again_ids)}),
            ));
            let failing: Vec<Json> = e
                .failing
                .iter()
                .map(|(id, n)| json!({"machine": site.name(id).unwrap_or("a machine the site does not name"), "sources": n}))
                .collect();
            needs.push(("failing_sources", json!({"count": failing.len(), "devices": failing})));
            // A store at or past its mark needs a person only when it is heading for its limit:
            // near it, or rising over the last days. One that sits at the level its design keeps
            // it at (the evidence store at its ageing mark, say) is listed apart as steady.
            let mut stores = serde_json::Map::new();
            let mut steady = serde_json::Map::new();
            let mut trend = serde_json::Map::new();
            let fill_of = |d: &brief_days::Day, name: &str| match name {
                "agent_evidence_store" => d.evidence_fill_max,
                "agent_archive" => d.archive_fill_max,
                "working_store" => d.hot_fill_max,
                _ => d.sealed_fill_max,
            };
            let marks = [
                ("agent_evidence_store", crate::agent_age::PRESSURE_FILL),
                ("agent_archive", crate::agent_age::ARCHIVE_WARN_FILL),
                ("working_store", 0.8),
                ("long_term_store", 0.8),
            ];
            for (name, mark) in marks {
                let Some(f) = fill_of(e, name).filter(|f| *f as f64 >= mark * 1000.0) else { continue };
                // The fill of the earliest of the three days before that the log has.
                let before =
                    log.and_then(|l| l.days.range(day - STORE_TREND_DAYS..day).find_map(|(_, d)| fill_of(d, name)));
                let state = match before {
                    _ if f >= STORE_NEAR_LIMIT_PERMILLE => "near_limit",
                    Some(b) if f >= b.saturating_add(STORE_RISE_PERMILLE) => "rising",
                    Some(_) => "steady",
                    None => "unknown",
                };
                trend.insert(name.to_owned(), json!(state));
                if state == "steady" {
                    steady.insert(name.to_owned(), json!(f as f64 / 10.0));
                } else {
                    stores.insert(name.to_owned(), json!(f as f64 / 10.0));
                }
            }
            needs.push((
                "stores_filling",
                json!({"count": stores.len(), "percent": stores, "steady_percent": steady, "trend": trend}),
            ));
            let mut steps = serde_json::Map::new();
            if e.ageing_failing_looks >= 2 {
                steps.insert("ageing".into(), json!(e.ageing_failing_looks));
            }
            if e.closing_errors > 0 {
                steps.insert("closing".into(), json!(e.closing_errors));
            }
            if e.action_errors > 0 {
                steps.insert("actions".into(), json!(e.action_errors));
            }
            needs.push(("steps_failing", json!({"count": steps.len(), "by_step": steps})));
        }
        None => {
            for kind in ["silent_devices", "failing_sources", "stores_filling", "steps_failing"] {
                reads.missing.push(kind);
                needs.push((kind, json!({"count": null})));
            }
        }
    }
    let mismatches = evidence_days["mismatches"].as_u64();
    needs.push((
        "announcement_mismatches",
        json!({"count": mismatches, "by_reason": evidence_days["mismatch_by_reason"].clone()}),
    ));
    match entry {
        Some(e) => {
            let mut lasting = Vec::new();
            for (place, runs) in [("reading", &e.read_errors), ("housekeeping", &e.upkeep_errors)] {
                for (code, run) in runs {
                    if run.over_check > 0 {
                        lasting.push(json!({"code": code, "where": place, "longest_seconds": run.longest_seconds,
                                            "times": run.over_check}));
                    }
                }
            }
            needs.push(("lasting_errors", json!({"count": lasting.len(), "errors": lasting})));
        }
        None => {
            reads.missing.push("lasting_errors");
            needs.push(("lasting_errors", json!({"count": null})));
        }
    }
    match checker {
        Some(sent) => {
            let total: u64 = sent.values().sum();
            needs.push(("stall_messages", json!({"count": total, "by_reason": sent})));
        }
        None => needs.push(("stall_messages", json!({"count": null, "read": false}))),
    }
    // The stall checker's own log is not the manager's; not reading it is not a gap in the brief.
    let complete = needs.iter().all(|(kind, v)| *kind == "stall_messages" || v["count"].is_u64());
    let count: u64 = needs.iter().filter_map(|(_, v)| v["count"].as_u64()).sum();
    let mut needs_object = serde_json::Map::new();
    needs_object.insert("count".into(), json!(count));
    needs_object.insert("complete".into(), json!(complete));
    needs_object.insert(
        "kinds".into(),
        Json::Array(
            needs
                .iter()
                .filter(|(_, v)| v["count"].as_u64().is_some_and(|n| n > 0))
                .map(|(kind, v)| json!({"kind": kind, "count": v["count"]}))
                .collect(),
        ),
    );
    for (kind, value) in needs {
        needs_object.insert(kind.to_owned(), value);
    }
    // Not a kind of "needs a person": its own line, counted nowhere above.
    if let Some(done) = done_section {
        needs_object.insert("done_as_announced".into(), done);
    }

    // --- What happened.
    let alert_file = json!({
        "lines": delta("alerts.lines"),
        "cases": delta("alerts.admitted"),
        "routine": delta("alerts.routine"),
        "duplicates": delta("alerts.duplicates"),
        "rejected": delta("alerts.rejected"),
        "unclassified": delta("alerts.unclassified"),
        "oversize_lines": delta("alerts.oversize_lines"),
        "gaps": delta("alerts.gaps"),
        "admission_errors": delta("alerts.admission_errors"),
    });
    if delta("alerts.lines").is_none() {
        reads.missing.push("alert_file_counts");
    }
    let agent_records = if evidence.get("absent").is_some() {
        Json::Null
    } else {
        let records = &evidence["records"];
        json!({
            "stored": records["stored"],
            "stored_by_counter": delta("agents.stored"),
            "partial": records["partial"],
            "by_device": records["by_device"],
            "unnamed_devices": records["unnamed_devices"],
            "by_source": records["by_source"],
            "duplicates": delta("agents.duplicates"),
            "sequence_gaps": delta("agents.sequence_gaps"),
        })
    };
    let unreadable = json!({
        "alert_file_rejected": delta("alerts.rejected"),
        "alert_file_oversize": delta("alerts.oversize_lines"),
        "agent_lines_rejected": if agent_records.is_null() { json!(0) } else { json!(delta("agents.rejected")) },
        "agent_lines_too_long": evidence["decisions"]["lines_too_long"].clone(),
    });
    let decisions = evidence["decisions"].clone();
    let what_happened = json!({
        "alert_file": alert_file,
        "agent_records": agent_records,
        "decisions": if decisions.get("mode").is_some() { decisions.clone() } else { json!({
            "total": decisions["total"], "partial": decisions["partial"], "by_outcome": decisions["by_outcome"],
            "would_be_cases": decisions["would_be_cases"],
            "cases": decisions["cases"],
        })},
        "top_rules": decisions["top_rules"].clone(),
        "routine_by_kind": evidence_days["routine_by_kind"].clone(),
        "announced_changes": json!({
            "matched": evidence_days["announced"].clone(),
            "completed_removals": evidence_days["completed_removals"].clone(),
            "temporary_removals": evidence_days["temporary_removals"].clone(),
            "not_compared": evidence_days["not_compared"].clone(),
            "not_compared_by_status": evidence_days["not_compared_by_status"].clone(),
        }),
        "first_appearances": closing["first_appearances"].clone(),
        "unreadable_lines": unreadable,
        "sensor_gaps": sensor_gaps,
    });
    let mut what_happened = what_happened;
    // The receiver's context files, only when the site reads them and the day has counts.
    if let Some(counts) = context_day {
        put(&mut what_happened, "event_context", counts);
    }

    // --- Deciding without a person.
    let real = actions["never_acted"]["acted_rows"].as_u64() == Some(0)
        && actions["never_acted"]["dispatching_requests"].as_u64() == Some(0);
    let nothing_real = match (&closing, &actions) {
        (Json::Null, _) | (_, Json::Null) => Json::Null,
        (_, a) if a.get("mode").is_some() => json!(true),
        _ => json!(real),
    };
    // Model reviews: what was asked and answered that day, the would-closes the model class
    // recorded, and (from the current health record) whether the reviewer can work now. A
    // reviewer that cannot work is shown here and nowhere else: it is not a thing to wake a
    // person for.
    let reviewer_now = health.as_ref().map(|h| &h["review"]).filter(|r| r.is_object());
    let review = review_section(&reviews, reviewer_now, &closing);
    let mut deciding = json!({
        "closing": closing,
        "actions": actions,
        "review": review,
        "nothing_closed_or_done_for_real": nothing_real,
    });
    // Line 1, the front line (`[review.front]`): only when it ever kept counts, so a brief of a
    // site without it is exactly as before. Codes and counts only; in trial it clears nothing.
    match reads.queue(|conn, _, _| crate::front_store::brief_counts(conn, day)) {
        Ok(Some(mut front)) => {
            let now = health.as_ref().map(|h| &h["review_front"]).filter(|r| r.is_object());
            put(&mut front, "mode", now.map_or(json!("trial"), |r| r["mode"].clone()));
            put(&mut front, "state_now", json!(now.map(|r| r["state"].clone())));
            put(&mut front, "fault_now", json!(now.map(|r| r["fault"].clone())));
            put(&mut deciding, "front", front);
        }
        Ok(None) => {}
        Err(_) => reads.missing.push("front_line"),
    }
    // Line 3, the big model (`[review.action]`): only when it ever kept counts, so a brief of a
    // site without it is exactly as before. Codes and counts only; in trial it performs nothing.
    match reads.queue(|conn, _, _| crate::action_store::brief_counts(conn, day)) {
        Ok(Some(mut big)) => {
            let now = health.as_ref().map(|h| &h["review_action"]).filter(|r| r.is_object());
            put(&mut big, "mode", json!("trial"));
            put(&mut big, "state_now", json!(now.map(|r| r["state"].clone())));
            put(&mut big, "fault_now", json!(now.map(|r| r["fault"].clone())));
            put(&mut deciding, "big", big);
        }
        Ok(None) => {}
        Err(_) => reads.missing.push("big_model"),
    }
    // The model lines' daily check cases (`[review.canary]`, `[review.front.canary]`): only when
    // a line kept that day, so a brief of a site without them is exactly as before. Codes and
    // counts only; a check case is never a case and decides nothing.
    match reads.queue(|conn, _, _| crate::model_checks::brief_section(conn, day)) {
        Ok(Some(checks)) => put(&mut deciding, "check_cases", checks),
        Ok(None) => {}
        Err(_) => reads.missing.push("check_cases"),
    }
    // Playbooks in shadow (`crate::playbook_shadow`): only when the step kept counts that day, so
    // a brief of a state without them is exactly as before. Codes and counts only; nothing is
    // closed, sent or carried out.
    match reads.queue(|conn, _, _| crate::playbook_shadow::brief_counts(conn, day)) {
        Ok(Some(mut playbooks)) => {
            put(&mut playbooks, "mode", json!("shadow"));
            put(&mut deciding, "playbooks", playbooks);
        }
        Ok(None) => {}
        Err(_) => reads.missing.push("playbooks"),
    }

    // The owner's answers given in the console that day (owner's checks): only when the manager
    // ever took answers in, so a brief of a site without them is exactly as before. Counted for
    // the brief only: none counts towards a closing class going live.
    let owner_answers = match reads.queue(|conn, _, _| crate::owner_checks::brief_counts(conn, day)) {
        Ok(found) => found,
        Err(_) => {
            reads.missing.push("owner_answers");
            None
        }
    };

    // Caps on closing and the daily sample (trial, [`crate::closing_caps`]): only when the closing
    // step ever ran with this build, so a brief of an older state is exactly as before.
    let closing_caps = match reads.queue(|conn, _, _| crate::closing_caps::brief_counts(conn, &site.caps, day)) {
        Ok(found) => found,
        Err(_) => {
            reads.missing.push("closing_caps");
            None
        }
    };

    // Checks by a person, counted with who gave them ([`crate::checks`]): only when this build ever
    // kept checks, so a brief of a site without them is exactly as before.
    let checks = match reads.queue(|conn, _, _| crate::checks::brief_counts(conn, &site.checks, day)) {
        Ok(found) => found,
        Err(_) => {
            reads.missing.push("checks");
            None
        }
    };

    // Settings changed from the console that day: only when the manager ever took a change in,
    // so a brief of a site without them is exactly as before.
    let console_changes = match reads.queue(|conn, _, _| crate::console_changes::brief_counts(conn, day)) {
        Ok(found) => found,
        Err(_) => {
            reads.missing.push("console_changes");
            None
        }
    };

    // --- Sensors with a fault now (from the current health record, like the reviewer's state).
    let faults = match sensor_faults(health.as_ref(), site, now, day) {
        Some(v) => v,
        None => {
            reads.missing.push("sensor_faults");
            json!({"count": null})
        }
    };

    // --- Housekeeping.
    let current_archive =
        health.as_ref().and_then(|h| h["feeds"]["agents"]["store"]["ageing"]["archive_fill"].as_f64());
    let long_term = health.as_ref().and_then(|h| {
        let parts = h["cold"]["sealed_parts"].as_f64()?;
        let limit = h["cold"]["part_limit"].as_f64().filter(|l| *l > 0.0)?;
        Some(parts / limit)
    });
    let (starts, builds, upgrades) = match entry {
        Some(e) => {
            let mut builds: Vec<String> = Vec::new();
            let mut upgrades = 0u64;
            let mut last: Option<String> = log.and_then(|l| {
                l.days.range(..day).rev().find_map(|(_, d)| d.starts.iter().rev().find_map(|s| s.build.clone()))
            });
            for start in &e.starts {
                if let Some(build) = &start.build {
                    if last.as_ref().is_some_and(|b| b != build) {
                        upgrades += 1;
                    }
                    if !builds.contains(build) {
                        builds.push(build.clone());
                    }
                    last = Some(build.clone());
                }
            }
            (json!(e.starts.len()), json!(builds), json!(upgrades))
        }
        None => (Json::Null, Json::Null, Json::Null),
    };
    // Declared jobs (a backup's marker among them) as the health record says now: the site's
    // names and fixed states only. Empty when none is declared.
    let declared_jobs: Vec<Json> = health
        .as_ref()
        .and_then(|h| h["freshness"]["jobs"].as_object())
        .map(|jobs| {
            jobs.iter()
                .filter(|(name, v)| {
                    crate::freshness::name_ok(name)
                        && v["state"].as_str().is_some_and(|s| ["ran", "overdue", "no_record"].contains(&s))
                })
                .take(crate::freshness::MAX_JOBS)
                .map(|(name, v)| {
                    let mut job = json!({"name": name, "state": v["state"]});
                    if let Some(since) = v["since_seconds"].as_f64().filter(|s| s.is_finite() && *s >= 0.0) {
                        job["since_seconds"] = json!(since.round() as u64);
                    }
                    job
                })
                .collect()
        })
        .unwrap_or_default();
    let housekeeping = json!({
        "agent_records": evidence_days["ageing"].clone(),
        "alert_cases_sealed": cases_sealed,
        "agent_archive_fill_now": current_archive,
        "long_term_store_fill_now": long_term,
        "backups": {"known": false, "why": "backups run as their own unit and leave no record in the state directory"},
        "declared_jobs_now": declared_jobs,
        "starts": starts,
        "builds": builds,
        "upgrades": upgrades,
        "watched_seconds": entry.map(|e| e.observed_seconds),
        "pressure_paused_seconds": entry.map(|e| e.pressure_paused_seconds),
        "pressure_paused_backup_seconds": entry.map(|e| e.pressure_paused_backup_seconds),
        "disk_free_min_percent": entry.map(|e| {
            e.disk_free_min.iter().map(|(k, v)| (k.clone(), json!(*v as f64 / 10.0))).collect::<serde_json::Map<_, _>>()
        }),
        "reading_paused_for_room": entry.map(|e| e.paused_polls),
        "day_log_closed": log.map(|l| l.closed(day)),
    });
    reads.missing.sort_unstable();
    reads.missing.dedup();
    let mut brief = json!({
        "schema": SCHEMA,
        "day": date(day),
        "day_number": day,
        "written_at": now,
        "manager_ran": entry.is_some(),
        "needs_a_person": needs_object,
        "what_happened": what_happened,
        "deciding_without_a_person": deciding,
        "sensor_faults": faults,
        "housekeeping": housekeeping,
        "not_available": reads.missing,
    });
    // How this manager's own day counts covered the day ([`crate::day_counts`]): `whole`, `part`
    // (counted from `counted_from`) or `none`; `null` when the store could not be asked.
    let from_times = [cover_records, cover_decisions, cover_cases].into_iter().flatten().filter_map(|c| match c {
        Cover::From(t) => Some(t),
        _ => None,
    });
    let counted_from = from_times.fold(None, |a: Option<f64>, t| Some(a.map_or(t, |a| a.max(t))));
    put(
        &mut brief,
        "day_counts",
        json!({
            "records": cover_records.map(Cover::code),
            "decisions": cover_decisions.map(Cover::code),
            "cases": cover_cases.map(Cover::code),
            "counted_from": counted_from,
        }),
    );
    if let Some(mut answers) = owner_answers {
        // Whether the owner's checks count (`[checks] count_owner`), as the site says now.
        answers["counted"] = json!(site.checks.count_owner);
        put(&mut brief, "owner_answers", answers);
    }
    if let Some(checks) = checks {
        put(&mut brief, "checks", checks);
    }
    if let Some(mut caps) = closing_caps {
        // Each machine past a cap by the site's name for it.
        if let Some(list) = caps["machines_over"].as_array_mut() {
            for m in list.iter_mut() {
                let name = m["machine"]
                    .as_str()
                    .and_then(|id| site.name(id))
                    .unwrap_or("a machine the site does not name")
                    .to_owned();
                m["name"] = json!(name);
            }
        }
        put(&mut brief, "closing_caps", caps);
    }
    if let Some(changes) = console_changes {
        put(&mut brief, "console_changes", changes);
    }
    if let Some(watching) = watching_section(entry, health.as_ref(), day, today) {
        put(&mut brief, "watching", watching);
    }
    if let Some(held) = held {
        put(&mut brief, "held_sensors", held);
    }
    if let Some(ids) = sensor_ids_section(health.as_ref()) {
        put(&mut brief, "sensor_ids", ids);
    }
    if let Some(methods) = methods_not_known_section(health.as_ref()) {
        put(&mut brief, "storage_methods_not_known", methods);
    }
    if let Some(holes) = watch_holes_section(health.as_ref()) {
        put(&mut brief, "watch_holes", holes);
    }
    if let Some(rules) = rules_losing_keys_section(health.as_ref()) {
        put(&mut brief, "rules_not_seeing_everything", rules);
    }
    if let Some(sensor) = network_sensor_section(health.as_ref()) {
        put(&mut brief, "network_sensor", sensor);
    }
    if let Some(readers) = journal_readers_section(health.as_ref(), site) {
        put(&mut brief, "journal_readers", readers);
    }
    brief
}

/// Named sensors whose native system journal reader reports one of its own failing statuses
/// (`crate::agent_watch::STATUS_WORDS`) among the failing sources the health record lists:
/// each with the site's name, the status code and the reader's fault sum
/// (`journal_native_faults`), at most [`MAX_FAULT_LINES`]. `None` when there is none.
fn journal_readers_section(health: Option<&Json>, site: &SiteView) -> Option<Json> {
    let named = health?["agent_devices"]["named"].as_array()?;
    let mut listed = Vec::new();
    for device in named.iter().take(MAX_FAULT_DEVICES) {
        let h = &device["health"];
        let statuses: Vec<&str> = h["failing_sources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row.get(1).and_then(Json::as_str))
            .filter(|status| crate::agent_watch::status_words(status).is_some())
            .collect();
        let Some(status) = statuses.first() else { continue };
        let machine =
            device["agent_id"].as_str().and_then(|id| site.name(id)).unwrap_or("a machine the site does not name");
        listed.push(json!({"machine": machine, "status": status, "faults": h["journal_native_faults"].as_u64()}));
        if listed.len() >= MAX_FAULT_LINES {
            break;
        }
    }
    (!listed.is_empty()).then(|| json!({"listed": listed}))
}

/// Network sensor(s) when any needs a person: from the current health record,
/// `feeds.netsensor.sensor_status` and any secondary `feeds["netsensor:<id>"].sensor_status`
/// when its state is `blind`, `faulted` or `dead`, with the record's age. `None` otherwise.
fn network_sensor_section(health: Option<&Json>) -> Option<Json> {
    let feeds = health?.get("feeds")?.as_object()?;
    let mut bad: Vec<(&str, Option<&str>, &str, Option<u64>)> = Vec::new();
    // Primary first so legacy single-sensor output stays identical when only primary is bad.
    if let Some(v) = feeds.get("netsensor") {
        let status = &v["sensor_status"];
        if let Some(state) = status["state"].as_str().filter(|s| crate::net_context::BAD_SENSOR_STATES.contains(s)) {
            bad.push(("netsensor", v["agent_id"].as_str(), state, status["age_seconds"].as_u64()));
        }
    }
    let mut extra: Vec<(&String, &Json)> = feeds.iter().filter(|(k, _)| k.starts_with("netsensor:")).collect();
    extra.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v) in extra.into_iter().take(16) {
        let status = &v["sensor_status"];
        let Some(state) = status["state"].as_str().filter(|s| crate::net_context::BAD_SENSOR_STATES.contains(s)) else {
            continue;
        };
        let agent_id = v["agent_id"].as_str().or_else(|| k.strip_prefix("netsensor:"));
        bad.push((k.as_str(), agent_id, state, status["age_seconds"].as_u64()));
    }
    let &(first_key, _, first_state, first_age) = bad.first()?;
    if bad.len() == 1 && first_key == "netsensor" {
        return Some(json!({"state": first_state, "age_seconds": first_age}));
    }
    let sensors: Vec<Json> = bad
        .iter()
        .map(|(feed, agent_id, state, age)| {
            json!({"feed": feed, "agent_id": agent_id, "state": state, "age_seconds": age})
        })
        .collect();
    Some(json!({"state": first_state, "age_seconds": first_age, "sensors": sensors}))
}

/// Rules shown in the brief as losing history keys, at most.
const MAX_RULES_LOSING_KEYS: usize = 8;

/// Rules that are not seeing everything (spud-detect's key bound): from the current health
/// record, the rules either rule engine names in `history_key_losses.rules_losing_keys` (the
/// alert-file input's, and the sensors' in `agent_cases`): each by its number and plain name, at
/// most [`MAX_RULES_LOSING_KEYS`], with the count. `None` when no rule is losing keys, so the
/// brief is exactly as before.
fn rules_losing_keys_section(health: Option<&Json>) -> Option<Json> {
    let health = health?;
    let mut ids: Vec<u64> = [&health["history_key_losses"], &health["agent_cases"]["history_key_losses"]]
        .iter()
        .filter_map(|h| h["rules_losing_keys"].as_array())
        .flatten()
        .filter_map(Json::as_u64)
        .filter(|id| *id <= u64::from(u32::MAX))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return None;
    }
    let rules: Vec<Json> = ids
        .iter()
        .take(MAX_RULES_LOSING_KEYS)
        .map(|id| json!({"rule": id, "name": rule_name(&id.to_string())}))
        .collect();
    Some(json!({"count": ids.len(), "rules": rules}))
}

/// Device ids that do not match (ops review F7), from the current health record's
/// `agent_devices`: held ids that never delivered while sensors deliver under ids the site file
/// does not name (an id may be mistyped), and unnamed sensors silent past the limit. Counts only.
/// `None` when neither holds, so a site that names a device before its first delivery, with no
/// unnamed sensor, has a brief exactly as before.
fn sensor_ids_section(health: Option<&Json>) -> Option<Json> {
    let devices = &health?["agent_devices"];
    let n = |v: &Json| v.as_u64().unwrap_or(0);
    let ids = &devices["id_check"];
    let (held_never, unnamed) = (n(&ids["held_never_delivered"]), n(&ids["unnamed_devices"]));
    let unnamed_silent = n(&devices["unnamed"]["silent"]);
    if (held_never == 0 || unnamed == 0) && unnamed_silent == 0 {
        return None;
    }
    Some(json!({
        "held_never_delivered": held_never,
        "named_never_delivered": n(&ids["named_never_delivered"]),
        "unnamed_devices": unnamed,
        "unnamed_silent": unnamed_silent,
    }))
}

/// Sensors the site file holds back on purpose (`held`): seen held in the day log that day, or
/// held by the site file now. Each with the site's name for it, its reason, and whether it
/// delivered that day anyway (`delivered_again`: held on paper, no longer in fact). At most
/// [`MAX_LISTED`] listed, the rest counted in `more`. `None` when no machine is held, so a brief
/// of a site without it is exactly as before. Not counted under "needs a person".
fn held_section(entry: Option<&brief_days::Day>, site: &SiteView) -> Option<Json> {
    let mut held: BTreeMap<&str, &str> = site.held.iter().map(|(id, r)| (id.as_str(), r.as_str())).collect();
    if let Some(e) = entry {
        for (id, reason) in &e.held {
            // Held that day but not in the site file now, and delivering that day: the mark is
            // gone already, so nothing is left to say about it (review 2026-11-27, C8).
            if crate::agent_decide::held_reason_ok(reason)
                && (site.held.contains_key(id) || !e.held_delivered.contains(id))
            {
                held.insert(id.as_str(), reason.as_str());
            }
        }
    }
    if held.is_empty() {
        return None;
    }
    let delivered = |id: &str| entry.is_some_and(|e| e.held_delivered.contains(id));
    // Those that delivered anyway first: they are the ones to look at.
    let mut rows: Vec<(bool, &str, &str)> = held.iter().map(|(id, reason)| (!delivered(id), *id, *reason)).collect();
    rows.sort_unstable();
    let listed: Vec<Json> = rows
        .iter()
        .take(MAX_LISTED)
        .map(|(not_delivered, id, reason)| {
            json!({"machine": site.name(id).unwrap_or("a machine the site does not name"), "reason": reason,
                   "delivered_again": !not_delivered})
        })
        .collect();
    let delivered_again = rows.iter().filter(|r| !r.0).count();
    Some(json!({
        "count": rows.len(),
        "listed": listed,
        "more": rows.len().saturating_sub(MAX_LISTED),
        "delivered_again": delivered_again,
    }))
}

// ----------------------------------------------------------------------------- the text form

/// One plain line when this manager did not count the whole day itself (`day_counts`); `None`
/// when it did, or for a brief written before this build.
pub fn day_counts_words(counts: &Json) -> Option<String> {
    let covers: Vec<&str> = ["records", "decisions", "cases"].iter().filter_map(|k| counts[*k].as_str()).collect();
    if covers.is_empty() || covers.iter().all(|c| *c == "whole") {
        return None;
    }
    let tail = "numbers marked \"at least\" come from what the stores still hold, and some may be missing.";
    match counts["counted_from"].as_f64().filter(|t| t.is_finite() && *t >= 0.0) {
        Some(at) if covers.iter().all(|c| *c != "none") => Some(format!(
            "This manager counted this day itself only from {} UTC (it was started or upgraded then): {tail}",
            clock(at)
        )),
        _ => Some(format!(
            "This manager has no counts of its own for all of this day (it ran an older build, or was not running): {tail}"
        )),
    }
}

/// The machines of a high or critical count in words: "on node-a 3 (1 critical), node-b 1, and 2
/// more machines (5)". Empty when the brief names none (a brief written before this build).
fn machines_words(item: &Json) -> String {
    use crate::agent_watch::{MAX_NAME_CHARS, display_name};
    let mut parts: Vec<String> = item["machines"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_MACHINES)
        .map(|m| {
            let machine = display_name(m["machine"].as_str().unwrap_or("?"), MAX_NAME_CHARS);
            let mut words = format!("{machine} {}", n(&m["count"]));
            if let Some(c) = m["critical"].as_u64().filter(|c| *c > 0) {
                words.push_str(&format!(" ({} critical)", group(c)));
            }
            words
        })
        .collect();
    if parts.is_empty() {
        return String::new();
    }
    if let Some(more) = item["machines_more"].as_u64().filter(|n| *n > 0) {
        parts.push(format!("and {} more machines ({})", group(more), n(&item["machines_more_cases"])));
    }
    format!("on {}", parts.join(", "))
}

/// The day's model reviews, in words. The day's total is every review that day; the part asked
/// as advice is said beside it, and "advice" names the whole day only when the day's own counts
/// show every call was advice (28E-M4). History that could not be read is said to be not
/// available, never 0 asked or off (28E-M3); what is known of the reviewer now is said apart
/// from the day.
fn review_lines(review: &Json, lines: &mut Vec<String>) {
    if !review.is_object() || review.get("mode").is_some() {
        return;
    }
    if review["history"].as_str() == Some("not_available") {
        lines.push("- Model reviews: not available (that day's review counts could not be read).".to_owned());
    } else {
        let calls = review["calls"].as_u64();
        let advice = review["advice"]["calls"].as_u64().unwrap_or(0);
        let all_advice = advice > 0 && calls == Some(advice);
        let outcomes = format!(
            "{} invalid answers, {} timed out, {} could not reach the model",
            n(&review["by_outcome"]["invalid_answer"]),
            n(&review["by_outcome"]["timeout"]),
            n(&review["by_outcome"]["transport_error"]),
        );
        if all_advice {
            lines.push(format!(
                "- Model reviews (advice, no power): {} asked ({}); {outcomes}. None of it reaches closing or actions.",
                n(&review["calls"]),
                counts_line(&review["verdicts_by_disposition"], code_words),
            ));
        } else {
            let asked = if advice > 0 {
                format!("{} asked, {} as advice with no power", n(&review["calls"]), group(advice))
            } else {
                format!("{} asked", n(&review["calls"]))
            };
            lines.push(format!(
                "- Model reviews: {asked} ({}); {outcomes}. Would close by a model's verdict: {}.{}",
                counts_line(&review["verdicts_by_disposition"], code_words),
                n(&review["would_close_by_model"]),
                if advice > 0 { " What was asked as advice reaches neither closing nor actions." } else { "" },
            ));
        }
        let from = &review["from_front"];
        if from.is_object() && advice > 0 {
            lines.push(format!(
                "- Second line behind the front line: {} passed on, {} as the check of the front line's clears, {} without a front-line answer; {} clears left to the front line.",
                n(&from["passed_on"]),
                n(&from["check_sample"]),
                n(&from["front_not_answered"]),
                n(&from["would_clear_not_checked"]),
            ));
        }
    }
    // The version 2 answers, recorded only: how often the rule was called inconsistent, and
    // how often each kind of action was proposed. Said when the day asked in version 2, or
    // completed an assessment or recorded a proposal: an answer that came after midnight to a
    // request of the day before is that day's answer (28E-L1).
    let asked_v2 = review["asked_in_version"]["2"].as_u64().unwrap_or(0);
    let rules = &review["rule_assessments"];
    let answered: u64 = ["consistent", "inconsistent", "not_assessed"].iter().filter_map(|k| rules[*k].as_u64()).sum();
    let proposed: u64 = review["proposed_actions"].as_object().map_or(0, |m| m.values().filter_map(Json::as_u64).sum());
    if asked_v2 > 0 || answered > 0 || proposed > 0 {
        lines.push(format!(
            "- Asked in verdict version 2: {}. The model called the rule inconsistent in {} of {} answers (not sure: {}). Proposed: {}. Recorded only; none of it decides anything.",
            group(asked_v2),
            n(&rules["inconsistent"]),
            group(answered),
            n(&rules["not_assessed"]),
            counts_line(&review["proposed_actions"], code_words),
        ));
    }
    // Cases not asked because their evidence was refused or too large: no call, no place in
    // the budget, and not counted above as model failures.
    let not_asked = &review["not_asked"];
    let refused: u64 =
        not_asked["evidence_refused"].as_object().map_or(0, |m| m.values().filter_map(serde_json::Value::as_u64).sum());
    let over = not_asked["evidence_over_budget"].as_u64().unwrap_or(0);
    if refused + over > 0 {
        lines.push(format!(
            "- Not asked, no call made: {} with evidence that could not be built ({}), {} too large for the model. These are not model failures.",
            group(refused),
            counts_line(&not_asked["evidence_refused"], code_words),
            group(over),
        ));
    }
    // Evidence version 2: how often it was shown, and how many cases of a kind it does not
    // show yet were not asked (also in the line above, under "kind not built").
    let shown_v2 = review["asked_in_evidence_version"]["2"].as_u64().unwrap_or(0);
    let not_built = not_asked["evidence_refused"]["kind_not_built"].as_u64().unwrap_or(0);
    if shown_v2 + not_built > 0 {
        lines.push(format!(
            "- Shown evidence version 2 (real facts from our own sensors) in {} asks; {} cases of a kind it does not show yet were not asked.",
            group(shown_v2),
            group(not_built),
        ));
    }
    let unsupported = review["by_outcome"]["contract_unsupported"].as_u64().unwrap_or(0);
    if unsupported > 0 {
        lines.push(format!("- The model service refused verdict version 2 as unknown {} times.", group(unsupported)));
    }
    if review["version_2_fallbacks"].as_u64().unwrap_or(0) > 0 {
        lines.push(
            "- After three such refusals in a row the reviewer asked in version 1 for the rest of that day.".to_owned(),
        );
    }
    let qualification = review["qualification_calls"].as_u64().unwrap_or(0);
    if qualification > 0 {
        lines.push(format!("- Calls made to qualify a model, from the same budget: {}.", group(qualification)));
    }
    let now = &review["reviewer_now"];
    // A limit for one call other than the default is said (a slow model host).
    if let Some(limit) = now["call_seconds"].as_u64()
        && limit != spud_ai::inference::router::SINGLE_CALL_SECONDS
    {
        lines.push(format!(
            "- Each model call may take up to {limit} seconds (the site's `call_seconds`; the default is {}).",
            spud_ai::inference::router::SINGLE_CALL_SECONDS
        ));
    }
    match now["state"].as_str() {
        Some("fault") => lines.push(format!(
            "- The model reviewer cannot work now: {}.",
            code_words(now["fault"].as_str().unwrap_or("unknown"))
        )),
        Some("standing_back") => {
            lines.push("- The model reviewer is standing back after failures in a row.".to_owned())
        }
        _ => {}
    }
    // Today's mode, said apart from the day's counts: a mode changed since never relabels them.
    if review["advice_now"].as_bool() == Some(true) {
        lines.push("- Now (when this brief was written): the model reviewer asks as advice, with no power.".to_owned());
    }
}

fn n(value: &Json) -> String {
    match value.as_u64() {
        Some(v) => group(v),
        None => match value.as_i64() {
            Some(v) if v < 0 => format!("-{}", group(v.unsigned_abs())),
            _ => "not available".to_owned(),
        },
    }
}

fn group(v: u64) -> String {
    let digits = v.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn signed(value: &Json) -> String {
    match value.as_i64() {
        Some(v) if v > 0 => format!("+{}", group(v.unsigned_abs())),
        Some(v) if v < 0 => format!("-{}", group(v.unsigned_abs())),
        Some(_) => "no change".to_owned(),
        None => "not available".to_owned(),
    }
}

fn counts_line(map: &Json, words: impl Fn(&str) -> String) -> String {
    counts_top(map, words, 6)
}

fn counts_top(map: &Json, words: impl Fn(&str) -> String, top: usize) -> String {
    let Some(object) = map.as_object() else { return "not available".to_owned() };
    let mut parts: Vec<(u64, String)> =
        object.iter().filter_map(|(k, v)| v.as_u64().filter(|n| *n > 0).map(|n| (n, words(k)))).collect();
    if parts.is_empty() {
        return "none".to_owned();
    }
    parts.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let shown: Vec<String> = parts.iter().take(top).map(|(n, w)| format!("{w} {}", group(*n))).collect();
    match parts.len().saturating_sub(top) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// Each playbook's outcomes, the busiest first: `id (routine a, daily b, now c)`, at most eight.
fn playbook_line(map: &Json) -> String {
    let Some(object) = map.as_object() else { return "not available".to_owned() };
    let count = |v: &Json, k: &str| v[k].as_u64().unwrap_or(0);
    let mut rows: Vec<(u64, String)> = object
        .iter()
        .map(|(id, v)| {
            let (r, d, w) = (count(v, "close_routine"), count(v, "daily"), count(v, "now"));
            (r + d + w, format!("{} (routine {}, daily {}, now {})", code_words(id), group(r), group(d), group(w)))
        })
        .collect();
    if rows.is_empty() {
        return "none".to_owned();
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let shown: Vec<String> = rows.iter().take(8).map(|(_, t)| t.clone()).collect();
    match rows.len().saturating_sub(8) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// A code of ours shown as words: underscores to spaces. Anything that is not a code is "other".
fn code_words(code: &str) -> String {
    if code.len() <= 48 && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    {
        code.replace(['_', '.'], " ")
    } else {
        "other".to_owned()
    }
}

/// Closing classes in fixed words.
pub fn closing_class_words(code: &str) -> &'static str {
    match code {
        "unreviewed_after_a_day" => "Closing unreviewed cases",
        "site_binding" => "Closing by a site binding",
        "repeat_of_closed" => "Closing repeats of closed cases",
        "model_expected" => "Closing what a model expected",
        _ => "Closing (other)",
    }
}

fn action_class_words(code: &str) -> &'static str {
    match code {
        "block_address" => "Block one address",
        "restrict_guest" => "Restrict a guest",
        "isolate_guest" => "Isolate a guest",
        "collect_evidence" => "Collect evidence",
        "exact_undo_fix" => "Fix with an exact undo",
        _ => "Other action",
    }
}

/// The plain-words form: at most [`MAX_TEXT_LINES`] lines, fixed words, numbers, our codes and
/// the site's names only.
pub fn render_text(brief: &Json) -> String {
    let mut lines: Vec<String> = Vec::new();
    let day = brief["day"].as_str().filter(|d| brief_days::parse_date(d).is_some()).unwrap_or("an unknown day");
    lines.push(format!("SpudGuard daily brief for {day} (UTC)."));
    if brief["manager_ran"] == false {
        lines.push("The manager's day log has nothing for this day: it was not running, or ran an older build.".into());
    }
    if let Some(line) = day_counts_words(&brief["day_counts"]) {
        lines.push(line);
    }
    let needs = &brief["needs_a_person"];
    let count = needs["count"].as_u64().unwrap_or(0);
    let complete = needs["complete"] == true;
    lines.push(String::new());
    if count == 0 && complete {
        lines.push("Nothing needs a person.".into());
    } else {
        lines.push(if count == 0 {
            "Needs a person: nothing found, but some parts could not be read (below).".to_owned()
        } else {
            format!("Needs a person: {}.", group(count))
        });
        for (kind, words) in NEED_KINDS {
            let item = &needs[kind];
            let c = item["count"].as_u64();
            if c == Some(0) || (kind == "stall_messages" && c.is_none()) {
                continue;
            }
            let detail = match kind {
                "silent_devices" => {
                    let mut all: Vec<String> = Vec::new();
                    for name in item["silent"].as_array().into_iter().flatten().filter_map(Json::as_str) {
                        all.push(format!("{name} (silent)"));
                    }
                    for name in item["never_delivered"].as_array().into_iter().flatten().filter_map(Json::as_str) {
                        all.push(format!("{name} (never delivered)"));
                    }
                    all.join(", ")
                }
                "failing_sources" => item["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|d| format!("{} ({} sources)", d["machine"].as_str().unwrap_or("?"), n(&d["sources"])))
                    .collect::<Vec<_>>()
                    .join(", "),
                "stores_filling" => item["percent"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| {
                        format!("{} {}%", code_words(k), v.as_f64().map_or("?".to_owned(), |f| format!("{f:.0}")))
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                "steps_failing" => counts_line(&item["by_step"], code_words),
                "announcement_mismatches" => counts_line(&item["by_reason"], code_words),
                "lasting_errors" => item["errors"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|e| {
                        format!(
                            "{} ({}, up to {} min)",
                            code_words(e["code"].as_str().unwrap_or("")),
                            e["where"].as_str().filter(|w| matches!(*w, "reading" | "housekeeping")).unwrap_or("?"),
                            e["longest_seconds"].as_u64().unwrap_or(0).div_ceil(60)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                "stall_messages" => counts_line(&item["by_reason"], code_words),
                "high_cases" => machines_words(item),
                _ => String::new(),
            };
            let shown = match c {
                Some(c) if detail.is_empty() => format!("- {words}: {}.", group(c)),
                Some(c) => format!("- {words}: {} ({detail}).", group(c)),
                None => format!("- {words}: not available."),
            };
            lines.push(shown);
            if kind == "high_cases" {
                if item["partial"] == true {
                    lines.push("  (at least: some of the day's cases are already sealed)".into());
                }
                for case in item["listed"].as_array().into_iter().flatten() {
                    lines.push(format!(
                        "  - {} {} on {}: {}{}{}{}",
                        case["at"].as_str().unwrap_or("?"),
                        if case["level"] == "critical" { "critical" } else { "high" },
                        case["machine"].as_str().unwrap_or("a machine the site does not name"),
                        case["name"].as_str().unwrap_or("?"),
                        why_words(case),
                        package_words(case),
                        context_words(case),
                    ));
                }
            }
        }
    }

    // Sensors silent for part of a past day that deliver again (C8): one line, not a thing to do.
    let again: Vec<&str> =
        needs["silent_devices"]["delivering_again"].as_array().into_iter().flatten().filter_map(Json::as_str).collect();
    if !again.is_empty() {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        let shown: Vec<String> = again.iter().take(MAX_LISTED).map(|n| display_name(n, MAX_NAME_CHARS)).collect();
        lines.push(format!(
            "- {} silent for part of the day, delivering again: {}.",
            if again.len() == 1 { "1 sensor was".to_owned() } else { format!("{} sensors were", again.len()) },
            shown.join(", ")
        ));
    }

    // Watched folders the sensors cannot watch (C3): one standing line, a lack of coverage that
    // lasts until it is fixed, not a fault that comes and goes.
    let holes = &brief["watch_holes"];
    if let Some(sensors) = holes["sensors"].as_u64().filter(|n| *n > 0) {
        let reasons: Vec<String> = holes["folders_by_reason"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(code, n)| {
                let words = crate::agent_watch::HOLE_REASONS.iter().find(|(c, _)| *c == code.as_str())?.1;
                Some(format!("{} {words}", n.as_u64()?))
            })
            .collect();
        let folders: u64 =
            holes["folders_by_reason"].as_object().into_iter().flatten().filter_map(|(_, n)| n.as_u64()).sum();
        let mut line = format!(
            "- Coverage: {} cannot watch {} folder(s) they are set to watch ({}). This lasts until it is fixed.",
            if sensors == 1 { "1 sensor".to_owned() } else { format!("{sensors} sensors") },
            folders,
            reasons.join(", ")
        );
        if let Some(down) = holes["root_readers_not_working"].as_u64().filter(|n| *n > 0) {
            line.push_str(&format!(" The root reader is not working on {down}."));
        }
        lines.push(line);
        // By name, grouped (sensors that name their holes; absent in an older brief).
        let groups: Vec<&Json> = holes["groups"].as_array().into_iter().flatten().collect();
        for group in groups.iter().filter(|g| g["other_groups"] != true).take(MAX_HOLE_GROUPS) {
            let n = group["sensors"].as_u64().unwrap_or(0);
            let mut places: Vec<String> =
                group["places"].as_array().into_iter().flatten().filter_map(Json::as_str).map(str::to_owned).collect();
            if let Some(more) = group["places_more"].as_u64().filter(|n| *n > 0) {
                places.push(format!("{more} more place(s)"));
            }
            let places: Vec<&str> = places.iter().map(String::as_str).collect();
            lines.push(format!(
                "  - {} cannot watch {}.",
                if n == 1 { "1 sensor".to_owned() } else { format!("{n} sensors") },
                and_list(&places)
            ));
        }
        let rest: u64 = groups
            .iter()
            .filter(|g| g["other_groups"] == true)
            .chain(groups.iter().filter(|g| g["other_groups"] != true).skip(MAX_HOLE_GROUPS))
            .filter_map(|g| g["sensors"].as_u64())
            .sum();
        if rest > 0 {
            lines
                .push(format!("  - {rest} more sensor(s) lack other places; each sensor is listed in the full brief."));
        }
    }

    // Storage audit calls this build refused for an unknown method (F11): a standing line.
    let unknown = &brief["storage_methods_not_known"];
    if let Some(count) = unknown["count"].as_u64().filter(|n| *n > 0) {
        let methods: Vec<&str> = unknown["methods"].as_array().into_iter().flatten().filter_map(Json::as_str).collect();
        lines.push(format!(
            "- Storage audit: {} call(s) of a method the receiver watches were refused because this manager's list does not know it{}. They are counted, not judged: the manager needs the newer list.",
            group(count),
            if methods.is_empty() { String::new() } else { format!(" ({})", methods.join(", ")) }
        ));
    }

    // High cases that were changes done as announced (C7): one line, not a thing that needs you.
    let done = &needs["done_as_announced"];
    if let Some(count) = done["count"].as_u64().filter(|n| *n > 0) {
        let machines = done["machines_count"].as_u64().unwrap_or(0);
        lines.push(format!(
            "- Done as announced: {} on {} ({}). Not counted above.",
            if count == 1 { "1 change".to_owned() } else { format!("{count} changes") },
            if machines == 1 { "1 machine".to_owned() } else { format!("{machines} machines") },
            machines_words(done),
        ));
        for case in done["listed"].as_array().into_iter().flatten() {
            lines.push(format!(
                "  - {} {} on {}: {}{}",
                case["at"].as_str().unwrap_or("?"),
                if case["level"] == "critical" { "critical" } else { "high" },
                case["machine"].as_str().unwrap_or(UNNAMED_MACHINE),
                case["name"].as_str().unwrap_or("?"),
                why_words(case),
            ));
        }
    }

    // Stores at their mark but steady: not a thing to do, said once. Absent in an older brief.
    let steady = &needs["stores_filling"]["steady_percent"];
    if let Some(map) = steady.as_object().filter(|m| !m.is_empty()) {
        let listed: Vec<String> = map
            .iter()
            .map(|(k, v)| format!("{} {}%", code_words(k), v.as_f64().map_or("?".to_owned(), |f| format!("{f:.0}"))))
            .collect();
        lines.push(format!("- Stores at the level their design keeps them, not rising: {}.", listed.join(", ")));
    }

    // Sensors held back on purpose: the site's names and its fixed-form reasons only. Absent in a
    // brief of a site that holds none.
    let held = &brief["held_sensors"];
    if let Some(total) = held["count"].as_u64().filter(|n| *n > 0) {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        let mut shown: Vec<String> = Vec::new();
        let mut again: Vec<String> = Vec::new();
        for h in held["listed"].as_array().into_iter().flatten().take(MAX_LISTED) {
            let machine = display_name(h["machine"].as_str().unwrap_or("?"), MAX_NAME_CHARS);
            let reason = h["reason"].as_str().filter(|r| crate::agent_decide::held_reason_ok(r)).unwrap_or("?");
            shown.push(format!("{machine}: {reason}"));
            if h["delivered_again"] == true {
                again.push(machine);
            }
        }
        if let Some(more) = held["more"].as_u64().filter(|n| *n > 0) {
            shown.push(format!("and {} more", group(more)));
        }
        lines.push(String::new());
        lines.push(format!("Sensors held back on purpose: {} ({}).", group(total), shown.join(", ")));
        for machine in again {
            lines.push(format!(
                "- {machine} is marked held but delivered records that day: it is no longer held in fact."
            ));
        }
    }

    // Device ids that do not match: counts only. Absent when there is nothing to say.
    let ids = &brief["sensor_ids"];
    if ids.is_object() {
        let n = |key: &str| ids[key].as_u64().unwrap_or(0);
        if n("held_never_delivered") > 0 && n("unnamed_devices") > 0 {
            lines.push(String::new());
            lines.push(format!(
                "- {} held sensor id(s) have never delivered while {} sensor(s) deliver under ids the site file does not name: an id may be mistyped. Compare the site file with `spudd gateway-devices`.",
                group(n("held_never_delivered")),
                group(n("unnamed_devices"))
            ));
        }
        if n("unnamed_silent") > 0 {
            lines.push(format!(
                "- {} sensor(s) the site file does not name have sent nothing past the silence limit.",
                group(n("unnamed_silent"))
            ));
        }
    }

    // Rules not seeing everything (a rule engine ran out of room for what it counts): one line,
    // the rules by their plain names. Absent when no rule is losing keys.
    let losing = &brief["rules_not_seeing_everything"];
    if let Some(rules) = losing["rules"].as_array().filter(|r| !r.is_empty()) {
        let names: Vec<String> = rules
            .iter()
            .map(|r| format!("{} (rule {})", r["name"].as_str().unwrap_or("A rule"), r["rule"].as_u64().unwrap_or(0)))
            .collect();
        let count = losing["count"].as_u64().unwrap_or(rules.len() as u64);
        let more = count.saturating_sub(rules.len() as u64);
        lines.push(String::new());
        lines.push(format!(
            "- A rule is not seeing everything: {}{}. It ran out of room for what it counts, so it may miss a repeat until its window has passed.",
            names.join("; "),
            if more > 0 { format!(" and {more} more") } else { String::new() }
        ));
    }

    // Sensors whose system journal reader fails: fixed words and the site's names. Absent otherwise.
    for r in brief["journal_readers"]["listed"].as_array().into_iter().flatten().take(MAX_FAULT_LINES) {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        let Some(words) = r["status"].as_str().and_then(crate::agent_watch::status_words) else { continue };
        let machine = display_name(r["machine"].as_str().unwrap_or("?"), MAX_NAME_CHARS);
        let mut line = format!("- {machine}: the sensor's system journal reader is not working: {words}");
        if let Some(n) = r["faults"].as_u64().filter(|n| *n > 0) {
            line.push_str(&format!(" ({} read faults counted so far)", group(n)));
        }
        line.push('.');
        lines.push(line);
    }

    // The network sensor(s) when any needs a person: fixed words. Absent otherwise.
    let sensor = &brief["network_sensor"];
    let sensor_words = |state: &str, age: Option<u64>| match state {
        "blind" => "is blind: its interface's link is down, so it sees nothing".to_owned(),
        "faulted" => "stopped on a fault".to_owned(),
        _ => match age {
            Some(age) => format!("has not written its status for {} minutes: it is gone or stuck", age.div_ceil(60)),
            None => "has not written its status: it is gone or stuck".to_owned(),
        },
    };
    if let Some(list) = sensor["sensors"].as_array().filter(|l| !l.is_empty()) {
        lines.push(String::new());
        for item in list {
            let Some(state) = item["state"].as_str() else { continue };
            let words = sensor_words(state, item["age_seconds"].as_u64());
            let label = match item["agent_id"].as_str() {
                Some(id) if item["feed"].as_str() != Some("netsensor") => format!("Network sensor ({id})"),
                _ => "The network sensor".to_owned(),
            };
            lines.push(format!("- {label} {words}."));
        }
    } else if let Some(state) = sensor["state"].as_str() {
        let words = sensor_words(state, sensor["age_seconds"].as_u64());
        lines.push(String::new());
        lines.push(format!("- The network sensor {words}."));
    }

    // Sensors with a fault now: fixed words, numbers and the site's names only. Absent in a brief
    // written before this build.
    let faults = &brief["sensor_faults"];
    if let Some(total) = faults["count"].as_u64().filter(|n| *n > 0) {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        lines.push(String::new());
        lines.push(format!("Sensors with a fault when this brief was written: {}.", group(total)));
        for f in faults["listed"].as_array().into_iter().flatten().take(MAX_FAULT_LINES) {
            let machine = display_name(f["machine"].as_str().unwrap_or("?"), MAX_NAME_CHARS);
            let mut line = format!("- {machine}: {}", condition_words(f["condition"].as_str().unwrap_or("")));
            if let Some(since) = f["since"].as_f64().filter(|s| s.is_finite() && *s >= 0.0) {
                let on = brief_days::date(day_of(since));
                line.push_str(&format!(", since {on} {} UTC", clock(since)));
                if f["since_from"] == "manager" {
                    line.push_str(" (first seen by the manager)");
                }
            }
            if let Some(seen) = f["times_seen"].as_u64() {
                line.push_str(&format!(", seen {} times", group(seen)));
            }
            if let Some(other) = f["other_conditions"].as_u64().filter(|n| *n > 0) {
                line.push_str(&format!(", and {} other conditions", group(other)));
            }
            line.push('.');
            lines.push(line);
        }
        if let Some(more) = faults["more"].as_u64().filter(|n| *n > 0) {
            lines.push(format!("- and {} more sensors with a fault.", group(more)));
        }
        lines.push("A sensor's fault clears itself after a day with nothing new.".into());
    }
    // Sensors that lost file-change records and recovered them: one line, a count. Absent in a
    // brief written before this build.
    if let Some(n) = faults["recovered_file_change_losses"].as_u64().filter(|n| *n > 0) {
        lines.push(format!(
            "Sensors that lost file-change records and read the folders again, so nothing was missed (not a fault): {}.",
            group(n)
        ));
    }
    // Sensors whose every latched condition an announced restart explains: not faults. Absent in
    // a brief written before this build.
    let restarted = &faults["restarted_as_announced"];
    if let Some(total) = restarted["count"].as_u64().filter(|n| *n > 0) {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        lines.push(String::new());
        lines.push(format!("Sensors restarted as announced, not counted as a fault: {}.", group(total)));
        for r in restarted["listed"].as_array().into_iter().flatten().take(MAX_FAULT_LINES) {
            let machine = display_name(r["machine"].as_str().unwrap_or("?"), MAX_NAME_CHARS);
            let mut line = format!("- {machine}: restarted as announced");
            if let Some(at) = r["announced_at"].as_f64().filter(|s| s.is_finite() && *s >= 0.0) {
                line.push_str(&format!(" at {} {} UTC", brief_days::date(day_of(at)), clock(at)));
            }
            if let Some(n) = r["conditions"].as_u64() {
                line.push_str(&format!(", {} conditions after it", group(n)));
            }
            line.push('.');
            lines.push(line);
        }
        if let Some(more) = restarted["more"].as_u64().filter(|n| *n > 0) {
            lines.push(format!("- and {} more sensors restarted as announced.", group(more)));
        }
    }

    // Not watched, and out of date now: fixed words, numbers and the site's names only. Absent in
    // a brief without it.
    let watching = &brief["watching"];
    if watching.is_object() {
        lines.push(String::new());
        lines.push("Not watched, or out of date:".into());
        let listed: Vec<String> = watching["not_watched"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|w| Some(format!("{} ({} min)", w["words"].as_str()?, group(w["minutes"].as_u64()?))))
            .collect();
        if !listed.is_empty() {
            let more = watching["not_watched_more"]
                .as_u64()
                .filter(|n| *n > 0)
                .map_or(String::new(), |n| format!(", and {n} more"));
            lines.push(format!("- Not watched for over an hour: {}{more}.", listed.join(", ")));
        }
        if let Some(m) = watching["manager_not_running_minutes"].as_u64() {
            lines.push(format!("- The manager itself was not running for {} min.", group(m)));
        }
        for d in watching["dates_now"].as_array().into_iter().flatten() {
            let (Some(name), Some(days)) = (d["name"].as_str(), d["days_left"].as_i64()) else { continue };
            let kind = d["kind"].as_str().filter(|k| crate::freshness::KINDS.contains(k)).unwrap_or("item");
            let name = if name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)) {
                name
            } else {
                "?"
            };
            lines.push(if days < 0 {
                format!("- The {kind} {name} has run out.")
            } else {
                format!("- The {kind} {name} runs out in {days} day(s).")
            });
        }
        for (key, words) in
            [("jobs_overdue_now", "Jobs with no recent run"), ("status_files_old_now", "Status files out of date")]
        {
            let names: Vec<&str> =
                watching[key].as_array().into_iter().flatten().filter_map(|j| j["name"].as_str()).collect();
            if !names.is_empty() {
                lines.push(format!("- {words}: {}.", names.join(", ")));
            }
        }
    }

    let happened = &brief["what_happened"];
    lines.push(String::new());
    lines.push("What happened:".into());
    let alerts = &happened["alert_file"];
    lines.push(format!(
        "- Alert file: lines {}, cases {}, routine {}, duplicates {}.",
        n(&alerts["lines"]),
        n(&alerts["cases"]),
        n(&alerts["routine"]),
        n(&alerts["duplicates"])
    ));
    // Firewall blocks and the receiver's reply shape (absent without `[feeds.gateway_context]`).
    let context = &happened["event_context"];
    if let Some(blocks) = context["blocks"].as_u64().filter(|n| *n > 0) {
        lines.push(format!(
            "- Firewall blocks whose context was read: {} of {} looked like late replies between two of our own machines. Each stays as it was.",
            group(context["reply_like"].as_u64().unwrap_or(0)),
            group(blocks)
        ));
    }
    let agents = &happened["agent_records"];
    if agents.is_null() {
        lines.push("- Sensor records: this site has no sensors input.".into());
    } else {
        lines.push(format!(
            "- Sensor records stored: {}{}. By machine: {}. By source: {}.",
            n(&agents["stored"]),
            if agents["partial"] == true { " (at least)" } else { "" },
            {
                let mut by = counts_line(&agents["by_device"], str::to_owned);
                if agents["unnamed_devices"].as_u64().is_some_and(|u| u > 0) {
                    by.push_str(&format!("; unnamed machines {}", n(&agents["unnamed_devices"])));
                }
                by
            },
            counts_line(&agents["by_source"], str::to_owned)
        ));
    }
    // Gaps the sensors reported: fixed words from our own codes, numbers and the site's names
    // only. Absent in a brief written before this build.
    let gaps = &happened["sensor_gaps"];
    if let Some(total) = gaps["total"].as_u64().filter(|n| *n > 0) {
        use crate::agent_watch::{MAX_NAME_CHARS, display_name};
        let at_least = if gaps["partial"] == true { " (at least)" } else { "" };
        lines.push(format!(
            "- Gaps reported by sensors (what a sensor knows it did not see): {}{at_least}.",
            group(total)
        ));
        let count = |v: &Json| group(v.as_u64().unwrap_or(0));
        for sensor in gaps["sensors"].as_array().into_iter().flatten().take(MAX_GAP_SENSORS) {
            let machine = display_name(sensor["machine"].as_str().unwrap_or("?"), MAX_NAME_CHARS);
            let reasons: Vec<String> = sensor["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .take(MAX_GAP_REASONS)
                .map(|r| format!("{} {}", gap_reason_words(r["code"].as_str().unwrap_or("")), count(&r["count"])))
                .collect();
            let mut line = format!("  - {machine}: {}", reasons.join(", "));
            if sensor["more_reasons"].as_u64().is_some_and(|n| n > 0) {
                line.push_str(&format!(
                    ", and {} for {} other reasons",
                    count(&sensor["more_reason_records"]),
                    count(&sensor["more_reasons"])
                ));
            }
            line.push('.');
            lines.push(line);
        }
        if gaps["more_sensors"].as_u64().is_some_and(|n| n > 0) {
            lines.push(format!(
                "  - and {} from {} other sensors.",
                count(&gaps["more_sensor_records"]),
                count(&gaps["more_sensors"])
            ));
        }
        if gaps["unnamed_records"].as_u64().is_some_and(|n| n > 0) {
            lines.push(format!("  - and {} from machines the site does not name.", count(&gaps["unnamed_records"])));
        }
    }
    let decisions = &happened["decisions"];
    if decisions.get("mode").is_some() {
        lines.push("- Decisions about sensor records: off.".into());
    } else {
        lines.push(format!(
            "- Decisions: {} ({}).",
            n(&decisions["total"]),
            counts_line(&decisions["by_outcome"], |k| outcome_words(k).to_owned())
        ));
        let cases = &decisions["cases"];
        if cases.is_object() {
            let mut line = format!("- {} cases from {} records", n(&cases["cases"]), n(&cases["records"]));
            let kinds = cases["by_kind"].as_object().is_some_and(|m| !m.is_empty());
            if cases["folded"] == true && kinds {
                // Only our kind names and numbers.
                let by: Vec<String> = cases["by_kind"]
                    .as_object()
                    .map(|m| m.iter().map(|(k, v)| format!("{k} {} in {}", n(&v["records"]), n(&v["cases"]))).collect())
                    .unwrap_or_default();
                line.push_str(&format!(" (records folded by kind: {})", by.join(", ")));
            }
            line.push('.');
            lines.push(line);
        }
        let top = happened["top_rules"].as_array().cloned().unwrap_or_default();
        if !top.is_empty() {
            lines.push("- Rules with the most would-be cases:".into());
            for rule in top.iter().take(TEXT_RULES) {
                lines.push(format!("  - {}: {}", n(&rule["would_be_cases"]), rule["name"].as_str().unwrap_or("?")));
            }
            if top.len() > TEXT_RULES {
                lines.push(format!("  - {} more rules in the JSON brief.", top.len() - TEXT_RULES));
            }
        }
    }
    lines.push(format!(
        "- Routine matches: {}. First appearances: {}.",
        counts_line(&happened["routine_by_kind"], code_words),
        n(&happened["first_appearances"])
    ));
    let announced = &happened["announced_changes"];
    if !happened["agent_records"].is_null() {
        let mut line = format!(
            "- Announced changes: matched {}, removals completed by an announced replacement {}",
            n(&announced["matched"]),
            n(&announced["completed_removals"])
        );
        if announced["temporary_removals"].as_u64().is_some_and(|t| t > 0) {
            line.push_str(&format!(
                ", temporary files of an announced replacement removed as announced {}",
                n(&announced["temporary_removals"])
            ));
        }
        line.push('.');
        lines.push(line);
        // Announced changes the sensor sent no content for: nothing to compare (review 2026-11-27, C2).
        if let Some(total) = announced["not_compared"].as_u64().filter(|t| *t > 0) {
            let by = &announced["not_compared_by_status"];
            let folder = by["metadata_only"].as_u64().unwrap_or(0);
            let dirs = by["dir"].as_u64().unwrap_or(0);
            // Since the 2026-11-28 fix round only those two are counted here; the rest can be in a
            // brief an earlier build wrote.
            let unread = total.saturating_sub(folder).saturating_sub(dirs);
            let mut why = Vec::new();
            if folder > 0 {
                why.push(format!("{folder} because the sensor sends no content for that folder"));
            }
            if dirs > 0 {
                why.push(format!("{dirs} because a folder has no content to compare"));
            }
            if unread > 0 {
                why.push(format!("{unread} because the sensor could not read their content"));
            }
            lines.push(format!("- {total} announced changes could not be compared: {}.", why.join(", ")));
        }
    }
    let unreadable = &happened["unreadable_lines"];
    lines.push(format!(
        "- Lines that could not be read: alert file refused {}, too long {}; sensors refused {}, too long to read {}.",
        n(&unreadable["alert_file_rejected"]),
        n(&unreadable["alert_file_oversize"]),
        n(&unreadable["agent_lines_rejected"]),
        n(&unreadable["agent_lines_too_long"])
    ));

    let deciding = &brief["deciding_without_a_person"];
    lines.push(String::new());
    lines.push("Deciding without a person:".into());
    let closing = &deciding["closing"];
    if closing.is_null() {
        lines.push("- Closing: not available.".into());
    } else if closing.get("mode").is_some() {
        lines.push("- Closing: off.".into());
    } else {
        let mut none_yet = Vec::new();
        for (code, class) in closing["classes"].as_object().into_iter().flatten() {
            if class["would_close_day"] == 0 && class["would_close_in_all"] == 0 && code != "unreviewed_after_a_day" {
                none_yet.push(closing_class_words(code).to_lowercase());
                continue;
            }
            lines.push(format!(
                "- {}: {} would close that day; {} of {} in all; day {} of {}.",
                closing_class_words(code),
                n(&class["would_close_day"]),
                n(&class["would_close_in_all"]),
                n(&class["would_close_required"]),
                n(&class["days_in_shadow"]),
                n(&class["days_required"]),
            ));
        }
        if !none_yet.is_empty() {
            lines.push(format!("- No would-close yet: {}.", none_yet.join(", ")));
        }
        let aside = &closing["put_aside"];
        lines.push(format!(
            "- Put aside to judge at a day old: put {}, decided {}, dropped {}, waiting now {}.",
            n(&aside["put"]),
            n(&aside["decided"]),
            n(&aside["dropped"]),
            n(&aside["waiting_now"])
        ));
    }
    let actions = &deciding["actions"];
    if actions.is_null() {
        lines.push("- Actions: not available.".into());
    } else if actions.get("mode").is_some() {
        lines.push("- Actions: off (no cases from sensor records).".into());
    } else {
        let mut quiet = Vec::new();
        for (code, class) in actions["classes"].as_object().into_iter().flatten() {
            let busy = class["would_act_day"].as_u64().unwrap_or(0) > 0
                || class["decided_day"].as_u64().unwrap_or(0) > 0
                || code == "block_address";
            if !busy {
                quiet.push(action_class_words(code));
                continue;
            }
            lines.push(format!(
                "- {}: {} would act that day; {} of {} in all; day {} of {}. Not acting because: {}. Not supplied: {}. Limits stopped: {}.",
                action_class_words(code),
                n(&class["would_act_day"]),
                n(&class["would_act_in_all"]),
                n(&class["would_act_required"]),
                n(&class["days_in_shadow"]),
                n(&class["days_required"]),
                counts_top(&class["would_not_act"], code_words, 3),
                counts_top(&class["not_supplied"], code_words, 3),
                group(class["limit_stops_written"].as_u64().unwrap_or(0) + class["limit_stops_counted_only"].as_u64().unwrap_or(0)),
            ));
        }
        if !quiet.is_empty() {
            lines.push(format!("- Nothing decided that day: {}.", quiet.join(", ")));
        }
    }
    review_lines(&deciding["review"], &mut lines);
    let front = &deciding["front"];
    if front.is_object() {
        let sum = |m: &Json| m.as_object().map_or(0, |m| m.values().filter_map(Json::as_u64).sum::<u64>());
        let nonzero = |m: &Json| {
            let mut kept = serde_json::Map::new();
            for (k, v) in m.as_object().into_iter().flatten() {
                if v.as_u64().is_some_and(|n| n > 0) {
                    kept.insert(k.clone(), v.clone());
                }
            }
            Json::Object(kept)
        };
        let (not_asked, refused) = (nonzero(&front["not_asked"]), nonzero(&front["refused"]));
        lines.push(format!(
            "- Front line (trial, clears nothing): {} asked, {} would have cleared, {} passed on; not asked {} ({}); refused {} ({}).",
            n(&front["asked"]),
            n(&front["would_clear"]),
            n(&front["passed_on"]),
            group(sum(&not_asked)),
            counts_line(&not_asked, str::to_owned),
            group(sum(&refused)),
            counts_line(&refused, str::to_owned),
        ));
    }
    let big = &deciding["big"];
    if big.is_object() {
        let agreement = &big["by_agreement"];
        let not_asked = &big["not_asked"];
        let skipped = not_asked.as_object().map_or(0, |m| m.values().filter_map(Json::as_u64).sum::<u64>());
        lines.push(format!(
            "- Big model (trial, performs nothing): {} rounds; {} agreed ({} would act), {} disagreed, {} without a second-line verdict, {} beside advice only, {} timed out, {} refused; not asked {} ({}).",
            n(&big["rounds"]),
            n(&agreement["agreed"]),
            n(&big["results"]["would_act"]),
            n(&agreement["disagreed"]),
            n(&agreement["no_second_line"]),
            n(&agreement["advice_only"]),
            n(&agreement["timed_out"]),
            n(&agreement["refused"]),
            group(skipped),
            counts_line(not_asked, str::to_owned),
        ));
    }
    // One plain line a model line. One wrong answer on one day is not an alarm (answers move
    // between runs, register finding M4): `model_checks::brief_lines` says so and calls out only a
    // case wrong two days running.
    if deciding["check_cases"].is_object() {
        lines.extend(crate::model_checks::brief_lines(&deciding["check_cases"]));
    }
    let playbooks = &deciding["playbooks"];
    if playbooks.is_object() {
        let outcome = &playbooks["by_outcome"];
        lines.push(format!(
            "- Playbooks (shadow, nothing closed, sent or carried out): {} cases matched, {} matched none; would close as routine {}, list daily {}, tell now {}; never excused {}; by playbook {}.",
            n(&playbooks["matched"]),
            n(&playbooks["unmatched"]),
            n(&outcome["close_routine"]),
            n(&outcome["daily"]),
            n(&outcome["now"]),
            counts_line(&playbooks["never_excused"], code_words),
            playbook_line(&playbooks["by_playbook"]),
        ));
    }
    if brief["closing_caps"].is_object() {
        lines.extend(crate::closing_caps::brief_lines(&brief["closing_caps"]));
    }
    let answers = &brief["owner_answers"];
    if answers.is_object() {
        lines.push(format!(
            "- Your answers in the console: {}, of them {} said wrong. {}",
            n(&answers["answers"]),
            n(&answers["said_wrong"]),
            if answers["counted"] == true {
                "An answer about a would-close the daily sample drew counts towards that closing going live; one that disagrees always counts against."
            } else {
                "Recorded, not counted towards any closing going live; one that disagrees with a would-close counts against it."
            },
        ));
    }
    if brief["checks"].is_object() {
        lines.extend(crate::checks::brief_lines(&brief["checks"]));
    }
    let changes = &brief["console_changes"];
    if changes.is_object() {
        lines.push(format!(
            "- Settings changed from the console: {} applied, {} refused, {} put back by the manager.",
            n(&changes["applied"]),
            n(&changes["refused"]),
            n(&changes["rolled_back"]),
        ));
    }
    lines.push(match deciding["nothing_closed_or_done_for_real"].as_bool() {
        Some(true) => "- Nothing was closed or done for real: everything is in shadow.".to_owned(),
        Some(false) => {
            "- WARNING: the action ledger records something done for real. Stop and ask for help.".to_owned()
        }
        None => "- Whether anything was done for real: not available.".to_owned(),
    });

    let house = &brief["housekeeping"];
    lines.push(String::new());
    lines.push("Housekeeping:".into());
    lines.push(format!(
        "- Sensor records sealed: {}, parts {}, parts expired {}. Alert cases sealed: {}, parts {}.",
        n(&house["agent_records"]["records_sealed"]),
        n(&house["agent_records"]["parts"]),
        n(&house["agent_records"]["parts_expired"]),
        n(&house["alert_cases_sealed"]["records"]),
        n(&house["alert_cases_sealed"]["parts"]),
    ));
    let pct = |v: &Json| v.as_f64().map_or("not available".to_owned(), |f| format!("{:.0}%", f * 100.0));
    // Declared jobs (`[[freshness.job]]`, such as the backup's marker) replace "not known".
    let jobs: Vec<String> = house["declared_jobs_now"]
        .as_array()
        .into_iter()
        .flatten()
        .take(crate::freshness::MAX_JOBS)
        .filter_map(|j| {
            let name = j["name"].as_str().filter(|n| crate::freshness::name_ok(n))?;
            let since =
                j["since_seconds"].as_f64().filter(|s| s.is_finite() && *s >= 0.0).map(crate::freshness::span_words);
            Some(match (j["state"].as_str()?, since) {
                ("ran", Some(ago)) => format!("{name} ran within its period ({ago} ago)"),
                ("ran", None) => format!("{name} ran within its period"),
                ("overdue", Some(ago)) => format!("{name} is overdue (last run {ago} ago)"),
                ("overdue", None) => format!("{name} is overdue"),
                ("no_record", _) => format!("{name} has no record of any run"),
                _ => return None,
            })
        })
        .collect();
    let backups = if jobs.is_empty() {
        "Backups: not known to the manager.".to_owned()
    } else {
        format!("Declared jobs (such as backups): {}.", jobs.join(", "))
    };
    lines.push(format!(
        "- Now: sensor archive {} full, long-term case store {} full. {backups}",
        pct(&house["agent_archive_fill_now"]),
        pct(&house["long_term_store_fill_now"])
    ));
    let builds: Vec<String> = house["builds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .filter(|b| b.len() <= 16 && b.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect();
    lines.push(format!(
        "- Starts: {}; upgrades: {}; build {}.",
        n(&house["starts"]),
        n(&house["upgrades"]),
        if builds.is_empty() { "not known".to_owned() } else { builds.join(", ") }
    ));
    let minutes =
        |v: &Json| v.as_u64().map_or("not available".to_owned(), |s| format!("{} min", group(s.div_ceil(60))));
    lines.push(format!(
        "- Watched running: {}. Stood back for host pressure: {}. Times reading paused for room: {}.",
        minutes(&house["watched_seconds"]),
        minutes(&house["pressure_paused_seconds"]),
        n(&house["reading_paused_for_room"])
    ));

    // Standing back while the backup ran: not messaged, said here (absent in an older brief).
    if let Some(s) = house["pressure_paused_backup_seconds"].as_u64().filter(|s| *s > 0) {
        lines.push(format!(
            "- Of that, while the backup ran or had just finished: {} min (no phone message for it).",
            group(s.div_ceil(60))
        ));
    }
    // Free space under the warning mark on a watched file system that day.
    for (place, words) in [("state", "the manager's state"), ("backups", "the backups")] {
        if let Some(free) =
            house["disk_free_min_percent"][place].as_f64().filter(|f| *f < crate::host_watch::WARN_FREE_PERCENT)
        {
            lines.push(format!(
                "- Disk space: the file system of {words} went down to {free:.1}% free (warning under {:.0}%, a message under {:.0}%).",
                crate::host_watch::WARN_FREE_PERCENT,
                crate::host_watch::LOW_FREE_PERCENT
            ));
        }
    }

    let compared = &brief["compared_with_day_before"];
    if !compared.is_null() {
        lines.push(String::new());
        lines.push(format!(
            "Compared with the day before: records {}, would-be cases {}, needs a person {}.",
            signed(&compared["records"]),
            signed(&compared["would_be_cases"]),
            signed(&compared["needs_a_person"])
        ));
    }
    let missing: Vec<String> =
        brief["not_available"].as_array().into_iter().flatten().filter_map(Json::as_str).map(code_words).collect();
    if !missing.is_empty() {
        lines.push(format!("Not available: {}.", missing.join(", ")));
    }
    if lines.len() > MAX_TEXT_LINES {
        let more = lines.len() - (MAX_TEXT_LINES - 1);
        lines.truncate(MAX_TEXT_LINES - 1);
        lines.push(format!("({more} more lines in the JSON brief.)"));
    }
    // The model's digest of the day (`spudd model-digest`), when the caller put an `ok` one in:
    // advisory, labelled, after the brief's own lines and outside their bound.
    if let Some(model) = brief["model_digest"]["text"].as_str() {
        lines.push(String::new());
        lines.extend(crate::model_digest::shown_lines(model));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

// ----------------------------------------------------------------------------- files

fn brief_path(state: &Path, day: i64, extension: &str) -> PathBuf {
    state.join(BRIEFS_DIR).join(format!("{}.{extension}", date(day)))
}

/// The brief written for `day`, if there is one.
pub fn read_brief(state: &Path, day: i64) -> Result<Option<Json>> {
    read_brief_file(&brief_path(state, day, "json"))
}

/// A brief file, if it exists: owner-only, bounded, this schema.
pub fn read_brief_file(path: &Path) -> Result<Option<Json>> {
    match spud_store::fs::read_private_file_bounded(path, MAX_BRIEF_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(bytes) => {
            let value: Json = serde_json::from_slice(&bytes).map_err(|_| Error::new("brief_invalid"))?;
            if value["schema"] != SCHEMA {
                return Err(Error::new("brief_invalid"));
            }
            Ok(Some(value))
        }
        Err(_) if !path.try_exists()? => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if !path.try_exists()? {
        spud_store::fs::create_private_file_excl(path)?;
    }
    spud_store::fs::write_private_file_atomic(path, bytes)?;
    Ok(())
}

/// Brief days present in the briefs directory (by their `.json` file), oldest first.
pub fn written_days(state: &Path) -> Result<Vec<i64>> {
    let dir = state.join(BRIEFS_DIR);
    if !dir.try_exists()? {
        return Ok(Vec::new());
    }
    let mut days = Vec::new();
    for entry in std::fs::read_dir(&dir)?.take(4096) {
        let name = entry?.file_name();
        if let Some(day) = name.to_str().and_then(|n| n.strip_suffix(".json")).and_then(brief_days::parse_date) {
            days.push(day);
        }
    }
    days.sort_unstable();
    Ok(days)
}

/// Build and write the brief for `day`, then keep only the newest [`KEEP_BRIEFS`] days.
pub fn write_day(state: &Path, site: &SiteView, day: i64, now: f64, log: Option<&DayLog>) -> Result<()> {
    write_day_by(state, site, day, now, log, None)
}

/// [`write_day`], recording the running build (`written_by`) when it is known.
pub fn write_day_by(
    state: &Path,
    site: &SiteView,
    day: i64,
    now: f64,
    log: Option<&DayLog>,
    by: Option<&str>,
) -> Result<()> {
    let (_, text, json) = candidate(state, site, day, now, log, by)?;
    store_day(state, day, &text, &json)
}

/// The brief of `day` as it would be written now: the brief, its text form and its JSON bytes.
fn candidate(
    state: &Path,
    site: &SiteView,
    day: i64,
    now: f64,
    log: Option<&DayLog>,
    by: Option<&str>,
) -> Result<(Json, String, Vec<u8>)> {
    let mut brief = build(state, site, day, now, log, None);
    if let Some(build) = by.filter(|b| build_name_ok(b)) {
        put(&mut brief, "written_by", json!(build));
    }
    let text = render_text(&brief);
    let json = serde_json::to_vec_pretty(&brief).map_err(|_| Error::new("brief_encoding"))?;
    Ok((brief, text, json))
}

/// Write the day's two files, then keep only the newest [`KEEP_BRIEFS`] days.
fn store_day(state: &Path, day: i64, text: &str, json: &[u8]) -> Result<()> {
    spud_store::fs::ensure_private_dir(&state.join(BRIEFS_DIR))?;
    write_private(&brief_path(state, day, "txt"), text.as_bytes())?;
    // The `.json` last: its presence says the day is written.
    write_private(&brief_path(state, day, "json"), json)?;
    prune(state)
}

/// What a brief could not count, each as one name: every member of `not_available`
/// (`not_available:<code>`); every kind of `needs_a_person` whose count is null, the stall
/// checker's messages among them (`needs:<kind>`, where `needs_a_person.complete` leaves the
/// stall messages out); every object anywhere in it marked `partial: true` (`partial:<path>`) or
/// `read: false` (`unread:<path>`); and how the day counts covered the day, by rank (`part` adds
/// `day_counts:<kind>:1`, `none` also `:2`, unknown also `:3`). Paths name object members by key
/// and array items by position, at most 16 deep.
pub(crate) fn brief_gaps(brief: &Json) -> std::collections::BTreeSet<String> {
    fn walk(value: &Json, path: &str, depth: usize, out: &mut std::collections::BTreeSet<String>) {
        if depth > 16 {
            return;
        }
        match value {
            Json::Object(map) => {
                if map.get("partial") == Some(&Json::Bool(true)) {
                    out.insert(format!("partial:{path}"));
                }
                if map.get("read") == Some(&Json::Bool(false)) {
                    out.insert(format!("unread:{path}"));
                }
                for (key, member) in map {
                    walk(member, &format!("{path}/{key}"), depth + 1, out);
                }
            }
            Json::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, &format!("{path}/{index}"), depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = std::collections::BTreeSet::new();
    for code in brief["not_available"].as_array().into_iter().flatten() {
        out.insert(format!("not_available:{}", code.as_str().unwrap_or("?")));
    }
    if let Some(needs) = brief["needs_a_person"].as_object() {
        for (kind, value) in needs {
            if value.get("count") == Some(&Json::Null) {
                out.insert(format!("needs:{kind}"));
            }
        }
    }
    for kind in ["records", "decisions", "cases"] {
        let rank = match brief["day_counts"][kind].as_str() {
            Some("whole") => 0,
            Some("part") => 1,
            Some("none") => 2,
            _ => 3,
        };
        for r in 1..=rank {
            out.insert(format!("day_counts:{kind}:{r}"));
        }
    }
    walk(brief, "", 0, &mut out);
    out
}

/// The whole numbers inside each object marked `partial: true` ("at least" counts), by path:
/// its own members and those of objects below it (not inside lists, whose items are not the same
/// thing from one writing to the next), at most 16 deep.
pub(crate) fn partial_numbers(brief: &Json) -> BTreeMap<String, u64> {
    fn numbers(value: &Json, path: &str, depth: usize, out: &mut BTreeMap<String, u64>) {
        let Some(map) = value.as_object().filter(|_| depth <= 16) else { return };
        for (key, member) in map {
            let at = format!("{path}/{key}");
            match member {
                Json::Number(n) => {
                    if let Some(n) = n.as_u64() {
                        out.insert(at, n);
                    }
                }
                Json::Object(_) => numbers(member, &at, depth + 1, out),
                _ => {}
            }
        }
    }
    fn walk(value: &Json, path: &str, depth: usize, out: &mut BTreeMap<String, u64>) {
        if depth > 16 {
            return;
        }
        match value {
            Json::Object(map) => {
                if map.get("partial") == Some(&Json::Bool(true)) {
                    numbers(value, path, depth, out);
                    return;
                }
                for (key, member) in map {
                    walk(member, &format!("{path}/{key}"), depth + 1, out);
                }
            }
            Json::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, &format!("{path}/{index}"), depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    walk(brief, "", 0, &mut out);
    out
}

/// No count that is partial in both briefs is smaller in `candidate` ([`partial_numbers`]): a
/// writing later may see fewer rows of a day already partly sealed, and must not lose them.
fn loses_nothing_partial(candidate: &Json, stored: &Json) -> bool {
    let (before, after) = (partial_parts(stored), partial_parts(candidate));
    // Only members partial in both: a member that became whole was counted again in full.
    before.iter().filter(|(path, _)| after.contains_key(*path)).all(|(path, old)| {
        let Some(new) = after.get(path) else { return true };
        let (old_numbers, new_numbers) = (partial_numbers(old), partial_numbers(new));
        let (old_lists, new_lists) = (list_lengths(old), list_lengths(new));
        // Every number the stored brief has there is still there, and not smaller; every list
        // there is at least as long.
        old_numbers.iter().all(|(p, b)| new_numbers.get(p).is_some_and(|n| n >= b))
            && old_lists.iter().all(|(p, b)| new_lists.get(p).is_some_and(|n| n >= b))
    })
}

/// The objects marked `partial: true` in a brief, by path (the outermost one where they nest).
fn partial_parts(brief: &Json) -> BTreeMap<String, Json> {
    fn walk(value: &Json, path: &str, depth: usize, out: &mut BTreeMap<String, Json>) {
        if depth > 16 {
            return;
        }
        match value {
            Json::Object(map) if map.get("partial") == Some(&Json::Bool(true)) => {
                out.insert(path.to_owned(), value.clone());
            }
            Json::Object(map) => map.iter().for_each(|(k, v)| walk(v, &format!("{path}/{k}"), depth + 1, out)),
            Json::Array(items) => {
                items.iter().enumerate().for_each(|(i, v)| walk(v, &format!("{path}/{i}"), depth + 1, out))
            }
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    walk(brief, "", 0, &mut out);
    out
}

/// The lengths of the lists in a value (in its objects, at most 16 deep), by path.
fn list_lengths(value: &Json) -> BTreeMap<String, u64> {
    fn walk(value: &Json, path: &str, depth: usize, out: &mut BTreeMap<String, u64>) {
        if depth > 16 {
            return;
        }
        match value {
            Json::Object(map) => map.iter().for_each(|(k, v)| walk(v, &format!("{path}/{k}"), depth + 1, out)),
            Json::Array(items) => {
                out.insert(path.to_owned(), items.len() as u64);
            }
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    walk(value, "", 0, &mut out);
    out
}

/// Whether `candidate` is at least as complete as `stored`: everything the candidate could not
/// count ([`brief_gaps`]) the stored brief could not count either, and no count partial in both
/// is smaller in the candidate. So a candidate with a gap the stored brief does not have is never
/// "as complete", however many gaps it closes.
pub(crate) fn at_least_as_complete(candidate: &Json, stored: &Json) -> bool {
    brief_gaps(candidate).is_subset(&brief_gaps(stored)) && loses_nothing_partial(candidate, stored)
}

/// What writing a day again did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wrote {
    Written,
    /// The stored brief was more complete: it stays, the candidate is kept aside.
    Rejected,
    /// A try to improve an incomplete stored brief replaced it ([`improve_day`]).
    Improved,
    /// A try to improve it found nothing better: nothing written, nothing kept aside.
    Unchanged,
    /// As [`Wrote::Rejected`] and [`Wrote::Unchanged`], where the gaps alone would have let the
    /// candidate through but it would lose a count partial in both ([`loses_nothing_partial`]).
    /// Counted apart: the rule errs towards keeping the stored brief (a removal rightly completed
    /// later lowers a still partial count and blocks an improvement).
    RejectedPartial,
    UnchangedPartial,
}

/// Tries a day to improve yesterday's stored brief when it could not count everything.
pub const IMPROVE_TRIES: u32 = 6;
/// Seconds between two such tries, and after the writer's first look since the process started.
pub const IMPROVE_GAP_SECONDS: f64 = 900.0;
pub const IMPROVE_AFTER_START_SECONDS: f64 = 60.0;
/// Where the tries of the day are kept across restarts, in the state directory (not the briefs
/// folder, which holds only briefs and their kept copies): one small file, replaced each try.
pub const IMPROVE_FILE: &str = "brief-improve-tries.state";

/// The tries kept for a day: `(day, tries, next try not before)`. Missing: none yet. Unreadable or
/// of another shape: `Err`, and the caller makes no more tries that day.
fn load_tries(state: &Path) -> std::result::Result<Option<(i64, u32, f64)>, &'static str> {
    let path = state.join(IMPROVE_FILE);
    let bytes = match spud_store::fs::read_private_file_bounded(&path, 4096, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(bytes) => bytes,
        Err(spud_store::StoreError::Missing) => return Ok(None),
        Err(_) => return Err("brief_improve_state_unreadable"),
    };
    let value: Json = serde_json::from_slice(&bytes).map_err(|_| "brief_improve_state_invalid")?;
    match (value["day"].as_i64(), value["tries"].as_u64(), value["after"].as_f64()) {
        (Some(day), Some(tries), Some(after)) if after.is_finite() => {
            Ok(Some((day, u32::try_from(tries).unwrap_or(u32::MAX), after)))
        }
        _ => Err("brief_improve_state_invalid"),
    }
}

fn save_tries(state: &Path, day: i64, tries: u32, after: f64) -> Result<()> {
    let bytes = serde_json::to_vec(&json!({"day": day, "tries": tries, "after": after}))
        .map_err(|_| Error::new("brief_encoding"))?;
    write_private(&state.join(IMPROVE_FILE), &bytes)
}

/// Whether `candidate` is strictly more complete than `stored`: everything it could not count the
/// stored brief could not count either ([`at_least_as_complete`]), and the stored brief could not
/// count something more.
pub(crate) fn more_complete(candidate: &Json, stored: &Json) -> bool {
    let (c, s) = (brief_gaps(candidate), brief_gaps(stored));
    c.is_subset(&s) && c.len() < s.len() && loses_nothing_partial(candidate, stored)
}

/// One try to improve the stored brief of `day`: build it again and store it only when it is
/// strictly more complete ([`more_complete`]) than the stored one, which is replaced without a
/// copy (it could not count everything; the try must not fill the folder). A stored brief that is
/// missing or unreadable is left to the day's own writing; nothing is written then.
fn improve_day(state: &Path, site: &SiteView, day: i64, now: f64, log: Option<&DayLog>, by: &str) -> Result<Wrote> {
    let Ok(Some(stored)) = read_brief(state, day) else { return Ok(Wrote::Unchanged) };
    let (brief, text, json) = candidate(state, site, day, now, log, Some(by))?;
    if !more_complete(&brief, &stored) {
        let (c, s) = (brief_gaps(&brief), brief_gaps(&stored));
        let by_gaps = c.is_subset(&s) && c.len() < s.len();
        return Ok(if by_gaps { Wrote::UnchangedPartial } else { Wrote::Unchanged });
    }
    store_day(state, day, &text, &json)?;
    Ok(Wrote::Improved)
}

/// Remove brief files of days older than the newest [`KEEP_BRIEFS`]. Only files named
/// `YYYY-MM-DD.json` or `YYYY-MM-DD.txt` are touched, and the earlier briefs of a day written
/// again ([`earlier_name`]) once their day is gone or older than the oldest day kept.
pub fn prune(state: &Path) -> Result<()> {
    let dir = state.join(BRIEFS_DIR);
    let mut days: Vec<i64> = Vec::new();
    let mut earlier: Vec<(i64, std::ffi::OsString)> = Vec::new();
    for entry in std::fs::read_dir(&dir)?.take(4096) {
        let name = entry?.file_name();
        let Some(text) = name.to_str() else { continue };
        let day = text.strip_suffix(".json").or_else(|| text.strip_suffix(".txt")).and_then(brief_days::parse_date);
        if let Some(day) = day {
            days.push(day);
        } else if let Some(day) = earlier_day(text) {
            earlier.push((day, name.clone()));
        }
    }
    days.sort_unstable();
    days.dedup();
    let excess = days.len().saturating_sub(KEEP_BRIEFS);
    let remove = |path: PathBuf| -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    };
    let oldest_kept = days.get(excess).copied();
    for day in days.into_iter().take(excess) {
        for extension in ["json", "txt"] {
            remove(brief_path(state, day, extension))?;
        }
    }
    for (day, name) in earlier {
        if oldest_kept.is_none_or(|kept| day < kept) {
            remove(dir.join(name))?;
        }
    }
    Ok(())
}

/// A build name as briefs record it: 1 to 64 lowercase hex characters.
fn build_name_ok(build: &str) -> bool {
    (1..=64).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The file name the earlier brief of `day` is kept under when the day is written again by
/// another build: `YYYY-MM-DD.by-<build>.<extension>` (`unknown` when the earlier writer is not
/// known). No reader of briefs takes it for a brief.
fn earlier_name(day: i64, by: Option<&str>, extension: &str) -> String {
    format!("{}.by-{}.{extension}", date(day), by.filter(|b| build_name_ok(b)).unwrap_or("unknown"))
}

/// The day of an earlier brief's file name ([`earlier_name`]), or `None`.
fn earlier_day(name: &str) -> Option<i64> {
    let stem = name.strip_suffix(".json").or_else(|| name.strip_suffix(".txt"))?;
    let (day, by) = stem.split_once(".by-")?;
    (by == "unknown" || build_name_ok(by)).then(|| brief_days::parse_date(day)).flatten()
}

/// Who wrote a stored brief: its `written_by`, or for a brief of an older build the last build
/// its day log saw start on its day (the build running when it was written, unless the manager
/// was upgraded between midnight and the writing). `None` when neither is known.
fn brief_writer(brief: &Json) -> Option<String> {
    if let Some(by) = brief["written_by"].as_str().filter(|b| build_name_ok(b)) {
        return Some(by.to_owned());
    }
    brief["housekeeping"]["builds"].as_array()?.last()?.as_str().filter(|b| build_name_ok(b)).map(str::to_owned)
}

/// Build the day again; when the stored brief is readable and the candidate is not at least as
/// complete ([`at_least_as_complete`]), keep the stored brief and put the candidate aside under
/// [`earlier_name`] of the running build (unless a file of that name is kept already). Otherwise
/// (better or as good, or the stored brief missing or unreadable) keep a copy of the day's files
/// beside them under [`earlier_name`], then write the day again over them (each file replaced
/// atomically, so a reader never finds the day missing).
fn rewrite_day(
    state: &Path,
    site: &SiteView,
    day: i64,
    now: f64,
    log: Option<&DayLog>,
    earlier: Option<&str>,
    by: &str,
) -> Result<Wrote> {
    let dir = state.join(BRIEFS_DIR);
    let (brief, text, json) = candidate(state, site, day, now, log, Some(by))?;
    if let Ok(Some(stored)) = read_brief(state, day)
        && !at_least_as_complete(&brief, &stored)
    {
        for (extension, bytes) in [("txt", text.as_bytes()), ("json", json.as_slice())] {
            let aside = dir.join(earlier_name(day, Some(by), extension));
            if !aside.try_exists()? {
                write_private(&aside, bytes)?;
            }
        }
        let by_gaps = brief_gaps(&brief).is_subset(&brief_gaps(&stored));
        return Ok(if by_gaps { Wrote::RejectedPartial } else { Wrote::Rejected });
    }
    for extension in ["txt", "json"] {
        let from = brief_path(state, day, extension);
        match spud_store::fs::read_private_file_bounded(&from, MAX_BRIEF_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(bytes) => write_private(&dir.join(earlier_name(day, earlier, extension)), &bytes)?,
            Err(_) if !from.try_exists()? => {}
            Err(e) => return Err(e.into()),
        }
    }
    store_day(state, day, &text, &json)?;
    Ok(Wrote::Written)
}

// ----------------------------------------------------------------------------- written by itself

/// The day the live state directory began: the time its marker file was written (once, when
/// the directory was first used, or when a snapshot was restored into it). `None` if unreadable.
fn state_began(state: &Path) -> Option<i64> {
    let meta = std::fs::symlink_metadata(state.join("SHADOW-LIVE")).ok()?;
    let secs = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs_f64();
    Some(day_of(secs))
}

/// Writes yesterday's brief once a day from upkeep, in a background thread.
pub struct Writer {
    state: PathBuf,
    site: SiteView,
    job: Option<(i64, std::thread::JoinHandle<Result<Wrote>>)>,
    /// The running build, once the day log knows it ([`Writer::note_build`]).
    build: Option<String>,
    /// `(day, build)` pairs already looked at for writing again: at most once per day per build.
    looked_again: Option<(i64, String)>,
    /// The job running writes a day again (written by `.1` before).
    again: Option<Option<String>>,
    pub rewritten: u64,
    /// Tries to improve yesterday's incomplete stored brief: the day they were for, how many so
    /// far, when the next may start; how many improved it since start, and the last day improved.
    improve_day: Option<i64>,
    pub improve_tries: u32,
    improve_after: f64,
    pub improved: u64,
    pub last_improved_day: Option<i64>,
    /// Why the kept tries could not be read or written (then no more tries that day).
    improve_error: Option<&'static str>,
    /// Kept tries that could not be read, put aside and started again ([`IMPROVE_FILE`]).
    improve_state_reset: u64,
    /// Candidates refused only because a count partial in both would shrink or disappear.
    pub partial_refusals: u64,
    /// The writer's first look since the process started.
    first_tick: Option<f64>,
    /// Days not written again because the stored brief was more complete.
    pub rejected_rewrites: u64,
    pub last_rejected_day: Option<i64>,
    pub last_rewritten_day: Option<i64>,
    pub last_rewritten_from: Option<String>,
    /// Every day up to and including this one is written (or not due); looked at again when the
    /// day changes.
    done_through: Option<i64>,
    retry_after: f64,
    pub last_day: Option<i64>,
    pub last_written_at: Option<f64>,
    pub written: u64,
    pub failures: u64,
    pub last_error: Option<&'static str>,
}

impl Writer {
    pub fn new(state: &Path, site: &SiteConfig) -> Self {
        Writer {
            state: state.to_owned(),
            site: SiteView::of(site),
            job: None,
            build: None,
            looked_again: None,
            again: None,
            rewritten: 0,
            improve_day: None,
            improve_tries: 0,
            improve_after: 0.0,
            improved: 0,
            last_improved_day: None,
            improve_error: None,
            improve_state_reset: 0,
            partial_refusals: 0,
            first_tick: None,
            rejected_rewrites: 0,
            last_rejected_day: None,
            last_rewritten_day: None,
            last_rewritten_from: None,
            done_through: None,
            retry_after: 0.0,
            last_day: None,
            last_written_at: None,
            written: 0,
            failures: 0,
            last_error: None,
        }
    }

    /// The oldest day due: not before the state directory or the day log began, within
    /// [`CATCH_UP_DAYS`], ended, closed in the log (a later day has its first look), and
    /// without a brief file. A day the log has nothing for is still due: a manager started
    /// after midnight, for the first time with a day log, writes the day before.
    fn due(&mut self, today: i64, log: &DayLog) -> Result<Option<i64>> {
        let yesterday = today - 1;
        if self.done_through.is_some_and(|d| d >= yesterday) {
            return Ok(None);
        }
        let began = state_began(&self.state);
        let first = match (log.first_day, began) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return Ok(None),
        };
        let written = written_days(&self.state)?;
        for day in (today - CATCH_UP_DAYS).max(first)..=yesterday {
            if !written.contains(&day) && log.closed(day) {
                return Ok(Some(day));
            }
        }
        self.done_through = Some(yesterday);
        Ok(None)
    }

    /// Once per upkeep: collect a finished job, and start the next one when a day is due and
    /// the manager is not standing back, or has stood back past [`LATE_SECONDS`] into the day:
    /// the daily message is sent every day, and a brief written late is better than none.
    pub fn tick(&mut self, now: f64, standing_back: bool, log: &DayLog) {
        let first = *self.first_tick.get_or_insert(now);
        if self.job.as_ref().is_some_and(|(_, h)| h.is_finished()) {
            self.collect(now);
        }
        let late = now - (day_of(now) * 86_400) as f64 >= LATE_SECONDS;
        if self.job.is_some() || (standing_back && !late) || now < self.retry_after {
            return;
        }
        let day = match self.due(day_of(now), log) {
            Ok(Some(day)) => day,
            Ok(None) => {
                self.again_if_due(now, log);
                if self.job.is_none() && !standing_back && now - first >= IMPROVE_AFTER_START_SECONDS {
                    self.improve_if_due(now, log);
                }
                return;
            }
            Err(error) => {
                self.fail(now, error.code());
                return;
            }
        };
        let (state, site, log, by) = (self.state.clone(), self.site.clone(), log.clone(), self.build.clone());
        match std::thread::Builder::new()
            .name("spudd-brief".into())
            .spawn(move || write_day_by(&state, &site, day, now, Some(&log), by.as_deref()).map(|()| Wrote::Written))
        {
            Ok(handle) => self.job = Some((day, handle)),
            Err(_) => self.fail(now, "brief_thread"),
        }
    }

    /// The running build, as the day log learnt it (from upkeep, before [`Writer::tick`]).
    pub fn note_build(&mut self, build: Option<&str>) {
        if self.build.is_none() {
            self.build = build.filter(|b| build_name_ok(b)).map(str::to_owned);
        }
    }

    /// Yesterday's stored brief, written by another build than the one running: write it again
    /// once (see the module comment). Looked at once per day per build.
    fn again_if_due(&mut self, now: f64, log: &DayLog) {
        let Some(build) = self.build.clone() else { return };
        let day = day_of(now) - 1;
        if self.looked_again.as_ref().is_some_and(|(d, b)| *d == day && *b == build) {
            return;
        }
        let stored = match read_brief(&self.state, day) {
            Ok(Some(brief)) => brief,
            Ok(None) => {
                self.looked_again = Some((day, build));
                return;
            }
            Err(error) => {
                self.looked_again = Some((day, build));
                self.fail(now, error.code());
                return;
            }
        };
        self.looked_again = Some((day, build.clone()));
        let earlier = brief_writer(&stored);
        if earlier.as_deref() == Some(build.as_str()) {
            return;
        }
        let (state, site, log, by, from) = (self.state.clone(), self.site.clone(), log.clone(), build, earlier.clone());
        match std::thread::Builder::new()
            .name("spudd-brief".into())
            .spawn(move || rewrite_day(&state, &site, day, now, Some(&log), from.as_deref(), &by))
        {
            Ok(handle) => {
                self.job = Some((day, handle));
                self.again = Some(earlier);
            }
            Err(_) => self.fail(now, "brief_thread"),
        }
    }

    /// Whether a try to improve yesterday's stored brief may start now, counted when it may: the
    /// build is known, yesterday's brief is stored, readable and could not count everything
    /// ([`brief_gaps`] not empty), fewer than [`IMPROVE_TRIES`] tries were made for it, and the
    /// last one was at least [`IMPROVE_GAP_SECONDS`] ago. The tries and the spacing are per day,
    /// kept in [`IMPROVE_FILE`] across restarts. The caller makes sure no job runs, the
    /// manager is not standing back and the process has run [`IMPROVE_AFTER_START_SECONDS`].
    fn improve_slot(&mut self, now: f64) -> Option<(i64, String)> {
        let build = self.build.clone()?;
        let day = day_of(now) - 1;
        if self.improve_day != Some(day) {
            // The day's tries so far, as kept across restarts; none kept for this day: none.
            self.improve_day = Some(day);
            (self.improve_tries, self.improve_after) = match load_tries(&self.state) {
                Ok(Some((kept, tries, after))) if kept == day => (tries, after),
                Ok(_) => (0, 0.0),
                Err(code) => {
                    // Put aside under a dated name and started again, so one bad file does not stop
                    // the tries for good; when it cannot be put aside, no tries today.
                    self.improve_error = Some(code);
                    let from = self.state.join(IMPROVE_FILE);
                    let to = self.state.join(format!("{IMPROVE_FILE}.bad-{}", date(day_of(now))));
                    match std::fs::rename(&from, &to) {
                        Ok(()) => {
                            self.improve_state_reset = self.improve_state_reset.saturating_add(1);
                            (0, 0.0)
                        }
                        Err(_) => (IMPROVE_TRIES, 0.0),
                    }
                }
            };
        }
        if self.improve_tries >= IMPROVE_TRIES || now < self.improve_after {
            return None;
        }
        let stored = read_brief(&self.state, day).ok().flatten()?;
        if brief_gaps(&stored).is_empty() {
            return None;
        }
        self.improve_tries += 1;
        self.improve_after = now + IMPROVE_GAP_SECONDS;
        if let Err(error) = save_tries(&self.state, day, self.improve_tries, self.improve_after) {
            // Not kept: no try, and none more today, so a restart cannot exceed the bound.
            self.improve_error = Some(error.code());
            self.improve_tries = IMPROVE_TRIES;
            return None;
        }
        Some((day, build))
    }

    /// Start one try to improve yesterday's stored brief, when [`Writer::improve_slot`] allows it.
    fn improve_if_due(&mut self, now: f64, log: &DayLog) {
        let Some((day, by)) = self.improve_slot(now) else { return };
        let (state, site, log) = (self.state.clone(), self.site.clone(), log.clone());
        match std::thread::Builder::new()
            .name("spudd-brief".into())
            .spawn(move || improve_day(&state, &site, day, now, Some(&log), &by))
        {
            Ok(handle) => self.job = Some((day, handle)),
            Err(_) => self.fail(now, "brief_thread"),
        }
    }

    fn fail(&mut self, now: f64, code: &'static str) {
        self.failures = self.failures.saturating_add(1);
        self.last_error = Some(code);
        self.retry_after = now + RETRY_SECONDS;
    }

    fn collect(&mut self, now: f64) {
        let Some((day, handle)) = self.job.take() else { return };
        let again = self.again.take();
        match handle.join() {
            Ok(Ok(Wrote::Improved)) => {
                self.improved = self.improved.saturating_add(1);
                self.last_improved_day = Some(day);
            }
            Ok(Ok(Wrote::Unchanged)) => {}
            Ok(Ok(Wrote::UnchangedPartial)) => self.partial_refusals = self.partial_refusals.saturating_add(1),
            Ok(Ok(Wrote::RejectedPartial)) => {
                self.partial_refusals = self.partial_refusals.saturating_add(1);
                self.rejected_rewrites = self.rejected_rewrites.saturating_add(1);
                self.last_rejected_day = Some(day);
            }
            Ok(Ok(Wrote::Rejected)) => {
                // Nothing was written: the stored brief stays. Not a failure.
                self.rejected_rewrites = self.rejected_rewrites.saturating_add(1);
                self.last_rejected_day = Some(day);
            }
            Ok(Ok(Wrote::Written)) => {
                self.last_day = Some(self.last_day.map_or(day, |d| d.max(day)));
                self.last_written_at = Some(now);
                self.written = self.written.saturating_add(1);
                self.last_error = None;
                if let Some(from) = again {
                    self.rewritten = self.rewritten.saturating_add(1);
                    self.last_rewritten_day = Some(day);
                    self.last_rewritten_from = Some(from.unwrap_or_else(|| "unknown".to_owned()));
                }
            }
            Ok(Err(error)) => self.fail(now, error.code()),
            Err(_) => self.fail(now, "brief_thread"),
        }
    }

    /// Wait for a running brief to finish and record it. For close, and for tests.
    pub fn finish(&mut self, now: f64) {
        if self.job.is_some() {
            self.collect(now);
        }
    }

    /// The `brief` object of the health record.
    pub fn health(&self) -> Json {
        json!({
            "last_day": self.last_day.map(date),
            "last_written_at": self.last_written_at,
            "written_since_start": self.written,
            "running": self.job.is_some(),
            "failures": self.failures,
            "last_error": self.last_error,
            // Yesterday's brief written again by the running build after an upgrade
            // (`brief.writer.written_again` in the health record).
            "written_again": {
                "build": self.build,
                "rewritten_since_start": self.rewritten,
                "last_rewritten_day": self.last_rewritten_day.map(date),
                "last_rewritten_from": self.last_rewritten_from,
                // Added 2026-11-28: the last day not written again because its stored brief
                // was more complete (the candidate is kept beside it).
                "last_rejected_day": self.last_rejected_day.map(date),
            },
            // Added 2026-11-28: days not written again since start, because the stored brief was
            // more complete than what this build could write.
            "rejected_rewrites": self.rejected_rewrites,
            // Added 2026-11-28: tries to improve yesterday's stored brief when it could not count
            // everything (at most 6 a day, 15 minutes apart, never while standing back), how many
            // replaced it since start, and the last day so improved.
            "improve": {
                // Tries for `tries_for_day` (yesterday when they were made); set again to 0 at
                // the first look of a new day.
                "tries_today": self.improve_tries,
                "tries_for_day": self.improve_day.map(date),
                "state_error": self.improve_error,
                // Added in the second fix round: kept tries that could not be read, put aside and
                // started again since start; candidates refused only because a count partial in
                // both briefs would shrink or disappear (with a rewrite, also in
                // `rejected_rewrites`).
                "state_reset": self.improve_state_reset,
                "partial_refusals": self.partial_refusals,
                "improved_since_start": self.improved,
                "last_improved_day": self.last_improved_day.map(date),
            },
        })
    }
}

// ----------------------------------------------------------------------------- the command

/// The stall checker's messages of `day`, from its own day file (see
/// [`crate::brief_digest::checker_day_counts`]). `None` when it cannot be read.
fn checker_counts(path: Option<&Path>, day: i64) -> Option<BTreeMap<String, u64>> {
    crate::brief_digest::checker_day_counts(path?, day)
}

/// What `spudd daily-brief` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// The brief as JSON.
    Json,
    /// The brief in plain words.
    Text,
    /// The stall checker's daily phone message for the brief: its title, an empty line, and its
    /// body, exactly as the checker would send it the day after.
    Digest,
}

/// `spudd daily-brief`: print the brief of `day` (default: yesterday) as JSON, in plain words,
/// or as the daily phone message. Read-only.
pub fn run(
    state: &Path,
    site: &SiteConfig,
    day: Option<&str>,
    form: Form,
    checker_days: Option<&Path>,
    now: f64,
    out: &mut dyn std::io::Write,
) -> Result<()> {
    crate::agent_decide::check_state_path(state)?;
    let day = match day {
        Some(d) => brief_days::parse_date(d).ok_or(Error::new("brief_day_invalid"))?,
        None => day_of(now) - 1,
    };
    if day > day_of(now) {
        return Err(Error::new("brief_day_invalid"));
    }
    let log = brief_days::read(state).ok().flatten();
    let checker = checker_counts(checker_days, day);
    if form == Form::Digest {
        // The checker reads the brief file the manager wrote; before it is written, the brief
        // it would write.
        let brief = match read_brief(state, day)? {
            Some(brief) => brief,
            None => build(state, &SiteView::of(site), day, now, log.as_ref(), checker.as_ref()),
        };
        let sent: BTreeMap<i64, BTreeMap<String, u64>> = checker.map(|c| [(day, c)].into()).unwrap_or_default();
        let body = crate::brief_digest::body_of(&brief, day, day + 1, &sent);
        out.write_all(format!("{}\n\n{body}\n", crate::brief_digest::DIGEST_TITLE).as_bytes())?;
        return Ok(());
    }
    let mut brief = build(state, &SiteView::of(site), day, now, log.as_ref(), checker.as_ref());
    if form == Form::Text {
        // The model's advisory digest of the day, shown under the brief when one was answered.
        if let Some(text) = crate::model_digest::ok_text(state, day) {
            put(&mut brief, "model_digest", json!({"text": text}));
        }
        out.write_all(render_text(&brief).as_bytes())?;
    } else {
        let mut bytes = serde_json::to_vec_pretty(&brief).map_err(|_| Error::new("brief_encoding"))?;
        bytes.push(b'\n');
        out.write_all(&bytes)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod one_read_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Operations review F10: the hot queue and the archive are read in one transaction (the
    /// archive attached to the queue's connection), so a case the hold moves between them is
    /// counted once. Here: one case in each, both counted, through the one read.
    #[test]
    fn the_hot_queue_and_the_archive_are_read_in_one_transaction() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        for (file, id) in [(QUEUE, "evt-hot"), (ARCHIVE, "evt-archived")] {
            let path = dir.path().join(file);
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY, created REAL NOT NULL, body TEXT NOT NULL);")
                .unwrap();
            conn.execute(
                "INSERT INTO events VALUES(?1,100.0,'{\"detector_severity\":\"high\",\"source_metadata\":{\"agent_id_claim\":\"002\"}}')",
                [id],
            )
            .unwrap();
            drop(conn);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let reads = Reads { state: dir.path(), missing: Vec::new() };
        let site = SiteView::default();
        let (hot, archived) = reads
            .queue_and_archive(|conn, archive| {
                let hot = alert_cases_in(conn, "main", &site, 0.0, 86_400.0)?;
                Ok((hot.0, if archive { Some(alert_cases_in(conn, "archive", &site, 0.0, 86_400.0)?.0) } else { None }))
            })
            .unwrap();
        assert_eq!((hot, archived), (1, Some(1)));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod announced_tests {
    use super::*;

    const DAY: i64 = 20_833;
    const H: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn file_change(observed_ms: i64, new_sha256: Option<&str>) -> Vec<u8> {
        let data: spud_proto::Value = spud_proto::strict::parse(
            format!(r#"{{"new":{{"sha256":{}}}}}"#, new_sha256.map_or("null".to_owned(), |h| format!("\"{h}\"")))
                .as_bytes(),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        spud_wire::msg::EventRecord {
            source: "fim".into(),
            boot_id: None,
            cursor: None,
            observed_ms,
            received_ms: observed_ms,
            truncated: false,
            gap: false,
            body: spud_proto::Value::Object(spud_proto::map_of([("data", data)])),
        }
        .canonical_bytes(16_384)
        .unwrap()
    }

    fn store() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT NOT NULL, record BLOB NOT NULL);\
             CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, observed_ms INTEGER NOT NULL);\
             CREATE TABLE agent_announced(record INTEGER PRIMARY KEY, marker TEXT NOT NULL, reason TEXT, day INTEGER NOT NULL, \
             mismatch TEXT, hash_status TEXT, completes INTEGER);\
             CREATE TABLE agent_announced_removals(record INTEGER PRIMARY KEY, asset TEXT NOT NULL, path TEXT NOT NULL, \
             observed_ms INTEGER NOT NULL, sha256 TEXT, day INTEGER NOT NULL);",
        )
        .unwrap();
        conn
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        conn: &Connection,
        record: i64,
        device: &str,
        observed_ms: i64,
        bytes: &[u8],
        marker: &str,
        mismatch: Option<&str>,
        status: Option<&str>,
    ) {
        conn.execute("INSERT INTO agent_records(id,device,record) VALUES(?1,?2,?3)", params![record, device, bytes])
            .unwrap();
        conn.execute(
            "INSERT INTO agent_decisions(record,device,observed_ms) VALUES(?1,?2,?3)",
            params![record, device, observed_ms],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO agent_announced(record,marker,reason,day,mismatch,hash_status) VALUES(?1,?2,'upgrade',?3,?4,?5)",
            params![record, marker, DAY, mismatch, status],
        )
        .unwrap();
    }

    /// Review 2026-11-27, C2: an announced change in a folder the sensor reports without content
    /// is "could not be compared", not a mismatch; a removed temporary file whose content is the
    /// content of an announced change matched on the same sensor in the window is done as
    /// announced; a link, an unknown status, another content and a removal with no such match stay
    /// mismatches. All read from rows as the running build writes them.
    #[test]
    fn announced_changes_that_cannot_be_compared_and_temporary_files_are_not_mismatches() {
        let conn = store();
        let t = DAY * 86_400_000;
        for (n, status) in [
            (1, Some("metadata_only")),
            (2, Some("metadata_only")),
            (3, Some("oversize")),
            (4, Some("link")),
            (5, None),
        ] {
            row(
                &conn,
                n,
                "dev-a",
                t + n,
                &file_change(t + n, None),
                "announcement_mismatch",
                Some("no_content_hash"),
                status,
            );
        }
        row(
            &conn,
            6,
            "dev-a",
            t + 6,
            &file_change(t + 6, Some("22")),
            "announcement_mismatch",
            Some("other_content"),
            None,
        );
        // The installer: the temporary file announced by its hash, then renamed over the real path,
        // which matched; the sensor reports the temporary file's removal.
        row(&conn, 10, "dev-b", t + 10_000, &file_change(t + 10_000, Some(H)), "announced", None, None);
        row(
            &conn,
            11,
            "dev-b",
            t + 11_000,
            &file_change(t + 11_000, None),
            "announcement_mismatch",
            Some("removed"),
            None,
        );
        conn.execute(
            "INSERT INTO agent_announced_removals VALUES(11,'003','/etc/app/x.conf.tmp',?1,?2,?3)",
            params![t + 11_000, H, DAY],
        )
        .unwrap();
        row(&conn, 12, "dev-b", t + 12_000, &file_change(t + 12_000, Some(H)), "announced", None, None);
        // A removal of other content, and one on another sensor: still mismatches.
        row(
            &conn,
            20,
            "dev-b",
            t + 20_000,
            &file_change(t + 20_000, None),
            "announcement_mismatch",
            Some("removed"),
            None,
        );
        conn.execute(
            "INSERT INTO agent_announced_removals VALUES(20,'003','/etc/app/y.conf',?1,?2,?3)",
            params![t + 20_000, "33".repeat(32), DAY],
        )
        .unwrap();
        row(
            &conn,
            21,
            "dev-c",
            t + 21_000,
            &file_change(t + 21_000, None),
            "announcement_mismatch",
            Some("removed"),
            None,
        );
        conn.execute(
            "INSERT INTO agent_announced_removals VALUES(21,'004','/etc/app/x.conf.tmp',?1,?2,?3)",
            params![t + 21_000, H, DAY],
        )
        .unwrap();
        let days = evidence_days(&conn, DAY).unwrap();
        // Since the 2026-11-28 review (finding 3): only what carries no content on purpose cannot be
        // compared; a file too large to hash (`oversize`) is not explained and counts as a mismatch.
        assert_eq!(days["not_compared"], 2, "{days}");
        assert_eq!(days["not_compared_by_status"], json!({"metadata_only": 2}));
        assert_eq!(days["temporary_removals"], 1);
        assert_eq!(days["announced"], 2);
        assert_eq!(
            days["mismatch_by_reason"],
            json!({"no_content_hash": 3, "other_content": 1, "removed": 2}),
            "{days}"
        );
        assert_eq!(days["mismatches"], 6);
        // The health record's list classifies each mark as the count does: the same five, newest
        // first, the temporary file left out.
        conn.execute_batch("ALTER TABLE agent_decisions ADD COLUMN decided REAL NOT NULL DEFAULT 0").unwrap();
        let listed = unresolved_marks(&conn, DAY, 100).unwrap();
        let codes: Vec<(i64, &str)> = listed.iter().map(|m| (m.record, m.code)).collect();
        assert_eq!(
            codes,
            vec![
                (21, "removed"),
                (20, "removed"),
                (6, "other_content"),
                (5, "no_content_hash"),
                (4, "no_content_hash"),
                (3, "no_content_hash")
            ]
        );
        assert_eq!(listed.len() as u64, announcement_day(&conn, DAY).unwrap().unresolved());
        assert_eq!(unresolved_marks(&conn, DAY, 2).unwrap().len(), 2, "bounded");
    }

    /// A removal an announced replacement completed is counted once, as completed. Before
    /// 2026-11-28 it could also be found a temporary file and taken off the removals a second
    /// time, hiding a removal nothing explains.
    #[test]
    fn a_completed_removal_is_not_also_taken_off_as_a_temporary_file() {
        let conn = store();
        conn.execute_batch("ALTER TABLE agent_decisions ADD COLUMN decided REAL NOT NULL DEFAULT 0").unwrap();
        let t = DAY * 86_400_000;
        row(&conn, 10, "dev-b", t + 10_000, &file_change(t + 10_000, Some(H)), "announced", None, None);
        // Removed, with the announced content, and completed by record 12.
        row(
            &conn,
            11,
            "dev-b",
            t + 11_000,
            &file_change(t + 11_000, None),
            "announcement_mismatch",
            Some("removed"),
            None,
        );
        conn.execute(
            "INSERT INTO agent_announced_removals VALUES(11,'003','/etc/app/x.conf',?1,?2,?3)",
            params![t + 11_000, H, DAY],
        )
        .unwrap();
        row(&conn, 12, "dev-b", t + 12_000, &file_change(t + 12_000, Some(H)), "announced", None, None);
        conn.execute("UPDATE agent_announced SET completes=11 WHERE record=12", []).unwrap();
        // A removal of other content nothing explains.
        row(
            &conn,
            20,
            "dev-b",
            t + 20_000,
            &file_change(t + 20_000, None),
            "announcement_mismatch",
            Some("removed"),
            None,
        );
        conn.execute(
            "INSERT INTO agent_announced_removals VALUES(20,'003','/etc/app/y.conf',?1,?2,?3)",
            params![t + 20_000, "33".repeat(32), DAY],
        )
        .unwrap();
        let days = evidence_days(&conn, DAY).unwrap();
        assert_eq!(
            (days["completed_removals"].as_u64(), days["temporary_removals"].as_u64()),
            (Some(1), Some(0)),
            "{days}"
        );
        assert_eq!(days["mismatch_by_reason"], json!({"removed": 1}), "{days}");
        let listed = unresolved_marks(&conn, DAY, 100).unwrap();
        assert_eq!(listed.iter().map(|m| m.record).collect::<Vec<_>>(), vec![20]);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod rewrite_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The comparison: a gap the stored brief does not have makes a candidate less complete,
    /// whatever else it counts, the stall checker's messages included; the same gaps or fewer is
    /// as complete.
    #[test]
    fn a_brief_with_a_gap_the_stored_one_lacks_is_never_as_complete() {
        let complete = json!({
            "not_available": [],
            "needs_a_person": {"count": 2, "complete": true, "high_cases": {"count": 2, "partial": false},
                               "stall_messages": {"count": 0, "by_reason": {}}},
            "day_counts": {"records": "whole", "decisions": "whole", "cases": "whole"},
        });
        assert!(brief_gaps(&complete).is_empty(), "{:?}", brief_gaps(&complete));
        assert!(at_least_as_complete(&complete, &complete));
        // The stall messages could not be read: `complete` stays true, but the brief has a gap.
        let mut unread = complete.clone();
        unread["needs_a_person"]["stall_messages"] = json!({"count": null, "read": false});
        assert_eq!(unread["needs_a_person"]["complete"], true);
        assert!(!at_least_as_complete(&unread, &complete));
        assert!(at_least_as_complete(&complete, &unread));
        // A count marked partial, a read that failed, day counts from part of the day.
        for edit in [
            |b: &mut Json| b["needs_a_person"]["high_cases"]["partial"] = json!(true),
            |b: &mut Json| b["not_available"] = json!(["agent_records"]),
            |b: &mut Json| b["day_counts"]["decisions"] = json!("part"),
            |b: &mut Json| b["needs_a_person"]["high_cases"]["count"] = json!(null),
        ] {
            let mut less = complete.clone();
            edit(&mut less);
            assert!(!at_least_as_complete(&less, &complete), "{less}");
            assert!(at_least_as_complete(&complete, &less), "{less}");
        }
        // Trading one gap for another is not as complete either.
        let mut a = complete.clone();
        a["not_available"] = json!(["agent_records"]);
        let mut b = complete.clone();
        b["not_available"] = json!(["sensor_gaps"]);
        assert!(!at_least_as_complete(&a, &b) && !at_least_as_complete(&b, &a));
        // Day counts by rank: `part` is better than `none`.
        let mut part = complete.clone();
        part["day_counts"]["records"] = json!("part");
        let mut none = complete.clone();
        none["day_counts"]["records"] = json!("none");
        assert!(at_least_as_complete(&part, &none) && !at_least_as_complete(&none, &part));
        // A count partial in both may not be smaller in the candidate, even when it closes another
        // gap (records sealed between the two writings: 100, then 50).
        let mut stored = complete.clone();
        stored["what_happened"] =
            json!({"agents": {"records": {"count": 100, "partial": true, "by_source": {"tail": 100}}}});
        stored["not_available"] = json!(["sensor_gaps"]);
        let mut fewer = stored.clone();
        fewer["what_happened"]["agents"]["records"] = json!({"count": 50, "partial": true, "by_source": {"tail": 50}});
        fewer["not_available"] = json!([]);
        assert!(!at_least_as_complete(&fewer, &stored) && !more_complete(&fewer, &stored));
        let mut more = fewer.clone();
        more["what_happened"]["agents"]["records"] = json!({"count": 120, "partial": true, "by_source": {"tail": 120}});
        assert!(at_least_as_complete(&more, &stored) && more_complete(&more, &stored));
        // Nor may a number there disappear (a source the stored brief counted), nor a list there
        // get shorter.
        let mut dropped = more.clone();
        dropped["what_happened"]["agents"]["records"] = json!({"count": 120, "partial": true, "by_source": {}});
        assert!(!at_least_as_complete(&dropped, &stored) && !more_complete(&dropped, &stored));
        let mut listed = stored.clone();
        listed["what_happened"]["agents"]["records"]["listed"] = json!([1, 2, 3]);
        let mut shorter = more.clone();
        shorter["what_happened"]["agents"]["records"]["listed"] = json!([1]);
        assert!(!more_complete(&shorter, &listed));
        shorter["what_happened"]["agents"]["records"]["listed"] = json!([1, 2, 3, 4]);
        assert!(more_complete(&shorter, &listed));
        // A member that became whole was counted again in full: no restriction.
        let mut whole = more.clone();
        whole["what_happened"]["agents"]["records"] = json!({"count": 10, "partial": false});
        assert!(more_complete(&whole, &stored));
    }

    fn state() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        spud_store::fs::ensure_private_dir(&state.join(BRIEFS_DIR)).unwrap();
        (dir, state)
    }

    /// Review of 2026-11-28 (the Needs you paper, F7): a stored brief more complete than what the
    /// running build can write again is kept; the candidate is put aside under the running
    /// build's name and the writer counts it. A stored brief that is less complete, missing or
    /// unreadable is written again as before.
    #[test]
    fn a_complete_stored_brief_is_never_replaced_by_a_less_complete_one() {
        let (_dir, state) = state();
        let site = SiteView::of(&SiteConfig::default());
        let day = 20_000;
        let now = ((day + 1) * 86_400 + 600) as f64;
        // What this build writes for the day here: its stores are absent, so it has gaps.
        let (written, _, _) = candidate(&state, &site, day, now, None, Some("abcdef12")).unwrap();
        assert!(!brief_gaps(&written).is_empty(), "{written}");
        // Stored: the same brief, every count read, by another build.
        let mut stored = written.clone();
        stored["not_available"] = json!([]);
        stored["written_by"] = json!("0123456789abcdef");
        stored["day_counts"] = json!({"records": "whole", "decisions": "whole", "cases": "whole"});
        if let Some(needs) = stored["needs_a_person"].as_object_mut() {
            for (_, kind) in needs.iter_mut() {
                if kind.get("count") == Some(&Json::Null) {
                    kind["count"] = json!(0);
                }
            }
        }
        fn clear(v: &mut Json) {
            match v {
                Json::Object(map) => {
                    if map.get("partial") == Some(&Json::Bool(true)) {
                        map.insert("partial".into(), json!(false));
                    }
                    if map.get("read") == Some(&Json::Bool(false)) {
                        map.insert("read".into(), json!(true));
                    }
                    map.values_mut().for_each(clear);
                }
                Json::Array(items) => items.iter_mut().for_each(clear),
                _ => {}
            }
        }
        clear(&mut stored);
        assert!(brief_gaps(&stored).is_empty(), "{:?}", brief_gaps(&stored));
        let bytes = serde_json::to_vec_pretty(&stored).unwrap();
        write_private(&brief_path(&state, day, "json"), &bytes).unwrap();
        write_private(&brief_path(&state, day, "txt"), b"stored").unwrap();
        let wrote = rewrite_day(&state, &site, day, now, None, Some("0123456789abcdef"), "abcdef12").unwrap();
        assert_eq!(wrote, Wrote::Rejected);
        assert_eq!(std::fs::read(brief_path(&state, day, "json")).unwrap(), bytes, "the stored brief stays");
        assert_eq!(std::fs::read(brief_path(&state, day, "txt")).unwrap(), b"stored");
        let aside = state.join(BRIEFS_DIR).join(earlier_name(day, Some("abcdef12"), "json"));
        let kept: Json = serde_json::from_slice(&std::fs::read(&aside).unwrap()).unwrap();
        assert_eq!(kept["written_by"], "abcdef12");
        assert!(state.join(BRIEFS_DIR).join(earlier_name(day, Some("abcdef12"), "txt")).exists());
        assert_eq!(written_days(&state).unwrap(), vec![day], "the kept candidate is not a brief to the readers");
        // Stored less complete than the candidate (every gap and one more): written again.
        let mut worse = written.clone();
        worse["not_available"].as_array_mut().unwrap().push(json!("another_store"));
        worse["written_by"] = json!("0123456789abcdef");
        write_private(&brief_path(&state, day, "json"), &serde_json::to_vec_pretty(&worse).unwrap()).unwrap();
        assert_eq!(
            rewrite_day(&state, &site, day, now, None, Some("0123456789abcdef"), "abcdef12").unwrap(),
            Wrote::Written
        );
        assert_eq!(read_brief(&state, day).unwrap().unwrap()["written_by"], "abcdef12");
        // Unreadable: written as before.
        write_private(&brief_path(&state, day, "json"), b"not json").unwrap();
        assert_eq!(rewrite_day(&state, &site, day, now, None, None, "abcdef12").unwrap(), Wrote::Written);
        assert_eq!(read_brief(&state, day).unwrap().unwrap()["written_by"], "abcdef12");
        // Missing: written as before.
        std::fs::remove_file(brief_path(&state, day, "json")).unwrap();
        assert_eq!(rewrite_day(&state, &site, day, now, None, None, "abcdef12").unwrap(), Wrote::Written);
        assert!(read_brief(&state, day).unwrap().is_some());
    }

    /// The coordinator's follow-up of 2026-11-28: a stored brief of yesterday that could not count
    /// everything is tried again, at most [`IMPROVE_TRIES`] times a day and
    /// [`IMPROVE_GAP_SECONDS`] apart, and replaced only by one strictly more complete; once it is
    /// complete no try is made. Nothing is put aside by a try.
    #[test]
    fn an_incomplete_stored_brief_is_tried_again_a_bounded_number_of_times_and_replaced_only_when_better() {
        let (_dir, state) = state();
        let site = SiteView::of(&SiteConfig::default());
        let day = 20_000;
        let mut now = ((day + 1) * 86_400 + 3_600) as f64;
        let (written, _, _) = candidate(&state, &site, day, now, None, Some("abcdef12")).unwrap();
        // Stored: what this build writes, and one gap more (a read that failed at the time).
        let mut stored = written.clone();
        stored["not_available"].as_array_mut().unwrap().push(json!("agent_records"));
        stored["written_by"] = json!("0123456789abcdef");
        write_private(&brief_path(&state, day, "json"), &serde_json::to_vec_pretty(&stored).unwrap()).unwrap();
        assert!(more_complete(&written, &stored) && !more_complete(&written, &written));
        let mut writer = Writer::new(&state, &SiteConfig::default());
        assert_eq!(writer.improve_slot(now), None, "the build is not known yet");
        writer.note_build(Some("abcdef12"));
        // The first try replaces the stored brief, once.
        let (d, by) = writer.improve_slot(now).unwrap();
        assert_eq!(improve_day(&state, &site, d, now, None, &by).unwrap(), Wrote::Improved);
        assert_eq!(read_brief(&state, day).unwrap().unwrap()["written_by"], "abcdef12");
        writer.job = Some((d, std::thread::spawn(|| Ok(Wrote::Improved))));
        writer.finish(now);
        // Not again within the gap; later tries find nothing better and write nothing.
        assert_eq!(writer.improve_slot(now + 60.0), None);
        let files = std::fs::read_dir(state.join(BRIEFS_DIR)).unwrap().count();
        let mut tries = 1;
        loop {
            now += IMPROVE_GAP_SECONDS;
            let Some((d, by)) = writer.improve_slot(now) else { break };
            tries += 1;
            assert_eq!(improve_day(&state, &site, d, now, None, &by).unwrap(), Wrote::Unchanged);
        }
        assert_eq!(tries, IMPROVE_TRIES, "the tries stop at the bound");
        // A restart the same day makes no seventh try.
        let mut again = Writer::new(&state, &SiteConfig::default());
        again.note_build(Some("abcdef12"));
        assert_eq!(again.improve_slot(now + 4.0 * IMPROVE_GAP_SECONDS), None, "the bound is per day, not per start");
        assert_eq!(std::fs::read_dir(state.join(BRIEFS_DIR)).unwrap().count(), files, "nothing put aside");
        let h = writer.health();
        assert_eq!(
            (h["improve"]["tries_today"].as_u64(), h["improve"]["improved_since_start"].as_u64()),
            (Some(6), Some(1)),
            "{h}"
        );
        assert_eq!(h["improve"]["last_improved_day"], date(day));
        // A new day: yesterday's brief is complete, so no try is made.
        let next = day + 1;
        let mut complete = json!({"schema": SCHEMA, "not_available": [], "needs_a_person": {"count": 0, "complete": true},
                                  "day_counts": {"records": "whole", "decisions": "whole", "cases": "whole"}});
        complete["written_by"] = json!("abcdef12");
        write_private(&brief_path(&state, next, "json"), &serde_json::to_vec(&complete).unwrap()).unwrap();
        assert_eq!(writer.improve_slot(((next + 1) * 86_400 + 3_600) as f64), None);
        assert_eq!(writer.health()["improve"]["tries_today"], 0);
        // A restart after one try keeps the spacing.
        let later = next + 1;
        write_private(&brief_path(&state, later, "json"), &serde_json::to_vec_pretty(&stored).unwrap()).unwrap();
        let t = ((later + 1) * 86_400 + 3_600) as f64;
        assert!(writer.improve_slot(t).is_some());
        let mut again = Writer::new(&state, &SiteConfig::default());
        again.note_build(Some("abcdef12"));
        assert_eq!(again.improve_slot(t + 60.0), None, "inside the spacing");
        assert!(again.improve_slot(t + IMPROVE_GAP_SECONDS).is_some());
        assert_eq!(again.health()["improve"]["tries_today"], 2);
        assert_eq!(written_days(&state).unwrap(), vec![day, next, later], "the kept tries are not a brief");
    }

    #[test]
    fn the_writer_counts_a_rejected_rewrite_in_health() {
        let (_dir, state) = state();
        let mut writer = Writer::new(&state, &SiteConfig::default());
        assert_eq!(writer.health()["rejected_rewrites"], 0);
        assert!(writer.health()["written_again"]["last_rejected_day"].is_null());
        let handle = std::thread::spawn(|| Ok(Wrote::Rejected));
        writer.job = Some((20_000, handle));
        writer.finish(1.0);
        let h = writer.health();
        assert_eq!(h["rejected_rewrites"], 1, "{h}");
        assert_eq!(h["written_again"]["last_rejected_day"], date(20_000));
        assert_eq!((h["written_since_start"].as_u64(), h["failures"].as_u64()), (Some(0), Some(0)), "{h}");
        // Refusals only for a count partial in both are counted apart.
        for wrote in [Wrote::UnchangedPartial, Wrote::RejectedPartial] {
            writer.job = Some((20_000, std::thread::spawn(move || Ok(wrote))));
            writer.finish(1.0);
        }
        let h = writer.health();
        assert_eq!(
            (h["improve"]["partial_refusals"].as_u64(), h["rejected_rewrites"].as_u64()),
            (Some(2), Some(2)),
            "{h}"
        );
    }

    /// Second fix round, point 3: an announced folder (`dir`) is said to have no content to
    /// compare, not that its content could not be read.
    #[test]
    fn an_announced_folder_has_no_content_to_compare() {
        let brief = json!({"schema": SCHEMA, "what_happened": {"agent_records": {"total": 5}, "announced_changes": {
            "matched": 1, "completed_removals": 0, "not_compared": 3, "not_compared_by_status": {"metadata_only": 2, "dir": 1}}}});
        let mut found = None;
        for line in render_text(&brief).lines() {
            if line.contains("could not be compared") {
                found = Some(line.to_owned());
            }
        }
        assert_eq!(
            found.as_deref(),
            Some(
                "- 3 announced changes could not be compared: 2 because the sensor sends no content for that folder, 1 because a folder has no content to compare."
            )
        );
    }

    /// Second fix round, point 5: kept tries that cannot be read are put aside under a dated name
    /// once and started again, so one bad file does not stop the tries for good.
    #[test]
    fn an_unreadable_tries_file_is_put_aside_and_started_again() {
        let (_dir, state) = state();
        let day = 20_000;
        let now = ((day + 1) * 86_400 + 3_600) as f64;
        let stored = json!({"schema": SCHEMA, "not_available": ["agent_records"], "needs_a_person": {"count": 0, "complete": true},
                            "day_counts": {"records": "whole", "decisions": "whole", "cases": "whole"}});
        write_private(&brief_path(&state, day, "json"), &serde_json::to_vec(&stored).unwrap()).unwrap();
        write_private(&state.join(IMPROVE_FILE), b"not json").unwrap();
        let mut writer = Writer::new(&state, &SiteConfig::default());
        writer.note_build(Some("abcdef12"));
        assert!(writer.improve_slot(now).is_some(), "started again");
        assert!(state.join(format!("{IMPROVE_FILE}.bad-{}", date(day + 1))).exists());
        let h = writer.health();
        assert_eq!(
            (h["improve"]["state_reset"].as_u64(), h["improve"]["state_error"].as_str()),
            (Some(1), Some("brief_improve_state_invalid")),
            "{h}"
        );
        assert!(load_tries(&state).unwrap().is_some(), "a fresh file");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod review_history_tests {
    use super::*;

    /// A day's counts as `review_store::brief_counts` gives them, with `advice` advice calls
    /// when advice mode ever ran on the state.
    fn kept(calls: u64, advice: Option<u64>) -> Json {
        let mut day = json!({
            "calls": calls,
            "by_outcome": {"verdict": calls, "invalid_answer": 0, "timeout": 0, "transport_error": 0, "contract_unsupported": 0},
            "verdicts_by_disposition": {"expected_activity": calls, "needs_review": 0, "suspicious": 0, "insufficient_evidence": 0},
            "not_asked": {"evidence_refused": {}, "evidence_over_budget": 0},
        });
        if let Some(a) = advice {
            day["advice"] = json!({"calls": a, "kept": 0, "evicted": 0, "too_old": 0});
        }
        day
    }

    fn reviewer(state: &str, mode: Option<&str>) -> Json {
        let mut r =
            json!({"state": state, "fault": if state == "fault" { json!("model_unreachable") } else { Json::Null }});
        if let Some(m) = mode {
            r["mode"] = json!(m);
        }
        r
    }

    fn text(review: &Json) -> String {
        let mut lines = Vec::new();
        review_lines(review, &mut lines);
        lines.join("\n")
    }

    /// 28E-M3: a history that could not be read is `null` and "not available", never 0 calls
    /// and never off, whatever the reviewer does now; what is known of it now is still said.
    #[test]
    fn unreadable_absent_and_empty_review_history_are_told_apart() {
        let closing = json!({"classes": {"model_expected": {"would_close_day": 0}}});
        let currents: [Option<Json>; 4] =
            [None, Some(reviewer("off", None)), Some(reviewer("active", None)), Some(reviewer("fault", None))];
        for now in &currents {
            let state = now.as_ref().map(|r| r["state"].clone());
            let active = now.as_ref().is_some_and(|r| r["state"] != "off");
            // Unreadable: null, not available, with the reviewer now as it is.
            let failed = review_section(&ReviewHistory::Unreadable, now.as_ref(), &Json::Null);
            assert!(failed.get("mode").is_none(), "{state:?}: never off: {failed}");
            assert_eq!(
                (&failed["calls"], failed["history"].as_str()),
                (&Json::Null, Some("not_available")),
                "{state:?}"
            );
            assert_eq!(failed["reviewer_now"]["state"], state.clone().unwrap_or(Json::Null), "{state:?}");
            let words = text(&failed);
            assert!(
                words.contains("- Model reviews: not available (that day's review counts could not be read)."),
                "{state:?}: {words}"
            );
            assert!(!words.contains("0 asked") && !words.contains(" off"), "{state:?}: {words}");
            assert_eq!(
                words.contains("The model reviewer cannot work now: model unreachable"),
                now.as_ref().is_some_and(|r| r["state"] == "fault"),
                "{state:?}: {words}"
            );
            // Absent (no reviewer ever kept counts here): off unless one works now, then 0 asked.
            let absent = review_section(&ReviewHistory::NeverKept, now.as_ref(), &closing);
            if active {
                assert_eq!((absent["calls"].as_u64(), absent.get("history")), (Some(0), None), "{state:?}");
                assert!(text(&absent).contains("- Model reviews: 0 asked (none);"), "{state:?}");
            } else {
                assert_eq!(absent, json!({"mode": "off"}), "{state:?}");
                assert_eq!(text(&absent), "", "{state:?}");
            }
            // Read, and empty: 0 asked, whatever the reviewer does now.
            let empty = review_section(&ReviewHistory::Kept(kept(0, None)), now.as_ref(), &closing);
            assert_eq!(
                (empty["calls"].as_u64(), empty.get("history"), empty.get("mode")),
                (Some(0), None, None),
                "{state:?}"
            );
            assert!(
                text(&empty).contains(
                    "- Model reviews: 0 asked (none); 0 invalid answers, 0 timed out, 0 could not reach the model."
                ),
                "{state:?}"
            );
        }
    }

    /// 28E-M4: the day's total is every review; the advice part is said beside it; "advice"
    /// names the whole day only when every call was advice. Today's mode is said apart and never
    /// relabels the day.
    #[test]
    fn a_day_s_reviews_are_labelled_by_its_own_counts_not_by_today_s_mode() {
        let closing = json!({"classes": {"model_expected": {"would_close_day": 1}}});
        for mode in [None, Some("advice")] {
            let now = reviewer("active", mode);
            let said_now = mode == Some("advice");
            // Mixed: 3 calls, 1 as advice.
            let mixed = text(&review_section(&ReviewHistory::Kept(kept(3, Some(1))), Some(&now), &closing));
            assert!(
                mixed.contains(
                    "- Model reviews: 3 asked, 1 as advice with no power (expected activity 3); 0 invalid answers"
                ),
                "{mode:?}: {mixed}"
            );
            assert!(
                mixed.contains(
                    "Would close by a model's verdict: 1. What was asked as advice reaches neither closing nor actions."
                ),
                "{mode:?}: {mixed}"
            );
            assert!(!mixed.contains("(advice, no power)"), "{mode:?}: {mixed}");
            // All advice.
            let all = text(&review_section(&ReviewHistory::Kept(kept(2, Some(2))), Some(&now), &closing));
            assert!(all.contains("- Model reviews (advice, no power): 2 asked (expected activity 2); 0 invalid answers, 0 timed out, 0 could not reach the model. None of it reaches closing or actions."), "{mode:?}: {all}");
            // No advice, on a state where advice ran before, or never ran.
            for advice in [Some(0), None] {
                let none = text(&review_section(&ReviewHistory::Kept(kept(3, advice)), Some(&now), &closing));
                assert!(none.contains("- Model reviews: 3 asked (expected activity 3); 0 invalid answers, 0 timed out, 0 could not reach the model. Would close by a model's verdict: 1."), "{mode:?} {advice:?}: {none}");
                assert!(
                    !none.contains("advice with no power") && !none.contains("(advice, no power)"),
                    "{mode:?} {advice:?}: {none}"
                );
                assert_eq!(
                    none.contains(
                        "- Now (when this brief was written): the model reviewer asks as advice, with no power."
                    ),
                    said_now,
                    "{mode:?}"
                );
            }
            for words in [&mixed, &all] {
                assert_eq!(
                    words.contains(
                        "- Now (when this brief was written): the model reviewer asks as advice, with no power."
                    ),
                    said_now,
                    "{mode:?}: {words}"
                );
            }
        }
    }

    /// 28E-L1: an answer that came after midnight to a request of the day before is said on the
    /// day it came, though that day asked nothing in version 2.
    #[test]
    fn a_version_2_answer_after_midnight_is_said_on_its_day() {
        // Day 1: asked at 23:59:55Z, no answer yet.
        let mut day1 = kept(1, None);
        day1["asked_in_version"] = json!({"1": 0, "2": 1});
        day1["rule_assessments"] = json!({"consistent": 0, "inconsistent": 0, "not_assessed": 0});
        day1["proposed_actions"] = json!({});
        let words1 = text(&day1);
        assert!(
            words1
                .contains("- Asked in verdict version 2: 1. The model called the rule inconsistent in 0 of 0 answers"),
            "{words1}"
        );
        // Day 2: the answer came at 00:00:05Z; nothing new asked.
        let mut day2 = kept(0, None);
        day2["asked_in_version"] = json!({"1": 0, "2": 0});
        day2["rule_assessments"] = json!({"consistent": 0, "inconsistent": 1, "not_assessed": 0});
        day2["proposed_actions"] = json!({"block_address": 1});
        let words2 = text(&day2);
        assert!(words2.contains("- Asked in verdict version 2: 0. The model called the rule inconsistent in 1 of 1 answers (not sure: 0). Proposed: block address 1."), "{words2}");
        // A proposal alone is said too.
        let mut proposal = kept(0, None);
        proposal["proposed_actions"] = json!({"none": 1});
        assert!(text(&proposal).contains("- Asked in verdict version 2: 0."), "{}", text(&proposal));
        // Nothing asked, assessed or proposed: no such line.
        let mut quiet = kept(0, None);
        quiet["asked_in_version"] = json!({"2": 0});
        quiet["rule_assessments"] = json!({"consistent": 0, "inconsistent": 0, "not_assessed": 0});
        quiet["proposed_actions"] = json!({"block_address": 0});
        assert!(!text(&quiet).contains("verdict version 2"), "{}", text(&quiet));
    }
}
