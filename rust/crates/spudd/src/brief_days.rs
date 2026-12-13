//! The manager's day log (`brief-days.json`): what the daily brief needs per UTC day that no
//! store keeps per day.
//!
//! Everything here comes from the health record the manager has just written, read back as a
//! value after each upkeep ([`DayLog::observe`]), and from its own starts. Nothing is read from
//! anywhere else and nothing here changes a decision.
//!
//! - **Baselines.** The running totals that the stores keep only as totals (the alert file's
//!   counters in `follow.sqlite`, the agents input's counters in `agent-evidence.sqlite`) are
//!   copied at the first look of each day. A day's number is the next baseline less this one, so
//!   it is exact across restarts: the totals are durable and only grow while the manager runs.
//! - **Counted while it happens.** Starts and the build that ran; time watched; time paused for
//!   host pressure; reading pauses; error codes and how long each lasted; devices silent or
//!   reporting a failing source; devices the site holds back on purpose (never counted silent),
//!   and whether one delivered anyway; the highest fill of each store; ageing failures; closing and
//!   action step errors. These counters live in memory between saves.
//! - **Saved** atomically, owner-only, at the first look of a day, on a start, when an error has
//!   lasted past one check, and otherwise at most every [`SAVE_EVERY_SECONDS`]. A crash loses at
//!   most that much of the counted time. The last [`KEEP_DAYS`] days are kept.
//! - **Older builds** do not know the file and leave it alone. A file this build cannot read is
//!   set aside as `brief-days.json.rejected` and a new log starts (counted in health).
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// The day log's file in the state directory.
pub const DAY_LOG_FILE: &str = "brief-days.json";
/// Its schema name.
pub const DAY_LOG_SCHEMA: &str = "spudguard.brief-days.v1";
/// Days kept.
pub const KEEP_DAYS: usize = 10;
/// Largest day log read.
pub const MAX_LOG_BYTES: u64 = 512 * 1024;
/// The stall checker's interval. An error seen for longer than this lasted more than one check.
pub const CHECK_SECONDS: u64 = 120;
/// Longest gap between two looks that still counts as watched time.
pub const MAX_STEP_SECONDS: u64 = 120;
/// Longest time between two saves while nothing else asks for one.
pub const SAVE_EVERY_SECONDS: u64 = 300;
const MAX_CODES: usize = 16;
const MAX_DEVICES: usize = 64;
const MAX_STARTS: usize = 16;
const MAX_BASELINE: usize = 48;
/// Inputs and status files whose unwatched time a day keeps.
const MAX_UNWATCHED: usize = 48;
/// The alert file's counters (`follow.sqlite`) the brief reads.
const ALERT_COUNTERS: [&str; 10] = [
    "lines",
    "oversize_lines",
    "gaps",
    "admitted",
    "duplicates",
    "routine",
    "rejected",
    "unclassified",
    "admission_errors",
    "gaps_unrecorded",
];

/// One UTC day.
pub fn day_of(secs: f64) -> i64 {
    if secs.is_finite() { (secs.max(0.0) as i64).div_euclid(86_400) } else { 0 }
}

/// `YYYY-MM-DD` of a day number.
pub fn date(day: i64) -> String {
    // Howard Hinnant's civil-from-days.
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The day number of `YYYY-MM-DD`, or `None`.
pub fn parse_date(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = text.get(range)?;
        part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse().ok()).flatten()
    };
    let (y, m, d) = (number(0..4)?, number(5..7)?, number(8..10)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let day = era * 146_097 + doe - 719_468;
    (date(day) == text).then_some(day)
}

/// How often one error code was seen in a day and how long it lasted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ErrorRuns {
    /// Looks on which it was set.
    pub looks: u64,
    /// The longest unbroken run, in seconds (from the first look that saw it to the last).
    pub longest_seconds: u64,
    /// Runs that lasted longer than [`CHECK_SECONDS`]: more than one check of the stall checker.
    pub over_check: u64,
}

/// One start of the manager.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartRow {
    /// When, in whole seconds.
    pub at: u64,
    /// The first 16 hex characters of the running program's sha256, once known.
    pub build: Option<String>,
}

/// One UTC day of the log.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Day {
    /// Running totals at the first look of the day.
    pub baseline: BTreeMap<String, u64>,
    /// When that look was.
    pub baseline_at: Option<f64>,
    /// Seconds the manager was watched running (gaps longer than [`MAX_STEP_SECONDS`] count as
    /// that much).
    pub observed_seconds: u64,
    pub starts: Vec<StartRow>,
    /// Seconds reading stood back for host pressure.
    pub pressure_paused_seconds: u64,
    /// Reading pauses because the working store had no room.
    pub paused_polls: u64,
    /// `last_error` codes (reading).
    pub read_errors: BTreeMap<String, ErrorRuns>,
    /// `last_upkeep_error` codes (housekeeping).
    pub upkeep_errors: BTreeMap<String, ErrorRuns>,
    /// Named devices (agent ids) silent past the site's limit on some look.
    pub silent: BTreeSet<String>,
    /// Named devices that had never delivered past the site's limit on some look.
    pub never_delivered: BTreeSet<String>,
    /// Named devices the site file holds back on purpose (`held`), seen so on some look, with the
    /// newest reason. They are never counted in `silent` or `never_delivered`. Written only when
    /// not empty, so a day without it keeps the shape older builds wrote.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub held: BTreeMap<String, String>,
    /// Held devices seen delivering on some look (their newest record inside the silence limit):
    /// held on paper, no longer in fact. Written only when not empty.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub held_delivered: BTreeSet<String>,
    /// Named devices reporting a failing source on some look, with the most sources seen.
    pub failing: BTreeMap<String, u64>,
    /// Highest fill seen, in thousandths: the agent evidence store, its sealed archive, the
    /// working store of cases, and the long-term case store (parts against their limit).
    pub evidence_fill_max: Option<u64>,
    pub archive_fill_max: Option<u64>,
    pub hot_fill_max: Option<u64>,
    pub sealed_fill_max: Option<u64>,
    /// Looks on which moving agent records into parts had just failed, and the most failures in
    /// a row seen.
    pub ageing_failing_looks: u64,
    pub ageing_failures_max: u64,
    /// New errors of the closing step and of the action step.
    pub closing_errors: u64,
    pub action_errors: u64,
    /// Seconds each input (`feeds.<name>`) or status file (`status.<name>`) was seen stale,
    /// missing or failing ([`crate::freshness::unwatched_now`]), counted like `observed_seconds`.
    /// Written only when not empty, so a day without it keeps the shape older builds wrote.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub unwatched: BTreeMap<String, u64>,
    /// Seconds reading stood back for host pressure while a backup ran or had just finished
    /// ([`crate::host_watch::backup_busy`]): counted in `pressure_paused_seconds` too. Written
    /// only when not zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub pressure_paused_backup_seconds: u64,
    /// The least free space seen per watched file system (`state`, `backups`), in thousandths of
    /// its size, when it went under the warning mark (health lists only such places). Written
    /// only when not empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub disk_free_min: BTreeMap<String, u64>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// The whole log.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DayLog {
    pub schema: String,
    /// The first day this log ever saw. Briefs are not written for days before it.
    pub first_day: Option<i64>,
    pub days: BTreeMap<i64, Day>,
}

/// What a run of one error code looks like right now (memory only).
#[derive(Clone, Debug)]
struct Run {
    code: String,
    since: f64,
    counted: bool,
}

/// Since-start counters at the previous look (memory only).
#[derive(Clone, Copy, Debug, Default)]
struct Previous {
    at: f64,
    paused_polls: u64,
    closing_errors: u64,
    action_errors: u64,
    pressure_paused: bool,
}

/// The day log as the live loop keeps it.
pub struct Keeper {
    path: PathBuf,
    log: DayLog,
    previous: Option<Previous>,
    read_run: Option<Run>,
    upkeep_run: Option<Run>,
    last_saved: f64,
    dirty: bool,
    urgent: bool,
    /// `loaded`, `none` or `rejected`.
    pub loaded: &'static str,
    pub save_failures: u64,
    pub last_error: Option<&'static str>,
    build: Option<std::thread::JoinHandle<Option<String>>>,
    build_known: Option<String>,
    /// Devices in trouble at the previous look: a device is counted when it is in the same
    /// trouble on two looks in a row, as the stall checker counts it.
    looked: Looked,
}

#[derive(Default)]
struct Looked {
    silent: BTreeSet<String>,
    never: BTreeSet<String>,
    failing: BTreeSet<String>,
}

fn number(value: &serde_json::Value, path: &[&str]) -> Option<u64> {
    let mut at = value;
    for key in path {
        at = at.get(key)?;
    }
    at.as_u64()
}

fn float(value: &serde_json::Value, path: &[&str]) -> Option<f64> {
    let mut at = value;
    for key in path {
        at = at.get(key)?;
    }
    at.as_f64().filter(|f| f.is_finite() && *f >= 0.0)
}

fn permille(fill: f64) -> u64 {
    (fill * 1000.0).round().clamp(0.0, 1_000_000.0) as u64
}

/// A named device's agent id as the log keeps it: 3 to 8 digits, or nothing.
fn agent_id(text: &str) -> Option<String> {
    ((3..=8).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.to_owned())
}

/// The running totals copied at the first look of a day, from the health record: the alert
/// file's counters (`alerts.<name>`) and the agents input's (`agents.<name>`).
pub fn baseline_of(health: &serde_json::Value) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if let Some(counters) = health.get("counters").and_then(serde_json::Value::as_object) {
        // The manager writes a counter only once it is above zero: the known ones start at 0.
        for name in ALERT_COUNTERS {
            out.insert(format!("alerts.{name}"), 0);
        }
        for (name, value) in counters.iter().take(MAX_BASELINE / 2) {
            if let Some(n) = value.as_u64()
                && name.len() <= 32
                && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            {
                out.insert(format!("alerts.{name}"), n);
            }
        }
    }
    if let Some(agents) = health.get("feeds").and_then(|f| f.get("agents")) {
        for name in ["lines_read", "stored", "duplicates", "sequence_gaps", "gaps"] {
            if let Some(n) = agents.get(name).and_then(serde_json::Value::as_u64) {
                out.insert(format!("agents.{name}"), n);
            }
        }
        if let Some(rejected) = agents.get("rejected").and_then(serde_json::Value::as_object) {
            let sum = rejected.values().filter_map(serde_json::Value::as_u64).fold(0u64, u64::saturating_add);
            out.insert("agents.rejected".to_owned(), sum);
        }
    }
    out
}

impl DayLog {
    /// The day's number of a running total: the first baseline after the day less the day's own.
    /// `None` when either is missing or the total went down (a restore, or a store started over).
    pub fn delta(&self, day: i64, name: &str) -> Option<u64> {
        let first = self.days.get(&day)?.baseline.get(name).copied();
        let next = self.days.range(day + 1..).find_map(|(_, d)| (!d.baseline.is_empty()).then_some(d))?;
        let next = next.baseline.get(name).copied()?;
        // A day without the total at its first look (the input was added later in the day)
        // started from nothing.
        next.checked_sub(first.unwrap_or(0))
    }

    /// Whether the log covers the end of `day`: a later day has a baseline.
    pub fn closed(&self, day: i64) -> bool {
        self.days.range(day + 1..).any(|(_, d)| !d.baseline.is_empty())
    }

    fn trim(&mut self) {
        while self.days.len() > KEEP_DAYS {
            let Some(first) = self.days.keys().next().copied() else { break };
            self.days.remove(&first);
        }
    }
}

/// Read a day log. `Ok(None)` when there is none; an error for one that cannot be read.
pub fn read(state: &Path) -> crate::Result<Option<DayLog>> {
    let path = state.join(DAY_LOG_FILE);
    match spud_store::fs::read_private_file_bounded(&path, MAX_LOG_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(bytes) => {
            let log: DayLog = serde_json::from_slice(&bytes).map_err(|_| crate::Error::new("brief_day_log_invalid"))?;
            if log.schema != DAY_LOG_SCHEMA {
                return Err(crate::Error::new("brief_day_log_invalid"));
            }
            Ok(Some(log))
        }
        Err(_) if !path.try_exists()? => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn runs_note(runs: &mut BTreeMap<String, ErrorRuns>, run: &mut Option<Run>, code: Option<&str>, now: f64) -> bool {
    let Some(code) = code else {
        *run = None;
        return false;
    };
    // Our own error codes; anything else is not kept by name.
    let code = if code.len() <= 48 && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        code
    } else {
        "other"
    };
    let same = run.as_ref().is_some_and(|r| r.code == code);
    if !same {
        *run = Some(Run { code: code.to_owned(), since: now, counted: false });
    }
    let Some(current) = run.as_mut() else { return false };
    if !runs.contains_key(code) && runs.len() >= MAX_CODES {
        return false;
    }
    let entry = runs.entry(code.to_owned()).or_default();
    entry.looks = entry.looks.saturating_add(1);
    let lasted = (now - current.since).max(0.0) as u64;
    entry.longest_seconds = entry.longest_seconds.max(lasted);
    if lasted > CHECK_SECONDS && !current.counted {
        current.counted = true;
        entry.over_check = entry.over_check.saturating_add(1);
        return true;
    }
    false
}

/// The first 16 hex characters of the sha256 of the program this process runs. Read through
/// `/proc/self/exe`, which still names the running file after it was replaced on disk.
fn running_build() -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open("/proc/self/exe").ok()?;
    let mut hasher = spud_proto::digest::Sha256Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(buffer.get(..n)?);
        total = total.saturating_add(n as u64);
        if total > 1024 * 1024 * 1024 {
            return None;
        }
    }
    Some(hasher.finish().as_str().chars().take(16).collect())
}

impl Keeper {
    /// Load the log of `state` (or start one) and note this start.
    pub fn open(state: &Path, now: f64) -> Self {
        let path = state.join(DAY_LOG_FILE);
        let (log, loaded) = match read(state) {
            Ok(Some(log)) => (log, "loaded"),
            Ok(None) => (DayLog::default(), "none"),
            Err(_) => {
                let mut rejected = path.as_os_str().to_owned();
                rejected.push(".rejected");
                let _ = std::fs::rename(&path, &rejected);
                (DayLog::default(), "rejected")
            }
        };
        let mut keeper = Keeper {
            path,
            log: DayLog { schema: DAY_LOG_SCHEMA.to_owned(), ..log },
            previous: None,
            read_run: None,
            upkeep_run: None,
            last_saved: now,
            dirty: true,
            urgent: true,
            loaded,
            save_failures: 0,
            last_error: None,
            build: std::thread::Builder::new().name("spudd-build-id".into()).spawn(running_build).ok(),
            build_known: None,
            looked: Looked::default(),
        };
        let day = day_of(now);
        keeper.log.first_day = Some(keeper.log.first_day.map_or(day, |f| f.min(day)));
        let entry = keeper.log.days.entry(day).or_default();
        if entry.starts.len() < MAX_STARTS {
            entry.starts.push(StartRow { at: now.max(0.0) as u64, build: None });
        }
        keeper.log.trim();
        keeper
    }

    /// The log as it stands.
    pub fn log(&self) -> &DayLog {
        &self.log
    }

    /// The running build, once known.
    pub fn build(&self) -> Option<&str> {
        self.build_known.as_deref()
    }

    /// Take in the health record just written at `now`.
    pub fn observe(&mut self, health: &serde_json::Value, now: f64) {
        if self.build.as_ref().is_some_and(std::thread::JoinHandle::is_finished)
            && let Some(handle) = self.build.take()
        {
            self.build_known = handle.join().ok().flatten();
            if let Some(build) = &self.build_known {
                for day in self.log.days.values_mut().rev() {
                    if let Some(start) = day.starts.last_mut() {
                        if start.build.is_none() {
                            start.build = Some(build.clone());
                            self.urgent = true;
                        }
                        break;
                    }
                }
            }
        }
        let day = day_of(now);
        let first_look_today = self.log.days.get(&day).is_none_or(|d| d.baseline.is_empty());
        self.log.first_day = Some(self.log.first_day.map_or(day, |f| f.min(day)));
        let previous = self.previous;
        let entry = self.log.days.entry(day).or_default();
        if first_look_today {
            entry.baseline = baseline_of(health);
            entry.baseline_at = Some(now);
            self.urgent = true;
        }
        let step = previous.map_or(0, |p| ((now - p.at).max(0.0) as u64).min(MAX_STEP_SECONDS));
        entry.observed_seconds = entry.observed_seconds.saturating_add(step);
        for key in crate::freshness::unwatched_now(health) {
            if entry.unwatched.contains_key(&key) || entry.unwatched.len() < MAX_UNWATCHED {
                let seconds = entry.unwatched.entry(key).or_default();
                *seconds = seconds.saturating_add(step);
            }
        }
        let since = |value: u64, before: Option<u64>| match before {
            Some(b) if value >= b => value - b,
            _ => value,
        };
        let paused_polls = number(health, &["paused_polls"]).unwrap_or(0);
        entry.paused_polls = entry.paused_polls.saturating_add(since(paused_polls, previous.map(|p| p.paused_polls)));
        let closing_errors = number(health, &["closing", "errors"]).unwrap_or(0);
        entry.closing_errors =
            entry.closing_errors.saturating_add(since(closing_errors, previous.map(|p| p.closing_errors)));
        let action_errors = number(health, &["actions", "errors"]).unwrap_or(0);
        entry.action_errors = entry.action_errors.saturating_add(since(action_errors, previous.map(|p| p.action_errors)));
        let pressure_paused =
            health.get("pressure").and_then(|p| p.get("paused_now")).and_then(serde_json::Value::as_bool) == Some(true);
        if pressure_paused && previous.is_some_and(|p| p.pressure_paused) {
            entry.pressure_paused_seconds = entry.pressure_paused_seconds.saturating_add(step);
            if crate::host_watch::backup_busy(health) {
                entry.pressure_paused_backup_seconds = entry.pressure_paused_backup_seconds.saturating_add(step);
            }
        }
        if let Some(places) = health.get("disk").and_then(|d| d.get("places")).and_then(serde_json::Value::as_object) {
            for (name, place) in places.iter().take(4) {
                let (Some(free), Some(size)) = (number(place, &["free_bytes"]), number(place, &["size_bytes"]).filter(|s| *s > 0))
                else {
                    continue;
                };
                if matches!(name.as_str(), "state" | "backups") {
                    let permille = u64::try_from(u128::from(free.min(size)) * 1000 / u128::from(size)).unwrap_or(1000);
                    let slot = entry.disk_free_min.entry(name.clone()).or_insert(permille);
                    *slot = (*slot).min(permille);
                }
            }
        }
        let read_error = health.get("last_error").and_then(serde_json::Value::as_str);
        let upkeep_error = health.get("last_upkeep_error").and_then(serde_json::Value::as_str);
        if runs_note(&mut entry.read_errors, &mut self.read_run, read_error, now) {
            self.urgent = true;
        }
        if runs_note(&mut entry.upkeep_errors, &mut self.upkeep_run, upkeep_error, now) {
            self.urgent = true;
        }
        // Devices, judged as the stall checker judges them: only while the agents input reads.
        let reading = health.get("feeds").and_then(|f| f.get("agents")).and_then(|a| a.get("state"))
            .and_then(serde_json::Value::as_str)
            == Some("following")
            && !pressure_paused;
        let devices = health.get("agent_devices");
        let limit = devices.and_then(|d| d.get("silent_after_seconds")).and_then(serde_json::Value::as_u64);
        let mut looked = Looked::default();
        if let Some(named) = devices.and_then(|d| d.get("named")).and_then(serde_json::Value::as_array) {
            for device in named.iter().take(MAX_DEVICES) {
                let Some(id) = device.get("agent_id").and_then(serde_json::Value::as_str).and_then(agent_id) else {
                    continue;
                };
                let delivered = device.get("delivered").and_then(serde_json::Value::as_bool);
                // Held back on purpose: listed apart, never silent or never delivered. Seen
                // delivering inside the silence limit: no longer held in fact.
                let held = device
                    .get("held")
                    .and_then(serde_json::Value::as_str)
                    .filter(|r| crate::agent_decide::held_reason_ok(r));
                if let Some(reason) = held {
                    if entry.held.contains_key(&id) || entry.held.len() < MAX_DEVICES {
                        entry.held.insert(id.clone(), reason.to_owned());
                    }
                    let silent = device.get("silent_seconds").and_then(serde_json::Value::as_u64);
                    if let (Some(true), Some(limit), Some(silent)) = (delivered, limit, silent)
                        && silent < limit
                        && entry.held_delivered.len() < MAX_DEVICES
                    {
                        entry.held_delivered.insert(id.clone());
                    }
                }
                if let (true, Some(limit), None) = (reading, limit, held) {
                    let silent = device.get("silent_seconds").and_then(serde_json::Value::as_u64);
                    let named_for = device.get("named_seconds").and_then(serde_json::Value::as_u64);
                    if delivered == Some(true) && silent.is_some_and(|s| s >= limit) {
                        if self.looked.silent.contains(&id) && entry.silent.len() < MAX_DEVICES {
                            entry.silent.insert(id.clone());
                        }
                        looked.silent.insert(id.clone());
                    }
                    if delivered == Some(false) && named_for.is_some_and(|s| s >= limit) {
                        if self.looked.never.contains(&id) && entry.never_delivered.len() < MAX_DEVICES {
                            entry.never_delivered.insert(id.clone());
                        }
                        looked.never.insert(id.clone());
                    }
                }
                let failing = number(device, &["health", "failing_count"]).unwrap_or(0);
                if failing > 0 {
                    if self.looked.failing.contains(&id) && (entry.failing.contains_key(&id) || entry.failing.len() < MAX_DEVICES) {
                        let seen = entry.failing.entry(id.clone()).or_insert(0);
                        *seen = (*seen).max(failing);
                    }
                    looked.failing.insert(id);
                }
            }
        }
        self.looked = looked;
        let max = |slot: &mut Option<u64>, value: Option<f64>| {
            if let Some(v) = value {
                *slot = Some(slot.map_or(permille(v), |s| s.max(permille(v))));
            }
        };
        let ageing = health.get("feeds").and_then(|f| f.get("agents")).and_then(|a| a.get("store"));
        max(&mut entry.evidence_fill_max, ageing.and_then(|s| float(s, &["fill"])));
        max(&mut entry.archive_fill_max, ageing.and_then(|s| float(s, &["ageing", "archive_fill"])));
        let hot = health.get("hot_cases").and_then(serde_json::Value::as_object).map(|m| {
            m.values().filter_map(serde_json::Value::as_u64).fold(0u64, u64::saturating_add)
        });
        let capacity = number(health, &["hot_capacity_events"]).filter(|c| *c > 0);
        max(&mut entry.hot_fill_max, hot.zip(capacity).map(|(h, c)| h as f64 / c as f64));
        let parts = number(health, &["cold", "sealed_parts"]);
        let part_limit = number(health, &["cold", "part_limit"]).filter(|c| *c > 0);
        max(&mut entry.sealed_fill_max, parts.zip(part_limit).map(|(p, l)| p as f64 / l as f64));
        let failures = ageing.and_then(|s| number(s, &["ageing", "failures_in_a_row"])).unwrap_or(0);
        if failures > 0 {
            entry.ageing_failing_looks = entry.ageing_failing_looks.saturating_add(1);
            entry.ageing_failures_max = entry.ageing_failures_max.max(failures);
        }
        self.previous = Some(Previous { at: now, paused_polls, closing_errors, action_errors, pressure_paused });
        self.log.trim();
        self.dirty = true;
        if self.urgent || now - self.last_saved >= SAVE_EVERY_SECONDS as f64 || now < self.last_saved {
            self.save(now);
        }
    }

    /// Write the log now if anything changed. A failure is counted and tried again at the next
    /// look; it never stops the loop.
    pub fn save(&mut self, now: f64) {
        if !self.dirty {
            return;
        }
        let written = (|| -> crate::Result<()> {
            let bytes = serde_json::to_vec(&self.log).map_err(|_| crate::Error::new("brief_day_log_encoding"))?;
            if !self.path.try_exists()? {
                spud_store::fs::create_private_file_excl(&self.path)?;
            }
            spud_store::fs::write_private_file_atomic(&self.path, &bytes)?;
            Ok(())
        })();
        match written {
            Ok(()) => {
                self.dirty = false;
                self.urgent = false;
                self.last_saved = now;
                self.last_error = None;
            }
            Err(error) => {
                self.save_failures = self.save_failures.saturating_add(1);
                self.last_error = Some(error.code());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn dates_go_both_ways() {
        for (day, text) in [(0, "1970-01-01"), (19_675, "2023-11-14"), (20_768, "2026-11-11"), (11_016, "2000-02-29")] {
            assert_eq!(date(day), text);
            assert_eq!(parse_date(text), Some(day));
        }
        for bad in ["2026-02-30", "2026-13-01", "26-11-11", "2026/11/11", "2026-11-1x", ""] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_error_is_counted_once_per_run_longer_than_a_check() {
        let mut runs = BTreeMap::new();
        let mut run = None;
        assert!(!runs_note(&mut runs, &mut run, Some("database_busy"), 0.0));
        assert!(!runs_note(&mut runs, &mut run, Some("database_busy"), 100.0));
        assert!(runs_note(&mut runs, &mut run, Some("database_busy"), 150.0));
        assert!(!runs_note(&mut runs, &mut run, Some("database_busy"), 400.0));
        assert!(!runs_note(&mut runs, &mut run, None, 430.0));
        assert!(!runs_note(&mut runs, &mut run, Some("database_busy"), 460.0));
        let entry = &runs["database_busy"];
        assert_eq!((entry.looks, entry.longest_seconds, entry.over_check), (5, 400, 1));
        // Text that is not one of our codes is not kept by name.
        runs_note(&mut runs, &mut run, Some("Some Text /etc/x"), 500.0);
        assert!(runs.contains_key("other"));
    }

    /// A device held back on purpose is never counted silent or never delivered; it is kept with
    /// its reason, and seen delivering inside the silence limit it is marked so.
    #[test]
    fn a_held_device_is_kept_apart_and_never_counted_silent() {
        let dir = tempfile::tempdir().unwrap();
        let mut keeper = Keeper::open(dir.path(), 1000.0);
        let health = |silent_b: u64| {
            serde_json::json!({
                "feeds": {"agents": {"state": "following"}},
                "agent_devices": {"silent_after_seconds": 900, "named": [
                    {"agent_id": "002", "delivered": true, "silent_seconds": 5000, "named_seconds": 9000},
                    {"agent_id": "003", "delivered": true, "silent_seconds": silent_b, "named_seconds": 9000,
                     "held": "endpoint_resource_budget"},
                    {"agent_id": "004", "delivered": false, "silent_seconds": null, "named_seconds": 9000,
                     "held": "endpoint_resource_budget"},
                    {"agent_id": "005", "delivered": false, "silent_seconds": null, "named_seconds": 9000,
                     "held": "Not A Reason"},
                ]},
            })
        };
        keeper.observe(&health(5000), 1000.0);
        keeper.observe(&health(5000), 1060.0);
        let day = &keeper.log().days[&day_of(1000.0)];
        assert_eq!(day.silent, BTreeSet::from(["002".to_owned()]));
        // A reason that is not of the fixed form is not a hold: counted as before.
        assert_eq!(day.never_delivered, BTreeSet::from(["005".to_owned()]));
        assert_eq!(
            day.held,
            BTreeMap::from([
                ("003".to_owned(), "endpoint_resource_budget".to_owned()),
                ("004".to_owned(), "endpoint_resource_budget".to_owned())
            ])
        );
        assert!(day.held_delivered.is_empty());
        // 003 delivers again: no longer held in fact.
        keeper.observe(&health(30), 1120.0);
        let day = &keeper.log().days[&day_of(1000.0)];
        assert_eq!(day.held_delivered, BTreeSet::from(["003".to_owned()]));
        // A day without holds keeps the shape older builds wrote.
        let plain = serde_json::to_value(Day::default()).unwrap();
        assert!(plain.get("held").is_none() && plain.get("held_delivered").is_none());
        // And a day written by an older build reads without them.
        let old: Day = serde_json::from_str(r#"{"silent":["002"]}"#).unwrap();
        assert!(old.held.is_empty());
    }

    /// Standing back while the backup runs is counted apart (and in the whole too); the least
    /// free space of each watched file system is kept; neither is written when there is none.
    #[test]
    fn a_stand_back_during_the_backup_and_the_least_free_space_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut keeper = Keeper::open(dir.path(), 1000.0);
        let health = |backup: serde_json::Value, free: u64| {
            serde_json::json!({
                "pressure": {"paused_now": true},
                "backup": backup,
                "disk": {"places": {"state": {"free_bytes": free, "size_bytes": 1000}, "other": {"free_bytes": 1, "size_bytes": 1000}}},
            })
        };
        keeper.observe(&health(serde_json::json!({"running": true}), 500), 1000.0);
        keeper.observe(&health(serde_json::json!({"running": true}), 120), 1060.0);
        keeper.observe(&health(serde_json::json!({"running": false, "finished_seconds_ago": 7200}), 300), 1120.0);
        let day = &keeper.log().days[&day_of(1000.0)];
        assert_eq!((day.pressure_paused_seconds, day.pressure_paused_backup_seconds), (120, 60));
        assert_eq!(day.disk_free_min, BTreeMap::from([("state".to_owned(), 120)]));
        let plain = serde_json::to_value(Day::default()).unwrap();
        assert!(plain.get("pressure_paused_backup_seconds").is_none() && plain.get("disk_free_min").is_none());
    }

    #[test]
    fn a_day_number_is_the_next_baseline_less_its_own() {
        let mut log = DayLog::default();
        let day = |n: u64| Day { baseline: BTreeMap::from([("alerts.lines".to_owned(), n)]), ..Day::default() };
        log.days.insert(10, day(5));
        log.days.insert(12, day(30));
        assert_eq!(log.delta(10, "alerts.lines"), Some(25));
        assert_eq!(log.delta(12, "alerts.lines"), None, "not closed yet");
        assert!(log.closed(10) && !log.closed(12));
        log.days.insert(13, day(1));
        assert_eq!(log.delta(12, "alerts.lines"), None, "a total that went down is not a number");
    }
}
