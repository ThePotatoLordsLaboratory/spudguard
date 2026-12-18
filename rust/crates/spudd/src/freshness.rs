//! Freshness, dates and silence (playbook build order, step 3): whether every input and status
//! file the manager depends on is still being written, which dated items (credentials,
//! certificates, tokens) run out soon, and which declared jobs have no record of a recent run.
//! Shadow only: this module reads file times and one optional status file, and writes lines into
//! the health record. It changes no case, decision, input or setting.
//!
//! **Inputs.** Every file input may carry `stale_after_seconds` (`[feeds.unifi]`,
//! `[feeds.truenas]`, `[feeds.flow]`, `[feeds.agents]`, `[feeds.netsensor]`; `[feeds.dns]` always
//! has one). Each input's own health entry says whether it is stale; this module only reads those
//! entries ([`input_states`]) and writes one line per input that is stale, missing or failing.
//!
//! **Status files** (`[[freshness.status]]`): a maximum-age table. Each named file must have
//! changed within its `max_age_seconds`; one older (or missing) gives one line. A status file may
//! also say it is the storage collector's health record (`credentials = "feeds_collectors"`):
//! then each collector's `credential_days_left` in it joins the expiry calendar (read again only
//! when the file changed, at most [`MAX_STATUS_BYTES`]; nothing else of the file is kept).
//!
//! **The expiry calendar** (`[[freshness.expiry]]`): dated items of the site file, merged with
//! the collectors' days left. An item is listed from [`LIST_DAYS`] days before it runs out, is a
//! warning from [`WARN_DAYS`] and is for now from [`NOW_DAYS`] (and once it has run out). Each
//! item gives at most one line, of its highest level.
//!
//! **Jobs** (`[[freshness.job]]`): a declared job with a period and a file its run rewrites (a
//! backup's receipt, a pull's marker). Overdue when the file did not change within the period
//! plus the grace (default [`DEFAULT_GRACE_SECONDS`]); missing: no record of a run. One line each.
//!
//! **What is shown.** `freshness` in `health.json`: the input states, each status file, each
//! job, the calendar, the counts and at most [`MAX_LINES`] lines (fixed words and the site's own
//! names; the rest counted in `lines_more`). The day log adds up, per input, the time it was not
//! watched ([`crate::brief_days`]); the daily brief and its message name what was not watched for
//! over an hour ([`NOT_WATCHED_SECONDS`]) the day before.
use crate::brief_days;
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// Entries of each list at most.
pub const MAX_STATUS: usize = 32;
pub const MAX_EXPIRY: usize = 64;
pub const MAX_JOBS: usize = 32;
/// A status file's maximum age: one minute to thirty days.
pub const MIN_MAX_AGE_SECONDS: u64 = 60;
pub const MAX_MAX_AGE_SECONDS: u64 = 30 * 86_400;
/// A job's period: five minutes to thirty-five days.
pub const MIN_PERIOD_SECONDS: u64 = 300;
pub const MAX_PERIOD_SECONDS: u64 = 35 * 86_400;
/// A job's grace when the site gives none (six hours, the research's figure for daily jobs), and
/// the longest one.
pub const DEFAULT_GRACE_SECONDS: u64 = 6 * 3_600;
pub const MAX_GRACE_SECONDS: u64 = 7 * 86_400;
/// Days left from which a dated item is listed, is a warning, and is for now.
pub const LIST_DAYS: i64 = 30;
pub const WARN_DAYS: i64 = 14;
pub const NOW_DAYS: i64 = 3;
/// Lines in the health record at most; the rest are counted.
pub const MAX_LINES: usize = 24;
/// An input not watched for longer than this in a day is named in the next daily brief.
pub const NOT_WATCHED_SECONDS: u64 = 3_600;
/// Largest status file read for its credentials.
pub const MAX_STATUS_BYTES: u64 = 1024 * 1024;
/// Collectors read from one status file at most.
const MAX_COLLECTORS: usize = 16;
/// Kinds of dated item.
pub const KINDS: [&str; 5] = ["credential", "certificate", "token", "key", "password"];
/// What a status file may also carry: the storage collector's health record (`spud-feedsd`'s
/// `health.json`, `collectors.<name>.credential_days_left`).
pub const CREDENTIAL_FORMS: [&str; 1] = ["feeds_collectors"];

// ------------------------------------------------------------------------------- the site

/// `[freshness]` in the site file. Absent: no status file, dated item or job is watched; the
/// inputs' own limits still give their lines.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessSection {
    #[serde(default)]
    pub status: Vec<StatusFile>,
    #[serde(default)]
    pub expiry: Vec<ExpiryItem>,
    #[serde(default)]
    pub job: Vec<Job>,
}

/// `[[freshness.status]]`: a status file the manager reads or depends on, and its maximum age.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusFile {
    pub name: String,
    pub path: PathBuf,
    pub max_age_seconds: u64,
    /// `feeds_collectors`: the file is the storage collector's health record, whose credentials'
    /// days left join the expiry calendar.
    #[serde(default)]
    pub credentials: Option<String>,
}

/// `[[freshness.expiry]]`: a dated item. `expires` is `YYYY-MM-DD` (the start of that day, UTC)
/// or `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpiryItem {
    pub name: String,
    pub kind: String,
    pub expires: String,
}

/// `[[freshness.job]]`: a declared job, its period and the file each run rewrites.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub name: String,
    pub path: PathBuf,
    pub period_seconds: u64,
    #[serde(default)]
    pub grace_seconds: Option<u64>,
}

impl Job {
    /// The grace in force.
    pub fn grace(&self) -> u64 {
        self.grace_seconds.unwrap_or(DEFAULT_GRACE_SECONDS)
    }
}

/// A site name: lower case, digits, `-` and `_`, 1 to 48 characters.
pub fn name_ok(s: &str) -> bool {
    (1..=48).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// An absolute path of at most 4096 bytes with a file name and no `.` or `..` part.
pub(crate) fn plain_path(p: &Path) -> bool {
    p.is_absolute()
        && p.as_os_str().len() <= 4096
        && p.file_name().is_some()
        && !p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
}

/// The time of `YYYY-MM-DD` (its start, UTC) or `YYYY-MM-DDTHH:MM:SSZ`, in seconds.
pub fn parse_expires(s: &str) -> Option<i64> {
    let (date, rest) = match s.split_once('T') {
        Some((d, r)) => (d, Some(r)),
        None => (s, None),
    };
    let day = brief_days::parse_date(date)?;
    if !(10_957..=84_000).contains(&day) {
        // 2000-01-01 to about 2199.
        return None;
    }
    let seconds = match rest {
        None => 0,
        Some(r) => {
            let r = r.strip_suffix('Z')?;
            let parts: Vec<&str> = r.split(':').collect();
            let [h, m, sec] = parts.as_slice() else { return None };
            let num = |t: &str, max: i64| -> Option<i64> {
                (t.len() == 2 && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.parse().ok()).flatten().filter(|n| *n <= max)
            };
            num(h, 23)? * 3_600 + num(m, 59)? * 60 + num(sec, 59)?
        }
    };
    Some(day * 86_400 + seconds)
}

impl FreshnessSection {
    /// Strict check: bounded lists, plain unique names, plain absolute paths, numbers in range,
    /// dates that parse, kinds and forms from the fixed lists.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.status.len() > MAX_STATUS || self.expiry.len() > MAX_EXPIRY || self.job.len() > MAX_JOBS {
            return Err("freshness: too_many".into());
        }
        let unique = |names: Vec<&str>, at: &str| -> std::result::Result<(), String> {
            let mut seen = BTreeSet::new();
            for n in names {
                if !name_ok(n) {
                    return Err(format!("freshness.{at}: name_invalid"));
                }
                if !seen.insert(n) {
                    return Err(format!("freshness.{at}[{n}]: repeated"));
                }
            }
            Ok(())
        };
        unique(self.status.iter().map(|s| s.name.as_str()).collect(), "status")?;
        unique(self.expiry.iter().map(|s| s.name.as_str()).collect(), "expiry")?;
        unique(self.job.iter().map(|s| s.name.as_str()).collect(), "job")?;
        for s in &self.status {
            let bad = |why: &str| Err(format!("freshness.status[{}]: {why}", s.name));
            if !plain_path(&s.path) {
                return bad("path_invalid");
            }
            if !(MIN_MAX_AGE_SECONDS..=MAX_MAX_AGE_SECONDS).contains(&s.max_age_seconds) {
                return bad("max_age_seconds_invalid");
            }
            if s.credentials.as_deref().is_some_and(|c| !CREDENTIAL_FORMS.contains(&c)) {
                return bad("credentials_invalid");
            }
        }
        for e in &self.expiry {
            let bad = |why: &str| Err(format!("freshness.expiry[{}]: {why}", e.name));
            if !KINDS.contains(&e.kind.as_str()) {
                return bad("kind_invalid");
            }
            if parse_expires(&e.expires).is_none() {
                return bad("expires_invalid");
            }
        }
        for j in &self.job {
            let bad = |why: &str| Err(format!("freshness.job[{}]: {why}", j.name));
            if !plain_path(&j.path) {
                return bad("path_invalid");
            }
            if !(MIN_PERIOD_SECONDS..=MAX_PERIOD_SECONDS).contains(&j.period_seconds) {
                return bad("period_seconds_invalid");
            }
            if j.grace_seconds.is_some_and(|g| g > MAX_GRACE_SECONDS) {
                return bad("grace_seconds_invalid");
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------- the levels

/// The level of an item with `days` whole days left: `expired`, `now`, `warning`, `listed`, or
/// nothing yet.
pub fn level(days: i64) -> Option<&'static str> {
    match days {
        d if d < 0 => Some("expired"),
        d if d <= NOW_DAYS => Some("now"),
        d if d <= WARN_DAYS => Some("warning"),
        d if d <= LIST_DAYS => Some("listed"),
        _ => None,
    }
}

/// Whole days from `now` to `expires` (negative once it has passed).
pub fn days_left(expires: i64, now: f64) -> i64 {
    ((expires as f64 - now) / 86_400.0).floor() as i64
}

/// An input's name in fixed words.
pub fn input_words(name: &str) -> &'static str {
    match name {
        "unifi" => "The gateway input",
        "truenas" => "The storage input",
        "flow" => "The flow input",
        "agents" => "The agents input",
        "netsensor" => "The network sensor input",
        s if s.starts_with("netsensor:") => "A network sensor input",
        "dns" => "The DNS summary",
        "gateway_settings" => "The gateway settings input",
        "truenas_inventory" => "The storage inventory input",
        "truenas_middleware" => "The storage audit input",
        "dns_counters" => "The DNS counters input",
        _ => "An input",
    }
}

fn minutes(seconds: f64) -> u64 {
    (seconds.max(0.0) / 60.0).ceil() as u64
}

/// A span in plain words: minutes below two hours, hours above.
pub(crate) fn span_words(seconds: f64) -> String {
    let m = minutes(seconds);
    if m < 120 { format!("{m} min") } else { format!("{} h", m.div_ceil(60)) }
}

/// The state of each input in `feeds` (the `feeds` object of the health record): `fresh`,
/// `no_limit` (read, but no freshness limit), `quiet` (past its limit while its receiver runs and
/// heard something within it: not a problem, [`crate::feeds::receiver_heard`]), `stale`, `missing`
/// or `failing`.
pub fn input_states(feeds: &Json) -> BTreeMap<String, (&'static str, Option<f64>, Option<u64>)> {
    let mut out = BTreeMap::new();
    let Some(map) = feeds.as_object() else { return out };
    for (name, entry) in map.iter().take(32) {
        let state = entry.get("state").and_then(Json::as_str).unwrap_or("");
        let age = entry
            .get("file_age_seconds")
            .or_else(|| entry.get("age_seconds"))
            .and_then(Json::as_f64)
            .filter(|a| a.is_finite() && *a >= 0.0);
        let limit = entry.get("stale_after_seconds").and_then(Json::as_u64);
        let flagged = entry.get("stale").and_then(Json::as_bool) == Some(true);
        let word = match state {
            "stale" => "stale",
            "quiet" => "quiet",
            _ if flagged => "stale",
            "waiting_for_file" | "missing" => "missing",
            "error" | "store_full" | "invalid" => "failing",
            _ if limit.is_some() => "fresh",
            _ => "no_limit",
        };
        out.insert(name.clone(), (word, age, limit));
    }
    out
}

// --------------------------------------------------------------------------- the watcher

/// One line of the health record: a fixed code, the name (an input key or a site name), a number
/// and the line in words.
fn line(code: &str, name: &str, value: i64, text: String) -> Json {
    json!({"code": code, "name": name, "value": value, "text": text})
}

/// A file's modification time and length, or `None` when it cannot be read.
fn stamp(path: &Path) -> Option<(f64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let at = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs_f64();
    Some((at, meta.len()))
}

/// The collectors' days left in a storage collector's health record. Names that are not plain
/// are kept as `collector`; at most [`MAX_COLLECTORS`].
fn collector_days(path: &Path) -> std::result::Result<Vec<(String, i64)>, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK)
        .open(path)
        .map_err(|_| "status_unreadable")?;
    let mut bytes = Vec::new();
    file.take(MAX_STATUS_BYTES + 1).read_to_end(&mut bytes).map_err(|_| "status_unreadable")?;
    if bytes.len() as u64 > MAX_STATUS_BYTES {
        return Err("status_too_large");
    }
    let value: Json = serde_json::from_slice(&bytes).map_err(|_| "status_invalid")?;
    let collectors = value.get("collectors").and_then(Json::as_object).ok_or("status_no_collectors")?;
    Ok(collectors
        .iter()
        .take(MAX_COLLECTORS)
        .filter_map(|(name, c)| {
            let days = c.get("credential_days_left")?.as_i64()?;
            let name = if name_ok(name) { name.clone() } else { "collector".to_owned() };
            Some((name, days))
        })
        .collect())
}

/// What the manager watches besides its inputs, as the live loop holds it.
#[derive(Debug, Default)]
pub struct Watch {
    section: FreshnessSection,
    /// Each status file's collectors, by status name: the stamp of the file read and what it said.
    collectors: std::cell::RefCell<BTreeMap<String, Collectors>>,
}

type Collectors = ((f64, u64), std::result::Result<Vec<(String, i64)>, &'static str>);

impl Watch {
    /// The watcher of a validated section.
    pub fn new(section: &FreshnessSection) -> Self {
        Watch { section: section.clone(), collectors: Default::default() }
    }

    /// The `freshness` object of the health record at `now`, from the record's `feeds` object
    /// and a look at each status file and job. Never fails: what cannot be read is said.
    pub fn look(&self, feeds: &Json, now: f64) -> Json {
        let mut lines: Vec<Json> = Vec::new();
        let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
        let bump = |counts: &mut BTreeMap<&str, u64>, code: &'static str| *counts.entry(code).or_default() += 1;

        // Inputs: their own health entries.
        let mut inputs = serde_json::Map::new();
        for (name, (state, age, limit)) in input_states(feeds) {
            let words = input_words(&name);
            match state {
                "stale" => {
                    let age_words = age.map_or("an unknown time".to_owned(), span_words);
                    let limit_words = limit.map_or("its limit".to_owned(), |l| format!("its limit is {}", span_words(l as f64)));
                    lines.push(line(
                        "input_stale",
                        &name,
                        age.map_or(-1, |a| a as i64),
                        format!("{words} has had no new data for {age_words}; {limit_words}."),
                    ));
                    bump(&mut counts, "input_stale");
                }
                "missing" => {
                    lines.push(line("input_missing", &name, 0, format!("{words} has no file to read.")));
                    bump(&mut counts, "input_missing");
                }
                "failing" => {
                    lines.push(line("input_failing", &name, 0, format!("{words} is failing.")));
                    bump(&mut counts, "input_failing");
                }
                _ => {}
            }
            inputs.insert(name, json!(state));
        }

        // Status files: their age against the table.
        let mut status = serde_json::Map::new();
        let mut calendar: Vec<(String, String, i64, &'static str)> = Vec::new();
        for s in &self.section.status {
            let seen = stamp(&s.path);
            let (state, age) = match seen {
                None => ("missing", None),
                // A date ahead of now by more than the limit (a clock since corrected) says no more
                // than one as far behind does.
                Some((at, _)) if at - now > s.max_age_seconds as f64 => ("old", None),
                Some((at, _)) if now - at > s.max_age_seconds as f64 => ("old", Some((now - at).max(0.0))),
                Some((at, _)) => ("fresh", Some((now - at).max(0.0))),
            };
            match state {
                "old" => {
                    lines.push(line(
                        "status_old",
                        &s.name,
                        age.map_or(-1, |a| a as i64),
                        format!(
                            "The status file {} was last written {} ago; its limit is {}.",
                            s.name,
                            age.map_or("an unknown time".to_owned(), span_words),
                            span_words(s.max_age_seconds as f64)
                        ),
                    ));
                    bump(&mut counts, "status_old");
                }
                "missing" => {
                    lines.push(line("status_missing", &s.name, 0, format!("The status file {} cannot be read.", s.name)));
                    bump(&mut counts, "status_missing");
                }
                _ => {}
            }
            let mut entry = json!({"state": state, "age_seconds": age.map(|a| a.round()), "max_age_seconds": s.max_age_seconds});
            if s.credentials.is_some() {
                let mut cache = self.collectors.borrow_mut();
                let read = match (seen, cache.get(&s.name)) {
                    (Some(st), Some((was, read))) if *was == st => read.clone(),
                    (Some(st), _) => {
                        let read = collector_days(&s.path);
                        cache.insert(s.name.clone(), (st, read.clone()));
                        read
                    }
                    (None, _) => {
                        cache.remove(&s.name);
                        Err("status_unreadable")
                    }
                };
                drop(cache);
                match read {
                    Ok(list) => {
                        if let Some(fields) = entry.as_object_mut() {
                            fields.insert("collectors".into(), json!(list.len()));
                        }
                        for (name, days) in list {
                            calendar.push((format!("{}.{name}", s.name), "credential".to_owned(), days, "collector"));
                        }
                    }
                    Err(code) => {
                        if let Some(fields) = entry.as_object_mut() {
                            fields.insert("credentials_error".into(), json!(code));
                        }
                    }
                }
            }
            status.insert(s.name.clone(), entry);
        }

        // The site's dated items.
        for e in &self.section.expiry {
            if let Some(at) = parse_expires(&e.expires) {
                calendar.push((e.name.clone(), e.kind.clone(), days_left(at, now), "site"));
            }
        }
        calendar.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
        let mut items = Vec::new();
        for (name, kind, days, from) in &calendar {
            let level = level(*days);
            if let Some(level) = level {
                let code = match level {
                    "expired" => "expiry_expired",
                    "now" => "expiry_now",
                    "warning" => "expiry_warning",
                    _ => "expiry_listed",
                };
                let text = if *days < 0 {
                    format!("The {kind} {name} has run out ({} day(s) ago).", -days)
                } else {
                    format!("The {kind} {name} runs out in {days} day(s).")
                };
                lines.push(line(code, name, *days, text));
                bump(&mut counts, code);
            }
            items.push(json!({"name": name, "kind": kind, "days_left": days, "level": level, "from": from}));
        }

        // Jobs: a record of a run within the period and the grace.
        let mut jobs = serde_json::Map::new();
        for j in &self.section.job {
            let limit = j.period_seconds.saturating_add(j.grace()) as f64;
            let (state, since) = match stamp(&j.path) {
                None => ("no_record", None),
                Some((at, _)) if at - now > limit => ("overdue", None),
                Some((at, _)) if now - at > limit => ("overdue", Some((now - at).max(0.0))),
                Some((at, _)) => ("ran", Some((now - at).max(0.0))),
            };
            match state {
                "overdue" => {
                    lines.push(line(
                        "job_overdue",
                        &j.name,
                        since.map_or(-1, |s| s as i64),
                        format!(
                            "The job {} has no record of a run for {}; it runs every {} with {} grace.",
                            j.name,
                            since.map_or("an unknown time".to_owned(), span_words),
                            span_words(j.period_seconds as f64),
                            span_words(j.grace() as f64)
                        ),
                    ));
                    bump(&mut counts, "job_overdue");
                }
                "no_record" => {
                    lines.push(line("job_no_record", &j.name, 0, format!("The job {} has no record of any run.", j.name)));
                    bump(&mut counts, "job_no_record");
                }
                _ => {}
            }
            jobs.insert(
                j.name.clone(),
                json!({"state": state, "since_seconds": since.map(|s| s.round()), "period_seconds": j.period_seconds,
                       "grace_seconds": j.grace()}),
            );
        }

        let more = lines.len().saturating_sub(MAX_LINES);
        lines.truncate(MAX_LINES);
        json!({
            "inputs": inputs,
            "status": status,
            "jobs": jobs,
            "calendar": items,
            "counts": counts,
            "lines": lines,
            "lines_more": more,
        })
    }
}

/// The count of `code` in a health record's `freshness` object (0 when absent).
pub fn count(health: &Json, code: &str) -> u64 {
    health.get("freshness").and_then(|f| f.get("counts")).and_then(|c| c.get(code)).and_then(Json::as_u64).unwrap_or(0)
}

/// The inputs and status files not watched at this look, as the day log keys them:
/// `feeds.<name>` for an input stale, missing or failing, `status.<name>` for a status file old
/// or missing.
pub fn unwatched_now(health: &Json) -> Vec<String> {
    let mut out = Vec::new();
    let Some(f) = health.get("freshness") else { return out };
    if let Some(inputs) = f.get("inputs").and_then(Json::as_object) {
        for (name, state) in inputs.iter().take(16) {
            if matches!(state.as_str(), Some("stale" | "missing" | "failing")) {
                out.push(format!("feeds.{name}"));
            }
        }
    }
    if let Some(status) = f.get("status").and_then(Json::as_object) {
        for (name, entry) in status.iter().take(MAX_STATUS) {
            if matches!(entry.get("state").and_then(Json::as_str), Some("old" | "missing")) {
                out.push(format!("status.{name}"));
            }
        }
    }
    out
}

/// A day log key ([`unwatched_now`]) in words for the brief: an input in fixed words, a status
/// file by its site name.
pub fn unwatched_words(key: &str) -> String {
    if let Some(name) = key.strip_prefix("feeds.") {
        input_words(name).trim_start_matches("The ").to_owned()
    } else if let Some(name) = key.strip_prefix("status.").filter(|n| name_ok(n)) {
        format!("status file {name}")
    } else {
        "an input".to_owned()
    }
}

#[cfg(test)]
#[path = "freshness_tests.rs"]
pub(crate) mod tests;
