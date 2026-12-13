//! The stall checker's once-a-day message, and the day file it keeps for the brief.
//!
//! **The day file** (`<state_file>.days`, beside the checker's own state file, owner-only,
//! replaced atomically) holds, per UTC day, how many messages of each reason the checker sent
//! (reason codes only: a device's key is cut off), and where the daily message stands. It is
//! written only when one of those changes. An older checker never reads it. The checker's own
//! state file is not changed by any of this, so older and newer checkers read each other's state
//! exactly as before.
//!
//! **The daily message** is off unless the settings file names `daily_digest_hour` (0 to 23,
//! UTC). At or after that hour, once per day, the checker sends one message titled
//! [`DIGEST_TITLE`] built from the newest brief in the manager's `briefs/` directory, for a reader
//! who is not technical and reads it on a phone ([`body_of_named`]):
//! - the first line says whether anything is wrong: "All quiet on DAY: nothing needs you.", "N
//!   things need you on DAY:", or that part of the day could not be read, or that the brief is
//!   missing or old;
//! - then one short line per kind of thing that needs a person. Things are distinct: the stall
//!   checker's repeated messages about a thing the brief lists (a silent sensor, say) are that
//!   thing, and any other reason it wrote that day is one thing more, however many messages;
//! - then, only when there is some: what could not be read (in words), that the manager did not
//!   count the whole day itself, sensors with a fault (a recovered loss and an announced restart
//!   are not faults), gap records, what was not watched, what runs out soon, and a way of closing
//!   that practised enough and waits for the owner's decision. No bare ratios or codes; the full
//!   brief keeps the detail.
//!
//! Machines are counted, and named (their site names) only when the phone service's settings
//! allow names ([`crate::watch_health::names_allowed`]), as for the checker's other messages. It is
//! sent after the ordinary check, through the same transport, and changes nothing about the
//! ordinary messages. A failure to send is tried again at the next check, at most
//! [`MAX_ATTEMPTS`] times that day.
// Reading a JSON value by key gives `null` for anything missing and never panics; nothing here
// writes by key. Allowed for reads of `serde_json::Value` only.
#![allow(clippy::indexing_slicing)]
use crate::{
    Error, Result,
    brief_days::{date, day_of},
    daily_brief,
};
use serde::{Deserialize, Serialize};
use spud_notify::{message::OutgoingMessage, outbox::Transport};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// The daily message's title.
pub const DIGEST_TITLE: &str = "SpudGuard daily brief";
/// Attempts to send the daily message in one day.
pub const MAX_ATTEMPTS: u32 = 6;
/// The day file's schema name.
pub const DAYS_SCHEMA: &str = "spudguard.watch-days.v1";
/// Days of message counts kept.
const KEEP_DAYS: usize = 8;
const MAX_DAYS_BYTES: u64 = 64 * 1024;
const MAX_REASONS: usize = 32;

/// The checker's day file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckerDays {
    pub schema: String,
    /// Messages sent per UTC day, by reason code.
    pub sent: BTreeMap<i64, BTreeMap<String, u64>>,
    /// The day the daily message is for (the day it is sent).
    pub digest_day: Option<i64>,
    pub digest_sent: bool,
    pub digest_attempts: u32,
}

/// Where the checker keeps its day file: beside its state file.
pub fn day_file(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_owned();
    name.push(".days");
    PathBuf::from(name)
}

/// Read the day file; a missing or unreadable one is a fresh start.
pub fn load(path: &Path) -> CheckerDays {
    spud_store::fs::read_private_file_bounded(path, MAX_DAYS_BYTES, spud_store::fs::ModeRule::OwnerOnly)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<CheckerDays>(&bytes).ok())
        .filter(|d| d.schema == DAYS_SCHEMA)
        .unwrap_or_else(|| CheckerDays { schema: DAYS_SCHEMA.to_owned(), ..CheckerDays::default() })
}

/// Write the day file.
pub fn save(path: &Path, days: &CheckerDays) -> Result<()> {
    let bytes = serde_json::to_vec(days).map_err(|_| Error::new("watch_days_encoding"))?;
    if !path.try_exists()? {
        spud_store::fs::create_private_file_excl(path)?;
    }
    spud_store::fs::write_private_file_atomic(path, &bytes)?;
    Ok(())
}

/// The reason of a key the checker remembers in `sent`: a device's key loses its number.
fn reason_of(key: &str) -> String {
    for prefix in ["agent_silent_", "agent_source_failing_"] {
        if let Some(rest) = key.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return prefix.trim_end_matches('_').to_owned();
        }
    }
    if key.len() <= 48 && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        key.to_owned()
    } else {
        "other".to_owned()
    }
}

/// Count what the check that just ran sent: every key of `after` stamped `now` that `before` did
/// not have at `now`. True if anything was counted.
pub fn note_sent(days: &mut CheckerDays, before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>, now: u64) -> bool {
    let day = day_of(now as f64);
    let mut changed = false;
    for (key, at) in after {
        if *at == now && before.get(key) != Some(&now) {
            let reasons = days.sent.entry(day).or_default();
            let reason = reason_of(key);
            if reasons.contains_key(&reason) || reasons.len() < MAX_REASONS {
                *reasons.entry(reason).or_default() += 1;
                changed = true;
            }
        }
    }
    while days.sent.len() > KEEP_DAYS {
        let Some(first) = days.sent.keys().next().copied() else { break };
        days.sent.remove(&first);
    }
    changed
}

/// The checker's messages of `day` by reason, from its day file. `None` if it cannot be read.
pub fn checker_day_counts(path: &Path, day: i64) -> Option<BTreeMap<String, u64>> {
    let bytes = spud_store::fs::read_private_file_bounded(path, MAX_DAYS_BYTES, spud_store::fs::ModeRule::OwnerOnly).ok()?;
    let days: CheckerDays = serde_json::from_slice(&bytes).ok()?;
    (days.schema == DAYS_SCHEMA).then(|| days.sent.get(&day).cloned().unwrap_or_default())
}

/// Whether the daily message is due at `now` for a configured hour.
pub fn due(hour: u64, days: &CheckerDays, now: u64) -> bool {
    let today = day_of(now as f64);
    let at_or_after = (now % 86_400) / 3600 >= hour;
    let finished = days.digest_day == Some(today) && (days.digest_sent || days.digest_attempts >= MAX_ATTEMPTS);
    at_or_after && !finished
}

/// The stall checker's reasons that are about a kind the brief already lists under "needs a
/// person": the checker's messages about them are not further things.
fn covered_by(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "agent_silent" => "silent_devices",
        "agent_source_failing" => "failing_sources",
        "hot_cases" | "sealed_parts" | "agent_archive_filling" => "stores_filling",
        "agent_ageing_failing" => "steps_failing",
        "last_error" | "last_upkeep_error" => "lasting_errors",
        // The brief's own "not watched" and "out of date" lines say these.
        "status_old" | "job_overdue" | "expiry_now" | "feed_stale" => "watching",
        "recovered" | "test" | "agent_more" => "none",
        _ => return None,
    })
}

/// A stall checker reason that is a thing of its own, in a few plain words.
fn reason_words(reason: &str) -> &'static str {
    match reason {
        "stale_seconds" => "the manager's health stopped updating",
        "health_invalid" => "the manager's health record could not be read",
        "paused_polls" | "holding_batch" => "reading paused: the working store had no room",
        "gaps" => "part of the alert file was not read",
        "bytes_behind" => "the manager fell behind the alert file",
        "skipped_after_wait" | "admission_errors" => "some alerts could not be stored",
        "agent_sequence_gap" => "records from sensors went missing on the way",
        "agent_decisions_stuck" => "sensor records were not being decided",
        "agent_decisions_behind" => "sensor records were piling up",
        "feed_trouble" => "an input was missing or failing",
        "restarting" => "the manager kept restarting",
        "pressure_pause" => "the manager stood back for host pressure",
        "agent_unnamed_silent" => "a sensor the site file does not name went silent",
        "agent_id_mismatch" => "a sensor id in the site file may be mistyped",
        "netsensor_blind" | "netsensor_faulted" | "netsensor_dead" => "the network sensor stopped seeing",
        "disk_low" => "disk space ran low",
        "input_waiting" => "an input waited a long time to be read",
        "urgent_waiting" => "a high or critical event waited to be read",
        _ => "another problem",
    }
}

/// A part of the brief that could not be read (`not_available`), in plain words.
fn unread_words(code: &str) -> &'static str {
    match code {
        "agent_records" => "sensor records",
        "sensor_gaps" => "sensor gap records",
        "agent_day_counts" => "sensor day counts",
        "closing_and_actions" => "closing and actions",
        "alert_file_cases" => "alert-file cases",
        "case_catalog" => "the long-term case store",
        "alert_file_counts" => "alert-file counts",
        "silent_devices" | "failing_sources" | "stores_filling" | "steps_failing" | "lasting_errors" => "the manager's day log",
        "sensor_faults" => "sensor faults",
        "front_line" | "big_model" => "the models' counts",
        "playbooks" => "playbook counts",
        "owner_answers" => "your answers",
        "console_changes" => "console changes",
        "check_cases" => "the models' daily check cases",
        _ => "another part",
    }
}

/// `n thing`/`n things`.
fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}

/// The daily message's body: fixed words and numbers only. `state` is the manager's state
/// directory; `checker` the checker's own messages by day. Machines are counted, never named:
/// [`body_named`] names them where the phone service allows names.
pub fn body(state: &Path, today: i64, checker: &BTreeMap<i64, BTreeMap<String, u64>>) -> String {
    body_named(state, today, checker, false)
}

/// [`body`], naming machines by their site names when `names` (the checker's rule,
/// [`crate::watch_health::names_allowed`]).
pub fn body_named(state: &Path, today: i64, checker: &BTreeMap<i64, BTreeMap<String, u64>>, names: bool) -> String {
    let latest = daily_brief::written_days(state).ok().and_then(|d| d.last().copied());
    let Some(day) = latest else {
        return "Something may be wrong: no daily brief has been written yet. The manager may be stopped, or it has not run past a whole day. [brief_missing]"
            .to_owned();
    };
    let brief = match daily_brief::read_brief(state, day) {
        Ok(Some(brief)) => brief,
        _ => return format!("Something may be wrong: the daily brief for {} cannot be read. [brief_unreadable]", date(day)),
    };
    body_of_named(&brief, day, today, checker, names)
}

/// The daily message's body for the brief of `day`, sent on `today`, without machine names.
pub fn body_of(brief: &serde_json::Value, day: i64, today: i64, checker: &BTreeMap<i64, BTreeMap<String, u64>>) -> String {
    body_of_named(brief, day, today, checker, false)
}

/// Lines of things that need a person, at most.
const MAX_THING_LINES: usize = 5;
/// Machines named on one line, at most.
const MAX_NAMED: usize = 3;

/// The daily message's body for the brief of `day`: the first line says whether anything is
/// wrong; then one short line per kind of thing that needs a person (distinct things: the stall
/// checker's repeated messages about one thing are that thing); then what could not be read,
/// sensors with a fault, what was not watched and what runs out soon, each only when there is
/// some. About ten short lines at most; the full brief keeps the detail. Machines are named only
/// when `names`; otherwise counted.
pub fn body_of_named(
    brief: &serde_json::Value,
    day: i64,
    today: i64,
    checker: &BTreeMap<i64, BTreeMap<String, u64>>,
    names: bool,
) -> String {
    use crate::agent_watch::{MAX_NAME_CHARS, display_name};
    let age = today - day;
    let needs = &brief["needs_a_person"];
    let named_list = |list: Vec<String>| -> String {
        let more = list.len().saturating_sub(MAX_NAMED);
        let mut shown: Vec<String> = list.into_iter().take(MAX_NAMED).map(|n| display_name(&n, MAX_NAME_CHARS)).collect();
        if more > 0 {
            shown.push(format!("{more} more"));
        }
        shown.join(", ")
    };
    // Things that need a person, kind by kind.
    let mut things: Vec<(u64, String)> = Vec::new();
    // A kind's count from its own member, or from the list of kinds (a brief may carry only that).
    let count_of = |kind: &str| {
        needs[kind]["count"].as_u64().unwrap_or_else(|| {
            needs["kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|k| k["kind"] == kind)
                .and_then(|k| k["count"].as_u64())
                .unwrap_or(0)
        })
    };
    let n = count_of("high_cases");
    if n > 0 {
        let machines: Vec<&serde_json::Value> = needs["high_cases"]["machines"].as_array().into_iter().flatten().collect();
        let on = if names && !machines.is_empty() {
            let list: Vec<String> = machines
                .iter()
                .filter_map(|m| Some(format!("{} {}", m["machine"].as_str()?, m["count"].as_u64()?)))
                .collect();
            format!(" (on {})", named_list(list))
        } else {
            let k = machines.len() as u64 + needs["high_cases"]["machines_more"].as_u64().unwrap_or(0);
            if k > 0 { format!(" on {}", plural(k, "machine", "machines")) } else { String::new() }
        };
        things.push((n, format!("{} nothing would close{on}", plural(n, "high or critical case", "high or critical cases"))));
    }
    let n = count_of("silent_devices");
    if n > 0 {
        let item = &needs["silent_devices"];
        let list: Vec<String> = ["silent", "never_delivered"]
            .iter()
            .flat_map(|k| item[*k].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_owned)))
            .collect();
        let who = if names && !list.is_empty() { format!(" ({})", named_list(list)) } else { String::new() };
        things.push((n, format!("{} silent or never delivered{who}", plural(n, "sensor", "sensors"))));
    }
    let n = count_of("failing_sources");
    if n > 0 {
        let list: Vec<String> = needs["failing_sources"]["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| d["machine"].as_str().map(str::to_owned))
            .collect();
        let who = if names && !list.is_empty() { format!(" ({})", named_list(list)) } else { String::new() };
        things.push((n, format!("{} a source not working{who}", if n == 1 { "1 sensor reports".to_owned() } else { format!("{n} sensors report") })));
    }
    let n = count_of("stores_filling");
    if n > 0 {
        let stores: Vec<String> = needs["stores_filling"]["percent"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| {
                let words = match k.as_str() {
                    "agent_evidence_store" => "sensor evidence store",
                    "agent_archive" => "sensor archive",
                    "working_store" => "working store",
                    "long_term_store" => "long-term store",
                    _ => "a store",
                };
                format!("{words} {}%", v.as_f64().map_or("?".to_owned(), |f| format!("{f:.0}")))
            })
            .collect();
        things.push((n, format!("{} filling towards the limit: {}", plural(n, "store", "stores"), stores.join(", "))));
    }
    for (kind, one, many) in [
        ("steps_failing", "housekeeping step keeps failing", "housekeeping steps keep failing"),
        ("announcement_mismatches", "announced change did not match", "announced changes did not match"),
        ("lasting_errors", "error lasted more than one check", "errors lasted more than one check"),
    ] {
        let n = count_of(kind);
        if n > 0 {
            things.push((n, plural(n, one, many)));
        }
    }
    // The stall checker's messages of the day: a reason the brief does not already list is one
    // thing, however many messages it took.
    let mut extra: Vec<&'static str> = Vec::new();
    for reason in checker.get(&day).into_iter().flat_map(|m| m.iter().filter(|(_, n)| **n > 0).map(|(r, _)| r)) {
        if covered_by(reason).is_none() {
            let words = reason_words(reason);
            if !extra.contains(&words) {
                extra.push(words);
            }
        }
    }
    let total: u64 = things.iter().map(|(n, _)| *n).sum::<u64>().saturating_add(extra.len() as u64);
    let complete = needs["complete"] == true;
    let real = brief["deciding_without_a_person"]["nothing_closed_or_done_for_real"] == false;

    // The first line: is anything wrong?
    let mut lines = Vec::new();
    let on = date(day);
    if real {
        lines.push("Stop: the action ledger records something done for real. Ask for help.".to_owned());
    } else if age > 1 {
        lines.push(format!(
            "Something may be wrong: the newest daily brief is for {on}, {age} days ago. The manager may be stopped or failing to write it. [brief_stale {age}]"
        ));
    } else if total == 0 && complete {
        lines.push(format!("All quiet on {on}: nothing needs you."));
    } else if total == 0 {
        lines.push(format!("Nothing found that needs you on {on}, but part of the day could not be read."));
    } else {
        lines.push(format!("{} on {on}:", if total == 1 { "1 thing needs you".to_owned() } else { format!("{total} things need you") }));
    }
    if age > 1 && total > 0 {
        lines.push(format!("{} in that brief:", if total == 1 { "1 thing needed you".to_owned() } else { format!("{total} things needed you") }));
    }
    let shown = things.len().min(MAX_THING_LINES);
    for (_, line) in things.iter().take(shown) {
        lines.push(format!("- {line}."));
    }
    let left = things.len() - shown;
    if left > 0 {
        lines.push(format!("- and {left} more kinds (see the brief)."));
    }
    if !extra.is_empty() {
        lines.push(format!("- The stall checker also said: {}.", extra.join("; ")));
    }
    // What could not be read, in plain words.
    let mut unread: Vec<&'static str> = Vec::new();
    for code in brief["not_available"].as_array().into_iter().flatten().filter_map(|c| c.as_str()) {
        let words = unread_words(code);
        if !unread.contains(&words) {
            unread.push(words);
        }
    }
    if !unread.is_empty() {
        lines.push(format!("Could not read: {}.", unread.join(", ")));
    }
    // The manager did not count the whole day itself.
    let counts = &brief["day_counts"];
    let covers: Vec<&str> = ["records", "decisions", "cases"].iter().filter_map(|k| counts[*k].as_str()).collect();
    if covers.contains(&"none") {
        lines.push("No day counts: the manager ran an older build or was stopped that day.".to_owned());
    } else if covers.contains(&"part") {
        match counts["counted_from"].as_f64().filter(|t| t.is_finite() && *t >= 0.0) {
            Some(at) => {
                let s = (at as i64).rem_euclid(86_400);
                lines.push(format!("Day counts only from {:02}:{:02} UTC: the manager was started then.", s / 3600, (s % 3600) / 60));
            }
            None => lines.push("Day counts only for part of the day.".to_owned()),
        }
    }
    // Sensors with a fault other than a recovered loss or an announced restart: a count only.
    if let Some(n) = brief["sensor_faults"]["count"].as_u64().filter(|n| *n > 0) {
        lines.push(format!("Sensors with a fault: {n}."));
    }
    // Gap records the sensors sent that day: a count only (absent in an older brief).
    if let Some(n) = brief["what_happened"]["sensor_gaps"]["total"].as_u64().filter(|n| *n > 0) {
        lines.push(format!("Gaps reported by sensors: {n}."));
    }
    // The model lines' daily check cases: only a case wrong on two days running, or cases not
    // asked for two days (one wrong answer on one day is not an alarm; absent in a brief without
    // them).
    let checks = &brief["deciding_without_a_person"]["check_cases"];
    if checks.is_object() {
        lines.extend(crate::model_checks::digest_lines(checks));
    }
    // Not watched the day before, and dates, jobs and status files out of date (absent in a brief
    // without them). Inputs in fixed words; status files, jobs and dates counted, never named.
    let watching = &brief["watching"];
    if watching.is_object() {
        let mut inputs: Vec<String> = Vec::new();
        let mut files = 0u64;
        for w in watching["not_watched"].as_array().into_iter().flatten() {
            let hours = w["minutes"].as_u64().unwrap_or(0).div_ceil(60);
            match (w["input"].as_bool(), w["key"].as_str().and_then(|k| k.strip_prefix("feeds."))) {
                (Some(true), Some(name)) => {
                    let words = crate::freshness::input_words(name).trim_start_matches("The ");
                    inputs.push(format!("{words} ({hours} h)"));
                }
                _ => files += 1,
            }
        }
        files = files.saturating_add(watching["not_watched_more"].as_u64().unwrap_or(0));
        if files > 0 {
            inputs.push(format!("{files} status file(s)"));
        }
        if !inputs.is_empty() {
            lines.push(format!("Not watched for over an hour: {}.", inputs.join(", ")));
        }
        if let Some(m) = watching["manager_not_running_minutes"].as_u64() {
            lines.push(format!("The manager was not running for {} h.", m.div_ceil(60)));
        }
        let mut by_level: BTreeMap<&str, u64> = BTreeMap::new();
        for d in watching["dates_now"].as_array().into_iter().flatten() {
            if let Some(level) = d["level"].as_str().filter(|l| matches!(*l, "expired" | "now" | "warning" | "listed")) {
                *by_level.entry(level).or_default() += 1;
            }
        }
        let parts: Vec<String> = [
            ("expired", "run out"),
            ("now", "within 3 days"),
            ("warning", "within 14 days"),
            ("listed", "within 30 days"),
        ]
        .iter()
        .filter_map(|(level, words)| by_level.get(level).map(|n| format!("{n} {words}")))
        .collect();
        if !parts.is_empty() {
            lines.push(format!("Credentials and certificates: {}.", parts.join(", ")));
        }
        for (key, words) in [("jobs_overdue_now", "Jobs with no recent run"), ("status_files_old_now", "Status files out of date")] {
            if let Some(n) = watching[key].as_array().map(Vec::len).filter(|n| *n > 0) {
                lines.push(format!("{words}: {n}."));
            }
        }
    }
    // A way of closing that practised long enough waits for the owner, said once in words.
    let class = &brief["deciding_without_a_person"]["closing"]["classes"]["unreviewed_after_a_day"];
    if let (Some(done), Some(needed), Some(days), Some(of)) = (
        class["would_close_in_all"].as_u64(),
        class["would_close_required"].as_u64(),
        class["days_in_shadow"].as_u64(),
        class["days_required"].as_u64(),
    ) && done >= needed
        && days >= of
    {
        lines.push("Still in practice mode: closing unreviewed cases has practised enough and waits for your decision.".to_owned());
    }
    lines.join("\n")
}

/// Send the daily message if it is due. `Ok(true)` when one was sent; a failure is counted
/// against the day's attempts and returned as an error.
pub fn send_if_due(
    hour: u64,
    days: &mut CheckerDays,
    state: &Path,
    now: u64,
    sender: &dyn Transport,
    names: bool,
) -> Result<bool> {
    if !due(hour, days, now) {
        return Ok(false);
    }
    let today = day_of(now as f64);
    if days.digest_day != Some(today) {
        days.digest_day = Some(today);
        days.digest_sent = false;
        days.digest_attempts = 0;
    }
    days.digest_attempts = days.digest_attempts.saturating_add(1);
    let text = body_named(state, today, &days.sent, names);
    let message = OutgoingMessage { title: DIGEST_TITLE, priority: "default", tags: None, body: text.into_bytes() };
    if !sender.publish(&message).is_accepted() {
        return Err(Error::new("watch_digest_failed"));
    }
    days.digest_sent = true;
    Ok(true)
}
