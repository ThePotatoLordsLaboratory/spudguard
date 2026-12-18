//! One-shot, database-free health checker. Only fixed codes and numbers leave it, with one
//! exception: a reason about one sensor names the device's failing sources and their status
//! codes, and refers to the device by its site id ("sensor 005"). It names the machine by its
//! site name only when the phone service's settings allow names ([`names_allowed`]: OD-7, names
//! only with `brief_host_labels` on a private server). Those come from the health record, are
//! reduced again here ([`crate::agent_watch::display_name`], [`crate::agent_watch::display_token`])
//! and bounded, whatever the record says.
//!
//! The words a person reads say "sensor" for the endpoint program; the codes in brackets, the
//! health keys and the settings keep their `agent` names, because running tools read them.
use crate::{
    Error, Result,
    publication::{HttpTransport, private_bytes},
};
use serde::{Deserialize, Serialize};
use spud_notify::{config::NotifyConfig, message::OutgoingMessage, outbox::Transport};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub notify: NotifyConfig,
    pub state_file: PathBuf,
    #[serde(default = "age")]
    pub max_age_seconds: u64,
    #[serde(default = "repeat")]
    pub repeat_seconds: u64,
    #[serde(default = "lag")]
    pub max_bytes_behind: u64,
    /// Hour of the day (UTC, 0 to 23) from which one daily message built from the manager's
    /// latest brief is sent ([`crate::brief_digest`]). Absent: no daily message. An older checker
    /// refuses a settings file that has it.
    #[serde(default)]
    pub daily_digest_hour: Option<u64>,
}
fn age() -> u64 {
    180
}
fn repeat() -> u64 {
    21600
}
fn lag() -> u64 {
    16 * 1024 * 1024
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    previous: Option<Sample>,
    sent: BTreeMap<String, u64>,
    troubled: bool,
    // Persisted by encode_state without adding a field to the strict wire format.
    #[serde(skip)]
    agent_backlog: AgentBacklog,
}

#[derive(Clone, Copy, Default)]
struct AgentBacklog {
    trend: Option<BacklogStretch>,
    floor_since: Option<u64>,
    // Present once the reason qualifies, with the last reliable count.
    active: Option<u64>,
}

#[derive(Clone, Copy)]
struct BacklogStretch {
    since: u64,
    undecided: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    paused: u64,
    gaps: u64,
    error: bool,
    upkeep_error: bool,
    lag: u64,
    #[serde(default)]
    feed_trouble: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    feed_stale: u64,
    #[serde(default)]
    holding_batch: bool,
    #[serde(default)]
    skipped_after_wait: u64,
    #[serde(default)]
    admission_errors: u64,
    /// When the manager process that wrote the record started, in whole seconds (0 if the
    /// record does not say). Whole numbers only: the state file's parser refuses fractions.
    #[serde(default)]
    started_at: u64,
    /// The start time differed from the check before.
    #[serde(default)]
    restarted: bool,
    /// Checks in a row on which the start time differed from the check before.
    #[serde(default)]
    restart_streak: u64,
    #[serde(default)]
    pressure_pause: bool,
    /// `feeds.agents.sequence_gaps` at this check (0 if the record does not say). A whole number.
    #[serde(default)]
    agent_sequence_gaps: u64,
    /// `agent_cases.position` at this check (0 if the record does not say).
    #[serde(default)]
    agent_position: u64,
    /// `agent_cases.undecided` at this check (0 if the record does not say).
    #[serde(default)]
    agent_undecided: u64,
    /// When the deciding step was first seen not moving with records waiting (0: it is moving).
    #[serde(default)]
    agent_stall_since: u64,
    /// Records waiting when that stall began.
    #[serde(default)]
    agent_stall_undecided: u64,
    /// Named devices ([`agent_key`]) silent past the site's limit at this check. Written only
    /// when not empty, so a state file without trouble keeps the shape older builds read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_silent: Vec<u64>,
    /// Named devices ([`agent_key`]) reporting a source that is not working at this check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    agent_failing: Vec<u64>,
    /// Checks in a row on which the ageing of agent records had just failed. Written only when
    /// not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    agent_ageing_streak: u64,
    /// Status files old or missing at this check (`freshness.counts`). Written only when not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    status_old: u64,
    /// Declared jobs overdue or with no record of a run at this check. Written only when not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    job_overdue: u64,
    /// Dated items run out or within three days at this check. Written only when not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    expiry_now: u64,
    /// Devices the site does not name, silent past the limit, at this check. Written only when
    /// not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    agent_unnamed_silent: u64,
    /// Held ids that never delivered while devices the site does not name deliver, at this
    /// check. Written only when not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    agent_id_mismatch: u64,
    /// 1 when the network sensor's status record said `blind`, `faulted` or `dead` at this
    /// check. Written only when not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    netsensor_bad: u64,
    /// Watched file systems under the low mark of free space at this check (`disk.places`).
    /// Written only when not zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    disk_low: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outbox: Option<OutboxSample>,
}

#[derive(Clone, Serialize, Deserialize)]
struct OutboxSample {
    // Full process start timestamp as an integer for the strict state-file decoder.
    start_bits: u64,
    counts: OutboxCounts,
}

#[derive(Clone, Deserialize, Serialize)]
struct OutboxCounts {
    // GROUP BY omits states with no rows.
    #[serde(default)]
    held_stale: u64,
    #[serde(default)]
    failed: u64,
}

#[derive(Deserialize, Default)]
struct Notifications {
    by_state: Option<OutboxCounts>,
}

const HELD_STALE: &str = "outbox_held_stale";
const FAILED: &str = "outbox_failed";

fn outbox_event(code: &str) -> bool {
    matches!(code, HELD_STALE | FAILED)
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Checks in a row on which the ageing step must have failed before the checker says so.
pub const AGEING_FAILING_CHECKS: u64 = 3;
/// How long a stand-back for host pressure that overlaps a backup may last before it is messaged
/// all the same. A backup run makes the manager stand back for five to twelve minutes.
pub const BACKUP_STAND_BACK_SECONDS: u64 = 1200;

/// How long an input may wait for room in the hot queue before the checker says so.
pub const INPUT_WAIT_SECONDS: u64 = 1800;

/// What `input_waiting` in the health record says: whether anything waits, the longest wait in
/// seconds, and whether a high or critical line or case is among what waits.
pub fn input_waiting(waiting: &serde_json::Value) -> (bool, u64, bool) {
    let (mut any, mut longest, mut urgent) = (false, 0u64, false);
    for entry in waiting.as_object().into_iter().flat_map(|m| m.values()).take(16) {
        if entry.get("waiting").and_then(serde_json::Value::as_bool) != Some(true) {
            continue;
        }
        any = true;
        longest = longest.max(entry.get("seconds").and_then(serde_json::Value::as_u64).unwrap_or(0));
        urgent |= matches!(entry.get("highest_level").and_then(serde_json::Value::as_str), Some("high" | "critical"));
    }
    (any, longest, urgent)
}

/// Whether a stand-back for host pressure is the backup's own load: a backup runs or has just
/// finished (`backup` in the health record, [`crate::host_watch::backup_busy`]) and the pause has
/// lasted at most [`BACKUP_STAND_BACK_SECONDS`] (`pressure.paused_since`). A record without
/// either (an older manager, or no backup job declared) says no.
pub fn backup_stand_back(health: &serde_json::Value, now: u64) -> bool {
    let since = health.get("pressure").and_then(|p| p.get("paused_since")).and_then(serde_json::Value::as_f64);
    crate::host_watch::backup_busy(health)
        && since.is_some_and(|s| s.is_finite() && (now as f64 - s) <= BACKUP_STAND_BACK_SECONDS as f64)
}

/// Watched file systems whose free space is under the low mark (`disk.places.*.state`), and the
/// least free percentage among them.
pub fn disk_low(disk: &serde_json::Value) -> (u64, u64) {
    let mut count = 0u64;
    let mut least = 100u64;
    for place in disk.get("places").and_then(serde_json::Value::as_object).into_iter().flat_map(|m| m.values()).take(4)
    {
        if place.get("state").and_then(serde_json::Value::as_str) == Some("low") {
            count += 1;
            let free = place.get("free_percent").and_then(serde_json::Value::as_f64).unwrap_or(0.0);
            least = least.min(free.clamp(0.0, 100.0).floor() as u64);
        }
    }
    (count, least)
}

/// A named device's agent id as a whole number for the state file: `1` followed by its digits,
/// so `002` and `0002` stay apart. `None` unless the id is 3 to 8 digits.
pub fn agent_key(agent_id: &str) -> Option<u64> {
    if !(3..=8).contains(&agent_id.len()) || !agent_id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    format!("1{agent_id}").parse().ok()
}

/// One named device as the checker reads it from `agent_devices.named`.
struct Device {
    key: u64,
    /// The site's id for it (3 to 8 digits, checked by [`agent_key`]).
    id: String,
    name: String,
    /// Seconds since its last record, if it has delivered.
    silent: Option<u64>,
    /// Seconds since it was first named, if it has never delivered.
    never: Option<u64>,
    failing: Vec<(String, String)>,
    failing_count: u64,
}

/// The named devices of `agent_devices` and the silence limit. Anything not exactly the expected
/// shape is left out (an entry) or makes the whole object absent (the limit); at most 64.
fn devices(value: &serde_json::Value) -> (u64, Vec<Device>) {
    use crate::agent_watch::{
        MAX_LISTED_SOURCES, MAX_NAME_CHARS, MAX_SILENT_AFTER_SECONDS, MAX_SOURCE_ID_CHARS, MAX_STATUS_CHARS,
        MIN_SILENT_AFTER_SECONDS, display_name, display_token,
    };
    let Some(limit) = value
        .get("silent_after_seconds")
        .and_then(serde_json::Value::as_u64)
        .filter(|s| (MIN_SILENT_AFTER_SECONDS..=MAX_SILENT_AFTER_SECONDS).contains(s))
    else {
        return (0, Vec::new());
    };
    let Some(named) = value.get("named").and_then(serde_json::Value::as_array) else { return (limit, Vec::new()) };
    let mut out: Vec<Device> = Vec::new();
    for entry in named.iter().take(64) {
        let Some(id) = entry.get("agent_id").and_then(serde_json::Value::as_str) else { continue };
        let Some(key) = agent_key(id) else { continue };
        let Some(name) = entry.get("name").and_then(serde_json::Value::as_str) else { continue };
        if out.iter().any(|d| d.key == key) {
            continue;
        }
        let delivered = entry.get("delivered").and_then(serde_json::Value::as_bool) == Some(true);
        // Held back on purpose by the site file: neither silent nor never delivered. A failing
        // source it reports is still said.
        let held = entry.get("held").is_some_and(serde_json::Value::is_string);
        let silent = entry.get("silent_seconds").and_then(serde_json::Value::as_u64).filter(|_| delivered && !held);
        let never_flag = entry.get("delivered").and_then(serde_json::Value::as_bool) == Some(false);
        let never = entry.get("named_seconds").and_then(serde_json::Value::as_u64).filter(|_| never_flag && !held);
        let health = entry.get("health");
        let failing_count =
            health.and_then(|h| h.get("failing_count")).and_then(serde_json::Value::as_u64).unwrap_or(0);
        let failing = health
            .and_then(|h| h.get("failing_sources"))
            .and_then(serde_json::Value::as_array)
            .map(|rows| {
                rows.iter()
                    .filter_map(|row| {
                        let id = row.get(0)?.as_str()?;
                        let status = row.get(1)?.as_str()?;
                        Some((display_token(id, MAX_SOURCE_ID_CHARS), display_token(status, MAX_STATUS_CHARS)))
                    })
                    .take(MAX_LISTED_SOURCES)
                    .collect()
            })
            .unwrap_or_default();
        out.push(Device {
            key,
            id: id.to_owned(),
            name: display_name(name, MAX_NAME_CHARS),
            silent,
            never,
            failing,
            failing_count,
        });
    }
    (limit, out)
}

/// The largest message body the publisher accepts. Lines about devices that do not fit are
/// counted in one fixed line and named on the next check.
pub const MAX_MESSAGE_BYTES: usize = 4096;
/// Room kept for that line.
const MORE_LINE_BYTES: usize = 120;

/// How long the agent-records step may make no progress, with records waiting and more
/// arriving, before the checker says it is stuck.
pub const AGENT_STALL_SECONDS: u64 = 300;
/// Ignore small backlogs from normal batching and reordering.
const AGENT_BEHIND_FLOOR: u64 = 2_000;
/// Give a burst time to drain over several reorder windows (at most 300 seconds each).
const AGENT_BEHIND_TREND_SECONDS: u64 = 1_800;
/// A noisy backlog can keep resetting the trend while remaining above the floor.
const AGENT_BEHIND_SUSTAINED_SECONDS: u64 = 7_200;
const AGENT_BEHIND_REASON: &str = "agent_decisions_behind";
#[derive(Deserialize)]
struct Health {
    publication: Option<String>,
    #[serde(default)]
    notifications: Notifications,
    schema: String,
    generated_at: f64,
    paused_polls: u64,
    last_error: serde_json::Value,
    last_upkeep_error: serde_json::Value,
    source: Source,
    counters: Counters,
    hot_cases: BTreeMap<String, u64>,
    hot_capacity_events: u64,
    cold: Cold,
    #[serde(default)]
    feeds: serde_json::Value,
    #[serde(default)]
    holding_batch: bool,
    #[serde(default)]
    skipped_after_wait: u64,
    #[serde(default)]
    started_at: f64,
    #[serde(default)]
    pressure: serde_json::Value,
    #[serde(default)]
    agent_cases: serde_json::Value,
    #[serde(default)]
    agent_devices: serde_json::Value,
    #[serde(default)]
    freshness: serde_json::Value,
    #[serde(default)]
    backup: serde_json::Value,
    #[serde(default)]
    input_waiting: serde_json::Value,
    #[serde(default)]
    disk: serde_json::Value,
    #[serde(default)]
    checks: serde_json::Value,
}
#[derive(Deserialize)]
struct Source {
    bytes_behind: Option<u64>,
}
#[derive(Deserialize)]
struct Counters {
    // The manager writes only counters that are not zero.
    #[serde(default)]
    gaps: u64,
    #[serde(default)]
    admission_errors: u64,
}
#[derive(Deserialize)]
struct Cold {
    sealed_parts: u64,
    part_limit: u64,
}
/// Extra inputs in `health.json` whose state is trouble: `error`, `waiting_for_file`, or
/// `store_full` (the agents input stopped storing and acknowledging). Reported when seen on
/// two checks in a row.
pub fn feed_trouble(feeds: &serde_json::Value) -> u64 {
    feeds
        .as_object()
        .map(|map| {
            map.values()
                .filter(|entry| {
                    matches!(
                        entry.get("state").and_then(|s| s.as_str()),
                        Some("error" | "waiting_for_file" | "store_full")
                    )
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// Projected file inputs in `health.json` whose upstream file is past its configured freshness
/// limit (`state == "stale"`, or `stale: true` for the agents and network sensor inputs, which
/// keep their reading state), excluding context-only `dns`. Reported when seen on two checks in a
/// row.
pub fn feed_stale(feeds: &serde_json::Value) -> u64 {
    feeds
        .as_object()
        .map(|map| {
            map.iter()
                .filter(|(name, entry)| {
                    name.as_str() != "dns"
                        && (entry.get("state").and_then(|s| s.as_str()) == Some("stale")
                            || entry.get("stale").and_then(serde_json::Value::as_bool) == Some(true))
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// What `freshness.counts` in `health.json` says: status files old or missing, declared jobs
/// overdue or never run, dated items run out or within three days. Zeros when absent.
pub fn freshness_trouble(freshness: &serde_json::Value) -> (u64, u64, u64) {
    let n =
        |code: &str| freshness.get("counts").and_then(|c| c.get(code)).and_then(serde_json::Value::as_u64).unwrap_or(0);
    (
        n("status_old").saturating_add(n("status_missing")),
        n("job_overdue").saturating_add(n("job_no_record")),
        n("expiry_now").saturating_add(n("expiry_expired")),
    )
}

fn decode(bytes: &[u8]) -> Result<Health> {
    let h: Health = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::with_max_bytes(65536))
        .map_err(|_| Error::new("watch_health_invalid"))?;
    let value = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::with_max_bytes(65536))
        .map_err(|_| Error::new("watch_health_invalid"))?;
    if value.get("last_error").is_none()
        || value.get("last_upkeep_error").is_none()
        || value.get("source").and_then(|v| v.get("bytes_behind")).is_none()
        || !(h.last_error.is_null() || h.last_error.is_string())
        || !(h.last_upkeep_error.is_null() || h.last_upkeep_error.is_string())
        || h.schema != "spudguard.shadow-live.health.v1"
        || !h.generated_at.is_finite()
        || h.generated_at < 0.0
        || h.hot_capacity_events == 0
        || h.cold.part_limit == 0
        || h.hot_cases.values().try_fold(0u64, |sum, n| sum.checked_add(*n)).is_none()
    {
        return Err(Error::new("watch_health_invalid"));
    }
    Ok(h)
}

/// One plain sentence per reason, followed by the reason code and its number for lookup.
/// Every word is fixed here; only the number comes from the health record.
pub fn describe(code: &str, value: u64) -> String {
    let minutes = value.div_ceil(60);
    let megabytes = value.div_ceil(1024 * 1024);
    let text = match code {
        "stale_seconds" => format!("No health update from the manager for {minutes} min. It has stopped or is stuck."),
        "health_invalid" => "The manager's health record is missing or cannot be read.".to_owned(),
        "paused_polls" => format!("Reading paused {value} more time(s): the working store has no room."),
        "gaps" => format!("{value} new gap(s): part of the alert file was not read."),
        "last_error" => "The manager keeps reporting an error while reading alerts.".to_owned(),
        "last_upkeep_error" => "Archiving or sealing keeps failing.".to_owned(),
        "bytes_behind" => format!("The manager is about {megabytes} MB behind the alert file."),
        "hot_cases" => format!("The working store is over 80% full ({value} cases)."),
        "sealed_parts" => format!("The long-term store is over 80% full ({value} parts)."),
        "agent_sequence_gap" => format!("{value} gap(s) in the records received from sensors."),
        "agent_decisions_stuck" => {
            format!("Sensor records are not being decided: {value} waiting, none decided for several minutes.")
        }
        AGENT_BEHIND_REASON => {
            format!(
                "Sensor records are piling up. {value} are waiting to be checked. Ask the person who runs SpudGuard to check why processing is slow."
            )
        }
        "feed_trouble" => format!("{value} projected input(s) are missing or failing."),
        "feed_stale" => format!("{value} projected input(s) have had no new upstream data past their freshness limit."),
        "holding_batch" => "The manager is holding a batch because the store would not take it.".to_owned(),
        "skipped_after_wait" => format!("{value} alert(s) were skipped after a long store wait."),
        HELD_STALE => format!("The number of urgent notifications held as stale grew by {value}."),
        FAILED => format!("The number of urgent notifications that exhausted delivery attempts grew by {value}."),
        "admission_errors" => format!("{value} new admission failure(s) while reading alerts."),
        "restarting" => "The manager keeps restarting.".to_owned(),
        "agent_silent" => format!("A device has sent no records for {minutes} minutes."),
        "agent_source_failing" => format!("A sensor reports {value} source(s) that are not working."),
        "agent_more" => format!("{value} more device(s) to report; they follow with the next check."),
        "agent_archive_filling" => format!(
            "The sealed archive of sensor records is {value}% full. At 100% ageing stops and the evidence store fills."
        ),
        "agent_ageing_failing" => {
            format!("Moving old sensor records into sealed parts keeps failing ({value} times in a row).")
        }
        "pressure_pause" => "The manager is standing back because the host is under pressure.".to_owned(),
        "status_old" => format!("{value} status file(s) are older than their limit or missing."),
        "job_overdue" => format!("{value} declared job(s) have no record of a run within their period."),
        "expiry_now" => {
            format!("{value} credential(s), certificate(s) or token(s) run out within three days or have run out.")
        }
        "agent_unnamed_silent" => format!(
            "{value} sensor(s) the site file does not name have sent nothing past the silence limit. Name them, or check the ids in the site file."
        ),
        "agent_id_mismatch" => format!(
            "{value} held sensor id(s) have never delivered while sensors deliver under ids the site file does not name: an id may be mistyped."
        ),
        "netsensor_blind" => {
            "The network sensor is blind: its interface's link is down, so it sees nothing.".to_owned()
        }
        "netsensor_faulted" => "The network sensor stopped on a fault.".to_owned(),
        "netsensor_dead" => format!(
            "The network sensor has not written its status for {} minutes: it is gone or stuck.",
            value.div_ceil(60)
        ),
        "input_waiting" => format!(
            "An input has waited {minutes} min for room to store what it reads. What arrives meanwhile is kept and read later."
        ),
        "urgent_waiting" => format!(
            "A high or critical alert is waiting to be stored ({minutes} min so far): the room kept for such alerts is used up."
        ),
        "disk_low" => format!(
            "Disk space is low: {value}% free on the file system of the manager's state or its backups. When it is full the manager stops storing."
        ),
        "coordinator_brake" => format!(
            "You disagreed with a check of the coordinator: the coordinator's checks no longer count for {value} way(s) of closing until you lift it in the site file."
        ),
        "recovered" => return "Back to normal. [recovered]".to_owned(),
        "test" => return "Test message. The alert path works and nothing is wrong. [test]".to_owned(),
        _ => "The manager needs attention.".to_owned(),
    };
    format!("{text} [{code} {value}]")
}

/// How a message refers to one sensor: by the machine's site name (only when names are
/// allowed, [`names_allowed`]) or by its site id.
#[derive(Clone, Copy, Debug)]
pub enum DeviceRef<'a> {
    Name(&'a str),
    Id(&'a str),
}

/// Whether the checker may name machines in its messages: only when the phone service's settings
/// say so (`brief_host_labels`), and never on the public server, whatever they say (OD-7; the
/// same meaning `spud-notify` gives the setting, which refuses it for ntfy.sh). Public means the
/// whole ntfy.sh domain in any case and with any trailing dots ([`is_public_ntfy_host`]), so a
/// caller that never ran `NotifyConfig::validate` still names no machine there.
pub fn names_allowed(notify: &NotifyConfig) -> bool {
    notify.brief_host_labels
        && notify.server_url().ok().is_some_and(|url| url.host_str().is_some_and(|h| !is_public_ntfy_host(h)))
}

/// True when `host` names public ntfy.sh: the name in any case, the same name with one or more
/// trailing dots (the fully-qualified spelling reaches the same server), or any name under it.
/// The same rule as `spud_notify::config::is_public_ntfy_host` (spud-notify commit af19b42a);
/// once that commit is on this branch's base, call it instead of keeping this copy.
fn is_public_ntfy_host(host: &str) -> bool {
    const PUBLIC: &str = "ntfy.sh";
    const UNDER: &str = ".ntfy.sh";
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case(PUBLIC)
        || (host.len() > UNDER.len()
            && host.get(host.len() - UNDER.len()..).is_some_and(|tail| tail.eq_ignore_ascii_case(UNDER)))
}

/// One plain sentence about one named sensor, by its site name, followed by the reason code and
/// its number. Use only when [`names_allowed`]; otherwise [`describe_device_ref`] with its id.
pub fn describe_device(code: &str, name: &str, value: u64, sources: &[(String, String)]) -> String {
    describe_device_ref(code, DeviceRef::Name(name), value, sources)
}

/// One plain sentence about one named sensor, followed by the reason code and its number.
/// The words are fixed here; the name or id and the sources are reduced again whatever the
/// caller passes, and at most two sources are named.
pub fn describe_device_ref(code: &str, who: DeviceRef<'_>, value: u64, sources: &[(String, String)]) -> String {
    use crate::agent_watch::{MAX_LISTED_SOURCES, MAX_NAME_CHARS, MAX_SOURCE_ID_CHARS, MAX_STATUS_CHARS};
    use crate::agent_watch::{display_name, display_token};
    // `object` sits inside a sentence, `subject` starts one about the sensor, `alone` starts one
    // that names only the device.
    let (object, subject, alone) = match who {
        DeviceRef::Name(name) => {
            let name = display_name(name, MAX_NAME_CHARS);
            (name.clone(), format!("The sensor on {name}"), name)
        }
        DeviceRef::Id(id) => {
            let id = display_token(id, 8);
            (format!("sensor {id}"), format!("Sensor {id}"), format!("Sensor {id}"))
        }
    };
    let text = match code {
        "agent_silent" => format!("No records from {object} for {} minutes.", value.div_ceil(60)),
        "agent_never_delivered" => {
            format!("{alone} has never delivered a record; it was named {} minutes ago.", value.div_ceil(60))
        }
        "agent_source_failing" => {
            let listed: Vec<String> = sources
                .iter()
                .take(MAX_LISTED_SOURCES)
                .map(|(id, status)| {
                    // A status with plain words of its own (the native journal reader's) is said in them.
                    let status = match crate::agent_watch::status_words(status) {
                        Some(words) => words.to_owned(),
                        None => display_token(status, MAX_STATUS_CHARS),
                    };
                    format!("{} ({status})", display_token(id, MAX_SOURCE_ID_CHARS))
                })
                .collect();
            let more = value.saturating_sub(listed.len() as u64);
            match (value, listed.is_empty()) {
                (_, true) => format!("{subject} reports {value} source(s) that are not working."),
                (0 | 1, false) => format!("{subject} reports a source that is not working: {}.", listed.join(", ")),
                (_, false) if more > 0 => format!(
                    "{subject} reports {value} sources that are not working: {} and {more} more.",
                    listed.join(", ")
                ),
                (_, false) => {
                    format!("{subject} reports {value} sources that are not working: {}.", listed.join(", "))
                }
            }
        }
        _ => format!("{subject} needs attention."),
    };
    // A device that never delivered is reported as a silent device.
    let code = if code == "agent_never_delivered" { "agent_silent" } else { code };
    format!("{text} [{code} {value}]")
}

/// The only wire text is assembled here. Input strings never enter a message, except a device's
/// site id (or, when [`names_allowed`], its site name) and its sources in [`describe_device_ref`],
/// reduced and bounded there.
pub fn check(
    config: &Config,
    state: &mut State,
    health: Option<&[u8]>,
    now: u64,
    sender: &dyn Transport,
) -> Result<()> {
    check_routed(config, state, health, now, sender, false)
}

// An independent checker can establish the loss of its manager-health input. It
// cannot infer that collection stopped elsewhere or that a second witness agreed.
const LOSS_KEY: &str = "manager_health_unavailable";
const SUSTAINED_SECONDS: u64 = 600;
const MAX_SAMPLE_INTERVAL: u64 = 300;

/// Whether an alarm last sent at `sent` is due again. A time more than
/// [`MAX_SAMPLE_INTERVAL`] ahead of `now` was written by a clock since corrected: the alarm is
/// due, not silent until the clock reaches that time again.
fn repeat_due(sent: Option<&u64>, now: u64, repeat_seconds: u64) -> bool {
    sent.is_none_or(|at| now.saturating_sub(*at) >= repeat_seconds || *at > now.saturating_add(MAX_SAMPLE_INTERVAL))
}

fn check_loss(config: &Config, state: &mut State, unavailable: bool, now: u64, sender: &dyn Transport) -> Result<()> {
    let path = config.state_file.with_added_extension("loss-window");
    let previous: Option<[u64; 2]> = if path.try_exists()? {
        Some(serde_json::from_slice(&private_bytes(&path)?).map_err(|_| Error::new("watch_loss_window_invalid"))?)
    } else {
        None
    };
    if !unavailable {
        if previous.is_some() {
            std::fs::remove_file(path)?;
        }
        state.sent.remove(LOSS_KEY);
        return Ok(());
    }
    let first = match previous {
        Some([first, last]) if first <= last && last <= now && now - last <= MAX_SAMPLE_INTERVAL => first,
        _ => now,
    };
    let bytes = serde_json::to_vec(&[first, now]).map_err(|_| Error::new("watch_loss_window_encoding"))?;
    spud_store::fs::write_private_file_atomic(&path, &bytes)?;
    let elapsed = now - first;
    if elapsed >= SUSTAINED_SECONDS && repeat_due(state.sent.get(LOSS_KEY), now, config.repeat_seconds) {
        let body = format!(
            "The checker has had no usable current manager health for {} minutes. Check the manager. [manager_health_unavailable]",
            elapsed / 60
        );
        let message = OutgoingMessage {
            title: "SpudGuard monitoring emergency",
            priority: "high",
            tags: None,
            body: body.into_bytes(),
        };
        if !sender.publish(&message).is_accepted() {
            return Err(Error::new("watch_publication_failed"));
        }
        state.sent.insert(LOSS_KEY.to_owned(), now);
    }
    Ok(())
}

fn check_routed(
    config: &Config,
    state: &mut State,
    health: Option<&[u8]>,
    now: u64,
    sender: &dyn Transport,
    emergency_only: bool,
) -> Result<()> {
    let mut reasons: BTreeMap<&str, u64> = BTreeMap::new();
    // Reasons about one named device: keyed by the name they are remembered under in `sent`.
    let mut device_reasons: BTreeMap<String, String> = BTreeMap::new();
    let mut pending = false;
    let mut agent_backlog = AgentBacklog { active: state.agent_backlog.active, ..AgentBacklog::default() };
    let names = names_allowed(&config.notify);
    fn who(names: bool, d: &Device) -> DeviceRef<'_> {
        if names { DeviceRef::Name(&d.name) } else { DeviceRef::Id(&d.id) }
    }
    let sample = match health.and_then(|bytes| decode(bytes).ok()) {
        None => {
            reasons.insert("health_invalid", 1);
            None
        }
        Some(h) => {
            let prev = state.previous.as_ref();
            let elapsed = (now as f64 - h.generated_at).max(0.0) as u64;
            if now as f64 - h.generated_at > config.max_age_seconds as f64 {
                reasons.insert("stale_seconds", elapsed);
            }
            if h.generated_at > now as f64 + 60.0 {
                reasons.insert("health_invalid", 1);
            }
            if let Some(p) = prev {
                if h.paused_polls > p.paused {
                    reasons.insert("paused_polls", h.paused_polls - p.paused);
                }
                if h.counters.gaps > p.gaps {
                    reasons.insert("gaps", h.counters.gaps - p.gaps);
                }
            }
            let prev_skipped = prev.map(|p| p.skipped_after_wait).unwrap_or(0);
            if h.skipped_after_wait > prev_skipped {
                reasons.insert("skipped_after_wait", h.skipped_after_wait - prev_skipped);
            }
            let prev_admission = prev.map(|p| p.admission_errors).unwrap_or(0);
            if h.counters.admission_errors > prev_admission {
                reasons.insert("admission_errors", h.counters.admission_errors - prev_admission);
            }
            // Records a device numbered but the manager never received. A health record without
            // the number (no agents input, or an older build) means no trouble.
            let agent_gaps = h
                .feeds
                .get("agents")
                .and_then(|a| a.get("sequence_gaps"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            if let Some(p) = prev
                && agent_gaps > p.agent_sequence_gaps
            {
                reasons.insert("agent_sequence_gap", agent_gaps - p.agent_sequence_gaps);
            }
            // The agent-records step: stuck when its position stays put with records waiting,
            // and more keep arriving, for several minutes. Not configured means no trouble.
            let mode = h.agent_cases.get("mode").and_then(serde_json::Value::as_str);
            let deciding = mode.is_some_and(|m| m != "off");
            let number = |name: &str| h.agent_cases.get(name).and_then(serde_json::Value::as_u64).unwrap_or(0);
            let (agent_position, agent_undecided) =
                if deciding { (number("position"), number("undecided")) } else { (0, 0) };
            let still = deciding
                && agent_undecided > 0
                && prev.is_some_and(|p| p.agent_undecided > 0 && p.agent_position == agent_position);
            let (agent_stall_since, agent_stall_undecided) = match prev {
                // A start ahead of `now` (a clock since set back) is started again, not waited for.
                Some(p) if still && (1..=now).contains(&p.agent_stall_since) => {
                    (p.agent_stall_since, p.agent_stall_undecided)
                }
                Some(p) if still => (now, p.agent_undecided),
                _ => (0, 0),
            };
            // A record held for reordering keeps the position below it for up to the reorder
            // window, by design: that time is added to the limit, never counted as a stall.
            let reorder = h
                .agent_cases
                .get("event_time")
                .and_then(|e| e.get("reorder_seconds"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                .min(crate::agent_decide::MAX_REORDER_SECONDS);
            let agent_stuck = agent_stall_since > 0
                && now.saturating_sub(agent_stall_since) >= AGENT_STALL_SECONDS.saturating_add(reorder)
                && agent_undecided > agent_stall_undecided;
            if agent_stuck {
                reasons.insert("agent_decisions_stuck", agent_undecided);
            }
            // Unreliable or incomplete health breaks the timers. Only a fresh count below
            // the floor or a fresh explicit off state proves that the backlog reason ended.
            let fresh =
                now as f64 - h.generated_at <= config.max_age_seconds as f64 && h.generated_at <= now as f64 + 60.0;
            let waiting = h.agent_cases.get("undecided").and_then(serde_json::Value::as_u64);
            if fresh {
                match (mode, waiting) {
                    (Some("off"), _) => agent_backlog.active = None,
                    (Some("on" | "shadow"), Some(waiting)) if waiting < AGENT_BEHIND_FLOOR => {
                        agent_backlog.active = None;
                    }
                    (Some("on" | "shadow"), Some(waiting)) => {
                        let stretch = state
                            .agent_backlog
                            .trend
                            .filter(|start| now >= start.since && waiting >= start.undecided)
                            .unwrap_or(BacklogStretch { since: now, undecided: waiting });
                        let floor_since = state.agent_backlog.floor_since.filter(|since| *since <= now).unwrap_or(now);
                        agent_backlog.trend = Some(stretch);
                        agent_backlog.floor_since = Some(floor_since);
                        // A kept floor timer also means the preceding sample was eligible.
                        let sustained = now.saturating_sub(floor_since) >= AGENT_BEHIND_SUSTAINED_SECONDS
                            && prev.is_some_and(|p| waiting >= p.agent_undecided);
                        if agent_backlog.active.is_some()
                            || now - stretch.since >= AGENT_BEHIND_TREND_SECONDS
                            || sustained
                        {
                            agent_backlog.active = Some(waiting);
                        }
                    }
                    _ => {}
                }
            }
            // Ageing agent records: the archive filling, and the step failing check after check.
            let ageing = h.feeds.get("agents").and_then(|a| a.get("store")).and_then(|s| s.get("ageing"));
            let archive_fill =
                ageing.and_then(|a| a.get("archive_fill")).and_then(serde_json::Value::as_f64).unwrap_or(0.0);
            if archive_fill.is_finite() && archive_fill >= crate::agent_age::ARCHIVE_WARN_FILL {
                reasons.insert("agent_archive_filling", (archive_fill * 100.0).floor().clamp(0.0, 1000.0) as u64);
            }
            let ageing_failures =
                ageing.and_then(|a| a.get("failures_in_a_row")).and_then(serde_json::Value::as_u64).unwrap_or(0);
            let agent_ageing_streak = if ageing_failures > 0 {
                prev.map(|p| p.agent_ageing_streak).unwrap_or(0).saturating_add(1)
            } else {
                0
            };
            if agent_ageing_streak >= AGEING_FAILING_CHECKS {
                reasons.insert("agent_ageing_failing", ageing_failures);
            }
            let trouble = feed_trouble(&h.feeds);
            if trouble > 0 && prev.is_some_and(|p| p.feed_trouble > 0) {
                reasons.insert("feed_trouble", trouble);
            }
            let stale_feeds = feed_stale(&h.feeds);
            if stale_feeds > 0 && prev.is_some_and(|p| p.feed_stale > 0) {
                reasons.insert("feed_stale", stale_feeds);
            }
            // Network sensors' own status records (primary `netsensor` and any `netsensor:*`):
            // blind, faulted or dead, two checks in a row.
            let mut netsensor_bad = 0u64;
            let mut worst_rank = 0u8;
            let mut worst_state: Option<&str> = None;
            let mut worst_age = 0u64;
            if let Some(feeds) = h.feeds.as_object() {
                for (k, v) in feeds {
                    if k != "netsensor" && !k.starts_with("netsensor:") {
                        continue;
                    }
                    let Some(sensor) = v.get("sensor_status") else { continue };
                    let Some(st) = sensor.get("state").and_then(serde_json::Value::as_str) else { continue };
                    if !crate::net_context::BAD_SENSOR_STATES.contains(&st) {
                        continue;
                    }
                    netsensor_bad = netsensor_bad.saturating_add(1);
                    let rank = match st {
                        "faulted" => 3,
                        "blind" => 2,
                        _ => 1,
                    };
                    let age = sensor.get("age_seconds").and_then(serde_json::Value::as_u64).unwrap_or(0);
                    if rank > worst_rank || (rank == worst_rank && age > worst_age) {
                        worst_rank = rank;
                        worst_state = Some(st);
                        worst_age = age;
                    }
                }
            }
            if netsensor_bad > 0 && prev.is_some_and(|p| p.netsensor_bad > 0) {
                match worst_state {
                    Some("blind") => reasons.insert("netsensor_blind", netsensor_bad),
                    Some("faulted") => reasons.insert("netsensor_faulted", netsensor_bad),
                    _ => reasons.insert("netsensor_dead", worst_age),
                };
            }
            // Status files, jobs and dates: each on two checks in a row, like the inputs.
            let (status_old, job_overdue, expiry_now) = freshness_trouble(&h.freshness);
            for (code, n, before) in [
                ("status_old", status_old, prev.map(|p| p.status_old)),
                ("job_overdue", job_overdue, prev.map(|p| p.job_overdue)),
                ("expiry_now", expiry_now, prev.map(|p| p.expiry_now)),
            ] {
                if n > 0 && before.is_some_and(|b| b > 0) {
                    reasons.insert(code, n);
                }
            }
            if h.holding_batch && prev.is_some_and(|p| p.holding_batch) {
                reasons.insert("holding_batch", 1);
            }
            let pressure_paused = h.pressure.get("paused_now").and_then(serde_json::Value::as_bool).unwrap_or(false);
            // A stand-back that overlaps a backup and ends within a bound is the backup's own
            // load: the brief shows it, no message is sent. Longer, or without a backup, as before.
            let busy = serde_json::json!({"backup": h.backup.clone(), "pressure": h.pressure.clone()});
            if pressure_paused && prev.is_some_and(|p| p.pressure_pause) && !backup_stand_back(&busy, now) {
                reasons.insert("pressure_pause", 1);
            }
            // What waits for room: at once when it is high or critical, else once it has waited
            // past the bound.
            let (any_waiting, longest_wait, urgent_waiting) = input_waiting(&h.input_waiting);
            if urgent_waiting {
                reasons.insert("urgent_waiting", longest_wait.max(1));
            }
            if longest_wait > INPUT_WAIT_SECONDS {
                reasons.insert("input_waiting", longest_wait);
            }
            // The owner disagreed with a sampled check of the coordinator: the coordinator's checks
            // stop counting for that closing, and the owner is told at once (review 2026-11-27, B3).
            let brakes = h
                .checks
                .get("coordinator")
                .and_then(|c| c.get("brakes_in_force"))
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            if brakes > 0 {
                reasons.insert("coordinator_brake", brakes as u64);
            }
            // Free space under the low mark, on two checks in a row.
            let (disk_low_now, least_free) = disk_low(&h.disk);
            if disk_low_now > 0 && prev.is_some_and(|p| p.disk_low > 0) {
                reasons.insert("disk_low", least_free);
            }
            // A manager that crashes and is started again writes fresh health records each
            // time, so nothing above sees it. A new start time on check after check does.
            let started_at = if h.started_at.is_finite() && h.started_at > 0.0 { h.started_at as u64 } else { 0 };
            let restarted = prev.is_some_and(|p| p.started_at > 0 && started_at > 0 && p.started_at != started_at);
            // One restart is an upgrade. Two in a row are an upgrade and a change of settings.
            // Three checks in a row with a new start time are a loop.
            let restart_streak =
                if restarted { prev.map(|p| p.restart_streak).unwrap_or(0).saturating_add(1) } else { 0 };
            if restart_streak >= 3 {
                reasons.insert("restarting", restart_streak);
            }
            // Each named device: silent past the site's limit, or reporting a source that is not
            // working, on two checks in a row. Silence is not judged while the agents input is
            // not reading or the manager stands back: then no device's records are being stored,
            // and `feed_trouble` or `pressure_pause` says so once instead of once per device.
            let (silent_after, named) = devices(&h.agent_devices);
            let reading = h.feeds.get("agents").and_then(|a| a.get("state")).and_then(serde_json::Value::as_str)
                == Some("following")
                && !pressure_paused;
            // Devices the site does not name (a mistyped or missing id, ops review F7): their
            // silence, and held ids that never delivered while such devices deliver. Counts only.
            let count_of = |v: Option<&serde_json::Value>| v.and_then(serde_json::Value::as_u64).unwrap_or(0);
            let unnamed_silent =
                if reading { count_of(h.agent_devices.get("unnamed").and_then(|u| u.get("silent"))) } else { 0 };
            if unnamed_silent > 0 && prev.is_some_and(|p| p.agent_unnamed_silent > 0) {
                reasons.insert("agent_unnamed_silent", unnamed_silent);
            }
            let ids = h.agent_devices.get("id_check");
            let id_count = |key: &str| count_of(ids.and_then(|i| i.get(key)));
            let id_mismatch = if id_count("unnamed_devices") > 0 { id_count("held_never_delivered") } else { 0 };
            if id_mismatch > 0 && prev.is_some_and(|p| p.agent_id_mismatch > 0) {
                reasons.insert("agent_id_mismatch", id_mismatch);
            }
            let mut agent_silent = Vec::new();
            let mut agent_failing = Vec::new();
            for device in &named {
                if let Some(silent) = device.silent.filter(|s| reading && *s >= silent_after) {
                    agent_silent.push(device.key);
                    if prev.is_some_and(|p| p.agent_silent.contains(&device.key)) {
                        device_reasons.insert(
                            format!("agent_silent_{}", device.key),
                            describe_device_ref("agent_silent", who(names, device), silent, &[]),
                        );
                    }
                } else if let Some(named) = device.never.filter(|s| reading && *s >= silent_after) {
                    // Named, and never delivered anything: the same kind of message, its own words.
                    agent_silent.push(device.key);
                    if prev.is_some_and(|p| p.agent_silent.contains(&device.key)) {
                        device_reasons.insert(
                            format!("agent_silent_{}", device.key),
                            describe_device_ref("agent_never_delivered", who(names, device), named, &[]),
                        );
                    }
                }
                if device.failing_count > 0 {
                    agent_failing.push(device.key);
                    // A journal source that reads nothing while the journal is written is said at
                    // once, as for a sensor gone quiet (task C3); any other failing source on two
                    // checks in a row.
                    let silent_source =
                        device.failing.iter().any(|(_, s)| s == crate::agent_watch::JOURNAL_SOURCE_SILENT);
                    if silent_source || prev.is_some_and(|p| p.agent_failing.contains(&device.key)) {
                        device_reasons.insert(
                            format!("agent_source_failing_{}", device.key),
                            describe_device_ref(
                                "agent_source_failing",
                                who(names, device),
                                device.failing_count,
                                &device.failing,
                            ),
                        );
                    }
                }
            }
            let error = !h.last_error.is_null();
            let upkeep_error = !h.last_upkeep_error.is_null();
            let behind = h.source.bytes_behind.unwrap_or(0);
            // Anything still waiting for its second check holds back "back to normal".
            pending = error
                || upkeep_error
                || behind > config.max_bytes_behind
                || trouble > 0
                || stale_feeds > 0
                || status_old > 0
                || job_overdue > 0
                || expiry_now > 0
                || h.holding_batch
                || restarted
                || pressure_paused
                || agent_stall_since > 0
                || !agent_silent.is_empty()
                || !agent_failing.is_empty()
                || unnamed_silent > 0
                || id_mismatch > 0
                || netsensor_bad > 0
                || disk_low_now > 0
                || any_waiting
                || agent_ageing_streak > 0;
            if error && prev.is_some_and(|p| p.error) {
                reasons.insert("last_error", 1);
            }
            if upkeep_error && prev.is_some_and(|p| p.upkeep_error) {
                reasons.insert("last_upkeep_error", 1);
            }
            if behind > config.max_bytes_behind && prev.is_some_and(|p| p.lag > config.max_bytes_behind) {
                reasons.insert("bytes_behind", behind);
            }
            let hot = h.hot_cases.values().fold(0u64, |sum, n| sum.saturating_add(*n));
            if u128::from(hot) * 100 >= u128::from(h.hot_capacity_events) * 80 {
                reasons.insert("hot_cases", hot);
            }
            if u128::from(h.cold.sealed_parts) * 100 >= u128::from(h.cold.part_limit) * 80 {
                reasons.insert("sealed_parts", h.cold.sealed_parts);
            }
            // Only compare real publisher snapshots from the same manager process. The
            // since-start failed counter counts attempts, including ones that can still retry.
            let outbox = h
                .notifications
                .by_state
                .filter(|_| h.publication.as_deref() == Some("shadow_notify") && h.started_at > 0.0)
                .map(|counts| OutboxSample { start_bits: h.started_at.to_bits(), counts });
            if let (Some(current), Some(last)) = (&outbox, prev.and_then(|p| p.outbox.as_ref()))
                && current.start_bits == last.start_bits
            {
                for (code, current, last) in [
                    (HELD_STALE, current.counts.held_stale, last.counts.held_stale),
                    (FAILED, current.counts.failed, last.counts.failed),
                ] {
                    if current > last {
                        reasons.insert(code, current - last);
                    }
                }
            }
            Some(Sample {
                outbox,
                paused: h.paused_polls,
                gaps: h.counters.gaps,
                error,
                upkeep_error,
                lag: behind,
                feed_trouble: trouble,
                feed_stale: stale_feeds,
                holding_batch: h.holding_batch,
                skipped_after_wait: h.skipped_after_wait,
                admission_errors: h.counters.admission_errors,
                started_at,
                restarted,
                restart_streak,
                pressure_pause: pressure_paused,
                agent_sequence_gaps: agent_gaps,
                agent_position,
                agent_undecided,
                agent_stall_since,
                agent_stall_undecided,
                agent_silent,
                agent_failing,
                agent_ageing_streak,
                status_old,
                job_overdue,
                expiry_now,
                agent_unnamed_silent: unnamed_silent,
                agent_id_mismatch: id_mismatch,
                netsensor_bad,
                disk_low: disk_low_now,
            })
        }
    };
    if let Some(waiting) = agent_backlog.active {
        reasons.insert(AGENT_BEHIND_REASON, waiting);
    }
    if emergency_only {
        let unavailable = reasons.contains_key("health_invalid") || reasons.contains_key("stale_seconds");
        if !reasons.is_empty() || !device_reasons.is_empty() {
            eprintln!("watch_health_local reasons={reasons:?} device_reason_count={}", device_reasons.len());
        }
        check_loss(config, state, unavailable, now, sender)?;
        // Preserve the checker's established three-consecutive-restarts alarm.
        // Only a usable snapshot can establish that the loop is current or cleared.
        if !unavailable {
            if let Some(streak) = reasons.get("restarting") {
                if repeat_due(state.sent.get("restarting"), now, config.repeat_seconds) {
                    let message = OutgoingMessage {
                        title: "SpudGuard monitoring emergency",
                        priority: "high",
                        tags: None,
                        body: describe("restarting", *streak).into_bytes(),
                    };
                    if !sender.publish(&message).is_accepted() {
                        return Err(Error::new("watch_publication_failed"));
                    }
                    state.sent.insert("restarting".to_owned(), now);
                }
            } else {
                state.sent.remove("restarting");
            }
        }
        state.previous = sample;
        state.agent_backlog = agent_backlog;
        // The backlog alarm owes a recovery only once the sender accepted it. Its send time says
        // so: it is saved on acceptance and only a sent recovery removes it. A backlog seen only
        // in the local log never announces a recovery on return to ordinary delivery, and an
        // announced one that ends here still does. Other reasons are tracked as before.
        let backlog_announced = state.sent.contains_key(AGENT_BEHIND_REASON);
        state.troubled = pending
            || !device_reasons.is_empty()
            || backlog_announced
            || reasons.keys().any(|&code| !outbox_event(code) && code != AGENT_BEHIND_REASON);
        return Ok(());
    }
    let is_due = |key: &str| repeat_due(state.sent.get(key), now, config.repeat_seconds);
    let due: Vec<_> = reasons.iter().filter(|(code, _)| is_due(code)).collect();
    let due_devices: Vec<_> = device_reasons.iter().filter(|(key, _)| is_due(key)).collect();
    let recovered = reasons.is_empty() && device_reasons.is_empty() && !pending && state.troubled;
    if !due.is_empty() || !due_devices.is_empty() || recovered {
        // Device lines go in while the body stays within what the publisher accepts; the rest
        // are counted here, stay due and are named on the next check.
        let mut lines: Vec<String> = due.iter().map(|(code, value)| describe(code, **value)).collect();
        let mut used: usize = lines.iter().map(|l| l.len() + 1).sum();
        let mut named = Vec::new();
        for (key, line) in &due_devices {
            if used + line.len() + 1 + MORE_LINE_BYTES > MAX_MESSAGE_BYTES {
                break;
            }
            used += line.len() + 1;
            lines.push((*line).clone());
            named.push(*key);
        }
        let left = due_devices.len() - named.len();
        if left > 0 {
            lines.push(describe("agent_more", left as u64));
        }
        let body = if recovered { describe("recovered", 1) } else { lines.join("\n") };
        let message = OutgoingMessage {
            title: "SpudGuard shadow health",
            priority: "default",
            tags: None,
            body: body.into_bytes(),
        };
        if !sender.publish(&message).is_accepted() {
            return Err(Error::new("watch_publication_failed"));
        }
        for (code, _) in due {
            state.sent.insert((*code).to_owned(), now);
        }
        for key in named {
            state.sent.insert(key.clone(), now);
        }
    }
    if recovered {
        state.troubled = false;
        // "Back to normal" went out, so a reason that comes back after it is news: it is due at
        // once rather than after the repeat time (ops review F1). Only a sent recovery clears it.
        // Outbox growth is an event. An unrelated recovery must not reset its cooldown.
        state.sent.retain(|code, _| outbox_event(code));
    }
    // A quiet interval does not undo lost notifications or warrant a recovery message.
    if reasons.keys().any(|code| !outbox_event(code)) || !device_reasons.is_empty() {
        state.troubled = true;
    }
    // An invalid check breaks the consecutive-check streak.
    state.previous = sample;
    state.agent_backlog = agent_backlog;
    Ok(())
}

/// Read only the supplied health file; read failures are health problems.
pub fn check_file(config: &Config, state: &mut State, health: &Path, now: u64, sender: &dyn Transport) -> Result<()> {
    if !health.is_absolute() {
        return Err(Error::new("watch_absolute_path"));
    }
    let bytes = spud_store::fs::read_private_file_bounded(health, 65536, spud_store::fs::ModeRule::OwnerOnly).ok();
    check(config, state, bytes.as_deref(), now, sender)
}

/// Send the fixed test sentence through `sender`; never read health or change checker state.
pub fn send_test_message_with(sender: &dyn Transport) -> Result<()> {
    let message = OutgoingMessage {
        title: "SpudGuard shadow health",
        priority: "default",
        tags: None,
        body: describe("test", 1).into_bytes(),
    };
    if !sender.publish(&message).is_accepted() {
        return Err(Error::new("watch_publication_failed"));
    }
    Ok(())
}

/// Send the fixed test sentence; never read health or change checker state.
pub fn send_test_message(config_path: &Path) -> Result<()> {
    let config: Config = spud_proto::from_slice(&private_bytes(config_path)?, &spud_proto::strict::Limits::MANIFEST)
        .map_err(|_| Error::new("watch_config_invalid"))?;
    config.notify.validate()?;
    let sender = HttpTransport::new(config.notify.clone())?;
    send_test_message_with(&sender)
}

/// Read the checker's settings file (owner-only, bounded, strict).
pub fn load_config(config_path: &Path) -> Result<Config> {
    spud_proto::from_slice(&private_bytes(config_path)?, &spud_proto::strict::Limits::MANIFEST)
        .map_err(|_| Error::new("watch_config_invalid"))
}

impl Config {
    /// Every check the checker makes of its settings before a run: the phone service's settings,
    /// an absolute state file apart from the health record and the settings file, the limits, an
    /// hour of 0 to 23. The manager checks a changed hour with this too.
    pub fn check(&self, health: &Path, config_path: &Path) -> Result<()> {
        self.notify.validate()?;
        if !self.state_file.is_absolute()
            || self.state_file == health
            || self.state_file == config_path
            || self.max_age_seconds == 0
            || self.repeat_seconds == 0
            || self.daily_digest_hour.is_some_and(|h| h > 23)
        {
            return Err(Error::new("watch_config_invalid"));
        }
        Ok(())
    }
}

pub fn run(health: &Path, config_path: &Path, now: u64, test_message: bool) -> Result<()> {
    run_with_policy(health, config_path, now, test_message, false)
}

pub fn run_with_policy(
    health: &Path,
    config_path: &Path,
    now: u64,
    test_message: bool,
    emergency_only: bool,
) -> Result<()> {
    if test_message {
        return send_test_message(config_path);
    }
    if !health.is_absolute() {
        return Err(Error::new("watch_absolute_path"));
    }
    let mut config = load_config(config_path)?;
    config.check(health, config_path)?;
    // The daily message's hour, when the owner changed it from the console: the manager writes
    // it, after checking it, beside its health record. Absent or unreadable: the hour above.
    if let Some(hour) = health.parent().and_then(crate::console_changes::daily_hour_override) {
        config.daily_digest_hour = Some(hour);
    }
    let mut state = load_state(&config.state_file)?;
    let sender = HttpTransport::new(config.notify.clone())?;
    run_routed(&config, &mut state, health, now, &sender, emergency_only)
}

/// One run of the checker after its settings are read: the ordinary check and its state file,
/// exactly as before, then the checker's day file and, if switched on, the daily message.
/// The ordinary check's result is returned; the daily message's failure is counted in the day
/// file and tried again at the next run.
pub fn run_once(config: &Config, state: &mut State, health: &Path, now: u64, sender: &dyn Transport) -> Result<()> {
    run_routed(config, state, health, now, sender, false)
}

pub fn run_routed(
    config: &Config,
    state: &mut State,
    health: &Path,
    now: u64,
    sender: &dyn Transport,
    emergency_only: bool,
) -> Result<()> {
    if !health.is_absolute() {
        return Err(Error::new("watch_absolute_path"));
    }
    let before = state.sent.clone();
    let bytes = spud_store::fs::read_private_file_bounded(health, 65536, spud_store::fs::ModeRule::OwnerOnly).ok();
    let checked = check_routed(config, state, bytes.as_deref(), now, sender, emergency_only);
    let saved = match &checked {
        Ok(()) => save_state(&config.state_file, state),
        Err(_) => Ok(()),
    };
    let days_path = crate::brief_digest::day_file(&config.state_file);
    let mut days = crate::brief_digest::load(&days_path);
    let original = days.clone();
    if checked.is_ok() {
        crate::brief_digest::note_sent(&mut days, &before, &state.sent, now);
    }
    if !emergency_only && let (Some(hour), Some(manager_state)) = (config.daily_digest_hour, health.parent()) {
        // A failure is counted in the day file and tried again at the next run.
        let _ = crate::brief_digest::send_if_due(
            hour,
            &mut days,
            manager_state,
            now,
            sender,
            names_allowed(&config.notify),
        );
    }
    if days != original {
        // The day file only feeds the brief and the daily message; failing to write it must not
        // fail the check.
        if let Err(error) = crate::brief_digest::save(&days_path, &days) {
            eprintln!("spudd: {}", error.code());
        }
    }
    checked?;
    saved
}

// The old checker rejects new State or Sample members but accepts arbitrary map keys in sent.
// These reserved keys cannot be notification reasons. Keep them out of the in-memory sent map
// so they cannot participate in cooldown, recovery clearing or daily counts.
const BACKLOG_SINCE: &str = "@agent_backlog_since";
const BACKLOG_UNDECIDED: &str = "@agent_backlog_undecided";
const BACKLOG_FLOOR_SINCE: &str = "@agent_backlog_floor_since";
const BACKLOG_ACTIVE: &str = "@agent_backlog_active";

/// The checker's state as it is written to its file.
pub fn encode_state(state: &State) -> Result<Vec<u8>> {
    let mut wire = state.clone();
    let backlog = state.agent_backlog;
    let max_items = spud_proto::strict::Limits::MANIFEST.max_container_items;
    // Over the map's limit the file could not be read back. The oldest send times go first, and one
    // more to make room for an active alarm: a send time lost repeats a message at most, but an
    // alarm lost announces a recovery with the backlog still there.
    let send_cap = max_items.saturating_sub(usize::from(backlog.active.is_some()));
    while wire.sent.len() > send_cap {
        let oldest = wire
            .sent
            .iter()
            .filter(|(key, _)| ![AGENT_BEHIND_REASON, LOSS_KEY, "restarting"].contains(&key.as_str()))
            .min_by_key(|(key, at)| (**at, (*key).clone()))
            .map(|(key, _)| key.clone());
        let Some(oldest) = oldest else { break };
        wire.sent.remove(&oldest);
    }
    // Then the active alarm, and the timers while they fit: losing a timer only starts it again.
    let reserved = [
        vec![(BACKLOG_ACTIVE, backlog.active)],
        vec![
            (BACKLOG_SINCE, backlog.trend.map(|stretch| stretch.since)),
            (BACKLOG_UNDECIDED, backlog.trend.map(|stretch| stretch.undecided)),
        ],
        vec![(BACKLOG_FLOOR_SINCE, backlog.floor_since)],
    ];
    for group in reserved {
        let present: Vec<_> =
            group.into_iter().filter_map(|(key, value)| value.map(|value| (key.to_owned(), value))).collect();
        if wire.sent.len() + present.len() > max_items {
            break;
        }
        wire.sent.extend(present);
    }
    spud_proto::canonical::to_vec_serialize(&wire).map_err(|_| Error::new("watch_state_encoding"))
}

/// Read what [`encode_state`] wrote. `None` for anything else.
pub fn decode_state(bytes: &[u8]) -> Option<State> {
    let mut state: State = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::MANIFEST).ok()?;
    let since = state.sent.remove(BACKLOG_SINCE);
    let undecided = state.sent.remove(BACKLOG_UNDECIDED);
    let floor_since = state.sent.remove(BACKLOG_FLOOR_SINCE);
    let active = state.sent.remove(BACKLOG_ACTIVE);
    let trend = since
        .zip(undecided)
        .filter(|(_, undecided)| *undecided >= AGENT_BEHIND_FLOOR && state.previous.is_some())
        .map(|(since, undecided)| BacklogStretch { since, undecided });
    state.agent_backlog = AgentBacklog {
        trend,
        floor_since: floor_since.filter(|_| trend.is_some()),
        active: active.filter(|count| *count >= AGENT_BEHIND_FLOOR),
    };
    Some(state)
}

/// The saved state, or a fresh one. A state file that cannot be read back must not stop the
/// checks: it is set aside as `<name>.rejected` and the checker starts again from nothing, at
/// the price of one repeated message at most.
pub fn load_state(path: &Path) -> Result<State> {
    match private_bytes(path) {
        Ok(bytes) => match decode_state(&bytes) {
            Some(state) => Ok(state),
            None => {
                let mut rejected = path.as_os_str().to_owned();
                rejected.push(".rejected");
                std::fs::rename(path, &rejected)?;
                eprintln!("spudd: watch_state_reset");
                Ok(State::default())
            }
        },
        Err(_) if !path.try_exists()? => Ok(State::default()),
        Err(e) => Err(e),
    }
}

/// Write the state so that [`load_state`] can read it.
pub fn save_state(path: &Path, state: &State) -> Result<()> {
    let bytes = encode_state(state)?;
    // Never write a file this program could not read back.
    if decode_state(&bytes).is_none() {
        return Err(Error::new("watch_state_encoding"));
    }
    if !path.try_exists()? {
        spud_store::fs::create_private_file_excl(path)?;
    }
    spud_store::fs::write_private_file_atomic(path, &bytes)?;
    Ok(())
}
