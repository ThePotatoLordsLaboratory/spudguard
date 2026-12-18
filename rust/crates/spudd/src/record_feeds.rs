//! The record files of `spud-feeds`' read-only additions (2026-11-21), read by the manager in
//! shadow: `[feeds.gateway_settings]`, `[feeds.truenas_inventory]`, `[feeds.truenas_middleware]`
//! and `[feeds.dns_counters]`. Each is an optional file input like `[feeds.unifi]`: followed
//! read-only from its own place in the follow store (`feed:<name>`), with `stale_after_seconds`
//! and `new_path_start`. Nothing here makes a queue case, a notification or a change: each line
//! is checked exactly as its producer bounds it ([`spud_ingest::feed_records`]) and gives at most
//! a few **findings**, which the playbook step records in shadow as it records a would-be case
//! ([`crate::closing::record_feed_findings`], [`crate::playbook_shadow`]): one outcome row per
//! finding (its id is a digest of the record's own id), counted per playbook in the health record
//! and the daily brief.
//!
//! **What gives a finding** (rules in [`crate::playbook`]):
//! - *gateway settings*: a `change` record, one finding per kind of setting changed: forwards,
//!   UPnP, WAN IPv6 (the switch or a WAN's mode), intrusion mode, remote management. Whether an
//!   announcement of a gateway settings change (`spudd announce-settings`,
//!   [`crate::announce_settings`]) overlaps the span between the two reads that bracket the
//!   change is carried with it. A `settings` record is the baseline and gives none.
//! - *storage audit*: every record: a delete of snapshots, holds, datasets, volumes, snapshot
//!   tasks, a rollback or a pool export ([`DELETE_METHODS`]); a failed or a successful sign-in;
//!   any other watched call.
//! - *storage inventory*: compared with the server's previous inventory ([`ServerView`]): a
//!   snapshot task gone (both lists read whole); an enabled task's dataset whose newest snapshot
//!   is older than the task's period ([`schedule_period`]) plus a grace of
//!   [`DAILY_GRACE_SECONDS`] for daily or longer schedules and [`SUBDAILY_GRACE_SECONDS`] for
//!   shorter ones (which may run inside a daily window), once per task and day, and only once the
//!   task has been known that long; a pool whose free space rose by more than a fifth of its
//!   used size between two inventories at most two hours apart.
//! - *DNS counters*: per client and counter (queries, long names, parent zones, text lookups,
//!   list matches), a **learned high**: the largest hourly value of each of the last
//!   [`DNS_LEARN_DAYS`] days before the hour's day, kept as one maximum per day ([`ClientDays`]).
//!   With at least [`DNS_MIN_DAYS`] such days, an hour more than [`DNS_FACTOR`] times the high and
//!   at least the counter's floor ([`DNS_FLOORS`]) is an outlier; a client's hour with any outlier
//!   is one finding. Memory is bounded: at most [`MAX_DNS_CLIENTS`] clients (the least recently
//!   seen go first), each with at most `DNS_LEARN_DAYS + 1` days of five numbers.
//!
//! At most [`MAX_FINDINGS_PER_RECORD`] findings come from one record (the rest are counted).
//!
//! **Learned state** (`record-feeds-state.json` in the state directory, owner-only, replaced
//! atomically): the previous inventory view per server and the DNS days. Saved after a batch's
//! findings are recorded and before its position is, so a crash replays lines whose findings are
//! recorded once (their ids repeat) and whose learning repeats harmlessly (a day's maximum is
//! the same twice; an inventory not newer than the view is skipped). A state file that cannot be
//! read is set aside (renamed with `.unreadable`) and learning starts again, counted.
//!
//! **A record dated ahead of the manager's clock** (by more than [`AHEAD_SECONDS`]) is not learned
//! from: an inventory or a counters record so dated is counted as `rejected_dated_ahead`, and what
//! an earlier one left in the learned state is forgotten.
//!
//! **An older manager** refuses a site file with any of these four sections (the feeds' settings
//! accept no unknown member) and never opens the files. **A later record version** is refused
//! line by line, counted as `rejected_schema_version_unknown`; nothing stops.
use crate::{
    Error, Result,
    announce_settings::Notes,
    follow::{FollowStore, Follower, PathHistory, Start},
    playbook::{self as pb, Answer, Source},
    runtime::Manager,
};
use serde::{Deserialize, Serialize};
use spud_ingest::feed_records::{self as fr, Record, RecordKind};
use spud_proto::{Map, Value, types::Timestamp};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// How far ahead of the manager's clock a record the manager learns from may be dated.
const AHEAD_SECONDS: i64 = crate::front_store::CLOCK_SLACK_SECONDS as i64;
/// The member a finding carries, naming this module (never a queue event's).
pub const INPUT_NAME: &str = "record-feeds";
/// The learned state's file in the state directory.
pub const STATE_FILE: &str = "record-feeds-state.json";
const STATE_FORMAT: &str = "spudguard.record-feeds-state";
const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
/// Lines read from one input in one poll.
pub const LINES_PER_POLL: usize = 64;
/// Findings from one record at most.
pub const MAX_FINDINGS_PER_RECORD: usize = 64;
/// Recent findings shown in the health record.
pub const MAX_RECENT: usize = 24;
/// Storage servers whose previous inventory is kept.
pub const MAX_SERVERS: usize = 32;
/// The storage audit's methods that destroy data or its protection.
pub const DELETE_METHODS: [&str; 7] = [
    "pool.snapshot.delete",
    "zfs.snapshot.delete",
    "pool.snapshot.release",
    "pool.snapshot.rollback",
    "pool.dataset.delete",
    "pool.export",
    "pool.snapshottask.delete",
];
/// Review finding F11: the counter (durable, in the follow store) of storage audit calls refused
/// only because this build's checker does not know their method. Which methods is kept since the
/// manager started, at most [`MAX_METHODS_NAMED`] names (the rest only in the total).
pub const METHOD_NOT_KNOWN: &str = "method_not_known";
pub const MAX_METHODS_NAMED: usize = 16;

/// The method of a storage audit record that the shared checker refused only because its method
/// is not in this build's list (`spud_ingest::feed_records::WATCHED_METHODS`): the same line
/// with the method put back as one the list holds passes the checker whole. `None` for any
/// other refusal. The method's name is checked as the checker checks names (lower-case letters,
/// digits, `_` and `.`, at most 128).
pub(crate) fn method_not_known(line: &[u8]) -> Option<String> {
    let kind = RecordKind::TruenasMiddleware;
    let limits = spud_proto::strict::Limits::with_max_bytes(kind.max_line()).max_depth(8);
    let mut value = spud_proto::strict::parse(line, &limits).ok()?;
    let m = value.as_object_mut()?;
    if m.get("event").and_then(Value::as_str) != Some("METHOD_CALL") {
        return None;
    }
    let method = m.get("method").and_then(Value::as_str)?.to_owned();
    let named = (1..=128).contains(&method.len())
        && method.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.');
    if !named || fr::WATCHED_METHODS.contains(&method.as_str()) {
        return None;
    }
    m.insert("method".into(), Value::from(*fr::WATCHED_METHODS.first()?));
    let again = spud_proto::canonical::to_vec(&value);
    fr::check_line(kind, &again).is_ok().then_some(method)
}

/// A snapshot task's grace: daily or longer schedules, and shorter ones.
pub const DAILY_GRACE_SECONDS: i64 = 6 * 3_600;
pub const SUBDAILY_GRACE_SECONDS: i64 = 12 * 3_600;
/// Two inventories further apart than this are not compared for a free-space jump.
pub const FREE_SPACE_SPAN_SECONDS: i64 = 2 * 3_600;
/// DNS learning: days kept and days needed, the factor over the high, and the floors per
/// counter (queries, long names, parent zones, text lookups, list matches).
pub const DNS_LEARN_DAYS: i64 = 14;
pub const DNS_MIN_DAYS: usize = 7;
pub const DNS_FACTOR: i64 = 3;
pub const DNS_COUNTERS: [&str; 5] = ["queries", "long_names", "parent_zones", "txt", "list_matches"];
pub const DNS_FLOORS: [i64; 5] = [1_000, 100, 200, 100, 20];
/// DNS clients learned at most.
pub const MAX_DNS_CLIENTS: usize = 1_024;

// ------------------------------------------------------------------------------ settings

/// One record file input (`[feeds.gateway_settings]` and the three others).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordInput {
    pub path: PathBuf,
    /// Optional freshness limit (60 to 604800 seconds), as every file input.
    #[serde(default)]
    pub stale_after_seconds: Option<u64>,
    /// Where a path this input never opened begins: `"beginning"` (the default) or `"end"`.
    #[serde(default)]
    pub new_path_start: Option<String>,
    /// Opt-in (default `false`): promote unannounced high-impact gateway settings drift (new port
    /// forwards, UPnP, IPS disabled, remote management) and DNS counter outliers from shadow-only
    /// rows into live triaged cases.
    #[serde(default)]
    pub promote_high_impact_to_cases: bool,
}

impl RecordInput {
    pub fn validate(&self) -> Result<()> {
        if !self.path.is_absolute() || self.path.as_os_str().len() > 4096 {
            return Err(Error::new("feed_absolute_path_required"));
        }
        crate::feeds::validate_stale_after(self.stale_after_seconds)?;
        at_end(self.new_path_start.as_deref()).map(|_| ())
    }
}

fn at_end(setting: Option<&str>) -> Result<bool> {
    match setting {
        None | Some("beginning") => Ok(false),
        Some("end") => Ok(true),
        Some(_) => Err(Error::new("feed_new_path_start_invalid")),
    }
}

/// The record inputs the site names, in a fixed order.
pub(crate) fn inputs(config: &crate::feeds::Config) -> Vec<(RecordKind, &RecordInput)> {
    [
        (RecordKind::GatewaySettings, config.gateway_settings.as_ref()),
        (RecordKind::TruenasInventory, config.truenas_inventory.as_ref()),
        (RecordKind::TruenasMiddleware, config.truenas_middleware.as_ref()),
        (RecordKind::DnsCounters, config.dns_counters.as_ref()),
    ]
    .into_iter()
    .filter_map(|(k, i)| i.map(|i| (k, i)))
    .collect()
}

/// The playbook source of each record file.
pub fn source(kind: RecordKind) -> Source {
    match kind {
        RecordKind::GatewaySettings => Source::GatewaySettings,
        RecordKind::TruenasInventory => Source::StorageInventory,
        RecordKind::TruenasMiddleware => Source::StorageAudit,
        RecordKind::DnsCounters => Source::DnsCounters,
    }
}

/// The inputs `input_fresh` asks about.
pub(crate) fn playbook_inputs(config: &crate::feeds::Config) -> Vec<(Source, PathBuf, Option<u64>)> {
    inputs(config).into_iter().map(|(k, i)| (source(k), i.path.clone(), i.stale_after_seconds)).collect()
}

/// The playbook source of a finding; `None` for every other event.
pub(crate) fn source_of(event: &Map) -> Option<Source> {
    if event.get(crate::agent_decide::INPUT_MEMBER).and_then(Value::as_str) != Some(INPUT_NAME) {
        return None;
    }
    let format = event.get("source_format").and_then(Value::as_str)?;
    RecordKind::ALL.into_iter().find(|k| k.schema() == format).map(source)
}

/// Whether a settings announcement covers a finding, as the finding carries it.
pub(crate) fn announcement_of(event: &Map, source: Source) -> Option<(Answer, &'static str)> {
    if !matches!(
        source,
        Source::GatewaySettings | Source::StorageAudit | Source::StorageInventory | Source::DnsCounters
    ) {
        return None;
    }
    match event.get("announcement").and_then(Value::as_str)? {
        "covered" => Some((Answer::Yes, "announced_settings")),
        "not_covered" => Some((Answer::No, "settings_not_announced")),
        "unreadable" => Some((Answer::Unknown, "announcement_note_unreadable")),
        _ => None,
    }
}

// ------------------------------------------------------------------------------ findings

fn tag(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::GatewaySettings => "gws",
        RecordKind::TruenasInventory => "inv",
        RecordKind::TruenasMiddleware => "mid",
        RecordKind::DnsCounters => "dns",
    }
}

fn word((answer, _): (Answer, &'static str)) -> &'static str {
    match answer {
        Answer::Yes => "covered",
        Answer::No => "not_covered",
        Answer::Unknown => "unreadable",
    }
}

/// One finding as the playbook step reads it: an event of this module's own shape, never stored
/// in the queue. Its id is a digest of the input, the record's id and `key`, so the same record
/// read twice gives the same finding.
fn finding(
    kind: RecordKind,
    key: &[&str],
    rule: &str,
    at: i64,
    machine: &str,
    src: Option<&str>,
    announcement: Option<(Answer, &'static str)>,
) -> Map {
    let mut parts = vec![kind.input()];
    parts.extend_from_slice(key);
    let digest = spud_proto::digest::sha256_hex(parts.join("\0").as_bytes());
    let mut m = Map::new();
    m.insert(
        "event_id".into(),
        Value::from(format!("rf-{}-{}", tag(kind), digest.as_str().get(..32).unwrap_or_default())),
    );
    m.insert(crate::agent_decide::INPUT_MEMBER.into(), Value::from(INPUT_NAME));
    m.insert("source_format".into(), Value::from(kind.schema()));
    m.insert("signature_id".into(), Value::from(rule));
    m.insert("observed_at".into(), Value::from(at));
    m.insert("source_metadata".into(), Value::Object(crate::object([("agent_id_claim", Value::from(machine))])));
    if let Some(src) = src {
        m.insert("src_ip".into(), Value::from(src));
    }
    if let Some(a) = announcement {
        m.insert("announcement".into(), Value::from(word(a)));
    }
    m
}

/// The rule of a changed gateway setting.
fn gateway_rule(field: &str) -> Option<&'static str> {
    let [forward, upnp, ipv6, ips, remote] = pb::GATEWAY_CHANGE_RULES;
    Some(match field {
        "forward_added" | "forward_removed" => forward,
        "upnp" => upnp,
        "wan_ipv6" | "wan_ipv6_modes" => ipv6,
        "ips_mode" => ips,
        "remote_management" => remote,
        _ => return None,
    })
}

/// The span a gateway change happened in when the record does not name the read before it.
const GATEWAY_SPAN_SECONDS: i64 = 2 * 86_400;

/// A gateway settings record's findings: one per kind of setting changed.
pub fn gateway_findings(r: &fr::GatewaySettings, notes: &Notes) -> Vec<Map> {
    let fr::GatewayBody::Change { previous_observed_at, changes } = &r.body else { return Vec::new() };
    let rules: BTreeSet<&str> = changes.iter().filter_map(|c| gateway_rule(&c.field)).collect();
    let from = previous_observed_at.unwrap_or(r.observed_at - GATEWAY_SPAN_SECONDS);
    let covered = notes.covers("gateway_settings", from, r.observed_at);
    pb::GATEWAY_CHANGE_RULES
        .into_iter()
        .filter(|rule| rules.contains(rule))
        .map(|rule| {
            finding(RecordKind::GatewaySettings, &[&r.id, rule], rule, r.observed_at, &r.site_name, None, Some(covered))
        })
        .collect()
}

/// A storage audit record's finding.
pub fn middleware_findings(r: &fr::Middleware, notes: &Notes) -> Vec<Map> {
    let rule = match (r.event.as_str(), r.success, r.method.as_deref()) {
        ("AUTHENTICATION", true, _) => pb::NAS_SIGNIN_SUCCESS_RULE,
        ("AUTHENTICATION", false, _) => pb::NAS_SIGNIN_FAILURE_RULE,
        (_, _, Some(m)) if DELETE_METHODS.contains(&m) => pb::NAS_DELETE_RULE,
        _ => pb::NAS_ADMIN_CHANGE_RULE,
    };
    let covered = notes.covers("storage", r.time, r.time);
    vec![finding(RecordKind::TruenasMiddleware, &[&r.id], rule, r.time, &r.server, r.address.as_deref(), Some(covered))]
}

/// What the manager keeps of a server's previous inventory.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerView {
    pub observed_at: i64,
    /// Snapshot tasks by id, when the last list was read whole.
    pub tasks: Option<BTreeMap<String, TaskView>>,
    /// Pools by name.
    pub pools: BTreeMap<String, PoolView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskView {
    pub dataset: Option<String>,
    /// When the task was first in a list read whole.
    pub first_seen: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolView {
    pub size: i64,
    pub free: i64,
    pub at: i64,
}

/// A snapshot task's period in seconds from its cron fields, the longest it can be: a month
/// field narrows it to a year, a day of the month to a month, a weekday to a week, an hour to a
/// day (or `*/N` hours), else minutes. `None` when a field is unknown.
pub fn schedule_period(schedule: &[Option<String>; 5]) -> Option<i64> {
    let [minute, hour, dom, month, dow] = schedule;
    let (minute, hour, dom, month, dow) =
        (minute.as_deref()?, hour.as_deref()?, dom.as_deref()?, month.as_deref()?, dow.as_deref()?);
    let step = |f: &str| -> Option<i64> {
        if f == "*" {
            return Some(1);
        }
        f.strip_prefix("*/").and_then(|n| n.parse::<i64>().ok()).filter(|n| (1..=1_000).contains(n))
    };
    Some(if month != "*" {
        366 * 86_400
    } else if dom != "*" {
        31 * 86_400
    } else if dow != "*" {
        7 * 86_400
    } else if let Some(h) = step(hour) {
        if h > 1 {
            h * 3_600
        } else {
            match step(minute) {
                Some(m) => m * 60,
                None => 3_600,
            }
        }
    } else {
        86_400
    })
}

/// Whether the manager would learn from this record and it is dated ahead of `now`.
fn dated_ahead(record: &Record, now: i64) -> bool {
    let at = match record {
        Record::TruenasInventory(r) => r.observed_at,
        Record::DnsCounters(r) => r.hour_start,
        Record::GatewaySettings(_) | Record::TruenasMiddleware(_) => return false,
    };
    at > now.saturating_add(AHEAD_SECONDS)
}

/// A storage inventory record's findings, comparing it with the server's previous view, and the
/// view updated. A record not newer than the view gives nothing and changes nothing.
pub fn inventory_findings(r: &fr::Inventory, views: &mut BTreeMap<String, ServerView>, notes: &Notes) -> Vec<Map> {
    let previous = views.get(&r.server).cloned();
    if previous.as_ref().is_some_and(|v| r.observed_at <= v.observed_at) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let since = previous.as_ref().map_or(r.observed_at, |v| v.observed_at);
    let covered = notes.covers("storage", since, r.observed_at);
    let whole = r.snapshot_tasks.as_ref().filter(|t| !t.truncated);
    // Tasks gone: both lists read whole.
    if let (Some(before), Some(now)) = (previous.as_ref().and_then(|v| v.tasks.as_ref()), whole) {
        let ids: BTreeSet<String> = now.items.iter().filter_map(|t| t.id).map(|id| id.to_string()).collect();
        for id in before.keys().filter(|id| !ids.contains(*id)) {
            out.push(finding(
                RecordKind::TruenasInventory,
                &[&r.id, "gone", id],
                pb::NAS_TASK_GONE_RULE,
                r.observed_at,
                &r.server,
                None,
                Some(covered),
            ));
        }
    }
    // The tasks now, each with the time it was first known.
    let tasks = match whole {
        Some(list) => Some(
            list.items
                .iter()
                .filter_map(|t| {
                    let id = t.id?.to_string();
                    let first = previous
                        .as_ref()
                        .and_then(|v| v.tasks.as_ref())
                        .and_then(|m| m.get(&id))
                        .map_or(r.observed_at, |t| t.first_seen);
                    Some((id, TaskView { dataset: t.dataset.clone(), first_seen: first }))
                })
                .collect::<BTreeMap<_, _>>(),
        ),
        None => previous.as_ref().and_then(|v| v.tasks.clone()),
    };
    // Snapshots older than their task's period and grace.
    if let (Some(list), Some(snaps)) = (&r.snapshot_tasks, &r.snapshots) {
        let day = r.observed_at.div_euclid(86_400).to_string();
        for t in list.items.iter().filter(|t| t.enabled == Some(true)) {
            let (Some(id), Some(dataset), Some(schedule)) = (t.id, t.dataset.as_deref(), t.schedule.as_ref()) else {
                continue;
            };
            let Some(period) = schedule_period(schedule) else { continue };
            let limit = period + if period >= 86_400 { DAILY_GRACE_SECONDS } else { SUBDAILY_GRACE_SECONDS };
            let id = id.to_string();
            let known_since = tasks.as_ref().and_then(|m| m.get(&id)).map_or(r.observed_at, |t| t.first_seen);
            if r.observed_at - known_since < limit {
                continue;
            }
            let newest = match snaps.datasets.iter().find(|d| d.dataset == dataset) {
                Some(d) => match d.newest {
                    Some(n) => n,
                    None => continue,
                },
                // Listed whole and absent: the dataset has no snapshot at all.
                None if !snaps.pages_truncated && snaps.datasets_truncated == 0 => i64::MIN,
                None => continue,
            };
            if r.observed_at.saturating_sub(newest) > limit {
                out.push(finding(
                    RecordKind::TruenasInventory,
                    &[&r.server, "stale", &id, &day],
                    pb::NAS_SNAPSHOT_STALE_RULE,
                    r.observed_at,
                    &r.server,
                    None,
                    Some(covered),
                ));
            }
        }
    }
    // Free space rising by more than a fifth of the used size.
    let mut pools = previous.as_ref().map(|v| v.pools.clone()).unwrap_or_default();
    if let Some(list) = &r.pools {
        for p in &list.items {
            let (Some(name), Some(size), Some(free)) = (p.name.as_deref(), p.size, p.free) else { continue };
            if let Some(before) = pools.get(name) {
                let used = before.size.saturating_sub(before.free);
                let span = r.observed_at - before.at;
                if (1..=FREE_SPACE_SPAN_SECONDS).contains(&span)
                    && used > 0
                    && free.saturating_sub(before.free) > used / 5
                {
                    out.push(finding(
                        RecordKind::TruenasInventory,
                        &[&r.id, "jump", name],
                        pb::NAS_FREE_SPACE_JUMP_RULE,
                        r.observed_at,
                        &r.server,
                        None,
                        Some(covered),
                    ));
                }
            }
            pools.insert(name.to_owned(), PoolView { size, free, at: r.observed_at });
        }
        // Only the pools the server lists now are kept.
        let named: BTreeSet<&str> = list.items.iter().filter_map(|p| p.name.as_deref()).collect();
        if !list.truncated {
            pools.retain(|k, _| named.contains(k.as_str()));
        }
    }
    views.insert(r.server.clone(), ServerView { observed_at: r.observed_at, tasks, pools });
    while views.len() > MAX_SERVERS {
        let Some(oldest) = views.iter().min_by_key(|(_, v)| v.observed_at).map(|(k, _)| k.clone()) else { break };
        views.remove(&oldest);
    }
    out
}

/// One DNS client's daily maxima of the five counters, oldest day first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientDays {
    pub days: Vec<(i64, [i64; 5])>,
}

impl ClientDays {
    fn latest(&self) -> i64 {
        self.days.last().map_or(i64::MIN, |(d, _)| *d)
    }
}

/// A counters record's findings: each client's hour over its learned high. Learns the hour.
pub fn dns_findings(r: &fr::Counters, clients: &mut BTreeMap<String, ClientDays>) -> Vec<Map> {
    let day = r.hour_start.div_euclid(86_400);
    let mut out = Vec::new();
    for c in &r.clients {
        let values = [
            c.queries,
            c.long_names,
            c.parent_zones,
            c.txt,
            c.list_matches.values().fold(0i64, |a, n| a.saturating_add(*n)),
        ];
        let key = format!("{}|{}", r.site_id, c.client);
        let entry = clients.entry(key).or_default();
        let past: Vec<&[i64; 5]> =
            entry.days.iter().filter(|(d, _)| *d < day && *d >= day - DNS_LEARN_DAYS).map(|(_, v)| v).collect();
        if past.len() >= DNS_MIN_DAYS {
            let over = (0..5).any(|i| {
                let high = past.iter().map(|v| v.get(i).copied().unwrap_or(0)).max().unwrap_or(0);
                let value = values.get(i).copied().unwrap_or(0);
                value >= DNS_FLOORS.get(i).copied().unwrap_or(i64::MAX) && value > high.saturating_mul(DNS_FACTOR)
            });
            if over {
                out.push(finding(
                    RecordKind::DnsCounters,
                    &[&r.id, &c.client],
                    pb::DNS_OUTLIER_RULE,
                    r.hour_start,
                    &r.site_id,
                    Some(&c.client),
                    None,
                ));
            }
        }
        match entry.days.iter_mut().find(|(d, _)| *d == day) {
            Some((_, kept)) => {
                for (k, v) in kept.iter_mut().zip(values) {
                    *k = (*k).max(v);
                }
            }
            None => {
                entry.days.push((day, values));
                entry.days.sort_by_key(|(d, _)| *d);
            }
        }
        let newest = entry.latest();
        entry.days.retain(|(d, _)| *d >= newest - DNS_LEARN_DAYS);
    }
    while clients.len() > MAX_DNS_CLIENTS {
        let Some(oldest) = clients.iter().min_by_key(|(_, v)| v.latest()).map(|(k, _)| k.clone()) else { break };
        clients.remove(&oldest);
    }
    out
}

// ------------------------------------------------------------------------------ state

/// What the manager learned from the records, kept across restarts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Learned {
    pub format: String,
    pub version: u32,
    pub inventory: BTreeMap<String, ServerView>,
    pub dns: BTreeMap<String, ClientDays>,
}

impl Learned {
    fn fresh() -> Self {
        Learned { format: STATE_FORMAT.into(), version: STATE_VERSION, ..Default::default() }
    }

    fn load(path: &Path) -> std::result::Result<Self, &'static str> {
        let bytes =
            match spud_store::fs::read_private_file_bounded(path, MAX_STATE_BYTES, spud_store::fs::ModeRule::OwnerOnly)
            {
                Ok(b) => b,
                Err(spud_store::StoreError::Missing) => return Ok(Self::fresh()),
                Err(_) => return Err("record_feeds_state_unreadable"),
            };
        let s: Learned = serde_json::from_slice(&bytes).map_err(|_| "record_feeds_state_invalid")?;
        let bounded = s.inventory.len() <= MAX_SERVERS
            && s.dns.len() <= MAX_DNS_CLIENTS
            && s.dns.values().all(|c| c.days.len() <= DNS_LEARN_DAYS as usize + 1);
        if s.format != STATE_FORMAT || s.version != STATE_VERSION || !bounded {
            return Err("record_feeds_state_invalid");
        }
        Ok(s)
    }

    /// Forget what was learned from a record dated ahead of `now` (a producer's clock that was
    /// wrong): kept, it would make every later inventory of that server "not newer" and drop
    /// every true day of that DNS client.
    fn forget_ahead(&mut self, now: i64) {
        let limit = now.saturating_add(AHEAD_SECONDS);
        self.inventory.retain(|_, v| v.observed_at <= limit);
        for view in self.inventory.values_mut() {
            view.pools.retain(|_, p| p.at <= limit);
        }
        for client in self.dns.values_mut() {
            client.days.retain(|(day, _)| *day <= limit.div_euclid(86_400));
        }
        self.dns.retain(|_, c| !c.days.is_empty());
    }

    fn save(&self, path: &Path) -> std::result::Result<(), &'static str> {
        let bytes = serde_json::to_vec(self).map_err(|_| "record_feeds_state_save_failed")?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err("record_feeds_state_save_failed");
        }
        spud_store::fs::write_private_file_atomic(path, &bytes).map_err(|_| "record_feeds_state_save_failed")
    }
}

// ------------------------------------------------------------------------------ reading

struct Input {
    kind: RecordKind,
    path: PathBuf,
    stale_after_seconds: Option<u64>,
    new_path_at_end: bool,
    promote_high_impact_to_cases: bool,
    follower: Option<Follower>,
    store: FollowStore,
    state: &'static str,
    error: Option<&'static str>,
    /// F11: methods refused only because this build does not know them, since the start.
    methods_not_known: BTreeMap<String, u64>,
}

/// The record inputs, their learned state and the settings announcements.
pub(crate) struct RecordFeeds {
    inputs: Vec<Input>,
    state_dir: PathBuf,
    learned: Learned,
    learned_error: Option<&'static str>,
    learned_resets: u64,
    notes: Notes,
    recent: VecDeque<serde_json::Value>,
}

impl RecordFeeds {
    /// `None` when the site names none of the four inputs.
    pub(crate) fn open(config: &crate::feeds::Config, state: &Path, now: Timestamp) -> Result<Option<Self>> {
        let named = inputs(config);
        if named.is_empty() {
            return Ok(None);
        }
        let mut list = Vec::with_capacity(named.len());
        for (kind, input) in named {
            list.push(Input {
                kind,
                path: input.path.clone(),
                stale_after_seconds: input.stale_after_seconds,
                new_path_at_end: at_end(input.new_path_start.as_deref())?,
                promote_high_impact_to_cases: input.promote_high_impact_to_cases,
                follower: None,
                store: FollowStore::open(
                    &state.join("follow.sqlite"),
                    &format!("feed:{}", kind.input()),
                    now.as_f64(),
                )?,
                state: "waiting_for_file",
                error: None,
                methods_not_known: BTreeMap::new(),
            });
        }
        let file = state.join(STATE_FILE);
        let (learned, learned_error, resets) = match Learned::load(&file) {
            Ok(l) => (l, None, 0),
            Err(code) => {
                // Set aside, never lost: learning starts again.
                let _ = std::fs::rename(&file, state.join(format!("{STATE_FILE}.unreadable")));
                (Learned::fresh(), Some(code), 1)
            }
        };
        let mut notes = Notes::default();
        notes.refresh(state);
        Ok(Some(RecordFeeds {
            inputs: list,
            state_dir: state.to_owned(),
            learned,
            learned_error,
            learned_resets: resets,
            notes,
            recent: VecDeque::new(),
        }))
    }

    pub(crate) fn poll(&mut self, manager: &mut Manager, now: Timestamp) {
        self.notes.refresh(&self.state_dir);
        let file = self.state_dir.join(STATE_FILE);
        for input in &mut self.inputs {
            input.error = None;
            let mut cx = Cx {
                learned: &mut self.learned,
                notes: &self.notes,
                recent: &mut self.recent,
                file: &file,
                saved: Ok(()),
            };
            let polled = input.poll(manager, &mut cx, now);
            if let Err(code) = cx.saved {
                self.learned_error = Some(code);
            }
            if let Err(e) = polled {
                input.error = Some(e.code());
                input.state = "error";
            }
        }
    }

    /// Each input's health entry, keyed by its name.
    pub(crate) fn health(&self, now: Timestamp, out: &mut serde_json::Map<String, serde_json::Value>) -> Result<()> {
        for input in &self.inputs {
            let counts = input.store.counters()?;
            let position = input.store.position()?;
            let meta = std::fs::metadata(&input.path).ok();
            let behind = position.as_ref().and_then(|p| {
                meta.as_ref().filter(|m| m.dev() == p.dev && m.ino() == p.ino).map(|m| m.len().saturating_sub(p.offset))
            });
            let age = meta.as_ref().and(crate::feeds::file_age(&input.path, now));
            let stale = input.state == "following"
                && behind == Some(0)
                && input.stale_after_seconds.is_some_and(|limit| age.is_some_and(|a| a > limit as f64));
            let get = |k: &str| counts.get(k).copied().unwrap_or(0);
            let rejected: BTreeMap<_, _> =
                counts.iter().filter_map(|(k, v)| k.strip_prefix("rejected_").map(|k| (k, *v))).collect();
            let mut entry = serde_json::json!({
                "path": input.path, "state": if stale { "stale" } else { input.state },
                "schema": input.kind.schema(), "offset": position.map(|p| p.offset).unwrap_or(0),
                "bytes_behind": behind, "file_age_seconds": age,
                "lines_read": get("lines"), "accepted": get("accepted"), "rejected": rejected,
                "over_long_lines": get("oversize_lines"), "gaps": get("gaps"),
                "findings": get("findings"), "findings_not_recorded": get("findings_not_recorded"),
                "findings_capped": get("findings_capped"), "last_error": input.error,
                "carries_out": if input.promote_high_impact_to_cases { "promotes_unannounced_high_impact_to_cases" } else { "nothing" },
            });
            if input.promote_high_impact_to_cases
                && let Some(fields) = entry.as_object_mut()
            {
                fields.insert("promote_high_impact_to_cases".into(), true.into());
                fields.insert("promoted_cases".into(), get("promoted_cases").into());
                fields.insert("promoted_cases_refused".into(), get("promoted_cases_refused").into());
            }
            // F11: calls refused only because this build does not know their method (also counted
            // under `rejected.record_shape`), and which methods. Storage audit input only.
            if input.kind == RecordKind::TruenasMiddleware
                && let Some(fields) = entry.as_object_mut()
            {
                fields.insert("methods_not_known".into(), get(METHOD_NOT_KNOWN).into());
                fields.insert("methods_not_known_by_name".into(), serde_json::json!(input.methods_not_known));
            }
            if let (Some(limit), Some(fields)) = (input.stale_after_seconds, entry.as_object_mut()) {
                fields.insert("stale_after_seconds".into(), limit.into());
                fields.insert("stale".into(), stale.into());
            }
            out.insert(input.kind.input().to_owned(), entry);
        }
        Ok(())
    }

    /// What the module learned and the announcements it holds, for the health record.
    pub(crate) fn learned_health(&self) -> serde_json::Value {
        serde_json::json!({
            "inventory_servers": self.learned.inventory.len(),
            "dns_clients": self.learned.dns.len(),
            "dns_clients_bound": MAX_DNS_CLIENTS,
            "state_error": self.learned_error,
            "state_resets": self.learned_resets,
            "settings_announcements": {"windows": self.notes.len(), "last_error": self.notes.last_error},
            "recent_findings": self.recent.iter().collect::<Vec<_>>(),
        })
    }
}

/// What one input's poll shares with the others.
struct Cx<'a> {
    learned: &'a mut Learned,
    notes: &'a Notes,
    recent: &'a mut VecDeque<serde_json::Value>,
    file: &'a Path,
    saved: std::result::Result<(), &'static str>,
}

impl Input {
    fn poll(&mut self, manager: &mut Manager, cx: &mut Cx<'_>, now: Timestamp) -> Result<()> {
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
            let f = f.with_max_line(self.kind.max_line());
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
        let Some(f) = self.follower.as_mut() else { return Ok(()) };
        let batch = f.poll_limited(LINES_PER_POLL)?;
        if batch.is_idle() {
            return Ok(());
        }
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut findings = Vec::new();
        let mut learned = false;
        let at_now = now.as_f64() as i64;
        cx.learned.forget_ahead(at_now);

        for line in &batch.lines {
            match fr::check_line(self.kind, line) {
                Err(e) => {
                    *counts.entry(format!("rejected_{}", e.code())).or_default() += 1;
                    // Review finding F11: a call of a method the receiver watches and this build
                    // does not know is refused as a shape fault by the shared checker. Counted
                    // apart, by name, so it is never lost silently.
                    if self.kind == RecordKind::TruenasMiddleware
                        && e.code() == "record_shape"
                        && let Some(method) = method_not_known(line)
                    {
                        *counts.entry(METHOD_NOT_KNOWN.into()).or_default() += 1;
                        if self.methods_not_known.contains_key(&method)
                            || self.methods_not_known.len() < MAX_METHODS_NAMED
                        {
                            *self.methods_not_known.entry(method).or_default() += 1;
                        }
                    }
                }
                // Learning from it would end what is learned from every true record after it.
                Ok(record) if dated_ahead(&record, at_now) => {
                    *counts.entry("rejected_dated_ahead".into()).or_default() += 1
                }
                Ok(record) => {
                    *counts.entry("accepted".into()).or_default() += 1;
                    let mut found = match &record {
                        Record::GatewaySettings(r) => gateway_findings(r, cx.notes),
                        Record::TruenasMiddleware(r) => middleware_findings(r, cx.notes),
                        Record::TruenasInventory(r) => {
                            learned = true;
                            inventory_findings(r, &mut cx.learned.inventory, cx.notes)
                        }
                        Record::DnsCounters(r) => {
                            learned = true;
                            dns_findings(r, &mut cx.learned.dns)
                        }
                    };
                    if found.len() > MAX_FINDINGS_PER_RECORD {
                        *counts.entry("findings_capped".into()).or_default() +=
                            (found.len() - MAX_FINDINGS_PER_RECORD) as u64;
                        found.truncate(MAX_FINDINGS_PER_RECORD);
                    }
                    findings.extend(found);
                }
            }
        }
        if !findings.is_empty() {
            match crate::closing::record_feed_findings(manager, &findings, now) {
                Ok(()) => *counts.entry("findings".into()).or_default() += findings.len() as u64,
                Err(_) => *counts.entry("findings_not_recorded".into()).or_default() += findings.len() as u64,
            }
            for f in &findings {
                if self.promote_high_impact_to_cases
                    && let Some(rec) = promoted_drift_record(f, self.kind.input())
                {
                    match crate::pipeline::admit_from(manager, INPUT_NAME, Some(self.kind.input()), rec, now) {
                        Ok(ack) if ack.accepted > 0 => *counts.entry("promoted_cases".into()).or_default() += 1,
                        Ok(_) => {}
                        Err(_) => *counts.entry("promoted_cases_refused".into()).or_default() += 1,
                    }
                }
                if cx.recent.len() >= MAX_RECENT {
                    cx.recent.pop_front();
                }
                let text = |k: &str| f.get(k).and_then(Value::as_str).map(str::to_owned);
                cx.recent.push_back(serde_json::json!({
                    "input": self.kind.input(), "rule": text("signature_id"), "id": text("event_id"),
                    "at": f.get("observed_at").and_then(Value::as_i64),
                    "machine": f.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str),
                    "source": text("src_ip"), "announcement": text("announcement"),
                }));
            }
        }
        // Learned state before the position (see the module comment).
        if learned {
            cx.saved = cx.learned.save(cx.file);
        }
        let gaps = batch.gaps.clone();
        let lines = batch.lines.len() as u64;
        let oversize = u64::from(batch.oversize_lines);
        let Some(f) = self.follower.as_mut() else { return Ok(()) };
        let position = f.advance(batch)?;
        let extra: Vec<(&str, u64)> = counts.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        self.store.commit_with(&position, &gaps, lines, oversize, &extra, now.as_f64())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

/// Build a canonical alert record for an **unannounced** high-impact gateway settings drift
/// (`pb::GATEWAY_CHANGE_RULES`) or DNS counter outlier (`pb::DNS_OUTLIER_RULE`) when
/// `promote_high_impact_to_cases = true`. Announced (`"covered"`) changes stay shadow-only.
pub fn promoted_drift_record(finding: &Map, input_name: &str) -> Option<Value> {
    if finding.get("announcement").and_then(Value::as_str).is_some_and(|a| a == "covered" || a == "announced") {
        return None;
    }
    let rule = finding.get("signature_id").and_then(Value::as_str)?;
    let (level, description) = if pb::GATEWAY_CHANGE_RULES.contains(&rule) {
        (10i64, format!("Unannounced gateway security setting drift ({rule})"))
    } else if rule == pb::DNS_OUTLIER_RULE {
        (8i64, "DNS client query or tunnel-indicator volume spiked above its 14-day baseline".to_owned())
    } else {
        return None;
    };
    let event_id = finding.get("event_id").and_then(Value::as_str)?;
    let observed_at = finding.get("observed_at").and_then(Value::as_i64).unwrap_or(0);
    let machine = finding
        .get("source_metadata")
        .and_then(|m| m.get("agent_id_claim"))
        .and_then(Value::as_str)
        .unwrap_or("gateway");
    let mut data = Map::new();
    data.insert("record_feed".into(), Value::from(input_name));
    data.insert("drift_rule".into(), Value::from(rule));
    if let Some(src) = finding.get("src_ip").and_then(Value::as_str) {
        data.insert("srcip".into(), Value::from(src));
    }
    let mut rec = Map::new();
    rec.insert("id".into(), Value::from(event_id));
    rec.insert("timestamp".into(), Value::from(observed_at.max(0)));
    rec.insert("location".into(), Value::from(input_name));
    rec.insert(
        "agent".into(),
        Value::Object(crate::object([("id", Value::from("000")), ("name", Value::from(machine))])),
    );
    rec.insert("decoder".into(), Value::Object(crate::object([("name", Value::from(INPUT_NAME))])));
    rec.insert("data".into(), Value::Object(data));
    rec.insert(
        "rule".into(),
        Value::Object(crate::object([
            ("id", Value::from(rule)),
            ("level", Value::from(level)),
            ("description", Value::from(description)),
            ("groups", Value::Array(vec![Value::from("network"), Value::from(input_name)])),
        ])),
    );
    Some(Value::Object(rec))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod promotion_tests {
    use super::*;

    #[test]
    fn promotes_unannounced_gateway_drift_and_dns_outlier_and_skips_announced() {
        let unannounced = finding(
            RecordKind::GatewaySettings,
            &["gw-1", pb::GATEWAY_CHANGE_RULES[0]],
            pb::GATEWAY_CHANGE_RULES[0],
            1_700_000_100,
            "site-gw",
            None,
            Some((Answer::No, "settings_not_announced")),
        );
        let promoted = promoted_drift_record(&unannounced, "gateway_settings").expect("promoted");
        assert_eq!(promoted.get("rule").and_then(|r| r.get("level")).and_then(Value::as_i64), Some(10));

        let announced = finding(
            RecordKind::GatewaySettings,
            &["gw-2", pb::GATEWAY_CHANGE_RULES[1]],
            pb::GATEWAY_CHANGE_RULES[1],
            1_700_000_100,
            "site-gw",
            None,
            Some((Answer::Yes, "announced_settings")),
        );
        assert!(promoted_drift_record(&announced, "gateway_settings").is_none());

        let dns = finding(
            RecordKind::DnsCounters,
            &["dns-1", "192.0.2.50"],
            pb::DNS_OUTLIER_RULE,
            1_700_000_200,
            "site-dns",
            Some("192.0.2.50"),
            None,
        );
        let dns_rec = promoted_drift_record(&dns, "dns_counters").expect("dns promoted");
        assert_eq!(dns_rec.get("data").and_then(|d| d.get("srcip")).and_then(Value::as_str), Some("192.0.2.50"));

        // Real end-to-end manager admission for both gateway drift and DNS outlier + replay dedup.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("offline-manager-drift-promote");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut manager = crate::runtime::Manager::open(&state).unwrap();
        let now = Timestamp::from_secs_f64(1_700_000_300.0).unwrap();

        let gw_ack =
            crate::pipeline::admit_from(&mut manager, INPUT_NAME, Some("gateway_settings"), promoted.clone(), now)
                .expect("promoted gateway drift must admit");
        assert_eq!(gw_ack.accepted, 1);
        let gw_dup = crate::pipeline::admit_from(&mut manager, INPUT_NAME, Some("gateway_settings"), promoted, now)
            .expect("duplicate gateway drift must dedup");
        assert_eq!(gw_dup.accepted, 0);

        let dns_ack = crate::pipeline::admit_from(&mut manager, INPUT_NAME, Some("dns_counters"), dns_rec, now)
            .expect("promoted dns outlier must admit");
        assert_eq!(dns_ack.accepted, 1);
    }
}
