//! Two layers of evidence version 2 (`LIVE-ARCHITECTURE.md`, "What the reviewer is shown
//! (evidence version 2)", build slice 7): "around it in time" (`nearby_context`) and "network"
//! (`network_context`). Read-only, from the manager's own stores; codes, counts and checked
//! addresses only, every list bounded.
//!
//! **The window.** Fifteen minutes up to the seed's own time ([`BEFORE_SECONDS`]), never after
//! it: what happened after the seed changes while the case waits, so a window that reached past
//! it would make the same case's document differ between the export and the call, and between
//! two calls. (The design's window also had five minutes after; this build leaves them out.)
//!
//! **Around it in time** (`nearby_context`), only for a case of a machine the manager keeps
//! records of (a case from agent records with the number of its naming record): the deciding
//! step's decision rows (`agent_decisions`) of the same machine whose record time is inside the
//! window, the case's own records left out (its naming record and every record the folding step
//! joined to it). Looked at: at most [`SCAN_BEFORE`] decision rows stored before the naming
//! record and [`SCAN_AFTER`] after it (a record decided later can have happened earlier). When
//! the rows looked at do not reach back to the start of the window (a very busy manager), the
//! window shown starts where they do: the time the oldest row looked at was decided.
//! - `logins`: how many of those rows a rule named as an accepted SSH login
//!   ([`crate::actions::ACCEPTED_LOGIN_RULE`]) and how many as a failed login (a rule whose
//!   category words hold `login_failure`, as the action step counts failures); the source
//!   addresses of the [`LOGINS_READ`] nearest the seed, read from their stored records, at most
//!   three, most frequent first; of those, the ones the count tables first saw inside the window
//!   (`first_time_sources`, only once the count tables' one-time fill is done).
//! - `other_cases`: at most four other cases (one row per case; a case of several records by
//!   its record nearest the seed), the nearest the seed, shown oldest first: when, the rule and
//!   our plain name of it, whether it was the first case of that rule on the machine (the closing
//!   step's `manager_first_seen`: no row, or a first case decided no earlier than this one; a
//!   missing table counts as first, the direction the closing step's own bound fails), and from
//!   the stored record as the seed reads it: outcome, method, program and source address as
//!   codes, the account under `untrusted`.
//!
//! Not shown, and named in `not_shown`: `not_available` for a case of no machine (a flow alert,
//! a gateway or storage event, an old system's alert), or when the evidence store keeps no
//! decisions; `not_kept` when the naming record is not known or its decision row is gone.
//!
//! **Network** (`network_context`): the network sensor's records (`[feeds.netsensor]`,
//! [`crate::net_context`]) and the flow collector's alerts (`[feeds.flow]`) about the case.
//! - For a machine's case, the sensor's records of that machine (as the console's summary
//!   finds them, only when the sensor has kept any record of that machine at all); for a flow
//!   alert or a gateway event, the records whose either end is one of the event's addresses
//!   (only when there is at least one in the window). Counted by kind (`conn`, `dns`, `http`,
//!   `tls`, each also when zero); `top_remote`: at most three endpoints with the most records,
//!   the case's own addresses never among them.
//! - `flow_alerts`: the flow alerts still in the hot queue, other than the case itself, whose
//!   source or destination is one of the case's addresses (for a machine's case: the addresses
//!   its event names and the site's own address of the machine), found through the inputs'
//!   admission history (`manager_feed_admissions`, kept a day). Only when the site has
//!   `[feeds.flow]`.
//!
//! Not shown, and named in `not_shown`: `not_available` when neither applies (no network sensor
//! record of the machine or addresses, and no flow input, or a case with no address); `not_kept`
//! when only the flow alerts apply and their admission history no longer reaches the window.
//! When both apply but the flow history no longer reaches back, the sensor's counts are shown
//! without `flow_alerts`.
use crate::Result;
use crate::review_gather::{Read, Stores};
use spud_ai::evidence_v2::{NearbyCase, NearbyContext, NearbyLogins, NetworkContext, SeedFacts, Why};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// The window: this many seconds before the seed, up to the seed.
pub(crate) const BEFORE_SECONDS: i64 = 900;
/// Decision rows looked at, stored before the naming record.
pub(crate) const SCAN_BEFORE: i64 = 65_536;
/// Decision rows looked at, stored after the naming record.
pub(crate) const SCAN_AFTER: i64 = 4_096;
/// Login records read for their source addresses, the nearest the seed.
pub(crate) const LOGINS_READ: usize = 16;
/// Other cases listed (the library's bound).
pub(crate) const CASES_LISTED: usize = 4;
/// Source addresses shown (the library's bound).
const SOURCES_SHOWN: usize = 3;
/// Remote endpoints shown (the library's bound).
const REMOTES_SHOWN: usize = 3;
/// Network sensor records looked at for one address.
const NET_ROWS_MAX: i64 = 200_000;
/// Flow alert admissions looked at.
const FLOW_ROWS_MAX: i64 = 10_000;
/// The kinds of network sensor record, in the order counted.
const NET_KINDS: [&str; 4] = ["conn", "dns", "http", "tls"];
/// The largest count the document carries.
const COUNT_MAX: u64 = 1_000_000_000_000;
/// The count of flow alerts in `records`.
pub(crate) const FLOW_ALERTS: &str = "flow_alerts";

/// What a store found for a layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Found<T> {
    Shown(T),
    /// The store keeps such facts, but not for this case any more.
    NotKept,
    /// No store applies.
    NotAvailable,
}

/// The decision rows around a case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NearbyRows {
    /// Where the rows looked at begin, milliseconds (the window's start, or later).
    pub from_ms: i64,
    /// Accepted SSH logins.
    pub accepted: u64,
    /// Failed logins.
    pub failed: u64,
    /// Login records, the nearest the seed first (at most [`LOGINS_READ`]).
    pub logins: Vec<i64>,
    /// Other cases, the nearest the seed first (at most [`CASES_LISTED`]).
    pub cases: Vec<NearRow>,
}

/// One other case: the record of it nearest the seed.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct NearRow {
    pub record: i64,
    pub observed_ms: i64,
    /// When the deciding step decided it, seconds.
    pub decided: f64,
    /// The rule (its number as text, or the native code) as the case names it.
    pub rule: String,
}

impl Eq for NearRow {}

/// What the network sensor's records are looked up by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NetKey {
    /// The records of this machine (agent id).
    Machine(String),
    /// The records with one end at one of these addresses.
    Addresses(Vec<String>),
}

/// The network sensor's records in the window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetRows {
    /// Records by kind, every kind (also when zero).
    pub kinds: Vec<(String, u64)>,
    /// The remote endpoints with the most records (at most three).
    pub remote: Vec<String>,
    /// All distinct remote endpoints seen in the window (for classifying inside vs outside).
    pub all_remotes: Vec<String>,
    /// Prior 24h 15-minute `conn` 95th-percentile baseline (strictly before `from`, when >= 4
    /// prior 15-minute buckets exist).
    pub baseline_conn_p95: Option<u64>,
    /// True when the current 15-minute `conn` count is sharply above `baseline_conn_p95`.
    pub above_baseline: Option<bool>,
}

/// Prior baseline horizon for network connection-rate comparison (24 hours, strictly before the
/// current 15-minute window).
const NET_BASELINE_SECONDS: f64 = 86_400.0;
/// Minimum prior 15-minute buckets required before emitting `baseline_conn_p95` / `above_baseline`.
const NET_BASELINE_MIN_BUCKETS: usize = 4;
/// Recent hot-queue events scanned for cross-host same-source correlation.
const CROSS_HOST_SCAN_MAX: i64 = 2_048;

fn table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2", [table, column], |r| r.get(0))?)
}

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// A failed login, as the action step counts failures.
fn failed_login(rule: u32) -> bool {
    spud_detect::rule_label(rule).is_some_and(|l| l.groups.contains(&"login_failure"))
}

// ---------------------------------------------------------------------------------- the stores

/// The decision rows of `machine` whose record time is from `from_ms` to `until_ms`, around the
/// naming record `named` (see the module notes), from the evidence store.
pub(crate) fn nearby_rows(evidence: &Connection, machine: &str, named: i64, from_ms: i64, until_ms: i64) -> Result<Found<NearbyRows>> {
    if !table(evidence, "agent_decisions")? {
        return Ok(Found::NotAvailable);
    }
    let present: bool = evidence.query_row("SELECT count(*)>0 FROM agent_decisions WHERE record=?1", [named], |r| r.get(0))?;
    if !present {
        return Ok(Found::NotKept);
    }
    let lo = named.saturating_sub(SCAN_BEFORE);
    let hi = named.saturating_add(SCAN_AFTER);
    let mut from_ms = from_ms;
    let older: bool = evidence.query_row("SELECT EXISTS(SELECT 1 FROM agent_decisions WHERE record<?1)", [lo], |r| r.get(0))?;
    if older {
        // Rows stored before the oldest looked at were decided before it: only a record that
        // happened after that time is sure to be among the rows looked at.
        let decided: Option<f64> = evidence
            .query_row("SELECT decided FROM agent_decisions WHERE record>=?1 ORDER BY record LIMIT 1", [lo], |r| r.get(0))
            .optional()?;
        if let Some(d) = decided.filter(|d| d.is_finite()) {
            from_ms = from_ms.max((d * 1000.0).ceil() as i64);
        }
    }
    let from_ms = from_ms.min(until_ms);
    let native = has_column(evidence, "agent_decisions", "named_by")? && has_column(evidence, "agent_decisions", "native_code")?;
    let rule = if native {
        "CASE WHEN d.named_by='native' THEN d.native_code ELSE CAST(d.rule_id AS TEXT) END"
    } else {
        "CAST(d.rule_id AS TEXT)"
    };
    let (own, group) = if table(evidence, "agent_fold_members")? {
        (
            "AND d.record NOT IN (SELECT record FROM agent_fold_members WHERE case_record=\
             (SELECT case_record FROM agent_fold_members WHERE record=?2))",
            "(SELECT f.case_record FROM agent_fold_members f WHERE f.record=d.record)",
        )
    } else {
        ("", "NULL")
    };
    let mut statement = evidence.prepare(&format!(
        "SELECT d.record,d.observed_ms,d.decided,d.outcome,d.rule_id,{rule},{group} FROM agent_decisions d \
         WHERE d.record BETWEEN ?3 AND ?4 AND d.record<>?2 {own} AND d.asset=?1 AND d.observed_ms BETWEEN ?5 AND ?6 \
         ORDER BY d.observed_ms DESC, d.record DESC"
    ))?;
    let rows = statement.query_map(params![machine, named, lo, hi, from_ms, until_ms], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, f64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<i64>>(6)?,
        ))
    })?;
    let mut out = NearbyRows { from_ms, ..NearbyRows::default() };
    let mut cases_seen = BTreeSet::new();
    for row in rows {
        let (record, observed_ms, decided, outcome, rule_id, rule, group) = row?;
        let rule_id = rule_id.and_then(|r| u32::try_from(r).ok());
        let login = match rule_id {
            Some(id) if id == crate::actions::ACCEPTED_LOGIN_RULE => {
                out.accepted = out.accepted.saturating_add(1);
                true
            }
            Some(id) if failed_login(id) => {
                out.failed = out.failed.saturating_add(1);
                true
            }
            _ => false,
        };
        if login && out.logins.len() < LOGINS_READ {
            out.logins.push(record);
        }
        if matches!(outcome.as_str(), "case" | "would_be_case")
            && out.cases.len() < CASES_LISTED
            && cases_seen.insert(group.unwrap_or(record))
        {
            out.cases.push(NearRow { record, observed_ms, decided, rule: rule.unwrap_or_else(|| "unknown".to_owned()) });
        }
    }
    Ok(Found::Shown(out))
}

/// Decision rows of `machine` whose record time falls inside `[from_ms, until_ms]` by time
/// window alone (for correlating network alerts mentioning an enrolled host's IP). Returns
/// `Found::NotAvailable` when no decision table or no rows for `machine` match.
pub(crate) fn nearby_rows_by_time(
    evidence: &Connection,
    machine: &str,
    from_ms: i64,
    until_ms: i64,
) -> Result<Found<NearbyRows>> {
    if !table(evidence, "agent_decisions")? {
        return Ok(Found::NotAvailable);
    }
    let from_ms = from_ms.min(until_ms);
    let native =
        has_column(evidence, "agent_decisions", "named_by")? && has_column(evidence, "agent_decisions", "native_code")?;
    let rule = if native {
        "CASE WHEN d.named_by='native' THEN d.native_code ELSE CAST(d.rule_id AS TEXT) END"
    } else {
        "CAST(d.rule_id AS TEXT)"
    };
    let group = if table(evidence, "agent_fold_members")? {
        "(SELECT f.case_record FROM agent_fold_members f WHERE f.record=d.record)"
    } else {
        "NULL"
    };
    let mut statement = evidence.prepare(&format!(
        "SELECT d.record,d.observed_ms,d.decided,d.outcome,d.rule_id,{rule},{group} FROM agent_decisions d \
         WHERE d.asset=?1 AND d.observed_ms BETWEEN ?2 AND ?3 \
         ORDER BY d.observed_ms DESC, d.record DESC LIMIT ?4"
    ))?;
    let rows = statement.query_map(params![machine, from_ms, until_ms, SCAN_BEFORE], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, f64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<i64>>(6)?,
        ))
    })?;
    let mut out = NearbyRows { from_ms, ..NearbyRows::default() };
    let mut cases_seen = BTreeSet::new();
    let mut seen_any = false;
    for row in rows {
        seen_any = true;
        let (record, observed_ms, decided, outcome, rule_id, rule, group) = row?;
        let rule_id = rule_id.and_then(|r| u32::try_from(r).ok());
        let login = match rule_id {
            Some(id) if id == crate::actions::ACCEPTED_LOGIN_RULE => {
                out.accepted = out.accepted.saturating_add(1);
                true
            }
            Some(id) if failed_login(id) => {
                out.failed = out.failed.saturating_add(1);
                true
            }
            _ => false,
        };
        if login && out.logins.len() < LOGINS_READ {
            out.logins.push(record);
        }
        if matches!(outcome.as_str(), "case" | "would_be_case")
            && out.cases.len() < CASES_LISTED
            && cases_seen.insert(group.unwrap_or(record))
        {
            out.cases.push(NearRow { record, observed_ms, decided, rule: rule.unwrap_or_else(|| "unknown".to_owned()) });
        }
    }
    if !seen_any {
        return Ok(Found::NotAvailable);
    }
    Ok(Found::Shown(out))
}

/// When the first case of `rule` on `machine` was decided (`manager_first_seen.first_at`), from
/// the hot queue: `None` when the table is not there, `Some(None)` when it has no such pair.
pub(crate) fn first_seen(queue: &Connection, machine: &str, rule: &str) -> Result<Option<Option<f64>>> {
    if !table(queue, "manager_first_seen")? {
        return Ok(None);
    }
    Ok(Some(
        queue
            .query_row("SELECT first_at FROM manager_first_seen WHERE asset=?1 AND rule=?2", [machine, rule], |r| r.get(0))
            .optional()?,
    ))
}

/// When the count tables first saw `address` as a source address on `machine` (unix seconds),
/// from the evidence store; `None` while their one-time fill is not done, or when they never saw
/// it.
pub(crate) fn source_first_seen(evidence: &Connection, machine: &str, address: &str) -> Result<Option<i64>> {
    if !table(evidence, "agent_part_seen")? {
        return Ok(None);
    }
    match crate::baseline::fill_state(evidence)? {
        Some(fill) if fill.done => {}
        _ => return Ok(None),
    }
    let digest = crate::baseline::digest64("source_address", address);
    Ok(evidence.query_row(
        "SELECT min(first) FROM agent_part_seen WHERE machine=?1 AND part='source_address' AND value=?2",
        params![machine, digest],
        |r| r.get(0),
    )?)
}

fn ranked(endpoints: BTreeMap<String, u64>) -> Vec<String> {
    let mut list: Vec<(String, u64)> = endpoints.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    list.into_iter().take(REMOTES_SHOWN).map(|(a, _)| a).collect()
}

fn kinds(counted: &BTreeMap<String, u64>) -> Vec<(String, u64)> {
    NET_KINDS.iter().map(|k| ((*k).to_owned(), counted.get(*k).copied().unwrap_or(0))).collect()
}

/// The network sensor's records for `key` whose time is from `from` to `until` (seconds), from
/// the evidence store. `None` when the store has no such records (see the module notes).
/// The network sensor's peers for `key` in `from..=until` ([`crate::net_context::peers`],
/// Wave 39D): each record's own JSON read, bounded by [`crate::net_context::PEER_ROWS_MAX`]
/// (well inside [`NET_ROWS_MAX`]).
pub(crate) fn peers_of(evidence: &Connection, key: &NetKey, from: f64, until: f64) -> Result<Vec<crate::net_context::Peer>> {
    let key = match key {
        NetKey::Machine(agent) => crate::net_context::PeerKey::Machine(agent),
        NetKey::Addresses(list) => crate::net_context::PeerKey::Addresses(list),
    };
    Ok(crate::net_context::peers(evidence, key, from, until)?)
}

pub(crate) fn net_rows(evidence: &Connection, key: &NetKey, from: f64, until: f64) -> Result<Option<NetRows>> {
    if !crate::net_context::has_tables(evidence)? {
        return Ok(None);
    }
    let mut counted: BTreeMap<String, u64> = BTreeMap::new();
    let mut endpoints: BTreeMap<String, u64> = BTreeMap::new();
    let mut baseline_conn_p95: Option<u64> = None;
    let mut above_baseline: Option<bool> = None;
    match key {
        NetKey::Machine(agent) => {
            let any: bool = evidence.query_row("SELECT EXISTS(SELECT 1 FROM net_records WHERE agent=?1)", [agent], |r| r.get(0))?;
            if !any {
                return Ok(None);
            }
            let mut by_kind = evidence.prepare(
                "SELECT kind,count(*) FROM net_records WHERE agent=?1 AND at BETWEEN ?2 AND ?3 GROUP BY kind ORDER BY kind",
            )?;
            for row in by_kind.query_map(params![agent, from, until], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (kind, n) = row?;
                counted.insert(kind, count(n));
            }
            // The remote end when the site gives the machine's address, else both ends.
            let mut ends = evidence.prepare(
                "SELECT h,count(*) FROM (\
                 SELECT remote AS h FROM net_records WHERE agent=?1 AND at BETWEEN ?2 AND ?3 AND remote IS NOT NULL \
                 UNION ALL SELECT orig_h FROM net_records WHERE agent=?1 AND at BETWEEN ?2 AND ?3 AND remote IS NULL \
                 UNION ALL SELECT resp_h FROM net_records WHERE agent=?1 AND at BETWEEN ?2 AND ?3 AND remote IS NULL \
                 AND resp_h<>orig_h) GROUP BY h",
            )?;
            for row in ends.query_map(params![agent, from, until], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (end, n) = row?;
                endpoints.insert(end, count(n));
            }
            // Prior 24h 15-minute `conn` baseline (strictly before `from`: zero self-contamination).
            let base_from = from - NET_BASELINE_SECONDS;
            let mut buckets = evidence.prepare(
                "SELECT CAST((at - ?2) / ?4 AS INTEGER) AS slot, count(*) FROM net_records \
                 WHERE agent=?1 AND kind='conn' AND at>=?2 AND at<?3 GROUP BY slot",
            )?;
            let mut slot_counts: Vec<u64> = buckets
                .query_map(params![agent, base_from, from, BEFORE_SECONDS as f64], |r| r.get::<_, i64>(1))?
                .map(|r| r.map(count))
                .collect::<spud_store::rusqlite::Result<Vec<_>>>()?;
            if slot_counts.len() >= NET_BASELINE_MIN_BUCKETS {
                slot_counts.sort_unstable();
                let idx = (slot_counts.len().saturating_mul(95).saturating_sub(1)) / 100;
                let p95 = slot_counts.get(idx).copied().unwrap_or(0).min(COUNT_MAX);
                let conn_now = counted.get("conn").copied().unwrap_or(0);
                let spike_floor = p95.saturating_mul(3).max(p95.saturating_add(25));
                baseline_conn_p95 = Some(p95);
                above_baseline = Some(conn_now > spike_floor);
            }
        }
        NetKey::Addresses(list) => {
            let mut seen = BTreeSet::new();
            let mut statement = evidence.prepare(
                "SELECT id,kind,orig_h,resp_h FROM net_records WHERE orig_h=?1 AND at BETWEEN ?2 AND ?3 \
                 UNION SELECT id,kind,orig_h,resp_h FROM net_records WHERE resp_h=?1 AND at BETWEEN ?2 AND ?3 LIMIT ?4",
            )?;
            for address in list {
                let rows = statement.query_map(params![address, from, until, NET_ROWS_MAX], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
                })?;
                for row in rows {
                    let (id, kind, orig, resp) = row?;
                    if !seen.insert(id) {
                        continue;
                    }
                    *counted.entry(kind).or_default() += 1;
                    for end in [orig, resp] {
                        if !list.contains(&end) {
                            *endpoints.entry(end).or_default() += 1;
                        }
                    }
                }
            }
            if seen.is_empty() {
                return Ok(None);
            }
        }
    }
    let all_remotes: Vec<String> = endpoints.keys().cloned().collect();
    Ok(Some(NetRows {
        kinds: kinds(&counted),
        remote: ranked(endpoints),
        all_remotes,
        baseline_conn_p95,
        above_baseline,
    }))
}

/// Distinct OTHER enrolled machines that saw a queued event from `address` (`$.src_ip`) inside
/// `[from, until]` (bounded recent hot-queue scan for cross-host lateral movement / sweep
/// detection). Returns `None` when `events` does not exist.
pub(crate) fn same_source_other_machines(
    queue: &Connection,
    machine: &str,
    address: &str,
    from: f64,
    until: f64,
) -> Result<Option<u64>> {
    if !table(queue, "events")? {
        return Ok(None);
    }
    let mut statement = queue.prepare(
        "SELECT DISTINCT json_extract(body,'$.source_metadata.agent_id_claim') FROM (\
             SELECT body FROM events ORDER BY rowid DESC LIMIT ?5\
         ) WHERE json_valid(body) \
           AND json_extract(body,'$.src_ip')=?1 \
           AND json_extract(body,'$.source_metadata.agent_id_claim') IS NOT NULL \
           AND json_extract(body,'$.source_metadata.agent_id_claim')<>?2 \
           AND CAST(json_extract(body,'$.observed_at') AS REAL) BETWEEN ?3 AND ?4",
    )?;
    let mut others = 0u64;
    for row in statement.query_map(params![address, machine, from, until, CROSS_HOST_SCAN_MAX], |r| r.get::<_, String>(0))? {
        let asset = row?;
        if !asset.is_empty() {
            others = others.saturating_add(1);
        }
    }
    Ok(Some(others.min(COUNT_MAX)))
}

/// The flow alerts still in the hot queue, other than `case_id`, whose time is from `from` to
/// `until` (seconds) and whose source or destination is one of `addresses`. `None` when the
/// inputs' admission history is not there or no longer reaches back to `from` (it keeps a day,
/// counted back from `now`).
pub(crate) fn flow_count(queue: &Connection, addresses: &[String], from: f64, until: f64, case_id: &str, now: f64) -> Result<Option<u64>> {
    if !table(queue, "manager_feed_admissions")? || !table(queue, "events")? {
        return Ok(None);
    }
    if from < now - spud_ingest::native::ADMISSION_HISTORY_SECONDS as f64 {
        return Ok(None);
    }
    let mut statement = queue.prepare(
        "SELECT json_extract(e.body,'$.src_ip'),json_extract(e.body,'$.dst_ip'),\
         CAST(json_extract(e.body,'$.observed_at') AS REAL) FROM manager_feed_admissions a JOIN events e ON e.id=a.id \
         WHERE a.format=?1 AND a.admitted>=?2 AND a.id<>?3 AND json_valid(e.body) LIMIT ?4",
    )?;
    // An alert is admitted no earlier than a few seconds before its own time.
    let admitted_from = from - crate::flow_alerts::MAX_AHEAD_SECONDS;
    let rows = statement.query_map(params![crate::flow_alerts::FORMAT, admitted_from, case_id, FLOW_ROWS_MAX], |r| {
        Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<f64>>(2)?))
    })?;
    let mut n = 0u64;
    for row in rows {
        let (src, dst, at) = row?;
        let inside = at.is_some_and(|t| t >= from && t <= until);
        let named = [src, dst].iter().flatten().any(|a| addresses.contains(a));
        if inside && named {
            n += 1;
        }
    }
    Ok(Some(n))
}

// ---------------------------------------------------------------------------------- the layers

/// A code the library shows as one (`[a-z0-9_.+-]`, at most 32).
fn code(s: &str) -> Option<String> {
    ((1..=32).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'+' | b'-')))
        .then(|| s.to_owned())
}

/// `nearby_context` of the case on `machine` (agent id) whose naming record is `named` and whose
/// own time is `seed_ms`, or why it is not shown.
pub(crate) fn nearby_context(
    machine: &str,
    name: Option<&str>,
    named: i64,
    seed_ms: i64,
    source_ip: Option<IpAddr>,
    machines: &crate::live_review::MachineFacts,
    stores: &mut dyn Stores,
) -> Result<std::result::Result<NearbyContext, Why>> {
    let from_ms = seed_ms.saturating_sub(BEFORE_SECONDS * 1000);
    let rows = match stores.nearby(machine, named, from_ms, seed_ms)? {
        Found::Shown(rows) => rows,
        Found::NotKept => return Ok(Err(Why::NotKept)),
        Found::NotAvailable => return Ok(Err(Why::NotAvailable)),
    };
    build_nearby_context(rows, machine, name, seed_ms, source_ip, machines, stores)
}

/// `nearby_context` looked up by `[seed_ms - BEFORE_SECONDS, seed_ms]` for a monitored host
/// matched from a network or gateway alert's addresses.
pub(crate) fn nearby_context_by_time(
    machine: &str,
    name: Option<&str>,
    seed_ms: i64,
    machines: &crate::live_review::MachineFacts,
    stores: &mut dyn Stores,
) -> Result<std::result::Result<NearbyContext, Why>> {
    let from_ms = seed_ms.saturating_sub(BEFORE_SECONDS * 1000);
    let rows = match stores.nearby_by_time(machine, from_ms, seed_ms)? {
        Found::Shown(rows) => rows,
        Found::NotKept => return Ok(Err(Why::NotKept)),
        Found::NotAvailable => return Ok(Err(Why::NotAvailable)),
    };
    build_nearby_context(rows, machine, name, seed_ms, None, machines, stores)
}

fn build_nearby_context(
    rows: NearbyRows,
    machine: &str,
    name: Option<&str>,
    seed_ms: i64,
    source_ip: Option<IpAddr>,
    machines: &crate::live_review::MachineFacts,
    stores: &mut dyn Stores,
) -> Result<std::result::Result<NearbyContext, Why>> {
    let seed = seed_ms.div_euclid(1000);
    // Source addresses of the nearest logins, most frequent first.
    let mut sources: BTreeMap<IpAddr, u64> = BTreeMap::new();
    for record in &rows.logins {
        let Some((_, bytes)) = stores.record(*record)? else { continue };
        let Ok(read) = Read::of(&bytes, machine, name) else { continue };
        if let Some(ip) = read.field("srcip").and_then(|a| a.parse::<IpAddr>().ok()) {
            *sources.entry(ip).or_default() += 1;
        }
    }
    let mut ranked: Vec<(IpAddr, u64)> = sources.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let sources: Vec<IpAddr> = ranked.into_iter().take(SOURCES_SHOWN).map(|(a, _)| a).collect();
    let window_from = rows.from_ms.div_euclid(1000);
    let mut first_time_sources = Vec::new();
    for source in &sources {
        if stores.source_first_seen(machine, &source.to_string())?.is_some_and(|first| first >= window_from) {
            first_time_sources.push(*source);
        }
    }
    let logins = NearbyLogins { accepted: rows.accepted, failed: rows.failed, sources, first_time_sources };
    // Other cases, oldest first.
    let mut other_cases = Vec::with_capacity(rows.cases.len());
    for row in rows.cases.iter().rev() {
        let first = match stores.first_seen(machine, &row.rule)? {
            None | Some(None) => true,
            Some(Some(first_at)) => first_at >= row.decided - 1.0,
        };
        let mut case = NearbyCase {
            at: row.observed_ms.div_euclid(1000) - seed,
            rule: crate::review_gather::plain_rule(&row.rule),
            says: crate::review_gather::rule_facts(&row.rule, 0).says,
            first_appearance: first,
            ..NearbyCase::default()
        };
        if let Some((_, bytes)) = stores.record(row.record)?
            && let Ok(read) = Read::of(&bytes, machine, name)
            && read.projected.is_some()
            && let Ok((facts, _)) = crate::review_gather::from_record(&read, machines, crate::closing::RecordFacts::NOT_SUPPLIED, &row.rule)
        {
            match facts {
                SeedFacts::Login(l) => {
                    case.outcome = code(&l.outcome);
                    case.method = l.method.as_deref().and_then(code);
                    case.source_address = l.source_address;
                    case.address_outside = l.address_outside;
                    case.account = l.account;
                }
                SeedFacts::PrivilegeChange(p) => {
                    case.outcome = code(&p.outcome);
                    case.program = code(&p.program);
                    case.account = p.account;
                }
                SeedFacts::FileChange(f) => case.outcome = code(&f.change),
                SeedFacts::LogLine(l) => case.source_address = l.address,
                _ => {}
            }
        }
        other_cases.push(case);
    }
    let same_source_other_machines = match source_ip {
        Some(ip) => stores
            .same_source_other_machines(machine, &ip.to_string(), window_from as f64, seed as f64)?
            .filter(|&n| n > 0),
        None => None,
    };
    Ok(Ok(NearbyContext {
        window: (window_from - seed, 0),
        other_cases,
        logins: Some(logins),
        same_source_other_machines,
    }))
}

/// `network_context` of a case, or why it is not shown: the network sensor's records by `key`
/// (none for a case it cannot be about) and the flow alerts naming one of `addresses`, in the
/// window up to `seed` (seconds).
pub(crate) fn network_context(
    key: Option<&NetKey>,
    addresses: &[IpAddr],
    seed: f64,
    case_id: &str,
    machines: &crate::live_review::MachineFacts,
    stores: &mut dyn Stores,
) -> Result<std::result::Result<NetworkContext, Why>> {
    let from = seed - BEFORE_SECONDS as f64;
    let net = match key {
        Some(key) => stores.network(key, from, seed)?,
        None => None,
    };
    let texts: Vec<String> = addresses.iter().map(IpAddr::to_string).collect();
    let flow = if machines.flow_input() && !texts.is_empty() { Some(stores.flow_alerts(&texts, from, seed, case_id)?) } else { None };
    let flow_reply = match (machines.flow_summary(), addresses) {
        (Some(path), [src, dst, ..]) => crate::flow_reply::inspect_pair_window(
            path,
            *src,
            *dst,
            seed,
            crate::playbook::REPLY_CHECK_WINDOW,
        )
        .ok()
        .flatten()
        .filter(|obs| obs.inbound_flows > 0 || obs.reply_flows > 0),
        _ => None,
    };
    let (mut records, top_remote, baseline_conn_p95, above_baseline, outside_remotes) = match (net, &flow, flow_reply) {
        (None, None, None) => return Ok(Err(Why::NotAvailable)),
        (None, Some(None), None) => return Ok(Err(Why::NotKept)),
        (Some(net), _, _) => {
            let remotes_for_outside: &[String] = if net.all_remotes.is_empty() { &net.remote } else { &net.all_remotes };
            let outside = machines.has_own_networks().then(|| {
                remotes_for_outside
                    .iter()
                    .filter_map(|a| a.parse::<IpAddr>().ok())
                    .filter(|ip| machines.outside(*ip) == Some(true))
                    .count() as u64
            });
            (
                net.kinds,
                net.remote.iter().filter_map(|a| a.parse::<IpAddr>().ok()).collect(),
                net.baseline_conn_p95,
                net.above_baseline,
                outside,
            )
        }
        (None, _, _) => (Vec::new(), Vec::new(), None, None, None),
    };
    if let Some(Some(n)) = flow
        && records.len() < 8
    {
        records.push((FLOW_ALERTS.to_owned(), n.min(COUNT_MAX)));
    }
    if let Some(obs) = flow_reply {
        for (code, val) in [
            ("flow_inbound_touches", obs.inbound_flows),
            ("flow_reply_flows", obs.reply_flows),
            ("flow_reply_packets", obs.reply_packets),
        ] {
            if val > 0 && records.len() < 8 && !records.iter().any(|(k, _)| k == code) {
                records.push((code.to_owned(), val.min(COUNT_MAX)));
            }
        }
    }
    let window = (-BEFORE_SECONDS, 0);
    Ok(Ok(NetworkContext {
        window,
        records,
        top_remote,
        baseline_conn_p95,
        above_baseline,
        outside_remotes,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn evidence() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, asset TEXT NOT NULL, \
             mapped INTEGER NOT NULL, event_id TEXT, observed_ms INTEGER NOT NULL, decided REAL NOT NULL, \
             mode TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT, rule_id INTEGER, rule_level INTEGER, \
             routine INTEGER NOT NULL, late INTEGER NOT NULL, admission TEXT, body BLOB, named_by TEXT, native_code TEXT);\
             CREATE TABLE agent_fold_members(record INTEGER PRIMARY KEY, case_record INTEGER NOT NULL, kind TEXT NOT NULL);",
        )
        .unwrap();
        crate::net_context::create_tables(&conn).unwrap();
        conn
    }

    fn decision(conn: &Connection, record: i64, asset: &str, at_ms: i64, outcome: &str, rule: Option<i64>) {
        conn.execute(
            "INSERT INTO agent_decisions(record,device,asset,mapped,observed_ms,decided,mode,outcome,rule_id,routine,late) \
             VALUES(?1,'d',?2,1,?3,?4,'shadow',?5,?6,0,0)",
            params![record, asset, at_ms, at_ms as f64 / 1000.0 + 1.0, outcome, rule],
        )
        .unwrap();
    }

    const SEED_MS: i64 = 1_700_000_000_000;

    #[test]
    fn the_rows_around_a_case_are_its_machine_s_in_the_window_without_its_own_records() {
        let conn = evidence();
        decision(&conn, 10, "002", SEED_MS - 1_000_000, "case", Some(5715)); // before the window
        decision(&conn, 11, "002", SEED_MS - 600_000, "routine", Some(5715));
        decision(&conn, 12, "002", SEED_MS - 500_000, "would_be_case", Some(100_766));
        decision(&conn, 13, "003", SEED_MS - 400_000, "would_be_case", Some(100_766)); // another machine
        decision(&conn, 14, "002", SEED_MS - 300_000, "would_be_case", Some(5716));
        decision(&conn, 15, "002", SEED_MS - 200_000, "would_be_case", Some(5716)); // same case as 14
        decision(&conn, 16, "002", SEED_MS - 100_000, "would_be_case", Some(5402)); // the case's own member
        decision(&conn, 20, "002", SEED_MS, "would_be_case", Some(5402)); // the case
        decision(&conn, 21, "002", SEED_MS - 50_000, "routine", Some(5715)); // stored later, happened before
        decision(&conn, 22, "002", SEED_MS + 10_000, "would_be_case", Some(5715)); // after the seed
        conn.execute_batch(
            "INSERT INTO agent_fold_members VALUES(14,14,'login'),(15,14,'login'),(16,20,'sudo'),(20,20,'sudo');",
        )
        .unwrap();
        let Found::Shown(rows) = nearby_rows(&conn, "002", 20, SEED_MS - 900_000, SEED_MS).unwrap() else { panic!() };
        assert_eq!(rows.from_ms, SEED_MS - 900_000);
        assert_eq!((rows.accepted, rows.failed), (2, 2), "{rows:?}");
        assert_eq!(rows.logins, vec![21, 15, 14, 11]);
        let cases: Vec<(i64, &str)> = rows.cases.iter().map(|c| (c.record, c.rule.as_str())).collect();
        assert_eq!(cases, vec![(15, "5716"), (12, "100766")], "one row per case, nearest first");
        // Not kept, not available.
        assert_eq!(nearby_rows(&conn, "002", 99, SEED_MS - 900_000, SEED_MS).unwrap(), Found::NotKept);
        let bare = Connection::open_in_memory().unwrap();
        assert_eq!(nearby_rows(&bare, "002", 20, SEED_MS - 900_000, SEED_MS).unwrap(), Found::NotAvailable);
    }

    #[test]
    fn rows_looked_at_are_bounded_and_the_window_starts_where_they_do() {
        let conn = evidence();
        // The oldest rows: stored before the bound, inside the window by their record time.
        decision(&conn, 1, "002", SEED_MS - 800_000, "would_be_case", Some(100_766));
        let named = 2 + SCAN_BEFORE;
        let lo = named - SCAN_BEFORE;
        decision(&conn, lo, "009", SEED_MS - 700_000, "routine", None);
        decision(&conn, named, "002", SEED_MS, "would_be_case", Some(5402));
        let Found::Shown(rows) = nearby_rows(&conn, "002", named, SEED_MS - 900_000, SEED_MS).unwrap() else { panic!() };
        // Row `lo` was decided one second after its record time.
        assert_eq!(rows.from_ms, SEED_MS - 700_000 + 1_000);
        assert!(rows.cases.is_empty(), "the row past the bound is not looked at");
    }

    #[test]
    fn network_records_are_counted_by_kind_with_the_remote_ends_bounded() {
        let conn = evidence();
        let at = 1_700_000_000.0;
        let put = |agent: &str, kind: &str, t: f64, orig: &str, resp: &str, remote: Option<&str>| {
            conn.execute(
                "INSERT INTO net_records(agent,kind,at,orig_h,resp_h,remote,record,stored) VALUES(?1,?2,?3,?4,?5,?6,x'7b7d',0)",
                params![agent, kind, t, orig, resp, remote],
            )
            .unwrap();
        };
        for (n, remote) in ["198.51.100.1", "198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"].iter().enumerate() {
            put("002", if n % 2 == 0 { "conn" } else { "dns" }, at - 60.0 * n as f64, "192.0.2.10", remote, Some(remote));
        }
        put("002", "tls", at - 2_000.0, "192.0.2.10", "203.0.113.9", Some("203.0.113.9")); // before the window
        put("002", "tls", at + 10.0, "192.0.2.10", "203.0.113.9", Some("203.0.113.9")); // after the seed
        let rows = net_rows(&conn, &NetKey::Machine("002".into()), at - 900.0, at).unwrap().unwrap();
        assert_eq!(rows.kinds, vec![("conn".into(), 3), ("dns".into(), 2), ("http".into(), 0), ("tls".into(), 0)]);
        assert_eq!(rows.remote, vec!["198.51.100.1".to_owned(), "198.51.100.2".into(), "198.51.100.3".into()]);
        // A machine the sensor keeps nothing of; addresses with no record in the window.
        assert_eq!(net_rows(&conn, &NetKey::Machine("003".into()), at - 900.0, at).unwrap(), None);
        assert_eq!(net_rows(&conn, &NetKey::Addresses(vec!["203.0.113.50".into()]), at - 900.0, at).unwrap(), None);
        // By address: the other end only.
        let rows = net_rows(&conn, &NetKey::Addresses(vec!["198.51.100.1".into()]), at - 900.0, at).unwrap().unwrap();
        assert_eq!(rows.kinds[0], ("conn".into(), 1));
        assert_eq!(rows.kinds[1], ("dns".into(), 1));
        assert_eq!(rows.remote, vec!["192.0.2.10".to_owned()]);
        // No side tables at all.
        assert_eq!(net_rows(&Connection::open_in_memory().unwrap(), &NetKey::Machine("002".into()), at - 900.0, at).unwrap(), None);
    }

    // ------------------------------------------------------------------ through the gatherer

    use crate::review_gather::{CaseRows, Kept, Marked};
    use spud_ai::evidence_v2::{EvidenceV2, Layer, RulesContext};
    use spud_proto::{Map, Value};

    /// Stores that hold what a test gives them for the two layers, and nothing else.
    #[derive(Clone)]
    struct Around {
        nearby: Found<NearbyRows>,
        first: Option<Option<f64>>,
        source_first: Option<i64>,
        net: Option<NetRows>,
        flow: Option<u64>,
    }

    impl Default for Around {
        fn default() -> Self {
            Around { nearby: Found::NotAvailable, first: None, source_first: None, net: None, flow: None }
        }
    }

    impl Stores for Around {
        fn record(&mut self, _: i64) -> Result<Option<(String, Vec<u8>)>> {
            Ok(None)
        }
        fn rules(&mut self, _: &Map, _: crate::closing::RecordFacts) -> Result<Option<RulesContext>> {
            Ok(Some(RulesContext { first_appearance: false, never_close: vec![], would_close: None, actions: "not_decided".into() }))
        }
        fn baseline(&mut self, _: &str, _: i64) -> Result<crate::baseline::Read> {
            Ok(crate::baseline::Read::NotKept)
        }
        fn announced(&mut self, _: i64) -> Result<Option<Marked>> {
            Ok(None)
        }
        fn announcements(&mut self) -> Vec<crate::announce::Entry> {
            Vec::new()
        }
        fn shape(&mut self, _: i64) -> Result<Option<i64>> {
            Ok(None)
        }
        fn history(&mut self, _: &crate::history::Kind<'_>, _: &str) -> Result<crate::history::Read> {
            Ok(crate::history::Read::NotKept)
        }
        fn case_rows(&mut self, _: i64) -> Result<Option<CaseRows>> {
            Ok(None)
        }
        fn nearby(&mut self, _: &str, _: i64, _: i64, _: i64) -> Result<Found<NearbyRows>> {
            Ok(self.nearby.clone())
        }
        fn first_seen(&mut self, _: &str, _: &str) -> Result<Option<Option<f64>>> {
            Ok(self.first)
        }
        fn source_first_seen(&mut self, _: &str, _: &str) -> Result<Option<i64>> {
            Ok(self.source_first)
        }
        fn network(&mut self, _: &NetKey, _: f64, _: f64) -> Result<Option<NetRows>> {
            Ok(self.net.clone())
        }
        fn flow_alerts(&mut self, _: &[String], _: f64, _: f64, _: &str) -> Result<Option<u64>> {
            Ok(self.flow)
        }
    }

    struct NoNames;
    impl spud_ai::registry::AssetNames for NoNames {
        fn enrolled_name(&self, _: &Map) -> Option<String> {
            None
        }
        fn is_flow_observation(&self, _: &Map) -> bool {
            false
        }
    }

    const SEED: i64 = 1_700_000_000;

    /// A sudo case of machine 002 from agent records, its record not kept.
    fn gathered(stores: &mut Around, machines: &crate::live_review::MachineFacts, named: Option<i64>) -> EvidenceV2 {
        let event = spud_proto::strict::parse(
            format!(
                r#"{{"manager_input":"{}","event_id":"evt-{}","signature_id":"5402","source_metadata":{{"agent_id_claim":"002"}},"detector_severity":"low","detector_severity_raw":3,"observed_at":{SEED},"src_ip":"203.0.113.45"}}"#,
                crate::agent_decide::INPUT_NAME,
                "d".repeat(64)
            )
            .as_bytes(),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let kept = Kept { named, facts: crate::closing::RecordFacts::NOT_SUPPLIED };
        crate::review_gather::gather(event.as_object().unwrap(), machines, &NoNames, kept, stores).unwrap()
    }

    fn message(doc: &EvidenceV2, kind: &str) -> Option<serde_json::Value> {
        let items = doc.data().get("items").and_then(Value::as_array).unwrap();
        let item = items.iter().find(|i| i.get("kind").and_then(Value::as_str) == Some(kind))?;
        Some(serde_json::from_str(item.get("message").and_then(Value::as_str).unwrap()).unwrap())
    }

    fn why_of(doc: &EvidenceV2, layer: Layer) -> Option<Why> {
        doc.not_shown().into_iter().find(|n| n.layer == layer).map(|n| n.why)
    }

    fn rows(cases: usize) -> NearbyRows {
        let rules = ["5715", "100766", "5402", "sg-unreadable-line-v1", "5716"];
        NearbyRows {
            from_ms: SEED * 1000 - 900_000,
            accepted: 1,
            failed: 30,
            logins: vec![3, 4],
            // Nearest the seed first.
            cases: (0..cases)
                .map(|k| NearRow {
                    record: 7 + k as i64,
                    observed_ms: SEED * 1000 - 30_000 - 60_000 * k as i64,
                    decided: (SEED - 20 - 60 * k as i64) as f64,
                    rule: rules[k % rules.len()].to_owned(),
                })
                .collect(),
        }
    }

    fn full() -> Around {
        Around {
            nearby: Found::Shown(rows(2)),
            first: Some(None),
            source_first: None,
            net: Some(NetRows {
                kinds: vec![("conn".into(), 214), ("dns".into(), 38), ("http".into(), 0), ("tls".into(), 51)],
                remote: vec!["203.0.113.45".into(), "198.51.100.80".into()],
                ..NetRows::default()
            }),
            flow: Some(2),
        }
    }

    #[test]
    fn both_layers_are_shown_from_the_stores_and_the_document_is_the_same_each_time() {
        let machines = crate::live_review::MachineFacts::default().with_flow("002", "192.0.2.10".parse().ok());
        let mut stores = full();
        let doc = gathered(&mut stores, &machines, Some(5));
        assert_eq!((why_of(&doc, Layer::NearbyContext), why_of(&doc, Layer::NetworkContext)), (None, None));
        let n = message(&doc, "nearby_context").unwrap();
        assert_eq!(n["window"], "-15m..+0s");
        assert_eq!(n["logins"], serde_json::json!({"accepted": 1, "failed": 30, "sources": []}), "no login record kept: no sources");
        let cases = n["other_cases"].as_array().unwrap();
        assert_eq!(cases.len(), 2);
        // Oldest first; the record is not kept, so only what the decision row says.
        assert_eq!(cases[0], serde_json::json!({"at": "-1m30s", "first_appearance": true, "rule": "100766",
            "says": crate::review_gather::rule_facts("100766", 0).says, "what": {}}));
        assert_eq!(cases[1]["rule"], "5715");
        assert_eq!(cases[1]["says"], "Someone logged in successfully over SSH.");
        let w = message(&doc, "network_context").unwrap();
        assert_eq!(w, serde_json::json!({"window": "-15m..+0s",
            "records": {"conn": 214, "dns": 38, "flow_alerts": 2, "http": 0, "tls": 51},
            "top_remote": ["203.0.113.45", "198.51.100.80"]}));
        // The same stores, the same document.
        let again = gathered(&mut stores, &machines, Some(5));
        assert_eq!(doc.fingerprint(), again.fingerprint());
        assert_eq!(EvidenceV2::from_value(doc.data()).unwrap().fingerprint(), doc.fingerprint());
        // First appearance: the first case of the rule was decided well before this one.
        stores.first = Some(Some((SEED - 10_000) as f64));
        let n = message(&gathered(&mut stores, &machines, Some(5)), "nearby_context").unwrap();
        assert!(n["other_cases"].as_array().unwrap().iter().all(|c| c["first_appearance"] == false), "{n}");
        // Only the flow input: its count alone.
        stores.net = None;
        stores.flow = Some(0);
        let w = message(&gathered(&mut stores, &machines, Some(5)), "network_context").unwrap();
        assert_eq!(w, serde_json::json!({"window": "-15m..+0s", "records": {"flow_alerts": 0}, "top_remote": []}));
    }

    #[test]
    fn a_layer_with_nothing_to_show_is_named_with_its_true_reason() {
        let plain = crate::live_review::MachineFacts::default();
        let flow = crate::live_review::MachineFacts::default().with_flow("002", None);
        // No decisions kept, no sensor, no flow input: not available (a site without either
        // input, as before this build).
        let doc = gathered(&mut Around::default(), &plain, Some(5));
        assert_eq!(why_of(&doc, Layer::NearbyContext), Some(Why::NotAvailable));
        assert_eq!(why_of(&doc, Layer::NetworkContext), Some(Why::NotAvailable));
        assert!(message(&doc, "nearby_context").is_none() && message(&doc, "network_context").is_none());
        // The naming record's decision is gone, or the case has no naming record: not kept.
        let mut gone = Around { nearby: Found::NotKept, ..Around::default() };
        assert_eq!(why_of(&gathered(&mut gone, &plain, Some(5)), Layer::NearbyContext), Some(Why::NotKept));
        assert_eq!(why_of(&gathered(&mut full(), &plain, None), Layer::NearbyContext), Some(Why::NotKept));
        // Only the flow input applies, and its history no longer reaches back: not kept.
        let doc = gathered(&mut Around { flow: None, ..Around::default() }, &flow, Some(5));
        assert_eq!(why_of(&doc, Layer::NetworkContext), Some(Why::NotKept));
        // Shown but empty: zero counts, nothing listed.
        let mut empty = Around { nearby: Found::Shown(NearbyRows { from_ms: SEED * 1000 - 900_000, ..NearbyRows::default() }), ..Around::default() };
        let n = message(&gathered(&mut empty, &plain, Some(5)), "nearby_context").unwrap();
        assert_eq!(n, serde_json::json!({"window": "-15m..+0s", "logins": {"accepted": 0, "failed": 0, "sources": []}}));
        // The rows looked at began later than the window: the window says so.
        let mut busy = Around { nearby: Found::Shown(NearbyRows { from_ms: SEED * 1000 - 425_500, ..NearbyRows::default() }), ..Around::default() };
        let n = message(&gathered(&mut busy, &plain, Some(5)), "nearby_context").unwrap();
        assert_eq!(n["window"], "-7m6s..+0s");
    }

    #[test]
    fn many_other_cases_are_bounded_and_a_short_budget_leaves_the_layers_out_in_the_design_s_order() {
        let machines = crate::live_review::MachineFacts::default().with_flow("002", None);
        let mut stores = Around { nearby: Found::Shown(rows(CASES_LISTED)), ..full() };
        let doc = gathered(&mut stores, &machines, Some(5));
        let n = message(&doc, "nearby_context").unwrap();
        assert_eq!(n["other_cases"].as_array().unwrap().len(), CASES_LISTED);
        let estimate = spud_ai::budget::CHAR_ESTIMATE;
        let guard = spud_ai::budget::PromptGuard::new(&estimate, spud_ai::budget::TokenBudget::default());
        let fitted = spud_ai::evidence_v2::fit(&doc, &guard).unwrap();
        assert!(fitted.dropped.is_empty(), "{:?}", fitted.dropped);
        // The library's order since its budget change (35f4a2f): nearby cases before nearby
        // logins, trusted context last.
        let order = [Layer::NetworkContext, Layer::NearbyCases, Layer::NearbyContext];
        let mut seen = Vec::new();
        let mut over = false;
        for context in (1_000_u32..=4_096).rev() {
            let budget = spud_ai::budget::TokenBudget { context_tokens: context, ..spud_ai::budget::TokenBudget::default() };
            let guard = spud_ai::budget::PromptGuard::new(&estimate, budget);
            match spud_ai::evidence_v2::fit(&doc, &guard) {
                Ok(f) => {
                    assert_eq!(f.dropped.as_slice(), order.get(..f.dropped.len()).unwrap(), "at {context}");
                    let why = |layer: Layer| f.evidence.not_shown().into_iter().find(|n| n.layer == layer).map(|n| n.why);
                    for layer in &f.dropped {
                        // A part of the item is named by the item once the item itself is left out.
                        let part = *layer == Layer::NearbyCases && why(Layer::NearbyContext) == Some(Why::Budget);
                        assert!(why(*layer) == Some(Why::Budget) || part, "{layer:?} at {context}");
                    }
                    if f.dropped.len() > seen.len() {
                        seen.clone_from(&f.dropped);
                    }
                }
                Err(e) => {
                    assert_eq!(e.code(), "evidence_over_budget");
                    over = true;
                    break;
                }
            }
        }
        assert_eq!(seen, order, "every step was taken");
        assert!(over, "below that there is no call");
    }

    #[test]
    fn net_rows_computes_prior_24h_p95_baseline_and_spike_without_self_contamination() {
        let conn = evidence();
        let until = SEED as f64;
        let from = until - BEFORE_SECONDS as f64;
        // Insert 6 prior 15-min buckets with ~5 conn each (all strictly before `from`).
        for b in 1..=6 {
            let at = from - (b as f64) * 1800.0;
            for _ in 0..5 {
                conn.execute(
                    "INSERT INTO net_records(agent,kind,at,orig_h,resp_h,remote,record,stored) VALUES('002','conn',?1,'192.0.2.10','203.0.113.9','203.0.113.9',x'7b7d',0)",
                    params![at],
                )
                .unwrap();
            }
        }
        // Current 15-min window has 45 conn (> max(5*3=15, 5+25=30)) -> spike!
        for k in 0..45 {
            conn.execute(
                "INSERT INTO net_records(agent,kind,at,orig_h,resp_h,remote,record,stored) VALUES('002','conn',?1,'192.0.2.10','198.51.100.7','198.51.100.7',x'7b7d',0)",
                params![from + 10.0 + k as f64],
            )
            .unwrap();
        }
        let found = net_rows(&conn, &NetKey::Machine("002".into()), from, until).unwrap().unwrap();
        assert_eq!(found.baseline_conn_p95, Some(5));
        assert_eq!(found.above_baseline, Some(true));
        assert_eq!(found.all_remotes, vec!["198.51.100.7".to_owned()]);
    }

    #[test]
    fn same_source_other_machines_counts_distinct_other_assets_in_window() {
        let queue = Connection::open_in_memory().unwrap();
        queue
            .execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY, created REAL, body TEXT);")
            .unwrap();
        let until = SEED as f64;
        let from = until - BEFORE_SECONDS as f64;
        let put = |id: &str, asset: &str, ip: &str, at: f64| {
            let body = format!(
                r#"{{"source_metadata":{{"agent_id_claim":"{asset}"}},"src_ip":"{ip}","observed_at":{at}}}"#
            );
            queue.execute("INSERT INTO events(id,created,body) VALUES(?1,?2,?3)", params![id, at, body]).unwrap();
        };
        put("e1", "002", "203.0.113.45", until - 60.0); // same machine: excluded
        put("e2", "003", "203.0.113.45", until - 120.0); // other machine #1
        put("e3", "003", "203.0.113.45", until - 100.0); // duplicate other machine #1
        put("e4", "004", "203.0.113.45", until - 30.0); // other machine #2
        put("e5", "005", "203.0.113.45", from - 10.0); // before window: excluded
        put("e6", "006", "198.51.100.9", until - 20.0); // different IP: excluded
        assert_eq!(
            same_source_other_machines(&queue, "002", "203.0.113.45", from, until).unwrap(),
            Some(2)
        );
    }
}
