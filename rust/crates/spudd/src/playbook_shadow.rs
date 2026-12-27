//! Playbooks in shadow: for each case the manager ends, which playbook ([`crate::playbook`])
//! matched, each check's answer and the outcome it *would* have, with its reason in plain words,
//! recorded beside the case's real end. Counts per playbook and outcome go into `health.json`
//! (`playbooks`) and the daily brief and message. Nothing here changes how a case ends, what is
//! published or what a model is asked; a proposed action is a name, never carried out.
//!
//! **When.** At the same two points the closing step decides ([`crate::closing`]), in the same
//! transaction, after the closing step's own decision: a queue case in the transaction that
//! finishes it (the no-model finish, the reviewer's finish, the wait-budget expiry), a would-be
//! case from sensor records when it is made. Under the pressure pause nothing is decided
//! (`skipped_paused`). A case of an input the playbooks do not know, or that no entry
//! recognises, is unchanged: only the day count `unmatched` is kept for it.
//!
//! **A playbook step never stops the case's own change.** It runs in a savepoint of its own; an
//! error rolls back only that savepoint and is counted (`errors`, `last_error`); the case is
//! finished (or the batch committed) as before.
//!
//! **What a sensor record says** that the case's event does not keep ([`crate::playbook::Details`]:
//! file change, unit file name, CVE) is taken from the projected record when the case is made: a
//! would-be case has its record at hand; a case to be admitted reads the stored case body and
//! writes the details beside its record facts (`manager_case_facts.playbook`),
//! read at its end. A lost row only makes the checks that need it answer `unknown`.
//!
//! **Tables** (hot queue, additive; an older build ignores them and the column):
//! - `manager_playbook_outcomes`: one row per case (its id is the key), at most
//!   [`MAX_OUTCOME_ROWS`], the oldest evicted first (counted as `playbook_outcomes` in
//!   `hot_queue.evicted`). Codes, the answers as `check=answer:reason;...`
//!   ([`crate::playbook::answers_text`], at most six), the reason in plain words (at most
//!   [`crate::playbook::MAX_REASON_BYTES`]), the real end and the closing step's would-close
//!   class.
//! - `manager_playbook_repeats`: one row per case and repeat key an entry counts (16 hex digits
//!   of the digest of playbook, kind and key; the same of the case id; the time), at most
//!   [`MAX_REPEAT_ROWS`], the oldest by time evicted first (counted as `playbook_repeats`), and
//!   rows older than two of the longest windows dropped in upkeep. `manager_playbook_state` keeps
//!   when counting began and the newest time evicted or dropped, so `repeats_within` answers
//!   `unknown` rather than "no" when its window reaches past either.
//! - `manager_playbook_days`: day counts by name, [`KEEP_DAYS`] days.
//!
//! **After a crash.** The outcome row is unique per case and written in the case's own
//! transaction with its day counts, so a case decided again records and counts nothing twice.
//! Only `unmatched` (no row) can count one deciding batch twice when the process stops between
//! the closing transaction and the batch's own commit, as the closing step's day counts can.
use crate::playbook::{self as pb, Answer, Case, Catalogue, Details, Kept, Outcome, RepeatKey, SiteFacts};
use crate::{Result, runtime::Manager, site::SiteConfig};
use serde_json::{Value as Json, json};
use spud_proto::{Map, Value, types::Timestamp};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

/// Outcome rows kept (a few days of cases; the day counts are kept longer).
pub const MAX_OUTCOME_ROWS: i64 = 4_096;
/// Repeat rows kept.
pub const MAX_REPEAT_ROWS: i64 = 16_384;
/// Proposal rows kept (one per machine and evidence day, or per service and hour, at most).
pub const MAX_PROPOSAL_ROWS: i64 = 2_048;
/// Days of day counts kept (the closing step's floor).
pub const KEEP_DAYS: i64 = crate::closing::KEEP_DAYS;
/// Longest real end kept.
pub const MAX_REAL_END_CHARS: usize = 48;
/// Sign-in sources noted (`manager_playbook_seen`, [`pb::login_seen_key`]); past it the least
/// recently seen go first, so a source not seen for long is new again (listed, never closed).
pub const MAX_SEEN_ROWS: i64 = 4_096;

/// This module's tables in the hot queue.
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_playbook_outcomes(case_id TEXT PRIMARY KEY, \
     at REAL NOT NULL, day INTEGER NOT NULL, playbook TEXT NOT NULL, version INTEGER NOT NULL, outcome TEXT NOT NULL, \
     never_excused TEXT, proposed TEXT, checks TEXT NOT NULL, reason TEXT NOT NULL, would_be INTEGER NOT NULL, \
     real_end TEXT NOT NULL, closing TEXT);\
     CREATE TABLE IF NOT EXISTS manager_playbook_repeats(key TEXT NOT NULL, case_key TEXT NOT NULL, at REAL NOT NULL, \
     PRIMARY KEY(key,case_key));\
     CREATE INDEX IF NOT EXISTS manager_playbook_repeats_at ON manager_playbook_repeats(at);\
     CREATE TABLE IF NOT EXISTS manager_playbook_days(day INTEGER NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL, \
     PRIMARY KEY(day,name));\
     CREATE TABLE IF NOT EXISTS manager_playbook_state(name TEXT PRIMARY KEY, value REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_playbook_proposals(key TEXT PRIMARY KEY, case_id TEXT NOT NULL, \
     kind TEXT NOT NULL, at REAL NOT NULL, day INTEGER NOT NULL, playbook TEXT, target TEXT NOT NULL, before REAL, \
     approval TEXT NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_playbook_seen(key TEXT PRIMARY KEY, first_case TEXT NOT NULL, \
     first_at REAL NOT NULL, last_at REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_playbook_seen_last ON manager_playbook_seen(last_at);";

#[derive(Clone, Debug, Default)]
struct Stats {
    errors: u64,
    last_error: Option<&'static str>,
    skipped_paused: u64,
}

/// What the playbook step holds between calls; kept in the closing step's shared state.
pub(crate) struct Step {
    catalogue: Catalogue,
    machines: BTreeSet<String>,
    inside: pb::Inside,
    /// The file inputs `input_fresh` asks about: their path and freshness limit.
    inputs: Vec<(pb::Source, std::path::PathBuf, Option<u64>)>,
    stats: Stats,
    /// The owner's fact sheet (`[owner_facts]`).
    owner: crate::owner_facts::OwnerFacts,
    /// The owner's away note ([`crate::announce_away`]), read again when it changed, from the
    /// state directory once the live loop names it.
    away: crate::announce_away::Notes,
    state: Option<std::path::PathBuf>,
    /// The agent ids the site marks protected (`[feeds.agents.devices] protected = true`).
    protected: BTreeSet<String>,
    /// Optional `spud-flowd` conversation summary path (`[feeds.flow_summary]`), read-only.
    flow_summary: Option<std::path::PathBuf>,
    /// Offline IP geolocation/ASN tables (`[geoip]`) for `Outcome::Now` Threat Alert Summaries.
    geoip: std::sync::Arc<crate::site::GeoIp>,
    /// Optional `[unifi_block]` config (dry-run receipt recording on external gateway escalations).
    unifi_block: Option<(crate::unifi_block::UnifiBlockConfig, u32)>,
}

impl Step {
    /// The step for `site`, fresh.
    pub(crate) fn for_site(site: &SiteConfig) -> Self {
        let mut machines: BTreeSet<String> = site.host_ids().iter().cloned().collect();
        if let Some(agents) = &site.feeds().agents {
            machines.extend(agents.devices.values().map(|d| d.agent_id.clone()));
        }
        let feeds = site.feeds();
        let inputs = [
            feeds.unifi.as_ref().map(|i| (pb::Source::Gateway, i.path.clone(), i.stale_after_seconds)),
            feeds.truenas.as_ref().map(|i| (pb::Source::Storage, i.path.clone(), i.stale_after_seconds)),
            feeds.flow.as_ref().map(|i| (pb::Source::Flow, i.path.clone(), i.stale_after_seconds)),
        ]
        .into_iter()
        .flatten()
        .chain(crate::record_feeds::playbook_inputs(feeds))
        .collect();
        Step {
            catalogue: site.playbooks().clone(),
            machines,
            inside: pb::Inside::of(site),
            inputs,
            stats: Stats::default(),
            owner: site.owner_facts().clone(),
            away: crate::announce_away::Notes::default(),
            state: None,
            protected: site
                .feeds()
                .agents
                .as_ref()
                .map(|a| a.devices.values().filter(|d| d.protected).map(|d| d.agent_id.clone()).collect())
                .unwrap_or_default(),
            flow_summary: feeds.flow_summary.as_ref().map(|f| f.path.clone()),
            geoip: site.geoip(),
            unifi_block: site.unifi_block().map(|(c, ttl)| (c.clone(), ttl)),
        }
    }

    /// Read the owner's away note from `state` from now on.
    pub(crate) fn watch_away(&mut self, state: &std::path::Path) {
        self.state = Some(state.to_owned());
        self.away.refresh(state);
    }

    /// Whether the owner is away at `now` (the note read again if it changed). Without a state
    /// directory: not away.
    fn away_now(&mut self, now: f64) -> (Answer, &'static str) {
        match &self.state {
            Some(state) => {
                self.away.refresh(state);
                self.away.away(now)
            }
            None => pb::NOT_AWAY,
        }
    }

    pub(crate) fn on(&self) -> bool {
        self.catalogue.on
    }

    pub(crate) fn skip_paused(&mut self, n: u64) {
        self.stats.skipped_paused = self.stats.skipped_paused.saturating_add(n);
    }
}

fn day_of(now: Timestamp) -> i64 {
    spud_cases::autoclose::ledger::day_of(now.as_secs_floor())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0))?)
}

/// Create the tables and note when counting began. In the closing step's open transaction.
pub(crate) fn open(conn: &Connection, now: Timestamp) -> Result<()> {
    conn.execute_batch(SCHEMA)?;
    conn.execute_batch(crate::escalation_alert::SCHEMA)?;
    conn.execute("INSERT OR IGNORE INTO manager_playbook_state(name,value) VALUES('kept_since',?1)", [now.as_f64()])?;
    conn.execute("INSERT OR IGNORE INTO manager_playbook_state(name,value) VALUES('evicted_through',0)", [])?;
    Ok(())
}

fn bump(conn: &Connection, day: i64, name: &str, by: u64) -> Result<()> {
    if by > 0 {
        conn.execute(
            "INSERT INTO manager_playbook_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(by).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

fn state(conn: &Connection, name: &str) -> Result<f64> {
    Ok(conn
        .query_row("SELECT value FROM manager_playbook_state WHERE name=?1", [name], |r| r.get::<_, f64>(0))
        .optional()?
        .unwrap_or(0.0))
}

fn raise_evicted_through(conn: &Connection, at: f64) -> Result<()> {
    conn.execute(
        "INSERT INTO manager_playbook_state(name,value) VALUES('evicted_through',?1) \
         ON CONFLICT(name) DO UPDATE SET value=max(value,excluded.value)",
        [at],
    )?;
    Ok(())
}

/// The details kept with an open case from sensor records (`manager_case_facts.playbook`), if
/// any. Read before the closing step takes the row.
pub(crate) fn kept_details(conn: &Connection, case_id: &str) -> Result<Option<Details>> {
    let column: bool =
        conn.query_row("SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='playbook'", [], |r| r.get(0))?;
    if !column {
        return Ok(None);
    }
    let text: Option<String> = conn
        .query_row("SELECT playbook FROM manager_case_facts WHERE case_id=?1", [case_id], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .flatten();
    Ok(text.and_then(|t| Details::from_text(&t)))
}

/// The checks' view of the hot queue.
struct Queue<'c> {
    conn: &'c Connection,
    flow_summary: Option<&'c std::path::Path>,
    last_flow_obs: Option<crate::flow_reply::FlowPairObservation>,
}

impl pb::Store for Queue<'_> {
    fn first_appearance(&mut self, case: &Case<'_>) -> Result<Answer> {
        let Some(machine) = case.machine else { return Ok(Answer::Unknown) };
        let mut first = Answer::No;
        for rule in case.rule.into_iter().chain(case.members.iter().copied()) {
            let row: Option<String> = self
                .conn
                .query_row("SELECT first_case FROM manager_first_seen WHERE asset=?1 AND rule=?2", params![machine, rule], |r| {
                    r.get(0)
                })
                .optional()?;
            if row.is_none_or(|f| f == case.id) {
                first = Answer::Yes;
            }
        }
        Ok(first)
    }

    fn repeats(&mut self, playbook: &str, by: RepeatKey, key: &str, at: f64, window_seconds: u32) -> Result<(u64, bool)> {
        let w = f64::from(window_seconds);
        let n: i64 = self.conn.query_row(
            "SELECT count(*) FROM manager_playbook_repeats WHERE key=?1 AND at>=?2 AND at<=?3",
            params![short_key(&[playbook, by.as_str(), key]), at - w, at + w],
            |r| r.get(0),
        )?;
        let complete = state(self.conn, "kept_since")? <= at - w && state(self.conn, "evicted_through")? < at - w;
        Ok((u64::try_from(n).unwrap_or(0), complete))
    }

    fn seen_before(&mut self, key: &str, case_id: &str) -> Result<Answer> {
        let first: Option<String> = self
            .conn
            .query_row("SELECT first_case FROM manager_playbook_seen WHERE key=?1", [short_key(&[key])], |r| r.get(0))
            .optional()?;
        Ok(match first {
            Some(first) if first != short_key(&[case_id]) => Answer::Yes,
            _ => Answer::No,
        })
    }

    fn flow_pair_window(
        &mut self,
        src: std::net::IpAddr,
        dst: std::net::IpAddr,
        at: f64,
        window_seconds: u32,
    ) -> Result<Option<crate::flow_reply::FlowPairObservation>> {
        let found = match self.flow_summary {
            Some(path) => crate::flow_reply::inspect_pair_window(path, src, dst, at, window_seconds)?,
            None => None,
        };
        if let Some(obs) = found {
            self.last_flow_obs = Some(obs);
        }
        Ok(found)
    }
}

/// Note a sign-in's source under its key before the checks ask: the first case keeps the row,
/// later ones move its last time. Bounded: past [`MAX_SEEN_ROWS`] the least recently seen go,
/// counted as `playbook_seen`.
fn note_seen(conn: &Connection, entry: &pb::Entry, case: &Case<'_>, now: Timestamp) -> Result<()> {
    let asks = entry.checks().iter().any(|c| matches!(c, pb::Check::LoginSourceSeen | pb::Check::NewLoginSourceWhileAway));
    let Some(key) = asks.then(|| pb::login_seen_key(case)).flatten() else { return Ok(()) };
    let at = case.at.unwrap_or(now.as_f64());
    conn.execute(
        "INSERT INTO manager_playbook_seen(key,first_case,first_at,last_at) VALUES(?1,?2,?3,?3) \
         ON CONFLICT(key) DO UPDATE SET last_at=max(last_at,excluded.last_at)",
        params![short_key(&[&key]), short_key(&[case.id]), at],
    )?;
    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_playbook_seen", [], |r| r.get(0))?;
    if rows > MAX_SEEN_ROWS {
        let n = conn.execute(
            "DELETE FROM manager_playbook_seen WHERE rowid IN (SELECT rowid FROM manager_playbook_seen \
             ORDER BY last_at, rowid LIMIT ?1)",
            [rows - MAX_SEEN_ROWS],
        )?;
        crate::queue_budget::count_evicted(conn, "playbook_seen", n as u64)?;
    }
    Ok(())
}

/// A short digest (16 hex digits) of `parts`, joined by line breaks: what a repeat row keeps of
/// its key and its case, so that a row stays a few dozen bytes whatever the key is.
fn short_key(parts: &[&str]) -> String {
    let hex = spud_proto::digest::sha256_hex(parts.join("\n").as_bytes());
    hex.as_str().get(..16).unwrap_or_default().to_owned()
}

/// Note this case under every repeat key its entry counts, bounded: past [`MAX_REPEAT_ROWS`]
/// the oldest by time go, counted, and the newest time gone is kept.
fn note_repeats(conn: &Connection, entry: &pb::Entry, case: &Case<'_>) -> Result<()> {
    let Some(at) = case.at else { return Ok(()) };
    let kinds: BTreeSet<RepeatKey> = entry.checks().into_iter().filter_map(|c| c.repeat_key().map(|(k, _)| k)).collect();
    for by in kinds {
        if let Some(key) = case.repeat_key(by) {
            conn.execute(
                "INSERT OR IGNORE INTO manager_playbook_repeats(key,case_key,at) VALUES(?1,?2,?3)",
                params![short_key(&[&entry.id, by.as_str(), &key]), short_key(&[case.id]), at],
            )?;
        }
    }
    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_playbook_repeats", [], |r| r.get(0))?;
    if rows > MAX_REPEAT_ROWS {
        let over = rows - MAX_REPEAT_ROWS;
        let newest_gone: Option<f64> = conn.query_row(
            "SELECT max(at) FROM (SELECT at FROM manager_playbook_repeats ORDER BY at, rowid LIMIT ?1)",
            [over],
            |r| r.get(0),
        )?;
        let n = conn.execute(
            "DELETE FROM manager_playbook_repeats WHERE rowid IN (SELECT rowid FROM manager_playbook_repeats \
             ORDER BY at, rowid LIMIT ?1)",
            [over],
        )?;
        if let Some(at) = newest_gone {
            raise_evicted_through(conn, at)?;
        }
        crate::queue_budget::count_evicted(conn, "playbook_repeats", n as u64)?;
    }
    Ok(())
}

/// Record one proposal under `key` (the parts it is folded by), at most once: a second proposal
/// with the same key is counted as folded (`proposals_folded:<kind>`), the first as
/// `proposed:<kind>`. Bounded: past [`MAX_PROPOSAL_ROWS`] the oldest go, counted as
/// `playbook_proposals`.
fn note_proposal(conn: &Connection, p: &pb::Proposal, key: &[&str], case_id: &str, playbook: Option<&str>, now: Timestamp) -> Result<()> {
    let today = day_of(now);
    let n = conn.execute(
        "INSERT OR IGNORE INTO manager_playbook_proposals(key,case_id,kind,at,day,playbook,target,before,approval) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![short_key(key), case_id, p.kind, now.as_f64(), today, playbook, p.target, p.before, p.approval],
    )?;
    if n == 0 {
        return bump(conn, today, &format!("proposals_folded:{}", p.kind), 1);
    }
    let last = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(conn, "manager_playbook_proposals", "playbook_proposals", last, MAX_PROPOSAL_ROWS)?;
    bump(conn, today, &format!("proposed:{}", p.kind), 1)
}

/// At a case's start (the admission hook for a queue case, the deciding batch for a would-be
/// case), in `conn`'s transaction, in a savepoint of its own: on a machine the site marks
/// protected, propose marking its latest backups from before the evidence as protected. One per
/// machine and evidence day; the rest are counted as folded. Never fails: an error is counted.
pub(crate) fn on_start(conn: &Connection, step: &mut Step, event: &Map, now: Timestamp) {
    if !step.catalogue.on || step.protected.is_empty() {
        return;
    }
    if conn.execute_batch("SAVEPOINT playbook_start").is_err() {
        step.stats.errors = step.stats.errors.saturating_add(1);
        step.stats.last_error = Some("playbook_savepoint");
        return;
    }
    let done = (|| -> Result<()> {
        let Some(case) = Case::of(event, &step.inside, Kept::NotAgent, None, now.as_f64()) else { return Ok(()) };
        let Some(p) = pb::start_proposal(&case, &step.protected, &step.catalogue, now.as_f64()) else { return Ok(()) };
        let day = brief_day(p.before.unwrap_or(now.as_f64())).to_string();
        note_proposal(conn, &p, &[p.kind, &p.target, &day], case.id, None, now)
    })();
    match done {
        Ok(()) => {
            if conn.execute_batch("RELEASE playbook_start").is_err() {
                let _ = conn.execute_batch("ROLLBACK TO playbook_start; RELEASE playbook_start");
                step.stats.errors = step.stats.errors.saturating_add(1);
                step.stats.last_error = Some("playbook_release");
            }
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK TO playbook_start; RELEASE playbook_start");
            step.stats.errors = step.stats.errors.saturating_add(1);
            step.stats.last_error = Some(error.code());
        }
    }
}

fn brief_day(at: f64) -> i64 {
    crate::brief_days::day_of(at)
}

/// How a case ended, as recorded beside its playbook outcome.
pub(crate) struct Ending {
    pub kept: Kept,
    pub details: Option<Details>,
    pub would_be: bool,
    /// The real end: the result's status and reason codes, or `would_be`.
    pub real_end: String,
}

/// The real end of a finished case from its result: `status/reason`, codes only.
pub(crate) fn real_end(result: &Map) -> String {
    let code = |k: &str| {
        result.get(k).and_then(Value::as_str).filter(|s| {
            (1..=24).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
    };
    let end = match (code("status"), code("reason")) {
        (Some(s), Some(r)) => format!("{s}/{r}"),
        (Some(s), None) => s.to_owned(),
        _ => "ended".to_owned(),
    };
    end.chars().take(MAX_REAL_END_CHARS).collect()
}

/// The playbook step at a case's end, in `conn`'s transaction, in a savepoint of its own. Never
/// fails: an error is counted.
pub(crate) fn on_end(conn: &Connection, step: &mut Step, event: &Map, ending: Ending, now: Timestamp) {
    if !step.catalogue.on {
        return;
    }
    let away = step.away_now(now.as_f64());
    if conn.execute_batch("SAVEPOINT playbook").is_err() {
        step.stats.errors = step.stats.errors.saturating_add(1);
        step.stats.last_error = Some("playbook_savepoint");
        return;
    }
    match record(conn, step, event, ending, away, now) {
        Ok(()) => {
            if conn.execute_batch("RELEASE playbook").is_err() {
                let _ = conn.execute_batch("ROLLBACK TO playbook; RELEASE playbook");
                step.stats.errors = step.stats.errors.saturating_add(1);
                step.stats.last_error = Some("playbook_release");
            }
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK TO playbook; RELEASE playbook");
            step.stats.errors = step.stats.errors.saturating_add(1);
            step.stats.last_error = Some(error.code());
        }
    }
}

fn record(conn: &Connection, step: &Step, event: &Map, ending: Ending, away: (Answer, &'static str), now: Timestamp) -> Result<()> {
    let today = day_of(now);
    let Some(case) = Case::of(event, &step.inside, ending.kept, ending.details, now.as_f64()) else {
        return bump(conn, today, "unmatched", 1);
    };
    let Some(entry) = step.catalogue.find(&case) else { return bump(conn, today, "unmatched", 1) };
    let done: bool =
        conn.query_row("SELECT count(*)>0 FROM manager_playbook_outcomes WHERE case_id=?1", [case.id], |r| r.get(0))?;
    if done {
        return Ok(());
    }
    note_repeats(conn, entry, &case)?;
    note_seen(conn, entry, &case, now)?;
    // Freshness of the case's own input only, read now (one file status at most).
    let fresh = step
        .inputs
        .iter()
        .filter(|(source, _, _)| *source == case.source)
        .map(|(source, path, limit)| {
            let (answer, why) = pb::input_freshness(path, *limit, now.as_f64());
            (*source, answer, why)
        })
        .collect();
    let site = SiteFacts { machines: &step.machines, fresh, away, owner: &step.owner };
    let mut queue = Queue { conn, flow_summary: step.flow_summary.as_deref(), last_flow_obs: None };
    let verdict = pb::evaluate(entry, &case, &step.catalogue, &site, &mut queue);
    let last_flow_obs = queue.last_flow_obs;
    let checks = pb::answers_text(&verdict.answers);
    // The closing step's own decision, made just before in this transaction (shadow).
    let closing: Option<String> = conn
        .query_row(
            "SELECT class FROM closings.auto_outcomes WHERE case_id=?1 AND outcome='would_close' ORDER BY seq DESC LIMIT 1",
            [case.id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    conn.execute(
        "INSERT INTO manager_playbook_outcomes(case_id,at,day,playbook,version,outcome,never_excused,proposed,checks,reason,\
         would_be,real_end,closing) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            case.id,
            now.as_f64(),
            today,
            verdict.playbook,
            verdict.version,
            verdict.outcome.as_str(),
            verdict.never_excused,
            verdict.proposed,
            checks,
            verdict.reason,
            ending.would_be,
            ending.real_end,
            closing,
        ],
    )?;
    let last = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(conn, "manager_playbook_outcomes", "playbook_outcomes", last, MAX_OUTCOME_ROWS)?;
    let outcome = verdict.outcome.as_str();
    bump(conn, today, "matched", 1)?;
    bump(conn, today, &format!("outcome:{outcome}"), 1)?;
    bump(conn, today, &format!("pb:{}:{outcome}", verdict.playbook), 1)?;
    if let Some(kind) = verdict.never_excused {
        bump(conn, today, &format!("never:{kind}"), 1)?;
    }
    bump(conn, today, "capped", u64::from(verdict.capped))?;
    bump(conn, today, "escalated", u64::from(verdict.escalated.is_some()))?;
    if let Some(verb) = &verdict.proposed {
        bump(conn, today, &format!("proposed:{verb}"), 1)?;
    }
    if closing.is_some() {
        bump(conn, today, &format!("closing_would_close:{outcome}"), 1)?;
    }
    // An edge play told now about the declared game service: propose pausing its forward, one
    // per service and hour.
    let edge_prop = pb::edge_proposal(entry, &case, verdict.outcome, &step.catalogue);
    if let Some(p) = &edge_prop {
        let hour = (now.as_f64() / 3_600.0).floor().to_string();
        note_proposal(conn, p, &[p.kind, &p.target, &hour], case.id, Some(&verdict.playbook), now)?;
    }
    if verdict.outcome == Outcome::Now
        && let Some(esc) = crate::escalation_alert::build_escalation(crate::escalation_alert::EscalationInput {
            case: &case,
            verdict: &verdict,
            event,
            flow_obs: last_flow_obs,
            geoip: &step.geoip,
            proposed_action: edge_prop.as_ref().map(|p| p.kind.to_owned()),
            day: today,
            now,
        })
        && crate::escalation_alert::record_escalation(conn, &esc)?
    {
        bump(conn, today, "escalation_alerts", 1)?;
    }
    if verdict.outcome == Outcome::Now
        && case.source == pb::Source::Gateway
        && let Some(src_ip) = case.src
        && let Some((ub_cfg, ttl_secs)) = &step.unifi_block
        && ub_cfg.mode == crate::unifi_block::ExecutionMode::DryRun
    {
        let reason_code: String = format!("pb_{}", verdict.playbook)
            .chars()
            .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-') { c } else { '_' })
            .take(64)
            .collect();
        let req = crate::unifi_block::ExternalTargetRequest {
            target: src_ip.to_string(),
            ttl_secs: *ttl_secs,
            reason_code,
        };
        match crate::unifi_block::plan_dry_run_block(ub_cfg, &req, now.as_secs_floor()) {
            Ok(rcpt) => {
                if crate::unifi_block::record_dry_run_receipt(
                    conn,
                    case.id,
                    &verdict.playbook,
                    &rcpt,
                    now.as_f64(),
                    today,
                )? {
                    bump(conn, today, "unifi_block_dry_run", 1)?;
                }
            }
            Err(_) => {
                bump(conn, today, "unifi_block_refused", 1)?;
            }
        }
    }
    let unknown: BTreeSet<&str> =
        verdict.answers.iter().filter(|a| a.answer == Answer::Unknown).map(|a| a.check.code()).collect();
    for code in unknown {
        bump(conn, today, &format!("unknown:{code}"), 1)?;
    }
    Ok(())
}

/// Once a day, in the closing step's upkeep transaction: drop day counts older than
/// [`KEEP_DAYS`] and repeat rows older than two of the longest windows.
pub(crate) fn prune(conn: &Connection, today: i64, now: Timestamp) -> Result<()> {
    if !table_exists(conn, "manager_playbook_days")? {
        return Ok(());
    }
    conn.execute("DELETE FROM manager_playbook_days WHERE day<?1", [today.saturating_sub(KEEP_DAYS)])?;
    let before = now.as_f64() - 2.0 * f64::from(pb::MAX_WINDOW_SECONDS);
    let newest: Option<f64> =
        conn.query_row("SELECT max(at) FROM manager_playbook_repeats WHERE at<?1", [before], |r| r.get(0))?;
    if let Some(at) = newest {
        conn.execute("DELETE FROM manager_playbook_repeats WHERE at<?1", [before])?;
        raise_evicted_through(conn, at)?;
    }
    Ok(())
}

/// The counts of `day`, or `None` when the playbook step kept none that day (or its tables are
/// absent: a state an older build wrote).
pub(crate) fn brief_counts(conn: &Connection, day: i64) -> Result<Option<Json>> {
    if !table_exists(conn, "manager_playbook_days")? {
        return Ok(None);
    }
    let mut statement = conn.prepare("SELECT name,value FROM manager_playbook_days WHERE day=?1 ORDER BY name LIMIT 1024")?;
    let rows: Vec<(String, i64)> =
        statement.query_map([day], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut named: BTreeMap<String, u64> = BTreeMap::new();
    for (name, value) in rows {
        named.insert(name, u64::try_from(value).unwrap_or(0));
    }
    let get = |k: &str| named.get(k).copied().unwrap_or(0);
    let prefixed = |prefix: &str| {
        let mut m = serde_json::Map::new();
        for (k, v) in named.range(prefix.to_owned()..) {
            let Some(rest) = k.strip_prefix(prefix) else { break };
            m.insert(rest.to_owned(), json!(v));
        }
        Json::Object(m)
    };
    let mut by_outcome = serde_json::Map::new();
    for o in Outcome::ALL {
        by_outcome.insert(o.as_str().to_owned(), json!(get(&format!("outcome:{}", o.as_str()))));
    }
    let mut by_playbook: BTreeMap<String, serde_json::Map<String, Json>> = BTreeMap::new();
    for (k, v) in named.range("pb:".to_owned()..) {
        let Some(rest) = k.strip_prefix("pb:") else { break };
        if let Some((id, outcome)) = rest.rsplit_once(':') {
            by_playbook.entry(id.to_owned()).or_default().insert(outcome.to_owned(), json!(v));
        }
    }
    Ok(Some(json!({
        "matched": get("matched"),
        "unmatched": get("unmatched"),
        "by_outcome": by_outcome,
        "by_playbook": by_playbook,
        "never_excused": prefixed("never:"),
        "capped_to_daily": get("capped"),
        "told_now_by_escalation": get("escalated"),
        "proposed": prefixed("proposed:"),
        "proposals_folded": prefixed("proposals_folded:"),
        "unknown_checks": prefixed("unknown:"),
        "closing_step_would_close_too": prefixed("closing_would_close:"),
    })))
}

/// The `playbooks` object of the health record. Small and bounded.
pub(crate) fn health(manager: &Manager, now: Timestamp) -> Json {
    let summary = crate::closing::with_playbooks(manager.closing_slot(), |step| {
        let c = &step.catalogue;
        (
            c.on,
            json!({
                "sha256": c.sha256,
                "built_in": c.count(pb::Origin::BuiltIn),
                "site_stricter": c.count(pb::Origin::SiteStricter),
                "site_added": c.count(pb::Origin::SiteAdded),
                "schedules": c.schedules.len(),
                "open_services": c.open_services.len(),
                "fault": c.fault,
            }),
            step.stats.clone(),
            {
                let (key_only, owner_keys, vpn_peers) = step.owner.counts();
                json!({"away": step.away.away(now.as_f64()).0.as_str(), "away_until": step.away.until(now.as_f64()),
                       "away_note_error": step.away.last_error,
                       "facts": {"key_only_machines": key_only, "owner_keys": owner_keys, "vpn_peers": vpn_peers}})
            },
        )
    });
    let Some((on, catalogue, stats, owner)) = summary else { return json!({"mode": "off"}) };
    if !on {
        return json!({"mode": "off", "catalogue": catalogue});
    }
    let conn = manager.queue.0.db().conn();
    let today = day_of(now);
    let read = || -> Result<Json> {
        // A table that can not be counted is shown as unknown (null), never as zero.
        let count = |table: &str| -> Option<i64> { conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).ok() };
        let evicted = crate::queue_budget::evicted(conn)?;
        Ok(json!({
            "mode": "shadow",
            "carries_out": "nothing",
            "catalogue": catalogue,
            "day": today,
            "today": brief_counts(conn, today)?,
            "outcomes": {"rows": count("manager_playbook_outcomes"), "bound": MAX_OUTCOME_ROWS,
                         "evicted": evicted.get("playbook_outcomes").copied().unwrap_or(0)},
            "proposals": {"rows": count("manager_playbook_proposals"), "bound": MAX_PROPOSAL_ROWS,
                          "evicted": evicted.get("playbook_proposals").copied().unwrap_or(0),
                          "carried_out": 0},
            "repeats": {"rows": count("manager_playbook_repeats"), "bound": MAX_REPEAT_ROWS,
                        "evicted": evicted.get("playbook_repeats").copied().unwrap_or(0),
                        "kept_since": state(conn, "kept_since")?, "evicted_through": state(conn, "evicted_through")?},
            "errors": stats.errors,
            "last_error": stats.last_error,
            "skipped_paused": stats.skipped_paused,
            "owner": owner,
        }))
    };
    read().unwrap_or_else(|error| json!({"mode": "shadow", "health_error": error.code()}))
}

/// One recorded proposal of a case, as a reader shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordedProposal {
    pub kind: String,
    /// The kind in plain words ([`crate::playbook::proposal_words`]).
    pub words: &'static str,
    pub target: String,
    pub before: Option<f64>,
    pub approval: String,
    pub playbook: Option<String>,
    pub at: f64,
}

/// The proposals recorded for one case (empty when none, or when the table is absent).
pub fn proposals_of(conn: &Connection, case_id: &str) -> Result<Vec<RecordedProposal>> {
    if !table_exists(conn, "manager_playbook_proposals")? {
        return Ok(Vec::new());
    }
    let mut statement = conn.prepare(
        "SELECT kind,target,before,approval,playbook,at FROM manager_playbook_proposals WHERE case_id=?1 ORDER BY rowid LIMIT 16",
    )?;
    let rows = statement
        .query_map([case_id], |r| {
            let kind: String = r.get(0)?;
            Ok(RecordedProposal {
                words: pb::proposal_words(&kind),
                kind,
                target: r.get(1)?,
                before: r.get(2)?,
                approval: r.get(3)?,
                playbook: r.get(4)?,
                at: r.get(5)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// One case's recorded playbook outcome, as a reader (the console, a test) shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub playbook: String,
    pub version: i64,
    pub outcome: String,
    pub reason: String,
    /// Each check's answer in plain words ([`crate::playbook::explain_answers`]).
    pub answers: Vec<String>,
    pub never_excused: Option<String>,
    pub proposed: Option<String>,
    pub real_end: String,
    /// The closing step's would-close class for the same case, if it had one.
    pub closing: Option<String>,
}

/// The recorded outcome of one case. `None` when none was recorded (no playbook matched, the
/// step was off, or the row was evicted).
pub fn outcome_of(conn: &Connection, case_id: &str) -> Result<Option<Recorded>> {
    if !table_exists(conn, "manager_playbook_outcomes")? {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT playbook,version,outcome,reason,checks,never_excused,proposed,real_end,closing \
             FROM manager_playbook_outcomes WHERE case_id=?1",
            [case_id],
            |r| {
                Ok(Recorded {
                    playbook: r.get(0)?,
                    version: r.get(1)?,
                    outcome: r.get(2)?,
                    reason: r.get(3)?,
                    answers: pb::explain_answers(&r.get::<_, String>(4)?),
                    never_excused: r.get(5)?,
                    proposed: r.get(6)?,
                    real_end: r.get(7)?,
                    closing: r.get(8)?,
                })
            },
        )
        .optional()?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::playbook::Store as _;

    const T: f64 = 1_800_000_000.0;

    fn store() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("q.sqlite")).unwrap();
        conn.execute_batch(crate::closing::SCHEMA).unwrap();
        crate::closing::upgrade_case_facts(&conn).unwrap();
        open(&conn, Timestamp::from_secs_f64(T - 86_400.0).unwrap()).unwrap();
        (dir, conn)
    }

    fn event(id: &str, rule: &str, src: &str) -> Map {
        let mut m = Map::new();
        m.insert("event_id".into(), id.into());
        m.insert("source_format".into(), "wazuh-alert".into());
        m.insert("signature_id".into(), rule.into());
        m.insert("detector_severity".into(), "medium".into());
        m.insert("observed_at".into(), Value::from(T as i64));
        m.insert("src_ip".into(), src.into());
        m
    }

    fn ending() -> Ending {
        Ending { kept: Kept::NotAgent, details: None, would_be: false, real_end: "incomplete/shadow_no_model".into() }
    }

    fn day_count(conn: &Connection, name: &str) -> i64 {
        conn.query_row("SELECT coalesce(sum(value),0) FROM manager_playbook_days WHERE name=?1", [name], |r| r.get(0)).unwrap()
    }

    #[test]
    fn a_case_decided_again_records_and_counts_nothing_twice() {
        let (_d, conn) = store();
        let mut step = Step::for_site(&SiteConfig::default());
        let now = Timestamp::from_secs_f64(T + 60.0).unwrap();
        let e = event("evt-1", "5760", "203.0.113.9");
        for _ in 0..3 {
            on_end(&conn, &mut step, &e, ending(), now);
        }
        let rows: i64 = conn.query_row("SELECT count(*) FROM manager_playbook_outcomes", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1);
        assert_eq!((day_count(&conn, "matched"), day_count(&conn, "pb:ssh_password_guessing:daily")), (1, 1));
        let repeats: i64 = conn.query_row("SELECT count(*) FROM manager_playbook_repeats", [], |r| r.get(0)).unwrap();
        assert_eq!(repeats, 1, "one row for the one key its entry counts");
        assert_eq!(step.stats.errors, 0);
        // The closing ledger is not attached here: the closing class is simply absent.
        let closing: Option<String> = conn.query_row("SELECT closing FROM manager_playbook_outcomes", [], |r| r.get(0)).unwrap();
        assert_eq!(closing, None);
        // A case no entry recognises: only the count.
        on_end(&conn, &mut step, &event("evt-2", "5402", "203.0.113.9"), ending(), now);
        assert_eq!(day_count(&conn, "unmatched"), 1);
    }

    #[test]
    fn repeats_are_bounded_and_answer_unknown_once_their_window_lost_rows() {
        let (_d, conn) = store();
        let mut q = Queue { conn: &conn, flow_summary: None, last_flow_obs: None };
        let entry = crate::playbook::built_in().into_iter().find(|e| e.id == "ssh_password_guessing").unwrap();
        let inside = crate::playbook::Inside::default();
        let note = |id: &str, at: f64| {
            let mut e = event(id, "5760", "203.0.113.9");
            e.insert("observed_at".into(), Value::from(at as i64));
            let case = Case::of(&e, &inside, Kept::NotAgent, None, T + 86_400.0).unwrap();
            note_repeats(&conn, &entry, &case).unwrap();
        };
        for n in 0..5 {
            note(&format!("evt-{n}"), T + f64::from(n));
        }
        let (count, complete) = q.repeats(&entry.id, RepeatKey::Source, "203.0.113.9", T + 2.0, 600).unwrap();
        assert_eq!((count, complete), (5, true));
        // Counting began after the window's start: not complete.
        let (_, complete) = q.repeats(&entry.id, RepeatKey::Source, "203.0.113.9", T - 86_000.0, 600).unwrap();
        assert!(!complete);
        // Past the bound the oldest go, counted, and their window is no longer complete.
        conn.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{MAX_REPEAT_ROWS}) \
             INSERT INTO manager_playbook_repeats(key,case_key,at) SELECT 'filler', printf('%016d', i), {} + i FROM n",
            T + 1_000.0
        ))
        .unwrap();
        note("evt-last", T + 5.0);
        let rows: i64 = conn.query_row("SELECT count(*) FROM manager_playbook_repeats", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, MAX_REPEAT_ROWS);
        assert_eq!(crate::queue_budget::evicted(&conn).unwrap().get("playbook_repeats"), Some(&6));
        let (count, complete) = q.repeats(&entry.id, RepeatKey::Source, "203.0.113.9", T + 2.0, 600).unwrap();
        assert_eq!((count, complete), (0, false));
        // Pruned in upkeep: rows older than two of the longest windows.
        prune(&conn, 0, Timestamp::from_secs_f64(T + 1_000.0 + 3.0 * 86_400.0).unwrap()).unwrap();
        let rows: i64 = conn.query_row("SELECT count(*) FROM manager_playbook_repeats", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0);
        assert!(state(&conn, "evicted_through").unwrap() >= T + 1_000.0 + f64::from(u32::try_from(MAX_REPEAT_ROWS).unwrap()));
    }

    #[test]
    fn proposals_are_recorded_once_per_key_with_their_target_and_folded_after() {
        let (_d, conn) = store();
        let device = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
        let site = SiteConfig::from_toml_str(&format!(
            "schema=1\n[[flow.network]]\ncidr='192.0.2.0/24'\nname='MAIN LAN'\n\
             [feeds.agents]\npath='/example/export.jsonl'\nack='/example-ack/consumer-ack.json'\n\
             [feeds.agents.devices.\"{device}\"]\nagent_id='021'\nname='nas-a'\nprotected=true\n\
             [playbooks]\nopen_services=['192.0.2.10:25565/tcp']\ngame_service='192.0.2.10:25565/tcp'\n\
             one_tap=['pause_game_forward']\n"
        ))
        .unwrap();
        let mut step = Step::for_site(&site);
        let now = Timestamp::from_secs_f64(T + 60.0).unwrap();
        let on = |id: &str, machine: &str| {
            let mut e = event(id, "5715", "192.0.2.50");
            e.insert("source_metadata".into(), Value::Object(spud_proto::map_of([("agent_id_claim", Value::from(machine))])));
            e
        };
        on_start(&conn, &mut step, &on("evt-p1", "021"), now);
        on_start(&conn, &mut step, &on("evt-p2", "021"), now);
        on_start(&conn, &mut step, &on("evt-p3", "002"), now);
        let first = proposals_of(&conn, "evt-p1").unwrap();
        assert_eq!(first.len(), 1);
        let p = &first[0];
        assert_eq!((p.kind.as_str(), p.target.as_str(), p.before, p.approval.as_str()),
            ("protect_backups_before_evidence", "machine:021", Some(T), "owner_asks"));
        assert!(proposals_of(&conn, "evt-p2").unwrap().is_empty(), "the same machine and evidence day: folded");
        assert!(proposals_of(&conn, "evt-p3").unwrap().is_empty(), "not a protected machine");
        assert_eq!(day_count(&conn, "proposed:protect_backups_before_evidence"), 1);
        assert_eq!(day_count(&conn, "proposals_folded:protect_backups_before_evidence"), 1);

        // An exploit signature from outside to the game port, at its end: pause proposed, one tap.
        let mut exploit = Map::new();
        for (k, v) in [
            ("event_id", Value::from("evt-edge")),
            ("source_format", Value::from(crate::review_native::GATEWAY_FORMAT)),
            ("signature_id", Value::from("200")),
            ("detector_severity", Value::from("medium")),
            ("observed_at", Value::from(T as i64)),
            ("src_ip", Value::from("203.0.113.9")),
            ("dst_ip", Value::from("192.0.2.10")),
            ("src_port", Value::from(40_000)),
            ("dst_port", Value::from(25_565)),
            ("transport", Value::from("tcp")),
            ("category", Value::from("ips_detection")),
        ] {
            exploit.insert(k.into(), v);
        }
        exploit.insert("ips".into(), Value::Object(spud_proto::map_of([("signature_id", Value::from("2000005")), ("mapping", Value::from("unresolved"))])));
        on_end(&conn, &mut step, &exploit, ending(), now);
        let edge = proposals_of(&conn, "evt-edge").unwrap();
        assert_eq!(edge.len(), 1, "{edge:?}");
        assert_eq!((edge[0].kind.as_str(), edge[0].target.as_str(), edge[0].approval.as_str(), edge[0].playbook.as_deref()),
            ("pause_game_forward", "service:192.0.2.10:25565/tcp", "one_tap", Some("gateway_exploit")));
        assert_eq!(edge[0].words, "pause the port forward of the declared game service");
        assert_eq!(step.stats.errors, 0);
        // Nothing is carried out: the table holds names and targets only.
        let columns: Vec<String> = conn
            .prepare("SELECT name FROM pragma_table_info('manager_playbook_proposals')")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(columns, ["key", "case_id", "kind", "at", "day", "playbook", "target", "before", "approval"]);
    }

    #[test]
    fn details_are_read_back_only_from_their_column() {
        let (_d, conn) = store();
        conn.execute("INSERT INTO manager_case_facts(case_id,facts,at,playbook) VALUES('evt-1','{}',1.0,?1)",
            [Details { file_change: true, unit: Some("spud-flowd.service".into()), cve: None, path_class: None, ..Default::default() }.to_text()]).unwrap();
        conn.execute("INSERT INTO manager_case_facts(case_id,facts,at,playbook) VALUES('evt-2','{}',1.0,'junk')", []).unwrap();
        assert_eq!(kept_details(&conn, "evt-1").unwrap().unwrap().unit.as_deref(), Some("spud-flowd.service"));
        assert_eq!(kept_details(&conn, "evt-2").unwrap(), None);
        assert_eq!(kept_details(&conn, "evt-3").unwrap(), None);
        assert_eq!(real_end(&spud_proto::map_of([("status", Value::from("incomplete")), ("reason", Value::from("shadow_no_model"))])), "incomplete/shadow_no_model");
        assert_eq!(real_end(&spud_proto::map_of([("status", Value::from("Not A Code"))])), "ended");
    }
}
