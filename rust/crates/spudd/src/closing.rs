//! Closing cases by class, in shadow: the manager asks the closing library
//! (`spud_cases::autoclose`) how each case would leave without a person, and records the answer.
//! Nothing here changes how a case ends.
//!
//! **What runs.** At start-up the live loop prepares the ledger file ([`LEDGER_FILE`], created
//! and migrated by `ledger::prepare_ledger_file`), attaches it to the hot queue's connection
//! under `ledger::LEDGER_ALIAS` (`ledger::attach_ledger`) and starts every class in shadow
//! (`ledger::start_classes`). Each case is decided once, at its end: the facts the manager
//! really has are put into `CaseFacts`, `autoclose::decide` is called, and its answer goes
//! through `ledger::apply` in the same transaction as the case's own change:
//! - the no-model finish ([`crate::runtime::Manager::finish_unreviewed`]) and the reviewer's
//!   finish and wait-budget expiry ([`crate::live_review`]): the transaction that finishes the
//!   case, with the reviewer's verdicts when there are any;
//! - a would-be case from agent records (`cases = "shadow"`): it has no end, so it is decided
//!   when it is made, in one queue transaction per deciding batch, before the batch's
//!   decisions commit (see the crash statement below).
//!
//! **The record facts of a case from agent records.** What only the agent record can say
//! ([`RecordFacts`]) is kept with the case in the hot queue (`manager_case_facts`, at most
//! [`MAX_CASE_FACTS`] rows), written by the queue's admission hook in the transaction that
//! stores the case, read and removed in the transaction that ends it. Between the deciding
//! step and admission the facts are kept on the pending decision. An evicted hot row or a
//! legacy pending decision without enough evidence means "not supplied", which keeps the
//! case open.
//!
//! **Deferred decisions.** When the answer is "stays open, only because not old enough"
//! (`deferred::deferrable`), a deferred row (`deferred::put_deferred`) is put in the same
//! transaction. In upkeep, outside the pressure pause, at most [`DEFERRED_PER_UPKEEP`] due rows
//! are taken (`deferred::take_due`) and each is decided (`deferred::decide_due`) in its own
//! short transaction; this module keeps its own day counts for them (the library does not).
//! A failure is counted and never stops upkeep.
//!
//! **Shadow only.** Every class is held in shadow whatever the ledger says: the board handed
//! to `decide` has every class in shadow, so the answer is "stays open" or "would close", and
//! a "closes" answer (impossible with that board) is counted in `refused_live` and not applied.
//! No class is evaluated for going live. The existing timers still end every case exactly as
//! before, so the working store cannot fill.
//!
//! **A closing step never stops the case's own change.** It runs inside a savepoint; any error
//! rolls back only the savepoint, is counted (`errors`, `last_error`) and the case is finished
//! (or stored) as before. Under the pressure pause no closing decision is made (counted in
//! `skipped_paused`).
//!
//! **First appearance.** `manager_first_seen` in the hot queue keeps, for each machine and
//! rule (its number or its text code, as the case names it), the first case that fired it,
//! written in the same transaction as that case (the admission hook for queue cases, the
//! closing transaction for a would-be case). A case is a first appearance when no row exists
//! for its machine and rule, or the row names this very case. At most [`FIRST_SEEN_MAX`] pairs
//! are kept: a new pair beyond that evicts the pair that fired least recently (counted), so
//! that pair's next case is called a first appearance again. The bound can only fail towards
//! "first appearance", which keeps a case open. A file change the owner announced beforehand
//! (`spudd announce-change`) is not a first appearance.
//!
//! **A new thing under a known rule.** A rule seen on a machine before is not enough: a case is
//! also a first appearance when it brings an account, run-as account, command, source address
//! or file path ([`NOVEL_PARTS`]) not seen with that rule on that machine before. Each such part
//! is kept in `manager_first_parts` as a 64-bit digest of machine, rule, part and value (the
//! value itself only as the baseline's digest, [`crate::baseline::keys`]), with the case that
//! brought it first; whether a case brought one is kept in `manager_case_novelty` from its
//! storing to its end. A case from agent records gives its parts from the record (a folded case:
//! the record that names it); a case from the alert file only its source address, since the
//! queue keeps nothing else of it. Both tables are bounded ([`FIRST_PARTS_MAX`],
//! [`MAX_CASE_NOVELTY`]; least recent first, counted) and every loss fails towards "first
//! appearance": a case with no novelty row (its parts were lost at a restart, its row went past
//! the bound, or it was stored by an older build) counts as bringing something new.
//!
//! **After a crash.** Ledger rows are unique per case and outcome, a deferred row is unique per
//! case, and a first-seen row is written once per pair, so a decision made again after a crash
//! records nothing twice. The day counts shown in health (holds by kind, decided) can count one
//! deciding batch (at most [`crate::agent_decide::DECIDE_PER_POLL`] plus the records held for
//! reordering) twice when the process stops between the closing transaction and the batch's own
//! commit.
use crate::{Error, Result, runtime::Manager, site::SiteConfig};
use spud_cases::autoclose::{
    self as ac, CaseFacts, CaseRef, ClassBoard, ClassMode, ClassStatus, ClosingClass, Decision, Fact, Machine,
    ModelVerdict, Policy, RuleFacts, SiteSettings, StayReason, Unmet, deferred, ledger,
};
use spud_proto::{Map, Value, types::Severity, types::Timestamp};
use spud_store::{
    DbPath,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

/// The ledger's own file in the live state directory.
pub const LEDGER_FILE: &str = "case-closings.sqlite";
/// Machine and rule pairs kept for "first appearance".
pub const FIRST_SEEN_MAX: i64 = 4096;
/// Machine, rule, part and value rows kept for "first appearance" of a new thing
/// (`manager_first_parts`).
pub const FIRST_PARTS_MAX: i64 = 32_768;
/// Rows saying whether a case brought a new thing (`manager_case_novelty`): the same bound as the
/// record facts.
pub const MAX_CASE_NOVELTY: i64 = MAX_CASE_FACTS;
/// The parts of a case that make it a first appearance when one of them is new on its machine
/// under its rule: the accounts, the command, the source address and the file path.
pub const NOVEL_PARTS: [&str; 5] = ["account", "run_as", "command", "source_address", "path"];
/// Record facts kept with open cases from agent records. Above the hot queue's own bound, so
/// eviction only happens if rows outlive their cases.
pub const MAX_CASE_FACTS: i64 = 12_000;
/// Deferred rows decided in one upkeep.
pub const DEFERRED_PER_UPKEEP: usize = 64;
/// Days of ledger rows and day counts kept (the library's floor).
pub const KEEP_DAYS: i64 = ledger::KEEP_DAYS_MIN;
/// The coordinator's go-live floor: would-close decisions a class needs, tighter than the
/// library's compiled 200 and applied through its site policy.
pub const GO_LIVE_MIN_WOULD_CLOSE: u64 = 500;
/// Rule census ids for the two never-list behaviours that only a rule can see. Meaning from
/// `spud-detect/src/labels.rs` and the census (`spud-detect/census.json`, both implemented):
/// 40101 "A service account that should stay unused logged in successfully." (an account that
/// should never log in; its pattern lists system accounts, `spud-detect/src/corpus.rs`) and
/// 100743 "Root started a shell with no login session and no terminal.".
pub const NEVER_LOGIN_RULE: u32 = 40101;
pub const ROOT_SHELL_WITHOUT_SESSION_RULE: u32 = 100743;
/// Reasons a case was not decided, as counted.
const NOT_DECIDED: [&str; 8] = [
    "case_id_invalid",
    "rule_id_not_numeric",
    "rule_code_invalid",
    "rule_level_missing",
    "rule_facts_invalid",
    "severity_missing",
    "digest_invalid",
    "addresses_invalid",
];

/// Tables this module keeps in the hot queue (`shadow-queue.sqlite`, copied by backup v1).
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_first_seen(asset TEXT NOT NULL, rule TEXT NOT NULL, \
     first_case TEXT NOT NULL, first_at REAL NOT NULL, last_at REAL NOT NULL, PRIMARY KEY(asset,rule));\
     CREATE INDEX IF NOT EXISTS manager_first_seen_last ON manager_first_seen(last_at);\
     CREATE TABLE IF NOT EXISTS manager_closing_days(day INTEGER NOT NULL, name TEXT NOT NULL, \
     value INTEGER NOT NULL, PRIMARY KEY(day,name));\
     CREATE TABLE IF NOT EXISTS manager_case_facts(case_id TEXT PRIMARY KEY, facts TEXT NOT NULL, at REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_case_facts_at ON manager_case_facts(at);\
     CREATE TABLE IF NOT EXISTS manager_first_parts(key INTEGER PRIMARY KEY, first_case INTEGER NOT NULL, \
     last_at REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_first_parts_last ON manager_first_parts(last_at);\
     CREATE TABLE IF NOT EXISTS manager_case_novelty(case_key INTEGER PRIMARY KEY, new_parts INTEGER NOT NULL, at REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_case_novelty_at ON manager_case_novelty(at);\
     CREATE TABLE IF NOT EXISTS manager_closing_counting(id INTEGER PRIMARY KEY CHECK(id=1), since REAL NOT NULL);";

/// What only the agent record itself can say about a case. Queue cases from the alert file
/// have none of these: they are "not supplied".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordFacts {
    pub persistence_change: Fact,
    pub sensor_problem: Fact,
    pub message_too_long: bool,
    /// A file change the owner announced beforehand (`spudd announce-change`), matching
    /// machine, path, new content hash and window.
    pub announced: bool,
}

impl RecordFacts {
    pub const NOT_SUPPLIED: Self = Self {
        persistence_change: Fact::NotSupplied,
        sensor_problem: Fact::NotSupplied,
        message_too_long: false,
        announced: false,
    };

    /// From a stored agent record that projected to a rule candidate.
    ///
    /// - persistence change: a file-integrity record says by its group (account, cron, systemd,
    ///   ssh keys, sudoers, pam, loader, defender: yes; any other group: no); a journal or
    ///   tailed line is a log line, never a file change, so no, unless the journal helper
    ///   classed it as an account being added or removed; an audit record says yes when it is
    ///   an account record type and is otherwise not supplied (watch rules can see files).
    /// - sensor problem: yes when the record is (or follows) recorded loss (`gap`); no
    ///   otherwise, since health, gap and canary records never project to a rule candidate.
    /// - too long to read: the agent cut the record (`truncated`), the journal text was left
    ///   out (`message_text_omitted`) or its carried text was cut (`MESSAGE.truncated`).
    pub fn from_record(record: &spud_wire::msg::EventRecord) -> Self {
        let data = record.body.get("data");
        let text = |key: &str| data.and_then(|d| d.get(key)).and_then(Value::as_str);
        let flag = |v: Option<&Value>| v.and_then(Value::as_bool) == Some(true);
        let persistence_change = match record.source.as_str() {
            "fim" => Fact::from_bool(matches!(
                text("group"),
                Some(
                    "account"
                        | "cron"
                        | "systemd"
                        | "ssh"
                        | "authorized_keys"
                        | "sudoers"
                        | "pam"
                        | "loader"
                        | "defender"
                )
            )),
            "journal" => Fact::from_bool(matches!(
                data.and_then(|d| d.get("selector")).and_then(|s| s.get("message_class")).and_then(Value::as_str),
                Some("account_added" | "account_removed")
            )),
            "tail" => Fact::No,
            "audit" => {
                let account = data.and_then(|d| d.get("record_types")).and_then(Value::as_array).is_some_and(|ks| {
                    ks.iter().any(|k| {
                        matches!(
                            k.as_str(),
                            Some(
                                "ADD_USER"
                                    | "DEL_USER"
                                    | "ADD_GROUP"
                                    | "DEL_GROUP"
                                    | "USER_MGMT"
                                    | "USER_CHAUTHTOK"
                                    | "GRP_MGMT"
                                    | "CHUSER_ID"
                                    | "CHGRP_ID"
                            )
                        )
                    })
                });
                if account { Fact::Yes } else { Fact::NotSupplied }
            }
            _ => Fact::NotSupplied,
        };
        let message_cut =
            data.and_then(|d| d.get("claimed_fields")).and_then(|c| c.get("MESSAGE")).and_then(|m| m.get("truncated"));
        Self {
            persistence_change,
            sensor_problem: Fact::from_bool(record.gap),
            message_too_long: record.truncated
                || flag(data.and_then(|d| d.get("message_text_omitted")))
                || flag(message_cut),
            announced: false,
        }
    }

    /// The stored text of the facts row (canonical JSON, four fixed members).
    pub(crate) fn to_text(self) -> String {
        let mut m = Map::new();
        m.insert("announced".into(), Value::Bool(self.announced));
        m.insert("message_too_long".into(), Value::Bool(self.message_too_long));
        m.insert("persistence_change".into(), Value::from(self.persistence_change.as_str()));
        m.insert("sensor_problem".into(), Value::from(self.sensor_problem.as_str()));
        spud_proto::canonical::to_string(&Value::Object(m))
    }

    /// Read a facts row back strictly; anything else is "not supplied".
    pub(crate) fn from_text(text: &str) -> Self {
        let parsed = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(512));
        let Ok(Value::Object(m)) = parsed else { return Self::NOT_SUPPLIED };
        let fact = |k: &str| m.get(k).and_then(Value::as_str).and_then(|s| Fact::parse(s).ok());
        let flag = |k: &str| m.get(k).and_then(Value::as_bool);
        match (m.len(), fact("persistence_change"), fact("sensor_problem"), flag("message_too_long"), flag("announced"))
        {
            (4, Some(persistence_change), Some(sensor_problem), Some(message_too_long), Some(announced)) => {
                let read = Self { persistence_change, sensor_problem, message_too_long, announced };
                if read.to_text() == text { read } else { Self::NOT_SUPPLIED }
            }
            _ => Self::NOT_SUPPLIED,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Stats {
    errors: u64,
    last_error: Option<&'static str>,
    skipped_paused: u64,
    refused_live: u64,
}

/// What the closing step holds between calls. Shared with the queue's admission hook.
pub(crate) struct Shared {
    policy: Policy,
    /// Agent ids the site names, and whether it marks each protected.
    machines: BTreeMap<String, bool>,
    /// Agent ids to the site's name for each, reduced for display (health's machines past a cap).
    names: BTreeMap<String, String>,
    /// Record facts of agent cases waiting to be admitted, by the record's digest, with the
    /// number of the stored record that names the case.
    /// The shape (the count tables' digest, [`crate::baseline`]) of those cases, by the same
    /// digest, kept with the case for its ending ([`crate::history`]).
    /// The parts of those cases ([`record_parts`]), by the same digest, noted for "first
    /// appearance" when the case is stored.
    paused: bool,
    stats: Stats,
    /// The board for one day: medians only change when the day does.
    board: Option<(i64, ClassBoard)>,
    pruned_day: i64,
    /// Keep would-be cases for the model reviewer ([`crate::review_store`]). Set only while a
    /// reviewer can work.
    review_candidates: bool,
    /// Offer every decided case to line 1, the front line ([`crate::front_store::offer`]). Set
    /// only while line 1 can work; never changes a decision.
    front_candidates: bool,
    /// Offers to line 1 that failed (each rolled back alone; the decision stands).
    front_offer_errors: u64,
    /// Keep every ended case for line 2 in advice mode ([`crate::review_store::put_advice`]).
    /// Set only while an advice-mode reviewer can work; never changes a decision.
    advice_candidates: bool,
    /// Offers for advice that failed (each rolled back alone; the decision stands).
    advice_offer_errors: u64,
    /// The playbook step in shadow ([`crate::playbook_shadow`]): run after each decision, in a
    /// savepoint of its own; never changes a decision.
    playbooks: crate::playbook_shadow::Step,
    /// `[closing]`: the daily caps, counted in trial ([`crate::closing_caps`]).
    caps: crate::closing_caps::ClosingSection,
}

/// The slot the manager and its admission hook share. Empty unless the live loop opened it.
pub(crate) type Slot = Arc<Mutex<Option<Shared>>>;

fn lock(slot: &Slot) -> Result<std::sync::MutexGuard<'_, Option<Shared>>> {
    slot.lock().map_err(|_| Error::new("closing_lock"))
}

fn cases(e: spud_cases::error::CasesError) -> Error {
    Error::new(e.code())
}

fn day_of(now: Timestamp) -> i64 {
    ledger::day_of(now.as_secs_floor())
}

/// The policy in force: the library's compiled numbers, tightened by the coordinator's floor,
/// with "unreviewed after a day" exempt from the share tripwire (it never calls a case clean,
/// and on a quiet day it can rightly be most of what closes; the three-times-median tripwire
/// still applies to it).
pub fn policy() -> Result<Policy> {
    Policy::for_site(&SiteSettings {
        go_live_min_would_close: Some(GO_LIVE_MIN_WOULD_CLOSE),
        share_tripwire_exempt: vec![ClosingClass::UnreviewedAfterADay.code().to_owned()],
        ..Default::default()
    })
    .map_err(cases)
}

/// Prepare and attach the ledger, start the classes and create this module's tables. Called by
/// the live loop once, after the manager is open.
pub(crate) fn open(manager: &mut Manager, site: &SiteConfig, now: Timestamp) -> Result<()> {
    let path = DbPath::new(manager.state_dir().join(LEDGER_FILE))?;
    ledger::prepare_ledger_file(&path, now.as_f64()).map_err(cases)?;
    let db = manager.queue.0.db_mut();
    ledger::attach_ledger(db, &path).map_err(cases)?;
    let tx = db.immediate()?;
    tx.execute_batch(SCHEMA)?;
    // When holds began to be counted by basis and once per decision (2026-11-28): kept once.
    tx.execute("INSERT OR IGNORE INTO manager_closing_counting(id,since) VALUES(1,?1)", [now.as_f64()])?;
    tx.execute_batch(crate::closing_caps::SCHEMA)?;
    crate::phone_review::open(&tx)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS closings.phone_shadow_events(
        id TEXT PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL, opened REAL NOT NULL
    ) WITHOUT ROWID",
    )?;
    crate::closing_caps::mark_start(&tx, day_of(now))?;
    upgrade_case_facts(&tx)?;
    crate::playbook_shadow::open(&tx, now)?;
    crate::history::open(&tx, now.as_f64())?;
    ledger::start_classes(&tx, ledger::Loc::Attached, day_of(now), now.as_secs_floor()).map_err(cases)?;
    tx.commit()?;
    let mut shared = shared_for(site)?;
    shared.playbooks.watch_away(manager.state_dir());
    *lock(manager.closing_slot())? = Some(shared);
    Ok(())
}

/// The closing step's state for `site`, fresh.
fn shared_for(site: &SiteConfig) -> Result<Shared> {
    let machines = site
        .feeds()
        .agents
        .as_ref()
        .map(|a| a.devices.values().map(|d| (d.agent_id.clone(), d.protected)).collect())
        .unwrap_or_default();
    let names = site
        .feeds()
        .agents
        .as_ref()
        .map(|a| {
            use crate::agent_watch::{MAX_NAME_CHARS, display_name};
            a.devices.values().map(|d| (d.agent_id.clone(), display_name(&d.name, MAX_NAME_CHARS))).collect()
        })
        .unwrap_or_default();
    Ok(Shared {
        policy: policy()?,
        machines,
        names,
        paused: false,
        stats: Stats::default(),
        board: None,
        pruned_day: i64::MIN,
        review_candidates: false,
        front_candidates: false,
        front_offer_errors: 0,
        advice_candidates: false,
        advice_offer_errors: 0,
        playbooks: crate::playbook_shadow::Step::for_site(site),
        caps: *site.closing(),
    })
}

/// What the closing step alone would conclude about a case now, with no verdict
/// (evidence version 2's `rules_context`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RulesView {
    /// The case is a first appearance of its rule on its machine.
    pub first_appearance: bool,
    /// The never-list reasons that keep it open (codes without `never_`, at most six).
    pub never_close: Vec<String>,
    /// The class it would close as, or `None` when it stays open.
    pub would_close: Option<String>,
}

/// [`RulesView`] of a case, read-only, with the running closing step's own state: the facts the
/// step would decide on (`opened_at` when the case is not in the queue, a would-be case) and its
/// decision, nothing written. `None` when the closing step is not running, its ledger is not
/// attached as `closings`, or it could not decide the case.
pub(crate) fn rules_view_live(
    slot: &Slot,
    conn: &Connection,
    event: &Map,
    record: RecordFacts,
    opened_at: Timestamp,
    now: Timestamp,
) -> Result<Option<RulesView>> {
    let mut guard = lock(slot)?;
    let Some(shared) = guard.as_mut() else { return Ok(None) };
    view(conn, shared, event, record, opened_at, now)
}

/// [`rules_view_live`] for a reader with no running closing step (`spudd export-review-cases`):
/// the step's state made fresh from the site.
pub(crate) fn rules_view_for_site(
    site: &SiteConfig,
    conn: &Connection,
    event: &Map,
    record: RecordFacts,
    opened_at: Timestamp,
    now: Timestamp,
) -> Result<Option<RulesView>> {
    let mut shared = shared_for(site)?;
    view(conn, &mut shared, event, record, opened_at, now)
}

fn attached(conn: &Connection, alias: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name=?1", [alias], |r| r.get(0))?)
}

fn view(
    conn: &Connection,
    shared: &mut Shared,
    event: &Map,
    record: RecordFacts,
    opened_at: Timestamp,
    now: Timestamp,
) -> Result<Option<RulesView>> {
    let present: bool = conn.query_row(
        "SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_closing_days'",
        [],
        |r| r.get(0),
    )?;
    if !present || !attached(conn, ledger::LEDGER_ALIAS)? {
        return Ok(None);
    }
    let today = day_of(now);
    let board = board(conn, shared, today, cases_today(conn, today)?)?;
    let id = text(event, "event_id").ok_or(Error::new("invalid_event"))?;
    let cx = Context { opened_at: self::opened_at(conn, id, opened_at), record, verdicts: &[] };
    let facts = match facts(conn, shared, &board, event, &cx, now)? {
        Ok(facts) => facts,
        Err(_) => return Ok(None),
    };
    let decision = ac::decide(&facts, &shared.policy, &board, now);
    let (never_close, would_close) = match &decision {
        Decision::Closes(outcome) | Decision::WouldClose(outcome) => {
            (Vec::new(), Some(outcome.class().code().to_owned()))
        }
        Decision::StaysOpen(open) => (
            open.never.iter().take(6).map(|hit| hit.kind.code().trim_start_matches("never_").to_owned()).collect(),
            None,
        ),
    };
    Ok(Some(RulesView { first_appearance: facts.first_appearance == Fact::Yes, never_close, would_close }))
}

/// The live loop says whether the pressure pause is on before upkeep.
pub(crate) fn set_paused(slot: &Slot, paused: bool) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        shared.paused = paused;
    }
}

/// The live loop says whether decided cases are offered to line 1, the front line.
pub(crate) fn set_front_candidates(slot: &Slot, on: bool) {
    with_shared(slot, |shared| shared.front_candidates = on);
}

/// Offers to line 1 that failed since the manager started (0 while the closing step is off).
pub(crate) fn front_offer_errors(slot: &Slot) -> u64 {
    lock(slot).ok().and_then(|g| g.as_ref().map(|s| s.front_offer_errors)).unwrap_or(0)
}

/// The reviewer says whether ended cases are kept for line 2 in advice mode.
pub(crate) fn set_advice_candidates(slot: &Slot, on: bool) {
    with_shared(slot, |shared| shared.advice_candidates = on);
}

/// Offers for advice that failed since the manager started (0 while the closing step is off).
pub(crate) fn advice_offer_errors(slot: &Slot) -> u64 {
    lock(slot).ok().and_then(|g| g.as_ref().map(|s| s.advice_offer_errors)).unwrap_or(0)
}

/// The live loop says whether would-be cases are kept for the model reviewer.
pub(crate) fn set_review_candidates(slot: &Slot, on: bool) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        shared.review_candidates = on;
    }
}

/// Read the playbook step's state, when the closing step is on.
pub(crate) fn with_playbooks<R>(slot: &Slot, read: impl FnOnce(&crate::playbook_shadow::Step) -> R) -> Option<R> {
    let guard = slot.lock().ok()?;
    guard.as_ref().map(|shared| read(&shared.playbooks))
}

fn bump(conn: &Connection, day: i64, name: &str, by: u64) -> Result<()> {
    if by > 0 {
        conn.execute(
            "INSERT INTO manager_closing_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(by).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

/// Note that `case_id` fired `rule` on `asset`. Returns true if this is a new pair.
fn note_fired(conn: &Connection, asset: &str, rule: &str, case_id: &str, now: Timestamp) -> Result<bool> {
    let at = now.as_f64();
    let changed = conn.execute(
        "UPDATE manager_first_seen SET last_at=max(last_at,?3) WHERE asset=?1 AND rule=?2",
        params![asset, rule, at],
    )?;
    if changed > 0 {
        return Ok(false);
    }
    let pairs: i64 = conn.query_row("SELECT count(*) FROM manager_first_seen", [], |r| r.get(0))?;
    if pairs >= FIRST_SEEN_MAX {
        conn.execute(
            "DELETE FROM manager_first_seen WHERE rowid IN (SELECT rowid FROM manager_first_seen \
             ORDER BY last_at, rowid LIMIT ?1)",
            [pairs - FIRST_SEEN_MAX + 1],
        )?;
        bump(conn, day_of(now), "first_seen_evicted", 1)?;
    }
    conn.execute(
        "INSERT INTO manager_first_seen(asset,rule,first_case,first_at,last_at) VALUES(?1,?2,?3,?4,?4)",
        params![asset, rule, case_id, at],
    )?;
    bump(conn, day_of(now), "first_appearance", 1)?;
    Ok(true)
}

fn first_appearance(conn: &Connection, asset: &str, rule: &str, case_id: &str) -> Result<Fact> {
    let first: Option<String> = conn
        .query_row("SELECT first_case FROM manager_first_seen WHERE asset=?1 AND rule=?2", params![asset, rule], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(match first {
        None => Fact::Yes,
        Some(first) => Fact::from_bool(first == case_id),
    })
}

/// The parts of a record (projected, as the deciding step hands it on) that "first appearance"
/// looks at, as the digests the baseline counts them under ([`crate::baseline::keys`]): no text
/// is kept.
pub(crate) fn record_parts(record: &Value) -> Vec<(&'static str, i64)> {
    crate::baseline::keys("", record, &crate::fold::Hint::default())
        .parts
        .into_iter()
        .filter(|(part, _)| NOVEL_PARTS.contains(part))
        .collect()
}

/// The parts of a queue case from the alert file: its source address only (the queue keeps no
/// account, command or path of such a case).
fn event_parts(event: &Map) -> Vec<(&'static str, i64)> {
    text(event, "src_ip")
        .filter(|ip| !ip.is_empty())
        .map(|ip| vec![("source_address", crate::baseline::digest64("source_address", ip))])
        .unwrap_or_default()
}

/// The key of a part row: a 64-bit digest of the machine, the rule, the part and the value's own
/// digest, so a row stays small. Two keys that collide only make a part look seen before.
fn part_key(asset: &str, rule: &str, part: &str, value: i64) -> i64 {
    crate::baseline::digest64("first_part", &format!("{asset}\n{rule}\n{part}\n{value}"))
}

/// Note the parts of case `case_id` under each of its rules on `asset`, and keep whether any of
/// them was new there (`manager_case_novelty`). A part row this very case wrote counts as new
/// again, so a case noted twice (a batch decided again after a crash) keeps its answer. Both
/// tables are bounded; the oldest rows go first, counted, and a lost row only ever makes a case
/// a first appearance. Returns how many part rows were new.
fn note_parts(
    conn: &Connection,
    asset: &str,
    rules: &[&str],
    parts: &[(&'static str, i64)],
    case_id: &str,
    now: Timestamp,
) -> Result<u64> {
    let at = now.as_f64();
    let today = day_of(now);
    let this = crate::baseline::digest64("case", case_id);
    let mut new = 0_u64;
    for rule in rules {
        for (part, value) in parts {
            let key = part_key(asset, rule, part, *value);
            let first: Option<i64> = conn
                .prepare_cached("SELECT first_case FROM manager_first_parts WHERE key=?1")?
                .query_row([key], |r| r.get(0))
                .optional()?;
            match first {
                Some(first) => {
                    conn.prepare_cached("UPDATE manager_first_parts SET last_at=max(last_at,?2) WHERE key=?1")?
                        .execute(params![key, at])?;
                    if first == this {
                        new = new.saturating_add(1);
                    }
                }
                None => {
                    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_first_parts", [], |r| r.get(0))?;
                    if rows >= FIRST_PARTS_MAX {
                        let n = conn.execute(
                            "DELETE FROM manager_first_parts WHERE rowid IN (SELECT rowid FROM manager_first_parts \
                             ORDER BY last_at, rowid LIMIT ?1)",
                            [rows - FIRST_PARTS_MAX + 1],
                        )?;
                        bump(conn, today, "first_parts_evicted", n as u64)?;
                    }
                    conn.prepare_cached("INSERT INTO manager_first_parts(key,first_case,last_at) VALUES(?1,?2,?3)")?
                        .execute(params![key, this, at])?;
                    new = new.saturating_add(1);
                }
            }
        }
    }
    let present: bool =
        conn.query_row("SELECT count(*)>0 FROM manager_case_novelty WHERE case_key=?1", [this], |r| r.get(0))?;
    if !present {
        let rows: i64 = conn.query_row("SELECT count(*) FROM manager_case_novelty", [], |r| r.get(0))?;
        if rows >= MAX_CASE_NOVELTY {
            let n = conn.execute(
                "DELETE FROM manager_case_novelty WHERE rowid IN (SELECT rowid FROM manager_case_novelty \
                 ORDER BY at, rowid LIMIT ?1)",
                [rows - MAX_CASE_NOVELTY + 1],
            )?;
            bump(conn, today, "case_novelty_evicted", n as u64)?;
        }
        if new > 0 {
            bump(conn, today, "first_appearance_new_part", 1)?;
        }
    }
    conn.execute(
        "INSERT INTO manager_case_novelty(case_key,new_parts,at) VALUES(?1,?2,?3) \
         ON CONFLICT(case_key) DO UPDATE SET new_parts=max(new_parts,excluded.new_parts)",
        params![this, i64::try_from(new).unwrap_or(i64::MAX), at],
    )?;
    Ok(new)
}

/// Whether case `case_id` brought a part new on its machine under its rule. No row (its parts were
/// never noted: a restart lost them, a row went past its bound, a case stored by an older build)
/// counts as new: the answer can only fail towards "first appearance".
fn brought_new_part(conn: &Connection, case_id: &str) -> Result<bool> {
    let new: Option<i64> = conn
        .query_row(
            "SELECT new_parts FROM manager_case_novelty WHERE case_key=?1",
            [crate::baseline::digest64("case", case_id)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(new.is_none_or(|n| n > 0))
}

/// Add this build's column to an older `manager_case_facts`: `record`, the number of the stored
/// agent record that names the case (`agent_records.id`). Rows an older build wrote keep it
/// empty: their case shows the reviewer no text of its own (evidence version 2 says `not_kept`).
/// An older build reads and writes the table by column name, so it ignores the column.
pub(crate) fn upgrade_case_facts(conn: &Connection) -> Result<()> {
    let present: bool = conn.query_row(
        "SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='record'",
        [],
        |r| r.get(0),
    )?;
    if !present {
        conn.execute_batch("ALTER TABLE manager_case_facts ADD COLUMN record INTEGER")?;
    }
    let shape: bool =
        conn.query_row("SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='shape'", [], |r| {
            r.get(0)
        })?;
    if !shape {
        conn.execute_batch("ALTER TABLE manager_case_facts ADD COLUMN shape INTEGER")?;
    }
    // What the sensor record says for the playbooks ([`crate::playbook::Details`]); an older
    // build ignores the column, as it does `shape`.
    let playbook: bool = conn.query_row(
        "SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='playbook'",
        [],
        |r| r.get(0),
    )?;
    if !playbook {
        conn.execute_batch("ALTER TABLE manager_case_facts ADD COLUMN playbook TEXT")?;
    }
    Ok(())
}

/// The shape kept with an open case (`manager_case_facts.shape`), if any.
fn kept_shape(conn: &Connection, case_id: &str) -> Result<Option<i64>> {
    let column: bool =
        conn.query_row("SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='shape'", [], |r| {
            r.get(0)
        })?;
    if !column {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT shape FROM manager_case_facts WHERE case_id=?1", [case_id], |r| r.get::<_, Option<i64>>(0))
        .optional()?
        .flatten())
}

/// Keep the record facts of a stored case from agent records, bounded: the oldest row goes
/// first (counted), which only makes that case's facts "not supplied".
fn keep_facts(conn: &Connection, case_id: &str, facts: RecordFacts, record: Option<i64>, now: Timestamp) -> Result<()> {
    let rows: i64 = conn.query_row("SELECT count(*) FROM manager_case_facts", [], |r| r.get(0))?;
    if rows >= MAX_CASE_FACTS {
        let n = conn.execute(
            "DELETE FROM manager_case_facts WHERE rowid IN (SELECT rowid FROM manager_case_facts \
             ORDER BY at, rowid LIMIT ?1)",
            [rows - MAX_CASE_FACTS + 1],
        )?;
        bump(conn, day_of(now), "case_facts_evicted", n as u64)?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO manager_case_facts(case_id,facts,at,record) VALUES(?1,?2,?3,?4)",
        params![case_id, facts.to_text(), now.as_f64(), record],
    )?;
    Ok(())
}

/// What is kept with an open case from agent records, read without taking it: its record facts
/// and the number of the record that names it. `None` when nothing is kept (an alert-file case,
/// a row lost or evicted); the number is `None` for a row an older build wrote.
pub(crate) fn kept_with_case(conn: &Connection, case_id: &str) -> Result<Option<(RecordFacts, Option<i64>)>> {
    let present: bool = conn.query_row(
        "SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_case_facts'",
        [],
        |r| r.get(0),
    )?;
    if !present {
        return Ok(None);
    }
    let column: bool = conn.query_row(
        "SELECT count(*)>0 FROM pragma_table_info('manager_case_facts') WHERE name='record'",
        [],
        |r| r.get(0),
    )?;
    let sql = if column {
        "SELECT facts,record FROM manager_case_facts WHERE case_id=?1"
    } else {
        "SELECT facts,NULL FROM manager_case_facts WHERE case_id=?1"
    };
    let row: Option<(String, Option<i64>)> =
        conn.query_row(sql, [case_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    Ok(row.map(|(facts, record)| (RecordFacts::from_text(&facts), record)))
}

/// Read and remove the record facts kept with a case. No row: not supplied.
fn take_facts(conn: &Connection, case_id: &str) -> Result<RecordFacts> {
    let text: Option<String> =
        conn.query_row("SELECT facts FROM manager_case_facts WHERE case_id=?1", [case_id], |r| r.get(0)).optional()?;
    conn.execute("DELETE FROM manager_case_facts WHERE case_id=?1", [case_id])?;
    Ok(text.map_or(RecordFacts::NOT_SUPPLIED, |t| RecordFacts::from_text(&t)))
}

fn text<'a>(event: &'a Map, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

/// The machine and rule a queue event names, for the first-seen table. The rule is the case's
/// rule text as normalisation wrote it: a number, or a built-in rule's code.
fn asset_and_rule(event: &Map) -> Option<(&str, &str)> {
    let asset = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str)?;
    Some((asset, text(event, "signature_id")?))
}

/// The machine and every rule of a case: its own, then the member rules of a folded case
/// ([`crate::fold`]), each once.
fn asset_and_rules(event: &Map) -> Option<(&str, Vec<&str>)> {
    let (asset, rule) = asset_and_rule(event)?;
    let mut rules = vec![rule];
    for member in crate::fold::member_rules(event) {
        if !rules.contains(&member) {
            rules.push(member);
        }
    }
    Some((asset, rules))
}

/// Note every rule of a case as fired by it and, when they are known, its parts under each rule.
fn note_all_fired(conn: &Connection, event: &Map, parts: Option<&[(&'static str, i64)]>, now: Timestamp) -> Result<()> {
    if let Some((asset, rules)) = asset_and_rules(event) {
        let case_id = text(event, "event_id").ok_or(Error::new("invalid_event"))?;
        for rule in &rules {
            note_fired(conn, asset, rule, case_id, now)?;
        }
        if let Some(parts) = parts {
            note_parts(conn, asset, &rules, parts, case_id, now)?;
        }
    }
    Ok(())
}

/// Run `work` inside a savepoint: an error rolls back only the savepoint and is counted.
fn guarded(conn: &Connection, shared: &mut Shared, work: impl FnOnce(&Connection, &mut Shared) -> Result<()>) {
    if conn.execute_batch("SAVEPOINT closing").is_err() {
        shared.stats.errors = shared.stats.errors.saturating_add(1);
        shared.stats.last_error = Some("closing_savepoint");
        return;
    }
    match work(conn, shared) {
        Ok(()) => {
            if conn.execute_batch("RELEASE closing").is_err() {
                let _ = conn.execute_batch("ROLLBACK TO closing; RELEASE closing");
                shared.stats.errors = shared.stats.errors.saturating_add(1);
                shared.stats.last_error = Some("closing_release");
            }
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK TO closing; RELEASE closing");
            shared.stats.errors = shared.stats.errors.saturating_add(1);
            shared.stats.last_error = Some(error.code());
        }
    }
}

/// What the closing step knows about one case besides the case itself.
struct Context<'a> {
    opened_at: Timestamp,
    record: RecordFacts,
    verdicts: &'a [ModelVerdict],
}

/// Category words of a rule of the built-in rule set, by its code: the native pack's labels
/// (`spud_detect::native_label`) and the finding for a line that could not be read.
pub(crate) fn coded_rule_groups(code: &str) -> Option<&'static [&'static str]> {
    if code == spud_detect::UNREADABLE_LINE_CODE {
        return Some(&["sensor_health"]);
    }
    native_rule(code).map(|r| spud_detect::native_label(r).groups)
}

/// The plain-words description of a rule of the built-in rule set, by its code. The finding for
/// a line that could not be read gets fixed words that name no program.
pub fn coded_rule_description(code: &str) -> Option<&'static str> {
    if code == spud_detect::UNREADABLE_LINE_CODE {
        return Some("A log line was too long to read.");
    }
    if let Some(text) = match code {
        "netsensor_deprecated_tls" => Some("A connection used outdated encryption or a weak cipher."),
        "netsensor_scan_burst" => Some("One host sent a sudden burst of unanswered network probes."),
        "netsensor_dns_nxdomain_spike" => Some("One host triggered an unusual burst of failed DNS lookups."),
        "netsensor_http_connect_tunnel" => Some("A host opened an HTTP proxy tunnel on the network."),
        "netsensor_l2_arp_spoof" => Some("A local network address changed hardware device unexpectedly on the wire."),
        "netsensor_l2_rogue_dhcp" => Some("An unauthorized DHCP server answered on the local network."),
        "netsensor_l2_rogue_ra" => Some("An unauthorized IPv6 router advertisement appeared on the local network."),
        "netsensor_tls_cert_anomaly" => Some("A TLS connection presented a self-issued or suspicious certificate."),
        "netsensor_quic_unpadded_initial" => Some("An under-padded QUIC Initial packet was seen on the wire."),
        "sg-shell-ast-critical-v1" => Some("A structured shell command matched a critical attack pipeline."),
        "sg-shell-ast-high-v1" => Some("A structured shell command matched a high-risk obfuscated pipeline."),
        "sg-shell-ast-medium-v1" => Some("A structured shell command matched a suspicious multi-stage pattern."),
        "otlp_agent_secret_redacted" => {
            Some("Local AI agent telemetry contained a secret-like value that was scrubbed.")
        }
        "otlp_agent_policy_block" => Some("A local AI agent tool or policy action was blocked or denied."),
        "otlp_agent_error" => Some("A local AI agent reported an error or fatal runtime event."),
        "posture_pack_violation" => Some("Host posture drifted from the declared baseline pack."),
        "sg-proc-memfd-exec-v1" => Some("A process is executing directly from memory without a file on disk."),
        "sg-proc-deleted-exe-v1" => Some("A running process is executing from a deleted binary."),
        "sg-proc-tmp-exec-v1" => Some("A process is executing from a temporary scratch directory."),
        "sg-proc-ld-preload-v1" => {
            Some("The Linux dynamic linker preload file (/etc/ld.so.preload) is present or changed.")
        }
        "sg-proc-kernel-module-v1" => Some("A new Linux kernel module was loaded after baseline."),
        "sg-persistence-change-high-v1" => {
            Some("A high-impact Linux startup, sudo, PAM, or SSH persistence file changed.")
        }
        "sg-persistence-change-v1" => Some("A Linux scheduled task or shell startup file changed."),
        "arp_mac_flip" => Some("A local network address changed hardware device unexpectedly."),
        "l2_arp_spoof" => Some("A local network address appears to belong to a different device."),
        "l2_rogue_dhcp" => Some("An unexpected DHCP server answered on the local network."),
        "l2_rogue_ra" => Some("An unexpected IPv6 router advertisement appeared on the local network."),
        "gw-forward-change" => Some("An unannounced router port-forwarding change was detected."),
        "gw-upnp-change" => Some("An unannounced router UPnP setting change was detected."),
        "gw-wan-ipv6-change" => Some("An unannounced router WAN IPv6 change was detected."),
        "gw-ips-mode-change" => Some("An unannounced router intrusion-prevention setting change was detected."),
        "gw-remote-management-change" => Some("An unannounced router remote-management change was detected."),
        "dns-client-outlier" => Some("One host sent far more DNS lookups than its 14-day baseline."),
        "shell_download_exec" => Some("Local check: a command downloaded remote content straight into a shell."),
        "shell_encoded_exec" => Some("Local check: a command decoded hidden text straight into a shell."),
        "shell_secret_exfil" => Some("Local check: a command read a credential file and sent data over the network."),
        "shell_reverse_shell" => Some("Local check: a command tried to open a remote reverse shell."),
        "shell_persistence_write" => Some("Local check: a command modified a startup or login persistence file."),
        "shell_destructive_wipe" => Some("Local check: a command tried to wipe files or overwrite a raw disk."),
        "agent_secret_access" => Some("Local check: an AI agent tool accessed a sensitive key or credential file."),
        "agent_secret_exfil_sequence" => {
            Some("Local check: an AI agent session read a credential and then used the network.")
        }
        "agent_persistence_write" => {
            Some("Local check: an AI agent tried to change a startup or login persistence file.")
        }
        "agent_destructive_command" => {
            Some("Local check: an AI agent tried to run a destructive wipe or disk overwrite.")
        }
        "agent_download_exec" => Some("Local check: an AI agent downloaded remote content straight into a shell."),
        "agent_reverse_shell" => Some("Local check: an AI agent tried to open a remote reverse shell."),
        "agent_stager_sequence" => Some("Local check: an AI agent downloaded content and then ran a script."),
        _ => None,
    } {
        return Some(text);
    }
    native_rule(code).map(|r| spud_detect::native_label(r).description)
}

fn native_rule(code: &str) -> Option<spud_detect::Rule> {
    use spud_detect::Rule;
    const ALL: [Rule; 8] = [
        Rule::SourceLoss,
        Rule::AccountChange,
        Rule::TrustChange,
        Rule::ServicePersistence,
        Rule::DefenderFailure,
        Rule::ManagementAuth,
        Rule::CronSuccess,
        Rule::PrivilegeDenied,
    ];
    // A new rule in the pack must be added above: this match has no catch-all.
    let _complete = |r: Rule| match r {
        Rule::SourceLoss
        | Rule::AccountChange
        | Rule::TrustChange
        | Rule::ServicePersistence
        | Rule::DefenderFailure
        | Rule::ManagementAuth
        | Rule::CronSuccess
        | Rule::PrivilegeDenied => (),
    };
    ALL.into_iter().find(|r| r.code() == code)
}

/// The rule facts of a case's rule text: a number with its label's categories, or a built-in
/// rule's code with its own categories. A well-formed code this build does not know gets no
/// categories, which the never-list keeps open as an unrecognised rule.
fn rule_facts(signature: &str, level: u8) -> std::result::Result<RuleFacts, &'static str> {
    if let Ok(id) = signature.parse::<u32>() {
        let categories: &[&str] = spud_detect::rule_label(id).map(|l| l.groups).unwrap_or(&[]);
        return RuleFacts::new(id, level, categories).map_err(|_| "rule_facts_invalid");
    }
    if !ac::facts::valid_rule_code(signature) {
        return Err("rule_code_invalid");
    }
    RuleFacts::from_code(signature, level, coded_rule_groups(signature).unwrap_or(&[]))
        .map_err(|_| "rule_facts_invalid")
}

/// Build the facts from what the manager really has, or say why it cannot decide.
fn facts(
    conn: &Connection,
    shared: &Shared,
    board: &ClassBoard,
    event: &Map,
    cx: &Context<'_>,
    now: Timestamp,
) -> Result<std::result::Result<CaseFacts, &'static str>> {
    let Some(case_id) = text(event, "event_id").and_then(|id| CaseRef::parse(id).ok()) else {
        return Ok(Err("case_id_invalid"));
    };
    let Some(signature) = text(event, "signature_id") else { return Ok(Err("rule_id_not_numeric")) };
    let Some(level) = event.get("detector_severity_raw").and_then(Value::as_i64).and_then(|l| u8::try_from(l).ok())
    else {
        return Ok(Err("rule_level_missing"));
    };
    let rule = match rule_facts(signature, level) {
        Ok(rule) => rule,
        Err(reason) => return Ok(Err(reason)),
    };
    let Some(severity) = text(event, "detector_severity").and_then(Severity::parse) else {
        return Ok(Err("severity_missing"));
    };
    let asset = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str);
    let machine = match asset.and_then(|a| shared.machines.get(a).map(|p| (a, *p))) {
        Some((asset, protected)) => match Machine::mapped(asset, Fact::from_bool(protected)) {
            Ok(machine) => machine,
            Err(_) => Machine::Unmapped,
        },
        None => Machine::Unmapped,
    };
    let Ok(digest) = spud_proto::Sha256Hex::parse(spud_proto::digest::digest_map(event).as_str()) else {
        return Ok(Err("digest_invalid"));
    };
    let addresses: Vec<&str> = ["src_ip", "dst_ip"].iter().filter_map(|k| text(event, k)).collect();
    let Ok(addresses) = ac::Addresses::new(&addresses) else { return Ok(Err("addresses_invalid")) };
    let id = rule.id();
    let mut f = CaseFacts::new(case_id.clone(), cx.opened_at, rule, severity, machine, digest);
    // Looked up by the rule text exactly as the first-seen row was written. A folded case is a
    // first appearance when any of its member rules is one on its machine.
    f.first_appearance = match asset_and_rules(event) {
        _ if cx.record.announced => Fact::No,
        Some((asset, rules)) => {
            let mut first = Fact::No;
            for rule in rules {
                if first_appearance(conn, asset, rule, case_id.as_str())? == Fact::Yes {
                    first = Fact::Yes;
                }
            }
            // A rule already seen on the machine, with an account, command, source address or
            // path it has not been seen with there: a first appearance too.
            if first == Fact::No && brought_new_part(conn, case_id.as_str())? {
                first = Fact::Yes;
            }
            first
        }
        None => Fact::Yes,
    };
    let numbered = f.rule.code().is_none();
    // A member rule on the never-list keeps a folded case on it.
    let members: Vec<u32> = crate::fold::member_rules(event).iter().filter_map(|r| r.parse::<u32>().ok()).collect();
    f.never_login_account =
        Fact::from_bool((numbered && id == NEVER_LOGIN_RULE) || members.contains(&NEVER_LOGIN_RULE));
    f.root_shell_without_session = Fact::from_bool(
        (numbered && id == ROOT_SHELL_WITHOUT_SESSION_RULE) || members.contains(&ROOT_SHELL_WITHOUT_SESSION_RULE),
    );
    f.persistence_change = cx.record.persistence_change;
    f.sensor_problem = cx.record.sensor_problem;
    f.message_too_long = cx.record.message_too_long;
    f.reopened_before = ledger::was_reopened(conn, ledger::Loc::Attached, case_id.as_str()).map_err(cases)?;
    f.addresses = addresses;
    if let Some(asset) = f.machine.asset_id() {
        // In shadow a repeat may follow an earlier would-close (a shadow anchor).
        f.anchor = ledger::find_anchor_in_mode(
            conn,
            ledger::Loc::Attached,
            asset,
            &f.rule,
            &f.addresses.key(),
            now,
            shared.policy.repeat_window_secs,
            board.mode(&shared.policy, ClosingClass::RepeatOfClosed),
        )
        .map_err(cases)?;
    }
    f.verdicts = cx.verdicts.to_vec();
    Ok(Ok(f))
}

/// The board with every class in shadow, for today.
fn board(conn: &Connection, shared: &mut Shared, today: i64, cases_today: u64) -> Result<ClassBoard> {
    let mut board = match shared.board {
        Some((day, board)) if day == today => board,
        _ => {
            let mut fresh = ledger::load_board(conn, ledger::Loc::Attached, today, 0).map_err(cases)?;
            for class in ClosingClass::ALL {
                let status = fresh.get(class);
                fresh.set(class, ClassStatus { mode: ClassMode::Shadow, ..status });
            }
            shared.board = Some((today, fresh));
            fresh
        }
    };
    board.cases_today = cases_today;
    Ok(board)
}

fn day_value(conn: &Connection, day: i64, name: &str) -> Result<u64> {
    let v: Option<i64> = conn
        .query_row("SELECT value FROM manager_closing_days WHERE day=?1 AND name=?2", params![day, name], |r| r.get(0))
        .optional()?;
    Ok(u64::try_from(v.unwrap_or(0)).unwrap_or(0))
}

/// Cases decided today, counting the one about to be decided: those decided at their end and
/// those decided from a deferred row.
fn cases_today(conn: &Connection, today: i64) -> Result<u64> {
    Ok(day_value(conn, today, "decided")?.saturating_add(day_value(conn, today, "deferred_decided")?).saturating_add(1))
}

/// The day-count name prefix of a never-list hold by its basis (`<prefix><reason code>`).
fn basis_prefix(basis: ac::Basis) -> &'static str {
    match basis {
        ac::Basis::Fact => "hold_fact_",
        ac::Basis::NotSupplied => "hold_not_supplied_",
    }
}

/// Count what a decision says, under the day's names.
fn count_decision(conn: &Connection, today: i64, decision: &Decision) -> Result<()> {
    match decision {
        Decision::Closes(_) => {}
        Decision::WouldClose(outcome) => bump(conn, today, &format!("would_close_{}", outcome.class().code()), 1)?,
        Decision::StaysOpen(open) => match open.reason {
            StayReason::NeverList => {
                for hit in &open.never {
                    bump(conn, today, &format!("hold_{}", hit.kind.code()), 1)?;
                    // The same hold by what it rests on: a supplied fact, or a fact not supplied.
                    bump(conn, today, &format!("{}{}", basis_prefix(hit.basis), hit.kind.code()), 1)?;
                }
                // Each held decision once, however many reasons hold it.
                if !open.never.is_empty() {
                    bump(conn, today, "held", 1)?;
                }
            }
            StayReason::NoClassMatched => {
                bump(conn, today, "stays_open_no_class", 1)?;
                if open.unmet.iter().any(|(c, u)| *c == ClosingClass::UnreviewedAfterADay && *u == Unmet::NotOldEnough)
                {
                    bump(conn, today, "unreviewed_not_old_enough", 1)?;
                }
            }
            StayReason::MalformedFacts => bump(conn, today, "stays_open_malformed", 1)?,
        },
    }
    Ok(())
}

/// How a decided case is counted among the endings ([`crate::history`]).
#[derive(Clone, Copy, Debug)]
struct End {
    /// The case's shape; `None` (not counted) for a case not from agent records or one whose
    /// shape was lost.
    shape: Option<i64>,
    /// A would-be case (`cases = "shadow"`), decided when it is made.
    would_be: bool,
    /// The number of the stored record that names the case (kept for line 1 only; `None`
    /// while line 1 is off).
    named: Option<i64>,
}

/// Count how a case ended, in the closing transaction.
fn note_ending(conn: &Connection, today: i64, event: &Map, end: End, decision: &Decision) -> Result<()> {
    let Some(ending) = crate::history::ending_of(decision) else { return Ok(()) };
    let (Some((machine, rule)), Some(shape), Some(id)) = (asset_and_rule(event), end.shape, text(event, "event_id"))
    else {
        return bump(conn, today, "ending_without_shape", 1);
    };
    crate::history::record(conn, id, &crate::history::Kind { machine, rule, shape }, &ending, end.would_be, today)?;
    Ok(())
}

/// A case decided again (after its review, or when its deferred decision fell due): its one
/// count moves to the new ending.
fn note_ending_again(conn: &Connection, id: &str, today: i64, decision: &Decision) -> Result<()> {
    let (Some(ending), Some((machine, rule, shape, would_be))) =
        (crate::history::ending_of(decision), crate::history::linked(conn, id)?)
    else {
        return Ok(());
    };
    crate::history::record(
        conn,
        id,
        &crate::history::Kind { machine: &machine, rule: &rule, shape },
        &ending,
        would_be,
        today,
    )?;
    Ok(())
}

/// Decide one case and record the answer. Inside the caller's savepoint.
fn decide_one(
    conn: &Connection,
    shared: &mut Shared,
    event: &Map,
    cx: &Context<'_>,
    now: Timestamp,
    end: Option<End>,
) -> Result<()> {
    let today = day_of(now);
    let board = board(conn, shared, today, cases_today(conn, today)?)?;
    let facts = match facts(conn, shared, &board, event, cx, now)? {
        Ok(facts) => facts,
        Err(reason) => {
            bump(conn, today, &format!("not_decided_{reason}"), 1)?;
            // A case of the flow, gateway or storage input carries no rule level, so no rule
            // here decides it and nothing above is written for it. Line 1 is still offered it
            // at its end, as a case the rules alone keep open; the offer writes line 1's own
            // tables only, in a savepoint of its own.
            if shared.front_candidates
                && let Some(end) = end
                && crate::review_native::Native::of(event).is_some()
            {
                let offer = crate::front_store::Offer {
                    event,
                    would_be: end.would_be,
                    facts: cx.record,
                    named: end.named,
                    opened: cx.opened_at.as_f64(),
                    rules_closed: false,
                };
                offer_front(conn, shared, &offer, now);
            }
            return Ok(());
        }
    };
    let decision = ac::decide(&facts, &shared.policy, &board, now);
    bump(conn, today, "decided", 1)?;
    count_rules_alone(conn, shared, &board, &facts, now)?;
    if let Decision::Closes(_) = &decision {
        // Impossible with an all-shadow board; never applied in this build.
        shared.stats.refused_live = shared.stats.refused_live.saturating_add(1);
        return Ok(());
    }
    count_decision(conn, today, &decision)?;
    if let Decision::WouldClose(outcome) = &decision
        && outcome.class() == ClosingClass::RepeatOfClosed
        && facts.anchor.as_ref().is_some_and(|a| a.shadow)
    {
        bump(conn, today, "shadow_anchor_would_close", 1)?;
    }
    ledger::apply(conn, &decision, None).map_err(cases)?;
    if let Decision::WouldClose(_) = &decision
        && let Some(asset) = facts.machine.asset_id()
    {
        // The daily caps, in trial: counted, never applied.
        let over = crate::closing_caps::count_would_close(
            conn,
            &shared.caps,
            today,
            asset,
            facts.rule.id(),
            facts.rule.code(),
        )?;
        bump(conn, today, "cap_machine_over", u64::from(over.machine))?;
        bump(conn, today, "cap_pattern_over", u64::from(over.pattern))?;
        bump(conn, today, "cap_any_over", u64::from(over.machine || over.pattern))?;
    }
    if let Some(end) = end {
        note_ending(conn, today, event, end, &decision)?;
    }
    if deferred::deferrable(&decision) {
        match deferred::put_deferred(conn, ledger::Loc::Attached, &facts, &shared.policy, now).map_err(cases)? {
            deferred::Put::New { .. } => bump(conn, today, "deferred_put", 1)?,
            deferred::Put::Already { .. } => {}
            deferred::Put::WasEvicted | deferred::Put::AlreadyDecided => bump(conn, today, "deferred_refused", 1)?,
        }
    }
    if end.is_some_and(|e| e.would_be)
        && (matches!(decision, Decision::WouldClose(_)) || deferred::deferrable(&decision))
    {
        keep_shadow_event(conn, event, cx.opened_at)?;
    }
    if shared.front_candidates
        && let Some(end) = end
    {
        // Whether the rules alone (no model's answer) would close it: the decision made, or
        // the same facts decided again without the verdicts. Only read; nothing is written.
        let rules_closed = if facts.verdicts.is_empty() {
            matches!(decision, Decision::WouldClose(_))
        } else {
            let mut alone = facts.clone();
            alone.verdicts.clear();
            matches!(ac::decide(&alone, &shared.policy, &board, now), Decision::WouldClose(_) | Decision::Closes(_))
        };
        let offer = crate::front_store::Offer {
            event,
            would_be: end.would_be,
            facts: cx.record,
            named: end.named,
            opened: cx.opened_at.as_f64(),
            rules_closed,
        };
        offer_front(conn, shared, &offer, now);
    }
    Ok(())
}

/// Keep the normalized event alongside the closing or deferred decision, in the same transaction.
fn keep_shadow_event(conn: &Connection, event: &Map, opened_at: Timestamp) -> Result<()> {
    let id = text(event, "event_id").ok_or(Error::new("invalid_event"))?;
    let body = spud_proto::canonical::to_string(&Value::Object(event.clone()));
    if body.len() > spud_proto::strict::Limits::EVENT.max_bytes {
        return Err(Error::new("shadow_sample_event_size"));
    }
    let digest = spud_proto::digest::digest_map(event);
    // A retry is idempotent. A conflicting body cannot replace the evidence of the first decision.
    let kept = conn.execute(
        "INSERT INTO closings.phone_shadow_events(id,body,digest,opened) VALUES(?1,?2,?3,?4)
         ON CONFLICT(id) DO UPDATE SET digest=excluded.digest WHERE digest=excluded.digest",
        params![id, body, digest.as_str(), opened_at.as_f64()],
    )?;
    if kept != 1 {
        return Err(Error::new("shadow_sample_event_conflict"));
    }
    Ok(())
}

/// Offer a decided case to line 1 in a savepoint of its own: a failure rolls back the offer
/// only, and is counted; the decision stands.
fn offer_front(conn: &Connection, shared: &mut Shared, offer: &crate::front_store::Offer<'_>, now: Timestamp) {
    if conn.execute_batch("SAVEPOINT front").is_err() {
        shared.front_offer_errors = shared.front_offer_errors.saturating_add(1);
        return;
    }
    match crate::front_store::offer(conn, offer, now.as_f64()) {
        Ok(()) => {
            if conn.execute_batch("RELEASE front").is_err() {
                let _ = conn.execute_batch("ROLLBACK TO front; RELEASE front");
                shared.front_offer_errors = shared.front_offer_errors.saturating_add(1);
            }
        }
        Err(_) => {
            let _ = conn.execute_batch("ROLLBACK TO front; RELEASE front");
            shared.front_offer_errors = shared.front_offer_errors.saturating_add(1);
        }
    }
}

/// Keep an ended case for line 2 in advice mode, in a savepoint of its own: a failure rolls back
/// the offer only, and is counted; the decision stands. Called after the case's decision, which
/// it never reads or changes.
fn offer_advice(conn: &Connection, shared: &mut Shared, offer: &crate::review_store::AdviceOffer<'_>, now: Timestamp) {
    if conn.execute_batch("SAVEPOINT advice").is_err() {
        shared.advice_offer_errors = shared.advice_offer_errors.saturating_add(1);
        return;
    }
    match crate::review_store::put_advice(conn, offer, now.as_f64()) {
        Ok(()) => {
            if conn.execute_batch("RELEASE advice").is_err() {
                let _ = conn.execute_batch("ROLLBACK TO advice; RELEASE advice");
                shared.advice_offer_errors = shared.advice_offer_errors.saturating_add(1);
            }
        }
        Err(_) => {
            let _ = conn.execute_batch("ROLLBACK TO advice; RELEASE advice");
            shared.advice_offer_errors = shared.advice_offer_errors.saturating_add(1);
        }
    }
}

/// The name of the reviewer's day count of cases decided with a model's answer that the closing
/// step would also have closed without it (`review.today.rules_could_close` in health).
pub(crate) const RULES_COULD_CLOSE: &str = "rules_could_close";

/// For a case decided with a model's answer: decide it once more on the same facts and the same
/// board without the answer, and count it when that would close it too. Only counted: the
/// decision made is the one with the answer, and nothing here writes a ledger row.
fn count_rules_alone(
    conn: &Connection,
    shared: &Shared,
    board: &ClassBoard,
    facts: &CaseFacts,
    now: Timestamp,
) -> Result<()> {
    if facts.verdicts.is_empty() {
        return Ok(());
    }
    let mut alone = facts.clone();
    alone.verdicts.clear();
    if matches!(ac::decide(&alone, &shared.policy, board, now), Decision::WouldClose(_) | Decision::Closes(_)) {
        crate::review_store::bump_if_kept(conn, crate::review_store::day_of(now.as_f64()), RULES_COULD_CLOSE)?;
    }
    Ok(())
}

/// The closing step is on (the live loop opened it).
pub(crate) fn is_on(slot: &Slot) -> bool {
    lock(slot).is_ok_and(|s| s.is_some())
}

fn shared_review_candidates(shared: &Shared) -> bool {
    shared.review_candidates
}

fn with_shared(slot: &Slot, work: impl FnOnce(&mut Shared)) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        work(shared);
    }
}

/// Whether this process collects playbook details during sensor admission.
pub(crate) fn playbooks_on(slot: &Slot) -> Result<bool> {
    Ok(lock(slot)?.as_ref().is_some_and(|shared| shared.playbooks.on()))
}

/// An alert-file case's first appearance and ancillary playbook proposal.
pub(crate) fn on_admission(slot: &Slot, conn: &Connection, event: &Map, now: Timestamp) {
    with_shared(slot, |shared| {
        guarded(conn, shared, |conn, shared| {
            if asset_and_rule(event).is_some() {
                let parts = event_parts(event);
                note_all_fired(conn, event, Some(&parts), now)?;
                crate::playbook_shadow::on_start(conn, &mut shared.playbooks, event, now);
            }
            Ok(())
        });
    });
}

/// Keep the sensor facts and novelty in the queue transaction. A duplicate bypasses the hook,
/// so any required write failure must roll back the case as well.
pub(crate) fn on_sensor_admission(
    slot: &Slot,
    conn: &Connection,
    event: &Map,
    prepared: &crate::agent_decide::PreparedAdmission,
    now: Timestamp,
) -> Result<()> {
    let mut guard = lock(slot)?;
    let Some(shared) = guard.as_mut() else { return Ok(()) };
    if asset_and_rule(event).is_none() {
        return Ok(());
    }
    let required = (|| {
        let case_id = text(event, "event_id").ok_or(Error::new("invalid_event"))?;
        note_all_fired(conn, event, Some(&prepared.parts), now)?;
        if let Some(facts) = prepared.facts {
            keep_facts(conn, case_id, facts, prepared.named, now)?;
            let changed = conn.execute(
                "UPDATE manager_case_facts SET shape=?2,playbook=?3 WHERE case_id=?1",
                params![case_id, prepared.shape, prepared.details],
            )?;
            if changed != 1 {
                return Err(Error::new("closing_case_facts_missing"));
            }
        }
        Ok(())
    })();
    if let Err(error) = &required {
        shared.stats.errors = shared.stats.errors.saturating_add(1);
        shared.stats.last_error = Some(error.code());
    }
    required?;
    crate::playbook_shadow::on_start(conn, &mut shared.playbooks, event, now);
    Ok(())
}

/// Decide a queue case that is being finished with `result`, in `conn`'s transaction, with the
/// reviewer's verdicts if any. A case from agent records gets the record facts kept with it.
/// The playbook step records its shadow outcome after the decision.
fn decide_finishing(
    slot: &Slot,
    conn: &Connection,
    event: &Map,
    verdicts: &[ModelVerdict],
    result: &Map,
    now: Timestamp,
) {
    with_shared(slot, |shared| {
        if shared.paused {
            shared.stats.skipped_paused = shared.stats.skipped_paused.saturating_add(1);
            shared.playbooks.skip_paused(1);
            return;
        }
        // Advice mode: what the case is kept for line 2 with, taken below while deciding.
        let mut advice: Option<(Timestamp, RecordFacts, Option<i64>)> = None;
        // The playbook step: what was kept with the case, read below before it is taken.
        let agent = crate::agent_decide::is_agent_case(event);
        let mut kept = if agent { crate::playbook::Kept::Lost } else { crate::playbook::Kept::NotAgent };
        let mut details = None;
        guarded(conn, shared, |conn, shared| {
            let id = text(event, "event_id").ok_or(Error::new("invalid_event"))?;
            // The record that names the case, for line 1 and advice only (read before the facts
            // are taken).
            let named =
                if (shared.front_candidates || shared.advice_candidates) && crate::agent_decide::is_agent_case(event) {
                    kept_with_case(conn, id)?.and_then(|(_, named)| named)
                } else {
                    None
                };
            let (record, shape) = if crate::agent_decide::is_agent_case(event) {
                let shape = kept_shape(conn, id)?;
                let present = shared.playbooks.on() && kept_with_case(conn, id)?.is_some();
                if shared.playbooks.on() {
                    details = crate::playbook_shadow::kept_details(conn, id)?;
                }
                let facts = take_facts(conn, id)?;
                if present {
                    kept = crate::playbook::Kept::Facts(facts);
                }
                (facts, shape)
            } else {
                (RecordFacts::NOT_SUPPLIED, None)
            };
            let cx = Context { opened_at: opened_at(conn, id, now), record, verdicts };
            if shared.advice_candidates {
                advice = Some((cx.opened_at, record, named));
            }
            decide_one(conn, shared, event, &cx, now, Some(End { shape, would_be: false, named }))?;
            // The case has ended: what it brought is in the part rows; its own row goes.
            conn.execute(
                "DELETE FROM manager_case_novelty WHERE case_key=?1",
                [crate::baseline::digest64("case", id)],
            )?;
            Ok(())
        });
        // After the decision, whatever it was: the case is kept for advice as it ended.
        if let Some((opened, facts, named)) = advice {
            let offer = crate::review_store::AdviceOffer {
                event,
                would_be: false,
                facts,
                named,
                record: None,
                opened: opened.as_f64(),
            };
            offer_advice(conn, shared, &offer, now);
        }
        let ending = crate::playbook_shadow::Ending {
            kept,
            details,
            would_be: false,
            real_end: crate::playbook_shadow::real_end(result),
        };
        crate::playbook_shadow::on_end(conn, &mut shared.playbooks, event, ending, now);
    });
}

fn opened_at(conn: &Connection, id: &str, fallback: Timestamp) -> Timestamp {
    conn.query_row("SELECT created FROM events WHERE id=?1", [id], |r| r.get::<_, f64>(0))
        .ok()
        .and_then(|c| Timestamp::from_secs_f64(c).ok())
        .unwrap_or(fallback)
}

/// Finish a claimed case exactly as the work queue does (`spud_core::queue::finish_in`, the
/// statements `WorkQueue::finish` itself runs), with the closing decision in the same
/// transaction. Without a closing step this is the work queue's own finish.
pub(crate) fn finish(
    manager: &mut Manager,
    claim: &spud_core::queue::Claim,
    result: &Map,
    verdicts: &[ModelVerdict],
    now: Timestamp,
) -> Result<()> {
    let slot = manager.closing_slot().clone();
    if lock(&slot)?.is_none() {
        return Ok(manager.queue.0.finish(claim, result, now)?);
    }
    let actions = manager.actions_slot().clone();
    let tx = manager.queue.0.db_mut().immediate()?;
    decide_finishing(&slot, &tx, &claim.event, verdicts, result, now);
    // A reviewer's verdict on a case some action class would have acted on (shadow).
    crate::actions::on_case_end(&actions, &tx, &claim.event, result, now);
    spud_core::queue::finish_in(&tx, claim, result, now)?;
    tx.commit()?;
    Ok(())
}

/// The reviewer's wait-budget expiry: up to `limit` cases waiting since `before` end as
/// `incomplete` with `result`, each decided in the same transaction. Returns how many.
pub(crate) fn expire_waiting(
    manager: &mut Manager,
    result: &Map,
    before: f64,
    limit: u32,
    now: Timestamp,
) -> Result<usize> {
    let slot = manager.closing_slot().clone();
    let text = spud_proto::canonical::to_string(&Value::Object(result.clone()));
    let tx = manager.queue.0.db_mut().immediate()?;
    let rows: Vec<(String, String)> = {
        let mut statement = tx.prepare(
            "SELECT id,body FROM events WHERE (state='pending' OR (state='processing' AND lease_until<=?1)) \
             AND created<=?2 ORDER BY created,id LIMIT ?3",
        )?;
        let found = statement.query_map(params![now.as_f64(), before, limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        found.collect::<std::result::Result<_, _>>()?
    };
    for (id, body) in &rows {
        if let Ok(Value::Object(event)) = spud_proto::strict::parse(body.as_bytes(), &spud_proto::strict::Limits::EVENT)
        {
            decide_finishing(&slot, &tx, &event, &[], result, now);
        }
        tx.execute(
            "UPDATE events SET state='incomplete', result=?1, updated=?2, lease_token=NULL, lease_until=NULL WHERE id=?3",
            params![text, now.as_f64(), id],
        )?;
    }
    tx.commit()?;
    Ok(rows.len())
}

/// One would-be case from agent records (`cases = "shadow"`): the record it would be made from.
pub(crate) struct WouldBe {
    pub record: Value,
    pub facts: RecordFacts,
    /// A case to be admitted (`cases = "on"`): its facts are saved for the admission hook.
    pub case: bool,
    /// The stored agent record it came from (`agent_records.id`), for the decision export.
    pub record_id: Option<i64>,
    /// The stored agent record that names the case (for a folded case its most significant
    /// member; otherwise `record_id`): the record the reviewer's evidence is made from.
    pub named: Option<i64>,
    /// The case's shape ([`crate::baseline`]), for counting how it ended ([`crate::history`]).
    pub shape: Option<i64>,
    /// The case's own record (for a folded case, the record that names it) came from a source a
    /// local account cannot forge ([`crate::actions::source_authenticated`]). Kept beside the
    /// case, never in its stored facts.
    pub authenticated: bool,
}

/// Record the record feeds' findings ([`crate::record_feeds`]) in the playbook step, in one
/// queue transaction, each as a would-be case decided at once (its own savepoint; an error is
/// counted by the step). Nothing else of the closing step sees them: no closing decision, no
/// review, no first-seen row. Refused (nothing recorded, the caller counts them) while the
/// closing step is not open, is paused, or the playbooks are off.
pub(crate) fn record_feed_findings(manager: &mut Manager, findings: &[Map], now: Timestamp) -> Result<()> {
    let slot = manager.closing_slot().clone();
    let skip = lock(&slot).map(|g| g.as_ref().is_none_or(|s| s.paused || !s.playbooks.on())).unwrap_or(true);
    if skip {
        with_shared(&slot, |s| s.playbooks.skip_paused(findings.len() as u64));
        return Err(Error::new("playbooks_not_recording"));
    }
    let tx = manager.queue.0.db_mut().immediate()?;
    with_shared(&slot, |shared| {
        for event in findings {
            let ending = crate::playbook_shadow::Ending {
                kept: crate::playbook::Kept::NotAgent,
                details: None,
                would_be: true,
                real_end: "feed_record".to_owned(),
            };
            crate::playbook_shadow::on_end(&tx, &mut shared.playbooks, event, ending, now);
        }
    });
    tx.commit()?;
    Ok(())
}

/// Decide a deciding batch's would-be cases in one queue transaction. Never fails the batch:
/// an error is counted.
pub(crate) fn decide_would_be(manager: &mut Manager, collector: &str, items: Vec<WouldBe>, now: Timestamp) {
    if items.is_empty() {
        return;
    }
    let slot = manager.closing_slot().clone();
    let skip = lock(&slot).map(|g| g.as_ref().is_none_or(|s| s.paused)).unwrap_or(true);
    if skip {
        with_shared(&slot, |s| {
            s.stats.skipped_paused = s.stats.skipped_paused.saturating_add(items.len() as u64);
            s.playbooks.skip_paused(items.len() as u64);
        });
        return;
    }
    let outcome = (|| -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        for item in items {
            use spud_core::recovery::Normalizer;
            let fixture = crate::fixture::PinnedFixture {
                collector: collector.to_owned(),
                sha256: spud_proto::digest::digest_value(&item.record).as_str().to_owned(),
                records: Vec::new(),
                shadow: true,
                input: Some(crate::agent_decide::INPUT_NAME),
            };
            // Exactly the event the queue would store for this record.
            let Ok(event) = crate::adapters::FixtureNormalizer(&fixture).normalize(&item.record) else { continue };
            let parts = record_parts(&item.record);
            with_shared(&slot, |shared| {
                guarded(&tx, shared, |conn, shared| {
                    note_all_fired(conn, &event, Some(&parts), now)?;
                    let cx = Context { opened_at: now, record: item.facts, verdicts: &[] };
                    decide_one(
                        conn,
                        shared,
                        &event,
                        &cx,
                        now,
                        Some(End { shape: item.shape, would_be: true, named: item.named }),
                    )
                });
                // The playbook step: a would-be case starts and is decided at once, so its start
                // proposals first, then its outcome, each in a savepoint of its own.
                crate::playbook_shadow::on_start(&tx, &mut shared.playbooks, &event, now);
                let ending = crate::playbook_shadow::Ending {
                    kept: crate::playbook::Kept::Facts(item.facts),
                    details: Some(crate::playbook::Details::from_record(&item.record)),
                    would_be: true,
                    real_end: "would_be".to_owned(),
                };
                crate::playbook_shadow::on_end(&tx, &mut shared.playbooks, &event, ending, now);
                // Kept for the model reviewer in a savepoint of its own: a failure here never
                // undoes the decision above.
                if shared_review_candidates(shared) {
                    guarded(&tx, shared, |conn, _| {
                        crate::review_store::put_would_be(
                            conn,
                            &event,
                            item.record_id,
                            item.named,
                            &item.facts.to_text(),
                            now.as_f64(),
                        )
                    });
                }
                // Advice mode: kept for line 2 after its decision, which it never changes.
                if shared.advice_candidates {
                    let offer = crate::review_store::AdviceOffer {
                        event: &event,
                        would_be: true,
                        facts: item.facts,
                        named: item.named,
                        record: item.record_id,
                        opened: now.as_f64(),
                    };
                    offer_advice(&tx, shared, &offer, now);
                }
            });
        }
        tx.commit()?;
        Ok(())
    })();
    if let Err(error) = outcome {
        with_shared(&slot, |s| {
            s.stats.errors = s.stats.errors.saturating_add(1);
            s.stats.last_error = Some(error.code());
        });
    }
}

/// A would-be case from agent records came back from the model reviewer: decide it again with
/// the verdict, in one queue transaction, and give the action step its review at the case's end.
///
/// A would-be case has no end of its own: it was decided once when it was made, without a
/// verdict. If that decision recorded an outcome (a would-close), nothing more is decided. If it
/// stayed open, it is decided now with exactly the facts a case would have at its end plus the
/// verdict; a would-close is recorded in the ledger as for any case, and its deferred row (the
/// "unreviewed after a day" decision that was waiting) is removed, because the case is no
/// longer unreviewed. Without a verdict (an invalid answer, a timeout) nothing changes and the
/// deferred row stays. Never fails: an error is counted.
pub(crate) fn decide_reviewed(
    manager: &mut Manager,
    event: &Map,
    facts: RecordFacts,
    opened_at: Timestamp,
    verdicts: &[ModelVerdict],
    result: &Map,
    now: Timestamp,
) {
    let slot = manager.closing_slot().clone();
    let actions = manager.actions_slot().clone();
    let outcome = (|| -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        if !verdicts.is_empty() {
            with_shared(&slot, |shared| {
                if shared.paused {
                    shared.stats.skipped_paused = shared.stats.skipped_paused.saturating_add(1);
                    return;
                }
                guarded(&tx, shared, |conn, shared| decide_again(conn, shared, event, facts, opened_at, verdicts, now));
            });
        }
        crate::actions::on_case_end(&actions, &tx, event, result, now);
        tx.commit()?;
        Ok(())
    })();
    if let Err(error) = outcome {
        with_shared(&slot, |s| {
            s.stats.errors = s.stats.errors.saturating_add(1);
            s.stats.last_error = Some(error.code());
        });
    }
}

fn decide_again(
    conn: &Connection,
    shared: &mut Shared,
    event: &Map,
    facts: RecordFacts,
    opened_at: Timestamp,
    verdicts: &[ModelVerdict],
    now: Timestamp,
) -> Result<()> {
    let today = day_of(now);
    let id = text(event, "event_id").ok_or(Error::new("invalid_event"))?;
    let decided: i64 =
        conn.query_row("SELECT count(*) FROM closings.auto_outcomes WHERE case_id=?1", [id], |r| r.get(0))?;
    if decided > 0 {
        return bump(conn, today, "review_after_outcome", 1);
    }
    let board = board(conn, shared, today, cases_today(conn, today)?)?;
    let cx = Context { opened_at, record: facts, verdicts };
    let facts = match self::facts(conn, shared, &board, event, &cx, now)? {
        Ok(facts) => facts,
        Err(reason) => return bump(conn, today, &format!("not_decided_{reason}"), 1),
    };
    let decision = ac::decide(&facts, &shared.policy, &board, now);
    count_rules_alone(conn, shared, &board, &facts, now)?;
    bump(conn, today, "review_decided_again", 1)?;
    crate::review_store::bump(conn, today, "would_be_decided_again", 1)?;
    if deferred::remove_deferred(conn, ledger::Loc::Attached, id).map_err(cases)? {
        bump(conn, today, "deferred_dropped_reviewed", 1)?;
    }
    match &decision {
        Decision::Closes(_) => {
            // Impossible with an all-shadow board; never applied in this build.
            shared.stats.refused_live = shared.stats.refused_live.saturating_add(1);
            return Ok(());
        }
        Decision::WouldClose(outcome) => bump(conn, today, &format!("would_close_{}", outcome.class().code()), 1)?,
        Decision::StaysOpen(_) => bump(conn, today, "review_stays_open", 1)?,
    }
    ledger::apply(conn, &decision, None).map_err(cases)?;
    if matches!(decision, Decision::WouldClose(_)) {
        keep_shadow_event(conn, event, opened_at)?;
    }
    note_ending_again(conn, id, today, &decision)?;
    Ok(())
}

/// Once a day, outside the pressure pause: drop ledger rows and day counts older than
/// [`KEEP_DAYS`], and record facts kept for cases that are no longer open.
pub(crate) fn upkeep(manager: &mut Manager, now: Timestamp) -> Result<()> {
    let slot = manager.closing_slot().clone();
    let today = day_of(now);
    let policy = lock(&slot)?.as_ref().filter(|s| s.pruned_day != today).map(|s| s.policy.clone());
    let Some(policy) = policy else {
        return Ok(());
    };
    let tx = manager.queue.0.db_mut().immediate()?;
    // The daily sample of what would have been closed, for a person (before the prune, which
    // keeps sampled rows waiting for a check).
    let drawn = crate::closing_caps::draw_due_now(&tx, &policy, today, now.as_f64())?;
    bump(&tx, today, "sample_days_drawn", u64::from(drawn))?;
    ledger::prune(&tx, ledger::Loc::Attached, today, KEEP_DAYS).map_err(cases)?;
    // Keep deferred candidates until decided and all candidates through the draw. A sampled
    // original follows the existing review window, even when a disagreement keeps its ledger
    // mark permanently.
    tx.execute(
        "DELETE FROM closings.phone_shadow_events AS e
         WHERE NOT EXISTS (SELECT 1 FROM closings.deferred_decisions WHERE case_id=e.id)
         AND NOT EXISTS (SELECT 1 FROM closings.auto_outcomes WHERE case_id=e.id
             AND (sampled_day>=?2 OR day>=?1))",
        params![today, today.saturating_sub(ledger::SAMPLE_CHECK_KEEP_DAYS)],
    )?;
    tx.execute("DELETE FROM manager_closing_days WHERE day<?1", [today.saturating_sub(KEEP_DAYS)])?;
    tx.execute(
        "DELETE FROM manager_case_facts WHERE case_id NOT IN \
         (SELECT id FROM events WHERE state IN ('pending','processing'))",
        [],
    )?;
    let gone = crate::history::prune(&tx, today)?;
    bump(&tx, today, "history_evicted", gone)?;
    crate::playbook_shadow::prune(&tx, today, now)?;
    tx.commit()?;
    with_shared(&slot, |s| s.pruned_day = today);
    Ok(())
}

/// The day's name for what one deferred row came to.
fn due_name(due: &deferred::Due) -> &'static str {
    match due {
        deferred::Due::Decided { .. } => "deferred_decided",
        deferred::Due::NotDue => "deferred_not_due",
        deferred::Due::Postponed { .. } => "deferred_postponed",
        deferred::Due::Gone => "deferred_dropped_gone",
        deferred::Due::Unreadable => "deferred_dropped_unreadable",
        deferred::Due::HeldEarlierDisputed { .. } => "deferred_dropped_disputed",
        deferred::Due::CaseNotOpen => "deferred_dropped_case_not_open",
    }
}

/// In upkeep, outside the pressure pause: decide at most [`DEFERRED_PER_UPKEEP`] deferred rows
/// that are due, each in its own short transaction. A row that fails is counted, rolled back
/// (it stays and is tried again later) and the next row is tried; this never fails upkeep.
pub(crate) fn decide_deferred(manager: &mut Manager, now: Timestamp) {
    let slot = manager.closing_slot().clone();
    let skip = lock(&slot).map(|g| g.as_ref().is_none_or(|s| s.paused)).unwrap_or(true);
    if skip {
        return;
    }
    let today = day_of(now);
    let rows = match deferred::take_due(manager.queue.0.db().conn(), ledger::Loc::Attached, now, DEFERRED_PER_UPKEEP) {
        Ok(rows) => rows,
        Err(error) => {
            with_shared(&slot, |s| {
                s.stats.errors = s.stats.errors.saturating_add(1);
                s.stats.last_error = Some(error.code());
            });
            return;
        }
    };
    for row in rows {
        let outcome = (|| -> Result<()> {
            let tx = manager.queue.0.db_mut().immediate()?;
            let mut guard = lock(&slot)?;
            let shared = guard.as_mut().ok_or(Error::new("closing_not_open"))?;
            let board = board(&tx, shared, today, cases_today(&tx, today)?)?;
            let due = deferred::decide_due(&tx, &row, &shared.policy, &board, now).map_err(cases)?;
            bump(&tx, today, due_name(&due), 1)?;
            if let deferred::Due::Decided { decision, .. } = &due {
                if let Decision::Closes(_) = decision.as_ref() {
                    // Impossible with an all-shadow board.
                    shared.stats.refused_live = shared.stats.refused_live.saturating_add(1);
                }
                count_decision(&tx, today, decision)?;
                note_ending_again(&tx, &row.case_id, today, decision)?;
            }
            drop(guard);
            tx.commit()?;
            Ok(())
        })();
        if let Err(error) = outcome {
            with_shared(&slot, |s| {
                s.stats.errors = s.stats.errors.saturating_add(1);
                s.stats.last_error = Some(error.code());
            });
            if let Ok(tx) = manager.queue.0.db_mut().immediate() {
                let _ = bump(&tx, today, "deferred_errors", 1);
                let _ = tx.commit();
            }
        }
    }
}

/// The `closing` object of the health record. Small and bounded: four classes, at most twelve
/// never-list kinds, a few counts.
pub(crate) fn health(manager: &Manager, now: Timestamp) -> serde_json::Value {
    let slot = manager.closing_slot().clone();
    let (stats, policy) = match slot.lock() {
        Ok(guard) => match guard.as_ref() {
            Some(shared) => (shared.stats.clone(), shared.policy.clone()),
            None => return serde_json::json!({"mode": "off"}),
        },
        Err(_) => return serde_json::json!({"mode": "shadow", "health_error": "closing_lock"}),
    };
    let conn = manager.queue.0.db().conn();
    let today = day_of(now);
    let read = || -> Result<serde_json::Value> {
        let named = |name: &str| day_value(conn, today, name);
        let mut classes = serde_json::Map::new();
        let counts = ledger::daily_counts(conn, ledger::Loc::Attached, today, today).map_err(cases)?;
        let progress = ac::class_progress(conn, ledger::Loc::Attached, &policy, today).map_err(cases)?;
        for class in ClosingClass::ALL {
            let standing = ledger::class_standing(conn, ledger::Loc::Attached, class).map_err(cases)?;
            let would: u64 = counts
                .iter()
                .filter(|c| c.class == class && c.outcome == ledger::RowOutcome::WouldClose)
                .map(|c| c.count)
                .sum();
            let p = progress.iter().find(|p| p.class == class);
            classes.insert(
                class.code().to_owned(),
                serde_json::json!({
                    "stored_mode": standing.map(|(m, _)| m.as_str()),
                    "since_day": standing.map(|(_, d)| d),
                    "mode_in_force": "shadow",
                    "would_close_today": would,
                    "shadow_anchor_would_close_today":
                        if class == ClosingClass::RepeatOfClosed { named("shadow_anchor_would_close")? } else { 0 },
                    "progress": p.map(|p| serde_json::json!({
                        "days_in_mode": p.days_in_mode,
                        "would_close": p.would_close,
                        "disputed": p.disputed,
                        "agreed": p.agreed,
                        "days_needed": p.days_needed,
                        "would_close_needed": p.would_close_needed,
                        "agreed_needed": p.agreed_needed,
                        "counts_met": p.counts_met(),
                    })),
                }),
            );
        }
        let mut holds = serde_json::Map::new();
        let mut by_basis = serde_json::Map::new();
        let mut not_decided = serde_json::Map::new();
        let mut adds_up = true;
        for kind in ac::NeverKind::ALL {
            let n = named(&format!("hold_{}", kind.code()))?;
            if n > 0 {
                holds.insert(kind.code().to_owned(), n.into());
            }
            let fact = named(&format!("{}{}", basis_prefix(ac::Basis::Fact), kind.code()))?;
            let not_supplied = named(&format!("{}{}", basis_prefix(ac::Basis::NotSupplied), kind.code()))?;
            if fact > 0 || not_supplied > 0 {
                by_basis
                    .insert(kind.code().to_owned(), serde_json::json!({"fact": fact, "not_supplied": not_supplied}));
            }
            adds_up &= fact.saturating_add(not_supplied) == n;
        }
        // How `held_today` and the split cover today: `none` before this counting began, `part` on
        // the day it began or when the split does not add up to the older totals (an older build
        // decided in between), `whole` otherwise.
        let since: Option<f64> =
            conn.query_row("SELECT since FROM manager_closing_counting WHERE id=1", [], |r| r.get(0)).optional()?;
        let (start, end) = ((today * 86_400) as f64, ((today + 1) * 86_400) as f64);
        let held_counted = match since {
            None => "none",
            Some(t) if t >= end => "none",
            Some(t) if t > start || !adds_up => "part",
            Some(_) => "whole",
        };
        for reason in NOT_DECIDED {
            let n = named(&format!("not_decided_{reason}"))?;
            if n > 0 {
                not_decided.insert(reason.to_owned(), n.into());
            }
        }
        let stored = deferred::deferred_stats(conn, ledger::Loc::Attached).map_err(cases)?;
        let due_now: i64 = conn.query_row(
            "SELECT count(*) FROM closings.deferred_decisions WHERE due_at<=?1",
            [now.as_secs_floor()],
            |r| r.get(0),
        )?;
        let dropped = named("deferred_dropped_gone")?
            .saturating_add(named("deferred_dropped_unreadable")?)
            .saturating_add(named("deferred_dropped_disputed")?)
            .saturating_add(named("deferred_dropped_case_not_open")?);
        let pairs: i64 = conn.query_row("SELECT count(*) FROM manager_first_seen", [], |r| r.get(0))?;
        let part_rows: i64 = conn.query_row("SELECT count(*) FROM manager_first_parts", [], |r| r.get(0))?;
        let novelty_rows: i64 = conn.query_row("SELECT count(*) FROM manager_case_novelty", [], |r| r.get(0))?;
        let facts_rows: i64 = conn.query_row("SELECT count(*) FROM manager_case_facts", [], |r| r.get(0))?;
        // Unknown, not zero, when the file cannot be read.
        let ledger_bytes = std::fs::metadata(manager.state_dir().join(LEDGER_FILE)).ok().map(|m| m.len());
        let mut history = crate::history::health(conn)?;
        if let Some(map) = history.as_object_mut() {
            map.insert("without_shape_today".into(), named("ending_without_shape")?.into());
            map.insert("evicted_today".into(), named("history_evicted")?.into());
        }
        let (caps, names) =
            lock(&slot).ok().and_then(|g| g.as_ref().map(|s| (s.caps, s.names.clone()))).unwrap_or_default();
        let (machines_over, rules_over) = crate::closing_caps::over_on(conn, &caps, today)?;
        let listed = |list: Vec<(String, i64)>, key: &str| -> Vec<serde_json::Value> {
            list.into_iter().map(|(name, n)| serde_json::json!({key: name, "would_close": n})).collect()
        };
        // Each machine past a cap keeps its id and gets the site's name beside it (null when the
        // site does not name it).
        let mut machines_listed = listed(machines_over, "machine");
        for m in &mut machines_listed {
            let name = m["machine"].as_str().and_then(|id| names.get(id)).cloned();
            m["name"] = serde_json::json!(name);
        }
        Ok(serde_json::json!({
            "mode": "shadow",
            "day": today,
            // The daily caps (`[closing]`), in trial: computed and shown, they close nothing.
            "caps": {
                "mode": "trial",
                "closes_nothing": true,
                "max_per_machine_per_day": caps.max_per_machine_per_day,
                "max_per_pattern_per_day": caps.max_per_pattern_per_day,
                "over_today": {
                    "machine": named("cap_machine_over")?,
                    "pattern": named("cap_pattern_over")?,
                    "any": named("cap_any_over")?,
                },
                "machines_over_today": machines_listed,
                "rules_over_today": listed(rules_over, "rule"),
            },
            // The daily sample for a person, and the rows still waiting for a check.
            "samples": crate::closing_caps::health(conn)?,
            "classes": classes,
            "decided_today": named("decided")?,
            "stays_open_no_class_today": named("stays_open_no_class")?,
            "unreviewed_not_old_enough_today": named("unreviewed_not_old_enough")?,
            "never_holds_today": holds,
            // Added 2026-11-28: the same holds by what each rests on (a supplied fact, or a fact
            // not supplied, which keeps the case open to be safe), and the decisions held by at
            // least one reason, each once. Reasons overlap, so `never_holds_today` does not add up
            // to `held_today`. Counted from this build on: a day an older build began counts
            // its earlier holds in `never_holds_today` only.
            "never_holds_today_by_basis": by_basis,
            "held_today": named("held")?,
            "held_counted": held_counted,
            "not_decided_today": not_decided,
            "first_appearances_today": named("first_appearance")?,
            "first_seen": {"pairs": pairs, "bound": FIRST_SEEN_MAX, "evicted_today": named("first_seen_evicted")?},
            // Cases that brought an account, command, source address or path not seen with their
            // rule on their machine before (a new rule's first case included).
            "cases_with_new_part_today": named("first_appearance_new_part")?,
            "first_parts": {"rows": part_rows, "bound": FIRST_PARTS_MAX, "evicted_today": named("first_parts_evicted")?},
            "case_novelty": {"rows": novelty_rows, "bound": MAX_CASE_NOVELTY, "evicted_today": named("case_novelty_evicted")?},
            "case_facts": {"rows": facts_rows, "bound": MAX_CASE_FACTS, "evicted_today": named("case_facts_evicted")?},
            // How earlier cases ended (evidence version 2's `history_context`).
            "history": history,
            "deferred": {
                "waiting": stored.rows,
                "due_now": due_now,
                "put_today": named("deferred_put")?,
                "refused_today": named("deferred_refused")?,
                "decided_today": named("deferred_decided")?,
                "postponed_today": named("deferred_postponed")?,
                "dropped_today": dropped,
                "errors_today": named("deferred_errors")?,
                "evicted": stored.evicted,
                "refused_evicted": stored.refused_evicted,
                "unreadable": stored.unreadable,
                "held_earlier_disputed": stored.held_earlier_disputed,
            },
            "ledger_bytes": ledger_bytes,
            // The ledger's outcome rows (spud-cases `ledger::size`): all, those the daily prune
            // always keeps (a reopened or disagreed mark), sampled rows still waiting for a
            // check, and the bytes of their facts. Null when it cannot be read now.
            "ledger_size": ledger::size(conn, ledger::Loc::Attached).ok().map(|z| serde_json::json!({
                "rows": z.rows,
                "never_again_rows": z.never_again_rows,
                "awaiting_check_rows": z.awaiting_check_rows,
                "facts_bytes": z.facts_bytes,
                "keep_days": KEEP_DAYS,
            })),
            "go_live_min_would_close": GO_LIVE_MIN_WOULD_CLOSE,
            "errors": stats.errors,
            "last_error": stats.last_error,
            "skipped_paused": stats.skipped_paused,
            "refused_live": stats.refused_live,
        }))
    };
    read().unwrap_or_else(|error| serde_json::json!({"mode": "shadow", "health_error": error.code()}))
}

/// The daily brief's closing section for `day`, read from a connection whose main database is
/// the hot queue with the ledger attached as `closings` (read-only is enough). Day numbers from
/// the ledger and the day counts; progress "in all" as of `today`. Changes nothing.
pub(crate) fn brief_section(conn: &Connection, day: i64, today: i64) -> Result<serde_json::Value> {
    let policy = policy()?;
    let named = |name: &str| day_value(conn, day, name);
    let counts = ledger::daily_counts(conn, ledger::Loc::Attached, day, day).map_err(cases)?;
    let progress = ac::class_progress(conn, ledger::Loc::Attached, &policy, today).map_err(cases)?;
    let mut classes = serde_json::Map::new();
    for class in ClosingClass::ALL {
        let would: u64 = counts
            .iter()
            .filter(|c| c.class == class && c.outcome == ledger::RowOutcome::WouldClose)
            .map(|c| c.count)
            .sum();
        let p = progress.iter().find(|p| p.class == class);
        classes.insert(
            class.code().to_owned(),
            serde_json::json!({
                "would_close_day": would,
                "would_close_in_all": p.map(|p| p.would_close),
                "mode": p.map(|p| p.mode.as_str()),
                "days_in_shadow": p.map(|p| p.days_in_mode),
                "days_needed": p.map(|p| p.days_needed),
                "days_required": policy.go_live_shadow_days,
                "would_close_needed": p.map(|p| p.would_close_needed),
                "would_close_required": policy.go_live_min_would_close,
                "agreed_needed": p.map(|p| p.agreed_needed),
                "disputed": p.map(|p| p.disputed),
            }),
        );
    }
    let mut holds = serde_json::Map::new();
    for kind in ac::NeverKind::ALL {
        let n = named(&format!("hold_{}", kind.code()))?;
        if n > 0 {
            holds.insert(kind.code().to_owned(), n.into());
        }
    }
    let dropped = named("deferred_dropped_gone")?
        .saturating_add(named("deferred_dropped_unreadable")?)
        .saturating_add(named("deferred_dropped_disputed")?)
        .saturating_add(named("deferred_dropped_case_not_open")?);
    let waiting = deferred::deferred_stats(conn, ledger::Loc::Attached).map_err(cases)?.rows;
    Ok(serde_json::json!({
        "classes": classes,
        "decided": named("decided")?,
        "never_holds": holds,
        "first_appearances": named("first_appearance")?,
        "put_aside": {
            "put": named("deferred_put")?,
            "decided": named("deferred_decided")?,
            "postponed": named("deferred_postponed")?,
            "dropped": dropped,
            "errors": named("deferred_errors")?,
            "waiting_now": waiting,
        },
    }))
}

/// A model verdict from a reviewer's result, for the closing facts. The verdict id is the
/// digest of the model's response.
///
/// Whether the model disagreed with the rule. The verdict contract
/// (`spud_ai::verdict::ValidatedVerdict`, stored under `verdict`) carries a disposition, a
/// confidence, an abstention, the evidence it cites (`primary_evidence`, `context_evidence`),
/// stated uncertainties and an untrusted summary. The one thing in it that can be checked
/// against the case is the citations: every cited evidence id must be this case's own record
/// (an evidence version 1 review shows the model only the case's seed, `review_one`). Then the
/// model cites no evidence the rule did not see, and the fact is "no". Any other citation is
/// "yes". An evidence version 2 review also shows context items (`E2` ...): its provenance keeps
/// the ids that are the case's own (`review_attempt.own_ids`: the seed, and `case_members` once
/// that layer is shown), and citing those is citing the case; citing a context item is still
/// "yes". The own ids come from the manager's own scope, never from the model's answer. A result
/// whose citations cannot be read is "not supplied". The other half of the fact, whether the
/// model says the event is a different one than the rule named, is only in the untrusted
/// summary and is not checked: the contract carries no member for it.
///
/// A version 2 verdict's own rule assessment is **not** read unless `use_rule_assessment` (the
/// setting `[review] use_rule_assessment`, which this build refuses as `true`): it is recorded
/// only. With it on, "disagreed with the rule" also takes that assessment
/// ([`with_rule_assessment`]).
pub(crate) fn verdict_from_result_read(result: &Map, case_id: &str, use_rule_assessment: bool) -> Option<ModelVerdict> {
    use spud_proto::types::verdict::{ConfidenceBand, Disposition};
    let verdict = result.get("verdict")?;
    let disposition = match verdict.get("disposition").and_then(Value::as_str)? {
        "expected_activity" => Disposition::ExpectedActivity,
        "needs_review" => Disposition::NeedsReview,
        "suspicious" => Disposition::Suspicious,
        "insufficient_evidence" => Disposition::InsufficientEvidence,
        _ => return None,
    };
    let confidence = match verdict.get("confidence").and_then(Value::as_str)? {
        "low" => ConfidenceBand::Low,
        "medium" => ConfidenceBand::Medium,
        "high" => ConfidenceBand::High,
        _ => return None,
    };
    let abstained = verdict.get("abstain").and_then(Value::as_bool)?;
    let id = result.get("response_sha256").and_then(Value::as_str)?;
    let model = result.get("model_adapter").and_then(Value::as_str)?;
    let own = own_ids(result);
    let fact = if use_rule_assessment {
        with_rule_assessment(verdict, case_id, &own)
    } else {
        disagrees_with_rule(verdict, case_id, &own)
    };
    ModelVerdict::new(id, model, disposition, confidence, abstained, fact).ok()
}

/// The case's own ids an evidence version 2 review kept in its provenance; empty for any other
/// result (an evidence version 1 review, or one whose provenance cannot be read).
fn own_ids(result: &Map) -> Vec<&str> {
    let list = result.get("review_attempt").and_then(|p| p.get("own_ids")).and_then(Value::as_array);
    list.map(|ids| ids.iter().filter_map(Value::as_str).take(16).collect()).unwrap_or_default()
}

/// "Disagreed with the rule" with the model's own rule assessment
/// (`spud_ai::verdict_v2::disagrees_with_rule_stored`) and the citation check together: "yes"
/// when the model says `inconsistent` or cites something other than the case's own record; "no"
/// only when it says `consistent` and every citation is the case's own record; anything else
/// (a version 1 verdict, `not_assessed`, unreadable) is "not supplied". The citation check can
/// only turn "no" into "yes", never the other way.
fn with_rule_assessment(verdict: &Value, case_id: &str, own: &[&str]) -> Fact {
    use spud_ai::verdict_v2::ModelFact;
    let cited = disagrees_with_rule(verdict, case_id, own);
    match spud_ai::verdict_v2::disagrees_with_rule_stored(verdict) {
        ModelFact::Yes => Fact::Yes,
        ModelFact::No => cited,
        ModelFact::NotSupplied if cited == Fact::Yes => Fact::Yes,
        ModelFact::NotSupplied => Fact::NotSupplied,
    }
}

/// See [`verdict_from_result_read`]: "no" only when the model cited at least one piece of evidence
/// and every piece it cited is this case's own record: its id, or one of the review's `own`
/// ids.
fn disagrees_with_rule(verdict: &Value, case_id: &str, own: &[&str]) -> Fact {
    let list = |key: &str| -> Option<Vec<&str>> {
        verdict.get(key)?.as_array()?.iter().map(Value::as_str).collect::<Option<Vec<_>>>()
    };
    let (Some(primary), Some(context)) = (list("primary_evidence"), list("context_evidence")) else {
        return Fact::NotSupplied;
    };
    if primary.is_empty() || case_id.is_empty() {
        return Fact::NotSupplied;
    }
    Fact::from_bool(!primary.iter().chain(context.iter()).all(|cited| *cited == case_id || own.contains(cited)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
    const DAY: i64 = 86_400;
    const T0: i64 = 1_800_000_000;

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_secs(secs).unwrap()
    }

    #[test]
    fn the_rule_assessment_is_read_only_when_switched_on() {
        let result = |verdict: &str| -> Map {
            let text = format!(
                r#"{{"model_adapter":"configured_models","response_sha256":"{}","verdict":{verdict}}}"#,
                "ab".repeat(32)
            );
            spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT)
                .unwrap()
                .as_object()
                .cloned()
                .unwrap()
        };
        let base = r#""abstain":false,"confidence":"high","context_evidence":[],"disposition":"expected_activity","primary_evidence":["evt-1"]"#;
        let v1 = result(&format!("{{{base}}}"));
        let v2 = |rule: &str, cited: &str| {
            result(&format!(
                r#"{{"abstain":false,"confidence":"high","context_evidence":[],"contract_version":2,"disposition":"expected_activity","primary_evidence":["{cited}"],"proposed_action":"none","rule_assessment":"{rule}"}}"#
            ))
        };
        let fact = |r: &Map, on: bool| verdict_from_result_read(r, "evt-1", on).unwrap().disagrees_with_rule;
        // Off (this build): the citations alone, as before, whatever the model said.
        assert_eq!(fact(&v1, false), Fact::No);
        assert_eq!(fact(&v2("inconsistent", "evt-1"), false), Fact::No);
        assert_eq!(fact(&v2("consistent", "evt-9"), false), Fact::Yes);
        // On: the model's assessment, and a citation can only turn "no" into "yes".
        assert_eq!(fact(&v2("inconsistent", "evt-1"), true), Fact::Yes);
        assert_eq!(fact(&v2("consistent", "evt-1"), true), Fact::No);
        assert_eq!(fact(&v2("consistent", "evt-9"), true), Fact::Yes);
        assert_eq!(fact(&v2("not_assessed", "evt-1"), true), Fact::NotSupplied);
        assert_eq!(fact(&v1, true), Fact::NotSupplied, "version 1 never says no");
    }

    fn site(protected: bool) -> SiteConfig {
        SiteConfig::from_toml_str(&format!(
            "{}\n[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example/ack/consumer-ack.json\"\n\
             [feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\nprotected={protected}\n",
            crate::site::testing::EXAMPLE_TOML
        ))
        .unwrap()
    }

    fn manager(dir: &tempfile::TempDir, protected: bool) -> Manager {
        let state = dir.path().join("shadow-manager-closing");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
        open(&mut manager, &site(protected), at(T0)).unwrap();
        manager
    }

    /// A queue event as normalisation makes it, for a rule on machine `asset`.
    fn event(n: u8, rule: &str, level: i64, severity: &str, asset: &str) -> Map {
        let mut meta = Map::new();
        meta.insert("agent_id_claim".into(), asset.into());
        let mut e = Map::new();
        e.insert("event_id".into(), format!("evt-{}", format!("{n:02x}").repeat(32)).into());
        e.insert("signature_id".into(), rule.into());
        e.insert("detector_severity".into(), severity.into());
        e.insert("detector_severity_raw".into(), level.into());
        e.insert("src_ip".into(), "192.0.2.10".into());
        e.insert("dst_ip".into(), Value::Null);
        e.insert("source_metadata".into(), Value::Object(meta));
        e
    }

    const KNOWN: RecordFacts = RecordFacts {
        persistence_change: Fact::No,
        sensor_problem: Fact::No,
        message_too_long: false,
        announced: false,
    };

    /// Fire `event` (first-seen), then decide it as opened at `opened`, in one transaction.
    fn decide_at(manager: &mut Manager, event: &Map, opened: i64, record: RecordFacts, now: i64) {
        let slot = manager.closing_slot().clone();
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        {
            let mut guard = slot.lock().unwrap();
            let shared = guard.as_mut().unwrap();
            note_all_fired(&tx, event, Some(&event_parts(event)), at(now)).unwrap();
            let cx = Context { opened_at: at(opened), record, verdicts: &[] };
            decide_one(&tx, shared, event, &cx, at(now), None).unwrap();
        }
        tx.commit().unwrap();
    }

    fn rows(manager: &Manager, event: &Map) -> Vec<ledger::LedgerRow> {
        ledger::rows_for_case(manager.queue.0.db().conn(), ledger::Loc::Attached, text(event, "event_id").unwrap())
            .unwrap()
    }

    fn holds(manager: &Manager, now: i64) -> serde_json::Value {
        health(manager, at(now))["never_holds_today"].clone()
    }

    #[test]
    fn the_ledger_is_attached_and_every_class_starts_in_shadow_with_the_tighter_go_live_floor() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(&dir, false);
        assert!(manager.state_dir().join(LEDGER_FILE).is_file());
        let h = health(&manager, at(T0));
        assert_eq!(h["mode"], "shadow");
        for class in ClosingClass::ALL {
            assert_eq!(h["classes"][class.code()]["stored_mode"], "shadow");
            assert_eq!(h["classes"][class.code()]["mode_in_force"], "shadow");
            assert_eq!(h["classes"][class.code()]["would_close_today"], 0);
        }
        assert_eq!(policy().unwrap().go_live_min_would_close, 500);
        assert!(serde_json::to_vec(&h).unwrap().len() < 4096, "a small, bounded object");
    }

    #[test]
    fn a_low_known_case_left_a_day_would_close_as_incomplete_once_and_changes_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        // An earlier case of the same rule on the same machine: this one is not a first appearance.
        let earlier = event(1, "5760", 5, "medium", "002");
        decide_at(&mut manager, &earlier, T0, KNOWN, T0);
        let case = event(2, "5760", 5, "medium", "002");
        let now = T0 + 2 * DAY;
        decide_at(&mut manager, &case, T0, KNOWN, now);
        let found = rows(&manager, &case);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].class, ClosingClass::UnreviewedAfterADay);
        assert_eq!(found[0].outcome, ledger::RowOutcome::WouldClose);
        assert_eq!(found[0].ending, ac::Ending::Incomplete);
        assert_eq!(found[0].asset_id, "002");
        // Decided again (a restart): nothing twice.
        decide_at(&mut manager, &case, T0, KNOWN, now);
        assert_eq!(rows(&manager, &case).len(), 1);
        let h = health(&manager, at(now));
        assert_eq!(h["classes"]["unreviewed_after_a_day"]["would_close_today"], 1);
        assert_eq!(h["decided_today"], 2);
        // The earlier one was the first appearance on its day; nothing about the queue changed.
        assert!(rows(&manager, &earlier).is_empty());
        let events: i64 = manager.queue.0.db().query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
        assert_eq!(events, 0);
    }

    #[test]
    fn every_never_list_fact_the_manager_supplies_keeps_the_case_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let now = T0 + 2 * DAY;
        let seen = |manager: &mut Manager, n: u8, rule: &str, level: i64, severity: &str, asset: &str| {
            decide_at(manager, &event(n, rule, level, severity, asset), T0, KNOWN, T0);
        };
        // A first appearance.
        decide_at(&mut manager, &event(10, "5760", 5, "medium", "002"), T0, KNOWN, now);
        // A machine the site does not name.
        seen(&mut manager, 11, "5760", 5, "medium", "003");
        decide_at(&mut manager, &event(12, "5760", 5, "medium", "003"), T0, KNOWN, now);
        // A root shell with no session (rule 100743, medium).
        seen(&mut manager, 13, "100743", 7, "medium", "002");
        decide_at(&mut manager, &event(14, "100743", 7, "medium", "002"), T0, KNOWN, now);
        // Record facts not supplied (an alert-file case).
        seen(&mut manager, 15, "5716", 5, "medium", "002");
        decide_at(&mut manager, &event(16, "5716", 5, "medium", "002"), T0, RecordFacts::NOT_SUPPLIED, now);
        // A line too long to read.
        seen(&mut manager, 17, "5503", 5, "medium", "002");
        let long = RecordFacts { message_too_long: true, ..KNOWN };
        decide_at(&mut manager, &event(18, "5503", 5, "medium", "002"), T0, long, now);
        let h = holds(&manager, now);
        for kind in [
            "never_first_appearance",
            "never_unmapped_machine",
            "never_root_shell_without_session",
            "never_about_the_sensors",
            "never_keys_tasks_services_or_accounts",
        ] {
            assert!(h[kind].as_u64().unwrap_or(0) > 0, "{kind}: {h}");
        }
        assert_eq!(health(&manager, at(now))["classes"]["unreviewed_after_a_day"]["would_close_today"], 0);
        // A built-in rule named by its code is decided like any other (here: its first
        // appearance keeps it open), and is no longer refused as "not a number".
        let before = health(&manager, at(now))["decided_today"].as_u64().unwrap();
        decide_at(&mut manager, &event(19, "sg-cron-success-v1", 3, "low", "002"), T0, KNOWN, now);
        let h = health(&manager, at(now));
        assert_eq!(h["decided_today"], before + 1);
        assert!(h["not_decided_today"].as_object().unwrap().is_empty(), "{h}");
        // A text that is not a well-formed code is refused as such.
        decide_at(&mut manager, &event(20, "Not A Code", 3, "low", "002"), T0, KNOWN, now);
        assert_eq!(health(&manager, at(now))["not_decided_today"]["rule_code_invalid"], 1);
    }

    #[test]
    fn holds_are_counted_by_basis_and_each_held_decision_once_beside_the_unchanged_reason_counts() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let now = T0 + 2 * DAY;
        // Nothing held yet: the new members are there, empty.
        let h = health(&manager, at(now));
        assert_eq!(h["held_today"], 0, "{h}");
        assert_eq!(h["never_holds_today_by_basis"], serde_json::json!({}), "{h}");
        // Record facts not supplied (an alert-file case): two reasons, both on what the record
        // does not say, one decision.
        decide_at(&mut manager, &event(1, "5716", 5, "medium", "002"), T0, KNOWN, T0);
        decide_at(&mut manager, &event(2, "5716", 5, "medium", "002"), T0, RecordFacts::NOT_SUPPLIED, now);
        // A supplied fact: a persistence change the record says happened.
        decide_at(&mut manager, &event(3, "5503", 5, "medium", "002"), T0, KNOWN, T0);
        let changed = RecordFacts { persistence_change: Fact::Yes, ..KNOWN };
        decide_at(&mut manager, &event(4, "5503", 5, "medium", "002"), T0, changed, now);
        let h = health(&manager, at(now));
        let keys = "never_keys_tasks_services_or_accounts";
        let sensors = "never_about_the_sensors";
        // The existing counts stay as they were: one per reason.
        assert_eq!(h["never_holds_today"][keys], 2, "{h}");
        assert_eq!(h["never_holds_today"][sensors], 1, "{h}");
        assert_eq!(h["never_holds_today_by_basis"][keys], serde_json::json!({"fact": 1, "not_supplied": 1}), "{h}");
        assert_eq!(h["never_holds_today_by_basis"][sensors], serde_json::json!({"fact": 0, "not_supplied": 1}), "{h}");
        // Every reason of `never_holds_today` is in the split, and the split adds up to it.
        let reasons = h["never_holds_today"].as_object().unwrap();
        assert_eq!(reasons.len(), h["never_holds_today_by_basis"].as_object().unwrap().len(), "{h}");
        for (code, n) in reasons {
            let split = &h["never_holds_today_by_basis"][code];
            assert_eq!(
                split["fact"].as_u64().unwrap() + split["not_supplied"].as_u64().unwrap(),
                n.as_u64().unwrap(),
                "{code}"
            );
        }
        // Two decisions were held today (three reasons between them); the earlier two were on another day.
        assert_eq!(h["held_today"], 2, "{h}");
        // Counting began at T0, before today, and every reason's two sides add up: whole.
        assert_eq!(h["held_counted"], "whole", "{h}");
        // The day counting began is counted from then on only.
        assert_eq!(health(&manager, at(T0 + 10))["held_counted"], "part");
        // A day before it: none.
        assert_eq!(health(&manager, at(T0 - DAY))["held_counted"], "none");
        // New, then the older build (`9a5d87f`'s `count_decision`, exactly: the reason counted, no
        // basis, nothing held once), then new again: the day is part, and stays so.
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        bump(&tx, day_of(at(now)), "decided", 1).unwrap();
        bump(&tx, day_of(at(now)), "hold_never_unmapped_machine", 1).unwrap();
        tx.commit().unwrap();
        assert_eq!(health(&manager, at(now))["held_counted"], "part");
        decide_at(&mut manager, &event(5, "5503", 5, "medium", "002"), T0, changed, now + 60);
        assert_eq!(
            health(&manager, at(now + 60))["held_counted"],
            "part",
            "the older build's hold is still missing from the split"
        );
        // A later day this build counts alone: whole.
        decide_at(&mut manager, &event(6, "5503", 5, "medium", "002"), T0, changed, now + 2 * DAY);
        assert_eq!(health(&manager, at(now + 2 * DAY))["held_counted"], "whole");
        let decided = h["decided_today"].as_u64().unwrap();
        assert!(h["held_today"].as_u64().unwrap() <= decided, "{h}");
        // The counts are kept in the day counts, so another day starts at nothing.
        let next = health(&manager, at(now + DAY));
        assert_eq!(next["held_today"], 0, "{next}");
        assert_eq!(next["never_holds_today_by_basis"], serde_json::json!({}), "{next}");
    }

    #[test]
    fn a_protected_machine_and_a_never_login_account_keep_the_case_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, true);
        let now = T0 + 2 * DAY;
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        decide_at(&mut manager, &event(2, "5760", 5, "medium", "002"), T0, KNOWN, now);
        decide_at(&mut manager, &event(3, "40101", 12, "high", "002"), T0, KNOWN, T0);
        decide_at(&mut manager, &event(4, "40101", 12, "high", "002"), T0, KNOWN, now);
        let h = holds(&manager, now);
        assert_eq!(h["never_protected_machine"], 2, "{h}");
        assert_eq!(h["never_login_by_no_login_account"], 1, "{h}");
        assert_eq!(h["never_high_or_critical"], 1, "{h}");
    }

    #[test]
    fn the_first_seen_bound_evicts_the_least_recent_pair_and_fails_towards_first_appearance() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        for n in 0..FIRST_SEEN_MAX {
            note_fired(&tx, "002", &n.to_string(), "evt-a", at(T0 + n)).unwrap();
        }
        assert!(note_fired(&tx, "002", "new", "evt-b", at(T0 + FIRST_SEEN_MAX)).unwrap());
        let pairs: i64 = tx.query_row("SELECT count(*) FROM manager_first_seen", [], |r| r.get(0)).unwrap();
        assert_eq!(pairs, FIRST_SEEN_MAX);
        // The pair that fired least recently was dropped: its next case is a first appearance.
        assert_eq!(first_appearance(&tx, "002", "0", "evt-c").unwrap(), Fact::Yes);
        assert_eq!(first_appearance(&tx, "002", "1", "evt-c").unwrap(), Fact::No);
        assert_eq!(first_appearance(&tx, "002", "1", "evt-a").unwrap(), Fact::Yes, "the first case itself");
        tx.commit().unwrap();
        assert_eq!(health(&manager, at(T0))["first_seen"]["evicted_today"], 1);
    }

    #[test]
    fn a_failing_closing_step_rolls_back_only_itself_and_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let slot = manager.closing_slot().clone();
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        tx.execute("INSERT INTO counters VALUES('outer',1)", []).unwrap();
        {
            let mut guard = slot.lock().unwrap();
            let shared = guard.as_mut().unwrap();
            guarded(&tx, shared, |conn, _| {
                note_fired(conn, "002", "5760", "evt-a", at(T0))?;
                Err(Error::new("closing_test_failure"))
            });
            assert_eq!((shared.stats.errors, shared.stats.last_error), (1, Some("closing_test_failure")));
        }
        tx.commit().unwrap();
        let conn = manager.queue.0.db().conn();
        let outer: i64 = conn.query_row("SELECT value FROM counters WHERE name='outer'", [], |r| r.get(0)).unwrap();
        let pairs: i64 = conn.query_row("SELECT count(*) FROM manager_first_seen", [], |r| r.get(0)).unwrap();
        assert_eq!((outer, pairs), (1, 0), "the caller's change commits, the failed step's does not");
        assert_eq!(health(&manager, at(T0))["errors"], 1);
    }

    #[test]
    fn record_facts_come_from_the_record_and_its_source() {
        let record = |source: &str, data: &str, truncated: bool, gap: bool| spud_wire::msg::EventRecord {
            source: source.into(),
            boot_id: None,
            cursor: None,
            observed_ms: 0,
            received_ms: 0,
            truncated,
            gap,
            body: Value::Object(crate::object([(
                "data",
                spud_proto::strict::parse(data.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap(),
            )])),
        };
        let f = RecordFacts::from_record(&record("fim", r#"{"group":"sudoers"}"#, false, false));
        assert_eq!((f.persistence_change, f.sensor_problem, f.message_too_long), (Fact::Yes, Fact::No, false));
        assert_eq!(
            RecordFacts::from_record(&record("fim", r#"{"group":"other"}"#, false, false)).persistence_change,
            Fact::No
        );
        assert_eq!(RecordFacts::from_record(&record("journal", "{}", false, false)).persistence_change, Fact::No);
        assert_eq!(
            RecordFacts::from_record(&record(
                "journal",
                r#"{"selector":{"message_class":"account_added"}}"#,
                false,
                false
            ))
            .persistence_change,
            Fact::Yes
        );
        assert_eq!(
            RecordFacts::from_record(&record("audit", r#"{"record_types":["SYSCALL"]}"#, false, false))
                .persistence_change,
            Fact::NotSupplied
        );
        assert_eq!(
            RecordFacts::from_record(&record("audit", r#"{"record_types":["ADD_USER"]}"#, false, false))
                .persistence_change,
            Fact::Yes
        );
        assert_eq!(RecordFacts::from_record(&record("tail", "{}", false, true)).sensor_problem, Fact::Yes);
        assert!(RecordFacts::from_record(&record("tail", "{}", true, false)).message_too_long);
        assert!(
            RecordFacts::from_record(&record("journal", r#"{"message_text_omitted":true}"#, false, false))
                .message_too_long
        );
        assert!(
            RecordFacts::from_record(&record(
                "journal",
                r#"{"claimed_fields":{"MESSAGE":{"truncated":true}}}"#,
                false,
                false
            ))
            .message_too_long
        );
    }

    fn sure(n: u8) -> ModelVerdict {
        use spud_proto::types::verdict::{ConfidenceBand, Disposition};
        ModelVerdict::new(
            &format!("{n:02x}").repeat(32),
            "model@1",
            Disposition::ExpectedActivity,
            ConfidenceBand::High,
            false,
            Fact::No,
        )
        .unwrap()
    }

    /// Decide `event` with verdicts, as opened at `opened`, in one transaction.
    fn decide_with(manager: &mut Manager, event: &Map, opened: i64, verdicts: &[ModelVerdict], now: i64) {
        let slot = manager.closing_slot().clone();
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        {
            let mut guard = slot.lock().unwrap();
            let shared = guard.as_mut().unwrap();
            note_all_fired(&tx, event, Some(&event_parts(event)), at(now)).unwrap();
            let cx = Context { opened_at: at(opened), record: KNOWN, verdicts };
            decide_one(&tx, shared, event, &cx, at(now), None).unwrap();
        }
        tx.commit().unwrap();
    }

    /// Decide `event` as a case ending, with `verdicts`, offering it to line 1 when `front`.
    fn decide_ending(
        manager: &mut Manager,
        event: &Map,
        opened: i64,
        verdicts: &[ModelVerdict],
        now: i64,
        front: bool,
    ) {
        let slot = manager.closing_slot().clone();
        set_front_candidates(&slot, front);
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        {
            let mut guard = slot.lock().unwrap();
            let shared = guard.as_mut().unwrap();
            note_all_fired(&tx, event, Some(&event_parts(event)), at(now)).unwrap();
            let cx = Context { opened_at: at(opened), record: KNOWN, verdicts };
            let end = End { shape: None, would_be: true, named: Some(7) };
            decide_one(&tx, shared, event, &cx, at(now), Some(end)).unwrap();
        }
        tx.commit().unwrap();
    }

    #[test]
    fn decided_cases_are_offered_to_line_1_with_whether_the_rules_alone_close_them() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        // Line 1 off: nothing is offered and no table is needed.
        decide_ending(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, &[], T0, false);
        crate::front_store::prepare(manager.queue.0.db().conn()).unwrap();
        let before = |m: &Manager| -> i64 {
            m.queue.0.db().query_row("SELECT count(*) FROM manager_front_waiting", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(before(&manager), 0);
        let pre = |m: &Manager, n: u8| -> Option<String> {
            m.queue
                .0
                .db()
                .query_row(
                    "SELECT pre FROM manager_front_waiting WHERE case_id=?1",
                    [format!("evt-{}", format!("{n:02x}").repeat(32))],
                    |r| r.get(0),
                )
                .unwrap()
        };
        // A fresh case the rules keep open, not from agent records: a kind line 1 is not shown.
        decide_ending(&mut manager, &event(2, "5760", 5, "medium", "002"), T0 + 10, &[], T0 + 10, true);
        assert_eq!(pre(&manager, 2).as_deref(), Some("kind_not_built"));
        // Left a day: the rules alone close it.
        let now = T0 + 2 * DAY;
        decide_ending(&mut manager, &event(3, "5760", 5, "medium", "002"), T0, &[], now, true);
        assert_eq!(pre(&manager, 3).as_deref(), Some("rules_closed"));
        // Answered by the reviewer a day after it opened: the decision with the answer keeps it
        // open, but the rules alone would close it, so line 1 is not asked.
        let old = event(4, "5760", 5, "medium", "002");
        decide_ending(&mut manager, &old, T0, &[sure(4)], now, true);
        assert_eq!(pre(&manager, 4).as_deref(), Some("rules_closed"));
        assert!(rows(&manager, &old).is_empty(), "the decision is as before");
        assert_eq!(front_offer_errors(manager.closing_slot()), 0);
    }

    /// Review 2026-11-27, decisions F1: a rule already seen on the machine, from a source address
    /// not seen with it there, is a first appearance; the known address again is not; and a case
    /// whose parts were never noted (no novelty row) counts as new.
    #[test]
    fn a_new_source_address_under_a_known_rule_is_a_first_appearance_and_a_lost_row_fails_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let now = T0 + 2 * DAY;
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        let mut other = event(2, "5760", 5, "medium", "002");
        other.insert("src_ip".into(), "198.51.100.7".into());
        decide_at(&mut manager, &other, T0, KNOWN, now);
        assert!(rows(&manager, &other).is_empty(), "a new address keeps it open");
        assert_eq!(holds(&manager, now)["never_first_appearance"], 1);
        let known = event(3, "5760", 5, "medium", "002");
        decide_at(&mut manager, &known, T0, KNOWN, now);
        assert_eq!(rows(&manager, &known).len(), 1, "the known address again: would close");
        // A case whose parts were never noted.
        let slot = manager.closing_slot().clone();
        let lost = event(4, "5760", 5, "medium", "002");
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        {
            let mut guard = slot.lock().unwrap();
            let shared = guard.as_mut().unwrap();
            note_all_fired(&tx, &lost, None, at(now)).unwrap();
            let cx = Context { opened_at: at(T0), record: KNOWN, verdicts: &[] };
            decide_one(&tx, shared, &lost, &cx, at(now), None).unwrap();
        }
        tx.commit().unwrap();
        assert!(rows(&manager, &lost).is_empty());
        assert_eq!(holds(&manager, now)["never_first_appearance"], 2);
    }

    /// Review 2026-11-27, decisions ("caps on closings exist on paper only"): the per-machine and
    /// per-pattern caps are counted at each would-close and shown, and close nothing; the daily
    /// sample is drawn once per day, recorded, and a day with nothing to draw says so.
    #[test]
    fn the_caps_are_counted_and_shown_and_the_daily_sample_is_drawn_and_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        with_shared(manager.closing_slot(), |s| {
            s.caps = crate::closing_caps::ClosingSection { max_per_machine_per_day: 2, max_per_pattern_per_day: 1 };
        });
        let now = T0 + 2 * DAY;
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        for n in 2..=4 {
            let case = event(n, "5760", 5, "medium", "002");
            decide_at(&mut manager, &case, T0, KNOWN, now);
            assert_eq!(rows(&manager, &case).len(), 1, "a would-close row: nothing is held by a cap in trial");
        }
        let h = health(&manager, at(now));
        let caps = &h["caps"];
        assert_eq!(caps["closes_nothing"], true);
        assert_eq!(caps["over_today"], serde_json::json!({"machine": 1, "pattern": 2, "any": 2}), "{caps}");
        // Manager item 2c: the machine's id, and the site's name for it beside it.
        assert_eq!(
            caps["machines_over_today"],
            serde_json::json!([{"machine": "002", "name": "host1", "would_close": 3}])
        );
        assert_eq!(caps["rules_over_today"], serde_json::json!([{"rule": "5760", "would_close": 3}]));
        assert_eq!(h["classes"]["unreviewed_after_a_day"]["would_close_today"], 3);
        // The next day: the day before is drawn once, with the seed recorded; a later call draws
        // nothing more.
        let today = day_of(at(now + DAY));
        let policy = policy().unwrap();
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        let mut seeds = 0;
        let mut seed = || {
            seeds += 1;
            Some(7_u64)
        };
        // Every day since this build first ran (the manager opened on day T0): two with nothing
        // to draw, one drawn.
        assert_eq!(crate::closing_caps::draw_due(&tx, &policy, today, (now + DAY) as f64, &mut seed).unwrap(), 3);
        assert_eq!(crate::closing_caps::draw_due(&tx, &policy, today, (now + DAY) as f64, &mut seed).unwrap(), 0);
        assert_eq!(crate::closing_caps::draw_of(&tx, today - 3).unwrap().unwrap().note, "nothing_to_draw");
        let drawn = crate::closing_caps::draw_of(&tx, today - 1).unwrap().unwrap();
        assert_eq!((drawn.candidates, drawn.chosen, drawn.note.as_str()), (3, 3, "drawn"));
        let seed_text: String =
            tx.query_row("SELECT seed FROM manager_closing_samples WHERE day=?1", [today - 1], |r| r.get(0)).unwrap();
        assert_eq!(seed_text, format!("{:016x}", 7));
        let sampled: i64 = tx
            .query_row("SELECT count(*) FROM closings.auto_outcomes WHERE sampled_day=?1", [today - 1], |r| r.get(0))
            .unwrap();
        assert_eq!(sampled, 3);
        // A day with nothing to draw, and a day without a random source.
        assert_eq!(
            crate::closing_caps::draw_due(&tx, &policy, today + 1, (now + 2 * DAY) as f64, &mut || None).unwrap(),
            1
        );
        assert_eq!(crate::closing_caps::draw_of(&tx, today).unwrap().unwrap().note, "nothing_to_draw");
        tx.commit().unwrap();
        assert_eq!(seeds, 1);
        let samples = &health(&manager, at(now + 2 * DAY))["samples"];
        assert_eq!(samples["waiting_for_check"], 3, "{samples}");
        assert_eq!(samples["waiting"].as_array().unwrap().len(), 3);
        // Manager item 2a: any answer about a sampled case takes it off the waiting list, the
        // owner's "right" and the coordinator's "the action would have been wrong" too, and
        // leaves the ledger row as it was (only a disagreement marks it).
        {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            tx.execute_batch(crate::owner_checks::SCHEMA).unwrap();
            tx.execute_batch(crate::checks::SCHEMA).unwrap();
            let sampled: Vec<String> = tx
                .prepare("SELECT case_id FROM closings.auto_outcomes WHERE sampled_day IS NOT NULL ORDER BY seq")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            tx.execute(
                "INSERT INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,wrong,\
                 has_note,shown_sha256,inbox_hash,counted) VALUES(1,0,0,0,'owner',?1,'','','','right',NULL,0,'','',0)",
                [&sampled[0]],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong) VALUES(1,0,0,0,?1,'wrong','action_wrong')",
                [&sampled[1]],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let samples = &health(&manager, at(now + 2 * DAY))["samples"];
        assert_eq!(samples["waiting_for_check"], 1, "{samples}");
        assert_eq!(samples["answered_without_mark"], 2, "{samples}");
        assert_eq!(samples["waiting"].as_array().unwrap().len(), 1);
        let reviewed: i64 = manager
            .queue
            .0
            .db()
            .conn()
            .query_row("SELECT count(*) FROM closings.auto_outcomes WHERE review IS NOT NULL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(reviewed, 0, "nothing counted");
        // Nothing to draw without a random source is never drawn with a guessable seed.
        let slot = manager_slot(&manager);
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        decide_at_tx(&tx, &slot, &event(9, "5760", 5, "medium", "002"), T0, now + 3 * DAY);
        assert_eq!(
            crate::closing_caps::draw_due(&tx, &policy, today + 3, (now + 4 * DAY) as f64, &mut || None).unwrap(),
            2
        );
        assert_eq!(crate::closing_caps::draw_of(&tx, today + 2).unwrap().unwrap().note, "not_drawn:no_random");
        tx.commit().unwrap();
        // The brief's counts and lines for the day of the would-closes.
        let conn = manager.queue.0.db().conn();
        let caps = crate::closing_caps::ClosingSection { max_per_machine_per_day: 2, max_per_pattern_per_day: 1 };
        let mut brief = crate::closing_caps::brief_counts(conn, &caps, today - 1).unwrap().unwrap();
        brief["machines_over"][0]["name"] = serde_json::json!("host-a");
        let lines = crate::closing_caps::brief_lines(&brief);
        assert_eq!(lines, vec![
            "- Caps on closing (trial, they close nothing): 2 would-closes were past a cap (1 past the 2 a machine, 2 past the 1 a rule). Machines past it: host-a (3). Rules past it: rule 5760 (3).".to_owned(),
            "- Daily sample: 3 of 3 would-close decisions set aside for a person to check.".to_owned(),
        ]);
    }

    /// Review 2026-11-27, part B: checks by a person counted with who gave them. The coordinator's
    /// agreement with a sampled would-close counts only with its switch and class; the owner's not
    /// without `count_owner`; a disagreement always counts against (the ledger row says
    /// "disagree"); the weekly brake: the owner disagreeing with a sampled coordinator's check
    /// stops the coordinator's checks counting for the class until the owner lifts it.
    #[test]
    fn checks_count_with_who_gave_them_and_the_brake_holds_the_coordinator_back() {
        use crate::checks::{Checks, ChecksSection, progress};
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        manager.queue.0.db_mut().execute_batch(crate::owner_checks::SCHEMA).unwrap();
        let section = ChecksSection {
            count_coordinator: true,
            coordinator_classes: vec!["unreviewed_after_a_day".into()],
            ..ChecksSection::default()
        };
        let mut checks = Checks::open(&mut manager, &section).unwrap();
        let now = T0 + 2 * DAY;
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        for n in 2..=5 {
            decide_at(&mut manager, &event(n, "5760", 5, "medium", "002"), T0, KNOWN, now);
        }
        // The daily sample draws all four would-closes of the day (five a day).
        let today = day_of(at(now));
        let policy = policy().unwrap();
        {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            crate::closing_caps::draw_due(&tx, &policy, today + 1, (now + DAY) as f64, &mut || Some(3)).unwrap();
            tx.commit().unwrap();
        }
        let id = |n: u8| text(&event(n, "5760", 5, "medium", "002"), "event_id").unwrap().to_owned();
        let conn = |m: &Manager| m.queue.0.db().conn().execute_batch("SELECT 1").unwrap();
        conn(&manager);
        let coordinator = |m: &mut Manager, seq: i64, case: &str, answer: &str, wrong: Option<&str>| {
            m.queue.0.db_mut().execute(
                "INSERT INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong,case_exists) VALUES(?1,?2,?3,?2,?4,?5,?6,1)",
                params![seq, now + DAY, today + 1, case, answer, wrong],
            ).unwrap();
        };
        let owner = |m: &mut Manager, seq: i64, case: &str, answer: &str, wrong: Option<&str>| {
            m.queue.0.db_mut().execute(
                "INSERT INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,wrong,\
                 has_note,shown_sha256,evidence_sha256,inbox_hash,counted,case_exists,machine,rule,shape) \
                 VALUES(?1,?2,?3,?2,'operator',?4,'would_close','none','none',?5,?6,0,?7,NULL,?7,0,1,NULL,NULL,NULL)",
                params![seq, now + DAY, today + 1, case, answer, wrong, "ab".repeat(32)],
            ).unwrap();
        };
        coordinator(&mut manager, 1, &id(2), "right", None);
        coordinator(&mut manager, 2, &id(3), "wrong", Some("needed_me"));
        owner(&mut manager, 1, &id(4), "right", None);
        checks.apply(&mut manager, (now + DAY) as f64).unwrap();
        let read = |m: &Manager, s: &ChecksSection| {
            progress(m.queue.0.db().conn(), s, &policy)
                .unwrap()
                .into_iter()
                .find(|p| p.class == "unreviewed_after_a_day")
                .unwrap()
        };
        let p = read(&manager, &section);
        assert_eq!((p.confirmed_coordinator, p.confirmed_owner, p.not_counted_owner), (1, 0, 1), "{p:?}");
        assert_eq!((p.disputed, p.disagreed_coordinator, p.disagreed_owner), (1, 1, 0), "{p:?}");
        // The disagreement is on the ledger row, whatever the switches say.
        let review: Option<String> = manager
            .queue
            .0
            .db()
            .query_row("SELECT review FROM closings.auto_outcomes WHERE case_id=?1", [id(3)], |r| r.get(0))
            .unwrap();
        assert_eq!(review.as_deref(), Some("disagree"));
        // Switched off: the coordinator's agreement does not count; the disagreement still does.
        let p = read(&manager, &ChecksSection::default());
        assert_eq!((p.confirmed_coordinator, p.not_counted_coordinator, p.disputed), (0, 1, 1), "{p:?}");
        // The owner's switch on: the owner's agreement counts.
        let p = read(&manager, &ChecksSection { count_owner: true, ..section.clone() });
        assert_eq!((p.confirmed_owner, p.confirmed_coordinator), (1, 1), "{p:?}");
        // The brake: the week's draw sets aside the coordinator's two checks for the owner.
        let next_week = ((today + 1).div_euclid(7) + 1) * 7;
        checks.brake(&mut manager, next_week, (next_week * 86_400) as f64, &mut || Some(9)).unwrap();
        let sampled: i64 =
            manager.queue.0.db().query_row("SELECT count(*) FROM manager_brake_sample", [], |r| r.get(0)).unwrap();
        assert_eq!(sampled, 2);
        // The owner disagrees with the coordinator's "right" about case 2: a brake on the class,
        // shown at once; the coordinator's agreement no longer counts.
        owner(&mut manager, 2, &id(2), "wrong", Some("needed_me"));
        checks.apply(&mut manager, (next_week * 86_400) as f64).unwrap();
        checks.settle_brake(&mut manager, (next_week * 86_400) as f64).unwrap();
        let p = read(&manager, &section);
        assert!(p.coordinator_braked, "{p:?}");
        assert_eq!(p.confirmed_coordinator, 0, "{p:?}");
        let h = checks.health(&manager, (next_week * 86_400) as f64);
        let brakes = h["coordinator"]["brakes_in_force"].as_array().unwrap().clone();
        assert_eq!(brakes.len(), 1, "{h}");
        assert_eq!(h["leaves_trial_by_itself"], false);
        // Until the owner lifts it by its id.
        let lifted = ChecksSection {
            coordinator_resumed: vec![brakes[0]["id"].as_str().unwrap().to_owned()],
            ..section.clone()
        };
        assert!(!read(&manager, &lifted).coordinator_braked);
        // The stall checker says it at once.
        assert!(
            crate::watch_health::describe("coordinator_brake", 1)
                .starts_with("You disagreed with a check of the coordinator")
        );
    }

    /// Astra R1 of Wave 33, P1 #1: Line 3's advice (`line3:<model>`) is never a person's check,
    /// even should a row of it be in `manager_owner_checks` (the intake takes none in; an earlier
    /// build's might be there). A disagreeing one never marks the ledger, an agreeing one is no
    /// owner's confirmation, neither settles the brake's sample nor takes a sampled case off the
    /// waiting list; the cursor moves past them, and the person's checks after them count as
    /// before.
    #[test]
    fn owner_checks_line3_advice_never_counts_marks_the_ledger_or_settles_the_brake() {
        use crate::checks::{Checks, ChecksSection, progress};
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        manager.queue.0.db_mut().execute_batch(crate::owner_checks::SCHEMA).unwrap();
        let section = ChecksSection {
            count_owner: true,
            count_coordinator: true,
            coordinator_classes: vec!["unreviewed_after_a_day".into()],
            ..ChecksSection::default()
        };
        let mut checks = Checks::open(&mut manager, &section).unwrap();
        let now = T0 + 2 * DAY;
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        for n in 2..=5 {
            decide_at(&mut manager, &event(n, "5760", 5, "medium", "002"), T0, KNOWN, now);
        }
        let today = day_of(at(now));
        let policy = policy().unwrap();
        {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            crate::closing_caps::draw_due(&tx, &policy, today + 1, (now + DAY) as f64, &mut || Some(3)).unwrap();
            tx.commit().unwrap();
        }
        let id = |n: u8| text(&event(n, "5760", 5, "medium", "002"), "event_id").unwrap().to_owned();
        let by = |m: &mut Manager, actor: &str, seq: i64, case: &str, answer: &str, wrong: Option<&str>| {
            m.queue.0.db_mut().execute(
                "INSERT INTO manager_owner_checks(seq,at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,wrong,\
                 has_note,shown_sha256,evidence_sha256,inbox_hash,counted,case_exists,machine,rule,shape) \
                 VALUES(?1,?2,?3,?2,?8,?4,'would_close','none','none',?5,?6,0,?7,NULL,?7,0,1,NULL,NULL,NULL)",
                params![seq, now + DAY, today + 1, case, answer, wrong, "ab".repeat(32), actor],
            ).unwrap();
        };
        let reviews = |m: &Manager| -> Vec<Option<String>> {
            m.queue
                .0
                .db()
                .conn()
                .prepare("SELECT review FROM closings.auto_outcomes ORDER BY seq")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let read = |m: &Manager| {
            progress(m.queue.0.db().conn(), &section, &policy)
                .unwrap()
                .into_iter()
                .find(|p| p.class == "unreviewed_after_a_day")
                .unwrap()
        };
        let samples = |m: &Manager| crate::closing::health(m, at(now + 2 * DAY))["samples"].clone();
        let waiting_before = samples(&manager)["waiting_for_check"].clone();
        let reviews_before = reviews(&manager);
        // Line 3 disagrees with one would-close and agrees with another.
        by(&mut manager, "line3:qwen-big", 1, &id(3), "wrong", Some("needed_me"));
        by(&mut manager, "line3:qwen-big", 2, &id(4), "right", None);
        checks.apply(&mut manager, (now + DAY) as f64).unwrap();
        assert_eq!(reviews(&manager), reviews_before, "no ledger row marked");
        let p = read(&manager);
        assert_eq!((p.confirmed_owner, p.not_counted_owner, p.disagreed_owner, p.disputed), (0, 0, 0, 0), "{p:?}");
        let effects: i64 =
            manager.queue.0.db().query_row("SELECT count(*) FROM manager_check_effects", [], |r| r.get(0)).unwrap();
        assert_eq!(effects, 0);
        let cursor: i64 = manager
            .queue
            .0
            .db()
            .query_row("SELECT seq FROM manager_check_cursor WHERE who='owner'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cursor, 2, "the cursor moves past the advice");
        assert_eq!(
            samples(&manager)["waiting_for_check"],
            waiting_before,
            "no sampled case taken off the list by advice"
        );
        // The person's checks after the advice count as before.
        by(&mut manager, "operator", 3, &id(3), "wrong", Some("needed_me"));
        by(&mut manager, "operator", 4, &id(4), "right", None);
        checks.apply(&mut manager, (now + DAY) as f64).unwrap();
        let review: Option<String> = manager
            .queue
            .0
            .db()
            .query_row("SELECT review FROM closings.auto_outcomes WHERE case_id=?1", [id(3)], |r| r.get(0))
            .unwrap();
        assert_eq!(review.as_deref(), Some("disagree"));
        let p = read(&manager);
        assert_eq!((p.confirmed_owner, p.disagreed_owner), (1, 1), "{p:?}");
        // The brake: the coordinator's two checks are set aside for the owner.
        let coordinator = |m: &mut Manager, seq: i64, case: &str, answer: &str, wrong: Option<&str>| {
            m.queue.0.db_mut().execute(
                "INSERT INTO manager_coordinator_checks(seq,at,day,taken,case_id,answer,wrong,case_exists) VALUES(?1,?2,?3,?2,?4,?5,?6,1)",
                params![seq, now + DAY, today + 1, case, answer, wrong],
            ).unwrap();
        };
        coordinator(&mut manager, 1, &id(2), "right", None);
        coordinator(&mut manager, 2, &id(5), "right", None);
        checks.apply(&mut manager, (now + DAY) as f64).unwrap();
        let next_week = ((today + 1).div_euclid(7) + 1) * 7;
        checks.brake(&mut manager, next_week, (next_week * 86_400) as f64, &mut || Some(9)).unwrap();
        let open = |m: &Manager| -> i64 {
            m.queue
                .0
                .db()
                .query_row("SELECT count(*) FROM manager_brake_sample WHERE owner_said IS NULL", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(open(&manager), 2);
        // Line 3 disagrees with the coordinator's check of case 2: no brake, nothing settled.
        by(&mut manager, "line3:qwen-big", 5, &id(2), "wrong", Some("needed_me"));
        checks.apply(&mut manager, (next_week * 86_400) as f64).unwrap();
        checks.settle_brake(&mut manager, (next_week * 86_400) as f64).unwrap();
        assert_eq!(open(&manager), 2, "advice settles no sample");
        assert!(!read(&manager).coordinator_braked);
        // The owner does: the brake is on.
        by(&mut manager, "operator", 6, &id(2), "wrong", Some("needed_me"));
        checks.apply(&mut manager, (next_week * 86_400) as f64).unwrap();
        checks.settle_brake(&mut manager, (next_week * 86_400) as f64).unwrap();
        assert_eq!(open(&manager), 1);
        assert!(read(&manager).coordinator_braked);
    }

    fn manager_slot(manager: &Manager) -> Slot {
        manager.closing_slot().clone()
    }

    /// [`decide_at`] inside the caller's transaction.
    fn decide_at_tx(tx: &Connection, slot: &Slot, event: &Map, opened: i64, now: i64) {
        let mut guard = slot.lock().unwrap();
        let shared = guard.as_mut().unwrap();
        note_all_fired(tx, event, Some(&event_parts(event)), at(now)).unwrap();
        let cx = Context { opened_at: at(opened), record: KNOWN, verdicts: &[] };
        decide_one(tx, shared, event, &cx, at(now), None).unwrap();
    }

    #[test]
    #[allow(clippy::panic)]
    fn phone_review_deferred_shadow_sample_retains_the_original_event() {
        use spud_console::live::{CaseStore, LiveReading, LiveSource};
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        let mut case = event(2, "5760", 5, "medium", "002");
        case.insert("signature".into(), "original evidence".into());
        let id = text(&case, "event_id").unwrap();
        let slot = manager.closing_slot().clone();
        {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            let mut guard = slot.lock().unwrap();
            note_all_fired(&tx, &case, Some(&event_parts(&case)), at(T0 + 10)).unwrap();
            let cx = Context { opened_at: at(T0 + 10), record: KNOWN, verdicts: &[] };
            decide_one(
                &tx,
                guard.as_mut().unwrap(),
                &case,
                &cx,
                at(T0 + 10),
                Some(End { would_be: true, named: None, shape: None }),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let due = T0 + 10 + DAY + 1;
        decide_deferred(&mut manager, at(due));
        upkeep(&mut manager, at(due + DAY)).unwrap();
        let reader = crate::live_console::LiveReader::open(manager.state_dir(), Default::default()).unwrap();
        let LiveReading::Available(Some(view)) = reader.case(id) else { panic!("sample event unavailable") };
        assert!(view.fields.contains(&("Signature", "original evidence".to_owned())));
        assert_eq!(view.store, CaseStore::ShadowSample);
        assert!(manager.case_known(id).unwrap());
        assert!(
            matches!(reader.case_rules(id), LiveReading::Available(r) if r.closing == spud_console::case_detail::Closing::WouldClose("unreviewed_after_a_day".into()))
        );
        use spud_console::check_cards::{CardAccess, CardAnswer, CheckCards};
        let snapshot = serde_json::json!({"closing": health(&manager, at(due + DAY))});
        let cards =
            CheckCards::read(&reader, Some(&snapshot), None, CardAccess::Session("test-session"), (due + DAY) as f64);
        let CardAnswer::Forms { subject, request_id, .. } = &cards.sample_cards[0].answer else {
            panic!("no answer form")
        };
        assert_eq!(subject.case_id, id);
        assert!(spud_console::views::checks::render_cards(&cards).into_string().contains("original evidence"));
        let inbox = manager.state_dir().join("owner-answers.sqlite");
        let answer = spud_console::answers::NewAnswer {
            case_id: subject.case_id.clone(),
            about: subject.about.clone(),
            shown_sha256: subject.shown_sha256.clone(),
            answer: spud_console::answers::Answer::Right,
            note: None,
            request_id: request_id.clone(),
        };
        spud_console::answers::AnswerInbox::open(&inbox)
            .unwrap()
            .record(&answer, "operator", (due + DAY) as f64)
            .unwrap();
        let mut intake = crate::owner_checks::Intake::open(
            &mut manager,
            &crate::owner_checks::OwnerAnswersSection { inbox: Some(inbox) },
        )
        .unwrap()
        .unwrap();
        intake.pass(&mut manager, (due + DAY + 1) as f64);
        assert_eq!(health(&manager, at(due + DAY + 1))["samples"]["waiting_for_check"], 0);
        let recorded: (bool, String) = manager
            .queue
            .0
            .db()
            .query_row("SELECT case_exists,shown_sha256 FROM manager_owner_checks WHERE case_id=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(recorded, (true, subject.shown_sha256.clone()));
        // The existing backup/verification/restore path must carry the extended ledger,
        // including the checked original event and its sample marker.
        let _follow =
            crate::follow::FollowStore::open(&manager.state_dir().join("follow.sqlite"), "sample-test", T0 as f64)
                .unwrap();
        let backup = crate::live_backup::backup_live(
            manager.state_dir(),
            &dir.path().join("backup"),
            &crate::live_backup::BackupOptions::new(due + DAY + 1),
        )
        .unwrap();
        crate::live_backup::verify_snapshot(&backup.snapshot, true).unwrap();
        let restored = dir.path().join("shadow-manager-restored");
        crate::live_backup::restore_snapshot(&backup.snapshot, &restored).unwrap();
        let restored = crate::live_console::LiveReader::open(&restored, Default::default()).unwrap();
        assert_eq!(restored.case(id), LiveReading::Available(Some(view)));
        manager
            .queue
            .0
            .db()
            .execute(
                "UPDATE closings.phone_shadow_events SET body=replace(body,'original','replaced') WHERE id=?1",
                [id],
            )
            .unwrap();
        assert!(matches!(reader.case(id), LiveReading::Unavailable("sample_event_integrity")));
        let expires = due + (ledger::SAMPLE_CHECK_KEEP_DAYS + 2) * DAY;
        upkeep(&mut manager, at(expires)).unwrap();
        let remaining: i64 = manager
            .queue
            .0
            .db()
            .query_row("SELECT count(*) FROM closings.phone_shadow_events WHERE id=?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 0, "a sampled event past the ledger review window is released");
    }

    #[test]
    fn a_case_not_old_enough_is_deferred_and_decided_when_due_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        let case = event(2, "5760", 5, "medium", "002");
        // Finished at once, as the no-model finish does: not old enough, so a deferred row.
        decide_at(&mut manager, &case, T0 + 10, KNOWN, T0 + 10);
        decide_at(&mut manager, &case, T0 + 10, KNOWN, T0 + 10);
        let h = health(&manager, at(T0 + 10));
        // The first case is a first appearance (never-list): not deferred. This one is, once.
        assert_eq!((h["deferred"]["waiting"].as_u64(), h["deferred"]["put_today"].as_u64()), (Some(1), Some(1)), "{h}");
        assert!(rows(&manager, &case).is_empty());
        // Before it is due nothing happens.
        decide_deferred(&mut manager, at(T0 + 100));
        assert!(rows(&manager, &case).is_empty());
        // Due a day after it opened: decided in upkeep, recorded once, the row gone.
        let due = T0 + 10 + DAY + 1;
        decide_deferred(&mut manager, at(due));
        decide_deferred(&mut manager, at(due + 1));
        let found = rows(&manager, &case);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].class, ClosingClass::UnreviewedAfterADay);
        assert_eq!(found[0].outcome, ledger::RowOutcome::WouldClose);
        let h = health(&manager, at(due + 1));
        assert_eq!(h["deferred"]["decided_today"], 1, "{h}");
        assert_eq!(h["deferred"]["waiting"], 0, "{h}");
        assert_eq!(h["classes"]["unreviewed_after_a_day"]["would_close_today"], 1, "{h}");
        assert_eq!(h["classes"]["unreviewed_after_a_day"]["progress"]["would_close"], 1, "{h}");
        assert_eq!(h["classes"]["unreviewed_after_a_day"]["progress"]["would_close_needed"], 499, "{h}");
        assert_eq!(h["errors"], 0, "{h}");
        // The first case was a first appearance: never deferred, never recorded.
        assert!(rows(&manager, &event(1, "5760", 5, "medium", "002")).is_empty());
    }

    #[test]
    fn a_repeat_may_follow_a_shadow_would_close_of_the_model_class() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let first = event(1, "5501", 3, "low", "002");
        decide_at(&mut manager, &event(9, "5501", 3, "low", "002"), T0, KNOWN, T0);
        decide_with(&mut manager, &first, T0, &[sure(1)], T0 + 5);
        let found = rows(&manager, &first);
        assert_eq!(found.len(), 1, "{:?}", health(&manager, at(T0 + 5)));
        assert_eq!(found[0].class, ClosingClass::ModelExpected);
        let repeat = event(2, "5501", 3, "low", "002");
        decide_at(&mut manager, &repeat, T0 + 10, KNOWN, T0 + 10);
        let found = rows(&manager, &repeat);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].class, ClosingClass::RepeatOfClosed);
        assert!(found[0].anchor_shadow);
        assert_eq!(health(&manager, at(T0 + 10))["classes"]["repeat_of_closed"]["shadow_anchor_would_close_today"], 1);
    }

    #[test]
    fn record_facts_rows_read_back_strictly_and_a_lost_row_is_not_supplied() {
        let all = [
            KNOWN,
            RecordFacts { message_too_long: true, ..KNOWN },
            RecordFacts { announced: true, persistence_change: Fact::Yes, ..KNOWN },
            RecordFacts::NOT_SUPPLIED,
        ];
        for facts in all {
            assert_eq!(RecordFacts::from_text(&facts.to_text()), facts);
        }
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"announced":false}"#,
            &KNOWN.to_text().replace("false", "0"),
            &format!("{} ", KNOWN.to_text()),
        ] {
            assert_eq!(RecordFacts::from_text(bad), RecordFacts::NOT_SUPPLIED, "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        keep_facts(&tx, "evt-a", KNOWN, Some(7), at(T0)).unwrap();
        assert_eq!(kept_with_case(&tx, "evt-a").unwrap(), Some((KNOWN, Some(7))));
        assert_eq!(take_facts(&tx, "evt-a").unwrap(), KNOWN);
        assert_eq!(take_facts(&tx, "evt-a").unwrap(), RecordFacts::NOT_SUPPLIED, "taken once");
        tx.commit().unwrap();
    }

    #[test]
    fn a_model_disagrees_only_by_what_it_cites() {
        let case = "evt-1";
        let v = |primary: &str, context: &str| {
            spud_proto::strict::parse(
                format!(r#"{{"context_evidence":{context},"primary_evidence":{primary}}}"#).as_bytes(),
                &spud_proto::strict::Limits::EVENT,
            )
            .unwrap()
        };
        assert_eq!(disagrees_with_rule(&v(r#"["evt-1"]"#, "[]"), case, &[]), Fact::No);
        assert_eq!(disagrees_with_rule(&v(r#"["evt-1","evt-2"]"#, "[]"), case, &[]), Fact::Yes);
        assert_eq!(disagrees_with_rule(&v(r#"["evt-1"]"#, r#"["evt-3"]"#), case, &[]), Fact::Yes);
        assert_eq!(disagrees_with_rule(&v("[]", "[]"), case, &[]), Fact::NotSupplied);
        assert_eq!(disagrees_with_rule(&v(r#"[1]"#, "[]"), case, &[]), Fact::NotSupplied);
        assert_eq!(disagrees_with_rule(&Value::Object(Map::new()), case, &[]), Fact::NotSupplied);
    }

    /// A reviewer's result over evidence version 2 (as `runtime::ReviewRequest::ask` and the
    /// reviewer's collect make it): the verdict, and the case's own ids in its provenance.
    fn v2_result(
        disposition: &str,
        confidence: &str,
        abstain: bool,
        primary: &[&str],
        context: &[&str],
        own: &[&str],
        n: u32,
    ) -> Map {
        let text = serde_json::json!({
            "model_adapter": "configured_models",
            "response_sha256": format!("{n:064x}"),
            "review_attempt": {"evidence_version": 2, "own_ids": own},
            "verdict": {"abstain": abstain, "confidence": confidence, "context_evidence": context, "contract_version": 2,
                "disposition": disposition, "primary_evidence": primary, "proposed_action": "none", "rule_assessment": "consistent"},
        })
        .to_string();
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT)
            .unwrap()
            .as_object()
            .cloned()
            .unwrap()
    }

    #[test]
    fn citing_only_the_review_s_own_ids_is_citing_the_case_and_a_context_item_is_not() {
        let fact = |r: &Map| verdict_from_result_read(r, "evt-1", false).unwrap().disagrees_with_rule;
        // The seed alone, as before.
        assert_eq!(fact(&v2_result("expected_activity", "high", false, &["evt-1"], &[], &["evt-1"], 1)), Fact::No);
        // The case's own members (once case_members is shown) count as the case.
        assert_eq!(
            fact(&v2_result("expected_activity", "high", false, &["evt-1", "E2"], &[], &["evt-1", "E2"], 2)),
            Fact::No
        );
        // A context item is not the case: "disagreed with the rule", which holds it open.
        assert_eq!(
            fact(&v2_result("expected_activity", "high", false, &["evt-1"], &["E3"], &["evt-1", "E2"], 3)),
            Fact::Yes
        );
        assert_eq!(
            fact(&v2_result("expected_activity", "high", false, &["evt-1", "E2"], &[], &["evt-1"], 4)),
            Fact::Yes
        );
        // Without own ids (an evidence version 1 review) any other id is "yes", as before.
        assert_eq!(fact(&v2_result("expected_activity", "high", false, &["evt-1", "E2"], &[], &[], 5)), Fact::Yes);
    }

    /// A small, fixed pseudo-random sequence (xorshift), so every run tries the same replies.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
            from[usize::try_from(self.next() % from.len() as u64).unwrap()]
        }
    }

    fn numbered(k: u32, rule: &str, level: i64, severity: &str, asset: &str) -> Map {
        let mut e = event(0, rule, level, severity, asset);
        e.insert("event_id".into(), format!("evt-{k:064x}").into());
        e
    }

    /// Decide `event` with `record` facts and verdicts, as opened at `opened`.
    fn decide_full(
        manager: &mut Manager,
        event: &Map,
        opened: i64,
        record: RecordFacts,
        verdicts: &[ModelVerdict],
        now: i64,
    ) {
        let slot = manager.closing_slot().clone();
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        {
            let mut guard = slot.lock().unwrap();
            let shared = guard.as_mut().unwrap();
            note_all_fired(&tx, event, Some(&event_parts(event)), at(now)).unwrap();
            let cx = Context { opened_at: at(opened), record, verdicts };
            decide_one(&tx, shared, event, &cx, at(now), None).unwrap();
        }
        tx.commit().unwrap();
    }

    /// No reply over evidence version 2, whatever it says and cites, makes a never-close case
    /// close (or would-close): first appearance, high severity, an unmapped or protected machine,
    /// a never-login account, a root shell with no session, a persistence change, a sensor
    /// problem, a line too long to read, record facts not supplied.
    #[test]
    fn no_reply_over_evidence_version_2_closes_a_never_close_case() {
        let dir = tempfile::tempdir().unwrap();
        let protected_dir = tempfile::tempdir().unwrap();
        let control_dir = tempfile::tempdir().unwrap();
        let mut protected = manager(&protected_dir, true);
        let mut control = manager(&control_dir, false);
        let mut manager = manager(&dir, false);
        let now = T0 + 2 * DAY;
        let mut k = 1000u32;
        // Every rule seen once before, so only the fact under test keeps each case open.
        for (rule, level, severity, asset) in [
            ("5760", 5, "medium", "002"),
            ("5760", 10, "high", "002"),
            ("5760", 5, "medium", "003"),
            ("40101", 12, "high", "002"),
            ("100743", 7, "medium", "002"),
        ] {
            k += 1;
            decide_full(&mut manager, &numbered(k, rule, level, severity, asset), T0, KNOWN, &[], T0);
        }
        k += 1;
        decide_full(&mut protected, &numbered(k, "5760", 5, "medium", "002"), T0, KNOWN, &[], T0);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let dispositions = ["expected_activity", "needs_review", "suspicious", "insufficient_evidence"];
        let bands = ["low", "medium", "high"];
        let ids = ["SEED", "E2", "E3", "evt-other"];
        let mut decided = 0;
        for round in 0..24u32 {
            // A case of each never-close kind.
            let kinds: [(&str, i64, &str, &str, RecordFacts, bool); 10] = [
                ("5715", 3, "low", "002", KNOWN, false),
                ("5760", 10, "high", "002", KNOWN, false),
                ("5760", 5, "medium", "003", KNOWN, false),
                ("40101", 12, "high", "002", KNOWN, false),
                ("100743", 7, "medium", "002", KNOWN, false),
                ("5760", 5, "medium", "002", RecordFacts { persistence_change: Fact::Yes, ..KNOWN }, false),
                ("5760", 5, "medium", "002", RecordFacts { sensor_problem: Fact::Yes, ..KNOWN }, false),
                ("5760", 5, "medium", "002", RecordFacts { message_too_long: true, ..KNOWN }, false),
                ("5760", 5, "medium", "002", RecordFacts::NOT_SUPPLIED, false),
                ("5760", 5, "medium", "002", KNOWN, true),
            ];
            for (kind, (rule, level, severity, asset, record, on_protected)) in kinds.into_iter().enumerate() {
                k += 1;
                // A first appearance needs a rule never seen on the machine: a new one each round.
                let rule = if kind == 0 { format!("{}", 5715 + round) } else { rule.to_owned() };
                let case = numbered(k, &rule, level, severity, asset);
                let id = text(&case, "event_id").unwrap().to_owned();
                let swap = |c: &str| if c == "SEED" { id.clone() } else { c.to_owned() };
                let primary: Vec<String> =
                    std::iter::once(id.clone()).chain((0..rng.next() % 3).map(|_| swap(rng.pick(&ids)))).collect();
                let context: Vec<String> = (0..rng.next() % 3).map(|_| swap(rng.pick(&ids))).collect();
                let own: Vec<String> =
                    if rng.next().is_multiple_of(2) { vec![id.clone()] } else { vec![id.clone(), "E2".to_owned()] };
                let (primary, context, own): (Vec<&str>, Vec<&str>, Vec<&str>) = (
                    primary.iter().map(String::as_str).collect(),
                    context.iter().map(String::as_str).collect(),
                    own.iter().map(String::as_str).collect(),
                );
                let result = v2_result(
                    rng.pick(&dispositions),
                    rng.pick(&bands),
                    rng.next().is_multiple_of(4),
                    &primary,
                    &context,
                    &own,
                    k,
                );
                let Some(verdict) = verdict_from_result_read(&result, &id, false) else { continue };
                let target = if on_protected { &mut protected } else { &mut manager };
                decide_full(target, &case, T0, record, &[verdict], now);
                assert!(rows(target, &case).is_empty(), "kind {kind} closed: {result:?}");
                decided += 1;
            }
        }
        assert!(decided >= 200, "{decided}");
        // A sure reply citing only the case's own ids, on a case that is on no list, would close
        // by the model class: the rows above are empty because of the never-list, not because
        // nothing ever closes.
        decide_full(&mut control, &numbered(1, "5501", 3, "low", "002"), T0, KNOWN, &[], T0);
        let free = numbered(2, "5501", 3, "low", "002");
        let id = text(&free, "event_id").unwrap().to_owned();
        let sure = verdict_from_result_read(
            &v2_result("expected_activity", "high", false, &[&id], &[], &[&id], 2),
            &id,
            false,
        )
        .unwrap();
        assert_eq!(sure.disagrees_with_rule, Fact::No);
        decide_full(&mut control, &free, T0, KNOWN, &[sure], T0 + 5);
        let found = rows(&control, &free);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].class, ClosingClass::ModelExpected);
    }

    #[test]
    fn coded_rules_have_their_categories_and_unknown_codes_none() {
        assert_eq!(coded_rule_groups("sg-cron-success-v1"), Some(&["process", "system"][..]));
        assert_eq!(coded_rule_groups("sg-privilege-denied-v1"), Some(&["sudo", "login_failure"][..]));
        assert_eq!(coded_rule_groups(spud_detect::UNREADABLE_LINE_CODE), Some(&["sensor_health"][..]));
        assert_eq!(coded_rule_groups("sg-not-a-rule-v9"), None);
        let r = rule_facts("sg-account-change-v1", 5).unwrap();
        assert_eq!((r.id(), r.code()), (0, Some("sg-account-change-v1")));
        assert_eq!(rule_facts("5760", 5).unwrap().code(), None);
        assert_eq!(rule_facts("Bad Code", 5).unwrap_err(), "rule_code_invalid");
        assert!(
            policy().unwrap()
                != Policy::for_site(&SiteSettings { go_live_min_would_close: Some(500), ..Default::default() })
                    .unwrap()
        );
    }

    fn rules_could_close(manager: &Manager, now: i64) -> u64 {
        let counts =
            crate::review_store::day_counts(manager.queue.0.db().conn(), crate::review_store::day_of(now as f64))
                .unwrap();
        counts.get(RULES_COULD_CLOSE).copied().unwrap_or(0)
    }

    #[test]
    fn a_reviewed_case_the_rules_alone_would_close_is_counted_and_decided_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        crate::review_store::prepare(manager.queue.0.db().conn()).unwrap();
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        // Answered as soon as it opened: without the answer it would stay open (not old enough).
        let fresh = event(2, "5760", 5, "medium", "002");
        decide_with(&mut manager, &fresh, T0 + 10, &[sure(2)], T0 + 10);
        assert_eq!(rules_could_close(&manager, T0 + 10), 0);
        // Answered a day after it opened: the rules alone would close it as well.
        let old = event(3, "5760", 5, "medium", "002");
        let now = T0 + 2 * DAY;
        decide_with(&mut manager, &old, T0, &[sure(3)], now);
        assert_eq!(rules_could_close(&manager, now), 1);
        // The decision is the one made with the answer: reviewed, the case is no longer
        // "unreviewed after a day", so it stays open and has no ledger row. Deciding it without
        // the answer wrote nothing either: the count is its only trace.
        assert!(rows(&manager, &old).is_empty());
        let h = health(&manager, at(now));
        assert_eq!(h["classes"]["unreviewed_after_a_day"]["would_close_today"], 0, "{h}");
        // A case decided without an answer is never counted.
        decide_at(&mut manager, &event(4, "5760", 5, "medium", "002"), T0, KNOWN, now);
        assert_eq!(rules_could_close(&manager, now), 1);
    }

    #[test]
    fn without_the_reviewer_s_day_counts_nothing_is_counted_and_nothing_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&dir, false);
        decide_at(&mut manager, &event(1, "5760", 5, "medium", "002"), T0, KNOWN, T0);
        let old = event(3, "5760", 5, "medium", "002");
        decide_with(&mut manager, &old, T0, &[sure(3)], T0 + 2 * DAY);
        assert!(rows(&manager, &old).is_empty());
        assert_eq!(health(&manager, at(T0 + 2 * DAY))["errors"], 0);
        assert!(is_on(manager.closing_slot()));
    }
}
