//! Durable detection state: first-seen tuples and partitioned match history.
//!
//! The engine (`spud-detect`) exports and imports a pure [`EngineSnapshot`]; this module
//! is the only place that stores it, through `spud-store` (lock-safe SQLite, WAL,
//! synchronous FULL). One row holds the whole snapshot as canonical JSON plus its sha256,
//! replaced in a single `BEGIN IMMEDIATE` transaction, so a reader sees the old snapshot
//! or the new one and never a mix.
//!
//! **Cold starts are explicit.** A missing file, a file SQLite cannot read, a failed
//! integrity check, a digest mismatch, an undecodable body or a snapshot the engine
//! refuses all end in a cold start that is returned to the caller, logged by code,
//! counted in the store (`cold_starts`, `corrupt_cold_starts`) and, when state was
//! expected, added to the engine's `coverage_gaps`. A damaged file is renamed aside
//! (`<name>.corrupt`, newest kept) instead of being trusted or silently overwritten.
//!
//! **Saves are batched.** [`DetectState::note_event`] is a counter bump on the hot path;
//! a save happens only when `max_events` events or `max_interval_secs` processing seconds
//! have passed since the last one, and is skipped when nothing changed. Time is injected.
//!
//! **What a crash loses** (writes are atomic, so nothing is ever half-applied): at most the
//! events processed since the last completed save, i.e. fewer than `max_events` events or
//! `max_interval_secs` of processing time (whichever came first; if traffic stops, the tail
//! stays unsaved until the next event, `tick` or `flush`). After a restart those events'
//! effects are missing: a tuple first seen in that window looks new again (one repeated
//! "first time" alert per such tuple), lead-up events in the window are not counted toward
//! a threshold (a frequency rule may fire later), and cooldown or consumed-summary marks
//! in the window are forgotten (a repeat alert or summary reuse is possible). Nothing in
//! the window can create a missed first-seen or a corrupt state.
use crate::{Error, Result};
use serde::Serialize;
use spud_detect::{EngineSnapshot, RestoreReport, RuleEngine};
use spud_proto::strict::Limits;
use spud_store::{
    Db, DbPath, OpenOptions, StoreError, migrate,
    migrate::Migration,
    open_rw,
    rusqlite::{self, OptionalExtension, params},
};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

/// Largest accepted/written snapshot body (worst case is about 6 MiB of escaped JSON).
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
/// Database size budget (page count cap).
const MAX_DB_BYTES: u64 = 128 * 1024 * 1024;
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "detect_state",
    sql: "CREATE TABLE detect_state(id INTEGER PRIMARY KEY CHECK(id=1), schema TEXT NOT NULL, \
          generation INTEGER NOT NULL, saved_at INTEGER NOT NULL, sha256 TEXT NOT NULL, body BLOB NOT NULL);\
          CREATE TABLE detect_counters(id INTEGER PRIMARY KEY CHECK(id=1), cold_starts INTEGER NOT NULL, \
          corrupt_cold_starts INTEGER NOT NULL);",
}];

/// When to save. Both bounds apply; whichever is reached first triggers a save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavePolicy {
    /// Save after this many evaluated events (1..=100_000).
    pub max_events: u32,
    /// Save once this many processing seconds passed since the last save (1..=3600).
    pub max_interval_secs: u64,
}
impl Default for SavePolicy {
    fn default() -> Self {
        Self { max_events: 256, max_interval_secs: 30 }
    }
}
impl SavePolicy {
    fn validate(self) -> Result<Self> {
        if (1..=100_000).contains(&self.max_events) && (1..=3600).contains(&self.max_interval_secs) {
            Ok(self)
        } else {
            Err(Error::new("state_policy"))
        }
    }
}

/// Why the engine started without prior state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdStart {
    /// No state existed yet: first run (expected; not a loss).
    NoState,
    /// SQLite could not read the file or its integrity check failed (torn or corrupt file).
    Corrupt,
    /// The stored body does not match its sha256.
    DigestMismatch,
    /// The body is not a valid snapshot of this schema, or the engine refused it.
    Invalid,
}
impl ColdStart {
    pub fn code(self) -> &'static str {
        match self {
            Self::NoState => "state_absent",
            Self::Corrupt => "state_corrupt",
            Self::DigestMismatch => "state_digest_mismatch",
            Self::Invalid => "state_invalid",
        }
    }
    /// A cold start that lost state the operator expected to be there.
    pub fn is_loss(self) -> bool {
        self != Self::NoState
    }
}

/// How a save attempt ended. A failed save never stops detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Not due yet.
    Deferred,
    Saved,
    /// Due, but the snapshot equals the stored one.
    Unchanged,
    Failed(&'static str),
}

/// Counters for reports. Cold-start counters are persisted and survive restarts.
#[derive(Clone, Debug, Default, Serialize)]
pub struct StateReport {
    pub restored: bool,
    pub cold_start: Option<ColdStart>,
    pub cold_start_code: Option<&'static str>,
    pub quarantined: bool,
    pub restore: Option<RestoreReport>,
    pub cold_starts_total: u64,
    pub corrupt_cold_starts_total: u64,
    pub generation: u64,
    pub saves: u64,
    pub unchanged_skips: u64,
    pub save_failures: u64,
    pub last_save_error: Option<&'static str>,
    pub total_save_micros: u64,
    pub max_save_micros: u64,
    pub max_state_bytes: u64,
    pub unsaved_events: u32,
    /// The schema label of the snapshot that was restored or last saved (one of
    /// `spud_detect::STATE_SCHEMAS`); `None` before either happened.
    pub schema: Option<String>,
}

pub struct DetectState {
    db: Db,
    policy: SavePolicy,
    last_save: u64,
    last_sha: Option<String>,
    since_save: u32,
    report: StateReport,
}

fn is_corrupt(error: &StoreError) -> bool {
    match error {
        StoreError::Sqlite(e) => matches!(
            e.sqlite_error_code(),
            Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt)
        ),
        _ => false,
    }
}
fn db_error(error: StoreError) -> Error {
    if error.is_busy() { Error::new("state_locked") } else { Error::new(error.code()) }
}
fn to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}
fn to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn open_checked(path: &DbPath, now: u64) -> std::result::Result<Db, StoreError> {
    let mut opts = OpenOptions::rust_owned();
    opts.max_bytes = Some(MAX_DB_BYTES);
    let mut db = open_rw(path, &opts)?;
    migrate::migrate(&mut db, MIGRATIONS, now as f64)?;
    let verdict: String = db.conn().query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if verdict != "ok" {
        // A readable file whose structure is damaged: same handling as an unreadable one.
        return Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            None,
        )));
    }
    Ok(db)
}

fn quarantine(path: &Path) -> Result<()> {
    let name = path.file_name().ok_or(Error::new("state_path"))?;
    let mut aside = name.to_os_string();
    aside.push(".corrupt");
    std::fs::rename(path, path.with_file_name(aside))?;
    let db_path = DbPath::new(path)?;
    for suffix in spud_store::db::COMPANION_SUFFIXES {
        // Companions of a damaged database are untrusted too; removal of an absent one is fine.
        match std::fs::remove_file(db_path.companion(suffix)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    spud_store::fs::sync_dir(db_path.parent())?;
    Ok(())
}

fn read_counters(db: &Db) -> (u64, u64) {
    db.conn()
        .query_row("SELECT cold_starts, corrupt_cold_starts FROM detect_counters WHERE id=1", [], |r| {
            Ok((to_u64(r.get(0)?), to_u64(r.get(1)?)))
        })
        .optional()
        .ok()
        .flatten()
        .unwrap_or((0, 0))
}

enum Loaded {
    Absent,
    Snapshot(Box<EngineSnapshot>, String, u64),
    Bad(ColdStart),
}
fn load(db: &Db) -> Loaded {
    let row = db
        .conn()
        .query_row("SELECT schema, generation, sha256, body FROM detect_state WHERE id=1", [], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?, r.get::<_, Vec<u8>>(3)?))
        })
        .optional();
    let (schema, generation, sha, body) = match row {
        Ok(Some(row)) => row,
        Ok(None) => return Loaded::Absent,
        Err(_) => return Loaded::Bad(ColdStart::Corrupt),
    };
    // Every label this build's engine can restore is accepted; the label must also be the one
    // inside the body, so a row can never claim another version than it holds.
    if body.len() > MAX_STATE_BYTES || !spud_detect::STATE_SCHEMAS.contains(&schema.as_str()) {
        return Loaded::Bad(ColdStart::Invalid);
    }
    if spud_proto::digest::sha256_hex(&body).as_str() != sha {
        return Loaded::Bad(ColdStart::DigestMismatch);
    }
    match spud_proto::from_slice::<EngineSnapshot>(&body, &Limits::with_max_bytes(MAX_STATE_BYTES)) {
        Ok(snapshot) if snapshot.schema == schema => Loaded::Snapshot(Box::new(snapshot), sha, to_u64(generation)),
        Ok(_) | Err(_) => Loaded::Bad(ColdStart::Invalid),
    }
}

impl DetectState {
    /// Open or create the state file and restore `engine` (which must be pristine) at the
    /// injected processing second `now`. Returns the store and the cold start, if any.
    /// A locked file (another engine owns it) or an unsafe path is a hard error, never a
    /// cold start: single writer, and no silent fallback around permission checks.
    pub fn open(
        path: &Path,
        engine: &mut RuleEngine,
        now: u64,
        policy: SavePolicy,
    ) -> Result<(Self, Option<ColdStart>)> {
        let policy = policy.validate()?;
        if !engine.is_pristine() {
            // A programming error, not damaged state: never quarantine a good file for it.
            return Err(Error::new("state_engine_not_pristine"));
        }
        let db_path = DbPath::new(path)?;
        let mut quarantined = false;
        let carried;
        let mut reason: Option<ColdStart> = None;
        let (db, loaded) = match open_checked(&db_path, now) {
            Ok(db) => {
                let loaded = load(&db);
                (db, loaded)
            }
            Err(e) if is_corrupt(&e) => {
                reason = Some(ColdStart::Corrupt);
                (Self::reopen_fresh(path, &db_path, now, &mut quarantined)?, Loaded::Absent)
            }
            Err(e) => return Err(db_error(e)),
        };
        let (mut db, mut sha, mut generation, mut restore) = (db, None, 0, None);
        let mut restored_schema = None;
        match loaded {
            Loaded::Absent => {
                reason.get_or_insert(ColdStart::NoState);
                carried = read_counters(&db);
            }
            Loaded::Bad(why) => {
                carried = read_counters(&db);
                db.close()?;
                reason = Some(why);
                db = Self::reopen_fresh(path, &db_path, now, &mut quarantined)?;
            }
            Loaded::Snapshot(snapshot, stored_sha, stored_generation) => {
                carried = read_counters(&db);
                match engine.restore(&snapshot, now) {
                    Ok(report) => {
                        restored_schema = Some(snapshot.schema.clone());
                        restore = Some(report);
                        sha = Some(stored_sha);
                        generation = stored_generation;
                    }
                    Err(_) => {
                        db.close()?;
                        reason = Some(ColdStart::Invalid);
                        db = Self::reopen_fresh(path, &db_path, now, &mut quarantined)?;
                    }
                }
            }
        }
        let mut report = StateReport {
            restored: restore.is_some(),
            restore,
            quarantined,
            generation,
            schema: restored_schema,
            ..Default::default()
        };
        let (mut cold, mut corrupt) = carried;
        if let Some(why) = reason {
            cold = cold.saturating_add(1);
            report.cold_start = Some(why);
            report.cold_start_code = Some(why.code());
            if why.is_loss() {
                corrupt = corrupt.saturating_add(1);
                engine.coverage_gaps = engine.coverage_gaps.saturating_add(1);
            }
            tracing::warn!(code = why.code(), cold_starts = cold, corrupt_cold_starts = corrupt, "detect_state_cold_start");
        }
        db.conn().execute(
            "INSERT INTO detect_counters(id, cold_starts, corrupt_cold_starts) VALUES(1, ?1, ?2) \
             ON CONFLICT(id) DO UPDATE SET cold_starts=?1, corrupt_cold_starts=?2",
            params![to_i64(cold), to_i64(corrupt)],
        )?;
        report.cold_starts_total = cold;
        report.corrupt_cold_starts_total = corrupt;
        Ok((Self { db, policy, last_save: now, last_sha: sha, since_save: 0, report }, reason))
    }

    fn reopen_fresh(path: &Path, db_path: &DbPath, now: u64, quarantined: &mut bool) -> Result<Db> {
        quarantine(path)?;
        *quarantined = true;
        open_checked(db_path, now).map_err(db_error)
    }

    pub fn report(&self) -> StateReport {
        StateReport { unsaved_events: self.since_save, ..self.report.clone() }
    }

    /// Hot path: one counter bump and two comparisons. Saves only when due.
    pub fn note_event(&mut self, engine: &RuleEngine, now: u64) -> SaveOutcome {
        self.since_save = self.since_save.saturating_add(1);
        if self.since_save >= self.policy.max_events || now.saturating_sub(self.last_save) >= self.policy.max_interval_secs
        {
            return self.save(engine, now);
        }
        SaveOutcome::Deferred
    }

    /// Count one evaluated record without saving. A caller that may only save at moments when
    /// its own reading position is durable pairs this with [`DetectState::save_if_due`].
    pub fn note_evaluated(&mut self) {
        self.since_save = self.since_save.saturating_add(1);
    }

    /// Save if the batch policy says it is time. Call only when the position that matches the
    /// engine's state has been stored: a snapshot ahead of the position would make a restart
    /// apply the same records to the engine twice.
    pub fn save_if_due(&mut self, engine: &RuleEngine, now: u64) -> SaveOutcome {
        if self.since_save > 0
            && (self.since_save >= self.policy.max_events
                || now.saturating_sub(self.last_save) >= self.policy.max_interval_secs)
        {
            return self.save(engine, now);
        }
        SaveOutcome::Deferred
    }

    /// Timer entry point for quiet periods: saves unsaved events once the interval elapsed.
    pub fn tick(&mut self, engine: &RuleEngine, now: u64) -> SaveOutcome {
        if self.since_save > 0 && now.saturating_sub(self.last_save) >= self.policy.max_interval_secs {
            return self.save(engine, now);
        }
        SaveOutcome::Deferred
    }

    /// Clean-shutdown save of whatever is unsaved.
    pub fn flush(&mut self, engine: &RuleEngine, now: u64) -> SaveOutcome {
        if self.since_save > 0 { self.save(engine, now) } else { SaveOutcome::Deferred }
    }

    fn save(&mut self, engine: &RuleEngine, now: u64) -> SaveOutcome {
        let started = Instant::now();
        // Whatever happens, do not retry on every event: wait for the next batch.
        self.last_save = now;
        let outcome = match self.try_save(engine, now) {
            Ok(Some(())) => {
                self.report.saves += 1;
                self.since_save = 0;
                SaveOutcome::Saved
            }
            Ok(None) => {
                self.report.unchanged_skips += 1;
                self.since_save = 0;
                SaveOutcome::Unchanged
            }
            Err(e) => {
                self.report.save_failures += 1;
                self.report.last_save_error = Some(e.code());
                tracing::warn!(code = e.code(), "detect_state_save_failed");
                SaveOutcome::Failed(e.code())
            }
        };
        let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.report.total_save_micros = self.report.total_save_micros.saturating_add(micros);
        self.report.max_save_micros = self.report.max_save_micros.max(micros);
        outcome
    }

    fn try_save(&mut self, engine: &RuleEngine, now: u64) -> Result<Option<()>> {
        let snapshot = engine.snapshot();
        let body = spud_proto::canonical::to_vec_serialize(&snapshot).map_err(|_| Error::new("state_encode"))?;
        if body.len() > MAX_STATE_BYTES {
            return Err(Error::new("state_too_large"));
        }
        let sha = spud_proto::digest::sha256_hex(&body).as_str().to_owned();
        if self.last_sha.as_deref() == Some(sha.as_str()) {
            return Ok(None);
        }
        let generation = self.report.generation.saturating_add(1);
        let tx = self.db.immediate()?;
        tx.execute(
            "INSERT INTO detect_state(id, schema, generation, saved_at, sha256, body) VALUES(1, ?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(id) DO UPDATE SET schema=?1, generation=?2, saved_at=?3, sha256=?4, body=?5",
            params![snapshot.schema, to_i64(generation), to_i64(now), sha, body],
        )?;
        tx.commit()?;
        self.report.generation = generation;
        self.report.schema = Some(snapshot.schema.clone());
        self.report.max_state_bytes = self.report.max_state_bytes.max(body.len() as u64);
        self.last_sha = Some(sha);
        Ok(Some(()))
    }
}

/// Where a state file lives for a given directory (helper for callers and tests).
pub fn state_file(dir: &Path) -> PathBuf {
    dir.join("detect-state.sqlite")
}

/// The rule engine's lost history keys, for the health record (`history_key_losses`): per
/// consuming rule, keys given up for another key and new keys refused because a key bound or the
/// history totals were reached (`spud_detect::RuleEngine::key_losses`), and the rules that may
/// still be missing what they lost at `now` (`rules_losing_keys`: "a rule is not seeing
/// everything"). `now` is on the clock the engine counts on. Counts since this process started
/// (the engine does not save them). Bounded by the rule set.
pub(crate) fn key_losses(engine: &RuleEngine, now: u64) -> serde_json::Value {
    // The newest losses first, at most MAX_KEY_LOSS_RULES, so the health record stays bounded.
    let mut newest: Vec<_> = engine.key_losses.iter().collect();
    newest.sort_by_key(|(id, l)| (std::cmp::Reverse(l.last_second), **id));
    newest.truncate(MAX_KEY_LOSS_RULES);
    let rules: serde_json::Map<String, serde_json::Value> = newest
        .into_iter()
        .map(|(id, l)| {
            (
                id.to_string(),
                serde_json::json!({"given_up": l.given_up, "refused": l.refused, "last_second": l.last_second, "until": l.until}),
            )
        })
        .collect();
    let mut losing = engine.rules_losing_keys(now);
    let losing_count = losing.len();
    losing.truncate(MAX_KEY_LOSS_RULES);
    serde_json::json!({
        "counter_scope": "since_start",
        "rules": rules,
        "rules_with_losses": engine.key_losses.len(),
        "rules_losing_keys": losing,
        "rules_losing_keys_count": losing_count,
    })
}

/// Rules listed in `history_key_losses.rules` and `.rules_losing_keys`, at most (the counts say
/// how many there are in all).
pub(crate) const MAX_KEY_LOSS_RULES: usize = 16;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod key_loss_tests {
    use super::*;

    #[test]
    fn the_engine_s_key_losses_are_shown_and_the_rules_still_losing() {
        let mut engine = RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        let empty = key_losses(&engine, 100);
        assert_eq!(
            empty,
            serde_json::json!({"counter_scope": "since_start", "rules": {}, "rules_with_losses": 0, "rules_losing_keys": [], "rules_losing_keys_count": 0})
        );
        engine.key_losses.insert(5712, spud_detect::HistoryKeyLoss { given_up: 2, refused: 1, last_second: 90, until: 210 });
        let shown = key_losses(&engine, 200);
        assert_eq!(shown["rules"]["5712"], serde_json::json!({"given_up": 2, "refused": 1, "last_second": 90, "until": 210}));
        assert_eq!(shown["rules_losing_keys"], serde_json::json!([5712]));
        assert_eq!(key_losses(&engine, 211)["rules_losing_keys"], serde_json::json!([]), "past its window");
        // Bounded: the newest losses listed, the counts in all.
        for id in 0..40u32 {
            engine.key_losses.insert(id, spud_detect::HistoryKeyLoss { given_up: 1, refused: 0, last_second: 100 + u64::from(id), until: 500 });
        }
        let many = key_losses(&engine, 200);
        assert_eq!(many["rules"].as_object().unwrap().len(), MAX_KEY_LOSS_RULES);
        assert!(many["rules"].get("39").is_some() && many["rules"].get("0").is_none());
        assert_eq!((many["rules_with_losses"].as_u64(), many["rules_losing_keys_count"].as_u64()), (Some(41), Some(41)));
        assert_eq!(many["rules_losing_keys"].as_array().unwrap().len(), MAX_KEY_LOSS_RULES);
    }
}
