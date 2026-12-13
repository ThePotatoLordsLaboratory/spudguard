//! Ageing agent records out of the hot evidence store into sealed, compressed parts.
//!
//! Records delivered by agents are stored in `agent-evidence.sqlite` ([`crate::agent_feed`]). This
//! step moves the old ones into immutable files, so the store does not fill and pause. Nothing is
//! deleted here except exactly two things: a record's hot copy after its sealed copy has been read
//! back and compared, and the file of an ordinary part after its days have passed.
//!
//! **When a record may leave the hot store.** All of these hold: it is stored and covered by the
//! acknowledgement this manager wrote to the gateway; with `cases` not `off` it has a decision, the
//! decision's admission is not pending, and it is at or below the deciding position (so it is not
//! held for reordering); and it was stored more than `hot_days` ago. Only while the store is above
//! [`PRESSURE_FILL`] of either limit may a record leave earlier, oldest first, but never one stored
//! less than an hour ago. The newest stored record never leaves: SQLite numbers a new row one above
//! the highest number in the table, so keeping it means a record number is never used twice. A
//! pass looks at the oldest stored records in order and stops at the first one that may not leave
//! yet.
//!
//! **Two kinds of part.** *Kept* parts hold every record whose decision is, or would be, a case or
//! an alert (`case`, `would_be_case`, `unclassified`, or with a native finding), every record that is
//! or follows recorded loss (the record's own `gap` mark, the first record after a recorded sequence
//! gap, and the records stored in the same poll as a recorded file gap), and so every record a case
//! or a closing-ledger row refers to (those are the case and would-be-case records). Kept parts never
//! expire. *Ordinary* parts hold the rest (routine, no match, evidence only). With `cases = "off"`
//! there are no decisions: only loss makes a record kept. An ordinary part expires once its newest
//! record was stored more than `keep_ordinary_days` ago: its file is removed and its catalog row
//! stays for ever, marked expired, with its record count, time range, per-device counts and digests.
//!
//! **Steps, and why a stop anywhere loses nothing and seals nothing twice.**
//! 1. *Prepare*: one transaction writes a catalog row (`agent_parts`, phase `prepared`) naming the
//!    part's kind and the stored-record id range it is taken from. The members are exactly the hot
//!    records of that kind in that range; every record in the range could leave, and the facts the
//!    kind depends on never change for a stored record, so a restart finds the same members.
//! 2. *Seal*: the members are streamed into a temporary file (gzip, that is deflate through
//!    `flate2`), which is synced, renamed to its own sha256 and the directory synced.
//! 3. *Read back*: the file is read again from disk, its hash checked, and every entry compared
//!    with the hot row it came from, decision included.
//! 4. *Remove*: one transaction removes exactly those records and their decisions, marks the row
//!    `sealed` with its digests, and moves the per-device sealed sequence on.
//!
//! Only one part is ever prepared at a time (a unique index). A pass first finishes a prepared
//! part: a stop before step 4 commits leaves every record hot and the part is written again (the
//! same bytes, so an existing file of that name is checked and kept); a stop after it finds the
//! part sealed. If a restart finds that the members no longer match (a setting changed), the row is
//! marked `abandoned` and nothing is removed; a file it already published is kept and counted.
//!
//! **Digests.** Each entry is a metadata line and the record's exact bytes. The *content digest*
//! is sha256 over the entries as written. The *chain* of a part is sha256 over the chain of the
//! part sealed before it, its number, kind, record count and content digest; the file's first line
//! carries the previous chain. Expired parts keep their digests in the catalog, so the chain can
//! still be checked over them.
//!
//! **Duplicates after sealing.** A device's records are stored in sequence order, and
//! `agent_age_devices.sealed_through` is the highest sequence of that device that left the hot
//! store. A line at or below the device's last sequence that is not hot is a duplicate when it is at
//! or below `sealed_through` (`duplicates_sealed`): no record id is kept for it. Such a line is not
//! compared with the sealed copy, so a different record under a sealed sequence number is counted
//! as a duplicate, not as a conflict, and is not stored either way.
//!
//! **Where the catalog lives, and older builds.** The catalog and the ageing state are tables in
//! the evidence store, created by this step outside the store's numbered migrations (they carry
//! their own version in `agent_age_meta`). So removing records and sealing their part is one
//! transaction, a backup copy of the store is consistent on its own, and the store's schema version
//! is unchanged: an older build still opens it. What an older build then does is in
//! `LIVE-ARCHITECTURE.md` ("Ageing agent records").
//!
//! **Cost.** At most [`PART_MAX_RECORDS`] records or [`PART_MAX_BYTES`] and one part per pass, one
//! pass per upkeep outside the pressure pause; up to [`PRESSURE_PASSES`] while above
//! [`PRESSURE_FILL`]. Records are streamed one at a time: the memory a pass needs beyond SQLite's
//! page cache is the compressor's state (about 300 KiB), one record (at most 16 KiB), the list of
//! member ids (at most 40 KiB) and the recorded gaps (at most 4,096 of each kind). Each part costs
//! one sync of its file and one of its directory, and each of the two hot-store transactions one
//! commit.
use crate::{
    Error, Result,
    agent_feed::{CrashPoint, crash_here},
};
use serde::{Deserialize, Serialize};
use spud_proto::digest::Sha256Hasher;
use spud_store::{
    Db,
    rusqlite::{Connection, OptionalExtension, Transaction, params},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    rc::Rc,
};

/// The directory of sealed parts in the live state directory.
pub const PARTS_DIR: &str = "agent-evidence-parts";
/// `[feeds.agents] hot_days` by default.
pub const DEFAULT_HOT_DAYS: u64 = 7;
/// Bounds of `hot_days`.
pub const HOT_DAYS: std::ops::RangeInclusive<u64> = 1..=90;
/// `[feeds.agents] keep_ordinary_days` by default.
pub const DEFAULT_KEEP_ORDINARY_DAYS: u64 = 90;
/// Bounds of `keep_ordinary_days`.
pub const KEEP_ORDINARY_DAYS: std::ops::RangeInclusive<u64> = 30..=36_500;
/// `[feeds.agents] archive_max_bytes` by default.
pub const DEFAULT_ARCHIVE_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Bounds of `archive_max_bytes`.
pub const ARCHIVE_MAX_BYTES: std::ops::RangeInclusive<u64> = (64 * 1024 * 1024)..=(1024 * 1024 * 1024 * 1024);
/// Records in one part at most.
pub const PART_MAX_RECORDS: u64 = 5000;
/// Record bytes in one part at most (before compression).
pub const PART_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// A kept part is sealed once it can hold this many records (or it is overdue).
pub const KEPT_READY_RECORDS: u64 = 1000;
/// Above this fill of either limit of the hot store, records may leave earlier and faster.
pub const PRESSURE_FILL: f64 = 0.7;
/// Even under pressure a record stays hot at least this long.
pub const PRESSURE_MIN_AGE_SECONDS: f64 = 3600.0;
/// Passes per upkeep while above [`PRESSURE_FILL`].
pub const PRESSURE_PASSES: u32 = 8;
/// At this archive fill the health record says so and the stall checker reports it.
pub const ARCHIVE_WARN_FILL: f64 = 0.8;
/// Stored records a pass looks at, at most.
const SCAN_ROWS: i64 = 8000;
/// A part that is not full waits until its oldest record is this much past `hot_days`.
const OVERDUE_SECONDS: f64 = 86_400.0;
/// After a look that found nothing to seal, the next look waits this long (no pressure).
const IDLE_SECONDS: f64 = 300.0;
const TABLES_VERSION: i64 = 1;
const DAYS_KEPT: i64 = 35;
/// Schema of a part file's first line.
pub const PART_SCHEMA: &str = "spudguard.agent-evidence-part.v1";
/// Schema of one line `spudd agent-evidence` writes.
pub const EVIDENCE_SCHEMA: &str = "spudguard.agent-evidence.v1";
const CHAIN_SCHEMA: &str = "spudguard.agent-evidence-chain.v1";
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Longest metadata line in a part (a refused case keeps its body, hex encoded).
const MAX_META_LINE: u64 = 512 * 1024;
const LOSS_MARK: &[u8] = b"\"gap\":true";
/// Largest part file read back.
pub const MAX_PART_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Rows of the catalog read by one query of a reader.
const CATALOG_CHUNK: i64 = 1000;

const TABLES: &str = "CREATE TABLE IF NOT EXISTS agent_age_meta(id INTEGER PRIMARY KEY CHECK(id=1), \
      version INTEGER NOT NULL, created REAL NOT NULL);\
    CREATE TABLE IF NOT EXISTS agent_parts(id INTEGER PRIMARY KEY, \
      kind TEXT NOT NULL CHECK(kind IN ('kept','ordinary')), \
      phase TEXT NOT NULL CHECK(phase IN ('prepared','sealed','expiring','expired','abandoned')), \
      lo INTEGER NOT NULL, hi INTEGER NOT NULL, records INTEGER NOT NULL, raw_bytes INTEGER NOT NULL, \
      previous TEXT NOT NULL, prepared REAL NOT NULL, sha256 TEXT, bytes INTEGER, content_digest TEXT, \
      chain TEXT, first_stored REAL, last_stored REAL, devices TEXT, sealed REAL, expired REAL);\
    CREATE UNIQUE INDEX IF NOT EXISTS agent_parts_one_prepared ON agent_parts(phase) WHERE phase='prepared';\
    CREATE INDEX IF NOT EXISTS agent_parts_expiry ON agent_parts(kind,phase,last_stored);\
    CREATE TABLE IF NOT EXISTS agent_age_devices(device TEXT PRIMARY KEY, epoch INTEGER NOT NULL, \
      sealed_through INTEGER NOT NULL, removed INTEGER NOT NULL);\
    CREATE TABLE IF NOT EXISTS agent_kept_index(digest TEXT NOT NULL, record INTEGER NOT NULL, \
      part INTEGER NOT NULL, PRIMARY KEY(digest,record)) WITHOUT ROWID;\
    CREATE TABLE IF NOT EXISTS agent_age_days(day INTEGER PRIMARY KEY, sealed INTEGER NOT NULL, \
      removed INTEGER NOT NULL, parts INTEGER NOT NULL, expired INTEGER NOT NULL);";

/// The ageing settings of `[feeds.agents]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub hot_days: u64,
    pub keep_ordinary_days: u64,
    pub archive_max_bytes: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hot_days: DEFAULT_HOT_DAYS,
            keep_ordinary_days: DEFAULT_KEEP_ORDINARY_DAYS,
            archive_max_bytes: DEFAULT_ARCHIVE_MAX_BYTES,
        }
    }
}

impl Settings {
    /// Strict check of the three settings (each optional in the site file).
    pub fn from_site(hot: Option<u64>, keep: Option<u64>, max: Option<u64>) -> Result<Self> {
        let s = Self {
            hot_days: hot.unwrap_or(DEFAULT_HOT_DAYS),
            keep_ordinary_days: keep.unwrap_or(DEFAULT_KEEP_ORDINARY_DAYS),
            archive_max_bytes: max.unwrap_or(DEFAULT_ARCHIVE_MAX_BYTES),
        };
        if !HOT_DAYS.contains(&s.hot_days)
            || !KEEP_ORDINARY_DAYS.contains(&s.keep_ordinary_days)
            || !ARCHIVE_MAX_BYTES.contains(&s.archive_max_bytes)
        {
            return Err(Error::new("feed_agents_ageing"));
        }
        Ok(s)
    }
}

/// What the agents input hands each pass.
pub(crate) struct Input<'a> {
    /// `cases` is not `off`.
    pub deciding: bool,
    /// Per device, the epoch and sequence the acknowledgement written to the gateway covers.
    pub ack: &'a BTreeMap<String, (i64, i64)>,
    pub max_records: u64,
    pub max_bytes: u64,
}

/// The kind of a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Kept,
    Ordinary,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::Ordinary => "ordinary",
        }
    }
    fn parse(code: &str) -> Result<Self> {
        match code {
            "kept" => Ok(Self::Kept),
            "ordinary" => Ok(Self::Ordinary),
            _ => Err(Error::new("agent_part_catalog")),
        }
    }
    fn ready_records(self) -> u64 {
        match self {
            Self::Kept => KEPT_READY_RECORDS,
            Self::Ordinary => PART_MAX_RECORDS,
        }
    }
}

/// Decision outcomes that make a record kept.
const KEPT_OUTCOMES: [&str; 3] = ["case", "would_be_case", "unclassified"];

fn range(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Error::new("agent_store_range"))
}

fn add(tx: &Transaction<'_>, name: &str, amount: u64) -> Result<()> {
    if amount > 0 {
        tx.execute(
            "INSERT INTO agent_counters(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            params![name, range(amount)?],
        )?;
    }
    Ok(())
}

fn counter(conn: &Connection, name: &str) -> Result<u64> {
    let value: Option<i64> =
        conn.query_row("SELECT value FROM agent_counters WHERE name=?1", [name], |r| r.get(0)).optional()?;
    Ok(u64::try_from(value.unwrap_or(0)).unwrap_or(0))
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let n: i64 =
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?;
    Ok(n > 0)
}

/// The ageing tables exist in this store.
/// Create the ageing tables when absent and check their version, as the first ageing pass does.
/// Also run by the upgrade rehearsal on a copy of a store's layout ([`crate::rehearse`]).
pub(crate) fn ensure_tables(db: &mut Db, now: f64) -> Result<()> {
    let tx = db.immediate()?;
    tx.execute_batch(TABLES)?;
    let version: Option<i64> = tx.query_row("SELECT version FROM agent_age_meta WHERE id=1", [], |r| r.get(0)).optional()?;
    match version {
        None => {
            tx.execute("INSERT INTO agent_age_meta(id,version,created) VALUES(1,?1,?2)", params![TABLES_VERSION, now])?;
        }
        Some(TABLES_VERSION) => {}
        Some(_) => return Err(Error::new("agent_age_tables_too_new")),
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn has_tables(conn: &Connection) -> Result<bool> {
    table_exists(conn, "agent_age_meta")
}

/// Records in the hot store now: every record stored, less those that left.
pub(crate) fn hot_records(conn: &Connection) -> Result<u64> {
    Ok(counter(conn, "stored")?.saturating_sub(counter(conn, "aged_records_removed")?))
}

/// Bytes the hot store's pages hold now (pages freed by removal are reused, not counted).
pub(crate) fn hot_bytes(conn: &Connection) -> Result<u64> {
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    Ok(u64::try_from(pages.saturating_sub(free).saturating_mul(size)).unwrap_or(u64::MAX))
}

/// The bytes of part files kept in the state directory.
pub(crate) fn archive_bytes(conn: &Connection) -> Result<u64> {
    Ok(counter(conn, "aged_bytes_sealed")?
        .saturating_add(counter(conn, "aged_bytes_abandoned")?)
        .saturating_sub(counter(conn, "aged_bytes_expired")?))
}

/// Per device, `(epoch, sealed_through)`: the highest sequence that left the hot store.
pub(crate) fn sealed_through(conn: &Connection) -> Result<BTreeMap<String, (i64, i64)>> {
    if !has_tables(conn)? {
        return Ok(BTreeMap::new());
    }
    let mut statement = conn.prepare("SELECT device,epoch,sealed_through FROM agent_age_devices ORDER BY device LIMIT 65")?;
    let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?))))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Stored and covered: true when this line is a record that already left the hot store.
pub(crate) fn is_sealed(sealed: &BTreeMap<String, (i64, i64)>, device: &str, epoch: i64, seq: i64) -> bool {
    sealed.get(device).is_some_and(|(e, through)| *e == epoch && seq <= *through)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The record says it is or follows loss. A record that cannot be read again counts as loss.
fn marks_loss(bytes: &[u8]) -> bool {
    contains(bytes, LOSS_MARK) && crate::agent_feed::decode_record(bytes).map(|r| r.gap).unwrap_or(true)
}

/// What a pass needs to know about one stored record to class it and to tell whether it may leave.
struct Facts {
    id: i64,
    device: String,
    epoch: i64,
    seq: i64,
    stored: f64,
    /// Record bytes plus decision body bytes.
    size: u64,
    /// The record's bytes when they may carry the loss mark.
    loss_candidate: Option<Vec<u8>>,
    decided: bool,
    outcome: Option<String>,
    admission: Option<String>,
    native: bool,
}

/// What a pass knows about the store and its settings.
struct Context<'a> {
    input: &'a Input<'a>,
    has_decisions: bool,
    /// The deciding position (0 without one).
    position: i64,
    /// The newest stored record, which stays.
    newest: i64,
    /// Records stored at or before this may leave.
    cutoff: f64,
    /// A part whose oldest record is at or before this is sealed even if not full.
    overdue: f64,
    pressure: bool,
    seq_gaps: BTreeSet<(String, i64, i64)>,
    file_gap_times: BTreeSet<u64>,
}

impl<'a> Context<'a> {
    fn load(conn: &Connection, input: &'a Input<'a>, now: f64, settings: Settings, pressure: bool) -> Result<Self> {
        let has_decisions = table_exists(conn, "agent_decisions")?;
        let position: i64 = if table_exists(conn, "agent_decide_state")? {
            conn.query_row("SELECT coalesce((SELECT position FROM agent_decide_state WHERE id=1),0)", [], |r| r.get(0))?
        } else {
            0
        };
        let newest: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
        let hot = settings.hot_days as f64 * 86_400.0;
        let cutoff = if pressure { now - PRESSURE_MIN_AGE_SECONDS } else { now - hot };
        let seq_gaps = {
            let mut statement = conn.prepare("SELECT device,epoch,next_seq FROM agent_sequence_gaps LIMIT 4096")?;
            let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let file_gap_times = {
            let mut statement = conn.prepare("SELECT observed FROM agent_file_gaps LIMIT 4096")?;
            let rows = statement.query_map([], |r| r.get::<_, f64>(0))?;
            rows.map(|r| r.map(f64::to_bits)).collect::<std::result::Result<_, _>>()?
        };
        Ok(Self { input, has_decisions, position, newest, cutoff, overdue: now - hot - OVERDUE_SECONDS, pressure, seq_gaps, file_gap_times })
    }

    fn kind(&self, f: &Facts) -> Kind {
        let alert = f.outcome.as_deref().is_some_and(|o| KEPT_OUTCOMES.contains(&o)) || f.native;
        let loss = f.loss_candidate.as_deref().is_some_and(marks_loss)
            || self.seq_gaps.contains(&(f.device.clone(), f.epoch, f.seq))
            || self.file_gap_times.contains(&f.stored.to_bits());
        if alert || loss { Kind::Kept } else { Kind::Ordinary }
    }

    fn eligible(&self, f: &Facts) -> bool {
        let acknowledged = self.input.ack.get(&f.device).is_some_and(|(epoch, through)| *epoch == f.epoch && f.seq <= *through);
        // A case still gathering its members (`open`, folding) is never sealed either.
        let pending = matches!(f.admission.as_deref(), Some("pending" | "open"));
        let decided = !self.input.deciding || (f.decided && f.id <= self.position);
        acknowledged && !pending && decided && f.stored <= self.cutoff && f.id < self.newest
    }

    /// Facts columns, with or without the decisions table.
    fn facts_sql(&self, tail: &str) -> String {
        let decision = if self.has_decisions {
            "d.record IS NOT NULL, d.outcome, d.admission, d.native_code IS NOT NULL, coalesce(length(d.body),0)"
        } else {
            "0, NULL, NULL, 0, 0"
        };
        let join = if self.has_decisions { "LEFT JOIN agent_decisions d ON d.record=r.id" } else { "" };
        format!(
            "SELECT r.id,r.device,r.epoch,r.seq,r.stored,length(r.record),\
             CASE WHEN instr(r.record,?1)>0 THEN r.record END,{decision} FROM agent_records r {join} {tail}"
        )
    }
}

fn facts_from(r: &spud_store::rusqlite::Row<'_>) -> spud_store::rusqlite::Result<Facts> {
    let record: i64 = r.get(5)?;
    let body: i64 = r.get(11)?;
    Ok(Facts {
        id: r.get(0)?,
        device: r.get(1)?,
        epoch: r.get(2)?,
        seq: r.get(3)?,
        stored: r.get(4)?,
        size: u64::try_from(record.saturating_add(body)).unwrap_or(0),
        loss_candidate: r.get(6)?,
        decided: r.get(7)?,
        outcome: r.get(8)?,
        admission: r.get(9)?,
        native: r.get(10)?,
    })
}

/// A part chosen by a look, before it is prepared.
struct Choice {
    kind: Kind,
    lo: i64,
    hi: i64,
    records: u64,
    raw_bytes: u64,
}

#[derive(Default)]
struct Acc {
    lo: Option<i64>,
    hi: i64,
    records: u64,
    bytes: u64,
    full: bool,
    oldest: f64,
}

/// Look at the oldest stored records and choose the next part, if one is ready.
fn choose(conn: &Connection, cx: &Context<'_>) -> Result<Option<Choice>> {
    let mut accs = [Acc::default(), Acc::default()];
    {
        let mut statement = conn.prepare(&cx.facts_sql("ORDER BY r.id LIMIT ?2"))?;
        let mut rows = statement.query(params![LOSS_MARK, SCAN_ROWS])?;
        while let Some(row) = rows.next()? {
            let f = facts_from(row)?;
            if !cx.eligible(&f) {
                break;
            }
            let Some(acc) = accs.get_mut(usize::from(cx.kind(&f) == Kind::Ordinary)) else { break };
            if acc.full {
                continue;
            }
            if acc.records >= PART_MAX_RECORDS || (acc.records > 0 && acc.bytes.saturating_add(f.size) > PART_MAX_BYTES) {
                acc.full = true;
                continue;
            }
            if acc.lo.is_none() {
                acc.oldest = f.stored;
            }
            acc.lo.get_or_insert(f.id);
            acc.hi = f.id;
            acc.records += 1;
            acc.bytes = acc.bytes.saturating_add(f.size);
            acc.oldest = acc.oldest.min(f.stored);
        }
    }
    let mut best: Option<Choice> = None;
    for (kind, acc) in [Kind::Kept, Kind::Ordinary].into_iter().zip(accs) {
        let Some(lo) = acc.lo else { continue };
        let ready = acc.full || acc.records >= kind.ready_records() || acc.oldest <= cx.overdue || cx.pressure;
        if ready && best.as_ref().is_none_or(|b| lo < b.lo) {
            best = Some(Choice { kind, lo, hi: acc.hi, records: acc.records, raw_bytes: acc.bytes });
        }
    }
    Ok(best)
}

/// A catalog row in phase `prepared`.
#[derive(Clone, Debug)]
struct Prepared {
    id: i64,
    kind: Kind,
    lo: i64,
    hi: i64,
    records: u64,
    previous: String,
}

fn prepared_row(conn: &Connection) -> Result<Option<Prepared>> {
    let row: Option<(i64, String, i64, i64, i64, String)> = conn
        .query_row(
            "SELECT id,kind,lo,hi,records,previous FROM agent_parts WHERE phase='prepared'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((id, kind, lo, hi, records, previous)) = row else { return Ok(None) };
    Ok(Some(Prepared {
        id,
        kind: Kind::parse(&kind)?,
        lo,
        hi,
        records: u64::try_from(records).map_err(|_| Error::new("agent_part_catalog"))?,
        previous,
    }))
}

/// The chain of the last part sealed (expired parts included), or zeros.
fn last_chain(conn: &Connection) -> Result<String> {
    let chain: Option<String> = conn
        .query_row(
            "SELECT chain FROM agent_parts WHERE phase IN ('sealed','expiring','expired') ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(chain.unwrap_or_else(|| ZERO.to_owned()))
}

/// The chain digest of a part.
pub fn chain_digest(previous: &str, part: i64, kind: &str, records: u64, content: &str) -> String {
    let text = format!("{CHAIN_SCHEMA}\n{previous}\n{part}\n{kind}\n{records}\n{content}\n");
    spud_proto::digest::sha256_hex(text.as_bytes()).as_str().to_owned()
}

/// The first line of a part file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub schema: String,
    pub part: i64,
    pub kind: String,
    pub previous: String,
    pub records: u64,
}

/// The last line of a part file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trailer {
    end: bool,
    records: u64,
    content_digest: String,
}

/// A decision row as a sealed record carries it: every column of `agent_decisions`. Times are
/// written as text so they read back exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedDecision {
    pub device: String,
    pub asset: String,
    pub mapped: bool,
    pub event_id: Option<String>,
    pub observed_ms: i64,
    pub decided: String,
    pub mode: String,
    pub outcome: String,
    pub code: Option<String>,
    pub rule_id: Option<i64>,
    pub rule_level: Option<i64>,
    pub routine: bool,
    pub late: bool,
    pub admission: Option<String>,
    /// The case record of a refused case, hex.
    pub body: Option<String>,
    pub ahead: bool,
    pub forced: bool,
    pub named_by: Option<String>,
    pub native_code: Option<String>,
    pub native_level: Option<i64>,
}

/// One entry's metadata line. The record's `len` bytes and a newline follow it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: i64,
    pub device: String,
    pub epoch: i64,
    pub seq: i64,
    pub source: String,
    /// When the manager stored it (seconds, as text).
    pub stored: String,
    pub digest: String,
    pub len: u64,
    pub decision: Option<SealedDecision>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A stored record with everything a part keeps of it.
struct Full {
    facts: Facts,
    entry: Entry,
    record: Vec<u8>,
}

fn full_sql(cx: &Context<'_>) -> String {
    let decision = if cx.has_decisions {
        "d.device,d.asset,d.mapped,d.event_id,d.observed_ms,d.decided,d.mode,d.outcome,d.code,d.rule_id,d.rule_level,\
         d.routine,d.late,d.admission,d.body,d.ahead,d.forced,d.named_by,d.native_code,d.native_level"
    } else {
        "NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL"
    };
    let join = if cx.has_decisions { "LEFT JOIN agent_decisions d ON d.record=r.id" } else { "" };
    let facts = if cx.has_decisions {
        "d.record IS NOT NULL, d.outcome, d.admission, d.native_code IS NOT NULL, coalesce(length(d.body),0)"
    } else {
        "0, NULL, NULL, 0, 0"
    };
    format!(
        "SELECT r.id,r.device,r.epoch,r.seq,r.stored,length(r.record),\
         CASE WHEN instr(r.record,?1)>0 THEN r.record END,{facts},r.source,r.record,r.digest,{decision} \
         FROM agent_records r {join} WHERE r.id>=?2 AND r.id<=?3 ORDER BY r.id"
    )
}

fn full_from(r: &spud_store::rusqlite::Row<'_>) -> spud_store::rusqlite::Result<Full> {
    let facts = facts_from(r)?;
    let record: Vec<u8> = r.get(13)?;
    let decision = match r.get::<_, Option<String>>(15)? {
        None => None,
        Some(device) => Some(SealedDecision {
            device,
            asset: r.get(16)?,
            mapped: r.get(17)?,
            event_id: r.get(18)?,
            observed_ms: r.get(19)?,
            decided: r.get::<_, f64>(20)?.to_string(),
            mode: r.get(21)?,
            outcome: r.get(22)?,
            code: r.get(23)?,
            rule_id: r.get(24)?,
            rule_level: r.get(25)?,
            routine: r.get(26)?,
            late: r.get(27)?,
            admission: r.get(28)?,
            body: r.get::<_, Option<Vec<u8>>>(29)?.map(|b| hex(&b)),
            ahead: r.get(30)?,
            forced: r.get(31)?,
            named_by: r.get(32)?,
            native_code: r.get(33)?,
            native_level: r.get(34)?,
        }),
    };
    let entry = Entry {
        id: facts.id,
        device: facts.device.clone(),
        epoch: facts.epoch,
        seq: facts.seq,
        source: r.get(12)?,
        stored: facts.stored.to_string(),
        digest: r.get(14)?,
        len: record.len() as u64,
        decision,
    };
    Ok(Full { facts, entry, record })
}

/// Writes through to `inner`, hashing and counting every byte.
struct HashWrite<W> {
    inner: W,
    hasher: Sha256Hasher,
    bytes: u64,
}

impl<W: Write> Write for HashWrite<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(done) = buf.get(..n) {
            self.hasher.update(done);
        }
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Reads through from `inner`, hashing and counting every byte. The hash is shared so it can be
/// taken after the readers stacked on top have finished.
struct HashRead<R> {
    inner: R,
    state: Rc<RefCell<(Option<Sha256Hasher>, u64)>>,
    limit: u64,
}

impl<R: Read> Read for HashRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let mut state = self.state.borrow_mut();
        if let (Some(hasher), Some(done)) = (state.0.as_mut(), buf.get(..n)) {
            hasher.update(done);
        }
        state.1 = state.1.saturating_add(n as u64);
        if state.1 > self.limit {
            return Err(std::io::Error::other("agent_part_too_large"));
        }
        Ok(n)
    }
}

/// Reads a part file entry by entry, never more than one record at a time.
pub struct PartReader {
    lines: BufReader<spud_backup::wire::GzipReader<BufReader<HashRead<spud_store::fs::LeasedFile>>>>,
    hash: Rc<RefCell<(Option<Sha256Hasher>, u64)>>,
    pub header: Header,
    content: Sha256Hasher,
    /// The content digest, once the trailer confirmed it.
    content_digest: Option<String>,
    count: u64,
    done: bool,
}

fn bad_part() -> Error {
    Error::new("agent_part_invalid")
}

impl PartReader {
    /// Open a part and read its first line.
    pub fn open(path: &Path) -> Result<Self> {
        let file = spud_store::fs::open_regular_reader(path).map_err(|_| Error::new("agent_part_missing"))?;
        let hash = Rc::new(RefCell::new((Some(Sha256Hasher::new()), 0u64)));
        let raw = HashRead { inner: file, state: Rc::clone(&hash), limit: MAX_PART_FILE_BYTES };
        let gz = spud_backup::wire::GzipReader::new(BufReader::new(raw)).map_err(|_| bad_part())?;
        let mut lines = BufReader::new(gz);
        let mut first = Vec::new();
        read_line(&mut lines, &mut first, 4096)?;
        let header: Header = serde_json::from_slice(&first).map_err(|_| bad_part())?;
        if header.schema != PART_SCHEMA {
            return Err(bad_part());
        }
        Ok(Self { lines, hash, header, content: Sha256Hasher::new(), content_digest: None, count: 0, done: false })
    }

    /// The next entry and its record bytes; `None` after the last one, once the trailer and the
    /// end of the compressed stream have been checked.
    pub fn next_entry(&mut self) -> Result<Option<(Entry, Vec<u8>)>> {
        if self.done {
            return Ok(None);
        }
        let mut line = Vec::new();
        read_line(&mut self.lines, &mut line, MAX_META_LINE)?;
        if let Ok(trailer) = serde_json::from_slice::<Trailer>(&line) {
            let content = std::mem::take(&mut self.content).finish();
            let mut probe = [0u8; 1];
            let rest = self.lines.read(&mut probe).map_err(|_| bad_part())?;
            if !trailer.end
                || trailer.records != self.count
                || trailer.records != self.header.records
                || trailer.content_digest != content.as_str()
                || rest != 0
            {
                return Err(bad_part());
            }
            self.done = true;
            self.content_digest = Some(content.as_str().to_owned());
            return Ok(None);
        }
        let entry: Entry = serde_json::from_slice(&line).map_err(|_| bad_part())?;
        if entry.len > spud_wire::limits::MAX_EVENT_BYTES as u64 {
            return Err(bad_part());
        }
        let mut record = vec![0u8; usize::try_from(entry.len).map_err(|_| bad_part())?];
        self.lines.read_exact(&mut record).map_err(|_| bad_part())?;
        let mut newline = [0u8; 1];
        self.lines.read_exact(&mut newline).map_err(|_| bad_part())?;
        if newline != *b"\n" || spud_proto::digest::sha256_hex(&record).as_str() != entry.digest {
            return Err(bad_part());
        }
        self.content.update(&line);
        self.content.update(b"\n");
        self.content.update(&record);
        self.content.update(b"\n");
        self.count += 1;
        Ok(Some((entry, record)))
    }

    /// The file's sha256 and size. Only after every entry was read.
    pub fn finish(self) -> Result<(String, u64)> {
        let Self { lines, hash, done, .. } = self;
        if !done {
            return Err(bad_part());
        }
        drop(lines);
        let mut state = hash.borrow_mut();
        let hasher = state.0.take().ok_or_else(bad_part)?;
        Ok((hasher.finish().as_str().to_owned(), state.1))
    }

    /// Entries read so far.
    pub fn records(&self) -> u64 {
        self.count
    }

    /// The content digest the trailer confirmed, once every entry was read.
    pub fn content_digest(&self) -> Option<&str> {
        self.content_digest.as_deref()
    }
}

fn read_line(reader: &mut impl BufRead, out: &mut Vec<u8>, limit: u64) -> Result<()> {
    out.clear();
    let n = reader.by_ref().take(limit).read_until(b'\n', out).map_err(|_| bad_part())?;
    if n == 0 || out.pop() != Some(b'\n') {
        return Err(bad_part());
    }
    Ok(())
}

/// What a check of one part file found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartFacts {
    pub sha256: String,
    pub bytes: u64,
    pub records: u64,
    pub content_digest: String,
    pub previous: String,
    pub devices: BTreeMap<String, u64>,
    pub ids: (i64, i64),
}

/// Read a whole part, checking every entry, its trailer and its compressed stream, and return its
/// facts. `visit` sees each entry. One record is held at a time.
pub fn check_part(path: &Path, mut visit: impl FnMut(&Entry, &[u8]) -> Result<()>) -> Result<(Header, PartFacts)> {
    let mut reader = PartReader::open(path)?;
    let header = reader.header.clone();
    let mut devices: BTreeMap<String, u64> = BTreeMap::new();
    let (mut first, mut last) = (i64::MAX, i64::MIN);
    while let Some((entry, record)) = reader.next_entry()? {
        if entry.id <= last || devices.len() > 64 {
            return Err(bad_part());
        }
        first = first.min(entry.id);
        last = entry.id;
        *devices.entry(entry.device.clone()).or_default() += 1;
        visit(&entry, &record)?;
    }
    let records = reader.records();
    let content_digest = reader.content_digest().ok_or_else(bad_part)?.to_owned();
    let (sha256, bytes) = reader.finish()?;
    Ok((
        header.clone(),
        PartFacts {
            sha256,
            bytes,
            records,
            content_digest,
            previous: header.previous,
            devices,
            ids: (first, last),
        },
    ))
}

/// One catalog row as readers see it.
#[derive(Clone, Debug, PartialEq)]
pub struct PartRow {
    pub id: i64,
    pub kind: String,
    pub phase: String,
    pub records: u64,
    pub sha256: Option<String>,
    pub bytes: u64,
    pub content_digest: Option<String>,
    pub chain: Option<String>,
    pub previous: String,
    pub first_stored: Option<f64>,
    pub last_stored: Option<f64>,
    pub devices: BTreeMap<String, u64>,
}

impl PartRow {
    /// Sealed into the chain (the file may since have expired).
    pub fn in_chain(&self) -> bool {
        matches!(self.phase.as_str(), "sealed" | "expiring" | "expired")
    }
    /// Its file is kept in the state directory (and copied by a backup).
    pub fn has_file(&self) -> bool {
        matches!(self.phase.as_str(), "sealed" | "abandoned") && self.sha256.is_some()
    }
}

/// Visit every catalog row in part order, a chunk at a time. Nothing if the store has no catalog.
pub fn each_part(conn: &Connection, mut visit: impl FnMut(PartRow) -> Result<()>) -> Result<()> {
    if !has_tables(conn)? {
        return Ok(());
    }
    let mut after = 0i64;
    loop {
        let rows: Vec<PartRow> = {
            let mut statement = conn.prepare(
                "SELECT id,kind,phase,records,sha256,coalesce(bytes,0),content_digest,chain,previous,first_stored,last_stored,\
                 coalesce(devices,'{}') FROM agent_parts WHERE id>?1 ORDER BY id LIMIT ?2",
            )?;
            let rows = statement.query_map(params![after, CATALOG_CHUNK], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<f64>>(9)?,
                    r.get::<_, Option<f64>>(10)?,
                    r.get::<_, String>(11)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, kind, phase, records, sha256, bytes, content_digest, chain, previous, first, last, devices) = row?;
                let bad = || Error::new("agent_part_catalog");
                out.push(PartRow {
                    id,
                    kind,
                    phase,
                    records: u64::try_from(records).map_err(|_| bad())?,
                    sha256,
                    bytes: u64::try_from(bytes).map_err(|_| bad())?,
                    content_digest,
                    chain,
                    previous,
                    first_stored: first,
                    last_stored: last,
                    devices: serde_json::from_str(&devices).map_err(|_| bad())?,
                });
            }
            out
        };
        let Some(last) = rows.last().map(|r| r.id) else { return Ok(()) };
        for row in rows {
            visit(row)?;
        }
        after = last;
    }
}

/// The file name of a part in the state directory (and, with another extension, in a backup).
pub fn part_file_name(sha256: &str) -> String {
    format!("{sha256}.gz")
}

/// Every catalog row and every part file agree (backup verify, `--full`): each file present has
/// its catalogued hash and size, every entry checks, the content digest, record count and
/// per-device counts match, the first line names the previous chain, and the chain over every
/// sealed part (expired ones from their catalog row) is unbroken. `file` maps a part's sha256 to
/// where its file is; `None` for parts whose file is not expected. `visit` sees each entry.
pub fn check_chain(
    conn: &Connection,
    mut file: impl FnMut(&PartRow) -> Option<PathBuf>,
    mut visit: impl FnMut(&PartRow, &Entry) -> Result<()>,
) -> Result<u64> {
    let mut previous = ZERO.to_owned();
    let mut checked = 0u64;
    let bad = || Error::new("agent_part_integrity");
    each_part(conn, |row| {
        if row.in_chain() {
            let content = row.content_digest.as_deref().ok_or_else(bad)?;
            if row.previous != previous
                || row.chain.as_deref() != Some(chain_digest(&previous, row.id, &row.kind, row.records, content).as_str())
            {
                return Err(bad());
            }
        }
        if let Some(path) = file(&row) {
            let (header, facts) = check_part(&path, |entry, _| visit(&row, entry))?;
            let same = header.part == row.id
                && header.kind == row.kind
                && header.previous == row.previous
                && Some(facts.sha256.as_str()) == row.sha256.as_deref()
                && facts.bytes == row.bytes
                && facts.records == row.records
                && (!row.in_chain()
                    || (Some(facts.content_digest.as_str()) == row.content_digest.as_deref() && facts.devices == row.devices));
            if !same {
                return Err(bad());
            }
            checked += 1;
        }
        if row.in_chain() {
            previous = row.chain.clone().ok_or_else(bad)?;
        }
        Ok(())
    })?;
    Ok(checked)
}

/// The ageing step as the agents input holds it.
pub(crate) struct Ager {
    dir: PathBuf,
    settings: Settings,
    ready: bool,
    state: &'static str,
    last_error: Option<&'static str>,
    failures: u64,
    failures_in_a_row: u64,
    next_look: f64,
    pressure: bool,
    last_part_at: Option<f64>,
    /// Expiry passes that waited because the manager's clock was not believable (since start).
    expiry_waits: u64,
    /// Why the last such pass waited.
    expiry_wait_reason: Option<&'static str>,
    /// After a wait, the clock is looked at again no sooner than this (manager seconds).
    expiry_next_look: f64,
}

/// Seconds between two looks at the clock while expiry waits (each look decodes up to
/// [`CLOCK_SAMPLE`] records).
const EXPIRY_RETRY_SECONDS: f64 = 300.0;

/// Recent stored records looked at for the agents' own time (newest first).
const CLOCK_SAMPLE: i64 = 256;
/// Stored within this many seconds of the manager's clock to count as recent.
const CLOCK_RECENT_SECONDS: f64 = 3_600.0;
/// The agents' newest observation time must be within this of the manager's clock.
const CLOCK_AGREE_SECONDS: f64 = 86_400.0;

/// Whether the manager's clock may be trusted to expire sealed evidence, or why not.
///
/// Expiry removes files by the manager's clock alone, so a clock that jumped far ahead would
/// expire parts early. It is believed only when (1) it is not behind the newest stored record
/// (records are stored by that same clock, so going back is a sign it jumped earlier), and (2)
/// among the records stored in the last hour (of the newest [`CLOCK_SAMPLE`] stored) the newest
/// observation time the agents report exists and is within a day of it. Agents' clocks are
/// independent of the manager's, so a manager clock that jumped a year ahead while agents still
/// report the real time does not pass. Read only.
pub(crate) fn expiry_clock(conn: &Connection, now: f64) -> Result<std::result::Result<(), &'static str>> {
    let newest: Option<f64> = conn.query_row("SELECT max(stored) FROM agent_records", [], |r| r.get(0))?;
    if newest.is_some_and(|s| now < s) {
        return Ok(Err("manager_clock_behind_store"));
    }
    let mut statement = conn.prepare("SELECT stored,record FROM agent_records ORDER BY id DESC LIMIT ?1")?;
    let rows = statement.query_map([CLOCK_SAMPLE], |r| Ok((r.get::<_, f64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    let mut observed: Option<i64> = None;
    for row in rows {
        let (stored, bytes) = row?;
        if !(stored.is_finite() && now - stored <= CLOCK_RECENT_SECONDS) {
            continue;
        }
        if let Ok(record) = crate::agent_feed::decode_record(&bytes) {
            observed = Some(observed.map_or(record.observed_ms, |o| o.max(record.observed_ms)));
        }
    }
    let Some(observed) = observed else { return Ok(Err("no_recent_agent_time")) };
    if ((observed as f64) / 1000.0 - now).abs() > CLOCK_AGREE_SECONDS {
        return Ok(Err("agent_time_disagrees"));
    }
    Ok(Ok(()))
}

impl Ager {
    pub(crate) fn new(state: &Path, settings: Settings) -> Self {
        Self {
            dir: state.join(PARTS_DIR),
            settings,
            ready: false,
            state: "not_started",
            last_error: None,
            failures: 0,
            failures_in_a_row: 0,
            next_look: f64::MIN,
            pressure: false,
            last_part_at: None,
            expiry_waits: 0,
            expiry_wait_reason: None,
            expiry_next_look: f64::MIN,
        }
    }

    /// One bounded pass. A failure is counted and tried again next upkeep; it never stops
    /// transport.
    pub(crate) fn run(&mut self, db: &mut Db, input: &Input<'_>, now: f64) {
        match self.run_inner(db, input, now) {
            Ok(()) => {
                self.failures_in_a_row = 0;
                self.last_error = None;
            }
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                self.failures_in_a_row = self.failures_in_a_row.saturating_add(1);
                self.last_error = Some(error.code());
                self.state = "error";
            }
        }
    }

    fn ensure(&mut self, db: &mut Db, now: f64) -> Result<()> {
        if self.ready {
            return Ok(());
        }
        ensure_tables(db, now)?;
        spud_store::fs::ensure_private_dir(&self.dir)?;
        self.ready = true;
        Ok(())
    }

    fn run_inner(&mut self, db: &mut Db, input: &Input<'_>, now: f64) -> Result<()> {
        self.ensure(db, now)?;
        self.expire(db, now)?;
        for _ in 0..PRESSURE_PASSES {
            let conn = db.conn();
            let records = hot_records(conn)? as f64 / input.max_records.max(1) as f64;
            let bytes = hot_bytes(conn)? as f64 / input.max_bytes.max(1) as f64;
            self.pressure = records.max(bytes) > PRESSURE_FILL;
            if archive_bytes(conn)? >= self.settings.archive_max_bytes {
                self.state = "archive_full";
                return Ok(());
            }
            if !self.one_part(db, input, now)? || !self.pressure {
                break;
            }
        }
        Ok(())
    }

    /// Seal at most one part. True when one was sealed.
    fn one_part(&mut self, db: &mut Db, input: &Input<'_>, now: f64) -> Result<bool> {
        let cx = Context::load(db.conn(), input, now, self.settings, self.pressure)?;
        if let Some(prepared) = prepared_row(db.conn())? {
            return self.finish(db, &cx, prepared, now);
        }
        if !self.pressure && now < self.next_look {
            self.state = "waiting";
            return Ok(false);
        }
        let Some(choice) = choose(db.conn(), &cx)? else {
            self.next_look = now + IDLE_SECONDS;
            self.state = "waiting";
            return Ok(false);
        };
        let previous = last_chain(db.conn())?;
        let id = {
            let tx = db.immediate()?;
            tx.execute(
                "INSERT INTO agent_parts(kind,phase,lo,hi,records,raw_bytes,previous,prepared) VALUES(?1,'prepared',?2,?3,?4,?5,?6,?7)",
                params![choice.kind.code(), choice.lo, choice.hi, range(choice.records)?, range(choice.raw_bytes)?, previous, now],
            )?;
            let id = tx.last_insert_rowid();
            tx.commit()?;
            id
        };
        crash_here(CrashPoint::AgePrepared)?;
        let prepared =
            Prepared { id, kind: choice.kind, lo: choice.lo, hi: choice.hi, records: choice.records, previous };
        self.finish(db, &cx, prepared, now)
    }

    fn temp_path(&self, id: i64) -> PathBuf {
        self.dir.join(format!(".seal-{id}.tmp"))
    }

    /// Write, read back and remove one prepared part. True when it was sealed; false when it was
    /// abandoned because its members no longer match.
    fn finish(&mut self, db: &mut Db, cx: &Context<'_>, p: Prepared, now: f64) -> Result<bool> {
        let temp = self.temp_path(p.id);
        // Our own unpublished copy from an interrupted pass; every record in it is still hot.
        if std::fs::symlink_metadata(&temp).is_ok() {
            std::fs::remove_file(&temp)?;
        }
        let written = write_part(db.conn(), cx, &p, &temp)?;
        let Some(written) = written else {
            let _ = std::fs::remove_file(&temp);
            self.abandon(db, &p, None)?;
            return Ok(false);
        };
        crash_here(CrashPoint::AgeWritten)?;
        let final_path = self.dir.join(part_file_name(&written.sha256));
        match spud_backup::files::rename_noreplace(&temp, &final_path) {
            Ok(()) => {}
            Err(e) if e.code() == "snapshot_exists" => {
                // Written before a stop: the same members give the same bytes. Keep the file
                // that is there once it is shown to be exactly this one.
                let (_, facts) = check_part(&final_path, |_, _| Ok(()))?;
                if facts.sha256 != written.sha256 {
                    return Err(Error::new("agent_part_integrity"));
                }
                std::fs::remove_file(&temp)?;
            }
            Err(e) => return Err(Error::new(e.code())),
        }
        spud_store::fs::sync_dir(&self.dir)?;
        crash_here(CrashPoint::AgePublished)?;
        let Some(members) = read_back(db.conn(), cx, &p, &final_path, &written)? else {
            self.abandon(db, &p, Some((&written.sha256, written.bytes)))?;
            return Ok(false);
        };
        crash_here(CrashPoint::AgeVerified)?;
        self.remove(db, cx, &p, &written, &members, now)?;
        self.state = "sealed";
        self.last_part_at = Some(now);
        Ok(true)
    }

    fn abandon(&mut self, db: &mut Db, p: &Prepared, file: Option<(&str, u64)>) -> Result<()> {
        let tx = db.immediate()?;
        let changed = tx.execute(
            "UPDATE agent_parts SET phase='abandoned', sha256=?2, bytes=?3 WHERE id=?1 AND phase='prepared'",
            params![p.id, file.map(|f| f.0), file.map(|f| range(f.1)).transpose()?],
        )?;
        if changed != 1 {
            return Err(Error::new("agent_part_catalog"));
        }
        add(&tx, "aged_parts_abandoned", 1)?;
        add(&tx, "aged_bytes_abandoned", file.map(|f| f.1).unwrap_or(0))?;
        tx.commit()?;
        self.state = "abandoned";
        Ok(())
    }

    /// One transaction: the records and their decisions leave, the row is sealed, the per-device
    /// state moves on.
    fn remove(&mut self, db: &mut Db, cx: &Context<'_>, p: &Prepared, w: &Written, members: &[i64], now: f64) -> Result<()> {
        let chain = chain_digest(&p.previous, p.id, p.kind.code(), p.records, &w.content_digest);
        let devices = serde_json::to_string(&w.devices).map_err(|_| Error::new("agent_part_catalog"))?;
        let tx = db.immediate()?;
        let changed = tx.execute(
            "UPDATE agent_parts SET phase='sealed', sha256=?2, bytes=?3, content_digest=?4, chain=?5, first_stored=?6, \
             last_stored=?7, devices=?8, sealed=?9 WHERE id=?1 AND phase='prepared'",
            params![p.id, w.sha256, range(w.bytes)?, w.content_digest, chain, w.first_stored, w.last_stored, devices, now],
        )?;
        if changed != 1 {
            return Err(Error::new("agent_part_catalog"));
        }
        let mut decisions = 0u64;
        {
            let mut index = tx.prepare_cached("INSERT INTO agent_kept_index(digest,record,part) SELECT digest,id,?2 FROM agent_records WHERE id=?1")?;
            let mut forget =
                if cx.has_decisions { Some(tx.prepare_cached("DELETE FROM agent_decisions WHERE record=?1")?) } else { None };
            let mut delete = tx.prepare_cached("DELETE FROM agent_records WHERE id=?1")?;
            for id in members {
                if p.kind == Kind::Kept && index.execute(params![id, p.id])? != 1 {
                    return Err(Error::new("agent_part_members"));
                }
                if let Some(forget) = forget.as_mut() {
                    decisions += forget.execute([id])? as u64;
                }
                if delete.execute([id])? != 1 {
                    return Err(Error::new("agent_part_members"));
                }
            }
        }
        for (device, (epoch, count, through)) in &w.per_device {
            tx.execute(
                "INSERT INTO agent_age_devices(device,epoch,sealed_through,removed) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(device) DO UPDATE SET sealed_through=max(sealed_through,excluded.sealed_through), \
                 removed=removed+excluded.removed, epoch=excluded.epoch",
                params![device, epoch, through, range(*count)?],
            )?;
        }
        add(&tx, "aged_records_removed", members.len() as u64)?;
        add(&tx, "aged_decisions_removed", decisions)?;
        add(&tx, if p.kind == Kind::Kept { "aged_parts_kept" } else { "aged_parts_ordinary" }, 1)?;
        add(&tx, "aged_bytes_sealed", w.bytes)?;
        let day = (now.max(0.0) as i64).div_euclid(86_400);
        tx.execute(
            "INSERT INTO agent_age_days(day,sealed,removed,parts,expired) VALUES(?1,?2,?2,1,0) \
             ON CONFLICT(day) DO UPDATE SET sealed=sealed+excluded.sealed, removed=removed+excluded.removed, parts=parts+1",
            params![day, range(members.len() as u64)?],
        )?;
        tx.execute("DELETE FROM agent_age_days WHERE day<?1", [day.saturating_sub(DAYS_KEPT)])?;
        crash_here(CrashPoint::AgeBeforeRemoveCommit)?;
        tx.commit()?;
        Ok(())
    }

    /// Finish parts already marked expiring, then expire at most one ordinary part that is due.
    fn expire(&mut self, db: &mut Db, now: f64) -> Result<()> {
        let marked: Vec<(i64, Option<String>, i64)> = {
            let mut statement =
                db.conn().prepare("SELECT id,sha256,coalesce(bytes,0) FROM agent_parts WHERE phase='expiring' ORDER BY id LIMIT 4")?;
            let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (id, sha, bytes) in marked {
            self.remove_file(db, id, sha.as_deref(), bytes, now)?;
        }
        let cutoff = now - self.settings.keep_ordinary_days as f64 * 86_400.0;
        let due: Option<(i64, Option<String>, i64)> = db
            .conn()
            .query_row(
                "SELECT id,sha256,coalesce(bytes,0) FROM agent_parts WHERE kind='ordinary' AND phase='sealed' AND last_stored<?1 \
                 ORDER BY id LIMIT 1",
                [cutoff],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, sha, bytes)) = due else { return Ok(()) };
        // Only by a clock that agrees with what the agents report: otherwise expiry waits, and
        // the clock is looked at again a few minutes later.
        if now < self.expiry_next_look {
            return Ok(());
        }
        if let Err(reason) = expiry_clock(db.conn(), now)? {
            self.expiry_waits = self.expiry_waits.saturating_add(1);
            self.expiry_wait_reason = Some(reason);
            self.expiry_next_look = now + EXPIRY_RETRY_SECONDS;
            return Ok(());
        }
        self.expiry_wait_reason = None;
        {
            let tx = db.immediate()?;
            tx.execute("UPDATE agent_parts SET phase='expiring' WHERE id=?1 AND phase='sealed'", [id])?;
            tx.commit()?;
        }
        crash_here(CrashPoint::ExpireMarked)?;
        self.remove_file(db, id, sha.as_deref(), bytes, now)
    }

    fn remove_file(&mut self, db: &mut Db, id: i64, sha: Option<&str>, bytes: i64, now: f64) -> Result<()> {
        if let Some(sha) = sha {
            let path = self.dir.join(part_file_name(sha));
            match std::fs::remove_file(&path) {
                Ok(()) => spud_store::fs::sync_dir(&self.dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let tx = db.immediate()?;
        if tx.execute("UPDATE agent_parts SET phase='expired', expired=?2 WHERE id=?1 AND phase='expiring'", params![id, now])? != 1 {
            return Err(Error::new("agent_part_catalog"));
        }
        // The part's records are gone for good: so is the folding step's record of their cases.
        let (lo, hi): (i64, i64) = tx.query_row("SELECT lo,hi FROM agent_parts WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let day = (now.max(0.0) as i64).div_euclid(86_400);
        crate::fold::forget_expired(&tx, id, lo, hi, day)?;
        add(&tx, "aged_parts_expired", 1)?;
        add(&tx, "aged_bytes_expired", u64::try_from(bytes).unwrap_or(0))?;
        tx.execute(
            "INSERT INTO agent_age_days(day,sealed,removed,parts,expired) VALUES(?1,0,0,0,1) \
             ON CONFLICT(day) DO UPDATE SET expired=expired+1",
            [day],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The `ageing` member of `feeds.agents.store` in the health record.
    pub(crate) fn health(&self, conn: &Connection, now: f64) -> Result<serde_json::Value> {
        let get = |name: &str| counter(conn, name);
        let today = (now.max(0.0) as i64).div_euclid(86_400);
        let (sealed_today, removed_today, parts_today, expired_today) = if has_tables(conn)? {
            conn.query_row("SELECT sealed,removed,parts,expired FROM agent_age_days WHERE day=?1", [today], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            })
            .optional()?
            .unwrap_or((0, 0, 0, 0))
        } else {
            (0, 0, 0, 0)
        };
        let archive = archive_bytes(conn)?;
        let fill = archive as f64 / self.settings.archive_max_bytes.max(1) as f64;
        let ordinary = get("aged_parts_ordinary")?;
        let expired = get("aged_parts_expired")?;
        let archive_state = if fill >= 1.0 {
            "full"
        } else if fill >= ARCHIVE_WARN_FILL {
            "filling"
        } else {
            "ok"
        };
        Ok(serde_json::json!({
            "hot_days": self.settings.hot_days,
            "keep_ordinary_days": self.settings.keep_ordinary_days,
            "state": self.state,
            "pressure": self.pressure,
            // One counter under two names each: sealing a record is what removes it from the
            // evidence store (both written from one number, in one transaction). Both names stay
            // so a reader does not break; the operator guide says not to add them up.
            "sealed_today": sealed_today, "removed_today": removed_today,
            "parts_today": parts_today, "expired_today": expired_today,
            "sealed_total": get("aged_records_removed")?, "removed_total": get("aged_records_removed")?,
            "parts": {"kept": get("aged_parts_kept")?, "ordinary": ordinary.saturating_sub(expired)},
            "expired_parts": expired,
            "abandoned_parts": get("aged_parts_abandoned")?,
            "duplicates_sealed": get("duplicates_sealed")?,
            "archive_bytes": archive,
            "archive_max_bytes": self.settings.archive_max_bytes,
            "archive_fill": (fill * 1000.0).floor() / 1000.0,
            "archive_state": archive_state,
            "last_part_at": self.last_part_at,
            "last_error": self.last_error,
            "failures": self.failures,
            "failures_in_a_row": self.failures_in_a_row,
            "expiry_waits": self.expiry_waits,
            "expiry_wait_reason": self.expiry_wait_reason,
        }))
    }
}

/// What writing a part produced.
struct Written {
    sha256: String,
    bytes: u64,
    content_digest: String,
    first_stored: f64,
    last_stored: f64,
    devices: BTreeMap<String, u64>,
    /// Per device: epoch, records, highest sequence.
    per_device: BTreeMap<String, (i64, u64, i64)>,
}

/// Stream the members of `p` into `path`. `None` when they no longer match what was prepared.
fn write_part(conn: &Connection, cx: &Context<'_>, p: &Prepared, path: &Path) -> Result<Option<Written>> {
    let file = spud_store::fs::create_new_leased(path)?;
    let sink = HashWrite { inner: BufWriter::new(file), hasher: Sha256Hasher::new(), bytes: 0 };
    let mut gz = spud_backup::wire::gzip_writer(sink);
    let header = Header {
        schema: PART_SCHEMA.to_owned(),
        part: p.id,
        kind: p.kind.code().to_owned(),
        previous: p.previous.clone(),
        records: p.records,
    };
    let mut line = serde_json::to_vec(&header).map_err(|_| Error::new("agent_part_encoding"))?;
    line.push(b'\n');
    gz.write_all(&line)?;
    let mut content = Sha256Hasher::new();
    let mut count = 0u64;
    let mut raw = 0u64;
    let (mut first, mut last) = (f64::MAX, f64::MIN);
    let mut devices: BTreeMap<String, u64> = BTreeMap::new();
    let mut per_device: BTreeMap<String, (i64, u64, i64)> = BTreeMap::new();
    let mut matches = true;
    {
        let mut statement = conn.prepare(&full_sql(cx))?;
        let mut rows = statement.query(params![LOSS_MARK, p.lo, p.hi])?;
        while let Some(row) = rows.next()? {
            let full = full_from(row)?;
            if cx.kind(&full.facts) != p.kind {
                continue;
            }
            if !cx.eligible(&full.facts) || count >= p.records {
                matches = false;
                break;
            }
            let mut meta = serde_json::to_vec(&full.entry).map_err(|_| Error::new("agent_part_encoding"))?;
            if meta.len() as u64 >= MAX_META_LINE {
                return Err(Error::new("agent_part_encoding"));
            }
            meta.push(b'\n');
            gz.write_all(&meta)?;
            gz.write_all(&full.record)?;
            gz.write_all(b"\n")?;
            content.update(&meta);
            content.update(&full.record);
            content.update(b"\n");
            count += 1;
            raw = raw.saturating_add(full.facts.size);
            first = first.min(full.facts.stored);
            last = last.max(full.facts.stored);
            *devices.entry(full.facts.device.clone()).or_default() += 1;
            let slot = per_device.entry(full.facts.device.clone()).or_insert((full.facts.epoch, 0, full.facts.seq));
            slot.1 += 1;
            slot.2 = slot.2.max(full.facts.seq);
        }
    }
    if !matches || count != p.records || raw > PART_MAX_BYTES.saturating_add(64 * 1024) {
        return Ok(None);
    }
    let content_digest = content.finish().as_str().to_owned();
    let trailer = Trailer { end: true, records: count, content_digest: content_digest.clone() };
    let mut line = serde_json::to_vec(&trailer).map_err(|_| Error::new("agent_part_encoding"))?;
    line.push(b'\n');
    gz.write_all(&line)?;
    let sink = gz.finish()?;
    let HashWrite { inner, hasher, bytes } = sink;
    let file = inner.into_inner().map_err(|_| Error::new("manager_io_failure"))?;
    file.sync_all()?;
    drop(file);
    spud_wire::meter::bump(spud_wire::meter::Meter::FileSyncs);
    Ok(Some(Written {
        sha256: hasher.finish().as_str().to_owned(),
        bytes,
        content_digest,
        first_stored: first,
        last_stored: last,
        devices,
        per_device,
    }))
}

/// Read the published part back from disk and compare every entry with the hot row it came from.
/// Returns the member ids, or `None` when the members no longer match.
fn read_back(conn: &Connection, cx: &Context<'_>, p: &Prepared, path: &Path, w: &Written) -> Result<Option<Vec<i64>>> {
    let mut reader = PartReader::open(path)?;
    let expected = Header {
        schema: PART_SCHEMA.to_owned(),
        part: p.id,
        kind: p.kind.code().to_owned(),
        previous: p.previous.clone(),
        records: p.records,
    };
    if reader.header != expected {
        return Err(Error::new("agent_part_integrity"));
    }
    let mut members = Vec::with_capacity(usize::try_from(p.records).unwrap_or(0));
    {
        let mut statement = conn.prepare(&full_sql(cx))?;
        let mut rows = statement.query(params![LOSS_MARK, p.lo, p.hi])?;
        while let Some(row) = rows.next()? {
            let full = full_from(row)?;
            if cx.kind(&full.facts) != p.kind {
                continue;
            }
            if !cx.eligible(&full.facts) {
                return Ok(None);
            }
            let Some((entry, record)) = reader.next_entry()? else { return Err(Error::new("agent_part_integrity")) };
            if entry != full.entry || record != full.record {
                return Err(Error::new("agent_part_integrity"));
            }
            members.push(full.facts.id);
        }
    }
    if reader.next_entry()?.is_some() {
        return Err(Error::new("agent_part_integrity"));
    }
    let (sha, bytes) = reader.finish()?;
    if sha != w.sha256 || bytes != w.bytes || members.len() as u64 != p.records {
        return Err(Error::new("agent_part_integrity"));
    }
    Ok(Some(members))
}

// ------------------------------------------------------------------ reading back

/// Where an exported record came from.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceLine {
    pub schema: String,
    /// `hot` (the evidence store), `sealed` (a part) or `expired` (a catalog row of an expired
    /// ordinary part; no record follows).
    pub from: String,
    pub part: Option<i64>,
    pub part_kind: Option<String>,
    pub id: Option<i64>,
    pub device: Option<String>,
    pub epoch: Option<i64>,
    pub seq: Option<i64>,
    pub source: Option<String>,
    /// When the manager stored it (seconds since the epoch).
    pub stored: Option<f64>,
    pub digest: Option<String>,
    /// The record exactly as stored, as JSON.
    pub record: Option<serde_json::Value>,
    pub decision: Option<SealedDecision>,
    /// Expired parts only: what the catalog still says.
    pub records: Option<u64>,
    pub first_stored: Option<f64>,
    pub last_stored: Option<f64>,
    pub devices: Option<BTreeMap<String, u64>>,
    pub content_digest: Option<String>,
}

impl EvidenceLine {
    fn blank(from: &str) -> Self {
        Self {
            schema: EVIDENCE_SCHEMA.to_owned(),
            from: from.to_owned(),
            part: None,
            part_kind: None,
            id: None,
            device: None,
            epoch: None,
            seq: None,
            source: None,
            stored: None,
            digest: None,
            record: None,
            decision: None,
            records: None,
            first_stored: None,
            last_stored: None,
            devices: None,
            content_digest: None,
        }
    }
    fn of_entry(from: &str, part: Option<&PartRow>, entry: &Entry, record: &[u8]) -> Result<Self> {
        let mut line = Self::blank(from);
        line.part = part.map(|p| p.id);
        line.part_kind = part.map(|p| p.kind.clone());
        line.id = Some(entry.id);
        line.device = Some(entry.device.clone());
        line.epoch = Some(entry.epoch);
        line.seq = Some(entry.seq);
        line.source = Some(entry.source.clone());
        line.stored = Some(entry.stored.parse::<f64>().map_err(|_| bad_part())?);
        line.digest = Some(entry.digest.clone());
        line.record = Some(serde_json::from_slice(record).map_err(|_| bad_part())?);
        line.decision = entry.decision.clone();
        Ok(line)
    }
}

/// Read one exported line.
pub fn parse_evidence_line(line: &[u8]) -> Result<EvidenceLine> {
    let parsed: EvidenceLine = serde_json::from_slice(line).map_err(|_| Error::new("agent_evidence_line_invalid"))?;
    if parsed.schema != EVIDENCE_SCHEMA || !matches!(parsed.from.as_str(), "hot" | "sealed" | "expired") {
        return Err(Error::new("agent_evidence_line_invalid"));
    }
    Ok(parsed)
}

/// What `spudd agent-evidence` selects.
#[derive(Clone, Debug, Default)]
pub struct Query {
    pub device: Option<String>,
    /// Stored at or after (seconds).
    pub from: i64,
    /// Stored before (seconds).
    pub to: i64,
    pub digest: Option<String>,
}

fn write_line(out: &mut dyn Write, line: &EvidenceLine) -> Result<()> {
    let mut bytes = serde_json::to_vec(line).map_err(|_| Error::new("output_encoding"))?;
    bytes.push(b'\n');
    out.write_all(&bytes)?;
    Ok(())
}

/// Write the stored agent records selected by `query`, sealed and hot, as JSON lines. Read-only: the
/// state is never changed. Sealed parts come first in part order, each checked in full before any
/// of its lines is written; then the hot store in stored order, read in short transactions. A kept
/// record looked up by its digest is found through the kept index, without reading other parts.
/// Returns the lines written.
pub fn export_evidence(state: &Path, query: &Query, out: &mut dyn Write) -> Result<u64> {
    crate::agent_decide::check_state_path(state)?;
    if query.from < 0 || query.to <= query.from || query.to > 253_402_300_799 {
        return Err(Error::new("agent_export_window"));
    }
    if let Some(device) = &query.device
        && !matches!(spud_wire::ids::DeviceId::parse(device), Ok(id) if id.to_string() == *device)
    {
        return Err(Error::new("agent_export_device"));
    }
    if let Some(digest) = &query.digest
        && !(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err(Error::new("agent_export_digest"));
    }
    let conn = crate::agent_decide::open_evidence_ro(state)?;
    let (from, to) = (query.from as f64, query.to as f64);
    let wanted = |device: &str, stored: f64, digest: &str| {
        query.device.as_deref().is_none_or(|d| d == device)
            && stored >= from
            && stored < to
            && query.digest.as_deref().is_none_or(|d| d == digest)
    };
    let dir = state.join(PARTS_DIR);
    let mut written = 0u64;
    // Parts the kept index names for this digest; with a digest, ordinary parts in the window are
    // searched too, since only kept records are indexed.
    let indexed: BTreeSet<i64> = match &query.digest {
        Some(digest) if has_tables(&conn)? => {
            let mut statement = conn.prepare("SELECT part FROM agent_kept_index WHERE digest=?1 LIMIT 64")?;
            let rows = statement.query_map([digest], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        }
        _ => BTreeSet::new(),
    };
    let mut parts = Vec::new();
    conn.execute_batch("BEGIN")?;
    let listed = each_part(&conn, |row| {
        let overlaps = row.first_stored.is_some_and(|f| f < to) && row.last_stored.is_some_and(|l| l >= from);
        let device = query.device.as_ref().is_none_or(|d| row.devices.contains_key(d));
        let by_digest = query.digest.is_none() || indexed.contains(&row.id) || (indexed.is_empty() && row.kind == "ordinary");
        if row.in_chain() && overlaps && device && by_digest {
            parts.push(row);
        }
        Ok(())
    });
    let _ = conn.execute_batch("ROLLBACK");
    listed?;
    for row in &parts {
        if row.phase != "sealed" {
            if query.digest.is_none() {
                let mut line = EvidenceLine::blank("expired");
                line.part = Some(row.id);
                line.part_kind = Some(row.kind.clone());
                line.records = Some(row.records);
                line.first_stored = row.first_stored;
                line.last_stored = row.last_stored;
                line.devices = Some(row.devices.clone());
                line.content_digest = row.content_digest.clone();
                write_line(out, &line)?;
                written += 1;
            }
            continue;
        }
        let path = dir.join(part_file_name(row.sha256.as_deref().ok_or_else(bad_part)?));
        // Checked in full first, so nothing of a damaged part is written.
        let (_, facts) = check_part(&path, |_, _| Ok(()))?;
        if Some(facts.sha256.as_str()) != row.sha256.as_deref() || Some(facts.content_digest.as_str()) != row.content_digest.as_deref() {
            return Err(Error::new("agent_part_integrity"));
        }
        let mut reader = PartReader::open(&path)?;
        while let Some((entry, record)) = reader.next_entry()? {
            let stored = entry.stored.parse::<f64>().map_err(|_| bad_part())?;
            if wanted(&entry.device, stored, &entry.digest) {
                write_line(out, &EvidenceLine::of_entry("sealed", Some(row), &entry, &record)?)?;
                written += 1;
            }
        }
        reader.finish()?;
    }
    // The hot store, in short transactions by stored-record id.
    let has_decisions = table_exists(&conn, "agent_decisions")?;
    let last: i64 = conn.query_row("SELECT coalesce(max(id),0) FROM agent_records", [], |r| r.get(0))?;
    let mut low = 0i64;
    while low < last {
        let high = low.saturating_add(5000);
        conn.execute_batch("BEGIN")?;
        let chunk = (|| -> Result<Vec<(Entry, Vec<u8>)>> {
            let decision = if has_decisions {
                "d.device,d.asset,d.mapped,d.event_id,d.observed_ms,d.decided,d.mode,d.outcome,d.code,d.rule_id,d.rule_level,\
                 d.routine,d.late,d.admission,d.body,d.ahead,d.forced,d.named_by,d.native_code,d.native_level"
            } else {
                "NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL"
            };
            let join = if has_decisions { "LEFT JOIN agent_decisions d ON d.record=r.id" } else { "" };
            let sql = format!(
                "SELECT r.id,r.device,r.epoch,r.seq,r.stored,length(r.record),NULL,0,NULL,NULL,0,0,r.source,r.record,r.digest,\
                 {decision} FROM agent_records r {join} WHERE r.id>?1 AND r.id<=?2 AND r.stored>=?3 AND r.stored<?4 ORDER BY r.id"
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map(params![low, high, from, to], full_from)?;
            let mut out = Vec::new();
            for row in rows {
                let full = row?;
                if wanted(&full.entry.device, full.facts.stored, &full.entry.digest) {
                    out.push((full.entry, full.record));
                }
            }
            Ok(out)
        })();
        let _ = conn.execute_batch("ROLLBACK");
        for (entry, record) in chunk? {
            write_line(out, &EvidenceLine::of_entry("hot", None, &entry, &record)?)?;
            written += 1;
        }
        low = high;
    }
    out.flush()?;
    Ok(written)
}

/// Checks the ageing tables of a copy of the evidence store (backup verify): at most one prepared
/// part, the records the devices say left equal the records the sealed parts hold and the counter,
/// and no part row out of shape. `None` of the tables is fine.
pub(crate) fn check_copy(conn: &Connection) -> Result<()> {
    if !has_tables(conn)? {
        return Ok(());
    }
    let bad = || Error::new("backup_inconsistent");
    let prepared: i64 = conn.query_row("SELECT count(*) FROM agent_parts WHERE phase='prepared'", [], |r| r.get(0))?;
    let in_parts: i64 = conn.query_row(
        "SELECT coalesce(sum(records),0) FROM agent_parts WHERE phase IN ('sealed','expiring','expired')",
        [],
        |r| r.get(0),
    )?;
    let by_device: i64 = conn.query_row("SELECT coalesce(sum(removed),0) FROM agent_age_devices", [], |r| r.get(0))?;
    let counted = range(counter(conn, "aged_records_removed")?)?;
    let hollow: i64 = conn.query_row(
        "SELECT count(*) FROM agent_parts WHERE phase IN ('sealed','expiring','expired') AND \
         (sha256 IS NULL OR content_digest IS NULL OR chain IS NULL OR first_stored IS NULL OR devices IS NULL)",
        [],
        |r| r.get(0),
    )?;
    let version: i64 = conn.query_row("SELECT coalesce((SELECT version FROM agent_age_meta WHERE id=1),0)", [], |r| r.get(0))?;
    if prepared > 1 || in_parts != by_device || by_device != counted || hollow != 0 || version != TABLES_VERSION {
        return Err(bad());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_checked_strictly() {
        assert_eq!(Settings::from_site(None, None, None).unwrap(), Settings::default());
        for (hot, keep, max) in [
            (Some(0), None, None),
            (Some(91), None, None),
            (None, Some(29), None),
            (None, Some(36_501), None),
            (None, None, Some(1024)),
        ] {
            assert!(Settings::from_site(hot, keep, max).is_err());
        }
        assert!(Settings::from_site(Some(1), Some(30), Some(64 * 1024 * 1024)).is_ok());
    }

    #[test]
    fn hex_is_lowercase_and_the_loss_mark_is_found_only_where_it_is() {
        assert_eq!(hex(&[0u8, 1, 127, 128, 255]), "00017f80ff");
        assert!(!marks_loss(b"{\"gap\":false}"));
        // A mark that cannot be read back is loss: kept, never expired.
        assert!(marks_loss(b"{\"gap\":true"));
    }

    #[test]
    fn the_chain_depends_on_every_member() {
        let a = chain_digest(ZERO, 1, "kept", 3, ZERO);
        assert_ne!(a, chain_digest(ZERO, 2, "kept", 3, ZERO));
        assert_ne!(a, chain_digest(ZERO, 1, "ordinary", 3, ZERO));
        assert_ne!(a, chain_digest(ZERO, 1, "kept", 4, ZERO));
        assert_ne!(a, chain_digest(&a, 1, "kept", 3, ZERO));
    }
}
