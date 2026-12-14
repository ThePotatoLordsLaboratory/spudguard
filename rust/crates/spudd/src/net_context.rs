//! The network sensor's records (`spud-netsensord`'s `records.jsonl`) as context for one machine's
//! cases (`[feeds.netsensor]`).
//!
//! **Context, never cases.** A record is checked, stored and counted. Nothing here offers it to
//! the rule engine, makes a case or a notification, touches the hot queue or calls a model: this
//! input has no handle on the manager at all. A case's record (its digest is its identity) never
//! holds anything from here; the summary below is computed when the console shows the case.
//!
//! **What a line is.** One projected protocol-v1 record of kind `conn`, `dns`, `tls` or `http`,
//! as the sensor writes it: canonical JSON of times, counts, endpoint addresses and ports and
//! protocol facts, never a name, a URL or payload. Each line is checked with the sensor's own
//! validator ([`spud_netsensor::projected::parse_projected_record`], without its one-day freshness
//! gate, so a backlog read after a stop is still kept), must be exactly the canonical bytes the
//! sensor writes, and must not be more than [`MAX_AHEAD_SECONDS`] ahead of the manager's clock.
//! Anything else is refused with a code and counted; nothing in a line is repaired.
//!
//! **Which machine.** The records name no host. The site says which machine the sensor runs on
//! (`agent_id`, one of `[feeds.agents.devices]`), and every stored record carries that id. When
//! the site gives that machine's `address`, the side of a record that is not that address is its
//! remote endpoint; otherwise both sides are counted as endpoints. Both are fixed when the record
//! is stored.
//!
//! **The store.** Side tables of the agents input's evidence store (`agent-evidence.sqlite`),
//! created when this input is configured, outside the store's numbered migrations: an older build
//! opens the store and leaves them alone. Records, counters and the reading position are written
//! in one transaction, so a record is never stored without the position that covers it, nor the
//! position moved past a record that is not stored; a line is therefore kept exactly once, also
//! across a restart in the middle. Because they are tables of that store they are in its
//! consistent copy (`backup-live`), its check (`verify-backup`), its restore and the upgrade
//! rehearsal, with no change to the snapshot's manifest. Their pages count toward that store's
//! size (`[feeds.agents] max_bytes`).
//!
//! **Bounds.** At most `max_records` records ([`DEFAULT_MAX_RECORDS`]) and `max_bytes` bytes of
//! record text ([`DEFAULT_MAX_BYTES`]). When a batch would pass either, the records with the
//! oldest record time go first, in the same transaction, and are counted (`dropped_by_bound`,
//! `dropped_bytes`). Reading never pauses for room.
//!
//! **Ageing.** In upkeep, records whose time is more than the site's `keep_ordinary_days`
//! (`[feeds.agents]`, the days ordinary agent records are kept) in the past are removed, at most
//! [`AGE_PER_PASS`] a pass, and counted (`aged`).
//!
//! **Rotation.** The sensor renames `records.jsonl` to `.1`, `.1` to `.2` and so on, keeps at most
//! [`MAX_ROTATED`] rotated files and deletes the oldest whether or not it was read. The reader
//! finds the file it was in by identity wherever it now is, finishes it, and moves to the next
//! newer one, so a rotation, while running or while stopped, loses and doubles nothing. A file
//! deleted before it was finished (the manager stopped longer than the sensor keeps files) is
//! counted (`files_lost`) and reading starts again at the oldest file there is. A truncated or
//! rewritten file is a gap of the shared follower: counted (`gaps`) and read again from its
//! start. With no saved position reading starts at the oldest file.
//!
//! **The summary.** For a case of the named machine (its `source_metadata.agent_id_claim`), and
//! for a flow alert whose source or destination address is an endpoint of a stored record, the
//! console's case page shows that machine's records from [`WINDOW_BEFORE_SECONDS`] before the
//! case's time to [`WINDOW_AFTER_SECONDS`] after it, by the record's emission time
//! (`recorded_at`, or its start time `ts` when it has none): how many of each kind, and the
//! remote endpoints with the most records, at most [`MAX_ENDPOINTS`]. Numbers and addresses only.
use crate::{
    Error, Result,
    agent_feed::{ChainFile, chain, chain_once},
    follow::{Follower, Gap, Position, Start},
};
use serde::Deserialize;
use spud_proto::{Value, types::Timestamp};
use spud_store::{
    Db, DbPath, OpenOptions, open_rw,
    rusqlite::{Connection, OptionalExtension, Transaction, params},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Records kept by default.
pub const DEFAULT_MAX_RECORDS: u64 = 100_000;
/// Largest `max_records` accepted.
pub const MAX_MAX_RECORDS: u64 = 1_000_000;
/// Bytes of record text kept by default.
pub const DEFAULT_MAX_BYTES: u64 = 32 * 1024 * 1024;
const MIN_MAX_BYTES: u64 = 1024 * 1024;
/// Largest `max_bytes` accepted.
pub const MAX_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// The summary's window before the case's time, in seconds.
pub const WINDOW_BEFORE_SECONDS: f64 = 900.0;
/// The summary's window after the case's time, in seconds.
pub const WINDOW_AFTER_SECONDS: f64 = 300.0;
/// Remote endpoints a summary names, at most.
pub const MAX_ENDPOINTS: usize = 5;
/// Records a summary looks at, at most; a busier window is shown as "at least".
pub const MAX_SUMMARY_ROWS: i64 = 20_000;
/// Rotated files the sensor may keep (its `keep_rotated_files` limit).
pub const MAX_ROTATED: usize = 16;
/// How far ahead of the manager's clock a record's time may be (the sensor runs on a site machine).
pub const MAX_AHEAD_SECONDS: f64 = 5.0;
/// Records removed by one ageing pass, at most.
pub const AGE_PER_PASS: i64 = 10_000;
/// Machines a flow alert's summary names, at most.
const MAX_MACHINES: i64 = 4;
const LINES_PER_BATCH: usize = 256;
const BATCHES_PER_POLL: usize = 4;
/// Distinct refusal codes counted by name; later ones are counted as `other`.
const MAX_CODE_KEYS: usize = 16;

/// The side tables. `remote` is null when the record's machine has no address in the site.
const TABLES: &str = "CREATE TABLE IF NOT EXISTS net_records(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, \
     kind TEXT NOT NULL CHECK(kind IN ('conn','dns','tls','http')), at REAL NOT NULL, orig_h TEXT NOT NULL, \
     resp_h TEXT NOT NULL, remote TEXT, record BLOB NOT NULL, stored REAL NOT NULL);\
     CREATE INDEX IF NOT EXISTS net_records_agent_at ON net_records(agent,at);\
     CREATE INDEX IF NOT EXISTS net_records_at ON net_records(at);\
     CREATE INDEX IF NOT EXISTS net_records_orig ON net_records(orig_h,at);\
     CREATE INDEX IF NOT EXISTS net_records_resp ON net_records(resp_h,at);\
     CREATE TABLE IF NOT EXISTS net_cursor(id INTEGER PRIMARY KEY CHECK(id=1), dev TEXT NOT NULL, ino TEXT NOT NULL, \
     offset INTEGER NOT NULL, discarding INTEGER NOT NULL, anchor TEXT NOT NULL, updated REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS net_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);";

/// `[feeds.netsensor]` in the site file. One network sensor for now; a later build may also take
/// a list (`[[feeds.netsensor]]`, an array of these tables) under the same key, and this table
/// form stays valid then. Every stored record already carries its machine, so the store needs no
/// change for a list.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetInput {
    /// The sensor's `records.jsonl` (absolute). Its rotated files are found beside it.
    pub path: PathBuf,
    /// The machine the sensor runs on: the `agent_id` of one of `[feeds.agents.devices]`.
    pub agent_id: String,
    /// Records kept, at most. Default [`DEFAULT_MAX_RECORDS`]; 1 to [`MAX_MAX_RECORDS`].
    #[serde(default)]
    pub max_records: Option<u64>,
    /// Bytes of record text kept, at most. Default [`DEFAULT_MAX_BYTES`]; 1 MiB to [`MAX_MAX_BYTES`].
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// Optional freshness limit on the records file's modification time, as on the other file
    /// inputs: when set and the input is caught up on a file older than this, health says
    /// `stale: true`. 60 to 604800.
    #[serde(default)]
    pub stale_after_seconds: Option<u64>,
}

impl NetInput {
    /// Strict check against the agents input, which must name the machine.
    pub fn validate(&self, agents: Option<&crate::agent_feed::AgentInput>) -> Result<()> {
        let path = &self.path;
        let plain = path.is_absolute()
            && path.as_os_str().len() <= 4096
            && path.file_name().is_some()
            && !path.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir));
        if !plain {
            return Err(Error::new("feed_absolute_path_required"));
        }
        let named = agents.is_some_and(|a| a.devices.values().any(|d| d.agent_id == self.agent_id));
        if !named {
            return Err(Error::new("feed_netsensor_agent_id"));
        }
        if let Some(agents) = agents
            && (self.path == agents.path || self.path == agents.ack)
        {
            return Err(Error::new("feed_netsensor_path"));
        }
        if self.max_records.is_some_and(|n| !(1..=MAX_MAX_RECORDS).contains(&n))
            || self.max_bytes.is_some_and(|n| !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&n))
        {
            return Err(Error::new("feed_netsensor_limits"));
        }
        crate::feeds::validate_stale_after(self.stale_after_seconds)
    }
    fn records_limit(&self) -> u64 {
        self.max_records.unwrap_or(DEFAULT_MAX_RECORDS)
    }
    fn bytes_limit(&self) -> u64 {
        self.max_bytes.unwrap_or(DEFAULT_MAX_BYTES)
    }
}

/// A record that passed every check.
struct Kept {
    kind: String,
    at: f64,
    orig_h: String,
    resp_h: String,
}

/// Strict check of one line: the sensor's validator, its canonical bytes, and not ahead of `now`.
fn check_line(line: &[u8], now: f64) -> std::result::Result<Kept, &'static str> {
    let value = spud_netsensor::projected::parse_projected_record(line, None).map_err(|e| e.code())?;
    if spud_proto::canonical::to_vec(&value) != line {
        return Err("record_not_canonical");
    }
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let at = value.get("recorded_at").or_else(|| value.get("ts")).and_then(Value::as_f64).ok_or("record_schema")?;
    if !(at.is_finite() && at <= now + MAX_AHEAD_SECONDS) {
        return Err("record_future");
    }
    Ok(Kept {
        kind: text("kind").ok_or("record_schema")?,
        at,
        orig_h: text("orig_h").ok_or("record_schema")?,
        resp_h: text("resp_h").ok_or("record_schema")?,
    })
}

fn range(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Error::new("net_store_range"))
}

fn add(tx: &Transaction<'_>, name: &str, amount: u64) -> Result<()> {
    if amount > 0 {
        tx.execute(
            "INSERT INTO net_counters(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            params![name, range(amount)?],
        )?;
    }
    Ok(())
}

fn take_away(tx: &Transaction<'_>, name: &str, amount: u64) -> Result<()> {
    if amount > 0 {
        tx.execute("UPDATE net_counters SET value=max(value-?2,0) WHERE name=?1", params![name, range(amount)?])?;
    }
    Ok(())
}

fn counters(conn: &Connection) -> Result<BTreeMap<String, u64>> {
    let mut statement = conn.prepare("SELECT name,value FROM net_counters ORDER BY name LIMIT 128")?;
    let rows = statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (name, value) = row?;
        out.insert(name, u64::try_from(value).unwrap_or(0));
    }
    Ok(out)
}

fn put_cursor(tx: &Transaction<'_>, p: &Position, now: f64) -> Result<()> {
    tx.execute(
        "INSERT INTO net_cursor(id,dev,ino,offset,discarding,anchor,updated) VALUES(1,?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(id) DO UPDATE SET dev=excluded.dev,ino=excluded.ino,offset=excluded.offset,\
         discarding=excluded.discarding,anchor=excluded.anchor,updated=excluded.updated",
        params![p.dev.to_string(), p.ino.to_string(), range(p.offset)?, p.discarding, p.anchor, now],
    )?;
    Ok(())
}

fn cursor(conn: &Connection) -> Result<Option<Position>> {
    let row: Option<(String, String, i64, bool, String)> = conn
        .query_row("SELECT dev,ino,offset,discarding,anchor FROM net_cursor WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;
    let Some((dev, ino, offset, discarding, anchor)) = row else { return Ok(None) };
    let bad = || Error::new("net_cursor_invalid");
    Ok(Some(Position {
        dev: dev.parse().map_err(|_| bad())?,
        ino: ino.parse().map_err(|_| bad())?,
        offset: u64::try_from(offset).map_err(|_| bad())?,
        discarding,
        anchor,
    }))
}

/// Gaps are counted by reason (`gap_<reason>`) and in all (`gaps`).
fn put_gaps(tx: &Transaction<'_>, gaps: &[Gap]) -> Result<()> {
    for gap in gaps {
        add(tx, &format!("gap_{}", gap.reason.code()), 1)?;
    }
    add(tx, "gaps", gaps.len() as u64)
}

/// The oldest records (by record time) removed until at most `rows` records and `bytes` bytes of
/// record text are held; returns how many records and bytes went.
fn trim(tx: &Transaction<'_>, rows: u64, bytes: u64) -> Result<(u64, u64)> {
    let held = |name: &str| -> Result<u64> {
        let v: Option<i64> = tx.query_row("SELECT value FROM net_counters WHERE name=?1", [name], |r| r.get(0)).optional()?;
        Ok(v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
    };
    let (mut gone_rows, mut gone_bytes) = (0u64, 0u64);
    loop {
        let (n, b) = (held("held_records")?, held("held_bytes")?);
        if n <= rows && b <= bytes {
            break;
        }
        let want = n.saturating_sub(rows).max(if b > bytes { 256 } else { 1 }).min(1024);
        let mut statement = tx.prepare("SELECT id,length(record) FROM net_records ORDER BY at,id LIMIT ?1")?;
        let victims: Vec<(i64, i64)> =
            statement.query_map([range(want)?], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
        drop(statement);
        if victims.is_empty() {
            return Err(Error::new("net_store_counters"));
        }
        // Over the byte bound only: as few as needed, oldest first.
        let mut count = 0u64;
        let mut freed = 0u64;
        for (id, len) in &victims {
            if n.saturating_sub(count) <= rows && b.saturating_sub(freed) <= bytes {
                break;
            }
            tx.execute("DELETE FROM net_records WHERE id=?1", [id])?;
            count += 1;
            freed = freed.saturating_add(u64::try_from(*len).unwrap_or(0));
        }
        take_away(tx, "held_records", count)?;
        take_away(tx, "held_bytes", freed)?;
        gone_rows += count;
        gone_bytes = gone_bytes.saturating_add(freed);
    }
    Ok((gone_rows, gone_bytes))
}

/// Largest status record read (the sensor's is well under 2 KiB).
pub const MAX_STATUS_BYTES: u64 = 16 * 1024;
/// The sensor's own states in its status record (`spud_netsensor::service::capture_state`).
pub const SENSOR_STATES: [&str; 6] = ["running", "degraded", "quiet", "blind", "stopped", "faulted"];
/// A status record older than this many of its own intervals means the sensor is dead (gone or
/// stuck), whatever its `state` says.
pub const DEAD_AFTER_INTERVALS: u64 = 3;
/// The states that need a person: shown in the brief and, two checks in a row, by the checker.
pub const BAD_SENSOR_STATES: [&str; 3] = ["blind", "faulted", "dead"];

/// The network sensor's own status record (`netsensor-status.json` beside its records, written by
/// `spud-netsensord` every `interval_secs`), as the feed's health shows it: `{"present": false}`
/// when there is none (an older sensor), else its `state` (one of [`SENSOR_STATES`], `dead` when
/// `generated_at_unix` is more than [`DEAD_AFTER_INTERVALS`] intervals old, `unknown` for a state
/// this build does not know), the record's age and interval, and its `link_state` and `fault`
/// reduced to short codes. A record that cannot be read is `state: "unreadable"` with the code.
/// The file is opened as the crate's other external files are: no link followed, no wait on a
/// FIFO, only the regular file that was examined, at most [`MAX_STATUS_BYTES`], strict JSON.
pub(crate) fn sensor_status(records: &Path, now: f64) -> serde_json::Value {
    let path = spud_netsensor::service::status_path(records);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return serde_json::json!({"present": false}),
        Err(_) => return serde_json::json!({"present": true, "state": "unreadable", "error": "status_unreadable"}),
    };
    match read_status(&path, &meta).and_then(|bytes| status_of(&bytes, now)) {
        Ok(value) => value,
        Err(code) => serde_json::json!({"present": true, "state": "unreadable", "error": code}),
    }
}

fn read_status(path: &Path, examined: &std::fs::Metadata) -> std::result::Result<Vec<u8>, &'static str> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !examined.is_file() {
        return Err("status_not_file");
    }
    if examined.len() > MAX_STATUS_BYTES {
        return Err("status_oversize");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK)
        .open(path)
        .map_err(|_| "status_unreadable")?;
    let opened = file.metadata().map_err(|_| "status_unreadable")?;
    if !opened.is_file() {
        return Err("status_not_file");
    }
    if (opened.dev(), opened.ino()) != (examined.dev(), examined.ino()) {
        return Err("status_changed");
    }
    let mut bytes = Vec::new();
    file.take(MAX_STATUS_BYTES + 1).read_to_end(&mut bytes).map_err(|_| "status_unreadable")?;
    if bytes.len() as u64 > MAX_STATUS_BYTES {
        return Err("status_oversize");
    }
    Ok(bytes)
}

/// A short code from the record, as health may show it: 1 to 48 of `[a-z0-9_]`, else `other`.
fn status_code(value: Option<&spud_proto::Value>) -> Option<String> {
    let text = value?.as_str()?;
    let ok = (1..=48).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    Some(if ok { text.to_owned() } else { "other".to_owned() })
}

fn status_of(bytes: &[u8], now: f64) -> std::result::Result<serde_json::Value, &'static str> {
    use spud_proto::Value;
    let value = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::with_max_bytes(MAX_STATUS_BYTES as usize))
        .map_err(|_| "status_not_json")?;
    let record = value.as_object().ok_or("status_shape")?;
    if record.get("schema").and_then(Value::as_str) != Some(spud_netsensor::service::STATUS_SCHEMA) {
        return Err("status_schema");
    }
    let whole = |key: &str| record.get(key).and_then(Value::as_u64).filter(|n| *n <= 253_402_300_799);
    let generated = whole("generated_at_unix").ok_or("status_shape")?;
    let interval = whole("interval_secs").filter(|n| (1..=86_400).contains(n)).ok_or("status_shape")?;
    let said = record.get("state").and_then(Value::as_str).ok_or("status_shape")?;
    let said = SENSOR_STATES.iter().copied().find(|s| *s == said).unwrap_or("unknown");
    // One well ahead of now (a clock since corrected) is as old as it is far ahead: not new until
    // the clock gets there.
    let ahead = generated as f64 - now;
    let age = if ahead > crate::front_store::CLOCK_SLACK_SECONDS { ahead } else { (-ahead).max(0.0) } as u64;
    let dead = age > interval.saturating_mul(DEAD_AFTER_INTERVALS);
    Ok(serde_json::json!({
        "present": true,
        "state": if dead { "dead" } else { said },
        "sensor_state": said,
        "generated_at": generated,
        "age_seconds": age,
        "interval_secs": interval,
        "link_state": status_code(record.get("link_state")),
        "fault": status_code(record.get("fault")),
    }))
}

/// The input as the live loop holds it.
pub(crate) struct NetFeed {
    input: NetInput,
    /// The machine's address in the site, if it gives one.
    address: Option<String>,
    keep_days: u64,
    db: Db,
    follower: Option<Follower>,
    state: &'static str,
    error: Option<&'static str>,
    age_error: Option<&'static str>,
}

/// This input's side tables in the evidence store, created when absent. Also run by the upgrade
/// rehearsal on a copy of a store's layout ([`crate::rehearse`]).
pub(crate) fn create_tables(conn: &spud_store::rusqlite::Connection) -> Result<()> {
    conn.execute_batch(TABLES)?;
    Ok(())
}

impl NetFeed {
    /// Open the side tables in the evidence store (the agents input opened it first).
    pub(crate) fn open(input: &NetInput, agents: &crate::agent_feed::AgentInput, state: &Path) -> Result<Self> {
        input.validate(Some(agents))?;
        if input.path.starts_with(state) {
            return Err(Error::new("feed_netsensor_in_state"));
        }
        let path = state.join(crate::agent_feed::EVIDENCE_DB);
        spud_store::fs::check_private_dir(state)?;
        let current = std::fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut opts = OpenOptions::rust_owned();
        // The same backstop the agents input sets on this store.
        opts.max_bytes = Some(agents.bytes_limit().max(current).saturating_add(8 * 1024 * 1024));
        let mut db = open_rw(&DbPath::new(&path)?, &opts)?;
        crate::count_commits(db.conn_mut())?;
        create_tables(db.conn())?;
        let address = agents.devices.values().find(|d| d.agent_id == input.agent_id).and_then(|d| d.address.clone());
        Ok(Self {
            input: input.clone(),
            address,
            keep_days: agents.ageing()?.keep_ordinary_days,
            db,
            follower: None,
            state: "waiting_for_file",
            error: None,
            age_error: None,
        })
    }

    pub(crate) fn poll(&mut self, now: Timestamp) {
        self.error = None;
        if let Err(e) = self.poll_inner(now.as_f64()) {
            self.error = Some(e.code());
            self.state = "error";
            // Read again from the saved position.
            self.follower = None;
        }
    }

    fn poll_inner(&mut self, now: f64) -> Result<()> {
        if self.follower.is_none() && !self.open_follower(now)? {
            return Ok(());
        }
        self.state = "following";
        for _ in 0..BATCHES_PER_POLL {
            if !self.one_batch(now)? {
                break;
            }
        }
        Ok(())
    }

    fn save_position(&mut self, p: &Position, gaps: &[Gap], counters: &[(&str, u64)], now: f64) -> Result<()> {
        let tx = self.db.immediate()?;
        put_cursor(&tx, p, now)?;
        put_gaps(&tx, gaps)?;
        for (name, n) in counters {
            add(&tx, name, *n)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Find the file reading stopped in and open it. False while there is nothing to open.
    fn open_follower(&mut self, now: f64) -> Result<bool> {
        let Some(files) = chain(&self.input.path, MAX_ROTATED)? else { return Ok(false) };
        let Some(oldest) = files.iter().max_by_key(|f| f.index).cloned() else {
            self.state = "waiting_for_file";
            return Ok(false);
        };
        let saved = cursor(self.db.conn())?;
        let mut counters: Vec<(&str, u64)> = Vec::new();
        let (target, resume) = match &saved {
            None => (oldest.clone(), None),
            Some(p) => match files.iter().find(|f| f.dev == p.dev && f.ino == p.ino) {
                Some(found) => (found.clone(), Some(p.clone())),
                None => {
                    // The sensor deletes its oldest file whether or not it was read.
                    counters.push(("files_lost", 1));
                    (oldest.clone(), None)
                }
            },
        };
        let (mut follower, mut gaps) = Follower::open(&target.path, resume.as_ref(), Start::Beginning)?;
        let mut position = follower.position();
        if position.dev != target.dev || position.ino != target.ino {
            return Ok(false);
        }
        // On filesystems that recycle unlinked inodes immediately (such as ext4), a deleted
        // rotated file's inode can be assigned to a newer file while the manager was stopped.
        // That makes `Follower::open` report `Truncated` or `Rewritten` on the newer file even
        // though the older rotated files before it were never read. When any older rotated file
        // (or a recycled rotated file itself) holds a valid unread record, treat the saved file
        // as lost and resume from `oldest` instead of skipping the rotated chain.
        if !gaps.is_empty() && self.inode_reused_across_rotation(&files, target.index, oldest.index, now)? {
            let (reopened, reopened_gaps) = Follower::open(&oldest.path, None, Start::Beginning)?;
            let reopened_pos = reopened.position();
            if reopened_pos.dev != oldest.dev || reopened_pos.ino != oldest.ino {
                return Ok(false);
            }
            counters.push(("files_lost", 1));
            follower = reopened;
            gaps = reopened_gaps;
            position = reopened_pos;
        }
        if saved.as_ref() != Some(&position) || !gaps.is_empty() || !counters.is_empty() {
            self.save_position(&position, &gaps, &counters, now)?;
        }
        self.follower = Some(follower);
        Ok(true)
    }

    /// True when a `Truncated`/`Rewritten` match on `target_index` is actually an unlinked rotated
    /// file whose inode was recycled by the filesystem while the manager was stopped: an older
    /// rotated file (or a rotated `oldest` file itself) carries a valid record that was never
    /// stored here.
    fn inode_reused_across_rotation(&self, files: &[ChainFile], target_index: usize, oldest_index: usize, now: f64) -> Result<bool> {
        if target_index == 0 && oldest_index == 0 {
            return Ok(false);
        }
        let min_at: Option<f64> = self
            .db
            .conn()
            .query_row("SELECT min(at) FROM net_records WHERE agent=?1", [&self.input.agent_id], |r| r.get(0))?;
        let candidates = files.iter().filter(|f| {
            if target_index < oldest_index {
                f.index > target_index
            } else {
                // `target_index > 0 && target_index == oldest_index`: rotated files are never
                // truncated in place; check whether this file holds unread records.
                f.index == oldest_index
            }
        });
        for file in candidates {
            let Ok((mut reader, _)) = Follower::open(&file.path, None, Start::Beginning) else {
                continue;
            };
            let Ok(batch) = reader.poll_limited(4) else {
                continue;
            };
            for line in &batch.lines {
                let Ok(k) = check_line(line, now) else {
                    continue;
                };
                if min_at.is_some_and(|m| k.at < m) {
                    continue;
                }
                let seen: bool = self.db.conn().query_row(
                    "SELECT EXISTS(SELECT 1 FROM net_records WHERE agent=?1 AND at=?2 AND record=?3)",
                    params![self.input.agent_id, k.at, line.as_slice()],
                    |r| r.get(0),
                )?;
                if !seen {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Nothing new in the file being read. If the sensor rotated it away, finish it and move to
    /// the next newer file. True when reading moved on.
    fn move_on(&mut self, now: f64) -> Result<bool> {
        let Some(follower) = self.follower.as_mut() else { return Ok(false) };
        let here = follower.position();
        match std::fs::symlink_metadata(&self.input.path) {
            Ok(meta) if std::os::unix::fs::MetadataExt::dev(&meta) == here.dev
                && std::os::unix::fs::MetadataExt::ino(&meta) == here.ino =>
            {
                return Ok(false);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::new("follow_source_unavailable")),
        }
        // No longer the live file, so it no longer grows; a line written just before the rename
        // is read first.
        let again = follower.poll_limited(1)?;
        if !(again.switched() || again.is_idle()) {
            return Ok(true);
        }
        drop(again);
        let Some(files) = chain(&self.input.path, MAX_ROTATED)? else { return Ok(false) };
        let counters: Vec<(&str, u64)> = vec![("files_finished", 1)];
        let next: Option<&ChainFile> = match files.iter().find(|f| f.dev == here.dev && f.ino == here.ino) {
            Some(mine) if mine.index == 0 => return Ok(false),
            Some(mine) => files.iter().find(|f| f.index + 1 == mine.index),
            // Deleted while open: it was read to its end, which is all it held.
            None => files.iter().max_by_key(|f| f.index),
        };
        let Some(next) = next.cloned() else { return Ok(false) };
        let mut gaps = Vec::new();
        let unread = follower.unread_bytes().unwrap_or(0);
        if unread > 0 && !here.discarding {
            gaps.push(Gap {
                dev: here.dev,
                ino: here.ino,
                offset: here.offset,
                lost_bytes: Some(unread),
                reason: crate::follow::GapReason::UnfinishedLineAtRotation,
            });
        }
        let (opened, _) = Follower::open(&next.path, None, Start::Beginning)?;
        let position = opened.position();
        if position.dev != next.dev || position.ino != next.ino {
            return Ok(false);
        }
        self.save_position(&position, &gaps, &counters, now)?;
        self.follower = Some(opened);
        Ok(true)
    }

    /// Read and store one batch. False when there is nothing more to do in this poll.
    fn one_batch(&mut self, now: f64) -> Result<bool> {
        let Some(follower) = self.follower.as_mut() else { return Ok(false) };
        let mut batch = follower.poll_limited(LINES_PER_BATCH)?;
        if batch.switched() || batch.is_idle() {
            return self.move_on(now);
        }
        let lines = std::mem::take(&mut batch.lines);
        let gaps = batch.gaps.clone();
        let oversize = batch.oversize_lines;
        let position = follower.advance(batch)?;
        let (rows, bytes) = (self.input.records_limit(), self.input.bytes_limit());
        let tx = self.db.immediate()?;
        let known = counters(&tx)?;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let (mut kept, mut kept_bytes) = (0u64, 0u64);
        for line in &lines {
            match check_line(line, now) {
                Ok(k) => {
                    let remote = match &self.address {
                        Some(a) if *a == k.orig_h && *a != k.resp_h => Some(k.resp_h.as_str()),
                        Some(a) if *a == k.resp_h && *a != k.orig_h => Some(k.orig_h.as_str()),
                        _ => None,
                    };
                    tx.execute(
                        "INSERT INTO net_records(agent,kind,at,orig_h,resp_h,remote,record,stored) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                        params![self.input.agent_id, k.kind, k.at, k.orig_h, k.resp_h, remote, line, now],
                    )?;
                    kept += 1;
                    kept_bytes = kept_bytes.saturating_add(line.len() as u64);
                }
                Err(code) => {
                    let key = format!("rejected_{code}");
                    let named = known
                        .keys()
                        .chain(counts.keys())
                        .filter(|k| k.starts_with("rejected_") && k.as_str() != "rejected_other")
                        .collect::<std::collections::BTreeSet<_>>();
                    let key = if named.contains(&key) || named.len() < MAX_CODE_KEYS - 1 { key } else { "rejected_other".into() };
                    *counts.entry(key).or_default() += 1;
                }
            }
        }
        if oversize > 0 {
            *counts.entry("rejected_line_too_large".into()).or_default() += u64::from(oversize);
        }
        *counts.entry("lines".into()).or_default() += lines.len() as u64 + u64::from(oversize);
        *counts.entry("kept".into()).or_default() += kept;
        *counts.entry("held_records".into()).or_default() += kept;
        *counts.entry("held_bytes".into()).or_default() += kept_bytes;
        for (name, n) in &counts {
            add(&tx, name, *n)?;
        }
        let (gone, gone_bytes) = trim(&tx, rows, bytes)?;
        add(&tx, "dropped_by_bound", gone)?;
        add(&tx, "dropped_bytes", gone_bytes)?;
        put_gaps(&tx, &gaps)?;
        put_cursor(&tx, &position, now)?;
        tx.commit()?;
        Ok(true)
    }

    /// One bounded ageing pass. Never fails: an error is kept for the health record.
    pub(crate) fn age(&mut self, now: Timestamp) {
        let cutoff = now.as_f64() - (self.keep_days as f64) * 86_400.0;
        let result = (|| -> Result<()> {
            let tx = self.db.immediate()?;
            let (n, b): (i64, i64) = tx.query_row(
                "SELECT count(*),coalesce(sum(length(record)),0) FROM \
                 (SELECT record FROM net_records WHERE at<?1 ORDER BY at LIMIT ?2)",
                params![cutoff, AGE_PER_PASS],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if n == 0 {
                return Ok(());
            }
            tx.execute(
                "DELETE FROM net_records WHERE id IN (SELECT id FROM net_records WHERE at<?1 ORDER BY at LIMIT ?2)",
                params![cutoff, AGE_PER_PASS],
            )?;
            let (n, b) = (u64::try_from(n).unwrap_or(0), u64::try_from(b).unwrap_or(0));
            take_away(&tx, "held_records", n)?;
            take_away(&tx, "held_bytes", b)?;
            add(&tx, "aged", n)?;
            tx.commit()?;
            Ok(())
        })();
        self.age_error = result.err().map(|e| e.code());
    }

    /// Unread bytes of the file being read and of every newer file, and how many newer files.
    fn behind(&self) -> (Option<u64>, u64) {
        let Some(follower) = &self.follower else { return (None, 0) };
        let here = follower.position();
        let Ok(files) = chain_once(&self.input.path, MAX_ROTATED) else { return (follower.unread_bytes(), 0) };
        let index = files.iter().find(|f| f.dev == here.dev && f.ino == here.ino).map(|f| f.index).unwrap_or(0);
        let newer: Vec<&ChainFile> = files.iter().filter(|f| f.index < index).collect();
        let bytes = follower.unread_bytes().unwrap_or(0).saturating_add(newer.iter().map(|f| f.len).sum::<u64>());
        (Some(bytes), newer.len() as u64)
    }

    pub(crate) fn health(&self, now: Timestamp) -> Result<serde_json::Value> {
        let conn = self.db.conn();
        let counts = counters(conn)?;
        let get = |name: &str| counts.get(name).copied().unwrap_or(0);
        let rejected: BTreeMap<_, _> =
            counts.iter().filter_map(|(k, v)| k.strip_prefix("rejected_").map(|k| (k, *v))).collect();
        let gaps: BTreeMap<_, _> = counts.iter().filter_map(|(k, v)| k.strip_prefix("gap_").map(|k| (k, *v))).collect();
        let (oldest, newest): (Option<f64>, Option<f64>) =
            conn.query_row("SELECT min(at),max(at) FROM net_records", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let (bytes_behind, files_behind) = self.behind();
        let offset = cursor(conn)?.map(|p| p.offset).unwrap_or(0);
        let mut out = serde_json::json!({
            "path": self.input.path, "agent_id": self.input.agent_id, "state": self.state, "offset": offset,
            "bytes_behind": bytes_behind, "files_behind": files_behind,
            "lines_read": get("lines"), "kept": get("kept"), "rejected": rejected,
            "records": get("held_records"), "bytes": get("held_bytes"),
            "max_records": self.input.records_limit(), "max_bytes": self.input.bytes_limit(),
            "oldest_record_at": oldest, "newest_record_at": newest,
            "dropped_by_bound": get("dropped_by_bound"), "dropped_bytes": get("dropped_bytes"),
            "aged": get("aged"), "keep_days": self.keep_days,
            "gaps": get("gaps"), "gaps_by_reason": gaps,
            "files_finished": get("files_finished"), "files_lost": get("files_lost"),
            "last_error": self.error, "last_age_error": self.age_error,
            // The sensor's own status record beside its records (spud-netsensor 3d8e3e3).
            "sensor_status": sensor_status(&self.input.path, now.as_f64()),
        });
        crate::feeds::mark_staleness(&mut out, &self.input.path, self.input.stale_after_seconds, self.state, bytes_behind, now);
        Ok(out)
    }
}

/// Whether the side tables exist in this store.
pub(crate) fn has_tables(conn: &Connection) -> spud_store::rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*)=3 FROM sqlite_master WHERE type='table' AND name IN ('net_records','net_cursor','net_counters')",
        [],
        |r| r.get(0),
    )
}

/// `verify-backup`'s check of a copied evidence store: when the side tables are there, the held
/// counts are exactly what the table holds and there is at most one position.
pub(crate) fn check_copy(conn: &Connection) -> Result<()> {
    if !has_tables(conn)? {
        return Ok(());
    }
    let (rows, bytes): (i64, i64) =
        conn.query_row("SELECT count(*),coalesce(sum(length(record)),0) FROM net_records", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let counted = counters(conn)?;
    let get = |name: &str| counted.get(name).copied().unwrap_or(0);
    let cursors: i64 = conn.query_row("SELECT count(*) FROM net_cursor", [], |r| r.get(0))?;
    if u64::try_from(rows).ok() != Some(get("held_records"))
        || u64::try_from(bytes).ok() != Some(get("held_bytes"))
        || get("kept") != get("held_records") + get("dropped_by_bound") + get("aged")
        || cursors > 1
    {
        return Err(Error::new("backup_inconsistent"));
    }
    Ok(())
}

/// What a case is, for the summary: a case of a machine, or a flow alert's two addresses.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Key {
    Machine { agent: String, at: f64 },
    Addresses { addresses: Vec<String>, at: f64 },
}

impl Key {
    /// From a stored case's event: `source_metadata.agent_id_claim` (3 to 8 digits) makes a
    /// machine's case; a flow alert ([`crate::flow_alerts::FORMAT`]) gives its addresses. The
    /// case's time is its `observed_at`. `None` for anything else.
    pub(crate) fn of(event: &serde_json::Value) -> Option<Self> {
        let at = event.get("observed_at").and_then(serde_json::Value::as_f64).filter(|t| t.is_finite())?;
        // A flow alert's, and since Wave 39D a gateway event's, two addresses.
        let format = event.get("source_format").and_then(serde_json::Value::as_str);
        if format == Some(crate::flow_alerts::FORMAT) || format == Some(crate::review_native::GATEWAY_FORMAT) {
            let addresses: Vec<String> = ["src_ip", "dst_ip"]
                .iter()
                .filter_map(|k| event.get(*k).and_then(serde_json::Value::as_str))
                .filter(|a| a.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.to_string() == *a))
                .map(str::to_owned)
                .collect();
            return (!addresses.is_empty()).then_some(Key::Addresses { addresses, at });
        }
        let agent = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(serde_json::Value::as_str)?;
        ((3..=8).contains(&agent.len()) && agent.bytes().all(|b| b.is_ascii_digit()))
            .then(|| Key::Machine { agent: agent.to_owned(), at })
    }
}

/// The summary rows the console shows for a case: label and text, numbers and addresses only.
/// Nothing when the store has no side tables, when the machine has no record at all, or when no
/// stored record has the flow alert's addresses inside the window.
pub(crate) fn summary(conn: &Connection, key: &Key) -> spud_store::rusqlite::Result<Vec<(&'static str, String)>> {
    if !has_tables(conn)? {
        return Ok(Vec::new());
    }
    let (machines, at): (Vec<String>, f64) = match key {
        Key::Machine { agent, at } => {
            let any: bool =
                conn.query_row("SELECT EXISTS(SELECT 1 FROM net_records WHERE agent=?1)", [agent], |r| r.get(0))?;
            (if any { vec![agent.clone()] } else { Vec::new() }, *at)
        }
        Key::Addresses { addresses, at } => {
            let (from, to) = (at - WINDOW_BEFORE_SECONDS, at + WINDOW_AFTER_SECONDS);
            let mut found = std::collections::BTreeSet::new();
            for address in addresses {
                let mut statement = conn.prepare(
                    "SELECT DISTINCT agent FROM (SELECT agent FROM net_records WHERE orig_h=?1 AND at BETWEEN ?2 AND ?3 \
                     UNION SELECT agent FROM net_records WHERE resp_h=?1 AND at BETWEEN ?2 AND ?3) ORDER BY agent LIMIT ?4",
                )?;
                let rows = statement.query_map(params![address, from, to, MAX_MACHINES], |r| r.get::<_, String>(0))?;
                for row in rows {
                    found.insert(row?);
                }
            }
            (found.into_iter().take(MAX_MACHINES as usize).collect(), *at)
        }
    };
    let mut out = Vec::new();
    for agent in machines {
        out.extend(machine_rows(conn, &agent, at)?);
    }
    Ok(out)
}

fn machine_rows(conn: &Connection, agent: &str, at: f64) -> spud_store::rusqlite::Result<Vec<(&'static str, String)>> {
    let (from, to) = (at - WINDOW_BEFORE_SECONDS, at + WINDOW_AFTER_SECONDS);
    let window = "SELECT kind,orig_h,resp_h,remote FROM net_records WHERE agent=?1 AND at BETWEEN ?2 AND ?3 ORDER BY at LIMIT ?4";
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut endpoints: BTreeMap<String, u64> = BTreeMap::new();
    let mut total = 0i64;
    {
        let mut statement = conn.prepare(window)?;
        let rows = statement.query_map(params![agent, from, to, MAX_SUMMARY_ROWS], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?))
        })?;
        for row in rows {
            let (kind, orig, resp, remote) = row?;
            total += 1;
            *kinds.entry(kind).or_default() += 1;
            match remote {
                Some(remote) => *endpoints.entry(remote).or_default() += 1,
                None => {
                    *endpoints.entry(orig.clone()).or_default() += 1;
                    if resp != orig {
                        *endpoints.entry(resp).or_default() += 1;
                    }
                }
            }
        }
    }
    let count = |k: &str| kinds.get(k).copied().unwrap_or(0);
    let total_text = if total >= MAX_SUMMARY_ROWS { format!("at least {total}") } else { total.to_string() };
    let mut rows = vec![(
        "Network records",
        format!(
            "machine {agent}, {} s before to {} s after: {total_text} (conn {}, dns {}, tls {}, http {})",
            WINDOW_BEFORE_SECONDS as i64,
            WINDOW_AFTER_SECONDS as i64,
            count("conn"),
            count("dns"),
            count("tls"),
            count("http")
        ),
    )];
    if !endpoints.is_empty() {
        let mut ranked: Vec<(String, u64)> = endpoints.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let more = ranked.len().saturating_sub(MAX_ENDPOINTS);
        let mut text: Vec<String> = ranked.iter().take(MAX_ENDPOINTS).map(|(a, n)| format!("{a} {n}")).collect();
        if more > 0 {
            text.push(format!("{more} more"));
        }
        rows.push(("Network endpoints", text.join(", ")));
    }
    Ok(rows)
}

// ------------------------------------------------------------------------------------------
// Peers (Wave 39D): the full network records around a case, for the defender lines.
// ------------------------------------------------------------------------------------------

/// Records read for their peers, the newest first (within the window, bounded well below the
/// counters' [`MAX_SUMMARY_ROWS`]).
pub const PEER_ROWS_MAX: i64 = 5_000;
/// Longest stored record read for its peer (the sensor's records are a few hundred bytes).
pub const PEER_RECORD_BYTES_MAX: usize = 16 * 1024;
/// Most peers kept (the busiest first).
pub const PEERS_KEPT: usize = 32;
/// Most distinct ports, states or protocol facts kept for one peer.
const PEER_SET_MAX: usize = 16;

/// What the peers are read for: the records of one machine, or of these addresses.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PeerKey<'a> {
    /// The machine (agent id).
    Machine(&'a str),
    /// Records with either end at one of these addresses (canonical text).
    Addresses(&'a [String]),
}

/// One peer of a case's machine or addresses, from the network sensor's full records: never
/// masked, the defender lines see the network as it is.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Peer {
    /// The peer's address.
    pub address: Option<std::net::IpAddr>,
    /// The case's end, when known.
    pub local: Option<std::net::IpAddr>,
    /// `outbound` (the case's end opened it), `inbound`, or `unknown`.
    pub direction: &'static str,
    /// The transport most seen (`tcp`, `udp`, `icmp`, ...).
    pub transport: Option<String>,
    /// Records by kind.
    pub kinds: BTreeMap<String, u64>,
    /// The responder's (service) ports, with their records.
    pub ports: BTreeMap<u16, u64>,
    /// The case end's own ports when the peer opened the connection (inbound).
    pub local_ports: BTreeMap<u16, u64>,
    /// Records.
    pub records: u64,
    /// Bytes sent towards the peer, received from it.
    pub bytes_out: u64,
    pub bytes_in: u64,
    /// Packets sent towards the peer, received from it.
    pub packets_out: u64,
    pub packets_in: u64,
    /// Longest connection, milliseconds.
    pub duration_ms: Option<u64>,
    /// Connection states (`SF`, `S0`, `REJ`, ...).
    pub states: std::collections::BTreeSet<String>,
    /// Protocol facts (`service:ssl`, `dns_qtype:1`, `tls:TLSv1.3`, `http:GET`, ...).
    pub protocols: std::collections::BTreeSet<String>,
    /// First and last record time, seconds.
    pub first: f64,
    pub last: f64,
}

fn small_code(v: Option<&serde_json::Value>, max: usize) -> Option<String> {
    let s = v.and_then(serde_json::Value::as_str)?;
    ((1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+' | b'/' | b':')))
        .then(|| s.to_owned())
}

fn insert_bounded<T: Ord>(set: &mut std::collections::BTreeSet<T>, v: T) {
    if set.len() < PEER_SET_MAX || set.contains(&v) {
        set.insert(v);
    }
}

fn add_port(map: &mut BTreeMap<u16, u64>, port: Option<u64>) {
    if let Some(p) = port.and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
        && (map.len() < PEER_SET_MAX || map.contains_key(&p))
    {
        *map.entry(p).or_default() += 1;
    }
}

/// The peers in the window `from..=until` (seconds), the busiest first, at most [`PEERS_KEPT`];
/// the case's own addresses are never a peer. Read-only; nothing when the store has no side
/// tables. Each record's own JSON (`record`) gives the ports, transport, byte and packet
/// counts, state and protocol facts; a record that is too large or does not parse still counts
/// by its columns.
pub(crate) fn peers(conn: &Connection, key: PeerKey<'_>, from: f64, until: f64) -> spud_store::rusqlite::Result<Vec<Peer>> {
    if !has_tables(conn)? {
        return Ok(Vec::new());
    }
    type Row = (String, f64, String, String, Option<String>, Vec<u8>);
    let get = |r: &spud_store::rusqlite::Row<'_>| -> spud_store::rusqlite::Result<Row> {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
    };
    let mut rows: Vec<Row> = Vec::new();
    let own: Vec<String> = match key {
        PeerKey::Machine(agent) => {
            let mut st = conn.prepare(
                "SELECT kind,at,orig_h,resp_h,remote,record FROM net_records WHERE agent=?1 AND at BETWEEN ?2 AND ?3 \
                 ORDER BY at DESC LIMIT ?4",
            )?;
            for row in st.query_map(params![agent, from, until, PEER_ROWS_MAX], get)? {
                rows.push(row?);
            }
            Vec::new()
        }
        PeerKey::Addresses(list) => {
            let mut st = conn.prepare(
                "SELECT kind,at,orig_h,resp_h,remote,record FROM net_records WHERE orig_h=?1 AND at BETWEEN ?2 AND ?3 \
                 UNION SELECT kind,at,orig_h,resp_h,remote,record FROM net_records WHERE resp_h=?1 AND at BETWEEN ?2 AND ?3 \
                 ORDER BY 2 DESC LIMIT ?4",
            )?;
            for address in list.iter().take(MAX_MACHINES as usize) {
                for row in st.query_map(params![address, from, until, PEER_ROWS_MAX], get)? {
                    if i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PEER_ROWS_MAX {
                        break;
                    }
                    rows.push(row?);
                }
            }
            list.to_vec()
        }
    };
    let mut by: BTreeMap<String, Peer> = BTreeMap::new();
    for (kind, at, orig, resp, remote, record) in rows {
        // Which end is the peer: the sensor's `remote` for a machine's record, else the end that
        // is not one of the case's addresses.
        let (peer, local, direction) = match (&remote, own.is_empty()) {
            (Some(r), _) if *r == resp => (resp.clone(), orig.clone(), "outbound"),
            (Some(r), _) if *r == orig => (orig.clone(), resp.clone(), "inbound"),
            (_, false) if own.contains(&orig) && !own.contains(&resp) => (resp.clone(), orig.clone(), "outbound"),
            (_, false) if own.contains(&resp) && !own.contains(&orig) => (orig.clone(), resp.clone(), "inbound"),
            (_, false) => continue,
            (_, true) => (resp.clone(), orig.clone(), "unknown"),
        };
        if own.contains(&peer) {
            continue;
        }
        if !by.contains_key(&peer) && by.len() >= PEERS_KEPT * 4 {
            continue;
        }
        let p = by.entry(peer.clone()).or_insert_with(|| Peer {
            address: peer.parse().ok(),
            local: local.parse().ok(),
            direction,
            first: at,
            last: at,
            ..Peer::default()
        });
        if p.direction != direction {
            p.direction = "unknown";
        }
        p.records += 1;
        p.first = p.first.min(at);
        p.last = p.last.max(at);
        *p.kinds.entry(kind.clone()).or_default() += 1;
        if record.len() > PEER_RECORD_BYTES_MAX {
            continue;
        }
        let Ok(serde_json::Value::Object(r)) = serde_json::from_slice::<serde_json::Value>(&record) else { continue };
        let num = |k: &str| r.get(k).and_then(serde_json::Value::as_u64);
        if p.transport.is_none() {
            p.transport = small_code(r.get("transport"), 16).filter(|t| t != "unknown");
        }
        add_port(&mut p.ports, num("resp_p"));
        if direction == "inbound" {
            add_port(&mut p.local_ports, num("resp_p"));
        }
        let (out_b, in_b, out_p, in_p) = if direction == "inbound" {
            (num("resp_bytes"), num("orig_bytes"), num("resp_pkts"), num("orig_pkts"))
        } else {
            (num("orig_bytes"), num("resp_bytes"), num("orig_pkts"), num("resp_pkts"))
        };
        p.bytes_out = p.bytes_out.saturating_add(out_b.unwrap_or(0));
        p.bytes_in = p.bytes_in.saturating_add(in_b.unwrap_or(0));
        p.packets_out = p.packets_out.saturating_add(out_p.unwrap_or(0));
        p.packets_in = p.packets_in.saturating_add(in_p.unwrap_or(0));
        if let Some(d) = r.get("duration").and_then(serde_json::Value::as_f64).filter(|d| d.is_finite() && *d >= 0.0) {
            let ms = (d * 1000.0).min(1e15) as u64;
            p.duration_ms = Some(p.duration_ms.map_or(ms, |m| m.max(ms)));
        }
        if let Some(st) = small_code(r.get("conn_state"), 16) {
            insert_bounded(&mut p.states, st);
        }
        let mut fact = |name: &str, v: Option<String>| {
            if let Some(v) = v {
                insert_bounded(&mut p.protocols, format!("{name}:{v}"));
            }
        };
        fact("service", small_code(r.get("service"), 32));
        fact("dns_qtype", num("qtype").map(|n| n.to_string()));
        fact("dns_rcode", num("rcode").map(|n| n.to_string()));
        fact("tls", small_code(r.get("version"), 24));
        fact("cipher", small_code(r.get("cipher"), 48));
        fact("http", small_code(r.get("method"), 16));
        fact("http_status", num("status_code").map(|n| n.to_string()));
    }
    let mut out: Vec<Peer> = by.into_values().collect();
    out.sort_by(|a, b| b.records.cmp(&a.records).then_with(|| a.address.cmp(&b.address)));
    out.truncate(PEERS_KEPT);
    Ok(out)
}

impl Peer {
    /// The ports, busiest first.
    pub(crate) fn ports_ranked(&self) -> Vec<(u16, u64)> {
        let mut v: Vec<(u16, u64)> = self.ports.iter().map(|(p, n)| (*p, *n)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }

    /// The evidence document's peer (role `remote`), with the offline knowledge of its address.
    pub(crate) fn to_evidence(&self, geoip: &crate::site::GeoIp) -> spud_ai::evidence_v2::NetworkPeer {
        let transport = self.transport.clone();
        let proto = transport.as_deref().unwrap_or("tcp");
        let ports = self
            .ports_ranked()
            .into_iter()
            .map(|(port, n)| {
                let intel = spud_proto::ip_intel::classify_port(proto, port);
                spud_ai::evidence_v2::PeerPort {
                    port,
                    service: intel.service.to_owned(),
                    risk: intel.risk.code().to_owned(),
                    count: Some(n),
                }
            })
            .collect();
        let mut peer = address_peer("remote", self.address, geoip);
        peer.direction = Some(self.direction.to_owned());
        peer.transport = transport;
        peer.ports = ports;
        peer.local_port = self.local_ports.iter().max_by_key(|(_, n)| **n).map(|(p, _)| *p);
        peer.connections = Some(self.records);
        peer.bytes_out = (self.bytes_out > 0).then_some(self.bytes_out);
        peer.bytes_in = (self.bytes_in > 0).then_some(self.bytes_in);
        peer.packets_out = (self.packets_out > 0).then_some(self.packets_out);
        peer.packets_in = (self.packets_in > 0).then_some(self.packets_in);
        peer.duration_ms = self.duration_ms;
        peer.states = self.states.iter().cloned().collect();
        peer.protocols = self.protocols.iter().cloned().collect();
        peer
    }

    /// One line for a person or the external advisor: address, offline place, direction,
    /// transport, ports with their usual service, counts and protocol facts. Never masked.
    pub(crate) fn line(&self, geoip: &crate::site::GeoIp) -> String {
        let mut parts = Vec::new();
        match self.address {
            Some(ip) => parts.push(format!("{ip} ({})", geoip.resolve(ip).location_label())),
            None => parts.push("unknown address".to_owned()),
        }
        parts.push(self.direction.to_owned());
        if let Some(t) = &self.transport {
            parts.push(t.clone());
        }
        let proto = self.transport.as_deref().unwrap_or("tcp");
        let ports: Vec<String> = self
            .ports_ranked()
            .into_iter()
            .take(4)
            .map(|(p, n)| format!("{}×{n}", spud_proto::ip_intel::classify_port(proto, p).summary_label()))
            .collect();
        if !ports.is_empty() {
            parts.push(format!("ports {}", ports.join(" ")));
        }
        let kinds: Vec<String> = self.kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
        parts.push(format!("records {} ({})", self.records, kinds.join(", ")));
        if self.bytes_out > 0 || self.bytes_in > 0 {
            parts.push(format!("bytes out {} in {}", self.bytes_out, self.bytes_in));
        }
        if self.packets_out > 0 || self.packets_in > 0 {
            parts.push(format!("packets out {} in {}", self.packets_out, self.packets_in));
        }
        if let Some(ms) = self.duration_ms {
            parts.push(format!("longest {ms} ms"));
        }
        if !self.states.is_empty() {
            parts.push(format!("states {}", self.states.iter().cloned().collect::<Vec<_>>().join("/")));
        }
        if !self.protocols.is_empty() {
            parts.push(self.protocols.iter().take(6).cloned().collect::<Vec<_>>().join(" "));
        }
        parts.join(", ")
    }
}

/// A peer of the evidence document for one address, with what is known offline about it: the
/// scope, RIR region, country, AS number, place name and AS organisation (Wave 39D).
pub(crate) fn address_peer(role: &str, ip: Option<std::net::IpAddr>, geoip: &crate::site::GeoIp) -> spud_ai::evidence_v2::NetworkPeer {
    let mut peer = spud_ai::evidence_v2::NetworkPeer { role: role.to_owned(), address: ip, ..Default::default() };
    if let Some(ip) = ip {
        let intel = geoip.resolve(ip);
        peer.scope = Some(intel.scope.code().to_owned());
        peer.region = intel.rir.map(|r| r.code().to_owned());
        let geo = intel.geo.as_ref();
        peer.country = geo.and_then(|g| g.country_iso.clone()).filter(|c| (1..=8).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_alphanumeric()));
        peer.location = geo.and_then(spud_proto::ip_intel::GeoLocation::place_label);
        peer.asn = intel.asn.as_ref().map(|a| a.asn);
        peer.as_org = intel.asn.as_ref().and_then(|a| a.org.clone());
    }
    peer
}

/// The console's rows of a case's peers (Wave 39D): one row per peer, the busiest first, at
/// most [`MAX_ENDPOINTS`].
pub(crate) fn peer_rows(conn: &Connection, key: &Key, geoip: &crate::site::GeoIp) -> spud_store::rusqlite::Result<Vec<(&'static str, String)>> {
    let found = match key {
        Key::Machine { agent, at } => peers(conn, PeerKey::Machine(agent), at - WINDOW_BEFORE_SECONDS, at + WINDOW_AFTER_SECONDS)?,
        Key::Addresses { addresses, at } => {
            peers(conn, PeerKey::Addresses(addresses), at - WINDOW_BEFORE_SECONDS, at + WINDOW_AFTER_SECONDS)?
        }
    };
    Ok(found.iter().take(MAX_ENDPOINTS).map(|p| ("Network peer", p.line(geoip))).collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn store() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(TABLES).unwrap();
        conn
    }

    fn insert(conn: &Connection, agent: &str, kind: &str, at: f64, orig: &str, resp: &str, remote: Option<&str>) {
        conn.execute(
            "INSERT INTO net_records(agent,kind,at,orig_h,resp_h,remote,record,stored) VALUES(?1,?2,?3,?4,?5,?6,x'7b7d',0)",
            params![agent, kind, at, orig, resp, remote],
        )
        .unwrap();
    }

    #[test]
    fn a_case_key_is_a_machine_claim_or_a_flow_or_gateway_events_addresses_and_nothing_else() {
        let machine = serde_json::json!({"observed_at": 100.5, "source_format": "wazuh-alert-v1",
            "source_metadata": {"agent_id_claim": "002", "manager_name_claim": "unspecified"}});
        assert_eq!(Key::of(&machine), Some(Key::Machine { agent: "002".into(), at: 100.5 }));
        let flow = serde_json::json!({"observed_at": 100, "source_format": crate::flow_alerts::FORMAT,
            "src_ip": "192.0.2.10", "dst_ip": "2001:db8::7"});
        assert_eq!(Key::of(&flow), Some(Key::Addresses { addresses: vec!["192.0.2.10".into(), "2001:db8::7".into()], at: 100.0 }));
        for other in [
            serde_json::json!({"observed_at": 100, "source_metadata": {"agent_id_claim": "02"}}),
            serde_json::json!({"observed_at": 100, "source_metadata": {"agent_id_claim": "00x"}}),
            serde_json::json!({"source_metadata": {"agent_id_claim": "002"}}),
            serde_json::json!({"observed_at": "100", "source_metadata": {"agent_id_claim": "002"}}),
            serde_json::json!({"observed_at": 100, "source_format": crate::flow_alerts::FORMAT, "src_ip": "192.0.2.010", "dst_ip": null}),
            serde_json::json!({"observed_at": 100, "source_format": "suricata-eve", "src_ip": "192.0.2.10"}),
        ] {
            assert_eq!(Key::of(&other), None, "{other}");
        }
        // Wave 39D: a gateway event's addresses too.
        let gateway = serde_json::json!({"observed_at": 100, "source_format": "unifi-cef-v1", "src_ip": "192.0.2.10"});
        assert_eq!(Key::of(&gateway), Some(Key::Addresses { addresses: vec!["192.0.2.10".into()], at: 100.0 }));
    }

    #[test]
    fn a_flow_alert_gets_the_summary_of_the_machine_whose_records_have_its_address_in_the_window() {
        let conn = store();
        let t = 10_000.0;
        insert(&conn, "002", "conn", t - 100.0, "192.0.2.10", "198.51.100.7", Some("198.51.100.7"));
        insert(&conn, "002", "dns", t - 50.0, "192.0.2.10", "203.0.113.53", Some("203.0.113.53"));
        insert(&conn, "002", "conn", t - 5000.0, "192.0.2.10", "198.51.100.99", Some("198.51.100.99"));
        let key = |address: &str, at: f64| Key::Addresses { addresses: vec![address.into()], at };
        let rows = summary(&conn, &key("198.51.100.7", t)).unwrap();
        assert_eq!(
            rows,
            vec![
                ("Network records", "machine 002, 900 s before to 300 s after: 2 (conn 1, dns 1, tls 0, http 0)".to_owned()),
                ("Network endpoints", "198.51.100.7 1, 203.0.113.53 1".to_owned()),
            ]
        );
        // The machine's own address matches too, as the originator.
        assert_eq!(summary(&conn, &key("192.0.2.10", t)).unwrap().len(), 2);
        // An address only seen outside the window, and one never seen: nothing.
        assert!(summary(&conn, &key("198.51.100.99", t)).unwrap().is_empty());
        assert!(summary(&conn, &key("203.0.113.200", t)).unwrap().is_empty());
        assert!(summary(&conn, &key("198.51.100.7", t + 2000.0)).unwrap().is_empty());
        // A machine with no records at all, and a store without the tables: nothing.
        assert!(summary(&conn, &Key::Machine { agent: "003".into(), at: t }).unwrap().is_empty());
        assert!(summary(&Connection::open_in_memory().unwrap(), &key("198.51.100.7", t)).unwrap().is_empty());
        // Without the machine's address both sides are endpoints.
        insert(&conn, "004", "tls", t, "192.0.2.20", "198.51.100.7", None);
        let rows = summary(&conn, &Key::Machine { agent: "004".into(), at: t }).unwrap();
        assert_eq!(rows.get(1).map(|r| r.1.as_str()), Some("192.0.2.20 1, 198.51.100.7 1"));
    }

    #[test]
    fn the_copy_check_refuses_counts_that_do_not_match_the_rows() {
        let conn = Connection::open_in_memory().unwrap();
        check_copy(&conn).unwrap();
        conn.execute_batch(TABLES).unwrap();
        check_copy(&conn).unwrap();
        insert(&conn, "002", "conn", 1.0, "192.0.2.10", "198.51.100.7", None);
        assert_eq!(check_copy(&conn).unwrap_err().code(), "backup_inconsistent", "a row the counters do not know");
        conn.execute_batch(
            "INSERT INTO net_counters VALUES('held_records',1),('held_bytes',2),('kept',3),('dropped_by_bound',1),('aged',1);",
        )
        .unwrap();
        check_copy(&conn).unwrap();
        conn.execute("UPDATE net_counters SET value=3 WHERE name='held_bytes'", []).unwrap();
        assert!(check_copy(&conn).is_err(), "bytes that do not add up");
        conn.execute("UPDATE net_counters SET value=2 WHERE name='held_bytes'", []).unwrap();
        conn.execute("UPDATE net_counters SET value=4 WHERE name='kept'", []).unwrap();
        assert!(check_copy(&conn).is_err(), "kept is held plus dropped plus aged");
    }

    #[test]
    fn a_line_is_kept_only_as_the_sensor_writes_it() {
        let line = br#"{"kind":"dns","orig_h":"192.0.2.10","orig_p":40000,"qtype":1,"rcode":0,"recorded_at":100.5,"rejected":false,"resp_h":"198.51.100.53","resp_p":53,"schema_version":1,"transport":"udp","ts":100.25,"uid":"C1abc"}"#;
        let kept = check_line(line, 200.0).unwrap();
        assert_eq!((kept.kind.as_str(), kept.at, kept.orig_h.as_str()), ("dns", 100.5, "192.0.2.10"));
        assert_eq!(check_line(line, 90.0).err(), Some("record_future"));
        let spaced = String::from_utf8(line.to_vec()).unwrap().replacen(',', ", ", 1);
        assert_eq!(check_line(spaced.as_bytes(), 200.0).err(), Some("record_not_canonical"));
        let without = String::from_utf8(line.to_vec()).unwrap().replace(r#""recorded_at":100.5,"#, "");
        assert_eq!(check_line(without.as_bytes(), 200.0).unwrap().at, 100.25, "the start time without an emission time");
        let named = String::from_utf8(line.to_vec()).unwrap().replace(r#""qtype":1,"#, r#""qname":"example","qtype":1,"#);
        assert!(check_line(named.as_bytes(), 200.0).is_err(), "a name is never kept");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod status_tests {
    use super::*;

    fn status(state: &str, generated: u64, interval: u64) -> String {
        format!(
            r#"{{"schema":"{}","generated_at_unix":{generated},"started_at_unix":1,"interval_secs":{interval},"interface":"eth0","state":"{state}","link_state":"up","fault":null,"frames_seen":10}}"#,
            spud_netsensor::service::STATUS_SCHEMA
        )
    }

    /// The network sensor's status record (spud-netsensor 3d8e3e3): absent, each state, dead
    /// after three intervals, and a record that is a link, of another schema or not JSON.
    #[test]
    fn the_sensor_s_status_record_is_read_safely_and_dead_when_old() {
        let dir = tempfile::tempdir().unwrap();
        let records = dir.path().join("records.jsonl");
        let path = spud_netsensor::service::status_path(&records);
        assert_eq!(sensor_status(&records, 1000.0), serde_json::json!({"present": false}));
        for state in SENSOR_STATES {
            std::fs::write(&path, status(state, 1000, 60)).unwrap();
            let s = sensor_status(&records, 1100.0);
            assert_eq!((s["state"].as_str(), s["sensor_state"].as_str()), (Some(state), Some(state)), "{s}");
            assert_eq!((s["age_seconds"].as_u64(), s["interval_secs"].as_u64(), s["link_state"].as_str()), (Some(100), Some(60), Some("up")));
            assert!(s["fault"].is_null());
        }
        // Older than three intervals: dead, whatever it says.
        std::fs::write(&path, status("running", 1000, 60)).unwrap();
        assert_eq!(sensor_status(&records, 1180.0)["state"], "running");
        let dead = sensor_status(&records, 1181.0);
        assert_eq!((dead["state"].as_str(), dead["sensor_state"].as_str()), (Some("dead"), Some("running")));
        // Dated ahead of now: by a little it is new, by more as old as it is far ahead.
        assert_eq!(sensor_status(&records, 700.0)["state"], "running");
        let ahead = sensor_status(&records, 699.0);
        assert_eq!((ahead["state"].as_str(), ahead["age_seconds"].as_u64()), (Some("dead"), Some(301)));
        // A state this build does not know.
        std::fs::write(&path, status("sleeping", 1000, 60)).unwrap();
        assert_eq!(sensor_status(&records, 1000.0)["state"], "unknown");
        // Not this record: another schema, not JSON, a duplicate key.
        for (text, code) in [
            (status("running", 1000, 60).replace("netsensor-status.v1", "other.v1"), "status_schema"),
            ("{not json".to_owned(), "status_not_json"),
            (status("running", 1000, 60).replace(r#""state":"running""#, r#""state":"running","state":"blind""#), "status_not_json"),
        ] {
            std::fs::write(&path, text).unwrap();
            let s = sensor_status(&records, 1000.0);
            assert_eq!((s["state"].as_str(), s["error"].as_str()), (Some("unreadable"), Some(code)));
        }
        // A link is not followed; a directory is not a file; an oversize file is not read.
        std::fs::remove_file(&path).unwrap();
        let target = dir.path().join("elsewhere.json");
        std::fs::write(&target, status("running", 1000, 60)).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(sensor_status(&records, 1000.0)["error"], "status_not_file");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, vec![b' '; MAX_STATUS_BYTES as usize + 1]).unwrap();
        assert_eq!(sensor_status(&records, 1000.0)["error"], "status_oversize");
    }
}
