//! The third extra input: agent records from the gateway's export, kept as retained evidence.
//!
//! **Transport only.** A record is checked, stored once and acknowledged. Nothing here makes a
//! case or a notification, runs the alert rules or the routine classification, or touches the
//! hot queue. Deciding cases from stored records is a separate step with its own position
//! ([`crate::agent_decide`], off unless `cases` is set), and it never acknowledges anything.
//!
//! **Order of work per batch.** Lines are read with the shared [`Follower`]. The records, the
//! per-device sequence state, the counters, any gaps and the new reading position are written
//! in **one transaction** of the evidence store, so a record is never stored without the
//! position that covers it, nor the position moved past a record that is not stored. Only
//! after that commit is the consumer acknowledgement rewritten (atomically, never lower, at
//! most once per poll). The gateway drains a record only once it is acknowledged, so a crash
//! anywhere leaves either the old position with nothing of the batch stored, or the new
//! position with all of it stored and an acknowledgement that the next poll brings up to date.
//!
//! **Guarantee.** A record is acknowledged to the gateway only after the transaction that
//! stored it (WAL, `synchronous=FULL`) has committed, so a record this input acknowledged
//! survives a power cut; a line read twice is a duplicate, never stored as new.
//!
//! **Rotation.** The gateway renames `export.jsonl` to `.1`, `.1` to `.2` and so on, and deletes
//! the oldest only when every line in it is acknowledged. The reader finds the file it was in
//! by identity wherever it now is, finishes it, and moves to the next newer one; it never
//! jumps to the live file past a rotated one. A file deleted while the reader was stopped can
//! only have held acknowledged lines; a gap is recorded if the acknowledgement on disk is
//! ahead of this store (a restore from an older snapshot), otherwise it is counted.
//!
//! **A full store pauses.** When the store reaches its configured records or bytes, reading
//! pauses, the position stays and nothing more is acknowledged, so the gateway and then the agents
//! keep their data. Records leave the store only by being sealed into parts first
//! ([`crate::agent_age`]); the fill counts the records still here and the pages they use, so the
//! input resumes by itself once ageing has made room. A line delivered again after its record was
//! sealed is still a duplicate (`duplicates_sealed`).
use crate::{
    Error, Result,
    follow::{Follower, Gap, GapReason, Position, Start},
    gateway_export::{ConsumerAck, ConsumerDevice, CONSUMER_ACK_SCHEMA, consumer_ack_bytes, export_line, parse_consumer_ack, parse_export_line},
};
use serde::Deserialize;
use spud_proto::{Value, types::Timestamp};
use spud_store::{
    Db, DbPath, OpenOptions, migrate,
    migrate::Migration,
    open_rw,
    rusqlite::{OptionalExtension, Transaction, params},
};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The evidence store in the live state directory.
pub const EVIDENCE_DB: &str = "agent-evidence.sqlite";
/// Longest export line accepted: a 16 KiB record and the fixed fields around it.
pub const MAX_LINE_BYTES: usize = spud_wire::limits::MAX_EVENT_BYTES + 512;
/// Records kept by default before the input pauses.
pub const DEFAULT_MAX_RECORDS: u64 = 2_000_000;
/// Store size by default before the input pauses.
pub const DEFAULT_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MIN_MAX_BYTES: u64 = 1024 * 1024;
const MAX_MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_MAX_RECORDS: u64 = 1_000_000_000;
/// Lines stored in one transaction.
const LINES_PER_BATCH: usize = 256;
/// Batches per poll. The acknowledgement is written once, after them.
const BATCHES_PER_POLL: usize = 4;
/// Devices the acknowledgement can name (the gateway's limit).
pub const MAX_DEVICES: i64 = 64;
/// Rotated export files the gateway may keep.
const MAX_ROTATED: usize = 8;
/// Sequence-gap and file-gap rows kept. Later ones are counted only.
const MAX_GAP_ROWS: i64 = 4096;
/// Room kept above a batch's own bytes for indexes and pages.
const BATCH_SLACK_BYTES: u64 = 64 * 1024;

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "agent_evidence",
    sql: "CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT NOT NULL, epoch INTEGER NOT NULL, \
          seq INTEGER NOT NULL, source TEXT NOT NULL, record BLOB NOT NULL, digest TEXT NOT NULL, stored REAL NOT NULL, \
          UNIQUE(device,epoch,seq));\
          CREATE TABLE agent_devices(device TEXT PRIMARY KEY, epoch INTEGER NOT NULL, last_seq INTEGER NOT NULL, \
          stored INTEGER NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL);\
          CREATE TABLE agent_sequence_gaps(id INTEGER PRIMARY KEY, device TEXT NOT NULL, epoch INTEGER NOT NULL, \
          after_seq INTEGER NOT NULL, next_seq INTEGER NOT NULL, observed REAL NOT NULL);\
          CREATE TABLE agent_cursor(id INTEGER PRIMARY KEY CHECK(id=1), dev TEXT NOT NULL, ino TEXT NOT NULL, \
          offset INTEGER NOT NULL, discarding INTEGER NOT NULL, anchor TEXT NOT NULL, updated REAL NOT NULL);\
          CREATE TABLE agent_file_gaps(id INTEGER PRIMARY KEY, dev TEXT NOT NULL, ino TEXT NOT NULL, \
          offset INTEGER NOT NULL, lost_bytes INTEGER, reason TEXT NOT NULL, observed REAL NOT NULL);\
          CREATE TABLE agent_counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);",
}, Migration {
    // Only applied once `cases` is turned on (`shadow` or `on`): with `off` the store keeps
    // exactly the schema it had, so an older build can still open it.
    version: 2,
    name: "agent_decisions",
    sql: "CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, asset TEXT NOT NULL, \
          mapped INTEGER NOT NULL, event_id TEXT, observed_ms INTEGER NOT NULL, decided REAL NOT NULL, \
          mode TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT, rule_id INTEGER, rule_level INTEGER, \
          routine INTEGER NOT NULL, late INTEGER NOT NULL, admission TEXT, body BLOB);\
          CREATE INDEX agent_decisions_pending ON agent_decisions(admission) WHERE admission='pending';\
          CREATE TABLE agent_decide_state(id INTEGER PRIMARY KEY CHECK(id=1), position INTEGER NOT NULL, \
          clock INTEGER NOT NULL, sessions BLOB NOT NULL, updated REAL NOT NULL);",
}, Migration {
    // Event time, the native second opinion and routine counts per binding. Applied with the
    // decisions (when `cases` is turned on, or to a store that already has them).
    version: 3,
    name: "agent_decisions_event_time",
    sql: "ALTER TABLE agent_decisions ADD COLUMN ahead INTEGER NOT NULL DEFAULT 0;\
          ALTER TABLE agent_decisions ADD COLUMN forced INTEGER NOT NULL DEFAULT 0;\
          ALTER TABLE agent_decisions ADD COLUMN named_by TEXT;\
          ALTER TABLE agent_decisions ADD COLUMN native_code TEXT;\
          ALTER TABLE agent_decisions ADD COLUMN native_level INTEGER;\
          CREATE TABLE agent_routine_days(day INTEGER NOT NULL, binding TEXT NOT NULL, count INTEGER NOT NULL, \
          PRIMARY KEY(day,binding));",
}];
/// The schema version that holds the decisions about agent records.
pub(crate) const DECISIONS_VERSION: i64 = 2;

/// `[feeds.agents]` in the site file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInput {
    /// The gateway's `export.jsonl` (absolute). Its rotated files are found beside it.
    pub path: PathBuf,
    /// Where this manager writes `consumer-ack.json` (absolute), in a directory it owns.
    pub ack: PathBuf,
    /// Records kept before the input pauses. Default [`DEFAULT_MAX_RECORDS`].
    #[serde(default)]
    pub max_records: Option<u64>,
    /// Store size before the input pauses. Default [`DEFAULT_MAX_BYTES`].
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// Whether stored records are decided into cases. Default `off`: evidence only.
    #[serde(default)]
    pub cases: crate::agent_decide::CasesMode,
    /// The site's names for enrolled devices, keyed by device id.
    #[serde(default)]
    pub devices: BTreeMap<String, crate::agent_decide::DeviceName>,
    /// How long a named device may deliver nothing before the stall checker says so. Default
    /// [`crate::agent_watch::DEFAULT_SILENT_AFTER_SECONDS`]; 300 to 604800.
    #[serde(default)]
    pub silent_after_seconds: Option<u64>,
    /// The deciding step's reorder window in seconds: how long a record may wait for older
    /// records of the same device before the rules judge it (event time). Default
    /// [`crate::agent_decide::DEFAULT_REORDER_SECONDS`]; 0 to
    /// [`crate::agent_decide::MAX_REORDER_SECONDS`].
    #[serde(default)]
    pub reorder_seconds: Option<u64>,
    /// Ordinary cases admitted per 300-second window. Default 10; 10 to 600.
    #[serde(default)]
    pub new_cases_per_window: Option<i64>,
    /// Stops deciding during a room wait once this many cases are waiting. Default 256, range
    /// 256 to 4,096. One fetch (up to 64 records), held records being released, and open episodes
    /// closing can bring the count above this number. An admission pass that reaches its end
    /// without a room refusal does not check the number.
    /// A legal case body can be up to 65,536 bytes. At that size 4,096 bodies take about 256 MiB
    /// plus SQLite overhead. Deciding at or above 256 during a room wait requires 64 MiB of room
    /// for live pages under both the evidence byte limit and the backup database member limit.
    /// That check excludes the write-ahead log, free pages and the file's physical size. The
    /// evidence filesystem must also have at least 256 MiB available. A high or critical record
    /// beyond a stop stays undecided until deciding resumes.
    #[serde(default)]
    pub waiting_cases_max: Option<i64>,
    /// Days a record stays in the evidence store before it is sealed into a part. Default
    /// [`crate::agent_age::DEFAULT_HOT_DAYS`]; 1 to 90.
    #[serde(default)]
    pub hot_days: Option<u64>,
    /// Days an ordinary part is kept before its file is removed. Default
    /// [`crate::agent_age::DEFAULT_KEEP_ORDINARY_DAYS`]; 30 to 36500. Kept parts never expire.
    #[serde(default)]
    pub keep_ordinary_days: Option<u64>,
    /// Bytes of sealed parts at which ageing stops (it never deletes to make room). Default
    /// [`crate::agent_age::DEFAULT_ARCHIVE_MAX_BYTES`]; 64 MiB to 1 TiB.
    #[serde(default)]
    pub archive_max_bytes: Option<u64>,
    /// Fold related records of one machine into one case (`crate::fold`). Default true; with
    /// false every record that reaches an alerting rule is its own case, as before.
    #[serde(default)]
    pub fold: Option<bool>,
    /// Optional freshness limit on the export file's modification time, as on the other file
    /// inputs ([`crate::feeds::Input`]): when set and the input is caught up on a file older than
    /// this, health says `stale: true` (its reading `state` is kept, so device silence is still
    /// judged). 60 to 604800.
    #[serde(default)]
    pub stale_after_seconds: Option<u64>,
    /// Optional opt-in automatic bounded black-box pull triggers on urgent network alerts.
    #[serde(default)]
    pub auto_pull: Option<crate::blackbox_pull::AutoPullConfig>,
    /// Watch for manual black-box work queued after this feed starts. Defaults to off.
    #[serde(default)]
    pub manual_pull_watch: bool,
    /// Optional opt-in random black-box spot audit, at most one per quiet UTC day (Wave 26A).
    #[serde(default)]
    pub quiet_day_audit: Option<crate::blackbox_pull::audit::QuietDayAuditConfig>,
}

impl AgentInput {
    pub fn validate(&self) -> Result<()> {
        let plain = |p: &Path| {
            p.is_absolute()
                && p.as_os_str().len() <= 4096
                && p.file_name().is_some()
                && !p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
        };
        if !plain(&self.path) || !plain(&self.ack) {
            return Err(Error::new("feed_absolute_path_required"));
        }
        if self.ack == self.path || self.path.parent() == Some(self.ack.as_path()) {
            return Err(Error::new("feed_agents_ack_path"));
        }
        if self.max_records.is_some_and(|n| !(1..=MAX_MAX_RECORDS).contains(&n))
            || self.max_bytes.is_some_and(|n| !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&n))
        {
            return Err(Error::new("feed_agents_limits"));
        }
        crate::agent_watch::validate_silent_after(self.silent_after_seconds)?;
        crate::feeds::validate_stale_after(self.stale_after_seconds)?;
        if self.reorder_seconds.is_some_and(|w| w > crate::agent_decide::MAX_REORDER_SECONDS) {
            return Err(Error::new("feed_agents_reorder_seconds"));
        }
        if self.new_cases_per_window.is_some_and(|n| !(spud_ingest::native::MAX_NEW_PER_WINDOW as i64..=600).contains(&n)) {
            return Err(Error::new("feed_agents_new_cases_per_window"));
        }
        if self.waiting_cases_max.is_some_and(|n| !(crate::agent_decide::MAX_PENDING_WHILE_WAITING..=4096).contains(&n)) {
            return Err(Error::new("feed_agents_waiting_cases_max"));
        }
        self.ageing()?;
        if let Some(ap) = &self.auto_pull {
            ap.validate(None)?;
        }
        if let Some(qa) = &self.quiet_day_audit {
            qa.validate(None)?;
        }
        // One pull inbox: with two, a pending pull of either would be published into both.
        if let (Some(ap), Some(qa)) = (&self.auto_pull, &self.quiet_day_audit)
            && ap.pull_inbox_dir != qa.pull_inbox_dir
        {
            return Err(Error::new("feed_agents_inbox_mismatch"));
        }
        crate::agent_decide::validate_devices(&self.devices)
    }
    /// The ageing settings in force.
    pub fn ageing(&self) -> Result<crate::agent_age::Settings> {
        crate::agent_age::Settings::from_site(self.hot_days, self.keep_ordinary_days, self.archive_max_bytes)
    }
    /// Whether related records are folded into one case.
    pub fn fold(&self) -> bool {
        self.fold.unwrap_or(true)
    }
    /// The reorder window in force.
    pub fn reorder_window(&self) -> u64 {
        self.reorder_seconds.unwrap_or(crate::agent_decide::DEFAULT_REORDER_SECONDS)
    }
    /// The silence limit in force.
    pub fn silent_after(&self) -> u64 {
        self.silent_after_seconds.unwrap_or(crate::agent_watch::DEFAULT_SILENT_AFTER_SECONDS)
    }
    fn records_limit(&self) -> u64 {
        self.max_records.unwrap_or(DEFAULT_MAX_RECORDS)
    }
    pub(crate) fn bytes_limit(&self) -> u64 {
        self.max_bytes.unwrap_or(DEFAULT_MAX_BYTES)
    }
}

/// Where a test can make the input stop as if the process had died there.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    /// After the batch is written, before its transaction commits.
    BeforeCommit,
    /// After the commit, before the acknowledgement is written.
    AfterCommit,
    /// After the new acknowledgement is durable in its temporary file, before the rename.
    BeforeAckRename,
    /// Deciding: after a batch of decisions is written, before its transaction commits.
    DecideBeforeCommit,
    /// Deciding: after the decisions commit, before a case among them is admitted.
    DecideBeforeAdmit,
    /// Deciding: after a case is admitted, before its decision is marked admitted.
    DecideAfterAdmit,
    /// Ageing: after a part is prepared, before its file is written.
    AgePrepared,
    /// Ageing: after the part's file is written and synced, before it is renamed to its name.
    AgeWritten,
    /// Ageing: after the part is published under its name, before it is read back.
    AgePublished,
    /// Ageing: after the part is read back and compared, before its records are removed.
    AgeVerified,
    /// Ageing: inside the removal transaction, before it commits.
    AgeBeforeRemoveCommit,
    /// Expiry: after an ordinary part is marked expiring, before its file is removed.
    ExpireMarked,
}

thread_local! {
    static CRASH: std::cell::Cell<Option<(CrashPoint, usize)>> = const { std::cell::Cell::new(None) };
}

/// Arm one stop on this thread. Production code never calls this.
#[doc(hidden)]
pub fn arm_crash(point: CrashPoint) {
    arm_crash_after(point, 0);
}

/// Skip matching visits before the stop, to target admission past a waiting head.
#[doc(hidden)]
pub fn arm_crash_after(point: CrashPoint, skip: usize) {
    CRASH.with(|c| c.set(Some((point, skip))));
}

pub(crate) fn crash_here(point: CrashPoint) -> Result<()> {
    CRASH.with(|c| match c.get() {
        Some((armed, 0)) if armed == point => {
            c.set(None);
            Err(Error::new("agent_test_crash"))
        }
        Some((armed, skip)) if armed == point => {
            c.set(Some((armed, skip - 1)));
            Ok(())
        }
        _ => Ok(()),
    })
}

/// A line that passed every check.
struct Valid {
    device: String,
    epoch: i64,
    seq: i64,
    source: String,
    record: Vec<u8>,
    digest: String,
}

/// Strict check of one export line: exactly the gateway's fields and bytes, nothing repaired.
fn validate_line(line: &[u8]) -> std::result::Result<Valid, &'static str> {
    if line.len() > MAX_LINE_BYTES {
        return Err("line_too_large");
    }
    let parsed = parse_export_line(line).map_err(|_| "line_shape")?;
    match spud_wire::ids::DeviceId::parse(&parsed.device) {
        Ok(id) if id.to_string() == parsed.device => {}
        _ => return Err("device_id"),
    }
    if parsed.epoch < 1 {
        return Err("epoch_range");
    }
    if !(1..=spud_wire::limits::MAX_SEQUENCE).contains(&parsed.sequence) {
        return Err("sequence_range");
    }
    if parsed.record.len() > spud_wire::limits::MAX_EVENT_BYTES {
        return Err("record_too_large");
    }
    let record: spud_wire::msg::EventRecord =
        spud_proto::from_slice(&parsed.record, &record_limits()).map_err(|_| "record_invalid")?;
    let canonical = record.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).map_err(|_| "record_invalid")?;
    if canonical != parsed.record {
        return Err("record_not_canonical");
    }
    if record.source != parsed.source {
        return Err("record_source_mismatch");
    }
    match export_line(&parsed.device, parsed.epoch, parsed.sequence, &parsed.source, &parsed.record) {
        Ok(again) if again == line => {}
        _ => return Err("line_shape"),
    }
    Ok(Valid {
        digest: spud_proto::digest::sha256_hex(&parsed.record).as_str().to_owned(),
        device: parsed.device,
        epoch: parsed.epoch,
        seq: parsed.sequence,
        source: parsed.source,
        record: parsed.record,
    })
}

/// What one line did to the store.
enum Taken {
    Stored,
    Duplicate,
    /// A duplicate of a record that already left the store for a sealed part.
    DuplicateSealed,
    Rejected(&'static str),
}

/// Per device, `(epoch, highest sequence sealed)`.
type Sealed = BTreeMap<String, (i64, i64)>;

/// Why a batch could not be stored. Its transaction is rolled back and the position stays.
const FULL: &str = "agent_store_full";
const DEVICE_LIMIT: &str = "agent_device_limit";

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

fn put_cursor(tx: &Transaction<'_>, p: &Position, now: f64) -> Result<()> {
    tx.execute(
        "INSERT INTO agent_cursor(id,dev,ino,offset,discarding,anchor,updated) VALUES(1,?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(id) DO UPDATE SET dev=excluded.dev,ino=excluded.ino,offset=excluded.offset,\
         discarding=excluded.discarding,anchor=excluded.anchor,updated=excluded.updated",
        params![p.dev.to_string(), p.ino.to_string(), range(p.offset)?, p.discarding, p.anchor, now],
    )?;
    Ok(())
}

fn put_file_gaps(tx: &Transaction<'_>, gaps: &[Gap], now: f64) -> Result<()> {
    let mut rows: i64 = tx.query_row("SELECT count(*) FROM agent_file_gaps", [], |r| r.get(0))?;
    for gap in gaps {
        if rows >= MAX_GAP_ROWS {
            add(tx, "gaps_unrecorded", 1)?;
            continue;
        }
        tx.execute(
            "INSERT INTO agent_file_gaps(dev,ino,offset,lost_bytes,reason,observed) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                gap.dev.to_string(),
                gap.ino.to_string(),
                range(gap.offset)?,
                gap.lost_bytes.map(range).transpose()?,
                gap.reason.code(),
                now
            ],
        )?;
        rows = rows.saturating_add(1);
    }
    add(tx, "gaps", gaps.len() as u64)
}

fn put_sequence_gap(tx: &Transaction<'_>, v: &Valid, after: i64, now: f64) -> Result<()> {
    let rows: i64 = tx.query_row("SELECT count(*) FROM agent_sequence_gaps", [], |r| r.get(0))?;
    if rows >= MAX_GAP_ROWS {
        add(tx, "sequence_gaps_unrecorded", 1)?;
    } else {
        tx.execute(
            "INSERT INTO agent_sequence_gaps(device,epoch,after_seq,next_seq,observed) VALUES(?1,?2,?3,?4,?5)",
            params![v.device, v.epoch, after, v.seq, now],
        )?;
    }
    add(tx, "sequence_gaps", 1)
}

fn insert_record(tx: &Transaction<'_>, v: &Valid, now: f64) -> Result<()> {
    tx.execute(
        "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![v.device, v.epoch, v.seq, v.source, v.record, v.digest, now],
    )?;
    crate::day_counts::record_stored(tx, now, &v.device, &v.source, &v.record)
}

/// Store one valid line, or say why not. `Err` means the batch cannot be stored now. `sealed` is
/// each device's highest sequence that already left the store for a sealed part.
fn take(tx: &Transaction<'_>, v: &Valid, base: Option<&ConsumerAck>, sealed: &Sealed, now: f64) -> Result<Taken> {
    let known: Option<(i64, i64)> = tx
        .query_row("SELECT epoch,last_seq FROM agent_devices WHERE device=?1", [&v.device], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    match known {
        None => {
            let devices: i64 = tx.query_row("SELECT count(*) FROM agent_devices", [], |r| r.get(0))?;
            if devices >= MAX_DEVICES {
                return Err(Error::new(DEVICE_LIMIT));
            }
            // What an earlier store already acknowledged is not a gap here.
            let floor = base
                .and_then(|b| b.devices.iter().find(|d| d.device == v.device && d.epoch == v.epoch))
                .map(|d| d.through)
                .unwrap_or(0);
            if v.seq > floor.saturating_add(1) {
                put_sequence_gap(tx, v, floor, now)?;
            }
            insert_record(tx, v, now)?;
            tx.execute(
                "INSERT INTO agent_devices(device,epoch,last_seq,stored,first_seen,last_seen) VALUES(?1,?2,?3,1,?4,?4)",
                params![v.device, v.epoch, v.seq, now],
            )?;
            Ok(Taken::Stored)
        }
        Some((epoch, _)) if epoch != v.epoch => Ok(Taken::Rejected("epoch_changed")),
        Some((_, last)) if v.seq <= last => {
            let digest: Option<String> = tx
                .query_row(
                    "SELECT digest FROM agent_records WHERE device=?1 AND epoch=?2 AND seq=?3",
                    params![v.device, v.epoch, v.seq],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(match digest {
                Some(d) if d == v.digest => Taken::Duplicate,
                Some(_) => Taken::Rejected("sequence_conflict"),
                // Stored once and sealed since: not compared with its sealed copy.
                None if crate::agent_age::is_sealed(sealed, &v.device, v.epoch, v.seq) => Taken::DuplicateSealed,
                None => Taken::Rejected("out_of_order"),
            })
        }
        Some((_, last)) => {
            if v.seq > last.saturating_add(1) {
                put_sequence_gap(tx, v, last, now)?;
            }
            insert_record(tx, v, now)?;
            tx.execute(
                "UPDATE agent_devices SET last_seq=?2, stored=stored+1, last_seen=?3 WHERE device=?1",
                params![v.device, v.seq, now],
            )?;
            Ok(Taken::Stored)
        }
    }
}

/// One device as the evidence store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    pub device: String,
    pub epoch: i64,
    pub last_seq: i64,
    pub stored: u64,
}

/// The migrations to run: the decisions table only when deciding is on or already there.
fn migrations_for(db: &Db, decide: bool) -> Result<&'static [Migration]> {
    let version: i64 = db.conn().query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if decide || version >= DECISIONS_VERSION {
        return Ok(MIGRATIONS);
    }
    MIGRATIONS.get(..1).ok_or(Error::new("agent_store_schema"))
}

/// Open the evidence store for the deciding step, with the decisions table.
pub(crate) fn open_for_decisions(state: &Path, max_bytes: u64, now: f64) -> Result<Db> {
    Ok(Evidence::open(&state.join(EVIDENCE_DB), max_bytes, true, now)?.db)
}

/// The limits a stored record was checked with.
fn record_limits() -> spud_proto::strict::Limits {
    spud_proto::strict::Limits {
        max_bytes: spud_wire::limits::MAX_EVENT_BYTES,
        max_depth: 16,
        max_string_bytes: spud_wire::limits::MAX_EVENT_BYTES,
        max_container_items: 4096,
        max_total_values: 16_384,
        allow_floats: false,
    }
}

/// Read back a stored record with the same parser and limits it was checked with.
pub(crate) fn decode_record(bytes: &[u8]) -> Result<spud_wire::msg::EventRecord> {
    spud_proto::from_slice(bytes, &record_limits()).map_err(|_| Error::new("record_invalid"))
}

/// The durable evidence store.
struct Evidence {
    db: Db,
}

impl Evidence {
    fn open(path: &Path, max_bytes: u64, decide: bool, now: f64) -> Result<Self> {
        spud_store::fs::check_private_dir(path.parent().ok_or(Error::new("agent_store_path"))?)?;
        // The hard cap is a backstop above the configured fill; the input pauses before it.
        let current = std::fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
        let mut opts = OpenOptions::rust_owned();
        opts.max_bytes = Some(max_bytes.max(current).saturating_add(8 * 1024 * 1024));
        let mut db = open_rw(&DbPath::new(path)?, &opts)?;
        crate::count_commits(db.conn_mut())?;
        let migrations = migrations_for(&db, decide)?;
        migrate::migrate(&mut db, migrations, now)?;
        crate::day_counts::create_evidence_tables(db.conn())?;
        crate::day_counts::start(&mut db, crate::day_counts::Kind::Records, now)?;
        let deciding: bool = db
            .conn()
            .query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_decisions'", [], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if deciding {
            crate::day_counts::start(&mut db, crate::day_counts::Kind::Decisions, now)?;
        }
        Ok(Self { db })
    }

    fn cursor(&self) -> Result<Option<Position>> {
        let row = self
            .db
            .conn()
            .query_row("SELECT dev,ino,offset,discarding,anchor FROM agent_cursor WHERE id=1", [], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .optional()?;
        let Some((dev, ino, offset, discarding, anchor)) = row else { return Ok(None) };
        let bad = || Error::new("agent_cursor_invalid");
        Ok(Some(Position {
            dev: dev.parse().map_err(|_| bad())?,
            ino: ino.parse().map_err(|_| bad())?,
            offset: u64::try_from(offset).map_err(|_| bad())?,
            discarding,
            anchor,
        }))
    }

    fn counters(&self) -> Result<BTreeMap<String, u64>> {
        let mut statement = self.db.conn().prepare("SELECT name,value FROM agent_counters ORDER BY name LIMIT 256")?;
        let mut out = BTreeMap::new();
        for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (name, value) = row?;
            out.insert(name, u64::try_from(value).unwrap_or(0));
        }
        Ok(out)
    }

    /// Bytes in use: pages freed by ageing are reused and not counted.
    fn used_bytes(&self) -> Result<u64> {
        crate::agent_age::hot_bytes(self.db.conn())
    }

    /// Records in the store now (stored, less those sealed and removed).
    fn records(&self) -> Result<u64> {
        crate::agent_age::hot_records(self.db.conn())
    }

    fn devices(&self) -> Result<Vec<DeviceRow>> {
        let mut statement = self
            .db
            .conn()
            .prepare("SELECT device,epoch,last_seq,stored FROM agent_devices ORDER BY device LIMIT 65")?;
        let rows = statement.query_map([], |r| {
            Ok(DeviceRow {
                device: r.get(0)?,
                epoch: r.get(1)?,
                last_seq: r.get(2)?,
                stored: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Save a new position, its gaps and counters, without any records.
    fn save_position(&mut self, p: &Position, gaps: &[Gap], counters: &[(&str, u64)], now: f64) -> Result<()> {
        let tx = self.db.immediate()?;
        put_cursor(&tx, p, now)?;
        put_file_gaps(&tx, gaps, now)?;
        for (name, n) in counters {
            add(&tx, name, *n)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Store a batch and the position after it in one transaction.
    fn store_batch(&mut self, batch: &StoredBatch<'_>, base: Option<&ConsumerAck>, sealed: &Sealed, now: f64) -> Result<u64> {
        let tx = self.db.immediate()?;
        crate::day_counts::records_begin(&tx, now)?;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut stored = 0u64;
        for line in batch.lines {
            let taken = match validate_line(line) {
                Ok(valid) => take(&tx, &valid, base, sealed, now)?,
                Err(code) => Taken::Rejected(code),
            };
            let key = match taken {
                Taken::Stored => {
                    stored = stored.saturating_add(1);
                    "stored".to_owned()
                }
                Taken::Duplicate => "duplicates".to_owned(),
                Taken::DuplicateSealed => {
                    *counts.entry("duplicates_sealed".to_owned()).or_default() += 1;
                    "duplicates".to_owned()
                }
                Taken::Rejected(code) => format!("rejected_{code}"),
            };
            *counts.entry(key).or_default() += 1;
        }
        if batch.oversize > 0 {
            *counts.entry("rejected_line_too_large".to_owned()).or_default() += u64::from(batch.oversize);
        }
        *counts.entry("lines".to_owned()).or_default() += batch.lines.len() as u64 + u64::from(batch.oversize);
        for (name, n) in &counts {
            add(&tx, name, *n)?;
        }
        put_file_gaps(&tx, batch.gaps, now)?;
        put_cursor(&tx, batch.position, now)?;
        crate::day_counts::records_end(&tx, stored, now)?;
        crash_here(CrashPoint::BeforeCommit)?;
        tx.commit()?;
        Ok(stored)
    }

    fn bump(&mut self, name: &str) {
        let bumped = (|| -> Result<()> {
            let tx = self.db.immediate()?;
            add(&tx, name, 1)?;
            tx.commit()?;
            Ok(())
        })();
        // A full store may refuse even a counter; the pause is still shown in health.
        let _ = bumped;
    }
}

struct StoredBatch<'a> {
    lines: &'a [Vec<u8>],
    oversize: u32,
    gaps: &'a [Gap],
    position: &'a Position,
}

/// One file of a rotating chain: `index` 0 is the live file, 1.. the rotated ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainFile {
    pub(crate) index: usize,
    pub(crate) path: PathBuf,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) len: u64,
}

fn rotated(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// The live file and its rotated files `.1` to `.max_rotated` that exist, as one look sees them.
pub(crate) fn chain_once(path: &Path, max_rotated: usize) -> Result<Vec<ChainFile>> {
    let mut out = Vec::new();
    for index in 0..=max_rotated {
        let file = if index == 0 { path.to_path_buf() } else { rotated(path, index) };
        match std::fs::symlink_metadata(&file) {
            Ok(meta) if meta.is_file() => {
                out.push(ChainFile { index, path: file, dev: meta.dev(), ino: meta.ino(), len: meta.len() })
            }
            Ok(_) => return Err(Error::new("follow_source_refused")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::new("follow_source_unavailable")),
        }
    }
    Ok(out)
}

/// The chain as two identical looks see it, or `None` while the writer is rotating.
pub(crate) fn chain(path: &Path, max_rotated: usize) -> Result<Option<Vec<ChainFile>>> {
    let first = chain_once(path, max_rotated)?;
    let second = chain_once(path, max_rotated)?;
    let same = first.len() == second.len()
        && first.iter().zip(&second).all(|(a, b)| a.index == b.index && a.dev == b.dev && a.ino == b.ino);
    Ok(same.then_some(second))
}

/// What the acknowledgement file holds and what this input last wrote there.
struct Ack {
    path: PathBuf,
    /// The file as read before this process first wrote it. `None` until read.
    base: Option<Option<ConsumerAck>>,
    written: Option<ConsumerAck>,
    writes: u64,
    state: &'static str,
}

impl Ack {
    fn read(&self) -> Result<Option<ConsumerAck>> {
        let dir = self.path.parent().ok_or(Error::new("agent_ack_path"))?;
        let bytes = if crate::exchange::is_private_dir(dir)? {
            match spud_store::fs::read_private_file_bounded(&self.path, 65_536, spud_store::fs::ModeRule::ExactlyOwnerRw) {
                Ok(bytes) => Some(bytes),
                Err(spud_store::StoreError::Missing) => None,
                Err(_) => return Err(Error::new("consumer_ack_unreadable")),
            }
        } else {
            crate::exchange::read_own_shared(&self.path, 65_536)?
        };
        bytes.map(|b| parse_consumer_ack(&b)).transpose()
    }

    /// The file as it was before this process wrote it, read once.
    fn base(&mut self) -> Result<Option<&ConsumerAck>> {
        if self.base.is_none() {
            self.base = Some(self.read()?);
        }
        Ok(self.base.as_ref().and_then(Option::as_ref))
    }

    /// Every device stored here, never below what the file already said.
    fn desired(&mut self, devices: &[DeviceRow]) -> Result<ConsumerAck> {
        let mut merged: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        self.base()?;
        let floors = self.base.as_ref().and_then(Option::as_ref).into_iter().chain(self.written.as_ref());
        for floor in floors {
            for d in &floor.devices {
                let slot = merged.entry(d.device.clone()).or_insert((d.epoch, d.through));
                if slot.0 != d.epoch {
                    return Err(Error::new("agent_ack_epoch_conflict"));
                }
                slot.1 = slot.1.max(d.through);
            }
        }
        for d in devices {
            let slot = merged.entry(d.device.clone()).or_insert((d.epoch, d.last_seq));
            if slot.0 != d.epoch {
                return Err(Error::new("agent_ack_epoch_conflict"));
            }
            slot.1 = slot.1.max(d.last_seq);
        }
        if merged.len() > usize::try_from(MAX_DEVICES).unwrap_or(64) {
            return Err(Error::new("agent_ack_devices"));
        }
        Ok(ConsumerAck {
            schema: CONSUMER_ACK_SCHEMA.to_owned(),
            devices: merged
                .into_iter()
                .map(|(device, (epoch, through))| ConsumerDevice { device, epoch, through })
                .collect(),
        })
    }

    /// Write `ack` if it differs from what is there, and read it back through the parser.
    fn write(&mut self, ack: ConsumerAck) -> Result<()> {
        if ack.devices.is_empty() || self.written.as_ref() == Some(&ack) {
            return Ok(());
        }
        if self.written.is_none() && self.base()? == Some(&ack) {
            self.written = Some(ack);
            return Ok(());
        }
        let bytes = consumer_ack_bytes(&ack)?;
        let dir = self.path.parent().ok_or(Error::new("agent_ack_path"))?;
        if crate::exchange::is_private_dir(dir)? {
            crash_here(CrashPoint::BeforeAckRename)?;
            spud_store::fs::write_private_file_atomic(&self.path, &bytes).map_err(|_| Error::new("agent_ack_write"))?;
        } else {
            crate::exchange::write_shared_atomic(&self.path, &bytes, || crash_here(CrashPoint::BeforeAckRename))
                .map_err(|e| if e.code() == "agent_test_crash" { e } else { Error::new("agent_ack_write") })?;
        }
        spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
        if self.read()? != Some(ack.clone()) {
            return Err(Error::new("agent_ack_readback"));
        }
        self.written = Some(ack);
        self.writes = self.writes.saturating_add(1);
        Ok(())
    }
}

/// The agents input as the live loop holds it.
pub(crate) struct AgentFeed {
    input: AgentInput,
    store: Evidence,
    follower: Option<Follower>,
    ack: Ack,
    state: &'static str,
    pause: Option<&'static str>,
    error: Option<&'static str>,
    /// Set when something was stored, or at start, until the acknowledgement is written.
    ack_due: bool,
    /// When each device last delivered and what its newest health record says.
    watch: crate::agent_watch::Watch,
    /// Moves old records into sealed parts ([`crate::agent_age`]).
    ager: crate::agent_age::Ager,
    /// Per device, the highest sequence already sealed.
    sealed: Sealed,
    box_work: bool,
    box_work_notice: Option<spud_agent::fsutil::FileNotice>,
    box_work_notice_error: Option<&'static str>,
    /// Each sensor's black-box storage and the newest spot audit, for the health record.
    box_storage: BoxStorage,
    /// Alerts raised by settled spot audits, until the live loop takes them (bounded).
    audit_alerts: Vec<crate::blackbox_pull::audit::AuditFindingAlert>,
}

/// How often the black-box storage view is read again for the health record, in seconds.
const BOX_STORAGE_EVERY: f64 = 60.0;
/// Spot-audit alerts held for the live loop, at most; the oldest go first (each is also kept in
/// `agent_blackbox_audits`).
const MAX_HELD_AUDIT_ALERTS: usize = 64;

/// The storage view as last read: empty, and absent from health, until a sensor reports a box.
#[derive(Default)]
struct BoxStorage {
    read_at: Option<f64>,
    rows: Vec<crate::blackbox_pull::audit::BlackboxStorageRow>,
    last_audit: Option<serde_json::Value>,
    error: Option<&'static str>,
    audit_error: Option<&'static str>,
}

#[cfg(test)]
thread_local! {
    static NOTICE_WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

impl AgentFeed {
    pub(crate) fn open(input: &AgentInput, state: &Path, now: Timestamp) -> Result<Self> {
        input.validate()?;
        if input.ack.starts_with(state) || input.path.starts_with(state) {
            return Err(Error::new("feed_agents_in_state"));
        }
        if let Some(ap) = &input.auto_pull {
            ap.validate(Some(state))?;
        }
        if let Some(qa) = &input.quiet_day_audit {
            qa.validate(Some(state))?;
        }
        let decide = input.cases != crate::agent_decide::CasesMode::Off;
        let store = Evidence::open(&state.join(EVIDENCE_DB), input.bytes_limit(), decide, now.as_f64())?;
        let sealed = crate::agent_age::sealed_through(store.db.conn())?;
        let ager = crate::agent_age::Ager::new(state, input.ageing()?);
        let named_at = crate::agent_watch::note_named(store.db.conn(), &input.devices, now.as_f64());
        let mut box_work = input.auto_pull.as_ref().is_some_and(|cfg| cfg.enabled)
            || input.quiet_day_audit.as_ref().is_some_and(|cfg| cfg.enabled)
            || crate::blackbox_pull::prior_work(store.db.conn())?;
        let mut box_work_notice = None;
        let mut box_work_notice_error = None;
        if !box_work && input.manual_pull_watch && let Some(path) = crate::blackbox_pull::work_notice(store.db.conn()) {
            #[cfg(test)]
            NOTICE_WORK.with(|c| c.set((c.get().0 + 1, c.get().1)));
            let notice = spud_agent::fsutil::FileNotice::open(&path);
            if notice.uses_path_check() {
                box_work_notice_error = Some("blackbox_notice_watch_unavailable");
            }
            #[cfg(test)]
            NOTICE_WORK.with(|c| c.set((c.get().0, c.get().1 + 1)));
            match path.try_exists() {
                Ok(exists) => box_work = exists,
                Err(_) => box_work_notice_error = Some("blackbox_notice_read_failed"),
            }
            if !box_work {
                box_work_notice = Some(notice);
            }
        }
        Ok(Self {
            ager,
            sealed,
            box_work,
            box_work_notice,
            box_work_notice_error,
            box_storage: BoxStorage::default(),
            audit_alerts: Vec::new(),
            ack: Ack { path: input.ack.clone(), base: None, written: None, writes: 0, state: "not_written" },
            input: input.clone(),
            store,
            follower: None,
            state: "waiting_for_file",
            pause: None,
            error: None,
            ack_due: true,
            watch: crate::agent_watch::Watch::new(&input.devices, named_at, input.silent_after(), state),
        })
    }

    pub(crate) fn poll(&mut self, now: Timestamp) {
        self.pause = None;
        self.error = None;
        if let Err(e) = self.poll_inner(now.as_f64()) {
            self.error = Some(e.code());
            self.state = "error";
        }
        // After transport, bounded, and never a reason for transport to fail.
        self.watch.poll(self.store.db.conn());
        self.refresh_box_storage(now.as_f64());
        if !self.box_work {
            let Some(notice) = &mut self.box_work_notice else { return };
            #[cfg(test)]
            NOTICE_WORK.with(|c| c.set((c.get().0, c.get().1 + 1)));
            let result = notice.published();
            self.box_work_notice_error = if result.is_err() {
                Some("blackbox_notice_read_failed")
            } else if notice.uses_path_check() {
                Some("blackbox_notice_watch_unavailable")
            } else {
                None
            };
            if !matches!(result, Ok(true)) {
                return;
            }
            self.box_work = true;
            self.box_work_notice = None;
        }
        let now_ms = (now.as_f64() * 1000.0).floor() as i64;
        // Tickets are published only into the inbox of a trigger that is on.
        let auto_inbox = self.input.auto_pull.as_ref().filter(|a| a.enabled).map(|a| a.pull_inbox_dir.as_path());
        let audit_inbox = self.input.quiet_day_audit.as_ref().filter(|q| q.enabled).map(|q| q.pull_inbox_dir.as_path());
        if let Some(dir) = auto_inbox {
            let _ = crate::blackbox_pull::publish_pending(self.store.db.conn(), dir, now_ms);
        }
        if let Some(dir) = audit_inbox.filter(|d| Some(*d) != auto_inbox) {
            let _ = crate::blackbox_pull::publish_pending(self.store.db.conn(), dir, now_ms);
        }
        // A settled ticket is removed from the inbox in use; with no trigger on, from a
        // configured (off) automatic-pull inbox as before, where pulls by hand may sit.
        let settled_inbox =
            auto_inbox.or(audit_inbox).or(self.input.auto_pull.as_ref().map(|a| a.pull_inbox_dir.as_path()));
        // H5: expiry needs no automatic pulls and no further pull command.
        let _ = crate::blackbox_pull::expire_pending(self.store.db.conn(), now_ms);
        let _ = crate::blackbox_pull::reconcile_results(self.store.db.conn(), settled_inbox, now_ms);
        // Wave 26A: spot audits whose pull just ended are checked and scanned (read only).
        match crate::blackbox_pull::audit::reconcile_audits_in(self.store.db.conn(), audit_inbox.or(settled_inbox), now_ms) {
            Ok(alerts) => {
                self.box_storage.audit_error = None;
                if !alerts.is_empty() {
                    self.audit_alerts.extend(alerts);
                    let over = self.audit_alerts.len().saturating_sub(MAX_HELD_AUDIT_ALERTS);
                    self.audit_alerts.drain(..over);
                    // The health record shows the settled audit without waiting a minute.
                    self.box_storage.read_at = None;
                    self.refresh_box_storage(now.as_f64());
                }
            }
            Err(e) => self.box_storage.audit_error = Some(e.code()),
        }
    }

    /// Read the black-box storage view again when due. Never fails the poll: an error is kept
    /// for the health record.
    fn refresh_box_storage(&mut self, now: f64) {
        if self.box_storage.read_at.is_some_and(|at| (0.0..BOX_STORAGE_EVERY).contains(&(now - at))) {
            return;
        }
        self.box_storage.read_at = Some(now);
        let conn = self.store.db.conn();
        match crate::blackbox_pull::audit::blackbox_storage_snapshot(conn, &self.input.devices) {
            Ok(rows) => {
                self.box_storage.error = None;
                self.box_storage.last_audit = if rows.is_empty() {
                    None
                } else {
                    crate::blackbox_pull::audit::last_audit_summary(conn).unwrap_or(None)
                };
                self.box_storage.rows = rows;
            }
            Err(e) => self.box_storage.error = Some(e.code()),
        }
    }

    /// Wave 26A: the quiet-day spot audit, when `[feeds.agents.quiet_day_audit]` is on. The live
    /// loop says whether the UTC day so far had an attack
    /// ([`crate::blackbox_pull::audit::had_attack_on_utc_day`]). Never fails: an error is kept
    /// for the health record.
    pub(crate) fn quiet_day_audit_tick(
        &mut self,
        coverage: crate::blackbox_pull::audit::DayAttackCoverage,
        now: Timestamp,
    ) -> Option<crate::blackbox_pull::audit::StartedAudit> {
        let cfg = self.input.quiet_day_audit.as_ref().filter(|q| q.enabled)?;
        use crate::blackbox_pull::audit::DayAttackCoverage;
        match coverage {
            DayAttackCoverage::Quiet => {}
            DayAttackCoverage::AttackDetected => {
                tracing::debug!(reason = "attack_detected", "quiet-day audit skipped");
                return None;
            }
            DayAttackCoverage::Unknown { reason } => {
                if self.box_storage.audit_error != Some(reason) {
                    tracing::warn!(reason, "quiet-day audit skipped");
                }
                self.box_storage.audit_error = Some(reason);
                return None;
            }
        }
        let now_ms = (now.as_f64() * 1000.0).floor() as i64;
        match crate::blackbox_pull::audit::maybe_quiet_day_audit(
            self.store.db.conn(),
            cfg,
            &self.input.devices,
            coverage,
            now_ms,
        ) {
            Ok(started) => {
                self.box_storage.audit_error = None;
                if started.is_some() {
                    self.box_work = true;
                    self.box_storage.read_at = None;
                    self.refresh_box_storage(now.as_f64());
                }
                started
            }
            Err(e) => {
                self.box_storage.audit_error = Some(e.code());
                None
            }
        }
    }

    /// The settled spot audits' alerts since the last call, oldest first.
    pub(crate) fn take_audit_alerts(&mut self) -> Vec<crate::blackbox_pull::audit::AuditFindingAlert> {
        std::mem::take(&mut self.audit_alerts)
    }

    /// Wave 26C: the severity floor of the quiet-day audit (`medium`, `high` or `critical`),
    /// only while `[feeds.agents.quiet_day_audit]` is on. `None`: the live loop asks nothing.
    pub(crate) fn quiet_day_attack_floor(&self) -> Option<&str> {
        self.input.quiet_day_audit.as_ref().filter(|q| q.enabled).map(|q| q.attack_min_severity.as_str())
    }

    /// Wave 26C: the case record of a settled spot audit's alert, in the shape a finding of the
    /// detection the owner turned on has ([`crate::opt_in::bare_record`]): the sensor as the
    /// site names it, the audit's own rule id, level and fixed words, and the audit's ids and
    /// counts as facts. Nothing the sensor sent is in it but its device id.
    pub(crate) fn audit_alert_record(&self, alert: &crate::blackbox_pull::audit::AuditFindingAlert, manager: &str) -> Value {
        audit_alert_record(&self.input.devices, alert, manager)
    }

    pub(crate) fn auto_pulls_enabled(&self) -> bool {
        self.input.auto_pull.as_ref().is_some_and(|cfg| cfg.enabled)
    }

    /// Opt-in automatic bounded black-box pull check for a newly admitted urgent network alert.
    pub(crate) fn maybe_auto_pull(&mut self, event: &spud_proto::Map, now: Timestamp) {
        if let Some(cfg) = &self.input.auto_pull
            && cfg.enabled
        {
            let _ = crate::blackbox_pull::maybe_auto_pull(
                self.store.db.conn(),
                cfg,
                &self.input.devices,
                event,
                (now.as_f64() * 1000.0).floor() as i64,
            );
        }
    }

    /// One bounded ageing pass (upkeep, outside the pressure pause). Never fails: an error is
    /// kept in the health record and tried again.
    pub(crate) fn age(&mut self, now: Timestamp) {
        // After a restart the acknowledgement on disk is what the gateway holds until this
        // process writes a new one. Unreadable: nothing counts as acknowledged.
        let _ = self.ack.base();
        let mut ack: Sealed = BTreeMap::new();
        let written = self.ack.written.as_ref().or(self.ack.base.as_ref().and_then(Option::as_ref));
        for d in written.map(|a| a.devices.as_slice()).unwrap_or_default() {
            ack.insert(d.device.clone(), (d.epoch, d.through));
        }
        let input = crate::agent_age::Input {
            deciding: self.input.cases != crate::agent_decide::CasesMode::Off,
            ack: &ack,
            max_records: self.input.records_limit(),
            max_bytes: self.input.bytes_limit(),
        };
        self.ager.run(&mut self.store.db, &input, now.as_f64());
        if let Ok(sealed) = crate::agent_age::sealed_through(self.store.db.conn()) {
            self.sealed = sealed;
        }
    }

    /// The `agent_devices` object of the health record.
    pub(crate) fn devices_health(&self, now: Timestamp) -> serde_json::Value {
        self.watch.health(self.store.db.conn(), now.as_f64())
    }

    fn poll_inner(&mut self, now: f64) -> Result<()> {
        if self.follower.is_none() && !self.open_follower(now)? {
            return self.acknowledge();
        }
        self.state = "following";
        for _ in 0..BATCHES_PER_POLL {
            if !self.one_batch(now)? {
                break;
            }
        }
        self.acknowledge()
    }

    /// Write the acknowledgement if anything was stored since the last write. At most once.
    fn acknowledge(&mut self) -> Result<()> {
        if !self.ack_due {
            return Ok(());
        }
        let devices = self.store.devices()?;
        let result = self.ack.desired(&devices).and_then(|ack| self.ack.write(ack));
        match result {
            Ok(()) => {
                self.ack_due = false;
                self.ack.state = if self.ack.written.is_some() { "written" } else { "not_written" };
                Ok(())
            }
            Err(e) => {
                self.ack.state = e.code();
                Err(e)
            }
        }
    }

    /// Find the file reading stopped in and open it. False while there is nothing to open.
    fn open_follower(&mut self, now: f64) -> Result<bool> {
        let Some(files) = chain(&self.input.path, MAX_ROTATED)? else { return Ok(false) };
        let Some(oldest) = files.iter().max_by_key(|f| f.index).cloned() else {
            self.state = "waiting_for_file";
            return Ok(false);
        };
        let cursor = self.store.cursor()?;
        let mut gaps = Vec::new();
        let mut counters: Vec<(&str, u64)> = Vec::new();
        let (target, resume) = match &cursor {
            None => (oldest, None),
            Some(p) => match files.iter().find(|f| f.dev == p.dev && f.ino == p.ino) {
                Some(found) => (found.clone(), Some(p.clone())),
                None => {
                    // The gateway deletes only acknowledged files, and this store acknowledges
                    // only what it holds; only an acknowledgement ahead of the store (a restore
                    // of an older snapshot) can mean lines that were never read here.
                    if self.ack_ahead_of_store()? {
                        gaps.push(Gap { dev: p.dev, ino: p.ino, offset: p.offset, lost_bytes: None, reason: GapReason::ReplacedWhileStopped });
                    } else {
                        counters.push(("finished_file_removed", 1));
                    }
                    (oldest, None)
                }
            },
        };
        let (follower, found) = Follower::open(&target.path, resume.as_ref(), Start::Beginning)?;
        let position = follower.position();
        if position.dev != target.dev || position.ino != target.ino {
            // Moved between the look and the open: look again next time.
            return Ok(false);
        }
        gaps.extend(found);
        if cursor.as_ref() != Some(&position) || !gaps.is_empty() || !counters.is_empty() {
            self.store.save_position(&position, &gaps, &counters, now)?;
        }
        self.follower = Some(follower);
        Ok(true)
    }

    fn ack_ahead_of_store(&mut self) -> Result<bool> {
        let devices = self.store.devices()?;
        let Some(base) = self.ack.base()? else { return Ok(false) };
        Ok(base.devices.iter().any(|a| !devices.iter().any(|d| d.device == a.device && d.last_seq >= a.through)))
    }

    /// Read and store one batch. False when there is nothing more to do in this poll.
    fn one_batch(&mut self, now: f64) -> Result<bool> {
        let free = self.input.records_limit().saturating_sub(self.store.records()?);
        if free == 0 {
            return Ok(self.paused(FULL));
        }
        let used = self.store.used_bytes()?;
        let limit = self.input.bytes_limit();
        let Some(follower) = self.follower.as_mut() else { return Ok(false) };
        let mut want = usize::try_from(free).unwrap_or(LINES_PER_BATCH).min(LINES_PER_BATCH);
        // Polling moves nothing, so a batch too large for the room left is read again smaller.
        let mut batch = loop {
            let batch = follower.poll_limited(want)?;
            if batch.switched() || batch.is_idle() {
                return self.move_on(now);
            }
            let bytes: u64 = batch.lines.iter().map(|l| l.len() as u64).sum();
            if used.saturating_add(bytes.saturating_mul(2)).saturating_add(BATCH_SLACK_BYTES) <= limit {
                break batch;
            }
            if want == 1 {
                return Ok(self.paused(FULL));
            }
            want = (want / 2).max(1);
        };
        let lines = std::mem::take(&mut batch.lines);
        let gaps = batch.gaps.clone();
        let oversize = batch.oversize_lines;
        let position = follower.advance(batch)?;
        let base = self.ack.base()?.cloned();
        let stored = StoredBatch { lines: &lines, oversize, gaps: &gaps, position: &position };
        match self.store.store_batch(&stored, base.as_ref(), &self.sealed, now) {
            Ok(n) => {
                if n > 0 {
                    self.ack_due = true;
                }
                crash_here(CrashPoint::AfterCommit)?;
                Ok(true)
            }
            Err(e) => {
                // Nothing of the batch is stored: read it again from the saved position.
                self.follower = None;
                match e.code() {
                    DEVICE_LIMIT => Ok(self.paused(DEVICE_LIMIT)),
                    "store_disk_full" | "store_budget" | "store_capacity" => Ok(self.paused(FULL)),
                    _ => Err(e),
                }
            }
        }
    }

    fn paused(&mut self, code: &'static str) -> bool {
        self.pause = Some(code);
        self.state = "store_full";
        self.store.bump("paused_polls");
        false
    }

    /// Nothing new in the file being read. If the gateway has rotated it away, finish it and
    /// move to the next newer file. True when reading moved on.
    fn move_on(&mut self, now: f64) -> Result<bool> {
        let Some(follower) = self.follower.as_mut() else { return Ok(false) };
        let here = follower.position();
        match std::fs::symlink_metadata(&self.input.path) {
            Ok(meta) if meta.dev() == here.dev && meta.ino() == here.ino => return Ok(false),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::new("follow_source_unavailable")),
        }
        // It is no longer the live file, so it no longer grows. A line appended just before the
        // rename is read first.
        let again = follower.poll_limited(1)?;
        if !(again.switched() || again.is_idle()) {
            return Ok(true);
        }
        drop(again);
        let Some(files) = chain(&self.input.path, MAX_ROTATED)? else { return Ok(false) };
        let next = match files.iter().find(|f| f.dev == here.dev && f.ino == here.ino) {
            Some(mine) if mine.index == 0 => return Ok(false),
            Some(mine) => files.iter().find(|f| f.index + 1 == mine.index),
            // Deleted while open: everything in it was read, since it was acknowledged.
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
                reason: GapReason::UnfinishedLineAtRotation,
            });
        }
        let (opened, _) = Follower::open(&next.path, None, Start::Beginning)?;
        let position = opened.position();
        if position.dev != next.dev || position.ino != next.ino {
            return Ok(false);
        }
        self.store.save_position(&position, &gaps, &[("files_finished", 1)], now)?;
        self.follower = Some(opened);
        Ok(true)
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
        let counts = self.store.counters()?;
        let get = |name: &str| counts.get(name).copied().unwrap_or(0);
        let rejected: BTreeMap<_, _> =
            counts.iter().filter_map(|(k, v)| k.strip_prefix("rejected_").map(|k| (k, *v))).collect();
        let devices = self.store.devices()?;
        let bytes = self.store.used_bytes()?;
        let records = self.store.records()?;
        let (max_records, max_bytes) = (self.input.records_limit(), self.input.bytes_limit());
        let fill = (records as f64 / max_records as f64).max(bytes as f64 / max_bytes as f64);
        let (bytes_behind, files_behind) = self.behind();
        let offset = self.store.cursor()?.map(|p| p.offset).unwrap_or(0);
        let mut out = serde_json::json!({
            "path": self.input.path, "ack": self.input.ack, "state": self.state, "offset": offset,
            "bytes_behind": bytes_behind, "files_behind": files_behind,
            "lines_read": get("lines"), "stored": get("stored"), "duplicates": get("duplicates"), "rejected": rejected,
            "sequence_gaps": get("sequence_gaps"), "gaps": get("gaps"),
            "gaps_unrecorded": get("gaps_unrecorded").saturating_add(get("sequence_gaps_unrecorded")),
            "files_finished": get("files_finished"), "finished_file_removed": get("finished_file_removed"),
            "paused_polls": get("paused_polls"), "pause_reason": self.pause, "last_error": self.error,
            "devices": devices.len(),
            "store": {"records": records, "max_records": max_records, "bytes": bytes, "max_bytes": max_bytes,
                      "fill": (fill * 1000.0).round() / 1000.0,
                      "ageing": self.ager.health(self.store.db.conn(), now.as_f64())?},
            "acknowledgement": {"state": self.ack.state, "writes": self.ack.writes,
                                "devices": self.ack.written.as_ref().map(|a| a.devices.len()).unwrap_or(0)},
        });
        if let Some(code) = self.box_work_notice_error && let Some(fields) = out.as_object_mut() {
            fields.insert("blackbox_notice_error".into(), code.into());
        }
        // Wave 26A: only once a sensor reports a black box (or reading the view failed).
        if let Some(fields) = out.as_object_mut() {
            let b = &self.box_storage;
            if !b.rows.is_empty() {
                // Compact and bounded (at most 16 rows and their counts, about 7 KiB): health.json
                // is read back whole under 64 KiB.
                fields.insert("blackbox_storage".into(), crate::blackbox_pull::audit::storage_health(&b.rows));
                fields.insert(
                    "blackbox_storage_summary".into(),
                    crate::blackbox_pull::audit::storage_health_summary(&b.rows),
                );
                if let Some(last) = &b.last_audit {
                    fields.insert("last_blackbox_audit".into(), last.clone());
                }
            }
            if let Some(code) = b.error {
                fields.insert("blackbox_storage_error".into(), code.into());
            }
            if let Some(code) = b.audit_error {
                fields.insert("blackbox_audit_error".into(), code.into());
            }
        }
        crate::feeds::mark_staleness(&mut out, &self.input.path, self.input.stale_after_seconds, self.state, bytes_behind, now);
        Ok(out)
    }
}

/// The case record of a spot audit's alert ([`AgentFeed::audit_alert_record`]). Its event id
/// starts with the alert's signature, so [`crate::blackbox_pull::audit::had_attack_on_utc_day`]
/// never counts an audit's own alert as the day's attack.
pub(crate) fn audit_alert_record(
    devices: &BTreeMap<String, crate::agent_decide::DeviceName>,
    alert: &crate::blackbox_pull::audit::AuditFindingAlert,
    manager: &str,
) -> Value {
    let (id, name) = match devices.get(&alert.device) {
        Some(d) => (d.agent_id.clone(), crate::agent_decide::machine_label(devices, &alert.device)),
        None => (crate::agent_decide::unmapped_asset_id(&alert.device), crate::agent_decide::machine_label(devices, &alert.device)),
    };
    let agent = crate::object([("id", Value::from(id)), ("name", Value::from(name))]);
    let event_id = format!("{}-{}", alert.signature_id, alert.audit_id);
    let mut record = crate::opt_in::bare_record(agent, manager, alert.observed_ms, &event_id);
    if let Value::Object(map) = &mut record {
        let fact = crate::object([
            ("audit_id", Value::from(alert.audit_id.as_str())),
            ("pull_id", Value::from(alert.pull_id.as_str())),
            ("trigger", Value::from(alert.trigger_kind.as_str())),
            ("status", Value::from(alert.status.as_str())),
            ("chain_ok", Value::from(if alert.chain_ok { "true" } else { "false" })),
            ("findings", Value::from(alert.findings_count.to_string())),
            ("rules", Value::from(alert.rules.join(","))),
        ]);
        map.insert("data".into(), Value::Object(crate::object([("blackbox_audit", Value::Object(fact))])));
        map.insert(
            "rule".into(),
            Value::Object(crate::object([
                ("id", Value::from(alert.signature_id.as_str())),
                ("level", Value::from(i64::from(alert.level.min(15)))),
                ("description", Value::from(alert.description.as_str())),
                ("groups", Value::Array(vec![Value::from("blackbox"), Value::from("spot_audit")])),
            ])),
        );
    }
    record
}

/// Every record the evidence store holds for `device`, in sequence order: `(seq, source, record)`.
/// For tests and inspection; opens the store read-only.
pub fn records_of(state: &Path, device: &str) -> Result<Vec<(i64, String, Vec<u8>)>> {
    let db = spud_store::open_ro(&DbPath::new(state.join(EVIDENCE_DB))?, &OpenOptions::read_only())?;
    let rows = {
        let mut statement =
            db.conn().prepare("SELECT seq,source,record FROM agent_records WHERE device=?1 ORDER BY id")?;
        let rows = statement.query_map([device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    db.close()?;
    Ok(rows)
}

/// Sequence gaps the store recorded: `(device, epoch, after, next)`.
pub fn sequence_gaps(state: &Path) -> Result<Vec<(String, i64, i64, i64)>> {
    let db = spud_store::open_ro(&DbPath::new(state.join(EVIDENCE_DB))?, &OpenOptions::read_only())?;
    let rows = {
        let mut statement =
            db.conn().prepare("SELECT device,epoch,after_seq,next_seq FROM agent_sequence_gaps ORDER BY id LIMIT 4096")?;
        let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    db.close()?;
    Ok(rows)
}

/// The schema version of a state's evidence store (`PRAGMA user_version`). Opens it read-only.
#[doc(hidden)]
pub fn schema_version(state: &Path) -> Result<i64> {
    let db = spud_store::open_ro(&DbPath::new(state.join(EVIDENCE_DB))?, &OpenOptions::read_only())?;
    let version = db.conn().query_row("PRAGMA user_version", [], |r| r.get(0))?;
    db.close()?;
    Ok(version)
}

/// Open the evidence store at `path` as this build's manager opens its own when it starts with
/// `site`: the numbered migrations (the decisions table only when deciding is on or already
/// there), then the tables the deciding step, the folding step, the network context and the
/// first ageing pass create when they are absent. The upgrade rehearsal runs it on copies of a
/// store's layout ([`crate::rehearse`]), never on a store the manager uses.
pub(crate) fn open_as_this_build(path: &Path, site: &crate::site::SiteConfig, now: f64) -> Result<()> {
    let input = site.feeds().agents.as_ref();
    let decide = input.is_some_and(|i| i.cases != crate::agent_decide::CasesMode::Off);
    let mut store = Evidence::open(path, input.map_or(0, AgentInput::bytes_limit), decide, now)?;
    if let Some(input) = input.filter(|_| decide) {
        crate::agent_decide::create_tables(store.db.conn(), now)?;
        if input.fold() {
            crate::fold::Folder::open(store.db.conn())?;
        }
    }
    if site.feeds().netsensor.is_some() {
        crate::net_context::create_tables(store.db.conn())?;
    }
    crate::agent_age::ensure_tables(&mut store.db, now)?;
    store.db.close()?;
    Ok(())
}

/// Open the evidence store exactly as a build that knows only schema version 1 does.
#[doc(hidden)]
pub fn open_as_version_one(state: &Path) -> Result<()> {
    let mut db = open_rw(&DbPath::new(state.join(EVIDENCE_DB))?, &OpenOptions::rust_owned())?;
    migrate::migrate(&mut db, MIGRATIONS.get(..1).ok_or(Error::new("agent_store_schema"))?, 0.0)?;
    db.close()?;
    Ok(())
}

/// Open the evidence store exactly as a build that knows schema versions up to `known` does.
#[doc(hidden)]
pub fn open_as_version(state: &Path, known: usize) -> Result<()> {
    let mut db = open_rw(&DbPath::new(state.join(EVIDENCE_DB))?, &OpenOptions::rust_owned())?;
    migrate::migrate(&mut db, MIGRATIONS.get(..known).ok_or(Error::new("agent_store_schema"))?, 0.0)?;
    db.close()?;
    Ok(())
}

/// [`check_copy`] on a copy at `path`, as `verify-backup` runs it.
#[doc(hidden)]
pub fn check_copy_at(path: &Path) -> Result<()> {
    let db = spud_store::open_ro(&DbPath::new(path)?, &OpenOptions::read_only())?;
    let checked = check_copy(&db);
    db.close()?;
    checked
}

/// Checks a copy of the evidence store (backup verify): every device's count and last sequence
/// match its records (those still here and those sealed into parts), and the counter of stored
/// records matches the table and the parts.
pub(crate) fn check_copy(conn: &spud_store::rusqlite::Connection) -> Result<()> {
    crate::agent_age::check_copy(conn)?;
    let aged = crate::agent_age::has_tables(conn)?;
    let (removed, through) = if aged {
        (
            "coalesce((SELECT removed FROM agent_age_devices a WHERE a.device=d.device),0)",
            "(SELECT sealed_through FROM agent_age_devices a WHERE a.device=d.device)",
        )
    } else {
        ("0", "NULL")
    };
    let bad: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM agent_devices d WHERE \
             d.stored IS NOT (SELECT count(*) FROM agent_records r WHERE r.device=d.device)+{removed} \
             OR d.last_seq IS NOT max(coalesce((SELECT max(seq) FROM agent_records r WHERE r.device=d.device),0), \
                                      coalesce({through},0))"
        ),
        [],
        |r| r.get(0),
    )?;
    let orphans: i64 = conn.query_row(
        "SELECT count(*) FROM agent_records r WHERE NOT EXISTS(SELECT 1 FROM agent_devices d WHERE d.device=r.device AND d.epoch=r.epoch)",
        [],
        |r| r.get(0),
    )?;
    let total: i64 = conn.query_row("SELECT count(*) FROM agent_records", [], |r| r.get(0))?;
    let counted: i64 = conn.query_row(
        "SELECT coalesce((SELECT value FROM agent_counters WHERE name='stored'),0) \
         - coalesce((SELECT value FROM agent_counters WHERE name='aged_records_removed'),0)",
        [],
        |r| r.get(0),
    )?;
    let cursors: i64 = conn.query_row("SELECT count(*) FROM agent_cursor", [], |r| r.get(0))?;
    if bad != 0 || orphans != 0 || total != counted || cursors > 1 {
        return Err(Error::new("backup_inconsistent"));
    }
    crate::agent_decide::check_copy(conn)?;
    crate::net_context::check_copy(conn)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn record(seq: i64) -> Vec<u8> {
        let record = spud_wire::msg::EventRecord {
            source: "tail".into(),
            boot_id: None,
            cursor: None,
            observed_ms: seq,
            received_ms: seq,
            truncated: false,
            gap: false,
            body: spud_proto::Value::Object(spud_proto::map_of([("n", spud_proto::Value::from(seq))])),
        };
        record.canonical_bytes(16_384).unwrap()
    }

    #[test]
    fn idle_agent_feed_after_refused_clear_matches_head() {
        use std::os::unix::fs::PermissionsExt;
        use spud_store::rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let export = root.path().join("export.jsonl");
        std::fs::write(&export, b"").unwrap();
        let input: AgentInput = toml::from_str(&format!("path={export:?}\nack={:?}", root.path().join("ack"))).unwrap();
        let now = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
        NOTICE_WORK.with(|c| c.set((0, 0)));
        let mut feed = AgentFeed::open(&input, &state, now).unwrap();
        feed.store.db.set_prepared_statement_cache_capacity(0);
        let sql = Arc::new(AtomicUsize::new(0));
        let trace = sql.clone();
        feed.store.db.conn_mut().authorizer(Some(move |ctx: AuthContext<'_>| {
            if matches!(ctx.action, AuthAction::Select | AuthAction::Insert { .. } |
                AuthAction::Update { .. } | AuthAction::Delete { .. } | AuthAction::Transaction { .. } | AuthAction::Pragma { .. }) {
                trace.fetch_add(1, Ordering::Relaxed);
            }
            Authorization::Allow
        })).unwrap();
        // Open the follower before counting steady idle polls.
        feed.poll(now);
        let rounds = |feed: &mut AgentFeed| {
            sql.store(0, Ordering::Relaxed);
            for _ in 0..5 {
                feed.poll(now);
                assert_eq!(feed.error, None);
            }
            sql.load(Ordering::Relaxed)
        };
        let before = rounds(&mut feed);
        eprintln!("idle agent poll SQL callbacks (5 polls) {before}");
        assert_eq!(before, 40);

        let req = crate::blackbox_clear::ClearRequest {
            device: spud_wire::ids::DeviceId::from_bytes([1; 32]), through_segment: 1,
            lifetime_ms: 60_000, keep_newest_ms: 60_000, heartbeat_max_age_ms: 60_000,
            checkpoint_gap_ms: 60_000,
        };
        sql.store(0, Ordering::Relaxed);
        let plan = crate::blackbox_clear::check(feed.store.db.conn(), &req, "fixture", 1_800_000_000_000).unwrap();
        assert_eq!(plan.checks.len(), 1);
        assert_eq!(plan.checks.first().map(|check| check.code), Some("clear_unavailable_unproven"));
        assert_eq!(sql.load(Ordering::Relaxed), 0);
        assert_eq!(rounds(&mut feed), before);
        assert!(!crate::blackbox_pull::work_notice(feed.store.db.conn()).unwrap().exists());
        let tables: i64 = feed.store.db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name GLOB 'agent_blackbox_*'", [], |r| r.get(0),
        ).unwrap();
        assert_eq!(tables, 0);
        assert_eq!(NOTICE_WORK.with(std::cell::Cell::get), (0, 0));
        assert!(feed.box_work_notice.is_none());
        assert!(feed.health(now).unwrap().get("blackbox_notice_error").is_none());

        let enabled = AgentInput { manual_pull_watch: true, ..input.clone() };
        let mut watched = AgentFeed::open(&enabled, &state, now).unwrap();
        assert_eq!(NOTICE_WORK.with(std::cell::Cell::get), (1, 1));

        // A separate connection queues real work after the idle feed has opened.
        let cli = spud_store::rusqlite::Connection::open(state.join(EVIDENCE_DB)).unwrap();
        let now_ms = 1_800_000_000_000;
        let ticket = crate::blackbox_pull::PullTicket {
            schema: crate::blackbox_pull::PULL_TICKET_SCHEMA.into(),
            device: req.device.to_string(),
            request: spud_wire::msg::BlackboxPullRequest {
                pull_id: "fixture-pull".into(), case_id: "fixture-case".into(), from_ms: now_ms - 60_000, to_ms: now_ms - 1,
                sources: vec!["journal".into()], max_records: 10, max_bytes: 65_536, expires_ms: now_ms + 10_000,
            },
            created_ms: now_ms,
            expires_ms: now_ms + 10_000,
            origin: "manual".into(),
        };
        crate::blackbox_pull::enqueue_pull(&cli, root.path(), &ticket, now_ms).unwrap();
        let later = Timestamp::from_secs_f64(1_800_000_011.0).unwrap();
        feed.poll(later);
        assert!(!feed.box_work);
        assert_eq!(NOTICE_WORK.with(std::cell::Cell::get), (1, 1));
        watched.poll(later);
        assert!(watched.box_work);
        assert_eq!(NOTICE_WORK.with(std::cell::Cell::get), (1, 2));
        let status: String = cli.query_row("SELECT state FROM agent_blackbox_pulls", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "expired");

        // A store written by a pre-notice build is discovered once on open.
        std::fs::remove_file(crate::blackbox_pull::work_notice(&cli).unwrap()).unwrap();
        drop((feed, watched));
        let reopened = AgentFeed::open(&input, &state, later).unwrap();
        assert!(reopened.box_work);
        assert!(reopened.box_work_notice.is_none());
    }

    #[test]
    fn lines_are_checked_strictly_and_never_repaired() {
        let device = "a".repeat(64);
        let good = export_line(&device, 1, 7, "tail", &record(7)).unwrap();
        let valid = validate_line(&good).unwrap();
        assert_eq!((valid.epoch, valid.seq, valid.source.as_str()), (1, 7, "tail"));
        let text = String::from_utf8(good.clone()).unwrap();
        let cases = [
            (text.replace("\"epoch\":1", "\"epoch\":0"), "epoch_range"),
            (text.replace("\"sequence\":7", "\"sequence\":0"), "sequence_range"),
            (text.replace("\"sequence\":7", "\"sequence\":07"), "line_shape"),
            (text.replacen("\"source\":\"tail\"", "\"source\":\"fim\"", 1), "record_source_mismatch"),
            (text.replace("\"source\":\"tail\"", "\"source\":\"other\""), "line_shape"),
            (text.replace("\"n\":7", "\"n\": 7"), "record_not_canonical"),
            (text.replace("\"n\":7", "\"n\":7.5"), "record_invalid"),
            (text.replace("\"truncated\":false", "\"truncated\":false,\"extra\":1"), "record_invalid"),
            (format!("{text} "), "line_shape"),
            ("{".to_owned(), "line_shape"),
        ];
        for (line, code) in cases {
            assert_eq!(validate_line(line.as_bytes()).err(), Some(code), "{line}");
        }
        assert_eq!(validate_line(&vec![b'x'; MAX_LINE_BYTES + 1]).err(), Some("line_too_large"));
        assert!(validate_line(text.replace(&device, &"A".repeat(64)).as_bytes()).is_err());
    }

    #[test]
    fn configuration_limits_and_paths() {
        let ok = AgentInput {
            path: "/x/export.jsonl".into(),
            ack: "/y/consumer-ack.json".into(),
            max_records: None,
            max_bytes: None,
            cases: Default::default(),
            devices: BTreeMap::new(),
            silent_after_seconds: None,
            reorder_seconds: None,
            new_cases_per_window: None,
            waiting_cases_max: None,
            hot_days: None,
            keep_ordinary_days: None,
            archive_max_bytes: None,
            fold: None,
            stale_after_seconds: None,
            auto_pull: None,
            manual_pull_watch: false,
            quiet_day_audit: None,
        };
        ok.validate().unwrap();
        AgentInput { stale_after_seconds: Some(900), ..ok.clone() }.validate().unwrap();
        for bad in [
            AgentInput { path: "x".into(), ..ok.clone() },
            AgentInput { ack: "/x/../y".into(), ..ok.clone() },
            AgentInput { ack: ok.path.clone(), ..ok.clone() },
            AgentInput { max_records: Some(0), ..ok.clone() },
            AgentInput { max_bytes: Some(1), ..ok.clone() },
            AgentInput { silent_after_seconds: Some(60), ..ok.clone() },
            AgentInput { stale_after_seconds: Some(59), ..ok.clone() },
            AgentInput { hot_days: Some(0), ..ok.clone() },
            AgentInput { keep_ordinary_days: Some(7), ..ok.clone() },
            AgentInput { archive_max_bytes: Some(1), ..ok.clone() },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
