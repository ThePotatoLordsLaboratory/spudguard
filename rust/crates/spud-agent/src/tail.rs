//! File tailing with device/inode/offset/anchor state (AGENT-REA capability 6).
//!
//! Port of the Python `collector.poll` checkpoint machine
//! (`current/collector.py`, sha256 recorded in the crate report):
//!
//! - the source is opened through a no-follow descriptor walk and must be a
//!   regular file owned by `expected_uid` and not world-writable
//!   (`unsafe_source_file` → status `source_unavailable`); a source in root custody
//!   ([`Custody::Root`], an `audit_exec` source of root) must also not be
//!   group-writable, at every place a file is opened or accepted, and its lines are
//!   marked of verified origin only when every directory walked to it is root's;
//! - the durable cursor is `(device, inode, offset)` plus an **anchor**: the
//!   SHA-256 of the 4096 bytes before the offset. A changed inode, a size below
//!   the offset (rotation, truncation) or a changed anchor (copytruncate then
//!   regrowth, in-place rewrite) records an explicit gap *before* admission and
//!   restarts at offset 0 with a new epoch. Lossless recovery is never claimed;
//! - only complete lines (`\n`-terminated, ≤ [`MAX_LINE`]) are consumed. An
//!   oversized line is skipped through its newline and recorded as a gap
//!   ([`OVERSIZED_LINE_SKIPPED`], with the line's size; counted
//!   `tail_oversized_lines_skipped`), and the read goes on with the next line
//!   (it used to stall the source for good,
//!   `oversized_line_stalled`). A skip that a poll's byte budget or the end of
//!   the file interrupts leaves the cursor inside the line with a marker
//!   (`tail_skip`), so the next poll, after a restart too, discards the rest of
//!   the line instead of reading it as a line. An incomplete final line waits
//!   for more data;
//! - rejected lines are quarantined as **metadata only** (identity, offset,
//!   digest, length, reason), at most [`MAX_SOURCE_RECORDS`] per collector;
//!   when full the source stalls on the bad record rather than skipping it;
//! - events are admitted to the sink first; the cursor and anchor commit only
//!   after a successful admission (replays deduplicate by event ID);
//! - a consumer that follows rotations (`tail` sources in both their forms, and
//!   `audit_exec`; not the grouped `audit` kind nor `journal_import`) does not take a
//!   rotation for a gap when the rotated file can still be found next to the
//!   tailed one: renamed (same device and inode) or, after copytruncate, a copy
//!   whose bytes before the cursor are the saved anchor. Its rest is read first
//!   and the new file after it, from its beginning, in the next epoch; while the
//!   consumer holds a record of the rotated file the cursor stays in it, so a
//!   restart reads the held window again from there. Such a rotation is counted
//!   (`tail_rotations_followed`), never recorded as a gap. Only a rotated file
//!   that is gone, or does not match, is a gap as before. A file rotated more than
//!   once since the last read leaves rotated files between the cursor's file and the
//!   file at the path: when they and the cursor's file are numbered (`.1`, `.2`, at
//!   most [`MAX_BETWEEN`]) they are read in turn, oldest first, each whole in the next
//!   epoch, with no gap; otherwise (names that carry no order, such as dates, and a
//!   time stamp that does not tell) they are skipped, a `rotated_files_skipped` gap.
//!   After such a skip the cursor moves to the file at the path in the same poll, and
//!   that file, like a file started after any gap, is numbered after every epoch the
//!   consumer has read in ([`LineConsumer::read_epoch`]): none of its lines is taken
//!   for one read before.
//! - a consumer kept in memory since a committed poll reads on from where it
//!   stopped ([`Resume`]), after the bytes between the committed offset and that
//!   point have been checked against the digest it holds; on any difference
//!   nothing is read and the caller polls again with a consumer loaded from the
//!   state ([`RESUME_REFUSED`]);
//! - if the file mutated during the read, the checkpoint is refused
//!   (`source_changed_during_read`) unless the read is **proven**: the size did
//!   not go down, the owner and mode are the same, the anchor before the start
//!   is unchanged and an exact re-hash of the consumed window matches (Python's
//!   urgent-reader proof, applied to every agent tail because auditd appends
//!   continuously). A file that only grew is an append; one whose size and
//!   modification time are unchanged had only its metadata changed (most often a
//!   rename by the rotation, counted `tail_renamed_during_read`). The writer may
//!   append again while the proof re-reads the window: the proof is then made
//!   again against the newer size, at most [`PROOF_ATTEMPTS`] times, and a file
//!   that is still only growing after that is an append too (counted
//!   `tail_append_during_proof`). Neither is a fault;
//! - a source whose file is missing at its path, or replaced between two steps of
//!   opening it, after it had read a file there, gets [`SOURCE_MISSING`] (nothing
//!   read, nothing counted as an error): a rotation renames the file a moment
//!   before the new one is made. The caller decides how long that may last;
//! - a poll that records a gap names its reason in [`PollOutcome::lost`], and one
//!   that stopped at a last line still being written says so
//!   ([`PollOutcome::partial`], counted `tail_partial_line_waits`).
//!
//! Not ported (manager-only): Wazuh alert normalization, routine-session
//! classification, the urgent high-severity cursor.

use crate::error::{AgentError, reject};
use crate::event::{AgentEvent, BytesField, EventSink, Route, Source, int, uint};
use crate::fsutil::{self, Stat, pread_full};
use crate::state::{self, record_gap};
use spud_proto::digest::{Sha256Hasher, sha256_hex};
use spud_proto::{Map, Rejected, Value};
use spud_store::Db;
use spud_store::fs::LeasedFile;
use spud_store::rusqlite::{OptionalExtension, params};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Maximum line length in bytes, newline included (Python `MAX_LINE`).
pub const MAX_LINE: usize = 65536;
/// The gap reason of a line longer than [`MAX_LINE`], skipped through its newline. The gap
/// row keeps the line's first offset (`old_offset`) and its size in bytes, newline
/// included (`new_ref`, decimal); its report carries the size as `line_bytes`.
pub const OVERSIZED_LINE_SKIPPED: &str = "oversized_line_skipped";
/// Maximum quarantine or gap rows per collector (Python `MAX_SOURCE_RECORDS`). Gap rows
/// count only until the manager acknowledges their reports.
pub const MAX_SOURCE_RECORDS: i64 = 1000;
/// Anchor window (Python `ANCHOR_BYTES`).
pub const ANCHOR_BYTES: u64 = 4096;
/// Upper bound for `max_records` per poll.
pub const MAX_RECORDS_PER_POLL: usize = 1000;
/// Escaped-length budget for a carried line.
pub const MAX_LINE_TEXT: usize = 8192;

/// A configured tail source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailSource {
    /// Collector ID (Python `label(collector_id, 80)`).
    pub collector_id: String,
    /// Absolute path.
    pub path: PathBuf,
    /// Required owner of the file.
    pub expected_uid: u32,
    /// How strictly the file and its directories are held (see [`Custody`]).
    pub custody: Custody,
}

/// What a tailed file must be before it is read, and whether its lines can be told
/// to come from root ([`LineContext::origin_verified`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Custody {
    /// Every source today: a regular file of the expected owner, not world-writable
    /// (`mode & 0o002 == 0`). Lines are never marked as of verified origin.
    #[default]
    Owner,
    /// A root-owned log whose origin can be verified (an `audit_exec` source with
    /// `expected_uid = 0`): the file must also not be group-writable
    /// (`mode & 0o022 == 0`) at **every** place the tail opens or accepts one (the
    /// path, a rotated file found by name, the rotated files between, the reopen
    /// after a rename), or it is not read. Each file's lines are of verified origin
    /// when the directories walked to it were too ([`fsutil::Ancestry::verified`]);
    /// when they were not, the lines are still read, only not marked.
    Root,
}

impl Custody {
    /// The permission bits that refuse a file.
    fn refused_bits(self) -> u32 {
        match self {
            Custody::Owner => 0o002,
            Custody::Root => 0o022,
        }
    }
}

impl TailSource {
    /// Validate and build.
    pub fn new(collector_id: &str, path: impl Into<PathBuf>, expected_uid: u32) -> Result<TailSource, Rejected> {
        spud_proto::types::text::label(collector_id, 80)?;
        let path = path.into();
        fsutil::components(&path).map_err(|_| Rejected::new("invalid_source_path"))?;
        Ok(TailSource { collector_id: collector_id.to_owned(), path, expected_uid, custody: Custody::Owner })
    }

    /// Hold the source in root custody ([`Custody::Root`]). Only a source owned by
    /// root can be: any other owner is refused (`root_custody_owner`).
    pub fn with_root_custody(mut self) -> Result<TailSource, Rejected> {
        if self.expected_uid != 0 {
            return Err(Rejected::new("root_custody_owner"));
        }
        self.custody = Custody::Root;
        Ok(self)
    }

    /// A file of this source may be read: a regular file (the caller's open already
    /// refuses others) of the expected owner without a refused permission bit.
    pub fn accepts(&self, info: &Stat) -> bool {
        info.uid == self.expected_uid && info.mode & self.custody.refused_bits() == 0
    }

    /// Whether lines of `info`, reached through directories of `ancestry`, are of
    /// verified origin: root custody, a root-owned file that passed [`Self::accepts`],
    /// and verified directories.
    fn origin(&self, info: &Stat, ancestry: Option<fsutil::Ancestry>) -> bool {
        self.custody == Custody::Root
            && info.uid == 0
            && self.accepts(info)
            && ancestry.is_some_and(fsutil::Ancestry::verified)
    }
}

/// Context for one complete line.
#[derive(Clone, Copy, Debug)]
pub struct LineContext<'a> {
    /// Collector ID.
    pub collector_id: &'a str,
    /// Source device.
    pub device: u64,
    /// Source inode.
    pub inode: u64,
    /// Gap epoch (increments on every recorded gap).
    pub epoch: i64,
    /// Byte offset of the first byte of the line.
    pub start_offset: u64,
    /// SHA-256 of the full line including its newline.
    pub line_sha256: &'a str,
    /// Poll time.
    pub now_ms: i64,
    /// The configured absolute path of the tailed file.
    pub path: &'a std::path::Path,
    /// Only root could have written this line where it was read: the source is in
    /// [`Custody::Root`], the file is root-owned and not group- or world-writable, and
    /// every directory walked to it is root's ([`fsutil::Ancestry::verified`]). Always
    /// `false` for other sources.
    pub origin_verified: bool,
}

/// Context at the end of a batch.
#[derive(Clone, Copy, Debug)]
pub struct FinishContext {
    /// Poll time.
    pub now_ms: i64,
    /// Offset just after the last consumed line.
    pub read_end: u64,
    /// Whether the record, byte or consumer output budget stopped the batch.
    pub budget_exhausted: bool,
}

/// What a consumer returns at the end of a batch.
#[derive(Debug, Default)]
pub struct Finish {
    /// Events completed at the end of the batch (e.g. timed-out audit groups).
    pub events: Vec<AgentEvent>,
    /// The earliest offset that must stay uncommitted (start of an
    /// in-flight multi-line record). The cursor never passes it.
    pub hold_offset: Option<u64>,
    /// The epoch `hold_offset` is in, when a read went on into a new file after a
    /// followed rotation ([`LineConsumer::follows_rotation`]) and the hold is in the
    /// rotated one. `None`: the epoch of the last line read.
    pub hold_epoch: Option<i64>,
}

/// Where a consumer kept in memory since the last committed poll stopped
/// ([`LineConsumer::resume_at`]): the file and epoch, the committed offset, how far
/// it had read, and the SHA-256 of the bytes between the two (which it holds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resume {
    pub device: u64,
    pub inode: u64,
    pub epoch: i64,
    pub committed: u64,
    pub read_end: u64,
    pub window_sha256: String,
}

/// The status of a poll that found no file at the path, or found the file at the
/// path replaced between two steps of opening it, while the cursor is in a file read
/// before: nothing was read or written, and no error was counted. A rotation renames
/// the file a moment before the writer makes the new one, so this is normal for a
/// short time; the caller decides how long ([`crate::supervisor`] allows
/// [`crate::supervisor::MISSING_GRACE_MS`]). A source that never had a file reports
/// `source_unavailable` at once.
pub const SOURCE_MISSING: &str = "source_missing";

/// Proofs of a read made while the writer keeps appending (the first and two more).
pub const PROOF_ATTEMPTS: u32 = 3;

/// The status of a poll that refused to resume a kept consumer (the file, the
/// cursor or the bytes it holds are not what it read): nothing was read or written;
/// poll again with a consumer loaded from the state.
pub const RESUME_REFUSED: &str = "resume_refused";

/// Turns lines into events. A rejection quarantines the line (metadata only).
pub trait LineConsumer {
    /// Consumer output backpressure, checked before reading the next line.
    /// A deferred line is neither quarantined nor committed past its cursor.
    fn ready_for_line(&self) -> bool {
        true
    }
    /// Consume one complete line (without its trailing newline).
    fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected>;

    /// Observe malformed input without storing its text.
    fn rejected(&mut self) {}

    /// Commit staged consumer state in the same transaction as the cursor.
    /// Called only after successful evidence admission and stable-read validation.
    fn checkpoint(&mut self, _db: &spud_store::rusqlite::Connection) -> Result<(), AgentError> {
        Ok(())
    }

    /// End of batch: flush and report a hold offset.
    fn finish(&mut self, _ctx: &FinishContext) -> Result<Finish, AgentError> {
        Ok(Finish::default())
    }

    /// Whether [`LineContext::line_sha256`] is wanted. When not, it is empty, and a
    /// rejected line's digest is computed only for its quarantine record.
    fn wants_line_digest(&self) -> bool {
        true
    }

    /// Whether a rotated file is followed. When the file at the path is no longer
    /// the one the cursor is in (renamed and a new file started, or copied and
    /// truncated), the rotated file is looked for in the same directory (same
    /// device and inode, or a copy whose bytes before the cursor are the saved
    /// anchor); if found, its rest is read first and the new file after it, from its
    /// beginning, with no gap: its lines in the cursor's epoch, the new file's in
    /// the next ([`LineConsumer::rotated`] is called between the two). While the
    /// consumer holds a record of the rotated file, the cursor stays in it. Off by
    /// default for a consumer of its own: a rotation is then a gap. The agent's own
    /// consumers turn it on ([`LinesConsumer`], the metadata-only `tail` profile and
    /// the `audit_exec` consumer).
    fn follows_rotation(&self) -> bool {
        false
    }

    /// The read goes on from the rotated file (epoch `from`), read to its end, into
    /// the new one (epoch `to`). `to` is `from + 1` when the new file is the one that
    /// followed the rotated file; it is later when another rotated file came between
    /// them (that file is not read: a `rotated_files_skipped` gap) and the consumer had
    /// already read lines in the epoch after `from` ([`LineConsumer::read_epoch`]).
    fn rotated(&mut self, _from: i64, _to: i64) {}

    /// The latest epoch this consumer has read lines in by an earlier committed
    /// collection, when that can be later than the cursor's epoch (a consumer whose open
    /// group holds the cursor in a rotated file while it read on into the next file).
    /// A poll that starts a file after a gap, or after a rotated file with another
    /// rotated file between it and the file at the path, numbers that file after this
    /// epoch, so that no line of the new file is taken for one read before at the same
    /// epoch and offset. `None` (the default): only the cursor's epoch was read.
    fn read_epoch(&self) -> Option<i64> {
        None
    }

    /// `(epoch, offset)` through which an earlier committed collection of this consumer
    /// read, when a held cursor makes a poll read that stretch again (a consumer whose
    /// open group holds the cursor, after a restart). An oversized line that starts
    /// before it was skipped, counted and given its gap by that collection: it is
    /// skipped again without a second gap (counted `tail_oversized_reread_suppressed`).
    /// `None` (the default): nothing is read twice.
    fn read_through(&self) -> Option<(i64, u64)> {
        None
    }

    /// A consumer kept in memory since the last committed poll: where it stopped.
    /// The poll then reads on from there instead of from the committed offset, or,
    /// if anything differs, refuses ([`RESUME_REFUSED`]).
    fn resume_at(&self) -> Option<Resume> {
        None
    }

    /// Whether to tell the consumer, after the commit, where it stopped
    /// ([`LineConsumer::committed`]).
    fn keeps_window(&self) -> bool {
        false
    }

    /// The poll committed: the cursor is at `at.committed`, and the consumer read
    /// through `at.read_end`. Called only after the transaction committed, and only
    /// when the commit is in the file read last.
    fn committed(&mut self, _at: Resume) {}
}

/// The configured path as event text, bounded by its escaped length (a path
/// is at most `MAX_PATH_BYTES`; configured paths are UTF-8 TOML strings).
pub(crate) fn path_value(path: &std::path::Path) -> Value {
    Value::from(crate::event::bounded_text(&path.to_string_lossy(), 2048).0)
}

/// Plain text lines: one `tail` event per line, the line carried as bounded
/// text (or base64 when not UTF-8). The event ID covers the file identity,
/// epoch and offset, so identical lines at different offsets stay distinct.
///
/// The line goes through [`crate::text_mask`] first: a record with
/// masked spans says how many in `text_masked`, and the records are counted in
/// `tail_text_masked` when their poll commits.
#[derive(Clone, Copy, Debug)]
pub struct LinesConsumer {
    /// Routing hint for produced events.
    pub route: Route,
    /// Records with masked text not yet counted in the state.
    masked: u64,
}

impl LinesConsumer {
    pub fn new(route: Route) -> Self {
        Self { route, masked: 0 }
    }
}

impl LineConsumer for LinesConsumer {
    /// Lines are independent of each other: the rest of a rotated file is read, then
    /// the new one, with no gap.
    fn follows_rotation(&self) -> bool {
        true
    }
    fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
        let mut data = Map::new();
        data.insert("collector_id".into(), Value::from(ctx.collector_id));
        data.insert("device".into(), uint(ctx.device));
        data.insert("inode".into(), uint(ctx.inode));
        data.insert("epoch".into(), int(ctx.epoch));
        data.insert("offset".into(), uint(ctx.start_offset));
        data.insert("line_sha256".into(), Value::from(ctx.line_sha256));
        data.insert("path".into(), path_value(ctx.path));
        data.insert("content_collected".into(), Value::Bool(true));
        let (text, masked) = BytesField::masked(line, MAX_LINE_TEXT);
        data.insert("line".into(), text.to_value());
        if masked > 0 {
            data.insert("text_masked".into(), Value::from(masked));
        }
        let event = AgentEvent::build(Source::Tail, self.route, ctx.now_ms, data)
            .map(|e| vec![e])
            .map_err(|_| Rejected::new("event_encoding"))?;
        self.masked = self.masked.saturating_add(u64::from(masked > 0));
        Ok(event)
    }
    fn checkpoint(&mut self, db: &spud_store::rusqlite::Connection) -> Result<(), AgentError> {
        if self.masked > 0 {
            state::bump(db, "tail_text_masked", self.masked)?;
            self.masked = 0;
        }
        Ok(())
    }
}

/// Python `collector.health(...)` for one collector.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailHealth {
    /// Collector ID.
    pub collector_id: String,
    /// Checkpoint device.
    pub device: Option<u64>,
    /// Checkpoint inode.
    pub inode: Option<u64>,
    /// Committed offset.
    pub offset: u64,
    /// Last poll time.
    pub last_poll_ms: Option<i64>,
    /// Last successful checkpoint time.
    pub last_success_ms: Option<i64>,
    /// Gap epoch counter.
    pub gaps: u64,
    /// Cumulative error count.
    pub errors: u64,
    /// Last error code.
    pub last_error: Option<String>,
    /// Digest of the record behind the last error (never its content).
    pub last_error_digest: Option<String>,
    /// Bytes not yet consumed (same inode only).
    pub backlog_bytes: Option<u64>,
    /// Quarantine rows.
    pub quarantined_records: u64,
    /// Gap rows held: recorded and not yet acknowledged by the manager (an
    /// acknowledged row is deleted, see [`crate::state::release_acknowledged_gaps`]).
    pub gap_records: u64,
}

/// Result of one poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollOutcome {
    /// `ok` or the last error / stall code.
    pub status: String,
    /// Newly admitted events.
    pub accepted: usize,
    /// Events already admitted earlier.
    pub duplicates: usize,
    /// Health after the poll.
    pub health: TailHealth,
    /// Complete lines consumed by this poll (accepted, duplicate or quarantined).
    pub records_read: usize,
    /// Bytes read past the starting offset by this poll.
    pub bytes_read: u64,
    /// The poll stopped on its record/byte budget (not end of data, an
    /// incomplete line or a stall) after moving the cursor: more is waiting.
    pub more: bool,
    /// The reason of the gap this poll recorded (lines that can no longer be read:
    /// the file was replaced or truncated and the rotated file was not found, the
    /// bytes before the cursor changed, or a rotated file ended in a partial line).
    pub lost: Option<&'static str>,
    /// The read stopped at a last line without its newline yet (it is read once
    /// it is complete).
    pub partial: bool,
}

fn to_u64(v: Option<i64>) -> Option<u64> {
    v.and_then(|v| u64::try_from(v).ok())
}

fn i(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Python `collector.health`.
pub fn health(db: &Db, collector_id: &str) -> Result<TailHealth, AgentError> {
    spud_proto::types::text::label(collector_id, 80)?;
    let row = db
        .prepare_cached(
            "SELECT device, inode, offset, last_poll_ms, last_success_ms, gaps, errors, last_error, last_error_digest
             FROM tail_cursors WHERE collector_id = ?1",
        )?
        .query_row(
            params![collector_id],
            |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                ))
            },
        )
        .optional()?;
    let mut h = TailHealth { collector_id: collector_id.to_owned(), ..TailHealth::default() };
    if let Some((dev, ino, off, lp, ls, gaps, errors, le, led)) = row {
        h.device = to_u64(dev);
        h.inode = to_u64(ino);
        h.offset = to_u64(Some(off)).unwrap_or(0);
        h.last_poll_ms = lp;
        h.last_success_ms = ls;
        h.gaps = to_u64(Some(gaps)).unwrap_or(0);
        h.errors = to_u64(Some(errors)).unwrap_or(0);
        h.last_error = le;
        h.last_error_digest = led;
    }
    let size: Option<(i64, i64, i64)> = db
        .prepare_cached("SELECT device, inode, bytes FROM tail_sizes WHERE collector_id = ?1")?
        .query_row(params![collector_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    if let Some((d, n, bytes)) = size
        && (to_u64(Some(d)), to_u64(Some(n))) == (h.device, h.inode)
    {
        h.backlog_bytes = Some(to_u64(Some(bytes)).unwrap_or(0).saturating_sub(h.offset));
    }
    let q: i64 = db
        .prepare_cached("SELECT count(*) FROM tail_quarantine WHERE collector_id = ?1")?
        .query_row(params![collector_id], |r| r.get(0))?;
    let g: i64 = db
        .prepare_cached("SELECT count(*) FROM gaps WHERE source = 'tail' AND collector_id = ?1")?
        .query_row(params![collector_id], |r| r.get(0))?;
    h.quarantined_records = to_u64(Some(q)).unwrap_or(0);
    h.gap_records = to_u64(Some(g)).unwrap_or(0);
    Ok(h)
}

/// Python `collector._anchor`: SHA-256 of up to 4096 bytes before `offset`.
pub fn anchor_digest(file: &LeasedFile, offset: u64) -> std::io::Result<String> {
    let len = offset.min(ANCHOR_BYTES);
    let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
    let n = pread_full(file, &mut buf, offset.saturating_sub(ANCHOR_BYTES))?;
    Ok(sha256_hex(buf.get(..n).unwrap_or_default()).as_str().to_owned())
}

/// What one re-read of a consumed window showed.
enum Window {
    /// The bytes are the ones read, and the file did not change while they were re-read.
    Same,
    /// The bytes are the ones read, but the file changed again while they were
    /// re-read (its metadata now: compare it before believing it only grew).
    Moved(Stat),
    /// The anchor or the bytes differ, or the file is shorter than the window.
    Different,
}

/// Python `collector._stable_read_window`: the anchor before `start` and the bytes
/// `[start, end)` against what was read, then whether the file held still meanwhile.
fn window_proof(
    file: &LeasedFile,
    start: u64,
    end: u64,
    expected: &str,
    starting_anchor: &str,
    observed: &Stat,
) -> Result<Window, AgentError> {
    if observed.size < end || anchor_digest(file, start)? != starting_anchor {
        return Ok(Window::Different);
    }
    let mut proof = Sha256Hasher::new();
    if !window_into(file, start, end, &mut proof)? || proof.finish().as_str() != expected {
        return Ok(Window::Different);
    }
    let after = Stat::from_meta(&file.metadata()?);
    Ok(if after.mutation_triple() == observed.mutation_triple() { Window::Same } else { Window::Moved(after) })
}

/// A file a poll read, proven unchanged in what it read.
struct Proven {
    /// The file's metadata when the proof held.
    after: Stat,
    /// Only the metadata changed (same size and modification time): a rename most often.
    renamed: bool,
    /// The writer appended while the proof re-read the window: it was made again.
    again: bool,
}

/// Whether what `p` read is still what the file holds. `None`: it is not (the file was
/// truncated or rewritten, or its owner or mode changed).
fn prove(p: &Pass<'_>) -> Result<Option<Proven>, AgentError> {
    let mut after = Stat::from_meta(&p.file.metadata()?);
    if after.mutation_triple() == p.info.mutation_triple() {
        return Ok(Some(Proven { after, renamed: false, again: false }));
    }
    let expected = p.digest.clone().finish();
    let only_grew = |s: &Stat| s.size >= p.info.size && (s.uid, s.mode) == (p.info.uid, p.info.mode);
    let mut again = false;
    for _ in 0..PROOF_ATTEMPTS {
        if !only_grew(&after) {
            return Ok(None);
        }
        match window_proof(p.file, p.floor, p.next, expected.as_str(), &p.anchor, &after)? {
            Window::Different => return Ok(None),
            Window::Same => {
                let renamed = after.size == p.info.size && after.mtime_ns == p.info.mtime_ns;
                return Ok(Some(Proven { after, renamed, again }));
            }
            Window::Moved(newer) => {
                again = true;
                after = newer;
            }
        }
    }
    // Every proof matched and the file kept growing under it: an append still going on.
    Ok(only_grew(&after).then_some(Proven { after, renamed: false, again: true }))
}

/// Python `collector._open`: no-follow walk, regular file, expected owner, not
/// world-writable.
pub fn open_source(path: &Path, expected_uid: u32) -> Result<(LeasedFile, Stat), Rejected> {
    open_source_in(path, expected_uid, Custody::Owner)
}

/// [`open_source`] under a [`Custody`]: in root custody the file must also not be
/// group-writable.
pub fn open_source_in(path: &Path, expected_uid: u32, custody: Custody) -> Result<(LeasedFile, Stat), Rejected> {
    let (file, info) = fsutil::open_regular_path(path).map_err(|_| Rejected::new("source_unavailable"))?;
    if info.uid != expected_uid || info.mode & custody.refused_bits() != 0 {
        return Err(Rejected::new("unsafe_source_file"));
    }
    Ok((file, info))
}

/// Read one line of at most `max` bytes (newline included). Returns bytes read.
fn read_line_bounded<R: BufRead>(r: &mut R, max: usize, out: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            return Ok(total);
        }
        let room = max.saturating_sub(out.len());
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(p) if p < room => (p.saturating_add(1), true),
            _ => (buf.len().min(room), false),
        };
        out.extend_from_slice(buf.get(..take).unwrap_or_default());
        r.consume(take);
        total = total.saturating_add(take);
        if done || out.len() >= max {
            return Ok(total);
        }
    }
}

/// Python `collector._quarantine`: metadata only. Returns false when the
/// collector's quarantine is full (the caller must stall, not skip).
#[allow(clippy::too_many_arguments)]
fn quarantine(
    db: &Db,
    collector_id: &str,
    info: &Stat,
    epoch: i64,
    start: u64,
    digest: &str,
    reason: &str,
    length: usize,
    now_ms: i64,
) -> Result<bool, AgentError> {
    let key = params![collector_id, i(info.dev), i(info.ino), epoch, i(start), digest];
    let exists: Option<i64> = db
        .query_row(
            "SELECT 1 FROM tail_quarantine WHERE collector_id=?1 AND device=?2 AND inode=?3 AND epoch=?4
             AND start_offset=?5 AND digest=?6",
            key,
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Ok(true);
    }
    let count: i64 =
        db.query_row("SELECT count(*) FROM tail_quarantine WHERE collector_id=?1", params![collector_id], |r| {
            r.get(0)
        })?;
    if count >= MAX_SOURCE_RECORDS {
        return Ok(false);
    }
    db.execute(
        "INSERT OR IGNORE INTO tail_quarantine(collector_id, device, inode, epoch, start_offset, digest, reason,
         length, observed_ms) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![collector_id, i(info.dev), i(info.ino), epoch, i(start), digest, reason, i(length as u64), now_ms],
    )?;
    state::bump(db, "tail_quarantined_records", 1)?;
    Ok(true)
}

fn outcome(db: &Db, cid: &str, status: &str, accepted: usize, duplicates: usize) -> Result<PollOutcome, AgentError> {
    Ok(PollOutcome {
        status: status.to_owned(),
        accepted,
        duplicates,
        health: health(db, cid)?,
        records_read: 0,
        bytes_read: 0,
        more: false,
        lost: None,
        partial: false,
    })
}

fn fail(db: &Db, cid: &str, code: &str) -> Result<PollOutcome, AgentError> {
    db.execute(
        "UPDATE tail_cursors SET errors=errors+1, last_error=?2, last_error_digest=NULL WHERE collector_id=?1",
        params![cid, code],
    )?;
    outcome(db, cid, code, 0, 0)
}

struct CursorRow {
    device: Option<u64>,
    inode: Option<u64>,
    offset: u64,
    gaps: i64,
}

/// Where a source with no saved position starts reading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StartAt {
    /// At offset 0: every line already in the file is read (the historical behaviour).
    #[default]
    Beginning,
    /// After the last complete line already in the file. The skipped part is recorded by
    /// one marker event (`marker` = `started_at_end`, the offset and the bytes skipped),
    /// admitted before the position is saved. A source that already has a saved position,
    /// and a rotation or truncation later on, are unaffected.
    End,
}

/// Offset just after the last complete line of the first `size` bytes. Without a newline in
/// the last [`MAX_LINE`] + 1 bytes: 0 when the whole file is one incomplete line (nothing is
/// skipped), otherwise `size` (inside an oversized line, which could never be read anyway).
fn last_line_end(file: &LeasedFile, size: u64) -> std::io::Result<u64> {
    let window = size.min((MAX_LINE + 1) as u64);
    let start = size - window;
    let mut buf = vec![0u8; usize::try_from(window).unwrap_or(0)];
    let n = pread_full(file, &mut buf, start)?;
    match buf.get(..n).unwrap_or_default().iter().rposition(|b| *b == b'\n') {
        Some(p) => Ok(start + p as u64 + 1),
        None if start == 0 => Ok(0),
        None => Ok(size),
    }
}

/// The marker event of a new source that started at the end of its file.
fn start_marker(source: &TailSource, info: &Stat, epoch: i64, offset: u64, now_ms: i64) -> Result<AgentEvent, AgentError> {
    let data = Map::from([
        ("collector_id".into(), Value::from(source.collector_id.as_str())),
        ("device".into(), uint(info.dev)),
        ("inode".into(), uint(info.ino)),
        ("epoch".into(), int(epoch)),
        ("offset".into(), uint(offset)),
        ("skipped_bytes".into(), uint(offset)),
        ("marker".into(), Value::from("started_at_end")),
        ("path".into(), path_value(&source.path)),
        ("content_collected".into(), Value::Bool(false)),
    ]);
    AgentEvent::build(Source::Tail, Route::RetainOnly, now_ms, data)
}

/// Poll a source once (Python `collector.poll`, ordinary mode).
pub fn poll(
    db: &mut Db,
    source: &TailSource,
    consumer: &mut dyn LineConsumer,
    sink: &mut dyn EventSink,
    now_ms: i64,
    max_records: usize,
) -> Result<PollOutcome, AgentError> {
    poll_bounded(db, source, consumer, sink, now_ms, max_records, 64 * 1024 * 1024)
}

/// A byte ceiling also bounds malformed/incomplete input and append verification.
#[allow(clippy::too_many_arguments)]
pub fn poll_bounded(
    db: &mut Db,
    source: &TailSource,
    consumer: &mut dyn LineConsumer,
    sink: &mut dyn EventSink,
    now_ms: i64,
    max_records: usize,
    max_bytes: usize,
) -> Result<PollOutcome, AgentError> {
    poll_bounded_from(db, source, consumer, sink, now_ms, max_records, max_bytes, StartAt::Beginning)
}

/// The SHA-256 of the bytes `[from, to)` of `file` (empty when `to <= from`).
fn window_digest(file: &LeasedFile, from: u64, to: u64) -> std::io::Result<String> {
    let mut h = Sha256Hasher::new();
    window_into(file, from, to, &mut h)?;
    Ok(h.finish().as_str().to_owned())
}
/// Feed the bytes `[from, to)` of `file` to `h`; false when the file is shorter.
fn window_into(file: &LeasedFile, from: u64, to: u64, h: &mut Sha256Hasher) -> std::io::Result<bool> {
    let mut buf = vec![0u8; 65536];
    let mut position = from;
    while position < to {
        let want = usize::try_from((to - position).min(65536)).unwrap_or(65536);
        let Some(chunk) = buf.get_mut(..want) else { return Ok(false) };
        let n = pread_full(file, chunk, position)?;
        if n == 0 {
            return Ok(false);
        }
        h.update(chunk.get(..n).unwrap_or_default());
        position = position.saturating_add(n as u64);
    }
    Ok(true)
}

/// Rotated files examined at most, and names listed at most, per search.
const MAX_ROTATED_CANDIDATES: usize = 16;
const MAX_LISTED_NAMES: usize = 256;

/// Rotated files between the cursor's file and the file at the path read at most in
/// one poll (more, and none of them is read: a gap).
const MAX_BETWEEN: usize = 4;

/// The rotated file the cursor is in, and the rotated files that came after it.
struct Previous {
    file: LeasedFile,
    info: Stat,
    /// Rotated files written after it and before the file at the path, oldest first:
    /// each is read whole, in the epoch after the one before it.
    between: Vec<(LeasedFile, Stat)>,
    /// There are such files, but they could not all be put in order or opened: none of
    /// them is read, and a `rotated_files_skipped` gap says so.
    skipped: bool,
    /// The custody of the directory walk all of them were found and opened through
    /// (root custody only).
    ancestry: Option<fsutil::Ancestry>,
}

/// The file the cursor `(dev, ino)` at `offset` is in, now that the path names
/// `current`: in the same directory, named after the tailed file (`audit.log.1`,
/// `audit.log-20261111`, ...), a regular file of the expected owner, not
/// world-writable, at least `offset` bytes long and whose bytes before `offset`
/// are the saved anchor. It is the same inode (renamed), or, when the path is
/// still the cursor's inode (copied, then truncated), another file (the copy).
///
/// With it, the rotated files that came between it and the one at the path (the file
/// was rotated more than once since the last read): another rotated file there is
/// between when its number is lower (`.1` after `.2`) or, without numbers on both,
/// when it was modified later or at the same time stamp (two writes within one tick
/// of the file system's clock: a tie that cannot be ordered counts as between, a gap
/// said rather than lines lost without a word). When every one of them and the
/// cursor's file have numbers, at most [`MAX_BETWEEN`] of them, they are read, oldest
/// (highest number) first; otherwise none is ([`Previous::skipped`]).
fn find_previous(
    source: &TailSource,
    current: &Stat,
    (dev, ino): (u64, u64),
    offset: u64,
    anchor: Option<&(u64, String)>,
) -> Result<Option<Previous>, AgentError> {
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;
    let truncated_in_place = current.identity() == (dev, ino);
    // Bytes before a cursor at 0 prove nothing: only the same inode is taken then.
    if truncated_in_place && offset == 0 {
        return Ok(None);
    }
    // A cursor at 0 has no anchor until its first commit (a new file whose first read
    // did not commit): the bytes before it are none, and only the same inode is taken.
    let empty = (0, sha256_hex(b"").as_str().to_owned());
    let anchor = anchor.or((offset == 0).then_some(&empty));
    let Some((_, digest)) = anchor.filter(|(o, _)| *o == offset) else { return Ok(None) };
    let walked = if source.custody == Custody::Root {
        fsutil::open_parent_custody(&source.path).map(|(d, n, a)| (d, n, Some(a)))
    } else {
        fsutil::open_parent(&source.path).map(|(d, n)| (d, n, None))
    };
    let Ok((dir, name, ancestry)) = walked else { return Ok(None) };
    let base = name.as_bytes();
    const MAX_SCAN_ATTEMPTS: usize = 4;
    // A compressed copy is made from an older file after the rotation (so it is
    // newer than that file) and could never be read as lines: not counted.
    let compressed = |n: &std::ffi::OsString| {
        [".gz", ".xz", ".bz2", ".zst", ".lz4", ".lzma", ".Z", ".zip"]
            .iter()
            .any(|x| n.as_bytes().ends_with(x.as_bytes()))
    };
    let numbered_name = |j: u32| -> std::ffi::OsString {
        use std::os::unix::ffi::OsStringExt;
        let mut bytes = base.to_vec();
        bytes.push(b'.');
        bytes.extend_from_slice(j.to_string().as_bytes());
        std::ffi::OsString::from_vec(bytes)
    };
    let mut last_matched = None;
    'scan: for _attempt in 0..MAX_SCAN_ATTEMPTS {
        let Ok((names, _)) = fsutil::list_dir(dir.as_fd(), MAX_LISTED_NAMES) else { return Ok(None) };
        let candidates: Vec<_> = names
            .into_iter()
            .filter(|n| {
                let b = n.as_bytes();
                b.len() > base.len() && b.starts_with(base) && matches!(b.get(base.len()), Some(b'.' | b'-'))
            })
            .take(MAX_ROTATED_CANDIDATES)
            .collect();
        let stats: Vec<_> = candidates.iter().map(|n| fsutil::stat_at(dir.as_fd(), n).ok()).collect();
        for (n, st) in candidates.iter().zip(&stats) {
            let Some(st) = *st else { continue };
            let fits = st.kind() == fsutil::FileKind::Regular
                && source.accepts(&st)
                && st.size >= offset
                && st.identity() != current.identity();
            let same = st.identity() == (dev, ino);
            if !fits || (!same && !truncated_in_place) {
                continue;
            }
            let Ok((file, info)) = fsutil::open_regular_at(dir.as_fd(), n) else { continue };
            // Checked again on the opened descriptor: the file's mode or owner may have
            // changed between the stat and the open.
            if !(info.identity() == st.identity() && source.accepts(&info) && anchor_digest(&file, offset)? == *digest) {
                continue;
            }
            let number = rotation_number(n, base);
            let Some(b) = number else {
                let between_any = candidates.iter().zip(&stats).any(|(o_name, o)| {
                    !compressed(o_name)
                        && o.is_some_and(|o| {
                            o.kind() == fsutil::FileKind::Regular
                                && o.uid == source.expected_uid
                                && o.identity() != info.identity()
                                && o.identity() != current.identity()
                                && o.mtime_ns >= info.mtime_ns
                        })
                });
                return Ok(Some(Previous { file, info, between: Vec::new(), skipped: between_any, ancestry }));
            };
            // Numbered rotation (`<base>.<b>`): locate where `current` sits right now (0 = `<base>`,
            // or `k < b` = `<base>.<k>`), open every consecutive file `(k + 1)..b`, and re-verify
            // both endpoints stayed put so a rotation mid-scan can never silently skip a file.
            let (cur_k, cur_name) = if fsutil::stat_at(dir.as_fd(), &name).ok().is_some_and(|s| s.identity() == current.identity()) {
                (0u32, name.clone())
            } else {
                let found = (1..b).find_map(|k| {
                    let cand = numbered_name(k);
                    fsutil::stat_at(dir.as_fd(), &cand)
                        .ok()
                        .filter(|s| s.identity() == current.identity())
                        .map(|_| (k, cand))
                });
                match found {
                    Some(pair) => pair,
                    None => {
                        last_matched = Some((file, info));
                        continue 'scan;
                    }
                }
            };
            if fsutil::stat_at(dir.as_fd(), n).ok().is_none_or(|s| s.identity() != info.identity()) {
                last_matched = Some((file, info));
                continue 'scan;
            }
            let expected = usize::try_from(b.saturating_sub(cur_k).saturating_sub(1)).unwrap_or(usize::MAX);
            let extra_unnumbered = candidates.iter().zip(&stats).any(|(o_name, o)| {
                !compressed(o_name)
                    && rotation_number(o_name, base).is_none()
                    && o.is_some_and(|o| {
                        o.kind() == fsutil::FileKind::Regular
                            && o.uid == source.expected_uid
                            && o.identity() != info.identity()
                            && o.identity() != current.identity()
                            && o.mtime_ns >= info.mtime_ns
                    })
            });
            let mut opened = Vec::new();
            let mut complete = !extra_unnumbered && expected <= MAX_BETWEEN;
            if complete {
                for j in ((cur_k + 1)..b).rev() {
                    let mid_name = numbered_name(j);
                    match fsutil::open_regular_at(dir.as_fd(), &mid_name) {
                        Ok((f, i))
                            if source.accepts(&i)
                                && i.identity() != info.identity()
                                && i.identity() != current.identity()
                                && !opened.iter().any(|(_, prev): &(_, Stat)| prev.identity() == i.identity()) =>
                        {
                            opened.push((f, i));
                        }
                        _ => {
                            complete = false;
                            break;
                        }
                    }
                }
            }
            let stable = fsutil::stat_at(dir.as_fd(), n).ok().is_some_and(|s| s.identity() == info.identity())
                && fsutil::stat_at(dir.as_fd(), &cur_name).ok().is_some_and(|s| s.identity() == current.identity());
            if !stable {
                last_matched = Some((file, info));
                continue 'scan;
            }
            if !complete {
                opened.clear();
            }
            let skipped = (expected > 0 || extra_unnumbered) && opened.is_empty();
            return Ok(Some(Previous { file, info, between: opened, skipped, ancestry }));
        }
        break;
    }
    Ok(last_matched.map(|(file, info)| Previous { file, info, between: Vec::new(), skipped: true, ancestry }))
}

/// The epoch of a file started after `epoch`: the next one, or the one after the
/// latest epoch the consumer read in ([`LineConsumer::read_epoch`]) when that is later.
fn after_read(epoch: i64, read: Option<i64>) -> i64 {
    epoch.saturating_add(1).max(read.map_or(i64::MIN, |r| r.saturating_add(1)))
}

/// The number of a rotated file named `<base>.<number>` (`audit.log.2`: 2; a lower
/// number is a newer file), or `None` for any other name.
fn rotation_number(name: &std::ffi::OsStr, base: &[u8]) -> Option<u32> {
    use std::os::unix::ffi::OsStrExt;
    let rest = name.as_bytes().strip_prefix(base)?.strip_prefix(b".")?;
    if rest.is_empty() || rest.len() > 9 || !rest.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(rest).ok()?.parse().ok()
}

/// Why one file's read stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// The record, byte or consumer budget: more may be waiting.
    Budget,
    /// The end of the file.
    End,
    /// An incomplete last line (it may still be completed).
    Partial,
    /// A full quarantine: the source stalls on the bad record.
    Stalled,
}

/// One file read by a poll.
struct Pass<'f> {
    file: &'f LeasedFile,
    info: Stat,
    epoch: i64,
    /// The cursor's offset in this file before the poll (the commit never goes back
    /// past it) and where the read proof starts.
    floor: u64,
    /// Just after the last line consumed (where the read started, before any).
    next: u64,
    /// SHA-256 of the bytes `[floor, next)`.
    digest: Sha256Hasher,
    /// The anchor at `floor`.
    anchor: String,
    /// The pass starts inside an oversized line that began at this offset (a
    /// [`SkipMarker`] at its start): the rest of that line is discarded first.
    skip_from: Option<u64>,
    /// The custody of the directories walked to this file (root custody only).
    ancestry: Option<fsutil::Ancestry>,
    /// Its lines are of verified origin ([`LineContext::origin_verified`]).
    origin: bool,
    /// Complete lines handed to the consumer from this file in this poll.
    lines: u64,
}

/// Where a skip of an oversized line stopped before its newline (`tail_skip`):
/// the file, the epoch, the line's first offset and how far it was discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SkipMarker {
    dev: u64,
    ino: u64,
    epoch: i64,
    line_start: u64,
    at: u64,
}
impl SkipMarker {
    /// The line start, for a pass of the file `info` in `epoch` that starts at `next`.
    fn starts(&self, info: &Stat, epoch: i64, next: u64) -> Option<u64> {
        ((self.dev, self.ino, self.epoch, self.at) == (info.dev, info.ino, epoch, next)).then_some(self.line_start)
    }
}

/// Discard bytes through the next newline, at most `max`, hashing them into `h`.
/// Returns the bytes discarded and whether the newline was among them. Memory: the
/// reader's own buffer only.
fn skip_through_newline<R: BufRead>(r: &mut R, max: u64, h: &mut Sha256Hasher) -> std::io::Result<(u64, bool)> {
    let mut total = 0u64;
    while total < max {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let room = usize::try_from(max.saturating_sub(total)).unwrap_or(usize::MAX);
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(p) if p < room => (p.saturating_add(1), true),
            _ => (buf.len().min(room), false),
        };
        h.update(buf.get(..take).unwrap_or_default());
        r.consume(take);
        total = total.saturating_add(take as u64);
        if done {
            return Ok((total, true));
        }
    }
    Ok((total, false))
}

/// What a poll shares across its passes.
struct Reader<'a> {
    db: &'a Db,
    cid: &'a str,
    path: &'a Path,
    now_ms: i64,
    max_records: usize,
    max_bytes: u64,
    digests: bool,
    records: usize,
    bytes: u64,
    errors: i64,
    last_error: Option<&'static str>,
    error_digest: Option<String>,
    events: Vec<AgentEvent>,
    /// Oversized lines skipped to their end: file, epoch, first offset, bytes (newline included).
    skipped: Vec<(Stat, i64, u64, u64)>,
    /// Where the last pass read stopped inside an oversized line, if it did.
    mid_skip: Option<SkipMarker>,
}
impl Reader<'_> {
    /// Read complete lines of `pass` from `pass.next` until a budget, the end of the
    /// file or a stall.
    fn read(&mut self, consumer: &mut dyn LineConsumer, pass: &mut Pass<'_>) -> Result<Stop, AgentError> {
        let mut reader = BufReader::with_capacity(65536, pass.file);
        reader.seek(SeekFrom::Start(pass.next))?;
        let begin = pass.next;
        let mut position = pass.next;
        let mut line = Vec::new();
        let mut skip_from = pass.skip_from.take();
        let stop = loop {
            if self.records >= self.max_records || !consumer.ready_for_line() {
                break Stop::Budget;
            }
            let read = self.bytes.saturating_add(position.saturating_sub(begin));
            if read.saturating_add((MAX_LINE + 1) as u64) > self.max_bytes {
                break Stop::Budget;
            }
            if let Some(from) = skip_from {
                // Inside an oversized line: discard through its newline, within the budget.
                let room = self.max_bytes.saturating_sub(read);
                let (n, ended) = skip_through_newline(&mut reader, room, &mut pass.digest)?;
                position = position.saturating_add(n);
                pass.next = position;
                if ended {
                    self.skipped.push((pass.info, pass.epoch, from, position.saturating_sub(from)));
                    skip_from = None;
                } else if n == 0 {
                    // The end of the file inside the line: the rest is discarded when it comes.
                    break Stop::Partial;
                }
                continue;
            }
            line.clear();
            let n = read_line_bounded(&mut reader, MAX_LINE.saturating_add(1), &mut line)?;
            if n == 0 {
                break Stop::End;
            }
            if line.len() > MAX_LINE {
                // Never consumed, never stalled on: skipped through its newline.
                pass.digest.update(&line);
                skip_from = Some(position);
                position = position.saturating_add(n as u64);
                pass.next = position;
                continue;
            }
            if line.last() != Some(&b'\n') {
                break Stop::Partial;
            }
            let start = position;
            let digest = if self.digests { Some(sha256_hex(&line)) } else { None };
            let body = line.get(..line.len().saturating_sub(1)).unwrap_or_default();
            let ctx = LineContext {
                collector_id: self.cid,
                device: pass.info.dev,
                inode: pass.info.ino,
                epoch: pass.epoch,
                start_offset: start,
                line_sha256: digest.as_ref().map_or("", |d| d.as_str()),
                now_ms: self.now_ms,
                path: self.path,
                origin_verified: pass.origin,
            };
            match consumer.consume(&ctx, body) {
                Ok(mut produced) => self.events.append(&mut produced),
                Err(rejection) => {
                    consumer.rejected();
                    let digest = digest.unwrap_or_else(|| sha256_hex(&line));
                    self.errors = self.errors.saturating_add(1);
                    self.last_error = Some("malformed_record");
                    self.error_digest = Some(digest.as_str().to_owned());
                    if !quarantine(
                        self.db,
                        self.cid,
                        &pass.info,
                        pass.epoch,
                        start,
                        digest.as_str(),
                        rejection.code(),
                        line.len(),
                        self.now_ms,
                    )? {
                        self.last_error = Some("quarantine_capacity");
                        break Stop::Stalled;
                    }
                }
            }
            position = position.saturating_add(n as u64);
            pass.next = position;
            self.records += 1;
            // Counted only once the line is taken (a line that stalls on quarantine
            // capacity is read again on the next pass).
            pass.lines = pass.lines.saturating_add(1);
            pass.digest.update(&line);
        };
        self.bytes = self.bytes.saturating_add(pass.next.saturating_sub(begin));
        self.mid_skip = skip_from.map(|line_start| SkipMarker {
            dev: pass.info.dev,
            ino: pass.info.ino,
            epoch: pass.epoch,
            line_start,
            at: pass.next,
        });
        Ok(stop)
    }
}

/// [`poll_bounded`] with the start position of a source that has no saved position.
#[allow(clippy::too_many_arguments)]
pub fn poll_bounded_from(
    db: &mut Db,
    source: &TailSource,
    consumer: &mut dyn LineConsumer,
    sink: &mut dyn EventSink,
    now_ms: i64,
    max_records: usize,
    max_bytes: usize,
    start: StartAt,
) -> Result<PollOutcome, AgentError> {
    if !(MAX_LINE + 1..=64 * 1024 * 1024).contains(&max_bytes) {
        return Err(reject("tail_byte_budget"));
    }
    if !(1..=MAX_RECORDS_PER_POLL).contains(&max_records) {
        return Err(reject("invalid_collector_options"));
    }
    let cid = source.collector_id.as_str();
    // A no-op after the first poll (no page changes, nothing to sync).
    db.prepare_cached("INSERT OR IGNORE INTO tail_cursors(collector_id) VALUES(?1)")?.execute(params![cid])?;
    // Poll time and observed size are written with the final checkpoint on
    // success, or just before an early return, so a successful poll costs one
    // durable commit here instead of up to three. The rows are the same.
    let observed = |c: &spud_store::rusqlite::Connection, size: Option<&Stat>| -> Result<(), AgentError> {
        c.prepare_cached("UPDATE tail_cursors SET last_poll_ms=?2 WHERE collector_id=?1")?.execute(params![cid, now_ms])?;
        if let Some(st) = size {
            c.prepare_cached(
                "INSERT INTO tail_sizes VALUES(?1, ?2, ?3, ?4, ?5) ON CONFLICT(collector_id) DO UPDATE SET
                 device=excluded.device, inode=excluded.inode, bytes=excluded.bytes, observed_ms=excluded.observed_ms",
            )?
            .execute(params![cid, i(st.dev), i(st.ino), i(st.size), now_ms])?;
        }
        Ok(())
    };
    let row = db.prepare_cached("SELECT device, inode, offset, gaps FROM tail_cursors WHERE collector_id=?1")?.query_row(
        params![cid],
        |r| {
            Ok(CursorRow {
                device: to_u64(r.get(0)?),
                inode: to_u64(r.get(1)?),
                offset: to_u64(Some(r.get(2)?)).unwrap_or(0),
                gaps: r.get(3)?,
            })
        },
    )?;
    let opened = if source.custody == Custody::Root {
        fsutil::open_regular_path_custody(&source.path).map(|(f, i, a)| (f, i, Some(a)))
    } else {
        fsutil::open_regular_path(&source.path).map(|(f, i)| (f, i, None))
    };
    let (file, info, ancestry) = match opened {
        Ok((file, info, ancestry)) if source.accepts(&info) => (file, info, ancestry),
        // Renamed away a moment before the new file is made, or replaced between two
        // steps of the open: nothing read, nothing counted as an error.
        Err(fsutil::OpenError::Os(nix::errno::Errno::ENOENT) | fsutil::OpenError::Changed)
            if row.device.is_some() =>
        {
            observed(db, None)?;
            return outcome(db, cid, SOURCE_MISSING, 0, 0);
        }
        _ => {
            observed(db, None)?;
            return fail(db, cid, "source_unavailable");
        }
    };
    let mut offset = row.offset;
    let mut changed =
        row.device.is_some() && (row.device != Some(info.dev) || row.inode != Some(info.ino) || info.size < offset);
    let anchor: Option<(u64, String)> = db
        .prepare_cached("SELECT offset, digest FROM tail_anchors WHERE collector_id=?1")?
        .query_row(params![cid], |r| Ok((to_u64(Some(r.get(0)?)).unwrap_or(0), r.get(1)?)))
        .optional()?;
    let rewritten = match &anchor {
        Some((o, d)) if !changed && *o == offset => *d != anchor_digest(&file, offset)?,
        _ => false,
    };
    let mut epoch = row.gaps;
    let mut started_at: Option<u64> = None;
    let marker: Option<SkipMarker> = db
        .prepare_cached("SELECT device, inode, epoch, line_start, offset FROM tail_skip WHERE collector_id=?1")?
        .query_row(params![cid], |r| {
            Ok((to_u64(r.get(0)?), to_u64(r.get(1)?), r.get::<_, i64>(2)?, to_u64(r.get(3)?), to_u64(r.get(4)?)))
        })
        .optional()?
        .and_then(|(d, n, epoch, s, a)| Some(SkipMarker { dev: d?, ino: n?, epoch, line_start: s?, at: a? }));
    let skip_at = |info: &Stat, epoch: i64, next: u64| marker.as_ref().and_then(|m| m.starts(info, epoch, next));
    // The gap this poll records, if any: said in every outcome from here on.
    let mut lost: Option<&'static str> = None;
    let with_lost = |o: Result<PollOutcome, AgentError>, lost: Option<&'static str>| o.map(|o| PollOutcome { lost, ..o });
    changed = changed || rewritten;
    // A consumer kept in memory reads on from where it stopped, but only in the same
    // file, at the same cursor and epoch, over the same bytes it holds; otherwise
    // nothing is read and the caller polls again with a consumer loaded afresh.
    let resume = consumer.resume_at();
    let mut proof: Option<Sha256Hasher> = None;
    if let Some(r) = &resume {
        let mut h = Sha256Hasher::new();
        let fits = !changed
            && (row.device, row.inode) == (Some(r.device), Some(r.inode))
            && row.gaps == r.epoch
            && row.offset == r.committed
            && r.committed <= r.read_end
            && r.read_end <= info.size
            && window_into(&file, r.committed, r.read_end, &mut h)?
            && h.clone().finish().as_str() == r.window_sha256;
        if !fits {
            return outcome(db, cid, RESUME_REFUSED, 0, 0);
        }
        proof = Some(h);
    }
    // The rotated file, when the cursor is in one and the consumer follows rotations.
    let previous = match (changed, row.device, row.inode) {
        (true, Some(dev), Some(ino)) if consumer.follows_rotation() => {
            find_previous(source, &info, (dev, ino), row.offset, anchor.as_ref())?
        }
        _ => None,
    };
    if changed && previous.is_none() {
        let count: i64 = db
            .prepare_cached("SELECT count(*) FROM gaps WHERE source='tail' AND collector_id=?1")?
            .query_row(params![cid], |r| r.get(0))?;
        // Rows leave once the manager has acknowledged their reports, so this is
        // reached only while 1,000 of them have not got there yet.
        if count >= MAX_SOURCE_RECORDS {
            observed(db, Some(&info))?;
            return outcome(db, cid, "gap_record_capacity", 0, 0);
        }
        let reason = if rewritten { "checkpoint_bytes_changed" } else { "source_changed_or_truncated" };
        lost = Some(reason);
        offset = 0;
        // The file is read from its beginning in an epoch no line was read in before.
        let next = after_read(epoch, consumer.read_epoch());
        // Record loss before attempting admission, including when the sink is full.
        let tx = db.immediate()?;
        record_gap(
            &tx,
            "tail",
            cid,
            reason,
            (row.device, row.inode, Some(row.offset)),
            (Some(info.dev), Some(info.ino)),
            (None, None),
            now_ms,
        )?;
        tx.execute(
            "UPDATE tail_cursors SET device=?2, inode=?3, offset=0, gaps=?4,
             last_error='source_changed_or_truncated' WHERE collector_id=?1",
            params![cid, i(info.dev), i(info.ino), next],
        )?;
        tx.execute("DELETE FROM tail_anchors WHERE collector_id=?1", params![cid])?;
        tx.commit()?;
        epoch = next;
    } else if row.device.is_none() && start == StartAt::End {
        // The identity is saved with the position, after the marker is admitted, so a
        // crash before that leaves the source new and the next poll decides again.
        offset = last_line_end(&file, info.size)?;
        started_at = Some(offset);
    } else if row.device.is_none() {
        db.execute(
            "UPDATE tail_cursors SET device=?2, inode=?3 WHERE collector_id=?1",
            params![cid, i(info.dev), i(info.ino)],
        )?;
    }

    let mut events: Vec<AgentEvent> = Vec::new();
    if let Some(at) = started_at.filter(|at| *at > 0) {
        events.push(start_marker(source, &info, epoch, at, now_ms)?);
    }
    let mut reader = Reader {
        db,
        cid,
        path: &source.path,
        now_ms,
        max_records,
        max_bytes: max_bytes as u64,
        digests: consumer.wants_line_digest(),
        records: 0,
        bytes: 0,
        errors: 0,
        last_error: None,
        error_digest: None,
        events,
        skipped: Vec::new(),
        mid_skip: None,
    };
    // The rotated file from the cursor to its end, when there is one; then the file
    // at the path (from its beginning after a rotated file, otherwise from the
    // cursor, or from where a kept consumer stopped).
    let mut passes: Vec<Pass<'_>> = Vec::new();
    // Rotated files read to an end that is a last line without its newline: that line
    // is never completed now, so it is lost, and recorded as such.
    let mut partial_rotated: Vec<(Stat, u64)> = Vec::new();
    let mut stop = Stop::End;
    let mut path_read = false;
    if let Some(prev) = &previous {
        let saved = anchor.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
        let mut pass = Pass {
            file: &prev.file,
            info: prev.info,
            epoch,
            floor: row.offset,
            next: row.offset,
            digest: Sha256Hasher::new(),
            anchor: saved,
            // The rotated file continues the cursor's file (renamed, or a copy whose bytes
            // before the cursor are the anchor): a skip that stopped in the cursor's file
            // goes on in it, whatever its inode now.
            skip_from: marker
                .filter(|m| (Some(m.dev), Some(m.ino), m.epoch, m.at) == (row.device, row.inode, epoch, row.offset))
                .map(|m| m.line_start),
            ancestry: prev.ancestry,
            origin: source.origin(&prev.info, prev.ancestry),
            lines: 0,
        };
        stop = reader.read(consumer, &mut pass)?;
        passes.push(pass);
        // The rotated files after it, each whole, in the next epoch.
        for (f, i) in &prev.between {
            if !matches!(stop, Stop::End | Stop::Partial) {
                break;
            }
            if let Some(p) = passes.last().filter(|_| stop == Stop::Partial) {
                partial_rotated.push((p.info, p.next));
            }
            let from = epoch;
            epoch = from.saturating_add(1);
            consumer.rotated(from, epoch);
            let mut pass = Pass {
                file: f,
                info: *i,
                epoch,
                floor: 0,
                next: 0,
                digest: Sha256Hasher::new(),
                anchor: anchor_digest(f, 0)?,
                skip_from: None,
                ancestry: prev.ancestry,
                origin: source.origin(i, prev.ancestry),
                lines: 0,
            };
            stop = reader.read(consumer, &mut pass)?;
            passes.push(pass);
        }
    }
    if previous.is_none() || matches!(stop, Stop::End | Stop::Partial) {
        path_read = true;
        let (floor, next, digest) = match (&previous, &resume, proof) {
            (Some(prev), _, _) => {
                if let Some(p) = passes.last().filter(|_| stop == Stop::Partial) {
                    partial_rotated.push((p.info, p.next));
                }
                let from = epoch;
                // The file that followed the last rotated file read is the next epoch.
                // With files skipped between them, the file at the path is not that one:
                // it is numbered after every epoch the consumer read in, so none of its
                // lines is taken for a line of a skipped file, read before.
                let follows = from.saturating_add(1);
                let after = after_read(from, consumer.read_epoch());
                epoch = if prev.skipped || after > follows.saturating_add(1) { after } else { follows };
                consumer.rotated(from, epoch);
                (0, 0, Sha256Hasher::new())
            }
            (None, Some(r), Some(h)) => (r.committed, r.read_end, h),
            _ => (offset, offset, Sha256Hasher::new()),
        };
        let anchor_at_floor = match &anchor {
            Some((o, d)) if previous.is_none() && !changed && *o == floor => d.clone(),
            _ => anchor_digest(&file, floor)?,
        };
        let skip_from = skip_at(&info, epoch, next);
        let origin = source.origin(&info, ancestry);
        let mut pass =
            Pass { file: &file, info, epoch, floor, next, digest, anchor: anchor_at_floor, skip_from, ancestry, origin, lines: 0 };
        stop = reader.read(consumer, &mut pass)?;
        passes.push(pass);
    }
    let budget_exhausted = stop == Stop::Budget;
    let Some(last) = passes.last() else { return Err(reject("tail_no_pass")) };
    let (last_epoch, read_end) = (last.epoch, last.next);
    let finish = consumer.finish(&FinishContext { now_ms, read_end, budget_exhausted })?;
    let Reader {
        records: records_read,
        bytes: bytes_read,
        errors,
        last_error,
        error_digest,
        mut events,
        skipped: oversized,
        mid_skip,
        ..
    } = reader;
    events.extend(finish.events);
    // Rotated files between the cursor's file and the file at the path were not read
    // (lines lost, a `rotated_files_skipped` gap) and the file at the path was.
    let skipped = previous.as_ref().is_some_and(|p| p.skipped) && path_read;
    // The pass the cursor commits in: the one the hold is in (never before its floor),
    // or the last one read. After a skip the cursor never stays behind in the rotated
    // file: it moves to the file at the path in this poll, so the epoch that file was
    // given is decided once (an open group of the rotated file stays open, and is
    // closed by its timeout like any other).
    let (target, commit_offset) = match finish.hold_offset {
        Some(_) if skipped && finish.hold_epoch.is_some_and(|at| at < last_epoch) => (passes.len() - 1, read_end),
        Some(h) => {
            let at = finish.hold_epoch.unwrap_or(last_epoch);
            let k = passes.iter().position(|p| p.epoch == at).unwrap_or(if at < epoch { 0 } else { passes.len() - 1 });
            let p = passes.get(k).ok_or_else(|| reject("tail_no_pass"))?;
            (k, if p.epoch == at { h.clamp(p.floor, p.next) } else if k == 0 { p.floor } else { p.next })
        }
        None => (passes.len() - 1, read_end),
    };
    // Every file read must hold what was read: unchanged, grown by appends, or with
    // only its metadata changed (renamed by a rotation).
    let mut seen = info;
    let (mut renamed, mut again) = (0u64, 0u64);
    for p in &passes {
        let Some(proven) = prove(p)? else {
            observed(db, Some(&info))?;
            return with_lost(fail(db, cid, "source_changed_during_read"), lost);
        };
        renamed += u64::from(proven.renamed);
        again += u64::from(proven.again);
        if p.info.identity() == info.identity() {
            // After a proven append the larger size is the observation.
            seen = proven.after;
        }
    }
    let commit = passes.get(target).ok_or_else(|| reject("tail_no_pass"))?;
    let checkpoint_anchor = anchor_digest(commit.file, commit_offset)?;
    let (commit_info, commit_epoch) = (commit.info, commit.epoch);
    let window = if consumer.keeps_window() && target == passes.len() - 1 {
        Some(window_digest(commit.file, commit_offset, read_end)?)
    } else {
        None
    };
    let (mut accepted, mut duplicates) = (0usize, 0usize);
    if !events.is_empty() {
        match sink.admit(&events) {
            Ok(a) => {
                accepted = a.accepted;
                duplicates = a.duplicates;
            }
            Err(_) => {
                observed(db, Some(&seen))?;
                return with_lost(fail(db, cid, "admission_or_checkpoint_failed"), lost);
            }
        }
    }
    let tx = db.immediate()?;
    observed(&tx, Some(&seen))?;
    if let Some(at) = started_at
        && at > 0
    {
        state::bump(&tx, "tail_started_at_end", 1)?;
    }
    let moved_on = passes.first().zip(passes.last()).is_some_and(|(p, l)| p.epoch < l.epoch && commit_epoch == l.epoch);
    if let (true, Some(prev), Some(p), true) = (skipped, previous.as_ref().map(|p| p.info), passes.first(), moved_on) {
        // The rotated file read is not the last one before the file at the path: said
        // once, when the cursor leaves it for the new one.
        lost = lost.or(Some("rotated_files_skipped"));
        record_gap(
            &tx,
            "tail",
            cid,
            "rotated_files_skipped",
            (Some(prev.dev), Some(prev.ino), Some(p.next)),
            (Some(info.dev), Some(info.ino)),
            (None, None),
            now_ms,
        )?;
    }
    // Recorded once, when the cursor has left that file (a hold in it reads it again).
    for (p, next) in partial_rotated.iter().filter(|(p, _)| passes.get(target).is_some_and(|t| t.info.identity() != p.identity())) {
        lost = lost.or(Some("rotated_file_ended_in_partial_line"));
        record_gap(
            &tx,
            "tail",
            cid,
            "rotated_file_ended_in_partial_line",
            (Some(p.dev), Some(p.ino), Some(*next)),
            (Some(commit_info.dev), Some(commit_info.ino)),
            (None, None),
            now_ms,
        )?;
    }
    // Each oversized line skipped to its end: a gap with its size. Recorded
    // with the commit that moves the cursor past it. Past the gap rows' limit (1,000 not
    // yet acknowledged) the line is still skipped and counted, without a row.
    let through = consumer.read_through();
    for (f, at_epoch, start, bytes) in &oversized {
        if through.is_some_and(|t| (*at_epoch, *start) < t) {
            // Read (and given its gap) by an earlier committed collection: read again
            // only because a held cursor sits before it.
            state::bump(&tx, "tail_oversized_reread_suppressed", 1)?;
            continue;
        }
        lost = lost.or(Some(OVERSIZED_LINE_SKIPPED));
        state::bump(&tx, "tail_oversized_lines_skipped", 1)?;
        let held: i64 = tx
            .prepare_cached("SELECT count(*) FROM gaps WHERE source='tail' AND collector_id=?1")?
            .query_row(params![cid], |r| r.get(0))?;
        if held >= MAX_SOURCE_RECORDS {
            state::bump(&tx, "tail_oversized_gap_rows_full", 1)?;
            continue;
        }
        record_gap(
            &tx,
            "tail",
            cid,
            OVERSIZED_LINE_SKIPPED,
            (Some(f.dev), Some(f.ino), Some(*start)),
            (Some(f.dev), Some(f.ino)),
            (None, Some(bytes.to_string().as_str())),
            now_ms,
        )?;
    }
    // Where a skip stopped inside its line (a restart, or a kept consumer reading on from
    // there, discards the rest first); gone once the line has ended.
    match mid_skip {
        Some(m) => {
            tx.prepare_cached(
                "INSERT INTO tail_skip VALUES(?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(collector_id) DO UPDATE SET
                 device=excluded.device, inode=excluded.inode, epoch=excluded.epoch,
                 line_start=excluded.line_start, offset=excluded.offset",
            )?
            .execute(params![cid, i(m.dev), i(m.ino), m.epoch, i(m.line_start), i(m.at)])?;
        }
        None if marker.is_some() => {
            tx.prepare_cached("DELETE FROM tail_skip WHERE collector_id=?1")?.execute(params![cid])?;
        }
        None => {}
    }
    if previous.is_some() {
        // Each rotation followed with nothing lost (the cursor moved on to a later file):
        // counted, never a gap.
        state::bump(&tx, "tail_rotations_followed", target as u64)?;
    }
    state::bump(&tx, "tail_renamed_during_read", renamed)?;
    if source.custody == Custody::Root {
        // Lines read by the custody they were read under (`tail_origin_root_only`,
        // `tail_origin_group_writable_ancestor`, or the code of an untrusted walk),
        // recorded in this sensor's local `counters` table, so a local status/inspect
        // read shows which rule a machine's audit lines are trusted under, or why not.
        // They are not sent in the remote health summary yet (a separate follow-up).
        for p in passes.iter().filter(|p| p.lines > 0) {
            let code = p.ancestry.map_or("ancestor_unchecked", fsutil::Ancestry::code);
            state::bump(&tx, &format!("tail_origin_{code}"), p.lines)?;
        }
    }
    state::bump(&tx, "tail_append_during_proof", again)?;
    state::bump(&tx, "tail_partial_line_waits", u64::from(stop == Stop::Partial))?;
    tx.prepare_cached(
        "INSERT INTO tail_anchors VALUES(?1, ?2, ?3) ON CONFLICT(collector_id) DO UPDATE SET
         offset=excluded.offset, digest=excluded.digest",
    )?
    .execute(params![cid, i(commit_offset), checkpoint_anchor])?;
    tx.prepare_cached(
        "UPDATE tail_cursors SET device=?7, inode=?8, gaps=?9, offset=?2, last_success_ms=?3, errors=errors+?4,
         last_error=CASE WHEN ?5 IS NULL THEN last_error ELSE ?5 END,
         last_error_digest=CASE WHEN ?5 IS NULL THEN last_error_digest ELSE ?6 END WHERE collector_id=?1",
    )?
    .execute(params![
        cid,
        i(commit_offset),
        now_ms,
        errors,
        last_error,
        error_digest,
        i(commit_info.dev),
        i(commit_info.ino),
        commit_epoch
    ])?;
    consumer.checkpoint(&tx)?;
    if accepted > 0 {
        state::bump(&tx, &format!("tail_{}_accepted", if cid.len() <= 48 { cid } else { "long_id" }), accepted as u64)?;
    }
    tx.commit()?;
    if let Some(window_sha256) = window {
        consumer.committed(Resume {
            device: commit_info.dev,
            inode: commit_info.ino,
            epoch: commit_epoch,
            committed: commit_offset,
            read_end,
            window_sha256,
        });
    }
    let mut out = outcome(db, cid, last_error.unwrap_or("ok"), accepted, duplicates)?;
    out.records_read = records_read;
    out.bytes_read = bytes_read;
    // More is waiting and the next poll gets further: the cursor moved, or a kept
    // consumer reads on from where it stopped.
    let start_at = (row.gaps, row.offset);
    let moved = (commit_epoch, commit_offset) > start_at;
    let read_on = consumer.keeps_window() && (last_epoch, read_end) > start_at;
    out.more = budget_exhausted && (moved || read_on);
    out.lost = lost;
    out.partial = stop == Stop::Partial;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{MemorySink, SinkError};
    use crate::state::{open_state, testutil::tmpdir};
    use std::os::unix::fs::PermissionsExt;

    const NOW: i64 = 1_793_426_400_000;

    /// Test consumer mirroring `normalize_verified_record`: strict JSON, event
    /// ID derived from content only, so identical records deduplicate.
    struct JsonContent;

    impl LineConsumer for JsonContent {
        fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
            let v = spud_proto::strict::parse(line, &spud_proto::strict::Limits::EVENT)
                .map_err(|_| Rejected::new("malformed_record"))?;
            let rule = v
                .get("rule")
                .and_then(|r| r.get("id"))
                .and_then(Value::as_str)
                .ok_or(Rejected::new("malformed_record"))?;
            let data = spud_proto::map_of([("rule", rule)]);
            Ok(vec![AgentEvent::build(Source::Tail, Route::Alert, ctx.now_ms, data).map_err(|_| Rejected::new("enc"))?])
        }
    }

    struct Fx {
        dir: tempfile::TempDir,
        path: PathBuf,
        db: Db,
        sink: MemorySink,
        uid: u32,
    }

    impl Fx {
        fn new(capacity: usize) -> Fx {
            let dir = tmpdir();
            let path = dir.path().join("alerts.json");
            std::fs::write(&path, b"").unwrap();
            let db = open_state(dir.path(), NOW).unwrap();
            Fx { dir, path, db, sink: MemorySink::with_capacity(capacity), uid: spud_store::fs::current_uid() }
        }
        fn source(&self) -> TailSource {
            TailSource::new("local", &self.path, self.uid).unwrap()
        }
        fn poll_n(&mut self, max: usize) -> PollOutcome {
            let src = self.source();
            poll(&mut self.db, &src, &mut JsonContent, &mut self.sink, NOW, max).unwrap()
        }
        fn poll(&mut self) -> PollOutcome {
            self.poll_n(100)
        }
        fn append(&self, data: &[u8]) {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&self.path).unwrap();
            f.write_all(data).unwrap();
        }
        fn reopen(&mut self) {
            let dir = self.dir.path().to_owned();
            let fresh = open_state(&dir, NOW).unwrap();
            let old = std::mem::replace(&mut self.db, fresh);
            drop(old);
        }
        fn count(&self, sql: &str) -> i64 {
            self.db.query_row(sql, [], |r| r.get(0)).unwrap()
        }
        /// `(line start, line bytes)` of each `oversized_line_skipped` gap.
        fn oversized_gaps(&self) -> Vec<(i64, String)> {
            let mut st = self.db.prepare("SELECT old_offset, new_ref FROM gaps WHERE reason='oversized_line_skipped' ORDER BY id").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
        }
    }

    fn line(id: &str) -> Vec<u8> {
        format!("{{\"agent\": {{\"id\": \"001\"}}, \"rule\": {{\"id\": \"{id}\", \"level\": 10}}, \"full_log\": \"Failed password\"}}\n")
            .into_bytes()
    }

    /// Ported from test_collector.py::test_partial_restart_and_duplicates
    #[test]
    fn test_partial_restart_and_duplicates() {
        let mut fx = Fx::new(2);
        let l = line("5712");
        let mut first = l.clone();
        first.extend_from_slice(&l[..20]);
        std::fs::write(&fx.path, &first).unwrap();
        let r = fx.poll();
        assert_eq!((r.accepted, r.health.offset), (1, l.len() as u64));
        fx.append(&l[20..]);
        fx.reopen();
        let r = fx.poll();
        assert_eq!((r.duplicates, r.health.offset), (1, (l.len() * 2) as u64));
        assert_eq!(fx.sink.len(), 1);
    }

    /// Ported from test_collector.py::test_unsafe_sources
    #[test]
    fn test_unsafe_sources() {
        let mut fx = Fx::new(2);
        let other = TailSource::new("other", &fx.path, fx.uid + 1).unwrap();
        assert_eq!(
            poll(&mut fx.db, &other, &mut JsonContent, &mut fx.sink, 1, 100).unwrap().status,
            "source_unavailable"
        );
        let link = fx.dir.path().join("link");
        std::os::unix::fs::symlink(&fx.path, &link).unwrap();
        let s = TailSource::new("link", &link, fx.uid).unwrap();
        assert_eq!(poll(&mut fx.db, &s, &mut JsonContent, &mut fx.sink, 1, 100).unwrap().status, "source_unavailable");
        let dirlink = fx.dir.path().join("dirlink");
        std::os::unix::fs::symlink(fx.dir.path(), &dirlink).unwrap();
        let s = TailSource::new("dir", dirlink.join("alerts.json"), fx.uid).unwrap();
        assert_eq!(poll(&mut fx.db, &s, &mut JsonContent, &mut fx.sink, 1, 100).unwrap().status, "source_unavailable");
        std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(fx.poll().status, "source_unavailable");
        assert_eq!(fx.poll().health.errors, 2);
    }

    /// Ported from test_collector.py::test_search_only_parent
    #[test]
    fn test_search_only_parent() {
        let mut fx = Fx::new(2);
        let parent = fx.dir.path().join("search");
        std::fs::create_dir(&parent).unwrap();
        let target = parent.join("alerts.json");
        std::fs::write(&target, line("1")).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o100)).unwrap();
        let s = TailSource::new("search", &target, fx.uid).unwrap();
        let r = poll(&mut fx.db, &s, &mut JsonContent, &mut fx.sink, NOW, 100);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(r.unwrap().accepted, 1);
    }

    /// Ported from test_collector.py::test_malformed_and_oversized. Changed on purpose: the oversized line no longer stalls the source; it is
    /// skipped and recorded as a gap with its size.
    #[test]
    fn test_malformed_and_oversized() {
        let mut fx = Fx::new(2);
        let mut data = line("1");
        data.extend_from_slice(b"{private invalid}\n");
        data.extend(std::iter::repeat_n(b'x', MAX_LINE + 10));
        data.push(b'\n');
        std::fs::write(&fx.path, &data).unwrap();
        let r = fx.poll();
        assert_eq!((r.accepted, r.health.errors, r.status.as_str()), (1, 1, "malformed_record"));
        assert_eq!(r.lost, Some(OVERSIZED_LINE_SKIPPED));
        assert_eq!(r.health.offset, data.len() as u64);
        assert_eq!(r.health.last_error_digest.as_ref().unwrap().len(), 64);
        assert!(!format!("{r:?}").contains("private invalid"));
        assert_eq!(fx.oversized_gaps(), vec![(line("1").len() as i64 + 18, (MAX_LINE + 11).to_string())]);
    }

    /// Ported from test_collector.py::test_rotation_and_truncation
    #[test]
    fn test_rotation_and_truncation() {
        let mut fx = Fx::new(10);
        std::fs::write(&fx.path, line("1")).unwrap();
        fx.poll();
        std::fs::rename(&fx.path, fx.dir.path().join("old")).unwrap();
        std::fs::write(&fx.path, line("12")).unwrap();
        assert_eq!(fx.poll().health.gaps, 1);
        std::fs::write(&fx.path, b"").unwrap();
        let r = fx.poll();
        assert_eq!((r.health.gaps, r.health.offset), (2, 0));
    }

    /// A full gap table stalls a source only while its rows have not reached the
    /// manager: once their reports are acknowledged the rows go and the source records
    /// the next gap.
    #[test]
    fn acknowledged_gap_rows_never_stall_a_source() {
        let mut fx = Fx::new(10);
        std::fs::write(&fx.path, line("1")).unwrap();
        fx.poll();
        for n in 0..MAX_SOURCE_RECORDS {
            fx.db
                .execute(
                    "INSERT INTO gaps(source,collector_id,reason,observed_ms,reported,report_seq) VALUES('tail','local','r',?1,1,?1+1)",
                    [n],
                )
                .unwrap();
        }
        std::fs::remove_file(&fx.path).unwrap();
        std::fs::write(&fx.path, line("2")).unwrap();
        let r = fx.poll();
        assert_eq!((r.status.as_str(), r.health.gap_records), ("gap_record_capacity", 1000));
        // The manager acknowledges all but the last report.
        assert_eq!(crate::state::release_acknowledged_gaps(&fx.db, MAX_SOURCE_RECORDS - 1).unwrap(), 999);
        let r = fx.poll();
        assert_eq!((r.status.as_str(), r.health.gap_records, r.health.gaps), ("ok", 2, 1));
        assert_eq!(crate::state::gaps_recorded(&fx.db).unwrap(), 1001);
    }

    /// Ported from test_collector.py::test_queue_full_preserves_cursor
    #[test]
    fn test_queue_full_preserves_cursor() {
        let mut fx = Fx::new(2);
        let mut d = line("1");
        d.extend(line("2"));
        std::fs::write(&fx.path, &d).unwrap();
        fx.poll();
        fx.append(&line("3"));
        let before = health(&fx.db, "local").unwrap().offset;
        let r = fx.poll();
        assert_eq!(r.status, "admission_or_checkpoint_failed");
        assert_eq!(r.health.offset, before);
        assert_eq!(fx.sink.len(), 2);
    }

    /// Ported from test_collector_resilience.py::test_rotation_preserves_old_cursor_even_when_admission_fails
    #[test]
    fn test_rotation_preserves_old_cursor_even_when_admission_fails() {
        let mut fx = Fx::new(2);
        let (first, unread) = (line("1"), line("2"));
        let mut d = first.clone();
        d.extend(&unread);
        std::fs::write(&fx.path, &d).unwrap();
        fx.poll_n(1);
        let old = Stat::from_meta(&std::fs::metadata(&fx.path).unwrap());
        fx.poll();
        let old_offset = (first.len() + unread.len()) as u64;
        fx.append(&line("3"));
        std::fs::rename(&fx.path, fx.dir.path().join("old")).unwrap();
        std::fs::write(&fx.path, line("4")).unwrap();
        let new = Stat::from_meta(&std::fs::metadata(&fx.path).unwrap());
        let r = fx.poll();
        assert_eq!(r.health.offset, 0);
        assert_eq!(r.status, "admission_or_checkpoint_failed");
        fx.reopen();
        let gap: (i64, i64, i64, i64, i64, String, i64) = fx
            .db
            .query_row(
                "SELECT old_device, old_inode, old_offset, new_device, new_inode, reason, observed_ms FROM gaps",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .unwrap();
        assert_eq!((gap.0 as u64, gap.1 as u64, gap.2 as u64), (old.dev, old.ino, old_offset));
        assert_eq!((gap.3 as u64, gap.4 as u64), (new.dev, new.ino));
        assert!(!gap.5.is_empty());
        assert_eq!(gap.6, NOW);
    }

    /// Ported from test_collector_resilience.py::test_copytruncate_regrowth_detected_at_checkpoint
    #[test]
    fn test_copytruncate_regrowth_detected_at_checkpoint() {
        let mut fx = Fx::new(3);
        let original = line("1");
        std::fs::write(&fx.path, &original).unwrap();
        fx.poll();
        let before = std::fs::metadata(&fx.path).unwrap();
        let mut replacement = line("2");
        replacement.extend(line("3"));
        assert!(replacement.len() >= original.len());
        std::fs::write(&fx.path, &replacement).unwrap();
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&fx.path).unwrap()),
            std::os::unix::fs::MetadataExt::ino(&before)
        );
        let r = fx.poll();
        assert_eq!(r.health.gaps, 1);
        assert_eq!(r.accepted, 2);
        let gap: (i64, i64, i64) = fx
            .db
            .query_row("SELECT old_inode, old_offset, new_inode FROM gaps", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        let ino = std::os::unix::fs::MetadataExt::ino(&before) as i64;
        assert_eq!(gap, (ino, original.len() as i64, ino));
    }

    /// A consumer that rewrites the source during the read (the Python test
    /// patches `_anchor` to do the same).
    struct Rewriter {
        path: PathBuf,
        done: bool,
    }

    impl LineConsumer for Rewriter {
        fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
            if !self.done {
                self.done = true;
                let mut d = super::tests::line("2");
                d.extend(super::tests::line("3"));
                std::fs::write(&self.path, d).unwrap();
            }
            JsonContent.consume(ctx, line)
        }
    }

    /// Ported from test_collector_resilience.py::test_rewrite_between_read_and_anchor_does_not_skip_replacement
    #[test]
    fn test_rewrite_between_read_and_anchor_does_not_skip_replacement() {
        let mut fx = Fx::new(5);
        std::fs::write(&fx.path, line("1")).unwrap();
        let src = fx.source();
        let mut rw = Rewriter { path: fx.path.clone(), done: false };
        let first = poll(&mut fx.db, &src, &mut rw, &mut fx.sink, NOW, 100).unwrap();
        assert_eq!((first.status.as_str(), first.health.offset, first.accepted), ("source_changed_during_read", 0, 0));
        let second = fx.poll();
        assert_eq!(second.accepted, 2);
    }

    /// Ported from test_collector_resilience.py::test_malformed_is_quarantined_without_raw_evidence
    #[test]
    fn test_malformed_is_quarantined_without_raw_evidence() {
        let mut fx = Fx::new(2);
        let bad = b"{PRIVATE_EVIDENCE invalid}\n".to_vec();
        let good = line("1");
        let mut d = bad.clone();
        d.extend(&good);
        std::fs::write(&fx.path, &d).unwrap();
        let r = fx.poll();
        assert_eq!((r.health.offset, r.accepted), (d.len() as u64, 1));
        let rows: Vec<(String, i64, i64, i64, i64, String, String)> = {
            let mut st = fx
                .db
                .prepare("SELECT collector_id, device, inode, epoch, start_offset, digest, reason FROM tail_quarantine")
                .unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(rows.len(), 1);
        let info = std::fs::metadata(&fx.path).unwrap();
        let row = &rows[0];
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            (row.0.as_str(), row.1 as u64, row.2 as u64, row.3, row.4, row.5.as_str()),
            ("local", info.dev(), info.ino(), 0, 0, sha256_hex(&bad).as_str())
        );
        assert!(!row.6.is_empty());
        assert!(!format!("{row:?}").contains("PRIVATE_EVIDENCE"));
        fx.poll();
        assert_eq!(fx.count("SELECT count(*) FROM tail_quarantine"), 1);
    }

    /// Ported from test_collector_resilience.py::test_quarantine_full_stalls_without_skipping_bad_record
    #[test]
    fn test_quarantine_full_stalls_without_skipping_bad_record() {
        let mut fx = Fx::new(2);
        let bad: Vec<Vec<u8>> = (0..1001).map(|i| format!("{{bad-{i:04}}}\n").into_bytes()).collect();
        let mut d: Vec<u8> = bad.concat();
        d.extend(line("1"));
        std::fs::write(&fx.path, &d).unwrap();
        for _ in 0..11 {
            fx.poll();
        }
        assert_eq!(fx.count("SELECT count(*) FROM tail_quarantine"), 1000);
        let expected: usize = bad[..1000].iter().map(Vec::len).sum();
        assert_eq!(health(&fx.db, "local").unwrap().offset, expected as u64);
        assert_eq!(fx.sink.len(), 0);
        fx.poll();
        assert_eq!(health(&fx.db, "local").unwrap().offset, expected as u64);
    }

    /// Ported from test_collector_resilience.py::test_admission_failure_does_not_advance_over_quarantine
    #[test]
    fn test_admission_failure_does_not_advance_over_quarantine() {
        let mut fx = Fx::new(2);
        let mut d = line("1");
        d.extend(line("2"));
        std::fs::write(&fx.path, &d).unwrap();
        fx.poll();
        let previous = health(&fx.db, "local").unwrap().offset;
        let mut more = b"{bad}\n".to_vec();
        more.extend(line("3"));
        fx.append(&more);
        let r = fx.poll();
        assert_eq!(r.status, "admission_or_checkpoint_failed");
        assert_eq!(r.health.offset, previous);
        fx.poll();
        assert!(fx.count("SELECT count(*) FROM tail_quarantine") <= 1);
    }

    /// Ported from test_collector_resilience.py::test_oversized_line_stalls_before_following_record.
    /// Changed on purpose: one over-long line stopped the source
    /// for good, an attacker's lever. It is now skipped, recorded as a gap with its size
    /// and counted, and the record after it is read.
    #[test]
    fn test_oversized_line_is_skipped_before_following_record() {
        let mut fx = Fx::new(2);
        let mut d = vec![b'x'; MAX_LINE + 1];
        d.push(b'\n');
        d.extend(line("1"));
        std::fs::write(&fx.path, &d).unwrap();
        let r = fx.poll();
        assert_eq!(r.health.offset, d.len() as u64);
        assert_eq!((r.status.as_str(), r.lost, r.accepted), ("ok", Some(OVERSIZED_LINE_SKIPPED), 1));
        assert_eq!(fx.oversized_gaps(), vec![(0, (MAX_LINE + 2).to_string())]);
        assert_eq!(fx.count("SELECT value FROM counters WHERE name='tail_oversized_lines_skipped'"), 1);
        // Its report says the size.
        let mut reports = MemorySink::with_capacity(4);
        crate::health::report_gaps(&fx.db, &mut reports, 4).unwrap();
        let gap = reports.events[0].to_value().unwrap();
        assert_eq!(gap.get("data").and_then(|d| d.get("line_bytes")).and_then(Value::as_u64), Some(MAX_LINE as u64 + 2));
        // Nothing is read twice.
        let r = fx.poll();
        assert_eq!((r.accepted, r.lost, fx.sink.len()), (0, None, 1));
    }

    /// A line longer than a poll's byte budget is skipped over several polls and a
    /// restart: the cursor stays inside it, its rest is never read as a line, the line
    /// after it is read once, and the gap is recorded once.
    #[test]
    fn a_skip_spread_over_polls_and_a_restart_reads_nothing_twice_and_skips_nothing_after() {
        let mut fx = Fx::new(4);
        let long = 3 * MAX_LINE + 7;
        let mut d = line("0");
        d.extend(std::iter::repeat_n(b'x', long));
        d.push(b'\n');
        d.extend(line("1"));
        std::fs::write(&fx.path, &d).unwrap();
        let src = fx.source();
        let mut polls = 0;
        loop {
            polls += 1;
            assert!(polls < 20);
            // A new consumer and a reopened state each time: a restart between polls.
            fx.reopen();
            let r = poll_bounded(&mut fx.db, &src, &mut JsonContent, &mut fx.sink, NOW, 100, MAX_LINE + 1).unwrap();
            assert_eq!(r.health.errors, 0, "the rest of the long line was read as a line");
            if r.health.offset == d.len() as u64 {
                break;
            }
            assert!(r.more || r.partial || r.accepted > 0, "{r:?}");
        }
        assert!(polls >= 4, "{polls}");
        assert_eq!(fx.sink.len(), 2, "line 0 and line 1, each once");
        assert_eq!(fx.count("SELECT count(*) FROM tail_quarantine"), 0);
        assert_eq!(fx.oversized_gaps(), vec![(line("0").len() as i64, (long + 1).to_string())]);
        assert_eq!(fx.count("SELECT count(*) FROM tail_skip"), 0, "the marker goes with the line");
    }

    /// A copy-and-truncate rotation while a skip waits inside a long line: the rest of the
    /// line is in the copy (another inode) and is still skipped, never read as a line.
    #[test]
    fn a_skip_goes_on_in_the_copy_after_a_copytruncate() {
        let mut fx = Fx::new(100);
        let mut d = b"a\n".to_vec();
        d.extend(std::iter::repeat_n(b'x', 3 * MAX_LINE));
        std::fs::write(&fx.path, &d).unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.accepted, r.lost, r.health.offset), (1, None, d.len() as u64));
        fx.append(b"the rest of the long line\nb\n");
        std::fs::copy(&fx.path, fx.dir.path().join("alerts.json.1")).unwrap();
        std::fs::OpenOptions::new().write(true).truncate(true).open(&fx.path).unwrap();
        fx.append(b"c\n");
        fx.reopen();
        let r = lines_poll(&mut fx);
        assert_eq!((r.accepted, r.lost), (2, Some(OVERSIZED_LINE_SKIPPED)), "b and c only: {r:?}");
        assert_eq!(fx.oversized_gaps(), vec![(2, (3 * MAX_LINE + 26).to_string())]);
    }

    /// A long line still being written: the cursor waits inside it, and the rest that
    /// arrives later is skipped through its newline, never read as a line.
    #[test]
    fn a_long_line_still_being_written_is_skipped_when_it_ends() {
        let mut fx = Fx::new(4);
        std::fs::write(&fx.path, vec![b'x'; MAX_LINE + 5]).unwrap();
        let r = fx.poll();
        assert_eq!((r.status.as_str(), r.lost, r.health.offset), ("ok", None, (MAX_LINE + 5) as u64));
        fx.reopen();
        let r = fx.poll();
        assert_eq!((r.lost, r.health.errors), (None, 0));
        fx.append(b"yyy\n");
        fx.append(&line("2"));
        fx.reopen();
        let r = fx.poll();
        assert_eq!((r.lost, r.accepted, r.health.errors), (Some(OVERSIZED_LINE_SKIPPED), 1, 0));
        assert_eq!(fx.oversized_gaps(), vec![(0, (MAX_LINE + 9).to_string())]);
    }

    #[test]
    fn verified_append_during_read_is_accepted() {
        struct Appender {
            path: PathBuf,
            done: bool,
        }
        impl LineConsumer for Appender {
            fn consume(&mut self, ctx: &LineContext<'_>, l: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
                if !self.done {
                    self.done = true;
                    use std::io::Write;
                    let mut f = std::fs::OpenOptions::new().append(true).open(&self.path).unwrap();
                    f.write_all(&line("9")).unwrap();
                }
                JsonContent.consume(ctx, l)
            }
        }
        let mut fx = Fx::new(5);
        std::fs::write(&fx.path, line("1")).unwrap();
        let src = fx.source();
        let mut ap = Appender { path: fx.path.clone(), done: false };
        let r = poll(&mut fx.db, &src, &mut ap, &mut fx.sink, NOW, 1).unwrap();
        assert_eq!((r.status.as_str(), r.accepted), ("ok", 1));
        assert_eq!(fx.poll().accepted, 1);
    }

    #[test]
    fn plain_lines_keep_identical_lines_distinct_and_flag_binary() {
        let mut fx = Fx::new(10);
        std::fs::write(&fx.path, b"same\nsame\n\xff\xfe\n").unwrap();
        let src = fx.source();
        let mut c = LinesConsumer::new(Route::Alert);
        let r = poll(&mut fx.db, &src, &mut c, &mut fx.sink, NOW, 100).unwrap();
        assert_eq!(r.accepted, 3);
        let docs = fx.sink.documents();
        let enc =
            docs[2].get("data").and_then(|d| d.get("line")).and_then(|l| l.get("encoding")).and_then(Value::as_str);
        assert_eq!(enc, Some("base64"));
    }

    /// A collected line goes out with its secrets masked, says how many,
    /// and is counted when its poll commits; the rest of the line stays readable.
    #[test]
    fn collected_lines_are_masked_marked_and_counted() {
        let mut fx = Fx::new(10);
        let secret = b"192.0.2.7 - - [27/Nov/2026:08:00:00 +0000] \"GET /login?user=bob&password=hunter2 HTTP/1.1\" 302 0 \"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlMTIzNDU2\"\n";
        let mut data = secret.to_vec();
        data.extend_from_slice(b"plain line\n");
        std::fs::write(&fx.path, &data).unwrap();
        let src = fx.source();
        let mut c = LinesConsumer::new(Route::Alert);
        assert_eq!(poll(&mut fx.db, &src, &mut c, &mut fx.sink, NOW, 100).unwrap().accepted, 2);
        let docs = fx.sink.documents();
        let d = docs[0].get("data").unwrap();
        let text = d.get("line").and_then(|l| l.get("value")).and_then(Value::as_str).unwrap();
        assert_eq!(
            text,
            "192.0.2.7 - - [27/Nov/2026:08:00:00 +0000] \"GET /login?user=bob&password=[REDACTED] HTTP/1.1\" 302 0 \"Authorization: Bearer [REDACTED]\""
        );
        assert_eq!(d.get("text_masked").and_then(Value::as_u64), Some(2));
        assert!(docs[1].get("data").unwrap().get("text_masked").is_none());
        assert_eq!(crate::state::counter(&fx.db, "tail_text_masked").unwrap(), 1);
    }

    #[test]
    fn tail_events_carry_the_configured_absolute_path() {
        let mut fx = Fx::new(10);
        std::fs::write(&fx.path, b"one\ntwo\n").unwrap();
        let src = fx.source();
        let mut c = LinesConsumer::new(Route::Alert);
        assert_eq!(poll(&mut fx.db, &src, &mut c, &mut fx.sink, NOW, 100).unwrap().accepted, 2);
        let want = src.path.to_str().unwrap();
        assert!(want.starts_with('/'));
        for doc in fx.sink.documents() {
            assert_eq!(doc.get("data").and_then(|d| d.get("path")).and_then(Value::as_str), Some(want));
        }
        // The path is part of the identity: the same line from another file is another event.
        let mut other = LinesConsumer::new(Route::Alert);
        let ctx = LineContext {
            collector_id: "local",
            device: 1,
            inode: 2,
            epoch: 1,
            start_offset: 0,
            line_sha256: "d",
            now_ms: NOW,
            path: std::path::Path::new("/var/log/other.log"),
            origin_verified: false,
        };
        let a = other.consume(&ctx, b"x").unwrap().remove(0);
        let b = other.consume(&LineContext { path: std::path::Path::new("/var/log/else.log"), ..ctx }, b"x").unwrap().remove(0);
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn sink_unavailable_is_admission_failure() {
        let mut fx = Fx::new(5);
        std::fs::write(&fx.path, line("1")).unwrap();
        fx.sink.fail_next = Some(SinkError::Unavailable);
        assert_eq!(fx.poll().status, "admission_or_checkpoint_failed");
        assert_eq!(fx.poll().accepted, 1);
    }

    fn lines_poll(fx: &mut Fx) -> PollOutcome {
        let src = fx.source();
        poll(&mut fx.db, &src, &mut LinesConsumer::new(Route::RetainOnly), &mut fx.sink, NOW, 100).unwrap()
    }
    fn set_mtime(path: &Path, secs: u64) {
        let f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)).unwrap();
    }

    /// Wait until a change of `path` gets a later change time than it has now. The kernel may
    /// stamp files from a coarse clock (a tick of up to 10 ms), so two changes made one after
    /// the other can carry the same time.
    fn wait_for_a_later_ctime(path: &Path) {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let ctime = |m: std::fs::Metadata| (m.ctime(), m.ctime_nsec());
        let now = ctime(std::fs::metadata(path).unwrap());
        let mut scratch = tempfile::tempfile().unwrap();
        let started = std::time::Instant::now();
        loop {
            scratch.write_all(b"x").unwrap();
            if ctime(scratch.metadata().unwrap()) > now {
                return;
            }
            assert!(started.elapsed() < std::time::Duration::from_millis(200), "the change time did not advance");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The rotation renames the file while it is being read: only its metadata changed,
    /// what was read is still there, and the poll commits. The path is then missing for a
    /// moment (`source_missing`, no error counted), and the new file is followed.
    #[test]
    fn a_rename_during_the_read_is_proven_and_the_rotation_followed() {
        struct RenameOnFirst {
            from: PathBuf,
            to: PathBuf,
            done: bool,
        }
        impl LineConsumer for RenameOnFirst {
            fn follows_rotation(&self) -> bool {
                true
            }
            fn consume(&mut self, ctx: &LineContext<'_>, l: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
                if !self.done {
                    self.done = true;
                    wait_for_a_later_ctime(&self.from);
                    std::fs::rename(&self.from, &self.to).unwrap();
                }
                LinesConsumer::new(Route::RetainOnly).consume(ctx, l)
            }
        }
        use std::io::Write;
        let mut fx = Fx::new(100);
        std::fs::write(&fx.path, b"one\ntwo\n").unwrap();
        let src = fx.source();
        let rotated = fx.dir.path().join("alerts.json.1");
        let mut c = RenameOnFirst { from: fx.path.clone(), to: rotated.clone(), done: false };
        let r = poll(&mut fx.db, &src, &mut c, &mut fx.sink, NOW, 100).unwrap();
        assert_eq!((r.status.as_str(), r.accepted, r.health.errors), ("ok", 2, 0));
        assert_eq!(state::counter(&fx.db, "tail_renamed_during_read").unwrap(), 1);
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.health.errors, r.lost), (SOURCE_MISSING, 0, None));
        std::fs::OpenOptions::new().append(true).open(&rotated).unwrap().write_all(b"three\n").unwrap();
        std::fs::write(&fx.path, b"four\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost), ("ok", 2, None));
        assert_eq!((state::counter(&fx.db, "tail_rotations_followed").unwrap(), r.health.gap_records), (1, 0));
    }

    /// A missing file is `source_missing` only for a source that had one; a source that
    /// never found its file, or a file that cannot be used, is `source_unavailable`.
    #[test]
    fn missing_is_told_apart_from_unavailable() {
        let mut fx = Fx::new(10);
        std::fs::remove_file(&fx.path).unwrap();
        assert_eq!(lines_poll(&mut fx).status, "source_unavailable");
        std::fs::write(&fx.path, b"x\n").unwrap();
        assert_eq!(lines_poll(&mut fx).status, "ok");
        std::fs::remove_file(&fx.path).unwrap();
        assert_eq!(lines_poll(&mut fx).status, SOURCE_MISSING);
        std::fs::write(&fx.path, b"x\n").unwrap();
        std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(lines_poll(&mut fx).status, "source_unavailable");
    }

    /// A file renamed before the first read of it committed (its cursor at 0, no anchor
    /// yet) is still found by its inode: no gap.
    #[test]
    fn a_file_renamed_before_its_first_commit_is_followed() {
        let mut fx = Fx::new(10);
        std::fs::write(&fx.path, b"one\n").unwrap();
        fx.sink.fail_next = Some(SinkError::Unavailable);
        assert_eq!(lines_poll(&mut fx).status, "admission_or_checkpoint_failed");
        std::fs::rename(&fx.path, fx.dir.path().join("alerts.json.1")).unwrap();
        std::fs::write(&fx.path, b"two\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost, r.health.gap_records), ("ok", 2, None, 0));
    }

    /// Rotated twice since the last read: the rest of the cursor's file, then the file
    /// between (still there, numbered), then the new one are read. No gap.
    #[test]
    fn a_rotated_file_between_two_reads_is_read_too() {
        let mut fx = Fx::new(100);
        let n = |k: &str| fx.dir.path().join(format!("alerts.json.{k}"));
        let (one, two) = (n("1"), n("2"));
        std::fs::write(&fx.path, b"one\n").unwrap();
        assert_eq!(lines_poll(&mut fx).accepted, 1);
        std::io::Write::write_all(&mut std::fs::OpenOptions::new().append(true).open(&fx.path).unwrap(), b"one more\n").unwrap();
        std::fs::rename(&fx.path, &one).unwrap();
        std::fs::write(&fx.path, b"between\n").unwrap();
        std::fs::rename(&one, &two).unwrap();
        std::fs::rename(&fx.path, &one).unwrap();
        set_mtime(&two, 1000);
        set_mtime(&one, 2000);
        std::fs::write(&fx.path, b"three\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost, r.health.gap_records), ("ok", 3, None, 0));
        assert_eq!(state::counter(&fx.db, "tail_rotations_followed").unwrap(), 2);
        assert_eq!(lines_poll(&mut fx).accepted, 0, "nothing twice");
    }

    /// The same with every file written within one tick of the file system's clock
    /// (equal time stamps): the file between is still told by its number, and read.
    #[test]
    fn a_file_between_with_the_same_time_stamp_is_read_too() {
        let mut fx = Fx::new(100);
        let n = |k: &str| fx.dir.path().join(format!("alerts.json.{k}"));
        let (one, two) = (n("1"), n("2"));
        std::fs::write(&fx.path, b"one\n").unwrap();
        assert_eq!(lines_poll(&mut fx).accepted, 1);
        std::fs::rename(&fx.path, &one).unwrap();
        std::fs::write(&fx.path, b"between\n").unwrap();
        std::fs::rename(&one, &two).unwrap();
        std::fs::rename(&fx.path, &one).unwrap();
        set_mtime(&two, 1000);
        set_mtime(&one, 1000);
        std::fs::write(&fx.path, b"three\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost, r.health.gap_records), ("ok", 2, None, 0));
    }

    /// Rotated twice to names that carry no number (dated), both with the same time
    /// stamp: the file between cannot be put in order, so it is not read, and the gap
    /// says so, once.
    #[test]
    fn a_file_between_that_cannot_be_ordered_is_a_gap() {
        let mut fx = Fx::new(100);
        let n = |k: &str| fx.dir.path().join(format!("alerts.json-{k}"));
        let (first, second) = (n("20261110"), n("20261111"));
        std::fs::write(&fx.path, b"one\n").unwrap();
        assert_eq!(lines_poll(&mut fx).accepted, 1);
        std::fs::rename(&fx.path, &first).unwrap();
        std::fs::write(&fx.path, b"never read\n").unwrap();
        std::fs::rename(&fx.path, &second).unwrap();
        set_mtime(&first, 1000);
        set_mtime(&second, 1000);
        std::fs::write(&fx.path, b"three\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost), ("ok", 1, Some("rotated_files_skipped")));
        assert_eq!((r.health.gap_records, state::counter(&fx.db, "tail_rotations_followed").unwrap()), (1, 1));
        assert_eq!(lines_poll(&mut fx).lost, None, "said once");
    }

    /// An older rotated file (a higher number) with the same time stamp as the cursor's
    /// file came before it: not a skipped file.
    #[test]
    fn an_older_file_with_the_same_time_stamp_is_not_a_gap() {
        let mut fx = Fx::new(100);
        let n = |k: &str| fx.dir.path().join(format!("alerts.json.{k}"));
        let (one, two) = (n("1"), n("2"));
        std::fs::write(&two, b"older\n").unwrap();
        std::fs::set_permissions(&two, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&fx.path, b"one\n").unwrap();
        assert_eq!(lines_poll(&mut fx).accepted, 1);
        std::fs::rename(&fx.path, &one).unwrap();
        set_mtime(&two, 1000);
        set_mtime(&one, 1000);
        std::fs::write(&fx.path, b"two\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost, r.health.gap_records), ("ok", 1, None, 0));
    }

    #[test]
    fn rotated_files_are_numbered_by_their_suffix() {
        let n = |s: &str| rotation_number(std::ffi::OsStr::new(s), b"audit.log");
        assert_eq!((n("audit.log.1"), n("audit.log.12")), (Some(1), Some(12)));
        assert_eq!((n("audit.log"), n("audit.log."), n("audit.log-20261111"), n("audit.log.1.gz")), (None, None, None, None));
        assert_eq!(n("audit.log.1234567890"), None);
    }

    /// A compressed copy made from an older file after a rotation is newer than the file
    /// the cursor is in, but is not a file that was skipped.
    #[test]
    fn a_compressed_copy_is_not_a_skipped_file() {
        let mut fx = Fx::new(100);
        let n = |k: &str| fx.dir.path().join(format!("alerts.json.{k}"));
        let (one, two) = (n("1"), n("2.gz"));
        std::fs::write(&fx.path, b"one\n").unwrap();
        assert_eq!(lines_poll(&mut fx).accepted, 1);
        std::fs::rename(&fx.path, &one).unwrap();
        std::fs::write(&two, b"\x1f\x8b").unwrap();
        set_mtime(&one, 1000);
        set_mtime(&two, 2000);
        std::fs::write(&fx.path, b"two\n").unwrap();
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted, r.lost, r.health.gap_records), ("ok", 1, None, 0));
    }

    fn st(uid: u32, perm: u32) -> Stat {
        Stat { dev: 1, ino: 2, mode: 0o100000 | perm, nlink: 1, uid, gid: 4, size: 0, mtime_ns: 0, ctime_ns: 0 }
    }

    /// Records whether each line came in as of verified origin.
    struct Origins(Vec<bool>);
    impl LineConsumer for Origins {
        fn follows_rotation(&self) -> bool {
            true
        }
        fn consume(&mut self, ctx: &LineContext<'_>, l: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
            self.0.push(ctx.origin_verified);
            LinesConsumer::new(Route::RetainOnly).consume(ctx, l)
        }
    }

    /// The test's own files, held as root custody holds root's: the open checks are the
    /// same (owner, `mode & 0o022`), only the owner is the test's (it cannot make root's).
    fn rooted(fx: &Fx) -> TailSource {
        TailSource { custody: Custody::Root, ..fx.source() }
    }

    fn origin_lines(fx: &Fx) -> u64 {
        state::counters(&fx.db).unwrap().into_iter().filter(|(n, _)| n.starts_with("tail_origin_")).map(|(_, v)| v).sum()
    }

    #[test]
    fn root_custody_is_only_for_root_and_refuses_group_writable_files() {
        assert_eq!(TailSource::new("a", "/var/log/audit/audit.log", 1000).unwrap().with_root_custody().unwrap_err().code(), "root_custody_owner");
        let root = TailSource::new("a", "/var/log/audit/audit.log", 0).unwrap().with_root_custody().unwrap();
        assert_eq!(root.custody, Custody::Root);
        // Ubuntu's auditd writes its log root:adm 0640 and rotates it to 0440 (log_group = adm).
        for (perm, ok) in [(0o640, true), (0o440, true), (0o600, true), (0o660, false), (0o642, false), (0o646, false), (0o620, false)] {
            assert_eq!(root.accepts(&st(0, perm)), ok, "{perm:o}");
        }
        assert!(!root.accepts(&st(1000, 0o640)), "another owner");
        // Every other source keeps its check: group-writable is accepted, world-writable not.
        let owner = TailSource::new("t", "/var/log/app.log", 0).unwrap();
        assert_eq!(owner.custody, Custody::Owner);
        assert!(owner.accepts(&st(0, 0o660)) && !owner.accepts(&st(0, 0o642)));
    }

    #[test]
    fn origin_needs_root_custody_a_root_only_file_and_verified_directories() {
        use fsutil::Ancestry;
        let root = TailSource::new("a", "/var/log/audit/audit.log", 0).unwrap().with_root_custody().unwrap();
        assert!(root.origin(&st(0, 0o640), Some(Ancestry::RootOnly)));
        assert!(root.origin(&st(0, 0o440), Some(Ancestry::RootGroupWritableAbove)));
        assert!(!root.origin(&st(0, 0o640), Some(Ancestry::Untrusted("ancestor_not_root"))));
        assert!(!root.origin(&st(0, 0o640), Some(Ancestry::Untrusted("parent_group_writable"))));
        assert!(!root.origin(&st(0, 0o640), None));
        assert!(!root.origin(&st(0, 0o660), Some(Ancestry::RootOnly)));
        assert!(!root.origin(&st(0, 0o642), Some(Ancestry::RootOnly)));
        let owner = TailSource::new("t", "/var/log/audit/audit.log", 0).unwrap();
        assert!(!owner.origin(&st(0, 0o640), Some(Ancestry::RootOnly)), "never without root custody");
        // Not root's file, even under root custody built by hand.
        let foreign = TailSource { expected_uid: 5, ..root };
        assert!(!foreign.origin(&st(5, 0o640), Some(Ancestry::RootOnly)));
    }

    /// Site 1 (`open_source`) and site 4 (the open of the path in every poll).
    #[test]
    fn a_group_writable_file_at_the_path_is_refused_in_root_custody_only() {
        let mut fx = Fx::new(100);
        std::fs::write(&fx.path, b"one\n").unwrap();
        std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(open_source_in(&fx.path, fx.uid, Custody::Root).is_ok());
        let rooted = rooted(&fx);
        let mut c = Origins(Vec::new());
        let r = poll(&mut fx.db, &rooted, &mut c, &mut fx.sink, NOW, 100).unwrap();
        assert_eq!((r.status.as_str(), r.accepted), ("ok", 1));
        // Read, but not of verified origin: the test's files and directories are not root's.
        assert_eq!(c.0, [false]);
        assert_eq!(origin_lines(&fx), 1, "the lines are counted by the custody they were read under");
        std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(open_source_in(&fx.path, fx.uid, Custody::Root).unwrap_err().code(), "unsafe_source_file");
        assert!(open_source(&fx.path, fx.uid).is_ok(), "the plain check is unchanged");
        fx.append(b"two\n");
        let r = poll(&mut fx.db, &rooted, &mut Origins(Vec::new()), &mut fx.sink, NOW, 100).unwrap();
        assert_eq!(r.status.as_str(), "source_unavailable");
        // The same file under the plain check is read on.
        let r = lines_poll(&mut fx);
        assert_eq!((r.status.as_str(), r.accepted), ("ok", 1));
        // Other sources' lines are never counted by custody.
        assert_eq!(origin_lines(&fx), 1);
    }

    /// Site 2: a rotated file found by name is not taken when it is group-writable.
    #[test]
    fn a_group_writable_rotated_file_is_not_followed_in_root_custody() {
        for (custody, followed) in [(Custody::Owner, true), (Custody::Root, false)] {
            let mut fx = Fx::new(100);
            std::fs::write(&fx.path, b"one\n").unwrap();
            std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o640)).unwrap();
            let src = TailSource { custody, ..fx.source() };
            let poll_with = |fx: &mut Fx| poll(&mut fx.db, &src, &mut Origins(Vec::new()), &mut fx.sink, NOW, 100).unwrap();
            assert_eq!(poll_with(&mut fx).accepted, 1);
            fx.append(b"two\n");
            let rotated = fx.dir.path().join("alerts.json.1");
            std::fs::rename(&fx.path, &rotated).unwrap();
            std::fs::set_permissions(&rotated, std::fs::Permissions::from_mode(0o660)).unwrap();
            std::fs::write(&fx.path, b"three\n").unwrap();
            std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o640)).unwrap();
            let r = poll_with(&mut fx);
            if followed {
                assert_eq!((r.status.as_str(), r.accepted, r.lost), ("ok", 2, None), "{custody:?}");
            } else {
                // Not read: the loss is said (a gap), never read as root's.
                assert_eq!((r.status.as_str(), r.accepted, r.lost), ("ok", 1, Some("source_changed_or_truncated")));
                assert_eq!(r.health.gap_records, 1);
            }
        }
    }

    /// Site 3: a rotated file between, opened through the directory, is refused when it
    /// is group-writable; none of the files between is read and the skip is a gap.
    #[test]
    fn a_group_writable_file_between_is_skipped_in_root_custody() {
        for (custody, lost) in [(Custody::Owner, None), (Custody::Root, Some("rotated_files_skipped"))] {
            let mut fx = Fx::new(100);
            let n = |k: &str| fx.dir.path().join(format!("alerts.json.{k}"));
            let (one, two) = (n("1"), n("2"));
            std::fs::write(&fx.path, b"one\n").unwrap();
            std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o640)).unwrap();
            let src = TailSource { custody, ..fx.source() };
            let poll_with = |fx: &mut Fx| poll(&mut fx.db, &src, &mut Origins(Vec::new()), &mut fx.sink, NOW, 100).unwrap();
            assert_eq!(poll_with(&mut fx).accepted, 1);
            fx.append(b"one more\n");
            std::fs::rename(&fx.path, &one).unwrap();
            std::fs::write(&fx.path, b"between\n").unwrap();
            std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o660)).unwrap();
            std::fs::rename(&one, &two).unwrap();
            std::fs::rename(&fx.path, &one).unwrap();
            set_mtime(&two, 1000);
            set_mtime(&one, 2000);
            std::fs::write(&fx.path, b"three\n").unwrap();
            std::fs::set_permissions(&fx.path, std::fs::Permissions::from_mode(0o640)).unwrap();
            let r = poll_with(&mut fx);
            assert_eq!((r.status.as_str(), r.lost), ("ok", lost), "{custody:?}");
            // Owner: one more, between, three. Root: one more and three; "between" is lost.
            assert_eq!(r.accepted, if lost.is_none() { 3 } else { 2 });
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
        /// Property: the committed offset never exceeds the bytes durably
        /// admitted, and always lands on a line boundary.
        #[test]
        fn cursor_never_passes_unadmitted_input(chunks in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200), 1..6)) {
            let mut fx = Fx::new(10_000);
            let mut all = Vec::new();
            for c in &chunks {
                fx.append(c);
                all.extend_from_slice(c);
                let src = fx.source();
                let mut lc = LinesConsumer::new(Route::RetainOnly);
                let r = poll(&mut fx.db, &src, &mut lc, &mut fx.sink, NOW, 1000).unwrap();
                let off = r.health.offset as usize;
                proptest::prop_assert!(off <= all.len());
                proptest::prop_assert!(off == 0 || all[off - 1] == b'\n');
                let lines = all[..off].iter().filter(|&&b| b == b'\n').count();
                proptest::prop_assert_eq!(fx.sink.len(), lines);
            }
        }
    }
}
