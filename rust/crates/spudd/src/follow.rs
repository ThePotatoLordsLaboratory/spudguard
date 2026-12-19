//! Follows one append-only JSON-lines source, such as an alert log, read-only.
//!
//! **A replaced file is finished before the new one is started.** The follower keeps its
//! descriptor open. When the path is renamed, replaced or unlinked it keeps reading the old
//! file to its end, waits for [`ROTATION_QUIET_POLLS`] polls with nothing new, and only
//! then moves to the file now at the path. A reader that is hours behind at rotation
//! therefore loses nothing while the process keeps running.
//!
//! **Nothing is skipped silently.** A truncated or rewritten file, a file replaced while
//! the follower was stopped, an unfinished last line in a replaced file and every
//! over-long line come back as [`Gap`]s or counts for the caller to store.
//!
//! **The position moves only when the caller says so.** [`Follower::poll`] reads from the
//! current position and moves nothing. The caller stores the lines durably, calls
//! [`Follower::advance`], then saves the returned [`Position`] with [`FollowStore::commit`].
//! A crash in between replays the same lines, so the consumer must deduplicate.
//!
//! **Limit.** If the process stops while it is behind and the file is replaced before it
//! starts again, the unread tail is not read. That is recorded as a
//! [`GapReason::ReplacedWhileStopped`] gap with the old file identity and offset, so the
//! tail can be replayed from wherever the old file was kept.
//!
//! **Paths a source has opened** are kept beside its cursor (`follow_paths`, additive: created
//! with `IF NOT EXISTS` outside the migrations, so an older build opens the store and ignores
//! the table). [`FollowStore::path_history`] tells a caller whether the path it is about to open
//! was opened by this source before, which lets an input be pointed at a new file and begin at
//! that file's end ([`crate::feeds`] `new_path_start = "end"`) without ever skipping a path that
//! already has a stored position.
//!
//! No listener, network, scheduler or write to the source. Time is injected.
use crate::{Error, Result};
use serde::Serialize;
use spud_store::{
    Db, DbPath, OpenOptions, migrate,
    migrate::Migration,
    open_rw,
    rusqlite::{OptionalExtension, params},
};
use std::{
    fs::File,
    io::ErrorKind,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Most lines one poll returns.
pub const MAX_BATCH_LINES: usize = 1000;
/// Most bytes one poll reads.
pub const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Longest line returned. Longer lines are counted and skipped.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// The largest line limit a follower may be given ([`Follower::with_max_line`]).
pub const MAX_LINE_LIMIT: usize = 1024 * 1024;
/// Bytes before the offset that are hashed to recognise a rewritten file.
pub const ANCHOR_BYTES: u64 = 4096;
/// Polls with nothing new, after the path was replaced, before the old file is left.
pub const ROTATION_QUIET_POLLS: u8 = 2;
/// Most gap rows kept per store. Further gaps are counted in `gaps_unrecorded`.
pub const MAX_GAP_ROWS: i64 = 4096;
const MAX_DB_BYTES: u64 = 8 * 1024 * 1024;
/// Paths kept per source in `follow_paths`; past it the longest-known go first.
pub const MAX_PATHS_PER_SOURCE: i64 = 64;
const PATHS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS follow_paths(source TEXT NOT NULL, path BLOB NOT NULL, \
     first_opened REAL NOT NULL, PRIMARY KEY(source,path))";

/// Whether a source opened a path before ([`FollowStore::path_history`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathHistory {
    /// This source opened this path before.
    Seen,
    /// This source never opened this path: it has no position at all, or its position belongs to
    /// another path it recorded.
    NeverSeen,
    /// This source has a position but no recorded path (a store an older build wrote): the
    /// position may well belong to this path, so it is treated as seen by every caller that
    /// would otherwise skip something.
    Unrecorded,
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0;
const O_NONBLOCK: i32 = 0o4000;

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "follow",
    sql: "CREATE TABLE follow_cursor(source TEXT PRIMARY KEY, dev TEXT NOT NULL, ino TEXT NOT NULL, \
          offset INTEGER NOT NULL, discarding INTEGER NOT NULL, anchor TEXT NOT NULL, updated REAL NOT NULL);\
          CREATE TABLE follow_gaps(id INTEGER PRIMARY KEY, source TEXT NOT NULL, dev TEXT NOT NULL, \
          ino TEXT NOT NULL, offset INTEGER NOT NULL, lost_bytes INTEGER, reason TEXT NOT NULL, observed REAL NOT NULL);\
          CREATE TABLE follow_counters(source TEXT NOT NULL, name TEXT NOT NULL, value INTEGER NOT NULL, \
          PRIMARY KEY(source,name));",
}];

/// Where reading continues: a file identity, an offset in it and a check on what precedes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Position {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    /// True when `offset` is inside an over-long line that is being skipped.
    pub discarding: bool,
    /// sha256 of up to [`ANCHOR_BYTES`] bytes before `offset`.
    pub anchor: String,
}

/// Why bytes were not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum GapReason {
    /// The file at the path changed while the follower was not running.
    ReplacedWhileStopped,
    /// The same file became shorter than the offset.
    Truncated,
    /// The same file no longer holds the bytes that were read before the offset.
    Rewritten,
    /// A replaced file ended in a line that was never finished.
    UnfinishedLineAtRotation,
}
impl GapReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::ReplacedWhileStopped => "replaced_while_stopped",
            Self::Truncated => "truncated",
            Self::Rewritten => "rewritten",
            Self::UnfinishedLineAtRotation => "unfinished_line_at_rotation",
        }
    }
}

/// Bytes that were not read, with the file identity and offset where reading had stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    /// Known only when the old file could still be measured.
    pub lost_bytes: Option<u64>,
    pub reason: GapReason,
}

/// Where a follower with no saved position begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Read the whole existing file.
    Beginning,
    /// Skip what is already there and begin at the last line start.
    End,
}

enum Step {
    Stay { offset: u64, discarding: bool },
    Switch { file: File, dev: u64, ino: u64 },
}

/// One poll's result. Pass it to [`Follower::advance`] once `lines` are stored durably.
pub struct Batch {
    /// Complete lines without their newline, each at most [`MAX_LINE_BYTES`].
    pub lines: Vec<Vec<u8>>,
    /// Lines longer than [`MAX_LINE_BYTES`] that were skipped.
    pub oversize_lines: u32,
    pub gaps: Vec<Gap>,
    step: Step,
    generation: u64,
    moved: bool,
}
impl Batch {
    /// True when the poll moved to the file now at the path.
    pub fn switched(&self) -> bool {
        matches!(self.step, Step::Switch { .. })
    }
    /// True when the poll found nothing at all: no bytes consumed, no gap, no new file.
    /// A batch can carry no lines and still not be idle (blank lines, or the middle of an
    /// over-long line); it must be advanced like any other.
    pub fn is_idle(&self) -> bool {
        !self.moved
    }
}

/// Reads one source path. Holds the open file so a replaced file can still be finished.
pub struct Follower {
    path: PathBuf,
    file: File,
    dev: u64,
    ino: u64,
    offset: u64,
    discarding: bool,
    anchor: String,
    quiet: u8,
    generation: u64,
    /// Longest line read; longer ones are counted as over-long ([`MAX_LINE_BYTES`] unless the
    /// caller gave another, [`Follower::with_max_line`]).
    max_line: usize,
}

fn open_source(path: &Path) -> Result<(File, u64, u64, u64)> {
    let before = std::fs::symlink_metadata(path).map_err(|_| Error::new("follow_source_unavailable"))?;
    if !before.is_file() {
        return Err(Error::new("follow_source_refused"));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::new("follow_source_unavailable"))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(Error::new("follow_source_changed"));
    }
    Ok((file, meta.dev(), meta.ino(), meta.len()))
}

fn read_at_most(file: &File, offset: u64, want: usize) -> Result<Vec<u8>> {
    #[cfg(test)]
    tests::MOST_READ.with(|most| most.set(most.get().max(want)));
    let mut buf = vec![0u8; want];
    let mut filled = 0usize;
    while filled < want {
        let Some(space) = buf.get_mut(filled..) else { break };
        match file.read_at(space, offset.saturating_add(filled as u64)) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn anchor(file: &File, offset: u64) -> Result<String> {
    let len = offset.min(ANCHOR_BYTES);
    let want = usize::try_from(len).map_err(|_| Error::new("follow_offset_range"))?;
    let bytes = read_at_most(file, offset.saturating_sub(len), want)?;
    if bytes.len() != want {
        return Err(Error::new("follow_source_changed"));
    }
    Ok(spud_proto::digest::sha256_hex(&bytes).as_str().to_owned())
}

/// The start of the last line that begins at or before `size`.
fn line_start_before(file: &File, size: u64) -> Result<(u64, bool)> {
    let window = size.min(MAX_LINE_BYTES as u64 + 1);
    let begin = size.saturating_sub(window);
    let want = usize::try_from(window).map_err(|_| Error::new("follow_offset_range"))?;
    let bytes = read_at_most(file, begin, want)?;
    match bytes.iter().rposition(|b| *b == b'\n') {
        Some(n) => Ok((begin.saturating_add(n as u64).saturating_add(1), false)),
        None if begin == 0 => Ok((0, false)),
        // Inside a line longer than the limit: skip to its end without counting it twice.
        None => Ok((size, true)),
    }
}

/// Complete lines in `buf`, the count of over-long lines, bytes consumed and the skip state.
fn split(buf: &[u8], mut discarding: bool, max_lines: usize, max_line: usize) -> (Vec<Vec<u8>>, u32, usize, bool) {
    let mut lines = Vec::new();
    let mut oversize = 0u32;
    let mut consumed = 0usize;
    while lines.len() < max_lines {
        let rest = buf.get(consumed..).unwrap_or_default();
        if rest.is_empty() {
            break;
        }
        match rest.iter().position(|b| *b == b'\n') {
            Some(n) => {
                let line = rest.get(..n).unwrap_or_default();
                if discarding {
                    discarding = false;
                } else if line.len() > max_line {
                    oversize = oversize.saturating_add(1);
                } else if !line.is_empty() {
                    lines.push(line.to_vec());
                }
                consumed = consumed.saturating_add(n).saturating_add(1);
            }
            None => {
                if discarding {
                    consumed = buf.len();
                } else if rest.len() > max_line {
                    oversize = oversize.saturating_add(1);
                    discarding = true;
                    consumed = buf.len();
                }
                break;
            }
        }
    }
    (lines, oversize, consumed, discarding)
}

impl Follower {
    /// Opens `path` (absolute, a regular file, never a symlink). `resume` is the last
    /// committed position, if any. Gaps found while resuming are returned for the caller
    /// to commit; reading then starts at the beginning of the file now at the path.
    pub fn open(path: &Path, resume: Option<&Position>, start: Start) -> Result<(Self, Vec<Gap>)> {
        if !path.is_absolute() {
            return Err(Error::new("follow_absolute_path_required"));
        }
        let (file, dev, ino, size) = open_source(path)?;
        let mut gaps = Vec::new();
        let (offset, discarding) = match resume {
            Some(p) if p.dev == dev && p.ino == ino => {
                let reason = if size < p.offset {
                    Some(GapReason::Truncated)
                } else if anchor(&file, p.offset)? != p.anchor {
                    Some(GapReason::Rewritten)
                } else {
                    None
                };
                match reason {
                    Some(reason) => {
                        gaps.push(Gap { dev, ino, offset: p.offset, lost_bytes: None, reason });
                        (0, false)
                    }
                    None => (p.offset, p.discarding),
                }
            }
            Some(p) => {
                gaps.push(Gap {
                    dev: p.dev,
                    ino: p.ino,
                    offset: p.offset,
                    lost_bytes: None,
                    reason: GapReason::ReplacedWhileStopped,
                });
                (0, false)
            }
            None => match start {
                Start::Beginning => (0, false),
                Start::End => line_start_before(&file, size)?,
            },
        };
        let anchor = anchor(&file, offset)?;
        Ok((Self { path: path.to_owned(), file, dev, ino, offset, discarding, anchor, quiet: 0, generation: 0, max_line: MAX_LINE_BYTES }, gaps))
    }

    /// The same follower with another line limit (at most [`MAX_LINE_LIMIT`]), for a source
    /// whose producer writes longer lines than [`MAX_LINE_BYTES`].
    pub fn with_max_line(mut self, bytes: usize) -> Self {
        self.max_line = bytes.clamp(1, MAX_LINE_LIMIT);
        self
    }

    /// The position reading will continue from.
    pub fn position(&self) -> Position {
        Position {
            dev: self.dev,
            ino: self.ino,
            offset: self.offset,
            discarding: self.discarding,
            anchor: self.anchor.clone(),
        }
    }

    fn gap(&self, offset: u64, lost_bytes: Option<u64>, reason: GapReason) -> Gap {
        Gap { dev: self.dev, ino: self.ino, offset, lost_bytes, reason }
    }

    fn replaced(&self) -> Result<bool> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => Ok(meta.dev() != self.dev || meta.ino() != self.ino),
            // Removed and not yet recreated: keep the old file until something replaces it.
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Reads up to one batch from the current position. Moves nothing: polling again
    /// without [`Follower::advance`] returns the same lines.
    pub fn poll(&mut self) -> Result<Batch> {
        self.poll_limited(MAX_BATCH_LINES)
    }

    /// Read a bounded number of lines, preserving all normal follower guarantees.
    pub fn poll_limited(&mut self, max_lines: usize) -> Result<Batch> {
        let size = self.file.metadata()?.len();
        let mut gaps = Vec::new();
        let (mut start, mut discarding) = (self.offset, self.discarding);
        let rewritten = if size < start {
            Some(GapReason::Truncated)
        } else if anchor(&self.file, start)? != self.anchor {
            // Only a readable anchor that differs means the file was rewritten. An anchor that
            // could not be read is an error to retry, not a reason to start again from the top.
            Some(GapReason::Rewritten)
        } else {
            None
        };
        if let Some(reason) = rewritten {
            gaps.push(self.gap(start, None, reason));
            start = 0;
            discarding = false;
        }
        // No more than that many lines can take (and one byte, to tell one too long), unless the
        // end of one too long is looked for: reading 4 MB to take one line of a file far behind
        // is paid again at every line.
        let most = if discarding {
            MAX_BATCH_BYTES
        } else {
            max_lines.clamp(1, MAX_BATCH_LINES).saturating_mul(self.max_line.saturating_add(1)).min(MAX_BATCH_BYTES)
        };
        let want = usize::try_from(size.saturating_sub(start)).unwrap_or(most).min(most);
        let buf = read_at_most(&self.file, start, want)?;
        let (lines, oversize_lines, consumed, discarding) = split(&buf, discarding, max_lines.clamp(1, MAX_BATCH_LINES), self.max_line);
        let generation = self.generation;
        let stay = |offset: u64, discarding, gaps: Vec<Gap>, lines, oversize_lines| Batch {
            lines,
            oversize_lines,
            moved: offset != self.offset || !gaps.is_empty(),
            gaps,
            step: Step::Stay { offset, discarding },
            generation,
        };
        if consumed > 0 || !gaps.is_empty() {
            self.quiet = 0;
            return Ok(stay(start.saturating_add(consumed as u64), discarding, gaps, lines, oversize_lines));
        }
        if !self.replaced()? {
            self.quiet = 0;
            return Ok(stay(start, discarding, gaps, lines, oversize_lines));
        }
        self.quiet = self.quiet.saturating_add(1);
        if self.quiet < ROTATION_QUIET_POLLS {
            return Ok(stay(start, discarding, gaps, lines, oversize_lines));
        }
        // The path was replaced and the old file has been quiet. It may be gone again
        // already; then stay on the old file and look again at the next poll.
        let Ok((file, dev, ino, _)) = open_source(&self.path) else {
            return Ok(stay(start, discarding, gaps, lines, oversize_lines));
        };
        if size > start && !discarding {
            gaps.push(self.gap(start, Some(size.saturating_sub(start)), GapReason::UnfinishedLineAtRotation));
        }
        Ok(Batch { lines, oversize_lines, gaps, step: Step::Switch { file, dev, ino }, generation, moved: true })
    }

    /// Bytes of the open file not yet read. This is the file being read, which after a rotation
    /// is the replaced one until it is finished.
    pub fn unread_bytes(&self) -> Option<u64> {
        self.file.metadata().ok().map(|meta| meta.len().saturating_sub(self.offset))
    }

    /// True while the path names another file than the one still being finished.
    pub fn finishing_replaced_file(&self) -> bool {
        self.replaced().unwrap_or(false)
    }

    /// Moves to the end of `batch`. Call only after its lines are stored durably. Returns
    /// the position to save. A batch from before an earlier advance is refused.
    pub fn advance(&mut self, batch: Batch) -> Result<Position> {
        if batch.generation != self.generation {
            return Err(Error::new("follow_stale_batch"));
        }
        let (offset, discarding) = match batch.step {
            Step::Stay { offset, discarding } => (offset, discarding),
            Step::Switch { file, dev, ino } => {
                self.file = file;
                self.dev = dev;
                self.ino = ino;
                self.quiet = 0;
                (0, false)
            }
        };
        // A file that shrank between poll and advance yields no anchor; the next poll
        // then reports the truncation against the position set here.
        self.anchor = anchor(&self.file, offset).unwrap_or_default();
        self.offset = offset;
        self.discarding = discarding;
        self.generation = self.generation.wrapping_add(1);
        Ok(self.position())
    }
}

fn path_bytes(path: &Path) -> &[u8] {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes()
}

/// Counts and the saved position for one source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FollowReport {
    pub position: Option<Position>,
    pub lines: u64,
    pub oversize_lines: u64,
    pub gaps: u64,
    /// Gaps counted after [`MAX_GAP_ROWS`] rows were already stored.
    pub gaps_unrecorded: u64,
}

/// Durable position, gap records and counters for one named source.
pub struct FollowStore {
    db: Db,
    source: String,
}
impl FollowStore {
    #[cfg(test)]
    pub(crate) fn connection_mut(&mut self) -> &mut spud_store::rusqlite::Connection {
        self.db.conn_mut()
    }

    /// `path` is a SQLite file in a private directory. `source` names the followed input.
    pub fn open(path: &Path, source: &str, now: f64) -> Result<Self> {
        if source.is_empty()
            || source.len() > 80
            || !source.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(Error::new("follow_source_label"));
        }
        if !path.is_absolute() {
            return Err(Error::new("follow_absolute_path_required"));
        }
        spud_store::fs::check_private_dir(path.parent().ok_or(Error::new("follow_state_path"))?)?;
        let mut opts = OpenOptions::rust_owned();
        opts.max_bytes = Some(MAX_DB_BYTES);
        let mut db = open_rw(&DbPath::new(path)?, &opts)?;
        migrate::migrate(&mut db, MIGRATIONS, now)?;
        db.conn().execute_batch(PATHS_SCHEMA)?;
        Ok(Self { db, source: source.to_owned() })
    }

    /// The last committed position, if any.
    pub fn position(&self) -> Result<Option<Position>> {
        let row = self
            .db
            .conn()
            .query_row(
                "SELECT dev,ino,offset,discarding,anchor FROM follow_cursor WHERE source=?1",
                [self.source.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((dev, ino, offset, discarding, anchor)) = row else { return Ok(None) };
        let bad = || Error::new("follow_cursor_invalid");
        Ok(Some(Position {
            dev: dev.parse().map_err(|_| bad())?,
            ino: ino.parse().map_err(|_| bad())?,
            offset: u64::try_from(offset).map_err(|_| bad())?,
            discarding,
            anchor,
        }))
    }

    /// Whether this source opened `path` before ([`PathHistory`]).
    pub fn path_history(&self, path: &Path) -> Result<PathHistory> {
        let conn = self.db.conn();
        let source = self.source.as_str();
        let seen: bool = conn.query_row(
            "SELECT count(*)>0 FROM follow_paths WHERE source=?1 AND path=?2",
            params![source, path_bytes(path)],
            |r| r.get(0),
        )?;
        if seen {
            return Ok(PathHistory::Seen);
        }
        if self.position()?.is_none() {
            return Ok(PathHistory::NeverSeen);
        }
        let any: bool = conn.query_row("SELECT count(*)>0 FROM follow_paths WHERE source=?1", [source], |r| r.get(0))?;
        Ok(if any { PathHistory::NeverSeen } else { PathHistory::Unrecorded })
    }

    /// [`FollowStore::commit_with`] for the position a source starts at when it opens `path`,
    /// recording the path as opened in the same transaction.
    pub fn commit_opened(
        &mut self,
        path: &Path,
        position: &Position,
        gaps: &[Gap],
        extra: &[(&str, u64)],
        now: f64,
    ) -> Result<()> {
        self.commit_inner(position, gaps, 0, 0, extra, Some(path), false, now)
    }

    /// Saves the position with the gaps and counts that led to it, in one transaction.
    /// Counters only grow. Gap rows stop at [`MAX_GAP_ROWS`]; later gaps are still counted.
    pub fn commit(&mut self, position: &Position, gaps: &[Gap], lines: u64, oversize_lines: u64, now: f64) -> Result<()> {
        self.commit_with(position, gaps, lines, oversize_lines, &[], now)
    }

    /// [`FollowStore::commit`] plus the caller's own counters (lower-case names), saved in the
    /// same transaction so a count never runs ahead of the position it belongs to.
    pub fn commit_with(
        &mut self,
        position: &Position,
        gaps: &[Gap],
        lines: u64,
        oversize_lines: u64,
        extra: &[(&str, u64)],
        now: f64,
    ) -> Result<()> {
        self.commit_inner(position, gaps, lines, oversize_lines, extra, None, false, now)
    }

    /// Durably persist or reload a fallback observation timestamp bound to `(dev, ino, offset, line_sha256)`
    /// for callers (such as `[feeds.otlp]`) that process records lacking an upstream timestamp.
    /// Survives cursor-commit failures, subsequent appends, and restarts so replay of the identical
    /// line emits the identical timestamp and deduplicates cleanly, while an unrelated in-place
    /// rewrite at the same cursor identity receives a fresh timestamp.
    pub(crate) fn persist_fallback_ts(
        &mut self,
        position: &Position,
        line_sha256: &str,
        default_ts: i64,
    ) -> Result<i64> {
        const FALLBACK_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS follow_pending_fallback(\
            source TEXT PRIMARY KEY, dev TEXT NOT NULL, ino TEXT NOT NULL, \
            offset INTEGER NOT NULL, line_sha256 TEXT NOT NULL DEFAULT '', fallback_ts INTEGER NOT NULL);";
        self.db.conn().execute_batch(FALLBACK_SCHEMA)?;
        let has_sha_col: bool = self.db.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('follow_pending_fallback') WHERE name='line_sha256')",
            [],
            |r| r.get(0),
        )?;
        if !has_sha_col {
            self.db.conn().execute(
                "ALTER TABLE follow_pending_fallback ADD COLUMN line_sha256 TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        let offset = i64::try_from(position.offset).map_err(|_| Error::new("follow_offset_range"))?;
        let dev = position.dev.to_string();
        let ino = position.ino.to_string();
        let source = self.source.as_str();
        let tx = self.db.immediate()?;
        let existing: Option<(String, String, i64, String, i64)> = tx
            .query_row(
                "SELECT dev,ino,offset,line_sha256,fallback_ts FROM follow_pending_fallback WHERE source=?1",
                [source],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        if let Some((edev, eino, eoff, esha, ets)) = existing
            && edev == dev
            && eino == ino
            && eoff == offset
            && esha == line_sha256
        {
            tx.commit()?;
            return Ok(ets);
        }
        tx.execute(
            "INSERT INTO follow_pending_fallback(source,dev,ino,offset,line_sha256,fallback_ts) \
             VALUES(?1,?2,?3,?4,?5,?6) \
             ON CONFLICT(source) DO UPDATE SET dev=excluded.dev,ino=excluded.ino,\
             offset=excluded.offset,line_sha256=excluded.line_sha256,fallback_ts=excluded.fallback_ts",
            params![source, dev, ino, offset, line_sha256, default_ts],
        )?;
        tx.commit()?;
        Ok(default_ts)
    }

    /// Like [`FollowStore::commit_with`], and atomically clears any persisted pending fallback
    /// timestamp for this source in the same transaction.
    pub(crate) fn commit_with_clear_fallback(
        &mut self,
        position: &Position,
        gaps: &[Gap],
        lines: u64,
        oversize_lines: u64,
        extra: &[(&str, u64)],
        now: f64,
    ) -> Result<()> {
        self.commit_inner(position, gaps, lines, oversize_lines, extra, None, true, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_inner(
        &mut self,
        position: &Position,
        gaps: &[Gap],
        lines: u64,
        oversize_lines: u64,
        extra: &[(&str, u64)],
        opened: Option<&Path>,
        clear_fallback: bool,
        now: f64,
    ) -> Result<()> {
        const OWN: [&str; 4] = ["lines", "oversize_lines", "gaps", "gaps_unrecorded"];
        if extra.iter().any(|(name, _)| {
            name.is_empty() || name.len() > 40 || OWN.contains(name) || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) {
            return Err(Error::new("follow_counter_name"));
        }
        let range = |n: u64| i64::try_from(n).map_err(|_| Error::new("follow_offset_range"));
        let source = self.source.as_str();
        let tx = self.db.immediate()?;
        tx.execute(
            "INSERT INTO follow_cursor(source,dev,ino,offset,discarding,anchor,updated) VALUES(?1,?2,?3,?4,?5,?6,?7) \
             ON CONFLICT(source) DO UPDATE SET dev=excluded.dev,ino=excluded.ino,offset=excluded.offset,\
             discarding=excluded.discarding,anchor=excluded.anchor,updated=excluded.updated",
            params![
                source,
                position.dev.to_string(),
                position.ino.to_string(),
                range(position.offset)?,
                position.discarding,
                position.anchor,
                now
            ],
        )?;
        if let Some(path) = opened {
            tx.execute(
                "INSERT OR IGNORE INTO follow_paths(source,path,first_opened) VALUES(?1,?2,?3)",
                params![source, path_bytes(path), now],
            )?;
            tx.execute(
                "DELETE FROM follow_paths WHERE source=?1 AND rowid NOT IN (SELECT rowid FROM follow_paths \
                 WHERE source=?1 ORDER BY first_opened DESC, rowid DESC LIMIT ?2)",
                params![source, MAX_PATHS_PER_SOURCE],
            )?;
        }
        let mut stored: i64 = tx.query_row("SELECT count(*) FROM follow_gaps", [], |r| r.get(0))?;
        let mut unrecorded = 0u64;
        for gap in gaps {
            if stored >= MAX_GAP_ROWS {
                unrecorded = unrecorded.saturating_add(1);
                continue;
            }
            tx.execute(
                "INSERT INTO follow_gaps(source,dev,ino,offset,lost_bytes,reason,observed) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    source,
                    gap.dev.to_string(),
                    gap.ino.to_string(),
                    range(gap.offset)?,
                    gap.lost_bytes.map(range).transpose()?,
                    gap.reason.code(),
                    now
                ],
            )?;
            stored = stored.saturating_add(1);
        }
        let own = [
            ("lines", lines),
            ("oversize_lines", oversize_lines),
            ("gaps", gaps.len() as u64),
            ("gaps_unrecorded", unrecorded),
        ];
        for (name, amount) in own.into_iter().chain(extra.iter().copied()) {
            if amount > 0 {
                tx.execute(
                    "INSERT INTO follow_counters(source,name,value) VALUES(?1,?2,?3) \
                     ON CONFLICT(source,name) DO UPDATE SET value=value+excluded.value",
                    params![source, name, range(amount)?],
                )?;
            }
        }
        if clear_fallback {
            let has_table: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='follow_pending_fallback')",
                [],
                |r| r.get(0),
            )?;
            if has_table {
                tx.execute("DELETE FROM follow_pending_fallback WHERE source=?1", [source])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Every counter for this source by name, including the caller's own.
    pub fn counters(&self) -> Result<std::collections::BTreeMap<String, u64>> {
        let mut statement = self.db.conn().prepare("SELECT name,value FROM follow_counters WHERE source=?1")?;
        let mut out = std::collections::BTreeMap::new();
        for row in statement.query_map([self.source.as_str()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (name, value) = row?;
            out.insert(name, u64::try_from(value).unwrap_or(0));
        }
        Ok(out)
    }

    /// Counters and the saved position.
    pub fn report(&self) -> Result<FollowReport> {
        let count = |name: &str| -> Result<u64> {
            let value: Option<i64> = self
                .db
                .conn()
                .query_row(
                    "SELECT value FROM follow_counters WHERE source=?1 AND name=?2",
                    [self.source.as_str(), name],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(u64::try_from(value.unwrap_or(0)).unwrap_or(0))
        };
        Ok(FollowReport {
            position: self.position()?,
            lines: count("lines")?,
            oversize_lines: count("oversize_lines")?,
            gaps: count("gaps")?,
            gaps_unrecorded: count("gaps_unrecorded")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// The most bytes one read asked for, in this thread.
        pub(super) static MOST_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A file far behind, with a line too long in it: each line is read once and in order, the
    /// long one is counted once, and taking one line at a time reads no more than one can take.
    #[test]
    fn one_line_of_a_file_far_behind_is_read_without_the_rest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("lines");
        let mut text = Vec::new();
        for n in 0..3 {
            text.extend_from_slice(format!("line {n}\n").as_bytes());
            text.extend_from_slice(&b"x".repeat([MAX_LINE_BYTES, MAX_LINE_BYTES + 1, MAX_BATCH_BYTES + 9].get(n).copied().unwrap_or(0)));
            text.push(b'\n');
        }
        std::fs::write(&path, &text)?;
        for lines in [1, 1000] {
            let (mut follower, _) = Follower::open(&path, None, Start::Beginning)?;
            let (mut short, mut long, mut oversize) = (Vec::new(), 0, 0);
            for _ in 0..32 {
                MOST_READ.with(|most| most.set(0));
                let batch = follower.poll_limited(lines)?;
                if lines == 1 && !follower.discarding {
                    MOST_READ.with(|most| assert!(most.get() <= MAX_LINE_BYTES + 1, "{}", most.get()));
                }
                oversize += batch.oversize_lines;
                for line in &batch.lines {
                    if line.len() == MAX_LINE_BYTES { long += 1 } else { short.push(line.clone()) }
                }
                follower.advance(batch)?;
            }
            assert_eq!(short, [b"line 0", b"line 1", b"line 2"]);
            assert_eq!((long, oversize, follower.offset), (1, 2, text.len() as u64));
        }
        Ok(())
    }
}
