//! Back up a running live-shadow state directory, check the copy, and restore it.
//!
//! What the system this replaces got wrong, and what is done instead:
//! - **It re-copied every large file and re-checked every sealed object on every run, inside
//!   one time limit.** Here a sealed part is copied once into a content-addressed object
//!   store (`objects/<sha256>.sqlite`) and checked in full once, when it is copied. A later
//!   run into the same destination only `stat`s the parts it already holds. Only the mutable
//!   databases are copied every time. There is no overall deadline: only the time the
//!   running manager can be kept waiting is bounded.
//! - **Its manifest had a byte cap tied to the number of sealed objects.** The manifest here
//!   holds a fixed set of files, counts and the follow position. The list of parts is the
//!   catalog copy itself (a hashed database), read row by row, so a growing store never
//!   makes the manifest grow.
//! - **A new build must read what an older build wrote.** The manifest carries an explicit
//!   format name and version. The build that wrote it is recorded for people, never checked.
//!
//! Consistency. The hot queue, the cold archive and the segment catalog are copied with
//! SQLite's online backup inside one read transaction on one connection, so they agree with
//! each other (retention and sealing change them together). The follow position is copied
//! first: the manager stores alerts before it moves the position, so a position taken
//! earlier than the queue can only point at alerts already stored, and reading them again
//! after a restore finds duplicates, never a hole. The detection state is copied beside it;
//! it is saved in batches anyway, and a restore loses at most what a crash would.
//!
//! The read transaction keeps the manager's writers from committing (these files use a
//! rollback journal), so it is bounded: the wait to begin it and the time it is held are
//! both limited, and the run fails with `backup_busy` rather than keeping the manager waiting.
//! The wait holds nothing: the read locks are taken all at once or not at all, and a try that
//! meets one taken by a writer lets go of the others before it waits again.
//!
//! **Copied before the hold** (since 2026-11-26; [`BackupOptions::pre_copy`]). The pages are not
//! copied while the read is held unless they must be. First every member is copied in short steps
//! of [`PRE_STEP_PAGES`], each in a read transaction of its own, so a writer waits for one step at
//! most; a commit between steps makes SQLite start that copy again from the first page, so a
//! finished copy is one version of its store, and the version (`PRAGMA data_version`, which
//! changes exactly when another connection has committed) is read in the same transaction as the
//! last step. The queue, written most often, is copied last. Then the read is taken and held as
//! before, and each member's version is compared with its copy's: a member no one committed to
//! since is already copied exactly as it stands. Members that changed are copied again before the
//! hold once ([`PRE_ROUNDS`]), and after that are copied while it is held (as every member was
//! before), in steps of [`HOLD_STEP_PAGES`], none started without time for it. So the snapshot is
//! still one moment of all the members, and the hold is usually only the checks. Nothing here
//! opens a raw descriptor on a live store: only SQLite reads them. The copies are neither
//! journaled nor synced while pages are copied; making each a plain file, syncing it to disk,
//! hashing and checking it all happen after the manager is let go, and before the snapshot is
//! published.
//! The sealed-part index is not copied; the manager rebuilds it.
//!
//! A consistent read given up (at the wait or at the hold) may be tried again within the same
//! run ([`BackupOptions::hold_attempts`], one by default; `spudd backup-live` asks for three),
//! after a pause that grows with each try, so the manager commits what waited first. Each try
//! keeps the manager waiting no longer than one would, and the pages the given-up try read are
//! then in the page cache, so the next try reads none of them from disk. Only the consistent read
//! is tried again: the stores copied before it may only lag the queue, and a later copy of the
//! queue keeps it so.
//!
//! A run that stops says where (`Stopped`): the phase ([`PHASE_HOLD`] and the others), the file
//! (only its name) and, for a phase with a time limit, the limit and the time it took.
//!
//! Layout of a destination:
//! ```text
//! OUT/backup.lock                      one backup at a time into this destination
//! OUT/objects/<sha256>.sqlite          sealed (or prepared) parts, named by their hash
//! OUT/snapshots/snap-<secs>-<rand>/    one per run, published by an atomic rename
//!     manifest.json                    format, version, file hashes, counts, follow position
//!     SHADOW-LIVE  shadow-queue.sqlite  shadow-archive.sqlite  catalog.sqlite
//!     follow.sqlite  detect.sqlite  agent-evidence.sqlite  agent-detect.sqlite
//!     case-closings.sqlite  case-actions.sqlite
//! ```
//!
//! The agent input's own rule-engine state (`agent-detect.sqlite`, only with `[feeds.agents]
//! cases` turned on) is another optional member, copied the same way as `detect.sqlite`.
//!
//! The closing ledger (`case-closings.sqlite`, [`crate::closing`]) is one more optional member.
//! The manager writes it only in the hot queue's transactions, so it is copied in the same read
//! transaction as the queue and they agree. `verify-backup` checks its schema is exactly this
//! build's and that every row's facts match their digest. A build older than this member refuses
//! a snapshot that holds it (`backup_manifest_invalid`, an unknown member).
//!
//! The action ledger (`case-actions.sqlite`, [`crate::actions`], only with `[feeds.agents] cases`
//! turned on) is one more optional member, copied in the same read transaction as the queue for
//! the same reason. `verify-backup` checks its schema is exactly this build's, that every outcome
//! row's body matches its digest and that every request row reads back. A build older than this
//! member refuses a snapshot that holds it (`backup_manifest_invalid`, an unknown member).
//!
//! The agent evidence store (`agent-evidence.sqlite`) is one more optional member of version 1.
//! It is copied only when it exists, so a state without the agents input produces exactly the
//! snapshot it did before. A build older than this member refuses a snapshot that holds it
//! (`backup_manifest_invalid`, an unknown member) rather than restoring it without the
//! evidence. The evidence store holds its own
//! reading position in the same transactions as its records, so its copy is consistent on its
//! own; restoring it resumes reading where the copy stopped, and lines read again are found by
//! device and sequence and never stored twice.
//!
//! Sealed agent evidence ([`crate::agent_age`]): the catalog of parts is a set of tables inside the
//! evidence store, so the copy of that store names exactly the parts whose records left it. Each
//! part with a file is copied once into the shared object store as `objects/<sha256>.evidence.gz`
//! and checked in full then (hash, every entry, content digest); later runs only `stat` it, as for
//! case parts. The manifest's `counts` gain `evidence_parts`, `evidence_records`, `evidence_bytes`
//! and `evidence_expired`, written only when not zero: a snapshot without sealed evidence is read by
//! older builds as before, and an older build refuses one with sealed evidence
//! (`backup_manifest_invalid`, unknown fields) rather than restore it without its parts.
//! `verify-backup` checks each part's file is present with its size; `--full` also checks every
//! part's hash, entries, digest and the chain over all of them, and that no sealed record is also
//! in the copied store. Restore puts the parts back in `agent-evidence-parts/`.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use spud_backup::{
    Budget, FileFact,
    files::{self, CopyCodes, SNAPSHOT_COPY},
};
use spud_store::{
    Create, Db, DbPath, OpenOptions,
    fs::ModeRule,
    open_ro, open_rw,
    rusqlite::{
        self, Connection,
        backup::{Backup, StepResult},
    },
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

/// The manifest's format name. Never changes; the version below does.
pub const FORMAT: &str = "spudguard.live-backup";
/// The manifest version this build writes. Every later build must keep reading it.
pub const FORMAT_VERSION: u64 = 1;
/// Versions this build can read.
const READABLE_VERSIONS: [u64; 1] = [1];
pub const MANIFEST_FILE: &str = "manifest.json";
pub const OBJECTS_DIR: &str = "objects";
pub const SNAPSHOTS_DIR: &str = "snapshots";
const LOCK_FILE: &str = "backup.lock";
/// The marker `spudd backup-live` writes into the destination after a backup that finished and
/// was checked ([`LastBackup`]): owner-only, replaced whole. A declared `[[freshness.job]]` watches
/// its change time; nothing is written when a run stops.
pub const LAST_BACKUP_FILE: &str = "last-backup.json";
/// The schema of [`LastBackup`].
pub const LAST_BACKUP_SCHEMA: &str = "spudguard.live-backup.last.v1";
const MAX_LAST_BACKUP_BYTES: u64 = 16 * 1024;
/// The order snapshots were published in, oldest first, one name a line, written beside
/// [`LAST_BACKUP_FILE`] by `spudd backup-live`. `prune-backups` goes by it, not by the names,
/// which come from the wall clock: after the clock steps back a new snapshot's name sorts first.
pub const PUBLISH_ORDER_FILE: &str = "publish-order";
/// Names [`PUBLISH_ORDER_FILE`] keeps (the newest); `prune-backups` keeps at most 1,000.
pub const MAX_PUBLISH_ORDER: usize = 4096;
const MAX_PUBLISH_ORDER_BYTES: u64 = 512 * 1024;
const MARKER: &str = "SHADOW-LIVE";
const QUEUE: &str = "shadow-queue.sqlite";
const ARCHIVE: &str = "shadow-archive.sqlite";
const SEGMENTS: &str = "archive-segments";
const CATALOG: &str = "catalog.sqlite";
const FOLLOW: &str = "follow.sqlite";
const DETECT: &str = "detect.sqlite";
const AGENTS: &str = crate::agent_feed::EVIDENCE_DB;
const AGENT_DETECT: &str = crate::agent_decide::DETECT_DB;
const LEDGER: &str = crate::closing::LEDGER_FILE;
const ACTIONS: &str = crate::actions::ACTIONS_FILE;
/// The case-receipt archive (JSONL): only its committed prefix, as long as the queue copy's mark
/// says ([`copy_receipt_prefix`]). Absent while no mark is set, so a snapshot taken with the
/// receipt settings off holds exactly the members it held before.
const RECEIPTS: &str = crate::live_front::receipt::ARCHIVE_NAME;
/// Every file a snapshot may hold besides the manifest, and whether it must be there.
const MEMBERS: [(&str, bool); 12] = [
    (MARKER, true),
    (crate::console_changes::OVERLAY_FILE, false),
    (QUEUE, true),
    (ARCHIVE, false),
    (CATALOG, false),
    (FOLLOW, true),
    (DETECT, false),
    (AGENTS, false),
    (AGENT_DETECT, false),
    (LEDGER, false),
    (ACTIONS, false),
    (RECEIPTS, false),
];
const BUSY: &str = "backup_busy";
/// Phases a run that stopped is reported in ([`StoppedAt::phase`]).
/// Checking the state and the destination before anything is copied.
pub const PHASE_PREPARE: &str = "prepare";
/// Taking the destination's lock: another backup into it is running (`backup_busy`).
pub const PHASE_DESTINATION: &str = "destination_lock";
/// Opening a write-ahead-log store copied on its own; its limit is [`BackupOptions::lock_wait`].
pub const PHASE_SINGLE_OPEN: &str = "single_open";
/// Copying a write-ahead-log store in its own read snapshot; its limit is
/// [`BackupOptions::single_allowance`].
pub const PHASE_SINGLE_COPY: &str = "single_copy";
/// Waiting to get into the consistent read, holding nothing; its limit is
/// [`BackupOptions::lock_wait`].
pub const PHASE_ENTRY: &str = "entry_wait";
/// Copying the members of the consistent read before it is held, in short steps (a writer waits
/// one step at most); its limit is [`BackupOptions::single_allowance`] of their size. Running out
/// of it stops nothing: what is not copied yet is copied while the read is held.
pub const PHASE_PRE_COPY: &str = "pre_copy";
/// Holding the consistent read (the manager's writers wait); its limit is
/// [`BackupOptions::max_hold`].
pub const PHASE_HOLD: &str = "hold";
/// Everything after the consistent read: finishing the copies, the sealed parts, hashing, the
/// manifest, the check and publishing. Nothing here keeps the manager waiting.
pub const PHASE_AFTER: &str = "after_hold";
/// Writing [`LAST_BACKUP_FILE`] after the snapshot was published.
pub const PHASE_MARKER: &str = "marker";
/// A member file that existed when the state was looked at and was gone when it was copied.
pub const VANISHED: &str = "backup_member_vanished";
const MISMATCH: &str = "backup_file_mismatch";
const INCONSISTENT: &str = "backup_inconsistent";
/// Largest mutable database copied. Far above any budget the manager sets.
pub(crate) const MAX_DB_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_FOLLOW_SOURCES: usize = 16;
const BACKUP_PAGES: i32 = 256;
/// Pages a copy before the hold copies in one step, inside one read transaction of its own: a
/// writer of the store waits for at most one such step.
const PRE_STEP_PAGES: i32 = 32;
/// Pages a copy while the read is held copies in one step. A step is not interrupted, so it is
/// small; the deadline is checked before and after every one.
const HOLD_STEP_PAGES: i32 = 32;
/// Times a copy before the hold may be started again (the store changed under it) before it is
/// left to the hold.
const MAX_PRE_RESTARTS: u64 = 4;
/// Rounds of copying before the hold in one try: after the first, the members that changed are
/// copied again before the hold once; after the last, they are copied while it is held.
pub const PRE_ROUNDS: u64 = 2;
/// Longest wait for a lock while copying before the hold (never more than
/// [`BackupOptions::lock_wait`]). A writer holding a store longer than this ends copying before the
/// hold for that try; the wait to get in is then exactly as it was without it.
pub const PRE_LOCK_WAIT: Duration = Duration::from_millis(500);
const PART_CODES: CopyCodes = CopyCodes {
    deadline: "segment_query_deadline",
    permissions: "segment_permissions",
    limit: "segment_size_limit",
    changed: "segment_changed",
};

/// A pause point for tests that write the state at an exact moment of a copy: called with
/// `member:<file>` just before a member is copied, with `step:<file>` before every copy step of
/// a write-ahead-log member, with `pre:<file>` before every copy step of a member of the
/// consistent read before it is held and `precopied:<file>` when that copy has finished, with
/// `hold:<file>` before every copy step of a member of the consistent read (while it is held),
/// with `sync:<file>` before a member's copy is synced to disk, with
/// `hash:<file>` before it is hashed, with `parts` just before the sealed parts named by the
/// copies are copied, and with `restore-parts:<snapshot name>` when a restore has copied the
/// snapshot's files and is about to copy the sealed parts. Never set outside tests.
pub type RaceHook = std::sync::Arc<dyn Fn(&str) + Send + Sync>;
static RACE_HOOK: std::sync::Mutex<Option<RaceHook>> = std::sync::Mutex::new(None);

/// Set or clear the test pause point ([`RaceHook`]). Process-wide.
#[doc(hidden)]
pub fn set_race_hook(hook: Option<RaceHook>) {
    if let Ok(mut slot) = RACE_HOOK.lock() {
        *slot = hook;
    }
}

fn race_point(name: &str) {
    let hook = RACE_HOOK.lock().ok().and_then(|slot| slot.clone());
    if let Some(hook) = hook {
        hook(name);
    }
}

/// The base time allowed for copying one write-ahead-log store inside its own read snapshot.
pub const SINGLE_BASE: Duration = Duration::from_secs(5);
/// The slowest copy rate a write-ahead-log store is allowed, in bytes a second: the time allowed
/// for one such store grows by one second for every this many bytes of it (main file and log).
pub const SINGLE_MIN_BYTES_PER_SECOND: u64 = 2 * 1024 * 1024;

/// The default [`BackupOptions::lock_wait`]: the longest wait to get into the consistent read.
pub const LOCK_WAIT: Duration = Duration::from_millis(2000);
/// The default [`BackupOptions::max_hold`].
pub const MAX_HOLD: Duration = Duration::from_millis(1000);
/// The longest pause between two tries to take every read lock of the consistent read.
const ENTRY_PAUSE_MAX: Duration = Duration::from_millis(16);
/// The default [`BackupOptions::hold_retry_pause`].
pub const HOLD_RETRY_PAUSE: Duration = Duration::from_millis(1000);

/// How long the running manager may be kept waiting, and how long a copy may take.
#[derive(Clone, Copy, Debug)]
pub struct BackupOptions {
    /// Longest wait to begin reading a database a writer is committing to ([`LOCK_WAIT`]). For
    /// the consistent read of queue, ledgers, archive and catalog it bounds the whole wait to get
    /// in. That wait keeps nobody waiting: every try takes all their read locks or lets go of
    /// those it took before it pauses (at most [`ENTRY_PAUSE_MAX`]), and a writer about to
    /// commit is never overtaken by a new read lock (SQLite's pending lock), so the manager's
    /// writers are only held by the read once it is in, for at most `max_hold`.
    pub lock_wait: Duration,
    /// Longest time the consistent read of queue, archive and catalog may be held once every
    /// lock is taken ([`MAX_HOLD`]). This read keeps the manager's writers waiting, so it is a
    /// fixed bound whatever the size. Only checking versions and page copying are done while it
    /// is held.
    pub max_hold: Duration,
    /// Base time allowed for copying one write-ahead-log store ([`SINGLE_BASE`]). Such a copy
    /// reads its own snapshot and never keeps the manager waiting, so the time allowed also grows
    /// with the store's size ([`Self::single_min_bytes_per_second`]).
    pub single_base: Duration,
    /// The slowest rate such a copy is allowed ([`SINGLE_MIN_BYTES_PER_SECOND`]).
    pub single_min_bytes_per_second: u64,
    /// Tries of the consistent read in one run (at least one; one by default). A try given up at
    /// the wait or at the hold (`backup_busy`) is tried again after a pause, until this many
    /// have been made. Every try is bounded as one is, and the manager commits what waited
    /// during the pause, so it is never kept waiting longer at a time; the next try finds the
    /// pages the given-up one read in the page cache. The upgrade rehearsal keeps one: it tries
    /// whole copies again itself.
    pub hold_attempts: u32,
    /// Pause before the second try of the consistent read; the pause before try `n + 1` is `n`
    /// times this ([`HOLD_RETRY_PAUSE`]).
    pub hold_retry_pause: Duration,
    /// Copy the members of the consistent read before it is held, so the hold only checks that
    /// nothing changed since and copies only what did (on by default). Off: every member is
    /// copied while the read is held, as builds before 2026-11-26 did.
    pub pre_copy: bool,
    /// Unix seconds recorded as the snapshot's creation time.
    pub now: i64,
}
impl BackupOptions {
    pub fn new(now: i64) -> Self {
        Self {
            lock_wait: LOCK_WAIT,
            max_hold: MAX_HOLD,
            single_base: SINGLE_BASE,
            single_min_bytes_per_second: SINGLE_MIN_BYTES_PER_SECOND,
            hold_attempts: 1,
            hold_retry_pause: HOLD_RETRY_PAUSE,
            pre_copy: true,
            now,
        }
    }

    /// Time allowed for copying one write-ahead-log store of `bytes` (main file and log): the
    /// base (never less than `max_hold`) and one second for every `single_min_bytes_per_second`
    /// bytes. A slow copy inside its own snapshot is not contended, so it is not cut short at a
    /// fixed time; the bound only keeps the store's log from growing without end behind it.
    pub fn single_allowance(&self, bytes: u64) -> Duration {
        let rate = self.single_min_bytes_per_second.max(1);
        let millis = u64::try_from((u128::from(bytes) * 1000) / u128::from(rate)).unwrap_or(u64::MAX);
        self.single_base.max(self.max_hold).saturating_add(Duration::from_millis(millis))
    }
}

/// Where the followed source was when the snapshot was taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowPosition {
    pub source: String,
    pub dev: String,
    pub ino: String,
    pub offset: u64,
    pub discarding: bool,
    pub anchor: String,
}

/// What the snapshot holds. Recomputed from the copies by [`verify_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub hot_cases: u64,
    pub archived_markers: u64,
    pub cold_waiting: u64,
    pub sealed_parts: u64,
    pub sealed_records: u64,
    pub sealed_bytes: u64,
    pub prepared_parts: u64,
    /// Sealed agent-evidence parts with a file (copied as objects).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub evidence_parts: u64,
    /// Agent records the sealed parts hold or held (expired parts included).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub evidence_records: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub evidence_bytes: u64,
    /// Ordinary parts whose file has expired (their catalog rows remain).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub evidence_expired: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Version 1 of the snapshot manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub format_version: u64,
    /// The build that wrote it, for people. Never checked.
    pub written_by: String,
    pub created: i64,
    pub files: BTreeMap<String, FileFact>,
    pub counts: Counts,
    pub follow: Vec<FollowPosition>,
    /// sha256 of this manifest's canonical form with `digest` empty.
    pub digest: String,
}

/// What one backup run did.
#[derive(Clone, Debug, Serialize)]
pub struct BackupReport {
    pub snapshot: PathBuf,
    pub counts: Counts,
    pub parts_copied: u64,
    pub parts_reused: u64,
    pub bytes_copied: u64,
    /// Milliseconds the consistent read was held: from the moment every lock was taken to the
    /// moment all were let go. The wait to get in is not part of it (before 2026-11-12 it was).
    pub hold_ms: u64,
    /// Milliseconds waited to get into the consistent read, holding nothing.
    pub wait_ms: u64,
    /// Tries to take every lock of the consistent read at once (1 when nothing was in the way).
    pub wait_tries: u64,
    /// Milliseconds of the hold spent copying each member's pages, by file name; the rest of
    /// `hold_ms` is starting and ending the copies and letting the locks go.
    pub hold_parts: BTreeMap<String, u64>,
    /// Milliseconds after the hold spent making those copies plain files and syncing them.
    pub after_hold_ms: u64,
    /// Tries of the consistent read this run made (1 when the first passed). `hold_ms`,
    /// `wait_ms`, `wait_tries` and `hold_parts` are those of the try that passed.
    pub hold_attempts: u64,
    /// The tries given up before the one that passed, in order (absent when none was).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub holds_given_up: Vec<HoldGivenUp>,
    /// Milliseconds the try that passed spent copying the members of the consistent read before
    /// it was held ([`BackupOptions::pre_copy`]), and that per member, by file name.
    pub pre_copy_ms: u64,
    pub pre_copy_parts: BTreeMap<String, u64>,
    /// Rounds of that copying (0: it was off), and the copies it started again because their
    /// store changed under them.
    pub pre_copy_rounds: u64,
    pub pre_copy_restarts: u64,
    /// Members copied while the read was held: changed after their copy before the hold, or that
    /// copy did not finish (all of them with `pre_copy` off).
    pub copied_in_hold: Vec<String>,
}

/// What [`LAST_BACKUP_FILE`] holds: the newest snapshot a finished, checked backup published, when
/// and its main numbers. Read by `prune-backups` and by people; a `[[freshness.job]]` watches only
/// the file's change time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastBackup {
    /// [`LAST_BACKUP_SCHEMA`].
    pub schema: String,
    /// The snapshot's name (only the name) in the destination's `snapshots` folder.
    pub snapshot: String,
    /// The snapshot's time (the manifest's `created`, seconds).
    pub created: i64,
    /// When the marker was written (seconds, the wall clock).
    pub written_at: i64,
    pub counts: Counts,
    pub parts_copied: u64,
    pub parts_reused: u64,
    pub bytes_copied: u64,
    pub hold_ms: u64,
    pub hold_attempts: u64,
    pub pre_copy_ms: u64,
    pub pre_copy_restarts: u64,
    pub copied_in_hold: Vec<String>,
}

/// Write [`LAST_BACKUP_FILE`] for a published snapshot: a temporary file, synced, renamed over the
/// old one, the folder synced. Only called after the snapshot was checked and published.
fn write_last_backup(out: &Path, report: &BackupReport, created: i64) -> Result<()> {
    let snapshot = report.snapshot.file_name().and_then(|n| n.to_str()).ok_or(Error::new("backup_snapshot_path"))?;
    let written_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let last = LastBackup {
        schema: LAST_BACKUP_SCHEMA.to_owned(),
        snapshot: snapshot.to_owned(),
        created,
        written_at,
        counts: report.counts,
        parts_copied: report.parts_copied,
        parts_reused: report.parts_reused,
        bytes_copied: report.bytes_copied,
        hold_ms: report.hold_ms,
        hold_attempts: report.hold_attempts,
        pre_copy_ms: report.pre_copy_ms,
        pre_copy_restarts: report.pre_copy_restarts,
        copied_in_hold: report.copied_in_hold.clone(),
    };
    let mut bytes = serde_json::to_vec(&last).map_err(|_| Error::new("backup_marker_encoding"))?;
    bytes.push(b'\n');
    require(bytes.len() as u64 <= MAX_LAST_BACKUP_BYTES, "backup_marker_encoding")?;
    let path = out.join(LAST_BACKUP_FILE);
    if !exists(&path)? {
        spud_store::fs::create_private_file_excl(&path)?;
    }
    spud_store::fs::write_private_file_atomic(&path, &bytes)?;
    Ok(())
}

/// A snapshot name as this module makes it: `snap-`, then letters, digits, `-` and `_`.
fn plain_snapshot_name(name: &str) -> bool {
    name.starts_with("snap-") && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The destination's [`PUBLISH_ORDER_FILE`], oldest first. `None` when it is missing, not
/// owner-only, or holds anything but plain snapshot names.
pub fn read_publish_order(out: &Path) -> Option<Vec<String>> {
    let bytes =
        spud_store::fs::read_private_file_bounded(&out.join(PUBLISH_ORDER_FILE), MAX_PUBLISH_ORDER_BYTES, ModeRule::OwnerOnly).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let names: Vec<String> = text.lines().map(str::to_owned).collect();
    (names.len() <= MAX_PUBLISH_ORDER && names.iter().all(|n| plain_snapshot_name(n))).then_some(names)
}

/// Add `published` as the newest to [`PUBLISH_ORDER_FILE`], keeping only names still in the
/// `snapshots` folder (an order file that cannot be read starts again from this one).
fn note_published(out: &Path, published: &str) -> Result<()> {
    let snapshots = out.join(SNAPSHOTS_DIR);
    let mut names: Vec<String> = read_publish_order(out)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n != published && std::fs::symlink_metadata(snapshots.join(n)).is_ok_and(|m| m.is_dir()))
        .collect();
    names.push(published.to_owned());
    let skip = names.len().saturating_sub(MAX_PUBLISH_ORDER);
    let mut text = String::new();
    for name in names.iter().skip(skip) {
        text.push_str(name);
        text.push('\n');
    }
    let path = out.join(PUBLISH_ORDER_FILE);
    if !exists(&path)? {
        spud_store::fs::create_private_file_excl(&path)?;
    }
    spud_store::fs::write_private_file_atomic(&path, text.as_bytes())?;
    Ok(())
}

/// The destination's [`LAST_BACKUP_FILE`], if it is there, owner-only and of this schema with a
/// plain snapshot name. `None` otherwise.
pub fn read_last_backup(out: &Path) -> Option<LastBackup> {
    let bytes =
        spud_store::fs::read_private_file_bounded(&out.join(LAST_BACKUP_FILE), MAX_LAST_BACKUP_BYTES, ModeRule::OwnerOnly).ok()?;
    let last: LastBackup = serde_json::from_slice(&bytes).ok()?;
    (last.schema == LAST_BACKUP_SCHEMA && plain_snapshot_name(&last.snapshot)).then_some(last)
}

/// A try of the consistent read that was given up and tried again.
#[derive(Clone, Debug, Serialize)]
pub struct HoldGivenUp {
    /// [`PHASE_ENTRY`] or [`PHASE_HOLD`].
    pub phase: &'static str,
    /// The name (only the name) of the store it was waiting on or copying.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Its limit and the milliseconds it took, as in [`Stopped`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// What that try's copying before the hold did ([`PreCopyNoted`]); absent when it did not
    /// get that far.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub pre_copy: Option<PreCopyNoted>,
}

/// What a try's copying before the hold had done when it stopped: the numbers a finished run
/// reports as `pre_copy_ms`, `pre_copy_parts`, `pre_copy_rounds`, `pre_copy_restarts` and
/// `copied_in_hold`, under the same names.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PreCopyNoted {
    pub pre_copy_ms: u64,
    pub pre_copy_parts: BTreeMap<String, u64>,
    pub pre_copy_rounds: u64,
    pub pre_copy_restarts: u64,
    pub copied_in_hold: Vec<String>,
}

impl PreCopyNoted {
    fn of(pre: &PreCopy) -> Self {
        PreCopyNoted {
            pre_copy_ms: pre.ms,
            pre_copy_parts: pre.parts.clone(),
            pre_copy_rounds: pre.rounds,
            pre_copy_restarts: pre.restarts,
            copied_in_hold: pre.in_hold.clone(),
        }
    }
}

/// How far a backup attempt that did not finish got.
#[derive(Debug)]
pub struct Stopped {
    /// What stopped it.
    pub error: Error,
    /// The name (only the name) of the file it was copying, if any.
    pub file: Option<String>,
    /// Milliseconds it waited to get into the consistent read, when it tried to.
    pub wait_ms: Option<u64>,
    /// Milliseconds it held the consistent read, when it got in.
    pub hold_ms: Option<u64>,
    /// The phase it stopped in, with that phase's limit.
    pub at: Box<StoppedAt>,
    /// What the last try's copying before the hold did, when it got to the consistent read.
    pub pre_copy: Option<Box<PreCopyNoted>>,
}

/// The phase a backup attempt stopped in ([`Stopped::at`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct StoppedAt {
    /// One of the `PHASE_*` names ([`PHASE_HOLD`] and the others).
    pub phase: Option<&'static str>,
    /// The time limit of that phase, in milliseconds, when it has one.
    pub allowed_ms: Option<u64>,
    /// Milliseconds that phase had taken when it stopped, when it has a time limit.
    pub elapsed_ms: Option<u64>,
    /// Tries of the consistent read made, when it got that far.
    pub hold_attempts: Option<u64>,
}

/// [`Stopped`] without the error, for a report line: names, phases and milliseconds only.
#[derive(Clone, Debug, Serialize)]
pub struct StoppedDetail {
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_attempts: Option<u64>,
    /// The last try's copying before the hold (`pre_copy_ms`, `pre_copy_parts`,
    /// `pre_copy_rounds`, `pre_copy_restarts`, `copied_in_hold`), when it got that far, so a
    /// failing night can be told from the failures before the pre-copy existed.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub pre_copy: Option<PreCopyNoted>,
}

impl Stopped {
    fn from_noting(error: Error, noting: Noting) -> Self {
        Stopped {
            error,
            file: noting.file,
            wait_ms: noting.wait_ms,
            hold_ms: noting.hold_ms,
            at: Box::new(StoppedAt {
                phase: noting.phase,
                allowed_ms: noting.allowed_ms,
                elapsed_ms: noting.elapsed_ms,
                hold_attempts: noting.hold_attempts,
            }),
            pre_copy: noting.pre_copy.map(Box::new),
        }
    }

    /// What `spudd backup-live` prints on a line of its own before the code.
    pub fn detail(&self) -> StoppedDetail {
        StoppedDetail {
            code: self.error.code(),
            phase: self.at.phase,
            file: self.file.clone(),
            allowed_ms: self.at.allowed_ms,
            elapsed_ms: self.at.elapsed_ms,
            wait_ms: self.wait_ms,
            hold_ms: self.hold_ms,
            hold_attempts: self.at.hold_attempts,
            pre_copy: self.pre_copy.as_deref().cloned(),
        }
    }
}

/// What an attempt notes as it goes, for [`Stopped`].
#[derive(Default)]
struct Noting {
    file: Option<String>,
    wait_ms: Option<u64>,
    hold_ms: Option<u64>,
    phase: Option<&'static str>,
    allowed_ms: Option<u64>,
    elapsed_ms: Option<u64>,
    hold_attempts: Option<u64>,
    /// What the current try's copying before the hold did, noted when the try stops.
    pre_copy: Option<PreCopyNoted>,
}

impl Noting {
    /// Enter `phase`, with its time limit if it has one.
    fn enter(&mut self, phase: &'static str, allowed: Option<Duration>) {
        self.phase = Some(phase);
        self.allowed_ms = allowed.map(millis);
        self.elapsed_ms = None;
    }
    /// The phase stopped: note how long it had taken since `since`.
    fn stopped(&mut self, since: Instant) {
        self.elapsed_ms = Some(millis(since.elapsed()));
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// What a check found.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyReport {
    pub format_version: u64,
    pub written_by: String,
    pub counts: Counts,
    pub files_hashed: u64,
    pub parts_present: u64,
    /// Parts hashed and checked record by record (full mode only).
    pub parts_verified: u64,
    pub full: bool,
}

/// What a restore wrote.
#[derive(Clone, Debug, Serialize)]
pub struct RestoreReport {
    pub state: PathBuf,
    pub counts: Counts,
    pub parts_restored: u64,
    pub follow: Vec<FollowPosition>,
}

fn backup_error(e: spud_backup::BackupError) -> Error {
    Error::new(e.code())
}
fn cases_error(e: spud_cases::error::CasesError) -> Error {
    Error::new(e.code())
}
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::new(code)) }
}
fn busy_or(e: rusqlite::Error) -> Error {
    match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => Error::new(BUSY),
        _ => Error::new("backup_store_failure"),
    }
}
fn store_busy_or(e: spud_store::StoreError) -> Error {
    match e {
        spud_store::StoreError::Sqlite(e) => busy_or(e),
        other if other.is_busy() => Error::new(BUSY),
        other => Error::from(other),
    }
}
fn to_u64(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| Error::new(INCONSISTENT))
}
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn plain_absolute(path: &Path) -> Result<()> {
    require(
        path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)),
        "backup_absolute_path_required",
    )
}
fn exists(path: &Path) -> Result<bool> {
    files::lexists(path).map_err(backup_error)
}
/// Where `path` really is: the folder above it resolved through every symbolic link, and its own
/// name kept (it may not exist yet; a link in its own place is refused by the private-directory
/// check that follows). A lexical prefix check alone lets a linked parent put one tree inside
/// another.
fn real_place(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().ok_or(Error::new("backup_absolute_path_required"))?;
    let name = path.file_name().ok_or(Error::new("backup_absolute_path_required"))?;
    Ok(std::fs::canonicalize(parent)?.join(name))
}
fn hash_file(path: &Path, limit: u64) -> Result<FileFact> {
    files::copy_checked(path, None, limit, &Budget::default(), SNAPSHOT_COPY).map_err(backup_error)
}
/// Copy a regular private file into a new private file, returning what was read.
fn copy_file(from: &Path, to: &Path, limit: u64, codes: CopyCodes) -> Result<FileFact> {
    let mut out = files::create_new_private(to).map_err(backup_error)?;
    let fact = files::copy_checked(from, Some(&mut out as &mut dyn Write), limit, &Budget::default(), codes)
        .map_err(backup_error)?;
    out.sync_all()?;
    Ok(fact)
}
/// The committed length of the case-receipt archive the queue copy in `dir` records (`None`
/// without a mark, or a mark of 0).
fn receipt_mark(dir: &Path) -> Result<Option<u64>> {
    let queue = read_only(&dir.join(QUEUE), Duration::from_millis(100))?;
    let mark = crate::live_front::receipt::mark(queue.conn())?;
    queue.close()?;
    Ok(mark.filter(|n| *n > 0))
}

/// Copy the first `mark` bytes of the state's case-receipt archive into `staging`, where `mark`
/// is the committed length in the queue copy already there. The manager never changes the
/// archive below its mark, so these bytes are the ones the copied mark names, however much was
/// appended since. Lines after the mark are left out: their receipts are either still staged in
/// the queue copy (written again after a restore) or were staged after it. No mark, no member.
/// A live archive shorter than the mark is `receipt_archive_short`, and nothing is published.
fn copy_receipt_prefix(state: &Path, staging: &Path) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let Some(length) = receipt_mark(staging)? else { return Ok(()) };
    require(length <= MAX_DB_BYTES, "receipt_archive_short")?;
    let from = state.join(RECEIPTS);
    let before = spud_store::fs::check_private_file(&from, ModeRule::ExactlyOwnerRw)
        .map_err(|_| Error::new("receipt_archive_short"))?;
    require(before.len() >= length, "receipt_archive_short")?;
    let reader = spud_store::fs::open_regular_reader(&from)?;
    let opened = reader.metadata()?;
    {
        use std::os::unix::fs::MetadataExt;
        require((opened.dev(), opened.ino()) == (before.dev(), before.ino()), "receipt_archive_short")?;
    }
    let mut out = files::create_new_private(&staging.join(RECEIPTS)).map_err(backup_error)?;
    let mut block = vec![0u8; 65536];
    let mut at = 0u64;
    while at < length {
        let want = usize::try_from((length - at).min(block.len() as u64)).unwrap_or(block.len());
        let slot = block.get_mut(..want).ok_or(Error::new("receipt_archive_short"))?;
        let n = reader.read_at(slot, at)?;
        require(n > 0, "receipt_archive_short")?;
        out.write_all(block.get(..n).ok_or(Error::new("receipt_archive_short"))?)?;
        at += n as u64;
    }
    out.sync_all()?;
    Ok(())
}

fn count(conn: &Connection, sql: &str) -> Result<u64> {
    to_u64(conn.query_row(sql, [], |r| r.get::<_, i64>(0))?)
}
fn read_only(path: &Path, wait: Duration) -> Result<Db> {
    let opts = OpenOptions { busy_timeout: wait, ..OpenOptions::read_only() };
    open_ro(&DbPath::new(path)?, &opts).map_err(store_busy_or)
}

/// Manifest digest: sha256 of the canonical manifest with an empty `digest`.
pub fn manifest_digest(manifest: &Manifest) -> Result<String> {
    let mut blank = manifest.clone();
    blank.digest.clear();
    let bytes = spud_proto::canonical::to_vec_serialize(&blank).map_err(|_| Error::new("backup_manifest_encoding"))?;
    Ok(spud_proto::digest::sha256_hex(&bytes).as_str().to_owned())
}

/// The canonical bytes of `manifest` with its digest filled in.
pub fn manifest_bytes(manifest: &mut Manifest) -> Result<Vec<u8>> {
    manifest.digest = manifest_digest(manifest)?;
    spud_proto::canonical::to_vec_serialize(&*manifest).map_err(|_| Error::new("backup_manifest_encoding"))
}

/// Read and check a snapshot's manifest: size, strict JSON, format, version and digest.
pub fn read_manifest(snapshot: &Path) -> Result<Manifest> {
    let bytes = spud_store::fs::read_private_file_bounded(
        &snapshot.join(MANIFEST_FILE),
        MAX_MANIFEST_BYTES,
        ModeRule::OwnerOnly,
    )?;
    // Format and version are read first, so a newer format is named as such rather than
    // failing as an unknown field.
    #[derive(Deserialize)]
    struct Head {
        format: String,
        format_version: u64,
    }
    let limits = spud_proto::strict::Limits::MANIFEST;
    let head: Head = spud_proto::from_slice(&bytes, &limits).map_err(|_| Error::new("backup_manifest_invalid"))?;
    require(head.format == FORMAT, "backup_format")?;
    require(READABLE_VERSIONS.contains(&head.format_version), "backup_format_version")?;
    let manifest: Manifest = spud_proto::from_slice(&bytes, &limits).map_err(|_| Error::new("backup_manifest_invalid"))?;
    require(manifest_digest(&manifest)? == manifest.digest, "backup_manifest_digest")?;
    let known = |name: &String| MEMBERS.iter().any(|(m, _)| m == name);
    require(manifest.files.keys().all(known), "backup_manifest_invalid")?;
    require(
        MEMBERS.iter().all(|(name, required)| !required || manifest.files.contains_key(*name)),
        "backup_manifest_invalid",
    )?;
    require(manifest.files.contains_key(ARCHIVE) || !manifest.files.contains_key(CATALOG), "backup_manifest_invalid")?;
    require(manifest.follow.len() <= MAX_FOLLOW_SOURCES, "backup_manifest_invalid")?;
    Ok(manifest)
}

/// Exclusive use of a destination for one backup or prune. Released explicitly via `flock(LOCK_UN)`
/// when dropped.
pub struct BackupDestinationGuard {
    file: spud_store::fs::LeasedFile,
}
impl Drop for BackupDestinationGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
pub fn guard_destination(out: &Path) -> Result<BackupDestinationGuard> {
    lock_destination(out)
}
fn lock_destination(out: &Path) -> Result<BackupDestinationGuard> {
    let path = out.join(LOCK_FILE);
    match spud_store::fs::create_private_file_excl(&path) {
        Ok(_) => {}
        Err(spud_store::StoreError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let file = spud_store::fs::open_regular_reader(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(BackupDestinationGuard { file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::new(BUSY)),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    files::ensure_dir(path).map_err(backup_error)?;
    spud_store::fs::check_private_dir(path)?;
    Ok(())
}

/// A new, empty database file that a backup is written into. It is neither journaled on disk
/// nor synced while pages are copied into it ([`finish_copy`] makes it a plain, synced file),
/// so the copy does only the copying: a crash before then leaves an unpublished staging copy,
/// which is never used.
fn create_copy(path: &Path) -> Result<Db> {
    require(!exists(path)?, "backup_member_exists")?;
    let opts = OpenOptions { create: Create::IfMissing, ..OpenOptions::python_shared() };
    let out = open_rw(&DbPath::new(path)?, &opts)?;
    out.pragma_update(None, "synchronous", "OFF")?;
    let mode: String = out.query_row("PRAGMA journal_mode=MEMORY", [], |r| r.get(0))?;
    require(mode.eq_ignore_ascii_case("memory"), "backup_journal_mode")?;
    Ok(out)
}

/// Make a finished copy a plain rollback-journal file (a WAL source's header says WAL), close
/// it and sync it to disk. Never done while the manager is kept waiting.
fn finish_copy(out: Db, path: &Path, name: &str) -> Result<()> {
    let mode: String = out.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
    require(mode.eq_ignore_ascii_case("delete"), "backup_journal_mode")?;
    out.close()?;
    race_point(&format!("sync:{name}"));
    spud_store::fs::open_regular_reader(path)?.sync_all()?;
    Ok(())
}

/// Copy the pages of schema `alias` of `source` into `out`, failing with `backup_busy` once
/// `deadline` has passed. The caller holds a read transaction when several schemas must agree.
/// `point` names the test pause point called before every step, if any.
fn copy_pages(source: &Connection, alias: &str, out: &mut Db, deadline: Instant, point: Option<&str>) -> Result<()> {
    let backup = Backup::new_with_names(source, alias, out, "main").map_err(busy_or)?;
    loop {
        if let Some(point) = point {
            race_point(point);
        }
        require(Instant::now() < deadline, BUSY)?;
        match backup.step(BACKUP_PAGES).map_err(busy_or)? {
            StepResult::Done => return Ok(()),
            StepResult::More => {}
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// A WAL database on its own: its readers never block the manager's writers. The copy is taken
/// inside one read transaction, so it is one moment of the store: without it the copy started
/// again at every commit of the manager, and a large store written every second never finished
/// before its time limit (`backup_busy`). A file that is gone when it is opened is
/// [`VANISHED`].
///
/// The time allowed scales with the store's size ([`BackupOptions::single_allowance`]): the copy
/// reads its own snapshot and keeps nobody waiting, so a large store copied slowly (a processor
/// quota, hashing beside it) is not abandoned as `backup_busy` when nothing contends with it.
/// The copy is synced only after its read snapshot is let go, so the store's log is held back
/// no longer than the copying takes.
fn copy_single(from: &Path, to: &Path, options: &BackupOptions, name: &str, noting: &mut Noting) -> Result<()> {
    let vanished = |e: Error| if exists(from).unwrap_or(true) { e } else { Error::new(VANISHED) };
    require(exists(from)?, VANISHED)?;
    noting.enter(PHASE_SINGLE_OPEN, Some(options.lock_wait));
    let opening = Instant::now();
    let source = read_only(from, options.lock_wait).map_err(|e| {
        noting.stopped(opening);
        vanished(e)
    })?;
    let mut out = create_copy(to)?;
    let allowance = options.single_allowance(store_bytes(from));
    noting.enter(PHASE_SINGLE_COPY, Some(allowance));
    let begun = Instant::now();
    let point = format!("step:{name}");
    let copied = source.execute_batch("BEGIN").map_err(busy_or).and_then(|()| {
        source.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get::<_, i64>(0)).map_err(busy_or)?;
        copy_pages(&source, "main", &mut out, begun + allowance, Some(&point))
    });
    let _ = source.execute_batch("ROLLBACK");
    if copied.is_err() {
        noting.stopped(begun);
    }
    copied?;
    source.close()?;
    finish_copy(out, to, name)
}

/// Every store a snapshot may copy, by file name, with its place in a state directory (the
/// catalog lives in the segments folder), in the order they are copied.
pub(crate) fn store_paths(state: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut out: Vec<(&'static str, PathBuf)> =
        [FOLLOW, DETECT, AGENT_DETECT, AGENTS, QUEUE, LEDGER, ACTIONS, ARCHIVE].iter().map(|n| (*n, state.join(n))).collect();
    out.push((CATALOG, state.join(SEGMENTS).join(CATALOG)));
    out
}

/// Bytes of a store's main file and its write-ahead log, as far as they can be seen (0 for what
/// cannot): the time allowed for its copy depends on it, and whether the upgrade rehearsal
/// copies it whole.
pub(crate) fn store_bytes(path: &Path) -> u64 {
    let size = |p: &Path| std::fs::symlink_metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut log = path.as_os_str().to_owned();
    log.push("-wal");
    size(path).saturating_add(size(Path::new(&log)))
}

/// What the consistent read took.
struct Held {
    wait: Duration,
    tries: u64,
    hold: Duration,
    parts: BTreeMap<String, u64>,
    after: Duration,
    pre: PreCopy,
}

/// What copying before the hold took ([`pre_copy`]).
#[derive(Default)]
struct PreCopy {
    /// Milliseconds spent copying before the hold, all rounds.
    ms: u64,
    /// Milliseconds of that per member, by file name.
    parts: BTreeMap<String, u64>,
    /// Copies started again because the store changed under them.
    restarts: u64,
    /// Rounds of copying before the hold (0 when it was not done).
    rounds: u64,
    /// Members copied while the read was held: they changed after their copy before the hold,
    /// or that copy did not finish.
    in_hold: Vec<String>,
    /// A writer kept a store locked past [`PRE_LOCK_WAIT`]: no more copying before the hold this
    /// try.
    given_up: bool,
}

fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked))
}

/// The members of the consistent read on one connection: the queue as `main`, the others
/// attached, each schema loaded on its own (one short read each, nothing held between them), so
/// a writer in the way is named by its file. `remaining` bounds every wait.
fn open_members(
    state: &Path,
    members: &[(&'static str, &'static str, PathBuf)],
    options: &BackupOptions,
    remaining: &dyn Fn() -> Duration,
    noting: &mut Noting,
) -> Result<Db> {
    noting.file = Some(QUEUE.to_owned());
    let mut source = read_only(&state.join(QUEUE), remaining())?;
    let opts = OpenOptions { busy_timeout: options.lock_wait, ..OpenOptions::read_only() };
    let load = |source: &Db, alias: &str| -> Result<()> {
        source.busy_timeout(remaining()).map_err(busy_or)?;
        source
            .query_row(&format!("SELECT count(*) FROM {alias}.sqlite_schema"), [], |r| r.get::<_, i64>(0))
            .map_err(busy_or)?;
        Ok(())
    };
    load(&source, "main")?;
    for (alias, name, path) in members.iter().skip(1) {
        noting.file = Some((*name).to_owned());
        source.busy_timeout(remaining()).map_err(busy_or)?;
        source.attach(&DbPath::new(path)?, alias, &opts).map_err(store_busy_or)?;
        load(&source, alias)?;
    }
    Ok(source)
}

/// Take every read lock of the consistent read ([`copy_consistent`]) on `source` (opened here
/// when not given). Returns the connection inside its transaction with every lock held, and the
/// tries it took.
fn get_in(
    state: &Path,
    members: &[(&'static str, &'static str, PathBuf)],
    options: &BackupOptions,
    entry: Instant,
    noting: &mut Noting,
    source: Option<Db>,
) -> Result<(Db, u64)> {
    let entry_deadline = entry + options.lock_wait;
    let remaining = || entry_deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let source = match source {
        Some(source) => source,
        None => open_members(state, members, options, &remaining, noting)?,
    };
    // Every read lock in one try, or none.
    source.busy_timeout(Duration::ZERO).map_err(busy_or)?;
    let mut tries = 0u64;
    let mut pause = Duration::from_millis(1);
    loop {
        tries += 1;
        source.execute_batch("BEGIN").map_err(busy_or)?;
        let mut blocked = None;
        for (alias, name, _) in members {
            // Reading each schema takes its shared lock now, held until the transaction ends.
            let read = source.query_row(&format!("SELECT count(*) FROM {alias}.sqlite_schema"), [], |r| r.get::<_, i64>(0));
            if let Err(e) = read {
                blocked = Some((*name, e));
                break;
            }
        }
        let Some((name, e)) = blocked else { return Ok((source, tries)) };
        let _ = source.execute_batch("ROLLBACK");
        noting.file = Some(name.to_owned());
        if !is_busy(&e) || Instant::now() >= entry_deadline {
            return Err(busy_or(e));
        }
        std::thread::sleep(pause.min(remaining()));
        pause = (pause * 2).min(ENTRY_PAUSE_MAX);
    }
}

/// The store's version as this connection last saw it (`PRAGMA data_version`): it changes when,
/// and only when, another connection committed to it, which SQLite learns from the file's change
/// counter each time a read begins (the same test by which it knows its own page cache is still
/// good). Read inside a read transaction it is the version of the pages that read sees.
fn data_version(source: &Connection, alias: &str) -> Result<i64> {
    source.query_row(&format!("PRAGMA {alias}.data_version"), [], |r| r.get(0)).map_err(busy_or)
}

/// How a copy before the hold ended.
enum PreCopied {
    /// Every page copied, all of them at this version of the store.
    Done(i64),
    /// Not finished within its time or its restarts; it is copied while the read is held.
    NotFinished,
    /// A writer kept the store locked past [`PRE_LOCK_WAIT`]: copying before the hold stops.
    Busy,
}

/// Copy the pages of schema `alias` into `out` before the hold, in steps of [`PRE_STEP_PAGES`],
/// each in a read transaction of its own: a writer waits for one step at most. A commit by the
/// manager between steps makes SQLite start the copy again from the first page (the store's
/// pager is reset, and every backup of it restarts), so when the last step ends the copy is one
/// moment of the store: the version that last step read, returned with it.
fn pre_copy(
    source: &Connection,
    alias: &str,
    name: &str,
    out: &mut Db,
    deadline: Instant,
    pre: &mut PreCopy,
) -> Result<PreCopied> {
    let backup = Backup::new_with_names(source, alias, out, "main").map_err(busy_or)?;
    let point = format!("pre:{name}");
    let mut seen: Option<i64> = None;
    let mut restarts = 0u64;
    loop {
        race_point(&point);
        if Instant::now() >= deadline {
            return Ok(PreCopied::NotFinished);
        }
        source.execute_batch("BEGIN").map_err(busy_or)?;
        let step = (|| -> std::result::Result<Option<(i64, StepResult)>, rusqlite::Error> {
            match source.query_row(&format!("SELECT count(*) FROM {alias}.sqlite_schema"), [], |r| r.get::<_, i64>(0)) {
                Ok(_) => {}
                Err(e) if is_busy(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
            let version: i64 = source.query_row(&format!("PRAGMA {alias}.data_version"), [], |r| r.get(0))?;
            Ok(Some((version, backup.step(PRE_STEP_PAGES)?)))
        })();
        let _ = source.execute_batch("ROLLBACK");
        let Some((version, step)) = step.map_err(busy_or)? else { return Ok(PreCopied::Busy) };
        if seen.is_some_and(|v| v != version) {
            restarts += 1;
            pre.restarts = pre.restarts.saturating_add(1);
            if restarts > MAX_PRE_RESTARTS {
                return Ok(PreCopied::NotFinished);
            }
        }
        seen = Some(version);
        match step {
            StepResult::Done => return Ok(PreCopied::Done(version)),
            StepResult::More => {}
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// Copy before the hold the members at `order` (indexes into `members`), noting the version each
/// finished copy is of in `versions` (`None`: not finished, copied while held).
#[allow(clippy::too_many_arguments)]
fn pre_copy_members(
    source: &Connection,
    members: &[(&'static str, &'static str, PathBuf)],
    outs: &mut [Db],
    versions: &mut [Option<i64>],
    order: &[usize],
    deadline: Instant,
    pre: &mut PreCopy,
    noting: &mut Noting,
) -> Result<()> {
    pre.rounds += 1;
    for &i in order {
        let (Some((alias, name, _)), Some(out), Some(version)) = (members.get(i), outs.get_mut(i), versions.get_mut(i)) else {
            continue;
        };
        *version = None;
        if pre.given_up {
            continue;
        }
        noting.file = Some((*name).to_owned());
        let begun = Instant::now();
        let outcome = pre_copy(source, alias, name, out, deadline, pre)?;
        *pre.parts.entry((*name).to_owned()).or_default() += millis(begun.elapsed());
        match outcome {
            PreCopied::Done(v) => {
                *version = Some(v);
                race_point(&format!("precopied:{name}"));
            }
            PreCopied::NotFinished => {}
            PreCopied::Busy => pre.given_up = true,
        }
    }
    Ok(())
}

/// The order members are copied before the hold: the queue, written most often, last, so the
/// time between its copy and the hold is the shortest.
fn pre_order(members: &[(&'static str, &'static str, PathBuf)], wanted: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = wanted.iter().copied().filter(|i| members.get(*i).is_some_and(|m| m.1 != QUEUE)).collect();
    order.extend(wanted.iter().copied().filter(|i| members.get(*i).is_some_and(|m| m.1 == QUEUE)));
    order
}

/// Copy the pages of schema `alias` into `out` while the read is held, in steps of
/// [`HOLD_STEP_PAGES`], failing with `backup_busy` before `deadline` is passed: a step is not
/// started unless the time left is more than the slowest step of this copy so far, and the
/// deadline is checked again after every step. One step is not interrupted, so it is kept small.
fn copy_pages_held(source: &Connection, alias: &str, out: &mut Db, deadline: Instant, point: &str) -> Result<()> {
    let backup = Backup::new_with_names(source, alias, out, "main").map_err(busy_or)?;
    let mut slowest = Duration::ZERO;
    loop {
        race_point(point);
        let now = Instant::now();
        require(now < deadline && deadline.saturating_duration_since(now) > slowest, BUSY)?;
        let begun = Instant::now();
        let step = backup.step(HOLD_STEP_PAGES).map_err(busy_or)?;
        slowest = slowest.max(begun.elapsed());
        match step {
            StepResult::Done => return Ok(()),
            StepResult::More => {}
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// Queue, ledgers, archive and catalog in one read transaction, so they agree with each other.
///
/// Before the hold ([`BackupOptions::pre_copy`], on by default): every member is copied in short
/// steps, each its own read transaction, so the manager's writers wait one step at most; SQLite
/// starts a copy again when the store changes under it, and each finished copy is of one version
/// of its store ([`pre_copy`]). The queue is copied last.
///
/// Getting in: each schema is loaded first (one short read each, holding nothing between
/// them), then every read lock is taken in one try without waiting; a try that meets a lock a
/// writer holds lets go of all it took and pauses briefly before the next, until
/// `options.lock_wait` has passed since the start (`backup_busy`, naming the file in the way).
/// So the wait never keeps a writer waiting, and a writer never waits on a partly taken set.
///
/// The hold: once every lock is taken, each member's version is compared with the version its
/// copy before the hold is of. A member no one has committed to since is already copied exactly
/// as it stands now. When some changed, the first round lets go and copies those again before
/// the hold, then gets in again ([`PRE_ROUNDS`]); in the last round, the members that changed (or
/// whose copy did not finish) are copied while the read is held, as every member was before
/// 2026-11-26. Every copy then shows the same moment. The hold, checks and copying alike, is
/// given up at `options.max_hold` (`backup_busy`). Finishing and syncing the copies happens
/// after the locks are let go.
fn copy_consistent(state: &Path, staging: &Path, options: &BackupOptions, noting: &mut Noting) -> Result<Held> {
    let mut pre = PreCopy::default();
    let held = copy_consistent_noting(state, staging, options, noting, &mut pre);
    if held.is_err() {
        // A stopped try says what its copying before the hold did (`backup_stopped`).
        noting.pre_copy = Some(PreCopyNoted::of(&pre));
    }
    held
}

/// [`copy_consistent`], with what its copying before the hold does kept in `pre`.
fn copy_consistent_noting(
    state: &Path,
    staging: &Path,
    options: &BackupOptions,
    noting: &mut Noting,
    pre: &mut PreCopy,
) -> Result<Held> {
    noting.file = Some(QUEUE.to_owned());
    race_point(&format!("member:{QUEUE}"));
    let archive = state.join(ARCHIVE);
    let catalog = state.join(SEGMENTS).join(CATALOG);
    // Sealing needs the archive, so a catalog without one is not a state this module understands.
    require(exists(&archive)? || !exists(&catalog)?, INCONSISTENT)?;
    // (alias, file name, path). The ledger is written only in the queue's own transactions (it is
    // attached to the queue's connection), so it is read in the same transaction as the queue;
    // the action ledger likewise (`crate::actions`).
    let mut members: Vec<(&'static str, &'static str, PathBuf)> = vec![("main", QUEUE, state.join(QUEUE))];
    for (alias, name, path) in [("closings", LEDGER, state.join(LEDGER)), ("actions", ACTIONS, state.join(ACTIONS))] {
        if exists(&path)? {
            members.push((alias, name, path));
        }
    }
    if exists(&archive)? {
        members.push(("cold", ARCHIVE, archive));
        if exists(&catalog)? {
            members.push(("catalog", CATALOG, catalog));
        }
    }
    // The copies are opened before the wait, so the hold does not include making them.
    let mut outs = Vec::with_capacity(members.len());
    for (_, name, _) in &members {
        noting.file = Some((*name).to_owned());
        outs.push(create_copy(&staging.join(name))?);
    }
    let all: Vec<usize> = (0..members.len()).collect();
    let mut versions: Vec<Option<i64>> = vec![None; members.len()];
    let mut source: Option<Db> = None;
    // Copying before the hold has the time a write-ahead-log store of the members' size would.
    let allowance = options.single_allowance(members.iter().map(|m| store_bytes(&m.2)).fold(0, u64::saturating_add));
    let pre_begun = Instant::now();
    let pre_deadline = pre_begun + allowance;
    let pre_wait = options.lock_wait.min(PRE_LOCK_WAIT);
    if options.pre_copy {
        noting.enter(PHASE_PRE_COPY, Some(allowance));
        let open_deadline = pre_begun + pre_wait;
        let remaining = || open_deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        match open_members(state, &members, options, &remaining, noting) {
            Ok(db) => source = Some(db),
            // The wait to get in names the store in the way.
            Err(e) if e.code() == BUSY => pre.given_up = true,
            Err(e) => {
                noting.stopped(pre_begun);
                return Err(e);
            }
        }
        if let Some(db) = &source {
            db.busy_timeout(pre_wait).map_err(busy_or)?;
            let copied = pre_copy_members(db, &members, &mut outs, &mut versions, &pre_order(&members, &all), pre_deadline, pre, noting);
            if copied.is_err() {
                noting.stopped(pre_begun);
            }
            copied?;
        }
        pre.ms = millis(pre_begun.elapsed());
    }
    loop {
        noting.file = Some(QUEUE.to_owned());
        noting.enter(PHASE_ENTRY, Some(options.lock_wait));
        let entry = Instant::now();
        let got_in = get_in(state, &members, options, entry, noting, source.take());
        if got_in.is_err() {
            noting.wait_ms = Some(millis(entry.elapsed()));
            noting.stopped(entry);
        }
        let (db, tries) = got_in?;
        let started = Instant::now();
        let wait = started.saturating_duration_since(entry);
        noting.wait_ms = Some(millis(wait));
        noting.enter(PHASE_HOLD, Some(options.max_hold));
        let deadline = started + options.max_hold;
        let mut parts = BTreeMap::new();
        let mut changed = Vec::new();
        let checked = (|| -> Result<()> {
            for (i, (alias, name, _)) in members.iter().enumerate() {
                noting.file = Some((*name).to_owned());
                if versions.get(i).copied().flatten() != Some(data_version(&db, alias)?) {
                    changed.push(i);
                }
            }
            Ok(())
        })();
        if checked.is_err() {
            let _ = db.execute_batch("ROLLBACK");
            noting.hold_ms = Some(millis(started.elapsed()));
            noting.stopped(started);
            checked?;
        }
        // Changed since their copy: let go, copy them again before the hold, and get in again.
        let again = options.pre_copy && !changed.is_empty() && !pre.given_up && pre.rounds < PRE_ROUNDS && Instant::now() < pre_deadline;
        if again {
            let _ = db.execute_batch("ROLLBACK");
            noting.enter(PHASE_PRE_COPY, Some(allowance));
            let round = Instant::now();
            db.busy_timeout(pre_wait).map_err(busy_or)?;
            let copied = pre_copy_members(&db, &members, &mut outs, &mut versions, &pre_order(&members, &changed), pre_deadline, pre, noting);
            if copied.is_err() {
                noting.stopped(round);
            }
            copied?;
            pre.ms = pre.ms.saturating_add(millis(round.elapsed()));
            source = Some(db);
            continue;
        }
        let copied = (|| -> Result<()> {
            for (i, ((alias, name, _), out)) in members.iter().zip(outs.iter_mut()).enumerate() {
                noting.file = Some((*name).to_owned());
                if !changed.contains(&i) {
                    parts.insert((*name).to_owned(), 0);
                    continue;
                }
                let begun = Instant::now();
                copy_pages_held(&db, alias, out, deadline, &format!("hold:{name}"))?;
                parts.insert((*name).to_owned(), millis(begun.elapsed()));
                pre.in_hold.push((*name).to_owned());
            }
            // The whole hold, not only its copying, ends inside the limit.
            noting.file = None;
            require(Instant::now() < deadline, BUSY)
        })();
        let _ = db.execute_batch("ROLLBACK");
        let hold = started.elapsed();
        noting.hold_ms = Some(millis(hold));
        if copied.is_err() {
            noting.stopped(started);
        }
        copied?;
        db.close()?;
        // The manager is let go: what remains is done on the copies alone.
        noting.enter(PHASE_AFTER, None);
        let after = Instant::now();
        for ((_, name, _), out) in members.iter().zip(outs) {
            noting.file = Some((*name).to_owned());
            finish_copy(out, &staging.join(name), name)?;
        }
        noting.file = Some(QUEUE.to_owned());
        return Ok(Held { wait, tries, hold, parts, after: after.elapsed(), pre: std::mem::take(pre) });
    }
}

/// [`copy_consistent`], tried again after a pause when a try is given up at the wait or at the
/// hold, until [`BackupOptions::hold_attempts`] tries have been made. A given-up try leaves only
/// its own unfinished copies in the staging folder; they are removed before the next. Returns
/// what the try that passed took, with the tries given up before it.
fn copy_consistent_tries(
    state: &Path,
    staging: &Path,
    options: &BackupOptions,
    noting: &mut Noting,
) -> Result<(Held, u64, Vec<HoldGivenUp>)> {
    let attempts = u64::from(options.hold_attempts.max(1));
    let mut given_up = Vec::new();
    let mut attempt = 1u64;
    loop {
        noting.hold_attempts = Some(attempt);
        noting.wait_ms = None;
        noting.hold_ms = None;
        noting.pre_copy = None;
        let error = match copy_consistent(state, staging, options, noting) {
            Ok(held) => return Ok((held, attempt, given_up)),
            Err(error) => error,
        };
        let phase = noting.phase.filter(|p| *p == PHASE_ENTRY || *p == PHASE_HOLD);
        let (Some(phase), true) = (phase, error.code() == BUSY && attempt < attempts) else { return Err(error) };
        given_up.push(HoldGivenUp {
            phase,
            file: noting.file.clone(),
            allowed_ms: noting.allowed_ms,
            elapsed_ms: noting.elapsed_ms,
            pre_copy: noting.pre_copy.clone(),
        });
        for name in [QUEUE, LEDGER, ACTIONS, ARCHIVE, CATALOG] {
            match std::fs::remove_file(staging.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        std::thread::sleep(options.hold_retry_pause.saturating_mul(u32::try_from(attempt).unwrap_or(u32::MAX)));
        attempt += 1;
    }
}

/// One row of a catalog copy.
struct PartRow {
    sha256: String,
    bytes: u64,
    records: u64,
    content_digest: String,
    sealed: bool,
}

/// Visit every catalog row in order, one at a time. A catalog of any size is never held in memory.
fn each_part(catalog: &Path, mut visit: impl FnMut(PartRow) -> Result<()>) -> Result<()> {
    let db = read_only(catalog, Duration::from_millis(100))?;
    {
        let mut statement =
            db.prepare("SELECT sha256,bytes,records,content_digest,phase FROM segments ORDER BY sha256")?;
        let mut rows = statement.query([])?;
        let mut prepared = 0u32;
        while let Some(row) = rows.next()? {
            let sha256: String = row.get(0)?;
            let phase: String = row.get(4)?;
            let part = PartRow {
                bytes: to_u64(row.get(1)?)?,
                records: to_u64(row.get(2)?)?,
                content_digest: row.get(3)?,
                sealed: match phase.as_str() {
                    "sealed" => true,
                    "prepared" => false,
                    _ => return Err(Error::new(INCONSISTENT)),
                },
                sha256,
            };
            require(is_hex64(&part.sha256) && part.bytes > 0, INCONSISTENT)?;
            if !part.sealed {
                prepared += 1;
                require(prepared <= 1, INCONSISTENT)?;
            }
            visit(part)?;
        }
    }
    db.close()?;
    Ok(())
}

fn object_path(objects: &Path, sha: &str) -> PathBuf {
    objects.join(format!("{sha}.sqlite"))
}

/// The object for `part` exists, is a private regular file and has the catalogued size.
fn object_present(objects: &Path, part: &PartRow) -> Result<bool> {
    let path = object_path(objects, &part.sha256);
    if !exists(&path)? {
        return Ok(false);
    }
    let meta = files::private(&path, false, "backup_object_permissions").map_err(backup_error)?;
    require(meta.size() == part.bytes, "backup_object_size")?;
    Ok(true)
}

/// Hash and check one part record by record against its catalog row.
fn verify_part(path: &Path, part: &PartRow) -> Result<()> {
    let (sha, size) = spud_cases::segments::file_digest(path, None).map_err(cases_error)?;
    require(sha == part.sha256 && size == part.bytes, "backup_object_integrity")?;
    let facts = spud_cases::segments::validate_database(path, None).map_err(cases_error)?;
    require(
        to_u64(facts.records)? == part.records && facts.content_digest == part.content_digest,
        "backup_object_integrity",
    )
}

/// Copy a part the destination does not hold yet, checking it in full once.
fn store_object(source: &Path, objects: &Path, part: &PartRow) -> Result<u64> {
    let staged = objects.join(format!(".incoming-{}.sqlite", part.sha256));
    if exists(&staged)? {
        // Left by an interrupted run of ours; never a published object.
        std::fs::remove_file(&staged)?;
    }
    let stored = (|| -> Result<u64> {
        let fact = copy_file(source, &staged, spud_cases::segments::MAX_BYTES, PART_CODES)?;
        require(fact.sha256 == part.sha256 && fact.size == part.bytes, "backup_part_changed")?;
        verify_part(&staged, part)?;
        files::rename_noreplace(&staged, &object_path(objects, &part.sha256)).map_err(backup_error)?;
        Ok(fact.size)
    })();
    if stored.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    let size = stored?;
    files::fsync_directory(objects).map_err(backup_error)?;
    Ok(size)
}

fn evidence_object(objects: &Path, sha: &str) -> PathBuf {
    objects.join(format!("{sha}.evidence.gz"))
}

fn tally_evidence(counts: &mut Counts, part: &crate::agent_age::PartRow) {
    if part.has_file() {
        counts.evidence_parts += 1;
        counts.evidence_bytes = counts.evidence_bytes.saturating_add(part.bytes);
    }
    if part.in_chain() {
        counts.evidence_records = counts.evidence_records.saturating_add(part.records);
    }
    if matches!(part.phase.as_str(), "expiring" | "expired") {
        counts.evidence_expired += 1;
    }
}

/// Visit every evidence part row of an evidence-store copy.
fn each_evidence_part(copy: &Path, visit: impl FnMut(crate::agent_age::PartRow) -> Result<()>) -> Result<()> {
    let db = read_only(copy, Duration::from_millis(100))?;
    let visited = crate::agent_age::each_part(&db, visit);
    db.close()?;
    visited
}

/// The object for an evidence part exists, is private and has the catalogued size.
fn evidence_present(objects: &Path, part: &crate::agent_age::PartRow) -> Result<bool> {
    let Some(sha) = part.sha256.as_deref() else { return Err(Error::new(INCONSISTENT)) };
    let path = evidence_object(objects, sha);
    if !exists(&path)? {
        return Ok(false);
    }
    let meta = files::private(&path, false, "backup_object_permissions").map_err(backup_error)?;
    require(meta.size() == part.bytes, "backup_object_size")?;
    Ok(true)
}

/// Check one evidence part file in full against its catalog row.
fn verify_evidence(path: &Path, part: &crate::agent_age::PartRow) -> Result<()> {
    let (header, facts) = crate::agent_age::check_part(path, |_, _| Ok(()))
        .map_err(|_| Error::new("backup_object_integrity"))?;
    let same = Some(facts.sha256.as_str()) == part.sha256.as_deref()
        && facts.bytes == part.bytes
        && facts.records == part.records
        && header.part == part.id
        && (!part.in_chain() || Some(facts.content_digest.as_str()) == part.content_digest.as_deref());
    require(same, "backup_object_integrity")
}

/// Copy an evidence part the destination does not hold yet, checking it in full once.
fn store_evidence(source: &Path, objects: &Path, part: &crate::agent_age::PartRow) -> Result<u64> {
    let sha = part.sha256.as_deref().ok_or(Error::new(INCONSISTENT))?;
    let staged = objects.join(format!(".incoming-{sha}.evidence.gz"));
    if exists(&staged)? {
        // Left by an interrupted run of ours; never a published object.
        std::fs::remove_file(&staged)?;
    }
    let stored = (|| -> Result<u64> {
        require(exists(source)?, "backup_evidence_part_missing")?;
        let fact = copy_file(source, &staged, crate::agent_age::MAX_PART_FILE_BYTES, PART_CODES)?;
        require(fact.sha256 == sha && fact.size == part.bytes, "backup_part_changed")?;
        verify_evidence(&staged, part)?;
        files::rename_noreplace(&staged, &evidence_object(objects, sha)).map_err(backup_error)?;
        Ok(fact.size)
    })();
    if stored.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    let size = stored?;
    files::fsync_directory(objects).map_err(backup_error)?;
    Ok(size)
}

fn follow_positions(follow: &Path) -> Result<Vec<FollowPosition>> {
    let db = read_only(follow, Duration::from_millis(100))?;
    let mut out = Vec::new();
    {
        let mut statement =
            db.prepare("SELECT source,dev,ino,offset,discarding,anchor FROM follow_cursor ORDER BY source")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            require(out.len() < MAX_FOLLOW_SOURCES, "backup_follow_sources")?;
            out.push(FollowPosition {
                source: row.get(0)?,
                dev: row.get(1)?,
                ino: row.get(2)?,
                offset: to_u64(row.get(3)?)?,
                discarding: row.get(4)?,
                anchor: row.get(5)?,
            });
        }
    }
    db.close()?;
    Ok(out)
}

/// Counts of the hot queue and archive copies (catalog counts are added by the caller).
fn mutable_counts(snapshot: &Path, has_archive: bool) -> Result<Counts> {
    let db = read_only(&snapshot.join(QUEUE), Duration::from_millis(100))?;
    let mut counts = Counts {
        hot_cases: count(&db, "SELECT count(*) FROM events")?,
        archived_markers: count(&db, "SELECT count(*) FROM archived_events")?,
        ..Default::default()
    };
    db.close()?;
    if has_archive {
        let cold = read_only(&snapshot.join(ARCHIVE), Duration::from_millis(100))?;
        counts.cold_waiting = count(&cold, "SELECT count(*) FROM events")?;
        cold.close()?;
    }
    Ok(counts)
}

/// Back up the live-shadow state in `state` into the destination `out` while the manager runs.
pub fn backup_live(state: &Path, out: &Path, options: &BackupOptions) -> Result<BackupReport> {
    backup_live_noting(state, out, options).map_err(|(error, _)| error)
}

/// [`backup_live`], and on failure the name (only the name) of the file it was copying, if any.
pub fn backup_live_noting(
    state: &Path,
    out: &Path,
    options: &BackupOptions,
) -> std::result::Result<BackupReport, (Error, Option<String>)> {
    backup_live_attempt(state, out, options).map_err(|stopped| (stopped.error, stopped.file))
}

/// [`backup_live`], and on failure how far it got ([`Stopped`]).
pub fn backup_live_attempt(state: &Path, out: &Path, options: &BackupOptions) -> std::result::Result<BackupReport, Stopped> {
    let mut noting = Noting::default();
    let mut single_ms = BTreeMap::new();
    backup_inner(state, out, options, &[], &mut single_ms, &mut noting, true).map_err(|error| Stopped::from_noting(error, noting))
}

/// The members the upgrade rehearsal may leave out of its own copy ([`backup_for_rehearsal`]):
/// the optional stores copied on their own, each in its own read snapshot. The follow position
/// (required) and the members of the consistent read (whose counts are compared with each other)
/// are always copied.
pub const LEAVABLE_MEMBERS: [&str; 3] = [DETECT, AGENT_DETECT, AGENTS];

/// What a copy for the upgrade rehearsal took.
#[derive(Debug)]
pub struct RehearsalCopy {
    /// As [`backup_live_attempt`] reports it.
    pub report: BackupReport,
    /// Milliseconds spent copying each store copied on its own (in its own read snapshot), by
    /// file name.
    pub single_ms: BTreeMap<String, u64>,
}

/// A copy for the upgrade rehearsal (`crate::rehearse`): [`backup_live_attempt`] exactly, except
/// that the members named in `leave_out` (each one of [`LEAVABLE_MEMBERS`]) are not copied, so
/// the snapshot is the one a state without them gives, and the sealed evidence parts that only
/// the evidence store names are not copied with it. The real backup never leaves anything out.
#[doc(hidden)]
pub fn backup_for_rehearsal(
    state: &Path,
    out: &Path,
    options: &BackupOptions,
    leave_out: &[&str],
) -> std::result::Result<RehearsalCopy, Stopped> {
    let mut noting = Noting::default();
    let mut single_ms = BTreeMap::new();
    let copied = if leave_out.iter().all(|m| LEAVABLE_MEMBERS.contains(m)) {
        backup_inner(state, out, options, leave_out, &mut single_ms, &mut noting, false)
    } else {
        Err(Error::new("backup_member_required"))
    };
    match copied {
        Ok(report) => Ok(RehearsalCopy { report, single_ms }),
        Err(error) => Err(Stopped::from_noting(error, noting)),
    }
}

fn backup_inner(
    state: &Path,
    out: &Path,
    options: &BackupOptions,
    leave_out: &[&str],
    single_ms: &mut BTreeMap<String, u64>,
    noting: &mut Noting,
    write_marker: bool,
) -> Result<BackupReport> {
    noting.enter(PHASE_PREPARE, None);
    plain_absolute(state)?;
    plain_absolute(out)?;
    spud_store::fs::check_private_dir(state)?;
    let marker = spud_store::fs::read_private_file_bounded(&state.join(MARKER), 128, ModeRule::ExactlyOwnerRw)?;
    require(marker == crate::runtime::LIVE_MARKER, "shadow_state_marker_mismatch")?;
    require(!state.join("OFFLINE-ONLY").try_exists()?, "state_mode_mismatch")?;
    require(!out.starts_with(state) && !state.starts_with(out), "backup_destination_inside_state")?;
    // The same, where the two really are: a link in a parent folder must not put the destination
    // inside the live state (or the state inside it). Checked before anything is created.
    let (real_state, real_out) = (std::fs::canonicalize(state)?, real_place(out)?);
    require(!real_out.starts_with(&real_state) && !real_state.starts_with(&real_out), "backup_destination_inside_state")?;
    ensure_private_dir(out)?;
    noting.enter(PHASE_DESTINATION, None);
    let _lock = lock_destination(out)?;
    noting.enter(PHASE_PREPARE, None);
    let objects = out.join(OBJECTS_DIR);
    let snapshots = out.join(SNAPSHOTS_DIR);
    ensure_private_dir(&objects)?;
    ensure_private_dir(&snapshots)?;
    let staging = files::mkdtemp(&snapshots, ".staging-").map_err(backup_error)?;
    let result = take_snapshot(state, &staging, &objects, options, leave_out, single_ms, noting);
    let (manifest, mut report) = match result {
        Ok(done) => done,
        Err(e) => {
            // Our own unpublished staging copy; never evidence.
            let _ = files::remove_tree(&staging);
            return Err(e);
        }
    };
    let suffix = staging
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix(".staging-"))
        .ok_or(Error::new("backup_staging"))?
        .to_owned();
    let final_path = snapshots.join(format!("snap-{:012}-{suffix}", manifest.created.max(0)));
    noting.file = None;
    let published = files::rename_noreplace(&staging, &final_path).map_err(backup_error);
    if let Err(e) = published {
        let _ = files::remove_tree(&staging);
        return Err(e);
    }
    files::fsync_directory(&snapshots).map_err(backup_error)?;
    report.snapshot = final_path;
    // The marker last, still holding the destination's lock: it names a snapshot that is
    // published and was checked. The upgrade rehearsal's copies write none.
    if write_marker {
        noting.enter(PHASE_MARKER, None);
        noting.file = Some(PUBLISH_ORDER_FILE.to_owned());
        let name = report.snapshot.file_name().and_then(|n| n.to_str()).ok_or(Error::new("backup_snapshot_path"))?;
        note_published(out, name)?;
        noting.file = Some(LAST_BACKUP_FILE.to_owned());
        write_last_backup(out, &report, manifest.created)?;
        noting.file = None;
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn take_snapshot(
    state: &Path,
    staging: &Path,
    objects: &Path,
    options: &BackupOptions,
    leave_out: &[&str],
    single_ms: &mut BTreeMap<String, u64>,
    noting: &mut Noting,
) -> Result<(Manifest, BackupReport)> {
    // One write-ahead-log member, named for the report and the test pause point.
    let mut single = |name: &str| -> Result<()> {
        noting.file = Some(name.to_owned());
        race_point(&format!("member:{name}"));
        let begun = Instant::now();
        copy_single(&state.join(name), &staging.join(name), options, name, noting)?;
        single_ms.insert(name.to_owned(), millis(begun.elapsed()));
        Ok(())
    };
    // An optional member is copied when it exists, unless the rehearsal leaves it out (the real
    // backup never does).
    let wanted = |name: &str| -> Result<bool> { Ok(!leave_out.contains(&name) && exists(&state.join(name))?) };
    // 1. The position first: it can only lag what the queue holds, never lead it.
    single(FOLLOW)?;
    if wanted(DETECT)? {
        single(DETECT)?;
    }
    // The agent input's engine state is saved only after the decisions that cover it, so it is
    // copied before them: it can only lag them, as `detect.sqlite` lags the follow position.
    if wanted(AGENT_DETECT)? {
        single(AGENT_DETECT)?;
    }
    // Records and their position share each transaction, so this copy needs no other. Decisions
    // and their position do too; a case is marked admitted only after the queue holds it, and the
    // queue is copied after this, so a copied mark never names a case the copied queue lacks.
    if wanted(AGENTS)? {
        single(AGENTS)?;
    }
    // 2. Queue, archive and catalog together.
    let overlay = crate::console_changes::read_overlay(state)?;
    let (held, hold_attempts, holds_given_up) = copy_consistent_tries(state, staging, options, noting)?;
    // The queue contains the change journal. Retry if the settings changed across its snapshot.
    require(crate::console_changes::read_overlay(state)? == overlay, BUSY)?;
    if let Some(settings) = overlay {
        crate::console_changes::write_overlay(staging, &settings)?;
    }
    // The case-receipt archive, as far as the copied queue's mark: restored together, the queue,
    // its mark and the archive agree.
    noting.file = Some(RECEIPTS.to_owned());
    copy_receipt_prefix(state, staging)?;
    // 3. The marker.
    noting.file = Some(MARKER.to_owned());
    copy_file(&state.join(MARKER), &staging.join(MARKER), 128, SNAPSHOT_COPY)?;
    race_point("parts");
    // 4. Parts named by the catalog copy. Only ones the destination lacks are copied.
    let has_archive = exists(&staging.join(ARCHIVE))?;
    let mut counts = mutable_counts(staging, has_archive)?;
    let (mut copied, mut reused, mut bytes) = (0u64, 0u64, 0u64);
    if exists(&staging.join(CATALOG))? {
        let segments = state.join(SEGMENTS);
        each_part(&staging.join(CATALOG), |part| {
            tally(&mut counts, &part);
            noting.file = Some(format!("{}.sqlite", part.sha256));
            if object_present(objects, &part)? {
                reused += 1;
            } else {
                bytes = bytes.saturating_add(store_object(&object_path(&segments, &part.sha256), objects, &part)?);
                copied += 1;
            }
            Ok(())
        })?;
    }
    // Sealed agent evidence named by the evidence-store copy. Only ones the destination lacks.
    if exists(&staging.join(AGENTS))? {
        let parts = state.join(crate::agent_age::PARTS_DIR);
        each_evidence_part(&staging.join(AGENTS), |part| {
            tally_evidence(&mut counts, &part);
            if !part.has_file() {
                return Ok(());
            }
            noting.file = part.sha256.as_deref().map(crate::agent_age::part_file_name);
            if evidence_present(objects, &part)? {
                reused += 1;
            } else {
                let sha = part.sha256.as_deref().ok_or(Error::new(INCONSISTENT))?;
                let source = parts.join(crate::agent_age::part_file_name(sha));
                bytes = bytes.saturating_add(store_evidence(&source, objects, &part)?);
                copied += 1;
            }
            Ok(())
        })?;
    }
    // 5. Hashes and the manifest.
    let mut facts = BTreeMap::new();
    for (name, _) in MEMBERS {
        let path = staging.join(name);
        noting.file = Some(name.to_owned());
        if exists(&path)? {
            race_point(&format!("hash:{name}"));
            facts.insert(name.to_owned(), hash_file(&path, MAX_DB_BYTES)?);
        }
    }
    let mut manifest = Manifest {
        format: FORMAT.to_owned(),
        format_version: FORMAT_VERSION,
        written_by: format!("spudd {}", env!("CARGO_PKG_VERSION")),
        created: options.now,
        files: facts,
        counts,
        follow: follow_positions(&staging.join(FOLLOW))?,
        digest: String::new(),
    };
    noting.file = Some(MANIFEST_FILE.to_owned());
    let bytes_out = manifest_bytes(&mut manifest)?;
    let path = staging.join(MANIFEST_FILE);
    spud_store::fs::create_private_file_excl(&path)?;
    spud_store::fs::write_private_file_atomic(&path, &bytes_out)?;
    // The copy is checked as a restore would check it before it is published.
    noting.file = None;
    verify_in(staging, objects, false)?;
    files::fsync_directory(staging).map_err(backup_error)?;
    let report = BackupReport {
        snapshot: staging.to_owned(),
        counts,
        parts_copied: copied,
        parts_reused: reused,
        bytes_copied: bytes,
        hold_ms: millis(held.hold),
        wait_ms: millis(held.wait),
        wait_tries: held.tries,
        hold_parts: held.parts,
        after_hold_ms: millis(held.after),
        hold_attempts,
        holds_given_up,
        pre_copy_ms: held.pre.ms,
        pre_copy_parts: held.pre.parts,
        pre_copy_rounds: held.pre.rounds,
        pre_copy_restarts: held.pre.restarts,
        copied_in_hold: held.pre.in_hold,
    };
    Ok((manifest, report))
}

fn tally(counts: &mut Counts, part: &PartRow) {
    if part.sealed {
        counts.sealed_parts += 1;
        counts.sealed_records = counts.sealed_records.saturating_add(part.records);
        counts.sealed_bytes = counts.sealed_bytes.saturating_add(part.bytes);
    } else {
        counts.prepared_parts += 1;
    }
}

/// The object store shared by every snapshot in a destination.
fn objects_for(snapshot: &Path) -> Result<PathBuf> {
    let snapshots = snapshot.parent().ok_or(Error::new("backup_snapshot_path"))?;
    require(snapshots.file_name().and_then(|n| n.to_str()) == Some(SNAPSHOTS_DIR), "backup_snapshot_path")?;
    let out = snapshots.parent().ok_or(Error::new("backup_snapshot_path"))?;
    Ok(out.join(OBJECTS_DIR))
}

/// Check a snapshot. The fast mode hashes every mutable copy, checks each database and that
/// hot, archived and waiting cases agree and that the catalog matches the objects present.
/// `full` also hashes every part, checks it record by record and that no case is in two places.
pub fn verify_snapshot(snapshot: &Path, full: bool) -> Result<VerifyReport> {
    plain_absolute(snapshot)?;
    let objects = objects_for(snapshot)?;
    verify_in(snapshot, &objects, full)
}

fn require_rollback_header(path: &Path) -> Result<()> {
    let mut file = spud_store::fs::open_regular_reader(path)?;
    let mut header = [0u8; 100];
    file.read_exact(&mut header).map_err(|_| Error::new(MISMATCH))?;
    require(
        header.get(..16) == Some(b"SQLite format 3\0".as_slice()) && header.get(18..20) == Some([1u8, 1u8].as_slice()),
        "backup_journal_mode",
    )
}

fn integrity(db: &Connection) -> Result<()> {
    let verdict: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    require(verdict == "ok", "backup_database_integrity")
}

/// The closing ledger of a snapshot: this build's schema or the first one (a backup made
/// before this build, which the manager migrates when it starts), and every row's facts
/// matching their digest; with this build's schema the deferred rows' facts must also read
/// back exactly.
pub(crate) fn verify_ledger(db: &Connection) -> Result<()> {
    use spud_cases::autoclose::{deferred, ledger};
    let version = ledger::verify_known(db, ledger::Loc::Main).map_err(cases_error)?;
    if version == 1 {
        // The row readers need the second schema, so the first is checked here, row by row.
        let mut statement = db.prepare("SELECT facts,facts_sha256 FROM auto_outcomes ORDER BY seq")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let (facts, digest): (String, String) = (row.get(0)?, row.get(1)?);
            require(spud_proto::digest::sha256_hex(facts.as_bytes()).as_str() == digest, "ledger_row_integrity")?;
        }
        return Ok(());
    }
    ledger::verify(db, ledger::Loc::Main).map_err(cases_error)?;
    let days: Vec<i64> = {
        let mut statement = db.prepare("SELECT DISTINCT day FROM auto_outcomes ORDER BY day LIMIT 400")?;
        let rows = statement.query_map([], |r| r.get(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for day in days {
        ledger::rows_for_day(db, ledger::Loc::Main, day).map_err(cases_error)?;
    }
    deferred::verify_deferred(db, ledger::Loc::Main).map_err(cases_error)?;
    Ok(())
}

fn verify_in(snapshot: &Path, objects: &Path, full: bool) -> Result<VerifyReport> {
    verify_checked(snapshot, objects, full).map(|(report, _)| report)
}

/// [`verify_in`], and the manifest it checked: a restore copies by exactly that manifest, never by
/// one read again afterwards.
fn verify_checked(snapshot: &Path, objects: &Path, full: bool) -> Result<(VerifyReport, Manifest)> {
    spud_store::fs::check_private_dir(snapshot)?;
    let manifest = read_manifest(snapshot)?;
    let names = files::list_names(snapshot, MEMBERS.len() + 1, "backup_unexpected_file").map_err(backup_error)?;
    require(
        names.iter().all(|n| n.to_str().is_some_and(|n| n == MANIFEST_FILE || manifest.files.contains_key(n))),
        "backup_unexpected_file",
    )?;
    let mut files_hashed = 0u64;
    for (name, expected) in &manifest.files {
        let path = snapshot.join(name);
        let limit = if name == crate::console_changes::OVERLAY_FILE { crate::console_changes::MAX_OVERLAY_BYTES } else { MAX_DB_BYTES };
        let fact = hash_file(&path, limit).map_err(|e| if e.code() == "io_error" { Error::new(MISMATCH) } else { e })?;
        require(&fact == expected, MISMATCH)?;
        files_hashed += 1;
        if name == crate::console_changes::OVERLAY_FILE {
            require(crate::console_changes::read_overlay(snapshot)?.is_some(), MISMATCH)?;
        } else if name == RECEIPTS {
            // Exactly the committed prefix the copied queue's mark names.
            require(receipt_mark(snapshot)? == Some(expected.size), INCONSISTENT)?;
        } else if name != MARKER {
            require_rollback_header(&path)?;
            let db = read_only(&path, Duration::from_millis(100))?;
            integrity(&db)?;
            if name == AGENTS {
                crate::agent_feed::check_copy(&db)?;
            }
            if name == LEDGER {
                verify_ledger(&db)?;
            }
            if name == ACTIONS {
                crate::actions::verify_copy(&db)?;
            }
            db.close()?;
        }
    }
    // A queue copy that records a committed receipt-archive length needs that archive: restored
    // without it, every later receipt pass stops at `receipt_archive_short`. (The other way round
    // is checked with the member above.)
    require(
        manifest.files.contains_key(RECEIPTS) || receipt_mark(snapshot)?.is_none(),
        "backup_receipt_archive_missing",
    )?;
    let has_archive = manifest.files.contains_key(ARCHIVE);
    let mut counts = mutable_counts(snapshot, has_archive)?;
    cases_agree(snapshot, has_archive)?;
    let mut parts_present = 0u64;
    let mut parts_verified = 0u64;
    if manifest.files.contains_key(CATALOG) {
        let catalog = read_only(&snapshot.join(CATALOG), Duration::from_millis(100))?;
        spud_cases::segments::validate_catalog(&catalog, None).map_err(cases_error)?;
        catalog.close()?;
        each_part(&snapshot.join(CATALOG), |part| {
            tally(&mut counts, &part);
            require(object_present(objects, &part)?, "backup_object_missing")?;
            parts_present += 1;
            if full {
                verify_part(&object_path(objects, &part.sha256), &part)?;
                parts_verified += 1;
            }
            Ok(())
        })?;
    }
    if manifest.files.contains_key(AGENTS) {
        each_evidence_part(&snapshot.join(AGENTS), |part| {
            tally_evidence(&mut counts, &part);
            if part.has_file() {
                require(evidence_present(objects, &part)?, "backup_object_missing")?;
                parts_present += 1;
            }
            Ok(())
        })?;
        if full {
            parts_verified += verify_evidence_chain(snapshot, objects)?;
        }
    }
    require(counts == manifest.counts, INCONSISTENT)?;
    if full {
        no_case_twice(snapshot, objects, has_archive)?;
    }
    require(follow_positions(&snapshot.join(FOLLOW))? == manifest.follow, INCONSISTENT)?;
    let report = VerifyReport {
        format_version: manifest.format_version,
        written_by: manifest.written_by.clone(),
        counts,
        files_hashed,
        parts_present,
        parts_verified,
        full,
    };
    Ok((report, manifest))
}

/// Full mode for sealed agent evidence: every part file checks against its row, the chain over
/// all parts is unbroken, and no sealed record is also in the copied evidence store.
fn verify_evidence_chain(snapshot: &Path, objects: &Path) -> Result<u64> {
    let db = read_only(&snapshot.join(AGENTS), Duration::from_millis(100))?;
    let checked = {
        let mut hot = db.prepare("SELECT count(*) FROM agent_records WHERE id=?1")?;
        let mut twice = false;
        let checked = crate::agent_age::check_chain(
            &db,
            |row| row.has_file().then(|| row.sha256.as_deref().map(|sha| evidence_object(objects, sha))).flatten(),
            |row, entry| {
                if row.in_chain() && hot.query_row([entry.id], |r| r.get::<_, i64>(0))? != 0 {
                    twice = true;
                }
                Ok(())
            },
        )
        .map_err(|e| if e.code() == "agent_part_integrity" { Error::new("backup_object_integrity") } else { e })?;
        require(!twice, "backup_record_duplicate")?;
        checked
    };
    db.close()?;
    Ok(checked)
}

/// Hot cases, archive markers and archived cases waiting to be sealed agree: no hot case is
/// also archived, and every marker has exactly its archived case with the same body digest.
fn cases_agree(snapshot: &Path, has_archive: bool) -> Result<()> {
    let mut db = read_only(&snapshot.join(QUEUE), Duration::from_millis(100))?;
    let zero = |db: &Db, sql: &str| -> Result<()> { require(count(db, sql)? == 0, INCONSISTENT) };
    zero(&db, "SELECT count(*) FROM events e JOIN archived_events a ON a.id=e.id")?;
    if has_archive {
        let opts = OpenOptions { busy_timeout: Duration::from_millis(100), ..OpenOptions::read_only() };
        db.attach(&DbPath::new(snapshot.join(ARCHIVE))?, "cold", &opts)?;
        zero(&db, "SELECT count(*) FROM main.events e JOIN cold.events c ON c.id=e.id")?;
        zero(
            &db,
            "SELECT count(*) FROM main.archived_events a LEFT JOIN cold.events c ON c.id=a.id \
             WHERE c.id IS NULL OR c.body_digest IS NOT a.body_digest",
        )?;
        zero(&db, "SELECT count(*) FROM cold.events c LEFT JOIN main.archived_events a ON a.id=c.id WHERE a.id IS NULL")?;
        db.detach("cold")?;
    } else {
        zero(&db, "SELECT count(*) FROM archived_events")?;
    }
    db.close()?;
    Ok(())
}

/// Full mode: every case id appears once across hot, waiting and sealed, and a prepared part
/// only holds cases still waiting in the archive. Ids are gathered in a temporary database,
/// not in memory. The copies are only ever opened read-only: a snapshot may sit on a read-only
/// mount or hold `0400` files, and nothing here may change it.
fn no_case_twice(snapshot: &Path, objects: &Path, has_archive: bool) -> Result<()> {
    let wait = Duration::from_millis(100);
    let scratch = files::TempDir::new(None, ".spudd-verify-").map_err(backup_error)?;
    let mut ids = open_rw(&DbPath::new(scratch.path().join("ids.sqlite"))?, &OpenOptions::rust_owned())?;
    ids.execute_batch("CREATE TABLE ids(id TEXT PRIMARY KEY) WITHOUT ROWID")?;
    let hot = read_only(&snapshot.join(QUEUE), wait)?;
    gather_ids(&mut ids, &hot)?;
    hot.close()?;
    if has_archive {
        let mut cold = read_only(&snapshot.join(ARCHIVE), wait)?;
        gather_ids(&mut ids, &cold)?;
        if exists(&snapshot.join(CATALOG))? {
            each_part(&snapshot.join(CATALOG), |part| {
                let path = object_path(objects, &part.sha256);
                if part.sealed {
                    let db = read_only(&path, wait)?;
                    gather_ids(&mut ids, &db)?;
                    db.close()?;
                    return Ok(());
                }
                let opts = OpenOptions { busy_timeout: wait, ..OpenOptions::read_only() };
                cold.attach(&DbPath::new(path)?, "part", &opts)?;
                let absent = "SELECT count(*) FROM part.events p LEFT JOIN main.events c ON c.id=p.id WHERE c.id IS NULL";
                let outcome = count(&cold, absent).and_then(|n| require(n == 0, INCONSISTENT));
                cold.detach("part")?;
                outcome
            })?;
        }
        cold.close()?;
    }
    ids.close()?;
    Ok(())
}

/// Add every case id in `source` to the scratch table `ids`, in one transaction, one row at a
/// time. An id already there is a case stored twice.
fn gather_ids(ids: &mut Db, source: &Db) -> Result<()> {
    let failed = |e: rusqlite::Error| match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::ConstraintViolation) => Error::new("backup_case_duplicate"),
        _ => Error::new("backup_store_failure"),
    };
    let tx = ids.immediate()?;
    {
        let mut insert = tx.prepare("INSERT INTO ids VALUES(?1)").map_err(failed)?;
        let mut select = source.prepare("SELECT id FROM events").map_err(failed)?;
        let mut rows = select.query([]).map_err(failed)?;
        while let Some(row) = rows.next().map_err(failed)? {
            let id = rusqlite::types::ToSqlOutput::Borrowed(row.get_ref(0).map_err(failed)?);
            insert.execute([id]).map_err(failed)?;
        }
    }
    tx.commit().map_err(failed)
}

/// Restore a snapshot into `target`, a new directory named `shadow-manager-*` (or an existing
/// empty one). Never writes over existing state. Every copied byte is checked against the
/// manifest or the catalog: the manifest the check read, and the catalog copy checked against it.
/// The target may not be inside the destination's `snapshots` or `objects` folder (where it
/// really is, links resolved): a state put there would make the snapshot it came from fail every
/// later check (`restore_target_inside_backup`). The destination's own top folder is allowed (the
/// upgrade rehearsal restores there).
pub fn restore_snapshot(snapshot: &Path, target: &Path) -> Result<RestoreReport> {
    plain_absolute(snapshot)?;
    plain_absolute(target)?;
    require(
        target.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("shadow-manager-")),
        "shadow_state_name_required",
    )?;
    let target_exists = exists(target)?;
    if target_exists {
        spud_store::fs::check_private_dir(target)?;
        require(std::fs::read_dir(target)?.next().is_none(), "restore_target_not_empty")?;
    }
    let objects = objects_for(snapshot)?;
    let destination = objects.parent().ok_or(Error::new("backup_snapshot_path"))?;
    let real_target = real_place(target)?;
    for kept in [SNAPSHOTS_DIR, OBJECTS_DIR] {
        let kept = destination.join(kept);
        if exists(&kept)? {
            require(!real_target.starts_with(std::fs::canonicalize(&kept)?), "restore_target_inside_backup")?;
        }
    }
    let (report, manifest) = verify_checked(snapshot, &objects, false)?;
    let parent = target.parent().ok_or(Error::new("backup_absolute_path_required"))?;
    let staging = files::mkdtemp(parent, ".restore-").map_err(backup_error)?;
    let restored = restore_into(snapshot, &objects, &staging, &manifest);
    let parts = match restored {
        Ok(parts) => parts,
        Err(e) => {
            let _ = files::remove_tree(&staging);
            return Err(e);
        }
    };
    if target_exists {
        // Only an empty directory can be removed here; anything else fails and is kept.
        std::fs::remove_dir(target)?;
    }
    if let Err(e) = files::rename_noreplace(&staging, target) {
        let _ = files::remove_tree(&staging);
        return Err(backup_error(e));
    }
    files::fsync_directory(parent).map_err(backup_error)?;
    Ok(RestoreReport { state: target.to_owned(), counts: report.counts, parts_restored: parts, follow: manifest.follow })
}

fn restore_into(snapshot: &Path, objects: &Path, staging: &Path, manifest: &Manifest) -> Result<u64> {
    let segments = staging.join(SEGMENTS);
    for (name, expected) in &manifest.files {
        let to = if name == CATALOG {
            files::make_private_dir(&segments).map_err(backup_error)?;
            segments.join(CATALOG)
        } else {
            staging.join(name)
        };
        let fact = copy_file(&snapshot.join(name), &to, MAX_DB_BYTES, SNAPSHOT_COPY)?;
        require(&fact == expected, MISMATCH)?;
    }
    let mut parts = 0u64;
    if manifest.files.contains_key(CATALOG) {
        race_point(&format!("restore-parts:{}", snapshot.file_name().and_then(|n| n.to_str()).unwrap_or_default()));
        // The parts named by the restored catalog, whose bytes were just checked against the
        // manifest; never the snapshot's file read again (the evidence parts below likewise).
        each_part(&segments.join(CATALOG), |part| {
            let fact = copy_file(
                &object_path(objects, &part.sha256),
                &object_path(&segments, &part.sha256),
                spud_cases::segments::MAX_BYTES,
                PART_CODES,
            )?;
            require(fact.sha256 == part.sha256 && fact.size == part.bytes, "backup_object_integrity")?;
            parts += 1;
            Ok(())
        })?;
        files::fsync_directory(&segments).map_err(backup_error)?;
    }
    if manifest.files.contains_key(AGENTS) {
        let target = staging.join(crate::agent_age::PARTS_DIR);
        let mut made = false;
        each_evidence_part(&staging.join(AGENTS), |part| {
            if !part.has_file() {
                return Ok(());
            }
            if !made {
                files::make_private_dir(&target).map_err(backup_error)?;
                made = true;
            }
            let sha = part.sha256.as_deref().ok_or(Error::new(INCONSISTENT))?;
            let fact = copy_file(
                &evidence_object(objects, sha),
                &target.join(crate::agent_age::part_file_name(sha)),
                crate::agent_age::MAX_PART_FILE_BYTES,
                PART_CODES,
            )?;
            require(fact.sha256 == sha && fact.size == part.bytes, "backup_object_integrity")?;
            parts += 1;
            Ok(())
        })?;
        if made {
            files::fsync_directory(&target).map_err(backup_error)?;
        }
    }
    files::fsync_directory(staging).map_err(backup_error)?;
    Ok(parts)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod receipt_archive_tests {
    use super::*;
    use crate::live_front::receipt;
    use spud_store::rusqlite::Connection;
    use std::os::unix::fs::PermissionsExt;

    fn live_state(dir: &Path, name: &str) -> PathBuf {
        let site = crate::site::testing::site();
        let source = dir.join(format!("{name}.alerts.json"));
        std::fs::write(&source, b"").unwrap();
        let state = dir.join(name);
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let t = spud_proto::types::Timestamp::from_secs(1_800_000_300).unwrap();
        let options = crate::live::LiveOptions {
            source,
            review: None,
            publication: Default::default(),
            state: state.clone(),
            start: crate::follow::Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: crate::live::DEFAULT_HEADROOM_EVENTS,
            seal_batch_records: 3,
            pressure: None,
        };
        crate::live::Live::open(options, &site, site.collector_id(), t).unwrap().close(t).unwrap();
        state
    }

    fn stage(db: &Connection, n: i64) {
        db.execute(
            "INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt) VALUES('forward',?1,'rev',0,?2)",
            spud_store::rusqlite::params![format!("case-{n}"), format!("{{\"id\":\"r{n}\"}}")],
        )
        .unwrap();
    }

    /// L3: a state whose queue has a non-zero mark and one staged row, and whose archive file has
    /// grown past the mark (a pass that wrote the staged row's line and stopped before forgetting
    /// it). The snapshot holds exactly the committed prefix; restored, the queue, its mark and the
    /// archive agree, and the next pass archives the staged row without losing the prefix. A
    /// state without a mark (the receipt settings off) gets no new member.
    #[test]
    fn the_receipt_archive_is_backed_up_and_restored_with_its_mark() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = live_state(dir.path(), "shadow-manager-test");
        let archive = state.join(receipt::ARCHIVE_NAME);
        let db = Connection::open(state.join(QUEUE)).unwrap();
        crate::front_store::prepare(&db).unwrap();
        receipt::prepare(&db).unwrap();
        stage(&db, 0);
        let (done, length) = receipt::archive_staged(&db, &archive, 1.0).unwrap().unwrap();
        receipt::forget_staged(&db, &done, length).unwrap();
        stage(&db, 1);
        receipt::FAIL_SYNC.with(|f| f.set(true));
        assert_eq!(receipt::archive_staged(&db, &archive, 2.0).unwrap_err().code(), "receipt_archive_sync");
        receipt::FAIL_SYNC.with(|f| f.set(false));
        drop(db);
        let live_bytes = std::fs::read(&archive).unwrap();
        let committed = live_bytes[..usize::try_from(length).unwrap()].to_vec();
        assert!(length > 0 && live_bytes.len() > committed.len());

        let out = dir.path().join("backup");
        let report = backup_live(&state, &out, &BackupOptions::new(1_800_000_400)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
        assert_eq!(std::fs::read(report.snapshot.join(RECEIPTS)).unwrap(), committed, "exactly the committed prefix");
        assert_eq!(read_manifest(&report.snapshot).unwrap().files[RECEIPTS].size, length);
        let restored = dir.path().join("shadow-manager-restored");
        restore_snapshot(&report.snapshot, &restored).unwrap();
        let restored_archive = restored.join(receipt::ARCHIVE_NAME);
        assert_eq!(std::fs::read(&restored_archive).unwrap(), committed);
        assert_eq!(std::fs::metadata(&restored_archive).unwrap().permissions().mode() & 0o777, 0o600);
        let db = Connection::open(restored.join(QUEUE)).unwrap();
        assert_eq!((receipt::mark(&db).unwrap(), receipt::counts(&db).unwrap().2), (Some(length), 1));
        let (done, again) = receipt::archive_staged(&db, &restored_archive, 3.0).unwrap().unwrap();
        receipt::forget_staged(&db, &done, again).unwrap();
        let text = std::fs::read(&restored_archive).unwrap();
        assert!(text.starts_with(&committed), "the committed prefix is kept");
        let ids: Vec<String> = String::from_utf8(text.clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["receipt"]["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, ["r0", "r1"]);
        assert_eq!((receipt::mark(&db).unwrap(), receipt::counts(&db).unwrap().2), (Some(text.len() as u64), 0));
        drop(db);

        // The receipt settings off: no mark, no member, the member set as before.
        let plain = live_state(dir.path(), "shadow-manager-plain");
        let report = backup_live(&plain, &dir.path().join("backup-plain"), &BackupOptions::new(1_800_000_500)).unwrap();
        assert!(!read_manifest(&report.snapshot).unwrap().files.contains_key(RECEIPTS));
        // A live archive shorter than its mark: refused, nothing published.
        let file = spud_store::fs::open_private_append(&archive).unwrap();
        file.set_len(length - 1).unwrap();
        drop(file);
        let refused = backup_live(&state, &dir.path().join("backup-short"), &BackupOptions::new(1_800_000_600)).unwrap_err();
        assert_eq!(refused.code(), "receipt_archive_short");
    }

    /// B4 (2026-12-09): a snapshot whose queue copy records a committed receipt-archive length but
    /// that holds no archive (as builds before the archive member wrote, or an edited one) is
    /// refused by the check and by restore. Before, both passed, and the restored state's every
    /// receipt pass stopped at `receipt_archive_short`.
    #[test]
    fn a_marked_queue_without_its_receipt_archive_is_refused() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = live_state(dir.path(), "shadow-manager-test");
        let archive = state.join(receipt::ARCHIVE_NAME);
        let db = Connection::open(state.join(QUEUE)).unwrap();
        crate::front_store::prepare(&db).unwrap();
        receipt::prepare(&db).unwrap();
        stage(&db, 0);
        let (done, length) = receipt::archive_staged(&db, &archive, 1.0).unwrap().unwrap();
        receipt::forget_staged(&db, &done, length).unwrap();
        drop(db);
        assert!(length > 0);
        let report = backup_live(&state, &dir.path().join("backup"), &BackupOptions::new(1_800_000_400)).unwrap();
        verify_snapshot(&report.snapshot, true).unwrap();
        // The archive member taken out, and the manifest written again without it.
        let snapshot = &report.snapshot;
        std::fs::remove_file(snapshot.join(RECEIPTS)).unwrap();
        let mut manifest = read_manifest(snapshot).unwrap();
        assert!(manifest.files.remove(RECEIPTS).is_some());
        std::fs::write(snapshot.join(MANIFEST_FILE), manifest_bytes(&mut manifest).unwrap()).unwrap();
        read_manifest(snapshot).unwrap();
        for full in [false, true] {
            assert_eq!(verify_snapshot(snapshot, full).unwrap_err().code(), "backup_receipt_archive_missing");
        }
        let target = dir.path().join("shadow-manager-restored");
        assert_eq!(restore_snapshot(snapshot, &target).unwrap_err().code(), "backup_receipt_archive_missing");
        assert!(!target.exists());
    }
}
