//! The sensor's local "black box": an append-only ring of gzip NDJSON segments under
//! `<state_dir>/blackbox/`, and a bounded executor for pulls the manager asks for.
//!
//! **Off unless configured.** Nothing here runs without a `[blackbox]` table with
//! `enabled = true`; pulls also need `allow_pull = true`. A sensor without the table
//! creates no file, no table and no record that it did not create before.
//!
//! **Only the manager clears the box (D6).** The sensor never deletes box data on its own:
//! there is no pruning by age and, by default, no overwriting of the oldest at the size limit.
//! The size limit (`max_bytes`, default 5 GiB) and the free-space floor (D5) are hard limits
//! on *writing*. The floor in force is the smaller of the configured floor and 10 % of the
//! file system, never under 256 MiB. The box reports its fill: `recording`, `clear_wanted`
//! from `report_percent` (default 80 %) of the cap, `full_waiting` at the cap and
//! `paused_free_space` under the floor. At the cap the box keeps what it has and drops new
//! routine records, counted as `dropped_full`, so a flood of noise cannot push the earliest
//! evidence out. Alerts and health go up as always. Only a clear ticket signed by the manager's
//! key (the public half is the local `clear_key` setting, which a remote settings change can
//! never set or replace) removes sealed segments, up to a segment whose chain value the ticket
//! names; the clear is written into the chain, so an authorized cut reads as authorized.
//! `on_full = "overwrite_oldest"` is a local opt-in for continuity; each overwrite is written
//! into the chain. An unsigned local clear request is refused, counted and reported.
//!
//! Signing controls deletion through the clear interface on an intact sensor. Nobody can clear
//! a box remotely or by posing as the manager. The chain exposes a change or a cut when it is
//! checked against the manager's own stored checkpoints or against pulled bytes. A person with
//! root on the machine can still delete or alter the files, and a compromised sensor can keep
//! reporting an old chain head; that is found at the next pull, not before. The mechanism that
//! preserves evidence is the early pull to the manager when a case names the machine.
//!
//! **A clear is a transaction (E3).** The accepted intent (ticket digest, bounds, chain value,
//! segment files) is written durably before the first unlink; the files go; the `clear` entry is
//! appended and the manifest written; the intent is removed. After a crash the open finishes the
//! same intent, even if the ticket has expired meanwhile, and never starts a new cut. A segment
//! missing with no intent to explain it is a `loss` entry, reported on the control lane.
//!
//! **Writes (D3).** Records are buffered in memory and written as one gzip member when 256
//! records, 256 KiB or 5 seconds are reached, whichever comes first, and also before a pull
//! reads and when the box is dropped. The manifest is written when a segment is sealed, when
//! segments are removed, and otherwise at most once a minute. A crash may lose the buffered
//! records (up to 5 seconds); an unclean start is counted (`unclean_starts`), and records
//! lost to a failed write are counted (`unflushed_lost`). The buffer holds at most
//! [`FLUSH_BYTES`] plus one record ([`MAX_EVENT_BYTES`]).
//!
//! **Crash recovery (H1).** At open the manifest is reconciled against the segment files that
//! exist: an orphan segment is adopted, a missing one is counted (`vanished_segments`), and
//! a segment longer than its last verified member boundary is scanned member by member; a torn
//! tail is truncated to the last complete member before anything else is written. A name
//! collision cannot happen: the next segment id is above every file present.
//!
//! **Tamper evidence (D4, E4).** Every flushed member extends the chain:
//! `head = sha256(domain, previous head, sequence, kind, segment id, payload)`, where the payload
//! of a `member` entry is the member's SHA-256 and the sequence rises by one with every entry.
//! Sealing a segment (payload: the segment's SHA-256), a clear, a local clear, an overwrite and a
//! loss are entries in the same chain, so the heartbeat commits to the open segment too. The
//! heartbeat carries the box epoch, the chain's sequence and head, the time of the last committed
//! record, bytes used and the cap, the segment count and its limit, the first segment id, the
//! state and its cause, and the `on_full` mode ([`heartbeat_value`], under 200 bytes).
//!
//! **Pulls (B1, B2, H4, S8, S10).** A pull ships *copies*: each is a new record of source
//! `pull` whose data carries the original's event id, source, time, route and data, and the
//! pull's id and run number, so its event id is new and never the original's id at a new
//! sequence. Pull progress lives in the sensor's state database and is committed in the same
//! transaction that admits the copies to the spool, so a crash can neither stage a copy twice
//! nor lose progress. Before every staging step the saved pull is checked again against the
//! settings in force; a pull that no longer fits ends with a recorded refusal. One turn
//! examines at most [`PULL_EXAMINE_PER_TURN`] records, decompresses at most
//! [`PULL_DECODE_BYTES_PER_TURN`] bytes and runs at most [`PULL_WALL_MS_PER_TURN`] ms, and
//! resumes from the saved member offset. Every admission re-checks that the spool's data lane
//! stays under half full. A finished pull says what it could not cover.

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EVENT_SCHEMA, MAX_EVENT_BYTES, Route, Source, int, uint},
    spool::SpoolSink,
};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spud_proto::{Map, Value, strict::Limits};
use spud_store::{
    StoreError,
    fs::{
        ModeRule, check_private_dir, check_private_file, check_private_meta, ensure_private_dir,
        read_private_file_bounded, sync_dir, write_private_file_atomic,
    },
    rusqlite::{Connection, OptionalExtension},
};
use spud_wire::{
    limits::{MAX_PULL_BYTES, MAX_PULL_RECORDS, MAX_PULL_SOURCES, MAX_PULL_WINDOW_MS, MIN_PULL_BYTES, PULL_ALLOWED_SOURCES},
    clear::BlackboxClearTicket,
    ids::DeviceId,
    msg::BlackboxPullRequest,
};
use std::{
    collections::{BTreeSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

mod clear_v2;
pub(crate) use clear_v2::RingOwner;
mod proof;

pub const BLACKBOX_DIR: &str = "blackbox";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const INBOX_PULL_FILE: &str = "inbox-pull.json";
/// Present while a box is open; found at open, it means the last stop was not clean.
pub const OPEN_MARKER_FILE: &str = "open.marker";
pub const INBOX_CLEAR_FILE: &str = "inbox-clear.json";
/// The accepted clear, written before the first unlink and removed after the manifest (E3).
pub const CLEAR_INTENT_FILE: &str = "clear-intent.json";
pub const LOCAL_CLEAR_FILE: &str = "local-clear.json";
pub const MANIFEST_SCHEMA: &str = "spudguard.blackbox.manifest.v1";
/// The data `kind` of a pulled copy and of a pull's result.
pub const PULL_COPY_KIND: &str = "blackbox_pull_copy";
pub const PULL_RESULT_KIND: &str = "blackbox_pull_result";
/// The data `kind` of a state change, a clear's result and a local clear (control lane).
pub const STATE_KIND: &str = "blackbox_state";
pub const CLEAR_RESULT_KIND: &str = "blackbox_clear_result";
pub const LOCAL_CLEAR_KIND: &str = "blackbox_local_clear";
pub const LOSS_KIND: &str = "blackbox_loss";
pub const SEAL_KIND: &str = "blackbox_seal";
/// The heartbeat's `bb` value sent on its own, when the short health record has no room for
/// it (E4): `{kind, bb}` on the control lane, at the heartbeat's cadence.
pub const HEARTBEAT_KIND: &str = "blackbox_heartbeat";

/// Box states (D6).
pub const STATE_RECORDING: &str = "recording";
pub const STATE_CLEAR_WANTED: &str = "clear_wanted";
pub const STATE_FULL_WAITING: &str = "full_waiting";
pub const STATE_PAUSED_FREE_SPACE: &str = "paused_free_space";

pub const DEFAULT_REPORT_PERCENT: u8 = 80;
pub const MIN_REPORT_PERCENT: u8 = 50;
pub const MAX_REPORT_PERCENT: u8 = 95;

pub const DEFAULT_MAX_BYTES: u64 = 5 * 1024 * 1024 * 1024;
pub const MIN_MAX_BYTES: u64 = 1024 * 1024;
pub const MAX_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;

pub const DEFAULT_SEGMENT_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const MIN_SEGMENT_MAX_BYTES: u64 = 64 * 1024;
pub const MAX_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;

pub const DEFAULT_SEGMENT_MAX_AGE_SECONDS: u64 = 3_600;
pub const MIN_SEGMENT_MAX_AGE_SECONDS: u64 = 60;
pub const MAX_SEGMENT_MAX_AGE_SECONDS: u64 = 86_400;

pub const DEFAULT_MIN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MIN_MIN_FREE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MIN_FREE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// The floor in force is never under this (D5).
pub const FLOOR_MINIMUM_BYTES: u64 = 256 * 1024 * 1024;
/// The floor in force is at most this share of the file system (D5).
pub const FLOOR_FS_PERCENT: u64 = 10;

pub const DEFAULT_PULL_WINDOW_SECONDS: u64 = 7_200;
pub const DEFAULT_PULL_RECORDS: u32 = 2_048;
pub const DEFAULT_PULL_BYTES: u64 = 4 * 1024 * 1024;
pub const DEFAULT_PULLS_PER_HOUR: u32 = 4;
pub const MAX_PULLS_PER_HOUR_LIMIT: u32 = 30;
pub const DEFAULT_STAGE_PER_TURN: usize = 128;
pub const MAX_STAGE_PER_TURN: usize = 256;

/// A member is written at this many buffered records (D3).
pub const FLUSH_RECORDS: u64 = 256;
/// A member is written at this many buffered bytes (D3).
pub const FLUSH_BYTES: usize = 256 * 1024;
/// A member is written when its oldest buffered record has waited this long (D3).
pub const FLUSH_MS: i64 = 5_000;
/// The manifest is written at most this often between seals (D3).
pub const MANIFEST_SAVE_MS: i64 = 60_000;
/// Records one pull turn examines, at most (H4).
pub const PULL_EXAMINE_PER_TURN: u64 = 4_096;
/// Decompressed bytes one pull turn reads, at most (H4).
pub const PULL_DECODE_BYTES_PER_TURN: u64 = 4 * 1024 * 1024;
/// Wall time of one pull turn, at most (H4).
pub const PULL_WALL_MS_PER_TURN: u128 = 250;
/// Pull copies are admitted only while the spool's data lane stays under this (S8).
pub const PULL_SPOOL_GATE_PERCENT: u8 = 50;
/// Segments the manifest lists, at most, on write and on rebuild (H4).
pub const MAX_SEGMENTS: usize = 4_096;

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PULL_STATE_BYTES: usize = 64 * 1024;
const MAX_INBOX_BYTES: u64 = 8 * 1024;
const MAX_LINE_BYTES: usize = MAX_EVENT_BYTES + 512;
/// A member decoding to more than this is not one this box wrote.
const MAX_MEMBER_RAW: u64 = (FLUSH_BYTES + MAX_LINE_BYTES) as u64 * 2;
const COMPLETED_PULL_HISTORY: usize = 64;
const LIMITS_INTERVAL_MS: i64 = 60_000;
/// Copies admitted in one spool transaction.
const PULL_BATCH: usize = 64;
const CHAIN_DOMAIN: &[u8] = b"spudguard.blackbox.chain.v1";
/// Hex characters of the chain head and previous head the heartbeat carries (128 bits).
pub const HEARTBEAT_HEX: usize = 32;

fn is_false(value: &bool) -> bool {
    !value
}

fn d_true() -> bool {
    true
}
fn d_max_bytes() -> u64 {
    DEFAULT_MAX_BYTES
}
fn d_report() -> u8 {
    DEFAULT_REPORT_PERCENT
}
fn d_seg_bytes() -> u64 {
    DEFAULT_SEGMENT_MAX_BYTES
}
fn d_seg_age() -> u64 {
    DEFAULT_SEGMENT_MAX_AGE_SECONDS
}
fn d_min_free() -> u64 {
    DEFAULT_MIN_FREE_BYTES
}
fn d_pull_win() -> u64 {
    DEFAULT_PULL_WINDOW_SECONDS
}
fn d_pull_records() -> u32 {
    DEFAULT_PULL_RECORDS
}
fn d_pull_bytes() -> u64 {
    DEFAULT_PULL_BYTES
}
fn d_pulls_hour() -> u32 {
    DEFAULT_PULLS_PER_HOUR
}
fn d_pull_sources() -> Vec<String> {
    PULL_ALLOWED_SOURCES.iter().map(|s| (*s).to_owned()).collect()
}
fn d_stage() -> usize {
    DEFAULT_STAGE_PER_TURN
}

/// What the box does at its cap with no clear (D6).
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnFull {
    /// Keep the oldest, drop new routine records (the default).
    #[default]
    KeepOldest,
    /// Overwrite the oldest sealed segment; each overwrite is written into the chain.
    OverwriteOldest,
}

/// Optional local `[blackbox]` configuration and pull policy ceiling.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlackboxConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Emit versioned retain-only chain proofs. Local opt-in, off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub proof_reports: bool,
    #[serde(default = "d_max_bytes")]
    pub max_bytes: u64,
    /// `clear_wanted` starts at this share of `max_bytes` (D6).
    #[serde(default = "d_report")]
    pub report_percent: u8,
    /// The manager's clear public key (64 hex). Absent: every clear is refused and the box
    /// only ever fills. Local only: a remote settings change can never set or replace it.
    #[serde(default)]
    pub clear_key: Option<String>,
    #[serde(default)]
    pub on_full: OnFull,
    #[serde(default = "d_seg_bytes")]
    pub segment_max_bytes: u64,
    #[serde(default = "d_seg_age")]
    pub segment_max_age_seconds: u64,
    /// The configured free-space floor; the floor in force is [`effective_floor`].
    #[serde(default = "d_min_free")]
    pub min_free_bytes: u64,
    /// Honor bounded pull descriptors from `HELLO_ACK` when locally enabled. Defaults to
    /// `false`. An enabled box advertises `PULL_VERSION` even with pulls disabled.
    #[serde(default)]
    pub allow_pull: bool,
    #[serde(default = "d_pull_win")]
    pub max_pull_window_seconds: u64,
    #[serde(default = "d_pull_records")]
    pub max_pull_records: u32,
    #[serde(default = "d_pull_bytes")]
    pub max_pull_bytes: u64,
    #[serde(default = "d_pulls_hour")]
    pub max_pulls_per_hour: u32,
    #[serde(default = "d_pull_sources")]
    pub allowed_pull_sources: Vec<String>,
    #[serde(default = "d_stage")]
    pub stage_records_per_turn: usize,
}

impl Default for BlackboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            proof_reports: false,
            max_bytes: DEFAULT_MAX_BYTES,
            report_percent: DEFAULT_REPORT_PERCENT,
            clear_key: None,
            on_full: OnFull::KeepOldest,
            segment_max_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            segment_max_age_seconds: DEFAULT_SEGMENT_MAX_AGE_SECONDS,
            min_free_bytes: DEFAULT_MIN_FREE_BYTES,
            allow_pull: false,
            max_pull_window_seconds: DEFAULT_PULL_WINDOW_SECONDS,
            max_pull_records: DEFAULT_PULL_RECORDS,
            max_pull_bytes: DEFAULT_PULL_BYTES,
            max_pulls_per_hour: DEFAULT_PULLS_PER_HOUR,
            allowed_pull_sources: d_pull_sources(),
            stage_records_per_turn: DEFAULT_STAGE_PER_TURN,
        }
    }
}

impl BlackboxConfig {
    /// Validate configuration ranges and allowed pull source tokens.
    pub fn validate(&self) -> Result<(), AgentError> {
        if !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&self.max_bytes)
            || !(MIN_REPORT_PERCENT..=MAX_REPORT_PERCENT).contains(&self.report_percent)
            || self.clear_key.as_deref().is_some_and(|k| !spud_wire::clear::is_clear_key(k))
            || !(MIN_SEGMENT_MAX_BYTES..=MAX_SEGMENT_MAX_BYTES).contains(&self.segment_max_bytes)
            || !(MIN_SEGMENT_MAX_AGE_SECONDS..=MAX_SEGMENT_MAX_AGE_SECONDS).contains(&self.segment_max_age_seconds)
            || !(MIN_MIN_FREE_BYTES..=MAX_MIN_FREE_BYTES).contains(&self.min_free_bytes)
            || self.segment_max_bytes > self.max_bytes
            || !(60..=(MAX_PULL_WINDOW_MS as u64 / 1000)).contains(&self.max_pull_window_seconds)
            || !(1..=(MAX_PULL_RECORDS as u32)).contains(&self.max_pull_records)
            || !((MIN_PULL_BYTES as u64)..=(MAX_PULL_BYTES as u64)).contains(&self.max_pull_bytes)
            || !(1..=MAX_PULLS_PER_HOUR_LIMIT).contains(&self.max_pulls_per_hour)
            || !(1..=MAX_STAGE_PER_TURN).contains(&self.stage_records_per_turn)
            || self.allowed_pull_sources.is_empty()
            || self.allowed_pull_sources.len() > MAX_PULL_SOURCES
        {
            return Err(reject("blackbox_config"));
        }
        let mut seen = BTreeSet::new();
        for src in &self.allowed_pull_sources {
            if !PULL_ALLOWED_SOURCES.contains(&src.as_str()) || !seen.insert(src.as_str()) {
                return Err(reject("blackbox_config"));
            }
        }
        Ok(())
    }

    /// A remote candidate may only narrow: it never enables the box or pulls, never widens a
    /// pull ceiling or the source list, never raises the cap or lowers the floor (S9), never
    /// sets or replaces the clear key, never turns on overwriting and never reports earlier (D6).
    pub fn narrow(&self, candidate: &Self) -> Result<(), AgentError> {
        self.validate()?;
        candidate.validate()?;
        let subset = candidate.allowed_pull_sources.iter().all(|s| self.allowed_pull_sources.contains(s));
        if (!self.enabled && candidate.enabled)
            || (!self.allow_pull && candidate.allow_pull)
            || self.proof_reports != candidate.proof_reports
            || candidate.max_pull_window_seconds > self.max_pull_window_seconds
            || candidate.max_pull_records > self.max_pull_records
            || candidate.max_pull_bytes > self.max_pull_bytes
            || candidate.max_pulls_per_hour > self.max_pulls_per_hour
            || candidate.stage_records_per_turn > self.stage_records_per_turn
            || candidate.max_bytes > self.max_bytes
            || candidate.clear_key != self.clear_key
            || (self.on_full == OnFull::KeepOldest && candidate.on_full != OnFull::KeepOldest)
            || candidate.report_percent < self.report_percent
            || candidate.min_free_bytes < self.min_free_bytes
            || !subset
        {
            return Err(reject("policy_escalation"));
        }
        Ok(())
    }
}

/// The free-space floor in force (D5): the smaller of the configured floor and
/// [`FLOOR_FS_PERCENT`] of the file system, never under [`FLOOR_MINIMUM_BYTES`].
pub fn effective_floor(configured: u64, fs_total: u64) -> u64 {
    configured.min(fs_total / 100 * FLOOR_FS_PERCENT).max(FLOOR_MINIMUM_BYTES)
}

/// Counters and states kept in the manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlackboxStats {
    /// Sealed segments removed, by cause: a manager's ticket, a local clear, an overwrite.
    pub cleared_segments: u64,
    pub local_cleared_segments: u64,
    pub overwritten_segments: u64,
    /// What removed data last (`clear`, `local_clear`, `overwrite`) and when.
    pub last_removal: Option<String>,
    pub last_removal_ms: Option<i64>,
    /// Records not written because recording was paused under the floor.
    pub dropped_paused: u64,
    /// Records not written because the box was full and no clear had come (D6).
    pub dropped_full: u64,
    /// Set while the box is full and waiting for a clear (D6), with its cause (E5): `bytes`
    /// or `segments` (a box under the floor is `paused_free_space`, cause `free_space`).
    pub full_since_ms: Option<i64>,
    pub full_cause: Option<String>,
    /// Segments found cut (missing with no intent, or a sealed one changed) and written into
    /// the chain as `loss` entries (E3).
    pub lost_segments: u64,
    /// Reports dropped because too many were waiting.
    pub reports_dropped: u64,
    /// Clears refused, and the last refusal's code.
    pub clears_refused: u64,
    pub last_clear_refusal: Option<String>,
    /// Why recording is paused now (`free_space`, `write_error`), if it is.
    pub pause_reason: Option<String>,
    /// Buffered records lost to a failed write.
    pub unflushed_lost: u64,
    pub unclean_starts: u64,
    pub torn_tails: u64,
    pub orphans_adopted: u64,
    /// Segments the manifest listed that were gone at open.
    pub vanished_segments: u64,
    /// Segments shorter than the manifest said, or a sealed segment whose length changed.
    pub altered_segments: u64,
    pub manifest_rebuilt: u64,
    /// Cut intents found on disk that could not be read (B-3). Each is kept; no cut runs.
    #[serde(default)]
    pub intents_unreadable: u64,
}

/// The chain (D4, D6). `head` and `prev` are 64 hex characters, or empty before the first entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChainState {
    pub seq: u64,
    pub head: String,
    pub prev: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SegmentMeta {
    pub id: u64,
    pub file: String,
    /// The end of the last verified member: everything before it is whole gzip members.
    pub bytes: u64,
    pub records: u64,
    pub min_ms: i64,
    pub max_ms: i64,
    pub created_ms: i64,
    pub sources: Vec<String>,
    pub closed: bool,
    /// Set when sealed (D4).
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub chain: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    next_segment_id: u64,
    segments: Vec<SegmentMeta>,
    stats: BlackboxStats,
    #[serde(default)]
    chain: ChainState,
    /// The box's identity (16 hex), random when the box is made or its manifest rebuilt (E2).
    epoch: String,
    /// The last clear ticket applied: its number and digest, and the result it got.
    #[serde(default)]
    last_clear_ticket: u64,
    #[serde(default)]
    last_clear_digest: Option<String>,
    #[serde(default)]
    last_clear_result: Option<Report>,
    /// The id of the last cut whose chain entry is written (E3: an intent is finished once).
    #[serde(default)]
    last_cut_id: Option<String>,
    /// The state last reported on the control lane.
    #[serde(default)]
    reported_state: Option<String>,
    /// Reports not yet admitted to the spool (clears, refusals, local clears, losses).
    #[serde(default)]
    unreported: Vec<Report>,
    /// The number the next report gets (B-1). Never reused: at open it is raised above the
    /// mark the spool keeps of the last report admitted.
    #[serde(default)]
    next_report_seq: u64,
    #[serde(default, deserialize_with = "clear_v2::Journal::decode_present", skip_serializing_if = "clear_v2::Journal::is_empty")]
    clear_v2: clear_v2::Journal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clear_v2_result: Option<clear_v2::ResultReport>,
}

/// One report for the control lane (D6, E3).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Report {
    kind: String,
    status: String,
    reason: String,
    ticket_no: u64,
    request_id: String,
    from_segment: u64,
    through_segment: u64,
    removed: u64,
    chain_seq: u64,
    chain_head: String,
    /// The newest record time of a sealed segment (seal reports only).
    #[serde(default)]
    newest_ms: i64,
    /// This report's own number (B-1): two reports never encode alike, and the spool's mark
    /// of the last one admitted keeps each from being admitted twice.
    #[serde(default)]
    rseq: u64,
}

impl Report {
    fn event(&self, epoch: &str, rseq: u64, now_ms: i64) -> Result<AgentEvent, AgentError> {
        let data = Map::from([
            ("report_seq".into(), uint(rseq)),
            ("kind".into(), Value::from(self.kind.as_str())),
            ("status".into(), Value::from(self.status.as_str())),
            ("reason".into(), Value::from(self.reason.as_str())),
            ("box_epoch".into(), Value::from(epoch)),
            ("ticket_no".into(), uint(self.ticket_no)),
            ("request_id".into(), Value::from(self.request_id.as_str())),
            ("from_segment".into(), uint(self.from_segment)),
            ("through_segment".into(), uint(self.through_segment)),
            ("removed_segments".into(), uint(self.removed)),
            ("chain_seq".into(), uint(self.chain_seq)),
            ("chain_head".into(), Value::from(self.chain_head.as_str())),
            ("newest_ms".into(), int(self.newest_ms)),
        ]);
        AgentEvent::build(Source::Blackbox, Route::RetainOnly, now_ms, data)
    }
}

/// An accepted cut, written durably before the first unlink (E3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CutIntent {
    /// sha256 of this intent's other fields: names the cut.
    id: String,
    /// `clear`, `local_clear` or `overwrite`.
    kind: String,
    /// The chain payload: a ticket's digest, `local`, or the overwritten segment's sha256.
    payload: String,
    ticket_no: u64,
    request_id: String,
    from: u64,
    through: u64,
    through_chain: String,
    /// How many sealed segments the range held when the cut was accepted. The intent names
    /// the range, never a list, so its size does not grow with the box (B-3).
    count: u64,
}

/// The largest intent file read back: its fields are bounded (ids, two digests, a ticket's
/// request id), whatever the number of segments it covers (B-3).
const MAX_INTENT_BYTES: u64 = 4 * 1024;

const MAX_UNREPORTED: usize = 64;
const LOCAL_CLEAR_REPORT_INTERVAL: Duration = Duration::from_secs(60);
const LOCAL_CLEAR_REFUSED: &str = "local_clear_refused";

impl Manifest {
    fn empty() -> Self {
        Self {
            schema: MANIFEST_SCHEMA.to_owned(),
            next_segment_id: 1,
            segments: Vec::new(),
            stats: BlackboxStats::default(),
            chain: ChainState::default(),
            epoch: new_epoch(),
            last_clear_ticket: 0,
            last_clear_digest: None,
            last_clear_result: None,
            last_cut_id: None,
            reported_state: None,
            unreported: Vec::new(),
            next_report_seq: 1,
            clear_v2: clear_v2::Journal::default(),
            clear_v2_result: None,
        }
    }
}

/// What the pull's completion says it could not cover (S10).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Coverage {
    /// Lines that could not be read, and members cut short.
    decode_errors: u64,
    /// Segments that were listed but could not be opened safely.
    missing_segments: u64,
    /// Matching records whose copy would not fit the gateway's record shape.
    skipped: u64,
    /// Matching records whose stored event id does not match their content.
    unverified: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ActivePull {
    request: BlackboxPullRequest,
    /// This sensor's run number for the pull; part of every copy's identity.
    run: u64,
    segment_id: u64,
    member_offset: u64,
    line_in_member: u64,
    shipped_records: u64,
    shipped_bytes: u64,
    truncated: bool,
    started_ms: i64,
    coverage: Coverage,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PullState {
    #[serde(default)]
    active: Option<ActivePull>,
    #[serde(default)]
    recent_pull_timestamps_ms: Vec<i64>,
    #[serde(default)]
    completed_pull_ids: VecDeque<String>,
    #[serde(default)]
    runs: u64,
    #[serde(default)]
    completed: u64,
    #[serde(default)]
    refused: u64,
    /// Mirror of the manifest's last clear ticket number (the larger one wins at open).
    #[serde(default)]
    last_clear_ticket: u64,
}

/// Compact summary for sensor health reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlackboxSummary {
    pub enabled: bool,
    /// `recording`, `clear_wanted`, `full_waiting` or `paused_free_space` (D6).
    pub state: &'static str,
    /// Why the box is full or paused: `bytes`, `segments` or `free_space` (E5).
    pub cause: Option<String>,
    pub epoch: String,
    pub on_full: OnFull,
    pub segment_limit: u64,
    pub first_segment: Option<u64>,
    pub last_segment: Option<u64>,
    pub segments: u64,
    pub sealed_segments: u64,
    pub bytes: u64,
    pub max_bytes: u64,
    pub records: u64,
    pub buffered_records: u64,
    pub oldest_ms: Option<i64>,
    pub newest_ms: Option<i64>,
    pub floor_bytes: u64,
    pub pause_reason: Option<String>,
    pub report_percent: u8,
    pub stats: BlackboxStats,
    pub chain: ChainState,
    pub pulls_completed: u64,
    pub pulls_refused: u64,
    pub pull_active: bool,
}

impl BlackboxSummary {
    /// Segments removed or lost by any cause (each one is a chain entry).
    pub fn removed(&self) -> u64 {
        let s = &self.stats;
        s.cleared_segments
            .saturating_add(s.local_cleared_segments)
            .saturating_add(s.overwritten_segments)
            .saturating_add(s.lost_segments)
    }
}

/// Atomically deliver a validated wire pull request into `<state_dir>/blackbox/inbox-pull.json`.
pub fn stage_inbox_request(state_dir: &Path, req: &BlackboxPullRequest) -> Result<(), AgentError> {
    req.validate().map_err(|e| reject(e.code()))?;
    ensure_private_dir(state_dir)?;
    let dir = state_dir.join(BLACKBOX_DIR);
    ensure_private_dir(&dir)?;
    let bytes = spud_proto::canonical::to_vec_serialize(req).map_err(|_| reject("pull_encode"))?;
    if bytes.len() as u64 > MAX_INBOX_BYTES {
        return Err(reject("pull_inbox_too_large"));
    }
    write_private_file_atomic(&dir.join(INBOX_PULL_FILE), &bytes)?;
    Ok(())
}

/// Deliver a clear ticket, as carried (shape-checked only), into
/// `<state_dir>/blackbox/inbox-clear.json`. The box checks its signature itself.
pub fn stage_clear_ticket(state_dir: &Path, ticket: &BlackboxClearTicket) -> Result<(), AgentError> {
    ticket.validate().map_err(|e| reject(e.code()))?;
    stage_file(state_dir, INBOX_CLEAR_FILE, ticket)
}

/// An unsigned clear request in the format accepted by older builds.
#[cfg(test)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalClearRequest {
    /// Clear every sealed segment up to and including this id.
    pub through_segment: u64,
}

/// Stage an unsigned clear request for tests of the old and current behavior.
#[cfg(test)]
pub fn stage_local_clear(state_dir: &Path, through_segment: u64) -> Result<(), AgentError> {
    if through_segment == 0 {
        return Err(reject("local_clear_invalid"));
    }
    stage_file(state_dir, LOCAL_CLEAR_FILE, &LocalClearRequest { through_segment })
}

fn stage_file<T: Serialize>(state_dir: &Path, name: &str, value: &T) -> Result<(), AgentError> {
    ensure_private_dir(state_dir)?;
    let dir = state_dir.join(BLACKBOX_DIR);
    ensure_private_dir(&dir)?;
    if clear_v2::format_latch_present(&dir)? {
        return Ok(());
    }
    let bytes = spud_proto::canonical::to_vec_serialize(value).map_err(|_| reject("blackbox_encode"))?;
    if bytes.len() as u64 > MAX_INBOX_BYTES {
        return Err(reject("blackbox_inbox_too_large"));
    }
    write_private_file_atomic(&dir.join(name), &bytes)?;
    Ok(())
}

/// Read the marker for the existing transport guard, without rechecking startup ancestry.
pub(crate) fn box_spool_marked(state_dir: &Path) -> Result<bool, AgentError> {
    clear_v2::format_latch_present(&state_dir.join(BLACKBOX_DIR))
}

/// Check a standalone startup for a custody marker before it opens the state database.
pub(crate) fn protects_box_spool(state_dir: &Path) -> Result<bool, AgentError> {
    let marked = box_spool_marked(state_dir)?;
    if marked && !crate::fsutil::state_path_trusted(state_dir)? {
        return Err(reject("blackbox_clear_state_path"));
    }
    Ok(marked)
}

pub(crate) fn require_ordinary_store(state_dir: &Path) -> Result<(), AgentError> {
    if protects_box_spool(state_dir)? {
        return Err(reject("blackbox_clear_custody_required"));
    }
    Ok(())
}

/// Free and total bytes of the file system holding the box.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeSpace {
    pub avail: u64,
    pub total: u64,
}

type FreeSpaceFn = Box<dyn Fn(&Path) -> Result<FreeSpace, AgentError> + Send>;

fn default_free_space(dir: &Path) -> Result<FreeSpace, AgentError> {
    let st = nix::sys::statvfs::statvfs(dir)?;
    #[allow(clippy::unnecessary_cast)]
    let frag = st.fragment_size() as u64;
    #[allow(clippy::unnecessary_cast)]
    Ok(FreeSpace {
        avail: (st.blocks_available() as u64).saturating_mul(frag),
        total: (st.blocks() as u64).saturating_mul(frag),
    })
}

/// Records buffered for the next member (D3).
#[derive(Default)]
struct Pending {
    lines: Vec<u8>,
    records: u64,
    min_ms: i64,
    max_ms: i64,
    sources: BTreeSet<&'static str>,
    first_ms: Option<i64>,
}

/// Up to 64 projected starts (64 KiB of encoded records, plus delimiters)
/// can wait for an existing box write occasion. Ordinary records own their buffer.
const PROJECTION_RECORDS: u64 = 64;

#[derive(Default)]
struct Projections {
    pending: Pending,
    ordinary_flushed: bool,
    dirty: bool,
    dropped: u64,
    checkpoint_failures: u64,
    projection_only_segment: Option<u64>,
    logged: BTreeSet<(&'static str, &'static str)>,
}

impl Projections {
    fn log(&mut self, operation: &'static str, error: &AgentError) {
        if self.logged.insert((operation, error.code())) {
            tracing::warn!(operation, code = error.code(), "blackbox_exec_storage_error");
        }
    }
}

#[derive(Default)]
struct Overrides {
    max_bytes: Option<u64>,
    segment_max_bytes: Option<u64>,
    floor: Option<u64>,
}

/// Append-only ring store + pull executor in `<state_dir>/blackbox/`.
pub struct Blackbox {
    dir: PathBuf,
    config: BlackboxConfig,
    manifest: Manifest,
    pull: PullState,
    pending: Pending,
    projections: Option<Projections>,
    proof: Option<Box<proof::Proof>>,
    log_proof_close: bool,
    local_clear_pending: u64,
    last_local_clear_report: Option<Instant>,
    refusal_report_error: Option<&'static str>,
    last_limits_ms: Option<i64>,
    last_manifest_save_ms: Option<i64>,
    manifest_dirty: bool,
    refusal_manifest_dirty: bool,
    manifest_len: u64,
    free_space: FreeSpaceFn,
    overrides: Overrides,
    /// Whether the manager of the latest session stated that it stores box records (B-4).
    /// Without it nothing of the box goes to the spool: reports wait, pulls pause.
    peer: bool,
    /// An intent file is there that cannot be read (B-3); it is kept, and no cut runs.
    intent_stuck: bool,
    _ordinary_owner: Option<RingOwner>,
    clear_v2_custody: Option<Box<clear_v2::Custody>>,
    clear_v2_publication_uncertain: bool,
    #[cfg(test)]
    clear_v2_fault: Option<clear_v2::Step>,
    #[cfg(test)]
    crash_at: Option<CrashAt>,
    #[cfg(test)]
    manifest_writes: usize,
}

/// Test-only crash points inside a cut (E3): a crash just after each of these steps.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrashAt {
    /// The intent is durable, nothing unlinked yet.
    Intent,
    /// The first segment is unlinked.
    FirstUnlink,
    /// Every segment is unlinked; no chain entry or manifest yet.
    Unlinks,
    /// The chain entry is made; the manifest save fails (an I/O error, not a crash).
    ManifestSave,
}

impl Drop for Blackbox {
    /// A clean stop writes what is buffered and the manifest, and removes the open marker.
    fn drop(&mut self) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        let now = self.pending.first_ms.unwrap_or(0);
        let saved = self.flush_ordinary(now).and_then(|()| self.save_manifest());
        if !self.config.proof_reports {
            if saved.is_ok() {
                let _ = remove_file_if_present(&self.dir.join(OPEN_MARKER_FILE));
            }
            return;
        }
        let closed = saved.map_err(|_| "side save failed")
            .and_then(|()| self.finish_proof())
            .and_then(|()| {
                // The marker fences both writes until the side and its close record are durable.
                remove_file_if_present(&self.dir.join(OPEN_MARKER_FILE)).map_err(|_| "marker removal failed")?;
                sync_dir(&self.dir).map_err(|_| "marker removal failed")
            });
        if self.log_proof_close {
            match closed {
                Ok(()) => tracing::info!(target: "spud_agent::blackbox::proof_close", outcome = "closed clean", "blackbox_proof_close"),
                Err(reason) => tracing::warn!(target: "spud_agent::blackbox::proof_close", outcome = "uncovered", reason, "blackbox_proof_close"),
            }
        }
    }
}

/// What the supervisor holds before the ring opens: the owner lock it took early, if a ring was there,
/// and what a latched ring needs to open for recovery only.
pub(crate) struct SupervisedOwner<'a> {
    pub(crate) owner: Option<RingOwner>,
    pub(crate) device: DeviceId,
    pub(crate) recovery_spool: &'a dyn Fn() -> Result<SpoolSink<'a>, AgentError>,
}

impl Blackbox {
    /// Open or initialize `<state_dir>/blackbox/` with private permissions, reconcile it with
    /// the files present (H1), and load pull progress from the sensor's state database `db`.
    /// A standalone open has no supervisor lifecycle counter to certify a proof close.
    pub fn open(state_dir: &Path, config: BlackboxConfig, db: &Connection) -> Result<Self, AgentError> {
        Self::open_configured(state_dir, config, db, None, |ring| {
            use crate::clock::{Clock, SystemClock};
            ring.start_proof(|| Err(reject("blackbox_proof_spool")), SystemClock::default().now_ms());
        })
    }

    pub(crate) fn open_configured(
        state_dir: &Path,
        config: BlackboxConfig,
        db: &Connection,
        supervisor_start: Option<u64>,
        start_proof: impl FnOnce(&mut Self),
    ) -> Result<Self, AgentError> {
        Self::open_with_mode(state_dir, config, db, supervisor_start, clear_v2::OpenMode::Ordinary, start_proof)
    }

    pub(crate) fn prepare_supervisor_owner(
        state_dir: &Path,
        config: Option<&BlackboxConfig>,
    ) -> Result<Option<RingOwner>, AgentError> {
        Self::prepare_supervisor_owner_with(state_dir, config, crate::fsutil::state_path_trusted)
    }

    fn prepare_supervisor_owner_with(
        state_dir: &Path,
        config: Option<&BlackboxConfig>,
        check_ancestry: impl FnOnce(&Path) -> std::io::Result<bool>,
    ) -> Result<Option<RingOwner>, AgentError> {
        let dir = state_dir.join(BLACKBOX_DIR);
        let Some(config) = config.filter(|config| config.enabled) else {
            if clear_v2::format_latch_present(&dir)? {
                if !check_ancestry(state_dir)? {
                    return Err(reject("blackbox_clear_state_path"));
                }
                return Err(reject("blackbox_clear_recovery_config"));
            }
            return Ok(None);
        };
        let marked = match clear_v2::ring_name(&dir) {
            // No ring, or not a ring an owner could hold: the ordinary open refuses the
            // latter where it always did, after the start-up steps that come before the ring.
            Ok(clear_v2::RingName::Absent | clear_v2::RingName::NotADirectory) => return Ok(None),
            Ok(clear_v2::RingName::Directory { marked }) => marked,
            Ok(clear_v2::RingName::Link) => false,
            Err(error) => {
                // On the enabled path, directory admission takes precedence over
                // a probe failure. Checking privacy alone does not require search.
                if let Err(refusal @ (StoreError::ParentDirectory | StoreError::Symlink)) = check_private_dir(state_dir) {
                    return Err(refusal.into());
                }
                match check_private_dir(&dir) {
                    Err(refusal @ (StoreError::ParentDirectory | StoreError::Symlink)) => return Err(refusal.into()),
                    Ok(meta) if error.kind() == ErrorKind::PermissionDenied && spud_store::fs::perm_bits(&meta) & 0o100 == 0 => {
                        return Err(StoreError::ParentDirectory.into());
                    }
                    _ => {}
                }
                return Err(error.into());
            }
        };
        let ancestry = check_ancestry(state_dir);
        let ancestry = if marked {
            if !ancestry? {
                return Err(reject("blackbox_clear_state_path"));
            }
            Ok(true)
        } else {
            ancestry
        };
        check_private_dir(state_dir)?;
        check_private_dir(&dir)?;
        let owner = RingOwner::acquire_with_ancestry(&dir, ancestry)?;
        if owner.latched && !owner.state_path_trusted {
            return Err(reject("blackbox_clear_state_path"));
        }
        owner.validate_recovery(&dir, config)?;
        Ok(Some(owner))
    }

    pub(crate) fn open_supervised<'a>(
        state_dir: &Path,
        config: BlackboxConfig,
        db: &Connection,
        supervisor_start: Option<u64>,
        supervised: SupervisedOwner<'a>,
        start_proof: impl FnOnce(&mut Self),
    ) -> Result<Self, AgentError> {
        let SupervisedOwner { owner, device, recovery_spool } = supervised;
        let Some(owner) = owner else {
            // A first start creates the ring here. The ordinary opener checks the
            // format again under its owner in case the directory appeared meanwhile.
            return Self::open_with_mode(
                state_dir, config, db, supervisor_start, clear_v2::OpenMode::Ordinary, start_proof,
            );
        };
        let mode = if owner.latched {
            clear_v2::OpenMode::Custody { device, recovery_spool }
        } else {
            clear_v2::OpenMode::Ordinary
        };
        Self::open_owned(state_dir.join(BLACKBOX_DIR), config, db, supervisor_start, owner, mode, start_proof)
    }

    fn open_with_mode(
        state_dir: &Path,
        config: BlackboxConfig,
        db: &Connection,
        supervisor_start: Option<u64>,
        mode: clear_v2::OpenMode<'_>,
        start_proof: impl FnOnce(&mut Self),
    ) -> Result<Self, AgentError> {
        Self::open_with_mode_and_ancestry(
            state_dir, config, db, supervisor_start, mode, start_proof, crate::fsutil::state_path_trusted,
        )
    }

    fn open_with_mode_and_ancestry(
        state_dir: &Path,
        config: BlackboxConfig,
        db: &Connection,
        supervisor_start: Option<u64>,
        mode: clear_v2::OpenMode<'_>,
        start_proof: impl FnOnce(&mut Self),
        check_ancestry: impl FnOnce(&Path) -> std::io::Result<bool>,
    ) -> Result<Self, AgentError> {
        config.validate()?;
        ensure_private_dir(state_dir)?;
        let dir = state_dir.join(BLACKBOX_DIR);
        ensure_private_dir(&dir)?;
        // First ring on supervisor startup, or a direct open without an early owner.
        let ancestry = if config.enabled { check_ancestry(state_dir) } else { Ok(false) };
        let owner = RingOwner::acquire_with_ancestry(&dir, ancestry)?;
        if matches!(mode, clear_v2::OpenMode::Custody { .. }) {
            owner.validate_recovery(&dir, &config)?;
        }
        Self::open_owned(dir, config, db, supervisor_start, owner, mode, start_proof)
    }

    fn open_owned(
        dir: PathBuf,
        config: BlackboxConfig,
        db: &Connection,
        supervisor_start: Option<u64>,
        owner: RingOwner,
        mode: clear_v2::OpenMode<'_>,
        start_proof: impl FnOnce(&mut Self),
    ) -> Result<Self, AgentError> {
        let (ordinary_owner, mut custody) = match mode {
            clear_v2::OpenMode::Ordinary if owner.latched => return Err(reject("blackbox_clear_custody_required")),
            clear_v2::OpenMode::Ordinary => (Some(owner), None),
            clear_v2::OpenMode::Custody { device, .. } => (None, Some(owner.into_custody(device))),
        };
        let custody_manifest = if let Some(custody) = &mut custody {
            Some(custody.load_open_manifest(db))
        } else {
            cleanup_tmp_files(&dir)?;
            None
        };
        let unclean = match fs::symlink_metadata(dir.join(OPEN_MARKER_FILE)) {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        // Read-only compatibility check at the baseline's first manifest read.
        let loaded = if let Some(loaded) = custody_manifest {
            loaded
        } else {
            match load_manifest(&dir) {
                Ok(Some(m)) if !m.clear_v2.is_empty() || m.clear_v2_result.is_some() => {
                    if m.clear_v2.valid() {
                        return Err(reject("blackbox_clear_custody_required"));
                    }
                    Err(reject("blackbox_manifest_corrupt"))
                }
                other => other,
            }
        };
        let (manifest, rebuilt) = match loaded {
            Ok(Some(m)) => (m, false),
            Ok(None) => (Manifest::empty(), any_segment_file(&dir)?),
            // This instance is fenced. It has no decoded manifest or epoch.
            Err(_) if custody.is_some() => (Manifest::default(), false),
            Err(_) => (Manifest::empty(), true),
        };
        ensure_pull_table(db)?;
        let pull = load_pull_state(db)?;
        let mut bb = Self {
            dir,
            config,
            manifest,
            pull,
            pending: Pending::default(),
            projections: None,
            proof: None,
            log_proof_close: false,
            local_clear_pending: 0,
            last_local_clear_report: None,
            refusal_report_error: None,
            last_limits_ms: None,
            last_manifest_save_ms: None,
            manifest_dirty: false,
            refusal_manifest_dirty: false,
            manifest_len: 0,
            free_space: Box::new(default_free_space),
            overrides: Overrides::default(),
            peer: peer_supported(db)?,
            intent_stuck: false,
            _ordinary_owner: ordinary_owner,
            clear_v2_custody: custody,
            clear_v2_publication_uncertain: false,
            #[cfg(test)]
            clear_v2_fault: None,
            #[cfg(test)]
            crash_at: None,
            #[cfg(test)]
            manifest_writes: 0,
        };
        if bb.clear_v2_custody.is_some() {
            bb.recover_clear_v2_on_open();
            if bb.check_clear_v2_custody().is_err() {
                return Ok(bb);
            }
        }
        // Advance the allocator in both modes. Only Ordinary uses the mark as
        // a consumption watermark (B-1).
        let mark = match report_mark(db) {
            Err(error) if bb.clear_v2_custody.is_some() => {
                bb.fence_clear_v2_reconciliation();
                tracing::warn!(code = error.code(), "blackbox_clear_reconciliation_pending");
                return Ok(bb);
            }
            mark => mark?,
        };
        bb.manifest.next_report_seq = bb.manifest.next_report_seq.max(mark.saturating_add(1)).max(1);
        if bb.clear_v2_custody.is_none() {
            bb.manifest.unreported.retain(|r| r.rseq == 0 || r.rseq > mark);
        }
        if let clear_v2::OpenMode::Custody { recovery_spool, .. } = mode {
            if let Err(error) = bb.prepare_clear_v2_reconciliation(recovery_spool) {
                bb.fence_clear_v2_reconciliation();
                tracing::warn!(code = error.code(), "blackbox_clear_reconciliation_pending");
                return Ok(bb);
            }
            cleanup_tmp_files(&bb.dir)?;
        }
        bb.finish_intent()?;
        bb.reconcile()?;
        if rebuilt {
            bb.manifest.stats.manifest_rebuilt = bb.manifest.stats.manifest_rebuilt.saturating_add(1);
        }
        if unclean {
            bb.manifest.stats.unclean_starts = bb.manifest.stats.unclean_starts.saturating_add(1);
        }
        // A lost manifest must not reopen old ticket numbers.
        bb.manifest.last_clear_ticket = bb.manifest.last_clear_ticket.max(bb.pull.last_clear_ticket);
        write_private_file_atomic(&bb.dir.join(OPEN_MARKER_FILE), b"open\n")?;
        let new_manifest = bb.config.proof_reports && !rebuilt && matches!(
            fs::symlink_metadata(bb.dir.join(MANIFEST_FILE)),
            Err(e) if e.kind() == ErrorKind::NotFound
        );
        bb.save_manifest()?;
        if let Err(error) = bb.prune_clear_v2_admissions_on_open(db) {
            bb.fence_clear_v2_reconciliation();
            tracing::warn!(code = error.code(), "blackbox_clear_reconciliation_pending");
            return Ok(bb);
        }
        if bb.config.proof_reports {
            match proof::Proof::open(&bb, db, new_manifest, unclean, supervisor_start) {
                Ok(proof) => {
                    bb.proof = Some(Box::new(proof));
                    start_proof(&mut bb);
                }
                Err(e) => {
                    if e.code() == "blackbox_clear_proof_unverified" && let Some(custody) = &mut bb.clear_v2_custody {
                        custody.require_reopen();
                    }
                    tracing::warn!(code = e.code(), "blackbox_proof_open_error");
                }
            }
        }
        Ok(bb)
    }

    pub(crate) fn log_proof_close_on_drop(&mut self) {
        self.log_proof_close = self.config.proof_reports;
    }

    fn max_bytes(&self) -> u64 {
        self.overrides.max_bytes.unwrap_or(self.config.max_bytes)
    }

    fn segment_max_bytes(&self) -> u64 {
        self.overrides.segment_max_bytes.unwrap_or(self.config.segment_max_bytes)
    }

    fn floor(&self, fs_total: u64) -> u64 {
        self.overrides.floor.unwrap_or_else(|| effective_floor(self.config.min_free_bytes, fs_total))
    }

    fn used_bytes(&self) -> u64 {
        self.manifest.segments.iter().map(|s| s.bytes).sum()
    }

    /// Buffer a batch; a member is written once a flush limit is reached (D3).
    pub fn append(&mut self, events: &[AgentEvent], now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        if !self.config.enabled || events.is_empty() {
            return Ok(());
        }
        for ev in events {
            let p = &mut self.pending;
            if p.records == 0 {
                p.min_ms = ev.observed_ms();
                p.max_ms = ev.observed_ms();
                p.first_ms = Some(now_ms);
            } else {
                p.min_ms = p.min_ms.min(ev.observed_ms());
                p.max_ms = p.max_ms.max(ev.observed_ms());
            }
            p.lines.extend_from_slice(ev.encoded());
            p.lines.push(b'\n');
            p.records = p.records.saturating_add(1);
            p.sources.insert(ev.source().as_str());
            if p.records >= FLUSH_RECORDS || p.lines.len() >= FLUSH_BYTES {
                self.flush_ordinary(now_ms)?;
                if let Some(projection) = &mut self.projections {
                    // Use this turn's write opportunity after collection bookkeeping,
                    // so projection I/O stays outside the ordinary collection clock.
                    projection.ordinary_flushed = true;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn enable_projections(&mut self) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        self.projections = Some(Projections::default());
    }

    /// In-memory only, called after the tail checkpoint and ordinary bookkeeping.
    pub(crate) fn buffer_projection(&mut self, ev: &AgentEvent) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        let Some(projections) = &mut self.projections else { return };
        let p = &mut projections.pending;
        if p.records >= PROJECTION_RECORDS {
            projections.dropped = projections.dropped.saturating_add(1);
            return;
        }
        let at = ev.observed_ms();
        if p.records == 0 {
            p.min_ms = at;
            p.max_ms = at;
        } else {
            p.min_ms = p.min_ms.min(at);
            p.max_ms = p.max_ms.max(at);
        }
        p.lines.extend_from_slice(ev.encoded());
        p.lines.push(b'\n');
        p.records += 1;
        p.sources.insert(ev.source().as_str());
    }

    pub(crate) fn projection_counts(&mut self) -> (u64, u64) {
        if self.check_clear_v2_custody().is_err() {
            return (0, 0);
        }
        self.projections.as_mut().map_or((0, 0), |p| (std::mem::take(&mut p.dropped), p.checkpoint_failures))
    }

    /// Bounded upkeep, safe to call every turn: writes a buffer that has waited [`FLUSH_MS`],
    /// rotates the open segment and checks the floor once a minute, and writes a changed
    /// manifest at most once a minute. It never deletes anything (D6).
    pub fn tick(&mut self, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        // B-3: a cut whose step failed in this process is finished before anything else cuts.
        if !self.intent_stuck && self.intent_outstanding()? {
            self.finish_intent()?;
        }
        if self.pending.first_ms.is_some_and(|t| now_ms.saturating_sub(t) >= FLUSH_MS) {
            self.flush(now_ms)?;
        } else if self.projections.as_ref().is_some_and(|p| p.ordinary_flushed) {
            self.flush_projections(now_ms);
        }
        if self.last_limits_ms.is_none_or(|t| now_ms.saturating_sub(t) >= LIMITS_INTERVAL_MS) {
            self.last_limits_ms = Some(now_ms);
            self.seal_if_due(now_ms)?;
            let fs = (self.free_space)(&self.dir)?;
            if fs.avail < self.floor(fs.total) {
                self.set_pause(Some("free_space"));
            } else if self.manifest.stats.pause_reason.as_deref() == Some("free_space") {
                self.set_pause(None);
            }
            // Stream-only boxes may have no ordinary pending member. The existing
            // timer's floor/rotation pass also offers a bounded write opportunity.
            if self.projections.is_some() {
                self.flush_projections(now_ms);
            }
        }
        if self.manifest_dirty && self.last_manifest_save_ms.is_none_or(|t| now_ms.saturating_sub(t) >= MANIFEST_SAVE_MS)
        {
            self.last_manifest_save_ms = Some(now_ms);
            self.save_manifest()?;
        } else if self.projections.as_ref().is_some_and(|p| p.dirty) {
            self.save_projection_manifest(now_ms);
        } else if self.refusal_manifest_dirty
            && self.last_manifest_save_ms.is_none_or(|t| now_ms.saturating_sub(t) >= MANIFEST_SAVE_MS)
        {
            // Advance the timer even on failure so a refusal cannot retry every turn.
            self.last_manifest_save_ms = Some(now_ms);
            if let Err(e) = self.save_manifest() {
                tracing::warn!(code = e.code(), "blackbox_local_refusal_manifest_error");
            }
        }
        Ok(())
    }

    fn save_projection_manifest(&mut self, now_ms: i64) {
        if self.last_manifest_save_ms.is_some_and(|t| now_ms.saturating_sub(t) < MANIFEST_SAVE_MS) {
            return;
        }
        self.last_manifest_save_ms = Some(now_ms);
        if let Err(e) = self.save_manifest()
            && let Some(p) = &mut self.projections
        {
            p.checkpoint_failures = p.checkpoint_failures.saturating_add(1);
            p.log("manifest", &e);
        }
    }

    fn set_pause(&mut self, reason: Option<&str>) {
        if self.manifest.stats.pause_reason.as_deref() != reason {
            self.manifest.stats.pause_reason = reason.map(str::to_owned);
            self.manifest_dirty = true;
            if let Some(proof) = &mut self.proof
                && reason == Some("free_space")
            {
                proof.clear_rejected();
            }
        }
    }

    /// The box's state now (D6).
    pub fn state(&self) -> &'static str {
        self.state_for(&self.manifest)
    }

    fn state_for(&self, manifest: &Manifest) -> &'static str {
        let cap = self.max_bytes();
        if manifest.stats.pause_reason.as_deref() == Some("free_space") {
            STATE_PAUSED_FREE_SPACE
        } else if manifest.stats.full_since_ms.is_some() {
            STATE_FULL_WAITING
        } else if u128::from(manifest.segments.iter().map(|s| s.bytes).sum::<u64>()) * 100
            >= u128::from(cap) * u128::from(self.config.report_percent)
        {
            STATE_CLEAR_WANTED
        } else {
            STATE_RECORDING
        }
    }

    /// Write the buffer as one gzip member now (D3). A record that cannot be written is
    /// counted (`dropped_paused` under the floor, `dropped_full` at the cap, `unflushed_lost`
    /// on a failed write) and never retried, so a failure cannot loop. Nothing is deleted to
    /// make room unless `on_full = "overwrite_oldest"` (D6).
    pub fn flush(&mut self, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        self.flush_ordinary(now_ms)?;
        if self.projections.is_some() {
            self.flush_projections(now_ms);
        }
        Ok(())
    }

    fn flush_ordinary(&mut self, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        if self.pending.records == 0 {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending);
        if let Err(e) = check_private_dir(&self.dir) {
            self.note_failed_member(&pending);
            return Err(e.into());
        }
        let member = match encode_member(&pending.lines) {
            Ok(member) => member,
            Err(e) => {
                self.note_failed_member(&pending);
                return Err(e);
            }
        };
        if let Err(e) = self.seal_if_due(now_ms) {
            self.note_failed_member(&pending);
            return Err(e);
        }
        let len = member.len() as u64;
        let mut needs_segment = self.active_index().is_none();
        if self.config.on_full == OnFull::OverwriteOldest {
            if let Err(e) = self.overwrite_for(len, needs_segment, now_ms) {
                self.note_failed_member(&pending);
                return Err(e);
            }
            // Making room may have sealed and removed the open segment itself.
            needs_segment = self.active_index().is_none();
        }
        // E5: the byte cap and the segment count are separate limits, each a cause of `full`.
        let cause = if self.used_bytes().saturating_add(len) > self.max_bytes() {
            Some("bytes")
        } else if needs_segment && self.manifest.segments.len() >= MAX_SEGMENTS {
            Some("segments")
        } else {
            None
        };
        if let Some(cause) = cause {
            let st = &mut self.manifest.stats;
            st.dropped_full = st.dropped_full.saturating_add(pending.records);
            if st.full_since_ms.is_none() {
                st.full_since_ms = Some(now_ms);
            }
            st.full_cause = Some(cause.to_owned());
            if let Some(proof) = &mut self.proof {
                let cap = self.overrides.max_bytes.unwrap_or(self.config.max_bytes);
                proof.rejected(cause, len, cap);
                proof.known_loss(0, st.dropped_full, &pending)?;
            }
            self.manifest_dirty = true;
            return Ok(());
        }
        // S9: the member and the manifest written after it must fit above the floor.
        let need = len.saturating_add(self.manifest_len.max(4096));
        let fs = match (self.free_space)(&self.dir) {
            Ok(fs) => fs,
            Err(e) => {
                self.note_failed_member(&pending);
                return Err(e);
            }
        };
        if fs.avail < self.floor(fs.total).saturating_add(need) {
            self.manifest.stats.dropped_paused = self.manifest.stats.dropped_paused.saturating_add(pending.records);
            if let Some(proof) = &mut self.proof {
                proof.known_loss(1, self.manifest.stats.dropped_paused, &pending)?;
            }
            self.set_pause(Some("free_space"));
            self.manifest_dirty = true;
            return Ok(());
        }
        if needs_segment && let Err(e) = self.create_segment(now_ms) {
            self.note_failed_member(&pending);
            return Err(e);
        }
        let Some(idx) = self.active_index() else {
            self.note_failed_member(&pending);
            return Err(reject("blackbox_state"));
        };
        if let Err(e) = self.write_member(idx, &member) {
            tracing::warn!(code = e.code(), "blackbox_write_failed");
            self.manifest.stats.unflushed_lost = self.manifest.stats.unflushed_lost.saturating_add(pending.records);
            if let Some(proof) = &mut self.proof {
                proof.known_loss(2, self.manifest.stats.unflushed_lost, &pending)?;
            }
            self.set_pause(Some("write_error"));
            self.manifest_dirty = true;
            return Ok(());
        }
        if self.manifest.stats.pause_reason.is_some() {
            self.set_pause(None);
        }
        self.manifest.stats.full_since_ms = None;
        self.manifest.stats.full_cause = None;
        if let Some(p) = &mut self.projections {
            p.projection_only_segment = None;
        }
        if self.record_member(idx, pending, &member, now_ms, true)? {
            self.seal(idx, now_ms)?;
        }
        Ok(())
    }

    fn note_failed_member(&mut self, pending: &Pending) {
        if let Some(proof) = &mut self.proof {
            proof.loss(pending.min_ms, pending.max_ms);
        }
    }

    #[inline]
    fn record_member(&mut self, idx: usize, pending: Pending, member: &[u8], now_ms: i64, ordinary: bool) -> Result<bool, AgentError> {
        let seg_max = self.segment_max_bytes();
        let seg_id = self.manifest.segments.get(idx).map_or(0, |s| s.id);
        // E4: every flushed member is a chain entry.
        self.chain_append("member", seg_id, &hex::encode(Sha256::digest(member)), now_ms);
        let seg = self.manifest.segments.get_mut(idx).ok_or_else(|| reject("blackbox_state"))?;
        seg.bytes = seg.bytes.saturating_add(member.len() as u64);
        if seg.records == 0 {
            seg.min_ms = pending.min_ms;
            seg.max_ms = pending.max_ms;
        } else {
            seg.min_ms = seg.min_ms.min(pending.min_ms);
            seg.max_ms = seg.max_ms.max(pending.max_ms);
        }
        seg.records = seg.records.saturating_add(pending.records);
        for source in pending.sources {
            if !seg.sources.iter().any(|s| s == source) {
                seg.sources.push(source.to_owned());
            }
        }
        self.manifest_dirty = true;
        if let Some(proof) = &mut self.proof {
            proof.clear_rejected();
            proof.observe_ring(&self.manifest.stats);
            proof.committed_member(seg, self.manifest.chain.seq, member, ordinary);
        }
        Ok(seg.bytes >= seg_max)
    }

    fn flush_projections(&mut self, now_ms: i64) {
        let Some(mut projections) = self.projections.take() else { return };
        projections.ordinary_flushed = false;
        if projections.pending.records != 0 {
            let pending = std::mem::take(&mut projections.pending);
            let count = pending.records;
            let ordinary_dirty = self.manifest_dirty;
            self.manifest_dirty = false;
            match self.write_projections(now_ms, pending, &mut projections.projection_only_segment) {
                Ok(true) => {}
                Ok(false) => projections.dropped = projections.dropped.saturating_add(count),
                Err(e) => {
                    projections.dropped = projections.dropped.saturating_add(count);
                    projections.log("flush", &e);
                }
            }
            projections.dirty |= self.manifest_dirty;
            self.manifest_dirty = ordinary_dirty;
        }
        self.projections = Some(projections);
    }

    fn write_projections(
        &mut self,
        now_ms: i64,
        pending: Pending,
        projection_only_segment: &mut Option<u64>,
    ) -> Result<bool, AgentError> {
        check_private_dir(&self.dir)?;
        let member = encode_member(&pending.lines)?;
        let len = member.len() as u64;
        let active = self.active_index();
        // Reserve the ordinary buffer at its uncompressed size plus conservative
        // gzip overhead. An ordinary member can also need the last segment slot.
        let reserve = if self.pending.records == 0 { 0 } else { self.pending.lines.len() as u64 + 4096 };
        let slots = usize::from(active.is_none()) + usize::from(self.pending.records != 0);
        let active_bytes = match active {
            Some(idx) => self.manifest.segments.get(idx).ok_or_else(|| reject("blackbox_state"))?.bytes,
            None => 0,
        };
        if self.used_bytes().saturating_add(len).saturating_add(reserve) > self.max_bytes()
            || self.manifest.segments.len().saturating_add(slots) > MAX_SEGMENTS
            || active_bytes.saturating_add(len).saturating_add(reserve) >= self.segment_max_bytes()
        {
            return Ok(false);
        }
        let need = len.saturating_add(reserve).saturating_add(self.manifest_len.max(4096));
        let fs = (self.free_space)(&self.dir)?;
        if fs.avail < self.floor(fs.total).saturating_add(need) {
            return Ok(false);
        }
        // Projections never overwrite or seal to make room.
        if active.is_none() {
            self.create_segment(now_ms)?;
            *projection_only_segment = self.manifest.segments.last().map(|seg| seg.id);
        }
        let idx = self.active_index().ok_or_else(|| reject("blackbox_state"))?;
        if let Err(e) = self.write_member(idx, &member) {
            if let Some(proof) = &mut self.proof {
                proof.invalidate_collection();
            }
            return Err(e);
        }
        self.record_member(idx, pending, &member, now_ms, false)?;
        Ok(true)
    }

    /// `on_full = "overwrite_oldest"` only: remove the oldest sealed segments until `len` more
    /// bytes (and a new segment, when one is needed) fit. Each one is a chain entry.
    fn overwrite_for(&mut self, len: u64, needs_segment: bool, now_ms: i64) -> Result<(), AgentError> {
        loop {
            let over = self.used_bytes().saturating_add(len) > self.max_bytes()
                || (needs_segment && self.manifest.segments.len() >= MAX_SEGMENTS);
            if !over {
                return Ok(());
            }
            let Some(seg) = self.manifest.segments.iter().find(|s| s.closed).cloned() else {
                // Only the open segment is left: seal it so it can go next time round.
                match self.active_index() {
                    Some(i) if self.manifest.segments.get(i).is_some_and(|s| s.bytes > 0) => {
                        self.seal(i, now_ms)?;
                        continue;
                    }
                    _ => return Ok(()),
                }
            };
            let payload = seg.sha256.clone().unwrap_or_default();
            self.cut("overwrite", payload, 0, String::new(), seg.id, seg.id, now_ms)?;
        }
    }

    /// Append one member at the segment's verified end. A torn tail past it is cut first (H1).
    fn write_member(&mut self, idx: usize, member: &[u8]) -> Result<(), AgentError> {
        let (path, verified) = {
            let seg = self.manifest.segments.get(idx).ok_or_else(|| reject("blackbox_state"))?;
            (self.dir.join(&seg.file), seg.bytes)
        };
        let mut file = open_checked(&path, true)?;
        let len = file.metadata()?.len();
        if len != verified {
            if len < verified {
                return Err(reject("blackbox_segment_shrunk"));
            }
            file.set_len(verified)?;
            self.manifest.stats.torn_tails = self.manifest.stats.torn_tails.saturating_add(1);
        }
        file.seek(SeekFrom::Start(verified))?;
        let written = file.write_all(member).and_then(|()| file.sync_data());
        if let Err(e) = written {
            let _ = file.set_len(verified);
            return Err(e.into());
        }
        Ok(())
    }

    /// Current black-box status for health reporting and tests.
    pub fn summary(&self) -> BlackboxSummary {
        let segs = &self.manifest.segments;
        let with = || segs.iter().filter(|s| s.records > 0);
        let fs_total = (self.free_space)(&self.dir).map(|f| f.total).unwrap_or(0);
        BlackboxSummary {
            enabled: self.config.enabled,
            state: self.state(),
            cause: match self.state() {
                STATE_PAUSED_FREE_SPACE => Some("free_space".to_owned()),
                STATE_FULL_WAITING => self.manifest.stats.full_cause.clone(),
                _ => None,
            },
            epoch: self.manifest.epoch.clone(),
            on_full: self.config.on_full,
            segment_limit: MAX_SEGMENTS as u64,
            first_segment: segs.first().map(|s| s.id),
            last_segment: segs.last().map(|s| s.id),
            segments: segs.len() as u64,
            sealed_segments: segs.iter().filter(|s| s.closed).count() as u64,
            bytes: self.used_bytes(),
            max_bytes: self.max_bytes(),
            records: segs.iter().map(|s| s.records).sum(),
            buffered_records: self.pending.records,
            oldest_ms: with().map(|s| s.min_ms).min(),
            newest_ms: with().map(|s| s.max_ms).max(),
            floor_bytes: self.floor(fs_total),
            pause_reason: self.manifest.stats.pause_reason.clone(),
            report_percent: self.config.report_percent,
            stats: self.manifest.stats.clone(),
            chain: self.manifest.chain.clone(),
            pulls_completed: self.pull.completed,
            pulls_refused: self.pull.refused,
            pull_active: self.pull.active.is_some(),
        }
    }

    /// The heartbeat block (D4, D6), under 200 bytes; see [`heartbeat_value`].
    pub fn heartbeat(&self) -> Value {
        heartbeat_value(&self.summary())
    }

    /// The chain value of a sealed segment (what a clear ticket must name).
    pub fn segment_chain(&self, id: u64) -> Option<&str> {
        self.manifest.segments.iter().find(|s| s.id == id && s.closed).and_then(|s| s.chain.as_deref())
    }

    pub(crate) fn custody_latched(&self) -> bool {
        self.clear_v2_custody.as_ref().is_some_and(|custody| custody.latched)
    }

    /// Report a state change, a clear's result, a local clear or a loss on the control lane
    /// (D6, E3). Safe to call every turn; each report is admitted once.
    pub fn report(&mut self, spool: &SpoolSink<'_>, now_ms: i64) -> Result<(), AgentError> {
        self.report_critical(spool, now_ms).map(|_| ())
    }

    pub(crate) fn report_critical(&mut self, spool: &SpoolSink<'_>, now_ms: i64) -> Result<bool, AgentError> {
        self.check_clear_v2_custody()?;
        if !self.peer {
            // B-4: the manager of the latest session did not say it stores box records.
            return Ok(false);
        }
        let mut drained_custody_reports = false;
        let mut admission_error = None;
        while let Some(r) = self.manifest.unreported.first().cloned() {
            let rseq = if r.rseq == 0 {
                // A report written by an older build of this box: number it now.
                self.take_report_seq()
            } else {
                r.rseq
            };
            let ev = r.event(&self.manifest.epoch, rseq, now_ms)?;
            let admitted = self.clear_v2_custody.is_some()
                && clear_v2::report_admitted(spool.db(), &self.manifest.epoch, r.rseq, &ev)?;
            if !admitted {
                match spool.admit_checkpoint(std::slice::from_ref(&ev), |tx| {
                    if self.custody_latched() && r.rseq != 0 {
                        clear_v2::record_report_admission(tx, &self.manifest.epoch, rseq, &ev)?;
                    }
                    set_report_mark(tx, rseq)
                }) {
                    Ok(_) => {}
                    Err(error) => {
                        admission_error = Some(error);
                        break;
                    }
                }
            }
            self.manifest.unreported.remove(0);
            self.manifest_dirty = true;
            drained_custody_reports |= self.custody_latched();
        }
        if drained_custody_reports {
            self.save_manifest()?;
            clear_v2::prune_report_admissions(spool.db(), &self.manifest)?;
        }
        if let Some(error) = admission_error {
            return if is_yield(&error) { Ok(false) } else { Err(error) };
        }
        match self.report_clear_v2_result(spool, now_ms) {
            Err(error) if is_yield(&error) => return Ok(false),
            result => result?,
        }
        let state = self.state();
        if self.manifest.reported_state.as_deref() != Some(state) {
            let s = self.summary();
            let rseq = self.take_report_seq();
            let data = Map::from([
                ("report_seq".into(), uint(rseq)),
                ("kind".into(), Value::from(STATE_KIND)),
                ("state".into(), Value::from(state)),
                ("previous".into(), self.manifest.reported_state.as_deref().map_or(Value::Null, Value::from)),
                ("heartbeat".into(), heartbeat_value(&s)),
                ("dropped_full".into(), uint(s.stats.dropped_full)),
                ("dropped_paused".into(), uint(s.stats.dropped_paused)),
            ]);
            let ev = AgentEvent::build(Source::Blackbox, Route::RetainOnly, now_ms, data)?;
            match spool.admit_checkpoint(&[ev], |tx| set_report_mark(tx, rseq)) {
                Ok(_) => {}
                Err(e) if is_yield(&e) => return Ok(false),
                Err(e) => return Err(e),
            }
            self.manifest.reported_state = Some(state.to_owned());
            self.save_manifest()?;
        }
        if self.local_clear_pending != 0 {
            self.report_local_refusal(spool, now_ms);
        }
        Ok(true)
    }

    pub(crate) fn proof_enabled(&self) -> bool {
        self.proof.is_some()
    }

    pub(crate) fn proof_after_critical(&self, drained: bool) -> bool {
        drained && (self.local_clear_pending == 0
            || self.last_local_clear_report.is_some_and(|t| t.elapsed() < LOCAL_CLEAR_REPORT_INTERVAL))
    }

    /// A refusal gets a report number only on admission. Failed tries leave the count
    /// and the next report number available without touching the critical queue.
    fn report_local_refusal(&mut self, spool: &SpoolSink<'_>, now_ms: i64) {
        if self.last_local_clear_report.is_some_and(|t| t.elapsed() < LOCAL_CLEAR_REPORT_INTERVAL) {
            return;
        }
        let rseq = self.manifest.next_report_seq.max(1);
        let data = Map::from([
            ("report_seq".into(), uint(rseq)),
            ("kind".into(), Value::from(LOCAL_CLEAR_KIND)),
            ("status".into(), Value::from("refused")),
            ("reason".into(), Value::from(LOCAL_CLEAR_REFUSED)),
            ("box_epoch".into(), Value::from(self.manifest.epoch.as_str())),
            ("ticket_no".into(), uint(0)),
            ("request_id".into(), Value::from("")),
            ("from_segment".into(), uint(0)),
            ("through_segment".into(), uint(0)),
            ("removed_segments".into(), uint(0)),
            ("chain_seq".into(), uint(self.manifest.chain.seq)),
            ("chain_head".into(), Value::from(self.manifest.chain.head.as_str())),
            ("newest_ms".into(), int(0)),
            ("refusal_count".into(), uint(self.local_clear_pending)),
        ]);
        let admitted = AgentEvent::build(Source::Blackbox, Route::RetainOnly, now_ms, data)
            .and_then(|ev| spool.admit_without_reserve(&[ev], |tx| set_report_mark(tx, rseq)));
        match admitted {
            Ok(_) => {
                self.last_local_clear_report = Some(Instant::now());
                // The spool mark also restores this sequence floor after restart.
                self.manifest.next_report_seq = rseq.saturating_add(1);
                self.local_clear_pending = 0;
                self.refusal_report_error = None;
            }
            Err(e) if is_yield(&e) => {}
            Err(e) => {
                if self.refusal_report_error != Some(e.code()) {
                    tracing::warn!(code = e.code(), "blackbox_local_refusal_report_error");
                    self.refusal_report_error = Some(e.code());
                }
            }
        }
    }

    /// Whether the manager of the latest session stores box records (B-4); set each turn
    /// from what the uplink last recorded.
    pub fn set_peer(&mut self, supported: bool) {
        if self.check_clear_v2_custody().is_err() {
            return;
        }
        self.peer = supported;
    }

    fn take_report_seq(&mut self) -> u64 {
        let n = self.manifest.next_report_seq.max(1);
        self.manifest.next_report_seq = n.saturating_add(1);
        self.manifest_dirty = true;
        n
    }

    fn push_report(&mut self, mut r: Report) {
        r.rseq = self.take_report_seq();
        if self.manifest.unreported.len() >= MAX_UNREPORTED {
            self.manifest.unreported.remove(0);
            self.manifest.stats.reports_dropped = self.manifest.stats.reports_dropped.saturating_add(1);
        }
        self.manifest.unreported.push(r);
        self.manifest_dirty = true;
    }

    fn report_of(&self, kind: &str, status: &str, reason: &str) -> Report {
        Report {
            kind: kind.to_owned(),
            status: status.to_owned(),
            reason: reason.to_owned(),
            chain_seq: self.manifest.chain.seq,
            chain_head: self.manifest.chain.head.clone(),
            ..Report::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_caps(&mut self, max_bytes: Option<u64>, segment_max_bytes: Option<u64>, floor: Option<u64>) {
        self.overrides = Overrides { max_bytes, segment_max_bytes, floor };
    }

    #[cfg(test)]
    pub(crate) fn set_free_space_probe(&mut self, probe: FreeSpaceFn) {
        self.free_space = probe;
    }

    #[cfg(test)]
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    fn active_index(&self) -> Option<usize> {
        self.manifest.segments.iter().rposition(|s| !s.closed)
    }

    /// Seal the open segment when it reached its size or age (rotation).
    fn seal_if_due(&mut self, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let seg_max = self.segment_max_bytes();
        let age_ms = i64::try_from(self.config.segment_max_age_seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
        if let Some(idx) = self.active_index()
            && let Some(seg) = self.manifest.segments.get(idx)
            && seg.bytes > 0
            && (seg.bytes >= seg_max || now_ms.saturating_sub(seg.created_ms) >= age_ms)
        {
            if self.projections.as_ref().is_some_and(|p| p.projection_only_segment == Some(seg.id)) {
                self.seal_projection_segment(idx, now_ms);
            } else {
                self.seal(idx, now_ms)?;
            }
        }
        Ok(())
    }

    fn seal_projection_segment(&mut self, idx: usize, now_ms: i64) {
        // Rotation can be due solely because a projection opened a segment.
        let Some(mut projections) = self.projections.take() else { return };
        let ordinary_dirty = self.manifest_dirty;
        self.manifest_dirty = false;
        match self.seal(idx, now_ms) {
            Ok(()) => projections.dirty = false,
            Err(e) => {
                projections.dirty |= self.manifest_dirty;
                self.manifest_dirty = ordinary_dirty;
                projections.checkpoint_failures = projections.checkpoint_failures.saturating_add(1);
                projections.log("seal", &e);
            }
        }
        self.projections = Some(projections);
    }

    /// Append an entry to the chain.
    fn chain_append(&mut self, kind: &str, id: u64, payload: &str, now_ms: i64) -> String {
        let prev = self.manifest.chain.head.clone();
        let seq = self.manifest.chain.seq.saturating_add(1);
        let head = chain_link(&prev, seq, kind, id, payload);
        self.manifest.chain = ChainState { seq, head: head.clone(), prev };
        if let Some(proof) = &mut self.proof {
            proof.link(kind, id, payload, &self.manifest.chain, now_ms);
        }
        self.manifest_dirty = true;
        head
    }

    /// Seal segment `idx`: hash its verified bytes, chain the hash, write the manifest (D4).
    fn seal(&mut self, idx: usize, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let (path, id, bytes) = {
            let seg = self.manifest.segments.get(idx).ok_or_else(|| reject("blackbox_state"))?;
            if seg.closed {
                return Ok(());
            }
            (self.dir.join(&seg.file), seg.id, seg.bytes)
        };
        let file_sha = hash_prefix(&path, bytes)?;
        let chain = self.chain_append("seal", id, &file_sha, now_ms);
        let mut newest = 0;
        if let Some(seg) = self.manifest.segments.get_mut(idx) {
            seg.closed = true;
            seg.sha256 = Some(file_sha);
            seg.chain = Some(chain);
            newest = seg.max_ms;
            if let Some(proof) = &mut self.proof {
                proof.seal(seg, &self.manifest.chain, &self.manifest.stats, now_ms);
            }
        }
        // E1: the manager keeps each seal's chain value; a clear ticket must name one.
        let mut r = self.report_of(SEAL_KIND, "sealed", "ok");
        r.from_segment = id;
        r.through_segment = id;
        r.newest_ms = newest;
        self.push_report(r);
        self.save_manifest()
    }

    fn create_segment(&mut self, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        // H4: the manifest never lists more than MAX_SEGMENTS (the caller checked).
        if self.manifest.segments.len() >= MAX_SEGMENTS {
            return Err(reject("blackbox_segment_limit"));
        }
        for _ in 0..8 {
            let id = self.manifest.next_segment_id;
            self.manifest.next_segment_id = id.checked_add(1).ok_or_else(|| reject("sequence_overflow"))?;
            let file_name = segment_file_name(id);
            let path = self.dir.join(&file_name);
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(&path);
            let file = match opened {
                Ok(f) => f,
                // H1: never write into a file this box does not list.
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            };
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            drop(file);
            sync_dir(&self.dir)?;
            self.manifest.segments.push(SegmentMeta {
                id,
                file: file_name,
                bytes: 0,
                records: 0,
                min_ms: now_ms,
                max_ms: now_ms,
                created_ms: now_ms,
                sources: Vec::new(),
                closed: false,
                sha256: None,
                chain: None,
            });
            self.manifest_dirty = true;
            if let Some(proof) = &mut self.proof {
                proof.opened_segment(id);
            }
            return Ok(());
        }
        Err(reject("blackbox_segment_collision"))
    }

    /// Remove exactly the sealed segments `from..=through` as one chain entry of `kind`
    /// (`clear`, `local_clear`, `overwrite`), as a transaction (E3): the intent is written and
    /// synced before the first unlink, the files go, the entry and the manifest are written, the
    /// intent is removed. Returns the segments removed.
    #[allow(clippy::too_many_arguments)]
    fn cut(
        &mut self,
        kind: &'static str,
        payload: String,
        ticket_no: u64,
        request_id: String,
        from: u64,
        through: u64,
        now_ms: i64,
    ) -> Result<u64, AgentError> {
        self.check_clear_v2_custody()?;
        // B-3: one cut at a time. An intent left by a failed step is finished first; while it
        // cannot be, no other cut starts.
        if self.intent_outstanding()? {
            self.finish_intent()?;
            if self.intent_outstanding()? {
                return Err(reject("clear_intent_pending"));
            }
        }
        let count = self.manifest.segments.iter().filter(|s| s.closed && (from..=through).contains(&s.id)).count() as u64;
        if count == 0 {
            return Ok(0);
        }
        let through_chain = self.segment_chain(through).unwrap_or_default().to_owned();
        let mut intent = CutIntent {
            id: String::new(),
            kind: kind.to_owned(),
            payload,
            ticket_no,
            request_id,
            from,
            through,
            through_chain,
            count,
        };
        let basis = spud_proto::canonical::to_vec_serialize(&(&intent, now_ms, &self.manifest.chain.head))
            .map_err(|_| reject("blackbox_encode"))?;
        intent.id = hex::encode(Sha256::digest(&basis));
        let bytes = spud_proto::canonical::to_vec_serialize(&intent).map_err(|_| reject("blackbox_encode"))?;
        if bytes.len() as u64 > MAX_INTENT_BYTES {
            return Err(reject("blackbox_intent_too_large"));
        }
        write_private_file_atomic(&self.dir.join(CLEAR_INTENT_FILE), &bytes)?;
        sync_dir(&self.dir)?;
        #[cfg(test)]
        if self.crash_at == Some(CrashAt::Intent) {
            return Err(reject("test_crash"));
        }
        self.apply_intent(&intent, now_ms)
    }

    /// Steps 3 to 5 of a cut; also how an open finishes an intent a crash left (E3).
    fn apply_intent(&mut self, intent: &CutIntent, now_ms: i64) -> Result<u64, AgentError> {
        // The range's sealed segments, as the manifest lists them; after a crash some files are
        // gone already. The open segment is never in a range (it is newer than any sealed one).
        let ids: Vec<u64> = self
            .manifest
            .segments
            .iter()
            .filter(|s| s.closed && (intent.from..=intent.through).contains(&s.id))
            .map(|s| s.id)
            .collect();
        for (i, id) in ids.iter().enumerate() {
            remove_file_if_present(&self.dir.join(segment_file_name(*id)))?;
            #[cfg(test)]
            if i == 0 && self.crash_at == Some(CrashAt::FirstUnlink) {
                return Err(reject("test_crash"));
            }
            let _ = i;
        }
        sync_dir(&self.dir)?;
        #[cfg(test)]
        if self.crash_at == Some(CrashAt::Unlinks) {
            return Err(reject("test_crash"));
        }
        let n = intent.count;
        if self.manifest.last_cut_id.as_deref() != Some(intent.id.as_str()) {
            self.manifest.segments.retain(|s| !(s.closed && (intent.from..=intent.through).contains(&s.id)));
            self.chain_append(&intent.kind, intent.through, &intent.payload, now_ms);
            let st = &mut self.manifest.stats;
            match intent.kind.as_str() {
                "clear" => st.cleared_segments = st.cleared_segments.saturating_add(n),
                "local_clear" => st.local_cleared_segments = st.local_cleared_segments.saturating_add(n),
                _ => st.overwritten_segments = st.overwritten_segments.saturating_add(n),
            }
            st.last_removal = Some(intent.kind.clone());
            st.last_removal_ms = Some(now_ms);
            st.full_since_ms = None;
            st.full_cause = None;
            self.manifest.last_cut_id = Some(intent.id.clone());
            let kind = match intent.kind.as_str() {
                "clear" => CLEAR_RESULT_KIND,
                "local_clear" => LOCAL_CLEAR_KIND,
                _ => "",
            };
            if !kind.is_empty() {
                let mut r = self.report_of(kind, "completed", "ok");
                r.ticket_no = intent.ticket_no;
                r.request_id = intent.request_id.clone();
                r.from_segment = intent.from;
                r.through_segment = intent.through;
                r.removed = n;
                if intent.kind == "clear" {
                    self.manifest.last_clear_ticket = intent.ticket_no;
                    self.manifest.last_clear_digest = Some(intent.payload.clone());
                    self.manifest.last_clear_result = Some(r.clone());
                }
                self.push_report(r);
            }
            #[cfg(test)]
            if self.crash_at == Some(CrashAt::ManifestSave) {
                return Err(reject("test_manifest_save"));
            }
        }
        // B-3: saved on every pass, also when an earlier pass applied the cut in memory and its
        // save failed: the intent never goes before the manifest that records the cut.
        self.save_manifest()?;
        remove_file_if_present(&self.dir.join(CLEAR_INTENT_FILE))?;
        sync_dir(&self.dir)?;
        Ok(n)
    }

    /// At open: finish the intent a crash left, if any (E3), whatever its ticket's lifetime.
    /// An intent that cannot be read is kept, never deleted, and counted (B-3): no cut runs
    /// while it is there, and the box goes on recording.
    fn finish_intent(&mut self) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        if self.custody_latched() && self.intent_outstanding()? {
            return Err(reject("blackbox_clear_legacy_intent"));
        }
        let path = self.dir.join(CLEAR_INTENT_FILE);
        let raw = match read_private_file_bounded(&path, MAX_INTENT_BYTES, ModeRule::OwnerOnly) {
            Ok(raw) => raw,
            Err(spud_store::StoreError::Missing) => return Ok(()),
            Err(_) => return self.intent_unreadable(),
        };
        let Ok(intent) = spud_proto::from_slice::<CutIntent>(&raw, &Limits::with_max_bytes(MAX_INTENT_BYTES as usize))
        else {
            return self.intent_unreadable();
        };
        let now = intent_time(&self.manifest);
        self.apply_intent(&intent, now)?;
        Ok(())
    }

    fn intent_unreadable(&mut self) -> Result<(), AgentError> {
        if !self.intent_stuck {
            self.intent_stuck = true;
            self.manifest.stats.intents_unreadable = self.manifest.stats.intents_unreadable.saturating_add(1);
            self.manifest_dirty = true;
        }
        Ok(())
    }

    /// Whether an accepted cut's intent is still on disk (B-3).
    fn intent_outstanding(&self) -> Result<bool, AgentError> {
        match fs::symlink_metadata(self.dir.join(CLEAR_INTENT_FILE)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Apply a staged clear ticket, if any (D6, E2, E3). `device` is this sensor's identity.
    /// Every outcome is reported on the control lane; a refusal changes nothing.
    pub fn accept_clear(
        &mut self,
        db: &Connection,
        spool: &SpoolSink<'_>,
        device: &DeviceId,
        now_ms: i64,
    ) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        if self.custody_latched() {
            return Ok(());
        }
        let inbox = self.dir.join(INBOX_CLEAR_FILE);
        let Some(raw) = read_inbox(&inbox)? else { return Ok(()) };
        let parsed: Result<BlackboxClearTicket, _> =
            spud_proto::from_slice(&raw, &Limits::with_max_bytes(MAX_INBOX_BYTES as usize));
        let refused = match &parsed {
            Err(_) => Some(("clear_invalid", None)),
            Ok(t) => match self.check_and_clear(t, device, now_ms) {
                Ok(()) => None,
                Err(code) => Some((code, Some(t))),
            },
        };
        if let Some((code, t)) = refused {
            self.manifest.stats.clears_refused = self.manifest.stats.clears_refused.saturating_add(1);
            self.manifest.stats.last_clear_refusal = Some(code.to_owned());
            let mut r = self.report_of(CLEAR_RESULT_KIND, "refused", code);
            if let Some(t) = t {
                r.ticket_no = u64::try_from(t.body.ticket_no).unwrap_or(0);
                r.request_id = t.body.request_id.clone();
                r.from_segment = u64::try_from(t.body.from_segment).unwrap_or(0);
                r.through_segment = u64::try_from(t.body.through_segment).unwrap_or(0);
            }
            self.push_report(r);
        }
        self.save_manifest()?;
        // The pull state mirrors the highest ticket number used, so a lost manifest cannot
        // reopen it.
        if self.pull.last_clear_ticket < self.manifest.last_clear_ticket {
            let mut next = self.pull.clone();
            next.last_clear_ticket = self.manifest.last_clear_ticket;
            save_pull_state(db, &next)?;
            self.pull = next;
        }
        remove_file_if_present(&inbox)?;
        // The supervisor's final report pass runs after pull and ring upkeep.
        // This earlier call still delivers the legacy clear result immediately.
        self.report_critical(spool, now_ms).map(|_| ())
    }

    /// The sensor's checks of a clear ticket (E2), then the clear (E3). A fixed code on refusal.
    fn check_and_clear(&mut self, t: &BlackboxClearTicket, device: &DeviceId, now_ms: i64) -> Result<(), &'static str> {
        let digest = t.digest().map_err(|e| e.code())?;
        if self.manifest.last_clear_digest.as_deref() == Some(digest.as_str()) {
            // A second delivery of an applied ticket only reports the earlier result.
            let mut earlier = self.manifest.last_clear_result.clone().unwrap_or_default();
            earlier.reason = "already_applied".to_owned();
            self.push_report(earlier);
            return Ok(());
        }
        let Some(key) = self.config.clear_key.clone() else { return Err("clear_no_key") };
        t.verify(&key, device, now_ms).map_err(|e| e.code())?;
        if t.body.box_epoch != self.manifest.epoch {
            return Err("clear_epoch");
        }
        let no = u64::try_from(t.body.ticket_no).map_err(|_| "clear_ticket_no")?;
        if no <= self.manifest.last_clear_ticket {
            return Err("clear_replayed");
        }
        let from = u64::try_from(t.body.from_segment).map_err(|_| "clear_bounds")?;
        let through = u64::try_from(t.body.through_segment).map_err(|_| "clear_bounds")?;
        let oldest_sealed = self.manifest.segments.iter().find(|s| s.closed).map(|s| s.id);
        if oldest_sealed != Some(from) {
            return Err("clear_bounds");
        }
        if self.segment_chain(through) != Some(t.body.through_chain.as_str()) {
            return Err("clear_chain_mismatch");
        }
        // A clear and a pull do not overlap: a pull still to read a segment in range refuses it.
        if self.pull.active.as_ref().is_some_and(|a| a.segment_id <= through) {
            return Err("clear_pull_active");
        }
        let request = t.body.request_id.clone();
        self.cut("clear", digest, no, request, from, through, now_ms).map_err(|e| e.code())?;
        Ok(())
    }

    /// Count every removed unsigned request. Any restart loses the unreported
    /// aggregate. The lifetime count becomes durable at a manifest save,
    /// independently of admission to the spool.
    pub(crate) fn refuse_local_clear(&mut self) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        match fs::remove_file(self.dir.join(LOCAL_CLEAR_FILE)) {
            Ok(()) => {
                let stats = &mut self.manifest.stats;
                stats.clears_refused = stats.clears_refused.saturating_add(1);
                if stats.last_clear_refusal.as_deref() != Some(LOCAL_CLEAR_REFUSED) {
                    stats.last_clear_refusal = Some(LOCAL_CLEAR_REFUSED.to_owned());
                }
                self.local_clear_pending = self.local_clear_pending.saturating_add(1);
                self.refusal_manifest_dirty = true;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Exercise the old cut path in tests, including its unfinished intents.
    #[cfg(test)]
    pub fn accept_local_clear(&mut self, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let path = self.dir.join(LOCAL_CLEAR_FILE);
        let Some(raw) = read_inbox(&path)? else { return Ok(()) };
        let req: Option<LocalClearRequest> =
            spud_proto::from_slice(&raw, &Limits::with_max_bytes(MAX_INBOX_BYTES as usize)).ok();
        let from = self.manifest.segments.iter().find(|s| s.closed).map(|s| s.id);
        let outcome = match (req, from) {
            (Some(req), Some(from))
                if self.segment_chain(req.through_segment).is_some()
                    && !self.pull.active.as_ref().is_some_and(|a| a.segment_id <= req.through_segment) =>
            {
                match self.cut("local_clear", "local".to_owned(), 0, String::new(), from, req.through_segment, now_ms) {
                    Ok(_) => None,
                    // B-3: refused and reported while an earlier cut's intent is outstanding.
                    Err(e) if e.code() == "clear_intent_pending" => Some("clear_intent_pending"),
                    Err(e) => return Err(e),
                }
            }
            _ => Some("local_clear_refused"),
        };
        if let Some(code) = outcome {
            let r = self.report_of(LOCAL_CLEAR_KIND, "refused", code);
            self.push_report(r);
            self.save_manifest()?;
        }
        remove_file_if_present(&path)
    }

    /// H1: make the manifest agree with the files present, before anything is written.
    fn reconcile(&mut self) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let mut on_disk = BTreeSet::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            if let Some(id) = name.to_str().and_then(parse_segment_id) {
                on_disk.insert(id);
                if on_disk.len() > MAX_SEGMENTS.saturating_mul(2) {
                    return Err(reject("blackbox_too_many_segments"));
                }
            }
        }
        let listed: BTreeSet<u64> = self.manifest.segments.iter().map(|s| s.id).collect();
        // Listed but gone with no intent to explain it: a loss, written into the chain and
        // reported, never reconciled away (E3).
        let gone: Vec<u64> =
            self.manifest.segments.iter().filter(|s| !on_disk.contains(&s.id)).map(|s| s.id).collect();
        self.manifest.segments.retain(|s| on_disk.contains(&s.id));
        for id in gone {
            self.record_loss(id, "missing");
        }
        // Present but not listed: adopted (a crash after creating a segment, or a lost manifest).
        for id in on_disk.difference(&listed) {
            self.manifest.segments.push(SegmentMeta {
                id: *id,
                file: segment_file_name(*id),
                bytes: 0,
                records: 0,
                min_ms: 0,
                max_ms: 0,
                created_ms: 0,
                sources: Vec::new(),
                closed: false,
                sha256: None,
                chain: None,
            });
        }
        self.manifest.segments.sort_by_key(|s| s.id);
        // In id order, so the chain gets the members written since the manifest was last saved
        // in the order they were written (E4: a crash does not roll the head back).
        let mut i = 0;
        while let Some(mut seg) = self.manifest.segments.get(i).cloned() {
            let adopted = !listed.contains(&seg.id);
            let len = match check_private_file(&self.dir.join(&seg.file), ModeRule::ExactlyOwnerRw) {
                Ok(meta) => meta.len(),
                Err(_) if adopted => {
                    // Not a file this box could have written: left alone, not listed.
                    self.manifest.segments.remove(i);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if adopted {
                self.recover_segment(&mut seg, true)?;
                self.manifest.stats.orphans_adopted = self.manifest.stats.orphans_adopted.saturating_add(1);
            } else if len != seg.bytes {
                if seg.closed || len < seg.bytes {
                    // A sealed segment never changes length; an open one never shrinks.
                    self.manifest.stats.altered_segments = self.manifest.stats.altered_segments.saturating_add(1);
                    self.record_loss(seg.id, "altered");
                    let sealed = (seg.closed, seg.sha256.clone(), seg.chain.clone());
                    seg.bytes = 0;
                    seg.records = 0;
                    self.recover_segment(&mut seg, false)?;
                    (seg.closed, seg.sha256, seg.chain) = sealed;
                } else {
                    self.recover_segment(&mut seg, true)?;
                }
            }
            if let Some(slot) = self.manifest.segments.get_mut(i) {
                *slot = seg;
            }
            // Only the newest segment stays open; an older open one is sealed now.
            let open = self.manifest.segments.get(i).is_some_and(|s| !s.closed && s.bytes > 0);
            if open && i + 1 < self.manifest.segments.len() {
                self.seal(i, 0)?;
            }
            i += 1;
        }
        // An empty open segment is removed rather than kept (E5: no empty segments).
        let empties: Vec<u64> =
            self.manifest.segments.iter().filter(|s| !s.closed && s.bytes == 0).map(|s| s.id).collect();
        self.manifest.segments.retain(|s| !empties.contains(&s.id));
        for id in empties {
            remove_file_if_present(&self.dir.join(segment_file_name(id)))?;
        }
        if let Some(max_id) = on_disk.iter().next_back() {
            self.manifest.next_segment_id = self.manifest.next_segment_id.max(max_id.saturating_add(1));
        }
        self.manifest_dirty = true;
        Ok(())
    }

    fn record_loss(&mut self, id: u64, why: &str) {
        let st = &mut self.manifest.stats;
        if why == "missing" {
            st.vanished_segments = st.vanished_segments.saturating_add(1);
        }
        st.lost_segments = st.lost_segments.saturating_add(1);
        self.chain_append("loss", id, why, 0);
        let mut r = self.report_of(LOSS_KIND, "loss", why);
        r.from_segment = id;
        r.through_segment = id;
        self.push_report(r);
    }

    /// Scan `seg` from its verified end, member by member; cut a torn tail (H1). With `chain`,
    /// each whole member found is a `member` chain entry, as when it was written (E4).
    fn recover_segment(&mut self, seg: &mut SegmentMeta, chain: bool) -> Result<(), AgentError> {
        let path = self.dir.join(&seg.file);
        let file = open_checked(&path, true)?;
        let len = file.metadata()?.len();
        (&file).seek(SeekFrom::Start(seg.bytes))?;
        let mut reader = Counting { inner: BufReader::with_capacity(64 * 1024, &file), pos: seg.bytes };
        let mut sources: BTreeSet<String> = seg.sources.iter().cloned().collect();
        let mut members = Vec::new();
        loop {
            let start = reader.pos;
            let mut records = 0u64;
            let (mut lo, mut hi) = (i64::MAX, i64::MIN);
            let mut found = BTreeSet::new();
            let outcome = decode_member(&mut reader, 0, |_, line| {
                if let Ok(rec) = parse_event_line(line) {
                    records = records.saturating_add(1);
                    lo = lo.min(rec.observed_ms);
                    hi = hi.max(rec.observed_ms);
                    found.insert(rec.source);
                }
                Step::Continue
            });
            match outcome {
                Member::End => break,
                Member::Torn => {
                    reader.pos = start;
                    break;
                }
                Member::Done | Member::Stopped(_) => {
                    members.push((start, reader.pos));
                    if records > 0 {
                        if seg.records == 0 {
                            seg.min_ms = lo;
                            seg.max_ms = hi;
                        } else {
                            seg.min_ms = seg.min_ms.min(lo);
                            seg.max_ms = seg.max_ms.max(hi);
                        }
                        seg.records = seg.records.saturating_add(records);
                        sources.extend(found);
                    }
                }
            }
        }
        seg.bytes = reader.pos;
        seg.sources = sources.into_iter().collect();
        if seg.created_ms == 0 {
            seg.created_ms = seg.min_ms;
        }
        drop(reader);
        if len > seg.bytes {
            file.set_len(seg.bytes)?;
            file.sync_data()?;
            self.manifest.stats.torn_tails = self.manifest.stats.torn_tails.saturating_add(1);
        }
        if chain {
            for (start, end) in members {
                let sha = hash_range(&file, start, end.saturating_sub(start))?;
                self.chain_append("member", seg.id, &sha, 0);
            }
        }
        Ok(())
    }

    fn save_manifest(&mut self) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let bytes = encode_manifest(&mut self.manifest)?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(reject("blackbox_manifest_too_large"));
        }
        write_private_file_atomic(&self.dir.join(MANIFEST_FILE), &bytes)?;
        #[cfg(test)]
        {
            self.manifest_writes += 1;
        }
        self.manifest_len = bytes.len() as u64;
        if let Some(proof) = &mut self.proof {
            proof.manifest_saved(&self.manifest.chain);
        }
        self.manifest_dirty = false;
        self.refusal_manifest_dirty = false;
        if let Some(p) = &mut self.projections {
            p.dirty = false;
        }
        Ok(())
    }

    // ---- pulls ----

    /// Consume `<state_dir>/blackbox/inbox-pull.json` if present, enforcing local policy
    /// ceilings (`allow_pull`, window, record/byte limits, allowed sources, rate limit). A
    /// refusal is admitted to the spool in the same transaction that records it.
    pub fn accept_inbox(&mut self, db: &Connection, spool: &SpoolSink<'_>, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        if !self.peer {
            // B-4: a request waits until a manager that stores box records is back.
            return Ok(());
        }
        let inbox = self.dir.join(INBOX_PULL_FILE);
        let Some(raw) = read_inbox(&inbox)? else { return Ok(()) };
        let req: BlackboxPullRequest =
            match spud_proto::from_slice(&raw, &Limits::with_max_bytes(MAX_INBOX_BYTES as usize)) {
                Ok(r) => r,
                Err(_) => {
                    remove_file_if_present(&inbox)?;
                    return Err(reject("pull_inbox_invalid"));
                }
            };
        if req.validate().is_err() {
            remove_file_if_present(&inbox)?;
            return Err(reject("pull_inbox_invalid"));
        }
        if self.is_pull_known(&req.pull_id) {
            remove_file_if_present(&inbox)?;
            return Ok(());
        }
        let mut next = self.pull.clone();
        // A stamp ahead of the clock (the wall clock was set ahead when the pull ran, and has
        // been stepped back since) counts as a pull taken now: it holds the rate limit for one
        // hour more, not until the clock reaches the old stamp (which held every pull back).
        next.recent_pull_timestamps_ms = next
            .recent_pull_timestamps_ms
            .iter()
            .map(|t| (*t).min(now_ms))
            .filter(|t| now_ms.saturating_sub(*t) < 3_600_000)
            .collect();
        if let Some(reason) = self.refusal(&req, now_ms) {
            next.refused = next.refused.saturating_add(1);
            record_completed_id(&mut next, &req.pull_id);
            let result_no = next.completed.saturating_add(next.refused);
            let ev =
                pull_result_event(&req, 0, result_no, "refused", reason, None, &Coverage::default(), false, now_ms)?;
            match spool.admit_checkpoint(&[ev], |tx| save_pull_state(tx, &next)) {
                Ok(_) => self.pull = next,
                Err(e) if is_yield(&e) => return Ok(()),
                Err(e) => return Err(e),
            }
            remove_file_if_present(&inbox)?;
            return Ok(());
        }
        next.runs = next.runs.saturating_add(1);
        next.recent_pull_timestamps_ms.push(now_ms);
        let first = self.next_matching_segment(&req, 0).map_or(0, |s| s.id);
        next.active = Some(ActivePull {
            request: req,
            run: next.runs,
            segment_id: first,
            member_offset: 0,
            line_in_member: 0,
            shipped_records: 0,
            shipped_bytes: 0,
            truncated: false,
            started_ms: now_ms,
            coverage: Coverage::default(),
        });
        save_pull_state(db, &next)?;
        self.pull = next;
        remove_file_if_present(&inbox)?;
        Ok(())
    }

    /// Stage the active pull's next copies into `spool`, within this turn's bounds (H4). The
    /// saved pull is checked against the settings in force first (B2).
    pub fn step_pull(&mut self, db: &Connection, spool: &SpoolSink<'_>, now_ms: i64) -> Result<(), AgentError> {
        self.check_clear_v2_custody()?;
        let Some(mut cur) = self.pull.active.clone() else { return Ok(()) };
        if !self.peer {
            // B-4: the pull pauses; nothing of the box goes to a manager that does not store it.
            return Ok(());
        }
        if let Some(reason) = self.request_refusal(&cur.request) {
            return self.finish_pull(spool, cur, "refused", reason_changed(reason), now_ms);
        }
        // H5: at the manager's expiry the pull ends, with what it shipped: tracked to its end,
        // never left running for a manager that no longer waits.
        if cur.request.expires_ms > 0 && now_ms >= cur.request.expires_ms {
            return self.finish_pull(spool, cur, "refused", "pull_expired", now_ms);
        }
        self.flush_ordinary(now_ms)?;
        let started = Instant::now();
        let cap = self.config.stage_records_per_turn;
        let (mut staged, mut examined, mut decoded) = (0usize, 0u64, 0u64);
        let mut saved = cur.clone();
        loop {
            if staged >= cap
                || examined >= PULL_EXAMINE_PER_TURN
                || decoded >= PULL_DECODE_BYTES_PER_TURN
                || started.elapsed().as_millis() >= PULL_WALL_MS_PER_TURN
            {
                break;
            }
            let Some(meta) = self.next_matching_segment(&cur.request, cur.segment_id).cloned() else {
                return self.finish_pull(spool, cur, "completed", "", now_ms);
            };
            if meta.id != cur.segment_id {
                cur.segment_id = meta.id;
                cur.member_offset = 0;
                cur.line_in_member = 0;
            }
            if cur.member_offset >= meta.bytes {
                cur.segment_id = meta.id.saturating_add(1);
                cur.member_offset = 0;
                cur.line_in_member = 0;
                continue;
            }
            let file = match open_checked(&self.dir.join(&meta.file), false) {
                Ok(f) => f,
                Err(_) => {
                    cur.coverage.missing_segments = cur.coverage.missing_segments.saturating_add(1);
                    cur.segment_id = meta.id.saturating_add(1);
                    cur.member_offset = 0;
                    cur.line_in_member = 0;
                    continue;
                }
            };
            (&file).seek(SeekFrom::Start(cur.member_offset))?;
            let limited = (&file).take(meta.bytes.saturating_sub(cur.member_offset));
            let mut reader = Counting { inner: BufReader::with_capacity(32 * 1024, limited), pos: cur.member_offset };
            let room = PULL_BATCH.min(cap.saturating_sub(staged));
            let mut batch: Vec<AgentEvent> = Vec::new();
            let mut batch_bytes = 0u64;
            let mut hit_cap = false;
            let req = cur.request.clone();
            let run = cur.run;
            let (base_records, base_bytes) = (cur.shipped_records, cur.shipped_bytes);
            let mut coverage = cur.coverage.clone();
            let (segment, member) = (meta.id, cur.member_offset);
            let outcome = decode_member(&mut reader, cur.line_in_member, |idx, line| {
                examined = examined.saturating_add(1);
                decoded = decoded.saturating_add(line.len() as u64 + 1);
                match build_copy(line, At { segment, member, line: idx }, &req, run, now_ms) {
                    Copy::Built(ev, verified) => {
                        let len = ev.encoded().len() as u64;
                        let records = base_records.saturating_add(batch.len() as u64).saturating_add(1);
                        let bytes = base_bytes.saturating_add(batch_bytes).saturating_add(len);
                        if records > req.max_records as u64 || bytes > req.max_bytes as u64 {
                            hit_cap = true;
                            return Step::StopBefore;
                        }
                        if !verified {
                            coverage.unverified = coverage.unverified.saturating_add(1);
                        }
                        batch_bytes = batch_bytes.saturating_add(len);
                        batch.push(ev);
                    }
                    Copy::Unfit => coverage.skipped = coverage.skipped.saturating_add(1),
                    Copy::Unreadable => coverage.decode_errors = coverage.decode_errors.saturating_add(1),
                    Copy::NoMatch => {}
                }
                if batch.len() >= room
                    || examined >= PULL_EXAMINE_PER_TURN
                    || decoded >= PULL_DECODE_BYTES_PER_TURN
                    || started.elapsed().as_millis() >= PULL_WALL_MS_PER_TURN
                {
                    return Step::StopAfter;
                }
                Step::Continue
            });
            let mut next = cur.clone();
            next.coverage = coverage;
            match outcome {
                Member::End => {
                    next.segment_id = meta.id.saturating_add(1);
                    next.member_offset = 0;
                    next.line_in_member = 0;
                }
                Member::Done => {
                    next.member_offset = reader.pos;
                    next.line_in_member = 0;
                }
                Member::Stopped(line) => next.line_in_member = line,
                Member::Torn => {
                    next.coverage.decode_errors = next.coverage.decode_errors.saturating_add(1);
                    next.segment_id = meta.id.saturating_add(1);
                    next.member_offset = 0;
                    next.line_in_member = 0;
                }
            }
            next.shipped_records = next.shipped_records.saturating_add(batch.len() as u64);
            next.shipped_bytes = next.shipped_bytes.saturating_add(batch_bytes);
            if hit_cap {
                next.truncated = true;
            }
            if !batch.is_empty() {
                let mut state = self.pull.clone();
                state.active = Some(next.clone());
                let limits = spool.limits();
                match spool.admit_checkpoint(&batch, |tx| {
                    // S8: the gate is checked inside the admission, with these copies counted.
                    if crate::spool::data_fill_percent(tx, &limits)? >= PULL_SPOOL_GATE_PERCENT {
                        return Err(reject("pull_spool_gate"));
                    }
                    save_pull_state(tx, &state)
                }) {
                    Ok(_) => {
                        staged = staged.saturating_add(batch.len());
                        self.pull = state;
                        saved = next.clone();
                    }
                    Err(e) if is_yield(&e) => break,
                    Err(e) => return Err(e),
                }
            }
            cur = next;
            if cur.truncated {
                return self.finish_pull(spool, cur, "completed", "", now_ms);
            }
        }
        // Progress past records that matched nothing is kept too.
        if cur != saved && self.pull.active.as_ref() != Some(&cur) {
            let mut state = self.pull.clone();
            state.active = Some(cur);
            save_pull_state(db, &state)?;
            self.pull = state;
        }
        Ok(())
    }

    /// End the active pull with its result record, in one transaction with the state.
    fn finish_pull(
        &mut self,
        spool: &SpoolSink<'_>,
        cur: ActivePull,
        status: &'static str,
        reason: &'static str,
        now_ms: i64,
    ) -> Result<(), AgentError> {
        let window_open = cur.request.to_ms > now_ms;
        let oldest = self.manifest.segments.iter().filter(|s| s.records > 0).map(|s| s.min_ms).min();
        // S10: data from the window may already have been cleared (by a ticket, locally or by
        // an overwrite); the result says so rather than presenting the copy as complete.
        let removed = self.summary().removed() > 0;
        let aged_out = removed && oldest.is_none_or(|o| o > cur.request.from_ms);
        let reason = if !reason.is_empty() {
            reason
        } else if cur.truncated {
            "truncated"
        } else if window_open
            || aged_out
            || cur.coverage.decode_errors > 0
            || cur.coverage.missing_segments > 0
            || cur.coverage.skipped > 0
            || cur.coverage.unverified > 0
        {
            "partial"
        } else {
            "ok"
        };
        let result_no = self.pull.completed.saturating_add(self.pull.refused).saturating_add(1);
        let ev = pull_result_event(
            &cur.request,
            cur.run,
            result_no,
            status,
            reason,
            Some((cur.shipped_records, cur.shipped_bytes, cur.truncated)),
            &cur.coverage,
            window_open || aged_out,
            now_ms,
        )
        .and_then(|ev| add_flags(ev, window_open, aged_out))?;
        let mut next = self.pull.clone();
        next.active = None;
        record_completed_id(&mut next, &cur.request.pull_id);
        if status == "completed" {
            next.completed = next.completed.saturating_add(1);
        } else {
            next.refused = next.refused.saturating_add(1);
        }
        match spool.admit_checkpoint(&[ev], |tx| save_pull_state(tx, &next)) {
            Ok(_) => {
                self.pull = next;
                Ok(())
            }
            Err(e) if is_yield(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn is_pull_known(&self, pull_id: &str) -> bool {
        self.pull.active.as_ref().is_some_and(|a| a.request.pull_id == pull_id)
            || self.pull.completed_pull_ids.iter().any(|id| id == pull_id)
    }

    /// Why a request does not fit the settings in force (B2: also asked of saved work).
    fn request_refusal(&self, req: &BlackboxPullRequest) -> Option<&'static str> {
        if !self.config.enabled || !self.config.allow_pull {
            return Some("pull_disabled");
        }
        let max_win_ms = i64::try_from(self.config.max_pull_window_seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
        if req.to_ms.saturating_sub(req.from_ms) > max_win_ms {
            return Some("pull_window_exceeded");
        }
        if !req.sources.iter().all(|s| self.config.allowed_pull_sources.contains(s)) {
            return Some("pull_source_refused");
        }
        if req.max_records > i64::from(self.config.max_pull_records) {
            return Some("pull_records_exceeded");
        }
        if req.max_bytes > i64::try_from(self.config.max_pull_bytes).unwrap_or(i64::MAX) {
            return Some("pull_bytes_exceeded");
        }
        None
    }

    fn refusal(&self, req: &BlackboxPullRequest, now_ms: i64) -> Option<&'static str> {
        if let Some(r) = self.request_refusal(req) {
            return Some(r);
        }
        // H5: the manager stopped waiting for it.
        if req.expires_ms > 0 && now_ms >= req.expires_ms {
            return Some("pull_expired");
        }
        if self.pull.active.is_some() {
            return Some("pull_busy");
        }
        let recent =
            self.pull.recent_pull_timestamps_ms.iter().filter(|t| now_ms.saturating_sub(**t) < 3_600_000).count();
        if recent >= usize::try_from(self.config.max_pulls_per_hour).unwrap_or(0) {
            return Some("pull_rate_limited");
        }
        None
    }

    fn next_matching_segment(&self, req: &BlackboxPullRequest, from_id: u64) -> Option<&SegmentMeta> {
        self.manifest.segments.iter().find(|s| {
            s.id >= from_id
                && s.records > 0
                && s.max_ms >= req.from_ms
                && s.min_ms <= req.to_ms
                && s.sources.iter().any(|src| req.sources.contains(src))
        })
    }
}

/// The heartbeat block of a summary (D4, D6, E4, E5, E6), under 200 bytes:
/// `e` box epoch, `q` chain sequence, `h` chain head (first [`HEARTBEAT_HEX`] hex), `t` time of
/// the last committed record, `mb`/`cap` bytes used and the cap (MiB, rounded up), `sg`/`sl`
/// segment count and its limit, `f` first segment id, `st` state, `c` the cause of a full
/// state (`bytes` or `segments`; only when full) and `m` the `on_full` mode (`keep`, or
/// `over` for `overwrite_oldest`).
pub fn heartbeat_value(s: &BlackboxSummary) -> Value {
    let mib = |b: u64| uint(b.div_ceil(1024 * 1024));
    let mut m = Map::from([
        ("e".into(), Value::from(s.epoch.as_str())),
        ("q".into(), uint(s.chain.seq)),
        ("h".into(), Value::from(s.chain.head.get(..HEARTBEAT_HEX).unwrap_or(""))),
        ("t".into(), s.newest_ms.map_or(Value::Null, int)),
        ("mb".into(), mib(s.bytes)),
        ("cap".into(), mib(s.max_bytes)),
        ("sg".into(), uint(s.segments)),
        ("sl".into(), uint(s.segment_limit)),
        ("f".into(), s.first_segment.map_or(Value::Null, uint)),
        ("st".into(), Value::from(s.state)),
        ("m".into(), Value::from(if s.on_full == OnFull::OverwriteOldest { "over" } else { "keep" })),
    ]);
    if s.state == STATE_FULL_WAITING
        && let Some(c) = &s.cause
    {
        m.insert("c".into(), Value::from(c.as_str()));
    }
    Value::Object(m)
}

fn reason_changed(_why: &'static str) -> &'static str {
    "policy_changed"
}

fn is_yield(e: &AgentError) -> bool {
    matches!(e.code(), "queue_full" | "pull_spool_gate")
}

fn record_completed_id(state: &mut PullState, pull_id: &str) {
    if state.completed_pull_ids.len() >= COMPLETED_PULL_HISTORY {
        state.completed_pull_ids.pop_front();
    }
    state.completed_pull_ids.push_back(pull_id.to_owned());
}

fn ensure_pull_table(db: &Connection) -> Result<(), AgentError> {
    // New boxes start clean. The absent marker on an existing box schema lets the
    // spool conservatively withdraw rows from builds that predate the marker.
    db.execute(
        "INSERT OR IGNORE INTO sequences(name,value)
         SELECT 'blackbox_spool_dirty',0 WHERE NOT EXISTS
             (SELECT 1 FROM sqlite_master WHERE type='table' AND name='blackbox_peer')",
        [],
    )?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS blackbox_pull(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS blackbox_report_mark(id INTEGER PRIMARY KEY CHECK(id=1), rseq INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS blackbox_peer(id INTEGER PRIMARY KEY CHECK(id=1), supported INTEGER NOT NULL);",
    )?;
    Ok(())
}

/// The number of the last box report admitted to the spool (B-1), 0 for none.
fn report_mark(db: &Connection) -> Result<u64, AgentError> {
    let n: Option<i64> = db.query_row("SELECT rseq FROM blackbox_report_mark WHERE id=1", [], |r| r.get(0)).optional()?;
    Ok(n.map_or(0, |n| u64::try_from(n).unwrap_or(0)))
}

/// Raise the report mark, inside the admission's own transaction (B-1).
fn set_report_mark(tx: &Connection, rseq: u64) -> Result<(), AgentError> {
    tx.execute(
        "INSERT INTO blackbox_report_mark(id, rseq) VALUES(1, ?1) ON CONFLICT(id) DO UPDATE SET rseq=max(rseq, excluded.rseq)",
        [i64::try_from(rseq).map_err(|_| reject("blackbox_report_seq"))?],
    )?;
    Ok(())
}

/// Whether the manager of the latest session stated that it stores box records (B-4). False
/// until a manager says so; false again as soon as one does not.
pub fn peer_supported(db: &Connection) -> Result<bool, AgentError> {
    let v: Option<i64> = match db.query_row("SELECT supported FROM blackbox_peer WHERE id=1", [], |r| r.get(0)) {
        Ok(v) => Some(v),
        Err(spud_store::rusqlite::Error::QueryReturnedNoRows) => None,
        // No table: no box was ever opened in this state.
        Err(spud_store::rusqlite::Error::SqliteFailure(_, Some(m))) if m.starts_with("no such table") => None,
        Err(e) => return Err(e.into()),
    };
    Ok(v == Some(1))
}

/// Record what this session's manager said about box records (B-4). Only for an enabled box.
pub fn set_peer_supported(db: &Connection, supported: bool) -> Result<(), AgentError> {
    if peer_supported(db)? == supported && report_table_exists(db)? {
        return Ok(());
    }
    ensure_pull_table(db)?;
    db.execute(
        "INSERT INTO blackbox_peer(id, supported) VALUES(1, ?1) ON CONFLICT(id) DO UPDATE SET supported=excluded.supported",
        [i64::from(supported)],
    )?;
    Ok(())
}

fn report_table_exists(db: &Connection) -> Result<bool, AgentError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='blackbox_peer')",
        [],
        |r| r.get(0),
    )?)
}

fn load_pull_state(db: &Connection) -> Result<PullState, AgentError> {
    let body: Option<Vec<u8>> =
        db.query_row("SELECT body FROM blackbox_pull WHERE id=1", [], |r| r.get(0)).optional()?;
    let Some(body) = body else { return Ok(PullState::default()) };
    let state: PullState = spud_proto::from_slice(&body, &Limits::with_max_bytes(MAX_PULL_STATE_BYTES))
        .map_err(|_| reject("blackbox_pull_state_corrupt"))?;
    if let Some(active) = &state.active {
        active.request.validate().map_err(|e| reject(e.code()))?;
    }
    Ok(state)
}

fn save_pull_state(db: &Connection, state: &PullState) -> Result<(), AgentError> {
    let bytes = spud_proto::canonical::to_vec_serialize(state).map_err(|_| reject("blackbox_encode"))?;
    if bytes.len() > MAX_PULL_STATE_BYTES {
        return Err(reject("blackbox_pull_state_too_large"));
    }
    db.execute(
        "INSERT INTO blackbox_pull(id,body) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
        [bytes],
    )?;
    Ok(())
}

fn segment_file_name(id: u64) -> String {
    format!("seg-{id:020}.ndjson.gz")
}

fn parse_segment_id(name: &str) -> Option<u64> {
    let mid = name.strip_prefix("seg-")?.strip_suffix(".ndjson.gz")?;
    if mid.len() != 20 || !mid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    mid.parse().ok()
}

fn any_segment_file(dir: &Path) -> Result<bool, AgentError> {
    for entry in fs::read_dir(dir)? {
        if entry?.file_name().to_str().and_then(parse_segment_id).is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn remove_file_if_present(path: &Path) -> Result<(), AgentError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn cleanup_tmp_files(dir: &Path) -> Result<(), AgentError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let text = name.to_string_lossy();
        if text.starts_with('.') && text.contains(".tmp-") {
            let _ = remove_file_if_present(&entry.path());
        }
    }
    Ok(())
}

/// Open a segment without following links and check the opened descriptor (S11): a regular,
/// owner-only file of this user with one link.
fn open_checked(path: &Path, write: bool) -> Result<File, AgentError> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    check_private_meta(&meta, if write { ModeRule::ExactlyOwnerRw } else { ModeRule::OwnerOnly })?;
    Ok(file)
}

fn load_manifest(dir: &Path) -> Result<Option<Manifest>, AgentError> {
    let path = dir.join(MANIFEST_FILE);
    match read_private_file_bounded(&path, MAX_MANIFEST_BYTES, ModeRule::OwnerOnly) {
        Ok(bytes) => decode_manifest(&bytes).map(Some),
        Err(spud_store::StoreError::Missing) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The canonical bytes of `m`, the same `canonical::to_vec_serialize` gives, encoding one
/// segment at a time: a segment as a value tree is several times its text, and a box keeps up
/// to [`MAX_SEGMENTS`] of them, so the whole tree at every save grew with the box's age.
fn encode_manifest(m: &mut Manifest) -> Result<Vec<u8>, AgentError> {
    use spud_proto::canonical::{to_vec_serialize, write_string, write_value};
    let encode = |_| reject("blackbox_encode");
    let segments = std::mem::take(&mut m.segments);
    let rest = spud_proto::to_value(&*m);
    m.segments = segments;
    let rest = rest.map_err(encode)?;
    let fields = rest.as_object().ok_or_else(|| reject("blackbox_encode"))?;
    let mut out = Vec::new();
    for (key, value) in fields {
        out.push(if out.is_empty() { b'{' } else { b',' });
        write_string(key, &mut out);
        out.push(b':');
        if key == "segments" {
            out.push(b'[');
            for (i, segment) in m.segments.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(&to_vec_serialize(segment).map_err(encode)?);
            }
            out.push(b']');
        } else {
            write_value(value, &mut out);
        }
    }
    out.push(b'}');
    Ok(out)
}

fn decode_manifest(bytes: &[u8]) -> Result<Manifest, AgentError> {
    let m: Manifest = spud_proto::from_slice(bytes, &Limits::with_max_bytes(MAX_MANIFEST_BYTES as usize))
        .map_err(|_| reject("blackbox_manifest_corrupt"))?;
    // S11: a listed file name must be the canonical name of its id.
    if m.schema != MANIFEST_SCHEMA
        || m.next_segment_id < 1
        || m.segments.len() > MAX_SEGMENTS.saturating_mul(2)
        || m.unreported.len() > MAX_UNREPORTED
        || m.epoch.len() != 16
        || m.segments.iter().any(|s| s.file != segment_file_name(s.id))
        || m.clear_v2_result.as_ref().is_some_and(|report| !report.valid(&m))
    {
        return Err(reject("blackbox_manifest_corrupt"));
    }
    Ok(m)
}

fn hash_prefix(path: &Path, bytes: u64) -> Result<String, AgentError> {
    hash_range(&open_checked(path, false)?, 0, bytes)
}

fn hash_range(file: &File, start: u64, len: u64) -> Result<String, AgentError> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(start))?;
    let mut reader = reader.take(len);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    Ok(hex::encode(hasher.finalize()))
}

/// One chain entry (E4): `sha256(domain, previous head, sequence, kind, segment id, payload)`,
/// each variable part length-prefixed. The payload of a `member` entry is the member's sha256;
/// of a `seal`, the segment's sha256; of a `clear`, the ticket's digest; of a `loss`, why.
pub fn chain_link(prev_hex: &str, seq: u64, kind: &str, id: u64, payload: &str) -> String {
    let mut h = Sha256::new();
    h.update(CHAIN_DOMAIN);
    h.update((prev_hex.len() as u64).to_be_bytes());
    h.update(prev_hex.as_bytes());
    h.update(seq.to_be_bytes());
    h.update((kind.len() as u64).to_be_bytes());
    h.update(kind.as_bytes());
    h.update(id.to_be_bytes());
    h.update((payload.len() as u64).to_be_bytes());
    h.update(payload.as_bytes());
    hex::encode(h.finalize())
}

/// A fresh box epoch: 16 hex of random bits (E2).
fn new_epoch() -> String {
    let id = uuid::Uuid::new_v4();
    hex::encode(Sha256::digest(id.as_bytes())).get(..16).unwrap_or_default().to_owned()
}

/// The time an open uses for finishing a crashed cut: the newest record the box holds.
fn intent_time(m: &Manifest) -> i64 {
    m.segments.iter().map(|s| s.max_ms).max().unwrap_or(0)
}

/// Read a staged request file (owner-only, bounded), or `None` when there is none.
fn read_inbox(path: &Path) -> Result<Option<Vec<u8>>, AgentError> {
    match read_private_file_bounded(path, MAX_INBOX_BYTES, ModeRule::OwnerOnly) {
        Ok(raw) => Ok(Some(raw)),
        Err(spud_store::StoreError::Missing) => Ok(None),
        Err(_) => {
            // Not a private file of this user: refused and removed, never followed.
            remove_file_if_present(path)?;
            Err(reject("blackbox_inbox_unsafe"))
        }
    }
}

fn encode_member(lines: &[u8]) -> Result<Vec<u8>, AgentError> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(lines.len() / 4), Compression::default());
    encoder.write_all(lines)?;
    Ok(encoder.finish()?)
}

/// A reader that counts the compressed bytes consumed, so a member's end is known.
struct Counting<R> {
    inner: R,
    pos: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Counting<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.inner.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt as u64);
        self.inner.consume(amt);
    }
}

enum Step {
    Continue,
    /// Stop; this line was taken.
    StopAfter,
    /// Stop; this line was not taken and is read again next time.
    StopBefore,
}

enum Member {
    /// Nothing more in the segment.
    End,
    /// One whole member read; the reader stands at its end.
    Done,
    /// Stopped inside the member; the next line to read.
    Stopped(u64),
    /// Not a whole member (torn, corrupt or oversized).
    Torn,
}

/// Read one gzip member line by line, skipping the first `skip` lines. The member's own
/// decompressed size is bounded ([`MAX_MEMBER_RAW`]).
fn decode_member<R: BufRead>(src: &mut Counting<R>, skip: u64, mut f: impl FnMut(u64, &[u8]) -> Step) -> Member {
    match src.fill_buf() {
        Ok([]) => return Member::End,
        Ok(_) => {}
        Err(_) => return Member::Torn,
    }
    let decoder = GzDecoder::new(&mut *src).take(MAX_MEMBER_RAW.saturating_add(1));
    let mut lines = BufReader::with_capacity(16 * 1024, decoder);
    let mut line = Vec::with_capacity(1024);
    let mut idx = 0u64;
    let mut raw = 0u64;
    loop {
        line.clear();
        match next_line(&mut lines, MAX_LINE_BYTES, &mut line) {
            Ok(None) => break,
            Ok(Some(n)) => {
                raw = raw.saturating_add(n);
                if raw > MAX_MEMBER_RAW {
                    return Member::Torn;
                }
                if idx >= skip && n as usize <= MAX_LINE_BYTES + 1 {
                    match f(idx, &line) {
                        Step::Continue => {}
                        Step::StopAfter => return Member::Stopped(idx.saturating_add(1)),
                        Step::StopBefore => return Member::Stopped(idx),
                    }
                }
                idx = idx.saturating_add(1);
            }
            Err(_) => return Member::Torn,
        }
    }
    if raw > MAX_MEMBER_RAW { Member::Torn } else { Member::Done }
}

/// One `\n`-terminated line (kept only while at most `max` bytes; a longer one is returned
/// empty). Returns the bytes the line took, `None` at a clean end, and an error for a stream
/// that is not whole.
fn next_line<R: BufRead>(reader: &mut R, max: usize, out: &mut Vec<u8>) -> std::io::Result<Option<u64>> {
    let mut taken = 0u64;
    let mut oversized = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(if taken == 0 { None } else { Some(taken) });
        }
        let (chunk, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(pos) => (buf.get(..pos).unwrap_or_default(), Some(pos + 1)),
            None => (buf, None),
        };
        if !oversized {
            if out.len().saturating_add(chunk.len()) <= max {
                out.extend_from_slice(chunk);
            } else {
                out.clear();
                oversized = true;
            }
        }
        let used = done.unwrap_or(buf.len());
        reader.consume(used);
        taken = taken.saturating_add(used as u64);
        if done.is_some() {
            return Ok(Some(taken));
        }
    }
}

struct LineRecord {
    observed_ms: i64,
    source: String,
    event_id: String,
    route: String,
    data: Map,
}

fn parse_event_line(line: &[u8]) -> Result<LineRecord, AgentError> {
    let limits = Limits::with_max_bytes(MAX_EVENT_BYTES).max_depth(spud_proto::canonical::v2::MAX_DEPTH);
    let val = spud_proto::strict::parse(line, &limits).map_err(|_| reject("blackbox_line"))?;
    let obj = val.as_object().ok_or_else(|| reject("blackbox_line"))?;
    if obj.get("schema").and_then(Value::as_str) != Some(EVENT_SCHEMA) {
        return Err(reject("blackbox_line"));
    }
    let text = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| reject("blackbox_line"));
    Ok(LineRecord {
        observed_ms: obj.get("observed_ms").and_then(Value::as_i64).ok_or_else(|| reject("blackbox_line"))?,
        source: text("source")?,
        event_id: text("event_id")?,
        route: text("route")?,
        data: obj.get("data").and_then(Value::as_object).cloned().ok_or_else(|| reject("blackbox_line"))?,
    })
}

enum Copy {
    /// A copy, and whether the original's event id matches its content.
    Built(AgentEvent, bool),
    /// It matched but its copy would not fit the gateway's record shape.
    Unfit,
    Unreadable,
    NoMatch,
}

/// The gateway's strict record shape (`spudd::projection`), checked before a copy is spooled,
/// so a copy can never be the record that stops the line.
fn gateway_shape_ok(ev: &AgentEvent) -> bool {
    let limits = Limits {
        max_bytes: 16 * 1024,
        max_depth: 12,
        max_string_bytes: 8192,
        max_container_items: 256,
        max_total_values: 2048,
        allow_floats: false,
    };
    ev.encoded().len() <= 16 * 1024
        && spud_proto::strict::parse(ev.encoded(), &limits).is_ok()
        && crate::spool::wire_record_fits(ev)
}

/// B1: a pulled record goes up as a new record of source `pull`, with the original inside.
/// Where a copied line was in the box: segment, member offset and line in the member. Two
/// copies of equal records in one pull differ by it (B1), so neither is lost as a duplicate.
#[derive(Clone, Copy)]
struct At {
    segment: u64,
    member: u64,
    line: u64,
}

fn build_copy(line: &[u8], at: At, req: &BlackboxPullRequest, run: u64, now_ms: i64) -> Copy {
    let Ok(rec) = parse_event_line(line) else { return Copy::Unreadable };
    if rec.observed_ms < req.from_ms || rec.observed_ms > req.to_ms || !req.sources.contains(&rec.source) {
        return Copy::NoMatch;
    }
    let verified = {
        let basis = Map::from([
            ("data".into(), Value::Object(rec.data.clone())),
            ("schema".into(), Value::from(EVENT_SCHEMA)),
            ("source".into(), Value::from(rec.source.as_str())),
        ]);
        spud_proto::types::EventId::from_digest(&spud_proto::digest::digest_map(&basis)).as_str() == rec.event_id
    };
    let data = Map::from([
        ("kind".into(), Value::from(PULL_COPY_KIND)),
        ("pull_id".into(), Value::from(req.pull_id.as_str())),
        ("case_id".into(), Value::from(req.case_id.as_str())),
        ("run".into(), uint(run)),
        ("at".into(), Value::Array(vec![uint(at.segment), uint(at.member), uint(at.line)])),
        ("original_event_id".into(), Value::from(rec.event_id.as_str())),
        ("original_source".into(), Value::from(rec.source.as_str())),
        ("original_observed_ms".into(), int(rec.observed_ms)),
        ("original_route".into(), Value::from(rec.route.as_str())),
        ("original_verified".into(), Value::Bool(verified)),
        ("original".into(), Value::Object(rec.data)),
    ]);
    match AgentEvent::build_at(Source::Pull, Route::RetainOnly, Some(rec.observed_ms), now_ms, data) {
        Ok(ev) if gateway_shape_ok(&ev) => Copy::Built(ev, verified),
        _ => Copy::Unfit,
    }
}

#[allow(clippy::too_many_arguments)]
fn pull_result_event(
    req: &BlackboxPullRequest,
    run: u64,
    result_no: u64,
    status: &str,
    reason: &str,
    shipped: Option<(u64, u64, bool)>,
    coverage: &Coverage,
    _partial: bool,
    now_ms: i64,
) -> Result<AgentEvent, AgentError> {
    let (records, bytes, truncated) = shipped.unwrap_or_default();
    let data = Map::from([
        ("kind".into(), Value::from(PULL_RESULT_KIND)),
        ("pull_id".into(), Value::from(req.pull_id.as_str())),
        ("case_id".into(), Value::from(req.case_id.as_str())),
        ("run".into(), uint(run)),
        // B-1: every result has its own number, so two results never encode alike.
        ("result_no".into(), uint(result_no)),
        ("status".into(), Value::from(status)),
        ("reason".into(), Value::from(reason)),
        ("shipped_records".into(), uint(records)),
        ("shipped_bytes".into(), uint(bytes)),
        ("truncated".into(), Value::Bool(truncated)),
        (
            "coverage".into(),
            Value::Object(Map::from([
                ("decode_errors".into(), uint(coverage.decode_errors)),
                ("missing_segments".into(), uint(coverage.missing_segments)),
                ("skipped".into(), uint(coverage.skipped)),
                ("unverified".into(), uint(coverage.unverified)),
            ])),
        ),
    ]);
    AgentEvent::build(Source::Blackbox, Route::RetainOnly, now_ms, data)
}

/// S10: the window still open and records already aged out are said explicitly.
fn add_flags(ev: AgentEvent, window_open: bool, aged_out: bool) -> Result<AgentEvent, AgentError> {
    let doc = ev.to_value()?;
    let mut data = doc.get("data").and_then(Value::as_object).cloned().ok_or_else(|| reject("blackbox_encode"))?;
    if let Some(Value::Object(cov)) = data.get_mut("coverage") {
        cov.insert("window_open".into(), Value::Bool(window_open));
        cov.insert("aged_out".into(), Value::Bool(aged_out));
    }
    AgentEvent::build(Source::Blackbox, Route::RetainOnly, ev.observed_ms(), data)
}

/// A crash, in a test: what a sensor process that dies leaves behind. Nothing of the clean
/// stop ([`Drop`]) runs and nothing buffered is written, as with `std::mem::forget`; but the
/// kernel releases the ring's lock (the `flock` on the box folder that the owner and the
/// custody hold, [`clear_v2::RingOwner`]), so the next open finds the box as a restart would.
/// A bare `forget` kept that lock for the rest of the test process, and every reopen after
/// it was refused with `blackbox_clear_writer_busy` instead of exercising recovery.
#[cfg(test)]
fn crash(mut bb: Blackbox) {
    drop(bb._ordinary_owner.take());
    drop(bb.clear_v2_custody.take());
    std::mem::forget(bb);
}

#[cfg(test)]
mod tests;

/// The workload driver for the budget: runs only with `SPUD_BOX_WORKLOAD` set.
#[cfg(test)]
mod workload;
