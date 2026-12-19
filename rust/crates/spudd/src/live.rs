//! Live shadow: follow one alert file and take each record through the same decisions as
//! replay, admitting non-routine alerts as shadow cases.
//!
//! Live input only. Publication and model review require separate explicit opt-ins; no host changes occur,
//! and the followed file is opened read-only.
//!
//! What this does differently from the system it will replace, and why:
//! - **A replaced file is finished before the new one** ([`crate::follow`]). The old
//!   collector restarted at the new file and skipped the unread tail at every rotation.
//! - **A full store pauses reading; it never drops records.** The position moves only after
//!   the records are stored, and reading stops while the queue lacks room for a whole batch.
//! - **A store that cannot take a case right now is waited for.** Busy, full or failing
//!   storage is the store's condition, not the alert's: the batch is held and the same record
//!   is stored on a later poll. The old collector gave up after a short wait and lost the alert.
//! - **Finished cases leave the hot queue after hours, not a week**, so unreviewed cases
//!   cannot fill it. They are moved to the archive, never deleted.
//! - **The archive is sealed as it fills**, in small batches, and admission finds sealed
//!   cases through an index ([`crate::cold_index`]) instead of re-reading every part.
//! - **A failed upkeep step is recorded and the loop carries on.** Reading alerts must not
//!   stop because archiving or sealing could not run.
//! - **Phone alerts are recorded and settled locally unless explicitly enabled.** A case with an
//!   unsettled notification stays hot, so an outbox nobody drains would fill the queue.
//! - **What the engine remembers is saved only when the reading position is durable.** A
//!   snapshot ahead of the position would make a restart apply the same alerts twice. The
//!   routine-session state is saved the same way, so a restart does not turn the close of a
//!   routine session into a case.
//! - **A failed poll or upkeep step does not end the process.** It is counted, shown in
//!   `health.json` and tried again; only a long unbroken run of failed polls stops the loop,
//!   so the service manager can start it afresh.
//! - **It reports on itself.** Lag, gaps, refusals and pauses are written to `health.json`
//!   on every upkeep, so a stall is visible instead of silent.
/// The quarantine engine's upkeep: leases end on time, suspicious cases meet the playbooks.
#[path = "live_quarantine.rs"]
pub(crate) mod quarantine_upkeep;
/// Quiet hours on the notification path.
#[path = "live_quiet.rs"]
pub mod quiet;

use crate::{
    Error, Result,
    detect_state::{DetectState, SavePolicy},
    follow::{FollowStore, Follower, Start},
    pipeline::{self, Classifier, Step},
    runtime::{LIVE_MAX_EVENTS, Manager, OfflinePublication},
    site::SiteConfig,
};
use serde::Serialize;
use spud_proto::{Value, types::Timestamp};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Shortest time a finished case stays in the hot queue.
pub const MIN_HOT_SECONDS: i64 = spud_cases::retention::MIN_AGE_SECONDS;
/// Longest time a finished case stays in the hot queue.
pub const MAX_HOT_SECONDS: i64 = 30 * 86_400;
/// Queue slots left free by default, so the store is never filled to its last row.
pub const DEFAULT_HEADROOM_EVENTS: u32 = 256;
const RETAIN_PASSES_PER_UPKEEP: u32 = 10;
const NOTIFY_BATCHES_PER_UPKEEP: u32 = 50;
const SEAL_PARTS_PER_UPKEEP: u32 = 4;
/// A step of the clock back that is waited out ([`Live::poll`]).
pub const CLOCK_SET_BACK_SECONDS: f64 = 300.0;
/// Polls that may fail one after another before the loop gives up and lets the service
/// manager restart the process. Each one is counted and shown in `health.json`.
pub const MAX_POLL_FAILURES_IN_A_ROW: u32 = 30;
/// Routine-session state, saved beside the databases after each stored position.
pub const SESSION_STATE_FILE: &str = "classifier-sessions.json";
const MAX_SESSION_STATE_BYTES: u64 = 64 * 1024;
/// How long a record is held when storing it fails for a reason that is neither clearly the
/// store's condition nor clearly the record's. After this it is counted and skipped, so one
/// record that can never be stored cannot stop every later alert from being read.
pub const UNCLEAR_HOLD_SECONDS: f64 = 600.0;
/// Archived cases sealed into one part by default.
pub const DEFAULT_SEAL_BATCH_RECORDS: i64 = 2000;

#[derive(Clone, Debug)]
pub struct LiveOptions {
    /// The alert file to follow (absolute; a regular file).
    pub source: PathBuf,
    /// The model service from the command line. Calls are made only when the site's `[review]`
    /// also sets a budget and a permit file ([`crate::live_review`]); otherwise none, as before.
    pub review: Option<crate::live_review::ReviewConfig>,
    /// Explicit opt-in to real shadow notification publication.
    pub publication: crate::publication::Publication,
    /// Private `shadow-manager-*` directory, empty apart from an optional plan on first use.
    pub state: PathBuf,
    /// Where to begin when there is no saved position.
    pub start: Start,
    /// Seconds a finished case stays hot ([`MIN_HOT_SECONDS`]..=[`MAX_HOT_SECONDS`]).
    pub hot_seconds: i64,
    /// Reading pauses unless the queue has this many slots free beyond the batch.
    pub headroom_events: u32,
    /// Archived cases sealed into one immutable part.
    pub seal_batch_records: i64,
    /// Optional host PSI limits; unset means pressure is not read.
    pub pressure: Option<crate::pressure::PressureSettings>,
}

/// What one poll did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PollReport {
    pub lines: u32,
    pub admitted: u32,
    pub duplicates: u32,
    pub routine: u32,
    /// Lines that are not records this pipeline accepts.
    pub rejected: u32,
    /// Records whose routine classification failed; not admitted.
    pub unclassified: u32,
    /// Records the store refused because of the record itself (or after a long unexplained
    /// refusal). Counted, never silent.
    pub admission_errors: u32,
    pub oversize_lines: u32,
    pub gaps: u32,
    /// The store had no room or could not take a case right now. The position did not move.
    /// A batch interrupted part-way is held and finished by a later poll, whose report then
    /// carries the counts for the whole batch.
    pub paused: bool,
    /// Nothing new in the source.
    pub idle: bool,
}

/// What one upkeep pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UpkeepReport {
    /// Cases reviewed or closed incomplete.
    pub finished: u32,
    /// Notification batches that would have gone to the phone. Recorded, never sent.
    pub would_notify_batches: u32,
    /// Finished cases moved from the hot queue to the archive.
    pub archived: usize,
    /// Parts sealed from the archive, and the cases in them.
    pub sealed_parts: u32,
    pub sealed_records: u64,
    /// The first archiving or sealing step that failed in this pass, if any.
    pub failed_step: Option<&'static str>,
}

/// One followed source feeding one live-shadow state directory.
pub struct Live<'a> {
    program_host: spud_proto::host_resources::ProgramHostResources,
    worker_threads: usize,
    manager: Manager,
    reviewer: crate::live_review::Reviewer,
    /// Line 1, the front line ([`crate::live_front`]); `None` without `[review.front]`.
    front: Option<crate::live_front::FrontLine>,
    /// Line 3, the big model ([`crate::live_action`]); `None` without `[review.action]`.
    action: Option<crate::live_action::ActionLine>,
    /// The site the manager was opened with (line 1's settings, for an injected transport).
    site: &'a SiteConfig,
    fxbot: Option<crate::fxbot::Worker>,
    /// The quarantine engine's worker ([`quarantine_upkeep`]); idle until its ledger exists.
    quarantine: quarantine_upkeep::QuarantineUpkeep,
    publisher: Option<crate::publication::ShadowNotifier>,
    sent: u64,
    failed: u64,
    rate_limited: u64,
    feeds: crate::feeds::Feeds,
    follower: Follower,
    store: FollowStore,
    classifier: Classifier<'a>,
    detect: DetectState,
    collector: &'a str,
    options: LiveOptions,
    clock: f64,
    paused_polls: u64,
    /// The main input waiting for room in the hot queue ([`Waiting`]).
    waiting: Waiting,
    held: Option<Held>,
    /// A fully stored batch whose position could not be saved yet.
    unsaved: Option<Unsaved>,
    store_waits: u64,
    skipped_after_wait: u64,
    poll_failures: u64,
    poll_failures_in_a_row: u32,
    upkeep_step_failures: u64,
    /// The hot queue's bytes by part, measured in upkeep ([`crate::queue_budget::Parts`]).
    queue_parts: crate::queue_budget::Parts,
    started: f64,
    session_state: SessionFile,
    would_notify_batches: u64,
    last_error: Option<&'static str>,
    upkeep_failures: u64,
    last_upkeep_error: Option<&'static str>,
    pressure: Option<crate::pressure::Monitor>,
    /// Cases from agent records; `None` unless `[feeds.agents] cases` is `shadow` or `on`.
    decider: Option<crate::agent_decide::Decider<'a>>,
    /// What the daily brief needs per day that no store keeps ([`crate::brief_days`]).
    day_log: crate::brief_days::Keeper,
    /// Writes yesterday's brief once a day ([`crate::daily_brief::Writer`]).
    brief: crate::daily_brief::Writer,
    /// Status files, dated items and jobs the site declares, and the inputs' freshness
    /// ([`crate::freshness`]); its object goes into the health record.
    freshness: crate::freshness::Watch,
    /// Free space under the state and the backups, and whether a backup runs
    /// ([`crate::host_watch`]); its objects go into the health record.
    host: crate::host_watch::HostWatch,
    /// What the manager runs with, for the console (`settings.json`, [`crate::settings_snapshot`]).
    settings: crate::settings_snapshot::Keeper,
    /// What `settings` was built from besides the site.
    started_with: crate::settings_snapshot::Started,
    /// The owner's answers from the console (`[owner_answers]`); `None` without an inbox.
    owner: Option<crate::owner_checks::Intake>,
    /// Checks by a person, counted with who gave them ([`crate::checks`]); `None` when the site
    /// has neither the owner's nor the coordinator's inbox.
    checks: Option<crate::checks::Checks>,
    /// `[checks] count_owner`, shown as `owner_checks.counted`.
    count_owner: bool,
    /// Settings changed from the console (`[console_changes]`); `None` without an inbox.
    changes: Option<crate::console_changes::Changes>,
    /// Which model fills each place, as the console may have changed it ([`crate::console_changes::model_control`]).
    places: crate::console_changes::model_control::Places,
    /// Quiet hours on the notification path ([`crate::live::quiet`]): off unless the notify file
    /// or the console sets them.
    quiet: crate::live::quiet::QuietGate,
    /// The correlator beside the alert file's rules ([`crate::opt_in`]); `None` without
    /// `[detection] enable_agentic_correlation`.
    opt_in: Option<Box<crate::opt_in::AlertFile>>,
    /// The offline threat briefs of `[intel]` ([`crate::opt_in_intel`]); `None` without one.
    intel: Option<Box<crate::opt_in_intel::OfflineIntel>>,
    /// Periodic live posture evaluator (`[intel] posture_report_output`); `None` unless set.
    posture: Option<Box<crate::opt_in_posture::LivePosture>>,
    /// Wave 26C: settled spot audits' alerts on their way to becoming cases.
    audit_cases: AuditCases,
}

/// Spot-audit alerts held for the hot queue, at most; the oldest go first (each is also kept in
/// `agent_blackbox_audits`, so a dropped one is still on the record).
const MAX_WAITING_AUDIT_CASES: usize = 64;

/// Wave 26C: the settled spot audits' alerts as cases ([`LiveManager::blackbox_audits`]). Empty,
/// and absent from health, until an audit settles with something to say or a check fails.
#[derive(Debug, Default)]
struct AuditCases {
    waiting: std::collections::VecDeque<Value>,
    admitted: u64,
    refused: u64,
    dropped: u64,
    error: Option<&'static str>,
}

impl AuditCases {
    fn health(&self) -> Option<serde_json::Value> {
        let quiet = self.waiting.is_empty()
            && self.admitted == 0
            && self.refused == 0
            && self.dropped == 0
            && self.error.is_none();
        (!quiet).then(|| {
            serde_json::json!({
                "admitted": self.admitted, "waiting": self.waiting.len(), "refused": self.refused,
                "dropped": self.dropped, "last_error": self.error,
            })
        })
    }
}

/// A case's level from its alert's rule level (the alert file's mapping): 0 low, 1 medium, 2 high,
/// 3 critical. `None` when the record does not say.
pub(crate) fn record_rank(record: &Value) -> Option<u8> {
    let level = record.get("rule").and_then(|r| r.get("level")).and_then(Value::as_i64)?;
    Some(match level {
        13.. => 3,
        10..=12 => 2,
        5..=9 => 1,
        _ => 0,
    })
}

/// The most bytes the health record is written with: under the 64 KiB the stall checker reads
/// ([`crate::watch_health`]), with room to spare. Past it, per-device detail is shortened
/// ([`shorten_health`]).
pub const HEALTH_LIMIT_BYTES: usize = 60 * 1024;

/// Per-device detail members of `agent_devices.named[].health` that may be left out when the
/// record is too large, in the order they go (the least needed first). The members every reader
/// relies on (`seen`, `fault_latched`, `failing_count`, `sources_omitted`, the device's `agent_id`,
/// `name`, `delivered`, `silent_seconds`, `held`, and since 2026-11-28 `fault_recovered`) are never
/// left out, so the stall checker and the console still judge every device. The members added
/// 2026-11-28 for display (`rich_age_seconds`, `fim_loss_roots`, `fim_loss_causes`, `fault_kinds`) go first.
pub const SHORTENED_MEMBERS: [&str; 13] = [
    "rich_age_seconds",
    "fim_loss_roots",
    "fim_loss_causes",
    "fault_kinds",
    "fim_hole_roots",
    "fim_hole_roots_more",
    "journal_native",
    "fim_loss",
    "fault_restart",
    "fim_holes",
    "fim_reader",
    "fault_detail",
    "failing_sources",
];

/// Keep the health record within `limit` bytes (operations review F9). If the record is larger,
/// leave out `fault_detail.detail_current` before measuring for the existing cuts below.
/// If still over, take out the evidence beside the rows that are not cases (`agent_cases.high_today.group_looks`
/// and `agent_cases.announcements.unresolved_looks`, R7: the rows then wait, and the marker says
/// `row_looks_cut`), then per-device detail ([`SHORTENED_MEMBERS`], in that order, from the last
/// device back) until it fits. Each device so shortened says `shortened: true`;
/// `agent_devices.shortened_devices` counts them and `health_shortened` says what was done
/// (`devices`, `members`, `bytes_before`, `limit`, `row_looks_cut`, and `still_over` with
/// `bytes_after` when even all of that was not enough). One loop (Z6, 2026-11-28): after every
/// step the record exactly as it would be returned, its markers included, is measured, and it is
/// returned within the limit only as measured. A record within the limit is unchanged. Every other
/// key stays where its readers find it.
pub fn shorten_health(health: &mut serde_json::Value, limit: usize) {
    let size = |v: &serde_json::Value| serde_json::to_vec(v).map_or(usize::MAX, |b| b.len());
    let before = size(health);
    if before <= limit {
        return;
    }
    // The additive freshness flag must not displace an existing health member or change the
    // shortening counters. When omitted, a reader has no positive freshness evidence.
    let mut flags_removed = false;
    if let Some(named) = health.pointer_mut("/agent_devices/named").and_then(serde_json::Value::as_array_mut) {
        for entry in named {
            if let Some(detail) = entry.pointer_mut("/health/fault_detail").and_then(serde_json::Value::as_object_mut) {
                flags_removed |= detail.remove("detail_current").is_some();
            }
        }
    }
    let before = if flags_removed { size(health) } else { before };
    if before <= limit {
        return;
    }
    let mut looks_cut = false;
    let mut members = 0u64;
    let mut devices = std::collections::BTreeSet::new();
    let mut device_steps = false;
    // The markers as the record would be returned after this step, then the record measured.
    let measure = |health: &mut serde_json::Value,
                   looks_cut: bool,
                   devices: &std::collections::BTreeSet<usize>,
                   members: u64,
                   device_steps: bool| {
        if device_steps && let Some(d) = health.get_mut("agent_devices").and_then(serde_json::Value::as_object_mut) {
            d.insert("shortened_devices".into(), devices.len().into());
        }
        if let Some(map) = health.as_object_mut() {
            map.insert(
                "health_shortened".into(),
                serde_json::json!({"devices": devices.len(), "members": members, "bytes_before": before, "limit": limit, "row_looks_cut": looks_cut}),
            );
        }
        size(health)
    };
    // Step one: the looks beside the rows.
    if let Some(agent_cases) = health.get_mut("agent_cases").and_then(serde_json::Value::as_object_mut) {
        for (part, member) in [("high_today", "group_looks"), ("announcements", "unresolved_looks")] {
            if let Some(gone) =
                agent_cases.get_mut(part).and_then(serde_json::Value::as_object_mut).and_then(|p| p.remove(member))
            {
                looks_cut |= !gone.is_null();
            }
        }
    }
    let mut after = measure(health, looks_cut, &devices, members, device_steps);
    if after <= limit {
        return;
    }
    // Then one member of one device at a time.
    device_steps = true;
    after = measure(health, looks_cut, &devices, members, device_steps);
    if after <= limit {
        return;
    }
    let named_len = health
        .get("agent_devices")
        .and_then(|d| d.get("named"))
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    for member in SHORTENED_MEMBERS {
        for index in (0..named_len).rev() {
            let Some(entry) =
                health.get_mut("agent_devices").and_then(|d| d.get_mut("named")).and_then(|n| n.get_mut(index))
            else {
                continue;
            };
            let Some(detail) = entry.get_mut("health").and_then(serde_json::Value::as_object_mut) else { continue };
            if detail.remove(member).is_none() {
                continue;
            }
            if let Some(e) = entry.as_object_mut() {
                e.insert("shortened".into(), true.into());
            }
            members += 1;
            devices.insert(index);
            after = measure(health, looks_cut, &devices, members, device_steps);
            if after <= limit {
                return;
            }
        }
    }
    // Nothing left to take out: said, with the size as returned.
    if let Some(marker) = health.get_mut("health_shortened").and_then(serde_json::Value::as_object_mut) {
        marker.insert("still_over".into(), true.into());
    }
    for _ in 0..3 {
        if let Some(marker) = health.get_mut("health_shortened").and_then(serde_json::Value::as_object_mut) {
            marker.insert("bytes_after".into(), after.into());
        }
        let measured = size(health);
        if measured == after {
            break;
        }
        after = measured;
    }
}

/// The words of a rank of [`record_rank`]; `unknown` when not known.
pub fn rank_words(rank: Option<u8>) -> &'static str {
    match rank {
        Some(3) => "critical",
        Some(2) => "high",
        Some(1) => "medium",
        Some(_) => "low",
        None => "unknown",
    }
}

/// How long the main input has waited for room in the hot queue, and the highest level waiting
/// (the level of a decided case that could not be stored yet; `unknown` while nothing could be
/// read at all). Counters since start: waits by the highest level that waited, the longest wait,
/// and the high and critical cases stored from the share held back for them while ordinary cases
/// had no room.
#[derive(Default)]
struct Waiting {
    since: Option<f64>,
    /// Some(None): something waits whose level is not known.
    rank: Option<Option<u8>>,
    waits: BTreeMap<&'static str, u64>,
    longest: f64,
    reserve_admitted: u64,
}

impl Waiting {
    fn note(&mut self, now: f64, rank: Option<u8>) {
        if self.since.is_none() {
            self.since = Some(now);
        }
        self.rank = Some(match self.rank {
            Some(Some(a)) => Some(rank.map_or(a, |r| r.max(a))),
            _ => rank,
        });
    }

    fn clear(&mut self, now: f64) {
        if let (Some(since), Some(rank)) = (self.since.take(), self.rank.take()) {
            self.longest = self.longest.max(now - since);
            let entry = self.waits.entry(rank_words(rank)).or_default();
            *entry = entry.saturating_add(1);
        }
    }

    fn health(&self, now: f64) -> serde_json::Value {
        serde_json::json!({
            "waiting": self.since.is_some(),
            "since": self.since,
            "seconds": self.since.map(|s| (now - s).max(0.0).floor() as u64),
            "highest_level": self.rank.map(rank_words),
            "waits_by_level": self.waits,
            "longest_seconds": self.longest.floor() as u64,
            "reserve_admitted": self.reserve_admitted,
        })
    }
}

/// A batch interrupted while storing one of its cases. It stays in memory so the next poll
/// carries on at the same record; nothing in it is evaluated a second time.
struct Held {
    batch: crate::follow::Batch,
    /// Index of the line whose case is still to be stored.
    next: usize,
    /// That line's record, already decided.
    record: Value,
    report: PollReport,
    /// When storing this record first failed.
    since: f64,
}

/// The position, gaps and counts of a batch that is stored but whose position is not saved.
struct Unsaved {
    position: crate::follow::Position,
    gaps: Vec<crate::follow::Gap>,
    lines: u64,
    oversize: u64,
    report: PollReport,
    faulted: bool,
}

/// Where the routine-session state is kept, and what was last written there.
struct SessionFile {
    path: PathBuf,
    written: Vec<u8>,
    /// `loaded`, `none` or `rejected`.
    loaded: &'static str,
    save_failures: u64,
}

/// What a failed attempt to store one case means for the loop.
pub(crate) enum Refusal {
    /// No room. Wait, and tell the operator: this is counted as a paused poll.
    Full,
    /// The store's condition (busy, disk, I/O). Wait for it.
    Wait,
    /// The record itself. Count it and move on.
    Record,
    /// Neither clearly one nor the other. Wait a bounded time, then count it and move on.
    Unclear,
}

pub(crate) fn refusal(code: &str) -> Refusal {
    match code {
        _ if is_capacity(code) => Refusal::Full,
        "database_busy" | "store_disk_full" | "store_capacity" | "store_budget" | "io_error" | "manager_io_failure"
        | "sealed_index_store" | "file_not_found" => Refusal::Wait,
        "queue_evidence_integrity"
        | "archived_evidence_integrity"
        | "normalized_event_integrity"
        | "invalid_event"
        | "fixture_replay_budget" => Refusal::Record,
        _ => Refusal::Unclear,
    }
}

fn is_capacity(code: &str) -> bool {
    matches!(code, "queue_capacity_no_events_accepted" | "offline_provenance_capacity")
}

impl SessionFile {
    /// Read the saved state into `classifier`. A missing file is a fresh start; a file that is
    /// unreadable or not what this program wrote is set aside by being ignored and overwritten
    /// at the next save, and reported as `rejected`.
    fn load(state: &Path, classifier: &mut Classifier<'_>) -> Self {
        let path = state.join(SESSION_STATE_FILE);
        let read = spud_store::fs::read_private_file_bounded(
            &path,
            MAX_SESSION_STATE_BYTES,
            spud_store::fs::ModeRule::OwnerOnly,
        );
        let (loaded, written) = match read {
            Ok(bytes) => {
                let ok = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::EVENT)
                    .is_ok_and(|value| classifier.restore_session_state(&value));
                if ok { ("loaded", bytes) } else { ("rejected", Vec::new()) }
            }
            Err(_) if !path.try_exists().unwrap_or(true) => ("none", Vec::new()),
            Err(_) => ("rejected", Vec::new()),
        };
        Self { path, written, loaded, save_failures: 0 }
    }

    /// Write the state if it changed. Called only after the position it belongs to is saved,
    /// so the file is never ahead of the position. A failure is counted and tried again later.
    fn save(&mut self, classifier: &Classifier<'_>) {
        let bytes = spud_proto::canonical::to_vec(&classifier.session_state());
        if bytes == self.written {
            return;
        }
        let stored = (|| -> Result<()> {
            if !self.path.try_exists()? {
                spud_store::fs::create_private_file_excl(&self.path)?;
            }
            spud_store::fs::write_private_file_atomic(&self.path, &bytes)?;
            spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
            Ok(())
        })();
        match stored {
            Ok(()) => self.written = bytes,
            Err(_) => self.save_failures = self.save_failures.saturating_add(1),
        }
    }
}

impl<'a> Live<'a> {
    /// Opens or resumes the state directory and the source. Gaps found while resuming
    /// (for example a file replaced while stopped) are stored before anything is read.
    pub fn open(options: LiveOptions, site: &'a SiteConfig, collector: &'a str, now: Timestamp) -> Result<Self> {
        if !(MIN_HOT_SECONDS..=MAX_HOT_SECONDS).contains(&options.hot_seconds) {
            return Err(Error::new("live_hot_seconds"));
        }
        if collector.is_empty() {
            return Err(Error::new("collector_required"));
        }
        if options.headroom_events >= LIVE_MAX_EVENTS {
            return Err(Error::new("live_headroom"));
        }
        let program_host = site.program_resources(&options.state)?;
        // The daily check cases' sets (`[review.canary]`, `[review.front.canary]`): read and
        // checked before anything else, and the start refused with a fixed code when one cannot
        // be used. Without the sections: nothing.
        use crate::model_checks::{Checks, Line, load};
        let second_checks = load(
            site.review().canary.as_ref(),
            Line::Second,
            site.review().permit(),
            site.review().instruction_version(),
        )?;
        let front_checks = load(
            site.review().front.as_ref().and_then(|f| f.canary.as_ref()),
            Line::Front,
            site.review().permit(),
            Default::default(),
        )?;
        let pressure = match &options.pressure {
            Some(settings) if settings.limits.any_set() => Some(crate::pressure::Monitor::configured(settings)?),
            Some(_) => None,
            None => None,
        };
        let mut manager = Manager::open_shadow_live_with_admission(
            &options.state,
            spud_detect::Config::default(),
            site.feeds().network_first,
            site.feeds().agents.as_ref().and_then(|input| input.new_cases_per_window),
            Some(program_host.sqlite_cache_size_kib()),
        )?
        .with_enrollment(site.enrollment().clone());
        // Closing by class, in shadow: the ledger is attached to the queue's connection here.
        // The hot queue's day counts begin (or carry on) now ([`crate::day_counts`]).
        crate::day_counts::start(manager.queue.0.db_mut(), crate::day_counts::Kind::Cases, now.as_f64())?;
        crate::closing::open(&mut manager, site, now)?;
        // Actions in shadow (only with cases from agent records): attached to the same connection.
        crate::actions::open(&mut manager, site, now)?;
        manager.set_agent_case_notifications(
            site.feeds().agents.as_ref().is_some_and(|a| a.cases == crate::agent_decide::CasesMode::On),
        );
        // `[publication] role`: a trial's messages (absent), or the live system's.
        manager.set_live_messages(site.publication_role() == crate::publication::Role::Live);
        let mut rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().map_err(|e| Error::new(e.code()))?)
            .map_err(|e| Error::new(e.code()))?;
        let seconds = now.as_f64() as u64;
        let (detect, _cold_start) =
            DetectState::open(&options.state.join("detect.sqlite"), &mut rules, seconds, SavePolicy::default())?;
        let mut store = FollowStore::open(&options.state.join("follow.sqlite"), collector, now.as_f64())?;
        let resume = store.position()?;
        let (follower, gaps) = Follower::open(&options.source, resume.as_ref(), options.start)?;
        if resume.is_none() || !gaps.is_empty() {
            store.commit(&follower.position(), &gaps, 0, 0, now.as_f64())?;
        }
        let publisher = match &options.publication {
            crate::publication::Publication::RecordOnly => None,
            crate::publication::Publication::Publish(config) => {
                Some(spud_notify::outbox::Notifier::new(crate::publication::ShadowTransport::new(
                    Box::new(crate::publication::HttpTransport::new(config.clone())?),
                    site.publication_role(),
                )))
            }
        };
        // After the closing step is open: an active reviewer keeps would-be cases through it.
        let mut reviewer = crate::live_review::Reviewer::open(site, options.review.as_ref(), &mut manager);
        if let Some(set) = second_checks {
            reviewer.set_checks(Checks::new(set), &mut manager)?;
        }
        // After the closing step is open too: an active line 1 is offered every decided case.
        let mut front = crate::live_front::FrontLine::open(site, options.review.as_ref(), &mut manager);
        if let (Some(set), Some(line)) = (front_checks, &mut front) {
            line.set_checks(Checks::new(set), &mut manager)?;
        }
        // After the action step is open: an active line 3 is offered the cases it puts on the table.
        let action = crate::live_action::ActionLine::open(site, options.review.as_ref(), &mut manager);
        // The owner's answers, only with `[owner_answers] inbox`: its tables in the hot queue.
        let owner = crate::owner_checks::Intake::open(&mut manager, site.owner_answers())?;
        // Checks by a person, only with an inbox to read: their tables in the hot queue.
        let checks = if site.owner_answers().inbox.is_some() || site.checks().coordinator_inbox.is_some() {
            Some(crate::checks::Checks::open(&mut manager, site.checks())?)
        } else {
            None
        };
        let feeds = crate::feeds::Feeds::open(site.feeds(), site.flow(), &options.state, now)?;
        let decider = crate::agent_decide::Decider::open(site, &options.state, collector, now)?;
        let mut classifier = Classifier::new(rules, site.routine(), collector);
        let session_state = SessionFile::load(&options.state, &mut classifier);
        let day_log = crate::brief_days::Keeper::open(&options.state, now.as_f64());
        let brief = crate::daily_brief::Writer::new(&options.state, site);
        // Settings changed from the console, only with `[console_changes] inbox`; without it an
        // overlay left by an earlier run is set aside and the site file holds.
        let mut changes = crate::console_changes::Changes::open(&mut manager, site, &options.state, now.as_f64())?;
        if let Some(c) = &mut changes {
            c.set_review(site, options.review.clone());
            // Live alarms set from the console are taken only with the phone service.
            c.set_publishing(site, publisher.is_some());
        }
        // What it runs with, for the console: written now and kept in step in upkeep.
        let started_with = crate::settings_snapshot::Started::of(&options);
        let mut snapshot = crate::settings_snapshot::snapshot(site, &started_with);
        if let Some(c) = &changes {
            c.annotate(&manager, site, &mut snapshot);
        }
        let mut settings = crate::settings_snapshot::Keeper::new(&options.state, snapshot);
        if changes.is_none() {
            settings.keep(now.as_f64());
        }
        // Quiet hours: the notify file's (publication on only), or in their place the console's.
        let mut quiet = crate::live::quiet::QuietGate::new(match &options.publication {
            crate::publication::Publication::Publish(config) => config.quiet_hours,
            crate::publication::Publication::RecordOnly => None,
        });
        quiet.set_console(changes.as_ref().and_then(|c| c.extensions().quiet_hours().copied()));
        let mut live = Self {
            worker_threads: program_host.resolve_worker_threads(crate::site::resources::available_workers()),
            program_host,
            quiet,
            opt_in: crate::opt_in::AlertFile::open(site.detection()),
            intel: crate::opt_in_intel::OfflineIntel::open(site.intel(), now.as_f64() as i64),
            posture: crate::opt_in_posture::LivePosture::open(site.intel()),
            changes,
            places: Default::default(),
            owner,
            checks,
            count_owner: site.checks().count_owner,
            settings,
            started_with,
            day_log,
            brief,
            freshness: crate::freshness::Watch::new(site.freshness()),
            host: crate::host_watch::HostWatch::new(&options.state, &site.freshness().job),
            feeds,
            session_state,
            unsaved: None,
            poll_failures: 0,
            poll_failures_in_a_row: 0,
            upkeep_step_failures: 0,
            queue_parts: Default::default(),
            started: now.as_f64(),
            reviewer,
            front,
            action,
            site,
            fxbot: crate::fxbot::Worker::configured(),
            quarantine: quarantine_upkeep::QuarantineUpkeep::new(&options.state, site, now.as_f64()),
            publisher,
            sent: 0,
            failed: 0,
            rate_limited: 0,
            manager,
            follower,
            store,
            classifier,
            detect,
            collector,
            options,
            clock: now.as_f64(),
            paused_polls: 0,
            waiting: Waiting::default(),
            held: None,
            store_waits: 0,
            skipped_after_wait: 0,
            would_notify_batches: 0,
            last_error: None,
            upkeep_failures: 0,
            last_upkeep_error: None,
            pressure,
            decider,
            audit_cases: AuditCases::default(),
        };
        // What the overlay in force sets: budgets never above the site file's, and the models
        // and layers where the site file lets the console change them.
        if live.changes.is_some() {
            live.follow_console(now.as_f64());
            live.settings_follow(now.as_f64());
            live.settings.keep(now.as_f64());
        }
        Ok(live)
    }

    /// Put what the console changed in force: the budgets, the pause, the layers, and the model
    /// of each place once the line in it has finished its call. Nothing when it already is.
    fn follow_console(&mut self, now: f64) {
        use spud_console::changes::{LINE1_GUARD, MODELS_PAUSED, PLAYBOOKS};
        use spud_console::model_control::Slot;
        let Some(overlay) = self.changes.as_ref().map(|c| c.overlay().clone()) else { return };
        let mut waiting = false;
        for slot in Slot::ALL {
            let wanted = crate::console_changes::model_control::selection(&overlay, slot);
            let (idle, fault) = match slot {
                Slot::Front => self.front.as_ref().map_or((true, None), |l| (l.idle(), l.fault())),
                Slot::Second => (self.reviewer.idle(), self.reviewer.fault()),
                Slot::Big => self.action.as_ref().map_or((true, None), |l| (l.idle(), l.fault())),
            };
            let change = wanted != self.places.in_use(slot) || self.places.retry(slot, fault, now);
            match slot {
                Slot::Front => self.front.iter_mut().for_each(|l| l.set_switching(change)),
                Slot::Second => self.reviewer.set_switching(change),
                Slot::Big => self.action.iter_mut().for_each(|l| l.set_switching(change)),
            }
            if !change {
                continue;
            }
            if !idle {
                waiting = true;
                continue;
            }
            if let Err(error) = self.put_model(slot, &wanted) {
                self.upkeep_step_failures = self.upkeep_step_failures.saturating_add(1);
                self.last_upkeep_error = Some(error.code());
            }
            self.places.opened(slot, wanted, now);
        }
        if waiting && let Some(changes) = &mut self.changes {
            changes.not_in_place(now);
        }
        self.apply_budgets(&overlay);
        let on = |setting: &str| crate::console_changes::model_control::switch(self.site, &overlay, setting);
        let (paused, guard, playbooks) = (on(MODELS_PAUSED), on(LINE1_GUARD), on(PLAYBOOKS));
        let state = self.manager.state_dir().to_owned();
        self.reviewer.set_paused(paused);
        self.reviewer.set_scenario_playbooks(playbooks, &state);
        if let Some(front) = &mut self.front {
            front.set_paused(paused);
            front.set_guard(guard, &state);
        }
        if let Some(action) = &mut self.action {
            action.set_paused(paused);
        }
        self.apply_modes();
    }

    /// Sensor cases and alert notifications as they are in force: the site file's, or what an
    /// admin switched them to from the console ([`crate::console_changes::modes`]). The deciding
    /// step's mode, whether its cases queue a notification, whether messages are the live
    /// system's, and the title of the next message.
    fn apply_modes(&mut self) {
        let cases = self.cases_mode();
        let role = self.publication_role();
        if let Some(decider) = &mut self.decider
            && decider.mode() != cases
        {
            decider.set_mode(cases);
        }
        self.manager.set_agent_case_notifications(cases == crate::agent_decide::CasesMode::On);
        self.manager.set_live_messages(role == crate::publication::Role::Live);
        if let Some(publisher) = &self.publisher {
            publisher.transport().set_role(role);
        }
    }

    /// Sensor cases in force.
    fn cases_mode(&self) -> crate::agent_decide::CasesMode {
        match &self.changes {
            Some(c) => c.modes().cases(),
            None => self.site.feeds().agents.as_ref().map_or(crate::agent_decide::CasesMode::Off, |a| a.cases),
        }
    }

    /// Alert notifications in force: whose messages these are.
    pub(crate) fn publication_role(&self) -> crate::publication::Role {
        self.changes.as_ref().map_or_else(|| self.site.publication_role(), |c| c.modes().role())
    }

    /// Open a line again with another model. The line before it has no call running; its cases
    /// and its counts go on, and nothing it was still to decide is decided by the new one's
    /// model unless that one is qualified too.
    fn put_model(
        &mut self,
        slot: spud_console::model_control::Slot,
        selection: &spud_console::model_control::Selection,
    ) -> Result<()> {
        use spud_console::model_control::Slot;
        let choice = crate::console_changes::model_control::Choice {
            selection,
            keys_dir: self.site.console_changes().model_keys_dir.as_deref(),
            oauth_providers_file: self.site.console_changes().oauth_providers_file.as_deref(),
        };
        let config = self.options.review.as_ref();
        match slot {
            Slot::Second => {
                crate::closing::set_review_candidates(self.manager.closing_slot(), false);
                crate::closing::set_advice_candidates(self.manager.closing_slot(), false);
                let new = crate::live_review::Reviewer::open_with(self.site, config, &mut self.manager, choice);
                let mut old = std::mem::replace(&mut self.reviewer, new);
                self.reviewer.follow(&mut old, &mut self.manager)
            }
            Slot::Front => {
                crate::closing::set_front_candidates(self.manager.closing_slot(), false);
                let new = crate::live_front::FrontLine::open_with(self.site, config, &mut self.manager, choice);
                let old = std::mem::replace(&mut self.front, new);
                match (&mut self.front, old) {
                    (Some(front), Some(mut old)) => front.follow(&mut old, &mut self.manager),
                    _ => Ok(()),
                }
            }
            Slot::Big => {
                crate::actions::set_line3_offers(self.manager.actions_slot(), false);
                let new = crate::live_action::ActionLine::open_with(self.site, config, &mut self.manager, choice);
                let old = std::mem::replace(&mut self.action, new);
                match (&mut self.action, old) {
                    (Some(action), Some(mut old)) => action.follow(&mut old, &mut self.manager),
                    _ => Ok(()),
                }
            }
        }
    }

    /// Bring the settings file's content in step with what is in force.
    fn settings_follow(&mut self, now: f64) {
        self.settings.set(self.settings_now());
        if let Some(changes) = &self.changes {
            self.places.refresh(self.site, self.options.review.as_ref(), &self.manager, now);
            let lines = crate::console_changes::model_control::Lines {
                reviewer: &self.reviewer,
                front: self.front.as_ref(),
                action: self.action.as_ref(),
            };
            let control = crate::console_changes::model_control::snapshot(
                self.site,
                changes,
                &self.manager,
                &self.places,
                &lines,
            );
            self.settings.set_model_control(&control);
        }
    }

    /// Put the hourly budgets of an overlay in force on the model lines that are on.
    fn apply_budgets(&mut self, overlay: &crate::console_changes::Overlay) {
        let (second, front) = crate::console_changes::budgets(self.site, overlay);
        if let Some(n) = second {
            self.reviewer.set_budget_per_hour(n);
            if let Some(action) = &mut self.action {
                // Line 3's own number when the console set one, not held under line 2's (Wave 34B).
                action.set_budget_per_hour(overlay.big_max_per_hour.unwrap_or(n));
            }
        }
        if let (Some(n), Some(line)) = (front, &mut self.front) {
            line.set_budget_per_hour(n);
        }
    }

    /// The intake of settings changed from the console (tests: to show it a made-up record).
    #[cfg(test)]
    pub(crate) fn changes_mut(&mut self) -> Option<&mut crate::console_changes::Changes> {
        self.changes.as_mut()
    }

    /// What the settings file holds now: the snapshot, with the settings changeable from the
    /// console as they are in force.
    fn settings_now(&self) -> crate::settings_snapshot::Settings {
        let mut snapshot = crate::settings_snapshot::snapshot(self.site, &self.started_with);
        if let Some(c) = &self.changes {
            c.annotate(&self.manager, self.site, &mut snapshot);
        }
        snapshot
    }

    /// Rule evaluation needs time that never goes backwards, even if the wall clock does.
    fn tick(&mut self, now: Timestamp) -> Result<Timestamp> {
        if now.as_f64() >= self.clock {
            self.clock = now.as_f64();
            return Ok(now);
        }
        Timestamp::from_secs_f64(self.clock).map_err(|e| Error::new(e.code()))
    }

    /// Places in the hot queue this input may still take, both less the headroom kept for the
    /// other inputs: for any case (the whole queue), and for ordinary cases (the queue's ordinary
    /// capacity: it holds a share back for high and critical alerts). The difference is that share.
    fn free_slots(&self) -> Result<(u64, u64)> {
        let (states, _) = self.manager.hot_usage()?;
        let hot = u64::try_from(states.values().sum::<i64>()).unwrap_or(u64::MAX);
        let headroom = u64::from(self.options.headroom_events);
        let any = u64::from(LIVE_MAX_EVENTS).saturating_sub(hot).saturating_sub(headroom);
        let ordinary =
            u64::from(self.manager.queue.0.ordinary_capacity_events()).saturating_sub(hot).saturating_sub(headroom);
        Ok((any, ordinary.min(any)))
    }

    /// Reads one batch, decides every record and stores the non-routine ones as shadow
    /// cases, then moves the position. If the store has no room, or cannot take a case right
    /// now, the position stays put and the same record is stored by a later poll.
    ///
    /// A poll that fails is counted and reported as a pause, so the loop tries again. Only
    /// [`MAX_POLL_FAILURES_IN_A_ROW`] failures without one success are returned as an error.
    ///
    /// A clock set back by more than [`CLOCK_SET_BACK_SECONDS`] is one too. A smaller step is
    /// waited out on the time reached ([`Live::tick`]); waiting out a larger one would stop every
    /// timer of the manager for as long as the clock was wrong by: it would read no pressure, run
    /// no retention and date its health record ahead. The loop then closes and ends with the
    /// error, and starts again (the service restarts it) on the corrected clock.
    pub fn poll(&mut self, now: Timestamp) -> Result<PollReport> {
        if now.as_f64() < self.clock - CLOCK_SET_BACK_SECONDS {
            return Err(Error::new("clock_set_back"));
        }
        match self.poll_inner(now) {
            Ok(report) => {
                self.poll_failures_in_a_row = 0;
                Ok(report)
            }
            Err(error) => {
                self.poll_failures = self.poll_failures.saturating_add(1);
                self.poll_failures_in_a_row = self.poll_failures_in_a_row.saturating_add(1);
                self.last_error = Some(error.code());
                if self.poll_failures_in_a_row >= MAX_POLL_FAILURES_IN_A_ROW {
                    return Err(error);
                }
                Ok(PollReport { paused: true, ..Default::default() })
            }
        }
    }

    fn poll_inner(&mut self, now: Timestamp) -> Result<PollReport> {
        let now = self.tick(now)?;
        if let Some(monitor) = &mut self.pressure {
            monitor.update(now.as_f64());
            if monitor.paused_now() {
                return Ok(PollReport { paused: true, ..Default::default() });
            }
        }
        let capture_flow = self.decider.as_ref().is_some_and(|d| d.chains_enabled());
        let flow_events =
            self.feeds.poll_with_flow_capture(&mut self.manager, now, self.options.headroom_events, capture_flow);
        // Deciding comes after transport stored what it could, and is bounded per poll.
        if let Some(decider) = &mut self.decider {
            if !flow_events.is_empty() {
                decider.observe_flow_events(&mut self.manager, &flow_events, now);
            }
            decider.poll(&mut self.manager, now, self.options.headroom_events);
        }
        self.admit_findings(now);
        // A batch that is stored but whose position is not saved comes first: nothing more is
        // read until the position on disk has caught up with what the engine has seen.
        if let Some(unsaved) = self.unsaved.take() {
            return self.save_position(unsaved, now);
        }
        let (batch, mut report, start, mut carried, since) = match self.held.take() {
            Some(held) => (held.batch, held.report, held.next, Some(held.record), Some(held.since)),
            None => {
                let batch = self.follower.poll_limited(crate::site::resources::ingest_limit(&self.program_host))?;
                let report = PollReport {
                    oversize_lines: batch.oversize_lines,
                    gaps: u32::try_from(batch.gaps.len()).unwrap_or(u32::MAX),
                    idle: batch.is_idle(),
                    ..Default::default()
                };
                if batch.is_idle() {
                    self.waiting.clear(now.as_f64());
                    return Ok(report);
                }
                // No room even in the high share: decide nothing. Otherwise lines are evaluated in
                // order (each once: a case that cannot be stored yet is held with the batch), so a
                // high or critical case at the head of the input can use the share held back for
                // it while ordinary cases wait.
                if !batch.lines.is_empty() && self.free_slots()?.0 == 0 {
                    self.waiting.note(now.as_f64(), None);
                    return self.pause(report, "queue_capacity_no_events_accepted");
                }
                (batch, report, 0, None, None)
            }
        };
        // Places this batch's cases may still take: ordinary ones `room`, high and critical ones
        // also the share held back for them (`urgent_room`).
        let (mut urgent_room, mut room) = self.free_slots()?;
        let mut faulted = false;
        for index in start..batch.lines.len() {
            let record = match carried.take() {
                Some(record) => record,
                None => {
                    let Some(line) = batch.lines.get(index) else { break };
                    report.lines += 1;
                    // The engine's state is saved only after the position (see `save_position`).
                    let step = self.classifier.step(line, now, None);
                    self.detect.note_evaluated();
                    if let (Some(opt_in), Ok(Step::Decided(decided))) = (&mut self.opt_in, &step) {
                        opt_in.decided(decided, now);
                    }
                    match step {
                        Ok(Step::Rejected { .. }) => {
                            report.rejected += 1;
                            continue;
                        }
                        Ok(Step::Unclassified { .. }) => {
                            report.unclassified += 1;
                            continue;
                        }
                        Ok(Step::Decided(decided)) if decided.routine => {
                            report.routine += 1;
                            continue;
                        }
                        Ok(Step::Decided(decided)) => decided.record,
                        // A record the pipeline cannot take apart will not improve on a second
                        // reading. It is counted and named; the rest of the batch goes on.
                        Err(error) => {
                            report.rejected += 1;
                            self.last_error = Some(error.code());
                            faulted = true;
                            continue;
                        }
                    }
                }
            };
            let rank = record_rank(&record);
            let urgent = rank.is_some_and(|r| r >= 2);
            let since = since.filter(|_| index == start).unwrap_or(now.as_f64());
            if (!urgent && room == 0) || urgent_room == 0 {
                // No room for it: it waits, decided, with the rest of its batch.
                self.held = Some(Held { batch, next: index, record, report, since });
                self.waiting.note(now.as_f64(), rank);
                return self
                    .pause(PollReport { paused: true, ..Default::default() }, "queue_capacity_no_events_accepted");
            }
            let code = match pipeline::admit(&mut self.manager, self.collector, record.clone(), now) {
                Ok(ack) if ack.accepted > 0 => {
                    if let Some(intel) = &self.intel {
                        let _ = intel.note_live_record_matches(&record, now.as_f64() as i64);
                    }
                    report.admitted += 1;
                    if urgent && room == 0 {
                        self.waiting.reserve_admitted = self.waiting.reserve_admitted.saturating_add(1);
                    }
                    room = room.saturating_sub(1);
                    urgent_room = urgent_room.saturating_sub(1);
                    continue;
                }
                Ok(_) => {
                    report.duplicates += 1;
                    continue;
                }
                Err(error) => error.code(),
            };
            // Only a held record that is being stored again has a first-failure time.
            let kind = match refusal(code) {
                Refusal::Unclear if now.as_f64() - since >= UNCLEAR_HOLD_SECONDS => {
                    self.skipped_after_wait = self.skipped_after_wait.saturating_add(1);
                    Refusal::Record
                }
                kind => kind,
            };
            if matches!(kind, Refusal::Record) {
                report.admission_errors += 1;
                self.last_error = Some(code);
                faulted = true;
                continue;
            }
            // The store's condition, not the alert's. Earlier records of the batch are stored
            // and this one is decided; keep both facts and carry on from here next time.
            self.held = Some(Held { batch, next: index, record, report, since });
            let waiting = PollReport { paused: true, ..Default::default() };
            if matches!(kind, Refusal::Full) {
                self.waiting.note(now.as_f64(), rank);
                return self.pause(waiting, code);
            }
            self.store_waits = self.store_waits.saturating_add(1);
            self.last_error = Some(code);
            return Ok(waiting);
        }
        self.admit_findings(now);
        let gaps = batch.gaps.clone();
        let (lines, oversize) = (batch.lines.len() as u64, u64::from(batch.oversize_lines));
        let position = self.follower.advance(batch)?;
        self.save_position(Unsaved { position, gaps, lines, oversize, report, faulted }, now)
    }

    /// Store what the correlator beside the alert file's rules found ([`crate::opt_in`]) as cases
    /// of their own, within the room any case of this input has. One with no room, or one the
    /// store cannot take now, waits for a later poll; the alerts themselves never wait for it.
    fn admit_findings(&mut self, now: Timestamp) {
        let Some(found) = self.opt_in.as_mut().map(|o| o.take()).filter(|f| !f.is_empty()) else { return };
        let mut kept = std::collections::VecDeque::new();
        for record in found {
            let (urgent_room, room) = self.free_slots().unwrap_or((0, 0));
            let urgent = record_rank(&record).is_some_and(|r| r >= 2);
            if (if urgent { urgent_room } else { room }) == 0 {
                kept.push_back(record);
                continue;
            }
            let stored = pipeline::admit(&mut self.manager, self.collector, record.clone(), now);
            let Some(opt_in) = &mut self.opt_in else { break };
            match stored {
                Ok(ack) => opt_in.note_admitted(ack.accepted > 0),
                Err(error) => match refusal(error.code()) {
                    Refusal::Full | Refusal::Wait => kept.push_back(record),
                    Refusal::Record | Refusal::Unclear => {
                        opt_in.note_refused();
                        self.last_error = Some(error.code());
                    }
                },
            }
        }
        if let Some(opt_in) = &mut self.opt_in {
            opt_in.put_back(kept);
        }
    }

    /// Wave 26C: one quiet-day tick and the settled spot audits' alerts into the hot queue
    /// ([`crate::feeds::Feeds::blackbox_audits`]). The day's attack check reads the hot queue's
    /// own `events` table, read only.
    fn blackbox_audits(&mut self, now: Timestamp) {
        let now_ms = (now.as_f64() * 1000.0).floor() as i64;
        let conn = self.manager.queue.0.db().conn();
        let had_attack = |floor: &str| {
            let day = crate::blackbox_pull::audit::utc_day(now_ms)?;
            crate::blackbox_pull::audit::had_attack_on_utc_day(conn, &day, floor)
        };
        let (records, error) = self.feeds.blackbox_audits(self.collector, had_attack, now);
        if error.is_some() {
            self.audit_cases.error = error;
        }
        self.audit_cases.waiting.extend(records);
        let over = self.audit_cases.waiting.len().saturating_sub(MAX_WAITING_AUDIT_CASES);
        self.audit_cases.waiting.drain(..over);
        self.audit_cases.dropped = self.audit_cases.dropped.saturating_add(over as u64);
        let mut kept = std::collections::VecDeque::new();
        while let Some(record) = self.audit_cases.waiting.pop_front() {
            let (urgent_room, room) = self.free_slots().unwrap_or((0, 0));
            let urgent = record_rank(&record).is_some_and(|r| r >= 2);
            if (if urgent { urgent_room } else { room }) == 0 {
                kept.push_back(record);
                continue;
            }
            match pipeline::admit(&mut self.manager, self.collector, record.clone(), now) {
                Ok(ack) => {
                    if ack.accepted > 0 {
                        self.audit_cases.admitted = self.audit_cases.admitted.saturating_add(1);
                    }
                }
                Err(error) => match refusal(error.code()) {
                    Refusal::Full | Refusal::Wait => kept.push_back(record),
                    Refusal::Record | Refusal::Unclear => {
                        self.audit_cases.refused = self.audit_cases.refused.saturating_add(1);
                        self.audit_cases.error = Some(error.code());
                    }
                },
            }
        }
        self.audit_cases.waiting = kept;
    }

    /// Saves the position of a batch whose cases are all stored, then whatever must never be
    /// ahead of that position: the engine's snapshot and the routine-session state. If the
    /// position cannot be saved it is kept and tried first by the next poll.
    fn save_position(&mut self, unsaved: Unsaved, now: Timestamp) -> Result<PollReport> {
        let r = &unsaved.report;
        let counts = [
            ("admitted", u64::from(r.admitted)),
            ("duplicates", u64::from(r.duplicates)),
            ("routine", u64::from(r.routine)),
            ("rejected", u64::from(r.rejected)),
            ("unclassified", u64::from(r.unclassified)),
            ("admission_errors", u64::from(r.admission_errors)),
        ];
        let saved = self.store.commit_with(
            &unsaved.position,
            &unsaved.gaps,
            unsaved.lines,
            unsaved.oversize,
            &counts,
            now.as_f64(),
        );
        if let Err(error) = saved {
            self.store_waits = self.store_waits.saturating_add(1);
            self.last_error = Some(error.code());
            self.unsaved = Some(unsaved);
            return Ok(PollReport { paused: true, ..Default::default() });
        }
        self.detect.save_if_due(&self.classifier.rules, now.as_f64() as u64);
        self.session_state.save(&self.classifier);
        // A whole batch is stored: nothing of the main input waits for room now.
        self.waiting.clear(now.as_f64());
        if !unsaved.faulted {
            // A whole batch is stored: whatever was wrong before is over.
            self.last_error = None;
        }
        Ok(unsaved.report)
    }

    /// True while reading is paused because the host is under pressure. The caller should then
    /// keep to its ordinary upkeep rhythm: extra upkeep is work the host has no room for.
    pub fn standing_back(&self) -> bool {
        self.pressure.as_ref().is_some_and(|monitor| monitor.paused_now())
    }

    fn pause(&mut self, mut report: PollReport, code: &'static str) -> Result<PollReport> {
        self.paused_polls = self.paused_polls.saturating_add(1);
        self.last_error = Some(code);
        report.paused = true;
        Ok(report)
    }

    /// Closes cases nobody will review, moves finished cases past the hot hold to the
    /// archive, saves detection state if due and rewrites `health.json`.
    pub fn upkeep(&mut self, now: Timestamp) -> Result<UpkeepReport> {
        let now = self.tick(now)?;
        let pressure_paused = self.pressure.as_ref().is_some_and(|m| m.paused_now());
        crate::closing::set_paused(self.manager.closing_slot(), pressure_paused);
        crate::actions::set_paused(self.manager.actions_slot(), pressure_paused);
        // Ends the cases nobody will ask a model about (all of them without a review budget),
        // collects a finished call and starts the next one when the budget and the permit allow.
        let front_running = self.front.as_ref().is_some_and(crate::live_front::FrontLine::call_running);
        // Line 3 goes first (`[review.action]` only): a round, when an action is on the table and
        // neither other line's call runs; it records only and performs nothing.
        let mut action_error = None;
        if let Some(action) = &mut self.action {
            let other_running = front_running || self.reviewer.call_running();
            if let Err(error) = action.pass(&mut self.manager, now, pressure_paused, other_running) {
                action_error = Some(error.code());
            }
        }
        let action_running = self.action.as_ref().is_some_and(crate::live_action::ActionLine::call_running);
        // Line 1 is on and neither in fault nor standing back (advice mode behind line 1 reads it).
        let front_answering = self.front.as_ref().is_some_and(|f| f.answering(now.as_f64()));
        let review =
            self.reviewer.pass(&mut self.manager, now, pressure_paused, front_running, front_answering, action_running);
        let (finished, mut review_error) = match review {
            Ok(finished) => (finished, None),
            Err(error) => (0, Some(error.code())),
        };
        review_error = review_error.or(action_error);
        // Line 1 asks about the cases the closing step decided; it changes nothing else.
        if let Some(front) = &mut self.front {
            let other_running = self.reviewer.call_running() || action_running;
            if let Err(error) = front.pass(&mut self.manager, now, pressure_paused, other_running) {
                review_error = review_error.or(Some(error.code()));
            }
        }
        if let Some(worker) = &mut self.fxbot {
            let paused = self.changes.as_ref().is_some_and(|c| c.overlay().models_paused == Some(true));
            worker.tick(self.manager.state_dir(), pressure_paused || paused);
        }
        // The quarantine engine, on a thread of its own: never waited for, never an upkeep error.
        self.quarantine.tick(now.as_f64(), pressure_paused);
        let mut would_notify_batches = 0u32;
        let mut notify_error = None;
        // Quiet hours (none unless set): a routine notification due inside the window waits for
        // its end, its row kept; a critical or urgent one never waits. Nothing without a window.
        if let Err(error) = self.quiet.hold_due(self.manager.queue.0.db_mut(), now.as_f64()) {
            notify_error = Some(error.code());
        }
        if let Some(publisher) = &mut self.publisher {
            use spud_notify::outbox::PublishStatus;
            // Time read again after each request (a monotonic count from here, added to `now`):
            // a slow request is measured against its batch's lease, and a later batch is
            // claimed at the time it is claimed, not at the start of the upkeep.
            let started = std::time::Instant::now();
            let mut elapsed = || started.elapsed().as_secs_f64();
            for _ in 0..NOTIFY_BATCHES_PER_UPKEEP {
                let status = match self.manager.publish_shadow(publisher, now, &mut elapsed) {
                    Ok(outcome) => outcome.status,
                    Err(error) => {
                        notify_error = Some(error.code());
                        break;
                    }
                };
                match status {
                    PublishStatus::Published => self.sent = self.sent.saturating_add(1),
                    PublishStatus::PublicationFailed => self.failed = self.failed.saturating_add(1),
                    PublishStatus::RateLimited => {
                        self.rate_limited = self.rate_limited.saturating_add(1);
                        break;
                    }
                    PublishStatus::Idle | PublishStatus::ProviderBackoff => break,
                }
            }
        } else {
            while would_notify_batches < NOTIFY_BATCHES_PER_UPKEEP {
                match self.manager.simulate_publication(OfflinePublication::TestAccepted, now) {
                    Ok(true) => would_notify_batches += 1,
                    Ok(false) => break,
                    Err(error) => {
                        notify_error = Some(error.code());
                        break;
                    }
                }
            }
        }
        self.would_notify_batches = self.would_notify_batches.saturating_add(u64::from(would_notify_batches));
        let mut archived = 0usize;
        let mut failed_step = review_error.or(notify_error);
        let mut sealed = Default::default();
        if !pressure_paused {
            if let Err(error) = crate::closing::upkeep(&mut self.manager, now) {
                failed_step = failed_step.or(Some(error.code()));
            }
            if let Err(error) = crate::phone_review::backfill(&mut self.manager) {
                failed_step = failed_step.or(Some(error.code()));
            }
            // Deferred closing decisions that are due: bounded, each in its own transaction;
            // a failure is counted in `closing` and never fails upkeep.
            crate::closing::decide_deferred(&mut self.manager, now);
            // Waits whose time is up, resolved by time alone; daily pruning. Never fails upkeep.
            crate::actions::upkeep(&mut self.manager, now);
            // The owner's answers from the console, as owner's checks. Never fails upkeep and
            // never touches the closing ledger.
            if let Some(owner) = &mut self.owner {
                owner.pass(&mut self.manager, now.as_f64());
            }
            // The coordinator's checks, and every new check matched with the closing ledger: a
            // disagreement with a would-close always counts against its class. Never fails upkeep.
            if let Some(checks) = &mut self.checks {
                checks.pass(&mut self.manager, now.as_f64());
            }
            for _ in 0..RETAIN_PASSES_PER_UPKEEP {
                match self.manager.retain(now, self.options.hot_seconds) {
                    Ok(0) => break,
                    Ok(moved) => archived = archived.saturating_add(moved),
                    Err(error) => {
                        failed_step = Some(error.code());
                        break;
                    }
                }
            }
            // Old agent records into sealed parts: bounded, and its failures are its own
            // (`feeds.agents.store.ageing`), so they never hold back the steps above.
            self.feeds.age_agents(now);
            // Wave 26C: the quiet-day spot audit (only with `[feeds.agents.quiet_day_audit]`
            // on), and the settled audits' alerts as cases, each waiting for room like any
            // finding; their notifications pass quiet hours like any other. Never fails upkeep.
            self.blackbox_audits(now);
            // The DNS summary snapshot, read again only when it changed; never fails upkeep.
            self.feeds.refresh_dns();
            // Periodic live posture evaluation (`[intel] posture_report_output`); never fails upkeep.
            if let Some(posture) = &mut self.posture
                && let Some((digest, alert)) = posture.poll(now.as_f64() as i64)
            {
                match pipeline::admit_from(
                    &mut self.manager,
                    crate::opt_in_posture::POSTURE_DECODER,
                    Some("posture"),
                    alert,
                    now,
                ) {
                    Ok(_) => posture.confirm_alerted(digest),
                    Err(e) => posture.record_alert_error(e.code()),
                }
            }
            sealed = match self.manager.seal_cases(now, self.options.seal_batch_records, SEAL_PARTS_PER_UPKEEP) {
                Ok(sealed) => sealed,
                Err(error) => {
                    failed_step = failed_step.or(Some(error.code()));
                    Default::default()
                }
            };
        }
        if failed_step.is_some() {
            self.upkeep_failures = self.upkeep_failures.saturating_add(1);
        }
        // Between polls the engine's state matches the saved position unless a batch is held
        // part-way or its position is still unsaved; then the snapshot must wait.
        if self.held.is_none() && self.unsaved.is_none() {
            self.detect.save_if_due(&self.classifier.rules, now.as_f64() as u64);
        }
        if let Some(decider) = &mut self.decider {
            decider.upkeep(now);
        }
        // Settings changed from the console: settle the change being checked, or take the next
        // request in. Never fails upkeep; outside the pressure pause so a change is always put
        // back in time, but no new request is taken while the manager stands back.
        let changed = match &mut self.changes {
            Some(changes) => Some(changes.pass(&mut self.manager, self.site, now.as_f64(), pressure_paused)),
            None => None,
        };
        if changed.is_some() {
            // Every pass: a model takes its place once the line in it has finished its call, and
            // the hour in force may also change in the stall checker's file.
            self.follow_console(now.as_f64());
            self.settings_follow(now.as_f64());
            // Quiet hours set from the console, in place of the notify file's (or put back).
            let console = self.changes.as_ref().and_then(|c| c.extensions().quiet_hours().copied());
            self.quiet.set_console(console);
        }
        // The settings file, if it is gone or what it would hold changed; never fails upkeep.
        self.settings.keep(now.as_f64());
        // The hot queue's bytes by part, every ten minutes; never fails upkeep.
        self.queue_parts.refresh(self.manager.queue.0.db().conn(), now.as_f64());
        // Free space, every ten minutes in the background; never fails upkeep.
        self.host.tick(now.as_f64());
        // The health record is how a failure is seen at all, so a failure to write it is kept
        // for the next record rather than ending the loop that would write that record.
        match self.write_health(now) {
            // The daily brief: the day log takes in the record just written, and yesterday's
            // brief is written in the background once the day has ended. Neither can fail upkeep.
            Ok(health) => {
                if let Some(changes) = &mut self.changes {
                    changes.observe(&health, now.as_f64());
                }
                self.day_log.observe(&health, now.as_f64());
                self.brief.note_build(self.day_log.build());
                self.brief.tick(now.as_f64(), pressure_paused, self.day_log.log());
            }
            Err(error) => failed_step = failed_step.or(Some(error.code())),
        }
        if failed_step.is_some() {
            self.upkeep_step_failures = self.upkeep_step_failures.saturating_add(1);
        }
        self.last_upkeep_error = failed_step;
        Ok(UpkeepReport {
            finished,
            would_notify_batches,
            archived,
            sealed_parts: sealed.parts,
            sealed_records: sealed.records,
            failed_step,
        })
    }

    /// Build from the same validated settings as the queue. Report the actual
    /// runtime count even if available parallelism changed during startup.
    pub fn build_runtime(&mut self) -> Result<tokio::runtime::Runtime> {
        let runtime = crate::site::resources::build_spudd_runtime(&self.program_host)?;
        self.worker_threads = runtime.metrics().num_workers();
        Ok(runtime)
    }

    /// The state this process would report now.
    pub fn health(&self, now: Timestamp) -> Result<serde_json::Value> {
        let position = self.follower.position();
        // Of the file being read. After a rotation that is the replaced file until it is
        // finished, so a large unread tail is visible instead of unknown.
        let bytes_behind = self.follower.unread_bytes();
        let finishing = self.follower.finishing_replaced_file();
        let (hot_cases, hot_bytes) = self.manager.hot_usage()?;
        let brief = serde_json::json!({
            "writer": self.brief.health(),
            "day_log": {"loaded": self.day_log.loaded, "save_failures": self.day_log.save_failures,
                        "last_error": self.day_log.last_error, "build": self.day_log.build()},
        });
        let feeds = self.feeds.health(now)?;
        let freshness = self.freshness.look(&feeds, now.as_f64());
        let mut health = serde_json::json!({
            "schema": "spudguard.shadow-live.health.v1",
            "generated_at": now.as_f64(),
            "host_resources": crate::site::resources::host_health(&self.program_host, self.worker_threads),
            "mode": "shadow_live",
            "publication": if self.publisher.is_some() { "shadow_notify" } else { "none" },
            "publication_role": self.publication_role().code(),
            "model": self.reviewer.model_label(),
            "review": self.reviewer.health(&self.manager, now),
            "execution": "none",
            "feeds": feeds,
            "freshness": freshness,
            "agent_devices": self.feeds.agent_devices(now),
            "agent_cases": match &self.decider {
                Some(decider) => decider.health(now),
                None => serde_json::json!({"mode": "off"}),
            },
            "closing": crate::closing::health(&self.manager, now),
            "playbooks": crate::playbook_shadow::health(&self.manager, now),
            "actions": crate::actions::health(&self.manager, now),
            "source": {"offset": position.offset, "bytes_behind": bytes_behind, "finishing_replaced_file": finishing},
            "counters": self.store.counters()?,
            "hot_cases": hot_cases,
            "hot_bytes": hot_bytes,
            "hot_capacity_events": LIVE_MAX_EVENTS,
            "hot_hold_seconds": self.options.hot_seconds,
            "hot_queue": self.queue_parts.health(&self.manager.queue.0),
            "notifications": {"sent": self.sent, "failed": self.failed, "rate_limited": self.rate_limited, "counter_scope": "since_start", "would_notify_batches_since_start": self.would_notify_batches, "by_state": self.manager.notification_states()?},
            "paused_polls": self.paused_polls,
            "started_at": self.started,
            "store_waits": self.store_waits,
            "holding_batch": self.held.is_some() || self.unsaved.is_some(),
            "poll_failures": self.poll_failures,
            "poll_failures_in_a_row": self.poll_failures_in_a_row,
            "upkeep_step_failures": self.upkeep_step_failures,
            "session_state": {"loaded": self.session_state.loaded, "save_failures": self.session_state.save_failures},
            "skipped_after_wait": self.skipped_after_wait,
            "last_error": self.last_error,
            "state_adopted_by_new_build": self.manager.adoptions()?,
            "cold": self.manager.cold_usage()?,
            "upkeep_failures": self.upkeep_failures,
            "last_upkeep_error": self.last_upkeep_error,
            "coverage_gaps": self.classifier.rules.coverage_gaps,
            "detection_state": self.detect.report(),
            "pressure": match &self.pressure {
                Some(m) => m.health_object(now.as_f64()),
                None => serde_json::json!({"enabled": false}),
            },
            "brief": brief,
            "settings": self.settings.health(),
        });
        if let Some(limit) = self.site.feeds().agents.as_ref().and_then(|input| input.new_cases_per_window)
            && let Some(cases) = health.get_mut("agent_cases").and_then(serde_json::Value::as_object_mut)
        {
            let admission = cases.entry("admission").or_insert_with(|| serde_json::json!({}));
            if let Some(admission) = admission.as_object_mut() {
                admission.insert("new_cases_per_window".into(), limit.into());
            }
        }
        // Keys the alert-file input's rule engine lost (processing seconds, its own clock). Put
        // here, not in the `json!` above, which is at the macro's recursion limit.
        if let Some(map) = health.as_object_mut() {
            let now_secs = u64::try_from(now.as_secs_floor()).unwrap_or(0);
            map.insert("history_key_losses".into(), crate::detect_state::key_losses(&self.classifier.rules, now_secs));
            // Free space and the backup: only once there is something to say (see host_watch).
            if let Some(disk) = self.host.disk_health() {
                map.insert("disk".into(), disk);
            }
            // What waits for room in the hot queue: the main input and each native input.
            // Only inputs that waited since start are listed, so the record stays small.
            let mut waiting = serde_json::Map::new();
            if self.waiting.since.is_some() || !self.waiting.waits.is_empty() || self.waiting.reserve_admitted > 0 {
                waiting.insert("main".into(), self.waiting.health(now.as_f64()));
            }
            // The sensors' own input (`[feeds.agents] cases = "on"`), like every other input.
            let agents = self.decider.as_ref().map(|d| ("agents", d.waiting(now.as_f64())));
            for (name, entry) in self.feeds.waiting(now.as_f64()).into_iter().chain(agents) {
                let waited = entry.get("waiting").and_then(serde_json::Value::as_bool) == Some(true);
                let ahead =
                    entry.get("urgent_ahead_admitted").and_then(serde_json::Value::as_u64).is_some_and(|n| n > 0);
                if waited || ahead {
                    waiting.insert(name.into(), entry);
                }
            }
            if !waiting.is_empty() {
                map.insert("input_waiting".into(), waiting.into());
            }
            if let Some(backup) = self.host.backup_health(now.as_f64()) {
                map.insert("backup".into(), backup);
            }
        }
        // Detection the owner turned on, beside the alert file's rules; absent when it is off.
        if let (Some(opt_in), Some(map)) = (&self.opt_in, health.as_object_mut()) {
            map.insert("opt_in_detection".into(), opt_in.health());
        }
        // The offline threat briefs, only with `[intel]`: which are held, how old, which refused.
        if let (Some(intel), Some(map)) = (&self.intel, health.as_object_mut()) {
            map.insert("intel".into(), intel.health(now.as_f64() as i64));
        }
        // Periodic live posture evaluator, only when `[intel] posture_report_output` is set.
        if let (Some(posture), Some(map)) = (&self.posture, health.as_object_mut()) {
            map.insert("posture".into(), posture.health());
        }
        // The quarantine engine's worker, once it has run a pass.
        if let (Some(quarantine), Some(map)) = (self.quarantine.health(), health.as_object_mut()) {
            map.insert("quarantine_upkeep".into(), quarantine);
        }
        // The case route's worker, only when it is configured: `status`, `mode`, `route_health`.
        if let (Some(worker), Some(map)) = (&self.fxbot, health.as_object_mut()) {
            let facts = self.front.as_ref().map(|f| f.route_facts(&self.manager, now.as_f64()));
            map.insert("fxbot_worker".into(), worker.health(facts.as_ref()));
        }
        // Line 1, only when the site file sets it: without it the record is exactly as before.
        if let (Some(front), Some(map)) = (&self.front, health.as_object_mut()) {
            map.insert("review_front".into(), front.health(&self.manager, now));
        }
        // Line 3, only when the site file sets it.
        if let (Some(action), Some(map)) = (&self.action, health.as_object_mut()) {
            map.insert("review_action".into(), action.health(&self.manager, now));
        }
        // The owner's answers, only with `[owner_answers]`.
        if let (Some(owner), Some(map)) = (&self.owner, health.as_object_mut()) {
            let mut owner_health = owner.health(&self.manager, now.as_f64());
            // Whether the owner's checks count towards a class's agreed samples (`[checks]`).
            if let Some(o) = owner_health.as_object_mut() {
                o.insert("counted".into(), self.count_owner.into());
            }
            map.insert("owner_checks".into(), owner_health);
        }
        // Checks by a person counted with who gave them, only with an inbox to read.
        if let (Some(checks), Some(map)) = (&self.checks, health.as_object_mut()) {
            map.insert("checks".into(), checks.health(&self.manager, now.as_f64()));
        }
        // Settings changed from the console, only with `[console_changes]`.
        if let (Some(changes), Some(map)) = (&self.changes, health.as_object_mut()) {
            map.insert("console_changes".into(), changes.health(&self.manager, now.as_f64()));
        }
        // Quiet hours, only once a window was in force or something was held.
        if let (Some(quiet), Some(map)) = (self.quiet.health(now.as_f64()), health.as_object_mut()) {
            map.insert("quiet_hours".into(), quiet);
        }
        // Spot audits' alerts as cases, only once one settled with something to say.
        if let (Some(audits), Some(map)) = (self.audit_cases.health(), health.as_object_mut()) {
            map.insert("blackbox_audit_cases".into(), audits);
        }
        // The record files' learning, only with one of their four inputs.
        let records = self.feeds.record_feeds_health();
        if let (false, Some(map)) = (records.is_null(), health.as_object_mut()) {
            map.insert("record_feeds".into(), records);
        }
        // The context files' store, only with one of their two inputs.
        let context = self.feeds.event_context_health();
        if let (false, Some(map)) = (context.is_null(), health.as_object_mut()) {
            map.insert("event_context".into(), context);
        }
        // The looks beside the rows that are not cases, from the hot queue (2026-11-28, R6).
        crate::row_looks::annotate(&mut health, self.manager.queue.0.db().conn(), now.as_f64());
        // Kept within what the stall checker reads, by construction (operations review F9).
        shorten_health(&mut health, HEALTH_LIMIT_BYTES);
        Ok(health)
    }

    fn write_health(&self, now: Timestamp) -> Result<serde_json::Value> {
        let path = health_path(&self.options.state);
        let health = self.health(now)?;
        let bytes = serde_json::to_vec(&health).map_err(|_| Error::new("health_encoding"))?;
        if !path.try_exists()? {
            spud_store::fs::create_private_file_excl(&path)?;
        }
        spud_store::fs::write_private_file_atomic(&path, &bytes)?;
        spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
        Ok(health)
    }

    /// Saves detection state and a last health record.
    pub fn close(mut self, now: Timestamp) -> Result<()> {
        let now = self.tick(now)?;
        // A batch held part-way, or stored without its position, leaves the engine ahead of
        // the position on disk. Its snapshot then stays where the position is.
        if self.held.is_none() && self.unsaved.is_none() {
            self.detect.flush(&self.classifier.rules, now.as_f64() as u64);
            self.session_state.save(&self.classifier);
        }
        if let Some(decider) = &mut self.decider {
            decider.close(&mut self.manager, now);
        }
        // A call still running is waited for (its own time limit bounds the wait) and kept.
        if let Err(error) = self.reviewer.finish(&mut self.manager, now) {
            self.last_upkeep_error = Some(error.code());
        }
        if let Some(front) = &mut self.front
            && let Err(error) = front.finish(&mut self.manager, now)
        {
            self.last_upkeep_error = Some(error.code());
        }
        if let Some(action) = &mut self.action {
            // The door's socket first: an open connection is closed, nothing more comes in.
            action.stop_door_transport();
            if let Err(error) = action.finish(&mut self.manager, now) {
                self.last_upkeep_error = Some(error.code());
            }
        }
        self.brief.finish(now.as_f64());
        self.day_log.save(now.as_f64());
        self.write_health(now).map(|_| ())
    }

    /// Note the wait after a quiet read (`--poll-ms`), which the loop around this keeps itself, so
    /// the settings file lists it. Written at once.
    pub fn note_poll_ms(&mut self, poll_ms: u64) {
        self.started_with.poll_ms = Some(poll_ms);
        self.settings.set(self.settings_now());
        self.settings.keep(self.clock);
    }

    /// Wait for a daily brief being written in the background and record it. For tests:
    /// upkeep collects it by itself on a later pass.
    #[doc(hidden)]
    pub fn finish_brief(&mut self, now: Timestamp) {
        self.brief.finish(now.as_f64());
    }

    /// Replace the projector the agent-records step uses. For tests: production uses
    /// `spud_ingest::agent_alert::project`. Does nothing when that step is off.
    #[doc(hidden)]
    pub fn with_agent_projector(mut self, projector: crate::agent_decide::Projector) -> Self {
        if let Some(decider) = &mut self.decider {
            decider.set_projector(projector);
        }
        self
    }

    /// Explicit injected transport for embedding and offline verification.
    pub fn with_publication_transport(mut self, transport: Box<dyn spud_notify::outbox::Transport>) -> Self {
        if let Some(changes) = &mut self.changes {
            changes.set_publishing(self.site, true);
        }
        self.publisher = Some(spud_notify::outbox::Notifier::new(crate::publication::ShadowTransport::new(
            transport,
            self.publication_role(),
        )));
        self.apply_modes();
        self
    }

    /// Inject a model service for hermetic verification, with its budget and permit. Embedders
    /// must enforce the configured client's single-completion contract and the site's deadline for
    /// one call (`[review] call_seconds`, 30 seconds when absent).
    pub fn with_review_transport(
        mut self,
        model: Box<dyn spud_ai::inference::transport::InferenceTransport + Send>,
        budget: crate::live_review::Budget,
        permit: crate::model_permit::PermitSettings,
    ) -> Result<Self> {
        // The site's `[review]` settings (version asked, machine facts) stay as opened.
        let settings = self.reviewer.settings().clone();
        let checks = self.reviewer.take_checks();
        self.reviewer = crate::live_review::Reviewer::injected(&mut self.manager, model, budget, permit, settings)?;
        if let Some(checks) = checks {
            self.reviewer.set_checks(checks, &mut self.manager)?;
        }
        Ok(self)
    }

    /// Put the scenario playbooks in shadow (`[ai_layers] enable_scenario_playbooks_shadow`) to
    /// these models. For tests and embedding: an answer is waited for, and the manager gives none.
    #[doc(hidden)]
    pub fn with_playbook_models(
        mut self,
        models: Box<dyn crate::opt_in_playbooks::PlaybookModels + Send>,
    ) -> Result<Self> {
        if self.reviewer.set_playbook_models(models) { Ok(self) } else { Err(Error::new("scenario_playbooks_not_set")) }
    }

    /// Give line 1 (`[review.front]` of the site file) this transport in place of the SSH gate,
    /// as the shipped `screen` profile, with the site's settings. For tests and embedding: the
    /// transport must keep the profile's time limit itself.
    pub fn with_front_transport(
        mut self,
        transport: Box<dyn spud_ai::inference::transport::InferenceTransport + Send>,
    ) -> Result<Self> {
        let checks = self.front.as_mut().and_then(crate::live_front::FrontLine::take_checks);
        let mut front = crate::live_front::FrontLine::injected(self.site, &mut self.manager, transport)?;
        if let Some(checks) = checks {
            front.set_checks(checks, &mut self.manager)?;
        }
        self.front = Some(front);
        Ok(self)
    }

    /// Tests only: line 1's injected transport stands for the pinned SSH gate, so case receipts
    /// are computed and kept for its answers as over that gate (what is sent is the same).
    #[doc(hidden)]
    #[must_use]
    pub fn front_as_pinned_gate(mut self) -> Self {
        if let Some(front) = &mut self.front {
            front.as_pinned_gate();
        }
        self
    }

    /// Wait for a case answer from line 1. With no worker the ordinary follow-loop timers drive progress.
    pub async fn wait_for_front_answer(&mut self) {
        match &mut self.front {
            Some(front) => front.wait_for_answer().await,
            None => std::future::pending().await,
        }
    }

    /// Record only a completed line 1 case using the manager's processing clock.
    pub fn collect_front_answer(&mut self, now: Timestamp) -> Result<()> {
        let now = self.tick(now)?;
        if let Some(front) = &mut self.front
            && let Err(error) = front.collect_if_ready(&mut self.manager, now.as_f64())
        {
            self.upkeep_step_failures = self.upkeep_step_failures.saturating_add(1);
            self.last_upkeep_error = Some(error.code());
        }
        Ok(())
    }

    /// Wait for line 1's running call and record its answer synchronously.
    #[doc(hidden)]
    pub fn finish_front(&mut self, now: Timestamp) -> Result<()> {
        match &mut self.front {
            Some(front) => front.finish(&mut self.manager, now),
            None => Ok(()),
        }
    }

    /// Give line 3 (`[review.action]` of the site file) this transport in place of the SSH gate,
    /// as a made-up `defense-big` profile, with the site's settings and this spacing after a round.
    /// For tests and embedding: the transport must keep the site's `call_seconds` itself.
    pub fn with_action_transport(
        mut self,
        transport: Box<dyn spud_ai::inference::transport::InferenceTransport + Send>,
        spacing_seconds: u32,
    ) -> Result<Self> {
        self.action =
            Some(crate::live_action::ActionLine::injected(self.site, &mut self.manager, transport, spacing_seconds)?);
        Ok(self)
    }

    /// Wait for line 3's running round and record it. For tests: upkeep collects it by itself on
    /// a later pass.
    #[doc(hidden)]
    pub fn finish_action(&mut self, now: Timestamp) -> Result<()> {
        match &mut self.action {
            Some(action) => action.finish(&mut self.manager, now),
            None => Ok(()),
        }
    }

    /// Answer one request of the harness door's driver (`[review.action] driver = "door"`; stage
    /// 5, step 19): the reply's canonical bytes, to send back in one frame. Every reply says
    /// `mode: "trial"` and `performs_nothing: true`. `Err` without the door's settings. This build
    /// has no socket: the transport slice and tests call this in the manager's own thread.
    pub fn door_request(&mut self, now: Timestamp, request: &[u8]) -> Result<Vec<u8>> {
        let now = self.tick(now)?;
        match &mut self.action {
            Some(action) => action.door_request(&mut self.manager, now, request),
            None => Err(Error::new("door_not_set")),
        }
    }

    /// Answer the requests waiting on the harness door's socket (at most `limit`), in this, the
    /// manager's own, thread. Never waits: the socket's thread only moves frames. Nothing without
    /// the door's socket.
    pub fn door_pump(&mut self, now: Timestamp, limit: usize) -> Result<usize> {
        let now = self.tick(now)?;
        match &mut self.action {
            Some(action) => action.door_pump(&mut self.manager, now, limit),
            None => Ok(0),
        }
    }

    /// Bind the harness door's socket (`[review.action.door] socket` and `peer_uid`) and start
    /// its thread. Only the manager's own loop calls this, so a rehearsal or any other command
    /// that opens the state binds nothing. False without those settings; a fault (the folder, the
    /// path) binds nothing and shows in health.
    pub fn start_door_transport(&mut self) -> bool {
        self.action
            .as_mut()
            .is_some_and(|a| a.start_door_transport(crate::live_action::door_socket::TestTransport::default()))
    }

    /// [`Live::start_door_transport`] for tests: the manager's user id as the peer check sees it
    /// (a test's driver runs as the manager's own user) and shorter budgets. The manager's binary
    /// never calls this.
    #[doc(hidden)]
    pub fn start_door_transport_for_test(&mut self, test: crate::live_action::door_socket::TestTransport) -> bool {
        self.action.as_mut().is_some_and(|a| a.start_door_transport(test))
    }

    /// What wakes the manager's loop when a request arrives on the door's socket.
    pub fn door_wake(&self) -> Option<std::sync::Arc<tokio::sync::Notify>> {
        self.action.as_ref().and_then(crate::live_action::ActionLine::door_wake)
    }

    /// Give the harness door an executor's test double, to show a verified undo end to end. For
    /// tests only: this build has no implementation of [`crate::live_action::door::DrillExecutor`]
    /// outside test code, and the manager's binary never calls this. `Err` without the door.
    #[doc(hidden)]
    pub fn with_drill_executor(mut self, drill: Box<dyn crate::live_action::door::DrillExecutor>) -> Result<Self> {
        let set = self.action.as_mut().is_some_and(|action| action.set_drill(drill));
        if set { Ok(self) } else { Err(Error::new("door_not_set")) }
    }

    /// Check this `known_hosts` file before every model call, as for an SSH gate. For tests: the
    /// injected service has no gate of its own.
    #[doc(hidden)]
    pub fn with_gate_known_hosts(mut self, path: std::path::PathBuf) -> Self {
        if let Some(action) = &mut self.action {
            action.set_gate_files(crate::model_permit::GateFiles { known_hosts: Some(path.clone()), identity: None });
        }
        self.reviewer.set_known_hosts(path);
        self
    }

    /// Check this identity file before every model call, as for an SSH gate. For tests.
    #[doc(hidden)]
    pub fn with_gate_identity(mut self, path: std::path::PathBuf) -> Self {
        self.reviewer.set_gate_identity(path);
        self
    }

    /// Wait for a model call that is running and let its answer reach the case. For tests:
    /// upkeep collects it by itself on a later pass.
    #[doc(hidden)]
    pub fn finish_review(&mut self, now: Timestamp) -> Result<u32> {
        self.reviewer.finish(&mut self.manager, now)
    }

    /// The manager behind this follower, for read-only inspection.
    pub fn manager(&self) -> &Manager {
        &self.manager
    }
}

/// Where a live-shadow state directory keeps its health record.
pub fn health_path(state: &Path) -> PathBuf {
    state.join("health.json")
}
