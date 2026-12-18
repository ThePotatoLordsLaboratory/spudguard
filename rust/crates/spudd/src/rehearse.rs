//! Rehearse opening a backup of live state with this build before a real upgrade.
//!
//! **Large stores.** A store copied on its own that may be absent from a snapshot (the two
//! detection states and the agent evidence store, [`crate::live_backup::LEAVABLE_MEMBERS`]) and is
//! larger than [`COPY_THRESHOLD_BYTES`] (its main file and write-ahead log) is not copied whole.
//! Instead, before the copy and outside any hold:
//! 1. its layout is read from the live file opened read-only, in one short read transaction
//!    (never a write lock; the store's write-ahead log is the manager's and is left as it is):
//!    the layout version (`user_version`), every table, index, view and trigger, page size,
//!    automatic vacuum, application id, and the rows of its layout tables (`schema_version`, the
//!    record of numbered migrations, and any `*_meta` table);
//! 2. a copy of that layout with no other rows is opened with this build exactly as the manager
//!    opens the store on start (only for a store this build knows how to open: the evidence
//!    store); a refusal fails the rehearsal, and a change to the layout means this build would
//!    migrate the store on open;
//! 3. when it would, the migration is rehearsed on a second copy of the layout holding at most
//!    [`SAMPLE_ROWS`] rows of every other table (at most [`SAMPLE_MAX_BYTES`] in all, read in one
//!    more short read transaction), timed, checked whole and compared with step 2; the full
//!    migration is not timed;
//! 4. the copy of the state the rehearsal restores gets the empty copy of the layout in its
//!    place, so this build's polls run on a state that has the store.
//!
//! The sealed evidence parts only that store names are not copied either. Every other store is
//! copied, restored and opened as before. The report says per store how it was handled, and
//! which comparisons were not made because a store was not copied whole (`not_compared`).
use crate::{
    Error, Result,
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, DEFAULT_SEAL_BATCH_RECORDS, Live, LiveOptions},
    live_backup::{BackupOptions, Counts, RehearsalCopy, backup_for_rehearsal, restore_snapshot, verify_snapshot},
    site::SiteConfig,
};
use serde::Serialize;
use spud_proto::types::Timestamp;
use spud_store::{
    Create, DbPath, OpenOptions, open_rw,
    rusqlite::{self, Connection},
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const REHEARSAL_DIR: &str = "shadow-manager-rehearsal";
/// A store copied on its own that may be absent from a snapshot and is larger than this (its
/// main file and write-ahead log) is not copied whole: its layout is checked instead (module
/// notes). 64 MiB: four times the largest of the small stores measured on the running
/// deployment (under 15 MB each), far below the evidence store (hundreds of MB, growing daily),
/// and a store of this size copies in about half a minute at the slowest copy rate the backup
/// allows (2 MiB a second, [`crate::live_backup::SINGLE_MIN_BYTES_PER_SECOND`]).
pub const COPY_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
/// Rows of each table the migration rehearsal copies from a large store. 256 rows give every
/// statement of a migration real rows of every shape the manager writes (rows with and without
/// optional members, several devices and days) while the copy stays a few megabytes and its
/// read transaction short; a migration's cost grows with the rows, so its full time is not
/// claimed from the sample.
pub const SAMPLE_ROWS: u64 = 256;
/// Most bytes of row values that sample copies in all (a record can be tens of kilobytes): the
/// copy stops taking rows when it is reached.
pub const SAMPLE_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Most rows of one layout table copied into a stand-in; a store with more is refused.
const LAYOUT_TABLE_ROWS: usize = 1024;
/// The way a store copied whole is handled.
pub const COPIED: &str = "copied";
/// The way a store over the threshold is handled: its layout checked, a sample migrated when
/// this build would migrate it, an empty copy of its layout in the rehearsal's state.
pub const LAYOUT_CHECKED: &str = "layout_checked";
/// Times the copy of the running state is tried before the rehearsal gives up on a file being
/// written while it is copied.
pub const BACKUP_ATTEMPTS: u32 = 5;
/// The wait before the second attempt; it doubles before each later one (0.2, 0.4, 0.8, 1.6 s).
pub const FIRST_RETRY_MS: u64 = 200;
/// Codes of a copy that met the manager writing, not a fault: tried again with a fresh copy.
/// `backup_busy`: a store was locked longer than the copy may wait, or (before this build) a
/// write-ahead-log store kept changing; `backup_member_vanished`: a file was replaced or set
/// aside between looking at the state and copying it; `backup_evidence_part_missing`: an
/// evidence part named by the store's copy expired before its file was copied.
pub const TRANSIENT_CODES: [&str; 3] = ["backup_busy", crate::live_backup::VANISHED, "backup_evidence_part_missing"];
const EMPTY_SOURCE: &str = "rehearsal-alerts.json";

/// What one copy attempt that did not finish met.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FailedAttempt {
    /// The code it stopped with.
    pub code: &'static str,
    /// The name (only the name) of the file it was copying, when a file made it stop.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Milliseconds it waited to get into the consistent read, when it got that far.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    /// Milliseconds it held the consistent read, when it got in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_ms: Option<u64>,
}

/// How the rehearsal handled one store of the state (codes, sizes and milliseconds only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct StoreOut {
    /// [`COPIED`] or [`LAYOUT_CHECKED`].
    pub way: &'static str,
    /// Bytes of its main file and write-ahead log when the rehearsal looked at it.
    pub bytes: u64,
    /// Milliseconds: copying it (for a store of the consistent read, the time its pages took
    /// inside the hold), or reading its layout, making the copies of it and opening them with
    /// this build, the migration of the sample included.
    pub ms: u64,
    /// Its layout version (`PRAGMA user_version`). Layout checked only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout_version: Option<i64>,
    /// Numbered migrations it records (`schema_version` rows). Layout checked only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migrations_recorded: Option<u64>,
    /// `accepted` (this build opens it and changes nothing), `accepted_with_migration` (this
    /// build would change its layout on open), or `not_known_to_this_build` (no open routine for
    /// this store: only its layout was read and copied). Layout checked only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_check: Option<&'static str>,
    /// Rows and bytes of row values the migration rehearsal copied (with a migration only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_rows: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_bytes: Option<u64>,
    /// Milliseconds the migration took on the sample (with a migration only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migration_ms: Option<u64>,
    /// `false`: the full migration was not timed, only the sample's (with a migration only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_migration_timed: Option<bool>,
    /// What the rehearsal's state holds in its place: `empty_with_its_layout`. Layout checked
    /// only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stand_in: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CountsOut {
    pub hot_cases: u64,
    pub archived_waiting: u64,
    pub sealed_cases: u64,
}

/// What `spudd rehearse-upgrade` prints as its last line, one JSON object.
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RehearseReport {
    /// `ok` or `failed`.
    pub status: &'static str,
    /// On failure, the code (kept for callers of the build before; equal to `code`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// On failure, the code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
    /// On failure of a wrapped rehearsal step (`rehearse_verify_failed`,
    /// `rehearse_restore_failed`, `rehearse_source`, `rehearse_poll_failed`,
    /// `rehearse_upkeep_failed`, `rehearse_close_failed`), the underlying stable error code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    /// On failure, the name (only the name) of the file it was copying when it gave up, when a
    /// file made it give up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Copies of the running state tried (at most [`BACKUP_ATTEMPTS`]; 0 when refused before).
    pub attempts: u32,
    /// Every copy attempt that did not finish, in order (at most [`BACKUP_ATTEMPTS`]): what it
    /// met. Empty when the first attempt finished or nothing was copied. On a failed run the last
    /// entry is the attempt that gave up.
    pub failed_attempts: Vec<FailedAttempt>,
    pub counts: CountsOut,
    pub adopted_from_other_build: bool,
    /// Milliseconds the copy that passed kept the manager's writers waiting (0 when none passed).
    pub hold_ms: u64,
    /// Milliseconds the copy that passed waited to get into its consistent read, holding nothing.
    pub wait_ms: u64,
    /// Tries that copy made to take every read lock at once.
    pub wait_tries: u64,
    /// Milliseconds of its hold spent copying each store, by file name.
    pub hold_parts: BTreeMap<String, u64>,
    /// Milliseconds after its hold spent making those copies plain files and syncing them.
    pub after_hold_ms: u64,
    pub build: String,
    /// The site's limit for one model call in seconds (`[review] call_seconds`, 30 when absent),
    /// as this build read the site file. Left out when the site file was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_call_seconds: Option<u64>,
    /// The size above which a store that may be left out is not copied whole
    /// ([`COPY_THRESHOLD_BYTES`]).
    pub copy_threshold_bytes: u64,
    /// Each store of the state the rehearsal looked at, by file name: how it was handled. Empty
    /// when refused before.
    pub stores: BTreeMap<String, StoreOut>,
    /// Comparisons the rehearsal did not make because a store was not copied whole, as codes
    /// (`<store>:integrity_check`, `agent-evidence.sqlite:records_agree`, `counts.evidence_parts`,
    /// ...). Never reported as matching. Empty when every store was copied.
    pub not_compared: Vec<String>,
    /// The stores the new build opens beside the queue with the site's inputs, opened on the copy
    /// with their own openers (operations review F2). Empty without `[feeds.agents]`.
    pub opened_with_inputs: Vec<String>,
}

impl RehearseReport {
    /// A failure before anything was copied (the command line, the site file, the clock).
    pub fn refused(code: &'static str, file: Option<String>) -> Self {
        Self {
            status: "failed",
            reason: Some(code),
            code: Some(code),
            cause: None,
            file,
            attempts: 0,
            failed_attempts: Vec::new(),
            counts: CountsOut { hot_cases: 0, archived_waiting: 0, sealed_cases: 0 },
            adopted_from_other_build: false,
            hold_ms: 0,
            wait_ms: 0,
            wait_tries: 0,
            hold_parts: BTreeMap::new(),
            after_hold_ms: 0,
            build: format!("spudd {}", env!("CARGO_PKG_VERSION")),
            review_call_seconds: None,
            copy_threshold_bytes: COPY_THRESHOLD_BYTES,
            stores: BTreeMap::new(),
            not_compared: Vec::new(),
            opened_with_inputs: Vec::new(),
        }
    }
}

fn plain_absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::new("rehearse_absolute_path"));
    }
    Ok(())
}

fn scratch_ready(scratch: &Path, state: &Path) -> Result<()> {
    plain_absolute(scratch)?;
    plain_absolute(state)?;
    spud_store::fs::check_private_dir(scratch)?;
    let meta = fs::symlink_metadata(scratch).map_err(|_| Error::new("rehearse_scratch"))?;
    if meta.file_type().is_symlink() || meta.mode() & 0o077 != 0 {
        return Err(Error::new("rehearse_scratch_permissions"));
    }
    if fs::read_dir(scratch).map_err(|_| Error::new("rehearse_scratch"))?.next().is_some() {
        return Err(Error::new("rehearse_scratch_not_empty"));
    }
    if scratch.starts_with(state) || state.starts_with(scratch) {
        return Err(Error::new("rehearse_scratch_inside_state"));
    }
    Ok(())
}

fn counts_out(c: Counts) -> CountsOut {
    CountsOut { hot_cases: c.hot_cases, archived_waiting: c.cold_waiting, sealed_cases: c.sealed_records }
}

fn health_counts(health: &serde_json::Value) -> Result<CountsOut> {
    let hot = health
        .get("hot_cases")
        .and_then(|v| v.as_object())
        .map(|m| m.values().filter_map(|v| v.as_u64()).fold(0u64, |a, b| a.saturating_add(b)))
        .unwrap_or(0);
    let archived = health.get("cold").and_then(|c| c.get("waiting_records")).and_then(|v| v.as_u64()).unwrap_or(0);
    let sealed = health.get("cold").and_then(|c| c.get("sealed_records")).and_then(|v| v.as_u64()).unwrap_or(0);
    Ok(CountsOut { hot_cases: hot, archived_waiting: archived, sealed_cases: sealed })
}

fn clear_scratch(scratch: &Path) {
    let Ok(mut entries) = fs::read_dir(scratch) else { return };
    while let Some(entry) = entries.next().transpose().ok().flatten() {
        let path = entry.path();
        let symlink = entry.file_type().map(|t| t.is_symlink()).unwrap_or(true);
        if path.is_dir() && !symlink {
            let _ = spud_backup::files::remove_tree(&path);
        } else if !symlink {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Back up live state into `scratch`, restore a copy and run a few polls with this build.
pub fn rehearse_upgrade(state: &Path, site: &SiteConfig, scratch: &Path, polls: u32, now: i64) -> RehearseReport {
    rehearse_upgrade_with(state, site, scratch, polls, &BackupOptions::new(now))
}

/// [`rehearse_upgrade`] with the copy's bounds given (tests). `options.now` is the time used.
#[doc(hidden)]
pub fn rehearse_upgrade_with(
    state: &Path,
    site: &SiteConfig,
    scratch: &Path,
    polls: u32,
    options: &BackupOptions,
) -> RehearseReport {
    rehearse_upgrade_with_threshold(state, site, scratch, polls, options, COPY_THRESHOLD_BYTES)
}

/// [`rehearse_upgrade_with`] with the size above which a store that may be left out is not
/// copied whole given (tests; the command always uses [`COPY_THRESHOLD_BYTES`]).
#[doc(hidden)]
pub fn rehearse_upgrade_with_threshold(
    state: &Path,
    site: &SiteConfig,
    scratch: &Path,
    polls: u32,
    options: &BackupOptions,
    threshold: u64,
) -> RehearseReport {
    let now = options.now;
    let build = format!("spudd {}", env!("CARGO_PKG_VERSION"));
    let attempts = std::cell::Cell::new(0u32);
    let cause: std::cell::Cell<Option<&'static str>> = std::cell::Cell::new(None);
    let file: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    let failed: std::cell::RefCell<Vec<FailedAttempt>> = std::cell::RefCell::new(Vec::new());
    // How the copy that passed was taken; empty until one passes.
    let timing: std::cell::RefCell<Timing> = std::cell::RefCell::new(Timing::default());
    // How each store was handled, and what was not compared; filled as the rehearsal goes.
    let stores: std::cell::RefCell<BTreeMap<String, StoreOut>> = std::cell::RefCell::new(BTreeMap::new());
    let not_compared: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let report = |reason: &'static str, counts: CountsOut, hold_ms: u64| RehearseReport {
        status: "failed",
        reason: Some(reason),
        code: Some(reason),
        cause: cause.get(),
        file: file.borrow().clone(),
        attempts: attempts.get(),
        failed_attempts: failed.borrow().clone(),
        counts,
        adopted_from_other_build: false,
        hold_ms,
        wait_ms: timing.borrow().wait_ms,
        wait_tries: timing.borrow().wait_tries,
        hold_parts: timing.borrow().hold_parts.clone(),
        after_hold_ms: timing.borrow().after_hold_ms,
        build: build.clone(),
        review_call_seconds: Some(site.review().call_seconds),
        copy_threshold_bytes: threshold,
        stores: stores.borrow().clone(),
        not_compared: not_compared.borrow().clone(),
        opened_with_inputs: Vec::new(),
    };
    // Nothing in the scratch directory is ours until it has passed its checks. A refusal
    // leaves the directory exactly as it was: it may be a path given by mistake.
    let refuse =
        |reason: &'static str| report(reason, CountsOut { hot_cases: 0, archived_waiting: 0, sealed_cases: 0 }, 0);
    let collector = site.collector_id();
    if collector.is_empty() {
        return refuse("collector_required");
    }
    if !(1..=100).contains(&polls) {
        return refuse("rehearse_polls");
    }
    if let Err(e) = scratch_ready(scratch, state) {
        return refuse(e.code());
    }
    // From here on everything in the scratch directory was put there by this run.
    let fail = |reason: &'static str, counts: CountsOut, hold_ms: u64| {
        clear_scratch(scratch);
        report(reason, counts, hold_ms)
    };
    let zero = || CountsOut { hot_cases: 0, archived_waiting: 0, sealed_cases: 0 };
    // Stores too large to copy whole: their layout is checked first, outside any hold.
    let mut stand_ins: Vec<(&'static str, std::path::PathBuf)> = Vec::new();
    for (name, path) in crate::live_backup::store_paths(state) {
        let bytes = crate::live_backup::store_bytes(&path);
        if !crate::live_backup::LEAVABLE_MEMBERS.contains(&name) || bytes <= threshold || !path.exists() {
            continue;
        }
        let k = stand_ins.len();
        match check_layout(name, &path, bytes, site, scratch, k, now) {
            Ok((out, stand_in)) => {
                stores.borrow_mut().insert(name.to_owned(), out);
                not_compared.borrow_mut().extend(left_uncompared(name));
                stand_ins.push((name, stand_in));
            }
            Err(e) => {
                *file.borrow_mut() = Some(name.to_owned());
                return fail(e.code(), zero(), 0);
            }
        }
    }
    let leave_out: Vec<&str> = stand_ins.iter().map(|(n, _)| *n).collect();
    let copied = copy_with_retries(state, scratch, options, &leave_out, &attempts, &mut failed.borrow_mut());
    let RehearsalCopy { report: backup, single_ms } = match copied {
        Ok(copy) => copy,
        Err((e, name)) => {
            *file.borrow_mut() = name;
            return fail(e.code(), zero(), 0);
        }
    };
    // Every store copied whole, with its size and the time its copy took.
    for (name, path) in crate::live_backup::store_paths(state) {
        // A member of the consistent read: its copy before the hold and in it.
        let held = backup
            .hold_parts
            .get(name)
            .map(|ms| ms.saturating_add(backup.pre_copy_parts.get(name).copied().unwrap_or(0)));
        let ms = single_ms.get(name).copied().or(held);
        if let Some(ms) = ms {
            let bytes = crate::live_backup::store_bytes(&path);
            stores.borrow_mut().insert(name.to_owned(), StoreOut { way: COPIED, bytes, ms, ..StoreOut::default() });
        }
    }
    let expected = counts_out(backup.counts);
    let hold_ms = backup.hold_ms;
    *timing.borrow_mut() = Timing {
        wait_ms: backup.wait_ms,
        wait_tries: backup.wait_tries,
        hold_parts: backup.hold_parts.clone(),
        after_hold_ms: backup.after_hold_ms,
    };
    if let Err(e) = verify_snapshot(&backup.snapshot, false) {
        cause.set(Some(e.code()));
        return fail("rehearse_verify_failed", expected, hold_ms);
    }
    let rehearsal_state = scratch.join(REHEARSAL_DIR);
    if let Err(e) = restore_snapshot(&backup.snapshot, &rehearsal_state) {
        cause.set(Some(e.code()));
        return fail("rehearse_restore_failed", expected, hold_ms);
    }
    // A store not copied whole: the empty copy of its layout takes its place.
    for (name, stand_in) in &stand_ins {
        if fs::rename(stand_in, rehearsal_state.join(name)).is_err() {
            *file.borrow_mut() = Some((*name).to_owned());
            return fail("rehearse_stand_in_failed", expected, hold_ms);
        }
    }
    let source = scratch.join(EMPTY_SOURCE);
    if let Err(e) = spud_store::fs::create_private_file_excl(&source) {
        cause.set(Some(e.code()));
        return fail("rehearse_source", expected, hold_ms);
    }
    let full_site = site;
    let site = site.without_feeds();
    let timestamp = match Timestamp::from_secs(now) {
        Ok(t) => t,
        Err(e) => return fail(e.code(), expected, hold_ms),
    };
    let live_options = LiveOptions {
        source,
        review: None,
        publication: Default::default(),
        state: rehearsal_state.clone(),
        start: Start::Beginning,
        hot_seconds: 6 * 3600,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: DEFAULT_SEAL_BATCH_RECORDS,
        pressure: None,
    };
    let mut live = match Live::open(live_options, &site, collector, timestamp) {
        Ok(l) => l,
        Err(e) => return fail(e.code(), expected, hold_ms),
    };
    for step in 0..polls {
        let at = Timestamp::from_secs(now + i64::from(step)).unwrap_or(timestamp);
        if let Err(e) = live.poll(at) {
            cause.set(Some(e.code()));
            return fail("rehearse_poll_failed", expected, hold_ms);
        }
    }
    let upkeep_at = Timestamp::from_secs(now + i64::from(polls)).unwrap_or(timestamp);
    if let Err(e) = live.upkeep(upkeep_at) {
        cause.set(Some(e.code()));
        return fail("rehearse_upkeep_failed", expected, hold_ms);
    }
    let health = match live.health(upkeep_at) {
        Ok(h) => h,
        Err(e) => return fail(e.code(), expected, hold_ms),
    };
    if let Err(e) = live.close(upkeep_at) {
        cause.set(Some(e.code()));
        return fail("rehearse_close_failed", expected, hold_ms);
    }
    // Every store the new build opens beside the queue when it runs with the site's inputs,
    // opened on the copy with its own opener and the full site (operations review F2): the
    // inputs themselves are never opened here, so their live files are not touched.
    let opened = match open_input_stores(&rehearsal_state, full_site, now) {
        Ok(opened) => opened,
        Err((name, code)) => {
            *file.borrow_mut() = Some(name.to_owned());
            return fail(code, expected, hold_ms);
        }
    };
    let actual = match health_counts(&health) {
        Ok(c) => c,
        Err(e) => return fail(e.code(), expected, hold_ms),
    };
    // Upkeep during the rehearsal may move a finished case from one store to the next, as it
    // does every half minute in the running manager. No case may appear or vanish.
    let total = |c: &CountsOut| c.hot_cases.saturating_add(c.archived_waiting).saturating_add(c.sealed_cases);
    if total(&actual) != total(&expected) {
        return fail("rehearse_count_mismatch", actual, hold_ms);
    }
    let last_error = health.get("last_error").map(|v| !v.is_null()).unwrap_or(false);
    let upkeep_error = health.get("last_upkeep_error").map(|v| !v.is_null()).unwrap_or(false);
    if last_error || upkeep_error {
        return fail("rehearse_health_error", actual, hold_ms);
    }
    let adopted = health.get("state_adopted_by_new_build").and_then(|v| v.as_i64()).unwrap_or(0) > 0;
    clear_scratch(scratch);
    RehearseReport {
        status: "ok",
        reason: None,
        code: None,
        cause: None,
        file: None,
        attempts: attempts.get(),
        failed_attempts: failed.into_inner(),
        counts: actual,
        adopted_from_other_build: adopted,
        hold_ms,
        wait_ms: backup.wait_ms,
        wait_tries: backup.wait_tries,
        hold_parts: backup.hold_parts,
        after_hold_ms: backup.after_hold_ms,
        build,
        review_call_seconds: Some(site.review().call_seconds),
        copy_threshold_bytes: threshold,
        stores: stores.into_inner(),
        not_compared: not_compared.into_inner(),
        opened_with_inputs: opened,
    }
}

/// Open, on the rehearsal's copy `state`, every store the new build opens when it runs with the
/// site's inputs, each with its own opener: the agent evidence store (with the full site, so its
/// decision, folding and network tables are made or migrated as on start), the action ledger and
/// the agent input's rule-engine state (only with `[feeds.agents] cases`). A store the copy does
/// not have is made by the opener, as on a first start. Returns the stores opened; the first
/// refusal is returned with the store's name and its code (`rehearse_store_refused` when the code
/// says nothing more).
fn open_input_stores(
    state: &Path,
    site: &SiteConfig,
    now: i64,
) -> std::result::Result<Vec<String>, (&'static str, &'static str)> {
    let mut opened = Vec::new();
    let Some(agents) = site.feeds().agents.as_ref() else { return Ok(opened) };
    let at = now as f64;
    let evidence = crate::agent_feed::EVIDENCE_DB;
    crate::agent_feed::open_as_this_build(&state.join(evidence), site, at).map_err(|e| (evidence, e.code()))?;
    opened.push(evidence.to_owned());
    if agents.cases != crate::agent_decide::CasesMode::Off {
        let actions = crate::actions::ACTIONS_FILE;
        let ts = Timestamp::from_secs(now).map_err(|_| (actions, "rehearse_store_refused"))?;
        crate::actions::open_ledger_as_this_build(&state.join(actions), ts).map_err(|e| (actions, e.code()))?;
        opened.push(actions.to_owned());
        let detect = crate::agent_decide::DETECT_DB;
        crate::agent_decide::open_detect_as_this_build(state, site, u64::try_from(now).unwrap_or(0))
            .map_err(|e| (detect, e.code()))?;
        opened.push(detect.to_owned());
    }
    Ok(opened)
}

#[derive(Default)]
struct Timing {
    wait_ms: u64,
    wait_tries: u64,
    hold_parts: BTreeMap<String, u64>,
    after_hold_ms: u64,
}

/// Copy the running state, again (from scratch) when the copy met the manager writing
/// ([`TRANSIENT_CODES`]), at most [`BACKUP_ATTEMPTS`] times. Each attempt keeps the running
/// manager waiting no longer than one backup does; a failed attempt leaves only its own
/// unpublished copy, which it removes (parts already copied stay in the scratch object store,
/// checked, and are reused). Every attempt that does not finish is noted in `failed`.
fn copy_with_retries(
    state: &Path,
    scratch: &Path,
    options: &BackupOptions,
    leave_out: &[&str],
    attempts: &std::cell::Cell<u32>,
    failed: &mut Vec<FailedAttempt>,
) -> std::result::Result<RehearsalCopy, (Error, Option<String>)> {
    let mut wait = FIRST_RETRY_MS;
    loop {
        attempts.set(attempts.get() + 1);
        match backup_for_rehearsal(state, scratch, options, leave_out) {
            Ok(report) => return Ok(report),
            Err(stopped) => {
                let (error, name) = (stopped.error, stopped.file);
                failed.push(FailedAttempt {
                    code: error.code(),
                    file: name.clone(),
                    wait_ms: stopped.wait_ms,
                    hold_ms: stopped.hold_ms,
                });
                if !(TRANSIENT_CODES.contains(&error.code()) && attempts.get() < BACKUP_ATTEMPTS) {
                    return Err((error, name));
                }
                std::thread::sleep(std::time::Duration::from_millis(wait));
                wait = wait.saturating_mul(2);
            }
        }
    }
}

// ------------------------------------------------------------------------- large stores

type Row = Vec<rusqlite::types::Value>;

/// What a store's layout is: everything an empty copy of it needs, and what this build's open
/// may change.
#[derive(Clone, Debug, PartialEq)]
struct Layout {
    user_version: i64,
    application_id: i64,
    page_size: i64,
    auto_vacuum: i64,
    /// Every table, index, view and trigger but SQLite's own, in the order they were made:
    /// (type, name, table, statement).
    objects: Vec<(String, String, String, String)>,
    /// The columns (not hidden) of each table.
    columns: BTreeMap<String, Vec<String>>,
    /// The rows of its layout tables ([`is_layout_table`]).
    layout_rows: BTreeMap<String, Vec<Row>>,
}

impl Layout {
    /// The same layout: version, application id, objects (in any order) and layout rows.
    fn same_as(&self, other: &Layout) -> bool {
        let sorted = |l: &Layout| {
            let mut objects = l.objects.clone();
            objects.sort();
            objects
        };
        self.user_version == other.user_version
            && self.application_id == other.application_id
            && sorted(self) == sorted(other)
            && self.layout_rows == other.layout_rows
    }

    fn migrations(&self) -> u64 {
        self.layout_rows.get("schema_version").map_or(0, |rows| u64::try_from(rows.len()).unwrap_or(u64::MAX))
    }
}

/// A table whose rows describe the layout: `schema_version` (the record of numbered
/// migrations) and a store's own `*_meta` table.
fn is_layout_table(name: &str) -> bool {
    name == "schema_version" || name.ends_with("_meta")
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Bytes of one value, as the sample's budget counts them.
fn value_bytes(v: &rusqlite::types::Value) -> u64 {
    use rusqlite::types::Value;
    match v {
        Value::Null => 0,
        Value::Integer(_) | Value::Real(_) => 8,
        Value::Text(t) => u64::try_from(t.len()).unwrap_or(u64::MAX),
        Value::Blob(b) => u64::try_from(b.len()).unwrap_or(u64::MAX),
    }
}

/// The layout of the store at `path`, read in one read transaction of a read-only connection:
/// no write lock is taken, and a store in write-ahead-log mode keeps its writers going.
fn read_layout(path: &Path) -> Result<Layout> {
    let options = OpenOptions { busy_timeout: crate::live_backup::LOCK_WAIT, ..OpenOptions::read_only() };
    let db = spud_store::open_ro(&DbPath::new(path)?, &options)?;
    db.execute_batch("BEGIN")?;
    let read = layout_in(&db);
    let _ = db.execute_batch("ROLLBACK");
    db.close()?;
    read
}

fn layout_in(conn: &Connection) -> Result<Layout> {
    let pragma = |p: &str| -> Result<i64> { Ok(conn.query_row(&format!("PRAGMA {p}"), [], |r| r.get(0))?) };
    let objects: Vec<(String, String, String, String)> = {
        let mut statement = conn.prepare(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE sql IS NOT NULL \
             AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY rowid",
        )?;
        let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let mut columns = BTreeMap::new();
    let mut layout_rows = BTreeMap::new();
    for (kind, name, _, _) in &objects {
        if kind != "table" {
            continue;
        }
        let names: Vec<String> = {
            let mut statement = conn.prepare("SELECT name FROM pragma_table_xinfo(?1) WHERE hidden=0 ORDER BY cid")?;
            let rows = statement.query_map([name], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        if is_layout_table(name) && !names.is_empty() {
            let list = names.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(",");
            let mut statement =
                conn.prepare(&format!("SELECT {list} FROM {} ORDER BY rowid LIMIT ?1", quoted(name)))?;
            let mut rows = statement.query([i64::try_from(LAYOUT_TABLE_ROWS + 1).unwrap_or(i64::MAX)])?;
            let mut kept: Vec<Row> = Vec::new();
            while let Some(row) = rows.next()? {
                kept.push((0..names.len()).map(|i| row.get(i)).collect::<rusqlite::Result<_>>()?);
            }
            if kept.len() > LAYOUT_TABLE_ROWS {
                return Err(Error::new("rehearse_layout_too_large"));
            }
            layout_rows.insert(name.clone(), kept);
        }
        columns.insert(name.clone(), names);
    }
    Ok(Layout {
        user_version: pragma("user_version")?,
        application_id: pragma("application_id")?,
        page_size: pragma("page_size")?,
        auto_vacuum: pragma("auto_vacuum")?,
        objects,
        columns,
        layout_rows,
    })
}

/// Copy at most `max_rows` rows of `table` from `live` into `out`, stopping before the values
/// copied pass `budget` bytes. Returns the rows and bytes copied.
fn copy_sample(
    live: &Connection,
    out: &Connection,
    table: &str,
    columns: &[String],
    max_rows: u64,
    budget: u64,
) -> Result<(u64, u64)> {
    if columns.is_empty() || budget == 0 {
        return Ok((0, 0));
    }
    let list = columns.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(",");
    let marks = (1..=columns.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",");
    let mut read = live.prepare(&format!("SELECT {list} FROM {} LIMIT ?1", quoted(table)))?;
    let mut write = out.prepare(&format!("INSERT INTO {}({list}) VALUES({marks})", quoted(table)))?;
    let mut rows = read.query([i64::try_from(max_rows).unwrap_or(i64::MAX)])?;
    let (mut n, mut bytes) = (0u64, 0u64);
    while let Some(row) = rows.next()? {
        let values: Row = (0..columns.len()).map(|i| row.get(i)).collect::<rusqlite::Result<_>>()?;
        let size: u64 = values.iter().map(value_bytes).fold(0, u64::saturating_add);
        if bytes.saturating_add(size) > budget {
            break;
        }
        write.execute(rusqlite::params_from_iter(values.iter()))?;
        n += 1;
        bytes = bytes.saturating_add(size);
    }
    Ok((n, bytes))
}

/// A new store at `to` with `layout`: its tables, its layout rows, then its indexes, views and
/// triggers (so no trigger runs on copied rows), its layout version and application id. With
/// `sample`, the live store it was read from, at most [`SAMPLE_ROWS`] rows of every other table
/// are copied from it too, in one read transaction ([`SAMPLE_MAX_BYTES`] in all). Returns the
/// rows and bytes sampled.
fn build_copy(layout: &Layout, to: &Path, sample: Option<&Path>) -> Result<(u64, u64)> {
    let mut out =
        open_rw(&DbPath::new(to)?, &OpenOptions { create: Create::IfMissing, ..OpenOptions::python_shared() })?;
    out.pragma_update(None, "page_size", layout.page_size)?;
    out.pragma_update(None, "auto_vacuum", layout.auto_vacuum)?;
    let live = match sample {
        Some(path) => {
            let options = OpenOptions { busy_timeout: crate::live_backup::LOCK_WAIT, ..OpenOptions::read_only() };
            let live = spud_store::open_ro(&DbPath::new(path)?, &options)?;
            live.execute_batch("BEGIN")?;
            Some(live)
        }
        None => None,
    };
    let built = (|| -> Result<(u64, u64)> {
        let tx = out.transaction()?;
        for (kind, _, _, sql) in &layout.objects {
            if kind == "table" {
                tx.execute_batch(sql)?;
            }
        }
        for (table, rows) in &layout.layout_rows {
            let columns = layout.columns.get(table).map(Vec::as_slice).unwrap_or_default();
            let list = columns.iter().map(|c| quoted(c)).collect::<Vec<_>>().join(",");
            let marks = (1..=columns.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",");
            let mut write = tx.prepare(&format!("INSERT INTO {}({list}) VALUES({marks})", quoted(table)))?;
            for row in rows {
                write.execute(rusqlite::params_from_iter(row.iter()))?;
            }
        }
        let (mut rows, mut bytes) = (0u64, 0u64);
        if let Some(live) = &live {
            for (kind, name, _, _) in &layout.objects {
                if kind != "table" || is_layout_table(name) {
                    continue;
                }
                let columns = layout.columns.get(name).map(Vec::as_slice).unwrap_or_default();
                let (r, b) =
                    copy_sample(live, &tx, name, columns, SAMPLE_ROWS, SAMPLE_MAX_BYTES.saturating_sub(bytes))?;
                rows += r;
                bytes = bytes.saturating_add(b);
            }
        }
        for (kind, _, _, sql) in &layout.objects {
            if kind != "table" {
                tx.execute_batch(sql)?;
            }
        }
        tx.pragma_update(None, "user_version", layout.user_version)?;
        tx.pragma_update(None, "application_id", layout.application_id)?;
        tx.commit()?;
        Ok((rows, bytes))
    })();
    if let Some(live) = live {
        let _ = live.execute_batch("ROLLBACK");
        live.close()?;
    }
    let built = built?;
    out.close()?;
    Ok(built)
}

/// How this build opens a store when it starts, for the stores it knows how to open on their
/// own: the agent evidence store. `None`: only the layout is read and copied.
fn opener(name: &str) -> Option<Opener> {
    (name == crate::agent_feed::EVIDENCE_DB).then_some(crate::agent_feed::open_as_this_build as Opener)
}

/// Opens a store at a path as this build's manager does, with the site, at a time.
type Opener = fn(&Path, &SiteConfig, f64) -> Result<()>;

fn whole(path: &Path) -> Result<bool> {
    let db = spud_store::open_ro(&DbPath::new(path)?, &OpenOptions::read_only())?;
    let verdict: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    db.close()?;
    Ok(verdict == "ok")
}

/// Check the layout of the large store `name` at `live` (module notes) and make the empty copy
/// of its layout that takes its place in the rehearsal's state, in a folder of `scratch`
/// numbered `k`. Returns what it found and where that copy is.
fn check_layout(
    name: &'static str,
    live: &Path,
    bytes: u64,
    site: &SiteConfig,
    scratch: &Path,
    k: usize,
    now: i64,
) -> Result<(StoreOut, PathBuf)> {
    let begun = Instant::now();
    let layout = read_layout(live).map_err(|_| Error::new("rehearse_layout_unreadable"))?;
    let folder = |what: &str| -> Result<PathBuf> {
        let dir = scratch.join(format!("{what}-{k}"));
        spud_backup::files::make_private_dir(&dir).map_err(|e| Error::new(e.code()))?;
        Ok(dir.join(name))
    };
    let mut out = StoreOut {
        way: LAYOUT_CHECKED,
        bytes,
        layout_version: Some(layout.user_version),
        migrations_recorded: Some(layout.migrations()),
        stand_in: Some("empty_with_its_layout"),
        ..StoreOut::default()
    };
    let stand_in = folder("stand-in")?;
    build_copy(&layout, &stand_in, None).map_err(|_| Error::new("rehearse_stand_in_failed"))?;
    match opener(name) {
        None => out.open_check = Some("not_known_to_this_build"),
        Some(open) => {
            let check = folder("open-check")?;
            build_copy(&layout, &check, None).map_err(|_| Error::new("rehearse_stand_in_failed"))?;
            open(&check, site, now as f64).map_err(|_| Error::new("rehearse_layout_refused"))?;
            let opened = read_layout(&check).map_err(|_| Error::new("rehearse_layout_refused"))?;
            if opened.same_as(&layout) {
                out.open_check = Some("accepted");
            } else {
                // This build changes the layout on open: rehearse that on a sample of rows.
                out.open_check = Some("accepted_with_migration");
                let sample = folder("sample")?;
                let (rows, sampled) =
                    build_copy(&layout, &sample, Some(live)).map_err(|_| Error::new("rehearse_sample_unreadable"))?;
                let started = Instant::now();
                open(&sample, site, now as f64).map_err(|_| Error::new("rehearse_sample_migration_failed"))?;
                out.migration_ms = Some(millis(started.elapsed()));
                if !whole(&sample).unwrap_or(false) {
                    return Err(Error::new("rehearse_sample_migration_failed"));
                }
                let migrated = read_layout(&sample).map_err(|_| Error::new("rehearse_sample_migration_failed"))?;
                if !migrated.same_as(&opened) {
                    return Err(Error::new("rehearse_sample_migration_differs"));
                }
                out.sample_rows = Some(rows);
                out.sample_bytes = Some(sampled);
                out.full_migration_timed = Some(false);
            }
        }
    }
    out.ms = millis(begun.elapsed());
    Ok((out, stand_in))
}

/// The comparisons a snapshot check makes on a store that are not made when it is not copied
/// whole: its database check, and for the evidence store the agreement of its records with
/// their counts, its sealed parts and the counts of them.
fn left_uncompared(name: &str) -> Vec<String> {
    let mut out = vec![format!("{name}:integrity_check")];
    if name == crate::agent_feed::EVIDENCE_DB {
        out.push(format!("{name}:records_agree"));
        out.push(format!("{}:present", crate::agent_age::PARTS_DIR));
        for count in ["evidence_parts", "evidence_records", "evidence_bytes", "evidence_expired"] {
            out.push(format!("counts.{count}"));
        }
    }
    out
}

pub fn wall_now() -> Result<i64> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Error::new("invalid_clock"))?.as_secs();
    i64::try_from(secs).map_err(|_| Error::new("invalid_clock"))
}
