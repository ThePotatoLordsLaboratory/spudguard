//! The operator console over a **running** live-shadow state directory (`spudd console`).
//!
//! Page reads never change manager state and hold a lock for at most one short query.
//! A separate, explicitly enabled admin action can replace the private resource plan.
//! It never edits an installed unit, adjusts a running process or writes a database.
//!
//! How each read stays short and harmless:
//! - Every call opens its own connection read-only (`spud_store::open_ro`: query-only, never
//!   creates, identity-checked), waits at most [`Budget::wait`] for a lock, runs bounded queries
//!   inside one read transaction, rolls it back and closes the connection. Nothing is held between
//!   page loads, and nothing is held while a page is rendered: the transaction ends before this
//!   function returns data.
//! - A progress handler stops a query that runs past [`Budget::hold`]. A store the manager's
//!   writer holds locked, or a query that overran, answers [`LiveReading::Busy`], which the page
//!   shows as "store busy". The console never queues behind the writer; the manager's own writer
//!   waits three seconds, so a read of a few hundred milliseconds cannot make it give up.
//! - No code path that refuses another build's state is used. Tables and `health.json` are read
//!   directly and unknown fields are ignored. The detection checkpoint and its binding are never
//!   opened. The state marker is accepted by its family name, not its exact bytes.
//! - `detect.sqlite` is not opened at all: the health record already reports detection state.
//! - **Three plain files beside the stores** are read the same way as the health record: whole,
//!   owner-only, bounded, never through a link, and never locked. The newest daily brief
//!   (`briefs/YYYY-MM-DD.json`, [`crate::daily_brief`]), the newest check of the reviewing
//!   model (`qualification/latest-report.json`, [`crate::qualify::keep_in_state`]) and the
//!   settings the manager runs with (`settings.json`, [`crate::settings_snapshot`]). The manager
//!   replaces each by renaming a finished file into place, so a read sees the old file or the
//!   new one, never half of one. A missing file is "not supplied"; one that cannot be read
//!   (too large, open to other accounts, not of its schema) is "unreadable"; neither is guessed
//!   from an older file.
//! - **Write-ahead-log databases** (`follow.sqlite`, and the sealed index `archive-index.sqlite`)
//!   need side files (`-wal`, `-shm`) that a plain read-only open would create if they are absent.
//!   A stray empty pair left in the state directory by another account would make the manager
//!   refuse its own files on its next start. So [`LiveReader::read_log`] opens such a database
//!   normally only when the manager already has the side files (it is connected, and they belong
//!   to it), and otherwise reads the main file in SQLite's immutable mode: no side file is created
//!   and no lock is taken, which is exact because no writer is connected. The manager keeps
//!   `follow.sqlite` open, so in practice that file is always read through the manager's own
//!   side files.
//!
//! Sealed cases are found by id through the manager's own index (`archive-index.sqlite`, then the
//! one part it names), never by opening every part. Parts the index has not caught up with yet
//! (sealed since the manager last looked) are probed directly, at most [`MAX_UNINDEXED_PROBES`] of
//! them; if more than that are unindexed, the answer is "index incomplete", not "no such case".

use crate::{Error, Result};
use serde_json::Value as Json;
use spud_cases::{deadline::Deadline, error::CasesError};
/// What the console asks the manager to do for it at once.
#[path = "live_console_bridges.rs"]
pub mod bridges;
/// The Overview's connections by kind, from the newest daily network summary (Wave 26C).
#[path = "live_console_network.rs"]
mod network_types;

use spud_console::case_list::{Origin, Sort};
use spud_console::live::{
    CaseStore, LiveCase, LiveCasePage, LiveCaseQuery, LiveCaseRow, LiveDevice, LiveGap, LiveInput,
    LiveNotificationQuery, LiveNotificationRow, LiveNotifications, LiveReading, LiveSource, LiveSourceReport,
    PAGE_SIZE, input_of_event,
};
use spud_proto::Value;
use spud_store::{
    DbPath, OpenOptions, StoreError,
    fs::{ModeRule, read_private_file_bounded},
    open_ro,
    rusqlite::{self, Connection, OptionalExtension, params},
};
use std::{
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// Most briefs [`LiveSource::briefs`] reads at once.
pub const MAX_BRIEFS: usize = 7;
/// Largest health record read.
const MAX_HEALTH_BYTES: u64 = 1024 * 1024;
/// Sealed parts a case list searches, newest first.
const MAX_LISTED_PARTS: usize = 4;
/// Sealed parts the catalog is asked for.
const MAX_CATALOG_ROWS: i64 = 129;
/// Sealed parts probed directly when the index has not caught up.
pub const MAX_UNINDEXED_PROBES: usize = 8;
/// Marker family accepted; the exact bytes belong to the build that wrote the state.
const MARKER_FAMILY: &[u8] = b"spudguard.shadow-live.";
const OFFLINE_MARKER: &str = "OFFLINE-ONLY";

pub(crate) const QUEUE: &str = "shadow-queue.sqlite";
const ARCHIVE: &str = "shadow-archive.sqlite";
const FOLLOW: &str = "follow.sqlite";
const INDEX: &str = "archive-index.sqlite";
const SEGMENTS: &str = "archive-segments";
const CATALOG: &str = "catalog.sqlite";
const HEALTH: &str = "health.json";
const AGENTS: &str = crate::agent_feed::EVIDENCE_DB;

/// How long one read may wait and hold.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// Longest wait for a lock.
    pub wait: Duration,
    /// Longest time a read transaction is held.
    pub hold: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Budget { wait: Duration::from_millis(200), hold: Duration::from_millis(400) }
    }
}

/// Make or replace `output`, the file the console's `/notifications/backlog` page shows, from the
/// outbox of the running manager at `state` (`spudd notification-backlog-refresh`). The one line
/// to print: numbers and a digest.
///
/// The state directory is only read, as the console reads it. The file is written whole or not at
/// all, `0600`, in an owner-only directory outside the state, never through a link
/// ([`spud_notify::snapshot::write_backlog_snapshot_atomic`]). On any error the file from before
/// is still there.
pub fn refresh_notification_backlog(state: &Path, output: &Path, now: f64) -> Result<Json> {
    let reader = LiveReader::open(state, Budget::default())?;
    let parent = output.parent().filter(|_| output.is_absolute()).ok_or(Error::new("notification_snapshot_path"))?;
    let parent = std::fs::canonicalize(parent).map_err(|_| Error::new("notification_snapshot_directory"))?;
    if parent.starts_with(std::fs::canonicalize(state)?) {
        return Err(Error::new("notification_snapshot_in_state"));
    }
    let backlog = reader.notification_backlog(now)?;
    spud_notify::snapshot::write_backlog_snapshot_atomic(output, &backlog)?;
    Ok(serde_json::json!({
        "status": "refreshed",
        "execution": "none",
        "observed_at": backlog.observed_at,
        "total": backlog.total,
        "awaiting_send": backlog.awaiting_send,
        "snapshot_sha256": spud_proto::digest::sha256_hex(backlog.canonical().as_bytes()).as_str(),
    }))
}

/// Why a read did not produce data.
enum Fail {
    Busy,
    Missing,
    Unavailable(&'static str),
}

impl Fail {
    fn reading<T>(self) -> LiveReading<T> {
        match self {
            Fail::Busy => LiveReading::Busy,
            Fail::Missing => LiveReading::Unavailable("store_missing"),
            Fail::Unavailable(code) => LiveReading::Unavailable(code),
        }
    }
}

/// What a read the reader's own clock cut off answers, for every read (decision X2 of
/// 2026-11-28): the read took longer than its time ([`Budget::hold`]), which is not a busy store.
pub const READ_OUT_OF_TIME: &str = "read_out_of_time";

impl From<rusqlite::Error> for Fail {
    /// A locked or busy store is busy; a read cut off by the reader's clock
    /// (`OperationInterrupted`, from the progress deadline) is [`READ_OUT_OF_TIME`].
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => Fail::Busy,
            Some(rusqlite::ErrorCode::OperationInterrupted) => Fail::Unavailable(READ_OUT_OF_TIME),
            _ => Fail::Unavailable("store_read_failed"),
        }
    }
}

impl From<StoreError> for Fail {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Missing => Fail::Missing,
            StoreError::Busy => Fail::Busy,
            // A reader that meets a hot journal cannot roll it back and is refused: the manager
            // will on its next write, so this is the writer's moment, not a broken store.
            StoreError::Sqlite(e) => Fail::from(e),
            other => Fail::Unavailable(other.code()),
        }
    }
}

impl From<CasesError> for Fail {
    fn from(e: CasesError) -> Self {
        match e {
            CasesError::Busy | CasesError::Store(StoreError::Busy) => Fail::Busy,
            CasesError::Store(StoreError::Sqlite(e)) => Fail::from(e),
            CasesError::Store(StoreError::Missing) => Fail::Missing,
            CasesError::Store(other) => Fail::Unavailable(other.code()),
            // The cases library's own clock (`Deadline::check`): a read out of its time.
            CasesError::Rejected(r) if r.code() == spud_cases::deadline::DEADLINE_CODE => {
                Fail::Unavailable(READ_OUT_OF_TIME)
            }
            CasesError::Rejected(r) => Fail::Unavailable(match r.code() {
                "queue_evidence_integrity" | "archive_readback_integrity" => "case_integrity_failed",
                "case_size_limit" | "event_size_limit" | "result_size_limit" => "case_size_limit",
                _ => "case_format_rejected",
            }),
        }
    }
}

type Found<T> = std::result::Result<T, Fail>;

/// A case found, and what the network summary needs from its event ([`crate::net_context::Key`]).
type Keyed = (LiveCase, Option<crate::net_context::Key>);

/// Reads a live-shadow state directory for the console.
#[derive(Clone, Debug)]
pub struct LiveReader {
    /// Trusted startup policy. An unconfigured reader cannot perform direct actions.
    policy: Arc<crate::console_changes::ConsoleChangesSection>,
    site_sha256: Option<String>,
    resource_defaults: Arc<spud_proto::host_resources::HostResourcesConfig>,
    state: PathBuf,
    budget: Budget,
    /// The console's own settings, added to "Sign-in and access" ([`LiveReader::with_console_settings`]).
    console: Vec<spud_console::settings::Setting>,
    /// Static source census chosen by trusted console configuration; not live protection evidence.
    census: Option<PathBuf>,
    /// Optional private folder of daily network reports, passed to the console without opening it.
    network_summary_dir: Option<PathBuf>,
    /// The newest summary's connections by kind, as last read ([`network_types`]).
    conn_types: network_types::ConnTypes,
    /// What the site's `[feeds.agents]` says of black boxes ([`LiveReader::with_site`]).
    blackbox_site: Arc<BlackboxSite>,
    /// What the quarantine engine knows of the site: its protected infrastructure and its names
    /// ([`LiveReader::with_site`]; empty for an unconfigured site).
    pub(crate) quarantine_site: Arc<crate::quarantine_engine::site_facts::QuarantineSiteFacts>,
    /// The site's offline IP knowledge (`[geoip]`, the built-in tables without it), for a
    /// case's addresses and ports (Wave 39D).
    pub(crate) geoip: Arc<crate::site::GeoIp>,
}

/// What the manager's site says of black boxes, for the console's random spot audit: the pull
/// inbox its `[feeds.agents.quiet_day_audit]` or `[feeds.agents.auto_pull]` names, and the site's
/// names for its devices. Empty for a site without `[feeds.agents]`.
#[derive(Clone, Debug, Default)]
pub(crate) struct BlackboxSite {
    pub(crate) pull_inboxes: Vec<PathBuf>,
    pub(crate) devices: std::collections::BTreeMap<String, crate::agent_decide::DeviceName>,
}

impl BlackboxSite {
    fn of(site: &crate::site::SiteConfig) -> Self {
        let Some(agents) = site.feeds().agents.as_ref() else { return Self::default() };
        let audit = agents.quiet_day_audit.iter().map(|q| q.pull_inbox_dir.clone());
        let auto = agents.auto_pull.iter().map(|a| a.pull_inbox_dir.clone());
        BlackboxSite { pull_inboxes: audit.chain(auto).collect(), devices: agents.devices.clone() }
    }
}

impl LiveReader {
    /// Check that `state` looks like a live-shadow state (a `shadow-manager-*` directory with the
    /// live marker) and keep its path. Nothing is opened, created or changed.
    pub fn open(state: &Path, budget: Budget) -> Result<Self> {
        if !state.is_absolute() || state.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(Error::new("console_state_absolute_path_required"));
        }
        if !state.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("shadow-manager-")) {
            return Err(Error::new("shadow_state_name_required"));
        }
        spud_store::fs::check_private_dir(state)?;
        if state.join(OFFLINE_MARKER).try_exists()? {
            return Err(Error::new("state_mode_mismatch"));
        }
        let marker = read_private_file_bounded(&state.join("SHADOW-LIVE"), 128, ModeRule::OwnerOnly)?;
        if !marker.starts_with(MARKER_FAMILY) {
            return Err(Error::new("shadow_state_marker_mismatch"));
        }
        Ok(LiveReader {
            policy: Arc::default(),
            site_sha256: None,
            resource_defaults: Arc::default(),
            state: state.to_owned(),
            budget,
            console: Vec::new(),
            census: None,
            network_summary_dir: None,
            conn_types: network_types::ConnTypes::default(),
            blackbox_site: Arc::default(),
            quarantine_site: Arc::default(),
            geoip: Arc::default(),
        })
    }

    /// Use the manager's validated site policy. Paths and permissions are never
    /// inferred from a form, a console switch or a health record.
    pub fn with_site(mut self, site: &crate::site::SiteConfig) -> Self {
        self.site_sha256 = site.source_sha256().map(str::to_owned);
        self.policy = Arc::new(site.console_changes().clone());
        self.resource_defaults = Arc::new(site.host_resources().cloned().unwrap_or_default());
        self.blackbox_site = Arc::new(BlackboxSite::of(site));
        self.quarantine_site = Arc::new(crate::quarantine_engine::site_facts::QuarantineSiteFacts::from_site(site));
        self.geoip = site.geoip();
        self
    }

    /// A site selected by the console can only narrow privileges. The manager
    /// reports the fingerprint it actually started with. Recheck it on requests
    /// that could use a bridge, including after an independent manager restart.
    fn site_matches_manager(&self) -> bool {
        use spud_console::settings::Value;
        let Some(expected) = &self.site_sha256 else { return false };
        let LiveReading::Available(snapshot) = crate::settings_snapshot::read(self.state()) else { return false };
        let mut sites = snapshot.groups.iter().flat_map(|group| &group.settings).filter(|s| s.id == "about.site_file");
        matches!(sites.next().map(|s| &s.value), Some(Value::Words(hash)) if hash == expected) && sites.next().is_none()
    }

    fn read_resources(&self) -> Result<spud_proto::host_resources::HostResourcesConfig> {
        Ok(spud_store::load_host_resources(&self.in_state(spud_store::HOST_RESOURCES_FILENAME))?
            .unwrap_or_else(|| (*self.resource_defaults).clone()))
    }

    /// The manager's state directory, as checked at [`LiveReader::open`].
    pub fn state(&self) -> &Path {
        &self.state
    }

    /// Add the console's own settings to what the Settings page lists under "Sign-in and
    /// access" ([`crate::settings_snapshot::console_access`]).
    pub fn with_console_settings(mut self, settings: Vec<spud_console::settings::Setting>) -> Self {
        self.console = settings;
        self
    }

    /// Supply the existing optional census path from trusted console configuration.
    /// It is read only on request, through the bounded regular-file reader.
    pub fn with_census_file(mut self, path: Option<PathBuf>) -> Self {
        self.census = path;
        self
    }

    /// Supply the optional folder of daily network reports the `/network` page shows. It is read
    /// only on request, by the console's own bounded report reader.
    fn with_network_summary_dir(mut self, directory: Option<PathBuf>) -> Self {
        self.network_summary_dir = directory;
        self
    }

    /// Supply the optional console folder of offline MaxMind DB files when `[geoip] dir` was not
    /// already configured in the site file (Wave 39G). Preserves any site networks already known.
    fn with_console_geoip_dir(mut self, directory: Option<&Path>) -> Self {
        if self.geoip.dir().is_none()
            && let Some(dir) = directory
        {
            let site_nets = self.geoip.resolver().site_nets().to_vec();
            self.geoip = Arc::new(crate::site::GeoIp::load(Some(dir), site_nets));
        }
        self
    }

    /// One bounded read of one database, in one read transaction that ends before this returns.
    fn read<T>(&self, file: &Path, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        self.read_waiting(file, self.budget.wait, f)
    }

    /// [`LiveReader::read`], waiting at most `wait` for a lock.
    fn read_waiting<T>(&self, file: &Path, wait: Duration, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        let path = DbPath::new(file).map_err(|_| Fail::Unavailable("store_path"))?;
        let options = OpenOptions { busy_timeout: wait, cache_size_kib: Some(512), ..OpenOptions::read_only() };
        let mut db = open_ro(&path, &options)?;
        spud_cases::deadline::install_progress(&mut db, &Deadline::after(self.budget.hold))?;
        db.execute_batch("BEGIN")?;
        let result = f(&db);
        // End the read lock now, whatever happened, before the connection closes.
        let _ = db.execute_batch("ROLLBACK");
        result
    }

    /// Like [`LiveReader::read`], for a write-ahead-log database. See the module notes.
    fn read_log<T>(&self, file: &Path, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        let side = |suffix: &str| {
            let mut name = file.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        let connected = [side("-wal"), side("-shm")].iter().any(|p| std::fs::symlink_metadata(p).is_ok());
        if connected {
            return self.read(file, f);
        }
        self.read_immutable(file, f)
    }

    /// Read the main file of a database nobody is connected to, creating and locking nothing.
    fn read_immutable<T>(&self, file: &Path, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::symlink_metadata(file) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Fail::Missing),
            Err(_) => return Err(Fail::Unavailable("store_read_failed")),
        };
        let dir = std::fs::symlink_metadata(&self.state).map_err(|_| Fail::Unavailable("store_read_failed"))?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 || meta.uid() != dir.uid() {
            return Err(Fail::Unavailable("file_permissions"));
        }
        let text = file.to_str().ok_or(Fail::Unavailable("store_path"))?;
        let encoded: String = text
            .chars()
            .map(|c| match c {
                '%' => "%25".to_owned(),
                '?' => "%3f".to_owned(),
                '#' => "%23".to_owned(),
                other => other.to_string(),
            })
            .collect();
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut conn = Connection::open_with_flags(format!("file:{encoded}?immutable=1"), flags)?;
        conn.pragma_update(None, "query_only", true)?;
        conn.pragma_update(None, "trusted_schema", false)?;
        spud_cases::deadline::install_progress(&mut conn, &Deadline::after(self.budget.hold))?;
        f(&conn)
    }

    fn in_state(&self, name: &str) -> PathBuf {
        self.state.join(name)
    }

    fn part_path(&self, sha: &str) -> Option<PathBuf> {
        (sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| self.in_state(SEGMENTS).join(format!("{sha}.sqlite")))
    }

    /// Sealed catalog rows, newest first: `(sha256, records)`. A missing catalog has none.
    fn sealed_parts(&self) -> Found<Vec<(String, u64)>> {
        match self.read(&self.in_state(SEGMENTS).join(CATALOG), |c| {
            let mut statement = c.prepare(
                "SELECT sha256,records FROM segments WHERE phase='sealed' ORDER BY sealed DESC,sha256 LIMIT ?1",
            )?;
            let rows = statement.query_map([MAX_CATALOG_ROWS], |r| {
                Ok((r.get::<_, String>(0)?, u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0)))
            })?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        }) {
            Err(Fail::Missing) => Ok(Vec::new()),
            other => other,
        }
    }

    fn list_cases(&self, query: &LiveCaseQuery) -> Found<LiveCasePage> {
        let names = Names::of_health(&LiveSource::health(self));
        let names = &names;
        match query.store {
            CaseStore::Hot => self.read(&self.in_state(QUEUE), |c| page_from(c, query, names, CaseStore::Hot)),
            CaseStore::Archived => {
                match self.read(&self.in_state(ARCHIVE), |c| page_from(c, query, names, CaseStore::Archived)) {
                    // No archive file yet: nothing has been archived.
                    Err(Fail::Missing) => {
                        Ok(LiveCasePage { rows: Vec::new(), total: Some(0), has_more: false, sealed_scope: None })
                    }
                    other => other,
                }
            }
            CaseStore::Sealed => self.list_sealed(query, names),
            CaseStore::ShadowSample => Err(Fail::Unavailable("sample_detail_only")),
        }
    }

    /// The newest sealed parts only; older ones are reached by id.
    fn list_sealed(&self, query: &LiveCaseQuery, names: &Names) -> Found<LiveCasePage> {
        let parts = self.sealed_parts()?;
        let searched = parts.len().min(MAX_LISTED_PARTS);
        let want = query.offset().saturating_add(u64::from(PAGE_SIZE) + 1);
        let mut rows = Vec::new();
        let mut total = 0u64;
        for (sha, _) in parts.iter().take(searched) {
            let path = self.part_path(sha).ok_or(Fail::Unavailable("catalog_part_name"))?;
            let (mut part_rows, part_total) = self.read(&path, |c| {
                let f = Filter::new(c, query, names)?;
                let total = count_cases(c, &f)?;
                Ok((select_cases(c, &f, names, CaseStore::Sealed, want, 0)?, total))
            })?;
            rows.append(&mut part_rows);
            total = total.saturating_add(part_total);
        }
        sort_rows(&mut rows, query.sort);
        let offset = usize::try_from(query.offset()).unwrap_or(usize::MAX);
        let mut page: Vec<LiveCaseRow> = rows.into_iter().skip(offset).take(PAGE_SIZE as usize + 1).collect();
        let has_more = page.len() > PAGE_SIZE as usize;
        page.truncate(PAGE_SIZE as usize);
        Ok(LiveCasePage {
            rows: page,
            total: Some(total),
            has_more,
            sealed_scope: Some((parts.len() as u64, searched as u64)),
        })
    }

    fn sampled_shadow_case(&self, id: &str) -> Found<Option<Keyed>> {
        let read = self.read(&self.in_state(crate::closing::LEDGER_FILE), |c| {
            if !has_table(c, "main", "phone_shadow_events")? { return Ok(None); }
            let row: Option<(Option<String>, String, f64)> = c.query_row(
                "SELECT CASE WHEN length(CAST(body AS BLOB))<=?2 THEN body END,digest,opened FROM phone_shadow_events e
                 WHERE id=?1 AND EXISTS (SELECT 1 FROM auto_outcomes o WHERE o.case_id=e.id AND o.sampled_day IS NOT NULL)",
                params![id, spud_proto::strict::Limits::EVENT.max_bytes as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).optional()?;
            let Some((body, digest, opened)) = row else { return Ok(None) };
            let Some(event) = body.and_then(|s| spud_proto::strict::parse(s.as_bytes(), &spud_proto::strict::Limits::EVENT).ok()) else {
                return Err(Fail::Unavailable("sample_event_integrity"));
            };
            if event.as_object().and_then(|o| o.get("event_id")).and_then(Value::as_str) != Some(id)
                || spud_proto::digest::digest_value(&event).as_str() != digest {
                return Err(Fail::Unavailable("sample_event_integrity"));
            }
            let case = spud_cases::Case { event, state: "shadow_only".into(), attempts: Value::Null, result: None,
                archived_at: None, archive_record: None };
            let mut detail = case_from(&case, id, CaseStore::ShadowSample, None);
            detail.created = Some(opened);
            detail.shadow_event_sha256 = Some(digest);
            Ok(Some((detail, None)))
        });
        match read {
            Err(Fail::Missing) => Ok(None),
            other => other,
        }
    }

    fn find_case(&self, id: &str) -> Found<Option<Keyed>> {
        if let Some(case) = self.read(&self.in_state(QUEUE), |c| hot_case(c, id))? {
            return Ok(Some(case));
        }
        match self.read(&self.in_state(ARCHIVE), |c| archived_case(c, id, CaseStore::Archived, None)) {
            Ok(Some(case)) => return Ok(Some(case)),
            Ok(None) | Err(Fail::Missing) => {}
            Err(other) => return Err(other),
        }
        if let Some(case) = self.sealed_case(id)? {
            return Ok(Some(case));
        }
        self.sampled_shadow_case(id)
    }

    /// Index first, then the one part it names, then any part the index has not caught up with.
    fn sealed_case(&self, id: &str) -> Found<Option<Keyed>> {
        self.sealed_lookup(id, |sha| self.case_in_part(sha, id))
    }

    /// Find case `id` among the sealed parts: `probe` looks in one part (by its sha256).
    fn sealed_lookup<T>(&self, id: &str, probe: impl Fn(&str) -> Found<Option<T>>) -> Found<Option<T>> {
        let key = id_bytes(id).ok_or(Fail::Unavailable("invalid_event_id"))?;
        let (named, indexed) = match self.read_log(&self.in_state(INDEX), |c| {
            let named: Option<String> = c
                .query_row(
                    "SELECT p.sha256 FROM sealed_ids s JOIN parts p ON p.n=s.part WHERE s.id=?1",
                    [&key[..]],
                    |r| r.get(0),
                )
                .optional()?;
            let mut statement = c.prepare("SELECT sha256 FROM parts LIMIT ?1")?;
            let rows = statement.query_map([MAX_CATALOG_ROWS], |r| r.get::<_, String>(0))?;
            Ok((named, rows.collect::<std::result::Result<Vec<_>, _>>()?))
        }) {
            Ok(found) => found,
            // No index yet: every sealed part is unindexed.
            Err(Fail::Missing) => (None, Vec::new()),
            Err(other) => return Err(other),
        };
        if let Some(sha) = named {
            // A hit is believed only when the part holds the case, as the manager does.
            if let Some(case) = probe(&sha)? {
                return Ok(Some(case));
            }
        }
        let unindexed: Vec<String> =
            self.sealed_parts()?.into_iter().map(|(sha, _)| sha).filter(|sha| !indexed.contains(sha)).collect();
        for sha in unindexed.iter().take(MAX_UNINDEXED_PROBES) {
            if let Some(case) = probe(sha)? {
                return Ok(Some(case));
            }
        }
        if unindexed.len() > MAX_UNINDEXED_PROBES {
            return Err(Fail::Unavailable("sealed_index_incomplete"));
        }
        Ok(None)
    }

    fn case_in_part(&self, sha: &str, id: &str) -> Found<Option<Keyed>> {
        let path = self.part_path(sha).ok_or(Fail::Unavailable("catalog_part_name"))?;
        match self.read(&path, |c| archived_case(c, id, CaseStore::Sealed, Some(sha))) {
            Err(Fail::Missing) => Ok(None),
            other => other,
        }
    }
}

// ------------------------------------------- reads for other read-only commands

/// Why a read made for another read-only command (`spudd export-review-cases`) gave no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFail {
    /// A writer held the store, or the read ran past its hold: the caller waits and tries again.
    Busy,
    /// Anything else, as a fixed code.
    Failed(&'static str),
}

impl From<Fail> for ReadFail {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::Busy => ReadFail::Busy,
            Fail::Missing => ReadFail::Failed("store_missing"),
            Fail::Unavailable(code) => ReadFail::Failed(code),
        }
    }
}

impl LiveReader {
    /// One bounded read of the state's database `name` (a path inside the state directory),
    /// exactly as the console reads: read-only, one read transaction, ended before this returns.
    /// `None` when the file does not exist.
    pub(crate) fn read_store<T>(
        &self,
        name: &str,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> std::result::Result<Option<T>, ReadFail> {
        match self.read(&self.in_state(name), |c| Ok(f(c)?)) {
            Ok(value) => Ok(Some(value)),
            Err(Fail::Missing) => Ok(None),
            Err(other) => Err(other.into()),
        }
    }

    /// Where each notification of the manager's outbox stands at `now`
    /// ([`spud_notify::snapshot`]), waiting out a writer. No handset receipts are read: nothing
    /// records one yet, and none is shown as acknowledged.
    fn notification_backlog(&self, now: f64) -> Result<spud_notify::backlog::Backlog> {
        let projected = crate::review_export::patient(|| {
            let read = self.read_store(QUEUE, |c| {
                match spud_notify::snapshot::project_from_databases(c, None, now) {
                    // The store's own errors go the way of every other read's: busy is waited out.
                    Err(spud_notify::error::NotifyError::Store(StoreError::Sqlite(e))) => Err(e),
                    other => Ok(other),
                }
            })?;
            match read {
                Some(Err(e)) if e.is_busy() => Err(ReadFail::Busy),
                found => Ok(found),
            }
        })?;
        Ok(projected.ok_or(Error::new("store_missing"))??)
    }

    /// One bounded read of the agent evidence store (`agent-evidence.sqlite`, a write-ahead-log
    /// store), exactly as the console reads it. `None` when the file does not exist.
    pub(crate) fn read_agents<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> std::result::Result<Option<T>, ReadFail> {
        match self.read_log(&self.in_state(AGENTS), |c| Ok(f(c)?)) {
            Ok(value) => Ok(Some(value)),
            Err(Fail::Missing) => Ok(None),
            Err(other) => Err(other.into()),
        }
    }

    /// One bounded read of the hot queue with the closing ledger (`closings`) and the action
    /// ledger (`actions`) attached read-only when their files exist, in one read transaction that
    /// ends before this returns. `None` when the hot queue does not exist.
    pub(crate) fn read_queue_with_ledgers<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T>,
    ) -> std::result::Result<Option<T>, ReadFail> {
        let found = (|| -> Found<T> {
            let path = DbPath::new(self.in_state(QUEUE)).map_err(|_| Fail::Unavailable("store_path"))?;
            let options =
                OpenOptions { busy_timeout: self.budget.wait, cache_size_kib: Some(512), ..OpenOptions::read_only() };
            let mut db = open_ro(&path, &options)?;
            for (file, alias) in [
                (crate::closing::LEDGER_FILE, spud_cases::autoclose::ledger::LEDGER_ALIAS),
                (crate::actions::ACTIONS_FILE, spud_response::auto::ledger::ALIAS),
            ] {
                let file = self.in_state(file);
                if file.try_exists().map_err(|_| Fail::Unavailable("store_read_failed"))? {
                    let file = DbPath::new(file).map_err(|_| Fail::Unavailable("store_path"))?;
                    db.attach(&file, alias, &options)?;
                }
            }
            spud_cases::deadline::install_progress(&mut db, &Deadline::after(self.budget.hold))?;
            db.execute_batch("BEGIN")?;
            let result = f(&db).map_err(|e| {
                if e.code() == spud_store::StoreError::Busy.code() { Fail::Busy } else { Fail::Unavailable(e.code()) }
            });
            let _ = db.execute_batch("ROLLBACK");
            result
        })();
        match found {
            Ok(value) => Ok(Some(value)),
            Err(Fail::Missing) => Ok(None),
            Err(other) => Err(other.into()),
        }
    }

    /// The hot queue with the closing and action ledgers attached read-only when their files
    /// exist, in one read transaction that ends before this returns, as [`LiveReader::read`]
    /// reads one store.
    fn read_with_ledgers<T>(&self, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        self.read_attached(true, f)
    }

    fn read_with_closing_ledger<T>(&self, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        self.read_attached(false, f)
    }

    fn read_attached<T>(&self, actions: bool, f: impl FnOnce(&Connection) -> Found<T>) -> Found<T> {
        let path = DbPath::new(self.in_state(QUEUE)).map_err(|_| Fail::Unavailable("store_path"))?;
        let options =
            OpenOptions { busy_timeout: self.budget.wait, cache_size_kib: Some(512), ..OpenOptions::read_only() };
        let mut db = open_ro(&path, &options)?;
        for (file, alias) in [
            (crate::closing::LEDGER_FILE, spud_cases::autoclose::ledger::LEDGER_ALIAS),
            (crate::actions::ACTIONS_FILE, spud_response::auto::ledger::ALIAS),
        ] {
            if !actions && file == crate::actions::ACTIONS_FILE {
                continue;
            }
            let file = self.in_state(file);
            if file.try_exists().map_err(|_| Fail::Unavailable("store_read_failed"))? {
                let file = DbPath::new(file).map_err(|_| Fail::Unavailable("store_path"))?;
                db.attach(&file, alias, &options)?;
            }
        }
        spud_cases::deadline::install_progress(&mut db, &Deadline::after(self.budget.hold))?;
        db.execute_batch("BEGIN")?;
        let result = f(&db);
        let _ = db.execute_batch("ROLLBACK");
        result
    }

    /// The hot queue, or with `archive` the archive, for a reader of the cases library, within
    /// this reader's budget as every other read: a lock waited on at most [`Budget::wait`], and
    /// its statements and its sealed parts' reads cut off once [`Budget::hold`] has passed. The
    /// error is a fixed code: `store_busy`, [`READ_OUT_OF_TIME`] when the time ran out (whatever
    /// `f` made of it), or what `f` said.
    pub(crate) fn read_case_queue<T>(
        &self,
        archive: bool,
        f: impl FnOnce(&spud_cases::queue::ReadOnlyQueue) -> Result<T>,
    ) -> std::result::Result<T, &'static str> {
        let deadline = Deadline::after(self.budget.hold);
        let opened = (|| -> Found<spud_cases::queue::ReadOnlyQueue> {
            let path = DbPath::new(self.in_state(if archive { ARCHIVE } else { QUEUE }))
                .map_err(|_| Fail::Unavailable("store_path"))?;
            let options =
                OpenOptions { busy_timeout: self.budget.wait, cache_size_kib: Some(512), ..OpenOptions::read_only() };
            let mut db = open_ro(&path, &options)?;
            spud_cases::deadline::install_progress(&mut db, &deadline)?;
            let mut queue = spud_cases::queue::ReadOnlyQueue::from_db(db, archive);
            queue.set_deadline(Some(deadline.clone()));
            Ok(queue)
        })();
        let queue = opened.map_err(|fail| match fail {
            Fail::Busy => "store_busy",
            Fail::Missing => "store_missing",
            Fail::Unavailable(code) => code,
        })?;
        // As the cases library's own bounded work: no time left, nothing started.
        if deadline.is_expired() {
            return Err(READ_OUT_OF_TIME);
        }
        f(&queue).map_err(|e| if deadline.is_expired() { READ_OUT_OF_TIME } else { e.code() })
    }

    /// The sealed parts, newest first, as paths inside the state directory (at most
    /// [`MAX_CATALOG_ROWS`]).
    pub(crate) fn sealed_part_names(&self) -> std::result::Result<Vec<String>, ReadFail> {
        Ok(self.sealed_parts()?.into_iter().map(|(sha, _)| format!("{SEGMENTS}/{sha}.sqlite")).collect())
    }

    /// The stored case `id` as the store holds it (its seed event verified), wherever it is: the
    /// hot queue, the archive, or a sealed part found through the manager's index, in the
    /// console's order. `None` when no store holds it any more.
    pub(crate) fn stored_case(&self, id: &str) -> std::result::Result<Option<spud_cases::Case>, ReadFail> {
        let hot = self.read(&self.in_state(QUEUE), |c| match spud_cases::queue::hot_get(c, id) {
            Ok(case) => Ok(Some(case)),
            Err(e) if e.rejection() == Some("unknown_event") => Ok(None),
            Err(e) => Err(e.into()),
        })?;
        if hot.is_some() {
            return Ok(hot);
        }
        let cold = |c: &Connection| match spud_cases::retention::archived_case(c, id) {
            Ok(case) => Ok(Some(case)),
            Err(e) if e.rejection() == Some("unknown_archived_event") => Ok(None),
            Err(e) => Err(e.into()),
        };
        match self.read(&self.in_state(ARCHIVE), cold) {
            Ok(Some(case)) => return Ok(Some(case)),
            Ok(None) | Err(Fail::Missing) => {}
            Err(other) => return Err(other.into()),
        }
        Ok(self.sealed_lookup(id, |sha| {
            let path = self.part_path(sha).ok_or(Fail::Unavailable("catalog_part_name"))?;
            match self.read(&path, cold) {
                Err(Fail::Missing) => Ok(None),
                other => other,
            }
        })?)
    }
}

// ------------------------------------------------------------- queries

/// SQL for one stored-event field, safe on a body that is not valid JSON.
fn field(path: &str) -> String {
    format!("(CASE WHEN json_valid(body) THEN json_extract(body,'{path}') END)")
}

/// Words of a search a case list answers, at most (a term is at most 64 characters).
const MAX_SEARCH_WORDS: usize = 32;
/// Distinct rules a store's search looks up by name, at most; a store with more is not searched
/// (`search_scope`), never searched in part.
const MAX_SEARCH_RULES: usize = 4096;
/// Machine names read from the health record, at most.
const MAX_MACHINE_NAMES: usize = 512;

/// Each stored event's fields the list needs, computed once per row: the case list's own view
/// of `events`. Every value is a fixed expression over the stored body; nothing comes from the
/// request. `input` is the console's input label ([`spud_console::live::input_of_event`]);
/// `rule` the rule number when the signature id is 1 to 10 digits; `name_key` the key of the
/// rule's plain name (`rule:<id>` for the alert file and the sensors, `flow:<type>` for a flow
/// alert); `agent` the machine's agent id when it is 3 to 8 digits.
fn rows_sql() -> String {
    let fmt = field("$.source_format");
    let mark = field("$.manager_input");
    let sig = field("$.signature_id");
    let agent = field("$.source_metadata.agent_id_claim");
    format!(
        "SELECT id,state,attempts,created,{sev} AS sev,{fmt} AS fmt,{signature} AS signature,{observed} AS observed,\
         CASE WHEN {mark}='{sensor}' THEN 'agents' WHEN {mark}='netsensor' THEN 'netsensor' \
         WHEN {mark}='gateway_settings' THEN 'gateway_settings' WHEN {mark}='dns_counters' THEN 'dns_counters' \
         WHEN {fmt}='unifi-cef-v1' THEN 'unifi' \
         WHEN {fmt}='truenas-audit-v1' THEN 'truenas' WHEN {fmt}='{flow}' THEN 'flow' ELSE 'alerts' END AS input,\
         CASE WHEN typeof({sig})='text' AND length({sig}) BETWEEN 1 AND 10 AND {sig} NOT GLOB '*[^0-9]*' THEN {sig} END AS rule,\
         CASE WHEN typeof({sig})<>'text' THEN NULL WHEN {fmt}='{flow}' THEN 'flow:'||{sig} \
         WHEN {fmt}='wazuh-alert' OR {mark} IN ('{sensor}','netsensor','gateway_settings','dns_counters') THEN 'rule:'||{sig} END AS name_key,\
         CASE WHEN typeof({agent})='text' AND length({agent}) BETWEEN 3 AND 8 AND {agent} NOT GLOB '*[^0-9]*' THEN {agent} END AS agent \
         FROM events",
        sev = field("$.detector_severity"),
        signature = field("$.signature"),
        observed = field("$.observed_at"),
        sensor = spud_console::live::SENSOR_INPUT_MARK,
        flow = crate::flow_alerts::FORMAT,
    )
}

/// The filter of a case list, over [`rows_sql`]. Parameters: `?1` state, `?2` severity, `?3`
/// input, `?4` the inputs of an origin as `,a,b,`, `?5` the earliest time, `?6` the search as JSON
/// (`[{"w": word, "k": [name keys], "m": [agent ids]}]`): every word must be in the case id, in
/// the rule number, or name one of the rules or machines listed with it. The rows are `ev`: the
/// search's columns are qualified, since `json_each` has columns of its own (`id` among them).
const WHERE_SQL: &str = "WHERE (?1 IS NULL OR state=?1) AND (?2 IS NULL OR sev=?2) AND (?3 IS NULL OR input=?3) \
     AND (?4 IS NULL OR instr(?4, ','||input||',')>0) AND (?5 IS NULL OR created>=?5) \
     AND (?6 IS NULL OR NOT EXISTS (SELECT 1 FROM json_each(?6) w WHERE NOT (\
       instr(lower(ev.id), json_extract(w.value,'$.w'))>0 \
       OR (ev.rule IS NOT NULL AND instr(ev.rule, json_extract(w.value,'$.w'))>0) \
       OR EXISTS (SELECT 1 FROM json_each(w.value,'$.k') k WHERE k.value=ev.name_key) \
       OR EXISTS (SELECT 1 FROM json_each(w.value,'$.m') m WHERE m.value=ev.agent))))";

/// The orders the case list offers, as fixed SQL ([`spud_console::case_list::sort_rows`]).
fn order_sql(sort: Sort) -> &'static str {
    match sort {
        Sort::Newest => "ORDER BY created DESC,id",
        Sort::Oldest => "ORDER BY created ASC,id DESC",
        Sort::Severe => {
            "ORDER BY CASE state WHEN 'needs_review' THEN 0 WHEN 'incomplete' THEN 1 WHEN 'pending' THEN 2 \
             WHEN 'processing' THEN 3 ELSE 4 END, \
             CASE sev WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, \
             created DESC,id"
        }
    }
}

/// The inputs of an origin, as `?4` takes them.
fn origin_inputs(origin: Option<Origin>) -> Option<&'static str> {
    Some(match origin? {
        Origin::Sensors => ",agents,",
        Origin::Network => ",unifi,truenas,flow,netsensor,gateway_settings,dns_counters,",
        Origin::Imported => ",alerts,",
    })
}

/// The plain name of a rule, from the manager's own catalogue, by the key [`rows_sql`] makes:
/// never from the event's text. `None` when there is no name.
fn rule_name(key: Option<&str>) -> Option<String> {
    let (kind, sig) = key?.split_once(':')?;
    match kind {
        "flow" => crate::flow_alerts::type_words(sig).map(|w| format!("Flow alert: {w}.")),
        "rule" if !sig.is_empty() && sig.len() <= 10 && sig.bytes().all(|b| b.is_ascii_digit()) => {
            sig.parse::<u32>().ok().and_then(spud_detect::rule_label).map(|l| l.description.to_owned())
        }
        "rule" => crate::closing::coded_rule_description(sig).map(str::to_owned),
        _ => None,
    }
}

/// What a list read needs beside the query: the site's machine names as the manager reports
/// them (`agent_devices.named` of its health record), agent id to name.
#[derive(Clone, Debug, Default)]
struct Names {
    machines: Vec<(String, String)>,
}

impl Names {
    fn of_health(health: &LiveReading<Json>) -> Self {
        let LiveReading::Available(health) = health else { return Names::default() };
        let named = health.get("agent_devices").and_then(|d| d.get("named")).and_then(Json::as_array);
        let machines = named
            .into_iter()
            .flatten()
            .take(MAX_MACHINE_NAMES)
            .filter_map(|d| Some((d.get("agent_id")?.as_str()?.to_owned(), d.get("name")?.as_str()?.to_owned())))
            .filter(|(id, name)| {
                (3..=8).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()) && !name.is_empty()
            })
            .collect();
        Names { machines }
    }

    fn machine(&self, agent: Option<&str>) -> Option<String> {
        let agent = agent?;
        self.machines.iter().find(|(id, _)| id == agent).map(|(_, name)| name.clone())
    }
}

/// The filter's parameters `?1` to `?6`, in order ([`WHERE_SQL`]).
type Bound<'a> = (
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    Option<&'static str>,
    Option<f64>,
    Option<&'a str>,
);

/// One store's filter, ready to bind: the query's own choices, and its search as `?6`.
struct Filter<'q> {
    q: &'q LiveCaseQuery,
    search: Option<String>,
}

impl<'q> Filter<'q> {
    /// The search of `q` over the store on `c`: each word with the rules (of those the store
    /// holds) and the machines whose names hold it, ignoring case as the console does
    /// ([`spud_console::case_list::Row::matches`]).
    fn new(c: &Connection, q: &'q LiveCaseQuery, names: &Names) -> Found<Self> {
        let Some(term) = q.search.as_deref() else { return Ok(Filter { q, search: None }) };
        let lower = term.to_lowercase();
        let words: Vec<&str> = lower.split(' ').filter(|w| !w.is_empty()).collect();
        if words.is_empty() {
            return Ok(Filter { q, search: None });
        }
        if words.len() > MAX_SEARCH_WORDS {
            return Err(Fail::Unavailable("search_too_long"));
        }
        let keys: Vec<String> = {
            let mut statement = c.prepare(&format!(
                "SELECT DISTINCT name_key FROM ({}) WHERE name_key IS NOT NULL LIMIT ?1",
                rows_sql()
            ))?;
            let rows = statement.query_map([MAX_SEARCH_RULES as i64 + 1], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if keys.len() > MAX_SEARCH_RULES {
            return Err(Fail::Unavailable("search_scope"));
        }
        let named: Vec<(String, String)> =
            keys.into_iter().filter_map(|k| rule_name(Some(&k)).map(|n| (k, n.to_lowercase()))).collect();
        let machines: Vec<(&str, String)> =
            names.machines.iter().map(|(id, n)| (id.as_str(), n.to_lowercase())).collect();
        let search: Vec<Json> = words
            .iter()
            .map(|w| {
                serde_json::json!({
                    "w": w,
                    "k": named.iter().filter(|(_, n)| n.contains(w)).map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
                    "m": machines.iter().filter(|(_, n)| n.contains(w)).map(|(id, _)| *id).collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(Filter { q, search: Some(Json::Array(search).to_string()) })
    }

    fn params(&self) -> Bound<'_> {
        (
            self.q.state,
            self.q.severity,
            self.q.input,
            origin_inputs(self.q.origin),
            self.q.since,
            self.search.as_deref(),
        )
    }
}

fn count_cases(c: &Connection, f: &Filter<'_>) -> Found<u64> {
    let (state, severity, input, origin, since, search) = f.params();
    let n: i64 = c.query_row(
        &format!("SELECT count(*) FROM ({}) ev {WHERE_SQL}", rows_sql()),
        params![state, severity, input, origin, since, search],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

fn select_cases(
    c: &Connection,
    f: &Filter<'_>,
    names: &Names,
    store: CaseStore,
    limit: u64,
    offset: u64,
) -> Found<Vec<LiveCaseRow>> {
    let sql = format!(
        "SELECT id,state,attempts,created,sev,fmt,signature,observed,input,rule,name_key,agent FROM ({}) ev {WHERE_SQL} {} \
         LIMIT ?7 OFFSET ?8",
        rows_sql(),
        order_sql(f.q.sort)
    );
    let mut statement = c.prepare(&sql)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let offset = i64::try_from(offset).unwrap_or(i64::MAX);
    let (state, severity, input, origin, since, search) = f.params();
    let rows = statement.query_map(params![state, severity, input, origin, since, search, limit, offset], |r| {
        case_row(r, names, store)
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// One case list row from the columns of [`rows_sql`], in its order.
fn case_row(r: &rusqlite::Row<'_>, names: &Names, store: CaseStore) -> rusqlite::Result<LiveCaseRow> {
    let text = |i: usize| r.get::<_, Option<String>>(i).ok().flatten();
    let input = text(8);
    Ok(LiveCaseRow {
        id: r.get(0)?,
        store,
        state: text(1).unwrap_or_default(),
        attempts: r.get::<_, Option<i64>>(2).ok().flatten(),
        created: r.get::<_, Option<f64>>(3).ok().flatten(),
        severity: text(4),
        input: spud_console::live::INPUTS.iter().copied().find(|i| Some(*i) == input.as_deref()).unwrap_or("alerts"),
        description: text(6),
        observed_at: text(7),
        rule: text(9),
        rule_name: rule_name(text(10).as_deref()),
        machine: names.machine(text(11).as_deref()),
    })
}

// ------------------------------------------------------------------------------ looks

/// The tables of looks this store has: the owner's answers, the coordinator's checks, its
/// reasons. An older store, or one without an inbox configured, may lack any of them: then that
/// person has no look.
struct LookTables {
    owner: bool,
    coordinator: bool,
    reasons: bool,
}

impl LookTables {
    fn of(c: &Connection) -> rusqlite::Result<Self> {
        let has = |name: &str| -> rusqlite::Result<bool> {
            c.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))
        };
        Ok(LookTables {
            owner: has("manager_owner_checks")?,
            coordinator: has("manager_coordinator_checks")?,
            reasons: has("manager_coordinator_reasons")?,
        })
    }

    /// The joins and columns that give, for each case `ev.id`, the owner's newest answer and the
    /// coordinator's newest check by the sequence of intake (decision V1: "newest" is the highest
    /// sequence; a time is shown, never compared) and how many of each there are, members as
    /// stored (decision V2: chosen first, judged after). Each table of checks is read once and
    /// grouped by case; the newest row is then found by its sequence (its primary key). Nine
    /// columns: owner count, at, answer, code; coordinator count, at, answer, code, reason.
    fn joins(&self) -> (String, &'static str) {
        let none_counts = "(SELECT NULL AS case_id,0 AS n,NULL AS s WHERE 0)";
        let none_rows = "(SELECT NULL AS seq,NULL AS at,NULL AS answer,NULL AS wrong WHERE 0)";
        let (oa, o) = if self.owner {
            // A person's looks only: never Line 3's advice (Astra R1 of Wave 33, P1 #1).
            (
                "(SELECT case_id,count(*) AS n,max(seq) AS s FROM manager_owner_checks WHERE NOT (substr(actor,1,6)='line3:') GROUP BY case_id)",
                "manager_owner_checks",
            )
        } else {
            (none_counts, none_rows)
        };
        let (ka, k) = if self.coordinator {
            (
                "(SELECT case_id,count(*) AS n,max(seq) AS s FROM manager_coordinator_checks GROUP BY case_id)",
                "manager_coordinator_checks",
            )
        } else {
            (none_counts, none_rows)
        };
        let r =
            if self.reasons { "manager_coordinator_reasons" } else { "(SELECT NULL AS seq,NULL AS reason WHERE 0)" };
        (
            format!(
                "LEFT JOIN {oa} oa ON oa.case_id=ev.id LEFT JOIN {o} o ON o.seq=oa.s \
                 LEFT JOIN {ka} ka ON ka.case_id=ev.id LEFT JOIN {k} k ON k.seq=ka.s LEFT JOIN {r} r ON r.seq=ka.s"
            ),
            "coalesce(oa.n,0),o.at,o.answer,o.wrong,coalesce(ka.n,0),k.at,k.answer,k.wrong,r.reason",
        )
    }
}

/// The looks of one case from the nine columns of [`LookTables::joins`] starting at `from`:
/// each person's newest look as stored, its count, and the members that could not be read at
/// all (a value of another type than its column's), counted in `unreadable` and left out. The
/// coordinator's reason is cleaned and cut to 200 characters on the way out (decision V8).
fn case_looks_from(r: &rusqlite::Row<'_>, from: usize) -> spud_console::looks::CaseLooks {
    use spud_console::looks::{CaseLooks, Look};
    // Each person's newest row: its count and members; a row with any member of another type than
    // its column's is one unreadable row (decision X6), and its look is left out.
    let row = |base: usize, with_reason: bool| {
        let count = r.get::<_, i64>(base).map(|n| u64::try_from(n).unwrap_or(0));
        let at = r.get::<_, Option<f64>>(base + 1);
        let answer = r.get::<_, Option<String>>(base + 2);
        let code = r.get::<_, Option<String>>(base + 3);
        let reason = if with_reason { r.get::<_, Option<String>>(base + 4) } else { Ok(None) };
        match (count, at, answer, code, reason) {
            (Ok(count), Ok(at), Ok(answer), Ok(code), Ok(reason)) => (count, Some((at, answer, code, reason)), 0u64),
            (count, ..) => (count.unwrap_or(0), None, 1u64),
        }
    };
    let (owner_count, owner, owner_bad) = row(from, false);
    let (coordinator_count, coordinator, coordinator_bad) = row(from + 4, true);
    let owner = owner.filter(|_| owner_count > 0).map(|(at, answer, code, _)| Look {
        who: Some("owner".into()),
        at,
        answer,
        code,
        reason: None,
    });
    let coordinator = coordinator.filter(|_| coordinator_count > 0).map(|(at, answer, code, reason)| Look {
        who: Some("coordinator".into()),
        at,
        answer,
        code,
        reason: reason.map(|t| crate::checks::clean_reason(&t)).filter(|t| !t.is_empty()),
    });
    CaseLooks { owner, owner_count, coordinator, coordinator_count, unreadable: owner_bad + coordinator_bad }
}

/// Longest wait for a lock when the case page reads one case's looks: a secondary part of the
/// page, which says its looks could not be read rather than hold the page up.
const CASE_LOOKS_WAIT: Duration = Duration::from_millis(50);

/// Where a case that waits for a person stands in the looks answer (decision X1): critical,
/// then high, then a case that only waits for review; `None`: not in the answer.
fn looks_rank(severity: Option<&str>, state: Option<&str>) -> Option<u8> {
    match (severity, state) {
        (Some("critical"), _) => Some(0),
        (Some("high"), _) => Some(1),
        (_, Some("needs_review")) => Some(2),
        _ => None,
    }
}

/// The answer about looks (decisions V1 to V8, V12, X1, X5): every case of the hot queue that waits
/// for a person (high or critical by severity, or waiting for review by its state, whatever its
/// severity) with what decides about it ([`LookTables::joins`]), put on one side by the console's
/// own rule ([`spud_console::looks::decide`], at `read_at`), from one read transaction. Each side:
/// critical first, then high, then the cases only waiting for review, newest first inside each, at
/// most `at_most`, and its true total in that snapshot.
///
/// Two passes in the one transaction: the first selects each case's id, time, state and severity
/// (the severity its one JSON read, selected once and used nowhere else in the SQL) with its looks;
/// which cases are in and their order are worked out here, outside the SQL. The second works out
/// the fields of a list row only for the cases returned (at most twice `at_most`), by id.
fn looks_answer(
    c: &Connection,
    at_most: u32,
    names: &Names,
    read_at: f64,
    forgotten: Option<u64>,
) -> rusqlite::Result<spud_console::looks::LooksAnswer> {
    use spud_console::looks::{CaseLooks, Decision, LooksAnswer, LooksEntry, LooksSide, decide};
    let tables = LookTables::of(c)?;
    let (joins, columns) = tables.joins();
    let has_archive = is_attached(c, "closings")? && has_table(c, "closings", "phone_high_cases")?;
    let archive_complete = if has_archive {
        Some(c.query_row("SELECT NOT EXISTS(SELECT 1 FROM closings.phone_high_scan WHERE done=0)", [], |r| r.get(0))?)
    } else {
        None
    };
    // A historical high without any look is known to wait. Count the whole index, fetching
    // only the top page of never-looked-at cases plus the bounded set with a look to evaluate.
    let checked = match (tables.owner, tables.coordinator) {
        (true, true) => {
            "SELECT case_id FROM manager_owner_checks WHERE NOT (substr(actor,1,6)='line3:') UNION SELECT case_id FROM manager_coordinator_checks"
        }
        (true, false) => "SELECT case_id FROM manager_owner_checks WHERE NOT (substr(actor,1,6)='line3:')",
        (false, true) => "SELECT case_id FROM manager_coordinator_checks",
        _ => "SELECT NULL WHERE 0",
    };
    let (archived_total, archived) = if has_archive {
        let total: i64 = c.query_row("SELECT count(*) FROM closings.phone_high_cases", [], |r| r.get(0))?;
        let top = |severity: &str| {
            format!(
                " UNION ALL SELECT * FROM (
            SELECT id,created,state,sev FROM closings.phone_high_cases WHERE sev='{severity}'
            AND id NOT IN (SELECT id FROM known) ORDER BY created DESC,id LIMIT {at_most})"
            )
        };
        (
            u64::try_from(total).unwrap_or(0),
            format!(
                " UNION ALL SELECT h.id,h.created,h.state,h.sev FROM closings.phone_high_cases h
            WHERE h.id IN (SELECT id FROM known){}{}",
                top("critical"),
                top("high")
            ),
        )
    } else {
        (0, String::new())
    };
    // A duplicate between an archive index entry and a hot row can follow restoration or
    // re-admission. Count it exactly once and use the current hot row.
    let sql = format!(
        "WITH known(id) AS MATERIALIZED (SELECT id FROM events UNION {checked}),
         old AS (SELECT NULL AS id,NULL AS created,NULL AS state,NULL AS sev WHERE 0 {archived})
         SELECT ev.id,ev.created,ev.state,ev.sev,ev.historical,{columns} FROM
         (SELECT id,created,state,{sev} AS sev,0 AS historical FROM events
          UNION ALL SELECT id,created,state,sev,
                CASE WHEN EXISTS(SELECT 1 FROM events WHERE events.id=old.id) THEN 2 ELSE 1 END FROM old) ev {joins}",
        sev = field("$.detector_severity"),
    );
    let mut archived_seen = 0u64;
    // Every case that waits for a person, with its place and its looks.
    let mut wanted: Vec<(u8, f64, String, CaseLooks)> = Vec::new();
    {
        let mut statement = c.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(r) = rows.next()? {
            let text = |i: usize| r.get::<_, Option<String>>(i).ok().flatten();
            let id: String = r.get(0)?;
            let historical: i64 = r.get(4)?;
            if historical != 0 {
                archived_seen += 1;
            }
            if historical == 2 {
                continue;
            }
            let Some(rank) = looks_rank(text(3).as_deref(), text(2).as_deref()) else { continue };
            let created = r.get::<_, Option<f64>>(1).ok().flatten().unwrap_or(f64::NEG_INFINITY);
            wanted.push((rank, created, id, case_looks_from(r, 5)));
        }
    }
    wanted.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));
    let at_most = at_most as usize;
    let (mut waiting, mut looked_at) = ((Vec::new(), archived_total.saturating_sub(archived_seen)), (Vec::new(), 0u64));
    for (_, _, id, looks) in wanted {
        let side = match decide(&looks, read_at) {
            Decision::LookedAt(_) => &mut looked_at,
            Decision::Waits(_) => &mut waiting,
        };
        side.1 = side.1.saturating_add(1);
        if side.0.len() < at_most {
            side.0.push((id, looks));
        }
    }
    // The list rows of the cases returned only.
    let ids: Vec<&str> = waiting.0.iter().chain(looked_at.0.iter()).map(|(id, _)| id.as_str()).collect();
    let mut rows: std::collections::BTreeMap<String, LiveCaseRow> = std::collections::BTreeMap::new();
    if !ids.is_empty() {
        let sql = format!(
            "SELECT id,state,attempts,created,sev,fmt,signature,observed,input,rule,name_key,agent FROM ({}) ev \
             WHERE ev.id IN (SELECT value FROM json_each(?1))",
            rows_sql()
        );
        let mut statement = c.prepare(&sql)?;
        let list = serde_json::to_string(&ids).unwrap_or_else(|_| "[]".to_owned());
        for row in statement.query_map([&list], |r| case_row(r, names, CaseStore::Hot))? {
            let row = row?;
            rows.insert(row.id.clone(), row);
        }
        if has_archive {
            let mut s = c.prepare("SELECT h.id,h.state,NULL,h.created,h.sev,NULL,NULL,NULL,h.input,h.rule,
                CASE WHEN h.input='flow' THEN 'flow:'||h.rule
                     WHEN h.input IN ('alerts','agents','netsensor','gateway_settings','dns_counters') THEN 'rule:'||h.rule END,h.agent,
                EXISTS(SELECT 1 FROM archived_events a WHERE a.id=h.id) FROM closings.phone_high_cases h
                WHERE h.id IN (SELECT value FROM json_each(?1))")?;
            for row in s.query_map([&list], |r| {
                case_row(r, names, if r.get::<_, bool>(12)? { CaseStore::Archived } else { CaseStore::Sealed })
            })? {
                let row = row?;
                rows.entry(row.id.clone()).or_insert(row);
            }
        }
    }
    let side = |(cases, total): (Vec<(String, CaseLooks)>, u64),
                rows: &mut std::collections::BTreeMap<String, LiveCaseRow>| LooksSide {
        cases: cases.into_iter().filter_map(|(id, looks)| Some(LooksEntry { row: rows.remove(&id)?, looks })).collect(),
        total,
    };
    let waiting = side(waiting, &mut rows);
    let looked_at = side(looked_at, &mut rows);
    Ok(LooksAnswer { waiting, looked_at, forgotten, archive_complete })
}

/// What decides about one case by id ([`LookTables::joins`]), from the hot queue, where the
/// checks are kept by case id whatever store holds the case.
fn looks_of_one(c: &Connection, id: &str) -> rusqlite::Result<spud_console::looks::CaseLooks> {
    let (joins, columns) = LookTables::of(c)?.joins();
    let sql = format!("SELECT {columns} FROM (SELECT ?1 AS id) ev {joins}");
    c.query_row(&sql, [id], |r| Ok(case_looks_from(r, 0)))
}

fn page_from(c: &Connection, q: &LiveCaseQuery, names: &Names, store: CaseStore) -> Found<LiveCasePage> {
    let f = Filter::new(c, q, names)?;
    let total = count_cases(c, &f)?;
    let mut rows = select_cases(c, &f, names, store, u64::from(PAGE_SIZE) + 1, q.offset())?;
    let has_more = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    Ok(LiveCasePage { rows, total: Some(total), has_more, sealed_scope: None })
}

/// Rows of several sealed parts in the order of `sort`, as [`order_sql`] orders one part.
fn sort_rows(rows: &mut [LiveCaseRow], sort: Sort) {
    use std::cmp::Ordering;
    let time = |a: &LiveCaseRow, b: &LiveCaseRow| {
        b.created.partial_cmp(&a.created).unwrap_or(Ordering::Equal).then_with(|| a.id.cmp(&b.id))
    };
    let standing = |state: &str| match state {
        "needs_review" => 0,
        "incomplete" => 1,
        "pending" => 2,
        "processing" => 3,
        _ => 4,
    };
    let severity = |r: &LiveCaseRow| spud_console::case_list::severity_rank(r.severity.as_deref());
    match sort {
        Sort::Newest => rows.sort_by(time),
        Sort::Oldest => rows.sort_by(|a, b| time(b, a)),
        Sort::Severe => rows.sort_by(|a, b| {
            standing(&a.state)
                .cmp(&standing(&b.state))
                .then_with(|| severity(b).cmp(&severity(a)))
                .then_with(|| time(a, b))
        }),
    }
}

// -------------------------------------------------------------- one case

fn json_of(value: &Value) -> Json {
    Json::try_from(value.clone()).unwrap_or(Json::Null)
}

fn scalar(value: Option<&Json>) -> Option<String> {
    match value {
        Some(Json::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Json::Number(n)) => Some(n.to_string()),
        Some(Json::Bool(b)) => Some(b.to_string()),
        _ => None,
    }
}

/// The network facts an event keeps beyond [`FIELDS`] (Wave 39D): a flow alert's record
/// (exporter direction, packets, bytes, TCP flags, interfaces), a network-watch record's
/// socket and owning process (`data.net`), and an audit call's socket address
/// (`data.sockaddr`). Shown as kept, never masked.
fn event_net_fields(event: &Json) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(o) = event
        .get("source_occurrence")
        .filter(|_| event.get("source_format").and_then(Json::as_str) == Some(crate::flow_alerts::FORMAT))
    {
        for (label, key) in [
            ("Flow direction", "direction"),
            ("Packets", "packets"),
            ("Bytes", "bytes"),
            ("TCP flags", "tcp_flags"),
            ("Input interface", "in_if"),
            ("Output interface", "out_if"),
            ("Flow protocol", "proto"),
        ] {
            if let Some(v) = scalar(o.get(key)) {
                out.push((label, v));
            }
        }
    }
    let data = event.get("data");
    if let Some(net) = data.and_then(|d| d.get("net")) {
        let word = |k: &str| scalar(net.get(k));
        let mut socket = Vec::new();
        for k in ["kind", "proto", "direction", "mode", "state"] {
            if let Some(v) = word(k) {
                socket.push(format!("{k} {v}"));
            }
        }
        for (label, ip, port) in [("local", "local_ip", "local_port"), ("remote", "remote_ip", "remote_port")] {
            match (word(ip), word(port)) {
                (Some(a), Some(p)) => socket.push(format!("{label} {a}:{p}")),
                (Some(a), None) => socket.push(format!("{label} {a}")),
                _ => {}
            }
        }
        if !socket.is_empty() {
            out.push(("Socket", socket.join(", ")));
        }
        let mut process = Vec::new();
        for k in ["pid", "uid", "comm", "exe"] {
            if let Some(v) = word(k) {
                process.push(format!("{k} {v}"));
            }
        }
        if !process.is_empty() {
            out.push(("Process", process.join(", ")));
        }
    }
    if let Some(sock) = data.and_then(|d| d.get("sockaddr")) {
        let target =
            match (scalar(sock.get("remote_ip")), scalar(sock.get("remote_port")), scalar(sock.get("unix_path"))) {
                (Some(ip), Some(port), _) => Some(format!("{ip}:{port}")),
                (Some(ip), None, _) => Some(ip),
                (None, _, Some(path)) => Some(format!("unix {path}")),
                _ => None,
            };
        if let Some(t) = target {
            let family = scalar(sock.get("addr_family")).or_else(|| scalar(sock.get("family")));
            out.push(("SOCKADDR target", family.map_or(t.clone(), |f| format!("{t} ({f})"))));
        }
    }
    out
}

/// A case's addresses with their offline location and its ports with their usual service and
/// risk (Wave 39D), from the fields already shown.
fn location_fields(fields: &[(&'static str, String)], geoip: &crate::site::GeoIp) -> Vec<(&'static str, String)> {
    let get = |label: &str| fields.iter().find(|(l, _)| *l == label).map(|(_, v)| v.as_str());
    let mut out = Vec::new();
    for (address, label) in [("Source address", "Source location"), ("Destination address", "Destination location")] {
        if let Some(ip) = get(address).and_then(|a| a.parse::<std::net::IpAddr>().ok()) {
            out.push((label, geoip.resolve(ip).location_label()));
        }
    }
    let proto = get("Transport").filter(|t| *t != "unknown").unwrap_or("tcp");
    let ports: Vec<String> = ["Destination port", "Source port"]
        .iter()
        .filter_map(|l| get(l).and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0))
        .map(|p| spud_proto::ip_intel::classify_port(proto, p).summary_label())
        .collect();
    if !ports.is_empty() {
        out.push(("Port service", ports.join("; ")));
    }
    out
}

/// Event fields shown, with their labels. Anything else stays in the store.
const FIELDS: [(&str, &str); 18] = [
    ("Observed", "observed_at"),
    ("Collector", "collector_id"),
    ("Source format", "source_format"),
    ("Provenance", "provenance"),
    ("Identity assurance", "identity_assurance"),
    ("Source address", "src_ip"),
    ("Source port", "src_port"),
    ("Destination address", "dst_ip"),
    ("Destination port", "dst_port"),
    ("Transport", "transport"),
    ("Signature id", "signature_id"),
    ("Signature", "signature"),
    ("Category", "category"),
    ("Detector severity", "detector_severity"),
    ("Action", "action"),
    ("Source digest", "source_digest"),
    ("Signature revision", "signature_revision"),
    ("Event id", "event_id"),
];

fn case_from(case: &spud_cases::Case, id: &str, store: CaseStore, part: Option<&str>) -> LiveCase {
    let event = json_of(&case.event);
    let result = case.result.as_ref().map(json_of);
    let record = case.archive_record.as_ref().map(|m| json_of(&Value::Object(m.clone())));
    let number = |key: &str| record.as_ref().and_then(|r| r.get(key)).and_then(Json::as_f64);
    LiveCase {
        id: id.to_owned(),
        store,
        part: part.map(str::to_owned),
        input: input_of_event(
            event.get("source_format").and_then(Json::as_str),
            event.get("manager_input").and_then(Json::as_str),
        ),
        state: case.state.as_str().unwrap_or_default().to_owned(),
        attempts: case.attempts.as_number().and_then(|n| n.as_i64()),
        severity: scalar(event.get("detector_severity")),
        created: number("created"),
        updated: number("updated"),
        archived: number("archived"),
        fields: FIELDS
            .iter()
            .filter_map(|(label, key)| scalar(event.get(*key)).map(|v| (*label, v)))
            .chain(event_net_fields(&event))
            .collect(),
        limitations: event
            .get("limitations")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .take(8)
            .map(str::to_owned)
            .collect(),
        result_status: result.as_ref().and_then(|r| scalar(r.get("status"))),
        result_reason: result.as_ref().and_then(|r| scalar(r.get("reason"))),
        result_summary: result.as_ref().and_then(|r| scalar(r.get("summary_untrusted"))),
        notification: record.as_ref().and_then(|r| archived_notification(r.get("notification"))),
        shadow_event_sha256: None,
        // Both reads check the body against its stored digest before returning it.
        digest_verified: true,
    }
}

fn archived_notification(value: Option<&Json>) -> Option<String> {
    let parsed = match value? {
        Json::String(s) if !s.is_empty() => serde_json::from_str::<Json>(s).ok()?,
        other => other.clone(),
    };
    Some(scalar(parsed.get("state")).map_or_else(|| "recorded".to_owned(), |s| format!("state {s}")))
}

fn hot_case(c: &Connection, id: &str) -> Found<Option<Keyed>> {
    let case = match spud_cases::queue::hot_get(c, id) {
        Ok(case) => case,
        Err(e) if e.rejection() == Some("unknown_event") => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let times: Option<(f64, f64)> = c
        .query_row("SELECT created,updated FROM events WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let notification: Option<(String, i64)> = c
        .query_row("SELECT state,attempts FROM notifications WHERE event_id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let mut live = case_from(&case, id, CaseStore::Hot, None);
    live.created = times.map(|t| t.0);
    live.updated = times.map(|t| t.1);
    live.notification = notification.map(|(state, attempts)| format!("state {state}, {attempts} attempt(s)"));
    Ok(Some((live, crate::net_context::Key::of(&json_of(&case.event)))))
}

/// A case in the archive or in a sealed part (both use the cold record layout).
fn archived_case(c: &Connection, id: &str, store: CaseStore, part: Option<&str>) -> Found<Option<Keyed>> {
    match spud_cases::retention::archived_case(c, id) {
        Ok(case) => Ok(Some((case_from(&case, id, store, part), crate::net_context::Key::of(&json_of(&case.event))))),
        Err(e) if e.rejection() == Some("unknown_archived_event") => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The 32 bytes behind `evt-<64 lower-case hex>`: the key the sealed index uses.
fn id_bytes(id: &str) -> Option<[u8; 32]> {
    let hex = id.strip_prefix("evt-")?.as_bytes();
    if hex.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.chunks(2)) {
        *slot = (nibble(*pair.first()?)? << 4) | nibble(*pair.get(1)?)?;
    }
    Some(out)
}

// ----------------------------------------------------------- other pages

fn notifications(c: &Connection, q: &LiveNotificationQuery) -> Found<LiveNotifications> {
    let mut by_state = Vec::new();
    {
        let mut statement =
            c.prepare("SELECT state,count(*) FROM notifications GROUP BY state ORDER BY state LIMIT 64")?;
        for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (state, n) = row?;
            by_state.push((state, u64::try_from(n).unwrap_or(0)));
        }
    }
    let mut statement = c.prepare(
        "SELECT event_id,severity,state,attempts,created,published,last_error FROM notifications \
         WHERE (?1 IS NULL OR state=?1) ORDER BY created DESC,event_id LIMIT ?2 OFFSET ?3",
    )?;
    let offset = i64::try_from(q.offset()).unwrap_or(i64::MAX);
    let rows = statement.query_map(params![q.state, i64::from(PAGE_SIZE) + 1, offset], |r| {
        Ok(LiveNotificationRow {
            event_id: r.get(0)?,
            severity: r.get::<_, Option<String>>(1).ok().flatten().unwrap_or_default(),
            state: r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_default(),
            attempts: r.get::<_, Option<i64>>(3).ok().flatten().unwrap_or(0),
            created: r.get::<_, Option<f64>>(4).ok().flatten(),
            published: r.get::<_, Option<f64>>(5).ok().flatten(),
            last_error: r.get::<_, Option<String>>(6).ok().flatten(),
        })
    })?;
    let mut rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    let has_more = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    Ok(LiveNotifications { by_state, rows, has_more })
}

fn follow_report(c: &Connection) -> Found<LiveSourceReport> {
    let mut inputs: Vec<LiveInput> = Vec::new();
    {
        let mut statement =
            c.prepare("SELECT source,offset,discarding,updated FROM follow_cursor ORDER BY source LIMIT 32")?;
        let rows = statement.query_map([], |r| {
            Ok(LiveInput {
                name: r.get(0)?,
                offset: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                discarding: r.get::<_, Option<bool>>(2).ok().flatten().unwrap_or(false),
                updated: r.get::<_, Option<f64>>(3).ok().flatten(),
                counters: Vec::new(),
                behind: None,
            })
        })?;
        for row in rows {
            inputs.push(row?);
        }
    }
    {
        let mut statement =
            c.prepare("SELECT source,name,value FROM follow_counters ORDER BY source,name LIMIT 1024")?;
        for row in
            statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?
        {
            let (source, name, value) = row?;
            if let Some(input) = inputs.iter_mut().find(|i| i.name == source) {
                input.counters.push((name, u64::try_from(value).unwrap_or(0)));
            }
        }
    }
    let mut gaps = Vec::new();
    {
        let mut statement =
            c.prepare("SELECT source,reason,offset,lost_bytes,observed FROM follow_gaps ORDER BY id DESC LIMIT 50")?;
        let rows = statement.query_map([], |r| {
            Ok(LiveGap {
                source: r.get(0)?,
                reason: r.get(1)?,
                offset: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                lost_bytes: r.get::<_, Option<i64>>(3).ok().flatten().and_then(|n| u64::try_from(n).ok()),
                observed: r.get::<_, Option<f64>>(4).ok().flatten(),
            })
        })?;
        for row in rows {
            gaps.push(row?);
        }
    }
    let total: i64 = c.query_row("SELECT count(*) FROM follow_gaps", [], |r| r.get(0))?;
    Ok(LiveSourceReport {
        inputs,
        gaps,
        gaps_total: u64::try_from(total).unwrap_or(0),
        // Filled by `source` from the evidence store, when the state has one.
        devices: LiveReading::Available(Vec::new()),
    })
}

/// The agents input's saved position and counters. Its devices are read by [`agent_devices`].
fn agent_inputs(c: &Connection) -> Found<Vec<LiveInput>> {
    let mut out = Vec::new();
    let mut counters = Vec::new();
    {
        let mut statement = c.prepare("SELECT name,value FROM agent_counters ORDER BY name LIMIT 64")?;
        for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (name, value) = row?;
            counters.push((name, u64::try_from(value).unwrap_or(0)));
        }
    }
    let cursor: Option<(i64, bool, f64)> = c
        .query_row("SELECT offset,discarding,updated FROM agent_cursor WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    if let Some((offset, discarding, updated)) = cursor {
        out.push(LiveInput {
            name: "feed:agents".to_owned(),
            offset: u64::try_from(offset).unwrap_or(0),
            discarding,
            updated: Some(updated),
            counters,
            behind: None,
        });
    }
    Ok(out)
}

/// One row per device the evidence store holds, at most [`spud_console::live::MAX_DEVICES`], with
/// the number of sequence gaps recorded for it. One short read; the gap table is bounded by the
/// manager (4096 rows).
fn agent_devices(c: &Connection) -> Found<Vec<LiveDevice>> {
    let mut statement = c.prepare(
        "SELECT d.device,d.epoch,d.last_seq,d.last_seen,d.stored,\
         (SELECT count(*) FROM agent_sequence_gaps g WHERE g.device=d.device) \
         FROM agent_devices d ORDER BY d.device LIMIT ?1",
    )?;
    let whole = |r: &rusqlite::Row<'_>, i: usize| -> rusqlite::Result<u64> {
        Ok(u64::try_from(r.get::<_, i64>(i)?).unwrap_or(0))
    };
    let rows = statement.query_map([spud_console::live::MAX_DEVICES as i64], |r| {
        Ok(LiveDevice {
            device: r.get(0)?,
            epoch: whole(r, 1)?,
            last_sequence: whole(r, 2)?,
            last_seen: r.get::<_, Option<f64>>(3).ok().flatten(),
            stored: whole(r, 4)?,
            sequence_gaps: whole(r, 5)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
}

/// Both agent reads in one transaction, so a device row and the position agree.
fn agent_report(c: &Connection) -> Found<(Vec<LiveInput>, Vec<LiveDevice>)> {
    Ok((agent_inputs(c)?, agent_devices(c)?))
}

impl LiveReader {
    /// The network sensor's summary rows for a case ([`crate::net_context::summary`]), read from
    /// the evidence store in one short read of its own. None when the state has no evidence store
    /// or no network records; one row saying "store busy" when the store is locked.
    fn network_summary(&self, key: &crate::net_context::Key) -> Vec<(&'static str, String)> {
        let geoip = Arc::clone(&self.geoip);
        let read = |c: &Connection| -> spud_store::rusqlite::Result<Vec<(&'static str, String)>> {
            let mut rows = crate::net_context::summary(c, key)?;
            // Wave 39D: each busiest peer in full (address, offline place, ports and services,
            // counts, protocol facts), from the records' own JSON.
            rows.extend(crate::net_context::peer_rows(c, key, &geoip)?);
            Ok(rows)
        };
        match self.read_log(&self.in_state(AGENTS), |c| Ok(read(c)?)) {
            Ok(rows) => rows,
            Err(Fail::Busy) => vec![("Network records", "store busy".to_owned())],
            Err(_) => Vec::new(),
        }
    }

    /// What explains a file-change case, when something does ([`crate::package_context`]): the
    /// package manager's actions around the change and the file's answer from the package
    /// database. Shown only. The case's naming record comes from the hot queue
    /// (`manager_case_facts.record`); a case without one (an older case, an archived one, not a
    /// file change) shows nothing. One row saying "store busy" when the evidence store is locked.
    fn package_lines(&self, id: &str) -> Vec<(&'static str, String)> {
        let named = self.read(&self.in_state(QUEUE), |c| {
            if !has_table(c, "main", "manager_case_facts")? || !has_column(c, "manager_case_facts", "record")? {
                return Ok(None);
            }
            Ok(c.query_row("SELECT record FROM manager_case_facts WHERE case_id=?1", [id], |r| {
                r.get::<_, Option<i64>>(0)
            })
            .optional()?
            .flatten())
        });
        let Ok(Some(named)) = named else { return Vec::new() };
        match self.read_log(&self.in_state(AGENTS), |c| {
            crate::package_context::summary(c, named).map_err(|e| Fail::Unavailable(e.code()))
        }) {
            Ok(rows) => rows,
            Err(Fail::Busy) => vec![("Package activity", "store busy".to_owned())],
            Err(_) => Vec::new(),
        }
    }

    /// The receiver's context for a storage or gateway case ([`crate::event_context`]): who did a
    /// storage audit event and how often it repeats; a firewall block's reply shape; a class's own
    /// title. Shown only. Nothing when the store is not there (the inputs are off) or keeps
    /// nothing for the case; one row saying "store busy" when it is locked.
    fn event_context_lines(&self, id: &str) -> Vec<(&'static str, String)> {
        match self.read_log(&self.in_state(crate::event_context::STORE), |c| {
            crate::event_context::lines_for(c, id).map_err(|e| Fail::Unavailable(e.code()))
        }) {
            Ok(rows) => rows,
            Err(Fail::Busy) => vec![("Context", "store busy".to_owned())],
            Err(_) => Vec::new(),
        }
    }

    /// Bytes of the agents input not yet read, from the manager's own health record. `None` when
    /// the record is missing, unreadable or has no such number.
    fn agents_bytes_behind(&self) -> Option<u64> {
        let LiveReading::Available(health) = LiveSource::health(self) else { return None };
        health.get("feeds")?.get("agents")?.get("bytes_behind")?.as_u64()
    }

    /// The digest of the model profile the reviewer uses, from the manager's own health record
    /// (`review.profile_sha256`). `None` when the record is missing, unreadable or does not say.
    fn profile_in_use(&self) -> Option<String> {
        let LiveReading::Available(health) = LiveSource::health(self) else { return None };
        health.get("review")?.get("profile_sha256")?.as_str().map(str::to_owned)
    }
}

/// The brief of `day`, read with the checks of [`LiveSource::brief`]: `None` when it does not
/// exist, an error code when it cannot be read or names another day.
fn read_one_brief(state: &Path, day: i64) -> Option<std::result::Result<Json, &'static str>> {
    match crate::daily_brief::read_brief(state, day) {
        Ok(Some(brief)) if brief.get("day").and_then(Json::as_str) == Some(crate::brief_days::date(day).as_str()) => {
            Some(Ok(brief))
        }
        // Pruned between the listing and the read.
        Ok(None) => None,
        Ok(Some(_)) | Err(_) => Some(Err("brief_unreadable")),
    }
}

/// The days with a brief, oldest first: each a plain file named exactly `YYYY-MM-DD.json` in
/// `briefs/`, which has to be a plain folder. A link, of the folder or of a file, is not followed.
fn brief_days_present(state: &Path) -> Result<Vec<i64>> {
    let dir = state.join(crate::daily_brief::BRIEFS_DIR);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(Error::new("brief_folder_not_plain")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    }
    let mut days = crate::daily_brief::written_days(state)?;
    days.retain(|day| {
        std::fs::symlink_metadata(dir.join(format!("{}.json", crate::brief_days::date(*day))))
            .is_ok_and(|m| m.is_file())
    });
    Ok(days)
}

// ------------------------------------------------------- the case page's four reads

/// A case id the case-page reads look up: `evt-` and 64 lower-case hex digits.
fn case_id_ok(id: &str) -> bool {
    id_bytes(id).is_some()
}

fn has_table(c: &Connection, schema: &str, table: &str) -> rusqlite::Result<bool> {
    let sql = match schema {
        "closings" => "SELECT count(*)>0 FROM closings.sqlite_master WHERE type='table' AND name=?1",
        "actions" => "SELECT count(*)>0 FROM actions.sqlite_master WHERE type='table' AND name=?1",
        "cold" => "SELECT count(*)>0 FROM cold.sqlite_master WHERE type='table' AND name=?1",
        _ => "SELECT count(*)>0 FROM main.sqlite_master WHERE type='table' AND name=?1",
    };
    c.query_row(sql, [table], |r| r.get(0))
}

fn has_column(c: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    c.query_row("SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2", [table, column], |r| r.get(0))
}

fn is_attached(c: &Connection, alias: &str) -> rusqlite::Result<bool> {
    c.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name=?1", [alias], |r| r.get(0))
}

/// A code as the console shows codes: lower-case letters, digits, `_`, `.` and `-`, at most 64.
fn code_of(text: &str) -> Option<String> {
    let ok = (1..=64).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'));
    ok.then(|| text.to_owned())
}

/// A SHA-256 digest as 64 lower-case hex digits, or nothing.
fn digest_of(text: Option<&str>) -> Option<String> {
    text.filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .map(str::to_owned)
}

/// What is kept of the evidence a case was shown.
enum Kept {
    /// A document, its fingerprint as kept, and whether it is line 1's.
    Document { text: String, sha256: String, front_line: bool },
    /// A review shows evidence version 2 was sent, and no document was kept for it (a manager
    /// before this build).
    Unrecorded,
    /// No evidence version 2 document was built for the case.
    None,
}

fn kept_evidence(c: &Connection, id: &str) -> Found<Kept> {
    // Version 1's table first, then the other versions' (K6): a case has its row in one; where
    // an older build wrote version 1's after this build wrote the other's, version 1's is newer.
    for sent in crate::review_store::SENT_TABLES {
        if !has_table(c, "main", sent)? {
            continue;
        }
        let row: Option<(i64, String, Option<String>)> = c
            .query_row(
                &format!("SELECT evidence_version,evidence_sha256,document FROM {sent} WHERE case_id=?1"),
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            Some((_, sha256, Some(text))) => return Ok(Kept::Document { text, sha256, front_line: false }),
            Some((2, _, None)) => return Ok(Kept::Unrecorded),
            _ => {}
        }
    }
    if has_table(c, "main", "manager_front_sent")? {
        let row: Option<(String, String)> = c
            .query_row(
                "SELECT document,fingerprint FROM manager_front_sent WHERE case_id=?1 ORDER BY seq DESC LIMIT 1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((text, sha256)) = row {
            return Ok(Kept::Document { text, sha256, front_line: true });
        }
    }
    // Asked with evidence version 2 by a build that kept no document.
    if has_table(c, "main", "manager_reviews")? && has_column(c, "manager_reviews", "evidence_version")? {
        let v2: bool =
            c.query_row("SELECT count(*)>0 FROM manager_reviews WHERE case_id=?1 AND evidence_version=2", [id], |r| {
                r.get(0)
            })?;
        if v2 {
            return Ok(Kept::Unrecorded);
        }
    }
    if has_table(c, "main", "manager_front_answers")? {
        let asked: bool = c.query_row(
            "SELECT count(*)>0 FROM manager_front_answers WHERE case_id=?1 AND outcome<>'not_asked' AND fingerprint<>''",
            [id],
            |r| r.get(0),
        )?;
        if asked {
            return Ok(Kept::Unrecorded);
        }
    }
    Ok(Kept::None)
}

/// The kept document as the console takes it: shown only when its SHA-256 is the fingerprint
/// kept with it.
fn sent_evidence(kept: Kept) -> LiveReading<Option<spud_console::case_detail::SentEvidence>> {
    use spud_console::case_detail::{EVIDENCE_NOT_SUPPLIED, SentEvidence};
    match kept {
        Kept::None => LiveReading::Available(None),
        Kept::Unrecorded => LiveReading::Unavailable(EVIDENCE_NOT_SUPPLIED),
        Kept::Document { text, sha256, front_line } => {
            if text.len() > crate::review_store::MAX_SENT_BYTES {
                return LiveReading::Unavailable("evidence_unreadable");
            }
            let digest_verified = spud_proto::digest::sha256_hex(text.as_bytes()).as_str() == sha256;
            let document = serde_json::from_str::<Json>(&text).unwrap_or(Json::Null);
            if digest_verified && document.is_null() {
                return LiveReading::Unavailable("evidence_unreadable");
            }
            LiveReading::Available(Some(SentEvidence { document, digest_verified, front_line }))
        }
    }
}

/// One `manager_reviews` row, as kept (columns an older build did not have read as empty), with
/// what was kept beside it.
struct ReviewRow {
    asked_at: Option<f64>,
    answered_at: Option<f64>,
    outcome: String,
    disposition: Option<String>,
    confidence: Option<String>,
    abstained: Option<bool>,
    version: Option<i64>,
    evidence_version: Option<i64>,
    rule_assessment: Option<String>,
    proposed_action: Option<String>,
    evidence_sha256: Option<String>,
    profile_sha256: Option<String>,
    /// `advice = 1`: asked as advice with no power (advice mode); absent in an older store.
    advice: Option<i64>,
    /// Behind line 1: why line 2 asked it; absent in an older store.
    via: Option<String>,
}

/// The review row of a case: `Ok(None)` when the reviewer keeps no table (it never ran), and
/// `Ok(Some(None))` when it keeps one with no row for the case.
fn review_row(c: &Connection, id: &str) -> Found<Option<Option<ReviewRow>>> {
    if !has_table(c, "main", "manager_reviews")? {
        return Ok(None);
    }
    let col = |name: &'static str| -> Found<&'static str> {
        Ok(if has_column(c, "manager_reviews", name)? { name } else { "NULL" })
    };
    let sql = format!(
        "SELECT asked_at,answered_at,outcome,disposition,confidence,abstained,{},{},{},{},{},{} FROM manager_reviews WHERE case_id=?1",
        col("version")?,
        col("evidence_version")?,
        col("rule_assessment")?,
        col("proposed_action")?,
        col("advice")?,
        col("via")?
    );
    let row = c
        .query_row(&sql, [id], |r| {
            Ok(ReviewRow {
                asked_at: r.get(0)?,
                answered_at: r.get(1)?,
                outcome: r.get(2)?,
                disposition: r.get(3)?,
                confidence: r.get(4)?,
                abstained: r.get(5)?,
                version: r.get(6)?,
                evidence_version: r.get(7)?,
                rule_assessment: r.get(8)?,
                proposed_action: r.get(9)?,
                evidence_sha256: None,
                profile_sha256: None,
                advice: r.get(10)?,
                via: r.get(11)?,
            })
        })
        .optional()?;
    let Some(mut row) = row else { return Ok(Some(None)) };
    for sent in crate::review_store::SENT_TABLES {
        if !has_table(c, "main", sent)? {
            continue;
        }
        let found: Option<(String, Option<String>)> = c
            .query_row(&format!("SELECT evidence_sha256,profile_sha256 FROM {sent} WHERE case_id=?1"), [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((sha, profile)) = found {
            row.evidence_sha256 = digest_of(Some(&sha));
            row.profile_sha256 = digest_of(profile.as_deref());
            break;
        }
    }
    Ok(Some(Some(row)))
}

/// Most ids of one answer's citations shown.
const MAX_CITED: usize = 20;
/// Longest model summary kept for the page (the answer form allows 600 characters).
const MAX_SUMMARY_CHARS: usize = 2000;

/// The stored verdict's citations, summary and doubts (the model's own words, which the page
/// fences), bounded.
fn verdict_words(result: Option<&Json>) -> (Vec<String>, Option<String>, Vec<String>) {
    let verdict = result.and_then(|r| r.get("verdict"));
    let list = |key: &str| {
        verdict.and_then(|v| v.get(key)).and_then(Json::as_array).into_iter().flatten().filter_map(Json::as_str)
    };
    let id_ok = |id: &&str| {
        (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    let mut cited: Vec<String> = Vec::new();
    for id in list("primary_evidence").chain(list("context_evidence")).filter(id_ok) {
        if cited.len() < MAX_CITED && !cited.iter().any(|c| c == id) {
            cited.push(id.to_owned());
        }
    }
    let summary = verdict
        .and_then(|v| v.get("summary_untrusted"))
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(MAX_SUMMARY_CHARS).collect());
    let unsure = list("uncertainty").take(4).map(|u| u.chars().take(400).collect()).collect();
    (cited, summary, unsure)
}

/// Why a case that ended without a review row was not asked, as the console's codes.
fn not_asked_code(case: &spud_cases::Case) -> String {
    let event = json_of(&case.event);
    if event.get("source_format").and_then(Json::as_str) == Some(crate::flow_alerts::FORMAT) {
        return "flow_alert".into();
    }
    let result = case.result.as_ref().map(json_of);
    let reason = result.as_ref().and_then(|r| r.get("reason")).and_then(Json::as_str).unwrap_or("");
    if let Some(code) = reason.strip_prefix("evidence_refused:") {
        return crate::review_store::refusal_bucket(code).to_owned();
    }
    if reason == "evidence_over_budget" {
        return reason.to_owned();
    }
    "ended_without_model".into()
}

fn review_of(row: ReviewRow, case: Option<&spud_cases::Case>) -> spud_console::case_detail::CaseReview {
    use spud_console::case_detail::{CaseReview, ModelAnswer, ReviewAttempt};
    if row.answered_at.is_none() && row.outcome == "asked" {
        // The call has begun and its answer is not in yet.
        return CaseReview::Waiting;
    }
    let result = case.and_then(|c| c.result.as_ref()).map(json_of);
    let attempt = result.as_ref().and_then(|r| r.get("review_attempt"));
    let small = |v: Option<i64>| v.and_then(|v| u8::try_from(v).ok()).filter(|v| (1..=9).contains(v));
    let answer = (row.outcome == "verdict").then(|| {
        let (cited, summary, uncertainty) = verdict_words(result.as_ref());
        ModelAnswer {
            disposition: row.disposition.as_deref().and_then(code_of).unwrap_or_default(),
            confidence: row.confidence.as_deref().and_then(code_of),
            abstain: row.abstained.unwrap_or(false),
            rule_assessment: row.rule_assessment.as_deref().and_then(code_of),
            proposed_action: row.proposed_action.as_deref().and_then(code_of),
            cited,
            summary,
            uncertainty,
        }
    });
    let refused = (row.outcome == "invalid_answer")
        .then(|| result.as_ref().and_then(|r| r.get("reason")).and_then(Json::as_str).and_then(code_of))
        .flatten();
    CaseReview::Asked(Box::new(ReviewAttempt {
        at: row.asked_at,
        seconds: row.asked_at.zip(row.answered_at).map(|(a, b)| b - a).filter(|s| s.is_finite() && *s >= 0.0),
        evidence_version: small(row.evidence_version)
            .or_else(|| small(attempt.and_then(|a| a.get("evidence_version")).and_then(Json::as_i64))),
        verdict_version: small(row.version),
        outcome: code_of(&row.outcome).unwrap_or_else(|| "other".into()),
        refused,
        answer,
        evidence_sha256: row
            .evidence_sha256
            .or_else(|| digest_of(attempt.and_then(|a| a.get("evidence_sha256")).and_then(Json::as_str))),
        profile_sha256: row.profile_sha256,
        advice: row.advice.is_some_and(|a| a != 0),
        via: row.via.as_deref().and_then(code_of),
    }))
}

/// The closing ledger's rows of a case: class, closed (for real) or not, when.
fn closing_rows(c: &Connection, id: &str) -> Found<Vec<(String, bool, i64)>> {
    let mut statement =
        c.prepare("SELECT class,outcome,decided_at FROM closings.auto_outcomes WHERE case_id=?1 ORDER BY seq LIMIT 2")?;
    let rows = statement
        .query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)? == "closed", r.get::<_, i64>(2)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Most rules of one case looked up for its first appearance (its own and a folded case's
/// member rules).
const MAX_FIRST_RULES: usize = 16;

/// Whether the case is a first appearance of its rule on its machine, as the closing step looks
/// it up (`manager_first_seen`, by the rule text as written, a folded case's member rules too):
/// `Some(true)` when the case is the first of one of its pairs, `Some(false)` when every pair was
/// first fired by another case no later than this one was stored, and `None` when that cannot be
/// told (no machine, no table, a pair evicted or made again since).
fn first_appearance_of(c: &Connection, id: &str, case: Option<&spud_cases::Case>) -> Found<Option<bool>> {
    let Some(Value::Object(event)) = case.map(|c| &c.event) else { return Ok(None) };
    let asset = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str);
    let (Some(asset), Some(rule)) = (asset, event.get("signature_id").and_then(Value::as_str)) else { return Ok(None) };
    if !has_table(c, "main", "manager_first_seen")? {
        return Ok(None);
    }
    let mut rules = vec![rule];
    for member in crate::fold::member_rules(event) {
        if !rules.contains(&member) {
            rules.push(member);
        }
    }
    let stored: Option<f64> =
        c.query_row("SELECT created FROM events WHERE id=?1", [id], |r| r.get(0)).optional()?.flatten();
    let archived = || {
        let record = case.and_then(|c| c.archive_record.as_ref()).map(|m| json_of(&Value::Object(m.clone())));
        record.as_ref().and_then(|r| r.get("created")).and_then(Json::as_f64)
    };
    let created = stored.or_else(archived);
    let mut all_earlier = true;
    for rule in rules.into_iter().take(MAX_FIRST_RULES) {
        let row: Option<(String, f64)> = c
            .query_row(
                "SELECT first_case,first_at FROM manager_first_seen WHERE asset=?1 AND rule=?2",
                [asset, rule],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((first, _)) if first == id => return Ok(Some(true)),
            Some((_, at)) if created.is_some_and(|c| at <= c) => {}
            _ => all_earlier = false,
        }
    }
    Ok(all_earlier.then_some(false))
}

/// What the rules concluded about a case, from the closing ledger and what the hot queue keeps
/// beside it. `None` when the closing ledger is not there.
fn rules_of(
    c: &Connection,
    id: &str,
    case: Option<&spud_cases::Case>,
) -> Found<Option<spud_console::case_detail::RulesConclusion>> {
    use spud_console::case_detail::{Closing, RulesConclusion};
    if !is_attached(c, spud_cases::autoclose::ledger::LEDGER_ALIAS)? || !has_table(c, "closings", "auto_outcomes")? {
        return Ok(None);
    }
    let first_appearance = first_appearance_of(c, id, case)?;
    let rows = closing_rows(c, id)?;
    if let Some((class, _, at)) = rows.last() {
        return Ok(Some(RulesConclusion {
            decided_at: Some(*at as f64),
            closing: Closing::WouldClose(code_of(class).unwrap_or_else(|| "other".into())),
            first_appearance,
            never_close: Vec::new(),
            reasons_kept: true,
        }));
    }
    let conclusion = |closing: Closing, decided_at: Option<f64>, reasons_kept: bool| {
        Some(RulesConclusion { decided_at, closing, first_appearance, never_close: Vec::new(), reasons_kept })
    };
    if has_table(c, "closings", "deferred_decisions")? {
        let put: Option<i64> = c
            .query_row("SELECT put_at FROM closings.deferred_decisions WHERE case_id=?1", [id], |r| r.get(0))
            .optional()?;
        if let Some(put) = put {
            return Ok(conclusion(Closing::NotDecided("not_old_enough".into()), Some(put as f64), true));
        }
    }
    if has_table(c, "main", "manager_case_links")? {
        let ending: Option<String> = c
            .query_row("SELECT ending FROM manager_case_links WHERE case_key=?1", [crate::history::case_key(id)], |r| {
                r.get(0)
            })
            .optional()?;
        match ending.as_deref() {
            Some(crate::history::STAYED_OPEN) => return Ok(conclusion(Closing::StaysOpen, None, false)),
            Some(other) => {
                if let Some(class) = other.strip_prefix("would_close_").and_then(code_of) {
                    return Ok(conclusion(Closing::WouldClose(class), None, true));
                }
            }
            None => {}
        }
    }
    let open = case.and_then(|c| c.state.as_str()).is_some_and(|s| matches!(s, "pending" | "processing"));
    Ok(if open {
        conclusion(Closing::NotDecided("not_ended".into()), None, true)
    } else {
        conclusion(Closing::NotDecided("no_record".into()), None, false)
    })
}

/// What the system did with a case, or would have done in trial, oldest first: the closing
/// ledger's rows, and the action step's requests and outcomes. `None` when neither ledger is
/// there.
fn steps_of(c: &Connection, id: &str) -> Found<Option<Vec<spud_console::case_detail::SystemStep>>> {
    use spud_console::case_detail::{StepKind, SystemStep};
    use spud_response::auto::ActionClass;
    let closings =
        is_attached(c, spud_cases::autoclose::ledger::LEDGER_ALIAS)? && has_table(c, "closings", "auto_outcomes")?;
    let actions = is_attached(c, spud_response::auto::ledger::ALIAS)? && has_table(c, "actions", "action_requests")?;
    if !closings && !actions {
        return Ok(None);
    }
    let mut steps = Vec::new();
    if closings {
        for (class, closed, at) in closing_rows(c, id)? {
            let class = code_of(&class).unwrap_or_else(|| "other".into());
            steps.push(SystemStep { at: Some(at), kind: StepKind::Closed(class), for_real: closed, until: None });
        }
    }
    if actions {
        let mut acted: Vec<String> = Vec::new();
        {
            let mut statement = c.prepare(
                "SELECT class,outcome,decided_at,ends_at FROM actions.action_outcomes WHERE case_id=?1 ORDER BY seq LIMIT 16",
            )?;
            let rows = statement.query_map([id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            })?;
            for row in rows {
                let (class, outcome, at, ends) = row?;
                let class = code_of(&class).unwrap_or_else(|| "other".into());
                acted.push(class.clone());
                steps.push(SystemStep {
                    at: Some(at),
                    kind: StepKind::Action(class),
                    for_real: outcome == "acted",
                    until: Some(ends),
                });
            }
        }
        let mut requested = false;
        for class in ActionClass::ALL {
            let key = format!("{}:{id}", class.code());
            let row: Option<(String, i64, i64, Option<i64>)> = c
                .query_row(
                    "SELECT state,created_at,wait_until,ended_at FROM actions.action_requests WHERE request_id=?1",
                    [&key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((state, created, wait_until, ended)) = row else { continue };
            requested = true;
            let code = class.code().to_owned();
            let step = match state.as_str() {
                // Its outcome row is the step.
                "would_act" | "acted" if acted.contains(&code) => continue,
                "would_act" => SystemStep {
                    at: ended.or(Some(created)),
                    kind: StepKind::Action(code),
                    for_real: false,
                    until: None,
                },
                "acted" | "dispatching" => SystemStep {
                    at: ended.or(Some(created)),
                    kind: StepKind::Action(code),
                    for_real: true,
                    until: None,
                },
                "waiting" => SystemStep {
                    at: Some(created),
                    kind: StepKind::Waiting(code),
                    for_real: false,
                    until: Some(wait_until),
                },
                other => SystemStep {
                    at: ended.or(Some(created)),
                    kind: StepKind::NotActed(code, code_of(other).unwrap_or_else(|| "other".into())),
                    for_real: false,
                    until: None,
                },
            };
            steps.push(step);
        }
        if !requested && acted.is_empty() && has_table(c, "main", "manager_action_decided")? {
            let mut decided_on: Option<i64> = None;
            for class in ActionClass::ALL {
                let day: Option<i64> = c
                    .query_row(
                        "SELECT day FROM manager_action_decided WHERE key=?1",
                        [format!("{}:{id}", class.code())],
                        |r| r.get(0),
                    )
                    .optional()?;
                decided_on = decided_on.or(day);
            }
            if decided_on.is_some() {
                steps.push(SystemStep { at: None, kind: StepKind::NoAction, for_real: false, until: None });
            }
        }
    }
    steps.sort_by_key(|s| s.at.unwrap_or(i64::MAX));
    Ok(Some(steps))
}

impl LiveReader {
    /// The evidence beside each served brief's two day rows (2026-11-28, R6): `row_looks` at the
    /// top of the brief as served, never written into its file ([`crate::row_looks::brief_rows`]),
    /// from one read of the hot queue, waiting at most [`CASE_LOOKS_WAIT`] for a lock; a read that
    /// fails gives each row one unreadable row.
    fn add_row_looks(&self, briefs: &mut [Json]) {
        // A secondary part of the brief: it waits briefly for a lock, as the case page's looks do.
        let found = self.read_waiting(&self.in_state(QUEUE), CASE_LOOKS_WAIT, |c| {
            Ok(briefs.iter().map(|b| crate::row_looks::brief_rows(b, Some(c))).collect::<Vec<_>>())
        });
        let rows: Vec<Option<Json>> = match found {
            Ok(rows) => rows,
            Err(_) => briefs.iter().map(|b| crate::row_looks::brief_rows(b, None)).collect(),
        };
        for (brief, rows) in briefs.iter_mut().zip(rows) {
            if let (Some(object), Some(rows)) = (brief.as_object_mut(), rows) {
                object.insert("row_looks".into(), rows);
            }
        }
    }
}

/// What the manager's notes hold in force at `now` (Wave 26C): the away period running, the
/// site-wide maintenance window open (every kind the window announces), and the quiet hours set
/// from the console.
pub(crate) fn ops_state_of(state: &Path, now: i64) -> spud_console::ops_state::OpsState {
    let mut out = spud_console::ops_state::OpsState::default();
    let mut away = crate::announce_away::Notes::default();
    away.refresh(state);
    out.away_until = away.until(now as f64);
    if let Some(code) = away.last_error {
        out.unreadable.push(code.to_owned());
    }
    let mut windows = crate::announce_settings::Notes::default();
    windows.refresh(state);
    // The site is under maintenance only while every kind is: a window on one kind alone is not
    // the site-wide window the console asks for.
    let ends: Vec<Option<i64>> = crate::announce_settings::KINDS.iter().map(|k| windows.open_until(k, now)).collect();
    out.maintenance_until = ends.iter().copied().collect::<Option<Vec<i64>>>().and_then(|e| e.into_iter().min());
    if let Some(code) = windows.last_error {
        out.unreadable.push(code.to_owned());
    }
    match crate::console_changes::extensions::read_state(state) {
        Ok(found) => {
            out.quiet = found.and_then(|s| s.quiet_hours).map(|q| spud_console::ops_state::QuietWindow {
                enabled: q.enabled,
                start_utc_minute: q.start_utc_minute,
                end_utc_minute: q.end_utc_minute,
                wake_on_high: q.wake_on_high,
            });
        }
        Err(e) => out.unreadable.push(e.code().to_owned()),
    }
    out
}

impl LiveSource for LiveReader {
    /// What is in force now, from the manager's own notes (Wave 26C): each a small owner-only
    /// file read whole under its bound. A note that cannot be read is named, not guessed at.
    fn ops_state(&self) -> LiveReading<spud_console::ops_state::OpsState> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        LiveReading::Available(ops_state_of(&self.state, now))
    }

    /// The routine drafts waiting for an admin, as the manager keeps them, read only.
    fn routine_drafts(&self) -> LiveReading<Vec<spud_console::ops_state::RoutineDraft>> {
        match crate::console_changes::extensions::read_drafts(&self.state) {
            Ok(drafts) => LiveReading::Available(
                drafts
                    .into_iter()
                    .take(spud_console::ops_state::MAX_DRAFTS)
                    .map(|d| spud_console::ops_state::RoutineDraft {
                        seq: d.seq,
                        asked_at: d.asked_at,
                        actor: d.actor,
                        case_id: d.case_id,
                        host: d.host,
                        rule: d.rule,
                        note: d.note,
                    })
                    .collect(),
            ),
            Err(e) => LiveReading::Unavailable(e.code()),
        }
    }

    fn resource_plan(&self) -> LiveReading<spud_proto::host_resources::HostResourcesConfig> {
        match self.read_resources() {
            Ok(plan) => LiveReading::Available(plan),
            Err(e) => LiveReading::Unavailable(e.code()),
        }
    }

    fn health(&self) -> LiveReading<Json> {
        let bytes = match read_private_file_bounded(&self.in_state(HEALTH), MAX_HEALTH_BYTES, ModeRule::OwnerOnly) {
            Ok(bytes) => bytes,
            Err(StoreError::Missing) => return LiveReading::Unavailable("health_missing"),
            Err(_) => return LiveReading::Unavailable("health_unreadable"),
        };
        match serde_json::from_slice::<Json>(&bytes) {
            Ok(health) if health.is_object() => LiveReading::Available(health),
            _ => LiveReading::Unavailable("health_unreadable"),
        }
    }

    /// The site's names for its devices (`[feeds.agents.devices]`), as the pull of a black box
    /// names them: from the site configuration already read, no store opened, whether or not the
    /// random inspection is switched on. The health record itself stays without them.
    fn blackbox_labels(&self) -> std::collections::BTreeMap<String, String> {
        self.blackbox_site
            .devices
            .iter()
            .map(|(device, d)| (device.clone(), crate::agent_watch::display_name(&d.name, 64)))
            .collect()
    }

    fn cases(&self, query: &LiveCaseQuery) -> LiveReading<LiveCasePage> {
        self.list_cases(query).map_or_else(Fail::reading, LiveReading::Available)
    }

    /// The answer about looks, both sides from one read of the hot queue (decisions V1 to V8). The
    /// time of reading is the wall clock; `forgotten` is the coordinator's checks the manager has
    /// dropped by its cap since it started (`checks.coordinator.evicted_since_start` of its health
    /// record), unknown when that cannot be read.
    fn looks_answer(&self, at_most: u32) -> LiveReading<spud_console::looks::LooksAnswer> {
        let health = LiveSource::health(self);
        let names = Names::of_health(&health);
        let forgotten = match &health {
            LiveReading::Available(h) => h.pointer("/checks/coordinator/evicted_since_start").and_then(Json::as_u64),
            _ => None,
        };
        let read_at =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(f64::NAN, |d| d.as_secs_f64());
        self.read_with_closing_ledger(|c| looks_answer(c, at_most, &names, read_at, forgotten).map_err(Fail::from))
            .map_or_else(Fail::reading, LiveReading::Available)
    }

    /// What decides about one case, by id (decision V5).
    fn case_looks_by_id(&self, id: &str) -> LiveReading<spud_console::looks::CaseLooks> {
        self.read_waiting(&self.in_state(QUEUE), CASE_LOOKS_WAIT, |c| looks_of_one(c, id).map_err(Fail::from))
            .map_or_else(Fail::reading, LiveReading::Available)
    }

    /// The search, where it came from, the time and the order are answered in the stores' own
    /// queries, over each whole store (the sealed list over its newest parts, as before).
    fn answers_case_query(&self) -> bool {
        true
    }

    fn case(&self, id: &str) -> LiveReading<Option<LiveCase>> {
        match self.find_case(id) {
            Ok(Some((mut case, key))) => {
                // A storage or gateway case: who did it, its reply shape (`[feeds.*_context]`).
                if matches!(case.input, "truenas" | "unifi") {
                    case.fields.extend(self.event_context_lines(id));
                }
                let located = location_fields(&case.fields, &self.geoip);
                case.fields.extend(located);
                if let Some(key) = key {
                    let machine = matches!(key, crate::net_context::Key::Machine { .. });
                    case.fields.extend(self.network_summary(&key));
                    if machine && case.store == CaseStore::Hot {
                        case.fields.extend(self.package_lines(id));
                    }
                }
                LiveReading::Available(Some(case))
            }
            Ok(None) => LiveReading::Available(None),
            Err(fail) => fail.reading(),
        }
    }

    fn notifications(&self, query: &LiveNotificationQuery) -> LiveReading<LiveNotifications> {
        self.read(&self.in_state(QUEUE), |c| notifications(c, query)).map_or_else(Fail::reading, LiveReading::Available)
    }

    fn source(&self) -> LiveReading<LiveSourceReport> {
        match self.read_log(&self.in_state(FOLLOW), follow_report) {
            Ok(mut report) => {
                // Optional: a state without the agents input has no evidence store, which is an
                // empty table. A store the writer holds locked is "busy", never an error page.
                match self.read_log(&self.in_state(AGENTS), agent_report) {
                    Ok((mut inputs, devices)) => {
                        let behind = self.agents_bytes_behind();
                        for input in &mut inputs {
                            input.behind = behind;
                        }
                        report.inputs.extend(inputs);
                        report.devices = LiveReading::Available(devices);
                    }
                    Err(Fail::Missing) => {}
                    Err(fail) => report.devices = fail.reading(),
                }
                LiveReading::Available(report)
            }
            Err(fail) => fail.reading(),
        }
    }

    /// The newest brief in `briefs/`, as written. Only the newest is read: when it cannot be
    /// read the answer is "unreadable", never an older day in its place. A brief of an older
    /// day is supplied as it is; it names its own day, so the page can say how old it is.
    fn brief(&self) -> LiveReading<Json> {
        let Ok(days) = crate::daily_brief::written_days(&self.state) else {
            return LiveReading::Unavailable("brief_unreadable");
        };
        let Some(&day) = days.last() else { return LiveReading::Unavailable("brief_not_supplied") };
        match read_one_brief(&self.state, day) {
            Some(Ok(mut brief)) => {
                self.add_row_looks(std::slice::from_mut(&mut brief));
                LiveReading::Available(brief)
            }
            None => LiveReading::Unavailable("brief_not_supplied"),
            Some(Err(code)) => LiveReading::Unavailable(code),
        }
    }

    /// The newest briefs in `briefs/`, newest first, at most `n` and never more than
    /// [`MAX_BRIEFS`], each read with the checks [`LiveSource::brief`] uses. A brief that cannot
    /// be read keeps its place as `null` (no schema: the page counts it as unreadable); one
    /// pruned between the listing and the read is left out, as it no longer exists.
    fn briefs(&self, n: usize) -> LiveReading<Vec<Json>> {
        let Ok(days) = crate::daily_brief::written_days(&self.state) else {
            return LiveReading::Unavailable("brief_unreadable");
        };
        if days.is_empty() {
            return LiveReading::Unavailable("brief_not_supplied");
        }
        let mut out = Vec::new();
        for &day in days.iter().rev().take(n.min(MAX_BRIEFS)) {
            match read_one_brief(&self.state, day) {
                Some(Ok(brief)) => out.push(brief),
                Some(Err(_)) => out.push(Json::Null),
                None => {}
            }
        }
        self.add_row_looks(&mut out);
        LiveReading::Available(out)
    }

    /// The days with a brief in `briefs/`, newest first ([`brief_days_present`]).
    fn brief_days(&self) -> LiveReading<Vec<String>> {
        match brief_days_present(&self.state) {
            Ok(days) => LiveReading::Available(
                days.into_iter().rev().take(spud_console::live::MAX_BRIEF_DAYS).map(crate::brief_days::date).collect(),
            ),
            Err(_) => LiveReading::Unavailable("brief_unreadable"),
        }
    }

    /// The brief of one day, read with the checks [`LiveSource::brief`] uses. Only a real day
    /// names a file, and only one [`brief_days_present`] lists is opened.
    fn brief_of(&self, day: &str) -> LiveReading<Option<Json>> {
        let Some(number) = crate::brief_days::parse_date(day) else { return LiveReading::Unavailable("brief_day") };
        let Ok(days) = brief_days_present(&self.state) else { return LiveReading::Unavailable("brief_unreadable") };
        if !days.contains(&number) {
            return LiveReading::Available(None);
        }
        match read_one_brief(&self.state, number) {
            Some(Ok(brief)) => LiveReading::Available(Some(brief)),
            None => LiveReading::Available(None),
            Some(Err(code)) => LiveReading::Unavailable(code),
        }
    }

    /// The evidence document kept for the case: the one sent with its line 2 review
    /// (`manager_review_sent`), or else the one the front line was shown (`manager_front_sent`),
    /// with whether its SHA-256 is the fingerprint kept with it. One short read of the hot queue.
    fn case_evidence(&self, id: &str) -> LiveReading<Option<spud_console::case_detail::SentEvidence>> {
        if !case_id_ok(id) {
            return LiveReading::Available(None);
        }
        match self.read(&self.in_state(QUEUE), |c| kept_evidence(c, id)) {
            Ok(kept) => sent_evidence(kept),
            Err(Fail::Missing) => LiveReading::Unavailable(spud_console::case_detail::EVIDENCE_NOT_SUPPLIED),
            Err(fail) => fail.reading(),
        }
    }

    /// The case's line 2 review: its row in `manager_reviews` with what was kept beside it, and
    /// the citations, summary and doubts of the verdict stored with the case. Without a row: waiting
    /// while the case is open, and otherwise why it was not asked.
    fn case_review(&self, id: &str) -> LiveReading<spud_console::case_detail::CaseReview> {
        use spud_console::case_detail::{CaseReview, REVIEW_NOT_SUPPLIED};
        if !case_id_ok(id) {
            return LiveReading::Available(CaseReview::NotAsked("ended_without_model".into()));
        }
        let row = match self.read(&self.in_state(QUEUE), |c| review_row(c, id)) {
            Ok(row) => row,
            Err(Fail::Missing) => return LiveReading::Unavailable(REVIEW_NOT_SUPPLIED),
            Err(fail) => return fail.reading(),
        };
        let case = match self.stored_case(id) {
            Ok(case) => case,
            Err(ReadFail::Busy) => return LiveReading::Busy,
            Err(ReadFail::Failed(code)) => return LiveReading::Unavailable(code),
        };
        LiveReading::Available(match row {
            None => CaseReview::NotAsked("review_off".into()),
            Some(Some(row)) => review_of(row, case.as_ref()),
            Some(None) => match case {
                Some(case) if matches!(case.state.as_str(), Some("pending" | "processing")) => CaseReview::Waiting,
                Some(case) => CaseReview::NotAsked(not_asked_code(&case)),
                None => CaseReview::NotAsked("ended_without_model".into()),
            },
        })
    }

    /// What the closing step decided for the case, from the closing ledger (`case-closings`),
    /// with its first appearance from the hot queue.
    fn case_rules(&self, id: &str) -> LiveReading<spud_console::case_detail::RulesConclusion> {
        use spud_console::case_detail::{Closing, RULES_NOT_SUPPLIED, RulesConclusion};
        if !case_id_ok(id) {
            let none = Closing::NotDecided("no_record".into());
            return LiveReading::Available(RulesConclusion {
                decided_at: None,
                closing: none,
                first_appearance: None,
                never_close: Vec::new(),
                reasons_kept: false,
            });
        }
        // No closing ledger (the closing step never ran here), or no hot queue: not supplied,
        // before the case is looked up.
        let present = |file: &str| self.in_state(file).try_exists().unwrap_or(false);
        if !present(QUEUE) || !present(crate::closing::LEDGER_FILE) {
            return LiveReading::Unavailable(RULES_NOT_SUPPLIED);
        }
        let case = match self.stored_case(id) {
            Ok(case) => case,
            Err(ReadFail::Busy) => return LiveReading::Busy,
            Err(ReadFail::Failed(code)) => return LiveReading::Unavailable(code),
        };
        match self.read_with_ledgers(|c| rules_of(c, id, case.as_ref())) {
            Ok(Some(rules)) => LiveReading::Available(rules),
            Ok(None) | Err(Fail::Missing) => LiveReading::Unavailable(RULES_NOT_SUPPLIED),
            Err(fail) => fail.reading(),
        }
    }

    /// What the closing and action steps decided for the case, from their ledgers
    /// (`case-closings`, `case-actions`); every action is a trial today.
    fn case_actions(&self, id: &str) -> LiveReading<Vec<spud_console::case_detail::SystemStep>> {
        if !case_id_ok(id) {
            return LiveReading::Available(Vec::new());
        }
        match self.read_with_ledgers(|c| steps_of(c, id)) {
            Ok(Some(steps)) => LiveReading::Available(steps),
            Ok(None) | Err(Fail::Missing) => LiveReading::Unavailable(spud_console::case_detail::ACTIONS_NOT_SUPPLIED),
            Err(fail) => fail.reading(),
        }
    }

    /// Line 1's latest record about the case, from the hot queue's `manager_front_answers`: one
    /// indexed row in one short read, like the reader's other reads. `Available(None)` when line 1
    /// kept nothing about the case, or the state has no line 1 table.
    fn case_front(&self, id: &str) -> LiveReading<Option<spud_console::front_line::FrontLineAnswer>> {
        if id.is_empty() || id.len() > 128 {
            return LiveReading::Available(None);
        }
        match self.read(&self.in_state(QUEUE), |c| Ok(crate::front_store::case_front(c, id)?)) {
            Ok(answer) => LiveReading::Available(answer),
            Err(Fail::Missing) => LiveReading::Available(None),
            Err(fail) => fail.reading(),
        }
    }

    /// Line 3's newest round about the case, from the hot queue's `manager_action_rounds`: one
    /// indexed row in one short read. `Available(None)` when line 3 never took the case, or the
    /// state has no line 3 table.
    fn case_action_round(&self, id: &str) -> LiveReading<Option<spud_console::action_round::ActionRound>> {
        if id.is_empty() || id.len() > 128 {
            return LiveReading::Available(None);
        }
        match self.read(&self.in_state(QUEUE), |c| Ok(crate::action_store::case_round(c, id)?)) {
            Ok(round) => LiveReading::Available(round),
            Err(Fail::Missing) => LiveReading::Available(None),
            Err(fail) => fail.reading(),
        }
    }

    /// The newest check report kept in the state directory, with its time, the set's
    /// description and evidence version, and whether its profile is the one the reviewer uses
    /// now (by digest; not known when the health record does not say).
    /// Every setting the manager runs with, from the `settings.json` it writes
    /// ([`crate::settings_snapshot`]): read whole, owner-only, bounded, like the health record.
    fn settings(&self) -> LiveReading<spud_console::settings::Settings> {
        let mut read = crate::settings_snapshot::read(&self.state);
        if let LiveReading::Available(settings) = &mut read
            && !self.console.is_empty()
        {
            settings.groups.push(spud_console::settings::GroupSettings {
                group: spud_console::settings::Group::Access,
                settings: self.console.clone(),
            });
        }
        read
    }

    /// What the console may change of the models and layers, from the same file.
    fn model_control(&self) -> LiveReading<spud_console::model_control::ModelControl> {
        crate::settings_snapshot::read_model_control(&self.state)
    }

    fn qualification(&self) -> LiveReading<spud_console::model::CheckFile> {
        let kept = match crate::qualify::read_kept(&self.state) {
            Ok(Some(kept)) => kept,
            Ok(None) => return LiveReading::Unavailable("qualification_not_supplied"),
            Err(_) => return LiveReading::Unavailable("qualification_unreadable"),
        };
        let checked = kept.report.get("profile_sha256").and_then(Json::as_str).map(str::to_owned);
        let in_use = match (checked, self.profile_in_use()) {
            (Some(checked), Some(used)) => Some(checked == used),
            _ => None,
        };
        LiveReading::Available(spud_console::model::CheckFile {
            report: kept.report,
            written_at: Some(kept.written_at),
            set_note: kept.set_description,
            evidence_version: u8::try_from(kept.evidence_version).ok().filter(|v| *v > 0),
            in_use,
        })
    }

    /// The figures of the Overview's charts, read-only and bounded ([`LiveReader::dash_at`]).
    fn dash(&self) -> LiveReading<spud_console::live::DashFigures> {
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(f64::NAN, |d| d.as_secs_f64());
        LiveReading::Available(self.dash_at(now))
    }

    /// What is in force of the console's replacing requests, as the manager holds it: its file
    /// ([`crate::console_changes::extensions::FILE`]), less what the health record says was not
    /// taken at start. Without a readable health record nothing is said, and the console takes
    /// what was asked last as the old value, as it did before.
    ///
    /// An item the same record says is in force (`custom_pack` named, `quiet_hours` true,
    /// `line3_agent` named) is not taken as left out, whatever its list says: the owner replaced
    /// it since, and a manager that still lists it would otherwise have every later request of
    /// that setting refused as stale.
    fn desk_in_force(&self) -> LiveReading<Vec<(String, String)>> {
        let health = match self.health() {
            LiveReading::Available(health) => health,
            LiveReading::Busy => return LiveReading::Busy,
            LiveReading::Unavailable(code) => return LiveReading::Unavailable(code),
        };
        let extensions = health.pointer("/console_changes/extensions");
        let in_force = |item: &str| match extensions.and_then(|e| e.get(item)) {
            None | Some(Json::Null) => false,
            Some(Json::Bool(on)) => *on,
            Some(_) => true,
        };
        let ignored: Vec<String> = extensions
            .and_then(|e| e.get("ignored_at_start"))
            .and_then(Json::as_array)
            .map(|list| {
                list.iter().filter_map(Json::as_str).filter(|item| !in_force(item)).map(str::to_owned).collect()
            })
            .unwrap_or_default();
        match crate::console_changes::extensions::in_force_for_console(&self.state, &ignored) {
            Ok(list) => {
                LiveReading::Available(list.into_iter().map(|(setting, code)| (setting.to_owned(), code)).collect())
            }
            Err(_) => LiveReading::Unavailable("console_extensions_unreadable"),
        }
    }
}

/// One of [`spud_console::live::DASH_ALERT_PERIODS`] periods, in seconds.
const DASH_PERIOD_SECONDS: f64 = 7_200.0;

/// What one read for the charts counted: alerts by period, verdicts by day.
type DashParts = (Option<Vec<u64>>, Option<Vec<spud_console::views::charts::VerdictDay>>);

/// Short day names, from 1 January 1970, a Thursday.
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

impl LiveReader {
    /// The figures of the Overview's charts at `now`, from one bounded read of the hot queue with
    /// the archive attached, so a case moved between them in the meantime is counted once. Each
    /// part that was not counted is `None`, and its chart says "not known":
    ///
    /// - alerts in each two-hour period of the last day: the cases admitted then, in the hot queue
    ///   and the archive (a case sealed into a part within a day, under pressure, is not counted);
    /// - the models' verdicts of each of the last seven days, from the counts the reviewer keeps
    ///   per day (`manager_review_days`): routine (`expected_activity`), worth a look
    ///   (`needs_review`), suspicious, and no answer (every outcome that is no verdict, and a
    ///   verdict of `insufficient_evidence`, which is never counted as routine);
    /// - connections by hour and by kind: not counted here. The daily network summary has no
    ///   hourly counts, and the console reads it only in its own helper process.
    /// - each sensor's memory and processor: not known. No sensor reports them yet.
    ///
    /// A store that is busy, or a read past its time, leaves its parts `None`.
    pub fn dash_at(&self, now: f64) -> spud_console::live::DashFigures {
        let read = self.read_dash(now).ok();
        let (alerts_by_period, verdict_week) = read.unwrap_or((None, None));
        spud_console::live::DashFigures {
            alerts_by_period,
            verdict_week,
            machine_load: self.machine_load(),
            connections_by_type: self.connections_by_type(now),
            ..Default::default()
        }
    }

    /// What each named sensor used, from the newest health record of each as the manager's own
    /// record reports it (Wave 26C): prefer integer millicores and accept older core readings only in their absence.
    /// `None` when the record or its list of sensors cannot be read.
    fn machine_load(&self) -> Option<Vec<spud_console::live::MachineLoad>> {
        let LiveReading::Available(health) = self.health() else { return None };
        let named = health.get("agent_devices")?.get("named")?.as_array()?;
        let protected: std::collections::BTreeSet<String> = match self.site_machines() {
            LiveReading::Available(list) => {
                list.into_iter().filter(|m| m.protected == Some(true)).map(|m| m.agent_id).collect()
            }
            _ => std::collections::BTreeSet::new(),
        };
        Some(
            named
                .iter()
                .filter_map(|d| {
                    let machine = d.get("name")?.as_str()?.to_owned();
                    let h = d.get("health");
                    Some(spud_console::live::MachineLoad {
                        rss_bytes: h.and_then(|h| h.get("rss_bytes")).and_then(Json::as_u64),
                        cpu_cores: h
                            .and_then(|health| match health.get("cpu_millicores") {
                                Some(value) => value.as_u64().map(|milli| milli as f64 / 1000.0),
                                None => health.get("cpu_cores").and_then(Json::as_f64),
                            })
                            .filter(|c| c.is_finite() && (0.0..=spud_agent::self_load::MAX_CORES).contains(c)),
                        protected: d.get("agent_id").and_then(Json::as_str).is_some_and(|id| protected.contains(id)),
                        machine,
                    })
                })
                .take(spud_console::live::DASH_ROWS)
                .collect(),
        )
    }

    /// The newest finished day's connections by kind, when a network summary folder is set.
    fn connections_by_type(&self, now: f64) -> Option<Vec<(String, u64)>> {
        let dir = self.network_summary_dir.as_deref()?;
        let owner = std::fs::symlink_metadata(&self.state).ok().map(|m| std::os::unix::fs::MetadataExt::uid(&m))?;
        let today: String = spud_console::logic::format_time(Some(now)).chars().take(10).collect();
        self.conn_types.get(dir, owner, &today)
    }

    fn read_dash(&self, now: f64) -> Found<DashParts> {
        use spud_console::live::{DASH_ALERT_PERIODS, DASH_DAYS};
        if !now.is_finite() || now <= 0.0 {
            return Ok((None, None));
        }
        let path = DbPath::new(self.in_state(QUEUE)).map_err(|_| Fail::Unavailable("store_path"))?;
        let options =
            OpenOptions { busy_timeout: self.budget.wait, cache_size_kib: Some(512), ..OpenOptions::read_only() };
        let mut db = open_ro(&path, &options)?;
        let archive = self.in_state(ARCHIVE);
        let cold = archive.try_exists().map_err(|_| Fail::Unavailable("store_read_failed"))?;
        if cold {
            db.attach(&DbPath::new(archive).map_err(|_| Fail::Unavailable("store_path"))?, "cold", &options)?;
        }
        spud_cases::deadline::install_progress(&mut db, &Deadline::after(self.budget.hold))?;
        db.execute_batch("BEGIN")?;
        let found = (|| -> Found<_> {
            let start = now - DASH_ALERT_PERIODS as f64 * DASH_PERIOD_SECONDS;
            let alerts = if has_table(&db, "main", "events")? {
                let cold_rows = if cold && has_table(&db, "cold", "events")? {
                    " UNION ALL SELECT created FROM cold.events WHERE created>=?1 AND created<?2"
                } else {
                    ""
                };
                let sql = format!(
                    "SELECT CAST((created-?1)/?3 AS INTEGER),count(*) FROM (SELECT created FROM main.events WHERE created>=?1 AND created<?2{cold_rows}) GROUP BY 1"
                );
                let mut periods = vec![0u64; DASH_ALERT_PERIODS];
                let mut st = db.prepare(&sql)?;
                let rows = st.query_map(params![start, now, DASH_PERIOD_SECONDS], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in rows {
                    let (period, n) = row?;
                    if let Some(slot) = usize::try_from(period).ok().and_then(|p| periods.get_mut(p)) {
                        *slot = slot.saturating_add(u64::try_from(n).unwrap_or(0));
                    }
                }
                Some(periods)
            } else {
                None
            };
            let verdicts = if has_table(&db, "main", "manager_review_days")? {
                let today = crate::review_store::day_of(now);
                let first = today - (DASH_DAYS as i64 - 1);
                let mut week: Vec<spud_console::views::charts::VerdictDay> = (first..=today)
                    .map(|day| spud_console::views::charts::VerdictDay {
                        label: WEEKDAYS.get(day.rem_euclid(7) as usize).copied().unwrap_or_default().to_owned(),
                        ..Default::default()
                    })
                    .collect();
                let mut st = db.prepare("SELECT day,name,value FROM manager_review_days WHERE day>=?1 AND day<=?2 AND (name LIKE 'verdict.%' OR name LIKE 'outcome.%')")?;
                let rows = st.query_map(params![first, today], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
                })?;
                for row in rows {
                    let (day, name, value) = row?;
                    let Some(d) = usize::try_from(day - first).ok().and_then(|i| week.get_mut(i)) else { continue };
                    let value = u64::try_from(value).unwrap_or(0);
                    let slot = match name.as_str() {
                        "verdict.expected_activity" => &mut d.routine,
                        "verdict.needs_review" => &mut d.look,
                        "verdict.suspicious" => &mut d.suspicious,
                        "verdict.insufficient_evidence" => &mut d.no_answer,
                        // Every outcome that is no verdict: asked, and no usable answer.
                        o if o
                            .strip_prefix("outcome.")
                            .is_some_and(|o| o != "verdict" && crate::review_store::OUTCOMES.contains(&o)) =>
                        {
                            &mut d.no_answer
                        }
                        _ => continue,
                    };
                    *slot = slot.saturating_add(value);
                }
                Some(week)
            } else {
                None
            };
            Ok((alerts, verdicts))
        })();
        let _ = db.execute_batch("ROLLBACK");
        found
    }
}

// ----------------------------------------------------------------- serving

/// How long a sign-in ticket minted by `spudd console-ticket` lasts: typing 43 characters on a
/// phone takes longer than the three minutes of `spud-console --mint-ticket`.
pub const TICKET_SECONDS: f64 = 600.0;

/// Serve the console over a live-shadow state on an already bound listener until `shutdown`
/// completes. The router is the same as every console's: the same guard (bearer token, exact Host,
/// GET and HEAD only), loopback-only bind, headers and read-only rule. `clock` is the wall clock in
/// production. Without phone sign-in: [`serve_with_sign_in`] with `None`.
pub async fn serve(
    reader: LiveReader,
    token: String,
    listener: tokio::net::TcpListener,
    clock: spud_console::api::Clock,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    serve_with_sign_in(reader, token, listener, clock, None, shutdown).await
}

/// [`serve`], with phone sign-in and answers when the console's settings name an operator store
/// (`spud_console::server::Config::sign_in`). `None` is exactly the router before: the bearer
/// header only, no form, no POST.
pub async fn serve_with_sign_in(
    reader: LiveReader,
    token: String,
    listener: tokio::net::TcpListener,
    clock: spud_console::api::Clock,
    sign_in: Option<spud_console::phone::SignInSettings>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    serve_pages(reader, token, listener, clock, Default::default(), (sign_in, None, Default::default()), shutdown).await
}

/// [`serve_with_sign_in`], as the console's settings file says: its sign-in settings, its folder
/// of daily network reports (`network_summary_dir`), and the opt-in pages and case-page sections
/// it turns on (`spud_console::server::Config::opt_in`). A file that names none of them serves
/// exactly what [`serve_with_sign_in`] does: `/network` says it is not set up, and each opt-in
/// page's address is an ordinary 404. They only read, and only the files the settings name.
pub async fn serve_configured(
    reader: LiveReader,
    token: String,
    listener: tokio::net::TcpListener,
    clock: spud_console::api::Clock,
    settings: &spud_console::server::Config,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let pages = settings.opt_in(Default::default());
    let reader = reader
        .with_network_summary_dir(settings.network_summary_dir.clone())
        .with_console_geoip_dir(settings.geoip_dir.as_deref());
    let admin = settings.admin();
    let external = both_enabled(settings.allow_external_models, reader.policy.allow_external_models);
    let policy = reader.clone();
    let desk = admin.any().then(|| spud_console::admin::AdminDesk {
        settings: admin,
        tester: Some(Arc::new(move |test| test_model(test, external && policy.site_matches_manager()))),
    });
    let bridges = ui_bridges(&reader, settings)?;
    serve_pages(reader, token, listener, clock, pages, (settings.sign_in(), desk, bridges), shutdown).await
}

/// A console setting may narrow the manager's site policy, never widen it.
/// Evaluate this before opening a provider, creating a key folder or installing
/// an action in the router. The site snapshot is immutable until restart.
fn both_enabled(console: bool, site: bool) -> bool {
    console && site
}

/// Construct direct adapters only from the manager's trusted startup policy.
pub fn ui_bridges(
    reader: &LiveReader,
    settings: &spud_console::server::Config,
) -> Result<spud_console::bridges::UiBridges> {
    use bridges::{
        OAuthBridge, UiAgentLink, UiBackups, UiBlackboxAudit, UiCaseExport, UiHostResources, UiLine3AutoDecide,
        UiNotify, UiOAuth, UiProviderStudio,
    };
    if !reader.site_matches_manager() {
        if reader.site_sha256.is_some() {
            tracing::warn!("direct console actions disabled because the active manager site could not be verified");
        }
        return Ok(Default::default());
    }
    let section = &reader.policy;
    let config = || Error::new("console_config");
    let oauth = both_enabled(settings.allow_external_models, section.allow_external_models);
    let line3 = both_enabled(settings.allow_line3_agent_probe, section.allow_line3_agent);
    let packs = both_enabled(settings.model_keys_dir.is_some(), section.allow_playbook_packs);
    // Line 3's agent secrets are kept only where both allow the agent: the console naming the
    // folder alone does not let a secret be written or read.
    let line3_secrets = both_enabled(settings.model_keys_dir.is_some(), section.allow_line3_agent);
    if oauth || line3 || packs || line3_secrets {
        if settings.model_keys_dir.is_none() || settings.model_keys_dir != section.model_keys_dir {
            return Err(Error::new("console_model_keys_mismatch"));
        }
        section.check_keys_dir(reader.state())?;
    }
    let policy = reader.clone();
    let mut wired = spud_console::bridges::UiBridges {
        site_current: Some(Arc::new(move || policy.site_matches_manager())),
        ..Default::default()
    };
    if packs {
        wired.playbooks_dir.clone_from(&section.model_keys_dir);
    }
    if line3_secrets {
        wired.line3_secrets_dir.clone_from(&section.model_keys_dir);
    }
    if oauth {
        let file = settings.oauth_providers_file.as_deref().ok_or_else(config)?;
        if section.oauth_providers_file.is_some() && section.oauth_providers_file.as_deref() != Some(file) {
            return Err(Error::new("console_oauth_providers_mismatch"));
        }
        let roots = spud_ai::inference::http::custom::system_roots()?;
        let shared = Arc::new(OAuthBridge::open_with_file(section, Some(file), roots)?);
        wired.oauth = Some(Arc::new(UiOAuth::from_bridge(Arc::clone(&shared))));
        if settings.allow_provider_studio {
            wired.studio = Some(Arc::new(UiProviderStudio::from_bridge(shared, section.allow_external_models)));
        }
    }
    if line3 {
        wired.agent_link = Some(Arc::new(UiAgentLink::new(reader.clone(), section.clone())));
    }
    // Off unless the console asks for it (Wave 33): advisory rulings in the answer inbox, never an
    // action. An external agent is asked only where the site also allows line 3's agent.
    if settings.allow_line3_auto_decide {
        wired.line3_auto_decide = Some(Arc::new(UiLine3AutoDecide::new(reader.clone(), section.clone())));
    }
    let exports = section.allow_console_exports_and_verify;
    if both_enabled(settings.notify_config_file.is_some(), exports) {
        wired.notify_test =
            Some(Arc::new(UiNotify::new(settings.notify_config_file.as_deref().ok_or_else(config)?, section.clone())));
    }
    if both_enabled(settings.allow_case_export, exports) {
        wired.case_export = Some(Arc::new(UiCaseExport::new(reader.clone())));
    }
    if both_enabled(settings.allow_blackbox_spot_audit, section.allow_blackbox_spot_audit) {
        let inbox = settings.blackbox_pull_inbox_dir.as_deref().ok_or_else(config)?;
        // The console names the site's own pull inbox, as `console.example.toml` says, or nothing
        // is wired: a ticket is never written where the gateway does not look.
        if !reader.blackbox_site.pull_inboxes.iter().any(|site| site.as_path() == inbox) {
            return Err(Error::new("console_blackbox_inbox_mismatch"));
        }
        wired.blackbox_audit = Some(Arc::new(UiBlackboxAudit::new(reader.clone(), inbox, section.clone())?));
    }
    if both_enabled(settings.backup_dir.is_some(), exports) {
        let dir = settings.backup_dir.as_deref().ok_or_else(config)?;
        wired.backup_verify =
            Some(Arc::new(UiBackups::new(dir, settings.backup_posture_input.as_deref(), section.clone())));
    }
    if both_enabled(settings.sensor_gateway_host.is_some(), exports) {
        wired.sensor_gateway = settings.sensor_gateway();
    }
    if both_enabled(settings.allow_resource_tuning, section.allow_resource_tuning) {
        wired.host_resources = Some(Arc::new(UiHostResources::new(reader.clone())));
    }
    // Off unless the console names it (Wave 35H): Actions & Quarantine over the manager's
    // quarantine engine, every change of it an unlocked owner's press. The console's sensor
    // gateway, when it is an address, says where the manager is.
    if settings.allow_quarantine_actions {
        let hint = settings.sensor_gateway_host.as_deref().and_then(|h| h.parse::<std::net::IpAddr>().ok());
        wired.quarantine_actions = Some(Arc::new(bridges::UiQuarantineActions::open(reader, section.clone(), hint)?));
    }
    Ok(wired)
}

async fn serve_pages(
    reader: LiveReader,
    token: String,
    listener: tokio::net::TcpListener,
    clock: spud_console::api::Clock,
    pages: spud_console::api::Config,
    (sign_in, admin, bridges): (
        Option<spud_console::phone::SignInSettings>,
        Option<spud_console::admin::AdminDesk>,
        spud_console::bridges::UiBridges,
    ),
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let bind = listener.local_addr().map_err(|_| Error::new("console_bind_failed"))?;
    let api = spud_console::api::Api {
        config: Arc::new(pages),
        cases: Arc::new(spud_console::cases::Unconfigured),
        telemetry: Arc::new(spud_console::telemetry::NoFeeds),
        clock,
    };
    let mut views = console_views(reader);
    views.bridges = bridges;
    let router = spud_console::server::router_with_admin(
        api,
        token,
        bind,
        spud_console::server::CasePageMode::LiveShadow,
        views,
        sign_in,
        admin,
    )
    .map_err(|_| Error::new("console_config"))?;
    spud_console::server::serve_until(listener, router, shutdown).await.map_err(|e| Error::new(e.code()))
}

/// Ask a model named on the Settings page for two words, once ([`spud_ai::inference::http`]):
/// its address checked as the manager checks it. Takes less time in all, looking its name up
/// included, than the console gives one request. Says how it went as a code, never the key or what
/// the server said.
fn test_model(test: &spud_console::admin::ModelTest, external: bool) -> spud_console::admin::ModelTestResult {
    if test.allow_external && !external {
        return spud_console::admin::ModelTestResult {
            error_code: Some("external_models_off".to_owned()),
            ..Default::default()
        };
    }
    use spud_ai::inference::http::{ModelProbe, custom::PROBE_SECONDS, probe_model};
    const { assert!(PROBE_SECONDS < spud_console::server::REQUEST_SECONDS) };
    let found = probe_model(ModelProbe {
        endpoint: &test.endpoint,
        allow_external: test.allow_external,
        plain_http: test.plain_http,
        model: &test.model,
        key: test.key.clone(),
    });
    spud_console::admin::ModelTestResult {
        ok: found.ok,
        latency_ms: found.latency_ms,
        served_model: found.served_model,
        error_code: found.error_code,
    }
}

fn console_views(reader: LiveReader) -> spud_console::sources::Views {
    let mut views = spud_console::sources::Views::unwired();
    if let Some(path) = &reader.census {
        views.coverage = Arc::new(spud_console::census::CensusFile::new(path.clone()));
    }
    views.network_summary_dir.clone_from(&reader.network_summary_dir);
    views.ip_intel = Arc::new(reader.geoip.resolver().clone());
    if let Some(dir) = reader.geoip.dir() {
        views.geoip_dir = Some(dir.to_path_buf());
        views.geoip_status = Some(reader.geoip.describe());
    }
    views.live = Some(Arc::new(reader));
    views.banner = Some(spud_console::live::BANNER);
    views
}

/// Make the folder of each store the sign-in settings name, owner-only (`0700`), if it is missing
/// (its own parent must exist), and refuse one that is open to other accounts, is a link, or lies
/// inside the manager's state directory (the console creates nothing there). Nothing without
/// sign-in settings.
pub fn prepare_console_folders(
    state: Option<&Path>,
    sign_in: Option<&spud_console::phone::SignInSettings>,
) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let Some(si) = sign_in else { return Ok(()) };
    for store in std::iter::once(&si.operator_store).chain(si.answer_inbox.as_ref()).chain(si.change_inbox.as_ref()) {
        if state.is_some_and(|s| store.starts_with(s)) {
            return Err(Error::new("console_store_in_state_directory"));
        }
        let folder = store.parent().filter(|p| !p.as_os_str().is_empty()).ok_or(Error::new("console_config"))?;
        match std::fs::symlink_metadata(folder) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(folder)
                    .map_err(|_| Error::new("console_folder_create"))?;
            }
            Err(_) => return Err(Error::new("console_folder_unreadable")),
            Ok(_) => {}
        }
        spud_store::fs::check_private_dir(folder).map_err(|_| Error::new("console_folder_not_private"))?;
    }
    Ok(())
}

/// `spudd console-ticket --config console.toml`: mint one sign-in ticket in the console's operator
/// store, lasting [`TICKET_SECONDS`], and return it. For the operator over SSH only; nothing listens.
/// The ticket is wiped from memory when dropped.
pub fn mint_ticket(config: &Path, clock: spud_console::api::Clock) -> Result<impl std::ops::Deref<Target = String>> {
    mint_ticket_for(config, clock, None)
}

/// [`mint_ticket`], for the device named `label` (`--label`); `None` is a ticket without a name.
pub fn mint_ticket_for(
    config: &Path,
    clock: spud_console::api::Clock,
    label: Option<&str>,
) -> Result<impl std::ops::Deref<Target = String> + use<>> {
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    let label = ticket_label(label)?;
    mint_from(&cfg, clock, label.as_deref())
}

/// The device name a ticket is for, checked ([`spud_console::operator::device_label`]).
fn ticket_label(label: Option<&str>) -> Result<Option<String>> {
    label.map(spud_console::operator::device_label).transpose().map_err(|e| Error::new(e.code()))
}

/// Mint from a config already read, for a name already checked: a name that is refused leaves
/// nothing behind.
fn mint_from(
    cfg: &spud_console::server::Config,
    clock: spud_console::api::Clock,
    label: Option<&str>,
) -> Result<zeroize::Zeroizing<String>> {
    let si = cfg.sign_in().ok_or(Error::new("console_sign_in_not_set_up"))?;
    prepare_console_folders(None, Some(&si))?;
    spud_console::phone::mint_ticket_for(&si.operator_store, clock, TICKET_SECONDS, label)
        .map_err(|e| Error::new(e.code()))
}

/// [`mint_ticket_for`], as `--qr` prints it: the sign-in page's address as a code to scan, the
/// address, the device's name, how long the ticket lasts, and the ticket on a line of its own. The
/// code holds the address only, never the ticket. The address and the ticket are of one reading of
/// the config, and the name printed is the one kept.
pub fn ticket_sheet(
    config: &Path,
    clock: spud_console::api::Clock,
    label: Option<&str>,
    colour: bool,
) -> Result<impl std::ops::Deref<Target = String> + use<>> {
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    let url = spud_console::phone::sign_in_url(cfg.bind, cfg.public_host.as_deref());
    let label = ticket_label(label)?;
    let ticket = mint_from(&cfg, clock, label.as_deref())?;
    Ok(spud_console::phone::ticket_sheet(&url, label.as_deref(), TICKET_SECONDS, &ticket, colour))
}

/// `spudd console-sign-out-everywhere --config console.toml`: end every sign-in (a lost phone).
/// Returns how many ended.
pub fn sign_out_everywhere(config: &Path, clock: spud_console::api::Clock) -> Result<u64> {
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    let si = cfg.sign_in().ok_or(Error::new("console_sign_in_not_set_up"))?;
    // The admin unlocks it ends are handed to the manager too, where a change inbox is set.
    spud_console::phone::sign_out_everywhere_relayed(&si.operator_store, si.change_inbox.as_deref(), clock)
        .map_err(|e| Error::new(e.code()))
}

/// `spudd console-admin-init`: put a new admin key or a new authenticator secret in the file the
/// config names for it, and what to say on the terminal, once. Opens no other file.
pub fn admin_init(
    config: &Path,
    totp: bool,
    qr: bool,
    generate: bool,
    force: bool,
    colour: bool,
) -> Result<impl std::ops::Deref<Target = String> + use<>> {
    use spud_console::admin::{KeySource, init_key, init_key_typed, init_totp};
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    let said = if totp {
        init_totp(cfg.admin_totp_file.as_deref(), force, qr, colour)
    } else if generate {
        init_key(cfg.admin_key_file.as_deref(), force, KeySource::Generate)
    } else {
        init_key_typed(cfg.admin_key_file.as_deref(), force)
    };
    said.map_err(|e| Error::new(e.code()))
}

/// `spudd console-admin-init --passkey-challenge`: mint a fresh 32-byte WebAuthn registration
/// challenge and print the next CLI pinning command for this console's `rp_id` and `origin`.
pub fn admin_init_passkey_challenge(config: &Path) -> Result<String> {
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    if cfg.admin_passkeys_file.is_none() {
        return Err(Error::new("admin_passkeys_file_not_set"));
    }
    let (rp_id, origin) = spud_console::webauthn::default_rp_and_origin(cfg.bind, cfg.public_host.as_deref());
    let challenge = spud_console::webauthn::mint_registration_challenge().map_err(Error::new)?;
    Ok(format!(
        "WebAuthn registration challenge (rp_id={rp_id}, origin={origin}):\n\
         {challenge}\n\n\
         1. Open /settings/passkey in the Console, expand 'Enroll a new YubiKey or passkey', paste the challenge, and tap your key.\n\
         2. Save the JSON output to a private 0600 file (e.g. /tmp/passkey-reg.json).\n\
         3. Pin it on this host:\n\
            spudd console-admin-init --config {} --passkey-register-file /tmp/passkey-reg.json \\\n\
              --passkey-challenge-value {challenge} --passkey-id yubikey-1 --passkey-label \"YubiKey 5C\" --passkey-kind hardware_key\n",
        config.display()
    ))
}

/// `spudd console-admin-init --passkey-register-file ...`: verify a browser WebAuthn registration
/// JSON file against the CLI-minted challenge and pin the credential into `admin_passkeys_file`.
pub fn admin_init_passkey_register(
    config: &Path,
    register_file: &Path,
    challenge: &str,
    id: &str,
    label: &str,
    kind: &str,
) -> Result<String> {
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    let parsed_kind =
        spud_console::webauthn::CredentialKind::parse(kind).ok_or_else(|| Error::new("webauthn_kind_invalid"))?;
    let raw = spud_store::fs::read_private_file_bounded(register_file, 16 * 1024, spud_store::fs::ModeRule::OwnerOnly)
        .map_err(|e| Error::new(e.code()))?;
    let (rp_id, origin) = spud_console::webauthn::default_rp_and_origin(cfg.bind, cfg.public_host.as_deref());
    spud_console::admin::add_passkey_from_registration(
        cfg.admin_passkeys_file.as_deref(),
        &raw,
        &rp_id,
        &origin,
        challenge,
        id,
        label,
        parsed_kind,
    )
    .map_err(|e| Error::new(e.code()))
}

/// How long the requests under way may take once the console is told to stop. Without a bound a
/// silent connection would hold it for the listener's own limits, half a minute.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// How long page work off the main threads may take after that; it only reads, or is one whole
/// store transaction.
const STOP_WORK: Duration = Duration::from_secs(1);

/// `SIGTERM` (systemd's stop) or `SIGINT` (Ctrl-C). Both are taken over by the call, so a stop
/// that comes before the future is first polled is not lost.
#[cfg(unix)]
fn stop_signal() -> Result<impl std::future::Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| Error::new("console_signals"))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| Error::new("console_signals"))?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// `spudd console --state DIR --config console.toml`: serve until told to stop (`SIGTERM` or
/// `SIGINT`), then finish within a few seconds. The config is the console's own (`bind` on
/// loopback, `token_file`, and optionally `operator_store`, `answer_inbox` and `public_host` for
/// phone sign-in and answers, `network_summary_dir` for the network page, and the opt-in pages'
/// keys: [`serve_configured`]); nothing in it opens another listener.
pub fn run(state: &Path, config: &Path) -> Result<()> {
    run_with_site(state, config, &crate::site::SiteConfig::unconfigured())
}

/// Start the live console with the same site file as the manager.
pub fn run_with_site(state: &Path, config: &Path, site: &crate::site::SiteConfig) -> Result<()> {
    let cfg = spud_console::server::Config::load(config).map_err(|e| Error::new(e.code()))?;
    let token = cfg.token().map_err(|e| Error::new(e.code()))?;
    let sign_in = cfg.sign_in();
    // The admin settings' files, and the bridges', are never in the manager's state, by any
    // name of either.
    cfg.outside(state).map_err(|e| Error::new(e.code()))?;
    prepare_console_folders(Some(state), sign_in.as_ref())?;
    let reader = LiveReader::open(state, Budget::default())?
        .with_site(site)
        .with_console_settings(crate::settings_snapshot::console_access(sign_in.as_ref()))
        .with_census_file(cfg.census_file.clone());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(spud_console::server::BLOCKING_THREADS)
        .enable_all()
        .build()
        .map_err(|_| Error::new("console_runtime"))?;
    let served = runtime.block_on(async {
        // Before the listener: whoever can connect can already be told to stop.
        let stop = stop_signal()?;
        let listener = tokio::net::TcpListener::bind(cfg.bind).await.map_err(|_| Error::new("console_bind_failed"))?;
        let (told, stopping) = tokio::sync::oneshot::channel::<()>();
        let serving = serve_configured(reader, token, listener, spud_console::api::system_clock(), &cfg, async move {
            stop.await;
            let _ = told.send(());
        });
        let overdue = async {
            // An error: the server ended by itself, and `serving` says how.
            if stopping.await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(STOP_GRACE).await;
        };
        tokio::select! {
            biased;
            served = serving => served,
            () = overdue => Ok(()),
        }
    });
    // Dropping the runtime would wait for page work of any length.
    runtime.shutdown_timeout(STOP_WORK);
    served
}

#[cfg(test)]
#[path = "live_console_tests.rs"]
mod tests;
