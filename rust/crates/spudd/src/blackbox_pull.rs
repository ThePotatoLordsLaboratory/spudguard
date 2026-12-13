//! Gateway/manager control plane for on-demand bounded sensor black-box pulls.
//!
//! Security & operational boundaries:
//! - The gateway never opens `agent-evidence.sqlite`, reads no SQLite pull tables, and
//!   never writes to the pull inbox directory: [`PullInbox`] only performs bounded,
//!   symlink-safe reads of `<pull_inbox_dir>/<device_hex>.json` and enforces a local
//!   re-dispatch cooldown (`120s`) before embedding the descriptor in a v3 `HELLO_ACK`.
//! - Pull state (`agent_blackbox_pulls`, `agent_blackbox_pull_cursor`) lives in side tables
//!   created only on first use outside `agent_feed::MIGRATIONS`, keeping `PRAGMA user_version`
//!   compatible with older builds when pulls are unused.
//! - `[feeds.agents.auto_pull]` is strictly opt-in (`enabled = false` by default).

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value, digest::sha256_hex, strict::Limits};
use spud_store::{
    fs::{ModeRule, check_private_dir, read_private_file_bounded, write_private_file_atomic},
    rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params},
};
use spud_wire::{
    ids::{DeviceId, is_label},
    limits::{MAX_PULL_BYTES, MAX_PULL_RECORDS, MAX_PULL_SOURCES, MAX_PULL_WINDOW_MS, MIN_PULL_BYTES, PULL_ALLOWED_SOURCES},
    clear::BlackboxClearTicket,
    msg::BlackboxPullRequest,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

pub const PULL_TICKET_SCHEMA: &str = "spudguard.blackbox.pull_ticket.v1";
pub const MAX_TICKET_BYTES: u64 = 8 * 1024;
pub const DEFAULT_DISPATCH_COOLDOWN_SECS: u64 = 120;
const MAX_RECONCILE_ROWS: i64 = 512;

/// Ticket written atomically by the manager / CLI into `<pull_inbox_dir>/<device>.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PullTicket {
    pub schema: String,
    pub device: String,
    pub request: BlackboxPullRequest,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub origin: String,
}

impl PullTicket {
    /// Strictly validate schema, canonical lowercase device ID, request bounds,
    /// expiration window, and origin marker.
    pub fn validate(&self) -> Result<()> {
        if self.schema != PULL_TICKET_SCHEMA {
            return Err(Error::new("pull_ticket_schema"));
        }
        let parsed = DeviceId::parse(&self.device).map_err(|e| Error::new(e.code()))?;
        if parsed.to_string() != self.device {
            return Err(Error::new("pull_ticket_device"));
        }
        self.request.validate().map_err(|e| Error::new(e.code()))?;
        if self.created_ms < 0 || self.expires_ms <= self.created_ms {
            return Err(Error::new("pull_ticket_expiry"));
        }
        if !matches!(self.origin.as_str(), "manual" | "auto") {
            return Err(Error::new("pull_ticket_origin"));
        }
        Ok(())
    }
}

/// Last dispatch per (sensor, ticket kind): the ticket id and when it went out.
type Dispatched = BTreeMap<(DeviceId, &'static str), (String, Instant)>;

/// Read-only gateway pull-ticket reader with in-memory per-device dispatch cooldown.
///
/// S11: the inbox directory is pinned (device, inode and owner) the first time it is seen, and
/// a ticket is read only from that same directory, owned by that same user.
pub struct PullInbox {
    dir: PathBuf,
    cooldown: Duration,
    dispatched: Mutex<Dispatched>,
    pinned: Mutex<Option<(u64, u64, u32)>>,
}

/// The sources a pull's completion travels on: an enrollment without them cannot report it.
pub const PULL_CHANNEL_SOURCES: [&str; 2] = ["pull", "blackbox"];

impl PullInbox {
    pub fn new(dir: PathBuf) -> Self {
        let inbox = Self {
            dir,
            cooldown: Duration::from_secs(DEFAULT_DISPATCH_COOLDOWN_SECS),
            dispatched: Mutex::new(BTreeMap::new()),
            pinned: Mutex::new(None),
        };
        let _ = inbox.dir_meta();
        inbox
    }

    #[cfg(test)]
    pub(crate) fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// The inbox directory's metadata, refused unless it is the pinned directory (S11).
    fn dir_meta(&self) -> Option<std::fs::Metadata> {
        let meta = std::fs::symlink_metadata(&self.dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.mode() & 0o022 != 0 {
            return None;
        }
        let id = (meta.dev(), meta.ino(), meta.uid());
        let mut pinned = self.pinned.lock().ok()?;
        match *pinned {
            Some(p) if p != id => None,
            Some(_) => Some(meta),
            None => {
                *pinned = Some(id);
                Some(meta)
            }
        }
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        let dir_meta = self.dir_meta()?;
        let path = self.dir.join(name);
        if dir_meta.mode() & 0o077 == 0 {
            read_private_file_bounded(&path, MAX_TICKET_BYTES, ModeRule::OwnerOnly).ok()
        } else {
            crate::exchange::read_shared(&path, MAX_TICKET_BYTES, dir_meta.uid()).ok()?
        }
    }

    /// Whether `device` was sent `id` of `kind` within the cooldown; if not, mark it sent now.
    fn due(&self, device: &DeviceId, kind: &'static str, id: &str) -> Option<()> {
        let mut guard = self.dispatched.lock().ok()?;
        if guard.len() > 256 {
            guard.retain(|_, (_, at)| at.elapsed() < self.cooldown);
        }
        if let Some((last_id, last_at)) = guard.get(&(*device, kind))
            && last_id == id
            && last_at.elapsed() < self.cooldown
        {
            return None;
        }
        guard.insert((*device, kind), (id.to_owned(), Instant::now()));
        Some(())
    }

    /// Inspect `<dir>/<device>.json` safely and return its validated request when unexpired,
    /// when the device's enrollment carries every requested source and the completion channel
    /// (H3: checked before the cooldown is used), and outside the per-device re-dispatch
    /// cooldown. Fails closed (`None`) on any error.
    pub fn take_due(
        &self,
        device: &DeviceId,
        enrolled: &dyn Fn(&str) -> bool,
        now_ms: i64,
    ) -> Option<BlackboxPullRequest> {
        let raw = self.read(&format!("{device}.json"))?;
        let ticket: PullTicket =
            spud_proto::from_slice(&raw, &Limits::with_max_bytes(MAX_TICKET_BYTES as usize)).ok()?;
        ticket.validate().ok()?;
        if ticket.device != device.to_string() || now_ms >= ticket.expires_ms {
            return None;
        }
        if !ticket.request.sources.iter().all(|s| enrolled(s)) || !PULL_CHANNEL_SOURCES.iter().all(|s| enrolled(s)) {
            return None;
        }
        self.due(device, "pull", &ticket.request.pull_id)?;
        // H5: the sensor learns when the manager stops waiting, and ends the pull there.
        let mut request = ticket.request;
        request.expires_ms = ticket.expires_ms;
        Some(request)
    }

    /// Inspect `<dir>/<device>.clear.json` (E1): a clear ticket the manager's command signed,
    /// carried as it is. The gateway checks only its shape, device, expiry and that the device
    /// can report the result; the sensor checks the signature against its own key.
    pub fn take_clear_due(
        &self,
        device: &DeviceId,
        enrolled: &dyn Fn(&str) -> bool,
        now_ms: i64,
    ) -> Option<BlackboxClearTicket> {
        let raw = self.read(&format!("{device}.clear.json"))?;
        let ticket: BlackboxClearTicket =
            spud_proto::from_slice(&raw, &Limits::with_max_bytes(MAX_TICKET_BYTES as usize)).ok()?;
        ticket.validate().ok()?;
        if !ticket.body.device.ct_eq(device) || now_ms >= ticket.body.expires_ms || !enrolled("blackbox") {
            return None;
        }
        self.due(device, "clear", &ticket.body.request_id)?;
        Some(ticket)
    }
}

/// Create pull side tables outside `agent_feed::MIGRATIONS` so `PRAGMA user_version`
/// stays untouched.
///
/// - `agent_blackbox_pulls`: one row per pull, with the ticket bytes it was published with
///   (H5: committed before the ticket file is written) and its expiry. At most one pending
///   pull per sensor (a partial unique index).
/// - `agent_blackbox_copies`: B1, the link from a pulled copy to its original; a second copy
///   of the same original is a no-op.
/// - `agent_blackbox_checkpoints`: E1, what each heartbeat said about the box, with the
///   manager's own receipt time; `agent_blackbox_seals`: each sealed segment's chain value.
/// - `agent_blackbox_clears`, `agent_blackbox_clear_mark`, `agent_blackbox_holds`: E1, the
///   audit row of every clear ticket, the per-sensor ticket number high-water mark (never
///   reset) and operator holds.
pub fn ensure_side_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_blackbox_pulls(
            pull_id TEXT PRIMARY KEY,
            device TEXT NOT NULL,
            case_id TEXT NOT NULL,
            from_ms INTEGER NOT NULL,
            to_ms INTEGER NOT NULL,
            sources TEXT NOT NULL,
            max_records INTEGER NOT NULL,
            max_bytes INTEGER NOT NULL,
            state TEXT NOT NULL,
            reason TEXT,
            shipped_records INTEGER NOT NULL DEFAULT 0,
            shipped_bytes INTEGER NOT NULL DEFAULT 0,
            truncated INTEGER NOT NULL DEFAULT 0,
            created_ms INTEGER NOT NULL,
            updated_ms INTEGER NOT NULL,
            expires_ms INTEGER NOT NULL DEFAULT 0,
            ticket BLOB
        );
        CREATE INDEX IF NOT EXISTS agent_blackbox_pulls_device ON agent_blackbox_pulls(device, updated_ms);
        CREATE UNIQUE INDEX IF NOT EXISTS agent_blackbox_pulls_live ON agent_blackbox_pulls(device) WHERE state='pending';
        CREATE TABLE IF NOT EXISTS agent_blackbox_pull_cursor(
            id INTEGER PRIMARY KEY CHECK(id=1),
            last_record_id INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS agent_blackbox_copies(
            device TEXT NOT NULL,
            original_event_id TEXT NOT NULL,
            pull_id TEXT NOT NULL,
            record_id INTEGER NOT NULL,
            copies INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(device, original_event_id)
        );
        CREATE TABLE IF NOT EXISTS agent_blackbox_checkpoints(
            id INTEGER PRIMARY KEY,
            device TEXT NOT NULL,
            received_ms INTEGER NOT NULL,
            record_id INTEGER NOT NULL,
            box_epoch TEXT NOT NULL,
            seq INTEGER NOT NULL,
            head TEXT NOT NULL,
            first_segment INTEGER,
            newest_ms INTEGER,
            used_mib INTEGER NOT NULL,
            cap_mib INTEGER NOT NULL,
            segments INTEGER NOT NULL,
            state TEXT NOT NULL,
            cause TEXT,
            mode TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS agent_blackbox_checkpoints_device ON agent_blackbox_checkpoints(device, received_ms);
        CREATE TABLE IF NOT EXISTS agent_blackbox_seals(
            device TEXT NOT NULL,
            box_epoch TEXT NOT NULL,
            segment INTEGER NOT NULL,
            chain TEXT NOT NULL,
            chain_seq INTEGER NOT NULL,
            newest_ms INTEGER,
            received_ms INTEGER NOT NULL,
            PRIMARY KEY(device, box_epoch, segment)
        );
        CREATE TABLE IF NOT EXISTS agent_blackbox_clears(
            request_id TEXT PRIMARY KEY,
            device TEXT NOT NULL,
            ticket_no INTEGER NOT NULL,
            box_epoch TEXT NOT NULL,
            from_segment INTEGER NOT NULL,
            through_segment INTEGER NOT NULL,
            ticket BLOB NOT NULL,
            state TEXT NOT NULL,
            reason TEXT,
            removed INTEGER,
            created_ms INTEGER NOT NULL,
            expires_ms INTEGER NOT NULL,
            updated_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_blackbox_clear_mark(
            device TEXT PRIMARY KEY,
            high_ticket_no INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_blackbox_holds(
            device TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            set_ms INTEGER NOT NULL
        );",
    )?;
    Ok(())
}

/// A plain absolute directory path, judged on its raw bytes as [`spud_store::DbPath::new`] judges
/// a store path (`Path::components` silently drops an interior `.`, a `//` and a trailing `/`):
/// starts with `/`, at most 4,096 bytes, no NUL, and every segment after the leading `/` is
/// non-empty and neither `.` nor `..` (so no `//`, no trailing `/`, and never `/` alone).
pub(crate) fn plain_abs_dir(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = p.as_os_str().as_bytes();
    let Some(rest) = bytes.strip_prefix(b"/") else { return false };
    bytes.len() <= 4096
        && !bytes.contains(&0)
        && rest.split(|b| *b == b'/').all(|seg| !seg.is_empty() && seg != b"." && seg != b"..")
        && !p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn check_inbox_dir(dir: &Path) -> Result<bool> {
    let private = crate::exchange::is_private_dir(dir).map_err(|_| Error::new("pull_inbox_dir"))?;
    if private {
        check_private_dir(dir).map_err(|_| Error::new("pull_inbox_dir"))?;
    } else {
        crate::exchange::check_shared_dir(dir).map_err(|_| Error::new("pull_inbox_dir"))?;
    }
    Ok(private)
}

fn write_ticket_file(inbox_dir: &Path, private: bool, device: &str, bytes: &[u8]) -> Result<PathBuf> {
    let path = inbox_dir.join(format!("{device}.json"));
    if private {
        write_private_file_atomic(&path, bytes).map_err(|_| Error::new("pull_inbox_write"))?;
    } else {
        crate::exchange::write_shared_atomic(&path, bytes, || Ok(())).map_err(|_| Error::new("pull_inbox_write"))?;
    }
    Ok(path)
}

const WORK_NOTICE: &str = "blackbox-work";

pub(crate) fn work_notice(conn: &Connection) -> Option<PathBuf> {
    let database = conn.path().filter(|p| !p.is_empty())?;
    Some(Path::new(database).with_extension(WORK_NOTICE))
}

/// Wake a running feed in another process. Publish before committing the first
/// work row so a failed notification cannot strand committed work.
pub(crate) fn notify_work(conn: &Connection) -> Result<()> {
    if let Some(path) = work_notice(conn) && !path.try_exists()? {
        spud_store::fs::write_private_file_atomic(&path, b"1\n")?;
    }
    Ok(())
}

/// Check once at feed open for work queued by a build that lacked a notice.
pub(crate) fn prior_work(conn: &Connection) -> Result<bool> {
    let (pulls, clears): (bool, bool) = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_blackbox_pulls'),
                EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_blackbox_clears')",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((pulls && conn.query_row("SELECT EXISTS(SELECT 1 FROM agent_blackbox_pulls)", [], |r| r.get::<_, bool>(0))?)
        || (clears && conn.query_row("SELECT EXISTS(SELECT 1 FROM agent_blackbox_clears)", [], |r| r.get::<_, bool>(0))?))
}

/// Commit a validated pending pull, then stage `<inbox_dir>/<device>.json` for gateway pickup (H5: the audit row is
/// committed before the ticket is published; a row whose file write failed is published again
/// by [`publish_pending`]). One live pull per sensor: a second is refused (`pull_busy`).
pub fn enqueue_pull(conn: &Connection, inbox_dir: &Path, ticket: &PullTicket, now_ms: i64) -> Result<PathBuf> {
    enqueue_pull_with_hook(conn, inbox_dir, ticket, now_ms, &mut |_| Ok(()))
}

/// [`enqueue_pull`], with `hook` run inside its one `IMMEDIATE` transaction after the pull row is
/// written and before the commit and the ticket file: what `hook` writes commits together with
/// the pull row or not at all (an error from it rolls both back and writes no ticket). Once
/// committed, a failed ticket write leaves both rows in place for [`publish_pending`].
pub(crate) fn enqueue_pull_with_hook(
    conn: &Connection,
    inbox_dir: &Path,
    ticket: &PullTicket,
    now_ms: i64,
    hook: &mut dyn FnMut(&Connection) -> Result<()>,
) -> Result<PathBuf> {
    ticket.validate()?;
    let private = check_inbox_dir(inbox_dir)?;
    let bytes = spud_proto::canonical::to_vec_serialize(ticket).map_err(|_| Error::new("pull_encode"))?;
    if bytes.len() as u64 > MAX_TICKET_BYTES {
        return Err(Error::new("pull_ticket_too_large"));
    }
    ensure_side_tables(conn)?;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let existing: Option<String> = tx
        .query_row("SELECT state FROM agent_blackbox_pulls WHERE pull_id=?1", [&ticket.request.pull_id], |r| r.get(0))
        .optional()?;
    if existing.is_some() {
        return Err(Error::new(if existing.as_deref() == Some("pending") { "pull_already_pending" } else { "pull_id_used" }));
    }
    let busy: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_blackbox_pulls WHERE device=?1 AND state='pending')",
        [&ticket.device],
        |r| r.get(0),
    )?;
    if busy {
        return Err(Error::new("pull_busy"));
    }
    let sources_csv = ticket.request.sources.join(",");
    tx.execute(
        "INSERT INTO agent_blackbox_pulls(
            pull_id, device, case_id, from_ms, to_ms, sources, max_records, max_bytes,
            state, reason, shipped_records, shipped_bytes, truncated, created_ms, updated_ms, expires_ms, ticket
         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'pending',NULL,0,0,0,?9,?9,?10,?11)",
        params![
            ticket.request.pull_id,
            ticket.device,
            ticket.request.case_id,
            ticket.request.from_ms,
            ticket.request.to_ms,
            sources_csv,
            ticket.request.max_records,
            ticket.request.max_bytes,
            now_ms,
            ticket.expires_ms,
            bytes,
        ],
    )?;
    hook(&tx)?;
    notify_work(&tx)?;
    tx.commit()?;
    write_ticket_file(inbox_dir, private, &ticket.device, &bytes)
}

/// Whether a pull (`?1`: now) was asked for more than five minutes ahead of now: by a clock since
/// corrected. Until the clock got there again its sensor would be busy with it
/// ([`enqueue_pull`]), so it counts as expired.
const CREATED_AHEAD: &str = "created_ms>?1+300000";

/// H5: a pending pull past its expiry is recorded as `expired`, unattended (every feed poll, with
/// automatic pulls on or off). Reads only when there is no pull table or nothing is due.
pub fn expire_pending(conn: &Connection, now_ms: i64) -> Result<usize> {
    let due: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_blackbox_pulls')",
        [],
        |r| r.get(0),
    )? && conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM agent_blackbox_pulls WHERE state='pending' AND (expires_ms<=?1 OR {CREATED_AHEAD}))"),
        [now_ms],
        |r| r.get(0),
    )?;
    if !due {
        return Ok(0);
    }
    Ok(conn.execute(
        &format!(
            "UPDATE agent_blackbox_pulls SET state='expired', reason='expired', updated_ms=?1 \
             WHERE state='pending' AND (expires_ms<=?1 OR {CREATED_AHEAD})"
        ),
        [now_ms],
    )?)
}

/// H5: publish again any pending pull whose ticket file is missing, and record an expired
/// pending pull as `expired` (its ticket file removed). Returns the rows changed.
pub fn publish_pending(conn: &Connection, inbox_dir: &Path, now_ms: i64) -> Result<usize> {
    ensure_side_tables(conn)?;
    let rows: Vec<(String, String, bool, Option<Vec<u8>>)> = {
        let mut st = conn.prepare(&format!(
            "SELECT pull_id, device, (expires_ms<=?1 OR {CREATED_AHEAD}), ticket FROM agent_blackbox_pulls \
             WHERE state='pending' LIMIT 64",
        ))?;
        let mapped = st.query_map([now_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let private = check_inbox_dir(inbox_dir)?;
    let mut changed = 0;
    for (pull_id, device, expired, ticket) in rows {
        if expired {
            changed += conn.execute(
                "UPDATE agent_blackbox_pulls SET state='expired', reason='expired', updated_ms=?2 \
                 WHERE pull_id=?1 AND state='pending'",
                params![pull_id, now_ms],
            )?;
            remove_matching_ticket(inbox_dir, &device, &pull_id);
        } else if let Some(bytes) = ticket
            && std::fs::symlink_metadata(inbox_dir.join(format!("{device}.json"))).is_err()
        {
            write_ticket_file(inbox_dir, private, &device, &bytes)?;
            changed += 1;
        }
    }
    Ok(changed)
}

/// A ticket file of the inbox, read as its directory's rules say: never a link or a pipe, never
/// past `max` bytes.
pub(crate) fn read_ticket(inbox_dir: &Path, name: &str, max: u64) -> Option<Vec<u8>> {
    let path = inbox_dir.join(name);
    if crate::exchange::is_private_dir(inbox_dir).unwrap_or(false) {
        read_private_file_bounded(&path, max, ModeRule::OwnerOnly).ok()
    } else {
        let dir = std::fs::symlink_metadata(inbox_dir).ok()?;
        crate::exchange::read_shared(&path, max, dir.uid()).ok().flatten()
    }
}

fn remove_matching_ticket(inbox_dir: &Path, device: &str, pull_id: &str) {
    let name = format!("{device}.json");
    let Some(raw) = read_ticket(inbox_dir, &name, MAX_TICKET_BYTES) else { return };
    let Ok(ticket) = spud_proto::from_slice::<PullTicket>(&raw, &Limits::with_max_bytes(MAX_TICKET_BYTES as usize))
    else {
        return;
    };
    if ticket.request.pull_id == pull_id {
        let _ = std::fs::remove_file(inbox_dir.join(name));
    }
}

/// Read up to [`MAX_RECONCILE_ROWS`] newly stored records of the sources the box reports on
/// (`blackbox`, `pull`, `health`) and: settle pulls from their results; link each pulled copy
/// to its original (B1); settle clear tickets from their results (E1); keep each heartbeat's
/// box block and each seal as checkpoints (E1). Removes a settled ticket's file. No-op
/// (`Ok(0)`) while no pull or clear was ever asked (no side tables).
pub fn reconcile_results(conn: &Connection, inbox_dir: Option<&Path>, now_ms: i64) -> Result<usize> {
    let has_table: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_blackbox_pulls')",
        [],
        |r| r.get(0),
    )?;
    if !has_table {
        return Ok(0);
    }
    ensure_side_tables(conn)?;
    let last_id: i64 = conn
        .query_row("SELECT coalesce((SELECT last_record_id FROM agent_blackbox_pull_cursor WHERE id=1), 0)", [], |r| {
            r.get(0)
        })?;
    let rows: Vec<(i64, String, String, Vec<u8>, f64)> = {
        let mut stmt = conn.prepare(
            "SELECT id, device, source, record, stored FROM agent_records \
             WHERE id>?1 AND source IN ('blackbox','pull','health') ORDER BY id LIMIT ?2",
        )?;
        let mapped = stmt.query_map(params![last_id, MAX_RECONCILE_ROWS], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        mapped.collect::<std::result::Result<Vec<_>, _>>()?
    };
    if rows.is_empty() {
        return Ok(0);
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let mut updated = 0usize;
    let mut new_last = last_id;
    let mut finished: Vec<(String, String, &'static str)> = Vec::new();
    for (rec_id, device, source, blob, stored) in rows {
        new_last = rec_id;
        let Ok(ev_rec) = crate::agent_feed::decode_record(&blob) else {
            continue;
        };
        let Some(data) = ev_rec.body.get("data").and_then(Value::as_object) else {
            continue;
        };
        let text = |k: &str| data.get(k).and_then(Value::as_str);
        let num = |k: &str| data.get(k).and_then(Value::as_i64);
        // The manager's own receipt time, never a time the sensor claims.
        let received_ms = (stored * 1000.0) as i64;
        match (source.as_str(), text("kind")) {
            ("pull", Some("blackbox_pull_copy")) => {
                let (Some(original), Some(pull_id)) = (text("original_event_id"), text("pull_id")) else { continue };
                tx.execute(
                    "INSERT INTO agent_blackbox_copies(device, original_event_id, pull_id, record_id) VALUES(?1,?2,?3,?4) \
                     ON CONFLICT(device, original_event_id) DO UPDATE SET copies=copies+1",
                    params![device, original, pull_id, rec_id],
                )?;
            }
            ("blackbox", Some("blackbox_pull_result")) => {
                let Some(pull_id) = text("pull_id") else { continue };
                let Some(status) = text("status").filter(|s| matches!(*s, "completed" | "refused")) else { continue };
                let truncated = i64::from(data.get("truncated").and_then(Value::as_bool).unwrap_or(false));
                // H5: a result for a pull the manager already gave up on is still its end: the
                // sensor accepted it before it expired, and ends it at the expiry at the latest.
                let changed = tx.execute(
                    "UPDATE agent_blackbox_pulls
                     SET state=?3, reason=?4, shipped_records=?5, shipped_bytes=?6, truncated=?7, updated_ms=?8
                     WHERE pull_id=?1 AND device=?2 AND state IN ('pending','expired')",
                    params![
                        pull_id,
                        device,
                        status,
                        text("reason"),
                        num("shipped_records").unwrap_or(0).max(0),
                        num("shipped_bytes").unwrap_or(0).max(0),
                        truncated,
                        now_ms
                    ],
                )?;
                if changed > 0 {
                    updated = updated.saturating_add(changed);
                    finished.push((device, pull_id.to_owned(), "pull"));
                }
            }
            ("blackbox", Some("blackbox_clear_result")) => {
                let Some(request) = text("request_id").filter(|r| !r.is_empty()) else { continue };
                let Some(status) = text("status").filter(|s| matches!(*s, "completed" | "refused")) else { continue };
                let changed = tx.execute(
                    "UPDATE agent_blackbox_clears SET state=?3, reason=?4, removed=?5, updated_ms=?6 \
                     WHERE request_id=?1 AND device=?2 AND state='pending'",
                    params![request, device, status, text("reason"), num("removed_segments"), now_ms],
                )?;
                if changed > 0 {
                    updated = updated.saturating_add(changed);
                    finished.push((device, request.to_owned(), "clear"));
                }
            }
            ("blackbox", Some("blackbox_seal")) => {
                let (Some(epoch), Some(chain), Some(segment)) = (text("box_epoch"), text("chain_head"), num("through_segment"))
                else {
                    continue;
                };
                tx.execute(
                    "INSERT OR IGNORE INTO agent_blackbox_seals(device, box_epoch, segment, chain, chain_seq, newest_ms, received_ms) \
                     VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![device, epoch, segment, chain, num("chain_seq").unwrap_or(0), num("newest_ms"), received_ms],
                )?;
            }
            // E4: the heartbeat's box value, in the short health record or, when it had no
            // room there, on its own.
            ("health", _) | ("blackbox", Some("blackbox_heartbeat")) => {
                let Some(b) = heartbeat_box(data) else { continue };
                tx.execute(
                    "INSERT INTO agent_blackbox_checkpoints(device, received_ms, record_id, box_epoch, seq, head, first_segment, \
                     newest_ms, used_mib, cap_mib, segments, state, cause, mode) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                    params![
                        device,
                        received_ms,
                        rec_id,
                        b.epoch,
                        b.seq,
                        b.head,
                        b.first_segment,
                        b.newest_ms,
                        b.used_mib,
                        b.cap_mib,
                        b.segments,
                        b.state,
                        b.cause,
                        b.mode
                    ],
                )?;
            }
            _ => {}
        }
    }
    tx.execute(
        "INSERT INTO agent_blackbox_pull_cursor(id, last_record_id) VALUES(1, ?1)
         ON CONFLICT(id) DO UPDATE SET last_record_id=excluded.last_record_id",
        [new_last],
    )?;
    tx.commit()?;
    if let Some(dir) = inbox_dir {
        for (device, id, kind) in finished {
            if kind == "pull" {
                remove_matching_ticket(dir, &device, &id);
            } else {
                crate::blackbox_clear::remove_clear_ticket(dir, &device, &id);
            }
        }
    }
    Ok(updated)
}

/// One heartbeat's box value (`data.bb`, E4), as the checkpoint table keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeartbeatBox<'a> {
    pub(crate) epoch: &'a str,
    pub(crate) seq: i64,
    pub(crate) head: &'a str,
    pub(crate) first_segment: Option<i64>,
    pub(crate) newest_ms: Option<i64>,
    pub(crate) used_mib: i64,
    pub(crate) cap_mib: i64,
    pub(crate) segments: i64,
    pub(crate) state: &'a str,
    pub(crate) cause: Option<&'a str>,
    pub(crate) mode: &'a str,
}

/// The box value of a heartbeat record's `data`, or `None` when it carries none or lacks one of
/// its required members (`e`, `q`, `h`, `st`, `m`). The one reading of the block: checkpoints
/// ([`reconcile_results`]) and the storage view ([`audit::blackbox_storage_snapshot`]) both use it.
pub(crate) fn heartbeat_box(data: &Map) -> Option<HeartbeatBox<'_>> {
    let bb = data.get("bb").and_then(Value::as_object)?;
    let t = |k: &str| bb.get(k).and_then(Value::as_str);
    let n = |k: &str| bb.get(k).and_then(Value::as_i64);
    let (Some(epoch), Some(seq), Some(head), Some(state), Some(mode)) = (t("e"), n("q"), t("h"), t("st"), t("m")) else {
        return None;
    };
    Some(HeartbeatBox {
        epoch,
        seq,
        head,
        first_segment: n("f"),
        newest_ms: n("t"),
        used_mib: n("mb").unwrap_or(0),
        cap_mib: n("cap").unwrap_or(0),
        segments: n("sg").unwrap_or(0),
        state,
        cause: t("c"),
        mode,
    })
}

/// Wave 26A: storage view, random spot audits and the read-only scan of what they pull.
#[path = "blackbox_audit.rs"]
pub mod audit;

fn d_before() -> u64 {
    600
}
fn d_after() -> u64 {
    60
}
fn d_records() -> i64 {
    1024
}
fn d_bytes() -> i64 {
    2 * 1024 * 1024
}
fn d_sources() -> Vec<String> {
    PULL_ALLOWED_SOURCES.iter().map(|s| (*s).to_owned()).collect()
}
fn d_cooldown() -> u64 {
    300
}
fn d_ttl() -> u64 {
    1800
}
fn d_min_sev() -> String {
    "high".into()
}

/// Optional automatic pull trigger under `[feeds.agents.auto_pull]` (`enabled = false` by default).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AutoPullConfig {
    #[serde(default)]
    pub enabled: bool,
    pub pull_inbox_dir: PathBuf,
    #[serde(default = "d_before")]
    pub window_before_seconds: u64,
    #[serde(default = "d_after")]
    pub window_after_seconds: u64,
    #[serde(default = "d_records")]
    pub max_records: i64,
    #[serde(default = "d_bytes")]
    pub max_bytes: i64,
    #[serde(default = "d_sources")]
    pub sources: Vec<String>,
    #[serde(default = "d_cooldown")]
    pub cooldown_seconds: u64,
    #[serde(default = "d_ttl")]
    pub ttl_seconds: u64,
    #[serde(default = "d_min_sev")]
    pub min_severity: String,
}

impl AutoPullConfig {
    pub fn validate(&self, state_dir: Option<&Path>) -> Result<()> {
        if !plain_abs_dir(&self.pull_inbox_dir)
            || state_dir.is_some_and(|s| self.pull_inbox_dir.starts_with(s) || s.starts_with(&self.pull_inbox_dir))
            || !(60..=3600).contains(&self.window_before_seconds)
            || self.window_after_seconds > 600
            || !(1..=MAX_PULL_RECORDS).contains(&self.max_records)
            || !(MIN_PULL_BYTES..=MAX_PULL_BYTES).contains(&self.max_bytes)
            || !(60..=86_400).contains(&self.cooldown_seconds)
            || !(60..=86_400).contains(&self.ttl_seconds)
            || !matches!(self.min_severity.as_str(), "medium" | "high" | "critical")
            || self.sources.is_empty()
            || self.sources.len() > MAX_PULL_SOURCES
        {
            return Err(Error::new("feed_agents_auto_pull"));
        }
        let mut seen = BTreeSet::new();
        for src in &self.sources {
            if !PULL_ALLOWED_SOURCES.contains(&src.as_str()) || !seen.insert(src.as_str()) {
                return Err(Error::new("feed_agents_auto_pull"));
            }
        }
        Ok(())
    }
}

fn severity_floor(s: &str) -> u8 {
    match s {
        "medium" => 1,
        "critical" => 3,
        _ => 2,
    }
}

fn event_addresses(event: &Map) -> Vec<IpAddr> {
    ["src_ip", "dst_ip"]
        .iter()
        .filter_map(|k| event.get(*k).and_then(Value::as_str).and_then(|s| s.parse::<IpAddr>().ok()))
        .collect()
}

fn sanitize_case_id(event: &Map, device: &str, now_ms: i64) -> String {
    if let Some(raw) = event.get("event_id").and_then(Value::as_str)
        && is_label(raw, 128)
    {
        return raw.to_owned();
    }
    let hex = sha256_hex(format!("{device}:{now_ms}").as_bytes());
    format!("case-{}", hex.as_str().get(..16).unwrap_or("unknown"))
}

/// Automatically enqueue a bounded black-box pull when `cfg.enabled` is true, `event` is
/// an urgent network alert (`unifi-cef-v1` class 200 or `spud-flow-alert-v1`) meeting
/// `cfg.min_severity`, exactly one configured device matches either endpoint, and the device
/// is outside the per-device cooldown window.
pub fn maybe_auto_pull(
    conn: &Connection,
    cfg: &AutoPullConfig,
    devices: &BTreeMap<String, crate::agent_decide::DeviceName>,
    event: &Map,
    now_ms: i64,
) -> Result<Option<String>> {
    if !cfg.enabled {
        return Ok(None);
    }
    let Some(fmt) = event.get("source_format").and_then(Value::as_str) else {
        return Ok(None);
    };
    let is_ips_200 = fmt == "unifi-cef-v1" && event.get("signature_id").and_then(Value::as_str) == Some("200");
    let is_flow = fmt == crate::flow_alerts::FORMAT;
    if !is_ips_200 && !is_flow {
        return Ok(None);
    }
    let Some(rank) = crate::feeds::event_rank(event) else {
        return Ok(None);
    };
    if rank < severity_floor(&cfg.min_severity) {
        return Ok(None);
    }

    let addrs = event_addresses(event);
    if addrs.is_empty() {
        return Ok(None);
    }
    let mut matches = devices.iter().filter_map(|(dev_id, meta)| {
        let dev_ip = meta.address.as_deref()?.parse::<IpAddr>().ok()?;
        addrs.contains(&dev_ip).then_some(dev_id.as_str())
    });
    // A device is visited once even when both endpoints name it. Other matches need explicit selection.
    let (Some(device_hex), None) = (matches.next(), matches.next()) else {
        return Ok(None);
    };

    ensure_side_tables(conn)?;
    let last_ms: Option<i64> = conn
        .query_row(
            "SELECT max(max(created_ms, updated_ms)) FROM agent_blackbox_pulls WHERE device=?1",
            [device_hex],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let cooldown_ms = i64::try_from(cfg.cooldown_seconds.saturating_mul(1000)).unwrap_or(i64::MAX);
    if let Some(last) = last_ms
        // A last pull ahead of now is of a clock since set back: no cooldown runs from it.
        && (0..cooldown_ms).contains(&now_ms.saturating_sub(last))
    {
        return Ok(None);
    }

    let case_id = sanitize_case_id(event, device_hex, now_ms);
    let digest = sha256_hex(format!("{device_hex}:{case_id}").as_bytes());
    let pull_id = format!("pull-{}", digest.as_str().get(..16).unwrap_or("0"));
    let already_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_blackbox_pulls WHERE pull_id=?1)",
        [&pull_id],
        |r| r.get(0),
    )?;
    if already_exists {
        return Ok(None);
    }

    let event_ms = event
        .get("observed_at")
        .and_then(Value::as_number)
        .and_then(spud_proto::Number::to_f64_lossy)
        .filter(|t| t.is_finite() && *t >= 0.0)
        .map(|t| (t * 1000.0).floor() as i64)
        .unwrap_or(now_ms);
    let before_ms = i64::try_from(cfg.window_before_seconds.saturating_mul(1000)).unwrap_or(600_000);
    let after_ms = i64::try_from(cfg.window_after_seconds.saturating_mul(1000)).unwrap_or(60_000);
    let from_ms = event_ms.saturating_sub(before_ms).max(0);
    let to_ms = event_ms.saturating_add(after_ms).max(from_ms).min(from_ms.saturating_add(MAX_PULL_WINDOW_MS));
    let ttl_ms = i64::try_from(cfg.ttl_seconds.saturating_mul(1000)).unwrap_or(1_800_000);

    let ticket = PullTicket {
        schema: PULL_TICKET_SCHEMA.to_owned(),
        device: device_hex.to_owned(),
        request: BlackboxPullRequest {
            pull_id: pull_id.clone(),
            case_id,
            from_ms,
            to_ms,
            sources: cfg.sources.clone(),
            max_records: cfg.max_records,
            max_bytes: cfg.max_bytes,
            expires_ms: 0,
        },
        created_ms: now_ms,
        expires_ms: now_ms.saturating_add(ttl_ms),
        origin: "auto".to_owned(),
    };
    match enqueue_pull(conn, &cfg.pull_inbox_dir, &ticket, now_ms) {
        Ok(_) => Ok(Some(pull_id)),
        // H5: one live pull per sensor; the case's stretch is asked for once it ends.
        Err(e) if e.code() == "pull_busy" => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use spud_store::{DbPath, OpenOptions, migrate, open_rw};
    use spud_wire::msg::EventRecord;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn open_test_evidence(state: &Path) -> spud_store::Db {
        let mut db = open_rw(&DbPath::new(state.join(crate::agent_feed::EVIDENCE_DB)).unwrap(), &OpenOptions::rust_owned()).unwrap();
        let m = &[spud_store::migrate::Migration {
            version: 1,
            name: "agent_evidence",
            sql: "CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT NOT NULL, epoch INTEGER NOT NULL, \
                  seq INTEGER NOT NULL, source TEXT NOT NULL, record BLOB NOT NULL, digest TEXT NOT NULL, stored REAL NOT NULL, \
                  UNIQUE(device,epoch,seq));",
        }];
        migrate::migrate(&mut db, m, 1.0).unwrap();
        db
    }

    fn sample_ticket(device: &DeviceId, pull_id: &str, expires_ms: i64) -> PullTicket {
        PullTicket {
            schema: PULL_TICKET_SCHEMA.into(),
            device: device.to_string(),
            request: BlackboxPullRequest {
                pull_id: pull_id.into(),
                case_id: "case-net-1".into(),
                from_ms: 1_000,
                to_ms: 61_000,
                sources: vec!["net".into(), "audit".into()],
                max_records: 100,
                max_bytes: 65_536,
                expires_ms: 0,
            },
            created_ms: 100_000,
            expires_ms,
            origin: "manual".into(),
        }
    }

    #[test]
    fn pull_inbox_enforces_expiry_bounds_cooldown_and_fail_closed() {
        let dir = private_dir();
        let dev = DeviceId::from_bytes([0x11; 32]);
        let inbox = PullInbox::new(dir.path().to_path_buf()).with_cooldown(Duration::from_secs(60));
        let all = |_: &str| true;

        assert!(inbox.take_due(&dev, &all, 120_000).is_none());

        // Malformed file fails closed.
        let p = dir.path().join(format!("{dev}.json"));
        write_private_file_atomic(&p, b"{corrupt").unwrap();
        assert!(inbox.take_due(&dev, &all, 120_000).is_none());

        // Valid ticket accepted once, then suppressed inside cooldown, then skipped when expired.
        let ticket = sample_ticket(&dev, "pull-one", 200_000);
        let bytes = spud_proto::canonical::to_vec_serialize(&ticket).unwrap();
        write_private_file_atomic(&p, &bytes).unwrap();
        // H3: a sensor whose enrollment lacks a requested source or the completion channel is
        // refused, and the refusal does not use up the cooldown.
        let no_blackbox = |s: &str| s != "blackbox";
        let no_audit = |s: &str| s != "audit";
        assert!(inbox.take_due(&dev, &no_blackbox, 150_000).is_none(), "no completion channel");
        assert!(inbox.take_due(&dev, &no_audit, 150_000).is_none(), "requested source not enrolled");
        let handed = inbox.take_due(&dev, &all, 150_000).unwrap();
        assert_eq!(handed.pull_id, "pull-one");
        // H5: the request carries the ticket's expiry to the sensor.
        assert_eq!(handed.expires_ms, 200_000);
        assert!(inbox.take_due(&dev, &all, 150_500).is_none(), "cooldown suppresses duplicate dispatch");
        assert!(inbox.take_due(&dev, &all, 200_000).is_none(), "expired ticket refused");

        // Wrong device ID inside ticket fails closed.
        let other = DeviceId::from_bytes([0x22; 32]);
        let wrong_bytes = spud_proto::canonical::to_vec_serialize(&sample_ticket(&other, "pull-two", 300_000)).unwrap();
        write_private_file_atomic(&p, &wrong_bytes).unwrap();
        assert!(inbox.take_due(&dev, &all, 150_000).is_none());
    }

    #[test]
    fn enqueue_and_reconcile_update_side_table_without_touching_user_version_and_remove_ticket() {
        let state = private_dir();
        let inbox = private_dir();
        let db = open_test_evidence(state.path());
        let before_ver: i64 = db.conn().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();

        let dev = DeviceId::from_bytes([0x33; 32]);
        let ticket = sample_ticket(&dev, "pull-reconcile-1", 500_000);
        let file = enqueue_pull(db.conn(), inbox.path(), &ticket, 100_000).unwrap();
        assert!(file.exists());
        assert_eq!(
            db.conn().query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(),
            before_ver
        );
        assert_eq!(
            enqueue_pull(db.conn(), inbox.path(), &ticket, 100_001).unwrap_err().code(),
            "pull_already_pending"
        );

        let policy_body = spud_proto::Value::Object(Map::from([(
            "data".into(),
            spud_proto::Value::Object(Map::from([
                ("kind".into(), Value::from("blackbox_pull_result")),
                ("pull_id".into(), Value::from("pull-reconcile-1")),
                ("case_id".into(), Value::from("case-net-1")),
                ("status".into(), Value::from("completed")),
                ("reason".into(), Value::from("ok")),
                ("shipped_records".into(), Value::from(12)),
                ("shipped_bytes".into(), Value::from(4096)),
                ("truncated".into(), Value::Bool(false)),
            ])),
        )]));
        let rec = EventRecord {
            source: "blackbox".into(),
            boot_id: None,
            cursor: None,
            observed_ms: 120_000,
            received_ms: 120_000,
            truncated: false,
            gap: false,
            body: policy_body,
        };
        let blob = rec.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).unwrap();
        db.conn()
            .execute(
                "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,1,'blackbox',?2,'00',120.0)",
                params![dev.to_string(), blob],
            )
            .unwrap();

        let updated = reconcile_results(db.conn(), Some(inbox.path()), 125_000).unwrap();
        assert_eq!(updated, 1);
        assert!(!file.exists(), "completed pull removes matching inbox ticket");
        let (state_col, recs): (String, i64) = db
            .conn()
            .query_row("SELECT state, shipped_records FROM agent_blackbox_pulls WHERE pull_id='pull-reconcile-1'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(state_col, "completed");
        assert_eq!(recs, 12);
    }

    #[test]
    fn one_live_pull_per_sensor_a_lost_ticket_file_is_published_again_and_expiry_is_recorded() {
        let state = private_dir();
        let inbox = private_dir();
        let db = open_test_evidence(state.path());
        let dev = DeviceId::from_bytes([0x55; 32]);
        let file = enqueue_pull(db.conn(), inbox.path(), &sample_ticket(&dev, "pull-h5-1", 500_000), 100_000).unwrap();
        // H5: a second pull for the same sensor is refused while the first is pending.
        assert_eq!(
            enqueue_pull(db.conn(), inbox.path(), &sample_ticket(&dev, "pull-h5-2", 500_000), 100_001).unwrap_err().code(),
            "pull_busy"
        );
        // An interruption between the committed row and the file: the row is published again.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(publish_pending(db.conn(), inbox.path(), 200_000).unwrap(), 1);
        assert!(file.exists(), "the committed pull is published again");
        assert_eq!(publish_pending(db.conn(), inbox.path(), 200_001).unwrap(), 0, "nothing to do twice");
        // At its expiry the pull is recorded as expired and its ticket removed; the sensor is free.
        assert_eq!(publish_pending(db.conn(), inbox.path(), 500_000).unwrap(), 1);
        assert!(!file.exists());
        let (st, reason): (String, String) = db
            .conn()
            .query_row("SELECT state, reason FROM agent_blackbox_pulls WHERE pull_id='pull-h5-1'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((st.as_str(), reason.as_str()), ("expired", "expired"));
        enqueue_pull(db.conn(), inbox.path(), &sample_ticket(&dev, "pull-h5-2", 900_000), 500_001).unwrap();
    }

    /// H5: with automatic pulls off and no further pull command, a pending pull past its expiry
    /// is recorded as expired by the feed's poll alone (`expire_pending`); a result the sensor
    /// sends after that (it accepted the pull before the expiry and ended it there) is still
    /// recorded as the pull's end. A store without the pull table is not written.
    #[test]
    fn an_expired_pull_is_recorded_unattended_and_a_later_result_still_ends_it() {
        let state = private_dir();
        let inbox = private_dir();
        let db = open_test_evidence(state.path());
        let changes = db.conn().total_changes();
        assert_eq!(expire_pending(db.conn(), 1_000_000).unwrap(), 0);
        assert_eq!(db.conn().total_changes(), changes, "nothing written without the table");
        let dev = DeviceId::from_bytes([0x66; 32]);
        enqueue_pull(db.conn(), inbox.path(), &sample_ticket(&dev, "pull-late", 500_000), 100_000).unwrap();
        assert_eq!(expire_pending(db.conn(), 499_999).unwrap(), 0);
        assert_eq!(expire_pending(db.conn(), 500_000).unwrap(), 1);
        let state_of = || -> (String, String, i64) {
            db.conn()
                .query_row("SELECT state, reason, shipped_records FROM agent_blackbox_pulls WHERE pull_id='pull-late'", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap()
        };
        assert_eq!(state_of(), ("expired".into(), "expired".into(), 0));
        let body = spud_proto::Value::Object(Map::from([(
            "data".into(),
            spud_proto::Value::Object(Map::from([
                ("kind".into(), Value::from("blackbox_pull_result")),
                ("pull_id".into(), Value::from("pull-late")),
                ("case_id".into(), Value::from("case-net-1")),
                ("status".into(), Value::from("refused")),
                ("reason".into(), Value::from("pull_expired")),
                ("shipped_records".into(), Value::from(5)),
                ("shipped_bytes".into(), Value::from(2048)),
                ("truncated".into(), Value::Bool(false)),
            ])),
        )]));
        let rec = EventRecord {
            source: "blackbox".into(),
            boot_id: None,
            cursor: None,
            observed_ms: 501_000,
            received_ms: 501_000,
            truncated: false,
            gap: false,
            body,
        };
        let blob = rec.canonical_bytes(spud_wire::limits::MAX_EVENT_BYTES).unwrap();
        db.conn()
            .execute(
                "INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) VALUES(?1,1,1,'blackbox',?2,'00',501.0)",
                params![dev.to_string(), blob],
            )
            .unwrap();
        assert_eq!(reconcile_results(db.conn(), Some(inbox.path()), 502_000).unwrap(), 1);
        assert_eq!(state_of(), ("refused".into(), "pull_expired".into(), 5), "tracked to its end");
    }

    #[test]
    fn a_pull_asked_for_by_a_clock_since_set_back_does_not_keep_its_sensor_busy() {
        let state = private_dir();
        let inbox = private_dir();
        let db = open_test_evidence(state.path());
        let dev = DeviceId::from_bytes([0x77; 32]);
        let (now, day) = (1_000_000, 86_400_000);
        let conn = db.conn();
        // A small step back leaves it as it is.
        enqueue_pull(conn, inbox.path(), &sample_ticket(&dev, "pull-near", now + 900_000), now + 300_000).unwrap();
        assert_eq!((publish_pending(conn, inbox.path(), now).unwrap(), expire_pending(conn, now).unwrap()), (0, 0));
        conn.execute("UPDATE agent_blackbox_pulls SET state='completed'", []).unwrap();
        for (id, next) in [("pull-day-1", "pull-now-1"), ("pull-day-2", "pull-now-2")] {
            let file = enqueue_pull(conn, inbox.path(), &sample_ticket(&dev, id, day + 900_000), day).unwrap();
            if id == "pull-day-1" {
                assert_eq!(publish_pending(conn, inbox.path(), now).unwrap(), 1);
                assert!(!file.exists(), "its ticket goes with it");
            } else {
                assert_eq!(expire_pending(conn, now).unwrap(), 1);
            }
            enqueue_pull(conn, inbox.path(), &sample_ticket(&dev, next, now + 900_000), now).unwrap();
            conn.execute("UPDATE agent_blackbox_pulls SET state='completed' WHERE pull_id=?1", [next]).unwrap();
        }

        // And no cooldown runs from it.
        let devices = BTreeMap::from([(
            dev.to_string(),
            crate::agent_decide::DeviceName {
                name: "web01".into(),
                agent_id: "002".into(),
                protected: false,
                address: Some("192.0.2.50".into()),
                role: None,
                held: None,
            },
        )]);
        let event = Map::from([
            ("event_id".into(), Value::from("evt-flow-1")),
            ("source_format".into(), Value::from(crate::flow_alerts::FORMAT)),
            ("detector_severity".into(), Value::from("high")),
            ("src_ip".into(), Value::from("192.0.2.50")),
            ("dst_ip".into(), Value::from("198.51.100.99")),
        ]);
        let config = AutoPullConfig {
            enabled: true,
            pull_inbox_dir: inbox.path().to_path_buf(),
            window_before_seconds: 600,
            window_after_seconds: 60,
            max_records: 500,
            max_bytes: 1_048_576,
            sources: vec!["net".into()],
            cooldown_seconds: 300,
            ttl_seconds: 1800,
            min_severity: "high".into(),
        };
        assert!(maybe_auto_pull(conn, &config, &devices, &event, now + 400_000).unwrap().is_some());
    }

    #[test]
    fn maybe_auto_pull_respects_opt_in_ip_match_severity_and_cooldown() {
        let state = private_dir();
        let inbox = private_dir();
        let db = open_test_evidence(state.path());
        let dev = DeviceId::from_bytes([0x44; 32]).to_string();
        let mut devices = BTreeMap::new();
        devices.insert(
            dev.clone(),
            crate::agent_decide::DeviceName {
                name: "web01".into(),
                agent_id: "002".into(),
                protected: false,
                address: Some("192.0.2.50".into()),
                role: Some("server".into()),
                held: None,
            },
        );
        let event = Map::from([
            ("event_id".into(), Value::from("evt-flow-42")),
            ("source_format".into(), Value::from(crate::flow_alerts::FORMAT)),
            ("detector_severity".into(), Value::from("high")),
            ("src_ip".into(), Value::from("192.0.2.50")),
            ("dst_ip".into(), Value::from("198.51.100.99")),
        ]);

        let disabled = AutoPullConfig {
            enabled: false,
            pull_inbox_dir: inbox.path().to_path_buf(),
            window_before_seconds: 600,
            window_after_seconds: 60,
            max_records: 500,
            max_bytes: 1_048_576,
            sources: vec!["net".into()],
            cooldown_seconds: 300,
            ttl_seconds: 1800,
            min_severity: "high".into(),
        };
        disabled.validate(Some(state.path())).unwrap();
        assert_eq!(maybe_auto_pull(db.conn(), &disabled, &devices, &event, 1_000_000).unwrap(), None);

        let enabled = AutoPullConfig { enabled: true, ..disabled };
        let mut reversed = event.clone();
        reversed.insert("src_ip".into(), Value::from("198.51.100.99"));
        reversed.insert("dst_ip".into(), Value::from("192.0.2.50"));
        let other = DeviceId::from_bytes([0x11; 32]).to_string();
        let mut peer = devices[&dev].clone();
        peer.name = "web02".into();
        peer.agent_id = "003".into();
        // One address shared by two IDs, or a different enrolled ID on each end. Neither
        // orientation may select the first ID, create the side tables, or publish a ticket.
        for address in ["192.0.2.50", "198.51.100.99"] {
            peer.address = Some(address.into());
            devices.insert(other.clone(), peer.clone());
            for alert in [&event, &reversed] {
                assert_eq!(maybe_auto_pull(db.conn(), &enabled, &devices, alert, 1_000_000).unwrap(), None);
            }
        }
        let side_tables: u32 = db.conn().query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name GLOB 'agent_blackbox_*'", [], |r| r.get(0),
        ).unwrap();
        assert_eq!(side_tables, 0);
        assert_eq!(inbox.path().read_dir().unwrap().count(), 0);

        peer.address = Some("203.0.113.17".into());
        devices.insert(other, peer);
        let pull_id = maybe_auto_pull(db.conn(), &enabled, &devices, &event, 1_000_000).unwrap().unwrap();
        assert!(inbox.path().join(format!("{dev}.json")).exists());
        // Second event inside cooldown does not queue another pull.
        assert_eq!(maybe_auto_pull(db.conn(), &enabled, &devices, &event, 1_010_000).unwrap(), None);
        // Same case_id after cooldown does not duplicate pull_id.
        assert_eq!(maybe_auto_pull(db.conn(), &enabled, &devices, &event, 1_500_000).unwrap(), None);
        // Different event_id after cooldown enqueues a fresh pull.
        let mut next = reversed;
        next.insert("event_id".into(), Value::from("evt-flow-43"));
        // H5: one live pull per sensor. While the first is pending the next case waits.
        assert_eq!(maybe_auto_pull(db.conn(), &enabled, &devices, &next, 1_500_000).unwrap(), None);
        db.conn()
            .execute("UPDATE agent_blackbox_pulls SET state='completed' WHERE pull_id=?1", [&pull_id])
            .unwrap();
        let next_id = maybe_auto_pull(db.conn(), &enabled, &devices, &next, 1_500_000).unwrap().unwrap();
        assert_ne!(next_id, pull_id);
        db.conn()
            .execute("UPDATE agent_blackbox_pulls SET state='completed' WHERE pull_id=?1", [&next_id])
            .unwrap();
        next.insert("event_id".into(), Value::from("evt-flow-44"));
        next.insert("src_ip".into(), Value::from("192.0.2.50"));
        assert!(maybe_auto_pull(db.conn(), &enabled, &devices, &next, 2_000_000).unwrap().is_some(), "same device at both ends");
    }
}
