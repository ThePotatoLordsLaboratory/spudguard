//! The quarantine ledger (`quarantine-actions.sqlite`) and the owner-only configuration files the
//! quarantine engine reads.
//!
//! Every lease, every state change and every repair session is written together with one row of
//! a hash-chained audit log (`quarantine_audit`), in the same transaction: a row's hash is
//! `operator_audit_hash({seq, at, actor, event_kind, lease_id, detail_json}, previous)`, the
//! first row's previous hash is the zero hash, and [`QuarantineStore::verify_audit_chain`]
//! recomputes the whole chain. The database and every configuration file are `0600` in an
//! owner-only directory; a configuration file that is missing reads as its safe default (empty
//! network hosts, an EMPTY allowlist, the built-in playbooks, `Trial`), and one that is present
//! but unreadable, too large or invalid is an error: nothing is acted on from it.

use serde::{Deserialize, Serialize};
use serde_json::json;
use spud_proto::digest::operator_audit_hash;
use spud_proto::{Sha256Hex, Value};
use spud_response::action_playbooks::{ActionPlaybook, builtin_action_playbooks};
use spud_response::allowlist::{HostActionAllowlist, SiteOperatingMode};
use spud_response::network_host::NetworkHostsConfig;
use spud_store::fs::{ModeRule, ensure_private_dir, read_private_file_bounded, write_private_file_atomic};
use spud_store::rusqlite::{self, OptionalExtension, params};
use spud_store::{Db, DbPath, OpenOptions, StoreError, open_rw};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The ledger's file name in the manager's state directory.
pub const QUARANTINE_DB_FILE: &str = "quarantine-actions.sqlite";
/// The network hosts (`spudguard.network-hosts.v1`).
pub const NETWORK_HOSTS_FILE: &str = "network-hosts.json";
/// The host action allowlist (`spudguard.action-allowlist.v1`).
pub const ACTION_ALLOWLIST_FILE: &str = "action-allowlist.json";
/// The action playbooks (`spudguard.action-playbooks.v1`, a JSON array).
pub const ACTION_PLAYBOOKS_FILE: &str = "action-playbooks.json";
/// The site's operating mode.
pub const OPERATING_MODE_FILE: &str = "operating-mode.json";
/// Schema tag of [`OPERATING_MODE_FILE`].
pub const OPERATING_MODE_SCHEMA: &str = "spudguard.operating-mode.v1";
/// Largest configuration file read.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Largest ledger.
const MAX_DB_BYTES: u64 = 256 * 1024 * 1024;
/// Most rows a listing returns.
const MAX_LIST: u32 = 500;
/// Longest stored free text (reasons, errors).
const MAX_TEXT_CHARS: usize = 512;
/// Most playbooks one file may hold.
const MAX_PLAYBOOKS: usize = 64;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS quarantine_leases (
    lease_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    network_host_id TEXT NOT NULL,
    provider_kind TEXT NOT NULL,
    playbook_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('learning_dry_run','live')),
    state TEXT NOT NULL CHECK (state IN ('dry_run','quarantined','repairing','awaiting_release','pending_release','pending_reconciliation','released','expired','emergency_released','failed')),
    target_ip TEXT,
    target_mac TEXT,
    proxmox_vmid INTEGER,
    provider_ref TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    released_at INTEGER,
    release_actor TEXT,
    release_reason TEXT,
    reason_code TEXT NOT NULL,
    require_owner_release INTEGER NOT NULL,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS repair_sessions (
    session_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    provider_label TEXT NOT NULL,
    status TEXT NOT NULL,
    stop_code TEXT,
    summary TEXT NOT NULL,
    why TEXT NOT NULL,
    recommend_release INTEGER NOT NULL,
    turns_json TEXT NOT NULL,
    undo_ids_json TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS repair_sessions_lease ON repair_sessions(lease_id, finished_at);
CREATE TABLE IF NOT EXISTS quarantine_audit (
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    lease_id TEXT,
    detail_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
";

/// The lease table's indexes, made after any migration of the table.
const LEASE_INDEXES: &str = "
CREATE INDEX IF NOT EXISTS quarantine_leases_state ON quarantine_leases(state, expires_at);
CREATE INDEX IF NOT EXISTS quarantine_leases_case ON quarantine_leases(case_id, created_at);
CREATE INDEX IF NOT EXISTS quarantine_leases_host ON quarantine_leases(host_id, created_at);
";

/// At most one active lease per host, held by the database itself as well as by
/// [`QuarantineStore::insert_lease`]'s own check in the same transaction.
const ONE_ACTIVE_LEASE_INDEX: &str = "CREATE UNIQUE INDEX IF NOT EXISTS quarantine_leases_one_active \
     ON quarantine_leases(host_id) WHERE state IN ('quarantined','repairing','awaiting_release','pending_release','pending_reconciliation')";

/// The states in which a host is (or may still be) cut off, as SQL.
const ACTIVE_STATES_SQL: &str = "('quarantined','repairing','awaiting_release','pending_release','pending_reconciliation')";

/// Rebuild a ledger made before `pending_release` / `pending_reconciliation` existed (its CHECK
/// constraint would refuse them). Rows are copied as they are, in one transaction.
const MIGRATE_LEASES_V2: &str = "
ALTER TABLE quarantine_leases RENAME TO quarantine_leases_v1;
CREATE TABLE quarantine_leases (
    lease_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    network_host_id TEXT NOT NULL,
    provider_kind TEXT NOT NULL,
    playbook_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('learning_dry_run','live')),
    state TEXT NOT NULL CHECK (state IN ('dry_run','quarantined','repairing','awaiting_release','pending_release','pending_reconciliation','released','expired','emergency_released','failed')),
    target_ip TEXT,
    target_mac TEXT,
    proxmox_vmid INTEGER,
    provider_ref TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    released_at INTEGER,
    release_actor TEXT,
    release_reason TEXT,
    reason_code TEXT NOT NULL,
    require_owner_release INTEGER NOT NULL,
    last_error TEXT
);
INSERT INTO quarantine_leases SELECT * FROM quarantine_leases_v1;
DROP TABLE quarantine_leases_v1;
";

/// How a lease came about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseMode {
    /// `Learning`: recorded as "would act", nothing changed anywhere.
    LearningDryRun,
    /// `Live`: a network host was asked to quarantine.
    Live,
}

impl LeaseMode {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            LeaseMode::LearningDryRun => "learning_dry_run",
            LeaseMode::Live => "live",
        }
    }

    /// Parse a [`code`](Self::code).
    pub fn parse(code: &str) -> Option<LeaseMode> {
        [LeaseMode::LearningDryRun, LeaseMode::Live].into_iter().find(|m| m.code() == code)
    }
}

/// Where a lease is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    /// A `Learning` simulation; never acted.
    DryRun,
    /// Quarantined on its network host.
    Quarantined,
    /// Quarantined; a Line 3 session is running.
    Repairing,
    /// Quarantined; waiting for the owner or the lease's end.
    AwaitingRelease,
    /// A release was asked for but its network host did not affirmatively confirm it: the host
    /// may still be cut off. Still active; retried, and shown to the operator with `last_error`.
    PendingRelease,
    /// The network host did not affirmatively confirm the quarantine (or a change may have
    /// been half applied): the host's state is unknown. Still active; no Line 3 runs; it is
    /// released (from its journal) by the owner, its end, or the start-up reconciliation.
    PendingReconciliation,
    /// Released by an operator.
    Released,
    /// Released when its lease ended.
    Expired,
    /// Released by the emergency stop.
    EmergencyReleased,
    /// The network host refused or failed; nothing is known to be applied.
    Failed,
}

impl LeaseState {
    /// Every state.
    pub const ALL: [LeaseState; 10] = [
        LeaseState::DryRun,
        LeaseState::Quarantined,
        LeaseState::Repairing,
        LeaseState::AwaitingRelease,
        LeaseState::PendingRelease,
        LeaseState::PendingReconciliation,
        LeaseState::Released,
        LeaseState::Expired,
        LeaseState::EmergencyReleased,
        LeaseState::Failed,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            LeaseState::DryRun => "dry_run",
            LeaseState::Quarantined => "quarantined",
            LeaseState::Repairing => "repairing",
            LeaseState::AwaitingRelease => "awaiting_release",
            LeaseState::PendingRelease => "pending_release",
            LeaseState::PendingReconciliation => "pending_reconciliation",
            LeaseState::Released => "released",
            LeaseState::Expired => "expired",
            LeaseState::EmergencyReleased => "emergency_released",
            LeaseState::Failed => "failed",
        }
    }

    /// Parse a [`code`](Self::code).
    pub fn parse(code: &str) -> Option<LeaseState> {
        LeaseState::ALL.into_iter().find(|s| s.code() == code)
    }

    /// Whether the host is (or may still be) quarantined in this state. At most one lease per
    /// host is in an active state.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            LeaseState::Quarantined
                | LeaseState::Repairing
                | LeaseState::AwaitingRelease
                | LeaseState::PendingRelease
                | LeaseState::PendingReconciliation
        )
    }

    /// Whether this state ends a lease.
    pub fn is_release(self) -> bool {
        matches!(self, LeaseState::Released | LeaseState::Expired | LeaseState::EmergencyReleased)
    }
}

/// One row of `quarantine_leases`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineLease {
    /// `[a-z0-9][a-z0-9_-]{3,63}`.
    pub lease_id: String,
    /// The case.
    pub case_id: String,
    /// The quarantined host.
    pub host_id: String,
    /// The network host that applied it.
    pub network_host_id: String,
    /// `NetworkHostKind::code()`.
    pub provider_kind: String,
    /// The playbook.
    pub playbook_id: String,
    /// How it came about.
    pub mode: LeaseMode,
    /// Where it is.
    pub state: LeaseState,
    /// The target address.
    pub target_ip: Option<String>,
    /// The target MAC.
    pub target_mac: Option<String>,
    /// The target guest.
    pub proxmox_vmid: Option<u32>,
    /// What the network host needs for an exact release (MikroTik entry id, pfSense alias id,
    /// the Proxmox backup or original NIC value…).
    pub provider_ref: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub expires_at: i64,
    /// Unix seconds.
    pub released_at: Option<i64>,
    /// Who released it.
    pub release_actor: Option<String>,
    /// Why.
    pub release_reason: Option<String>,
    /// Stable reason code.
    pub reason_code: String,
    /// Waits for the owner rather than ending with its lease.
    pub require_owner_release: bool,
    /// The last failure, if any.
    pub last_error: Option<String>,
}

/// One row of `repair_sessions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairSessionRecord {
    /// The session.
    pub session_id: String,
    /// Its lease.
    pub lease_id: String,
    /// The case.
    pub case_id: String,
    /// The host.
    pub host_id: String,
    /// Which line 3 advised.
    pub provider_label: String,
    /// `RepairOutcomeStatus::code()`.
    pub status: String,
    /// Why the session stopped.
    pub stop_code: Option<String>,
    /// Line 3's summary.
    pub summary: String,
    /// Line 3's reason.
    pub why: String,
    /// Whether a release was recommended (advice only).
    pub recommend_release: bool,
    /// The turns, as JSON.
    pub turns_json: String,
    /// Undo handles, as a JSON array.
    pub undo_ids_json: String,
    /// Unix seconds.
    pub started_at: i64,
    /// Unix seconds.
    pub finished_at: i64,
}

impl RepairSessionRecord {
    /// The undo handles.
    pub fn undo_ids(&self) -> Vec<String> {
        serde_json::from_str(&self.undo_ids_json).unwrap_or_default()
    }
}

/// One row of `quarantine_audit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRow {
    /// Position in the chain, from 1.
    pub seq: i64,
    /// Unix seconds.
    pub at: i64,
    /// Who.
    pub actor: String,
    /// What.
    pub event_kind: String,
    /// The lease, if any.
    pub lease_id: Option<String>,
    /// Detail, canonical-enough JSON text.
    pub detail_json: String,
    /// The previous row's hash.
    pub prev_hash: String,
    /// This row's hash.
    pub row_hash: String,
}

fn store_err(e: StoreError) -> String {
    format!("quarantine_store_{}", e.code())
}

fn sql_err(_: rusqlite::Error) -> String {
    "quarantine_store_sql".to_owned()
}

/// Bounded single-line text for a stored reason or error.
pub(crate) fn bounded_text(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(MAX_TEXT_CHARS).collect()
}

/// The ledger.
pub struct QuarantineStore {
    db: Mutex<Db>,
    state_dir: PathBuf,
}

impl std::fmt::Debug for QuarantineStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineStore").field("state_dir", &self.state_dir).finish_non_exhaustive()
    }
}

const LEASE_COLUMNS: &str = "lease_id, case_id, host_id, network_host_id, provider_kind, playbook_id, mode, state, \
     target_ip, target_mac, proxmox_vmid, provider_ref, created_at, expires_at, released_at, release_actor, \
     release_reason, reason_code, require_owner_release, last_error";

const SESSION_COLUMNS: &str = "session_id, lease_id, case_id, host_id, provider_label, status, stop_code, summary, \
     why, recommend_release, turns_json, undo_ids_json, started_at, finished_at";

fn lease_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineLease> {
    let mode: String = row.get(6)?;
    let state: String = row.get(7)?;
    let bad = |i: usize| rusqlite::Error::InvalidColumnType(i, "code".to_owned(), rusqlite::types::Type::Text);
    Ok(QuarantineLease {
        lease_id: row.get(0)?,
        case_id: row.get(1)?,
        host_id: row.get(2)?,
        network_host_id: row.get(3)?,
        provider_kind: row.get(4)?,
        playbook_id: row.get(5)?,
        mode: LeaseMode::parse(&mode).ok_or_else(|| bad(6))?,
        state: LeaseState::parse(&state).ok_or_else(|| bad(7))?,
        target_ip: row.get(8)?,
        target_mac: row.get(9)?,
        proxmox_vmid: row.get(10)?,
        provider_ref: row.get(11)?,
        created_at: row.get(12)?,
        expires_at: row.get(13)?,
        released_at: row.get(14)?,
        release_actor: row.get(15)?,
        release_reason: row.get(16)?,
        reason_code: row.get(17)?,
        require_owner_release: row.get::<_, i64>(18)? != 0,
        last_error: row.get(19)?,
    })
}

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepairSessionRecord> {
    Ok(RepairSessionRecord {
        session_id: row.get(0)?,
        lease_id: row.get(1)?,
        case_id: row.get(2)?,
        host_id: row.get(3)?,
        provider_label: row.get(4)?,
        status: row.get(5)?,
        stop_code: row.get(6)?,
        summary: row.get(7)?,
        why: row.get(8)?,
        recommend_release: row.get::<_, i64>(9)? != 0,
        turns_json: row.get(10)?,
        undo_ids_json: row.get(11)?,
        started_at: row.get(12)?,
        finished_at: row.get(13)?,
    })
}

/// The body each audit row's hash covers.
fn audit_body(seq: i64, at: i64, actor: &str, event_kind: &str, lease_id: Option<&str>, detail_json: &str) -> Value {
    let mut map = spud_proto::Map::new();
    map.insert("seq".to_owned(), Value::from(seq));
    map.insert("at".to_owned(), Value::from(at));
    map.insert("actor".to_owned(), Value::from(actor));
    map.insert("event_kind".to_owned(), Value::from(event_kind));
    map.insert("lease_id".to_owned(), lease_id.map_or(Value::Null, Value::from));
    map.insert("detail_json".to_owned(), Value::from(detail_json));
    Value::Object(map)
}

/// Append one audit row inside `tx`.
fn append_audit_tx(
    tx: &rusqlite::Transaction<'_>,
    at: i64,
    actor: &str,
    event_kind: &str,
    lease_id: Option<&str>,
    detail: &serde_json::Value,
) -> Result<i64, String> {
    let last: Option<(i64, String)> = tx
        .query_row("SELECT seq, row_hash FROM quarantine_audit ORDER BY seq DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(sql_err)?;
    let (seq, prev) = match last {
        Some((seq, hash)) => {
            (seq.checked_add(1).ok_or("audit_seq_overflow")?, Sha256Hex::parse(&hash).map_err(|_| "audit_hash_invalid")?)
        }
        None => (1, Sha256Hex::zero()),
    };
    let actor = bounded_text(actor);
    let detail_json = serde_json::to_string(detail).map_err(|_| "audit_detail_invalid")?;
    let hash = operator_audit_hash(&audit_body(seq, at, &actor, event_kind, lease_id, &detail_json), &prev);
    tx.execute(
        "INSERT INTO quarantine_audit(seq, at, actor, event_kind, lease_id, detail_json, prev_hash, row_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![seq, at, actor, event_kind, lease_id, detail_json, prev.as_str(), hash.as_str()],
    )
    .map_err(sql_err)?;
    Ok(seq)
}

fn insert_lease_tx(tx: &rusqlite::Transaction<'_>, l: &QuarantineLease) -> Result<(), String> {
    if l.state.is_active() {
        let held: Option<String> = tx
            .query_row(
                &format!("SELECT lease_id FROM quarantine_leases WHERE host_id=?1 AND state IN {ACTIVE_STATES_SQL} LIMIT 1"),
                [&l.host_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        if held.is_some() {
            return Err("host_already_quarantined".to_owned());
        }
    }
    tx.execute(
        &format!("INSERT INTO quarantine_leases({LEASE_COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)"),
        params![
            l.lease_id,
            l.case_id,
            l.host_id,
            l.network_host_id,
            l.provider_kind,
            l.playbook_id,
            l.mode.code(),
            l.state.code(),
            l.target_ip,
            l.target_mac,
            l.proxmox_vmid,
            l.provider_ref,
            l.created_at,
            l.expires_at,
            l.released_at,
            l.release_actor,
            l.release_reason,
            l.reason_code,
            i64::from(l.require_owner_release),
            l.last_error,
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            "lease_exists".to_owned()
        }
        other => sql_err(other),
    })?;
    Ok(())
}

fn lease_detail(l: &QuarantineLease) -> serde_json::Value {
    json!({
        "case_id": l.case_id,
        "host_id": l.host_id,
        "network_host_id": l.network_host_id,
        "provider_kind": l.provider_kind,
        "playbook_id": l.playbook_id,
        "mode": l.mode.code(),
        "state": l.state.code(),
        "target_ip": l.target_ip,
        "target_mac": l.target_mac,
        "proxmox_vmid": l.proxmox_vmid,
        "expires_at": l.expires_at,
        "reason_code": l.reason_code,
        "require_owner_release": l.require_owner_release,
    })
}

/// What [`QuarantineStore::update_lease_state`] changes beside the state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseUpdate {
    /// Release reason (kept for a release state).
    pub reason: Option<String>,
    /// Failure text.
    pub last_error: Option<String>,
    /// A new provider reference.
    pub provider_ref: Option<String>,
}

impl QuarantineStore {
    /// Open (creating) `quarantine-actions.sqlite` in an owner-only `state_dir`.
    pub fn open(state_dir: &Path) -> Result<Self, String> {
        ensure_private_dir(state_dir).map_err(store_err)?;
        let mut opts = OpenOptions::rust_owned();
        opts.max_bytes = Some(MAX_DB_BYTES);
        let path = DbPath::new(state_dir.join(QUARANTINE_DB_FILE)).map_err(store_err)?;
        let mut db = open_rw(&path, &opts).map_err(store_err)?;
        db.execute_batch(SCHEMA).map_err(sql_err)?;
        Self::migrate(&mut db)?;
        db.execute_batch(LEASE_INDEXES).map_err(sql_err)?;
        // A ledger that already holds two active leases of one host (made before this rule)
        // cannot take the index; `insert_lease` still refuses any new one in its transaction,
        // and the start-up reconciliation lists them for the owner.
        let _ = db.execute_batch(ONE_ACTIVE_LEASE_INDEX);
        Ok(QuarantineStore { db: Mutex::new(db), state_dir: state_dir.to_owned() })
    }

    /// Bring an older ledger's lease table up to the current states, in one transaction.
    fn migrate(db: &mut Db) -> Result<(), String> {
        let sql: Option<String> = db
            .query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name='quarantine_leases'", [], |r| r.get(0))
            .optional()
            .map_err(sql_err)?;
        if sql.as_deref().is_none_or(|s| s.contains("pending_reconciliation")) {
            return Ok(());
        }
        let tx = db.immediate().map_err(store_err)?;
        tx.execute_batch(MIGRATE_LEASES_V2).map_err(sql_err)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        append_audit_tx(&tx, now, "spudguard-quarantine", "ledger_migrated", None, &json!({"to": "lease_states_v2"}))?;
        tx.commit().map_err(sql_err)
    }

    /// The state directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn lock(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record a `Learning` simulation (state `dry_run`) and its audit row.
    pub fn record_dry_run(&self, lease: &QuarantineLease, actor: &str, now: i64) -> Result<(), String> {
        if lease.state != LeaseState::DryRun || lease.mode != LeaseMode::LearningDryRun {
            return Err("dry_run_lease_invalid".to_owned());
        }
        self.insert_lease_with(lease, actor, "dry_run_would_act", now)
    }

    /// Record a new live lease and its audit row.
    pub fn insert_lease(&self, lease: &QuarantineLease, actor: &str, now: i64) -> Result<(), String> {
        if lease.mode != LeaseMode::Live || lease.state == LeaseState::DryRun {
            return Err("live_lease_invalid".to_owned());
        }
        self.insert_lease_with(lease, actor, "lease_opened", now)
    }

    fn insert_lease_with(&self, lease: &QuarantineLease, actor: &str, kind: &str, now: i64) -> Result<(), String> {
        let mut db = self.lock();
        let tx = db.immediate().map_err(store_err)?;
        insert_lease_tx(&tx, lease)?;
        append_audit_tx(&tx, now, actor, kind, Some(&lease.lease_id), &lease_detail(lease))?;
        tx.commit().map_err(sql_err)
    }

    /// Move a lease to `state`, with its audit row. A release state also records when, who and
    /// why. A lease that already ended cannot change again.
    pub fn update_lease_state(
        &self,
        lease_id: &str,
        state: LeaseState,
        actor: &str,
        update: &LeaseUpdate,
        now: i64,
    ) -> Result<QuarantineLease, String> {
        self.update_lease_state_inner(lease_id, None, state, actor, update, now)
    }

    /// Atomically move a lease to `state` ONLY if its current state equals `expected`.
    /// Prevents timeout cleanup from promoting an unconfirmed (`Quarantined`/`PendingReconciliation`)
    /// lease that never actually entered `Repairing`.
    pub fn update_lease_state_if(
        &self,
        lease_id: &str,
        expected: LeaseState,
        state: LeaseState,
        actor: &str,
        update: &LeaseUpdate,
        now: i64,
    ) -> Result<QuarantineLease, String> {
        self.update_lease_state_inner(lease_id, Some(expected), state, actor, update, now)
    }

    fn update_lease_state_inner(
        &self,
        lease_id: &str,
        expected: Option<LeaseState>,
        state: LeaseState,
        actor: &str,
        update: &LeaseUpdate,
        now: i64,
    ) -> Result<QuarantineLease, String> {
        let mut db = self.lock();
        let tx = db.immediate().map_err(store_err)?;
        let current = tx
            .query_row(&format!("SELECT {LEASE_COLUMNS} FROM quarantine_leases WHERE lease_id=?1"), [lease_id], lease_from_row)
            .optional()
            .map_err(sql_err)?
            .ok_or_else(|| "lease_unknown".to_owned())?;
        if expected.is_some_and(|want| current.state != want) {
            return Err("lease_state_mismatch".to_owned());
        }
        if current.state.is_release() || current.state == LeaseState::DryRun && state != LeaseState::Released {
            return Err("lease_already_ended".to_owned());
        }
        let reason = update.reason.as_deref().map(bounded_text);
        let error = update.last_error.as_deref().map(bounded_text);
        let releasing = state.is_release();
        tx.execute(
            "UPDATE quarantine_leases SET state=?2, \
             released_at=CASE WHEN ?3 THEN ?4 ELSE released_at END, \
             release_actor=CASE WHEN ?3 THEN ?5 ELSE release_actor END, \
             release_reason=CASE WHEN ?3 THEN ?6 ELSE release_reason END, \
             last_error=COALESCE(?7, last_error), \
             provider_ref=COALESCE(?8, provider_ref) WHERE lease_id=?1",
            params![lease_id, state.code(), releasing, now, bounded_text(actor), reason, error, update.provider_ref],
        )
        .map_err(sql_err)?;
        let detail = json!({
            "from": current.state.code(),
            "to": state.code(),
            "reason": reason,
            "last_error": error,
            "provider_ref_set": update.provider_ref.is_some(),
        });
        append_audit_tx(&tx, now, actor, "lease_state", Some(lease_id), &detail)?;
        let updated = tx
            .query_row(&format!("SELECT {LEASE_COLUMNS} FROM quarantine_leases WHERE lease_id=?1"), [lease_id], lease_from_row)
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(updated)
    }

    /// Journal what a network host needs for an exact release (its validated pre-quarantine
    /// state), with its audit row, before the network host is changed.
    pub fn journal_provider_state(&self, lease_id: &str, actor: &str, provider_ref: &str, now: i64) -> Result<(), String> {
        let mut db = self.lock();
        let tx = db.immediate().map_err(store_err)?;
        let n = tx
            .execute("UPDATE quarantine_leases SET provider_ref=?2 WHERE lease_id=?1", params![lease_id, provider_ref])
            .map_err(sql_err)?;
        if n == 0 {
            return Err("lease_unknown".to_owned());
        }
        let digest = spud_proto::digest::sha256_hex(provider_ref.as_bytes());
        append_audit_tx(&tx, now, actor, "provider_state_journaled", Some(lease_id), &json!({ "provider_ref_sha256": digest.as_str() }))?;
        tx.commit().map_err(sql_err)
    }

    /// Record a failure on a lease without changing its state (a release to retry later).
    pub fn note_lease_error(&self, lease_id: &str, actor: &str, error: &str, now: i64) -> Result<(), String> {
        let mut db = self.lock();
        let tx = db.immediate().map_err(store_err)?;
        let error = bounded_text(error);
        let n = tx
            .execute("UPDATE quarantine_leases SET last_error=?2 WHERE lease_id=?1", params![lease_id, error])
            .map_err(sql_err)?;
        if n == 0 {
            return Err("lease_unknown".to_owned());
        }
        append_audit_tx(&tx, now, actor, "lease_error", Some(lease_id), &json!({ "last_error": error }))?;
        tx.commit().map_err(sql_err)
    }

    fn leases(&self, sql_where: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<QuarantineLease>, String> {
        let db = self.lock();
        let mut stmt = db.prepare(&format!("SELECT {LEASE_COLUMNS} FROM quarantine_leases {sql_where}")).map_err(sql_err)?;
        let rows = stmt.query_map(args, lease_from_row).map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// Every lease whose host is (or may still be) quarantined, oldest first.
    pub fn list_active_leases(&self) -> Result<Vec<QuarantineLease>, String> {
        self.leases(
            &format!("WHERE state IN {ACTIVE_STATES_SQL} ORDER BY created_at, lease_id LIMIT ?1"),
            &[&MAX_LIST],
        )
    }

    /// Active leases to release now: those whose lease ended by `now` and that do not wait for
    /// the owner, and every `pending_release` (a release already asked for, to retry).
    pub fn list_due_leases(&self, now: i64) -> Result<Vec<QuarantineLease>, String> {
        self.leases(
            &format!(
                "WHERE state IN {ACTIVE_STATES_SQL} AND ((require_owner_release=0 AND expires_at<=?1) \
                 OR state='pending_release') ORDER BY expires_at, lease_id LIMIT ?2"
            ),
            &[&now, &MAX_LIST],
        )
    }

    /// The host's one active lease (active states only: a newer dry run never hides it).
    pub fn active_lease_for_host(&self, host_id: &str) -> Result<Option<QuarantineLease>, String> {
        Ok(self
            .leases(&format!("WHERE host_id=?1 AND state IN {ACTIVE_STATES_SQL} ORDER BY created_at DESC, rowid DESC LIMIT 1"), &[&host_id])?
            .into_iter()
            .next())
    }

    /// The host's newest `Learning` simulation.
    pub fn latest_dry_run_for_host(&self, host_id: &str) -> Result<Option<QuarantineLease>, String> {
        Ok(self
            .leases("WHERE host_id=?1 AND state='dry_run' ORDER BY created_at DESC, rowid DESC LIMIT 1", &[&host_id])?
            .into_iter()
            .next())
    }

    /// The newest leases, of any state.
    pub fn list_recent_leases(&self, limit: u32) -> Result<Vec<QuarantineLease>, String> {
        let limit = limit.min(MAX_LIST);
        self.leases("ORDER BY created_at DESC, rowid DESC LIMIT ?1", &[&limit])
    }

    /// One lease.
    pub fn get_lease(&self, lease_id: &str) -> Result<Option<QuarantineLease>, String> {
        Ok(self.leases("WHERE lease_id=?1", &[&lease_id])?.into_iter().next())
    }

    /// The newest lease of a case.
    pub fn latest_lease_for_case(&self, case_id: &str) -> Result<Option<QuarantineLease>, String> {
        Ok(self.leases("WHERE case_id=?1 ORDER BY created_at DESC, rowid DESC LIMIT 1", &[&case_id])?.into_iter().next())
    }

    /// The newest lease of a host, of any state (history: a dry run included). Never use it
    /// to decide whether a host is quarantined: that is [`Self::active_lease_for_host`].
    pub fn latest_lease_for_host(&self, host_id: &str) -> Result<Option<QuarantineLease>, String> {
        Ok(self.leases("WHERE host_id=?1 ORDER BY created_at DESC, rowid DESC LIMIT 1", &[&host_id])?.into_iter().next())
    }

    /// When live quarantines were opened since `since` (for the circuit breaker, which so
    /// survives a restart). Failed attempts count too: each was an attempt to cut a host off.
    pub fn live_opens_since(&self, since: i64) -> Result<Vec<i64>, String> {
        let db = self.lock();
        let mut stmt = db
            .prepare("SELECT created_at FROM quarantine_leases WHERE mode='live' AND created_at>?1 ORDER BY created_at")
            .map_err(sql_err)?;
        let rows = stmt.query_map([since], |r| r.get::<_, i64>(0)).map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// Save a repair session transcript, with its audit row.
    pub fn save_repair_session(&self, s: &RepairSessionRecord, now: i64) -> Result<(), String> {
        let mut db = self.lock();
        let tx = db.immediate().map_err(store_err)?;
        tx.execute(
            &format!("INSERT OR REPLACE INTO repair_sessions({SESSION_COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"),
            params![
                s.session_id,
                s.lease_id,
                s.case_id,
                s.host_id,
                s.provider_label,
                s.status,
                s.stop_code,
                s.summary,
                s.why,
                i64::from(s.recommend_release),
                s.turns_json,
                s.undo_ids_json,
                s.started_at,
                s.finished_at,
            ],
        )
        .map_err(sql_err)?;
        let detail = json!({
            "session_id": s.session_id,
            "provider_label": s.provider_label,
            "status": s.status,
            "stop_code": s.stop_code,
            "recommend_release": s.recommend_release,
            "undo_ids": s.undo_ids(),
        });
        append_audit_tx(&tx, now, "line3", "repair_session", Some(&s.lease_id), &detail)?;
        tx.commit().map_err(sql_err)
    }

    /// The newest repair session of a lease.
    pub fn get_repair_session_for_lease(&self, lease_id: &str) -> Result<Option<RepairSessionRecord>, String> {
        let db = self.lock();
        db.query_row(
            &format!("SELECT {SESSION_COLUMNS} FROM repair_sessions WHERE lease_id=?1 ORDER BY finished_at DESC, rowid DESC LIMIT 1"),
            [lease_id],
            session_from_row,
        )
        .optional()
        .map_err(sql_err)
    }

    /// The newest repair sessions.
    pub fn list_recent_repair_sessions(&self, limit: u32) -> Result<Vec<RepairSessionRecord>, String> {
        let db = self.lock();
        let mut stmt = db
            .prepare(&format!("SELECT {SESSION_COLUMNS} FROM repair_sessions ORDER BY finished_at DESC, rowid DESC LIMIT ?1"))
            .map_err(sql_err)?;
        let rows = stmt.query_map([limit.min(MAX_LIST)], session_from_row).map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// Append one audit row on its own (emergency stop, resume, undo…).
    pub fn append_audit(
        &self,
        at: i64,
        actor: &str,
        event_kind: &str,
        lease_id: Option<&str>,
        detail: &serde_json::Value,
    ) -> Result<i64, String> {
        let mut db = self.lock();
        let tx = db.immediate().map_err(store_err)?;
        let seq = append_audit_tx(&tx, at, actor, event_kind, lease_id, detail)?;
        tx.commit().map_err(sql_err)?;
        Ok(seq)
    }

    /// The newest audit rows.
    pub fn list_recent_audit(&self, limit: u32) -> Result<Vec<AuditRow>, String> {
        let db = self.lock();
        let mut stmt = db
            .prepare(
                "SELECT seq, at, actor, event_kind, lease_id, detail_json, prev_hash, row_hash FROM quarantine_audit \
                 ORDER BY seq DESC LIMIT ?1",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([limit.min(MAX_LIST)], |r| {
                Ok(AuditRow {
                    seq: r.get(0)?,
                    at: r.get(1)?,
                    actor: r.get(2)?,
                    event_kind: r.get(3)?,
                    lease_id: r.get(4)?,
                    detail_json: r.get(5)?,
                    prev_hash: r.get(6)?,
                    row_hash: r.get(7)?,
                })
            })
            .map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// Recompute the whole audit chain. Returns the number of rows, or the first broken `seq`.
    pub fn verify_audit_chain(&self) -> Result<u64, String> {
        let db = self.lock();
        let mut stmt = db
            .prepare(
                "SELECT seq, at, actor, event_kind, lease_id, detail_json, prev_hash, row_hash FROM quarantine_audit ORDER BY seq",
            )
            .map_err(sql_err)?;
        let mut rows = stmt.query([]).map_err(sql_err)?;
        let mut previous = Sha256Hex::zero();
        let mut expected_seq: i64 = 1;
        let mut count: u64 = 0;
        while let Some(row) = rows.next().map_err(sql_err)? {
            let seq: i64 = row.get(0).map_err(sql_err)?;
            let at: i64 = row.get(1).map_err(sql_err)?;
            let actor: String = row.get(2).map_err(sql_err)?;
            let kind: String = row.get(3).map_err(sql_err)?;
            let lease_id: Option<String> = row.get(4).map_err(sql_err)?;
            let detail: String = row.get(5).map_err(sql_err)?;
            let prev: String = row.get(6).map_err(sql_err)?;
            let hash: String = row.get(7).map_err(sql_err)?;
            if seq != expected_seq || prev != previous.as_str() {
                return Err(format!("audit_chain_broken_at_{seq}"));
            }
            let want = operator_audit_hash(&audit_body(seq, at, &actor, &kind, lease_id.as_deref(), &detail), &previous);
            if want.as_str() != hash {
                return Err(format!("audit_chain_broken_at_{seq}"));
            }
            previous = want;
            expected_seq = expected_seq.saturating_add(1);
            count = count.saturating_add(1);
        }
        Ok(count)
    }
}

// ---------------------------------------------------------------------------------------------
// Owner-only configuration files.
// ---------------------------------------------------------------------------------------------

/// The operating-mode file's content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatingModeFile {
    /// [`OPERATING_MODE_SCHEMA`].
    pub schema: String,
    /// The mode.
    pub mode: SiteOperatingMode,
}

fn read_config<T: for<'de> Deserialize<'de>>(dir: &Path, name: &str) -> Result<Option<T>, String> {
    let path = dir.join(name);
    match read_private_file_bounded(&path, MAX_CONFIG_BYTES, ModeRule::OwnerOnly) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|_| format!("{name}: config_invalid_json")),
        Err(StoreError::Missing) => Ok(None),
        Err(e) => Err(format!("{name}: {}", store_err(e))),
    }
}

fn write_config<T: Serialize>(dir: &Path, name: &str, value: &T) -> Result<(), String> {
    ensure_private_dir(dir).map_err(store_err)?;
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|_| format!("{name}: config_serialize"))?;
    bytes.push(b'\n');
    write_private_file_atomic(&dir.join(name), &bytes).map_err(|e| format!("{name}: {}", store_err(e)))
}

/// The network hosts; empty when the file is missing.
pub fn load_network_hosts(dir: &Path) -> Result<NetworkHostsConfig, String> {
    let cfg: NetworkHostsConfig = read_config(dir, NETWORK_HOSTS_FILE)?.unwrap_or_default();
    cfg.validate().map_err(|e| format!("{NETWORK_HOSTS_FILE}: {e}"))?;
    Ok(cfg)
}

/// Validate and save the network hosts.
pub fn save_network_hosts(dir: &Path, cfg: &NetworkHostsConfig) -> Result<(), String> {
    cfg.validate().map_err(|e| format!("{NETWORK_HOSTS_FILE}: {e}"))?;
    write_config(dir, NETWORK_HOSTS_FILE, cfg)
}

/// The host action allowlist; EMPTY when the file is missing.
pub fn load_action_allowlist(dir: &Path) -> Result<HostActionAllowlist, String> {
    let cfg: HostActionAllowlist = read_config(dir, ACTION_ALLOWLIST_FILE)?.unwrap_or_default();
    cfg.validate().map_err(|e| format!("{ACTION_ALLOWLIST_FILE}: {e}"))?;
    Ok(cfg)
}

/// Validate and save the allowlist.
pub fn save_action_allowlist(dir: &Path, cfg: &HostActionAllowlist) -> Result<(), String> {
    cfg.validate().map_err(|e| format!("{ACTION_ALLOWLIST_FILE}: {e}"))?;
    write_config(dir, ACTION_ALLOWLIST_FILE, cfg)
}

fn validate_playbooks(list: &[ActionPlaybook]) -> Result<(), String> {
    if list.len() > MAX_PLAYBOOKS {
        return Err(format!("{ACTION_PLAYBOOKS_FILE}: too_many_playbooks"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in list {
        p.validate().map_err(|e| format!("{ACTION_PLAYBOOKS_FILE}: {}: {e}", p.id))?;
        if !seen.insert(p.id.as_str()) {
            return Err(format!("{ACTION_PLAYBOOKS_FILE}: duplicate_playbook_id"));
        }
    }
    Ok(())
}

/// The playbooks; seeded with (and saved as) the built-in four when the file is missing.
pub fn load_action_playbooks(dir: &Path) -> Result<Vec<ActionPlaybook>, String> {
    match read_config::<Vec<ActionPlaybook>>(dir, ACTION_PLAYBOOKS_FILE)? {
        Some(list) => {
            validate_playbooks(&list)?;
            Ok(list)
        }
        None => {
            let list = builtin_action_playbooks();
            write_config(dir, ACTION_PLAYBOOKS_FILE, &list)?;
            Ok(list)
        }
    }
}

/// Validate and save the playbooks.
pub fn save_action_playbooks(dir: &Path, list: &[ActionPlaybook]) -> Result<(), String> {
    validate_playbooks(list)?;
    write_config(dir, ACTION_PLAYBOOKS_FILE, &list)
}

/// The operating mode; `Trial` when the file is missing.
pub fn load_operating_mode(dir: &Path) -> Result<SiteOperatingMode, String> {
    match read_config::<OperatingModeFile>(dir, OPERATING_MODE_FILE)? {
        Some(f) if f.schema == OPERATING_MODE_SCHEMA => Ok(f.mode),
        Some(_) => Err(format!("{OPERATING_MODE_FILE}: schema_invalid")),
        None => Ok(SiteOperatingMode::Trial),
    }
}

/// Save the operating mode.
pub fn save_operating_mode(dir: &Path, mode: SiteOperatingMode) -> Result<(), String> {
    write_config(dir, OPERATING_MODE_FILE, &OperatingModeFile { schema: OPERATING_MODE_SCHEMA.to_owned(), mode })
}
