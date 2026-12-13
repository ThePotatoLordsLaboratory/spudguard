//! The durable side: waiting requests, the ledger of automatic outcomes, each class's mode and
//! the events that decide promotion and fall-back. Feature `desk` (the manager side).
//!
//! The tables live in their own database file, created and migrated with [`prepare_file`]
//! (spud-store's forward-only migrations), then either opened directly (`Loc::Main`) or
//! attached to the caller's connection under [`ALIAS`] (`Loc::Attached`, DELETE journal on
//! both files so one transaction covers both), exactly as the cases ledger does.
//!
//! Every write takes a connection inside a transaction the caller already holds and refuses
//! one in autocommit mode. Nothing here commits. On any error the caller rolls back.
//!
//! The protocol for one decision, in the manager:
//! 1. `d = decide(...)` with fresh facts (and, for a waiting request, its `created_at` and the
//!    owner's answer).
//! 2. For "act now", build the standing authorisation from the plan, with
//!    [`record_digest`] as its `record_digest`, and sign it.
//! 3. In one transaction: [`begin`] (a new decision) or [`advance`] (a waiting request), with
//!    the [`Dispatch`] for "act now". Commit.
//! 4. Only after the commit, send the standing authorisation. Then record the executor's answer
//!    with [`record_executor_answer`] in its own transaction.
//! 5. At start-up, before anything else: [`recover_after_restart`].
//!
//! Once a day the caller may [`prune`]: it removes only rows no promotion count and no open
//! request still needs. [`progress`] reads one class's standing for the health record.

use super::decide::{Decision, LiveAction, Plan, Record, ShadowAction};
use super::policy::{ClassBoard, ClassEvidence, ClassMode, DAY_SECS, ModeChange, Policy, evaluate_mode};
use super::wait::{self, Dispatch, ExecutorAnswer, Request, Step, WaitState};
use super::{ActionClass, decide::OwnerAnswer};
use crate::ResponseError;
use rusqlite::{Connection, OptionalExtension, params};
use spud_proto::types::ManifestId;
use spud_proto::{Map, Rejected, Sha256Hex, Value};
use spud_store::migrate::Migration;
use spud_store::{Create, Db, DbPath, JournalMode, OpenOptions, StoreError};

type Result<T> = std::result::Result<T, ResponseError>;

fn reject(code: &'static str) -> ResponseError {
    ResponseError::Rejected(Rejected::new(code))
}

/// Alias the file is attached under.
pub const ALIAS: &str = "actions";
/// Largest outcome body stored per row.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// Most rows any read returns.
pub const MAX_READ_ROWS: usize = 10_000;

/// Schema version 1.
pub const MIGRATION_V1: &str = "CREATE TABLE action_requests(
 request_id TEXT PRIMARY KEY,
 case_id TEXT NOT NULL,
 class TEXT NOT NULL CHECK(class IN ('block_address','restrict_guest','isolate_guest','collect_evidence','exact_undo_fix')),
 target TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 wait_until INTEGER NOT NULL CHECK(wait_until >= created_at),
 owner_answer TEXT NOT NULL DEFAULT 'none' CHECK(owner_answer IN ('none','approve','deny')),
 answered_at INTEGER,
 state TEXT NOT NULL CHECK(state IN ('waiting','dispatching','acted','would_act','denied','case_changed','card','outcome_unknown','refused')),
 manifest_id TEXT UNIQUE,
 manifest_sha256 TEXT,
 not_after INTEGER,
 ends_at INTEGER,
 ended_at INTEGER,
 end_reason TEXT,
 CHECK(state <> 'dispatching' OR (manifest_id IS NOT NULL AND manifest_sha256 IS NOT NULL AND not_after IS NOT NULL AND ends_at IS NOT NULL)),
 CHECK((state IN ('waiting','dispatching')) = (ended_at IS NULL)));
CREATE UNIQUE INDEX action_requests_open_machine ON action_requests(class, target) WHERE state IN ('waiting','dispatching');
CREATE UNIQUE INDEX action_requests_open_case ON action_requests(class, case_id) WHERE state IN ('waiting','dispatching');
CREATE TABLE action_outcomes(
 seq INTEGER PRIMARY KEY,
 request_id TEXT NOT NULL,
 case_id TEXT NOT NULL,
 class TEXT NOT NULL CHECK(class IN ('block_address','restrict_guest','isolate_guest','collect_evidence','exact_undo_fix')),
 outcome TEXT NOT NULL CHECK(outcome IN ('acted','would_act')),
 decided_at INTEGER NOT NULL,
 day INTEGER NOT NULL,
 target TEXT NOT NULL,
 body TEXT NOT NULL,
 body_sha256 TEXT NOT NULL,
 manifest_id TEXT,
 undo_handle TEXT,
 ends_at INTEGER NOT NULL,
 result TEXT NOT NULL CHECK(result IN ('recorded','pending','applied','refused','unknown','undone','undo_failed')),
 result_at INTEGER,
 result_detail TEXT,
 review TEXT CHECK(review IN ('agree','disagree')),
 reviewed_at INTEGER,
 UNIQUE(request_id, outcome));
CREATE INDEX action_outcomes_caps ON action_outcomes(class, outcome, decided_at, target);
CREATE INDEX action_outcomes_case ON action_outcomes(case_id);
CREATE TABLE action_class_modes(
 class TEXT PRIMARY KEY CHECK(class IN ('block_address','restrict_guest','isolate_guest','collect_evidence','exact_undo_fix')),
 mode TEXT NOT NULL CHECK(mode IN ('shadow','live')),
 since_day INTEGER NOT NULL,
 changed_at INTEGER NOT NULL,
 reason TEXT NOT NULL);
CREATE TABLE action_class_events(
 seq INTEGER PRIMARY KEY,
 class TEXT NOT NULL CHECK(class IN ('block_address','restrict_guest','isolate_guest','collect_evidence','exact_undo_fix')),
 kind TEXT NOT NULL CHECK(kind IN ('disagreement','canary_failed','undo_failed','cap_tripped','case_reopened','drill_passed','drill_failed')),
 at INTEGER NOT NULL,
 day INTEGER NOT NULL,
 detail TEXT NOT NULL);
CREATE INDEX action_class_events_day ON action_class_events(class, day);";

/// Schema version 2: two more kinds of trouble an event may record (an action outside its
/// conditions, a ledger inconsistency). SQLite cannot change a CHECK in place, so the events
/// table is rebuilt with every row kept, in the migration's own transaction.
pub const MIGRATION_V2: &str = "CREATE TABLE action_class_events_v2(
 seq INTEGER PRIMARY KEY,
 class TEXT NOT NULL CHECK(class IN ('block_address','restrict_guest','isolate_guest','collect_evidence','exact_undo_fix')),
 kind TEXT NOT NULL CHECK(kind IN ('disagreement','canary_failed','undo_failed','cap_tripped','case_reopened','drill_passed','drill_failed','outside_conditions','ledger_inconsistent')),
 at INTEGER NOT NULL,
 day INTEGER NOT NULL,
 detail TEXT NOT NULL);
INSERT INTO action_class_events_v2(seq,class,kind,at,day,detail) SELECT seq,class,kind,at,day,detail FROM action_class_events;
DROP TABLE action_class_events;
ALTER TABLE action_class_events_v2 RENAME TO action_class_events;
CREATE INDEX action_class_events_day ON action_class_events(class, day);";

/// Schema version 3: one more kind of event, a model that proposed a different response than
/// the class being decided (`model_proposed_other`). Counted for the class; not trouble. The
/// events table is rebuilt with every row kept, in the migration's own transaction. A build
/// that only knows versions 1 and 2 refuses a file at version 3 (`actions_schema_version`), so
/// it never writes to it.
pub const MIGRATION_V3: &str = "CREATE TABLE action_class_events_v3(
 seq INTEGER PRIMARY KEY,
 class TEXT NOT NULL CHECK(class IN ('block_address','restrict_guest','isolate_guest','collect_evidence','exact_undo_fix')),
 kind TEXT NOT NULL CHECK(kind IN ('disagreement','canary_failed','undo_failed','cap_tripped','case_reopened','drill_passed','drill_failed','outside_conditions','ledger_inconsistent','model_proposed_other')),
 at INTEGER NOT NULL,
 day INTEGER NOT NULL,
 detail TEXT NOT NULL);
INSERT INTO action_class_events_v3(seq,class,kind,at,day,detail) SELECT seq,class,kind,at,day,detail FROM action_class_events;
DROP TABLE action_class_events;
ALTER TABLE action_class_events_v3 RENAME TO action_class_events;
CREATE INDEX action_class_events_day ON action_class_events(class, day);";

/// The migrations.
pub const MIGRATIONS: [Migration; 3] = [
    Migration { version: 1, name: "action_automation", sql: MIGRATION_V1 },
    Migration { version: 2, name: "action_trouble_kinds", sql: MIGRATION_V2 },
    Migration { version: 3, name: "action_model_proposed_other", sql: MIGRATION_V3 },
];

/// Where the tables are on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loc {
    /// The connection's main database is this file.
    Main,
    /// Attached as [`ALIAS`].
    Attached,
}

impl Loc {
    fn p(self) -> &'static str {
        match self {
            Loc::Main => "main.",
            Loc::Attached => "actions.",
        }
    }
}

/// Day number (UTC).
pub fn day_of(secs: i64) -> i64 {
    secs.div_euclid(DAY_SECS)
}

/// Open options: owner-only, DELETE journal, created if missing.
pub fn open_options() -> OpenOptions {
    OpenOptions { journal_mode: JournalMode::Delete, create: Create::IfMissing, ..OpenOptions::python_shared() }
}

/// Create the file if missing, apply pending migrations, write each class's starting mode if
/// absent (shadow, except evidence collection), then close it.
pub fn prepare_file(path: &DbPath, now: i64) -> Result<Vec<u32>> {
    let mut db = spud_store::open_rw(path, &open_options())?;
    #[allow(clippy::cast_precision_loss)]
    let done = spud_store::migrate::migrate(&mut db, &MIGRATIONS, now as f64)?;
    {
        let tx = db.immediate()?;
        for c in ActionClass::ALL {
            let mode = if c.rules().starts_live { "live" } else { "shadow" };
            tx.execute(
                "INSERT OR IGNORE INTO action_class_modes(class,mode,since_day,changed_at,reason) VALUES(?1,?2,?3,?4,'start')",
                params![c.code(), mode, day_of(now), now],
            )?;
        }
        tx.commit()?;
    }
    db.close()?;
    Ok(done)
}

/// Attach a prepared file to the caller's connection and check its schema.
pub fn attach(db: &mut Db, path: &DbPath) -> Result<()> {
    let opts = OpenOptions { create: Create::Never, ..open_options() };
    if let Err(e) = db.attach(path, ALIAS, &opts) {
        // An attach that failed at its journal step is still attached. (An alias already in use
        // was not attached here, so it is left alone.)
        if !matches!(e, StoreError::InvalidAlias) {
            let _ = db.detach(ALIAS);
        }
        return Err(e.into());
    }
    // A file that fails its check does not stay attached: it would be written to under the
    // ledger's name, and would refuse every later attach.
    verify(db, Loc::Attached).inspect_err(|_| {
        let _ = db.detach(ALIAS);
    })
}

/// Check that the recorded migrations are exactly this build's.
pub fn verify(conn: &Connection, loc: Loc) -> Result<()> {
    let sql = format!("SELECT version, name, sha256 FROM {}schema_version ORDER BY version", loc.p());
    let mut stmt = conn.prepare(&sql).map_err(|_| reject("actions_not_prepared"))?;
    let rows: Vec<(i64, String, String)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
    if rows.len() != MIGRATIONS.len() {
        return Err(reject("actions_schema_version"));
    }
    for (row, m) in rows.iter().zip(MIGRATIONS.iter()) {
        if row.0 != i64::from(m.version) || row.1 != m.name || row.2 != m.sha256() {
            return Err(reject("actions_schema_mismatch"));
        }
    }
    Ok(())
}

fn in_tx(conn: &Connection) -> Result<()> {
    if conn.is_autocommit() { Err(reject("actions_need_transaction")) } else { Ok(()) }
}

fn id_ok(s: &str) -> Result<()> {
    spud_proto::types::text::token(s, 128).map(|_| ()).map_err(|_| reject("actions_invalid_identifier"))
}

// ---- Bodies ----

fn action_value(a: &ShadowAction) -> Value {
    let mut m = Map::new();
    match a {
        ShadowAction::Live(LiveAction::BlockAddress { machine, address, seconds }) => {
            m.insert("kind".into(), Value::from("block_address"));
            m.insert("machine".into(), Value::from(machine.as_str()));
            m.insert("address".into(), Value::from(address.to_string()));
            m.insert("seconds".into(), Value::from(i64::from(*seconds)));
        }
        ShadowAction::Live(LiveAction::GuestLease { target, level, seconds }) => {
            m.insert("kind".into(), Value::from("guest_lease"));
            m.insert("target".into(), Value::from(target.as_str()));
            m.insert(
                "level".into(),
                Value::from(match level {
                    super::decide::LeaseLevel::Restrict => "restrict",
                    super::decide::LeaseLevel::Isolate => "isolate",
                }),
            );
            m.insert("seconds".into(), Value::from(i64::from(*seconds)));
        }
        ShadowAction::Live(LiveAction::CollectEvidence { target, probe, lease_id }) => {
            m.insert("kind".into(), Value::from("collect_evidence"));
            m.insert("target".into(), Value::from(target.as_str()));
            m.insert("probe".into(), Value::from(probe.as_str()));
            m.insert("lease_id".into(), Value::from(lease_id.as_str()));
        }
        ShadowAction::Fix { target, verb } => {
            m.insert("kind".into(), Value::from("fix"));
            m.insert("target".into(), Value::from(target.as_str()));
            m.insert("verb".into(), Value::from(verb.catalogue_verb()));
        }
    }
    Value::Object(m)
}

fn record_value(r: &Record) -> Value {
    let models = r
        .models
        .iter()
        .map(|l| {
            let mut m = Map::new();
            m.insert("model".into(), Value::from(l.model.as_str()));
            m.insert("version".into(), Value::from(l.version.as_str()));
            m.insert("role".into(), Value::from(l.role.code()));
            m.insert("says".into(), Value::from(l.says.code()));
            m.insert("confidence".into(), Value::from(l.confidence.code()));
            m.insert("proposes".into(), l.proposes.map_or(Value::Null, |c| Value::from(c.code())));
            m.insert("seen_sha256".into(), Value::from(l.seen_digest.as_str()));
            Value::Object(m)
        })
        .collect();
    let mut m = Map::new();
    m.insert("case_id".into(), Value::from(r.case_id.as_str()));
    m.insert("decided_at".into(), Value::from(r.decided_at));
    m.insert("evidence_sha256".into(), Value::from(r.evidence_digest.as_str()));
    m.insert("models".into(), Value::Array(models));
    m.insert("grounds".into(), Value::Array(r.grounds.iter().map(|g| Value::from(*g)).collect()));
    m.insert("owner".into(), Value::from(r.owner.code()));
    m.insert("asked_at".into(), r.asked_at.map_or(Value::Null, Value::from));
    Value::Object(m)
}

fn body<A>(plan: &Plan<A>, action: &ShadowAction) -> String {
    let l = plan.limits();
    let mut limits = Map::new();
    limits.insert("seconds".into(), Value::from(i64::from(l.seconds)));
    limits.insert("ends_at".into(), Value::from(l.ends_at));
    limits.insert("wait_secs".into(), Value::from(l.wait_secs));
    limits.insert("per_target_active".into(), Value::from(i64::from(l.per_target_active)));
    limits.insert("per_target_per_day".into(), Value::from(i64::from(l.per_target_per_day)));
    limits.insert("lab_per_day".into(), Value::from(i64::from(l.lab_per_day)));
    let mut m = Map::new();
    m.insert("schema".into(), Value::from("spudguard.action_outcome.v1"));
    m.insert("class".into(), Value::from(plan.class().code()));
    m.insert("mode".into(), Value::from(plan.mode().as_str()));
    m.insert("action".into(), action_value(action));
    m.insert("limits".into(), Value::Object(limits));
    m.insert("record".into(), record_value(plan.record()));
    spud_proto::canonical::to_string(&Value::Object(m))
}

/// The digest of an "act now" plan's ledger body. Put it in the standing authorisation's
/// `record_digest`, so the executor's receipt points at exactly this row.
pub fn record_digest(plan: &Plan<LiveAction>) -> Sha256Hex {
    spud_proto::digest::sha256_hex(body(plan, &ShadowAction::Live(plan.action().clone())).as_bytes())
}

fn target_of(a: &ShadowAction) -> &str {
    match a {
        ShadowAction::Live(LiveAction::BlockAddress { machine, .. }) => machine,
        ShadowAction::Live(LiveAction::GuestLease { target, .. })
        | ShadowAction::Live(LiveAction::CollectEvidence { target, .. })
        | ShadowAction::Fix { target, .. } => target,
    }
}

// ---- Requests ----

/// A new request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRequest {
    /// Id (the caller's, for example a fresh uuid).
    pub request_id: String,
    /// Case.
    pub case_id: String,
    /// Class.
    pub class: ActionClass,
    /// Machine.
    pub target: String,
    /// Created.
    pub created_at: i64,
    /// End of the wait (equal to `created_at` for a class that does not wait).
    pub wait_until: i64,
}

const REQ_COLUMNS: &str = "request_id,case_id,class,target,created_at,wait_until,owner_answer,answered_at,state,\
manifest_id,manifest_sha256,not_after,ends_at,ended_at,end_reason";

type RawReq = (
    String,
    String,
    String,
    String,
    i64,
    i64,
    String,
    Option<i64>,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

fn read_req(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawReq> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
    ))
}

fn owner_parse(s: &str) -> Result<OwnerAnswer> {
    match s {
        "none" => Ok(OwnerAnswer::None),
        "approve" => Ok(OwnerAnswer::Approve),
        "deny" => Ok(OwnerAnswer::Deny),
        _ => Err(reject("actions_row_invalid")),
    }
}

fn check_req(raw: RawReq) -> Result<Request> {
    let (id, case_id, class, target, created_at, wait_until, owner, answered_at, state, mid, msha, not_after, ends_at, ended_at, end_reason) = raw;
    let state = WaitState::parse(&state)?;
    let dispatch = match (mid, msha, not_after, ends_at) {
        (Some(m), Some(d), Some(n), Some(e)) => Some(Dispatch {
            manifest_id: ManifestId::parse(&m).map_err(|_| reject("actions_row_invalid"))?,
            manifest_digest: Sha256Hex::parse(&d).map_err(|_| reject("actions_row_invalid"))?,
            not_after: n,
            ends_at: e,
        }),
        (None, None, None, None) => None,
        _ => return Err(reject("actions_row_invalid")),
    };
    Ok(Request {
        request_id: id,
        case_id,
        class: ActionClass::parse(&class)?,
        target,
        created_at,
        wait_until,
        owner: owner_parse(&owner)?,
        answered_at,
        state,
        dispatch,
        ended_at,
        end_reason,
    })
}

fn requests(conn: &Connection, loc: Loc, filter: &str, p: impl rusqlite::Params, max: usize) -> Result<Vec<Request>> {
    let sql = format!("SELECT {REQ_COLUMNS} FROM {}action_requests {filter}", loc.p());
    let mut stmt = conn.prepare(&sql)?;
    let mut q = stmt.query(p)?;
    let mut out = Vec::new();
    while let Some(r) = q.next()? {
        if out.len() >= max {
            return Err(reject("actions_read_limit"));
        }
        out.push(check_req(read_req(r)?)?);
    }
    Ok(out)
}

/// One request.
pub fn request(conn: &Connection, loc: Loc, request_id: &str) -> Result<Option<Request>> {
    Ok(requests(conn, loc, "WHERE request_id=?1", [request_id], 1)?.into_iter().next())
}

/// Every open request (waiting or dispatching), oldest first.
pub fn open_requests(conn: &Connection, loc: Loc) -> Result<Vec<Request>> {
    requests(
        conn,
        loc,
        "WHERE state IN ('waiting','dispatching') ORDER BY created_at, request_id",
        [],
        wait::MAX_OPEN_REQUESTS.saturating_mul(2),
    )
}

/// What [`open_request`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    /// Created.
    New,
    /// A request with this id exists; nothing was written.
    Already,
}

/// Create a waiting request. Bounded: at most [`wait::MAX_OPEN_REQUESTS`] open, one open per
/// class and machine and one per class and case.
pub fn open_request(tx: &Connection, loc: Loc, r: &NewRequest) -> Result<Opened> {
    in_tx(tx)?;
    id_ok(&r.request_id)?;
    id_ok(&r.case_id)?;
    id_ok(&r.target)?;
    if r.wait_until < r.created_at {
        return Err(reject("actions_wait_before_creation"));
    }
    if request(tx, loc, &r.request_id)?.is_some() {
        return Ok(Opened::Already);
    }
    wait::check_bounds(&open_requests(tx, loc)?, r.class, &r.target, &r.case_id)?;
    tx.execute(
        &format!(
            "INSERT INTO {}action_requests(request_id,case_id,class,target,created_at,wait_until,state) \
             VALUES(?1,?2,?3,?4,?5,?6,'waiting')",
            loc.p()
        ),
        params![r.request_id, r.case_id, r.class.code(), r.target, r.created_at, r.wait_until],
    )?;
    Ok(Opened::New)
}

/// Record the owner's answer on a waiting request ("deny" always wins).
pub fn record_answer(tx: &Connection, loc: Loc, request_id: &str, answer: OwnerAnswer, at: i64) -> Result<Request> {
    in_tx(tx)?;
    let req = request(tx, loc, request_id)?.ok_or(reject("actions_unknown_request"))?;
    let new = wait::on_owner_answer(&req, answer, at)?;
    tx.execute(
        &format!("UPDATE {}action_requests SET owner_answer=?1, answered_at=?2 WHERE request_id=?3 AND state='waiting'", loc.p()),
        params![new.owner.code(), new.answered_at, request_id],
    )?;
    Ok(new)
}

fn end(tx: &Connection, loc: Loc, req: &Request, state: WaitState, reason: &str, now: i64) -> Result<()> {
    let n = tx.execute(
        &format!(
            "UPDATE {}action_requests SET state=?1, ended_at=?2, end_reason=?3 WHERE request_id=?4 AND state=?5",
            loc.p()
        ),
        params![state.code(), now, reason, req.request_id, req.state.code()],
    )?;
    if n != 1 {
        return Err(reject("actions_request_changed"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_outcome<A>(
    tx: &Connection,
    loc: Loc,
    req: &Request,
    plan: &Plan<A>,
    action: &ShadowAction,
    outcome: &str,
    result: &str,
    manifest_id: Option<&ManifestId>,
) -> Result<i64> {
    let text = body(plan, action);
    if text.len() > MAX_BODY_BYTES {
        return Err(reject("actions_body_too_large"));
    }
    let sha = spud_proto::digest::sha256_hex(text.as_bytes());
    let decided_at = plan.record().decided_at;
    tx.execute(
        &format!(
            "INSERT INTO {}action_outcomes(request_id,case_id,class,outcome,decided_at,day,target,body,body_sha256,\
             manifest_id,ends_at,result) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            loc.p()
        ),
        params![
            req.request_id,
            req.case_id,
            plan.class().code(),
            outcome,
            decided_at,
            day_of(decided_at),
            target_of(action),
            text,
            sha.as_str(),
            manifest_id.map(ToString::to_string),
            plan.limits().ends_at,
            result,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// What [`advance`] or [`begin`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// Nothing changed.
    Nothing,
    /// Still waiting, until this time.
    Waiting {
        /// End of the wait.
        until: i64,
    },
    /// Recorded as dispatching; the caller may now commit and send.
    Dispatching {
        /// The ledger row.
        seq: i64,
    },
    /// Recorded as would-act.
    WouldAct {
        /// The ledger row.
        seq: i64,
    },
    /// The request ended.
    Ended {
        /// Its final state.
        state: WaitState,
    },
    /// No request: a card was left (the caller shows it).
    Card,
}

fn apply_step(tx: &Connection, loc: Loc, req: &Request, step: &Step, now: i64, dispatch: Option<&Dispatch>) -> Result<Applied> {
    match step {
        Step::Nothing => Ok(Applied::Nothing),
        Step::Wait { until } => Ok(Applied::Waiting { until: *until }),
        Step::Dispatch(plan) => {
            let d = dispatch.ok_or(reject("actions_dispatch_missing"))?;
            if plan.class() != req.class || target_of(&ShadowAction::Live(plan.action().clone())) != req.target {
                return Err(reject("actions_request_mismatch"));
            }
            if d.ends_at != plan.limits().ends_at {
                return Err(reject("actions_dispatch_mismatch"));
            }
            let seq = insert_outcome(
                tx,
                loc,
                req,
                plan,
                &ShadowAction::Live(plan.action().clone()),
                "acted",
                "pending",
                Some(&d.manifest_id),
            )?;
            let n = tx.execute(
                &format!(
                    "UPDATE {}action_requests SET state='dispatching', manifest_id=?1, manifest_sha256=?2, \
                     not_after=?3, ends_at=?4 WHERE request_id=?5 AND state='waiting'",
                    loc.p()
                ),
                params![d.manifest_id.to_string(), d.manifest_digest.as_str(), d.not_after, d.ends_at, req.request_id],
            )?;
            if n != 1 {
                return Err(reject("actions_request_changed"));
            }
            Ok(Applied::Dispatching { seq })
        }
        Step::WouldAct(plan) => {
            if plan.class() != req.class || target_of(plan.action()) != req.target {
                return Err(reject("actions_request_mismatch"));
            }
            let seq = insert_outcome(tx, loc, req, plan, plan.action(), "would_act", "recorded", None)?;
            end(tx, loc, req, WaitState::WouldAct, "would_act", now)?;
            Ok(Applied::WouldAct { seq })
        }
        Step::End { state, reason, trips_class, disagreement } => {
            end(tx, loc, req, *state, reason, now)?;
            if *state == WaitState::OutcomeUnknown {
                tx.execute(
                    &format!(
                        "UPDATE {}action_outcomes SET result='unknown', result_at=?1, result_detail=?2 \
                         WHERE request_id=?3 AND outcome='acted' AND result='pending'",
                        loc.p()
                    ),
                    params![now, reason, req.request_id],
                )?;
            }
            if *trips_class {
                record_event(tx, loc, req.class, EventKind::CapTripped, now, reason)?;
            }
            if *disagreement {
                record_event(tx, loc, req.class, EventKind::Disagreement, now, reason)?;
            }
            Ok(Applied::Ended { state: *state })
        }
    }
}

/// A fresh decision with no request yet: create the request when the decision needs one and
/// apply it. "Act now" needs the [`Dispatch`] of the standing authorisation already built.
pub fn begin(tx: &Connection, loc: Loc, request_id: &str, decision: &Decision, now: i64, dispatch: Option<&Dispatch>) -> Result<Applied> {
    in_tx(tx)?;
    let (class, target, case_id, until) = match decision {
        Decision::NoAction { .. } => return Ok(Applied::Nothing),
        Decision::Card(c) => {
            note_other_proposal(tx, loc, decision, now)?;
            if let (true, Some(class)) = (c.trips_class, c.class) {
                // Counted with the limit's own code; not trouble.
                let code = c.reasons.iter().find(|r| r.trips_class()).or(c.reasons.first()).map_or("card", |r| r.code());
                record_event(tx, loc, class, EventKind::CapTripped, now, code)?;
            }
            return Ok(Applied::Card);
        }
        Decision::AskOwner { plan, until } => (plan.class(), target_of(plan.action()).to_owned(), plan.record().case_id.clone(), *until),
        Decision::WouldAct(plan) => (plan.class(), target_of(plan.action()).to_owned(), plan.record().case_id.clone(), now),
        Decision::ActNow(plan) => (
            plan.class(),
            target_of(&ShadowAction::Live(plan.action().clone())).to_owned(),
            plan.record().case_id.clone(),
            now,
        ),
    };
    let created_at = now;
    if open_request(tx, loc, &NewRequest { request_id: request_id.into(), case_id, class, target, created_at, wait_until: until })?
        == Opened::Already
    {
        return Err(reject("actions_request_exists"));
    }
    let req = request(tx, loc, request_id)?.ok_or(reject("actions_unknown_request"))?;
    apply_step(tx, loc, &req, &wait::step(&req, decision)?, now, dispatch)
}

/// A card that names "a model proposed another response" leaves one counted event for its
/// class. Only a record: it changes nothing about the card or any later decision.
fn note_other_proposal(tx: &Connection, loc: Loc, decision: &Decision, now: i64) -> Result<()> {
    if let Decision::Card(c) = decision
        && let Some(class) = c.class
        && c.reasons.contains(&super::decide::Reason::ModelOtherProposal)
    {
        record_event(tx, loc, class, EventKind::ModelProposedOther, now, "model_proposed_other")?;
    }
    Ok(())
}

/// Move a waiting request on with a fresh decision (made with its `created_at` and owner
/// answer). "Act now" needs the [`Dispatch`].
pub fn advance(tx: &Connection, loc: Loc, request_id: &str, decision: &Decision, now: i64, dispatch: Option<&Dispatch>) -> Result<Applied> {
    in_tx(tx)?;
    let req = request(tx, loc, request_id)?.ok_or(reject("actions_unknown_request"))?;
    let applied = apply_step(tx, loc, &req, &wait::step(&req, decision)?, now, dispatch)?;
    note_other_proposal(tx, loc, decision, now)?;
    Ok(applied)
}

/// Record the executor's answer to a dispatched request.
pub fn record_executor_answer(tx: &Connection, loc: Loc, request_id: &str, answer: &ExecutorAnswer, now: i64) -> Result<Applied> {
    in_tx(tx)?;
    let req = request(tx, loc, request_id)?.ok_or(reject("actions_unknown_request"))?;
    let step = wait::on_executor_answer(&req, answer)?;
    let (result, handle, ends_at, detail) = match answer {
        ExecutorAnswer::Applied { ends_at, undo_handle } => ("applied", Some(undo_handle.as_str()), Some(*ends_at), None),
        ExecutorAnswer::Refused { code } => ("refused", None, None, Some(code.as_str())),
    };
    if handle.is_some_and(|h| h.is_empty() || h.len() > 128) {
        return Err(reject("actions_undo_handle_invalid"));
    }
    // An executor's end can only be earlier than planned, never later.
    if let (Some(e), Some(d)) = (ends_at, &req.dispatch)
        && e > d.ends_at
    {
        return Err(reject("actions_executor_end_later_than_planned"));
    }
    tx.execute(
        &format!(
            "UPDATE {}action_outcomes SET result=?1, result_at=?2, undo_handle=?3, result_detail=?4, \
             ends_at=COALESCE(?5, ends_at) WHERE request_id=?6 AND outcome='acted' AND result='pending'",
            loc.p()
        ),
        params![result, now, handle, detail, ends_at, request_id],
    )?;
    apply_step(tx, loc, &req, &step, now, None)
}

/// What a restart found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Waiting requests to decide again at the next tick.
    pub waiting: Vec<String>,
    /// Requests that were dispatching: ended as "outcome unknown" (a card each).
    pub unknown: Vec<String>,
}

/// Run once at start-up: a dispatching request is never sent again; it ends as unknown and
/// stays charged against the limits. Waiting requests are kept.
pub fn recover_after_restart(tx: &Connection, loc: Loc, now: i64) -> Result<Recovery> {
    in_tx(tx)?;
    let mut out = Recovery::default();
    for req in open_requests(tx, loc)? {
        let step = wait::on_restart(&req);
        match apply_step(tx, loc, &req, &step, now, None)? {
            Applied::Waiting { .. } => out.waiting.push(req.request_id),
            Applied::Ended { .. } => out.unknown.push(req.request_id),
            _ => {}
        }
    }
    Ok(out)
}

/// End dispatching requests with no answer long after their authorisation stopped being valid.
pub fn expire_dispatches(tx: &Connection, loc: Loc, now: i64) -> Result<Vec<String>> {
    in_tx(tx)?;
    let mut out = Vec::new();
    for req in open_requests(tx, loc)? {
        let step = wait::on_dispatch_timeout(&req, now);
        if apply_step(tx, loc, &req, &step, now, None)? != Applied::Nothing {
            out.push(req.request_id);
        }
    }
    Ok(out)
}

// ---- Counts for the limits ----

/// Which rows count against a class's limits: the real actions for a live class, the
/// would-acts for a class in shadow (so the shadow shows when a limit would have stopped it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counted {
    /// Real actions.
    Acted,
    /// Would-acts.
    WouldAct,
}

/// This class's counts for [`super::decide::CapCounts`]: in force on the machine now, on the
/// machine in the last 24 hours, across the lab in the last 24 hours. Every action is charged
/// from the moment it is recorded as dispatching, including those whose outcome is unknown;
/// only an executor refusal is not charged.
pub fn class_counts(conn: &Connection, loc: Loc, class: ActionClass, target: &str, now: i64, counted: Counted) -> Result<(u32, u32, u32)> {
    let (outcome, charged) = match counted {
        Counted::Acted => ("acted", "result <> 'refused'"),
        Counted::WouldAct => ("would_act", "1=1"),
    };
    let since = now.saturating_sub(DAY_SECS);
    let p = loc.p();
    let q = |time_rule: &str, at: i64, with_target: bool| -> Result<u32> {
        let sql = format!(
            "SELECT count(*) FROM {p}action_outcomes WHERE class=?1 AND outcome=?2 AND {charged} AND {time_rule}{}",
            if with_target { " AND target=?4" } else { "" }
        );
        let n: i64 = if with_target {
            conn.query_row(&sql, params![class.code(), outcome, at, target], |r| r.get(0))?
        } else {
            conn.query_row(&sql, params![class.code(), outcome, at], |r| r.get(0))?
        };
        u32::try_from(n).map_err(|_| reject("actions_count_invalid"))
    };
    let active = q("ends_at > ?3 AND result <> 'undone'", now, true)?;
    let target_day = q("decided_at > ?3", since, true)?;
    let lab_day = q("decided_at > ?3", since, false)?;
    Ok((active, target_day, lab_day))
}

// ---- Modes, events and promotion ----

/// An event that counts for promotion or fall-back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// A sample checked as wrong, an owner's deny, or a second model disagreeing afterwards.
    Disagreement,
    /// The daily canary did not arrive.
    CanaryFailed,
    /// An undo did not happen when it should have.
    UndoFailed,
    /// A limit stopped a would-act or an action. Counted (per class, per day, with the
    /// limit's code in `detail`); not trouble.
    CapTripped,
    /// A case it acted on was reopened.
    CaseReopened,
    /// A drill on the disposable test guest passed.
    DrillPassed,
    /// A drill failed (resets the run of clean drills).
    DrillFailed,
    /// An action or would-act was found outside its class's conditions. Trouble.
    OutsideConditions,
    /// The caller found the ledger inconsistent for this class. Trouble.
    LedgerInconsistent,
    /// A model that looked proposed a different response than this class's. Counted on its
    /// own; not trouble, never a disagreement, never restarts a period.
    ModelProposedOther,
}

impl EventKind {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            EventKind::Disagreement => "disagreement",
            EventKind::CanaryFailed => "canary_failed",
            EventKind::UndoFailed => "undo_failed",
            EventKind::CapTripped => "cap_tripped",
            EventKind::CaseReopened => "case_reopened",
            EventKind::DrillPassed => "drill_passed",
            EventKind::DrillFailed => "drill_failed",
            EventKind::OutsideConditions => "outside_conditions",
            EventKind::LedgerInconsistent => "ledger_inconsistent",
            EventKind::ModelProposedOther => "model_proposed_other",
        }
    }
}

/// Record an event for a class.
pub fn record_event(tx: &Connection, loc: Loc, class: ActionClass, kind: EventKind, at: i64, detail: &str) -> Result<()> {
    in_tx(tx)?;
    if detail.len() > 256 || !detail.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(reject("actions_event_detail_invalid"));
    }
    tx.execute(
        &format!("INSERT INTO {}action_class_events(class,kind,at,day,detail) VALUES(?1,?2,?3,?4,?5)", loc.p()),
        params![class.code(), kind.code(), at, day_of(at), detail],
    )?;
    Ok(())
}

/// A case was reopened: every class that acted or would have acted on it gets an event.
pub fn record_case_reopened(tx: &Connection, loc: Loc, case_id: &str, at: i64) -> Result<u32> {
    in_tx(tx)?;
    let mut stmt = tx.prepare(&format!("SELECT DISTINCT class FROM {}action_outcomes WHERE case_id=?1", loc.p()))?;
    let classes: Vec<String> = stmt.query_map([case_id], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    let mut n = 0u32;
    for c in classes {
        record_event(tx, loc, ActionClass::parse(&c)?, EventKind::CaseReopened, at, "case_reopened")?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// A sampled outcome was checked. A "disagree" is also a disagreement event for its class.
pub fn review(tx: &Connection, loc: Loc, seq: i64, agree: bool, at: i64) -> Result<()> {
    in_tx(tx)?;
    let class: Option<String> = tx
        .query_row(&format!("SELECT class FROM {}action_outcomes WHERE seq=?1 AND review IS NULL", loc.p()), [seq], |r| r.get(0))
        .optional()?;
    let class = ActionClass::parse(&class.ok_or(reject("actions_review_not_open"))?)?;
    tx.execute(
        &format!("UPDATE {}action_outcomes SET review=?1, reviewed_at=?2 WHERE seq=?3", loc.p()),
        params![if agree { "agree" } else { "disagree" }, at, seq],
    )?;
    if !agree {
        record_event(tx, loc, class, EventKind::Disagreement, at, "sample_disagreed")?;
    }
    Ok(())
}

/// An undo happened (the lease or block ended) or failed to.
pub fn record_undo(tx: &Connection, loc: Loc, seq: i64, ok: bool, at: i64) -> Result<()> {
    in_tx(tx)?;
    let class: Option<String> = tx
        .query_row(
            &format!("SELECT class FROM {}action_outcomes WHERE seq=?1 AND outcome='acted' AND result IN ('applied','unknown')", loc.p()),
            [seq],
            |r| r.get(0),
        )
        .optional()?;
    let class = ActionClass::parse(&class.ok_or(reject("actions_undo_not_open"))?)?;
    tx.execute(
        &format!("UPDATE {}action_outcomes SET result=?1, result_at=?2 WHERE seq=?3", loc.p()),
        params![if ok { "undone" } else { "undo_failed" }, at, seq],
    )?;
    if !ok {
        record_event(tx, loc, class, EventKind::UndoFailed, at, "undo_failed")?;
    }
    Ok(())
}

/// Each class's stored mode and the day it began.
pub fn modes(conn: &Connection, loc: Loc) -> Result<(ClassBoard, [i64; 5])> {
    let mut board = ClassBoard::start();
    let mut since = [i64::MAX; 5];
    let mut stmt = conn.prepare(&format!("SELECT class, mode, since_day FROM {}action_class_modes", loc.p()))?;
    let rows: Vec<(String, String, i64)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
    for (c, m, d) in rows {
        let class = ActionClass::parse(&c)?;
        board.set(class, ClassMode::parse(&m)?);
        if let Some(s) = since.get_mut(class.index()) {
            *s = d;
        }
    }
    if since.contains(&i64::MAX) {
        return Err(reject("actions_modes_missing"));
    }
    Ok((board, since))
}

/// Set a class's stored mode (the shadow or live period starts again from `day`).
pub fn set_mode(tx: &Connection, loc: Loc, class: ActionClass, mode: ClassMode, day: i64, now: i64, reason: &str) -> Result<()> {
    in_tx(tx)?;
    if mode == ClassMode::Off {
        return Err(reject("actions_off_is_a_site_setting"));
    }
    if mode == ClassMode::Live && !class.rules().may_act {
        return Err(reject("actions_class_shadow_only"));
    }
    tx.execute(
        &format!(
            "INSERT INTO {}action_class_modes(class,mode,since_day,changed_at,reason) VALUES(?1,?2,?3,?4,?5) \
             ON CONFLICT(class) DO UPDATE SET mode=excluded.mode, since_day=excluded.since_day, \
             changed_at=excluded.changed_at, reason=excluded.reason",
            loc.p()
        ),
        params![class.code(), mode.as_str(), day, now, reason],
    )?;
    Ok(())
}

/// What has happened to a class since `since_day`.
pub fn evidence(conn: &Connection, loc: Loc, class: ActionClass, since_day: i64) -> Result<ClassEvidence> {
    let p = loc.p();
    let count = |sql: &str| -> Result<u64> {
        let n: i64 = conn.query_row(sql, params![class.code(), since_day], |r| r.get(0))?;
        u64::try_from(n).map_err(|_| reject("actions_count_invalid"))
    };
    let event = |kind: &str| count(&format!("SELECT count(*) FROM {p}action_class_events WHERE class=?1 AND day>=?2 AND kind='{kind}'"));
    let last_failed: Option<i64> = conn.query_row(
        &format!("SELECT max(seq) FROM {p}action_class_events WHERE class=?1 AND day>=?2 AND kind='drill_failed'"),
        params![class.code(), since_day],
        |r| r.get(0),
    )?;
    let drills: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM {p}action_class_events WHERE class=?1 AND day>=?2 AND kind='drill_passed' AND seq>?3"
        ),
        params![class.code(), since_day, last_failed.unwrap_or(0)],
        |r| r.get(0),
    )?;
    // Found by the ledger itself: a real action recorded inside a shadow period. A class goes
    // back to shadow from the day after its last action, so this cannot happen honestly.
    let shadow: i64 = conn.query_row(
        &format!("SELECT count(*) FROM {p}action_class_modes WHERE class=?1 AND mode='shadow' AND since_day<=?2"),
        params![class.code(), since_day],
        |r| r.get(0),
    )?;
    let acted_in_shadow = if shadow > 0 {
        count(&format!("SELECT count(*) FROM {p}action_outcomes WHERE class=?1 AND day>=?2 AND outcome='acted'"))?
    } else {
        0
    };
    Ok(ClassEvidence {
        would_act: count(&format!("SELECT count(*) FROM {p}action_outcomes WHERE class=?1 AND day>=?2 AND outcome='would_act'"))?,
        acted: count(&format!("SELECT count(*) FROM {p}action_outcomes WHERE class=?1 AND day>=?2 AND outcome='acted'"))?,
        disagreements: event("disagreement")?,
        canary_failures: event("canary_failed")?,
        undo_failures: event("undo_failed")?,
        caps_tripped: event("cap_tripped")?,
        cases_reopened: event("case_reopened")?,
        outside_conditions: event("outside_conditions")?,
        ledger_inconsistencies: event("ledger_inconsistent")?.saturating_add(acted_in_shadow),
        models_proposed_other: event("model_proposed_other")?,
        clean_drills_in_a_row: u64::try_from(drills).map_err(|_| reject("actions_count_invalid"))?,
    })
}

/// Evaluate one class's mode from the ledger and apply any change, in the caller's
/// transaction. `own_tests_passed`: the class's own qualification (pass `false` if unknown).
pub fn evaluate_and_apply(tx: &Connection, loc: Loc, policy: &Policy, class: ActionClass, now: i64, own_tests_passed: bool) -> Result<ModeChange> {
    in_tx(tx)?;
    let (board, since) = modes(tx, loc)?;
    let since_day = since.get(class.index()).copied().ok_or(reject("actions_modes_missing"))?;
    let today = day_of(now);
    let ev = evidence(tx, loc, class, since_day)?;
    let stored = board.mode(&Policy::compiled(), class);
    let change = evaluate_mode(policy, class, stored, today.saturating_sub(since_day), &ev, own_tests_passed);
    match change {
        ModeChange::GoLive(r) => set_mode(tx, loc, class, ClassMode::Live, today, now, r)?,
        ModeChange::BackToShadow(r) | ModeChange::RestartShadow(r) => {
            // The new shadow period starts tomorrow, so today's trouble is not counted twice
            // and nothing from today counts towards going live again.
            set_mode(tx, loc, class, ClassMode::Shadow, today.saturating_add(1), now, r)?;
        }
        ModeChange::Stay(_) => {}
    }
    Ok(change)
}

// ---- Pruning ----

/// The fewest days [`prune`] keeps, whatever the caller asks: longer than the default shadow
/// period and the day counts any limit looks back over.
pub const PRUNE_MIN_KEEP_DAYS: i64 = 35;

/// What [`prune`] removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// The days actually kept (the caller's number, raised to [`PRUNE_MIN_KEEP_DAYS`]).
    pub keep_days: i64,
    /// Outcome rows removed.
    pub outcomes: u64,
    /// Event rows removed.
    pub events: u64,
    /// Ended request rows removed.
    pub requests: u64,
}

fn changed(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Remove rows nothing still needs, in the caller's transaction. A row older than `keep_days`
/// (never fewer than [`PRUNE_MIN_KEEP_DAYS`]) goes, **except**:
/// - an outcome or event row inside its class's current period (from the class's
///   `since_day`, shadow or live), so no promotion or fall-back count ever loses a row;
/// - an outcome row of an open request (waiting or dispatching);
/// - a real action still waiting for the executor's answer, or one whose effect has not ended;
/// - an open request, and an ended request that still has an outcome row.
pub fn prune(tx: &Connection, loc: Loc, now: i64, keep_days: i64) -> Result<Pruned> {
    in_tx(tx)?;
    let keep = keep_days.max(PRUNE_MIN_KEEP_DAYS);
    let old = day_of(now).saturating_sub(keep);
    let (_, since) = modes(tx, loc)?;
    let p = loc.p();
    let mut out = Pruned { keep_days: keep, ..Pruned::default() };
    for (class, since_day) in ActionClass::ALL.iter().zip(since) {
        let before = old.min(since_day);
        out.outcomes = out.outcomes.saturating_add(changed(tx.execute(
            &format!(
                "DELETE FROM {p}action_outcomes WHERE class=?1 AND day<?2 AND ends_at<=?3 \
                 AND NOT (outcome='acted' AND result='pending') \
                 AND request_id NOT IN (SELECT request_id FROM {p}action_requests WHERE state IN ('waiting','dispatching'))"
            ),
            params![class.code(), before, now],
        )?));
        out.events = out.events.saturating_add(changed(tx.execute(
            &format!("DELETE FROM {p}action_class_events WHERE class=?1 AND day<?2"),
            params![class.code(), before],
        )?));
    }
    out.requests = changed(tx.execute(
        &format!(
            "DELETE FROM {p}action_requests WHERE state NOT IN ('waiting','dispatching') AND ended_at<?1 \
             AND request_id NOT IN (SELECT request_id FROM {p}action_outcomes)"
        ),
        [old.saturating_mul(DAY_SECS)],
    )?);
    Ok(out)
}

// ---- Progress ----

/// How far a class is from one promotion route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// Days in the current period the route needs.
    pub days_needed: i64,
    /// Days still to go (0 when met).
    pub days_left: i64,
    /// Would-acts (outcome route) or clean drills in a row (drill route) it needs.
    pub count_needed: u64,
    /// Still to go (0 when met).
    pub count_left: u64,
}

impl Route {
    fn new(days_needed: i64, days: i64, count_needed: u64, count: u64) -> Self {
        Route {
            days_needed,
            days_left: days_needed.saturating_sub(days).max(0),
            count_needed,
            count_left: count_needed.saturating_sub(count),
        }
    }
    /// Both numbers met.
    pub fn met(&self) -> bool {
        self.days_left == 0 && self.count_left == 0
    }
}

/// One class's standing, for the health record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Class.
    pub class: ActionClass,
    /// The stored mode (shadow or live).
    pub stored_mode: ClassMode,
    /// The mode in force under the policy (off, shadow for a shadow-only class, or stored).
    pub mode_in_force: ClassMode,
    /// The day the current period (shadow or live) began.
    pub since_day: i64,
    /// Whole days since then (0 before it begins).
    pub days_in_mode: i64,
    /// Everything counted since then: would-acts, drills, disagreements, limits, trouble.
    pub evidence: ClassEvidence,
    /// Limits that stopped a would-act or an action since then, per reason code (from the
    /// `cap_tripped` events), most frequent first. Not trouble.
    pub limit_stops: Vec<(String, u64)>,
    /// Limits that stopped one today.
    pub limit_stops_today: u64,
    /// The first trouble since then, if any (it restarts the period).
    pub trouble: Option<&'static str>,
    /// What [`evaluate_mode`] says now, with the caller's `own_tests_passed`.
    pub standing: ModeChange,
    /// The outcome route: [`super::policy::GO_LIVE_SHADOW_DAYS`] days and would-acts.
    pub by_outcomes: Route,
    /// The drill route: the longer period and clean drills in a row.
    pub by_drills: Route,
}

/// Read one class's progress. Read-only; changes nothing (applying a change is
/// [`evaluate_and_apply`]). `own_tests_passed`: pass `false` when not known.
pub fn progress(conn: &Connection, loc: Loc, policy: &Policy, class: ActionClass, now: i64, own_tests_passed: bool) -> Result<Progress> {
    let (board, since) = modes(conn, loc)?;
    let since_day = since.get(class.index()).copied().ok_or(reject("actions_modes_missing"))?;
    let today = day_of(now);
    let days = today.saturating_sub(since_day).max(0);
    let ev = evidence(conn, loc, class, since_day)?;
    let stored = board.mode(&Policy::compiled(), class);
    let p = loc.p();
    let mut stmt = conn.prepare(&format!(
        "SELECT detail, count(*) FROM {p}action_class_events WHERE class=?1 AND day>=?2 AND kind='cap_tripped' \
         GROUP BY detail ORDER BY count(*) DESC, detail LIMIT 64"
    ))?;
    let limit_stops = stmt
        .query_map(params![class.code(), since_day], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .map(|r| {
            let (code, n) = r?;
            Ok((code, u64::try_from(n).map_err(|_| reject("actions_count_invalid"))?))
        })
        .collect::<Result<Vec<_>>>()?;
    let today_n: i64 = conn.query_row(
        &format!("SELECT count(*) FROM {p}action_class_events WHERE class=?1 AND day=?2 AND kind='cap_tripped'"),
        params![class.code(), today],
        |r| r.get(0),
    )?;
    let drill_days = super::policy::GO_LIVE_RARE_SHADOW_DAYS.max(policy.go_live_shadow_days);
    Ok(Progress {
        class,
        stored_mode: stored,
        mode_in_force: board.mode(policy, class),
        since_day,
        days_in_mode: days,
        limit_stops,
        limit_stops_today: u64::try_from(today_n).map_err(|_| reject("actions_count_invalid"))?,
        trouble: ev.first_trouble(),
        standing: evaluate_mode(policy, class, stored, today.saturating_sub(since_day), &ev, own_tests_passed),
        by_outcomes: Route::new(policy.go_live_shadow_days, days, policy.go_live_min_would_act, ev.would_act),
        by_drills: Route::new(drill_days, days, policy.go_live_min_clean_drills, ev.clean_drills_in_a_row),
        evidence: ev,
    })
}
