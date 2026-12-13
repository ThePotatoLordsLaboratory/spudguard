//! Local observations only. The reviewed document supplies projection membership.
//! The legacy reply authenticates only the gate. The optional envelope binds its claims
//! about loaded artifacts to this invocation. Model qualification is independent.
//!
//! Case receipts: small, private, revision-bound notes the case route reads (`[review.front]
//! capture_case_receipts`, default off). Nothing here changes what any model is asked.
//!
//! - A **forward** receipt is kept on line 1's own answer row (`manager_front_answers.case_receipt`)
//!   when a call over the pinned SSH gate passed a case on.
//! - A **not_screened** receipt (`[review.front] not_screened_min_severity`, absent: none) is kept
//!   in `manager_front_unscreened` when a case of a built kind, at or above that severity, is
//!   dropped unasked: for the budget, the permit, the gate's files, waiting too long, or while
//!   line 1 is in fault. It names the drop reason.
//!
//! Both carry the same opaque projection ([`projection`]): no case id, event text or host name.
//!
//! **Retention, archive then prune.** Every receipt that leaves these tables, for any reason (the
//! age bound `case_receipt_keep_hours`, the answer table's own day and row bounds, a replaced
//! row), is first copied by a trigger into `manager_front_receipt_archive`, in the same
//! transaction as its removal. [`archive_staged`] then appends those rows to an append-only file
//! in the state directory ([`ARCHIVE_NAME`]) and syncs the file and its folder; only then does
//! [`forget_staged`] delete them, recording the file's committed length ([`mark`]) in the same
//! transaction. A crash or a failed sync at any point loses nothing, and a run again does not
//! write a line twice: every line after the mark is checked whole against the staged rows, and a
//! line cut short is cut back. The archive file is never pruned.
use crate::{Result, front_store::Row};
use serde_json::{Value, json};
use spud_ai::{
    evidence_v2::{EvidenceV2, SeedKind},
    front_line::Clearing,
};
use spud_proto::types::Severity;
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::{io::Write, os::unix::fs::FileExt, path::Path};

pub(crate) const MAX_ATTEMPTS: i64 = 3;
/// Forward receipts kept at most (`manager_front_answers.case_receipt`).
pub(crate) const MAX_ATTACHMENTS: i64 = 128;
/// Bytes of one receipt at most.
pub(crate) const MAX_RECEIPT_BYTES: usize = 2048;
/// Not-screened receipts kept at most (`manager_front_unscreened`).
pub(crate) const MAX_UNSCREENED: i64 = 128;
/// Removed receipts waiting to be written to the archive file, at most before new receipts and
/// the age bound stop (fail closed: nothing is removed that cannot be kept).
pub(crate) const MAX_STAGED: i64 = 256;
/// The archive file, in the manager's state directory.
pub const ARCHIVE_NAME: &str = "case-receipts.archive.jsonl";
/// The archive line's schema.
pub const ARCHIVE_SCHEMA: &str = "spudguard.case-receipt-archive.v1";
/// Staged rows written per pass at most.
const ARCHIVE_BATCH: i64 = 16;
/// Longest age bound, hours (a year).
pub const MAX_KEEP_HOURS: u32 = 8760;
/// Drop reasons a not-screened receipt may name.
pub const DROP_REASONS: [&str; 5] = ["budget", "permit", "gate_files", "waiting_too_old", "front_fault"];


pub(crate) fn prepare(db: &Connection) -> Result<()> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('manager_front_answers') WHERE name='case_receipt')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        db.execute_batch("ALTER TABLE manager_front_answers ADD COLUMN case_receipt TEXT")?;
    }
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS manager_front_receipt_rows ON manager_front_answers(case_id)
        WHERE case_receipt IS NOT NULL",
    )?;
    db.execute_batch(RETENTION)?;
    Ok(())
}

/// The not-screened table, the archive's staging table and the triggers that stage every
/// receipt that leaves, in the same transaction.
const RETENTION: &str = "CREATE TABLE IF NOT EXISTS manager_front_unscreened(seq INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL, fingerprint TEXT NOT NULL, decided_at REAL NOT NULL, drop_reason TEXT NOT NULL,
        case_receipt TEXT NOT NULL, UNIQUE(case_id, fingerprint));
        CREATE TABLE IF NOT EXISTS manager_front_receipt_archive(seq INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL, case_id TEXT NOT NULL, fingerprint TEXT NOT NULL, decided_at REAL NOT NULL,
        case_receipt TEXT NOT NULL);
        CREATE TRIGGER IF NOT EXISTS manager_front_receipt_keep_delete AFTER DELETE ON manager_front_answers
        WHEN OLD.case_receipt IS NOT NULL BEGIN
        INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt)
        VALUES('forward',OLD.case_id,OLD.fingerprint,OLD.decided_at,OLD.case_receipt); END;
        CREATE TRIGGER IF NOT EXISTS manager_front_receipt_keep_update AFTER UPDATE OF case_receipt ON manager_front_answers
        WHEN OLD.case_receipt IS NOT NULL AND NEW.case_receipt IS NOT OLD.case_receipt BEGIN
        INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt)
        VALUES('forward',OLD.case_id,OLD.fingerprint,OLD.decided_at,OLD.case_receipt); END;
        CREATE TRIGGER IF NOT EXISTS manager_front_receipt_keep_replace BEFORE INSERT ON manager_front_answers BEGIN
        INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt)
        SELECT 'forward',case_id,fingerprint,decided_at,case_receipt FROM manager_front_answers
        WHERE case_id=NEW.case_id AND fingerprint=NEW.fingerprint AND case_receipt IS NOT NULL; END;
        CREATE TRIGGER IF NOT EXISTS manager_front_unscreened_keep AFTER DELETE ON manager_front_unscreened BEGIN
        INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt)
        VALUES('not_screened',OLD.case_id,OLD.fingerprint,OLD.decided_at,OLD.case_receipt); END;
        CREATE TABLE IF NOT EXISTS manager_front_receipt_mark(id INTEGER PRIMARY KEY CHECK(id=1), length INTEGER NOT NULL);";

/// At most 32 immutable review inputs (at most 512 KiB of documents). Kept separately
/// because ordinary advice can evict the console's copy or have reviewed an older revision.
pub(crate) fn prepare_playbook(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS manager_playbook_inputs(
        case_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, document TEXT NOT NULL);
        CREATE TRIGGER IF NOT EXISTS manager_playbook_prune AFTER DELETE ON manager_front_answers
        BEGIN DELETE FROM manager_playbook_inputs WHERE case_id=OLD.case_id AND fingerprint=OLD.fingerprint; END;",
    )?;
    let has_second: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('manager_front_answers') WHERE name='playbook_state')",
        [],
        |r| r.get(0),
    )?;
    if !has_second {
        db.execute_batch(
            "ALTER TABLE manager_front_answers ADD COLUMN playbook_state TEXT;
                          ALTER TABLE manager_front_answers ADD COLUMN playbook_receipt TEXT",
        )?;
    }
    let upgraded: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('manager_playbook_inputs') WHERE name='attempts')",
        [],
        |r| r.get(0),
    )?;
    if !upgraded {
        db.execute_batch("ALTER TABLE manager_playbook_inputs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE manager_playbook_inputs ADD COLUMN severity INTEGER NOT NULL DEFAULT 0;
            UPDATE manager_playbook_inputs SET severity=coalesce((SELECT CASE json_extract(case_receipt,'$.case.severity')
            WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END FROM manager_front_answers a
            WHERE a.case_id=manager_playbook_inputs.case_id AND a.fingerprint=manager_playbook_inputs.fingerprint),0);
            UPDATE manager_front_answers AS a SET playbook_state='waiting_revision' WHERE playbook_state IS NULL
            AND EXISTS(SELECT 1 FROM manager_playbook_inputs s WHERE s.case_id=a.case_id AND s.fingerprint=a.fingerprint)
            AND EXISTS(SELECT 1 FROM manager_front_answers n WHERE n.case_id=a.case_id AND n.rowid>a.rowid AND n.fingerprint='')")?;
    }
    db.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS manager_playbook_revision_unknown AFTER INSERT ON manager_front_answers
        WHEN NEW.fingerprint='' BEGIN
        UPDATE manager_front_answers SET playbook_state='waiting_revision' WHERE case_id=NEW.case_id AND
        (case_id,fingerprint) IN (SELECT case_id,fingerprint FROM manager_playbook_inputs WHERE case_id=NEW.case_id)
        AND (playbook_state IS NULL OR playbook_state IN ('asked','retry')); END;",
    )?;
    db.execute_batch("CREATE TRIGGER IF NOT EXISTS manager_playbook_new_revision AFTER INSERT ON manager_front_answers
        WHEN NEW.fingerprint<>'' BEGIN
        UPDATE manager_front_answers SET playbook_state='superseded' WHERE case_id=NEW.case_id AND fingerprint<>NEW.fingerprint
        AND case_receipt IS NOT NULL AND (playbook_state IS NULL OR playbook_state IN ('asked','retry','waiting_revision'));
        DELETE FROM manager_playbook_inputs WHERE case_id=NEW.case_id AND fingerprint<>NEW.fingerprint;
        END;")?;
    db.execute("UPDATE manager_front_answers AS a SET playbook_state=CASE WHEN EXISTS(
        SELECT 1 FROM manager_playbook_inputs s WHERE s.case_id=a.case_id AND s.fingerprint=a.fingerprint AND attempts<?1)
        THEN 'retry' WHEN EXISTS(SELECT 1 FROM manager_playbook_inputs s WHERE s.case_id=a.case_id AND s.fingerprint=a.fingerprint)
        THEN 'exhausted' ELSE 'interrupted' END WHERE playbook_state='asked'", [MAX_ATTEMPTS])?;
    db.execute(
        "DELETE FROM manager_playbook_inputs WHERE (case_id,fingerprint) IN
        (SELECT case_id,fingerprint FROM manager_front_answers WHERE playbook_state='exhausted')",
        [],
    )?;
    Ok(())
}

/// Reconcile the checked document even when line 1 reuses a previous answer.
pub(crate) fn observe_revision(db: &Connection, case: &str, revision: &str) -> Result<()> {
    db.execute(
        "UPDATE manager_front_answers SET playbook_state='superseded' WHERE case_id=?1 AND fingerprint<>?2
        AND (case_id,fingerprint) IN (SELECT case_id,fingerprint FROM manager_playbook_inputs WHERE case_id=?1)
        AND (playbook_state IS NULL OR playbook_state IN ('asked','retry','waiting_revision'))",
        params![case, revision],
    )?;
    db.execute("DELETE FROM manager_playbook_inputs WHERE case_id=?1 AND fingerprint<>?2", params![case, revision])?;
    db.execute(
        "UPDATE manager_front_answers SET playbook_state=CASE WHEN EXISTS(SELECT 1 FROM manager_playbook_inputs
        WHERE case_id=?1 AND fingerprint=?2 AND attempts<?3) THEN 'retry' ELSE 'exhausted' END
        WHERE case_id=?1 AND fingerprint=?2 AND playbook_state='waiting_revision'",
        params![case, revision, MAX_ATTEMPTS],
    )?;
    Ok(())
}

pub(crate) fn offer_playbook(db: &Connection, row: &Row<'_>, document: &str) -> Result<()> {
    if row.outcome != "passed_on" {
        return Ok(());
    }
    if document.len() <= crate::review_store::MAX_SENT_BYTES {
        db.execute(
            "INSERT INTO manager_playbook_inputs(case_id,fingerprint,document,severity)
            SELECT case_id,fingerprint,?3,CASE json_extract(case_receipt,'$.case.severity') WHEN 'critical' THEN 3
            WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END FROM manager_front_answers
            WHERE case_id=?1 AND fingerprint=?2 AND case_receipt IS NOT NULL AND playbook_state IS NULL
            ON CONFLICT(case_id) DO UPDATE SET fingerprint=excluded.fingerprint,document=excluded.document,
            attempts=0,severity=excluded.severity WHERE fingerprint<>excluded.fingerprint",
            params![row.case_id, row.fingerprint, document],
        )?;
        db.execute(
            "UPDATE manager_front_answers SET playbook_state='input_evicted' WHERE (case_id,fingerprint) IN
            (SELECT s.case_id,s.fingerprint FROM manager_playbook_inputs s JOIN manager_front_answers a
             ON a.case_id=s.case_id AND a.fingerprint=s.fingerprint
             ORDER BY coalesce(a.playbook_state='asked',0) DESC,
             max(s.severity, CASE WHEN coalesce(a.d_suspicious,0.0)>=0.50 THEN 2 WHEN coalesce(a.d_suspicious,0.0)>=0.25 THEN 1 ELSE 0 END) DESC,
             coalesce(a.d_suspicious,0.0) DESC, s.rowid DESC LIMIT -1 OFFSET 32)",
            [],
        )?;
        let evicted = db.execute(
            "DELETE FROM manager_playbook_inputs AS s WHERE EXISTS(SELECT 1 FROM manager_front_answers a
             WHERE a.case_id=s.case_id AND a.fingerprint=s.fingerprint AND a.playbook_state='input_evicted')",
            [],
        )?;
        crate::queue_budget::count_evicted(db, "manager_playbook_inputs", evicted as u64)?;
    } else {
        db.execute(
            "UPDATE manager_front_answers SET playbook_state='document_over_limit'
            WHERE case_id=?1 AND fingerprint=?2 AND case_receipt IS NOT NULL AND playbook_state IS NULL",
            params![row.case_id, row.fingerprint],
        )?;
    }
    Ok(())
}

fn opaque(parts: &[&str]) -> String {
    let bytes = json!(parts).to_string();
    spud_proto::digest::sha256_hex(bytes.as_bytes()).as_str().get(..32).unwrap_or_default().to_owned()
}

/// Only the checked seed is projected. Context aliases and private event text never leave the document.
pub(crate) fn projection(doc: &EvidenceV2, case: &str) -> Option<Value> {
    if doc.seed_id() != case {
        return None;
    }
    let kind = match doc.seed_kind()? {
        SeedKind::Login
        | SeedKind::PrivilegeChange
        | SeedKind::ProgramStart
        | SeedKind::FileChange
        | SeedKind::LogLine => "endpoint",
        SeedKind::FlowAlert | SeedKind::GatewayEvent => "network",
        SeedKind::StorageAudit | SeedKind::ImportedAlert => "other",
    };
    let items = doc.data().get("items")?.as_array()?;
    let severity = items.first()?.get("severity")?.as_str()?;
    let revision = doc.fingerprint();
    let seed = opaque(&["seed", case, revision]);
    Some(json!({
        "case_id": opaque(&["case", case]), "revision": revision,
        "severity": severity, "evidence": { (seed): kind }
    }))
}

/// Called only in the successful gate branch, in the transaction recording its answer.
/// Existing answer retention and row/size limits apply to this small attachment.
pub(super) fn capture(
    db: &Connection,
    row: &Row<'_>,
    decision: Clearing,
    projection: Value,
    claim: Option<&spud_ai::front_line::ServingClaim>,
) -> Result<()> {
    if decision.cleared()
        || row.outcome != "passed_on"
        || claim.is_some_and(|c| c.revision != row.fingerprint || Some(c.profile_sha256.as_str()) != row.profile_sha256)
        || row.code != decision.code()
        || projection.get("revision").and_then(Value::as_str) != Some(row.fingerprint)
        || projection.get("case_id").and_then(Value::as_str) != Some(opaque(&["case", row.case_id]).as_str())
    {
        return Ok(());
    }
    let Some(answer) = row.answer else { return Ok(()) };
    if row.model != Some(answer.model.as_str()) {
        return Ok(());
    }
    let mut body = json!({
        "schema": 1, "case": projection, "line": "line1", "outcome": "forward",
        "id": opaque(&["line1", row.case_id, row.fingerprint, &answer.model, row.profile_sha256.unwrap_or(""), row.thresholds_version.unwrap_or(""), row.code]),
        "model": row.model, "profile_sha256": row.profile_sha256, "thresholds_version": row.thresholds_version,
        "decision_code": row.code, "source": "pinned_ssh_gate",
        "model_provenance": "unattested", "qualification": "pending"
    });
    if let Some(claim) = claim {
        // `body` is the object literal above; were it ever not an object, no receipt is attached.
        let Some(map) = body.as_object_mut() else { return Ok(()) };
        map.insert(
            "id".into(),
            opaque(&[
                "line1",
                row.case_id,
                row.fingerprint,
                &claim.profile_sha256,
                &claim.request_sha256,
                row.thresholds_version.unwrap_or(""),
                row.code,
            ])
            .into(),
        );
        map.insert("model_provenance".into(), "gate_attested".into());
        map.insert("provenance_scope".into(), "loaded_weights_and_serving_bundle_for_this_request".into());
        map.insert("form".into(), spud_ai::front_line::ATTESTED_FORM.into());
        map.insert("production_eligible".into(), false.into());
        map.insert("request_sha256".into(), claim.request_sha256.clone().into());
        map.insert("served_revision".into(), json!(claim.served_revision));
    }
    let body = body.to_string();
    if body.len() > MAX_RECEIPT_BYTES
        || db.query_row("SELECT count(*) FROM manager_front_answers WHERE case_receipt IS NOT NULL", [], |r| {
            r.get::<_, i64>(0)
        })? >= MAX_ATTACHMENTS
        || staged(db)? >= MAX_STAGED
    {
        crate::queue_budget::count_evicted(db, "front_receipt_admission", 1)?;
        return Ok(());
    }
    db.execute(
        "UPDATE manager_front_answers SET case_receipt=?3 WHERE case_id=?1 AND fingerprint=?2 AND case_receipt IS NULL
         AND outcome='passed_on' AND code=?4 AND answered_at IS NOT NULL AND gate_seconds IS NOT NULL",
        params![row.case_id, row.fingerprint, body, row.code],
    )?;
    Ok(())
}

fn staged(db: &Connection) -> Result<i64> {
    Ok(db.query_row("SELECT count(*) FROM manager_front_receipt_archive", [], |r| r.get(0))?)
}

/// The rank of a severity name (`low` 0 to `critical` 3).
pub(crate) fn severity(text: &str) -> Option<Severity> {
    Severity::parse(text)
}

/// Keep a not-screened receipt for a case dropped unasked, in the caller's transaction. Only the
/// projection's own severity decides, at or above `min`. `Ok(false)` when none was kept (below the
/// severity, a projection that does not match, already kept for this revision, or at a bound:
/// the last is counted in `manager_queue_evicted` as `front_unscreened_admission`).
pub(crate) fn capture_unscreened(
    db: &Connection,
    case_id: &str,
    projection: Value,
    drop_reason: &str,
    min: Severity,
    now: f64,
) -> Result<bool> {
    let Some(revision) = projection.get("revision").and_then(Value::as_str).map(str::to_owned) else { return Ok(false) };
    if !DROP_REASONS.contains(&drop_reason)
        || projection.get("case_id").and_then(Value::as_str) != Some(opaque(&["case", case_id]).as_str())
        || projection.get("severity").and_then(Value::as_str).and_then(severity).is_none_or(|s| s < min)
    {
        return Ok(false);
    }
    // A receipt already held adds nothing, uses no room and is no admission refusal.
    if unscreened_held(db, case_id, &projection)? {
        return Ok(false);
    }
    let body = json!({
        "schema": 1, "case": projection, "line": "line1", "outcome": "not_screened",
        "id": opaque(&["not_screened", case_id, &revision, drop_reason]),
        "source": "front_drop", "drop_reason": drop_reason
    })
    .to_string();
    let used: i64 = db.query_row("SELECT count(*) FROM manager_front_unscreened", [], |r| r.get(0))?;
    if body.len() > MAX_RECEIPT_BYTES || used >= MAX_UNSCREENED || staged(db)? >= MAX_STAGED {
        crate::queue_budget::count_evicted(db, "front_unscreened_admission", 1)?;
        return Ok(false);
    }
    let n = db.execute(
        "INSERT OR IGNORE INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt)
         VALUES(?1,?2,?3,?4,?5)",
        params![case_id, revision, now, drop_reason, body],
    )?;
    Ok(n == 1)
}

/// The not-screened table already holds this case's receipt for the projection's revision (a
/// capture of it would add nothing).
pub(crate) fn unscreened_held(db: &Connection, case_id: &str, projection: &Value) -> Result<bool> {
    let Some(revision) = projection.get("revision").and_then(Value::as_str) else { return Ok(false) };
    if !crate::front_store::table_exists(db, "manager_front_unscreened")? {
        return Ok(false);
    }
    Ok(db
        .query_row("SELECT 1 FROM manager_front_unscreened WHERE case_id=?1 AND fingerprint=?2", params![case_id, revision], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Receipts in use: (forward, not screened, staged for the archive). Zeros without the tables.
pub(crate) fn counts(db: &Connection) -> Result<(i64, i64, i64)> {
    if !crate::front_store::table_exists(db, "manager_front_receipt_archive")? {
        return Ok((0, 0, 0));
    }
    let forward = db.query_row("SELECT count(*) FROM manager_front_answers WHERE case_receipt IS NOT NULL", [], |r| r.get(0))?;
    let unscreened = db.query_row("SELECT count(*) FROM manager_front_unscreened", [], |r| r.get(0))?;
    Ok((forward, unscreened, staged(db)?))
}

/// The age bound: receipts decided more than `keep_hours` ago leave their tables (the triggers
/// stage them for the archive in this same transaction). Only as many as the staging bound has
/// room for. Returns how many left.
pub(crate) fn prune(db: &Connection, now: f64, keep_hours: u32) -> Result<u64> {
    let cut = now - f64::from(keep_hours) * 3600.0;
    let room = MAX_STAGED - staged(db)?;
    if room <= 0 {
        return Ok(0);
    }
    let forward = db.execute(
        "UPDATE manager_front_answers SET case_receipt=NULL WHERE rowid IN (SELECT rowid FROM manager_front_answers
         WHERE case_receipt IS NOT NULL AND decided_at<?1 ORDER BY decided_at LIMIT ?2)",
        params![cut, room],
    )?;
    let room = room - i64::try_from(forward).unwrap_or(i64::MAX);
    let unscreened = if room > 0 {
        db.execute(
            "DELETE FROM manager_front_unscreened WHERE seq IN (SELECT seq FROM manager_front_unscreened
             WHERE decided_at<?1 ORDER BY seq LIMIT ?2)",
            params![cut, room],
        )?
    } else {
        0
    };
    Ok((forward + unscreened) as u64)
}

/// Most bytes after the committed mark that a pass reads: one batch of lines at their largest,
/// with room to spare. More is not a line this archive wrote, and is a fault.
const TAIL_MAX: u64 = ARCHIVE_BATCH as u64 * (MAX_RECEIPT_BYTES as u64 * 2 + 1024);

/// The archive file's committed length: what the file held when the staged rows were last
/// forgotten (`None` before the first). Written only by [`forget_staged`].
pub(crate) fn mark(db: &Connection) -> Result<Option<u64>> {
    if !crate::front_store::table_exists(db, "manager_front_receipt_mark")? {
        return Ok(None);
    }
    let length: Option<i64> =
        db.query_row("SELECT length FROM manager_front_receipt_mark WHERE id=1", [], |r| r.get(0)).optional()?;
    Ok(length.map(|n| u64::try_from(n).unwrap_or(0)))
}

#[cfg(test)]
thread_local! {
    /// Tests only: the archive's sync fails while set.
    pub(crate) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn synced(result: std::io::Result<()>) -> Result<()> {
    #[cfg(test)]
    if FAIL_SYNC.with(std::cell::Cell::get) {
        return Err(crate::Error::new("receipt_archive_sync"));
    }
    result.map_err(|_| crate::Error::new("receipt_archive_sync"))
}

/// One staged row as it is checked against, and written to, the archive.
struct Staged {
    seq: i64,
    kind: String,
    case_id: String,
    fingerprint: String,
    decided_at: f64,
    hash: String,
    receipt: Value,
}

impl Staged {
    fn line(&self, now: f64) -> Vec<u8> {
        let mut line = json!({
            "schema": ARCHIVE_SCHEMA, "kind": self.kind, "case_id": self.case_id, "fingerprint": self.fingerprint,
            "decided_at": self.decided_at, "archived_at": now, "receipt_id": self.receipt.get("id"),
            "receipt_sha256": self.hash, "receipt": self.receipt,
        })
        .to_string()
        .into_bytes();
        line.push(b'\n');
        line
    }

    /// A line holds this row only when it has exactly the line's fields and every one but
    /// `archived_at` (when the line was written, which a retry may change) matches: identity,
    /// decision time, hash, the receipt's id and the embedded receipt itself.
    fn matches(&self, line: &[u8]) -> bool {
        const FIELDS: [&str; 9] = [
            "schema", "kind", "case_id", "fingerprint", "decided_at", "archived_at", "receipt_id", "receipt_sha256",
            "receipt",
        ];
        let Ok(Value::Object(v)) = serde_json::from_slice::<Value>(line) else { return false };
        let text = |k: &str| v.get(k).and_then(Value::as_str);
        v.len() == FIELDS.len()
            && FIELDS.iter().all(|k| v.contains_key(*k))
            && text("schema") == Some(ARCHIVE_SCHEMA)
            && text("kind") == Some(self.kind.as_str())
            && text("case_id") == Some(self.case_id.as_str())
            && text("fingerprint") == Some(self.fingerprint.as_str())
            && v.get("decided_at") == Some(&json!(self.decided_at))
            && text("receipt_sha256") == Some(self.hash.as_str())
            && v.get("receipt") == Some(&self.receipt)
            && v.get("receipt_id") == Some(self.receipt.get("id").unwrap_or(&Value::Null))
    }
}

/// Write the oldest staged receipts (at most a batch) to the archive file at `path`, then sync
/// the file and its folder. Returns the staged rows now proven in the file and the file's new
/// length, for [`forget_staged`]; nothing when no row is staged. Fails closed, deleting nothing:
///
/// - Everything after the committed [`mark`] is read and checked line by line against the batch,
///   in order. A line counts only when its whole content matches its row ([`Staged::matches`]);
///   rows whose lines are already there (a pass that stopped before forgetting them) are not
///   written again.
/// - An incomplete last line (a write cut short) is cut back to the last checked line, and the
///   cut synced. It is never closed with a newline.
/// - A file shorter than the mark (`receipt_archive_short`), or a complete line after the mark
///   that is not the next row's (`receipt_archive_unexpected`), is a fault.
/// - With no mark row, a non-empty file is refused (`archive_unmarked`) and left exactly as it
///   is, unless all of it is whole lines of this batch, proven from its first byte (a pass that
///   stopped before forgetting them). A torn line in an unmarked file is refused too. Adopting
///   an older file is the operator's act: move it aside, and the next pass starts a new one.
/// - The file is read through a second descriptor that must be the same file (device and
///   inode) as the one appended to. The length returned is the proven lines plus what was
///   appended, never the file's own length.
/// - A sync that fails (`receipt_archive_sync`) returns nothing to forget, even when every line
///   was already there; the next pass checks and syncs again.
pub(crate) fn archive_staged(db: &Connection, path: &Path, now: f64) -> Result<Option<(Vec<i64>, u64)>> {
    let mut statement = db.prepare(
        "SELECT seq,kind,case_id,fingerprint,decided_at,case_receipt FROM manager_front_receipt_archive ORDER BY seq LIMIT ?1",
    )?;
    let rows: Vec<Staged> = statement
        .query_map([ARCHIVE_BATCH], |r| {
            let receipt: String = r.get(5)?;
            Ok(Staged {
                seq: r.get(0)?,
                kind: r.get(1)?,
                case_id: r.get(2)?,
                fingerprint: r.get(3)?,
                decided_at: r.get(4)?,
                hash: spud_proto::digest::sha256_hex(receipt.as_bytes()).as_str().to_owned(),
                receipt: serde_json::from_str::<Value>(&receipt).unwrap_or(Value::String(receipt)),
            })
        })?
        .collect::<std::result::Result<_, _>>()?;
    drop(statement);
    if rows.is_empty() {
        return Ok(None);
    }
    let parent = path.parent().ok_or(crate::Error::new("receipt_archive_write"))?;
    let marked = mark(db)?;
    let committed = marked.unwrap_or(0);
    // A line that is not this batch's: with no mark row the file is not one this archive owns.
    let foreign = || crate::Error::new(if marked.is_none() { "archive_unmarked" } else { "receipt_archive_unexpected" });
    let exists = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(crate::Error::new("receipt_archive_read")),
        Ok(_) => true,
    };
    if !exists && committed > 0 {
        return Err(crate::Error::new("receipt_archive_short"));
    }
    let mut file = spud_store::fs::open_private_append(path)?;
    let opened = file.metadata().map_err(|_| crate::Error::new("receipt_archive_read"))?;
    let len = opened.len();
    if len < committed {
        return Err(crate::Error::new("receipt_archive_short"));
    }
    if len - committed > TAIL_MAX {
        return Err(foreign());
    }
    // Everything after the mark, read whole.
    let mut after = vec![0u8; usize::try_from(len - committed).unwrap_or(0)];
    {
        use std::os::unix::fs::MetadataExt;
        let reader = spud_store::fs::open_regular_reader(path)?;
        let read_meta = reader.metadata().map_err(|_| crate::Error::new("receipt_archive_read"))?;
        if (read_meta.dev(), read_meta.ino()) != (opened.dev(), opened.ino()) || read_meta.len() != len {
            return Err(crate::Error::new("receipt_archive_unexpected"));
        }
        let mut read = 0;
        while read < after.len() {
            let slot = after.get_mut(read..).unwrap_or_default();
            match reader.read_at(slot, committed + read as u64) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(_) => return Err(crate::Error::new("receipt_archive_read")),
            }
        }
        if read != after.len() {
            return Err(crate::Error::new("receipt_archive_read"));
        }
    }
    // The rows already proven after the mark, in order, and where the last of them ends.
    let mut found = 0;
    let mut boundary = 0;
    let mut rest = after.as_slice();
    while let Some(end) = rest.iter().position(|b| *b == b'\n') {
        let line = rest.get(..end).unwrap_or_default();
        if !rows.get(found).is_some_and(|row| row.matches(line)) {
            return Err(foreign());
        }
        found += 1;
        boundary += end + 1;
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    let boundary = committed + boundary as u64;
    if boundary < len && marked.is_none() {
        // A torn line in a file with no mark is not proven to be this batch's: never cut.
        return Err(foreign());
    }
    if boundary < len {
        // A line cut short: cut it back to the last whole line and make the cut durable.
        file.set_len(boundary).map_err(|_| crate::Error::new("receipt_archive_write"))?;
        synced(file.sync_all())?;
    }
    let mut out = Vec::new();
    for row in rows.get(found..).unwrap_or_default() {
        out.extend_from_slice(&row.line(now));
    }
    if !out.is_empty() {
        file.write_all(&out).map_err(|_| crate::Error::new("receipt_archive_write"))?;
    }
    synced(file.sync_data())?;
    synced(spud_store::fs::sync_dir(parent).map_err(|_| std::io::Error::other("sync_dir")))?;
    let length = boundary + out.len() as u64;
    if file.metadata().map_err(|_| crate::Error::new("receipt_archive_read"))?.len() != length {
        return Err(crate::Error::new("receipt_archive_unexpected"));
    }
    Ok(Some((rows.iter().map(|r| r.seq).collect(), length)))
}

/// Delete staged rows proven in the archive file and record its new committed length, in the
/// caller's transaction.
pub(crate) fn forget_staged(db: &Connection, seqs: &[i64], length: u64) -> Result<()> {
    for seq in seqs {
        db.execute("DELETE FROM manager_front_receipt_archive WHERE seq=?1", [seq])?;
    }
    db.execute(
        "INSERT INTO manager_front_receipt_mark(id,length) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET length=excluded.length",
        [i64::try_from(length).unwrap_or(i64::MAX)],
    )?;
    Ok(())
}

/// The four triggers that stage a receipt as it leaves its table.
const TRIGGERS: [&str; 4] = [
    "manager_front_receipt_keep_delete",
    "manager_front_receipt_keep_update",
    "manager_front_receipt_keep_replace",
    "manager_front_unscreened_keep",
];

fn triggers_present(db: &Connection) -> Result<i64> {
    let mut n = 0;
    for name in TRIGGERS {
        n += db.query_row("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name=?1", [name], |r| r.get::<_, i64>(0))?;
    }
    Ok(n)
}

/// Most passes a drain makes over the staging table (each archives at most a batch).
const DRAIN_PASSES: u32 = 10_000;

/// Begin an exclusive transaction; a database another process holds is `state_in_use`.
fn exclusive(conn: &mut Connection) -> Result<spud_store::rusqlite::Transaction<'_>> {
    use spud_store::rusqlite::{ErrorCode, TransactionBehavior};
    conn.transaction_with_behavior(TransactionBehavior::Exclusive).map_err(|e| match e.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => crate::Error::new("state_in_use"),
        _ => e.into(),
    })
}

/// The receipt-aware drain for a full legacy restore (`spudd receipt-drain`), offline, with the
/// manager and every other writer stopped. The queue's exclusive lock is taken first (refused
/// with `state_in_use` while another process holds the queue) and kept to the end (EXCLUSIVE
/// locking mode), so nothing interleaves with it.
///
/// 1. Every held receipt (the forward attachments and the not-screened rows) is staged, by the
///    same triggers that stage them in service, in one transaction. That transaction commits only
///    when all four triggers are there and the rows it staged number exactly the rows it cleared
///    (`receipt_drain_unproven` otherwise, rolled back).
/// 2. Staging is written to the archive file and forgotten a batch at a time, exactly as in
///    service ([`archive_staged`], [`forget_staged`]): proven and synced before anything is
///    forgotten, each batch committed.
/// 3. The attachments, the not-screened rows and staging must be empty
///    (`receipt_drain_incomplete` otherwise); only then, with `drop_triggers`, are the four
///    triggers dropped. Every table stays. Nothing is dropped in place of draining.
pub(crate) fn drain(conn: &mut Connection, path: &Path, now: f64, drop_triggers: bool) -> Result<Value> {
    // Never wait for the lock: a queue another connection holds is `state_in_use` at once.
    conn.busy_timeout(std::time::Duration::ZERO)?;
    conn.execute_batch("PRAGMA locking_mode=EXCLUSIVE")?;
    let tx = exclusive(conn)?;
    if !crate::front_store::table_exists(&tx, "manager_front_receipt_archive")? {
        tx.commit()?;
        return Ok(json!({"status": "ok", "receipt_tables": false}));
    }
    // Staging is proven before anything held is cleared: with any receipt held, all four
    // triggers must be there, and the rows staged in this transaction must number exactly the
    // held rows cleared. Otherwise `receipt_drain_unproven`, and the transaction is rolled back
    // (dropped uncommitted), so every held row stays.
    let (held_forward, held_unscreened, staged_before) = counts(&tx)?;
    if held_forward + held_unscreened > 0 && triggers_present(&tx)? != TRIGGERS.len() as i64 {
        return Err(crate::Error::new("receipt_drain_unproven"));
    }
    let forward = tx.execute("UPDATE manager_front_answers SET case_receipt=NULL WHERE case_receipt IS NOT NULL", [])?;
    let unscreened = tx.execute("DELETE FROM manager_front_unscreened", [])?;
    let cleared = i64::try_from(forward + unscreened).unwrap_or(i64::MAX);
    if cleared != held_forward + held_unscreened || staged(&tx)? - staged_before != cleared {
        return Err(crate::Error::new("receipt_drain_unproven"));
    }
    tx.commit()?;
    let mut archived = 0;
    let mut passes = 0;
    loop {
        passes += 1;
        if passes > DRAIN_PASSES {
            return Err(crate::Error::new("receipt_drain_incomplete"));
        }
        let tx = exclusive(conn)?;
        let Some((seqs, length)) = archive_staged(&tx, path, now)? else {
            tx.commit()?;
            break;
        };
        forget_staged(&tx, &seqs, length)?;
        tx.commit()?;
        archived += seqs.len();
    }
    let tx = exclusive(conn)?;
    let left = counts(&tx)?;
    if left != (0, 0, 0) {
        return Err(crate::Error::new("receipt_drain_incomplete"));
    }
    if drop_triggers {
        for name in TRIGGERS {
            tx.execute_batch(&format!("DROP TRIGGER IF EXISTS {name};"))?;
        }
    }
    let triggers = triggers_present(&tx)?;
    let length = mark(&tx)?;
    tx.commit()?;
    Ok(json!({
        "status": "ok", "receipt_tables": true,
        "staged_before": staged_before, "staged_from_forward": forward, "staged_from_not_screened": unscreened,
        "archived": archived, "archive_length": length,
        "held_forward": left.0, "held_not_screened": left.1, "staged": left.2, "triggers_left": triggers,
    }))
}

/// When line 1 was last asked (`max(asked_at)`), for the case route's health.
pub(crate) fn last_asked_at(db: &Connection) -> Result<Option<f64>> {
    if !crate::front_store::table_exists(db, "manager_front_answers")? {
        return Ok(None);
    }
    Ok(db.query_row("SELECT max(asked_at) FROM manager_front_answers", [], |r| r.get(0)).optional()?.flatten())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::front_store;
    use spud_ai::front_line::{Thresholds, clear_case, parse_answer};
    use std::collections::BTreeSet;

    #[test]
    fn case_playbook_pressure_keeps_high_severity_and_counts_each_eviction() {
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        prepare_playbook(&db).unwrap();
        for n in 0..34 {
            let id = format!("case-{n}");
            let row = Row { case_id: &id, fingerprint: "revision", outcome: "passed_on", ..Default::default() };
            front_store::record(&db, &row, n as f64).unwrap();
            let severity = if n == 0 { "critical" } else { "low" };
            let body = json!({"case":{"severity":severity}});
            db.execute(
                "UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id=?2",
                params![body.to_string(), id],
            )
            .unwrap();
            offer_playbook(&db, &row, "doc").unwrap();
            if n == 1 {
                db.execute("UPDATE manager_front_answers SET playbook_state='asked' WHERE case_id=?1", [&id]).unwrap();
            }
        }
        let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT count(*) FROM manager_playbook_inputs"), 32);
        assert_eq!(count("SELECT count(*) FROM manager_playbook_inputs WHERE case_id='case-0'"), 1);
        assert_eq!(
            count(
                "SELECT count(*) FROM manager_front_answers WHERE case_id IN ('case-2','case-3') AND playbook_state='input_evicted'"
            ),
            2
        );
        assert_eq!(crate::queue_budget::evicted(&db).unwrap()["manager_playbook_inputs"], 2);
    }

    #[test]
    fn case_receipt_requires_the_successful_forward_on_its_revision() {
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        let fixtures: Value =
            serde_json::from_str(include_str!("../../../spud-ai/tests/fixtures/verdict-ev2-qualify.json")).unwrap();
        let mut evidence = fixtures["cases"][0]["evidence"].clone();
        let doc = EvidenceV2::from_slice(evidence.to_string().as_bytes()).unwrap();
        let case_id = doc.seed_id();
        let first_projection = projection(&doc, case_id).unwrap();
        assert!(projection(&doc, "other-case").is_none());
        assert_eq!(first_projection["evidence"].as_object().unwrap().len(), 1);
        assert!(!first_projection.to_string().contains(case_id));
        let wire = json!({"status":"ok", "model":"screen", "elapsed_seconds":1.0, "decision":{
            "form":"evidence_v2", "disposition":{"choice":"suspicious","confidence":1.0,
                "probabilities":{"expected_activity":0.0,"suspicious":1.0,"needs_review":0.0,"insufficient_evidence":0.0}},
            "rule_assessment":{"choice":"consistent","confidence":1.0,
                "probabilities":{"consistent":1.0,"inconsistent":0.0,"not_assessed":0.0}}
        }});
        let answer = parse_answer(&serde_json::from_value(wire.clone()).unwrap(), "screen").unwrap();
        let pass = clear_case(&doc, &answer, &Thresholds::default()).unwrap();
        let row = Row {
            case_id,
            fingerprint: doc.fingerprint(),
            outcome: "passed_on",
            code: pass.code(),
            model: Some("screen"),
            answer: Some(&answer),
            answered_at: Some(1.0),
            ..Default::default()
        };

        let read = |revision: &str| -> Option<String> {
            db.query_row(
                "SELECT case_receipt FROM manager_front_answers WHERE case_id=?1 AND fingerprint=?2",
                params![case_id, revision],
                |r| r.get(0),
            )
            .unwrap()
        };
        front_store::record(&db, &row, 1.0).unwrap();
        capture(&db, &row, Clearing::Cleared, first_projection.clone(), None).unwrap();
        assert_eq!(read(doc.fingerprint()), None);
        capture(&db, &row, pass, first_projection.clone(), None).unwrap();
        let first = read(doc.fingerprint()).unwrap();
        capture(&db, &row, pass, first_projection.clone(), None).unwrap();
        assert_eq!(read(doc.fingerprint()).as_ref(), Some(&first));
        let new_severity = if first_projection["severity"] == "low" { "high" } else { "low" };
        for item in evidence["items"].as_array_mut().unwrap() {
            item["severity"] = new_severity.into();
        }
        let revised = EvidenceV2::from_slice(evidence.to_string().as_bytes()).unwrap();
        let changed = Row { fingerprint: revised.fingerprint(), ..row.clone() };
        front_store::record(&db, &changed, 2.0).unwrap();
        capture(&db, &changed, pass, first_projection.clone(), None).unwrap();
        assert_eq!(read(revised.fingerprint()), None);
        let failed = Row { outcome: "refused", code: "inference_deadline", ..changed.clone() };
        front_store::record(&db, &failed, 3.0).unwrap();
        let next = projection(&revised, case_id).unwrap();
        capture(&db, &changed, pass, next.clone(), None).unwrap();
        assert_eq!(read(revised.fingerprint()), None);
        front_store::record(&db, &changed, 4.0).unwrap();
        db.execute_batch("SAVEPOINT capacity").unwrap();
        for n in 1..MAX_ATTACHMENTS {
            let id = format!("retained-{n}");
            front_store::record(&db, &Row { case_id: &id, ..row.clone() }, 1.0).unwrap();
            db.execute("UPDATE manager_front_answers SET case_receipt='{}' WHERE case_id=?1", [id]).unwrap();
        }
        capture(&db, &changed, pass, next.clone(), None).unwrap();
        assert!(read(revised.fingerprint()).is_none());
        assert_eq!(read(doc.fingerprint()).as_ref(), Some(&first));
        assert_eq!(crate::queue_budget::evicted(&db).unwrap()["front_receipt_admission"], 1);
        db.execute_batch("ROLLBACK TO capacity; RELEASE capacity").unwrap();
        let legacy: Value = serde_json::from_str(&first).unwrap();
        assert_eq!(legacy["model_provenance"], "unattested");
        assert!(legacy.get("served_revision").is_none());
        let claim = spud_ai::front_line::ServingClaim {
            request_sha256: "c".repeat(64),
            revision: revised.fingerprint().into(),
            profile_sha256: "d".repeat(64),
            served_revision: spud_ai::profiles::ModelRevision {
                weights_sha256: spud_proto::digest::sha256_hex(b"weights"),
                serving_bundle_sha256: spud_proto::digest::sha256_hex(b"bundle"),
                weights_catalog: false,
                serving_catalog: false,
            },
        };
        capture(&db, &changed, pass, next.clone(), Some(&claim)).unwrap();
        assert!(read(revised.fingerprint()).is_none());
        let pinned = Row { profile_sha256: Some(&claim.profile_sha256), ..changed };
        front_store::record(&db, &pinned, 5.0).unwrap();
        // A full cap's worth of genuine attested clears leaves their decisions visible
        // and still admits the next eligible forward.
        let mut low = evidence.clone();
        for item in low["items"].as_array_mut().unwrap() {
            item["severity"] = "low".into();
        }
        let mut clear_wire = wire;
        clear_wire["decision"]["disposition"] = json!({"choice":"expected_activity","confidence":1.0,
            "probabilities":{"expected_activity":1.0,"suspicious":0.0,"needs_review":0.0,"insufficient_evidence":0.0}});
        let clear_answer = parse_answer(&serde_json::from_value(clear_wire).unwrap(), "screen").unwrap();
        for n in 0..MAX_ATTACHMENTS {
            low["items"][0]["event_id"] = format!("evt-{n:064x}").into();
            let doc = EvidenceV2::from_slice(low.to_string().as_bytes()).unwrap();
            let clear = clear_case(&doc, &clear_answer, &Thresholds::default()).unwrap();
            assert!(clear.cleared());
            let row = Row { case_id: doc.seed_id(), fingerprint: doc.fingerprint(), outcome: "would_clear",
                code: clear.code(), answer: Some(&clear_answer), ..pinned.clone() };
            let request = spud_ai::front_line::attested_request(&doc, "screen").unwrap();
            let attestation = spud_ai::front_line::ServingClaim {
                revision: doc.fingerprint().into(), profile_sha256: claim.profile_sha256.clone(),
                request_sha256: spud_proto::digest::digest_value(&request).as_str().into(), served_revision: claim.served_revision.clone(),
            };
            front_store::record(&db, &row, 5.0).unwrap();
            capture(&db, &row, clear, projection(&doc, doc.seed_id()).unwrap(), Some(&attestation)).unwrap();
        }
        assert_eq!(db.query_row("SELECT count(*) FROM manager_front_answers WHERE outcome='would_clear' AND case_receipt IS NULL",
            [], |r| r.get::<_, i64>(0)).unwrap(), MAX_ATTACHMENTS);
        capture(&db, &pinned, pass, next, Some(&claim)).unwrap();
        let bound: Value = serde_json::from_str(&read(revised.fingerprint()).unwrap()).unwrap();
        assert_eq!(bound["served_revision"], json!(claim.served_revision));
        assert_eq!(bound["qualification"], "pending");
        assert_eq!(bound["request_sha256"], claim.request_sha256);
        assert_eq!(bound["model_provenance"], "gate_attested");
        assert_eq!(bound["production_eligible"], false);
        assert_eq!(read(doc.fingerprint()).unwrap(), first);
    }

    /// L5: in a pool with one free slot, a receipt already held (same case and revision) is no
    /// new receipt: it is not admitted again, counts no admission refusal and leaves the slot,
    /// which a new receipt then takes.
    #[test]
    fn a_duplicate_uses_no_room_in_a_one_slot_pool() {
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        let fixtures: Value =
            serde_json::from_str(include_str!("../../../spud-ai/tests/fixtures/verdict-ev2-qualify.json")).unwrap();
        let docs: Vec<EvidenceV2> = (0..2)
            .map(|n| EvidenceV2::from_slice(fixtures["cases"][n]["evidence"].to_string().as_bytes()).unwrap())
            .collect();
        let (one, two) = (docs[0].seed_id().to_owned(), docs[1].seed_id().to_owned());
        assert_ne!(one, two);
        let (p1, p2) = (projection(&docs[0], &one).unwrap(), projection(&docs[1], &two).unwrap());
        assert!(capture_unscreened(&db, &one, p1.clone(), "budget", Severity::Low, 1.0).unwrap());
        for n in 0..MAX_UNSCREENED - 2 {
            db.execute(
                "INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt) VALUES(?1,'rev',0,'budget','{}')",
                [format!("held-{n}")],
            )
            .unwrap();
        }
        assert_eq!(counts(&db).unwrap().1, MAX_UNSCREENED - 1, "one slot free");
        assert!(unscreened_held(&db, &one, &p1).unwrap() && !unscreened_held(&db, &two, &p2).unwrap());
        let refused = || crate::queue_budget::evicted(&db).unwrap().get("front_unscreened_admission").copied().unwrap_or(0);
        assert!(!capture_unscreened(&db, &one, p1.clone(), "budget", Severity::Low, 2.0).unwrap());
        assert_eq!((counts(&db).unwrap().1, refused()), (MAX_UNSCREENED - 1, 0), "the duplicate used no room");
        assert!(capture_unscreened(&db, &two, p2.clone(), "budget", Severity::Low, 2.0).unwrap());
        assert_eq!((counts(&db).unwrap().1, refused()), (MAX_UNSCREENED, 0));
    }

    /// Archive then prune at the bound: a stop between writing the file and forgetting the staged
    /// rows loses nothing, and the run again writes no line twice.
    #[test]
    fn receipts_are_archived_before_they_leave_and_a_crash_between_copy_and_delete_loses_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(ARCHIVE_NAME);
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        let receipt = |n: i64| format!("{{\"id\":\"r{n}\",\"outcome\":\"forward\"}}");
        // A full set of forward receipts, decided an hour apart.
        for n in 0..MAX_ATTACHMENTS {
            let id = format!("case-{n}");
            let row = Row { case_id: &id, fingerprint: "rev", outcome: "passed_on", code: "passed_on", ..Default::default() };
            front_store::record(&db, &row, n as f64 * 3600.0).unwrap();
            db.execute("UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id=?2", params![receipt(n), id]).unwrap();
        }
        db.execute(
            "INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt) VALUES('u','rev',0,'budget','{\"id\":\"u\"}')",
            [],
        )
        .unwrap();
        assert_eq!(counts(&db).unwrap(), (MAX_ATTACHMENTS, 1, 0));
        // Keep 100 hours at hour 130: receipts decided before hour 30 leave (30 forward, 1 not screened).
        let now = 130.0 * 3600.0;
        assert_eq!(prune(&db, now, 100).unwrap(), 31);
        assert_eq!(counts(&db).unwrap(), (MAX_ATTACHMENTS - 30, 0, 31));
        // A row replaced and a row removed by the table's own bounds are staged too.
        db.execute("DELETE FROM manager_front_answers WHERE case_id='case-40'", []).unwrap();
        let replaced = Row { case_id: "case-41", fingerprint: "rev", outcome: "refused", code: "busy", ..Default::default() };
        front_store::record(&db, &replaced, now).unwrap();
        assert_eq!(counts(&db).unwrap(), (MAX_ATTACHMENTS - 32, 0, 33));
        // The first batch is written and synced, then the manager stops before forgetting it.
        let first = archive_staged(&db, &path, now).unwrap().unwrap();
        assert_eq!(first.0.len(), ARCHIVE_BATCH as usize);
        let lines = |p: &Path| std::fs::read_to_string(p).unwrap().lines().filter(|l| !l.is_empty()).count();
        assert_eq!(lines(&path), ARCHIVE_BATCH as usize);
        assert_eq!(first.1, std::fs::metadata(&path).unwrap().len());
        // After the restart: the same rows are proven in the file and not written again.
        let again = archive_staged(&db, &path, now + 1.0).unwrap().unwrap();
        assert_eq!(again, first);
        assert_eq!(lines(&path), ARCHIVE_BATCH as usize);
        forget_staged(&db, &again.0, again.1).unwrap();
        assert_eq!(mark(&db).unwrap(), Some(again.1));
        // A line cut short by a stop mid-write is cut back, and its row written whole.
        let mut file = spud_store::fs::open_private_append(&path).unwrap();
        file.write_all(b"{\"schema\":\"spudguard.case-receipt-archive.v1\",\"kind\":\"forw").unwrap();
        drop(file);
        while let Some((done, length)) = archive_staged(&db, &path, now + 2.0).unwrap() {
            forget_staged(&db, &done, length).unwrap();
        }
        assert_eq!(counts(&db).unwrap(), (MAX_ATTACHMENTS - 32, 0, 0));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.ends_with('\n'));
        let parsed: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(parsed.len(), 33, "every receipt that left is in the archive once, and no torn line is left");
        assert_eq!(mark(&db).unwrap(), Some(text.len() as u64));
        let ids: BTreeSet<String> = parsed.iter().map(|v| v["receipt"]["id"].as_str().unwrap().to_owned()).collect();
        assert_eq!(ids.len(), 33);
        assert!(ids.contains("u") && ids.contains("r40") && ids.contains("r41") && ids.contains("r0") && ids.contains("r29"));
        assert!(parsed.iter().all(|v| v["schema"] == ARCHIVE_SCHEMA));
        // At the staging bound nothing more leaves and no new receipt is admitted.
        db.execute_batch("CREATE TEMP TABLE n(x); WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<256) INSERT INTO n SELECT i FROM c;").unwrap();
        db.execute("INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt) SELECT 'forward','x','y',0,'{}' FROM n", []).unwrap();
        assert_eq!(prune(&db, now * 10.0, 1).unwrap(), 0);
        assert_eq!(counts(&db).unwrap().0, MAX_ATTACHMENTS - 32);
        // A file shorter than its committed length is a fault, and nothing is forgotten.
        let file = spud_store::fs::open_private_append(&path).unwrap();
        file.set_len(text.len() as u64 - 1).unwrap();
        drop(file);
        assert_eq!(archive_staged(&db, &path, now).unwrap_err().code(), "receipt_archive_short");
        assert_eq!(counts(&db).unwrap().2, 256);
    }

    fn staged_rows(db: &Connection, ids: std::ops::Range<i64>) {
        for n in ids {
            db.execute(
                "INSERT INTO manager_front_receipt_archive(kind,case_id,fingerprint,decided_at,case_receipt) VALUES('forward',?1,'rev',0,?2)",
                params![format!("case-{n}"), format!("{{\"id\":\"r{n}\"}}")],
            )
            .unwrap();
        }
    }

    /// K1: a sync that fails after a complete append proves nothing, however often it is retried;
    /// once sync works again every receipt is recoverable, each once. A torn line is cut back, and
    /// a complete line that is not the next row's stops the archive.
    #[test]
    fn nothing_is_forgotten_before_the_archive_and_its_folder_are_synced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(ARCHIVE_NAME);
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        staged_rows(&db, 0..3);
        let lines = |p: &Path| std::fs::read_to_string(p).unwrap().lines().count();
        FAIL_SYNC.with(|f| f.set(true));
        assert_eq!(archive_staged(&db, &path, 1.0).unwrap_err().code(), "receipt_archive_sync");
        assert_eq!(lines(&path), 3, "the append was complete");
        // The retry, sync still failing: the lines are proven but not synced, so staging stays.
        assert_eq!(archive_staged(&db, &path, 2.0).unwrap_err().code(), "receipt_archive_sync");
        assert_eq!((lines(&path), counts(&db).unwrap().2, mark(&db).unwrap()), (3, 3, None));
        // Sync restored: every receipt is recoverable, once.
        FAIL_SYNC.with(|f| f.set(false));
        let (done, length) = archive_staged(&db, &path, 3.0).unwrap().unwrap();
        assert_eq!((done.len(), lines(&path)), (3, 3));
        forget_staged(&db, &done, length).unwrap();
        assert_eq!((counts(&db).unwrap().2, mark(&db).unwrap()), (0, Some(length)));
        // A torn line after the mark: cut back, never closed with a newline.
        staged_rows(&db, 3..5);
        let mut file = spud_store::fs::open_private_append(&path).unwrap();
        file.write_all(b"{\"schema\":\"spudguard.case-rec").unwrap();
        drop(file);
        let (done, length) = archive_staged(&db, &path, 4.0).unwrap().unwrap();
        forget_staged(&db, &done, length).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let ids: Vec<String> = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["receipt"]["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, ["r0", "r1", "r2", "r3", "r4"]);
        assert_eq!(text.len() as u64, length);
        // A complete line after the mark that is not the next row's: a fault, nothing forgotten.
        staged_rows(&db, 5..6);
        let mut file = spud_store::fs::open_private_append(&path).unwrap();
        file.write_all(b"{\"schema\":\"spudguard.case-receipt-archive.v1\",\"kind\":\"forward\"}\n").unwrap();
        drop(file);
        assert_eq!(archive_staged(&db, &path, 5.0).unwrap_err().code(), "receipt_archive_unexpected");
        assert_eq!(counts(&db).unwrap().2, 1);
        assert_eq!(mark(&db).unwrap(), Some(length));
    }

    /// L1: an archive file with no mark row holding a receipt archived and forgotten elsewhere
    /// (written before marks, or a file adopted by mistake). The pass fails with
    /// `archive_unmarked` and changes nothing, a torn line included; once the operator moves the
    /// file aside, the next pass starts a new one. The original bytes survive both.
    #[test]
    fn an_unmarked_archive_is_refused_and_never_cut() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(ARCHIVE_NAME);
        let older = Connection::open_in_memory().unwrap();
        front_store::prepare(&older).unwrap();
        prepare(&older).unwrap();
        staged_rows(&older, 9..10);
        let (done, length) = archive_staged(&older, &path, 1.0).unwrap().unwrap();
        forget_staged(&older, &done, length).unwrap();
        let original = std::fs::read(&path).unwrap();
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        staged_rows(&db, 0..1);
        assert_eq!(mark(&db).unwrap(), None);
        // The pass that fails: a fixed fault, no byte changed, staging kept, no mark.
        assert_eq!(archive_staged(&db, &path, 2.0).unwrap_err().code(), "archive_unmarked");
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!((counts(&db).unwrap().2, mark(&db).unwrap()), (1, None));
        // A torn line after it: never cut.
        let mut file = spud_store::fs::open_private_append(&path).unwrap();
        file.write_all(b"{\"schema\":\"spudguard.case-rec").unwrap();
        drop(file);
        let torn = std::fs::read(&path).unwrap();
        assert_eq!(archive_staged(&db, &path, 2.0).unwrap_err().code(), "archive_unmarked");
        assert_eq!(std::fs::read(&path).unwrap(), torn);
        spud_store::fs::open_private_append(&path).unwrap().set_len(original.len() as u64).unwrap();
        // The operator moves the file aside: the pass that succeeds starts a new file.
        let aside = dir.path().join("case-receipts.archive.jsonl.before-mark");
        std::fs::rename(&path, &aside).unwrap();
        let (done, length) = archive_staged(&db, &path, 3.0).unwrap().unwrap();
        forget_staged(&db, &done, length).unwrap();
        assert_eq!(std::fs::read(&aside).unwrap(), original);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["receipt"]["id"].clone()).collect::<Vec<_>>(), [json!("r0")]);
        assert_eq!((mark(&db).unwrap(), counts(&db).unwrap().2), (Some(text.len() as u64), 0));
        // This batch's own whole lines with no mark are adopted (see the sync test), but a torn
        // line after them is not proven: refused, the file unchanged.
        let other = dir.path().join("second.jsonl");
        let fresh = Connection::open_in_memory().unwrap();
        front_store::prepare(&fresh).unwrap();
        prepare(&fresh).unwrap();
        staged_rows(&fresh, 1..3);
        FAIL_SYNC.with(|f| f.set(true));
        assert_eq!(archive_staged(&fresh, &other, 4.0).unwrap_err().code(), "receipt_archive_sync");
        FAIL_SYNC.with(|f| f.set(false));
        let mut file = spud_store::fs::open_private_append(&other).unwrap();
        file.write_all(b"{\"schema\":\"spudguard.case-rec").unwrap();
        drop(file);
        let before = std::fs::read(&other).unwrap();
        assert_eq!(archive_staged(&fresh, &other, 5.0).unwrap_err().code(), "archive_unmarked");
        assert_eq!(std::fs::read(&other).unwrap(), before);
        assert_eq!((counts(&fresh).unwrap().2, mark(&fresh).unwrap()), (2, None));
    }

    /// L2: a line written by a pass that stopped before forgetting, then the staged row's
    /// decision time changes while the receipt (the payload) is the same: a fault, the file and
    /// staging kept. A line with one field more is a fault too. Unchanged again, it is proven.
    #[test]
    fn a_changed_envelope_field_is_a_fault() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(ARCHIVE_NAME);
        let db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        staged_rows(&db, 0..1);
        let (done, length) = archive_staged(&db, &path, 1.0).unwrap().unwrap();
        forget_staged(&db, &done, length).unwrap();
        staged_rows(&db, 1..2);
        FAIL_SYNC.with(|f| f.set(true));
        assert_eq!(archive_staged(&db, &path, 2.0).unwrap_err().code(), "receipt_archive_sync");
        FAIL_SYNC.with(|f| f.set(false));
        let written = std::fs::read(&path).unwrap();
        db.execute("UPDATE manager_front_receipt_archive SET decided_at=5 WHERE case_id='case-1'", []).unwrap();
        assert_eq!(archive_staged(&db, &path, 3.0).unwrap_err().code(), "receipt_archive_unexpected");
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert_eq!((counts(&db).unwrap().2, mark(&db).unwrap()), (1, Some(length)));
        db.execute("UPDATE manager_front_receipt_archive SET decided_at=0 WHERE case_id='case-1'", []).unwrap();
        // One field more in the line after the mark.
        let tail = String::from_utf8(written.get(length as usize..).unwrap().to_vec()).unwrap();
        let mut value: Value = serde_json::from_str(tail.trim_end()).unwrap();
        value["extra"] = json!(1);
        let mut changed = written.get(..length as usize).unwrap().to_vec();
        changed.extend_from_slice(format!("{value}\n").as_bytes());
        spud_store::fs::open_private_append(&path).unwrap().set_len(length).unwrap();
        spud_store::fs::open_private_append(&path).unwrap().write_all(format!("{value}\n").as_bytes()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        assert_eq!(archive_staged(&db, &path, 3.0).unwrap_err().code(), "receipt_archive_unexpected");
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        spud_store::fs::open_private_append(&path).unwrap().set_len(length).unwrap();
        spud_store::fs::open_private_append(&path).unwrap().write_all(written.get(length as usize..).unwrap()).unwrap();
        // Unchanged again: proven, not written twice.
        let (done, again) = archive_staged(&db, &path, 4.0).unwrap().unwrap();
        assert_eq!((done.len(), std::fs::read(&path).unwrap()), (1, written.clone()));
        assert_eq!(again, written.len() as u64);
    }

    /// L4: on a scratch queue file with one attachment held, a drain with a staging trigger
    /// missing, or with one that stages nothing, refuses (`receipt_drain_unproven`) and the held
    /// row stays; a drain while another connection holds the queue refuses at once
    /// (`state_in_use`); with all four triggers and the queue free, it drains.
    #[test]
    fn a_drain_proves_staging_before_clearing_and_never_waits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(ARCHIVE_NAME);
        let queue = dir.path().join("shadow-queue.sqlite");
        let receipt = "{\"id\":\"f0\"}";
        {
            let db = Connection::open(&queue).unwrap();
            front_store::prepare(&db).unwrap();
            prepare(&db).unwrap();
            let row = Row { case_id: "held", fingerprint: "rev", outcome: "passed_on", code: "passed_on", ..Default::default() };
            front_store::record(&db, &row, 1.0).unwrap();
            db.execute("UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id='held'", [receipt]).unwrap();
        }
        let held = |db: &Connection| -> (i64, i64, i64, Option<String>) {
            let (f, u, s) = counts(db).unwrap();
            (f, u, s, db.query_row("SELECT case_receipt FROM manager_front_answers WHERE case_id='held'", [], |r| r.get(0)).unwrap())
        };
        let refusals = [
            "DROP TRIGGER manager_front_receipt_keep_update",
            "DROP TRIGGER manager_front_receipt_keep_update;
             CREATE TRIGGER manager_front_receipt_keep_update AFTER UPDATE OF case_receipt ON manager_front_answers BEGIN SELECT 1; END",
        ];
        for change in refusals {
            Connection::open(&queue).unwrap().execute_batch(change).unwrap();
            let mut conn = Connection::open(&queue).unwrap();
            assert_eq!(drain(&mut conn, &path, 2.0, true).unwrap_err().code(), "receipt_drain_unproven", "{change}");
            drop(conn);
            let check = Connection::open(&queue).unwrap();
            assert_eq!(held(&check), (1, 0, 0, Some(receipt.to_owned())), "{change}");
            assert!(!path.exists());
            check.execute_batch("DROP TRIGGER IF EXISTS manager_front_receipt_keep_update").unwrap();
            prepare(&check).unwrap();
        }
        // Another connection holds the queue (a read transaction): refused at once.
        let other = Connection::open(&queue).unwrap();
        other.execute_batch("BEGIN; SELECT count(*) FROM manager_front_answers;").unwrap();
        let started = std::time::Instant::now();
        let mut conn = Connection::open(&queue).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(30)).unwrap();
        assert_eq!(drain(&mut conn, &path, 3.0, true).unwrap_err().code(), "state_in_use");
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        drop(conn);
        other.execute_batch("COMMIT").unwrap();
        assert_eq!(held(&other), (1, 0, 0, Some(receipt.to_owned())));
        drop(other);
        // All four triggers, the queue free: it drains.
        let mut conn = Connection::open(&queue).unwrap();
        let report = drain(&mut conn, &path, 4.0, true).unwrap();
        assert_eq!((report["archived"].as_i64(), report["staged_from_forward"].as_i64()), (Some(1), Some(1)));
        assert_eq!(held(&conn), (0, 0, 0, None));
    }

    /// K7/K8: the drain archives every held and staged receipt durably, leaves the three sets
    /// empty, and drops the triggers only after that.
    #[test]
    fn a_receipt_drain_archives_every_held_and_staged_receipt_then_drops_the_triggers() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join(ARCHIVE_NAME);
        let mut db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        prepare(&db).unwrap();
        for n in 0..40 {
            let id = format!("held-{n}");
            let row = Row { case_id: &id, fingerprint: "rev", outcome: "passed_on", code: "passed_on", ..Default::default() };
            front_store::record(&db, &row, 1.0).unwrap();
            db.execute("UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id=?2", params![format!("{{\"id\":\"f{n}\"}}"), id])
                .unwrap();
        }
        for n in 0..5 {
            db.execute(
                "INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt) VALUES(?1,'rev',0,'budget',?2)",
                params![format!("u-{n}"), format!("{{\"id\":\"u{n}\"}}")],
            )
            .unwrap();
        }
        staged_rows(&db, 0..3);
        assert_eq!(counts(&db).unwrap(), (40, 5, 3));
        let report = drain(&mut db, &path, 9.0, true).unwrap();
        assert_eq!(report["archived"], 48);
        assert_eq!((report["held_forward"].as_i64(), report["staged"].as_i64(), report["triggers_left"].as_i64()), (Some(0), Some(0), Some(0)));
        assert_eq!(counts(&db).unwrap(), (0, 0, 0));
        let text = std::fs::read_to_string(&path).unwrap();
        let ids: BTreeSet<String> = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["receipt"]["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!((ids.len(), text.lines().count()), (48, 48));
        assert!(ids.contains("f39") && ids.contains("u4") && ids.contains("r2"));
        assert_eq!(report["archive_length"].as_u64(), Some(text.len() as u64));
        // A drain again finds nothing to do and fails nothing.
        assert_eq!(drain(&mut db, &path, 10.0, true).unwrap()["archived"], 0);
    }
}
