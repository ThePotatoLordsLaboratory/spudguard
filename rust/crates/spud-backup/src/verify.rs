//! Read-only semantic validation before publication. Segmented stores require an
//! injected object verifier; a missing implementation fails closed.
use crate::{
    budget::Budget,
    error::{BackupError, Result, ensure},
    sqlite,
};
use spud_proto::{
    Sha256Hex, Value,
    strict::{Limits, parse},
};
use std::{collections::BTreeMap, path::Path};
fn value(text: &str, limit: usize) -> Result<Value> {
    parse(text.as_bytes(), &Limits::with_max_bytes(limit)).map_err(|e| BackupError::rejected(e.code()))
}
pub fn database(path: &Path, budget: &Budget) -> Result<()> {
    let db = sqlite::open_untrusted(path, budget, "backup_validation_deadline")?;
    ensure(sqlite::integrity_ok(&db, "main")?, "sqlite_integrity")
}
pub fn cases(path: &Path, archive: bool, budget: &Budget) -> Result<BTreeMap<String, String>> {
    let db = sqlite::open_untrusted(path, budget, "backup_validation_deadline")?;
    ensure(sqlite::integrity_ok(&db, "main")?, "sqlite_integrity")?;
    let columns = sqlite::table_columns(&db, "main", "events")?;
    // Even an empty store must be able to hold the evidence checked below.
    for required in ["id", "body", "body_digest"].into_iter().chain(archive.then_some("record_digest")) {
        ensure(columns.iter().any(|column| column == required), "snapshot_schema_surface")?;
    }
    let mut st = db.prepare("SELECT * FROM events")?;
    let mut rows = st.query([])?;
    let mut out = BTreeMap::new();
    while let Some(row) = rows.next()? {
        budget.check("backup_validation_deadline")?;
        ensure(out.len() < 100000, "snapshot_record_limit")?;
        // Check byte lengths before copying strings out of SQLite.
        for key in ["body", "result", "notification", "delivery_attempts"] {
            if let Some(i) = columns.iter().position(|s| s == key) {
                let cap = if key == "body" {
                    65536
                } else if key == "result" {
                    48000
                } else {
                    1024 * 1024
                };
                ensure(
                    row.get_ref(i)?
                        .as_bytes_or_null()
                        .map_err(|_| BackupError::rejected("case_size_limit"))?
                        .is_none_or(|v| v.len() <= cap),
                    "case_size_limit",
                )?;
            }
        }
        let mut m = sqlite::row_map(row, &columns, "archive_readback_integrity")?;
        if archive {
            let expected = m.remove("record_digest");
            ensure(
                expected.as_ref().and_then(Value::as_str) == Some(spud_proto::digest::digest_map(&m).as_str()),
                "archive_readback_integrity",
            )?;
        }
        let id = m.get("id").and_then(Value::as_str).ok_or(BackupError::rejected("queue_evidence_integrity"))?;
        let body = m.get("body").and_then(Value::as_str).ok_or(BackupError::rejected("queue_evidence_integrity"))?;
        let body = value(body, 65536)?;
        let sha =
            m.get("body_digest").and_then(Value::as_str).ok_or(BackupError::rejected("queue_evidence_integrity"))?;
        ensure(spud_proto::digest::digest_value(&body).as_str() == sha, "queue_evidence_integrity")?;
        ensure(
            body.as_object().and_then(|m| m.get("event_id")).and_then(Value::as_str) == Some(id),
            "queue_evidence_integrity",
        )?;
        if let Some(Value::String(s)) = m.get("result") {
            ensure(value(s, 48000)?.as_object().is_some(), "invalid_result")?;
        }
        ensure(out.insert(id.into(), sha.into()).is_none(), "duplicate_segment_event")?;
    }
    Ok(out)
}
pub fn ledger(path: &Path, budget: &Budget) -> Result<()> {
    let db = sqlite::open_untrusted(path, budget, "backup_validation_deadline")?;
    ensure(sqlite::integrity_ok(&db, "main")?, "sqlite_integrity")?;
    ensure(!sqlite::has_ledger_prefixes(&db, "main")?, "ledger_prefix_verifier_required")?;
    let mut previous = Sha256Hex::zero();
    let mut seq = 0_i64;
    let mut st = db.prepare("SELECT seq,kind,body,previous,hash FROM entries ORDER BY seq")?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        budget.check("backup_validation_deadline")?;
        let n: i64 = row.get(0)?;
        let kind = sqlite::text(row, 1)?.ok_or(BackupError::rejected("ledger_integrity"))?;
        ensure(
            row.get_ref(2)?.as_bytes().map_err(|_| BackupError::rejected("stored_type"))?.len() <= 1024 * 1024,
            "ledger_body_limit",
        )?;
        let body = sqlite::text(row, 2)?.ok_or(BackupError::rejected("ledger_integrity"))?;
        let prev: String = row.get(3)?;
        let hash: String = row.get(4)?;
        ensure(n == seq + 1 && prev == previous.as_str() && kind.len() <= 256, "ledger_integrity")?;
        let expected = spud_proto::digest::ledger_entry_hash_stored(&kind, &body, &previous)
            .ok_or(BackupError::rejected("ledger_integrity"))?;
        ensure(hash == expected.as_str(), "ledger_integrity")?;
        previous = expected;
        seq = n;
    }
    let head = sqlite::schema_rows(&db, "main")?.iter().any(|(_, name, _)| name.eq_ignore_ascii_case("ledger_head"));
    if head {
        // An untrusted schema need not declare a singleton or a primary key.
        let mut statement = db.prepare("SELECT id,seq,hash FROM ledger_head LIMIT 2")?;
        let mut heads = statement.query([])?;
        let row = heads.next()?.ok_or(BackupError::rejected("ledger_head_integrity"))?;
        ensure(
            sqlite::integer(row, 0)? == Some(1)
                && sqlite::integer(row, 1)? == Some(seq)
                && sqlite::text(row, 2)?.as_deref() == Some(previous.as_str())
                && heads.next()?.is_none(),
            "ledger_head_integrity",
        )?;
    }
    Ok(())
}
pub fn operator(path: &Path, budget: &Budget) -> Result<()> {
    let db = sqlite::open_untrusted(path, budget, "backup_validation_deadline")?;
    ensure(sqlite::integrity_ok(&db, "main")?, "sqlite_integrity")?;
    let mut prev = Sha256Hex::zero();
    let mut seq = 0;
    let mut st = db.prepare("SELECT seq,body,previous,hash FROM audit ORDER BY seq")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        budget.check("backup_validation_deadline")?;
        let n: i64 = r.get(0)?;
        ensure(
            r.get_ref(1)?.as_bytes().map_err(|_| BackupError::rejected("stored_type"))?.len() <= 1024 * 1024,
            "operator_audit_integrity",
        )?;
        let b: String = r.get(1)?;
        let p: String = r.get(2)?;
        let h: String = r.get(3)?;
        let body = value(&b, 1024 * 1024)?;
        let expected = spud_proto::digest::operator_audit_hash(&body, &prev);
        ensure(n == seq + 1 && p == prev.as_str() && h == expected.as_str(), "operator_audit_integrity")?;
        prev = expected;
        seq = n;
    }
    let mut st = db.prepare("SELECT body,digest FROM cases")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        budget.check("backup_validation_deadline")?;
        ensure(
            r.get_ref(0)?.as_bytes().map_err(|_| BackupError::rejected("stored_type"))?.len() <= 1024 * 1024,
            "operator_case_integrity",
        )?;
        let b: String = r.get(0)?;
        let sha: String = r.get(1)?;
        ensure(spud_proto::digest::digest_value(&value(&b, 1024 * 1024)?).as_str() == sha, "operator_case_integrity")?;
    }
    Ok(())
}
/// The members of a v1 snapshot hold what they should, and nothing that runs by itself.
pub fn snapshot(stage: &Path, operator_present: bool, budget: &Budget) -> Result<()> {
    surface(stage, operator_present, budget)?;
    content(stage, operator_present, budget)
}
/// No digest covers a schema: a trigger, view or computed column would come along unseen and act
/// in the restored store. Only plain tables and indexes are accepted, as the v2 and v3 verifier does.
pub(crate) fn surface(stage: &Path, operator_present: bool, budget: &Budget) -> Result<()> {
    let operator = operator_present.then_some("operator.sqlite");
    for name in ["queue.sqlite", "archive.sqlite", "ledger.sqlite"].into_iter().chain(operator) {
        budget.check("backup_validation_deadline")?;
        let path = stage.join(name);
        crate::snapshot::schema_surface(&path, budget)?;
        let db = sqlite::open_untrusted(&path, budget, "backup_validation_deadline")?;
        for (kind, table, _) in sqlite::schema_rows(&db, "main")? {
            if kind == "table" {
                sqlite::table_columns(&db, "main", &table)?;
            }
        }
    }
    Ok(())
}
/// The rows alone: digests, chains and cross-references.
pub(crate) fn content(stage: &Path, operator_present: bool, budget: &Budget) -> Result<()> {
    let hot = cases(&stage.join("queue.sqlite"), false, budget)?;
    let cold = cases(&stage.join("archive.sqlite"), true, budget)?;
    ensure(hot.keys().all(|id| !cold.contains_key(id)), "duplicate_segment_event")?;
    let q = sqlite::open_untrusted(&stage.join("queue.sqlite"), budget, "backup_validation_deadline")?;
    let mut st = q.prepare("SELECT id,body_digest FROM archived_events")?;
    let mut rows = st.query([])?;
    // The received schema is not trusted to declare `id` unique: a repeated
    // marker must not stand in for a cold event whose marker is missing.
    let mut markers = std::collections::BTreeSet::new();
    while let Some(r) = rows.next()? {
        budget.check("backup_validation_deadline")?;
        let id: String = r.get(0)?;
        let sha: String = r.get(1)?;
        ensure(cold.get(&id) == Some(&sha), "archived_evidence_integrity")?;
        ensure(markers.insert(id), "archived_evidence_integrity")?;
    }
    ensure(markers.len() == cold.len(), "archived_evidence_integrity")?;
    ledger(&stage.join("ledger.sqlite"), budget)?;
    if operator_present {
        operator(&stage.join("operator.sqlite"), budget)?;
    }
    Ok(())
}
