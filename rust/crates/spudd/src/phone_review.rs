//! Keep a compact list entry when a high case is archived. Its detail still comes from the
//! integrity-checked case store. Backfill older archives in bounded steps outside phone requests.
use crate::{Result, runtime::Manager};
use spud_cases::segments::{SegmentReader, read_connection};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS closings.phone_high_cases(
    id TEXT PRIMARY KEY, state TEXT NOT NULL, created REAL NOT NULL, sev TEXT NOT NULL, input TEXT NOT NULL, rule TEXT, agent TEXT
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS closings.phone_high_order ON phone_high_cases(sev,created DESC,id);
CREATE TABLE IF NOT EXISTS closings.phone_high_scan(source TEXT PRIMARY KEY, cursor INTEGER NOT NULL DEFAULT 0, done INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;";

// The locator and compact list metadata only. Event text, addresses, and original evidence
// are read from the authoritative case store when a person opens the case.
fn columns() -> String {
    format!(
        "id,state,created,json_extract(body,'$.detector_severity'),
    CASE WHEN json_extract(body,'$.manager_input')='{sensor}' THEN 'agents'
        WHEN json_extract(body,'$.manager_input')='netsensor' THEN 'netsensor'
        WHEN json_extract(body,'$.manager_input')='gateway_settings' THEN 'gateway_settings'
        WHEN json_extract(body,'$.manager_input')='dns_counters' THEN 'dns_counters'
        WHEN json_extract(body,'$.source_format')='unifi-cef-v1' THEN 'unifi'
        WHEN json_extract(body,'$.source_format')='truenas-audit-v1' THEN 'truenas'
        WHEN json_extract(body,'$.source_format')='{flow}' THEN 'flow' ELSE 'alerts' END,
    CASE WHEN length(json_extract(body,'$.signature_id')) BETWEEN 1 AND 64
        AND json_extract(body,'$.signature_id') NOT GLOB '*[^a-zA-Z0-9_-]*'
        THEN json_extract(body,'$.signature_id') END,
    CASE WHEN length(json_extract(body,'$.source_metadata.agent_id_claim')) BETWEEN 3 AND 8
        AND json_extract(body,'$.source_metadata.agent_id_claim') NOT GLOB '*[^0-9]*'
        THEN json_extract(body,'$.source_metadata.agent_id_claim') END",
        sensor = spud_console::live::SENSOR_INPUT_MARK,
        flow = crate::flow_alerts::FORMAT
    )
}

pub(super) fn open(c: &Connection) -> Result<()> {
    c.execute_batch(SCHEMA)?;
    // This trigger exists only on the manager's owning connection and only for its lifetime.
    // The archive marker, index entry and removal of the hot row commit together.
    c.execute_batch(&format!(
        "CREATE TEMP TRIGGER IF NOT EXISTS phone_archive_high AFTER INSERT ON main.archived_events
        BEGIN INSERT OR IGNORE INTO phone_high_cases SELECT {fields} FROM main.events
        WHERE id=NEW.id AND json_extract(body,'$.detector_severity') IN ('high','critical'); END;",
        fields = columns()
    ))?;
    // Versioned metadata refresh: bump `SCHEMA_VERSION_MARKER` whenever derived origin or rule
    // projections expand so previously indexed archive rows re-project cleanly in bounded steps
    // while leaving authoritative archived case evidence untouched.
    // - Missing marker row: start migration ONCE (reset existing cursors, insert marker with done=0).
    // - Marker row with done=0: migration already in progress; resume saved cursors on restart.
    // - Marker row with done=1: migration already complete; only re-scan 'archive'/'catalog' on open.
    const SCHEMA_VERSION_MARKER: &str = "schema_v2";
    let marker_done: Option<i64> = c
        .query_row("SELECT done FROM closings.phone_high_scan WHERE source=?1", [SCHEMA_VERSION_MARKER], |r| r.get(0))
        .optional()?;
    match marker_done {
        None => {
            c.execute("UPDATE closings.phone_high_scan SET cursor=0, done=0 WHERE source!=?1", [SCHEMA_VERSION_MARKER])?;
            c.execute(
                "INSERT INTO closings.phone_high_scan(source,cursor,done) VALUES(?1,0,0)",
                [SCHEMA_VERSION_MARKER],
            )?;
            c.execute_batch("INSERT OR REPLACE INTO closings.phone_high_scan(source) VALUES('archive'),('catalog');")?;
        }
        Some(0) => {
            c.execute_batch("INSERT OR IGNORE INTO closings.phone_high_scan(source) VALUES('archive'),('catalog');")?;
        }
        Some(_) => {
            c.execute_batch("INSERT OR REPLACE INTO closings.phone_high_scan(source) VALUES('archive'),('catalog');")?;
        }
    }
    Ok(())
}

pub(super) fn backfill(manager: &mut Manager) -> Result<()> {
    let c = manager.queue.0.db().conn();
    let prepared: bool =
        c.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_temp_master WHERE name='phone_archive_high')", [], |r| {
            r.get(0)
        })?;
    if !prepared {
        return Ok(());
    }
    const SCHEMA_VERSION_MARKER: &str = "schema_v2";
    let next: Option<(String, i64)> = c
        .query_row(
            "SELECT source,cursor FROM closings.phone_high_scan WHERE done=0 AND source!=?1
         ORDER BY CASE source WHEN 'archive' THEN 0 WHEN 'catalog' THEN 1 ELSE 2 END,source LIMIT 1",
            [SCHEMA_VERSION_MARKER],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((source, cursor)) = next else {
        let already_done: bool = c
            .query_row("SELECT done=1 FROM closings.phone_high_scan WHERE source=?1", [SCHEMA_VERSION_MARKER], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(false);
        if !already_done {
            let tx = manager.queue.0.db_mut().immediate()?;
            tx.execute(
                "INSERT OR REPLACE INTO closings.phone_high_scan(source,cursor,done) VALUES(?1,0,1)",
                [SCHEMA_VERSION_MARKER],
            )?;
            tx.commit()?;
        }
        return Ok(());
    };
    let directory = manager.state_dir().join("archive-segments");
    if source == "catalog" {
        let parts = if directory.join("catalog.sqlite").try_exists()? {
            SegmentReader::open(&directory, None, None)?.sealed(false)?
        } else {
            Vec::new()
        };
        let tx = manager.queue.0.db_mut().immediate()?;
        for p in parts {
            tx.execute("INSERT OR IGNORE INTO closings.phone_high_scan(source) VALUES(?1)", [p.sha256])?;
        }
        tx.execute("UPDATE closings.phone_high_scan SET done=1 WHERE source='catalog'", [])?;
        tx.commit()?;
        return Ok(());
    }
    let path = if source == "archive" {
        manager.state_dir().join("shadow-archive.sqlite")
    } else {
        // Check the catalog key before constructing a file name.
        if source.len() != 64 || !source.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(crate::Error::new("phone_review_part"));
        }
        directory.join(format!("{source}.sqlite"))
    };
    let (last, high) =
        if source == "archive" && !path.try_exists()? { (None, Vec::new()) } else { scan(&path, cursor)? };
    let tx = manager.queue.0.db_mut().immediate()?;
    for (id, state, created, severity, input, rule, agent) in high {
        tx.prepare_cached(
            "INSERT INTO closings.phone_high_cases VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET input=excluded.input, rule=excluded.rule, agent=excluded.agent",
        )?
        .execute(params![id, state, created, severity, input, rule, agent])?;
    }
    tx.execute(
        "UPDATE closings.phone_high_scan SET cursor=?2,done=?3 WHERE source=?1",
        params![source, last.unwrap_or(cursor), last.is_none()],
    )?;
    tx.commit()?;
    Ok(())
}

type IndexRow = (String, String, f64, String, String, Option<String>, Option<String>);

fn scan(path: &Path, cursor: i64) -> Result<(Option<i64>, Vec<IndexRow>)> {
    let db = read_connection(path, None)?;
    db.execute_batch("BEGIN")?;
    let last: Option<i64> = db.query_row(
        "SELECT max(rowid) FROM (SELECT rowid FROM events WHERE rowid>?1 ORDER BY rowid LIMIT 512)",
        [cursor],
        |r| r.get(0),
    )?;
    let mut high = Vec::new();
    if let Some(last) = last {
        let mut s = db.prepare(&format!("SELECT {fields} FROM events WHERE rowid>?1 AND rowid<=?2 AND json_extract(body,'$.detector_severity') IN ('high','critical')", fields = columns()))?;
        let rows = s.query_map(params![cursor, last], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
        })?;
        high = rows.collect::<std::result::Result<_, _>>()?;
    }
    Ok((last, high))
}
