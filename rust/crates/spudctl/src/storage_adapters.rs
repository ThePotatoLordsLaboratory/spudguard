//! Offline snapshot semantics. No transport, service, migration or production CLI.
//! The backup envelope/object protocol is wired to the actual cases and core
//! validators. Catalog-only checks never treat manifest expectations as evidence.
use spud_backup::{
    BackupError, Budget, FileFact, files,
    snapshot::{self, CasePart, LedgerPart, Manifest, SnapshotVerifier},
    verify,
};
use spud_cases::segments::{self, CatalogRow, Phase};
use spud_core::ledger::history::{self, HistoryLimits};
use spud_store::{Db, DbPath, OpenOptions};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

type Result<T> = std::result::Result<T, BackupError>;
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(BackupError::rejected(code)) }
}
fn cases_error(e: spud_cases::CasesError) -> BackupError {
    BackupError::rejected(e.code())
}
fn core_error(e: spud_core::CoreError) -> BackupError {
    BackupError::rejected(e.code())
}
fn case_deadline(b: &Budget) -> spud_cases::Deadline {
    // Bridge the injected budget to cases' injectable Instant clock, preserving
    // expiry during record loops and SQLite progress callbacks.
    let origin = std::time::Instant::now();
    let start = b.clock().monotonic();
    let clock = b.clock().clone();
    let duration = b.remaining().unwrap_or(Duration::from_secs(30));
    spud_cases::Deadline::with_clock(
        origin.checked_add(duration).unwrap_or(origin),
        std::sync::Arc::new(move || origin.checked_add(clock.monotonic().saturating_sub(start)).unwrap_or(origin)),
    )
}
fn core_deadline(b: &Budget) -> spud_core::fsutil::Deadline {
    spud_core::fsutil::Deadline::after(b.remaining().unwrap_or(Duration::from_secs(30)))
}
fn open(path: &Path, cap: u64, b: &Budget) -> Result<Db> {
    require(files::private(path, false, "segment_permissions")?.len() <= cap, "snapshot_file_limit")?;
    // Includes rollback-header and exact integrity checks before SQLite queries.
    verify::database(path, b)?;
    let mut db = spud_store::open_ro(&DbPath::new(path)?, &OpenOptions::read_only())?;
    b.install(&mut db)?;
    Ok(db)
}
fn columns(db: &Db, table: &str, expected: &str) -> Result<()> {
    // All table identifiers here are fixed application constants.
    let mut st = db.prepare(&format!("PRAGMA table_xinfo({table})"))?;
    let mut rows = st.query([])?;
    let mut found = Vec::new();
    while let Some(r) = rows.next()? {
        require(found.len() < 64, "snapshot_mutable_schema")?;
        require(r.get::<_, i64>(6)? == 0, "snapshot_mutable_schema")?;
        found.push(r.get::<_, String>(1)?);
    }
    require(found.iter().map(String::as_str).eq(expected.split(',')), "snapshot_mutable_schema")
}
/// Compare bounded SQL token spellings, preserving quoted literals/identifiers
/// and token boundaries. Only whitespace and unquoted ASCII case are ignored.
/// This never executes incoming DDL or normalizes away constraints/comments.
fn schema_tokens(sql: &str) -> Result<Vec<String>> {
    require(sql.len() <= 16384 && sql.is_ascii(), "snapshot_mutable_schema")?;
    let mut chars = sql.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        require(tokens.len() < 2048, "snapshot_mutable_schema")?;
        let mut token = String::from(c);
        if matches!(c, '\'' | '"' | '`' | '[') {
            let end = if c == '[' { ']' } else { c };
            let mut closed = false;
            while let Some(ch) = chars.next() {
                token.push(ch);
                if ch == end {
                    if end != ']' && chars.peek() == Some(&end) {
                        token.push(chars.next().ok_or(BackupError::rejected("snapshot_mutable_schema"))?);
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            require(closed, "snapshot_mutable_schema")?;
        } else if c.is_ascii_alphanumeric() || c == '_' {
            while chars.peek().is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_') {
                token.push(chars.next().ok_or(BackupError::rejected("snapshot_mutable_schema"))?);
            }
            token.make_ascii_uppercase();
        }
        tokens.push(token);
    }
    Ok(tokens)
}

fn producer_table(ddl: &str, table: &str) -> Result<String> {
    // Producer constants contain only these fixed CREATE statements, with no
    // semicolons in literals. SQLite removes IF NOT EXISTS from stored SQL.
    for statement in ddl.split(';') {
        let Some(body) = statement.trim().strip_prefix("CREATE TABLE IF NOT EXISTS ") else { continue };
        if body.split_once('(').is_some_and(|(name, _)| name.trim() == table) {
            return Ok(format!("CREATE TABLE {body}"));
        }
    }
    Err(BackupError::rejected("snapshot_mutable_schema"))
}

// Closed contracts from our OperatorStore producer (console/operator.rs SCHEMA)
// and Python collector.py's invalid-input metadata table. These are our own
// schemas; console/collector are deliberately not new runtime dependencies.
const OPERATOR_SQL: &str = "
CREATE TABLE IF NOT EXISTS tickets(hash TEXT PRIMARY KEY,actor TEXT NOT NULL,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,actor TEXT NOT NULL,csrf TEXT NOT NULL,expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS cases(key TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,actor TEXT NOT NULL,body_hash TEXT NOT NULL,result TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS retry_requests(id TEXT PRIMARY KEY,event_id TEXT NOT NULL,state TEXT NOT NULL,
body_digest TEXT NOT NULL,attempts INTEGER NOT NULL,previous_result TEXT,created REAL NOT NULL,finished REAL,reason TEXT);";
const QUARANTINE_SQL: &str = "CREATE TABLE source_quarantine(
collector_id TEXT NOT NULL,device INTEGER NOT NULL,inode INTEGER NOT NULL,
epoch INTEGER NOT NULL,start_offset INTEGER NOT NULL,digest TEXT NOT NULL,
reason TEXT NOT NULL,length INTEGER NOT NULL,observed_at REAL NOT NULL,
PRIMARY KEY(collector_id,device,inode,epoch,start_offset,digest))";

fn table_contract(table: &str) -> Result<String> {
    match table {
        "events" | "counters" | "archived_events" => producer_table(spud_core::queue::SCHEMA, table),
        "notifications" => {
            let sql = producer_table(spud_core::queue::hooks::NOTIFICATIONS_SQL, table)?;
            let body = sql.strip_suffix(')').ok_or(BackupError::rejected("snapshot_mutable_schema"))?;
            Ok(format!("{body}, test_event INTEGER NOT NULL DEFAULT 0)"))
        }
        "notification_counters" | "notification_attempts" => {
            producer_table(spud_core::queue::hooks::NOTIFICATIONS_SQL, table)
        }
        "source_quarantine" => Ok(QUARANTINE_SQL.into()),
        _ => producer_table(OPERATOR_SQL, table),
    }
}

#[cfg(test)]
mod schema_comparison_tests {
    use super::schema_tokens;

    #[test]
    fn comparison_preserves_literal_bytes_escaping_and_token_boundaries() {
        assert_eq!(
            schema_tokens("CREATE TABLE t(x TEXT)").unwrap(),
            schema_tokens("create\n table t ( x text )").unwrap()
        );
        for (a, b) in [
            ("x TEXT NOT NULL", "x TEXTNOTNULL"),
            ("x TEXT DEFAULT 'a b'", "x TEXT DEFAULT 'a  b'"),
            ("x TEXT DEFAULT 'a''B'", "x TEXT DEFAULT 'a''b'"),
            ("x TEXT", "\"x TEXT\""),
        ] {
            assert_ne!(schema_tokens(a).unwrap(), schema_tokens(b).unwrap());
        }
        assert!(schema_tokens("x DEFAULT 'unterminated").is_err());
    }

    #[test]
    fn comparison_bounds_bytes_tokens_and_character_set() {
        for sql in ["a".repeat(16385), "()".repeat(1025), "CREATE TABLE naïve(x)".into()] {
            assert_eq!(schema_tokens(&sql).unwrap_err().code(), "snapshot_mutable_schema");
        }
    }
}

fn tables(db: &Db, shapes: &[(&str, &str)], required: &[&str]) -> Result<BTreeSet<String>> {
    let mut st = db.prepare("SELECT CASE WHEN length(type)<=8 THEN type END,CASE WHEN length(name)<=64 THEN name END,CASE WHEN length(tbl_name)<=64 THEN tbl_name END,CASE WHEN length(CAST(sql AS BLOB))<=16384 THEN sql END FROM sqlite_schema LIMIT 129")?;
    let mut rows = st.query([])?;
    let mut found = BTreeSet::new();
    let mut actual = BTreeSet::new();
    let mut count = 0;
    while let Some(r) = rows.next()? {
        count += 1;
        require(count <= 128, "snapshot_mutable_schema")?;
        let kind: String = r.get(0)?;
        let name: String = r.get(1)?;
        let owner: String = r.get(2)?;
        let sql: Option<String> = r.get(3)?;
        // Enforce the DDL byte cap before PRAGMA materializes column metadata.
        require(kind != "table" || sql.is_some(), "snapshot_mutable_schema")?;
        require(
            actual.insert((kind.clone(), name.clone(), owner, sql.as_deref().map(schema_tokens).transpose()?)),
            "snapshot_mutable_schema",
        )?;
        if kind == "table" {
            if name == "sqlite_sequence" {
                continue;
            }
            let shape =
                shapes.iter().find(|(n, _)| *n == name).ok_or(BackupError::rejected("snapshot_mutable_schema"))?;
            columns(db, shape.0, shape.1)?;
            found.insert(name);
        }
    }
    require(required.iter().all(|n| found.contains(*n)), "snapshot_mutable_schema")?;
    let mut expected = BTreeSet::new();
    for table in &found {
        expected.insert(("table".into(), table.clone(), table.clone(), Some(schema_tokens(&table_contract(table)?)?)));
        if !matches!(table.as_str(), "audit" | "notification_attempts") {
            expected.insert(("index".into(), format!("sqlite_autoindex_{table}_1"), table.clone(), None));
        }
    }
    if found.contains("events") {
        expected.insert((
            "index".into(),
            "queue_state".into(),
            "events".into(),
            Some(schema_tokens("CREATE INDEX queue_state ON events(state,priority DESC,created)")?),
        ));
    }
    if found.contains("notification_attempts") {
        expected.insert((
            "table".into(),
            "sqlite_sequence".into(),
            "sqlite_sequence".into(),
            Some(schema_tokens("CREATE TABLE sqlite_sequence(name,seq)")?),
        ));
    }
    require(actual == expected, "snapshot_mutable_schema")?;
    Ok(found)
}
const QUEUE_SHAPES: &[(&str, &str)] = &[
    ("events", "id,body,body_digest,priority,created,updated,state,attempts,lease_token,lease_until,result"),
    ("counters", "name,value"),
    ("archived_events", "id,body_digest,archived"),
    (
        "notifications",
        "event_id,severity,state,created,attempts,next_attempt,attempted,lease_token,lease_until,published,last_error,test_event",
    ),
    ("notification_counters", "name,value"),
    ("notification_attempts", "seq,event_id,attempted"),
    ("source_quarantine", "collector_id,device,inode,epoch,start_offset,digest,reason,length,observed_at"),
];
const OPERATOR_SHAPES: &[(&str, &str)] = &[
    ("tickets", "hash,actor,expires"),
    ("sessions", "hash,actor,csrf,expires"),
    ("cases", "key,body,digest"),
    ("audit", "seq,body,previous,hash"),
    ("operations", "id,actor,body_hash,result"),
    ("retry_requests", "id,event_id,state,body_digest,attempts,previous_result,created,finished,reason"),
];
fn no_rows(db: &Db, sql: &str, code: &'static str) -> Result<()> {
    let mut st = db.prepare(sql)?;
    require(st.query([])?.next()?.is_none(), code)
}
fn mutable_cases(stage: &Path, b: &Budget) -> Result<()> {
    let q = open(&stage.join("queue.sqlite"), 32 * 1024 * 1024, b)?;
    let names = tables(&q, QUEUE_SHAPES, &["events", "counters", "archived_events"])?;
    no_rows(
        &q,
        "SELECT 1 FROM counters WHERE typeof(name)!='text' OR length(name)>256 OR typeof(value)!='integer' OR value<0 LIMIT 1",
        "snapshot_counter_integrity",
    )?;
    no_rows(
        &q,
        "SELECT 1 FROM events WHERE typeof(id)!='text' OR length(CAST(id AS BLOB))!=68 OR typeof(state)!='text' OR state NOT IN ('pending','processing','needs_review','incomplete') OR typeof(attempts)!='integer' OR attempts<0 OR attempts>3 OR typeof(created) NOT IN ('real','integer') OR created<0 OR created>1.7976931348623157e308 OR typeof(updated) NOT IN ('real','integer') OR updated<0 OR updated>1.7976931348623157e308 LIMIT 1",
        "snapshot_hot_metadata",
    )?;
    if names.contains("source_quarantine") {
        quarantine(&q, b)?;
    }
    let mut st = q.prepare("SELECT id FROM events LIMIT 100001")?;
    let mut rows = st.query([])?;
    let mut count = 0;
    while let Some(r) = rows.next()? {
        b.check("backup_validation_deadline")?;
        count += 1;
        require(count <= 100000, "snapshot_record_limit")?;
        let id: String = r.get(0)?;
        require(spud_proto::types::EventId::parse(&id).is_ok(), "queue_evidence_integrity")?;
        spud_cases::queue::hot_get(&q, &id).map_err(cases_error)?;
    }
    drop(rows);
    drop(st);
    drop(q);
    // Identity/digest/state/size validation supplements the actual hot reader.
    verify::cases(&stage.join("queue.sqlite"), false, b)?;
    segments::validate_database(&stage.join("archive.sqlite"), Some(&case_deadline(b))).map_err(cases_error)?;
    verify::cases(&stage.join("archive.sqlite"), true, b)?;
    Ok(())
}
fn quarantine(q: &Db, b: &Budget) -> Result<()> {
    no_rows(
        q,
        "SELECT 1 FROM source_quarantine GROUP BY collector_id HAVING count(*)>1000 LIMIT 1",
        "snapshot_quarantine_integrity",
    )?;
    no_rows(
        q,
        "SELECT 1 FROM source_quarantine WHERE typeof(collector_id)!='text' OR length(CAST(collector_id AS BLOB)) NOT BETWEEN 1 AND 256 OR typeof(digest)!='text' OR length(CAST(digest AS BLOB))!=64 OR typeof(reason)!='text' OR length(CAST(reason AS BLOB))>64 LIMIT 1",
        "snapshot_quarantine_integrity",
    )?;
    let mut st = q.prepare("SELECT collector_id,device,inode,epoch,start_offset,digest,reason,length,observed_at FROM source_quarantine LIMIT 100001")?;
    let mut rows = st.query([])?;
    let mut n = 0;
    while let Some(r) = rows.next()? {
        b.check("backup_validation_deadline")?;
        n += 1;
        require(n <= 100000, "snapshot_record_limit")?;
        let id: String = r.get(0)?;
        require(!id.is_empty() && id.len() <= 256, "snapshot_quarantine_integrity")?;
        for i in 1..=4 {
            require(r.get::<_, i64>(i)? >= 0, "snapshot_quarantine_integrity")?;
        }
        let hash: String = r.get(5)?;
        require(spud_proto::Sha256Hex::parse(&hash).is_ok(), "snapshot_quarantine_integrity")?;
        require(r.get::<_, String>(6)? == "malformed_record", "snapshot_quarantine_integrity")?;
        require((1..=65536).contains(&r.get::<_, i64>(7)?), "snapshot_quarantine_integrity")?;
        let t: f64 = r.get(8)?;
        require(t.is_finite() && t >= 0., "snapshot_quarantine_integrity")?;
    }
    no_rows(
        q,
        "SELECT 1 FROM source_quarantine GROUP BY collector_id,device,inode,epoch,start_offset,digest HAVING count(*)!=1 LIMIT 1",
        "snapshot_quarantine_integrity",
    )
}
fn catalog(stage: &Path, m: &Manifest, b: &Budget) -> Result<Vec<CatalogRow>> {
    if !m.files.contains_key("archive-catalog.sqlite") {
        require(!files::lexists(&stage.join("archive-segments"))?, "snapshot_catalog_mismatch")?;
        return Ok(Vec::new());
    }
    let db = open(&snapshot::location(stage, "archive-catalog.sqlite")?, segments::CATALOG_BYTES, b)?;
    let rows = segments::validate_catalog(&db, Some(&case_deadline(b))).map_err(cases_error)?;
    let actual: BTreeMap<_, _> = rows
        .iter()
        .map(|r| {
            (
                r.sha256.clone(),
                CasePart { size: r.bytes as u64, records: r.records as u64, content_digest: r.content_digest.clone() },
            )
        })
        .collect();
    require(actual == m.parts, "snapshot_catalog_mismatch")?;
    Ok(rows)
}
fn ledger_part(f: &history::PartFact) -> LedgerPart {
    LedgerPart {
        size: f.bytes as u64,
        records: f.records as u64,
        first_seq: f.first_seq,
        last_seq: f.last_seq,
        previous: f.previous.to_string(),
        final_hash: f.final_hash.to_string(),
    }
}

/// Concrete verifier for isolated offline snapshots. Callers supply the existing
/// backup Budget; a maximum 30-second semantic pass also applies without one.
#[derive(Debug, Default, Clone, Copy)]
pub struct SemanticSnapshotVerifier;
impl SnapshotVerifier for SemanticSnapshotVerifier {
    fn verify_envelope(&self, stage: &Path, m: &Manifest, b: &Budget) -> Result<()> {
        let b = b.tightened(Duration::from_secs(30));
        m.validate()?;
        files::private(stage, true, "segment_permissions")?;
        for (name, fact) in &m.files {
            let p = snapshot::location(stage, name)?;
            require(
                files::copy_checked(&p, None, snapshot::limit(name).unwrap_or(0), &b, files::SNAPSHOT_COPY)? == *fact,
                "snapshot_file_integrity",
            )?;
            snapshot::schema_surface(&p, &b)?;
        }
        catalog(stage, m, &b)?;
        mutable_cases(stage, &b)?;
        cross_store(stage, &[], &b)?;
        let path = stage.join("ledger.sqlite");
        let db = open(&path, history::MAX_LEDGER_BYTES, &b)?;
        let parts = history::catalog(&db, &HistoryLimits::default()).map_err(core_error)?;
        // v2/v3 never invent an absent head from expected manifest values.
        // Legacy v1 behavior remains in spud-backup's existing verifier.
        require(history::recorded_head(&db).map_err(core_error)?.is_some(), "ledger_head_missing")?;
        let actual: BTreeMap<_, _> = parts.iter().map(|r| (r.fact.sha256.to_string(), ledger_part(&r.fact))).collect();
        require(
            m.ledger_parts.as_ref().map_or(actual.is_empty(), |p| *p == actual),
            "snapshot_ledger_catalog_mismatch",
        )?;
        history::verify_envelope(&db, &path, &HistoryLimits::default(), core_deadline(&b)).map_err(core_error)?;
        if m.files.contains_key("operator.sqlite") {
            let op = open(&stage.join("operator.sqlite"), 8 * 1024 * 1024, &b)?;
            tables(&op, OPERATOR_SHAPES, &["cases", "audit"])?;
            drop(op);
            verify::operator(&stage.join("operator.sqlite"), &b)?;
        }
        b.check("backup_validation_deadline")
    }
    fn verify_object(
        &self,
        path: &Path,
        sha: &str,
        case: Option<&CasePart>,
        audit: Option<&LedgerPart>,
        b: &Budget,
    ) -> Result<()> {
        let b = b.tightened(Duration::from_secs(30));
        require(spud_proto::Sha256Hex::parse(sha).is_ok(), "snapshot_object")?;
        match (case, audit) {
            (Some(f), None) => {
                require(
                    files::copy_checked(path, None, segments::MAX_BYTES, &b, files::SEGMENT_DIGEST)?
                        == FileFact { size: f.size, sha256: sha.into() },
                    "snapshot_part_integrity",
                )?;
                verify::database(path, &b)?;
                let facts = segments::validate_database(path, Some(&case_deadline(&b))).map_err(cases_error)?;
                require(
                    facts.records as u64 == f.records && facts.content_digest == f.content_digest,
                    "snapshot_part_content",
                )?;
            }
            (None, Some(f)) => {
                verify::database(path, &b)?;
                let fact =
                    history::inspect_part(path, &HistoryLimits::default(), core_deadline(&b)).map_err(core_error)?;
                require(fact.sha256.as_str() == sha && ledger_part(&fact) == *f, "snapshot_ledger_part_integrity")?;
            }
            _ => return Err(BackupError::rejected("snapshot_object")),
        }
        b.check("backup_validation_deadline")
    }
    fn verify(&self, stage: &Path, m: &Manifest, b: &Budget) -> Result<()> {
        let b = b.tightened(Duration::from_secs(30));
        self.verify_envelope(stage, m, &b)?;
        inventory(stage, m)?;
        if files::lexists(&stage.join("manifest.json"))? {
            let bytes = spud_store::fs::read_private_file_bounded(
                &stage.join("manifest.json"),
                65536,
                spud_store::fs::ModeRule::ExactlyOwnerRw,
            )?;
            require(Manifest::parse(&bytes)?.encode()? == m.encode()?, "snapshot_manifest_mismatch")?;
        }
        let rows = catalog(stage, m, &b)?;
        for row in &rows {
            self.verify_object(
                &stage.join("archive-segments").join(format!("{}.sqlite", row.sha256)),
                &row.sha256,
                m.parts.get(&row.sha256),
                None,
                &b,
            )?;
        }
        for (sha, p) in m.ledger_parts.iter().flat_map(|p| p.iter()) {
            self.verify_object(&stage.join("ledger-segments").join(format!("{sha}.sqlite")), sha, None, Some(p), &b)?;
        }
        // The real core verifier reopens every prefix with its exact catalog
        // facts and checks genesis -> prefixes -> mutable tail -> recorded head.
        let path = stage.join("ledger.sqlite");
        let db = open(&path, history::MAX_LEDGER_BYTES, &b)?;
        history::verify(&db, &path, None, &HistoryLimits::default(), core_deadline(&b)).map_err(core_error)?;
        drop(db);
        cross_store(stage, &rows, &b)?;
        b.check("backup_validation_deadline")
    }
}
fn inventory(stage: &Path, m: &Manifest) -> Result<()> {
    let mut names: BTreeSet<_> = m.files.keys().filter(|n| n.as_str() != "archive-catalog.sqlite").cloned().collect();
    if files::lexists(&stage.join("manifest.json"))? {
        names.insert("manifest.json".into());
    }
    if m.files.contains_key("archive-catalog.sqlite") {
        names.insert("archive-segments".into());
    }
    if m.ledger_parts.as_ref().is_some_and(|p| !p.is_empty()) {
        names.insert("ledger-segments".into());
    }
    require(
        files::list_names(stage, 8, "snapshot_unreferenced_member")?
            == names.iter().map(std::ffi::OsString::from).collect(),
        "snapshot_unreferenced_member",
    )?;
    for (folder, mut expected) in [
        ("archive-segments", m.parts.keys().map(|h| format!("{h}.sqlite")).collect::<BTreeSet<_>>()),
        ("ledger-segments", m.ledger_parts.iter().flat_map(|p| p.keys()).map(|h| format!("{h}.sqlite")).collect()),
    ] {
        if !names.contains(folder) {
            continue;
        }
        files::private(&stage.join(folder), true, "segment_permissions")?;
        if folder == "archive-segments" {
            expected.insert("catalog.sqlite".into());
        }
        require(
            files::list_names(&stage.join(folder), 129, "snapshot_unreferenced_part")?
                == expected.iter().map(std::ffi::OsString::from).collect(),
            "snapshot_unreferenced_part",
        )?;
    }
    Ok(())
}
fn cross_store(stage: &Path, rows: &[CatalogRow], b: &Budget) -> Result<()> {
    let mut db = open(&stage.join("queue.sqlite"), 32 * 1024 * 1024, b)?;
    db.attach(&DbPath::new(stage.join("archive.sqlite"))?, "cold", &OpenOptions::read_only())?;
    no_rows(
        &db,
        "SELECT 1 FROM cold.events c LEFT JOIN main.archived_events h ON c.id=h.id WHERE h.id IS NULL OR h.body_digest IS NOT c.body_digest OR h.archived IS NOT c.archived LIMIT 1",
        "snapshot_active_marker_mismatch",
    )?;
    no_rows(
        &db,
        "SELECT 1 FROM main.archived_events h LEFT JOIN cold.events c ON c.id=h.id WHERE c.id IS NULL OR h.body_digest IS NOT c.body_digest OR h.archived IS NOT c.archived LIMIT 1",
        "snapshot_active_marker_mismatch",
    )?;
    no_rows(&db, "SELECT 1 FROM main.events h JOIN cold.events c ON h.id=c.id LIMIT 1", "snapshot_duplicate_event")?;
    no_rows(
        &db,
        "SELECT 1 FROM main.archived_events GROUP BY id HAVING count(*)!=1 LIMIT 1",
        "snapshot_active_marker_mismatch",
    )?;
    for (i, row) in rows.iter().enumerate() {
        b.check("backup_validation_deadline")?;
        db.attach(
            &DbPath::new(stage.join("archive-segments").join(format!("{}.sqlite", row.sha256)))?,
            "part",
            &OpenOptions::read_only(),
        )?;
        no_rows(
            &db,
            "SELECT 1 FROM part.events p JOIN main.events h ON p.id=h.id LIMIT 1",
            "snapshot_duplicate_event",
        )?;
        if row.phase == Phase::Sealed {
            no_rows(
                &db,
                "SELECT 1 FROM part.events p JOIN cold.events c ON p.id=c.id LIMIT 1",
                "snapshot_duplicate_event",
            )?;
        } else {
            // Compare every source column, including nullable notification and
            // result data. Missing references always fail, even with equal digests.
            let cols = segments::COLUMNS.join(",");
            no_rows(
                &db,
                &format!("SELECT {cols} FROM part.events EXCEPT SELECT {cols} FROM cold.events LIMIT 1"),
                "snapshot_prepared_source_mismatch",
            )?;
        }
        // Bounded pairwise indexed joins avoid a multi-million-ID RAM map or
        // persistent auxiliary store. All queries use the caller's progress budget.
        for prior in rows.iter().take(i) {
            b.check("backup_validation_deadline")?;
            db.attach(
                &DbPath::new(stage.join("archive-segments").join(format!("{}.sqlite", prior.sha256)))?,
                "prior",
                &OpenOptions::read_only(),
            )?;
            no_rows(
                &db,
                "SELECT 1 FROM part.events p JOIN prior.events x ON p.id=x.id LIMIT 1",
                "snapshot_duplicate_event",
            )?;
            db.detach("prior")?;
        }
        db.detach("part")?;
    }
    Ok(())
}

/// Cross-crate newtype for explicit fixture retention/sealing integration.
/// No scheduling or response policy is installed by this adapter.
pub struct CaseQueue<'a>(pub &'a mut spud_core::WorkQueue);
impl spud_cases::HotQueue for CaseQueue<'_> {
    fn db_mut(&mut self) -> &mut Db {
        self.0.db_mut()
    }
    fn max_events(&self) -> i64 {
        i64::from(self.0.max_events)
    }
}
