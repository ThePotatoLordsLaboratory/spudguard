//! Portable, self-contained, SHA-256-verified case bundle archive (`spudctl case-bundle`).
//!
//! Exports one case and its linked reviews and nearby sensor evidence from SpudGuard's
//! SQLite stores (opened strictly read-only) into a deterministic POSIX USTAR `.tar`
//! archive with per-file SHA-256 checksums and an overall `bundle_sha256` manifest digest,
//! and verifies any bundle offline without spawning external `tar` binaries.

use crate::error::{Result, ensure, rej};
use nix::libc;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use spud_proto::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Schema tag inside `manifest.json`.
pub const CASE_BUNDLE_SCHEMA: &str = "spudguard.case-bundle.v1";
/// Maximum `.tar` archive size accepted by `case-bundle verify` (32 MiB).
pub const MAX_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum entries allowed inside a case bundle archive.
pub const MAX_BUNDLE_ENTRIES: usize = 64;
/// Maximum nearby agent decision records included in `related_events.json`.
const MAX_RELATED_EVENTS: usize = 50;
const TAR_BLOCK: usize = 512;

/// Usage text printed for `spudctl case-bundle --help`.
pub const USAGE: &str = "\
spudctl case-bundle build --state /absolute/state-dir --case CASE_ID --out /absolute/bundle.tar
spudctl case-bundle verify /absolute/bundle.tar";

/// Entry point for `spudctl case-bundle ...`.
pub fn execute(args: &[String]) -> Result<Value> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(rej("invalid_arguments"));
    };
    if matches!(sub, "--help" | "-h") {
        return Ok(Value::String(USAGE.to_owned()));
    }
    let tail = args.get(1..).unwrap_or(&[]);
    match sub {
        "build" => execute_build(tail),
        "verify" => execute_verify(tail),
        _ => Err(rej("unsupported_command")),
    }
}

fn execute_build(args: &[String]) -> Result<Value> {
    let mut state_dir: Option<PathBuf> = None;
    let mut case_id: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while let Some(flag) = args.get(i) {
        let val = args.get(i + 1).ok_or_else(|| rej("invalid_arguments"))?;
        match flag.as_str() {
            "--state" => state_dir = Some(PathBuf::from(val)),
            "--case" => case_id = Some(val.clone()),
            "--out" => out_path = Some(PathBuf::from(val)),
            _ => return Err(rej("invalid_arguments")),
        }
        i += 2;
    }
    let state = state_dir.ok_or_else(|| rej("invalid_arguments"))?;
    let cid = case_id.ok_or_else(|| rej("invalid_arguments"))?;
    let out = out_path.ok_or_else(|| rej("invalid_arguments"))?;
    build_bundle(&state, &cid, &out)
}

fn execute_verify(args: &[String]) -> Result<Value> {
    let path = match args {
        [p] => Path::new(p.as_str()),
        [flag, p] if flag == "--input" => Path::new(p.as_str()),
        _ => return Err(rej("invalid_arguments")),
    };
    verify_bundle(path)
}

fn validate_case_id(cid: &str) -> Result<()> {
    ensure(
        !cid.is_empty()
            && cid.len() <= 128
            && cid.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')),
        "invalid_case_id",
    )
}

fn open_sqlite_readonly(path: &Path) -> Result<Option<Connection>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(rej("state_db_unreadable")),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => return Err(rej("state_db_unsafe")),
        Ok(_) => {}
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|_| rej("state_db_open_failed"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(500));
    Ok(Some(conn))
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    conn.query_row("SELECT count(*) > 0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))
        .map_err(|_| rej("state_db_query_failed"))
}

fn events_has_column(conn: &Connection, col: &str) -> Result<bool> {
    conn.query_row("SELECT count(*) > 0 FROM pragma_table_info('events') WHERE name=?1", [col], |r| r.get(0))
        .map_err(|_| rej("state_db_query_failed"))
}

fn case_facts_has_record(conn: &Connection) -> Result<bool> {
    conn.query_row("SELECT count(*) > 0 FROM pragma_table_info('manager_case_facts') WHERE name='record'", [], |r| {
        r.get(0)
    })
    .map_err(|_| rej("state_db_query_failed"))
}

struct FoundCase {
    source_store: String,
    record: Map,
}

struct EventRow {
    id: String,
    body: String,
    body_digest: String,
    priority: Option<i64>,
    created: f64,
    updated: f64,
    state: String,
    attempts: i64,
    result: Option<String>,
    archived: Option<f64>,
}

fn query_case_in_db(path: &Path, label: &str, case_id: &str) -> Result<Option<FoundCase>> {
    let Some(conn) = open_sqlite_readonly(path)? else {
        return Ok(None);
    };
    if !table_exists(&conn, "events")? {
        return Ok(None);
    }
    let has_priority = events_has_column(&conn, "priority")?;
    let has_archived = events_has_column(&conn, "archived")?;
    let sql = match (has_priority, has_archived) {
        (true, true) => {
            "SELECT id, body, body_digest, priority, created, updated, state, attempts, result, archived FROM events WHERE id = ?1"
        }
        (true, false) => {
            "SELECT id, body, body_digest, priority, created, updated, state, attempts, result, NULL FROM events WHERE id = ?1"
        }
        (false, true) => {
            "SELECT id, body, body_digest, NULL, created, updated, state, attempts, result, archived FROM events WHERE id = ?1"
        }
        (false, false) => {
            "SELECT id, body, body_digest, NULL, created, updated, state, attempts, result, NULL FROM events WHERE id = ?1"
        }
    };
    let row = match conn.query_row(sql, [case_id], |r| {
        Ok(EventRow {
            id: r.get(0)?,
            body: r.get(1)?,
            body_digest: r.get(2)?,
            priority: r.get(3)?,
            created: r.get(4)?,
            updated: r.get(5)?,
            state: r.get(6)?,
            attempts: r.get(7)?,
            result: r.get(8)?,
            archived: r.get(9)?,
        })
    }) {
        Ok(r) => r,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(_) => return Err(rej("state_db_query_failed")),
    };
    let mut m = Map::new();
    m.insert("case_id".into(), Value::from(row.id));
    m.insert("source_store".into(), Value::from(label));
    m.insert("body_digest".into(), Value::from(row.body_digest));
    if let Some(priority) = row.priority {
        m.insert("priority".into(), Value::from(priority));
    }
    m.insert("created".into(), f64_val(row.created));
    m.insert("updated".into(), f64_val(row.updated));
    if let Some(archived) = row.archived {
        m.insert("archived".into(), f64_val(archived));
    }
    m.insert("state".into(), Value::from(row.state));
    m.insert("attempts".into(), Value::from(row.attempts));
    let body_val = spud_proto::strict::parse(row.body.as_bytes(), &spud_proto::strict::Limits::IMPORT)
        .unwrap_or_else(|_| Value::from(row.body));
    m.insert("body".into(), body_val);
    if let Some(res) = row.result {
        let res_val = spud_proto::strict::parse(res.as_bytes(), &spud_proto::strict::Limits::IMPORT)
            .unwrap_or_else(|_| Value::from(res));
        m.insert("result".into(), res_val);
    }
    Ok(Some(FoundCase { source_store: label.to_owned(), record: m }))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Match `spud_cases::segments::MAX_SEGMENTS` so sealed archive lookups never silently miss
/// older segments beyond 256.
const MAX_SEALED_SEGMENTS: usize = 4_096;

fn sealed_segment_paths(state_dir: &Path) -> Result<(Vec<(String, PathBuf)>, bool)> {
    let seg_dir = state_dir.join("archive-segments");
    match fs::symlink_metadata(&seg_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(_) => return Err(rej("state_db_unreadable")),
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return Err(rej("state_db_unsafe")),
        Ok(_) => {}
    }
    let catalog = seg_dir.join("catalog.sqlite");
    if let Some(conn) = open_sqlite_readonly(&catalog)?
        && table_exists(&conn, "segments")?
    {
        let mut stmt = conn
            .prepare("SELECT sha256 FROM segments WHERE phase='sealed' ORDER BY sealed DESC LIMIT ?1")
            .map_err(|_| rej("state_db_query_failed"))?;
        let rows = stmt
            .query_map([(MAX_SEALED_SEGMENTS + 1) as i64], |r| r.get::<_, String>(0))
            .map_err(|_| rej("state_db_query_failed"))?;
        let mut out = Vec::new();
        let mut truncated = false;
        for item in rows {
            let sha = item.map_err(|_| rej("state_db_query_failed"))?;
            if is_sha256_hex(&sha) {
                if out.len() >= MAX_SEALED_SEGMENTS {
                    truncated = true;
                    break;
                }
                let file_name = format!("{sha}.sqlite");
                out.push((format!("archive-segments/{file_name}"), seg_dir.join(&file_name)));
            }
        }
        return Ok((out, truncated));
    }
    const MAX_DIR_ENTRIES: usize = 8_192;
    let mut names = Vec::new();
    let mut truncated = false;
    let rd = fs::read_dir(&seg_dir).map_err(|_| rej("state_db_unreadable"))?;
    for (seen, entry) in rd.enumerate() {
        if seen >= MAX_DIR_ENTRIES {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|_| rej("state_db_unreadable"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".sqlite") && name != "catalog.sqlite" {
            if names.len() >= MAX_SEALED_SEGMENTS {
                truncated = true;
                break;
            }
            names.push(name);
        }
    }
    names.sort();
    Ok((names.into_iter().map(|n| (format!("archive-segments/{n}"), seg_dir.join(&n))).collect(), truncated))
}

fn find_case_row(state_dir: &Path, case_id: &str) -> Result<FoundCase> {
    const CANDIDATES: &[&str] = &[
        "shadow-queue.sqlite",
        "queue.sqlite",
        "offline-queue.sqlite",
        "shadow-archive.sqlite",
        "archive.sqlite",
        "offline-archive.sqlite",
    ];
    for &file in CANDIDATES {
        if let Some(found) = query_case_in_db(&state_dir.join(file), file, case_id)? {
            return Ok(found);
        }
    }
    let (segments, truncated) = sealed_segment_paths(state_dir)?;
    for (label, path) in segments {
        if let Some(found) = query_case_in_db(&path, &label, case_id)? {
            return Ok(found);
        }
    }
    if truncated {
        return Err(rej("archive_segments_search_truncated"));
    }
    Err(rej("case_not_found"))
}

struct ReviewsAndAnchor {
    reviews: Value,
    linked_record: Option<i64>,
}

fn collect_reviews(state_dir: &Path, case_id: &str) -> Result<ReviewsAndAnchor> {
    let mut line2 = Vec::new();
    let mut line1 = Vec::new();
    let mut linked_record: Option<i64> = None;
    for &file in &["shadow-queue.sqlite", "queue.sqlite", "offline-queue.sqlite"] {
        let Some(conn) = open_sqlite_readonly(&state_dir.join(file))? else {
            continue;
        };
        if linked_record.is_none() && table_exists(&conn, "manager_case_facts")? && case_facts_has_record(&conn)? {
            match conn.query_row("SELECT record FROM manager_case_facts WHERE case_id = ?1", [case_id], |r| {
                r.get::<_, Option<i64>>(0)
            }) {
                Ok(Some(rec)) => linked_record = Some(rec),
                Ok(None) | Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Err(_) => return Err(rej("state_db_query_failed")),
            }
        }
        if table_exists(&conn, "manager_reviews")? {
            let mut stmt = conn
                .prepare(
                    "SELECT kind, record, source_digest, level, asked_at, answered_at, outcome, disposition, confidence, abstained, model, day \
                     FROM manager_reviews WHERE case_id = ?1",
                )
                .map_err(|_| rej("state_db_query_failed"))?;
            let rows = stmt
                .query_map([case_id], |r| {
                    let mut m = Map::new();
                    m.insert("kind".into(), Value::from(r.get::<_, String>(0)?));
                    let rec = r.get::<_, Option<i64>>(1)?;
                    if let Some(rec_id) = rec {
                        m.insert("record".into(), Value::from(rec_id));
                    }
                    if let Some(dig) = r.get::<_, Option<String>>(2)? {
                        m.insert("source_digest".into(), Value::from(dig));
                    }
                    if let Some(lvl) = r.get::<_, Option<i64>>(3)? {
                        m.insert("level".into(), Value::from(lvl));
                    }
                    m.insert("asked_at".into(), f64_val(r.get::<_, f64>(4)?));
                    if let Some(ans) = r.get::<_, Option<f64>>(5)? {
                        m.insert("answered_at".into(), f64_val(ans));
                    }
                    m.insert("outcome".into(), Value::from(r.get::<_, String>(6)?));
                    if let Some(disp) = r.get::<_, Option<String>>(7)? {
                        m.insert("disposition".into(), Value::from(disp));
                    }
                    if let Some(conf) = r.get::<_, Option<String>>(8)? {
                        m.insert("confidence".into(), Value::from(conf));
                    }
                    if let Some(abs) = r.get::<_, Option<i64>>(9)? {
                        m.insert("abstained".into(), Value::Bool(abs != 0));
                    }
                    if let Some(model) = r.get::<_, Option<String>>(10)? {
                        m.insert("model".into(), Value::from(model));
                    }
                    m.insert("day".into(), Value::from(r.get::<_, i64>(11)?));
                    Ok((Value::Object(m), rec))
                })
                .map_err(|_| rej("state_db_query_failed"))?;
            for item in rows {
                let (val, rec) = item.map_err(|_| rej("state_db_query_failed"))?;
                if linked_record.is_none() && rec.is_some() {
                    linked_record = rec;
                }
                line2.push(val);
            }
        }
        if table_exists(&conn, "manager_front_answers")? {
            let mut stmt = conn
                .prepare(
                    "SELECT fingerprint, day, decided_at, outcome, code, model, d_choice, d_confidence, r_choice, r_confidence \
                     FROM manager_front_answers WHERE case_id = ?1 ORDER BY decided_at ASC LIMIT 32",
                )
                .map_err(|_| rej("state_db_query_failed"))?;
            let rows = stmt
                .query_map([case_id], |r| {
                    let mut m = Map::new();
                    m.insert("fingerprint".into(), Value::from(r.get::<_, String>(0)?));
                    m.insert("day".into(), Value::from(r.get::<_, i64>(1)?));
                    m.insert("decided_at".into(), f64_val(r.get::<_, f64>(2)?));
                    m.insert("outcome".into(), Value::from(r.get::<_, String>(3)?));
                    m.insert("code".into(), Value::from(r.get::<_, String>(4)?));
                    if let Some(model) = r.get::<_, Option<String>>(5)? {
                        m.insert("model".into(), Value::from(model));
                    }
                    if let Some(dc) = r.get::<_, Option<String>>(6)? {
                        m.insert("d_choice".into(), Value::from(dc));
                    }
                    if let Some(dconf) = r.get::<_, Option<f64>>(7)? {
                        m.insert("d_confidence".into(), f64_val(dconf));
                    }
                    if let Some(rc) = r.get::<_, Option<String>>(8)? {
                        m.insert("r_choice".into(), Value::from(rc));
                    }
                    if let Some(rconf) = r.get::<_, Option<f64>>(9)? {
                        m.insert("r_confidence".into(), f64_val(rconf));
                    }
                    Ok(Value::Object(m))
                })
                .map_err(|_| rej("state_db_query_failed"))?;
            for item in rows {
                line1.push(item.map_err(|_| rej("state_db_query_failed"))?);
            }
        }
    }
    let mut root = Map::new();
    root.insert("case_id".into(), Value::from(case_id));
    root.insert("line1_answers".into(), Value::Array(line1));
    root.insert("line2_reviews".into(), Value::Array(line2));
    Ok(ReviewsAndAnchor { reviews: Value::Object(root), linked_record })
}

fn decision_row_to_value(r: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, i64, Value)> {
    let record = r.get::<_, i64>(0)?;
    let observed_ms = r.get::<_, i64>(4)?;
    let mut m = Map::new();
    m.insert("record".into(), Value::from(record));
    m.insert("device".into(), Value::from(r.get::<_, String>(1)?));
    m.insert("asset".into(), Value::from(r.get::<_, String>(2)?));
    if let Some(ev) = r.get::<_, Option<String>>(3)? {
        m.insert("event_id".into(), Value::from(ev));
    }
    m.insert("observed_ms".into(), Value::from(observed_ms));
    m.insert("outcome".into(), Value::from(r.get::<_, String>(5)?));
    if let Some(code) = r.get::<_, Option<String>>(6)? {
        m.insert("code".into(), Value::from(code));
    }
    if let Some(rid) = r.get::<_, Option<i64>>(7)? {
        m.insert("rule_id".into(), Value::from(rid));
    }
    if let Some(rlvl) = r.get::<_, Option<i64>>(8)? {
        m.insert("rule_level".into(), Value::from(rlvl));
    }
    m.insert("routine".into(), Value::Bool(r.get::<_, i64>(9)? != 0));
    if let Some(adm) = r.get::<_, Option<String>>(10)? {
        m.insert("admission".into(), Value::from(adm));
    }
    Ok((observed_ms, record, Value::Object(m)))
}

fn collect_related_events(state_dir: &Path, case_id: &str, linked_record: Option<i64>) -> Result<Value> {
    let mut related = Vec::new();
    if let Some(conn) = open_sqlite_readonly(&state_dir.join("agent-evidence.sqlite"))?
        && table_exists(&conn, "agent_decisions")?
    {
        const SELECT_COLS: &str = "SELECT record, device, asset, event_id, observed_ms, outcome, code, rule_id, rule_level, routine, admission \
             FROM agent_decisions";
        let mut anchor: Option<(i64, String, i64, Value)> = None;
        if let Some(rec_id) = linked_record {
            match conn.query_row(&format!("{SELECT_COLS} WHERE record = ?1 LIMIT 1"), [rec_id], |r| {
                let dev = r.get::<_, String>(1)?;
                let (obs, rec, val) = decision_row_to_value(r)?;
                Ok((rec, dev, obs, val))
            }) {
                Ok(found) => anchor = Some(found),
                Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Err(_) => return Err(rej("state_db_query_failed")),
            }
        }
        if anchor.is_none() {
            match conn.query_row(&format!("{SELECT_COLS} WHERE event_id = ?1 LIMIT 1"), [case_id], |r| {
                let dev = r.get::<_, String>(1)?;
                let (obs, rec, val) = decision_row_to_value(r)?;
                Ok((rec, dev, obs, val))
            }) {
                Ok(found) => anchor = Some(found),
                Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Err(_) => return Err(rej("state_db_query_failed")),
            }
        }
        if let Some((anchor_rec, device, observed_ms, anchor_val)) = anchor {
            // Reserve a slot for the anchor record itself so a busy device never evicts it from the
            // 50-row window.
            let mut entries: Vec<(i64, i64, Value)> = vec![(observed_ms, anchor_rec, anchor_val)];
            let lo = observed_ms.saturating_sub(300_000);
            let hi = observed_ms.saturating_add(300_000);
            let neighbor_limit = MAX_RELATED_EVENTS.saturating_sub(1) as i64;
            let mut stmt = conn
                .prepare(&format!(
                    "{SELECT_COLS} WHERE device = ?1 AND observed_ms BETWEEN ?2 AND ?3 AND record != ?4 \
                     ORDER BY abs(observed_ms - ?5) ASC, record ASC LIMIT ?6"
                ))
                .map_err(|_| rej("state_db_query_failed"))?;
            let rows = stmt
                .query_map(
                    rusqlite::params![device, lo, hi, anchor_rec, observed_ms, neighbor_limit],
                    decision_row_to_value,
                )
                .map_err(|_| rej("state_db_query_failed"))?;
            for item in rows {
                entries.push(item.map_err(|_| rej("state_db_query_failed"))?);
            }
            entries.sort_by_key(|(obs, rec, _)| (*obs, *rec));
            related = entries.into_iter().map(|(_, _, v)| v).collect();
        }
    }
    let mut root = Map::new();
    root.insert("case_id".into(), Value::from(case_id));
    root.insert("window_seconds".into(), Value::from(300u64));
    root.insert("events".into(), Value::Array(related));
    Ok(Value::Object(root))
}

fn f64_val(v: f64) -> Value {
    spud_proto::Number::from_f64(v).map(Value::Number).unwrap_or(Value::Null)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Build a deterministic, SHA-256-manifested POSIX USTAR case bundle from `state_dir`.
pub fn build_bundle(state_dir: &Path, case_id: &str, out_path: &Path) -> Result<Value> {
    ensure(state_dir.is_absolute() && out_path.is_absolute(), "absolute_path_required")?;
    validate_case_id(case_id)?;
    let smeta = fs::symlink_metadata(state_dir).map_err(|_| rej("state_dir_missing"))?;
    ensure(smeta.is_dir() && !smeta.file_type().is_symlink(), "state_dir_invalid")?;

    let found = find_case_row(state_dir, case_id)?;
    let ReviewsAndAnchor { reviews, linked_record } = collect_reviews(state_dir, case_id)?;
    let related = collect_related_events(state_dir, case_id, linked_record)?;

    let case_bytes = spud_proto::canonical::to_string(&Value::Object(found.record)).into_bytes();
    let reviews_bytes = spud_proto::canonical::to_string(&reviews).into_bytes();
    let related_bytes = spud_proto::canonical::to_string(&related).into_bytes();

    let payload_files: Vec<(&str, Vec<u8>)> =
        vec![("case.json", case_bytes), ("related_events.json", related_bytes), ("reviews.json", reviews_bytes)];

    let mut manifest_files = Vec::new();
    let mut digest_chain_input = String::new();
    for (name, bytes) in &payload_files {
        let digest = sha256_hex(bytes);
        digest_chain_input.push_str(name);
        digest_chain_input.push(':');
        digest_chain_input.push_str(&digest);
        digest_chain_input.push(':');
        digest_chain_input.push_str(&bytes.len().to_string());
        digest_chain_input.push('\n');
        let mut entry = Map::new();
        entry.insert("path".into(), Value::from(*name));
        entry.insert("bytes".into(), Value::from(bytes.len() as u64));
        entry.insert("sha256".into(), Value::from(digest));
        manifest_files.push(Value::Object(entry));
    }
    let bundle_sha256 = sha256_hex(digest_chain_input.as_bytes());

    let mut manifest = Map::new();
    manifest.insert("schema".into(), Value::from(CASE_BUNDLE_SCHEMA));
    manifest.insert("case_id".into(), Value::from(case_id));
    manifest.insert("source_store".into(), Value::from(found.source_store.as_str()));
    manifest.insert("files".into(), Value::Array(manifest_files));
    manifest.insert("bundle_sha256".into(), Value::from(bundle_sha256.as_str()));
    let manifest_bytes = spud_proto::canonical::to_string(&Value::Object(manifest)).into_bytes();

    let mut all_entries: Vec<(&str, &[u8])> = payload_files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    all_entries.push(("manifest.json", &manifest_bytes));
    let tar_bytes = encode_ustar(&all_entries)?;
    spud_store::fs::write_private_file_atomic(out_path, &tar_bytes)?;

    let archive_sha256 = sha256_hex(&tar_bytes);
    let mut out_val = Map::new();
    out_val.insert("status".into(), Value::from("built"));
    out_val.insert("schema".into(), Value::from(CASE_BUNDLE_SCHEMA));
    out_val.insert("case_id".into(), Value::from(case_id));
    out_val.insert("source_store".into(), Value::from(found.source_store));
    out_val.insert("entries".into(), Value::from(all_entries.len() as u64));
    out_val.insert("archive_bytes".into(), Value::from(tar_bytes.len() as u64));
    out_val.insert("archive_sha256".into(), Value::from(archive_sha256));
    out_val.insert("bundle_sha256".into(), Value::from(bundle_sha256));
    out_val.insert("execution".into(), Value::from("none"));
    Ok(Value::Object(out_val))
}

/// Offline verify a `.tar` case bundle without extracting to disk or spawning `tar`.
pub fn verify_bundle(bundle_path: &Path) -> Result<Value> {
    ensure(bundle_path.is_absolute(), "absolute_path_required")?;
    let bytes = read_bounded_regular(bundle_path, MAX_BUNDLE_BYTES)?;
    let entries = decode_ustar(&bytes)?;

    let manifest_raw = entries.get("manifest.json").ok_or_else(|| rej("bundle_missing_manifest"))?;
    let manifest_val = spud_proto::strict::parse(manifest_raw, &spud_proto::strict::Limits::IMPORT)
        .map_err(|_| rej("bundle_invalid_manifest"))?;
    let manifest = manifest_val.as_object().ok_or_else(|| rej("bundle_invalid_manifest"))?;
    ensure(manifest.get("schema").and_then(Value::as_str) == Some(CASE_BUNDLE_SCHEMA), "bundle_schema_mismatch")?;
    let case_id = manifest.get("case_id").and_then(Value::as_str).ok_or_else(|| rej("bundle_invalid_manifest"))?;
    validate_case_id(case_id)?;
    let expected_bundle_sha =
        manifest.get("bundle_sha256").and_then(Value::as_str).ok_or_else(|| rej("bundle_invalid_manifest"))?;
    let files = manifest.get("files").and_then(Value::as_array).ok_or_else(|| rej("bundle_invalid_manifest"))?;
    ensure(!files.is_empty() && files.len() < MAX_BUNDLE_ENTRIES, "bundle_invalid_manifest")?;

    let mut seen_listed: BTreeSet<String> = BTreeSet::new();
    let mut recomputed_chain = String::new();
    let mut sorted_specs: Vec<(String, u64, String)> = Vec::new();
    for item in files {
        let obj = item.as_object().ok_or_else(|| rej("bundle_invalid_manifest"))?;
        let path = obj.get("path").and_then(Value::as_str).ok_or_else(|| rej("bundle_invalid_manifest"))?;
        let size = obj.get("bytes").and_then(Value::as_u64).ok_or_else(|| rej("bundle_invalid_manifest"))?;
        let sha = obj.get("sha256").and_then(Value::as_str).ok_or_else(|| rej("bundle_invalid_manifest"))?;
        ensure(is_safe_tar_name(path) && path != "manifest.json", "bundle_unsafe_path")?;
        ensure(seen_listed.insert(path.to_owned()), "bundle_duplicate_entry")?;
        let actual = entries.get(path).ok_or_else(|| rej("bundle_missing_entry"))?;
        ensure(actual.len() as u64 == size, "bundle_entry_size_mismatch")?;
        let actual_sha = sha256_hex(actual);
        ensure(actual_sha == sha, "bundle_entry_hash_mismatch")?;
        sorted_specs.push((path.to_owned(), size, actual_sha));
    }

    // Reject any extra archive member not listed in manifest.json.
    for key in entries.keys() {
        if key != "manifest.json" && !seen_listed.contains(key) {
            return Err(rej("bundle_unexpected_entry"));
        }
    }

    sorted_specs.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, size, sha) in &sorted_specs {
        recomputed_chain.push_str(path);
        recomputed_chain.push(':');
        recomputed_chain.push_str(sha);
        recomputed_chain.push(':');
        recomputed_chain.push_str(&size.to_string());
        recomputed_chain.push('\n');
    }
    let computed_bundle_sha = sha256_hex(recomputed_chain.as_bytes());
    ensure(computed_bundle_sha == expected_bundle_sha, "bundle_manifest_hash_mismatch")?;

    let mut out = Map::new();
    out.insert("status".into(), Value::from("verified"));
    out.insert("schema".into(), Value::from(CASE_BUNDLE_SCHEMA));
    out.insert("case_id".into(), Value::from(case_id));
    out.insert("entries".into(), Value::from(entries.len() as u64));
    out.insert("bundle_sha256".into(), Value::from(computed_bundle_sha));
    out.insert("archive_sha256".into(), Value::from(sha256_hex(&bytes)));
    out.insert("execution".into(), Value::from("none"));
    Ok(Value::Object(out))
}

fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|_| rej("bundle_unreadable"))?;
    ensure(!meta.file_type().is_symlink() && meta.is_file(), "bundle_not_regular_file")?;
    ensure(meta.len() <= max_bytes, "bundle_too_large")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| rej("bundle_unreadable"))?;
    let mut out = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out).map_err(|_| rej("bundle_unreadable"))?;
    ensure(out.len() as u64 <= max_bytes, "bundle_too_large")?;
    Ok(out)
}

fn is_safe_tar_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 99
        && !name.starts_with('/')
        && !name.contains("..")
        && !name.contains('\\')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn encode_ustar(entries: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        ensure(is_safe_tar_name(name), "bundle_unsafe_path")?;
        let mut hdr = [0u8; TAR_BLOCK];
        write_bytes(&mut hdr, 0, name.as_bytes())?;
        write_bytes(&mut hdr, 100, b"0000600\0")?;
        write_bytes(&mut hdr, 108, b"0000000\0")?;
        write_bytes(&mut hdr, 116, b"0000000\0")?;
        let size_oct = format!("{:011o}\0", data.len());
        write_bytes(&mut hdr, 124, size_oct.as_bytes())?;
        write_bytes(&mut hdr, 136, b"00000000000\0")?;
        write_bytes(&mut hdr, 148, b"        ")?;
        if let Some(slot) = hdr.get_mut(156) {
            *slot = b'0';
        }
        write_bytes(&mut hdr, 257, b"ustar\0")?;
        write_bytes(&mut hdr, 263, b"00")?;
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let csum = format!("{sum:06o}\0 ");
        write_bytes(&mut hdr, 148, csum.as_bytes())?;
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % TAR_BLOCK;
        if rem != 0 {
            out.resize(out.len() + (TAR_BLOCK - rem), 0);
        }
    }
    out.resize(out.len() + TAR_BLOCK * 2, 0);
    Ok(out)
}

fn write_bytes(buf: &mut [u8], offset: usize, src: &[u8]) -> Result<()> {
    let dst = buf.get_mut(offset..offset + src.len()).ok_or_else(|| rej("bundle_encode_failed"))?;
    dst.copy_from_slice(src);
    Ok(())
}

fn decode_ustar(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    ensure(bytes.len() >= TAR_BLOCK * 2 && bytes.len().is_multiple_of(TAR_BLOCK), "bundle_invalid_tar")?;
    let mut entries = BTreeMap::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let Some(hdr) = bytes.get(offset..offset + TAR_BLOCK) else {
            return Err(rej("bundle_truncated"));
        };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        ensure(entries.len() < MAX_BUNDLE_ENTRIES, "bundle_too_many_entries")?;
        let magic = hdr.get(257..263).ok_or_else(|| rej("bundle_invalid_tar"))?;
        ensure(magic == b"ustar\0" || magic == b"ustar ", "bundle_invalid_tar")?;

        let stored_sum = parse_octal(hdr.get(148..156).ok_or_else(|| rej("bundle_header_checksum"))?)?;
        let computed_sum: u64 = hdr
            .iter()
            .enumerate()
            .map(|(idx, &b)| if (148..156).contains(&idx) { u64::from(b' ') } else { u64::from(b) })
            .sum();
        ensure(stored_sum == computed_sum, "bundle_header_checksum")?;

        let typeflag = hdr.get(156).copied().unwrap_or(b'?');
        ensure(typeflag == b'0' || typeflag == 0, "bundle_unsupported_entry_type")?;

        let name = parse_cstr(hdr.get(0..100).ok_or_else(|| rej("bundle_invalid_tar"))?)?;
        let prefix = parse_cstr(hdr.get(345..500).ok_or_else(|| rej("bundle_invalid_tar"))?)?;
        let full_name = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        ensure(is_safe_tar_name(&full_name), "bundle_unsafe_path")?;
        ensure(!entries.contains_key(&full_name), "bundle_duplicate_entry")?;

        let size_u64 = parse_octal(hdr.get(124..136).ok_or_else(|| rej("bundle_invalid_tar"))?)?;
        let size = usize::try_from(size_u64).map_err(|_| rej("bundle_too_large"))?;
        let data_start = offset + TAR_BLOCK;
        let data_end = data_start.checked_add(size).ok_or_else(|| rej("bundle_truncated"))?;
        let data = bytes.get(data_start..data_end).ok_or_else(|| rej("bundle_truncated"))?;
        entries.insert(full_name, data.to_vec());

        let padded = size.div_ceil(TAR_BLOCK).checked_mul(TAR_BLOCK).ok_or_else(|| rej("bundle_truncated"))?;
        offset = data_start.checked_add(padded).ok_or_else(|| rej("bundle_truncated"))?;
    }
    Ok(entries)
}

fn parse_cstr(raw: &[u8]) -> Result<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let slice = raw.get(..end).ok_or_else(|| rej("bundle_invalid_tar"))?;
    std::str::from_utf8(slice).map(str::to_owned).map_err(|_| rej("bundle_invalid_tar"))
}

fn parse_octal(raw: &[u8]) -> Result<u64> {
    let s = parse_cstr(raw)?;
    let trimmed = s.trim_matches(|c: char| c == ' ' || c == '\0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| rej("bundle_invalid_tar"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn builds_and_verifies_case_bundle_and_catches_tampering() {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();

        let q = Connection::open(state.join("shadow-queue.sqlite")).unwrap();
        q.execute_batch(
            "CREATE TABLE events(id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL, \
             priority INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, state TEXT NOT NULL, \
             attempts INTEGER NOT NULL DEFAULT 0, lease_token TEXT, lease_until REAL, result TEXT);\
             CREATE TABLE manager_reviews(case_id TEXT PRIMARY KEY, kind TEXT NOT NULL, record INTEGER, \
             source_digest TEXT, level INTEGER, asked_at REAL NOT NULL, answered_at REAL, outcome TEXT NOT NULL, \
             disposition TEXT, confidence TEXT, abstained INTEGER, model TEXT, day INTEGER NOT NULL);",
        )
        .unwrap();
        q.execute(
            "INSERT INTO events(id,body,body_digest,priority,created,updated,state,attempts,result) \
             VALUES(?1,?2,?3,1,1700000000.0,1700000001.0,'incomplete',0,?4)",
            rusqlite::params![
                "case-demo-1",
                r#"{"event_id":"case-demo-1","signature_id":"shell_download_exec","detector_severity_raw":12}"#,
                "abc123",
                r#"{"reason":"shadow_no_model"}"#,
            ],
        )
        .unwrap();
        q.execute(
            "INSERT INTO manager_reviews(case_id,kind,record,source_digest,level,asked_at,answered_at,outcome,disposition,confidence,abstained,model,day) \
             VALUES('case-demo-1','case',7,'abc123',12,1700000002.0,1700000005.0,'verdict','needs_review','high',0,'demo-model',20804)",
            [],
        )
        .unwrap();
        drop(q);

        let ev = Connection::open(state.join("agent-evidence.sqlite")).unwrap();
        ev.execute_batch(
            "CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, asset TEXT NOT NULL, \
             mapped INTEGER NOT NULL, event_id TEXT, observed_ms INTEGER NOT NULL, decided REAL NOT NULL, \
             mode TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT, rule_id INTEGER, rule_level INTEGER, \
             routine INTEGER NOT NULL, late INTEGER NOT NULL, admission TEXT, body BLOB);",
        )
        .unwrap();
        ev.execute(
            "INSERT INTO agent_decisions(record,device,asset,mapped,event_id,observed_ms,decided,mode,outcome,code,rule_id,rule_level,routine,late,admission) \
             VALUES(7,'dev-demo','demo-host',1,'case-demo-1',1700000000000,1700000001.0,'shadow','case','shell_download_exec',NULL,12,0,0,'admitted')",
            [],
        )
        .unwrap();
        drop(ev);

        let bundle = dir.path().join("case-demo-1.tar");
        let built = build_bundle(&state, "case-demo-1", &bundle).unwrap();
        assert_eq!(built.get("status").and_then(Value::as_str), Some("built"));
        assert_eq!(built.get("entries").and_then(Value::as_u64), Some(4));

        let verified = verify_bundle(&bundle).unwrap();
        assert_eq!(verified.get("status").and_then(Value::as_str), Some("verified"));
        assert_eq!(verified.get("case_id").and_then(Value::as_str), Some("case-demo-1"));
        assert_eq!(verified.get("bundle_sha256"), built.get("bundle_sha256"));

        // Flip 1 byte inside the case.json payload (after first 512-byte USTAR header) -> MUST fail verification!
        let mut tampered = fs::read(&bundle).unwrap();
        tampered[520] ^= 0x01;
        let bad_path = dir.path().join("tampered.tar");
        fs::write(&bad_path, &tampered).unwrap();
        let err = verify_bundle(&bad_path).unwrap_err();
        assert_eq!(err.code(), "bundle_entry_hash_mismatch");
    }

    #[test]
    fn exports_archived_case_without_priority_and_links_agent_decisions_via_record_id() {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();

        // Real cold archive schema: NO `priority` column, HAS `archived`.
        let arch = Connection::open(state.join("shadow-archive.sqlite")).unwrap();
        arch.execute_batch(
            "CREATE TABLE events(id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL, \
             state TEXT NOT NULL, attempts INTEGER NOT NULL, result TEXT, created REAL NOT NULL, \
             updated REAL NOT NULL, archived REAL NOT NULL, notification TEXT, delivery_attempts TEXT NOT NULL, \
             record_digest TEXT NOT NULL);",
        )
        .unwrap();
        arch.execute(
            "INSERT INTO events VALUES('case-arch-9', ?1, 'deadbeef', 'incomplete', 0, ?2, 1700000100.0, 1700000101.0, 1700000500.0, NULL, '[]', 'rec-dig')",
            rusqlite::params![
                r#"{"event_id":"case-arch-9","signature_id":"5402","detector_severity_raw":3}"#,
                r#"{"reason":"shadow_no_model"}"#,
            ],
        )
        .unwrap();
        drop(arch);

        // Hot queue has NO event row for case-arch-9, only manager_reviews linking case_id -> record 42.
        let q = Connection::open(state.join("shadow-queue.sqlite")).unwrap();
        q.execute_batch(
            "CREATE TABLE events(id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL, \
             priority INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, state TEXT NOT NULL, \
             attempts INTEGER NOT NULL DEFAULT 0, lease_token TEXT, lease_until REAL, result TEXT);\
             CREATE TABLE manager_reviews(case_id TEXT PRIMARY KEY, kind TEXT NOT NULL, record INTEGER, \
             source_digest TEXT, level INTEGER, asked_at REAL NOT NULL, answered_at REAL, outcome TEXT NOT NULL, \
             disposition TEXT, confidence TEXT, abstained INTEGER, model TEXT, day INTEGER NOT NULL);",
        )
        .unwrap();
        q.execute(
            "INSERT INTO manager_reviews(case_id,kind,record,source_digest,level,asked_at,answered_at,outcome,disposition,confidence,abstained,model,day) \
             VALUES('case-arch-9','case',42,'deadbeef',3,1700000102.0,1700000105.0,'incomplete',NULL,NULL,0,NULL,20804)",
            [],
        )
        .unwrap();
        drop(q);

        // Agent evidence row uses a DIFFERENT event_id (the sensor's event_id, not the projected case_id!).
        let ev = Connection::open(state.join("agent-evidence.sqlite")).unwrap();
        ev.execute_batch(
            "CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, asset TEXT NOT NULL, \
             mapped INTEGER NOT NULL, event_id TEXT, observed_ms INTEGER NOT NULL, decided REAL NOT NULL, \
             mode TEXT NOT NULL, outcome TEXT NOT NULL, code TEXT, rule_id INTEGER, rule_level INTEGER, \
             routine INTEGER NOT NULL, late INTEGER NOT NULL, admission TEXT, body BLOB);",
        )
        .unwrap();
        ev.execute(
            "INSERT INTO agent_decisions(record,device,asset,mapped,event_id,observed_ms,decided,mode,outcome,code,rule_id,rule_level,routine,late,admission) \
             VALUES(42,'dev-42','sensor-host',1,'agent-native-evt-999',1700000100000,1700000101.0,'shadow','case','sudo',5402,3,0,0,'admitted')",
            [],
        )
        .unwrap();
        drop(ev);

        let bundle = dir.path().join("archived.tar");
        let built = build_bundle(&state, "case-arch-9", &bundle).unwrap();
        assert_eq!(built.get("source_store").and_then(Value::as_str), Some("shadow-archive.sqlite"));
        let verified = verify_bundle(&bundle).unwrap();
        assert_eq!(verified.get("status").and_then(Value::as_str), Some("verified"));

        // Decode tar and verify related_events.json was populated via manager_reviews.record = 42!
        let raw = fs::read(&bundle).unwrap();
        let entries = decode_ustar(&raw).unwrap();
        let rel: serde_json::Value = serde_json::from_slice(&entries["related_events.json"]).unwrap();
        assert_eq!(rel["events"].as_array().unwrap().len(), 1);
        assert_eq!(rel["events"][0]["record"], 42);
        assert_eq!(rel["events"][0]["event_id"], "agent-native-evt-999");

        // Also test sealed archive-segments/<sha>.sqlite lookup!
        let seg_dir = state.join("archive-segments");
        fs::create_dir(&seg_dir).unwrap();
        let sha = "a".repeat(64);
        let cat = Connection::open(seg_dir.join("catalog.sqlite")).unwrap();
        cat.execute_batch(
            "CREATE TABLE segments(sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL, records INTEGER NOT NULL, \
             content_digest TEXT NOT NULL, prepared REAL NOT NULL, sealed REAL, phase TEXT NOT NULL);",
        )
        .unwrap();
        cat.execute(
            "INSERT INTO segments VALUES(?1, 4096, 1, 'cd', 1700000000.0, 1700000900.0, 'sealed')",
            [sha.as_str()],
        )
        .unwrap();
        drop(cat);
        let part = Connection::open(seg_dir.join(format!("{sha}.sqlite"))).unwrap();
        part.execute_batch(
            "CREATE TABLE events(id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL, \
             state TEXT NOT NULL, attempts INTEGER NOT NULL, result TEXT, created REAL NOT NULL, \
             updated REAL NOT NULL, archived REAL NOT NULL, notification TEXT, delivery_attempts TEXT NOT NULL, \
             record_digest TEXT NOT NULL);",
        )
        .unwrap();
        part.execute(
            "INSERT INTO events VALUES('case-seg-7', '{\"event_id\":\"case-seg-7\"}', 'beef', 'done', 1, NULL, 1700000200.0, 1700000201.0, 1700000800.0, NULL, '[]', 'rd')",
            [],
        )
        .unwrap();
        drop(part);

        let seg_bundle = dir.path().join("seg.tar");
        let built_seg = build_bundle(&state, "case-seg-7", &seg_bundle).unwrap();
        assert_eq!(
            built_seg.get("source_store").and_then(Value::as_str),
            Some(format!("archive-segments/{sha}.sqlite").as_str())
        );
        verify_bundle(&seg_bundle).unwrap();
    }
}
