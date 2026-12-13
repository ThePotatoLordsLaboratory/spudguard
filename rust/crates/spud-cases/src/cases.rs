//! Bounded, read-only operator views of an existing work queue (`cases.py`).
//!
//! Every record shown is loaded through the integrity-checked `get` of its
//! store (body digest verified, sizes bounded). Projections copy only listed
//! scalar fields, truncated; model output is labelled untrusted and nothing
//! here executes or writes.

use crate::deadline::Deadline;
use crate::error::{CasesError, Result};
use crate::sql::{self, reject};
use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use spud_proto::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Python `cases.STATES` (legacy queue states).
pub const STATES: [&str; 4] = ["pending", "processing", "needs_review", "incomplete"];
/// Event fields projected by [`show_case`].
pub const EVENT_FIELDS: [&str; 18] = [
    "event_id",
    "observed_at",
    "collector_id",
    "source_format",
    "provenance",
    "identity_assurance",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "transport",
    "signature_id",
    "signature",
    "category",
    "detector_severity",
    "action",
    "test_event",
    "source_digest",
];
/// Event fields projected by [`list_item`].
pub const LIST_FIELDS: [&str; 6] =
    ["event_id", "observed_at", "detector_severity", "source_format", "signature_id", "test_event"];
/// Maximum stored event body (`intake.MAX_EVENT_BYTES`).
pub const MAX_EVENT_BYTES: i64 = 65_536;
/// Maximum stored result.
pub const MAX_RESULT_BYTES: i64 = 48_000;
/// Maximum listing size.
pub const MAX_LIST: i64 = 100;

/// One case as returned by a store's integrity-checked `get`.
#[derive(Clone, Debug, PartialEq)]
pub struct Case {
    /// The verified event body.
    pub event: Value,
    /// Stored queue state (raw).
    pub state: Value,
    /// Stored attempts (raw).
    pub attempts: Value,
    /// Parsed result object, if any.
    pub result: Option<Value>,
    /// Archive time (archive reads only; Python key absent otherwise).
    pub archived_at: Option<Value>,
    /// The verified archive record for segment lookups (`_archive_record`).
    pub archive_record: Option<Map>,
}

/// A store that cases can be read from: the active queue or archive
/// ([`crate::ReadOnlyQueue`]) or one sealed archive part.
pub trait CaseSource {
    /// The store's connection (read-only for queries).
    fn conn(&self) -> &Connection;
    /// True for archive stores (cold archive or parts).
    fn is_archive(&self) -> bool;
    /// Python `queue.archive and os.path.lexists(queue.segment_directory)`.
    fn has_segments(&self) -> bool {
        false
    }
    /// Integrity-checked case read.
    fn get(&self, event_id: &str) -> Result<Case>;
    /// Python `hasattr(queue, 'sealed_digests')`: `None` when unsupported.
    fn sealed_digests(&self, _ids: &[String]) -> Option<Result<BTreeMap<String, String>>> {
        None
    }
    /// Query budget.
    fn deadline(&self) -> Option<&Deadline> {
        None
    }
}

/// Python `cases._scalar(value, limit)`, for display: a string is cut to `limit` characters
/// and, unlike Python, each control or direction-changing character in it is shown as U+FFFD
/// ([`sql::display_chars`]), so text from a watched machine cannot hide or reorder what is
/// shown next to it.
pub fn scalar(value: Option<&Value>, limit: usize) -> Value {
    match value {
        Some(v @ (Value::Null | Value::Bool(_) | Value::Number(_))) => v.clone(),
        Some(Value::String(s)) => Value::String(sql::display_chars(s, limit)),
        _ => Value::Null,
    }
}

/// `scalar` with the default limit (240).
pub fn scalar240(value: Option<&Value>) -> Value {
    scalar(value, 240)
}

/// Python `cases._result(raw)`.
pub fn parse_result(raw: &SqlValue) -> Result<Option<Value>> {
    match raw {
        SqlValue::Null => Ok(None),
        SqlValue::Text(s) if s.len() as i64 <= MAX_RESULT_BYTES => {
            let value = sql::strict_json(s, &sql::RESULT_LIMITS)?;
            if !matches!(value, Value::Object(_)) {
                return Err(reject("invalid_result"));
            }
            Ok(Some(value))
        }
        _ => Err(reject("result_size_limit")),
    }
}

/// Python `cases._validate_id`.
pub fn validate_id(event_id: &str) -> Result<()> {
    if event_id.is_empty() || event_id.chars().count() > 128 {
        return Err(reject("invalid_event_id"));
    }
    Ok(())
}

/// Python `cases.bounded_get`: check stored sizes before decoding anything.
pub fn bounded_get(store: &dyn CaseSource, event_id: &str) -> Result<Case> {
    let row: Option<(Option<i64>, Option<i64>)> = {
        let mut stmt = store
            .conn()
            .prepare("SELECT length(CAST(body AS BLOB)), length(CAST(result AS BLOB)) FROM events WHERE id=?1")?;
        let mut rows = stmt.query([event_id])?;
        match rows.next()? {
            Some(r) => Some((r.get(0)?, r.get(1)?)),
            None => None,
        }
    };
    let Some((body_len, result_len)) = row else {
        if store.has_segments() {
            // The part reader enforces body/result and integrity bounds.
            return store.get(event_id);
        }
        return Err(reject("unknown_event"));
    };
    match body_len {
        Some(b) if b <= MAX_EVENT_BYTES && result_len.is_none_or(|r| r <= MAX_RESULT_BYTES) => store.get(event_id),
        _ => Err(reject("case_size_limit")),
    }
}

fn checked_parts(case: &Case) -> Result<(&Map, Option<&Map>)> {
    let Value::Object(event) = &case.event else { return Err(reject("invalid_case")) };
    let result = match &case.result {
        None => None,
        Some(Value::Object(r)) => Some(r),
        Some(_) => return Err(reject("invalid_case")),
    };
    Ok((event, result))
}

/// Python `cases.list_cases`.
pub fn list_cases(queue: &crate::ReadOnlyQueue, state: Option<&str>, limit: i64) -> Result<Vec<Value>> {
    if state.is_some_and(|s| !STATES.contains(&s)) {
        return Err(reject("invalid_state"));
    }
    if limit < 1 {
        return Err(reject("invalid_limit"));
    }
    let limit = limit.min(MAX_LIST);
    if queue.has_segments() {
        let filter = crate::case_query::Filter { state: state.map(str::to_owned), ..Default::default() };
        let page = crate::case_query::query_cases(queue, true, &filter, crate::case_query::Order::Newest, limit, 0)?;
        return page.get("cases").and_then(Value::as_array).cloned().ok_or(reject("invalid_query"));
    }
    let ids: Vec<SqlValue> = {
        let conn = queue.conn();
        let mut out = Vec::new();
        let mut collect = |rows: &mut rusqlite::Rows<'_>| -> Result<()> {
            while let Some(r) = rows.next()? {
                out.push(r.get::<_, SqlValue>(0)?);
            }
            Ok(())
        };
        match state {
            Some(s) => {
                let mut stmt =
                    conn.prepare("SELECT id FROM events WHERE state=?1 ORDER BY created DESC,id LIMIT ?2")?;
                collect(&mut stmt.query(rusqlite::params![s, limit])?)?;
            }
            None => {
                let mut stmt = conn.prepare("SELECT id FROM events ORDER BY created DESC,id LIMIT ?1")?;
                collect(&mut stmt.query([limit])?)?;
            }
        }
        out
    };
    let mut cases = Vec::with_capacity(ids.len());
    for id in ids {
        let SqlValue::Text(id) = id else { return Err(reject("unknown_event")) };
        let case = bounded_get(queue, &id)?;
        let (event, result) = checked_parts(&case)?;
        cases.push(Value::Object(list_item(event, &case, result)?));
    }
    Ok(cases)
}

/// Python `cases.list_item`.
pub fn list_item(event: &Map, case: &Case, result: Option<&Map>) -> Result<Map> {
    let mut item = Map::new();
    for key in LIST_FIELDS {
        item.insert(key.to_owned(), scalar240(event.get(key)));
    }
    item.insert("state".into(), scalar240(Some(&case.state)));
    item.insert("attempts".into(), scalar240(Some(&case.attempts)));
    let truthy = result.is_some_and(|r| !r.is_empty());
    item.insert(
        "model_status".into(),
        if truthy { scalar240(result.and_then(|r| r.get("status"))) } else { Value::Null },
    );
    item.insert(
        "model_reason".into(),
        if truthy { scalar240(result.and_then(|r| r.get("reason"))) } else { Value::Null },
    );
    if let Some(group) = result.filter(|r| !r.is_empty()).and_then(|r| r.get("group_review")) {
        item.insert("group_review".into(), Value::Object(group_projection(group)?));
    }
    Ok(item)
}

/// Python `cases.group_projection`: an incomplete or malformed group marker
/// must not silently become an individual review.
pub fn group_projection(value: &Value) -> Result<Map> {
    let Value::Object(v) = value else { return Err(reject("invalid_group_metadata")) };
    let members = v.get("member_count").and_then(|m| match m {
        Value::Number(n) => n.as_i64(),
        _ => None,
    });
    if v.get("mode").and_then(Value::as_str) != Some("aggregate_metadata")
        || v.get("individual_verdict") != Some(&Value::Bool(false))
        || v.get("operator_review_required") != Some(&Value::Bool(true))
        || !members.is_some_and(|m| (2..=128).contains(&m))
    {
        return Err(reject("invalid_group_metadata"));
    }
    let mut out = Map::new();
    for key in [
        "group_id",
        "member_count",
        "membership_digest",
        "seed_event_id",
        "first_at",
        "last_at",
        "mode",
        "individual_verdict",
        "operator_review_required",
    ] {
        out.insert(key.to_owned(), scalar(v.get(key), 128));
    }
    Ok(out)
}

fn scalar_list(value: Option<&Value>, take: usize, limit: usize) -> Value {
    match value {
        Some(Value::Array(items)) => Value::Array(items.iter().take(take).map(|i| scalar(Some(i), limit)).collect()),
        _ => Value::Array(Vec::new()),
    }
}

/// Python `cases.show_case`.
pub fn show_case(store: &dyn CaseSource, event_id: &str) -> Result<Map> {
    validate_id(event_id)?;
    let case = bounded_get(store, event_id)?;
    show_from_case(&case)
}

/// The projection of [`show_case`] for an already loaded case.
pub fn show_from_case(case: &Case) -> Result<Map> {
    let (event, result) = checked_parts(case)?;
    let model = match result {
        None => Value::Null,
        Some(r) => {
            let mut m = Map::new();
            for key in ["status", "reason", "summary_untrusted", "investigator_model"] {
                let limit = if key == "summary_untrusted" { 4000 } else { 240 };
                m.insert(key.to_owned(), scalar(r.get(key), limit));
            }
            let ids = r.get("evidence_ids").unwrap_or(&Value::Null);
            m.insert(
                "evidence_ids".into(),
                if r.contains_key("evidence_ids") { scalar_list(Some(ids), 20, 128) } else { Value::Array(Vec::new()) },
            );
            let decisions = match r.get("decisions") {
                None => Value::Array(Vec::new()),
                Some(Value::Array(d)) => Value::Array(
                    d.iter()
                        .take(1)
                        .filter_map(|d| d.as_object())
                        .map(|d| {
                            Value::Object(
                                ["status", "reason"].iter().map(|k| ((*k).to_owned(), scalar240(d.get(*k)))).collect(),
                            )
                        })
                        .collect(),
                ),
                Some(_) => Value::Array(Vec::new()),
            };
            m.insert("proposal_decisions".into(), decisions);
            if let Some(group) = r.get("group_review") {
                m.insert("group_review".into(), Value::Object(group_projection(group)?));
                let citations = if r.contains_key("group_citations") {
                    scalar_list(r.get("group_citations"), 1, 128)
                } else {
                    Value::Array(Vec::new())
                };
                m.insert("group_citations".into(), citations);
                m.insert("proposal_decisions".into(), Value::Array(Vec::new()));
            }
            Value::Object(m)
        }
    };
    let mut ev = Map::new();
    for key in EVENT_FIELDS {
        ev.insert(key.to_owned(), scalar240(event.get(key)));
    }
    let mut out = Map::new();
    out.insert("event".into(), Value::Object(ev));
    out.insert("state".into(), scalar240(Some(&case.state)));
    out.insert("attempts".into(), scalar240(Some(&case.attempts)));
    out.insert("archived_at".into(), case.archived_at.clone().unwrap_or(Value::Null));
    out.insert("model_generated_untrusted".into(), model);
    out.insert("execution".into(), Value::from("none"));
    out.insert("operator_review_required".into(), Value::Bool(true));
    Ok(out)
}

/// Console case detail (Python `ui_api.Api.case` without HTTP): [`show_case`]
/// plus preserved source uncertainty and [`crate::case_query::extras`].
pub fn case_detail(
    store: &dyn CaseSource,
    event_id: &str,
    archive: bool,
    dns: Option<&dyn crate::case_query::NetworkContextValidator>,
) -> Result<Map> {
    let mut detail = show_case(store, event_id)?;
    let raw = bounded_get(store, event_id)?;
    let Value::Object(event) = &raw.event else { return Err(reject("invalid_case")) };
    if let Some(Value::Object(ev)) = detail.get_mut("event") {
        ev.insert("detector_severity_raw".into(), scalar240(event.get("detector_severity_raw")));
        ev.insert("signature_revision".into(), scalar240(event.get("signature_revision")));
        ev.insert("limitations".into(), scalar_list(event.get("limitations"), 8, 240));
        // Python: metadata = event.get('source_metadata', {}); missing counts as a dict.
        match event.get("source_metadata") {
            None => {
                ev.insert("source_agent_id_claim".into(), Value::Null);
                ev.insert("source_manager_name_claim".into(), Value::Null);
            }
            Some(Value::Object(meta)) => {
                ev.insert("source_agent_id_claim".into(), scalar(meta.get("agent_id_claim"), 8));
                ev.insert("source_manager_name_claim".into(), scalar(meta.get("manager_name_claim"), 120));
            }
            Some(_) => {}
        }
    }
    detail.insert("context".into(), Value::Object(crate::case_query::extras(store, event_id, &raw, archive, dns)?));
    Ok(detail)
}

/// The failure document the CLI prints (no detail leaks).
pub fn cli_failure() -> Value {
    Value::Object(spud_proto::map_of([
        ("status", Value::from("failed")),
        ("reason", Value::from("input_or_storage_rejected")),
        ("execution", Value::from("none")),
    ]))
}

/// Python `cases.main(argv)`: `--queue PATH [--archive] (list [--state S] [--limit N] | show EVENT_ID)`.
/// Returns the exit code and one line of ASCII-escaped JSON. Opening is
/// read-only and never creates the queue file.
pub fn cli_main(argv: &[String]) -> (i32, String) {
    match cli_run(argv) {
        Ok(v) => (0, sql::canonical(&v)),
        Err(_) => (1, sql::canonical(&cli_failure())),
    }
}

fn cli_run(argv: &[String]) -> Result<Value> {
    let mut queue: Option<&str> = None;
    let mut archive = false;
    let mut rest: Vec<&str> = Vec::new();
    let mut it = argv.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        match arg {
            "--queue" => queue = Some(it.next().ok_or(reject("invalid_arguments"))?),
            "--archive" => archive = true,
            other => rest.push(other),
        }
    }
    let queue = queue.ok_or(reject("invalid_arguments"))?;
    if queue.len() > 4096 {
        return Err(reject("invalid_path"));
    }
    let (command, args) = rest.split_first().ok_or(reject("invalid_arguments"))?;
    let path = std::path::absolute(Path::new(queue)).map_err(|_| reject("invalid_path"))?;
    match *command {
        "list" => {
            let mut state = None;
            let mut limit = 20_i64;
            let mut it = args.iter();
            while let Some(arg) = it.next() {
                match *arg {
                    "--state" => {
                        let s = *it.next().ok_or(reject("invalid_arguments"))?;
                        if !STATES.contains(&s) {
                            return Err(reject("invalid_arguments"));
                        }
                        state = Some(s);
                    }
                    "--limit" => {
                        let n = it.next().ok_or(reject("invalid_arguments"))?;
                        limit = n.trim().parse::<i64>().map_err(|_| reject("invalid_arguments"))?;
                    }
                    _ => return Err(reject("invalid_arguments")),
                }
            }
            let reader = crate::ReadOnlyQueue::open(&path, archive)?;
            Ok(Value::Array(list_cases(&reader, state, limit)?))
        }
        "show" => {
            let [id] = args else { return Err(reject("invalid_arguments")) };
            let reader = crate::ReadOnlyQueue::open(&path, archive)?;
            Ok(Value::Object(show_case(&reader, id)?))
        }
        _ => Err(CasesError::rejected("invalid_arguments")),
    }
}
