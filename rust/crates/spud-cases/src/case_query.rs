//! Bounded read-only case queries over active and verified sealed stores.
use crate::{
    cases::{self, Case, CaseSource, bounded_get},
    error::Result,
    queue::ReadOnlyQueue,
    sql::{self, reject},
};
use rusqlite::types::Value as SqlValue;
use spud_proto::{Map, Value};
#[derive(Debug, Default)]
pub struct Filter {
    pub state: Option<String>,
    pub severity: Option<String>,
    pub reason: Option<String>,
    pub model: Option<String>,
}
#[derive(Debug, Clone, Copy)]
pub enum Order {
    Newest,
    Oldest,
    Updated,
}
pub trait NetworkContextValidator {
    fn validate(&self, context: &Value) -> Result<Value>;
}
pub fn query_cases(
    queue: &ReadOnlyQueue,
    archive: bool,
    filter: &Filter,
    order: Order,
    limit: i64,
    offset: i64,
) -> Result<Map> {
    if !(1..=100).contains(&limit) || !(0..=100000).contains(&offset) {
        return Err(reject("invalid_query"));
    }
    if filter.state.as_deref().is_some_and(|s| !cases::STATES.contains(&s))
        || filter.severity.as_deref().is_some_and(|s| !["low", "medium", "high", "critical"].contains(&s))
    {
        return Err(reject("invalid_query"));
    }
    if [filter.reason.as_deref(), filter.model.as_deref()]
        .into_iter()
        .flatten()
        .any(|s| s.len() > 64 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        return Err(reject("invalid_query"));
    }
    crate::archive_query::with_sources(queue, archive, |stores| {
        let mut clauses = Vec::new();
        let mut args = Vec::new();
        for (column, value) in [
            ("state", &filter.state),
            ("CASE WHEN json_valid(body) THEN json_extract(body,'$.detector_severity') END", &filter.severity),
            ("CASE WHEN json_valid(result) THEN json_extract(result,'$.reason') END", &filter.reason),
        ] {
            if let Some(v) = value {
                clauses.push(format!("{column}=?"));
                args.push(SqlValue::Text(v.clone()));
            }
        }
        if let Some(model) = &filter.model {
            if model == "none" {
                clauses.push(
                    "CASE WHEN json_valid(result) THEN json_extract(result,'$.investigator_model') END IS NULL".into(),
                );
            } else {
                clauses
                    .push("CASE WHEN json_valid(result) THEN json_extract(result,'$.investigator_model') END=?".into());
                args.push(SqlValue::Text(model.clone()));
            }
        }
        let clause = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
        let ordering = match order {
            Order::Newest => "created DESC,id",
            Order::Oldest => "created ASC,id",
            Order::Updated => "updated DESC,id",
        };
        let mut candidates = Vec::new();
        let mut total = 0_i64;
        for (index, store) in stores.iter().enumerate() {
            crate::deadline::budget(store.deadline())?;
            total += store.conn().query_row(
                &format!("SELECT count(*) FROM events{clause}"),
                rusqlite::params_from_iter(&args),
                |r| r.get::<_, i64>(0),
            )?;
            let mut p = args.clone();
            p.push(SqlValue::Integer(offset + limit));
            let mut st = store
                .conn()
                .prepare(&format!("SELECT id,created,updated FROM events{clause} ORDER BY {ordering} LIMIT ?"))?;
            let mut rows = st.query(rusqlite::params_from_iter(&p))?;
            while let Some(r) = rows.next()? {
                let id: String = r.get(0)?;
                let created: f64 = r.get(1)?;
                let updated: f64 = r.get(2)?;
                if !created.is_finite() || !updated.is_finite() {
                    return Err(reject("invalid_archive_order_value"));
                }
                candidates.push((id, created, updated, index));
            }
            // Retain only the global page prefix; memory does not scale with part count.
            candidates.sort_by(|a, b| {
                let x = if matches!(order, Order::Updated) { a.2 } else { a.1 };
                let y = if matches!(order, Order::Updated) { b.2 } else { b.1 };
                let cmp = if matches!(order, Order::Oldest) { x.total_cmp(&y) } else { y.total_cmp(&x) };
                cmp.then_with(|| a.0.cmp(&b.0)).then(a.3.cmp(&b.3))
            });
            candidates.truncate((offset + limit) as usize);
        }
        let mut items = Vec::new();
        let mut degraded = false;
        let mut seen = std::collections::BTreeSet::new();
        for (id, created, updated, index) in candidates.into_iter().skip(offset as usize).take(limit as usize) {
            if !seen.insert(id.clone()) {
                return Err(reject("duplicate_segment_event"));
            }
            let store = *stores.get(index).ok_or(reject("invalid_query"))?;
            let item = (|| -> Result<Map> {
                let c = bounded_get(store, &id)?;
                let e = c.event.as_object().ok_or(reject("invalid_case"))?;
                cases::list_item(e, &c, c.result.as_ref().and_then(Value::as_object))
            })();
            let mut item = match item {
                Ok(v) => v,
                Err(e) if e.is_integrity() => {
                    degraded = true;
                    spud_proto::map_of([
                        ("event_id", Value::from(id)),
                        ("record_error", "integrity_or_format_check_failed".into()),
                    ])
                }
                Err(e) => return Err(e),
            };
            item.insert("created_at".into(), Value::from_f64(created).unwrap_or(Value::Null));
            item.insert("updated_at".into(), Value::from_f64(updated).unwrap_or(Value::Null));
            items.push(Value::Object(item));
        }
        let more = offset + (items.len() as i64) < total;
        Ok(spud_proto::map_of([
            ("total", Value::from(total)),
            ("offset", offset.into()),
            ("cases", Value::Array(items)),
            ("degraded", degraded.into()),
            ("has_more", more.into()),
        ]))
    })
}
pub fn extras(
    store: &dyn CaseSource,
    event_id: &str,
    case: &Case,
    archive: bool,
    _dns: Option<&dyn NetworkContextValidator>,
) -> Result<Map> {
    cases::validate_id(event_id)?;
    let row = sql::query_one(store.conn(), "SELECT created,updated FROM events WHERE id=?1", [event_id])?;
    let mut out = Map::new();
    if let Some(row) = row {
        out = sql::row_to_map(&row)?;
    }
    out.insert("archive".into(), archive.into());
    out.insert("execution".into(), "none".into());
    if let Some(e) = case.event.as_object() {
        out.insert("relationship".into(), crate::correlation::relationship(e).into());
    }
    // No injected DNS/network validator means no network-context authority.
    Ok(out)
}
