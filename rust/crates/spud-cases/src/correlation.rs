//! Same-source temporal context; never identity assurance or response authority.
use crate::{
    cases::{CaseSource, bounded_get},
    error::Result,
    sql::reject,
};
use spud_proto::{Map, Value};
pub const ENDPOINT_RELATIONSHIP: &str = "Same collector, manager and agent ID claims within preceding 15 minutes; identity unresolved, not independent corroboration.";
pub const FLOW_RELATIONSHIP: &str = "Same collector, manager and agent ID claims and exact reported gateway endpoint tuple (including available ports/transport) within preceding 15 minutes; contextual association, identity unresolved, not independent corroboration.";
fn flow(e: &Map) -> bool {
    e.get("category").and_then(Value::as_str).is_some_and(|s| s.split(',').any(|v| v == "defense_flow"))
}
pub fn relationship(e: &Map) -> &'static str {
    if flow(e) { FLOW_RELATIONSHIP } else { ENDPOINT_RELATIONSHIP }
}
pub fn key(e: &Map) -> Option<Vec<Value>> {
    if e.get("source_format").and_then(Value::as_str) != Some("wazuh-alert")
        || e.get("provenance").and_then(Value::as_str) != Some("verified_local_manager_file")
    {
        return None;
    }
    let m = e.get("source_metadata")?.as_object()?;
    let mut out = Vec::new();
    for v in [e.get("collector_id")?, m.get("manager_name_claim")?, m.get("agent_id_claim")?] {
        if v.as_str()?.is_empty() {
            return None;
        }
        out.push(v.clone());
    }
    if m.get("manager_name_claim")?.as_str()? == "unspecified" {
        return None;
    }
    if flow(e) {
        out.push("gateway_flow".into());
        for k in ["src_ip", "dst_ip"] {
            let s = e.get(k)?.as_str()?;
            if s.contains('%') || s.parse::<std::net::IpAddr>().ok()?.to_string() != s {
                return None;
            }
            out.push(s.into());
        }
        for k in ["src_port", "dst_port"] {
            let v = e.get(k).unwrap_or(&Value::Null);
            if v != &Value::Null && !v.as_number().and_then(|n| n.as_i64()).is_some_and(|n| (0..=65535).contains(&n)) {
                return None;
            }
            out.push(v.clone());
        }
        let t = e.get("transport").and_then(Value::as_str).unwrap_or("unknown");
        if !["tcp", "udp", "icmp", "icmp6", "icmpv6", "unknown"].contains(&t) {
            return None;
        }
        out.push(t.into());
    }
    Some(out)
}
fn time(e: &Map) -> Option<f64> {
    e.get("observed_at")?.as_number()?.to_f64_lossy().filter(|n| n.is_finite() && (0.0..=4102444800.0).contains(n))
}
pub fn matches(seed: &Map, candidate: &Map) -> bool {
    let (Some(k), Some(a), Some(b)) = (key(seed), time(seed), time(candidate)) else { return false };
    Some(k) == key(candidate)
        && candidate.get("event_id").and_then(Value::as_str).is_some()
        && seed.get("event_id").and_then(Value::as_str).is_some()
        && candidate.get("event_id") != seed.get("event_id")
        && (a - 900.0..=a).contains(&b)
}
pub fn related(store: &dyn CaseSource, seed: &Map) -> Result<Vec<Value>> {
    let (Some(identity), Some(time)) = (key(seed), time(seed)) else {
        return Ok(Vec::new());
    };
    let mut args = vec![rusqlite::types::Value::Text(
        seed.get("event_id").and_then(Value::as_str).ok_or(reject("related_evidence_integrity"))?.into(),
    )];
    for v in identity.iter().take(3) {
        args.push(rusqlite::types::Value::Text(v.as_str().ok_or(reject("related_evidence_integrity"))?.into()));
    }
    args.push(rusqlite::types::Value::Real(time - 900.0));
    args.push(rusqlite::types::Value::Real(time));
    let flow_sql = "instr(',' || coalesce(json_extract(body,'$.category'),'') || ',', ',defense_flow,')";
    let mut predicates = Vec::new();
    if identity.len() > 3 {
        predicates.push(format!("{flow_sql}>0"));
        for (field, v) in ["src_ip", "dst_ip", "src_port", "dst_port"].iter().zip(identity.iter().skip(4)) {
            predicates.push(format!("json_extract(body,'$.{field}') IS ?"));
            args.push(match v {
                Value::Null => rusqlite::types::Value::Null,
                Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                Value::Number(n) => {
                    rusqlite::types::Value::Integer(n.as_i64().ok_or(reject("related_evidence_integrity"))?)
                }
                _ => return Err(reject("related_evidence_integrity")),
            });
        }
        predicates.push("coalesce(json_extract(body,'$.transport'),'unknown')=?".into());
        args.push(rusqlite::types::Value::Text(
            identity.last().and_then(Value::as_str).ok_or(reject("related_evidence_integrity"))?.into(),
        ));
    } else {
        predicates.push(format!("{flow_sql}=0"));
    }
    // CASE short-circuits malformed JSON; only scoped candidates are decoded
    // and digest-checked, with the endpoint tuple applied before LIMIT.
    let query = format!(
        "SELECT id FROM events WHERE id != ? AND CASE WHEN json_valid(body) THEN json_extract(body,'$.source_format')='wazuh-alert' AND json_extract(body,'$.provenance')='verified_local_manager_file' AND json_extract(body,'$.collector_id')=? AND json_extract(body,'$.source_metadata.manager_name_claim')=? AND json_extract(body,'$.source_metadata.agent_id_claim')=? AND json_extract(body,'$.observed_at') BETWEEN ? AND ? AND {} ELSE 0 END ORDER BY json_extract(body,'$.observed_at') DESC,id LIMIT 4",
        predicates.join(" AND ")
    );
    let mut st = store.conn().prepare(&query)?;
    let mut rows = st.query(rusqlite::params_from_iter(args))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        crate::deadline::budget(store.deadline())?;
        let id: String = row.get(0)?;
        let c = bounded_get(store, &id)?;
        let e = c.event.as_object().ok_or(reject("related_evidence_integrity"))?;
        if !matches(seed, e) || e.get("event_id").and_then(Value::as_str) != Some(id.as_str()) {
            return Err(reject("related_evidence_integrity"));
        }
        out.push(c.event);
    }
    Ok(out)
}
