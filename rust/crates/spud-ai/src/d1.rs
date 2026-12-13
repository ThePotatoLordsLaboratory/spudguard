//! Screen lane: pattern memory, then d1-2B (port of `d1_triage.py`;
//! `ai::lanes::screen`).
//!
//! For `detector_severity` low only:
//! 1. **Pattern memory.** A case with the same pattern (collector, manager, agent
//!    ID, rule, addresses and fixed file-change labels, plus the review-context
//!    digest) as one reviewed in the last 7 days links to that review instead of
//!    spending a model call. A repeat of a d1-cleared pattern is auto-cleared; a
//!    repeat of an investigator-reviewed pattern stays "needs review".
//! 2. **d1-2B.** The gate-owned decision question about a fixed projection
//!    ([`state_text`]: no raw logs, commands or user names). Only a confident
//!    "routine" (>= 0.85, suspicious < 0.10) clears; anything else falls through.
//!
//! Every result carries `execution: none` and grants no response authority.
//! The tables live in the shared queue database, with Python's exact DDL.

use crate::audit::{AuditSink, Claim, LaneQueue, count, with_tx};
use crate::error::{AiError, AiResult, ensure, reject};
use crate::registry::AssetNames;
use crate::util::{canonical, digest, float, get_or_null, get_str, is_lower_hex, obj, truncate_chars, unit_interval};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension};

/// Pattern memory lifetime (7 days).
pub const PATTERN_TTL: f64 = 7.0 * 86400.0;
/// Minimum routine probability and confidence to clear.
pub const CLEAR_ROUTINE: f64 = 0.85;
/// Suspicious probability must be below this to clear.
pub const MAX_SUSPICIOUS: f64 = 0.10;
/// Decision labels.
pub const LABELS: [&str; 3] = ["routine", "needs_review", "suspicious"];
/// Maximum characters of the state projection.
pub const STATE_MAX_CHARS: usize = 4000;
/// Default screening lease.
pub const SCREEN_LEASE_SECONDS: f64 = 120.0;
/// How long an escalated pattern is not re-asked.
pub const ESCALATION_REUSE_SECONDS: f64 = 86400.0;

/// Gate reason → client code (only fixed codes cross into case records).
pub fn gate_failure(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "busy" => "d1_busy",
        "rate_limit" => "d1_rate_limited",
        "inference_deadline" => "d1_deadline",
        "backend_unavailable" => "d1_backend_unavailable",
        "decision_response" => "d1_response_invalid",
        _ => return None,
    })
}

/// Python `d1_triage.initialize(db)`: exact DDL.
pub fn initialize(conn: &Connection) -> AiResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS pattern_verdicts(
        pattern TEXT PRIMARY KEY, event_id TEXT NOT NULL, verdict TEXT NOT NULL,
        model TEXT NOT NULL, decided_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS d1_screened(event_id TEXT PRIMARY KEY, pattern TEXT NOT NULL, screened_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS d1_escalated(pattern TEXT PRIMARY KEY, event_id TEXT NOT NULL, decided_at REAL NOT NULL);",
    )?;
    Ok(())
}

/// Whether d1 already screened this event.
pub fn screened(conn: &Connection, event_id: &str) -> AiResult<bool> {
    Ok(conn.query_row("SELECT 1 FROM d1_screened WHERE event_id=?", [event_id], |_| Ok(())).optional()?.is_some())
}

fn event_id_of(event: &Map) -> AiResult<&str> {
    get_str(event, "event_id").ok_or(AiError::rejected("invalid_event"))
}

/// Parse and integrity-check a queue body (`queue_evidence_integrity`).
pub fn verified_body(body: &str, body_digest: &str) -> AiResult<Map> {
    let value = spud_proto::strict::parse(body.as_bytes(), &Limits::EVENT)
        .map_err(|_| AiError::rejected("queue_evidence_integrity"))?;
    ensure(digest(&value) == body_digest, "queue_evidence_integrity")?;
    match value {
        Value::Object(m) => Ok(m),
        _ => reject("queue_evidence_integrity"),
    }
}

/// Python `claim_low(queue, now, lease_seconds)`: lease the oldest unscreened
/// low case without spending an investigation attempt.
pub fn claim_low(queue: &dyn LaneQueue, now: f64, lease_seconds: f64) -> AiResult<Option<Claim>> {
    let conn = queue.conn();
    with_tx(conn, true, |tx| {
        // Screened cases come back once the investigator has reviewed their pattern.
        let row = tx
            .query_row(
                "SELECT id,body,body_digest FROM events WHERE state='pending' AND priority=25 AND attempts<?
            AND id NOT IN (SELECT event_id FROM d1_screened WHERE pattern NOT IN
                (SELECT pattern FROM pattern_verdicts WHERE decided_at BETWEEN ? AND ?))
            ORDER BY created,id LIMIT 1",
                (queue.max_attempts(), now - PATTERN_TTL, now),
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?;
        let Some((id, body, body_digest)) = row else { return Ok(None) };
        let event = verified_body(&body, &body_digest)?;
        let token = uuid::Uuid::new_v4().simple().to_string();
        let lease_until = now + lease_seconds;
        tx.execute(
            "UPDATE events SET state='processing',lease_token=?,lease_until=?,updated=? WHERE id=?",
            (&token, lease_until, now, &id),
        )?;
        count(tx, "d1_screen_claims", 1)?;
        let event_id = event_id_of(&event)?.to_owned();
        Ok(Some(Claim { event, event_id, token, lease_until }))
    })
}

/// Python `release(queue, claim, now, mark)`: hand a low case back; `mark`
/// (d1 answered) sends it to the investigator only.
pub fn release(queue: &dyn LaneQueue, claim: &Claim, now: f64, mark: bool) -> AiResult<()> {
    let conn = queue.conn();
    let pattern = pattern(&claim.event)?;
    with_tx(conn, true, |tx| {
        if mark {
            tx.execute("INSERT OR IGNORE INTO d1_screened VALUES(?,?,?)", (&claim.event_id, &pattern, now))?;
        }
        tx.execute(
            "UPDATE events SET state='pending',lease_token=NULL,lease_until=NULL,updated=? WHERE id=? AND state='processing' AND lease_token=?",
            (now, &claim.event_id, &claim.token),
        )?;
        tx.execute("DELETE FROM d1_escalated WHERE decided_at < ?", [now - 86400.0])?;
        tx.execute(
            "DELETE FROM d1_screened WHERE event_id NOT IN (SELECT id FROM events WHERE state IN ('pending','processing')) AND screened_at < ?",
            [now - 86400.0],
        )?;
        Ok(())
    })
}

/// Python `eligible(event)`: verified low, not a test event.
pub fn eligible(event: &Map) -> bool {
    get_str(event, "detector_severity") == Some("low")
        && event.get("test_event") != Some(&Value::Bool(true))
        && get_str(event, "provenance") == Some("verified_local_manager_file")
}

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.to_f64_lossy().is_none_or(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn metadata(event: &Map) -> Map {
    event.get("source_metadata").and_then(Value::as_object).cloned().unwrap_or_default()
}

/// Python `pattern(event)`: `pat-v2-` + the first 48 hex of the pattern digest.
pub fn pattern(event: &Map) -> AiResult<String> {
    let meta = metadata(event);
    let context = match meta.get("review_context_sha256") {
        Some(Value::String(s)) if is_lower_hex(s, 64) => Value::String(s.clone()),
        // Old events lack distinguishing evidence: never merge them using the
        // legacy coarse cache. Their original evidence digest isolates each.
        _ => match event.get("source_digest") {
            Some(v) if truthy(v) => v.clone(),
            _ => Value::from(event_id_of(event)?),
        },
    };
    let mut key = Map::new();
    for k in ["collector_id", "source_format", "signature_id", "src_ip", "dst_ip", "category"] {
        key.insert(k.to_owned(), get_or_null(event, k).clone());
    }
    key.insert("agent".into(), get_or_null(&meta, "agent_id_claim").clone());
    key.insert("manager".into(), get_or_null(&meta, "manager_name_claim").clone());
    key.insert("fim_area".into(), get_or_null(&meta, "fim_area").clone());
    key.insert("fim_change".into(), get_or_null(&meta, "fim_change").clone());
    key.insert("review_context".into(), context);
    let d = digest(&Value::Object(key));
    Ok(format!("pat-v2-{}", d.get(..48).unwrap_or(&d)))
}

/// A remembered prior review.
#[derive(Clone, Debug, PartialEq)]
pub struct Prior {
    /// Prior event.
    pub event_id: String,
    /// `routine` (d1-cleared) or `reviewed` (investigator).
    pub verdict: String,
    /// Model label.
    pub model: String,
    /// When decided.
    pub decided_at: f64,
}

/// Python `remembered(db, event, now)`.
pub fn remembered(conn: &Connection, event: &Map, now: f64) -> AiResult<Option<Prior>> {
    let row = conn
        .query_row(
            "SELECT event_id,verdict,model,decided_at FROM pattern_verdicts WHERE pattern=?",
            [pattern(event)?],
            |r| Ok(Prior { event_id: r.get(0)?, verdict: r.get(1)?, model: r.get(2)?, decided_at: r.get(3)? }),
        )
        .optional()?;
    Ok(row.filter(|p| {
        let age = now - p.decided_at;
        (0.0..=PATTERN_TTL).contains(&age) && Some(p.event_id.as_str()) != get_str(event, "event_id")
    }))
}

/// Python `remember(db, event, verdict, model, now)`.
pub fn remember(conn: &Connection, event: &Map, verdict: &str, model: &str, now: f64) -> AiResult<()> {
    if !matches!(verdict, "routine" | "reviewed") || !eligible(event) {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO pattern_verdicts VALUES(?,?,?,?,?) ON CONFLICT(pattern) DO UPDATE SET
        event_id=excluded.event_id,verdict=excluded.verdict,model=excluded.model,decided_at=excluded.decided_at",
        (pattern(event)?, event_id_of(event)?, verdict, model, now),
    )?;
    conn.execute("DELETE FROM pattern_verdicts WHERE decided_at < ?", [now - PATTERN_TTL])?;
    Ok(())
}

/// Python `state_text(event)`: fixed projection only; free text is limited to
/// rule descriptions already in the case. Never the agent-chosen name.
pub fn state_text(event: &Map, names: &dyn AssetNames) -> String {
    let meta = metadata(event);
    let host = names.enrolled_name(event).unwrap_or_else(|| {
        if names.is_flow_observation(event) { "gateway flow observation".into() } else { "unlabelled source".into() }
    });
    let pairs = [
        ("host", Value::from(host)),
        ("detection", get_or_null(event, "signature").clone()),
        ("rule_id", get_or_null(event, "signature_id").clone()),
        ("category", get_or_null(event, "category").clone()),
        ("detector_level", get_or_null(event, "detector_severity_raw").clone()),
        ("source_address", get_or_null(event, "src_ip").clone()),
        ("destination_address", get_or_null(event, "dst_ip").clone()),
        ("file_change_area", get_or_null(&meta, "fim_area").clone()),
        ("file_change", get_or_null(&meta, "fim_change").clone()),
        ("source_kind", get_or_null(event, "source_format").clone()),
    ];
    let view: Map = pairs.into_iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.to_owned(), v)).collect();
    truncate_chars(&canonical(&Value::Object(view)), STATE_MAX_CHARS)
}

/// The d1 decision request body (the gate owns the question; we send state only).
pub fn decision_request(event: &Map, names: &dyn AssetNames) -> Value {
    decision_request_for(event, names, crate::profiles::LEGACY_SCREEN)
}
pub fn decision_request_for(event: &Map, names: &dyn AssetNames, model: &str) -> Value {
    obj([
        ("version", Value::from(1)),
        ("kind", Value::from("decision")),
        ("model", Value::from(model)),
        ("state", Value::from(state_text(event, names))),
    ])
}

/// A validated d1 decision.
#[derive(Clone, Debug, PartialEq)]
pub struct D1Decision {
    /// Disposition label.
    pub disposition: String,
    /// `routine`, `needs_review`, `suspicious` probabilities (rounded to 4 places).
    pub probabilities: [f64; 3],
    /// Confidence (rounded to 4 places).
    pub confidence: f64,
    /// Gate-reported elapsed seconds (bounded number or null).
    pub elapsed_seconds: Value,
}

impl D1Decision {
    /// `routine` probability.
    pub fn routine(&self) -> f64 {
        self.probabilities[0]
    }
    /// `needs_review` probability.
    pub fn needs_review(&self) -> f64 {
        self.probabilities[1]
    }
    /// `suspicious` probability.
    pub fn suspicious(&self) -> f64 {
        self.probabilities[2]
    }

    /// As the Python dict.
    pub fn to_value(&self) -> Value {
        obj([
            ("disposition", Value::from(self.disposition.as_str())),
            (
                "probabilities",
                obj([
                    ("routine", float(self.routine())),
                    ("needs_review", float(self.needs_review())),
                    ("suspicious", float(self.suspicious())),
                ]),
            ),
            ("confidence", float(self.confidence)),
            ("elapsed_seconds", self.elapsed_seconds.clone()),
        ])
    }
}

/// Python `validate_decision(result)`.
pub fn validate_decision(result: &Value) -> AiResult<D1Decision> {
    validate_decision_for(result, crate::profiles::LEGACY_SCREEN)
}
pub fn validate_decision_for(result: &Value, model: &str) -> AiResult<D1Decision> {
    let ok = result.get("status").and_then(Value::as_str) == Some("ok")
        && result.get("model").and_then(Value::as_str) == Some(model);
    ensure(ok, "d1_unavailable")?;
    let decision = result.get("decision").and_then(Value::as_object).ok_or(AiError::rejected("d1_response_invalid"))?;
    ensure(
        crate::util::has_exact_keys(decision, &["disposition", "probabilities", "confidence"]),
        "d1_response_invalid",
    )?;
    let probs =
        decision.get("probabilities").and_then(Value::as_object).ok_or(AiError::rejected("d1_response_invalid"))?;
    ensure(crate::util::has_exact_keys(probs, &LABELS), "d1_response_invalid")?;
    let mut values = [0.0f64; 3];
    for (slot, label) in values.iter_mut().zip(LABELS) {
        *slot = probs.get(label).and_then(unit_interval).ok_or(AiError::rejected("d1_response_invalid"))?;
    }
    let disposition = get_str(decision, "disposition").filter(|d| LABELS.contains(d));
    ensure((values.iter().sum::<f64>() - 1.0).abs() <= 0.02 && disposition.is_some(), "d1_response_invalid")?;
    let confidence =
        decision.get("confidence").and_then(unit_interval).ok_or(AiError::rejected("d1_response_invalid"))?;
    // Python passes elapsed_seconds through unchecked; we keep only a bounded
    // finite number (anything else becomes null), so gate text cannot reach records.
    let elapsed = match result.get("elapsed_seconds") {
        Some(v @ Value::Number(_)) if crate::util::finite_number(v).is_some_and(|f| (0.0..=3600.0).contains(&f)) => {
            v.clone()
        }
        _ => Value::Null,
    };
    Ok(D1Decision {
        disposition: disposition.unwrap_or_default().to_owned(),
        probabilities: values.map(|v| crate::util::py_round(v, 4)),
        confidence: crate::util::py_round(confidence, 4),
        elapsed_seconds: elapsed,
    })
}

/// Python `clears(decision)`.
pub fn clears(d: &D1Decision) -> bool {
    d.disposition == "routine"
        && d.confidence >= CLEAR_ROUTINE
        && d.routine() >= CLEAR_ROUTINE
        && d.suspicious() < MAX_SUSPICIOUS
}

/// Python `repeat_result(event, prior)`.
pub fn repeat_result(event: &Map, prior: &Prior) -> AiResult<Map> {
    let id = event_id_of(event)?;
    let short: String = prior.event_id.chars().skip(4).take(16).collect();
    Ok(crate::util::map([
        ("status", Value::from("investigated")),
        ("seed_id", Value::from(id)),
        ("investigator_model", Value::from("pattern-memory")),
        ("execution", Value::from("none")),
        ("decisions", Value::Array(Vec::new())),
        ("evidence_ids", crate::util::str_array([id])),
        ("repeat_of", Value::from(prior.event_id.as_str())),
        ("auto_cleared", Value::Bool(prior.verdict == "routine")),
        (
            "summary_untrusted",
            Value::from(format!(
                "Repeat of case {short} (same host, rule and addresses), reviewed by {} within 7 days; not re-reviewed.",
                prior.model
            )),
        ),
    ]))
}

/// Python `d1_result(event, decision)`.
pub fn d1_result(event: &Map, d: &D1Decision) -> AiResult<Map> {
    let id = event_id_of(event)?;
    Ok(crate::util::map([
        ("status", Value::from("investigated")),
        ("seed_id", Value::from(id)),
        ("investigator_model", Value::from(crate::profiles::LEGACY_SCREEN)),
        ("execution", Value::from("none")),
        ("decisions", Value::Array(Vec::new())),
        ("evidence_ids", crate::util::str_array([id])),
        ("auto_cleared", Value::Bool(true)),
        ("d1_decision", d.to_value()),
        (
            "summary_untrusted",
            Value::from(format!(
                "d1-2B first-pass review: routine (p={:.2}, needs_review={:.2}, suspicious={:.2}). Escalation threshold not met; full investigation skipped.",
                d.routine(),
                d.needs_review(),
                d.suspicious()
            )),
        ),
    ]))
}

/// The d1 decision model (the forced-command gate client in production).
pub trait DecisionClient {
    /// Ask the gate-owned question about `event`. Errors carry fixed codes.
    fn decide(&mut self, event: &Map) -> AiResult<D1Decision>;
}

/// What [`first_pass`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Outcome {
    /// Not eligible, or nothing to do.
    #[default]
    Skipped,
    /// Linked to a remembered review.
    Repeat,
    /// d1 cleared it.
    Cleared,
    /// Escalated to the investigator (or escalation reused).
    Escalated,
    /// d1 unavailable.
    Unavailable,
}

/// Python `first_pass(queue, event, client, audit, now, report)`: a finished
/// result for a low-severity event, or `None` to continue to the investigator.
pub fn first_pass(
    conn: &Connection,
    event: &Map,
    client: Option<&mut dyn DecisionClient>,
    audit: &mut dyn AuditSink,
    now: f64,
    outcome: &mut Outcome,
) -> AiResult<Option<Map>> {
    *outcome = Outcome::Skipped;
    if !eligible(event) {
        return Ok(None);
    }
    if let Some(prior) = remembered(conn, event, now)? {
        audit.add(
            "pattern_repeat",
            obj([
                ("repeat_of", Value::from(prior.event_id.as_str())),
                ("prior_verdict", Value::from(prior.verdict.as_str())),
                ("execution", Value::from("none")),
            ]),
        )?;
        count(conn, "pattern_repeats_linked", 1)?;
        *outcome = Outcome::Repeat;
        return repeat_result(event, &prior).map(Some);
    }
    let Some(client) = client else { return Ok(None) };
    if screened(conn, event_id_of(event)?)? {
        return Ok(None);
    }
    let pat = pattern(event)?;
    let escalated: Option<f64> =
        conn.query_row("SELECT decided_at FROM d1_escalated WHERE pattern=?", [&pat], |r| r.get(0)).optional()?;
    if escalated.is_some_and(|at| (0.0..=ESCALATION_REUSE_SECONDS).contains(&(now - at))) {
        // d1 already escalated this pattern; wait for the investigator's verdict.
        count(conn, "d1_escalation_reused", 1)?;
        *outcome = Outcome::Escalated;
        return Ok(None);
    }
    let decision = match client.decide(event) {
        Ok(d) => d,
        Err(err) => {
            audit.add(
                "d1_unavailable",
                obj([("reason", Value::from(err.code())), ("execution", Value::from("none"))]),
            )?;
            count(conn, "d1_unavailable", 1)?;
            *outcome = Outcome::Unavailable;
            return Ok(None);
        }
    };
    audit.add(
        "d1_decision",
        obj([("decision", decision.to_value()), ("execution", Value::from("none")), ("advisory", Value::Bool(true))]),
    )?;
    if clears(&decision) {
        with_tx(conn, false, |tx| {
            count(tx, "d1_cleared", 1)?;
            remember(tx, event, "routine", crate::profiles::LEGACY_SCREEN, now)
        })?;
        *outcome = Outcome::Cleared;
        return d1_result(event, &decision).map(Some);
    }
    let event_id = event_id_of(event)?;
    with_tx(conn, false, |tx| {
        count(tx, "d1_escalated", 1)?;
        tx.execute(
            "INSERT INTO d1_escalated VALUES(?,?,?) ON CONFLICT(pattern) DO UPDATE SET event_id=excluded.event_id,decided_at=excluded.decided_at",
            (&pat, event_id, now),
        )?;
        Ok(())
    })?;
    *outcome = Outcome::Escalated;
    Ok(None)
}

#[cfg(test)]
mod tests;
