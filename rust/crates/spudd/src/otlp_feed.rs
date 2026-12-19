//! Optional `spud-feedsd` OTLP/HTTP JSON agent telemetry input (`[feeds.otlp]`).
//!
//! Tails canonical `spudguard.otlp-agent-event.v1` lines produced by `spud-feedsd`'s loopback
//! OTLP receiver (`otlp.jsonl`), persists its reading cursor in the shared `follow.sqlite` store
//! (`feed:otlp`), counts routine `INFO`/`DEBUG` telemetry as `retention_only`, and promotes
//! high-signal events (scrubbed secrets, blocked/denied tool actions, or `ERROR`/`FATAL`
//! runtime records) into triaged cases via [`crate::pipeline::admit_from`].
//!
//! **Privacy:** Never copies raw OTLP attribute maps or session identifiers into admitted cases;
//! only bounded sanitized metadata (`service_name`, `tool_name`, `event_name`, `severity_text`,
//! `redacted_fields`, and a short digest of `session_id`) is included.

use crate::{
    Error, Result,
    feeds::{Input, mark_staleness},
    follow::{FollowStore, Follower, GapReason, PathHistory, Start},
    live::{Refusal, refusal},
    runtime::Manager,
};
use spud_proto::{Map, Value, canonical, digest::sha256_hex, strict, types::Timestamp};
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Canonical schema written by `spud-feedsd`'s loopback OTLP receiver.
pub const OTLP_EVENT_SCHEMA: &str = "spudguard.otlp-agent-event.v1";
/// Decoder / location tag for admitted OTLP agent alerts.
pub const OTLP_DECODER: &str = "spud-otlp";
/// Maximum lines processed per poll tick.
const MAX_LINES_PER_POLL: usize = 64;
/// Maximum clock skew ahead of manager `now` accepted on an OTLP record timestamp.
const MAX_AHEAD_SECONDS: f64 = 60.0;
/// Maximum retained sanitized identifier length in admitted case data (matches `spud-feeds::otlp` `sanitize_token(_, 64)`).
const MAX_PRODUCER_TOKEN_LEN: usize = 64;
/// Maximum `severity_text` length matching `spud-feeds::otlp` `sanitize_token(_, 16).to_ascii_uppercase()`.
const MAX_PRODUCER_SEVERITY_LEN: usize = 16;
/// Maximum attribute value length matching `spud-feeds::otlp::MAX_ATTR_LEN`.
const MAX_PRODUCER_ATTR_VAL_LEN: usize = 160;
/// Maximum attributes per record matching `spud-feeds::otlp::MAX_ATTR_COUNT`.
const MAX_PRODUCER_ATTRS: usize = 32;
/// Bounded retries for [`Refusal::Unclear`] on the same file position before rejecting.
const MAX_UNCLEAR_RETRIES: u8 = 3;

const ALLOWED_KEYS: [&str; 11] = [
    "schema",
    "untrusted",
    "service_name",
    "scope_name",
    "event_name",
    "tool_name",
    "session_id",
    "severity_text",
    "observed_time_unix_nano",
    "redacted_fields",
    "attributes",
];

enum Classified {
    RetentionOnly,
    Alert(Value),
}

fn is_policy_block(obj: &Map) -> bool {
    let blocked_word = |s: &str| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "blocked" | "denied" | "policy_violation" | "permission_denied" | "tool.blocked" | "tool.denied"
        )
    };
    if obj.get("event_name").and_then(Value::as_str).is_some_and(blocked_word) {
        return true;
    }
    if let Some(attrs) = obj.get("attributes").and_then(Value::as_object) {
        for key in ["decision", "outcome", "status", "action", "policy.result"] {
            if attrs.get(key).and_then(Value::as_str).is_some_and(blocked_word) {
                return true;
            }
        }
    }
    false
}

fn producer_token_ok(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
}

fn producer_severity_ok(s: &str) -> bool {
    producer_token_ok(s, MAX_PRODUCER_SEVERITY_LEN) && !s.bytes().any(|b| b.is_ascii_lowercase())
}

fn producer_attr_key_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PRODUCER_TOKEN_LEN
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn producer_attr_val_ok(s: &str) -> bool {
    s.len() <= MAX_PRODUCER_ATTR_VAL_LEN && s.trim() == s && s.chars().all(|c| c >= ' ' && c != '\x7f')
}

fn check_optional_token<'a>(obj: &'a Map, key: &str) -> std::result::Result<Option<&'a str>, &'static str> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or("otlp_field_type")?;
            if !producer_token_ok(s, MAX_PRODUCER_TOKEN_LEN) {
                return Err("otlp_field_bounds");
            }
            Ok(Some(s))
        }
    }
}

fn classify_otlp_line(line: &[u8], now: f64, fallback_ts: i64) -> std::result::Result<Classified, &'static str> {
    let value = strict::parse(line, &strict::Limits::EVENT).map_err(|_| "otlp_json")?;
    if canonical::to_vec(&value) != line {
        return Err("otlp_not_canonical");
    }
    let obj = value.as_object().ok_or("otlp_shape")?;
    if obj.keys().any(|k| !ALLOWED_KEYS.contains(&k.as_str())) {
        return Err("otlp_unknown_key");
    }
    if obj.get("schema").and_then(Value::as_str) != Some(OTLP_EVENT_SCHEMA) {
        return Err("otlp_schema");
    }
    if obj.get("untrusted").and_then(Value::as_bool) != Some(true) {
        return Err("otlp_untrusted_flag");
    }
    let service = obj.get("service_name").and_then(Value::as_str).ok_or("otlp_service")?;
    if !producer_token_ok(service, MAX_PRODUCER_TOKEN_LEN) {
        return Err("otlp_service");
    }
    let severity = obj.get("severity_text").and_then(Value::as_str).ok_or("otlp_severity")?;
    if !producer_severity_ok(severity) {
        return Err("otlp_severity");
    }

    let _scope = check_optional_token(obj, "scope_name")?;
    let event_name_raw = check_optional_token(obj, "event_name")?;
    let tool_name_raw = check_optional_token(obj, "tool_name")?;
    let session_id_raw = check_optional_token(obj, "session_id")?;

    let redacted_fields = obj
        .get("redacted_fields")
        .and_then(Value::as_u64)
        .filter(|&n| n <= u64::from(u32::MAX))
        .ok_or("otlp_redacted_fields")?;
    let attrs = obj.get("attributes").and_then(Value::as_object).ok_or("otlp_attributes")?;
    if attrs.len() > MAX_PRODUCER_ATTRS {
        return Err("otlp_attributes");
    }
    for (k, v) in attrs {
        if !producer_attr_key_ok(k) {
            return Err("otlp_attributes");
        }
        let Some(vs) = v.as_str() else {
            return Err("otlp_attributes");
        };
        if !producer_attr_val_ok(vs) {
            return Err("otlp_attributes");
        }
    }

    let at_secs: i64 = match obj.get("observed_time_unix_nano") {
        None => fallback_ts.max(0),
        Some(v) => {
            let ns = v.as_u64().ok_or("otlp_timestamp")?;
            let secs = (ns / 1_000_000_000) as f64;
            if !(secs.is_finite() && secs <= now + MAX_AHEAD_SECONDS) {
                return Err("otlp_future_timestamp");
            }
            (ns / 1_000_000_000).min(i64::MAX as u64) as i64
        }
    };

    let is_error = matches!(severity, "ERROR" | "FATAL" | "CRITICAL" | "ERR");
    let policy_block = is_policy_block(obj);

    let (code, level, description) = if redacted_fields > 0 {
        (
            "otlp_agent_secret_redacted",
            9i64,
            "AI agent OTLP telemetry contained secret-like values that were scrubbed before storage",
        )
    } else if policy_block {
        ("otlp_agent_policy_block", 8i64, "AI agent OTLP telemetry reported a blocked or denied tool or policy action")
    } else if is_error {
        ("otlp_agent_error", 7i64, "AI agent OTLP telemetry reported an error or fatal runtime event")
    } else {
        return Ok(Classified::RetentionOnly);
    };

    let mut data = Map::new();
    data.insert("service_name".into(), Value::from(service));
    data.insert("severity_text".into(), Value::from(severity));
    data.insert("redacted_fields".into(), Value::from(redacted_fields.to_string()));
    if let Some(tool) = tool_name_raw {
        data.insert("tool_name".into(), Value::from(tool));
    }
    if let Some(ev) = event_name_raw {
        data.insert("event_name".into(), Value::from(ev));
    }
    if let Some(sid) = session_id_raw {
        let digest = sha256_hex(sid.as_bytes());
        let short = digest.as_str().get(..16).unwrap_or(digest.as_str());
        data.insert("session_id_digest".into(), Value::from(short));
    }

    let id_hex = sha256_hex(line);
    let id_short = id_hex.as_str().get(..24).unwrap_or(id_hex.as_str());
    let mut rec = Map::new();
    rec.insert("id".into(), Value::from(format!("otlp-{id_short}")));
    rec.insert("timestamp".into(), Value::from(at_secs));
    rec.insert("location".into(), Value::from(OTLP_DECODER));
    rec.insert(
        "agent".into(),
        Value::Object(crate::object([("id", Value::from("000")), ("name", Value::from(service))])),
    );
    rec.insert("decoder".into(), Value::Object(crate::object([("name", Value::from(OTLP_DECODER))])));
    rec.insert("data".into(), Value::Object(data));
    rec.insert(
        "rule".into(),
        Value::Object(crate::object([
            ("id", Value::from(code)),
            ("level", Value::from(level)),
            ("description", Value::from(description)),
            ("groups", Value::Array(vec![Value::from("ai_agent"), Value::from("otlp")])),
        ])),
    );
    Ok(Classified::Alert(Value::Object(rec)))
}

fn reject_key(store: &FollowStore, code: &str, pending: &[(String, u64)]) -> Result<String> {
    let counts = store.counters()?;
    let key = format!("rejected_{code}");
    let names: std::collections::BTreeSet<_> = counts
        .keys()
        .chain(pending.iter().map(|(k, _)| k))
        .filter(|k| k.starts_with("rejected_") && k.as_str() != "rejected_other")
        .collect();
    Ok(if names.contains(&key) || names.len() < 15 { key } else { "rejected_other".into() })
}

#[derive(Clone, Debug)]
struct RetryAnchor {
    dev: u64,
    ino: u64,
    offset: u64,
    line_sha256: String,
    fallback_ts: i64,
    unclear_retries: u8,
}

/// Live bounded follower for `[feeds.otlp]`.
pub(crate) struct OtlpFeed {
    path: PathBuf,
    stale_after_seconds: Option<u64>,
    new_path_at_end: bool,
    follower: Option<Follower>,
    store: FollowStore,
    state: &'static str,
    pause: Option<&'static str>,
    error: Option<&'static str>,
    retry: Option<RetryAnchor>,
}

impl OtlpFeed {
    pub(crate) fn open(input: &Input, state: &Path, now: Timestamp) -> Result<Self> {
        let new_path_at_end = match input.new_path_start.as_deref() {
            None | Some("beginning") => false,
            Some("end") => true,
            Some(_) => return Err(Error::new("feed_new_path_start_invalid")),
        };
        Ok(Self {
            path: input.path.clone(),
            stale_after_seconds: input.stale_after_seconds,
            new_path_at_end,
            follower: None,
            store: FollowStore::open(&state.join("follow.sqlite"), "feed:otlp", now.as_f64())?,
            state: "waiting_for_file",
            pause: None,
            error: None,
            retry: None,
        })
    }

    pub(crate) fn poll(&mut self, manager: &mut Manager, now: Timestamp) {
        self.pause = None;
        self.error = None;
        if let Err(e) = self.poll_inner(manager, now) {
            self.error = Some(e.code());
            self.state = "error";
            self.follower = None;
        }
    }

    fn durable_fallback_ts(&mut self, pos: &crate::follow::Position, line_sha256: &str, now: Timestamp) -> Result<i64> {
        if let Some(r) = &self.retry
            && r.dev == pos.dev
            && r.ino == pos.ino
            && r.offset == pos.offset
            && r.line_sha256 == line_sha256
        {
            return Ok(r.fallback_ts);
        }
        let now_secs = now.as_f64().max(0.0) as i64;
        let default_ts = std::fs::symlink_metadata(&self.path)
            .ok()
            .filter(|m| m.dev() == pos.dev && m.ino() == pos.ino)
            .map(|m| m.mtime().clamp(0, now_secs))
            .unwrap_or(now_secs);
        let ts = self.store.persist_fallback_ts(pos, line_sha256, default_ts)?;
        self.retry = Some(RetryAnchor {
            dev: pos.dev,
            ino: pos.ino,
            offset: pos.offset,
            line_sha256: line_sha256.to_owned(),
            fallback_ts: ts,
            unclear_retries: 0,
        });
        Ok(ts)
    }

    fn poll_inner(&mut self, manager: &mut Manager, now: Timestamp) -> Result<()> {
        if self.follower.is_none() {
            match std::fs::symlink_metadata(&self.path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.state = "waiting_for_file";
                    return Ok(());
                }
                _ => {}
            }
            let history = self.store.path_history(&self.path)?;
            let at_end = self.new_path_at_end && history == PathHistory::NeverSeen;
            let (f, gaps) = if at_end {
                Follower::open(&self.path, None, Start::End)?
            } else {
                Follower::open(&self.path, self.store.position()?.as_ref(), Start::Beginning)?
            };
            let mut counts: Vec<(&str, u64)> = Vec::new();
            if at_end {
                counts.push(("started_at_end", 1));
                counts.push(("skipped_bytes_at_start", f.position().offset));
            } else if self.new_path_at_end && history == PathHistory::Unrecorded {
                counts.push(("start_at_end_not_applied", 1));
            }
            self.store.commit_opened(&self.path, &f.position(), &gaps, &counts, now.as_f64())?;
            self.follower = Some(f);
        }
        self.state = "following";
        for _ in 0..MAX_LINES_PER_POLL {
            let (batch, cur_pos) = {
                let Some(f) = self.follower.as_mut() else { break };
                let pos = f.position();
                let batch = f.poll_limited(1)?;
                (batch, pos)
            };
            if batch.is_idle() {
                break;
            }
            let hot: i64 = if batch.lines.is_empty() { 0 } else { manager.hot_usage()?.0.values().sum() };
            let queue = &manager.queue.0;
            if !batch.lines.is_empty()
                && (hot >= i64::from(queue.max_events) || queue.used_bytes()? >= queue.capacity_bytes())
            {
                self.pause = Some("queue_capacity_no_events_accepted");
                break;
            }
            let mut line_pos = cur_pos;
            if batch.gaps.iter().any(|g| matches!(g.reason, GapReason::Truncated | GapReason::Rewritten)) {
                line_pos.offset = 0;
            }
            let (line_sha, fallback_ts) = if let Some(first_line) = batch.lines.first() {
                let sha = sha256_hex(first_line).as_str().to_owned();
                let ts = self.durable_fallback_ts(&line_pos, &sha, now)?;
                (sha, ts)
            } else {
                (String::new(), 0)
            };
            let mut counts = Vec::<(String, u64)>::new();
            if batch.oversize_lines > 0 {
                counts.push((reject_key(&self.store, "json_too_large", &counts)?, u64::from(batch.oversize_lines)));
            }
            let mut pause_batch = false;
            for line in &batch.lines {
                match classify_otlp_line(line, now.as_f64(), fallback_ts) {
                    Ok(Classified::RetentionOnly) => counts.push(("retention_only".into(), 1)),
                    Ok(Classified::Alert(alert)) => {
                        match crate::pipeline::admit_from(manager, OTLP_DECODER, Some("otlp"), alert, now) {
                            Ok(ack) => {
                                if ack.accepted > 0 {
                                    counts.push(("admitted".into(), ack.accepted as u64));
                                }
                                if ack.duplicates > 0 {
                                    counts.push(("duplicates".into(), ack.duplicates as u64));
                                }
                            }
                            Err(e) => match refusal(e.code()) {
                                Refusal::Full | Refusal::Wait => {
                                    self.pause = Some(e.code());
                                    pause_batch = true;
                                    break;
                                }
                                Refusal::Unclear => {
                                    let retries = self
                                        .retry
                                        .as_mut()
                                        .filter(|r| {
                                            r.dev == line_pos.dev
                                                && r.ino == line_pos.ino
                                                && r.offset == line_pos.offset
                                                && r.line_sha256 == line_sha
                                        })
                                        .map(|r| {
                                            r.unclear_retries = r.unclear_retries.saturating_add(1);
                                            r.unclear_retries
                                        })
                                        .unwrap_or(MAX_UNCLEAR_RETRIES);
                                    if retries < MAX_UNCLEAR_RETRIES {
                                        self.pause = Some(e.code());
                                        pause_batch = true;
                                        break;
                                    }
                                    counts.push((reject_key(&self.store, e.code(), &counts)?, 1));
                                }
                                Refusal::Record => {
                                    counts.push((reject_key(&self.store, e.code(), &counts)?, 1));
                                }
                            },
                        }
                    }
                    Err(code) => counts.push((reject_key(&self.store, code, &counts)?, 1)),
                }
            }
            if pause_batch {
                break;
            }
            let gaps = batch.gaps.clone();
            let lines_read = batch.lines.len() as u64;
            let oversize = u64::from(batch.oversize_lines);
            let pos = {
                let Some(f) = self.follower.as_mut() else { break };
                f.advance(batch)?
            };
            let refs: Vec<(&str, u64)> = counts.iter().map(|(k, v)| (k.as_str(), *v)).collect();
            self.store.commit_with_clear_fallback(&pos, &gaps, lines_read, oversize, &refs, now.as_f64())?;
            // Clear the in-memory retry anchor ONLY after durable cursor + fallback cleanup commits.
            self.retry = None;
        }
        Ok(())
    }

    pub(crate) fn health(&self, now: Timestamp) -> Result<serde_json::Value> {
        let counts = self.store.counters()?;
        let position = self.store.position()?;
        let meta = std::fs::metadata(&self.path).ok();
        let behind = position.as_ref().and_then(|p| {
            meta.as_ref().filter(|m| m.dev() == p.dev && m.ino() == p.ino).map(|m| m.len().saturating_sub(p.offset))
        });
        let rejected: BTreeMap<_, _> =
            counts.iter().filter_map(|(k, v)| k.strip_prefix("rejected_").map(|k| (k, *v))).collect();
        let get = |k: &str| counts.get(k).copied().unwrap_or(0);
        let mut entry = serde_json::json!({
            "path": self.path,
            "state": self.state,
            "offset": position.map(|p| p.offset).unwrap_or(0),
            "bytes_behind": behind,
            "admitted": get("admitted"),
            "duplicates": get("duplicates"),
            "retention_only": get("retention_only"),
            "rejected": rejected,
            "pause": self.pause,
            "last_error": self.error,
        });
        mark_staleness(&mut entry, &self.path, self.stale_after_seconds, self.state, behind, now);
        Ok(entry)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn canonical_line(val: serde_json::Value) -> Vec<u8> {
        canonical::to_vec(&spud_proto::to_value(&val).unwrap())
    }

    #[test]
    fn classifies_info_as_retention_enforces_full_schema_and_hashes_session_id() {
        let now = 1_734_400_500.0;
        let fallback = 1_734_400_400i64;
        let info = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "event_name": "tool.use",
            "tool_name": "read_file",
            "severity_text": "INFO",
            "observed_time_unix_nano": 1_734_400_000_000_000_000u64,
            "redacted_fields": 0u64,
            "attributes": {"path": "/tmp/a"}
        }));
        assert!(matches!(classify_otlp_line(&info, now, fallback), Ok(Classified::RetentionOnly)));

        let redacted = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "codex-cli",
            "event_name": "tool.use",
            "tool_name": "shell",
            "session_id": "raw-session-token-never-shown",
            "severity_text": "INFO",
            "observed_time_unix_nano": 1_734_400_100_000_000_000u64,
            "redacted_fields": 2u64,
            "attributes": {"api_key": "[REDACTED]"}
        }));
        let Ok(Classified::Alert(alert)) = classify_otlp_line(&redacted, now, fallback) else {
            panic!("expected secret-redacted alert");
        };
        assert_eq!(alert.get("rule").unwrap().get("id").and_then(Value::as_str), Some("otlp_agent_secret_redacted"));
        assert_eq!(alert.get("rule").unwrap().get("level").and_then(Value::as_i64), Some(9));
        let rendered = String::from_utf8(canonical::to_vec(&alert)).unwrap();
        assert!(!rendered.contains("raw-session-token-never-shown"), "raw session id must be hashed");
        assert!(alert.get("data").unwrap().get("session_id_digest").is_some());

        let blocked = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "event_name": "tool.blocked",
            "tool_name": "bash",
            "severity_text": "WARN",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        let Ok(Classified::Alert(b_alert)) = classify_otlp_line(&blocked, now, fallback) else {
            panic!("expected policy-block alert");
        };
        assert_eq!(b_alert.get("rule").unwrap().get("id").and_then(Value::as_str), Some("otlp_agent_policy_block"));
        assert_eq!(b_alert.get("timestamp").and_then(Value::as_i64), Some(fallback));

        let err_ev = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "severity_text": "ERROR",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        let Ok(Classified::Alert(e_alert)) = classify_otlp_line(&err_ev, now, fallback) else {
            panic!("expected error alert");
        };
        assert_eq!(e_alert.get("rule").unwrap().get("id").and_then(Value::as_str), Some("otlp_agent_error"));
        assert_eq!(e_alert.get("rule").unwrap().get("level").and_then(Value::as_i64), Some(7));

        // Strict schema rejections: missing untrusted, missing redacted_fields, unknown key, bad timestamp.
        let missing_redacted = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "severity_text": "ERROR",
            "attributes": {}
        }));
        assert_eq!(classify_otlp_line(&missing_redacted, now, fallback).err(), Some("otlp_redacted_fields"));

        let bad_ts = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "severity_text": "ERROR",
            "observed_time_unix_nano": "not-a-number",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        assert_eq!(classify_otlp_line(&bad_ts, now, fallback).err(), Some("otlp_timestamp"));

        let unknown_key = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "severity_text": "ERROR",
            "redacted_fields": 0u64,
            "attributes": {},
            "extra": "nope"
        }));
        assert_eq!(classify_otlp_line(&unknown_key, now, fallback).err(), Some("otlp_unknown_key"));
        assert_eq!(classify_otlp_line(b"{\"schema\":\"other\"}", now, fallback).err(), Some("otlp_schema"));

        // Producer token & severity alignment: reject lowercase severity or >16-char severity or >64-char token.
        let lower_sev = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "severity_text": "error",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        assert_eq!(classify_otlp_line(&lower_sev, now, fallback).err(), Some("otlp_severity"));
        let long_tool = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "tool_name": "t".repeat(65),
            "severity_text": "ERROR",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        assert_eq!(classify_otlp_line(&long_tool, now, fallback).err(), Some("otlp_field_bounds"));
    }

    #[test]
    fn durable_fallback_timestamp_survives_failed_cursor_commit_append_and_restart() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("offline-manager-otlp-fallback");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut manager = Manager::open(&state).unwrap();

        let otlp_path = dir.path().join("otlp.jsonl");
        let line1 = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "claude-code",
            "event_name": "tool.blocked",
            "tool_name": "bash",
            "severity_text": "WARN",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        let mut content = line1.clone();
        content.push(b'\n');
        std::fs::write(&otlp_path, &content).unwrap();

        let input =
            Input { path: otlp_path.clone(), stale_after_seconds: None, new_path_start: None, receiver_health: None };
        let t1 = Timestamp::from_secs_f64(1_734_400_100.0).unwrap();

        // Simulate admitting line1 with durable fallback_ts persisted BEFORE cursor commit,
        // then crashing BEFORE store.commit_with_clear_fallback commits!
        let line1_sha = sha256_hex(&line1).as_str().to_owned();
        let first_ts = {
            let mut feed = OtlpFeed::open(&input, &state, t1).unwrap();
            let (f, _) = Follower::open(&otlp_path, None, Start::Beginning).unwrap();
            let pos = f.position();
            let ts = feed.durable_fallback_ts(&pos, &line1_sha, t1).unwrap();
            let Ok(Classified::Alert(alert)) = classify_otlp_line(&line1, t1.as_f64(), ts) else {
                panic!("expected alert");
            };
            let ack = crate::pipeline::admit_from(&mut manager, OTLP_DECODER, Some("otlp"), alert, t1).unwrap();
            assert_eq!(ack.accepted, 1);
            ts
        };

        // Append a second line (changing file mtime) and advance wall clock by +500s before restart.
        let line2 = canonical_line(serde_json::json!({
            "schema": OTLP_EVENT_SCHEMA,
            "untrusted": true,
            "service_name": "codex",
            "severity_text": "ERROR",
            "redacted_fields": 0u64,
            "attributes": {}
        }));
        let mut append_line = line2.clone();
        append_line.push(b'\n');
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&otlp_path).unwrap();
            f.write_all(&append_line).unwrap();
        }

        // Reopen a fresh OtlpFeed at t2 = t1 + 500s: line1 MUST reuse durable `first_ts` and
        // deduplicate identically (`duplicates == 1`), while line2 admits once (`admitted == 1`).
        let t2 = Timestamp::from_secs_f64(1_734_400_600.0).unwrap();
        let mut reopened = OtlpFeed::open(&input, &state, t2).unwrap();
        let pos0 = Follower::open(&otlp_path, None, Start::Beginning).unwrap().0.position();
        assert_eq!(reopened.durable_fallback_ts(&pos0, &line1_sha, t2).unwrap(), first_ts);
        reopened.poll(&mut manager, t2);
        let h = reopened.health(t2).unwrap();
        assert_eq!(h["duplicates"], 1, "replayed line1 must deduplicate identically after restart: {h}");
        assert_eq!(h["admitted"], 1, "appended line2 must admit cleanly: {h}");

        // Unrelated same-inode rewrite at offset 0 with different record content MUST NOT inherit
        // a previous record's persisted fallback timestamp!
        let persisted_before = reopened.durable_fallback_ts(&pos0, &line1_sha, t1).unwrap();
        let different_sha = sha256_hex(&line2).as_str().to_owned();
        let fresh_after_rewrite = reopened.durable_fallback_ts(&pos0, &different_sha, t2).unwrap();
        assert_ne!(
            fresh_after_rewrite, persisted_before,
            "unrelated same-inode record at offset 0 must receive a fresh fallback timestamp"
        );
    }
}
