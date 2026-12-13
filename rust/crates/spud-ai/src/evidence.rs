//! Scoped investigation evidence (port of `defense.Evidence` and
//! `defense.validate_reference`).
//!
//! The investigator sees only these assets, events, REA artifact summaries and
//! reviewed reference cards, through four read-only tools. Everything here is
//! untrusted data: it can never become an instruction, a target or authority.

use crate::error::{AiError, AiResult, ensure, reject};
use crate::util::{canonical, char_len, digest, exact_keys, get_str, is_lower_hex};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum fixture bytes (`Evidence.load`).
pub const MAX_FIXTURE_BYTES: usize = 1_000_000;
/// Maximum assets.
pub const MAX_ASSETS: usize = 100;
/// Maximum events.
pub const MAX_EVENTS: usize = 1000;
/// Maximum REA artifacts.
pub const MAX_ARTIFACTS: usize = 4;
/// Maximum reference cards.
pub const MAX_REFERENCES: usize = 3;
/// Maximum events returned by `related_events`.
pub const RELATED_EVENTS_LIMIT: usize = 20;

/// The four read-only tools.
pub const TOOLS: [&str; 4] = ["get_asset", "related_events", "artifact_evidence", "reference_knowledge"];

const ASSET_KEYS: [&str; 5] = ["device_id", "name", "protected", "containment_eligible", "allowed_ports"];
const EVENT_KEYS: [&str; 6] = ["event_id", "device_id", "time", "severity", "kind", "message"];
const ARTIFACT_KEYS: [&str; 9] =
    ["artifact_id", "device_id", "event_id", "file_sha256", "tool", "tool_version", "kind", "facts", "limitations"];
const REFERENCE_KEYS: [&str; 12] = [
    "reference_id",
    "event_id",
    "source",
    "collection",
    "document_sha256",
    "source_url",
    "source_revision",
    "title",
    "summary",
    "retrieval_similarity",
    "provenance",
    "limitations",
];

fn nonempty_max(value: Option<&Value>, max: usize) -> bool {
    matches!(value, Some(Value::String(s)) if !s.is_empty() && char_len(s) <= max)
}

/// Python `validate_reference(item)`: a reviewed, commit-pinned reference card.
pub fn validate_reference(item: &Value) -> AiResult<()> {
    let m = exact_keys(item, &REFERENCE_KEYS)?;
    for (field, max) in [("reference_id", 120), ("event_id", 120), ("title", 160), ("summary", 1200)] {
        ensure(nonempty_max(m.get(field), max), "invalid_reference_text")?;
    }
    ensure(
        get_str(m, "source") == Some("AI_SOC-RAG-compatible")
            && get_str(m, "collection") == Some("security_runbooks")
            && get_str(m, "provenance") == Some("operator_reviewed_projection_not_authenticated_retrieval"),
        "invalid_reference_provenance",
    )?;
    ensure(get_str(m, "document_sha256").is_some_and(|s| is_lower_hex(s, 64)), "invalid_reference_hash")?;
    let revision = get_str(m, "source_revision").filter(|s| is_lower_hex(s, 40));
    let revision = revision.ok_or(AiError::rejected("invalid_reference_revision"))?;
    // Version one accepts commit-pinned documents from this explicitly reviewed
    // repository. The URL is a citation only; no tool fetches it.
    let prefix = format!("https://github.com/zhadyz/AI_SOC/blob/{revision}/");
    let url_ok = get_str(m, "source_url").and_then(|u| u.strip_prefix(prefix.as_str())).is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() <= 200
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
            && !rest.contains("..")
    });
    ensure(url_ok, "invalid_reference_url")?;
    let score = m.get("retrieval_similarity").and_then(crate::util::unit_interval);
    ensure(score.is_some(), "invalid_retrieval_score")?;
    let limits_ok = matches!(m.get("limitations"), Some(Value::Array(a))
        if (1..=4).contains(&a.len()) && a.iter().all(|x| nonempty_max(Some(x), 200)));
    ensure(limits_ok, "invalid_reference_limitations")?;
    ensure(canonical(item).len() <= 3000, "reference_budget")?;
    Ok(())
}

/// Scoped evidence for one investigation (Python `Evidence`).
#[derive(Clone, Debug, PartialEq)]
pub struct CaseEvidence {
    data: Value,
    assets: Vec<Map>,
    asset_index: BTreeMap<String, usize>,
    events: Vec<Map>,
    event_index: BTreeMap<String, usize>,
    artifacts: Vec<Map>,
    references: Vec<Map>,
    fingerprint: String,
}

impl CaseEvidence {
    /// Validate and build (Python `Evidence(data)`).
    pub fn new(data: &Value) -> AiResult<Self> {
        let top = data.as_object().ok_or(AiError::rejected("unexpected_fields"))?;
        let allowed = ["assets", "events", "artifacts", "references"];
        ensure(
            top.contains_key("assets")
                && top.contains_key("events")
                && top.keys().all(|k| allowed.contains(&k.as_str())),
            "unexpected_fields",
        )?;
        let (Some(Value::Array(assets)), Some(Value::Array(events))) = (top.get("assets"), top.get("events")) else {
            return reject("invalid_fixture");
        };
        ensure(assets.len() <= MAX_ASSETS && events.len() <= MAX_EVENTS, "fixture_budget")?;
        // Python normalizes through strict_json(canonical(data)); our Value is
        // already canonical-equivalent, so a clone is the same document.
        let data = data.clone();
        let mut out = CaseEvidence {
            data: Value::Null,
            assets: Vec::new(),
            asset_index: BTreeMap::new(),
            events: Vec::new(),
            event_index: BTreeMap::new(),
            artifacts: Vec::new(),
            references: Vec::new(),
            fingerprint: String::new(),
        };
        for asset in assets {
            let a = exact_keys(asset, &ASSET_KEYS)?;
            ensure(nonempty_max(a.get("device_id"), 120) && nonempty_max(a.get("name"), 120), "invalid_asset")?;
            ensure(
                a.get("protected").and_then(Value::as_bool).is_some()
                    && a.get("containment_eligible").and_then(Value::as_bool).is_some(),
                "invalid_asset_flags",
            )?;
            let ports_ok = matches!(a.get("allowed_ports"), Some(Value::Array(p))
                if p.iter().all(|x| x.as_i64().is_some_and(|n| (1..=65535).contains(&n))));
            ensure(ports_ok, "invalid_ports")?;
            let id = get_str(a, "device_id").unwrap_or_default().to_owned();
            ensure(!out.asset_index.contains_key(&id), "duplicate_asset")?;
            out.asset_index.insert(id, out.assets.len());
            out.assets.push(a.clone());
        }
        for event in events {
            let e = exact_keys(event, &EVENT_KEYS)?;
            ensure(
                ["event_id", "device_id", "severity", "kind", "message"].iter().all(|k| get_str(e, k).is_some()),
                "invalid_event",
            )?;
            let event_id = get_str(e, "event_id").unwrap_or_default();
            let kind = get_str(e, "kind").unwrap_or_default();
            let message = get_str(e, "message").unwrap_or_default();
            ensure(
                (1..=120).contains(&char_len(event_id))
                    && (1..=120).contains(&char_len(kind))
                    && char_len(message) <= 2000
                    // Python accepts any int; we bound it to i64 (rejection divergence).
                    && e.get("time").and_then(Value::as_i64).is_some(),
                "invalid_event_fields",
            )?;
            ensure(matches!(get_str(e, "severity"), Some("low" | "medium" | "high" | "critical")), "invalid_severity")?;
            let device = get_str(e, "device_id").unwrap_or_default();
            ensure(
                out.asset_index.contains_key(device) && !out.event_index.contains_key(event_id),
                "invalid_event_identity",
            )?;
            out.event_index.insert(event_id.to_owned(), out.events.len());
            out.events.push(e.clone());
        }
        let artifacts = match top.get("artifacts") {
            None => &[][..],
            Some(Value::Array(a)) if a.len() <= MAX_ARTIFACTS => a.as_slice(),
            Some(_) => return reject("artifact_budget"),
        };
        let mut artifact_ids = BTreeSet::new();
        for artifact in artifacts {
            let a = exact_keys(artifact, &ARTIFACT_KEYS)?;
            for field in ["artifact_id", "device_id", "event_id", "tool_version"] {
                ensure(nonempty_max(a.get(field), 120), "invalid_artifact_identity")?;
            }
            let artifact_id = get_str(a, "artifact_id").unwrap_or_default();
            ensure(artifact_ids.insert(artifact_id.to_owned()), "duplicate_artifact")?;
            let scoped = out
                .event(get_str(a, "event_id").unwrap_or_default())
                .is_some_and(|ev| get_str(ev, "device_id") == get_str(a, "device_id"));
            ensure(scoped, "artifact_event_scope")?;
            ensure(get_str(a, "file_sha256").is_some_and(|s| is_lower_hex(s, 64)), "invalid_artifact_hash")?;
            ensure(
                get_str(a, "tool") == Some("REA")
                    && matches!(get_str(a, "kind"), Some("python-pyc" | "static-javascript")),
                "artifact_analysis_not_allowed",
            )?;
            for field in ["facts", "limitations"] {
                let ok = matches!(a.get(field), Some(Value::Array(v))
                    if (1..=24).contains(&v.len()) && v.iter().all(|x| nonempty_max(Some(x), 300)));
                ensure(ok, "invalid_artifact_summary")?;
            }
            ensure(canonical(artifact).len() <= 3000, "artifact_summary_budget")?;
            out.artifacts.push(a.clone());
        }
        let references = match top.get("references") {
            None => &[][..],
            Some(Value::Array(r)) if r.len() <= MAX_REFERENCES => r.as_slice(),
            Some(_) => return reject("reference_count_budget"),
        };
        let mut reference_ids = BTreeSet::new();
        for reference in references {
            validate_reference(reference)?;
            let r = reference.as_object().ok_or(AiError::rejected("unexpected_fields"))?;
            ensure(out.event_index.contains_key(get_str(r, "event_id").unwrap_or_default()), "reference_event_scope")?;
            let rid = get_str(r, "reference_id").unwrap_or_default();
            ensure(
                !out.event_index.contains_key(rid) && reference_ids.insert(rid.to_owned()),
                "duplicate_reference_identity",
            )?;
            out.references.push(r.clone());
        }
        out.fingerprint = digest(&data);
        out.data = data;
        Ok(out)
    }

    /// Strictly parse and build from bytes (Python `Evidence.load`), bounded.
    pub fn from_slice(raw: &[u8]) -> AiResult<Self> {
        ensure(raw.len() <= MAX_FIXTURE_BYTES, "fixture_too_large")?;
        let value = spud_proto::strict::parse(raw, &Limits::FIXTURE)?;
        Self::new(&value)
    }

    /// The validated document.
    pub fn data(&self) -> &Value {
        &self.data
    }
    /// `digest(data)`.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    /// Asset by device ID.
    pub fn asset(&self, device_id: &str) -> Option<&Map> {
        self.asset_index.get(device_id).and_then(|i| self.assets.get(*i))
    }
    /// Asset device IDs in document order.
    pub fn asset_ids(&self) -> Vec<&str> {
        self.assets.iter().filter_map(|a| get_str(a, "device_id")).collect()
    }
    /// Event by ID.
    pub fn event(&self, event_id: &str) -> Option<&Map> {
        self.event_index.get(event_id).and_then(|i| self.events.get(*i))
    }
    /// Events in document order.
    pub fn events(&self) -> &[Map] {
        &self.events
    }
    /// REA artifacts.
    pub fn artifacts(&self) -> &[Map] {
        &self.artifacts
    }
    /// Reference cards.
    pub fn references(&self) -> &[Map] {
        &self.references
    }

    /// Python `Evidence.tool(name, args, device_id)`: the four read-only tools,
    /// scoped to the incident's device. Arguments are checked before the name.
    pub fn tool(&self, name: &Value, args: &Value, device_id: &str) -> AiResult<Value> {
        let a = exact_keys(args, &["device_id"])?;
        ensure(get_str(a, "device_id") == Some(device_id), "outside_incident_scope")?;
        match name.as_str() {
            Some("get_asset") => {
                self.asset(device_id).map(|m| Value::Object(m.clone())).ok_or(AiError::rejected("unknown_asset"))
            }
            Some("related_events") => {
                let mut related: Vec<&Map> =
                    self.events.iter().filter(|e| get_str(e, "device_id") == Some(device_id)).collect();
                related.sort_by(|x, y| {
                    let tx = x.get("time").and_then(Value::as_i64).unwrap_or_default();
                    let ty = y.get("time").and_then(Value::as_i64).unwrap_or_default();
                    tx.cmp(&ty).then_with(|| get_str(x, "event_id").cmp(&get_str(y, "event_id")))
                });
                Ok(Value::Array(
                    related.into_iter().take(RELATED_EVENTS_LIMIT).map(|m| Value::Object(m.clone())).collect(),
                ))
            }
            Some("artifact_evidence") => Ok(Value::Array(
                self.artifacts
                    .iter()
                    .filter(|a| get_str(a, "device_id") == Some(device_id))
                    .map(|m| Value::Object(m.clone()))
                    .collect(),
            )),
            Some("reference_knowledge") => Ok(Value::Array(
                self.references
                    .iter()
                    .filter(|r| {
                        self.event(get_str(r, "event_id").unwrap_or_default())
                            .is_some_and(|e| get_str(e, "device_id") == Some(device_id))
                    })
                    .map(|m| Value::Object(m.clone()))
                    .collect(),
            )),
            _ => reject("tool_not_allowed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{fixture, lab};
    use crate::util::obj;

    fn artifact() -> Value {
        obj([
            ("artifact_id", Value::from("rea-fixture-01")),
            ("device_id", Value::from("lab-client-01")),
            ("event_id", Value::from("evt-002")),
            ("file_sha256", Value::from("a".repeat(64))),
            ("tool", Value::from("REA")),
            ("tool_version", Value::from("6.8.0")),
            ("kind", Value::from("python-pyc")),
            ("facts", crate::util::str_array(["Contains a describe_event code object."])),
            ("limitations", crate::util::str_array(["Static structure only; not a malware verdict."])),
        ])
    }

    fn with_artifact(change: impl FnOnce(&mut Map)) -> AiResult<CaseEvidence> {
        let mut data = lab().data().clone();
        let mut a = artifact();
        if let Some(m) = a.as_object_mut() {
            change(m);
        }
        if let Some(m) = data.as_object_mut() {
            m.insert("artifacts".into(), Value::Array(vec![a]));
        }
        CaseEvidence::new(&data)
    }

    /// Ported from test_defense.py::test_rea_artifact_scope_hash_and_size_are_validated
    #[test]
    fn test_rea_artifact_scope_hash_and_size_are_validated() {
        assert!(with_artifact(|_| {}).is_ok());
        type Mutation = Box<dyn Fn(&mut Map)>;
        let changes: Vec<Mutation> = vec![
            Box::new(|m| {
                m.insert("device_id".into(), Value::from("dns-01"));
            }),
            Box::new(|m| {
                m.insert("file_sha256".into(), Value::from("not-a-hash"));
            }),
            Box::new(|m| {
                m.insert("facts".into(), crate::util::str_array(["x".repeat(301)]));
            }),
            Box::new(|m| {
                m.insert("kind".into(), Value::from("execute-file"));
            }),
            Box::new(|m| {
                m.insert("path".into(), Value::from("/etc/shadow"));
            }),
        ];
        for change in changes {
            assert!(with_artifact(|m| change(m)).is_err());
        }
    }

    /// Ported from test_defense.py::test_rea_evidence_is_optional_and_cannot_request_a_command
    #[test]
    fn test_rea_evidence_is_optional_and_cannot_request_a_command() {
        let ev = lab();
        let args = obj([("device_id", Value::from("lab-client-01"))]);
        assert_eq!(ev.tool(&Value::from("artifact_evidence"), &args, "lab-client-01").unwrap(), Value::Array(vec![]));
        let bad = obj([("device_id", Value::from("lab-client-01")), ("command", Value::from("capture-process"))]);
        assert!(ev.tool(&Value::from("artifact_evidence"), &bad, "lab-client-01").is_err());
    }

    #[test]
    fn related_events_sorted_by_time_and_scoped() {
        let ev = lab();
        let args = obj([("device_id", Value::from("lab-client-01"))]);
        let related = ev.tool(&Value::from("related_events"), &args, "lab-client-01").unwrap();
        let ids: Vec<&str> = related.as_array().unwrap().iter().filter_map(|e| e.get("event_id")?.as_str()).collect();
        assert_eq!(ids, ["evt-001", "evt-002", "evt-003", "evt-004"]);
        assert_eq!(ev.tool(&Value::from("get_asset"), &args, "dns-01").unwrap_err().code(), "outside_incident_scope");
        assert_eq!(ev.tool(&Value::from("shell"), &args, "lab-client-01").unwrap_err().code(), "tool_not_allowed");
    }

    #[test]
    fn rea_fixture_loads_and_fingerprint_is_stable() {
        let ev = CaseEvidence::from_slice(&fixture("lab-with-rea.json")).unwrap();
        assert_eq!(ev.artifacts().len(), 1);
        assert_eq!(ev.fingerprint(), digest(ev.data()));
    }

    #[test]
    fn oversized_fixture_and_duplicates_rejected() {
        let big = vec![b' '; MAX_FIXTURE_BYTES + 1];
        assert_eq!(CaseEvidence::from_slice(&big).unwrap_err().code(), "fixture_too_large");
        assert_eq!(
            CaseEvidence::from_slice(br#"{"assets":[],"events":[],"assets":[]}"#).unwrap_err().code(),
            "duplicate_json_key"
        );
    }

    proptest::proptest! {
        #[test]
        fn evidence_parser_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = CaseEvidence::from_slice(&bytes);
        }
    }
}
