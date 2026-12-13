//! Verified-local provenance requires an already-open checked source descriptor.
//! Rejected source records retain metadata only; payloads never enter diagnostics.
use spud_proto::{Map, Rejected, Value};
use std::{fs::File, os::unix::fs::MetadataExt};

pub struct SourceProof {
    device: u64,
    inode: u64,
    uid: u32,
}
impl SourceProof {
    pub fn check(file: &File, expected_uid: u32) -> Result<Self, Rejected> {
        let m = file.metadata().map_err(|_| Rejected::new("unsafe_source_file"))?;
        if !m.is_file() || m.uid() != expected_uid || m.mode() & 2 != 0 {
            return Err(Rejected::new("unsafe_source_file"));
        }
        Ok(Self { device: m.dev(), inode: m.ino(), uid: expected_uid })
    }
    /// Call against the same descriptor immediately before commit.
    pub fn recheck(&self, file: &File) -> Result<(), Rejected> {
        let current = Self::check(file, self.uid)?;
        if (current.device, current.inode) != (self.device, self.inode) {
            return Err(Rejected::new("source_changed_during_read"));
        }
        Ok(())
    }
}
#[derive(Debug)]
pub struct Quarantine {
    pub reason: &'static str,
    pub sha256: String,
    pub bytes: usize,
}
/// The site's canary: an alert the site raises on purpose to test the path, marked
/// `test_event: true`. It is site configuration, never built into the code (review F13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Canary<'a> {
    pub agent_id: &'a str,
    pub rule_id: &'a str,
    pub location: &'a str,
}

/// Port of collector.normalize_verified_record. `proof` cannot be deserialized from input. A
/// record matching `canary` (agent id, rule id and location, all exact) is marked as a test event.
pub fn normalize_verified_record(
    record: &Value,
    collector_id: &str,
    _proof: &SourceProof,
    canary: Option<&Canary<'_>>,
) -> Result<Map, Rejected> {
    let mut event = crate::intake::normalize(record, "wazuh-alert", collector_id)?;
    event.insert("provenance".into(), Value::from("verified_local_manager_file"));
    if let Some(Value::Array(a)) = event.get_mut("limitations")
        && let Some(first) = a.first_mut()
    {
        *first = Value::from("Local manager file checked; endpoint identity remains unverified.");
    }
    if let Some(c) = canary
        && record.get("agent").and_then(|v| v.get("id")).and_then(Value::as_str) == Some(c.agent_id)
        && record.get("rule").and_then(|v| v.get("id")).and_then(Value::as_str) == Some(c.rule_id)
        && record.get("location").and_then(Value::as_str) == Some(c.location)
    {
        event.insert("test_event".into(), Value::Bool(true));
    }
    event.remove("event_id");
    let id = spud_proto::digest::event_id_for(&event);
    event.insert("event_id".into(), Value::from(id.as_str()));
    Ok(event)
}
pub fn parse_line(raw: &[u8]) -> Result<Value, Quarantine> {
    spud_proto::strict::parse(raw, &spud_proto::strict::Limits::EVENT).map_err(|e| Quarantine {
        reason: e.code(),
        sha256: spud_proto::digest::sha256_hex(raw).to_string(),
        bytes: raw.len(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_canary_comes_from_the_caller() {
        let dir = std::env::temp_dir().join(format!("spud-ingest-canary-{}", std::process::id()));
        std::fs::write(&dir, b"x").unwrap();
        let file = File::open(&dir).unwrap();
        let proof = SourceProof::check(&file, file.metadata().unwrap().uid()).unwrap();
        let record = spud_proto::strict::parse(
            br#"{"timestamp":"2026-01-01T00:00:00.000+0000","agent":{"id":"001","name":"host-a"},"rule":{"id":"900001","level":3,"description":"canary"},"location":"/var/log/site-canary.log","full_log":"x","id":"1"}"#,
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        let canary = Canary { agent_id: "001", rule_id: "900001", location: "/var/log/site-canary.log" };
        let marked = normalize_verified_record(&record, "collector-a", &proof, Some(&canary));
        let plain = normalize_verified_record(&record, "collector-a", &proof, None);
        let _ = std::fs::remove_file(&dir);
        let (marked, plain) = (marked.unwrap(), plain.unwrap());
        assert_eq!(marked.get("test_event"), Some(&Value::Bool(true)));
        assert_eq!(plain.get("test_event"), None);
    }

    #[test]
    fn rejected_lines_have_only_metadata() {
        let bad = parse_line(br#"{"secret":"test-only","secret":2}"#).unwrap_err();
        assert_eq!(bad.reason, "duplicate_json_key");
        assert!(!format!("{bad:?}").contains("test-only"));
    }
}
