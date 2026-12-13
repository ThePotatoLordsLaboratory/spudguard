//! Host labels for the daily brief: port of `asset_registry.is_flow_observation`
//! / `enrolled_name` and `brief._host`.
//!
//! Names come only from the operator-qualified enrollment registry loaded from
//! the private site file, never from an event's own agent-name field. A name
//! labels evidence; it authenticates nothing and grants no authority. The brief
//! does not publish these names by default (see [`crate::brief::BriefPrivacy`]).
//! An unconfigured install ([`HostLabels::default`]) labels nothing.

use spud_proto::{Map, Value};

/// The operator's enrollment table (collector label, manager name claim,
/// agent ID -> host name). `Default` is unconfigured and names nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostLabels {
    collector_id: String,
    manager_name: String,
    hosts: Vec<(String, String)>,
}

/// A rejected enrollment value (field name and fixed reason only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostLabelError {
    /// Configuration path.
    pub field: String,
    /// Fixed reason code.
    pub reason: &'static str,
}

impl std::fmt::Display for HostLabelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for HostLabelError {}

fn label_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with(['-', '.'])
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn str_field<'a>(event: &'a Map, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

impl HostLabels {
    /// Validate and build. All-empty input is the unconfigured state.
    pub fn new(collector_id: &str, manager_name: &str, hosts: &[(&str, &str)]) -> Result<Self, HostLabelError> {
        let err = |field: &str, reason| HostLabelError { field: field.into(), reason };
        if collector_id.is_empty() && manager_name.is_empty() {
            return if hosts.is_empty() { Ok(Self::default()) } else { Err(err("host", "hosts_require_collector")) };
        }
        if !label_ok(collector_id) {
            return Err(err("collector.id", "invalid_label"));
        }
        if !label_ok(manager_name) {
            return Err(err("collector.manager", "invalid_label"));
        }
        if hosts.len() > 256 {
            return Err(err("host", "too_many_entries"));
        }
        let mut out: Vec<(String, String)> = Vec::with_capacity(hosts.len());
        for (i, (id, name)) in hosts.iter().enumerate() {
            if id.len() != 3 || !id.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err(&format!("host[{i}].agent_id"), "invalid_agent_id"));
            }
            if !label_ok(name) {
                return Err(err(&format!("host[{i}].name"), "invalid_label"));
            }
            if out.iter().any(|(o, _)| o == id) {
                return Err(err(&format!("host[{i}].agent_id"), "duplicate_agent_id"));
            }
            out.push(((*id).to_owned(), (*name).to_owned()));
        }
        Ok(Self { collector_id: collector_id.to_owned(), manager_name: manager_name.to_owned(), hosts: out })
    }

    fn verified_local_manager(&self, event: &Map) -> bool {
        !self.collector_id.is_empty()
            && str_field(event, "source_format") == Some("wazuh-alert")
            && str_field(event, "collector_id") == Some(self.collector_id.as_str())
            && str_field(event, "provenance") == Some("verified_local_manager_file")
    }

    /// Gateway NetFlow findings are written by the manager's own agent but describe `src_ip`.
    pub fn is_flow_observation(&self, event: &Map) -> bool {
        // Python: 'defense_flow' in str(event.get('category', '')).split(',').
        // A non-string category's str() can never split to exactly 'defense_flow'.
        self.verified_local_manager(event)
            && str_field(event, "category").is_some_and(|c| c.split(',').any(|part| part == "defense_flow"))
    }

    /// The qualified enrollment name for a verified local manager event.
    pub fn enrolled_name(&self, event: &Map) -> Option<&str> {
        if self.is_flow_observation(event) || !self.verified_local_manager(event) {
            return None;
        }
        let meta = event.get("source_metadata")?.as_object()?;
        if meta.get("manager_name_claim").and_then(Value::as_str) != Some(self.manager_name.as_str()) {
            return None;
        }
        let agent = meta.get("agent_id_claim")?.as_str()?;
        if agent.len() != 3 || !agent.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        self.hosts.iter().find(|(id, _)| id == agent).map(|(_, name)| name.as_str())
    }

    /// The agent id the enrollment table gives a host name (ASCII case ignored), or the first
    /// label of exactly one host's name (`node-a` for `node-a.example.test`); `None` for a name
    /// it does not list, or a label that more than one host's name begins with, and always on an
    /// unconfigured install.
    pub fn agent_id_named(&self, name: &str) -> Option<&str> {
        if name.is_empty() {
            return None;
        }
        if let Some((id, _)) = self.hosts.iter().find(|(_, n)| n.eq_ignore_ascii_case(name)) {
            return Some(id.as_str());
        }
        let mut first = self.hosts.iter().filter(|(_, n)| n.split('.').next().is_some_and(|l| l.eq_ignore_ascii_case(name)));
        match (first.next(), first.next()) {
            (Some((id, _)), None) => Some(id.as_str()),
            _ => None,
        }
    }

    /// Python `brief._host(body)`.
    pub fn host(&self, event: &Map) -> String {
        if self.is_flow_observation(event) {
            return "network (gateway flows)".to_owned();
        }
        if let Some(name) = self.enrolled_name(event) {
            return name.to_owned();
        }
        match str_field(event, "source_format") {
            Some("truenas-audit-v1") => "TrueNAS appliance",
            Some(f) if f.starts_with("unifi") => "UniFi gateway",
            _ => "unlabelled source",
        }
        .to_owned()
    }
}

/// Documentation-only labels for tests.
#[doc(hidden)]
pub mod testing {
    use super::HostLabels;

    /// Example collector label.
    pub const COLLECTOR: &str = "collector.example.test";
    /// Example manager name.
    pub const MANAGER: &str = "manager.example.test";

    /// Example enrollment (`example.test` names only).
    pub fn labels() -> HostLabels {
        HostLabels::new(COLLECTOR, MANAGER, &[("000", "manager.example.test"), ("021", "nas-a.example.test")])
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{COLLECTOR, MANAGER, labels};
    use super::*;
    use spud_proto::strict::{Limits, parse};

    fn body(extra: &str) -> Map {
        let text = format!(
            r#"{{"source_format": "wazuh-alert", "collector_id": "{COLLECTOR}",
            "provenance": "verified_local_manager_file", "signature": "x", "detector_severity": "medium",
            "source_metadata": {{"agent_id_claim": "021", "manager_name_claim": "{MANAGER}"}}{extra}}}"#
        );
        match parse(text.as_bytes(), &Limits::default()).unwrap() {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    }

    /// Ported from test_noise_v1.py::test_flow_events_are_not_labelled_as_the_sensor_host (brief part)
    #[test]
    fn test_flow_events_are_not_labelled_as_the_sensor_host() {
        let site = labels();
        let mut event = body(r#", "category": "ids,defense_flow""#);
        if let Some(Value::Object(meta)) = event.get_mut("source_metadata") {
            meta.insert("agent_id_claim".into(), Value::String("000".into()));
        }
        assert!(site.is_flow_observation(&event));
        assert_eq!(site.enrolled_name(&event), None);
        assert_eq!(site.host(&event), "network (gateway flows)");
    }

    #[test]
    fn enrolled_names_need_the_exact_local_source() {
        let site = labels();
        assert_eq!(site.host(&body("")), "nas-a.example.test");
        let mut other = body("");
        other.insert("provenance".into(), Value::String("operator_import_unverified".into()));
        assert_eq!(site.host(&other), "unlabelled source");
        let mut agent = body("");
        if let Some(Value::Object(meta)) = agent.get_mut("source_metadata") {
            meta.insert("agent_id_claim".into(), Value::String("099".into()));
        }
        assert_eq!(site.host(&agent), "unlabelled source");
        let mut nas = Map::new();
        nas.insert("source_format".into(), Value::String("truenas-audit-v1".into()));
        assert_eq!(site.host(&nas), "TrueNAS appliance");
        nas.insert("source_format".into(), Value::String("unifi-cef-v1".into()));
        assert_eq!(site.host(&nas), "UniFi gateway");
    }

    #[test]
    fn unconfigured_install_labels_nothing() {
        let site = HostLabels::default();
        assert_eq!(site.host(&body("")), "unlabelled source");
        let flow = body(r#", "category": "ids,defense_flow""#);
        assert!(!site.is_flow_observation(&flow));
        assert!(HostLabels::new("", "", &[("021", "a.example.test")]).is_err());
        assert!(HostLabels::new(COLLECTOR, MANAGER, &[("21", "a.example.test")]).is_err());
        assert!(HostLabels::new(COLLECTOR, MANAGER, &[("021", "a b")]).is_err());
        assert_eq!(site.agent_id_named("nas-a"), None);
    }

    #[test]
    fn a_host_is_found_by_its_name_or_the_first_label_only_it_has() {
        let site = HostLabels::new(COLLECTOR, MANAGER, &[("021", "nas-a.example.test"), ("022", "web.a.example"), ("023", "web.b.example")]).unwrap();
        assert_eq!(site.agent_id_named("nas-a.example.test"), Some("021"));
        assert_eq!(site.agent_id_named("NAS-A"), Some("021"));
        assert_eq!(site.agent_id_named("web.b.example"), Some("023"));
        // A label two hosts begin with names neither; no name, and a name no host has, none.
        assert_eq!(site.agent_id_named("web"), None);
        assert_eq!(site.agent_id_named(""), None);
        assert_eq!(site.agent_id_named("nas-b"), None);
    }
}
