//! Operator-qualified enrollment names (port of `asset_registry.py`).
//!
//! This crate depends only on the [`AssetNames`] trait. [`SiteEnrollment`] is the
//! operator's table, loaded from the private site file; nothing here names a
//! real machine and an unconfigured install labels nothing.
//!
//! A name labels evidence for the investigator and operator; it does not
//! authenticate the endpoint at event time, make a target containment-eligible,
//! or grant response authority.

use crate::util::get_str;
use spud_proto::{Map, Value};

/// Name lookups the AI crate needs from the asset registry.
pub trait AssetNames {
    /// Qualified enrollment name for a verified local manager event, else `None`.
    fn enrolled_name(&self, event: &Map) -> Option<String>;
    /// Gateway NetFlow finding written by the manager's own agent (describes `src_ip`).
    fn is_flow_observation(&self, event: &Map) -> bool;
}

/// The operator's enrollment table: collector label, manager name claim and
/// Wazuh agent ID -> host name. It comes from the private site file; the
/// `Default` is unconfigured and names nothing (every lookup is `None`, nothing
/// is a flow observation), so events stay unlabelled and go to review.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteEnrollment {
    collector_id: String,
    manager_name: String,
    hosts: Vec<(String, String)>,
}

/// A rejected enrollment value (field name and fixed reason only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentError {
    /// Dotted configuration path.
    pub field: String,
    /// Fixed reason code.
    pub reason: &'static str,
}

impl std::fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for EnrollmentError {}

fn label_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with(['-', '.'])
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl SiteEnrollment {
    /// Validate and build. All-empty input is the unconfigured state.
    pub fn new(collector_id: &str, manager_name: &str, hosts: &[(&str, &str)]) -> Result<Self, EnrollmentError> {
        let err = |field: &str, reason| EnrollmentError { field: field.into(), reason };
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

    fn is_collector(&self, candidate: Option<&str>) -> bool {
        !self.collector_id.is_empty() && candidate == Some(self.collector_id.as_str())
    }

    fn verified_local(&self, event: &Map) -> bool {
        get_str(event, "source_format") == Some("wazuh-alert")
            && self.is_collector(get_str(event, "collector_id"))
            && get_str(event, "provenance") == Some("verified_local_manager_file")
    }
}

/// Documentation-only enrollment for tests (the Python vector generator's example site).
#[doc(hidden)]
pub mod testing {
    use super::SiteEnrollment;

    /// Collector label used by the committed Python vectors.
    pub const COLLECTOR: &str = "collector.example.test";
    /// Manager name used by the committed Python vectors.
    pub const MANAGER: &str = "manager.example.test";

    /// The example enrollment (`tools/generate_vectors.py` builds the same table).
    pub fn enrollment() -> SiteEnrollment {
        SiteEnrollment::new(
            COLLECTOR,
            MANAGER,
            &[
                ("000", "manager.example.test"),
                ("001", "host-1.example.test"),
                ("005", "hyp.example.test"),
                ("021", "nas-a.example.test"),
            ],
        )
        .unwrap_or_default()
    }
}

/// Python `str(event.get('category', ''))` split on commas contains `defense_flow`.
fn category_has_flow(event: &Map) -> bool {
    let text = match event.get("category") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        // Python str() of a non-string category: only the token test matters, and
        // non-string reprs of JSON values never equal "defense_flow" exactly
        // unless they are that string, so treat them as not matching.
        Some(_) => String::new(),
    };
    text.split(',').any(|t| t == "defense_flow")
}

impl AssetNames for SiteEnrollment {
    fn is_flow_observation(&self, event: &Map) -> bool {
        self.verified_local(event) && category_has_flow(event)
    }

    fn enrolled_name(&self, event: &Map) -> Option<String> {
        if self.is_flow_observation(event) || !self.verified_local(event) {
            return None;
        }
        let meta = event.get("source_metadata")?.as_object()?;
        if get_str(meta, "manager_name_claim") != Some(self.manager_name.as_str()) {
            return None;
        }
        let agent = get_str(meta, "agent_id_claim")?;
        if agent.len() != 3 || !agent.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        self.hosts.iter().find(|(id, _)| id == agent).map(|(_, name)| name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{COLLECTOR, MANAGER, enrollment};
    use super::*;
    use crate::util::map;

    fn event(agent: &str) -> Map {
        map([
            ("source_format", Value::from("wazuh-alert")),
            ("collector_id", Value::from(COLLECTOR)),
            ("provenance", Value::from("verified_local_manager_file")),
            ("category", Value::from("sshd")),
            (
                "source_metadata",
                Value::Object(map([
                    ("agent_id_claim", Value::from(agent)),
                    ("manager_name_claim", Value::from(MANAGER)),
                ])),
            ),
        ])
    }

    #[test]
    fn names_only_for_verified_local_manager_events() {
        let site = enrollment();
        assert_eq!(site.enrolled_name(&event("021")).as_deref(), Some("nas-a.example.test"));
        assert_eq!(site.enrolled_name(&event("999")), None);
        assert_eq!(site.enrolled_name(&event("0021")), None);
        let mut imported = event("021");
        imported.insert("provenance".into(), Value::from("operator_import_unverified"));
        assert_eq!(site.enrolled_name(&imported), None);
        let mut flow = event("021");
        flow.insert("category".into(), Value::from("defense_flow,netflow"));
        assert!(site.is_flow_observation(&flow));
        assert_eq!(site.enrolled_name(&flow), None);
    }

    #[test]
    fn unconfigured_install_names_nothing() {
        let site = SiteEnrollment::default();
        assert_eq!(site.enrolled_name(&event("021")), None);
        let mut flow = event("021");
        flow.insert("category".into(), Value::from("defense_flow,netflow"));
        assert!(!site.is_flow_observation(&flow));
        let mut blank = event("021");
        blank.insert("collector_id".into(), Value::from(""));
        assert_eq!(site.enrolled_name(&blank), None);
        assert!(SiteEnrollment::new("", "", &[("021", "x.example.test")]).is_err());
    }

    #[test]
    fn rejects_malformed_enrollment() {
        assert!(SiteEnrollment::new(COLLECTOR, MANAGER, &[("21", "a.example.test")]).is_err());
        assert!(SiteEnrollment::new(COLLECTOR, MANAGER, &[("021", "bad name")]).is_err());
        assert!(SiteEnrollment::new(COLLECTOR, MANAGER, &[("021", "a.test"), ("021", "b.test")]).is_err());
        assert!(SiteEnrollment::new("bad label", MANAGER, &[]).is_err());
    }
}
