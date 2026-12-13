//! Site-specific console facts: the response-desk test target and the
//! operator-supplied deployment description.
//!
//! Both describe one installation (VM IDs, node names, MACs, addresses, host
//! names, model hosts) and come from the operator's private site file. Nothing
//! here names a real machine. An unconfigured install ([`ConsoleSite::default`])
//! has no response-desk target, so every desk payload fails validation, and an
//! empty deployment description.

use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;

/// A rejected site value. Names the field and a fixed reason, never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteError {
    /// Dotted configuration path.
    pub field: String,
    /// Fixed reason code.
    pub reason: &'static str,
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for SiteError {}

fn fail<T>(field: &str, reason: &'static str) -> Result<T, SiteError> {
    Err(SiteError { field: field.to_owned(), reason })
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x20..0x7f).contains(&b)) && s.trim() == s
}

fn slug_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn mac_ok(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The single disposable response-desk test target (`response_store.TARGET`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeskTarget {
    /// Target identifier.
    pub target_id: String,
    /// Display label.
    pub label: String,
    /// Hypervisor VM ID.
    pub vmid: u64,
    /// Hypervisor node name.
    pub node: String,
    /// Guest MAC (lowercase, colon separated).
    pub mac: String,
    /// Guest address.
    pub ip: String,
    /// Exact enforcement scope text.
    pub scope: String,
}

impl DeskTarget {
    /// Check every value.
    pub fn validate(&self) -> Result<(), SiteError> {
        if !slug_ok(&self.target_id) {
            return fail("console.desk_target.target_id", "invalid_id");
        }
        if !text_ok(&self.label, 80) {
            return fail("console.desk_target.label", "invalid_text");
        }
        if self.vmid == 0 {
            return fail("console.desk_target.vmid", "invalid_vmid");
        }
        if !slug_ok(&self.node) {
            return fail("console.desk_target.node", "invalid_id");
        }
        if !mac_ok(&self.mac) {
            return fail("console.desk_target.mac", "invalid_mac");
        }
        if !self.ip.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == self.ip) {
            return fail("console.desk_target.ip", "invalid_ip");
        }
        if !text_ok(&self.scope, 200) {
            return fail("console.desk_target.scope", "invalid_text");
        }
        Ok(())
    }
}

/// One AI model in the deployment description.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelFact {
    /// Alias callers use.
    pub alias: String,
    /// Model name and quantisation.
    pub model: String,
    /// What it is used for.
    pub used_for: String,
}

/// One labelled operations line.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationFact {
    /// Short label.
    pub label: String,
    /// Description.
    pub value: String,
}

/// Operator-supplied descriptive facts, displayed as configuration and never
/// as live probes (`ui_api.DEPLOYMENT_FACTS`). `Default` is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentFacts {
    /// What is monitored.
    #[serde(default)]
    pub monitored_host: String,
    /// What feeds it.
    #[serde(default)]
    pub connected_source: String,
    /// Where inference runs.
    #[serde(default)]
    pub inference_host: String,
    /// Models in use.
    #[serde(default)]
    pub models: Vec<ModelFact>,
    /// Routing and pacing description.
    #[serde(default)]
    pub routing: String,
    /// Operations lines (backup, archive, ledger, ...).
    #[serde(default)]
    pub operations: Vec<OperationFact>,
}

impl DeploymentFacts {
    /// Check lengths and character sets (text is displayed, never interpreted).
    pub fn validate(&self) -> Result<(), SiteError> {
        let optional = |v: &str, field: &str, max| if v.is_empty() || text_ok(v, max) { Ok(()) } else { fail(field, "invalid_text") };
        optional(&self.monitored_host, "console.facts.monitored_host", 200)?;
        optional(&self.connected_source, "console.facts.connected_source", 200)?;
        optional(&self.inference_host, "console.facts.inference_host", 200)?;
        optional(&self.routing, "console.facts.routing", 600)?;
        if self.models.len() > 16 || self.operations.len() > 32 {
            return fail("console.facts", "too_many_entries");
        }
        for m in &self.models {
            if !text_ok(&m.alias, 64) || !text_ok(&m.model, 120) || !text_ok(&m.used_for, 200) {
                return fail("console.facts.models", "invalid_text");
            }
        }
        for o in &self.operations {
            if !text_ok(&o.label, 64) || !text_ok(&o.value, 600) {
                return fail("console.facts.operations", "invalid_text");
            }
        }
        Ok(())
    }
}

/// All console site facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleSite {
    /// Response-desk test target; `None` = desk unavailable (fail closed).
    #[serde(default)]
    pub desk_target: Option<DeskTarget>,
    /// Deployment description.
    #[serde(default)]
    pub facts: DeploymentFacts,
}

impl ConsoleSite {
    /// Check every value.
    pub fn validate(&self) -> Result<(), SiteError> {
        if let Some(t) = &self.desk_target {
            t.validate()?;
        }
        self.facts.validate()
    }
}

/// Documentation-only values for tests (`example.test`, RFC 5737, locally administered MAC).
#[doc(hidden)]
pub mod testing {
    use super::{ConsoleSite, DeploymentFacts, DeskTarget, ModelFact, OperationFact};

    /// An example desk target.
    pub fn desk_target() -> DeskTarget {
        DeskTarget {
            target_id: "quarantine-test-0001".into(),
            label: "Disposable quarantine test VM".into(),
            vmid: 9001,
            node: "node-a".into(),
            mac: "02:00:5e:00:53:01".into(),
            ip: "192.0.2.110".into(),
            scope: "Gateway block plus test VM net0 disconnect.".into(),
        }
    }

    /// Example deployment facts.
    pub fn facts() -> DeploymentFacts {
        DeploymentFacts {
            monitored_host: "Defense VM (vm-1.example.test)".into(),
            connected_source: "Wazuh manager self-telemetry".into(),
            inference_host: "gpu-1.example.test (two GPUs), reached through a restricted SSH gate".into(),
            models: vec![ModelFact {
                alias: "fast".into(),
                model: "Example-2B (Q4_K_M)".into(),
                used_for: "Verified local low-severity source events".into(),
            }],
            routing: "Calls are serialized and paced.".into(),
            operations: vec![OperationFact {
                label: "VM backup".into(),
                value: "vm-1.example.test is in the daily backup job.".into(),
            }],
        }
    }

    /// The example site.
    pub fn site() -> ConsoleSite {
        ConsoleSite { desk_target: Some(desk_target()), facts: facts() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfigured_has_no_target_and_no_facts() {
        let site = ConsoleSite::default();
        assert!(site.validate().is_ok());
        assert!(site.desk_target.is_none());
        assert_eq!(site.facts, DeploymentFacts::default());
    }

    #[test]
    fn example_site_validates_and_bad_values_are_rejected() {
        assert!(testing::site().validate().is_ok());
        let bad = |f: &dyn Fn(&mut DeskTarget)| {
            let mut t = testing::desk_target();
            f(&mut t);
            t.validate().unwrap_err().reason
        };
        assert_eq!(bad(&|t| t.mac = "02:00:5E:00:53:01".into()), "invalid_mac");
        assert_eq!(bad(&|t| t.ip = "192.0.2.0110".into()), "invalid_ip");
        assert_eq!(bad(&|t| t.vmid = 0), "invalid_vmid");
        assert_eq!(bad(&|t| t.target_id = "bad id".into()), "invalid_id");
        let mut facts = testing::facts();
        facts.routing = "line\nbreak".into();
        assert!(facts.validate().is_err());
    }
}
